use std::time::Duration;

use aws_lc_rs::hmac;
use secrecy::{ExposeSecret, SecretSlice};
use serde::Serialize;
use tokio::time::{Instant, timeout_at};

use crate::http::{BodyInspection, Request};
use crate::proxy::ProxyError;

const SIGNATURE_HEADER: &str = "x-hub-signature-256";
const DEFAULT_MAX_BODY_BYTES: u32 = 1024 * 1024;
const MAX_BODY_BYTES: u32 = 25 * 1024 * 1024;
const MAX_READ_TIME: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitHubWebhookAuthentication {
	#[serde(skip_serializing)]
	signing_key: SecretSlice<u8>,
	max_body_bytes: u32,
}

impl GitHubWebhookAuthentication {
	pub fn new(signing_key: Vec<u8>, max_body_bytes: Option<u32>) -> Self {
		Self {
			signing_key: signing_key.into(),
			max_body_bytes: max_body_bytes
				.unwrap_or(DEFAULT_MAX_BODY_BYTES)
				.min(MAX_BODY_BYTES),
		}
	}

	pub(crate) async fn verify(
		&self,
		req: &mut Request,
		route_deadline: Option<std::time::Instant>,
	) -> Result<(), ProxyError> {
		let key = self.signing_key.expose_secret();
		if key.is_empty() || self.max_body_bytes == 0 {
			return Err(ProxyError::AuthorizationFailed);
		}

		let signatures = req.headers().get_all(SIGNATURE_HEADER);
		let mut signatures = signatures.iter();
		let signature = signatures
			.next()
			.and_then(|value| value.as_bytes().strip_prefix(b"sha256="))
			.filter(|digest| digest.len() == 64 && signatures.next().is_none())
			.ok_or(ProxyError::AuthorizationFailed)?;
		let mut digest = [0; 32];
		hex::decode_to_slice(signature, &mut digest).map_err(|_| ProxyError::AuthorizationFailed)?;

		// Inspection neither decompresses the request nor consumes its bytes. A complete
		// body is replayed to the backend, including trailers, by the existing body buffer.
		let deadline = Instant::now() + MAX_READ_TIME;
		let deadline = route_deadline.map_or(deadline, |route| deadline.min(Instant::from_std(route)));
		let body = timeout_at(
			deadline,
			req.body_mut().inspect(self.max_body_bytes as usize),
		)
		.await
		.map_err(|_| ProxyError::RequestTimeout)?
		.map_err(ProxyError::RequestBodyBufferFailed)?;
		let BodyInspection::Complete(body) = body else {
			return Err(ProxyError::RequestBodyBufferFailed(anyhow::anyhow!(
				"GitHub webhook body exceeds configured limit"
			)));
		};

		let key = hmac::Key::new(hmac::HMAC_SHA256, key);
		hmac::verify(&key, &body, &digest).map_err(|_| ProxyError::AuthorizationFailed)
	}
}

#[cfg(test)]
mod tests {
	use std::convert::Infallible;

	use bytes::Bytes;
	use http_body::Frame;
	use http_body_util::{BodyExt, StreamBody};

	use super::*;
	use crate::http::Body;

	// Published GitHub webhook signature test vector.
	const KEY: &[u8] = b"It's a Secret to Everybody";
	const MESSAGE: &[u8] = b"Hello, World!";
	const SIGNATURE: &str = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

	fn signed(body: Body) -> Request {
		::http::Request::builder()
			.header(SIGNATURE_HEADER, SIGNATURE)
			.body(body)
			.unwrap()
	}

	#[tokio::test]
	async fn verifies_signed_stream_and_preserves_original_body_and_header() {
		let frames = [b"Hello, ".as_slice(), b"World!".as_slice()]
			.into_iter()
			.map(|chunk| Ok::<_, Infallible>(Frame::data(Bytes::from_static(chunk))));
		let mut req = signed(Body::new(StreamBody::new(tokio_stream::iter(frames))));
		let policy = GitHubWebhookAuthentication::new(KEY.to_vec(), Some(MESSAGE.len() as u32));

		policy.verify(&mut req, None).await.unwrap();

		assert_eq!(req.headers()[SIGNATURE_HEADER], SIGNATURE);
		assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), MESSAGE);
	}

	#[tokio::test]
	async fn denies_missing_duplicate_malformed_and_forged_signatures() {
		let policy = GitHubWebhookAuthentication::new(KEY.to_vec(), None);
		let wrong_digest = format!("sha256={}", "00".repeat(32));
		for values in [
			vec![],
			vec![SIGNATURE, SIGNATURE],
			vec!["sha1=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"],
			vec!["sha256=ff"],
			vec!["sha256=Z57107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"],
			vec![wrong_digest.as_str()],
		] {
			let mut req = Request::new(Body::from(Bytes::from_static(MESSAGE)));
			for value in values {
				req
					.headers_mut()
					.append(SIGNATURE_HEADER, value.parse().unwrap());
			}
			assert!(matches!(
				policy.verify(&mut req, None).await,
				Err(ProxyError::AuthorizationFailed)
			));
		}
		let mut req = signed(Body::from("Hello, world!"));
		assert!(matches!(
			policy.verify(&mut req, None).await,
			Err(ProxyError::AuthorizationFailed)
		));
	}

	#[tokio::test]
	async fn denies_absent_or_rotated_key() {
		for key in [b"".as_slice(), b"replacement key"] {
			let mut req = signed(Body::from(Bytes::from_static(MESSAGE)));
			let policy = GitHubWebhookAuthentication::new(key.to_vec(), None);
			assert!(matches!(
				policy.verify(&mut req, None).await,
				Err(ProxyError::AuthorizationFailed)
			));
		}
	}

	#[tokio::test]
	async fn rejects_oversize_sized_and_streamed_bodies() {
		let policy = GitHubWebhookAuthentication::new(KEY.to_vec(), Some(MESSAGE.len() as u32 - 1));
		let frames = [b"Hello".as_slice(), b", World!".as_slice()]
			.into_iter()
			.map(|chunk| Ok::<_, Infallible>(Frame::data(Bytes::from_static(chunk))));
		for body in [
			Body::from(Bytes::from_static(MESSAGE)),
			Body::new(StreamBody::new(tokio_stream::iter(frames))),
		] {
			let mut req = signed(body);
			assert!(matches!(
				policy.verify(&mut req, None).await,
				Err(ProxyError::RequestBodyBufferFailed(_))
			));
		}
	}

	#[tokio::test]
	async fn stalled_request_cannot_outlive_route_deadline() {
		let pending = futures::stream::pending::<Result<Frame<Bytes>, Infallible>>();
		let mut req = signed(Body::new(StreamBody::new(pending)));
		let policy = GitHubWebhookAuthentication::new(KEY.to_vec(), None);

		assert!(matches!(
			policy
				.verify(&mut req, Some(std::time::Instant::now()))
				.await,
			Err(ProxyError::RequestTimeout)
		));
	}

	#[tokio::test]
	async fn xds_policy_enforces_separate_route_keys_before_forwarding() {
		use ::http::{Method, StatusCode};
		use agent_xds::{Handler, XdsResource, XdsUpdate};
		use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
		use wiremock::matchers::method;
		use wiremock::{Mock, MockServer, ResponseTemplate};

		use crate::http::localratelimit::RateLimits;
		use crate::proxy::request_builder::RequestBuilder;
		use crate::store::RequestPolicy;
		use crate::test_helpers::proxymock::{BIND_KEY, basic_route, setup_proxy_test, simple_bind};
		use crate::types::agent::{PathMatch, TrafficPolicy};
		use crate::types::proto::agent::{
			self as proto, policy, policy_target, resource, traffic_policy_spec,
		};

		let upstream = MockServer::start().await;
		Mock::given(method("POST"))
			.respond_with(ResponseTemplate::new(200))
			.mount(&upstream)
			.await;
		let mut harness = setup_proxy_test("{}")
			.unwrap()
			.with_backend(*upstream.address())
			.with_bind(simple_bind());
		for (name, path, key) in [
			("first", "/first", KEY),
			("second", "/second", b"second key"),
		] {
			let mut route = basic_route(*upstream.address());
			route.key = name.into();
			route.name.name = name.into();
			route.matches[0].path = PathMatch::Exact(path.into());
			if name == "first" {
				let limits = serde_json::from_value(serde_json::json!([
					{"maxTokens": 3, "tokensPerFill": 1, "fillInterval": "1h", "key": "source.address"},
					{"maxTokens": 3, "tokensPerFill": 1, "fillInterval": "1h"}
				]))
				.unwrap();
				route
					.inline_policies
					.push(TrafficPolicy::LocalRateLimit(RequestPolicy::single(
						RateLimits(limits),
					)));
			}
			harness = harness.with_route(route);
			let xds = proto::Policy {
				key: name.into(),
				target: Some(proto::PolicyTarget {
					kind: Some(policy_target::Kind::Route(policy_target::RouteTarget {
						name: name.into(),
						..Default::default()
					})),
				}),
				kind: Some(policy::Kind::Traffic(proto::TrafficPolicySpec {
					kind: Some(traffic_policy_spec::Kind::GithubWebhookAuthentication(
						traffic_policy_spec::GitHubWebhookAuthentication {
							signing_key: key.to_vec(),
							max_body_bytes: Some(MESSAGE.len() as u32),
						},
					)),
					..Default::default()
				})),
				..Default::default()
			};
			let update = XdsUpdate::Update(XdsResource {
				name: name.into(),
				resource: proto::Resource {
					kind: Some(resource::Kind::Policy(xds)),
				},
			});
			harness
				.inputs()
				.stores
				.binds
				.handle(Box::new(&mut std::iter::once(update)))
				.unwrap();
		}

		let second_key = hmac::Key::new(hmac::HMAC_SHA256, b"second key");
		let second_signature = format!(
			"sha256={}",
			hex::encode(hmac::sign(&second_key, MESSAGE).as_ref())
		);
		for (path, signature, body, expected) in [
			("/first", None, MESSAGE, StatusCode::FORBIDDEN),
			(
				"/first",
				Some(SIGNATURE),
				b"Hello, World!.",
				StatusCode::PAYLOAD_TOO_LARGE,
			),
			("/second", Some(SIGNATURE), MESSAGE, StatusCode::FORBIDDEN),
			("/first", Some(SIGNATURE), MESSAGE, StatusCode::OK),
			(
				"/second",
				Some(second_signature.as_str()),
				MESSAGE,
				StatusCode::OK,
			),
		] {
			let mut req = RequestBuilder::new(Method::POST, &format!("http://localhost{path}"))
				.body(Body::from(Bytes::from_static(body)));
			if let Some(signature) = signature {
				req = req.header(SIGNATURE_HEADER, signature);
			}
			let response = req.send(harness.serve_http(BIND_KEY)).await.unwrap();
			assert_eq!(response.status(), expected);
		}

		// No request body is sent. If the proxy polls it, Hyper first sends
		// 100 Continue. An exhausted local bucket must send 429 immediately.
		let mut client = BufReader::new(harness.serve(BIND_KEY));
		client.write_all(format!(
			"POST /first HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: {SIGNATURE}\r\nContent-Length: 13\r\nExpect: 100-continue\r\n\r\n"
		).as_bytes()).await.unwrap();
		let mut line = String::new();
		tokio::time::timeout(Duration::from_secs(2), client.read_line(&mut line))
			.await
			.unwrap()
			.unwrap();
		assert!(
			line.starts_with("HTTP/1.1 429 "),
			"first response: {line:?}"
		);

		let requests = upstream.received_requests().await.unwrap();
		assert_eq!(requests.len(), 2);
		assert_eq!(requests[0].url.path(), "/first");
		assert_eq!(requests[1].url.path(), "/second");
		for request in requests {
			assert_eq!(request.body, MESSAGE);
		}
	}

	#[test]
	fn debug_and_config_dump_omit_signing_key() {
		let policy = GitHubWebhookAuthentication::new(KEY.to_vec(), None);
		let debug = format!("{policy:?}");
		assert!(!debug.contains(std::str::from_utf8(KEY).unwrap()));
		assert_eq!(
			serde_json::to_value(&policy).unwrap(),
			serde_json::json!({"maxBodyBytes": 1048576})
		);
	}
}
