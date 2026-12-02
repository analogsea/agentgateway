# Verify GitHub webhooks on an HTTPRoute

Use a dedicated HTTPRoute for each GitHub receiver, matching its exact path
and the POST method. Attach one policy per route and point each policy at
the Kubernetes Secret for its receiver. The Secret and policy must share
a namespace. The key must contain the exact bytes configured in GitHub.

```yaml
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayPolicy
metadata:
  name: verify-github
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: github-receiver
  traffic:
    githubWebhookAuthentication:
      secretRef:
        name: github-webhook
        key: token
      maxBodyBytes: 5242880
```

Keep the body and `X-Hub-Signature-256` unchanged before verification.
Avoid Gateway-wide pre-routing policies that read, modify or forward the
body or signature. Retain the receiver's own signature check. The proxy
forwards the original request body to the receiver after verification.

Missing, malformed, duplicate and invalid signatures receive HTTP 403.
An unresolved or empty signing key also yields 403. Signature verification
requires the whole body. The default limit is 1 MiB and the maximum
configurable limit is 25 MiB. A signed upload over the configured byte limit
receives HTTP 413. Configure the local HTTP rate limit with headers or
the source IP so it can reject excess requests before reading a body.
The proxy gives the upload up to 10 seconds, or the route's
request timeout if shorter. Flux receivers should retain source polling for
changes from oversized deliveries.

Install the matching CRD, controller and data plane before attaching the
policy. Confirm every serving data-plane replica understands the filter
before routing traffic to a receiver.
