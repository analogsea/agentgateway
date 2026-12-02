package admin

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/agentgateway/agentgateway/api"
)

func TestKrtSnapshotRedactsWebhookSigningKey(t *testing.T) {
	const key = "marker-for-webhook-signing-secret"
	const maxBodyBytes uint32 = 1024
	policy := &api.Policy{
		Key: "example",
		Kind: &api.Policy_Traffic{
			Traffic: &api.TrafficPolicySpec{
				Kind: &api.TrafficPolicySpec_GithubWebhookAuthentication{
					GithubWebhookAuthentication: &api.TrafficPolicySpec_GitHubWebhookAuthentication{
						SigningKey:   []byte(key),
						MaxBodyBytes: new(maxBodyBytes),
					},
				},
			},
		},
	}
	packed, err := anypb.New(&api.Resource{Kind: &api.Resource_Policy{Policy: policy}})
	require.NoError(t, err)
	dump, err := json.Marshal([]any{policy, &discovery.Resource{Resource: packed, Version: "fixture-content-hash"}})
	require.NoError(t, err)

	filtered, err := redactWebhookKeys(dump)
	require.NoError(t, err)
	output, err := json.Marshal(filtered)
	require.NoError(t, err)
	require.NotContains(t, string(output), base64.StdEncoding.EncodeToString([]byte(key)))
	require.NotContains(t, string(output), base64.StdEncoding.EncodeToString(packed.Value))
	require.Contains(t, string(output), `"maxBodyBytes":1024`)

	items := filtered.([]any)
	envelope := items[1].(map[string]any)
	require.NotContains(t, envelope, "version")
	wire := envelope["resource"].(map[string]any)
	require.NotContains(t, wire, "value")
	require.Equal(t, packed.TypeUrl, wire["type_url"])
	require.Equal(t, key, string(policy.GetTraffic().GetGithubWebhookAuthentication().GetSigningKey()))
}
