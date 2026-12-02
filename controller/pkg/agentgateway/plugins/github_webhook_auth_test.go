package plugins

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"istio.io/istio/pkg/kube/krt"
	"istio.io/istio/pkg/test"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/agentgateway/agentgateway/api"
	"github.com/agentgateway/agentgateway/controller/api/v1alpha1/agentgateway"
	"github.com/agentgateway/agentgateway/controller/pkg/utils/kubeutils"
)

func TestGitHubWebhookAuthenticationTracksSecretChanges(t *testing.T) {
	const namespace = "webhooks"
	const secretName = "signing"
	const keyName = "key"
	stop := test.NewStop(t)
	secrets := krt.NewMutableCollection[*corev1.Secret](nil, nil, krt.WithStop(stop))
	resolver := kubeutils.NewSecretCredentialResolver(secrets.AsCollection())
	auth := &agentgateway.GitHubWebhookAuthentication{
		SecretRef:    agentgateway.LocalSecretKeyRef{Name: secretName, Key: new(keyName)},
		MaxBodyBytes: new(uint32(5 * 1024 * 1024)),
	}
	source := &agentgateway.AgentgatewayPolicy{Name: "webhook", Namespace: namespace}
	inputs := krt.NewStaticCollection(nil, []*agentgateway.AgentgatewayPolicy{source}, krt.WithStop(stop))
	configs := krt.NewCollection(inputs, func(ctx krt.HandlerContext, input *agentgateway.AgentgatewayPolicy) *AgwPolicy {
		policy, err := processGitHubWebhookAuthenticationPolicy(
			PolicyCtx{Krt: ctx, CredentialResolver: resolver},
			auth, input.Name, types.NamespacedName{Namespace: input.Namespace, Name: input.Name},
		)
		if policy.GetTraffic().GetGithubWebhookAuthentication().GetSigningKey() == nil && err == nil {
			t.Error("missing signing key must also be reported in policy status")
		}
		return &AgwPolicy{Policy: policy}
	}, krt.WithStop(stop))

	events := make(chan *api.Policy, 1)
	reg := configs.Register(func(event krt.Event[AgwPolicy]) { events <- event.Latest().Policy })
	t.Cleanup(reg.UnregisterHandler)

	check := func(want []byte) {
		t.Helper()
		var policy *api.Policy
		select {
		case policy = <-events:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for policy translation")
		}
		wire, err := proto.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		decoded := &api.Policy{}
		if err := proto.Unmarshal(wire, decoded); err != nil {
			t.Fatal(err)
		}
		traffic := decoded.GetTraffic()
		cfg := traffic.GetGithubWebhookAuthentication()
		if traffic.GetPhase() != api.TrafficPolicySpec_ROUTE || cfg == nil {
			t.Fatal("expected a route authentication filter, even without a key")
		}
		if !bytes.Equal(cfg.GetSigningKey(), want) || cfg.GetMaxBodyBytes() != *auth.MaxBodyBytes {
			t.Fatal("the signing key or size limit was projected incorrectly")
		}
	}
	check(nil)

	secret := &corev1.Secret{Namespace: namespace, Name: secretName, Data: map[string][]byte{keyName: {1, 2, 3}}}
	secrets.UpdateObject(secret)
	check([]byte{1, 2, 3})

	rotated := secret.DeepCopy()
	rotated.Data[keyName] = []byte{4, 5, 6}
	secrets.UpdateObject(rotated)
	check([]byte{4, 5, 6})

	secrets.DeleteObject(namespace + "/" + secretName)
	check(nil)
}
