package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"

	"google.golang.org/protobuf/types/known/anypb"
	"istio.io/istio/pkg/kube/krt"

	"github.com/agentgateway/agentgateway/api"
)

func addKrtSnapshotHandler(path string, mux *http.ServeMux, profiles map[string]dynamicProfileDescription, dbg *krt.DebugHandler) {
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		dump, err := dbg.MarshalJSON()
		if err == nil {
			var snapshot any
			snapshot, err = redactWebhookKeys(dump)
			if err == nil {
				writeJSON(w, snapshot, r)
				return
			}
		}
		http.Error(w, "could not render KRT snapshot", http.StatusInternalServerError)
	})
	profiles[path] = func() string { return "KRT Snapshot" }
}

// The debugger contains both translated policies and the packed copies sent over xDS.
// Redact the diagnostic copies without changing what the dataplane receives.
func redactWebhookKeys(dump []byte) (any, error) {
	var snapshot any
	decoder := json.NewDecoder(bytes.NewReader(dump))
	decoder.UseNumber()
	if err := decoder.Decode(&snapshot); err != nil {
		return nil, err
	}
	redactWebhookValue(snapshot)
	return snapshot, nil
}

// The return value marks a packed resource whose content-derived version must
// also be removed from its discovery envelope.
func redactWebhookValue(value any) bool {
	switch value := value.(type) {
	case []any:
		for _, element := range value {
			redactWebhookValue(element)
		}
	case map[string]any:
		for _, field := range []string{"githubWebhookAuthentication", "github_webhook_authentication"} {
			if auth, ok := value[field].(map[string]any); ok {
				delete(auth, "signingKey")
				delete(auth, "signing_key")
			}
		}

		// encoding/json renders the Any's wire payload as base64.
		typeURL, _ := value["type_url"].(string)
		if encoded, ok := value["value"].(string); ok && packedWebhookKey(typeURL, encoded) {
			delete(value, "value")
			return true
		}
		for field, child := range value {
			if redactWebhookValue(child) && field == "resource" {
				delete(value, "version")
			}
		}
	}
	return false
}

func packedWebhookKey(typeURL, encoded string) bool {
	packed := &anypb.Any{TypeUrl: typeURL}
	resource := &api.Resource{}
	if !packed.MessageIs(resource) {
		return false
	}
	var err error
	packed.Value, err = base64.StdEncoding.DecodeString(encoded)
	if err != nil || packed.UnmarshalTo(resource) != nil {
		return true
	}
	return resource.GetPolicy().GetTraffic().GetGithubWebhookAuthentication() != nil
}
