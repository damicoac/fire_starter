package core_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	core "fire_starter/src/modules/core"
)

// fakeBroker answers the OOBManager control protocol: POST /register mints
// 201, DELETE /register 200. It records registrations so tests can prove
// the payload id traveled to the configured coordinates.
type fakeBroker struct {
	mu            sync.Mutex
	token         string
	registrations []string
}

func (f *fakeBroker) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.registrations = append(f.registrations, body.ID)
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("DELETE /register", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func (f *fakeBroker) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.registrations)
}

// TestOOBManagerUsesConfiguredBrokerSeam proves the in-process seam:
// ConfigureOOBBroker coordinates (no env vars) put StartOOBReceiver into
// broker mode — no local listener bound, fields populated, and the
// generated payload URL carries the broker prefix, which is only reachable
// after a successful registration against the seam-configured broker.
func TestOOBManagerUsesConfiguredBrokerSeam(t *testing.T) {
	broker := &fakeBroker{token: "seam-token"}
	ts := httptest.NewServer(broker.handler())
	t.Cleanup(ts.Close)

	core.ConfigureOOBBroker(ts.URL, "seam-token", "/oob")
	t.Cleanup(func() { core.ConfigureOOBBroker("", "", "") })

	mgr := &core.OOBManager{PublicHost: "oob.example.com"}
	if err := mgr.StartOOBReceiver("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBReceiver: %v", err)
	}
	defer mgr.StopOOBReceiver()

	if mgr.Listener != nil || mgr.Server != nil {
		t.Fatalf("broker mode bound a local listener/server: %v %v", mgr.Listener, mgr.Server)
	}
	payloadURL, id := mgr.GenerateOOBPayload()
	if id == "" || payloadURL != "oob.example.com/oob/"+id {
		t.Fatalf("GenerateOOBPayload = (%q, %q), want oob.example.com/oob/<id>", payloadURL, id)
	}
	if broker.count() == 0 {
		t.Fatalf("no registration reached the seam-configured broker")
	}
	if _, ok := mgr.Interactions[id]; !ok {
		t.Fatalf("id %s not registered in Interactions", id)
	}
}

// TestOOBBrokerEnvPrecedenceOverSeam proves env precedence: both endpoints
// are live brokers, but the URL comes from the env var, so the registration
// must land on the env broker and never on the seam broker. (The bearer
// token and prefix are per-variable fallbacks: unset in the env, they come
// from the seam.)
func TestOOBBrokerEnvPrecedenceOverSeam(t *testing.T) {
	envBroker := &fakeBroker{token: "seam-token"}
	seamBroker := &fakeBroker{token: "seam-token"}
	envTS := httptest.NewServer(envBroker.handler())
	t.Cleanup(envTS.Close)
	seamTS := httptest.NewServer(seamBroker.handler())
	t.Cleanup(seamTS.Close)

	core.ConfigureOOBBroker(seamTS.URL, "seam-token", "/oob")
	t.Cleanup(func() { core.ConfigureOOBBroker("", "", "") })
	t.Setenv("FIRE_STARTER_OOB_BROKER_URL", envTS.URL)

	mgr := &core.OOBManager{PublicHost: "oob.example.com"}
	if err := mgr.StartOOBReceiver("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBReceiver: %v", err)
	}
	defer mgr.StopOOBReceiver()

	if mgr.Listener != nil || mgr.Server != nil {
		t.Fatalf("broker mode bound a local listener/server")
	}
	payloadURL, id := mgr.GenerateOOBPayload()
	if id == "" || payloadURL != "oob.example.com/oob/"+id {
		t.Fatalf("GenerateOOBPayload = (%q, %q), want broker-mode payload", payloadURL, id)
	}
	if envBroker.count() == 0 {
		t.Fatalf("registration did not reach the env-configured broker; env precedence broken")
	}
	if seamBroker.count() != 0 {
		t.Fatalf("registration reached the seam broker; env precedence broken")
	}
}
