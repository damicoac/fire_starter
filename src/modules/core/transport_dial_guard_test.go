package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Regression: the transport dial guard must receive the full host:port
// address. It passed the bare host instead, so scope.DialGuard's own
// SplitHostPort failed with "missing port in address" and EVERY guarded
// module request failed silently — no technique tool could ever reach a
// target over HTTP.
func TestConfiguredTransportDialGuardReceivesFullAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var mu sync.Mutex
	var guarded []string
	guard := func(_ context.Context, network, addr string) error {
		mu.Lock()
		guarded = append(guarded, network+"|"+addr)
		mu.Unlock()
		return nil // allow everything; the assertion is on the address shape
	}

	reset := SetDefaultTransport(defaultTransport)
	defer reset()

	if err := ConfigureTransport(TransportConfig{GuardDial: guard}); err != nil {
		t.Fatalf("ConfigureTransport: %v", err)
	}
	t.Cleanup(func() { resetTransportForTest() })

	client := NewHTTPClient(5 * time.Second)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("guarded GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(guarded) == 0 {
		t.Fatalf("dial guard was never invoked")
	}
	for _, g := range guarded {
		network, addr, found := strings.Cut(g, "|")
		if !found {
			t.Fatalf("guard entry %q missing separator", g)
		}
		if !strings.HasPrefix(network, "tcp") {
			t.Fatalf("network = %q, want a tcp family", network)
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("guard received address %q without a port: %v", addr, err)
		}
		if host == "" {
			t.Fatalf("guard received empty host in %q", addr)
		}
	}
}
