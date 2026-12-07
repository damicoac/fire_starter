package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Regression: serve mode builds Handler() with both the OOB broker and the
// embedded web client registered. The method-less "/oob/" pattern used to be
// registered on the same mux as the SPA catch-all "GET /", which panicked
// Handler() construction under net/http precedence rules (neither pattern is
// more general). The broker now dispatches from a dedicated mux; this test
// pins both the conflict-free construction and the broker's method-agnostic
// callback contract (any verb reaching a canary path is evidence).
func TestHandlerOOBMultiplexedWithWebUINoConflict(t *testing.T) {
	t.Chdir(t.TempDir())
	broker, err := NewOOBBroker("")
	if err != nil {
		t.Fatalf("NewOOBBroker: %v", err)
	}
	t.Cleanup(func() { _ = broker.Close(context.Background()) })

	srv, err := New(WithRunner(&fakeRunner{}), WithWebHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "spa-root")
	})), WithOOBBroker(broker))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	handler := srv.Handler() // panics here without the dedicated OOB mux

	broker.mu.Lock()
	broker.interactions["known"] = nil
	broker.mu.Unlock()

	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodHead} {
		req, err := http.NewRequest(method, ts.URL+"/oob/known", nil)
		if err != nil {
			t.Fatalf("request %s: %v", method, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s /oob/known: %v", method, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s /oob/known = %d, want 200 (any method is callback evidence)", method, resp.StatusCode)
		}
		if method == http.MethodGet && string(body) != "OK" {
			t.Fatalf("GET /oob/known body = %q, want OK", body)
		}
	}

	if resp, err := http.Get(ts.URL + "/oob/unknown"); err != nil {
		t.Fatalf("GET /oob/unknown: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /oob/unknown = %d, want 404 (forged-evidence rejection)", resp.StatusCode)
		}
	}

	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	rootBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(rootBody) != "spa-root" {
		t.Fatalf("GET / body = %q, want spa-root", rootBody)
	}
}
