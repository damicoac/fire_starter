package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebSocketProbing_Execute(t *testing.T) {
	// Spoofed-Origin handshake upgrades, but the no-Origin control request is
	// rejected: positive CSWSH evidence.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			if req.Header.Get("Origin") == "http://evil.com" {
				return &http.Response{
					StatusCode: http.StatusSwitchingProtocols,
					Body:       io.NopCloser(bytes.NewBufferString("")),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(bytes.NewBufferString("")),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewWebSocketProbing("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) == 0 {
		t.Fatalf("Expected vulnerable CSWSH findings, got none")
	}
	for _, r := range result {
		if r.Status != "vulnerable" {
			t.Fatalf("Expected vulnerable finding, got: %+v", r)
		}
	}
}

func TestWebSocketProbing_Execute_AcceptsAnyOrigin_Inconclusive(t *testing.T) {
	// Public anonymous endpoint: 101 for any Origin (and for the no-Origin
	// control) — unauthenticated, so CSWSH impact cannot be confirmed.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusSwitchingProtocols,
				Body:       io.NopCloser(bytes.NewBufferString("")),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewWebSocketProbing("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) == 0 {
		t.Fatalf("Expected inconclusive rows for any-origin endpoint, got none")
	}
	for _, r := range result {
		if r.Status != "inconclusive" {
			t.Fatalf("Expected inconclusive (unauthenticated 101), got: %+v", r)
		}
	}
}

func TestWebSocketProbing_Execute_NoVulnerability(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(bytes.NewBufferString(`{"error": "invalid origin"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewWebSocketProbing("http://example.com")
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	if len(res) != 1 {
		t.Fatalf("Expected exactly one secure summary, got %d results", len(res))
	}
	if res[0].Status != "secure" {
		t.Fatalf("Expected secure summary, got: %+v", res[0])
	}
}

func TestWebSocketProbing_Execute_AllProbesFailed(t *testing.T) {
	custom := &customTransport{
		roundTrip: func(req *http.Request) (*http.Response, error) {
			return nil, context.DeadlineExceeded
		},
	}
	restore := SetDefaultTransport(custom)
	defer restore()

	module := NewWebSocketProbing("http://example.com")
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	if len(res) != 1 {
		t.Fatalf("Expected exactly one inconclusive summary on probe failure, got %d results", len(res))
	}
	if res[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive on probe failure, got: %+v", res[0])
	}
}

func TestWebSocketProbing_Execute_CanceledContext(t *testing.T) {
	module := NewWebSocketProbing("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _ = module.Execute(ctx)
}

// wsHandshakeServer builds an httptest server whose root page references a
// WebSocket endpoint via a ws:// URL (the crawl-mining discovery seam) and
// whose /ws endpoint enforces per-request checks. The handler decides:
//   - missing cookie → 401 (session gated)
//   - no Origin header and requireOrigin → 403 (the original control)
//   - otherwise → a 101 Switching Protocols handshake
func wsHandshakeServer(t *testing.T, requireOrigin bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><script>var s = new WebSocket("ws://%s/realtime-events");</script></body></html>`, r.Host)
	})
	mux.HandleFunc("/realtime-events", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "session=valid" {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		if requireOrigin && r.Header.Get("Origin") == "" {
			http.Error(w, "origin required", http.StatusForbidden)
			return
		}
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "websocket")
		w.WriteHeader(http.StatusSwitchingProtocols)
	})
	return httptest.NewServer(mux)
}

func wsProbePaths(t *testing.T, res []WebSocketProbingResult) []string {
	t.Helper()
	paths := make([]string, 0, len(res))
	for _, r := range res {
		if i := strings.LastIndex(r.Detail, "at http://"); i >= 0 {
			paths = append(paths, strings.TrimSpace(r.Detail[i+len("at http://"):]))
		} else if i := strings.LastIndex(r.Detail, ": http://"); i >= 0 {
			paths = append(paths, strings.TrimSpace(r.Detail[i+len(": http://"):]))
		}
	}
	return paths
}

func TestWebSocketProbing_DiscoveryFindsCrawledWSEndpoint(t *testing.T) {
	ts := wsHandshakeServer(t, true)
	defer ts.Close()

	module := NewWebSocketProbing(ts.URL)
	module.SetCookies("session=valid")
	res, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// The crawl must surface /realtime-events (referenced via ws:// URL in
	// the page body), which is not one of the four hardcoded guesses.
	paths := wsProbePaths(t, res)
	found := false
	for _, p := range paths {
		if strings.HasSuffix(p, "/realtime-events") {
			found = true
		}
	}
	if !found {
		t.Fatalf("discovery did not surface the crawled /realtime-events endpoint; probes: %v", paths)
	}

	// Session cookie + Origin validation: spoofed-Origin 101 with cookies,
	// no-Origin control rejected → the original unauth-only verdict path
	// confirms CSWSH.
	vulnerable := false
	for _, r := range res {
		if r.Status == "vulnerable" {
			vulnerable = true
		} else if r.Status != "inconclusive" && r.Status != "secure" {
			t.Fatalf("unexpected status: %+v", r)
		}
	}
	if !vulnerable {
		t.Fatalf("expected a vulnerable CSWSH row with cookies attached, got: %+v", res)
	}
	if len(module.GetPoCs()) == 0 {
		t.Fatalf("expected a recorded PoC for the confirmed finding")
	}
}

func TestWebSocketProbing_AuthedVariant_OriginPermissive(t *testing.T) {
	// Endpoint gates on the session but accepts any Origin: the no-Origin
	// control succeeds (101), so the original control path alone reports
	// inconclusive. The authed variant layers on top: the same spoofed-Origin
	// probe without cookies is rejected, proving the handshake consumed the
	// harvested session → confirmed.
	ts := wsHandshakeServer(t, false)
	defer ts.Close()

	module := NewWebSocketProbing(ts.URL)
	module.SetCookies("session=valid")
	res, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	vulnerable := false
	for _, r := range res {
		if r.Status == "vulnerable" {
			if !strings.Contains(r.Detail, "session") {
				t.Fatalf("vulnerable row should mention the session, got: %+v", r)
			}
			vulnerable = true
		}
	}
	if !vulnerable {
		t.Fatalf("expected the authed variant to confirm CSWSH, got: %+v", res)
	}
}

func TestWebSocketProbing_UnauthAgainstGatedEndpoint_Secure(t *testing.T) {
	// No cookies attached: the cookie-gated endpoint rejects every probe;
	// the run degrades to the plain secure summary (no findings).
	ts := wsHandshakeServer(t, true)
	defer ts.Close()

	module := NewWebSocketProbing(ts.URL)
	res, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(res) != 1 || res[0].Status != "secure" {
		t.Fatalf("expected single secure summary without cookies, got: %+v", res)
	}
}
