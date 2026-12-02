// Package core_test drives host_header_injection end to end through the
// registry: candidate discovery is exercised on the honest path by planting
// links/forms on an httptest root page the WebCrawler can crawl.
package core_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// hhiResults runs the registered module against the payload's target and
// decodes its result rows.
func hhiResults(t *testing.T, payload map[string]any) []map[string]any {
	t.Helper()
	resultJSON, _ := runRegisteredModule(t, "host_header_injection", payload)
	parsed := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(resultJSON), &parsed); err != nil {
		t.Fatalf("result JSON invalid: %v", err)
	}
	var rows []map[string]any
	if raw := parsed["host_header_injection_results"]; string(raw) != "null" && len(raw) != 0 {
		if err := json.Unmarshal(raw, &rows); err != nil {
			t.Fatalf("results not a list: %s", resultJSON)
		}
	}
	return rows
}

// newHHIServer is the shared fixture: the root page links to /password-reset,
// whose response embeds a reset link built from the incoming request Host
// when embedHostInLink is set. The returned snapshot func yields every
// /password-reset request's "path|Host" seen so far.
func newHHIServer(t *testing.T, embedHostInLink bool) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `<html><body><a href="/password-reset">reset your password</a></body></html>`)
	})
	mux.HandleFunc("/password-reset", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path+"|"+r.Host)
		mu.Unlock()
		if embedHostInLink {
			fmt.Fprintf(w, `<html><body><p>We emailed you.</p><a href="http://%s/reset?token=abc123">Choose a new password</a></body></html>`, r.Host)
			return
		}
		fmt.Fprint(w, `<html><body><p>If the account exists, we sent an email.</p></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	snapshot := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
	return srv, snapshot
}

func TestHostHeaderInjection_HostOverrideConfirmed(t *testing.T) {
	srv, seen := newHHIServer(t, true)

	rows := hhiResults(t, map[string]any{"url": srv.URL})

	confirmed := 0
	for _, row := range rows {
		if row["status"] == "confirmed" && row["vector"] == "host" {
			confirmed++
			if !strings.Contains(fmt.Sprint(row["finding"]), "attacker-") {
				t.Fatalf("finding should mention the marker: %v", row)
			}
			if !strings.Contains(fmt.Sprint(row["url"]), "/password-reset") {
				t.Fatalf("confirmed row should point at /password-reset: %v", row)
			}
		}
	}
	if confirmed == 0 {
		t.Fatalf("expected a confirmed host-vector row, got: %v", rows)
	}

	for _, s := range seen() {
		if strings.HasPrefix(s, "/password-reset|attacker-") {
			return
		}
	}
	t.Fatalf("expected a probe overriding the Host header to the marker, saw: %v", seen())
}

func TestHostHeaderInjection_XForwardedHostVectorSent(t *testing.T) {
	var mu sync.Mutex
	var fwdHosts []string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/forgot">forgot password</a></body></html>`)
	})
	mux.HandleFunc("/forgot", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fwdHosts = append(fwdHosts, r.Header.Get("X-Forwarded-Host"))
		mu.Unlock()
		// Echo the forwarded host as plain text, not as a URL: bare
		// reflection must stay weak.
		fmt.Fprintf(w, `<html><body>forwarded: %s</body></html>`, r.Header.Get("X-Forwarded-Host"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	rows := hhiResults(t, map[string]any{"url": srv.URL})

	mu.Lock()
	sawMarker := false
	for _, fh := range fwdHosts {
		if strings.HasPrefix(fh, "attacker-") {
			sawMarker = true
		}
	}
	fwdSnapshot := append([]string(nil), fwdHosts...)
	mu.Unlock()
	if !sawMarker {
		t.Fatalf("expected an X-Forwarded-Host probe carrying the marker, saw: %v", fwdSnapshot)
	}
	for _, row := range rows {
		if row["status"] == "confirmed" {
			t.Fatalf("no URL-shaped marker on this server; confirmed row is wrong: %v", row)
		}
		if row["vector"] == "x_forwarded_host" && row["status"] != "inconclusive" {
			t.Fatalf("bare reflection must be inconclusive, got: %v", row)
		}
	}
}

func TestHostHeaderInjection_EmailFormCandidateConfirmed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>
<form method="POST" action="/register">
  <input type="email" name="email" placeholder="you@example.com">
  <input type="hidden" name="csrf" value="tok-1">
  <button type="submit">Invite</button>
</form></body></html>`)
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("csrf") != "tok-1" || r.Form.Get("email") == "" {
			http.Error(w, "missing fields", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `<html><body>Invitation sent, confirm at http://%s/invite/accept?c=9f</body></html>`, r.Host)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	rows := hhiResults(t, map[string]any{"url": srv.URL})

	found := false
	for _, row := range rows {
		if row["status"] == "confirmed" && strings.Contains(fmt.Sprint(row["url"]), "/register") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a confirmed row for the email-form candidate /register, got: %v", rows)
	}
}

func TestHostHeaderInjection_ControlHostIgnoredNoConfirmed(t *testing.T) {
	srv, _ := newHHIServer(t, false)

	rows := hhiResults(t, map[string]any{"url": srv.URL})

	for _, row := range rows {
		if row["status"] == "confirmed" {
			t.Fatalf("control server must produce no confirmed rows, got: %v", row)
		}
	}
}

func TestHostHeaderInjection_NoCandidatesInformational(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>plain page, no links</body></html>`)
	}))
	t.Cleanup(srv.Close)

	rows := hhiResults(t, map[string]any{"url": srv.URL})

	if len(rows) != 1 || rows[0]["status"] != "informational" {
		t.Fatalf("expected exactly one informational no-candidates row, got: %v", rows)
	}
}

func TestHostHeaderInjection_UnreachableTargetInconclusive(t *testing.T) {
	rows := hhiResults(t, map[string]any{"url": "http://127.0.0.1:1/"})

	if len(rows) != 1 || rows[0]["status"] != "inconclusive" {
		t.Fatalf("expected one inconclusive row for an unreachable target, got: %v", rows)
	}
}

func TestHostHeaderInjection_OOBHostMarkerUsed(t *testing.T) {
	srv, seen := newHHIServer(t, true)

	rows := hhiResults(t, map[string]any{"url": srv.URL, "oob_host": "oob.operator.example.net"})

	found := false
	for _, row := range rows {
		if row["status"] == "confirmed" && strings.Contains(fmt.Sprint(row["finding"]), "oob.operator.example.net") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a confirmed row naming the oob_host marker, got: %v", rows)
	}
	for _, s := range seen() {
		if strings.HasSuffix(s, "|oob.operator.example.net") {
			return
		}
	}
	t.Fatalf("expected the oob_host value on the wire as Host, saw: %v", seen())
}
