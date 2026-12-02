package core

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// runUserEnumeration builds the registered user_enumeration module through
// the factory exactly the way the real executor does and returns its rows
// and recorded PoCs.
func runUserEnumeration(t *testing.T, payload map[string]any) ([]UserEnumerationResult, []ProofOfConcept) {
	t.Helper()
	factory, ok := GetModuleFactory("user_enumeration")
	if !ok {
		t.Fatal("user_enumeration is not registered")
	}
	module, err := factory(payload, func(string) {})
	if err != nil {
		t.Fatalf("factory(user_enumeration) failed: %v", err)
	}
	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute(user_enumeration) failed: %v", err)
	}
	rows, ok := result.([]UserEnumerationResult)
	if !ok {
		t.Fatalf("unexpected result type %T", result)
	}
	var pocs []ProofOfConcept
	if provider, ok := module.GetUnderlying().(PoCProvider); ok {
		pocs = provider.GetPoCs()
	}
	return rows, pocs
}

func findUserEnumerationRow(rows []UserEnumerationResult, username string) *UserEnumerationResult {
	for i := range rows {
		if rows[i].Username == username {
			return &rows[i]
		}
	}
	return nil
}

// loginEnumServer builds a target whose root page plants a login form
// posting to /login, with a handler the test customizes.
func loginEnumServer(t *testing.T, login func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><form action="/login" method="POST">`+
			`<input type="hidden" name="csrf" value="tok123">`+
			`<input type="text" name="username">`+
			`<input type="password" name="password">`+
			`<input type="submit" value="go"></form></body></html>`)
	})
	mux.HandleFunc("/login", login)
	return httptest.NewServer(mux)
}

// TestUserEnumeration_DistinctAdminResponse confirms that a server whose
// login failure page differs for username "admin" is flagged confirmed,
// while uniform-failure control usernames produce no confirmed rows.
func TestUserEnumeration_DistinctAdminResponse(t *testing.T) {
	srv := loginEnumServer(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.FormValue("username") == "admin" {
			// Response differs on status, body and length for admin.
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><body>account suspended: admin area</body></html>")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "<html><body>invalid credentials</body></html>")
	})
	t.Cleanup(srv.Close)

	rows, pocs := runUserEnumeration(t, map[string]any{"url": srv.URL, "usernames": []string{"admin", "root", "info"}})

	adminRow := findUserEnumerationRow(rows, "admin")
	if adminRow == nil {
		t.Fatalf("expected a confirmed row for admin, got: %+v", rows)
	}
	if adminRow.Status != "vulnerable" {
		t.Fatalf("expected vulnerable status for admin, got: %q", adminRow.Status)
	}
	if adminRow.Dimensions == "" {
		t.Fatal("expected the divergence dimension to be named in the confirmed row")
	}
	if !strings.Contains(adminRow.Dimensions, "status_code") {
		t.Fatalf("expected status_code dimension (admin handler differs on status), got: %q", adminRow.Dimensions)
	}
	if !strings.Contains(adminRow.Detail, "evidence:confirmed") {
		t.Fatalf("expected evidence tier in detail, got: %q", adminRow.Detail)
	}

	// The uniform handler answers the control username (and root/info) with
	// the same body, status and bucket: no further confirmed rows.
	for _, username := range []string{"root", "info"} {
		if row := findUserEnumerationRow(rows, username); row != nil {
			t.Fatalf("uniform username %q must not be confirmed, got: %+v", username, row)
		}
	}
	if len(pocs) != 1 {
		t.Fatalf("expected exactly one PoC (the diverging admin POST), got %d", len(pocs))
	}
	if !strings.Contains(pocs[0].Request, "username=admin") {
		t.Fatalf("expected the admin POST transcript in the PoC, got: %q", pocs[0].Request)
	}
}

// TestUserEnumeration_UniformHandlerSecure pins that a login handler whose
// response is identical for every username produces no confirmed rows and a
// single negative summary.
func TestUserEnumeration_UniformHandlerSecure(t *testing.T) {
	srv := loginEnumServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "<html><body>invalid credentials</body></html>")
	})
	t.Cleanup(srv.Close)

	rows, pocs := runUserEnumeration(t, map[string]any{"url": srv.URL})

	for _, row := range rows {
		if row.Status == "vulnerable" || row.Dimensions != "" {
			t.Fatalf("uniform handler must yield no confirmed rows, got: %+v", rows)
		}
		if row.Username != "" {
			t.Fatalf("uniform handler must not row individual usernames, got: %+v", row)
		}
	}
	if len(rows) != 1 || rows[0].Status != "secure" {
		t.Fatalf("expected one secure summary row, got: %+v", rows)
	}
	if len(pocs) != 0 {
		t.Fatalf("uniform handler must record no PoCs, got %d", len(pocs))
	}
}

// TestUserEnumeration_NoFormFound pins the no-candidates informational row.
func TestUserEnumeration_NoFormFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>no forms here</body></html>`)
	}))
	t.Cleanup(srv.Close)

	rows, pocs := runUserEnumeration(t, map[string]any{"url": srv.URL})

	if len(rows) != 1 || rows[0].Status != "informational" {
		t.Fatalf("expected a single informational no-candidates row, got: %+v", rows)
	}
	if !strings.Contains(rows[0].Detail, "No login or forgot-password form found") {
		t.Fatalf("unexpected no-candidates detail: %q", rows[0].Detail)
	}
	if len(pocs) != 0 {
		t.Fatalf("no-candidates run must record no PoCs, got %d", len(pocs))
	}
}

// TestUserEnumeration_RateLimitGuard pins the 429 lockout convention: once
// the endpoint answers 429, probing stops and an inconclusive row reports it.
func TestUserEnumeration_RateLimitGuard(t *testing.T) {
	calls := 0
	srv := loginEnumServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, "too many requests")
	})
	t.Cleanup(srv.Close)

	rows, pocs := runUserEnumeration(t, map[string]any{"url": srv.URL})

	for _, row := range rows {
		if row.Status == "vulnerable" {
			t.Fatalf("429 run must not confirm any username, got: %+v", rows)
		}
	}
	lockout := false
	for _, row := range rows {
		if row.Status == "inconclusive" && strings.Contains(row.Detail, "429") {
			lockout = true
		}
	}
	if !lockout {
		t.Fatalf("expected an inconclusive lockout row naming 429, got: %+v", rows)
	}
	// Guard must stop probing well before all 7 fallback usernames x 4 posts.
	if calls > 4*7+2 {
		t.Fatalf("rate-limit guard did not stop probing promptly: %d login calls", calls)
	}
	if len(pocs) != 0 {
		t.Fatalf("lockout run must record no PoCs, got %d", len(pocs))
	}
}

// TestUserEnumeration_UsernameParamEmailAlsoPosted pins that the
// email-shaped fallback candidate reaches the form action too: a server
// keying on the email parameter still shows the enumeration divergence.
func TestUserEnumeration_UsernameParamEmailAlsoPosted(t *testing.T) {
	var srv *httptest.Server
	srv = loginEnumServer(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if strings.HasSuffix(r.FormValue("email"), "@"+mustHost(t, srv.URL)) {
			fmt.Fprint(w, "<html><body>welcome back</body></html>")
			return
		}
		fmt.Fprint(w, "<html><body>invalid credentials</body></html>")
	})
	t.Cleanup(srv.Close)

	// The fallback list appends info@<host>; the info@ row must confirm.
	rows, _ := runUserEnumeration(t, map[string]any{"url": srv.URL})
	if row := findUserEnumerationRow(rows, "info@"+mustHost(t, srv.URL)); row == nil || row.Status != "vulnerable" {
		t.Fatalf("expected confirmed email-shaped row, got: %+v", rows)
	}
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	host := strings.TrimPrefix(raw, "http://")
	host = strings.TrimPrefix(host, "https://")
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	return host
}
