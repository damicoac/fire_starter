package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestPasswordSpraying_Execute(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 0 {
		t.Errorf("Expected 0 results for identical failed-login responses, got %d: %+v", len(result), result)
	}
}

func TestPasswordSpraying_Execute_SuccessfulLogin(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			reqBody := ""
			if req.Body != nil {
				body, _ := io.ReadAll(req.Body)
				reqBody = string(body)
			}
			if u, p := sprayFormUserPass(reqBody); u == "admin" && p == "Password1!" {
				hdr.Set("Set-Cookie", "session=abc123")
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(strings.Repeat("welcome to the admin dashboard. ", 40))),
					Header:     hdr,
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString("invalid credentials")),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")

	ctx := context.Background()
	results, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("Expected exactly 1 vulnerable result for successful login, got %d: %+v", len(results), results)
	}
	if results[0].Status != "vulnerable" {
		t.Errorf("Expected vulnerable status, got %q", results[0].Status)
	}
	if !strings.Contains(results[0].Detail, "admin") {
		t.Errorf("Expected detail to name the successful username, got %q", results[0].Detail)
	}
}

func TestPasswordSpraying_Execute_RedirectSuccess(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			reqBody := ""
			if req.Body != nil {
				body, _ := io.ReadAll(req.Body)
				reqBody = string(body)
			}
			if u, p := sprayFormUserPass(reqBody); u == "admin" && p == "Password1!" {
				hdr.Set("Location", "/dashboard")
				return &http.Response{
					StatusCode: http.StatusFound,
					Body:       io.NopCloser(bytes.NewBufferString("")),
					Header:     hdr,
				}
			}
			hdr.Set("Location", "/login")
			return &http.Response{
				StatusCode: http.StatusFound,
				Body:       io.NopCloser(bytes.NewBufferString("")),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")

	ctx := context.Background()
	results, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Redirect to /dashboard differs from the baseline's /login redirect → success;
	// identical /login redirects must not be judged as successful logins.
	if len(results) != 1 {
		t.Fatalf("Expected exactly 1 vulnerable result for divergent redirect, got %d: %+v", len(results), results)
	}
	if results[0].Status != "vulnerable" {
		t.Errorf("Expected vulnerable status, got %q", results[0].Status)
	}
}

// A success redirect to "/login/" must compare equal to the baseline's
// failed-login "/login" redirect (normalized paths), so no finding is emitted.
func TestPasswordSpraying_Execute_RedirectTrailingSlashNotSuccess(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			reqBody := ""
			if req.Body != nil {
				body, _ := io.ReadAll(req.Body)
				reqBody = string(body)
			}
			if u, p := sprayFormUserPass(reqBody); u == "admin" && p == "Password1!" {
				hdr.Set("Location", "/login/")
				return &http.Response{
					StatusCode: http.StatusFound,
					Body:       io.NopCloser(bytes.NewBufferString("")),
					Header:     hdr,
				}
			}
			hdr.Set("Location", "/login")
			return &http.Response{
				StatusCode: http.StatusFound,
				Body:       io.NopCloser(bytes.NewBufferString("")),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")
	results, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(results) != 0 {
		t.Fatalf("Expected 0 results when success redirect resolves to the same failed-login path, got %d: %+v", len(results), results)
	}
}

// The bare word "attempt" on a genuine success page must not trigger the
// lockout abort; only co-occurrence with lockout/throttle markers counts.
func TestPasswordSpraying_Execute_AttemptWordAloneDoesNotAbort(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			reqBody := ""
			if req.Body != nil {
				body, _ := io.ReadAll(req.Body)
				reqBody = string(body)
			}
			if u, p := sprayFormUserPass(reqBody); u == "admin" && p == "Password1!" {
				hdr.Set("Set-Cookie", "session=abc123")
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString("<html>Welcome admin, your login attempt was successful. Dashboard loads here with plenty of extra content to differ from the failure page.</html>")),
					Header:     hdr,
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString("invalid credentials, please retry")),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")
	results, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(results) != 1 || results[0].Status != "vulnerable" {
		t.Fatalf("Expected exactly 1 vulnerable result for genuine success containing the word 'attempt', got: %+v", results)
	}
}

func TestPasswordSpraying_Execute_LockoutAborts(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			reqBody := ""
			if req.Body != nil {
				body, _ := io.ReadAll(req.Body)
				reqBody = string(body)
			}
			if u, p := sprayFormUserPass(reqBody); u == "admin" && p == "Password1!" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString("Your account has been temporarily locked due to too many failed attempts")),
					Header:     hdr,
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString("invalid credentials")),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")

	ctx := context.Background()
	results, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, r := range results {
		if r.Status == "vulnerable" {
			t.Errorf("Lockout page must never be judged a successful login: %+v", r)
		}
	}
	foundInconclusive := false
	for _, r := range results {
		if r.Status == "inconclusive" {
			foundInconclusive = true
		}
	}
	if !foundInconclusive {
		t.Errorf("Expected an inconclusive lockout result, got %+v", results)
	}
}

// An HTTP 429 anywhere is an active rate limiter: it must abort the spray
// and yield an inconclusive lockout row, never a finding.
func TestPasswordSpraying_Execute_429IsLockout(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			body, _ := io.ReadAll(req.Body)
			if strings.Contains(string(body), "invalid_user_12345") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString("invalid credentials")),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Body:       io.NopCloser(bytes.NewBufferString("")),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")
	results, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	for _, r := range results {
		if r.Status == "vulnerable" {
			t.Errorf("429 responses must never be judged successful logins: %+v", r)
		}
	}
	foundInconclusive := false
	for _, r := range results {
		if r.Status == "inconclusive" {
			foundInconclusive = true
		}
	}
	if !foundInconclusive {
		t.Errorf("Expected an inconclusive lockout result, got %+v", results)
	}
}

// A failure page that echoes the submitted username (so its body differs
// strongly from the baseline) but sets only a cookie name the baseline also
// set is NOT a successful login: the cookie-name differential suppresses it.
func TestPasswordSpraying_Execute_EchoedUsernameErrorPageNotSuccess(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			hdr.Set("Set-Cookie", "tracking=1")
			body, _ := io.ReadAll(req.Body)
			reqBody := string(body)
			if strings.Contains(reqBody, "invalid_user_12345") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString("please try again")),
					Header:     hdr,
				}
			}
			username, _ := sprayFormUserPass(reqBody)
			echo := "Account lookup for user " + username + ": no matching directory entry. " +
				strings.Repeat("The profile page, recovery options and preferences are listed below. ", 30)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(echo)),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")
	results, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("Echoed-username failure page with no new cookie name must not be a finding, got %+v", results)
	}
}

func TestPasswordSpraying__Execute_CanceledContext(t *testing.T) {
	module := NewPasswordSpraying("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestPasswordSpraying__Execute_InvalidURL(t *testing.T) {
	module := NewPasswordSpraying("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestPasswordSpraying__Execute_HTTPError(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(bytes.NewBufferString(`{"error": "internal server error"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewPasswordSpraying("http://example.com")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

// TestSprayLocationIndicatesLockout_TokenMatching pins exact-token lockout
// detection: substring look-alikes (/blocked, /moderate) must not abort.
func TestSprayLocationIndicatesLockout_TokenMatching(t *testing.T) {
	for _, loc := range []string{"/account/locked", "https://sso.example.com/rate/limited", "/auth/throttle"} {
		if !sprayLocationIndicatesLockout(loc) {
			t.Errorf("sprayLocationIndicatesLockout(%q) = false, want true", loc)
		}
	}
	for _, loc := range []string{"/blocked", "/moderate", "/dashboard"} {
		if sprayLocationIndicatesLockout(loc) {
			t.Errorf("sprayLocationIndicatesLockout(%q) = true, want false", loc)
		}
	}
}

// sprayNewModule builds a module with payload-supplied lists through the
// registered factory, exercising the same payload parsing path the agent uses.
func sprayNewModule(t *testing.T, payload map[string]any) *PasswordSpraying {
	t.Helper()
	factory, ok := GetModuleFactory("password_spraying")
	if !ok {
		t.Fatalf("password_spraying is not registered")
	}
	module, err := factory(payload, func(string) {})
	if err != nil {
		t.Fatalf("factory failed: %v", err)
	}
	mod, ok := module.GetUnderlying().(*PasswordSpraying)
	if !ok {
		t.Fatalf("expected *PasswordSpraying, got %T", module.GetUnderlying())
	}
	return mod
}

// A payload-supplied username+password pair that the planted login accepts
// must yield exactly one vulnerable row naming the supplied pair.
func TestPasswordSpraying_Execute_CustomListSuppliedPair(t *testing.T) {
	// The planted login accepts exactly svcacct / Sup3rSecret9! (form-decoded).
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			reqBody := ""
			if req.Body != nil {
				body, _ := io.ReadAll(req.Body)
				reqBody = string(body)
			}
			if u, p := sprayFormUserPass(reqBody); u == "svcacct" && p == "Sup3rSecret9!" {
				hdr.Set("Set-Cookie", "session=abc123")
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(strings.Repeat("welcome to the ops dashboard. ", 40))),
					Header:     hdr,
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString("invalid credentials")),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := sprayNewModule(t, map[string]any{
		"url":       "http://example.com",
		"usernames": []any{"svcacct", "opsbot"},
		"passwords": []string{"Sup3rSecret9!"},
	})

	results, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("Expected exactly 1 vulnerable result for the supplied pair, got %d: %+v", len(results), results)
	}
	if results[0].Status != "vulnerable" {
		t.Errorf("Expected vulnerable status, got %q", results[0].Status)
	}
	for _, want := range []string{"svcacct", "Sup3rSecret9!"} {
		if !strings.Contains(results[0].Detail, want) {
			t.Errorf("Expected detail to name supplied %q, got %q", want, results[0].Detail)
		}
	}
}

// Lists over the caps must be truncated: at most 50 usernames and 20
// passwords are sprayed (the cross product), and nothing beyond the caps.
func TestPasswordSpraying_Execute_ListTruncation(t *testing.T) {
	var mu sync.Mutex
	seenUsernames := map[string]bool{}
	seenPasswords := map[string]bool{}
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			hdr := make(http.Header)
			reqBody := ""
			if req.Body != nil {
				body, _ := io.ReadAll(req.Body)
				reqBody = string(body)
			}
			if u, p := sprayFormUserPass(reqBody); u == "invalid_user_12345" && p == "invalid_password_12345" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString("invalid credentials")),
					Header:     hdr,
				}
			}
			for _, kv := range strings.Split(reqBody, "&") {
				parts := strings.SplitN(kv, "=", 2)
				if len(parts) != 2 {
					continue
				}
				mu.Lock()
				switch parts[0] {
				case "username":
					seenUsernames[parts[1]] = true
				case "password":
					seenPasswords[parts[1]] = true
				}
				mu.Unlock()
			}
			hdr.Set("Set-Cookie", "session=abc123")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(strings.Repeat("welcome to the dashboard. ", 40))),
				Header:     hdr,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	// 51 usernames (one over the cap) and 21 passwords (one over the cap),
	// supplied as comma-strings to also pin that parsing shape.
	usernames := make([]string, 51)
	for i := range usernames {
		usernames[i] = fmt.Sprintf("user%02d", i)
	}
	passwords := make([]string, 21)
	for i := range passwords {
		passwords[i] = fmt.Sprintf("pw%02d", i)
	}

	module := sprayNewModule(t, map[string]any{
		"url":       "http://example.com",
		"usernames": strings.Join(usernames, ","),
		"passwords": strings.Join(passwords, ","),
	})

	results, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Every truncated pair succeeds against the mock, so one vulnerable row
	// per attempted pair: exactly 50 × 20.
	if len(results) != 50*20 {
		t.Fatalf("Expected %d vulnerable rows after truncation, got %d", 50*20, len(results))
	}
	if len(seenUsernames) != 50 {
		t.Errorf("Expected 50 distinct usernames attempted, got %d", len(seenUsernames))
	}
	if len(seenPasswords) != 20 {
		t.Errorf("Expected 20 distinct passwords attempted, got %d", len(seenPasswords))
	}
	if seenUsernames["user50"] {
		t.Errorf("Username beyond the cap (user50) was attempted")
	}
	if seenPasswords["pw20"] {
		t.Errorf("Password beyond the cap (pw20) was attempted")
	}
	for _, r := range results {
		if !strings.Contains(r.Detail, " / ") {
			t.Errorf("Expected detail to name username / password, got %q", r.Detail)
		}
	}
}

// sprayFormUserPass decodes an application/x-www-form-urlencoded request
// body into its username and password fields.
func sprayFormUserPass(body string) (string, string) {
	form, err := url.ParseQuery(body)
	if err != nil {
		return "", ""
	}
	return form.Get("username"), form.Get("password")
}
