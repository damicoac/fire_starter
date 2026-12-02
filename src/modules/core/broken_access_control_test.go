package core

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// --- path mode (ex-BOLA) -----------------------------------------------------

func TestBrokenAccessControl_PathModeFindsExposedUserRecords(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			if req.URL.Path == "/api/users/999999999" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(bytes.NewBufferString(`{"error": "user not found"}`)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"id": 1, "username": "victim", "email": "victim@example.com", "role": "user", "data": "very_large_user_profile_information_exceeding_length_diff_threshold"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) == 0 {
		t.Fatal("Expected findings for exposed user records, got 0")
	}
	if result[0].Status != "vulnerable" {
		t.Fatalf("Expected vulnerable status, got %q", result[0].Status)
	}
	if result[0].Mode != "path" {
		t.Fatalf("Expected path mode finding, got %q", result[0].Mode)
	}
}

func TestBrokenAccessControl_PathModeLoginRedirectIgnored(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"error": "please login to continue"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Errorf("Expected login error response to be ignored, got vulnerable finding: %s", r.Detail)
		}
	}
}

func TestBrokenAccessControl_PathModeCanceledContext(t *testing.T) {
	module := NewBrokenAccessControl("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestBrokenAccessControl_PathModeInvalidURL(t *testing.T) {
	module := NewBrokenAccessControl("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestBrokenAccessControl_PathModeHTTPError(t *testing.T) {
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

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	// With no 200 responses at all the module must not stay silent: it emits
	// exactly one inconclusive summary row instead of findings.
	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 inconclusive summary row on uniform 500s, got %d results: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive status, got %q", result[0].Status)
	}
}

func TestBrokenAccessControl_PathModeLoginWallGateWithValidBaseline(t *testing.T) {
	// A valid baseline (sentinel ID 404s with a non-empty body) followed by
	// login-wall responses on every object ID: the login-wall gate must
	// suppress the length-only judge, so no vulnerable finding appears.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			if req.URL.Path == "/api/users/999999999" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(bytes.NewBufferString(`{"error": "user not found"}`)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`<html><body>You must log in to view user records. <form><input type="password" name="pass"></form></body></html>`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Fatalf("login-wall responses must not be flagged as broken access control, got: %s", r.Detail)
		}
	}
	// After probes ran with zero findings the run is inconclusive, not silent.
	if len(result) != 1 || result[0].Status != "inconclusive" {
		t.Fatalf("Expected exactly 1 inconclusive summary row, got %+v", result)
	}
}

// --- param mode (ex-IDOR) ----------------------------------------------------

func TestBrokenAccessControl_ParamModeIdenticalBodiesInconclusive(t *testing.T) {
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

	module := NewBrokenAccessControl("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Identical bodies for baseline and every mutated request must not
	// produce findings; after probing ran, the empty result set is
	// reported as exactly one inconclusive summary row.
	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 inconclusive summary row for identical-body responses, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive status, got %q", result[0].Status)
	}
}

func TestBrokenAccessControl_ParamModeIDKeyMutationFindsVulnerable(t *testing.T) {
	// user_id is a real ID-like parameter: mutating it to two different
	// values returns other users' records (both differ from the baseline),
	// so the normalized differential reproduces across mutated values and
	// the finding is confirmed.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			switch req.URL.Query().Get("user_id") {
			case "1":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(`{"id": 7, "username": "victim", "email": "victim@example.com", "phone": "555-0100", "address": "1 Secret Lane", "notes": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}`)),
					Header:     make(http.Header),
				}
			case "0":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(`{"id": 8, "username": "other", "email": "other@example.com", "phone": "555-0199", "address": "9 Other Lane", "notes": "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"}`)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "welcome"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com/api/users?user_id=42")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Payloads 1 and 0 both reach foreign records (differential reproduced
	// with a different mutated value); every other payload matches baseline.
	if len(result) != 2 {
		t.Fatalf("Expected exactly 2 findings, got %d: %+v", len(result), result)
	}
	for _, r := range result {
		if r.Status != "vulnerable" {
			t.Fatalf("Expected vulnerable status, got %q", r.Status)
		}
		if r.Mode != "param" {
			t.Fatalf("Expected param mode finding, got %q", r.Mode)
		}
	}
}

func TestBrokenAccessControl_ParamModeCanceledContext(t *testing.T) {
	module := NewBrokenAccessControl("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestBrokenAccessControl_ParamModeInvalidURL(t *testing.T) {
	module := NewBrokenAccessControl("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestBrokenAccessControl_ParamModeHTTPError(t *testing.T) {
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

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	// With no 200 responses at all the module must not stay silent: it emits
	// exactly one inconclusive summary row instead of findings.
	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 inconclusive summary row on uniform 500s, got %d results: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive status, got %q", result[0].Status)
	}
}

func TestBrokenAccessControl_ParamModePreservesOtherQueryParams(t *testing.T) {
	// With query ?page=2&limit=20&id=42 only the ID-like key may be mutated;
	// pagination/filter context must survive, and the differential must fire
	// via the id mutation alone.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			q := req.URL.Query()
			if q.Get("page") != "2" || q.Get("limit") != "20" {
				t.Errorf("non-ID query params must be preserved, got %q", req.URL.RawQuery)
			}
			switch q.Get("id") {
			case "42":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(`{"id": 42, "username": "self", "email": "me@example.com"}`)),
					Header:     make(http.Header),
				}
			case "1":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(`{"id": 7, "username": "victim", "email": "victim@example.com", "phone": "555-0100", "address": "1 Secret Lane", "notes": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}`)),
					Header:     make(http.Header),
				}
			case "0":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(`{"id": 8, "username": "other", "email": "other@example.com", "phone": "555-0199", "address": "9 Other Lane", "notes": "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"}`)),
					Header:     make(http.Header),
				}
			default:
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(`{"id": 42, "username": "self", "email": "me@example.com"}`)),
					Header:     make(http.Header),
				}
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com/api/list?page=2&limit=20&id=42")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Mutating id to 1 and 0 both reach foreign records, and the differential
	// reproduces on a second request with a different mutated value for each.
	if len(result) != 2 {
		t.Fatalf("Expected exactly 2 findings via id mutation, got %d: %+v", len(result), result)
	}
	for _, r := range result {
		if r.Status != "vulnerable" {
			t.Fatalf("Expected vulnerable status, got %q", r.Status)
		}
		if !strings.Contains(r.Detail, "limit=20") || !strings.Contains(r.Detail, "page=2") || !strings.Contains(r.Detail, "id=") {
			t.Fatalf("Expected finding URL to carry mutated id with preserved params, got %q", r.Detail)
		}
	}
}

// --- function mode (ex-BFLA) -------------------------------------------------

func TestBrokenAccessControl_FunctionModeFindsExposedAdminEndpoint(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			if req.URL.Path == "/nonexistent_admin_path_12345" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(bytes.NewBufferString(`404 not found`)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"admin_panel": "users", "config": "secret_key_12345_long_content_exceeding_500_bytes_threshold_abcdefghijklmnopqrstuvwxyz0123456789"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) == 0 {
		t.Fatal("Expected finding for exposed admin endpoint, got 0")
	}
	if result[0].Status != "vulnerable" {
		t.Fatalf("Expected vulnerable status, got %q", result[0].Status)
	}
	if result[0].Mode != "function" {
		t.Fatalf("Expected function mode finding, got %q", result[0].Mode)
	}
}

func TestBrokenAccessControl_FunctionModeLoginRedirectIgnored(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`<html><body>Please login with your username and password to authenticate.</body></html>`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Errorf("Expected login redirect to be ignored, got vulnerable finding: %s", r.Detail)
		}
	}
}

func TestBrokenAccessControl_FunctionModeGenericPathRequiresAdminMarkers(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			if req.URL.Path == "/nonexistent_admin_path_12345" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(bytes.NewBufferString(`404 not found`)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`<html><body>Welcome to our marketing page with lots of content to exceed the length threshold aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</body></html>`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, r := range result {
		if r.Status == "vulnerable" && (strings.HasSuffix(r.Detail, "/config") || strings.HasSuffix(r.Detail, "/manage")) {
			t.Errorf("Expected non-admin content on generic paths to be ignored, got vulnerable finding: %s", r.Detail)
		}
	}
}

// /admin, /api/admin and /administrator are admin-slug guesses too: a
// marketing-style page without administrative content markers must not be
// flagged, even with a large length differential and reproduction.
func TestBrokenAccessControl_FunctionModeAdminSlugMarketingPageIgnored(t *testing.T) {
	marketing := `<html><body><h1>Welcome to Acme Corp</h1><p>` +
		strings.Repeat("Learn more about our products and services. ", 30) +
		`</p></body></html>`
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			if req.URL.Path == "/nonexistent_admin_path_12345" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(bytes.NewBufferString(`404 not found`)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(marketing)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Errorf("marketing page on admin slugs must not yield a vulnerable finding: %s", r.Detail)
		}
	}
}

// A single qualifying response is not enough: the finding condition must
// reproduce on a second request.
func TestBrokenAccessControl_FunctionModeNoFindingWithoutReproduction(t *testing.T) {
	adminBody := `{"admin_panel": "users", "config": "secret_key_12345_long_content_exceeding_500_bytes_threshold_abcdefghijklmnopqrstuvwxyz0123456789"}`
	var mu sync.Mutex
	perPath := map[string]int{}
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			if req.URL.Path == "/nonexistent_admin_path_12345" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(bytes.NewBufferString(`404 not found`)),
					Header:     make(http.Header),
				}
			}
			mu.Lock()
			perPath[req.URL.Path]++
			call := perPath[req.URL.Path]
			mu.Unlock()
			// Answer the first probe of each path with the admin page, the
			// reproduction request with a flat 200 (condition gone).
			if call == 1 {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewBufferString(adminBody)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`404 page not found body padded to be similar in length`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewBrokenAccessControl("http://example.com")
	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Errorf("finding must reproduce on a second request, got vulnerable: %s", r.Detail)
		}
	}
}

func TestBrokenAccessControl_FunctionModeCanceledContext(t *testing.T) {
	module := NewBrokenAccessControl("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestBrokenAccessControl_FunctionModeInvalidURL(t *testing.T) {
	module := NewBrokenAccessControl("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestBrokenAccessControl_FunctionModeHTTPError(t *testing.T) {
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

	module := NewBrokenAccessControl("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	// With no 200 responses at all the module must not stay silent: it emits
	// exactly one inconclusive summary row instead of findings.
	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 inconclusive summary row on uniform 500s, got %d results: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive status, got %q", result[0].Status)
	}
}
