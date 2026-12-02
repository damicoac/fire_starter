package core

// Merged test file for response_posture_analysis. Every PASSIVE test case
// from the former security-headers, token-entropy and component-version
// analyzer test files survives here (renamed symbols only); cases exercising
// the component-version analyzer's ACTIVE path probing (/package.json,
// /README.md, /.env GETs with content-signature gating) do NOT migrate —
// that behavior moved to exposed_file_probing.
//
// Because the merged module reports header, fingerprint and cookie findings
// from ONE baseline response, legacy "exactly one row overall" count
// assertions are re-scoped to the corresponding family's rows; the family
// semantics and statuses are unchanged.

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// --- security_headers tests ---

func TestResponsePosture_Execute_MissingHeadersInformational(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			h := make(http.Header)
			h.Set("Content-Type", "text/html")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     h,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// The header family must report the missing hardening headers as one
	// informational row with the exact legacy detail string.
	found := false
	for _, r := range result {
		if r.Status == "informational" && r.Detail == "Missing headers: Content-Security-Policy, X-Frame-Options (Clickjacking)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Expected informational missing-headers finding, got: %+v", result)
	}
}

func TestResponsePosture_Execute_CanceledContext(t *testing.T) {
	module := NewResponsePostureAnalysis("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _ = module.Execute(ctx)
}

func TestResponsePosture_Execute_CompliantHeadersSecure(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			h := make(http.Header)
			h.Set("Content-Security-Policy", "default-src 'self'")
			h.Set("Strict-Transport-Security", "max-age=31536000")
			h.Set("X-Frame-Options", "DENY")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     h,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com")
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	found := false
	for _, r := range res {
		if r.Status != "secure" && r.Status != "inconclusive" {
			t.Fatalf("Unexpected non-summary row for compliant headers: %+v", r)
		}
		if r.Status == "secure" && r.Detail == "All checked security headers present" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Expected secure header summary, got %d results", len(res))
	}
}

func TestResponsePosture_Execute_Twice_IdenticalResults(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			h := make(http.Header)
			h.Set("Content-Type", "text/html")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`<html>hello</html>`)),
				Header:     h,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com")
	ctx := context.Background()

	first, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("First Execute failed: %v", err)
	}
	second, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Second Execute failed: %v", err)
	}

	if len(first) == 0 {
		t.Fatalf("Expected findings on first run, got none")
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Repeat scan dropped results (per-run dedup broken): first=%+v second=%+v", first, second)
	}
}

// After a finding-bearing run against a non-compliant server, a repeat run
// against a compliant server must still emit its secure summary row.
func TestResponsePosture_Execute_CompliantAfterFindings(t *testing.T) {
	missing := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			h := make(http.Header)
			h.Set("Content-Type", "text/html")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`<html>hello</html>`)),
				Header:     h,
			}
		},
	}
	cleanupMissing := SetMockTransport(missing)
	defer cleanupMissing()

	module := NewResponsePostureAnalysis("http://example.com")
	ctx := context.Background()

	first, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("First Execute failed: %v", err)
	}
	foundMissing := false
	for _, r := range first {
		if r.Status == "informational" && strings.HasPrefix(r.Detail, "Missing headers:") {
			foundMissing = true
		}
	}
	if !foundMissing {
		t.Fatalf("Expected findings on first run, got none: %+v", first)
	}

	// The module client captured the transport at construction, so rebind it
	// directly for the second run against the compliant server.
	compliant := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			h := make(http.Header)
			h.Set("Content-Security-Policy", "default-src 'self'")
			h.Set("Strict-Transport-Security", "max-age=31536000")
			h.Set("X-Frame-Options", "DENY")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     h,
			}
		},
	}
	module.Client.Transport = compliant

	second, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Second Execute failed: %v", err)
	}
	foundSecure := false
	for _, r := range second {
		if r.Status == "informational" || strings.HasPrefix(r.Detail, "Missing headers:") {
			t.Fatalf("Header-gap finding leaked into compliant second run: %+v", r)
		}
		if r.Status == "secure" && r.Detail == "All checked security headers present" {
			foundSecure = true
		}
	}
	if !foundSecure {
		t.Fatalf("Expected secure summary on compliant second run, got: %+v", second)
	}
}

func TestResponsePosture_Execute_404(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(bytes.NewBufferString(`Not Found`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com/dump.sql")
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	if len(res) != 1 {
		t.Fatalf("Expected one summary for non-2xx endpoint, got %d", len(res))
	}
	if res[0].Status != "inconclusive" || !strings.Contains(res[0].Detail, "404") {
		t.Fatalf("Expected inconclusive non-2xx summary, got: %+v", res[0])
	}
}

func TestResponsePosture_Execute_ProbeError(t *testing.T) {
	custom := &customTransport{
		roundTrip: func(req *http.Request) (*http.Response, error) {
			return nil, context.DeadlineExceeded
		},
	}
	restore := SetDefaultTransport(custom)
	defer restore()

	module := NewResponsePostureAnalysis("http://example.com")
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	if len(res) != 1 {
		t.Fatalf("Expected one inconclusive summary for probe failure, got %d", len(res))
	}
	if res[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive status, got: %+v", res[0])
	}
}

func TestResponsePosture_Execute_JSON_NoHeaderGaps(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			h := make(http.Header)
			h.Set("Content-Type", "application/json")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     h,
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com/api/v1")
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	// CSP is only judged on HTML responses and HSTS only on https origins,
	// so a JSON API over plain http must produce no header-gap findings at
	// all — just the secure header summary plus the cookie-family summary.
	if len(res) != 2 {
		t.Fatalf("Expected exactly header summary + cookie summary for JSON API, got %d: %+v", len(res), res)
	}
	if res[0].Status != "secure" || res[0].Detail != "All checked security headers present" {
		t.Fatalf("Expected secure header summary for JSON API, got: %+v", res[0])
	}
	for _, r := range res {
		for _, header := range []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options"} {
			if strings.Contains(r.Detail, header) {
				t.Fatalf("Did not expect %s finding for JSON API, but got: %s", header, r.Detail)
			}
		}
	}
}

// --- token_entropy tests ---

func TestCalcEntropy(t *testing.T) {
	cases := []struct {
		input string
		want  float64
	}{
		{"aaaa", 0},
		{"abcd", 2},
		{"abcdefgh", 3},
		{"", 0},
	}
	for _, c := range cases {
		got := calcEntropy(c.input)
		if math.Abs(got-c.want) > 0.0001 {
			t.Errorf("calcEntropy(%q) = %f, want %f", c.input, got, c.want)
		}
	}
}

func TestCalcEntropy_MultiByteRunes(t *testing.T) {
	// Two distinct runes, each appearing once: entropy must be 1 (rune
	// counting), not skewed by byte lengths.
	got := calcEntropy("é")
	if math.Abs(got-0) > 0.0001 {
		t.Errorf("calcEntropy of single rune = %f, want 0", got)
	}
	got = calcEntropy("éééß")
	// 4 runes: é x3, ß x1 → -(0.75*log2(0.75) + 0.25*log2(0.25)) ≈ 0.811
	want := -(0.75*math.Log2(0.75) + 0.25*math.Log2(0.25))
	if math.Abs(got-want) > 0.0001 {
		t.Errorf("calcEntropy(\"éééß\") = %f, want %f", got, want)
	}
}

func cookieTransport(cookies ...string) *MockTransport {
	return &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     http.Header{"Set-Cookie": cookies},
			}
		},
	}
}

func TestResponsePosture_Execute_LowEntropySessionCookie(t *testing.T) {
	cleanup := SetMockTransport(cookieTransport("sessionid=1000000000000000; Path=/"))
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com")
	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	found := 0
	for _, r := range result {
		if r.Status == "vulnerable" && strings.HasPrefix(r.Detail, "Cookie ") {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("expected exactly 1 vulnerable low-entropy cookie row, got %d: %+v", found, result)
	}
}

func TestResponsePosture_Execute_BenignCookiesSecure(t *testing.T) {
	// consent cookie: not session-like; sessionid: high entropy. No finding.
	cleanup := SetMockTransport(cookieTransport(
		"consent=1; Path=/",
		"medium=somevalue; Path=/",
		"sessionid=aB3x9K2mQ7zR5tV8wY1cE4nJ6hL0pG2sD; Path=/",
	))
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com")
	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	found := false
	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Errorf("unexpected vulnerable row for benign cookies: %+v", r)
		}
		if r.Status == "secure" && r.Detail == "3 cookies observed; no low-entropy session cookies detected" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected secure cookie summary row, got: %+v", result)
	}
}

func TestResponsePosture_Execute_NoCookiesInconclusive(t *testing.T) {
	cleanup := SetMockTransport(cookieTransport())
	defer cleanup()

	module := NewResponsePostureAnalysis("http://example.com")
	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	found := false
	for _, r := range result {
		if r.Status == "inconclusive" && r.Detail == "No cookies observed in response; token entropy not assessable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected inconclusive no-cookies row, got %d: %+v", len(result), result)
	}
}

func TestResponsePosture_Execute_CanceledContextEntropy(t *testing.T) {
	module := NewResponsePostureAnalysis("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestResponsePosture_Execute_InvalidURL(t *testing.T) {
	module := NewResponsePostureAnalysis("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestResponsePosture_Execute_HTTPError(t *testing.T) {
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

	module := NewResponsePostureAnalysis("http://example.com")
	ctx := context.Background()
	result, _ := module.Execute(ctx)
	if len(result) != 1 || result[0].Status != "inconclusive" {
		t.Errorf("expected inconclusive row on error response, got %+v", result)
	}
}

// --- component-version analyzer passive tests ---

func TestResponsePosture_Execute_FingerprintPassive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41")
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 5.8" /></head><body><script src="/js/jquery-1.12.4.min.js"></script></body></html>`))
	}))
	defer server.Close()

	analyzer := NewResponsePostureAnalysis(server.URL)
	results, err := analyzer.Execute(context.Background())
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if len(results) == 0 {
		t.Fatalf("Expected results, got 0")
	}

	foundServer := false
	foundPoweredBy := false
	foundAspNet := false
	foundGenerator := false
	foundScriptSource := false

	for _, res := range results {
		if res.Status == "inconclusive" && strings.Contains(res.Detail, "Found Server header: Apache/2.4.41") {
			foundServer = true
		}
		if res.Status == "inconclusive" && strings.Contains(res.Detail, "Found X-Powered-By header: PHP/7.4.3") {
			foundPoweredBy = true
		}
		if res.Status == "inconclusive" && strings.Contains(res.Detail, "Found X-AspNet-Version header: 4.0.30319") {
			foundAspNet = true
		}
		if res.Status == "inconclusive" && strings.Contains(res.Detail, "Found generator meta tag: WordPress 5.8") {
			foundGenerator = true
		}
		if res.Status == "inconclusive" && strings.Contains(res.Detail, "Found script source: /js/jquery-1.12.4.min.js") {
			foundScriptSource = true
		}
	}

	if !foundServer {
		t.Errorf("Expected to find Apache server version in headers (inconclusive)")
	}
	if !foundPoweredBy {
		t.Errorf("Expected to find X-Powered-By header (inconclusive)")
	}
	if !foundAspNet {
		t.Errorf("Expected to find X-AspNet-Version in headers (inconclusive)")
	}
	if !foundGenerator {
		t.Errorf("Expected to find generator meta tag (inconclusive)")
	}
	if !foundScriptSource {
		t.Errorf("Expected to find script source discovery (inconclusive)")
	}
}

func TestResponsePosture_Execute_RunTwiceIdentical(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	analyzer := NewResponsePostureAnalysis(server.URL)
	first, err := analyzer.Execute(context.Background())
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	second, err := analyzer.Execute(context.Background())
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if len(first) == 0 {
		t.Fatalf("Expected results on first run, got 0")
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Expected identical results across runs, got %+v then %+v", first, second)
	}
}

func TestResponsePosture_Execute_BaselineFailureInconclusive(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return nil // simulate transport failure
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	analyzer := NewResponsePostureAnalysis("http://example.com")
	results, err := analyzer.Execute(context.Background())
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("Expected exactly one inconclusive baseline-failure row, got %d", len(results))
	}
	if results[0].Status != "inconclusive" {
		t.Errorf("Expected inconclusive status on baseline failure, got %s", results[0].Status)
	}
}

func TestResponsePosture_Execute_CanceledContextError(t *testing.T) {
	analyzer := NewResponsePostureAnalysis("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	results, err := analyzer.Execute(ctx)
	if err == nil {
		t.Fatal("Expected context.Canceled error on cancelled run, got nil")
	}
	if err != context.Canceled {
		t.Fatalf("Expected context.Canceled, got %v", err)
	}
	for _, r := range results {
		if r.Status == "vulnerable" {
			t.Errorf("Unexpected vulnerable row on cancelled run: %+v", r)
		}
	}
}

func TestResponsePosture_Execute_HTTPErrorFingerprint(t *testing.T) {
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

	analyzer := NewResponsePostureAnalysis("http://example.com")
	ctx := context.Background()
	result, err := analyzer.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	// A uniform-500 target must not render as a silently clean scan: exactly
	// one inconclusive row, and never a vulnerable finding.
	if len(result) != 1 {
		t.Fatalf("expected exactly 1 inconclusive row on a uniform-500 target, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("expected inconclusive status on a uniform-500 target, got %q (%s)", result[0].Status, result[0].Detail)
	}
}
