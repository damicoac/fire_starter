package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSQLValidator_IsVulnerable_ErrorBased(t *testing.T) {
	v := &sqlValidator{}
	payload := sqlPayload{Type: SQLCmdError}

	// Case 1: Error detected
	body := "You have an error in your SQL syntax"
	if !v.IsVulnerable(nil, body, payload, 0, "") {
		t.Error("Expected error-based detection to return true")
	}

	// Case 2: No error detected
	body = "Normal response body"
	if v.IsVulnerable(nil, body, payload, 0, "") {
		t.Error("Expected error-based detection to return false")
	}

	// Case 3: Error marker already present in the baseline body is not evidence
	// of injection (broken query / generic error page).
	baseBody := "Warning: mysql connection failed at startup"
	body = "Warning: mysql error occurred while handling the request"
	if v.IsVulnerable(nil, body, payload, 0, baseBody) {
		t.Error("Expected error marker present in baseline to not be flagged")
	}
	if !v.IsVulnerable(nil, body, payload, 0, "") {
		t.Error("Expected same marker without baseline to be flagged")
	}
}

func TestSQLValidator_IsVulnerable_TimeBased(t *testing.T) {
	v := &sqlValidator{Threshold: 1 * time.Second}
	payload := sqlPayload{Type: SQLCmdTimeBased}

	// Case 1: Duration above threshold
	if !v.IsVulnerable(nil, "", payload, 1100*time.Millisecond, "") {
		t.Error("Expected time-based detection to return true")
	}

	// Case 2: Duration below threshold
	if v.IsVulnerable(nil, "", payload, 500*time.Millisecond, "") {
		t.Error("Expected time-based detection to return false")
	}
}

func TestSQLValidator_IsVulnerable_TimeBased_PositiveBaseline(t *testing.T) {
	// Production path: minThreshold = BaselineDuration + Threshold.
	v := &sqlValidator{Threshold: 4 * time.Second, BaselineDuration: 1 * time.Second}
	payload := sqlPayload{Type: SQLCmdTimeBased}

	// 1s baseline + 5s duration reaches the 5s minimum threshold.
	if !v.IsVulnerable(nil, "", payload, 5*time.Second, "") {
		t.Error("Expected 5s duration over 1s baseline to return true")
	}

	// Baseline + 0.5s is far below the baseline-adjusted threshold.
	if v.IsVulnerable(nil, "", payload, 1500*time.Millisecond, "") {
		t.Error("Expected 1.5s duration over 1s baseline to return false")
	}
}

func TestSQLValidator_IsVulnerable_BooleanBlind(t *testing.T) {
	v := &sqlValidator{}
	payload := sqlPayload{Type: SQLCmdBoolean}

	baseBody := "User profile: Alice"

	// Case 1: Body is significantly different
	body := "Login page"
	if !v.IsVulnerable(nil, body, payload, 0, baseBody) {
		t.Error("Expected boolean-blind detection to return true for different bodies")
	}

	// Case 2: Body is the same
	body = "User profile: Alice"
	if v.IsVulnerable(nil, body, payload, 0, baseBody) {
		t.Error("Expected boolean-blind detection to return false for same bodies")
	}
}

func TestSQLInjectionTesting_Execute_Mock(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")

		// Time-based
		if strings.Contains(q, "SLEEP(5)") || strings.Contains(q, "pg_sleep(5)") {
			time.Sleep(200 * time.Millisecond) // Fast sleep for testing
			w.WriteHeader(http.StatusOK)
			return
		}

		// Boolean blind (differential analysis)
		if q == "' or '1'='1" || q == "' OR 1=1--" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "User profile: Alice")
			return
		}
		if q == "' and '1'='2" || q == "' OR 1=2--" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "User profile not found")
			return
		}

		// Error-based
		if q == "'" || q == "\"" || q == "';--" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "SQL syntax error: unexpected token")
			return
		}

		// Default
		if q == "1" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "User profile: Alice")
		} else {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "User profile not found")
		}
	}))
	defer server.Close()

	// Use id=999 as base, which returns "User profile not found"
	m := newSQLInjectionTesting(server.URL + "/?id=999")

	// Lower threshold for testing time-based injection
	// We can't easily set it on the internal validator because it's created inside Execute
	// Actually, I can't easily change it without modifying Execute to take a threshold or use a default that I can override.
	// But I can modify the mock server to sleep longer if I really want to test it.
	// For now, let's focus on Error-based and Boolean-blind.

	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	foundErrorBased := false
	foundBooleanBlind := false
	for _, res := range results {
		if strings.Contains(res.Detail, "Type: error_based") || strings.Contains(res.Detail, "SQL syntax error") {
			foundErrorBased = true
		}
		if strings.Contains(res.Detail, "boolean-blind") {
			foundBooleanBlind = true
		}
	}

	if !foundErrorBased {
		t.Error("Expected to find error-based vulnerability")
	}
	if !foundBooleanBlind {
		t.Error("Expected to find boolean-blind vulnerability")
	}
}

func TestSQLInjectionTesting_Configurability(t *testing.T) {
	m := newSQLInjectionTesting("http://example.com")

	// Test SetThreads
	m.SetThreads(10)
	if m.MaxThreads != 10 {
		t.Errorf("Expected MaxThreads to be 10, got %d", m.MaxThreads)
	}

	// Test SetThreshold
	threshold := 2 * time.Second
	m.SetThreshold(threshold)
	if m.Threshold != threshold {
		t.Errorf("Expected Threshold to be %v, got %v", threshold, m.Threshold)
	}
}

func TestSQLValidator_IsVulnerable_ErrorBased_Execute_CanceledContext(t *testing.T) {
	m := newSQLInjectionTesting("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = m.Execute(ctx)
}

func TestSQLValidator_IsVulnerable_ErrorBased_Execute_InvalidURL(t *testing.T) {
	m := newSQLInjectionTesting("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = m.Execute(ctx)
}

func TestSQLValidator_IsVulnerable_ErrorBased_Execute_HTTPError(t *testing.T) {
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

	m := newSQLInjectionTesting("http://example.com")
	ctx := context.Background()
	_, _ = m.Execute(ctx)
}

func TestSQLInjectionTesting_Execute_DynamicPage_NoFalsePositive(t *testing.T) {
	var reqCounter int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := atomic.AddInt64(&reqCounter, 1)
		// Dynamic non-SQLi page returning distinct tokens / lengths on every hit
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "Dynamic page content token=%d timestamp=%d extra_padding=%s", count, time.Now().UnixNano(), strings.Repeat("x", int(count%20)))
	}))
	defer server.Close()

	m := newSQLInjectionTesting(server.URL + "/?id=1")
	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, res := range results {
		if strings.Contains(res.Detail, "boolean-blind") {
			t.Errorf("Unexpected false positive on dynamic page: %+v", res)
		}
	}
}

func TestSQLInjectionTesting_Execute_ValidBaseRecord_Detected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")

		// True condition: matches valid base record
		if q == "1" || q == "' or '1'='1" || q == "' OR 1=1--" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "User profile: Alice (ID: 1, Role: Member)")
			return
		}

		// False condition: record not found
		if q == "' and '1'='2" || q == "' OR 1=2--" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "User profile not found")
			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Default page")
	}))
	defer server.Close()

	m := newSQLInjectionTesting(server.URL + "/?id=1")
	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	foundBooleanBlind := false
	for _, res := range results {
		if strings.Contains(res.Detail, "boolean-blind") {
			foundBooleanBlind = true
			break
		}
	}

	if !foundBooleanBlind {
		t.Errorf("Expected boolean-blind vulnerability to be confirmed on valid base record")
	}
}

func TestSQLInjectionTesting_Execute_TimeBased_Confirmed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")
		if strings.Contains(q, "SLEEP") {
			time.Sleep(300 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	m := newSQLInjectionTesting(server.URL + "/?id=1")
	m.SetThreshold(100 * time.Millisecond)

	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	found := false
	for _, res := range results {
		if res.Status == "vulnerable" && strings.Contains(res.Detail, "time_blind") {
			found = true
		}
	}
	if !found {
		t.Fatalf("Expected confirmed time-based injection, got %+v", results)
	}
}

func TestSQLInjectionTesting_Execute_TimeBased_Unconfirmed(t *testing.T) {
	var sleepRequests int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")
		// Only the first SLEEP request is slow; the confirming repeat is fast,
		// so the delay cannot be reproduced and must not be reported.
		if strings.Contains(q, "SLEEP") && atomic.AddInt64(&sleepRequests, 1) == 1 {
			time.Sleep(300 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	m := newSQLInjectionTesting(server.URL + "/?id=1")
	m.SetThreshold(100 * time.Millisecond)

	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(results) != 0 {
		t.Fatalf("Expected no findings for a non-reproducible delay, got %+v", results)
	}
}

func TestSQLInjectionTesting_Execute_ErrorMarkerInBaseline_NoFalsePositive(t *testing.T) {
	// A page that already contains an SQL error marker on every request (broken
	// query, generic error page) must not be flagged by error-based payloads.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "SQL syntax error: unexpected token (page shows this notice on every request)")
	}))
	defer server.Close()

	m := newSQLInjectionTesting(server.URL + "/?id=1")
	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(results) != 0 {
		t.Fatalf("Expected no findings when the error marker is already in the baseline, got %+v", results)
	}
}

func TestSQLInjectionTesting_Execute_TransportFailure_Inconclusive(t *testing.T) {
	// Unreachable target: every baseline probe fails, so the run must emit an
	// inconclusive row instead of a silently empty (clean-looking) result.
	m := newSQLInjectionTesting("http://127.0.0.1:1")

	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("Expected exactly 1 inconclusive result for an unreachable target, got %+v", results)
	}
	if results[0].Status != "inconclusive" {
		t.Errorf("Expected status inconclusive, got %q", results[0].Status)
	}
}

func TestSQLInjectionTesting_FormBodyKeepsOriginalFields(t *testing.T) {
	// A form-body vector request must carry the untouched original fields
	// alongside the mutated key; dropping them corrupts login-shaped POSTs.
	var mu sync.Mutex
	var captured url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, parseErr := url.ParseQuery(string(body))
		mu.Lock()
		if parseErr == nil {
			captured = vals
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	m := newSQLInjectionTesting(server.URL + "/login")
	m.OriginalBody = []byte("user=admin&password=secret&remember=yes")

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		t.Fatalf("failed to parse target: %v", err)
	}

	req, err := m.buildVectorRequest(context.Background(), parsedURL,
		InputVector{Type: VectorFormBody, Key: "user", Value: "admin"}, "admin'--")
	if err != nil {
		t.Fatalf("failed to build form-body request: %v", err)
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		t.Fatalf("failed to send form-body request: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	if captured == nil {
		t.Fatalf("server never captured a parseable form body")
	}
	if got := captured.Get("user"); got != "admin'--" {
		t.Errorf("Expected mutated key user=%q, got %q", "admin'--", got)
	}
	if got := captured.Get("password"); got != "secret" {
		t.Errorf("Expected untouched field password=secret, got %q", got)
	}
	if got := captured.Get("remember"); got != "yes" {
		t.Errorf("Expected untouched field remember=yes, got %q", got)
	}
}

// TestSQLInjectionTesting_Results pins the typed ResultProvider contract:
// Execute keeps its legacy row slice, and Results() mirrors the same rows as
// typed findings with the severity mapping applied.
func TestSQLInjectionTesting_Results(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")
		switch {
		case q == "1":
			_, _ = io.WriteString(w, "User profile: Alice")
		case strings.HasPrefix(q, "'"):
			_, _ = io.WriteString(w, "SQL syntax error: unexpected token")
		default:
			_, _ = io.WriteString(w, "User profile not found")
		}
	}))
	defer server.Close()

	m := newSQLInjectionTesting(server.URL + "/?id=1")
	results, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(results) == 0 {
		t.Fatalf("expected findings from the mock server, got none")
	}

	// Execute output keeps the legacy shape: a plain row slice.
	rowsJSON, err := json.Marshal(results)
	if err != nil {
		t.Fatalf("marshal legacy rows failed: %v", err)
	}
	var legacyRows []map[string]any
	if err := json.Unmarshal(rowsJSON, &legacyRows); err != nil {
		t.Fatalf("Execute output is no longer a row slice: %v (%s)", err, rowsJSON)
	}

	res, err := m.Results()
	if err != nil {
		t.Fatalf("Results failed: %v", err)
	}
	if res.Status != "ok" {
		t.Errorf("Status = %q, want ok", res.Status)
	}
	if !strings.Contains(res.Summary, "SQL injection testing on") || !strings.Contains(res.Summary, m.Target) {
		t.Errorf("Summary = %q, want the module headline with the target", res.Summary)
	}
	if len(res.Findings) != len(legacyRows) {
		t.Fatalf("findings = %d rows, want one per legacy row (%d)", len(res.Findings), len(legacyRows))
	}

	vulnerable := 0
	for i, f := range res.Findings {
		if f.Status != fmt.Sprint(legacyRows[i]["status"]) {
			t.Errorf("finding %d status = %q, want legacy %q", i, f.Status, legacyRows[i]["status"])
		}
		if f.Status == "vulnerable" {
			vulnerable++
			if f.Severity != "high" {
				t.Errorf("vulnerable finding severity = %q, want high", f.Severity)
			}
		}
		if f.Evidence == "" {
			t.Errorf("finding %d carries no evidence text", i)
		}
	}
	if vulnerable == 0 {
		t.Fatalf("expected at least one vulnerable finding, got %+v", res.Findings)
	}
	if res.Data["target"] != m.Target {
		t.Errorf("Data[target] = %v, want %q", res.Data["target"], m.Target)
	}
	if len(res.PoCs) == 0 {
		t.Errorf("vulnerable SQL injection findings must carry recorded PoCs")
	}
}
