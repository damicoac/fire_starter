package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRaceConditionTesting_Execute(t *testing.T) {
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

	module := NewRaceConditionTesting("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Uniform all-200 outcomes carry no differential evidence for a module that
	// cannot inspect server-side state: expect a single inconclusive row.
	if len(result) != 1 {
		t.Fatalf("expected exactly 1 result for uniform 200 responses, got %#v", result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("expected inconclusive status for uniform 200 responses, got %s", result[0].Status)
	}
}

func TestRaceConditionTesting_Execute_VulnerableOnInconsistentEnforcement(t *testing.T) {
	// Textbook race signature: some identical requests accepted (200), others
	// rejected (400) — inconsistent enforcement of a state-changing endpoint.
	// The mix is periodic so it reproduces on the confirming second volley.
	var requestCount int32
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			status := http.StatusBadRequest
			if atomic.AddInt32(&requestCount, 1)%4 == 1 {
				status = http.StatusOK
			}
			return &http.Response{
				StatusCode: status,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "done"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewRaceConditionTesting("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != 1 || result[0].Status != "vulnerable" {
		t.Fatalf("expected single vulnerable result for mixed 200/400 enforcement, got %#v", result)
	}
}

func TestRaceConditionTesting_Execute_NoFindingForRedirectMix(t *testing.T) {
	// A 200/301 mix carries no state-change evidence and must not be reported as a race.
	var requestCount int32
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			status := http.StatusMovedPermanently
			if atomic.AddInt32(&requestCount, 1) <= 10 {
				status = http.StatusOK
			}
			return &http.Response{
				StatusCode: status,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewRaceConditionTesting("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != 1 || result[0].Status == "vulnerable" {
		t.Fatalf("expected non-vulnerable result for 200/301 mix, got %#v", result)
	}
}

func TestRaceConditionTesting__Execute_CanceledContext(t *testing.T) {
	module := NewRaceConditionTesting("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestRaceConditionTesting__Execute_InvalidURL(t *testing.T) {
	module := NewRaceConditionTesting("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestRaceConditionTesting__Execute_HTTPError(t *testing.T) {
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

	module := NewRaceConditionTesting("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	// 500s are excluded uniformly with 429/502/503/504, so a uniform-500 endpoint
	// yields no counted responses and must not be reported as a race.
	if len(result) != 1 || result[0].Status != "inconclusive" {
		t.Fatalf("expected single inconclusive result for uniform 500 responses, got %#v", result)
	}
}

func TestRaceConditionTesting_Execute_AllProbesErrored(t *testing.T) {
	// A volley where every probe fails at the transport layer must yield an
	// explicit inconclusive row naming the failures, not look clean.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return nil // transport failure
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewRaceConditionTesting("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected exactly 1 result for an all-errored volley, got %#v", result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("expected inconclusive status for all-errored volley, got %q", result[0].Status)
	}
	if !strings.Contains(result[0].Detail, "failed") {
		t.Fatalf("expected detail to name probe failures, got %q", result[0].Detail)
	}
}

func TestRaceConditionTesting_Execute_UnreproducedMixStaysInconclusive(t *testing.T) {
	// A mixed 2xx/4xx outcome that appears only in the first volley and not in
	// the confirming second volley must not be reported as a confirmed race.
	var requestCount int32
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			status := http.StatusBadRequest
			// Mix only during the first 20 requests (first volley); the
			// second volley is uniform 400s.
			if atomic.AddInt32(&requestCount, 1) <= 3 {
				status = http.StatusOK
			}
			return &http.Response{
				StatusCode: status,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "done"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewRaceConditionTesting("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected exactly 1 result for an unreproduced mix, got %#v", result)
	}
	if result[0].Status == "vulnerable" {
		t.Fatalf("unreproduced mix must not be a confirmed race, got %#v", result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("expected inconclusive for unreproduced mix, got %q", result[0].Status)
	}
}

// TestRaceConditionTesting_Execute_PayloadSuppliedEndpoint confirms that a
// payload-supplied single-use endpoint is raced directly with the supplied
// method and body. The handler accepts some probes (200), rejects the rest
// with 409 and intermittently 500s under burst: the 500s are uniform noise
// (excluded with 502/503/504), while the reproducing 200/409 mix confirms
// the race. The supplied body is sent verbatim — the named param inside it
// is left untouched.
func TestRaceConditionTesting_Execute_PayloadSuppliedEndpoint(t *testing.T) {
	var requests int32
	var mu sync.Mutex
	methods := make(map[string]int)
	contentTypes := make(map[string]int)
	var bodies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		methods[r.Method]++
		contentTypes[r.Header.Get("Content-Type")]++
		bodies = append(bodies, string(body))
		mu.Unlock()

		switch n := atomic.AddInt32(&requests, 1); n % 4 {
		case 1:
			w.WriteHeader(http.StatusOK)
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusConflict)
		}
	}))
	defer srv.Close()

	factory, ok := GetModuleFactory("race_condition_testing")
	if !ok {
		t.Fatal("race_condition_testing is not registered")
	}
	endpoint := srv.URL + "/api/coupon"
	module, err := factory(map[string]any{
		"url":    endpoint,
		"method": "POST",
		"body":   `{"coupon":"RACE-1"}`,
		"param":  "coupon",
	}, func(string) {})
	if err != nil {
		t.Fatalf("factory(race_condition_testing) failed: %v", err)
	}

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	rows, ok := result.([]RaceConditionTestingResult)
	if !ok {
		t.Fatalf("unexpected result type %T", result)
	}
	if len(rows) != 1 {
		t.Fatalf("expected exactly 1 result for the payload-supplied endpoint, got %#v", rows)
	}
	if rows[0].Status != "vulnerable" {
		t.Fatalf("expected confirmed race for reproducing 200/409 mix with 500 noise, got %q (%q)", rows[0].Status, rows[0].Detail)
	}
	if rows[0].Target != endpoint {
		t.Fatalf("expected raced target %q, got %q", endpoint, rows[0].Target)
	}

	// Every probe of both volleys used the supplied method, body and content type.
	mu.Lock()
	defer mu.Unlock()
	if methods["POST"] != 40 || len(methods) != 1 {
		t.Fatalf("expected exactly 40 POST probes, got %v", methods)
	}
	if contentTypes["application/json"] != 40 || len(contentTypes) != 1 {
		t.Fatalf("expected JSON content type on every probe, got %v", contentTypes)
	}
	for _, b := range bodies {
		if b != `{"coupon":"RACE-1"}` {
			t.Fatalf("probe body was tampered: %q", b)
		}
	}
}

// TestRaceConditionTesting_Execute_CrawlFallbackFindsCouponForm confirms
// that without a payload url the module discovers the planted coupon form
// via the crawler and races the discovered endpoint instead of the root.
func TestRaceConditionTesting_Execute_CrawlFallbackFindsCouponForm(t *testing.T) {
	var postCount int32
	var mu sync.Mutex
	var postedPaths []string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/about">about</a>`+
			`<form action="/api/coupon" method="POST">`+
			`<input type="text" name="code">`+
			`<input type="submit" value="redeem"></form></body></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>about page</body></html>`)
	})
	mux.HandleFunc("/api/coupon", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			// Crawl-visible page: the form action must be fetchable for the
			// crawler to collect it as a candidate.
			fmt.Fprint(w, `<html><body>coupon redemption</body></html>`)
			return
		}
		mu.Lock()
		postedPaths = append(postedPaths, r.URL.Path)
		mu.Unlock()
		// Deterministic race signature: some identical submissions accepted
		// (200), the rest rejected (400) — on both volleys.
		if n := atomic.AddInt32(&postCount, 1); n%4 == 1 {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	factory, ok := GetModuleFactory("race_condition_testing")
	if !ok {
		t.Fatal("race_condition_testing is not registered")
	}
	// url and target both set, mirroring the executor's cross-population
	// (the factory no longer re-nests target into url).
	module, err := factory(map[string]any{"url": srv.URL, "target": srv.URL}, func(string) {})
	if err != nil {
		t.Fatalf("factory(race_condition_testing) failed: %v", err)
	}

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	rows, ok := result.([]RaceConditionTestingResult)
	if !ok {
		t.Fatalf("unexpected result type %T", result)
	}
	if len(rows) != 1 {
		t.Fatalf("expected exactly 1 result for the discovered coupon endpoint, got %#v", rows)
	}
	if rows[0].Status != "vulnerable" {
		t.Fatalf("expected confirmed race on the discovered endpoint, got %q (%q)", rows[0].Status, rows[0].Detail)
	}
	if want := srv.URL + "/api/coupon"; rows[0].Target != want {
		t.Fatalf("expected raced target %q, got %q", want, rows[0].Target)
	}

	// The volleys raced the discovered endpoint, not the root or /about.
	mu.Lock()
	defer mu.Unlock()
	if len(postedPaths) != 40 {
		t.Fatalf("expected exactly 40 POST probes on the discovered endpoint, got %d on %v", len(postedPaths), postedPaths)
	}
	for _, p := range postedPaths {
		if p != "/api/coupon" {
			t.Fatalf("unexpected probed path %q", p)
		}
	}
}
