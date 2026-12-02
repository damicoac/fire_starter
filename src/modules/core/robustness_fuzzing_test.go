package core

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestRobustnessFuzzing_Execute(t *testing.T) {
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

	module := NewRobustnessFuzzing("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// A healthy endpoint where no payload triggers anything must yield exactly one
	// inconclusive summary row, never silence.
	// (Carried from TestReplaciveFuzzing_Execute. The former
	// TestBufferOverflowProbing_Execute asserted 0 results for this same
	// uniform-200 shape; the two old tests contradicted each other and
	// replacive's summary-row semantics won, so the expectation here is 1 row.)
	if len(result) != 1 || result[0].Status != "inconclusive" {
		t.Fatalf("expected single inconclusive summary for a clean run, got %#v", result)
	}
}

func TestRobustnessFuzzing_Execute_VulnerableOnPayloadSpecific500(t *testing.T) {
	// Baseline (unmodified URL) responds 200; every mutated payload request 500s.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			status := http.StatusInternalServerError
			if req.URL.RawQuery == "" && (req.URL.Path == "" || req.URL.Path == "/") {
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

	module := NewRobustnessFuzzing("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != len(robustnessFuzzPayloads()) {
		t.Fatalf("expected one finding per payload, got %d results", len(result))
	}
	for _, r := range result {
		if r.Status != "vulnerable" {
			t.Fatalf("expected vulnerable status for payload-specific 500, got %#v", result)
		}
	}
}

func TestRobustnessFuzzing_Execute_Single502StaysInconclusive(t *testing.T) {
	// Baseline responds 200; the first mutated request 502s, but the re-issue
	// of the same payload succeeds: a single unreproduced 502 must be reported
	// as inconclusive (EvidenceStrong), never as a confirmed crash.
	var mutated atomic.Int64
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			status := http.StatusOK
			if req.URL.RawQuery == "" && (req.URL.Path == "" || req.URL.Path == "/") {
				status = http.StatusOK
			} else if mutated.Add(1) == 1 {
				status = http.StatusBadGateway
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

	module := NewRobustnessFuzzing("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected exactly 1 result for the single 502 sample, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("expected a single unreproduced 502 to stay inconclusive, got %q (%s)", result[0].Status, result[0].Detail)
	}
}

func TestRobustnessFuzzing_Execute_Single500StaysInconclusive(t *testing.T) {
	// Baseline responds 200; the first mutated request 500s, but the re-issue
	// of the same payload succeeds: a single unreproduced 500 must be reported
	// as inconclusive, never as a confirmed payload-caused crash.
	var mutated atomic.Int64
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			status := http.StatusOK
			if req.URL.RawQuery == "" && (req.URL.Path == "" || req.URL.Path == "/") {
				status = http.StatusOK
			} else if mutated.Add(1) == 1 {
				status = http.StatusInternalServerError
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

	module := NewRobustnessFuzzing("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected exactly 1 result for the single 500 sample, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Fatalf("expected a single unreproduced 500 to stay inconclusive, got %q (%s)", result[0].Status, result[0].Detail)
	}
}

func TestRobustnessFuzzing_Execute_Reproduced502IsVulnerable(t *testing.T) {
	// Baseline responds 200; every mutated request 502s on both the probe and
	// the re-issue: reproducible gateway failures are confirmed worker crashes.
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			status := http.StatusBadGateway
			if req.URL.RawQuery == "" && (req.URL.Path == "" || req.URL.Path == "/") {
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

	module := NewRobustnessFuzzing("http://example.com")

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(result) != len(robustnessFuzzPayloads()) {
		t.Fatalf("expected one confirmed finding per payload, got %d results", len(result))
	}
	for _, r := range result {
		if r.Status != "vulnerable" {
			t.Fatalf("expected reproduced 502 to be vulnerable, got %q (%s)", r.Status, r.Detail)
		}
	}
}

func TestRobustnessFuzzing_Execute_CanceledContext(t *testing.T) {
	module := NewRobustnessFuzzing("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestRobustnessFuzzing_Execute_InvalidURL(t *testing.T) {
	module := NewRobustnessFuzzing("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestRobustnessFuzzing_Execute_HTTPError(t *testing.T) {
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

	module := NewRobustnessFuzzing("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	// A pre-broken endpoint that 500s universally (including its baseline) must not
	// produce vulnerable findings; expect only the inconclusive summary.
	// (Carried from TestReplaciveFuzzing__Execute_HTTPError. The former
	// TestBufferOverflowProbing__Execute_HTTPError asserted 0 results for this
	// same uniform-500 shape; the two old tests contradicted each other and
	// replacive's summary-row semantics won, so the expectation here is 1 row.)
	if len(result) != 1 || result[0].Status != "inconclusive" {
		t.Fatalf("expected single inconclusive result for uniform 500 endpoint, got %#v", result)
	}
}

// TestRobustnessFuzzing_LengthGradedDifferentialVulnerable pins the
// differential judge for the graded oversized payloads (carried from
// TestBufferOverflowProbing_DifferentialVulnerable): a 500 only on oversized
// input (baseline stays 200) that reproduces on retry is a vulnerable
// overflow, while a uniform 500 is not.
func TestRobustnessFuzzing_LengthGradedDifferentialVulnerable(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			input := req.URL.Query().Get("input")
			if len(input) > 1000 {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(bytes.NewBufferString(`{"error": "buffer overflow"}`)),
					Header:     make(http.Header),
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status": "ok"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewRobustnessFuzzing("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	vulnerable := false
	for _, r := range result {
		if r.Status == "vulnerable" {
			vulnerable = true
		}
	}
	if !vulnerable {
		t.Fatalf("expected a vulnerable finding when only oversized input triggers 500, got %+v", result)
	}
}
