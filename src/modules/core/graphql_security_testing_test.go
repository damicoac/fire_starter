package core

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGraphQLSecurityTesting_Execute(t *testing.T) {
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

	module := NewGraphQLSecurityTesting("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 0 {
		t.Errorf("Expected 0 results for non-GraphQL 200 responses, got %d: %+v", len(result), result)
	}
}

func TestGraphQLSecurityTesting_Execute_IntrospectionEnabled(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"data":{"__schema":{"types":[{"name":"Query"},{"name":"Mutation"}]}}}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 vulnerable result for real introspection data, got %d: %+v", len(result), result)
	}
	if result[0].Status != "vulnerable" {
		t.Errorf("Expected vulnerable status, got %q", result[0].Status)
	}
}

func TestGraphQLSecurityTesting_Execute_IntrospectionDisabledErrorBody(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"errors":[{"message":"GraphQL introspection is not allowed, but the query contained __schema or __type"}]}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// A hardened server echoing the blocked field name in its error body
	// must not be reported as vulnerable.
	if len(result) != 0 {
		t.Errorf("Expected 0 results for introspection-disabled error body, got %d: %+v", len(result), result)
	}
}

func TestGraphQLSecurityTesting_Execute_AllProbesFailed(t *testing.T) {
	// Closed server: every probe fails at the transport layer.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.Close()

	module := NewGraphQLSecurityTesting(ts.URL)

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("Expected 1 inconclusive result when all probes fail, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Errorf("Expected inconclusive status when no endpoint responds, got %q", result[0].Status)
	}
}

func TestGraphQLSecurityTesting_Execute_CanceledContext(t *testing.T) {
	module := NewGraphQLSecurityTesting("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = module.Execute(ctx)
}

func TestGraphQLSecurityTesting_Execute_InvalidURL(t *testing.T) {
	module := NewGraphQLSecurityTesting("http://invalid-url-:foo")
	ctx := context.Background()
	_, _ = module.Execute(ctx)
}

func TestGraphQLSecurityTesting_Execute_HTTPError(t *testing.T) {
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

	module := NewGraphQLSecurityTesting("http://example.com")
	ctx := context.Background()
	result, _ := module.Execute(ctx)
	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Errorf("Unexpected vulnerable result on HTTP error path: %+v", r)
		}
	}
}

func TestGraphQLSecurityTesting_Execute_AdvancedBatching(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) == 0 {
		t.Fatalf("Expected batching results, got none")
	}
	// Findings dedupe by (host, finding-kind): the batching row appears once
	// even though four mirror endpoints were probed (the alias probe gets the
	// same array body, which is not a valid single-query response).
	if len(result) != 1 {
		t.Errorf("Expected exactly 1 deduped batching finding across mirror endpoints, got %d: %+v", len(result), result)
	}
	for _, r := range result {
		if r.Status != "informational" {
			t.Errorf("Expected informational status for batched array response, got %q", r.Status)
		}
	}
}

// An empty `"errors": []` array is spec-permissive and must not block a
// legitimate batching finding.
func TestGraphQLSecurityTesting_Execute_BatchingWithEmptyErrorArrays(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`[{"data":{"__typename":"Query"},"errors":[]},{"data":{"__typename":"Query"},"errors":[]}]`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	found := false
	for _, r := range result {
		if r.Status == "informational" && strings.Contains(r.Detail, "batching") {
			found = true
		}
		if r.Status == "vulnerable" {
			t.Errorf("Batching must be informational, got vulnerable: %+v", r)
		}
	}
	if !found {
		t.Fatalf("Expected an informational batching finding despite empty error arrays, got: %+v", result)
	}
}

func TestGraphQLSecurityTesting_Execute_AliasData(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"data":{"a1":"Query","a2":"Query","a3":"Query","a4":"Query","a5":"Query"}}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) == 0 {
		t.Fatalf("Expected alias-batching results, got none")
	}
	for _, r := range result {
		if r.Status != "informational" {
			t.Errorf("Expected informational status for alias data response, got %q", r.Status)
		}
	}
}

func TestGraphQLSecurityTesting_Execute_RejectionError(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"errors":[{"message":"Cannot query field 'a5' on type 'Query'."}]}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// A rejecting server echoing the alias name in its validation error
	// must not be reported as vulnerable (complexity limit in place).
	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Errorf("Complexity-limited server must not yield a vulnerable finding: %+v", r)
		}
	}
	if len(result) != 0 {
		t.Errorf("Expected 0 results for rejection error body, got %d: %+v", len(result), result)
	}
}

func TestGraphQLSecurityTesting_Execute_AdvancedAllProbesFailed(t *testing.T) {
	// Closed server: every probe fails at the transport layer.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.Close()

	module := NewGraphQLSecurityTesting(ts.URL)
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("Expected 1 inconclusive result when all probes fail, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Errorf("Expected inconclusive status when no endpoint responds, got %q", result[0].Status)
	}
}

func TestGraphQLSecurityTesting_Execute_AdvancedCanceledContext(t *testing.T) {
	module := NewGraphQLSecurityTesting("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _ = module.Execute(ctx)
}

func TestGraphQLSecurityTesting_Execute_AdvancedNoVulnerability(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Body:       io.NopCloser(bytes.NewBufferString(`{"error": "batching not supported"}`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	if len(res) > 0 {
		t.Fatalf("Expected no results, got %d", len(res))
	}
}

// An array-shaped response whose entries carry data but no executed
// __typename field is not a real batch result: it must not be reported as
// batching (and a complexity-limited server must never yield vulnerable).
func TestGraphQLSecurityTesting_Execute_BatchingWithoutTypenames(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`[{"data":{"foo":"bar"}},{"data":{"baz":"qux"}}]`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewGraphQLSecurityTesting("http://example.com")
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	for _, r := range result {
		if r.Status == "vulnerable" {
			t.Fatalf("Complexity-limited server must not yield a vulnerable finding: %+v", r)
		}
	}
	if len(result) != 0 {
		t.Fatalf("Expected no findings for non-batch array data without __typename, got: %+v", result)
	}
}
