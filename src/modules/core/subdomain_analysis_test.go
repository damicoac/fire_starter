package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func newTestSubdomainAnalysis(t *testing.T) *SubdomainAnalysis {
	t.Helper()
	m := NewSubdomainAnalysis("http://example.com:8080/app")
	if m.Target != "example.com" {
		t.Fatalf("expected port/path stripped from target, got %q", m.Target)
	}
	m.SetWordlist([]string{"www", "api", "dev"})
	m.SetThreads(3)
	// Resolved labels trigger the takeover CNAME lookup; default to an error
	// so no test reaches real DNS through that seam.
	m.SetLookupCNAME(func(ctx context.Context, host string) (string, error) {
		return "", errors.New("no cname in test")
	})
	return m
}

func nxdomain(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestSubdomainAnalysis_Execute_FoundPath(t *testing.T) {
	m := newTestSubdomainAnalysis(t)
	m.SetResolver(func(host string) ([]string, error) {
		if strings.HasPrefix(host, "www.") {
			return []string{"93.184.216.34"}, nil
		}
		return nil, nxdomain(host)
	})

	result, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("expected 1 result, got %d: %+v", len(result), result)
	}
	if result[0].Status != "informational" || !strings.Contains(result[0].Detail, "www.example.com") {
		t.Errorf("expected informational www.example.com resolution row, got %+v", result[0])
	}
}

func TestSubdomainAnalysis_Execute_NXDOMAINAllSecure(t *testing.T) {
	m := newTestSubdomainAnalysis(t)
	m.SetResolver(func(host string) ([]string, error) {
		return nil, nxdomain(host)
	})

	result, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 || result[0].Status != "inconclusive" {
		t.Fatalf("expected single inconclusive summary row (wordlist cannot confirm absence), got %+v", result)
	}
}

func TestSubdomainAnalysis_Execute_WildcardDNS(t *testing.T) {
	m := newTestSubdomainAnalysis(t)
	m.SetResolver(func(host string) ([]string, error) {
		// Wildcard zone: everything resolves to the same address.
		return []string{"10.0.0.1"}, nil
	})

	result, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	for _, res := range result {
		if res.Status == "vulnerable" {
			t.Errorf("wildcard zone must not produce vulnerable findings: %+v", res)
		}
	}
	var wildcardRow, found bool
	for _, res := range result {
		if res.Status == "inconclusive" && strings.Contains(res.Detail, "Wildcard DNS detected") {
			wildcardRow = true
		}
		if res.Status == "inconclusive" && strings.Contains(res.Detail, "No subdomains resolved") {
			found = true
		}
	}
	if !wildcardRow {
		t.Errorf("expected a single inconclusive wildcard-DNS row, got %+v", result)
	}
	if !found {
		t.Errorf("expected inconclusive summary after wildcard filtering (wordlist cannot confirm absence), got %+v", result)
	}
}

func TestSubdomainAnalysis_Execute_TransientFailuresInconclusive(t *testing.T) {
	m := newTestSubdomainAnalysis(t)
	m.SetWordlist([]string{"www", "api"}) // keep retry backoff short overall
	m.SetResolver(func(host string) ([]string, error) {
		// Fail only the wordlist candidates so the wildcard control probe
		// succeeds and judging proceeds.
		if strings.HasPrefix(host, "www.") || strings.HasPrefix(host, "api.") {
			return nil, errors.New("dial udp: connection refused")
		}
		return nil, nxdomain(host)
	})

	result, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 || result[0].Status != "inconclusive" {
		t.Fatalf("expected single inconclusive DNS-failure row, got %+v", result)
	}
	if !strings.Contains(result[0].Detail, "DNS resolution failed") {
		t.Errorf("expected DNS-failure detail, got %q", result[0].Detail)
	}
}

// If the wildcard control probe fails even after retries, wildcard filtering
// cannot be established: the module must emit exactly one inconclusive row
// and skip judging instead of mass-flagging the wordlist.
func TestSubdomainAnalysis_Execute_ControlProbeFailureSkipsJudging(t *testing.T) {
	m := newTestSubdomainAnalysis(t)
	m.SetWordlist([]string{"www", "api"})
	m.SetResolver(func(host string) ([]string, error) {
		// Candidates resolve fine; only the random control host fails.
		if strings.HasPrefix(host, "www.") || strings.HasPrefix(host, "api.") {
			return []string{"93.184.216.34"}, nil
		}
		return nil, errors.New("control probe transport failure")
	})

	result, err := m.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("expected exactly 1 row when the control probe fails, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" || !strings.Contains(result[0].Detail, "control probe failed") {
		t.Fatalf("expected inconclusive control-probe-failure row, got %+v", result[0])
	}
	for _, r := range result {
		if strings.Contains(r.Detail, "www.example.com") {
			t.Errorf("candidate judging must be skipped when the control probe fails, got %+v", r)
		}
	}
}

func TestSubdomainAnalysis_Execute_NXDOMAINNotRetried(t *testing.T) {
	m := newTestSubdomainAnalysis(t)
	m.SetWordlist([]string{"www"})
	calls := 0
	m.SetResolver(func(host string) ([]string, error) {
		calls++
		return nil, nxdomain(host)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := m.Execute(ctx); err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// One control-probe call + one definitive candidate lookup (no retries).
	// The candidate's CNAME lookup is skipped on NXDOMAIN, so the A-lookup
	// seam sees exactly these two calls.
	if calls != 2 {
		t.Errorf("expected NXDOMAIN not to be retried (2 calls), got %d", calls)
	}
}

func TestSubdomainAnalysis_Execute_CanceledContext(t *testing.T) {
	m := NewSubdomainAnalysis("http://example.com")
	m.SetResolver(func(host string) ([]string, error) {
		// Definitive NXDOMAIN: no wildcard row, no summary row on cancel.
		return nil, nxdomain(host)
	})
	m.SetLookupCNAME(func(ctx context.Context, host string) (string, error) {
		return "", errors.New("no cname")
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	results, _ := m.Execute(ctx)
	if len(results) != 0 {
		t.Errorf("Expected 0 results on canceled context, got %d", len(results))
	}
}

func TestGetDefaultWordlist(t *testing.T) {
	wordlist := getDefaultWordlist()
	if len(wordlist) == 0 {
		t.Fatal("expected default wordlist to be populated, got empty")
	}

	foundWWW := false
	for _, word := range wordlist {
		if word == "www" {
			foundWWW = true
			break
		}
	}
	if !foundWWW {
		t.Error("expected 'www' to be in default wordlist")
	}
}

func TestSubdomainAnalysis_Execute_AllLookupsFailed(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString("ok")),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewSubdomainAnalysis("http://example.com")
	module.SetResolver(func(host string) ([]string, error) {
		return nil, nxdomain(host)
	})
	module.SetLookupCNAME(func(ctx context.Context, host string) (string, error) {
		return "", errors.New("no cname in test")
	})

	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Every lookup failed: no vulnerable findings, one inconclusive summary row.
	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 result on all-lookups-failed path, got %d", len(result))
	}
	if result[0].Status != "inconclusive" {
		t.Errorf("Expected inconclusive status when no subdomain resolved, got %q", result[0].Status)
	}
}

func TestSubdomainAnalysis_StripsPortAndPathFromTarget(t *testing.T) {
	// Scheme, port, and path must be stripped so DNS lookups probe the bare
	// hostname; "example.com:8443/admin" is not a resolvable DNS name.
	module := NewSubdomainAnalysis("http://example.com:8443/admin")
	if module.Target != "example.com" {
		t.Fatalf("expected target normalized to bare hostname, got %q", module.Target)
	}

	module = NewSubdomainAnalysis("example.com")
	if module.Target != "example.com" {
		t.Fatalf("expected bare hostname preserved, got %q", module.Target)
	}
}

func TestSubdomainAnalysis_Execute_VulnerableTakeover(t *testing.T) {
	mockTransport := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(bytes.NewBufferString(`NoSuchBucket`)),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mockTransport)
	defer cleanup()

	module := NewSubdomainAnalysis("http://example.com")
	module.SetResolver(func(host string) ([]string, error) {
		// The takeover candidate resolves (its provider answers DNS); the
		// takeover condition is the served error marker, not NXDOMAIN.
		if host == "admin.example.com" {
			return []string{"93.184.216.34"}, nil
		}
		return nil, nxdomain(host)
	})
	module.SetLookupCNAME(func(ctx context.Context, host string) (string, error) {
		if host == "admin.example.com" {
			return "mybucket.s3.amazonaws.com", nil
		}
		return "", errors.New("not found")
	})

	ctx := context.Background()
	results, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	var vulnerable []SubdomainAnalysisResult
	for _, r := range results {
		if r.Status == "vulnerable" {
			vulnerable = append(vulnerable, r)
		}
	}
	if len(vulnerable) != 1 {
		t.Fatalf("Expected exactly 1 vulnerable takeover result, got %d (rows: %+v)", len(vulnerable), results)
	}
	if vulnerable[0].Status != "vulnerable" {
		t.Errorf("Expected vulnerable status, got %q", vulnerable[0].Status)
	}
}

func TestSubdomainAnalysis__Execute_InvalidURL(t *testing.T) {
	module := NewSubdomainAnalysis("http://invalid-url-:foo")
	module.SetResolver(func(host string) ([]string, error) {
		return nil, errors.New("no dns in test")
	})
	module.SetLookupCNAME(func(ctx context.Context, host string) (string, error) {
		return "", errors.New("no cname")
	})
	ctx := context.Background()
	results, _ := module.Execute(ctx)
	for _, r := range results {
		if r.Status == "vulnerable" {
			t.Errorf("Unexpected vulnerable result on invalid URL error path: %+v", r)
		}
	}
}

func TestSubdomainAnalysis__Execute_HTTPError(t *testing.T) {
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

	module := NewSubdomainAnalysis("http://example.com")
	module.SetResolver(func(host string) ([]string, error) {
		if host == "admin.example.com" {
			return []string{"93.184.216.34"}, nil
		}
		return nil, nxdomain(host)
	})
	module.SetLookupCNAME(func(ctx context.Context, host string) (string, error) {
		if host == "admin.example.com" {
			return "mybucket.s3.amazonaws.com", nil
		}
		return "", errors.New("no cname")
	})
	ctx := context.Background()
	results, _ := module.Execute(ctx)
	for _, r := range results {
		if r.Status == "vulnerable" {
			t.Errorf("Unexpected vulnerable result on HTTP error path: %+v", r)
		}
	}
}
