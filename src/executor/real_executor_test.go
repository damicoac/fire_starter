package executor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	modules "fire_starter/src/modules/core"
)

func TestReal_OSCommandInjection(t *testing.T) {
	// Start a mock server
	var requestCount int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		// Just return success for reflection detection if needed
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "uid=1000(test) gid=1000(test) groups=1000(test)")
	}))
	defer ts.Close()

	if ts.Client().Transport != nil {
		restoreTransport := modules.SetDefaultTransport(ts.Client().Transport)
		defer restoreTransport()
	}

	decision := Decision{
		Identifier: "10",
		Technique:  "os_command_injection",
	}
	executor, err := New([]Decision{decision})
	if err != nil {
		t.Fatalf("Failed to create Real: %v", err)
	}
	payload := map[string]any{
		"ip":        "127.0.0.1",
		"url":       ts.URL,
		"threads":   10,
		"threshold": 1,
	}

	output, err := executor.ExecuteByToolName(context.Background(), "decision_os_command_injection", payload, func(string) {})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if !strings.Contains(output, "os_command_injection_results") {
		t.Errorf("Output does not contain os_command_injection_results: %s", output)
	}

	if atomic.LoadInt32(&requestCount) == 0 {
		t.Error("Mock server did not receive any requests")
	}
}

func TestDecisionPhase(t *testing.T) {
	tests := []struct {
		phase    string
		expected string
	}{
		{"", "reconnaissance"},
		{"not-a-phase", "reconnaissance"},
		{"reconnaissance", "reconnaissance"},
		{"scanning-enumeration", "scanning-enumeration"},
		{"vulnerability-analysis", "vulnerability-analysis"},
		{"exploitation", "exploitation"},
		{"post-exploitation", "post-exploitation"},
		{"reporting", "reporting"},
	}

	for _, tt := range tests {
		t.Run(tt.phase, func(t *testing.T) {
			got := decisionPhase(tt.phase)
			if got != tt.expected {
				t.Errorf("decisionPhase(%q) = %q, want %q", tt.phase, got, tt.expected)
			}
		})
	}
}

func TestReal_ServerSideTemplateInjectionSsti(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "test")
	}))
	defer ts.Close()

	decision := Decision{
		Identifier: "ssti",
		Technique:  "server_side_template_injection_ssti",
	}
	executor, err := New([]Decision{decision})
	if err != nil {
		t.Fatalf("Failed to create Real: %v", err)
	}

	payload := map[string]any{
		"ip":      "127.0.0.1",
		"url":     ts.URL,
		"threads": 10,
	}

	output, err := executor.ExecuteByToolName(context.Background(), "decision_server_side_template_injection_ssti", payload, func(string) {})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if !strings.Contains(output, "server_side_template_injection_ssti_results") {
		t.Errorf("Output does not contain server_side_template_injection_ssti_results: %s", output)
	}
}

func TestReal_PathTraversalAttack(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "test")
	}))
	defer ts.Close()

	decision := Decision{
		Identifier: "path_traversal",
		Technique:  "path_traversal_attack",
	}
	executor, err := New([]Decision{decision})
	if err != nil {
		t.Fatalf("Failed to create Real: %v", err)
	}

	payload := map[string]any{
		"ip":      "127.0.0.1",
		"url":     ts.URL,
		"threads": 10,
	}

	output, err := executor.ExecuteByToolName(context.Background(), "decision_path_traversal_attack", payload, func(string) {})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if !strings.Contains(output, "path_traversal_attack_results") {
		t.Errorf("Output does not contain path_traversal_attack_results: %s", output)
	}
}

func TestReal_TechniqueMatching(t *testing.T) {
	decision1 := Decision{
		Identifier: "1",
		Technique:  "subdomain",
	}
	decision2 := Decision{
		Identifier: "2",
		Technique:  "google_dorking",
	}
	executor, _ := New([]Decision{decision1, decision2})

	output1, _ := executor.ExecuteByToolName(context.Background(), "decision_subdomain", map[string]any{"url": "http://127.0.0.1"}, func(string) {})
	if strings.Contains(output1, "SubdomainAnalysis") {
		t.Errorf("Expected subdomain to NOT match subdomain_analysis, but it did.")
	}

	output2, _ := executor.ExecuteByToolName(context.Background(), "decision_google_dorking", map[string]any{"url": "http://127.0.0.1"}, func(string) {})
	if strings.Contains(output2, "unknown technique") {
		t.Errorf("Expected google_dorking to match its registered module, but it returned an unknown-technique error: %s", output2)
	}
}

// TestReal_PrivescSessionAware pins that command_injection_privesc
// constructs under the executor's dummy session-awareness probe: its factory
// must stay total (validation at Execute time) or harvested cookies would
// never reach post-auth injection endpoints.
func TestReal_PrivescSessionAware(t *testing.T) {
	executor, err := New([]Decision{{Identifier: "1", Technique: "command_injection_privesc"}})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if !executor.IsSessionAware("decision_command_injection_privesc") {
		t.Error("decision_command_injection_privesc must be session-aware (injection endpoints can sit behind a login)")
	}
}
func TestReal_ServerSideTemplateInjectionSsti_OOB(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "http://") {
			// Extract and call the OOB URL
			start := strings.Index(q, "http://")
			end := start
			for end < len(q) && q[end] != ' ' && q[end] != ')' && q[end] != '\'' && q[end] != '"' && q[end] != '}' {
				end++
			}
			oobURL := q[start:end]
			resp, err := http.Get(oobURL)
			if err == nil {
				resp.Body.Close()
			}
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "OOB simulated")
	}))
	defer ts.Close()

	if ts.Client().Transport != nil {
		restoreTransport := modules.SetDefaultTransport(ts.Client().Transport)
		defer restoreTransport()
	}

	decision := Decision{
		Identifier: "ssti_oob",
		Technique:  "server_side_template_injection_ssti",
	}
	executor, err := New([]Decision{decision})
	if err != nil {
		t.Fatalf("Failed to create Real: %v", err)
	}

	payload := map[string]any{
		"ip":      "127.0.0.1",
		"url":     ts.URL + "?q=test", // Providing a vector to avoid default 3 vectors
		"threads": 5,
	}

	output, err := executor.ExecuteByToolName(context.Background(), "decision_server_side_template_injection_ssti", payload, func(string) {})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if !strings.Contains(strings.ToLower(output), "oob") || !strings.Contains(strings.ToLower(output), "vulnerable") {
		t.Errorf("Output does not contain OOB vulnerability: %s", output)
	}
}

func TestReal_ExecuteByToolName(t *testing.T) {
	decisions := []Decision{
		{Identifier: "test_tool", Technique: "unknown_technique", UseCase: "testing"},
	}
	registry := NewToolRegistry(decisions)

	executor := &Real{
		registry: registry,
		toolByName: map[string]ToolDefinition{
			"test_tool_name": registry.ListTools()[0],
		},
	}

	// Unknown technique now returns an error instead of silent success
	_, err := executor.ExecuteByToolName(context.Background(), "test_tool_name", map[string]any{"ip": "1.2.3.4"}, func(s string) {})
	if err == nil {
		t.Error("expected error for unknown technique")
	}

	// Missing target url/ip returns an error instead of defaulting to loopback
	_, err = executor.ExecuteByToolName(context.Background(), "test_tool_name", map[string]any{}, func(s string) {})
	if err == nil {
		t.Error("expected error for payload missing target url/ip")
	}

	// Invalid tool name
	_, err = executor.ExecuteByToolName(context.Background(), "missing_tool", map[string]any{"ip": "1.2.3.4"}, func(s string) {})
	if err == nil {
		t.Error("expected error for missing tool")
	}
}

// TestReal_ExecuteByToolName_StageFromPhase: the dispatched decision's
// declared phase flows into the result output's "stage" field — a
// non-reconnaissance technique must not be coerced to "reconnaissance".
func TestReal_ExecuteByToolName_StageFromPhase(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "no command output here")
	}))
	defer ts.Close()

	decision := Decision{
		Identifier: "10",
		Technique:  "os_command_injection",
		Phase:      "exploitation",
	}
	executor, err := New([]Decision{decision})
	if err != nil {
		t.Fatalf("Failed to create Real: %v", err)
	}

	output, err := executor.ExecuteByToolName(context.Background(), "decision_os_command_injection", map[string]any{
		"ip":  "127.0.0.1",
		"url": ts.URL,
	}, func(string) {})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if !strings.Contains(output, `"stage": "exploitation"`) {
		t.Errorf("Output does not carry the decision's exploitation stage: %s", output)
	}
	if strings.Contains(output, `"stage": "reconnaissance"`) {
		t.Errorf("Non-recon technique was coerced to the reconnaissance stage: %s", output)
	}
}

// TestReal_OOBPublicHostInjection: the configured OOB public host is
// injected into the payload as "oob_host" before factory lookup (and echoed in
// the result output); without a configured host no oob_host key is injected.
func TestReal_OOBPublicHostInjection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "no command output here")
	}))
	defer ts.Close()

	decision := Decision{
		Identifier: "10",
		Technique:  "os_command_injection",
	}

	withHost, err := New([]Decision{decision})
	if err != nil {
		t.Fatalf("Failed to create Real: %v", err)
	}
	withHost.SetOOBPublicHost("oob.example.com:9000")
	output, err := withHost.ExecuteByToolName(context.Background(), "decision_os_command_injection", map[string]any{
		"ip":  "127.0.0.1",
		"url": ts.URL,
	}, func(string) {})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if !strings.Contains(output, `"oob_host": "oob.example.com:9000"`) {
		t.Errorf("expected injected oob_host in output, got: %s", output)
	}

	withoutHost, err := New([]Decision{decision})
	if err != nil {
		t.Fatalf("Failed to create Real: %v", err)
	}
	output, err = withoutHost.ExecuteByToolName(context.Background(), "decision_os_command_injection", map[string]any{
		"ip":  "127.0.0.1",
		"url": ts.URL,
	}, func(string) {})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if strings.Contains(output, "oob_host") {
		t.Errorf("expected no injected oob_host without a configured host, got: %s", output)
	}
}
