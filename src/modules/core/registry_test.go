package core

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestModuleRegistry(t *testing.T) {
	testModuleName := "custom_test_module"
	called := false

	RegisterModule(testModuleName, func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		called = true
		return ModuleWrapper{
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return "ok", nil
			},
		}, nil
	})

	factory, ok := GetModuleFactory(testModuleName)
	if !ok {
		t.Fatalf("expected factory to be registered for %s", testModuleName)
	}

	mod, err := factory(nil, func(string) {})
	if err != nil {
		t.Fatalf("factory returned error: %v", err)
	}
	if !called {
		t.Error("expected factory to have been invoked")
	}

	res, err := mod.Execute(context.Background())
	if err != nil || res != "ok" {
		t.Errorf("expected 'ok', got %v, err: %v", res, err)
	}
}

func TestPayloadHelpers(t *testing.T) {
	payload := map[string]any{
		"str_val":   "hello",
		"int_val":   42,
		"float_val": 3.14,
	}

	if val := PayloadString(payload, "str_val", "default"); val != "hello" {
		t.Errorf("expected 'hello', got %s", val)
	}
	if val := PayloadString(payload, "missing", "default"); val != "default" {
		t.Errorf("expected 'default', got %s", val)
	}

	if val := PayloadInt(payload, "int_val", 0); val != 42 {
		t.Errorf("expected 42, got %d", val)
	}
	if val := PayloadInt(payload, "float_val", 0); val != 3 {
		t.Errorf("expected 3, got %d", val)
	}
	if val := PayloadInt(payload, "missing", 10); val != 10 {
		t.Errorf("expected 10, got %d", val)
	}
}

// stubResultsModule satisfies the ResultProvider interface without
// registering a factory (global registrations would break catalog drift
// checks elsewhere in this test binary).
type stubResultsModule struct{}

func (m *stubResultsModule) Results() (*ModuleResult, error) {
	return &ModuleResult{Status: "ok", Summary: "stub"}, nil
}

// TestModuleResultJSONShape pins the typed wire contract: ModuleResult and
// FindingRow marshal with the documented json keys, a ResultProvider stub
// satisfies the interface, and empty slices/maps stay omitted.
func TestModuleResultJSONShape(t *testing.T) {
	var provider ResultProvider = &stubResultsModule{}
	if _, err := provider.Results(); err != nil {
		t.Fatalf("stub Results failed: %v", err)
	}

	result := &ModuleResult{
		Status:  "ok",
		Summary: "summary",
		Findings: []FindingRow{{
			Detail:   "d",
			Severity: "high",
			Status:   "vulnerable",
			Evidence: "e",
		}},
		Data: map[string]any{"target": "http://t"},
		PoCs: []ProofOfConcept{{Description: "p"}},
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal ModuleResult failed: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal ModuleResult failed: %v (%s)", err, data)
	}
	for _, key := range []string{"status", "summary", "findings", "data", "pocs"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("ModuleResult JSON missing key %q: %s", key, data)
		}
	}
	findings, ok := raw["findings"].([]any)
	if !ok || len(findings) != 1 {
		t.Fatalf("findings JSON = %v, want one row", raw["findings"])
	}
	row, ok := findings[0].(map[string]any)
	if !ok {
		t.Fatalf("finding row JSON is not an object: %v", findings[0])
	}
	for _, key := range []string{"detail", "severity", "status", "evidence"} {
		if _, ok := row[key]; !ok {
			t.Errorf("FindingRow JSON missing key %q: %s", key, data)
		}
	}

	empty, err := json.Marshal(&ModuleResult{Status: "ok"})
	if err != nil {
		t.Fatalf("marshal empty ModuleResult failed: %v", err)
	}
	for _, key := range []string{"findings", "data", "pocs"} {
		if strings.Contains(string(empty), key) {
			t.Errorf("empty ModuleResult must omit %q: %s", key, empty)
		}
	}
}

// TestSeverityFromFindingStatus pins the status→severity default mapping the
// migrated modules rely on (modules do not rate severity themselves).
func TestSeverityFromFindingStatus(t *testing.T) {
	cases := map[string]string{
		"vulnerable":    "high",
		"Vulnerable":    "high",
		"informational": "informational",
		"secure":        "informational",
		"inconclusive":  "unknown",
		"":              "unknown",
	}
	for status, want := range cases {
		if got := SeverityFromFindingStatus(status); got != want {
			t.Errorf("SeverityFromFindingStatus(%q) = %q, want %q", status, got, want)
		}
	}
}
