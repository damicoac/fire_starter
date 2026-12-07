package core

import (
	"context"
	"encoding/json"
	"reflect"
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

func TestPayloadStrings(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		want    []string
	}{
		{
			name:    "comma-separated string trims and drops empties",
			payload: map[string]any{"k": " a , , b ,c "},
			want:    []string{"a", "b", "c"},
		},
		{
			name:    "string slice trims and drops empties",
			payload: map[string]any{"k": []string{"  one ", "", "  ", "two"}},
			want:    []string{"one", "two"},
		},
		{
			name:    "any slice ignores nil and non-strings",
			payload: map[string]any{"k": []any{nil, " alpha ", 123, true, map[string]any{"x": 1}, "", "beta"}},
			want:    []string{"alpha", "beta"},
		},
		{
			name:    "missing key returns nil",
			payload: map[string]any{},
			want:    nil,
		},
		{
			name:    "nil value returns nil",
			payload: map[string]any{"k": nil},
			want:    nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := PayloadStrings(tc.payload, "k")
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("PayloadStrings = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestParseCredentialsPayload(t *testing.T) {
	// Preserves leading/trailing spaces in passwords consistently across all forms.
	fromMaps := parseCredentialsPayload(map[string]any{
		"credentials": []any{
			map[string]any{"username": " alice ", "password": " secret "},
			map[string]any{"username": "bob", "password": ""},
			map[string]any{"username": " ", "password": "ignored"},
		},
	}, false)
	wantMaps := []Credential{
		{Username: "alice", Password: " secret "},
		{Username: "bob", Password: ""},
	}
	if !reflect.DeepEqual(fromMaps, wantMaps) {
		t.Fatalf("parseCredentialsPayload([]any, false) = %#v, want %#v", fromMaps, wantMaps)
	}

	// requirePassword=true drops empty password while keeping non-empty whitespace passwords.
	reqPw := parseCredentialsPayload(map[string]any{
		"credentials": []map[string]any{
			{"username": "alice", "password": "   "},
			{"username": "bob", "password": ""},
		},
	}, true)
	wantReqPw := []Credential{{Username: "alice", Password: "   "}}
	if !reflect.DeepEqual(reqPw, wantReqPw) {
		t.Fatalf("parseCredentialsPayload([]map, true) = %#v, want %#v", reqPw, wantReqPw)
	}

	// []Credential input matches map parsing behavior.
	fromSlice := parseCredentialsPayload(map[string]any{
		"credentials": []Credential{{Username: " carol ", Password: " p w "}},
	}, true)
	if !reflect.DeepEqual(fromSlice, []Credential{{Username: "carol", Password: " p w "}}) {
		t.Fatalf("parseCredentialsPayload([]Credential) = %#v", fromSlice)
	}

	// Fallback to top-level username/password.
	fallback := parseCredentialsPayload(map[string]any{
		"username": "root",
		"password": " toor ",
	}, true)
	if !reflect.DeepEqual(fallback, []Credential{{Username: "root", Password: " toor "}}) {
		t.Fatalf("parseCredentialsPayload fallback = %#v", fallback)
	}
}

func TestSimpleModuleFactoriesTargetAndThreads(t *testing.T) {
	for _, tech := range []string{
		"crlf_injection_testing",
		"cross_site_scripting_injection",
		"http_parameter_pollution_hpp",
		"path_traversal_attack",
		"robustness_fuzzing",
		"subdomain_analysis",
	} {
		factory, ok := GetModuleFactory(tech)
		if !ok {
			t.Fatalf("factory missing for %s", tech)
		}
		mod, err := factory(map[string]any{
			"target":  "http://example.test",
			"threads": 9,
		}, func(string) {})
		if err != nil {
			t.Fatalf("factory(%s) error: %v", tech, err)
		}
		// Verify threads was applied directly by registerSimpleModule (without executor).
		val := reflect.ValueOf(mod.GetUnderlying()).Elem()
		base := val.FieldByName("BaseModule")
		if !base.IsValid() {
			t.Fatalf("%s underlying missing BaseModule", tech)
		}
		if got := int(base.FieldByName("MaxThreads").Int()); got != 9 {
			t.Errorf("%s MaxThreads = %d, want 9", tech, got)
		}
	}
}
