package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The committed openapi.yaml (repo root, written by `go run ./cmd/genopenapi`)
// must stay derived from the same builder that serves
// GET /api/v1/openapi.json. Compare after normalizing both through JSON
// (yaml ints re-marshal identically; the spec carries no bare numbers).
func TestOpenAPIYAMLFileInLockstep(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "openapi.yaml"))
	if err != nil {
		t.Fatalf("openapi.yaml missing — run `go run ./cmd/genopenapi`: %v", err)
	}
	var yamlDoc any
	if err := yaml.Unmarshal(raw, &yamlDoc); err != nil {
		t.Fatalf("openapi.yaml is not valid YAML: %v", err)
	}
	yamlJSON, err := json.Marshal(yamlDoc)
	if err != nil {
		t.Fatalf("re-marshal YAML: %v", err)
	}
	specJSON, err := OpenAPISpec()
	if err != nil {
		t.Fatalf("OpenAPISpec: %v", err)
	}
	var fromYAML, fromSpec any
	if err := json.Unmarshal(yamlJSON, &fromYAML); err != nil {
		t.Fatalf("decode YAML-derived JSON: %v", err)
	}
	if err := json.Unmarshal(specJSON, &fromSpec); err != nil {
		t.Fatalf("decode spec JSON: %v", err)
	}
	if !reflect.DeepEqual(fromYAML, fromSpec) {
		t.Fatal("openapi.yaml drifted from the built spec — run `go run ./cmd/genopenapi`")
	}
}

// standardMethods are the OpenAPI operation method keys used by this API.
var standardMethods = map[string]bool{
	"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true, "trace": true,
}

func mustSpecDoc(t *testing.T) (raw []byte, doc map[string]json.RawMessage, paths map[string]map[string]any, schemas map[string]any) {
	t.Helper()
	raw, err := OpenAPISpec()
	if err != nil {
		t.Fatalf("OpenAPISpec: %v", err)
	}
	if !json.Valid(raw) {
		t.Fatalf("OpenAPISpec: output is not valid JSON")
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal doc: %v", err)
	}
	if err := json.Unmarshal(doc["paths"], &paths); err != nil {
		t.Fatalf("unmarshal paths: %v", err)
	}
	if err := json.Unmarshal(doc["components"], &doc); err != nil {
		t.Fatalf("unmarshal components: %v", err)
	}
	if err := json.Unmarshal(doc["schemas"], &schemas); err != nil {
		t.Fatalf("unmarshal schemas: %v", err)
	}
	return raw, doc, paths, schemas
}

// TestOpenAPISpecStructure pins the contract-document invariants: valid
// JSON, every path carries at least one operation, and every $ref resolves
// to a components.schemas entry.
func TestOpenAPISpecStructure(t *testing.T) {
	raw, _, paths, schemas := mustSpecDoc(t)
	_ = raw

	if len(paths) < 20 {
		t.Fatalf("spec has %d paths, want >= 20", len(paths))
	}

	// Every new route from the REST expansion must be present.
	for _, p := range []string{
		"/api/v1/scans/{id}/kg",
		"/api/v1/scans/{id}/logs",
		"/api/v1/scans/{id}/config",
		"/api/v1/findings",
		"/api/v1/targets",
		"/api/v1/targets/{domain}/sitemap",
		"/api/v1/modules",
		"/api/v1/modules/{name}/execute",
		"/api/v1/config/defaults",
		"/api/v1/server/info",
		"/api/v1/openapi.json",
	} {
		if _, ok := paths[p]; !ok {
			t.Errorf("spec missing new path %q", p)
		}
	}
	if _, ok := paths["/api/v1/modules/{name}/execute"]["post"]; !ok {
		t.Errorf("spec missing POST operation for /api/v1/modules/{name}/execute")
	}

	for p, methods := range paths {
		n := 0
		for k := range methods {
			if standardMethods[k] {
				n++
			}
		}
		if n == 0 {
			t.Errorf("path %q has no operation methods", p)
		}
	}

	// Every $ref anywhere in the document must target a defined schema.
	var walk func(v any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			if r, ok := tv["$ref"].(string); ok {
				const prefix = "#/components/schemas/"
				if len(r) <= len(prefix) || r[:len(prefix)] != prefix {
					t.Errorf("non-schema $ref %q", r)
				} else if _, ok := schemas[r[len(prefix):]]; !ok {
					t.Errorf("$ref %q targets an undefined schema", r)
				}
			}
			for _, child := range tv {
				walk(child)
			}
		case []any:
			for _, child := range tv {
				walk(child)
			}
		}
	}
	var doc any
	if err := json.Unmarshal(mustSpecRaw(t), &doc); err != nil {
		t.Fatalf("re-unmarshal: %v", err)
	}
	walk(doc)
}

func mustSpecRaw(t *testing.T) []byte {
	t.Helper()
	raw, err := OpenAPISpec()
	if err != nil {
		t.Fatalf("OpenAPISpec: %v", err)
	}
	return raw
}

// TestOpenAPISchemaKeysMatchDTOs is the schema-key drift alarm: for each
// listed pair the spec schema's properties key set must equal the Go DTO's
// JSON key set (same convention as api_test.go's ScanConfig parity alarm).
// Populate representative values with every field set so omitempty keys are
// included.
func TestOpenAPISchemaKeysMatchDTOs(t *testing.T) {
	_, _, _, schemas := mustSpecDoc(t)

	finding := Finding{
		VulnID: "V-1", TargetDomain: "t.example", Finding: "f", Status: "confirmed",
		Severity: "high", TestCode: "code", Exploitable: "yes", PoCStatus: 200,
		PoCResponse: "resp", CVSSVector: "CVSS:3.1/AV:N", CVSSScore: 7.5,
		AttackTechnique: "T1190", DateTime: mustTime(t, "2026-01-01T00:00:00Z"),
	}
	targetState := TargetState{
		Target: "t.example", Type: "web", CurrentPhase: "exploitation", Score: 10,
		OpenPorts: []int{80}, Tokens: []string{"tok"},
		Credentials:        []Credential{{Username: "u", Password: "p"}},
		PortServices:       map[string]string{"80": "http"},
		SitemapNodes:       3,
		ExecutedToolsCount: 7,
		ExecutedTechniques: []string{"decision_port_scanning"},
	}
	module := ModuleInfo{
		Name: "decision_x", Description: "d", Identifier: "T-1", Technique: "x",
		Phase: "reconnaissance", AttackID: "T1190",
		InputSchema: map[string]any{"type": "object"},
	}
	steeringMessage := SteeringMessage{
		ID: 7, ScanID: "s-1", Message: "focus on auth", CreatedAt: "2026-01-01T00:00:00Z",
	}
	moduleJob := ModuleJob{
		JobID: "j-1", Module: "decision_port_scanning", Status: "success",
		SubmittedAt: mustTime(t, "2026-01-01T00:00:00Z"),
		FinishedAt:  new(mustTime(t, "2026-01-01T00:05:00Z")),
		Result:      "r", Error: "e",
		Logs: []string{"started"},
	}
	serverInfo := ServerInfo{Version: "v", Backend: "sqlite", MaxScans: 2, ActiveScans: 1}
	scanSummary := ScanSummary{
		ID: "s1", Target: "t.example", Provider: "openrouter", Model: "m",
		Status: StatusFinished, CreatedAt: mustTime(t, "2026-01-01T00:00:00Z"),
		FinishedAt: new(mustTime(t, "2026-01-02T00:00:00Z")),
		Error:      "e", ReportReady: true, Result: "r",
	}

	pairs := []struct {
		schema string
		value  any
	}{
		{"ScanConfig", DefaultScanConfig()},
		{"ScanSummary", scanSummary},
		{"LogEntry", LogEntry{Category: LogCategoryTools, Text: "t"}},
		{"Finding", finding},
		{"TargetState", targetState},
		{"ModuleInfo", module},
		{"ModuleJob", moduleJob},
		{"SteeringMessage", steeringMessage},
		{"ServerInfo", serverInfo},
	}

	for _, pair := range pairs {
		raw, err := json.Marshal(pair.value)
		if err != nil {
			t.Fatalf("marshal %s DTO: %v", pair.schema, err)
		}
		var dtoKeys map[string]any
		if err := json.Unmarshal(raw, &dtoKeys); err != nil {
			t.Fatalf("unmarshal %s DTO: %v", pair.schema, err)
		}

		schemaRaw, err := json.Marshal(schemas[pair.schema])
		if err != nil {
			t.Fatalf("marshal %s schema: %v", pair.schema, err)
		}
		var schema struct {
			Properties map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(schemaRaw, &schema); err != nil {
			t.Fatalf("unmarshal %s schema: %v", pair.schema, err)
		}

		want := make([]string, 0, len(dtoKeys))
		for k := range dtoKeys {
			want = append(want, k)
		}
		sort.Strings(want)
		got := make([]string, 0, len(schema.Properties))
		for k := range schema.Properties {
			got = append(got, k)
		}
		sort.Strings(got)

		if len(got) == 0 {
			t.Errorf("schema %q has no properties entry in components.schemas", pair.schema)
			continue
		}
		if len(got) != len(want) {
			t.Errorf("schema %q key drift:\n spec: %v\n DTO:  %v", pair.schema, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("schema %q key drift: spec %q vs DTO %q", pair.schema, got[i], want[i])
			}
		}
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse time %q: %v", s, err)
	}
	return tm
}

// TestOpenAPISpecYAMLMatchesJSON proves the YAML mirror carries the same
// document as the JSON spec: both sides normalize through a JSON decode
// (the same recipe as TestOpenAPIYAMLFileInLockstep) and must be deeply
// equal.
func TestOpenAPISpecYAMLMatchesJSON(t *testing.T) {
	yamlRaw, err := OpenAPISpecYAML()
	if err != nil {
		t.Fatalf("OpenAPISpecYAML: %v", err)
	}
	var yamlDoc any
	if err := yaml.Unmarshal(yamlRaw, &yamlDoc); err != nil {
		t.Fatalf("OpenAPISpecYAML is not valid YAML: %v", err)
	}
	yamlJSON, err := json.Marshal(yamlDoc)
	if err != nil {
		t.Fatalf("re-marshal YAML: %v", err)
	}
	specRaw, err := OpenAPISpec()
	if err != nil {
		t.Fatalf("OpenAPISpec: %v", err)
	}
	var fromYAML, fromSpec any
	if err := json.Unmarshal(yamlJSON, &fromYAML); err != nil {
		t.Fatalf("decode YAML-derived JSON: %v", err)
	}
	if err := json.Unmarshal(specRaw, &fromSpec); err != nil {
		t.Fatalf("decode spec JSON: %v", err)
	}
	if !reflect.DeepEqual(fromYAML, fromSpec) {
		t.Fatal("OpenAPISpecYAML() drifted from OpenAPISpec()")
	}
}

// TestOpenAPISpecYAMLDeterministic pins the sync.Once cache: repeated calls
// return byte-identical bytes and a stable error, so regenerating
// openapi.yaml with cmd/genopenapi cannot churn diffs.
func TestOpenAPISpecYAMLDeterministic(t *testing.T) {
	first, err1 := OpenAPISpecYAML()
	second, err2 := OpenAPISpecYAML()
	if err1 != nil || err2 != nil {
		t.Fatalf("errors: %v / %v", err1, err2)
	}
	if len(first) == 0 {
		t.Fatal("OpenAPISpecYAML empty")
	}
	if string(first) != string(second) {
		t.Fatal("OpenAPISpecYAML not deterministic across calls")
	}
}
