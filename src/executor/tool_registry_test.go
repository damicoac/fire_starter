package executor

import (
	"strings"
	"testing"
)

func TestToolRegistry_SortsByIdentifier(t *testing.T) {
	decisions := []Decision{
		{Identifier: "002", Technique: "port_scanning", UseCase: "u2", Function: "f2", ProblemTheToolSolves: "p2"},
		{Identifier: "001", Technique: "google_dorking", UseCase: "u1", Function: "f1", ProblemTheToolSolves: "p1"},
	}

	registry := NewToolRegistry(decisions)
	tools := registry.ListTools()

	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(tools))
	}
	if tools[0].Identifier != "001" || tools[1].Identifier != "002" {
		t.Fatalf("expected tools sorted by identifier, got %q then %q", tools[0].Identifier, tools[1].Identifier)
	}
	if tools[1].Name != "decision_port_scanning" {
		t.Fatalf("expected normalized tool name, got %q", tools[1].Name)
	}
	if tools[1].Technique != "port_scanning" {
		t.Fatalf("expected preserved technique, got %q", tools[1].Technique)
	}
}

func TestToolRegistry_ListToolsReturnsCopy(t *testing.T) {
	registry := NewToolRegistry([]Decision{{Identifier: "001", Technique: "google_dorking", UseCase: "u", Function: "f", ProblemTheToolSolves: "p"}})

	first := registry.ListTools()
	first[0].Name = "tampered"

	second := registry.ListTools()
	if second[0].Name == "tampered" {
		t.Fatal("expected ListTools to return a copy, but mutation leaked")
	}
}

func TestToolNameFromDecision_NormalizationAndFallback(t *testing.T) {
	name := toolNameFromDecision(Decision{Identifier: "123", Technique: "  SQL Injection-Test!  "})
	if name != "decision_sql_injection_test" {
		t.Fatalf("unexpected normalized name %q", name)
	}

	fallback := toolNameFromDecision(Decision{Identifier: "999", Technique: "***"})
	if fallback != "decision_999" {
		t.Fatalf("unexpected fallback name %q", fallback)
	}
}

func TestToolNameFromDecision_TrimsUnderscoresAndSpecialChars(t *testing.T) {
	name := toolNameFromDecision(Decision{Identifier: "777", Technique: "__GraphQL---INTROSPECTION!!__"})
	if name != "decision_graphql___introspection" {
		t.Fatalf("unexpected normalized name %q", name)
	}
}

func TestToolRegistry_InputSchemaStrictObjectContract(t *testing.T) {
	registry := NewToolRegistry([]Decision{{Identifier: "001", Technique: "google_dorking", UseCase: "u", Function: "f", ProblemTheToolSolves: "p"}})
	tools := registry.ListTools()
	if len(tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(tools))
	}

	// OpenAI-family providers reject oneOf/anyOf/allOf (and enum/const/not)
	// at the ROOT of tool parameter schemas, so the schema must be a plain
	// object with the exclusivity constraint carried in its description.
	if _, bad := tools[0].InputSchema["anyOf"]; bad {
		t.Fatalf("InputSchema must not carry a root-level anyOf (rejected as invalid_function_parameters)")
	}
	if tools[0].InputSchema["type"] != "object" {
		t.Fatalf("InputSchema type = %v, want object", tools[0].InputSchema["type"])
	}
	desc, _ := tools[0].InputSchema["description"].(string)
	for _, key := range []string{"ip", "url", "payload"} {
		if !strings.Contains(desc, "'"+key+"'") {
			t.Fatalf("schema description %q must mention exclusivity key %q", desc, key)
		}
	}
	props, ok := tools[0].InputSchema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("expected properties map, got %T", tools[0].InputSchema["properties"])
	}
	for _, key := range []string{"ip", "url", "payload"} {
		if _, ok := props[key]; !ok {
			t.Fatalf("properties missing %q", key)
		}
	}
}
