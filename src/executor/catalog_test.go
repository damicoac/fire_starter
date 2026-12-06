package executor_test

import (
	"strings"
	"testing"

	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	modules "fire_starter/src/modules/core"
)

// TestCatalog_DecisionsMatchModules asserts every decision in decisions.json
// has a registered module and vice versa, a valid phase, and a unique
// non-empty per-tool description containing the technique name.
func TestCatalog_DecisionsMatchModules(t *testing.T) {
	decisions, err := executor.LoadDecisions()
	if err != nil {
		t.Fatalf("LoadDecisions failed: %v", err)
	}
	if len(decisions) == 0 {
		t.Fatal("no decisions loaded")
	}

	ex, err := executor.New(decisions)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	declared := ex.RegisteredTechniques()

	registered := make(map[string]bool)
	for _, m := range modules.RegisteredModuleTechniques() {
		registered[m] = true
	}

	identifiers := make(map[string]bool, len(decisions))
	descriptions := make(map[string]bool, len(decisions))
	for _, d := range decisions {
		technique := strings.ToLower(strings.TrimSpace(d.Technique))

		if _, ok := registered[technique]; !ok {
			t.Errorf("decision %s (%s): no registered module for technique %q", d.Identifier, d.Technique, d.Technique)
		}
		if !declared[technique] {
			t.Errorf("decision %s (%s): technique %q missing from executor registry", d.Identifier, d.Technique, d.Technique)
		}

		if identifiers[d.Identifier] {
			t.Errorf("duplicate decision identifier %q", d.Identifier)
		}
		identifiers[d.Identifier] = true

		if descriptions[d.Description()] {
			t.Errorf("decision %s (%s): duplicate description", d.Identifier, d.Technique)
		}
		descriptions[d.Description()] = true

		if !validPhase(d.Phase) {
			t.Errorf("decision %s (%s): invalid phase %q", d.Identifier, d.Technique, d.Phase)
		}

		desc := strings.ToLower(d.Description())
		if strings.TrimSpace(desc) == "" {
			t.Errorf("decision %s (%s): empty description", d.Identifier, d.Technique)
		}
		if !strings.Contains(desc, strings.ToLower(d.Technique)) {
			t.Errorf("decision %s (%s): description does not contain the technique name", d.Identifier, d.Technique)
		}
	}

	for m := range registered {
		if !declared[m] {
			t.Errorf("registered module %q has no matching decision entry", m)
		}
	}
	for m := range declared {
		if !registered[m] {
			t.Errorf("decision technique %q has no registered module", m)
		}
	}
}

func validPhase(phase string) bool {
	switch matrix.Phase(phase) {
	case matrix.PhasePreEngagement, matrix.PhaseReconnaissance, matrix.PhaseScanning,
		matrix.PhaseVulnerabilityAnalysis, matrix.PhaseExploitation, matrix.PhasePostExploitation,
		matrix.PhaseReporting:
		return true
	default:
		return false
	}
}
