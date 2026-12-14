package executor

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

type Decision struct {
	UseCase              string `json:"use_case"`
	Technique            string `json:"technique"`
	Function             string `json:"function"`
	ProblemTheToolSolves string `json:"problem_the_tool_solves"`
	Identifier           string `json:"identifier"`
	Phase                string `json:"phase,omitempty"`
	AttackID             string `json:"attack_id,omitempty"`
}

type DecisionData struct {
	Decisions []Decision `json:"decisions"`
}

// Description renders the per-tool LLM description from the decision's own
// data; NewToolRegistry uses it for each tool's description.
func (d Decision) Description() string {
	return fmt.Sprintf(
		"%s (id %s). Use case: %s. Problem solved: %s. Implements: %s",
		d.Technique, d.Identifier, d.UseCase, d.ProblemTheToolSolves, d.Function,
	)
}

type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Identifier  string         `json:"identifier"`
	Technique   string         `json:"technique"`
	Phase       string         `json:"phase,omitempty"`
	InputSchema map[string]any `json:"input_schema"`
}

//go:embed decisions.json
var embeddedDecisions []byte

// LoadDecisions parses the decisions catalog embedded at build time from
// src/executor/decisions.json into a slice of Decisions.
func LoadDecisions() ([]Decision, error) {
	var data DecisionData
	if err := json.Unmarshal(embeddedDecisions, &data); err != nil {
		return nil, err
	}
	return data.Decisions, nil
}

// attackIDByTool maps registry decision tool names (toolNameFromDecision) to
// their MITRE ATT&CK IDs, built once from the embedded catalog on first use.
var (
	attackIDOnce   sync.Once
	attackIDByTool map[string]string
)

// AttackIDForTool resolves the MITRE ATT&CK technique ID recorded for a
// registry decision tool name (e.g. "decision_sql_injection_testing" ->
// "T1190"). Returns an empty string for unknown tools; the empty ID is always
// acceptable.
func AttackIDForTool(toolName string) string {
	attackIDOnce.Do(func() {
		attackIDByTool = make(map[string]string)
		decisions, err := LoadDecisions()
		if err != nil {
			return
		}
		for _, d := range decisions {
			if name := toolNameFromDecision(d); d.AttackID != "" && name != "" {
				attackIDByTool[name] = d.AttackID
			}
		}
	})
	return attackIDByTool[toolName]
}
