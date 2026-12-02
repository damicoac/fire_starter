package matrix

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// Phase represents a professional red team engagement phase
type Phase string

const (
	PhasePreEngagement         Phase = "pre-engagement"
	PhaseReconnaissance        Phase = "reconnaissance"
	PhaseScanning              Phase = "scanning-enumeration"
	PhaseVulnerabilityAnalysis Phase = "vulnerability-analysis"
	PhaseExploitation          Phase = "exploitation"
	PhasePostExploitation      Phase = "post-exploitation"
	PhaseReporting             Phase = "reporting"
)

// IsValidPhase reports whether the given phase name matches a defined
// engagement phase. Used to hard-fail on catalog drift at startup.
func IsValidPhase(phase string) bool {
	switch Phase(phase) {
	case PhasePreEngagement, PhaseReconnaissance, PhaseScanning,
		PhaseVulnerabilityAnalysis, PhaseExploitation, PhasePostExploitation,
		PhaseReporting:
		return true
	}
	return false
}

// PhaseRank maps an engagement phase to its ordinal position in the
// lifecycle (PreEngagement=0 … Reporting=6); unknown or empty phases rank 0.
// Must stay aligned with the constant order above; NextPhase moves between
// adjacent ranks.
func PhaseRank(p Phase) int {
	switch p {
	case PhaseReconnaissance:
		return 1
	case PhaseScanning:
		return 2
	case PhaseVulnerabilityAnalysis:
		return 3
	case PhaseExploitation:
		return 4
	case PhasePostExploitation:
		return 5
	case PhaseReporting:
		return 6
	default: // PhasePreEngagement, unknown, empty
		return 0
	}
}

type Decision struct {
	UseCase              string         `json:"use_case"`
	Technique            string         `json:"technique"`
	Function             string         `json:"function"`
	ProblemTheToolSolves string         `json:"problem_the_tool_solves"`
	Identifier           string         `json:"identifier"`
	Payload              map[string]any `json:"payload,omitempty"`
	Phase                string         `json:"phase,omitempty"`
	AttackID             string         `json:"attack_id,omitempty"`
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

// ReadDecisionsFile returns the decisions catalog. When path is non-empty and
// the file exists on disk, the on-disk file wins; otherwise the embedded copy
// (kept in sync with src/matrix/decisions.json at build time) is returned so
// packaged binaries keep working without the source tree.
func ReadDecisionsFile(path string) ([]byte, error) {
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			return os.ReadFile(path)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	return embeddedDecisions, nil
}

// LoadDecisions reads and parses the decisions configuration into a slice of Decisions.
func LoadDecisions(path ...string) ([]Decision, error) {
	p := "src/matrix/decisions.json"
	if len(path) > 0 && path[0] != "" {
		p = path[0]
	}
	bytes, err := ReadDecisionsFile(p)
	if err != nil {
		return nil, err
	}
	var data DecisionData
	if err := json.Unmarshal(bytes, &data); err != nil {
		return nil, err
	}
	return data.Decisions, nil
}

// attackIDByTool maps decision technique names to their MITRE ATT&CK IDs,
// built once from the embedded catalog on first use.
var (
	attackIDOnce   sync.Once
	attackIDByTool map[string]string
)

// AttackIDForTool resolves the MITRE ATT&CK technique ID recorded for a
// decision tool name (e.g. "sql_injection_testing" -> "T1190"). Returns an
// empty string for unknown tools; the empty ID is always acceptable.
func AttackIDForTool(toolName string) string {
	attackIDOnce.Do(func() {
		attackIDByTool = make(map[string]string)
		decisions, err := LoadDecisions()
		if err != nil {
			return
		}
		for _, d := range decisions {
			if d.AttackID != "" && d.Technique != "" {
				attackIDByTool[d.Technique] = d.AttackID
			}
		}
	})
	return attackIDByTool[toolName]
}

func NextPhase(current Phase) Phase {
	switch current {
	case PhasePreEngagement:
		return PhaseReconnaissance
	case PhaseReconnaissance:
		return PhaseScanning
	case PhaseScanning:
		return PhaseVulnerabilityAnalysis
	case PhaseVulnerabilityAnalysis:
		return PhaseExploitation
	case PhaseExploitation:
		return PhasePostExploitation
	case PhasePostExploitation:
		return PhaseReporting
	default:
		return PhaseReporting
	}
}
