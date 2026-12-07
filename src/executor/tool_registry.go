package executor

import (
	"fmt"
	"sort"
	"strings"
)

type ToolRegistry struct {
	sortedTools []ToolDefinition
}

func NewToolRegistry(decisions []Decision) *ToolRegistry {
	tools := make([]ToolDefinition, 0, len(decisions))
	for _, decision := range decisions {
		name := toolNameFromDecision(decision)
		description := decision.Description()

		tool := ToolDefinition{
			Name:        name,
			Description: description,
			Identifier:  decision.Identifier,
			Technique:   decision.Technique,
			Phase:       decisionPhase(decision.Phase),
			// The schema must be a plain top-level object: OpenAI-family
			// providers (OpenRouter included) reject oneOf/anyOf/allOf at
			// the root of tool parameter schemas with invalid_function_
			// parameters, which made every decision tool unusable there.
			// The ip/url/payload exclusivity constraint is expressed in the
			// description instead.
			InputSchema: map[string]any{
				"type": "object",
				"description": "Execution context or target parameters for the technique. " +
					"Provide exactly one of 'ip', 'url', or 'payload' at the top level.",
				"properties": map[string]any{
					"ip": map[string]any{
						"type":        "string",
						"description": "The target IP address.",
					},
					"url": map[string]any{
						"type":        "string",
						"description": "The target URL (optional).",
					},
					"session_id": map[string]any{
						"type":        "string",
						"description": "Optional session ID to test with a specific stored credential/role (e.g., 'admin', 'default'). If omitted, the request will be run unauthenticated first, then run a second time with the 'default' session.",
					},
					"payload": map[string]any{
						"type":        "object",
						"description": "Execution context or target parameters for the selected module (e.g. url, target, etc.). Cookies/State are handled automatically.",
					},
				},
			},
		}

		tools = append(tools, tool)
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Identifier < tools[j].Identifier
	})

	return &ToolRegistry{
		sortedTools: tools,
	}
}

func (r *ToolRegistry) ListTools() []ToolDefinition {
	result := make([]ToolDefinition, len(r.sortedTools))
	copy(result, r.sortedTools)
	return result
}

func toolNameFromDecision(decision Decision) string {
	normalized := strings.ToLower(decision.Technique)
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, " ", "_")
	builder := strings.Builder{}
	for _, r := range normalized {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			builder.WriteRune(r)
		}
	}
	name := strings.Trim(builder.String(), "_")
	if name == "" {
		name = decision.Identifier
	}
	return fmt.Sprintf("decision_%s", name)
}
