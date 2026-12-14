package agent

import (
	"context"
	"fmt"
	"strings"

	"charm.land/fantasy"
	"github.com/charmbracelet/log"

	"fire_starter/src/executor"
	"fire_starter/src/matrix"
)

// collectHelperVulnQueue assembles the queue of candidate findings for a
// target that still need helper validation: unresolved findings attached to
// the knowledge-graph target plus database-backed candidates for it.
func collectHelperVulnQueue(currentTarget string, kg *matrix.KnowledgeGraph) []matrix.VulnInfo {
	queue := make([]matrix.VulnInfo, 0)
	seen := make(map[string]bool)
	normalizedTarget := normalizeTarget(currentTarget)

	// One full-table fetch serves both passes below (the resolved-findings
	// scan and the candidate scan); each pass previously re-queried the DB.
	dbVulns, dbErr := matrix.GetVulnerabilities()

	resolvedFindings := make(map[string]bool)
	if dbErr == nil {
		for _, v := range dbVulns {
			if normalizeTarget(v.TargetDomain) == normalizedTarget {
				if v.Status == matrix.VulnerabilityStatusConfirmed || v.Status == matrix.VulnerabilityStatusInformational || v.Status == matrix.VulnerabilityStatusDisproven {
					resolvedFindings[strings.TrimSpace(v.Finding)] = true
				}
			}
		}
	}

	if t, ok := kg.GetTarget(normalizedTarget); ok {
		for _, finding := range t.Vulnerabilities {
			trimmed := strings.TrimSpace(finding)
			if trimmed != "" && !seen[trimmed] && !resolvedFindings[trimmed] {
				seen[trimmed] = true

				// Generate a consistent vuln_id hash
				vid := matrix.GenerateVulnID(matrix.HostScopeTarget(currentTarget), trimmed)

				queue = append(queue, matrix.VulnInfo{Finding: trimmed, VulnID: vid, Status: matrix.VulnerabilityStatusCandidate})
			}
		}
	}

	if dbErr == nil {
		for _, v := range dbVulns {
			if normalizeTarget(v.TargetDomain) != normalizedTarget {
				continue
			}
			if v.Status == matrix.VulnerabilityStatusCandidate {
				trimmed := strings.TrimSpace(v.Finding)
				if trimmed != "" && !seen[trimmed] && !resolvedFindings[trimmed] {
					seen[trimmed] = true
					queue = append(queue, v)
				}
			}
		}
	}

	return queue
}

// buildHelperHistory creates the opening history for a helper sub-agent run:
// a focused system message plus a user message carrying the finding to
// validate and the knowledge-graph snapshot for the target.
func buildHelperHistory(env *agentEnv, currentTarget string, finding string, origVulnID string) []fantasy.Message {
	var rawGraph []byte
	if rawBytes, err := env.kg.ToJSONWithoutTestCases(currentTarget); err == nil {
		rawGraph = rawBytes
	}
	prompt := fmt.Sprintf("You are a vulnerability helper sub-agent. Focus only on target '%s' and finding '%s' (vuln_id: %s). Use the available tools to validate exploitability and refine proof-of-concept evidence. DO NOT write your own custom tools or scripts; you must use the provided tools for testing. If this is a confirmed security vulnerability, call log_vulnerability with status='confirmed', severity='critical'|'high'|'medium'|'low'|'unknown', vuln_id, target, finding, exploitable yes/no and concise test_code, and supply cvss_vector (a CVSS 3.1 base vector such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) whenever the finding class admits a base score — the framework computes the score from it and that severity overrides yours. If this is a confirmed informational observation rather than a vulnerability, call log_vulnerability with status='informational' and severity='informational'. Make sure the 'finding' parameter contains a detailed description of how the issue works and step-by-step instructions to recreate it. For exposed credentials (e.g. .env leaks), do not set exploitable='yes' unless you successfully authenticate using the leaked credentials and include that evidence in test_code. If not enough evidence, do not log it as confirmed or informational. The queued finding text may describe a negative or inconclusive result. Confirm only if your own verification reproduces it; otherwise mark informational or disprove.", currentTarget, finding, origVulnID)

	history := []fantasy.Message{
		{Role: "system", Content: []fantasy.MessagePart{fantasy.TextPart{Text: "You are a focused vulnerability helper sub-agent. DO NOT write your own custom tools or scripts; you must use the provided tools for testing."}}},
		fantasy.NewUserMessage(prompt + "\n\nKnowledge Graph Snapshot:\n" + string(rawGraph)),
	}
	return history
}

// appendTextParts joins collected assistant text into the helper transcript.
func appendTextParts(out *strings.Builder, textParts []string) {
	for _, t := range textParts {
		if out.Len() > 0 {
			out.WriteString("\n")
		}
		out.WriteString(t)
	}
}

// toolDefToFunctionTool converts an executor tool definition into the fantasy
// tool shape the LLM layers consume — the single conversion site for the
// target loop's ranked tool selection and the helper sub-agents' tool sets.
func toolDefToFunctionTool(t executor.ToolDefinition) fantasy.FunctionTool {
	return fantasy.FunctionTool{
		Name:        t.Name,
		Description: t.Description,
		InputSchema: t.InputSchema,
	}
}

// runHelperToolCalls dispatches every tool call of a helper turn and wraps the
// results in a single tool message for the transcript. currentTarget is the
// target the helper validates; it scopes every dispatched tool call.
func runHelperToolCalls(ctx context.Context, env *agentEnv, toolCalls []fantasy.ToolCallContent, origVulnID string, currentTarget string) fantasy.Message {
	var toolResultParts []fantasy.MessagePart
	for _, tc := range toolCalls {
		log.Infof("Helper tool call: %s", tc.ToolName)
		toolResultParts = append(toolResultParts, dispatchToolResultPart(ctx, env, tc, origVulnID, currentTarget))
	}
	return fantasy.Message{
		Role:    "tool",
		Content: toolResultParts,
	}
}

// runVulnerabilityHelperSubAgent validates a single candidate finding against
// a target. It runs a short LLM loop over the provided tools (sharing the
// unified dispatch), then marks the finding disproven if no resolved status
// was logged within the iteration budget. The bool result reports an
// interrupted run (context cancelled or LLM generation failure): the
// candidate is left untouched — callers must not record it as validated.
func runVulnerabilityHelperSubAgent(ctx context.Context, env *agentEnv, currentTarget string, finding string, origVulnID string, activeTools []fantasy.Tool) (string, bool) {
	env.vulnLogged = false
	env.evidenceToolRuns = 0

	history := buildHelperHistory(env, currentTarget, finding, origVulnID)

	var out strings.Builder

	// interrupted marks exits that ended validation before any resolution:
	// context cancellation and LLM generation failures. In those states the
	// candidate was never actually tested, so it must stay queued (and its
	// graph string preserved) for a later pass to re-validate.
	interrupted := false

	for turn := 0; turn < 5; turn++ {
		if ctx.Err() != nil {
			interrupted = true
			break
		}
		if env.globalIters != nil && env.cfg.MaxIters > 0 && *env.globalIters >= env.cfg.MaxIters {
			log.Warnf("Helper sub-agent reached global MaxIters (%d). Stopping.", env.cfg.MaxIters)
			break
		}
		if env.globalIters != nil {
			*env.globalIters++
		}
		history = compactHistory(history, 6)
		resp, err := generateWithRetry(ctx, env.model, fantasy.Call{
			Prompt: history,
			Tools:  activeTools,
		}, 3)
		if err != nil {
			log.Errorf("Helper LLM error: %v", err)
			interrupted = true
			break
		}

		assistantMsg, textParts := buildAssistantMessage(resp, false)
		history = append(history, assistantMsg)

		toolCalls := resp.Content.ToolCalls()
		if len(toolCalls) == 0 {
			appendTextParts(&out, textParts)
			break
		}

		history = append(history, runHelperToolCalls(ctx, env, toolCalls, origVulnID, currentTarget))

		appendTextParts(&out, textParts)
	}

	if interrupted {
		log.Warnf("Helper interrupted before resolution; leaving candidate for re-validation: %s", origVulnID)
		return out.String(), interrupted
	}

	if !env.vulnLogged {
		log.Infof("Helper exhausted iterations without confirmed or informational finding, marking disproven for vuln_id=%s", origVulnID)
		if err := matrix.MarkVulnerabilityDisproven(origVulnID); err != nil {
			// The DB flip failed: the finding must not vanish from both the
			// queue and the database, so keep the graph string queued for
			// reprocessing (the row stays a candidate).
			log.Warnf("Failed to mark vuln_id=%s disproven: %v; keeping candidate queued for reprocessing", origVulnID, err)
			return out.String(), interrupted
		}
	}

	// The queued finding reached a terminal resolution either way; prune the
	// graph string so it is neither re-queued nor re-published in dumps.
	env.kg.RemoveVulnerability(currentTarget, finding)
	return out.String(), interrupted
}
