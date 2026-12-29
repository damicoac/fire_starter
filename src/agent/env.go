package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"charm.land/fantasy"
	"github.com/charmbracelet/log"

	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"fire_starter/src/scope"
)

// agentEnv carries the dependencies shared by the orchestration loop, the
// per-target agent loop, and the vulnerability helper sub-agents. It replaces
// the former long parameter lists on runTargetAgent and
// runVulnerabilityHelperSubAgent.
//
// The target a loop is operating on is threaded as an explicit currentTarget
// parameter through dispatchToolCall and its callees (no mutable env field):
// knowledge-graph queries, DB attribution, and helper evidence checks must
// never scope to a stale target. vulnLogged mirrors the helper sub-agent's
// "finding logged" outcome and is reset by every helper run.
// httpRequestState holds the run-level decision_http_request gate
// bookkeeping: burned gate keys survive target switches while the
// has-executed flag and fingerprints are reseeded for each target loop.
// helperProcessed remembers findings already validated by a helper sub-agent
// during this run so post-loop processing does not repeat them.
// runStartedAt is the UTC instant the orchestration run began; post-loop
// helper scoping treats DB rows minted at or after it as in-scope even when
// their host was never scheduled this run. Zero (direct env literals in
// tests) disables the recency arm.
type agentEnv struct {
	cfg              Config
	model            fantasy.LanguageModel
	kg               *matrix.KnowledgeGraph
	executor         *executor.Real
	initialTarget    string
	allowlist        map[string]bool
	scopeGuard       *scope.Guard
	toolStageByName  map[string]matrix.Phase
	globalIters      *int
	payloadHashes    map[string]bool
	vulnLogged       bool
	httpRequestState *httpRequestGateState
	helperProcessed  map[string]bool
	runStartedAt     time.Time

	// evidenceToolRuns counts successful technique-tool executions in the
	// current helper session; log_vulnerability may not confirm a finding
	// until at least one verification run succeeded.
	evidenceToolRuns int

	// persistErrors counts failed database writes during the run (e.g. payload
	// executions lost to lock contention after retries). The final report
	// surfaces the count so silent evidence loss is visible to the operator.
	persistErrors int

	// steeringCursor is the last consumed operator-steering row id for the
	// active scan; ListSteeringMessages(afterID) returns only newer rows, so
	// a row is injected into the transcript exactly once per run.
	steeringCursor int64
}

// dispatchToolCall executes a single tool call and returns the result text for
// the LLM transcript. It is the single dispatch site shared by the per-target
// agent loop and the vulnerability helper sub-agent: the target loop passes an
// empty origVulnID, while the helper passes the vuln_id of the finding under
// validation so log_vulnerability updates the original record. currentTarget
// is the target the calling loop operates on; it scopes knowledge-graph
// queries, vulnerability attribution, and helper evidence checks.
func dispatchToolCall(ctx context.Context, env *agentEnv, call fantasy.ToolCallContent, origVulnID string, currentTarget string) string {
	helperMode := origVulnID != ""

	// Helpers validate findings; only the orchestrator target loop may
	// complete a target. (The target loop intercepts target_completed in
	// splitSubmitToolCall before dispatch, so this only fires for helpers.)
	if helperMode && call.ToolName == "target_completed" {
		return "TOOL_ERROR: helper sub-agent cannot complete the orchestrator target."
	}

	if !helperMode {
		logToolSelected(env, call.ToolName)
	}

	switch call.ToolName {
	case "advance_target_phase":
		return dispatchAdvanceTargetPhase(env, call, helperMode)
	case "log_vulnerability":
		return dispatchLogVulnerability(env, call, origVulnID, helperMode, currentTarget)
	case "query_knowledge_graph":
		return dispatchQueryKnowledgeGraph(env, call, currentTarget)
	}
	return dispatchTechniqueTool(ctx, env, call, helperMode, currentTarget)
}

// logToolSelected emits the TOOL_SELECTED phase-attribution log line,
// resolving the tool's stage from the run's toolStageByName map
// (reconnaissance when unknown). Shared by the target loop's dispatch and its
// submit-turn logging.
func logToolSelected(env *agentEnv, toolName string) {
	selectedPhase := matrix.PhaseReconnaissance
	if stage, ok := env.toolStageByName[toolName]; ok {
		selectedPhase = stage
	}
	log.Infof("TOOL_SELECTED tool=%s phase=%s", toolName, selectedPhase)
}

// dispatchToolResultPart dispatches one tool call and wraps the result text as
// a tool-result part for the transcript. The shared construction site for the
// target loop's per-turn dispatch and the helper sub-agent's turn dispatch.
func dispatchToolResultPart(ctx context.Context, env *agentEnv, tc fantasy.ToolCallContent, origVulnID, currentTarget string) fantasy.ToolResultPart {
	res := dispatchToolCall(ctx, env, tc, origVulnID, currentTarget)
	return fantasy.ToolResultPart{
		ToolCallID: tc.ToolCallID,
		Output:     fantasy.ToolResultOutputContentText{Text: res},
	}
}

// dispatchAdvanceTargetPhase advances a target to the next red team phase. The
// target loop additionally refuses to leave the exploitation phase while
// candidate findings remain unresolved for that target.
func dispatchAdvanceTargetPhase(env *agentEnv, call fantasy.ToolCallContent, helperMode bool) string {
	var args map[string]any
	if err := json.Unmarshal([]byte(call.Input), &args); err != nil {
		return "TOOL_ERROR: Invalid JSON input."
	}
	tStr, ok := args["target"].(string)
	if !ok || tStr == "" {
		if helperMode {
			return "TOOL_ERROR: Missing target."
		}
		return "TOOL_ERROR: Missing or empty target string."
	}
	normalizedTarget := normalizeTarget(tStr)
	if !helperMode {
		if blocked, reason := blockedByUnresolvedCandidates(env.kg, normalizedTarget); blocked {
			return reason
		}
	}
	newPhase := env.kg.AdvanceTargetPhase(normalizedTarget)
	if helperMode {
		log.Infof("Helper advanced target phase: target=%s new_phase=%s", tStr, newPhase)
	} else {
		log.Infof("TARGET_PHASE_ADVANCED target=%s new_phase=%s", tStr, newPhase)
	}
	return "Target advanced to next phase successfully."
}

// blockedByUnresolvedCandidates reports whether the target still carries
// candidate findings that must be resolved before the exploitation phase can
// be left.
func blockedByUnresolvedCandidates(kg *matrix.KnowledgeGraph, normalizedTarget string) (bool, string) {
	if kg.GetTargetPhase(normalizedTarget) != matrix.PhaseExploitation {
		return false, ""
	}
	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		return true, fmt.Sprintf("TOOL_ERROR: failed to query vulnerabilities before phase transition: %v", err)
	}
	for _, v := range vulns {
		if normalizeTarget(v.TargetDomain) == normalizedTarget && v.Status == matrix.VulnerabilityStatusCandidate {
			return true, "TOOL_ERROR: cannot advance to post-exploitation while candidate findings remain unresolved for this target. Confirm, mark informational, or disprove each finding first."
		}
	}
	return false, ""
}

// dispatchLogVulnerability logs or updates a resolved finding. Helper mode
// reuses the original vuln_id so the existing record is updated in place.
// Provenance is resolved here against the live knowledge graph and passed
// explicitly; there is no package-global resolver hook.
func dispatchLogVulnerability(env *agentEnv, call fantasy.ToolCallContent, origVulnID string, helperMode bool, currentTarget string) string {
	var args map[string]any
	if err := json.Unmarshal([]byte(call.Input), &args); err != nil {
		return "TOOL_ERROR: Invalid JSON input."
	}
	if helperMode {
		return logHelperVulnerability(env, currentTarget, origVulnID, args)
	}
	return logTargetLoopVulnerability(env, args)
}

// persistFinding validates one resolved finding's inputs, resolves its attack
// technique against the live knowledge graph, and writes the row via
// matrix.LogVulnerabilityWithStatus. It returns the tool-facing result string
// and whether the row was persisted; callers apply their own post-success
// deltas (helper evidence bookkeeping, loop knowledge-graph pruning).
func persistFinding(env *agentEnv, vulnID, target, finding, testCode, exploitable, status, severity string, evidence matrix.VulnEvidence) (string, bool) {
	if validationErr := validateVulnerabilityLogInput(vulnID, target, finding, testCode, exploitable, status, severity); validationErr != nil {
		return fmt.Sprintf("TOOL_ERROR: %v", validationErr), false
	}
	evidence.AttackTechnique = matrix.ResolveAttackTechnique(env.kg, vulnID, target, finding)
	if err := matrix.LogVulnerabilityWithStatus(vulnID, target, finding, testCode, exploitable, status, severity, evidence); err != nil {
		return fmt.Sprintf("TOOL_ERROR: failed to log vulnerability: %v", err), false
	}
	return "Finding logged with resolved status.", true
}

// logHelperVulnerability updates the original vulnerability record, keeping
// the vuln_id assigned when the candidate finding was first queued.
func logHelperVulnerability(env *agentEnv, currentTarget string, origVulnID string, args map[string]any) string {
	targetStr, okTarget := args["target"].(string)
	fnd, okFnd := args["finding"].(string)
	testCode, okTest := args["test_code"].(string)
	exploitable, okExploit := args["exploitable"].(string)
	status, okStatus := args["status"].(string)
	severity, okSev := args["severity"].(string)

	if !okTarget || !okFnd || !okTest || !okExploit || !okStatus || !okSev {
		return "TOOL_ERROR: Invalid parameter types provided. All parameters must be strings."
	}

	// cvss_vector is optional: when the helper supplies a CVSS 3.1 vector the
	// deterministic base score replaces the free-text severity at persistence
	// time (matrix.LogVulnerabilityWithStatus).
	cvssVector, _ := args["cvss_vector"].(string)

	// Update the existing vulnerability record keeping the ID the same.
	// Validated here (persistFinding re-validates the same pure check) so a
	// malformed payload wins over the evidence gate below, matching the
	// original check order.
	if validationErr := validateVulnerabilityLogInput(origVulnID, targetStr, fnd, testCode, exploitable, status, severity); validationErr != nil {
		return fmt.Sprintf("TOOL_ERROR: %v", validationErr)
	}

	// A helper may only confirm a finding it has actually verified with at
	// least one successful technique-tool run in this session.
	if status == matrix.VulnerabilityStatusConfirmed && env.evidenceToolRuns == 0 {
		return "TOOL_ERROR: cannot mark confirmed without at least one successful verification tool run this session; re-verify or use status informational/disprove."
	}
	// The row was queued for the calling loop's target, so its target_domain
	// must not move: persisting the raw LLM target here was the last
	// non-host-scoped writer and broke helper re-resolution keyed on the
	// queued host. targetStr stays for input validation and response text
	// only.
	persistedTarget := matrix.HostScopeTarget(currentTarget)
	res, ok := persistFinding(env, origVulnID, persistedTarget, fnd, testCode, exploitable, status, severity, matrix.VulnEvidence{CVSSVector: cvssVector})
	if ok {
		env.vulnLogged = true
	}
	return res
}

// logTargetLoopVulnerability logs a new resolved finding, deriving the vuln_id
// from the target and finding text so the naming convention stays consistent.
// On success the matching knowledge-graph string is pruned: an
// orchestrator-confirmed finding must stop re-queueing as a candidate,
// republishing in intelligence dumps, or counting toward target completion.
// Only exact-text matches prune; reworded duplicates are an accepted
// limitation.
func logTargetLoopVulnerability(env *agentEnv, args map[string]any) string {
	targetStr, _ := args["target"].(string)
	finding, _ := args["finding"].(string)
	testCode, _ := args["test_code"].(string)
	exploitable, _ := args["exploitable"].(string)
	status, _ := args["status"].(string)
	severity, _ := args["severity"].(string)

	// Enforce consistent vuln_id naming convention; key on the host so these
	// rows match the helper-queue ids computed from the scheduled target.
	hostTarget := matrix.HostScopeTarget(targetStr)
	vulnID := matrix.GenerateVulnID(hostTarget, finding)
	res, ok := persistFinding(env, vulnID, hostTarget, finding, testCode, exploitable, status, severity, matrix.VulnEvidence{})
	if ok {
		env.kg.RemoveVulnerability(targetStr, finding)
	}
	return res
}

// dispatchQueryKnowledgeGraph answers a knowledge-graph intelligence query.
func dispatchQueryKnowledgeGraph(env *agentEnv, call fantasy.ToolCallContent, currentTarget string) string {
	var qArgs map[string]any
	if err := json.Unmarshal([]byte(call.Input), &qArgs); err != nil {
		return "TOOL_ERROR: Invalid JSON input."
	}
	qType, _ := qArgs["query_type"].(string)

	var resBytes []byte
	var err error
	switch qType {
	case "ips":
		resBytes, err = json.Marshal(env.kg.GetIPTargets())
	case "urls":
		resBytes, err = json.Marshal(env.kg.GetURLTargets())
	case "ports":
		resBytes, err = json.Marshal(env.kg.GetTargetPorts())
	case "credentials":
		// Scoped like the per-target dump rule (D1): only the current
		// target's secrets are ever LLM-visible.
		if currentTarget == "" {
			return "TOOL_ERROR: no active target; credential queries are scoped to the current target."
		}
		resBytes, err = json.Marshal(env.kg.GetCredentials(currentTarget))
	case "vulnerabilities":
		vulns, verr := matrix.GetVulnerabilities()
		if verr != nil {
			resBytes, err = json.Marshal(map[string]string{"error": fmt.Sprintf("failed to query vulnerabilities: %v", verr)})
		} else {
			// test_code is raw payload JSON and can embed harvested
			// secrets; scrub with the same redaction the report dumps
			// use (TestCode + Finding) before rows reach the LLM.
			redact := env.kg.SecretRedactor()
			for i := range vulns {
				vulns[i].TestCode = redact(vulns[i].TestCode)
				vulns[i].Finding = redact(vulns[i].Finding)
			}
			resBytes, err = json.Marshal(vulns)
		}
	case "tokens":
		// Scoped like the per-target dump rule (D1): token queries are
		// limited to the current target's host; a path on the current
		// host is fine, other hosts are not.
		if currentTarget == "" {
			return "TOOL_ERROR: no active target; token queries are scoped to the current target."
		}
		queryTarget := currentTarget
		if target, _ := qArgs["target"].(string); target != "" {
			if !isVerificationTarget(target, currentTarget) {
				return fmt.Sprintf("TOOL_ERROR: token queries are limited to the current target %s.", matrix.HostScopeTarget(currentTarget))
			}
			queryTarget = target
		}
		resBytes, err = json.Marshal(env.kg.GetTokensForTarget(queryTarget))
	default:
		resBytes, err = env.kg.ToJSONWithoutTestCases(currentTarget)
	}
	if err != nil {
		resBytes = []byte(fmt.Sprintf("{\"error\": \"failed to marshal result: %v\"}", err))
	}
	return string(resBytes)
}

// isVerificationTarget reports whether a technique-tool run against
// runTarget counts as verification evidence for a helper working on
// helperTarget. Compared at host scope: findings and helper targets key on
// the host while tool payloads naturally carry full URLs.
func isVerificationTarget(runTarget, helperTarget string) bool {
	return matrix.HostScopeTarget(runTarget) == matrix.HostScopeTarget(helperTarget)
}

// dispatchTechniqueTool executes a registered technique module. The payload is
// whitelist-checked, deduplicated, and run across the selected session
// variants; intelligence is extracted from every successful execution. A
// panicking module is contained here — the panic converts into a tool error
// the LLM can read and the stack lands in the debug log, so one defective
// module cannot kill the whole worker process mid-engagement.
func dispatchTechniqueTool(ctx context.Context, env *agentEnv, call fantasy.ToolCallContent, helperMode bool, currentTarget string) (res string) {
	defer func() {
		if r := recover(); r != nil {
			log.Debugf("tool panic stack: %s", debug.Stack())
			res = fmt.Sprintf("TOOL_ERROR: tool panicked: %v", r)
		}
	}()
	var args map[string]any
	if call.Input != "" {
		if err := json.Unmarshal([]byte(call.Input), &args); err != nil {
			return fmt.Sprintf("TOOL_ERROR: Failed to parse tool input JSON: %v", err)
		}
	}

	payload := mergeToolPayload(args)

	// Scope enforcement is always-on in production (configureTargetScope
	// installs the guard): every target-bearing value in the payload must
	// resolve inside the engagement scope, and hostnames that resolve to
	// nothing fail closed. A nil guard (direct env literals in tests) skips
	// the check.
	if env.scopeGuard != nil {
		if err := env.scopeGuard.AllowPayload(payload); err != nil {
			return "TOOL_ERROR: blocked by scope policy: " + err.Error() + ". Allowed IPs: " + strings.Join(env.scopeGuard.AllowedIPs(), ", ")
		}
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		log.Errorf("Failed to marshal payload: %v", err)
	}
	payloadHash := fmt.Sprintf("%s|%s", call.ToolName, string(payloadBytes))
	// Resolve the effective target before the dedupe check: the persisted
	// hash lookup is target-scoped and the cached-evidence comparison and the
	// execution path below all share this value.
	targetUsed := targetUsedFromPayload(env.initialTarget, payload)
	isExec, _ := matrix.IsPayloadExecuted(payloadHash, targetUsed)
	if env.payloadHashes[payloadHash] || isExec {
		if helperMode {
			// A cached success — in-session or stale persisted
			// payload-hash hit — does NOT count as verification evidence:
			// the confirm gate (logHelperVulnerability) only accepts a
			// fresh successful run from this session against the finding's
			// target, so a stale DB row can never satisfy it.
			return "=== TOOL EXECUTION SUMMARY ===\n[Session: default] This exact tool and payload already executed successfully earlier in this engagement; cached successes do not count as verification evidence — run a fresh verification (vary the parameters) against the finding's target, or use status informational/disprove."
		}
		return "TOOL_ERROR: You have already successfully executed this tool with this exact payload. Please choose a different target, a different tool, different parameters, or advance the phase."
	}

	sessionsToTest := selectSessions(env, call.ToolName, args, targetUsed)

	summaries := executeToolAcrossSessions(ctx, env, call, payload, targetUsed, sessionsToTest, payloadHash, helperMode, currentTarget)
	return fmt.Sprintf("=== TOOL EXECUTION SUMMARY ===\n%s", strings.Join(summaries, "\n\n"))
}

// executeToolAcrossSessions runs one tool payload against every selected
// session variant and collects per-session summaries.
func executeToolAcrossSessions(ctx context.Context, env *agentEnv, call fantasy.ToolCallContent, payload map[string]any, targetUsed string, sessionsToTest []string, payloadHash string, helperMode bool, currentTarget string) []string {
	var allSummaries []string

	for _, sess := range sessionsToTest {
		// Clone payload so we don't bleed state between loop iterations
		iterPayload := clonePayload(payload)
		applySessionContext(env, iterPayload, sess, targetUsed)

		resultData, execErr := env.executor.ExecuteByToolName(ctx, call.ToolName, iterPayload, func(s string) {
			log.Debug(s)
		})

		if execErr != nil {
			errStr := fmt.Sprintf("TOOL_ERROR (Session: %s): %v", sess, execErr)
			allSummaries = append(allSummaries, errStr)
			if helperMode {
				log.Debugf("Helper tool execution failed: tool=%s session=%s error=%s", call.ToolName, sess, errStr)
			} else {
				log.Debugf("TOOL_RESULT tool=%s session=%s status=error result=%s", call.ToolName, sess, errStr)
			}
			continue
		}

		if helperMode && isVerificationTarget(targetUsed, currentTarget) {
			// Successful technique-tool runs against the finding's target are
			// the verification evidence a helper must produce before it may
			// confirm a finding.
			env.evidenceToolRuns++
		}
		env.payloadHashes[payloadHash] = true
		if err := matrix.RecordPayloadExecuted(payloadHash, call.ToolName, targetUsed); err != nil {
			env.persistErrors++
			log.Warnf("Failed to persist executed payload hash %s (tool=%s target=%s): %v", payloadHash, call.ToolName, targetUsed, err)
		}
		markToolExecuted(env.kg, iterPayload, call.ToolName)

		var beforeGraph matrix.KnowledgeSnapshot
		if !helperMode {
			beforeGraph = env.kg.Snapshot()
		}

		summary, _, extractErr := env.kg.ExtractIntelligence(ctx, env.model, call.ToolName, targetUsed, iterPayload, resultData)
		if extractErr != nil {
			if helperMode {
				log.Warnf("Helper intelligence extraction failed: %v. Running deterministic structural extraction fallback.", extractErr)
			} else {
				log.Warnf("Intelligence extraction failed: %v. Running deterministic structural extraction fallback.", extractErr)
			}
			env.kg.StructuralExtract(call.ToolName, targetUsed, iterPayload, resultData)
			summary = fmt.Sprintf("Tool executed successfully; LLM extraction failed (%v), structural intelligence extracted.", extractErr)
		}

		if err := matrix.LogExecution(targetUsed, resultData); err != nil {
			log.Warnf("Failed to log execution to the findings database: %v", err)
		}

		if helperMode {
			log.Infof("Helper tool execution success: tool=%s session=%s summary=%q", call.ToolName, sess, summary)
		} else {
			afterGraph := env.kg.Snapshot()
			if call.ToolName == "decision_http_request" {
				applyHTTPRequestGate(env, currentTarget)
			}
			log.Infof("KNOWLEDGE_GRAPH_UPDATE tool=%s session=%s delta=%s snapshot=%s", call.ToolName, sess, snapshotDelta(beforeGraph, afterGraph), summarizeSnapshot(afterGraph))
			log.Infof("TOOL_EXECUTION_SUMMARY tool=%s target=%s session=%s summary=%q", call.ToolName, targetUsed, sess, summary)
		}
		allSummaries = append(allSummaries, fmt.Sprintf("[Session: %s] %s", sess, summary))
	}

	return allSummaries
}

// markToolExecuted records tool execution against every target identifier
// present in the payload.
func markToolExecuted(kg *matrix.KnowledgeGraph, payload map[string]any, toolName string) {
	if t, ok := payload["target"].(string); ok && strings.TrimSpace(t) != "" {
		kg.MarkToolExecuted(strings.TrimSpace(t), toolName)
	}
	if u, ok := payload["url"].(string); ok && strings.TrimSpace(u) != "" {
		kg.MarkToolExecuted(strings.TrimSpace(u), toolName)
	}
	if ip, ok := payload["ip"].(string); ok && strings.TrimSpace(ip) != "" {
		kg.MarkToolExecuted(strings.TrimSpace(ip), toolName)
	}
}

// mergeToolPayload flattens a nested "payload" object and the top-level tool
// arguments into a single payload map.
func mergeToolPayload(args map[string]any) map[string]any {
	payload := make(map[string]any)
	if nested, ok := args["payload"].(map[string]any); ok {
		for k, v := range nested {
			payload[k] = v
		}
	}
	for k, v := range args {
		if k != "payload" {
			payload[k] = v
		}
	}
	return payload
}

// clonePayload copies a payload map so session variants cannot bleed state
// into each other.
func clonePayload(payload map[string]any) map[string]any {
	iterPayload := make(map[string]any, len(payload))
	for k, v := range payload {
		iterPayload[k] = v
	}
	return iterPayload
}

// targetUsedFromPayload resolves the effective target of a payload, falling
// back to the engagement's initial target.
func targetUsedFromPayload(initialTarget string, payload map[string]any) string {
	if tStr, ok := payload["target"].(string); ok && strings.TrimSpace(tStr) != "" {
		return strings.TrimSpace(tStr)
	}
	if uStr, ok := payload["url"].(string); ok && strings.TrimSpace(uStr) != "" {
		return strings.TrimSpace(uStr)
	}
	if ipStr, ok := payload["ip"].(string); ok && strings.TrimSpace(ipStr) != "" {
		return strings.TrimSpace(ipStr)
	}
	return initialTarget
}

// allowlistedIPsSummary renders the allowlist for LLM-facing policy messages.
func allowlistedIPsSummary(allowlist map[string]bool) string {
	if len(allowlist) == 0 {
		return "none"
	}
	ips := make([]string, 0, len(allowlist))
	for ip := range allowlist {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return strings.Join(ips, ", ")
}

// requiresCredentialValidation reports whether a finding describes a
// credential leak that must not be marked exploitable without authentication
// evidence.
func requiresCredentialValidation(finding string) bool {
	lowerFinding := strings.ToLower(strings.TrimSpace(finding))
	if lowerFinding == "" {
		return false
	}
	if strings.Contains(lowerFinding, ".env") {
		return true
	}
	credentialLeakIndicators := []string{"credential", "password", "username", "token", "secret", "api key", "apikey", "session"}
	for _, indicator := range credentialLeakIndicators {
		if strings.Contains(lowerFinding, indicator) {
			if strings.Contains(lowerFinding, "leak") || strings.Contains(lowerFinding, "exposed") || strings.Contains(lowerFinding, "public") || strings.Contains(lowerFinding, "disclos") {
				return true
			}
		}
	}
	return false
}

// credentialUseEvidenceInTestCode reports whether test code shows a
// credential-based authentication attempt that succeeded.
func credentialUseEvidenceInTestCode(testCode string) bool {
	lowerTestCode := strings.ToLower(strings.TrimSpace(testCode))
	if lowerTestCode == "" {
		return false
	}
	hasCredentialAttempt := strings.Contains(lowerTestCode, "login") || strings.Contains(lowerTestCode, "auth") || strings.Contains(lowerTestCode, "credential") || strings.Contains(lowerTestCode, "username") || strings.Contains(lowerTestCode, "password") || strings.Contains(lowerTestCode, "session")
	hasSuccessEvidence := strings.Contains(lowerTestCode, "authenticated") || strings.Contains(lowerTestCode, "logged in") || strings.Contains(lowerTestCode, "success") || strings.Contains(lowerTestCode, "valid") || strings.Contains(lowerTestCode, "200") || strings.Contains(lowerTestCode, "token issued")
	return hasCredentialAttempt && hasSuccessEvidence
}

// validateVulnerabilityLogInput enforces the log_vulnerability parameter
// contract, including the confirmed/informational severity pairing and the
// credential-leak exploitable evidence rule.
func validateVulnerabilityLogInput(vulnID string, target string, finding string, testCode string, exploitable string, status string, severity string) error {
	if strings.TrimSpace(vulnID) == "" || strings.TrimSpace(target) == "" || strings.TrimSpace(finding) == "" || strings.TrimSpace(testCode) == "" || (exploitable != "yes" && exploitable != "no") {
		return fmt.Errorf("vuln_id, target, finding, test_code, and exploitable ('yes'|'no') are required")
	}
	if status != matrix.VulnerabilityStatusConfirmed && status != matrix.VulnerabilityStatusInformational {
		return fmt.Errorf("status must be 'confirmed' or 'informational'")
	}
	if !matrix.IsValidVulnerabilitySeverity(severity) {
		return fmt.Errorf("severity must be one of critical, high, medium, low, informational, or unknown")
	}
	if status == matrix.VulnerabilityStatusInformational && exploitable == "yes" {
		return fmt.Errorf("informational findings cannot be marked exploitable='yes'")
	}
	if status == matrix.VulnerabilityStatusInformational && severity != matrix.VulnerabilitySeverityInformational {
		return fmt.Errorf("informational findings must use severity='informational'")
	}
	if status == matrix.VulnerabilityStatusConfirmed && severity == matrix.VulnerabilitySeverityInformational {
		return fmt.Errorf("confirmed vulnerabilities cannot use severity='informational'")
	}
	if exploitable == "yes" && requiresCredentialValidation(finding) && !credentialUseEvidenceInTestCode(testCode) {
		return fmt.Errorf("credential leaks cannot be marked exploitable='yes' without evidence of a successful credential-based authentication attempt in test_code")
	}
	return nil
}
