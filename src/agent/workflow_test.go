package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charm.land/fantasy"
	"fire_starter/src/matrix"
)

func TestRequiresCredentialValidation(t *testing.T) {
	testCases := []struct {
		name    string
		finding string
		want    bool
	}{
		{name: "env leak", finding: "Exposed .env file containing sensitive credentials", want: true},
		{name: "credential leak wording", finding: "Public credential disclosure in debug endpoint", want: true},
		{name: "generic vuln", finding: "SQL Injection on search parameter", want: false},
		{name: "blank finding", finding: "", want: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := requiresCredentialValidation(tc.finding)
			if got != tc.want {
				t.Fatalf("requiresCredentialValidation(%q) = %v, want %v", tc.finding, got, tc.want)
			}
		})
	}
}

func TestCredentialUseEvidenceInTestCode(t *testing.T) {
	testCases := []struct {
		name     string
		testCode string
		want     bool
	}{
		{name: "successful auth evidence", testCode: "Attempted login with leaked username/password and authenticated successfully (HTTP 200)", want: true},
		{name: "attempt only", testCode: "Tried leaked credentials against login endpoint but authentication failed", want: false},
		{name: "success only", testCode: "Received HTTP 200 from health check", want: false},
		{name: "blank", testCode: "", want: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := credentialUseEvidenceInTestCode(tc.testCode)
			if got != tc.want {
				t.Fatalf("credentialUseEvidenceInTestCode(%q) = %v, want %v", tc.testCode, got, tc.want)
			}
		})
	}
}

func TestCollectHelperVulnQueueOnlyReturnsCandidates(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fire_starter.db")
	if _, err := matrix.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddURL("https://app.example.com", "")
	kg.AddVulnerability("app.example.com", "Candidate from graph")
	kg.AddVulnerability("app.example.com", "Confirmed finding")
	kg.AddVulnerability("app.example.com", "Informational finding")
	kg.AddVulnerability("app.example.com", "Disproven finding")

	if err := matrix.LogVulnerabilityWithStatus(matrix.GenerateVulnID("app.example.com", "Confirmed finding"), "app.example.com", "Confirmed finding", "poc", "yes", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("failed to log confirmed finding: %v", err)
	}
	if err := matrix.LogVulnerabilityWithStatus(matrix.GenerateVulnID("app.example.com", "Informational finding"), "app.example.com", "Informational finding", "poc", "no", matrix.VulnerabilityStatusInformational, matrix.VulnerabilitySeverityInformational, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("failed to log informational finding: %v", err)
	}
	if err := matrix.LogVulnerabilityWithStatus(matrix.GenerateVulnID("app.example.com", "Disproven finding"), "app.example.com", "Disproven finding", "poc", "no", matrix.VulnerabilityStatusDisproven, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("failed to log disproven finding: %v", err)
	}

	queue := collectHelperVulnQueue("app.example.com", kg)
	if len(queue) != 1 {
		t.Fatalf("expected exactly one unresolved candidate, got %#v", queue)
	}
	if queue[0].Finding != "Candidate from graph" {
		t.Fatalf("expected only unresolved candidate in queue, got %#v", queue)
	}
}

func TestBuildVulnerabilityReportInputFiltersByStatus(t *testing.T) {
	vulns := []matrix.VulnInfo{
		{TargetDomain: "app.example.com", Finding: "Confirmed SQL injection", Status: matrix.VulnerabilityStatusConfirmed, Severity: matrix.VulnerabilitySeverityHigh, DateTime: time.Date(2026, 7, 8, 1, 2, 3, 0, time.UTC)},
		{TargetDomain: "app.example.com", Finding: "Candidate path traversal", Status: matrix.VulnerabilityStatusCandidate, Severity: matrix.VulnerabilitySeverityUnknown, DateTime: time.Date(2026, 7, 8, 1, 2, 4, 0, time.UTC)},
		{TargetDomain: "app.example.com", Finding: "Disproven XSS", Status: matrix.VulnerabilityStatusDisproven, Severity: matrix.VulnerabilitySeverityUnknown, DateTime: time.Date(2026, 7, 8, 1, 2, 5, 0, time.UTC)},
		{TargetDomain: "app.example.com", Finding: "Server header disclosed", Status: matrix.VulnerabilityStatusInformational, Severity: matrix.VulnerabilitySeverityInformational, DateTime: time.Date(2026, 7, 8, 1, 2, 6, 0, time.UTC)},
	}

	reportInput, informationalFindings := buildVulnerabilityReportInput(vulns)
	if !strings.Contains(reportInput, "Confirmed SQL injection") {
		t.Fatalf("expected confirmed finding in report input: %s", reportInput)
	}
	if strings.Contains(reportInput, "Candidate path traversal") {
		t.Fatalf("candidate finding leaked into report input: %s", reportInput)
	}
	if strings.Contains(reportInput, "Disproven XSS") {
		t.Fatalf("disproven finding leaked into report input: %s", reportInput)
	}
	if !strings.Contains(reportInput, "Server header disclosed") {
		t.Fatalf("expected informational finding in report input: %s", reportInput)
	}
	if len(informationalFindings) != 1 || informationalFindings[0].Finding != "Server header disclosed" {
		t.Fatalf("unexpected informational findings: %#v", informationalFindings)
	}
}

func TestAppendInformationalFindingsAlwaysAddsSection(t *testing.T) {
	report := appendInformationalFindings("# Report", nil)
	if !strings.Contains(report, "## Informational Findings") {
		t.Fatalf("expected informational section: %s", report)
	}
	if !strings.Contains(report, "No informational findings were recorded.") {
		t.Fatalf("expected empty informational message: %s", report)
	}

	report = appendInformationalFindings("# Report", []matrix.VulnInfo{{TargetDomain: "app.example.com", Finding: "Server header disclosed", Severity: matrix.VulnerabilitySeverityInformational}})
	if !strings.Contains(report, "- **app.example.com** [informational]: Server header disclosed") {
		t.Fatalf("expected informational finding: %s", report)
	}
}

func TestBuildVulnerabilityReportInputCaseInsensitive(t *testing.T) {
	vulns := []matrix.VulnInfo{
		{TargetDomain: "app.example.com", Finding: "Confirmed SQL injection", Status: " Confirmed ", Severity: matrix.VulnerabilitySeverityHigh, DateTime: time.Date(2026, 7, 8, 1, 2, 3, 0, time.UTC)},
		{TargetDomain: "app.example.com", Finding: "Server header disclosed", Status: "INFORMATIONAL", Severity: matrix.VulnerabilitySeverityInformational, DateTime: time.Date(2026, 7, 8, 1, 2, 6, 0, time.UTC)},
	}

	reportInput, informationalFindings := buildVulnerabilityReportInput(vulns)
	if !strings.Contains(reportInput, "Confirmed SQL injection") {
		t.Fatalf("expected confirmed finding in report input: %s", reportInput)
	}
	if !strings.Contains(reportInput, "Server header disclosed") {
		t.Fatalf("expected informational finding in report input: %s", reportInput)
	}
	if len(informationalFindings) != 1 || informationalFindings[0].Finding != "Server header disclosed" {
		t.Fatalf("unexpected informational findings slice: %#v", informationalFindings)
	}
}

func TestFallbackReportDeduplicatesInformationalFindings(t *testing.T) {
	vulns := []matrix.VulnInfo{
		{TargetDomain: "app.example.com", Finding: "Confirmed SQL injection", Status: matrix.VulnerabilityStatusConfirmed, Severity: matrix.VulnerabilitySeverityHigh, DateTime: time.Date(2026, 7, 8, 1, 2, 3, 0, time.UTC)},
		{TargetDomain: "app.example.com", Finding: "Server header disclosed", Status: matrix.VulnerabilityStatusInformational, Severity: matrix.VulnerabilitySeverityInformational, DateTime: time.Date(2026, 7, 8, 1, 2, 6, 0, time.UTC)},
	}

	_, informationalFindings := buildVulnerabilityReportInput(vulns)
	confirmedSummary := buildConfirmedVulnerabilitiesSummary(vulns)
	reportStr := "# Final Report\n\n**Engagement Completed (Failed to generate narrative report).**\n\n" + confirmedSummary
	reportStr = appendInformationalFindings(reportStr, informationalFindings)

	// Ensure Server header disclosed only appears ONCE in the full report
	count := strings.Count(reportStr, "Server header disclosed")
	if count != 1 {
		t.Fatalf("expected informational finding to appear exactly once in fallback report, got %d occurrences:\n%s", count, reportStr)
	}
}

func TestSaveTargetReportUpdatesKnowledgeGraph(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	saveTargetReport(context.Background(), "app.example.com", Config{}, kg, nil)
	val, ok := kg.Context["target_reporting_app.example.com"]
	if !ok || val != true {
		t.Fatalf("expected target_reporting_app.example.com to be set to true in KG context, got val=%v, ok=%v", val, ok)
	}
}

func TestValidateVulnerabilityLogInput(t *testing.T) {
	err := validateVulnerabilityLogInput(
		"vid-1",
		"https://moneybird.com",
		"Exposed .env file containing sensitive credentials",
		"Leaked .env discovered and credentials parsed",
		"yes",
		matrix.VulnerabilityStatusConfirmed,
		matrix.VulnerabilitySeverityCritical,
	)
	if err == nil {
		t.Fatalf("expected credential-validation error for exploitable=yes without auth success evidence")
	}

	err = validateVulnerabilityLogInput(
		"vid-1",
		"https://moneybird.com",
		"Exposed .env file containing sensitive credentials",
		"Used leaked username/password to login; authenticated successfully and received HTTP 200",
		"yes",
		matrix.VulnerabilityStatusConfirmed,
		matrix.VulnerabilitySeverityCritical,
	)
	if err != nil {
		t.Fatalf("unexpected error for valid credential exploit evidence: %v", err)
	}

	err = validateVulnerabilityLogInput(
		"vid-2",
		"https://moneybird.com",
		"SQL Injection",
		"UNION-based injection returned database rows",
		"yes",
		matrix.VulnerabilityStatusConfirmed,
		matrix.VulnerabilitySeverityHigh,
	)
	if err != nil {
		t.Fatalf("unexpected error for non-credential finding: %v", err)
	}

	err = validateVulnerabilityLogInput(
		"vid-3",
		"https://moneybird.com",
		"Potential issue",
		"Test evidence",
		"no",
		matrix.VulnerabilityStatusCandidate,
		matrix.VulnerabilitySeverityUnknown,
	)
	if err == nil {
		t.Fatalf("expected error for candidate status")
	}

	err = validateVulnerabilityLogInput(
		"vid-4",
		"https://moneybird.com",
		"Server header disclosure",
		"HTTP response included Server header",
		"no",
		matrix.VulnerabilityStatusInformational,
		matrix.VulnerabilitySeverityHigh,
	)
	if err == nil {
		t.Fatalf("expected error for informational finding with non-informational severity")
	}
}

func TestDeriveDefaultTargetDomains(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   []string
	}{
		{
			name:   "subdomain target keeps exact host and wildcard",
			target: "https://app.example.com/login",
			want:   []string{"app.example.com", "*.app.example.com"},
		},
		{
			name:   "hostname without scheme",
			target: "api.internal.example.com",
			want:   []string{"api.internal.example.com", "*.api.internal.example.com"},
		},
		{
			name:   "ip target stays exact only",
			target: "10.0.0.15",
			want:   []string{"10.0.0.15"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := deriveDefaultTargetDomains(tc.target)
			if len(got) != len(tc.want) {
				t.Fatalf("deriveDefaultTargetDomains(%q) len=%d want=%d (%v)", tc.target, len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("deriveDefaultTargetDomains(%q)[%d]=%q want %q", tc.target, i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestScoreTool_HTTPRequestAllowedBeforeFirstExecution(t *testing.T) {
	def := matrix.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	snapshot := matrix.KnowledgeSnapshot{TargetPhases: map[string]matrix.Phase{"example.com": matrix.PhaseReconnaissance}}
	state := &httpRequestGateState{}

	scored := scoreTool(def, target, snapshot, state)
	if scored.Score < 50 {
		t.Fatalf("expected initial http_request to remain highly ranked, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestBlockedWithoutNewIntelligence(t *testing.T) {
	def := matrix.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	snapshot := matrix.KnowledgeSnapshot{TargetPhases: map[string]matrix.Phase{"example.com": matrix.PhaseReconnaissance}}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)
	scored := scoreTool(def, target, snapshot, state)
	if scored.Score >= 0 {
		t.Fatalf("expected http_request to be blocked without new intelligence, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestReenabledAfterNewIntelligence(t *testing.T) {
	def := matrix.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	baseline := matrix.KnowledgeSnapshot{DiscoveredURLCount: 1, TargetPhases: map[string]matrix.Phase{"example.com": matrix.PhaseReconnaissance}}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)

	target.Vulnerabilities = append(target.Vulnerabilities, "interesting response behavior")
	updated := baseline
	updated.DiscoveredURLCount = 2
	scored := scoreTool(def, target, updated, state)
	if scored.Score < 0 {
		t.Fatalf("expected http_request to be reenabled after new intelligence, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestAllowsOneAuthReopenPerTargetState(t *testing.T) {
	def := matrix.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance, HTTPRequestGate: make(map[string]bool)}
	snapshot := matrix.KnowledgeSnapshot{TargetPhases: map[string]matrix.Phase{"example.com": matrix.PhaseReconnaissance}}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "session=abc")

	scored := scoreTool(def, target, snapshot, state)
	if scored.Score < 0 {
		t.Fatalf("expected one auth-driven reopen, got %d (%v)", scored.Score, scored.Reasons)
	}

	target.HTTPRequestGate[authReopenGateKey(httpRequestTargetFingerprint(target), httpRequestAuthFingerprint(target))] = true
	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "session=def")
	scored = scoreTool(def, target, snapshot, state)
	if scored.Score >= 0 {
		t.Fatalf("expected repeated same-signal auth churn to stay blocked, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestAllowsMateriallyDifferentAuthState(t *testing.T) {
	def := matrix.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance, HTTPRequestGate: make(map[string]bool)}
	snapshot := matrix.KnowledgeSnapshot{TargetPhases: map[string]matrix.Phase{"example.com": matrix.PhaseReconnaissance}}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "session=abc")
	first := scoreTool(def, target, snapshot, state)
	if first.Score < 0 {
		t.Fatalf("expected first auth state to reopen, got %d (%v)", first.Score, first.Reasons)
	}

	target.HTTPRequestGate[authReopenGateKey(httpRequestTargetFingerprint(target), httpRequestAuthFingerprint(target))] = true
	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "Authorization: Bearer token")
	second := scoreTool(def, target, snapshot, state)
	if second.Score < 0 {
		t.Fatalf("expected materially different auth state to reopen, got %d (%v)", second.Score, second.Reasons)
	}
}

func TestScoreTool_HTTPRequestIgnoresGlobalSnapshotNoise(t *testing.T) {
	def := matrix.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	baseline := matrix.KnowledgeSnapshot{DiscoveredURLCount: 1, TargetPhases: map[string]matrix.Phase{"example.com": matrix.PhaseReconnaissance}}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)

	noisy := baseline
	noisy.DiscoveredURLCount = 99
	noisy.VulnerabilityCount = 5
	noisy.TargetPhases["other.example.com"] = matrix.PhaseScanning

	scored := scoreTool(def, target, noisy, state)
	if scored.Score >= 0 {
		t.Fatalf("expected unrelated global changes to keep http_request blocked, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestReachedIterationLimit(t *testing.T) {
	testCases := []struct {
		name        string
		globalIters int
		maxIters    int
		want        bool
	}{
		{name: "below limit", globalIters: 2, maxIters: 3, want: false},
		{name: "at limit", globalIters: 3, maxIters: 3, want: true},
		{name: "above limit", globalIters: 4, maxIters: 3, want: true},
		{name: "zero max treated as disabled", globalIters: 100, maxIters: 0, want: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := reachedIterationLimit(tc.globalIters, tc.maxIters)
			if got != tc.want {
				t.Fatalf("reachedIterationLimit(%d, %d) = %v, want %v", tc.globalIters, tc.maxIters, got, tc.want)
			}
		})
	}
}

func TestCompactHistory(t *testing.T) {
	history := []fantasy.Message{
		{Role: "system", Content: []fantasy.MessagePart{fantasy.TextPart{Text: "System prompt"}}},
		fantasy.NewUserMessage("User assignment"),
	}

	for i := 1; i <= 5; i++ {
		history = append(history, fantasy.Message{
			Role: "assistant",
			Content: []fantasy.MessagePart{
				fantasy.ToolCallPart{
					ToolCallID: fmt.Sprintf("call-%d", i),
					ToolName:   "test_tool",
					Input:      "{}",
				},
			},
		})
		history = append(history, fantasy.Message{
			Role: "tool",
			Content: []fantasy.MessagePart{
				fantasy.ToolResultPart{
					ToolCallID: fmt.Sprintf("call-%d", i),
					Output:     fantasy.ToolResultOutputContentText{Text: strings.Repeat("Extremely verbose tool result data ", 20)},
				},
			},
		})
	}

	compacted := compactHistory(history, 4)
	if len(compacted) != 12 {
		t.Fatalf("expected 12 messages, got %d", len(compacted))
	}

	if compacted[0].Role != "system" || compacted[1].Role != "user" {
		t.Fatalf("expected header system/user messages preserved")
	}

	foundCondensed := false
	for _, msg := range compacted[:6] {
		if msg.Role == "tool" {
			for _, p := range msg.Content {
				if trp, ok := p.(fantasy.ToolResultPart); ok {
					if tc, ok := trp.Output.(fantasy.ToolResultOutputContentText); ok {
						if strings.Contains(tc.Text, "[Historical execution condensed]") {
							foundCondensed = true
						}
					}
				}
			}
		}
	}
	if !foundCondensed {
		t.Errorf("expected older tool output to be condensed")
	}
}

type testRetryModel struct {
	fantasy.LanguageModel
	attempts  int
	failUntil int
}

func (m *testRetryModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.attempts++
	if m.attempts <= m.failUntil {
		return nil, fmt.Errorf("temporary provider throttle 429")
	}
	return &fantasy.Response{
		Content: fantasy.ResponseContent{
			fantasy.TextContent{Text: "success"},
		},
	}, nil
}

func TestGenerateWithRetry(t *testing.T) {
	m := &testRetryModel{failUntil: 2}
	resp, err := generateWithRetry(context.Background(), m, fantasy.Call{}, 3)
	if err != nil {
		t.Fatalf("expected retry to eventually succeed, got err: %v", err)
	}
	if m.attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d", m.attempts)
	}
	if len(resp.Content) == 0 {
		t.Fatalf("expected content in response")
	}
}

func TestEpisodicMemoryAndTokenWiring(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()

	// Verify token isolation per target
	kg.AddToken("target1.com", "default", "token=target1")
	kg.AddToken("target2.com", "default", "token=target2")

	tokens1 := kg.GetTokensForTarget("target1.com")
	if len(tokens1) != 1 || tokens1[0] != "token=target1" {
		t.Fatalf("expected token=target1 for target1.com, got %v", tokens1)
	}

	tokensAll := kg.GetTokens()
	if len(tokensAll) != 2 {
		t.Fatalf("expected 2 total tokens, got %v", tokensAll)
	}

	// Verify episodic memory query
	kg.Memory.Store(matrix.MemoryEntry{
		Content:   "Tool: portscan | Target: target1.com | Summary: Open ports 80, 443",
		Source:    "portscan",
		Timestamp: time.Now(),
	})

	results := kg.Memory.Query("target1.com", 3)
	if len(results) == 0 {
		t.Fatalf("expected episodic memory results for target1.com, got none")
	}
	if !strings.Contains(results[0].Entry.Content, "Open ports 80, 443") {
		t.Fatalf("unexpected memory query result: %s", results[0].Entry.Content)
	}
}

// TestLogHelperVulnerabilityConfirmRequiresEvidence pins the Phase 0 gate: a
// helper may not mark a finding confirmed without at least one successful
// technique-tool run in the session, while informational stays ungated.
func TestLogHelperVulnerabilityConfirmRequiresEvidence(t *testing.T) {
	matrix.ResetDBForTest()
	if _, err := matrix.InitDB(filepath.Join(t.TempDir(), "fire_starter.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	args := func(status string) map[string]any {
		return map[string]any{
			"target":      "app.example.com",
			"finding":     "Reflected XSS in search parameter",
			"test_code":   "GET /search?q=<script> HTTP/200 reflected",
			"exploitable": "yes",
			"status":      status,
			"severity":    "high",
		}
	}

	env := &agentEnv{}
	vulnID := matrix.GenerateVulnID("app.example.com", "Reflected XSS in search parameter")

	if got := logHelperVulnerability(env, vulnID, args(matrix.VulnerabilityStatusConfirmed)); !strings.Contains(got, "cannot mark confirmed") {
		t.Errorf("confirm without evidence = %q, want gate refusal", got)
	}

	env.evidenceToolRuns = 1
	if got := logHelperVulnerability(env, vulnID, args(matrix.VulnerabilityStatusConfirmed)); strings.Contains(got, "TOOL_ERROR") {
		t.Errorf("confirm with evidence = %q, want success", got)
	}

	env.evidenceToolRuns = 0
	infoArgs := args(matrix.VulnerabilityStatusInformational)
	infoArgs["exploitable"] = "no"
	infoArgs["severity"] = matrix.VulnerabilitySeverityInformational
	if got := logHelperVulnerability(env, vulnID, infoArgs); strings.Contains(got, "TOOL_ERROR") {
		t.Errorf("informational without evidence = %q, want success", got)
	}
}

// TestDispatchTechniqueTool_CachedPayloadCountsAsEvidence pins the helper
// dedupe path: an already-successfully-executed payload returns a cached
// evidence summary and satisfies the confirm gate instead of a hard
// TOOL_ERROR that would starve the helper of verification evidence.
func TestDispatchTechniqueTool_CachedPayloadCountsAsEvidence(t *testing.T) {
	hash := "decision_test|" + `{"target":"https://app.example.com"}`
	env := &agentEnv{
		initialTarget: "app.example.com",
		currentTarget: "app.example.com",
		payloadHashes: map[string]bool{hash: true},
	}
	call := fantasy.ToolCallContent{ToolName: "decision_test", Input: `{"target":"https://app.example.com"}`}

	res := dispatchTechniqueTool(context.Background(), env, call, true)
	if strings.Contains(res, "TOOL_ERROR") {
		t.Errorf("cached payload in helper mode = %q, want cached-evidence summary", res)
	}
	if env.evidenceToolRuns != 1 {
		t.Errorf("evidenceToolRuns = %d, want 1 (cached success counts once)", env.evidenceToolRuns)
	}
}

func TestRestorePersistedTargetsReplaysExecutedTools(t *testing.T) {
	t.Chdir(t.TempDir()) // restorePersistedTargets opens fire_starter.db relative to CWD
	t.Cleanup(matrix.ResetDBForTest)
	matrix.ResetDBForTest()

	// First restore initializes fire_starter.db in the temp cwd with no state.
	seedEnv := &agentEnv{kg: matrix.NewKnowledgeGraph()}
	defer seedEnv.kg.Close()
	restorePersistedTargets(seedEnv)

	if err := matrix.SaveTargetState("app.example.com", "url", "scanning-enumeration", 5, nil, nil, []string{"decision_nmap"}); err != nil {
		t.Fatalf("SaveTargetState: %v", err)
	}

	env := &agentEnv{kg: matrix.NewKnowledgeGraph()}
	defer env.kg.Close()
	restorePersistedTargets(env)

	target, ok := env.kg.GetTarget("app.example.com")
	if !ok {
		t.Fatalf("restored target app.example.com missing")
	}
	if len(target.ExecutedTools) != 1 || target.ExecutedTools[0] != "decision_nmap" {
		t.Fatalf("restored ExecutedTools = %#v, want [decision_nmap]", target.ExecutedTools)
	}

	scored := scoreTool(matrix.ToolDefinition{Name: "decision_nmap", Phase: "reconnaissance"}, target, matrix.KnowledgeSnapshot{}, nil)
	if scored.Score != -100 {
		t.Fatalf("scoreTool for restored tool = %d, want -100 (already executed on this target)", scored.Score)
	}
}

func TestRunPostLoopHelpersScopedToThisRun(t *testing.T) {
	t.Cleanup(matrix.ResetDBForTest)
	matrix.ResetDBForTest()
	if _, err := matrix.InitDB(filepath.Join(t.TempDir(), "helper_scope.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	// Candidate on a target that was never scheduled this run.
	if err := matrix.LogVulnerabilityWithStatus("stale-vid", "stale.example.com", "Stale finding", "poc", "no", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("log stale candidate: %v", err)
	}
	// Candidate on a scheduled target whose finding was already validated
	// during the target loops.
	if err := matrix.LogVulnerabilityWithStatus("done-vid", "app.example.com", "Already validated finding", "poc", "no", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("log done candidate: %v", err)
	}

	executor, err := matrix.NewRealExecutor(nil)
	if err != nil {
		t.Fatalf("NewRealExecutor: %v", err)
	}
	env := &agentEnv{
		cfg:             Config{MaxIters: 10},
		model:           &helperScopeFailModel{t: t},
		kg:              matrix.NewKnowledgeGraph(),
		executor:        executor,
		globalIters:     new(int),
		helperProcessed: map[string]bool{"app.example.com|Already validated finding": true},
	}
	defer env.kg.Close()

	runPostLoopHelpers(context.Background(), env, map[string]bool{"app.example.com": true})
}

type helperScopeFailModel struct {
	fantasy.LanguageModel
	t *testing.T
}

func (m *helperScopeFailModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.t.Fatalf("helper sub-agent must not be invoked for out-of-scope candidates")
	return nil, nil
}
