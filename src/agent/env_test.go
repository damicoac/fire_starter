package agent

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"charm.land/fantasy"
	"fire_starter/src/matrix"
)

// TestMarkToolExecuted pins payload-key tool attribution: target, url, and
// ip keys mark the (host-scoped) tool execution, whitespace-only values are
// skipped, and a payload with none of the keys is a no-op.
func TestMarkToolExecuted(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	t.Cleanup(kg.Close)

	markToolExecuted(kg, map[string]any{
		"target": "alpha.local",
		"url":    "http://alpha.local/deep/path",
		"ip":     "127.0.0.1",
	}, "decision_t")

	got, ok := kg.GetTarget("alpha.local")
	if !ok || !slices.Contains(got.ExecutedTools, "decision_t") {
		t.Fatalf("target/url keys must mark the host-scoped target, got ok=%t tools=%#v", ok, got.ExecutedTools)
	}
	if len(got.ExecutedTools) != 1 {
		t.Fatalf("target and url normalize to the same host, want one entry, got %#v", got.ExecutedTools)
	}
	ipTarget, ok := kg.GetTarget("127.0.0.1")
	if !ok || !slices.Contains(ipTarget.ExecutedTools, "decision_t") {
		t.Fatalf("ip key must mark the IP target, got ok=%t tools=%#v", ok, ipTarget.ExecutedTools)
	}

	whitespaceOnly := matrix.NewKnowledgeGraph()
	t.Cleanup(whitespaceOnly.Close)
	markToolExecuted(whitespaceOnly, map[string]any{"target": "   "}, "decision_t")
	markToolExecuted(whitespaceOnly, map[string]any{}, "decision_t")
	if values := whitespaceOnly.GetTargetValues(); len(values) != 0 {
		t.Fatalf("whitespace-only / missing keys must be a no-op, got targets %v", values)
	}
}

// TestAllowlistedIPsSummary pins the LLM-facing allowlist rendering: IPs
// render sorted and ", "-joined, and an empty allowlist renders as "none".
func TestAllowlistedIPsSummary(t *testing.T) {
	if got := allowlistedIPsSummary(nil); got != "none" {
		t.Fatalf("allowlistedIPsSummary(nil) = %q, want none", got)
	}
	if got := allowlistedIPsSummary(map[string]bool{}); got != "none" {
		t.Fatalf("allowlistedIPsSummary(empty) = %q, want none", got)
	}
	got := allowlistedIPsSummary(map[string]bool{"10.0.0.9": true, "10.0.0.2": true, "10.0.0.5": true})
	if got != "10.0.0.2, 10.0.0.5, 10.0.0.9" {
		t.Fatalf("allowlistedIPsSummary = %q, want the sorted \"10.0.0.2, 10.0.0.5, 10.0.0.9\"", got)
	}
}

// TestBlockedByUnresolvedCandidatesFailClosed pins the exploitation-phase
// gate: only the exploitation phase consults candidates, a candidate on
// another target does not block, an unresolved candidate for the target
// blocks, a DB read failure fails CLOSED (blocked), and helper mode skips
// the gate entirely. DB-gated: the candidate query is store-backed.
func TestBlockedByUnresolvedCandidatesFailClosed(t *testing.T) {
	requireTestDB(t)
	kg := matrix.NewKnowledgeGraph()
	t.Cleanup(kg.Close)
	target := "app.local"
	kg.EnsureTarget(target, "url")

	// Non-exploitation phases never consult the DB (or the candidates).
	kg.SetTargetPhase(target, matrix.PhaseReconnaissance)
	if blocked, _ := blockedByUnresolvedCandidates(kg, target); blocked {
		t.Fatal("non-exploitation phase must never be blocked")
	}

	// Exploitation phase with no candidate rows: free to advance.
	kg.SetTargetPhase(target, matrix.PhaseExploitation)
	if blocked, _ := blockedByUnresolvedCandidates(kg, target); blocked {
		t.Fatal("exploitation phase without candidates must not be blocked")
	}

	// A candidate on ANOTHER target does not block this one.
	if err := matrix.LogVulnerabilityWithStatus(
		matrix.GenerateVulnID("other.local", "Other finding"),
		"other.local", "Other finding", "probe", "no",
		matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("seed other-target candidate: %v", err)
	}
	if blocked, _ := blockedByUnresolvedCandidates(kg, target); blocked {
		t.Fatal("a candidate on another target must not block this target")
	}

	// An unresolved candidate for THIS target blocks the transition.
	if err := matrix.LogVulnerabilityWithStatus(
		matrix.GenerateVulnID(target, "Unresolved finding"),
		target, "Unresolved finding", "probe", "no",
		matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("seed candidate: %v", err)
	}
	blocked, reason := blockedByUnresolvedCandidates(kg, target)
	if !blocked || !strings.Contains(reason, "cannot advance to post-exploitation") {
		t.Fatalf("blocked=%t reason=%q, want the candidate block reason", blocked, reason)
	}

	// Fail closed: with the store closed (DB read error) the transition
	// must stay blocked.
	matrix.ResetDBForTest()
	t.Cleanup(matrix.ResetDBForTest)
	blocked, reason = blockedByUnresolvedCandidates(kg, target)
	if !blocked || !strings.Contains(reason, "failed to query vulnerabilities") {
		t.Fatalf("DB-error path blocked=%t reason=%q, want fail-closed with the query-failure reason", blocked, reason)
	}

	// Helper mode skips the candidate gate entirely: the helper may advance
	// the phase while candidates remain unresolved.
	env := &agentEnv{kg: kg, globalIters: new(int)}
	res := dispatchAdvanceTargetPhase(env, fantasy.ToolCallContent{
		ToolName: "advance_target_phase",
		Input:    `{"target":"app.local"}`,
	}, true)
	if !strings.Contains(res, "Target advanced to next phase successfully") {
		t.Fatalf("helper-mode advance = %q, want the candidate gate skipped", res)
	}
}

// TestDispatchLogVulnerabilityRouting pins the dispatch split: helper mode
// reuses the queued vuln_id and updates the record in place, while the
// target loop mints a new derived vuln_id row and prunes the matching
// knowledge-graph string. DB-gated: both writers persist through the store.
func TestDispatchLogVulnerabilityRouting(t *testing.T) {
	requireTestDB(t)
	kg := matrix.NewKnowledgeGraph()
	t.Cleanup(kg.Close)
	env := &agentEnv{kg: kg, globalIters: new(int)}
	target := "app.local"

	// Helper mode: the queued vuln_id is reused; the record updates in place.
	helperFinding := "Stored XSS in comment field"
	vulnID := matrix.GenerateVulnID(target, helperFinding)
	if err := matrix.LogVulnerabilityWithStatus(
		vulnID, target, helperFinding, "candidate probe", "no",
		matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("seed candidate: %v", err)
	}
	helperCall := fantasy.ToolCallContent{ToolName: "log_vulnerability", Input: fmt.Sprintf(
		`{"target":%q,"finding":%q,"test_code":"verified with decision_http_request","exploitable":"no","status":"informational","severity":"informational"}`,
		target, helperFinding)}
	env.vulnLogged = false
	res := dispatchLogVulnerability(env, helperCall, vulnID, true, target)
	if !strings.Contains(res, "Finding logged with resolved status.") {
		t.Fatalf("helper-mode log = %q, want the resolved-status confirmation", res)
	}
	if !env.vulnLogged {
		t.Fatal("helper-mode success must set vulnLogged")
	}
	rows, err := matrix.GetVulnerabilitiesByTarget(target)
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget: %v", err)
	}
	if len(rows) != 1 || rows[0].VulnID != vulnID || rows[0].Status != matrix.VulnerabilityStatusInformational {
		t.Fatalf("helper mode must update the original row in place, got %#v", rows)
	}

	// Target-loop mode: a NEW derived vuln_id row is minted and the matching
	// knowledge-graph string pruned.
	loopFinding := "Reflected XSS in search parameter"
	kg.AddVulnerability(target, loopFinding)
	loopCall := fantasy.ToolCallContent{ToolName: "log_vulnerability", Input: fmt.Sprintf(
		`{"target":%q,"finding":%q,"test_code":"probe reflected in search","exploitable":"no","status":"confirmed","severity":"high"}`,
		target, loopFinding)}
	env.vulnLogged = false
	res = dispatchLogVulnerability(env, loopCall, "", false, target)
	if !strings.Contains(res, "Finding logged with resolved status.") {
		t.Fatalf("target-loop log = %q, want the resolved-status confirmation", res)
	}
	// vulnLogged mirrors the HELPER sub-agent's outcome only; the target
	// loop's writer never touches it.
	if env.vulnLogged {
		t.Fatal("target-loop logging must not set the helper-only vulnLogged flag")
	}
	if tgt, ok := kg.GetTarget(target); ok && slices.Contains(tgt.Vulnerabilities, loopFinding) {
		t.Fatalf("target-loop logging must prune the KG string, got %v", tgt.Vulnerabilities)
	}
	rows, err = matrix.GetVulnerabilitiesByTarget(target)
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget: %v", err)
	}
	derivedID := matrix.GenerateVulnID(target, loopFinding)
	foundDerived := false
	for _, row := range rows {
		if row.VulnID == derivedID && row.Status == matrix.VulnerabilityStatusConfirmed && row.Severity == matrix.VulnerabilitySeverityHigh {
			foundDerived = true
		}
	}
	if !foundDerived {
		t.Fatalf("target loop must mint a new derived row (id %s), got %#v", derivedID, rows)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2 (helper update + loop mint)", len(rows))
	}
}

// requireTestDB gates a database-backed test on FIRE_STARTER_TEST_POSTGRES_DSN
// (skipping when unset, so a plain `go test` never needs a live database) and
// resets the shared database to an empty, fully-migrated state, mirroring
// matrix's own db_test helper: the singleton is closed and re-initialized
// (re-running the idempotent baseline migration), then all five tables are
// truncated with identity restarts. Returns the DSN the singleton was
// initialized with, for tests that must hand the same DSN to production
// entry points (RunReplay, Config.DBURI).
func requireTestDB(t *testing.T) string {
	t.Helper()
	dsn, ok := matrix.TestDSNFor("agent")
	if !ok {
		t.Skip("set FIRE_STARTER_TEST_POSTGRES_DSN to a disposable PostgreSQL instance")
	}
	matrix.ResetDBForTest()
	db, err := matrix.InitDB(dsn)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	if _, err := db.Exec(`TRUNCATE TABLE schema_version, execution_log, target_state, executed_payloads, vuln, steering_message RESTART IDENTITY`); err != nil {
		t.Fatalf("truncate tables failed: %v", err)
	}
	t.Cleanup(matrix.ResetDBForTest)
	return dsn
}

// failingModel is a fantasy.LanguageModel whose Generate always errors; it
// backs the interrupted-helper tests.
type failingModel struct {
	fantasy.LanguageModel
}

func (m *failingModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	return nil, fmt.Errorf("provider unavailable")
}

// TestRunVulnerabilityHelperSubAgentInterruptedLeavesCandidate pins the
// interrupted-helper rule: a helper run that dies on an LLM generation
// failure must not mark the never-validated candidate disproven and must
// keep the knowledge-graph string so a later pass can re-validate.
func TestRunVulnerabilityHelperSubAgentInterruptedLeavesCandidate(t *testing.T) {
	requireTestDB(t)

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	target := "h.com"
	finding := "Reflected XSS in search parameter"
	vulnID := matrix.GenerateVulnID(target, finding)
	kg.AddVulnerability(target, finding)
	if err := matrix.LogVulnerabilityWithStatus(
		vulnID,
		target,
		finding,
		"candidate poc placeholder",
		"no",
		matrix.VulnerabilityStatusCandidate,
		matrix.VulnerabilitySeverityUnknown,
		matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}

	env := &agentEnv{kg: kg, model: &failingModel{}, globalIters: new(int)}
	if _, interrupted := runVulnerabilityHelperSubAgent(context.Background(), env, target, finding, vulnID, nil); !interrupted {
		t.Fatalf("failing model must report the helper as interrupted")
	}

	rows, err := matrix.GetVulnerabilitiesByTarget(target)
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget failed: %v", err)
	}
	if len(rows) != 1 || rows[0].Status != matrix.VulnerabilityStatusCandidate {
		t.Fatalf("interrupted helper must leave the row candidate, got %#v", rows)
	}
	if tgt, ok := kg.GetTarget(target); !ok || len(tgt.Vulnerabilities) != 1 {
		t.Fatalf("interrupted helper must keep the KG vulnerability string, got %#v", tgt)
	}
}

// TestRunVulnerabilityHelperSubAgentBudgetExhaustionMarksDisproven pins the
// complementary rule: a helper that exits because the iteration budget ran
// out (no error, no interruption) still flips the candidate to disproven and
// prunes the knowledge-graph string.
func TestRunVulnerabilityHelperSubAgentBudgetExhaustionMarksDisproven(t *testing.T) {
	requireTestDB(t)

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	target := "h.com"
	finding := "Reflected XSS in search parameter"
	vulnID := matrix.GenerateVulnID(target, finding)
	kg.AddVulnerability(target, finding)
	if err := matrix.LogVulnerabilityWithStatus(
		vulnID,
		target,
		finding,
		"candidate poc placeholder",
		"no",
		matrix.VulnerabilityStatusCandidate,
		matrix.VulnerabilitySeverityUnknown,
		matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}

	env := &agentEnv{kg: kg, model: &failingModel{}, globalIters: new(int)}
	*env.globalIters = 1
	env.cfg.MaxIters = 1
	if _, interrupted := runVulnerabilityHelperSubAgent(context.Background(), env, target, finding, vulnID, nil); interrupted {
		t.Fatalf("budget-exhausted helper must not report interrupted")
	}

	rows, err := matrix.GetVulnerabilitiesByTarget(target)
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget failed: %v", err)
	}
	if len(rows) != 1 || rows[0].Status != matrix.VulnerabilityStatusDisproven {
		t.Fatalf("budget-exhausted helper must mark the row disproven, got %#v", rows)
	}
	if tgt, ok := kg.GetTarget(target); !ok || len(tgt.Vulnerabilities) != 0 {
		t.Fatalf("budget-exhausted helper must prune the KG vulnerability string, got %#v", tgt)
	}
}

// TestRunVulnerabilityHelperSubAgentDisprovenDBFailureKeepsCandidate pins the
// B3 rule: when MarkVulnerabilityDisproven fails, the helper must NOT prune
// the knowledge-graph string — a finding that vanishes from both the queue
// and the database can never be re-validated, so the failed DB flip keeps it
// queued (the DB row stays a candidate) for reprocessing.
func TestRunVulnerabilityHelperSubAgentDisprovenDBFailureKeepsCandidate(t *testing.T) {
	requireTestDB(t)

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	target := "h.com"
	finding := "Reflected XSS in search parameter"
	vulnID := matrix.GenerateVulnID(target, finding)
	kg.AddVulnerability(target, finding)
	if err := matrix.LogVulnerabilityWithStatus(
		vulnID,
		target,
		finding,
		"candidate poc placeholder",
		"no",
		matrix.VulnerabilityStatusCandidate,
		matrix.VulnerabilitySeverityUnknown,
		matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}

	// Close the DB so the disproven flip fails (budget-exhausted helper with
	// MaxIters=1 reaches the mark-disproven branch without calling the model).
	matrix.ResetDBForTest()

	env := &agentEnv{kg: kg, model: &failingModel{}, globalIters: new(int)}
	*env.globalIters = 1
	env.cfg.MaxIters = 1
	if _, interrupted := runVulnerabilityHelperSubAgent(context.Background(), env, target, finding, vulnID, nil); interrupted {
		t.Fatalf("a failed disproven flip is not an interruption")
	}
	if tgt, ok := kg.GetTarget(target); !ok || len(tgt.Vulnerabilities) != 1 {
		t.Fatalf("failed disproven flip must keep the candidate queued in the KG, got %#v", tgt)
	}
}

// TestBuildAllowlistResolvesHostnameEntries pins the fail-closed allowlist
// rule: a hostname ip_whitelist entry must contribute its resolved addresses
// instead of silently leaving the allowlist empty (which allows all egress).
func TestBuildAllowlistResolvesHostnameEntries(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	env := &agentEnv{
		kg: kg,
		cfg: Config{
			IPWhitelist: []string{"localhost"},
		},
	}

	allowlist := buildAllowlist(env)
	if len(allowlist) == 0 {
		t.Fatalf("hostname whitelist entry must yield a non-empty allowlist, got %v", allowlist)
	}
	if !allowlist["127.0.0.1"] && !allowlist["::1"] {
		t.Fatalf("expected localhost to resolve into the allowlist, got %v", allowlist)
	}
}

// TestLogHelperVulnerabilityCVSSVectorOverride pins the helper-mode optional
// cvss_vector argument: the supplied vector is persisted and the deterministic
// CVSS severity replaces the free-text severity at persistence time.
func TestLogHelperVulnerabilityCVSSVectorOverride(t *testing.T) {
	requireTestDB(t)

	finding := "SQL injection in login parameter"
	vulnID := matrix.GenerateVulnID("db.example.com", finding)
	args := map[string]any{
		"target":      "db.example.com",
		"finding":     finding,
		"test_code":   "POST /login HTTP/200 authenticated",
		"exploitable": "yes",
		"status":      matrix.VulnerabilityStatusConfirmed,
		"severity":    matrix.VulnerabilitySeverityLow,
		"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	}

	env := &agentEnv{evidenceToolRuns: 1}
	if got := logHelperVulnerability(env, "db.example.com", vulnID, args); strings.Contains(got, "TOOL_ERROR") {
		t.Fatalf("logHelperVulnerability with cvss_vector = %q, want success", got)
	}

	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	for _, v := range vulns {
		if v.VulnID != vulnID {
			continue
		}
		if v.Severity != matrix.VulnerabilitySeverityCritical {
			t.Errorf("severity = %q, want critical from CVSS override", v.Severity)
		}
		if v.CVSSScore != 9.8 {
			t.Errorf("cvss_score = %v, want 9.8", v.CVSSScore)
		}
		if v.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
			t.Errorf("cvss_vector = %q, want supplied vector", v.CVSSVector)
		}
		return
	}
	t.Fatalf("vulnerability %s not found after helper log", vulnID)
}

// TestIsVerificationTarget pins the host-scoped evidence comparison: tool
// payloads carry full URLs while findings and helper targets key on the host,
// so the comparison must reduce both sides to their host.
func TestIsVerificationTarget(t *testing.T) {
	cases := []struct {
		name      string
		run       string
		helper    string
		wantMatch bool
	}{
		{"path payload vs host", "https://app.example.com/admin.php?x=1", "app.example.com", true},
		{"host vs path helper", "app.example.com", "https://app.example.com/login", true},
		{"host with port preserved", "https://app.example.com:8443/x", "app.example.com:8443", true},
		{"port differs", "https://app.example.com:8443/x", "app.example.com", false},
		{"different host", "https://other.example.com/admin", "app.example.com", false},
	}
	for _, tc := range cases {
		if got := isVerificationTarget(tc.run, tc.helper); got != tc.wantMatch {
			t.Errorf("%s: isVerificationTarget(%q, %q) = %t, want %t", tc.name, tc.run, tc.helper, got, tc.wantMatch)
		}
	}
}

// TestLogHelperVulnerabilityPersistsHostScopedTarget pins the row-identity
// rule: a helper confirms a finding queued for the calling loop's target, so the
// persisted target_domain must stay that host even when the helper's LLM
// supplies a path-bearing target string.
func TestLogHelperVulnerabilityPersistsHostScopedTarget(t *testing.T) {
	requireTestDB(t)

	finding := "Reflected XSS in search parameter"
	vulnID := matrix.GenerateVulnID("h.com", finding)
	env := &agentEnv{evidenceToolRuns: 1}
	args := map[string]any{
		"target":      "https://h.com/admin",
		"finding":     finding,
		"test_code":   "GET /search?q=<script> HTTP/200 reflected",
		"exploitable": "yes",
		"status":      matrix.VulnerabilityStatusConfirmed,
		"severity":    matrix.VulnerabilitySeverityHigh,
	}

	if got := logHelperVulnerability(env, "h.com", vulnID, args); strings.Contains(got, "TOOL_ERROR") {
		t.Fatalf("logHelperVulnerability = %q, want success", got)
	}

	rows, err := matrix.GetVulnerabilitiesByTarget("h.com")
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget failed: %v", err)
	}
	if len(rows) != 1 || rows[0].VulnID != vulnID || rows[0].TargetDomain != "h.com" {
		t.Fatalf("rows for h.com = %#v, want exactly the queued row keyed on h.com", rows)
	}
	pathRows, err := matrix.GetVulnerabilitiesByTarget("https://h.com/admin")
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget (path) failed: %v", err)
	}
	if len(pathRows) != 0 {
		t.Fatalf("row target_domain moved off the queued host: %#v", pathRows)
	}
}

// TestLogTargetLoopVulnerabilityPrunesKGString pins the zombie-string prune:
// after the orchestrator logs a resolved finding, the matching knowledge-graph
// vulnerability string must be removed so it stops re-queueing and stops
// shipping in intelligence dumps.
func TestLogTargetLoopVulnerabilityPrunesKGString(t *testing.T) {
	requireTestDB(t)

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddVulnerability("app.example.com", "Reflected XSS at /search")

	env := &agentEnv{kg: kg}
	args := map[string]any{
		"target":      "https://app.example.com/search",
		"finding":     "Reflected XSS at /search",
		"test_code":   "GET /search?q=<script> HTTP/200 reflected",
		"exploitable": "no",
		"status":      matrix.VulnerabilityStatusInformational,
		"severity":    matrix.VulnerabilitySeverityInformational,
	}

	if got := logTargetLoopVulnerability(env, args); strings.Contains(got, "TOOL_ERROR") {
		t.Fatalf("logTargetLoopVulnerability = %q, want success", got)
	}

	if target, ok := kg.GetTarget("app.example.com"); !ok || len(target.Vulnerabilities) != 0 {
		t.Fatalf("KG string not pruned after orchestrator confirm: %#v", target)
	}
	rows, err := matrix.GetVulnerabilitiesByTarget("app.example.com")
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget failed: %v", err)
	}
	if len(rows) != 1 || rows[0].Status != matrix.VulnerabilityStatusInformational {
		t.Fatalf("persisted rows = %#v, want one informational row host-scoped to app.example.com", rows)
	}
}

func queryCall(t *testing.T, input string) fantasy.ToolCallContent {
	t.Helper()
	return fantasy.ToolCallContent{ToolName: "query_knowledge_graph", Input: input}
}

func TestQueryKnowledgeGraphCredentialsScopedToCurrentTarget(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddCredential("a.example.com", "alice", "pw-a")
	kg.AddCredential("b.example.com", "bob", "pw-b")

	env := &agentEnv{kg: kg}
	res := dispatchQueryKnowledgeGraph(env, queryCall(t, `{"query_type":"credentials"}`), "a.example.com")
	if strings.Contains(res, "bob") || strings.Contains(res, "pw-b") {
		t.Fatalf("credentials query leaked other target's credentials: %s", res)
	}
	if !strings.Contains(res, "alice") {
		t.Fatalf("credentials query missing current target's credentials: %s", res)
	}

	empty := dispatchQueryKnowledgeGraph(&agentEnv{kg: kg}, queryCall(t, `{"query_type":"credentials"}`), "")
	if !strings.Contains(empty, "TOOL_ERROR") {
		t.Fatalf("credentials query without active target = %q, want TOOL_ERROR", empty)
	}
}

func TestQueryKnowledgeGraphTokensScopedToCurrentTarget(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddToken("a.example.com", "default", "session=cookie-a")
	kg.AddToken("b.example.com", "default", "session=cookie-b")

	env := &agentEnv{kg: kg}

	noArg := dispatchQueryKnowledgeGraph(env, queryCall(t, `{"query_type":"tokens"}`), "a.example.com")
	if strings.Contains(noArg, "cookie-b") || !strings.Contains(noArg, "cookie-a") {
		t.Fatalf("tokens query without target = %q, want current host only", noArg)
	}

	path := dispatchQueryKnowledgeGraph(env, queryCall(t, `{"query_type":"tokens","target":"https://a.example.com/login"}`), "a.example.com")
	if strings.Contains(path, "TOOL_ERROR") || !strings.Contains(path, "cookie-a") {
		t.Fatalf("tokens query for path on current host = %q, want allowed", path)
	}

	other := dispatchQueryKnowledgeGraph(env, queryCall(t, `{"query_type":"tokens","target":"b.example.com"}`), "a.example.com")
	if !strings.Contains(other, "TOOL_ERROR") || strings.Contains(other, "cookie-b") {
		t.Fatalf("tokens query for other host = %q, want TOOL_ERROR without values", other)
	}
}

func TestQueryKnowledgeGraphTopologyStillCrossTarget(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddIP("10.1.1.1")

	env := &agentEnv{kg: kg}
	res := dispatchQueryKnowledgeGraph(env, queryCall(t, `{"query_type":"ips"}`), "a.example.com")
	if strings.Contains(res, "TOOL_ERROR") || !strings.Contains(res, "10.1.1.1") {
		t.Fatalf("ips query = %q, want cross-target topology answer", res)
	}
}

// TestQueryKnowledgeGraphVulnerabilitiesRedactsSecrets pins the query-side
// scrub: test_code and finding are raw evidence text and routinely embed
// harvested secrets, so the vulnerabilities answer must carry REDACTED
// markers instead of the secret values themselves.
func TestQueryKnowledgeGraphVulnerabilitiesRedactsSecrets(t *testing.T) {
	requireTestDB(t)

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddCredential("a.example.com", "alice", "pw-super")
	kg.AddToken("a.example.com", "default", "session=cook-secret")

	finding := "XSS reflecting session=cook-secret"
	if err := matrix.LogVulnerabilityWithStatus(
		matrix.GenerateVulnID("a.example.com", finding),
		"a.example.com",
		finding,
		"curl -H 'Authorization: pw-super' https://a.example.com/search",
		"yes",
		matrix.VulnerabilityStatusConfirmed,
		matrix.VulnerabilitySeverityHigh,
		matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}

	env := &agentEnv{kg: kg}
	res := dispatchQueryKnowledgeGraph(env, queryCall(t, `{"query_type":"vulnerabilities"}`), "a.example.com")
	if !strings.Contains(res, "REDACTED") {
		t.Fatalf("vulnerabilities query missing REDACTED markers: %s", res)
	}
	if strings.Contains(res, "pw-super") || strings.Contains(res, "cook-secret") {
		t.Fatalf("vulnerabilities query leaked harvested secrets: %s", res)
	}
}
