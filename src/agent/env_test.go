package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"charm.land/fantasy"
	"fire_starter/src/matrix"
)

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
