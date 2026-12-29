package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"charm.land/fantasy"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
)

// TestRestoreFoldLegacyTargetState pins the legacy path-keyed row fold: the
// host row restores through the faithful replay path first, its path-keyed
// variant folds into the host target (unioned ports/tokens/tools/credentials/
// port services, merged site map, max score) and is never re-minted as a
// schedulable target; the phase moves forward only. DB-gated: state rows are
// store-backed.
func TestRestoreFoldLegacyTargetState(t *testing.T) {
	dsn := requireTestDB(t)

	hostSitemap := matrix.NewSiteMap("app.local")
	if err := hostSitemap.AddURL("http://app.local/about", "GET", 200, "text/html", nil); err != nil {
		t.Fatalf("seed host sitemap: %v", err)
	}
	hostSMJSON, err := json.Marshal(hostSitemap)
	if err != nil {
		t.Fatalf("marshal host sitemap: %v", err)
	}
	legacySitemap := matrix.NewSiteMap("app.local")
	if err := legacySitemap.AddURL("http://app.local/admin", "GET", 200, "text/html", nil); err != nil {
		t.Fatalf("seed legacy sitemap: %v", err)
	}
	legacySMJSON, err := json.Marshal(legacySitemap)
	if err != nil {
		t.Fatalf("marshal legacy sitemap: %v", err)
	}

	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain: "app.local", Type: "url", CurrentPhase: string(matrix.PhaseExploitation),
		Score: 30, OpenPorts: []int{80}, Tokens: []string{"tok-a"},
		ExecutedTools: []string{"decision_one"}, Credentials: []matrix.CredentialInfo{{Username: "u1", Password: "p1"}},
		PortServices: map[int]string{80: "http"}, SiteMapJSON: string(hostSMJSON),
	}); err != nil {
		t.Fatalf("seed host row: %v", err)
	}
	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain: "app.local/admin", CurrentPhase: string(matrix.PhaseVulnerabilityAnalysis),
		Score: 70, OpenPorts: []int{443}, Tokens: []string{"tok-b"},
		ExecutedTools: []string{"decision_two"}, Credentials: []matrix.CredentialInfo{{Username: "u2", Password: "p2"}},
		PortServices: map[int]string{443: "https"}, SiteMapJSON: string(legacySMJSON),
	}); err != nil {
		t.Fatalf("seed legacy path row: %v", err)
	}

	env := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph(), globalIters: new(int)}
	t.Cleanup(env.kg.Close)
	if err := restorePersistedTargets(env); err != nil {
		t.Fatalf("restorePersistedTargets: %v", err)
	}

	values := env.kg.GetTargetValues()
	if len(values) != 1 || values[0] != "app.local" {
		t.Fatalf("targets after restore = %v, want only the host key (legacy path row folded, not re-minted)", values)
	}
	got, ok := env.kg.GetTarget("app.local")
	if !ok {
		t.Fatal("host target missing after restore")
	}
	if !slices.Equal(got.OpenPorts, []int{80, 443}) {
		t.Errorf("OpenPorts = %v, want host-first union [80 443]", got.OpenPorts)
	}
	if !slices.Equal(got.Tokens, []string{"tok-a", "tok-b"}) {
		t.Errorf("Tokens = %v, want [tok-a tok-b]", got.Tokens)
	}
	if !slices.Equal(got.ExecutedTools, []string{"decision_one", "decision_two"}) {
		t.Errorf("ExecutedTools = %v, want [decision_one decision_two]", got.ExecutedTools)
	}
	if len(got.Credentials) != 2 || got.Credentials[0].Username != "u1" || got.Credentials[1].Username != "u2" {
		t.Errorf("Credentials = %#v, want [u1 u2]", got.Credentials)
	}
	if got.PortServices[80] != "http" || got.PortServices[443] != "https" {
		t.Errorf("PortServices = %v, want 80:http 443:https", got.PortServices)
	}
	if got.SiteMap == nil || got.SiteMap.Root.Children["about"] == nil || got.SiteMap.Root.Children["admin"] == nil {
		t.Errorf("SiteMap = %+v, want merged host (about) and legacy (admin) pages", got.SiteMap)
	}
	if got.Score != 70 {
		t.Errorf("Score = %d, want max(30, 70) = 70", got.Score)
	}
	if got.CurrentPhase != matrix.PhaseExploitation {
		t.Errorf("phase = %q, want exploitation kept (host rank outranks the legacy vulnerability-analysis row)", got.CurrentPhase)
	}

	// Reverse direction: a legacy row further along the lifecycle moves the
	// host forward, never backward.
	t.Run("legacy phase moves the host forward", func(t *testing.T) {
		dsn := requireTestDB(t)
		if err := matrix.SaveTargetState(matrix.StoredTargetState{
			TargetDomain: "fwd.local", Type: "url", CurrentPhase: string(matrix.PhaseReconnaissance), Score: 5,
		}); err != nil {
			t.Fatalf("seed host row: %v", err)
		}
		if err := matrix.SaveTargetState(matrix.StoredTargetState{
			TargetDomain: "fwd.local/admin", CurrentPhase: string(matrix.PhaseExploitation), Score: 9,
		}); err != nil {
			t.Fatalf("seed legacy path row: %v", err)
		}
		env := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph(), globalIters: new(int)}
		t.Cleanup(env.kg.Close)
		if err := restorePersistedTargets(env); err != nil {
			t.Fatalf("restorePersistedTargets: %v", err)
		}
		got, ok := env.kg.GetTarget("fwd.local")
		if !ok {
			t.Fatal("host target missing after restore")
		}
		if got.CurrentPhase != matrix.PhaseExploitation {
			t.Errorf("phase = %q, want exploitation (legacy row outranks the host row, forward only)", got.CurrentPhase)
		}
		if got.Score != 9 {
			t.Errorf("Score = %d, want max(5, 9) = 9", got.Score)
		}
	})
}

// TestRegisterInitialTarget pins initial-target registration: URL targets
// register as URL targets with their resolved addresses allowlisted, IP
// literals register as IP targets, and bare hostnames register under the
// http:// URL form. DB-gated per plan (registration itself is graph-only).
func TestRegisterInitialTarget(t *testing.T) {
	requireTestDB(t)
	t.Setenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET", "1")

	t.Run("url target", func(t *testing.T) {
		kg := matrix.NewKnowledgeGraph()
		t.Cleanup(kg.Close)
		registerInitialTarget(kg, "http://app.invalid/", nil)
		got, ok := kg.GetTarget("app.invalid")
		if !ok || got.Type != "url" {
			t.Fatalf("URL target registration = ok:%t type:%q, want a url target", ok, got.Type)
		}
		if ips := kg.GetIPTargets(); len(ips) != 0 {
			t.Fatalf("GetIPTargets = %v, want none (no resolved addresses supplied)", ips)
		}
	})

	t.Run("ip literal", func(t *testing.T) {
		kg := matrix.NewKnowledgeGraph()
		t.Cleanup(kg.Close)
		registerInitialTarget(kg, "127.0.0.1", []string{"127.0.0.1"})
		got, ok := kg.GetTarget("127.0.0.1")
		if !ok || got.Type != "ip" {
			t.Fatalf("IP target registration = ok:%t type:%q, want an ip target", ok, got.Type)
		}
		if ips := kg.GetIPTargets(); !slices.Contains(ips, "127.0.0.1") {
			t.Fatalf("GetIPTargets = %v, want 127.0.0.1", ips)
		}
	})

	t.Run("bare hostname", func(t *testing.T) {
		kg := matrix.NewKnowledgeGraph()
		t.Cleanup(kg.Close)
		registerInitialTarget(kg, "bare.invalid", nil)
		got, ok := kg.GetTarget("bare.invalid")
		if !ok || got.Type != "url" {
			t.Fatalf("bare-host registration = ok:%t type:%q, want a url target", ok, got.Type)
		}
	})

	// The URL branch allowlists the resolved addresses: with a locked domain
	// scope, a port on the resolved address is admitted through the
	// allowlist (without it the same AddPort is a scope no-op).
	t.Run("resolved ips are allowlisted", func(t *testing.T) {
		kg := matrix.NewKnowledgeGraph()
		t.Cleanup(kg.Close)
		registerInitialTarget(kg, "http://app.invalid/", []string{"127.0.0.1"})
		kg.SetTargetScope([]string{"locked.invalid"}, "locked.invalid")
		kg.AddPort("127.0.0.1", 80)
		if _, ok := kg.GetTarget("127.0.0.1"); !ok {
			t.Fatal("AddPort on the resolved address was refused; registerInitialTarget must allowlist resolved IPs")
		}
	})
}

// TestConfigureTargetScope pins scope seeding: an ip_whitelist pins the
// run-mode allowlist to exactly its canonical entries, no whitelist derives
// the scope from the target, credentials and context values land on the
// graph, and the run's scope guard is installed. DB-gated per plan.
func TestConfigureTargetScope(t *testing.T) {
	requireTestDB(t)
	t.Setenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET", "1")

	t.Run("whitelist pins the allowlist", func(t *testing.T) {
		cfg := Config{
			Target:            "127.0.0.1",
			IPWhitelist:       []string{"127.0.0.1"},
			Credentials:       []Credential{{Username: "admin", Password: "s3cr3t"}},
			RulesOfEngagement: "no destructive testing",
		}
		guard := ConfigScopeGuard(cfg)
		env := &agentEnv{cfg: cfg, kg: matrix.NewKnowledgeGraph(), initialTarget: cfg.Target}
		t.Cleanup(env.kg.Close)

		configureTargetScope(env, guard)

		if env.scopeGuard != guard {
			t.Fatal("configureTargetScope must install the run's scope guard")
		}
		if len(env.allowlist) != 1 || !env.allowlist["127.0.0.1"] {
			t.Fatalf("allowlist = %v, want exactly the whitelisted 127.0.0.1", env.allowlist)
		}
		got, ok := env.kg.GetTarget("127.0.0.1")
		if !ok {
			t.Fatal("target missing after scope configuration")
		}
		foundCred := false
		for _, cred := range got.Credentials {
			if cred.Username == "admin" && cred.Password == "s3cr3t" {
				foundCred = true
			}
		}
		if !foundCred {
			t.Errorf("credentials = %#v, want the configured admin credential registered", got.Credentials)
		}
		if set, ok := env.kg.Context["ip_whitelist"].([]string); !ok || !slices.Equal(set, cfg.IPWhitelist) {
			t.Errorf("Context[ip_whitelist] = %#v, want the configured whitelist", env.kg.Context["ip_whitelist"])
		}
		if env.kg.Context["rules_of_engagement"] != "no destructive testing" {
			t.Errorf("Context[rules_of_engagement] = %v, want the configured ROE", env.kg.Context["rules_of_engagement"])
		}
	})

	t.Run("whitelist excludes non-listed target ips from the run allowlist", func(t *testing.T) {
		cfg := Config{Target: "127.0.0.1", IPWhitelist: []string{"127.0.0.2"}}
		env := &agentEnv{cfg: cfg, kg: matrix.NewKnowledgeGraph(), initialTarget: cfg.Target}
		t.Cleanup(env.kg.Close)

		configureTargetScope(env, ConfigScopeGuard(cfg))

		if len(env.allowlist) != 1 || !env.allowlist["127.0.0.2"] {
			t.Fatalf("allowlist = %v, want exactly the whitelisted 127.0.0.2", env.allowlist)
		}
		if _, ok := env.kg.GetTarget("127.0.0.1"); !ok {
			t.Fatal("the initial target itself must stay registered even when not whitelisted")
		}
	})

	t.Run("no whitelist derives scope from the target", func(t *testing.T) {
		cfg := Config{Target: "127.0.0.1"}
		env := &agentEnv{cfg: cfg, kg: matrix.NewKnowledgeGraph(), initialTarget: cfg.Target}
		t.Cleanup(env.kg.Close)

		configureTargetScope(env, ConfigScopeGuard(cfg))

		if len(env.allowlist) != 0 {
			t.Fatalf("allowlist = %v, want empty (target-derived mode)", env.allowlist)
		}
		if env.scopeGuard == nil {
			t.Fatal("scope guard must be installed non-nil")
		}
		if _, ok := env.kg.GetTarget("127.0.0.1"); !ok {
			t.Fatal("target-derived IPs must register the initial target")
		}
		if !slices.Equal(env.kg.TargetDomains, []string{"127.0.0.1"}) {
			t.Errorf("TargetDomains = %v, want derived [127.0.0.1]", env.kg.TargetDomains)
		}
	})
}

// smokeChildEnv switches TestRunAgentLocalSmoke into its in-process child
// mode (standard os/exec re-exec pattern). RunAgent mutates core's package
// transport set-once and builds a fresh scope guard per call, so a second
// in-process RunAgent would be refused by ConfigureTransport — each case
// therefore runs in its own fresh child process.
const smokeChildEnv = "FIRE_STARTER_TEST_SMOKE_CHILD"

// TestRunAgentLocalSmoke drives the full RunAgent entry point against a
// canned local-provider model: the happy path completes under 60s and writes
// the report file, and a pre-cancelled context returns the context error
// without generating a report.
func TestRunAgentLocalSmoke(t *testing.T) {
	if mode := os.Getenv(smokeChildEnv); mode != "" {
		runAgentSmokeChild(t, mode)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	for _, mode := range []string{"precancel", "happy"} {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRunAgentLocalSmoke$", "-test.count=1")
		cmd.Env = append(os.Environ(), smokeChildEnv+"="+mode)
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("%s child failed: %v\n%s", mode, err, out)
		}
	}
}

// fakeOpenAIModelServer speaks the minimal OpenAI chat-completions shape the
// fantasy openai provider parses: every response is plain assistant text
// with no tool calls.
func fakeOpenAIModelServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"no tool calls; budget exhaustion only"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
}

// runAgentSmokeChild is the in-process body of one smoke case (fresh
// process, pristine transport).
func runAgentSmokeChild(t *testing.T, mode string) {
	t.Helper()
	t.Setenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET", "1")

	modelSrv := fakeOpenAIModelServer(t)
	t.Cleanup(modelSrv.Close)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(targetSrv.Close)

	cfg := Config{
		Target:     targetSrv.URL + "/",
		Provider:   "local",
		BaseURL:    modelSrv.URL,
		Model:      "smoke",
		MaxIters:   2,
		DBURI:      "memory://",
		ReportPath: filepath.Join(t.TempDir(), "report.md"),
	}
	matrix.ResetDBForTest()
	t.Cleanup(matrix.ResetDBForTest)

	switch mode {
	case "happy":
		start := time.Now()
		report, err := RunAgent(context.Background(), cfg.Target, cfg, nil)
		if err != nil {
			t.Fatalf("RunAgent: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 60*time.Second {
			t.Fatalf("happy path took %s, want under 60s", elapsed)
		}
		if report == "" {
			t.Fatal("RunAgent returned an empty report string")
		}
		if !strings.Contains(report, "Report successfully saved") {
			t.Fatalf("report string = %q, want the successful-save message", report)
		}
		data, err := os.ReadFile(cfg.ReportPath)
		if err != nil || len(data) == 0 {
			t.Fatalf("report file: err=%v len=%d, want non-empty", err, len(data))
		}
		if !strings.Contains(string(data), "# Final Report") || !strings.Contains(string(data), "## Knowledge Graph Dump") {
			t.Fatalf("report file missing expected sections, got %q", string(data)[:min(400, len(data))])
		}
	case "precancel":
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		report, err := RunAgent(ctx, cfg.Target, cfg, nil)
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-cancelled RunAgent err = %v, want context.Canceled", err)
		}
		if report != "" {
			t.Fatalf("pre-cancelled RunAgent report = %q, want empty", report)
		}
		if _, statErr := os.Stat(cfg.ReportPath); !os.IsNotExist(statErr) {
			t.Fatalf("cancelled run must not write the report, stat err = %v", statErr)
		}
	default:
		t.Fatalf("unknown child mode %q", mode)
	}
}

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
	requireTestDB(t)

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
	saveTargetReport(kg, "app.example.com")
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
	def := executor.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	state := &httpRequestGateState{}

	scored := scoreTool(def, target, state)
	if scored.Score < 50 {
		t.Fatalf("expected initial http_request to remain highly ranked, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestBlockedWithoutNewIntelligence(t *testing.T) {
	def := executor.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)
	scored := scoreTool(def, target, state)
	if scored.Score >= 0 {
		t.Fatalf("expected http_request to be blocked without new intelligence, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestReenabledAfterNewIntelligence(t *testing.T) {
	def := executor.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)

	target.Vulnerabilities = append(target.Vulnerabilities, "interesting response behavior")
	scored := scoreTool(def, target, state)
	if scored.Score < 0 {
		t.Fatalf("expected http_request to be reenabled after new intelligence, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestAllowsOneAuthReopenPerTargetState(t *testing.T) {
	def := executor.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "session=abc")

	scored := scoreTool(def, target, state)
	if scored.Score < 0 {
		t.Fatalf("expected one auth-driven reopen, got %d (%v)", scored.Score, scored.Reasons)
	}

	state.setGate(target.Value, authReopenGateKey(httpRequestTargetFingerprint(target), httpRequestAuthFingerprint(target)))
	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "session=def")
	scored = scoreTool(def, target, state)
	if scored.Score >= 0 {
		t.Fatalf("expected repeated same-signal auth churn to stay blocked, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreTool_HTTPRequestAllowsMateriallyDifferentAuthState(t *testing.T) {
	def := executor.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "session=abc")
	first := scoreTool(def, target, state)
	if first.Score < 0 {
		t.Fatalf("expected first auth state to reopen, got %d (%v)", first.Score, first.Reasons)
	}

	state.setGate(target.Value, authReopenGateKey(httpRequestTargetFingerprint(target), httpRequestAuthFingerprint(target)))
	updateHTTPRequestGateState(state, target)
	target.Tokens = append(target.Tokens, "Authorization: Bearer token")
	second := scoreTool(def, target, state)
	if second.Score < 0 {
		t.Fatalf("expected materially different auth state to reopen, got %d (%v)", second.Score, second.Reasons)
	}
}

func TestScoreTool_HTTPRequestIgnoresGlobalSnapshotNoise(t *testing.T) {
	def := executor.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	state := &httpRequestGateState{}

	updateHTTPRequestGateState(state, target)

	scored := scoreTool(def, target, state)
	if scored.Score >= 0 {
		t.Fatalf("expected unrelated global changes to keep http_request blocked, got %d (%v)", scored.Score, scored.Reasons)
	}
}

func TestScoreToolHTTPRequestGateHonorsExecutedHistory(t *testing.T) {
	def := executor.ToolDefinition{Name: "decision_http_request", Technique: "http-request"}
	target := &matrix.Target{Value: "example.com", CurrentPhase: matrix.PhaseReconnaissance}
	state := &httpRequestGateState{
		lastTargetFingerprint: httpRequestTargetFingerprint(target),
		lastAuthFingerprint:   httpRequestAuthFingerprint(target),
	}

	// Helper hole: the tool ran (history) but the live gate state was never
	// updated, so the fingerprints match and no initial probe may be offered.
	target.ExecutedTools = []string{"decision_http_request"}
	scored := scoreTool(def, target, state)
	if scored.Score != -100 || len(scored.Reasons) == 0 || scored.Reasons[0] != "no new target intelligence since last http_request" {
		t.Fatalf("history-executed with stale gate state must stay blocked, got %d (%v)", scored.Score, scored.Reasons)
	}

	target.ExecutedTools = nil
	scored = scoreTool(def, target, state)
	if scored.Score < 50 || !slices.Contains(scored.Reasons, "http_request allowed for initial target probe") {
		t.Fatalf("expected initial-probe +50 without execution history, got %d (%v)", scored.Score, scored.Reasons)
	}

	// Restored targets arrive with history but no live gate state at all.
	target.ExecutedTools = []string{"decision_http_request"}
	scored = scoreTool(def, target, nil)
	if scored.Score != -100 || len(scored.Reasons) == 0 || scored.Reasons[0] != "already executed on this target" {
		t.Fatalf("nil gate state with execution history must stay blocked, got %d (%v)", scored.Score, scored.Reasons)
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
	// Verify episodic memory query
	kg.Memory.Store(matrix.MemoryEntry{
		Content:   "Tool: portscan | Target: target1.com | Summary: Open ports 80, 443",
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
	requireTestDB(t)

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

	if got := logHelperVulnerability(env, "app.example.com", vulnID, args(matrix.VulnerabilityStatusConfirmed)); !strings.Contains(got, "cannot mark confirmed") {
		t.Errorf("confirm without evidence = %q, want gate refusal", got)
	}

	env.evidenceToolRuns = 1
	if got := logHelperVulnerability(env, "app.example.com", vulnID, args(matrix.VulnerabilityStatusConfirmed)); strings.Contains(got, "TOOL_ERROR") {
		t.Errorf("confirm with evidence = %q, want success", got)
	}

	env.evidenceToolRuns = 0
	infoArgs := args(matrix.VulnerabilityStatusInformational)
	infoArgs["exploitable"] = "no"
	infoArgs["severity"] = matrix.VulnerabilitySeverityInformational
	if got := logHelperVulnerability(env, "app.example.com", vulnID, infoArgs); strings.Contains(got, "TOOL_ERROR") {
		t.Errorf("informational without evidence = %q, want success", got)
	}
}

// TestDispatchTechniqueTool_CachedPayloadIsNotEvidence pins the evidence
// freshness rule: a cached payload hit (in-session hash or stale persisted
// row) returns the already-executed summary but must NOT increment
// evidenceToolRuns — only a fresh successful run in this session satisfies
// the helper confirm gate.
func TestDispatchTechniqueTool_CachedPayloadIsNotEvidence(t *testing.T) {
	hash := "decision_test|" + `{"target":"https://app.example.com"}`
	env := &agentEnv{
		initialTarget: "app.example.com",
		payloadHashes: map[string]bool{hash: true},
	}
	call := fantasy.ToolCallContent{ToolName: "decision_test", Input: `{"target":"https://app.example.com"}`}

	res := dispatchTechniqueTool(context.Background(), env, call, true, "app.example.com")
	if strings.Contains(res, "TOOL_ERROR") {
		t.Errorf("cached payload in helper mode = %q, want already-executed summary", res)
	}
	if !strings.Contains(res, "cached successes do not count as verification evidence") {
		t.Errorf("cached payload response %q must state that cached successes are not verification evidence", res)
	}
	if env.evidenceToolRuns != 0 {
		t.Errorf("evidenceToolRuns = %d, want 0 (a stale cached success is not fresh verification evidence)", env.evidenceToolRuns)
	}
}

func TestRestorePersistedTargetsReplaysExecutedTools(t *testing.T) {
	dsn := requireTestDB(t)

	// First restore runs against the freshly truncated database with no state.
	seedEnv := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph()}
	defer seedEnv.kg.Close()
	restorePersistedTargets(seedEnv)

	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain:  "app.example.com",
		Type:          "url",
		CurrentPhase:  "scanning-enumeration",
		Score:         5,
		ExecutedTools: []string{"decision_nmap"},
	}); err != nil {
		t.Fatalf("SaveTargetState: %v", err)
	}

	env := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph()}
	defer env.kg.Close()
	restorePersistedTargets(env)

	target, ok := env.kg.GetTarget("app.example.com")
	if !ok {
		t.Fatalf("restored target app.example.com missing")
	}
	if len(target.ExecutedTools) != 1 || target.ExecutedTools[0] != "decision_nmap" {
		t.Fatalf("restored ExecutedTools = %#v, want [decision_nmap]", target.ExecutedTools)
	}

	scored := scoreTool(executor.ToolDefinition{Name: "decision_nmap", Phase: "reconnaissance"}, target, nil)
	if scored.Score != -100 {
		t.Fatalf("scoreTool for restored tool = %d, want -100 (already executed on this target)", scored.Score)
	}
}

// TestRunPostLoopHelpersScopedToThisRun pins the two-scope rule: a fresh
// candidate row on a host never scheduled this run is still validated (the
// helper runs and, via the no-tool-call stub model, marks it disproven); a
// stale row predating the run start on an unscheduled host is skipped; a
// finding already validated during the target loops is skipped.
func TestRunPostLoopHelpersScopedToThisRun(t *testing.T) {
	dsn := requireTestDB(t)

	runStartedAt := time.Now().UTC()

	// Fresh candidate on a target that was never scheduled this run: the
	// recency arm keeps it in scope, so the helper must run and resolve it.
	if err := matrix.LogVulnerabilityWithStatus("fresh-vid", "fresh.example.com", "Fresh finding", "poc", "no", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("log fresh candidate: %v", err)
	}
	// Stale candidate on an unscheduled host predating the run start: out of
	// scope on both arms, skipped.
	if err := matrix.LogVulnerabilityWithStatus("old-vid", "stale.example.com", "Stale finding", "poc", "no", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("log stale candidate: %v", err)
	}
	// Candidate on a scheduled target whose finding was already validated
	// during the target loops.
	if err := matrix.LogVulnerabilityWithStatus("done-vid", "app.example.com", "Already validated finding", "poc", "no", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown, matrix.VulnEvidence{}); err != nil {
		t.Fatalf("log done candidate: %v", err)
	}

	// Backdate the stale row via direct SQL so its date_time predates
	// runStartedAt.
	backdated := time.Now().UTC().Add(-2 * time.Hour).Format("2006-01-02 15:04:05.999999999-07:00")
	rawDB, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	if _, err := rawDB.Exec("UPDATE vuln SET date_time = $1 WHERE vuln_id = $2", backdated, "old-vid"); err != nil {
		t.Fatalf("backdate stale row: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close test db: %v", err)
	}

	executor, err := executor.New(nil)
	if err != nil {
		t.Fatalf("NewRealExecutor: %v", err)
	}
	env := &agentEnv{
		cfg:             Config{MaxIters: 10},
		model:           &helperNoToolCallModel{},
		kg:              matrix.NewKnowledgeGraph(),
		executor:        executor,
		globalIters:     new(int),
		helperProcessed: map[string]bool{"app.example.com|Already validated finding": true},
		runStartedAt:    runStartedAt,
	}
	defer env.kg.Close()

	runPostLoopHelpers(context.Background(), env, map[string]bool{"app.example.com": true})

	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities: %v", err)
	}
	statuses := make(map[string]string)
	for _, v := range vulns {
		statuses[v.VulnID] = v.Status
	}
	if statuses["fresh-vid"] != matrix.VulnerabilityStatusDisproven {
		t.Fatalf("fresh unscheduled candidate status = %q, want disproven (helper ran via the recency arm)", statuses["fresh-vid"])
	}
	if statuses["old-vid"] != matrix.VulnerabilityStatusCandidate {
		t.Fatalf("stale candidate status = %q, want still candidate (skipped: unscheduled and predates run)", statuses["old-vid"])
	}
	if statuses["done-vid"] != matrix.VulnerabilityStatusCandidate {
		t.Fatalf("done candidate status = %q, want still candidate (skipped: helperProcessed)", statuses["done-vid"])
	}
}

// helperNoToolCallModel answers every turn with text only, so the helper
// sub-agent exits its loop immediately and marks the finding disproven.
type helperNoToolCallModel struct {
	fantasy.LanguageModel
}

func (m *helperNoToolCallModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	return &fantasy.Response{
		Content: fantasy.ResponseContent{
			fantasy.TextContent{Text: "insufficient evidence to confirm; marking disproven"},
		},
	}, nil
}

// TestCompactHistoryKeepsToolPairs pins pair-safe compaction: when the
// sliding window's front lands between an assistant tool-call and its tool
// result, the orphaned leading tool results are dropped so every kept tool
// message resolves to an earlier assistant message in the compacted history.
func TestCompactHistoryKeepsToolPairs(t *testing.T) {
	history := []fantasy.Message{
		{Role: "system", Content: []fantasy.MessagePart{fantasy.TextPart{Text: "System prompt"}}},
		fantasy.NewUserMessage("User assignment"),
	}
	for i := 1; i <= 30; i++ {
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

	// With maxRecentMessages=5 the 16-message older window starts on the tool
	// result of pair 20 (an orphan); the drop must remove it.
	compacted := compactHistory(history, 5)
	if len(compacted) >= len(history) {
		t.Fatalf("expected history to shrink: compacted=%d original=%d", len(compacted), len(history))
	}

	seenCalls := make(map[string]bool)
	for _, msg := range compacted {
		switch msg.Role {
		case "assistant":
			for _, p := range msg.Content {
				if cp, ok := p.(fantasy.ToolCallPart); ok {
					seenCalls[cp.ToolCallID] = true
				}
			}
		case "tool":
			for _, p := range msg.Content {
				trp, ok := p.(fantasy.ToolResultPart)
				if !ok {
					continue
				}
				if !seenCalls[trp.ToolCallID] {
					t.Fatalf("tool result %q has no earlier assistant tool-call in the compacted history", trp.ToolCallID)
				}
			}
		}
	}

	condensed := false
	for _, msg := range compacted {
		if msg.Role != "tool" {
			continue
		}
		for _, p := range msg.Content {
			if trp, ok := p.(fantasy.ToolResultPart); ok {
				if tc, ok := trp.Output.(fantasy.ToolResultOutputContentText); ok && strings.Contains(tc.Text, "[Historical execution condensed]") {
					condensed = true
				}
			}
		}
	}
	if !condensed {
		t.Fatalf("expected older tool output to remain condensed")
	}
}

// TestDispatchTechniqueTool_CachedPathPayloadIsNotEvidence mirrors
// TestDispatchTechniqueTool_CachedPayloadIsNotEvidence with a path-bearing
// payload: the cached hit still early-returns with the already-executed
// summary, and still grants no evidence credit even though the payload ran
// against the helper's own host.
func TestDispatchTechniqueTool_CachedPathPayloadIsNotEvidence(t *testing.T) {
	hash := "decision_test|" + `{"target":"https://app.example.com/login.php"}`
	env := &agentEnv{
		initialTarget: "app.example.com",
		payloadHashes: map[string]bool{hash: true},
	}
	call := fantasy.ToolCallContent{ToolName: "decision_test", Input: `{"target":"https://app.example.com/login.php"}`}

	res := dispatchTechniqueTool(context.Background(), env, call, true, "app.example.com")
	if strings.Contains(res, "TOOL_ERROR") {
		t.Errorf("cached path payload in helper mode = %q, want already-executed summary", res)
	}
	if env.evidenceToolRuns != 0 {
		t.Errorf("evidenceToolRuns = %d, want 0 (cached host-matching success is still not fresh evidence)", env.evidenceToolRuns)
	}
}

// TestDispatchTechniqueTool_CachedPathOtherHostNotEvidence pins the other
// side of host-scoped evidence: a cached payload run against a different host
// does not count as verification evidence for this helper session.
func TestDispatchTechniqueTool_CachedPathOtherHostNotEvidence(t *testing.T) {
	hash := "decision_test|" + `{"target":"https://app.example.com/login.php"}`
	env := &agentEnv{
		initialTarget: "app.example.com",
		payloadHashes: map[string]bool{hash: true},
	}
	call := fantasy.ToolCallContent{ToolName: "decision_test", Input: `{"target":"https://app.example.com/login.php"}`}

	res := dispatchTechniqueTool(context.Background(), env, call, true, "other.example.com")
	if strings.Contains(res, "TOOL_ERROR") {
		t.Errorf("cached payload in helper mode = %q, want cached-evidence summary", res)
	}
	if env.evidenceToolRuns != 0 {
		t.Errorf("evidenceToolRuns = %d, want 0 (payload ran against a different host)", env.evidenceToolRuns)
	}
}

// TestRunTargetAgentExhaustionMovesToReporting pins the scan-finishing
// invariant: a target whose shared global iteration budget runs out is
// force-moved to the reporting phase with its partial report saved, so a
// budget-exhausted target can never leave a run unfinished.
func TestRunTargetAgentExhaustionMovesToReporting(t *testing.T) {
	model := &noToolCallModel{}
	env := newCancelTestEnv(t, model)
	env.cfg.MaxIters = 3
	env.kg.AddURL("budget.example.com", "https://budget.example.com")
	env.kg.SetTargetPhase("budget.example.com", matrix.PhaseExploitation)

	if err := runTargetAgent(context.Background(), env, "budget.example.com"); err != nil {
		t.Fatalf("runTargetAgent: %v", err)
	}

	if model.calls != 3 {
		t.Fatalf("model calls = %d, want 3 (one per global iteration)", model.calls)
	}
	if phase := env.kg.GetTargetPhase("budget.example.com"); phase != matrix.PhaseReporting {
		t.Fatalf("phase after budget exhaustion = %q, want reporting", phase)
	}
	if env.kg.Context["target_reporting_budget.example.com"] != true {
		t.Fatalf("partial target report not saved after forced reporting")
	}
	if pending := env.kg.GetPendingTargets(nil); len(pending) != 0 {
		t.Fatalf("exhausted target still pending after forced reporting: %v", pending)
	}
}

// TestRunOrchestrationLoopGlobalBudgetSharedAcrossTargets pins max_iters as a
// run-wide budget: two targets sharing MaxIters=3 make exactly 3 model calls
// in total — the second target starts, sees the exhausted global counter at
// its first loop-top check, and is force-moved to reporting without ever
// reaching the model.
func TestRunOrchestrationLoopGlobalBudgetSharedAcrossTargets(t *testing.T) {
	model := &noToolCallModel{}
	env := newCancelTestEnv(t, model)
	env.cfg.MaxIters = 3
	env.kg.AddURL("alpha.example.com", "https://alpha.example.com")
	env.kg.AddURL("beta.example.com", "https://beta.example.com")

	processed, err := runOrchestrationLoop(context.Background(), env)
	if err != nil {
		t.Fatalf("runOrchestrationLoop: %v", err)
	}
	if len(processed) != 2 {
		t.Fatalf("processed = %v, want both targets scheduled", processed)
	}
	if model.calls != 3 {
		t.Fatalf("model calls = %d, want 3 shared across both targets (per-target budgeting would make 6)", model.calls)
	}
	if iters := *env.globalIters; iters != 3 {
		t.Fatalf("globalIters = %d, want 3", iters)
	}
	for _, target := range []string{"alpha.example.com", "beta.example.com"} {
		if phase := env.kg.GetTargetPhase(target); phase != matrix.PhaseReporting {
			t.Fatalf("phase of %s after global exhaustion = %q, want reporting", target, phase)
		}
	}
	if pending := env.kg.GetPendingTargets(nil); len(pending) != 0 {
		t.Fatalf("targets still pending after global exhaustion: %v", pending)
	}
}

// noToolCallModel answers every Generate with plain text and no tool calls,
// so the target loop burns the shared global iteration budget without ever
// completing the target.
type noToolCallModel struct {
	fantasy.LanguageModel
	calls int
}

func (m *noToolCallModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.calls++
	return &fantasy.Response{Content: fantasy.ResponseContent{
		fantasy.TextContent{Text: "no tool calls; the loop should exhaust its budget"},
	}}, nil
}

// steeringCaptureModel behaves like noToolCallModel but records the
// flattened prompt of every Generate call; after the first call it seeds a
// third steering row to prove mid-run cursor pickup.
type steeringCaptureModel struct {
	fantasy.LanguageModel
	t       *testing.T
	prompts []string
	seeded  bool
}

func (m *steeringCaptureModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	var texts []string
	for _, part := range call.Prompt {
		for _, p := range part.Content {
			if tp, ok := p.(fantasy.TextPart); ok {
				texts = append(texts, tp.Text)
			}
		}
	}
	m.prompts = append(m.prompts, strings.Join(texts, "\n"))
	if !m.seeded {
		m.seeded = true
		if _, err := matrix.AddSteeringMessage(matrix.ActiveScanID(), "check the admin panel"); err != nil {
			m.t.Fatalf("seed third steering row: %v", err)
		}
	}
	return &fantasy.Response{Content: fantasy.ResponseContent{
		fantasy.TextContent{Text: "no tool calls; the loop should exhaust its budget"},
	}}, nil
}

// TestRunTargetAgentInjectsOperatorSteering pins the mid-scan steering poll:
// rows queued for the active scan ride the next model turn as
// "OPERATOR STEERING: " system messages in queue order, rows queued between
// iterations are picked up on the following turn, and the cursor advances so
// consumed rows are never re-injected. cfg.DBURI stays EMPTY on purpose —
// the default env-chain deployment (empty db_uri resolved inside InitDB)
// must deliver steering too. (DB-gated: steering is store-backed.)
func TestRunTargetAgentInjectsOperatorSteering(t *testing.T) {
	if _, ok := matrix.TestDSNFor("agent"); !ok {
		t.Skip("set FIRE_STARTER_TEST_POSTGRES_DSN to a disposable PostgreSQL instance")
	}

	model := &steeringCaptureModel{t: t}
	env := newCancelTestEnv(t, model) // requireTestDB: fresh store, tables truncated; cfg.DBURI stays ""
	env.cfg.MaxIters = 3
	scanID := matrix.ActiveScanID()

	if _, err := matrix.AddSteeringMessage(scanID, "focus on auth endpoints"); err != nil {
		t.Fatal(err)
	}
	if _, err := matrix.AddSteeringMessage(scanID, "watch for rate limits"); err != nil {
		t.Fatal(err)
	}

	env.kg.AddURL("steer.example.com", "https://steer.example.com")
	if err := runTargetAgent(context.Background(), env, "steer.example.com"); err != nil {
		t.Fatalf("runTargetAgent: %v", err)
	}

	if len(model.prompts) < 2 {
		t.Fatalf("model calls = %d, want at least 2", len(model.prompts))
	}
	first := model.prompts[0]
	one := strings.Index(first, "OPERATOR STEERING: focus on auth endpoints")
	two := strings.Index(first, "OPERATOR STEERING: watch for rate limits")
	if one == -1 || two == -1 || one > two {
		t.Fatalf("first prompt steering = one:%d two:%d, want both present in queue order", one, two)
	}
	if !strings.Contains(model.prompts[1], "OPERATOR STEERING: check the admin panel") {
		t.Fatalf("second prompt missing the mid-run steering row")
	}
	if env.steeringCursor == 0 {
		t.Fatal("steering cursor never advanced")
	}
	rows, err := matrix.ListSteeringMessages(scanID, env.steeringCursor)
	if err != nil {
		t.Fatalf("list past cursor: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows past cursor = %+v, want none (cursor consumed everything)", rows)
	}
}

// TestConfigDBURIDefaultsAndOverride pins the db_uri config surface: the
// default is empty (resolution happens in InitDB via the env chain), an
// explicit override wins, and an explicit empty value stays empty.
func TestConfigDBURIDefaultsAndOverride(t *testing.T) {
	if got := DefaultConfig().DBURI; got != "" {
		t.Fatalf("DefaultConfig().DBURI = %q, want empty (resolution happens in InitDB)", got)
	}
	defaultCfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig without file: %v", err)
	}
	if got := defaultCfg.DBURI; got != "" {
		t.Fatalf(`LoadConfig("").DBURI = %q, want empty`, got)
	}

	dir := t.TempDir()
	overridePath := filepath.Join(dir, "override.json")
	if err := os.WriteFile(overridePath, []byte(`{"db_uri":"postgres://user:pw@db.internal:5433/engagement?sslmode=disable"}`), 0600); err != nil {
		t.Fatalf("write override config: %v", err)
	}
	cfg, err := LoadConfig(overridePath)
	if err != nil {
		t.Fatalf("LoadConfig override: %v", err)
	}
	if cfg.DBURI != "postgres://user:pw@db.internal:5433/engagement?sslmode=disable" {
		t.Fatalf("LoadConfig override DBURI = %q, want the configured value", cfg.DBURI)
	}

	emptyPath := filepath.Join(dir, "empty_db_uri.json")
	if err := os.WriteFile(emptyPath, []byte(`{"db_uri":""}`), 0600); err != nil {
		t.Fatalf("write empty db_uri config: %v", err)
	}
	cfg, err = LoadConfig(emptyPath)
	if err != nil {
		t.Fatalf("LoadConfig empty db_uri: %v", err)
	}
	if cfg.DBURI != "" {
		t.Fatalf("LoadConfig empty db_uri = %q, want empty (no backfill; resolution happens in InitDB)", cfg.DBURI)
	}
}

// TestRestorePersistedTargetsAppliesPersistedScore pins score restore: the
// persisted score is authoritative over replay-derived bumps, ports are
// restored, and the configured db_uri (not the env-chain default) is the
// source.
func TestRestorePersistedTargetsAppliesPersistedScore(t *testing.T) {
	dsn := requireTestDB(t)
	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain: "scored.example.com",
		Type:         "url",
		CurrentPhase: "exploitation",
		Score:        42,
		OpenPorts:    []int{8042},
	}); err != nil {
		t.Fatalf("SaveTargetState: %v", err)
	}
	matrix.CloseDB()

	env := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph()}
	defer env.kg.Close()
	restorePersistedTargets(env)

	target, ok := env.kg.GetTarget("scored.example.com")
	if !ok {
		t.Fatalf("restored target scored.example.com missing")
	}
	if target.Score != 42 {
		t.Fatalf("restored Score = %d, want 42 (persisted value authoritative)", target.Score)
	}
	if len(target.OpenPorts) != 1 || target.OpenPorts[0] != 8042 {
		t.Fatalf("restored OpenPorts = %#v, want [8042]", target.OpenPorts)
	}
}

// TestRestorePersistedTargetsRestoresRichState pins the D2 restore replay:
// credentials, port-service banners, and the site map round-trip through
// target_state back into the in-memory KG via restorePersistedTargets.
func TestRestorePersistedTargetsRestoresRichState(t *testing.T) {
	dsn := requireTestDB(t)

	sm := matrix.NewSiteMap("rich.example.com")
	if err := sm.AddURL("http://rich.example.com/login", "GET", 200, "text/html", nil); err != nil {
		t.Fatalf("SiteMap AddURL: %v", err)
	}
	smJSON, err := json.Marshal(sm)
	if err != nil {
		t.Fatalf("marshal site map: %v", err)
	}

	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain:  "rich.example.com",
		Type:          "url",
		CurrentPhase:  "exploitation",
		Score:         7,
		OpenPorts:     []int{8080},
		Tokens:        []string{"session-token"},
		Credentials:   []matrix.CredentialInfo{{Username: "admin", Password: "s3cret"}},
		PortServices:  map[int]string{8080: "http-proxy"},
		ExecutedTools: []string{"decision_nmap"},
		SiteMapJSON:   string(smJSON),
	}); err != nil {
		t.Fatalf("SaveTargetState: %v", err)
	}
	matrix.CloseDB()

	env := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph()}
	defer env.kg.Close()
	restorePersistedTargets(env)

	target, ok := env.kg.GetTarget("rich.example.com")
	if !ok {
		t.Fatalf("restored target rich.example.com missing")
	}
	if len(target.Credentials) != 1 || target.Credentials[0].Username != "admin" || target.Credentials[0].Password != "s3cret" {
		t.Fatalf("restored Credentials = %#v, want [{admin s3cret}]", target.Credentials)
	}
	if len(target.PortServices) != 1 || target.PortServices[8080] != "http-proxy" {
		t.Fatalf("restored PortServices = %#v, want map[8080:http-proxy]", target.PortServices)
	}
	if target.SiteMap == nil || target.SiteMap.NodeCount() < 2 {
		t.Fatalf("restored SiteMap = %#v, want non-nil with NodeCount() > 1", target.SiteMap)
	}
}

// TestRestorePersistedTargetsFaithfulForStaticAssetRows pins the restore
// behavior for legacy static-asset-path rows (which AddURL used to skip via
// isStaticAssetPath): the path row is never re-minted as a schedulable
// target — it folds into the host row, keeping the stored type (no flip to
// "ip"), with ports and executed tools merged onto the host target.
func TestRestorePersistedTargetsFaithfulForStaticAssetRows(t *testing.T) {
	dsn := requireTestDB(t)

	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain:  "cdn.example.com/logo.png",
		Type:          "url",
		CurrentPhase:  "reconnaissance",
		Score:         3,
		OpenPorts:     []int{443},
		ExecutedTools: []string{"decision_nmap"},
	}); err != nil {
		t.Fatalf("SaveTargetState: %v", err)
	}
	matrix.CloseDB()

	env := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph()}
	defer env.kg.Close()
	restorePersistedTargets(env)

	if _, ok := env.kg.GetTarget("cdn.example.com/logo.png"); ok {
		t.Fatalf("legacy path row cdn.example.com/logo.png was re-minted as a target; want it folded into cdn.example.com")
	}
	snaps := env.kg.GetTargetsSnapshot()
	if len(snaps) != 1 {
		t.Fatalf("GetTargetsSnapshot() = %d targets, want exactly [cdn.example.com]", len(snaps))
	}
	// Fold semantics: EnsureTarget keeps the stored type (no flip to "ip"
	// via AddPort), and ports/tools arrive via direct union in the fold
	// closure — no per-field replay.
	target, ok := env.kg.GetTarget("cdn.example.com")
	if !ok {
		t.Fatalf("host target cdn.example.com missing after fold")
	}
	if target.Type != "url" {
		t.Fatalf("folded Type = %q, want \"url\" (no flip to ip)", target.Type)
	}
	if len(target.OpenPorts) != 1 || target.OpenPorts[0] != 443 {
		t.Fatalf("folded OpenPorts = %#v, want [443]", target.OpenPorts)
	}
	if len(target.ExecutedTools) != 1 || target.ExecutedTools[0] != "decision_nmap" {
		t.Fatalf("folded ExecutedTools = %#v, want [decision_nmap]", target.ExecutedTools)
	}
	if target.Score != 3 {
		t.Fatalf("folded Score = %d, want 3", target.Score)
	}
	if target.CurrentPhase != matrix.PhaseReconnaissance {
		t.Fatalf("folded CurrentPhase = %q, want %q", target.CurrentPhase, matrix.PhaseReconnaissance)
	}
	scored := scoreTool(executor.ToolDefinition{Name: "decision_nmap", Phase: "reconnaissance"}, target, nil)
	if scored.Score != -100 {
		t.Fatalf("scoreTool for folded tool on host target = %d, want -100", scored.Score)
	}
}

// TestRestorePersistedTargetsFoldsLegacyPathRowsIntoHost replays the live
// fire_starter.db pattern that motivated the fold: a bare-host row plus
// legacy path-keyed rows and a junk empty-domain row restore to exactly one
// schedulable host target with the unioned state.
func TestRestorePersistedTargetsFoldsLegacyPathRowsIntoHost(t *testing.T) {
	dsn := requireTestDB(t)

	hostSM := matrix.NewSiteMap("h.com")
	if err := hostSM.AddURL("http://h.com/admin", "GET", 200, "text/html", nil); err != nil {
		t.Fatalf("AddURL: %v", err)
	}
	hostSMJSON, err := json.Marshal(hostSM)
	if err != nil {
		t.Fatalf("marshal host sitemap: %v", err)
	}

	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain:  "h.com",
		Type:          "url",
		CurrentPhase:  "scanning-enumeration",
		Score:         20,
		ExecutedTools: []string{"t1"},
	}); err != nil {
		t.Fatalf("SaveTargetState(h.com): %v", err)
	}
	if err := matrix.SaveTargetState(matrix.StoredTargetState{
		TargetDomain: "h.com/admin",
		Type:         "url",
		CurrentPhase: "reporting",
		Score:        5,
		Tokens:       []string{"tok"},
		Credentials:  []matrix.CredentialInfo{{Username: "u", Password: "p"}},
		SiteMapJSON:  string(hostSMJSON),
	}); err != nil {
		t.Fatalf("SaveTargetState(h.com/admin): %v", err)
	}
	if err := matrix.SaveTargetState(matrix.StoredTargetState{TargetDomain: "", Type: "url"}); err != nil {
		t.Fatalf("SaveTargetState(empty row): %v", err)
	}
	matrix.CloseDB()

	env := &agentEnv{cfg: Config{DBURI: dsn}, kg: matrix.NewKnowledgeGraph()}
	defer env.kg.Close()
	restorePersistedTargets(env)

	snaps := env.kg.GetTargetsSnapshot()
	if len(snaps) != 1 {
		keys := make([]string, 0, len(snaps))
		for k := range snaps {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t.Fatalf("GetTargetsSnapshot() = %v, want exactly [h.com]", keys)
	}
	target, ok := snaps["h.com"]
	if !ok {
		t.Fatalf("host target h.com missing after restore")
	}
	if target.CurrentPhase != matrix.PhaseReporting {
		t.Fatalf("CurrentPhase = %q, want %q (fold row's later phase wins)", target.CurrentPhase, matrix.PhaseReporting)
	}
	if len(target.ExecutedTools) != 1 || target.ExecutedTools[0] != "t1" {
		t.Fatalf("ExecutedTools = %#v, want [t1]", target.ExecutedTools)
	}
	if len(target.Credentials) != 1 || target.Credentials[0].Username != "u" || target.Credentials[0].Password != "p" {
		t.Fatalf("Credentials = %#v, want [{u p}]", target.Credentials)
	}
	if len(target.Tokens) != 1 || target.Tokens[0] != "tok" {
		t.Fatalf("Tokens = %#v, want [tok]", target.Tokens)
	}
	if target.Score != 20 {
		t.Fatalf("Score = %d, want 20 (host row's higher score kept)", target.Score)
	}
	if target.SiteMap == nil || target.SiteMap.Root.Children["admin"] == nil {
		t.Fatalf("SiteMap = %v, want /admin merged into the host sitemap", target.SiteMap)
	}
	if pending := env.kg.GetPendingTargets(map[string]bool{}); len(pending) != 0 {
		t.Fatalf("GetPendingTargets() = %v, want [] (reporting-phase targets are complete)", pending)
	}
}

// TestRestorePersistedTargetsInitDBFailureIsFatal pins the B1 rule: a
// database that cannot be initialized must fail the run with an error naming
// the database failure, not silently continue with an empty graph that would
// re-attack already-covered targets. Needs no live database — the DSN points
// at a refused loopback port.
func TestRestorePersistedTargetsInitDBFailureIsFatal(t *testing.T) {
	t.Cleanup(matrix.ResetDBForTest)
	matrix.ResetDBForTest()

	env := &agentEnv{
		cfg:           Config{DBURI: "postgres://127.0.0.1:1/fire_starter_restore_probe?sslmode=disable"},
		initialTarget: "app.example.com",
		kg:            matrix.NewKnowledgeGraph(),
	}
	defer env.kg.Close()

	err := restorePersistedTargets(env)
	if err == nil {
		t.Fatalf("restorePersistedTargets with an un-initializable database must fail, got nil")
	}
	if !strings.Contains(err.Error(), "failed to init") {
		t.Errorf("error %q must name the database init failure", err)
	}
	if _, dbErr := matrix.GetVulnerabilities(); dbErr == nil || !strings.Contains(dbErr.Error(), "database not initialized") {
		t.Errorf("after failed InitDB the singleton must stay uninitialized, got err=%v", dbErr)
	}
}

// TestNewAgentEnvInitDBFailureIsFatal pins the caller contract: newAgentEnv
// closes the freshly built knowledge graph and propagates the database
// failure instead of returning a run environment over an empty graph.
func TestNewAgentEnvInitDBFailureIsFatal(t *testing.T) {
	t.Cleanup(matrix.ResetDBForTest)
	matrix.ResetDBForTest()

	env, err := newAgentEnv("app.example.com", Config{DBURI: "postgres://127.0.0.1:1/fire_starter_env_probe?sslmode=disable"}, nil, ConfigScopeGuard(Config{DBURI: "postgres://127.0.0.1:1/fire_starter_env_probe?sslmode=disable"}))
	if err == nil {
		if env != nil {
			env.kg.Close()
		}
		t.Fatalf("newAgentEnv with an un-initializable database must fail, got env=%v err=nil", env)
	}
	if !strings.Contains(err.Error(), "failed to init") {
		t.Errorf("error %q must name the database init failure", err)
	}
	if env != nil {
		t.Errorf("newAgentEnv must return a nil env on database failure, got %#v", env)
	}
}

// TestGenerateFinalReportSurfacesPersistErrors pins the B2 report line: the
// returned report string must disclose the count of failed database writes on
// both the LLM narrative path (model nil → fallback summary here) and any
// other final-assembly path, since they converge on one return.
func TestGenerateFinalReportSurfacesPersistErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Cleanup(matrix.ResetDBForTest)
	matrix.ResetDBForTest()

	env := &agentEnv{kg: matrix.NewKnowledgeGraph(), persistErrors: 2}
	defer env.kg.Close()
	env.cfg.ReportPath = filepath.Join(t.TempDir(), "report.md")

	report := generateFinalReport(context.Background(), env)
	if !strings.Contains(report, "persistence failures: 2") {
		t.Errorf("final report %q must surface the persist-failure count", report)
	}

	env.persistErrors = 0
	report = generateFinalReport(context.Background(), env)
	if strings.Contains(report, "persistence failures") {
		t.Errorf("clean-run report %q must not carry a persistence-failures line", report)
	}
}

// --- D1: cancellation ---

// noCallModel fails the test if its Generate is ever invoked: after a
// cancelled context no scheduling work may reach the model.
type noCallModel struct {
	fantasy.LanguageModel
	t *testing.T
}

func (m *noCallModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.t.Fatalf("model must not be invoked: the run context is already cancelled")
	return nil, nil
}

// cancelAfterFirstCallModel cancels the run context while answering the
// first Generate with a cheap knowledge-graph query tool call, so the loops
// must unwind at the next iteration boundary instead of calling again.
type cancelAfterFirstCallModel struct {
	fantasy.LanguageModel
	cancel func()
	calls  int
}

func (m *cancelAfterFirstCallModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.calls++
	if m.calls == 1 {
		m.cancel()
		return &fantasy.Response{Content: fantasy.ResponseContent{
			fantasy.ToolCallContent{ToolCallID: "q-1", ToolName: "query_knowledge_graph", Input: `{"query_type":"ips"}`},
		}}, nil
	}
	return &fantasy.Response{Content: fantasy.ResponseContent{
		fantasy.TextContent{Text: "loop should have stopped before this call"},
	}}, nil
}

func newCancelTestEnv(t *testing.T, model fantasy.LanguageModel) *agentEnv {
	requireTestDB(t)
	kg := matrix.NewKnowledgeGraph()
	t.Cleanup(kg.Close)
	// Minimal real executor: registered targets make rankTools enumerate the
	// executor's tools, so a nil executor would panic on a nil deref before
	// the model stub is ever reached.
	executor, err := executor.New([]executor.Decision{
		{Identifier: "tool_default", Technique: "unknown_technique", UseCase: "testing"},
	})
	if err != nil {
		t.Fatalf("NewRealExecutor: %v", err)
	}
	iters := 0
	return &agentEnv{
		cfg:         Config{MaxIters: 5},
		model:       model,
		kg:          kg,
		executor:    executor,
		globalIters: &iters,
	}
}

// TestRunOrchestrationLoopPreCancelledContextReturnsImmediately pins the D1
// rule: a pre-cancelled run context must abort scheduling at the top of the
// first iteration with the context error and an empty processed set — the
// model is never reached.
func TestRunOrchestrationLoopPreCancelledContextReturnsImmediately(t *testing.T) {
	model := &noCallModel{t: t}
	env := newCancelTestEnv(t, model)
	env.kg.AddURL("a.example.com", "https://a.example.com")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	processed, err := runOrchestrationLoop(ctx, env)
	if err != context.Canceled {
		t.Fatalf("runOrchestrationLoop err = %v, want context.Canceled", err)
	}
	if len(processed) != 0 {
		t.Fatalf("processed = %v, want empty (cancelled before any scheduling)", processed)
	}
	if iters := *env.globalIters; iters != 0 {
		t.Fatalf("globalIters = %d, want 0 (no target loop started)", iters)
	}
}

// TestRunOrchestrationLoopStopsSchedulingAfterCancel pins the inner-loop ctx
// check: with two pending targets and the context cancelled mid-first-target,
// only the first target may be scheduled — the second inner iteration must
// return instead of starting another target agent.
func TestRunOrchestrationLoopStopsSchedulingAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	model := &cancelAfterFirstCallModel{cancel: cancel}
	env := newCancelTestEnv(t, model)
	env.kg.AddURL("alpha.example.com", "https://alpha.example.com")
	env.kg.AddURL("beta.example.com", "https://beta.example.com")

	processed, err := runOrchestrationLoop(ctx, env)
	if err != context.Canceled {
		t.Fatalf("runOrchestrationLoop err = %v, want context.Canceled", err)
	}
	if len(processed) != 1 {
		t.Fatalf("processed = %v, want exactly the one target scheduled before cancel", processed)
	}
	if model.calls != 1 {
		t.Fatalf("model calls = %d, want 1 (cancelled run must not reach the model again)", model.calls)
	}
	// Cancellation is exempt from the reporting invariant: the interrupted
	// target keeps its true phase and stays pending for the next run's
	// resume — it must never be force-moved to reporting.
	if phase := env.kg.GetTargetPhase("alpha.example.com"); phase == matrix.PhaseReporting {
		t.Fatalf("cancelled target force-moved to reporting, want its true phase preserved")
	}
	pending := env.kg.GetPendingTargets(nil)
	found := false
	for _, p := range pending {
		if p == "alpha.example.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cancelled target no longer pending: %v", pending)
	}
}

// TestRunOrchestrationLoopRunsUntilAllTargetsReporting pins the scan-finishing
// invariant: the loop keeps scheduling until every host-scope target has
// reached the reporting phase — a model that never completes a target still
// ends with every target reporting (forced out by the shared global budget)
// and nothing pending.
func TestRunOrchestrationLoopRunsUntilAllTargetsReporting(t *testing.T) {
	model := &noToolCallModel{}
	env := newCancelTestEnv(t, model)
	env.cfg.MaxIters = 2
	env.kg.AddURL("alpha.example.com", "https://alpha.example.com")
	env.kg.AddURL("beta.example.com", "https://beta.example.com")

	processed, err := runOrchestrationLoop(context.Background(), env)
	if err != nil {
		t.Fatalf("runOrchestrationLoop: %v", err)
	}
	if len(processed) != 2 {
		t.Fatalf("processed = %v, want both targets scheduled", processed)
	}
	for _, target := range []string{"alpha.example.com", "beta.example.com"} {
		if phase := env.kg.GetTargetPhase(target); phase != matrix.PhaseReporting {
			t.Fatalf("target %s phase = %q, want reporting", target, phase)
		}
	}
	if pending := env.kg.GetPendingTargets(nil); len(pending) != 0 {
		t.Fatalf("pending targets remain after the loop: %v", pending)
	}
	if model.calls != 2 {
		t.Fatalf("model calls = %d, want 2 (shared budget of 2, exhausted by the first target; the second is force-moved without a call)", model.calls)
	}
}

// TestRunTargetAgentReturnsOnCancelledContext pins the D1 check at the top of
// the target loop: after a mid-run cancellation the loop returns the context
// error at the next iteration boundary instead of issuing another Generate.
func TestRunTargetAgentReturnsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	model := &cancelAfterFirstCallModel{cancel: cancel}
	env := newCancelTestEnv(t, model)

	err := runTargetAgent(ctx, env, "cancel.example.com")
	if err != context.Canceled {
		t.Fatalf("runTargetAgent err = %v, want context.Canceled", err)
	}
	if model.calls != 1 {
		t.Fatalf("model calls = %d, want 1 (cancelled loop must not generate again)", model.calls)
	}
}

// --- D2: retry classification + jitter ---

// genErrorModel returns the configured error from every Generate call and
// counts the invocations.
type genErrorModel struct {
	fantasy.LanguageModel
	err   error
	calls int
}

func (m *genErrorModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.calls++
	return nil, m.err
}

// TestGenerateWithRetryNonRetryableFailsImmediately pins the classification:
// an auth-style error must return after exactly one Generate call.
func TestGenerateWithRetryNonRetryableFailsImmediately(t *testing.T) {
	m := &genErrorModel{err: fmt.Errorf("invalid api key supplied")}
	_, err := generateWithRetry(context.Background(), m, fantasy.Call{}, 3)
	if err == nil || !strings.Contains(err.Error(), "invalid api key") {
		t.Fatalf("err = %v, want the original invalid-api-key error", err)
	}
	if m.calls != 1 {
		t.Fatalf("Generate calls = %d, want 1 (non-retryable error must not be retried)", m.calls)
	}
}

// TestGenerateWithRetryRateLimitRetries pins the throttle path: a 429 error
// is retryable, so maxRetries=1 yields initial call + one retry.
func TestGenerateWithRetryRateLimitRetries(t *testing.T) {
	m := &genErrorModel{err: fmt.Errorf("429 too many requests")}
	_, err := generateWithRetry(context.Background(), m, fantasy.Call{}, 1)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("err = %v, want the original 429 error after exhausting retries", err)
	}
	if m.calls != 2 {
		t.Fatalf("Generate calls = %d, want 2 (initial + 1 retry)", m.calls)
	}
}

// TestGenerateWithRetry5xxRetries pins the 5xx status-token classification:
// a bare 500 in the error string is retryable.
func TestGenerateWithRetry5xxRetries(t *testing.T) {
	m := &genErrorModel{err: fmt.Errorf("500 internal server error")}
	_, _ = generateWithRetry(context.Background(), m, fantasy.Call{}, 1)
	if m.calls != 2 {
		t.Fatalf("Generate calls = %d, want 2 (5xx errors are retryable)", m.calls)
	}
}

// TestGenerateWithRetryJitterBoundsBackoffSleep pins the ±20% jitter: the
// first (non-rate-limit) backoff is 500ms, so with maxRetries=1 the whole
// call must take 500ms × [0.8, 1.2] ± 50ms scheduling tolerance.
func TestGenerateWithRetryJitterBoundsBackoffSleep(t *testing.T) {
	m := &genErrorModel{err: fmt.Errorf("500 internal server error")}
	start := time.Now()
	_, _ = generateWithRetry(context.Background(), m, fantasy.Call{}, 1)
	elapsed := time.Since(start)

	if elapsed < 350*time.Millisecond || elapsed > 650*time.Millisecond {
		t.Fatalf("elapsed = %v, want within [350ms, 650ms] (500ms backoff ±20%% jitter ±50ms tolerance)", elapsed)
	}
}

// --- D4: panic containment (agent dispatch path) ---

// TestDispatchTechniqueToolPanickingExecutorIsContained pins the recover
// wrapper: a module executor that panics mid-dispatch must surface as a
// TOOL_ERROR string instead of killing the worker process.
func TestDispatchTechniqueToolPanickingExecutorIsContained(t *testing.T) {
	env := &agentEnv{
		initialTarget: "app.example.com",
		payloadHashes: map[string]bool{},
		// executor left nil: ExecuteByToolName dereferences the nil receiver
		// and panics — exactly the failure mode the recover wrapper contains.
	}
	call := fantasy.ToolCallContent{ToolName: "decision_boom", Input: `{"target":"https://app.example.com/"}`}

	res := dispatchTechniqueTool(context.Background(), env, call, false, "app.example.com")
	if !strings.Contains(res, "TOOL_ERROR: tool panicked") {
		t.Fatalf("dispatchTechniqueTool with panicking executor = %q, want contained TOOL_ERROR", res)
	}
}

// --- D5: duplicate target_completed tool_results ---

// TestSplitSubmitToolCallReturnsDuplicateSubmits pins the orphan fix: only
// the last target_completed is the submit, the earlier duplicates come back
// in original order, and non-submit calls stay untouched.
func TestSplitSubmitToolCallReturnsDuplicateSubmits(t *testing.T) {
	toolCalls := []fantasy.ToolCallContent{
		{ToolCallID: "dup-1", ToolName: "target_completed", Input: "{}"},
		{ToolCallID: "q-1", ToolName: "query_knowledge_graph", Input: `{"query_type":"ips"}`},
		{ToolCallID: "dup-2", ToolName: "target_completed", Input: "{}"},
		{ToolCallID: "submit-3", ToolName: "target_completed", Input: "{}"},
	}

	submit, others, duplicates := splitSubmitToolCall(toolCalls)
	if submit == nil || submit.ToolCallID != "submit-3" {
		t.Fatalf("submit = %+v, want the third target_completed (submit-3)", submit)
	}
	if len(others) != 1 || others[0].ToolCallID != "q-1" {
		t.Fatalf("others = %v, want only q-1", others)
	}
	if len(duplicates) != 2 || duplicates[0].ToolCallID != "dup-1" || duplicates[1].ToolCallID != "dup-2" {
		t.Fatalf("duplicates = %v, want [dup-1 dup-2] in original order", duplicates)
	}
}

// duplicateSubmitModel answers the first turn with three target_completed
// calls and one query call, then text only; every prompt is recorded so the
// test can inspect the tool message the loop fed back.
type duplicateSubmitModel struct {
	fantasy.LanguageModel
	calls []fantasy.Call
}

func (m *duplicateSubmitModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.calls = append(m.calls, call)
	if len(m.calls) == 1 {
		return &fantasy.Response{Content: fantasy.ResponseContent{
			fantasy.ToolCallContent{ToolCallID: "dup-1", ToolName: "target_completed", Input: "{}"},
			fantasy.ToolCallContent{ToolCallID: "q-1", ToolName: "query_knowledge_graph", Input: `{"query_type":"ips"}`},
			fantasy.ToolCallContent{ToolCallID: "dup-2", ToolName: "target_completed", Input: "{}"},
			fantasy.ToolCallContent{ToolCallID: "submit-3", ToolName: "target_completed", Input: "{}"},
		}}, nil
	}
	return &fantasy.Response{Content: fantasy.ResponseContent{
		fantasy.TextContent{Text: "thinking"},
	}}, nil
}

// TestRunTargetAgentAnswersDuplicateSubmitCalls pins the call-site half of
// the orphan fix: the tool message fed back to the provider carries a
// tool_result for every emitted tool call, with the superseded duplicates
// answered as "duplicate target_completed ignored".
func TestRunTargetAgentAnswersDuplicateSubmitCalls(t *testing.T) {
	model := &duplicateSubmitModel{}
	env := newCancelTestEnv(t, model)
	env.cfg.MaxIters = 3

	if err := runTargetAgent(context.Background(), env, "dup.example.com"); err != nil {
		t.Fatalf("runTargetAgent: %v", err)
	}
	if len(model.calls) < 2 {
		t.Fatalf("model calls = %d, want at least 2 (tool turn + follow-up turn)", len(model.calls))
	}

	var toolParts []fantasy.ToolResultPart
	for _, msg := range model.calls[1].Prompt {
		if msg.Role != "tool" {
			continue
		}
		for _, p := range msg.Content {
			if trp, ok := p.(fantasy.ToolResultPart); ok {
				toolParts = append(toolParts, trp)
			}
		}
	}
	if len(toolParts) != 4 {
		t.Fatalf("tool result parts = %d, want 4 (every emitted tool call answered)", len(toolParts))
	}

	byID := make(map[string]string)
	for _, part := range toolParts {
		tc, ok := part.Output.(fantasy.ToolResultOutputContentText)
		if !ok {
			t.Fatalf("tool result %s output %T, want text output", part.ToolCallID, part.Output)
		}
		byID[part.ToolCallID] = tc.Text
	}
	for _, dup := range []string{"dup-1", "dup-2"} {
		if byID[dup] != "duplicate target_completed ignored" {
			t.Fatalf("duplicate %s result = %q, want \"duplicate target_completed ignored\"", dup, byID[dup])
		}
	}
	if _, ok := byID["q-1"]; !ok {
		t.Fatalf("query tool call q-1 has no tool result: %v", byID)
	}
	if !strings.Contains(byID["submit-3"], "target_completed blocked") {
		t.Fatalf("final submit result = %q, want the blocked-completion message", byID["submit-3"])
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		baseURL  string
		want     string
	}{
		{"openrouter default", "openrouter", "", "https://openrouter.ai/api/v1"},
		{"openrouter bare host", "openrouter", "https://openrouter.ai", "https://openrouter.ai/api/v1"},
		{"openrouter api suffix", "openrouter", "https://openrouter.ai/api", "https://openrouter.ai/api/v1"},
		{"openrouter full with trailing slash", "openrouter", "https://openrouter.ai/api/v1/", "https://openrouter.ai/api/v1"},
		{"local default", "local", "", "http://127.0.0.1:11434/v1"},
		{"local host gets v1", "local", "http://host:11434", "http://host:11434/v1"},
		{"local keeps v1", "local", "http://host:11434/v1", "http://host:11434/v1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeBaseURL(tt.provider, tt.baseURL); got != tt.want {
				t.Fatalf("normalizeBaseURL(%q, %q) = %q, want %q", tt.provider, tt.baseURL, got, tt.want)
			}
		})
	}
}

func TestInitializeModelProviders(t *testing.T) {
	ctx := context.Background()

	t.Run("openrouter with key succeeds", func(t *testing.T) {
		t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-test")
		m, err := initializeModel(ctx, Config{Provider: "openrouter", Model: "openai/gpt-4o"})
		if err != nil {
			t.Fatalf("initializeModel openrouter: %v", err)
		}
		if m == nil {
			t.Fatalf("initializeModel openrouter returned nil model")
		}
	})

	t.Run("openrouter config key without env", func(t *testing.T) {
		t.Setenv("OPENROUTER_API_KEY", "")
		m, err := initializeModel(ctx, Config{Provider: "openrouter", Model: "openai/gpt-4o", APIKey: "sk-or-v1-cfg"})
		if err != nil {
			t.Fatalf("initializeModel openrouter with config api_key: %v", err)
		}
		if m == nil {
			t.Fatalf("initializeModel openrouter with config api_key returned nil model")
		}
	})

	t.Run("openrouter without key errors", func(t *testing.T) {
		t.Setenv("OPENROUTER_API_KEY", "")
		_, err := initializeModel(ctx, Config{Provider: "openrouter"})
		if err == nil || !strings.Contains(err.Error(), "OPENROUTER_API_KEY") {
			t.Fatalf("want OPENROUTER_API_KEY error, got %v", err)
		}
		if !strings.Contains(err.Error(), "api_key") {
			t.Fatalf("error should point at the api_key config field, got %v", err)
		}
	})

	for _, p := range []string{"openai", "anthropic"} {
		t.Run("unsupported provider "+p, func(t *testing.T) {
			_, err := initializeModel(ctx, Config{Provider: p})
			if err == nil || !strings.Contains(err.Error(), "unsupported provider") {
				t.Fatalf("want unsupported provider error, got %v", err)
			}
		})
	}
}
