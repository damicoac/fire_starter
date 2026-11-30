package matrix

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestKnowledgeGraph_Scoring(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	// Test IP Scoring
	kg.AddIP("192.168.1.1")
	target, ok := kg.GetTarget("192.168.1.1")
	if !ok || target.Score != 1 {
		t.Errorf("Expected IP score 1, got %v", target)
	}

	kg.AddIP("192.168.1.1")
	target, _ = kg.GetTarget("192.168.1.1")
	if target == nil || target.Score != 1 {
		t.Errorf("Expected IP score to stay 1 after duplicate add, got %v", target)
	}

	// Test Port Scoring
	kg.AddPort("192.168.1.1", 80)
	target, _ = kg.GetTarget("192.168.1.1")
	if target == nil || target.Score != 11 { // 1 + 10
		t.Errorf("Expected IP score 11 after adding port, got %v", target)
	}

	// Test URL Scoring
	kg.AddURL("http://example.com", "")
	targetUrl, ok := kg.GetTarget("example.com")
	if !ok || targetUrl.Score != 1 {
		t.Errorf("Expected URL score 1, got %v", targetUrl)
	}

	kg.AddURL("http://example.com?id=1", "")
	if _, ok := kg.GetTargetsSnapshot()["example.com?id=1"]; ok {
		t.Errorf("Expected parameterized URL to be folded into base target")
	}
	targetUrl, _ = kg.GetTarget("example.com")
	if targetUrl == nil || targetUrl.Score != 7 { // 1 (from http://example.com) + 6 (from http://example.com?id=1)
		t.Errorf("Expected URL score 7 for param URL folded into base target, got %v", targetUrl)
	}

	// Test www normalization
	kg.AddURL("http://www.example.com", "")
	if _, ok := kg.GetTargetsSnapshot()["www.example.com"]; ok {
		t.Errorf("Expected URL to be normalized and merged")
	}
	kg.AddURL("https://www.example.com", "")
	if _, ok := kg.GetTargetsSnapshot()["www.example.com"]; ok {
		t.Errorf("Expected https://www.example.com to be merged as well")
	}
	kg.AddURL("www.test.com", "")
	targetTest, ok := kg.GetTarget("test.com")
	if !ok || targetTest.Value != "test.com" {
		t.Errorf("Expected www.test.com to be normalized to test.com")
	}
}

func TestKnowledgeGraph_GetTokensForTarget(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddToken("example.com", "default", "cookie_example=1")
	kg.AddToken("sub.example.com", "default", "cookie_sub=1")
	kg.AddToken("other.com", "default", "cookie_other=1")
	kg.AddToken("192.168.1.1", "default", "cookie_ip1=1")
	kg.AddToken("192.168.1.2", "default", "cookie_ip2=1")

	// Helper to check if slice contains element
	contains := func(slice []string, val string) bool {
		for _, s := range slice {
			if s == val {
				return true
			}
		}
		return false
	}

	// Test 1: exact match
	tokens := kg.GetTokensForTarget("example.com/api/v1")
	if !contains(tokens, "cookie_example=1") {
		t.Errorf("Expected tokens to contain cookie_example, got %v", tokens)
	}
	if contains(tokens, "cookie_other=1") {
		t.Errorf("Expected tokens NOT to contain cookie_other, got %v", tokens)
	}

	// Test 2: subdomain retrieval (should get both example.com and sub.example.com tokens)
	tokensSub := kg.GetTokensForTarget("sub.example.com/test")
	if !contains(tokensSub, "cookie_sub=1") || !contains(tokensSub, "cookie_example=1") {
		t.Errorf("Expected sub.example.com tokens to contain both cookie_sub and cookie_example, got %v", tokensSub)
	}
	if contains(tokensSub, "cookie_other=1") {
		t.Errorf("Expected sub.example.com tokens NOT to contain cookie_other, got %v", tokensSub)
	}

	// Test 3: parent domain retrieval (must NOT inherit sub.example.com cookies —
	// cookie scoping only flows from cookie domain down to its subdomains)
	tokensParent := kg.GetTokensForTarget("example.com")
	if !contains(tokensParent, "cookie_example=1") {
		t.Errorf("Expected example.com tokens to contain cookie_example, got %v", tokensParent)
	}
	if contains(tokensParent, "cookie_sub=1") {
		t.Errorf("Expected example.com tokens NOT to contain cookie_sub (sub.example.com cookie must not leak to parent domain), got %v", tokensParent)
	}

	// Test 4: unrelated domain isolation
	tokensOther := kg.GetTokensForTarget("other.com")
	if !contains(tokensOther, "cookie_other=1") {
		t.Errorf("Expected other.com tokens to contain cookie_other, got %v", tokensOther)
	}
	if contains(tokensOther, "cookie_example=1") || contains(tokensOther, "cookie_sub=1") {
		t.Errorf("Expected other.com tokens NOT to contain example cookies, got %v", tokensOther)
	}

	// Test 5: IP isolation
	tokensIP1 := kg.GetTokensForTarget("192.168.1.1")
	if !contains(tokensIP1, "cookie_ip1=1") {
		t.Errorf("Expected 192.168.1.1 tokens to contain cookie_ip1, got %v", tokensIP1)
	}
	if contains(tokensIP1, "cookie_ip2=1") {
		t.Errorf("Expected 192.168.1.1 tokens NOT to contain cookie_ip2, got %v", tokensIP1)
	}
}

func TestMatchDomainOrIP(t *testing.T) {
	tests := []struct {
		input   string
		pattern string
		want    bool
	}{
		{"example.com", "example.com", true},
		{"sub.example.com", "example.com", false},
		{"example.com", "*.example.com", true},
		{"sub.example.com", "*.example.com", true},
		{"sub.sub.example.com", "*.example.com", true},
		{"other.com", "*.example.com", false},
		{"example.com.attacker.com", "*.example.com", false},
		{"notexample.com", "*.example.com", false},
		{"example.co.uk", "*.example.co.uk", true},
		{"foo.example.co.uk", "*.example.co.uk", true},
		{"foo.example.co.uk", "co.uk", false},
		{"192.168.1.5", "192.168.1.*", true},
		{"192.168.2.5", "192.168.1.*", false},
		{"10.0.0.1", "*", true},
	}

	for _, tt := range tests {
		got := MatchDomainOrIP(tt.input, tt.pattern)
		if got != tt.want {
			t.Errorf("MatchDomainOrIP(%q, %q) = %v, want %v", tt.input, tt.pattern, got, tt.want)
		}
	}
}

func TestHostScopeTarget(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://moneybird.com/login.php?x=1", "moneybird.com"},
		{"moneybird.com/ | grep -E 'fb:'", "moneybird.com"},
		{"1.2.3.4", "1.2.3.4"},
		{"[2600::1]:8443", "[2600::1]:8443"},
		{"http://www.example.com:8080/admin", "example.com:8080"},
	}
	for _, c := range cases {
		if got := HostScopeTarget(c.in); got != c.want {
			t.Errorf("HostScopeTarget(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAddTestCaseHostScopesTargetAndVulnID(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "host_scope_test.db")
	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.AddTestCase(TestCase{
		ToolName:    "decision_sql_injection",
		Target:      "moneybird.com/login.php",
		Description: "SQL injection in login form",
		Payload:     "user=admin'--",
	})

	if _, ok := kg.GetTarget("moneybird.com/login.php"); ok {
		t.Fatalf("expected no per-path KG target for moneybird.com/login.php")
	}
	if _, ok := kg.GetTarget("moneybird.com"); !ok {
		t.Fatalf("expected host KG target moneybird.com")
	}

	rows, err := GetVulnerabilitiesByTarget("moneybird.com")
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected exactly 1 persisted row, got %#v", rows)
	}
	wantID := GenerateVulnID("moneybird.com", "SQL injection in login form")
	if rows[0].VulnID != wantID {
		t.Fatalf("persisted vuln_id = %s, want host-scoped %s", rows[0].VulnID, wantID)
	}
	if rows[0].TargetDomain != "moneybird.com" {
		t.Fatalf("persisted target_domain = %q, want moneybird.com", rows[0].TargetDomain)
	}
}

func TestGetPendingTargetsSkipsReportingTargets(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.AddURL("done.example.com", "")
	kg.AddURL("active.example.com", "")
	if ok := kg.MutateTarget("done.example.com", func(t *Target) { t.CurrentPhase = PhaseReporting }); !ok {
		t.Fatalf("failed to set reporting phase")
	}
	if ok := kg.MutateTarget("active.example.com", func(t *Target) { t.CurrentPhase = PhaseExploitation }); !ok {
		t.Fatalf("failed to set exploitation phase")
	}

	pending := kg.GetPendingTargets(map[string]bool{})
	if len(pending) != 1 || pending[0] != "active.example.com" {
		t.Fatalf("GetPendingTargets = %v, want [active.example.com]", pending)
	}
}

func TestAddVulnerabilityAttachesToHostTarget(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.AddVulnerability("app.example.com/admin.php?x=1", "Reflected XSS")

	if _, ok := kg.GetTarget("app.example.com/admin.php"); ok {
		t.Fatalf("expected no per-path KG target for app.example.com/admin.php")
	}
	host, ok := kg.GetTarget("app.example.com")
	if !ok {
		t.Fatalf("expected host KG target app.example.com")
	}
	found := false
	for _, v := range host.Vulnerabilities {
		if v == "Reflected XSS" {
			found = true
		}
	}
	if !found {
		t.Fatalf("finding not attached to host target: %#v", host.Vulnerabilities)
	}

	// Removal stays symmetric: a path-scoped value removes the host-attached finding.
	kg.RemoveVulnerability("app.example.com/admin.php?x=1", "Reflected XSS")
	host2, _ := kg.GetTarget("app.example.com")
	if host2 == nil || len(host2.Vulnerabilities) != 0 {
		t.Fatalf("expected removal via path-scoped value, got %#v", host2.Vulnerabilities)
	}
}

func TestKnowledgeGraph_TargetDomainsWhitelist(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"*.example.com", "192.168.1.*"}

	// URL within whitelist
	kg.AddURL("http://example.com/api", "")
	if _, ok := kg.GetTarget("example.com/api"); !ok {
		t.Errorf("Expected example.com/api to be ingested")
	}

	// Subdomain URL within whitelist
	kg.AddURL("https://sub.example.com/test", "")
	if _, ok := kg.GetTarget("sub.example.com/test"); !ok {
		t.Errorf("Expected sub.example.com/test to be ingested")
	}

	// URL outside whitelist
	kg.AddURL("http://attacker.com/api", "")
	if _, ok := kg.GetTarget("attacker.com/api"); ok {
		t.Errorf("Expected attacker.com/api to be ignored")
	}

	// IP matching wildcard pattern
	kg.AddIP("192.168.1.100")
	if _, ok := kg.GetTarget("192.168.1.100"); !ok {
		t.Errorf("Expected 192.168.1.100 to be ingested via wildcard match")
	}

	// IP not matching wildcard pattern
	kg.AddIP("10.0.0.1")
	if _, ok := kg.GetTarget("10.0.0.1"); ok {
		t.Errorf("Expected 10.0.0.1 to be ignored")
	}

	// Dynamically allowed IP (manually added or resolved)
	kg.AddAllowedIP("8.8.8.8")
	kg.AddIP("8.8.8.8")
	if _, ok := kg.GetTarget("8.8.8.8"); !ok {
		t.Errorf("Expected 8.8.8.8 to be ingested via dynamic allowed list")
	}
}

func TestKnowledgeGraph_AddURLAllowsSeededSubdomainWithoutManualWildcard(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"app.example.com", "*.app.example.com"}

	kg.AddURL("https://app.example.com/login", "https://app.example.com")

	if _, ok := kg.GetTarget("app.example.com/login"); !ok {
		t.Fatalf("expected seeded subdomain target to be ingested")
	}
}

func TestKnowledgeGraph_AddURLDoesNotRescoreDuplicateURL(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"example.com", "*.example.com"}

	kg.AddURL("https://example.com/login", "https://example.com")
	target, ok := kg.GetTarget("example.com/login")
	if !ok || target == nil {
		t.Fatalf("expected login target to be ingested")
	}
	initialScore := target.Score

	kg.AddURL("https://example.com/login", "https://example.com")
	target, _ = kg.GetTarget("example.com/login")
	if target.Score != initialScore {
		t.Fatalf("expected duplicate URL discovery to keep score %d, got %d", initialScore, target.Score)
	}
}

func TestKnowledgeGraph_AddURLRejectsStaticAssets(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"example.com", "*.example.com"}

	kg.AddURL("https://example.com/assets/site.css", "https://example.com")
	kg.AddURL("https://example.com/static/app.js", "https://example.com")

	if _, ok := kg.GetTarget("example.com/assets/site.css"); ok {
		t.Fatalf("expected css asset to be ignored")
	}
	if _, ok := kg.GetTarget("example.com/static/app.js"); ok {
		t.Fatalf("expected js asset to be ignored")
	}
}

func TestKnowledgeGraph_AddURLResolvesRelativePaths(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"example.com", "*.example.com"}

	kg.AddURL("/admin/login", "https://example.com/base")

	if _, ok := kg.GetTarget("example.com/admin/login"); !ok {
		t.Fatalf("expected relative path to resolve against base target")
	}
}

func TestAddTestCase_PhaseFiltering(t *testing.T) {
	// Reset the singleton database instance for testing
	_ = CloseDB()

	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_add_testcase.db")
	db, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	// Helper to count entries in database
	countVulns := func() int {
		v, err := GetVulnerabilities()
		if err != nil {
			t.Fatalf("GetVulnerabilities failed: %v", err)
		}
		return len(v)
	}

	// Truncate table first to ensure a clean state
	_, err = db.Exec("DELETE FROM vuln")
	if err != nil {
		t.Fatalf("failed to truncate vuln table: %v", err)
	}

	kg := NewKnowledgeGraph()
	defer kg.Close()
	targetVal := "test-target.com"

	// 1. Target is in PhaseVulnerabilityAnalysis (Discovery phase)
	target := kg.getOrCreateTarget(targetVal, "url")
	target.CurrentPhase = PhaseVulnerabilityAnalysis

	tc1 := TestCase{
		ToolName:    "discovery_tool",
		Target:      targetVal,
		Payload:     `{"q": "test"}`,
		Description: "Potential SQL Injection",
	}

	kg.AddTestCase(tc1)

	// Verify it was logged to DB as an unresolved candidate
	if count := countVulns(); count != 1 {
		t.Fatalf("Expected 1 logged vulnerability during discovery phase, got %d", count)
	}
	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	if vulns[0].Exploitable != "no" {
		t.Errorf("Expected exploitable status 'no' during discovery phase, got %q", vulns[0].Exploitable)
	}
	if vulns[0].Status != VulnerabilityStatusCandidate {
		t.Errorf("Expected status %q during discovery phase, got %q", VulnerabilityStatusCandidate, vulns[0].Status)
	}

	// 2. Target is in PhaseExploitation (Exploit phase)
	target.CurrentPhase = PhaseExploitation

	tc2 := TestCase{
		ToolName:    "exploit_tool",
		Target:      targetVal,
		Payload:     `{"q": "exploit"}`,
		Description: "Confirmed SQL Injection",
	}

	kg.AddTestCase(tc2)

	// Exploitation-phase tool runs now persist as candidates too: their
	// RecordFullPoC evidence is the proof layer for confirmed findings.
	if count := countVulns(); count != 2 {
		t.Errorf("Expected exploitation-phase test case to persist, count %d", count)
	}

	// 3. Target is in PhasePostExploitation (Post-exploit phase)
	target.CurrentPhase = PhasePostExploitation

	tc3 := TestCase{
		ToolName:    "post_exploit_tool",
		Target:      targetVal,
		Payload:     `{"cmd": "whoami"}`,
		Description: "Post-Exploit Finding",
		PoCs: []ProofOfConcept{{
			Description: "credential reuse evidence",
			Request:     "curl -X POST http://test-target.com/login -d 'user=admin'",
			Response:    "HTTP/1.1 302 Found",
			StatusCode:  http.StatusOK,
		}},
	}

	kg.AddTestCase(tc3)

	// Post-exploitation tool runs persist with their stored response evidence.
	if count := countVulns(); count != 3 {
		t.Errorf("Expected post-exploitation test case to persist, count %d", count)
	}
	vulns, err = GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	var postExpRow *VulnInfo
	for i := range vulns {
		if vulns[i].Finding == "Post-Exploit Finding" {
			postExpRow = &vulns[i]
		}
	}
	if postExpRow == nil {
		t.Fatalf("post-exploitation row missing from vuln table: %#v", vulns)
	}
	if postExpRow.PoCResponse != "HTTP/1.1 302 Found" || postExpRow.PoCStatus != http.StatusOK {
		t.Errorf("Expected PoC evidence to persist in post-exploitation, got response %q status %d", postExpRow.PoCResponse, postExpRow.PoCStatus)
	}
}

func TestGetCredentialsDeterministicAcrossTargets(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddCredential("zeta.example.com", "admin", "zeta-pass")
	kg.AddCredential("alpha.example.com", "root", "alpha-pass")
	kg.AddCredential("alpha.example.com", "svc", "svc-pass")

	first := kg.GetCredentials()
	for i := range 50 {
		again := kg.GetCredentials()
		if len(again) != len(first) {
			t.Fatalf("credential count changed across calls: %d vs %d", len(first), len(again))
		}
		for j := range first {
			if first[j] != again[j] {
				t.Fatalf("GetCredentials order not deterministic: run 0 = %v, run %d = %v", first, i, again)
			}
		}
	}
	if len(first) != 3 || first[0].Username != "root" || first[1].Username != "svc" || first[2].Username != "admin" {
		t.Fatalf("expected alpha.example.com credentials before zeta.example.com in stable order, got %v", first)
	}
}

func TestExtractCandidateIPsAndURLs(t *testing.T) {
	sampleText := `Found host 192.168.1.50 and endpoint https://example.com/api/v1/auth.
Also tested http://sub.example.com:8080/test?param=val and www.target.org/dashboard.
Internal path /v2/tokens was returned in error response.
Loopback 127.0.0.1 and 0.0.0.0 should be excluded.`

	ips, urls := extractCandidateIPsAndURLs(sampleText)

	contains := func(slice []string, val string) bool {
		for _, s := range slice {
			if s == val {
				return true
			}
		}
		return false
	}

	if !contains(ips, "192.168.1.50") {
		t.Errorf("expected 192.168.1.50 in ips, got %v", ips)
	}
	if contains(ips, "127.0.0.1") || contains(ips, "0.0.0.0") {
		t.Errorf("expected loopback and zero IPs to be excluded, got %v", ips)
	}

	if !contains(urls, "https://example.com/api/v1/auth") {
		t.Errorf("expected https://example.com/api/v1/auth in urls, got %v", urls)
	}
	if !contains(urls, "/v2/tokens") {
		t.Errorf("expected /v2/tokens in urls, got %v", urls)
	}
}

func TestKnowledgeGraph_StructuralExtractScopeEnforcement(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"*.example.com"}

	resultData := `Discovered endpoint /admin/dashboard and external link https://evil.com/leak and in-scope https://api.example.com/status`

	kg.StructuralExtract("test_tool", "https://app.example.com", nil, resultData)

	if _, ok := kg.GetTarget("evil.com/leak"); ok {
		t.Errorf("expected evil.com to be excluded by scope")
	}

	if _, ok := kg.GetTarget("api.example.com/status"); !ok {
		t.Errorf("expected api.example.com/status to be in scope")
	}

	if _, ok := kg.GetTarget("app.example.com/admin/dashboard"); !ok {
		t.Errorf("expected relative path /admin/dashboard to resolve against target and be in scope")
	}
}

func TestAddPortRespectsScope(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.SetTargetScope([]string{"*.example.com"}, "")

	kg.AddPort("203.0.113.9", 80)
	if _, ok := kg.GetTarget("203.0.113.9"); ok {
		t.Errorf("out-of-scope IP must not create a target via AddPort")
	}

	kg.AddAllowedIP("192.168.1.5")
	kg.AddPort("192.168.1.5", 80)
	allowed, ok := kg.GetTarget("192.168.1.5")
	if !ok {
		t.Fatalf("allowlisted IP must be admitted via AddPort")
	}
	if len(allowed.OpenPorts) != 1 || allowed.OpenPorts[0] != 80 {
		t.Errorf("expected port 80 recorded, got %v", allowed.OpenPorts)
	}

	unrestricted := NewKnowledgeGraph()
	defer unrestricted.Close()
	unrestricted.AddPort("203.0.113.10", 443)
	anyTarget, ok := unrestricted.GetTarget("203.0.113.10")
	if !ok || len(anyTarget.OpenPorts) != 1 || anyTarget.OpenPorts[0] != 443 {
		t.Errorf("unrestricted graph must accept any IP via AddPort, got %v", anyTarget)
	}
}

func TestKnowledgeGraph_ConcurrentAddURLAndToJSON(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"*.example.com"}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			kg.AddURL("https://sub.example.com/page", "https://example.com")
			_, _ = kg.ToJSONWithoutTestCases("example.com")
		}(i)
	}
	wg.Wait()
}

func TestToRedactedJSON_HidesSecrets(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddCredential("http://example.com", "admin", "s3cret")
	kg.AddToken("http://example.com", "sess1", "Authorization: Bearer tok_aaa111")
	kg.AddToken("http://example.com", "sess1", "Cookie: session=cook_secret42")
	kg.AddIP("192.168.1.1")
	kg.AddTestCase(TestCase{
		VulnID:     "V-1",
		ToolName:   "decision_sql_injection",
		Target:     "http://example.com",
		Payload:    "user=admin' OR 1=1--&password=s3cret",
		ResultData: "HTTP 200 Set-Cookie: session=cook_secret42; raw header: Authorization: Bearer tok_aaa111",
		PoCs: []ProofOfConcept{{
			Description: "login bypass",
			Request:     "curl -H 'Authorization: Bearer tok_aaa111' -d 'password=s3cret' http://example.com/login",
		}},
	})

	redacted, err := kg.ToRedactedJSON("")
	if err != nil {
		t.Fatalf("ToRedactedJSON: %v", err)
	}
	red := string(redacted)
	for _, secret := range []string{"s3cret", "tok_aaa111"} {
		if strings.Contains(red, secret) {
			t.Errorf("redacted JSON leaks secret %q", secret)
		}
	}
	for _, kept := range []string{"admin", "REDACTED", "example.com", "192.168.1.1"} {
		if !strings.Contains(red, kept) {
			t.Errorf("redacted JSON missing expected content %q", kept)
		}
	}

	// The raw dump must still contain the secrets (redaction is opt-in).
	raw, err := kg.toJSONInternal("", true, false)
	if err != nil {
		t.Fatalf("toJSONInternal: %v", err)
	}
	for _, secret := range []string{"s3cret", "tok_aaa111"} {
		if !strings.Contains(string(raw), secret) {
			t.Errorf("raw dump lost secret %q", secret)
		}
	}
}

func TestKnowledgeGraph_CookieDomainScoping(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddToken("sub.example.com", "default", "sub_session=SUBVAL")
	kg.AddToken("example.com", "default", "base_session=BASEVAL")
	kg.AddToken("192.168.1.1", "default", "ip_session=IPVAL")

	// want: cookie name=value pairs that MUST be present.
	// forbidden: cookie name=value pairs that MUST NOT be present.
	tests := []struct {
		name      string
		targetURL string
		want      []string
		forbidden []string
	}{
		{
			// A cookie set for sub.example.com must NOT leak to the parent domain.
			name:      "parent domain does not inherit subdomain cookie",
			targetURL: "https://example.com/login",
			want:      []string{"base_session=BASEVAL"},
			forbidden: []string{"sub_session=SUBVAL"},
		},
		{
			// A cookie set for example.com applies to its subdomains
			// (request domain is a subdomain of the cookie domain).
			name:      "subdomain inherits parent cookie",
			targetURL: "https://sub.example.com/login",
			want:      []string{"sub_session=SUBVAL", "base_session=BASEVAL"},
		},
		{
			// A cookie set for sub.example.com IS returned for deeper subdomains.
			name:      "deep subdomain inherits subdomain cookie",
			targetURL: "https://a.sub.example.com/login",
			want:      []string{"sub_session=SUBVAL", "base_session=BASEVAL"},
		},
		{
			name:      "unrelated domain isolated",
			targetURL: "https://other.com/",
			forbidden: []string{"sub_session=SUBVAL", "base_session=BASEVAL", "ip_session=IPVAL"},
		},
		{
			// IP cookies match exactly, never by suffix.
			name:      "ip exact match",
			targetURL: "https://192.168.1.1/x",
			want:      []string{"ip_session=IPVAL"},
			forbidden: []string{"sub_session=SUBVAL", "base_session=BASEVAL"},
		},
		{
			name:      "ip different host",
			targetURL: "https://192.168.1.2/x",
			forbidden: []string{"ip_session=IPVAL", "sub_session=SUBVAL", "base_session=BASEVAL"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kg.GetCookiesForRequest("default", tt.targetURL)
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Fatalf("GetCookiesForRequest(%q) = %q, want it to contain %q", tt.targetURL, got, want)
				}
			}
			for _, forbidden := range tt.forbidden {
				if strings.Contains(got, forbidden) {
					t.Fatalf("GetCookiesForRequest(%q) = %q unexpectedly contains %q", tt.targetURL, got, forbidden)
				}
			}
		})
	}
}

func TestKnowledgeGraph_CookieDomainLeadingDot(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	// Set-Cookie attribute style stores the domain with a leading dot.
	kg.AddToken("sub.example.com", "default", "sid=DOTVAL; domain=.example.com")

	// Subdomains of the cookie domain match.
	if got := kg.GetCookiesForRequest("default", "https://other.example.com/path"); !strings.Contains(got, "sid=DOTVAL") {
		t.Errorf("dotted-domain cookie should match subdomain, got %q", got)
	}
	// The cookie domain itself matches.
	if got := kg.GetCookiesForRequest("default", "https://example.com/"); !strings.Contains(got, "sid=DOTVAL") {
		t.Errorf("dotted-domain cookie should match parent domain, got %q", got)
	}
	// Unrelated hosts and suffix look-alikes never match.
	if got := kg.GetCookiesForRequest("default", "https://notexample.com/"); strings.Contains(got, "sid=DOTVAL") {
		t.Errorf("dotted-domain cookie must not match look-alike host, got %q", got)
	}
}

func TestKnowledgeGraph_SetOnUpdateConcurrentWithMutations(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.TargetDomains = []string{"example.com", "*.example.com"}

	var wg sync.WaitGroup
	wg.Add(3)

	// Concurrent SetOnUpdate calls race with the unsynchronized debounce read
	// unless guarded; run under -race to prove the guard.
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			kg.SetOnUpdate(func(*KnowledgeGraph) {})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			kg.SetOnUpdate(nil)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			kg.AddURL(fmt.Sprintf("https://example.com/page/%d", i), "")
		}
	}()

	wg.Wait()
}

func setupTestDB(t *testing.T) {
	t.Helper()
	ResetDBForTest()
	if _, err := InitDB(filepath.Join(t.TempDir(), "test_fire_starter.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
}

// TestKnowledgeGraph_StructuralExtractStatusFirst pins the status-first
// contract: only an explicit "vulnerable" status creates a vulnerability
// record; negative trigger wording on secure/inconclusive rows must not.
func TestKnowledgeGraph_StructuralExtractStatusFirst(t *testing.T) {
	cases := []struct {
		name          string
		resultData    string
		wantVulns     int
		wantTestCases int
		wantStatus    string // expected TestCase.Status ("" for candidate default)
	}{
		{
			name:          "secure row with confirmed wording creates nothing",
			resultData:    `{"status":"secure","detail":"[evidence:confirmed] protected by rate limiting"}`,
			wantVulns:     0,
			wantTestCases: 0,
		},
		{
			name:          "inconclusive row with not-exploitable wording creates nothing",
			resultData:    `{"status":"inconclusive","detail":"blind SSRF could not be confirmed; not exploitable"}`,
			wantVulns:     0,
			wantTestCases: 0,
		},
		{
			name:          "vulnerable row creates one record and one candidate case",
			resultData:    `{"status":"vulnerable","detail":"Reflected XSS at /search via q parameter"}`,
			wantVulns:     1,
			wantTestCases: 1,
		},
		{
			name:          "informational row creates test case without vulnerability",
			resultData:    `{"status":"informational","detail":"Public JSON array response observed at /api/data"}`,
			wantVulns:     0,
			wantTestCases: 1,
			wantStatus:    VulnerabilityStatusInformational,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupTestDB(t)
			kg := NewKnowledgeGraph()
			defer kg.Close()

			kg.StructuralExtract("test_tool", "https://app.example.com", map[string]any{"target": "https://app.example.com"}, tc.resultData)

			target, ok := kg.GetTarget("https://app.example.com")
			if !ok {
				// Nothing was extracted: no target needs to exist at all.
				if tc.wantVulns != 0 || tc.wantTestCases != 0 {
					t.Fatalf("expected target to exist")
				}
				return
			}
			if len(target.Vulnerabilities) != tc.wantVulns {
				t.Errorf("vulnerabilities = %v, want %d", target.Vulnerabilities, tc.wantVulns)
			}
			if len(target.TestCases) != tc.wantTestCases {
				t.Fatalf("test cases = %d, want %d", len(target.TestCases), tc.wantTestCases)
			}
			for _, got := range target.TestCases {
				if got.Status != tc.wantStatus {
					t.Errorf("test case status = %q, want %q", got.Status, tc.wantStatus)
				}
			}
		})
	}
}

// TestKnowledgeGraph_InformationalPersistsWithStatus verifies the AddTestCase
// informational persistence path writes a DB row with status/severity
// informational rather than the candidate default.
func TestKnowledgeGraph_InformationalPersistsWithStatus(t *testing.T) {
	setupTestDB(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.StructuralExtract("json_hijacking", "https://app.example.com", nil,
		`{"status":"informational","detail":"Public JSON array response at /api/data"}`)

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected exactly 1 DB row, got %d", len(vulns))
	}
	if vulns[0].Status != VulnerabilityStatusInformational {
		t.Errorf("DB status = %q, want %q", vulns[0].Status, VulnerabilityStatusInformational)
	}
	if vulns[0].Severity != VulnerabilitySeverityInformational {
		t.Errorf("DB severity = %q, want %q", vulns[0].Severity, VulnerabilitySeverityInformational)
	}
	if vulns[0].Finding != "Public JSON array response at /api/data" {
		t.Errorf("DB finding = %q, want detail text", vulns[0].Finding)
	}
}

// TestKnowledgeGraph_RemoveVulnerabilityPrunesExactString pins the helper
// lifecycle prune: a resolved finding string leaves the graph, other strings
// and unknown targets are untouched.
func TestKnowledgeGraph_RemoveVulnerabilityPrunesExactString(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddVulnerability("https://app.example.com", "Reflected XSS at /search")
	kg.AddVulnerability("https://app.example.com", "SQL injection at /login")
	kg.RemoveVulnerability("https://app.example.com", "  Reflected XSS at /search  ")

	target, ok := kg.GetTarget("https://app.example.com")
	if !ok {
		t.Fatalf("expected target to exist")
	}
	if len(target.Vulnerabilities) != 1 || target.Vulnerabilities[0] != "SQL injection at /login" {
		t.Errorf("vulnerabilities after prune = %v, want only the untouched finding", target.Vulnerabilities)
	}

	// Unknown target and empty string are no-ops (no target created).
	kg.RemoveVulnerability("https://missing.example.com", "anything")
	kg.RemoveVulnerability("https://app.example.com", "   ")
	if _, ok := kg.GetTarget("https://missing.example.com"); ok {
		t.Errorf("removal must not create targets")
	}
}

// TestKnowledgeGraph_StructuralExtractNonStringDetail pins deterministic
// descriptions: a non-string detail value never becomes the description; the
// next string field (message) is used instead.
func TestKnowledgeGraph_StructuralExtractNonStringDetail(t *testing.T) {
	setupTestDB(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.StructuralExtract("test_tool", "https://app.example.com", nil,
		`{"status":"vulnerable","detail":{"rows":[1,2,3]},"message":"Auth bypass at /admin"}`)

	target, ok := kg.GetTarget("https://app.example.com")
	if !ok || len(target.Vulnerabilities) != 1 {
		t.Fatalf("expected exactly one vulnerability, target=%v", target)
	}
	if target.Vulnerabilities[0] != "Auth bypass at /admin" {
		t.Errorf("description = %q, want message text (non-string detail skipped)", target.Vulnerabilities[0])
	}
}

// TestMarkToolExecutedHostScopesTarget pins M4a: a path-bearing payload
// target records its tool on the host-scoped target; no per-path target is
// minted for later duplicate scheduling.
func TestMarkToolExecutedHostScopesTarget(t *testing.T) {
	setupTestDB(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.MarkToolExecuted("https://app.example.com/admin", "nmap")

	host, ok := kg.GetTarget("app.example.com")
	if !ok {
		t.Fatalf("expected tool recorded on host-scoped target app.example.com")
	}
	found := false
	for _, tool := range host.ExecutedTools {
		if tool == "nmap" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("ExecutedTools on host = %v, want nmap", host.ExecutedTools)
	}
	if _, ok := kg.GetTarget("app.example.com/admin"); ok {
		t.Errorf("per-path target must not be created")
	}
}

// TestAddIPAdoptsMistypedTarget pins M4b: an IP-keyed target first created
// as "url" (generic payload touch) is re-typed "ip" by the first AddIP, its
// discovery is scored exactly once, and repeated calls are no-ops.
func TestAddIPAdoptsMistypedTarget(t *testing.T) {
	setupTestDB(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.MarkToolExecuted("10.10.10.10", "nmap")
	first, ok := kg.GetTarget("10.10.10.10")
	if !ok || first.Type != "url" {
		t.Fatalf("precondition: url-typed target, got type=%q ok=%v", first.Type, ok)
	}

	kg.AddIP("10.10.10.10")
	adopted, ok := kg.GetTarget("10.10.10.10")
	if !ok || adopted.Type != "ip" {
		t.Fatalf("expected adopted ip typing, got type=%q ok=%v", adopted.Type, ok)
	}
	if adopted.Score != 1 {
		t.Errorf("score after adoption = %d, want 1", adopted.Score)
	}

	kg.AddIP("10.10.10.10")
	again, _ := kg.GetTarget("10.10.10.10")
	if again.Score != 1 {
		t.Errorf("repeated AddIP must not re-score; score = %d, want 1", again.Score)
	}

	ips := kg.GetIPTargets()
	listed := false
	for _, ip := range ips {
		if ip == "10.10.10.10" {
			listed = true
		}
	}
	if !listed {
		t.Errorf("GetIPTargets = %v, want 10.10.10.10", ips)
	}
}

// TestMarkToolExecutedPersistsWithoutPhaseChange pins M7: executed tools
// persist at write time with neutral stub values; no phase transition is
// ever involved.
func TestMarkToolExecutedPersistsWithoutPhaseChange(t *testing.T) {
	setupTestDB(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.MarkToolExecuted("example.com", "curl")
	kg.MarkToolExecuted("example.com", "curl") // unchanged list → no extra save

	states, err := LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates failed: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("expected 1 target_state row, got %d", len(states))
	}
	st := states[0]
	if st.TargetDomain != "example.com" {
		t.Fatalf("unexpected row target %q", st.TargetDomain)
	}
	if st.CurrentPhase != string(PhaseReconnaissance) {
		t.Errorf("phase = %q, want stub %q (no phase transition ever called)", st.CurrentPhase, PhaseReconnaissance)
	}
	if len(st.ExecutedTools) != 1 || st.ExecutedTools[0] != "curl" {
		t.Errorf("ExecutedTools = %v, want [curl]", st.ExecutedTools)
	}
}

// TestClonePoCsIndependent pins L2: redaction through a cloned target must
// not write through shared PoC backing arrays into live state.
func TestClonePoCsIndependent(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.mu.Lock()
	tgt := kg.getOrCreateTarget("http://example.com", "url")
	tgt.TestCases = []TestCase{{
		VulnID: "v1",
		PoCs:   []ProofOfConcept{{Request: "GET /login HTTP/1.1"}},
	}}
	kg.mu.Unlock()

	clone, ok := kg.GetTarget("example.com")
	if !ok {
		t.Fatalf("expected cloned target")
	}
	clone.TestCases[0].PoCs[0].Request = "REDACTED"

	orig, _ := kg.GetTarget("example.com")
	if orig.TestCases[0].PoCs[0].Request != "GET /login HTTP/1.1" {
		t.Errorf("clone mutation reached live state: %q", orig.TestCases[0].PoCs[0].Request)
	}
}

func TestAddTestCaseInformationalDoesNotClobberResolvedRow(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "info_guard.db")
	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.AddTestCase(TestCase{
		ToolName:    "decision_http_request",
		Target:      "app.example.com",
		Description: "Outdated component detected",
		Payload:     "x",
	})
	vulnID := GenerateVulnID("app.example.com", "Outdated component detected")
	if err := LogVulnerabilityWithStatus(vulnID, "app.example.com", "Outdated component detected", "poc", "yes", VulnerabilityStatusConfirmed, VulnerabilitySeverityHigh, VulnEvidence{}); err != nil {
		t.Fatalf("confirm row: %v", err)
	}

	// Automatic informational re-extraction of the same finding must not
	// touch the confirmed row.
	kg.AddTestCase(TestCase{
		ToolName:    "decision_http_request",
		Target:      "app.example.com",
		Description: "Outdated component detected",
		Payload:     "x2",
		Status:      VulnerabilityStatusInformational,
	})

	rows, err := GetVulnerabilitiesByTarget("app.example.com")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %#v err: %v", rows, err)
	}
	if rows[0].Status != VulnerabilityStatusConfirmed || rows[0].Severity != VulnerabilitySeverityHigh {
		t.Fatalf("confirmed row clobbered by informational write: %#v", rows[0])
	}

	// Informational on a fresh finding still persists.
	kg.AddTestCase(TestCase{
		ToolName:    "decision_http_request",
		Target:      "app.example.com",
		Description: "Banner discloses server version",
		Payload:     "x3",
		Status:      VulnerabilityStatusInformational,
	})
	after, err := GetVulnerabilitiesByTarget("app.example.com")
	if err != nil || len(after) != 2 {
		t.Fatalf("expected informational row persisted alongside confirmed: %#v err: %v", after, err)
	}
}

// TestScopedDumpOmitsCrossTargetSecrets pins D1: per-target dumps omit other
// targets' tokens and credentials (both target-attributed secrets) and omit
// session cookies entirely — SessionCookies is keyed by sessionID, so
// per-target scoping is impossible and omission is the only sound option.
// Whole-graph dumps (report/TUI surface) keep everything.
func TestScopedDumpOmitsCrossTargetSecrets(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddToken("a.example.com", "sess", "Cookie: sessionid=aaaa-cookie-secret")
	kg.AddCredential("a.example.com", "admin", "aaaa-password")
	kg.AddToken("b.example.com", "sess", "Cookie: sessionid=bbbb-cookie-secret")
	kg.AddCredential("b.example.com", "root", "bbbb-password")

	scoped, err := kg.ToJSONWithoutTestCases("a.example.com")
	if err != nil {
		t.Fatalf("ToJSONWithoutTestCases(a) failed: %v", err)
	}
	scopedStr := string(scoped)
	if !strings.Contains(scopedStr, "aaaa-cookie-secret") || !strings.Contains(scopedStr, "aaaa-password") {
		t.Errorf("scoped dump lost target a's own secrets:\n%s", scopedStr)
	}
	if strings.Contains(scopedStr, "bbbb-cookie-secret") || strings.Contains(scopedStr, "bbbb-password") {
		t.Errorf("scoped dump leaked target b's secrets:\n%s", scopedStr)
	}
	if !strings.Contains(scopedStr, `"session_cookies":null`) {
		t.Errorf("scoped dump must omit session cookies entirely:\n%s", scopedStr)
	}

	whole, err := kg.ToJSONWithoutTestCases("")
	if err != nil {
		t.Fatalf("whole-graph dump failed: %v", err)
	}
	wholeStr := string(whole)
	for _, want := range []string{"aaaa-cookie-secret", "aaaa-password", "bbbb-cookie-secret", "bbbb-password"} {
		if !strings.Contains(wholeStr, want) {
			t.Errorf("whole-graph dump lost secret %q", want)
		}
	}
	if strings.Contains(wholeStr, `"session_cookies":null`) {
		t.Errorf("whole-graph dump must keep session cookies:\n%s", wholeStr)
	}
}

// TestAddCredentialAndPortServicePersistWithoutPhaseChange pins D2's
// write-time upserts: rare mutations persist immediately, the stub INSERT
// never touches phase/score/ports/tokens on an existing row, and the dedup
// early-return saves nothing new.
func TestAddCredentialAndPortServicePersistWithoutPhaseChange(t *testing.T) {
	setupTestDB(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddPortService("svc.example.com", 8443, "https")
	kg.AddCredential("svc.example.com", "admin", "hunter2")
	kg.AddCredential("svc.example.com", "admin", "hunter2") // dedup → no save

	states, err := LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates failed: %v", err)
	}
	var st *StoredTargetState
	for i := range states {
		if states[i].TargetDomain == "svc.example.com" {
			st = &states[i]
		}
	}
	if st == nil {
		t.Fatalf("svc.example.com row missing after write-time persists")
	}
	if st.CurrentPhase != string(PhaseReconnaissance) {
		t.Errorf("phase = %q, want stub %q (no phase transition involved)", st.CurrentPhase, PhaseReconnaissance)
	}
	if st.Score != 0 {
		t.Errorf("Score = %d, want stub 0", st.Score)
	}
	if len(st.PortServices) != 1 || st.PortServices[8443] != "https" {
		t.Errorf("PortServices = %#v, want {8443:https}", st.PortServices)
	}
	if len(st.Credentials) != 1 || st.Credentials[0].Username != "admin" || st.Credentials[0].Password != "hunter2" {
		t.Errorf("Credentials = %#v, want one admin/hunter2", st.Credentials)
	}
}

// TestAddTestCasePersistsDuringReportingPhase pins D3: findings extracted
// during a completed target's loop tail persist — the old phase gate dropped
// them, losing them on restart.
func TestAddTestCasePersistsDuringReportingPhase(t *testing.T) {
	setupTestDB(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	if !kg.EnsureTarget("done.example.com", "url") {
		t.Fatalf("EnsureTarget failed")
	}
	if ok := kg.MutateTarget("done.example.com", func(t *Target) { t.CurrentPhase = PhaseReporting }); !ok {
		t.Fatalf("failed to set reporting phase")
	}

	kg.AddTestCase(TestCase{
		ToolName:    "late_tool",
		Target:      "done.example.com",
		Payload:     `{"q": "late"}`,
		Description: "Late-tail finding",
	})

	vulns, err := GetVulnerabilitiesByTarget("done.example.com")
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget failed: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("reporting-phase test case not persisted, rows = %d", len(vulns))
	}
	if vulns[0].Status != VulnerabilityStatusCandidate {
		t.Errorf("status = %q, want %q", vulns[0].Status, VulnerabilityStatusCandidate)
	}
}

// TestAddPortTypesByValue pins D4: value-shaped typing — hostnames first
// touched via ports become "url" targets, bare IPs become "ip" targets.
func TestAddPortTypesByValue(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddPort("cdn.example.com", 8080)
	kg.AddPortService("cdn.example.com", 8080, "http-proxy")
	if tHost, ok := kg.GetTarget("cdn.example.com"); !ok || tHost.Type != "url" {
		t.Errorf("hostname target type = %q (ok=%v), want url", tHost.Type, ok)
	}

	kg.AddPort("198.51.100.7", 22)
	kg.AddPortService("198.51.100.7", 22, "ssh")
	if tIP, ok := kg.GetTarget("198.51.100.7"); !ok || tIP.Type != "ip" {
		t.Errorf("IP target type = %q (ok=%v), want ip", tIP.Type, ok)
	}

	// Bracketed IPv6 with port: targetTypeForValue strips the brackets and
	// trailing port, so the bare address classifies as "ip".
	kg.AddPort("[2600::1]:8443", 8443)
	if tV6, ok := kg.GetTarget("[2600::1]:8443"); !ok || tV6.Type != "ip" {
		t.Errorf("IPv6-with-port target type = %q (ok=%v), want ip", tV6.Type, ok)
	}
}
