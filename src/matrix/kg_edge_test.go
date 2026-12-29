package matrix

// kg_edge_test.go — invariant/edge tests for the knowledge-graph admission
// rules, phase/context/snapshot accessors, secret redaction, sub-agent
// extraction paths, store-level upsert arms, and dsn.go resolution helpers
// left uncovered after the invariants pass. Everything pins CURRENT
// behavior: deterministic, hermetic (memory:// stores, documentation-range
// IPs only, no DNS, no sleeps); the two database-gated cases reuse the
// shared disposable Postgres via matrixTestDSN.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"charm.land/fantasy"
)

// initMemoryStoreForTest points the package-level store singleton at a fresh
// in-memory store and restores the "no store" state on cleanup, so later
// tests observe exactly the baseline environment.
func initMemoryStoreForTest(t *testing.T) {
	t.Helper()
	ResetDBForTest()
	if _, err := InitStore("memory://"); err != nil {
		t.Fatalf("InitStore(memory://): %v", err)
	}
	t.Cleanup(ResetDBForTest)
}

// mustOpenMemoryStore opens an isolated in-memory Store (no package
// singleton involvement) that is closed on cleanup.
func mustOpenMemoryStore(t *testing.T) Store {
	t.Helper()
	st, err := OpenStore("memory://")
	if err != nil {
		t.Fatalf("OpenStore(memory://): %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// TestIsZeroTargetTable pins every unspecific-address shape getOrCreateTarget
// refuses to mint as a target, plus near-misses that must stay mintable.
func TestIsZeroTargetTable(t *testing.T) {
	zero := []string{
		"0.0.0.0", "::", "[::]",
		"0.0.0.0:80", "0.0.0.0/24",
		"::/", "[::]:8080", "[::]/x",
		"http://0.0.0.0", "https://0.0.0.0:80",
		"http://[::]", "https://[::]/",
	}
	for _, val := range zero {
		if !isZeroTarget(val) {
			t.Errorf("isZeroTarget(%q) = false, want true", val)
		}
	}
	specific := []string{
		"", "1.2.3.4", "example.com", "0.0.0.1", "::1",
		"http://1.2.3.4", "localhost", "0.0.0.0.0",
	}
	for _, val := range specific {
		if isZeroTarget(val) {
			t.Errorf("isZeroTarget(%q) = true, want false", val)
		}
	}
}

// TestTruncateToolResultBounds pins the sub-agent input cap: short output
// passes through untouched, output at the cap passes through untouched, and
// longer output is cut to exactly cap bytes plus the truncation marker.
func TestTruncateToolResultBounds(t *testing.T) {
	if got := truncateToolResult("short"); got != "short" {
		t.Errorf("short result rewritten: %q", got)
	}
	atCap := strings.Repeat("a", 30000)
	if got := truncateToolResult(atCap); got != atCap {
		t.Errorf("result at cap rewritten (len %d)", len(got))
	}
	over := strings.Repeat("b", 30001)
	got := truncateToolResult(over)
	if len(got) != 30000+len("... [TRUNCATED]") {
		t.Fatalf("truncated length = %d", len(got))
	}
	if !strings.HasSuffix(got, "... [TRUNCATED]") || !strings.HasPrefix(got, strings.Repeat("b", 30000)) {
		t.Errorf("truncated result has wrong shape")
	}
}

// TestExtractPoCsFromMapShapes pins PoC extraction from a tool result map:
// no reproduction_steps → nil, marshaling failure → nil, and a well-formed
// steps array round-trips into ProofOfConcept values.
func TestExtractPoCsFromMapShapes(t *testing.T) {
	if got := extractPoCsFromMap(map[string]any{}); got != nil {
		t.Errorf("missing reproduction_steps returned %#v", got)
	}
	// A channel cannot marshal: the marshal-error arm returns nil.
	if got := extractPoCsFromMap(map[string]any{"reproduction_steps": map[string]any{"ch": make(chan int)}}); got != nil {
		t.Errorf("unmarshalable steps returned %#v", got)
	}
	steps := []map[string]any{
		{"description": "step one", "request": "GET / HTTP/1.1", "response": "HTTP/1.1 200", "status_code": float64(200)},
	}
	pocs := extractPoCsFromMap(map[string]any{"reproduction_steps": steps})
	if len(pocs) != 1 {
		t.Fatalf("got %d pocs, want 1", len(pocs))
	}
	if pocs[0].Description != "step one" || pocs[0].Request != "GET / HTTP/1.1" || pocs[0].Response != "HTTP/1.1 200" || pocs[0].StatusCode != 200 {
		t.Errorf("poc round-trip mismatch: %#v", pocs[0])
	}
}

// TestStatusFieldOfVariants pins the status-key lookup: exact key wins,
// a single case/whitespace variant is found, multiple ambiguous variants
// report nothing, and absent keys report nothing.
func TestStatusFieldOfVariants(t *testing.T) {
	if v, ok := statusFieldOf(map[string]any{"status": "vulnerable", "other": 1}); !ok || v != "vulnerable" {
		t.Errorf("exact key not found: %v %v", v, ok)
	}
	if v, ok := statusFieldOf(map[string]any{"STATUS": "vulnerable"}); !ok || v != "vulnerable" {
		t.Errorf("case variant not found: %v %v", v, ok)
	}
	if v, ok := statusFieldOf(map[string]any{" status ": 42}); !ok || v != 42 {
		t.Errorf("whitespace variant not found (non-string values pass through): %v %v", v, ok)
	}
	if _, ok := statusFieldOf(map[string]any{"STATUS": "a", "Status": "b"}); ok {
		t.Errorf("ambiguous variants reported a status")
	}
	if _, ok := statusFieldOf(map[string]any{"state": "a"}); ok {
		t.Errorf("absent status reported found")
	}
}

// TestMaskUsernameMasks pins log-safe usernames: empty → "***", otherwise
// first rune (any script) + "***".
func TestMaskUsernameMasks(t *testing.T) {
	for in, want := range map[string]string{
		"":     "***",
		"root": "r***",
		"üser": "ü***",
		"日本":   "日***",
	} {
		if got := maskUsername(in); got != want {
			t.Errorf("maskUsername(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestParseCookieStrVariants pins the harvested-token cookie parser: header
// prefix in any casing, attribute handling, valueless first pair, and the
// default-domain resolution order (URL host, then https-prefixed bare host).
func TestParseCookieStrVariants(t *testing.T) {
	c := parseCookieStr("SID=abc; Domain=Example.com; Path=/app; HttpOnly; Secure", "")
	if c.Name != "SID" || c.Value != "abc" || c.Domain != "Example.com" || c.Path != "/app" || !c.HttpOnly || !c.Secure {
		t.Errorf("full cookie parse mismatch: %#v", c)
	}
	if c := parseCookieStr("cookie: c=v", ""); c.Name != "c" || c.Value != "v" {
		t.Errorf("lowercase Cookie: prefix not stripped: %#v", c)
	}
	if c := parseCookieStr("novalue", ""); c.Name != "novalue" || c.Value != "" {
		t.Errorf("valueless pair mismatch: %#v", c)
	}
	if c := parseCookieStr("n=v", "http://h.example.com:8080/p"); c.Domain != "h.example.com" {
		t.Errorf("URL default domain mismatch: %q", c.Domain)
	}
	if c := parseCookieStr("n=v", "bare.example.com"); c.Domain != "bare.example.com" {
		t.Errorf("bare-host default domain mismatch: %q", c.Domain)
	}
	if c := parseCookieStr("n=v", ""); c.Domain != "" {
		t.Errorf("empty default domain must stay empty: %q", c.Domain)
	}
}

// TestExtractCandidateIPsAndURLsEdges pins token classification edge cases:
// IPv6 canonicalization + dedupe, loopback/unspecified exclusion, URL
// prefixes, eTLD+1-validated domain candidates, relative paths kept, and
// protocol-relative/dot-only/junk tokens dropped.
func TestExtractCandidateIPsAndURLsEdges(t *testing.T) {
	if ips, urls := extractCandidateIPsAndURLs(""); ips != nil || urls != nil {
		t.Errorf("empty text returned (%#v, %#v)", ips, urls)
	}

	text := `2001:db8::1 2001:DB8::1 0.0.0.0 ::1 https://a.example.com/p?q=1 ` +
		`http://b.example.com:8443/x www.c.example.com/d example.org relative ` +
		`/admin/console //proto-relative a..b .dot "198.51.100.1,"`
	ips, urls := extractCandidateIPsAndURLs(text)

	wantIPs := []string{"2001:db8::1", "198.51.100.1"}
	if !slices.Equal(ips, wantIPs) {
		t.Errorf("ips = %#v, want %#v", ips, wantIPs)
	}
	wantURLs := []string{
		"https://a.example.com/p?q=1",
		"http://b.example.com:8443/x",
		"www.c.example.com/d",
		"example.org",
		"/admin/console",
	}
	if !slices.Equal(urls, wantURLs) {
		t.Errorf("urls = %#v, want %#v", urls, wantURLs)
	}
}

// TestNormalizeVulnerabilityStatusSeverity pins the DB read normalizers:
// known vocabulary passes through, anything else falls back to the safe
// default (candidate / unknown) instead of erroring the scan.
func TestNormalizeVulnerabilityStatusSeverity(t *testing.T) {
	for _, s := range []string{VulnerabilityStatusCandidate, VulnerabilityStatusConfirmed, VulnerabilityStatusDisproven, VulnerabilityStatusInformational} {
		if got := NormalizeVulnerabilityStatus(s); got != s {
			t.Errorf("NormalizeVulnerabilityStatus(%q) = %q", s, got)
		}
	}
	for _, s := range []string{"", "weird", "CONFIRMED"} {
		if got := NormalizeVulnerabilityStatus(s); got != VulnerabilityStatusCandidate {
			t.Errorf("NormalizeVulnerabilityStatus(%q) = %q, want candidate", s, got)
		}
	}
	for _, s := range []string{VulnerabilitySeverityCritical, VulnerabilitySeverityHigh, VulnerabilitySeverityMedium, VulnerabilitySeverityLow, VulnerabilitySeverityInformational, VulnerabilitySeverityUnknown} {
		if got := NormalizeVulnerabilitySeverity(s); got != s {
			t.Errorf("NormalizeVulnerabilitySeverity(%q) = %q", s, got)
		}
	}
	for _, s := range []string{"", "severe", "HIGH"} {
		if got := NormalizeVulnerabilitySeverity(s); got != VulnerabilitySeverityUnknown {
			t.Errorf("NormalizeVulnerabilitySeverity(%q) = %q, want unknown", s, got)
		}
	}
}

// TestFilterResolvedVulnerabilitiesStatuses pins report-dump filtering:
// only confirmed/informational rows ship; candidate and disproven rows stay
// DB-only; relative order is preserved.
func TestFilterResolvedVulnerabilitiesStatuses(t *testing.T) {
	records := []VulnInfo{
		{VulnID: "a", Status: VulnerabilityStatusConfirmed},
		{VulnID: "b", Status: VulnerabilityStatusCandidate},
		{VulnID: "c", Status: VulnerabilityStatusInformational},
		{VulnID: "d", Status: VulnerabilityStatusDisproven},
	}
	got := FilterResolvedVulnerabilities(records)
	if len(got) != 2 || got[0].VulnID != "a" || got[1].VulnID != "c" {
		t.Errorf("filter = %#v, want [a c]", got)
	}
	if empty := FilterResolvedVulnerabilities(nil); len(empty) != 0 {
		t.Errorf("filter(nil) = %#v, want empty", empty)
	}
}

// TestNormalizeStoreKeyKeywordDSN pins the InitStore key: postgres backends
// get the connect_timeout appended (keyword and URL forms), other backends
// pass through untouched.
func TestNormalizeStoreKeyKeywordDSN(t *testing.T) {
	got := normalizeStoreKey("host=db.example.invalid port=5432 dbname=x")
	if !strings.HasSuffix(got, " connect_timeout=5") {
		t.Errorf("keyword DSN missing connect_timeout: %q", got)
	}
	if got := normalizeStoreKey("memory://"); got != "memory://" {
		t.Errorf("memory key rewritten: %q", got)
	}
	if got := normalizeStoreKey("  memory://  "); got != "memory://" {
		t.Errorf("untrimmed key: %q", got)
	}
}

// TestFilterCandidatesByScopeUnrestricted pins the unrestricted-scope rule:
// with no whitelist and no domains, every well-formed candidate passes and
// only unparsable tokens are dropped.
func TestFilterCandidatesByScopeUnrestricted(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	ips, urls := kg.filterCandidatesByScope(
		[]string{"198.51.100.7", "203.0.113.8"},
		[]string{"http://198.51.100.7/admin", "/rel/path", "###", "api.example.com"},
	)
	if !slices.Equal(ips, []string{"198.51.100.7", "203.0.113.8"}) {
		t.Errorf("ips = %#v", ips)
	}
	if !slices.Equal(urls, []string{"http://198.51.100.7/admin", "/rel/path", "api.example.com"}) {
		t.Errorf("urls = %#v", urls)
	}
}

// TestFilterCandidatesByScopeDomainScope pins domain-scoped admission: hosts
// outside the scope drop, relative paths still pass, IP-literal URLs follow
// the IP rule (denied until allow-listed).
func TestFilterCandidatesByScopeDomainScope(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.SetTargetScope([]string{"*.example.com"}, "")

	ips, urls := kg.filterCandidatesByScope(
		[]string{"203.0.113.5"},
		[]string{"evil.com", "sub.example.com", "https://203.0.113.5/x", "/rel"},
	)
	if len(ips) != 0 {
		t.Errorf("out-of-scope ip admitted: %#v", ips)
	}
	if !slices.Equal(urls, []string{"sub.example.com", "/rel"}) {
		t.Errorf("urls = %#v", urls)
	}

	kg.AddAllowedIP("203.0.113.5")
	ips, urls = kg.filterCandidatesByScope([]string{"203.0.113.5"}, []string{"https://203.0.113.5/x"})
	if !slices.Equal(ips, []string{"203.0.113.5"}) || !slices.Equal(urls, []string{"https://203.0.113.5/x"}) {
		t.Errorf("after allow-list: ips=%#v urls=%#v", ips, urls)
	}
}

// TestFilterCandidatesByScopeWildcard pins the "*" pattern arm: an explicit
// wildcard domain scope admits every IP.
func TestFilterCandidatesByScopeWildcard(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.SetTargetScope([]string{"*"}, "")
	ips, _ := kg.filterCandidatesByScope([]string{"203.0.113.5"}, nil)
	if !slices.Equal(ips, []string{"203.0.113.5"}) {
		t.Errorf("wildcard scope denied ip: %#v", ips)
	}
}

// TestIPWhitelistAdmissionVariants pins the Context["ip_whitelist"] gate:
// []string and []any-of-string forms enforce membership, non-string and
// empty whitelist values degrade to "no whitelist" (domain rules apply).
func TestIPWhitelistAdmissionVariants(t *testing.T) {
	build := func(whitelist any) *KnowledgeGraph {
		kg := NewKnowledgeGraph()
		kg.SetContextValue("ip_whitelist", whitelist)
		return kg
	}

	kg := build([]string{"198.51.100.5"})
	defer kg.Close()
	ips, _ := kg.filterCandidatesByScope([]string{"198.51.100.5", "198.51.100.6"}, nil)
	if !slices.Equal(ips, []string{"198.51.100.5"}) {
		t.Errorf("[]string whitelist: ips = %#v", ips)
	}

	kgMixed := build([]any{"198.51.100.5", 42})
	defer kgMixed.Close()
	ips, _ = kgMixed.filterCandidatesByScope([]string{"198.51.100.5", "198.51.100.6"}, nil)
	if !slices.Equal(ips, []string{"198.51.100.5"}) {
		t.Errorf("[]any whitelist: ips = %#v", ips)
	}

	for name, wl := range map[string]any{
		"non-string items": []any{42, false},
		"empty slice":      []string{},
	} {
		kgAny := build(wl)
		ips, _ := kgAny.filterCandidatesByScope([]string{"198.51.100.5"}, nil)
		if !slices.Equal(ips, []string{"198.51.100.5"}) {
			t.Errorf("%s: ips = %#v", name, ips)
		}
	}
}

// TestAddPortEdgeBranches pins AddPort's guard arms: zero-address targets
// are never minted, duplicate ports are no-ops without a second score bump,
// and scope-denied targets stay absent.
func TestAddPortEdgeBranches(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddPort("0.0.0.0", 80)
	if _, ok := kg.GetTarget("0.0.0.0"); ok {
		t.Errorf("zero-address target minted by AddPort")
	}

	kg.AddPort("198.51.100.9", 80)
	kg.AddPort("198.51.100.9", 80)
	if tgt, ok := kg.GetTarget("198.51.100.9"); !ok || !slices.Equal(tgt.OpenPorts, []int{80}) {
		t.Fatalf("ports after duplicate AddPort: %#v (ok=%v)", tgt, ok)
	} else if tgt.Score != 10 {
		t.Errorf("duplicate AddPort bumped score to %d, want 10", tgt.Score)
	}
	kg.AddPort("198.51.100.9", 443)
	tgt, _ := kg.GetTarget("198.51.100.9")
	if !slices.Equal(tgt.OpenPorts, []int{80, 443}) || tgt.Score != 20 {
		t.Errorf("ports=%v score=%d, want [80 443]/20", tgt.OpenPorts, tgt.Score)
	}

	scoped := NewKnowledgeGraph()
	defer scoped.Close()
	scoped.SetTargetScope([]string{"*.example.com"}, "")
	scoped.AddPort("203.0.113.9", 80)
	if _, ok := scoped.GetTarget("203.0.113.9"); ok {
		t.Errorf("out-of-scope target minted by AddPort")
	}
}

// TestAddTokenEdgeBranches pins AddToken's guard arms: zero-address targets
// mint nothing, empty session ids land in "default", identical cookies
// dedupe, distinct values append, and an already-recorded raw token string
// never duplicates in target.Tokens even when the session set is fresh.
func TestAddTokenEdgeBranches(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.AddToken("0.0.0.0", "sess", "sessionid=x")
	if _, ok := kg.GetTarget("0.0.0.0"); ok {
		t.Errorf("zero-address target minted by AddToken")
	}

	kg.AddToken("svc.example.com", "", "sessionid=abc")
	kg.AddToken("svc.example.com", "", "sessionid=abc") // duplicate cookie
	if len(kg.SessionCookies["default"]) != 1 {
		t.Fatalf("default session cookies = %d, want 1", len(kg.SessionCookies["default"]))
	}
	kg.AddToken("svc.example.com", "default", "sessionid=def")
	if len(kg.SessionCookies["default"]) != 2 {
		t.Errorf("distinct cookie not appended: %d", len(kg.SessionCookies["default"]))
	}
	if tgt, _ := kg.GetTarget("svc.example.com"); !slices.Equal(tgt.Tokens, []string{"sessionid=abc", "sessionid=def"}) {
		t.Errorf("tokens = %#v", tgt.Tokens)
	}
	if got := kg.GetTokensForTarget("http://svc.example.com/login"); !slices.Equal(got, []string{"sessionid=abc", "sessionid=def"}) {
		t.Errorf("GetTokensForTarget = %#v", got)
	}
	if got := kg.GetTokensForTarget("absent.example.com"); got != nil {
		t.Errorf("tokens for cookie-less target = %#v, want nil", got)
	}

	// Token dedupe arm: the raw token string is already on the target (as a
	// restore would produce), but the session set is empty.
	kg2 := NewKnowledgeGraph()
	defer kg2.Close()
	kg2.EnsureTarget("t.example.com", "url")
	ok := kg2.MutateTarget("t.example.com", func(tgt *Target) { tgt.Tokens = []string{"sessionid=T0"} })
	if !ok {
		t.Fatal("MutateTarget failed")
	}
	kg2.AddToken("t.example.com", "fresh", "sessionid=T0")
	tgt, _ := kg2.GetTarget("t.example.com")
	if !slices.Equal(tgt.Tokens, []string{"sessionid=T0"}) {
		t.Errorf("token string duplicated: %#v", tgt.Tokens)
	}
	if len(kg2.SessionCookies["fresh"]) != 1 {
		t.Errorf("session cookie not recorded: %d", len(kg2.SessionCookies["fresh"]))
	}
}

// TestGetCredentialsByTargetArg pins GetCredentials' variadic forms: a known
// target returns a defensive copy, an unknown target returns nil, and the
// no-arg form aggregates across targets.
func TestGetCredentialsByTargetArg(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.EnsureTarget("svc.example.com", "url")
	if ok := kg.MutateTarget("svc.example.com", func(tgt *Target) {
		tgt.Credentials = append(tgt.Credentials, CredentialInfo{Username: "u", Password: "p"})
	}); !ok {
		t.Fatal("MutateTarget failed")
	}

	// Lookup is by exact normalized key: the bare host hits, while a URL
	// with a path normalizes to a different key and misses (pin).
	if got := kg.GetCredentials("svc.example.com"); len(got) != 1 || got[0].Username != "u" {
		t.Errorf("known-target creds = %#v", got)
	}
	if got := kg.GetCredentials("http://svc.example.com/x"); got != nil {
		t.Errorf("path-keyed creds lookup = %#v, want nil (exact-key match)", got)
	}
	if got := kg.GetCredentials("ghost.example.com"); got != nil {
		t.Errorf("unknown-target creds = %#v, want nil", got)
	}
	if got := kg.GetCredentials(); len(got) != 1 || got[0].Password != "p" {
		t.Errorf("aggregate creds = %#v", got)
	}
}

// TestSetTargetPhaseLifecycle pins the phase accessors: defaults, verbatim
// set, advance, unknown-target behavior, and the persisted target_state rows
// (which also exercise site map marshaling for sitemap-bearing and
// sitemap-less targets).
func TestSetTargetPhaseLifecycle(t *testing.T) {
	initMemoryStoreForTest(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	kg.EnsureTarget("svc.example.com", "url")
	kg.EnsureTarget("2001:db8::1", "ip") // no dot in value → nil SiteMap

	if got := kg.GetTargetPhase("ghost.example.com"); got != PhaseReconnaissance {
		t.Errorf("unknown target phase = %q", got)
	}
	if got := kg.GetTargetPhase("svc.example.com"); got != PhaseReconnaissance {
		t.Errorf("fresh target phase = %q", got)
	}

	kg.SetTargetPhase("svc.example.com", PhaseExploitation)
	if got := kg.GetTargetPhase("svc.example.com"); got != PhaseExploitation {
		t.Errorf("after SetTargetPhase = %q", got)
	}
	if got := kg.AdvanceTargetPhase("svc.example.com"); got != PhasePostExploitation {
		t.Errorf("after AdvanceTargetPhase = %q", got)
	}
	if got := kg.AdvanceTargetPhase("ghost.example.com"); got != PhaseReconnaissance {
		t.Errorf("advance unknown target = %q", got)
	}
	kg.SetTargetPhase("ghost.example.com", PhaseScanning)
	if got := kg.GetTargetPhase("ghost.example.com"); got != PhaseReconnaissance {
		t.Errorf("unknown target changed phase to %q", got)
	}
	if got := kg.AdvanceTargetPhase("2001:db8::1"); got != PhaseScanning {
		t.Errorf("ipv6 target advance = %q", got)
	}

	states, err := LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates: %v", err)
	}
	byDomain := map[string]StoredTargetState{}
	for _, st := range states {
		byDomain[st.TargetDomain] = st
	}
	svc, ok := byDomain["svc.example.com"]
	if !ok {
		t.Fatalf("svc.example.com state not persisted: %+v", byDomain)
	}
	if svc.CurrentPhase != string(PhasePostExploitation) || svc.SiteMapJSON == "" {
		t.Errorf("persisted svc state: phase=%q sitemap=%q", svc.CurrentPhase, svc.SiteMapJSON)
	}
	v6, ok := byDomain["2001:db8::1"]
	if !ok {
		t.Fatalf("2001:db8::1 state not persisted: %+v", byDomain)
	}
	if v6.CurrentPhase != string(PhaseScanning) || v6.SiteMapJSON != "" {
		t.Errorf("persisted ipv6 state: phase=%q sitemap=%q", v6.CurrentPhase, v6.SiteMapJSON)
	}
}

// TestSetContextValueRoundTrip pins Context writes and that mutations after
// Close (debounce channel torn down) stay safe no-ops on the update path.
func TestSetContextValueRoundTrip(t *testing.T) {
	kg := NewKnowledgeGraph()
	kg.SetContextValue("plan", "A")
	if got := kg.Context["plan"]; got != "A" {
		t.Errorf("Context[plan] = %v", got)
	}
	kg.Close()
	kg.SetContextValue("after_close", true) // triggerUpdate sees a nil channel
	if got := kg.Context["after_close"]; got != true {
		t.Errorf("Context write after Close lost: %v", got)
	}
}

// newSnapshotKG builds a knowledge graph exercising every Snapshot counter.
func newSnapshotKG(t *testing.T) *KnowledgeGraph {
	t.Helper()
	kg := NewKnowledgeGraph()
	t.Cleanup(kg.Close)
	kg.AddIP("203.0.113.5")
	kg.AddURL("http://svc.example.com:8080/admin", "")
	kg.AddPort("svc.example.com:8080", 80)
	kg.AddPort("svc.example.com:8080", 443)
	kg.AddPort("203.0.113.5", 22)
	kg.AddToken("svc.example.com:8080", "sess", "sid=T")
	kg.AddVulnerability("svc.example.com:8080", "finding one")
	kg.AddVulnerability("svc.example.com:8080", "finding two")
	return kg
}

// TestSnapshotCounts pins Snapshot's aggregate counters and maps against a
// graph with one IP target and one URL target.
func TestSnapshotCounts(t *testing.T) {
	kg := newSnapshotKG(t)
	snap := kg.Snapshot()
	if snap.DiscoveredIPCount != 1 || snap.DiscoveredURLCount != 1 {
		t.Errorf("ip/url counts = %d/%d, want 1/1", snap.DiscoveredIPCount, snap.DiscoveredURLCount)
	}
	// Snapshot aggregates ports across targets into a map before flattening,
	// so the slice ORDER is Go map-iteration order and must not be pinned.
	gotPorts := slices.Clone(snap.OpenPorts)
	slices.Sort(gotPorts)
	if snap.OpenPortCount != 3 || !slices.Equal(gotPorts, []int{22, 80, 443}) {
		t.Errorf("ports = %d %v, want 3 sorted [22 80 443]", snap.OpenPortCount, snap.OpenPorts)
	}
	if snap.HarvestedTokenCount != 1 || snap.VulnerabilityCount != 2 {
		t.Errorf("token/vuln counts = %d/%d, want 1/2", snap.HarvestedTokenCount, snap.VulnerabilityCount)
	}
	if snap.TargetPhases["svc.example.com:8080"] != PhaseReconnaissance || snap.TargetPhases["203.0.113.5"] != PhaseReconnaissance {
		t.Errorf("target phases = %#v", snap.TargetPhases)
	}
	if snap.TargetVulnerabilityCounts["svc.example.com:8080"] != 2 {
		t.Errorf("vuln counts = %#v", snap.TargetVulnerabilityCounts)
	}

	empty := NewKnowledgeGraph()
	defer empty.Close()
	emptySnap := empty.Snapshot()
	if emptySnap.DiscoveredIPCount != 0 || emptySnap.OpenPortCount != 0 || emptySnap.OpenPorts != nil ||
		emptySnap.TargetPhases == nil || len(emptySnap.TargetPhases) != 0 {
		t.Errorf("empty snapshot = %#v", emptySnap)
	}
}

// TestGetURLAndPortTargets pins the typed-target readers: URL vs IP typing,
// per-target port lists handed out as copies.
func TestGetURLAndPortTargets(t *testing.T) {
	kg := newSnapshotKG(t)

	if urls := kg.GetURLTargets(); !slices.Equal(urls, []string{"svc.example.com:8080"}) {
		t.Errorf("GetURLTargets = %#v", urls)
	}
	if ips := kg.GetIPTargets(); !slices.Equal(ips, []string{"203.0.113.5"}) {
		t.Errorf("GetIPTargets = %#v", ips)
	}

	ports := kg.GetTargetPorts()
	want := map[string][]int{"svc.example.com:8080": {80, 443}, "203.0.113.5": {22}}
	if len(ports) != len(want) {
		t.Fatalf("GetTargetPorts = %#v", ports)
	}
	for k, v := range want {
		if !slices.Equal(ports[k], v) {
			t.Errorf("ports[%q] = %v, want %v", k, ports[k], v)
		}
	}
	// Mutating the returned slice must not touch live state.
	ports["svc.example.com:8080"][0] = 1
	if again := kg.GetTargetPorts(); again["svc.example.com:8080"][0] != 80 {
		t.Errorf("returned port slice aliases live state: %#v", again)
	}
}

// TestSecretRedactorScrubbed pins the LLM-facing scrubber: harvested
// credential passwords, raw token strings, and cookie values all collapse to
// REDACTED while cookie names and non-secret text survive.
func TestSecretRedactorScrubbed(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.AddCredential("svc.example.com", "admin", "Sup3rSecret!")
	kg.AddToken("svc.example.com", "sess", "Cookie: sessionid=Tok12345")

	redact := kg.SecretRedactor()
	out := redact("curl -u admin:Sup3rSecret! -H 'Cookie: sessionid=Tok12345' http://svc.example.com")
	if strings.Contains(out, "Sup3rSecret!") || strings.Contains(out, "Tok12345") {
		t.Fatalf("secrets survived redaction: %q", out)
	}
	// The password and the cookie each collapse to one REDACTED: the raw
	// "Cookie: ..." token string is itself a secret and swallows the whole
	// header, so the count is stable across map iteration orders (the cookie
	// NAME surviving is order-dependent and deliberately not pinned here).
	if got := strings.Count(out, "REDACTED"); got != 2 {
		t.Errorf("REDACTED count = %d, want 2: %q", got, out)
	}
	// A bare value-part occurrence keeps the cookie name intact.
	valueOnly := redact("sid sessionid=Tok12345 leaked")
	if strings.Contains(valueOnly, "Tok12345") || valueOnly != "sid sessionid=REDACTED leaked" {
		t.Errorf("value-part redaction = %q", valueOnly)
	}
	if benign := redact("nothing secret here"); benign != "nothing secret here" {
		t.Errorf("benign text rewritten: %q", benign)
	}

	kgEmpty := NewKnowledgeGraph()
	defer kgEmpty.Close()
	kgEmpty.AddCredential("x.example.com", "u", "")
	if got := kgEmpty.SecretRedactor()(""); got != "" {
		t.Errorf("empty redaction = %q", got)
	}
}

// scriptedExtractModel replies with a fixed payload (or error), letting the
// test drive every ExtractIntelligence branch.
type scriptedExtractModel struct {
	fantasy.LanguageModel
	resp string
	err  error
}

func (m *scriptedExtractModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &fantasy.Response{Content: fantasy.ResponseContent{fantasy.TextContent{Text: m.resp}}}, nil
}

// TestExtractIntelligenceStructuralPath pins the nil-model short-circuit:
// structural extraction runs and the canned summary is returned.
func TestExtractIntelligenceStructuralPath(t *testing.T) {
	initMemoryStoreForTest(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	summary, raw, err := kg.ExtractIntelligence(context.Background(), nil, "tool_x", "app.example.com", nil,
		`{"status":"vulnerable","detail":"Structural finding X"}`)
	if err != nil {
		t.Fatalf("ExtractIntelligence: %v", err)
	}
	if summary != "Structural extraction complete." || raw != "{}" {
		t.Errorf("summary/raw = %q/%q", summary, raw)
	}
	if tgt, ok := kg.GetTarget("app.example.com"); !ok || !slices.Contains(tgt.Vulnerabilities, "Structural finding X") {
		t.Errorf("structural finding not attached: %#v", tgt)
	}
}

// TestExtractIntelligenceModelSuccess pins the sub-agent path end to end:
// fenced JSON is stripped and ingested, scope-free candidates become
// targets/ports/tokens/credentials/findings, PoCs ride along on the test
// case, discovered URLs/IPs are appended to the summary, and the raw text
// round-trips.
func TestExtractIntelligenceModelSuccess(t *testing.T) {
	initMemoryStoreForTest(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	inner := `{
		"discovered_ips": ["198.51.100.10", "198.51.100.10"],
		"discovered_urls": ["http://api.example.com/x?q=1"],
		"open_ports": [{"ip": "198.51.100.10", "port": 8080, "service": "http"}],
		"harvested_tokens": [{"session_id": "sess", "token": "sid=T0k"}],
		"vulnerabilities": ["Reflected XSS on /x"],
		"credentials": [{"username": "admin", "password": "pw"}],
		"summary": "done"
	}`
	stub := &scriptedExtractModel{resp: "```json\n" + inner + "\n```"}
	resultData := `{"reproduction_steps":[{"description":"step one","request":"GET /x HTTP/1.1","response":"HTTP/1.1 200","status_code":200}]}`

	summary, raw, err := kg.ExtractIntelligence(context.Background(), stub, "tool_x", "app.example.com", nil, resultData)
	if err != nil {
		t.Fatalf("ExtractIntelligence: %v", err)
	}
	if raw != inner {
		t.Errorf("raw text = %q, want stripped inner JSON", raw)
	}
	for _, want := range []string{"done", "Discovered URLs: http://api.example.com/x?q=1", "Discovered IPs: 198.51.100.10"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q: %q", want, summary)
		}
	}

	ipTgt, ok := kg.GetTarget("198.51.100.10")
	if !ok || ipTgt.Type != "ip" || !slices.Contains(ipTgt.OpenPorts, 8080) || ipTgt.PortServices[8080] != "http" {
		t.Errorf("ip target = %#v (ok=%v)", ipTgt, ok)
	}
	if _, ok := kg.GetTarget("api.example.com"); !ok {
		t.Errorf("url target api.example.com missing")
	}
	if cookies := kg.SessionCookies["sess"]; len(cookies) != 1 || cookies[0].Name != "sid" || cookies[0].Value != "T0k" {
		t.Errorf("session cookies = %#v", kg.SessionCookies["sess"])
	}
	appTgt, ok := kg.GetTarget("app.example.com")
	if !ok || !slices.Contains(appTgt.Vulnerabilities, "Reflected XSS on /x") {
		t.Fatalf("app target/findings = %#v (ok=%v)", appTgt, ok)
	}
	if len(appTgt.Credentials) != 1 || appTgt.Credentials[0].Password != "pw" {
		t.Errorf("credentials = %#v", appTgt.Credentials)
	}
	if len(appTgt.TestCases) != 1 || appTgt.TestCases[0].Description != "Reflected XSS on /x" {
		t.Fatalf("test cases = %#v", appTgt.TestCases)
	}
	if wantVulnID := GenerateVulnID("app.example.com", "Reflected XSS on /x"); appTgt.TestCases[0].VulnID != wantVulnID {
		t.Errorf("vuln id = %q, want %q", appTgt.TestCases[0].VulnID, wantVulnID)
	}
	pocs := appTgt.TestCases[0].PoCs
	if len(pocs) != 1 || pocs[0].Request != "GET /x HTTP/1.1" || pocs[0].StatusCode != 200 {
		t.Errorf("pocs = %#v", pocs)
	}
}

// TestExtractIntelligenceFallbacks pins the failure arms: provider errors
// propagate, and non-JSON replies fall back to structural extraction with
// the documented summary string.
func TestExtractIntelligenceFallbacks(t *testing.T) {
	initMemoryStoreForTest(t)
	kg := NewKnowledgeGraph()
	defer kg.Close()

	errStub := &scriptedExtractModel{err: errors.New("provider down")}
	if _, _, err := kg.ExtractIntelligence(context.Background(), errStub, "tool", "app.example.com", nil, "{}"); err == nil || !strings.Contains(err.Error(), "provider down") {
		t.Fatalf("model error not propagated: %v", err)
	}

	garbageStub := &scriptedExtractModel{resp: "```\nnot json at all\n```"}
	summary, raw, err := kg.ExtractIntelligence(context.Background(), garbageStub, "tool", "app.example.com", nil, `{"status":"vulnerable","detail":"Fallback finding"}`)
	if err != nil {
		t.Fatalf("fallback errored: %v", err)
	}
	if summary != "Structural extraction fallback complete after sub-agent JSON parse failure." || raw != "{}" {
		t.Errorf("fallback summary/raw = %q/%q", summary, raw)
	}
	if tgt, ok := kg.GetTarget("app.example.com"); !ok || !slices.Contains(tgt.Vulnerabilities, "Fallback finding") {
		t.Errorf("structural fallback finding not attached: %#v", tgt)
	}
}

// TestExtractIntelligenceKnownFindingsTruncatedAt30 pins the prompt cap: at
// most 30 known findings are listed for suppression, whatever the target
// carries.
func TestExtractIntelligenceKnownFindingsTruncatedAt30(t *testing.T) {
	kg := NewKnowledgeGraph()
	defer kg.Close()
	for i := range 35 {
		kg.AddVulnerability("kf.example.com", fmt.Sprintf("known finding %02d", i))
	}

	capture := &promptCaptureModel{}
	if _, _, err := kg.ExtractIntelligence(context.Background(), capture, "tool", "kf.example.com", nil, "{}"); err != nil {
		t.Fatalf("ExtractIntelligence: %v", err)
	}
	if !strings.Contains(capture.prompt, "known finding 29") {
		t.Errorf("prompt missing 30th finding (index 29)")
	}
	if strings.Contains(capture.prompt, "known finding 30") {
		t.Errorf("prompt leaked findings past the 30 cap")
	}
}

// TestMemoryStoreVulnUpsertEvidenceArms pins the in-memory vulnerability
// upsert: confirmed updates refresh every evidence column, later candidate
// writes preserve the resolved finding while still refreshing evidence, and
// invalid vocabulary is rejected.
func TestMemoryStoreVulnUpsertEvidenceArms(t *testing.T) {
	st := mustOpenMemoryStore(t)
	vid := "edge-vid-1"

	if err := st.LogVulnerabilityWithStatus(vid, "up.example.com", "finding v1", "code1", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{AttackTechnique: "T1"}); err != nil {
		t.Fatalf("candidate log: %v", err)
	}
	if err := st.LogVulnerabilityWithStatus(vid, "up.example.com", "finding confirmed", "code2", "yes", VulnerabilityStatusConfirmed, VulnerabilitySeverityHigh, VulnEvidence{
		PoCResponse: "HTTP/1.1 200", PoCStatus: 200,
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", AttackTechnique: "T2",
	}); err != nil {
		t.Fatalf("confirm log: %v", err)
	}
	rows, err := st.GetVulnerabilities()
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %#v err=%v", rows, err)
	}
	row := rows[0]
	if row.Finding != "finding confirmed" || row.Status != VulnerabilityStatusConfirmed || row.Exploitable != "yes" {
		t.Errorf("confirm update lost fields: %#v", row)
	}
	// A CVSS vector in the evidence overrides the supplied severity with the
	// band its derived score falls in (9.8 → critical).
	if row.Severity != VulnerabilitySeverityCritical || row.CVSSScore != 9.8 {
		t.Errorf("CVSS-derived severity not applied: %#v", row)
	}
	if row.PoCResponse != "HTTP/1.1 200" || row.PoCStatus != 200 || row.CVSSVector == "" || row.AttackTechnique != "T2" {
		t.Errorf("evidence not refreshed: %#v", row)
	}

	// A later candidate re-report must not clobber the resolved row.
	if err := st.LogVulnerabilityWithStatus(vid, "other.example.com", "candidate re-report", "code3", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{PoCResponse: "HTTP/1.1 401", PoCStatus: 401}); err != nil {
		t.Fatalf("candidate re-report: %v", err)
	}
	rows, _ = st.GetVulnerabilities()
	row = rows[0]
	if row.Finding != "finding confirmed" || row.Status != VulnerabilityStatusConfirmed || row.Severity != VulnerabilitySeverityCritical || row.TargetDomain != "up.example.com" {
		t.Errorf("resolved row clobbered by candidate: %#v", row)
	}
	if row.PoCResponse != "HTTP/1.1 401" || row.PoCStatus != 401 {
		t.Errorf("evidence refresh on preserved row failed: %#v", row)
	}

	if err := st.LogVulnerabilityWithStatus(vid, "t", "f", "c", "no", "bogus", VulnerabilitySeverityLow, VulnEvidence{}); err == nil {
		t.Errorf("invalid status accepted")
	}
	status, found, err := st.VulnerabilityStatusByID(vid)
	if err != nil || !found || status != VulnerabilityStatusConfirmed {
		t.Errorf("statusByID = %q %v %v", status, found, err)
	}
	if _, found, _ := st.VulnerabilityStatusByID("missing-vid"); found {
		t.Errorf("unknown vid reported found")
	}
	if err := st.MarkVulnerabilityDisproven("missing-vid"); err != nil {
		t.Errorf("disproven unknown vid errored: %v", err)
	}
}

// TestMemoryStoreListScansOrderLimitClone pins in-memory scan listing:
// newest first, ties broken by descending ID, limit truncation, zero
// CreatedAt stamping, and defensive cloning of scan fields.
func TestMemoryStoreListScansOrderLimitClone(t *testing.T) {
	st := mustOpenMemoryStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)

	for _, sc := range []StoredScan{
		{ID: "scan-a", Target: "t.example.com", Status: "running", CreatedAt: t0},
		{ID: "scan-c", Target: "t.example.com", Status: "running", CreatedAt: t0},
		{ID: "scan-b", Target: "t.example.com", Status: "running", CreatedAt: t0.Add(time.Second)},
	} {
		if err := st.CreateScan(sc); err != nil {
			t.Fatalf("CreateScan(%s): %v", sc.ID, err)
		}
	}
	if err := st.CreateScan(StoredScan{ID: "scan-d"}); err != nil { // zero CreatedAt → stamped
		t.Fatalf("CreateScan(scan-d): %v", err)
	}
	if err := st.UpdateScanKG("scan-b", []byte(`{}`)); err != nil {
		t.Fatalf("UpdateScanKG: %v", err)
	}
	fin := t0.Add(time.Minute)
	if err := st.UpdateScan(StoredScan{ID: "scan-b", Status: "done", FinishedAt: &fin, Result: "r", ReportReady: true}); err != nil {
		t.Fatalf("UpdateScan: %v", err)
	}

	all, err := st.ListScans(0)
	if err != nil {
		t.Fatalf("ListScans(0): %v", err)
	}
	gotIDs := make([]string, 0, len(all))
	for _, sc := range all {
		gotIDs = append(gotIDs, sc.ID)
	}
	// scan-b is newest; scan-d was stamped "now" (after t0); the t0 tie
	// between scan-c and scan-a breaks by descending ID.
	if want := []string{"scan-b", "scan-d", "scan-c", "scan-a"}; !slices.Equal(gotIDs, want) {
		t.Errorf("ListScans(0) order = %v, want %v", gotIDs, want)
	}

	two, err := st.ListScans(2)
	if err != nil || len(two) != 2 || two[0].ID != "scan-b" || two[1].ID != "scan-d" {
		t.Errorf("ListScans(2) = %#v err=%v", two, err)
	}

	sc, ok, err := st.GetScan("scan-b")
	if err != nil || !ok || !sc.ReportReady || sc.FinishedAt == nil || !sc.FinishedAt.Equal(fin) || string(sc.LastKGJSON) != `{}` {
		t.Fatalf("GetScan(scan-b) = %#v ok=%v err=%v", sc, ok, err)
	}
	// Mutating the returned copy must not touch the stored scan.
	sc.LastKGJSON[0] = 'X'
	*sc.FinishedAt = fin.Add(time.Hour)
	again, _, _ := st.GetScan("scan-b")
	if string(again.LastKGJSON) != `{}` || !again.FinishedAt.Equal(fin) {
		t.Errorf("GetScan leaks stored state: %#v", again)
	}

	stamped, _, _ := st.GetScan("scan-d")
	if stamped.CreatedAt.IsZero() {
		t.Errorf("zero CreatedAt not stamped on create")
	}
}

// TestSQLiteStoreSQLDBAccessor pins the SQLDBProvider escape hatch on the
// sqlite backend: the raw handle is exposed and live (including for a store
// opened through a not-yet-existing subdirectory).
func TestSQLiteStoreSQLDBAccessor(t *testing.T) {
	st, err := OpenStore("sqlite://" + filepath.Join(t.TempDir(), "nested", "acc.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()
	prov, ok := st.(SQLDBProvider)
	if !ok {
		t.Fatalf("sqlite store does not expose SQLDBProvider")
	}
	if db := prov.SQLDB(); db == nil {
		t.Fatalf("SQLDB() = nil")
	} else if err := db.PingContext(context.Background()); err != nil {
		t.Errorf("raw handle not pingable: %v", err)
	}
}

// TestIsTransientSQLiteErrorTable pins the transient-error classifier used
// by the sqlite write retry loop.
func TestIsTransientSQLiteErrorTable(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("database is locked"), true},
		{errors.New("SQLITE_BUSY: snapshot invalidated"), true},
		{errors.New("SQLITE_LOCKED"), true},
		{errors.New("table is locked"), true},
		{errors.New("constraint failed"), false},
	}
	for _, tc := range cases {
		if got := isTransientSQLiteError(tc.err); got != tc.want {
			t.Errorf("isTransientSQLiteError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// TestReplaceDSNDatabaseTable pins the test-DSN database rewrite: URL-form
// DSNs get their path replaced (userinfo/port/query preserved), keyword DSNs
// and unparsable URL escapes pass through unchanged.
func TestReplaceDSNDatabaseTable(t *testing.T) {
	cases := []struct {
		dsn, dbName, want string
	}{
		{"postgres://u:p@h:5432/olddb?sslmode=disable", "newdb", "postgres://u:p@h:5432/newdb?sslmode=disable"},
		{"postgres://h/olddb", "newdb", "postgres://h/newdb"},
		{"host=h dbname=olddb", "newdb", "host=h dbname=olddb"},
		{"postgres://h/%zz", "newdb", "postgres://h/%zz"},
	}
	for _, tc := range cases {
		if got := replaceDSNDatabase(tc.dsn, tc.dbName); got != tc.want {
			t.Errorf("replaceDSNDatabase(%q, %q) = %q, want %q", tc.dsn, tc.dbName, got, tc.want)
		}
	}
}

// TestReadDSNEnvOrFileForms pins the env/file DSN resolution: direct env
// wins, the _FILE sibling is read and trimmed, and missing or whitespace
// files fall through to "".
func TestReadDSNEnvOrFileForms(t *testing.T) {
	const key = "FS_EDGE_TEST_DSN"

	t.Setenv(key, "direct-value")
	if got := readDSNEnvOrFile(key); got != "direct-value" {
		t.Errorf("direct env = %q", got)
	}

	t.Setenv(key, "")
	file := filepath.Join(t.TempDir(), "dsn.txt")
	if err := os.WriteFile(file, []byte("  from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(key+"_FILE", file)
	if got := readDSNEnvOrFile(key); got != "from-file" {
		t.Errorf("file env = %q", got)
	}

	t.Setenv(key+"_FILE", filepath.Join(t.TempDir(), "missing.txt"))
	if got := readDSNEnvOrFile(key); got != "" {
		t.Errorf("missing file = %q, want empty", got)
	}

	blank := filepath.Join(t.TempDir(), "blank.txt")
	if err := os.WriteFile(blank, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(key+"_FILE", blank)
	if got := readDSNEnvOrFile(key); got != "" {
		t.Errorf("whitespace file = %q, want empty", got)
	}
}

// TestResolveDBURIBackendDefaults pins ResolveDBURI's precedence: explicit
// FIRE_STARTER_DB_URI beats DATABASE_URL, and the configured backend picks
// the default (sqlite default, memory://, empty for remote backends).
func TestResolveDBURIBackendDefaults(t *testing.T) {
	t.Setenv("FIRE_STARTER_DB_URI", "postgres://u:p@h/db")
	t.Setenv("DATABASE_URL", "postgres://other/p")
	t.Setenv("FIRE_STARTER_DB_URI_FILE", "")
	t.Setenv("DATABASE_URL_FILE", "")
	if got := ResolveDBURI(); got != "postgres://u:p@h/db" {
		t.Errorf("DB_URI precedence = %q", got)
	}

	t.Setenv("FIRE_STARTER_DB_URI", "")
	if got := ResolveDBURI(); got != "postgres://other/p" {
		t.Errorf("DATABASE_URL fallback = %q", got)
	}

	t.Setenv("DATABASE_URL", "")
	for backend, want := range map[string]string{
		"":         DefaultLocalSQLiteURI,
		"sqlite":   DefaultLocalSQLiteURI,
		"memory":   "memory://",
		"postgres": "",
	} {
		t.Setenv("FIRE_STARTER_DB_BACKEND", backend)
		if got := ResolveDBURI(); got != want {
			t.Errorf("backend %q: ResolveDBURI = %q, want %q", backend, got, want)
		}
	}
}

// TestInitStoreMemorySingleton pins the package-store singleton semantics:
// re-init with the same key returns the live store, a different DSN is
// refused, and non-SQL backends expose no *sql.DB.
func TestInitStoreMemorySingleton(t *testing.T) {
	initMemoryStoreForTest(t)

	st, err := InitStore("memory://")
	if err != nil || st == nil {
		t.Fatalf("re-init same key: %v", err)
	}
	if _, err := InitStore("sqlite://elsewhere.db"); err == nil || !strings.Contains(err.Error(), "already initialized") {
		t.Errorf("conflicting re-init = %v, want already-initialized error", err)
	}
	if _, err := getDB(); !errors.Is(err, ErrDBNotInitialized) {
		t.Errorf("getDB under memory backend = %v, want ErrDBNotInitialized", err)
	}
	if err := LogExecution("singleton.example.com", "{}"); err != nil {
		t.Errorf("LogExecution with live store: %v", err)
	}
}

// TestEnsureTestDatabaseBadDSNFails (DB-gated) pins the ensure error arm: an
// unreachable admin server surfaces as an error instead of a fabricated DSN.
func TestEnsureTestDatabaseBadDSNFails(t *testing.T) {
	matrixTestDSN(t) // skip guard only
	_, err := ensureTestDatabase("postgres://postgres:test@127.0.0.1:1/postgres?sslmode=disable", "edge_bad_dsn_probe")
	if err == nil {
		t.Fatal("ensureTestDatabase against a refused port returned no error")
	}
}

// TestPingStorePostgresGated (DB-gated) completes PingStore's backend table:
// a reachable postgres DSN answers nil.
func TestPingStorePostgresGated(t *testing.T) {
	dsn := matrixTestDSN(t)
	if err := PingStore(context.Background(), dsn); err != nil {
		t.Fatalf("PingStore(postgres): %v", err)
	}
}
