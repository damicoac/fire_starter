package matrix

// invariants_test.go — property/invariant tests over matrix's pure helpers
// (CVSS scoring, DSN redaction, URL normalization, phase registry) and the
// memory/sqlite stores (concurrency, reopen, ping, backend detection, the
// package-level db.go wrappers). Everything here pins CURRENT behavior:
// deterministic, hermetic (memory:// / sqlite:// temp paths only), no sleeps.

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestCVSSExhaustiveBaseScoreBounds enumerates every metric combination from
// cvssMetricValues and asserts the core scoring invariants: the base score
// stays within [0,10], carries at most one decimal place, maps through
// SeverityFromScore into the band its value falls in, and collapses to 0
// whenever no impact metric is set.
func TestCVSSExhaustiveBaseScoreBounds(t *testing.T) {
	for _, key := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if vals := cvssMetricValues[key]; len(vals) == 0 {
			t.Fatalf("cvssMetricValues missing entries for %q", key)
		}
	}
	var count int
	for _, av := range cvssMetricValues["AV"] {
		for _, ac := range cvssMetricValues["AC"] {
			for _, pr := range cvssMetricValues["PR"] {
				for _, ui := range cvssMetricValues["UI"] {
					for _, s := range cvssMetricValues["S"] {
						for _, c := range cvssMetricValues["C"] {
							for _, i := range cvssMetricValues["I"] {
								for _, a := range cvssMetricValues["A"] {
									count++
									metrics := CVSSMetrics{AV: av, AC: ac, PR: pr, UI: ui, S: s, C: c, I: i, A: a}

									score := BaseScore(metrics)
									if score < 0 || score > 10 {
										t.Errorf("BaseScore(%v) = %v outside [0,10]", metrics, score)
									}
									if math.Abs(score*10-math.Round(score*10)) > 1e-9 {
										t.Errorf("BaseScore(%v) = %v has more than one decimal place", metrics, score)
									}
									if got := SeverityFromScore(score); got != severityBand(score) {
										t.Errorf("SeverityFromScore(%v) = %q, want band %q", score, got, severityBand(score))
									}
									if c == "N" && i == "N" && a == "N" && score != 0 {
										t.Errorf("BaseScore(%v) = %v with C:I:A=N, want 0", metrics, score)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	// AV carries four values (N,A,L,P): 4*2*3*2*2*3*3*3 = 2592.
	if count != 2592 {
		t.Fatalf("enumerated %d combinations, want 4*2*3*2*2*3*3*3 = 2592", count)
	}
}

// severityBand mirrors SeverityFromScore's documented thresholds.
func severityBand(score float64) string {
	switch {
	case score >= 9.0:
		return VulnerabilitySeverityCritical
	case score >= 7.0:
		return VulnerabilitySeverityHigh
	case score >= 4.0:
		return VulnerabilitySeverityMedium
	case score >= 0.1:
		return VulnerabilitySeverityLow
	default:
		return VulnerabilitySeverityInformational
	}
}

// TestCVSSRoundUpProperties walks a deterministic grid over [0,10] and asserts
// the CVSS roundup is an idempotent upper envelope producing at most one
// decimal place.
func TestCVSSRoundUpProperties(t *testing.T) {
	const steps = 100000 // 0.0001 grid ⇒ 100001 points
	for i := range steps + 1 {
		x := float64(i) / float64(steps)
		r := cvssRoundUp(x)
		if r < x {
			t.Fatalf("cvssRoundUp(%v) = %v < input", x, r)
		}
		if again := cvssRoundUp(r); again != r {
			t.Fatalf("cvssRoundUp not idempotent: cvssRoundUp(%v) = %v, re-round = %v", x, r, again)
		}
		if math.Abs(r*10-math.Round(r*10)) > 1e-9 {
			t.Fatalf("cvssRoundUp(%v) = %v has more than one decimal place", x, r)
		}
	}
}

// TestRedactDSNNeverLeaksPassword covers URL and keyword DSNs carrying the
// marker password SECRET (first/middle/last field, quoted, spaced, escaped,
// repeated, empty) and asserts: no redacted output contains the secret,
// redaction is idempotent, and malformed keyword DSNs collapse to the
// sentinel.
func TestRedactDSNNeverLeaksPassword(t *testing.T) {
	const secret = "SECRET"
	corpus := []string{
		// URL forms with userinfo.
		"postgres://u:" + secret + "@h/db?sslmode=disable",
		"postgres://u:" + secret + "@h:5433/db?sslmode=disable&application_name=fs",
		"postgresql://u:" + secret + "@10.0.0.9:5432/fire_starter",
		"mysql://u:" + secret + "@db.internal:3306/fs",
		// Keyword forms: password in every position, multiples, quoting.
		"host=h password=" + secret + " dbname=d",
		"password=" + secret + " host=h",
		"password=" + secret,
		"host=a password=" + secret + " password=" + secret + " dbname=d",
		"host=h password='SE CRE T' dbname=d",
		`host=h password='SE CRE\T' dbname=d`,
		"host=h password=" + secret + " dbname=d sslmode=require",
		// Empty password forms still round-trip cleanly.
		"host=h password= dbname=d",
		"postgres://u:@h/db",
	}
	for _, dsn := range corpus {
		redacted := RedactDSN(dsn)
		if strings.Contains(redacted, secret) {
			t.Errorf("RedactDSN(%q) = %q leaks the password", dsn, redacted)
		}
		if again := RedactDSN(redacted); again != redacted {
			t.Errorf("RedactDSN not idempotent: RedactDSN(%q) = %q, re-redact = %q", redacted, redacted, again)
		}
	}
	// No-credential DSNs pass through unchanged (still no leaks).
	for _, dsn := range []string{"sqlite:///data/fs.db", "memory://", "fire_starter.db", ":memory:"} {
		if got := RedactDSN(dsn); got != dsn {
			t.Errorf("RedactDSN(%q) = %q, want unchanged", dsn, got)
		}
	}
	// Malformed keyword DSNs must never echo input.
	if got := RedactDSN("host=h password"); got != redactedDSNSentinel {
		t.Errorf("RedactDSN(malformed) = %q, want sentinel %q", got, redactedDSNSentinel)
	}
}

// TestEnsureConnectTimeoutIdempotent pins EnsureConnectTimeout across URL and
// keyword forms: applying twice equals applying once, URL output stays
// parseable with connect_timeout=5 in the query, and pre-set values are
// preserved verbatim (checked byte-for-byte below).
func TestEnsureConnectTimeoutIdempotent(t *testing.T) {
	cases := []struct {
		name string
		dsn  string
	}{
		{"url", "postgres://u:p@h/db?sslmode=disable"},
		{"url_with_port", "postgresql://u:p@h:5433/db"},
		{"url_preset", "postgres://u:p@h/db?connect_timeout=3&sslmode=disable"},
		{"keyword", "host=h dbname=d"},
		{"keyword_last", "host=h dbname=d sslmode=require"},
		{"keyword_preset", "host=h connect_timeout=2 dbname=d"},
		{"keyword_preset_spaced", "host=h connect_timeout = 5 dbname=d"},
		{"empty", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			once := EnsureConnectTimeout(tc.dsn)
			twice := EnsureConnectTimeout(once)
			if twice != once {
				t.Fatalf("not idempotent: once=%q twice=%q", once, twice)
			}
			switch {
			case tc.dsn == "":
				if once != "" {
					t.Fatalf("empty DSN changed to %q", once)
				}
			case strings.HasPrefix(tc.dsn, "postgres"):
				u, err := url.Parse(once)
				if err != nil {
					t.Fatalf("output %q does not parse: %v", once, err)
				}
				if u.Query().Get("connect_timeout") == "" {
					t.Fatalf("output %q lost connect_timeout", once)
				}
			default:
				if !strings.Contains(tc.dsn, "connect_timeout") && !strings.HasSuffix(once, " connect_timeout=5") {
					t.Fatalf("keyword output %q lacks trailing connect_timeout=5", once)
				}
			}
		})
	}
	// A DSN that already carries the field is returned unchanged byte-for-byte.
	const preset = "postgres://u:p@h/db?connect_timeout=3"
	if got := EnsureConnectTimeout(preset); got != preset {
		t.Errorf("preset URL DSN changed: %q", got)
	}
	const kwPreset = "host=h connect_timeout=2"
	if got := EnsureConnectTimeout(kwPreset); got != kwPreset {
		t.Errorf("preset keyword DSN changed: %q", got)
	}
}

// TestNormalizeURLInvariants pins NormalizeURL's documented behavior (scheme
// and single-www stripping, query/fragment removal, trailing-slash trim,
// lowercased host with case-preserved path) plus the cross-helper invariants:
// HostScopeTarget never carries /?# and CanonicalFindingText is idempotent
// and whitespace-squeezed. Double-www inputs are asserted only on
// the documented properties — they are not single-pass idempotent today.
func TestNormalizeURLInvariants(t *testing.T) {
	exact := []struct{ in, want string }{
		{"", ""},
		{"http://example.com", "example.com"},
		{"http://example.com/", "example.com"},
		{"HTTP://Example.COM/Admin", "example.com/Admin"},
		{"https://www.Example.com/path/", "example.com/path"},
		{"http://example.com?q=1#frag", "example.com"},
		{"http://example.com/#", "example.com"},
		{"http://example.com:8080/Path", "example.com:8080/Path"},
		{"www.example.com", "example.com"},
		{"WWW.EXAMPLE.COM", "example.com"},
		{"http://EXAMPLE.COM", "example.com"},
		{"https://Example.com/PATH/To/Page", "example.com/PATH/To/Page"},
		{"  http://Example.com/A  ", "example.com/A"},
		{"https://www.w3.org/TR", "w3.org/TR"},
	}
	for _, tc := range exact {
		got := NormalizeURL(tc.in)
		if got != tc.want {
			t.Errorf("NormalizeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if again := NormalizeURL(got); again != got {
			t.Errorf("NormalizeURL not idempotent for %q: %q -> %q", tc.in, got, again)
		}
		assertNormalizedProperties(t, tc.in, got)
	}

	// Properties-only corpus (no exact pin): double-www and odd spacing.
	for _, in := range []string{
		"www.www.example.com",
		"http://www.www.example.com/Deep/Page",
		"   ",
		"https://EXAMPLE.com:8443",
	} {
		assertNormalizedProperties(t, in, NormalizeURL(in))
	}

	// CanonicalFindingText (dedup canonicalization): trimmed, whitespace-
	// squeezed, lowercased, idempotent.
	for _, in := range []string{
		"",
		"   ",
		"\t\t",
		"  Foo\tBar\n\nBaz   Qux  ",
		"Already Normal",
		"MiXeD\nCASE\ttext",
		"trailing newline\n",
	} {
		got := CanonicalFindingText(in)
		if got != strings.Join(strings.Fields(got), " ") {
			t.Errorf("CanonicalFindingText(%q) = %q not whitespace-squeezed", in, got)
		}
		if got != strings.ToLower(got) {
			t.Errorf("CanonicalFindingText(%q) = %q not lowercased", in, got)
		}
		if again := CanonicalFindingText(got); again != got {
			t.Errorf("CanonicalFindingText not idempotent for %q: %q -> %q", in, got, again)
		}
	}
	if got := CanonicalFindingText("  Foo\tBar\n\nBaz   Qux  "); got != "foo bar baz qux" {
		t.Errorf("CanonicalFindingText squeeze = %q, want %q", got, "foo bar baz qux")
	}
	if a, b := CanonicalFindingText("Same  Text"), CanonicalFindingText("same\ttext"); a != b {
		t.Errorf("whitespace variants differ: %q vs %q", a, b)
	}
}

// assertNormalizedProperties checks the invariants that must hold for every
// NormalizeURL output: the host portion (everything before the first slash)
// is lowercased, and HostScopeTarget strips /?# entirely.
func assertNormalizedProperties(t *testing.T, in, got string) {
	t.Helper()
	host := got
	if i := strings.Index(got, "/"); i != -1 {
		host = got[:i]
	}
	if host != strings.ToLower(host) {
		t.Errorf("NormalizeURL(%q) = %q: host part %q not lowercased", in, got, host)
	}
	if hst := HostScopeTarget(in); strings.ContainsAny(hst, "/?#") {
		t.Errorf("HostScopeTarget(%q) = %q still contains /, ? or #", in, hst)
	}
}

// TestPhaseRegistryConsistency asserts the phase registry has no drift: every
// defined phase is valid, NextPhase always lands on a valid phase, ranks are
// unique and advance by exactly one step (reporting is terminal), and junk
// input is rejected.
func TestPhaseRegistryConsistency(t *testing.T) {
	phases := []Phase{
		PhasePreEngagement,
		PhaseReconnaissance,
		PhaseScanning,
		PhaseVulnerabilityAnalysis,
		PhaseExploitation,
		PhasePostExploitation,
		PhaseReporting,
	}
	ranks := make(map[int]Phase, len(phases))
	for _, p := range phases {
		if !IsValidPhase(string(p)) {
			t.Errorf("IsValidPhase(%q) = false, want true", p)
		}
		next := NextPhase(p)
		if !IsValidPhase(string(next)) {
			t.Errorf("NextPhase(%q) = %q which is not a valid phase", p, next)
		}
		rank := PhaseRank(p)
		if rank < 0 || rank > 6 {
			t.Errorf("PhaseRank(%q) = %d outside [0,6]", p, rank)
		}
		if other, dup := ranks[rank]; dup {
			t.Errorf("PhaseRank collision: %q and %q both rank %d", other, p, rank)
		}
		ranks[rank] = p
		if p == PhaseReporting {
			if next != PhaseReporting {
				t.Errorf("NextPhase(reporting) = %q, want reporting (terminal)", next)
			}
			continue
		}
		if got, want := PhaseRank(next), rank+1; got != want {
			t.Errorf("PhaseRank(NextPhase(%q)) = %d, want %d", p, got, want)
		}
	}
	for _, bogus := range []string{"", "bogus", "recon", "RECONNAISSANCE"} {
		if IsValidPhase(bogus) {
			t.Errorf("IsValidPhase(%q) = true, want false", bogus)
		}
	}
}

// TestMemoryStoreConcurrentAccess hammers one memory store from 8 goroutines
// mixing vuln writes, payload dedup, steering appends, and target-state saves,
// then asserts the final invariants: vuln count equals unique ids written,
// steering ids are strictly monotonic in append order, and every target state
// survived. Must hold under -race.
func TestMemoryStoreConcurrentAccess(t *testing.T) {
	st, err := OpenStore("memory://")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	const (
		goroutines = 8
		ops        = 50
		scanID     = "inv-concurrent-scan"
	)

	var wg sync.WaitGroup
	steerIDs := make([][]int64, goroutines)
	for g := range goroutines {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			ids := make([]int64, 0, ops)
			for i := range ops {
				vulnID := fmt.Sprintf("inv-%02d-%03d", g, i)
				if err := st.LogVulnerabilityWithStatus(vulnID, fmt.Sprintf("t-%d.local", g), "concurrent finding", "code", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{}); err != nil {
					t.Errorf("LogVulnerabilityWithStatus(%s): %v", vulnID, err)
				}
				hash := fmt.Sprintf("hash-%02d-%03d", g, i)
				if err := st.RecordPayloadExecuted(hash, "probe", "app.local"); err != nil {
					t.Errorf("RecordPayloadExecuted(%s): %v", hash, err)
				}
				if ok, err := st.IsPayloadExecuted(hash, "app.local"); err != nil || !ok {
					t.Errorf("IsPayloadExecuted(%s) after record = %v, %v; want true, nil", hash, ok, err)
				}
				msg, err := st.AddSteeringMessage(scanID, fmt.Sprintf("msg-%d-%d", g, i))
				if err != nil {
					t.Errorf("AddSteeringMessage: %v", err)
				}
				ids = append(ids, msg.ID)
				if err := st.SaveTargetState(StoredTargetState{
					TargetDomain: fmt.Sprintf("t-%d.local", g),
					Type:         "url",
					CurrentPhase: "reconnaissance",
					Score:        g*100 + i,
					OpenPorts:    []int{80, 443},
				}); err != nil {
					t.Errorf("SaveTargetState(t-%d.local): %v", g, err)
				}
			}
			steerIDs[g] = ids
		}(g)
	}
	wg.Wait()

	vulns, err := st.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities: %v", err)
	}
	seen := make(map[string]bool, len(vulns))
	for _, v := range vulns {
		seen[v.VulnID] = true
	}
	if len(vulns) != goroutines*ops || len(seen) != goroutines*ops {
		t.Fatalf("vuln rows = %d (distinct %d), want %d unique", len(vulns), len(seen), goroutines*ops)
	}

	msgs, err := st.ListSteeringMessages(scanID, 0)
	if err != nil {
		t.Fatalf("ListSteeringMessages: %v", err)
	}
	if len(msgs) != goroutines*ops {
		t.Fatalf("steering rows = %d, want %d", len(msgs), goroutines*ops)
	}
	ids := make(map[int64]bool, len(msgs))
	for i, m := range msgs {
		if ids[m.ID] {
			t.Errorf("steering id %d duplicated", m.ID)
		}
		ids[m.ID] = true
		if i > 0 && m.ID <= msgs[i-1].ID {
			t.Errorf("steering ids not strictly monotonic at %d: %d after %d", i, m.ID, msgs[i-1].ID)
		}
	}
	for g, got := range steerIDs {
		if len(got) != ops {
			t.Fatalf("goroutine %d collected %d steering ids, want %d", g, len(got), ops)
		}
		for _, id := range got {
			if !ids[id] {
				t.Errorf("goroutine %d steering id %d missing from store listing", g, id)
			}
		}
	}

	states, err := st.LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates: %v", err)
	}
	byTarget := make(map[string]StoredTargetState, len(states))
	for _, s := range states {
		byTarget[s.TargetDomain] = s
	}
	for g := range goroutines {
		want := fmt.Sprintf("t-%d.local", g)
		s, ok := byTarget[want]
		if !ok {
			t.Errorf("target state %s missing after concurrent saves", want)
			continue
		}
		if s.Score != g*100+ops-1 {
			t.Errorf("target %s score = %d, want %d", want, s.Score, g*100+ops-1)
		}
	}
}

// TestSQLiteStoreReopenIdempotent seeds one vuln and one scan into a sqlite
// store under a not-yet-existing subdirectory, closes it, reopens the same
// path, and asserts the data survives with no migration error.
func TestSQLiteStoreReopenIdempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sub", "x.db")
	uri := "sqlite://" + dbPath

	st, err := OpenStore(uri)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	if err := st.LogVulnerabilityWithStatus("inv-reopen-vuln", "app.local", "reopen finding", "code", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{}); err != nil {
		t.Fatalf("seed vuln: %v", err)
	}
	if err := st.CreateScan(StoredScan{ID: "inv-reopen-scan", Target: "http://app.local", NormTarget: "app.local", Status: "running"}); err != nil {
		t.Fatalf("seed scan: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := OpenStore(uri)
	if err != nil {
		t.Fatalf("reopen sqlite store (migration must be idempotent): %v", err)
	}
	defer reopened.Close()

	vulns, err := reopened.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities: %v", err)
	}
	if len(vulns) != 1 || vulns[0].VulnID != "inv-reopen-vuln" || vulns[0].TargetDomain != "app.local" {
		t.Fatalf("reopened vulns = %+v, want the seeded row", vulns)
	}
	status, found, err := reopened.VulnerabilityStatusByID("inv-reopen-vuln")
	if err != nil || !found || status != VulnerabilityStatusCandidate {
		t.Fatalf("VulnerabilityStatusByID = %q, %v, %v; want candidate, true, nil", status, found, err)
	}
	scan, ok, err := reopened.GetScan("inv-reopen-scan")
	if err != nil || !ok {
		t.Fatalf("GetScan = ok %v, err %v; want found", ok, err)
	}
	if scan.Target != "http://app.local" || scan.NormTarget != "app.local" || scan.Status != "running" {
		t.Errorf("reopened scan = %+v, want seeded fields intact", scan)
	}
}

// TestPingStoreMemoryAndSQLite exercises PingStore's success path for the two
// hermetic backends (memory pinger and sqlite pinger).
func TestPingStoreMemoryAndSQLite(t *testing.T) {
	ctx := context.Background()
	if err := PingStore(ctx, "memory://"); err != nil {
		t.Errorf("PingStore(memory://) = %v, want nil", err)
	}
	sqliteURI := "sqlite://" + filepath.Join(t.TempDir(), "ping.db")
	if err := PingStore(ctx, sqliteURI); err != nil {
		t.Errorf("PingStore(%s) = %v, want nil", sqliteURI, err)
	}
}

// TestDetectBackendKeywordDSN pins structural inference for keyword/value
// DSNs: any recognized libpq key routes to postgres regardless of position;
// unknown keys fall through to sqlite.
func TestDetectBackendKeywordDSN(t *testing.T) {
	t.Setenv("FIRE_STARTER_DB_BACKEND", "")
	cases := map[string]string{
		"host=db port=5432 dbname=x":         "postgres",
		"dbname=d user=u":                    "postgres",
		"host=localhost dbname=fire_starter": "postgres",
		"sslmode=require":                    "postgres",
		"connect_timeout=5":                  "postgres",
		"host=h password=SECRET":             "postgres",
		"foo=bar":                            "sqlite",
	}
	for dsn, want := range cases {
		if got := DetectBackend(dsn); got != want {
			t.Errorf("DetectBackend(%q) = %q, want %q", dsn, got, want)
		}
	}
}

// TestPackageWrappersPostgres (DB-gated) drives the package-level db.go
// wrappers end-to-end against the real Postgres backend: LogExecution,
// MarkVulnerabilityDisproven, AddSteeringMessage, and ListSteeringMessages
// must succeed with observable effects.
func TestPackageWrappersPostgres(t *testing.T) {
	requireTestDB(t)

	if err := LogVulnerabilityWithStatus("inv-wrap-vuln", "wrap.local", "wrapper finding", "code", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{}); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus: %v", err)
	}
	if err := LogExecution("wrap.local", `{"step":"invariants"}`); err != nil {
		t.Fatalf("LogExecution: %v", err)
	}
	db, err := getDB()
	if err != nil {
		t.Fatalf("getDB: %v", err)
	}
	var execRows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM execution_log WHERE target_domain = $1`, "wrap.local").Scan(&execRows); err != nil {
		t.Fatalf("execution_log probe: %v", err)
	}
	if execRows != 1 {
		t.Errorf("execution_log rows for wrap.local = %d, want 1", execRows)
	}

	if err := MarkVulnerabilityDisproven("inv-wrap-vuln"); err != nil {
		t.Fatalf("MarkVulnerabilityDisproven: %v", err)
	}
	status, found, err := VulnerabilityStatusByID("inv-wrap-vuln")
	if err != nil || !found || status != VulnerabilityStatusDisproven {
		t.Errorf("VulnerabilityStatusByID after disproval = %q, %v, %v; want disproven, true, nil", status, found, err)
	}

	msg, err := AddSteeringMessage("inv-wrap-scan", "steer: pivot to auth")
	if err != nil {
		t.Fatalf("AddSteeringMessage: %v", err)
	}
	if msg.ID <= 0 || msg.Message != "steer: pivot to auth" || msg.ScanID != "inv-wrap-scan" {
		t.Errorf("AddSteeringMessage returned %+v", msg)
	}
	got, err := ListSteeringMessages("inv-wrap-scan", 0)
	if err != nil {
		t.Fatalf("ListSteeringMessages: %v", err)
	}
	if len(got) != 1 || got[0].ID != msg.ID || got[0].Message != msg.Message {
		t.Errorf("ListSteeringMessages(scan, 0) = %+v, want the appended row", got)
	}
	if after, err := ListSteeringMessages("inv-wrap-scan", msg.ID); err != nil || len(after) != 0 {
		t.Errorf("ListSteeringMessages(scan, %d) = %+v, %v; want empty cursor result", msg.ID, after, err)
	}
}
