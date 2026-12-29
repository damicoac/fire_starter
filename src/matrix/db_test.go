package matrix

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/lib/pq"
)

// requireTestDB gates a database-backed test on FIRE_STARTER_TEST_POSTGRES_DSN
// (skipping when unset, so a plain `go test` never needs a live database) and
// resets the shared database to an empty, fully-migrated state: the singleton
// is closed and re-initialized (re-running the idempotent baseline migration),
// then all five tables are truncated with identity restarts.
func requireTestDB(t *testing.T) {
	t.Helper()
	dsn := matrixTestDSN(t)
	ResetDBForTest()
	if _, err := InitDB(dsn); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	db, err := getDB()
	if err != nil {
		t.Fatalf("getDB failed: %v", err)
	}
	if _, err := db.Exec(`TRUNCATE TABLE schema_version, execution_log, target_state, executed_payloads, vuln, scans, steering_message RESTART IDENTITY`); err != nil {
		t.Fatalf("truncate tables failed: %v", err)
	}
	t.Cleanup(ResetDBForTest)
}

// matrixTestDSN resolves (once per test binary) the matrix-private test
// database derived from FIRE_STARTER_TEST_POSTGRES_DSN: each package gets its
// own database so parallel `go test` package binaries never truncate each
// other's tables. Skips the test when the env var is unset.
func matrixTestDSN(t *testing.T) string {
	t.Helper()
	dsn, ok := TestDSNFor("matrix")
	if !ok {
		t.Skip("set FIRE_STARTER_TEST_POSTGRES_DSN to a disposable PostgreSQL instance")
	}
	return dsn
}

// TestInitDBBaselineSchema pins the consolidated v1 migration: a fresh InitDB
// records MAX(schema_version)==currentSchemaVersion, creates all five tables
// and three indexes, and carries the v6 evidence and v7/v8 rich-state columns
// from day one.
func TestInitDBBaselineSchema(t *testing.T) {
	dsn := matrixTestDSN(t)
	ResetDBForTest()
	t.Cleanup(ResetDBForTest)
	db, err := InitDB(dsn)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	var version int
	if err := db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&version); err != nil {
		t.Fatalf("failed to read schema version: %v", err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("expected schema version %d, got %d", currentSchemaVersion, version)
	}

	for _, table := range []string{"schema_version", "execution_log", "target_state", "executed_payloads", "vuln", "scans", "steering_message"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(1) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1`, table).Scan(&n); err != nil {
			t.Fatalf("table %s probe failed: %v", table, err)
		}
		if n != 1 {
			t.Errorf("table %s missing after fresh InitDB", table)
		}
	}

	for _, index := range []string{"idx_vuln_id", "idx_vuln_target", "idx_vuln_status"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(1) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1`, index).Scan(&n); err != nil {
			t.Fatalf("index %s probe failed: %v", index, err)
		}
		if n != 1 {
			t.Errorf("index %s missing after fresh InitDB", index)
		}
	}

	for _, col := range []string{"executed_tools", "credentials", "port_services", "site_map"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(1) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'target_state' AND column_name = $1`, col).Scan(&n); err != nil {
			t.Fatalf("target_state.%s probe failed: %v", col, err)
		}
		if n != 1 {
			t.Errorf("target_state.%s missing after fresh InitDB", col)
		}
	}

	for _, col := range []string{"poc_response", "poc_status", "cvss_vector", "cvss_score", "attack_technique"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(1) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'vuln' AND column_name = $1`, col).Scan(&n); err != nil {
			t.Fatalf("vuln.%s probe failed: %v", col, err)
		}
		if n != 1 {
			t.Errorf("vuln.%s missing after fresh InitDB", col)
		}
	}
}

func TestDatabaseOperations(t *testing.T) {
	requireTestDB(t)

	// Insert vulnerabilities using LogVulnerabilityWithStatus
	err := LogVulnerabilityWithStatus("vid-1", "target1.com", "SQL Injection", "poc-1", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{})
	if err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}

	err = LogVulnerabilityWithStatus("vid-2", "target2.com", "Cross-Site Scripting", "poc-2", "yes", VulnerabilityStatusConfirmed, VulnerabilitySeverityUnknown, VulnEvidence{})
	if err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}

	// Upsert existing vulnerability
	err = LogVulnerabilityWithStatus("vid-1", "target1.com-updated", "Refined SQL Injection", "poc-1-updated", "yes", VulnerabilityStatusConfirmed, VulnerabilitySeverityUnknown, VulnEvidence{})
	if err != nil {
		t.Fatalf("LogVulnerabilityWithStatus upsert failed: %v", err)
	}

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}

	if len(vulns) != 2 {
		t.Fatalf("Expected 2 vulnerabilities, got %d", len(vulns))
	}

	expectedMap := map[string]struct {
		finding     string
		testCode    string
		exploitable string
		status      string
		severity    string
	}{
		"target1.com-updated": {finding: "Refined SQL Injection", testCode: "poc-1-updated", exploitable: "yes", status: VulnerabilityStatusConfirmed, severity: VulnerabilitySeverityUnknown},
		"target2.com":         {finding: "Cross-Site Scripting", testCode: "poc-2", exploitable: "yes", status: VulnerabilityStatusConfirmed, severity: VulnerabilitySeverityUnknown},
	}

	for _, v := range vulns {
		expected, ok := expectedMap[v.TargetDomain]
		if !ok {
			t.Errorf("Unexpected target domain in vulnerabilities: %s", v.TargetDomain)
			continue
		}
		if v.Finding != expected.finding {
			t.Errorf("Expected finding %q for target %s, got %q", expected.finding, v.TargetDomain, v.Finding)
		}
		if v.TestCode != expected.testCode {
			t.Errorf("Expected test code %q for target %s, got %q", expected.testCode, v.TargetDomain, v.TestCode)
		}
		if v.Exploitable != expected.exploitable {
			t.Errorf("Expected exploitable %q for target %s, got %q", expected.exploitable, v.TargetDomain, v.Exploitable)
		}
		if v.Status != expected.status {
			t.Errorf("Expected status %q for target %s, got %q", expected.status, v.TargetDomain, v.Status)
		}
		if v.Severity != expected.severity {
			t.Errorf("Expected severity %q for target %s, got %q", expected.severity, v.TargetDomain, v.Severity)
		}
	}
}

func TestLogVulnerabilityWithStatusRejectsInvalidStatus(t *testing.T) {
	requireTestDB(t)

	err := LogVulnerabilityWithStatus("vid-invalid", "target.com", "Invalid status finding", "poc", "no", "unknown", VulnerabilitySeverityUnknown, VulnEvidence{})
	if err == nil {
		t.Fatalf("expected invalid status to be rejected")
	}

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	if len(vulns) != 0 {
		t.Fatalf("expected invalid status row not to persist, got %#v", vulns)
	}
}

func TestLogVulnerabilityWithStatusRejectsInvalidSeverity(t *testing.T) {
	requireTestDB(t)

	err := LogVulnerabilityWithStatus("vid-invalid", "target.com", "Invalid severity finding", "poc", "no", VulnerabilityStatusCandidate, "urgent", VulnEvidence{})
	if err == nil {
		t.Fatalf("expected invalid severity to be rejected")
	}

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	if len(vulns) != 0 {
		t.Fatalf("expected invalid severity row not to persist, got %#v", vulns)
	}
}

func TestLogVulnerabilityEvidencePreservedOnConfirmUpdate(t *testing.T) {
	requireTestDB(t)

	err := LogVulnerabilityWithStatus("vid-ev", "target1.com", "SQL Injection", "PoC\ncurl -X GET 'http://target1.com/x?id=1'", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown,
		VulnEvidence{
			PoCResponse:     "HTTP/1.1 200 OK\n\nadmin:root",
			PoCStatus:       200,
			CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			CVSSScore:       9.8,
			AttackTechnique: "T1190",
		})
	if err != nil {
		t.Fatalf("initial evidence write failed: %v", err)
	}

	// A confirmation upsert from a helper or the target loop carries no new
	// evidence: the stored PoC/CVSS/ATT&CK proof must survive it.
	err = LogVulnerabilityWithStatus("vid-ev", "target1.com", "SQL Injection", "verified manually", "yes",
		VulnerabilityStatusConfirmed, VulnerabilitySeverityCritical, VulnEvidence{})
	if err != nil {
		t.Fatalf("confirmation update failed: %v", err)
	}

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected one row, got %d", len(vulns))
	}
	v := vulns[0]
	if v.Status != VulnerabilityStatusConfirmed {
		t.Fatalf("expected status updated to confirmed, got %q", v.Status)
	}
	if v.PoCResponse != "HTTP/1.1 200 OK\n\nadmin:root" || v.PoCStatus != 200 || v.CVSSVector == "" || v.CVSSScore != 9.8 || v.AttackTechnique != "T1190" {
		t.Fatalf("expected evidence to survive the confirmation upsert, got %#v", v)
	}

	// Fresh evidence on a later update replaces the stored values.
	err = LogVulnerabilityWithStatus("vid-ev", "target1.com", "SQL Injection", "verified manually", "yes",
		VulnerabilityStatusConfirmed, VulnerabilitySeverityCritical, VulnEvidence{AttackTechnique: "T1110"})
	if err != nil {
		t.Fatalf("evidence replacement update failed: %v", err)
	}
	vulns, err = GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities after replacement failed: %v", err)
	}
	if vulns[0].AttackTechnique != "T1110" || vulns[0].PoCResponse == "" {
		t.Fatalf("expected attack technique replaced and PoC preserved, got %#v", vulns[0])
	}
}

func TestGetVulnerabilitiesByTarget(t *testing.T) {
	requireTestDB(t)

	_ = LogVulnerabilityWithStatus("v1", "http://example.com/api", "Finding 1", "poc-1", "yes", VulnerabilityStatusConfirmed, VulnerabilitySeverityUnknown, VulnEvidence{})
	_ = LogVulnerabilityWithStatus("v2", "http://example.com/admin", "Finding 2", "poc-2", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{})
	_ = LogVulnerabilityWithStatus("v3", "http://other.com", "Finding 3", "poc-3", "yes", VulnerabilityStatusConfirmed, VulnerabilitySeverityUnknown, VulnEvidence{})

	byTarget, err := GetVulnerabilitiesByTarget("example.com")
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget failed: %v", err)
	}
	if len(byTarget) != 0 {
		t.Fatalf("expected 0 rows for non-matching domain, got %d", len(byTarget))
	}

	byTargetAPI, err := GetVulnerabilitiesByTarget("http://example.com/api")
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget failed: %v", err)
	}
	if len(byTargetAPI) != 1 || byTargetAPI[0].VulnID != "v1" {
		t.Fatalf("Expected 1 finding for example.com/api, got %#v", byTargetAPI)
	}
}

func TestPayloadIdempotency(t *testing.T) {
	requireTestDB(t)

	executed, err := IsPayloadExecuted("hash-123", "http://target.com")
	if err != nil {
		t.Fatalf("IsPayloadExecuted failed: %v", err)
	}
	if executed {
		t.Fatalf("Expected payload to not be executed yet")
	}

	err = RecordPayloadExecuted("hash-123", "sql_injection", "http://target.com")
	if err != nil {
		t.Fatalf("RecordPayloadExecuted failed: %v", err)
	}

	executed, err = IsPayloadExecuted("hash-123", "http://target.com")
	if err != nil {
		t.Fatalf("IsPayloadExecuted failed: %v", err)
	}
	if !executed {
		t.Fatalf("Expected payload to be marked as executed")
	}

	// The same hash against a different target must not match: target-less
	// payload hashes must not bleed across targets/engagements.
	otherTarget, err := IsPayloadExecuted("hash-123", "http://other.com")
	if err != nil {
		t.Fatalf("IsPayloadExecuted (other target) failed: %v", err)
	}
	if otherTarget {
		t.Fatalf("Expected payload hash to be scoped to its recorded target")
	}

	// Repeated record should be ignored without error
	err = RecordPayloadExecuted("hash-123", "sql_injection", "http://target.com")
	if err != nil {
		t.Fatalf("Duplicate RecordPayloadExecuted failed: %v", err)
	}
}

func TestTargetStatePersistence(t *testing.T) {
	requireTestDB(t)

	err := SaveTargetState(StoredTargetState{
		TargetDomain:  "app.example.com",
		Type:          "url",
		CurrentPhase:  "scanning-enumeration",
		Score:         30,
		OpenPorts:     []int{80, 443},
		Tokens:        []string{"token-1", "token-2"},
		ExecutedTools: []string{"decision_nmap", "decision_gobuster"},
	})
	if err != nil {
		t.Fatalf("SaveTargetState failed: %v", err)
	}

	states, err := LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates failed: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("Expected 1 target state, got %d", len(states))
	}
	s := states[0]
	if s.TargetDomain != "app.example.com" || s.CurrentPhase != "scanning-enumeration" || s.Score != 30 {
		t.Fatalf("Unexpected target state values: %#v", s)
	}
	if len(s.OpenPorts) != 2 || s.OpenPorts[0] != 80 || s.OpenPorts[1] != 443 {
		t.Fatalf("Unexpected open ports: %#v", s.OpenPorts)
	}
	if len(s.Tokens) != 2 || s.Tokens[0] != "token-1" {
		t.Fatalf("Unexpected tokens: %#v", s.Tokens)
	}
	if len(s.ExecutedTools) != 2 || s.ExecutedTools[0] != "decision_nmap" {
		t.Fatalf("Unexpected executed tools: %#v", s.ExecutedTools)
	}

	// Update existing state
	err = SaveTargetState(StoredTargetState{
		TargetDomain:  "app.example.com",
		Type:          "url",
		CurrentPhase:  "exploitation",
		Score:         40,
		OpenPorts:     []int{80, 443, 8080},
		Tokens:        []string{"token-1"},
		ExecutedTools: []string{"decision_nmap"},
	})
	if err != nil {
		t.Fatalf("SaveTargetState update failed: %v", err)
	}
	states2, err := LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates failed: %v", err)
	}
	if len(states2) != 1 || states2[0].CurrentPhase != "exploitation" || len(states2[0].OpenPorts) != 3 {
		t.Fatalf("Updated state not reflected: %#v", states2)
	}
	if len(states2[0].ExecutedTools) != 1 || states2[0].ExecutedTools[0] != "decision_nmap" {
		t.Fatalf("Unexpected executed tools after update: %#v", states2[0].ExecutedTools)
	}
}

// TestTargetRichStateRoundtrip pins D2: credentials, port services, and the
// site map survive a SaveTargetState/LoadTargetStates round-trip, and a later
// save without rich state clears the columns.
func TestTargetRichStateRoundtrip(t *testing.T) {
	requireTestDB(t)

	want := StoredTargetState{
		TargetDomain:  "rich.example.com",
		Type:          "url",
		CurrentPhase:  "exploitation",
		Score:         12,
		OpenPorts:     []int{443},
		Tokens:        []string{"tok-1"},
		ExecutedTools: []string{"decision_nmap"},
		Credentials:   []CredentialInfo{{Username: "admin", Password: "hunter2"}},
		PortServices:  map[int]string{8443: "https"},
		SiteMapJSON:   `{"root":{"path":"/","discovered":"0001-01-01T00:00:00Z"},"host":"rich.example.com"}`,
	}
	if err := SaveTargetState(want); err != nil {
		t.Fatalf("SaveTargetState failed: %v", err)
	}

	states, err := LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates failed: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("expected 1 target state, got %d", len(states))
	}
	got := states[0]
	if got.TargetDomain != want.TargetDomain || got.CurrentPhase != want.CurrentPhase || got.Score != want.Score ||
		len(got.OpenPorts) != 1 || got.OpenPorts[0] != 443 ||
		len(got.ExecutedTools) != 1 || got.ExecutedTools[0] != "decision_nmap" {
		t.Fatalf("basic fields not round-tripped: %#v", got)
	}
	if len(got.Credentials) != 1 || got.Credentials[0].Username != "admin" || got.Credentials[0].Password != "hunter2" {
		t.Errorf("Credentials not round-tripped: %#v", got.Credentials)
	}
	if len(got.PortServices) != 1 || got.PortServices[8443] != "https" {
		t.Errorf("PortServices not round-tripped: %#v", got.PortServices)
	}
	if got.SiteMapJSON != want.SiteMapJSON {
		t.Errorf("SiteMapJSON not round-tripped: got %q, want %q", got.SiteMapJSON, want.SiteMapJSON)
	}

	// A save without rich state overwrites the columns wholesale.
	if err := SaveTargetState(StoredTargetState{
		TargetDomain: "rich.example.com",
		Type:         "url",
		CurrentPhase: "reporting",
		Score:        13,
	}); err != nil {
		t.Fatalf("overwriting SaveTargetState failed: %v", err)
	}
	states, err = LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates after overwrite failed: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("expected 1 target state after overwrite, got %d", len(states))
	}
	cleared := states[0]
	if len(cleared.Credentials) != 0 || len(cleared.PortServices) != 0 || cleared.SiteMapJSON != "" {
		t.Errorf("rich state not cleared by struct without it: %#v", cleared)
	}
}

// TestPartialUpsertsLeaveFullRowIntact pins the partial upserts
// (SaveTargetExecutedTools / SaveTargetCredentials /
// SaveTargetPortServices): each updates only its own column and leaves
// every other column of an existing full row untouched.
func TestPartialUpsertsLeaveFullRowIntact(t *testing.T) {
	requireTestDB(t)

	full := StoredTargetState{
		TargetDomain:  "app.example.com",
		Type:          "url",
		CurrentPhase:  "exploitation",
		Score:         42,
		OpenPorts:     []int{8042},
		Tokens:        []string{"tok-1"},
		ExecutedTools: []string{"t1"},
		Credentials:   []CredentialInfo{{Username: "alice", Password: "pw"}},
		PortServices:  map[int]string{8042: "http-proxy"},
		SiteMapJSON:   `{"root":{"path":"/"}}`,
	}
	if err := SaveTargetState(full); err != nil {
		t.Fatalf("SaveTargetState failed: %v", err)
	}

	if err := SaveTargetExecutedTools("app.example.com", []string{"t1", "t2"}); err != nil {
		t.Fatalf("SaveTargetExecutedTools failed: %v", err)
	}
	if err := SaveTargetCredentials("app.example.com", []CredentialInfo{{Username: "bob", Password: "pw2"}}); err != nil {
		t.Fatalf("SaveTargetCredentials failed: %v", err)
	}
	if err := SaveTargetPortServices("app.example.com", map[int]string{22: "ssh"}); err != nil {
		t.Fatalf("SaveTargetPortServices failed: %v", err)
	}

	states, err := LoadTargetStates()
	if err != nil {
		t.Fatalf("LoadTargetStates failed: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("expected 1 target state, got %d", len(states))
	}
	got := states[0]
	if got.CurrentPhase != "exploitation" || got.Score != 42 || got.Type != "url" ||
		len(got.OpenPorts) != 1 || got.OpenPorts[0] != 8042 ||
		len(got.Tokens) != 1 || got.Tokens[0] != "tok-1" ||
		got.SiteMapJSON != `{"root":{"path":"/"}}` {
		t.Fatalf("untouched columns changed by partial upserts: %#v", got)
	}
	if len(got.ExecutedTools) != 2 || got.ExecutedTools[0] != "t1" || got.ExecutedTools[1] != "t2" {
		t.Errorf("ExecutedTools = %#v, want [t1 t2]", got.ExecutedTools)
	}
	if len(got.Credentials) != 1 || got.Credentials[0].Username != "bob" || got.Credentials[0].Password != "pw2" {
		t.Errorf("Credentials = %#v, want [bob/pw2]", got.Credentials)
	}
	if len(got.PortServices) != 1 || got.PortServices[22] != "ssh" {
		t.Errorf("PortServices = %#v, want {22:ssh}", got.PortServices)
	}
}

// variantDSN returns a second, lexically different DSN for the guard test.
// The guard fires before any connection is opened, so the variant never
// actually connects; it only has to differ from dsn.
func variantDSN(t *testing.T, dsn string) string {
	t.Helper()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		if u, err := url.Parse(dsn); err == nil {
			q := u.Query()
			q.Set("application_name", "fire_starter_guard_probe")
			u.RawQuery = q.Encode()
			return u.String()
		}
	}
	return dsn + " application_name=fire_starter_guard_probe"
}

func TestInitDBSecondDSNAfterInitErrors(t *testing.T) {
	requireTestDB(t)
	dsn := matrixTestDSN(t)

	// Same DSN re-initialization returns the existing connection.
	db2, err := InitDB(dsn)
	if err != nil {
		t.Fatalf("InitDB(same dsn) should not error: %v", err)
	}
	if db2 == nil {
		t.Fatalf("expected non-nil *sql.DB handle for same-DSN re-initialization")
	}

	// A different DSN must be rejected instead of silently reusing the first DB.
	_, err = InitDB(variantDSN(t, dsn))
	if err == nil {
		t.Fatalf("expected error when initializing with a different DSN after initialization")
	}
	if !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("expected re-initialization error, got: %v", err)
	}
}

// TestLogVulnerabilityUpsertPreservesResolvedStatus pins H2: the upsert's
// terminal-status guard keeps an automatic candidate re-log from modifying a
// resolved row, while candidate refreshes and deliberate terminal
// transitions still take the normal update path.
func TestLogVulnerabilityUpsertPreservesResolvedStatus(t *testing.T) {
	requireTestDB(t)

	// The guard's SQL literal must track the exported constant.
	if VulnerabilityStatusCandidate != "candidate" {
		t.Fatalf("guard literal 'candidate' diverged from VulnerabilityStatusCandidate %q", VulnerabilityStatusCandidate)
	}

	findVuln := func(id string) VulnInfo {
		t.Helper()
		vulns, err := GetVulnerabilities()
		if err != nil {
			t.Fatalf("GetVulnerabilities failed: %v", err)
		}
		for _, v := range vulns {
			if v.VulnID == id {
				return v
			}
		}
		t.Fatalf("row %s missing", id)
		return VulnInfo{}
	}

	// Agent resolves the finding...
	if err := LogVulnerabilityWithStatus("vid-guard", "resolved.com", "Original finding", "tc-1", "yes",
		VulnerabilityStatusConfirmed, VulnerabilitySeverityHigh, VulnEvidence{}); err != nil {
		t.Fatalf("resolved log failed: %v", err)
	}
	// ...then the automatic re-extraction re-logs the same id as a candidate.
	if err := LogVulnerabilityWithStatus("vid-guard", "relogged.com", "Rewritten finding", "tc-2", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{}); err != nil {
		t.Fatalf("candidate re-log failed: %v", err)
	}

	guarded := findVuln("vid-guard")
	if guarded.Status != VulnerabilityStatusConfirmed ||
		guarded.Severity != VulnerabilitySeverityHigh ||
		guarded.Exploitable != "yes" ||
		guarded.TestCode != "tc-1" ||
		guarded.Finding != "Original finding" ||
		guarded.TargetDomain != "resolved.com" {
		t.Errorf("candidate re-log modified a resolved row: %+v", guarded)
	}

	// candidate→candidate refresh still updates identity columns.
	if err := LogVulnerabilityWithStatus("vid-fresh", "fresh.com", "First wording", "tc-a", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{}); err != nil {
		t.Fatalf("initial candidate log failed: %v", err)
	}
	if err := LogVulnerabilityWithStatus("vid-fresh", "fresh.com", "Refined wording", "tc-b", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{}); err != nil {
		t.Fatalf("candidate refresh failed: %v", err)
	}
	fresh := findVuln("vid-fresh")
	if fresh.Status != VulnerabilityStatusCandidate ||
		fresh.Finding != "Refined wording" || fresh.TestCode != "tc-b" {
		t.Errorf("candidate refresh did not apply: %+v", fresh)
	}

	// Deliberate terminal→terminal transition takes the normal update path.
	if err := LogVulnerabilityWithStatus("vid-move", "move.com", "Suspected", "tc-m", "yes",
		VulnerabilityStatusConfirmed, VulnerabilitySeverityHigh, VulnEvidence{}); err != nil {
		t.Fatalf("confirmed log failed: %v", err)
	}
	if err := LogVulnerabilityWithStatus("vid-move", "move.com", "Suspected", "tc-m", "no",
		VulnerabilityStatusInformational, VulnerabilitySeverityInformational, VulnEvidence{}); err != nil {
		t.Fatalf("informational transition failed: %v", err)
	}
	moved := findVuln("vid-move")
	if moved.Status != VulnerabilityStatusInformational || moved.Severity != VulnerabilitySeverityInformational {
		t.Errorf("deliberate transition did not apply: status=%q severity=%q", moved.Status, moved.Severity)
	}
}

func TestResetTargetState(t *testing.T) {
	requireTestDB(t)

	// Seed every key form a payload can record: the a-family shares one
	// host stored as an origin URL, a bare host, and a subpage URL; b is
	// the untouched control; c is cleared from its bare-host form against
	// a scheme-carrying stored row.
	seeds := []string{
		"http://a.example.com",
		"a.example.com",
		"http://a.example.com/login",
		"b.example.com",
		"http://c.example.com/x",
	}
	for _, target := range seeds {
		err := SaveTargetState(StoredTargetState{TargetDomain: target, Type: "url", CurrentPhase: "reconnaissance", Score: 10})
		if err != nil {
			t.Fatalf("SaveTargetState(%s) failed: %v", target, err)
		}
		err = RecordPayloadExecuted("hash-"+target, "nmap_scan", target)
		if err != nil {
			t.Fatalf("RecordPayloadExecuted(%s) failed: %v", target, err)
		}
		err = LogVulnerabilityWithStatus("vid-"+target, target, "Finding on "+target, "poc", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{})
		if err != nil {
			t.Fatalf("LogVulnerabilityWithStatus(%s) failed: %v", target, err)
		}
	}

	remainingTargets := func() map[string]bool {
		states, err := LoadTargetStates()
		if err != nil {
			t.Fatalf("LoadTargetStates failed: %v", err)
		}
		set := make(map[string]bool, len(states))
		for _, st := range states {
			set[st.TargetDomain] = true
		}
		return set
	}
	expectSeeds := func(want map[string]bool) {
		t.Helper()
		for _, target := range seeds {
			executed, err := IsPayloadExecuted("hash-"+target, target)
			if err != nil {
				t.Fatalf("IsPayloadExecuted(%s) failed: %v", target, err)
			}
			vulns, err := GetVulnerabilitiesByTarget(target)
			if err != nil {
				t.Fatalf("GetVulnerabilitiesByTarget(%s) failed: %v", target, err)
			}
			if want[target] && (!executed || len(vulns) != 1) {
				t.Errorf("expected %s intact in all three tables (payload=%v vulns=%d)", target, executed, len(vulns))
			}
			if !want[target] && (executed || len(vulns) != 0) {
				t.Errorf("expected %s cleared from all three tables (payload=%v vulns=%d)", target, executed, len(vulns))
			}
		}
	}

	// Clearing by the origin URL must take the whole a-family with it in
	// every table, and leave b and c alone.
	err := ResetTargetState("http://a.example.com")
	if err != nil {
		t.Fatalf("ResetTargetState(http://a.example.com) failed: %v", err)
	}
	if got := remainingTargets(); !got["b.example.com"] || !got["http://c.example.com/x"] ||
		got["http://a.example.com"] || got["a.example.com"] || got["http://a.example.com/login"] {
		t.Fatalf("unexpected target_state survivors: %v", got)
	}
	expectSeeds(map[string]bool{"b.example.com": true, "http://c.example.com/x": true})

	// Bare-host form clears scheme-carrying rows for the same host.
	err = ResetTargetState("c.example.com")
	if err != nil {
		t.Fatalf("ResetTargetState(c.example.com) failed: %v", err)
	}
	if got := remainingTargets(); len(got) != 1 || !got["b.example.com"] {
		t.Fatalf("expected only b.example.com to survive, got %v", got)
	}
	expectSeeds(map[string]bool{"b.example.com": true})

	// Resetting an unknown target is a no-op and must not error or delete
	// anything.
	err = ResetTargetState("missing.example.com")
	if err != nil {
		t.Fatalf("ResetTargetState(missing) failed: %v", err)
	}
	if got := remainingTargets(); len(got) != 1 || !got["b.example.com"] {
		t.Fatalf("no-op reset changed target_state, got %v", got)
	}
	expectSeeds(map[string]bool{"b.example.com": true})
}

// TestExecWithRetry pins the retry policy: transient Postgres errors
// (connection, deadlock, resource, lock, cancel SQLSTATEs) and non-pq
// driver/network errors retry up to three attempts with the 50ms/100ms
// backoff, non-transient pq errors return immediately on the first attempt,
// and exhaustion returns the last error.
func TestExecWithRetry(t *testing.T) {
	t.Run("retries transient pq errors then succeeds", func(t *testing.T) {
		calls := 0
		err := execWithRetry(func() error {
			calls++
			if calls < 3 {
				return &pq.Error{Code: "40001"} // serialization_failure, class 40
			}
			return nil
		})
		if err != nil {
			t.Fatalf("execWithRetry must succeed after transient retries, got %v", err)
		}
		if calls != 3 {
			t.Fatalf("calls = %d, want 3", calls)
		}
	})

	t.Run("retries non-pq network errors", func(t *testing.T) {
		calls := 0
		err := execWithRetry(func() error {
			calls++
			return errors.New("read: connection reset by peer")
		})
		if err == nil {
			t.Fatalf("exhaustion must return the last error")
		}
		if calls != 3 {
			t.Fatalf("calls = %d, want 3 (non-pq errors are network-level and retried)", calls)
		}
	})

	t.Run("does not retry non-transient pq errors", func(t *testing.T) {
		calls := 0
		err := execWithRetry(func() error {
			calls++
			return &pq.Error{Code: "42P01"} // undefined_table
		})
		if err == nil {
			t.Fatalf("non-transient failure must be returned")
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1 (non-transient pq errors must not retry)", calls)
		}
	})

	t.Run("exhaustion returns last pq error", func(t *testing.T) {
		calls := 0
		err := execWithRetry(func() error {
			calls++
			return &pq.Error{Code: "57014"}
		})
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || pqErr.Code != "57014" {
			t.Fatalf("exhaustion must return the last pq error, got %v", err)
		}
		if calls != 3 {
			t.Fatalf("calls = %d, want 3 attempts", calls)
		}
	})

	t.Run("isTransientPostgresError matches only transient classes", func(t *testing.T) {
		if !isTransientPostgresError(&pq.Error{Code: "08006"}) ||
			!isTransientPostgresError(&pq.Error{Code: "40001"}) ||
			!isTransientPostgresError(&pq.Error{Code: "53300"}) ||
			!isTransientPostgresError(&pq.Error{Code: "55P03"}) ||
			!isTransientPostgresError(&pq.Error{Code: "57014"}) {
			t.Fatalf("transient SQLSTATE classes must be recognized")
		}
		if isTransientPostgresError(nil) ||
			isTransientPostgresError(&pq.Error{Code: "42P01"}) ||
			isTransientPostgresError(&pq.Error{Code: "23505"}) {
			t.Fatalf("non-transient errors must not be retried")
		}
		if !isTransientPostgresError(errors.New("connection refused")) {
			t.Fatalf("non-pq errors are driver/network level and must be retried")
		}
	})
}

// TestPingUnreachableFailsFast pins the startup fail-fast contract: an
// unreachable DSN yields an error carrying the redacted DSN, never the
// password. Needs no live database — the port is refused on loopback.
func TestPingUnreachableFailsFast(t *testing.T) {
	dsn := "postgres://postgres:sekret@127.0.0.1:1/fire_starter?sslmode=disable"
	err := PingStore(context.Background(), dsn)
	if err == nil {
		t.Fatalf("expected ping failure for a refused loopback port")
	}
	if strings.Contains(err.Error(), "sekret") {
		t.Fatalf("ping error leaked the password: %v", err)
	}
	if !strings.Contains(err.Error(), "postgres://postgres@127.0.0.1:1") {
		t.Errorf("expected redacted DSN in ping error, got %v", err)
	}
}
