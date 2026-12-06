package matrix

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func TestDatabaseOperations(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_fire_starter.db")

	ResetDBForTest()

	// Initialize database
	_, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	// Insert vulnerabilities using LogVulnerabilityWithStatus
	err = LogVulnerabilityWithStatus("vid-1", "target1.com", "SQL Injection", "poc-1", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{})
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
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_fire_starter.db")

	ResetDBForTest()
	_, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	err = LogVulnerabilityWithStatus("vid-invalid", "target.com", "Invalid status finding", "poc", "no", "unknown", VulnerabilitySeverityUnknown, VulnEvidence{})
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
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_fire_starter.db")

	ResetDBForTest()
	_, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	err = LogVulnerabilityWithStatus("vid-invalid", "target.com", "Invalid severity finding", "poc", "no", VulnerabilityStatusCandidate, "urgent", VulnEvidence{})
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

func TestInitDBMigratesLegacyVulnerabilityStatuses(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "legacy_fire_starter.db")

	legacyDB, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("failed to open legacy DB: %v", err)
	}
	_, err = legacyDB.Exec(`
		CREATE TABLE vuln (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			vuln_id TEXT UNIQUE,
			date_time DATETIME DEFAULT CURRENT_TIMESTAMP,
			target_domain TEXT NOT NULL,
			finding TEXT NOT NULL,
			test_code TEXT NOT NULL,
			exploitable TEXT NOT NULL DEFAULT 'no',
			processed TEXT NOT NULL DEFAULT 'no'
		);
		INSERT INTO vuln (vuln_id, target_domain, finding, test_code, exploitable, processed)
		VALUES
			('confirmed-id', 'target1.com', 'Confirmed legacy finding', 'poc', 'yes', 'yes'),
			('candidate-id', 'target2.com', 'Candidate legacy finding', 'poc', 'no', 'no');
	`)
	if err != nil {
		t.Fatalf("failed to create legacy schema: %v", err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatalf("failed to close legacy DB: %v", err)
	}

	ResetDBForTest()
	_, err = InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}

	statuses := map[string]string{}
	severities := map[string]string{}
	for _, v := range vulns {
		statuses[v.VulnID] = v.Status
		severities[v.VulnID] = v.Severity
	}
	if statuses["confirmed-id"] != VulnerabilityStatusConfirmed {
		t.Fatalf("expected confirmed legacy row to migrate to %q, got %q", VulnerabilityStatusConfirmed, statuses["confirmed-id"])
	}
	if statuses["candidate-id"] != VulnerabilityStatusCandidate {
		t.Fatalf("expected candidate legacy row to remain %q, got %q", VulnerabilityStatusCandidate, statuses["candidate-id"])
	}
	if severities["confirmed-id"] != VulnerabilitySeverityUnknown || severities["candidate-id"] != VulnerabilitySeverityUnknown {
		t.Fatalf("expected legacy rows to use unknown severity, got %#v", severities)
	}

	db, err := getDB()
	if err != nil {
		t.Fatalf("getDB failed: %v", err)
	}
	columns, err := vulnColumnNames(db)
	if err != nil {
		t.Fatalf("vulnColumnNames failed: %v", err)
	}
	if columns["processed"] {
		t.Fatalf("expected processed column to be removed during migration")
	}
	if !columns["status"] || !columns["severity"] {
		t.Fatalf("expected legacy schema to gain status and severity columns, got %v", columns)
	}

	var version int
	if err := db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&version); err != nil {
		t.Fatalf("failed to read schema version: %v", err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("expected legacy DB to upgrade to schema version %d, got %d", currentSchemaVersion, version)
	}

	// Re-running InitDB on the now-current DB must be a clean no-op.
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("re-InitDB after legacy migration failed: %v", err)
	}
}

func TestInitDBMigratesV5AddsEvidenceColumns(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "v5_fire_starter.db")

	v5DB, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("failed to open v5 DB: %v", err)
	}
	_, err = v5DB.Exec(`
		CREATE TABLE schema_version (version INTEGER NOT NULL);
		INSERT INTO schema_version (version) VALUES (5);
		CREATE TABLE vuln (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			vuln_id TEXT UNIQUE,
			date_time DATETIME DEFAULT CURRENT_TIMESTAMP,
			target_domain TEXT NOT NULL,
			finding TEXT NOT NULL,
			test_code TEXT NOT NULL,
			exploitable TEXT NOT NULL DEFAULT 'no',
			status TEXT NOT NULL DEFAULT 'candidate',
			severity TEXT NOT NULL DEFAULT 'unknown'
		);
		CREATE TABLE target_state (
			target_domain TEXT PRIMARY KEY,
			type TEXT NOT NULL,
			current_phase TEXT NOT NULL,
			score INTEGER NOT NULL DEFAULT 0,
			open_ports TEXT NOT NULL DEFAULT '',
			tokens TEXT NOT NULL DEFAULT '',
			last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		INSERT INTO vuln (vuln_id, target_domain, finding, test_code, exploitable, status, severity)
		VALUES ('v5-id', 'target1.com', 'V5 finding', 'poc', 'no', 'confirmed', 'high');
	`)
	if err != nil {
		t.Fatalf("failed to create v5 schema: %v", err)
	}
	if err := v5DB.Close(); err != nil {
		t.Fatalf("failed to close v5 DB: %v", err)
	}

	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	if len(vulns) != 1 || vulns[0].VulnID != "v5-id" {
		t.Fatalf("expected migrated v5 row to be readable, got %#v", vulns)
	}
	v := vulns[0]
	if v.PoCResponse != "" || v.PoCStatus != 0 || v.CVSSVector != "" || v.CVSSScore != 0 || v.AttackTechnique != "" {
		t.Fatalf("expected v5 row to gain empty evidence defaults, got %#v", v)
	}

	if err := LogVulnerabilityWithStatus("v5-id", "target1.com", "V5 finding", "poc", "no",
		VulnerabilityStatusConfirmed, VulnerabilitySeverityHigh,
		VulnEvidence{
			PoCResponse:     "HTTP/1.1 200 OK\n\nroot:x:0:0:root:/root:/bin/bash",
			PoCStatus:       200,
			CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			CVSSScore:       9.8,
			AttackTechnique: "T1190",
		}); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus with evidence failed: %v", err)
	}

	vulns, err = GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities after evidence write failed: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected one row, got %d", len(vulns))
	}
	v = vulns[0]
	if v.PoCResponse == "" || v.PoCStatus != 200 || v.CVSSVector == "" || v.CVSSScore != 9.8 || v.AttackTechnique != "T1190" {
		t.Fatalf("expected evidence columns to round-trip, got %#v", v)
	}
}

func TestLogVulnerabilityEvidencePreservedOnConfirmUpdate(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "evidence_update.db")

	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_target_vulns.db")

	ResetDBForTest()
	_, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_idempotency.db")

	ResetDBForTest()
	_, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_target_state.db")

	ResetDBForTest()
	_, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	err = SaveTargetState(StoredTargetState{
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

func TestMigrateV6ToV7AddsExecutedTools(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "v6_fixture.db")

	// Build a schema-v6 fixture: version bookkeeping plus a target_state
	// table that predates the executed_tools column.
	fixture, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	if _, err := fixture.Exec(`CREATE TABLE schema_version (version INTEGER NOT NULL);
		CREATE TABLE target_state (
			target_domain TEXT PRIMARY KEY,
			type TEXT NOT NULL,
			current_phase TEXT NOT NULL,
			score INTEGER NOT NULL DEFAULT 0,
			open_ports TEXT NOT NULL DEFAULT '',
			tokens TEXT NOT NULL DEFAULT '',
			last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
		);`); err != nil {
		t.Fatalf("create fixture schema: %v", err)
	}
	for v := 1; v <= 6; v++ {
		if _, err := fixture.Exec("INSERT INTO schema_version (version) VALUES (?)", v); err != nil {
			t.Fatalf("seed schema version %d: %v", v, err)
		}
	}
	if err := fixture.Close(); err != nil {
		t.Fatalf("close fixture: %v", err)
	}

	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	db, err := getDB()
	if err != nil {
		t.Fatalf("getDB: %v", err)
	}

	var version int
	if err := db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&version); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	// The v6 fixture migrates through the full chain to currentSchemaVersion
	// (≥7 once later waves add migrations); executed_tools must exist either way.
	if version != currentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
	}

	// A SELECT naming the column fails at prepare time when it is missing;
	// an empty table yields sql.ErrNoRows instead.
	var probe sql.NullString
	if err := db.QueryRow("SELECT executed_tools FROM target_state LIMIT 1").Scan(&probe); err != nil && err != sql.ErrNoRows {
		t.Fatalf("executed_tools column missing after migration: %v", err)
	}
}

// TestTargetRichStateRoundtrip pins D2: credentials, port services, and the
// site map survive a SaveTargetState/LoadTargetStates round-trip, and a later
// save without rich state clears the columns.
func TestTargetRichStateRoundtrip(t *testing.T) {
	tempDir := t.TempDir()
	ResetDBForTest()
	if _, err := InitDB(filepath.Join(tempDir, "rich_state.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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
	tempDir := t.TempDir()
	ResetDBForTest()
	if _, err := InitDB(filepath.Join(tempDir, "partial_upsert.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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

// TestMigrateV7ToV8AddsRichStateColumns pins the schema v8 migration: a v7
// fixture (executed_tools already present) migrates to version 8 and gains
// the credentials, port_services, and site_map columns.
func TestMigrateV7ToV8AddsRichStateColumns(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "v7_fixture.db")

	fixture, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	if _, err := fixture.Exec(`CREATE TABLE schema_version (version INTEGER NOT NULL);
		CREATE TABLE target_state (
			target_domain TEXT PRIMARY KEY,
			type TEXT NOT NULL,
			current_phase TEXT NOT NULL,
			score INTEGER NOT NULL DEFAULT 0,
			open_ports TEXT NOT NULL DEFAULT '',
			tokens TEXT NOT NULL DEFAULT '',
			executed_tools TEXT NOT NULL DEFAULT '[]',
			last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
		);`); err != nil {
		t.Fatalf("create fixture schema: %v", err)
	}
	for v := 1; v <= 7; v++ {
		if _, err := fixture.Exec("INSERT INTO schema_version (version) VALUES (?)", v); err != nil {
			t.Fatalf("seed schema version %d: %v", v, err)
		}
	}
	if err := fixture.Close(); err != nil {
		t.Fatalf("close fixture: %v", err)
	}

	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	db, err := getDB()
	if err != nil {
		t.Fatalf("getDB: %v", err)
	}

	var version int
	if err := db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&version); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if version != 8 {
		t.Fatalf("schema version = %d, want 8", version)
	}

	for _, col := range []string{"credentials", "port_services", "site_map"} {
		var probe sql.NullString
		if err := db.QueryRow("SELECT " + col + " FROM target_state LIMIT 1").Scan(&probe); err != nil && err != sql.ErrNoRows {
			t.Fatalf("%s column missing after migration: %v", col, err)
		}
	}
}

func TestInitDBSecondPathAfterInitErrors(t *testing.T) {
	tempDir := t.TempDir()

	ResetDBForTest()
	db1, err := InitDB(filepath.Join(tempDir, "first.db"))
	if err != nil {
		t.Fatalf("InitDB(first) failed: %v", err)
	}

	// Same path re-initialization returns the existing connection.
	db2, err := InitDB(filepath.Join(tempDir, "first.db"))
	if err != nil {
		t.Fatalf("InitDB(same path) should not error: %v", err)
	}
	if db2 != db1 {
		t.Fatalf("expected identical *sql.DB handle for same-path re-initialization")
	}

	// A different path must be rejected instead of silently reusing the first DB.
	_, err = InitDB(filepath.Join(tempDir, "second.db"))
	if err == nil {
		t.Fatalf("expected error when initializing with a different path after initialization")
	}
	if !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("expected re-initialization error, got: %v", err)
	}
}

func TestInitDBRecordsSchemaVersion(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "versioned.db")

	ResetDBForTest()
	db, err := InitDB(dbPath)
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
}

// TestLogVulnerabilityUpsertPreservesResolvedStatus pins H2: the upsert's
// terminal-status guard keeps an automatic candidate re-log from modifying a
// resolved row, while candidate refreshes and deliberate terminal
// transitions still take the normal update path.
func TestLogVulnerabilityUpsertPreservesResolvedStatus(t *testing.T) {
	tempDir := t.TempDir()
	ResetDBForTest()
	if _, err := InitDB(filepath.Join(tempDir, "upsert_guard.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_fire_starter.db")

	ResetDBForTest()
	_, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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
	err = ResetTargetState("http://a.example.com")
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

// TestExecWithRetry pins the retry policy: busy errors retry up to three
// attempts with the 250ms/1s sleeps, non-busy errors return immediately on
// the first attempt, and exhaustion returns the last error.
func TestExecWithRetry(t *testing.T) {
	t.Run("retries busy then succeeds", func(t *testing.T) {
		calls := 0
		err := execWithRetry(func() error {
			calls++
			if calls < 3 {
				return errors.New("database is locked")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("execWithRetry must succeed after busy retries, got %v", err)
		}
		if calls != 3 {
			t.Fatalf("calls = %d, want 3", calls)
		}
	})

	t.Run("does not retry non-busy errors", func(t *testing.T) {
		calls := 0
		err := execWithRetry(func() error {
			calls++
			return errors.New("disk I/O error")
		})
		if err == nil {
			t.Fatalf("non-busy failure must be returned")
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1 (non-busy errors must not retry)", calls)
		}
	})

	t.Run("exhaustion returns last error", func(t *testing.T) {
		calls := 0
		err := execWithRetry(func() error {
			calls++
			return errors.New("DATABASE TABLE IS LOCKED")
		})
		if err == nil || !isBusy(err) {
			t.Fatalf("exhaustion must return the last busy error, got %v", err)
		}
		if calls != 3 {
			t.Fatalf("calls = %d, want 3 attempts", calls)
		}
	})

	t.Run("isBusy matches only sqlite lock errors", func(t *testing.T) {
		if !isBusy(errors.New("database is locked")) || !isBusy(errors.New("database table is locked")) {
			t.Fatalf("canonical sqlite busy/locked messages must be recognized")
		}
		if isBusy(nil) || isBusy(errors.New("no such table: vuln")) || isBusy(errors.New("callback is locked")) {
			t.Fatalf("non-contention errors must not count as busy")
		}
	})
}

// TestLogVulnerabilityWithStatusSurvivesConcurrentWriter pins the B2
// contention rule: while a second independent connection holds the write
// lock, LogVulnerabilityWithStatus must still succeed — the raised
// busy_timeout plus the busy retry ride out the contention instead of
// dropping the write.
func TestLogVulnerabilityWithStatusSurvivesConcurrentWriter(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "busy_retry.db")

	ResetDBForTest()
	t.Cleanup(ResetDBForTest)
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	blocker, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("open second connection: %v", err)
	}
	defer blocker.Close()
	tx, err := blocker.Begin()
	if err != nil {
		t.Fatalf("begin blocker transaction: %v", err)
	}
	// First write on the deferred transaction acquires the write lock.
	if _, err := tx.Exec("INSERT INTO schema_version (version) VALUES (999)"); err != nil {
		t.Fatalf("blocker write: %v", err)
	}

	// Release the lock while the write below is contending on it.
	time.AfterFunc(300*time.Millisecond, func() {
		_ = tx.Commit()
	})

	err = LogVulnerabilityWithStatus("vid-busy", "busy.example.com", "SQL Injection", "poc", "no", VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{})
	if err != nil {
		t.Fatalf("LogVulnerabilityWithStatus must survive a contending writer, got %v", err)
	}
	if _, ok, err := VulnerabilityStatusByID("vid-busy"); err != nil || !ok {
		t.Fatalf("logged row missing after retry: ok=%v err=%v", ok, err)
	}
}
