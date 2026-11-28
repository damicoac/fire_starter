package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fire_starter/src/matrix"
)

// seedExportFixtures logs one fully-evidenced confirmed finding, one
// informational finding, and one candidate (which must stay out of the
// exports) into a fresh temp database.
func seedExportFixtures(t *testing.T) {
	t.Helper()
	matrix.ResetDBForTest()
	t.Cleanup(matrix.ResetDBForTest)
	if _, err := matrix.InitDB(filepath.Join(t.TempDir(), "fire_starter.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	err := matrix.LogVulnerabilityWithStatus(
		"VULN-TEST-0001", "app.example.com", "SQL injection in login form",
		"Union-based SQL injection on login\nPOST /login HTTP/1.1\nusername=admin' OR '1'='1",
		"yes", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityCritical,
		matrix.VulnEvidence{
			PoCResponse:     "HTTP/1.1 200 OK\n\nWelcome, admin",
			PoCStatus:       200,
			CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			CVSSScore:       9.8,
			AttackTechnique: "T1190",
		},
	)
	if err != nil {
		t.Fatalf("failed to log confirmed finding: %v", err)
	}

	err = matrix.LogVulnerabilityWithStatus(
		"VULN-TEST-0002", "docs.example.com", "Directory listing exposed",
		"Directory listing at /backup/",
		"no", matrix.VulnerabilityStatusInformational, matrix.VulnerabilitySeverityInformational,
		matrix.VulnEvidence{},
	)
	if err != nil {
		t.Fatalf("failed to log informational finding: %v", err)
	}

	err = matrix.LogVulnerabilityWithStatus(
		"VULN-TEST-0003", "staging.example.com", "Possible XSS",
		"reflected probe",
		"no", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown,
		matrix.VulnEvidence{},
	)
	if err != nil {
		t.Fatalf("failed to log candidate finding: %v", err)
	}
}

func TestExportFindingsJSONFieldMapping(t *testing.T) {
	seedExportFixtures(t)

	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	resolved := matrix.FilterResolvedVulnerabilities(vulns)
	if len(resolved) != 2 {
		t.Fatalf("expected 2 resolved findings, got %d", len(resolved))
	}

	data, err := exportFindingsJSON(resolved)
	if err != nil {
		t.Fatalf("exportFindingsJSON failed: %v", err)
	}

	var findings []exportFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		t.Fatalf("failed to unmarshal findings JSON: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 exported findings, got %d", len(findings))
	}

	confirmed := findings[0]
	if confirmed.VulnID != "VULN-TEST-0001" {
		t.Errorf("vuln_id = %q, want VULN-TEST-0001", confirmed.VulnID)
	}
	if confirmed.TargetDomain != "app.example.com" {
		t.Errorf("target_domain = %q, want app.example.com", confirmed.TargetDomain)
	}
	if confirmed.Finding != "SQL injection in login form" {
		t.Errorf("finding = %q", confirmed.Finding)
	}
	if confirmed.Status != matrix.VulnerabilityStatusConfirmed {
		t.Errorf("status = %q, want confirmed", confirmed.Status)
	}
	if confirmed.Severity != matrix.VulnerabilitySeverityCritical {
		t.Errorf("severity = %q, want critical", confirmed.Severity)
	}
	if confirmed.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("cvss_vector = %q", confirmed.CVSSVector)
	}
	if confirmed.CVSSScore != 9.8 {
		t.Errorf("cvss_score = %v, want 9.8", confirmed.CVSSScore)
	}
	if confirmed.AttackTechnique != "T1190" {
		t.Errorf("attack_technique = %q, want T1190", confirmed.AttackTechnique)
	}
	if confirmed.Exploitable != "yes" {
		t.Errorf("exploitable = %q, want yes", confirmed.Exploitable)
	}
	if _, err := time.Parse(time.RFC3339, confirmed.DateTime); err != nil {
		t.Errorf("date_time %q is not RFC3339: %v", confirmed.DateTime, err)
	}
	if confirmed.PoC.Description != "Union-based SQL injection on login" {
		t.Errorf("poc.description = %q", confirmed.PoC.Description)
	}
	if confirmed.PoC.Request != "POST /login HTTP/1.1\nusername=admin' OR '1'='1" {
		t.Errorf("poc.request = %q", confirmed.PoC.Request)
	}
	if confirmed.PoC.Response != "HTTP/1.1 200 OK\n\nWelcome, admin" {
		t.Errorf("poc.response = %q", confirmed.PoC.Response)
	}
	if confirmed.PoC.StatusCode != 200 {
		t.Errorf("poc.status_code = %d, want 200", confirmed.PoC.StatusCode)
	}

	// The informational finding has no evidence columns and a plain test code.
	info := findings[1]
	if info.VulnID != "VULN-TEST-0002" {
		t.Errorf("second vuln_id = %q, want VULN-TEST-0002", info.VulnID)
	}
	if info.PoC.Description != "Directory listing at /backup/" {
		t.Errorf("info poc.description = %q", info.PoC.Description)
	}
	if info.PoC.Request != "" || info.PoC.Response != "" || info.PoC.StatusCode != 0 {
		t.Errorf("info poc should be empty, got %+v", info.PoC)
	}
	if info.CVSSVector != "" || info.CVSSScore != 0 || info.AttackTechnique != "" {
		t.Errorf("info evidence fields should be empty, got %+v", info)
	}
}

func TestExportFindingsSARIF(t *testing.T) {
	seedExportFixtures(t)
	// One more confirmed finding with an unknown severity and no ATT&CK ID to
	// exercise the ruleId fallback and the note level.
	if err := matrix.LogVulnerabilityWithStatus(
		"VULN-TEST-0004", "legacy.example.com", "Unclassified finding",
		"probe", "yes", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityUnknown,
		matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("failed to log fallback finding: %v", err)
	}

	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	resolved := matrix.FilterResolvedVulnerabilities(vulns)

	data, err := exportFindingsSARIF(resolved)
	if err != nil {
		t.Fatalf("exportFindingsSARIF failed: %v", err)
	}

	var report sarifReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to unmarshal SARIF: %v", err)
	}
	if report.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("$schema = %q", report.Schema)
	}
	if report.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", report.Version)
	}
	if len(report.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(report.Runs))
	}
	run := report.Runs[0]
	if run.Tool.Driver.Name != "fire_starter" {
		t.Errorf("driver name = %q, want fire_starter", run.Tool.Driver.Name)
	}
	if run.Tool.Driver.InformationURI != "https://github.com/damicoac/fire_starter" {
		t.Errorf("informationUri = %q", run.Tool.Driver.InformationURI)
	}
	if len(run.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(run.Results))
	}

	byVulnID := map[string]sarifResult{}
	for _, r := range run.Results {
		byVulnID[r.Fingerprints.VulnID] = r
	}
	if len(byVulnID) != len(run.Results) {
		t.Fatalf("fingerprint collision in results: %+v", run.Results)
	}

	confirmed := byVulnID["VULN-TEST-0001"]
	if confirmed.RuleID != "T1190" {
		t.Errorf("ruleId = %q, want T1190", confirmed.RuleID)
	}
	if confirmed.Level != "error" {
		t.Errorf("critical level = %q, want error", confirmed.Level)
	}
	if confirmed.Message.Text != "SQL injection in login form" {
		t.Errorf("message.text = %q", confirmed.Message.Text)
	}
	if len(confirmed.Locations) != 1 || len(confirmed.Locations[0].LogicalLocations) != 1 ||
		confirmed.Locations[0].LogicalLocations[0].Name != "app.example.com" {
		t.Errorf("logicalLocations = %+v", confirmed.Locations)
	}
	if confirmed.Properties.Severity != "critical" || confirmed.Properties.Status != "confirmed" ||
		confirmed.Properties.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" || confirmed.Properties.CVSSScore != 9.8 {
		t.Errorf("properties = %+v", confirmed.Properties)
	}

	info := byVulnID["VULN-TEST-0002"]
	if info.Level != "note" {
		t.Errorf("informational level = %q, want note", info.Level)
	}
	if info.RuleID != "VULN-TEST-0002" {
		t.Errorf("empty attack_technique ruleId = %q, want vuln_id fallback", info.RuleID)
	}

	unclassified := byVulnID["VULN-TEST-0004"]
	if unclassified.Level != "note" {
		t.Errorf("unknown-severity level = %q, want note", unclassified.Level)
	}
	if unclassified.RuleID != "VULN-TEST-0004" {
		t.Errorf("fallback ruleId = %q, want VULN-TEST-0004", unclassified.RuleID)
	}
}

func TestSarifLevelMapping(t *testing.T) {
	cases := map[string]string{
		matrix.VulnerabilitySeverityCritical:      "error",
		matrix.VulnerabilitySeverityHigh:          "error",
		matrix.VulnerabilitySeverityMedium:        "warning",
		matrix.VulnerabilitySeverityLow:           "warning",
		matrix.VulnerabilitySeverityInformational: "note",
		matrix.VulnerabilitySeverityUnknown:       "note",
		"":                                        "note",
	}
	for severity, want := range cases {
		if got := sarifLevel(severity); got != want {
			t.Errorf("sarifLevel(%q) = %q, want %q", severity, got, want)
		}
	}
}

func TestSplitPoCTestCode(t *testing.T) {
	cases := []struct {
		name            string
		testCode        string
		wantDescription string
		wantRequest     string
	}{
		{name: "empty", testCode: "", wantDescription: "", wantRequest: ""},
		{name: "description only", testCode: "plain note", wantDescription: "plain note", wantRequest: ""},
		{name: "description and request", testCode: "desc\nGET / HTTP/1.1", wantDescription: "desc", wantRequest: "GET / HTTP/1.1"},
		{name: "multi-block keeps first PoC", testCode: "first\nreq1\n\nsecond\nreq2", wantDescription: "first", wantRequest: "req1"},
		{name: "multiline request", testCode: "desc\nPOST /login HTTP/1.1\nHost: x\n\nbody", wantDescription: "desc", wantRequest: "POST /login HTTP/1.1\nHost: x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			desc, req := splitPoCTestCode(tc.testCode)
			if desc != tc.wantDescription || req != tc.wantRequest {
				t.Fatalf("splitPoCTestCode(%q) = (%q, %q), want (%q, %q)", tc.testCode, desc, req, tc.wantDescription, tc.wantRequest)
			}
		})
	}
}

func TestWriteMachineReadableExports(t *testing.T) {
	seedExportFixtures(t)
	t.Chdir(t.TempDir())

	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}

	writeMachineReadableExports(vulns)

	jsonData, err := os.ReadFile("fire_starter_findings.json")
	if err != nil {
		t.Fatalf("fire_starter_findings.json not written: %v", err)
	}
	var findings []exportFinding
	if err := json.Unmarshal(jsonData, &findings); err != nil {
		t.Fatalf("exported JSON does not unmarshal: %v", err)
	}
	if len(findings) != 2 {
		t.Errorf("expected 2 exported findings, got %d", len(findings))
	}

	sarifData, err := os.ReadFile("fire_starter_findings.sarif")
	if err != nil {
		t.Fatalf("fire_starter_findings.sarif not written: %v", err)
	}
	var report sarifReport
	if err := json.Unmarshal(sarifData, &report); err != nil {
		t.Fatalf("exported SARIF does not unmarshal: %v", err)
	}
	if report.Version != "2.1.0" || len(report.Runs) != 1 || len(report.Runs[0].Results) != 2 {
		t.Errorf("unexpected SARIF structure: version=%q runs=%d", report.Version, len(report.Runs))
	}

	info, err := os.Stat("fire_starter_findings.json")
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("json file mode = %o, want 600", perm)
	}
	info, err = os.Stat("fire_starter_findings.sarif")
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("sarif file mode = %o, want 600", perm)
	}
}

func TestWriteMachineReadableExportsZeroVulns(t *testing.T) {
	matrix.ResetDBForTest()
	t.Cleanup(matrix.ResetDBForTest)
	if _, err := matrix.InitDB(filepath.Join(t.TempDir(), "fire_starter.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	t.Chdir(t.TempDir())

	writeMachineReadableExports(nil)

	if _, err := os.Stat("fire_starter_findings.json"); !os.IsNotExist(err) {
		t.Errorf("fire_starter_findings.json should not exist with zero findings (err=%v)", err)
	}
	if _, err := os.Stat("fire_starter_findings.sarif"); !os.IsNotExist(err) {
		t.Errorf("fire_starter_findings.sarif should not exist with zero findings (err=%v)", err)
	}
}
