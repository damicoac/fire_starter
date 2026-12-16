package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charm.land/fantasy"

	"fire_starter/src/matrix"
)

// seedExportFixtures logs one fully-evidenced confirmed finding, one
// informational finding, and one candidate (which must stay out of the
// exports) into the shared test database.
func seedExportFixtures(t *testing.T) {
	t.Helper()
	requireTestDB(t)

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

	writeMachineReadableExports(vulns, ".")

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
	requireTestDB(t)
	t.Chdir(t.TempDir())

	writeMachineReadableExports(nil, ".")

	if _, err := os.Stat("fire_starter_findings.json"); !os.IsNotExist(err) {
		t.Errorf("fire_starter_findings.json should not exist with zero findings (err=%v)", err)
	}
	if _, err := os.Stat("fire_starter_findings.sarif"); !os.IsNotExist(err) {
		t.Errorf("fire_starter_findings.sarif should not exist with zero findings (err=%v)", err)
	}
}

// mergeResponseModel is a stub LanguageModel whose Generate replies with a
// canned string (or error) and records every prompt text it received.
type mergeResponseModel struct {
	fantasy.LanguageModel
	response string
	err      error
	prompt   string
}

func (m *mergeResponseModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	for _, msg := range call.Prompt {
		for _, part := range msg.Content {
			if tp, ok := part.(fantasy.TextPart); ok {
				m.prompt += tp.Text
			}
		}
	}
	if m.err != nil {
		return nil, m.err
	}
	return &fantasy.Response{Content: fantasy.ResponseContent{fantasy.TextContent{Text: m.response}}}, nil
}

// narrativeStubModel returns canned responses in order (the last one repeats
// when the calls run out) and records every fantasy.Call it received.
type narrativeStubModel struct {
	fantasy.LanguageModel
	responses     []string
	finishReasons []fantasy.FinishReason
	calls         []fantasy.Call
}

func (m *narrativeStubModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.calls = append(m.calls, call)
	idx := len(m.calls) - 1
	if idx >= len(m.responses) {
		idx = len(m.responses) - 1
	}
	resp := &fantasy.Response{Content: fantasy.ResponseContent{
		fantasy.TextContent{Text: m.responses[idx]},
	}}
	if idx < len(m.finishReasons) {
		resp.FinishReason = m.finishReasons[idx]
	}
	return resp, nil
}

func dedupRow(target, finding, status, severity string, dt time.Time) matrix.VulnInfo {
	return matrix.VulnInfo{TargetDomain: target, Finding: finding, Status: status, Severity: severity, DateTime: dt}
}

func TestDedupVulnerabilitiesDeterministic(t *testing.T) {
	t1 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)

	input := []matrix.VulnInfo{
		dedupRow("h.com", "Finding A", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, t1),
		dedupRow("h.com:8080", "finding a", matrix.VulnerabilityStatusInformational, matrix.VulnerabilitySeverityUnknown, t2),
		dedupRow("h.com/admin", "Finding  A", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityMedium, t1),
		dedupRow("other.com", "Finding B", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityLow, t1),
	}

	got := DedupVulnerabilitiesDeterministic(input)
	if len(got) != 2 {
		t.Fatalf("expected 2 deduped rows, got %d: %+v", len(got), got)
	}
	survivor := got[0]
	if survivor.TargetDomain != "h.com" || survivor.Finding != "Finding A" ||
		survivor.Status != matrix.VulnerabilityStatusConfirmed || survivor.Severity != matrix.VulnerabilitySeverityHigh {
		t.Errorf("survivor = %+v, want confirmed/high Finding A on h.com", survivor)
	}
	if got[1].TargetDomain != "other.com" {
		t.Errorf("second row = %+v, want other.com row, ordered by group first appearance", got[1])
	}
	if input[1].Finding != "finding a" || input[2].TargetDomain != "h.com/admin" {
		t.Errorf("input slice was mutated: %+v", input)
	}
}

// A resolved duplicate must outrank an unresolved one even at lower severity:
// report/export/MCP surfaces filter to confirmed|informational AFTER dedup,
// so a severity-first survivor would drop the whole group from publication.
func TestDedupVulnerabilitiesSurvivorKeepsResolvedOverUnresolved(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)

	confirmedGroup := []matrix.VulnInfo{
		dedupRow("h.com:8080", "Finding A", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityCritical, dt),
		dedupRow("h.com", "Finding A", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt.Add(time.Second)),
	}
	got := DedupVulnerabilitiesDeterministic(confirmedGroup)
	if len(got) != 1 || got[0].Status != matrix.VulnerabilityStatusConfirmed || got[0].TargetDomain != "h.com" {
		t.Fatalf("survivor = %+v, want the confirmed row on h.com", got)
	}
	if resolved := matrix.FilterResolvedVulnerabilities(got); len(resolved) != 1 {
		t.Fatalf("status filter after dedup lost the confirmed finding: %+v", resolved)
	}

	informationalGroup := []matrix.VulnInfo{
		dedupRow("h.com/admin", "finding a", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityCritical, dt),
		dedupRow("h.com", "Finding A", matrix.VulnerabilityStatusInformational, matrix.VulnerabilitySeverityLow, dt.Add(time.Second)),
	}
	got = DedupVulnerabilitiesDeterministic(informationalGroup)
	if len(got) != 1 || got[0].Status != matrix.VulnerabilityStatusInformational {
		t.Fatalf("survivor = %+v, want the informational row", got)
	}
}

func TestDedupVulnerabilitiesDeterministicDateTimeTieBreak(t *testing.T) {
	early := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	late := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	input := []matrix.VulnInfo{
		dedupRow("h.com", "CSP allows unsafe-inline", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityMedium, late),
		dedupRow("h.com", "CSP allows  unsafe-inline", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityMedium, early),
	}

	got := DedupVulnerabilitiesDeterministic(input)
	if len(got) != 1 {
		t.Fatalf("expected 1 deduped row, got %d", len(got))
	}
	if !got[0].DateTime.Equal(early) {
		t.Errorf("survivor DateTime = %v, want the earlier %v", got[0].DateTime, early)
	}
}

func TestDedupVulnerabilitiesDeterministicDistinctFindingsStay(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	input := []matrix.VulnInfo{
		dedupRow("h.com", "SQL injection in login form", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
		dedupRow("h.com", "XSS in search box", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
	}

	got := DedupVulnerabilitiesDeterministic(input)
	if len(got) != 2 {
		t.Fatalf("distinct findings must not merge, got %d rows: %+v", len(got), got)
	}
}

func TestDedupVulnerabilitiesLLMMerge(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	input := []matrix.VulnInfo{
		dedupRow("h.com", "SQL injection in login form", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
		dedupRow("h.com", "SQLi in the login form", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt.Add(time.Hour)),
	}

	model := &mergeResponseModel{response: `[{"keep": 0, "drop": [1]}]`}
	got := dedupVulnerabilities(context.Background(), model, input)
	if len(got) != 1 {
		t.Fatalf("expected 1 merged row, got %d: %+v", len(got), got)
	}
	if got[0].Finding != "SQL injection in login form" {
		t.Errorf("survivor finding = %q, want the keep-row text unchanged", got[0].Finding)
	}
	for _, want := range []string{"SQL injection in login form", "SQLi in the login form", "STRICT JSON"} {
		if !strings.Contains(model.prompt, want) {
			t.Errorf("merge prompt missing %q", want)
		}
	}
}

// GLM-style providers frequently wrap strict-JSON replies in markdown fences;
// the merge pass must strip them instead of silently keeping duplicates.
func TestDedupVulnerabilitiesLLMFencedJSONMerges(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	input := []matrix.VulnInfo{
		dedupRow("h.com", "SQL injection in login form", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
		dedupRow("h.com", "SQLi in the login form", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt.Add(time.Hour)),
	}

	model := &mergeResponseModel{response: "```json\n[{\"keep\": 0, \"drop\": [1]}]\n```"}
	got := dedupVulnerabilities(context.Background(), model, input)
	if len(got) != 1 {
		t.Fatalf("expected 1 merged row behind the fence, got %d: %+v", len(got), got)
	}
	if got[0].Finding != "SQL injection in login form" {
		t.Errorf("survivor finding = %q, want the keep-row text unchanged", got[0].Finding)
	}
}

func TestStripJSONFences(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{name: "json-fenced", in: "```json\n[{\"keep\": 0}]\n```", want: "[{\"keep\": 0}]"},
		{name: "bare-fenced", in: "```\n{\"a\": 1}\n```", want: "{\"a\": 1}"},
		{name: "unfenced", in: "  [{\"a\": 1}]  ", want: "[{\"a\": 1}]"},
		{name: "fence-only garbage", in: "```json", want: ""},
		{name: "crlf-fenced", in: "```json\r\n[{\"a\": 1}]\r\n```", want: "[{\"a\": 1}]"},
		{name: "empty fence body", in: "```json\n```", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := stripJSONFences(tc.in); got != tc.want {
				t.Errorf("stripJSONFences(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// The LLM merge pass may decide WHICH rows form a group, but the survivor is
// chosen by the deterministic rule — a model response naming an unresolved
// row as "keep" can never evict a resolved row from publication.
func TestDedupVulnerabilitiesLLMKeepsResolvedSurvivor(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	input := []matrix.VulnInfo{
		dedupRow("h.com", "SQL injection in login form", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
		dedupRow("h.com", "SQLi in the login form", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityCritical, dt.Add(time.Hour)),
	}

	model := &mergeResponseModel{response: `[{"keep": 1, "drop": [0]}]`}
	got := dedupVulnerabilities(context.Background(), model, input)
	if len(got) != 1 || got[0].Status != matrix.VulnerabilityStatusConfirmed {
		t.Fatalf("survivor = %+v, want the confirmed row despite the LLM naming the candidate as keep", got)
	}
	if resolved := matrix.FilterResolvedVulnerabilities(got); len(resolved) != 1 {
		t.Fatalf("status filter after LLM merge lost the confirmed finding: %+v", resolved)
	}
}

// An op missing its explicit "keep" is malformed and must not silently drop
// rows under an implied keep of 0.
func TestDedupVulnerabilitiesLLMMissingKeepRejected(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	input := []matrix.VulnInfo{
		dedupRow("h.com", "Finding A", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
		dedupRow("h.com", "Finding B", matrix.VulnerabilityStatusInformational, matrix.VulnerabilitySeverityLow, dt),
	}

	model := &mergeResponseModel{response: `[{"drop": [1]}]`}
	got := dedupVulnerabilities(context.Background(), model, input)
	if len(got) != 2 {
		t.Fatalf("missing-keep op must be rejected; got %d rows: %+v", len(got), got)
	}
}

func TestNarrativeIsDegenerate(t *testing.T) {
	long := "The scope of the assessment covered every in-scope host and its findings."
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{name: "long line repeated five times", in: strings.Repeat(long+"\n", 5), want: true},
		{name: "over the byte cap", in: strings.Repeat("x", 64*1024+1), want: true},
		{name: "clean multi-paragraph report", in: "# Executive Summary\n\nThe engagement confirmed two high-severity findings on the checkout host.\n\n## Detailed Findings\n\nEach finding below is stated exactly once, with scope and impact.\n", want: false},
		{name: "short line repeated five times", in: strings.Repeat("## Summary\n", 5), want: false},
		{name: "long line only four times", in: strings.Repeat(long+"\n", 4), want: false},
		{name: "single-line word loop no newlines", in: strings.Repeat("promises kept ", 40), want: true},
		{name: "single-line synonym run", in: "The assessment finished " + strings.Repeat("pinpoint ", 30), want: true},
		{name: "realistic drift paragraph", in: "The engagement concluded cleanly and successfully completed all promised deliverables promised delivered " + strings.Repeat("promises kept ", 8) + "across every phase phase phase.", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := narrativeIsDegenerate(tc.in); got != tc.want {
				t.Errorf("narrativeIsDegenerate = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestGenerateNarrativeReportRetriesDegenerateOutput(t *testing.T) {
	degenerate := strings.Repeat("The scope of the assessment covered every in-scope host and its findings.\n", 6)
	model := &narrativeStubModel{responses: []string{degenerate, "clean report"}}

	got := generateNarrativeReport(context.Background(), model, "findings go here")
	if got != "clean report" {
		t.Fatalf("generateNarrativeReport = %q, want the clean retry output", got)
	}
	if len(model.calls) != 2 {
		t.Fatalf("model calls = %d, want 2 (degenerate first draft + one retry)", len(model.calls))
	}
	first := model.calls[0]
	if first.MaxOutputTokens == nil || *first.MaxOutputTokens != narrativeMaxOutputTokens {
		t.Errorf("first call MaxOutputTokens = %v, want %d", first.MaxOutputTokens, narrativeMaxOutputTokens)
	}
	if first.Temperature == nil || first.FrequencyPenalty == nil {
		t.Errorf("first call missing Temperature or FrequencyPenalty constraint")
	}
	var retryPrompt string
	for _, msg := range model.calls[1].Prompt {
		if msg.Role == "system" {
			continue
		}
		for _, part := range msg.Content {
			if tp, ok := part.(fantasy.TextPart); ok {
				retryPrompt += tp.Text
			}
		}
	}
	if !strings.Contains(retryPrompt, "repeated itself") {
		t.Errorf("retry prompt %q must carry the anti-repetition instruction", retryPrompt)
	}
}

// A response truncated at the token cap is an incomplete document, never
// publishable: it must be retried like degenerate output.
func TestGenerateNarrativeReportRetriesTruncatedOutput(t *testing.T) {
	model := &narrativeStubModel{
		responses:     []string{"clean but truncated", "clean report"},
		finishReasons: []fantasy.FinishReason{fantasy.FinishReasonLength, fantasy.FinishReasonStop},
	}

	got := generateNarrativeReport(context.Background(), model, "findings go here")
	if got != "clean report" {
		t.Fatalf("generateNarrativeReport = %q, want the clean retry output", got)
	}
	if len(model.calls) != 2 {
		t.Fatalf("model calls = %d, want 2 (truncated first draft + one retry)", len(model.calls))
	}
}

func TestGenerateNarrativeReportFallsBackWhenAlwaysTruncated(t *testing.T) {
	model := &narrativeStubModel{
		responses:     []string{"x"},
		finishReasons: []fantasy.FinishReason{fantasy.FinishReasonLength},
	}

	got := generateNarrativeReport(context.Background(), model, "findings go here")
	if got != "" {
		t.Fatalf("generateNarrativeReport = %q, want empty so the caller falls back", got)
	}
	if len(model.calls) != 2 {
		t.Fatalf("model calls = %d, want 2 (both truncated attempts)", len(model.calls))
	}
}

// A model stuck in a repetition loop must yield the deterministic fallback
// report instead of shipping megabytes of repeated prose. Seeds one confirmed
// finding so the register is non-empty: an empty register short-circuits the
// LLM entirely (see TestGenerateFinalReportSkipsLLMWhenNoFindings).
func TestGenerateFinalReportDegenerateFallsBack(t *testing.T) {
	requireTestDB(t)
	t.Chdir(t.TempDir())
	if err := matrix.LogVulnerabilityWithStatus(
		"VULN-TEST-0100", "app.example.com", "SQL injection in login form",
		"Union-based SQL injection on login",
		"yes", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh,
		matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("failed to seed confirmed finding: %v", err)
	}

	degenerate := strings.Repeat("The scope of the assessment covered every in-scope host and its findings.\n", 6)
	env := &agentEnv{kg: matrix.NewKnowledgeGraph(), model: &narrativeStubModel{responses: []string{degenerate, degenerate}}}
	defer env.kg.Close()
	env.cfg.ReportPath = filepath.Join(t.TempDir(), "report.md")

	generateFinalReport(context.Background(), env)

	raw, err := os.ReadFile(env.cfg.ReportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	report := string(raw)
	if !strings.Contains(report, "# Final Report") {
		t.Errorf("report must use the deterministic fallback heading")
	}
	if !strings.Contains(report, "**Engagement Completed (Failed to generate narrative report).**") {
		t.Errorf("report must disclose the failed narrative generation")
	}
	if strings.Count(report, "The scope of the assessment") > 0 {
		t.Errorf("degenerate narrative prose leaked into the final report")
	}
}

// An empty register (no confirmed, no informational findings) must not invoke
// the LLM at all: the deterministic report is written directly.
func TestGenerateFinalReportSkipsLLMWhenNoFindings(t *testing.T) {
	requireTestDB(t)
	t.Chdir(t.TempDir())

	model := &narrativeStubModel{}
	env := &agentEnv{kg: matrix.NewKnowledgeGraph(), model: model}
	defer env.kg.Close()
	env.cfg.ReportPath = filepath.Join(t.TempDir(), "report.md")

	generateFinalReport(context.Background(), env)

	if len(model.calls) != 0 {
		t.Fatalf("model calls = %d, want 0 (empty register must skip the LLM)", len(model.calls))
	}
	raw, err := os.ReadFile(env.cfg.ReportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	report := string(raw)
	if !strings.Contains(report, "# Final Report") {
		t.Errorf("report must use the deterministic heading")
	}
	if !strings.Contains(report, "**Engagement Completed.**") {
		t.Errorf("report must not disclose a failed narrative generation when the LLM was skipped; got:\n%s", report)
	}
	if !strings.Contains(report, "No confirmed vulnerabilities were detected") {
		t.Errorf("report must state that no confirmed vulnerabilities were detected")
	}
}

func TestPortlessHost(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"h.com", "h.com"},
		{"h.com:8080", "h.com"},
		{"[::1]:8080", "::1"},
		{"::1", "::1"},
		{"h.com/admin", "h.com"},
		{"h.com/admin?x=1", "h.com"},
		{"u@h.com", "h.com"},
		{"u:p@h1.com", "h1.com"},
		{"u:p@h1.com:8443", "h1.com"},
		{"admin:x@evil.com", "evil.com"},
		{"admin:y@victim.com", "victim.com"},
	} {
		if got := portlessHost(tc.in); got != tc.want {
			t.Errorf("portlessHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDedupVulnerabilitiesLLMFallbacksKeepDeterministicResult(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		response string
		genErr   error
	}{
		{name: "invalid json", response: "not json at all"},
		{name: "empty output", response: "[]"},
		{name: "out of range drop", response: `[{"keep": 0, "drop": [5]}]`},
		{name: "negative index", response: `[{"keep": -1, "drop": [1]}]`},
		{name: "kept and dropped", response: `[{"keep": 0, "drop": [0]}]`},
		{name: "drop covered twice", response: `[{"keep": 0, "drop": [1]}, {"keep": 1, "drop": [1]}]`},
		{name: "keep dropped elsewhere", response: `[{"keep": 0, "drop": [1]}, {"keep": 1, "drop": [0]}]`},
		{name: "generate error", genErr: errors.New("boom")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := []matrix.VulnInfo{
				dedupRow("h.com", "Finding A", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
				dedupRow("h.com", "Finding B", matrix.VulnerabilityStatusInformational, matrix.VulnerabilitySeverityLow, dt),
			}
			model := &mergeResponseModel{response: tc.response, err: tc.genErr}
			got := dedupVulnerabilities(context.Background(), model, rows)
			if len(got) != 2 {
				t.Fatalf("expected deterministic result unchanged (2 rows), got %d", len(got))
			}
		})
	}
}

func TestDedupVulnerabilitiesNilModelAndSingleRowSkipLLM(t *testing.T) {
	dt := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	reworded := []matrix.VulnInfo{
		dedupRow("h.com", "Finding A", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
		dedupRow("h.com", "finding a reworded", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, dt),
	}
	if got := dedupVulnerabilities(context.Background(), nil, reworded); len(got) != 2 {
		t.Fatalf("nil model must skip the LLM pass, got %d rows", len(got))
	}

	single := reworded[:1]
	model := &mergeResponseModel{response: `[{"keep": 0, "drop": [0]}]`}
	if got := dedupVulnerabilities(context.Background(), model, single); len(got) != 1 {
		t.Fatalf("expected single row unchanged, got %d", len(got))
	}
	if model.prompt != "" {
		t.Errorf("single-row input must not call the LLM, prompt = %q", model.prompt)
	}
}

func TestExportsEmitOneRecordPerDedupedRow(t *testing.T) {
	seedExportFixtures(t)
	// Two more rows describing the SAME logical finding as VULN-TEST-0001 on
	// port/path variants of app.example.com.
	for _, dup := range []struct {
		vulnID, target, finding string
	}{
		{"VULN-TEST-0005", "app.example.com:8443", "SQL injection in login form"},
		{"VULN-TEST-0006", "app.example.com/admin", "SQL Injection in Login Form"},
	} {
		if err := matrix.LogVulnerabilityWithStatus(
			dup.vulnID, dup.target, dup.finding,
			"probe", "yes", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityCritical,
			matrix.VulnEvidence{},
		); err != nil {
			t.Fatalf("failed to log duplicate finding: %v", err)
		}
	}

	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	deduped := matrix.FilterResolvedVulnerabilities(dedupVulnerabilities(context.Background(), nil, vulns))
	if len(deduped) != 2 {
		t.Fatalf("expected 2 deduped resolved rows, got %d: %+v", len(deduped), deduped)
	}
	if deduped[0].VulnID != "VULN-TEST-0001" {
		t.Errorf("survivor vuln_id = %q, want VULN-TEST-0001 (earliest DateTime)", deduped[0].VulnID)
	}

	sarifData, err := exportFindingsSARIF(deduped)
	if err != nil {
		t.Fatalf("exportFindingsSARIF failed: %v", err)
	}
	var report sarifReport
	if err := json.Unmarshal(sarifData, &report); err != nil {
		t.Fatalf("failed to unmarshal SARIF: %v", err)
	}
	results := report.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("expected exactly one SARIF result per deduped row (2), got %d", len(results))
	}
	fingerprints := make(map[string]bool, len(results))
	for _, r := range results {
		if fingerprints[r.Fingerprints.VulnID] {
			t.Errorf("duplicate fingerprint %q in SARIF results", r.Fingerprints.VulnID)
		}
		fingerprints[r.Fingerprints.VulnID] = true
	}
	if !fingerprints["VULN-TEST-0001"] || !fingerprints["VULN-TEST-0002"] {
		t.Errorf("missing expected fingerprints: %+v", fingerprints)
	}
	if fingerprints["VULN-TEST-0005"] || fingerprints["VULN-TEST-0006"] {
		t.Errorf("dropped duplicate rows leaked into SARIF: %+v", fingerprints)
	}

	jsonData, err := exportFindingsJSON(deduped)
	if err != nil {
		t.Fatalf("exportFindingsJSON failed: %v", err)
	}
	var findings []exportFinding
	if err := json.Unmarshal(jsonData, &findings); err != nil {
		t.Fatalf("failed to unmarshal findings JSON: %v", err)
	}
	if len(findings) != 2 {
		t.Errorf("expected exactly one JSON record per deduped row (2), got %d", len(findings))
	}
}
