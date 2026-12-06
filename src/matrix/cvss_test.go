package matrix

import (
	"path/filepath"
	"regexp"
	"testing"

	"fire_starter/src/executor"
)

// TestBaseScoreFIRSTVectors pins the official CVSS 3.1 base-formula results
// for the FIRST specification examples and two cross-check vectors. The
// changed-scope physical vector scores 4.3 under the FIRST formula (the plan
// draft's 2.4 was an arithmetic slip; confirmed against the spec formula).
func TestBaseScoreFIRSTVectors(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
		{"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:L", 4.3},
		// Reflected XSS canonical score, changed scope.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
		// Full compromise over a trust boundary caps at 10.0.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		// FIRST specification: zero impact scores 0 regardless of
		// exploitability, in both scope directions.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0},
	}
	for _, tc := range cases {
		metrics, err := ParseCVSSVector(tc.vector)
		if err != nil {
			t.Fatalf("ParseCVSSVector(%q) failed: %v", tc.vector, err)
		}
		if got := BaseScore(metrics); got != tc.want {
			t.Errorf("BaseScore(%q) = %v, want %v", tc.vector, got, tc.want)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{10.0, VulnerabilitySeverityCritical},
		{9.0, VulnerabilitySeverityCritical},
		{8.99, VulnerabilitySeverityHigh},
		{7.0, VulnerabilitySeverityHigh},
		{6.99, VulnerabilitySeverityMedium},
		{4.0, VulnerabilitySeverityMedium},
		{3.99, VulnerabilitySeverityLow},
		{0.1, VulnerabilitySeverityLow},
		{0.0, VulnerabilitySeverityInformational},
	}
	for _, tc := range cases {
		if got := SeverityFromScore(tc.score); got != tc.want {
			t.Errorf("SeverityFromScore(%v) = %q, want %q", tc.score, got, tc.want)
		}
	}
}

func TestParseCVSSVector(t *testing.T) {
	metrics, err := ParseCVSSVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if err != nil {
		t.Fatalf("ParseCVSSVector failed: %v", err)
	}
	want := CVSSMetrics{AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H"}
	if metrics != want {
		t.Errorf("parsed %+v, want %+v", metrics, want)
	}

	// The CVSS:3.1 prefix is optional; metric casing is normalized.
	metrics, err = ParseCVSSVector("av:n/ac:L/pr:N/ui:N/s:U/c:h/i:H/a:H")
	if err != nil {
		t.Fatalf("prefix-less lowercase parse failed: %v", err)
	}
	if metrics != want {
		t.Errorf("prefix-less parse = %+v, want %+v", metrics, want)
	}
}

func TestParseCVSSVectorErrors(t *testing.T) {
	cases := []string{
		"",         // empty
		"CVSS:3.1", // no metrics
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",          // missing A
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X",      // invalid value
		"CVSS:3.1/AV:N/AV:L/PR:N/UI:N/S:U/C:H/I:H/A:H",      // duplicate metric
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:Y", // unknown metric
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:Hjunk",  // malformed metric
	}
	for _, vector := range cases {
		if _, err := ParseCVSSVector(vector); err == nil {
			t.Errorf("ParseCVSSVector(%q) unexpectedly succeeded", vector)
		}
	}
}

func TestLogVulnerabilityWithStatusCVSSOverride(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "cvss_override.db")

	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	// A supplied vector is authoritative: severity "low" must be overridden
	// with the computed severity, and the computed score stored.
	err := LogVulnerabilityWithStatus("vid-cvss", "cvss-target.com", "CVSS override finding", "poc", "yes",
		VulnerabilityStatusConfirmed, VulnerabilitySeverityLow,
		VulnEvidence{CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
	if err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}

	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(vulns))
	}
	v := vulns[0]
	if v.Severity != VulnerabilitySeverityCritical {
		t.Errorf("severity = %q, want critical (computed override)", v.Severity)
	}
	if v.CVSSScore != 9.8 {
		t.Errorf("cvss_score = %v, want 9.8", v.CVSSScore)
	}
	if v.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("cvss_vector = %q, want supplied vector", v.CVSSVector)
	}

	// A vector that fails to parse never blocks persistence: the supplied
	// severity stands and no score is fabricated.
	err = LogVulnerabilityWithStatus("vid-cvss-bad", "cvss-target.com", "CVSS parse failure finding", "poc", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityHigh,
		VulnEvidence{CVSSVector: "not-a-cvss-vector"})
	if err != nil {
		t.Fatalf("LogVulnerabilityWithStatus with bad vector failed: %v", err)
	}
	vulns, err = GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	for _, v := range vulns {
		if v.VulnID != "vid-cvss-bad" {
			continue
		}
		if v.Severity != VulnerabilitySeverityHigh {
			t.Errorf("severity = %q, want high kept after parse failure", v.Severity)
		}
		if v.CVSSScore != 0 {
			t.Errorf("cvss_score = %v, want 0 after parse failure", v.CVSSScore)
		}
	}
}

func TestResolveAttackTechnique(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "attack_technique.db")

	ResetDBForTest()
	if _, err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

	kg := NewKnowledgeGraph()
	defer kg.Close()
	kg.AddTestCase(TestCase{
		VulnID:      "vid-prov",
		ToolName:    "sql_injection_testing",
		Target:      "https://prov.example.com",
		Description: "SQL injection finding",
	})

	if got := ResolveAttackTechnique(kg, "vid-prov", "prov.example.com", "SQL injection finding"); got != "T1190" {
		t.Errorf("ResolveAttackTechnique by vuln_id = %q, want T1190", got)
	}
	// A different vuln_id for the same target resolves through the finding text.
	if got := ResolveAttackTechnique(kg, "vid-other", "prov.example.com", "SQL injection finding"); got != "T1190" {
		t.Errorf("ResolveAttackTechnique by finding text = %q, want T1190", got)
	}
	// Unresolvable findings keep the empty technique.
	if got := ResolveAttackTechnique(kg, "vid-none", "other.example.com", "Unknown finding"); got != "" {
		t.Errorf("ResolveAttackTechnique for unknown finding = %q, want empty", got)
	}

	// Explicit provenance: the caller resolves the ATT&CK technique against
	// the live knowledge graph and passes it via VulnEvidence; the DB helper
	// persists exactly what it is given (no package-global hook).
	if err := LogVulnerabilityWithStatus("vid-prov", "prov.example.com", "SQL injection finding", "poc", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityHigh, VulnEvidence{
			AttackTechnique: ResolveAttackTechnique(kg, "vid-prov", "prov.example.com", "SQL injection finding"),
		}); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus failed: %v", err)
	}
	// A row logged without an explicit technique keeps attack_technique empty.
	if err := LogVulnerabilityWithStatus("vid-noevidence", "prov.example.com", "SQL injection finding", "poc", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityHigh, VulnEvidence{}); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus (no evidence) failed: %v", err)
	}
	vulns, err := GetVulnerabilities()
	if err != nil {
		t.Fatalf("GetVulnerabilities failed: %v", err)
	}
	for _, v := range vulns {
		if v.VulnID == "vid-prov" && v.AttackTechnique != "T1190" {
			t.Errorf("attack_technique = %q, want T1190 from explicit evidence", v.AttackTechnique)
		}
		if v.VulnID == "vid-noevidence" && v.AttackTechnique != "" {
			t.Errorf("attack_technique = %q, want empty without explicit evidence", v.AttackTechnique)
		}
	}
}

func TestAttackIDForTool(t *testing.T) {
	cases := map[string]string{
		"sql_injection_testing":           "T1190",
		"password_spraying":               "T1110.003",
		"port_scanning":                   "T1595.001",
		"google_dorking":                  "T1593.002",
		"cross_target_credential_testing": "T1078",
		"not_a_registered_tool":           "",
	}
	for tool, want := range cases {
		if got := executor.AttackIDForTool(tool); got != want {
			t.Errorf("executor.AttackIDForTool(%q) = %q, want %q", tool, got, want)
		}
	}
}

// TestDecisionsCatalogAttackIDs verifies every catalog entry carries a
// well-formed ATT&CK ID and that each anchor-class ID matches the plan.
func TestDecisionsCatalogAttackIDs(t *testing.T) {
	decisions, err := executor.LoadDecisions()
	if err != nil {
		t.Fatalf("LoadDecisions failed: %v", err)
	}
	if len(decisions) == 0 {
		t.Fatal("decisions catalog is empty")
	}
	attackIDPattern := regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	for _, d := range decisions {
		if !attackIDPattern.MatchString(d.AttackID) {
			t.Errorf("decision %s (%s) has malformed attack_id %q", d.Identifier, d.Technique, d.AttackID)
		}
	}

	anchors := map[string]string{
		"sql_injection_testing":            "T1190",
		"port_scanning":                    "T1595",
		"web_crawler":                      "T1594",
		"password_spraying":                "T1110",
		"response_posture_analysis":        "T1592",
		"sensitive_data_exposure_analysis": "T1552",
		"cross_target_credential_testing":  "T1078",
		"post_auth_surface_enumeration":    "T1190",
	}
	for technique, prefix := range anchors {
		found := false
		for _, d := range decisions {
			if d.Technique == technique {
				found = true
				if want := prefix; len(d.AttackID) < len(want) || d.AttackID[:len(want)] != want {
					t.Errorf("technique %s attack_id %q does not match anchor %s", technique, d.AttackID, want)
				}
			}
		}
		if !found {
			t.Errorf("anchor technique %s missing from catalog", technique)
		}
	}
}
