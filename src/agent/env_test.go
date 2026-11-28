package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"fire_starter/src/matrix"
)

// TestLogHelperVulnerabilityCVSSVectorOverride pins the helper-mode optional
// cvss_vector argument: the supplied vector is persisted and the deterministic
// CVSS severity replaces the free-text severity at persistence time.
func TestLogHelperVulnerabilityCVSSVectorOverride(t *testing.T) {
	matrix.ResetDBForTest()
	if _, err := matrix.InitDB(filepath.Join(t.TempDir(), "fire_starter.db")); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}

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
	if got := logHelperVulnerability(env, vulnID, args); strings.Contains(got, "TOOL_ERROR") {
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
