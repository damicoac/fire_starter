package tui

import (
	"path/filepath"
	"strings"
	"testing"

	"fire_starter/src/api"
	"fire_starter/src/matrix"
)

// TestParseKGFromRealWorkerEmission is the KG wire drift alarm: it builds a
// REAL matrix.KnowledgeGraph (with a target, tokens, credentials, ports, a
// site map and a confirmed finding row in a temp DB), emits
// ToJSONWithoutTestCases exactly as worker.go's onKG does, runs the worker
// parse→re-marshal path (version stamp), and finally parseKG. Bumping a
// matrix json tag without following it in api.KGSnapshot breaks this test.
func TestParseKGFromRealWorkerEmission(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kg_drift.db")
	if _, err := matrix.InitDB(dbPath); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() { _ = matrix.CloseDB() })

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()

	kg.AddToken("app.example.com", "sess", "tok-123")
	kg.AddCredential("app.example.com", "admin", "hunter2")
	kg.MutateTarget("app.example.com", func(tr *matrix.Target) {
		tr.Score = 5
		tr.OpenPorts = []int{80, 443}
		tr.SiteMap = matrix.NewSiteMap("app.example.com")
		if err := tr.SiteMap.AddURL("http://app.example.com/login", "GET", 200, "text/html", nil); err != nil {
			t.Fatalf("add url: %v", err)
		}
	})
	if err := matrix.LogVulnerabilityWithStatus(
		"VULN-1", "app.example.com", "SQL injection in /login", "payload", "yes",
		matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityHigh, matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("log vulnerability: %v", err)
	}

	// Worker path: ToJSONWithoutTestCases → ParseKGSnapshot → Marshal.
	raw, err := kg.ToJSONWithoutTestCases("")
	if err != nil {
		t.Fatalf("kg snapshot: %v", err)
	}
	snap, err := api.ParseKGSnapshot(raw)
	if err != nil {
		t.Fatalf("worker parse: %v", err)
	}
	out, err := snap.Marshal()
	if err != nil {
		t.Fatalf("worker marshal: %v", err)
	}
	if !strings.Contains(string(out), `"v":1`) {
		t.Fatalf("worker emission missing version stamp: %s", out)
	}

	// TUI path: parseKG on the versioned bytes.
	targets := parseKG(out, nil)
	if len(targets) != 1 {
		t.Fatalf("targets = %d, want 1: %+v", len(targets), targets)
	}
	tg := targets[0]
	if tg.Value != "app.example.com" || tg.Score != 5 || tg.OpenPorts == nil || len(tg.OpenPorts) != 2 {
		t.Fatalf("target fields drifted: %+v", tg)
	}
	if len(tg.Tokens) != 1 || tg.Tokens[0] != "tok-123" {
		t.Fatalf("tokens drifted: %v", tg.Tokens)
	}
	if len(tg.Credentials) != 1 || tg.Credentials[0].Username != "admin" || tg.Credentials[0].Password != "hunter2" {
		t.Fatalf("credentials drifted: %+v", tg.Credentials)
	}
	if tg.SiteMap == nil {
		t.Fatal("site map passthrough lost the sitemap")
	}
	found := false
	for _, child := range tg.SiteMap.Root.SortedChildren() {
		if child.Path == "login" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("site map lost /login")
	}

	if len(tg.VulnerabilityDetails) != 1 {
		t.Fatalf("vulnerability records drifted: %+v", tg.VulnerabilityDetails)
	}
	v := tg.VulnerabilityDetails[0]
	if v.Finding != "SQL injection in /login" || v.Status != "confirmed" || v.Severity != "high" {
		t.Fatalf("vulnerability fields drifted: %+v", v)
	}
}

// TestParseKGRejectsGarbageKeepsExisting pins the decode-error fallback:
// malformed kg data keeps the existing target list.
func TestParseKGRejectsGarbageKeepsExisting(t *testing.T) {
	existing := []KGTarget{{Value: "keep.example.com", Score: 3}}
	got := parseKG([]byte(`{not json`), existing)
	if len(got) != 1 || got[0].Value != "keep.example.com" {
		t.Fatalf("garbage payload clobbered existing targets: %+v", got)
	}
}
