package api

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// kgFixtureShape mirrors matrix.KnowledgeGraph.ToJSONWithoutTestCases
// output (KGWrapper with targets/vulnerability_records plus the fields this
// DTO deliberately ignores: base_domain, session_cookies, context, ...).
const kgFixtureShape = `{
  "base_domain": "example.com",
  "target_domains": ["example.com"],
  "config_target": "http://app.example.com",
  "targets": {
    "app.example.com": {
      "value": "app.example.com",
      "type": "url",
      "score": 5,
      "current_phase": "reconnaissance",
      "executed_tools": ["http_probe"],
      "open_ports": [80, 443],
      "tokens": ["sess-abc"],
      "vulnerabilities": ["SQL injection in /login"],
      "credentials": [{"username": "admin", "password": "hunter2"}],
      "site_map": {"host": "app.example.com", "root": {"path": "/", "children": {"login": {"path": "login"}}}}
    }
  },
  "vulnerability_records": [
    {"TargetDomain": "app.example.com", "Finding": "SQL injection in /login", "Status": "confirmed", "Severity": "high",
     "VulnID": "VULN-007", "TestCode": "sqli-login-probe", "Exploitable": "yes",
     "PoCResponse": "HTTP/1.1 200 OK\n\nwelcome admin", "PoCStatus": 200,
     "CVSSVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSSScore": 9.8,
     "AttackTechnique": "T1190", "DateTime": "2026-12-01T10:00:00Z"}
  ],
  "session_cookies": {"sess": [{"name": "sessionid", "value": "abc"}]},
  "context": {}
}`

func TestParseKGSnapshotTypedFields(t *testing.T) {
	snap, err := ParseKGSnapshot([]byte(kgFixtureShape))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if snap.V != 1 {
		t.Fatalf("version = %d, want 1 (stamped when absent)", snap.V)
	}
	tg, ok := snap.Targets["app.example.com"]
	if !ok {
		t.Fatalf("missing target app.example.com: %+v", snap.Targets)
	}
	if tg.Value != "app.example.com" || tg.Type != "url" || tg.Score != 5 || tg.CurrentPhase != "reconnaissance" {
		t.Fatalf("scalar fields drifted: %+v", tg)
	}
	if len(tg.OpenPorts) != 2 || tg.OpenPorts[0] != 80 || tg.OpenPorts[1] != 443 {
		t.Fatalf("open_ports = %v, want [80 443]", tg.OpenPorts)
	}
	if len(tg.Tokens) != 1 || tg.Tokens[0] != "sess-abc" {
		t.Fatalf("tokens = %v", tg.Tokens)
	}
	if len(tg.Vulnerabilities) != 1 || tg.Vulnerabilities[0] != "SQL injection in /login" {
		t.Fatalf("vulnerabilities = %v", tg.Vulnerabilities)
	}
	if len(tg.Credentials) != 1 || tg.Credentials[0].Username != "admin" || tg.Credentials[0].Password != "hunter2" {
		t.Fatalf("credentials = %+v", tg.Credentials)
	}
	if !strings.Contains(string(tg.SiteMap), `"children"`) || !strings.Contains(string(tg.SiteMap), `"login"`) {
		t.Fatalf("site_map passthrough lost content: %s", tg.SiteMap)
	}

	if len(snap.VulnerabilityRecords) != 1 {
		t.Fatalf("vulnerability_records = %+v", snap.VulnerabilityRecords)
	}
	v := snap.VulnerabilityRecords[0]
	if v.TargetDomain != "app.example.com" || v.Finding != "SQL injection in /login" || v.Status != "confirmed" || v.Severity != "high" {
		t.Fatalf("vulnerability record drifted: %+v", v)
	}
	if v.VulnID != "VULN-007" {
		t.Fatalf("VulnID = %q", v.VulnID)
	}
	if v.TestCode != "sqli-login-probe" {
		t.Fatalf("TestCode = %q", v.TestCode)
	}
	if v.Exploitable != "yes" {
		t.Fatalf("Exploitable = %q", v.Exploitable)
	}
	if !strings.HasPrefix(v.PoCResponse, "HTTP/1.1 200 OK") || !strings.Contains(v.PoCResponse, "welcome admin") {
		t.Fatalf("PoCResponse = %q", v.PoCResponse)
	}
	if v.PoCStatus != 200 {
		t.Fatalf("PoCStatus = %d", v.PoCStatus)
	}
	if v.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" || v.CVSSScore != 9.8 {
		t.Fatalf("CVSS = %q / %v", v.CVSSVector, v.CVSSScore)
	}
	if v.AttackTechnique != "T1190" {
		t.Fatalf("AttackTechnique = %q", v.AttackTechnique)
	}
	if !v.DateTime.Equal(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("DateTime = %v", v.DateTime)
	}
}

func TestKGSnapshotMarshalStampsVersion(t *testing.T) {
	snap, err := ParseKGSnapshot([]byte(kgFixtureShape))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := snap.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(out), `"v":1`) {
		t.Fatalf("emission missing \"v\":1: %s", out)
	}
	if !strings.Contains(string(out), `"vulnerability_records"`) || !strings.Contains(string(out), `"targets"`) {
		t.Fatalf("emission lost payload fields: %s", out)
	}

	// Round trip is stable.
	again, err := ParseKGSnapshot(out)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	reout, err := again.Marshal()
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	if string(reout) != string(out) {
		t.Fatalf("re-marshal drifted:\n got %s\nwant %s", reout, out)
	}
}

func TestKGSnapshotMarshalDefaultsVersion(t *testing.T) {
	// A zero-valued snapshot still emits a version field.
	out, err := KGSnapshot{}.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(out), `"v":1`) {
		t.Fatalf("zero snapshot missing version: %s", out)
	}
}

// TestParseKGSnapshotErrors pins the decoder's failure modes: malformed
// JSON and type mismatches surface as errors, never panics.
func TestParseKGSnapshotErrors(t *testing.T) {
	for name, raw := range map[string]string{
		"truncated json": "{",
		"version type":   `{"v":"x"}`,
		"not an object":  `42`,
		"garbage":        "not json at all",
		"unclosed array": `{"targets":[`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKGSnapshot([]byte(raw))
			if err == nil {
				t.Fatalf("ParseKGSnapshot(%q) succeeded, want error", raw)
			}
		})
	}
}

// TestKGSnapshotRoundTrip proves marshal→parse is lossless for a fully
// seeded snapshot, that a version >= 1 survives verbatim, and that a
// "null" payload decodes error-free with the version stamped to 1.
func TestKGSnapshotRoundTrip(t *testing.T) {
	seed := KGSnapshot{
		V: 3,
		Targets: map[string]KGTargetDTO{
			"app.example.com": {
				Value:           "app.example.com",
				Type:            "url",
				Score:           5,
				CurrentPhase:    "reconnaissance",
				OpenPorts:       []int{443},
				Tokens:          []string{"sess-1"},
				Vulnerabilities: []string{"XSS in /search"},
				SiteMap:         json.RawMessage(`{"name":"root","children":[{"name":"/search"}]}`),
			},
		},
		VulnerabilityRecords: []KGVulnerabilityDTO{{
			TargetDomain: "app.example.com",
			Finding:      "XSS in /search",
			Status:       "suspected",
			Severity:     "medium",
			VulnID:       "VULN-009",
			Exploitable:  "no",
			PoCStatus:    404,
			CVSSScore:    5.4,
			DateTime:     time.Date(2026, 12, 20, 8, 30, 0, 0, time.UTC),
		}},
	}
	wire, err := seed.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(wire), `"v":3`) {
		t.Fatalf("version >= 1 must be preserved verbatim, got %s", wire)
	}
	back, err := ParseKGSnapshot(wire)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !reflect.DeepEqual(back, seed) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", back, seed)
	}

	empty, err := ParseKGSnapshot([]byte("null"))
	if err != nil {
		t.Fatalf("parse null: %v", err)
	}
	if empty.V != 1 {
		t.Fatalf("null snapshot version = %d, want 1 (stamped)", empty.V)
	}
	if len(empty.Targets) != 0 || len(empty.VulnerabilityRecords) != 0 {
		t.Fatalf("null snapshot carried payload: %+v", empty)
	}
}
