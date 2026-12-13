package api

import (
	"encoding/json"
	"reflect"
	"testing"

	"fire_starter/src/agent"
)

// fullyPopulatedConfig builds an agent.Config exercising EVERY field, so
// the drift alarm below fails when anyone adds a field to agent.Config
// without mirroring it in ScanConfig. Extend this fixture in lockstep with
// src/agent/config.go.
func fullyPopulatedConfig() agent.Config {
	return agent.Config{
		Target:            "http://target.example",
		TargetDomains:     []string{"target.example", "api.target.example"},
		Provider:          "openrouter",
		Model:             "openai/gpt-4o",
		BaseURL:           "https://llm.example/v1",
		APIKey:            "sk-or-v1-configkey",
		MaxIters:          42,
		Verbose:           true,
		EfficiencyMode:    true,
		IPWhitelist:       []string{"10.0.0.5", "192.168.1.1"},
		RulesOfEngagement: "no destructive testing",
		Credentials: []agent.Credential{
			{Username: "alice", Password: "pw1"},
			{Username: "bob", Password: "pw2"},
		},
		DBURI:         "postgres://scanner:s3cr3t@127.0.0.1:5433/engagement?sslmode=disable",
		TLSSkipVerify: true,
		OOBPublicHost: "oob.example:8443",
		FreshRun:      true,
		ReportPath:    "/tmp/engagement-report.md",
	}
}

// TestScanConfigJSONParity is the drift alarm: the wire form of every
// agent.Config field must marshal byte-identically to the agent's own
// marshaling, so POST /api/v1/scans bodies and agent config files stay the
// same JSON. Adding a field to agent.Config without mirroring it here
// (field name, type, json tag) fails this test.
func TestScanConfigJSONParity(t *testing.T) {
	cfg := fullyPopulatedConfig()

	viaDTO, err := json.Marshal(FromAgent(cfg))
	if err != nil {
		t.Fatalf("marshal FromAgent: %v", err)
	}
	direct, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal agent.Config: %v", err)
	}
	if string(viaDTO) != string(direct) {
		t.Fatalf("wire drift: FromAgent(cfg) = %s, want %s", viaDTO, direct)
	}
}

func TestScanConfigRoundTrip(t *testing.T) {
	cfg := fullyPopulatedConfig()

	back, err := FromAgent(cfg).ToAgent()
	if err != nil {
		t.Fatalf("ToAgent: %v", err)
	}
	if !reflect.DeepEqual(back, cfg) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", back, cfg)
	}
}

// TestDefaultScanConfigMatchesAgentDefaults pins the seeded defaults: the
// scan-create decode path starts from these, so absent request fields must
// keep LoadConfig semantics (efficiency_mode true, 50 iters, ...).
func TestDefaultScanConfigMatchesAgentDefaults(t *testing.T) {
	want, err := json.Marshal(agent.DefaultConfig())
	if err != nil {
		t.Fatalf("marshal defaults: %v", err)
	}
	got, err := json.Marshal(DefaultScanConfig())
	if err != nil {
		t.Fatalf("marshal default scan config: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("default drift: DefaultScanConfig() = %s, want %s", got, want)
	}
}
