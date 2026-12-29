package api

import (
	"encoding/json"
	"reflect"
	"strings"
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

	// Zero-value configs pin FromAgent's slice normalization: Credentials
	// is always a non-nil empty slice (marshals []); the raw pass-through
	// slices (target_domains, ip_whitelist) stay nil in both forms.
	t.Run("zero value normalization", func(t *testing.T) {
		zero := agent.Config{}
		cfg := FromAgent(zero)
		if cfg.Credentials == nil || len(cfg.Credentials) != 0 {
			t.Fatalf("Credentials = %#v, want non-nil empty", cfg.Credentials)
		}
		if cfg.TargetDomains != nil || cfg.IPWhitelist != nil {
			t.Fatalf("pass-through slices must stay nil, got %#v / %#v", cfg.TargetDomains, cfg.IPWhitelist)
		}
		viaDTO, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal FromAgent: %v", err)
		}
		if !strings.Contains(string(viaDTO), `"credentials":[]`) {
			t.Fatalf("zero config credentials = %s, want normalized []", viaDTO)
		}
		// Byte parity intentionally does not hold for the zero value: the
		// DTO normalizes credentials to [] while agent.Config{} marshals
		// null. Pin the divergence — documented normalization, not drift.
		direct, err := json.Marshal(zero)
		if err != nil {
			t.Fatalf("marshal agent.Config: %v", err)
		}
		if !strings.Contains(string(direct), `"credentials":null`) {
			t.Fatalf("zero agent.Config credentials = %s, want null (pre-normalization)", direct)
		}
		// Semantic round trip: ToAgent(FromAgent(zero)) equals the zero
		// config except for the normalized Credentials slice.
		if back := cfg.ToAgent(); !reflect.DeepEqual(back, agent.Config{Credentials: []agent.Credential{}}) {
			t.Fatalf("zero round trip = %+v, want zero config with empty credentials", back)
		}
	})
}

// TestScanStatusTerminalUnknown pins Terminal's fail-closed default:
// unknown, empty, and near-miss statuses never count as terminal.
func TestScanStatusTerminalUnknown(t *testing.T) {
	for _, s := range []ScanStatus{"weird", "", "running ", "finish", "errored"} {
		if s.Terminal() {
			t.Fatalf("%q must not be terminal", s)
		}
	}
}

func TestScanConfigRoundTrip(t *testing.T) {
	cfg := fullyPopulatedConfig()

	back := FromAgent(cfg).ToAgent()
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
