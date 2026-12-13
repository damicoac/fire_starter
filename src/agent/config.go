package agent

import (
	"encoding/json"
	"fmt"
	"os"
)

type Credential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Config struct {
	Target            string       `json:"target"`
	TargetDomains     []string     `json:"target_domains"`
	Provider          string       `json:"provider"`
	Model             string       `json:"model"`
	BaseURL           string       `json:"base_url"`
	// APIKey is the LLM provider API key. Empty falls back to the
	// OPENROUTER_API_KEY env var (openrouter) or unauthenticated access
	// (local).
	APIKey            string       `json:"api_key"`
	MaxIters          int          `json:"max_iters"`
	Verbose           bool         `json:"verbose"`
	EfficiencyMode    bool         `json:"efficiency_mode"`
	IPWhitelist       []string     `json:"ip_whitelist"`
	RulesOfEngagement string       `json:"rules_of_engagement"`
	Credentials       []Credential `json:"credentials"`
	// DBURI is the findings database connection string (Postgres DSN).
	// Empty is legitimate and resolves at use time via
	// FIRE_STARTER_DB_URI, DATABASE_URL, then the built-in default
	// (matrix.ResolveDBURI).
	DBURI string `json:"db_uri"`
	// TLSSkipVerify disables TLS certificate verification for scanner
	// traffic (opt-in for self-signed lab endpoints).
	TLSSkipVerify bool `json:"tls_skip_verify"`
	// OOBPublicHost is the externally reachable host[:port] of this
	// scanner for out-of-band callbacks (blind SSRF/SSTI/XXE
	// verification). Empty keeps the loopback-safe default; it must be
	// set for blind OOB testing against remote targets.
	OOBPublicHost string `json:"oob_public_host"`
	// FreshRun clears the target's persisted engagement state (phase,
	// executed tools, sitemap, findings) before the run instead of
	// resuming it. Set by the -fresh CLI flag.
	FreshRun bool `json:"fresh_run"`
	// ReportPath is where the final markdown report is written; the
	// machine-readable finding exports land in the same directory.
	// Defaults to the CWD-relative "fire_starter_report.md". Server-managed
	// scans set this to reports/<id>/report.md so concurrent scans don't
	// overwrite each other's reports.
	ReportPath string `json:"report_path"`
}

func DefaultConfig() Config {
	return Config{
		Provider:       "openrouter",
		Model:          "openai/gpt-4o",
		MaxIters:       50,
		EfficiencyMode: true,
		ReportPath:     "fire_starter_report.md",
		IPWhitelist:    make([]string, 0),
		TargetDomains:  make([]string, 0),
		Credentials:    make([]Credential, 0),
	}
}

// NormalizeConfig fills unset agent config fields with the same defaults
// LoadConfig applies after parsing a config file (max iterations, empty
// non-nil allow-lists and credentials, provider, model, report path), without
// reading any file. Configs built outside LoadConfig — e.g. by the server's
// scan API — share this exact default set.
func NormalizeConfig(cfg Config) Config {
	if cfg.MaxIters <= 0 {
		cfg.MaxIters = 50
	}
	if cfg.IPWhitelist == nil {
		cfg.IPWhitelist = make([]string, 0)
	}
	if cfg.TargetDomains == nil {
		cfg.TargetDomains = make([]string, 0)
	}
	if cfg.Credentials == nil {
		cfg.Credentials = make([]Credential, 0)
	}
	if cfg.Provider == "" {
		cfg.Provider = "openrouter"
	}
	if cfg.Model == "" {
		cfg.Model = "openai/gpt-4o"
	}
	if cfg.ReportPath == "" {
		cfg.ReportPath = "fire_starter_report.md"
	}
	return cfg
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, nil
	}

	bytes, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config file: %w", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(bytes, &raw); err != nil {
		return cfg, fmt.Errorf("parse config file: %w", err)
	}

	if err := json.Unmarshal(bytes, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config file: %w", err)
	}

	if _, hasMaxIters := raw["max_iters"]; !hasMaxIters {
		if legacyMaxIters, hasLegacyMaxIters := raw["max_iterations"]; hasLegacyMaxIters {
			var v int
			if err := json.Unmarshal(legacyMaxIters, &v); err == nil {
				cfg.MaxIters = v
			}
		}
	}

	return NormalizeConfig(cfg), nil
}
