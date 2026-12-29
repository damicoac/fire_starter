// Package api holds the wire types shared by the REST server (src/server),
// the worker-subprocess protocol, and the embedded Web UI (src/web). API
// clients consume these types over HTTP: no Go UI client imports src/agent.
package api

import (
	"encoding/json"
	"time"

	"fire_starter/src/agent"
)

// Credential is the wire form of a credential pair in scan configs. It is
// deliberately a distinct struct (not an alias) so the wire contract lives
// here and cannot drift silently: api_test.go's drift alarm fails when
// agent.Credential grows or changes a field without mirroring it.
type Credential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// ScanConfig is the JSON body of POST /api/v1/scans: exactly the agent's
// config fields, mirrored field-for-field with identical names and json
// tags. It is deliberately a distinct struct (not an alias of
// agent.Config) so clients (the Web UI form) can build configs without
// importing src/agent; FromAgent/ToAgent shuttle between the two, and the
// drift-alarm test fails the build when someone adds an agent.Config
// field without mirroring it here.
type ScanConfig struct {
	Target            string       `json:"target"`
	TargetDomains     []string     `json:"target_domains"`
	Provider          string       `json:"provider"`
	Model             string       `json:"model"`
	BaseURL           string       `json:"base_url"`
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

// FromAgent copies an agent config into its wire form. Field-for-field;
// never reorder or rename without updating ScanConfig's tags in lockstep.
func FromAgent(cfg agent.Config) ScanConfig {
	creds := make([]Credential, 0, len(cfg.Credentials))
	for _, c := range cfg.Credentials {
		creds = append(creds, Credential{Username: c.Username, Password: c.Password})
	}
	return ScanConfig{
		Target:            cfg.Target,
		TargetDomains:     cfg.TargetDomains,
		Provider:          cfg.Provider,
		Model:             cfg.Model,
		BaseURL:           cfg.BaseURL,
		APIKey:            cfg.APIKey,
		MaxIters:          cfg.MaxIters,
		Verbose:           cfg.Verbose,
		EfficiencyMode:    cfg.EfficiencyMode,
		IPWhitelist:       cfg.IPWhitelist,
		RulesOfEngagement: cfg.RulesOfEngagement,
		Credentials:       creds,
		DBURI:             cfg.DBURI,
		TLSSkipVerify:     cfg.TLSSkipVerify,
		OOBPublicHost:     cfg.OOBPublicHost,
		FreshRun:          cfg.FreshRun,
		ReportPath:        cfg.ReportPath,
	}
}

// ToAgent maps the wire form back into an agent config. The mapping is total
// and always succeeds.
func (c ScanConfig) ToAgent() agent.Config {
	creds := make([]agent.Credential, 0, len(c.Credentials))
	for _, cred := range c.Credentials {
		creds = append(creds, agent.Credential{Username: cred.Username, Password: cred.Password})
	}
	return agent.Config{
		Target:            c.Target,
		TargetDomains:     c.TargetDomains,
		Provider:          c.Provider,
		Model:             c.Model,
		BaseURL:           c.BaseURL,
		APIKey:            c.APIKey,
		MaxIters:          c.MaxIters,
		Verbose:           c.Verbose,
		EfficiencyMode:    c.EfficiencyMode,
		IPWhitelist:       c.IPWhitelist,
		RulesOfEngagement: c.RulesOfEngagement,
		Credentials:       creds,
		DBURI:             c.DBURI,
		TLSSkipVerify:     c.TLSSkipVerify,
		OOBPublicHost:     c.OOBPublicHost,
		FreshRun:          c.FreshRun,
		ReportPath:        c.ReportPath,
	}
}

// DefaultScanConfig returns the agent's default configuration in wire form
// (built via FromAgent so the two default sets cannot diverge), used to
// prefill the Web UI's scan form and to seed POST /api/v1/scans decoding.
func DefaultScanConfig() ScanConfig { return FromAgent(agent.DefaultConfig()) }

// LogCategory classifies a log line for display and filtering.
type LogCategory string

const (
	LogCategoryGeneral LogCategory = "general"
	LogCategoryTools   LogCategory = "tools"
	LogCategoryChat    LogCategory = "chat"
	LogCategoryErrors  LogCategory = "errors"
)

// LogEntry is one classified log line, as carried by the worker protocol
// and the SSE log events.
type LogEntry struct {
	Category LogCategory `json:"category"`
	Text     string      `json:"text"`
}

// EventType is the "type" discriminator of WorkerEvent lines and the SSE
// event name.
type EventType string

const (
	EventLog      EventType = "log"
	EventKG       EventType = "kg"
	EventFinished EventType = "finished"
	EventError    EventType = "error"
	EventStopped  EventType = "stopped"
)

// WorkerEvent is one line of the worker-subprocess protocol: the worker
// emits one JSON object per line on stdout, the server relays it to SSE
// subscribers (log/kg verbatim; finished/error/stopped as emitted).
type WorkerEvent struct {
	Type   EventType       `json:"type"`
	Entry  LogEntry        `json:"entry,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
	Report string          `json:"report,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// ScanStatus is the lifecycle state of a scan in the registry.
type ScanStatus string

const (
	StatusRunning  ScanStatus = "running"
	StatusFinished ScanStatus = "finished"
	StatusError    ScanStatus = "error"
	StatusStopped  ScanStatus = "stopped"
)

// Terminal reports whether the scan has reached a final state.
func (s ScanStatus) Terminal() bool {
	return s == StatusFinished || s == StatusError || s == StatusStopped
}

// ScanSummary is the registry row returned by the scans endpoints.
type ScanSummary struct {
	ID          string     `json:"id"`
	Target      string     `json:"target"`
	Provider    string     `json:"provider"`
	Model       string     `json:"model"`
	Status      ScanStatus `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Error       string     `json:"error,omitempty"`
	ReportReady bool       `json:"report_ready"`
	Result      string     `json:"result,omitempty"`
}

// Finding is the store-backed vulnerability record for GET /api/v1/findings.
// Unlike KGVulnerabilityDTO (PascalCase keys, frozen because it mirrors the
// SSE kg bytes) this is snake_case: it is a new REST contract, not a mirror
// of an existing wire shape. The server maps matrix.VulnInfo into it (the
// internal ID row key is dropped); openapi_test.go's drift alarm fails when
// either side changes a key without the other following.
type Finding struct {
	VulnID          string    `json:"vuln_id"`
	TargetDomain    string    `json:"target_domain"`
	Finding         string    `json:"finding"`
	Status          string    `json:"status"`
	Severity        string    `json:"severity"`
	TestCode        string    `json:"test_code"`
	Exploitable     string    `json:"exploitable"`
	PoCStatus       int       `json:"poc_status"`
	PoCResponse     string    `json:"poc_response"`
	CVSSVector      string    `json:"cvss_vector"`
	CVSSScore       float64   `json:"cvss_score"`
	AttackTechnique string    `json:"attack_technique"`
	DateTime        time.Time `json:"date_time"`
}

// TargetState is one persisted per-target engagement row served by
// GET /api/v1/targets. PortServices is keyed by the decimal port number in
// string form (JSON object keys are strings); SitemapNodes carries only the
// site-map node count — the raw tree stays on the sitemap endpoint.
type TargetState struct {
	Target             string            `json:"target"`
	Type               string            `json:"type"`
	CurrentPhase       string            `json:"current_phase"`
	Score              int               `json:"score"`
	OpenPorts          []int             `json:"open_ports,omitempty"`
	Tokens             []string          `json:"tokens,omitempty"`
	Credentials        []Credential      `json:"credentials,omitempty"`
	PortServices       map[string]string `json:"port_services,omitempty"` // port number (string) -> service
	SitemapNodes       int               `json:"sitemap_nodes"`
	ExecutedToolsCount int               `json:"executed_tools_count"`
	ExecutedTechniques []string          `json:"executed_techniques,omitempty"`
}

// ModuleInfo is one catalog entry of GET /api/v1/modules: the metadata of a
// decision technique executable via POST /api/v1/modules/{name}/execute.
// InputSchema is the module's own JSON schema (a plain top-level object).
type ModuleInfo struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Identifier  string         `json:"identifier"`
	Technique   string         `json:"technique"`
	Phase       string         `json:"phase,omitempty"`
	AttackID    string         `json:"attack_id,omitempty"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

// SteeringMessage is one operator steering row: the POST body record of
// /api/v1/scans/{id}/steer and one row of the GET listing. Reads are
// cursor-based and never consume, so a restarted worker re-reads the scan's
// full steering history — guidance holds for the whole scan.
type SteeringMessage struct {
	ID        int64  `json:"id"`
	ScanID    string `json:"scan_id"`
	Message   string `json:"message"`
	CreatedAt string `json:"created_at"`
}

// ModuleJob is one asynchronous module execution (POST /api/v1/module-jobs,
// GET /api/v1/module-jobs/{job_id}). Jobs are in-memory like the log ring:
// after a server restart a job is unknown (404). Status is
// running|success|error|cancelled; a running job's Error/Result/FinishedAt
// are absent.
type ModuleJob struct {
	JobID       string     `json:"job_id"`
	Module      string     `json:"module"`
	Status      string     `json:"status"`
	SubmittedAt time.Time  `json:"submitted_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Result      string     `json:"result,omitempty"`
	Error       string     `json:"error,omitempty"`
	Logs        []string   `json:"logs"`
}

// ServerInfo is the runtime posture served by GET /api/v1/server/info.
// Version is the Go build info of the running binary (not the OpenAPI
// document version, which is a separate fixed contract field).
type ServerInfo struct {
	Version     string `json:"version"`
	Backend     string `json:"backend"`
	MaxScans    int    `json:"max_scans"`
	ActiveScans int    `json:"active_scans"`
}
