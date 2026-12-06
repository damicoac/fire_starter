package matrix

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"github.com/lib/pq"

	"fire_starter/src/executor"
)

var (
	dbInstance *sql.DB
	dbDSNUsed  string
	dbMu       sync.RWMutex
)

// currentSchemaVersion is the highest schema version produced by dbMigrations.
// The Postgres port consolidated the historical SQLite migrations v1–v8 into
// one idempotent baseline: fresh databases only (no SQLite→Postgres importer
// exists), so a single CREATE ... IF NOT EXISTS pass replaces the old chain.
const currentSchemaVersion = 1

// schemaAdvisoryLockKey is the fixed transaction-scoped advisory-lock key
// serializing concurrent migration runs against the same database. The value
// is "fschema" as ASCII (0x66='f' 0x73='s' 0x63='c' 0x68='h' 0x65='e'
// 0x6d='m' 0x61='a'), mirroring wintermute's "wmschema" pattern.
const schemaAdvisoryLockKey int64 = 0x66736368656D61 // "fschema"

// schemaQuerier is satisfied by both *sql.DB and *sql.Tx, letting schema
// helpers run either directly or inside a migration transaction.
type schemaQuerier interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
}

// dbMigrations maps a schema version to the migration that upgrades a database
// to that version. Each migration runs in its own transaction; the runner
// records the version in schema_version within the same transaction.
var dbMigrations = map[int]func(tx *sql.Tx) error{
	1: migrateV1Baseline,
}

// migrateV1Baseline creates the complete post-v8 schema idempotently: the
// five tables with all columns the historical SQLite migrations accumulated,
// plus the three vuln indexes. Safe to re-run on any database.
func migrateV1Baseline(tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS schema_version (
			version INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS execution_log (
			id BIGSERIAL PRIMARY KEY,
			date_time TIMESTAMPTZ DEFAULT now(),
			target_domain TEXT NOT NULL,
			json_output TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS target_state (
			target_domain TEXT PRIMARY KEY,
			type TEXT NOT NULL,
			current_phase TEXT NOT NULL,
			score INTEGER NOT NULL DEFAULT 0,
			open_ports TEXT NOT NULL DEFAULT '',
			tokens TEXT NOT NULL DEFAULT '',
			executed_tools TEXT NOT NULL DEFAULT '[]',
			credentials TEXT NOT NULL DEFAULT '[]',
			port_services TEXT NOT NULL DEFAULT '{}',
			site_map TEXT NOT NULL DEFAULT '',
			last_updated TIMESTAMPTZ DEFAULT now()
		);`,
		`CREATE TABLE IF NOT EXISTS executed_payloads (
			payload_hash TEXT PRIMARY KEY,
			tool_name TEXT NOT NULL,
			target TEXT NOT NULL,
			executed_at TIMESTAMPTZ DEFAULT now()
		);`,
		`CREATE TABLE IF NOT EXISTS vuln (
			id BIGSERIAL PRIMARY KEY,
			vuln_id TEXT UNIQUE,
			date_time TIMESTAMPTZ DEFAULT now(),
			target_domain TEXT NOT NULL,
			finding TEXT NOT NULL,
			test_code TEXT NOT NULL,
			exploitable TEXT NOT NULL DEFAULT 'no',
			status TEXT NOT NULL DEFAULT 'candidate',
			severity TEXT NOT NULL DEFAULT 'unknown',
			poc_response TEXT NOT NULL DEFAULT '',
			poc_status INTEGER NOT NULL DEFAULT 0,
			cvss_vector TEXT NOT NULL DEFAULT '',
			cvss_score DOUBLE PRECISION NOT NULL DEFAULT 0,
			attack_technique TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_id ON vuln(vuln_id);`,
		`CREATE INDEX IF NOT EXISTS idx_vuln_target ON vuln(target_domain);`,
		`CREATE INDEX IF NOT EXISTS idx_vuln_status ON vuln(status);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// InitDB initializes the PostgreSQL connection and applies pending schema
// migrations. An empty dsn resolves through the standard chain
// (FIRE_STARTER_DB_URI > DATABASE_URL > DefaultDBURI). Calling it again with
// the same resolved DSN returns the existing connection; calling it with a
// different DSN after initialization is an error.
func InitDB(dsn string) (*sql.DB, error) {
	dbMu.Lock()
	defer dbMu.Unlock()

	if dsn == "" {
		dsn = ResolveDBURI()
	}
	if dsn == "" {
		return nil, fmt.Errorf("%w: no database URI resolved (set FIRE_STARTER_DB_URI or DATABASE_URL)", ErrDBNotInitialized)
	}

	// Normalize before the equality guard so identical caller input always
	// compares identical after connect_timeout injection.
	dsn = EnsureConnectTimeout(dsn)

	if dbInstance != nil {
		if dbDSNUsed != dsn {
			return nil, fmt.Errorf("database already initialized at %s; refusing to re-initialize with %s", RedactDSN(dbDSNUsed), RedactDSN(dsn))
		}
		return dbInstance, nil
	}

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database %s: %w", RedactDSN(dsn), err)
	}

	// 10 conns/instance keeps ~8 concurrent instances under Postgres' default
	// max_connections=100 with headroom for admin/reserved slots.
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)

	// Fail fast on an unreachable database instead of discovering it lazily
	// during the first write. connect_timeout bounds the dial; this ping
	// bounds auth+TLS on top of it.
	pingCtx, cancelPing := context.WithTimeout(context.Background(), 10*time.Second)
	pingErr := db.PingContext(pingCtx)
	cancelPing()
	if pingErr != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping database %s: %w", RedactDSN(dsn), pingErr)
	}

	if err := runMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	dbInstance = db
	dbDSNUsed = dsn
	return dbInstance, nil
}

// Ping verifies the configured database is reachable without touching the
// singleton: one-off open + ping + close. An empty dsn resolves through the
// standard chain. Used at startup before the server binds. The returned error
// carries the redacted DSN, never the credentials.
func Ping(ctx context.Context, dsn string) error {
	if dsn == "" {
		dsn = ResolveDBURI()
	}
	if dsn == "" {
		return fmt.Errorf("%w: no database URI resolved", ErrDBNotInitialized)
	}
	dsn = EnsureConnectTimeout(dsn)

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return fmt.Errorf("failed to open database %s: %w", RedactDSN(dsn), err)
	}
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("failed to ping database %s: %w", RedactDSN(dsn), err)
	}
	return nil
}

// isTransientPostgresError reports whether an error is worth retrying:
// lib/pq SQLSTATE classes 08 (connection exception), 40 (transaction
// rollback incl. deadlock), 53 (insufficient resources), 55 (object not in
// prerequisite state incl. lock_not_available), and 57014 (query_canceled).
// Non-pq errors are driver/network level and retried too.
func isTransientPostgresError(err error) bool {
	if err == nil {
		return false
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch {
		case strings.HasPrefix(string(pqErr.Code), "08"),
			strings.HasPrefix(string(pqErr.Code), "40"),
			strings.HasPrefix(string(pqErr.Code), "53"),
			strings.HasPrefix(string(pqErr.Code), "55"),
			pqErr.Code == "57014":
			return true
		}
		return false
	}
	// Non-pq errors are driver/network level; retry.
	return true
}

// execWithRetry runs fn up to three times, retrying only transient Postgres
// errors (see isTransientPostgresError). Backs off 50ms then 100ms, capped at
// 500ms; the callers are the single-writer agent loop, so blocking sleeps are
// safe and give the server time to recover. Exhaustion returns the last error.
func execWithRetry(fn func() error) error {
	backoff := 50 * time.Millisecond
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		err = fn()
		if !isTransientPostgresError(err) {
			return err
		}
		if attempt < 3 {
			time.Sleep(backoff)
			backoff *= 2
			if backoff > 500*time.Millisecond {
				backoff = 500 * time.Millisecond
			}
		}
	}
	return err
}

// runMigrations creates the schema_version bookkeeping table (if needed) and
// applies every pending migration from dbMigrations, each in its own
// transaction with the resulting version recorded transactionally. A
// transaction-scoped advisory lock is held for the whole run so concurrent
// initializations (same process or separate processes) cannot race on the
// catalog. The lock transaction stays open on its own pooled connection —
// the per-migration transactions need a second connection, so the pool must
// allow more than one.
func runMigrations(db *sql.DB) error {
	lockTx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin schema lock transaction: %w", err)
	}
	if _, err := lockTx.Exec("SELECT pg_advisory_xact_lock($1)", schemaAdvisoryLockKey); err != nil {
		_ = lockTx.Rollback()
		return fmt.Errorf("failed to acquire schema advisory lock: %w", err)
	}

	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);`); err != nil {
		_ = lockTx.Rollback()
		return fmt.Errorf("failed to create schema_version table: %w", err)
	}

	var current int
	if err := db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&current); err != nil {
		_ = lockTx.Rollback()
		return fmt.Errorf("failed to read schema version: %w", err)
	}

	for v := current + 1; v <= currentSchemaVersion; v++ {
		migrate, ok := dbMigrations[v]
		if !ok {
			_ = lockTx.Rollback()
			return fmt.Errorf("missing migration for schema version %d", v)
		}
		tx, err := db.Begin()
		if err != nil {
			_ = lockTx.Rollback()
			return fmt.Errorf("failed to begin migration to schema version %d: %w", v, err)
		}
		if err := migrate(tx); err != nil {
			_ = tx.Rollback()
			_ = lockTx.Rollback()
			return fmt.Errorf("migration to schema version %d failed: %w", v, err)
		}
		if _, err := tx.Exec("INSERT INTO schema_version (version) VALUES ($1)", v); err != nil {
			_ = tx.Rollback()
			_ = lockTx.Rollback()
			return fmt.Errorf("failed to record schema version %d: %w", v, err)
		}
		if err := tx.Commit(); err != nil {
			_ = lockTx.Rollback()
			return fmt.Errorf("failed to commit migration to schema version %d: %w", v, err)
		}
	}

	if err := lockTx.Commit(); err != nil {
		return fmt.Errorf("failed to release schema advisory lock: %w", err)
	}
	return nil
}

// CloseDB closes the database connection if one is open.
func CloseDB() error {
	dbMu.Lock()
	defer dbMu.Unlock()

	if dbInstance != nil {
		err := dbInstance.Close()
		dbInstance = nil
		dbDSNUsed = ""
		return err
	}
	return nil
}

// ResetDBForTest closes the currently open database (if any) so tests can
// re-initialize it with a fresh DSN. It is intended for test use only.
func ResetDBForTest() {
	_ = CloseDB()
}

// ErrDBNotInitialized is returned by every db accessor when no database has
// been opened with InitDB. Consumers use errors.Is to distinguish "no DB
// configured" (fallback behavior) from real database failures.
var ErrDBNotInitialized = errors.New("database not initialized")

func getDB() (*sql.DB, error) {
	dbMu.RLock()
	defer dbMu.RUnlock()

	if dbInstance == nil {
		return nil, ErrDBNotInitialized
	}
	return dbInstance, nil
}

// LogExecution writes an execution output to the database
func LogExecution(targetDomain string, jsonOutput string) error {
	db, err := getDB()
	if err != nil {
		return err
	}

	_, err = db.Exec(
		"INSERT INTO execution_log (date_time, target_domain, json_output) VALUES ($1, $2, $3)",
		time.Now().UTC(), targetDomain, jsonOutput,
	)
	return err
}

// VulnInfo holds vulnerability details retrieved from the database
type VulnInfo struct {
	ID              int
	VulnID          string
	DateTime        time.Time
	TargetDomain    string
	Finding         string
	TestCode        string
	Exploitable     string
	Status          string
	Severity        string
	PoCResponse     string
	PoCStatus       int
	CVSSVector      string
	CVSSScore       float64
	AttackTechnique string
}

// VulnEvidence carries the schema-v6 defensible-evidence columns: the stored
// PoC response with its HTTP status code, the CVSS 3.1 vector with its
// computed base score, and the MITRE ATT&CK technique for the finding.
type VulnEvidence struct {
	PoCResponse     string
	PoCStatus       int
	CVSSVector      string
	CVSSScore       float64
	AttackTechnique string
}

const (
	VulnerabilityStatusCandidate     = "candidate"
	VulnerabilityStatusConfirmed     = "confirmed"
	VulnerabilityStatusDisproven     = "disproven"
	VulnerabilityStatusInformational = "informational"

	VulnerabilitySeverityCritical      = "critical"
	VulnerabilitySeverityHigh          = "high"
	VulnerabilitySeverityMedium        = "medium"
	VulnerabilitySeverityLow           = "low"
	VulnerabilitySeverityInformational = "informational"
	VulnerabilitySeverityUnknown       = "unknown"
)

func IsValidVulnerabilityStatus(status string) bool {
	switch status {
	case VulnerabilityStatusCandidate, VulnerabilityStatusConfirmed, VulnerabilityStatusDisproven, VulnerabilityStatusInformational:
		return true
	default:
		return false
	}
}

func NormalizeVulnerabilityStatus(status string) string {
	if IsValidVulnerabilityStatus(status) {
		return status
	}
	return VulnerabilityStatusCandidate
}

func IsValidVulnerabilitySeverity(severity string) bool {
	switch severity {
	case VulnerabilitySeverityCritical, VulnerabilitySeverityHigh, VulnerabilitySeverityMedium, VulnerabilitySeverityLow, VulnerabilitySeverityInformational, VulnerabilitySeverityUnknown:
		return true
	default:
		return false
	}
}

func NormalizeVulnerabilitySeverity(severity string) string {
	if IsValidVulnerabilitySeverity(severity) {
		return severity
	}
	return VulnerabilitySeverityUnknown
}

// vulnColumns is the canonical vuln column list shared by INSERT and SELECTs.
// This is the single place to update when a column is added; the baseline
// migration's CREATE TABLE must be kept in lockstep.
const vulnColumns = "vuln_id, date_time, target_domain, finding, test_code, exploitable, status, severity, poc_response, poc_status, cvss_vector, cvss_score, attack_technique"

func LogVulnerabilityWithStatus(vulnID string, targetDomain string, finding string, testCode string, exploitable string, status string, severity string, evidence VulnEvidence) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	if !IsValidVulnerabilityStatus(status) {
		return fmt.Errorf("invalid vulnerability status: %s", status)
	}
	if !IsValidVulnerabilitySeverity(severity) {
		return fmt.Errorf("invalid vulnerability severity: %s", severity)
	}

	// A supplied CVSS 3.1 vector is authoritative: parse it, compute the base
	// score, and override the free-text severity with the deterministic one.
	// Parse failures never block persistence — the supplied severity stands.
	cvssVector := evidence.CVSSVector
	cvssScore := evidence.CVSSScore
	if cvssVector != "" {
		metrics, parseErr := ParseCVSSVector(cvssVector)
		if parseErr != nil {
			log.Warnf("CVSS vector %q failed to parse; keeping supplied severity %q: %v", cvssVector, severity, parseErr)
		} else {
			cvssScore = BaseScore(metrics)
			severity = SeverityFromScore(cvssScore)
		}
	}

	// Attack-technique provenance comes exclusively from the caller: the
	// dispatch paths resolve the ATT&CK technique against the live knowledge
	// graph and pass it via evidence.AttackTechnique. No package-global hook.
	attackTechnique := evidence.AttackTechnique

	// Rule: a candidate write never modifies a resolved row. The automatic
	// re-extraction writer (AddTestCase, always 'candidate') must not clobber
	// a row an agent deliberately moved to a terminal status; each identity
	// column keeps its existing value in that case. Deliberate transitions
	// (candidate→terminal, terminal→terminal) take the normal update path.
	return execWithRetry(func() error {
		_, err := db.Exec(
			"INSERT INTO vuln ("+vulnColumns+")"+`
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		 ON CONFLICT(vuln_id) DO UPDATE SET
			date_time = CASE WHEN vuln.status != 'candidate' AND excluded.status = 'candidate' THEN vuln.date_time ELSE excluded.date_time END,
			target_domain = CASE WHEN vuln.status != 'candidate' AND excluded.status = 'candidate' THEN vuln.target_domain ELSE excluded.target_domain END,
			finding = CASE WHEN vuln.status != 'candidate' AND excluded.status = 'candidate' THEN vuln.finding ELSE excluded.finding END,
			test_code = CASE WHEN vuln.status != 'candidate' AND excluded.status = 'candidate' THEN vuln.test_code ELSE excluded.test_code END,
			exploitable = CASE WHEN vuln.status != 'candidate' AND excluded.status = 'candidate' THEN vuln.exploitable ELSE excluded.exploitable END,
			status = CASE WHEN vuln.status != 'candidate' AND excluded.status = 'candidate' THEN vuln.status ELSE excluded.status END,
			severity = CASE WHEN vuln.status != 'candidate' AND excluded.status = 'candidate' THEN vuln.severity ELSE excluded.severity END,
			poc_response = CASE WHEN excluded.poc_response != '' THEN excluded.poc_response ELSE vuln.poc_response END,
			poc_status = CASE WHEN excluded.poc_status != 0 THEN excluded.poc_status ELSE vuln.poc_status END,
			cvss_vector = CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_vector ELSE vuln.cvss_vector END,
			cvss_score = CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_score ELSE vuln.cvss_score END,
			attack_technique = CASE WHEN excluded.attack_technique != '' THEN excluded.attack_technique ELSE vuln.attack_technique END`,
			vulnID, time.Now().UTC(), targetDomain, finding, testCode, exploitable, status, severity,
			evidence.PoCResponse, evidence.PoCStatus, cvssVector, cvssScore, attackTechnique,
		)
		return err
	})
}

// ResolveAttackTechnique maps a finding to its ATT&CK technique by locating
// the most recent TestCase in kg that matches it (vuln_id first, then finding
// text against the test-case description) and looking up the tool's decision
// entry. Returns an empty string when the finding or tool is unresolvable.
func ResolveAttackTechnique(kg *KnowledgeGraph, vulnID string, targetDomain string, finding string) string {
	if kg == nil || vulnID == "" {
		return ""
	}
	targets := kg.GetTargetsSnapshot()
	for _, t := range targets {
		target := NormalizeURL(t.Value)
		if target != NormalizeURL(targetDomain) && !strings.EqualFold(t.Value, targetDomain) {
			continue
		}
		// Test cases are appended in execution order, so a reverse scan finds
		// the most recent run for the finding first.
		for i := len(t.TestCases) - 1; i >= 0; i-- {
			tc := t.TestCases[i]
			if tc.VulnID != vulnID && !strings.EqualFold(strings.TrimSpace(tc.Description), strings.TrimSpace(finding)) {
				continue
			}
			if id := executor.AttackIDForTool(tc.ToolName); id != "" {
				return id
			}
		}
	}
	return ""
}

// FilterResolvedVulnerabilities keeps only findings with a terminal resolved
// status (confirmed or informational) for publication in report dumps;
// candidate and disproven rows stay DB-only.
func FilterResolvedVulnerabilities(records []VulnInfo) []VulnInfo {
	filtered := make([]VulnInfo, 0, len(records))
	for _, r := range records {
		if r.Status == VulnerabilityStatusConfirmed || r.Status == VulnerabilityStatusInformational {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func MarkVulnerabilityDisproven(vulnID string) error {
	db, err := getDB()
	if err != nil {
		return err
	}

	_, err = db.Exec("UPDATE vuln SET status = 'disproven', severity = 'unknown' WHERE vuln_id = $1", vulnID)
	return err
}

func scanVulnRows(rows *sql.Rows) ([]VulnInfo, error) {
	var vulns []VulnInfo
	for rows.Next() {
		var v VulnInfo
		var dt sql.NullTime
		var vulnID sql.NullString
		if err := rows.Scan(&v.ID, &vulnID, &dt, &v.TargetDomain, &v.Finding, &v.TestCode, &v.Exploitable, &v.Status, &v.Severity, &v.PoCResponse, &v.PoCStatus, &v.CVSSVector, &v.CVSSScore, &v.AttackTechnique); err != nil {
			return nil, err
		}
		v.Status = NormalizeVulnerabilityStatus(v.Status)
		v.Severity = NormalizeVulnerabilitySeverity(v.Severity)
		if vulnID.Valid {
			v.VulnID = vulnID.String
		}
		// date_time has a server default and every writer supplies it, so
		// NULL is not expected; the now() fallback preserves the old
		// unparsable-timestamp behavior for degenerate rows.
		if dt.Valid {
			v.DateTime = dt.Time
		} else {
			v.DateTime = time.Now()
		}
		vulns = append(vulns, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return vulns, nil
}

// GetVulnerabilities retrieves all vulnerability findings from the database
func GetVulnerabilities() ([]VulnInfo, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}

	rows, err := db.Query("SELECT id, " + vulnColumns + " FROM vuln")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanVulnRows(rows)
}

// GetVulnerabilitiesByTarget retrieves vulnerability findings filtered by a specific target domain
func GetVulnerabilitiesByTarget(targetDomain string) ([]VulnInfo, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	normalized := NormalizeURL(targetDomain)
	rows, err := db.Query(
		"SELECT id, "+vulnColumns+" FROM vuln WHERE target_domain = $1 OR target_domain = $2",
		normalized, targetDomain,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanVulnRows(rows)
}

// VulnerabilityStatusByID returns the persisted status of the row with the
// given vuln_id. found is false when no such row exists.
func VulnerabilityStatusByID(vulnID string) (status string, found bool, err error) {
	db, err := getDB()
	if err != nil {
		return "", false, err
	}
	err = db.QueryRow("SELECT status FROM vuln WHERE vuln_id = $1", vulnID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return status, true, nil
}

// IsPayloadExecuted checks if a specific tool payload hash was already
// executed against the given target. The target column scopes the lookup so
// target-less payload hashes cannot bleed across engagements; rows recorded
// before the column existed stay valid because RecordPayloadExecuted has
// always stored the effective target.
func IsPayloadExecuted(payloadHash, target string) (bool, error) {
	db, err := getDB()
	if err != nil {
		return false, err
	}
	var count int
	err = db.QueryRow("SELECT COUNT(1) FROM executed_payloads WHERE payload_hash = $1 AND target = $2", payloadHash, target).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// RecordPayloadExecuted records a tool execution hash in the database
func RecordPayloadExecuted(payloadHash, toolName, target string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	return execWithRetry(func() error {
		_, err := db.Exec(
			`INSERT INTO executed_payloads (payload_hash, tool_name, target, executed_at) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (payload_hash) DO NOTHING`,
			payloadHash, toolName, target, time.Now().UTC(),
		)
		return err
	})
}

type StoredTargetState struct {
	TargetDomain  string
	Type          string
	CurrentPhase  string
	Score         int
	OpenPorts     []int
	Tokens        []string
	ExecutedTools []string
	Credentials   []CredentialInfo
	PortServices  map[int]string
	SiteMapJSON   string
}

// SaveTargetState persists target metadata, lifecycle phase, executed-tool
// history, credentials, port-service banners, and the site map to Postgres.
func SaveTargetState(st StoredTargetState) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	portsBytes, _ := json.Marshal(st.OpenPorts)
	tokensBytes, _ := json.Marshal(st.Tokens)
	toolsBytes, _ := json.Marshal(st.ExecutedTools)
	credsBytes, _ := json.Marshal(st.Credentials)
	servicesBytes, _ := json.Marshal(st.PortServices)
	return execWithRetry(func() error {
		_, err := db.Exec(
			`INSERT INTO target_state (target_domain, type, current_phase, score, open_ports, tokens, executed_tools, credentials, port_services, site_map, last_updated)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		 ON CONFLICT(target_domain) DO UPDATE SET
			type = excluded.type,
			current_phase = excluded.current_phase,
			score = excluded.score,
			open_ports = excluded.open_ports,
			tokens = excluded.tokens,
			executed_tools = excluded.executed_tools,
			credentials = excluded.credentials,
			port_services = excluded.port_services,
			site_map = excluded.site_map,
			last_updated = excluded.last_updated`,
			st.TargetDomain, st.Type, st.CurrentPhase, st.Score, string(portsBytes), string(tokensBytes), string(toolsBytes), string(credsBytes), string(servicesBytes), st.SiteMapJSON, time.Now().UTC(),
		)
		return err
	})
}

// SaveTargetExecutedTools persists only a target's executed-tool list, without
// touching its phase, score, ports, or tokens. The INSERT uses neutral stub
// values so a row exists for targets that have no phase row yet; a later full
// SaveTargetState overwrites it wholesale.
//
// Last-writer-wins over executed_tools is safe: the agent orchestration loop
// is single-goroutine (verified in the 2026-11-29 review), so MarkToolExecuted
// — the only caller — serializes its saves.
func SaveTargetExecutedTools(targetDomain string, executedTools []string) error {
	toolsBytes, _ := json.Marshal(executedTools)
	return upsertTargetStateColumn(targetDomain, "executed_tools", string(toolsBytes))
}

// SaveTargetCredentials persists only a target's credential list, without
// touching its phase, score, ports, tokens, or executed tools. The INSERT
// uses neutral stub values so a row exists for targets that have no phase
// row yet; a later full SaveTargetState overwrites it wholesale.
//
// Last-writer-wins over credentials is safe: the agent orchestration loop is
// single-goroutine (verified in the 2026-11-29 review), so AddCredential —
// the only caller — serializes its saves.
func SaveTargetCredentials(targetDomain string, creds []CredentialInfo) error {
	credsBytes, _ := json.Marshal(creds)
	return upsertTargetStateColumn(targetDomain, "credentials", string(credsBytes))
}

// SaveTargetPortServices persists only a target's port-service map, without
// touching its phase, score, ports, tokens, credentials, or executed tools.
// The INSERT uses neutral stub values so a row exists for targets that have
// no phase row yet; a later full SaveTargetState overwrites it wholesale.
//
// Last-writer-wins over port_services is safe: the agent orchestration loop is
// single-goroutine (verified in the 2026-11-29 review), so AddPortService —
// the only caller — serializes its saves.
func SaveTargetPortServices(targetDomain string, services map[int]string) error {
	servicesBytes, _ := json.Marshal(services)
	return upsertTargetStateColumn(targetDomain, "port_services", string(servicesBytes))
}

// targetStateJSONColumns is the fixed whitelist of target_state columns the
// partial upserts may touch. upsertTargetStateColumn refuses any other
// identifier: SQL identifiers cannot bind as parameters, so the Sprintf-built
// clause must never see caller-influenced input.
var targetStateJSONColumns = map[string]bool{
	"executed_tools": true,
	"credentials":    true,
	"port_services":  true,
}

// upsertTargetStateColumn persists one JSON-encoded target_state column with
// a neutral-stub INSERT and an ON CONFLICT update of only that column.
// column is validated against targetStateJSONColumns before it is spliced
// into the statement.
func upsertTargetStateColumn(targetDomain, column, jsonValue string) error {
	if !targetStateJSONColumns[column] {
		return fmt.Errorf("invalid target_state column %q", column)
	}
	db, err := getDB()
	if err != nil {
		return err
	}
	return execWithRetry(func() error {
		_, err := db.Exec(
			fmt.Sprintf(`INSERT INTO target_state (target_domain, type, current_phase, score, open_ports, tokens, %s, last_updated)
		 VALUES ($1, 'url', 'reconnaissance', 0, '[]', '[]', $2, $3)
		 ON CONFLICT(target_domain) DO UPDATE SET
			%s = excluded.%s,
			last_updated = excluded.last_updated`, column, column, column),
			targetDomain, jsonValue, time.Now().UTC(),
		)
		return err
	})
}

// LoadTargetStates loads all persisted target states from the database
func LoadTargetStates() ([]StoredTargetState, error) {
	db, err := getDB()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query("SELECT target_domain, type, current_phase, score, open_ports, tokens, executed_tools, credentials, port_services, site_map FROM target_state")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var states []StoredTargetState
	for rows.Next() {
		var s StoredTargetState
		var portsStr, tokensStr, toolsStr, credsStr, servicesStr, siteMapStr string
		if err := rows.Scan(&s.TargetDomain, &s.Type, &s.CurrentPhase, &s.Score, &portsStr, &tokensStr, &toolsStr, &credsStr, &servicesStr, &siteMapStr); err != nil {
			return nil, err
		}
		if portsStr != "" {
			_ = json.Unmarshal([]byte(portsStr), &s.OpenPorts)
		}
		if tokensStr != "" {
			_ = json.Unmarshal([]byte(tokensStr), &s.Tokens)
		}
		if toolsStr != "" {
			_ = json.Unmarshal([]byte(toolsStr), &s.ExecutedTools)
		}
		if credsStr != "" {
			_ = json.Unmarshal([]byte(credsStr), &s.Credentials)
		}
		if servicesStr != "" {
			_ = json.Unmarshal([]byte(servicesStr), &s.PortServices)
		}
		if siteMapStr != "" {
			s.SiteMapJSON = siteMapStr
		}
		states = append(states, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return states, nil
}

// ResetTargetState deletes a target's persisted engagement state — its
// target_state rows, executed-payload dedupe entries, and vulnerability
// records — in one transaction, so the next run starts the assessment clean.
// Target keys are stored verbatim as payload tools recorded them, so the
// delete matches every key form of the target (bare host, origin URL,
// subpage URL). The deletes are best-effort: any failure rolls the
// transaction back and returns the first error. Unknown targets are a
// no-op. Table and column names come solely from fixed call sites (SQL
// identifiers cannot bind).
func ResetTargetState(targetDomain string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	exact, prefixes := targetKeyVariants(targetDomain)

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin reset of %s: %w", targetDomain, err)
	}
	for _, table := range []struct{ name, column string }{
		{"target_state", "target_domain"},
		{"executed_payloads", "target"},
		{"vuln", "target_domain"},
	} {
		where, args := targetMatchClause(table.column, exact, prefixes)
		if _, err := tx.Exec("DELETE FROM "+table.name+" WHERE "+where, args...); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("failed to clear %s for %s: %w", table.name, targetDomain, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit reset of %s: %w", targetDomain, err)
	}
	return nil
}

// targetKeyVariants returns the identity forms a target may be stored under:
// exact key values and escaped LIKE prefix patterns (without the intentional
// trailing %; pair each with `LIKE $n ESCAPE '\'`). Keys are stored verbatim
// as payload targets, so one host can appear as a bare host
// ("a.example.com"), an origin URL ("http://a.example.com"), or a subpage
// URL ("http://a.example.com/login").
func targetKeyVariants(target string) (exact []string, prefixes []string) {
	raw := strings.TrimSpace(target)
	exact = append(exact, raw)

	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		// Scheme-carrying target: also match rows stored under the bare
		// hostname (port stripped), and everything recorded under that
		// origin (subpage URLs; the trailing % covers ports and paths).
		if host := u.Hostname(); host != "" && host != raw {
			exact = append(exact, host)
		}
		origin := strings.TrimSuffix(u.Scheme+"://"+u.Host, "/")
		prefixes = append(prefixes, escapeLikePrefix(origin)+"%")
		return exact, prefixes
	}

	// No scheme: bare host or IP (url.Parse files it under Path). Match
	// rows recorded from payloads that carried an explicit scheme.
	prefixes = append(prefixes,
		escapeLikePrefix("http://"+raw)+"%",
		escapeLikePrefix("https://"+raw)+"%",
	)
	return exact, prefixes
}

// escapeLikePrefix escapes the SQL LIKE metacharacters % and _ (and the
// escape character itself) so they match literally; the caller appends the
// unescaped trailing % wildcard. Use the result with `LIKE $n ESCAPE '\'`.
func escapeLikePrefix(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// targetMatchClause builds a parameterized WHERE clause matching any of the
// exact keys (=) or any of the LIKE prefixes, with $n placeholders numbered
// across the whole clause. The raw target is always an exact variant, so the
// clause is never empty.
func targetMatchClause(column string, exact, prefixes []string) (string, []any) {
	conds := make([]string, 0, len(exact)+len(prefixes))
	args := make([]any, 0, len(exact)+len(prefixes))
	param := 1
	for _, key := range exact {
		conds = append(conds, fmt.Sprintf("%s = $%d", column, param))
		args = append(args, key)
		param++
	}
	for _, pattern := range prefixes {
		conds = append(conds, fmt.Sprintf("%s LIKE $%d ESCAPE '\\'", column, param))
		args = append(args, pattern)
		param++
	}
	return strings.Join(conds, " OR "), args
}
