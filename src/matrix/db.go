package matrix

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	_ "github.com/mattn/go-sqlite3"

	"fire_starter/src/executor"
)

var (
	dbInstance *sql.DB
	dbPathUsed string
	dbMu       sync.RWMutex
)

// currentSchemaVersion is the highest schema version produced by dbMigrations.
const currentSchemaVersion = 8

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
	1: migrateV1CreateTables,
	2: migrateV2EnsureVulnColumns,
	3: migrateV3VulnerabilityStatuses,
	4: migrateV4DropLegacyProcessedColumn,
	5: migrateV5CreateIndexes,
	6: migrateV6VulnEvidence,
	7: migrateV7TargetExecutedTools,
	8: migrateV8TargetRichState,
}

// InitDB initializes the SQLite database connection and applies pending schema
// migrations. Calling it again with the same path returns the existing
// connection; calling it with a different path after initialization is an
// error.
func InitDB(dbPath string) (*sql.DB, error) {
	dbMu.Lock()
	defer dbMu.Unlock()

	if dbInstance != nil {
		if dbPathUsed != dbPath {
			return nil, fmt.Errorf("database already initialized at %q; refusing to re-initialize with %q", dbPathUsed, dbPath)
		}
		return dbInstance, nil
	}

	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	// Restrict the database file to owner-only permissions.
	if err := os.Chmod(dbPath, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warnf("failed to restrict database file permissions on %s: %v", dbPath, err)
	}

	if _, err := db.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		log.Warnf("SQLite PRAGMA journal_mode=WAL failed: %v", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout=30000;"); err != nil {
		log.Warnf("SQLite PRAGMA busy_timeout=30000 failed: %v", err)
	}
	if _, err := db.Exec("PRAGMA synchronous=NORMAL;"); err != nil {
		log.Warnf("SQLite PRAGMA synchronous=NORMAL failed: %v", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := runMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	dbInstance = db
	dbPathUsed = dbPath
	return dbInstance, nil
}

// isBusy reports whether err is an SQLite lock-contention error. The
// mattn/go-sqlite3 driver surfaces them as plain error strings: SQLITE_BUSY
// maps to "database is locked" and SQLITE_LOCKED to "database table is
// locked". Matching those two driver messages (case-insensitively) keeps the
// check precise — generic strings containing "lock" or "busy" (e.g. unrelated
// I/O errors) must not trigger a retry.
func isBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

// execWithRetry runs fn up to three times, retrying only SQLite
// lock-contention errors (see isBusy). Sleeps 250ms after the first failure
// and 1s after the second; the callers are the single-writer agent loop, so
// blocking sleeps are safe and give a contending process time to release its
// lock. Exhaustion returns the last error.
func execWithRetry(fn func() error) error {
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			if attempt == 1 {
				time.Sleep(250 * time.Millisecond)
			} else {
				time.Sleep(1 * time.Second)
			}
		}
		err = fn()
		if !isBusy(err) {
			return err
		}
	}
	return err
}

// runMigrations creates the schema_version bookkeeping table (if needed) and
// applies every pending migration from dbMigrations, each in its own
// transaction with the resulting version recorded transactionally.
func runMigrations(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);`); err != nil {
		return fmt.Errorf("failed to create schema_version table: %w", err)
	}

	var current int
	if err := db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&current); err != nil {
		return fmt.Errorf("failed to read schema version: %w", err)
	}

	for v := current + 1; v <= currentSchemaVersion; v++ {
		migrate, ok := dbMigrations[v]
		if !ok {
			return fmt.Errorf("missing migration for schema version %d", v)
		}
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("failed to begin migration to schema version %d: %w", v, err)
		}
		if err := migrate(tx); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration to schema version %d failed: %w", v, err)
		}
		if _, err := tx.Exec("INSERT INTO schema_version (version) VALUES (?)", v); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("failed to record schema version %d: %w", v, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("failed to commit migration to schema version %d: %w", v, err)
		}
	}
	return nil
}

func migrateV1CreateTables(tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS execution_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			date_time DATETIME DEFAULT CURRENT_TIMESTAMP,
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
			last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS executed_payloads (
			payload_hash TEXT PRIMARY KEY,
			tool_name TEXT NOT NULL,
			target TEXT NOT NULL,
			executed_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS vuln (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			vuln_id TEXT UNIQUE,
			date_time DATETIME DEFAULT CURRENT_TIMESTAMP,
			target_domain TEXT NOT NULL,
			finding TEXT NOT NULL,
			test_code TEXT NOT NULL,
			exploitable TEXT NOT NULL DEFAULT 'no',
			status TEXT NOT NULL DEFAULT 'candidate',
			severity TEXT NOT NULL DEFAULT 'unknown'
		);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func migrateV2EnsureVulnColumns(tx *sql.Tx) error {
	if err := ensureVulnColumn(tx, "exploitable", "TEXT NOT NULL DEFAULT 'no'"); err != nil {
		return err
	}
	if err := ensureVulnColumn(tx, "vuln_id", "TEXT"); err != nil {
		return err
	}
	if err := ensureVulnColumn(tx, "status", "TEXT NOT NULL DEFAULT 'candidate'"); err != nil {
		return err
	}
	return ensureVulnColumn(tx, "severity", "TEXT NOT NULL DEFAULT 'unknown'")
}

func migrateV3VulnerabilityStatuses(tx *sql.Tx) error {
	if _, err := tx.Exec("UPDATE vuln SET status = 'confirmed' WHERE exploitable = 'yes' AND (status = '' OR status = 'candidate')"); err != nil {
		return fmt.Errorf("failed to migrate confirmed vulnerability statuses: %w", err)
	}
	return nil
}

func migrateV4DropLegacyProcessedColumn(tx *sql.Tx) error {
	columns, err := vulnColumnNames(tx)
	if err != nil {
		return err
	}
	if !columns["processed"] {
		return nil
	}

	_, err = tx.Exec(`
		CREATE TABLE vuln_new (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			vuln_id TEXT UNIQUE,
			date_time DATETIME DEFAULT CURRENT_TIMESTAMP,
			target_domain TEXT NOT NULL,
			finding TEXT NOT NULL,
			test_code TEXT NOT NULL,
			exploitable TEXT NOT NULL DEFAULT 'no',
			status TEXT NOT NULL DEFAULT 'candidate',
			severity TEXT NOT NULL DEFAULT 'unknown'
		);
		INSERT INTO vuln_new (id, vuln_id, date_time, target_domain, finding, test_code, exploitable, status, severity)
		SELECT id, vuln_id, date_time, target_domain, finding, test_code, exploitable, status, severity FROM vuln;
		DROP TABLE vuln;
		ALTER TABLE vuln_new RENAME TO vuln;
	`)
	if err != nil {
		return fmt.Errorf("failed to drop legacy processed column: %w", err)
	}
	return nil
}

func migrateV5CreateIndexes(tx *sql.Tx) error {
	stmts := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_id ON vuln(vuln_id);`,
		`CREATE INDEX IF NOT EXISTS idx_vuln_target ON vuln(target_domain);`,
		`CREATE INDEX IF NOT EXISTS idx_vuln_status ON vuln(status);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("failed to create vuln index: %w", err)
		}
	}
	return nil
}

// migrateV6VulnEvidence adds the defensible-evidence columns: the stored PoC
// response with its HTTP status code, the CVSS 3.1 vector and computed base
// score, and the MITRE ATT&CK technique for the finding.
func migrateV6VulnEvidence(tx *sql.Tx) error {
	columns := []struct {
		name string
		def  string
	}{
		{"poc_response", "TEXT NOT NULL DEFAULT ''"},
		{"poc_status", "INTEGER NOT NULL DEFAULT 0"},
		{"cvss_vector", "TEXT NOT NULL DEFAULT ''"},
		{"cvss_score", "REAL NOT NULL DEFAULT 0"},
		{"attack_technique", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range columns {
		if err := ensureVulnColumn(tx, col.name, col.def); err != nil {
			return err
		}
	}
	return nil
}

// migrateV7TargetExecutedTools persists each target's executed-tool history
// so restored targets keep the scoring's already-executed penalty across runs.
func migrateV7TargetExecutedTools(tx *sql.Tx) error {
	if _, err := tx.Exec("ALTER TABLE target_state ADD COLUMN executed_tools TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("failed to add executed_tools column to target_state: %w", err)
	}
	return nil
}

// migrateV8TargetRichState persists each target's credentials, port-service
// banners, and site map so mid-engagement restarts can resume credential
// chains, banner identification, and attack-surface context.
func migrateV8TargetRichState(tx *sql.Tx) error {
	columns := []struct {
		name string
		def  string
	}{
		{"credentials", "TEXT NOT NULL DEFAULT '[]'"},
		{"port_services", "TEXT NOT NULL DEFAULT '{}'"},
		{"site_map", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range columns {
		if _, err := tx.Exec("ALTER TABLE target_state ADD COLUMN " + col.name + " " + col.def); err != nil {
			return fmt.Errorf("failed to add %s column to target_state: %w", col.name, err)
		}
	}
	return nil
}

// CloseDB closes the SQLite database connection if one is open.
func CloseDB() error {
	dbMu.Lock()
	defer dbMu.Unlock()

	if dbInstance != nil {
		err := dbInstance.Close()
		dbInstance = nil
		dbPathUsed = ""
		return err
	}
	return nil
}

// ResetDBForTest closes the currently open database (if any) so tests can
// re-initialize it with a fresh path. It is intended for test use only.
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

func vulnColumnNames(q schemaQuerier) (map[string]bool, error) {
	rows, err := q.Query("PRAGMA table_info(vuln)")
	if err != nil {
		return nil, fmt.Errorf("failed to inspect vuln table schema: %w", err)
	}
	defer rows.Close()

	columns := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name string
		var colType string
		var notnull int
		var dfltValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notnull, &dfltValue, &pk); err != nil {
			return nil, fmt.Errorf("failed to inspect vuln table schema row: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate vuln table schema rows: %w", err)
	}
	return columns, nil
}

func ensureVulnColumn(q schemaQuerier, columnName string, columnDef string) error {
	rows, err := q.Query("PRAGMA table_info(vuln)")
	if err != nil {
		return fmt.Errorf("failed to inspect vuln table schema: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name string
		var colType string
		var notnull int
		var dfltValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notnull, &dfltValue, &pk); err != nil {
			return fmt.Errorf("failed to inspect vuln table schema row: %w", err)
		}
		if name == columnName {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("failed to iterate vuln table schema rows: %w", err)
	}

	_, err = q.Exec(fmt.Sprintf("ALTER TABLE vuln ADD COLUMN %s %s", columnName, columnDef))
	if err != nil {
		return fmt.Errorf("failed to add %s column to vuln table: %w", columnName, err)
	}
	return nil
}

// LogExecution writes an execution output to the SQLite database
func LogExecution(targetDomain string, jsonOutput string) error {
	db, err := getDB()
	if err != nil {
		return err
	}

	_, err = db.Exec(
		"INSERT INTO execution_log (date_time, target_domain, json_output) VALUES (?, ?, ?)",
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
// Migration bodies stay verbatim (historical snapshots); this is the single
// non-migration place to update when a column is added.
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
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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

	_, err = db.Exec("UPDATE vuln SET status = 'disproven', severity = 'unknown' WHERE vuln_id = ?", vulnID)
	return err
}

func scanVulnRows(rows *sql.Rows) ([]VulnInfo, error) {
	var vulns []VulnInfo
	for rows.Next() {
		var v VulnInfo
		var dtStr string
		var vulnID sql.NullString
		var pocStatus int
		if err := rows.Scan(&v.ID, &vulnID, &dtStr, &v.TargetDomain, &v.Finding, &v.TestCode, &v.Exploitable, &v.Status, &v.Severity, &v.PoCResponse, &pocStatus, &v.CVSSVector, &v.CVSSScore, &v.AttackTechnique); err != nil {
			return nil, err
		}
		v.PoCStatus = pocStatus
		v.Status = NormalizeVulnerabilityStatus(v.Status)
		v.Severity = NormalizeVulnerabilitySeverity(v.Severity)
		if vulnID.Valid {
			v.VulnID = vulnID.String
		}

		// Parse date_time string
		if t, err := time.Parse("2006-01-02 15:04:05.999999999-07:00", dtStr); err == nil {
			v.DateTime = t
		} else if t, err := time.Parse(time.RFC3339, dtStr); err == nil {
			v.DateTime = t
		} else if t, err := time.Parse("2006-01-02 15:04:05", dtStr); err == nil {
			v.DateTime = t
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
		"SELECT id, "+vulnColumns+" FROM vuln WHERE target_domain = ? OR target_domain = ?",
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
	err = db.QueryRow("SELECT status FROM vuln WHERE vuln_id = ?", vulnID).Scan(&status)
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
	err = db.QueryRow("SELECT COUNT(1) FROM executed_payloads WHERE payload_hash = ? AND target = ?", payloadHash, target).Scan(&count)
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
			`INSERT OR IGNORE INTO executed_payloads (payload_hash, tool_name, target, executed_at) VALUES (?, ?, ?, ?)`,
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
// history, credentials, port-service banners, and the site map to SQLite.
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
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
// Last-writer-wins over port_services is safe: the agent orchestration loop
// is single-goroutine (verified in the 2026-11-29 review), so AddPortService
// — the only caller — serializes its saves.
func SaveTargetPortServices(targetDomain string, services map[int]string) error {
	servicesBytes, _ := json.Marshal(services)
	return upsertTargetStateColumn(targetDomain, "port_services", string(servicesBytes))
}

// upsertTargetStateColumn persists one JSON-encoded target_state column with
// a neutral-stub INSERT and an ON CONFLICT update of only that column.
// column comes solely from fixed call sites (SQL identifiers cannot bind).
func upsertTargetStateColumn(targetDomain, column, jsonValue string) error {
	db, err := getDB()
	if err != nil {
		return err
	}
	return execWithRetry(func() error {
		_, err := db.Exec(
			fmt.Sprintf(`INSERT INTO target_state (target_domain, type, current_phase, score, open_ports, tokens, %s, last_updated)
		 VALUES (?, 'url', 'reconnaissance', 0, '[]', '[]', ?, ?)
		 ON CONFLICT(target_domain) DO UPDATE SET
			%s = excluded.%s,
			last_updated = excluded.last_updated`, column, column, column),
			targetDomain, jsonValue, time.Now().UTC(),
		)
		return err
	})
}

// LoadTargetStates loads all persisted target states from SQLite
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
// trailing %; pair each with `LIKE ? ESCAPE '\'`). Keys are stored verbatim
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
// unescaped trailing % wildcard. Use the result with `LIKE ? ESCAPE '\'`.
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
// exact keys (=) or any of the LIKE prefixes. The raw target is always an
// exact variant, so the clause is never empty.
func targetMatchClause(column string, exact, prefixes []string) (string, []any) {
	conds := make([]string, 0, len(exact)+len(prefixes))
	args := make([]any, 0, len(exact)+len(prefixes))
	for _, key := range exact {
		conds = append(conds, column+" = ?")
		args = append(args, key)
	}
	for _, pattern := range prefixes {
		conds = append(conds, column+" LIKE ? ESCAPE '\\'")
		args = append(args, pattern)
	}
	return strings.Join(conds, " OR "), args
}
