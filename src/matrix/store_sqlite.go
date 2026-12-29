package matrix

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

func init() {
	RegisterStore("sqlite", openSQLiteStore, pingSQLiteStore)
}

type sqliteStore struct {
	db *sql.DB
	mu sync.Mutex // serialize writes inside a single process
}

// parseSQLiteFilePath converts a sqlite:// / sqlite3:// / file: URI or bare
// path into a path suitable for modernc.org/sqlite, plus whether it is in-memory.
func parseSQLiteFilePath(dsn string) (path string, isMemory bool) {
	trimmed := strings.TrimSpace(dsn)
	lower := strings.ToLower(trimmed)
	switch {
	case trimmed == "", lower == ":memory:", lower == "sqlite://:memory:", lower == "sqlite://memory", lower == "file::memory:":
		return ":memory:", true
	case strings.HasPrefix(lower, "sqlite://"), strings.HasPrefix(lower, "sqlite3://"):
		raw := trimmed[strings.Index(trimmed, "://")+len("://"):]
		if idx := strings.IndexByte(raw, '?'); idx >= 0 {
			raw = raw[:idx]
		}
		if raw == "" || raw == ":memory:" {
			return ":memory:", true
		}
		return raw, false
	case strings.HasPrefix(lower, "file:"):
		if strings.Contains(lower, "mode=memory") || strings.HasPrefix(lower, "file::memory:") {
			return trimmed, true
		}
		if u, err := url.Parse(trimmed); err == nil {
			if u.Path != "" {
				return u.Path, false
			}
			if u.Opaque != "" {
				return u.Opaque, false
			}
		}
		raw := strings.TrimPrefix(trimmed, "file:")
		if idx := strings.IndexByte(raw, '?'); idx >= 0 {
			raw = raw[:idx]
		}
		return raw, false
	default:
		return trimmed, false
	}
}

func openSQLiteDB(dsn string) (*sql.DB, error) {
	filePath, isMem := parseSQLiteFilePath(dsn)
	if !isMem {
		dir := filepath.Dir(filePath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create sqlite directory %s: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database %s: %w", RedactDSN(dsn), err)
	}

	// Single connection inside the process avoids intra-process lock contention;
	// WAL + busy_timeout handles multi-process access (server + scan workers).
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
	}
	if !isMem {
		pragmas = append([]string{"PRAGMA journal_mode = WAL;", "PRAGMA synchronous = NORMAL;"}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure sqlite pragma %q: %w", p, err)
		}
	}

	if !isMem {
		// Best-effort owner-only permissions on the local database file.
		_ = os.Chmod(filePath, 0o600)
	}

	return db, nil
}

func openSQLiteStore(dsn string) (Store, error) {
	db, err := openSQLiteDB(dsn)
	if err != nil {
		return nil, err
	}
	if err := runSQLiteMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &sqliteStore{db: db}, nil
}

func pingSQLiteStore(ctx context.Context, dsn string) error {
	db, err := openSQLiteDB(dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.PingContext(ctx)
}

func isTransientSQLiteError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "sqlite_locked") ||
		strings.Contains(msg, "table is locked")
}

func execSQLiteWithRetry(fn func() error) error {
	return retryExec(5, 25*time.Millisecond, 400*time.Millisecond, isTransientSQLiteError, fn)
}

func sqliteColumnExists(tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.Query(fmt.Sprintf("PRAGMA table_info(%s);", table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func runSQLiteMigrations(db *sql.DB) error {
	return execSQLiteWithRetry(func() error {
		if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);`); err != nil {
			return fmt.Errorf("create sqlite schema_version: %w", err)
		}
		var current int
		if err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&current); err != nil {
			return fmt.Errorf("read sqlite schema_version: %w", err)
		}
		if current >= currentSchemaVersion {
			return nil
		}

		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if current < 1 {
			v1Stmts := []string{
				`CREATE TABLE IF NOT EXISTS execution_log (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					date_time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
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
					last_updated TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
				);`,
				`CREATE TABLE IF NOT EXISTS executed_payloads (
					payload_hash TEXT PRIMARY KEY,
					tool_name TEXT NOT NULL,
					target TEXT NOT NULL,
					executed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
				);`,
				`CREATE TABLE IF NOT EXISTS vuln (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					vuln_id TEXT UNIQUE,
					date_time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
					target_domain TEXT NOT NULL,
					finding TEXT NOT NULL,
					test_code TEXT NOT NULL,
					exploitable TEXT NOT NULL DEFAULT 'no',
					status TEXT NOT NULL DEFAULT 'candidate',
					severity TEXT NOT NULL DEFAULT 'unknown',
					poc_response TEXT NOT NULL DEFAULT '',
					poc_status INTEGER NOT NULL DEFAULT 0,
					cvss_vector TEXT NOT NULL DEFAULT '',
					cvss_score REAL NOT NULL DEFAULT 0,
					attack_technique TEXT NOT NULL DEFAULT ''
				);`,
				`CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_id ON vuln(vuln_id);`,
				`CREATE INDEX IF NOT EXISTS idx_vuln_target ON vuln(target_domain);`,
				`CREATE INDEX IF NOT EXISTS idx_vuln_status ON vuln(status);`,
			}
			for _, stmt := range v1Stmts {
				if _, err := tx.Exec(stmt); err != nil {
					return fmt.Errorf("sqlite v1 migration: %w", err)
				}
			}
			if _, err := tx.Exec(`INSERT INTO schema_version (version) VALUES (1)`); err != nil {
				return err
			}
		}

		if current < 2 {
			v2Stmts := []string{
				`CREATE TABLE IF NOT EXISTS scans (
					id TEXT PRIMARY KEY,
					target TEXT NOT NULL,
					norm_target TEXT NOT NULL DEFAULT '',
					provider TEXT NOT NULL DEFAULT '',
					model TEXT NOT NULL DEFAULT '',
					config_json TEXT NOT NULL DEFAULT '{}',
					status TEXT NOT NULL,
					created_at TEXT NOT NULL,
					finished_at TEXT,
					result TEXT NOT NULL DEFAULT '',
					error TEXT NOT NULL DEFAULT '',
					report_ready INTEGER NOT NULL DEFAULT 0,
					last_kg_json TEXT NOT NULL DEFAULT '',
					report_markdown TEXT NOT NULL DEFAULT '',
					findings_json TEXT NOT NULL DEFAULT '',
					findings_sarif TEXT NOT NULL DEFAULT ''
				);`,
				`CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);`,
			}
			for _, stmt := range v2Stmts {
				if _, err := tx.Exec(stmt); err != nil {
					return fmt.Errorf("sqlite v2 migration: %w", err)
				}
			}
			for _, tbl := range []string{"execution_log", "vuln"} {
				exists, err := sqliteColumnExists(tx, tbl, "scan_id")
				if err != nil {
					return err
				}
				if !exists {
					if _, err := tx.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN scan_id TEXT NOT NULL DEFAULT ''`, tbl)); err != nil {
						return fmt.Errorf("sqlite add scan_id to %s: %w", tbl, err)
					}
				}
			}
			if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_vuln_scan_id ON vuln(scan_id);`); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO schema_version (version) VALUES (2)`); err != nil {
				return err
			}
		}

		if current < 3 {
			v3Stmts := []string{
				`CREATE TABLE IF NOT EXISTS steering_message (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					scan_id TEXT NOT NULL,
					message TEXT NOT NULL,
					created_at TEXT NOT NULL
				);`,
				`CREATE INDEX IF NOT EXISTS idx_steering_scan ON steering_message (scan_id, id);`,
			}
			for _, stmt := range v3Stmts {
				if _, err := tx.Exec(stmt); err != nil {
					return fmt.Errorf("sqlite v3 migration: %w", err)
				}
			}
			if _, err := tx.Exec(`INSERT INTO schema_version (version) VALUES (3)`); err != nil {
				return err
			}
		}

		return tx.Commit()
	})
}

func (s *sqliteStore) Backend() string                { return "sqlite" }
func (s *sqliteStore) SQLDB() *sql.DB                 { return s.db }
func (s *sqliteStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *sqliteStore) Close() error                   { return s.db.Close() }

func formatSQLiteTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseSQLiteTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Now().UTC()
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

func (s *sqliteStore) LogExecution(targetDomain string, jsonOutput string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
			"INSERT INTO execution_log (date_time, target_domain, json_output, scan_id) VALUES (?, ?, ?, ?)",
			formatSQLiteTime(time.Now()), targetDomain, jsonOutput, ActiveScanID(),
		)
		return err
	})
}

func (s *sqliteStore) LogVulnerabilityWithStatus(vulnID string, targetDomain string, finding string, testCode string, exploitable string, status string, severity string, evidence VulnEvidence) error {
	severity, cvssVector, cvssScore, err := prepareVulnParams(status, severity, evidence)
	if err != nil {
		return err
	}
	attackTechnique := evidence.AttackTechnique
	scanID := ActiveScanID()

	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
			"INSERT INTO vuln ("+vulnColumns+", scan_id)"+`
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
			attack_technique = CASE WHEN excluded.attack_technique != '' THEN excluded.attack_technique ELSE vuln.attack_technique END,
			scan_id = CASE WHEN excluded.scan_id != '' THEN excluded.scan_id ELSE vuln.scan_id END`,
			vulnID, formatSQLiteTime(time.Now()), targetDomain, finding, testCode, exploitable, status, severity,
			evidence.PoCResponse, evidence.PoCStatus, cvssVector, cvssScore, attackTechnique, scanID,
		)
		return err
	})
}

func (s *sqliteStore) MarkVulnerabilityDisproven(vulnID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec("UPDATE vuln SET status = 'disproven', severity = 'unknown' WHERE vuln_id = ?", vulnID)
		return err
	})
}

func scanSQLiteVulnRows(rows *sql.Rows) ([]VulnInfo, error) {
	var vulns []VulnInfo
	for rows.Next() {
		var v VulnInfo
		var dtStr sql.NullString
		var vulnID sql.NullString
		if err := rows.Scan(&v.ID, &vulnID, &dtStr, &v.TargetDomain, &v.Finding, &v.TestCode, &v.Exploitable, &v.Status, &v.Severity, &v.PoCResponse, &v.PoCStatus, &v.CVSSVector, &v.CVSSScore, &v.AttackTechnique); err != nil {
			return nil, err
		}
		v.Status = NormalizeVulnerabilityStatus(v.Status)
		v.Severity = NormalizeVulnerabilitySeverity(v.Severity)
		if vulnID.Valid {
			v.VulnID = vulnID.String
		}
		if dtStr.Valid {
			v.DateTime = parseSQLiteTime(dtStr.String)
		} else {
			v.DateTime = time.Now().UTC()
		}
		vulns = append(vulns, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return vulns, nil
}

func (s *sqliteStore) GetVulnerabilities() ([]VulnInfo, error) {
	rows, err := s.db.Query("SELECT id, " + vulnColumns + " FROM vuln")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSQLiteVulnRows(rows)
}

func (s *sqliteStore) GetVulnerabilitiesByTarget(targetDomain string) ([]VulnInfo, error) {
	normalized := NormalizeURL(targetDomain)
	rows, err := s.db.Query(
		"SELECT id, "+vulnColumns+" FROM vuln WHERE target_domain = ? OR target_domain = ?",
		normalized, targetDomain,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSQLiteVulnRows(rows)
}

func (s *sqliteStore) VulnerabilityStatusByID(vulnID string) (string, bool, error) {
	var status string
	err := s.db.QueryRow("SELECT status FROM vuln WHERE vuln_id = ?", vulnID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return status, true, nil
}

func (s *sqliteStore) IsPayloadExecuted(payloadHash, target string) (bool, error) {
	var count int
	err := s.db.QueryRow("SELECT COUNT(1) FROM executed_payloads WHERE payload_hash = ? AND target = ?", payloadHash, target).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *sqliteStore) RecordPayloadExecuted(payloadHash, toolName, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
			`INSERT INTO executed_payloads (payload_hash, tool_name, target, executed_at) VALUES (?, ?, ?, ?)
			 ON CONFLICT (payload_hash) DO NOTHING`,
			payloadHash, toolName, target, formatSQLiteTime(time.Now()),
		)
		return err
	})
}

func (s *sqliteStore) SaveTargetState(st StoredTargetState) error {
	portsBytes, _ := json.Marshal(st.OpenPorts)
	tokensBytes, _ := json.Marshal(st.Tokens)
	toolsBytes, _ := json.Marshal(st.ExecutedTools)
	credsBytes, _ := json.Marshal(st.Credentials)
	servicesBytes, _ := json.Marshal(st.PortServices)

	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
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
			st.TargetDomain, st.Type, st.CurrentPhase, st.Score, string(portsBytes), string(tokensBytes), string(toolsBytes), string(credsBytes), string(servicesBytes), st.SiteMapJSON, formatSQLiteTime(time.Now()),
		)
		return err
	})
}

func (s *sqliteStore) upsertTargetStateColumn(targetDomain, column, jsonValue string) error {
	if !targetStateJSONColumns[column] {
		return fmt.Errorf("invalid target_state column %q", column)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
			fmt.Sprintf(`INSERT INTO target_state (target_domain, type, current_phase, score, open_ports, tokens, %s, last_updated)
		 VALUES (?, 'url', 'reconnaissance', 0, '[]', '[]', ?, ?)
		 ON CONFLICT(target_domain) DO UPDATE SET
			%s = excluded.%s,
			last_updated = excluded.last_updated`, column, column, column),
			targetDomain, jsonValue, formatSQLiteTime(time.Now()),
		)
		return err
	})
}

func (s *sqliteStore) AddSteeringMessage(scanID, message string) (SteeringMessage, error) {
	createdAt := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		`INSERT INTO steering_message (scan_id, message, created_at) VALUES (?, ?, ?)`,
		scanID, message, createdAt,
	)
	if err != nil {
		return SteeringMessage{}, fmt.Errorf("add steering message: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SteeringMessage{}, fmt.Errorf("steering message id: %w", err)
	}
	return SteeringMessage{ID: id, ScanID: scanID, Message: message, CreatedAt: createdAt}, nil
}

func (s *sqliteStore) ListSteeringMessages(scanID string, afterID int64) ([]SteeringMessage, error) {
	rows, err := s.db.Query(
		`SELECT id, scan_id, message, created_at FROM steering_message WHERE scan_id = ? AND id > ? ORDER BY id ASC`,
		scanID, afterID,
	)
	if err != nil {
		return nil, fmt.Errorf("list steering messages: %w", err)
	}
	defer rows.Close()
	out := make([]SteeringMessage, 0)
	for rows.Next() {
		var m SteeringMessage
		if err := rows.Scan(&m.ID, &m.ScanID, &m.Message, &m.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan steering message: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *sqliteStore) SaveTargetExecutedTools(targetDomain string, executedTools []string) error {
	toolsBytes, _ := json.Marshal(executedTools)
	return s.upsertTargetStateColumn(targetDomain, "executed_tools", string(toolsBytes))
}

func (s *sqliteStore) SaveTargetCredentials(targetDomain string, creds []CredentialInfo) error {
	credsBytes, _ := json.Marshal(creds)
	return s.upsertTargetStateColumn(targetDomain, "credentials", string(credsBytes))
}

func (s *sqliteStore) SaveTargetPortServices(targetDomain string, services map[int]string) error {
	servicesBytes, _ := json.Marshal(services)
	return s.upsertTargetStateColumn(targetDomain, "port_services", string(servicesBytes))
}

func (s *sqliteStore) LoadTargetStates() ([]StoredTargetState, error) {
	rows, err := s.db.Query("SELECT target_domain, type, current_phase, score, open_ports, tokens, executed_tools, credentials, port_services, site_map FROM target_state")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTargetStateRows(rows)
}

func sqliteTargetMatchClause(column string, exact, prefixes []string) (string, []any) {
	conds := make([]string, 0, len(exact)+len(prefixes))
	args := make([]any, 0, len(exact)+len(prefixes))
	for _, key := range exact {
		conds = append(conds, fmt.Sprintf("%s = ?", column))
		args = append(args, key)
	}
	for _, pattern := range prefixes {
		conds = append(conds, fmt.Sprintf("%s LIKE ? ESCAPE '\\'", column))
		args = append(args, pattern)
	}
	return strings.Join(conds, " OR "), args
}

func (s *sqliteStore) ResetTargetState(targetDomain string) error {
	exact, prefixes := targetKeyVariants(targetDomain)

	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("failed to begin reset of %s: %w", targetDomain, err)
		}
		for _, table := range []struct{ name, column string }{
			{"target_state", "target_domain"},
			{"executed_payloads", "target"},
			{"vuln", "target_domain"},
		} {
			where, args := sqliteTargetMatchClause(table.column, exact, prefixes)
			if _, err := tx.Exec("DELETE FROM "+table.name+" WHERE "+where, args...); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("failed to clear %s for %s: %w", table.name, targetDomain, err)
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("failed to commit reset of %s: %w", targetDomain, err)
		}
		return nil
	})
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *sqliteStore) CreateScan(sc StoredScan) error {
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = time.Now().UTC()
	}
	var fin any
	if sc.FinishedAt != nil {
		fin = formatSQLiteTime(*sc.FinishedAt)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
			`INSERT INTO scans (id, target, norm_target, provider, model, config_json, status, created_at, finished_at, result, error, report_ready, last_kg_json, report_markdown, findings_json, findings_sarif)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sc.ID, sc.Target, sc.NormTarget, sc.Provider, sc.Model, sc.ConfigJSON, sc.Status,
			formatSQLiteTime(sc.CreatedAt), fin, sc.Result, sc.Error, boolToInt(sc.ReportReady),
			string(sc.LastKGJSON), sc.ReportMarkdown, sc.FindingsJSON, sc.FindingsSARIF,
		)
		return err
	})
}

func (s *sqliteStore) UpdateScan(sc StoredScan) error {
	var fin any
	if sc.FinishedAt != nil {
		fin = formatSQLiteTime(*sc.FinishedAt)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
			`UPDATE scans SET status = ?, finished_at = ?, result = ?, error = ?, report_ready = ? WHERE id = ?`,
			sc.Status, fin, sc.Result, sc.Error, boolToInt(sc.ReportReady), sc.ID,
		)
		return err
	})
}

func (s *sqliteStore) UpdateScanKG(id string, kgJSON []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(`UPDATE scans SET last_kg_json = ? WHERE id = ?`, string(kgJSON), id)
		return err
	})
}

func (s *sqliteStore) SaveScanArtifacts(id string, reportMD, findingsJSON, findingsSARIF string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(
			`UPDATE scans SET report_markdown = ?, findings_json = ?, findings_sarif = ?, report_ready = ? WHERE id = ?`,
			reportMD, findingsJSON, findingsSARIF, boolToInt(reportMD != ""), id,
		)
		return err
	})
}

func scanSQLiteScanRow(scanner interface{ Scan(dest ...any) error }) (StoredScan, error) {
	var sc StoredScan
	var createdStr string
	var finishedStr sql.NullString
	var reportReady int
	var kgStr string
	if err := scanner.Scan(
		&sc.ID, &sc.Target, &sc.NormTarget, &sc.Provider, &sc.Model, &sc.ConfigJSON,
		&sc.Status, &createdStr, &finishedStr, &sc.Result, &sc.Error, &reportReady,
		&kgStr, &sc.ReportMarkdown, &sc.FindingsJSON, &sc.FindingsSARIF,
	); err != nil {
		return StoredScan{}, err
	}
	sc.CreatedAt = parseSQLiteTime(createdStr)
	if finishedStr.Valid && strings.TrimSpace(finishedStr.String) != "" {
		t := parseSQLiteTime(finishedStr.String)
		sc.FinishedAt = &t
	}
	sc.ReportReady = reportReady != 0
	if kgStr != "" {
		sc.LastKGJSON = []byte(kgStr)
	}
	return sc, nil
}

func (s *sqliteStore) GetScan(id string) (StoredScan, bool, error) {
	row := s.db.QueryRow(
		`SELECT id, target, norm_target, provider, model, config_json, status, created_at, finished_at, result, error, report_ready, last_kg_json, report_markdown, findings_json, findings_sarif
		 FROM scans WHERE id = ?`, id,
	)
	sc, err := scanSQLiteScanRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredScan{}, false, nil
	}
	if err != nil {
		return StoredScan{}, false, err
	}
	return sc, true, nil
}

func (s *sqliteStore) ListScans(limit int) ([]StoredScan, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(
		`SELECT id, target, norm_target, provider, model, config_json, status, created_at, finished_at, result, error, report_ready, last_kg_json, report_markdown, findings_json, findings_sarif
		 FROM scans ORDER BY created_at DESC, id DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredScan
	for rows.Next() {
		sc, err := scanSQLiteScanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *sqliteStore) DeleteScan(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return execSQLiteWithRetry(func() error {
		_, err := s.db.Exec(`DELETE FROM scans WHERE id = ?`, id)
		return err
	})
}

func (s *sqliteStore) MarkRunningScansInterrupted(reason string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int
	err := execSQLiteWithRetry(func() error {
		res, err := s.db.Exec(
			`UPDATE scans SET status = 'stopped', finished_at = ?, error = CASE WHEN error = '' THEN ? ELSE error END WHERE status = 'running'`,
			formatSQLiteTime(time.Now()), reason,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		count = int(n)
		return nil
	})
	return count, err
}
