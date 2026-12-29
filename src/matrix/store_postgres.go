package matrix

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
)

func init() {
	RegisterStore("postgres", openPostgresStore, pingPostgresStore)
}

type postgresStore struct {
	db *sql.DB
}

// currentSchemaVersion is the highest schema version produced by dbMigrations.
// v1: consolidated baseline tables and vuln indexes.
// v2: persistent scans table + scan_id attribution on execution_log and vuln.
// v3: operator steering queue table (mid-scan guidance).
const currentSchemaVersion = 3

// schemaAdvisoryLockKey is the fixed transaction-scoped advisory-lock key
// serializing concurrent migration runs against the same database ("fschema").
const schemaAdvisoryLockKey int64 = 0x66736368656D61 // "fschema"

var dbMigrations = map[int]func(tx *sql.Tx) error{
	1: migrateV1Baseline,
	2: migrateV2Scans,
	3: migrateV3Steering,
}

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

func migrateV3Steering(tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS steering_message (
			id BIGSERIAL PRIMARY KEY,
			scan_id TEXT NOT NULL,
			message TEXT NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_steering_scan ON steering_message (scan_id, id);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func migrateV2Scans(tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS scans (
			id TEXT PRIMARY KEY,
			target TEXT NOT NULL,
			norm_target TEXT NOT NULL DEFAULT '',
			provider TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			config_json TEXT NOT NULL DEFAULT '{}',
			status TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			finished_at TIMESTAMPTZ,
			result TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			report_ready BOOLEAN NOT NULL DEFAULT false,
			last_kg_json TEXT NOT NULL DEFAULT '',
			report_markdown TEXT NOT NULL DEFAULT '',
			findings_json TEXT NOT NULL DEFAULT '',
			findings_sarif TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);`,
		`ALTER TABLE execution_log ADD COLUMN IF NOT EXISTS scan_id TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE vuln ADD COLUMN IF NOT EXISTS scan_id TEXT NOT NULL DEFAULT '';`,
		`CREATE INDEX IF NOT EXISTS idx_vuln_scan_id ON vuln(scan_id);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func openPostgresStore(dsn string) (Store, error) {
	dsn = EnsureConnectTimeout(dsn)
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database %s: %w", RedactDSN(dsn), err)
	}

	// 10 conns/instance keeps ~8 concurrent instances under Postgres' default
	// max_connections=100 with headroom for admin/reserved slots.
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)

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

	return &postgresStore{db: db}, nil
}

func pingPostgresStore(ctx context.Context, dsn string) error {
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
	return true
}

func execWithRetry(fn func() error) error {
	return retryExec(3, 50*time.Millisecond, 500*time.Millisecond, isTransientPostgresError, fn)
}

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

func (p *postgresStore) Backend() string                { return "postgres" }
func (p *postgresStore) SQLDB() *sql.DB                 { return p.db }
func (p *postgresStore) Ping(ctx context.Context) error { return p.db.PingContext(ctx) }
func (p *postgresStore) Close() error                   { return p.db.Close() }

func (p *postgresStore) LogExecution(targetDomain string, jsonOutput string) error {
	_, err := p.db.Exec(
		"INSERT INTO execution_log (date_time, target_domain, json_output, scan_id) VALUES ($1, $2, $3, $4)",
		time.Now().UTC(), targetDomain, jsonOutput, ActiveScanID(),
	)
	return err
}

func (p *postgresStore) LogVulnerabilityWithStatus(vulnID string, targetDomain string, finding string, testCode string, exploitable string, status string, severity string, evidence VulnEvidence) error {
	severity, cvssVector, cvssScore, err := prepareVulnParams(status, severity, evidence)
	if err != nil {
		return err
	}
	attackTechnique := evidence.AttackTechnique
	scanID := ActiveScanID()

	return execWithRetry(func() error {
		_, err := p.db.Exec(
			"INSERT INTO vuln ("+vulnColumns+", scan_id)"+`
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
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
			vulnID, time.Now().UTC(), targetDomain, finding, testCode, exploitable, status, severity,
			evidence.PoCResponse, evidence.PoCStatus, cvssVector, cvssScore, attackTechnique, scanID,
		)
		return err
	})
}

func (p *postgresStore) MarkVulnerabilityDisproven(vulnID string) error {
	_, err := p.db.Exec("UPDATE vuln SET status = 'disproven', severity = 'unknown' WHERE vuln_id = $1", vulnID)
	return err
}

func (p *postgresStore) GetVulnerabilities() ([]VulnInfo, error) {
	rows, err := p.db.Query("SELECT id, " + vulnColumns + " FROM vuln")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVulnRows(rows)
}

func (p *postgresStore) GetVulnerabilitiesByTarget(targetDomain string) ([]VulnInfo, error) {
	normalized := NormalizeURL(targetDomain)
	rows, err := p.db.Query(
		"SELECT id, "+vulnColumns+" FROM vuln WHERE target_domain = $1 OR target_domain = $2",
		normalized, targetDomain,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVulnRows(rows)
}

func (p *postgresStore) VulnerabilityStatusByID(vulnID string) (string, bool, error) {
	var status string
	err := p.db.QueryRow("SELECT status FROM vuln WHERE vuln_id = $1", vulnID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return status, true, nil
}

func (p *postgresStore) IsPayloadExecuted(payloadHash, target string) (bool, error) {
	var count int
	err := p.db.QueryRow("SELECT COUNT(1) FROM executed_payloads WHERE payload_hash = $1 AND target = $2", payloadHash, target).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (p *postgresStore) RecordPayloadExecuted(payloadHash, toolName, target string) error {
	return execWithRetry(func() error {
		_, err := p.db.Exec(
			`INSERT INTO executed_payloads (payload_hash, tool_name, target, executed_at) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (payload_hash) DO NOTHING`,
			payloadHash, toolName, target, time.Now().UTC(),
		)
		return err
	})
}

func (p *postgresStore) SaveTargetState(st StoredTargetState) error {
	portsBytes, _ := json.Marshal(st.OpenPorts)
	tokensBytes, _ := json.Marshal(st.Tokens)
	toolsBytes, _ := json.Marshal(st.ExecutedTools)
	credsBytes, _ := json.Marshal(st.Credentials)
	servicesBytes, _ := json.Marshal(st.PortServices)
	return execWithRetry(func() error {
		_, err := p.db.Exec(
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

func (p *postgresStore) upsertTargetStateColumn(targetDomain, column, jsonValue string) error {
	if !targetStateJSONColumns[column] {
		return fmt.Errorf("invalid target_state column %q", column)
	}
	return execWithRetry(func() error {
		_, err := p.db.Exec(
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

func (p *postgresStore) AddSteeringMessage(scanID, message string) (SteeringMessage, error) {
	createdAt := time.Now().UTC().Format(time.RFC3339)
	var id int64
	err := p.db.QueryRow(
		`INSERT INTO steering_message (scan_id, message, created_at) VALUES ($1, $2, $3) RETURNING id`,
		scanID, message, createdAt,
	).Scan(&id)
	if err != nil {
		return SteeringMessage{}, fmt.Errorf("add steering message: %w", err)
	}
	return SteeringMessage{ID: id, ScanID: scanID, Message: message, CreatedAt: createdAt}, nil
}

func (p *postgresStore) ListSteeringMessages(scanID string, afterID int64) ([]SteeringMessage, error) {
	rows, err := p.db.Query(
		`SELECT id, scan_id, message, created_at FROM steering_message WHERE scan_id = $1 AND id > $2 ORDER BY id ASC`,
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

func (p *postgresStore) SaveTargetExecutedTools(targetDomain string, executedTools []string) error {
	toolsBytes, _ := json.Marshal(executedTools)
	return p.upsertTargetStateColumn(targetDomain, "executed_tools", string(toolsBytes))
}

func (p *postgresStore) SaveTargetCredentials(targetDomain string, creds []CredentialInfo) error {
	credsBytes, _ := json.Marshal(creds)
	return p.upsertTargetStateColumn(targetDomain, "credentials", string(credsBytes))
}

func (p *postgresStore) SaveTargetPortServices(targetDomain string, services map[int]string) error {
	servicesBytes, _ := json.Marshal(services)
	return p.upsertTargetStateColumn(targetDomain, "port_services", string(servicesBytes))
}

func (p *postgresStore) LoadTargetStates() ([]StoredTargetState, error) {
	rows, err := p.db.Query("SELECT target_domain, type, current_phase, score, open_ports, tokens, executed_tools, credentials, port_services, site_map FROM target_state")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTargetStateRows(rows)
}

func (p *postgresStore) ResetTargetState(targetDomain string) error {
	exact, prefixes := targetKeyVariants(targetDomain)

	tx, err := p.db.Begin()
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

func (p *postgresStore) CreateScan(sc StoredScan) error {
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = time.Now().UTC()
	}
	return execWithRetry(func() error {
		_, err := p.db.Exec(
			`INSERT INTO scans (id, target, norm_target, provider, model, config_json, status, created_at, finished_at, result, error, report_ready, last_kg_json, report_markdown, findings_json, findings_sarif)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
			sc.ID, sc.Target, sc.NormTarget, sc.Provider, sc.Model, sc.ConfigJSON, sc.Status,
			sc.CreatedAt.UTC(), sc.FinishedAt, sc.Result, sc.Error, sc.ReportReady,
			string(sc.LastKGJSON), sc.ReportMarkdown, sc.FindingsJSON, sc.FindingsSARIF,
		)
		return err
	})
}

func (p *postgresStore) UpdateScan(sc StoredScan) error {
	return execWithRetry(func() error {
		_, err := p.db.Exec(
			`UPDATE scans SET status = $2, finished_at = $3, result = $4, error = $5, report_ready = $6 WHERE id = $1`,
			sc.ID, sc.Status, sc.FinishedAt, sc.Result, sc.Error, sc.ReportReady,
		)
		return err
	})
}

func (p *postgresStore) UpdateScanKG(id string, kgJSON []byte) error {
	return execWithRetry(func() error {
		_, err := p.db.Exec(`UPDATE scans SET last_kg_json = $2 WHERE id = $1`, id, string(kgJSON))
		return err
	})
}

func (p *postgresStore) SaveScanArtifacts(id string, reportMD, findingsJSON, findingsSARIF string) error {
	return execWithRetry(func() error {
		_, err := p.db.Exec(
			`UPDATE scans SET report_markdown = $2, findings_json = $3, findings_sarif = $4, report_ready = ($2 != '') WHERE id = $1`,
			id, reportMD, findingsJSON, findingsSARIF,
		)
		return err
	})
}

func (p *postgresStore) GetScan(id string) (StoredScan, bool, error) {
	row := p.db.QueryRow(
		`SELECT id, target, norm_target, provider, model, config_json, status, created_at, finished_at, result, error, report_ready, last_kg_json, report_markdown, findings_json, findings_sarif
		 FROM scans WHERE id = $1`, id,
	)
	sc, err := scanSingleScanRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredScan{}, false, nil
	}
	if err != nil {
		return StoredScan{}, false, err
	}
	return sc, true, nil
}

func (p *postgresStore) ListScans(limit int) ([]StoredScan, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := p.db.Query(
		`SELECT id, target, norm_target, provider, model, config_json, status, created_at, finished_at, result, error, report_ready, last_kg_json, report_markdown, findings_json, findings_sarif
		 FROM scans ORDER BY created_at DESC, id DESC LIMIT $1`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanScanRows(rows)
}

func (p *postgresStore) DeleteScan(id string) error {
	_, err := p.db.Exec(`DELETE FROM scans WHERE id = $1`, id)
	return err
}

func (p *postgresStore) MarkRunningScansInterrupted(reason string) (int, error) {
	now := time.Now().UTC()
	res, err := p.db.Exec(
		`UPDATE scans SET status = 'stopped', finished_at = $1, error = CASE WHEN error = '' THEN $2 ELSE error END WHERE status = 'running'`,
		now, reason,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
