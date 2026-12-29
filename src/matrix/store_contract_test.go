package matrix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreBackendDetectionAndResolution(t *testing.T) {
	t.Setenv("FIRE_STARTER_DB_URI", "")
	t.Setenv("FIRE_STARTER_DB_URI_FILE", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_URL_FILE", "")
	t.Setenv("FIRE_STARTER_DB_BACKEND", "")

	// Native binary default: local SQLite.
	if got := ResolveDBURI(); got != DefaultLocalSQLiteURI {
		t.Fatalf("native default ResolveDBURI = %q, want %q", got, DefaultLocalSQLiteURI)
	}
	if got := DetectBackend(ResolveDBURI()); got != "sqlite" {
		t.Fatalf("native default backend = %q, want sqlite", got)
	}

	// Container default: FIRE_STARTER_DB_BACKEND=postgres with no URI must NOT
	// silently fall back to SQLite.
	t.Setenv("FIRE_STARTER_DB_BACKEND", "postgres")
	if got := ResolveDBURI(); got != "" {
		t.Fatalf("postgres backend with empty URI resolved to %q, want empty", got)
	}
	if _, err := OpenStore(""); err == nil {
		t.Fatal("OpenStore with postgres backend and empty URI succeeded, want error")
	}

	// *_FILE secret support.
	secretFile := filepath.Join(t.TempDir(), "db_uri")
	if err := os.WriteFile(secretFile, []byte("postgres://u:secret@db:5432/fs?sslmode=require\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIRE_STARTER_DB_URI_FILE", secretFile)
	if got := ResolveDBURI(); got != "postgres://u:secret@db:5432/fs?sslmode=require" {
		t.Fatalf("ResolveDBURI from _FILE = %q", got)
	}

	// Scheme detection overrides backend env when explicit scheme is supplied.
	cases := map[string]string{
		"postgres://u:p@h/db":       "postgres",
		"postgresql://u:p@h/db":     "postgres",
		"sqlite:///data/local.db":   "sqlite",
		"sqlite3://local.db":        "sqlite",
		"file:/tmp/test.db":         "sqlite",
		":memory:":                  "sqlite",
		"memory://":                 "memory",
		"mysql://u:p@tcp(h:3306)/d": "mysql",
	}
	for dsn, want := range cases {
		if got := DetectBackend(dsn); got != want {
			t.Errorf("DetectBackend(%q) = %q, want %q", dsn, got, want)
		}
	}
}

func TestRedactDSNMultiBackend(t *testing.T) {
	if got := RedactDSN("postgres://alice:s3cr3t@db.internal:5432/fs?sslmode=require"); got != "postgres://alice@db.internal:5432/fs?sslmode=require" {
		t.Errorf("postgres redact = %q", got)
	}
	if got := RedactDSN("mysql://alice:s3cr3t@db.internal:3306/fs"); got != "mysql://alice@db.internal:3306/fs" {
		t.Errorf("mysql redact = %q", got)
	}
	if got := RedactDSN("sqlite:///data/fire_starter.db"); got != "sqlite:///data/fire_starter.db" {
		t.Errorf("sqlite redact = %q", got)
	}
	if got := RedactDSN("fire_starter.db"); got != "fire_starter.db" {
		t.Errorf("bare path redact = %q", got)
	}
	if got := RedactDSN("host=db password=topsecret dbname=fs"); got != "host=db password=**** dbname=fs" {
		t.Errorf("keyword redact = %q", got)
	}
}

func TestStoreContractSuite(t *testing.T) {
	backends := []struct {
		name string
		open func(t *testing.T) Store
	}{
		{
			name: "memory",
			open: func(t *testing.T) Store {
				st, err := OpenStore("memory://")
				if err != nil {
					t.Fatalf("open memory store: %v", err)
				}
				t.Cleanup(func() { _ = st.Close() })
				return st
			},
		},
		{
			name: "sqlite",
			open: func(t *testing.T) Store {
				dbPath := filepath.Join(t.TempDir(), "sub", "fire_starter.db")
				st, err := OpenStore("sqlite://" + dbPath)
				if err != nil {
					t.Fatalf("open sqlite store: %v", err)
				}
				t.Cleanup(func() { _ = st.Close() })
				return st
			},
		},
	}

	if pgDSN, ok := TestDSNFor("matrix_contract"); ok {
		backends = append(backends, struct {
			name string
			open func(t *testing.T) Store
		}{
			name: "postgres",
			open: func(t *testing.T) Store {
				st, err := OpenStore(pgDSN)
				if err != nil {
					t.Fatalf("open postgres store: %v", err)
				}
				if prov, ok := st.(SQLDBProvider); ok {
					_, _ = prov.SQLDB().Exec(`TRUNCATE TABLE execution_log, target_state, executed_payloads, vuln, scans, steering_message RESTART IDENTITY`)
				}
				t.Cleanup(func() { _ = st.Close() })
				return st
			},
		})
	}

	for _, bc := range backends {
		t.Run(bc.name, func(t *testing.T) {
			runStoreContract(t, bc.open(t))
		})
	}
}

func runStoreContract(t *testing.T, st Store) {
	t.Helper()

	if err := st.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := st.LogExecution("http://app.local", `{"ok":true}`); err != nil {
		t.Fatalf("LogExecution: %v", err)
	}

	// Vuln insert + CVSS override + candidate->resolved protection.
	if err := st.LogVulnerabilityWithStatus(
		"v-1", "app.local", "SQL Injection", "GET /?id=1'", "yes",
		VulnerabilityStatusConfirmed, VulnerabilitySeverityLow,
		VulnEvidence{
			PoCResponse:     "SQL syntax error",
			PoCStatus:       500,
			CVSSVector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			AttackTechnique: "T1190",
		},
	); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus confirmed: %v", err)
	}
	// Candidate re-write must NOT clobber confirmed status.
	if err := st.LogVulnerabilityWithStatus(
		"v-1", "app.local", "SQL Injection (re-extracted)", "raw", "no",
		VulnerabilityStatusCandidate, VulnerabilitySeverityUnknown, VulnEvidence{},
	); err != nil {
		t.Fatalf("LogVulnerabilityWithStatus candidate re-write: %v", err)
	}

	status, found, err := st.VulnerabilityStatusByID("v-1")
	if err != nil || !found || status != VulnerabilityStatusConfirmed {
		t.Fatalf("VulnerabilityStatusByID = (%q, %v, %v), want confirmed", status, found, err)
	}

	vulns, err := st.GetVulnerabilitiesByTarget("http://app.local")
	if err != nil || len(vulns) != 1 {
		t.Fatalf("GetVulnerabilitiesByTarget = (%d, %v), want 1", len(vulns), err)
	}
	if vulns[0].Severity != VulnerabilitySeverityCritical || vulns[0].CVSSScore < 9.0 {
		t.Fatalf("expected CVSS override to critical (>=9.0), got sev=%q score=%v", vulns[0].Severity, vulns[0].CVSSScore)
	}
	if vulns[0].PoCStatus != 500 || vulns[0].AttackTechnique != "T1190" {
		t.Fatalf("evidence lost: %+v", vulns[0])
	}

	if err := st.MarkVulnerabilityDisproven("v-1"); err != nil {
		t.Fatalf("MarkVulnerabilityDisproven: %v", err)
	}
	status, _, _ = st.VulnerabilityStatusByID("v-1")
	if status != VulnerabilityStatusDisproven {
		t.Fatalf("after MarkVulnerabilityDisproven status = %q", status)
	}

	// Payload dedupe.
	if execd, err := st.IsPayloadExecuted("hash-1", "http://app.local"); err != nil || execd {
		t.Fatalf("expected unexecuted payload, got (%v, %v)", execd, err)
	}
	if err := st.RecordPayloadExecuted("hash-1", "sqli", "http://app.local"); err != nil {
		t.Fatalf("RecordPayloadExecuted: %v", err)
	}
	if err := st.RecordPayloadExecuted("hash-1", "sqli", "http://app.local"); err != nil {
		t.Fatalf("RecordPayloadExecuted duplicate should be idempotent: %v", err)
	}
	if execd, err := st.IsPayloadExecuted("hash-1", "http://app.local"); err != nil || !execd {
		t.Fatalf("expected executed payload, got (%v, %v)", execd, err)
	}

	// Target state + partial upserts + reset.
	if err := st.SaveTargetState(StoredTargetState{
		TargetDomain:  "app.local",
		Type:          "url",
		CurrentPhase:  "exploitation",
		Score:         7,
		OpenPorts:     []int{80, 443},
		Tokens:        []string{"tok1"},
		ExecutedTools: []string{"port_scan"},
		Credentials:   []CredentialInfo{{Username: "admin", Password: "pw"}},
		PortServices:  map[int]string{80: "http"},
		SiteMapJSON:   `{"/":200}`,
	}); err != nil {
		t.Fatalf("SaveTargetState: %v", err)
	}
	if err := st.SaveTargetExecutedTools("app.local", []string{"port_scan", "sqli"}); err != nil {
		t.Fatalf("SaveTargetExecutedTools: %v", err)
	}
	states, err := st.LoadTargetStates()
	if err != nil || len(states) != 1 {
		t.Fatalf("LoadTargetStates = (%d, %v)", len(states), err)
	}
	if states[0].CurrentPhase != "exploitation" || len(states[0].ExecutedTools) != 2 || states[0].PortServices[80] != "http" {
		t.Fatalf("unexpected target state roundtrip: %+v", states[0])
	}
	if err := st.ResetTargetState("http://app.local"); err != nil {
		t.Fatalf("ResetTargetState: %v", err)
	}
	if states, _ := st.LoadTargetStates(); len(states) != 0 {
		t.Fatalf("expected target_state cleared, got %d", len(states))
	}
	if vulns, _ := st.GetVulnerabilities(); len(vulns) != 0 {
		t.Fatalf("expected vulns cleared, got %d", len(vulns))
	}

	// Scan registry + artifacts + orphan recovery.
	now := time.Now().UTC().Truncate(time.Millisecond)
	sc1 := StoredScan{
		ID:         "scan-1",
		Target:     "http://app.local",
		NormTarget: "app.local",
		Provider:   "openrouter",
		Model:      "openai/gpt-4o",
		ConfigJSON: `{"target":"http://app.local"}`,
		Status:     "running",
		CreatedAt:  now,
	}
	if err := st.CreateScan(sc1); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := st.UpdateScanKG("scan-1", []byte(`{"v":1,"targets":{}}`)); err != nil {
		t.Fatalf("UpdateScanKG: %v", err)
	}
	if err := st.SaveScanArtifacts("scan-1", "# Report", `[{"vuln_id":"v-1"}]`, `{"version":"2.1.0"}`); err != nil {
		t.Fatalf("SaveScanArtifacts: %v", err)
	}
	got, ok, err := st.GetScan("scan-1")
	if err != nil || !ok {
		t.Fatalf("GetScan = (%v, %v)", ok, err)
	}
	if !got.ReportReady || got.ReportMarkdown != "# Report" || got.FindingsJSON != `[{"vuln_id":"v-1"}]` || got.FindingsSARIF != `{"version":"2.1.0"}` || string(got.LastKGJSON) != `{"v":1,"targets":{}}` {
		t.Fatalf("unexpected StoredScan: %+v", got)
	}
	n, err := st.MarkRunningScansInterrupted("server restarted")
	if err != nil || n != 1 {
		t.Fatalf("MarkRunningScansInterrupted = (%d, %v), want 1", n, err)
	}
	got, _, _ = st.GetScan("scan-1")
	if got.Status != "stopped" || got.Error != "server restarted" || got.FinishedAt == nil {
		t.Fatalf("expected interrupted scan stopped, got %+v", got)
	}
	list, err := st.ListScans(10)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListScans = (%d, %v)", len(list), err)
	}
	if err := st.DeleteScan("scan-1"); err != nil {
		t.Fatalf("DeleteScan: %v", err)
	}
	if _, ok, _ := st.GetScan("scan-1"); ok {
		t.Fatal("expected scan-1 deleted")
	}

	// Steering: append-only queue with cursor-based reads, ascending ids.
	first, err := st.AddSteeringMessage("scan-1", "focus on auth")
	if err != nil || first.ID == 0 || first.Message != "focus on auth" || first.ScanID != "scan-1" || first.CreatedAt == "" {
		t.Fatalf("AddSteeringMessage = (%+v, %v)", first, err)
	}
	second, err := st.AddSteeringMessage("scan-1", "watch for rate limits")
	if err != nil || second.ID != first.ID+1 {
		t.Fatalf("AddSteeringMessage ids = (%d, %d), want monotonic", second.ID, first.ID)
	}
	if _, err := st.AddSteeringMessage("scan-2", "other scan"); err != nil {
		t.Fatalf("AddSteeringMessage scan-2: %v", err)
	}
	rows, err := st.ListSteeringMessages("scan-1", 0)
	if err != nil || len(rows) != 2 || rows[0].Message != "focus on auth" || rows[1].Message != "watch for rate limits" {
		t.Fatalf("ListSteeringMessages(all) = (%+v, %v)", rows, err)
	}
	rows, err = st.ListSteeringMessages("scan-1", first.ID)
	if err != nil || len(rows) != 1 || rows[0].ID != second.ID || rows[0].Message != "watch for rate limits" {
		t.Fatalf("ListSteeringMessages(after first) = (%+v, %v)", rows, err)
	}
	rows, err = st.ListSteeringMessages("scan-1", second.ID)
	if err != nil || len(rows) != 0 {
		t.Fatalf("ListSteeringMessages(after last) = (%+v, %v)", rows, err)
	}
}

func TestParseSQLiteFilePathAndBackendOverride(t *testing.T) {
	cases := []struct {
		dsn      string
		wantPath string
		wantMem  bool
	}{
		{"sqlite://fire_starter.db", "fire_starter.db", false},
		{"sqlite:///data/fire_starter.db", "/data/fire_starter.db", false},
		{"sqlite:///data/fs.db?mode=rwc", "/data/fs.db", false},
		{"sqlite3://fire_starter.db", "fire_starter.db", false},
		{"sqlite3:///data/fs.db?cache=shared", "/data/fs.db", false},
		{"sqlite3://:memory:", ":memory:", true},
		{"file:local.db?cache=shared", "local.db", false},
		{"file:/tmp/abs.db?mode=rwc", "/tmp/abs.db", false},
		{"file::memory:?cache=shared", "file::memory:?cache=shared", true},
		{":memory:", ":memory:", true},
	}
	for _, tc := range cases {
		gotPath, gotMem := parseSQLiteFilePath(tc.dsn)
		if gotPath != tc.wantPath || gotMem != tc.wantMem {
			t.Errorf("parseSQLiteFilePath(%q) = (%q, %v), want (%q, %v)", tc.dsn, gotPath, gotMem, tc.wantPath, tc.wantMem)
		}
	}

	// Bare .db path still resolves to sqlite even when container sets FIRE_STARTER_DB_BACKEND=postgres.
	t.Setenv("FIRE_STARTER_DB_BACKEND", "postgres")
	if got := DetectBackend("/data/fire_starter.db"); got != "sqlite" {
		t.Fatalf("DetectBackend(/data/fire_starter.db) under postgres env = %q, want sqlite", got)
	}
}

func TestRetryExecBehavior(t *testing.T) {
	// Nil error returns immediately even if isRetryable would have returned true.
	calls := 0
	if err := retryExec(3, time.Millisecond, 2*time.Millisecond, func(error) bool { return true }, func() error {
		calls++
		return nil
	}); err != nil || calls != 1 {
		t.Fatalf("nil error: got (%v, calls=%d), want (nil, 1)", err, calls)
	}

	// Non-retryable error returns immediately without retrying.
	calls = 0
	permErr := errors.New("permanent")
	if err := retryExec(3, time.Millisecond, 2*time.Millisecond, func(error) bool { return false }, func() error {
		calls++
		return permErr
	}); !errors.Is(err, permErr) || calls != 1 {
		t.Fatalf("permanent error: got (%v, calls=%d), want (permErr, 1)", err, calls)
	}

	// Retryable error retries until succeeding.
	calls = 0
	transient := errors.New("busy")
	if err := retryExec(4, time.Millisecond, 2*time.Millisecond, func(err error) bool { return errors.Is(err, transient) }, func() error {
		calls++
		if calls < 3 {
			return transient
		}
		return nil
	}); err != nil || calls != 3 {
		t.Fatalf("eventual success: got (%v, calls=%d), want (nil, 3)", err, calls)
	}

	// Exhausting maxAttempts returns the last error.
	calls = 0
	if err := retryExec(3, time.Millisecond, 2*time.Millisecond, func(error) bool { return true }, func() error {
		calls++
		return transient
	}); !errors.Is(err, transient) || calls != 3 {
		t.Fatalf("exhausted retries: got (%v, calls=%d), want (transient, 3)", err, calls)
	}
}

func TestResolveStoreDriverDefaultsAndErrors(t *testing.T) {
	if _, dsn, err := resolveStoreDriver("sqlite", ""); err != nil || dsn != DefaultLocalSQLiteURI {
		t.Fatalf("resolveStoreDriver(sqlite, '') = (%q, %v), want (%q, nil)", dsn, err, DefaultLocalSQLiteURI)
	}
	if _, dsn, err := resolveStoreDriver("memory", ""); err != nil || dsn != "memory://" {
		t.Fatalf("resolveStoreDriver(memory, '') = (%q, %v), want (memory://, nil)", dsn, err)
	}
	if _, _, err := resolveStoreDriver("postgres", ""); !errors.Is(err, ErrDBNotInitialized) {
		t.Fatalf("resolveStoreDriver(postgres, '') err = %v, want ErrDBNotInitialized", err)
	}
	if _, _, err := resolveStoreDriver("nonexistent", "foo://bar"); err == nil {
		t.Fatal("expected error for unknown backend")
	}
}
