package matrix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

// contractBackends returns the per-backend openers shared by the store
// contract suite and the reset-isolation/differential tests. The postgres
// backend is only included when FIRE_STARTER_TEST_POSTGRES_DSN is set.
func contractBackends(t *testing.T) []struct {
	name string
	open func(t *testing.T) Store
} {
	t.Helper()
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
	return backends
}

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
	for _, bc := range contractBackends(t) {
		t.Run(bc.name, func(t *testing.T) {
			st := bc.open(t)
			runStoreContract(t, st)
			runStoreContractLifecycleExtras(t, st)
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

// runStoreContractLifecycleExtras pins lifecycle behaviors the base contract
// does not cover: UpdateScan full-field round-trip and its missing-id silent
// no-op, partial target-state upserts (credentials / port services) never
// clobbering the other columns, millisecond-precision time round-trips, and
// the per-backend CreateScan duplicate-id behavior (pinned as-is per backend;
// divergence is intentional and must not be unified).
func runStoreContractLifecycleExtras(t *testing.T, st Store) {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Millisecond)
	fin := now.Add(2 * time.Minute)
	if err := st.CreateScan(StoredScan{
		ID:         "lc-scan-1",
		Target:     "http://app.local",
		NormTarget: "app.local",
		Provider:   "openrouter",
		Model:      "openai/gpt-4o",
		ConfigJSON: `{"target":"http://app.local"}`,
		Status:     "running",
		CreatedAt:  now,
	}); err != nil {
		t.Fatalf("CreateScan lc-scan-1: %v", err)
	}
	if err := st.UpdateScan(StoredScan{
		ID:          "lc-scan-1",
		Status:      "complete",
		Result:      "report-ok",
		ReportReady: true,
		FinishedAt:  &fin,
	}); err != nil {
		t.Fatalf("UpdateScan lc-scan-1: %v", err)
	}
	got, ok, err := st.GetScan("lc-scan-1")
	if err != nil || !ok {
		t.Fatalf("GetScan lc-scan-1 = (ok=%v, %v)", ok, err)
	}
	if got.Status != "complete" || got.Result != "report-ok" || got.Error != "" || !got.ReportReady {
		t.Fatalf("UpdateScan fields not persisted: %+v", got)
	}
	if !got.CreatedAt.Equal(now) {
		t.Fatalf("CreatedAt round-trip = %v, want %v", got.CreatedAt, now)
	}
	if got.FinishedAt == nil || !got.FinishedAt.Equal(fin) {
		t.Fatalf("FinishedAt round-trip = %v, want %v", got.FinishedAt, fin)
	}

	// UpdateScan on a missing id is a silent no-op: no error, no row created.
	if err := st.UpdateScan(StoredScan{ID: "lc-missing", Status: "complete", ReportReady: true}); err != nil {
		t.Fatalf("UpdateScan on missing id = %v, want silent no-op", err)
	}
	if _, ok, _ := st.GetScan("lc-missing"); ok {
		t.Fatal("UpdateScan on missing id created a scan row, want silent no-op")
	}

	// Partial upserts (credentials, port services) must not clobber the other
	// target-state columns.
	const lcKey = "lc-app.local"
	base := StoredTargetState{
		TargetDomain:  lcKey,
		Type:          "url",
		CurrentPhase:  "exploitation",
		Score:         5,
		OpenPorts:     []int{80, 443},
		Tokens:        []string{"tok-1"},
		ExecutedTools: []string{"port_scan"},
		Credentials:   []CredentialInfo{{Username: "admin", Password: "pw-1"}},
		PortServices:  map[int]string{80: "http"},
		SiteMapJSON:   `{"/":200}`,
	}
	if err := st.SaveTargetState(base); err != nil {
		t.Fatalf("SaveTargetState base: %v", err)
	}
	assertMergedState := func(creds []CredentialInfo, ports map[int]string) {
		t.Helper()
		states, err := st.LoadTargetStates()
		if err != nil {
			t.Fatalf("LoadTargetStates: %v", err)
		}
		var merged *StoredTargetState
		for i := range states {
			if states[i].TargetDomain == lcKey {
				merged = &states[i]
				break
			}
		}
		if merged == nil {
			t.Fatalf("target state for %q missing after partial upsert", lcKey)
		}
		want := base
		want.Credentials = creds
		want.PortServices = ports
		if merged.Type != want.Type || merged.CurrentPhase != want.CurrentPhase || merged.Score != want.Score ||
			!reflect.DeepEqual(merged.OpenPorts, want.OpenPorts) ||
			!reflect.DeepEqual(merged.Tokens, want.Tokens) ||
			!reflect.DeepEqual(merged.ExecutedTools, want.ExecutedTools) ||
			!reflect.DeepEqual(merged.Credentials, want.Credentials) ||
			!reflect.DeepEqual(merged.PortServices, want.PortServices) ||
			merged.SiteMapJSON != want.SiteMapJSON {
			t.Fatalf("partial upsert clobbered columns: got %+v, want base %+v with creds %+v ports %v", merged, want, creds, ports)
		}
	}
	if err := st.SaveTargetCredentials(lcKey, []CredentialInfo{{Username: "root", Password: "pw-2"}}); err != nil {
		t.Fatalf("SaveTargetCredentials: %v", err)
	}
	assertMergedState([]CredentialInfo{{Username: "root", Password: "pw-2"}}, map[int]string{80: "http"})
	if err := st.SaveTargetPortServices(lcKey, map[int]string{443: "https", 8443: "https-alt"}); err != nil {
		t.Fatalf("SaveTargetPortServices: %v", err)
	}
	assertMergedState([]CredentialInfo{{Username: "root", Password: "pw-2"}}, map[int]string{443: "https", 8443: "https-alt"})

	// CreateScan with a duplicate id: pin actual per-backend behavior. Memory
	// silently overwrites; sqlite and postgres reject via the primary key.
	dup := StoredScan{
		ID:         "lc-scan-1",
		Target:     "http://other.local",
		NormTarget: "other.local",
		Provider:   "openrouter",
		Model:      "openai/gpt-4o",
		Status:     "running",
		CreatedAt:  now,
	}
	dupErr := st.CreateScan(dup)
	switch st.Backend() {
	case "memory":
		if dupErr != nil {
			t.Fatalf("memory CreateScan duplicate id = %v, want silent overwrite", dupErr)
		}
		got, ok, _ = st.GetScan("lc-scan-1")
		if !ok || got.Target != "http://other.local" {
			t.Fatalf("memory duplicate CreateScan did not overwrite: ok=%v scan=%+v", ok, got)
		}
	default:
		if dupErr == nil {
			t.Fatalf("%s CreateScan duplicate id = nil error, want unique-constraint error", st.Backend())
		}
		if got, _, _ := st.GetScan("lc-scan-1"); got.Target != "http://app.local" {
			t.Fatalf("%s duplicate CreateScan clobbered original row: %+v", st.Backend(), got)
		}
	}

	_ = st.ResetTargetState(lcKey)
	_ = st.DeleteScan("lc-scan-1")
}

// TestResetTargetStateIsolation proves that resetting target A does not wipe
// target B even though B's stored key shares A's origin as a string prefix
// (app.local.evil.com starts with http://app.local). keyC pins the FQDN
// root-dot spelling of the SAME host: it must be cleared by the reset even
// though the bare-origin boundary no longer over-matches (the old unbounded
// prefix cleared it; the boundary fix briefly lost that coverage and this
// test restores it).
func TestResetTargetStateIsolation(t *testing.T) {
	const (
		keyA = "http://app.local"
		keyB = "http://app.local.evil.com"
		keyC = "http://app.local."
	)
	for _, bc := range contractBackends(t) {
		t.Run(bc.name, func(t *testing.T) {
			st := bc.open(t)
			seed := func(vulnID, key string) {
				t.Helper()
				if err := st.LogVulnerabilityWithStatus(vulnID, key, "Finding "+vulnID, "payload", "yes", VulnerabilityStatusCandidate, VulnerabilitySeverityLow, VulnEvidence{}); err != nil {
					t.Fatalf("seed vuln %s: %v", vulnID, err)
				}
				if err := st.RecordPayloadExecuted("hash-"+vulnID, "probe", key); err != nil {
					t.Fatalf("seed payload %s: %v", vulnID, err)
				}
				if err := st.SaveTargetState(StoredTargetState{TargetDomain: key, Type: "url", CurrentPhase: "reconnaissance", Score: 1}); err != nil {
					t.Fatalf("seed state %s: %v", key, err)
				}
			}
			seed("iso-vuln-a", keyA)
			seed("iso-vuln-b", keyB)
			seed("iso-vuln-c", keyC)

			if err := st.ResetTargetState("app.local"); err != nil {
				t.Fatalf("ResetTargetState(app.local): %v", err)
			}

			// A is gone everywhere.
			if execd, err := st.IsPayloadExecuted("hash-iso-vuln-a", keyA); err != nil || execd {
				t.Errorf("A payload survived reset of app.local: execd=%v err=%v", execd, err)
			}
			vulns, err := st.GetVulnerabilities()
			if err != nil {
				t.Fatalf("GetVulnerabilities: %v", err)
			}
			for _, v := range vulns {
				if v.VulnID == "iso-vuln-a" {
					t.Errorf("A vuln survived reset of app.local (target %q)", v.TargetDomain)
				}
			}
			states, err := st.LoadTargetStates()
			if err != nil {
				t.Fatalf("LoadTargetStates: %v", err)
			}
			for _, s := range states {
				if s.TargetDomain == keyA {
					t.Errorf("A target state survived reset of app.local")
				}
				if s.TargetDomain == keyC {
					t.Errorf("C target state (FQDN dot spelling %q) survived reset of app.local", keyC)
				}
			}
			if execd, err := st.IsPayloadExecuted("hash-iso-vuln-c", keyC); err != nil || execd {
				t.Errorf("C payload (FQDN dot spelling) survived reset of app.local: execd=%v err=%v", execd, err)
			}
			for _, v := range vulns {
				if v.VulnID == "iso-vuln-c" {
					t.Errorf("C vuln (FQDN dot spelling %q) survived reset of app.local", v.TargetDomain)
				}
			}

			// B (a distinct host) must survive intact: vuln, payload, state.
			if execd, err := st.IsPayloadExecuted("hash-iso-vuln-b", keyB); err != nil || !execd {
				t.Errorf("B payload did not survive reset of app.local: execd=%v err=%v", execd, err)
			}
			bVulnFound := false
			for _, v := range vulns {
				if v.VulnID == "iso-vuln-b" && v.TargetDomain == keyB {
					bVulnFound = true
				}
			}
			if !bVulnFound {
				t.Errorf("B vuln (distinct host %q) deleted by reset of app.local", keyB)
			}
			bStateFound := false
			for _, s := range states {
				if s.TargetDomain == keyB {
					bStateFound = true
				}
			}
			if !bStateFound {
				t.Errorf("B target state (distinct host %q) deleted by reset of app.local", keyB)
			}
		})
	}
}

// TestResetTargetVariantsDifferential pins that the Go prefix matcher used by
// the memory store (matchesTargetVariants) deletes exactly the same keys as
// the SQL LIKE ... ESCAPE '\' clauses used by sqlite and postgres, for a
// corpus of adversarial stored keys crossed with reset targets.
func TestResetTargetVariantsDifferential(t *testing.T) {
	corpus := []string{
		"app.local",
		"http://app.local",
		"http://app.local:8080",
		"http://app.local:8080/admin",
		"app.local/admin",
		"https://app.local",
		"a_b.local",
		"100%.local",
		"sub.app.local",
		"app.local.evil.com",
		// FQDN root-dot spellings of the same host (both as stored keys and,
		// via the corpus × itself loop below, as reset targets).
		"http://app.local.",
		"app.local.",
		"http://app.local.:8080",
	}

	var stores []struct {
		name string
		st   Store
	}
	for _, bc := range contractBackends(t) {
		stores = append(stores, struct {
			name string
			st   Store
		}{bc.name, bc.open(t)})
	}

	seed := func(st Store) {
		t.Helper()
		for _, key := range corpus {
			if err := st.SaveTargetState(StoredTargetState{TargetDomain: key, Type: "url", CurrentPhase: "probe", Score: 1}); err != nil {
				t.Fatalf("seed %q: %v", key, err)
			}
		}
	}
	survivingKeys := func(st Store) map[string]bool {
		t.Helper()
		states, err := st.LoadTargetStates()
		if err != nil {
			t.Fatalf("LoadTargetStates: %v", err)
		}
		set := make(map[string]bool, len(states))
		for _, s := range states {
			set[s.TargetDomain] = true
		}
		return set
	}
	sortedKeys := func(set map[string]bool) []string {
		out := make([]string, 0, len(set))
		for k := range set {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	// Sanity: every backend stores the raw keys identically before any reset.
	for _, b := range stores {
		seed(b.st)
	}
	base := survivingKeys(stores[0].st)
	if len(base) != len(corpus) {
		t.Fatalf("seeded %d keys, %s store reports %d: %v", len(corpus), stores[0].name, len(base), sortedKeys(base))
	}
	for _, b := range stores[1:] {
		if got := survivingKeys(b.st); !reflect.DeepEqual(got, base) {
			t.Fatalf("seeded key set mismatch on %s: got %v, want %v", b.name, sortedKeys(got), sortedKeys(base))
		}
	}

	for _, target := range corpus {
		for _, b := range stores {
			seed(b.st) // full corpus before each reset
		}
		surviving := make(map[string]map[string]bool, len(stores))
		for _, b := range stores {
			if err := b.st.ResetTargetState(target); err != nil {
				t.Fatalf("%s ResetTargetState(%q): %v", b.name, target, err)
			}
			surviving[b.name] = survivingKeys(b.st)
		}
		for _, b := range stores[1:] {
			if !reflect.DeepEqual(surviving[b.name], surviving[stores[0].name]) {
				t.Errorf("reset %q: %s surviving keys = %v, %s = %v (memory matcher must equal SQL LIKE ... ESCAPE '\\')",
					target, b.name, sortedKeys(surviving[b.name]), stores[0].name, sortedKeys(surviving[stores[0].name]))
			}
		}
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
