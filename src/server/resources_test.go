package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"fire_starter/src/agent"
	"fire_starter/src/api"
	"fire_starter/src/matrix"
)

func newStoreTestServer(t *testing.T) (*Server, *fakeRunner, *httptest.Server, matrix.Store) {
	t.Helper()
	t.Chdir(t.TempDir())
	st := matrix.NewMemoryStore()
	fr := &fakeRunner{}
	srv, err := New(WithRunner(fr), WithWebHandler(nil), WithStore(st), WithMaxScans(3))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, fr, ts, st
}

// seedMemoryScan registers a live registry entry directly (same package),
// bypassing StartScan so tests pin handler behavior against exact state.
func seedMemoryScan(srv *Server, id string, mutate func(*scan)) *scan {
	sc := &scan{
		id:     id,
		cfg:    agent.Config{Target: "http://" + id + ".test", Provider: "openrouter", Model: "openai/gpt-4o"},
		status: api.StatusRunning,
		subs:   make(map[chan api.WorkerEvent]struct{}),
	}
	if mutate != nil {
		mutate(sc)
	}
	srv.mu.Lock()
	srv.scans[id] = sc
	srv.order = append(srv.order, id)
	srv.mu.Unlock()
	return sc
}

func bodyMap(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("response body is not a JSON object: %v\nbody: %s", err, body)
	}
	return m
}

func mustGet(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// ── kg ───────────────────────────────────────────────────────────────────────

func TestScanKGEndpoint(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()
	kg := []byte(`{"v":1,"targets":{},"vulnerability_records":[]}`)

	seedMemoryScan(srv, "s-mem", func(sc *scan) { sc.lastKG = kg })
	rec := mustGet(t, h, "/api/v1/scans/s-mem/kg")
	if rec.Code != http.StatusOK || rec.Body.String() != string(kg) {
		t.Fatalf("memory kg = (%d, %q), want 200 %q", rec.Code, rec.Body.String(), kg)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("memory kg content-type = %q", ct)
	}

	seedMemoryScan(srv, "s-nokg", nil)
	rec = mustGet(t, h, "/api/v1/scans/s-nokg/kg")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "knowledge graph not available yet" {
		t.Fatalf("no-kg = (%d, %q), want 404 knowledge graph not available yet", rec.Code, rec.Body.String())
	}

	rec = mustGet(t, h, "/api/v1/scans/nope/kg")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "scan not found" {
		t.Fatalf("unknown = (%d, %q), want 404 scan not found", rec.Code, rec.Body.String())
	}

	if err := st.CreateScan(matrix.StoredScan{ID: "s-stkg", Target: "http://x.test", Status: "finished", LastKGJSON: kg}); err != nil {
		t.Fatal(err)
	}
	rec = mustGet(t, h, "/api/v1/scans/s-stkg/kg")
	if rec.Code != http.StatusOK || rec.Body.String() != string(kg) {
		t.Fatalf("store kg = (%d, %q), want 200 exact store bytes", rec.Code, rec.Body.String())
	}

	if err := st.CreateScan(matrix.StoredScan{ID: "s-badkg", Target: "http://x.test", Status: "finished", LastKGJSON: []byte("{not json")}); err != nil {
		t.Fatal(err)
	}
	rec = mustGet(t, h, "/api/v1/scans/s-badkg/kg")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "knowledge graph not available yet" {
		t.Fatalf("corrupt kg = (%d, %q), want 404 knowledge graph not available yet", rec.Code, rec.Body.String())
	}
}

// ── logs ─────────────────────────────────────────────────────────────────────

func TestScanLogsEndpoint(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()

	seedMemoryScan(srv, "s-logs", func(sc *scan) {
		sc.logs = []api.LogEntry{
			{Category: api.LogCategoryTools, Text: "ran decision_port_scanning"},
			{Category: api.LogCategoryGeneral, Text: "second"},
		}
	})
	rec := mustGet(t, h, "/api/v1/scans/s-logs/logs")
	if rec.Code != http.StatusOK {
		t.Fatalf("logs = %d, want 200", rec.Code)
	}
	var got struct {
		Logs []api.LogEntry `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode logs: %v (%q)", err, rec.Body.String())
	}
	if len(got.Logs) != 2 || got.Logs[0].Text != "ran decision_port_scanning" || got.Logs[1].Category != api.LogCategoryGeneral {
		t.Fatalf("logs payload = %+v", got.Logs)
	}

	rec = mustGet(t, h, "/api/v1/scans/nope/logs")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "scan not found" {
		t.Fatalf("unknown logs = (%d, %q)", rec.Code, rec.Body.String())
	}

	if err := st.CreateScan(matrix.StoredScan{ID: "s-stlogs", Target: "http://x.test", Status: "finished"}); err != nil {
		t.Fatal(err)
	}
	rec = mustGet(t, h, "/api/v1/scans/s-stlogs/logs")
	if rec.Code != http.StatusOK || rec.Body.String() != `{"logs":[]}`+"\n" {
		t.Fatalf("store-only logs = (%d, %q), want {\"logs\":[]}", rec.Code, rec.Body.String())
	}
}

// ── config ───────────────────────────────────────────────────────────────────

func TestScanConfigEndpoint(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()

	seedMemoryScan(srv, "s-cfg", func(sc *scan) {
		sc.cfg = agent.Config{
			Target:      "http://secret.test",
			APIKey:      "sk-super-secret",
			Credentials: []agent.Credential{{Username: "alice", Password: "hunter2"}},
		}
	})
	rec := mustGet(t, h, "/api/v1/scans/s-cfg/config")
	if rec.Code != http.StatusOK {
		t.Fatalf("config = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); strings.Contains(body, "sk-super-secret") || strings.Contains(body, "hunter2") {
		t.Fatalf("config leaked secrets: %s", body)
	}
	var cfg api.ScanConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if cfg.APIKey != "****" || len(cfg.Credentials) != 1 || cfg.Credentials[0].Password != "****" || cfg.Credentials[0].Username != "alice" || cfg.Target != "http://secret.test" {
		t.Fatalf("redacted config = %+v", cfg)
	}

	// Store path: ConfigJSON is stored already redacted by CreateScan; the
	// fixture mirrors exactly what production persists.
	if err := st.CreateScan(matrix.StoredScan{
		ID:         "s-stcfg",
		Target:     "http://stored.test",
		Status:     "finished",
		ConfigJSON: `{"target":"http://stored.test","api_key":"****","credentials":[{"username":"bob","password":"****"}]}`,
	}); err != nil {
		t.Fatal(err)
	}
	rec = mustGet(t, h, "/api/v1/scans/s-stcfg/config")
	if rec.Code != http.StatusOK {
		t.Fatalf("store config = %d, want 200", rec.Code)
	}
	var scfg api.ScanConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &scfg); err != nil {
		t.Fatalf("decode store config: %v", err)
	}
	if scfg.APIKey != "****" || len(scfg.Credentials) != 1 || scfg.Credentials[0].Password != "****" || scfg.Credentials[0].Username != "bob" {
		t.Fatalf("store redacted config = %+v", scfg)
	}

	rec = mustGet(t, h, "/api/v1/scans/nope/config")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "scan not found" {
		t.Fatalf("unknown config = (%d, %q)", rec.Code, rec.Body.String())
	}
}

// Restarted scans are hydrated from the store before the registry serves
// requests: the config endpoint must surface the full stored (redacted)
// config, not the three identity columns hydrateFromStore used to keep.
func TestScanConfigHydratedFromStore(t *testing.T) {
	t.Chdir(t.TempDir())
	st := matrix.NewMemoryStore()
	full := agent.Config{
		Target: "http://hydrated.test", Provider: "openrouter", Model: "openai/gpt-4o",
		MaxIters: 42, EfficiencyMode: true, OOBPublicHost: "oob.example:8443",
		APIKey:      "sk-real-secret",
		Credentials: []agent.Credential{{Username: "carol", Password: "pw"}},
	}
	// Production persists the config redacted (server.go CreateScan).
	if err := st.CreateScan(matrix.StoredScan{ID: "s-hyd", Target: "http://hydrated.test", Status: "finished", ConfigJSON: redactConfigJSON(full)}); err != nil {
		t.Fatal(err)
	}
	srv, err := New(WithRunner(&fakeRunner{}), WithWebHandler(nil), WithStore(st))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec := mustGet(t, srv.Handler(), "/api/v1/scans/s-hyd/config")
	if rec.Code != http.StatusOK {
		t.Fatalf("hydrated config = %d, want 200 (%q)", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); strings.Contains(body, "sk-real-secret") || strings.Contains(body, "pw") {
		t.Fatalf("hydrated config leaked secrets: %s", body)
	}
	var cfg api.ScanConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.APIKey != "****" || len(cfg.Credentials) != 1 || cfg.Credentials[0].Password != "****" || cfg.Credentials[0].Username != "carol" {
		t.Fatalf("hydrated redaction = %+v", cfg)
	}
	if cfg.MaxIters != 42 || !cfg.EfficiencyMode || cfg.OOBPublicHost != "oob.example:8443" || cfg.Target != "http://hydrated.test" {
		t.Fatalf("hydrated config lost fields: %+v", cfg)
	}
}

// ── findings ─────────────────────────────────────────────────────────────────

func seedFindings(t *testing.T, st matrix.Store) {
	t.Helper()
	ev := matrix.VulnEvidence{PoCResponse: "r1", PoCStatus: 200, CVSSVector: "CVSS:3.1/AV:N", CVSSScore: 7.5, AttackTechnique: "T1190"}
	if err := st.LogVulnerabilityWithStatus("V-1", "t.example:8080", "SQL injection in login form", "code-1", "yes", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityHigh, ev); err != nil {
		t.Fatal(err)
	}
	ev2 := matrix.VulnEvidence{PoCResponse: "r2", PoCStatus: 201, CVSSVector: "CVSS:3.1/AV:N", CVSSScore: 9.8, AttackTechnique: "T1190"}
	if err := st.LogVulnerabilityWithStatus("V-2", "t.example", "SQL injection in login form", "code-2", "yes", matrix.VulnerabilityStatusConfirmed, matrix.VulnerabilitySeverityCritical, ev2); err != nil {
		t.Fatal(err)
	}
	if err := st.LogVulnerabilityWithStatus("V-3", "other.example", "Open redirect on /next", "code-3", "no", matrix.VulnerabilityStatusDisproven, matrix.VulnerabilitySeverityLow, matrix.VulnEvidence{}); err != nil {
		t.Fatal(err)
	}
	if err := st.LogVulnerabilityWithStatus("V-4", "t.example", "Server version disclosure", "code-4", "no", matrix.VulnerabilityStatusInformational, matrix.VulnerabilitySeverityInformational, matrix.VulnEvidence{}); err != nil {
		t.Fatal(err)
	}
}

func findingIDs(t *testing.T, body string) []string {
	t.Helper()
	var got struct {
		Findings []api.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decode findings: %v (%q)", err, body)
	}
	ids := make([]string, 0, len(got.Findings))
	for _, f := range got.Findings {
		ids = append(ids, f.VulnID)
	}
	sort.Strings(ids)
	return ids
}

func TestFindingsEndpoint(t *testing.T) {
	srv, _, ts, st := newStoreTestServer(t)
	seedFindings(t, st)
	h := srv.Handler()

	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}

	// Default: deduped, resolved-only (confirmed/informational). V-1/V-2 are
	// one logical finding (same portless host + canonical text); the
	// confirmed V-2 survives.
	rec := get("/api/v1/findings")
	if rec.Code != http.StatusOK {
		t.Fatalf("findings = %d, want 200 (%q)", rec.Code, rec.Body.String())
	}
	if ids := findingIDs(t, rec.Body.String()); !reflect.DeepEqual(ids, []string{"V-2", "V-4"}) {
		t.Fatalf("default findings = %v, want [V-2 V-4] (%q)", ids, rec.Body.String())
	}
	var got struct {
		Findings []api.Finding `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, f := range got.Findings {
		if f.VulnID != "V-2" {
			continue
		}
		// Survivor keeps its own evidence columns; snake_case wire keys.
		if f.Status != "confirmed" || f.Severity != "critical" || f.PoCStatus != 201 || f.PoCResponse != "r2" || f.CVSSScore != 9.8 || f.AttackTechnique != "T1190" || f.TargetDomain != "t.example" {
			t.Fatalf("V-2 mapping = %+v", f)
		}
	}

	rec = get("/api/v1/findings?include_disproven=true")
	if ids := findingIDs(t, rec.Body.String()); !reflect.DeepEqual(ids, []string{"V-2", "V-3", "V-4"}) {
		t.Fatalf("include_disproven findings = %v, want [V-2 V-3 V-4]", ids)
	}

	rec = get("/api/v1/findings?target=t.example")
	if ids := findingIDs(t, rec.Body.String()); !reflect.DeepEqual(ids, []string{"V-2", "V-4"}) {
		t.Fatalf("target-filtered findings = %v, want [V-2 V-4]", ids)
	}

	rec = get("/api/v1/findings?status=confirmed")
	if ids := findingIDs(t, rec.Body.String()); !reflect.DeepEqual(ids, []string{"V-2"}) {
		t.Fatalf("status-filtered findings = %v, want [V-2]", ids)
	}

	rec = get("/api/v1/findings?severity=informational")
	if ids := findingIDs(t, rec.Body.String()); !reflect.DeepEqual(ids, []string{"V-4"}) {
		t.Fatalf("severity-filtered findings = %v, want [V-4]", ids)
	}

	rec = get("/api/v1/findings?status=disproven&include_disproven=true")
	if ids := findingIDs(t, rec.Body.String()); !reflect.DeepEqual(ids, []string{"V-3"}) {
		t.Fatalf("disproven findings = %v, want [V-3]", ids)
	}

	rec = get("/api/v1/findings?status=bogus")
	if rec.Code != http.StatusBadRequest || bodyMap(t, rec.Body.String())["error"] != "invalid status value: bogus" {
		t.Fatalf("bad status = (%d, %q)", rec.Code, rec.Body.String())
	}
	rec = get("/api/v1/findings?severity=bogus")
	if rec.Code != http.StatusBadRequest || bodyMap(t, rec.Body.String())["error"] != "invalid severity value: bogus" {
		t.Fatalf("bad severity = (%d, %q)", rec.Code, rec.Body.String())
	}
	_ = ts
}

func TestFindingsEndpointNoStore(t *testing.T) {
	srv, _, ts := newTestServer(t)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/findings", nil))
	if rec.Code != http.StatusServiceUnavailable || bodyMap(t, rec.Body.String())["error"] != "store not configured" {
		t.Fatalf("no-store findings = (%d, %q), want 503 store not configured", rec.Code, rec.Body.String())
	}
	_ = ts
}

// ── targets + sitemap ────────────────────────────────────────────────────────

func TestTargetsAndSitemapEndpoint(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()

	sm := matrix.NewSiteMap("a.example")
	if err := sm.AddURL("http://a.example/login", "POST", 200, "text/html", []string{"user", "pass"}); err != nil {
		t.Fatal(err)
	}
	if err := sm.AddURL("http://a.example/", "GET", 200, "text/html", nil); err != nil {
		t.Fatal(err)
	}
	smJSON, err := json.Marshal(sm)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTargetState(matrix.StoredTargetState{
		TargetDomain: "a.example", Type: "web", CurrentPhase: "scanning-enumeration", Score: 5,
		OpenPorts: []int{80, 443}, Tokens: []string{"tok-1"},
		ExecutedTools: []string{"decision_port_scanning", "decision_tls_configuration_audit"},
		Credentials:   []matrix.CredentialInfo{{Username: "u", Password: "p"}},
		PortServices:  map[int]string{80: "http", 443: "https"},
		SiteMapJSON:   string(smJSON),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTargetState(matrix.StoredTargetState{
		TargetDomain: "z.example", Type: "network", CurrentPhase: "reconnaissance", Score: 9,
	}); err != nil {
		t.Fatal(err)
	}

	rec := mustGet(t, h, "/api/v1/targets")
	if rec.Code != http.StatusOK {
		t.Fatalf("targets = %d, want 200", rec.Code)
	}
	var got struct {
		Targets []api.TargetState `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode targets: %v (%q)", err, rec.Body.String())
	}
	if len(got.Targets) != 2 {
		t.Fatalf("targets = %+v, want 2 rows", got.Targets)
	}
	if got.Targets[0].Target != "z.example" || got.Targets[0].Score != 9 {
		t.Fatalf("sort order wrong: %+v", got.Targets)
	}
	a := got.Targets[1]
	if a.Target != "a.example" || a.Score != 5 || a.CurrentPhase != "scanning-enumeration" {
		t.Fatalf("a.example row = %+v", a)
	}
	if !reflect.DeepEqual(a.OpenPorts, []int{80, 443}) || a.PortServices["80"] != "http" || a.PortServices["443"] != "https" {
		t.Fatalf("a.example ports = %+v %+v", a.OpenPorts, a.PortServices)
	}
	if a.SitemapNodes != 2 || a.ExecutedToolsCount != 2 {
		t.Fatalf("a.example counts = %d %d, want 2 2", a.SitemapNodes, a.ExecutedToolsCount)
	}
	if len(a.Credentials) != 1 || a.Credentials[0].Username != "u" || a.Credentials[0].Password != "p" || len(a.Tokens) != 1 || a.Tokens[0] != "tok-1" {
		t.Fatalf("a.example creds/tokens = %+v %+v", a.Credentials, a.Tokens)
	}
	if !reflect.DeepEqual(a.ExecutedTechniques, []string{"decision_port_scanning", "decision_tls_configuration_audit"}) {
		t.Fatalf("a.example executed_techniques = %+v, want seeded names", a.ExecutedTechniques)
	}

	rec = mustGet(t, h, "/api/v1/targets/a.example/sitemap")
	if rec.Code != http.StatusOK {
		t.Fatalf("sitemap = (%d, %q)", rec.Code, rec.Body.String())
	}
	var smap struct {
		Target    string          `json:"target"`
		NodeCount int             `json:"node_count"`
		SiteMap   json.RawMessage `json:"site_map"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &smap); err != nil {
		t.Fatalf("decode sitemap: %v (%q)", err, rec.Body.String())
	}
	if smap.Target != "a.example" || smap.NodeCount != 2 {
		t.Fatalf("sitemap envelope = %+v", smap)
	}
	var rawSM struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal(smap.SiteMap, &rawSM); err != nil || rawSM.Host != "a.example" {
		t.Fatalf("raw site_map = %s (err %v)", smap.SiteMap, err)
	}

	rec = mustGet(t, h, "/api/v1/targets/nope.example/sitemap")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "target not found" {
		t.Fatalf("unknown sitemap = (%d, %q)", rec.Code, rec.Body.String())
	}
	rec = mustGet(t, h, "/api/v1/targets/z.example/sitemap")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "sitemap not available" {
		t.Fatalf("no-sitemap = (%d, %q)", rec.Code, rec.Body.String())
	}

	// Corrupt stored tree -> 404 "sitemap not available", same posture as the
	// corrupt-kg case (never a broken JSON envelope).
	if err := st.SaveTargetState(matrix.StoredTargetState{TargetDomain: "corrupt.example", Type: "web", CurrentPhase: "reconnaissance", SiteMapJSON: "{broken"}); err != nil {
		t.Fatal(err)
	}
	rec = mustGet(t, h, "/api/v1/targets/corrupt.example/sitemap")
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "sitemap not available" {
		t.Fatalf("corrupt sitemap = (%d, %q)", rec.Code, rec.Body.String())
	}
}

// ── modules / defaults / info / openapi ──────────────────────────────────────

func TestModulesEndpoint(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	rec := mustGet(t, srv.Handler(), "/api/v1/modules")
	if rec.Code != http.StatusOK {
		t.Fatalf("modules = %d, want 200", rec.Code)
	}
	var got struct {
		Modules []api.ModuleInfo `json:"modules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode modules: %v", err)
	}
	if len(got.Modules) == 0 {
		t.Fatal("module catalog is empty")
	}
	for i := 1; i < len(got.Modules); i++ {
		if got.Modules[i-1].Identifier > got.Modules[i].Identifier {
			t.Fatalf("catalog not sorted by identifier at %d: %q > %q", i, got.Modules[i-1].Identifier, got.Modules[i].Identifier)
		}
	}
	ids := map[string]bool{}
	withAttackID := 0
	for _, m := range got.Modules {
		if m.Name == "" || m.Identifier == "" || m.Technique == "" || m.Description == "" {
			t.Fatalf("module missing identity fields: %+v", m)
		}
		if m.AttackID != "" {
			withAttackID++
		}
		ids[m.Name] = true
	}
	if withAttackID == 0 {
		t.Fatal("no module carries an attack_id")
	}
	if !ids["decision_port_scanning"] {
		t.Fatalf("catalog missing decision_port_scanning; has %d modules", len(got.Modules))
	}
}

func TestConfigDefaultsEndpoint(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	rec := mustGet(t, srv.Handler(), "/api/v1/config/defaults")
	if rec.Code != http.StatusOK {
		t.Fatalf("defaults = %d, want 200", rec.Code)
	}
	var got api.ScanConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode defaults: %v", err)
	}
	if !reflect.DeepEqual(got, api.DefaultScanConfig()) {
		t.Fatalf("defaults drift: got %+v, want %+v", got, api.DefaultScanConfig())
	}
	if got.Model != "openai/gpt-4o" {
		t.Fatalf("default model = %q", got.Model)
	}
}

func TestServerInfoEndpoint(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	seedMemoryScan(srv, "s-run", nil) // status running
	rec := mustGet(t, srv.Handler(), "/api/v1/server/info")
	if rec.Code != http.StatusOK {
		t.Fatalf("info = %d, want 200", rec.Code)
	}
	var info api.ServerInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.Backend != "memory" || info.MaxScans != 3 || info.ActiveScans != 1 || info.Version == "" {
		t.Fatalf("info = %+v", info)
	}
}

func TestServerInfoNoStoreBackendNone(t *testing.T) {
	srv, _, ts := newTestServer(t)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/server/info", nil))
	var info api.ServerInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.Backend != "none" {
		t.Fatalf("no-store backend = %q, want none", info.Backend)
	}
	_ = ts
}

func TestOpenAPIEndpoint(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	rec := mustGet(t, srv.Handler(), "/api/v1/openapi.json")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("openapi = (%d, %q)", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !json.Valid(rec.Body.Bytes()) {
		t.Fatal("openapi.json is not valid JSON")
	}
	var doc struct {
		Paths map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/v1/scans/{id}/kg", "/api/v1/findings", "/api/v1/targets", "/api/v1/modules", "/api/v1/config/defaults", "/api/v1/server/info"} {
		if _, ok := doc.Paths[p]; !ok {
			t.Errorf("served spec missing %q", p)
		}
	}
}

// GET /api/v1/openapi.yaml serves the YAML mirror of the same document.
func TestOpenAPIYAMLEndpoint(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	rec := mustGet(t, srv.Handler(), "/api/v1/openapi.yaml")
	if rec.Code != http.StatusOK {
		t.Fatalf("openapi.yaml = %d, want 200 (%q)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/yaml" {
		t.Fatalf("openapi.yaml content type = %q, want application/yaml", ct)
	}
	var doc any
	if err := yaml.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("openapi.yaml body is not valid YAML: %v", err)
	}
	m, ok := doc.(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml body is not a mapping")
	}
	paths, ok := m["paths"].(map[string]any)
	if !ok || len(paths) < 20 {
		t.Fatalf("openapi.yaml paths = %v, want >= 20 entries", paths)
	}
	if _, ok := paths["/api/v1/modules/{name}/execute"]; !ok {
		t.Fatal("openapi.yaml missing the execute path")
	}
}

// ── error-envelope unification ───────────────────────────────────────────────

func TestAPIErrorEnvelope(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()

	if err := st.CreateScan(matrix.StoredScan{ID: "s-empty", Target: "http://example.test", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		req     *http.Request
		code    int
		errBody string
	}{
		{"create invalid json", httptest.NewRequest(http.MethodPost, "/api/v1/scans", strings.NewReader("not json{")), http.StatusBadRequest, ""},
		{"create no target", httptest.NewRequest(http.MethodPost, "/api/v1/scans", strings.NewReader("{}")), http.StatusBadRequest, "target is required"},
		{"get unknown", httptest.NewRequest(http.MethodGet, "/api/v1/scans/nope", nil), http.StatusNotFound, "scan not found"},
		{"stop unknown", httptest.NewRequest(http.MethodPost, "/api/v1/scans/nope/stop", nil), http.StatusNotFound, "scan not found"},
		{"delete unknown", httptest.NewRequest(http.MethodDelete, "/api/v1/scans/nope", nil), http.StatusNotFound, "scan not found"},
		{"report not ready", httptest.NewRequest(http.MethodGet, "/api/v1/scans/s-empty/report", nil), http.StatusNotFound, "report not ready"},
		{"findings not ready", httptest.NewRequest(http.MethodGet, "/api/v1/scans/s-empty/findings.json", nil), http.StatusNotFound, "findings export not ready"},
		{"sse unknown", httptest.NewRequest(http.MethodGet, "/api/v1/scans/nope/events", nil), http.StatusNotFound, "scan not found"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, tc.req)
		if rec.Code != tc.code {
			t.Errorf("%s: code = %d, want %d (%q)", tc.name, rec.Code, tc.code, rec.Body.String())
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("%s: content-type = %q, want application/json", tc.name, ct)
		}
		m := bodyMap(t, rec.Body.String())
		if _, ok := m["error"]; !ok {
			t.Errorf("%s: body %q has no error key", tc.name, rec.Body.String())
		}
		if tc.errBody != "" && m["error"] != tc.errBody {
			t.Errorf("%s: error = %v, want %q", tc.name, m["error"], tc.errBody)
		}
	}
}

// ── module execute ──────────────────────────────────────────────────────────

// TestModuleExecuteEndpoint runs FIRST among the tests that reach the
// process-global transport install (source order), so its guard wins the
// set-once ConfigureTransport slot; later servers hitting install get the
// refuse-error (500), which the drift probe tolerates.
func TestModuleExecuteEndpoint(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	h := srv.Handler()

	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/modules/decision_port_scanning/execute", strings.NewReader(body)))
		return rec
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/modules/decision_does_not_exist/execute", strings.NewReader(`{"ip":"127.0.0.1"}`)))
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "unknown module" {
		t.Fatalf("unknown module = (%d, %q)", rec.Code, rec.Body.String())
	}

	if rec := post(`not json{`); rec.Code != http.StatusBadRequest || !strings.Contains(bodyMap(t, rec.Body.String())["error"].(string), "invalid JSON body") {
		t.Fatalf("invalid json = (%d, %q)", rec.Code, rec.Body.String())
	}

	// Loopback-only default guard rejects TEST-NET-1 (an IP literal: no DNS
	// dependency), and it rejects it BEFORE any executor/transport setup.
	if rec := post(`{"ip":"192.0.2.1"}`); rec.Code != http.StatusForbidden || !strings.HasPrefix(bodyMap(t, rec.Body.String())["error"].(string), "target out of scope:") {
		t.Fatalf("out of scope = (%d, %q)", rec.Code, rec.Body.String())
	}

	// Real module against loopback: the module outcome is data — success and
	// module-level error are both 200 envelopes; either proves the path ran.
	rec = post(`{"ip":"127.0.0.1","ports":"1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback execute = (%d, %q), want 200", rec.Code, rec.Body.String())
	}
	var out struct {
		Status string   `json:"status"`
		Result string   `json:"result"`
		Error  string   `json:"error"`
		Logs   []string `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode execute response: %v (%q)", err, rec.Body.String())
	}
	switch out.Status {
	case "success":
		if out.Result == "" {
			t.Fatal("success response missing result")
		}
	case "error":
		if out.Error == "" {
			t.Fatal("error response missing message")
		}
	default:
		t.Fatalf("execute status = %q, want success|error", out.Status)
	}
	if len(out.Logs) == 0 {
		t.Fatal("execute response carries no logs")
	}
}

func TestModuleExecuteConcurrencyCap(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	for range moduleExecConcurrency {
		srv.execSem <- struct{}{}
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/modules/decision_port_scanning/execute", strings.NewReader(`{"ip":"127.0.0.1"}`)))
	if rec.Code != http.StatusTooManyRequests || bodyMap(t, rec.Body.String())["error"] != "too many concurrent module executions" {
		t.Fatalf("saturated = (%d, %q), want 429", rec.Code, rec.Body.String())
	}
	for range moduleExecConcurrency {
		<-srv.execSem
	}
}

// ── spec ↔ mux drift probe ───────────────────────────────────────────────────

var probeMethods = map[string]bool{
	"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true, "trace": true,
}

// TestSpecRoutesAreRegistered walks every (method, path) row of the served
// OpenAPI document, substitutes seeded concrete values, and asserts the mux
// answers with anything other than the unregistered-route signature
// ("404 page not found\n"). The execute row posts an empty payload, which
// passes the guard and fails fast inside the executor (or, if an earlier
// test won the process-global transport slot, gets the 500 refuse-error) —
// neither is the unregistered signature.
func TestSpecRoutesAreRegistered(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()

	summary, err := srv.StartScan(context.Background(), agent.Config{Target: "http://seeded.example", Provider: "openrouter", Model: "openai/gpt-4o"})
	if err != nil {
		t.Fatalf("StartScan: %v", err)
	}
	sm := matrix.NewSiteMap("seeded.example")
	if err := sm.AddURL("http://seeded.example/", "GET", 200, "text/html", nil); err != nil {
		t.Fatal(err)
	}
	smJSON, err := json.Marshal(sm)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTargetState(matrix.StoredTargetState{TargetDomain: "seeded.example", Type: "web", CurrentPhase: "reconnaissance", SiteMapJSON: string(smJSON)}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/modules", nil))
	var cat struct {
		Modules []api.ModuleInfo `json:"modules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil || len(cat.Modules) == 0 {
		t.Fatalf("module catalog for probe: %v (%q)", err, rec.Body.String())
	}
	moduleName := cat.Modules[0].Name

	// Seed one real module job so the {job_id} rows probe a known id (the
	// jobs are in-memory; the probe's own POST below creates more).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/module-jobs", strings.NewReader(`{"module":"decision_port_scanning","payload":{"ip":"127.0.0.1","ports":"1"}}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("seed module job for probe: %d (%q)", rec.Code, rec.Body.String())
	}
	var seededJob struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &seededJob); err != nil || seededJob.JobID == "" {
		t.Fatalf("decode seeded module job: %v (%q)", err, rec.Body.String())
	}
	jobID := seededJob.JobID

	raw, err := api.OpenAPISpec()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	sub := func(p string) string {
		p = strings.ReplaceAll(p, "{id}", summary.ID)
		p = strings.ReplaceAll(p, "{domain}", "seeded.example")
		p = strings.ReplaceAll(p, "{name}", moduleName)
		p = strings.ReplaceAll(p, "{job_id}", jobID)
		return p
	}
	for path, methods := range doc.Paths {
		for method := range methods {
			if !probeMethods[method] {
				continue
			}
			concrete := sub(path)
			var body io.Reader
			if method == "post" {
				switch path {
				case "/api/v1/scans":
					// Valid JSON, no target -> 400 envelope, not mux 404.
					body = strings.NewReader("{}")
				case "/api/v1/modules/{name}/execute":
					// Empty payload passes the guard and fails fast inside the
					// executor ("payload missing target url/ip") -> 200 error
					// envelope; if an earlier test won the process-global
					// transport slot, the install refuses -> 500 envelope.
					// Neither is the unregistered-route signature.
					body = strings.NewReader("{}")
				case "/api/v1/module-jobs":
					// Creates a real job -> 202 (or 429 while the shared
					// execution semaphore is momentarily full from the
					// seeded jobs) — never the unregistered signature.
					body = strings.NewReader(`{"module":"decision_port_scanning"}`)
				case "/api/v1/scans/{id}/steer":
					// Running seeded scan -> 202; a terminal/unknown id -> 409/404;
					// neither is the unregistered signature.
					body = strings.NewReader(`{"message":"probe"}`)
				}
			}
			req := httptest.NewRequest(strings.ToUpper(method), concrete, body)
			if path == "/api/v1/scans/{id}/events" {
				// The SSE handler blocks until the request context ends.
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				req = req.WithContext(ctx)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusNotFound && rec.Body.String() == "404 page not found\n" {
				t.Errorf("spec row %s %s has no registered route (mux 404)", strings.ToUpper(method), concrete)
			}
		}
	}
}
