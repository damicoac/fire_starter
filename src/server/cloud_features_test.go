package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fire_starter/src/agent"
	"fire_starter/src/api"
	"fire_starter/src/matrix"
	core "fire_starter/src/modules/core"
)

func TestReadyzReflectsStoreHealth(t *testing.T) {
	fail := false
	srv, err := New(
		WithRunner(&fakeRunner{}),
		WithWebHandler(nil),
		WithReadyCheck(func(context.Context) error {
			if fail {
				return errors.New("db down")
			}
			return nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthy /readyz = %d, want 200", rec.Code)
	}

	fail = true
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy /readyz = %d, want 503", rec.Code)
	}
}

func TestServerHardeningDBURIAndBaseURLPolicy(t *testing.T) {
	fr := &fakeRunner{}
	srv, err := New(
		WithRunner(fr),
		WithWebHandler(nil),
		WithHost("0.0.0.0"),
		WithEnforceDBURI("postgres://server-locked/db"),
		WithBaseURLPolicy(false, []string{"https://llm.internal.example"}),
		WithReportsDir(""),
	)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Disallowed custom base_url rejected with 400.
	badBody, _ := json.Marshal(api.ScanConfig{
		Target:  "http://127.0.0.1",
		BaseURL: "https://attacker.evil/v1",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/scans", bytes.NewReader(badBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("disallowed base_url status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// Allowed base_url accepted, and caller-supplied db_uri is overwritten.
	okBody, _ := json.Marshal(api.ScanConfig{
		Target:  "http://127.0.0.1",
		BaseURL: "https://llm.internal.example/v1",
		DBURI:   "postgres://attacker-db/evil",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/scans", bytes.NewReader(okBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("allowed base_url status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	gotCfg := fr.lastConfig()
	if gotCfg.DBURI != "postgres://server-locked/db" {
		t.Fatalf("DBURI was not enforced: got %q", gotCfg.DBURI)
	}
	_ = srv.Shutdown(context.Background())
}

func TestPersistentStoreScanAndArtifactsAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st1, err := matrix.OpenStore("sqlite://" + dbPath)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}

	fr := &fakeRunner{}
	srv1, err := New(WithRunner(fr), WithWebHandler(nil), WithStore(st1), WithReportsDir(""))
	if err != nil {
		t.Fatal(err)
	}

	// Start scan 1 and finish it with markdown + JSON + SARIF exports on temp disk.
	sum1, err := srv1.StartScan(context.Background(), agent.Config{Target: "http://target1.local"})
	if err != nil {
		t.Fatalf("StartScan 1: %v", err)
	}
	if sum1.ID == "s1" || len(sum1.ID) < 16 {
		t.Fatalf("expected UUID scan id with persistent store, got %q", sum1.ID)
	}
	reportPath := fr.lastConfig().ReportPath
	reportDir := filepath.Dir(reportPath)
	if err := os.WriteFile(reportPath, []byte("# Executive Report\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reportDir, "fire_starter_findings.json"), []byte(`[{"vuln_id":"v1"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reportDir, "fire_starter_findings.sarif"), []byte(`{"version":"2.1.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fr.emitLast(api.WorkerEvent{Type: api.EventKG, Data: json.RawMessage(`{"v":1,"targets":{}}`)})
	fr.emitLast(api.WorkerEvent{Type: api.EventFinished, Report: "saved"})

	// Ephemeral temp dir must be cleaned up after ingest in stateless mode.
	if _, err := os.Stat(reportDir); !os.IsNotExist(err) {
		t.Errorf("expected ephemeral report dir %s to be removed", reportDir)
	}

	// Start scan 2 and leave it running to simulate a crash/restart.
	sum2, err := srv1.StartScan(context.Background(), agent.Config{Target: "http://target2.local"})
	if err != nil {
		t.Fatalf("StartScan 2: %v", err)
	}
	_ = st1.Close()

	// Re-open store in a brand new Server instance.
	st2, err := matrix.OpenStore("sqlite://" + dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })

	srv2, err := New(WithRunner(&fakeRunner{}), WithWebHandler(nil), WithStore(st2), WithReportsDir(""))
	if err != nil {
		t.Fatal(err)
	}
	h := srv2.Handler()

	// Both scans should be present; scan 2 should be marked stopped.
	got1, err := srv2.GetScan(sum1.ID)
	if err != nil || got1.Status != api.StatusFinished || !got1.ReportReady {
		t.Fatalf("hydrated scan 1 = (%+v, %v)", got1, err)
	}
	got2, err := srv2.GetScan(sum2.ID)
	if err != nil || got2.Status != api.StatusStopped {
		t.Fatalf("hydrated scan 2 = (%+v, %v), want stopped", got2, err)
	}

	// Artifacts must still be served directly from the Store after restart.
	for _, tc := range []struct {
		path        string
		wantSubstr  string
		contentType string
	}{
		{"/api/v1/scans/" + sum1.ID + "/report", "# Executive Report", "text/markdown"},
		{"/api/v1/scans/" + sum1.ID + "/findings.json", `"vuln_id":"v1"`, "application/json"},
		{"/api/v1/scans/" + sum1.ID + "/findings.sarif", `"2.1.0"`, "application/sarif+json"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", tc.path, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), tc.wantSubstr) {
			t.Errorf("GET %s body = %q, want substring %q", tc.path, rec.Body.String(), tc.wantSubstr)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, tc.contentType) {
			t.Errorf("GET %s Content-Type = %q, want %q", tc.path, ct, tc.contentType)
		}
	}
}

func TestOOBBrokerMultiplexedRoute(t *testing.T) {
	// Exercise ServePublic and controlHandler directly via httptest.ResponseRecorder
	// so the test does not depend on loopback socket permissions.
	b := &OOBBroker{
		interactions: make(map[string][]core.OOBHit),
		token:        "broker-secret",
		pathPrefix:   "/oob",
	}
	ctrl := b.controlHandler()

	// Unregistered callback -> 404 (forged callback rejected).
	rec := httptest.NewRecorder()
	b.ServePublic(rec, httptest.NewRequest(http.MethodGet, "/oob/unknown-id", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown OOB id = %d, want 404", rec.Code)
	}

	// Register ID via control handler.
	regReq := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"id":"abc123"}`))
	regReq.Header.Set("Authorization", "Bearer broker-secret")
	rec = httptest.NewRecorder()
	ctrl.ServeHTTP(rec, regReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d, want 201", rec.Code)
	}

	// Deliver public callback -> 200.
	cbReq := httptest.NewRequest(http.MethodGet, "/oob/abc123", nil)
	cbReq.RemoteAddr = "203.0.113.5:43210"
	cbReq.Header.Set("User-Agent", "target-curl/8.0")
	rec = httptest.NewRecorder()
	b.ServePublic(rec, cbReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("public callback = %d, want 200", rec.Code)
	}

	// Fetch hits via control handler -> 1 hit with parsed SourceIP.
	hitsReq := httptest.NewRequest(http.MethodGet, "/hits?ids=abc123", nil)
	hitsReq.Header.Set("Authorization", "Bearer broker-secret")
	rec = httptest.NewRecorder()
	ctrl.ServeHTTP(rec, hitsReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("hits = %d, want 200", rec.Code)
	}
	var hits []core.OOBHit
	if err := json.Unmarshal(rec.Body.Bytes(), &hits); err != nil {
		t.Fatalf("decode hits: %v", err)
	}
	if len(hits) != 1 || hits[0].SourceIP != "203.0.113.5" || hits[0].UserAgent != "target-curl/8.0" {
		t.Fatalf("unexpected hits: %+v", hits)
	}

	// Delete registration -> subsequent callbacks return 404.
	delReq := httptest.NewRequest(http.MethodDelete, "/register", strings.NewReader(`{"ids":["abc123"]}`))
	delReq.Header.Set("Authorization", "Bearer broker-secret")
	rec = httptest.NewRecorder()
	ctrl.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete registration = %d, want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	b.ServePublic(rec, httptest.NewRequest(http.MethodGet, "/oob/abc123", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted OOB id = %d, want 404", rec.Code)
	}
}

func TestValidateBaseURLTricks(t *testing.T) {
	srv, err := New(
		WithRunner(&fakeRunner{}),
		WithWebHandler(nil),
		WithBaseURLPolicy(false, []string{"https://llm.internal:8443/openai"}),
	)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{
		"",
		"https://llm.internal:8443/openai",
		"https://llm.internal:8443/openai/v1",
		"HTTPS://LLM.INTERNAL:8443/openai/v1/",
	}
	for _, u := range allowed {
		if err := srv.validateBaseURL(u); err != nil {
			t.Errorf("validateBaseURL(%q) unexpectedly rejected: %v", u, err)
		}
	}
	denied := []string{
		"http://llm.internal:8443/openai",              // scheme mismatch
		"https://llm.internal:8443/openai-evil",        // prefix collision without slash
		"https://llm.internal:8443/openai/../../admin", // path traversal out of prefix
		"https://llm.internal:8443@evil.com/openai",    // userinfo trick
		"https://llm.internal:9999/openai",             // port mismatch
		"ftp://llm.internal:8443/openai",               // disallowed scheme
	}
	for _, u := range denied {
		if err := srv.validateBaseURL(u); err == nil {
			t.Errorf("validateBaseURL(%q) unexpectedly allowed", u)
		}
	}
}

func TestPrunedScanStoreFallback(t *testing.T) {
	st := matrix.NewMemoryStore()
	if err := st.CreateScan(matrix.StoredScan{
		ID:             "archived-scan-1",
		Target:         "http://old.local",
		Status:         string(api.StatusFinished),
		ReportReady:    true,
		ReportMarkdown: "# Archived",
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := New(WithRunner(&fakeRunner{}), WithWebHandler(nil), WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the scan being pruned from the in-memory cache while remaining in Store.
	srv.mu.Lock()
	delete(srv.scans, "archived-scan-1")
	srv.order = nil
	srv.mu.Unlock()

	got, err := srv.GetScan("archived-scan-1")
	if err != nil || got.ID != "archived-scan-1" || !got.ReportReady {
		t.Fatalf("GetScan store fallback = (%+v, %v)", got, err)
	}
	if err := srv.DeleteScan("archived-scan-1"); err != nil {
		t.Fatalf("DeleteScan store fallback: %v", err)
	}
	if _, err := srv.GetScan("archived-scan-1"); err == nil {
		t.Fatal("expected deleted archived scan to 404")
	}
}

func TestFinishedBroadcastHasArtifactsReady(t *testing.T) {
	st := matrix.NewMemoryStore()
	fr := &fakeRunner{}
	srv, err := New(WithRunner(fr), WithWebHandler(nil), WithStore(st), WithReportsDir(""))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	sum, err := srv.StartScan(context.Background(), agent.Config{Target: "http://race.local"})
	if err != nil {
		t.Fatal(err)
	}
	// Subscribe directly to the scan's broadcast channel to verify that the
	// instant EventFinished arrives, /report already returns 200 OK.
	ch := make(chan api.WorkerEvent, 4)
	srv.mu.Lock()
	srv.scans[sum.ID].subs[ch] = struct{}{}
	srv.mu.Unlock()

	reportPath := fr.lastConfig().ReportPath
	if err := os.WriteFile(reportPath, []byte("# Ready Before Broadcast"), 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		fr.emitLast(api.WorkerEvent{Type: api.EventFinished, Report: "done"})
	}()

	ev := <-ch
	if ev.Type != api.EventFinished {
		t.Fatalf("expected EventFinished, got %s", ev.Type)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/"+sum.ID+"/report", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "# Ready Before Broadcast" {
		t.Fatalf("immediate GET /report on finished = (%d, %q), want (200, # Ready Before Broadcast)", rec.Code, rec.Body.String())
	}
	<-done
}

func TestOOBBrokerEndToEndWithOOBManager(t *testing.T) {
	broker, err := NewOOBBroker("")
	if err != nil {
		t.Fatalf("NewOOBBroker: %v", err)
	}
	t.Cleanup(func() { _ = broker.Close(context.Background()) })

	for _, kv := range broker.WorkerEnv() {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			t.Setenv(k, v)
		}
	}

	srv, err := New(WithRunner(&fakeRunner{}), WithWebHandler(nil), WithOOBBroker(broker))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	mgr := &core.OOBManager{PublicHost: "scanner.example.com"}
	if err := mgr.StartOOBReceiver("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBReceiver: %v", err)
	}
	payloadURL, id := mgr.GenerateOOBPayload()
	if id == "" || payloadURL != "scanner.example.com/oob/"+id {
		t.Fatalf("GenerateOOBPayload = (%q, %q), want scanner.example.com/oob/<id>", payloadURL, id)
	}

	// Deliver external callback through the main Server handler's /oob/{id} route.
	cbReq := httptest.NewRequest(http.MethodGet, "/oob/"+id, nil)
	cbReq.RemoteAddr = "198.51.100.42:55555"
	cbReq.Header.Set("User-Agent", "blind-ssrf-target")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, cbReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /oob/%s = %d, want 200", id, rec.Code)
	}

	hits := mgr.Hits(id)
	if len(hits) != 1 || hits[0].SourceIP != "198.51.100.42" || hits[0].UserAgent != "blind-ssrf-target" {
		t.Fatalf("OOBManager.Hits(%s) = %+v", id, hits)
	}

	mgr.StopOOBReceiver()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oob/"+id, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /oob/%s after StopOOBReceiver = %d, want 404", id, rec.Code)
	}
}

// TestInProcessExecuteInstallsOOBBrokerSeam proves the server-side wiring:
// a Server built with a broker installs its coordinates into the core seam
// and one sync module execute runs end-to-end. The loopback port scan needs
// no OOB callbacks, so this is a wiring smoke only — a full callback proof
// needs a non-loopback public host, which a test cannot bind.
func TestInProcessExecuteInstallsOOBBrokerSeam(t *testing.T) {
	broker, err := NewOOBBroker("")
	if err != nil {
		t.Fatalf("NewOOBBroker: %v", err)
	}
	t.Cleanup(func() { _ = broker.Close(context.Background()) })
	t.Cleanup(func() { core.ConfigureOOBBroker("", "", "") })

	srv, err := New(WithRunner(&fakeRunner{}), WithWebHandler(nil), WithOOBBroker(broker))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/decision_port_scanning/execute", strings.NewReader(`{"ip":"127.0.0.1","ports":"1"}`))
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync execute = %d, want 200 (%q)", rec.Code, rec.Body.String())
	}
	var out struct {
		Status string   `json:"status"`
		Logs   []string `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode execute response: %v (%q)", err, rec.Body.String())
	}
	if out.Status != "success" {
		t.Fatalf("execute status = %q, want success (%q)", out.Status, rec.Body.String())
	}
}

// Non-loopback binds serve the API unauthenticated: open access on any bind
// address (public deployments front the server with an authenticating proxy).
func TestNonLoopbackBindServesUnauthenticated(t *testing.T) {
	srv, err := New(WithRunner(&fakeRunner{}), WithWebHandler(nil), WithHost("0.0.0.0"))
	if err != nil {
		t.Fatalf("New on non-loopback bind: %v", err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/scans without auth = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}

	// A bearer header is simply ignored now.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/scans", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/scans with wrong bearer = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	_ = srv.Shutdown(context.Background())
}

func TestValidBearerToken(t *testing.T) {
	reqWith := func(hdr string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/scans", nil)
		if hdr != "" {
			r.Header.Set("Authorization", hdr)
		}
		return r
	}
	if !validBearerToken(reqWith("Bearer secret-123"), "secret-123") {
		t.Fatal("expected matching Bearer token to pass")
	}
	if validBearerToken(reqWith("Bearer wrong"), "secret-123") {
		t.Fatal("expected mismatched Bearer token to fail")
	}
	if validBearerToken(reqWith("Basic secret-123"), "secret-123") {
		t.Fatal("expected non-Bearer scheme to fail")
	}
	if validBearerToken(reqWith(""), "secret-123") {
		t.Fatal("expected missing Authorization header to fail")
	}
	if validBearerToken(reqWith("Bearer "), "") {
		t.Fatal("expected empty server token never to match empty Bearer header")
	}
}

func TestServeScanArtifactMessagesAndFallback(t *testing.T) {
	st := matrix.NewMemoryStore()
	srv, err := New(WithRunner(&fakeRunner{}), WithWebHandler(nil), WithStore(st), WithReportsDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Seed a scan with no artifacts yet -> distinct 404 messages.
	if err := st.CreateScan(matrix.StoredScan{ID: "s-empty", Target: "http://example.test", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/s-empty/report", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "report not ready") {
		t.Fatalf("GET report = (%d, %q), want 404 report not ready", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/s-empty/findings.json", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "findings export not ready") {
		t.Fatalf("GET findings.json = (%d, %q), want 404 findings export not ready", rec.Code, rec.Body.String())
	}

	// Populate artifacts in store -> served from store fallback with proper Content-Type.
	if err := st.SaveScanArtifacts("s-empty", "# Stored Report", `{"findings":[]}`, `{"version":"2.1.0"}`); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/s-empty/report", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "# Stored Report" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/markdown") {
		t.Fatalf("GET stored report = (%d, %q, %q)", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/s-empty/findings.sarif", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"version":"2.1.0"}` || rec.Header().Get("Content-Type") != "application/sarif+json" {
		t.Fatalf("GET stored sarif = (%d, %q, %q)", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
}
