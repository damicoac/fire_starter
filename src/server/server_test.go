package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/api"
)

// fakeStopper records Close calls; closeFn (if set) runs once before
// closing to simulate slow worker shutdowns.
type fakeStopper struct {
	mu      sync.Mutex
	closed  bool
	closeFn func()
}

func (f *fakeStopper) Close() error {
	f.mu.Lock()
	already := f.closed
	f.closed = true
	fn := f.closeFn
	f.mu.Unlock()
	if already {
		return nil
	}
	if fn != nil {
		fn()
	}
	return nil
}

func (f *fakeStopper) wasClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// fakeRunner records started scans and hands tests the emit function of the
// most recent scan. startHook (if set) runs synchronously inside start —
// before recording — to hold the spawn window open for race tests.
type fakeRunner struct {
	mu        sync.Mutex
	started   []agent.Config
	emits     []func(api.WorkerEvent)
	stoppers  []*fakeStopper
	failStart error
	startHook func()
}

func (f *fakeRunner) start(_ context.Context, cfg agent.Config, emit func(api.WorkerEvent)) (io.Closer, error) {
	f.mu.Lock()
	fail := f.failStart
	hook := f.startHook
	f.mu.Unlock()
	if fail != nil {
		return nil, fail
	}
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, cfg)
	f.emits = append(f.emits, emit)
	st := &fakeStopper{}
	f.stoppers = append(f.stoppers, st)
	return st, nil
}

func (f *fakeRunner) startCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.started)
}

func (f *fakeRunner) lastConfig() agent.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started[len(f.started)-1]
}

func (f *fakeRunner) lastStopper() *fakeStopper {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stoppers[len(f.stoppers)-1]
}

// emitLast applies an event to the most recent scan.
func (f *fakeRunner) emitLast(ev api.WorkerEvent) {
	f.mu.Lock()
	emit := f.emits[len(f.emits)-1]
	f.mu.Unlock()
	emit(ev)
}

func newTestServer(t *testing.T) (*Server, *fakeRunner, *httptest.Server) {
	t.Helper()
	t.Chdir(t.TempDir())
	fr := &fakeRunner{}
	// WithWebHandler(nil): API-only tests stay independent of the embedded
	// web client (per the option's documented intent).
	srv, err := New(WithRunner(fr), WithWebHandler(nil))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, fr, ts
}

func postScan(t *testing.T, ts *httptest.Server, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/scans", strings.NewReader(body))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /scans: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func decodeSummary(t *testing.T, resp *http.Response) api.ScanSummary {
	t.Helper()
	var sum api.ScanSummary
	if err := json.NewDecoder(resp.Body).Decode(&sum); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	return sum
}

type eventRec struct {
	event string
	data  string
}

// readUntil streams the SSE endpoint, collecting events, and closes the
// connection once wantEvent arrives (or after a timeout).
func readUntil(t *testing.T, url string, wantEvent string) []eventRec {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()

	var got []eventRec
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = api.ReadEvents(resp.Body, func(event string, data []byte) error {
			got = append(got, eventRec{event, string(data)})
			if event == wantEvent {
				cancel()
			}
			return nil
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for %q event; got %d events", wantEvent, len(got))
	}
	return got
}

// readN streams the SSE endpoint and collects exactly n events (in-order),
// cancelling the request after the nth. Post-cancel stragglers already in
// the client buffer are truncated away.
func readN(t *testing.T, url string, n int) []eventRec {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()

	var got []eventRec
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = api.ReadEvents(resp.Body, func(event string, data []byte) error {
			got = append(got, eventRec{event, string(data)})
			if len(got) >= n {
				cancel()
			}
			return nil
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout reading %d events; got %d", n, len(got))
	}
	if len(got) > n {
		got = got[:n]
	}
	return got
}

func TestCreateScanAppliesDefaultsAndOverridesReportPath(t *testing.T) {
	_, fr, ts := newTestServer(t)

	resp := postScan(t, ts, `{"target":"http://127.0.0.1","provider":"openrouter"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	sum := decodeSummary(t, resp)
	if sum.ID != "s1" || sum.Status != api.StatusRunning || sum.Target != "http://127.0.0.1" {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.FinishedAt != nil {
		t.Fatalf("running scan must omit finished_at")
	}
	if fr.startCount() != 1 {
		t.Fatalf("runner started %d scans, want 1", fr.startCount())
	}
	cfg := fr.lastConfig()
	if cfg.ReportPath != "reports/s1/report.md" {
		t.Fatalf("report_path = %q, want reports/s1/report.md", cfg.ReportPath)
	}
	if cfg.Provider != "openrouter" || cfg.Model != "openai/gpt-4o" || cfg.MaxIters != 50 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if !cfg.EfficiencyMode {
		t.Fatalf("efficiency_mode default true lost, got %+v", cfg)
	}
	if cfg.DBURI != "" {
		t.Fatalf("db_uri default must stay empty (InitDB resolves the DSN chain): %q", cfg.DBURI)
	}
	if cfg.IPWhitelist == nil || cfg.TargetDomains == nil || cfg.Credentials == nil {
		t.Fatalf("slices must be non-nil: %+v", cfg)
	}
}

func TestCreateScanExplicitFalseSurvives(t *testing.T) {
	_, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"x","efficiency_mode":false,"max_iters":7}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	cfg := fr.lastConfig()
	if cfg.EfficiencyMode {
		t.Fatal("explicit efficiency_mode=false must survive")
	}
	if cfg.MaxIters != 7 {
		t.Fatalf("max_iters = %d, want 7", cfg.MaxIters)
	}
}

func TestCreateScanValidation(t *testing.T) {
	_, fr, ts := newTestServer(t)

	resp := postScan(t, ts, `{"target":"   "}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty target status = %d, want 400", resp.StatusCode)
	}
	resp = postScan(t, ts, `{invalid`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid JSON status = %d, want 400", resp.StatusCode)
	}
	if fr.startCount() != 0 {
		t.Fatalf("runner must not be invoked on validation failure")
	}
}

func TestStartScanRunnerFailureLeavesRegistryClean(t *testing.T) {
	t.Chdir(t.TempDir())
	fr := &fakeRunner{failStart: fmt.Errorf("boom")}
	srv, err := New(WithRunner(fr))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = srv.StartScan(context.Background(), agent.Config{Target: "x"})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want start failure", err)
	}
	if got := srv.ListScans(); len(got) != 0 {
		t.Fatalf("registry must be empty after failed start, got %d", len(got))
	}
}

func TestListScansNewestFirst(t *testing.T) {
	t.Chdir(t.TempDir())
	// Cap raised to 3 so the three never-finishing scans below are all
	// admitted; the cap itself is covered by TestMaxScansCap.
	srv, err := New(WithRunner(&fakeRunner{}), WithMaxScans(3))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	for _, target := range []string{"a", "b", "c"} {
		resp := postScan(t, ts, fmt.Sprintf(`{"target":%q}`, target))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create %s: status %d", target, resp.StatusCode)
		}
	}
	resp, err := http.Get(ts.URL + "/api/v1/scans")
	if err != nil {
		t.Fatalf("GET list: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		Scans []api.ScanSummary `json:"scans"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Scans) != 3 {
		t.Fatalf("got %d scans, want 3", len(body.Scans))
	}
	want := []string{"s3", "s2", "s1"}
	for i, id := range want {
		if body.Scans[i].ID != id {
			t.Fatalf("scans[%d].ID = %s, want %s", i, body.Scans[i].ID, id)
		}
	}
}

func TestGetScanAnd404(t *testing.T) {
	_, _, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	resp2, err := http.Get(ts.URL + "/api/v1/scans/" + sum.ID)
	if err != nil {
		t.Fatalf("GET detail: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp2.StatusCode)
	}
	got := decodeSummary(t, resp2)
	if got.ID != sum.ID || got.Target != "http://127.0.0.1" {
		t.Fatalf("detail = %+v", got)
	}

	resp3, err := http.Get(ts.URL + "/api/v1/scans/nope")
	if err != nil {
		t.Fatalf("GET missing: %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusNotFound {
		t.Fatalf("missing scan status = %d, want 404", resp3.StatusCode)
	}
}

func TestEventsReplayOrdering(t *testing.T) {
	_, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	fr.emitLast(api.WorkerEvent{Type: api.EventLog, Entry: api.LogEntry{Category: api.LogCategoryTools, Text: "one"}})
	fr.emitLast(api.WorkerEvent{Type: api.EventLog, Entry: api.LogEntry{Category: api.LogCategoryChat, Text: "two"}})
	fr.emitLast(api.WorkerEvent{Type: api.EventKG, Data: []byte(`{"targets":[]}`)})
	fr.emitLast(api.WorkerEvent{Type: api.EventFinished, Report: "Report successfully saved"})

	got := readUntil(t, ts.URL+"/api/v1/scans/"+sum.ID+"/events", "finished")
	wantEvents := []string{"log", "log", "kg", "finished"}
	if len(got) != len(wantEvents) {
		t.Fatalf("got %d events %+v, want %d", len(got), got, len(wantEvents))
	}
	for i, w := range wantEvents {
		if got[i].event != w {
			t.Fatalf("event[%d] = %q, want %q", i, got[i].event, w)
		}
	}
	var fin struct {
		Report string `json:"report"`
	}
	if err := json.Unmarshal([]byte(got[3].data), &fin); err != nil {
		t.Fatalf("decode finished: %v", err)
	}
	if fin.Report != "Report successfully saved" {
		t.Fatalf("finished report = %q", fin.Report)
	}
	var logEntry api.LogEntry
	if err := json.Unmarshal([]byte(got[0].data), &logEntry); err != nil {
		t.Fatalf("decode log: %v", err)
	}
	if logEntry.Category != api.LogCategoryTools || logEntry.Text != "one" {
		t.Fatalf("log entry = %+v", logEntry)
	}
}

func TestEventsLiveDeliveryAndLateJoinReplay(t *testing.T) {
	_, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	// Late joiner replays everything emitted before it connected.
	fr.emitLast(api.WorkerEvent{Type: api.EventLog, Entry: api.LogEntry{Category: api.LogCategoryGeneral, Text: "early"}})
	first := readUntil(t, ts.URL+"/api/v1/scans/"+sum.ID+"/events", "log")
	if len(first) != 1 || first[0].data == "" || !strings.Contains(first[0].data, "early") {
		t.Fatalf("replay = %+v", first)
	}

	// A live subscriber first receives the replay (everything emitted
	// before connect), then live events.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/scans/"+sum.ID+"/events", nil)
	live, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("live connect: %v", err)
	}
	defer live.Body.Close()
	liveCh := make(chan eventRec, 8)
	go func() {
		_ = api.ReadEvents(live.Body, func(event string, data []byte) error {
			liveCh <- eventRec{event, string(data)}
			return nil
		})
	}()
	fr.emitLast(api.WorkerEvent{Type: api.EventLog, Entry: api.LogEntry{Category: api.LogCategoryGeneral, Text: "live one"}})
	expect := []string{"early", "live one"}
	for i, want := range expect {
		select {
		case ev := <-liveCh:
			if ev.event != "log" {
				t.Fatalf("event[%d] = %+v, want log", i, ev)
			}
			// Live and replay must share the bare payload shape: a LogEntry
			// decoder sees the entry fields, not a WorkerEvent envelope.
			var entry api.LogEntry
			if err := json.Unmarshal([]byte(ev.data), &entry); err != nil {
				t.Fatalf("decode live log: %v", err)
			}
			if entry.Category != api.LogCategoryGeneral || entry.Text != want {
				t.Fatalf("event[%d] entry = %+v, want text %q (envelope shape leaked?)", i, entry, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout waiting for event %d (%q)", i, want)
		}
	}

	// Live KG events ship the raw snapshot, not the envelope.
	fr.emitLast(api.WorkerEvent{Type: api.EventKG, Data: []byte(`{"targets":{"k":{"value":"k","type":"url","score":1}}}`)})
	select {
	case ev := <-liveCh:
		if ev.event != "kg" || !strings.Contains(ev.data, `"value":"k"`) || strings.Contains(ev.data, `"type":"kg"`) {
			t.Fatalf("live kg event = %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for live kg event")
	}
}

// TestStopRacingSpawnKillsWorker covers the window where StopScan observes
// status=running before the runner has handed back the stopper: the stop
// must still take effect once start returns.
func TestStopRacingSpawnKillsWorker(t *testing.T) {
	t.Chdir(t.TempDir())
	release := make(chan struct{})
	fr := &fakeRunner{startHook: func() { <-release }}
	srv, err := New(WithRunner(fr))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	startDone := make(chan api.ScanSummary, 1)
	go func() {
		sum, err := srv.StartScan(context.Background(), agent.Config{Target: "http://127.0.0.1"})
		if err != nil {
			t.Errorf("StartScan: %v", err)
			startDone <- api.ScanSummary{}
			return
		}
		startDone <- sum
	}()

	// Wait until the scan is published (running) and the spawn is held open.
	deadline := time.Now().Add(3 * time.Second)
	for {
		scans := srv.ListScans()
		if len(scans) == 1 && scans[0].Status == api.StatusRunning {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scan never published as running")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Stop completes while start is still blocked: stopper is nil there.
	stopErr := make(chan error, 1)
	go func() { stopErr <- srv.StopScan("s1") }()
	select {
	case err := <-stopErr:
		if err != nil {
			t.Fatalf("StopScan: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StopScan did not return during spawn window")
	}

	// Release the runner: StartScan must close the fresh stopper.
	close(release)
	select {
	case sum := <-startDone:
		if sum.Status != api.StatusStopped {
			t.Fatalf("summary status = %q, want stopped", sum.Status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StartScan did not return after release")
	}
	if !fr.lastStopper().wasClosed() {
		t.Fatal("stopper closed after racing stop — worker would be orphaned")
	}
}

func TestErrorTerminalEvent(t *testing.T) {
	_, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)
	fr.emitLast(api.WorkerEvent{Type: api.EventError, Error: "unreachable LLM"})

	got := readUntil(t, ts.URL+"/api/v1/scans/"+sum.ID+"/events", "error")
	if len(got) != 1 || got[0].event != "error" {
		t.Fatalf("events = %+v", got)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(got[0].data), &body); err != nil || body.Error != "unreachable LLM" {
		t.Fatalf("error payload = %q err=%v", got[0].data, err)
	}
	detail, err := http.Get(ts.URL + "/api/v1/scans/" + sum.ID)
	if err != nil {
		t.Fatalf("GET detail: %v", err)
	}
	defer detail.Body.Close()
	sum2 := decodeSummary(t, detail)
	if sum2.Status != api.StatusError || sum2.Error != "unreachable LLM" {
		t.Fatalf("summary after error = %+v", sum2)
	}
	if sum2.FinishedAt == nil {
		t.Fatal("terminal scan must carry finished_at")
	}
}

func TestStopScanLifecycle(t *testing.T) {
	srv, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	stopResp, err := http.Post(ts.URL+"/api/v1/scans/"+sum.ID+"/stop", "", nil)
	if err != nil {
		t.Fatalf("POST stop: %v", err)
	}
	stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusNoContent {
		t.Fatalf("stop status = %d, want 204", stopResp.StatusCode)
	}
	if !fr.lastStopper().wasClosed() {
		t.Fatal("stopper must be closed")
	}
	got, err := srv.GetScan(sum.ID)
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if got.Status != api.StatusStopped {
		t.Fatalf("status = %q, want stopped", got.Status)
	}

	// Stopping again conflicts.
	stopResp2, err := http.Post(ts.URL+"/api/v1/scans/"+sum.ID+"/stop", "", nil)
	if err != nil {
		t.Fatalf("POST stop again: %v", err)
	}
	stopResp2.Body.Close()
	if stopResp2.StatusCode != http.StatusConflict {
		t.Fatalf("second stop status = %d, want 409", stopResp2.StatusCode)
	}

	// Deleting a running scan conflicts; after stop it succeeds.
	srv2, _, ts2 := newTestServer(t)
	resp2 := postScan(t, ts2, `{"target":"http://127.0.0.1"}`)
	sum2 := decodeSummary(t, resp2)
	delReq, _ := http.NewRequest(http.MethodDelete, ts2.URL+"/api/v1/scans/"+sum2.ID, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE running: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusConflict {
		t.Fatalf("DELETE running status = %d, want 409", delResp.StatusCode)
	}
	if err := srv2.StopScan(sum2.ID); err != nil {
		t.Fatalf("StopScan: %v", err)
	}
	delReq2, _ := http.NewRequest(http.MethodDelete, ts2.URL+"/api/v1/scans/"+sum2.ID, nil)
	delResp2, err := http.DefaultClient.Do(delReq2)
	if err != nil {
		t.Fatalf("DELETE stopped: %v", err)
	}
	delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE stopped status = %d, want 204", delResp2.StatusCode)
	}
	if _, err := srv2.GetScan(sum2.ID); err == nil {
		t.Fatal("deleted scan must 404")
	}

	// Unknown scan: 404 on stop and delete.
	stopReq3, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/scans/zz/stop", nil)
	stopResp3, err := http.DefaultClient.Do(stopReq3)
	if err != nil {
		t.Fatalf("POST stop unknown: %v", err)
	}
	stopResp3.Body.Close()
	if stopResp3.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown stop status = %d, want 404", stopResp3.StatusCode)
	}
	delReq3, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/scans/zz", nil)
	delResp3, err := http.DefaultClient.Do(delReq3)
	if err != nil {
		t.Fatalf("DELETE unknown: %v", err)
	}
	delResp3.Body.Close()
	if delResp3.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown delete status = %d, want 404", delResp3.StatusCode)
	}
}

func TestReportLifecycle(t *testing.T) {
	_, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	pre, err := http.Get(ts.URL + "/api/v1/scans/" + sum.ID + "/report")
	if err != nil {
		t.Fatalf("GET report before: %v", err)
	}
	pre.Body.Close()
	if pre.StatusCode != http.StatusNotFound {
		t.Fatalf("report before write status = %d, want 404", pre.StatusCode)
	}

	// The worker writes the report before emitting finished; simulate by
	// writing the file at the effective report path, then emitting.
	reportPath := fr.lastConfig().ReportPath
	if err := os.WriteFile(reportPath, []byte("# Report\n\ntext"), 0600); err != nil {
		t.Fatalf("write report: %v", err)
	}
	fr.emitLast(api.WorkerEvent{Type: api.EventFinished, Report: "Report successfully saved to: " + reportPath})

	got, err := http.Get(ts.URL + "/api/v1/scans/" + sum.ID + "/report")
	if err != nil {
		t.Fatalf("GET report: %v", err)
	}
	defer got.Body.Close()
	if got.StatusCode != http.StatusOK {
		t.Fatalf("report status = %d, want 200", got.StatusCode)
	}
	if ct := got.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("content-type = %q", ct)
	}
	body, _ := io.ReadAll(got.Body)
	if string(body) != "# Report\n\ntext" {
		t.Fatalf("report body = %q", body)
	}

	detail, err := http.Get(ts.URL + "/api/v1/scans/" + sum.ID)
	if err != nil {
		t.Fatalf("GET detail: %v", err)
	}
	defer detail.Body.Close()
	sum2 := decodeSummary(t, detail)
	if !sum2.ReportReady {
		t.Fatal("finished scan must set report_ready")
	}
}

func TestRingBufferCap(t *testing.T) {
	_, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	for i := range logRingCap + 5 {
		fr.emitLast(api.WorkerEvent{Type: api.EventLog, Entry: api.LogEntry{Category: api.LogCategoryGeneral, Text: fmt.Sprintf("log-%d", i)}})
	}

	got := readN(t, ts.URL+"/api/v1/scans/"+sum.ID+"/events", logRingCap)
	if len(got) != logRingCap {
		t.Fatalf("replayed %d logs, want %d", len(got), logRingCap)
	}
	var first api.LogEntry
	if err := json.Unmarshal([]byte(got[0].data), &first); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if first.Text != "log-5" {
		t.Fatalf("oldest replayed log = %q, want log-5 (ring dropped oldest)", first.Text)
	}
}

func TestShutdownStopsRunningScans(t *testing.T) {
	srv, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !fr.lastStopper().wasClosed() {
		t.Fatal("shutdown must close the worker stopper")
	}
	got, err := srv.GetScan(sum.ID)
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if got.Status != api.StatusStopped {
		t.Fatalf("status after shutdown = %q, want stopped", got.Status)
	}
}

// TestAPIOpenWithoutAuth pins the open-access contract: every endpoint
// serves without (or ignoring) Authorization credentials.
func TestAPIOpenWithoutAuth(t *testing.T) {
	t.Chdir(t.TempDir())
	srv, err := New(WithRunner(&fakeRunner{}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/api/v1/scans")
	if err != nil {
		t.Fatalf("GET scans: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("no-header GET /api/v1/scans: %d, want 200", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
	req.Header.Set("Authorization", "Bearer garbage")
	bogus, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET with bogus header: %v", err)
	}
	bogus.Body.Close()
	if bogus.StatusCode != http.StatusOK {
		t.Fatalf("bogus-header GET: %d, want 200 (header ignored)", bogus.StatusCode)
	}

	ui, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	ui.Body.Close()
	if ui.StatusCode != http.StatusOK {
		t.Fatalf("GET /: %d, want 200", ui.StatusCode)
	}

	missing, err := http.Get(ts.URL + "/api/v1/missing")
	if err != nil {
		t.Fatalf("GET missing: %v", err)
	}
	missing.Body.Close()
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /api/v1/missing: %d, want 404", missing.StatusCode)
	}
}

func TestTerminalPayloadShapes(t *testing.T) {
	if got := string(terminalPayload(api.WorkerEvent{Type: api.EventStopped})); got != "{}" {
		t.Fatalf("stopped payload = %q", got)
	}
	if got := string(terminalPayload(api.WorkerEvent{Type: api.EventFinished, Report: "r"})); got != `{"report":"r"}` {
		t.Fatalf("finished payload = %q", got)
	}
	if got := string(terminalPayload(api.WorkerEvent{Type: api.EventError, Error: "e"})); got != `{"error":"e"}` {
		t.Fatalf("error payload = %q", got)
	}
}

func TestMaxScansCap(t *testing.T) {
	t.Chdir(t.TempDir())
	fr := &fakeRunner{}
	srv, err := New(WithRunner(fr), WithMaxScans(2))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for i := range 2 {
		resp := postScan(t, ts, fmt.Sprintf(`{"target":"http://host%d.example"}`, i))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("scan %d: status %d, want 201", i, resp.StatusCode)
		}
	}

	// Direct StartScan surfaces the typed error.
	if _, err := srv.StartScan(context.Background(), agent.Config{Target: "http://third.example"}); !errors.Is(err, ErrTooManyScans) {
		t.Fatalf("err = %v, want ErrTooManyScans", err)
	}
	// The HTTP layer maps it to 503 with a JSON error body.
	resp := postScan(t, ts, `{"target":"http://third.example"}`)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode 503 body: %v", err)
	}
	if body["error"] != ErrTooManyScans.Error() {
		t.Fatalf("error = %q, want %q", body["error"], ErrTooManyScans.Error())
	}

	// Only running scans count toward the cap.
	if err := srv.StopScan("s1"); err != nil {
		t.Fatalf("StopScan: %v", err)
	}
	resp2 := postScan(t, ts, `{"target":"http://third.example"}`)
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("after stop status = %d, want 201", resp2.StatusCode)
	}
}

func TestDuplicateTargetScan(t *testing.T) {
	_, _, ts := newTestServer(t)
	first := postScan(t, ts, `{"target":"http://Example.com:8080/login"}`)
	if first.StatusCode != http.StatusCreated {
		t.Fatalf("first status = %d, want 201", first.StatusCode)
	}
	sum := decodeSummary(t, first)

	// Different URL, same host scope → 409 naming the existing scan.
	dup := postScan(t, ts, `{"target":"https://example.com:8080/other?q=1"}`)
	if dup.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want 409", dup.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(dup.Body).Decode(&body); err != nil {
		t.Fatalf("decode 409 body: %v", err)
	}
	if body["existing_id"] != sum.ID {
		t.Fatalf("existing_id = %q, want %q", body["existing_id"], sum.ID)
	}
	if body["error"] == "" {
		t.Fatal("409 body must carry an error message")
	}
}

func TestPruneTerminalScans(t *testing.T) {
	srv, fr, ts := newTestServer(t)
	for i := range maxTerminalScans + 1 {
		resp := postScan(t, ts, fmt.Sprintf(`{"target":"http://h%d.example"}`, i))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("scan %d: status %d, want 201", i, resp.StatusCode)
		}
		// Finish this scan via its own emit.
		fr.mu.Lock()
		emit := fr.emits[i]
		fr.mu.Unlock()
		emit(api.WorkerEvent{Type: api.EventFinished, Report: "r"})
	}

	if got := srv.ListScans(); len(got) != maxTerminalScans {
		t.Fatalf("registry holds %d scans, want %d", len(got), maxTerminalScans)
	}
	srv.mu.Lock()
	oldestDropped := srv.scans["s1"] == nil
	secondKept := srv.scans["s2"] != nil
	newestKept := srv.scans[fmt.Sprintf("s%d", maxTerminalScans+1)] != nil
	srv.mu.Unlock()
	if !oldestDropped || !secondKept || !newestKept {
		t.Fatalf("prune dropped wrong entries: oldestDropped=%v secondKept=%v newestKept=%v", oldestDropped, secondKept, newestKept)
	}

	// Reports stay on disk: nothing deletes files.
	entries, err := os.ReadDir("reports")
	if err != nil {
		t.Fatalf("read reports dir: %v", err)
	}
	if len(entries) != maxTerminalScans+1 {
		t.Fatalf("reports dir holds %d entries, want %d (prune must not delete files)", len(entries), maxTerminalScans+1)
	}
}

func TestListOmitsResultSingleCarriesIt(t *testing.T) {
	_, fr, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)
	fr.emitLast(api.WorkerEvent{Type: api.EventFinished, Report: "Report successfully saved"})

	lr, err := http.Get(ts.URL + "/api/v1/scans")
	if err != nil {
		t.Fatalf("GET list: %v", err)
	}
	defer lr.Body.Close()
	var list struct {
		Scans []map[string]json.RawMessage `json:"scans"`
	}
	if err := json.NewDecoder(lr.Body).Decode(&list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Scans) != 1 {
		t.Fatalf("list holds %d scans, want 1", len(list.Scans))
	}
	if _, ok := list.Scans[0]["result"]; ok {
		t.Fatal("list payload must not carry result")
	}

	gr, err := http.Get(ts.URL + "/api/v1/scans/" + sum.ID)
	if err != nil {
		t.Fatalf("GET detail: %v", err)
	}
	defer gr.Body.Close()
	var single map[string]any
	if err := json.NewDecoder(gr.Body).Decode(&single); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if single["result"] != "Report successfully saved" {
		t.Fatalf("detail result = %v, want the report body", single["result"])
	}
}

func TestSSEKeepaliveAndSubscriberRelease(t *testing.T) {
	srv, _, ts := newTestServer(t)
	orig := sseKeepaliveInterval
	sseKeepaliveInterval = 50 * time.Millisecond
	t.Cleanup(func() { sseKeepaliveInterval = orig })

	resp := postScan(t, ts, `{"target":"http://127.0.0.1"}`)
	sum := decodeSummary(t, resp)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/scans/"+sum.ID+"/events", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	sse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	defer sse.Body.Close()

	raw, _ := io.ReadAll(sse.Body) // read until the ctx cancels the stream
	if n := strings.Count(string(raw), ": keepalive"); n < 2 {
		t.Fatalf("got %d keepalive frames in 300ms, want >= 2 (raw %q)", n, raw)
	}

	// Disconnecting must release the subscriber entry.
	deadline := time.Now().Add(3 * time.Second)
	for {
		srv.mu.Lock()
		n := len(srv.scans[sum.ID].subs)
		srv.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("subscriber not released after disconnect; %d left", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestShutdownStopsScansAndHonorsContext(t *testing.T) {
	t.Chdir(t.TempDir())
	fr := &fakeRunner{}
	srv, err := New(WithRunner(fr))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := range 2 {
		if _, err := srv.StartScan(context.Background(), agent.Config{Target: fmt.Sprintf("http://h%d.example", i)}); err != nil {
			t.Fatalf("StartScan %d: %v", i, err)
		}
	}

	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	for _, id := range []string{"s1", "s2"} {
		got, err := srv.GetScan(id)
		if err != nil {
			t.Fatalf("GetScan %s: %v", id, err)
		}
		if got.Status != api.StatusStopped {
			t.Fatalf("%s status = %q, want stopped", id, got.Status)
		}
	}
	srv.mu.Lock()
	rootCancelled := srv.rootCtx.Err() == context.Canceled
	srv.mu.Unlock()
	if !rootCancelled {
		t.Fatal("root context must be cancelled after shutdown")
	}

	// A pre-cancelled context aborts the wait and returns its error, even
	// while the stoppers are still blocked.
	block := make(chan struct{})
	release := sync.OnceFunc(func() { close(block) })
	t.Cleanup(release)
	if _, err := srv.StartScan(context.Background(), agent.Config{Target: "http://h3.example"}); err != nil {
		t.Fatalf("StartScan s3: %v", err)
	}
	if _, err := srv.StartScan(context.Background(), agent.Config{Target: "http://h4.example"}); err != nil {
		t.Fatalf("StartScan s4: %v", err)
	}
	fr.mu.Lock()
	for _, st := range fr.stoppers[2:] {
		st.closeFn = func() { <-block }
	}
	fr.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := srv.Shutdown(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Shutdown with cancelled ctx = %v, want context.Canceled", err)
	}
	release()

	deadline := time.Now().Add(3 * time.Second)
	for {
		s3, err3 := srv.GetScan("s3")
		s4, err4 := srv.GetScan("s4")
		if err3 == nil && err4 == nil && s3.Status == api.StatusStopped && s4.Status == api.StatusStopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("blocked stops never landed: s3=%v/%q s4=%v/%q", err3, s3.Status, err4, s4.Status)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStdoutFailureDetail(t *testing.T) {
	got := stdoutFailureDetail(bufio.ErrTooLong, nil, nil)
	want := "worker exited without terminal event: stdout stream error: bufio.Scanner: token too long; exit status unknown"
	if got != want {
		t.Fatalf("stream failure detail = %q, want %q", got, want)
	}
	if got := stdoutFailureDetail(nil, errors.New("signal: killed"), nil); got != "worker exited without terminal event: signal: killed" {
		t.Fatalf("plain exit detail = %q", got)
	}
}

func TestCreateScanBodyLimit(t *testing.T) {
	_, fr, ts := newTestServer(t)
	big := `{"target":"http://big.example","note":"` + strings.Repeat("a", 1<<20) + `"}`
	resp := postScan(t, ts, big)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body status = %d, want 400", resp.StatusCode)
	}
	if fr.startCount() != 0 {
		t.Fatal("runner must not run for an oversized body")
	}
}

// TestCORSOriginHeaders covers opt-in CORS: matching origins get the headers,
// mismatched origins get none, preflights answer 204, and the
// default configuration emits zero CORS headers.
func TestCORSOriginHeaders(t *testing.T) {
	t.Chdir(t.TempDir())
	origin := "http://localhost:3000"
	srv, err := New(WithRunner(&fakeRunner{}), WithCORSOrigin(origin))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// Matching origin on a real API GET gets the CORS headers.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
	req.Header.Set("Origin", origin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET with origin: %v", err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != origin {
		t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
	if vary := resp.Header.Get("Vary"); vary != "Origin" {
		t.Fatalf("Vary = %q, want Origin", vary)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET with origin: status = %d, want 200", resp.StatusCode)
	}

	// Preflight OPTIONS /api/v1/scans answers 204.
	pre, err := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/scans", nil)
	if err != nil {
		t.Fatalf("OPTIONS request: %v", err)
	}
	pre.Header.Set("Origin", origin)
	pre.Header.Set("Access-Control-Request-Method", "POST")
	resp, err = http.DefaultClient.Do(pre)
	if err != nil {
		t.Fatalf("OPTIONS: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS preflight: status = %d, want 204", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != origin {
		t.Fatalf("preflight Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); got != "GET, POST, DELETE, OPTIONS" {
		t.Fatalf("preflight Access-Control-Allow-Methods = %q", got)
	}

	// Non-matching origin: no CORS headers at all.
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
	req2.Header.Set("Origin", "http://evil.example")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("GET with foreign origin: %v", err)
	}
	resp2.Body.Close()
	if got := resp2.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("foreign origin got Access-Control-Allow-Origin = %q, want none", got)
	}

	// No Origin header (same-origin request): no CORS headers, but Vary: Origin
	// is still set so shared caches never serve a cross-origin-shaped response.
	resp3, err := http.Get(ts.URL + "/api/v1/scans")
	if err != nil {
		t.Fatalf("GET same-origin: %v", err)
	}
	resp3.Body.Close()
	if got := resp3.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("same-origin request got Access-Control-Allow-Origin = %q, want none", got)
	}
	if vary := resp3.Header.Get("Vary"); vary != "Origin" {
		t.Fatalf("same-origin request Vary = %q, want Origin", vary)
	}
}

// TestNoCorsHeadersByDefault pins the default: without -cors-origin the
// server emits zero CORS headers even for requests carrying an Origin.
func TestNoCorsHeadersByDefault(t *testing.T) {
	_, _, ts := newTestServer(t)

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	for _, h := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Access-Control-Max-Age"} {
		if got := resp.Header.Get(h); got != "" {
			t.Fatalf("default config set %s = %q, want none", h, got)
		}
	}
}

// TestWildcardCorsOrigin covers the "*" origin form.
func TestWildcardCorsOrigin(t *testing.T) {
	t.Chdir(t.TempDir())
	srv, err := New(WithRunner(&fakeRunner{}), WithCORSOrigin("*"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
	req.Header.Set("Origin", "http://anything.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want *", got)
	}
}

// TestLoopbackSiblingCORS covers the automatic allowance for loopback
// spellings of the same server: a dashboard page served from one loopback
// host:port (127.0.0.1 spelling) pointing its connection at another
// (localhost spelling) gets the CORS headers without any -cors-origin
// configuration, while foreign hosts, ports, and schemes stay denied.
func TestLoopbackSiblingCORS(t *testing.T) {
	srv, err := New(WithRunner(&fakeRunner{}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse %q: %v", ts.URL, err)
	}
	port := u.Port()
	if port == "" {
		t.Fatalf("test server URL %q has no port", ts.URL)
	}

	get := func(origin string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
		if err != nil {
			t.Fatalf("GET request: %v", err)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		resp.Body.Close()
		return resp
	}

	// a) Sibling spelling: page served from localhost:port, request to the
	//    127.0.0.1 spelling — allowed without any configuration.
	sibling := "http://localhost:" + port
	resp := get(sibling)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != sibling {
		t.Fatalf("sibling origin Access-Control-Allow-Origin = %q, want %q", got, sibling)
	}
	if vary := resp.Header.Get("Vary"); vary != "Origin" {
		t.Fatalf("sibling origin Vary = %q, want Origin", vary)
	}

	// b) Other loopback spellings of the same port are allowed too.
	for _, origin := range []string{"http://127.0.0.1:" + port, "http://[::1]:" + port} {
		if got := get(origin).Header.Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("origin %q: Access-Control-Allow-Origin = %q, want %q", origin, got, origin)
		}
	}

	// c) Preflight with Authorization is answered 204 with the grant.
	pre, err := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/scans", nil)
	if err != nil {
		t.Fatalf("OPTIONS request: %v", err)
	}
	pre.Header.Set("Origin", sibling)
	pre.Header.Set("Access-Control-Request-Method", "POST")
	pre.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
	resp, err = http.DefaultClient.Do(pre)
	if err != nil {
		t.Fatalf("OPTIONS: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("sibling preflight: status = %d, want 204", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != sibling {
		t.Fatalf("sibling preflight Access-Control-Allow-Origin = %q, want %q", got, sibling)
	}
	if got := resp.Header.Get("Access-Control-Allow-Headers"); got != "Authorization, Content-Type" {
		t.Fatalf("sibling preflight Access-Control-Allow-Headers = %q", got)
	}

	// d) Rejections: foreign host, wrong port, scheme mismatch, "null".
	for _, origin := range []string{
		"http://evil.example:" + port,
		"http://localhost:9999",
		"https://localhost:" + port,
		"null",
	} {
		if got := get(origin).Header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("origin %q got Access-Control-Allow-Origin = %q, want none", origin, got)
		}
	}

	// e) No Origin header: zero CORS headers (same-origin requests).
	if got := get("").Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("no-Origin request got Access-Control-Allow-Origin = %q, want none", got)
	}
}

// TestServerShutdownEndpoint covers POST /api/v1/server/shutdown: the
// configured callback fires after a 202 answer (a), an unconfigured server
// answers 500 (b), and a token-configured server rejects unauthenticated
// calls (c).
func TestServerShutdownEndpoint(t *testing.T) {
	t.Run("fires configured callback", func(t *testing.T) {
		t.Chdir(t.TempDir())
		fired := make(chan struct{})
		srv, err := New(WithRunner(&fakeRunner{}), WithShutdownRequest(func() { close(fired) }))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)

		resp, err := http.Post(ts.URL+"/api/v1/server/shutdown", "application/json", nil)
		if err != nil {
			t.Fatalf("POST shutdown: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202 (body %s)", resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "shutting down") {
			t.Fatalf("body = %q, want it to mention shutting down", body)
		}
		select {
		case <-fired:
		case <-time.After(1 * time.Second):
			t.Fatal("shutdown callback did not fire within 1s")
		}
	})

	t.Run("500 when unconfigured", func(t *testing.T) {
		srv, _, ts := newTestServer(t)
		resp, err := http.Post(ts.URL+"/api/v1/server/shutdown", "application/json", nil)
		if err != nil {
			t.Fatalf("POST shutdown: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500 (body %s)", resp.StatusCode, body)
		}
		// The nil callback must never be invoked.
		if srv.shutdownRequest != nil {
			t.Fatal("shutdownRequest unexpectedly configured")
		}
	})

	t.Run("401 without bearer when token set", func(t *testing.T) {
		t.Chdir(t.TempDir())
		srv, err := New(WithRunner(&fakeRunner{}), WithToken("sekrit"), WithShutdownRequest(func() {}))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)

		resp, err := http.Post(ts.URL+"/api/v1/server/shutdown", "application/json", nil)
		if err != nil {
			t.Fatalf("POST shutdown: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}

		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/server/shutdown", nil)
		req.Header.Set("Authorization", "Bearer sekrit")
		ok, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST shutdown with bearer: %v", err)
		}
		ok.Body.Close()
		if ok.StatusCode != http.StatusAccepted {
			t.Fatalf("status with bearer = %d, want 202", ok.StatusCode)
		}
	})
}

// TestSSEStreamEndsOnShutdown pins the contract that Shutdown cancels the
// root context and open SSE pumps exit on it, so httpSrv.Shutdown drains
// promptly instead of waiting out its deadline for every stream.
func TestSSEStreamEndsOnShutdown(t *testing.T) {
	srv, _, ts := newTestServer(t)
	resp := postScan(t, ts, `{"target":"http://example.internal"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /scans: %d, want 201", resp.StatusCode)
	}
	sum := decodeSummary(t, resp)

	req, err := http.Get(ts.URL + "/api/v1/scans/" + sum.ID + "/events")
	if err != nil {
		t.Fatalf("GET events: %v", err)
	}
	defer resp.Body.Close()
	defer req.Body.Close()

	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, req.Body) // returns on handler close (EOF)
		done <- err
	}()
	go func() {
		_ = srv.Shutdown(context.Background())
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stream read: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSE stream did not end within 3s of Shutdown")
	}
}

// TestRedactConfigJSON pins the persisted-config masking: the LLM provider
// API key joins db_uri and credentials as never-plaintext in the stored
// ConfigJSON.
func TestRedactConfigJSON(t *testing.T) {
	cfg := agent.Config{
		Target:   "http://target.example",
		Provider: "openrouter",
		Model:    "openai/gpt-4o",
		APIKey:   "sk-or-v1-live-key",
		DBURI:    "postgres://scanner:s3cr3t@127.0.0.1:5433/engagement?sslmode=disable",
		Credentials: []agent.Credential{
			{Username: "alice", Password: "hunter2"},
		},
	}

	out := redactConfigJSON(cfg)
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("redactConfigJSON output not JSON: %v", err)
	}
	if got["api_key"] != "****" {
		t.Fatalf("api_key = %v, want ****", got["api_key"])
	}
	creds, ok := got["credentials"].([]any)
	if !ok || len(creds) == 0 {
		t.Fatalf("credentials missing from redacted config: %s", out)
	}
	c0, ok := creds[0].(map[string]any)
	if !ok || c0["password"] != "****" {
		t.Fatalf("credentials[0].password = %v, want ****", c0["password"])
	}
	for _, secret := range []string{"sk-or-v1-live-key", "s3cr3t", "hunter2"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked in redacted config: %s", secret, out)
		}
	}
}
