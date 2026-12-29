package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fire_starter/src/api"
	"fire_starter/src/matrix"
)

// pollModuleJob GETs the job until it leaves running (deadline 30s).
func pollModuleJob(t *testing.T, h http.Handler, jobID string) api.ModuleJob {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/module-jobs/"+jobID, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET job = %d (%q)", rec.Code, rec.Body.String())
		}
		var job api.ModuleJob
		if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
			t.Fatalf("decode job: %v (%q)", err, rec.Body.String())
		}
		if job.Status != jobStatusRunning {
			return job
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("job did not reach a terminal state within 30s")
	return api.ModuleJob{}
}

func createJob(t *testing.T, h http.Handler, body string) api.ModuleJob {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/module-jobs", strings.NewReader(body)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create = %d (%q), want 202", rec.Code, rec.Body.String())
	}
	var job api.ModuleJob
	if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
		t.Fatalf("decode 202 body: %v (%q)", err, rec.Body.String())
	}
	return job
}

// create->poll->terminal; the module's own outcome is data (success and
// module-level error are both terminal, never an HTTP error).
func TestModuleJobCreatePollTerminal(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	h := srv.Handler()

	job := createJob(t, h, `{"module":"decision_port_scanning","payload":{"ip":"127.0.0.1","ports":"1"}}`)
	if job.Status != jobStatusRunning || job.Module != "decision_port_scanning" || job.SubmittedAt.IsZero() || len(job.Logs) != 0 {
		t.Fatalf("202 body = %+v", job)
	}
	term := pollModuleJob(t, h, job.JobID)
	switch term.Status {
	case jobStatusSuccess:
		if term.Result == "" {
			t.Fatal("success job missing result")
		}
	case jobStatusError:
		if term.Error == "" {
			t.Fatal("error job missing message")
		}
	default:
		t.Fatalf("terminal status = %q, want success|error", term.Status)
	}
	if term.FinishedAt == nil {
		t.Fatal("terminal job missing finished_at")
	}
	if len(term.Logs) == 0 {
		t.Fatal("terminal job carries no logs")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/module-jobs", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d (%q)", rec.Code, rec.Body.String())
	}
	var list struct {
		Jobs []api.ModuleJob `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v (%q)", err, rec.Body.String())
	}
	if len(list.Jobs) == 0 || list.Jobs[0].JobID != job.JobID {
		t.Fatalf("list = %+v, want newest-first with the created job", list.Jobs)
	}
}

func TestModuleJobCreateValidation(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/module-jobs", strings.NewReader(`{not json`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON = %d (%q), want 400", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/module-jobs", strings.NewReader(`{}`)))
	if rec.Code != http.StatusBadRequest || bodyMap(t, rec.Body.String())["error"] != "missing module" {
		t.Fatalf("missing module = (%d, %q), want 400 missing module", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/module-jobs", strings.NewReader(`{"module":"decision_nonexistent"}`)))
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "unknown module" {
		t.Fatalf("unknown module = (%d, %q), want 404", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/module-jobs", strings.NewReader(`{"module":"decision_port_scanning","payload":{"ip":"192.0.2.1"}}`)))
	errMsg, _ := bodyMap(t, rec.Body.String())["error"].(string)
	if rec.Code != http.StatusForbidden || !strings.HasPrefix(errMsg, "target out of scope") {
		t.Fatalf("out-of-scope = (%d, %q), want 403", rec.Code, rec.Body.String())
	}
}

// The 429 posture: ONE shared cap for sync + async executions.
func TestModuleJobConcurrencyCapShared(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	for range moduleExecConcurrency {
		srv.execSem <- struct{}{}
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/module-jobs", strings.NewReader(`{"module":"decision_port_scanning","payload":{"ip":"127.0.0.1","ports":"1"}}`)))
	if rec.Code != http.StatusTooManyRequests || bodyMap(t, rec.Body.String())["error"] != "too many concurrent module executions" {
		t.Fatalf("saturated = (%d, %q), want 429", rec.Code, rec.Body.String())
	}
	for range moduleExecConcurrency {
		<-srv.execSem
	}
}

func TestModuleJobDeleteTerminal(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	h := srv.Handler()

	job := createJob(t, h, `{"module":"decision_port_scanning","payload":{"ip":"127.0.0.1","ports":"1"}}`)
	term := pollModuleJob(t, h, job.JobID)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/module-jobs/"+job.JobID, nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE terminal = %d (%q), want 204", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/module-jobs/"+job.JobID, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/module-jobs/"+job.JobID, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE deleted = %d, want 404", rec.Code)
	}
	_ = term
}

// Cancellation classification is exercised directly on runModuleJob with a
// pre-cancelled context (mirrors DELETE of a running job).
func TestModuleJobCancelClassification(t *testing.T) {
	srv, _, _ := newTestServer(t)
	exec, err := srv.sharedExecutor()
	if err != nil {
		t.Fatal(err)
	}
	srv.execSem <- struct{}{} // runModuleJob releases it
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	j := &moduleJob{id: "j-cancel", module: "decision_port_scanning", status: jobStatusRunning, submittedAt: time.Now().UTC(), cancel: cancel, done: make(chan struct{})}
	srv.runModuleJob(ctx, j, exec, map[string]any{"ip": "127.0.0.1", "ports": "1"})

	got := j.toDTO()
	if got.Status != jobStatusCancelled {
		t.Fatalf("status = %q (%q), want cancelled", got.Status, got.Error)
	}
	if got.FinishedAt == nil {
		t.Fatal("cancelled job missing finished_at")
	}
	select {
	case <-j.done:
	default:
		t.Fatal("done channel not closed on terminal")
	}
}

// A successful job is recorded in the target's persisted executed-tools row.
func TestModuleJobRecordsTechnique(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()
	if err := st.SaveTargetState(matrix.StoredTargetState{TargetDomain: "127.0.0.1", Type: "network", CurrentPhase: "reconnaissance"}); err != nil {
		t.Fatal(err)
	}

	job := createJob(t, h, `{"module":"decision_port_scanning","payload":{"ip":"127.0.0.1","ports":"1"}}`)
	term := pollModuleJob(t, h, job.JobID)
	if term.Status != jobStatusSuccess {
		t.Fatalf("job status = %q (%q), want success for technique recording", term.Status, term.Error)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil))
	var got struct {
		Targets []api.TargetState `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode targets: %v (%q)", err, rec.Body.String())
	}
	found := false
	for _, tg := range got.Targets {
		if tg.Target != "127.0.0.1" {
			continue
		}
		for _, name := range tg.ExecutedTechniques {
			if name == "decision_port_scanning" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("executed_techniques not recorded: %+v", got.Targets)
	}
}

// No persisted row for the target, or no ip/url in the payload: record is a
// no-op (REST execution alone never creates target rows).
func TestModuleJobRecordTechniqueNoops(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	h := srv.Handler()

	job := createJob(t, h, `{"module":"decision_port_scanning","payload":{"ip":"127.0.0.1","ports":"1"}}`)
	pollModuleJob(t, h, job.JobID)
	job = createJob(t, h, `{"module":"decision_port_scanning"}`)
	pollModuleJob(t, h, job.JobID)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil))
	var got struct {
		Targets []api.TargetState `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode targets: %v (%q)", err, rec.Body.String())
	}
	if len(got.Targets) != 0 {
		t.Fatalf("targets = %+v, want no rows created by REST execution", got.Targets)
	}
}

// techniqueTarget must key rows exactly like the agent (HostScopeTarget):
// host:port preserved and lowercased, scheme/path stripped; bare ip passes
// through; payloads without ip/url derive nothing.
func TestTechniqueTargetKeying(t *testing.T) {
	cases := []struct {
		payload map[string]any
		want    string
	}{
		{map[string]any{"ip": "127.0.0.1"}, "127.0.0.1"},
		{map[string]any{"url": "http://App.example.com:8443/login"}, "app.example.com:8443"},
		{map[string]any{"url": "https://app.example.com/a?b=1"}, "app.example.com"},
		{map[string]any{"ports": "1"}, ""},
		{map[string]any{"ip": "  "}, ""},
	}
	for _, tc := range cases {
		if got := techniqueTarget(tc.payload); got != tc.want {
			t.Fatalf("techniqueTarget(%v) = %q, want %q", tc.payload, got, tc.want)
		}
	}
}

// The sync execute endpoint records success-only technique runs just like
// the async job path — one operation, one recorded row.
func TestModuleExecuteRecordsTechnique(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()
	if err := st.SaveTargetState(matrix.StoredTargetState{TargetDomain: "127.0.0.1", Type: "network", CurrentPhase: "reconnaissance"}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/modules/decision_port_scanning/execute", strings.NewReader(`{"ip":"127.0.0.1","ports":"1"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("execute = %d (%q), want 200", rec.Code, rec.Body.String())
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (%q)", err, rec.Body.String())
	}
	if out.Status != "success" {
		t.Fatalf("execute status = %q, want success", out.Status)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil))
	var got struct {
		Targets []api.TargetState `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode targets: %v (%q)", err, rec.Body.String())
	}
	found := false
	for _, tg := range got.Targets {
		if tg.Target == "127.0.0.1" {
			for _, name := range tg.ExecutedTechniques {
				if name == "decision_port_scanning" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("sync execute did not record the technique: %+v", got.Targets)
	}
}

// Retention: prune keeps the newest 50 TERMINAL jobs and never drops a
// running one.
func TestModuleJobRetentionPrune(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	srv.mu.Lock()
	for i := range 55 {
		j := &moduleJob{id: fmt.Sprintf("j-%02d", i), module: "m", status: jobStatusSuccess, done: make(chan struct{})}
		close(j.done)
		srv.moduleJobs[j.id] = j
		srv.moduleJobOrder = append(srv.moduleJobOrder, j.id)
	}
	run := &moduleJob{id: "j-running", module: "m", status: jobStatusRunning, done: make(chan struct{})}
	srv.moduleJobs["j-running"] = run
	srv.moduleJobOrder = append(srv.moduleJobOrder, "j-running")
	srv.mu.Unlock()

	srv.pruneModuleJobs()

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.moduleJobs) != 51 {
		t.Fatalf("registry size = %d, want 51 (50 terminal + running)", len(srv.moduleJobs))
	}
	if _, ok := srv.moduleJobs["j-running"]; !ok {
		t.Fatal("running job was pruned")
	}
	if _, ok := srv.moduleJobs["j-00"]; ok {
		t.Fatal("oldest terminal job survived the prune")
	}
	if _, ok := srv.moduleJobs["j-04"]; ok {
		t.Fatal("excess boundary job survived the prune")
	}
	if _, ok := srv.moduleJobs["j-05"]; !ok {
		t.Fatal("job at the retention boundary was dropped")
	}
}

func TestModuleJobGetUnknown(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/module-jobs/no-such-job", nil))
	if rec.Code != http.StatusNotFound || bodyMap(t, rec.Body.String())["error"] != "unknown job" {
		t.Fatalf("unknown job = (%d, %q), want 404", rec.Code, rec.Body.String())
	}
}
