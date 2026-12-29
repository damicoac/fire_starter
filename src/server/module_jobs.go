// module_jobs.go — asynchronous module execution jobs. The sync endpoint
// (POST /api/v1/modules/{name}/execute) stays untouched; jobs address gap
// "module execution is synchronous only": a job runs detached from the HTTP
// request context (a client disconnect never kills it), and its DTO is
// pollable via /api/v1/module-jobs. Jobs are in-memory like the log ring:
// after a server restart a GET returns 404 (documented in the spec and
// README; persisting jobs would need a schema migration).
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"fire_starter/src/api"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"github.com/charmbracelet/log"
	"github.com/google/uuid"
)

// moduleJob lifecycle statuses (api.ModuleJob.Status).
const (
	jobStatusRunning   = "running"
	jobStatusSuccess   = "success"
	jobStatusError     = "error"
	jobStatusCancelled = "cancelled"
)

// moduleJob is one asynchronous module execution. Registry membership is
// guarded by s.mu (the scan-registry lock); the job's own fields by j.mu.
type moduleJob struct {
	id     string
	module string

	mu          sync.Mutex
	status      string // running|success|error|cancelled
	result      string
	errMsg      string
	logs        []string
	submittedAt time.Time
	finishedAt  time.Time // zero while running
	cancel      context.CancelFunc
	done        chan struct{} // closed exactly once, on terminal
}

func (j *moduleJob) terminal() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.status != jobStatusRunning
}

// toDTO snapshots the job under j.mu.
func (j *moduleJob) toDTO() api.ModuleJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	logs := make([]string, len(j.logs))
	copy(logs, j.logs)
	dto := api.ModuleJob{
		JobID:       j.id,
		Module:      j.module,
		Status:      j.status,
		SubmittedAt: j.submittedAt,
		Logs:        logs,
	}
	if !j.finishedAt.IsZero() {
		f := j.finishedAt
		dto.FinishedAt = &f
	}
	dto.Result = j.result
	dto.Error = j.errMsg
	return dto
}

// handleModuleJobCreate mirrors handleModuleExecute's guard chain (catalog
// check, scope guard, shared execution semaphore, executor/transport/OOB
// install) but detaches execution from the request context: the job runs on
// s.rootCtx with its own timeout, so a client disconnect does not kill it
// and server shutdown cancels it.
func (s *Server) handleModuleJobCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Module  string         `json:"module"`
		Payload map[string]any `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return
	}
	req.Module = strings.TrimSpace(req.Module)
	if req.Module == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing module"})
		return
	}
	_, names := moduleCatalog()
	if !names[req.Module] {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown module"})
		return
	}
	if req.Payload == nil {
		req.Payload = map[string]any{}
	}
	if err := s.apiGuard.AllowPayload(req.Payload); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "target out of scope: " + err.Error()})
		return
	}
	// One shared cap for sync + async executions: 429 beyond it, exactly
	// like the sync endpoint (documented posture).
	select {
	case s.execSem <- struct{}{}:
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many concurrent module executions"})
		return
	}
	exec, err := s.sharedExecutor()
	if err != nil {
		<-s.execSem
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := s.installTransportGuard(); err != nil {
		<-s.execSem
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.installOOBBroker()

	ctx, cancel := context.WithTimeout(s.rootCtx, moduleJobTimeout)
	j := &moduleJob{
		id:          uuid.NewString(),
		module:      req.Module,
		status:      jobStatusRunning,
		submittedAt: time.Now().UTC(),
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	s.mu.Lock()
	s.moduleJobs[j.id] = j
	s.moduleJobOrder = append(s.moduleJobOrder, j.id)
	s.mu.Unlock()

	go s.runModuleJob(ctx, j, exec, req.Payload)
	writeJSON(w, http.StatusAccepted, j.toDTO())
}

// runModuleJob executes the module and publishes the terminal state. It is
// a method (not a closure) so tests can drive it with a pre-cancelled
// context to prove cancellation classification.
func (s *Server) runModuleJob(ctx context.Context, j *moduleJob, exec *executor.Real, payload map[string]any) {
	// The semaphore slot was acquired by handleModuleJobCreate; the job
	// goroutine owns releasing it.
	defer func() { <-s.execSem }()
	defer j.cancel()

	result, err := exec.ExecuteByToolName(ctx, j.module, payload, func(msg string) {
		j.mu.Lock()
		j.logs = append(j.logs, msg)
		j.mu.Unlock()
	})

	j.mu.Lock()
	j.finishedAt = time.Now().UTC()
	switch {
	case err != nil && ctx.Err() != nil:
		j.status = jobStatusCancelled
	case err != nil:
		j.status = jobStatusError
		j.errMsg = err.Error()
	default:
		j.status = jobStatusSuccess
		j.result = result
	}
	j.mu.Unlock()

	if err == nil {
		s.recordTechnique(payload, j.module)
	}
	close(j.done)
	s.pruneModuleJobs()
}

// pruneModuleJobs drops the oldest TERMINAL jobs beyond moduleJobRetention;
// running jobs are never pruned.
func (s *Server) pruneModuleJobs() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var terminal []string
	for _, id := range s.moduleJobOrder {
		j := s.moduleJobs[id]
		select {
		case <-j.done:
			terminal = append(terminal, id)
		default:
		}
	}
	excess := len(terminal) - moduleJobRetention
	if excess <= 0 {
		return
	}
	drop := make(map[string]bool, excess)
	for _, id := range terminal[:excess] {
		drop[id] = true
	}
	order := make([]string, 0, len(s.moduleJobOrder)-excess)
	for _, id := range s.moduleJobOrder {
		if drop[id] {
			delete(s.moduleJobs, id)
			continue
		}
		order = append(order, id)
	}
	s.moduleJobOrder = order
}

// recordTechnique appends a successful REST module execution to the target's
// persisted executed-tools row — the same read-modify-write the agent
// performs after tool runs (src/agent markToolExecuted → SaveTargetExecuted
// Tools). No store, no target derived from the payload, or no persisted row
// for the target: a no-op (REST execution alone does not create targets).
func (s *Server) recordTechnique(payload map[string]any, tool string) {
	store := s.store
	if store == nil {
		return
	}
	target := techniqueTarget(payload)
	if target == "" {
		return
	}
	// Serialized RMW: concurrent jobs on the same target would otherwise
	// lose appends (last whole-column write wins). The mutex cannot cover
	// the scan worker (separate process); that cross-process race predates
	// this code.
	s.recordMu.Lock()
	defer s.recordMu.Unlock()
	states, err := store.LoadTargetStates()
	if err != nil {
		log.Warnf("module-jobs: load target states for technique recording: %v", err)
		return
	}
	var row *matrix.StoredTargetState
	for i := range states {
		if states[i].TargetDomain == target {
			row = &states[i]
			break
		}
	}
	if row == nil {
		return
	}
	for _, name := range row.ExecutedTools {
		if name == tool {
			return
		}
	}
	names := append(row.ExecutedTools, tool)
	if err := store.SaveTargetExecutedTools(target, names); err != nil {
		log.Warnf("module-jobs: persist executed technique %s for %s: %v", tool, target, err)
	}
}

// techniqueTarget derives the target identifier the technique addressed,
// keyed exactly like the agent persists its rows (matrix.HostScopeTarget:
// scheme/path stripped, host:port preserved, lowercased) so REST execution
// lands in the same row the agent wrote.
func techniqueTarget(payload map[string]any) string {
	if ip, ok := payload["ip"].(string); ok {
		if ip = strings.TrimSpace(ip); ip != "" {
			return matrix.HostScopeTarget(ip)
		}
	}
	raw, ok := payload["url"].(string)
	if !ok {
		return ""
	}
	if raw = strings.TrimSpace(raw); raw == "" {
		return ""
	}
	return matrix.HostScopeTarget(raw)
}

func (s *Server) handleModuleJobList(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	jobs := make([]*moduleJob, 0, len(s.moduleJobOrder))
	for i := len(s.moduleJobOrder) - 1; i >= 0; i-- {
		jobs = append(jobs, s.moduleJobs[s.moduleJobOrder[i]])
	}
	s.mu.Unlock()
	out := make([]api.ModuleJob, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, j.toDTO())
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

// lookupModuleJob snapshots the registry pointer under s.mu.
func (s *Server) lookupModuleJob(id string) *moduleJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.moduleJobs[id]
}

func (s *Server) handleModuleJobGet(w http.ResponseWriter, r *http.Request) {
	j := s.lookupModuleJob(r.PathValue("job_id"))
	if j == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown job"})
		return
	}
	writeJSON(w, http.StatusOK, j.toDTO())
}

// handleModuleJobDelete cancels a running job (best-effort: if the module
// completes before observing the context, its terminal status wins) or
// removes a terminal job from the registry.
func (s *Server) handleModuleJobDelete(w http.ResponseWriter, r *http.Request) {
	j := s.lookupModuleJob(r.PathValue("job_id"))
	if j == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown job"})
		return
	}
	if !j.terminal() {
		j.cancel()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "cancellation requested"})
		return
	}
	s.mu.Lock()
	delete(s.moduleJobs, j.id)
	for i, id := range s.moduleJobOrder {
		if id == j.id {
			s.moduleJobOrder = append(s.moduleJobOrder[:i], s.moduleJobOrder[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
