// Package server hosts the fire_starter REST API and the scan-registry that
// manages one worker subprocess per scan. The TUI (src/tui) is a pure HTTP
// client of this API; nothing here imports the TUI.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/api"
	"fire_starter/src/matrix"
	"fire_starter/src/web"
)

const (
	// logRingCap bounds the per-scan log buffer replayed to late SSE
	// subscribers.
	logRingCap = 2000
	// subBuffer is the per-subscriber broadcast channel capacity; a slower
	// consumer drops live events and relies on reconnect + replay.
	subBuffer = 64
	// stopGrace is how long a SIGTERM'd worker gets before SIGKILL.
	stopGrace = 5 * time.Second
	// maxTerminalScans bounds how many finished/error/stopped registry
	// entries are kept; the oldest beyond the cap are pruned (reports stay
	// on disk).
	maxTerminalScans = 50
)

var (
	errNoTarget = errors.New("target is required")
	errNotFound = errors.New("scan not found")
	errConflict = errors.New("conflict")

	// ErrTooManyScans is returned by StartScan when the registry already
	// holds the maximum number of concurrent (running) scans.
	ErrTooManyScans = errors.New("too many concurrent scans")

	// sseKeepaliveInterval is how long an idle SSE stream may stay silent
	// before a keepalive comment is written; sseWriteDeadline bounds each
	// individual stream write. Vars so tests can shrink them.
	sseKeepaliveInterval = 15 * time.Second
	sseWriteDeadline     = 10 * time.Second
)

// DuplicateScanError reports a StartScan rejected because a scan for the
// same host-scope target is already running.
type DuplicateScanError struct {
	ExistingID string
}

func (e *DuplicateScanError) Error() string {
	return fmt.Sprintf("a scan for this target is already running: %s", e.ExistingID)
}

// scan is one registry entry and its live state.
type scan struct {
	id            string
	cfg           agent.Config
	normTarget    string // host-scope-normalized target, for dedup
	status        api.ScanStatus
	createdAt     time.Time
	finishedAt    time.Time
	result        string
	errMsg        string
	reportPath    string
	reportReady   bool
	logs          []api.LogEntry
	lastKG        []byte
	terminal      *api.WorkerEvent
	stopRequested bool
	stop          io.Closer
	cancel        context.CancelFunc
	subs          map[chan api.WorkerEvent]struct{}
}

// Server manages the scan registry and serves the REST API.
type Server struct {
	mu         sync.Mutex
	scans      map[string]*scan
	order      []string // insertion order; lists are newest-first
	nextID     int
	maxScans   int // cap on concurrently running scans; <=0 means default
	runner     scanRunner
	self       string
	token      string
	bindHost   string
	reportsDir string
	rootCtx    context.Context
	rootCancel context.CancelFunc
	corsOrigin string       // opt-in Access-Control-Allow-Origin; "" = no CORS
	webHandler http.Handler // static web client; nil disables UI serving
}

// Option configures a Server at construction.
type Option func(*Server)

func WithRunner(r scanRunner) Option   { return func(s *Server) { s.runner = r } }
func WithSelf(path string) Option      { return func(s *Server) { s.self = path } }
func WithToken(tok string) Option      { return func(s *Server) { s.token = tok } }
func WithHost(host string) Option      { return func(s *Server) { s.bindHost = host } }
func WithReportsDir(dir string) Option { return func(s *Server) { s.reportsDir = dir } }

// WithMaxScans caps how many scans may run concurrently; values <= 0 keep
// the default.
func WithMaxScans(n int) Option { return func(s *Server) { s.maxScans = n } }

// WithCORSOrigin opts in to cross-origin browser access from the given
// origin (e.g. "http://localhost:3000"), or "*" for any origin. Empty (the
// default) emits no CORS headers.
func WithCORSOrigin(origin string) Option {
	return func(s *Server) { s.corsOrigin = strings.TrimSpace(origin) }
}

// WithWebHandler overrides the static web-client handler; nil disables
// serving the embedded UI (tests that only exercise the API use this).
func WithWebHandler(h http.Handler) Option { return func(s *Server) { s.webHandler = h } }

// New builds a Server. It refuses a non-loopback bind host without a token:
// the API can start scans against arbitrary targets.
func New(opts ...Option) (*Server, error) {
	s := &Server{
		scans:      make(map[string]*scan),
		reportsDir: "reports",
		webHandler: web.Handler(), // embedded web client; WithWebHandler(nil) opts out
	}
	s.rootCtx, s.rootCancel = context.WithCancel(context.Background())
	for _, opt := range opts {
		opt(s)
	}
	if s.maxScans <= 0 {
		s.maxScans = 2
	}
	if s.runner == nil {
		if s.self == "" {
			exe, err := os.Executable()
			if err != nil {
				return nil, fmt.Errorf("resolve executable: %w", err)
			}
			s.self = exe
		}
		s.runner = subprocessRunner{self: s.self}
	}
	if !isLoopbackHost(s.bindHost) && s.token == "" {
		return nil, errors.New("binding a non-loopback address requires an API token (-api-token or FIRE_STARTER_API_TOKEN)")
	}
	return s, nil
}

// SetToken enables (or disables, with "") bearer auth after construction.
func (s *Server) SetToken(tok string) {
	s.mu.Lock()
	s.token = tok
	s.mu.Unlock()
}

// isLoopbackHost reports whether host is a loopback bind target: empty,
// localhost, ::1, any 127.0.0.0/8 address, or another loopback IP.
func isLoopbackHost(host string) bool {
	host = strings.Trim(host, "[]")
	host = strings.ToLower(host)
	if host == "" || host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// StartScan validates the config, applies defaults, registers a new scan and
// spawns its worker. cfg.ReportPath is always overridden to keep concurrent
// scans from overwriting each other's reports.
func (s *Server) StartScan(ctx context.Context, cfg agent.Config) (api.ScanSummary, error) {
	if strings.TrimSpace(cfg.Target) == "" {
		return api.ScanSummary{}, errNoTarget
	}
	cfg = withDefaults(cfg)
	normalized := matrix.HostScopeTarget(strings.TrimSpace(cfg.Target))

	s.mu.Lock()
	// Admission control under the registration lock: one cap on concurrent
	// scans and one dedup per running host-scope target.
	running := 0
	for _, existing := range s.scans {
		if existing.status == api.StatusRunning {
			running++
			if existing.normTarget == normalized {
				s.mu.Unlock()
				return api.ScanSummary{}, &DuplicateScanError{ExistingID: existing.id}
			}
		}
	}
	if running >= s.maxScans {
		s.mu.Unlock()
		return api.ScanSummary{}, ErrTooManyScans
	}
	s.nextID++
	id := fmt.Sprintf("s%d", s.nextID)
	reportDir := filepath.Join(s.reportsDir, id)
	if err := os.MkdirAll(reportDir, 0700); err != nil {
		s.mu.Unlock()
		return api.ScanSummary{}, fmt.Errorf("create report dir: %w", err)
	}
	cfg.ReportPath = filepath.Join(reportDir, "report.md")
	scanCtx, cancel := context.WithCancel(s.rootCtx)
	sc := &scan{
		id:         id,
		cfg:        cfg,
		normTarget: normalized,
		status:     api.StatusRunning,
		createdAt:  time.Now(),
		reportPath: cfg.ReportPath,
		cancel:     cancel,
		subs:       make(map[chan api.WorkerEvent]struct{}),
	}
	s.scans[id] = sc
	s.order = append(s.order, id)
	runner := s.runner
	s.mu.Unlock()

	stopper, err := runner.start(scanCtx, cfg, func(ev api.WorkerEvent) { s.applyEvent(sc, ev) })
	if err != nil {
		s.mu.Lock()
		delete(s.scans, id)
		for i, oid := range s.order {
			if oid == id {
				s.order = append(s.order[:i], s.order[i+1:]...)
				break
			}
		}
		s.mu.Unlock()
		cancel()
		return api.ScanSummary{}, fmt.Errorf("start scan worker: %w", err)
	}

	s.mu.Lock()
	sc.stop = stopper
	stopAlreadyRequested := sc.stopRequested
	s.mu.Unlock()

	// A StopScan racing the spawn window saw stop==nil and could not kill
	// the worker; close the fresh stopper now (Close is idempotent and
	// waits for process death).
	if stopAlreadyRequested {
		_ = stopper.Close()
	}

	s.mu.Lock()
	summary := s.summaryLocked(sc, false)
	s.mu.Unlock()
	return summary, nil
}

// withDefaults fills unset agent config fields, mirroring agent.LoadConfig's
// fallbacks without re-reading any file.
func withDefaults(cfg agent.Config) agent.Config {
	if cfg.Provider == "" {
		cfg.Provider = "openai"
	}
	if cfg.Model == "" {
		cfg.Model = "gpt-4o"
	}
	if cfg.MaxIters <= 0 {
		cfg.MaxIters = 50
	}
	if cfg.DBPath == "" {
		cfg.DBPath = "fire_starter.db"
	}
	if cfg.IPWhitelist == nil {
		cfg.IPWhitelist = make([]string, 0)
	}
	if cfg.TargetDomains == nil {
		cfg.TargetDomains = make([]string, 0)
	}
	if cfg.Credentials == nil {
		cfg.Credentials = make([]agent.Credential, 0)
	}
	return cfg
}

// applyEvent folds one worker event into the scan's state and broadcasts it.
func (s *Server) applyEvent(sc *scan, ev api.WorkerEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch ev.Type {
	case api.EventLog:
		sc.logs = append(sc.logs, ev.Entry)
		if len(sc.logs) > logRingCap {
			sc.logs = sc.logs[len(sc.logs)-logRingCap:]
		}
	case api.EventKG:
		sc.lastKG = append([]byte(nil), ev.Data...)
	case api.EventFinished:
		if sc.status != api.StatusRunning || sc.stopRequested {
			return
		}
		sc.result = ev.Report
		s.markLocked(sc, api.StatusFinished, ev)
	case api.EventError:
		// An error racing an explicit stop (the graceful cancel surfaces as
		// "context canceled") is noise: the stop transition wins.
		if sc.status != api.StatusRunning || sc.stopRequested {
			return
		}
		sc.errMsg = ev.Error
		s.markLocked(sc, api.StatusError, ev)
	}
	s.broadcastLocked(sc, ev)
}

// markLocked transitions to a terminal status, records the canonical
// terminal event replayed to late subscribers, and prunes the registry.
func (s *Server) markLocked(sc *scan, status api.ScanStatus, ev api.WorkerEvent) {
	sc.status = status
	sc.finishedAt = time.Now()
	term := ev
	sc.terminal = &term
	if status == api.StatusFinished {
		sc.reportReady = true
	}
	s.pruneLocked()
}

// pruneLocked drops the oldest terminal scans while more than
// maxTerminalScans remain. Reports stay on disk; only registry entries are
// removed. s.order is insertion order, so the oldest entries sit at the
// front.
func (s *Server) pruneLocked() {
	terminal := 0
	for _, id := range s.order {
		if sc := s.scans[id]; sc.status.Terminal() {
			terminal++
		}
	}
	excess := terminal - maxTerminalScans
	if excess <= 0 {
		return
	}
	kept := make([]string, 0, len(s.order)-excess)
	for _, id := range s.order {
		if excess > 0 && s.scans[id].status.Terminal() {
			excess--
			delete(s.scans, id)
			continue
		}
		kept = append(kept, id)
	}
	s.order = kept
}

// broadcastLocked fans the event out to SSE subscribers, dropping it for
// slow consumers (they recover via reconnect + replay).
func (s *Server) broadcastLocked(sc *scan, ev api.WorkerEvent) {
	for ch := range sc.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// StopScan gracefully stops a running scan: SIGTERM, 5s grace, then SIGKILL.
func (s *Server) StopScan(id string) error {
	s.mu.Lock()
	sc := s.scans[id]
	if sc == nil {
		s.mu.Unlock()
		return errNotFound
	}
	if sc.status != api.StatusRunning {
		s.mu.Unlock()
		return errConflict
	}
	s.mu.Unlock()
	s.stopScan(sc)
	return nil
}

// stopScan performs the full stop dance for one scan.
func (s *Server) stopScan(sc *scan) {
	s.mu.Lock()
	if sc.status != api.StatusRunning {
		s.mu.Unlock()
		return
	}
	sc.stopRequested = true
	stopper := sc.stop
	if sc.cancel != nil {
		sc.cancel()
	}
	s.mu.Unlock()

	if stopper != nil {
		_ = stopper.Close()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if sc.status == api.StatusRunning {
		s.markLocked(sc, api.StatusStopped, api.WorkerEvent{Type: api.EventStopped})
		s.broadcastLocked(sc, api.WorkerEvent{Type: api.EventStopped})
	}
}

// DeleteScan removes a finished/stopped/errored scan from the registry.
func (s *Server) DeleteScan(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc := s.scans[id]
	if sc == nil {
		return errNotFound
	}
	if sc.status == api.StatusRunning {
		return errConflict
	}
	delete(s.scans, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return nil
}

// ListScans returns all scans, newest first. Summaries omit Result: the
// report body only ships on the single-scan endpoint, keeping the 2s TUI
// poll payload small.
func (s *Server) ListScans() []api.ScanSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.ScanSummary, 0, len(s.order))
	for i := len(s.order) - 1; i >= 0; i-- {
		out = append(out, s.summaryLocked(s.scans[s.order[i]], false))
	}
	return out
}

// GetScan returns one scan's summary, including the report result.
func (s *Server) GetScan(id string) (api.ScanSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc := s.scans[id]
	if sc == nil {
		return api.ScanSummary{}, errNotFound
	}
	return s.summaryLocked(sc, true), nil
}

// Shutdown stops all running workers in parallel, bounded by ctx, and
// releases the root context once every stop has completed.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	running := make([]*scan, 0, len(s.scans))
	for _, id := range s.order {
		if sc := s.scans[id]; sc.status == api.StatusRunning {
			running = append(running, sc)
		}
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(len(running))
	for _, sc := range running {
		go func(sc *scan) {
			defer wg.Done()
			s.stopScan(sc)
		}(sc)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		s.rootCancel()
		return nil
	case <-ctx.Done():
		// Deadline expired while stops were in flight: release the root
		// context too, then report the deadline.
		s.rootCancel()
		return ctx.Err()
	}
}

// summaryLocked renders a scan summary. includeResult controls whether the
// report body is attached: only the single-scan endpoints pay for it; the
// list/poll path never carries it.
func (s *Server) summaryLocked(sc *scan, includeResult bool) api.ScanSummary {
	sum := api.ScanSummary{
		ID:          sc.id,
		Target:      sc.cfg.Target,
		Provider:    sc.cfg.Provider,
		Model:       sc.cfg.Model,
		Status:      sc.status,
		CreatedAt:   sc.createdAt,
		Error:       sc.errMsg,
		ReportReady: sc.reportReady,
	}
	if includeResult {
		sum.Result = sc.result
	}
	if !sc.finishedAt.IsZero() {
		t := sc.finishedAt
		sum.FinishedAt = &t
	}
	return sum
}

// Handler returns the authenticated HTTP handler. When a web client handler
// is configured it serves GET / (catch-all); specific /healthz and /api/v1/...
// patterns always win over it. Bearer auth (when a token is set) guards only
// /api/ paths: the static UI and /healthz stay publicly readable so the
// browser can load the SPA and prompt for the token on the first 401. When a
// CORS origin is configured, matching cross-origin requests get the CORS
// response headers and /api/ preflights are answered 204 before auth (browser
// preflights never carry credentials).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("POST /api/v1/scans", s.handleCreateScan)
	mux.HandleFunc("GET /api/v1/scans", s.handleListScans)
	mux.HandleFunc("GET /api/v1/scans/{id}", s.handleGetScan)
	mux.HandleFunc("POST /api/v1/scans/{id}/stop", s.handleStopScan)
	mux.HandleFunc("DELETE /api/v1/scans/{id}", s.handleDeleteScan)
	mux.HandleFunc("GET /api/v1/scans/{id}/kg", s.handleKG)
	mux.HandleFunc("GET /api/v1/scans/{id}/report", s.handleReport)
	mux.HandleFunc("GET /api/v1/scans/{id}/events", s.handleEvents)
	if s.webHandler != nil {
		mux.Handle("GET /", s.webHandler)
	}

	// auth guards /api/ only; the static UI stays public.
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			token := s.token
			s.mu.Unlock()
			if token != "" && strings.HasPrefix(r.URL.Path, "/api/") {
				if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}

	// cors wraps the handler only when an origin was configured; the default
	// (empty) emits zero CORS headers.
	cors := func(next http.Handler) http.Handler {
		if s.corsOrigin == "" {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			allowed := s.corsOrigin == "*" || (origin != "" && origin == s.corsOrigin)
			// Origin-dependent responses vary per Origin whenever a specific
			// origin is configured (with "*" every response is identical).
			if s.corsOrigin != "*" {
				w.Header().Add("Vary", "Origin")
			}
			if allowed {
				if s.corsOrigin == "*" {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else {
					w.Header().Set("Access-Control-Allow-Origin", origin)
				}
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
			}
			// Preflights omit Authorization, so answer them before auth.
			if r.Method == http.MethodOptions && strings.HasPrefix(r.URL.Path, "/api/") {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	return cors(auth(mux))
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	// Scan configs are small JSON documents; reject anything oversized
	// before the decoder sees it.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	// Decode into the defaults so absent fields keep LoadConfig semantics
	// (e.g. efficiency_mode defaults to true unless explicitly false).
	cfg := api.DefaultScanConfig()
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	agentCfg, err := cfg.ToAgent()
	if err != nil {
		http.Error(w, "invalid config: "+err.Error(), http.StatusBadRequest)
		return
	}
	summary, err := s.StartScan(r.Context(), agentCfg)
	if err != nil {
		var dup *DuplicateScanError
		switch {
		case errors.As(err, &dup):
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "existing_id": dup.ExistingID})
		case errors.Is(err, ErrTooManyScans):
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		case errors.Is(err, errNoTarget):
			http.Error(w, err.Error(), http.StatusBadRequest)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	writeJSON(w, http.StatusCreated, summary)
}

func (s *Server) handleListScans(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Scans []api.ScanSummary `json:"scans"`
	}{Scans: s.ListScans()})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	summary, err := s.GetScan(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleStopScan(w http.ResponseWriter, r *http.Request) {
	if err := s.StopScan(r.PathValue("id")); err != nil {
		writeScanErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteScan(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteScan(r.PathValue("id")); err != nil {
		writeScanErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeScanErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, errConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleKG(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sc := s.scans[r.PathValue("id")]
	var kg []byte
	if sc != nil {
		kg = sc.lastKG
	}
	s.mu.Unlock()
	if sc == nil {
		http.Error(w, errNotFound.Error(), http.StatusNotFound)
		return
	}
	if len(kg) == 0 {
		http.Error(w, "no knowledge graph snapshot yet", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(kg)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sc := s.scans[r.PathValue("id")]
	var path string
	if sc != nil {
		path = sc.reportPath
	}
	s.mu.Unlock()
	if sc == nil {
		http.Error(w, errNotFound.Error(), http.StatusNotFound)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "report not ready", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Write(data)
}

// eventFrame shapes one worker event for SSE: the event name and the bare
// payload (log entries as LogEntry JSON, kg as the raw snapshot, terminal
// events per their documented bodies). Live and replayed events must use
// the identical shape — clients parse both with the same decoders.
func eventFrame(ev api.WorkerEvent) (string, []byte) {
	switch ev.Type {
	case api.EventLog:
		b, err := json.Marshal(ev.Entry)
		if err != nil {
			return string(ev.Type), []byte("{}")
		}
		return string(ev.Type), b
	case api.EventKG:
		return string(ev.Type), ev.Data
	default:
		return string(ev.Type), terminalPayload(ev)
	}
}

// handleEvents serves the per-scan SSE stream: replay (buffered logs, then
// latest KG, then terminal event if any) followed by live events. The
// connection stays open after terminal events. Every write is bounded by a
// write deadline (a zero-window client cannot pin the goroutine), and the
// stream emits an SSE comment whenever it would otherwise sit idle past
// sseKeepaliveInterval so intermediaries do not reap it.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	rc := http.NewResponseController(w)
	// lastWrite tracks the last successful frame so the ticker enforces
	// "keepalive after sseKeepaliveInterval of silence", not a fixed cadence.
	var lastWrite time.Time
	// writeFrame sets the per-write deadline, emits one SSE frame (raw
	// lines allowed for keepalive comments), and flushes.
	writeFrame := func(event string, data []byte) error {
		if err := rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline)); err != nil {
			return err
		}
		if err := api.WriteEvent(w, event, data); err != nil {
			return err
		}
		flusher.Flush()
		lastWrite = time.Now()
		return nil
	}
	writeKeepalive := func() error {
		if err := rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline)); err != nil {
			return err
		}
		if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
			return err
		}
		flusher.Flush()
		lastWrite = time.Now()
		return nil
	}

	ch := make(chan api.WorkerEvent, subBuffer)
	s.mu.Lock()
	sc := s.scans[r.PathValue("id")]
	if sc == nil {
		s.mu.Unlock()
		http.Error(w, errNotFound.Error(), http.StatusNotFound)
		return
	}
	// Register before snapshotting so no event falls between replay and
	// live delivery (applyEvent broadcasts under the same lock).
	sc.subs[ch] = struct{}{}
	logs := append([]api.LogEntry(nil), sc.logs...)
	kg := sc.lastKG
	term := sc.terminal
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(sc.subs, ch)
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	for _, entry := range logs {
		if err := writeFrame(string(api.EventLog), mustJSON(entry)); err != nil {
			return
		}
	}
	if len(kg) > 0 {
		if err := writeFrame(string(api.EventKG), kg); err != nil {
			return
		}
	}
	if term != nil {
		if err := writeFrame(string(term.Type), terminalPayload(*term)); err != nil {
			return
		}
	}
	flusher.Flush()

	ticker := time.NewTicker(sseKeepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if time.Since(lastWrite) < sseKeepaliveInterval {
				continue // events kept the stream alive; no comment needed
			}
			if err := writeKeepalive(); err != nil {
				return
			}
		case ev := <-ch:
			name, data := eventFrame(ev)
			if err := writeFrame(name, data); err != nil {
				return
			}
		}
	}
}

// mustJSON marshals v or returns "{}" on failure (never blocks the stream).
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// terminalPayload renders the SSE body for a terminal event per the API
// contract: {"report":...} / {"error":...} / {}.
func terminalPayload(ev api.WorkerEvent) []byte {
	switch ev.Type {
	case api.EventFinished:
		b, _ := json.Marshal(struct {
			Report string `json:"report"`
		}{Report: ev.Report})
		return b
	case api.EventError:
		b, _ := json.Marshal(struct {
			Error string `json:"error"`
		}{Error: ev.Error})
		return b
	default:
		return []byte("{}")
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
