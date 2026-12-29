// Package server hosts the fire_starter REST API and the scan-registry that
// manages one worker subprocess per scan. The embedded Web UI (src/web) and
// any REST/SSE clients are pure HTTP clients of this API; nothing here
// imports UI code.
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
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/api"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"fire_starter/src/scope"
	"fire_starter/src/web"
	"github.com/charmbracelet/log"
	"github.com/google/uuid"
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
	// moduleExecConcurrency caps concurrent POST /api/v1/modules/{name}/
	// execute runs (MCP mode has no such cap; REST callers can fan out).
	// It is ONE cap shared by the sync endpoint and async module jobs.
	moduleExecConcurrency = 4
	// moduleJobTimeout bounds one asynchronous module job. Jobs run detached
	// from the request context, so this (plus server shutdown) is the only
	// execution bound.
	moduleJobTimeout = 600 * time.Second
	// moduleJobRetention bounds the in-memory terminal job history; the
	// oldest terminal jobs beyond the cap are pruned (running never pruned).
	moduleJobRetention = 50
	// maxTerminalScans bounds how many finished/error/stopped registry
	// entries are kept; the oldest beyond the cap are pruned (reports stay
	// on disk).
	maxTerminalScans = 50
)

var (
	errNoTarget     = errors.New("target is required")
	errNotFound     = errors.New("scan not found")
	errConflict     = errors.New("conflict")
	errPolicyDenied = errors.New("rejected by server policy")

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
	id             string
	cfg            agent.Config
	normTarget     string // host-scope-normalized target, for dedup
	status         api.ScanStatus
	createdAt      time.Time
	finishedAt     time.Time
	result         string
	errMsg         string
	reportPath     string
	ephemeralDir   string // non-empty when reportPath lives in an OS temp dir to clean up after ingest
	reportReady    bool
	reportMarkdown string
	findingsJSON   string
	findingsSARIF  string
	logs           []api.LogEntry
	lastKG         []byte
	terminal       *api.WorkerEvent
	stopRequested  bool
	stop           io.Closer
	cancel         context.CancelFunc
	subs           map[chan api.WorkerEvent]struct{}
}

// Server manages the scan registry and serves the REST API.
type Server struct {
	mu                     sync.Mutex
	scans                  map[string]*scan
	order                  []string // insertion order; lists are newest-first
	nextID                 int
	maxScans               int // cap on concurrently running scans; <=0 means default
	runner                 scanRunner
	bindHost               string
	store                  matrix.Store
	readyCheck             func(context.Context) error
	reportsDir             string
	lockDBURI              bool
	enforcedDBURI          string
	allowCustomBaseURL     bool
	baseURLPolicySet       bool
	allowedBaseURLs        []string
	defaultOOBHost         string
	shutdownRequest        func() // invoked via POST /api/v1/server/shutdown; nil disables it
	oobBroker              *OOBBroker
	extraWorkerEnv         []string
	rootCtx                context.Context
	rootCancel             context.CancelFunc
	corsOrigin             string       // opt-in Access-Control-Allow-Origin; "" = no CORS
	webHandler             http.Handler // static web client; nil disables UI serving
	apiGuard               *scope.Guard // execute-scope guard; loopback default (New)
	execOnce               sync.Once    // guards lazy executor build
	executor               *executor.Real
	executorErr            error
	execSem                chan struct{} // moduleExecConcurrency slots
	execTransportOnce      sync.Once     // guards the process-global dial-guard install
	transportTLSSkipVerify bool          // shared-transport TLS posture (WithTransportTLSSkipVerify)
	oobOnce                sync.Once     // guards the in-process OOB-broker seam install
	moduleJobs             map[string]*moduleJob
	moduleJobOrder         []string   // insertion order; job lists are newest-first
	recordMu               sync.Mutex // serializes recordTechnique's read-modify-write across concurrent jobs
}

// Option configures a Server at construction.
type Option func(*Server)

func WithRunner(r scanRunner) Option { return func(s *Server) { s.runner = r } }
func WithHost(host string) Option    { return func(s *Server) { s.bindHost = strings.TrimSpace(host) } }

// WithStore backs the scan registry and report/finding artifacts with a
// persistent matrix.Store (PostgreSQL, SQLite, etc.). When configured,
// scan IDs are UUIDs and scan history + reports survive server restarts.
func WithStore(st matrix.Store) Option { return func(s *Server) { s.store = st } }

// WithReadyCheck overrides the database readiness check served by GET /readyz.
func WithReadyCheck(fn func(context.Context) error) Option {
	return func(s *Server) { s.readyCheck = fn }
}

// WithReportsDir configures where per-scan report files are written on disk.
// Setting an empty dir ("") runs statelessly: workers write to a short-lived
// temp directory that is ingested into the Store and deleted on completion.
func WithReportsDir(dir string) Option {
	return func(s *Server) {
		s.reportsDir = strings.TrimSpace(dir)
	}
}

// WithEnforceDBURI overrides any caller-supplied db_uri on POST /api/v1/scans
// with dsn so API clients cannot redirect scan workers to arbitrary databases.
func WithEnforceDBURI(dsn string) Option {
	return func(s *Server) {
		s.lockDBURI = true
		s.enforcedDBURI = strings.TrimSpace(dsn)
	}
}

// WithBaseURLPolicy controls whether API callers may supply a custom provider
// base_url. On non-loopback binds custom base_url defaults to disallowed unless
// allowCustom is true or the URL matches one of allowedPrefixes.
func WithBaseURLPolicy(allowCustom bool, allowedPrefixes []string) Option {
	return func(s *Server) {
		s.baseURLPolicySet = true
		s.allowCustomBaseURL = allowCustom
		s.allowedBaseURLs = nil
		for _, p := range allowedPrefixes {
			if t := strings.TrimRight(strings.TrimSpace(p), "/"); t != "" {
				s.allowedBaseURLs = append(s.allowedBaseURLs, t)
			}
		}
	}
}

// WithDefaultOOBHost sets the default oob_public_host applied when a scan
// request does not specify one.
func WithDefaultOOBHost(host string) Option {
	return func(s *Server) { s.defaultOOBHost = strings.TrimSpace(host) }
}

// WithShutdownRequest sets the callback invoked by POST
// /api/v1/server/shutdown. It must be non-blocking: the HTTP handler
// responds before the callback runs (it is launched in a goroutine).
// A nil fn makes the endpoint answer 500 "shutdown not configured".
func WithShutdownRequest(fn func()) Option {
	return func(s *Server) { s.shutdownRequest = fn }
}

// WithOOBBroker attaches a multiplexed OOB callback broker to the server
// (mounted at /oob/{id} and advertised to workers via env vars).
func WithOOBBroker(b *OOBBroker) Option { return func(s *Server) { s.oobBroker = b } }

// WithExtraWorkerEnv appends KEY=VALUE entries to spawned worker environments
// (e.g. FIRE_STARTER_DENY_CIDRS).
func WithExtraWorkerEnv(env []string) Option {
	return func(s *Server) { s.extraWorkerEnv = append([]string(nil), env...) }
}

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

// WithAPIScopeGuard overrides the engagement-scope guard enforced by
// POST /api/v1/modules/{name}/execute. When unset, New() installs the
// deny-by-default loopback guard (scope.NewLoopbackGuard) so an unconfigured
// server can never execute techniques against remote hosts. Serve mode
// widens it via FIRE_STARTER_API_SCOPE_IPS (see cmd/fire_starter).
func WithAPIScopeGuard(g *scope.Guard) Option { return func(s *Server) { s.apiGuard = g } }

// WithTransportTLSSkipVerify sets the TLS verification posture of the
// shared transport the in-process module executor uses (MCP mode applies the
// same value from the config; see resolveTLSSkipVerify in cmd/fire_starter).
func WithTransportTLSSkipVerify(skip bool) Option {
	return func(s *Server) { s.transportTLSSkipVerify = skip }
}

// New builds a Server.
func New(opts ...Option) (*Server, error) {
	s := &Server{
		scans:      make(map[string]*scan),
		moduleJobs: make(map[string]*moduleJob),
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
	if s.apiGuard == nil {
		s.apiGuard = scope.NewLoopbackGuard()
	}
	if s.execSem == nil {
		s.execSem = make(chan struct{}, moduleExecConcurrency)
	}
	if !s.baseURLPolicySet {
		// Safe default: allow custom base_url on loopback dev binds (e.g. local
		// Ollama), deny on non-loopback binds unless explicitly allowed.
		s.allowCustomBaseURL = scope.IsLoopbackHost(s.bindHost)
	}
	if s.runner == nil {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve executable: %w", err)
		}
		s.runner = subprocessRunner{self: exe}
	}
	if s.store != nil {
		s.hydrateFromStore()
	}
	return s, nil
}

func (s *Server) hydrateFromStore() {
	if n, err := s.store.MarkRunningScansInterrupted("server restarted"); err != nil {
		log.Warnf("failed to mark interrupted scans: %v", err)
	} else if n > 0 {
		log.Infof("marked %d previously running scan(s) as stopped after restart", n)
	}
	stored, err := s.store.ListScans(maxTerminalScans)
	if err != nil {
		log.Warnf("failed to load scan history from store: %v", err)
		return
	}
	// ListScans returns newest-first; insert oldest-first into s.order so
	// Server.ListScans() preserves newest-first ordering.
	for i := len(stored) - 1; i >= 0; i-- {
		st := stored[i]
		// Rehydrate the full (already redacted) config from the stored row so
		// the config endpoint serves the real config after a restart instead
		// of the three identity columns. redactConfigJSON re-masks the "****"
		// values idempotently on serve.
		cfg := agent.Config{Target: st.Target, Provider: st.Provider, Model: st.Model}
		if st.ConfigJSON != "" {
			var wire api.ScanConfig
			if err := json.Unmarshal([]byte(st.ConfigJSON), &wire); err == nil {
				cfg = wire.ToAgent()
			}
		}
		sc := &scan{
			id:             st.ID,
			cfg:            cfg,
			normTarget:     st.NormTarget,
			status:         api.ScanStatus(st.Status),
			createdAt:      st.CreatedAt,
			result:         st.Result,
			errMsg:         st.Error,
			reportReady:    st.ReportReady,
			reportMarkdown: st.ReportMarkdown,
			findingsJSON:   st.FindingsJSON,
			findingsSARIF:  st.FindingsSARIF,
			lastKG:         st.LastKGJSON,
			subs:           make(map[chan api.WorkerEvent]struct{}),
		}
		if st.FinishedAt != nil {
			sc.finishedAt = *st.FinishedAt
		}
		switch sc.status {
		case api.StatusFinished:
			ev := api.WorkerEvent{Type: api.EventFinished, Report: sc.result}
			sc.terminal = &ev
		case api.StatusError:
			ev := api.WorkerEvent{Type: api.EventError, Error: sc.errMsg}
			sc.terminal = &ev
		case api.StatusStopped:
			ev := api.WorkerEvent{Type: api.EventStopped}
			sc.terminal = &ev
		}
		s.scans[sc.id] = sc
		s.order = append(s.order, sc.id)
	}
}

func cleanURLPath(p string) string {
	if p == "" {
		return ""
	}
	c := path.Clean("/" + p)
	return strings.TrimRight(c, "/")
}

func (s *Server) validateBaseURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || s.allowCustomBaseURL {
		return nil
	}
	cand, err := url.Parse(trimmed)
	if err != nil || cand.Host == "" || cand.User != nil {
		return fmt.Errorf("%w: custom base_url is disabled by server policy", errPolicyDenied)
	}
	scheme := strings.ToLower(cand.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: custom base_url is disabled by server policy", errPolicyDenied)
	}
	candPath := cleanURLPath(cand.Path)
	for _, allowed := range s.allowedBaseURLs {
		al, err := url.Parse(allowed)
		if err != nil || al.Host == "" {
			continue
		}
		if strings.ToLower(al.Scheme) != scheme || !strings.EqualFold(al.Host, cand.Host) {
			continue
		}
		alPath := cleanURLPath(al.Path)
		if alPath == "" || candPath == alPath || strings.HasPrefix(candPath, alPath+"/") {
			return nil
		}
	}
	return fmt.Errorf("%w: custom base_url is disabled by server policy", errPolicyDenied)
}

func redactConfigJSON(cfg agent.Config) string {
	cp := cfg
	cp.DBURI = matrix.RedactDSN(cfg.DBURI)
	if cfg.APIKey != "" {
		cp.APIKey = "****"
	}
	if len(cfg.Credentials) > 0 {
		cp.Credentials = make([]agent.Credential, len(cfg.Credentials))
		for i, c := range cfg.Credentials {
			cp.Credentials[i] = agent.Credential{Username: c.Username, Password: "****"}
		}
	}
	b, err := json.Marshal(cp)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// StartScan validates the config, applies defaults, registers a new scan and
// spawns its worker. cfg.ReportPath is always overridden to keep concurrent
// scans from overwriting each other's reports.
func (s *Server) StartScan(ctx context.Context, cfg agent.Config) (api.ScanSummary, error) {
	if strings.TrimSpace(cfg.Target) == "" {
		return api.ScanSummary{}, errNoTarget
	}
	if err := s.validateBaseURL(cfg.BaseURL); err != nil {
		return api.ScanSummary{}, err
	}
	cfg = agent.NormalizeConfig(cfg)
	if s.lockDBURI {
		cfg.DBURI = s.enforcedDBURI
	}
	if strings.TrimSpace(cfg.OOBPublicHost) == "" && s.defaultOOBHost != "" {
		cfg.OOBPublicHost = s.defaultOOBHost
	}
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
	var id string
	if s.store != nil {
		id = uuid.NewString()
	} else {
		s.nextID++
		id = fmt.Sprintf("s%d", s.nextID)
	}
	var reportDir, ephemeralDir string
	if s.reportsDir != "" {
		reportDir = filepath.Join(s.reportsDir, id)
		if err := os.MkdirAll(reportDir, 0700); err != nil {
			s.mu.Unlock()
			return api.ScanSummary{}, fmt.Errorf("create report dir: %w", err)
		}
	} else {
		dir, err := os.MkdirTemp("", "fire-starter-report-*")
		if err != nil {
			s.mu.Unlock()
			return api.ScanSummary{}, fmt.Errorf("create temp report dir: %w", err)
		}
		reportDir = dir
		ephemeralDir = dir
	}
	cfg.ReportPath = filepath.Join(reportDir, "report.md")
	scanCtx, cancel := context.WithCancel(s.rootCtx)
	var extraEnv []string
	if len(s.extraWorkerEnv) > 0 {
		extraEnv = append(extraEnv, s.extraWorkerEnv...)
	}
	if s.oobBroker != nil {
		extraEnv = append(extraEnv, s.oobBroker.WorkerEnv()...)
	}
	workerCtx := withWorkerEnv(scanCtx, id, extraEnv)
	now := time.Now().UTC()
	sc := &scan{
		id:           id,
		cfg:          cfg,
		normTarget:   normalized,
		status:       api.StatusRunning,
		createdAt:    now,
		reportPath:   cfg.ReportPath,
		ephemeralDir: ephemeralDir,
		cancel:       cancel,
		subs:         make(map[chan api.WorkerEvent]struct{}),
	}
	s.scans[id] = sc
	s.order = append(s.order, id)
	runner := s.runner
	store := s.store
	s.mu.Unlock()

	if store != nil {
		if err := store.CreateScan(matrix.StoredScan{
			ID:         id,
			Target:     cfg.Target,
			NormTarget: normalized,
			Provider:   cfg.Provider,
			Model:      cfg.Model,
			ConfigJSON: redactConfigJSON(cfg),
			Status:     string(api.StatusRunning),
			CreatedAt:  now,
		}); err != nil {
			log.Warnf("failed to persist scan %s creation: %v", id, err)
		}
	}

	stopper, err := runner.start(workerCtx, cfg, func(ev api.WorkerEvent) { s.applyEvent(sc, ev) })
	if err != nil {
		s.mu.Lock()
		delete(s.scans, id)
		s.removeFromOrderLocked(id)
		s.mu.Unlock()
		if ephemeralDir != "" {
			_ = os.RemoveAll(ephemeralDir)
		}
		if store != nil {
			_ = store.DeleteScan(id)
		}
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

// applyEvent folds one worker event into the scan's state and broadcasts it.
func (s *Server) applyEvent(sc *scan, ev api.WorkerEvent) {
	if ev.Type == api.EventFinished {
		s.applyFinishedEvent(sc, ev)
		return
	}

	var (
		store          matrix.Store
		persistKG      []byte
		persistState   *matrix.StoredScan
		ephemeralClean string
		scanID         string
	)

	s.mu.Lock()
	store = s.store
	scanID = sc.id

	switch ev.Type {
	case api.EventLog:
		sc.logs = append(sc.logs, ev.Entry)
		if len(sc.logs) > logRingCap {
			sc.logs = sc.logs[len(sc.logs)-logRingCap:]
		}
	case api.EventKG:
		sc.lastKG = append([]byte(nil), ev.Data...)
		if store != nil {
			persistKG = sc.lastKG
		}
	case api.EventError:
		// An error racing an explicit stop (the graceful cancel surfaces as
		// "context canceled") is noise: the stop transition wins.
		if sc.status != api.StatusRunning || sc.stopRequested {
			s.mu.Unlock()
			return
		}
		sc.errMsg = ev.Error
		s.markLocked(sc, api.StatusError, ev)
		ephemeralClean = sc.ephemeralDir
		if store != nil {
			st := s.toStoredScanLocked(sc)
			persistState = &st
		}
	}
	s.broadcastLocked(sc, ev)
	s.mu.Unlock()

	if ephemeralClean != "" {
		_ = os.RemoveAll(ephemeralClean)
	}
	if store != nil && len(persistKG) > 0 {
		if err := store.UpdateScanKG(scanID, persistKG); err != nil {
			log.Warnf("failed to persist kg for scan %s: %v", scanID, err)
		}
	}
	if store != nil && persistState != nil {
		if err := store.UpdateScan(*persistState); err != nil {
			log.Warnf("failed to persist state for scan %s: %v", scanID, err)
		}
	}
}

// applyFinishedEvent ingests report and machine-readable exports BEFORE
// broadcasting the SSE finished event and BEFORE deleting any ephemeral temp
// directory, eliminating any window where a client reacting to `finished` sees
// a 404 from /report or /findings.*.
func (s *Server) applyFinishedEvent(sc *scan, ev api.WorkerEvent) {
	s.mu.Lock()
	if sc.status != api.StatusRunning || sc.stopRequested {
		s.mu.Unlock()
		return
	}
	reportPath := sc.reportPath
	ephemeralDir := sc.ephemeralDir
	store := s.store
	scanID := sc.id
	s.mu.Unlock()

	reportMD, findingsJSON, findingsSARIF := readReportArtifacts(reportPath)
	if store != nil && (reportMD != "" || findingsJSON != "" || findingsSARIF != "") {
		if err := store.SaveScanArtifacts(scanID, reportMD, findingsJSON, findingsSARIF); err != nil {
			log.Warnf("failed to persist artifacts for scan %s: %v", scanID, err)
		}
	}

	var persistState *matrix.StoredScan
	s.mu.Lock()
	if sc.status != api.StatusRunning || sc.stopRequested {
		s.mu.Unlock()
		if ephemeralDir != "" {
			_ = os.RemoveAll(ephemeralDir)
		}
		return
	}
	if reportMD != "" {
		sc.reportMarkdown = reportMD
	}
	if findingsJSON != "" {
		sc.findingsJSON = findingsJSON
	}
	if findingsSARIF != "" {
		sc.findingsSARIF = findingsSARIF
	}
	sc.result = ev.Report
	s.markLocked(sc, api.StatusFinished, ev)
	if store != nil {
		st := s.toStoredScanLocked(sc)
		persistState = &st
	}
	// Re-broadcast the authoritative final KG snapshot before the terminal
	// frame: subscribers that dropped an earlier kg event (non-blocking
	// 64-slot sends) still render every target in its final phase.
	if len(sc.lastKG) > 0 {
		s.broadcastLocked(sc, api.WorkerEvent{Type: api.EventKG, Data: sc.lastKG})
	}
	s.broadcastLocked(sc, ev)
	s.mu.Unlock()

	if store != nil && persistState != nil {
		if err := store.UpdateScan(*persistState); err != nil {
			log.Warnf("failed to persist finished scan %s: %v", scanID, err)
		}
	}
	if ephemeralDir != "" {
		_ = os.RemoveAll(ephemeralDir)
	}
}

func readReportArtifacts(reportPath string) (reportMD, findingsJSON, findingsSARIF string) {
	if reportPath == "" {
		return "", "", ""
	}
	if b, err := os.ReadFile(reportPath); err == nil {
		reportMD = string(b)
	}
	dir := filepath.Dir(reportPath)
	if b, err := os.ReadFile(filepath.Join(dir, agent.FindingsJSONFilename)); err == nil {
		findingsJSON = string(b)
	}
	if b, err := os.ReadFile(filepath.Join(dir, agent.FindingsSARIFFilename)); err == nil {
		findingsSARIF = string(b)
	}
	return reportMD, findingsJSON, findingsSARIF
}

func (s *Server) toStoredScanLocked(sc *scan) matrix.StoredScan {
	st := matrix.StoredScan{
		ID:          sc.id,
		Target:      sc.cfg.Target,
		NormTarget:  sc.normTarget,
		Provider:    sc.cfg.Provider,
		Model:       sc.cfg.Model,
		Status:      string(sc.status),
		CreatedAt:   sc.createdAt,
		Result:      sc.result,
		Error:       sc.errMsg,
		ReportReady: sc.reportReady,
	}
	if !sc.finishedAt.IsZero() {
		t := sc.finishedAt
		st.FinishedAt = &t
	}
	return st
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

	var (
		store          matrix.Store
		persistState   *matrix.StoredScan
		ephemeralClean string
	)
	s.mu.Lock()
	store = s.store
	if sc.status == api.StatusRunning {
		s.markLocked(sc, api.StatusStopped, api.WorkerEvent{Type: api.EventStopped})
		s.broadcastLocked(sc, api.WorkerEvent{Type: api.EventStopped})
		ephemeralClean = sc.ephemeralDir
		if store != nil {
			st := s.toStoredScanLocked(sc)
			persistState = &st
		}
	}
	s.mu.Unlock()

	if ephemeralClean != "" {
		_ = os.RemoveAll(ephemeralClean)
	}
	if store != nil && persistState != nil {
		if err := store.UpdateScan(*persistState); err != nil {
			log.Warnf("failed to persist stopped scan %s: %v", persistState.ID, err)
		}
	}
}

// DeleteScan removes a finished/stopped/errored scan from the registry (and
// from the persistent Store, including historical scans pruned from memory).
func (s *Server) DeleteScan(id string) error {
	s.mu.Lock()
	sc := s.scans[id]
	store := s.store
	if sc == nil {
		s.mu.Unlock()
		if store != nil {
			st, ok, err := store.GetScan(id)
			if err != nil {
				return err
			}
			if !ok {
				return errNotFound
			}
			if api.ScanStatus(st.Status) == api.StatusRunning {
				return errConflict
			}
			return store.DeleteScan(id)
		}
		return errNotFound
	}
	if sc.status == api.StatusRunning {
		s.mu.Unlock()
		return errConflict
	}
	delete(s.scans, id)
	s.removeFromOrderLocked(id)
	s.mu.Unlock()
	if store != nil {
		if err := store.DeleteScan(id); err != nil {
			log.Warnf("failed to delete scan %s from store: %v", id, err)
		}
	}
	return nil
}

// ListScans returns all scans, newest first. Summaries omit Result: the
// report body only ships on the single-scan endpoint, keeping the 2s
// Web UI poll payload small.
func (s *Server) ListScans() []api.ScanSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.ScanSummary, 0, len(s.order))
	for i := len(s.order) - 1; i >= 0; i-- {
		out = append(out, s.summaryLocked(s.scans[s.order[i]], false))
	}
	return out
}

// GetScan returns one scan's summary, including the report result. Falls back
// to the persistent Store for terminal scans pruned from the in-memory cache.
func (s *Server) GetScan(id string) (api.ScanSummary, error) {
	s.mu.Lock()
	sc := s.scans[id]
	if sc != nil {
		sum := s.summaryLocked(sc, true)
		s.mu.Unlock()
		return sum, nil
	}
	store := s.store
	s.mu.Unlock()
	if store != nil {
		st, ok, err := store.GetScan(id)
		if err == nil && ok {
			return api.ScanSummary{
				ID:          st.ID,
				Target:      st.Target,
				Provider:    st.Provider,
				Model:       st.Model,
				Status:      api.ScanStatus(st.Status),
				CreatedAt:   st.CreatedAt,
				FinishedAt:  st.FinishedAt,
				Error:       st.Error,
				ReportReady: st.ReportReady,
				Result:      st.Result,
			}, nil
		}
	}
	return api.ScanSummary{}, errNotFound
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
		if s.oobBroker != nil {
			_ = s.oobBroker.Close(ctx)
		}
		return nil
	case <-ctx.Done():
		// Deadline expired while stops were in flight: release the root
		// context too, then report the deadline.
		s.rootCancel()
		if s.oobBroker != nil {
			_ = s.oobBroker.Close(ctx)
		}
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

// Handler returns the HTTP handler. When a web client handler is configured
// it serves GET / (catch-all); specific /healthz and /api/v1/... patterns
// always win over it. Matching cross-origin requests — a configured
// -cors-origin, or a loopback sibling of the request destination (see
// loopbackSiblingOrigin) — get the CORS response headers and /api/ preflights
// are answered 204 (browser preflights never carry credentials).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	// /oob/ is NOT registered here: the method-less "/oob/" pattern conflicts
	// with the SPA catch-all "GET /" below (neither is more general under
	// net/http precedence rules), which panicked Handler() construction in
	// serve mode. It dispatches through a dedicated mux at the end of this
	// function instead.
	mux.HandleFunc("POST /api/v1/scans", s.handleCreateScan)
	mux.HandleFunc("GET /api/v1/scans", s.handleListScans)
	mux.HandleFunc("GET /api/v1/scans/{id}", s.handleGetScan)
	mux.HandleFunc("POST /api/v1/scans/{id}/stop", s.handleStopScan)
	mux.HandleFunc("DELETE /api/v1/scans/{id}", s.handleDeleteScan)
	mux.HandleFunc("GET /api/v1/scans/{id}/report", s.handleReport)
	mux.HandleFunc("GET /api/v1/scans/{id}/findings.json", s.handleFindingsJSON)
	mux.HandleFunc("GET /api/v1/scans/{id}/findings.sarif", s.handleFindingsSARIF)
	mux.HandleFunc("GET /api/v1/scans/{id}/events", s.handleEvents)
	mux.HandleFunc("GET /api/v1/scans/{id}/kg", s.handleScanKG)
	mux.HandleFunc("GET /api/v1/scans/{id}/logs", s.handleScanLogs)
	mux.HandleFunc("GET /api/v1/scans/{id}/config", s.handleScanConfig)
	mux.HandleFunc("GET /api/v1/findings", s.handleFindings)
	mux.HandleFunc("GET /api/v1/targets", s.handleTargets)
	mux.HandleFunc("GET /api/v1/targets/{domain}/sitemap", s.handleTargetSitemap)
	mux.HandleFunc("GET /api/v1/modules", s.handleModules)
	mux.HandleFunc("GET /api/v1/config/defaults", s.handleConfigDefaults)
	mux.HandleFunc("GET /api/v1/server/info", s.handleServerInfo)
	mux.HandleFunc("GET /api/v1/openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /api/v1/openapi.yaml", s.handleOpenAPIYAML)
	mux.HandleFunc("POST /api/v1/modules/{name}/execute", s.handleModuleExecute)
	mux.HandleFunc("POST /api/v1/module-jobs", s.handleModuleJobCreate)
	mux.HandleFunc("GET /api/v1/module-jobs", s.handleModuleJobList)
	mux.HandleFunc("GET /api/v1/module-jobs/{job_id}", s.handleModuleJobGet)
	mux.HandleFunc("DELETE /api/v1/module-jobs/{job_id}", s.handleModuleJobDelete)
	mux.HandleFunc("POST /api/v1/scans/{id}/steer", s.handleScanSteerPost)
	mux.HandleFunc("GET /api/v1/scans/{id}/steer", s.handleScanSteerList)
	mux.HandleFunc("POST /api/v1/server/shutdown", s.handleServerShutdown)
	if s.webHandler != nil {
		mux.Handle("GET /", s.webHandler)
	}

	// cors wraps the handler and answers /api/ preflights. An origin gets the
	// CORS headers when it matches -cors-origin ("*" = any origin), or when it
	// is a loopback sibling of the request's destination
	// (loopbackSiblingOrigin): the dashboard served from one loopback spelling
	// of this server (e.g. http://127.0.0.1:8765) may point its connection at
	// another (http://localhost:8765), which is cross-origin to the browser
	// even though both spellings are this same process. Anything else gets
	// zero CORS headers.
	cors := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			allowed := s.corsOrigin == "*" ||
				(origin != "" && origin == s.corsOrigin) ||
				(origin != "" && loopbackSiblingOrigin(origin, r.Host, r.TLS != nil))
			// Origin-dependent responses must be marked Vary: Origin so shared
			// caches never hand a no-CORS response to a sibling origin or vice
			// versa. A specific -cors-origin makes every response vary
			// (established behavior); the loopback rule makes only requests
			// carrying an Origin vary. With "*" every response is identical.
			if s.corsOrigin != "*" && (s.corsOrigin != "" || origin != "") {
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
			// Answer /api/ preflights before dispatch; browsers send
			// OPTIONS without credentials.
			if r.Method == http.MethodOptions && strings.HasPrefix(r.URL.Path, "/api/") {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	handler := cors(mux)
	if s.oobBroker == nil {
		return handler
	}
	oobMux := http.NewServeMux()
	oobMux.HandleFunc("/oob/", s.oobBroker.ServePublic)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Any verb hitting a canary path is callback evidence, so the broker
		// must see them all; the dedicated mux keeps that method-agnostic
		// match without conflicting with "GET /". Non-canonical spellings
		// (e.g. "//oob/x") fall back to the cleaned path so mangled probes
		// still land on the broker rather than the SPA.
		p := r.URL.Path
		if !strings.HasPrefix(p, "/oob/") {
			p = cleanURLPath(p)
		}
		if strings.HasPrefix(p, "/oob/") {
			oobMux.ServeHTTP(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

// loopbackSiblingOrigin reports whether origin is a loopback URL whose scheme
// and effective port match the request destination (host + isTLS). Browsers
// compute Origin from the serving page's URL, so such an Origin can only come
// from a page this very server served (or a local tool); requests between the
// loopback spellings of the same host:port are first-party traffic, not a
// grant to third parties. Foreign hosts, other ports, scheme mismatches, and
// the literal "null" origin are all rejected.
func loopbackSiblingOrigin(origin, host string, isTLS bool) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" {
		return false
	}
	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	if u.Scheme != scheme || !scope.IsLoopbackHost(u.Hostname()) {
		return false
	}
	return effectivePort(u.Port(), scheme) == effectivePort(hostPortOnly(host), scheme)
}

// effectivePort maps an absent port to the scheme default so "http://x" and
// "http://x:80" compare equal.
func effectivePort(port, scheme string) string {
	if port != "" {
		return port
	}
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// hostPortOnly extracts the port from an authority-form Host value
// ("127.0.0.1:8765", "[::1]:8765", "localhost"); "" when there is none.
func hostPortOnly(host string) string {
	if _, p, err := net.SplitHostPort(strings.TrimSpace(host)); err == nil {
		return p
	}
	return ""
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	// Scan configs are small JSON documents; reject anything oversized
	// before the decoder sees it.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	// Decode into the defaults so absent fields keep LoadConfig semantics
	// (e.g. efficiency_mode defaults to true unless explicitly false).
	cfg := api.DefaultScanConfig()
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return
	}
	summary, err := s.StartScan(r.Context(), cfg.ToAgent())
	if err != nil {
		var dup *DuplicateScanError
		switch {
		case errors.As(err, &dup):
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "existing_id": dup.ExistingID})
		case errors.Is(err, ErrTooManyScans):
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		case errors.Is(err, errNoTarget), errors.Is(err, errPolicyDenied):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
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
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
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
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, errConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	var (
		err     error
		backend string
	)
	switch {
	case s.readyCheck != nil:
		err = s.readyCheck(ctx)
	case s.store != nil:
		backend = s.store.Backend()
		err = s.store.Ping(ctx)
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "unavailable",
			"error":  err.Error(),
		})
		return
	}
	resp := map[string]string{"status": "ready"}
	if backend != "" {
		resp["backend"] = backend
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) removeFromOrderLocked(id string) {
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			return
		}
	}
}

func validBearerToken(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	hdr := r.Header.Get("Authorization")
	const prefix = "Bearer "
	return strings.HasPrefix(hdr, prefix) && subtle.ConstantTimeCompare([]byte(hdr[len(prefix):]), []byte(token)) == 1
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	s.serveScanArtifact(w, r, "", "text/markdown; charset=utf-8", "report not ready",
		func(sc *scan) string { return sc.reportMarkdown },
		func(st matrix.StoredScan) string { return st.ReportMarkdown },
	)
}

func (s *Server) handleFindingsJSON(w http.ResponseWriter, r *http.Request) {
	s.serveScanArtifact(w, r, "fire_starter_findings.json", "application/json", "findings export not ready",
		func(sc *scan) string { return sc.findingsJSON },
		func(st matrix.StoredScan) string { return st.FindingsJSON },
	)
}

func (s *Server) handleFindingsSARIF(w http.ResponseWriter, r *http.Request) {
	s.serveScanArtifact(w, r, "fire_starter_findings.sarif", "application/sarif+json", "findings export not ready",
		func(sc *scan) string { return sc.findingsSARIF },
		func(st matrix.StoredScan) string { return st.FindingsSARIF },
	)
}

func (s *Server) serveScanArtifact(
	w http.ResponseWriter,
	r *http.Request,
	filename string,
	contentType string,
	notReadyMsg string,
	fromMem func(*scan) string,
	fromStore func(matrix.StoredScan) string,
) {
	id := r.PathValue("id")
	s.mu.Lock()
	sc := s.scans[id]
	var path, cached string
	if sc != nil {
		path = sc.reportPath
		cached = fromMem(sc)
	}
	store := s.store
	s.mu.Unlock()
	if sc == nil {
		if store != nil {
			if st, ok, err := store.GetScan(id); err == nil && ok {
				if body := fromStore(st); body != "" {
					w.Header().Set("Content-Type", contentType)
					_, _ = w.Write([]byte(body))
					return
				}
				writeJSON(w, http.StatusNotFound, map[string]string{"error": notReadyMsg})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": errNotFound.Error()})
		return
	}
	if cached != "" {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write([]byte(cached))
		return
	}
	if path != "" {
		diskPath := path
		if filename != "" {
			diskPath = filepath.Join(filepath.Dir(path), filename)
		}
		if data, err := os.ReadFile(diskPath); err == nil {
			w.Header().Set("Content-Type", contentType)
			_, _ = w.Write(data)
			return
		}
	}
	if store != nil {
		if st, ok, err := store.GetScan(id); err == nil && ok {
			if body := fromStore(st); body != "" {
				w.Header().Set("Content-Type", contentType)
				_, _ = w.Write([]byte(body))
				return
			}
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": notReadyMsg})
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

// handleServerShutdown asks the process to shut down gracefully. The
// response is written before the callback runs so the client always gets
// a complete answer, then main's signal/serve teardown proceeds exactly
// as if the user had pressed Ctrl+C.
func (s *Server) handleServerShutdown(w http.ResponseWriter, _ *http.Request) {
	if s.shutdownRequest == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "shutdown not configured"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "shutting down"})
	go s.shutdownRequest()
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
		writeJSON(w, http.StatusNotFound, map[string]string{"error": errNotFound.Error()})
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
	w.Header().Set("X-Accel-Buffering", "no")

	for _, entry := range logs {
		name, data := eventFrame(api.WorkerEvent{Type: api.EventLog, Entry: entry})
		if err := writeFrame(name, data); err != nil {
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
		case <-s.rootCtx.Done():
			return // Shutdown cancels the root ctx: close streams so httpSrv.Shutdown drains promptly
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
