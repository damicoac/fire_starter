// resources.go — the read-only REST resources (kg, logs, config, findings,
// targets, sitemap, module catalog, config defaults, server info, OpenAPI
// spec) plus the scoped module-execute endpoint. Handlers live apart from
// server.go to keep the registry/SSE core readable; they follow the same
// conventions: r.PathValue, writeJSON, and the s.mu lock discipline of
// serveScanArtifact (snapshot under the lock, store I/O after it).
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	core "fire_starter/src/modules/core"

	"fire_starter/src/agent"
	"fire_starter/src/api"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"github.com/charmbracelet/log"
)

// executeTimeout bounds a single REST module execution; the request context
// additionally cancels early on client disconnect.
const executeTimeout = 300 * time.Second

// handleModuleExecute mirrors the MCP fire_starter_execute_module tool
// (src/mcp/mcp_server.go): catalog check, scope-guard FIRST, then the
// executor run with log collection. Divergences are deliberate: no KG
// intelligence extraction (the server owns no live KG — workers do), and
// policy failures become HTTP statuses (403/404/429/500) while the module's
// own outcome stays data — success and module-level error are both 200.
func (s *Server) handleModuleExecute(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	_, names := moduleCatalog()
	if !names[name] {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown module"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var payload map[string]any
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return
	}
	if payload == nil {
		payload = map[string]any{}
	}
	if err := s.apiGuard.AllowPayload(payload); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "target out of scope: " + err.Error()})
		return
	}
	select {
	case s.execSem <- struct{}{}:
		defer func() { <-s.execSem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many concurrent module executions"})
		return
	}
	exec, err := s.sharedExecutor()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := s.installTransportGuard(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.installOOBBroker()
	ctx, cancel := context.WithTimeout(r.Context(), executeTimeout)
	defer cancel()
	var logs []string
	result, err := exec.ExecuteByToolName(ctx, name, payload, func(msg string) { logs = append(logs, msg) })
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "error", "error": err.Error(), "logs": logs})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "result": result, "logs": logs})
	// Same success-only technique recording the async job path performs.
	s.recordTechnique(payload, name)
}

// sharedExecutor lazily builds the process-level module executor, mirroring
// main.go's MCP wiring (executor.New + SetOOBPublicHost). The build runs
// once; a failed build is remembered and re-reported as a 500 on every call.
func (s *Server) sharedExecutor() (*executor.Real, error) {
	s.execOnce.Do(func() {
		decisions, derr := executor.LoadDecisions()
		if derr != nil {
			s.executorErr = fmt.Errorf("load decisions: %w", derr)
			return
		}
		exec, berr := executor.New(decisions)
		if berr != nil {
			s.executorErr = fmt.Errorf("initialize executor: %w", berr)
			return
		}
		exec.SetOOBPublicHost(s.defaultOOBHost)
		s.executor = exec
	})
	return s.executor, s.executorErr
}

// installTransportGuard wires the connect-time dial guard into the shared
// HTTP transport, closing the DNS-rebinding TOCTOU the check-time
// AllowPayload cannot cover — the same set-once process-global install MCP
// mode performs in main.go. Serve mode configures nothing else, so there is
// no competing configuration.
func (s *Server) installTransportGuard() error {
	var err error
	s.execTransportOnce.Do(func() {
		err = core.ConfigureTransport(core.TransportConfig{
			InsecureSkipVerify: s.transportTLSSkipVerify,
			GuardDial:          s.apiGuard.DialGuard(),
		})
	})
	return err
}

// installOOBBroker publishes the server's OOB broker coordinates to the
// in-process OOBManager seam (core.ConfigureOOBBroker), once. Without a
// broker the seam stays empty and execution behaves exactly as before
// (private loopback listener); workers are unaffected — they receive the
// same coordinates via env vars, which keep precedence over the seam.
func (s *Server) installOOBBroker() {
	s.oobOnce.Do(func() {
		if s.oobBroker == nil {
			return
		}
		url, token, prefix := s.oobBroker.Coordinates()
		core.ConfigureOOBBroker(url, token, prefix)
	})
}

// resolveScan consults memory first, then the store, mirroring
// serveScanArtifact: sc is the live registry entry (nil when unknown to the
// registry), st the persisted row (ok=false when unknown to the store).
func (s *Server) resolveScan(id string) (sc *scan, st matrix.StoredScan, storeHit bool, err error) {
	s.mu.Lock()
	sc = s.scans[id]
	store := s.store
	s.mu.Unlock()
	if sc != nil {
		return sc, matrix.StoredScan{}, false, nil
	}
	if store == nil {
		return nil, matrix.StoredScan{}, false, nil
	}
	st, ok, err := store.GetScan(id)
	if err != nil {
		return nil, matrix.StoredScan{}, false, err
	}
	return nil, st, ok, nil
}

func scanUnknown(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": errNotFound.Error()})
}

func scanStoreErr(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
}

// handleScanKG serves the latest knowledge-graph snapshot: byte-identical to
// the SSE kg event data. Unknown scan → 404 "scan not found"; a known scan
// without a (valid) snapshot → 404 "knowledge graph not available yet".
func (s *Server) handleScanKG(w http.ResponseWriter, r *http.Request) {
	sc, st, storeHit, err := s.resolveScan(r.PathValue("id"))
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	if sc == nil && !storeHit {
		scanUnknown(w)
		return
	}
	kg := st.LastKGJSON
	if sc != nil {
		s.mu.Lock()
		kg = sc.lastKG
		s.mu.Unlock()
	}
	if len(kg) == 0 || !json.Valid(kg) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "knowledge graph not available yet"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(kg)
}

// handleScanLogs serves the in-memory log ring. Logs are not persisted: a
// store-only scan (after a restart) resolves to an empty array after the
// same existence check as the other per-scan resources.
func (s *Server) handleScanLogs(w http.ResponseWriter, r *http.Request) {
	sc, _, storeHit, err := s.resolveScan(r.PathValue("id"))
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	if sc == nil && !storeHit {
		scanUnknown(w)
		return
	}
	logs := []api.LogEntry{}
	if sc != nil {
		s.mu.Lock()
		logs = append(logs, sc.logs...)
		s.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

// handleScanConfig serves the scan's effective config with secrets redacted
// on both paths: the memory path re-runs redactConfigJSON over the live
// config; the store path serves ConfigJSON, which CreateScan stored already
// redacted. The JSON is re-marshaled through api.ScanConfig so field order
// and omissions follow the wire contract.
func (s *Server) handleScanConfig(w http.ResponseWriter, r *http.Request) {
	sc, st, storeHit, err := s.resolveScan(r.PathValue("id"))
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	if sc == nil && !storeHit {
		scanUnknown(w)
		return
	}
	cfgJSON := st.ConfigJSON
	if sc != nil {
		s.mu.Lock()
		cfgJSON = redactConfigJSON(sc.cfg)
		s.mu.Unlock()
	}
	var cfg api.ScanConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "decode stored config: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

// handleFindings serves store-wide vulnerability records. Rows are
// deduplicated (agent.DedupVulnerabilitiesDeterministic), reduced to
// resolved statuses (confirmed/informational) unless
// include_disproven=true, then filtered by the validated query filters.
func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not configured"})
		return
	}
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))
	if status != "" && !matrix.IsValidVulnerabilityStatus(status) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status value: " + status})
		return
	}
	severity := strings.TrimSpace(q.Get("severity"))
	if severity != "" && !matrix.IsValidVulnerabilitySeverity(severity) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid severity value: " + severity})
		return
	}
	target := strings.TrimSpace(q.Get("target"))

	var vulns []matrix.VulnInfo
	var err error
	if target != "" {
		vulns, err = s.store.GetVulnerabilitiesByTarget(target)
	} else {
		vulns, err = s.store.GetVulnerabilities()
	}
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	vulns = agent.DedupVulnerabilitiesDeterministic(vulns)
	if q.Get("include_disproven") != "true" {
		vulns = matrix.FilterResolvedVulnerabilities(vulns)
	}
	if status != "" {
		vulns = filterVulns(vulns, func(v matrix.VulnInfo) bool { return v.Status == status })
	}
	if severity != "" {
		vulns = filterVulns(vulns, func(v matrix.VulnInfo) bool { return v.Severity == severity })
	}

	findings := make([]api.Finding, 0, len(vulns))
	for _, v := range vulns {
		findings = append(findings, api.Finding{
			VulnID:          v.VulnID,
			TargetDomain:    v.TargetDomain,
			Finding:         v.Finding,
			Status:          v.Status,
			Severity:        v.Severity,
			TestCode:        v.TestCode,
			Exploitable:     v.Exploitable,
			PoCStatus:       v.PoCStatus,
			PoCResponse:     v.PoCResponse,
			CVSSVector:      v.CVSSVector,
			CVSSScore:       v.CVSSScore,
			AttackTechnique: v.AttackTechnique,
			DateTime:        v.DateTime,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

func filterVulns(vulns []matrix.VulnInfo, keep func(matrix.VulnInfo) bool) []matrix.VulnInfo {
	out := vulns[:0]
	for _, v := range vulns {
		if keep(v) {
			out = append(out, v)
		}
	}
	return out
}

// handleTargets serves every persisted per-target engagement row, sorted by
// score (desc) then target (asc).
func (s *Server) handleTargets(w http.ResponseWriter, _ *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not configured"})
		return
	}
	states, err := s.store.LoadTargetStates()
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	targets := make([]api.TargetState, 0, len(states))
	for _, st := range states {
		targets = append(targets, targetStateWire(st))
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].Score != targets[j].Score {
			return targets[i].Score > targets[j].Score
		}
		return targets[i].Target < targets[j].Target
	})
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func targetStateWire(st matrix.StoredTargetState) api.TargetState {
	ts := api.TargetState{
		Target:             st.TargetDomain,
		Type:               st.Type,
		CurrentPhase:       st.CurrentPhase,
		Score:              st.Score,
		OpenPorts:          st.OpenPorts,
		Tokens:             st.Tokens,
		SitemapNodes:       sitemapNodeCount(st.SiteMapJSON),
		ExecutedToolsCount: len(st.ExecutedTools),
		ExecutedTechniques: st.ExecutedTools,
	}
	if len(st.PortServices) > 0 {
		ts.PortServices = make(map[string]string, len(st.PortServices))
		for port, svc := range st.PortServices {
			ts.PortServices[strconv.Itoa(port)] = svc
		}
	}
	for _, c := range st.Credentials {
		ts.Credentials = append(ts.Credentials, api.Credential{Username: c.Username, Password: c.Password})
	}
	return ts
}

// sitemapNodeCount reports only the node count of a stored site map; the
// raw tree travels on the sitemap endpoint. Empty or unparseable JSON is
// zero nodes.
func sitemapNodeCount(siteMapJSON string) int {
	if strings.TrimSpace(siteMapJSON) == "" {
		return 0
	}
	var sm matrix.SiteMap
	if err := json.Unmarshal([]byte(siteMapJSON), &sm); err != nil {
		return 0
	}
	return sm.NodeCount()
}

// handleTargetSitemap serves one target's site-map tree by exact domain.
func (s *Server) handleTargetSitemap(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if s.store == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "target not found"})
		return
	}
	states, err := s.store.LoadTargetStates()
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	for _, st := range states {
		if st.TargetDomain != domain {
			continue
		}
		// Same posture as the kg endpoint: an empty or corrupt stored tree is
		// "not available" (404) rather than a broken JSON envelope.
		siteMapJSON := strings.TrimSpace(st.SiteMapJSON)
		if siteMapJSON == "" || !json.Valid([]byte(siteMapJSON)) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "sitemap not available"})
			return
		}
		st.SiteMapJSON = siteMapJSON
		writeJSON(w, http.StatusOK, map[string]any{
			"target":     domain,
			"node_count": sitemapNodeCount(st.SiteMapJSON),
			"site_map":   json.RawMessage(st.SiteMapJSON),
		})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "target not found"})
}

// The module catalog is a pure function of the embedded decisions, so it is
// built once. It uses the registry directly (NewToolRegistry) — NOT
// executor.New, which instantiates every module factory and belongs on the
// execute path only. catalogNames doubles as execute's unknown-module check.
var (
	catalogOnce   sync.Once
	catalogModule []api.ModuleInfo
	catalogNames  map[string]bool
)

func moduleCatalog() ([]api.ModuleInfo, map[string]bool) {
	catalogOnce.Do(func() {
		catalogModule = []api.ModuleInfo{}
		catalogNames = map[string]bool{}
		decisions, err := executor.LoadDecisions()
		if err != nil {
			// The catalog is embedded; reaching here means a broken build.
			// Serve an empty catalog (execute then 404s everything).
			log.Errorf("load decisions for module catalog: %v", err)
			return
		}
		tools := executor.NewToolRegistry(decisions).ListTools() // sorted by identifier
		catalogModule = make([]api.ModuleInfo, 0, len(tools))
		catalogNames = make(map[string]bool, len(tools))
		for _, t := range tools {
			catalogModule = append(catalogModule, api.ModuleInfo{
				Name:        t.Name,
				Description: t.Description,
				Identifier:  t.Identifier,
				Technique:   t.Technique,
				Phase:       t.Phase,
				AttackID:    executor.AttackIDForTool(t.Name),
				InputSchema: t.InputSchema,
			})
			catalogNames[t.Name] = true
		}
	})
	return catalogModule, catalogNames
}

func (s *Server) handleModules(w http.ResponseWriter, _ *http.Request) {
	modules, _ := moduleCatalog()
	writeJSON(w, http.StatusOK, map[string]any{"modules": modules})
}

func (s *Server) handleConfigDefaults(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.DefaultScanConfig())
}

// serverInfoVersion resolves the running binary's build version. `go run`
// and unstripped dev builds report "(devel)" — served as-is.
func serverInfoVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" {
		return "unknown"
	}
	return bi.Main.Version
}

func (s *Server) handleServerInfo(w http.ResponseWriter, _ *http.Request) {
	backend := "none"
	if s.store != nil {
		backend = s.store.Backend()
	}
	active := 0
	s.mu.Lock()
	for _, sc := range s.scans {
		if sc.status == api.StatusRunning {
			active++
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, api.ServerInfo{
		Version:     serverInfoVersion(),
		Backend:     backend,
		MaxScans:    s.maxScans,
		ActiveScans: active,
	})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	spec, err := api.OpenAPISpec()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "build OpenAPI spec: " + err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(spec)
}

// handleOpenAPIYAML serves the same contract marshaled as YAML, for codegen
// and interop tools that prefer the YAML form (application/yaml). The body
// is the api.OpenAPISpecYAML mirror of the JSON document — one builder, two
// encodings.
func (s *Server) handleOpenAPIYAML(w http.ResponseWriter, _ *http.Request) {
	spec, err := api.OpenAPISpecYAML()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "build OpenAPI spec: " + err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(spec)
}
