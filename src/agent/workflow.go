package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"charm.land/fantasy"
	"charm.land/fantasy/providers/openai"
	"github.com/charmbracelet/log"

	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	core "fire_starter/src/modules/core"
	"fire_starter/src/scope"
)

func initializeModel(ctx context.Context, cfg Config) (fantasy.LanguageModel, error) {
	var provider fantasy.Provider
	var err error

	switch strings.ToLower(cfg.Provider) {
	case "openrouter":
		apiKey := strings.TrimSpace(cfg.APIKey)
		if apiKey == "" {
			apiKey = strings.TrimSpace(os.Getenv("OPENROUTER_API_KEY"))
		}
		if apiKey == "" {
			return nil, fmt.Errorf("provider openrouter requires an API key: set api_key in the scan config or OPENROUTER_API_KEY")
		}
		provider, err = openai.New(
			openai.WithBaseURL(normalizeBaseURL(cfg.Provider, cfg.BaseURL)),
			openai.WithAPIKey(apiKey),
			openai.WithHeaders(map[string]string{
				"HTTP-Referer": "https://github.com/damicoac/fire_starter",
				"X-Title":      "fire_starter",
			}),
		)
	case "local", "ollama":
		opts := []openai.Option{openai.WithBaseURL(normalizeBaseURL(cfg.Provider, cfg.BaseURL))}
		if key := strings.TrimSpace(cfg.APIKey); key != "" {
			opts = append(opts, openai.WithAPIKey(key))
		}
		provider, err = openai.New(opts...)
	default:
		return nil, fmt.Errorf("unsupported provider: %s (supported: openrouter, local)", cfg.Provider)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to init provider %s: %w", cfg.Provider, err)
	}

	return provider.LanguageModel(ctx, cfg.Model)
}

// retryableGenErrorTokens lists the lowercase substrings in provider errors
// that indicate a transient failure worth retrying: throttling/quota
// responses, timeouts, and connection-level hiccups.
var retryableGenErrorTokens = []string{
	"429", "rate limit", "quota", "resource_exhausted",
	"timeout", "connection reset", "eof", "temporary",
}

// fiveXXStatusToken matches a bare 500-599 status code in an error string.
var fiveXXStatusToken = regexp.MustCompile(`\b5\d{2}\b`)

// isRetryableGenErrorMessage classifies an error string: true means retrying
// the generation may plausibly succeed; anything else (auth failures,
// malformed requests) fails fast instead of burning the retry budget.
func isRetryableGenErrorMessage(msg string) bool {
	msg = strings.ToLower(msg)
	for _, token := range retryableGenErrorTokens {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return fiveXXStatusToken.MatchString(msg)
}

func generateWithRetry(ctx context.Context, model fantasy.LanguageModel, call fantasy.Call, maxRetries int) (*fantasy.Response, error) {
	var resp *fantasy.Response
	var err error
	backoff := 500 * time.Millisecond
	for attempt := 0; attempt <= maxRetries; attempt++ {
		resp, err = model.Generate(ctx, call)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt < maxRetries {
			errLower := strings.ToLower(err.Error())
			if !isRetryableGenErrorMessage(errLower) {
				// Non-transient failure: retrying cannot fix it, so surface
				// the error immediately.
				return nil, err
			}
			isRateLimit := strings.Contains(errLower, "429") || strings.Contains(errLower, "rate limit") || strings.Contains(errLower, "quota") || strings.Contains(errLower, "resource_exhausted")
			maxWait := 6 * time.Second
			if isRateLimit {
				maxWait = 30 * time.Second
				if backoff < 2*time.Second {
					backoff = 2 * time.Second
				}
			}
			// ±20% jitter so concurrent workers retrying the same provider do
			// not wake in lockstep and re-trigger the throttling.
			sleep := time.Duration(float64(backoff) * (0.8 + 0.4*rand.Float64()))
			log.Warnf("LLM generation error (attempt %d/%d): %v. Retrying in %v...", attempt+1, maxRetries, err, sleep)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(sleep):
			}
			backoff *= 2
			if backoff > maxWait {
				backoff = maxWait
			}
		}
	}
	return nil, err
}

// normalizeBaseURL resolves the effective API base URL for a provider:
// a built-in default when the config sets none, else the caller's URL
// normalized onto the provider's canonical path layout.
func normalizeBaseURL(provider string, baseURL string) string {
	p := strings.ToLower(provider)
	if baseURL == "" {
		if p == "openrouter" {
			return "https://openrouter.ai/api/v1"
		}
		return "http://127.0.0.1:11434/v1" // local/ollama default
	}
	trimmed := strings.TrimRight(baseURL, "/")
	switch p {
	case "local", "ollama":
		if strings.HasSuffix(trimmed, "/v1") {
			return trimmed
		}
		return trimmed + "/v1"
	default: // openrouter: map bare hosts onto the /api/v1 path
		if strings.HasSuffix(trimmed, "/api/v1") {
			return trimmed
		}
		if strings.HasSuffix(trimmed, "/api") {
			return trimmed + "/v1"
		}
		return trimmed + "/api/v1"
	}
}

// newAgentEnv builds the shared run environment: the technique catalog, the
// module executor, the knowledge graph (with persisted target state restored),
// and the engagement scope. scopeGuard is the run's pre-built ConfigScopeGuard
// (built once in RunAgent and shared with the dial guard). On success the
// caller owns closing env.kg.
func newAgentEnv(target string, cfg Config, onKGUpdate func(*matrix.KnowledgeGraph), scopeGuard *scope.Guard) (*agentEnv, error) {
	decisions, err := executor.LoadDecisions()
	if err != nil {
		return nil, err
	}
	executor, err := executor.New(decisions)
	if err != nil {
		return nil, fmt.Errorf("failed to init executor: %w", err)
	}
	executor.SetOOBPublicHost(cfg.OOBPublicHost)

	// Catalog drift check: decisions.json entries and registered technique
	// modules must match 1:1 in both directions, otherwise the agent would
	// either advertise tools it cannot run or never run registered modules.
	declared := executor.RegisteredTechniques()
	registered := core.RegisteredModuleTechniques()
	for _, m := range registered {
		if !declared[m] {
			return nil, fmt.Errorf("catalog drift: module %q registered but no decisions.json entry", m)
		}
	}
	for m := range declared {
		if _, ok := core.GetModuleFactory(m); !ok {
			return nil, fmt.Errorf("catalog drift: decision %q has no registered module", m)
		}
	}
	for _, d := range decisions {
		if !matrix.IsValidPhase(d.Phase) {
			return nil, fmt.Errorf("catalog drift: decision %q has invalid phase %q", d.Identifier, d.Phase)
		}
	}

	kg := matrix.NewKnowledgeGraph()
	kg.ConfigTarget = target
	// Install the update callback BEFORE restoring persisted state or seeding
	// scope so observers (the Web UI) see the initial population too.
	kg.SetOnUpdate(onKGUpdate)

	env := &agentEnv{
		cfg:              cfg,
		kg:               kg,
		executor:         executor,
		initialTarget:    target,
		allowlist:        make(map[string]bool),
		toolStageByName:  make(map[string]matrix.Phase),
		globalIters:      new(int),
		payloadHashes:    make(map[string]bool),
		helperProcessed:  make(map[string]bool),
		httpRequestState: &httpRequestGateState{gates: make(map[string]map[string]bool)},
		runStartedAt:     time.Now().UTC(),
	}
	for _, t := range executor.Tools() {
		env.toolStageByName[t.Name] = matrix.Phase(t.Phase)
	}

	if err := restorePersistedTargets(env); err != nil {
		env.kg.Close()
		return nil, err
	}
	configureTargetScope(env, scopeGuard)
	return env, nil
}

// restorePersistedTargets reloads previously recorded target state from
// the findings database into the knowledge graph. Failure is fatal: resuming with a silent
// empty graph would re-attack targets the engagement already covered, so
// init/load errors propagate to the caller (which closes the graph and fails
// the run). Only the fresh-run state clear stays best-effort: the run is
// starting clean either way.
func restorePersistedTargets(env *agentEnv) error {
	// The findings database comes from the config's db_uri; empty is
	// legitimate and resolves inside InitDB via FIRE_STARTER_DB_URI,
	// DATABASE_URL, then the built-in default.
	if _, err := matrix.InitDB(env.cfg.DBURI); err != nil {
		return fmt.Errorf("failed to init findings database: %w", err)
	}
	if env.cfg.FreshRun {
		if err := matrix.ResetTargetState(env.initialTarget); err != nil {
			log.Warnf("Fresh run: failed to clear persisted state for %s: %v", env.initialTarget, err)
		} else {
			log.Infof("Fresh run: cleared persisted engagement state for %s", env.initialTarget)
		}
	}
	storedStates, err := matrix.LoadTargetStates()
	if err != nil {
		return fmt.Errorf("failed to load persisted target states: %w", err)
	}
	if len(storedStates) == 0 {
		return nil
	}
	// Sort by domain ascending so a bare-host row ("h.com" is a
	// lexicographic prefix of "h.com/admin") restores through the faithful
	// replay path before its legacy path-keyed variants fold into it.
	sort.Slice(storedStates, func(i, j int) bool {
		return storedStates[i].TargetDomain < storedStates[j].TargetDomain
	})
	for _, st := range storedStates {
		if strings.TrimSpace(st.TargetDomain) == "" {
			continue
		}
		if hostKey := matrix.HostScopeTarget(st.TargetDomain); hostKey != st.TargetDomain {
			// Legacy path-keyed row (pre host-scope minting): fold its
			// state into the host target instead of re-minting a
			// schedulable path row.
			restoreFoldLegacyTargetState(env, hostKey, st)
			continue
		}
		if !env.kg.EnsureTarget(st.TargetDomain, st.Type) {
			log.Warnf("Restore: could not ensure target %s (type %s), skipping replay", st.TargetDomain, st.Type)
			continue
		}
		for _, port := range st.OpenPorts {
			env.kg.AddPort(st.TargetDomain, port)
		}
		for port, service := range st.PortServices {
			env.kg.AddPortService(st.TargetDomain, port, service)
		}
		for _, tok := range st.Tokens {
			env.kg.AddToken(st.TargetDomain, "default", tok)
		}
		for _, cred := range st.Credentials {
			env.kg.AddCredential(st.TargetDomain, cred.Username, cred.Password)
		}
		for _, tool := range st.ExecutedTools {
			env.kg.MarkToolExecuted(st.TargetDomain, tool)
		}
		if st.SiteMapJSON != "" {
			var sm matrix.SiteMap
			if err := json.Unmarshal([]byte(st.SiteMapJSON), &sm); err != nil {
				log.Warnf("Restore: could not parse site map for target %s: %v", st.TargetDomain, err)
			} else {
				env.kg.MutateTarget(st.TargetDomain, func(t *matrix.Target) { t.SiteMap = &sm })
			}
		}
		// The persisted score is the accumulated truth; the AddPort replay
		// bump above is an approximation. SetTargetPhase re-saves the state
		// below, so without this the score would drift monotonically downward
		// across runs.
		if ok := env.kg.MutateTarget(st.TargetDomain, func(t *matrix.Target) { t.Score = st.Score }); !ok {
			log.Warnf("Restore: could not apply persisted score for target %s", st.TargetDomain)
		}
		if st.CurrentPhase != "" {
			env.kg.SetTargetPhase(st.TargetDomain, matrix.Phase(st.CurrentPhase))
		}
	}
	log.Infof("Restored %d target state(s) from persistent storage. (run with -fresh to start clean)", len(storedStates))
	return nil
}

// restoreFoldLegacyTargetState folds a legacy path-keyed target_state row
// (domain "h.com/admin") into its host target ("h.com") instead of re-minting
// a schedulable path row. EnsureTarget keeps the stored type ("url" when the
// row has none); a single MutateTarget closure unions the persisted fields —
// it runs under kg.mu, so it must not call any other KnowledgeGraph method.
// Unlike the host-row replay, nothing here re-saves to the database: the fold
// re-applies on every restore until a natural save persists the host row.
func restoreFoldLegacyTargetState(env *agentEnv, hostKey string, st matrix.StoredTargetState) {
	foldType := st.Type
	if foldType == "" {
		foldType = "url"
	}
	if !env.kg.EnsureTarget(hostKey, foldType) {
		log.Warnf("Restore: could not ensure host target %s to fold %s, skipping", hostKey, st.TargetDomain)
		return
	}
	var sm matrix.SiteMap
	haveSitemap := false
	if st.SiteMapJSON != "" {
		if err := json.Unmarshal([]byte(st.SiteMapJSON), &sm); err != nil {
			log.Warnf("Restore: could not parse site map for target %s: %v", st.TargetDomain, err)
		} else {
			haveSitemap = true
		}
	}
	if ok := env.kg.MutateTarget(hostKey, func(t *matrix.Target) {
		t.OpenPorts = unionSlices(t.OpenPorts, st.OpenPorts)
		t.Tokens = unionSlices(t.Tokens, st.Tokens)
		t.ExecutedTools = unionSlices(t.ExecutedTools, st.ExecutedTools)
		if len(st.PortServices) > 0 {
			if t.PortServices == nil {
				t.PortServices = make(map[int]string, len(st.PortServices))
			}
			for port, service := range st.PortServices {
				if _, exists := t.PortServices[port]; !exists {
					t.PortServices[port] = service
				}
			}
		}
		t.Credentials = unionSlices(t.Credentials, st.Credentials)
		if haveSitemap {
			if t.SiteMap == nil {
				t.SiteMap = &sm
			} else {
				t.SiteMap.Merge(&sm)
			}
		}
		if st.Score > t.Score {
			t.Score = st.Score
		}
		if st.CurrentPhase != "" && matrix.PhaseRank(matrix.Phase(st.CurrentPhase)) > matrix.PhaseRank(t.CurrentPhase) {
			t.CurrentPhase = matrix.Phase(st.CurrentPhase)
		}
	}); !ok {
		log.Warnf("Restore: could not fold %s into host target %s", st.TargetDomain, hostKey)
		return
	}
	log.Infof("Restore: folded legacy path row %s into host target %s", st.TargetDomain, hostKey)
}

// unionSlices returns base followed by every add value not already present
// (exact-value union; host values keep their order and come first).
func unionSlices[T comparable](base, add []T) []T {
	seen := make(map[T]bool, len(base)+len(add))
	for _, v := range base {
		seen[v] = true
	}
	for _, v := range add {
		if !seen[v] {
			seen[v] = true
			base = append(base, v)
		}
	}
	return base
}

// buildAllowlist seeds the IP allowlist from the configured whitelist entries,
// registering each entry in the knowledge graph.
func buildAllowlist(env *agentEnv) map[string]bool {
	allowlist := make(map[string]bool)
	for _, ip := range env.cfg.IPWhitelist {
		trimmed := strings.TrimSpace(ip)
		if parsed := net.ParseIP(trimmed); parsed != nil {
			allowlist[parsed.String()] = true
			env.kg.AddAllowedIP(parsed.String())
			env.kg.AddIP(parsed.String())
			continue
		}
		// Non-IP entries are hostnames; resolve them the same way
		// ConfigScopeGuard does so the run-mode allowlist and the scope
		// guard agree on what the whitelist covers.
		for _, resolved := range scope.ResolveIPs(trimmed) {
			allowlist[resolved] = true
			env.kg.AddAllowedIP(resolved)
			env.kg.AddIP(resolved)
		}
	}
	return allowlist
}

// registerInitialTarget registers the configured engagement target in the
// knowledge graph as URL or IP and allowlists its resolved addresses.
// resolvedIPs carries the target's already-resolved addresses (the caller's
// single scope.ResolveIPs pass) so the target is not resolved again here.
func registerInitialTarget(kg *matrix.KnowledgeGraph, target string, resolvedIPs []string) {
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			for _, ip := range resolvedIPs {
				kg.AddAllowedIP(ip)
			}
		}
		kg.AddURL(target, target)
		return
	}
	if net.ParseIP(target) != nil {
		kg.AddAllowedIP(target)
		kg.AddIP(target)
		return
	}
	for _, ip := range resolvedIPs {
		kg.AddAllowedIP(ip)
	}
	kg.AddURL("http://"+target, "http://"+target)
}

// configureTargetScope seeds the knowledge graph with the engagement scope:
// target domains, the IP allowlist (kept empty when only the initial target
// is in scope), the configured credentials, and the context values. It also
// installs the run's pre-built scopeGuard; the target itself is resolved
// once here and shared with registerInitialTarget.
func configureTargetScope(env *agentEnv, scopeGuard *scope.Guard) {
	kg := env.kg
	target := env.initialTarget
	cfg := env.cfg

	// Populate TargetDomains whitelist from config
	domains := cfg.TargetDomains
	if len(domains) == 0 {
		domains = deriveDefaultTargetDomains(target)
	}

	// For backwards compatibility, set BaseDomain to the first target domain
	base := ""
	if len(domains) > 0 {
		first := domains[0]
		if strings.HasPrefix(first, "*.") {
			base = first[2:]
		} else {
			base = first
		}
	}
	kg.SetTargetScope(domains, base)

	allowlist := buildAllowlist(env)
	targetIPs := scope.ResolveIPs(target)
	for _, ip := range targetIPs {
		if len(allowlist) == 0 || allowlist[ip] {
			kg.AddAllowedIP(ip)
			kg.AddIP(ip)
		}
	}
	registerInitialTarget(kg, target, targetIPs)
	for _, cred := range cfg.Credentials {
		if strings.TrimSpace(cred.Username) == "" {
			continue
		}
		kg.AddCredential(target, strings.TrimSpace(cred.Username), cred.Password)
	}
	kg.SetContextValue("ip_whitelist", cfg.IPWhitelist)
	kg.SetContextValue("rules_of_engagement", cfg.RulesOfEngagement)
	env.allowlist = allowlist
	env.scopeGuard = scopeGuard
}

// deriveDefaultTargetDomains derives the scoped domain set from the initial
// target when the configuration specifies no explicit target domains.
func deriveDefaultTargetDomains(target string) []string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return nil
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}

	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Hostname() == "" {
		return nil
	}

	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "" {
		return nil
	}
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return []string{host}
	}

	return []string{host, "*." + host}
}

// orderTargetsByScore orders pending targets by their knowledge-graph score,
// highest first, so high-value hosts get the iteration budget before weakly
// scoring ones. The sort is stable, so equal scores keep the deterministic
// alphabetical order GetPendingTargets returns.
func orderTargetsByScore(kg *matrix.KnowledgeGraph, pending []string) []string {
	scores := make(map[string]int, len(pending))
	for _, tVal := range pending {
		if t, ok := kg.GetTarget(tVal); ok && t != nil {
			scores[tVal] = t.Score
		}
	}
	sorted := append([]string(nil), pending...)
	sort.SliceStable(sorted, func(i, j int) bool { return scores[sorted[i]] > scores[sorted[j]] })
	return sorted
}

// runOrchestrationLoop schedules the target agent loop over every pending
// target the knowledge graph discovers, ordered by target score descending,
// until the iteration budget is spent. It returns the set of targets that
// were scheduled during this run; a cancelled context aborts scheduling and
// returns the context error alongside the partial set.
func runOrchestrationLoop(ctx context.Context, env *agentEnv) (map[string]bool, error) {
	processedTargets := make(map[string]bool)

	for {
		if err := ctx.Err(); err != nil {
			return processedTargets, err
		}
		if reachedIterationLimit(*env.globalIters, env.cfg.MaxIters) {
			log.Warnf("Global run loop reached MaxIters (%d). Stopping target scheduling.", env.cfg.MaxIters)
			break
		}

		pendingTargets := orderTargetsByScore(env.kg, env.kg.GetPendingTargets(processedTargets))

		if len(pendingTargets) == 0 {
			break
		}

		for _, tVal := range pendingTargets {
			if err := ctx.Err(); err != nil {
				return processedTargets, err
			}
			if reachedIterationLimit(*env.globalIters, env.cfg.MaxIters) {
				log.Warnf("Global run loop reached MaxIters (%d). Skipping remaining pending targets.", env.cfg.MaxIters)
				break
			}
			processedTargets[tVal] = true
			log.Infof("Starting agent loop for target: %s", tVal)
			if err := runTargetAgent(ctx, env, tVal); err != nil {
				log.Errorf("Target agent for %s failed: %v", tVal, err)
			}
		}
	}
	return processedTargets, nil
}

// buildGlobalHelperTools assembles the toolset for post-loop helper runs:
// every registered technique tool plus the query and vulnerability logging
// control tools.
func buildGlobalHelperTools(env *agentEnv) []fantasy.Tool {
	var activeTools []fantasy.Tool
	for _, t := range env.executor.Tools() {
		activeTools = append(activeTools, fantasy.FunctionTool{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: t.InputSchema,
		})
	}
	activeTools = append(activeTools, queryKnowledgeGraphTool())
	activeTools = append(activeTools, logVulnerabilityTool())
	return activeTools
}

// runPostLoopHelpers validates candidate findings from this run that are
// still unresolved after the orchestration loop, one helper sub-agent per
// finding. A candidate is in scope when its target was scheduled this run or
// its DB row was minted at/after the run started (catches reporting-phase
// hosts whose path targets still discover, and mid-run host discoveries);
// historical rows on never-scheduled hosts and findings already validated
// during the target loops are skipped, so stale rows cannot re-enter helper
// processing.
func runPostLoopHelpers(ctx context.Context, env *agentEnv, processed map[string]bool) {
	if ctx.Err() != nil {
		log.Infof("post-loop helper processing cancelled: %v", ctx.Err())
		return
	}
	if reachedIterationLimit(*env.globalIters, env.cfg.MaxIters) {
		log.Warnf("Skipping post-loop vulnerability helper processing because MaxIters (%d) was reached.", env.cfg.MaxIters)
		return
	}

	preVulns, preErr := matrix.GetVulnerabilities()
	if preErr != nil {
		log.Warnf("pre-helper vulnerability query failed, skipping post-loop validation: %v", preErr)
		return
	}

	activeTools := buildGlobalHelperTools(env)
	for _, v := range preVulns {
		if ctx.Err() != nil {
			log.Infof("post-loop helper processing cancelled: %v", ctx.Err())
			return
		}
		if v.Status != matrix.VulnerabilityStatusCandidate {
			continue
		}
		normalized := normalizeTarget(v.TargetDomain)
		key := fmt.Sprintf("%s|%s", normalized, v.Finding)
		if env.helperProcessed[key] {
			log.Infof("Skipping candidate finding already validated during the target loops: target=%s vuln_id=%s", v.TargetDomain, v.VulnID)
			continue
		}
		scheduled := processed[normalized]
		fresh := !env.runStartedAt.IsZero() && !v.DateTime.Before(env.runStartedAt)
		if !scheduled && !fresh {
			log.Infof("Skipping candidate finding outside this run's scope (target unscheduled and row predates run start): target=%s vuln_id=%s", v.TargetDomain, v.VulnID)
			continue
		}
		scope := "scheduled target this run"
		if !scheduled {
			scope = "fresh row this run"
		}
		log.Infof("Processing remaining candidate finding (%s): target=%s vuln_id=%s finding=%q", scope, v.TargetDomain, v.VulnID, v.Finding)
		if _, helperInterrupted := runVulnerabilityHelperSubAgent(ctx, env, v.TargetDomain, v.Finding, v.VulnID, activeTools); !helperInterrupted {
			// Only a finished helper counts as validated; an interrupted
			// one leaves the candidate for a later pass or a fresh run.
			env.helperProcessed[key] = true
		}
	}
}

// RunAgent executes the full autonomous assessment: it initializes the model,
// builds the shared run environment, drives the target orchestration loop,
// validates remaining candidate findings with helper sub-agents, and writes
// the final report. A cancelled context aborts the run with the context
// error and skips the report write.
func RunAgent(ctx context.Context, target string, cfg Config, onKGUpdate func(*matrix.KnowledgeGraph)) (string, error) {
	// The engagement scope guard is built once per run: it backs the dial
	// guard here, the payload checks via env.scopeGuard, and its target
	// resolution feeds the initial target registration.
	guard := ConfigScopeGuard(cfg)
	// Apply TLS opt-in and the connect-time scope dial guard once, before any
	// module can issue requests. The dial guard re-checks every resolved
	// address at connect time, closing the DNS-rebinding TOCTOU left open by
	// check-time payload inspection alone.
	if err := core.ConfigureTransport(core.TransportConfig{
		InsecureSkipVerify: cfg.TLSSkipVerify,
		GuardDial:          guard.DialGuard(),
	}); err != nil {
		return "", err
	}

	model, err := initializeModel(ctx, cfg)
	if err != nil {
		return "", err
	}

	env, err := newAgentEnv(target, cfg, onKGUpdate, guard)
	if err != nil {
		return "", err
	}
	defer env.kg.Close()
	env.model = model

	processedTargets, err := runOrchestrationLoop(ctx, env)
	if err != nil {
		return "", err
	}
	runPostLoopHelpers(ctx, env, processedTargets)
	if ctx.Err() != nil {
		// Cancelled: the run never completed, so no report is written.
		return "", ctx.Err()
	}
	return generateFinalReport(ctx, env), nil
}
