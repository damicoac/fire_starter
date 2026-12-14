package matrix

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"charm.land/fantasy"
	"github.com/charmbracelet/log"
	"golang.org/x/net/publicsuffix"

	"fire_starter/src/executor"
	core "fire_starter/src/modules/core"
)

// loopbackTargetsAllowed reports the opt-in FIRE_STARTER_ALLOW_LOOPBACK_TARGET
// hatch: when set (true/1/yes), scan targets that resolve only to loopback
// addresses are schedulable instead of silently dropped. The default stays
// dropped: the guard keeps a scanner from attacking itself via wildcard DNS
// or misconfigured scope, so enabling it is an explicit operator choice.
func loopbackTargetsAllowed() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

// GenerateVulnID generates a deterministic hash for a vulnerability based on its target and description.
func GenerateVulnID(target, finding string) string {
	normalizedTarget := NormalizeURL(target)
	trimmedFinding := strings.TrimSpace(finding)
	hash := md5.Sum([]byte(normalizedTarget + trimmedFinding))
	return hex.EncodeToString(hash[:])
}

func NormalizeURL(u string) string {
	u = strings.TrimSpace(u)
	lower := strings.ToLower(u)
	if strings.HasPrefix(lower, "http://") {
		u = u[7:]
	} else if strings.HasPrefix(lower, "https://") {
		u = u[8:]
	}
	lower = strings.ToLower(u)
	if strings.HasPrefix(lower, "www.") {
		u = u[4:]
	}
	if idx := strings.Index(u, "#"); idx != -1 {
		u = u[:idx]
	}
	if idx := strings.Index(u, "?"); idx != -1 {
		u = u[:idx]
	}
	u = strings.TrimRight(u, "/")

	slashIdx := strings.Index(u, "/")
	if slashIdx != -1 {
		u = strings.ToLower(u[:slashIdx]) + u[slashIdx:]
	} else {
		u = strings.ToLower(u)
	}
	return u
}

// HostScopeTarget reduces a target identifier to its host (scheme, path,
// query, fragment, and any trailing junk such as shell pipework stripped;
// host:port preserved; bare IPs unchanged). Findings and vuln ids key on the
// host so helper resolution matches rows regardless of the URL path a
// finding was discovered on.
func HostScopeTarget(value string) string {
	value = NormalizeURL(value)
	if idx := strings.IndexAny(value, "/?# \t\r\n|"); idx != -1 {
		value = value[:idx]
	}
	return value
}

// CanonicalFindingText collapses a finding string to a canonical form for
// dedup: trimmed, whitespace-squeezed, case-folded. Reworded duplicates that
// differ only in casing/spacing compare equal.
func CanonicalFindingText(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(s)), " "))
}

func ResolveAndNormalizeURL(u string, baseCtx string) string {
	u = strings.TrimSpace(u)
	baseCtx = strings.TrimSpace(baseCtx)

	if u == "" {
		return ""
	}

	var baseURL *url.URL
	if baseCtx != "" {
		if !strings.HasPrefix(baseCtx, "http://") && !strings.HasPrefix(baseCtx, "https://") {
			parsed, err := url.Parse("http://" + baseCtx)
			if err == nil {
				baseURL = parsed
			}
		} else {
			parsed, err := url.Parse(baseCtx)
			if err == nil {
				baseURL = parsed
			}
		}
	}

	hasScheme := strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
	if !hasScheme {
		isAbsoluteSchemeless := false

		firstSeg := u
		if idx := strings.Index(u, "/"); idx != -1 {
			firstSeg = u[:idx]
		}

		if baseURL != nil {
			if strings.HasPrefix(u, baseURL.Host+"/") || u == baseURL.Host {
				isAbsoluteSchemeless = true
			} else if strings.HasSuffix(firstSeg, "."+baseURL.Host) {
				isAbsoluteSchemeless = true
			}
		}

		if net.ParseIP(firstSeg) != nil || (strings.Contains(firstSeg, ":") && net.ParseIP(strings.Split(firstSeg, ":")[0]) != nil) {
			isAbsoluteSchemeless = true
		} else if strings.Contains(firstSeg, ".") {
			if baseURL == nil {
				isAbsoluteSchemeless = true
			}
		}

		if isAbsoluteSchemeless {
			u = "http://" + u
			hasScheme = true
		}
	}

	if baseURL != nil && !hasScheme {
		refURL, err := url.Parse(u)
		if err == nil {
			resolved := baseURL.ResolveReference(refURL)
			u = resolved.String()
		}
	}

	return NormalizeURL(u)
}

type CredentialInfo struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// ProofOfConcept aliases core.ProofOfConcept so both packages share one type.
type ProofOfConcept = core.ProofOfConcept

type TestCase struct {
	VulnID      string           `json:"vuln_id"`
	ToolName    string           `json:"tool_name"`
	Target      string           `json:"target"`
	Payload     string           `json:"payload"`
	ResultData  string           `json:"result_data"`
	Description string           `json:"description"`
	Status      string           `json:"status,omitempty"`
	PoCs        []ProofOfConcept `json:"reproduction_steps,omitempty"`
}

type Target struct {
	Value         string   `json:"value"`
	Type          string   `json:"type"` // "ip" or "url"
	Score         int      `json:"score"`
	CurrentPhase  Phase    `json:"current_phase"`
	ExecutedTools []string `json:"executed_tools"`
	OpenPorts     []int    `json:"open_ports,omitempty"`
	// PortServices maps open ports to the application service identified
	// from their connection banner by the port scanner (contingency storage
	// per plan: Target.OpenPorts stays []int for target_state compat).
	PortServices    map[int]string   `json:"port_services,omitempty"`
	Tokens          []string         `json:"tokens,omitempty"`
	Vulnerabilities []string         `json:"vulnerabilities,omitempty"`
	Credentials     []CredentialInfo `json:"credentials,omitempty"`
	TestCases       []TestCase       `json:"test_cases,omitempty"`
	urlSignals      map[string]bool
	SiteMap         *SiteMap `json:"site_map,omitempty"`
}

type KnowledgeGraph struct {
	mu             sync.RWMutex
	BaseDomain     string   `json:"base_domain"`
	TargetDomains  []string `json:"target_domains"`
	allowedIPs     map[string]bool
	ConfigTarget   string `json:"config_target"`
	targets        map[string]*Target
	SessionCookies map[string][]*http.Cookie `json:"session_cookies"`
	Context        map[string]any            `json:"context"`
	Memory         *EpisodicMemory           `json:"-"`
	OnUpdate       func(*KnowledgeGraph)     `json:"-"`
	onUpdateMu     sync.RWMutex              `json:"-"`
	chanMu         sync.Mutex                `json:"-"`
	updateChan     chan struct{}             `json:"-"`
	version        atomic.Uint64
	lastSentVer    atomic.Uint64
}

type KnowledgeSnapshot struct {
	DiscoveredIPCount         int
	DiscoveredURLCount        int
	OpenPortCount             int
	HarvestedTokenCount       int
	VulnerabilityCount        int
	TargetPhases              map[string]Phase
	TargetVulnerabilityCounts map[string]int
	OpenPorts                 []int
}

func (kg *KnowledgeGraph) MarkClean(ver uint64) {
	for {
		current := kg.lastSentVer.Load()
		if ver <= current {
			break
		}
		if kg.lastSentVer.CompareAndSwap(current, ver) {
			break
		}
	}
}

func NewKnowledgeGraph() *KnowledgeGraph {
	kg := &KnowledgeGraph{
		targets:        make(map[string]*Target),
		SessionCookies: make(map[string][]*http.Cookie),
		Context:        make(map[string]any),
		TargetDomains:  make([]string, 0),
		allowedIPs:     make(map[string]bool),
		Memory:         NewEpisodicMemory(),
		updateChan:     make(chan struct{}, 1),
	}
	go func(ch <-chan struct{}) {
		var timer *time.Timer
		var timerCh <-chan time.Time
		for {
			select {
			case _, ok := <-ch:
				if !ok {
					if timer != nil {
						timer.Stop()
					}
					return
				}
				if timer == nil {
					timer = time.NewTimer(100 * time.Millisecond)
					timerCh = timer.C
				}
			case <-timerCh:
				timer = nil
				timerCh = nil
				currentVer := kg.version.Load()
				kg.onUpdateMu.RLock()
				callback := kg.OnUpdate
				kg.onUpdateMu.RUnlock()
				if callback != nil && currentVer > kg.lastSentVer.Load() {
					kg.MarkClean(currentVer)
					callback(kg)
				}
			}
		}
	}(kg.updateChan)
	return kg
}

// SetOnUpdate installs (or removes, by passing nil) the callback invoked on
// the debounce goroutine after knowledge-graph changes. It is safe to call
// concurrently with graph mutations and with the debounce goroutine itself.
func (kg *KnowledgeGraph) SetOnUpdate(fn func(*KnowledgeGraph)) {
	kg.onUpdateMu.Lock()
	defer kg.onUpdateMu.Unlock()
	kg.OnUpdate = fn
}

func (kg *KnowledgeGraph) Close() {
	kg.chanMu.Lock()
	defer kg.chanMu.Unlock()
	if kg.updateChan != nil {
		close(kg.updateChan)
		kg.updateChan = nil
	}
}

// Flush synchronously delivers a pending dirty snapshot to the OnUpdate
// callback, bypassing the 100 ms debounce. Safe to call concurrently with
// the debounce goroutine; a race may emit the same snapshot twice, which
// consumers treat as idempotent.
func (kg *KnowledgeGraph) Flush() {
	currentVer := kg.version.Load()
	if currentVer <= kg.lastSentVer.Load() {
		return
	}
	kg.MarkClean(currentVer)
	kg.onUpdateMu.RLock()
	cb := kg.OnUpdate
	kg.onUpdateMu.RUnlock()
	if cb != nil {
		cb(kg)
	}
}

func (kg *KnowledgeGraph) triggerUpdate() {
	kg.version.Add(1)
	kg.chanMu.Lock()
	defer kg.chanMu.Unlock()
	if kg.updateChan == nil {
		return
	}
	select {
	case kg.updateChan <- struct{}{}:
	default:
	}
}

func isZeroTarget(val string) bool {
	if val == "0.0.0.0" || val == "::" || val == "[::]" {
		return true
	}
	if strings.HasPrefix(val, "0.0.0.0:") || strings.HasPrefix(val, "0.0.0.0/") {
		return true
	}
	if strings.HasPrefix(val, "::/") || strings.HasPrefix(val, "[::]:") || strings.HasPrefix(val, "[::]/") {
		return true
	}
	if strings.HasPrefix(val, "http://0.0.0.0") || strings.HasPrefix(val, "https://0.0.0.0") ||
		strings.HasPrefix(val, "http://[::]") || strings.HasPrefix(val, "https://[::]") {
		return true
	}
	return false
}

func (kg *KnowledgeGraph) getOrCreateTarget(value string, targetType string) *Target {
	value = NormalizeURL(value)
	if value == "" {
		return nil
	}
	if isZeroTarget(value) {
		return nil
	}
	if kg.targets[value] == nil {
		score := 0
		if kg.ConfigTarget != "" && HostScopeTarget(kg.ConfigTarget) == value {
			score = 25
		}
		var sm *SiteMap
		if targetType == "url" || strings.Contains(value, ".") {
			sm = NewSiteMap(value)
		}
		kg.targets[value] = &Target{
			Value:           value,
			Type:            targetType,
			Score:           score,
			CurrentPhase:    PhaseReconnaissance,
			ExecutedTools:   make([]string, 0),
			OpenPorts:       make([]int, 0),
			Tokens:          make([]string, 0),
			Vulnerabilities: make([]string, 0),
			Credentials:     make([]CredentialInfo, 0),
			TestCases:       make([]TestCase, 0),
			urlSignals:      make(map[string]bool),
			SiteMap:         sm,
		}
	}
	return kg.targets[value]
}

// Clone creates a deep copy of a Target including slices, maps, and the
// SiteMap. With includeTestCases false the test-case/PoC slices are left
// nil — the shape the ToJSONWithoutTestCases dump wants; every other
// caller passes true.
func (t *Target) Clone(includeTestCases bool) *Target {
	if t == nil {
		return nil
	}
	tCopy := *t
	tCopy.ExecutedTools = append([]string(nil), t.ExecutedTools...)
	tCopy.OpenPorts = append([]int(nil), t.OpenPorts...)
	for port, service := range t.PortServices {
		if tCopy.PortServices == nil {
			tCopy.PortServices = make(map[int]string, len(t.PortServices))
		}
		tCopy.PortServices[port] = service
	}
	tCopy.Tokens = append([]string(nil), t.Tokens...)
	tCopy.Vulnerabilities = append([]string(nil), t.Vulnerabilities...)
	tCopy.Credentials = append([]CredentialInfo(nil), t.Credentials...)
	if includeTestCases {
		tCopy.TestCases = append([]TestCase(nil), t.TestCases...)
		// Redaction mutates PoC values in place under a read lock; sharing
		// the PoC backing arrays would let clone writes reach live state.
		for i := range tCopy.TestCases {
			tCopy.TestCases[i].PoCs = append([]ProofOfConcept(nil), tCopy.TestCases[i].PoCs...)
		}
	}
	if t.urlSignals != nil {
		tCopy.urlSignals = make(map[string]bool, len(t.urlSignals))
		for k, v := range t.urlSignals {
			tCopy.urlSignals[k] = v
		}
	}
	if t.SiteMap != nil {
		tCopy.SiteMap = t.SiteMap.Clone()
	}
	return &tCopy
}

// GetTarget returns a thread-safe cloned copy of the target for the given value.
func (kg *KnowledgeGraph) GetTarget(value string) (*Target, bool) {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	t, ok := kg.lookupTargetLocked(NormalizeURL(value), value)
	if !ok {
		return nil, false
	}
	return t.Clone(true), true
}

// GetTargetsSnapshot returns a thread-safe map of cloned targets.
func (kg *KnowledgeGraph) GetTargetsSnapshot() map[string]*Target {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	result := make(map[string]*Target, len(kg.targets))
	for k, v := range kg.targets {
		result[k] = v.Clone(true)
	}
	return result
}

// GetTargetValues returns all target keys under a read lock.
func (kg *KnowledgeGraph) GetTargetValues() []string {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	keys := make([]string, 0, len(kg.targets))
	for k := range kg.targets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// GetPendingTargets returns targets that have not yet been marked as
// processed and are not finished (reporting-phase targets are complete for
// this engagement and must not be re-scheduled on subsequent runs). Only
// host-scope keys are schedulable: empty, path-bearing, or otherwise
// malformed keys are never returned.
func (kg *KnowledgeGraph) GetPendingTargets(processed map[string]bool) []string {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	var pending []string
	for k, t := range kg.targets {
		if processed[k] || t.CurrentPhase == PhaseReporting || strings.TrimSpace(k) == "" || HostScopeTarget(k) != k {
			continue
		}
		pending = append(pending, k)
	}
	sort.Strings(pending)
	return pending
}

// GetIPTargets returns all discovered IP targets under a read lock.
func (kg *KnowledgeGraph) GetIPTargets() []string {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	var ips []string
	for _, t := range kg.targets {
		if t.Type == "ip" {
			ips = append(ips, t.Value)
		}
	}
	sort.Strings(ips)
	return ips
}

// GetURLTargets returns all discovered URL targets under a read lock.
func (kg *KnowledgeGraph) GetURLTargets() []string {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	var urls []string
	for _, t := range kg.targets {
		if t.Type == "url" {
			urls = append(urls, t.Value)
		}
	}
	sort.Strings(urls)
	return urls
}

// GetTargetPorts returns open ports keyed by target value under a read lock.
func (kg *KnowledgeGraph) GetTargetPorts() map[string][]int {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	ports := make(map[string][]int)
	for _, t := range kg.targets {
		if len(t.OpenPorts) > 0 {
			ports[t.Value] = append([]int(nil), t.OpenPorts...)
		}
	}
	return ports
}

// MutateTarget executes a locked mutation function on a specific target.
//
// Non-reentrant: fn runs while kg.mu is held, so fn MUST NOT call any other
// KnowledgeGraph method that acquires kg.mu (including MutateTarget itself) —
// doing so deadlocks. The Target pointer is only valid inside fn.
func (kg *KnowledgeGraph) MutateTarget(value string, fn func(t *Target)) bool {
	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()
	t, ok := kg.lookupTargetLocked(NormalizeURL(value), value)
	if !ok {
		return false
	}
	fn(t)
	return true
}

type ExtractedToken struct {
	SessionID string `json:"session_id"`
	Token     string `json:"token"`
}

type ExtractedIntelligence struct {
	DiscoveredIPs  []string `json:"discovered_ips"`
	DiscoveredURLs []string `json:"discovered_urls"`
	OpenPorts      []struct {
		IP      string `json:"ip"`
		Port    int    `json:"port"`
		Service string `json:"service,omitempty"`
	} `json:"open_ports"`
	HarvestedTokens []ExtractedToken `json:"harvested_tokens"`
	Vulnerabilities []string         `json:"vulnerabilities"`
	Credentials     []CredentialInfo `json:"credentials"`
	Summary         string           `json:"summary"`
}

func truncateToolResult(resultData string) string {
	if len(resultData) > 30000 {
		return resultData[:30000] + "... [TRUNCATED]"
	}
	return resultData
}

func extractPoCsFromMap(m map[string]any) []ProofOfConcept {
	steps, ok := m["reproduction_steps"]
	if !ok {
		return nil
	}
	stepsBytes, err := json.Marshal(steps)
	if err != nil {
		return nil
	}
	var pocs []ProofOfConcept
	_ = json.Unmarshal(stepsBytes, &pocs)
	return pocs
}

func (kg *KnowledgeGraph) ExtractIntelligence(ctx context.Context, model fantasy.LanguageModel, toolName, target string, payload map[string]any, resultData string) (string, string, error) {
	if model == nil {
		kg.structuralExtract(toolName, target, payload, resultData)
		return "Structural extraction complete.", "{}", nil
	}

	truncatedResult := truncateToolResult(resultData)

	// Read known findings without minting a target; suppresses re-reporting
	// of already-recorded findings under new wording.
	var knownFindings []string
	if t, ok := kg.GetTarget(HostScopeTarget(target)); ok {
		knownFindings = t.Vulnerabilities
	}
	if len(knownFindings) > 30 {
		knownFindings = knownFindings[:30]
	}

	knownFindingsBlock := ""
	if len(knownFindings) > 0 {
		knownFindingsBlock = "\nKnown findings already recorded for this target (do NOT re-report these or close paraphrases of them):\n"
		for _, f := range knownFindings {
			knownFindingsBlock += fmt.Sprintf("- %s\n", f)
		}
	}

	prompt := fmt.Sprintf(`You are an intelligence extraction sub-agent.
Analyze the following tool output from '%s' against target '%s'.
Extract structured intelligence and provide a concise summary.

Respond STRICTLY in the following JSON format:
{
  "discovered_ips": ["list of IPs"],
  "discovered_urls": ["list of URLs"],
  "open_ports": [{"ip": "1.2.3.4", "port": 80, "service": "HTTP"}],
  "harvested_tokens": [{"session_id": "name_of_role_or_user", "token": "the_cookie_or_token"}],
  "vulnerabilities": ["list of vulnerabilities (Provide descriptions only. DO NOT include reproduction steps or curl commands here. They are automatically extracted.)"],
  "credentials": [{"username": "user", "password": "pw"}],
  "summary": "A concise 1-3 sentence summary of what the tool achieved and found."
}
%s
Output:
%s`, toolName, target, knownFindingsBlock, truncatedResult)

	msg := fantasy.NewUserMessage(prompt)
	resp, err := model.Generate(ctx, fantasy.Call{
		Prompt: []fantasy.Message{msg},
	})
	if err != nil {
		return "", "", err
	}

	var rawText string
	for _, part := range resp.Content {
		if textPart, ok := part.(fantasy.TextContent); ok {
			rawText += textPart.Text
		}
	}

	rawText = strings.TrimSpace(rawText)
	if strings.HasPrefix(rawText, "```json") {
		rawText = strings.TrimPrefix(rawText, "```json")
		rawText = strings.TrimSuffix(rawText, "```")
	} else if strings.HasPrefix(rawText, "```") {
		rawText = strings.TrimPrefix(rawText, "```")
		rawText = strings.TrimSuffix(rawText, "```")
	}
	rawText = strings.TrimSpace(rawText)

	var extracted ExtractedIntelligence
	if err := json.Unmarshal([]byte(rawText), &extracted); err != nil {
		log.Warnf("Sub-agent JSON parse failed for %s on %s; falling back to structural extraction: %v", toolName, target, err)
		kg.structuralExtract(toolName, target, payload, resultData)
		return "Structural extraction fallback complete after sub-agent JSON parse failure.", "{}", nil
	}

	var parsedResult map[string]any
	var pocs []ProofOfConcept
	if err := json.Unmarshal([]byte(resultData), &parsedResult); err == nil {
		pocs = extractPoCsFromMap(parsedResult)
	}

	allowedIPs, allowedURLs := kg.filterCandidatesByScope(extracted.DiscoveredIPs, extracted.DiscoveredURLs)

	for _, ip := range allowedIPs {
		kg.AddIP(ip)
	}
	for _, u := range allowedURLs {
		kg.AddURL(u, target)
	}
	for _, p := range extracted.OpenPorts {
		kg.AddPort(p.IP, p.Port)
		kg.AddPortService(p.IP, p.Port, p.Service)
	}
	for _, t := range extracted.HarvestedTokens {
		kg.AddToken(target, t.SessionID, t.Token)
	}
	for _, v := range extracted.Vulnerabilities {
		kg.AddVulnerability(target, v)

		payloadBytes, _ := json.Marshal(payload)
		kg.AddTestCase(TestCase{
			ToolName:    toolName,
			Target:      target,
			Payload:     string(payloadBytes),
			ResultData:  truncatedResult,
			Description: v,
			PoCs:        pocs,
		})
	}
	for _, c := range extracted.Credentials {
		kg.AddCredential(target, c.Username, c.Password)
	}

	summary := extracted.Summary
	if len(allowedURLs) > 0 {
		summary += "\n\nDiscovered URLs: " + strings.Join(allowedURLs, ", ")
	}
	if len(allowedIPs) > 0 {
		summary += "\n\nDiscovered IPs: " + strings.Join(allowedIPs, ", ")
	}

	if kg.Memory != nil {
		kg.Memory.Store(MemoryEntry{
			Content:   fmt.Sprintf("Tool: %s | Target: %s | Summary: %s", toolName, target, summary),
			Timestamp: time.Now(),
			Metadata: map[string]string{
				"target":    target,
				"tool_name": toolName,
			},
		})
	}

	return summary, rawText, nil
}

func extractCandidateIPsAndURLs(text string) ([]string, []string) {
	if text == "" {
		return nil, nil
	}

	isDelim := func(r rune) bool {
		return r <= ' ' || r == '"' || r == '\'' || r == '`' || r == '<' || r == '>' ||
			r == '(' || r == ')' || r == '[' || r == ']' || r == '{' || r == '}' ||
			r == ',' || r == ';'
	}

	tokens := strings.FieldsFunc(text, isDelim)
	ipSeen := make(map[string]bool)
	urlSeen := make(map[string]bool)
	var rawIPs []string
	var rawURLs []string

	for _, token := range tokens {
		token = strings.Trim(token, ".,!?:;\"'()[]{}<>`")
		if token == "" {
			continue
		}

		// Check for IP (IPv4 or IPv6)
		if ip := net.ParseIP(token); ip != nil {
			s := ip.String()
			if s != "0.0.0.0" && s != "::" && !ip.IsLoopback() && !ipSeen[s] {
				ipSeen[s] = true
				rawIPs = append(rawIPs, s)
			}
			continue
		}

		// Check for URL prefixes
		lower := strings.ToLower(token)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "www.") {
			if !urlSeen[token] {
				urlSeen[token] = true
				rawURLs = append(rawURLs, token)
			}
			continue
		}

		// Check for domain or domain/path candidate
		if strings.Contains(token, ".") && !strings.HasPrefix(token, ".") && !strings.HasSuffix(token, ".") {
			hostCandidate := token
			if slashIdx := strings.Index(token, "/"); slashIdx != -1 {
				hostCandidate = token[:slashIdx]
			}
			if colonIdx := strings.Index(hostCandidate, ":"); colonIdx != -1 {
				hostCandidate = hostCandidate[:colonIdx]
			}
			if hostCandidate != "" && strings.Contains(hostCandidate, ".") {
				if _, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(hostCandidate)); err == nil {
					if !urlSeen[token] {
						urlSeen[token] = true
						rawURLs = append(rawURLs, token)
					}
					continue
				}
			}
		}

		// Check for relative path candidate
		if strings.HasPrefix(token, "/") && len(token) > 1 && !strings.HasPrefix(token, "//") {
			if !urlSeen[token] {
				urlSeen[token] = true
				rawURLs = append(rawURLs, token)
			}
		}
	}

	return rawIPs, rawURLs
}

func (kg *KnowledgeGraph) structuralExtract(toolName, target string, payload map[string]any, resultData string) {
	var parsed any
	var pocs []ProofOfConcept
	if err := json.Unmarshal([]byte(resultData), &parsed); err == nil {
		if parsedMap, ok := parsed.(map[string]any); ok {
			pocs = extractPoCsFromMap(parsedMap)
		}

		var inspect func(any)
		inspect = func(v any) {
			switch val := v.(type) {
			case map[string]any:
				if raw, ok := statusFieldOf(val); ok {
					statusVal := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
					if statusVal == "vulnerable" || statusVal == "informational" {
						desc := describeStatusFinding(val, toolName, statusVal)
						payloadBytes, _ := json.Marshal(payload)
						truncatedResult := truncateToolResult(resultData)
						tc := TestCase{
							ToolName:    toolName,
							Target:      target,
							Payload:     string(payloadBytes),
							ResultData:  truncatedResult,
							Description: desc,
							PoCs:        pocs,
						}
						if statusVal == "vulnerable" {
							kg.AddVulnerability(target, desc)
						} else {
							tc.Status = VulnerabilityStatusInformational
						}
						kg.AddTestCase(tc)
					}
				}
				for k, child := range val {
					key := strings.ToLower(strings.TrimSpace(k))
					if key == "cookies" {
						switch cvals := child.(type) {
						case string:
							kg.AddToken(target, "default", cvals)
						case []any:
							for _, c := range cvals {
								if cStr, ok := c.(string); ok {
									kg.AddToken(target, "default", cStr)
								}
							}
						}
					}
					inspect(child)
				}
			case []any:
				for _, child := range val {
					inspect(child)
				}
			}
		}
		inspect(parsed)
	}

	rawIPs, rawURLs := extractCandidateIPsAndURLs(resultData)
	allowedIPs, allowedURLs := kg.filterCandidatesByScopeWithContext(rawIPs, rawURLs, target)

	for _, ip := range allowedIPs {
		kg.AddIP(ip)
	}

	for _, u := range allowedURLs {
		kg.AddURL(u, target)
	}
}

// statusFieldOf returns the value of a map's "status" key, matching the key
// name case- and whitespace-insensitively. An exact match wins; a map
// carrying multiple ambiguous case variants reports no status at all.
func statusFieldOf(m map[string]any) (any, bool) {
	if v, ok := m["status"]; ok {
		return v, true
	}
	var found any
	matches := 0
	for k, v := range m {
		if strings.ToLower(strings.TrimSpace(k)) == "status" {
			found = v
			matches++
		}
	}
	if matches == 1 {
		return found, true
	}
	return nil, false
}

// describeStatusFinding picks the description text accompanying a status
// field from the object's detail/message/evidence/finding keys, falling back
// to a tool-prefixed summary when none of them carries text.
func describeStatusFinding(m map[string]any, toolName, statusVal string) string {
	// Only string values can become descriptions: fmt.Sprint on nested
	// objects/arrays yields map-order-dependent text that breaks
	// AddVulnerability's exact-string dedupe and destabilizes vuln IDs.
	byNormKey := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			continue
		}
		nk := strings.ToLower(strings.TrimSpace(k))
		if _, exists := byNormKey[nk]; !exists {
			byNormKey[nk] = strings.TrimSpace(s)
		}
	}
	for _, want := range []string{"detail", "message", "evidence", "finding"} {
		if s := byNormKey[want]; s != "" {
			return s
		}
	}
	return fmt.Sprintf("%s reported %s status", toolName, statusVal)
}

func (kg *KnowledgeGraph) StructuralExtract(toolName, target string, payload map[string]any, resultData string) {
	kg.structuralExtract(toolName, target, payload, resultData)
}

func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return strings.ToLower(base)
}

func MatchDomainOrIP(input string, pattern string) bool {
	input = strings.ToLower(strings.TrimSpace(input))
	pattern = strings.ToLower(strings.TrimSpace(pattern))

	if pattern == "" || input == "" {
		return false
	}
	if pattern == "*" {
		return true
	}

	if strings.HasPrefix(pattern, "*.") {
		base := strings.TrimPrefix(pattern, "*.")
		if base == "" {
			return false
		}
		if input == base {
			return true
		}
		if strings.HasSuffix(input, "."+base) {
			return true
		}
		return registrableDomain(input) == base
	}

	if strings.Contains(pattern, "*") {
		matched, err := filepath.Match(pattern, input)
		return err == nil && matched
	}

	return input == pattern
}

func (kg *KnowledgeGraph) filterCandidatesByScopeWithContext(ips []string, urls []string, baseCtx string) ([]string, []string) {
	kg.mu.RLock()
	defer kg.mu.RUnlock()

	allowedIPs := make([]string, 0, len(ips))
	for _, ip := range ips {
		if kg.ipAllowedLocked(ip) {
			allowedIPs = append(allowedIPs, ip)
		}
	}

	allowedURLs := make([]string, 0, len(urls))
	for _, candidateURL := range urls {
		if kg.urlAllowedByScopeLocked(candidateURL, baseCtx) {
			allowedURLs = append(allowedURLs, candidateURL)
		}
	}

	return allowedIPs, allowedURLs
}

func (kg *KnowledgeGraph) filterCandidatesByScope(ips []string, urls []string) ([]string, []string) {
	return kg.filterCandidatesByScopeWithContext(ips, urls, "")
}

// scopeDomainsLocked returns the configured domain scope: TargetDomains when
// set, else BaseDomain, else nil (unrestricted engagement scope).
func (kg *KnowledgeGraph) scopeDomainsLocked() []string {
	if len(kg.TargetDomains) > 0 {
		return kg.TargetDomains
	}
	if kg.BaseDomain != "" {
		return []string{kg.BaseDomain}
	}
	return nil
}

// ipAllowedLocked reports whether ip may create or extend a target. Single
// admission rule: Context["ip_whitelist"] (when set) must contain it, then
// TargetDomains (or BaseDomain) must match it by pattern or allowedIPs.
// No whitelist and no domains means unrestricted engagement scope.
func (kg *KnowledgeGraph) ipAllowedLocked(ip string) bool {
	if val, ok := kg.Context["ip_whitelist"]; ok {
		var whitelist []string
		if slice, ok := val.([]string); ok {
			whitelist = slice
		} else if slice, ok := val.([]any); ok {
			for _, item := range slice {
				if s, ok := item.(string); ok {
					whitelist = append(whitelist, s)
				}
			}
		}
		if len(whitelist) > 0 {
			allowed := false
			for _, wIP := range whitelist {
				if wIP == ip {
					allowed = true
					break
				}
			}
			if !allowed {
				return false
			}
		}
	}

	domains := kg.scopeDomainsLocked()
	if len(domains) == 0 {
		return true
	}
	for _, pattern := range domains {
		if pattern == "*" || MatchDomainOrIP(ip, pattern) {
			return true
		}
	}
	return kg.allowedIPs != nil && kg.allowedIPs[ip]
}

func (kg *KnowledgeGraph) urlAllowedByScopeLocked(candidateURL string, baseCtx string) bool {
	normalized := ResolveAndNormalizeURL(candidateURL, baseCtx)
	if normalized == "" {
		return false
	}

	parsed, err := url.Parse("https://" + normalized)
	if err != nil || parsed.Hostname() == "" {
		if strings.HasPrefix(candidateURL, "/") && !strings.HasPrefix(candidateURL, "//") {
			return true
		}
		return false
	}

	host := strings.ToLower(parsed.Hostname())
	// IP-literal hosts go through the same admission rule as bare IPs.
	if net.ParseIP(host) != nil {
		return kg.ipAllowedLocked(host)
	}
	domains := kg.scopeDomainsLocked()
	if len(domains) == 0 {
		return true
	}
	for _, pattern := range domains {
		if MatchDomainOrIP(host, pattern) {
			return true
		}
	}
	return false
}

func (kg *KnowledgeGraph) AddAllowedIP(ip string) {
	kg.mu.Lock()
	defer kg.mu.Unlock()
	if kg.allowedIPs == nil {
		kg.allowedIPs = make(map[string]bool)
	}
	kg.allowedIPs[ip] = true
}

// SetTargetScope replaces the target-domain scope under kg.mu. Call this
// instead of writing TargetDomains/BaseDomain directly (readers lock).
func (kg *KnowledgeGraph) SetTargetScope(domains []string, base string) {
	kg.mu.Lock()
	defer kg.mu.Unlock()
	kg.TargetDomains = append([]string(nil), domains...)
	kg.BaseDomain = base
}

func (kg *KnowledgeGraph) ToJSONWithoutTestCases(target string) ([]byte, error) {
	return kg.toJSONInternal(target, false, false)
}

// ToRedactedJSON renders the knowledge graph as JSON with every secret value
// (credential passwords, session tokens, cookie values) replaced by "REDACTED".
// Usernames, cookie names, and overall structure are preserved so the output
// remains useful for reports. Use this instead of ToJSON when writing the
// markdown report or any artifact that leaves the operator's machine.
func (kg *KnowledgeGraph) ToRedactedJSON(target string) ([]byte, error) {
	return kg.toJSONInternal(target, true, true)
}

func (kg *KnowledgeGraph) toJSONInternal(target string, includeTestCases bool, redactSecrets bool) ([]byte, error) {
	vulnerabilityRecords, _ := GetVulnerabilities()
	// Report dumps embed only resolved findings; candidate and disproven rows
	// stay DB-only (the workflow helper queue still reads them).
	vulnerabilityRecords = FilterResolvedVulnerabilities(vulnerabilityRecords)

	kg.mu.RLock()
	defer kg.mu.RUnlock()

	// Collect the raw secret strings once; they are scrubbed from every
	// structured field AND from free-text evidence (test-case payloads,
	// raw tool output, PoC requests, vulnerability test code, context
	// values) where harvested tokens and credentials routinely reappear.
	var secrets map[string]bool
	if redactSecrets {
		secrets = kg.secretValues()
	}

	targetsCopy := make(map[string]*Target, len(kg.targets))
	for k, v := range kg.targets {
		tCopy := v.Clone(includeTestCases)
		if target != "" && NormalizeURL(k) != NormalizeURL(target) {
			// Omit tokens and credentials for other targets: both are
			// target-attributed secrets, and shipping them in a scoped dump
			// leaks every other host's harvest to the LLM-facing surface.
			// Cookies cannot be scoped this way (see below), so they are
			// omitted wholesale when a target is requested.
			tCopy.Tokens = nil
			tCopy.Credentials = nil
		}
		if redactSecrets {
			for i := range tCopy.Credentials {
				tCopy.Credentials[i].Password = "REDACTED"
			}
			for i := range tCopy.Tokens {
				tCopy.Tokens[i] = "REDACTED"
			}
			for i := range tCopy.TestCases {
				tc := &tCopy.TestCases[i]
				tc.Payload = redactSecretText(tc.Payload, secrets)
				tc.ResultData = redactSecretText(tc.ResultData, secrets)
				tc.Description = redactSecretText(tc.Description, secrets)
				for j := range tc.PoCs {
					tc.PoCs[j].Request = redactSecretText(tc.PoCs[j].Request, secrets)
					tc.PoCs[j].Description = redactSecretText(tc.PoCs[j].Description, secrets)
				}
			}
		}
		targetsCopy[k] = tCopy
	}

	sessionCookies := kg.SessionCookies
	if target != "" {
		// SessionCookies is keyed by sessionID and host-only cookies carry
		// no Domain, so cookies cannot be attributed to a target — scoping
		// is impossible and omission is the only sound option. Tool
		// execution is unaffected: GetCookiesForRequest injects
		// domain-matching cookies into runs automatically, so the LLM never
		// needs raw cookie values.
		sessionCookies = nil
	} else if redactSecrets {
		// Raw token strings can surface in cookie Name or Value depending on
		// how the header parsed, so scrub both against the known secrets.
		sessionCookies = make(map[string][]*http.Cookie, len(kg.SessionCookies))
		for sid, cookies := range kg.SessionCookies {
			redacted := make([]*http.Cookie, len(cookies))
			for i, c := range cookies {
				rc := *c
				rc.Value = "REDACTED"
				for sec := range secrets {
					if strings.Contains(rc.Name, sec) {
						rc.Name = "REDACTED"
						break
					}
				}
				redacted[i] = &rc
			}
			sessionCookies[sid] = redacted
		}
	}

	if redactSecrets {
		for i := range vulnerabilityRecords {
			vulnerabilityRecords[i].TestCode = redactSecretText(vulnerabilityRecords[i].TestCode, secrets)
			vulnerabilityRecords[i].Finding = redactSecretText(vulnerabilityRecords[i].Finding, secrets)
		}
	}
	contextCopy := kg.Context
	if redactSecrets {
		contextCopy = make(map[string]any, len(kg.Context))
		for ck, cv := range kg.Context {
			if s, ok := cv.(string); ok {
				contextCopy[ck] = redactSecretText(s, secrets)
			} else {
				contextCopy[ck] = cv
			}
		}
	}

	type KGWrapper struct {
		// V stamps the worker/API snapshot protocol version onto
		// ToJSONWithoutTestCases payloads (api.KGSnapshot's wire
		// contract); report dumps carry no version and omit the field.
		V                    int                       `json:"v,omitempty"`
		BaseDomain           string                    `json:"base_domain"`
		TargetDomains        []string                  `json:"target_domains"`
		ConfigTarget         string                    `json:"config_target"`
		Targets              map[string]*Target        `json:"targets"`
		VulnerabilityRecords []VulnInfo                `json:"vulnerability_records"`
		SessionCookies       map[string][]*http.Cookie `json:"session_cookies"`
		Context              map[string]any            `json:"context"`
	}

	snapshotV := 0
	if !includeTestCases {
		snapshotV = 1
	}
	wrapper := KGWrapper{
		V:                    snapshotV,
		BaseDomain:           kg.BaseDomain,
		TargetDomains:        kg.TargetDomains,
		ConfigTarget:         kg.ConfigTarget,
		Targets:              targetsCopy,
		VulnerabilityRecords: vulnerabilityRecords,
		SessionCookies:       sessionCookies,
		Context:              contextCopy,
	}

	return json.Marshal(wrapper)
}

// redactSecretText replaces every known raw secret string in free-text
// evidence with "REDACTED". Tokens and credentials routinely reappear inside
// raw tool output, generated PoC requests, and context values; structured
// redaction alone would let them leak into the report.
func redactSecretText(s string, secrets map[string]bool) string {
	for sec := range secrets {
		s = strings.ReplaceAll(s, sec, "REDACTED")
	}
	return s
}

// secretValues collects every harvested secret known to the graph:
// credential passwords, tokens (raw and value-part form), and cookie
// values. Callers must hold kg.mu (at least RLock).
func (kg *KnowledgeGraph) secretValues() map[string]bool {
	secrets := make(map[string]bool)
	for _, tgt := range kg.targets {
		for _, cred := range tgt.Credentials {
			if cred.Password != "" {
				secrets[cred.Password] = true
			}
		}
		for _, tok := range tgt.Tokens {
			if tok != "" {
				secrets[tok] = true
				// Raw header form ("Cookie: session=abc") — the value part
				// is what reappears in tool output.
				if idx := strings.Index(tok, "="); idx != -1 {
					if val := strings.TrimSpace(tok[idx+1:]); val != "" {
						secrets[val] = true
					}
				}
			}
		}
	}
	for _, cookies := range kg.SessionCookies {
		for _, c := range cookies {
			if c.Value != "" {
				secrets[c.Value] = true
			}
		}
	}
	return secrets
}

// SecretRedactor returns a closure that replaces every harvested secret
// (credential passwords, tokens, cookie values) with "REDACTED" in free
// text. LLM-facing surfaces scrub raw payloads (test_code) with it so
// harvested secrets cannot travel to the provider.
func (kg *KnowledgeGraph) SecretRedactor() func(string) string {
	kg.mu.RLock()
	secrets := kg.secretValues()
	kg.mu.RUnlock()
	return func(s string) string { return redactSecretText(s, secrets) }
}

func (kg *KnowledgeGraph) AddIP(ip string) {
	if ip == "0.0.0.0" || ip == "::" {
		return
	}
	if parsed := net.ParseIP(ip); parsed != nil && parsed.IsLoopback() && !loopbackTargetsAllowed() {
		return
	}
	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()
	if !kg.ipAllowedLocked(ip) {
		return
	}

	// Idempotence: an already-tracked IP is not a new discovery. Skip the
	// score bump and update event so repeated AddIP calls cannot inflate
	// either (mirrors the early-return guard of AddPort/AddPortService).
	existing := kg.targets[NormalizeURL(ip)]
	if existing != nil && existing.Type == "ip" {
		return // already discovered
	}
	t := kg.getOrCreateTarget(ip, "ip")
	if t == nil {
		return
	}
	if existing != nil {
		// First touched via a generic write (url typing from MarkToolExecuted
		// or AddPort's default); adopt IP typing and count discovery once.
		t.Type = "ip"
	}
	t.Score++
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=discovered_ips value=%s score=%d", ip, t.Score)
}

// targetTypeForValue classifies a target value by shape: a bare IP (IPv4, or
// IPv6 with brackets stripped) is "ip"; everything else — hostnames, URLs —
// is "url". Ports do not imply a type: a hostname first touched via a port
// must not be typed "ip" and pollute GetIPTargets / ips queries. Existing
// targets keep their type (getOrCreateTarget never overwrites).
func targetTypeForValue(value string) string {
	candidate := value
	if strings.HasPrefix(candidate, "[") {
		if end := strings.Index(candidate, "]"); end != -1 {
			candidate = candidate[1:end]
		}
	}
	if net.ParseIP(candidate) != nil {
		return "ip"
	}
	return "url"
}

// EnsureTarget creates the target with the given type when it does not exist
// and reports whether the graph contains it afterwards. Restore-only this
// wave: it re-creates rows exactly as persisted (including static-asset path
// targets) without discovery-side score bumps; any future discovery-path
// caller must pass a sensible type.
func (kg *KnowledgeGraph) EnsureTarget(value, targetType string) bool {
	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()
	return kg.getOrCreateTarget(value, targetType) != nil
}

func (kg *KnowledgeGraph) AddPort(targetValue string, port int) {
	kg.mu.Lock()
	defer kg.mu.Unlock()
	if !kg.ipAllowedLocked(targetValue) {
		return
	}
	defer kg.triggerUpdate()

	t := kg.getOrCreateTarget(targetValue, targetTypeForValue(targetValue))
	if t == nil {
		return
	}

	for _, p := range t.OpenPorts {
		if p == port {
			return
		}
	}
	t.OpenPorts = append(t.OpenPorts, port)
	t.Score += 10
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=open_ports target=%s port=%d", targetValue, port)
}

// AddPortService records the application service identified on an open port
// by the port scanner. Empty service names are ignored so banners matching
// no signature never create entries.
func (kg *KnowledgeGraph) AddPortService(targetValue string, port int, service string) {
	if service == "" {
		return
	}
	kg.mu.Lock()
	if !kg.ipAllowedLocked(targetValue) {
		kg.mu.Unlock()
		return
	}

	t := kg.getOrCreateTarget(targetValue, targetTypeForValue(targetValue))
	changed := false
	if t != nil && t.PortServices[port] != service {
		if t.PortServices == nil {
			t.PortServices = make(map[int]string)
		}
		t.PortServices[port] = service
		log.Infof("KNOWLEDGE_GRAPH_UPDATE field=port_services target=%s port=%d service=%s", targetValue, port, service)
		changed = true
	}
	// Copy the save fields under the lock; persist outside it so the database
	// write cannot stall concurrent readers (mirrors MarkToolExecuted).
	// Only save when the map actually changed. The orchestration loop is
	// single-goroutine, so no concurrent AddPortService on the same target
	// can interleave the copy.
	savedTarget := ""
	var savedServices map[int]string
	if changed && t != nil {
		savedTarget = t.Value
		savedServices = copyPortServices(t.PortServices)
	}
	kg.mu.Unlock()
	if changed {
		kg.triggerUpdate()
	}

	// Persistence failure never fails the run — the in-memory KG remains
	// authoritative for this process.
	if err := SaveTargetPortServices(savedTarget, savedServices); err != nil {
		log.Warnf("Failed to persist port services for %s: %v", savedTarget, err)
	}
}

func isStaticAssetPath(path string) bool {
	path = strings.ToLower(strings.TrimSpace(path))
	if path == "" {
		return false
	}
	return strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".js") ||
		strings.HasSuffix(path, ".png") || strings.HasSuffix(path, ".jpg") ||
		strings.HasSuffix(path, ".jpeg") || strings.HasSuffix(path, ".svg") ||
		strings.HasSuffix(path, ".gif") || strings.HasSuffix(path, ".woff") ||
		strings.HasSuffix(path, ".woff2") || strings.HasSuffix(path, ".ico") ||
		strings.HasSuffix(path, ".ttf") || strings.HasSuffix(path, ".eot")
}

// scopeResolver resolves hostnames during scope admission. Package-level so
// its lookups can be bounded by a context (AddURL) instead of stalling.
var scopeResolver = &net.Resolver{}

func (kg *KnowledgeGraph) AddURL(u string, baseCtx string) {
	hasQuerySignal := strings.Contains(u, "?") || strings.Contains(u, "=")
	score := 1
	if hasQuerySignal {
		score += 5
	}

	rawDiscoveredURL := u
	u = ResolveAndNormalizeURL(u, baseCtx)
	if u == "" {
		return
	}

	parsed, err := url.Parse("https://" + u)
	if err != nil || parsed.Hostname() == "" {
		return
	}

	if isStaticAssetPath(parsed.Path) {
		return
	}

	kg.mu.RLock()
	domains := kg.scopeDomainsLocked()
	kg.mu.RUnlock()

	host := strings.ToLower(parsed.Hostname())
	var resolvedAllowedIPs []string
	if len(domains) > 0 {
		matched := false
		for _, pattern := range domains {
			if MatchDomainOrIP(host, pattern) {
				matched = true
				break
			}
		}
		if !matched {
			return
		}

		dnsCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if ips, err := scopeResolver.LookupIPAddr(dnsCtx, host); err == nil && len(ips) > 0 {
			allPlaceholder := true
			for _, addr := range ips {
				s := addr.IP.String()
				if s == "0.0.0.0" || s == "::" {
					continue
				}
				// Loopback counts as non-placeholder only under the opt-in
				// hatch; otherwise a loopback-resolving host stays dropped.
				if addr.IP.IsLoopback() && !loopbackTargetsAllowed() {
					continue
				}
				allPlaceholder = false
				resolvedAllowedIPs = append(resolvedAllowedIPs, s)
			}
			if allPlaceholder {
				return
			}
		}
	}

	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()

	for _, ipStr := range resolvedAllowedIPs {
		if kg.allowedIPs == nil {
			kg.allowedIPs = make(map[string]bool)
		}
		kg.allowedIPs[ipStr] = true
	}

	t := kg.getOrCreateTarget(HostScopeTarget(u), "url")
	if t == nil {
		return
	}
	if t.SiteMap == nil {
		t.SiteMap = NewSiteMap(t.Value)
	}
	_ = t.SiteMap.AddURL(rawDiscoveredURL, "", 0, "", nil)
	_ = t.SiteMap.AddURL(u, "", 0, "", nil)

	if baseCtx != "" {
		normalizedBase := NormalizeURL(baseCtx)
		if normalizedBase != t.Value {
			if baseTarget := kg.targets[normalizedBase]; baseTarget != nil {
				if baseTarget.SiteMap == nil {
					baseTarget.SiteMap = NewSiteMap(baseTarget.Value)
				}
				_ = baseTarget.SiteMap.AddURL(rawDiscoveredURL, "", 0, "", nil)
				_ = baseTarget.SiteMap.AddURL(u, "", 0, "", nil)
			}
		}
	}

	if t.urlSignals == nil {
		t.urlSignals = make(map[string]bool)
	}
	signalKey := fmt.Sprintf("path=%s|query=%t", parsed.Path, hasQuerySignal)
	if t.urlSignals[signalKey] {
		return
	}
	t.urlSignals[signalKey] = true
	t.Score += score
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=discovered_urls value=%s score=%d", u, t.Score)
}

func (kg *KnowledgeGraph) AddVulnerability(targetValue string, vuln string) {
	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()

	t := kg.getOrCreateTarget(HostScopeTarget(targetValue), "url") // default to url, though could be IP
	if t == nil {
		return
	}
	for _, existing := range t.Vulnerabilities {
		if CanonicalFindingText(existing) == CanonicalFindingText(vuln) {
			return
		}
	}
	t.Vulnerabilities = append(t.Vulnerabilities, vuln)
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=vulnerabilities target=%s value=%s", targetValue, vuln)
}

// RemoveVulnerability prunes an exact vulnerability string from a target once
// its finding reached a terminal resolution (confirmed, informational, or
// disproven), so resolved findings stop re-queueing for helper validation and
// stop shipping in report dumps.
func (kg *KnowledgeGraph) RemoveVulnerability(targetValue string, vuln string) {
	vuln = strings.TrimSpace(vuln)
	if vuln == "" {
		return
	}
	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()

	scoped := HostScopeTarget(targetValue)
	t, ok := kg.targets[scoped]
	if !ok {
		t, ok = kg.targets[targetValue]
	}
	if !ok {
		return
	}
	for i, existing := range t.Vulnerabilities {
		if CanonicalFindingText(existing) == CanonicalFindingText(vuln) {
			t.Vulnerabilities = append(t.Vulnerabilities[:i], t.Vulnerabilities[i+1:]...)
			log.Infof("KNOWLEDGE_GRAPH_UPDATE field=vulnerabilities_removed target=%s value=%s", targetValue, vuln)
			return
		}
	}
}

func (kg *KnowledgeGraph) AddTestCase(tc TestCase) {
	defer kg.triggerUpdate()
	// Findings attach per host: normalize once so the KG target, the vuln_id,
	// and the persisted target_domain all key identically for helper resolution.
	tc.Target = HostScopeTarget(tc.Target)

	kg.mu.Lock()
	t := kg.getOrCreateTarget(tc.Target, "url")
	if t == nil {
		kg.mu.Unlock()
		return
	}

	if tc.VulnID == "" {
		tc.VulnID = GenerateVulnID(tc.Target, tc.Description)
	}

	// Duplicate guard: an existing entry with the same VulnID means this
	// finding was already recorded (and its candidate row persisted) — skip
	// the append and everything downstream, including the candidate DB write.
	for _, existing := range t.TestCases {
		if existing.VulnID == tc.VulnID {
			kg.mu.Unlock()
			return
		}
	}

	t.TestCases = append(t.TestCases, tc)
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=test_cases target=%s tool=%s vuln_id=%s", tc.Target, tc.ToolName, tc.VulnID)

	// Format test_code: prioritize PoC requests, fallback to tool payload JSON
	var testCode string
	if len(tc.PoCs) > 0 {
		var pocParts []string
		for _, poc := range tc.PoCs {
			if poc.Request != "" {
				pocParts = append(pocParts, fmt.Sprintf("%s\n%s", poc.Description, poc.Request))
			} else {
				pocParts = append(pocParts, poc.Description)
			}
		}
		testCode = strings.Join(pocParts, "\n\n")
	} else {
		testCode = tc.Payload
	}

	// Persist the first PoC's response evidence so the finding row carries
	// defensible, replayable proof alongside its request.
	evidence := VulnEvidence{AttackTechnique: executor.AttackIDForTool(tc.ToolName)}
	if len(tc.PoCs) > 0 {
		evidence.PoCResponse = tc.PoCs[0].Response
		evidence.PoCStatus = tc.PoCs[0].StatusCode
	}

	// Persist outside kg.mu so the database write cannot stall concurrent readers.
	// Always persist — the old reporting-phase gate is dead: A1's upsert guard
	// protects resolved rows and B7's recency arm validates fresh candidates
	// exactly once, so immortality no longer justifies dropping findings
	// extracted during a completed target's loop tail.
	kg.mu.Unlock()

	{
		status := VulnerabilityStatusCandidate
		severity := VulnerabilitySeverityUnknown
		if tc.Status == VulnerabilityStatusInformational {
			status = VulnerabilityStatusInformational
			severity = VulnerabilitySeverityInformational
		}
		// Automatic extraction writes must never touch a resolved row.
		// Candidate writes are already guarded by the upsert's CASE clause;
		// informational writes need this check because they can otherwise
		// clobber a confirmed/disproven row that shares the same vuln_id
		// (same target + finding text). Deliberate status transitions go
		// through logHelperVulnerability/logTargetLoopVulnerability instead.
		if status == VulnerabilityStatusInformational {
			if existing, found, err := VulnerabilityStatusByID(tc.VulnID); err != nil {
				log.Warnf("Failed to check existing status for %s before informational write: %v", tc.VulnID, err)
			} else if found && existing != VulnerabilityStatusCandidate {
				return
			}
		}
		persistErr := LogVulnerabilityWithStatus(tc.VulnID, NormalizeURL(tc.Target), tc.Description, testCode, "no", status, severity, evidence)
		if persistErr != nil {
			log.Warnf("Failed to log vulnerability to database: %v", persistErr)
		}
	}
}

func parseCookieStr(s string, defaultDomain string) *http.Cookie {
	c := &http.Cookie{Path: "/"}
	// Accept an optional "Cookie:" header prefix in any letter casing.
	if len(s) >= len("Cookie:") && strings.EqualFold(s[:len("Cookie:")], "Cookie:") {
		s = s[len("Cookie:"):]
	}
	s = strings.TrimSpace(s)
	parts := strings.Split(s, ";")
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if i == 0 {
			kv := strings.SplitN(part, "=", 2)
			c.Name = strings.TrimSpace(kv[0])
			if len(kv) > 1 {
				c.Value = strings.TrimSpace(kv[1])
			}
		} else {
			kv := strings.SplitN(part, "=", 2)
			key := strings.ToLower(strings.TrimSpace(kv[0]))
			val := ""
			if len(kv) > 1 {
				val = strings.TrimSpace(kv[1])
			}
			switch key {
			case "domain":
				c.Domain = val
			case "path":
				c.Path = val
			case "httponly":
				c.HttpOnly = true
			case "secure":
				c.Secure = true
			}
		}
	}
	if c.Domain == "" && defaultDomain != "" {
		if u, err := url.Parse(defaultDomain); err == nil && u.Hostname() != "" {
			c.Domain = u.Hostname()
		} else if !strings.HasPrefix(defaultDomain, "http") {
			if u, err := url.Parse("https://" + defaultDomain); err == nil && u.Hostname() != "" {
				c.Domain = u.Hostname()
			} else {
				c.Domain = defaultDomain
			}
		}
	}
	return c
}

func (kg *KnowledgeGraph) AddToken(targetValue string, sessionID string, token string) {
	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()

	if sessionID == "" {
		sessionID = "default"
	}

	t := kg.getOrCreateTarget(HostScopeTarget(targetValue), "url")
	if t == nil {
		return
	}

	c := parseCookieStr(token, targetValue)

	if kg.SessionCookies == nil {
		kg.SessionCookies = make(map[string][]*http.Cookie)
	}

	for _, existing := range kg.SessionCookies[sessionID] {
		if existing.Name == c.Name && existing.Value == c.Value {
			return // already exists
		}
	}

	kg.SessionCookies[sessionID] = append(kg.SessionCookies[sessionID], c)

	for _, existing := range t.Tokens {
		if existing == token {
			return
		}
	}
	t.Tokens = append(t.Tokens, token)
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=harvested_tokens target=%s session=%s token_len=%d", targetValue, sessionID, len(token))
}

func (kg *KnowledgeGraph) AddCredential(targetValue string, username string, password string) {
	defer kg.triggerUpdate()
	kg.mu.Lock()

	// Create or get the target for credential storage.
	// If it's a completely generic credential (e.g. baseline), we could use a dummy target.
	// But usually they belong to something.
	t := kg.getOrCreateTarget(HostScopeTarget(targetValue), "url")
	if t == nil {
		kg.mu.Unlock()
		return
	}
	for _, existing := range t.Credentials {
		if existing.Username == username && existing.Password == password {
			kg.mu.Unlock()
			return
		}
	}
	t.Credentials = append(t.Credentials, CredentialInfo{Username: username, Password: password})
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=known_credentials target=%s username=%s", targetValue, maskUsername(username))
	// Copy the save fields under the lock; persist outside it so the database
	// write cannot stall concurrent readers (mirrors MarkToolExecuted).
	// Only save when the list actually changed — the dedup early-return
	// above skips the save. The orchestration loop is single-goroutine, so
	// no concurrent AddCredential on the same target can interleave the copy.
	savedTarget := t.Value
	savedCreds := append([]CredentialInfo(nil), t.Credentials...)
	kg.mu.Unlock()

	// Persistence failure never fails the run — the in-memory KG remains
	// authoritative for this process.
	if err := SaveTargetCredentials(savedTarget, savedCreds); err != nil {
		log.Warnf("Failed to persist credentials for %s: %v", savedTarget, err)
	}
}

// maskUsername returns the first rune of the username followed by "***" so
// plaintext usernames are never written to logs.
func maskUsername(username string) string {
	runes := []rune(username)
	if len(runes) == 0 {
		return "***"
	}
	return string(runes[0]) + "***"
}

// lookupTargetLocked resolves a target by normalized URL first, then by the
// raw value. Callers must already hold kg.mu (RLock or Lock); it takes no
// lock of its own.
func (kg *KnowledgeGraph) lookupTargetLocked(normalized, raw string) (*Target, bool) {
	if t, ok := kg.targets[normalized]; ok {
		return t, true
	}
	t, ok := kg.targets[raw]
	return t, ok
}

func (kg *KnowledgeGraph) GetCredentials(targetValue ...string) []CredentialInfo {
	kg.mu.RLock()
	defer kg.mu.RUnlock()

	if len(targetValue) > 0 && targetValue[0] != "" {
		if t, ok := kg.lookupTargetLocked(NormalizeURL(targetValue[0]), targetValue[0]); ok {
			return append([]CredentialInfo(nil), t.Credentials...)
		}
		return nil
	}

	// Iterate targets in sorted key order so the aggregated credential list is
	// deterministic: map range order is randomized, and cred:<i> session
	// variants index into this slice from two separate call sites.
	keys := make([]string, 0, len(kg.targets))
	for key := range kg.targets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var credentials []CredentialInfo
	for _, key := range keys {
		credentials = append(credentials, kg.targets[key].Credentials...)
	}
	return credentials
}

func (kg *KnowledgeGraph) SetContextValue(key string, value any) {
	defer kg.triggerUpdate()
	kg.mu.Lock()
	defer kg.mu.Unlock()
	kg.Context[key] = value
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=context key=%s value=%v", key, value)
}

func (kg *KnowledgeGraph) GetTargetPhase(targetValue string) Phase {
	kg.mu.RLock()
	defer kg.mu.RUnlock()
	if t, ok := kg.lookupTargetLocked(NormalizeURL(targetValue), targetValue); ok {
		return t.CurrentPhase
	}
	return PhaseReconnaissance
}

// copyPortServices returns a standalone copy of the map so callers can
// persist it after releasing kg.mu.
func copyPortServices(services map[int]string) map[int]string {
	if services == nil {
		return nil
	}
	out := make(map[int]string, len(services))
	for port, service := range services {
		out[port] = service
	}
	return out
}

// siteMapJSON marshals a target's site map for target_state persistence and
// returns "" for nil maps (the column default). Marshal runs under kg.mu and
// every SiteMap write happens inside kg.mu-locked KG methods, so no
// concurrent SiteMap mutation can race it.
func siteMapJSON(sm *SiteMap) string {
	if sm == nil {
		return ""
	}
	b, err := json.Marshal(sm)
	if err != nil {
		log.Warnf("Failed to marshal site map: %v", err)
		return ""
	}
	return string(b)
}

// setTargetPhase moves a target's phase and persists the stored state outside
// kg.mu so the database write cannot stall concurrent readers. When advance
// is true the next phase is computed from the current one (phase is ignored);
// otherwise phase is set verbatim. It returns the new phase, or
// PhaseReconnaissance when the target is unknown.
func (kg *KnowledgeGraph) setTargetPhase(normalized, raw string, phase Phase, advance bool) Phase {
	defer kg.triggerUpdate()
	kg.mu.Lock()
	t, ok := kg.lookupTargetLocked(normalized, raw)
	if !ok {
		kg.mu.Unlock()
		return PhaseReconnaissance
	}
	previous := t.CurrentPhase
	if advance {
		phase = NextPhase(previous)
	}
	t.CurrentPhase = phase
	// Copy every persisted field under the lock — including credentials,
	// port services, and the marshaled site map — so the save outside the
	// lock cannot race KG mutations. The orchestration loop is
	// single-goroutine, so no intra-lock writer can interleave the copy.
	saveState := StoredTargetState{
		TargetDomain:  t.Value,
		Type:          t.Type,
		CurrentPhase:  string(phase),
		Score:         t.Score,
		OpenPorts:     append([]int(nil), t.OpenPorts...),
		Tokens:        append([]string(nil), t.Tokens...),
		ExecutedTools: append([]string(nil), t.ExecutedTools...),
		Credentials:   append([]CredentialInfo(nil), t.Credentials...),
		PortServices:  copyPortServices(t.PortServices),
		SiteMapJSON:   siteMapJSON(t.SiteMap),
	}
	kg.mu.Unlock()

	// Persist outside kg.mu so the database write cannot stall concurrent readers.
	if err := SaveTargetState(saveState); err != nil {
		log.Warnf("Failed to save target state for %s: %v", saveState.TargetDomain, err)
	}
	log.Infof("KNOWLEDGE_GRAPH_UPDATE field=target_phase target=%s from=%s to=%s", raw, previous, phase)
	return phase
}

// AdvanceTargetPhase moves the target one phase forward and returns the new
// phase; unknown targets report PhaseReconnaissance.
func (kg *KnowledgeGraph) AdvanceTargetPhase(targetValue string) Phase {
	return kg.setTargetPhase(NormalizeURL(targetValue), targetValue, "", true)
}

// SetTargetPhase sets the target's phase verbatim.
func (kg *KnowledgeGraph) SetTargetPhase(targetValue string, phase Phase) {
	kg.setTargetPhase(NormalizeURL(targetValue), targetValue, phase, false)
}

func (kg *KnowledgeGraph) MarkToolExecuted(target string, toolName string) {
	defer kg.triggerUpdate()
	kg.mu.Lock()

	// Findings and helper targets key on the host; tool payloads carry full
	// URLs (often paths). Record on the host-scoped target so the
	// already-executed penalty fires for the scheduled host and no per-path
	// targets get minted for later duplicate scheduling.
	t := kg.getOrCreateTarget(HostScopeTarget(target), "url")
	if t == nil {
		kg.mu.Unlock()
		return
	}
	found := false
	for _, tool := range t.ExecutedTools {
		if tool == toolName {
			found = true
			break
		}
	}
	var savedValue string
	var savedTools []string
	if !found {
		t.ExecutedTools = append(t.ExecutedTools, toolName)
		log.Infof("KNOWLEDGE_GRAPH_UPDATE field=executed_tools target=%s tool=%s", target, toolName)
		// Copy the save fields under the lock; persist outside it so the
		// database write cannot stall concurrent readers (mirrors
		// setTargetPhase). Only save when the list actually changed.
		savedValue = t.Value
		savedTools = append([]string(nil), t.ExecutedTools...)
	}
	kg.mu.Unlock()

	if savedValue == "" {
		return
	}
	// Persistence failure never fails the run — the in-memory KG remains
	// authoritative for this process.
	if err := SaveTargetExecutedTools(savedValue, savedTools); err != nil {
		log.Warnf("Failed to persist executed tools for %s: %v", savedValue, err)
	}
}

func (kg *KnowledgeGraph) Snapshot() KnowledgeSnapshot {
	kg.mu.RLock()
	defer kg.mu.RUnlock()

	ipCount := 0
	urlCount := 0
	portCount := 0
	tokenCount := 0
	vulnCount := 0

	var allPorts []int
	targetPhases := make(map[string]Phase)
	targetVulnCounts := make(map[string]int)

	for _, t := range kg.targets {
		if t.Type == "ip" {
			ipCount++
		} else {
			urlCount++
		}
		portCount += len(t.OpenPorts)
		allPorts = append(allPorts, t.OpenPorts...)
		tokenCount += len(t.Tokens)
		vulnCount += len(t.Vulnerabilities)
		targetPhases[t.Value] = t.CurrentPhase
		targetVulnCounts[t.Value] = len(t.Vulnerabilities)
	}

	return KnowledgeSnapshot{
		DiscoveredIPCount:         ipCount,
		DiscoveredURLCount:        urlCount,
		OpenPortCount:             portCount,
		HarvestedTokenCount:       tokenCount,
		VulnerabilityCount:        vulnCount,
		TargetPhases:              targetPhases,
		TargetVulnerabilityCounts: targetVulnCounts,
		OpenPorts:                 allPorts,
	}
}

func isDomainOrSubdomain(host, parentDomain string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	parentDomain = strings.ToLower(strings.TrimSpace(parentDomain))
	if host == parentDomain {
		return true
	}
	// IPs must match exactly
	if net.ParseIP(host) != nil || net.ParseIP(parentDomain) != nil {
		return host == parentDomain
	}
	return strings.HasSuffix(host, "."+parentDomain)
}

func (kg *KnowledgeGraph) GetCookiesForRequest(sessionID string, targetURL string) string {
	kg.mu.RLock()
	defer kg.mu.RUnlock()

	if kg.SessionCookies == nil || len(kg.SessionCookies[sessionID]) == 0 {
		return ""
	}

	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "https://" + targetURL
	}
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return ""
	}

	reqHost := parsedURL.Hostname()
	reqPath := parsedURL.Path
	if reqPath == "" {
		reqPath = "/"
	}

	var validCookies []string
	for _, cookie := range kg.SessionCookies[sessionID] {
		// Domain match
		cookieDomain := strings.TrimPrefix(strings.ToLower(cookie.Domain), ".")
		domainMatch := cookieDomain != "" &&
			// Browser-style scoping: a cookie set for a domain applies to that
			// domain and its subdomains only — never to the parent domain, and
			// a cookie with no domain never matches (fail closed).
			isDomainOrSubdomain(reqHost, cookieDomain)

		// Path match
		pathMatch := false
		if cookie.Path == "" || cookie.Path == "/" {
			pathMatch = true
		} else {
			pathMatch = strings.HasPrefix(reqPath, cookie.Path)
		}

		if domainMatch && pathMatch {
			validCookies = append(validCookies, fmt.Sprintf("%s=%s", cookie.Name, cookie.Value))
		}
	}

	return strings.Join(validCookies, "; ")
}

func (kg *KnowledgeGraph) GetTokensForTarget(targetValue string) []string {
	cookiesStr := kg.GetCookiesForRequest("default", targetValue)
	if cookiesStr == "" {
		return nil
	}
	return strings.Split(cookiesStr, "; ")
}
