package core

// ExposedFileProbing consolidates well-known-path probing: a fixed list of
// commonly exposed files (dotfiles, source-control metadata, manifests and
// lockfiles, backups, framework diagnostics) is fetched from the target and
// judged against a soft-404 baseline instead of trusting status codes alone.
// It absorbs the active half of the former component-version analyzer module
// and supersedes the ad-hoc well-known GETs scattered across other modules.
//
// Overlap note: web_crawler's handful of common-page GETs intentionally stay
// as they are; the overlap with this module is bounded (fixed candidate list,
// soft-404 gated on this side) and accepted per the module-set overhaul plan.
//
// Session-aware: harvested cookies are attached to every probe so gated
// files behind a login are still reachable.
//
// Secret detection is shared with sensitive_data_exposure_analysis via
// ScanSecrets, so both modules agree on what counts as a secret.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// SecretMatch is one secret-class hit found by ScanSecrets.
type SecretMatch struct {
	Kind  string // stable class id, e.g. "aws_access_key"
	Label string // human-readable class wording used in findings
	Value string // the matched secret text
}

// secretKind describes one secret class and its finding wording.
type secretKind struct {
	name    string
	pattern *regexp.Regexp
	label   string
}

var (
	awsAccessKeyPattern  = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	pemPrivateKeyPattern = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	jwtPattern           = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.`)
	apiKeyAssignPattern  = regexp.MustCompile(`(?i)api[_-]?key["']?\s*[:=]\s*["'][A-Za-z0-9_-]{16,}`)
)

var secretKinds = []secretKind{
	{"aws_access_key", awsAccessKeyPattern, "AWS access key exposed"},
	{"pem_private_key", pemPrivateKeyPattern, "PEM private-key block exposed"},
	{"jwt_token", jwtPattern, "JWT token exposed"},
	{"api_key_assignment", apiKeyAssignPattern, "API key assignment exposed"},
}

// ScanSecrets reports the first match of every secret class present in body,
// in the fixed class order. It is the shared secret-detection entry point for
// sensitive_data_exposure_analysis and exposed_file_probing.
func ScanSecrets(body string) []SecretMatch {
	var out []SecretMatch
	for _, kind := range secretKinds {
		if match := kind.pattern.FindString(body); match != "" {
			out = append(out, SecretMatch{Kind: kind.name, Label: kind.label, Value: match})
		}
	}
	return out
}

// exposedFixedPaths is the fixed well-known candidate list probed on every run.
var exposedFixedPaths = []string{
	"/.env", "/.env.bak", "/.env.local",
	"/.git/config", "/.git/HEAD",
	"/.htaccess",
	"/package.json", "/composer.json", "/composer.lock", "/Gemfile.lock", "/requirements.txt",
	"/README.md",
	"/wp-login.php", "/wp-config.php.bak",
	"/backup.zip", "/db.sql", "/dump.sql",
	"/.DS_Store", "/Thumbs.db",
	"/server-status", "/actuator", "/actuator/env",
	"/phpinfo.php", "/info.php",
	"/.svn/entries",
	"/robots.txt", "/sitemap.xml",
}

// exposedSensitivePathPrefixes marks paths whose exposure confirms the
// finding on its own (source-control metadata and environment/config files):
// their mere reachability is the vulnerability, independent of body content.
var exposedSensitivePathPrefixes = []string{
	"/.git/", "/.svn/", "/.env", "/wp-config", "/.htaccess",
}

// exposedSensitiveExactPaths are config/manifest/lockfile exposures treated
// like source-control metadata: the file should not be publicly reachable.
var exposedSensitiveExactPaths = map[string]bool{
	"/package.json":     true,
	"/composer.json":    true,
	"/composer.lock":    true,
	"/Gemfile.lock":     true,
	"/requirements.txt": true,
}

// exposedFileIsSensitive reports whether a hit on path is a confirmed-class
// exposure (secret-bearing is judged separately by the caller).
func exposedFileIsSensitive(path string) bool {
	for _, prefix := range exposedSensitivePathPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return exposedSensitiveExactPaths[path]
}

// maxExposedExtraCandidates bounds how many robots.txt/sitemap.xml-derived
// paths are probed beyond the fixed list.
const maxExposedExtraCandidates = 50

// maxExposedFileProbingThreads caps concurrency for the probe pool.
const maxExposedFileProbingThreads = 5

// ExposedFileProbing probes well-known paths for exposed files.
type ExposedFileProbing struct {
	BaseModule
	TargetURL string
}

// NewExposedFileProbing creates the module with its shared HTTP client.
func NewExposedFileProbing(targetURL string) *ExposedFileProbing {
	return &ExposedFileProbing{
		BaseModule: BaseModule{Client: NewHTTPClient(10 * time.Second)},
		TargetURL:  targetURL,
	}
}

// exposedFileResult is one entry of the module's result payload.
type exposedFileResult struct {
	URL      string `json:"url,omitempty"`
	Path     string `json:"path"`
	Status   string `json:"status"`
	Finding  string `json:"finding"`
	Detail   string `json:"detail,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// soft404Signature is the fingerprint of the nonexistent-path baseline:
// status code plus a normalized body hash. Candidates matching it are
// soft-404 echoes, not real files.
type soft404Signature struct {
	status      int
	fingerprint string
}

// digitRunNorm collapses digit runs so volatile counters/timestamps inside an
// otherwise identical soft-404 page do not defeat the fingerprint.
var digitRunNorm = regexp.MustCompile(`[0-9]+`)

// normalizeSoft404Body produces the fingerprint input: lowercased, stripped
// of the requested path (soft-404 pages often echo it), digit runs masked,
// whitespace collapsed.
func normalizeSoft404Body(body, path string) string {
	s := strings.ToLower(body)
	if path != "" {
		s = strings.ReplaceAll(s, strings.ToLower(path), "")
	}
	s = digitRunNorm.ReplaceAllString(s, "N")
	return strings.Join(strings.Fields(s), " ")
}

func soft404FingerprintOf(status int, body, path string) soft404Signature {
	return soft404Signature{status: status, fingerprint: normalizeSoft404Body(body, path)}
}

// randomProbeToken returns an unpredictable path segment for the soft-404
// baseline so caches/CDNs cannot serve a colliding real page.
func randomProbeToken() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("probe%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// sitemapLocRE extracts <loc> entries from sitemap.xml responses.
var sitemapLocRE = regexp.MustCompile(`(?i)<loc>\s*(.*?)\s*</loc>`)

// candidatePathsFromRobots extracts concrete paths from robots.txt
// Allow/Disallow directives; wildcard entries are skipped.
func candidatePathsFromRobots(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		colon := strings.Index(line, ":")
		if colon <= 0 {
			continue
		}
		directive := strings.ToLower(strings.TrimSpace(line[:colon]))
		if directive != "allow" && directive != "disallow" {
			continue
		}
		value := strings.TrimSpace(line[colon+1:])
		if value == "" || !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "*$") {
			continue
		}
		out = append(out, value)
	}
	return out
}

// candidatePathsFromSitemap extracts same-host paths from sitemap.xml <loc>
// entries; foreign-host URLs are skipped.
func candidatePathsFromSitemap(body, host string) []string {
	var out []string
	for _, m := range sitemapLocRE.FindAllStringSubmatch(body, -1) {
		u, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil || u.Host == "" || u.Host != host {
			continue
		}
		if u.RequestURI() == "" || !strings.HasPrefix(u.RequestURI(), "/") {
			continue
		}
		out = append(out, u.RequestURI())
	}
	return out
}

// buildGet builds a GET request with session cookies attached.
func (b *ExposedFileProbing) buildGet(ctx context.Context, pageURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return nil, err
	}
	b.AttachSessionCookies(req, InputVector{})
	return req, nil
}

// fetchGet performs one GET and returns the bounded body and status.
func (b *ExposedFileProbing) fetchGet(ctx context.Context, pageURL string) (string, int, error) {
	req, err := b.buildGet(ctx, pageURL)
	if err != nil {
		return "", 0, err
	}
	resp, err := b.Client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return "", 0, err
	}
	return string(body), resp.StatusCode, nil
}

// exposedProbe is one candidate's fetched response.
type exposedProbe struct {
	path   string
	body   string
	status int
	err    error
}

// Execute probes the fixed candidate list plus robots/sitemap-derived extras
// against the soft-404 baseline and reports diverging hits.
func (m *ExposedFileProbing) Execute(ctx context.Context) ([]exposedFileResult, error) {
	if m.TargetURL == "" {
		return nil, fmt.Errorf("exposed_file_probing: target url is required")
	}
	base, err := url.Parse(EnsureHTTPPrefix(m.TargetURL))
	if err != nil || base.Host == "" {
		return nil, fmt.Errorf("exposed_file_probing: invalid target url %q", m.TargetURL)
	}

	client := m.Client
	if client == nil {
		client = NewHTTPClient(10 * time.Second)
	}

	// Soft-404 baseline: a random-token path that cannot exist. Its status
	// plus normalized-body fingerprint is the gate every candidate must
	// diverge from to count as a hit.
	baselinePath := "/" + randomProbeToken()
	baselineURL := *base
	baselineURL.Path = strings.TrimSuffix(base.Path, "/") + baselinePath
	baselineBody, baselineStatus, err := m.fetchGet(ctx, baselineURL.String())
	if err != nil {
		return []exposedFileResult{{
			URL:     base.String(),
			Path:    baselinePath,
			Status:  statusFromEvidence(EvidenceWeak, false),
			Finding: "Soft-404 baseline probe failed",
			Detail:  formatEvidenceDetail(EvidenceWeak, "The nonexistent-path baseline request failed ("+err.Error()+"); exposed-file verdicts cannot be gated against soft-404 responses."),
		}}, nil
	}
	baseline := soft404FingerprintOf(baselineStatus, baselineBody, baselinePath)

	// Candidate list: fixed paths first, then robots.txt/sitemap.xml-derived
	// extras (filled in after their responses come back).
	candidates := make([]string, 0, len(exposedFixedPaths)+maxExposedExtraCandidates)
	seen := make(map[string]bool, len(exposedFixedPaths)+maxExposedExtraCandidates)
	for _, p := range exposedFixedPaths {
		if !seen[p] {
			seen[p] = true
			candidates = append(candidates, p)
		}
	}

	threads := m.MaxThreads
	if threads < 1 || threads > maxExposedFileProbingThreads {
		threads = maxExposedFileProbingThreads
	}

	runPool := func(paths []string) []exposedProbe {
		probes := make([]exposedProbe, len(paths))
		sem := make(chan struct{}, threads)
		var wg sync.WaitGroup
		for i, path := range paths {
			wg.Add(1)
			go func(i int, path string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				select {
				case <-ctx.Done():
					return
				default:
				}
				probeURL := *base
				probeURL.Path = strings.TrimSuffix(base.Path, "/") + path
				body, status, err := m.fetchGet(ctx, probeURL.String())
				probes[i] = exposedProbe{path: path, body: body, status: status, err: err}
			}(i, path)
		}
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			<-done
		}
		return probes
	}

	fixedProbes := runPool(candidates)

	// Discovery: parse robots.txt/sitemap.xml bodies when they diverged from
	// the baseline (a gated echo carries no real directives).
	extras := make([]string, 0, maxExposedExtraCandidates)
	addExtra := func(path string) bool {
		if len(extras) >= maxExposedExtraCandidates || seen[path] {
			return false
		}
		seen[path] = true
		extras = append(extras, path)
		return true
	}
	for _, probe := range fixedProbes {
		if probe.err != nil || len(probe.body) == 0 {
			continue
		}
		if soft404FingerprintOf(probe.status, probe.body, probe.path) == baseline {
			continue
		}
		switch probe.path {
		case "/robots.txt":
			for _, p := range candidatePathsFromRobots(probe.body) {
				addExtra(p)
			}
		case "/sitemap.xml":
			for _, p := range candidatePathsFromSitemap(probe.body, base.Host) {
				addExtra(p)
			}
		}
	}

	extraProbes := runPool(extras)

	// Verdicts: only baseline-diverging hits are rowed. Confirmed for
	// secret-bearing or source-control/config exposures, informational for
	// every other diverging hit; PoCs are recorded for the confirmed class.
	results := make([]exposedFileResult, 0, len(fixedProbes)+len(extraProbes))
	type pocCandidate struct {
		description string
		request     string
		response    string
		status      int
	}
	var pocs []pocCandidate

	appendVerdict := func(probe exposedProbe) {
		probeURL := *base
		probeURL.Path = strings.TrimSuffix(base.Path, "/") + probe.path
		probeURLStr := probeURL.String()
		result := exposedFileResult{URL: probeURLStr, Path: probe.path}

		if matches := ScanSecrets(probe.body); len(matches) > 0 {
			kinds := make([]string, 0, len(matches))
			for _, sm := range matches {
				kinds = append(kinds, sm.Kind)
			}
			result.Status = "confirmed"
			result.Finding = fmt.Sprintf("Exposed file %s carries secret(s): %s", probe.path, strings.Join(kinds, ", "))
			result.Detail = formatEvidenceDetail(EvidenceConfirmed, fmt.Sprintf("GET %s returned HTTP %d and the body matches secret class %s.", probeURLStr, probe.status, matches[0].Kind))
			result.Evidence = fmt.Sprintf("response body of GET %s (HTTP %d) contains %s", probeURLStr, probe.status, matches[0].Kind)
		} else if probe.status >= http.StatusOK && probe.status < http.StatusMultipleChoices && exposedFileIsSensitive(probe.path) {
			result.Status = "confirmed"
			result.Finding = fmt.Sprintf("Exposed source-control/config file: %s", probe.path)
			result.Detail = formatEvidenceDetail(EvidenceConfirmed, fmt.Sprintf("GET %s returned HTTP %d with a body that diverges from the soft-404 baseline.", probeURLStr, probe.status))
			result.Evidence = fmt.Sprintf("GET %s (HTTP %d) diverges from the nonexistent-path baseline", probeURLStr, probe.status)
		} else {
			result.Status = "informational"
			result.Finding = fmt.Sprintf("Well-known path %s is reachable and diverges from the soft-404 baseline", probe.path)
			result.Detail = fmt.Sprintf("GET %s returned HTTP %d (%d body bytes); no secret patterns matched.", probeURLStr, probe.status, len(probe.body))
		}

		if result.Status == "confirmed" {
			request := ""
			if req, err := m.buildGet(context.Background(), probeURLStr); err == nil {
				// The stored transcript must not embed the harvested session cookie.
				pocReq := req.Clone(req.Context())
				pocReq.Header.Del("Cookie")
				request = GenerateCurlCommand(pocReq, nil)
			}
			pocs = append(pocs, pocCandidate{
				description: fmt.Sprintf("Exposed file %s at %s", probe.path, probeURLStr),
				request:     request,
				response:    probe.body,
				status:      probe.status,
			})
		}
		results = append(results, result)
	}

	transportFailures := 0
	for _, probe := range fixedProbes {
		if probe.err != nil {
			transportFailures++
			continue
		}
		if len(probe.body) == 0 {
			continue
		}
		if soft404FingerprintOf(probe.status, probe.body, probe.path) == baseline {
			continue
		}
		appendVerdict(probe)
	}
	for _, probe := range extraProbes {
		if probe.err != nil {
			transportFailures++
			continue
		}
		if len(probe.body) == 0 {
			continue
		}
		if soft404FingerprintOf(probe.status, probe.body, probe.path) == baseline {
			continue
		}
		appendVerdict(probe)
	}

	// A run where every candidate request failed after the baseline
	// succeeded is inconclusive, not clean.
	if len(results) == 0 && transportFailures > 0 {
		results = append(results, exposedFileResult{
			URL:     base.String(),
			Status:  statusFromEvidence(EvidenceWeak, false),
			Finding: "All exposed-file probes failed after the soft-404 baseline succeeded",
			Detail:  formatEvidenceDetail(EvidenceWeak, "every candidate request failed; the run is inconclusive, not clean"),
		})
	}

	for _, poc := range pocs {
		m.RecordFullPoC(poc.description, poc.request, poc.response, poc.status)
	}

	return results, nil
}

func init() {
	RegisterModule("exposed_file_probing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		if target == "" {
			target = PayloadString(payload, "target", "")
		}
		if target == "" {
			return nil, fmt.Errorf("exposed_file_probing: target url is required")
		}

		module := NewExposedFileProbing(target)
		module.SetThreads(PayloadInt(payload, "max_threads", maxExposedFileProbingThreads))
		if cookies := PayloadString(payload, "cookies", ""); cookies != "" {
			module.SetCookies(cookies)
		}

		onLog(fmt.Sprintf("Starting exposed_file_probing on: %s (%d fixed paths, soft-404 gated)", target, len(exposedFixedPaths)))

		return ModuleWrapper{
			Module: module,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return module.Execute(ctx)
			},
		}, nil
	})
}
