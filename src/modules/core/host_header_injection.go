package core

// HostHeaderInjection tests password-reset/host-reuse poisoning: for every
// candidate endpoint discovered by crawling (paths matching reset/forgot/
// password/register/invite/magic, or POST forms containing an email-typed
// input), the module replays the request twice — once with the Host header
// overridden and once with X-Forwarded-Host set — to a marker domain.
//
// The verdict is shape-aware: the finding is CONFIRMED only when the marker
// domain shows up inside a URL in the response body or in the Location
// header (the server built a link using the attacker-controlled host — the
// password-reset-poisoning shape). A bare textual echo of the marker is only
// EvidenceWeak; a clean response produces no row (negative control).
//
// Session-aware: harvested cookies ride every crawl and probe so gated
// candidates stay reachable. The optional oob_host payload key pins the
// marker to the operator's out-of-band host; otherwise an ephemeral
// attacker-<8hex>.example.com marker is generated per run.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// HostHeaderInjectionResult is one row of the module's result payload.
type HostHeaderInjectionResult struct {
	URL     string `json:"url"`
	Vector  string `json:"vector"` // "host" or "x_forwarded_host"
	Status  string `json:"status"` // confirmed | inconclusive | informational
	Finding string `json:"finding"`
	Detail  string `json:"detail,omitempty"`
}

// hhiCandidate is one discovered injection target.
type hhiCandidate struct {
	URL    string // absolute URL to probe
	Method string // GET for path matches, the form's method for email forms
	Body   string // url-encoded form body for POST candidates, empty for GET
	Source string // how it was found: "path-match" or "email-form"
}

// hhiCandidatePathRE matches candidate paths per the module contract.
var hhiCandidatePathRE = regexp.MustCompile(`(?i)(reset|forgot|password|register|invite|magic)`)

// hhiEmailInputRe detects an email-typed input inside a form's inner HTML.
var hhiEmailInputRe = regexp.MustCompile(`(?is)<input\b[^>]*\btype\s*=\s*["']?email[\s"'>]`)

// hhiURLInBodyRE extracts URL-shaped substrings so "the marker appears in a
// link the server built" can be told apart from a plain-text echo.
var hhiURLInBodyRE = regexp.MustCompile(`(?i)(?:https?:)?//[^\s"'<>\\]+`)

const (
	// maxHHICandidates bounds how many discovered endpoints get probed.
	maxHHICandidates = 20
	// maxHHIFormScanPages bounds how many crawled pages are re-fetched to
	// look for email-typed forms.
	maxHHIFormScanPages = 30
	// hhiMaxPageBytes caps the body read during the form-scan pass.
	hhiMaxPageBytes = 512 * 1024
	// hhiDefaultThreads is the probe worker-pool size.
	hhiDefaultThreads = 4
)

// HostHeaderInjection probes host-header poisoning on crawled candidates.
type HostHeaderInjection struct {
	BaseModule
	Target  string
	OOBHost string // optional operator-controlled marker host
}

// NewHostHeaderInjection creates the module with its shared HTTP client.
func NewHostHeaderInjection(target string) *HostHeaderInjection {
	return &HostHeaderInjection{
		BaseModule: BaseModule{Client: NewHTTPClient(10 * time.Second)},
		Target:     target,
	}
}

// hhiRandomMarker returns an ephemeral attacker-<8hex>.example.com marker.
func hhiRandomMarker() string {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "attacker-00000000.example.com"
	}
	return "attacker-" + hex.EncodeToString(buf) + ".example.com"
}

// hhiFetchPage GETs pageURL with the session cookies attached and returns the
// bounded body. ok is false when the request could not be completed or the
// server did not answer 200.
func hhiFetchPage(ctx context.Context, client *http.Client, pageURL, cookies string) (string, int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return "", 0, false
	}
	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, false
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, hhiMaxPageBytes)
	if err != nil {
		return "", resp.StatusCode, false
	}
	return string(body), resp.StatusCode, resp.StatusCode == http.StatusOK
}

// hhiFormBody renders a discovered form's fields into a POST body: hidden
// fields keep their values, email-shaped visible fields get a plausible
// address, everything else gets a benign filler.
func hhiFormBody(form csrfForm) string {
	values := url.Values{}
	for name, value := range form.HiddenFields {
		values.Set(name, value)
	}
	for name := range form.VisibleFields {
		value := "hhi-probe"
		if strings.Contains(strings.ToLower(name), "email") {
			value = "hhi-probe@example.com"
		}
		values.Set(name, value)
	}
	return values.Encode()
}

// discoverHostHeaderCandidates crawls the target and derives injection
// candidates: every crawled path matching the candidate regex becomes a GET
// candidate, and every crawled page is scanned once for POST forms carrying
// an email-typed input, which become POST candidates for their action URL.
func discoverHostHeaderCandidates(ctx context.Context, target string, client *http.Client, cookies string) ([]hhiCandidate, error) {
	crawler := NewWebCrawler(target, nil, 2)
	crawler.Client = client
	if cookies != "" {
		crawler.SetCookies(cookies)
	}
	crawled, err := crawler.Crawl(ctx)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var candidates []hhiCandidate
	addCandidate := func(c hhiCandidate) {
		key := c.Method + " " + c.URL
		if seen[key] || len(candidates) >= maxHHICandidates {
			return
		}
		seen[key] = true
		candidates = append(candidates, c)
	}

	// Pass 1: path-shaped candidates (no extra traffic — the crawl list).
	for _, pageURL := range crawled {
		parsed, err := url.Parse(pageURL)
		if err != nil {
			continue
		}
		if hhiCandidatePathRE.MatchString(parsed.Path) {
			addCandidate(hhiCandidate{URL: pageURL, Method: http.MethodGet, Source: "path-match"})
		}
	}

	// Pass 2: email-typed forms on the crawled pages.
	formScans := 0
	for _, pageURL := range crawled {
		if formScans >= maxHHIFormScanPages || len(candidates) >= maxHHICandidates {
			break
		}
		body, _, ok := hhiFetchPage(ctx, client, pageURL, cookies)
		if !ok {
			continue
		}
		formScans++
		base, err := url.Parse(pageURL)
		if err != nil {
			continue
		}
		for _, fm := range csrfFormRe.FindAllStringSubmatch(body, -1) {
			if !hhiEmailInputRe.MatchString(fm[2]) {
				continue
			}
			// Parse the individual form so fields and the resolved action
			// stay consistent with the inner HTML the email check ran on.
			for _, form := range csrfParseForms(fm[0], base) {
				addCandidate(hhiCandidate{URL: form.Action, Method: http.MethodPost, Body: hhiFormBody(form), Source: "email-form"})
			}
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].URL != candidates[j].URL {
			return candidates[i].URL < candidates[j].URL
		}
		return candidates[i].Method < candidates[j].Method
	})
	return candidates, nil
}

// hhiMarkerInURL reports whether the marker host appears inside a URL-shaped
// substring of body (a link the server constructed from the injected host).
func hhiMarkerInURL(body, marker string) bool {
	lowerMarker := strings.ToLower(marker)
	for _, candidate := range hhiURLInBodyRE.FindAllString(body, -1) {
		if strings.Contains(strings.ToLower(candidate), lowerMarker) {
			return true
		}
	}
	return false
}

// hhiVerdict classifies one probe response against the marker.
func hhiVerdict(body, location, marker string) (EvidenceTier, bool) {
	markerSeen := strings.Contains(strings.ToLower(body), strings.ToLower(marker)) ||
		strings.Contains(strings.ToLower(location), strings.ToLower(marker))
	if !markerSeen {
		return EvidenceWeak, false
	}
	if hhiMarkerInURL(body, marker) || strings.Contains(strings.ToLower(location), strings.ToLower(marker)) {
		return EvidenceConfirmed, true
	}
	return EvidenceWeak, true
}

// hhiNoRedirectClient clones the module client without redirect following so
// the first response's Location header stays visible for judging.
func (m *HostHeaderInjection) hhiNoRedirectClient() *http.Client {
	client := m.Client
	if client == nil {
		client = NewHTTPClient(10 * time.Second)
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// probe issues one candidate request under the given vector style and returns
// the response facts needed for the verdict.
func (m *HostHeaderInjection) probe(ctx context.Context, client *http.Client, cand hhiCandidate, vector, marker string) (int, string, string, error) {
	var body io.Reader
	if cand.Method == http.MethodPost && cand.Body != "" {
		body = strings.NewReader(cand.Body)
	}
	req, err := http.NewRequestWithContext(ctx, cand.Method, cand.URL, body)
	if err != nil {
		return 0, "", "", err
	}
	if cand.Method == http.MethodPost && cand.Body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	m.AttachSessionCookies(req, InputVector{})
	switch vector {
	case "host":
		req.Host = marker
	case "x_forwarded_host":
		req.Header.Set("X-Forwarded-Host", marker)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	respBody, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return resp.StatusCode, "", "", err
	}
	return resp.StatusCode, string(respBody), resp.Header.Get("Location"), nil
}

// Execute crawls the target, probes every candidate under both vector styles,
// and reports confirmed poisonings and bare reflections.
func (m *HostHeaderInjection) Execute(ctx context.Context) ([]HostHeaderInjectionResult, error) {
	// Reachability gate: the crawler swallows per-URL transport errors, so an
	// unreachable target would otherwise be reported as "no candidates".
	if _, _, ok := hhiFetchPage(ctx, m.clientOrDefault(), EnsureHTTPPrefix(m.Target), m.GetCookies()); !ok {
		return []HostHeaderInjectionResult{{
			Status:  "inconclusive",
			Finding: "Target unreachable; host-header candidates could not be discovered",
			Detail:  formatEvidenceDetail(EvidenceWeak, "baseline GET of "+m.Target+" failed"),
		}}, nil
	}

	marker := m.OOBHost
	if marker == "" {
		marker = hhiRandomMarker()
	}

	candidates, err := discoverHostHeaderCandidates(ctx, m.Target, m.clientOrDefault(), m.GetCookies())
	if err != nil {
		return []HostHeaderInjectionResult{{
			Status:  "inconclusive",
			Finding: "Crawl-based candidate discovery failed",
			Detail:  formatEvidenceDetail(EvidenceWeak, err.Error()),
		}}, nil
	}
	if len(candidates) == 0 {
		return []HostHeaderInjectionResult{{
			Status:  "informational",
			Finding: "No host-header candidate endpoints discovered (no reset/password/register/invite paths or email-typed forms found)",
			Detail:  fmt.Sprintf("marker used: %s", marker),
		}}, nil
	}

	client := m.hhiNoRedirectClient()
	threads := m.MaxThreads
	if threads <= 0 {
		threads = hhiDefaultThreads
	}

	type probeJob struct {
		cand   hhiCandidate
		vector string
	}
	jobs := make([]probeJob, 0, len(candidates)*2)
	for _, cand := range candidates {
		jobs = append(jobs, probeJob{cand, "host"}, probeJob{cand, "x_forwarded_host"})
	}

	var (
		mu      sync.Mutex
		results []HostHeaderInjectionResult
		wg      sync.WaitGroup
		sem     = make(chan struct{}, threads)
	)
	for _, job := range jobs {
		wg.Add(1)
		go func(job probeJob) {
			defer wg.Done()
			defer func() { <-sem }()
			sem <- struct{}{}

			status, body, location, err := m.probe(ctx, client, job.cand, job.vector, marker)
			if err != nil {
				mu.Lock()
				results = append(results, HostHeaderInjectionResult{
					URL:     job.cand.URL,
					Vector:  job.vector,
					Status:  "inconclusive",
					Finding: fmt.Sprintf("Probe request failed: %v", err),
					Detail:  formatEvidenceDetail(EvidenceWeak, job.cand.Method+" "+job.cand.URL+" ("+job.vector+")"),
				})
				mu.Unlock()
				return
			}

			tier, reflected := hhiVerdict(body, location, marker)
			if !reflected {
				return // clean response: negative control, no row
			}

			result := HostHeaderInjectionResult{URL: job.cand.URL, Vector: job.vector}
			if tier == EvidenceConfirmed {
				result.Status = "confirmed"
				result.Finding = fmt.Sprintf("Host-header poisoning via %s at %s: response contains a URL built from attacker host %s", job.vector, job.cand.URL, marker)
				result.Detail = formatEvidenceDetail(EvidenceConfirmed, fmt.Sprintf("%s %s with %s=%s returned HTTP %d and the marker domain appears in a URL%s.",
					job.cand.Method, job.cand.URL, job.vector, marker, status, locationSuffix(location, marker)))
			} else {
				result.Status = "inconclusive"
				result.Finding = fmt.Sprintf("Marker %s reflected in response of %s (%s vector) but not inside a URL", marker, job.cand.URL, job.vector)
				result.Detail = formatEvidenceDetail(EvidenceWeak, fmt.Sprintf("%s %s returned HTTP %d; bare reflection only.", job.cand.Method, job.cand.URL, status))
			}

			if tier == EvidenceConfirmed {
				request := ""
				if req, reqErr := http.NewRequest(job.cand.Method, job.cand.URL, nil); reqErr == nil {
					if job.vector == "host" {
						request = GenerateCurlCommand(req, []byte(job.cand.Body)) + fmt.Sprintf(" -H 'Host: %s'", escapeBash(marker))
					} else {
						req.Header.Set("X-Forwarded-Host", marker)
						request = GenerateCurlCommand(req, []byte(job.cand.Body))
					}
				}
				m.RecordFullPoC(
					fmt.Sprintf("Host-header poisoning (%s vector) at %s using marker %s", job.vector, job.cand.URL, marker),
					request, body, status,
				)
			}

			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}(job)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].URL != results[j].URL {
			return results[i].URL < results[j].URL
		}
		return results[i].Vector < results[j].Vector
	})
	return results, nil
}

// locationSuffix renders the Location header for evidence text when it
// carries the marker.
func locationSuffix(location, marker string) string {
	if location != "" && strings.Contains(strings.ToLower(location), strings.ToLower(marker)) {
		return " and in the Location header"
	}
	return ""
}

func (m *HostHeaderInjection) clientOrDefault() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return NewHTTPClient(10 * time.Second)
}

func init() {
	RegisterModule("host_header_injection", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		if target == "" {
			target = PayloadString(payload, "target", "")
		}
		if target == "" {
			return nil, fmt.Errorf("host_header_injection: target url is required")
		}

		module := NewHostHeaderInjection(target)
		module.OOBHost = strings.TrimSpace(PayloadString(payload, "oob_host", ""))
		module.SetThreads(PayloadInt(payload, "max_threads", hhiDefaultThreads))
		if cookies := PayloadString(payload, "cookies", ""); cookies != "" {
			module.SetCookies(cookies)
		}

		onLog(fmt.Sprintf("Starting host_header_injection on: %s", target))

		return ModuleWrapper{
			Module: module,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return module.Execute(ctx)
			},
		}, nil
	})
}
