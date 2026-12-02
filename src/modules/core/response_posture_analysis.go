package core

// ResponsePostureAnalysis merges the passive halves of three former modules
// behind a single baseline GET:
//
//   - security headers: missing hardening headers (CSP / X-Frame-Options on
//     HTML responses, HSTS on HTTPS origins) reported as informational rows,
//     plus the all-headers-present / inconclusive summaries.
//   - version fingerprints (the passive half of the component-version
//     analyzer): Server / X-Powered-By / X-AspNet-Version response headers,
//     HTML generator meta tags and script sources reported as informational
//     fingerprints. The former module's ACTIVE path probing (sensitive-file
//     GETs such as /package.json, /.env, /README.md with content-signature
//     gating) moved to exposed_file_probing and is intentionally not
//     performed here.
//   - session-cookie entropy: cookies with >=16 characters and Shannon
//     entropy below 3.0 reported as weak-token rows.

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// ResponsePostureResult is one finding row of the merged passive analysis.
type ResponsePostureResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// ResponsePostureAnalysis executes the response_posture_analysis technique.
type ResponsePostureAnalysis struct {
	BaseModule
	Target  string
	results []ResponsePostureResult
	seen    map[string]bool
}

// NewResponsePostureAnalysis creates a new instance of ResponsePostureAnalysis.
func NewResponsePostureAnalysis(target string) *ResponsePostureAnalysis {
	return &ResponsePostureAnalysis{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

// calcEntropy computes Shannon entropy over runes so that multi-byte
// characters are not mixed with a byte-based length (which would
// systematically underestimate entropy).
func calcEntropy(data string) float64 {
	length := utf8.RuneCountInString(data)
	if length == 0 {
		return 0
	}
	counts := make(map[rune]int)
	for _, char := range data {
		counts[char]++
	}
	entropy := 0.0
	for _, count := range counts {
		prob := float64(count) / float64(length)
		entropy -= prob * math.Log2(prob)
	}
	return entropy
}

// sessionLikeCookie reports whether the cookie name looks session- or
// authentication-related; only those carry token entropy worth judging.
func sessionLikeCookie(name string) bool {
	lower := strings.ToLower(name)
	markers := []string{"session", "auth", "token", "sid", "remember", "jwt"}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// Execute performs ONE baseline GET of the target and evaluates all three
// passive families against that response: security headers, version
// fingerprints and session-cookie entropy.
func (m *ResponsePostureAnalysis) Execute(ctx context.Context) ([]ResponsePostureResult, error) {
	m.results = make([]ResponsePostureResult, 0)
	m.seen = make(map[string]bool)

	req, err := http.NewRequestWithContext(ctx, "GET", m.Target, nil)
	if err != nil {
		m.addResult("Baseline request could not be built: "+err.Error(), statusFromEvidence(EvidenceWeak, false))
		return m.results, ctx.Err()
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		m.addResult("Baseline GET failed: "+err.Error(), statusFromEvidence(EvidenceWeak, false))
		return m.results, ctx.Err()
	}
	defer resp.Body.Close()

	// A non-2xx baseline means the target is not serving its normal surface;
	// attributing security posture, component versions or cookie hygiene to an
	// error page would be noise, so gate every family like the baseline-gated
	// modules do. Never report such a run as silently clean.
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		m.addResult(fmt.Sprintf("Baseline GET returned HTTP %d; response posture cannot be attributed to an error response", resp.StatusCode), statusFromEvidence(EvidenceWeak, false))
		return m.results, ctx.Err()
	}

	m.checkHeaders(ctx, req, resp)
	m.checkFingerprints(ctx, resp)
	m.checkCookieEntropy(ctx, req, resp)

	return m.results, ctx.Err()
}

// checkHeaders ports the former security-headers judgment: only judge 2xx
// HTML responses for CSP/X-Frame-Options, and HTTPS origins for HSTS.
func (m *ResponsePostureAnalysis) checkHeaders(ctx context.Context, req *http.Request, resp *http.Response) {
	testURL := m.Target

	missing := []string{}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	isHTML := strings.Contains(contentType, "text/html")

	// CSP only constrains rendered documents; a JSON API response without one
	// is not a finding.
	if isHTML && resp.Header.Get("Content-Security-Policy") == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	// HSTS is only meaningful on https origins; flagging its absence on a
	// plain-http target would misreport a scheme limitation as a header gap.
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Scheme == "https" && resp.Header.Get("Strict-Transport-Security") == "" {
		missing = append(missing, "Strict-Transport-Security")
	}
	if isHTML && resp.Header.Get("X-Frame-Options") == "" {
		missing = append(missing, "X-Frame-Options (Clickjacking)")
	}

	if len(missing) == 0 {
		m.addResult("All checked security headers present", "secure")
		return
	}

	detailStr := fmt.Sprintf("Missing headers: %s", strings.Join(missing, ", "))
	m.RecordPoC(req, nil, fmt.Sprintf("Missing Security Headers at: %s", testURL))
	m.addResult(detailStr, "informational")
}

// checkFingerprints ports the passive half of the former component-version
// analyzer:
// response headers, generator meta tags and script sources that reveal the
// component/technology stack (no active file probing happens here).
func (m *ResponsePostureAnalysis) checkFingerprints(ctx context.Context, resp *http.Response) {
	if server := resp.Header.Get("Server"); server != "" {
		m.addResult("Found Server header: "+server+" (version comparison not performed)", statusFromEvidence(EvidenceWeak, false))
	}
	if poweredBy := resp.Header.Get("X-Powered-By"); poweredBy != "" {
		m.addResult("Found X-Powered-By header: "+poweredBy+" (version comparison not performed)", statusFromEvidence(EvidenceWeak, false))
	}
	if aspNet := resp.Header.Get("X-AspNet-Version"); aspNet != "" {
		m.addResult("Found X-AspNet-Version header: "+aspNet+" (version comparison not performed)", statusFromEvidence(EvidenceWeak, false))
	}

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		m.addResult("Baseline body read failed: "+err.Error(), statusFromEvidence(EvidenceWeak, false))
		return
	}
	bodyStr := string(bodyBytes)

	generatorRegex := regexp.MustCompile(`(?i)<meta\s+name=["']generator["']\s+content=["']([^"']+)["']`)
	if matches := generatorRegex.FindStringSubmatch(bodyStr); len(matches) > 1 {
		m.addResult("Found generator meta tag: "+matches[1]+" (version comparison not performed)", statusFromEvidence(EvidenceWeak, false))
	}

	scriptRegex := regexp.MustCompile(`(?i)<script\s+[^>]*src=["']([^"']+)["']`)
	for _, match := range scriptRegex.FindAllStringSubmatch(bodyStr, -1) {
		m.addResult("Found script source: "+match[1]+" (version comparison not performed)", statusFromEvidence(EvidenceWeak, false))
	}
}

// checkCookieEntropy ports the former token-entropy judgment: session-like cookies with
// a realistic token length and low Shannon entropy are weak tokens.
func (m *ResponsePostureAnalysis) checkCookieEntropy(ctx context.Context, req *http.Request, resp *http.Response) {
	cookies := resp.Cookies()
	lowEntropy := 0
	for _, cookie := range cookies {
		entropy := calcEntropy(cookie.Value)
		// Gate on session-like names, a realistic token length and a
		// meaningful threshold so benign cookies (consent flags, short ids,
		// ordinary words) are not flagged as weak tokens.
		if sessionLikeCookie(cookie.Name) && len(cookie.Value) >= 16 && entropy < 3.0 {
			detail := fmt.Sprintf("Cookie %s has low entropy: %.2f", cookie.Name, entropy)
			m.RecordPoC(req, nil, detail)
			m.addResult(detail, statusFromEvidence(EvidenceConfirmed, false))
			lowEntropy++
		}
	}

	if len(cookies) == 0 {
		m.addResult("No cookies observed in response; token entropy not assessable", statusFromEvidence(EvidenceWeak, false))
	} else if lowEntropy == 0 {
		m.addResult(fmt.Sprintf("%d cookies observed; no low-entropy session cookies detected", len(cookies)), statusFromEvidence(EvidenceConfirmed, true))
	}
}

// addResult appends one deduplicated finding row.
func (m *ResponsePostureAnalysis) addResult(detail, status string) {
	m.Mu.Lock()
	defer m.Mu.Unlock()

	if m.seen[detail] {
		return
	}
	m.seen[detail] = true

	m.results = append(m.results, ResponsePostureResult{
		Target: m.Target,
		Status: status,
		Detail: detail,
	})
}

func init() {
	RegisterModule("response_posture_analysis", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", PayloadString(payload, "target", ""))
		onLog(fmt.Sprintf("Starting ResponsePostureAnalysis on: %s", target))

		tester := NewResponsePostureAnalysis(target)

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
