package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type BusinessLogicBypassResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type BusinessLogicBypass struct {
	BaseModule
	Target  string
	results []BusinessLogicBypassResult

	// probe counters; guarded by Mu, read only after all workers finish.
	testedCount int
	deniedCount int
	probeErrors int
}

func NewBusinessLogicBypass(target string) *BusinessLogicBypass {
	return &BusinessLogicBypass{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

// SetCookies implements SessionAware so the executor can deliver session
// cookies: checkout/order endpoints are typically behind an authenticated
// session and the crawl must see the same pages the user sees.
func (m *BusinessLogicBypass) SetCookies(cookies string) {
	m.BaseModule.SetCookies(cookies)
}

// businessLogicSuccessWord reports whether the lowercase body contains
// "success" as a whole word (split on non-letter runs), so negative forms
// like "unsuccessful" do not match the way substring matching would.
func businessLogicSuccessWord(bodyLower string) bool {
	for _, tok := range strings.FieldsFunc(bodyLower, func(r rune) bool {
		return r < 'a' || r > 'z'
	}) {
		if tok == "success" {
			return true
		}
	}
	return false
}

// businessLogicPositiveSignal reports whether a lowercase body carries an
// explicit success marker for the completed step.
func businessLogicPositiveSignal(bodyLower string) bool {
	if businessLogicSuccessWord(bodyLower) {
		return true
	}
	return containsAnyToken(bodyLower, []string{"confirmed", `"status":"ok"`})
}

// businessLogicNegativeSignal reports whether a lowercase body explicitly
// rejects or fails the request. Negatives are scoped to real rejection
// phrasing; a bare "error" substring wrongly rejects genuine success bodies
// such as {"status":"success","errors":[]}.
func businessLogicNegativeSignal(bodyLower string) bool {
	return containsAnyToken(bodyLower, []string{
		"not successful", "not confirmed", `"status":"error"`, "payment failed", "unauthorized",
	})
}

// Discovery and probing bounds; both keep the module's traffic bounded on
// large sites and keep runtime predictable.
const (
	blbCrawlDepth            = 2
	blbMaxCandidates         = 8
	blbMaxPageFetches        = 12
	blbMaxTampersPerEndpoint = 6
)

// blbCandidateRe matches the URL paths (case-insensitively) that plausibly
// complete a business-logic flow worth tampering with.
var blbCandidateRe = regexp.MustCompile(`(?i)(order|checkout|payment|cart|confirm|subscribe|transfer|coupon)`)

// Tamper classification: an observed parameter name is mapped to the
// business-logic invariant it guards. Substring matching is deliberate —
// a mis-classified parameter only yields one extra rejected probe.
var (
	blbPriceRe    = regexp.MustCompile(`(?i)price|amount|total|cost|fee`)
	blbQuantityRe = regexp.MustCompile(`(?i)qty|quantity|units|item_count|num_items`)
	blbCurrencyRe = regexp.MustCompile(`(?i)currency|ccy`)
)

// blbTamperValue maps an observed parameter name to its tamper value:
// prices to zero, quantities negative, currencies to the ISO 4217
// "no currency" code. ok=false leaves the parameter untouched.
func blbTamperValue(name string) (string, bool) {
	switch {
	case blbPriceRe.MatchString(name):
		return "0", true
	case blbQuantityRe.MatchString(name):
		return "-1", true
	case blbCurrencyRe.MatchString(name):
		return "XXX", true
	}
	return "", false
}

// blbCandidate is one discovered business-logic endpoint together with the
// parameters observed for it during the crawl (query parameters and POST
// form fields). Tampering only ever uses these observed names and values.
type blbCandidate struct {
	target string
	params map[string]string
}

// blbTamperProbe is one tampered request: the (possibly query-rewritten)
// POST URL, the form body to send (nil for a body-less POST), and the label
// used in the finding detail.
type blbTamperProbe struct {
	url   string
	form  url.Values
	label string
}

// discoverCandidates crawls the target (same-origin, session cookies
// attached) and collects order/checkout-shaped candidates. A matching URL
// contributes its query parameters; a POST form on any fetched page whose
// action matches contributes its observed fields. Page fetches are bounded
// and matching pages are fetched first.
func (m *BusinessLogicBypass) discoverCandidates(ctx context.Context) []blbCandidate {
	crawler := NewWebCrawler(m.Target, nil, blbCrawlDepth)
	crawler.MaxThreads = m.MaxThreads
	crawler.SetCookies(m.GetCookies())
	urls, err := crawler.Crawl(ctx)
	if err != nil {
		return nil
	}

	seen := map[string]bool{m.Target: true}
	var matching, rest []string
	if blbCandidateRe.MatchString(m.Target) {
		matching = append(matching, m.Target)
	} else {
		rest = append(rest, m.Target)
	}
	for _, page := range urls {
		if seen[page] {
			continue
		}
		seen[page] = true
		if blbCandidateRe.MatchString(page) {
			matching = append(matching, page)
		} else {
			rest = append(rest, page)
		}
	}

	cands := make([]blbCandidate, 0, len(matching))
	index := make(map[string]int, len(matching))
	addCandidate := func(target string, params map[string]string) {
		if len(cands) >= blbMaxCandidates {
			return
		}
		if idx, dup := index[target]; dup {
			for name, value := range params {
				if _, have := cands[idx].params[name]; !have {
					cands[idx].params[name] = value
				}
			}
			return
		}
		if params == nil {
			params = map[string]string{}
		}
		index[target] = len(cands)
		cands = append(cands, blbCandidate{target: target, params: params})
	}

	fetches := 0
	for _, page := range append(append([]string{}, matching...), rest...) {
		if fetches >= blbMaxPageFetches {
			break
		}
		fetches++

		pageURL, err := url.Parse(page)
		if err != nil {
			continue
		}
		if blbCandidateRe.MatchString(page) {
			params := make(map[string]string, len(pageURL.Query()))
			for name, values := range pageURL.Query() {
				if len(values) > 0 {
					params[name] = values[0]
				}
			}
			addCandidate(page, params)
		}

		body := m.fetchPage(ctx, page)
		if body == nil {
			continue
		}
		for _, form := range csrfParseForms(string(body), pageURL) {
			actionURL, err := url.Parse(form.Action)
			if err != nil || actionURL.Host != pageURL.Host ||
				(actionURL.Scheme != "http" && actionURL.Scheme != "https") {
				continue
			}
			if !blbCandidateRe.MatchString(form.Action) {
				continue
			}
			params := make(map[string]string, len(form.VisibleFields)+len(form.HiddenFields))
			for name, value := range form.VisibleFields {
				params[name] = value
			}
			for name, value := range form.HiddenFields {
				params[name] = value
			}
			addCandidate(form.Action, params)
		}
	}
	return cands
}

// fetchPage GETs one crawl page with the session cookies attached and
// returns its (size-capped) body, or nil when the page is unreachable.
func (m *BusinessLogicBypass) fetchPage(ctx context.Context, pageURL string) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return nil
	}
	if cookies := m.GetCookies(); cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return nil
	}
	return body
}

// tamperProbes builds the tamper matrix for one candidate from the observed
// parameters: prices to zero, quantities negative, currencies swapped.
// Parameters carried in the query string are tampered in the URL; form
// fields are tampered in the application/x-www-form-urlencoded body, with
// every other observed field passed through unchanged.
func (m *BusinessLogicBypass) tamperProbes(c blbCandidate) []blbTamperProbe {
	parsed, err := url.Parse(c.target)
	if err != nil {
		return nil
	}
	query := parsed.Query()

	bodyFields := make(map[string]string, len(c.params))
	for name, value := range c.params {
		if _, isQuery := query[name]; isQuery {
			continue
		}
		bodyFields[name] = value
	}

	names := make([]string, 0, len(c.params))
	for name := range c.params {
		names = append(names, name)
	}
	sort.Strings(names)

	probes := make([]blbTamperProbe, 0, len(names))
	for _, name := range names {
		tampered, ok := blbTamperValue(name)
		if !ok {
			continue
		}
		label := fmt.Sprintf("Submitted tampered parameter %s=%s to %s", name, tampered, c.target)
		if _, isQuery := query[name]; isQuery {
			tamperedQuery := url.Values{}
			for key, values := range query {
				tamperedQuery[key] = values
			}
			tamperedQuery.Set(name, tampered)
			rewritten := *parsed
			rewritten.RawQuery = tamperedQuery.Encode()
			probes = append(probes, blbTamperProbe{url: rewritten.String(), form: blbBodyForm(bodyFields), label: label})
		} else {
			tamperedBody := make(map[string]string, len(bodyFields))
			for key, value := range bodyFields {
				tamperedBody[key] = value
			}
			tamperedBody[name] = tampered
			probes = append(probes, blbTamperProbe{url: c.target, form: blbBodyForm(tamperedBody), label: label})
		}
		if len(probes) >= blbMaxTampersPerEndpoint {
			break
		}
	}
	return probes
}

// blbBodyForm encodes observed form fields, or nil when there are none so
// the POST stays body-less like the direct-hit probe.
func blbBodyForm(fields map[string]string) url.Values {
	if len(fields) == 0 {
		return nil
	}
	form := make(url.Values, len(fields))
	for name, value := range fields {
		form.Set(name, value)
	}
	return form
}

func (m *BusinessLogicBypass) Execute(ctx context.Context) ([]BusinessLogicBypassResult, error) {
	m.results = make([]BusinessLogicBypassResult, 0)
	m.testedCount = 0
	m.deniedCount = 0
	m.probeErrors = 0

	candidates := m.discoverCandidates(ctx)

	var wg sync.WaitGroup
	jobs := make(chan blbCandidate, len(candidates))
	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)

	for range m.MaxThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					m.testCandidate(ctx, c)
				}
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		if len(m.results) == 0 {
			if len(candidates) == 0 {
				m.results = append(m.results, BusinessLogicBypassResult{
					Target: m.Target,
					Status: statusFromEvidence(EvidenceWeak, false),
					Detail: formatEvidenceDetail(EvidenceWeak,
						"No order/checkout/payment endpoints matching the discovery patterns were found by the crawl; nothing to test."),
				})
			} else {
				allDenied := m.testedCount > 0 && m.probeErrors == 0 && m.deniedCount >= m.testedCount
				var detail string
				switch {
				case m.probeErrors > 0:
					detail = fmt.Sprintf("%d of %d probes failed with transport errors; endpoints could not be assessed.", m.probeErrors, m.testedCount)
				case allDenied:
					detail = "All tested endpoints rejected the unauthenticated request."
				default:
					detail = "No business-logic bypass confirmed on the tested endpoints."
				}
				m.results = append(m.results, BusinessLogicBypassResult{
					Target: m.Target,
					Status: statusFromEvidence(EvidenceWeak, allDenied),
					Detail: formatEvidenceDetail(EvidenceWeak, detail),
				})
			}
		}
		return m.results, nil
	case <-ctx.Done():
		<-done
		return m.results, ctx.Err()
	}
}

// testCandidate probes one discovered endpoint: first the invalidated
// prerequisite control POST (the differential baseline), then the direct
// empty POST, then the observed-parameter tamper matrix. The first
// confirmed probe wins; later probes on the same endpoint are skipped.
func (m *BusinessLogicBypass) testCandidate(ctx context.Context, c blbCandidate) {
	// Control: the same POST with an invalidated prerequisite field. Using
	// the same method keeps the differential like-for-like (a GET would
	// exercise a different handler path), and the invalidated field makes
	// the control fail the prerequisite check the completed step requires.
	controlForm := url.Values{"firestarter_prerequisite": {"invalidated"}}
	controlBody, ok := m.probeResponse(ctx, c.target, controlForm)
	if !ok {
		return
	}

	// Direct hit: POST without session or prior steps.
	if m.judgeProbe(ctx, c.target, nil, controlBody,
		fmt.Sprintf("Accessed final step endpoint %s successfully without context", c.target)) {
		return
	}

	for _, probe := range m.tamperProbes(c) {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if m.judgeProbe(ctx, probe.url, probe.form, controlBody, probe.label) {
			return
		}
	}
}

// probeResponse issues the control POST and returns its response body. Only
// transport-level failures abort the candidate; every HTTP status is a
// usable baseline.
func (m *BusinessLogicBypass) probeResponse(ctx context.Context, postURL string, form url.Values) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.Client.Do(req)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return nil, false
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return nil, false
	}
	return body, true
}

// judgeProbe applies the strict oracle to one probe response: an explicit
// success marker without rejection phrasing on a 2xx, and a body that the
// differential actually distinguishes from the control POST's response, so
// marketing copy or static success text is never misread as a completed
// step. It reports whether the probe produced a confirmed finding.
func (m *BusinessLogicBypass) judgeProbe(ctx context.Context, postURL string, form url.Values, controlBody []byte, detail string) bool {
	m.Mu.Lock()
	m.testedCount++
	m.Mu.Unlock()

	var req *http.Request
	var err error
	if form != nil {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, postURL, strings.NewReader(form.Encode()))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, postURL, nil)
		if err != nil {
			return false
		}
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return false
	}
	defer resp.Body.Close()

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return false
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		m.Mu.Lock()
		m.deniedCount++
		m.Mu.Unlock()
		return false
	}

	// If the server doesn't reject us immediately with a 401/403 or logic error
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return false
	}

	// Require an explicit success marker and no real rejection phrasing
	// before treating the response as a completed step.
	bodyLower := strings.ToLower(string(bodyBytes))
	if businessLogicNegativeSignal(bodyLower) || !businessLogicPositiveSignal(bodyLower) {
		m.Mu.Lock()
		m.deniedCount++
		m.Mu.Unlock()
		return false
	}

	// Differential gating: the success body must actually differ from the
	// control POST's response.
	tier := EvaluateDifferentialEvidence(string(bodyBytes), string(controlBody), string(controlBody), true)
	if tier != EvidenceConfirmed {
		return false
	}

	m.Mu.Lock()
	defer m.Mu.Unlock()
	m.RecordPoC(req, nil, fmt.Sprintf("Potential Business Logic Bypass at: %s", postURL))
	m.results = append(m.results, BusinessLogicBypassResult{
		Target: m.Target,
		Status: statusFromEvidence(tier, false),
		Detail: formatEvidenceDetail(tier, detail),
	})
	return true
}

func init() {
	RegisterModule("business_logic_bypass", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting BusinessLogicBypass on: %s", target))
		tester := NewBusinessLogicBypass(target)
		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
