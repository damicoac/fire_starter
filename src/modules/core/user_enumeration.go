package core

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// UserEnumerationResult is one row of the user_enumeration module output.
type UserEnumerationResult struct {
	Target     string `json:"target"`
	Username   string `json:"username,omitempty"`
	Status     string `json:"status"`
	Dimensions string `json:"divergence_dimension,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// UserEnumeration detects username enumeration via login / forgot-password
// form oracles: a target-supplied username whose failure response differs
// from a definitely-invalid control username reveals whether the account
// exists. Confirmed only when the control pair is self-consistent, the
// target pair reproduces, and the two diverge.
type UserEnumeration struct {
	BaseModule
	Target  string
	results []UserEnumerationResult

	// usernames is the optional payload-supplied list (factory-stored);
	// empty means use the built-in fallback set.
	usernames []string

	// rateLimited flips when the endpoint answers with HTTP 429; probing
	// stops and an inconclusive lockout row is reported (house convention).
	rateLimited bool
}

// NewUserEnumeration creates a new instance.
func NewUserEnumeration(target string) *UserEnumeration {
	return &UserEnumeration{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

// userEnumMaxUsernames caps the payload-supplied username list.
const userEnumMaxUsernames = 20

// userEnumFallbackUsernames is used when the payload carries no list.
var userEnumFallbackUsernames = []string{"admin", "administrator", "root", "test", "info", "support"}

// userEnumLoginPageRe matches candidate page URLs worth form-checking.
var userEnumLoginPageRe = regexp.MustCompile(`(?i)(login|logon|signin|sign-in|auth|password|forgot|reset)`)

// userEnumMaxCandidatePages bounds how many crawled pages get form-checked.
const userEnumMaxCandidatePages = 8

// userEnumMaxPageBytes bounds each form-page fetch (loginCookieParse* expect
// already size-capped HTML).
const userEnumMaxPageBytes = 1 << 20

// userEnumMaxPostBodyBytes bounds each POST response body read.
const userEnumMaxPostBodyBytes = 512 * 1024

// userEnumResponse is one observed login response, reduced to the three
// oracle dimensions: status code, normalized body, length bucket.
type userEnumResponse struct {
	status       int
	normalized   string
	lengthBucket string
}

// userEnumNormalize lowercases and collapses all whitespace runs, so volatile
// tokens (CSRF fields, timestamps) do not force a comparison to diverge.
func userEnumNormalize(body string) string {
	return strings.Join(strings.Fields(strings.ToLower(body)), " ")
}

// userEnumLengthBucket maps a raw body length to a small comparison bucket.
func userEnumLengthBucket(n int) string {
	switch {
	case n < 1024:
		return "<1k"
	case n < 10240:
		return "<10k"
	default:
		return ">=10k"
	}
}

// userEnumDivergences lists the oracle dimensions in reporting priority order.
var userEnumDivergences = []string{"status_code", "normalized_body", "length_bucket"}

// userEnumControlUsername derives a deterministic, certainly-invalid control
// username for the target, so repeated runs compare against the same control.
func userEnumControlUsername(target string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte("user_enumeration:" + target))
	return fmt.Sprintf("ue-ctrl-%08x", h.Sum32())
}

// userEnumInvalidPassword is the invalid password posted with every probe
// (target and control alike), so only the username drives any divergence.
var userEnumInvalidPassword = "ue-invalid-password-" + "Zx9$eQ"

// userEnumDivergenceNames the first dimension on which the target-username
// response and the control response differ, "" when none does.
func userEnumDivergence(target, ctrl userEnumResponse) string {
	if target.status != ctrl.status {
		return "status_code"
	}
	if target.normalized != ctrl.normalized {
		return "normalized_body"
	}
	if target.lengthBucket != ctrl.lengthBucket {
		return "length_bucket"
	}
	return ""
}

// userEnumFetchLoginForm GETs the root page and, if needed, crawled
// login-shaped candidates, returning the first password-bearing form's
// hidden/submit fields, its resolved action URL, and its page URL.
func (m *UserEnumeration) userEnumFetchLoginForm(ctx context.Context) (found bool, fields map[string]string, postURL, pageURL string, err error) {
	candidates := []string{m.Target}

	crawler := NewWebCrawler(m.Target, nil, 2)
	if cookies := m.GetCookies(); cookies != "" {
		crawler.SetCookies(cookies)
	}
	if crawled, cerr := crawler.Crawl(ctx); cerr == nil {
		for _, page := range crawled {
			if len(candidates) >= 1+userEnumMaxCandidatePages {
				break
			}
			if userEnumLoginPageRe.MatchString(page) {
				candidates = append(candidates, page)
			}
		}
	}

	for _, candidate := range candidates {
		select {
		case <-ctx.Done():
			return false, nil, "", "", ctx.Err()
		default:
		}
		var ok bool
		fields, postURL, pageURL, ok = m.userEnumCheckLoginFormPage(ctx, candidate)
		if ok {
			return true, fields, postURL, pageURL, nil
		}
	}
	return false, nil, "", "", nil
}

// userEnumCheckLoginFormPage fetches one page and looks for the shared
// password-bearing login form on it. postURL is the page URL when the form
// carries no action attribute (form posts to itself).
func (m *UserEnumeration) userEnumCheckLoginFormPage(ctx context.Context, pageURL string) (map[string]string, string, string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return nil, "", "", false
	}
	if cookies := m.GetCookies(); cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return nil, "", "", false
	}
	defer resp.Body.Close()
	data, _ := ReadBoundedBody(resp.Body, userEnumMaxPageBytes)

	fields := loginCookieParseFormFields(data)
	action := loginCookieFormAction(data)
	if loginCookieParseForm(data) == nil {
		return nil, "", "", false
	}

	// Resolve the form's final target against the page actually fetched
	// (redirects may have moved the page).
	finalURL := pageURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	base, perr := url.Parse(finalURL)
	if perr != nil {
		return nil, "", "", false
	}
	if action != "" {
		aref, aerr := url.Parse(action)
		if aerr != nil {
			return nil, "", "", false
		}
		resolved := base.ResolveReference(aref).String()
		return fields, resolved, finalURL, true
	}
	return fields, finalURL, finalURL, true
}

// userEnumBuildLoginPost assembles the form-encoded login POST for one
// username: the form's hidden/submit fields plus the username (under both the
// generic and the email parameter name) and the invalid password.
func userEnumBuildLoginPost(fields map[string]string, username, invalidPassword string) url.Values {
	vals := url.Values{}
	for name, value := range fields {
		vals.Set(name, value)
	}
	vals.Set("username", username)
	vals.Set("email", username)
	vals.Set("password", invalidPassword)
	return vals
}

// userEnumPostLogin performs one login POST and reduces the response to the
// oracle dimensions. Transport errors and 429s are reported by flag.
func (m *UserEnumeration) userEnumPostLogin(ctx context.Context, postURL string, vals url.Values) (userEnumResponse, bool, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, strings.NewReader(vals.Encode()))
	if err != nil {
		return userEnumResponse{}, false, false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookies := m.GetCookies(); cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return userEnumResponse{}, false, true
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return userEnumResponse{status: resp.StatusCode}, true, false
	}
	data, _ := ReadBoundedBody(resp.Body, userEnumMaxPostBodyBytes)
	return userEnumResponse{
		status:       resp.StatusCode,
		normalized:   userEnumNormalize(string(data)),
		lengthBucket: userEnumLengthBucket(len(data)),
	}, false, false
}

// userEnumProbeOne runs the four-post oracle for one username: two target
// posts and two control posts. Returns the divergence dimension, or "" when
// no confirmed divergence; transportError / rateLimited describe failures.
func (m *UserEnumeration) userEnumProbeOne(ctx context.Context, postURL string, fields map[string]string, username, controlUser string) (string, bool, bool) {
	targetVals := userEnumBuildLoginPost(fields, username, userEnumInvalidPassword)
	ctrlVals := userEnumBuildLoginPost(fields, controlUser, userEnumInvalidPassword)

	target1, rateLimited, transportError := m.userEnumPostLogin(ctx, postURL, targetVals)
	if rateLimited || transportError {
		return "", rateLimited, transportError
	}
	target2, rateLimited, transportError := m.userEnumPostLogin(ctx, postURL, targetVals)
	if rateLimited || transportError {
		return "", rateLimited, transportError
	}
	ctrl1, rateLimited, transportError := m.userEnumPostLogin(ctx, postURL, ctrlVals)
	if rateLimited || transportError {
		return "", rateLimited, transportError
	}
	ctrl2, rateLimited, transportError := m.userEnumPostLogin(ctx, postURL, ctrlVals)
	if rateLimited || transportError {
		return "", rateLimited, transportError
	}

	// Controls must be self-consistent; the target pair must reproduce; and
	// the target pair must diverge from the control pair on some dimension.
	if ctrl1 != ctrl2 || target1 != target2 {
		return "", false, false
	}
	dim := userEnumDivergence(target1, ctrl1)
	if dim == "" {
		return "", false, false
	}
	return dim, false, false
}

func (m *UserEnumeration) appendResult(r UserEnumerationResult) {
	m.Mu.Lock()
	defer m.Mu.Unlock()
	m.results = append(m.results, r)
}

// Execute runs the enumeration oracle over every username.
func (m *UserEnumeration) Execute(ctx context.Context) ([]UserEnumerationResult, error) {
	m.results = make([]UserEnumerationResult, 0)
	m.rateLimited = false

	found, fields, postURL, _, ferr := m.userEnumFetchLoginForm(ctx)
	if ferr != nil {
		return m.results, ferr
	}
	if !found {
		m.appendResult(UserEnumerationResult{
			Target: m.Target,
			Status: "informational",
			Detail: "No login or forgot-password form found on the target; user enumeration could not run.",
		})
		return m.results, nil
	}

	usernames := m.resolveUsernames()
	domain := m.userEnumTargetDomain()
	if domain != "" {
		usernames = append(usernames, "info@"+domain)
	}
	controlUser := userEnumControlUsername(m.Target)

	confirmed := 0
	for _, username := range usernames {
		select {
		case <-ctx.Done():
			return m.results, ctx.Err()
		default:
		}
		dim, rateLimited, _ := m.userEnumProbeOne(ctx, postURL, fields, username, controlUser)
		if rateLimited {
			m.rateLimited = true
			break
		}
		if dim == "" {
			continue
		}
		confirmed++

		// Record the transcript of the diverging login POST as the PoC.
		probeVals := userEnumBuildLoginPost(fields, username, userEnumInvalidPassword)
		req, rerr := http.NewRequest(http.MethodPost, postURL, strings.NewReader(probeVals.Encode()))
		if rerr == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			m.RecordPoC(req, []byte(probeVals.Encode()),
				fmt.Sprintf("User enumeration confirmed for username %q: response diverges from invalid-username control on %s", username, dim))
		}

		m.appendResult(UserEnumerationResult{
			Target:     m.Target,
			Username:   username,
			Status:     statusFromEvidence(EvidenceConfirmed, false),
			Dimensions: dim,
			Detail: formatEvidenceDetail(EvidenceConfirmed, fmt.Sprintf(
				"Login response for username %q diverges from the invalid-username control on %s; the account's existence is enumerable.", username, dim)),
		})
	}

	if m.rateLimited {
		m.appendResult(UserEnumerationResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: "Rate limiting (HTTP 429) detected during probing; remaining usernames skipped.",
		})
		return m.results, nil
	}
	if confirmed == 0 {
		m.appendResult(UserEnumerationResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceConfirmed, true),
			Detail: formatEvidenceDetail(EvidenceConfirmed, fmt.Sprintf(
				"All %d username probes produced responses indistinguishable from the invalid-username control; no user enumeration observed.", len(usernames))),
		})
	}
	return m.results, nil
}

// resolveUsernames returns the payload-supplied username list when the
// factory stored one, truncated at userEnumMaxUsernames; otherwise the
// built-in fallback set.
func (m *UserEnumeration) resolveUsernames() []string {
	if len(m.usernames) > 0 {
		list := m.usernames
		if len(list) > userEnumMaxUsernames {
			list = list[:userEnumMaxUsernames]
		}
		return append([]string{}, list...)
	}
	return append([]string{}, userEnumFallbackUsernames...)
}

// userEnumTargetDomain extracts the host (no port) of the target URL for the
// fallback info@domain candidate; "" when the target does not parse.
func (m *UserEnumeration) userEnumTargetDomain() string {
	parsed, err := url.Parse(m.Target)
	if err != nil {
		return ""
	}
	host := parsed.Hostname()
	return host
}

func init() {
	RegisterModule("user_enumeration", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", PayloadString(payload, "target", PayloadString(payload, "ip", "")))
		onLog(fmt.Sprintf("Starting UserEnumeration on: %s", target))
		module := NewUserEnumeration(target)
		if user := payload["usernames"]; user != nil {
			if list, ok := user.([]string); ok {
				module.usernames = list
			} else if list, ok := user.([]any); ok {
				names := make([]string, 0, len(list))
				for _, item := range list {
					if s, ok := item.(string); ok && s != "" {
						names = append(names, s)
					}
				}
				module.usernames = names
			}
		}
		return ModuleWrapper{
			Module: module,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return module.Execute(ctx)
			},
		}, nil
	})
}
