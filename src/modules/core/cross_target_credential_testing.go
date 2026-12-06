package core

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CrossTargetCredentialTesting replays every credential set supplied in the
// payload (configured and harvested sets reach the module through the session
// plumbing and the payload contract) against the login forms of the other
// in-scope URL targets. A reuse is confirmed only on a genuine post-login
// marker (new Set-Cookie or a 302 away from the auth route) validated by the
// shared login_cookie_extractor verdict logic. Confirmed reuse is recorded as
// a full PoC and the session cookies gained on the other target are returned
// so the knowledge-graph ingestion can store them for that target.
type CrossTargetCredentialTesting struct {
	BaseModule
	CurrentTarget string
	Targets       []string
	Credentials   []CrossTargetCredential
	// results mirrors the rows returned by the last Execute run so Results()
	// can report the typed contract; guarded by Mu.
	results []crossTargetResult
}

// CrossTargetCredential is one username/password pair to replay.
type CrossTargetCredential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// NewCrossTargetCredentialTesting creates the module with a redirect-capturing
// client so 302 logins are judged on the POST response, not the redirect target.
func NewCrossTargetCredentialTesting(currentTarget string, targets []string, credentials []CrossTargetCredential) *CrossTargetCredentialTesting {
	client := NewHTTPClient(10 * time.Second)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse // Don't follow redirects to capture cookies
	}
	return &CrossTargetCredentialTesting{
		BaseModule: BaseModule{
			Client:     client,
			MaxThreads: 3,
		},
		CurrentTarget: EnsureHTTPPrefix(currentTarget),
		Targets:       targets,
		Credentials:   credentials,
	}
}

// maxCrossTargets and maxCrossCredentials bound the request volume per run.
const (
	maxCrossTargets     = 10
	maxCrossCredentials = 10
)

// crossTargetResult is one entry of the module's result payload.
type crossTargetResult struct {
	Target    string   `json:"target,omitempty"`
	Username  string   `json:"username,omitempty"`
	Status    string   `json:"status"`
	Finding   string   `json:"finding,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	Cookies   []string `json:"cookies,omitempty"`
	CookieJar []string `json:"-"` // raw name=value pairs, ingested via Cookies
}

func (c *CrossTargetCredentialTesting) Execute(ctx context.Context) ([]crossTargetResult, error) {
	store := func(rows []crossTargetResult) {
		c.Mu.Lock()
		c.results = rows
		c.Mu.Unlock()
	}

	if len(c.Credentials) == 0 {
		rows := []crossTargetResult{{
			Status: "inconclusive",
			Detail: "no credentials supplied in the payload",
		}}
		store(rows)
		return rows, nil
	}

	client := c.Client
	if client == nil {
		client = NewHTTPClient(10 * time.Second)
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	results := make([]crossTargetResult, 0)
	tested := 0
	for _, target := range c.Targets {
		if tested >= maxCrossTargets || len(results) >= maxCrossTargets*maxCrossCredentials {
			break
		}
		targetURL := EnsureHTTPPrefix(strings.TrimSpace(target))
		if targetURL == "" || crossTargetsEqual(targetURL, c.CurrentTarget) {
			continue
		}

		for _, cred := range c.Credentials {
			if tested >= maxCrossTargets*maxCrossCredentials {
				break
			}
			tested++
			result := c.attemptLogin(ctx, client, targetURL, cred)
			results = append(results, result)
		}
	}
	store(results)
	return results, nil
}

// Results reports the typed result of the last Execute run (ResultProvider
// contract). Findings mirror the Execute rows one-to-one; Data carries the
// extras the legacy result rows exposed so the knowledge-graph structural
// extractor keeps its behavior: the gained post-login cookies (ingested as
// scoped session tokens) and the contacted target URLs.
func (c *CrossTargetCredentialTesting) Results() (*ModuleResult, error) {
	c.Mu.Lock()
	rows := make([]crossTargetResult, len(c.results))
	copy(rows, c.results)
	c.Mu.Unlock()

	confirmed := 0
	findings := make([]FindingRow, 0, len(rows))
	scopedCookies := make([]string, 0, len(rows))
	testedTargets := make([]string, 0, len(rows))
	seenTargets := make(map[string]bool)
	for _, r := range rows {
		if r.Status == "vulnerable" {
			confirmed++
		}
		evidence := r.Finding
		if evidence == "" {
			evidence = r.Detail
		}
		findings = append(findings, FindingRow{
			Detail:   r.Detail,
			Severity: SeverityFromFindingStatus(r.Status),
			Status:   r.Status,
			Evidence: evidence,
		})
		scopedCookies = append(scopedCookies, r.Cookies...)
		if r.Target != "" && !seenTargets[r.Target] {
			seenTargets[r.Target] = true
			testedTargets = append(testedTargets, r.Target)
		}
	}
	return &ModuleResult{
		Status:   "ok",
		Summary:  fmt.Sprintf("Cross-target credential testing from %s: %d attempt(s), %d confirmed reuse(s)", c.CurrentTarget, len(rows), confirmed),
		Findings: findings,
		Data: map[string]any{
			"current_target": c.CurrentTarget,
			"tested_targets": testedTargets,
			"cookies":        scopedCookies,
		},
		PoCs: c.GetPoCs(),
	}, nil
}

// attemptLogin replays one credential against one target's detected login
// form using the shared form parsing and success verdict from the login
// cookie extractor (CSRF-aware hidden fields, marker-based verdicts).
func (c *CrossTargetCredentialTesting) attemptLogin(ctx context.Context, client *http.Client, targetURL string, cred CrossTargetCredential) crossTargetResult {
	// 1. GET the target to harvest the login form's hidden fields and any
	// pre-authentication cookies.
	reqGet, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return crossTargetResult{Target: targetURL, Status: "inconclusive", Detail: fmt.Sprintf("invalid target url: %v", err)}
	}
	respGet, err := client.Do(reqGet)
	if err != nil {
		return crossTargetResult{Target: targetURL, Status: "inconclusive", Detail: fmt.Sprintf("GET failed: %v", err)}
	}
	getBodyBytes, err := ReadBoundedBody(respGet.Body, MaxResponseBodyBytes)
	if err != nil {
		respGet.Body.Close()
		return crossTargetResult{Target: targetURL, Status: "inconclusive", Detail: fmt.Sprintf("GET body read failed: %v", err)}
	}
	respGet.Body.Close()

	hiddenFields := loginCookieParseFormFields(getBodyBytes)
	// loginCookieParseFormFields returns only hidden/submit fields and is
	// legitimately empty for forms without a CSRF token; the login-form
	// signal is the password input itself.
	if !loginCookiePasswordPattern.MatchString(strings.ToLower(string(getBodyBytes))) {
		return crossTargetResult{Target: targetURL, Status: "inconclusive", Detail: "no login form with a password field detected"}
	}

	preAuthCookieNames := map[string]bool{}
	if parsed, err := url.Parse(targetURL); err == nil && client.Jar != nil {
		for _, ck := range client.Jar.Cookies(parsed) {
			preAuthCookieNames[ck.Name] = true
		}
	}

	// 2. POST the credentials together with the harvested hidden fields.
	formData := url.Values{}
	formData.Set("username", cred.Username)
	formData.Set("password", cred.Password)
	for k, v := range hiddenFields {
		formData.Set(k, v)
	}

	reqPost, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return crossTargetResult{Target: targetURL, Status: "inconclusive", Detail: fmt.Sprintf("invalid POST url: %v", err)}
	}
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	respPost, err := client.Do(reqPost)
	if err != nil {
		return crossTargetResult{Target: targetURL, Status: "inconclusive", Detail: fmt.Sprintf("POST failed: %v", err)}
	}
	defer respPost.Body.Close()

	postBodyBytes, err := ReadBoundedBody(respPost.Body, MaxResponseBodyBytes)
	if err != nil {
		return crossTargetResult{Target: targetURL, Status: "inconclusive", Detail: fmt.Sprintf("POST body read failed: %v", err)}
	}

	var postCookieNames []string
	var cookieJar []string
	if parsed, err := url.Parse(targetURL); err == nil && client.Jar != nil {
		for _, ck := range client.Jar.Cookies(parsed) {
			postCookieNames = append(postCookieNames, ck.Name)
			cookieJar = append(cookieJar, fmt.Sprintf("%s=%s", ck.Name, ck.Value))
		}
	}

	// 3. Fetch the redirect target so failure markers apply to it too.
	redirectBody := ""
	if respPost.StatusCode >= 300 && respPost.StatusCode < 400 {
		if location := respPost.Header.Get("Location"); location != "" {
			if base, err := url.Parse(targetURL); err == nil {
				if locURL, err := url.Parse(location); err == nil {
					if resolved := base.ResolveReference(locURL); resolved != nil {
						if rreq, err := http.NewRequestWithContext(ctx, http.MethodGet, resolved.String(), nil); err == nil {
							if rresp, err := client.Do(rreq); err == nil {
								if rb, err := io.ReadAll(io.LimitReader(rresp.Body, MaxResponseBodyBytes)); err == nil {
									redirectBody = string(rb)
								}
								rresp.Body.Close()
							}
						}
					}
				}
			}
		}
	}

	succeeded, failReason := loginCookiePostSucceeded(respPost.StatusCode, string(postBodyBytes), respPost.Header.Get("Location"), preAuthCookieNames, postCookieNames, redirectBody)

	if !succeeded {
		reason := failReason
		if reason == "" {
			reason = "login attempt did not produce a post-login marker"
		}
		return crossTargetResult{Target: targetURL, Username: cred.Username, Status: "inconclusive", Detail: reason}
	}

	// 4. Confirmed reuse: record the full PoC and emit the post-login cookies
	// tagged with the target's host so knowledge-graph cookie ingestion scopes
	// them to the target they were gained on.
	parsedTarget, err := url.Parse(targetURL)
	host := ""
	if err == nil {
		host = parsedTarget.Hostname()
	}
	scopedCookies := make([]string, 0, len(cookieJar))
	for _, ck := range cookieJar {
		if host != "" {
			scopedCookies = append(scopedCookies, fmt.Sprintf("%s; Domain=%s", ck, host))
		}
	}

	finding := fmt.Sprintf("credential reuse: %s valid on %s", cred.Username, targetURL)
	request := GenerateCurlCommand(reqPost, []byte(formData.Encode()))
	// A canonical 302 login has an empty POST body; the redirect target (the
	// authenticated landing page) is the stored response evidence instead.
	pocResponse := string(postBodyBytes)
	if strings.TrimSpace(pocResponse) == "" {
		pocResponse = redirectBody
	}
	c.RecordFullPoC(finding, request, pocResponse, respPost.StatusCode)

	return crossTargetResult{
		Target:    targetURL,
		Username:  cred.Username,
		Status:    "vulnerable",
		Finding:   finding,
		Detail:    fmt.Sprintf("login POST returned HTTP %d with a new post-login session", respPost.StatusCode),
		Cookies:   scopedCookies,
		CookieJar: cookieJar,
	}
}

// crossTargetsEqual reports whether two target URLs name the same host and
// port after scheme normalization (paths are ignored: a login form on any
// path of the same site is the same target).
func crossTargetsEqual(a, b string) bool {
	pa, errA := url.Parse(EnsureHTTPPrefix(strings.TrimSpace(a)))
	pb, errB := url.Parse(EnsureHTTPPrefix(strings.TrimSpace(b)))
	if errA != nil || errB != nil {
		return strings.EqualFold(a, b)
	}
	return strings.EqualFold(pa.Host, pb.Host)
}

func init() {
	RegisterModule("cross_target_credential_testing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		current := PayloadString(payload, "url", "")
		if current == "" {
			current = PayloadString(payload, "target", "")
		}

		var targets []string
		switch t := payload["targets"].(type) {
		case string:
			for _, part := range strings.Split(t, ",") {
				if part = strings.TrimSpace(part); part != "" {
					targets = append(targets, part)
				}
			}
		case []any:
			for _, item := range t {
				if s, ok := item.(string); ok && s != "" {
					targets = append(targets, s)
				}
			}
		}

		var credentials []CrossTargetCredential
		if credsAny, ok := payload["credentials"].([]any); ok {
			for _, item := range credsAny {
				if m, ok := item.(map[string]any); ok {
					username := PayloadString(m, "username", "")
					password := PayloadString(m, "password", "")
					if username != "" && password != "" {
						credentials = append(credentials, CrossTargetCredential{Username: username, Password: password})
					}
				}
			}
		}
		// Fall back to the single credential pair injected by the session
		// plumbing (payload username/password) when no explicit list was given.
		if len(credentials) == 0 {
			username := PayloadString(payload, "username", "")
			password := PayloadString(payload, "password", "")
			if username != "" && password != "" {
				credentials = append(credentials, CrossTargetCredential{Username: username, Password: password})
			}
		}

		onLog(fmt.Sprintf("Starting cross_target_credential_testing from %s over %d target(s) with %d credential set(s)", current, len(targets), len(credentials)))

		module := NewCrossTargetCredentialTesting(current, targets, credentials)

		return ModuleWrapper{
			Module: module,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return module.Execute(ctx)
			},
		}, nil
	})
}
