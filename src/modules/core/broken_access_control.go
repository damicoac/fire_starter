package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BrokenAccessControlResult holds one row of the broken_access_control module
// execution. Mode names the access-control surface that produced the row:
// "path" (object IDs in the URL path, ex-BOLA), "param" (object IDs in query
// parameters, ex-IDOR) or "function" (administrative endpoints, ex-BFLA);
// summary rows use "none".
type BrokenAccessControlResult struct {
	Mode   string `json:"mode"`
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// BrokenAccessControl executes the broken_access_control security technique.
// It runs three modes over the shared authz* gates and the shared
// length-differential judge, in a fixed order, and stops at the first mode
// that produces findings:
//
//  1. param mode (ex-IDOR): mutates ID-shaped query parameters with the
//     idorIds values and confirms on a normalized-body differential that
//     reproduces with a different mutated value. Only runs when the target
//     query string carries an ID-shaped key — the canonical-parameter
//     fallback is never judged.
//  2. function mode (ex-BFLA): probes the adminPaths slugs against a
//     nonexistent-path baseline; a finding must reproduce on a second
//     request.
//  3. path mode (ex-BOLA): probes sentinel object IDs against a
//     nonexistent-sentinel baseline; a finding must reproduce on a second
//     sentinel. When the target path ends in a numeric segment, sentinels
//     are derived around the observed ID on that same path; otherwise the
//     canonical /api/users/<id> surface is probed.
//
// When every applicable mode completes without confirming anything, the run
// emits exactly one inconclusive summary row instead of staying silent.
type BrokenAccessControl struct {
	BaseModule
	Target  string
	results []BrokenAccessControlResult

	// probe counters of the mode in flight; guarded by Mu, read only after
	// all workers finish.
	testedCount  int
	successCount int
	probeErrors  int
}

// NewBrokenAccessControl creates a new instance.
func NewBrokenAccessControl(target string) *BrokenAccessControl {
	return &BrokenAccessControl{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

// authzDenialVocabulary are value-level words that mark a "message"/"code"
// field as an access rejection rather than an ordinary data field.
var authzDenialVocabulary = []string{"unauthorized", "forbidden", "denied", "login required", "invalid", "please login", "log in"}

// authzQuotedValueForKey extracts the JSON string value bound to a quoted key
// (tolerating whitespace after the colon); ok is false when the key is absent
// or not followed by a string value.
func authzQuotedValueForKey(bodyLower, key string) (string, bool) {
	idx := 0
	for {
		i := strings.Index(bodyLower[idx:], key)
		if i == -1 {
			return "", false
		}
		rest := bodyLower[idx+i+len(key):]
		k := 0
		for k < len(rest) && (rest[k] == ' ' || rest[k] == ':' || rest[k] == '\t' || rest[k] == '\n' || rest[k] == '\r') {
			k++
		}
		rest = rest[k:]
		if strings.HasPrefix(rest, `"`) {
			v := rest[1:]
			if j := strings.IndexByte(v, '"'); j >= 0 {
				return v[:j], true
			}
		}
		idx += i + len(key)
	}
}

// authzErrorEnvelope reports whether a lowercase response body looks like an
// error envelope (top-level error/message/code keys) rather than a resource
// representation, so length-only judges do not flag 200-wrapped rejections.
// Bare quoted keys over-suppress genuine records (e.g. `"code": "US"`), so a
// rejection-shaped value is required: a non-empty "error" value, or a
// "message"/"code" value carrying denial vocabulary.
func authzErrorEnvelope(bodyLower string) bool {
	if errVal, ok := authzQuotedValueForKey(bodyLower, `"error"`); ok {
		trimmed := strings.TrimSpace(errVal)
		if trimmed != "" && trimmed != "null" {
			return true
		}
	}
	for _, key := range []string{`"message"`, `"code"`} {
		if val, ok := authzQuotedValueForKey(bodyLower, key); ok && containsAnyToken(val, authzDenialVocabulary) {
			return true
		}
	}
	return false
}

// authzPositiveObjectMarkers reports whether a lowercase body carries
// object-like fields (id/username/email/user/account/name), the positive
// signal required before a length-differential counts as exposed data.
func authzPositiveObjectMarkers(bodyLower string) bool {
	return containsAnyToken(bodyLower, []string{`"id"`, `"user"`, `"username"`, `"email"`, `"account"`, `"name"`})
}

// authzLoginWallDetected reports whether a lowercase body is structurally a
// login wall (password input, redirect to a login route, or explicit
// login-required text) instead of a bare keyword blocklist that suppresses
// genuine records mentioning "password".
func authzLoginWallDetected(bodyLower string) bool {
	if containsAnyToken(bodyLower, []string{
		`type="password"`, `type='password'`, `type=password`,
		`name="password"`, `name='password'`, `name=password`,
	}) {
		return true
	}
	if containsAnyToken(bodyLower, []string{
		`"/login"`, `"/signin"`, `"/sign-in"`, `"/log-in"`, `"/auth/login"`, `"/user/login"`, `"/accounts/login"`,
		`href=/login`, `action=/login`, `location.href="/login"`, `location="/login"`,
	}) {
		return true
	}
	return containsAnyToken(bodyLower, []string{
		"please log in", "please login", "login required", "log in to continue",
		"sign in to continue", "authentication required", "must be authenticated",
	})
}

// authzLengthDifferential is the shared length judge of all three modes: the
// probe body length must differ significantly from the baseline.
func authzLengthDifferential(bodyLen, baselineLen int) bool {
	diff := bodyLen - baselineLen
	if diff < 0 {
		diff = -diff
	}
	return float64(diff)/float64(baselineLen+1) > 0.1 || diff > 500
}

// authzAdminContentMarkers reports whether a lowercase body carries
// administrative-console content, required before generic slugs such as
// /manage or /config count as exposed admin functions.
func authzAdminContentMarkers(bodyLower string) bool {
	return containsAnyToken(bodyLower, []string{
		"admin", "administrator", "dashboard", "control panel", "management",
	})
}

// authzAdminPath reports whether the path is an admin-slug guess that
// requires administrative content markers before it can be flagged.
func authzAdminPath(path string) bool {
	switch path {
	case "/manage", "/config", "/admin", "/api/admin", "/api/v1/admin", "/administrator":
		return true
	}
	return false
}

var adminPaths = []string{
	"/admin",
	"/api/admin",
	"/api/v1/admin",
	"/administrator",
	"/manage",
	"/config",
}

// idorIds are ID-shaped replacement values. Role names such as "admin" are
// deliberately excluded: they produce validation noise, not object access.
var idorIds = []string{"1", "0", "2", "1000", "9999999999"}

// idorIDKeys lists query-parameter names that actually address objects.
// Overwriting every parameter destroys pagination/filter context and makes
// ordinary parameter changes look like IDOR differentials.
var idorIDKeys = []string{
	"id", "user_id", "uid", "account_id", "order_id", "customer_id",
	"doc_id", "record_id", "item_id", "invoice_id", "profile_id",
	"message_id", "file_id", "object_id", "post_id", "comment_id",
	"transaction_id", "ref_id",
}

// idorValidationNoise are response fragments that describe an invalid lookup
// (validation noise) rather than an object representation; they veto the
// differential judge.
var idorValidationNoise = []string{
	"invalid id", "record not found", "not found", "does not exist", "no such",
}

func (m *BrokenAccessControl) Execute(ctx context.Context) ([]BrokenAccessControlResult, error) {
	m.results = make([]BrokenAccessControlResult, 0, 8)

	notes := make([]string, 0, 3)

	// Mode 1: param (ex-IDOR). Only meaningful when the query carries an
	// ID-shaped key; the canonical-parameter fallback is never judged.
	if parsed, err := url.Parse(m.Target); err == nil {
		if hasIDShapedQueryKey(parsed) {
			note, runErr := m.runParamMode(ctx, parsed)
			if runErr != nil {
				return m.results, runErr
			}
			if len(m.results) > 0 {
				return m.results, nil
			}
			notes = append(notes, note)
		} else {
			notes = append(notes, "param mode not applicable: no ID-shaped query parameter")
		}
	}

	// Mode 2: function (ex-BFLA).
	note, runErr := m.runFunctionMode(ctx)
	if runErr != nil {
		return m.results, runErr
	}
	if len(m.results) > 0 {
		return m.results, nil
	}
	notes = append(notes, note)

	// Mode 3: path (ex-BOLA).
	note, runErr = m.runPathMode(ctx)
	if runErr != nil {
		return m.results, runErr
	}
	if len(m.results) > 0 {
		return m.results, nil
	}
	notes = append(notes, note)

	// Every applicable mode ran without confirming anything: emit exactly
	// one inconclusive summary row instead of staying silent.
	detail := "Probing completed with no broken-access-control finding (" + strings.Join(notes, "; ") + "); no out-of-bounds object access or exposed administrative function was confirmed."
	m.results = append(m.results, BrokenAccessControlResult{
		Mode:   "none",
		Target: m.Target,
		Status: statusFromEvidence(EvidenceWeak, false),
		Detail: formatEvidenceDetail(EvidenceWeak, detail),
	})
	return m.results, nil
}

// hasIDShapedQueryKey reports whether the query string carries at least one
// parameter from idorIDKeys — the precondition for the param mode to judge
// anything (its canonical-parameter fallback is never judged).
func hasIDShapedQueryKey(u *url.URL) bool {
	query := u.Query()
	for _, key := range idorIDKeys {
		if _, ok := query[key]; ok {
			return true
		}
	}
	return false
}

// runParamMode ports the former IDOR technique:
// mutate ID-shaped query parameters, gate the response, and require the normalized-body
// differential to reproduce with a different mutated value. It appends any
// findings to m.results and returns a summary note when nothing confirmed.
func (m *BrokenAccessControl) runParamMode(ctx context.Context, u *url.URL) (string, error) {
	m.testedCount, m.successCount, m.probeErrors = 0, 0, 0

	baselineBody, err := m.getBaselineBody(ctx, u)
	if err != nil {
		return fmt.Sprintf("param mode: unable to establish response-length baseline: %v", err), nil
	}
	baselineLen := len(baselineBody)
	baselineNorm := normalizedCompactLower(baselineBody)
	if baselineLen <= 0 {
		// A zero-length baseline makes any non-empty 200 look like a
		// differential; skip judging entirely rather than risk a false
		// positive.
		return "param mode: baseline response body is empty; length-differential judging is unreliable", nil
	}

	jobs := make(chan string, len(idorIds))
	for _, p := range idorIds {
		jobs <- p
	}
	close(jobs)

	var wg sync.WaitGroup
	for range m.MaxThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for payload := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					m.testParamPayload(ctx, u, payload, baselineNorm)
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
		return fmt.Sprintf("param mode: %d probes, %d returned HTTP 200, %d transport errors; no out-of-bounds object access was confirmed", m.testedCount, m.successCount, m.probeErrors), nil
	case <-ctx.Done():
		<-done
		return "", ctx.Err()
	}
}

func (m *BrokenAccessControl) getBaselineBody(ctx context.Context, u *url.URL) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func (m *BrokenAccessControl) testParamPayload(ctx context.Context, u *url.URL, payload string, baselineNorm string) {
	m.Mu.Lock()
	m.testedCount++
	m.Mu.Unlock()

	query := u.Query()
	testURL := *u
	hasIDKey := false
	if len(query) > 0 {
		for _, key := range idorIDKeys {
			if _, ok := query[key]; ok {
				hasIDKey = true
				query.Set(key, payload)
			}
		}
		if hasIDKey {
			testURL.RawQuery = query.Encode()
		} else {
			// No ID-like parameter: fall back to adding canonical ID
			// parameters and leave every existing parameter untouched.
			query.Add("user_id", payload)
			query.Add("account_id", payload)
			testURL.RawQuery = query.Encode()
		}
	} else {
		query.Add("user_id", payload)
		query.Add("account_id", payload)
		testURL.RawQuery = query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, "GET", testURL.String(), nil)
	if err != nil {
		return
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return
	}
	defer resp.Body.Close()

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return
	}

	if resp.StatusCode != http.StatusOK {
		return
	}
	m.Mu.Lock()
	m.successCount++
	m.Mu.Unlock()

	bodyLower := strings.ToLower(string(bodyBytes))
	// Gate the differential judge: skip auth walls, 200-wrapped error
	// envelopes, validation-noise lookups, and bodies without positive
	// object markers.
	if authzLoginWallDetected(bodyLower) || authzErrorEnvelope(bodyLower) ||
		!authzPositiveObjectMarkers(bodyLower) || containsAnyToken(bodyLower, idorValidationNoise) {
		return
	}

	if !hasIDKey {
		// Fallback dual-injection (arbitrary canonical parameters added to a
		// URL that addresses no object) can only ever produce length-only
		// noise: drop length-only judgments from it entirely.
		return
	}

	// Normalized-body differential: the probe body must differ from the
	// baseline after whitespace-insensitive normalization. A length-only
	// judge was dropped — dynamic content (timestamps, nonces) made it fire
	// on every volatile response.
	normProbe := normalizedCompactLower(string(bodyBytes))
	if normProbe == baselineNorm {
		return
	}

	// Reproduce the differential with a second request carrying a different
	// mutated value: genuine object access reproduces across ID values; a
	// one-off validation artifact does not.
	confirmPayload := ""
	for _, candidate := range idorIds {
		if candidate != payload {
			confirmPayload = candidate
			break
		}
	}
	if !m.paramDifferentialReproduced(ctx, u, confirmPayload, baselineNorm) {
		return
	}

	m.Mu.Lock()
	m.RecordPoC(req, nil, "Potential IDOR found. Reached object with ID "+payload+" at "+testURL.String())
	m.results = append(m.results, BrokenAccessControlResult{
		Mode:   "param",
		Target: m.Target,
		Status: "vulnerable",
		Detail: "Potential IDOR found. Reached object with ID " + payload + " at " + testURL.String() + " (differential reproduced with a different mutated value)",
	})
	m.Mu.Unlock()
}

// paramDifferentialReproduced re-issues the probe with a different mutated ID
// value and reports whether the normalized-body differential against the
// baseline reproduces (and the response passes the same gates).
func (m *BrokenAccessControl) paramDifferentialReproduced(ctx context.Context, u *url.URL, confirmPayload, baselineNorm string) bool {
	query := u.Query()
	for _, key := range idorIDKeys {
		if _, ok := query[key]; ok {
			query.Set(key, confirmPayload)
		}
	}
	confirmURL := *u
	confirmURL.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, "GET", confirmURL.String(), nil)
	if err != nil {
		return false
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return false
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	bodyLower := strings.ToLower(string(body))
	if authzLoginWallDetected(bodyLower) || authzErrorEnvelope(bodyLower) ||
		!authzPositiveObjectMarkers(bodyLower) || containsAnyToken(bodyLower, idorValidationNoise) {
		return false
	}
	return normalizedCompactLower(string(body)) != baselineNorm
}

// runFunctionMode ports the former BFLA technique: probe adminPaths against a nonexistent-path baseline and require
// the finding condition to reproduce on a second request. It appends any
// findings to m.results and returns a summary note when nothing confirmed.
func (m *BrokenAccessControl) runFunctionMode(ctx context.Context) (string, error) {
	m.testedCount, m.successCount, m.probeErrors = 0, 0, 0

	baselineLen, err := m.getFunctionBaselineLength(ctx)
	if err != nil {
		return fmt.Sprintf("function mode: unable to establish response-length baseline: %v", err), nil
	}
	if baselineLen <= 0 {
		// A zero-length baseline makes the length-differential judge fire on
		// any non-empty 200; skip judging entirely rather than risk a false
		// positive.
		return "function mode: baseline response body is empty; length-differential judging is unreliable", nil
	}
	if baselineLen >= 500 {
		// A large baseline defeats the >500-byte differential: noise on
		// unprivileged pages can reach the threshold. Skip judging.
		return fmt.Sprintf("function mode: baseline response body is large (%d bytes); length-differential judging is unreliable", baselineLen), nil
	}

	jobs := make(chan string, len(adminPaths))
	for _, p := range adminPaths {
		jobs <- p
	}
	close(jobs)

	var wg sync.WaitGroup
	for range m.MaxThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					m.testFunctionPath(ctx, path, baselineLen)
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
		return fmt.Sprintf("function mode: %d paths probed, %d returned HTTP 200, %d transport errors; no exposed administrative function was confirmed", m.testedCount, m.successCount, m.probeErrors), nil
	case <-ctx.Done():
		<-done
		return "", ctx.Err()
	}
}

func (m *BrokenAccessControl) getFunctionBaselineLength(ctx context.Context) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", m.Target+"/nonexistent_admin_path_12345", nil)
	if err != nil {
		return 0, err
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return 0, err
	}
	return len(body), nil
}

func (m *BrokenAccessControl) testFunctionPath(ctx context.Context, path string, baselineLen int) {
	m.Mu.Lock()
	m.testedCount++
	m.Mu.Unlock()

	testURL := m.Target + path

	req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
	if err != nil {
		return
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return
	}
	defer resp.Body.Close()
	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return
	}

	// If we get a 200 OK on an admin endpoint, ensure it's not a false positive
	if resp.StatusCode != http.StatusOK {
		return
	}
	m.Mu.Lock()
	m.successCount++
	m.Mu.Unlock()

	if !m.functionCandidate(bodyBytes, path, baselineLen) {
		return
	}

	// The condition must reproduce on a second, independent request
	// before the path is flagged: one-off response noise must not create
	// a finding.
	if !m.functionReproduces(ctx, path, baselineLen) {
		return
	}
	m.Mu.Lock()
	m.RecordPoC(req, nil, "Unauthenticated access to administrative endpoint: "+testURL)
	m.results = append(m.results, BrokenAccessControlResult{
		Mode:   "function",
		Target: m.Target,
		Status: "vulnerable",
		Detail: "Unauthenticated access to administrative endpoint: " + testURL,
	})
	m.Mu.Unlock()
}

// functionCandidate evaluates one probe response against the function-mode
// finding gates: HTTP 200, no login wall, no error envelope, admin content
// on gated slugs, and a significant length differential versus the baseline.
func (m *BrokenAccessControl) functionCandidate(bodyBytes []byte, path string, baselineLen int) bool {
	bodyLower := strings.ToLower(string(bodyBytes))
	if authzLoginWallDetected(bodyLower) || authzErrorEnvelope(bodyLower) {
		return false
	}
	// Generic slugs (/manage, /config) and admin-path guesses (/admin,
	// /api/admin, /administrator) exist on countless unprivileged pages;
	// require actual administrative content before flagging them.
	if authzAdminPath(path) && !authzAdminContentMarkers(bodyLower) {
		return false
	}
	return authzLengthDifferential(len(bodyBytes), baselineLen)
}

// functionReproduces re-issues the probe request and requires the full
// finding condition to hold again.
func (m *BrokenAccessControl) functionReproduces(ctx context.Context, path string, baselineLen int) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.Target+path, nil)
	if err != nil {
		return false
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil || resp.StatusCode != http.StatusOK {
		return false
	}
	return m.functionCandidate(body, path, baselineLen)
}

// runPathMode ports the former BOLA technique:
// probe sentinel object IDs against a nonexistent-sentinel baseline and
// require the length differential to reproduce on a second sentinel. It
// appends any findings to m.results and returns a summary note when nothing
// confirmed.
func (m *BrokenAccessControl) runPathMode(ctx context.Context) (string, error) {
	m.testedCount, m.successCount, m.probeErrors = 0, 0, 0

	// Probe surface: when the target path ends in a numeric/ID-shaped
	// segment, sentinels are derived around the observed ID on that path;
	// otherwise the canonical user-object endpoint is probed (IDs 1-10).
	basePath, observed := splitTrailingIDSegment(m.Target)
	var probeURLFor func(id string) string
	var confirmIDFor func(id string) string
	var baselineURL string
	var ids []string
	if observed == "" {
		baselineURL = basePath + "/api/users/999999999"
		probeURLFor = func(id string) string { return basePath + "/api/users/" + id }
		ids = make([]string, 0, 10)
		for i := 1; i <= 10; i++ {
			ids = append(ids, strconv.Itoa(i))
		}
		// BOLA reproduce rule: confirm against a second, plausibly-real ID.
		confirmIDFor = func(id string) string {
			if n, atoiErr := strconv.Atoi(id); atoiErr == nil {
				if n >= 10 {
					return "1"
				}
				return strconv.Itoa(n + 1)
			}
			return ""
		}
	} else {
		baselineURL = basePath + "/999999999"
		probeURLFor = func(id string) string { return basePath + "/" + id }
		ids = sentinelIDsAround(observed)
		confirmIDFor = func(id string) string {
			for _, s := range ids {
				if s != id {
					return s
				}
			}
			return ""
		}
	}

	baselineLen, err := m.getPathBaselineLength(ctx, baselineURL)
	if err != nil {
		return fmt.Sprintf("path mode: unable to establish response-length baseline: %v", err), nil
	}
	if baselineLen <= 0 {
		// A zero-length baseline makes the length-differential judge fire on
		// any non-empty 200; skip judging entirely rather than risk a false
		// positive.
		return "path mode: baseline response body is empty; length-differential judging is unreliable", nil
	}

	jobs := make(chan string, len(ids))
	for _, id := range ids {
		jobs <- id
	}
	close(jobs)

	var wg sync.WaitGroup
	for range m.MaxThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					m.testPathID(ctx, probeURLFor, confirmIDFor, id, baselineLen)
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
		return fmt.Sprintf("path mode: %d IDs probed, %d returned HTTP 200, %d transport errors; no usable object access was confirmed", m.testedCount, m.successCount, m.probeErrors), nil
	case <-ctx.Done():
		<-done
		return "", ctx.Err()
	}
}

// splitTrailingIDSegment splits a trailing purely-numeric path segment off
// target ("http://h/api/orders/42" → "http://h/api/orders", "42"). The
// second return is "" when the path does not end in a numeric segment or the
// target cannot be parsed.
func splitTrailingIDSegment(target string) (string, string) {
	u, err := url.Parse(target)
	if err != nil {
		return target, ""
	}
	path := u.Path
	if path == "" || path == "/" {
		return target, ""
	}
	i := strings.LastIndexByte(path, '/')
	seg := path[i+1:]
	if !isDigits(seg) {
		return target, ""
	}
	u.Path = path[:i]
	// Sentinels replace the ID in the path; appending "/<id>" after a
	// retained query string would splice the sentinel into a query value
	// instead of the path.
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), seg
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range s {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// sentinelIDsAround returns positive IDs at ±1 and ±2 around the observed
// object ID, excluding the observed value itself; it returns nil when the
// observed value is out of range.
func sentinelIDsAround(observed string) []string {
	n, err := strconv.Atoi(observed)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, 4)
	for _, d := range []int{-2, -1, 1, 2} {
		if v := n + d; v > 0 {
			ids = append(ids, strconv.Itoa(v))
		}
	}
	return ids
}

// getPathBaselineLength fetches the sentinel URL and reports its body length.
// A 200 on the sentinel means the ID resolved to a real object and no
// reliable baseline can be established from it.
func (m *BrokenAccessControl) getPathBaselineLength(ctx context.Context, baselineURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", baselineURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode == http.StatusOK {
		return 0, fmt.Errorf("baseline sentinel object 999999999 exists (HTTP 200); cannot establish baseline")
	}
	return len(body), nil
}

func (m *BrokenAccessControl) testPathID(ctx context.Context, probeURLFor, confirmIDFor func(string) string, id string, baselineLen int) {
	m.Mu.Lock()
	m.testedCount++
	m.Mu.Unlock()

	testURL := probeURLFor(id)

	req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return
	}
	defer resp.Body.Close()

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		m.Mu.Lock()
		m.probeErrors++
		m.Mu.Unlock()
		return
	}

	if resp.StatusCode != http.StatusOK {
		return
	}
	m.Mu.Lock()
	m.successCount++
	m.Mu.Unlock()

	bodyLower := strings.ToLower(string(bodyBytes))
	// Gate the length-only judge: skip auth walls, 200-wrapped error
	// envelopes, and bodies without positive object markers.
	if authzLoginWallDetected(bodyLower) || authzErrorEnvelope(bodyLower) || !authzPositiveObjectMarkers(bodyLower) {
		return
	}

	if !authzLengthDifferential(len(bodyBytes), baselineLen) {
		return
	}

	// Reproduce the differential with a second sentinel-ID request: a
	// genuine object-level authorization break reproduces across object
	// IDs; a one-off response artifact does not.
	confirmID := confirmIDFor(id)
	if confirmID == "" || !m.pathDifferentialReproduced(ctx, probeURLFor, confirmID, baselineLen) {
		return
	}
	m.Mu.Lock()
	m.RecordPoC(req, nil, "Unauthorized access to object at: "+testURL)
	m.results = append(m.results, BrokenAccessControlResult{
		Mode:   "path",
		Target: m.Target,
		Status: "vulnerable",
		Detail: "Unauthorized access to object at: " + testURL + " (differential reproduced on a second sentinel-ID request)",
	})
	m.Mu.Unlock()
}

// pathDifferentialReproduced re-issues the probe against a different sentinel
// object ID and reports whether the length differential against the baseline
// reproduces on a gated 200 response.
func (m *BrokenAccessControl) pathDifferentialReproduced(ctx context.Context, probeURLFor func(string) string, confirmID string, baselineLen int) bool {
	req, err := http.NewRequestWithContext(ctx, "GET", probeURLFor(confirmID), nil)
	if err != nil {
		return false
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return false
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	bodyLower := strings.ToLower(string(body))
	if authzLoginWallDetected(bodyLower) || authzErrorEnvelope(bodyLower) || !authzPositiveObjectMarkers(bodyLower) {
		return false
	}
	return authzLengthDifferential(len(body), baselineLen)
}

func init() {
	RegisterModule("broken_access_control", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting BrokenAccessControl on: %s", target))

		tester := NewBrokenAccessControl(target)

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
