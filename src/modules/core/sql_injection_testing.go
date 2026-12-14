package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"fire_starter/src/modules/core/generator"

	"github.com/charmbracelet/log"
)

type sqlCmdType string

const (
	SQLCmdError     sqlCmdType = "error_based"
	SQLCmdBoolean   sqlCmdType = "boolean_blind"
	SQLCmdTimeBased sqlCmdType = "time_blind"
)

type sqlPayload struct {
	Value       string
	VerifyValue string // For differential analysis
	Type        sqlCmdType
	DB          string // "mysql", "postgres", etc.
}

// SQLInjectionTestingResult holds the result of the sqlInjectionTesting module execution.
type SQLInjectionTestingResult struct {
	Target  string `json:"target"`
	Payload string `json:"payload"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

// sqlInjectionTesting executes the sql_injection_testing security technique.
// Description: inject malicious SQL statements into user input fields to manipulate database queries
type sqlInjectionTesting struct {
	BaseModule
	Threshold time.Duration
	results   []SQLInjectionTestingResult
	// timeMu serializes time-based probes and the baselines measured against
	// them so one vector's sleep cannot inflate another vector's duration.
	timeMu sync.Mutex
	// probeFailures counts transport/read failures; guarded by Mu.
	probeFailures int
}

// newSQLInjectionTesting creates a new instance of sqlInjectionTesting.
func newSQLInjectionTesting(target string) *sqlInjectionTesting {
	return &sqlInjectionTesting{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(15 * time.Second),
			MaxThreads: 5,
			Target:     EnsureHTTPPrefix(target),
		},
		Threshold: 4 * time.Second,
	}
}

// SetThreshold sets the time threshold for blind time-based injection detection.
func (m *sqlInjectionTesting) SetThreshold(threshold time.Duration) {
	m.Threshold = threshold
}

var sqlErrors = []string{
	"you have an error in your sql syntax",
	"warning: mysql",
	"unclosed quotation mark after the character string",
	"quoted string not properly terminated",
	"pg_query(): query failed: error:",
	"sqlite3.operationalerror:",
	"sqlite3.programmingerror:",
	"syntax error or access violation",
	"sql syntax error",
	"mysql_fetch_array()",
	"ora-01756",
}

type sqlValidator struct {
	Threshold        time.Duration
	BaselineDuration time.Duration
}

// timeThreshold returns the minimum duration a time-based probe must exceed to be
// considered a candidate: the configured threshold above the measured baseline
// duration (or the raw threshold when no positive baseline was captured).
func (v *sqlValidator) timeThreshold() time.Duration {
	if v.BaselineDuration > 0 {
		return v.BaselineDuration + v.Threshold
	}
	return v.Threshold
}

func (v *sqlValidator) IsVulnerable(resp *http.Response, body string, payload sqlPayload, duration time.Duration, baseBody string) bool {
	bodyLower := strings.ToLower(body)

	switch payload.Type {
	case SQLCmdError:
		// A marker already present in the baseline body is not evidence of
		// injection (broken query, generic 500 page with a stack trace).
		baseLower := strings.ToLower(baseBody)
		for _, sqlErr := range sqlErrors {
			if strings.Contains(bodyLower, sqlErr) && !strings.Contains(baseLower, sqlErr) {
				return true
			}
		}
	case SQLCmdTimeBased:
		if duration >= v.timeThreshold() {
			return true
		}
	case SQLCmdBoolean:
		// When a verify value is present, trigger candidate evaluation for differential testing
		if payload.VerifyValue != "" {
			return true
		}
		if baseBody != "" && body != baseBody {
			return true
		}
	}
	return false
}

var defaultSQLPayloads = []sqlPayload{
	{Value: "'", Type: SQLCmdError},
	{Value: "\"", Type: SQLCmdError},
	{Value: "';--", Type: SQLCmdError},
	{Value: "' or '1'='1", Type: SQLCmdBoolean, VerifyValue: "' and '1'='2"},
	{Value: "' OR 1=1--", Type: SQLCmdBoolean, VerifyValue: "' OR 1=2--"},
	{Value: "' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)--", Type: SQLCmdTimeBased, DB: "mysql"},
	{Value: "' AND (SELECT 1 FROM pg_sleep(5))--", Type: SQLCmdTimeBased, DB: "postgres"},
}

// getCombinedSQLPayloads combines static default payloads with dynamic PolyglotGenerator payloads.
// Always-true polyglots are mapped to boolean-blind payloads paired with a false variant so
// they are judged by differential analysis instead of error markers they never emit.
// The result is deduplicated by normalized payload value and built once per scan.
func getCombinedSQLPayloads() []sqlPayload {
	payloads := append([]sqlPayload(nil), defaultSQLPayloads...)
	polyGen := generator.NewPolyglotGenerator()

	// Universal and WAF-bypass polyglots are always-true conditions; pair each with a
	// false variant for differential judging. Polyglots without a derivable false
	// condition keep their original classification.
	for _, poly := range polyGen.GenerateUniversalPolyglots() {
		if verify, ok := sqlTrueToFalseVariant(poly.Payload); ok {
			payloads = append(payloads, sqlPayload{
				Value:       poly.Payload,
				VerifyValue: verify,
				Type:        SQLCmdBoolean,
			})
			continue
		}
		payloads = append(payloads, sqlPayload{
			Value: poly.Payload,
			Type:  SQLCmdError,
		})
	}
	for _, poly := range polyGen.GenerateWAFBypassPolyglots() {
		if verify, ok := sqlTrueToFalseVariant(poly.Payload); ok {
			payloads = append(payloads, sqlPayload{
				Value:       poly.Payload,
				VerifyValue: verify,
				Type:        SQLCmdBoolean,
			})
			continue
		}
		payloads = append(payloads, sqlPayload{
			Value: poly.Payload,
			Type:  SQLCmdBoolean,
		})
	}
	for _, poly := range polyGen.GenerateTimeBasedPolyglots() {
		dbms := ""
		if len(poly.DBMS) > 0 {
			dbms = poly.DBMS[0]
		}
		payloads = append(payloads, sqlPayload{
			Value: poly.Payload,
			Type:  SQLCmdTimeBased,
			DB:    dbms,
		})
	}

	seen := make(map[string]struct{}, len(payloads))
	deduped := payloads[:0]
	for _, p := range payloads {
		key := strings.ToLower(strings.TrimSpace(p.Value))
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, p)
	}
	return deduped
}

// sqlTrueToFalseVariant derives the false condition for an always-true polyglot by
// flipping the last comparison operand (e.g. "1/**/AND/**/1=1--" → "1/**/AND/**/1=2--").
func sqlTrueToFalseVariant(payload string) (string, bool) {
	idx := strings.LastIndex(payload, "1")
	if idx < 0 {
		return "", false
	}
	return payload[:idx] + "2" + payload[idx+1:], true
}

// Execute performs the module's core tasks concurrently using discovery.
func (m *sqlInjectionTesting) Execute(ctx context.Context) ([]SQLInjectionTestingResult, error) {
	m.Mu.Lock()
	m.results = make([]SQLInjectionTestingResult, 0)
	m.probeFailures = 0
	m.Mu.Unlock()

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		return nil, fmt.Errorf("failed to parse target URL: %v", err)
	}

	// 1. Discover Input Vectors
	vectors, _, derr := m.DiscoverVectors(parsedURL, nil, "", nil)
	if derr != nil {
		return nil, derr
	}
	if len(vectors) == 0 {
		vectors = append(vectors,
			InputVector{Type: VectorQueryParam, Key: "id", Value: "1"},
			InputVector{Type: VectorQueryParam, Key: "q", Value: "test"},
			InputVector{Type: VectorQueryParam, Key: "search", Value: "test"},
			InputVector{Type: VectorQueryParam, Key: "query", Value: "test"},
			InputVector{Type: VectorQueryParam, Key: "user", Value: "admin"},
		)
	}

	payloads := getCombinedSQLPayloads()

	type sqlJob struct {
		vector    InputVector
		payload   sqlPayload
		base      string
		validator *sqlValidator
	}
	var jobs []sqlJob
	baselineFailures := 0
	for _, vector := range vectors {
		// Get base response for differential analysis. Time-based probes hold
		// timeMu, so the baseline must be measured under the same lock.
		m.timeMu.Lock()
		baseBody, baseDuration, err := m.getBaseResponse(ctx, parsedURL, vector)
		m.timeMu.Unlock()
		if err != nil {
			// Log and continue with other vectors
			log.Warnf("Warning: failed to get base response for vector %s: %v", vector.Key, err)
			baselineFailures++
			continue
		}

		validator := &sqlValidator{
			Threshold:        m.Threshold,
			BaselineDuration: baseDuration,
		}

		for _, payload := range payloads {
			jobs = append(jobs, sqlJob{vector: vector, payload: payload, base: baseBody, validator: validator})
		}
	}

	// Cancellation skips the remaining jobs; partial rows are returned as a
	// completed run (the hand-rolled pool returned nil on cancel as well).
	_ = runPool(ctx, m.MaxThreads, jobs, func(j sqlJob) {
		m.testVector(ctx, parsedURL, j.vector, j.payload, j.base, j.validator)
	})

	// Never render an all-failed scan as a clean result.
	m.Mu.Lock()
	empty := len(m.results) == 0
	probeFailures := m.probeFailures
	m.Mu.Unlock()
	if empty && probeFailures+baselineFailures > 0 {
		detail := formatEvidenceDetail(EvidenceWeak, fmt.Sprintf(
			"No SQL injection probe completed successfully: %d baseline failures, %d probe transport/read failures",
			baselineFailures, probeFailures))
		m.Mu.Lock()
		m.results = append(m.results, SQLInjectionTestingResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: detail,
		})
		m.Mu.Unlock()
	}
	return m.results, nil
}

func (m *sqlInjectionTesting) getBaseResponse(ctx context.Context, u *url.URL, vector InputVector) (string, time.Duration, error) {
	// Send request with original vector value to get a baseline
	req, err := m.buildVectorRequest(ctx, u, vector, vector.Value)
	if err != nil {
		return "", 0, err
	}

	start := time.Now()
	resp, err := m.Client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	duration := time.Since(start)
	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return "", 0, err
	}
	return string(bodyBytes), duration, nil
}

// buildVectorRequest builds the probe request through the shared base logic so
// form bodies keep their untouched original fields, path-segment keys are
// validated, and session cookies merge with (not clobber) cookie vectors.
func (m *sqlInjectionTesting) buildVectorRequest(ctx context.Context, u *url.URL, vector InputVector, value string) (*http.Request, error) {
	method := "GET"
	if vector.Type == VectorFormBody || vector.Type == VectorJSONBody {
		method = "POST"
	}
	req, err := m.BaseModule.BuildRequestWithVector(ctx, method, u, vector, value)
	if err != nil {
		return nil, err
	}
	if method == "GET" {
		// Query/header/path probes were bodyless before the base migration;
		// base attaches the captured original body to every branch, so strip
		// it to keep GET probes bodyless.
		req.Body = nil
		req.ContentLength = 0
	}
	m.BaseModule.AttachSessionCookies(req, vector)
	return req, nil
}

func (m *sqlInjectionTesting) testVector(ctx context.Context, u *url.URL, vector InputVector, payload sqlPayload, baseBody string, validator *sqlValidator) {
	// Serialize time-based probes so concurrent SLEEP/WAITFOR/pg_sleep payloads
	// cannot inflate each other's measured duration.
	if payload.Type == SQLCmdTimeBased {
		m.timeMu.Lock()
		defer m.timeMu.Unlock()
	}

	start := time.Now()
	req, err := m.buildVectorRequest(ctx, u, vector, payload.Value)
	if err != nil {
		m.recordProbeFailure()
		return
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		m.recordProbeFailure()
		return
	}
	defer resp.Body.Close()

	duration := time.Since(start)
	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		m.recordProbeFailure()
		return
	}
	body := string(bodyBytes)

	if !validator.IsVulnerable(resp, body, payload, duration, baseBody) {
		return
	}

	switch payload.Type {
	case SQLCmdBoolean:
		if payload.VerifyValue == "" {
			return // Do not flag boolean-blind as vulnerable without differential verification payload
		}
		reqVerify, err := m.buildVectorRequest(ctx, u, vector, payload.VerifyValue)
		if err != nil {
			m.recordProbeFailure()
			return
		}
		respVerify, err := m.Client.Do(reqVerify)
		if err != nil {
			m.recordProbeFailure()
			return
		}
		defer respVerify.Body.Close()
		bodyVerifyBytes, err := ReadBoundedBody(respVerify.Body, MaxResponseBodyBytes)
		if err != nil {
			m.recordProbeFailure()
			return
		}
		bodyVerify := string(bodyVerifyBytes)

		// True payload produces a different response than False payload (VerifyValue)
		if bodyVerify == body {
			return
		}
		tier := EvaluateDifferentialEvidence(body, bodyVerify, baseBody, baseBody != "")
		if tier == EvidenceConfirmed {
			detail := fmt.Sprintf("Differential analysis confirmed boolean-blind injection. DB: %s", payload.DB)
			m.RecordFullPoC(detail, GenerateCurlCommand(req, nil), body, resp.StatusCode)
			m.addResult(vector, payload, "vulnerable", detail)
		} else if tier == EvidenceStrong {
			detail := fmt.Sprintf("Boolean-blind injection suspected but baseline confirmation missing. DB: %s", payload.DB)
			m.addResult(vector, payload, "inconclusive", detail)
		}
	case SQLCmdTimeBased:
		// A single slow sample can be an unrelated transient stall: require a
		// confirming second request for the same payload to reproduce the delay.
		confirmStart := time.Now()
		reqConfirm, err := m.buildVectorRequest(ctx, u, vector, payload.Value)
		if err != nil {
			m.recordProbeFailure()
			return
		}
		respConfirm, err := m.Client.Do(reqConfirm)
		if err != nil {
			m.recordProbeFailure()
			return
		}
		defer respConfirm.Body.Close()
		if _, err := ReadBoundedBody(respConfirm.Body, MaxResponseBodyBytes); err != nil {
			m.recordProbeFailure()
			return
		}
		if time.Since(confirmStart) < validator.timeThreshold() {
			return
		}
		detail := fmt.Sprintf("SQL injection detected (delay reproduced by confirming request). Type: %s. DB: %s", payload.Type, payload.DB)
		m.RecordFullPoC(detail, GenerateCurlCommand(req, nil), body, resp.StatusCode)
		m.addResult(vector, payload, "vulnerable", detail)
	default:
		detail := fmt.Sprintf("SQL injection detected. Type: %s. DB: %s", payload.Type, payload.DB)
		m.RecordFullPoC(detail, GenerateCurlCommand(req, nil), body, resp.StatusCode)
		m.addResult(vector, payload, "vulnerable", detail)
	}
}

// recordProbeFailure counts a transport/read failure so an all-failed scan can be
// reported as inconclusive instead of a silently empty (clean-looking) result.
func (m *sqlInjectionTesting) recordProbeFailure() {
	m.Mu.Lock()
	m.probeFailures++
	m.Mu.Unlock()
}

func (m *sqlInjectionTesting) addResult(vector InputVector, payload sqlPayload, status string, detail string) {
	m.Mu.Lock()
	defer m.Mu.Unlock()
	m.results = append(m.results, SQLInjectionTestingResult{
		Target:  m.Target,
		Payload: fmt.Sprintf("%s (%s)", payload.Value, vector.Key),
		Status:  status,
		Detail:  detail,
	})
}

// Results reports the typed result of the last Execute run (ResultProvider
// contract) via the shared probe-module builder. SQLInjectionTestingResult is
// a defined struct (it carries the matched payload), so rows convert to the
// shared ProbeResult shape first.
func (m *sqlInjectionTesting) Results() (*ModuleResult, error) {
	m.Mu.Lock()
	rows := make([]ProbeResult, len(m.results))
	for i, r := range m.results {
		rows[i] = ProbeResult{Target: r.Target, Status: r.Status, Detail: r.Detail}
	}
	m.Mu.Unlock()
	res := buildProbeModuleResult(&m.BaseModule, m.Target, rows, "SQL injection testing")
	return &res, nil
}

func init() {
	RegisterModule("sql_injection_testing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting SQLInjectionTesting on: %s", target))

		tester := newSQLInjectionTesting(target)
		tester.SetThreads(PayloadInt(payload, "threads", 5))
		threshold := PayloadInt(payload, "threshold", 4)
		tester.SetThreshold(time.Duration(threshold) * time.Second)

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
