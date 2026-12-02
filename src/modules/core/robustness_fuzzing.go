package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

// RobustnessFuzzingResult holds the result of the RobustnessFuzzing module execution.
type RobustnessFuzzingResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// RobustnessFuzzing merges the former replacive fuzzing and
// buffer overflow probing modules into one robustness fuzzer. Per query
// parameter (or a synthetic "input" parameter when the URL has none) it sends
// the malformed-token set from replacive fuzzing plus graded oversized
// payloads (1k/10k/50k characters) from buffer overflow probing, and judges
// every probe with one unified crash classifier: a finding requires a
// payload-specific 5xx that reproduces on retry against a healthy baseline,
// or a connection-level crash during the payload request while the baseline
// connected cleanly. Timeouts are not crashes.
type RobustnessFuzzing struct {
	BaseModule
	Target  string
	results []RobustnessFuzzingResult
}

// NewRobustnessFuzzing creates a new instance.
func NewRobustnessFuzzing(target string) *RobustnessFuzzing {
	return &RobustnessFuzzing{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

// robustnessFuzzTokens is the malformed-token set carried over from the
// former replacive fuzzing module (27 tokens).
var robustnessFuzzTokens = []string{
	"'", "\"", "''", "\"\"", ";", "--", "/*", "*/",
	"%", "_", "[]", "{}", "()", "\\", "/",
	"\x00", "\x0a", "\x0d", "\n", "\r",
	"1/0", "9999999999999999999999999999999999",
	"-1", "-2147483648", "2147483647",
	"../../../../../../../../../../etc/passwd",
	"<script>alert(1)</script>",
}

// robustnessPayloadLengths carries the graded lengths from the former
// buffer overflow probing module for length-dependent behavior checks.
var robustnessPayloadLengths = []int{1000, 10000, 50000}

// robustnessFuzzPayloads returns the full payload set: graded oversized
// payloads followed by the malformed-token set.
func robustnessFuzzPayloads() []string {
	payloads := make([]string, 0, len(robustnessFuzzTokens)+len(robustnessPayloadLengths))
	for _, l := range robustnessPayloadLengths {
		payloads = append(payloads, strings.Repeat("A", l))
	}
	return append(payloads, robustnessFuzzTokens...)
}

// robustnessIsCrash is the unified crash classifier: it reports whether a
// transport or mid-response read error looks like the target process or
// worker crashed during the request — connection reset, broken pipe,
// truncated body/EOF, or a broken transport/protocol error. Timeouts are
// deliberately excluded: they indicate slowness or overload, not a crash.
func robustnessIsCrash(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "eof") ||
		strings.Contains(msg, "protocol error") ||
		strings.Contains(msg, "transport connection broken")
}

func (m *RobustnessFuzzing) Execute(ctx context.Context) ([]RobustnessFuzzingResult, error) {
	m.Mu.Lock()
	m.results = make([]RobustnessFuzzingResult, 0)
	m.Mu.Unlock()

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		return m.results, err
	}

	// Benign baseline: without it, a transient 500 blip or a pre-broken endpoint
	// that 500s universally would be reported as payload-caused crashes, and a
	// connection-level failure could not be attributed to the payload.
	baselineReq, err := http.NewRequestWithContext(ctx, "GET", m.Target, nil)
	if err != nil {
		m.Mu.Lock()
		m.results = append(m.results, RobustnessFuzzingResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, fmt.Sprintf("Baseline request could not be built: %v", err)),
		})
		m.Mu.Unlock()
		return m.results, nil
	}
	// Carry any session cookies gathered by earlier modules so auth-gated
	// endpoints are fuzzed in their authenticated state.
	if cookies := m.GetCookies(); cookies != "" {
		baselineReq.Header.Set("Cookie", cookies)
	}
	baselineResp, err := m.Client.Do(baselineReq)
	if err != nil {
		m.Mu.Lock()
		m.results = append(m.results, RobustnessFuzzingResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, fmt.Sprintf("Baseline request failed; fuzzing results cannot be attributed: %v", err)),
		})
		m.Mu.Unlock()
		return m.results, nil
	}
	baselineStatus := baselineResp.StatusCode
	baselineResp.Body.Close()
	// A healthy baseline (2xx/3xx/4xx) makes a payload-time 5xx attributable to
	// the payload; a 5xx baseline means the endpoint is already broken.
	baselineHealthy := baselineStatus >= http.StatusOK && baselineStatus < http.StatusInternalServerError

	payloads := robustnessFuzzPayloads()
	jobs := make(chan string, len(payloads))
	for _, p := range payloads {
		jobs <- p
	}
	close(jobs)

	workers := m.MaxThreads
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for payload := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					m.testPayload(ctx, parsedURL, payload, baselineHealthy)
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
			m.Mu.Lock()
			detail := "No robustness payload triggered a payload-specific server error or connection crash."
			if !baselineHealthy {
				detail = "Baseline endpoint already returns a server error; payload-specific 5xx judging was disabled."
			}
			m.results = append(m.results, RobustnessFuzzingResult{
				Target: m.Target,
				Status: statusFromEvidence(EvidenceWeak, false),
				Detail: formatEvidenceDetail(EvidenceWeak, detail),
			})
			m.Mu.Unlock()
		}
		return m.results, nil
	case <-ctx.Done():
		<-done
		return m.results, ctx.Err()
	}
}

// testPayload probes ONE parameter per request, keeping every other parameter
// at its original value so authentication/CSRF params survive and failures
// are attributable to the single mutated parameter. When the URL has no query
// parameters, a synthetic "input" parameter carries the payload.
func (m *RobustnessFuzzing) testPayload(ctx context.Context, u *url.URL, payload string, baselineHealthy bool) {
	query := u.Query()
	if len(query) == 0 {
		query.Add("input", payload)
		testURL := *u
		testURL.RawQuery = query.Encode()
		m.probeOneParam(ctx, &testURL, payload, baselineHealthy)
		return
	}

	for key := range query {
		probeQuery := url.Values{}
		for k, v := range query {
			if k == key {
				continue
			}
			probeQuery[k] = v
		}
		probeQuery[key] = []string{payload}

		testURL := *u
		testURL.RawQuery = probeQuery.Encode()
		m.probeOneParam(ctx, &testURL, payload, baselineHealthy)
	}
}

// probeOneParam issues the payload request and judges it with the unified
// rules: connection-level crashes are confirmed immediately (the baseline
// connected cleanly), and a payload-specific 5xx counts only when it
// reproduces on retry against the healthy baseline.
func (m *RobustnessFuzzing) probeOneParam(ctx context.Context, testURL *url.URL, payload string, baselineHealthy bool) {
	req, err := http.NewRequestWithContext(ctx, "GET", testURL.String(), nil)
	if err != nil {
		return
	}
	// Carry session cookies so auth-gated endpoints are probed authenticated.
	if cookies := m.GetCookies(); cookies != "" {
		req.Header.Set("Cookie", cookies)
	}

	resp, err := m.Client.Do(req)
	if err != nil {
		if robustnessIsCrash(err) {
			m.recordCrashFinding(req, payload)
		}
		return
	}
	// Read the (bounded) body so a connection reset mid-response surfaces as
	// crash evidence instead of being silently discarded.
	_, _, readErr := ReadBoundedBodyWithTruncation(resp.Body, MaxResponseBodyBytes)
	resp.Body.Close()
	if readErr != nil && robustnessIsCrash(readErr) {
		m.recordCrashFinding(req, payload)
		return
	}

	// 5xx evidence requires a healthy baseline so a pre-broken endpoint or
	// transient blip is not reported as payload-caused; 502/504 additionally
	// indicate a killed backend worker rather than application input validation.
	switch resp.StatusCode {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout:
		if !baselineHealthy {
			return
		}
		// A single 500/502/504 can be a transient blip; re-issue the payload
		// once and require the failure to reproduce before calling it a
		// confirmed payload-caused server error.
		reproducible := false
		retryReq, retryErr := http.NewRequestWithContext(ctx, "GET", testURL.String(), nil)
		if retryErr == nil {
			if cookies := m.GetCookies(); cookies != "" {
				retryReq.Header.Set("Cookie", cookies)
			}
			retryResp, doErr := m.Client.Do(retryReq)
			if doErr == nil {
				switch retryResp.StatusCode {
				case http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout:
					reproducible = true
				}
				retryResp.Body.Close()
			} else if robustnessIsCrash(doErr) {
				// The connection died on the retry: the backend failed again
				// under the same payload, which is reproduction evidence.
				reproducible = true
			}
		}
		m.Mu.Lock()
		var detail string
		var evidence EvidenceTier
		if reproducible {
			evidence = EvidenceConfirmed
			detail = fmt.Sprintf("Robustness payload caused HTTP %d from the backend on two consecutive requests, indicating a worker crash: %s", resp.StatusCode, payload)
		} else {
			evidence = EvidenceStrong
			detail = fmt.Sprintf("Robustness payload caused a single HTTP %d from the backend (not reproduced on re-issue); reported as inconclusive: %s", resp.StatusCode, payload)
		}
		m.RecordPoC(req, nil, detail)
		m.results = append(m.results, RobustnessFuzzingResult{
			Target: m.Target,
			Status: statusFromEvidence(evidence, false),
			Detail: formatEvidenceDetail(evidence, detail),
		})
		m.Mu.Unlock()
	}
}

// recordCrashFinding reports a connection-level crash under a payload request
// as a confirmed finding: the baseline request succeeded, so the transport
// itself was healthy and the failure is attributable to the payload.
func (m *RobustnessFuzzing) recordCrashFinding(req *http.Request, payload string) {
	m.Mu.Lock()
	detail := "Robustness payload caused a connection-level crash (connection reset/truncated response/protocol error): " + payload
	m.RecordPoC(req, nil, detail)
	m.results = append(m.results, RobustnessFuzzingResult{
		Target: m.Target,
		Status: statusFromEvidence(EvidenceConfirmed, false),
		Detail: formatEvidenceDetail(EvidenceConfirmed, detail),
	})
	m.Mu.Unlock()
}

func init() {
	RegisterModule("robustness_fuzzing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting RobustnessFuzzing on: %s", target))

		tester := NewRobustnessFuzzing(target)
		tester.SetThreads(PayloadInt(payload, "threads", 5))

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
