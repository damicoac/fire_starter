package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type HttpParameterPollutionHppResult = ProbeResult

// HttpParameterPollutionHpp executes the http_parameter_pollution_hpp security technique.
type HttpParameterPollutionHpp struct {
	BaseModule
	Target  string
	results []HttpParameterPollutionHppResult
	// Count of probes that failed on transport/build/body-read errors.
	probeErrs []string
}

// hppPollutedValue is the benign marker appended for the polluted probe.
const hppPollutedValue = "polluted_value_12345"

// NewHttpParameterPollutionHpp creates a new instance.
func NewHttpParameterPollutionHpp(target string) *HttpParameterPollutionHpp {
	return &HttpParameterPollutionHpp{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

func (m *HttpParameterPollutionHpp) Execute(ctx context.Context) ([]HttpParameterPollutionHppResult, error) {
	m.Mu.Lock()
	m.results = make([]HttpParameterPollutionHppResult, 0)
	m.probeErrs = nil
	m.Mu.Unlock()

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		return m.results, err
	}

	// For HPP, we need to find parameters. If none exist, we guess some.
	query := parsedURL.Query()
	if len(query) == 0 {
		query.Add("user", "1")
		query.Add("id", "1")
	}

	params := make([]string, 0, len(query))
	for key := range query {
		params = append(params, key)
	}

	// The baseline GET is identical for every parameter: fetch it once and
	// share the status across the per-parameter probes (mirrors the
	// marker-injection baseline handling). When it fails, no probes run —
	// the differential judgment is impossible — and the all-probes-failed
	// summary below keeps its shape.
	rawBaseline := query.Encode()
	baselineStatus, _, baselineErr := m.hppFetch(ctx, parsedURL, rawBaseline)
	if baselineErr != nil {
		recordProbeError(&m.Mu, &m.probeErrs, baselineErr.Error())
	} else if err := runPool(ctx, m.MaxThreads, params, func(param string) {
		m.testParameter(ctx, parsedURL, query, param, baselineStatus)
	}); err != nil {
		return m.results, err
	}

	m.Mu.Lock()
	if len(m.results) == 0 && len(m.probeErrs) > 0 {
		m.results = append(m.results, HttpParameterPollutionHppResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, fmt.Sprintf("All probes failed; first error: %s", m.probeErrs[0])),
		})
	}
	m.Mu.Unlock()
	return m.results, nil
}

// hppFetch executes a GET with the given query and returns status/body.
// It runs on the shared session-aware GetBody helper; failures surface as
// errors so the caller's probe-error accounting and the all-probes-failed
// summary keep their shape.
func (m *HttpParameterPollutionHpp) hppFetch(ctx context.Context, u *url.URL, rawQuery string) (int, string, error) {
	testURL := *u
	testURL.RawQuery = rawQuery

	status, body, ok := m.GetBody(ctx, testURL.String())
	if !ok {
		return 0, "", fmt.Errorf("HPP probe request failed (transport or read error)")
	}
	return status, string(body), nil
}

func (m *HttpParameterPollutionHpp) testParameter(ctx context.Context, u *url.URL, originalQuery url.Values, paramToPollute string, baselineStatus int) {
	// Control: the target parameter alone set to a benign value; other params
	// kept. Distinguishes "server chokes on garbage input" from true HPP.
	qControl := url.Values{}
	for k, v := range originalQuery {
		qControl[k] = v
	}
	if len(originalQuery[paramToPollute]) > 0 {
		qControl[paramToPollute] = []string{hppPollutedValue}
	} else {
		qControl.Del(paramToPollute)
		qControl.Add(paramToPollute, hppPollutedValue)
	}
	rawControl := qControl.Encode()

	// Polluted pair: the original value plus our payload for the target
	// parameter, all other parameters preserved.
	qPolluted := url.Values{}
	for k, v := range originalQuery {
		qPolluted[k] = v
	}
	originalVal := originalQuery.Get(paramToPollute)
	if len(originalQuery[paramToPollute]) > 0 {
		qPolluted[paramToPollute] = []string{originalVal, hppPollutedValue}
	} else {
		qPolluted.Del(paramToPollute)
		qPolluted.Add(paramToPollute, hppPollutedValue)
	}
	rawPolluted := qPolluted.Encode()

	controlStatus, controlBody, err := m.hppFetch(ctx, u, rawControl)
	if err != nil {
		recordProbeError(&m.Mu, &m.probeErrs, err.Error())
		return
	}
	pollutedStatus, pollutedBody, err := m.hppFetch(ctx, u, rawPolluted)
	if err != nil {
		recordProbeError(&m.Mu, &m.probeErrs, err.Error())
		return
	}

	// Any 500 on its own is NOT proof of HPP: int-typed params 500 on garbage
	// input and some endpoints 500 on everything. A 500 is only meaningful when
	// the polluted pair behaves differently from the baseline AND the control.
	// Otherwise judge by the concatenated-value differential.
	vulnerable := false
	if pollutedStatus == http.StatusInternalServerError &&
		baselineStatus != http.StatusInternalServerError &&
		controlStatus != http.StatusInternalServerError {
		// Polluted pair specifically breaks the request while the same payload
		// alone does not: a duplicate-parameter parsing difference. A single
		// 500 can be transient; require the differential to reproduce on one
		// re-issue before flagging.
		reStatus, _, reErr := m.hppFetch(ctx, u, rawPolluted)
		if reErr == nil && reStatus == http.StatusInternalServerError {
			vulnerable = true
		}
	} else if pollutedStatus == baselineStatus && pollutedStatus == controlStatus {
		// Same status: look for server-side concatenation of both values in the
		// response body (ASP.NET style), in either order, where the control
		// response does not contain the pair.
		if hppConcatenationEvidence(pollutedBody, originalVal, hppPollutedValue) &&
			!hppConcatenationEvidence(controlBody, originalVal, hppPollutedValue) {
			vulnerable = true
		}
	}

	if vulnerable {
		detail := "HTTP Parameter Pollution detected on parameter: " + paramToPollute
		req, _ := http.NewRequestWithContext(ctx, "GET", (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawQuery: rawPolluted}).String(), nil)
		m.Mu.Lock()
		m.RecordPoC(req, nil, detail)
		m.results = append(m.results, HttpParameterPollutionHppResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceConfirmed, false),
			Detail: formatEvidenceDetail(EvidenceConfirmed, detail),
		})
		m.Mu.Unlock()
	}
}

// hppConcatenationEvidence reports whether the body contains both values
// joined (original+polluted or polluted+original) with a separator.
func hppConcatenationEvidence(body, originalVal, pollutedVal string) bool {
	if originalVal == "" || pollutedVal == "" {
		return false
	}
	// Compare against the baseline body so dynamic pages do not produce
	// coincidental matches; body here is the polluted-response body.
	for _, sep := range []string{",", ";", " ", "|", ""} {
		if strings.Contains(body, originalVal+sep+pollutedVal) ||
			strings.Contains(body, pollutedVal+sep+originalVal) {
			return true
		}
	}
	return false
}

func init() {
	RegisterModule("http_parameter_pollution_hpp", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting HttpParameterPollutionHpp on: %s", target))

		tester := NewHttpParameterPollutionHpp(target)
		tester.SetThreads(PayloadInt(payload, "threads", 5))

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
