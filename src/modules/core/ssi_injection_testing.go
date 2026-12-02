package core

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SsiInjectionTestingResult holds the result of the SsiInjectionTesting module execution.
type SsiInjectionTestingResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// SsiInjectionTesting executes the ssi_injection_testing security technique.
type SsiInjectionTesting struct {
	BaseModule
	Target  string
	results []SsiInjectionTestingResult
}

// NewSsiInjectionTesting creates a new instance.
func NewSsiInjectionTesting(target string) *SsiInjectionTesting {
	return &SsiInjectionTesting{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

var ssiPayloads = []string{
	`<!--#exec cmd="id" -->`,
	`<!--#set var="testvar" value="ssi_vuln_1337" --><!--#echo var="testvar" -->`,
}

// idRegex matches an `id` command output line. The character classes are
// bounded so prose that merely contains "uid=1000(alice) ... gid=1000(users)"
// far apart on the same line does not match.
var idRegex = regexp.MustCompile(`uid=\d+\([^)\r\n]{0,64}\)\s+gid=\d+\([^)\r\n]{0,64}\)`)

// ssiBaselineMarkerPresent reports whether a payload-free baseline body
// already carries an SSI execution marker: a page quoting `id` output or the
// canary value cannot be claimed via payload reflection.
func ssiBaselineMarkerPresent(body string) bool {
	return idRegex.MatchString(body) || strings.Contains(body, "ssi_vuln_1337")
}

// ssiMarkerPresent reports whether body proves server-side execution of the
// payload. An HTML-escaped (or otherwise encoded) echo of the marker is
// inert: escaping also transforms `testvar`, so both must be absent for the
// marker to prove server-side execution.
func ssiMarkerPresent(body, payload string) bool {
	return idRegex.MatchString(body) ||
		(strings.Contains(body, "ssi_vuln_1337") &&
			!strings.Contains(body, "testvar") &&
			!strings.Contains(body, payload))
}

func (m *SsiInjectionTesting) Execute(ctx context.Context) ([]SsiInjectionTestingResult, error) {
	m.Mu.Lock()
	m.results = make([]SsiInjectionTestingResult, 0)
	m.Mu.Unlock()

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		return m.results, err
	}

	stats, runErr := runMarkerInjection(ctx, m.Client, m.MaxThreads, parsedURL, markerInjectionSpec{
		name:                "SSI injection testing",
		payloads:            ssiPayloads,
		isMarker:            ssiMarkerPresent,
		baselineMarker:      ssiBaselineMarkerPresent,
		paramFallbacks:      []string{"page", "name"},
		httpErrorFailsProbe: true,
	})

	m.Mu.Lock()
	for _, hit := range stats.Hits {
		summary := "SSI Injection detected. Command executed successfully with payload: " + hit.Payload
		detail := formatEvidenceDetail(EvidenceConfirmed, summary)
		m.RecordPoC(hit.Request, nil, detail)
		m.results = append(m.results, SsiInjectionTestingResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceConfirmed, false),
			Detail: detail,
		})
	}
	// A failed baseline fetch means no probe ran, so by definition every probe
	// is unusable and the run cannot look clean; a completed run where every
	// probe failed gets the same summary.
	if len(m.results) == 0 && (!stats.BaselineOK || (stats.Attempted > 0 && stats.Failed >= stats.Attempted)) {
		m.results = append(m.results, SsiInjectionTestingResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, "All SSI probes failed with transport errors or HTTP error responses; target reachability could not be established."),
		})
	}
	m.Mu.Unlock()

	return m.results, runErr
}

func init() {
	RegisterModule("ssi_injection_testing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting SsiInjectionTesting on: %s", target))

		tester := NewSsiInjectionTesting(target)

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
