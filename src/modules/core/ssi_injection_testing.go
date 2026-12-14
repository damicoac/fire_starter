package core

import (
	"context"
	"net/url"
	"regexp"
	"strings"
)


// ssiInjectionTesting executes the ssi_injection_testing security technique.
type ssiInjectionTesting struct {
	BaseModule
	results []ProbeResult
}

// newSsiInjectionTesting creates a new instance.
func newSsiInjectionTesting(target string) *ssiInjectionTesting {
	return &ssiInjectionTesting{
		BaseModule: newProbeBase(5, target),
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

// Execute keeps its own merged baseline/all-failed branch (one weak row for
// either failure shape, distinct detail wording): adopting
// runMarkerInjectionModule's split rows would change observable output.
func (m *ssiInjectionTesting) Execute(ctx context.Context) ([]ProbeResult, error) {
	m.Mu.Lock()
	m.results = make([]ProbeResult, 0)
	m.Mu.Unlock()

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		return m.results, err
	}

	stats, runErr := runMarkerInjection(ctx, m.Client, m.MaxThreads, parsedURL, markerInjectionSpec{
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
		m.results = append(m.results, ProbeResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceConfirmed, false),
			Detail: detail,
		})
	}
	// A failed baseline fetch means no probe ran, so by definition every probe
	// is unusable and the run cannot look clean; a completed run where every
	// probe failed gets the same summary.
	if len(m.results) == 0 && (!stats.BaselineOK || (stats.Attempted > 0 && stats.Failed >= stats.Attempted)) {
		m.results = append(m.results, ProbeResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, "All SSI probes failed with transport errors or HTTP error responses; target reachability could not be established."),
		})
	}
	m.Mu.Unlock()

	return m.results, runErr
}

func init() {
	registerSimpleModule("ssi_injection_testing", "SsiInjectionTesting", newSsiInjectionTesting)
}
