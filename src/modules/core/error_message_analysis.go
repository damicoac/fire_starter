package core

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
)

// errorMessageAnalysis executes the error_message_analysis security technique.
type errorMessageAnalysis struct {
	BaseModule
	results []ProbeResult
}

// newErrorMessageAnalysis creates a new instance of errorMessageAnalysis.
func newErrorMessageAnalysis(target string) *errorMessageAnalysis {
	return &errorMessageAnalysis{
		BaseModule: newProbeBase(5, target),
	}
}

var errorSignatures = map[string]string{
	"Tomcat Error":     "Apache Tomcat/",
	"Django Error":     "Django Version:",
	"Flask Error":      "werkzeug.exceptions",
	"Rails Error":      "Ruby on Rails application could not be started",
	"PHP Error":        "Fatal error</b>:",
	"ASP.NET Error":    "Server Error in '/' Application.",
	"Express Error":    "SyntaxError: Unexpected",
	"Spring Error":     "Whitelabel Error Page",
	"ColdFusion Error": "ColdFusion.sql.exception",
}

func (m *errorMessageAnalysis) Execute(ctx context.Context) ([]ProbeResult, error) {
	m.Mu.Lock()
	m.results = make([]ProbeResult, 0)
	m.Mu.Unlock()

	// Baseline fetch: signatures already present on the normal page are not
	// attributable to the error probes.
	baselineStatus, baselineBodyBytes, baselineOK := m.GetBody(ctx, m.Target)
	baselineBody := string(baselineBodyBytes)
	if !baselineOK {
		m.Mu.Lock()
		m.results = append(m.results, ProbeResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, "Baseline request failed (transport or read error)"),
		})
		m.Mu.Unlock()
		return m.results, nil
	}

	// Create bad payloads to append to path
	payloads := []string{
		"'", "%00", "/%2e%2e%2f", "/.git/config", "/invalid-url-12345",
	}

	var wg sync.WaitGroup
	jobs := make(chan string, len(payloads))

	for _, p := range payloads {
		jobs <- p
	}
	close(jobs)

	var probeFailures int
	var failuresMu sync.Mutex
	seenSignatures := make(map[string]bool) // per-run dedupe, guarded by m.Mu

	for range m.MaxThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for payload := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					targetURL := strings.TrimRight(m.Target, "/") + payload
					// Request-build failures (e.g. malformed payloads like
					// %00 that fail URL parsing) are skipped; only transport
					// failures count toward the inconclusive summary.
					if _, parseErr := url.Parse(targetURL); parseErr != nil {
						continue
					}
					status, bodyBytes, ok := m.GetBody(ctx, targetURL)
					if !ok {
						// Build/send/read failure: count it so an all-failed run
						// renders inconclusive instead of clean.
						failuresMu.Lock()
						probeFailures++
						failuresMu.Unlock()
						continue
					}
					bodyStr := string(bodyBytes)

					m.Mu.Lock()
					for sigName, sigText := range errorSignatures {
						if !strings.Contains(bodyStr, sigText) {
							continue
						}
						if seenSignatures[sigName] {
							continue
						}
						// Gate: the signature must surface on an error status
						// (and the baseline must not already be an error
						// page), or on a 2xx page that differs from the
						// baseline without already containing the signature.
						eligible := status >= 400 && baselineStatus < 400
						if !eligible && status >= 200 && status < 300 {
							eligible = normalizedCompactLower(bodyStr) != normalizedCompactLower(baselineBody) && !strings.Contains(baselineBody, sigText)
						}
						if !eligible {
							continue
						}
						seenSignatures[sigName] = true
						detail := fmt.Sprintf("Leaked %s on %s (HTTP %d)", sigName, targetURL, status)
						m.results = append(m.results, ProbeResult{
							Target: m.Target,
							Status: statusFromEvidence(EvidenceConfirmed, false),
							Detail: formatEvidenceDetail(EvidenceConfirmed, detail),
						})
					}
					m.Mu.Unlock()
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
		if probeFailures > 0 {
			m.Mu.Lock()
			noteInconclusiveRow(&m.results, m.Target, fmt.Sprintf("%d of %d error-message probes failed with transport errors; target reachability could not be fully established.",
				probeFailures, len(payloads)))
			m.Mu.Unlock()
		}
		return m.results, nil
	case <-ctx.Done():
		<-done
		return m.results, ctx.Err()
	}
}

func init() {
	registerSimpleModule("error_message_analysis", "ErrorMessageAnalysis", newErrorMessageAnalysis)
}
