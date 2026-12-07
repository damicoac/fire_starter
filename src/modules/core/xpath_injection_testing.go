package core

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type XpathInjectionTestingResult = ProbeResult

// XpathInjectionTesting executes the xpath_injection_testing security technique.
type XpathInjectionTesting struct {
	BaseModule
	Target  string
	results []XpathInjectionTestingResult
}

// NewXpathInjectionTesting creates a new instance.
func NewXpathInjectionTesting(target string) *XpathInjectionTesting {
	return &XpathInjectionTesting{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

var xpathPayloads = []string{
	"' or '1'='1",
	"\" or \"1\"=\"1",
	"'] | //user/* [ '1'='1",
}

// containsXPathErrorMarker reports whether a body carries the XPath error
// signature conjunction.
func containsXPathErrorMarker(bodyLower string) bool {
	return strings.Contains(bodyLower, "xpath") &&
		(strings.Contains(bodyLower, "syntax error") || strings.Contains(bodyLower, "invalid expression"))
}

func (m *XpathInjectionTesting) Execute(ctx context.Context) ([]XpathInjectionTestingResult, error) {
	m.results = make([]XpathInjectionTestingResult, 0)

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		return m.results, err
	}

	stats, runErr := runMarkerInjection(ctx, m.Client, m.MaxThreads, parsedURL, markerInjectionSpec{
		name:           "XPath injection testing",
		payloads:       xpathPayloads,
		isMarker:       func(body, _ string) bool { return containsXPathErrorMarker(strings.ToLower(body)) },
		paramFallbacks: []string{"q", "search"},
	})

	if !stats.BaselineOK {
		m.Mu.Lock()
		m.results = append(m.results, XpathInjectionTestingResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: "Baseline request failed (transport or read error); XPath injection could not be assessed.",
		})
		m.Mu.Unlock()
		return m.results, nil
	}

	m.Mu.Lock()
	for _, hit := range stats.Hits {
		m.RecordPoC(hit.Request, nil, "XPath Injection detected via error signature with payload: "+hit.Payload)
		m.results = append(m.results, XpathInjectionTestingResult{
			Target: m.Target,
			Status: "vulnerable",
			Detail: "XPath Injection detected via error signature with payload: " + hit.Payload,
		})
	}
	m.Mu.Unlock()

	if runErr != nil {
		return m.results, runErr
	}

	if stats.Attempted > 0 && stats.Failed >= stats.Attempted {
		m.Mu.Lock()
		m.results = append(m.results, XpathInjectionTestingResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: fmt.Sprintf("All %d probes failed (request or transport errors); XPath injection could not be assessed.", stats.Attempted),
		})
		m.Mu.Unlock()
	}
	return m.results, nil
}

func init() {
	registerSimpleModule("xpath_injection_testing", "XpathInjectionTesting", NewXpathInjectionTesting)
}
