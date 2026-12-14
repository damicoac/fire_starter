package core

import (
	"context"
	"strings"
)


// xpathInjectionTesting executes the xpath_injection_testing security technique.
type xpathInjectionTesting struct {
	BaseModule
	results []ProbeResult
}

// newXpathInjectionTesting creates a new instance.
func newXpathInjectionTesting(target string) *xpathInjectionTesting {
	return &xpathInjectionTesting{
		BaseModule: newProbeBase(5, target),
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

func (m *xpathInjectionTesting) Execute(ctx context.Context) ([]ProbeResult, error) {
	rows, err := runMarkerInjectionModule(ctx, &m.BaseModule, m.Target, markerInjectionSpec{
		payloads:       xpathPayloads,
		isMarker:       func(body, _ string) bool { return containsXPathErrorMarker(strings.ToLower(body)) },
		paramFallbacks: []string{"q", "search"},
	}, "XPath")
	m.results = rows
	return rows, err
}

func init() {
	registerSimpleModule("xpath_injection_testing", "XpathInjectionTesting", newXpathInjectionTesting)
}
