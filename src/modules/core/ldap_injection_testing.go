package core

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// LDAPInjectionTestingResult holds the result of the LDAPInjectionTesting module execution.
type LDAPInjectionTestingResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// LDAPInjectionTesting executes the ldap_injection_testing security technique.
type LDAPInjectionTesting struct {
	BaseModule
	Target  string
	results []LDAPInjectionTestingResult
}

// NewLDAPInjectionTesting creates a new instance.
func NewLDAPInjectionTesting(target string) *LDAPInjectionTesting {
	return &LDAPInjectionTesting{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

var ldapPayloads = []string{
	"*",
	"*()|&'",
	")(|(uid=*))",
	"*)(uid=*))(|(uid=*",
}

// containsLDAPErrorMarker reports whether a body carries the LDAP error
// signature conjunction.
func containsLDAPErrorMarker(bodyLower string) bool {
	return strings.Contains(bodyLower, "ldap") &&
		(strings.Contains(bodyLower, "invalid dn syntax") || strings.Contains(bodyLower, "filter error"))
}

func (m *LDAPInjectionTesting) Execute(ctx context.Context) ([]LDAPInjectionTestingResult, error) {
	m.results = make([]LDAPInjectionTestingResult, 0)

	parsedURL, err := url.Parse(m.Target)
	if err != nil {
		return m.results, err
	}

	stats, runErr := runMarkerInjection(ctx, m.Client, m.MaxThreads, parsedURL, markerInjectionSpec{
		name:           "LDAP injection testing",
		payloads:       ldapPayloads,
		isMarker:       func(body, _ string) bool { return containsLDAPErrorMarker(strings.ToLower(body)) },
		paramFallbacks: []string{"username", "user"},
	})

	if !stats.BaselineOK {
		m.Mu.Lock()
		m.results = append(m.results, LDAPInjectionTestingResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: "Baseline request failed (transport or read error); LDAP injection could not be assessed.",
		})
		m.Mu.Unlock()
		return m.results, nil
	}

	m.Mu.Lock()
	for _, hit := range stats.Hits {
		m.RecordPoC(hit.Request, nil, "LDAP Injection detected via error signature with payload: "+hit.Payload)
		m.results = append(m.results, LDAPInjectionTestingResult{
			Target: m.Target,
			Status: "vulnerable",
			Detail: "LDAP Injection detected via error signature with payload: " + hit.Payload,
		})
	}
	m.Mu.Unlock()

	if runErr != nil {
		return m.results, runErr
	}

	if stats.Attempted > 0 && stats.Failed >= stats.Attempted {
		m.Mu.Lock()
		m.results = append(m.results, LDAPInjectionTestingResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: fmt.Sprintf("All %d probes failed (request or transport errors); LDAP injection could not be assessed.", stats.Attempted),
		})
		m.Mu.Unlock()
	}
	return m.results, nil
}

func init() {
	RegisterModule("ldap_injection_testing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting LDAPInjectionTesting on: %s", target))

		tester := NewLDAPInjectionTesting(target)

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
