package core

import (
	"context"
	"strings"
)


// ldapInjectionTesting executes the ldap_injection_testing security technique.
type ldapInjectionTesting struct {
	BaseModule
	results []ProbeResult
}

// newLDAPInjectionTesting creates a new instance.
func newLDAPInjectionTesting(target string) *ldapInjectionTesting {
	return &ldapInjectionTesting{
		BaseModule: newProbeBase(5, target),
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

func (m *ldapInjectionTesting) Execute(ctx context.Context) ([]ProbeResult, error) {
	rows, err := runMarkerInjectionModule(ctx, &m.BaseModule, m.Target, markerInjectionSpec{
		payloads:       ldapPayloads,
		isMarker:       func(body, _ string) bool { return containsLDAPErrorMarker(strings.ToLower(body)) },
		paramFallbacks: []string{"username", "user"},
	}, "LDAP")
	m.results = rows
	return rows, err
}

func init() {
	registerSimpleModule("ldap_injection_testing", "LDAPInjectionTesting", newLDAPInjectionTesting)
}
