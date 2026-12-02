package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// TestTLSConfigurationAuditSelfSignedServer audits httptest.NewTLSServer
// (self-signed certificate valid for 127.0.0.1 and example.com): the
// unknown-authority finding must fire, the expired and hostname-mismatch
// findings must NOT (the certificate is current and covers 127.0.0.1), and
// the accepted-version probes must produce informational negotiated-
// parameter rows.
func TestTLSConfigurationAuditSelfSignedServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatalf("splitting listener address: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parsing listener port: %v", err)
	}

	module := NewTLSConfigurationAudit("https://127.0.0.1:"+portStr, []int{port})
	rows, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}

	var haveSelfSigned, haveExpired, haveHostMismatch, haveCipherRow, haveTLS1 bool
	for _, row := range rows {
		switch row.Check {
		case "certificate_self_signed":
			haveSelfSigned = true
			if row.Status != "vulnerable" {
				t.Errorf("self-signed row status = %q, want vulnerable", row.Status)
			}
		case "certificate_expired":
			haveExpired = true
		case "certificate_hostname_mismatch":
			haveHostMismatch = true
		case "negotiated_parameters":
			if row.Status == "informational" && strings.Contains(row.Detail, "TLS1.2") {
				haveCipherRow = true
			}
		case "tls1.0_accepted", "tls1.1_accepted":
			haveTLS1 = true
		}
	}

	if !haveSelfSigned {
		t.Fatalf("expected a self-signed/unknown-authority finding, got rows: %+v", rows)
	}
	if haveExpired {
		t.Error("unexpected expired-certificate finding for a current certificate")
	}
	if haveHostMismatch {
		t.Error("unexpected hostname-mismatch finding: the httptest certificate covers 127.0.0.1")
	}
	if haveTLS1 {
		t.Error("unexpected TLS1.0/1.1 finding: the httptest server rejects legacy versions")
	}
	if !haveCipherRow {
		t.Error("expected at least one informational negotiated-parameter row for TLS1.2")
	}

	if len(module.GetPoCs()) == 0 {
		t.Error("expected handshake PoC records for the self-signed finding")
	}
	for _, poc := range module.GetPoCs() {
		if !strings.Contains(poc.Request, "tls.DialWithDialer") {
			t.Errorf("PoC request %q should describe the TLS dial, not HTTP", poc.Request)
		}
	}
}

// TestTLSConfigurationAuditUnreachableEndpoint: a closed port must yield a
// single inconclusive row, no error and no crash.
func TestTLSConfigurationAuditUnreachableEndpoint(t *testing.T) {
	module := NewTLSConfigurationAudit("https://127.0.0.1:1", []int{1})
	rows, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected exactly one row for an unreachable endpoint, got: %+v", rows)
	}
	if rows[0].Check != "endpoint" || rows[0].Status != "inconclusive" {
		t.Fatalf("expected inconclusive endpoint row, got %+v", rows[0])
	}
}

// TestParseTLSPortList covers the payload shapes the ports key accepts.
func TestParseTLSPortList(t *testing.T) {
	cases := []struct {
		name string
		raw  any
		want []int
	}{
		{"nil defaults", nil, []int{443}},
		{"comma string", "8443,9443", []int{8443, 9443}},
		{"mixed any list", []any{float64(8443), "9443", int(9444), "bogus", 70000, 0}, []int{8443, 9443, 9444}},
		{"string list", []string{"8443", "70000"}, []int{8443}},
		{"all invalid", []any{"bogus", 0}, []int{443}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseTLSPortList(tc.raw)
			if len(got) != len(tc.want) {
				t.Fatalf("parseTLSPortList(%v) = %v, want %v", tc.raw, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("parseTLSPortList(%v) = %v, want %v", tc.raw, got, tc.want)
				}
			}
		})
	}
}

// TestTLSConfigurationAuditFactory exercises the registered factory with a
// payload: the listener address as url and the port as a JSON-shaped []any.
func TestTLSConfigurationAuditFactory(t *testing.T) {
	factory, ok := GetModuleFactory("tls_configuration_audit")
	if !ok {
		t.Fatal("tls_configuration_audit is not registered")
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	portStr := strings.TrimPrefix(srv.URL, "https://127.0.0.1:")
	port, _ := strconv.Atoi(portStr)
	executable, err := factory(map[string]any{
		"url":   srv.URL,
		"ports": []any{float64(port)},
	}, func(string) {})
	if err != nil {
		t.Fatalf("factory returned error: %v", err)
	}
	rows, err := executable.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}

	found := false
	for _, row := range rows.([]TLSConfigurationAuditResult) {
		if row.Check == "certificate_self_signed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected self-signed finding through the factory, got %+v", rows)
	}
}
