package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnsureHTTPPrefix(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"example.com", "https://example.com"},
		{"http://example.com", "http://example.com"},
		{"https://example.com", "https://example.com"},
		{"ftp://example.com", "ftp://example.com"},
		{"HTTP://example.com", "HTTP://example.com"},
		// A mid-string "://" (query parameter) must not suppress prefixing.
		{"example.com/redirect?next=https://evil.com", "https://example.com/redirect?next=https://evil.com"},
		{"http://example.com/redirect?next=https://evil.com", "http://example.com/redirect?next=https://evil.com"},
		// A bare host:port still gets prefixed (it is not an absolute URL).
		{"127.0.0.1:8080", "https://127.0.0.1:8080"},
		{"example.com:8443/admin", "https://example.com:8443/admin"},
	}

	for _, tt := range tests {
		got := EnsureHTTPPrefix(tt.input)
		if got != tt.expected {
			t.Errorf("EnsureHTTPPrefix(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestExtractHostIP(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"http://192.168.1.1:8080/test", "192.168.1.1"},
		{"https://8.8.8.8", "8.8.8.8"},
		{"example.com", ""}, // only parses IP hostnames
		{"", ""},
	}

	for _, tt := range tests {
		got := ExtractHostIP(tt.input)
		if got != tt.expected {
			t.Errorf("ExtractHostIP(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestExtractTargetHost(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"http://192.168.1.1:8080/test", "192.168.1.1"},
		{"https://8.8.8.8", "8.8.8.8"},
		{"example.com", "example.com"},
		{"https://sub.victim.com:8443/api/v1", "sub.victim.com"},
		{"", ""},
	}

	for _, tt := range tests {
		got := ExtractTargetHost(tt.input)
		if got != tt.expected {
			t.Errorf("ExtractTargetHost(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestNewHTTPClient_IndependentCookieJars(t *testing.T) {
	client1 := NewHTTPClient(5 * time.Second)
	client2 := NewHTTPClient(5 * time.Second)

	if client1.Jar == nil || client2.Jar == nil {
		t.Fatal("expected both clients to have initialized CookieJars")
	}

	if client1.Jar == client2.Jar {
		t.Error("expected clients to have separate independent CookieJars, but they share the same instance")
	}
}

// TestTransportTLSVerification exercises ConfigureTransport against a
// self-signed TLS server: verification is on by default (x509 error), and
// InsecureSkipVerify=true opts into skipping verification. The test runs
// non-parallel and resets the set-once transport state afterwards so
// parallel tests that swap mocks via SetDefaultTransport are unaffected.
func TestTransportTLSVerification(t *testing.T) {
	resetTransportForTest()
	t.Cleanup(resetTransportForTest)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	verifyClient := &http.Client{Transport: getDefaultTransport(), Timeout: 10 * time.Second}

	if _, err := verifyClient.Get(srv.URL); err == nil {
		t.Fatal("expected x509 verification error against self-signed server with default transport, got nil")
	}

	if err := ConfigureTransport(TransportConfig{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("ConfigureTransport(insecure): %v", err)
	}

	skipClient := &http.Client{Transport: getDefaultTransport(), Timeout: 10 * time.Second}
	resp, err := skipClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected success with InsecureSkipVerify=true, got: %v", err)
	}
	resp.Body.Close()

	tr, ok := getDefaultTransport().(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected configured transport to carry InsecureSkipVerify=true")
	}

	// Reset restores the pristine (verifying) transport.
	resetTransportForTest()
	tr, ok = getDefaultTransport().(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected verification restored (InsecureSkipVerify=false) after resetTransportForTest")
	}
}

// TestConfigureTransportDialGuardClosesTOCTOU pins the connect-time
// enforcement contract: a GuardDial rejecting the httptest server's IP makes
// every request through the configured transport fail with the guard error —
// the check runs on the resolved dial address, so no DNS-rebinding window
// remains.
func TestConfigureTransportDialGuardClosesTOCTOU(t *testing.T) {
	resetTransportForTest()
	t.Cleanup(resetTransportForTest)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host := srv.Listener.Addr().(*net.TCPAddr).IP.String()
	guardErr := fmt.Errorf("scope violation for %s", host)
	if err := ConfigureTransport(TransportConfig{
		GuardDial: func(ctx context.Context, network, addr string) error {
			return guardErr
		},
	}); err != nil {
		t.Fatalf("ConfigureTransport: %v", err)
	}

	client := &http.Client{Transport: getDefaultTransport(), Timeout: 10 * time.Second}
	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatal("expected dial to be blocked by the guard, got success")
	}
	if !strings.Contains(err.Error(), guardErr.Error()) {
		t.Fatalf("expected the guard error text in %q", err.Error())
	}
	if !strings.Contains(err.Error(), host) {
		t.Fatalf("expected the resolved dial address %s in %q", host, err.Error())
	}
}

// TestConfigureTransportSetOnce pins the set-once contract: a repeat call
// with the identical configuration is a no-op, while a differing
// configuration is refused with an error instead of re-wiring the shared
// transport.
func TestConfigureTransportSetOnce(t *testing.T) {
	resetTransportForTest()
	t.Cleanup(resetTransportForTest)

	if err := ConfigureTransport(TransportConfig{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("first ConfigureTransport: %v", err)
	}
	first := getDefaultTransport()

	// Identical configuration: accepted, transport untouched.
	if err := ConfigureTransport(TransportConfig{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("identical ConfigureTransport should be a no-op, got: %v", err)
	}
	if getDefaultTransport() != first {
		t.Error("identical reconfiguration must not swap the transport")
	}

	// Differing TLS posture: refused.
	if err := ConfigureTransport(TransportConfig{InsecureSkipVerify: false}); err == nil {
		t.Fatal("differing ConfigureTransport must error, got nil")
	}
	if getDefaultTransport() != first {
		t.Error("refused reconfiguration must not swap the transport")
	}

	// Guard-dial identity is judged by function pointer: same pointer is a
	// no-op, a different pointer (or dropping the guard) is refused.
	resetTransportForTest()
	guard := func(ctx context.Context, network, addr string) error { return nil }
	if err := ConfigureTransport(TransportConfig{GuardDial: guard}); err != nil {
		t.Fatalf("ConfigureTransport with guard: %v", err)
	}
	withGuard := getDefaultTransport()
	if err := ConfigureTransport(TransportConfig{GuardDial: guard}); err != nil {
		t.Fatalf("same-pointer reconfiguration should be a no-op, got: %v", err)
	}
	if getDefaultTransport() != withGuard {
		t.Error("same-pointer reconfiguration must not swap the transport")
	}
	different := func(ctx context.Context, network, addr string) error { return nil }
	if err := ConfigureTransport(TransportConfig{GuardDial: different}); err == nil {
		t.Fatal("differing guard-dial function must error, got nil")
	}
	if err := ConfigureTransport(TransportConfig{}); err == nil {
		t.Fatal("dropping the guard dial must error, got nil")
	}
	if getDefaultTransport() != withGuard {
		t.Error("refused reconfiguration must not swap the transport")
	}
}
