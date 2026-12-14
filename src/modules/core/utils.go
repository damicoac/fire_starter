package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

// defaultTransport is the shared transport every module client uses; the
// process configures it once via ConfigureTransport. SetDefaultTransport and
// getDefaultTransport exist as cross-package test seams: core and executor
// tests use them to swap the shared transport.
var defaultTransport http.RoundTripper = newDefaultTransport()

// newDefaultTransport builds the pristine package default transport. Used for
// the package var and by resetTransportForTest.
func newDefaultTransport() http.RoundTripper {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   25,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: false},
	}
}

// defaultTransportMu guards Get/Set of defaultTransport so test mock swaps do
// not race with client construction.
var defaultTransportMu sync.RWMutex

// ConfigureTransport set-once bookkeeping: the process installs its scope
// enforcement and TLS posture exactly once, before any module traffic.
var (
	transportConfigured   bool
	activeTransportConfig TransportConfig
)

// TransportConfig is the set-once configuration accepted by
// ConfigureTransport.
type TransportConfig struct {
	// InsecureSkipVerify opts the shared transport into skipping TLS
	// certificate verification (self-signed lab endpoints only).
	InsecureSkipVerify bool
	// GuardDial, when non-nil, is invoked with the RESOLVED IP literal of
	// every outgoing connection (see ConfigureTransport). It returns an
	// error to block the dial.
	GuardDial func(ctx context.Context, network, addr string) error
}

// sameTransportConfig reports whether two configurations are indistinguishable:
// same TLS posture and either both dial guards nil or the same function
// pointer.
func sameTransportConfig(a, b TransportConfig) bool {
	if a.InsecureSkipVerify != b.InsecureSkipVerify {
		return false
	}
	if (a.GuardDial == nil) != (b.GuardDial == nil) {
		return false
	}
	if a.GuardDial == nil {
		return true
	}
	return reflect.ValueOf(a.GuardDial).Pointer() == reflect.ValueOf(b.GuardDial).Pointer()
}

// ConfigureTransport installs TLS verification posture and the connect-time
// scope dial guard on the package default transport. It is set-once: the
// first call builds and swaps in the configured transport; a repeat call with
// an identical configuration is a no-op, while a differing configuration is
// refused with an error instead of silently re-wiring a shared process-global
// mid-run.
//
// The dial guard runs from net.Dialer.Control, which fires AFTER DNS
// resolution with the resolved IP:port of the actual connection. A hostname
// that re-resolves to an out-of-scope address between check-time payload
// inspection (scope.Guard.AllowPayload) and connect time is therefore still
// caught — this closes the DNS-rebinding TOCTOU.
func ConfigureTransport(cfg TransportConfig) error {
	defaultTransportMu.Lock()
	defer defaultTransportMu.Unlock()

	if transportConfigured {
		if sameTransportConfig(activeTransportConfig, cfg) {
			return nil
		}
		return fmt.Errorf("transport already configured (InsecureSkipVerify=%v, dial guard=%v); refusing to reconfigure with different settings", activeTransportConfig.InsecureSkipVerify, activeTransportConfig.GuardDial != nil)
	}

	// Build on the current default transport so settings swaps (test mocks
	// aside) are preserved; fall back to net/http's stock transport when a
	// non-*http.Transport round-tripper is installed.
	var base *http.Transport
	if tr, ok := defaultTransport.(*http.Transport); ok && tr != nil {
		base = tr.Clone()
	} else {
		base = http.DefaultTransport.(*http.Transport).Clone()
	}
	if base.TLSClientConfig == nil {
		base.TLSClientConfig = &tls.Config{}
	} else {
		base.TLSClientConfig = base.TLSClientConfig.Clone()
	}
	base.TLSClientConfig.InsecureSkipVerify = cfg.InsecureSkipVerify

	// CRITICAL: Control receives the resolved address for the actual
	// connection, so the guard decision is made on the wire-level peer, not
	// on a possibly stale check-time resolution.
	guard := cfg.GuardDial
	base.DialContext = (&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			if guard != nil {
				// The guard's contract expects the full host:port address
				// (it splits the port itself); passing the bare host here
				// failed every guarded dial with a malformed-address error.
				return guard(context.Background(), network, address)
			}
			return nil
		},
	}).DialContext

	defaultTransport = base
	activeTransportConfig = cfg
	transportConfigured = true
	return nil
}

// SetDefaultTransport atomically replaces the package default transport and
// returns a function that restores the previous transport.
func SetDefaultTransport(rt http.RoundTripper) (restore func()) {
	defaultTransportMu.Lock()
	previous := defaultTransport
	defaultTransport = rt
	defaultTransportMu.Unlock()
	return func() {
		defaultTransportMu.Lock()
		defaultTransport = previous
		defaultTransportMu.Unlock()
	}
}

// getDefaultTransport reads defaultTransport under the package lock.
func getDefaultTransport() http.RoundTripper {
	defaultTransportMu.RLock()
	defer defaultTransportMu.RUnlock()
	return defaultTransport
}

// resetTransportForTest restores the pristine package default transport and
// clears the ConfigureTransport set-once flag so each test starts from the
// unconfigured state. Same-package tests only — this is deliberately
// unexported so production code can never re-arm transport configuration.
func resetTransportForTest() {
	defaultTransportMu.Lock()
	defaultTransport = newDefaultTransport()
	activeTransportConfig = TransportConfig{}
	transportConfigured = false
	defaultTransportMu.Unlock()
}

func NewHTTPClient(timeout time.Duration) *http.Client {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	return &http.Client{
		Timeout:   timeout,
		Transport: getDefaultTransport(),
		Jar:       jar,
	}
}

// NewHTTPClientNoRedirect returns a client that returns the redirect
// response itself instead of following it, sharing the package default
// transport.
func NewHTTPClientNoRedirect(timeout time.Duration) *http.Client {
	client := NewHTTPClient(timeout)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return client
}

// EnsureHTTPPrefix ensures the target URL starts with http:// or https://.
// Targets that already parse as absolute URLs carrying a host (including
// ftp:// or uppercase HTTP://) are returned unchanged. A "://" deeper in the
// string (e.g. a query parameter like ?next=https://evil.com) does not
// suppress prefixing, and a bare host:port form such as "127.0.0.1:8080"
// still gets prefixed.
func EnsureHTTPPrefix(target string) string {
	if parsed, err := url.Parse(target); err == nil && parsed.IsAbs() && parsed.Host != "" {
		return target
	}
	return "https://" + target
}

// ExtractHostIP returns the host of target only when it is an IP literal
// (IPv4 or bracketed IPv6); every actual hostname yields "".
func ExtractHostIP(target string) string {
	host := ExtractTargetHost(target)
	if host == "" || net.ParseIP(host) == nil {
		return ""
	}
	if strings.Contains(host, ":") {
		// Re-bracket IPv6 literals so downstream payload construction yields
		// a usable host ("[::1]" instead of "::1").
		return "[" + host + "]"
	}
	return host
}

// randomHexToken generates nBytes of cryptographically random hex, returning
// fallback if crypto/rand fails.
func randomHexToken(nBytes int, fallback string) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fallback
	}
	return hex.EncodeToString(buf)
}

// ExtractTargetHost extracts the hostname from a URL or target string, supporting both domains and IP addresses.
func ExtractTargetHost(target string) string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return ""
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = EnsureHTTPPrefix(candidate)
	}

	parsed, err := url.Parse(candidate)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(parsed.Hostname())
}
