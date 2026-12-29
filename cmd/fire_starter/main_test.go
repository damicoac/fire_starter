package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBindHostFromAddr(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8765": "127.0.0.1",
		"0.0.0.0:8765":   "0.0.0.0",
		":8765":          "0.0.0.0",
		"[::1]:8765":     "::1",
		"localhost:9000": "localhost",
	}
	for in, want := range cases {
		if got := bindHostFromAddr(in); got != want {
			t.Errorf("bindHostFromAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveServeAddrEnvPrecedence(t *testing.T) {
	t.Setenv("FIRE_STARTER_ADDR", "")
	t.Setenv("PORT", "")
	if got := resolveServeAddr(); got != "127.0.0.1:8765" {
		t.Fatalf("default addr = %q, want 127.0.0.1:8765", got)
	}

	t.Setenv("PORT", "9090")
	if got := resolveServeAddr(); got != "0.0.0.0:9090" {
		t.Fatalf("PORT addr = %q, want 0.0.0.0:9090", got)
	}

	t.Setenv("FIRE_STARTER_ADDR", "0.0.0.0:7777")
	if got := resolveServeAddr(); got != "0.0.0.0:7777" {
		t.Fatalf("FIRE_STARTER_ADDR = %q, want 0.0.0.0:7777", got)
	}
}

func TestResolveReportsDirDefault(t *testing.T) {
	t.Setenv("FIRE_STARTER_REPORTS_DIR", "")
	if got := resolveReportsDir(); got != "" {
		t.Errorf("default reportsDir = %q, want empty (stateless)", got)
	}
	t.Setenv("FIRE_STARTER_REPORTS_DIR", "/data/reports")
	if got := resolveReportsDir(); got != "/data/reports" {
		t.Errorf("env reportsDir = %q, want /data/reports", got)
	}
}

// TestValidateDenyCIDREntries pins the startup gate around the
// operator-supplied deny list: unset/blank/"none" and every parseable
// spelling (bare IPs, CIDRs, surrounding space, trailing comma) are
// error-free; any unparseable entry is rejected naming the env var, because
// a dropped deny range silently widens egress. The invalid path must never
// be exercised through resolveDenyCIDRsEnv — it fatal-exits the process.
func TestValidateDenyCIDREntries(t *testing.T) {
	for _, ok := range []string{
		"", "   ", "none", "NONE", "None",
		"10.0.0.0/8",
		"169.254.169.254",
		"169.254.169.254/32,10.0.0.0/8,fe80::/10",
		" 169.254.169.254/32 , 10.0.0.0/8 , ", // inner space + trailing comma
	} {
		if err := validateDenyCIDREntries(ok); err != nil {
			t.Errorf("validateDenyCIDREntries(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []struct{ raw, quoted string }{
		{"169.254.169.254/33", "[169.254.169.254/33]"}, // invalid prefix length
		{"10.0.0.0/8,oops", "[oops]"},                  // one bad entry poisons the list
		{"bogus/entry", "[bogus/entry]"},               // slash with no CIDR structure
		{"010.001.001.001", "[010.001.001.001]"},       // octal-looking spelling
		{"169.254.169.254/32,,x", "[x]"},               // bad tail entry
	} {
		err := validateDenyCIDREntries(bad.raw)
		if err == nil {
			t.Errorf("validateDenyCIDREntries(%q) = nil, want error", bad.raw)
			continue
		}
		if !strings.Contains(err.Error(), "FIRE_STARTER_DENY_CIDRS") {
			t.Errorf("validateDenyCIDREntries(%q) error must name FIRE_STARTER_DENY_CIDRS, got %q", bad.raw, err)
		}
		if !strings.Contains(err.Error(), bad.quoted) {
			t.Errorf("validateDenyCIDREntries(%q) error must quote the invalid entry as %s, got %q", bad.raw, bad.quoted, err)
		}
	}
}

func TestResolveDenyCIDRsEnv(t *testing.T) {
	t.Setenv("FIRE_STARTER_DENY_CIDRS", "")
	if got := resolveDenyCIDRsEnv("127.0.0.1"); got != "" {
		t.Errorf("loopback deny CIDRs = %q, want empty", got)
	}
	if got := resolveDenyCIDRsEnv("0.0.0.0"); !strings.Contains(got, "169.254.169.254/32") {
		t.Errorf("non-loopback deny CIDRs = %q, want metadata CIDR", got)
	}
	t.Setenv("FIRE_STARTER_DENY_CIDRS", "10.0.0.0/8")
	if got := resolveDenyCIDRsEnv("0.0.0.0"); got != "10.0.0.0/8" {
		t.Errorf("override deny CIDRs = %q, want 10.0.0.0/8", got)
	}
}

// silenceStderrSwallow redirects os.Stderr into an in-memory pipe so helpers
// that report failures on stderr (runHealthcheck) do not pollute test output.
func silenceStderrSwallow(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	old := os.Stderr
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = old
		w.Close()
		r.Close()
	})
}

// TestParseEnvBool pins the exact truthy set: after lowercasing and trimming,
// parseEnvBool accepts only "1", "true", "yes", "on". Everything else —
// including "0", "false", unset/empty, and garbage — is false. (Set-to-empty
// via t.Setenv is behaviorally identical to unset for this helper: both make
// os.Getenv return "" and land in the switch default.)
func TestParseEnvBool(t *testing.T) {
	const key = "FIRE_STARTER_TEST_PARSE_ENV_BOOL"
	for _, v := range []string{"1", "true", "TRUE", "yes", "YES", "on", "ON", " true ", "\tOn\n"} {
		t.Setenv(key, v)
		if !parseEnvBool(key) {
			t.Errorf("parseEnvBool with %s=%q = false, want true", key, v)
		}
	}
	for _, v := range []string{"", "0", "false", "FALSE", "no", "off", "garbage", "true1", "1x", " enable ", "yes=true", "00"} {
		t.Setenv(key, v)
		if parseEnvBool(key) {
			t.Errorf("parseEnvBool with %s=%q = true, want false", key, v)
		}
	}
}

// TestResolveOOBHost pins the precedence: a non-blank cfg host wins (trimmed),
// a whitespace-only cfg host falls through to FIRE_STARTER_OOB_HOST (trimmed),
// and both blank yield "". Host[:port], bare-host, and IPv6 forms pass through
// verbatim (no parsing at this layer).
func TestResolveOOBHost(t *testing.T) {
	t.Setenv("FIRE_STARTER_OOB_HOST", "")
	if got := resolveOOBHost(""); got != "" {
		t.Errorf("resolveOOBHost(\"\") with env unset = %q, want empty", got)
	}

	t.Setenv("FIRE_STARTER_OOB_HOST", "  oob.invalid:8443  ")
	for _, cfg := range []string{"", "   ", "\t\n"} {
		if got := resolveOOBHost(cfg); got != "oob.invalid:8443" {
			t.Errorf("resolveOOBHost(%q) with env set = %q, want oob.invalid:8443", cfg, got)
		}
	}
	if got := resolveOOBHost("oob2.invalid:9000"); got != "oob2.invalid:9000" {
		t.Errorf("cfg host = %q, want cfg to win over env", got)
	}
	if got := resolveOOBHost("  cfg.invalid:1  "); got != "cfg.invalid:1" {
		t.Errorf("cfg host = %q, want trimmed cfg host", got)
	}
	for in, want := range map[string]string{
		"[::1]:8443":   "[::1]:8443",
		"oob.invalid":  "oob.invalid",
		"oob.invalid/": "oob.invalid/",
	} {
		if got := resolveOOBHost(in); got != want {
			t.Errorf("resolveOOBHost(%q) = %q, want %q (pass-through)", in, got, want)
		}
	}
}

// TestResolveOOBAddr pins the env fallback: the -oob-addr flag is never set in
// the test binary (flagSet returns false), so the value comes solely from
// FIRE_STARTER_OOB_ADDR, trimmed. Bare host:port, IPv6 bracket forms, and
// whitespace-only (→ empty) are pass-through.
func TestResolveOOBAddr(t *testing.T) {
	t.Setenv("FIRE_STARTER_OOB_ADDR", "")
	if got := resolveOOBAddr(); got != "" {
		t.Errorf("resolveOOBAddr with env unset = %q, want empty", got)
	}
	for _, v := range []string{
		"127.0.0.1:9443",
		"oob.invalid:9443",
		"  [::1]:9443  ",
		"[2001:db8::1]:9443",
		"oob.invalid",
	} {
		t.Setenv("FIRE_STARTER_OOB_ADDR", v)
		want := strings.TrimSpace(v)
		if got := resolveOOBAddr(); got != want {
			t.Errorf("resolveOOBAddr with env %q = %q, want %q", v, got, want)
		}
	}
	t.Setenv("FIRE_STARTER_OOB_ADDR", "   ")
	if got := resolveOOBAddr(); got != "" {
		t.Errorf("resolveOOBAddr with whitespace-only env = %q, want empty", got)
	}
}

// TestResolveMaxScans pins the clamping: only a trimmed env value that parses
// as an integer > 0 is used; invalid, zero, negative, fractional, overflow,
// and empty values all fall back to the -max-scans flag default (2). The
// flag itself is never set in the test binary, so the default branch is live.
func TestResolveMaxScans(t *testing.T) {
	t.Setenv("FIRE_STARTER_MAX_SCANS", "")
	if got := resolveMaxScans(); got != 2 {
		t.Errorf("resolveMaxScans with env unset = %d, want flag default 2", got)
	}
	for _, v := range []string{"3", " 4 ", "1"} {
		t.Setenv("FIRE_STARTER_MAX_SCANS", v)
		want, _ := strconv.Atoi(strings.TrimSpace(v))
		if got := resolveMaxScans(); got != want {
			t.Errorf("resolveMaxScans with env %q = %d, want %d", v, got, want)
		}
	}
	for _, v := range []string{"0", "-1", "-10", "abc", "", "   ", "2.5", "99999999999999999999", "+0"} {
		t.Setenv("FIRE_STARTER_MAX_SCANS", v)
		if got := resolveMaxScans(); got != 2 {
			t.Errorf("resolveMaxScans with env %q = %d, want flag default 2", v, got)
		}
	}
}

// TestRunHealthcheck pins the exit-code contract (runHealthcheck returns an
// int, not an error): 0 only when the hardcoded http://127.0.0.1:<serve
// port>/healthz GET answers 200; 1 on non-200; 1 and prompt return when the
// port is closed (connection refused — the 3s client timeout is the ceiling,
// and the watchdog below fails the test if that ceiling is ever exceeded).
func TestRunHealthcheck(t *testing.T) {
	silenceStderrSwallow(t)

	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("healthcheck probed %q, want /healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()
	t.Setenv("FIRE_STARTER_ADDR", strings.TrimPrefix(healthy.URL, "http://"))
	if code := runHealthcheck(); code != 0 {
		t.Errorf("runHealthcheck against 200 server = %d, want 0", code)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer unhealthy.Close()
	t.Setenv("FIRE_STARTER_ADDR", strings.TrimPrefix(unhealthy.URL, "http://"))
	if code := runHealthcheck(); code != 1 {
		t.Errorf("runHealthcheck against 500 server = %d, want 1", code)
	}

	// Closed port: grab an ephemeral port and release it before probing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("closing listener: %v", err)
	}
	t.Setenv("FIRE_STARTER_ADDR", closedAddr)
	type outcome struct{ code int }
	done := make(chan outcome, 1)
	go func() { done <- outcome{runHealthcheck()} }()
	select {
	case res := <-done:
		if res.code != 1 {
			t.Errorf("runHealthcheck against closed port %s = %d, want 1", closedAddr, res.code)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("runHealthcheck did not return within 6s against closed port %s (client timeout is 3s)", closedAddr)
	}
}
