package scope

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

// inScopeGuard builds a guard that only allows the IP the httptest server is
// listening on (IP-literal targets; no DNS involved).
func inScopeGuard(t *testing.T, srv *httptest.Server) *Guard {
	t.Helper()
	host := srv.Listener.Addr().(*net.TCPAddr).IP.String()
	return NewGuard([]string{host})
}

// TestAllowPayloadRejectsForeignTargets pins the cross-target bypass shape:
// an in-scope url paired with an out-of-scope targets list must return a
// *ViolationError naming the offending key.
func TestAllowPayloadRejectsForeignTargets(t *testing.T) {
	srv := httptest.NewServer(nil)
	defer srv.Close()
	g := inScopeGuard(t, srv)
	inScope := srv.Listener.Addr().String()

	err := g.AllowPayload(map[string]any{
		"url":     "http://" + inScope + "/",
		"targets": []any{"http://198.51.100.7/login"},
	})
	var viol *ViolationError
	if !errors.As(err, &viol) {
		t.Fatalf("AllowPayload = %v, want *ViolationError", err)
	}
	if viol.Key != "targets" {
		t.Errorf("ViolationError.Key = %q, want %q", viol.Key, "targets")
	}
	if viol.Value != "http://198.51.100.7/login" {
		t.Errorf("ViolationError.Value = %q, want the out-of-scope target", viol.Value)
	}
}

// TestAllowPayloadInScopePasses: a payload addressing only the in-scope host
// through several target-bearing keys passes.
func TestAllowPayloadInScopePasses(t *testing.T) {
	srv := httptest.NewServer(nil)
	defer srv.Close()
	g := inScopeGuard(t, srv)
	inScopeIP := srv.Listener.Addr().(*net.TCPAddr).IP.String()

	err := g.AllowPayload(map[string]any{
		"url":       srv.URL + "/login",
		"target":    inScopeIP,
		"base_url":  srv.URL + "/",
		"unrelated": "not-a-host", // non-target-bearing key, unchecked
		"nested": map[string]any{
			"host": "http://" + inScopeIP + ":8080/",
			"list": []any{"deep", map[string]any{"ip": inScopeIP}},
		},
	})
	if err != nil {
		t.Fatalf("AllowPayload(in-scope payload) = %v, want nil", err)
	}
}

// TestAllowPayloadCommaSeparatedString: a bare comma-separated string under a
// target-bearing key is split, and any out-of-scope part violates.
func TestAllowPayloadCommaSeparatedString(t *testing.T) {
	srv := httptest.NewServer(nil)
	defer srv.Close()
	g := inScopeGuard(t, srv)

	err := g.AllowPayload(map[string]any{
		"domain": "127.0.0.1,198.51.100.9",
	})
	var viol *ViolationError
	if !errors.As(err, &viol) {
		t.Fatalf("AllowPayload = %v, want *ViolationError for comma-separated value", err)
	}
	if viol.Key != "domain" || viol.Value != "198.51.100.9" {
		t.Errorf("ViolationError = %+v, want key=domain value=198.51.100.9", viol)
	}

	if err := g.AllowPayload(map[string]any{"domain": "127.0.0.1, ,"}); err != nil {
		t.Fatalf("in-scope comma string with empties = %v, want nil", err)
	}
}

// TestAllowHostUnresolvableFailsClosed: a hostname that resolves to nothing
// is rejected, never allowed.
func TestAllowHostUnresolvableFailsClosed(t *testing.T) {
	g := NewGuard([]string{"127.0.0.1"})
	if g.AllowHost("definitely-not-a-real-host.invalid") {
		t.Fatal("unresolvable hostname allowed by guard, want fail-closed rejection")
	}
	if g.AllowHost("") {
		t.Fatal("empty host allowed by guard, want rejection")
	}
	if g.AllowHost("   ") {
		t.Fatal("blank host allowed by guard, want rejection")
	}
}

// TestLoopbackGuard pins the deny-by-default fallback: loopback targets in
// their common spellings pass, public IPs do not.
func TestLoopbackGuard(t *testing.T) {
	g := NewLoopbackGuard()
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]", "http://127.0.0.1:8080/", "http://localhost:59999/", "127.0.0.5"} {
		if !g.AllowHost(host) {
			t.Errorf("loopback guard rejected in-scope loopback host %q", host)
		}
	}
	for _, host := range []string{"198.51.100.7", "http://198.51.100.7/", "example.com"} {
		if g.AllowHost(host) {
			t.Errorf("loopback guard allowed out-of-scope host %q", host)
		}
	}
	if !g.AllowIP("127.0.0.1") || !g.AllowIP("::1") {
		t.Error("loopback guard must accept 127.0.0.1 and ::1 via AllowIP")
	}
	if g.AllowIP("10.0.0.1") || g.AllowIP("not-an-ip") {
		t.Error("loopback guard must reject public IPs and non-IP strings via AllowIP")
	}
	if got := g.AllowedIPs(); len(got) != 2 || got[0] != "127.0.0.0/8" || got[1] != "::1" {
		t.Errorf("loopback AllowedIPs = %v, want [127.0.0.0/8 ::1]", got)
	}
}

// TestDialGuard pins connect-time enforcement: the DialGuard rejects a
// non-allowed IP literal and allows an in-set one.
func TestDialGuard(t *testing.T) {
	srv := httptest.NewServer(nil)
	defer srv.Close()
	allowed := srv.Listener.Addr().(*net.TCPAddr).IP.String()
	g := NewGuard([]string{allowed})
	dg := g.DialGuard()
	if dg == nil {
		t.Fatal("DialGuard on a real guard returned nil")
	}

	if err := dg(context.Background(), "tcp", net.JoinHostPort(allowed, "80")); err != nil {
		t.Errorf("DialGuard rejected allowed IP %s: %v", allowed, err)
	}
	err := dg(context.Background(), "tcp", "198.51.100.7:443")
	if err == nil {
		t.Fatal("DialGuard allowed a foreign IP literal, want error")
	}
	if !strings.Contains(err.Error(), allowed) || !strings.Contains(err.Error(), "outside the engagement scope") {
		t.Errorf("dial guard error %q should name the scope violation and the allowed set", err.Error())
	}
	if portErr := dg(context.Background(), "tcp", "no-port"); portErr == nil {
		t.Error("DialGuard accepted a malformed address, want error")
	}

	var nilGuard *Guard
	if nilGuard.DialGuard() != nil {
		t.Error("DialGuard on nil Guard must return nil (no enforcement)")
	}
	if nilGuard.AllowIP("127.0.0.1") || nilGuard.AllowHost("localhost") {
		t.Error("nil Guard must fail closed")
	}
}

// TestNewGuardSkipsUnparseable: unparseable allowlist entries contribute
// nothing instead of poisoning the set.
func TestNewGuardSkipsUnparseable(t *testing.T) {
	g := NewGuard([]string{"127.0.0.1", "not-an-ip", "::1", ""})
	if !g.AllowIP("::1") || g.AllowIP("not-an-ip") {
		t.Errorf("unexpected allow set: %v", g.AllowedIPs())
	}
	if got := g.AllowedIPs(); len(got) != 2 {
		t.Errorf("AllowedIPs = %v, want only the two parseable entries", got)
	}
}

// TestIsLoopbackHost pins the union loopback classifier shared by the server
// bind/CORS policy and the OOB broker check.
func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"":                   true,
		"localhost":          true,
		"LocalHost":          true,
		"foo.localhost":      true,
		"127.5.4.3":          true,
		"[::1]":              true,
		"::1":                true,
		"127.evil.com":       false,
		"127.0.0.1.evil.com": false,
		"example.com":        false,
		"10.0.0.1":           false,
	}
	for in, want := range cases {
		if got := IsLoopbackHost(in); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestGuardDenyCIDRsOverrideAllowlist(t *testing.T) {
	g := NewGuardWithDeny(
		[]string{"169.254.169.254", "203.0.113.10", "fe80::1"},
		DefaultCloudMetadataDenyCIDRs,
	)
	if g.AllowIP("169.254.169.254") {
		t.Fatal("expected cloud metadata IPv4 to be blocked even when in allowlist")
	}
	if g.AllowIP("fe80::1") {
		t.Fatal("expected link-local IPv6 to be blocked even when in allowlist")
	}
	if !g.AllowIP("203.0.113.10") {
		t.Fatal("expected authorized public IP to remain allowed")
	}
}
