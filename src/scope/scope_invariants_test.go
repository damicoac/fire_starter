package scope

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// TestViolationErrorMessage pins the ViolationError text contract: callers
// render policy messages from it, so Error() must name both the offending
// value and the payload key it was found under.
func TestViolationErrorMessage(t *testing.T) {
	err := (&ViolationError{Value: "1.2.3.4", Key: "url"}).Error()
	if !strings.Contains(err, "1.2.3.4") {
		t.Errorf("ViolationError.Error() = %q, want it to name the value", err)
	}
	if !strings.Contains(err, "url") {
		t.Errorf("ViolationError.Error() = %q, want it to name the key", err)
	}
}

// TestParseCIDRsTable pins ParseCIDRs acceptance: CIDR notation and bare IP
// literals (widened to /32 resp. /128) parse; empty, padded-empty, invalid
// prefix lengths and garbage are skipped. Results preserve input order over
// the parseable entries, so len(output) always equals the number of
// parseable entries.
func TestParseCIDRsTable(t *testing.T) {
	cases := []struct {
		in   string
		want string // String() of the parsed net; only meaningful when ok
		ok   bool
	}{
		{"10.0.0.0/8", "10.0.0.0/8", true},
		{"1.2.3.4", "1.2.3.4/32", true},
		{"::1", "::1/128", true},
		{"", "", false},
		{"   ", "", false},
		{"10.0.0.1/33", "", false},
		{"not-a-cidr", "", false},
		{" 10.0.0.0/8 ", "10.0.0.0/8", true},
		{"0.0.0.0/0", "0.0.0.0/0", true},
	}
	entries := make([]string, len(cases))
	parseable := 0
	for i, tc := range cases {
		entries[i] = tc.in
		if tc.ok {
			parseable++
		}
	}
	nets := ParseCIDRs(entries)
	if len(nets) != parseable {
		t.Fatalf("ParseCIDRs returned %d nets, want %d (exactly one per parseable entry)", len(nets), parseable)
	}
	i := 0
	for _, tc := range cases {
		if !tc.ok {
			continue
		}
		if got := nets[i].String(); got != tc.want {
			t.Errorf("ParseCIDRs entry %q -> %q, want %q", tc.in, got, tc.want)
		}
		i++
	}
}

// TestAllowIPCanonicalForms pins AllowIP's canonicalization: for every
// parseable spelling in the corpus, AllowIP must give the same answer as for
// the canonical net.ParseIP form — the guard is built from exactly those
// canonical forms, so both sides must be true. Unparseable spellings
// (inet_aton-style short forms, leading zeros, IPv6 zones, garbage) fail
// closed.
func TestAllowIPCanonicalForms(t *testing.T) {
	corpus := []string{
		"0:0:0:0:0:0:0:1",      // long form of ::1
		"::ffff:127.0.0.1",     // IPv4-mapped IPv6
		"127.1",                // inet_aton-style short form: unparseable in Go
		"2001:DB8::1",          // uppercase hex
		"2001:db8:0:0:0:0:0:1", // expanded form of 2001:db8::1
		"10.0.0.1",             // plain IPv4
		"010.001.001.001",      // leading zeros rejected
		"127.000.000.1",        // leading zeros rejected
		"fe80::1%eth0",         // zones unsupported by ParseIP
		"",                     // empty
		"<script>",             // garbage
	}
	var canonical []string
	for _, s := range corpus {
		if p := net.ParseIP(s); p != nil {
			canonical = append(canonical, p.String())
		}
	}
	g := NewGuard(canonical)
	for _, s := range corpus {
		p := net.ParseIP(s)
		if p == nil {
			if g.AllowIP(s) {
				t.Errorf("AllowIP(%q) = true for unparseable input, want fail-closed false", s)
			}
			continue
		}
		if got, want := g.AllowIP(s), g.AllowIP(p.String()); got != want {
			t.Errorf("AllowIP(%q) = %v, want %v (canonical form %q)", s, got, want, p.String())
		}
	}
}

// TestAllowedIPsProperties pins the invariants of AllowedIPs over a
// deterministic seeded, shuffled, duplicated corpus: the output is sorted,
// free of duplicates, contains exactly the distinct canonical forms of the
// parseable inputs, and every entry is actually allowed by the guard.
func TestAllowedIPsProperties(t *testing.T) {
	corpus := []string{
		"127.0.0.1", "10.0.0.2", "192.0.2.9", "::1", "2001:db8::5",
		"0:0:0:0:0:0:0:1", // canonicalizes to ::1 (duplicate in canonical space)
		"  10.0.0.2  ",    // duplicate, padded
		"fe80::7", "not-an-ip", "", "127.1",
	}
	rng := rand.New(rand.NewPCG(20261229, 42))
	rng.Shuffle(len(corpus), func(i, j int) { corpus[i], corpus[j] = corpus[j], corpus[i] })

	g := NewGuard(corpus)
	got := g.AllowedIPs()

	want := map[string]bool{}
	for _, e := range corpus {
		if p := net.ParseIP(strings.TrimSpace(e)); p != nil {
			want[p.String()] = true
		}
	}

	if !sort.StringsAreSorted(got) {
		t.Errorf("AllowedIPs = %v, want sorted ascending", got)
	}
	for i := 1; i < len(got); i++ {
		if got[i] == got[i-1] {
			t.Errorf("AllowedIPs contains duplicate %q", got[i])
		}
	}
	if len(got) != len(want) {
		t.Errorf("AllowedIPs = %v (%d entries), want exactly the %d distinct canonical forms of the parseable inputs", got, len(got), len(want))
	}
	for _, x := range got {
		if !want[x] {
			t.Errorf("AllowedIPs contains unexpected entry %q (want set: %v)", x, want)
		}
		if !g.AllowIP(x) {
			t.Errorf("AllowedIPs entry %q is not allowed by its own guard", x)
		}
	}
}

// TestDenyPrecedenceProperty pins deny-over-allow precedence: 100
// deterministically generated link-local IPs, each explicitly allow-listed
// on a guard carrying the default cloud-metadata deny list, must all be
// denied; the same IPs on a deny-free guard must all be allowed (proving the
// deny list is what blocks them). The canonical metadata and link-local
// endpoints stay blocked even when explicitly allowed.
func TestDenyPrecedenceProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(169254, 7))
	for range 100 {
		ip := fmt.Sprintf("169.254.%d.%d", rng.IntN(256), rng.IntN(256))
		denied := NewGuardWithDeny([]string{ip}, DefaultCloudMetadataDenyCIDRs)
		if denied.AllowIP(ip) {
			t.Errorf("AllowIP(%s) = true with explicit allow + deny CIDR, want deny to win", ip)
		}
		und := NewGuard([]string{ip})
		if !und.AllowIP(ip) {
			t.Errorf("control: AllowIP(%s) = false without deny list, want allowed", ip)
		}
	}
	g := NewGuardWithDeny([]string{"169.254.169.254", "fe80::1"}, DefaultCloudMetadataDenyCIDRs)
	if g.AllowIP("169.254.169.254") {
		t.Error("cloud metadata endpoint allowed despite deny list")
	}
	if g.AllowIP("fe80::1") {
		t.Error("link-local address allowed despite deny list")
	}
}

// TestGuardFailClosedEdges pins the fail-closed edges of Guard: a nil Guard
// allows nothing anywhere, empty payloads and non-string scalars under
// target-bearing keys pass (the connect-time dial guard is the backstop for
// those), and malformed or unresolvable host expressions are rejected rather
// than allowed.
func TestGuardFailClosedEdges(t *testing.T) {
	var nilGuard *Guard
	if nilGuard.AllowIP("127.0.0.1") {
		t.Error("nil Guard AllowIP must fail closed")
	}
	if nilGuard.AllowHost("localhost") {
		t.Error("nil Guard AllowHost must fail closed")
	}
	if err := nilGuard.AllowPayload(nil); err != nil {
		t.Errorf("nil Guard AllowPayload(nil) = %v, want nil (no target-bearing value to check)", err)
	}
	var viol *ViolationError
	err := nilGuard.AllowPayload(map[string]any{"host": "1.2.3.4"})
	if !errors.As(err, &viol) {
		t.Fatalf("nil Guard AllowPayload(target) = %v, want *ViolationError", err)
	}
	if viol.Key != "host" || viol.Value != "1.2.3.4" {
		t.Errorf("violation = {%s %s}, want {host 1.2.3.4}", viol.Key, viol.Value)
	}
	if got := nilGuard.AllowedIPs(); got != nil {
		t.Errorf("nil Guard AllowedIPs = %v, want nil", got)
	}
	if nilGuard.DialGuard() != nil {
		t.Error("nil Guard DialGuard must return nil (no enforcement)")
	}

	g := NewGuard([]string{"127.0.0.1"})
	if err := g.AllowPayload(map[string]any{}); err != nil {
		t.Errorf("AllowPayload(empty) = %v, want nil", err)
	}
	// Non-string scalars under target-bearing keys are skipped by the check
	// walk (documented behavior; the dial guard is the backstop).
	if err := g.AllowPayload(map[string]any{"ip": 123}); err != nil {
		t.Errorf(`AllowPayload({"ip":123}) = %v, want nil (non-string scalar skipped)`, err)
	}
	if err := g.AllowPayload(map[string]any{"ip": nil}); err != nil {
		t.Errorf(`AllowPayload({"ip":nil}) = %v, want nil (nil scalar skipped)`, err)
	}
	// All comma parts empty passes; the dial guard backstops actual egress.
	if err := g.AllowPayload(map[string]any{"domain": ",,,"}); err != nil {
		t.Errorf(`AllowPayload({"domain":",,,"}) = %v, want nil (all parts empty)`, err)
	}

	if g.AllowHost("127.0.0.1:8080") {
		t.Error("AllowHost(bare host:port) must fail closed")
	}
	if g.AllowHost("http://u:p@198.51.100.7.invalid/") {
		t.Error("AllowHost(URL with userinfo on unresolvable host) must fail closed")
	}
	if g.AllowHost("ftp://198.51.100.7.invalid/") {
		t.Error("AllowHost(ftp URL on unresolvable host) must fail closed")
	}
	if g.AllowHost(`http://[::1"`) {
		t.Error("AllowHost(malformed bracketed URL) must fail closed")
	}

	nested := map[string]any{"targets": []any{[]any{"1.2.3.4.invalid"}}}
	err = g.AllowPayload(nested)
	if !errors.As(err, &viol) {
		t.Fatalf("AllowPayload(deeply nested targets) = %v, want *ViolationError", err)
	}
	if viol.Key != "targets" {
		t.Errorf("nested violation key = %q, want %q", viol.Key, "targets")
	}
}

// TestIsLoopbackHostTrailingDot pins FQDN root-dot normalization: a
// trailing dot is the DNS-qualified spelling of the same name, so
// "localhost.", "LOCALHOST.", "127.0.0.1.", "::1.", and "foo.localhost."
// must behave exactly like their bare forms. Names that merely share a
// string prefix with loopback (127.evil.com) stay out, root dot or not.
// The empty string keeps its documented "" (unspecified bind target)
// semantics.
func TestIsLoopbackHostTrailingDot(t *testing.T) {
	for _, in := range []string{
		"localhost.", "LOCALHOST.", "127.0.0.1.", "::1.", "foo.localhost.",
		// Bare forms keep working (regression guards for the trim).
		"localhost", "LocalHost", "foo.localhost", "127.0.0.1", "[::1]", "::1",
		"  localhost  ", // surrounding space still normalized
		"",              // documented "" (unspecified bind target) semantics
	} {
		if !IsLoopbackHost(in) {
			t.Errorf("IsLoopbackHost(%q) = false, want true", in)
		}
	}
	for _, in := range []string{
		"127.evil.com.", "127.evil.com", "10.0.0.1.", "198.51.100.7", "example.invalid",
	} {
		if IsLoopbackHost(in) {
			t.Errorf("IsLoopbackHost(%q) = true, want false", in)
		}
	}
}

// TestValidateCIDRs pins the partition contract: trimmed entries, empty
// entries skipped (trailing comma stays benign), acceptance identical to
// ParseCIDRs (net.ParseCIDR or net.ParseIP), invalid entries surfaced in
// order — never silently dropped, because a dropped deny range widens egress.
func TestValidateCIDRs(t *testing.T) {
	valid, invalid := ValidateCIDRs([]string{
		"169.254.169.254/32", // canonical CIDR
		"  10.0.0.0/8  ",     // surrounding space trimmed in the result
		"192.168.1.5",        // bare IPv4 accepted like ParseCIDRs
		"::1",                // bare IPv6 accepted
		"fd00:ec2::254/128",
		"",                   // empty skipped
		"   ",                // whitespace-only skipped
		"169.254.169.254/33", // invalid prefix length
		"not-a-cidr",
		"010.001.001.001", // octal-looking spelling rejected by net.ParseIP
	})
	wantValid := []string{"169.254.169.254/32", "10.0.0.0/8", "192.168.1.5", "::1", "fd00:ec2::254/128"}
	wantInvalid := []string{"169.254.169.254/33", "not-a-cidr", "010.001.001.001"}
	if !reflect.DeepEqual(valid, wantValid) {
		t.Errorf("valid = %v, want %v", valid, wantValid)
	}
	if !reflect.DeepEqual(invalid, wantInvalid) {
		t.Errorf("invalid = %v, want %v", invalid, wantInvalid)
	}

	// Trailing comma: the empty tail entry is skipped, the real one valid.
	valid, invalid = ValidateCIDRs([]string{"10.0.0.0/8", "", ""})
	if !reflect.DeepEqual(valid, []string{"10.0.0.0/8"}) || invalid != nil {
		t.Errorf("trailing comma: valid = %v, invalid = %v, want [10.0.0.0/8] / nil", valid, invalid)
	}

	// Empty and nil inputs partition to nothing.
	if valid, invalid = ValidateCIDRs(nil); valid != nil || invalid != nil {
		t.Errorf("nil input = (%v, %v), want (nil, nil)", valid, invalid)
	}
	if valid, invalid = ValidateCIDRs([]string{"", "  "}); valid != nil || invalid != nil {
		t.Errorf("blank input = (%v, %v), want (nil, nil)", valid, invalid)
	}

	// Cross-check: every entry ValidateCIDRs calls valid is accepted by
	// ParseCIDRs, and nothing else is.
	entries := []string{"169.254.169.254/32", "10.0.0.0/8", "192.168.1.5", "::1", "bogus", "1.2.3.4/33"}
	valid, _ = ValidateCIDRs(entries)
	if got := ParseCIDRs(entries); len(got) != len(valid) {
		t.Errorf("ParseCIDRs accepted %d entries, ValidateCIDRs valid %d — acceptance rules diverge", len(got), len(valid))
	}
}

// TestResolveIPsUnspecified pins ResolveIPs handling of unspecified and
// bracketed literals: unspecified addresses (0.0.0.0, ::) are not routable
// targets and yield nil (directly and via URL), while loopback literals come
// back as their canonical single-element form. Bracketed IPv6 host notation
// is unwrapped.
func TestResolveIPsUnspecified(t *testing.T) {
	for _, in := range []string{"0.0.0.0", "::", "http://0.0.0.0/"} {
		if got := ResolveIPs(in); got != nil {
			t.Errorf("ResolveIPs(%q) = %v, want nil for the unspecified address", in, got)
		}
	}
	if got := ResolveIPs("127.0.0.1"); !reflect.DeepEqual(got, []string{"127.0.0.1"}) {
		t.Errorf("ResolveIPs(127.0.0.1) = %v, want [127.0.0.1]", got)
	}
	if got := ResolveIPs("[::1]"); !reflect.DeepEqual(got, []string{"::1"}) {
		t.Errorf("ResolveIPs([::1]) = %v, want [::1] (brackets unwrapped)", got)
	}
}
