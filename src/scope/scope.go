// Package scope implements the engagement-scope guard shared by the agent
// orchestration loop and the MCP server: one guard type, two entry points.
// A Guard is deny-by-default — every address a target-bearing payload value
// resolves to must belong to the allowed set, and hostnames that resolve to
// nothing fail closed.
//
// Check-time enforcement (AllowPayload) happens before a module runs;
// connect-time enforcement (DialGuard, wired into an http.Transport via
// modules/core.ConfigureTransport) re-checks the actual dialed IP after DNS
// resolution, closing the DNS-rebinding TOCTOU where a hostname re-resolves
// to an out-of-scope address between check and connect.
package scope

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// TargetBearingKeys lists the payload keys whose string values address a
// network host. Guards check the value under every one of these keys —
// including keys nested inside maps and slices — so a bypass like
// {"url": <in-scope>, "targets": [<out-of-scope>]} cannot slip through.
var TargetBearingKeys = map[string]bool{
	"url":          true,
	"ip":           true,
	"target":       true,
	"targets":      true,
	"host":         true,
	"hostname":     true,
	"base_url":     true,
	"domain":       true,
	"redirect_url": true,
	"callback_url": true,
	"oob_host":     true,
}

// ViolationError names the out-of-scope value and the payload key it was
// found under, so callers can render precise policy messages.
type ViolationError struct {
	Key   string
	Value string
}

func (e *ViolationError) Error() string {
	return fmt.Sprintf("target-bearing value %q under key %q is outside the engagement scope", e.Value, e.Key)
}

// DefaultCloudMetadataDenyCIDRs lists cloud instance metadata and link-local
// ranges blocked by default on non-loopback deployments to prevent SSRF
// into cloud host metadata services.
var DefaultCloudMetadataDenyCIDRs = []string{
	"169.254.169.254/32",
	"169.254.0.0/16",
	"fd00:ec2::254/128",
	"fe80::/10",
}

// Guard is an immutable allow-set of IP addresses with an optional deny-list
// of CIDRs that always take precedence over the allow-set. Construct one with
// NewGuard, NewGuardWithDeny, or NewLoopbackGuard; all methods are safe for
// concurrent use.
type Guard struct {
	allowedIPs   map[string]bool // canonical net.ParseIP(...).String() forms
	denyNets     []*net.IPNet
	loopbackOnly bool
}

// ParseCIDRs parses a slice of CIDR strings (or bare IP literals, converted to
// /32 or /128) into *net.IPNet values, skipping invalid or empty entries.
func ParseCIDRs(entries []string) []*net.IPNet {
	var nets []*net.IPNet
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(s); err == nil {
			nets = append(nets, ipNet)
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
				bits = 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return nets
}

// ValidateCIDRs partitions a candidate deny-CIDR list into valid and invalid
// entries. Entries are trimmed; empty entries are skipped (so a trailing
// comma stays benign); an entry is valid iff net.ParseCIDR or net.ParseIP
// accepts it — the same acceptance rule ParseCIDRs applies. The partition is
// returned instead of silently dropping bad entries because the two list
// kinds fail in opposite directions: a typo in an allow-list narrows scope
// (safe), while a typo in a deny-list widens it (unsafe). Pure function, no
// globals.
func ValidateCIDRs(entries []string) (valid, invalid []string) {
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(s); err == nil {
			valid = append(valid, s)
			continue
		}
		if net.ParseIP(s) != nil {
			valid = append(valid, s)
			continue
		}
		invalid = append(invalid, s)
	}
	return valid, invalid
}

// NewGuard builds a guard whose allow-set is the canonical forms of the
// given IP strings. Unparseable entries are skipped — they contribute
// nothing and cannot widen the scope.
func NewGuard(allowedIPs []string) *Guard {
	return NewGuardWithDeny(allowedIPs, nil)
}

// NewGuardWithDeny builds a guard with both an allow-set and CIDR deny-list.
// Denied ranges are rejected even if explicitly listed in allowedIPs.
func NewGuardWithDeny(allowedIPs []string, denyCIDRs []string) *Guard {
	g := &Guard{
		allowedIPs: make(map[string]bool, len(allowedIPs)),
		denyNets:   ParseCIDRs(denyCIDRs),
	}
	for _, entry := range allowedIPs {
		if parsed := net.ParseIP(strings.TrimSpace(entry)); parsed != nil {
			g.allowedIPs[parsed.String()] = true
		}
	}
	return g
}

// NewLoopbackGuard builds the deny-by-default fallback used when no
// engagement config declares a scope: only loopback addresses
// (127.0.0.0/8, ::1) are in scope, so an unconfigured guard can never
// enable attacks against remote hosts.
func NewLoopbackGuard() *Guard {
	return &Guard{loopbackOnly: true}
}

// AllowIP reports whether the IP literal is in scope. Unparseable input is
// never allowed; a nil Guard allows nothing; denied CIDRs always lose.
func (g *Guard) AllowIP(ip string) bool {
	if g == nil {
		return false
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	for _, dn := range g.denyNets {
		if dn.Contains(parsed) {
			return false
		}
	}
	if g.loopbackOnly {
		return parsed.IsLoopback()
	}
	return g.allowedIPs[parsed.String()]
}

// AllowHost reports whether host is in scope. URLs are reduced to their
// hostname, IP literals are compared directly, and hostnames must resolve
// via net.LookupIP with EVERY resolved address in scope — a host resolving
// to nothing, or to any out-of-scope address, is rejected (fail closed,
// which also blocks partial DNS-rebinding escapes).
func (g *Guard) AllowHost(host string) bool {
	if g == nil {
		return false
	}
	ips := ResolveIPs(host)
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !g.AllowIP(ip) {
			return false
		}
	}
	return true
}

// AllowPayload walks the payload recursively and returns a *ViolationError
// for the first target-bearing value outside the scope. Values under
// TargetBearingKeys are checked whether they are bare strings (comma-split
// so "a.com,b.com" yields two checks), slices of strings, or nested inside
// further maps/slices. Nested containers are recursed regardless of their
// key; a payload with no target-bearing value passes (connect-time dial
// enforcement covers the actual network egress).
func (g *Guard) AllowPayload(payload map[string]any) error {
	return g.checkValue(payload, "")
}

func (g *Guard) checkValue(value any, key string) error {
	switch v := value.(type) {
	case map[string]any:
		for k, child := range v {
			if err := g.checkValue(child, k); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := g.checkValue(child, key); err != nil {
				return err
			}
		}
	case string:
		if !TargetBearingKeys[key] {
			return nil
		}
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !g.AllowHost(part) {
				return &ViolationError{Key: key, Value: part}
			}
		}
	}
	return nil
}

// AllowedIPs returns the sorted canonical allow-set for policy messages. A
// loopback-only guard reports its CIDR forms; a nil Guard reports nothing.
func (g *Guard) AllowedIPs() []string {
	if g == nil {
		return nil
	}
	if g.loopbackOnly {
		return []string{"127.0.0.0/8", "::1"}
	}
	ips := make([]string, 0, len(g.allowedIPs))
	for ip := range g.allowedIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips
}

// DialGuard returns a net.Dialer.Control-shaped guard function suitable for
// core.ConfigureTransport's GuardDial: it splits "host:port" and rejects the
// connection when the host (the resolved IP literal at dial time) is out of
// scope. A nil Guard yields nil — no dial enforcement.
func (g *Guard) DialGuard() func(ctx context.Context, network, addr string) error {
	if g == nil {
		return nil
	}
	return func(ctx context.Context, network, addr string) error {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("dial guard: malformed address %q: %w", addr, err)
		}
		if !g.AllowIP(host) {
			return fmt.Errorf("dial guard: %s connection to %q is outside the engagement scope (allowed IPs: %s)", network, host, strings.Join(g.AllowedIPs(), ", "))
		}
		return nil
	}
}

// IsLoopbackHost reports whether host is a loopback name or address: ""
// (unspecified bind target), "localhost" case-insensitively (including
// dot-suffixed forms and FQDN trailing-dot spellings like "localhost."),
// "::1", or any loopback IP literal (127.0.0.0/8
// included). Bracketed IPv6 ("[::1]") and surrounding space are normalized.
// Hostnames that merely start with "127." (e.g. "127.evil.com") are NOT
// loopback: the grant feeds user-controlled hostnames (the CORS
// sibling-origin gate), so only parseable literals count.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	host = strings.Trim(host, "[]")
	host = strings.ToLower(host)
	host = strings.TrimSuffix(host, ".") // FQDN root dot spells the same name
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ResolveIPs resolves a target string (URL, IP literal, or hostname) to its
// routable IP addresses, excluding unspecified addresses (0.0.0.0, ::) and
// duplicates. URLs are reduced to their hostname first; unresolvable input
// yields nil.
func ResolveIPs(target string) []string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return nil
	}
	parsed := trimmed
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil {
			parsed = u.Hostname()
		}
	}
	if ip := net.ParseIP(parsed); ip != nil {
		if ip.String() == "0.0.0.0" || ip.String() == "::" {
			return nil
		}
		return []string{ip.String()}
	}
	// Bracketed IPv6 literals ("[::1]") are host notation, not
	// ParseIP-parseable; unwrap them before falling through to DNS.
	if unwrapped := strings.TrimSuffix(strings.TrimPrefix(parsed, "["), "]"); unwrapped != parsed {
		if ip := net.ParseIP(unwrapped); ip != nil {
			if ip.String() == "0.0.0.0" || ip.String() == "::" {
				return nil
			}
			return []string{ip.String()}
		}
	}
	ips, err := net.LookupIP(parsed)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	result := make([]string, 0, len(ips))
	for _, ip := range ips {
		s := ip.String()
		if s == "0.0.0.0" || s == "::" {
			continue
		}
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}
