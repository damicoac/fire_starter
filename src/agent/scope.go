package agent

import (
	"fmt"
	"net"
	"strings"

	"fire_starter/src/scope"
)

// ExtractIPsFromTarget resolves a target string (bare IP, hostname, or URL) to
// the IP addresses it refers to, erroring when nothing resolves. It delegates
// to scope.ResolveIPs so every scope consumer applies identical resolution
// and deny-on-unresolvable rules.
func ExtractIPsFromTarget(target string) ([]string, error) {
	ips := scope.ResolveIPs(target)
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses could be resolved for target %q", target)
	}
	return ips, nil
}

// LoopbackScopeGuard returns the deny-by-default scope guard: only targets
// resolving exclusively to loopback addresses (127.0.0.0/8, ::1) are in
// scope. It is the fallback for the MCP server when no engagement config is
// available: with no declared scope, nothing outside the operator's own
// machine may be attacked.
func LoopbackScopeGuard() *scope.Guard {
	return scope.NewLoopbackGuard()
}

// ConfigScopeGuard derives the engagement scope from the config: the allowed
// set is the canonicalized cfg.IPWhitelist entries (IP literals directly,
// hostnames resolved via scope.ResolveIPs; unresolvable entries contribute
// nothing) plus every IP cfg.Target resolves to.
func ConfigScopeGuard(cfg Config) *scope.Guard {
	allowed := make([]string, 0, len(cfg.IPWhitelist)+1)
	for _, entry := range cfg.IPWhitelist {
		trimmed := strings.TrimSpace(entry)
		if parsed := net.ParseIP(trimmed); parsed != nil {
			allowed = append(allowed, parsed.String())
			continue
		}
		// Whitelist entries may be hostnames; resolve them the same way
		// buildAllowlist seeds the run-mode allowlist. Unresolvable entries
		// simply contribute nothing.
		allowed = append(allowed, scope.ResolveIPs(trimmed)...)
	}
	allowed = append(allowed, scope.ResolveIPs(cfg.Target)...)
	return scope.NewGuard(allowed)
}

// LoopbackScopeAllow returns a scope predicate backed by LoopbackScopeGuard.
// Kept for existing callers; prefer the Guard form.
func LoopbackScopeAllow() func(target string) bool {
	return LoopbackScopeGuard().AllowHost
}

// ConfigScopeAllow returns a scope predicate backed by ConfigScopeGuard. A
// target is in scope only when every address it resolves to belongs to the
// allowed set; targets that cannot be resolved at all are rejected (fail
// closed), which also blocks DNS-rebinding style escapes where only some
// resolved addresses are authorized.
func ConfigScopeAllow(cfg Config) func(target string) bool {
	return ConfigScopeGuard(cfg).AllowHost
}
