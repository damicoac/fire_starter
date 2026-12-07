package agent

import (
	"net"
	"os"
	"strings"

	"fire_starter/src/scope"
)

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
	var denyCIDRs []string
	if raw := strings.TrimSpace(os.Getenv("FIRE_STARTER_DENY_CIDRS")); raw != "" {
		denyCIDRs = strings.Split(raw, ",")
	}
	return scope.NewGuardWithDeny(allowed, denyCIDRs)
}
