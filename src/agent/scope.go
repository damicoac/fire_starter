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

// canonicalWhitelistIPs canonicalizes cfg.IPWhitelist entries the way every
// consumer must treat them: IP literals to their canonical string form,
// hostnames resolved via scope.ResolveIPs. Unresolvable entries contribute
// nothing. ConfigScopeGuard and buildAllowlist share it so the scope guard
// and the run-mode allowlist can never disagree on what the whitelist covers.
func canonicalWhitelistIPs(entries []string) []string {
	ips := make([]string, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if parsed := net.ParseIP(trimmed); parsed != nil {
			ips = append(ips, parsed.String())
			continue
		}
		ips = append(ips, scope.ResolveIPs(trimmed)...)
	}
	return ips
}

// ConfigScopeGuard derives the engagement scope from the config: the allowed
// set is canonicalWhitelistIPs(cfg.IPWhitelist) plus every IP cfg.Target
// resolves to.
func ConfigScopeGuard(cfg Config) *scope.Guard {
	allowed := append(canonicalWhitelistIPs(cfg.IPWhitelist), scope.ResolveIPs(cfg.Target)...)
	var denyCIDRs []string
	if raw := strings.TrimSpace(os.Getenv("FIRE_STARTER_DENY_CIDRS")); raw != "" {
		if strings.EqualFold(raw, "none") {
			denyCIDRs = nil // explicit opt-out, matching resolveDenyCIDRsEnv
		} else {
			denyCIDRs = strings.Split(raw, ",")
		}
	}
	return scope.NewGuardWithDeny(allowed, denyCIDRs)
}
