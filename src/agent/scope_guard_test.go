package agent

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"charm.land/fantasy"

	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"fire_starter/src/scope"

	"github.com/charmbracelet/log"
)

// scopeGuardTestEnv builds an env whose scope guard allows only the given
// fixture IPs, plus a minimal executor/kg so an in-scope payload can run
// through to a (failing, unknown-technique) module call without panicking.
func scopeGuardTestEnv(t *testing.T, cfg Config) *agentEnv {
	t.Helper()
	executor, err := executor.New([]executor.Decision{
		{Identifier: "decision_scope_fixture", Technique: "unknown_technique", UseCase: "testing"},
	})
	if err != nil {
		t.Fatalf("NewRealExecutor: %v", err)
	}
	env := &agentEnv{
		cfg:           cfg,
		kg:            matrix.NewKnowledgeGraph(),
		executor:      executor,
		initialTarget: cfg.Target,
		allowlist:     make(map[string]bool),
		globalIters:   new(int),
		payloadHashes: make(map[string]bool),
	}
	env.scopeGuard = ConfigScopeGuard(cfg)
	t.Cleanup(env.kg.Close)
	return env
}

// TestDispatchTechniqueToolScopeGuardRejectsForeignTargets pins the
// always-on scope enforcement: an env built from a config targeting an IP
// literal rejects a cross_target_credential_testing-shaped payload whose
// targets list carries a foreign host, and passes in-scope payloads.
func TestDispatchTechniqueToolScopeGuardRejectsForeignTargets(t *testing.T) {
	cfg := Config{Target: "127.0.0.1"}
	env := scopeGuardTestEnv(t, cfg)

	// Foreign target inside the targets list: blocked by scope policy.
	res := dispatchTechniqueTool(context.Background(), env, fantasy.ToolCallContent{
		ToolName: "decision_scope_fixture",
		Input:    `{"targets":["http://198.51.100.7/login"]}`,
	}, false, cfg.Target)
	if !strings.Contains(res, "TOOL_ERROR: blocked by scope policy") {
		t.Fatalf("foreign targets payload = %q, want scope-policy rejection", res)
	}
	if !strings.Contains(res, `under key "targets"`) || !strings.Contains(res, "198.51.100.7") {
		t.Fatalf("rejection %q must name the violating key and value", res)
	}
	if !strings.Contains(res, "127.0.0.1") {
		t.Fatalf("rejection %q must list the allowed IPs", res)
	}

	// Same bypass with an in-scope url paired with a foreign targets entry.
	res = dispatchTechniqueTool(context.Background(), env, fantasy.ToolCallContent{
		ToolName: "decision_scope_fixture",
		Input:    `{"url":"http://127.0.0.1:59999/","targets":["http://198.51.100.7/login"]}`,
	}, false, cfg.Target)
	if !strings.Contains(res, "TOOL_ERROR: blocked by scope policy") {
		t.Fatalf("mixed-scope payload = %q, want scope-policy rejection", res)
	}

	// In-scope payload passes the guard; the (unknown-technique) module call
	// fails with a module error, NOT a scope rejection.
	res = dispatchTechniqueTool(context.Background(), env, fantasy.ToolCallContent{
		ToolName: "decision_scope_fixture",
		Input:    `{"url":"http://127.0.0.1:59999/"}`,
	}, false, cfg.Target)
	if strings.Contains(res, "blocked by scope policy") {
		t.Fatalf("in-scope payload was rejected by the scope guard: %q", res)
	}
}

// TestNilScopeGuardSkipsCheck documents the back-compat contract: direct
// agentEnv literals in tests carry a nil scopeGuard and skip the payload
// check (production envs always get one from configureTargetScope).
func TestNilScopeGuardSkipsCheck(t *testing.T) {
	env := scopeGuardTestEnv(t, Config{Target: "127.0.0.1"})
	env.scopeGuard = nil

	res := dispatchTechniqueTool(context.Background(), env, fantasy.ToolCallContent{
		ToolName: "decision_scope_fixture",
		Input:    `{"targets":["http://198.51.100.7/login"]}`,
	}, false, "127.0.0.1")
	if strings.Contains(res, "blocked by scope policy") {
		t.Fatalf("nil scopeGuard must skip the payload check, got rejection: %q", res)
	}
}

// TestConfigScopeGuardAndWrappers pins guard construction from a config:
// whitelist entries (IP or hostname) and the target itself all land in the
// allow-set, and the loopback fallback accepts nothing public.
func TestConfigScopeGuardAndWrappers(t *testing.T) {
	g := ConfigScopeGuard(Config{
		Target:      "127.0.0.1",
		IPWhitelist: []string{"10.0.0.5", "localhost", "not-an-ip"},
	})
	if !g.AllowIP("10.0.0.5") {
		t.Error("whitelisted IP must be allowed")
	}
	if !g.AllowHost("localhost") || !g.AllowIP("127.0.0.1") {
		t.Error("target IP / resolvable whitelist hostname must be allowed")
	}
	if g.AllowHost("198.51.100.7") || g.AllowIP("198.51.100.7") {
		t.Error("foreign IP must be rejected")
	}
	if g.AllowHost("not-an-ip") {
		t.Error("unparseable whitelist entry must not widen the scope")
	}

	loop := LoopbackScopeGuard()
	if !loop.AllowHost("http://127.0.0.1:59999/") || !loop.AllowIP("::1") {
		t.Error("loopback guard must accept loopback targets")
	}
	if loop.AllowHost("10.0.0.5") {
		t.Error("loopback guard must reject private/public targets")
	}

	// A misconfigured run (no target, no whitelist) fails closed: the guard
	// exists but allows nothing.
	empty := ConfigScopeGuard(Config{})
	if empty == nil {
		t.Fatal("ConfigScopeGuard must never return nil")
	}
	if empty.AllowHost("127.0.0.1") || empty.AllowIP("127.0.0.1") {
		t.Error("empty-scope guard must allow nothing")
	}
}

// TestConfigScopeGuardInvalidDenyWarns pins the deny-CIDR fail-open
// surfacing: an invalid FIRE_STARTER_DENY_CIDRS entry is warned about (a
// dropped deny entry silently widens egress) while the valid entries in the
// same list keep their deny precedence — a whitelisted IP inside a denied
// range must still be rejected. Log output is captured via the package
// logger and restored on cleanup.
func TestConfigScopeGuardInvalidDenyWarns(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	t.Setenv("FIRE_STARTER_DENY_CIDRS", "169.254.169.254/33,169.254.0.0/16")
	g := ConfigScopeGuard(Config{
		Target:      "127.0.0.1",
		IPWhitelist: []string{"169.254.10.10"},
	})

	out := buf.String()
	if !strings.Contains(out, "FIRE_STARTER_DENY_CIDRS") || !strings.Contains(out, "169.254.169.254/33") {
		t.Errorf("invalid deny entry %q must be warned about, log output = %q", "169.254.169.254/33", out)
	}
	if g.AllowIP("169.254.10.10") {
		t.Error("whitelisted IP inside the valid denied range must be denied (deny beats allow)")
	}
	if !g.AllowIP("127.0.0.1") {
		t.Error("target IP must remain allowed")
	}
	if g.AllowIP("198.51.100.7") {
		t.Error("foreign IP must be denied")
	}

	// The "none" opt-out branch stays silent and deny-free: the whitelisted
	// metadata IP stays allowed, proving no deny range was installed.
	buf.Reset()
	t.Setenv("FIRE_STARTER_DENY_CIDRS", "none")
	none := ConfigScopeGuard(Config{
		Target:      "127.0.0.1",
		IPWhitelist: []string{"169.254.10.10"},
	})
	if buf.String() != "" {
		t.Errorf("none opt-out must not warn, log output = %q", buf.String())
	}
	if !none.AllowIP("169.254.10.10") {
		t.Error("none opt-out must install no deny ranges")
	}
}

// TestScopeViolationWrapsTargetBearingValue ensures the guard's
// ViolationError surfaces through the scope package API surface agent uses.
func TestScopeViolationWrapsTargetBearingValue(t *testing.T) {
	g := scope.NewGuard([]string{"127.0.0.1"})
	err := g.AllowPayload(map[string]any{"redirect_url": "http://198.51.100.7/"})
	if err == nil {
		t.Fatal("expected violation for redirect_url")
	}
	viol, ok := err.(*scope.ViolationError)
	if !ok {
		t.Fatalf("err = %T, want *scope.ViolationError", err)
	}
	if viol.Key != "redirect_url" || viol.Value != "http://198.51.100.7/" {
		t.Errorf("ViolationError = %+v, want redirect_url / the foreign URL", viol)
	}
}
