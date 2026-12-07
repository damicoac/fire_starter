package core

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type ExecutableModule interface {
	Execute(ctx context.Context) (any, error)
	GetUnderlying() any
}

// SessionAware indicates a module that accepts authenticated session cookies
type SessionAware interface {
	SetCookies(cookies string)
}

// PoCProvider indicates a module that collects Proof of Concept reproduction steps
type PoCProvider interface {
	GetPoCs() []ProofOfConcept
}

// ThreadConfigurable allows runtime adjustment of worker concurrency
type ThreadConfigurable interface {
	SetThreads(count int)
}

// FindingRow is one structured finding in a typed module result.
type FindingRow struct {
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Evidence string `json:"evidence"`
}

// ProbeResult is the common one-row finding shape reported by
// probe-style modules: {target, status, detail}.
type ProbeResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// ResultProvider is implemented by modules that can report a typed result.
// The executor consults it after a successful Execute; modules without the
// provider keep the legacy map[string]any envelope.
type ResultProvider interface {
	Results() (*ModuleResult, error)
}

// ModuleResult is the typed result a provider module reports for its last
// Execute run. Data carries technique-specific extras (counts, parameters,
// matched URLs, scoped cookies) so downstream consumers — including the
// knowledge-graph structural extractor — keep every value the legacy module
// result objects exposed.
type ModuleResult struct {
	Status   string           `json:"status"` // ok | error | unreachable
	Summary  string           `json:"summary"`
	Findings []FindingRow     `json:"findings,omitempty"`
	Data     map[string]any   `json:"data,omitempty"`
	PoCs     []ProofOfConcept `json:"pocs,omitempty"`
}

// SeverityFromFindingStatus maps a module finding status onto the severity
// vocabulary used across the platform (critical/high/medium/low/informational/
// unknown). Modules do not rate severity themselves: a vulnerable finding
// defaults to high, non-findings stay informational, everything else is
// unknown.
func SeverityFromFindingStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "vulnerable":
		return "high"
	case "informational", "secure":
		return "informational"
	default:
		return "unknown"
	}
}

type ModuleWrapper struct {
	Module      any
	ExecuteFunc func(ctx context.Context) (any, error)
}

func (m ModuleWrapper) Execute(ctx context.Context) (any, error) {
	return m.ExecuteFunc(ctx)
}

func (m ModuleWrapper) GetUnderlying() any {
	return m.Module
}

type ModuleFactory func(payload map[string]any, onLog func(string)) (ExecutableModule, error)

var (
	moduleRegistry = make(map[string]ModuleFactory)
	registryMu     sync.RWMutex
)

func RegisterModule(technique string, factory ModuleFactory) {
	key := strings.ToLower(strings.TrimSpace(technique))
	registryMu.Lock()
	defer registryMu.Unlock()
	if existing, ok := moduleRegistry[key]; ok && existing != nil {
		// Duplicate technique keys silently replace the first registration,
		// hiding programming errors; fail loudly instead.
		panic(fmt.Sprintf("module technique %q registered more than once", key))
	}
	moduleRegistry[key] = factory
}

func GetModuleFactory(technique string) (ModuleFactory, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	factory, ok := moduleRegistry[strings.ToLower(strings.TrimSpace(technique))]
	return factory, ok
}

// RegisteredModuleTechniques returns every registered technique key (lowercase, sorted).
func RegisteredModuleTechniques() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(moduleRegistry))
	for k := range moduleRegistry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Payload helpers available to all modules during factory initialization
func PayloadString(payload map[string]any, key, fallback string) string {
	v, ok := payload[key]
	if !ok || v == nil {
		return fallback
	}
	if s, ok := v.(string); ok {
		s = strings.TrimSpace(s)
		if s == "" {
			return fallback
		}
		return s
	}
	s := strings.TrimSpace(fmt.Sprint(v))
	if s == "" {
		return fallback
	}
	return s
}

func PayloadInt(payload map[string]any, key string, fallback int) int {
	v, ok := payload[key]
	if !ok || v == nil {
		return fallback
	}
	switch val := v.(type) {
	case int:
		return val
	case int64:
		return int(val)
	case int32:
		return int(val)
	case uint:
		return int(val)
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return int(i)
		}
	case float64:
		// Clamp out-of-range values instead of letting the conversion wrap.
		if val < math.MinInt32 {
			return math.MinInt32
		}
		if val > math.MaxInt32 {
			return math.MaxInt32
		}
		return int(val)
	case string:
		if i, err := strconv.Atoi(val); err == nil {
			return i
		}
	}
	return fallback
}

// Credential is a username/password pair passed to credential-testing modules.
type Credential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// PayloadStrings extracts a slice of non-empty trimmed strings from payload[key],
// accepting a single string (optionally comma-separated), []string, or []any.
func PayloadStrings(payload map[string]any, key string) []string {
	v, ok := payload[key]
	if !ok || v == nil {
		return nil
	}
	var out []string
	switch raw := v.(type) {
	case string:
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	case []string:
		for _, item := range raw {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, item := range raw {
			if rawStr, ok := item.(string); ok {
				if s := strings.TrimSpace(rawStr); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func payloadRawString(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

// parseCredentialsPayload parses []Credential from payload["credentials"] (or
// falls back to single top-level username/password keys when absent).
// Passwords are preserved verbatim without whitespace trimming across all input forms.
func parseCredentialsPayload(payload map[string]any, requirePassword bool) []Credential {
	var creds []Credential
	add := func(u, p string) {
		u = strings.TrimSpace(u)
		if u == "" || (requirePassword && p == "") {
			return
		}
		creds = append(creds, Credential{Username: u, Password: p})
	}
	switch raw := payload["credentials"].(type) {
	case []Credential:
		for _, c := range raw {
			add(c.Username, c.Password)
		}
	case []any:
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok {
				add(PayloadString(m, "username", ""), payloadRawString(m, "password"))
			}
		}
	case []map[string]any:
		for _, m := range raw {
			add(PayloadString(m, "username", ""), payloadRawString(m, "password"))
		}
	}
	if len(creds) == 0 {
		add(PayloadString(payload, "username", ""), payloadRawString(payload, "password"))
	}
	return creds
}

// registerSimpleModule registers the common factory shape: read the target from
// payload "url" (falling back to "target"), log "Starting <display> on: <target>",
// construct the module, apply payload "threads" when positive and supported, and
// wrap its Execute. Factories needing custom payload handling keep RegisterModule.
func registerSimpleModule[M interface {
	Execute(context.Context) (R, error)
}, R any](technique, display string, ctor func(target string) M) {
	RegisterModule(technique, func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		if target == "" {
			target = PayloadString(payload, "target", "")
		}
		onLog(fmt.Sprintf("Starting %s on: %s", display, target))
		tester := ctor(target)
		if threads := PayloadInt(payload, "threads", 0); threads > 0 {
			if tc, ok := any(tester).(ThreadConfigurable); ok {
				tc.SetThreads(threads)
			}
		}
		return ModuleWrapper{
			Module:      tester,
			ExecuteFunc: func(ctx context.Context) (any, error) { return tester.Execute(ctx) },
		}, nil
	})
}
