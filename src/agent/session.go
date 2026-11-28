package agent

import (
	"fmt"
	"strconv"
	"strings"
)

// Session matrix: every technique tool call can run against multiple session
// variants. Unauthenticated execution is always attempted; when the knowledge
// graph holds cookies or credentials and the module is session-aware, one run
// per stored credential is added ("cred:0", "cred:1", ...), capped at
// maxSessionVariants total variants so a large credential set cannot balloon
// the per-call budget. When only harvested session cookies exist (no stored
// credentials), the legacy authenticated "default" session run is added
// instead. Callers may also pin a single session with a "session_id" tool
// argument.

// maxSessionVariants caps the number of session variants attempted per tool
// call, including the unauthenticated run.
const maxSessionVariants = 3

// selectSessions determines which session variants a tool call runs against:
// the explicitly requested session when "session_id" is set, otherwise the
// unauthenticated run plus one credential variant per stored credential
// (capped) — or the default-session run when the target only has harvested
// cookies — when the module is session-aware.
func selectSessions(env *agentEnv, toolName string, args map[string]any, targetUsed string) []string {
	sessionID, hasSession := args["session_id"].(string)
	if hasSession && sessionID != "" {
		return []string{sessionID}
	}

	if !env.executor.IsSessionAware(toolName) {
		return []string{"unauthenticated"}
	}

	credentials := env.kg.GetCredentials()
	hasAuthContext := env.kg.GetCookiesForRequest("default", targetUsed) != "" || len(credentials) > 0
	if !hasAuthContext {
		return []string{"unauthenticated"}
	}

	variants := make([]string, 0, maxSessionVariants)
	variants = append(variants, "unauthenticated")
	for i := range credentials {
		if len(variants) >= maxSessionVariants {
			break
		}
		variants = append(variants, fmt.Sprintf("cred:%d", i))
	}
	if len(variants) == 1 {
		// No stored credentials: a harvested session still justifies the
		// authenticated default run.
		variants = append(variants, "default")
	}
	return variants
}

// credentialVariantIndex reports whether sess names a per-credential variant
// ("cred:<i>") and returns its index.
func credentialVariantIndex(sess string) (int, bool) {
	if !strings.HasPrefix(sess, "cred:") {
		return 0, false
	}
	index, err := strconv.Atoi(strings.TrimPrefix(sess, "cred:"))
	if err != nil || index < 0 {
		return 0, false
	}
	return index, true
}

// applySessionContext injects the harvested cookies and the stored credential
// matching the session variant into a session-variant payload. Unauthenticated
// runs get an explicitly empty cookie header so no ambient state leaks in;
// "cred:i" runs fall back to the default harvested cookies for the target and
// inject credentials[i]'s username/password; named sessions ("default" or a
// pinned session_id) keep their own cookie jar and the legacy first-credential
// fallback.
func applySessionContext(env *agentEnv, iterPayload map[string]any, sess string, targetUsed string) {
	if sess == "unauthenticated" {
		iterPayload["cookies"] = ""
		return
	}

	if index, isCredVariant := credentialVariantIndex(sess); isCredVariant {
		if cookiesStr := env.kg.GetCookiesForRequest("default", targetUsed); cookiesStr != "" {
			iterPayload["cookies"] = cookiesStr
		}
		if _, hasUsername := iterPayload["username"]; !hasUsername {
			credentials := env.kg.GetCredentials()
			if index < len(credentials) {
				iterPayload["username"] = credentials[index].Username
				iterPayload["password"] = credentials[index].Password
			}
		}
		return
	}

	if cookiesStr := env.kg.GetCookiesForRequest(sess, targetUsed); cookiesStr != "" {
		iterPayload["cookies"] = cookiesStr
	}
	if _, hasUsername := iterPayload["username"]; !hasUsername {
		credentials := env.kg.GetCredentials() // Still using global credentials array for backward compatibility
		if len(credentials) > 0 {
			iterPayload["username"] = credentials[0].Username
			iterPayload["password"] = credentials[0].Password
		}
	}
}
