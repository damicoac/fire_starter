package agent

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fire_starter/src/executor"
	"fire_starter/src/matrix"
)

// newSessionTestEnv builds an agentEnv with a real executor so IsSessionAware
// resolves against the actual module registry.
func newSessionTestEnv(t *testing.T, kg *matrix.KnowledgeGraph) *agentEnv {
	t.Helper()
	decisions, err := executor.LoadDecisions()
	if err != nil {
		t.Fatalf("LoadDecisions failed: %v", err)
	}
	executor, err := executor.New(decisions)
	if err != nil {
		t.Fatalf("NewRealExecutor failed: %v", err)
	}
	return &agentEnv{kg: kg, executor: executor}
}

// sessionAwareToolName returns any registered tool the executor treats as
// session-aware.
func sessionAwareToolName(t *testing.T, executor *executor.Real) string {
	t.Helper()
	for _, tool := range executor.Tools() {
		if executor.IsSessionAware(tool.Name) {
			return tool.Name
		}
	}
	t.Fatal("no session-aware tool in the decisions catalog")
	return ""
}

func TestSelectSessionsCredentialVariants(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddCredential("app.example.com", "user1", "pass1")
	kg.AddCredential("app.example.com", "user2", "pass2")
	env := newSessionTestEnv(t, kg)
	tool := sessionAwareToolName(t, env.executor)

	got := selectSessions(env, tool, nil, "app.example.com")
	want := []string{"unauthenticated", "cred:0", "cred:1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("selectSessions two credentials = %v, want %v", got, want)
	}
}

func TestSelectSessionsCapsAtThreeVariants(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	for i := range 5 {
		kg.AddCredential("app.example.com", fmt.Sprintf("user%d", i), "pass")
	}
	env := newSessionTestEnv(t, kg)
	tool := sessionAwareToolName(t, env.executor)

	got := selectSessions(env, tool, nil, "app.example.com")
	if len(got) != maxSessionVariants {
		t.Fatalf("selectSessions with 5 credentials returned %d variants (%v), want %d", len(got), got, maxSessionVariants)
	}
	if got[0] != "unauthenticated" || got[1] != "cred:0" || got[2] != "cred:1" {
		t.Fatalf("selectSessions = %v, want unauthenticated + first two credential variants", got)
	}
}

func TestSelectSessionsPreservesLegacyDefaultSession(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddToken("app.example.com", "default", "SessionID=harvested")
	env := newSessionTestEnv(t, kg)
	tool := sessionAwareToolName(t, env.executor)

	got := selectSessions(env, tool, nil, "app.example.com")
	want := []string{"unauthenticated", "default"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("selectSessions with cookies only = %v, want %v", got, want)
	}

	if noAuth := selectSessions(env, tool, nil, "other.example.com"); strings.Join(noAuth, ",") != "unauthenticated" {
		t.Fatalf("selectSessions without auth context = %v, want unauthenticated only", noAuth)
	}
}

func TestSelectSessionsNonSessionAwareTool(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddCredential("app.example.com", "user1", "pass1")
	env := newSessionTestEnv(t, kg)

	var nonSessionAware string
	for _, tool := range env.executor.Tools() {
		if !env.executor.IsSessionAware(tool.Name) {
			nonSessionAware = tool.Name
			break
		}
	}
	if nonSessionAware == "" {
		t.Skip("every registered tool is session-aware")
	}
	if got := selectSessions(env, nonSessionAware, nil, "app.example.com"); strings.Join(got, ",") != "unauthenticated" {
		t.Fatalf("selectSessions non-session-aware tool = %v, want unauthenticated only", got)
	}
}

func TestApplySessionContextMapsCredentialVariants(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddCredential("app.example.com", "user1", "pass1")
	kg.AddCredential("app.example.com", "user2", "pass2")
	env := &agentEnv{kg: kg}

	payload := map[string]any{}
	applySessionContext(env, payload, "cred:1", "app.example.com")
	if payload["username"] != "user2" || payload["password"] != "pass2" {
		t.Fatalf("cred:1 payload = %v, want user2/pass2", payload)
	}

	// An explicitly pinned session keeps its own cookie jar; cred variants
	// fall back to the default harvested cookies.
	kg.AddToken("app.example.com", "default", "SessionID=harvested")
	credPayload := map[string]any{}
	applySessionContext(env, credPayload, "cred:0", "app.example.com")
	if credPayload["cookies"] == "" {
		t.Fatalf("cred:0 payload cookies = %q, want harvested default cookies", credPayload["cookies"])
	}
	namedPayload := map[string]any{}
	applySessionContext(env, namedPayload, "default", "app.example.com")
	if namedPayload["cookies"] == "" {
		t.Fatalf("default payload cookies = %q, want harvested cookies", namedPayload["cookies"])
	}

	// Unauthenticated stays explicitly empty.
	unauthPayload := map[string]any{}
	applySessionContext(env, unauthPayload, "unauthenticated", "app.example.com")
	if unauthPayload["cookies"] != "" {
		t.Fatalf("unauthenticated payload cookies = %v, want empty", unauthPayload["cookies"])
	}
}

// TestSessionVariantsAttemptEachCredential pins the cross-target chaining
// behavior: every stored credential is attempted against the login endpoint,
// not just the first one. The httptest login only accepts the second stored
// credential, so a credentials[0]-only run would fail.
func TestSessionVariantsAttemptEachCredential(t *testing.T) {
	var attempts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		user, pass := r.FormValue("username"), r.FormValue("password")
		attempts = append(attempts, user)
		if user == "user2" && pass == "rightpass" {
			w.Header().Set("Set-Cookie", "session=granted; Path=/")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddCredential(srv.URL, "user1", "wrongpass")
	kg.AddCredential(srv.URL, "user2", "rightpass")
	env := newSessionTestEnv(t, kg)
	tool := sessionAwareToolName(t, env.executor)

	var successes int
	for _, sess := range selectSessions(env, tool, nil, srv.URL) {
		payload := map[string]any{}
		applySessionContext(env, payload, sess, srv.URL)
		username, _ := payload["username"].(string)
		password, _ := payload["password"].(string)
		if username == "" {
			continue // unauthenticated variant: no login attempt
		}
		resp, err := http.PostForm(srv.URL+"/login", map[string][]string{"username": {username}, "password": {password}})
		if err != nil {
			t.Fatalf("login attempt for %s failed: %v", username, err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			successes++
		}
	}

	if len(attempts) != 2 {
		t.Fatalf("login attempts = %v, want both stored credentials attempted", attempts)
	}
	if successes != 1 {
		t.Fatalf("successful logins = %d, want exactly the second credential to authenticate", successes)
	}
}

func TestOrderTargetsByScoreDescending(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()

	targets := map[string]int{"alpha.example.com": 1, "beta.example.com": 9, "gamma.example.com": 5}
	for target := range targets {
		kg.AddToken(target, "", "SessionID=x")
		if ok := kg.MutateTarget(target, func(t *matrix.Target) { t.Score = targets[target] }); !ok {
			t.Fatalf("failed to set score for %s", target)
		}
	}

	pending := kg.GetPendingTargets(map[string]bool{})
	got := orderTargetsByScore(kg, pending)
	want := []string{"beta.example.com", "gamma.example.com", "alpha.example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("orderTargetsByScore = %v, want %v (scores 9,5,1)", got, want)
	}

	// Equal scores keep the deterministic alphabetical order.
	equal := matrix.NewKnowledgeGraph()
	defer equal.Close()
	for _, target := range []string{"alpha.example.com", "beta.example.com", "gamma.example.com"} {
		equal.AddToken(target, "", "SessionID=x")
		if ok := equal.MutateTarget(target, func(t *matrix.Target) { t.Score = 7 }); !ok {
			t.Fatalf("failed to equalize score for %s", target)
		}
	}
	equalPending := equal.GetPendingTargets(map[string]bool{})
	equalOrder := orderTargetsByScore(equal, equalPending)
	if strings.Join(equalOrder, ",") != strings.Join(equalPending, ",") {
		t.Fatalf("equal-score order = %v, want stable %v", equalOrder, equalPending)
	}
}

func TestTokenizeCurlBashEscaping(t *testing.T) {
	line := `curl -X POST 'http://127.0.0.1:8080/p'\''ath' -H 'X-Test: v'\''l' -d 'a=1'`
	tokens, err := tokenizeCurl(line)
	if err != nil {
		t.Fatalf("tokenizeCurl failed: %v", err)
	}
	want := []string{"curl", "-X", "POST", "http://127.0.0.1:8080/p'ath", "-H", "X-Test: v'l", "-d", "a=1"}
	if len(tokens) != len(want) {
		t.Fatalf("tokenizeCurl = %q, want %q", tokens, want)
	}
	for i := range want {
		if tokens[i] != want[i] {
			t.Fatalf("tokenizeCurl[%d] = %q, want %q", i, tokens[i], want[i])
		}
	}
}

func TestBuildRequestFromCurl(t *testing.T) {
	req, err := buildRequestFromCurl(`curl -X POST 'http://127.0.0.1:8080/login' -H 'Content-Type: application/x-www-form-urlencoded' -d 'user=admin&pass=secret'`)
	if err != nil {
		t.Fatalf("buildRequestFromCurl failed: %v", err)
	}
	if req.Method != http.MethodPost || req.URL.String() != "http://127.0.0.1:8080/login" {
		t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
	}
	if got := req.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q, want form-urlencoded", got)
	}
	body := new(bytes.Buffer)
	if _, err := body.ReadFrom(req.Body); err != nil {
		t.Fatalf("reading request body failed: %v", err)
	}
	if body.String() != "user=admin&pass=secret" {
		t.Fatalf("body = %q, want urlencoded credentials", body.String())
	}
	if req.ContentLength != int64(len("user=admin&pass=secret")) {
		t.Fatalf("ContentLength = %d, want %d", req.ContentLength, len("user=admin&pass=secret"))
	}
}
