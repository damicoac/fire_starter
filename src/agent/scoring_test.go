package agent

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"fire_starter/src/matrix"
)

// TestJoinSortedIntsProperty pins the join contract: an empty input joins to
// "", duplicates are preserved, and every deterministic reordering of the
// same multiset joins to the same ascending string.
func TestJoinSortedIntsProperty(t *testing.T) {
	if got := joinSortedInts(nil); got != "" {
		t.Fatalf("joinSortedInts(nil) = %q, want empty", got)
	}
	if got := joinSortedInts([]int{}); got != "" {
		t.Fatalf("joinSortedInts([]) = %q, want empty", got)
	}
	if got := joinSortedInts([]int{3, 1, 3}); got != "1,3,3" {
		t.Fatalf("joinSortedInts([3 1 3]) = %q, want \"1,3,3\" (duplicates preserved)", got)
	}
	if got := joinSortedInts([]int{-5, 10, 0}); got != "-5,0,10" {
		t.Fatalf("joinSortedInts([-5 10 0]) = %q, want \"-5,0,10\"", got)
	}

	original := []int{5, -3, 42, 0, 7, 7, -100, 999, 13}
	want := append([]int(nil), original...)
	sort.Ints(want)
	wantParts := make([]string, len(want))
	for i, v := range want {
		wantParts[i] = strconv.Itoa(v)
	}
	expected := strings.Join(wantParts, ",")

	// Deterministic reorderings of the same multiset: original, reversed,
	// rotations, and pairwise swaps must all join to the sorted string.
	shuffled := make([][]int, 0, 6)
	shuffled = append(shuffled, original)
	reversedOrder := append([]int(nil), original...)
	slices.Reverse(reversedOrder)
	shuffled = append(shuffled, reversedOrder)
	for shift := range 3 {
		rotated := append([]int(nil), original[shift:]...)
		rotated = append(rotated, original[:shift]...)
		shuffled = append(shuffled, rotated)
	}
	swapped := append([]int(nil), original...)
	swapped[0], swapped[len(swapped)-1] = swapped[len(swapped)-1], swapped[0]
	swapped[2], swapped[4] = swapped[4], swapped[2]
	shuffled = append(shuffled, swapped)

	for i, values := range shuffled {
		if got := joinSortedInts(values); got != expected {
			t.Fatalf("reordering %d: joinSortedInts(%v) = %q, want %q", i, values, got, expected)
		}
	}
}

// TestCredentialSignalFingerprint pins the credential-signal contract:
// usernames fold case and whitespace, blank usernames carry the <blank>
// marker, signals dedupe, and the joined output is sorted.
func TestCredentialSignalFingerprint(t *testing.T) {
	if got := credentialSignalFingerprint(nil); got != "" {
		t.Fatalf("credentialSignalFingerprint(nil) = %q, want empty", got)
	}
	if got := credentialSignalFingerprint([]matrix.CredentialInfo{}); got != "" {
		t.Fatalf("credentialSignalFingerprint([]) = %q, want empty", got)
	}

	tests := []struct {
		name  string
		creds []matrix.CredentialInfo
		want  string
	}{
		{"case and whitespace fold", []matrix.CredentialInfo{{Username: " Admin "}, {Username: "admin"}}, "admin"},
		{"blank usernames marker", []matrix.CredentialInfo{{Username: ""}, {Username: "   "}}, "<blank>"},
		{"sorted distinct users", []matrix.CredentialInfo{{Username: "zoe"}, {Username: "alice"}, {Username: "Bob"}}, "alice,bob,zoe"},
		{"dedupe", []matrix.CredentialInfo{{Username: "root"}, {Username: "root"}, {Username: "root"}}, "root"},
		{"blank marker sorts first", []matrix.CredentialInfo{{Username: "svc"}, {Username: "  "}}, "<blank>,svc"},
	}
	for _, tc := range tests {
		if got := credentialSignalFingerprint(tc.creds); got != tc.want {
			t.Errorf("%s: credentialSignalFingerprint = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestTokenSignalFingerprint pins the token-signal classes: name=value
// tokens report their lowercased cookie name, any "bearer " prefix reports
// bearer regardless of case, a two-dot token reports jwt, everything else
// reports opaque, blanks are skipped, and the joined output is sorted.
func TestTokenSignalFingerprint(t *testing.T) {
	if got := tokenSignalFingerprint(nil); got != "" {
		t.Fatalf("tokenSignalFingerprint(nil) = %q, want empty", got)
	}
	if got := tokenSignalFingerprint([]string{}); got != "" {
		t.Fatalf("tokenSignalFingerprint([]) = %q, want empty", got)
	}

	tests := []struct {
		name   string
		tokens []string
		want   string
	}{
		{"blank tokens skipped", []string{"", "   "}, ""},
		{"cookie name", []string{"sid=abc123"}, "cookie:sid"},
		{"cookie name case-folded", []string{"SESSION=x"}, "cookie:session"},
		{"bearer case variants", []string{"Bearer x", "bearer y", "BEARER z"}, "bearer"},
		{"jwt two dots", []string{"eyJhbGci.ABC.c2ln"}, "jwt"},
		{"opaque", []string{"raw-opaque-value"}, "opaque"},
		{"blank among valid skipped", []string{"  ", "sid=2"}, "cookie:sid"},
		{"mixed sorted", []string{"opaque-ish", "sid=1", "Bearer t", "a.b.c"}, "bearer,cookie:sid,jwt,opaque"},
	}
	for _, tc := range tests {
		if got := tokenSignalFingerprint(tc.tokens); got != tc.want {
			t.Errorf("%s: tokenSignalFingerprint = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestSnapshotDelta pins the delta contract: only counts that INCREASED
// appear, in the fixed ips,urls,open_ports,vulnerabilities,tokens order with
// the +N format, and no changes at all yield the no_new_intelligence
// sentinel (decreases are not reported).
func TestSnapshotDelta(t *testing.T) {
	if got := snapshotDelta(matrix.KnowledgeSnapshot{}, matrix.KnowledgeSnapshot{}); got != "no_new_intelligence" {
		t.Fatalf("empty delta = %q, want no_new_intelligence", got)
	}

	before := matrix.KnowledgeSnapshot{DiscoveredIPCount: 2, DiscoveredURLCount: 1, OpenPortCount: 1, VulnerabilityCount: 1, HarvestedTokenCount: 1}
	allAfter := matrix.KnowledgeSnapshot{DiscoveredIPCount: 3, DiscoveredURLCount: 3, OpenPortCount: 4, VulnerabilityCount: 2, HarvestedTokenCount: 5}
	if got := snapshotDelta(before, allAfter); got != "ips:+1,urls:+2,open_ports:+3,vulnerabilities:+1,tokens:+4" {
		t.Fatalf("all-increased delta = %q, want \"ips:+1,urls:+2,open_ports:+3,vulnerabilities:+1,tokens:+4\"", got)
	}

	// Decreases and unchanged counts must never appear.
	if got := snapshotDelta(allAfter, before); got != "no_new_intelligence" {
		t.Fatalf("all-decreased delta = %q, want no_new_intelligence", got)
	}
	partialAfter := matrix.KnowledgeSnapshot{DiscoveredIPCount: 2, DiscoveredURLCount: 3, OpenPortCount: 1, VulnerabilityCount: 2, HarvestedTokenCount: 1}
	if got := snapshotDelta(before, partialAfter); got != "urls:+2,vulnerabilities:+1" {
		t.Fatalf("partial delta = %q, want \"urls:+2,vulnerabilities:+1\" (unchanged counts omitted)", got)
	}
	if got := snapshotDelta(matrix.KnowledgeSnapshot{}, matrix.KnowledgeSnapshot{DiscoveredIPCount: 5}); got != "ips:+5" {
		t.Fatalf("single-segment delta = %q, want ips:+5", got)
	}
}

// TestReseedForTarget pins the per-target gate-state reseed: burned
// auth-reopen gates survive the reseed (run-level state), hasExecuted
// reseeds from the target's persisted decision_http_request history, and the
// fingerprints reseed from the target's stored fields (empty only for
// targets unknown to the graph).
func TestReseedForTarget(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	t.Cleanup(kg.Close)

	state := &httpRequestGateState{}
	state.setGate("gated.invalid", "some-target-fp|some-auth-fp")

	kg.EnsureTarget("gated.invalid", "url")
	kg.MutateTarget("gated.invalid", func(target *matrix.Target) {
		target.ExecutedTools = []string{"decision_http_request"}
		target.OpenPorts = []int{443}
		target.Tokens = []string{"sid=abc"}
	})

	state.reseedForTarget(kg, "gated.invalid")
	if !state.hasRun() {
		t.Fatal("reseedForTarget must set hasExecuted for a target whose history ran decision_http_request")
	}
	stored, ok := kg.GetTarget("gated.invalid")
	if !ok {
		t.Fatal("gated target missing from graph")
	}
	if state.lastTargetFP() != httpRequestTargetFingerprint(stored) {
		t.Fatalf("lastTargetFP = %q, want %q", state.lastTargetFP(), httpRequestTargetFingerprint(stored))
	}
	if state.lastAuthFP() != httpRequestAuthFingerprint(stored) {
		t.Fatalf("lastAuthFP = %q, want %q", state.lastAuthFP(), httpRequestAuthFingerprint(stored))
	}
	if !state.gateSeen("gated.invalid", "some-target-fp|some-auth-fp") {
		t.Fatal("run-level burned gate must survive the reseed")
	}

	// A known target WITHOUT decision_http_request in its history resets
	// hasExecuted but still seeds the fingerprints from its stored fields.
	kg.EnsureTarget("fresh.invalid", "url")
	kg.MutateTarget("fresh.invalid", func(target *matrix.Target) {
		target.OpenPorts = []int{8080}
		target.Tokens = []string{"other=1"}
	})
	state.reseedForTarget(kg, "fresh.invalid")
	if state.hasRun() {
		t.Fatal("target without decision_http_request history must reset hasExecuted")
	}
	fresh, ok := kg.GetTarget("fresh.invalid")
	if !ok {
		t.Fatal("fresh target missing from graph")
	}
	if state.lastTargetFP() != httpRequestTargetFingerprint(fresh) || state.lastAuthFP() != httpRequestAuthFingerprint(fresh) {
		t.Fatalf("known target must reseed fingerprints from stored fields, got target=%q auth=%q", state.lastTargetFP(), state.lastAuthFP())
	}
	if !state.gateSeen("gated.invalid", "some-target-fp|some-auth-fp") {
		t.Fatal("burned gates of other targets must survive reseeding a different target")
	}

	// An unknown target fully resets: no run, no fingerprints.
	state.reseedForTarget(kg, "missing.invalid")
	if state.hasRun() || state.lastTargetFP() != "" || state.lastAuthFP() != "" {
		t.Fatalf("unknown target must fully reset, got run=%t targetFP=%q authFP=%q", state.hasRun(), state.lastTargetFP(), state.lastAuthFP())
	}

	// Nil receiver is a documented no-op.
	var nilState *httpRequestGateState
	nilState.reseedForTarget(kg, "gated.invalid")
}

// TestCanCompleteTargetEfficiencyReconGate pins the A5 contract: efficiency
// mode may skip a target only after recon completed — a target still in the
// reconnaissance phase can never be completed turn-1, with or without
// efficiency mode, while post-recon efficiency targets complete as before.
func TestCanCompleteTargetEfficiencyReconGate(t *testing.T) {
	reconSnapshot := matrix.KnowledgeSnapshot{
		TargetPhases: map[string]matrix.Phase{"t": matrix.PhaseReconnaissance},
	}
	exploitSnapshot := matrix.KnowledgeSnapshot{
		TargetPhases:       map[string]matrix.Phase{"t": matrix.PhaseExploitation},
		VulnerabilityCount: 0,
	}
	reportingSnapshot := matrix.KnowledgeSnapshot{
		TargetPhases: map[string]matrix.Phase{"t": matrix.PhaseReporting},
	}

	// Efficiency + recon phase: must NOT complete.
	ok, reason := canCompleteTarget(reconSnapshot, "t", true)
	if ok {
		t.Fatalf("efficiency mode completed a recon-phase target: %q", reason)
	}

	// Efficiency + post-recon phase: completes early as before.
	ok, reason = canCompleteTarget(exploitSnapshot, "t", true)
	if !ok {
		t.Fatalf("efficiency mode refused a post-recon target: %q", reason)
	}
	if reason != "efficiency mode: recon complete, skipping remaining phases" {
		t.Errorf("efficiency skip reason = %q", reason)
	}

	// Reporting phase completes regardless of efficiency mode.
	if ok, _ = canCompleteTarget(reportingSnapshot, "t", true); !ok {
		t.Error("reporting-phase target must complete in efficiency mode")
	}
	if ok, _ = canCompleteTarget(reportingSnapshot, "t", false); !ok {
		t.Error("reporting-phase target must complete without efficiency mode")
	}

	// Non-efficiency mode is unchanged: recon target with no findings stays
	// open, while the pre-existing post-recon early-exit rule still applies.
	ok, _ = canCompleteTarget(reconSnapshot, "t", false)
	if ok {
		t.Error("non-efficiency recon-phase target must not complete")
	}
	ok, reason = canCompleteTarget(exploitSnapshot, "t", false)
	if !ok {
		t.Fatalf("non-efficiency post-recon target must keep the existing early-exit rule: %q", reason)
	}

	// Per-target gate: findings on a different target must not block this
	// target's early exit, while findings on the target itself must block it
	// even after recon completed.
	otherTargetVulns := matrix.KnowledgeSnapshot{
		TargetPhases:              map[string]matrix.Phase{"t": matrix.PhaseExploitation},
		TargetVulnerabilityCounts: map[string]int{"other.example.com": 3},
		VulnerabilityCount:        3,
	}
	ok, reason = canCompleteTarget(otherTargetVulns, "t", false)
	if !ok {
		t.Fatalf("findings on another target must not block this target's early exit: %q", reason)
	}
	if reason != "no vulnerabilities found on this target and target completed recon, early exit allowed" {
		t.Errorf("per-target early-exit reason = %q", reason)
	}

	ownVulns := matrix.KnowledgeSnapshot{
		TargetPhases:              map[string]matrix.Phase{"t": matrix.PhaseExploitation},
		TargetVulnerabilityCounts: map[string]int{"t": 2},
		VulnerabilityCount:        2,
	}
	ok, reason = canCompleteTarget(ownVulns, "t", false)
	if ok {
		t.Fatal("findings on the target itself must block post-recon early exit")
	}
	if reason != "vulnerabilities found on this target; must exhaust target before completing" {
		t.Errorf("per-target block reason = %q", reason)
	}

	// A recon-phase target with its own findings stays open as before.
	ownVulnsRecon := matrix.KnowledgeSnapshot{
		TargetPhases:              map[string]matrix.Phase{"t": matrix.PhaseReconnaissance},
		TargetVulnerabilityCounts: map[string]int{"t": 2},
	}
	if ok, _ = canCompleteTarget(ownVulnsRecon, "t", false); ok {
		t.Error("recon-phase target with own findings must not complete")
	}
}
