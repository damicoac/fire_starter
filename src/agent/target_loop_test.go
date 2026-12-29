package agent

import (
	"context"
	"strings"
	"testing"

	"charm.land/fantasy"

	"fire_starter/src/matrix"
)

// TestFormatPortServices pins the deterministic "port: service" rendering:
// ordered by port ascending, ", "-joined, and empty for an empty (or nil)
// map.
func TestFormatPortServices(t *testing.T) {
	if got := formatPortServices(map[int]string{443: "https", 80: "http", 8080: "http-alt"}); got != "80: http, 443: https, 8080: http-alt" {
		t.Fatalf("formatPortServices out-of-order map = %q, want \"80: http, 443: https, 8080: http-alt\"", got)
	}
	if got := formatPortServices(map[int]string{}); got != "" {
		t.Fatalf("formatPortServices(empty) = %q, want empty", got)
	}
	if got := formatPortServices(nil); got != "" {
		t.Fatalf("formatPortServices(nil) = %q, want empty", got)
	}
	if got := formatPortServices(map[int]string{22: "ssh"}); got != "22: ssh" {
		t.Fatalf("formatPortServices(single) = %q, want \"22: ssh\"", got)
	}
}

// helperToolCallOnceModel answers the first Generate with one
// query_knowledge_graph tool call (dispatched through the shared dispatcher,
// no module execution) and every later Generate with plain text, ending the
// helper loop.
type helperToolCallOnceModel struct {
	fantasy.LanguageModel
	calls int
}

func (m *helperToolCallOnceModel) Generate(ctx context.Context, call fantasy.Call) (*fantasy.Response, error) {
	m.calls++
	if m.calls == 1 {
		return &fantasy.Response{Content: fantasy.ResponseContent{
			fantasy.ToolCallContent{ToolCallID: "h-1", ToolName: "query_knowledge_graph", Input: `{"query_type":"ips"}`},
		}}, nil
	}
	return &fantasy.Response{Content: fantasy.ResponseContent{
		fantasy.TextContent{Text: "helper validation finished"},
	}}, nil
}

// messageTexts flattens a message's text parts (the shape the transcript
// assertions below scan).
func messageTexts(msg fantasy.Message) string {
	var texts []string
	for _, part := range msg.Content {
		if tp, ok := part.(fantasy.TextPart); ok {
			texts = append(texts, tp.Text)
		}
	}
	return strings.Join(texts, "\n")
}

// TestRunHelperQueue pins the helper-queue contract: in the
// vulnerability-analysis phase an unresolved candidate finding spawns exactly
// one helper sub-agent (the model is reached, helperProcessed marks the
// finding validated, the transcript gains one helper-result system turn), a
// re-run skips the processed finding, and the reconnaissance phase is a
// no-op. DB-gated: the queue reads candidate rows and the finished helper
// marks the row disproven.
func TestRunHelperQueue(t *testing.T) {
	requireTestDB(t)

	target := "app.local"
	finding := "Stored XSS in comment field"
	vulnID := matrix.GenerateVulnID(target, finding)
	if err := matrix.LogVulnerabilityWithStatus(
		vulnID, target, finding,
		"candidate probe placeholder",
		"no", matrix.VulnerabilityStatusCandidate, matrix.VulnerabilitySeverityUnknown,
		matrix.VulnEvidence{},
	); err != nil {
		t.Fatalf("seed candidate finding: %v", err)
	}

	model := &helperToolCallOnceModel{}
	kg := matrix.NewKnowledgeGraph()
	t.Cleanup(kg.Close)
	env := &agentEnv{
		cfg:             Config{MaxIters: 5},
		model:           model,
		kg:              kg,
		globalIters:     new(int),
		helperProcessed: make(map[string]bool),
	}

	kg.EnsureTarget(target, "url")
	kg.SetTargetPhase(target, matrix.PhaseVulnerabilityAnalysis)

	history := []fantasy.Message{fantasy.NewUserMessage("begin")}
	history = runHelperQueue(context.Background(), env, history, nil, target)

	if model.calls != 2 {
		t.Fatalf("model calls = %d, want 2 (helper tool-call turn + finish turn)", model.calls)
	}
	key := target + "|" + finding
	if !env.helperProcessed[key] {
		t.Fatal("finished helper must mark the finding processed")
	}
	if len(history) != 2 {
		t.Fatalf("history length = %d, want 2 (opening + helper result)", len(history))
	}
	resultText := messageTexts(history[len(history)-1])
	if history[len(history)-1].Role != "system" ||
		!strings.Contains(resultText, "Helper sub-agent result for target 'app.local' finding '"+finding+"'") {
		t.Fatalf("helper result turn = role %q text %q, want a system message naming the target and finding", history[len(history)-1].Role, resultText)
	}

	rows, err := matrix.GetVulnerabilitiesByTarget(target)
	if err != nil {
		t.Fatalf("GetVulnerabilitiesByTarget: %v", err)
	}
	if len(rows) != 1 || rows[0].Status != matrix.VulnerabilityStatusDisproven {
		t.Fatalf("finished helper without a resolution must mark the row disproven, got %#v", rows)
	}

	// Re-run: the processed finding is skipped, nothing else is queued.
	beforeCalls := model.calls
	history = runHelperQueue(context.Background(), env, history, nil, target)
	if model.calls != beforeCalls {
		t.Fatalf("re-run reached the model %d more times, want 0 (finding already processed)", model.calls-beforeCalls)
	}
	if len(history) != 2 {
		t.Fatalf("re-run changed the transcript to %d messages, want unchanged 2", len(history))
	}

	// Reconnaissance phase: the queue is a no-op even for an unprocessed
	// target.
	kg.EnsureTarget("beta.local", "url")
	kg.SetTargetPhase("beta.local", matrix.PhaseReconnaissance)
	history = runHelperQueue(context.Background(), env, history, nil, "beta.local")
	if model.calls != beforeCalls {
		t.Fatalf("recon-phase queue reached the model, want no-op")
	}
	if len(history) != 2 {
		t.Fatalf("recon-phase queue changed the transcript to %d messages, want unchanged 2", len(history))
	}
}
