package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseLogLineMarkers(t *testing.T) {
	now := time.Date(2026, 12, 5, 13, 45, 7, 0, time.UTC)
	cases := []struct {
		name     string
		line     string
		category LogCategory
	}{
		{"red team loop", "RED_TEAM_LOOP iteration 3 phase recon", LogCategoryGeneral},
		{"tool selected", "TOOL_SELECTED tool=http_probe", LogCategoryTools},
		{"helper call", "Helper tool call: nmap", LogCategoryTools},
		{"helper success", "Helper tool execution success: nmap", LogCategoryTools},
		{"chat message", `LLM_CHAT_MESSAGE role=assistant text="hi"`, LogCategoryChat},
		{"tool error", "http_probe failed: TOOL_ERROR connection refused", LogCategoryErrors},
		{"plain", "scanning host 10.0.0.1", LogCategoryGeneral},
		{"error word", "request returned error 500", LogCategoryErrors},
		{"fatal word", "process fatal exit", LogCategoryErrors},
		{"analysis failed", "Analysis failed: timeout", LogCategoryErrors},
		{"tool summary", `TOOL_EXECUTION_SUMMARY tool=http_probe target=127.0.0.1 summary="ok"`, LogCategoryTools},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := ParseLogLine(tc.line, now)
			if entry.Category != tc.category {
				t.Fatalf("category = %q, want %q", entry.Category, tc.category)
			}
			// Raw-text contract: plain timestamp prefix + the untouched line,
			// no ANSI escape bytes anywhere (presentation lives in the Web UI).
			if entry.Text != "13:45:07 "+tc.line {
				t.Fatalf("text = %q, want plain timestamp + raw line", entry.Text)
			}
			if strings.ContainsRune(entry.Text, '\x1b') {
				t.Fatalf("text carries ANSI escapes: %q", entry.Text)
			}
		})
	}
}

func TestNormalizeLogLine(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		keep bool
	}{
		{"kg update dropped", "2026/12/05 10:00:00 main KNOWLEDGE_GRAPH_UPDATE sent", "", false},
		{"cookie noise dropped", "net/http: invalid Cookie.Value; dropping invalid bytes", "", false},
		{"invalid byte noise dropped", "net/http: invalid byte in Cookie.Value", "", false},
		{"empty dropped", "\r\n", "", false},
		{"charm prefix stripped", "2026/12/05 10:00:00 INFO starting up", "starting up", true},
		{"plain kept", "plain message", "plain message", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, keep := NormalizeLogLine(tc.in)
			if keep != tc.keep {
				t.Fatalf("keep = %v, want %v", keep, tc.keep)
			}
			if got != tc.want {
				t.Fatalf("line = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLogEntryJSONShape(t *testing.T) {
	b, err := json.Marshal(LogEntry{Category: LogCategoryTools, Text: "hi"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(b) != `{"category":"tools","text":"hi"}` {
		t.Fatalf("wire shape changed: %s", b)
	}
	var back LogEntry
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back != (LogEntry{Category: LogCategoryTools, Text: "hi"}) {
		t.Fatalf("round trip mismatch: %+v", back)
	}
}

func TestWorkerEventJSONShape(t *testing.T) {
	log := WorkerEvent{Type: EventLog, Entry: LogEntry{Category: LogCategoryChat, Text: "hello"}}
	b, err := json.Marshal(log)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"type":"log","entry":{"category":"chat","text":"hello"}}`
	if string(b) != want {
		t.Fatalf("log event = %s, want %s", b, want)
	}

	var back WorkerEvent
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Type != EventLog || back.Entry.Text != "hello" {
		t.Fatalf("round trip mismatch: %+v", back)
	}
}

func TestScanSummaryJSONOmitRules(t *testing.T) {
	s := ScanSummary{ID: "s1", Target: "http://x", Provider: "openrouter", Model: "openai/gpt-4o", Status: StatusRunning, ReportReady: false}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, absent := range []string{"finished_at", "error", "result"} {
		if strings.Contains(string(b), absent) {
			t.Fatalf("running summary should omit %s: %s", absent, b)
		}
	}
	if !strings.Contains(string(b), `"report_ready":false`) {
		t.Fatalf("summary missing report_ready: %s", b)
	}
}

func TestScanStatusTerminal(t *testing.T) {
	if StatusRunning.Terminal() {
		t.Fatal("running must not be terminal")
	}
	for _, s := range []ScanStatus{StatusFinished, StatusError, StatusStopped} {
		if !s.Terminal() {
			t.Fatalf("%q must be terminal", s)
		}
	}
}
