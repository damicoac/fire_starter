package tui

import (
	"strings"
	"testing"
	"time"

	"fire_starter/src/api"

	tea "github.com/charmbracelet/bubbletea"
)

var renderTestTime = time.Date(2026, 12, 5, 13, 45, 7, 0, time.UTC)

// TestRenderLogEntryBadges pins the presentation port: the raw-text entry
// produced by api.ParseLogLine gets today's badges and ANSI colors back at
// display time.
func TestRenderLogEntryBadges(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		require []string
	}{
		{"helper call", "13:45:07 Helper tool call: nmap", []string{"HELPER_TOOL_CALL", "\x1b["}},
		{"helper success", "13:45:07 Helper tool execution success: nmap", []string{"HELPER_TOOL_SUCCESS", "\x1b["}},
		{"tool selected", "13:45:07 TOOL_SELECTED tool=http_probe", []string{"TOOL_SELECTED", "\x1b["}},
		{"loop", "13:45:07 RED_TEAM_LOOP iteration 3 phase recon", []string{"RED_TEAM_LOOP", "\x1b["}},
		{"tool error", "13:45:07 http_probe failed: TOOL_ERROR connection refused", []string{"ERROR", "\x1b["}},
		{"error word", "13:45:07 request returned error 500", []string{"ERROR", "\x1b["}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := parseForRenderTest(tc.line)
			got := RenderLogEntry(entry)
			for _, want := range tc.require {
				if !strings.Contains(got, want) {
					t.Fatalf("render %q missing %q:\n%s", tc.line, want, got)
				}
			}
			// The raw marker that the badge replaces must not survive
			// verbatim for the replaced-only markers.
			if tc.name == "helper call" && strings.Contains(got, "Helper tool call:") {
				t.Fatalf("helper marker not replaced with badge:\n%s", got)
			}
		})
	}
}

func parseForRenderTest(line string) LogEntry {
	// Strip the timestamp prefix and re-run classification so the entry is
	// exactly what api.ParseLogLine would produce for that raw line.
	return api.ParseLogLine(strings.TrimPrefix(line, "13:45:07 "), renderTestTime)
}

func TestRenderLogEntryDimsTimestamp(t *testing.T) {
	entry := api.ParseLogLine("scanning host 10.0.0.1", renderTestTime)
	got := RenderLogEntry(entry)
	if !strings.HasPrefix(got, "\x1b[") {
		t.Fatalf("timestamp not dimmed: %q", got)
	}
	if !strings.Contains(got, "13:45:07") || !strings.Contains(got, "scanning host 10.0.0.1") {
		t.Fatalf("render lost timestamp or line: %q", got)
	}
}

func TestRenderLogEntryChatUnquote(t *testing.T) {
	entry := api.ParseLogLine(`LLM_CHAT_MESSAGE role=assistant text="line one\nline two \"quoted\""`, renderTestTime)
	got := RenderLogEntry(entry)
	if !strings.Contains(got, "\x1b[") {
		t.Fatalf("chat render lost ANSI: %q", got)
	}
	for _, want := range []string{"line one", "line two", "quoted", "\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("chat render %q missing %q", got, want)
		}
	}
}

func TestRenderLogEntryChatUnquoteFailureFallsBack(t *testing.T) {
	entry := api.ParseLogLine(`LLM_CHAT_MESSAGE role=assistant text="unterminated`, renderTestTime)
	got := RenderLogEntry(entry)
	if !strings.Contains(got, "LLM_CHAT_MESSAGE") {
		t.Fatalf("fallback lost raw marker: %q", got)
	}
}

func TestRenderLogEntryToolSummary(t *testing.T) {
	entry := api.ParseLogLine(`TOOL_EXECUTION_SUMMARY tool=http_probe target=127.0.0.1 summary="status 200\nbody ok"`, renderTestTime)
	got := RenderLogEntry(entry)
	for _, want := range []string{"TOOL_EXECUTION_SUMMARY", "http_probe", "127.0.0.1", "status 200", "body ok", "\x1b["} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary render missing %q:\n%s", want, got)
		}
	}
	if !strings.Contains(got, "(http_probe on 127.0.0.1)") {
		t.Fatalf("summary header missing tool/target pair:\n%s", got)
	}
}

// TestRenderLogEntryWithoutTimestamp covers TUI-synthesized entries (report
// banners, error notices): no clock prefix, no badge invented.
func TestRenderLogEntryWithoutTimestamp(t *testing.T) {
	got := RenderLogEntry(LogEntry{Category: LogCategoryGeneral, Text: "plain progress note"})
	if got != "plain progress note" {
		t.Fatalf("plain entry mutated: %q", got)
	}
}

// TestFormatLogTextCollapsesRenderedSummary drives the full refreshLogs
// chain: the rendered TOOL_EXECUTION_SUMMARY entry keeps its collapsible
// header when collapsed and shows the bordered body when expanded.
func TestFormatLogTextCollapsesRenderedSummary(t *testing.T) {
	entry := api.ParseLogLine(`TOOL_EXECUTION_SUMMARY tool=http_probe target=127.0.0.1 summary="status 200\nbody ok"`, renderTestTime)

	collapsed := formatLogText(entry, true)
	if strings.Contains(collapsed, "body ok") {
		t.Fatalf("collapsed summary leaked body: %q", collapsed)
	}
	if !strings.Contains(collapsed, "TOOL_EXECUTION_SUMMARY") {
		t.Fatalf("collapsed summary lost header: %q", collapsed)
	}
	if strings.Contains(collapsed, "\n") {
		t.Fatalf("collapsed summary kept multiple lines: %q", collapsed)
	}

	expanded := formatLogText(entry, false)
	if !strings.Contains(expanded, "body ok") {
		t.Fatalf("expanded summary lost body: %q", expanded)
	}
}

// TestRefreshLogsChainRendersSummary runs the live log path end to end:
// LogMsg on the Logs tab must land a rendered, collapsible summary in the
// viewport content.
func TestRefreshLogsChainRendersSummary(t *testing.T) {
	m := NewAppModel(nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("2")) // Logs tab
	m = updated.(Model)

	entry := api.ParseLogLine(`TOOL_EXECUTION_SUMMARY tool=http_probe target=127.0.0.1 summary="status 200\nbody ok"`, renderTestTime)
	updated, _ = m.Update(LogMsg{Entry: entry})
	m = updated.(Model)

	joined := strings.Join(m.visibleLogs, "\n")
	for _, want := range []string{"TOOL_EXECUTION_SUMMARY", "http_probe"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("viewport missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "body ok") {
		t.Fatalf("collapsed viewport leaked summary body:\n%s", joined)
	}

	m.collapsedSummaries = false
	m.refreshLogs(true)
	joined = strings.Join(m.visibleLogs, "\n")
	if !strings.Contains(joined, "body ok") {
		t.Fatalf("expanded viewport lost summary body:\n%s", joined)
	}
}
