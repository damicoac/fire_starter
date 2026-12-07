package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func TestFilterLogsByCategory(t *testing.T) {
	entries := []LogEntry{
		{Category: LogCategoryGeneral, Text: "general"},
		{Category: LogCategoryTools, Text: "tool"},
		{Category: LogCategoryChat, Text: "chat"},
		{Category: LogCategoryErrors, Text: "error"},
	}

	got := filterLogs(entries, LogCategoryTools, false)
	if len(got) != 1 || got[0] != "tool" {
		t.Fatalf("filterLogs tools = %v, want [tool]", got)
	}

	got = filterLogs(entries, LogCategoryGeneral, false)
	if len(got) != 4 {
		t.Fatalf("filterLogs all length = %d, want 4", len(got))
	}
}

func TestFilterLogsCollapsesToolSummaries(t *testing.T) {
	entries := []LogEntry{{
		Category: LogCategoryTools,
		Text:     "12:00:00 TOOL_EXECUTION_SUMMARY\nbody line",
	}}

	got := filterLogs(entries, LogCategoryTools, true)
	if len(got) != 1 {
		t.Fatalf("filterLogs collapsed length = %d, want 1", len(got))
	}
	if strings.Contains(got[0], "body line") {
		t.Fatalf("expected collapsed summary to hide body, got %q", got[0])
	}
}

func TestParseKGIncludesVulnerabilityStatuses(t *testing.T) {
	data := []byte(`{
		"targets": {
			"app.example.com": {
				"value": "app.example.com",
				"type": "url",
				"score": 3,
				"current_phase": "vulnerability-analysis",
				"vulnerabilities": ["Candidate fallback"]
			}
		},
		"vulnerability_records": [
			{"TargetDomain": "app.example.com", "Finding": "Confirmed SQL injection", "Status": "confirmed", "Severity": "high"},
			{"TargetDomain": "app.example.com", "Finding": "Server header", "Status": "informational", "Severity": "informational"}
		]
	}`)

	targets := parseKG(data, nil)
	if len(targets) != 1 {
		t.Fatalf("expected one target, got %#v", targets)
	}
	if len(targets[0].VulnerabilityDetails) != 2 {
		t.Fatalf("expected vulnerability details with statuses, got %#v", targets[0].VulnerabilityDetails)
	}
	if targets[0].VulnerabilityDetails[0].Status != "confirmed" || targets[0].VulnerabilityDetails[0].Severity != "high" || targets[0].VulnerabilityDetails[0].Finding != "Confirmed SQL injection" {
		t.Fatalf("unexpected first vulnerability detail: %#v", targets[0].VulnerabilityDetails[0])
	}
}

func seededModel(t *testing.T) Model {
	t.Helper()
	m := NewAppModel(nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(Model)

	updated, _ = m.Update(LogMsg{Entry: LogEntry{Category: LogCategoryGeneral, Text: "startup line"}})
	m = updated.(Model)

	updated, _ = m.Update(KGUpdateMsg{Data: []byte(`{
		"targets": {
			"app.example.com": {
				"value": "app.example.com",
				"type": "url",
				"score": 3,
				"current_phase": "exploitation",
				"open_ports": [80, 443],
				"tokens": ["tok_abc"],
				"credentials": [{"username": "alice", "password": "s3cr3t"}]
			}
		},
		"vulnerability_records": [
			{"TargetDomain": "app.example.com", "Finding": "Confirmed SQL injection", "Status": "confirmed", "Severity": "critical"}
		]
	}`)})
	return updated.(Model)
}

func keyMsg(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func TestNumberKeysSwitchTabs(t *testing.T) {
	m := seededModel(t)

	for i, key := range []string{"1", "2", "3", "4", "5", "6"} {
		updated, _ := m.Update(keyMsg(key))
		m = updated.(Model)
		if m.activeTab != tab(i) {
			t.Fatalf("press %q: activeTab = %d, want %d", key, m.activeTab, i)
		}
		if view := m.View(); !strings.Contains(view, tabLabels[i]) {
			t.Fatalf("view after %q missing tab label %q", key, tabLabels[i])
		}
	}
}

func TestTabKeyCyclesTabs(t *testing.T) {
	m := seededModel(t)

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = updated.(Model)
	if m.activeTab != tabLogs {
		t.Fatalf("tab: activeTab = %d, want %d", m.activeTab, tabLogs)
	}

	// Five more tabs wrap back to Scans.
	for i := 0; i < 5; i++ {
		updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
		m = updated.(Model)
	}
	if m.activeTab != tabScans {
		t.Fatalf("tab cycle: activeTab = %d, want %d", m.activeTab, tabScans)
	}

	// shift+tab wraps backwards to Report.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	m = updated.(Model)
	if m.activeTab != tabReport {
		t.Fatalf("shift+tab: activeTab = %d, want %d", m.activeTab, tabReport)
	}
}

func TestHelpOverlayToggle(t *testing.T) {
	m := seededModel(t)

	updated, _ := m.Update(keyMsg("?"))
	m = updated.(Model)
	if !m.showHelp {
		t.Fatalf("'?' did not open the overlay")
	}
	view := m.View()
	if !strings.Contains(view, "switch tab") || !strings.Contains(view, "reveal secrets") {
		t.Fatalf("overlay missing full help:\n%s", view)
	}

	// The overlay captures keys: 'q' dismisses instead of quitting.
	updated, cmd := m.Update(keyMsg("q"))
	m = updated.(Model)
	if m.showHelp {
		t.Fatalf("'q' did not dismiss the overlay")
	}
	if cmd != nil {
		t.Fatalf("'q' under the overlay returned a cmd (would quit)")
	}
}

func TestQuitKeyQuits(t *testing.T) {
	m := seededModel(t)
	updated, cmd := m.Update(keyMsg("q"))
	m = updated.(Model)
	if cmd == nil {
		t.Fatalf("'q' returned no cmd")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("'q' cmd is not tea.Quit")
	}
	_ = m
}

func TestTopBarShowsCounters(t *testing.T) {
	m := seededModel(t)
	view := m.topBarView()

	for _, expected := range []string{
		"🔥 Fire Starter",
		"Targets 1",
		"critical 1",
		"Exploit", // phase breakdown badge (padded, count follows)
	} {
		if !strings.Contains(view, expected) {
			t.Errorf("top bar missing %q in:\n%s", expected, view)
		}
	}

	empty := NewAppModel(nil)
	updated, _ := empty.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	empty = updated.(Model)
	if view := empty.topBarView(); !strings.Contains(view, "Targets 0") || !strings.Contains(view, "Vulns 0") {
		t.Fatalf("empty top bar missing zero counters: %q", view)
	}
}

// applyReportCmds executes a key press's returned cmd and applies any
// reportRenderedMsg it produces, mirroring what the bubbletea runtime does.
func applyReportCmds(m Model, cmd tea.Cmd) Model {
	for _, msg := range runCmd(cmd) {
		if r, ok := msg.(reportRenderedMsg); ok {
			updated, _ := m.Update(r)
			m = updated.(Model)
		}
	}
	return m
}

func TestViewPerTabSeededContent(t *testing.T) {
	m := seededModel(t)

	cases := []struct {
		key      string
		expected []string
	}{
		{"2", []string{"Execution Log", "startup line"}},
		{"3", []string{"app.example.com", "Open Ports", "80, 443", "alice:••••••", "P ports"}},
		{"4", []string{"Sitemap — target 1/1: app.example.com", "/"}},
		{"5", []string{"Severity", "Confirmed SQL injection"}},
		{"6", []string{noReportEmptyState}},
	}
	for _, tc := range cases {
		updated, cmd := m.Update(keyMsg(tc.key))
		m = applyReportCmds(updated.(Model), cmd)
		view := m.View()
		for _, exp := range tc.expected {
			if !strings.Contains(view, exp) {
				t.Errorf("tab %q view missing %q", tc.key, exp)
			}
		}
	}

	// Secrets stay masked until 'm' toggles reveal on the Targets tab.
	updated, _ := m.Update(keyMsg("3"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("m"))
	m = updated.(Model)
	if view := m.View(); !strings.Contains(view, "alice:s3cr3t") {
		t.Fatalf("reveal toggle did not expose credentials:\n%s", view)
	}
}

func TestViewPerTabEmptyStates(t *testing.T) {
	m := NewAppModel(nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(Model)

	cases := []struct {
		key  string
		want string
	}{
		{"3", noTargetsEmptyState},
		{"4", noSitemapEmptyState},
		{"5", noFindingsEmptyState},
		{"6", noReportEmptyState},
	}
	for _, tc := range cases {
		updated, cmd := m.Update(keyMsg(tc.key))
		m = applyReportCmds(updated.(Model), cmd)
		if view := m.View(); !strings.Contains(view, tc.want) {
			t.Errorf("tab %q missing empty state %q", tc.key, tc.want)
		}
	}
}

func TestAgentFinishedRendersReport(t *testing.T) {
	m := seededModel(t)
	updated, cmd := m.Update(AgentFinishedMsg{Report: "# Engagement Done\n\nsummary text"})
	m = updated.(Model)
	// The render now runs off the Update path: execute the returned batch
	// (the stream-listener leaf needs a token to unblock) and apply the
	// rendered report like the runtime would.
	m.streamCh <- tea.QuitMsg{}
	for _, msg := range runCmd(cmd) {
		if r, ok := msg.(reportRenderedMsg); ok {
			updated, _ = m.Update(r)
			m = updated.(Model)
		}
	}

	updated, _ = m.Update(keyMsg("6"))
	m = updated.(Model)
	view := m.View()
	if !strings.Contains(view, "Engagement Done") {
		t.Fatalf("report tab missing rendered report:\n%s", view)
	}

	// The final report is also appended to the logs.
	updated, _ = m.Update(keyMsg("2"))
	m = updated.(Model)
	if view := m.View(); !strings.Contains(view, "Final Report") {
		t.Fatalf("logs tab missing final report entry:\n%s", view)
	}
	if !m.finished {
		t.Fatalf("finished flag not set")
	}
}

func TestTabBarClickSwitchesTabs(t *testing.T) {
	m := seededModel(t)

	// Click on the row of the tab bar, at the start of the second segment.
	x := lipgloss.Width(m.tabBarSegments()[0]) + 3
	updated, _ := m.Update(tea.MouseMsg(tea.MouseEvent{
		Type:   tea.MouseLeft,
		Button: tea.MouseButtonLeft,
		Action: tea.MouseActionPress,
		X:      x,
		Y:      m.height - 2,
	}))
	m = updated.(Model)
	if m.activeTab != tabLogs {
		t.Fatalf("tab bar click: activeTab = %d, want %d", m.activeTab, tabLogs)
	}
}

func TestKGUpdatePreservesSelections(t *testing.T) {
	m := seededModel(t)

	// Move the targets list to the (only) item and the site cursor to /api.
	updated, _ := m.Update(keyMsg("2"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("j"))
	m = updated.(Model)
	listIdx := m.targetsList.Index()

	updated, _ = m.Update(keyMsg("3"))
	m = updated.(Model)
	m.site.cursor = 0 // root
	siteCursor := m.site.cursor

	// Second KG update with the same target keeps selections stable.
	updated, _ = m.Update(KGUpdateMsg{Data: []byte(`{
		"targets": {
			"app.example.com": {"value": "app.example.com", "type": "url", "score": 9, "current_phase": "reporting"}
		}
	}`)})
	m = updated.(Model)

	if m.targetsList.Index() != listIdx {
		t.Fatalf("list index drifted: %d -> %d", listIdx, m.targetsList.Index())
	}
	if m.site.cursor != siteCursor {
		t.Fatalf("site cursor drifted: %d -> %d", siteCursor, m.site.cursor)
	}
	if len(m.findingsTable.Rows()) != 0 {
		t.Fatalf("findings rows not refreshed on KG update")
	}
}

func TestLogFilterAndGroupKeysAreGlobal(t *testing.T) {
	m := seededModel(t)

	// f cycles the log filter while another tab is active.
	updated, _ := m.Update(keyMsg("4")) // sitemap
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("f"))
	m = updated.(Model)
	if m.activeLogFilter != LogCategoryTools {
		t.Fatalf("f on sitemap: activeLogFilter = %v, want tools", m.activeLogFilter)
	}

	// g toggles summary grouping while another tab is active.
	updated, _ = m.Update(keyMsg("g"))
	m = updated.(Model)
	if m.collapsedSummaries {
		t.Fatalf("g on sitemap did not toggle collapsedSummaries")
	}

	// The logs pane reflects both states once its tab is active again.
	updated, _ = m.Update(keyMsg("2"))
	m = updated.(Model)
	view := m.View()
	if !strings.Contains(view, "filter: Tools") {
		t.Errorf("logs pane missing filter state:\n%s", view)
	}
	if !strings.Contains(view, "expanded") {
		t.Errorf("logs pane missing expanded group state:\n%s", view)
	}
}

func TestShortHelpShowsLogHints(t *testing.T) {
	m := seededModel(t)
	view := m.View()
	if !strings.Contains(view, "log filter") {
		t.Errorf("footer missing f hint:\n%s", view)
	}

	// The grouping hint lives in the full-help overlay to keep the footer
	// line inside ~100 columns.
	updated, _ := m.Update(keyMsg("?"))
	m = updated.(Model)
	if view := m.View(); !strings.Contains(view, "group summaries") {
		t.Errorf("full help overlay missing g hint:\n%s", view)
	}
}

// TestReplayBatchesLogUpdates guards E2: during a StreamResetMsg replay each
// LogMsg only stashes into allLogs (no per-entry wrapping, no viewport
// churn), and pollTickMsg ends the replay with a single refresh.
func TestReplayBatchesLogUpdates(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)

	// Follow the Logs tab so the replay ends on a visible pane.
	updated, _ := m.Update(keyMsg("2"))
	m = updated.(Model)

	updated, _ = m.Update(StreamResetMsg{Gen: m.streamGen})
	m = updated.(Model)
	if !m.replaying {
		t.Fatal("StreamResetMsg did not set the replaying flag")
	}

	// Replay entries stash into allLogs; the logs pane stays untouched.
	for i := range 3 {
		updated, _ = m.Update(LogMsg{Gen: m.streamGen, Entry: LogEntry{Category: LogCategoryGeneral, Text: fmt.Sprintf("replayed %d", i)}})
		m = updated.(Model)
	}
	if len(m.allLogs) != 3 {
		t.Fatalf("allLogs = %d entries during replay, want 3", len(m.allLogs))
	}
	if len(m.visibleLogs) != 1 || !strings.Contains(m.visibleLogs[0], "No log entries") {
		t.Fatalf("replay churned the logs pane: %q", m.visibleLogs)
	}
	if m.logsViewport.TotalLineCount() != 1 {
		t.Fatalf("viewport holds %d lines during replay, want the single placeholder", m.logsViewport.TotalLineCount())
	}

	// pollTickMsg ends the replay and repopulates in one pass. A manual
	// (FromTick:false) tick ends it without re-arming the poll chain.
	updated, cmd := m.Update(pollTickMsg{})
	m = updated.(Model)
	if cmd != nil {
		t.Fatalf("manual pollTickMsg re-armed a command (%T)", cmd)
	}
	if m.replaying {
		t.Fatal("pollTickMsg did not clear the replaying flag")
	}
	if len(m.visibleLogs) != 3 {
		t.Fatalf("visibleLogs = %d lines after replay, want 3", len(m.visibleLogs))
	}
	for i, line := range m.visibleLogs {
		if !strings.Contains(line, fmt.Sprintf("replayed %d", i)) {
			t.Fatalf("visibleLogs[%d] = %q, want replayed %d", i, line, i)
		}
	}
}
