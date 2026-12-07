package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"fire_starter/src/matrix"
)

func TestResizeTinyTerminal(t *testing.T) {
	m := NewAppModel(nil)
	for _, size := range []tea.WindowSizeMsg{
		{Width: 30, Height: 8},
		{Width: 20, Height: 6},
		{Width: 200, Height: 50},
		{Width: 30, Height: 8},
	} {
		updated, _ := m.Update(size)
		m = updated.(Model)
		view := m.View()
		if h := lipgloss.Height(view); h != size.Height {
			t.Fatalf("view height = %d, want %d at %dx%d", h, size.Height, size.Width, size.Height)
		}
		if strings.Contains(view, "panic") {
			t.Fatalf("view contains panic at %dx%d", size.Width, size.Height)
		}
	}
	// All tabs render at exactly size.Height (no clamp-eaten rows) and
	// without crashing at a tiny size.
	for _, key := range []string{"1", "2", "3", "4", "5", "6"} {
		updated, _ := m.Update(keyMsg(key))
		m = updated.(Model)
		view := m.View()
		if h := lipgloss.Height(view); h != m.height {
			t.Fatalf("tab %q view height = %d, want %d at %dx%d:\n%s", key, h, m.height, m.width, m.height, view)
		}
		if strings.Contains(view, "panic") {
			t.Fatalf("tab %q view contains panic at %dx%d", key, m.width, m.height)
		}
	}

	// 30x8 is the smallest degenerate height (contentHeight == 2): the
	// Targets pane must fit its budget so the clamp cannot eat the tab bar
	// or the help line.
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 30, Height: 8})
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("3"))
	m = updated.(Model)
	view := m.View()
	for _, expected := range []string{"Report", "quit"} {
		if !strings.Contains(view, expected) {
			t.Fatalf("tab 3 at 30x8 lost %q:\n%s", expected, view)
		}
	}
	// Both panes must close their bottom borders on the same row.
	pairs := 0
	for _, line := range strings.Split(view, "\n") {
		if n := strings.Count(line, "╰"); n == 2 {
			pairs++
		}
	}
	if pairs != 1 {
		t.Fatalf("tab 3 at 30x8: %d rows with paired bottom borders, want 1:\n%s", pairs, view)
	}
}

func TestFindingsFilterWithCursorBeyondFilteredRows(t *testing.T) {
	m := seededModel(t)
	updated, _ := m.Update(keyMsg("5"))
	m = updated.(Model)

	// Move the table cursor to the last row, then cycle the status filter to
	// a status whose row set is shorter than the cursor.
	m.findingsTable.SetCursor(len(m.findingsTable.Rows()) - 1)
	updated, _ = m.Update(keyMsg("s"))
	m = updated.(Model)
	if m.findingsStatusFilter != "confirmed" {
		t.Fatalf("status filter = %q, want confirmed", m.findingsStatusFilter)
	}
	view := m.View() // must not panic; detail falls back to row 0
	if !strings.Contains(view, "Confirmed SQL injection") {
		t.Fatalf("detail did not fall back to first filtered row:\n%s", view)
	}
}

func TestKGUpdateShrinkingTargetsClampsSelections(t *testing.T) {
	twoTargets := []byte(`{
		"targets": {
			"a.example.com": {"value": "a.example.com", "type": "url", "score": 5, "current_phase": "reconnaissance"},
			"b.example.com": {"value": "b.example.com", "type": "url", "score": 1, "current_phase": "reporting"}
		}
	}`)
	m := NewAppModel(nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(Model)
	updated, _ = m.Update(KGUpdateMsg{Data: twoTargets})
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("3"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("j"))
	m = updated.(Model)
	if m.targetsList.Index() != 1 {
		t.Fatalf("list index = %d, want 1", m.targetsList.Index())
	}
	m.site.targetIdx = 1
	m.site.cursor = 0

	// Shrink back to one target: selections must clamp, not crash.
	updated, _ = m.Update(KGUpdateMsg{Data: []byte(`{
		"targets": {"a.example.com": {"value": "a.example.com", "type": "url", "score": 9, "current_phase": "reporting"}}
	}`)})
	m = updated.(Model)
	if m.targetsList.Index() != 0 {
		t.Fatalf("list index after shrink = %d, want 0", m.targetsList.Index())
	}
	if m.site.targetIdx != 0 {
		t.Fatalf("site targetIdx after shrink = %d, want 0", m.site.targetIdx)
	}
	for _, key := range []string{"3", "4", "5"} {
		updated, _ := m.Update(keyMsg(key))
		m = updated.(Model)
		_ = m.View()
	}
}

func TestSecretsMaskRestoredAfterToggleOff(t *testing.T) {
	m := seededModel(t)
	updated, _ := m.Update(keyMsg("3"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("m"))
	m = updated.(Model)
	if !strings.Contains(m.View(), "alice:s3cr3t") {
		t.Fatalf("secrets not revealed after first toggle")
	}
	updated, _ = m.Update(keyMsg("m"))
	m = updated.(Model)
	view := m.View()
	if !strings.Contains(view, "alice:••••••") || strings.Contains(view, "alice:s3cr3t") {
		t.Fatalf("secrets not re-masked after second toggle:\n%s", view)
	}
}

func TestTabAtRejectsNonTabBarRows(t *testing.T) {
	m := seededModel(t)
	if _, ok := m.tabAt(0, m.height-2); !ok {
		t.Fatalf("click on first segment should hit tabScans")
	}
	if _, ok := m.tabAt(0, 0); ok {
		t.Fatalf("click on the top bar row must not switch tabs")
	}
	if _, ok := m.tabAt(9999, m.height-2); ok {
		t.Fatalf("click far right of the tab bar must not hit a tab")
	}
}

func TestLogsArrivingOnOtherTabsAreNotLost(t *testing.T) {
	m := seededModel(t)
	updated, _ := m.Update(keyMsg("3"))
	m = updated.(Model)
	updated, _ = m.Update(LogMsg{Entry: LogEntry{Category: LogCategoryGeneral, Text: "arrived while away"}})
	m = updated.(Model)
	if strings.Contains(m.View(), "arrived while away") {
		t.Fatalf("log line rendered on a non-logs tab")
	}
	updated, _ = m.Update(keyMsg("2"))
	m = updated.(Model)
	if !strings.Contains(m.View(), "arrived while away") {
		t.Fatalf("log line lost after switching back to logs:\n%s", m.View())
	}
}

func TestViewHeightInvariantPerTab(t *testing.T) {
	m := seededModel(t)
	for _, key := range []string{"1", "2", "3", "4", "5", "6"} {
		updated, _ := m.Update(keyMsg(key))
		m = updated.(Model)
		view := m.View()
		if h := lipgloss.Height(view); h != m.height {
			t.Errorf("tab %q view height = %d, want %d", key, h, m.height)
		}
		for _, line := range strings.Split(view, "\n") {
			if w := lipgloss.Width(line); w > m.width {
				t.Errorf("tab %q line width %d exceeds %d: %q", key, w, m.width, line)
			}
		}
	}
}

func TestTopBarNeverExceedsTerminalWidth(t *testing.T) {
	// Enough targets/phases/severities to overflow a 100-cell top bar.
	targets := make([]KGTarget, 4)
	for i := range targets {
		targets[i] = KGTarget{
			Value:        fmt.Sprintf("target-%d.example.com", i),
			CurrentPhase: phaseOrder[i%len(phaseOrder)],
			VulnerabilityDetails: []KGVulnerability{
				{Finding: "finding", Status: "confirmed", Severity: "critical"},
				{Finding: "finding2", Status: "candidate", Severity: "medium"},
			},
		}
	}
	m := NewAppModel(nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(Model)
	updated, _ = m.Update(KGUpdateMsg{Data: kgJSONFor(targets)})
	m = updated.(Model)

	bar := m.topBarView()
	if w := lipgloss.Width(bar); w > m.width {
		t.Fatalf("top bar width %d exceeds %d", w, m.width)
	}
	lines := strings.Split(bar, "\n")
	if len(lines) != 2 {
		t.Fatalf("top bar lines = %d, want 2:\n%s", len(lines), bar)
	}
	// Line 2 carries the phase breakdown alone so it is never truncated away.
	wantPhase := phaseShortName(phaseOrder[0])
	if !strings.Contains(lines[1], wantPhase) {
		t.Fatalf("top bar line 2 missing phase badge %q: %q", wantPhase, lines[1])
	}
	if h := lipgloss.Height(m.View()); h != m.height {
		t.Fatalf("view height = %d, want %d", h, m.height)
	}
}

func TestTabBarClickFromFindingsTab(t *testing.T) {
	m := seededModel(t)
	updated, _ := m.Update(keyMsg("5"))
	m = updated.(Model)

	x := lipgloss.Width(m.tabBarSegments()[0]) + 3
	updated, _ = m.Update(tea.MouseMsg(tea.MouseEvent{
		Type:   tea.MouseLeft,
		Button: tea.MouseButtonLeft,
		Action: tea.MouseActionPress,
		X:      x,
		Y:      m.height - 2,
	}))
	m = updated.(Model)
	if m.activeTab != tabLogs {
		t.Fatalf("tab bar click from findings: activeTab = %d, want %d", m.activeTab, tabLogs)
	}
}

func TestDoubleResizePreservesFindingsCursor(t *testing.T) {
	m := seededModel(t)
	updated, _ := m.Update(keyMsg("5"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("j"))
	m = updated.(Model)
	cur := m.findingsTable.Cursor()

	updated, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(Model)
	if m.findingsTable.Cursor() != cur {
		t.Fatalf("findings cursor drifted across resize: %d -> %d", cur, m.findingsTable.Cursor())
	}
}

func TestCollapseStateIsPerTarget(t *testing.T) {
	smA := matrix.NewSiteMap("a.example.com")
	_ = smA.AddURL("http://a.example.com/api/users", "", 200, "", nil)
	smB := matrix.NewSiteMap("b.example.com")
	_ = smB.AddURL("http://b.example.com/api/users", "", 200, "", nil)

	st := newSiteTree([]KGTarget{
		{Value: "a.example.com", SiteMap: smA},
		{Value: "b.example.com", SiteMap: smB},
	}, 80)

	st.cursor = 1 // /api on target A
	st.toggleExpand()
	if rows := st.flatten(); len(rows) != 2 {
		t.Fatalf("target A /api not collapsed: %v", rows)
	}

	st.cycleTarget() // switch to B
	if rows := st.flatten(); len(rows) != 3 {
		t.Fatalf("collapse state bled into target B: %v", rows)
	}
}

func kgJSONFor(targets []KGTarget) []byte {
	var b strings.Builder
	b.WriteString(`{"targets":{`)
	for i, t := range targets {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "%q:{%q:%q,%q:%q,%q:%d,%q:%q}",
			t.Value, "value", t.Value, "type", "url", "score", 5, "current_phase", t.CurrentPhase)
	}
	b.WriteString(`}}`)
	return []byte(b.String())
}

// TestTargetsPaneClosesWithManyTargets guards the Targets-tab height budget:
// with more targets than fit the list pane, the view must stay exactly
// m.height tall, keep the tab bar and help line, and close both panes'
// bottom borders on the same row (exactly two ╰ runes on one line).
func TestTargetsPaneClosesWithManyTargets(t *testing.T) {
	targets := make([]KGTarget, 8)
	for i := range targets {
		targets[i] = KGTarget{
			Value:        fmt.Sprintf("host-%d.example.com", i),
			CurrentPhase: phaseOrder[i%len(phaseOrder)],
		}
	}
	m := NewAppModel(nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = updated.(Model)
	updated, _ = m.Update(KGUpdateMsg{Data: kgJSONFor(targets)})
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("3"))
	m = updated.(Model)

	view := m.View()
	if h := lipgloss.Height(view); h != m.height {
		t.Fatalf("targets view height = %d, want %d:\n%s", h, m.height, view)
	}
	for _, expected := range []string{"6 Report", "quit", "P ports"} {
		if !strings.Contains(view, expected) {
			t.Fatalf("targets view missing %q:\n%s", expected, view)
		}
	}

	bottomRows := 0
	for _, line := range strings.Split(view, "\n") {
		switch n := strings.Count(line, "╰"); {
		case n > 2:
			t.Fatalf("bottom border row has %d ╰ runes, want 2: %q", n, line)
		case n == 2:
			bottomRows++
		}
	}
	if bottomRows != 1 {
		t.Fatalf("found %d rows with paired ╰ bottom borders, want exactly 1 (panes must close on the same row):\n%s", bottomRows, view)
	}
}

// TestLongTokensStayWithinViewport seeds unbroken 300-character tokens into
// the logs, a finding, and the final report, then asserts every rendered
// line stays within the terminal width so the panes cannot soft-wrap past
// the screen edge.
func TestLongTokensStayWithinViewport(t *testing.T) {
	longToken := strings.Repeat("x", 300)
	m := seededModel(t)

	kgJSON := fmt.Sprintf(`{"targets":{"payload.example.com":{"value":"payload.example.com","type":"url","score":5,"current_phase":"exploitation"}},"vulnerability_records":[{"TargetDomain":"payload.example.com","Finding":"leaked %s","Status":"confirmed","Severity":"critical"}]}`, longToken)
	updated, _ := m.Update(KGUpdateMsg{Data: []byte(kgJSON)})
	m = updated.(Model)

	updated, _ = m.Update(LogMsg{Entry: LogEntry{Category: LogCategoryGeneral, Text: "token " + longToken}})
	m = updated.(Model)

	updated, _ = m.Update(AgentFinishedMsg{Report: "## Long\n\n" + longToken})
	m = updated.(Model)

	for _, key := range []string{"2", "3", "5", "6"} {
		updated, _ := m.Update(keyMsg(key))
		m = updated.(Model)
		view := m.View()
		if h := lipgloss.Height(view); h != m.height {
			t.Errorf("tab %q view height = %d, want %d", key, h, m.height)
		}
		for _, line := range strings.Split(view, "\n") {
			if w := lipgloss.Width(line); w > m.width {
				t.Errorf("tab %q line width %d exceeds %d: %q", key, w, m.width, line)
			}
		}
	}
}
