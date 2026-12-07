package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// runCmd executes a tea.Cmd, unwrapping BatchMsg, and returns every produced
// message.
func runCmd(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	switch msg := cmd().(type) {
	case tea.BatchMsg:
		var msgs []tea.Msg
		for _, c := range msg {
			msgs = append(msgs, runCmd(c)...)
		}
		return msgs
	default:
		return []tea.Msg{msg}
	}
}

func TestRenderReportMarkdown(t *testing.T) {
	out, err := renderReport("# Engagement Summary\n\nBody text here.", 80)
	if err != nil {
		t.Fatalf("renderReport error: %v", err)
	}
	if strings.TrimSpace(out) == "" {
		t.Fatalf("renderReport returned empty output for markdown input")
	}
	if !strings.Contains(out, "Engagement Summary") {
		t.Fatalf("renderReport output missing heading text:\n%s", out)
	}
}

func TestRenderReportEmptyInput(t *testing.T) {
	out, err := renderReport("", 80)
	if err != nil {
		t.Fatalf("renderReport empty error: %v", err)
	}
	if out != "" {
		t.Fatalf("renderReport empty = %q, want empty", out)
	}
}

func TestReportRefreshCmdSelectsSource(t *testing.T) {
	m := Model{}
	msg := m.refreshReportCmd()().(reportRenderedMsg)
	if !strings.Contains(msg.Text, noReportEmptyState) {
		t.Fatalf("empty report missing empty state: %q", msg.Text)
	}

	// The finished one-liner is the fallback source and gets rendered.
	m = Model{finalReport: "# Final Report\n\ncontents", width: 80}
	msg = m.refreshReportCmd()().(reportRenderedMsg)
	if !strings.Contains(msg.Text, "Final Report") {
		t.Fatalf("fallback report missing heading: %q", msg.Text)
	}
	if msg.Width != 80 {
		t.Fatalf("msg.Width = %d, want the captured width 80", msg.Width)
	}

	// The fetched markdown wins over the one-liner.
	m = Model{reportMD: "# Fetched\n\nbody", finalReport: "# Final Report", width: 80}
	msg = m.refreshReportCmd()().(reportRenderedMsg)
	if !strings.Contains(msg.Text, "Fetched") || strings.Contains(msg.Text, "Final Report") {
		t.Fatalf("source selection ignored reportMD: %q", msg.Text)
	}
}

// TestReportRenderRunsOffUpdatePath asserts the glamour render is not part of
// Update: the fetched markdown only reaches the viewport after the returned
// command executed and its reportRenderedMsg was applied.
func TestReportRenderRunsOffUpdatePath(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)

	updated, cmd := m.Update(ReportFetchedMsg{Gen: m.streamGen, Content: "# Big Report\n\nbody text"})
	m = updated.(Model)
	if cmd == nil {
		t.Fatal("ReportFetchedMsg returned no render cmd")
	}
	if strings.Contains(m.reportViewport.View(), "Big Report") {
		t.Fatal("report viewport changed synchronously — glamour ran on the Update path")
	}

	var rendered reportRenderedMsg
	ok := false
	for _, msg := range runCmd(cmd) {
		if r, isR := msg.(reportRenderedMsg); isR {
			rendered, ok = r, true
		}
	}
	if !ok {
		t.Fatal("render cmd produced no reportRenderedMsg")
	}
	if rendered.Width != 100 || !strings.Contains(rendered.Text, "Big Report") {
		t.Fatalf("rendered msg = %+v", rendered)
	}

	updated, _ = m.Update(rendered)
	m = updated.(Model)
	if view := m.reportViewport.View(); !strings.Contains(view, "Big Report") {
		t.Fatalf("reportRenderedMsg did not populate the viewport:\n%s", view)
	}
}

// TestReportRenderWidthMovedMidRender: a resize while a render is in flight
// makes Update re-issue the command at the new width instead of applying the
// stale one.
func TestReportRenderWidthMovedMidRender(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	updated, cmd := m.Update(ReportFetchedMsg{Gen: m.streamGen, Content: "# W\n\ntext"})
	m = updated.(Model)

	// Resize while the render is "in flight".
	updated, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	m = updated.(Model)

	reissued := false
	for _, msg := range runCmd(cmd) {
		if _, isR := msg.(reportRenderedMsg); isR {
			updated, cmd2 := m.Update(msg)
			m = updated.(Model)
			if cmd2 == nil {
				t.Fatal("width moved mid-render: Update did not re-issue the render cmd")
			}
			msgs := runCmd(cmd2)
			if len(msgs) != 1 {
				t.Fatalf("re-issued cmd produced %d msgs, want 1", len(msgs))
			}
			fresh, isR := msgs[0].(reportRenderedMsg)
			if !isR || fresh.Width != 120 {
				t.Fatalf("re-render msg = %+v, want width 120", msgs[0])
			}
			updated, cmd3 := m.Update(fresh)
			m = updated.(Model)
			if cmd3 != nil {
				t.Fatalf("same-width render re-issued %v", cmd3)
			}
			reissued = true
		}
	}
	if !reissued {
		t.Fatal("no reportRenderedMsg observed from the original cmd")
	}
}

// TestReportGotoTopAfterFinish: AgentFinishedMsg requests the report pane to
// start at the top; the pending GotoTop is honored when the render lands.
func TestReportGotoTopAfterFinish(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	updated, cmd := m.Update(AgentFinishedMsg{Gen: m.streamGen, Report: "# Done\n\n" + strings.Repeat("filler\n", 200)})
	m = updated.(Model)
	if !m.reportGotoTop {
		t.Fatal("AgentFinishedMsg did not set the pending GotoTop")
	}

	// The batch carries a stream-listener cmd; unblock it with a token.
	m.streamCh <- tea.QuitMsg{}
	var rendered reportRenderedMsg
	for _, msg := range runCmd(cmd) {
		if r, isR := msg.(reportRenderedMsg); isR {
			rendered = r
		}
	}
	updated, _ = m.Update(rendered)
	m = updated.(Model)
	if m.reportGotoTop {
		t.Fatal("pending GotoTop not cleared")
	}
	if m.reportViewport.YOffset != 0 {
		t.Fatalf("viewport at offset %d after finish, want top", m.reportViewport.YOffset)
	}
}

// TestReportRenderLargeMarkdownOffPath: a 200KB report goes through the cmd
// without error, and Update itself stays instant (no glamour work on the
// Update path).
func TestReportRenderLargeMarkdownOffPath(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	md := "# Huge Report\n\n" + strings.Repeat("a paragraph with **emphasis** and text.\n\n", 6000) // ~230KB

	start := time.Now()
	updated, cmd := m.Update(ReportFetchedMsg{Gen: m.streamGen, Content: md})
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("Update took %v with a 200KB report — glamour on the Update path?", elapsed)
	}
	m = updated.(Model)
	if strings.Contains(m.reportViewport.View(), "Huge Report") {
		t.Fatal("report viewport changed synchronously")
	}

	var rendered reportRenderedMsg
	ok := false
	for _, msg := range runCmd(cmd) {
		if r, isR := msg.(reportRenderedMsg); isR {
			rendered, ok = r, true
		}
	}
	if !ok || rendered.Text == "" {
		t.Fatalf("200KB render failed: ok=%v text=%d bytes", ok, len(rendered.Text))
	}
}
