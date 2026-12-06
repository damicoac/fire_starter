package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/glamour"
)

const noReportEmptyState = "No final report yet — it appears when the agent finishes."

// reportRenderedMsg carries a glamour render of the report pane produced off
// the Update path, tagged with the width it was rendered for so a resize
// mid-render can re-issue the command instead of showing a mis-wrapped pane.
type reportRenderedMsg struct {
	Width int
	Text  string
}

// renderReport renders markdown through glamour, word-wrapped to width.
// Empty input short-circuits to "" without invoking glamour.
func renderReport(md string, width int) (string, error) {
	if md == "" {
		return "", nil
	}
	r, err := glamour.NewTermRenderer(
		glamour.WithAutoStyle(),
		glamour.WithWordWrap(width),
	)
	if err != nil {
		return "", err
	}
	return r.Render(md)
}

// renderMarkdown renders md through a fresh glamour renderer; render failures
// fall back to the raw markdown. Fresh renderers are fine now that rendering
// runs off the Update path.
func renderMarkdown(md string, width int) string {
	out, err := renderReport(md, width)
	if err != nil {
		return md
	}
	return out
}

// reportSource returns the raw markdown source for the report pane without
// rendering it: the fetched markdown when available, the finished one-liner
// as fallback, or "" when only a placeholder applies.
func (m *Model) reportSource() string {
	if strings.TrimSpace(m.reportMD) != "" {
		return m.reportMD
	}
	if strings.TrimSpace(m.finalReport) != "" {
		return "--- Final Report ---\n" + m.finalReport
	}
	return ""
}

// reportPlaceholder is the muted empty-state text shown when there is no
// report source.
func (m *Model) reportPlaceholder() string {
	if m.reportMissed {
		return mutedStyle.Render("report not ready")
	}
	return mutedStyle.Render(noReportEmptyState)
}

// refreshReportCmd captures the report source and width synchronously (cheap
// string selection only — no glamour on the Update path) and returns a
// command that renders off-path and delivers reportRenderedMsg for Update to
// apply.
func (m *Model) refreshReportCmd() tea.Cmd {
	source := m.reportSource()
	width := m.width
	placeholder := m.reportPlaceholder()
	return func() tea.Msg {
		text := placeholder
		if source != "" {
			text = renderMarkdown(source, max(20, width-4))
		}
		return reportRenderedMsg{Width: width, Text: text}
	}
}

// applyReportRender applies a rendered report to the viewport (hard-wrapped
// to the viewport width so long unbroken tokens cannot shear the pane off
// screen). A width moved mid-render re-issues the command instead. Honors a
// pending GotoTop request (set when the agent finished).
func (m *Model) applyReportRender(msg reportRenderedMsg) tea.Cmd {
	if msg.Width != m.width {
		return m.refreshReportCmd()
	}
	m.reportViewport.SetContent(hardWrap(msg.Text, max(1, m.reportViewport.Width)))
	if m.reportGotoTop {
		m.reportGotoTop = false
		m.reportViewport.GotoTop()
	}
	return nil
}
