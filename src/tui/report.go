package tui

import (
	"strings"

	"github.com/charmbracelet/glamour"
)

const noReportEmptyState = "No final report yet — it appears when the agent finishes."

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

// reportText returns the followed scan's report rendered for the current
// width: the fetched markdown when available, the finished one-liner as
// fallback, or a muted placeholder. The glamour renderer is cached on the
// Model and rebuilt only when the width changes; rendering failures fall
// back to the raw markdown.
func (m *Model) reportText() string {
	if strings.TrimSpace(m.reportMD) != "" {
		return m.renderMarkdown(m.reportMD)
	}
	if strings.TrimSpace(m.finalReport) != "" {
		return m.renderMarkdown("--- Final Report ---\n" + m.finalReport)
	}
	if m.reportMissed {
		return mutedStyle.Render("report not ready")
	}
	return mutedStyle.Render(noReportEmptyState)
}

// renderMarkdown renders md through the cached glamour renderer.
func (m *Model) renderMarkdown(md string) string {
	if m.reportRenderer == nil || m.reportWidth != m.width {
		r, err := glamour.NewTermRenderer(
			glamour.WithAutoStyle(),
			glamour.WithWordWrap(max(20, m.width-4)),
		)
		if err != nil {
			return md
		}
		m.reportRenderer = r
		m.reportWidth = m.width
	}
	out, err := m.reportRenderer.Render(md)
	if err != nil {
		return md
	}
	return out
}

// refreshReport sets the report viewport content, hard-wrapped to the
// viewport width so long unbroken tokens cannot shear the pane off screen.
func (m *Model) refreshReport() {
	m.reportViewport.SetContent(hardWrap(m.reportText(), max(1, m.reportViewport.Width)))
}
