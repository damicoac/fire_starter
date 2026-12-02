package tui

import (
	"strings"
	"testing"
)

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

func TestReportTextCachingAndEmptyState(t *testing.T) {
	m := Model{}
	if got := m.reportText(); !strings.Contains(got, noReportEmptyState) {
		t.Fatalf("empty report missing empty state: %q", got)
	}

	m = Model{finalReport: "# Final Report\n\ncontents", width: 80}
	got := m.reportText()
	if !strings.Contains(got, "Final Report") {
		t.Fatalf("reportText missing heading:\n%s", got)
	}
	if m.reportRenderer == nil || m.reportWidth != 80 {
		t.Fatalf("renderer not cached: %+v", m.reportRenderer)
	}

	// Width change triggers a rebuild and re-render.
	m.width = 100
	got = m.reportText()
	if m.reportWidth != 100 {
		t.Fatalf("width change did not rebuild renderer: %d", m.reportWidth)
	}
	if !strings.Contains(got, "Final Report") {
		t.Fatalf("re-rendered report missing heading:\n%s", got)
	}
}
