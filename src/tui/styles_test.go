package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestSeverityBadgeRendersLabel(t *testing.T) {
	badge := severityBadge("high")
	if !strings.Contains(badge, "high") {
		t.Fatalf("severityBadge(high) missing label: %q", badge)
	}

	// Unknown severities render with the 240 fallback color, not empty.
	unknown := severityBadge("catastrophic")
	if !strings.Contains(unknown, "catastrophic") {
		t.Fatalf("severityBadge(unknown) missing label: %q", unknown)
	}
	if severityColor("catastrophic") != lipgloss.Color("240") {
		t.Fatalf("severityColor(unknown) = %v, want 240", severityColor("catastrophic"))
	}

	// Palette lookups normalize case and whitespace.
	if severityColor("  High ") != lipgloss.Color("202") {
		t.Fatalf("severityColor normalization failed: %v", severityColor("  High "))
	}
}

func TestTruncateEllipsis(t *testing.T) {
	// Short strings pass through unchanged.
	if got := truncateEllipsis("short", 20); got != "short" {
		t.Fatalf("truncateEllipsis(short) = %q, want pass-through", got)
	}

	// Exactly-fitting strings are not truncated.
	if got := truncateEllipsis("12345", 5); got != "12345" {
		t.Fatalf("truncateEllipsis(exact fit) = %q, want unchanged", got)
	}

	// Long strings are cut to width and end with the ellipsis rune.
	long := strings.Repeat("x", 100)
	got := truncateEllipsis(long, 10)
	if lipgloss.Width(got) != 10 {
		t.Fatalf("truncateEllipsis width = %d, want 10 (got %q)", lipgloss.Width(got), got)
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("truncateEllipsis result lacks ellipsis: %q", got)
	}

	// ANSI escapes are preserved and do not count toward width.
	colored := "\x1b[31m" + long + "\x1b[0m"
	got = truncateEllipsis(colored, 10)
	if !strings.Contains(got, "\x1b[31m") || !strings.HasSuffix(got, "\x1b[0m") {
		t.Fatalf("truncateEllipsis dropped ANSI sequences: %q", got)
	}

	if got := truncateEllipsis("anything", 0); got != "" {
		t.Fatalf("truncateEllipsis(width 0) = %q, want empty", got)
	}
}

func TestPaneBorderActiveColor(t *testing.T) {
	active := paneBorder(true).GetBorderTopForeground()
	inactive := paneBorder(false).GetBorderTopForeground()
	if active != lipgloss.Color("205") || inactive != lipgloss.Color("238") {
		t.Fatalf("paneBorder colors active=%v inactive=%v, want 205/238", active, inactive)
	}
}
