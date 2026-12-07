package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/lipgloss"
)

func findingsTargets() []KGTarget {
	return []KGTarget{
		{
			Value: "b.example.com",
			VulnerabilityDetails: []KGVulnerability{
				{Finding: "Low finding", Status: "confirmed", Severity: "low"},
				{Finding: "Unknown sev finding", Status: "candidate", Severity: "weird"},
			},
		},
		{
			Value: "a.example.com",
			VulnerabilityDetails: []KGVulnerability{
				{Finding: "Zeta injection", Status: "confirmed", Severity: "high"},
				{Finding: "Alpha injection", Status: "confirmed", Severity: "high"},
				{Finding: "Info leak", Status: "informational", Severity: "informational"},
				{Finding: "RCE", Status: "confirmed", Severity: "Critical"},
			},
		},
	}
}

func severitiesOf(rows []findingRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = normalizeLabel(r.Severity)
	}
	return out
}

func TestCollectFindingsSeveritySortOrder(t *testing.T) {
	rows := collectFindings(findingsTargets())
	got := severitiesOf(rows)
	want := []string{"critical", "high", "high", "low", "informational", "weird"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("severity order = %v, want %v", got, want)
	}

	// Within equal severity: target asc, then finding asc.
	if rows[1].Target != "a.example.com" || rows[2].Finding != "Zeta injection" || rows[1].Finding != "Alpha injection" {
		t.Fatalf("tie-break order wrong: %+v", rows[1:3])
	}
}

func TestStatusFilterCycle(t *testing.T) {
	cycle := []string{"", "confirmed", "candidate", "informational", "disproven", ""}
	cur := ""
	for i, want := range cycle[1:] {
		cur = nextStatusFilter(cur)
		if cur != want {
			t.Fatalf("cycle step %d = %q, want %q", i, cur, want)
		}
	}
	if statusFilterLabel("") != "all" || statusFilterLabel("confirmed") != "confirmed" {
		t.Fatalf("statusFilterLabel broken")
	}

	m := Model{kgTargets: findingsTargets(), findingsStatusFilter: "confirmed"}
	m.refreshFindingRows()
	all := m.findingsRows()
	if len(all) != 4 {
		t.Fatalf("confirmed filter rows = %d, want 4", len(all))
	}
	for _, row := range all {
		if row[1] != "confirmed" {
			t.Fatalf("non-confirmed row in filtered set: %v", row)
		}
	}

	m.findingsStatusFilter = ""
	if got := len(m.findingsRows()); got != 6 {
		t.Fatalf("unfiltered rows = %d, want 6", got)
	}
}

func TestFindingsSeverityCellColored(t *testing.T) {
	m := Model{kgTargets: findingsTargets()}
	m.refreshFindingRows()
	rows := m.findingsRows()

	if !strings.Contains(rows[0][0], "38;5;196") { // critical
		t.Fatalf("critical cell not colored 196: %q", rows[0][0])
	}
	if !strings.Contains(rows[1][0], "38;5;202") { // high
		t.Fatalf("high cell not colored 202: %q", rows[1][0])
	}
	if !strings.Contains(rows[5][0], "38;5;240") { // unknown
		t.Fatalf("unknown severity cell not colored 240: %q", rows[5][0])
	}

	// End-to-end through the table renderer: the colored label survives
	// runewidth truncation inside bubbles v1.0.0.
	tm := newFindingsTable(140)
	tm.SetRows(rows)
	view := tm.View()
	if !strings.Contains(view, "critical") || !strings.Contains(view, "Alpha injection") {
		t.Fatalf("table view missing content:\n%s", view)
	}
	for _, line := range strings.Split(view, "\n") {
		if line == "" {
			continue
		}
		if w := lipgloss.Width(line); w > 140 {
			t.Fatalf("table line width %d exceeds 140: %q", w, line)
		}
	}
}

func TestRenderFindingDetailShowsFullText(t *testing.T) {
	f := findingRow{
		Target:   "a.example.com",
		Finding:  strings.Repeat("long finding text ", 10),
		Status:   "confirmed",
		Severity: "high",
	}
	detail := renderFindingDetail(f, 40)
	if !strings.Contains(detail, "long finding text") {
		t.Fatalf("detail missing finding text:\n%s", detail)
	}
	if len(strings.Split(strings.TrimSpace(detail), "\n")) < 4 {
		t.Fatalf("long finding not wrapped:\n%s", detail)
	}
	if !strings.Contains(detail, "a.example.com") || !strings.Contains(detail, "high") || !strings.Contains(detail, "confirmed") {
		t.Fatalf("detail missing badges/target:\n%s", detail)
	}
	for _, line := range strings.Split(detail, "\n") {
		if w := lipgloss.Width(line); w > 40 {
			t.Fatalf("detail line width %d exceeds 40: %q", w, line)
		}
	}
}

func TestFindingsHeaderBadges(t *testing.T) {
	header := findingsHeader(collectFindings(findingsTargets()), "confirmed")
	if !strings.Contains(header, "status: confirmed") {
		t.Fatalf("header missing active filter: %q", header)
	}
	// critical/high counts present, no informational badge when filter is by
	// status (counts stay global by design).
	if !strings.Contains(header, "critical 1") || !strings.Contains(header, "high 2") {
		t.Fatalf("header missing severity counts: %q", header)
	}

	empty := findingsHeader(nil, "")
	if !strings.Contains(empty, noFindingsEmptyState) {
		t.Fatalf("empty header missing empty state: %q", empty)
	}
}

func TestTableSetRowsClampsCursor(t *testing.T) {
	tm := newFindingsTable(140)
	tm.SetRows(m_findingsRowsForTest(t))
	tm.MoveDown(100)
	if tm.Cursor() != 5 {
		t.Fatalf("cursor after MoveDown(100) = %d, want 5", tm.Cursor())
	}
	tm.SetRows([]table.Row{{"a", "b", "c", "d"}})
	if tm.Cursor() != 0 {
		t.Fatalf("cursor after shrinking rows = %d, want 0", tm.Cursor())
	}
}

func m_findingsRowsForTest(t *testing.T) []table.Row {
	t.Helper()
	m := Model{kgTargets: findingsTargets()}
	m.refreshFindingRows()
	return m.findingsRows()
}
