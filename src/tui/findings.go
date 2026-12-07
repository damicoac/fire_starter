package tui

import (
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/reflow/wordwrap"
)

const noFindingsEmptyState = "No vulnerability records yet."

// findingRow is one flattened vulnerability record across all targets.
type findingRow struct {
	Target   string
	Finding  string
	Status   string
	Severity string
}

// severityRank orders severities by impact, mirroring the Step 2 palette.
var severityRank = map[string]int{
	"critical":      0,
	"high":          1,
	"medium":        2,
	"low":           3,
	"informational": 4,
}

func severityRankOf(sev string) int {
	if r, ok := severityRank[normalizeLabel(sev)]; ok {
		return r
	}
	return len(severityRank) // unknown sorts last
}

// collectFindings flattens VulnerabilityDetails across targets, sorted by
// severity rank, then target, then finding text.
func collectFindings(targets []KGTarget) []findingRow {
	var rows []findingRow
	for _, t := range targets {
		for _, v := range t.VulnerabilityDetails {
			rows = append(rows, findingRow{Target: t.Value, Finding: v.Finding, Status: v.Status, Severity: v.Severity})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := severityRankOf(rows[i].Severity), severityRankOf(rows[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if rows[i].Target != rows[j].Target {
			return rows[i].Target < rows[j].Target
		}
		return rows[i].Finding < rows[j].Finding
	})
	return rows
}

// statusFilterCycle is the `s` key order; "" means no filter.
var statusFilterCycle = []string{"", "confirmed", "candidate", "informational", "disproven"}

func nextStatusFilter(cur string) string {
	for i, s := range statusFilterCycle {
		if s == cur {
			return statusFilterCycle[(i+1)%len(statusFilterCycle)]
		}
	}
	return ""
}

func statusFilterLabel(cur string) string {
	if cur == "" {
		return "all"
	}
	return cur
}

// refreshFindingRows recomputes the flattened finding rows from the current
// KG targets. It runs at the only two points where m.kgTargets changes
// (KGUpdateMsg and StreamResetMsg); every consumer below reads the cached
// m.findingRows, so the flatten+sort happens once per snapshot instead of
// once per rendering consumer per frame.
func (m *Model) refreshFindingRows() {
	m.findingRows = collectFindings(m.kgTargets)
}

// filteredFindings returns the cached rows under the active status filter.
func (m *Model) filteredFindings() []findingRow {
	if m.findingsStatusFilter == "" {
		return m.findingRows
	}
	filtered := make([]findingRow, 0, len(m.findingRows))
	for _, f := range m.findingRows {
		if normalizeLabel(f.Status) == m.findingsStatusFilter {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

// findingsTableColumns lays out the table within totalWidth cells. The
// Severity column is 27 cells wide because bubbles v1.0.0 truncates cell
// values with runewidth.Truncate, which counts ANSI escape bytes as
// printable width; the extra budget keeps pre-colored severity labels
// intact. Remaining space is split between Target (capped at 28) and
// Finding so the table never exceeds its pane.
func findingsTableColumns(totalWidth int) []table.Column {
	budget := max(20, totalWidth-27-14-8)
	target := min(28, max(10, (budget*3)/5))
	finding := max(8, budget-target)
	return []table.Column{
		{Title: "Severity", Width: 27},
		{Title: "Status", Width: 14},
		{Title: "Target", Width: target},
		{Title: "Finding", Width: finding},
	}
}

// coloredSeverity renders a severity cell: the label is capped so the
// escape-inclusive width stays within the Severity column budget.
func coloredSeverity(sev string) string {
	label := truncateEllipsis(normalizeLabel(sev), 13)
	return lipgloss.NewStyle().Foreground(severityColor(sev)).Bold(severityRankOf(sev) <= 1).Render(label)
}

// findingsRows builds the table rows under the active status filter; the
// severity cell is colored from the shared palette and plain text columns
// are truncated by the table itself.
func (m *Model) findingsRows() []table.Row {
	all := m.filteredFindings()
	rows := make([]table.Row, 0, len(all))
	for _, f := range all {
		rows = append(rows, table.Row{
			coloredSeverity(f.Severity),
			normalizeLabel(f.Status),
			f.Target,
			f.Finding,
		})
	}
	return rows
}

// newFindingsTable builds the findings table with shared chrome.
func newFindingsTable(totalWidth int) table.Model {
	tm := table.New(table.WithColumns(findingsTableColumns(totalWidth)), table.WithFocused(true))
	styles := table.DefaultStyles()
	styles.Header = styles.Header.Bold(true).Foreground(lipgloss.Color("86"))
	styles.Selected = styles.Selected.Bold(false).Background(lipgloss.Color("236"))
	tm.SetStyles(styles)
	return tm
}

// findingsHeader renders the severity count badges plus the active status
// filter for the tab's header line. rows is the model's cached flattened
// finding rows (see refreshFindingRows).
func findingsHeader(rows []findingRow, statusFilter string) string {
	var left string
	if len(rows) == 0 {
		left = mutedStyle.Render(noFindingsEmptyState)
	} else {
		left = severityBadgesSummary(rows)
	}
	return left + "  " + mutedStyle.Render("status: "+statusFilterLabel(statusFilter)+"  (s filter)")
}

// renderFindingDetail renders the detail pane for one finding.
func renderFindingDetail(f findingRow, width int) string {
	var b strings.Builder
	b.WriteString(severityBadge(f.Severity) + " " + statusBadge(f.Status) + "\n")
	b.WriteString(mutedStyle.Render("Target: ") + f.Target + "\n\n")
	b.WriteString(wordwrap.String(f.Finding, width) + "\n")
	return b.String()
}
