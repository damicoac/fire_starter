package tui

import (
	"fmt"
	"strings"

	"fire_starter/src/matrix"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

var (
	phaseColors = map[string]lipgloss.Color{
		string(matrix.PhasePreEngagement):         lipgloss.Color("245"),
		string(matrix.PhaseReconnaissance):        lipgloss.Color("33"),
		string(matrix.PhaseScanning):              lipgloss.Color("214"),
		string(matrix.PhaseVulnerabilityAnalysis): lipgloss.Color("196"),
		string(matrix.PhaseExploitation):          lipgloss.Color("129"),
		string(matrix.PhasePostExploitation):      lipgloss.Color("201"),
		string(matrix.PhaseReporting):             lipgloss.Color("46"),
	}

	mutedStyle          = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	warnStyle           = lipgloss.NewStyle().Foreground(lipgloss.Color("214")).Bold(true)
	footerStyle         = lipgloss.NewStyle().Foreground(lipgloss.Color("248")).Padding(0, 1)
	activeFilterStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("205")).Bold(true).Padding(0, 1)
	inactiveFilterStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("248")).Background(lipgloss.Color("237")).Padding(0, 1)

	// selectedRowStyle highlights the selected row in the scans/targets
	// lists: dark background plus an accent left border.
	selectedRowStyle = lipgloss.NewStyle().
				Background(lipgloss.Color("236")).
				Border(lipgloss.Border{Left: "▎"}, false, false, false, true).
				BorderForeground(lipgloss.Color("205")).
				PaddingRight(1)

	// paneTitleStyle is the bold cyan used by every pane header title.
	paneTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86"))
)

func phaseShortName(phase string) string {
	switch matrix.Phase(phase) {
	case matrix.PhasePreEngagement:
		return "Pre"
	case matrix.PhaseReconnaissance:
		return "Recon"
	case matrix.PhaseScanning:
		return "Scan"
	case matrix.PhaseVulnerabilityAnalysis:
		return "Vuln"
	case matrix.PhaseExploitation:
		return "Exploit"
	case matrix.PhasePostExploitation:
		return "Post"
	case matrix.PhaseReporting:
		return "Report"
	default:
		return phase
	}
}

func phaseColor(phase string) lipgloss.Color {
	if c, ok := phaseColors[phase]; ok {
		return c
	}
	return lipgloss.Color("214")
}

func listHeader(title, legend string, width int) string {
	return truncateEllipsis(paneTitleStyle.Render(title), width) + "\n" + truncateEllipsis(mutedStyle.Render(legend), width)
}

// badgeTextForeground picks a readable text color for a badge background:
// bright fills get dark text, the rest keep white.
func badgeTextForeground(bg lipgloss.Color) lipgloss.Color {
	switch string(bg) {
	case "46", "214", "220", "226", "245":
		return lipgloss.Color("0")
	default:
		return lipgloss.Color("255")
	}
}

func phaseBadge(phase string) string {
	color := phaseColor(phase)
	return lipgloss.NewStyle().Foreground(badgeTextForeground(color)).Background(color).Bold(true).Padding(0, 1).Render(phaseShortName(phase))
}

func countBadge(label string, count int, color lipgloss.Color) string {
	return lipgloss.NewStyle().Foreground(badgeTextForeground(color)).Background(color).Padding(0, 1).Render(fmt.Sprintf("%s %d", label, count))
}

// severityColors is the shared severity palette used by badges, table cells,
// inspector rows, and top-bar counters.
var severityColors = map[string]lipgloss.Color{
	"critical":      lipgloss.Color("196"),
	"high":          lipgloss.Color("202"),
	"medium":        lipgloss.Color("226"),
	"low":           lipgloss.Color("46"),
	"informational": lipgloss.Color("245"),
}

func severityColor(sev string) lipgloss.Color {
	if c, ok := severityColors[normalizeLabel(sev)]; ok {
		return c
	}
	return lipgloss.Color("240")
}

func severityBadge(sev string) string {
	color := severityColor(sev)
	return lipgloss.NewStyle().Foreground(badgeTextForeground(color)).Background(color).Bold(true).Padding(0, 1).Render(normalizeLabel(sev))
}

// normalizeLabel lowercases and trims a severity or finding-status label
// for palette lookup and display. It replaces the former per-call
// statusLabel/severityLabel copies.
func normalizeLabel(label string) string {
	return strings.ToLower(strings.TrimSpace(label))
}

// paneBorder returns the shared pane chrome: rounded border, pink when the
// pane hosts the tab's focused component, dim gray otherwise.
func paneBorder(active bool) lipgloss.Style {
	color := lipgloss.Color("238")
	if active {
		color = lipgloss.Color("205")
	}
	return lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(color)
}

// truncateEllipsis truncates s to w visible cells, appending "…" when the
// string had to be cut. ANSI escape sequences are preserved and never counted
// toward the width.
func truncateEllipsis(s string, w int) string {
	if w <= 0 {
		return ""
	}
	return ansi.Truncate(s, w, "…")
}

// statusColors is the palette for finding-status badges.
var statusColors = map[string]lipgloss.Color{
	"confirmed":     lipgloss.Color("46"),
	"candidate":     lipgloss.Color("226"),
	"informational": lipgloss.Color("245"),
	"disproven":     lipgloss.Color("240"),
}

func statusBadge(status string) string {
	label := normalizeLabel(status)
	color := lipgloss.Color("240")
	if c, ok := statusColors[label]; ok {
		color = c
	}
	return lipgloss.NewStyle().Foreground(badgeTextForeground(color)).Background(color).Padding(0, 1).Render(label)
}
