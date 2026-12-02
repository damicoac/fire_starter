package tui

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/progress"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/reflow/wordwrap"
)

// phaseOrder is the canonical engagement-phase sequence; it drives
// phaseBreakdown and the inspector progress bar.
var phaseOrder = []string{
	"pre-engagement",
	"reconnaissance",
	"scanning-enumeration",
	"vulnerability-analysis",
	"exploitation",
	"post-exploitation",
	"reporting",
}

const noTargetsEmptyState = "No targets discovered yet."

// targetItem adapts a KGTarget to the bubbles list.
type targetItem struct {
	target KGTarget
}

func (i targetItem) Title() string       { return renderTargetRow(i.target) }
func (i targetItem) Description() string { return "" }
func (i targetItem) FilterValue() string { return i.target.Value }

// renderTargetRow renders one dense list line for a target:
// phase │ host │ score │ port/vuln/cred/token counters. The phase badge
// leads so it survives row truncation on narrow list panes.
func renderTargetRow(t KGTarget) string {
	nameColor := lipgloss.Color("33")
	if t.Type == "ip" {
		nameColor = lipgloss.Color("46")
	}
	host := lipgloss.NewStyle().Foreground(nameColor).Bold(true).Render(t.Value)

	vulnCount := len(t.VulnerabilityDetails)
	if vulnCount == 0 {
		vulnCount = len(t.Vulnerabilities)
	}

	sep := mutedStyle.Render("│")
	parts := []string{
		phaseBadge(t.CurrentPhase),
		host,
		mutedStyle.Render(fmt.Sprintf("score %d", t.Score)),
		countBadge("P", len(t.OpenPorts), lipgloss.Color("33")),
		countBadge("V", vulnCount, lipgloss.Color("196")),
		countBadge("C", len(t.Credentials), lipgloss.Color("220")),
		countBadge("T", len(t.Tokens), lipgloss.Color("99")),
	}
	return strings.Join(parts, " "+sep+" ")
}

// targetItemDelegate renders target rows as single lines. The selected row
// gets a highlight background plus an accent left border; scrolling is
// handled natively by bubbles/list.
type targetItemDelegate struct{}

func (d targetItemDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	t, ok := item.(targetItem)
	if !ok {
		return
	}

	row := renderTargetRow(t.target)
	if index == m.Index() {
		row = lipgloss.NewStyle().
			Background(lipgloss.Color("236")).
			Border(lipgloss.Border{Left: "▎"}, false, false, false, true).
			BorderForeground(lipgloss.Color("205")).
			PaddingRight(1).
			Render(row)
	}
	fmt.Fprint(w, truncateEllipsis(row, m.Width()))
}

func (d targetItemDelegate) Height() int                             { return 1 }
func (d targetItemDelegate) Spacing() int                            { return 0 }
func (d targetItemDelegate) Update(_ tea.Msg, _ *list.Model) tea.Cmd { return nil }

// fitLines truncates or blank-pads s to exactly n lines.
func fitLines(s string, n int) string {
	if n <= 0 {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	for len(lines) < n {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

// targetsListHeader renders the list pane header: a title line plus the
// count-badge key on a second line, so the full legend survives the 45%-wide
// pane at 100 columns (49 cells would not fit on one line).
func targetsListHeader(width int) string {
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86")).Render(" Targets")
	legend := mutedStyle.Render(" P ports · V vulns · C creds · T tokens")
	return truncateEllipsis(title, width) + "\n" + truncateEllipsis(legend, width)
}

// wrapHangingIndent word-wraps s to width, indenting continuation lines by
// indent spaces so wrapped entries stay visually grouped under their marker.
func wrapHangingIndent(s string, width, indent int) string {
	if width-indent < 10 {
		return s
	}
	lines := strings.Split(wordwrap.String(s, width-indent), "\n")
	pad := strings.Repeat(" ", indent)
	for i := 1; i < len(lines); i++ {
		lines[i] = pad + lines[i]
	}
	return strings.Join(lines, "\n")
}

// renderInspector renders the full detail pane for one target. Secrets are
// masked unless revealSecrets is set.
func renderInspector(t KGTarget, revealSecrets bool, width int) string {
	var b strings.Builder

	phaseIdx := 0
	for i, p := range phaseOrder {
		if p == t.CurrentPhase {
			phaseIdx = i
			break
		}
	}
	barColor := lipgloss.Color("214")
	if c, ok := phaseColors[t.CurrentPhase]; ok {
		barColor = c
	}

	titleRow := lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205")).Render(truncateEllipsis(t.Value, max(10, width-24))),
		" ",
		phaseBadge(t.CurrentPhase),
	)
	metaRow := mutedStyle.Render(fmt.Sprintf("Type: %s   Score: %d", t.Type, t.Score))
	bar := progress.New(
		progress.WithSolidFill(string(barColor)),
		progress.WithoutPercentage(),
		progress.WithWidth(max(10, min(width, 60)-8)),
	)
	barRow := mutedStyle.Render(fmt.Sprintf("%-6s", phaseShortName(t.CurrentPhase))) + bar.ViewAs(float64(phaseIdx)/float64(len(phaseOrder)-1))

	b.WriteString(titleRow + "\n" + metaRow + "\n" + barRow + "\n\n")

	if len(t.OpenPorts) > 0 {
		ports := make([]string, len(t.OpenPorts))
		for i, p := range t.OpenPorts {
			ports[i] = strconv.Itoa(p)
		}
		b.WriteString(sectionTitleStyle.Foreground(lipgloss.Color("99")).Render("Open Ports") + "\n")
		b.WriteString(wrapHangingIndent(strings.Join(ports, ", "), width, 0) + "\n\n")
	}

	if len(t.VulnerabilityDetails) > 0 {
		b.WriteString(sectionTitleStyle.Foreground(lipgloss.Color("196")).Render("Vulnerabilities") + "\n")
		for _, v := range t.VulnerabilityDetails {
			prefix := fmt.Sprintf("[%s %s] ", statusBadge(v.Status), severityBadge(v.Severity))
			b.WriteString(wrapHangingIndent(prefix+v.Finding, width, 2) + "\n")
		}
		b.WriteString("\n")
	} else if len(t.Vulnerabilities) > 0 {
		b.WriteString(sectionTitleStyle.Foreground(lipgloss.Color("196")).Render("Vulnerabilities") + "\n")
		for _, v := range t.Vulnerabilities {
			b.WriteString(wrapHangingIndent("[candidate] "+v, width, 2) + "\n")
		}
		b.WriteString("\n")
	}

	if len(t.Tokens) > 0 {
		b.WriteString(sectionTitleStyle.Foreground(lipgloss.Color("220")).Render("Tokens / Cookies") + "\n")
		for _, token := range t.Tokens {
			b.WriteString("  • " + truncateEllipsis(token, 24) + "\n")
		}
		b.WriteString("\n")
	}

	if len(t.Credentials) > 0 {
		b.WriteString(sectionTitleStyle.Foreground(lipgloss.Color("250")).Render("Credentials") + "\n")
		for _, cred := range t.Credentials {
			line := cred.Username + ":••••••"
			if revealSecrets {
				line = cred.Username + ":" + cred.Password
			}
			b.WriteString("  • " + line + "\n")
		}
		b.WriteString("\n")
	}

	return b.String()
}
