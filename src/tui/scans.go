package tui

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"fire_starter/src/api"
	"github.com/charmbracelet/bubbles/list"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

const noScansEmptyState = "No scans yet — press n to configure and start one."

const notConnectedHint = "not connected — run without -server to embed the API server"

// scanItem adapts an api.ScanSummary to the bubbles list.
type scanItem struct {
	summary api.ScanSummary
}

func (i scanItem) Title() string       { return renderScanRow(i.summary) }
func (i scanItem) Description() string { return "" }
func (i scanItem) FilterValue() string { return i.summary.ID + " " + i.summary.Target }

// scanGlyph is the status marker rendered at the head of each row.
func scanGlyph(s api.ScanStatus) string {
	switch s {
	case api.StatusRunning:
		return "●"
	case api.StatusFinished:
		return "✔"
	case api.StatusError:
		return "✖"
	case api.StatusStopped:
		return "■"
	default:
		return "·"
	}
}

func scanStatusColor(s api.ScanStatus) lipgloss.Color {
	switch s {
	case api.StatusRunning:
		return "46"
	case api.StatusFinished:
		return "42"
	case api.StatusError:
		return "196"
	default:
		return "240"
	}
}

// scanElapsed is the elapsed (running) or total duration (terminal) string
// for a scan, or "" when unknown.
func scanElapsed(s api.ScanSummary) string {
	if s.Status == api.StatusRunning {
		return formatDuration(time.Since(s.CreatedAt))
	}
	if s.FinishedAt != nil {
		return formatDuration(s.FinishedAt.Sub(s.CreatedAt))
	}
	return ""
}

// renderScanRow renders one dense line:
// ● s1 running http://target model 12s.
func renderScanRow(s api.ScanSummary) string {
	glyph := lipgloss.NewStyle().Foreground(scanStatusColor(s.Status)).Render(scanGlyph(s.Status))
	status := lipgloss.NewStyle().Foreground(scanStatusColor(s.Status)).Render(string(s.Status))
	target := s.Target
	if target == "" {
		target = "(no target)"
	}
	parts := []string{glyph, mutedStyle.Render(s.ID), status, target}
	if s.Model != "" {
		parts = append(parts, mutedStyle.Render(s.Model))
	}
	if duration := scanElapsed(s); duration != "" {
		parts = append(parts, mutedStyle.Render(duration))
	}
	return strings.Join(parts, " ")
}

// scanItemDelegate renders scan rows as single highlighted lines, mirroring
// targetItemDelegate.
type scanItemDelegate struct{}

func (d scanItemDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	s, ok := item.(scanItem)
	if !ok {
		return
	}
	row := renderScanRow(s.summary)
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

func (d scanItemDelegate) Height() int                             { return 1 }
func (d scanItemDelegate) Spacing() int                            { return 0 }
func (d scanItemDelegate) Update(_ tea.Msg, _ *list.Model) tea.Cmd { return nil }

func newScansList() list.Model {
	l := list.New(nil, scanItemDelegate{}, 20, 10)
	l.SetShowStatusBar(false)
	l.SetShowPagination(false)
	l.SetShowTitle(false)
	l.SetShowHelp(false)
	l.SetFilteringEnabled(true)
	return l
}

func scanListHeader(width int) string {
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86")).Render(" Scans")
	legend := mutedStyle.Render(" n new · enter follow · x stop · d delete · r refresh · / filter")
	return truncateEllipsis(title, width) + "\n" + truncateEllipsis(legend, width)
}

// updateScansList replaces the registry (and rows), keeping the highlighted
// scan selected across rebuilds. It returns the bubbles async-filter command
// — dropping it would blank the list while a `/` filter is active.
func (m *Model) updateScansList(scans []api.ScanSummary) tea.Cmd {
	m.lastScans = scans
	var curID string
	if it, ok := m.scansList.SelectedItem().(scanItem); ok {
		curID = it.summary.ID
	}
	items := make([]list.Item, 0, len(scans))
	for _, s := range scans {
		items = append(items, scanItem{summary: s})
	}
	filterCmd := m.scansList.SetItems(items)
	if curID != "" {
		for i, it := range items {
			if it.(scanItem).summary.ID == curID {
				m.scansList.Select(i)
				break
			}
		}
	}
	return filterCmd
}

// selectedScan returns the highlighted scan with the freshest status from
// the last poll.
func (m *Model) selectedScan() (api.ScanSummary, bool) {
	it, ok := m.scansList.SelectedItem().(scanItem)
	if !ok {
		return api.ScanSummary{}, false
	}
	return it.summary, true
}

// selectedID returns the ID of the followed scan, or "".
func (m *Model) selectedID() string {
	if m.selected == nil {
		return ""
	}
	return m.selected.ID
}

// selectScan switches the log stream to the given scan: bump the stream
// generation, cancel the previous stream, and start a new one. The
// StreamResetMsg + server replay resynchronize all per-scan panes.
func (m *Model) selectScan(sum api.ScanSummary) []tea.Cmd {
	if m.streamCancel != nil {
		m.streamCancel()
	}
	m.streamGen++
	ctx, cancel := context.WithCancel(context.Background())
	m.streamCancel = cancel
	sel := sum
	m.selected = &sel
	if m.client != nil {
		go m.client.Stream(ctx, sum.ID, m.streamGen, m.streamCh)
	}
	return m.setTab(tabLogs)
}

func (m *Model) scanTabView() string {
	if m.form != nil {
		return m.form.view(m.width, m.contentHeight)
	}
	listBody := m.scansList.View()
	if len(m.lastScans) == 0 {
		hint := noScansEmptyState
		if m.client == nil {
			hint = notConnectedHint
		}
		listBody = mutedStyle.Render(hint)
	}
	body := scanListHeader(max(20, m.width-4)) + "\n" + fitLines(listBody, max(1, m.contentHeight-2))
	return paneBorder(true).Padding(0, 1).Render(body)
}

// listenStream re-arms the channel listener: Update calls it for every
// message drained from streamCh.
func listenStream(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return msg
	}
}

func (m Model) listenStreamCmd() tea.Cmd { return listenStream(m.streamCh) }

// pollScansCmd is the self-perpetuating registry poll (every 2s). Its result
// carries FromTick so Update re-arms exactly one chain.
func pollScansCmd(c *Client) tea.Cmd {
	return tea.Tick(2*time.Second, func(time.Time) tea.Msg {
		return pollResultMsg(c, true)
	})
}

// pollScansNowCmd refreshes the registry immediately (the r key). FromTick is
// false: the handler must not re-arm the tick chain on top of the live one.
func pollScansNowCmd(c *Client) tea.Cmd {
	return func() tea.Msg { return pollResultMsg(c, false) }
}

// requestCtx bounds one non-stream API call so a stalled server cannot kill
// the poll loop or wedge the report fetch forever. Stream (SSE) calls are
// deliberately unbounded — they live for the scan's lifetime.
func requestCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func pollResultMsg(c *Client, fromTick bool) tea.Msg {
	if c == nil {
		return pollTickMsg{FromTick: fromTick}
	}
	ctx, cancel := requestCtx()
	defer cancel()
	scans, err := c.ListScans(ctx)
	if err != nil {
		return ScanListMsg{FromTick: fromTick, Err: err}
	}
	return ScanListMsg{Scans: scans, FromTick: fromTick}
}

// CreateScanCmd submits a new scan config.
func CreateScanCmd(c *Client, cfg api.ScanConfig) tea.Cmd {
	if c == nil {
		return func() tea.Msg { return ScanCreateErrMsg{Error: notConnectedHint} }
	}
	return func() tea.Msg {
		ctx, cancel := requestCtx()
		defer cancel()
		sum, err := c.CreateScan(ctx, cfg)
		if err != nil {
			return ScanCreateErrMsg{Error: err.Error()}
		}
		return ScanCreatedMsg{Scan: sum}
	}
}

// StopScanCmd gracefully stops the running scan.
func StopScanCmd(c *Client, id string) tea.Cmd {
	if c == nil {
		return func() tea.Msg { return ScanCreateErrMsg{Error: notConnectedHint} }
	}
	return func() tea.Msg {
		ctx, cancel := requestCtx()
		defer cancel()
		if err := c.StopScan(ctx, id); err != nil {
			return ScanCreateErrMsg{Error: err.Error()}
		}
		return nil
	}
}

// DeleteScanCmd removes a non-running scan from the registry.
func DeleteScanCmd(c *Client, id string) tea.Cmd {
	if c == nil {
		return func() tea.Msg { return ScanCreateErrMsg{Error: notConnectedHint} }
	}
	return func() tea.Msg {
		ctx, cancel := requestCtx()
		defer cancel()
		if err := c.DeleteScan(ctx, id); err != nil {
			return ScanCreateErrMsg{Error: err.Error()}
		}
		return nil
	}
}

// FetchReportCmd fetches the followed scan's markdown report.
func FetchReportCmd(c *Client, id string, gen int64) tea.Cmd {
	if c == nil || id == "" {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := requestCtx()
		defer cancel()
		content, err := c.GetReport(ctx, id)
		return ReportFetchedMsg{Gen: gen, Content: content, Err: err}
	}
}
