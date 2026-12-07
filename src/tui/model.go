package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"fire_starter/src/api"
	"fire_starter/src/matrix"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type LogMsg struct {
	Gen   int64 // stream generation; Update drops stale streams
	Entry LogEntry
}

// maxLogEntries caps the stashed log history, the wrapped lines the viewport
// keeps, and the visible ring, so a long replay cannot grow memory
// unboundedly.
const maxLogEntries = 2000

// rotateAppend appends v to s, rotating out the oldest element once s
// reaches limit. appendLog (allLogs) and appendVisibleLog (visibleLogs)
// share it.
func rotateAppend[T any](s []T, v T, limit int) []T {
	if len(s) >= limit {
		copy(s, s[1:])
		s[len(s)-1] = v
		return s
	}
	return append(s, v)
}

// appendLog appends an entry to allLogs, rotating out the oldest entry past
// the cap.
func (m *Model) appendLog(entry LogEntry) {
	m.allLogs = rotateAppend(m.allLogs, entry, maxLogEntries)
}

// appendVisibleLog appends a wrapped line to visibleLogs, rotating out the
// oldest line past the cap (the same ring appendLog applies to allLogs).
func (m *Model) appendVisibleLog(line string) {
	m.visibleLogs = rotateAppend(m.visibleLogs, line, maxLogEntries)
}

type AgentFinishedMsg struct {
	Gen    int64 // stream generation; Update drops stale streams
	Report string
}

type KGUpdateMsg struct {
	Gen  int64 // stream generation; Update drops stale streams
	Data []byte
}

type KGVulnerability struct {
	Finding  string
	Status   string
	Severity string
}

// KGCredential is one harvested credential pair shown in the target
// inspector.
type KGCredential struct {
	Username string
	Password string
}

type KGTarget struct {
	Value                string
	Type                 string
	Score                int
	CurrentPhase         string
	OpenPorts            []int
	Tokens               []string
	Vulnerabilities      []string
	VulnerabilityDetails []KGVulnerability
	Credentials          []KGCredential
	SiteMap              *matrix.SiteMap `json:"site_map,omitempty"`
}

// tab identifies one of the six full-screen workbench tabs.
type tab int

const (
	tabScans tab = iota
	tabLogs
	tabTargets
	tabSitemap
	tabFindings
	tabReport
)

var tabLabels = [...]string{"1 Scans", "2 Logs", "3 Targets", "4 Sitemap", "5 Findings", "6 Report"}

type Model struct {
	logsViewport         viewport.Model
	inspectorViewport    viewport.Model
	nodeDetailViewport   viewport.Model
	findingsDetail       viewport.Model
	reportViewport       viewport.Model
	targetsList          list.Model
	findingsTable        table.Model
	site                 siteTree
	help                 help.Model
	keys                 keyMap
	spinner              spinner.Model
	activeTab            tab
	showHelp             bool
	revealSecrets        bool
	findingsStatusFilter string
	replaying            bool // log replay in flight: LogMsg stashes only
	connDown             bool // last registry poll failed: server unreachable
	reportGotoTop        bool // pending GotoTop for the next reportRenderedMsg
	start                time.Time
	allLogs              []LogEntry
	visibleLogs          []string
	kgTargets            []KGTarget
	findingRows          []findingRow // cached collectFindings(kgTargets); see refreshFindingRows
	contentHeight        int
	ready                bool
	finished             bool
	finalReport          string
	width                int
	height               int
	activeLogFilter      LogCategory
	collapsedSummaries   bool
	client               *Client // nil = not connected; all network cmds no-op
	streamCh             chan tea.Msg
	streamGen            int64
	streamCancel         context.CancelFunc
	scansList            list.Model
	lastScans            []api.ScanSummary
	selected             *api.ScanSummary
	form                 *scanForm
	reportMD             string
	reportMissed         bool
}

func newBaseModel() Model {
	s := spinner.New()
	s.Spinner = spinner.Dot
	s.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("205"))

	return Model{
		spinner:            s,
		targetsList:        newBareList(rowItemDelegate{row: targetListRow}),
		findingsTable:      newFindingsTable(80),
		site:               newSiteTree(nil, 0),
		help:               help.New(),
		keys:               defaultKeys(),
		start:              time.Now(),
		allLogs:            make([]LogEntry, 0),
		visibleLogs:        make([]string, 0),
		activeLogFilter:    LogCategoryGeneral,
		collapsedSummaries: true,
		scansList:          newBareList(rowItemDelegate{row: scanListRow}),
		streamCh:           make(chan tea.Msg, 64),
	}
}

// NewAppModel builds the workbench model bound to an API client. A nil
// client means "not connected": scans commands degrade to hints.
func NewAppModel(c *Client) Model {
	m := newBaseModel()
	m.client = c
	return m
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(m.spinner.Tick, listenStream(m.streamCh), pollScansCmd(m.client))
}

func parseKG(data []byte, existingTargets []KGTarget) []KGTarget {
	// The wire shape is the shared api.KGSnapshot DTO: the same struct the
	// worker stamps with its version before emitting. matrix.SiteMap stays
	// authoritative — the DTO carries it as raw JSON and it is decoded here.
	snap, err := api.ParseKGSnapshot(data)
	if err != nil {
		return existingTargets
	}

	vulnerabilityDetailsByTarget := make(map[string][]KGVulnerability)
	for _, v := range snap.VulnerabilityRecords {
		if strings.TrimSpace(v.Finding) == "" || strings.TrimSpace(v.Status) == "" {
			continue
		}
		vulnerabilityDetailsByTarget[v.TargetDomain] = append(vulnerabilityDetailsByTarget[v.TargetDomain], KGVulnerability{Finding: v.Finding, Status: v.Status, Severity: v.Severity})
	}

	var newTargets []KGTarget
	for _, t := range snap.Targets {
		var siteMap *matrix.SiteMap
		if len(t.SiteMap) > 0 {
			if err := json.Unmarshal(t.SiteMap, &siteMap); err != nil {
				siteMap = nil
			}
		}
		creds := make([]KGCredential, 0, len(t.Credentials))
		for _, c := range t.Credentials {
			creds = append(creds, KGCredential{Username: c.Username, Password: c.Password})
		}
		newTargets = append(newTargets, KGTarget{
			Value:                t.Value,
			Type:                 t.Type,
			Score:                t.Score,
			CurrentPhase:         t.CurrentPhase,
			OpenPorts:            t.OpenPorts,
			Tokens:               t.Tokens,
			Vulnerabilities:      t.Vulnerabilities,
			VulnerabilityDetails: vulnerabilityDetailsByTarget[t.Value],
			Credentials:          creds,
			SiteMap:              siteMap,
		})
	}

	sort.Slice(newTargets, func(i, j int) bool {
		if newTargets[i].Score == newTargets[j].Score {
			return newTargets[i].Value < newTargets[j].Value
		}
		return newTargets[i].Score > newTargets[j].Score
	})

	return newTargets
}

func joinNonEmpty(parts []string, sep string) string {
	filtered := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.TrimSpace(part) != "" {
			filtered = append(filtered, part)
		}
	}
	return strings.Join(filtered, sep)
}

func phaseBreakdown(targets []KGTarget) string {
	parts := make([]string, 0, len(phaseOrder))
	counts := make(map[string]int)
	for _, target := range targets {
		counts[target.CurrentPhase]++
	}
	for _, phase := range phaseOrder {
		if counts[phase] == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %d", phaseBadge(phase), counts[phase]))
	}
	if len(parts) == 0 {
		return mutedStyle.Render("No active phases yet")
	}
	return strings.Join(parts, " ")
}

// severityCounts tallies finding rows by normalized severity.
func severityCounts(rows []findingRow) map[string]int {
	counts := make(map[string]int)
	for _, f := range rows {
		counts[normalizeLabel(f.Severity)]++
	}
	return counts
}

// severityBadgesSummary renders severity count badges, or a muted zero
// placeholder when there are no findings. rows is the model's cached
// flattened finding rows (see refreshFindingRows).
func severityBadgesSummary(rows []findingRow) string {
	counts := severityCounts(rows)
	parts := make([]string, 0, len(severityRank))
	total := 0
	for _, sev := range []string{"critical", "high", "medium", "low", "informational"} {
		total += counts[sev]
		if counts[sev] > 0 {
			parts = append(parts, countBadge(sev, counts[sev], severityColor(sev)))
		}
	}
	if total == 0 {
		return mutedStyle.Render("Vulns 0")
	}
	return strings.Join(parts, " ")
}

func formatDuration(d time.Duration) string {
	s := int(d.Round(time.Second).Seconds())
	if s < 60 {
		return fmt.Sprintf("%ds", s)
	}
	m := s / 60
	if m < 60 {
		return fmt.Sprintf("%dm%02ds", m, s%60)
	}
	return fmt.Sprintf("%dh%02dm", m/60, m%60)
}

func (m Model) logFilterLabel() string {
	switch m.activeLogFilter {
	case LogCategoryTools:
		return "Tools"
	case LogCategoryChat:
		return "Chat"
	case LogCategoryErrors:
		return "Errors"
	default:
		return "All"
	}
}

// setTab activates a tab and refreshes its content; it returns any command
// the newly active tab needs (e.g. fetching and rendering the report for the
// Report tab).
func (m *Model) setTab(t tab) []tea.Cmd {
	m.activeTab = t
	cmds := m.refreshTab()
	if t == tabReport {
		cmds = append(cmds, FetchReportCmd(m.client, m.selectedID(), m.streamGen))
	}
	return cmds
}

// refreshTab rebuilds the active tab's content pane, returning any command
// it needs (the Report tab's glamour render runs off the Update path).
func (m *Model) refreshTab() []tea.Cmd {
	if !m.ready {
		return nil
	}
	switch m.activeTab {
	case tabScans:
		// rows render live from the registry poll; nothing to rebuild
	case tabLogs:
		m.refreshLogs(false)
	case tabTargets:
		m.syncInspector()
	case tabSitemap:
		m.syncNodeDetail()
	case tabFindings:
		m.syncFindingsDetail()
	case tabReport:
		return []tea.Cmd{m.refreshReportCmd()}
	}
	return nil
}

// syncInspector renders the selected target into the inspector viewport.
func (m *Model) syncInspector() {
	item, ok := m.targetsList.SelectedItem().(targetItem)
	if !ok {
		m.inspectorViewport.SetContent(mutedStyle.Render(noTargetsEmptyState))
		return
	}
	m.inspectorViewport.SetContent(hardWrap(renderInspector(item.target, m.revealSecrets, m.inspectorViewport.Width), m.inspectorViewport.Width))
}

// syncNodeDetail renders the selected site row into the detail viewport.
func (m *Model) syncNodeDetail() {
	row, ok := m.site.selectedRow()
	if !ok {
		m.nodeDetailViewport.SetContent(mutedStyle.Render(noSitemapEmptyState))
		return
	}
	m.nodeDetailViewport.SetContent(hardWrap(renderNodeDetail(row, m.nodeDetailViewport.Width), m.nodeDetailViewport.Width))
}

// syncFindingsDetail renders the selected finding into the detail viewport.
func (m *Model) syncFindingsDetail() {
	rows := m.filteredFindings()
	if len(rows) == 0 {
		m.findingsDetail.SetContent(mutedStyle.Render(noFindingsEmptyState))
		return
	}
	cur := max(0, min(m.findingsTable.Cursor(), len(rows)-1))
	m.findingsDetail.SetContent(hardWrap(renderFindingDetail(rows[cur], m.findingsDetail.Width), m.findingsDetail.Width))
}

// resize sizes every component for the new terminal geometry, returning any
// command the rebuild needs (the report re-render).
func (m *Model) resize(width, height int) []tea.Cmd {
	m.width = width
	m.height = height
	m.contentHeight = max(2, height-6) // 2-line top bar, tab bar, help line, pane borders
	innerW := max(20, width-4)         // pane border (2) + padding (2)

	if !m.ready {
		m.logsViewport = viewport.New(innerW, max(1, m.contentHeight-2))
		m.inspectorViewport = viewport.New(10, m.contentHeight)
		m.nodeDetailViewport = viewport.New(10, m.contentHeight)
		m.findingsDetail = viewport.New(innerW, 1)
		m.reportViewport = viewport.New(innerW, m.contentHeight)
		m.ready = true
	}

	m.logsViewport.Width = innerW
	m.logsViewport.Height = max(1, m.contentHeight-2)
	m.refreshLogs(true)

	// Targets: list 45% / inspector 55%.
	listW := max(10, (width*45)/100-4)
	inspW := max(10, width-(width*45)/100-4)
	// bubbles/list renders one line more than its set height (trailing
	// newline in populatedView), so budget one line less.
	m.targetsList.SetSize(listW, m.contentHeight-1)
	m.inspectorViewport.Width = inspW
	m.inspectorViewport.Height = m.contentHeight
	m.syncInspector()

	// Scans: single full-width list.
	m.scansList.SetSize(innerW, m.contentHeight-1)

	// Sitemap: tree 60% / node detail 40%.
	treeW := max(10, (width*60)/100-4)
	detailW := max(10, width-(width*60)/100-4)
	m.site.width = treeW
	m.nodeDetailViewport.Width = detailW
	m.nodeDetailViewport.Height = m.contentHeight
	m.syncNodeDetail()

	// Findings: table on top / detail below. The budget subtracts 3 for the
	// header line inside the table pane plus the pane borders, keeping the
	// tab's total height identical to the other tabs.
	tableH := max(3, ((m.contentHeight-3)*2)/5)
	detailH := max(1, m.contentHeight-3-tableH)
	cursor := m.findingsTable.Cursor()
	m.findingsTable = newFindingsTable(innerW)
	m.findingsTable.SetRows(m.findingsRows())
	m.findingsTable.SetCursor(cursor)
	m.findingsTable.SetWidth(innerW)
	m.findingsTable.SetHeight(tableH)
	m.findingsDetail.Width = innerW
	m.findingsDetail.Height = detailH
	m.syncFindingsDetail()

	// Report: full width, re-rendered only when the width changed.
	m.reportViewport.Width = innerW
	m.reportViewport.Height = m.contentHeight
	return []tea.Cmd{m.refreshReportCmd()}
}

// handleKey routes a key press: global keys first, then per-tab delegation.
func (m *Model) handleKey(msg tea.KeyMsg) []tea.Cmd {
	if m.showHelp {
		// The overlay captures every key until dismissed.
		m.showHelp = false
		return nil
	}

	// The new-scan form is modal: it captures every key except esc
	// (cancel) and ctrl+c (quit).
	if m.form != nil {
		switch msg.String() {
		case "esc":
			m.form = nil
			return nil
		case "ctrl+c":
			return []tea.Cmd{tea.Quit}
		}
		if cfg, ok := m.form.update(msg); ok {
			return []tea.Cmd{CreateScanCmd(m.client, cfg)}
		}
		return nil
	}

	// While a list filter is capturing input, keys type into the filter.
	if m.activeTab == tabTargets && m.targetsList.FilterState() == list.Filtering {
		var cmd tea.Cmd
		m.targetsList, cmd = m.targetsList.Update(msg)
		m.syncInspector()
		return []tea.Cmd{cmd}
	}
	if m.activeTab == tabScans && m.scansList.FilterState() == list.Filtering {
		var cmd tea.Cmd
		m.scansList, cmd = m.scansList.Update(msg)
		return []tea.Cmd{cmd}
	}

	switch msg.String() {
	case "ctrl+c", "q":
		return []tea.Cmd{tea.Quit}
	case "1", "2", "3", "4", "5", "6":
		return m.setTab(tab(msg.String()[0] - '1'))
	case "tab":
		return m.setTab((m.activeTab + 1) % tab(len(tabLabels)))
	case "shift+tab":
		return m.setTab((m.activeTab + tab(len(tabLabels)) - 1) % tab(len(tabLabels)))
	case "?":
		m.showHelp = true
		return nil
	case "f":
		switch m.activeLogFilter {
		case LogCategoryGeneral:
			m.activeLogFilter = LogCategoryTools
		case LogCategoryTools:
			m.activeLogFilter = LogCategoryChat
		case LogCategoryChat:
			m.activeLogFilter = LogCategoryErrors
		default:
			m.activeLogFilter = LogCategoryGeneral
		}
		if m.activeTab == tabLogs && m.ready {
			m.refreshLogs(false)
		}
		return nil
	case "g":
		m.collapsedSummaries = !m.collapsedSummaries
		if m.activeTab == tabLogs && m.ready {
			m.refreshLogs(false)
		}
		return nil
	}

	var cmds []tea.Cmd
	var cmd tea.Cmd
	switch m.activeTab {
	case tabScans:
		switch msg.String() {
		case "n":
			m.form = newScanForm(api.DefaultScanConfig())
			return nil
		case "r":
			return []tea.Cmd{pollScansNowCmd(m.client)}
		case "x":
			if s, ok := m.selectedScan(); ok && s.Status == api.StatusRunning {
				return []tea.Cmd{StopScanCmd(m.client, s.ID)}
			}
			return nil
		case "d":
			if s, ok := m.selectedScan(); ok && s.Status != api.StatusRunning {
				return []tea.Cmd{DeleteScanCmd(m.client, s.ID)}
			}
			return nil
		case "enter":
			if s, ok := m.selectedScan(); ok {
				return m.selectScan(s)
			}
			return nil
		}
		m.scansList, cmd = m.scansList.Update(msg)
		cmds = append(cmds, cmd)

	case tabLogs, tabReport:
		m.handleScrollKey(msg.String())

	case tabTargets:
		if msg.String() == "m" {
			m.revealSecrets = !m.revealSecrets
			m.syncInspector()
			return nil
		}
		m.targetsList, cmd = m.targetsList.Update(msg)
		cmds = append(cmds, cmd)
		m.syncInspector()

	case tabSitemap:
		switch msg.String() {
		case "space", "l", "right", "enter":
			m.site.toggleExpand()
		case "h", "left":
			m.site.collapseOrParent()
		case "t":
			m.site.cycleTarget()
		case "x":
			m.site.cycleFilter()
		default:
			if !m.handleScrollKey(msg.String()) {
				return cmds
			}
		}
		m.syncNodeDetail()

	case tabFindings:
		if msg.String() == "s" {
			m.findingsStatusFilter = nextStatusFilter(m.findingsStatusFilter)
			m.findingsTable.SetRows(m.findingsRows())
			m.syncFindingsDetail()
			return nil
		}
		m.findingsTable, cmd = m.findingsTable.Update(msg)
		cmds = append(cmds, cmd)
		m.syncFindingsDetail()
	}
	return cmds
}

// handleScrollKey applies up/down/k/j to the active tab's scroller: the logs
// and report viewports and the sitemap tree. It reports whether the key was
// consumed; list- and table-driven tabs (Scans/Targets/Findings) route
// those keys through bubbles Update instead.
func (m *Model) handleScrollKey(key string) bool {
	step := 0
	switch key {
	case "up", "k":
		step = -1
	case "down", "j":
		step = 1
	default:
		return false
	}
	switch m.activeTab {
	case tabLogs:
		if step < 0 {
			m.logsViewport.LineUp(1)
		} else {
			m.logsViewport.LineDown(1)
		}
	case tabSitemap:
		m.site.move(step)
	case tabReport:
		if step < 0 {
			m.reportViewport.LineUp(1)
		} else {
			m.reportViewport.LineDown(1)
		}
	default:
		return false
	}
	return true
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.KeyMsg:
		cmds = append(cmds, m.handleKey(msg)...)

	case tea.MouseMsg:
		cmds = append(cmds, m.handleMouse(msg)...)

	case tea.WindowSizeMsg:
		cmds = append(cmds, m.resize(msg.Width, msg.Height)...)

	case StreamResetMsg:
		cmds = append(cmds, m.listenStreamCmd())
		if msg.Gen != m.streamGen {
			return m, tea.Batch(cmds...)
		}
		// Full resync: clear all per-scan panes; the replay that follows
		// this message repopulates them.
		m.allLogs = make([]LogEntry, 0)
		m.visibleLogs = nil
		m.kgTargets = nil
		m.findingRows = nil
		m.site = newSiteTree(nil, m.site.width)
		if cmd := m.targetsList.SetItems(nil); cmd != nil {
			cmds = append(cmds, cmd)
		}
		m.findingsTable.SetRows(nil)
		m.finalReport = ""
		m.reportMD = ""
		m.reportMissed = false
		m.finished = false
		// The events up to the next pollTickMsg are a replay: LogMsg takes
		// the O(n) batch path (stash only) and pollTickMsg refreshes once.
		m.replaying = true
		// refreshTab re-syncs only the active pane (logs/report refresh
		// included); the hidden viewports re-sync on their next setTab.
		if m.ready {
			cmds = append(cmds, m.refreshTab()...)
		}

	case LogMsg:
		if msg.Gen != m.streamGen {
			return m, m.listenStreamCmd()
		}
		cmds = append(cmds, m.listenStreamCmd())
		if m.replaying {
			// Replay fast path: stash the entry only; pollTickMsg ends the
			// replay with a single refreshLogs instead of per-entry
			// viewport churn (O(n) replay instead of O(n²)).
			m.appendLog(msg.Entry)
			return m, tea.Batch(cmds...)
		}
		m.appendLog(msg.Entry)

		if m.activeTab != tabLogs {
			return m, tea.Batch(cmds...)
		}
		if m.activeLogFilter != LogCategoryGeneral && msg.Entry.Category != m.activeLogFilter {
			return m, tea.Batch(cmds...)
		}
		if !m.ready {
			return m, tea.Batch(cmds...)
		}

		// Incremental append: wrap only the new entry rather than re-wrapping
		// all historical logs.
		if len(m.visibleLogs) == 1 && m.visibleLogs[0] == noLogEntriesSentinel() {
			m.visibleLogs = nil
		}
		wrapped := wrapLogLine(formatLogText(msg.Entry, m.collapsedSummaries), m.logsViewport.Width)
		m.appendVisibleLog(wrapped)
		m.logsViewport.SetContent(strings.Join(m.visibleLogs, "\n"))
		m.logsViewport.GotoBottom()

	case KGUpdateMsg:
		if msg.Gen != m.streamGen {
			return m, m.listenStreamCmd()
		}
		cmds = append(cmds, m.listenStreamCmd())
		m.kgTargets = parseKG(msg.Data, m.kgTargets)

		// Preserve the list selection across item replacement.
		idx := m.targetsList.Index()
		items := make([]list.Item, len(m.kgTargets))
		for i, t := range m.kgTargets {
			items[i] = targetItem{target: t}
		}
		m.targetsList.SetItems(items)
		if len(items) > 0 {
			m.targetsList.Select(min(idx, len(items)-1))
		}

		// Refresh the site tree, preserving the cursor by full path.
		prevPath := ""
		if row, ok := m.site.selectedRow(); ok {
			prevPath = row.fullPath
		}
		m.site.setTargets(m.kgTargets)
		m.site.cursor = 0
		for i, r := range m.site.flatten() {
			if r.fullPath == prevPath {
				m.site.cursor = i
				break
			}
		}

		// One flatten+sort per snapshot: recompute the cached rows, feed the
		// table, then let refreshTab re-render only the active pane (the
		// hidden viewports re-sync on their next setTab). The Report tab's
		// glamour re-render is deliberately not re-issued here — report
		// content does not change on KG frames.
		m.refreshFindingRows()
		m.findingsTable.SetRows(m.findingsRows())
		m.refreshTab()

	case AgentFinishedMsg:
		if msg.Gen != m.streamGen {
			return m, m.listenStreamCmd()
		}
		cmds = append(cmds, m.listenStreamCmd())
		m.finished = true
		m.finalReport = msg.Report
		if m.finalReport != "" {
			reportText := "\n" + lipgloss.NewStyle().Foreground(lipgloss.Color("86")).Render("--- Final Report ---\n"+m.finalReport)
			m.allLogs = append(m.allLogs, LogEntry{Category: LogCategoryGeneral, Text: reportText})
			if m.activeTab == tabLogs && m.ready {
				m.refreshLogs(true)
			}
		}
		// Upgrade the one-liner to the full markdown report. The render runs
		// off the Update path; reportGotoTop makes the resulting
		// reportRenderedMsg jump to the top as before.
		m.reportGotoTop = true
		cmds = append(cmds, m.refreshReportCmd(), FetchReportCmd(m.client, m.selectedID(), m.streamGen))

	case ScanErrorMsg:
		if msg.Gen != m.streamGen {
			return m, m.listenStreamCmd()
		}
		cmds = append(cmds, m.listenStreamCmd())
		m.finished = true
		if msg.Error != "" {
			entry := LogEntry{Category: LogCategoryErrors, Text: "⚠ " + msg.Error}
			m.allLogs = append(m.allLogs, entry)
			if m.activeTab == tabLogs && m.ready {
				m.refreshLogs(true)
			}
		}

	case ScanListMsg:
		cmds = append(cmds, m.handleScanListMsg(msg)...)

	case pollTickMsg:
		if m.replaying {
			// Replay is over: one refresh repopulates the logs pane.
			m.replaying = false
			if m.ready && m.activeTab == tabLogs {
				m.refreshLogs(true)
			}
		}
		if msg.FromTick {
			cmds = append(cmds, pollScansCmd(m.client))
		}

	case reportRenderedMsg:
		if cmd := m.applyReportRender(msg); cmd != nil {
			cmds = append(cmds, cmd)
		}

	case ScanCreatedMsg:
		m.form = nil
		if cmd := m.updateScansList(append([]api.ScanSummary{msg.Scan}, m.lastScans...)); cmd != nil {
			cmds = append(cmds, cmd)
		}
		cmds = append(cmds, m.selectScan(msg.Scan)...)

	case ScanCreateErrMsg:
		if m.form != nil {
			m.form.errMsg = msg.Error
			break
		}
		// Stop/delete/scan failures outside the form surface as error logs.
		m.allLogs = append(m.allLogs, LogEntry{Category: LogCategoryErrors, Text: "⚠ " + msg.Error})
		if m.activeTab == tabLogs && m.ready {
			m.refreshLogs(true)
		}

	case ReportFetchedMsg:
		if msg.Gen != m.streamGen {
			return m, nil
		}
		if msg.Err != nil {
			if errors.Is(msg.Err, ErrNoReport) {
				m.reportMissed = true
			}
		} else {
			m.reportMD = msg.Content
			m.reportMissed = false
		}
		cmds = append(cmds, m.refreshReportCmd())

	case spinner.TickMsg:
		if !m.finished {
			var spinnerCmd tea.Cmd
			m.spinner, spinnerCmd = m.spinner.Update(msg)
			cmds = append(cmds, spinnerCmd)
		}
	}

	return m, tea.Batch(cmds...)
}

// handleScanListMsg applies a registry poll result: on failure flag the
// server unreachable and keep the previous list; on success update the list
// and selection as usual. Only tick-driven polls re-arm pollScansCmd, so the
// manual refresh (the r key) never multiplies the poll chain.
func (m *Model) handleScanListMsg(msg ScanListMsg) []tea.Cmd {
	var cmds []tea.Cmd
	if msg.Err == nil {
		m.connDown = false
		if cmd := m.updateScansList(msg.Scans); cmd != nil {
			cmds = append(cmds, cmd)
		}
		if m.selected != nil {
			found := false
			for i := range msg.Scans {
				if msg.Scans[i].ID == m.selected.ID {
					sel := msg.Scans[i]
					m.selected = &sel
					found = true
					break
				}
			}
			if !found {
				m.selected = nil // deleted while following it
			}
		}
	} else {
		m.connDown = true
	}
	if msg.FromTick {
		cmds = append(cmds, pollScansCmd(m.client))
	}
	return cmds
}

// handleMouse routes mouse input: tab-bar clicks, then wheel scrolling for
// the active tab's component.
func (m *Model) handleMouse(msg tea.MouseMsg) []tea.Cmd {
	if m.showHelp {
		m.showHelp = false
		return nil
	}
	// The scan form is modal: mouse clicks (e.g. tab switches that would
	// hide the form) are ignored until it is dismissed.
	if m.form != nil {
		return nil
	}

	if t, ok := m.tabAt(msg.X, msg.Y); ok && msg.Action == tea.MouseActionPress && msg.Button == tea.MouseButtonLeft {
		return m.setTab(t)
	}

	var cmd tea.Cmd
	switch m.activeTab {
	case tabScans:
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			m.scansList.CursorUp()
		case tea.MouseButtonWheelDown:
			m.scansList.CursorDown()
		}
	case tabLogs:
		m.logsViewport, cmd = m.logsViewport.Update(msg)
	case tabTargets:
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			m.targetsList.CursorUp()
		case tea.MouseButtonWheelDown:
			m.targetsList.CursorDown()
		}
		m.syncInspector()
	case tabSitemap:
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			m.site.move(-3)
		case tea.MouseButtonWheelDown:
			m.site.move(3)
		}
		m.syncNodeDetail()
	case tabFindings:
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			m.findingsTable.MoveUp(3)
		case tea.MouseButtonWheelDown:
			m.findingsTable.MoveDown(3)
		}
		m.syncFindingsDetail()
	case tabReport:
		m.reportViewport, cmd = m.reportViewport.Update(msg)
	}
	if cmd != nil {
		return []tea.Cmd{cmd}
	}
	return nil
}

func (m Model) topBarView() string {
	title := lipgloss.NewStyle().Foreground(lipgloss.Color("205")).Bold(true).Render("🔥 Fire Starter")

	var status string
	if m.selected != nil {
		s := m.selected
		glyph := lipgloss.NewStyle().Foreground(scanStatusColor(s.Status)).Render(scanGlyph(s.Status))
		info := fmt.Sprintf("%s %s · %s", s.ID, s.Target, s.Status)
		if elapsed := scanElapsed(*s); elapsed != "" {
			info += " · " + elapsed
		}
		status = glyph + statusStyle.Render(" "+truncateEllipsis(info, max(20, m.width/2)))
	} else if m.finished {
		status = statusStyle.Render("Finished")
	} else {
		status = m.spinner.View() + statusStyle.Render(" Working…")
	}
	elapsed := statusStyle.Render("⏱ " + formatDuration(time.Since(m.start)))
	targets := statusStyle.Render(fmt.Sprintf("Targets %d", len(m.kgTargets)))
	var conn string
	if m.connDown {
		conn = warnStyle.Render("⚠ server unreachable")
	}

	sep := mutedStyle.Render("│")
	line1 := joinNonEmpty([]string{
		title,
		status,
		conn,
		elapsed,
		targets,
		severityBadgesSummary(m.findingRows),
	}, " "+sep+" ")
	// Two always-visible lines: the summary on top and the phase breakdown
	// alone below, so phases are never truncated away.
	// width-2: footerStyle adds one cell of padding on each side.
	return footerStyle.Render(truncateEllipsis(line1, max(1, m.width-2))) + "\n" +
		footerStyle.Render(truncateEllipsis(phaseBreakdown(m.kgTargets), max(1, m.width-2)))
}

func (m Model) tabBarSegments() []string {
	// Below ~60 cells the padded segments plus separators no longer fit;
	// drop the "N " prefixes so hit-testing (tabAt) and rendering stay
	// consistent on narrow terminals.
	compact := m.width > 0 && m.width < 60
	segs := make([]string, len(tabLabels))
	for i, label := range tabLabels {
		if compact {
			label = label[2:]
		}
		if tab(i) == m.activeTab {
			segs[i] = activeFilterStyle.Render(label)
		} else {
			segs[i] = inactiveFilterStyle.Render(label)
		}
	}
	return segs
}

func (m Model) tabBarView() string {
	return strings.Join(m.tabBarSegments(), mutedStyle.Render(" │ "))
}

// tabAt maps a mouse position to a tab when it lands on the tab bar row.
func (m Model) tabAt(x, y int) (tab, bool) {
	if y != m.height-2 {
		return 0, false
	}
	start := 0
	for i, seg := range m.tabBarSegments() {
		w := lipgloss.Width(seg)
		if x >= start && x < start+w {
			return tab(i), true
		}
		start += w + 3 // " │ " separator
	}
	return 0, false
}

func (m Model) logsPaneView() string {
	groupState := "expanded"
	if m.collapsedSummaries {
		groupState = "grouped"
	}
	title := paneTitleStyle.Render(
		truncateEllipsis(fmt.Sprintf(" Execution Log — filter: %s · %s", m.logFilterLabel(), groupState), m.logsViewport.Width))
	scrollStr := fmt.Sprintf(" %3.0f%% ", m.logsViewport.ScrollPercent()*100)
	if m.logsViewport.TotalLineCount() <= m.logsViewport.Height {
		scrollStr = " 100% "
	}
	status := lipgloss.NewStyle().Width(m.logsViewport.Width).Align(lipgloss.Right).Foreground(lipgloss.Color("240")).Render(scrollStr)
	bodyLines := make([]string, 0, 3)
	if m.contentHeight >= 3 {
		bodyLines = append(bodyLines, title)
	}
	bodyLines = append(bodyLines, lipgloss.NewStyle().Height(m.logsViewport.Height).Render(m.logsViewport.View()))
	if m.contentHeight >= 3 {
		bodyLines = append(bodyLines, status)
	}
	body := lipgloss.JoinVertical(lipgloss.Left, bodyLines...)
	return paneBorder(true).Padding(0, 1).Render(body)
}

func (m Model) tabContentView() string {
	switch m.activeTab {
	case tabScans:
		return m.scanTabView()

	case tabLogs:
		return m.logsPaneView()

	case tabTargets:
		listBody := m.targetsList.View()
		if len(m.kgTargets) == 0 {
			listBody = mutedStyle.Render(noTargetsEmptyState)
		}
		listW := max(10, (m.width*45)/100-4)
		body := targetsListHeader(listW)
		if listH := m.contentHeight - 2; listH > 0 {
			body += "\n" + fitLines(listBody, listH)
		} else {
			// Degenerate height (contentHeight == 2): the header alone
			// already fills the pane, matching logsPaneView's convention.
			body = fitLines(body, m.contentHeight)
		}
		return lipgloss.JoinHorizontal(lipgloss.Top,
			paneBorder(true).Padding(0, 1).Render(body),
			paneBorder(false).Padding(0, 1).Render(m.inspectorViewport.View()),
		)

	case tabSitemap:
		return lipgloss.JoinHorizontal(lipgloss.Top,
			paneBorder(true).Padding(0, 1).Render(m.site.render(m.contentHeight)),
			paneBorder(false).Padding(0, 1).Render(m.nodeDetailViewport.View()),
		)

	case tabFindings:
		tableBody := lipgloss.JoinVertical(lipgloss.Left,
			truncateEllipsis(findingsHeader(m.findingRows, m.findingsStatusFilter), max(1, m.width-4)),
			m.findingsTable.View(),
		)
		return lipgloss.JoinVertical(lipgloss.Left,
			paneBorder(true).Padding(0, 1).Render(tableBody),
			paneBorder(false).Padding(0, 1).Render(m.findingsDetail.View()),
		)

	case tabReport:
		return paneBorder(true).Padding(0, 1).Render(m.reportViewport.View())
	}
	return ""
}

func (m Model) helpOverlay(base string) string {
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("205")).
		Padding(1, 2).
		Render(m.help.FullHelpView(m.keys.FullHelp()))
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) View() string {
	if !m.ready {
		return "\n  Initializing..."
	}
	view := lipgloss.JoinVertical(lipgloss.Left,
		m.topBarView(),
		m.tabContentView(),
		m.tabBarView(),
		footerStyle.Render(m.help.View(m.keys)),
	)
	// The view must be exactly the screen: pad short compositions and clip
	// any residual overflow so the terminal never scrolls the top away.
	view = lipgloss.NewStyle().Height(m.height).MaxHeight(m.height).Render(view)
	if m.showHelp {
		view = m.helpOverlay(view)
	}
	return view
}
