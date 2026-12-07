package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"fire_starter/src/matrix"

	"github.com/charmbracelet/lipgloss"
)

const noSitemapEmptyState = "No site map data discovered yet."

type siteFilter int

const (
	siteFilterAll siteFilter = iota
	siteFilterHide3xx
	siteFilterHide4xx
)

func (f siteFilter) label() string {
	switch f {
	case siteFilterHide3xx:
		return "No 3xx"
	case siteFilterHide4xx:
		return "No 4xx+"
	default:
		return "All"
	}
}

// matches reports whether a node with the given status code is hidden by the
// filter. Structural nodes (status 0) never match.
func (f siteFilter) matches(statusCode int) bool {
	switch f {
	case siteFilterHide3xx:
		return statusCode >= 300 && statusCode < 400
	case siteFilterHide4xx:
		return statusCode >= 400
	default:
		return false
	}
}

// siteRow is one flattened site-map line.
type siteRow struct {
	fullPath   string
	node       *matrix.SiteNode
	depth      int
	expandable bool
	expanded   bool
}

// siteTree is the interactive sitemap explorer: one target's tree at a time,
// with per-path collapse state and a status filter. The flattened rows are
// cached; the mutators that change the output (targets rebind, collapse
// toggle, filter/target cycle) mark the cache dirty.
type siteTree struct {
	targets   []KGTarget
	targetIdx int
	cursor    int
	collapsed map[string]bool
	filter    siteFilter
	width     int
	rows      []siteRow
	rowsDirty bool
}

func newSiteTree(targets []KGTarget, width int) siteTree {
	return siteTree{
		targets:   targets,
		collapsed: make(map[string]bool),
		width:     width,
		rowsDirty: true,
	}
}

// setTargets rebinds the tree to a fresh KG target slice (the KGUpdateMsg
// handler is the production caller) and invalidates the row cache.
func (st *siteTree) setTargets(targets []KGTarget) {
	st.targets = targets
	if st.targetIdx >= len(targets) {
		st.targetIdx = 0
	}
	st.rowsDirty = true
}

// siteMap returns the active target's sitemap, falling back to a root-only
// map when nothing has been harvested yet.
func (st *siteTree) siteMap() *matrix.SiteMap {
	if st.targetIdx < 0 || st.targetIdx >= len(st.targets) {
		return nil
	}
	if sm := st.targets[st.targetIdx].SiteMap; sm != nil {
		return sm
	}
	return matrix.NewSiteMap(st.targets[st.targetIdx].Value)
}

// flatten returns the active sitemap's display rows, rebuilding the cache
// only when a mutator marked it dirty. A collapsed node contributes itself
// but no descendants; nodes matching the active filter are skipped together
// with their subtrees.
func (st *siteTree) flatten() []siteRow {
	if st.rowsDirty {
		st.rows = nil
		sm := st.siteMap()
		if sm != nil {
			rows := make([]siteRow, 0, sm.NodeCount())
			st.walk(sm.Root, "/", 0, &rows)
			st.rows = rows
		}
		st.rowsDirty = false
	}
	return st.rows
}

// collapseKey namespaces a full path by target index so collapse state does
// not bleed across targets.
func (st *siteTree) collapseKey(fullPath string) string {
	return strconv.Itoa(st.targetIdx) + "|" + fullPath
}

func (st *siteTree) walk(node *matrix.SiteNode, fullPath string, depth int, rows *[]siteRow) {
	children := node.SortedChildren()
	expandable := len(children) > 0
	expanded := expandable && !st.collapsed[st.collapseKey(fullPath)]
	*rows = append(*rows, siteRow{fullPath: fullPath, node: node, depth: depth, expandable: expandable, expanded: expanded})
	if !expanded {
		return
	}
	for _, child := range children {
		if st.filter.matches(child.StatusCode) {
			continue
		}
		st.walk(child, joinSitePath(fullPath, child.Path), depth+1, rows)
	}
}

func joinSitePath(parent, segment string) string {
	if parent == "/" {
		return "/" + segment
	}
	return parent + "/" + segment
}

func (st *siteTree) move(d int) {
	rows := st.flatten()
	if len(rows) == 0 {
		st.cursor = 0
		return
	}
	st.cursor = max(0, min(st.cursor+d, len(rows)-1))
}

func (st *siteTree) clampCursor() {
	rows := st.flatten()
	if len(rows) == 0 {
		st.cursor = 0
		return
	}
	st.cursor = max(0, min(st.cursor, len(rows)-1))
}

// toggleExpand flips collapse state for the selected row; leaves are ignored.
func (st *siteTree) toggleExpand() {
	row, ok := st.selectedRow()
	if !ok || !row.expandable {
		return
	}
	if st.collapsed[st.collapseKey(row.fullPath)] {
		delete(st.collapsed, st.collapseKey(row.fullPath))
	} else {
		st.collapsed[st.collapseKey(row.fullPath)] = true
	}
	st.rowsDirty = true
	st.clampCursor()
}

func (st *siteTree) cycleTarget() {
	if len(st.targets) == 0 {
		return
	}
	st.targetIdx = (st.targetIdx + 1) % len(st.targets)
	st.cursor = 0
	st.rowsDirty = true
}

func (st *siteTree) cycleFilter() {
	st.filter = (st.filter + 1) % (siteFilterHide4xx + 1)
	st.rowsDirty = true
	st.clampCursor()
}

func (st *siteTree) selectedRow() (siteRow, bool) {
	rows := st.flatten()
	if st.cursor < 0 || st.cursor >= len(rows) {
		return siteRow{}, false
	}
	return rows[st.cursor], true
}

// collapseOrParent collapses the selected node when it is an expanded
// branch; otherwise jumps the cursor to the nearest ancestor row.
func (st *siteTree) collapseOrParent() {
	row, ok := st.selectedRow()
	if !ok {
		return
	}
	if row.expandable && row.expanded {
		st.toggleExpand()
		return
	}
	rows := st.flatten()
	for i := st.cursor - 1; i >= 0; i-- {
		if rows[i].depth < row.depth {
			st.cursor = i
			return
		}
	}
}

// siteStatusColor colors a status code badge.
func siteStatusColor(statusCode int) lipgloss.Color {
	switch {
	case statusCode >= 200 && statusCode < 300:
		return lipgloss.Color("46")
	case statusCode >= 300 && statusCode < 400:
		return lipgloss.Color("220")
	case statusCode >= 400:
		return lipgloss.Color("196")
	default:
		return lipgloss.Color("240")
	}
}

// render draws the tree pane: header, then the rows windowed so the cursor
// row is always visible. height is the pane's inner height.
func (st *siteTree) render(height int) string {
	if len(st.targets) == 0 {
		return mutedStyle.Render(noSitemapEmptyState)
	}
	t := st.targets[st.targetIdx]

	header := paneTitleStyle.Render(
		fmt.Sprintf("🌐 Sitemap — target %d/%d: %s (score %d)", st.targetIdx+1, len(st.targets), t.Value, t.Score),
	) + "  " + mutedStyle.Render(fmt.Sprintf("filter: %s │ x filter │ t target", st.filter.label()))

	rows := st.flatten()
	var b strings.Builder
	b.WriteString(truncateEllipsis(header, st.width) + "\n")

	if len(rows) == 0 {
		b.WriteString(mutedStyle.Render("No nodes match the current filter.") + "\n")
		return b.String()
	}

	methodStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("214")).Bold(true)
	paramStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("220"))
	selectedStyle := lipgloss.NewStyle().Background(lipgloss.Color("236"))

	start, end := siteWindow(len(rows), st.cursor, max(1, height-1))
	for i := start; i < end; i++ {
		row := rows[i]

		marker := " "
		if row.expandable {
			if row.expanded {
				marker = "▾"
			} else {
				marker = "▸"
			}
		}

		line := strings.Repeat("  ", row.depth) + marker + " "
		pathBudget := max(10, st.width-2*row.depth-4)
		dirStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("86"))
		if row.expandable {
			line += dirStyle.Bold(row.expanded).Render(truncateEllipsis(row.fullPath, pathBudget))
		} else {
			line += truncateEllipsis(row.fullPath, pathBudget)
		}
		if row.node.Method != "" {
			line += " " + methodStyle.Render("["+row.node.Method+"]")
		}
		if row.node.StatusCode > 0 {
			line += " " + lipgloss.NewStyle().Foreground(siteStatusColor(row.node.StatusCode)).Render(fmt.Sprintf("[%d]", row.node.StatusCode))
		}
		if len(row.node.Parameters) > 0 {
			line += " " + paramStyle.Render("?"+strings.Join(row.node.Parameters, ","))
		}
		if i == st.cursor {
			line = selectedStyle.Render(line)
		}
		b.WriteString(truncateEllipsis(line, st.width) + "\n")
	}
	return b.String()
}

// siteWindow picks the [start,end) slice of n rows that keeps cursor visible
// in a height-cell window, biased to center the cursor.
func siteWindow(n, cursor, height int) (int, int) {
	if height >= n {
		return 0, n
	}
	start := max(0, min(cursor-height/2, n-height))
	return start, start + height
}

// renderNodeDetail renders the right-hand detail pane for one site row.
func renderNodeDetail(row siteRow, width int) string {
	var b strings.Builder

	b.WriteString(sectionTitleStyle.Foreground(lipgloss.Color("86")).Render(truncateEllipsis(row.fullPath, max(10, width-2))) + "\n\n")

	method := row.node.Method
	if method == "" {
		method = "—"
	}
	b.WriteString(mutedStyle.Render("Method: ") + lipgloss.NewStyle().Foreground(lipgloss.Color("214")).Bold(true).Render(method) + "\n")

	status := fmt.Sprintf("%d", row.node.StatusCode)
	b.WriteString(mutedStyle.Render("Status: ") + lipgloss.NewStyle().Foreground(siteStatusColor(row.node.StatusCode)).Render(status) + "\n")

	contentType := row.node.ContentType
	if contentType == "" {
		contentType = "—"
	}
	b.WriteString(mutedStyle.Render("Content type: ") + contentType + "\n")

	if len(row.node.Parameters) > 0 {
		b.WriteString(mutedStyle.Render("Parameters:") + "\n")
		for _, p := range row.node.Parameters {
			b.WriteString("  • " + truncateEllipsis(p, max(4, width-4)) + "\n")
		}
	}

	discovered := "unknown"
	if !row.node.Discovered.IsZero() {
		discovered = row.node.Discovered.Format(time.RFC3339)
	}
	b.WriteString(mutedStyle.Render("Discovered: ") + discovered + "\n")

	return b.String()
}
