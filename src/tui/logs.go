package tui

import (
	"strings"

	"github.com/muesli/reflow/wordwrap"
)

func formatLogText(entry LogEntry, collapsed bool) string {
	text := entry.Text
	if collapsed && entry.Category == LogCategoryTools && strings.Contains(text, "TOOL_EXECUTION_SUMMARY") {
		lines := strings.Split(text, "\n")
		if len(lines) > 1 {
			text = lines[0]
		}
	}
	return text
}

func filterLogs(entries []LogEntry, filter LogCategory, collapsed bool) []string {
	filtered := make([]string, 0, len(entries))
	for _, entry := range entries {
		if filter != LogCategoryGeneral && entry.Category != filter {
			continue
		}
		filtered = append(filtered, formatLogText(entry, collapsed))
	}
	return filtered
}

// refreshLogs rebuilds the logs viewport content from allLogs under the active
// filter and collapse settings. It is the default-branch logic of the old
// rebuildLogsViewport, extracted so the Logs tab can call it directly.
func (m *Model) refreshLogs(stickBottom bool) {
	raw := filterLogs(m.allLogs, m.activeLogFilter, m.collapsedSummaries)
	if len(raw) == 0 {
		m.visibleLogs = []string{mutedStyle.Render("No log entries for the current filter yet.")}
	} else {
		m.visibleLogs = make([]string, len(raw))
		for i, line := range raw {
			m.visibleLogs[i] = wordwrap.String(line, m.logsViewport.Width)
		}
	}
	m.logsViewport.SetContent(strings.Join(m.visibleLogs, "\n"))
	if stickBottom {
		m.logsViewport.GotoBottom()
	}
}
