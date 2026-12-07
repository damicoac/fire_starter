package tui

import (
	"strings"

	"github.com/muesli/reflow/wordwrap"
	"github.com/muesli/reflow/wrap"
)

// hardWrap hard-wraps s to w cells per line, breaking unbroken tokens longer
// than the line (URLs, payloads, revealed credentials) that wordwrap would
// leave overflowing. It is ANSI-aware; escape sequences never count toward
// the width. w <= 0 returns s unchanged.
func hardWrap(s string, w int) string {
	if w <= 0 {
		return s
	}
	return wrap.String(s, w)
}

// wrapLogLine soft-wraps text to width at word boundaries, then hard-wraps
// any remaining unbroken tokens to the same width.
func wrapLogLine(text string, width int) string {
	return hardWrap(wordwrap.String(text, width), width)
}

func formatLogText(entry LogEntry, collapsed bool) string {
	// Presentation lives in the TUI: the entry's raw text gets its badges
	// and colors here, at display time.
	text := RenderLogEntry(entry)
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

// noLogEntriesText is the logs-pane empty-state sentinel, shared by
// refreshLogs (which displays it) and the LogMsg handler (which clears it
// before the first real line lands).
const noLogEntriesText = "No log entries for the current filter yet."

// noLogEntriesSentinel renders the sentinel as it appears in visibleLogs.
func noLogEntriesSentinel() string {
	return mutedStyle.Render(noLogEntriesText)
}

// refreshLogs rebuilds the logs viewport content from allLogs under the active
// filter and collapse settings. It is the default-branch logic of the old
// rebuildLogsViewport, extracted so the Logs tab can call it directly.
func (m *Model) refreshLogs(stickBottom bool) {
	raw := filterLogs(m.allLogs, m.activeLogFilter, m.collapsedSummaries)
	if len(raw) == 0 {
		m.visibleLogs = []string{noLogEntriesSentinel()}
	} else {
		m.visibleLogs = make([]string, len(raw))
		for i, line := range raw {
			m.visibleLogs[i] = wrapLogLine(line, m.logsViewport.Width)
		}
	}
	m.logsViewport.SetContent(strings.Join(m.visibleLogs, "\n"))
	if stickBottom {
		m.logsViewport.GotoBottom()
	}
}
