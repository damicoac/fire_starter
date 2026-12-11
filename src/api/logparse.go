package api

import (
	"strings"
	"time"
)

// NormalizeLogLine applies the shared log-filter rules to one raw log line:
// it trims trailing newlines, drops non-display noise (KG update echoes,
// cookie-encoding warnings, empty lines) and strips the charm
// "YYYY/MM/DD HH:MM:SS " prefix when present. The bool is false when the
// line must be dropped entirely.
func NormalizeLogLine(line string) (string, bool) {
	text := strings.TrimRight(line, "\r\n")
	if text == "" {
		return "", false
	}
	if strings.Contains(text, "KNOWLEDGE_GRAPH_UPDATE") {
		return "", false
	}
	if strings.Contains(text, "Cookie.Value; dropping invalid bytes") || strings.Contains(text, "net/http: invalid byte") {
		return "", false
	}

	parts := strings.SplitN(text, " ", 4)
	if len(parts) >= 4 && len(parts[0]) == 10 && strings.Contains(parts[0], "/") && len(parts[1]) == 8 && strings.Contains(parts[1], ":") {
		text = parts[3]
	}
	return text, true
}

// ParseLogLine classifies one normalized log line into a LogEntry carrying
// the RAW line text (no ANSI, no badges) plus a plain timestamp prefix.
// Category drives the Web UI's log filters; presentation (badges, colors,
// quote/summary blocks) lives in src/web/assets/js/format.js
// (renderLogEntry) so the
// worker protocol stays machine-readable — external REST consumers stop
// receiving ANSI bytes.
func ParseLogLine(line string, now time.Time) LogEntry {
	ts := now.Format("15:04:05")
	lowerLine := strings.ToLower(line)

	if strings.Contains(line, "RED_TEAM_LOOP") {
		return LogEntry{Category: LogCategoryGeneral, Text: ts + " " + line}
	}
	if strings.Contains(line, "TOOL_SELECTED") {
		return LogEntry{Category: LogCategoryTools, Text: ts + " " + line}
	}
	if strings.Contains(line, "Helper tool call:") {
		return LogEntry{Category: LogCategoryTools, Text: ts + " " + line}
	}
	if strings.Contains(line, "Helper tool execution success:") {
		return LogEntry{Category: LogCategoryTools, Text: ts + " " + line}
	}
	if strings.Contains(line, "LLM_CHAT_MESSAGE") {
		return LogEntry{Category: LogCategoryChat, Text: ts + " " + line}
	}
	if strings.Contains(line, "TOOL_ERROR") || strings.Contains(lowerLine, "analysis failed") || strings.Contains(lowerLine, "fatal") || strings.Contains(lowerLine, " error ") {
		return LogEntry{Category: LogCategoryErrors, Text: ts + " " + line}
	}
	if strings.Contains(line, "TOOL_EXECUTION_SUMMARY") {
		return LogEntry{Category: LogCategoryTools, Text: ts + " " + line}
	}

	return LogEntry{Category: LogCategoryGeneral, Text: ts + " " + line}
}
