package tui

import (
	"strconv"
	"strings"

	"fire_starter/src/api"
	"github.com/charmbracelet/lipgloss"
)

// The log wire types and classification live in src/api so the server and
// worker produce identical entries; the TUI aliases them. Presentation
// (badges, colors, quote/summary blocks) lives here: api.LogEntry.Text is
// the RAW line with a plain timestamp prefix, and RenderLogEntry re-applies
// the visuals at display time — ported verbatim from the old
// api.ParseLogLine renderer when presentation moved out of the protocol.
type LogCategory = api.LogCategory

const (
	LogCategoryGeneral = api.LogCategoryGeneral
	LogCategoryTools   = api.LogCategoryTools
	LogCategoryChat    = api.LogCategoryChat
	LogCategoryErrors  = api.LogCategoryErrors
)

type LogEntry = api.LogEntry

// Log-line rendering styles: badges replace their raw markers inline, chat
// text gets a quote border, tool summaries get a collapsible header plus a
// bordered body.
var (
	timeStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	loopBadge       = lipgloss.NewStyle().Background(lipgloss.Color("205")).Foreground(lipgloss.Color("0")).Bold(true).Padding(0, 1)
	toolBadge       = lipgloss.NewStyle().Background(lipgloss.Color("86")).Foreground(lipgloss.Color("0")).Bold(true).Padding(0, 1)
	chatBadge       = lipgloss.NewStyle().Background(lipgloss.Color("111")).Foreground(lipgloss.Color("0")).Bold(true).Padding(0, 1)
	errorBadge      = lipgloss.NewStyle().Background(lipgloss.Color("196")).Foreground(lipgloss.Color("255")).Bold(true).Padding(0, 1)
	helperToolBadge = lipgloss.NewStyle().Background(lipgloss.Color("28")).Foreground(lipgloss.Color("255")).Bold(true).Padding(0, 1)
	quoteStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("111")).Border(lipgloss.NormalBorder(), false, false, false, true).BorderForeground(lipgloss.Color("111")).PaddingLeft(1)
	summaryStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("250")).Border(lipgloss.NormalBorder(), false, false, false, true).BorderForeground(lipgloss.Color("42")).PaddingLeft(1)
	summaryHeader   = lipgloss.NewStyle().Foreground(lipgloss.Color("42")).Bold(true)
)

// RenderLogEntry applies today's log visuals to a LogEntry's raw text: the
// leading "HH:MM:SS " prefix is dimmed, and category markers
// (RED_TEAM_LOOP, TOOL_SELECTED, "Helper tool call:", LLM_CHAT_MESSAGE,
// TOOL_ERROR, TOOL_EXECUTION_SUMMARY) are replaced with their badges — the
// same replacement/quote/summary rendering the old api.ParseLogLine
// performed inline. Entries without a timestamp prefix (TUI-synthesized
// banners) render without the dimmed clock.
func RenderLogEntry(entry api.LogEntry) string {
	ts := ""
	line := entry.Text
	if len(entry.Text) > 9 && entry.Text[2] == ':' && entry.Text[5] == ':' && entry.Text[8] == ' ' {
		ts = timeStyle.Render(entry.Text[:8]) + " "
		line = entry.Text[9:]
	}
	prefix := ts
	lowerLine := strings.ToLower(line)

	if strings.Contains(line, "RED_TEAM_LOOP") {
		badge := loopBadge.Render("RED_TEAM_LOOP")
		rest := strings.Replace(line, "RED_TEAM_LOOP", badge, 1)
		return prefix + rest
	}
	if strings.Contains(line, "TOOL_SELECTED") {
		badge := toolBadge.Render("TOOL_SELECTED")
		rest := strings.Replace(line, "TOOL_SELECTED", badge, 1)
		return prefix + rest
	}
	if strings.Contains(line, "Helper tool call:") {
		badge := helperToolBadge.Render("HELPER_TOOL_CALL")
		rest := strings.Replace(line, "Helper tool call:", badge, 1)
		return prefix + rest
	}
	if strings.Contains(line, "Helper tool execution success:") {
		badge := helperToolBadge.Render("HELPER_TOOL_SUCCESS")
		rest := strings.Replace(line, "Helper tool execution success:", badge, 1)
		return prefix + rest
	}
	if strings.Contains(line, "LLM_CHAT_MESSAGE") {
		badge := chatBadge.Render("LLM_CHAT_MESSAGE")
		rest := strings.Replace(line, "LLM_CHAT_MESSAGE", badge, 1)

		idx := strings.Index(line, `text="`)
		if idx != -1 {
			quoted := line[idx+5:]
			unquoted, err := strconv.Unquote(quoted)
			if err == nil {
				return prefix + badge + "\n" + quoteStyle.Render(strings.TrimSpace(unquoted))
			}
		}
		return prefix + rest
	}
	if strings.Contains(line, "TOOL_ERROR") || strings.Contains(lowerLine, "analysis failed") || strings.Contains(lowerLine, "fatal") || strings.Contains(lowerLine, " error ") {
		badge := errorBadge.Render("ERROR")
		if strings.Contains(line, "TOOL_ERROR") {
			rest := strings.Replace(line, "TOOL_ERROR", badge, 1)
			return prefix + rest
		}
		return prefix + badge + " " + line
	}
	if strings.Contains(line, "TOOL_EXECUTION_SUMMARY") {
		badge := toolBadge.Render("TOOL_EXECUTION_SUMMARY")

		toolPrefix := "tool="
		targetPrefix := "target="
		summaryPrefix := `summary="`

		tIdx := strings.Index(line, toolPrefix)
		tgtIdx := strings.Index(line, targetPrefix)
		sIdx := strings.Index(line, summaryPrefix)

		if tIdx != -1 && sIdx != -1 {
			var toolName string
			var targetName string

			if tgtIdx != -1 && tgtIdx < sIdx {
				toolName = strings.TrimSpace(line[tIdx+len(toolPrefix) : tgtIdx])
				targetName = strings.TrimSpace(line[tgtIdx+len(targetPrefix) : sIdx])
			} else {
				toolName = strings.TrimSpace(line[tIdx+len(toolPrefix) : sIdx])
			}

			quotedSummary := line[sIdx+len(`summary=`):]
			unquoted, err := strconv.Unquote(quotedSummary)
			if err == nil {
				unquoted = strings.ReplaceAll(unquoted, `\n`, "\n")

				headerText := " (" + toolName + ")"
				if targetName != "" {
					headerText = " (" + toolName + " on " + targetName + ")"
				}
				header := prefix + badge + summaryHeader.Render(headerText)
				body := summaryStyle.Render(strings.TrimSpace(unquoted))
				return header + "\n" + body
			}
		}
		rest := strings.Replace(line, "TOOL_EXECUTION_SUMMARY", badge, 1)
		return prefix + rest
	}

	return prefix + line
}
