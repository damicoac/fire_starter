package tui

import (
	"fire_starter/src/api"
)

// The log wire types and classification live in src/api so the server and
// worker produce identical entries; the TUI aliases them.
type LogCategory = api.LogCategory

const (
	LogCategoryGeneral = api.LogCategoryGeneral
	LogCategoryTools   = api.LogCategoryTools
	LogCategoryChat    = api.LogCategoryChat
	LogCategoryErrors  = api.LogCategoryErrors
)

type LogEntry = api.LogEntry
