// Package api holds the wire types shared by the REST server (src/server),
// the worker-subprocess protocol, and the TUI client (src/tui). It is the
// only channel through which the TUI may see agent configuration: src/tui
// must not import src/agent.
package api

import (
	"encoding/json"
	"time"

	"fire_starter/src/agent"
)

// ScanConfig is the JSON body of POST /api/v1/scans: exactly the agent's
// config fields. It is a type alias so clients (the TUI form) can build
// configs without importing src/agent.
type ScanConfig = agent.Config

// Credential mirrors the config's credential pair without requiring clients
// to import src/agent.
type Credential = agent.Credential

// DefaultScanConfig returns the agent's default configuration, used to
// prefill the TUI's scan form.
func DefaultScanConfig() ScanConfig { return agent.DefaultConfig() }

// LogCategory classifies a log line for display and filtering.
type LogCategory string

const (
	LogCategoryGeneral LogCategory = "general"
	LogCategoryTools   LogCategory = "tools"
	LogCategoryChat    LogCategory = "chat"
	LogCategoryErrors  LogCategory = "errors"
)

// LogEntry is one classified log line, as carried by the worker protocol
// and the SSE log events.
type LogEntry struct {
	Category LogCategory `json:"category"`
	Text     string      `json:"text"`
}

// EventType is the "type" discriminator of WorkerEvent lines and the SSE
// event name.
type EventType string

const (
	EventLog      EventType = "log"
	EventKG       EventType = "kg"
	EventFinished EventType = "finished"
	EventError    EventType = "error"
	EventStopped  EventType = "stopped"
)

// WorkerEvent is one line of the worker-subprocess protocol: the worker
// emits one JSON object per line on stdout, the server relays it to SSE
// subscribers (log/kg verbatim; finished/error/stopped as emitted).
type WorkerEvent struct {
	Type   EventType       `json:"type"`
	Entry  LogEntry        `json:"entry,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
	Report string          `json:"report,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// ScanStatus is the lifecycle state of a scan in the registry.
type ScanStatus string

const (
	StatusRunning  ScanStatus = "running"
	StatusFinished ScanStatus = "finished"
	StatusError    ScanStatus = "error"
	StatusStopped  ScanStatus = "stopped"
)

// Terminal reports whether the scan has reached a final state.
func (s ScanStatus) Terminal() bool {
	return s == StatusFinished || s == StatusError || s == StatusStopped
}

// ScanSummary is the registry row returned by the scans endpoints.
type ScanSummary struct {
	ID          string     `json:"id"`
	Target      string     `json:"target"`
	Provider    string     `json:"provider"`
	Model       string     `json:"model"`
	Status      ScanStatus `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Error       string     `json:"error,omitempty"`
	ReportReady bool       `json:"report_ready"`
	Result      string     `json:"result,omitempty"`
}
