package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"fire_starter/src/api"
	tea "github.com/charmbracelet/bubbletea"
)

// ErrNoReport is returned by GetReport when the scan has not written its
// report yet.
var ErrNoReport = errors.New("report not ready")

// SSE reconnect backoff bounds: the delay doubles per failed reconnect
// attempt (starting here) and never grows past the cap; it resets to the
// initial delay once a connection delivered at least one event.
const (
	streamInitialBackoff = time.Second
	streamMaxBackoff     = 30 * time.Second
)

// Client is the TUI's HTTP+SSE client for the fire_starter API server.
// A nil *Client means "not connected": all network commands degrade to
// no-ops.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func (c *Client) httpc() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) setAuth(req *http.Request) {
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}

// ListScans returns all scans, newest first.
func (c *Client) ListScans(ctx context.Context) ([]api.ScanSummary, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/scans", nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)
	resp, err := c.httpc().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list scans: %s", resp.Status)
	}
	var body struct {
		Scans []api.ScanSummary `json:"scans"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body.Scans, nil
}

// CreateScan starts a new scan with the given config.
func (c *Client) CreateScan(ctx context.Context, cfg api.ScanConfig) (api.ScanSummary, error) {
	body, err := json.Marshal(cfg)
	if err != nil {
		return api.ScanSummary{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/scans", bytes.NewReader(body))
	if err != nil {
		return api.ScanSummary{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)
	resp, err := c.httpc().Do(req)
	if err != nil {
		return api.ScanSummary{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return api.ScanSummary{}, fmt.Errorf("create scan: %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var sum api.ScanSummary
	if err := json.NewDecoder(resp.Body).Decode(&sum); err != nil {
		return api.ScanSummary{}, err
	}
	return sum, nil
}

// StopScan requests a graceful stop of a running scan.
func (c *Client) StopScan(ctx context.Context, id string) error {
	return c.simpleScanAction(ctx, http.MethodPost, "/api/v1/scans/"+id+"/stop")
}

// DeleteScan removes a non-running scan from the registry.
func (c *Client) DeleteScan(ctx context.Context, id string) error {
	return c.simpleScanAction(ctx, http.MethodDelete, "/api/v1/scans/"+id)
}

func (c *Client) simpleScanAction(ctx context.Context, method, path string) error {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	c.setAuth(req)
	resp, err := c.httpc().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(data)))
	}
	return nil
}

// GetReport fetches a scan's markdown report. ErrNoReport when the scan has
// not finished writing it.
func (c *Client) GetReport(ctx context.Context, id string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/scans/"+id+"/report", nil)
	if err != nil {
		return "", err
	}
	c.setAuth(req)
	resp, err := c.httpc().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", err
		}
		return string(data), nil
	case http.StatusNotFound:
		return "", ErrNoReport
	default:
		return "", fmt.Errorf("get report: %s", resp.Status)
	}
}

// Stream subscribes to a scan's SSE event stream, translating events into
// tea.Messages on out. It first emits StreamResetMsg{Gen} on every (re)connect
// so the model can clear per-scan state, then maps:
//
//	log → LogMsg, kg → KGUpdateMsg, finished → AgentFinishedMsg,
//	error|stopped → ScanErrorMsg.
//
// Every message carries Gen so the model can drop stale streams after rapid
// scan switches. Disconnections before a terminal event reconnect with an
// exponential backoff (1s doubling per failed attempt, capped at 30s, reset
// to 1s once a connection delivered at least one event — server replay makes
// reconnects lossless); after a terminal event the stream ends on the next
// disconnect.
func (c *Client) Stream(ctx context.Context, id string, gen int64, out chan<- tea.Msg) {
	terminalSeen := false
	delivered := false // any event arrived on the current connection
	backoff := streamInitialBackoff
	for ctx.Err() == nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/scans/"+id+"/events", nil)
		if err != nil {
			out <- ScanErrorMsg{Gen: gen, Error: err.Error()}
			return
		}
		req.Header.Set("Accept", "text/event-stream")
		c.setAuth(req)
		resp, err := c.httpc().Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !c.sleepBackoff(ctx, backoff) {
				return
			}
			backoff = min(streamMaxBackoff, backoff*2)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				out <- ScanErrorMsg{Gen: gen, Error: "scan not found (server restarted?)"}
				return
			}
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				out <- ScanErrorMsg{Gen: gen, Error: fmt.Sprintf("stream rejected: %s (check the API token)", resp.Status)}
				return
			}
			if !c.sleepBackoff(ctx, backoff) {
				return
			}
			backoff = min(streamMaxBackoff, backoff*2)
			continue
		}

		out <- StreamResetMsg{Gen: gen}
		err = api.ReadEvents(resp.Body, func(event string, data []byte) error {
			delivered = true
			switch event {
			case "log":
				var entry api.LogEntry
				if json.Unmarshal(data, &entry) == nil {
					out <- LogMsg{Gen: gen, Entry: entry}
				}
			case "kg":
				out <- KGUpdateMsg{Gen: gen, Data: append([]byte(nil), data...)}
			case "finished":
				var payload struct {
					Report string `json:"report"`
				}
				_ = json.Unmarshal(data, &payload)
				terminalSeen = true
				out <- AgentFinishedMsg{Gen: gen, Report: payload.Report}
			case "error":
				var payload struct {
					Error string `json:"error"`
				}
				_ = json.Unmarshal(data, &payload)
				terminalSeen = true
				out <- ScanErrorMsg{Gen: gen, Error: payload.Error}
			case "stopped":
				terminalSeen = true
				out <- ScanErrorMsg{Gen: gen, Error: "scan stopped"}
			}
			return nil
		})
		resp.Body.Close()
		if ctx.Err() != nil || terminalSeen {
			return
		}
		if delivered {
			// The connection worked; the next reconnect starts from the
			// initial delay again.
			delivered = false
			backoff = streamInitialBackoff
		}
		if !c.sleepBackoff(ctx, backoff) {
			return
		}
		backoff = min(streamMaxBackoff, backoff*2)
	}
}

func (c *Client) sleepBackoff(ctx context.Context, delay time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

// StreamResetMsg precedes every (re)connect's replay: the model clears all
// per-scan state before the replayed events arrive.
type StreamResetMsg struct {
	Gen int64
}

// ScanErrorMsg carries a scan-level failure (worker error, stopped, or a
// client-side stream problem).
type ScanErrorMsg struct {
	Gen   int64
	Error string
}

// ScanListMsg is the periodic registry poll result. Err != nil means the
// poll failed (the model flags the server unreachable and keeps the previous
// list); FromTick marks tick-driven polls — only they re-arm pollScansCmd, so
// manual refreshes (the r key) never multiply the poll chain.
type ScanListMsg struct {
	Scans    []api.ScanSummary
	FromTick bool
	Err      error
}

// ScanCreatedMsg confirms a form submit created and started a scan.
type ScanCreatedMsg struct {
	Scan api.ScanSummary
}

// ScanCreateErrMsg reports a failed scan creation (shown in the form).
type ScanCreateErrMsg struct {
	Error string
}

// ReportFetchedMsg carries the fetched markdown report for the selected scan.
type ReportFetchedMsg struct {
	Gen     int64
	Content string
	Err     error
}

// pollTickMsg keeps the registry poll loop alive when no client is set (or
// the poll failed); Update re-issues pollScansCmd on it only when FromTick is
// set — manual refreshes stay manual. It also ends a log replay (the flag
// clearing/refresh happens in Update).
type pollTickMsg struct {
	FromTick bool
}
