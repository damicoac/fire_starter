package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"fire_starter/src/api"
	tea "github.com/charmbracelet/bubbletea"
)

// sseServer builds an httptest server whose /api/v1/scans/s1/events handler
// runs conn(n, w, r) for each connection (n = 1-based connection count).
func newSSEServer(t *testing.T, conn func(n int, w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	counter := &connectionCounter{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scans/s1/events", func(w http.ResponseWriter, r *http.Request) {
		conn(counter.add(), w, r)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

type connectionCounter struct {
	mu    sync.Mutex
	count int
}

func (c *connectionCounter) add() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count++
	return c.count
}

// collectMsgs drains n messages, each within a deadline.
func collectMsgs(t *testing.T, ch <-chan tea.Msg, n int) []tea.Msg {
	t.Helper()
	got := make([]tea.Msg, 0, n)
	for range n {
		select {
		case m := <-ch:
			got = append(got, m)
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for message %d/%d", len(got)+1, n)
		}
	}
	return got
}

func writeEvent(w http.ResponseWriter, event string, data string) {
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func TestStreamMessageSequence(t *testing.T) {
	srv := newSSEServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n != 1 {
			// The stream must not reconnect after a terminal event; if it
			// does, block until the client goes away.
			<-r.Context().Done()
			return
		}
		writeEvent(w, "log", `{"category":"tools","text":"tool ran"}`)
		writeEvent(w, "kg", `{"targets":{}}`)
		writeEvent(w, "finished", `{"report":"done!"}`)
		<-r.Context().Done() // connection stays open after terminal events
	})

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan tea.Msg, 16)
	go c.Stream(ctx, "s1", 7, ch)

	msgs := collectMsgs(t, ch, 4)
	if _, ok := msgs[0].(StreamResetMsg); !ok {
		t.Fatalf("first message must be StreamResetMsg, got %T", msgs[0])
	}
	log, ok := msgs[1].(LogMsg)
	if !ok || log.Gen != 7 || log.Entry.Category != api.LogCategoryTools || log.Entry.Text != "tool ran" {
		t.Fatalf("msg[1] = %#v", msgs[1])
	}
	kg, ok := msgs[2].(KGUpdateMsg)
	if !ok || kg.Gen != 7 || string(kg.Data) != `{"targets":{}}` {
		t.Fatalf("msg[2] = %#v", msgs[2])
	}
	fin, ok := msgs[3].(AgentFinishedMsg)
	if !ok || fin.Gen != 7 || fin.Report != "done!" {
		t.Fatalf("msg[3] = %#v", msgs[3])
	}
}

func TestStreamReconnectWithResetFirst(t *testing.T) {
	srv := newSSEServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			writeEvent(w, "log", `{"category":"general","text":"conn1"}`)
			// Drop the first connection without a terminal event.
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		// The real server replays buffered events on every connect.
		writeEvent(w, "log", `{"category":"general","text":"conn1"}`)
		writeEvent(w, "log", `{"category":"general","text":"conn2-late"}`)
		<-r.Context().Done()
	})

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan tea.Msg, 16)
	go c.Stream(ctx, "s1", 3, ch)

	msgs := collectMsgs(t, ch, 5)
	// reset, log(conn1), reset, log(conn1 replay), log(conn2-late)
	resets := 0
	var texts []string
	for _, m := range msgs {
		switch v := m.(type) {
		case StreamResetMsg:
			resets++
			if v.Gen != 3 {
				t.Fatalf("reset gen = %d, want 3", v.Gen)
			}
		case LogMsg:
			if v.Gen != 3 {
				t.Fatalf("log gen = %d, want 3", v.Gen)
			}
			texts = append(texts, v.Entry.Text)
		default:
			t.Fatalf("unexpected message %T", m)
		}
	}
	if resets != 2 {
		t.Fatalf("resets = %d, want 2 (one per connect)", resets)
	}
	if len(texts) != 3 || texts[0] != "conn1" || texts[1] != "conn1" || texts[2] != "conn2-late" {
		t.Fatalf("texts = %v", texts)
	}
}

func TestStreamNotFound(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scans/zz/events", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c := &Client{BaseURL: ts.URL, HTTP: ts.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan tea.Msg, 4)
	go c.Stream(ctx, "zz", 1, ch)

	msgs := collectMsgs(t, ch, 1)
	errMsg, ok := msgs[0].(ScanErrorMsg)
	if !ok || errMsg.Gen != 1 || errMsg.Error == "" {
		t.Fatalf("msg = %#v", msgs[0])
	}
}

func TestStreamStoppedEvent(t *testing.T) {
	srv := newSSEServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n != 1 {
			<-r.Context().Done()
			return
		}
		writeEvent(w, "stopped", "{}")
		<-r.Context().Done()
	})
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan tea.Msg, 4)
	go c.Stream(ctx, "s1", 5, ch)

	msgs := collectMsgs(t, ch, 2) // reset + stopped
	errMsg, ok := msgs[1].(ScanErrorMsg)
	if !ok || errMsg.Gen != 5 || errMsg.Error != "scan stopped" {
		t.Fatalf("stopped msg = %#v", msgs[1])
	}
}

// TestStreamReconnectBackoffDoubles: repeated failed connects back off
// exponentially (1s, then 2s) instead of retrying at a fixed cadence.
func TestStreamReconnectBackoffDoubles(t *testing.T) {
	var mu sync.Mutex
	start := time.Now()
	var arrivals []time.Duration
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Since(start))
		mu.Unlock()
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Stream(ctx, "s1", 1, make(chan tea.Msg, 1))
	}()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(arrivals) < 3 {
		t.Fatalf("got %d connect attempts in 4.5s (%v), want >= 3", len(arrivals), arrivals)
	}
	d1 := arrivals[1] - arrivals[0]
	d2 := arrivals[2] - arrivals[1]
	if d1 < 800*time.Millisecond || d1 > 1700*time.Millisecond {
		t.Fatalf("first retry gap %v, want ~1s (arrivals: %v)", d1, arrivals)
	}
	if d2 < 1800*time.Millisecond || d2 > 3200*time.Millisecond {
		t.Fatalf("second retry gap %v, want ~2s — backoff must double (arrivals: %v)", d2, arrivals)
	}
}

func TestScanListCreateWire(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scans", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"scans":[{"id":"s2","target":"http://x","provider":"openrouter","model":"openai/gpt-4o","status":"running","created_at":"2026-12-05T10:00:00Z","report_ready":false}]}`)
	})
	mux.HandleFunc("POST /api/v1/scans", func(w http.ResponseWriter, r *http.Request) {
		var cfg api.ScanConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			t.Errorf("decode config: %v", err)
		}
		if cfg.Target != "http://x" {
			t.Errorf("target = %q", cfg.Target)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"id":"s3","target":"http://x","status":"running","created_at":"2026-12-05T10:00:00Z"}`)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c := &Client{BaseURL: ts.URL, HTTP: ts.Client()}
	scans, err := c.ListScans(context.Background())
	if err != nil {
		t.Fatalf("ListScans: %v", err)
	}
	if len(scans) != 1 || scans[0].ID != "s2" || scans[0].Status != api.StatusRunning {
		t.Fatalf("scans = %+v", scans)
	}

	sum, err := c.CreateScan(context.Background(), api.ScanConfig{Target: "http://x"})
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if sum.ID != "s3" {
		t.Fatalf("summary = %+v", sum)
	}
}

func TestStreamAuthRejectionTerminal(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scans/s1/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"unauthorized"}`)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c := &Client{BaseURL: ts.URL, HTTP: ts.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan tea.Msg, 4)
	go c.Stream(ctx, "s1", 9, ch)

	// The 401 short-circuits before any StreamResetMsg: the rejection is the
	// only message.
	msgs := collectMsgs(t, ch, 1)
	errMsg, ok := msgs[0].(ScanErrorMsg)
	if !ok || errMsg.Gen != 9 {
		t.Fatalf("msg = %#v", msgs[1])
	}
	if !strings.Contains(errMsg.Error, "stream rejected") {
		t.Fatalf("rejection error = %q", errMsg.Error)
	}
}

func TestGetReportLifecycle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scans/s1/report", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/markdown")
		fmt.Fprint(w, "# Report")
	})
	mux.HandleFunc("GET /api/v1/scans/s2/report", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "report not ready", http.StatusNotFound)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c := &Client{BaseURL: ts.URL, HTTP: ts.Client()}
	got, err := c.GetReport(context.Background(), "s1")
	if err != nil || got != "# Report" {
		t.Fatalf("GetReport = %q, %v", got, err)
	}
	if _, err := c.GetReport(context.Background(), "s2"); err != ErrNoReport {
		t.Fatalf("missing report err = %v, want ErrNoReport", err)
	}
}

func TestClientBearerTokenHeader(t *testing.T) {
	var seenAuth []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		if r.URL.Path == "/api/v1/scans" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"scans":[]}`)
			return
		}
		if r.URL.Path == "/api/v1/scans/s1/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: stopped\ndata: {}\n\n")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	c := &Client{BaseURL: ts.URL, Token: "my-secret-token"}
	if _, err := c.ListScans(context.Background()); err != nil {
		t.Fatalf("ListScans: %v", err)
	}
	ch := make(chan tea.Msg, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c.Stream(ctx, "s1", 1, ch)

	if len(seenAuth) < 2 {
		t.Fatalf("expected >= 2 requests, got %d", len(seenAuth))
	}
	for i, hdr := range seenAuth {
		if hdr != "Bearer my-secret-token" {
			t.Errorf("request %d Authorization = %q, want Bearer my-secret-token", i, hdr)
		}
	}
}
