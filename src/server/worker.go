package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/api"
	"fire_starter/src/matrix"
	"github.com/charmbracelet/log"
)

// runAgent is the test seam for faking a scan without the real agent loop.
var runAgent = agent.RunAgent

// RunScanWorker is the -scan-worker entry point: it loads the config, reroutes
// all log output into the worker protocol, and emits one JSON WorkerEvent per
// line on out (os.Stdout in production). SIGINT/SIGTERM cancel the agent
// context for a graceful stop. The process exits 0 after a finished event and
// nonzero after an error event.
func RunScanWorker(configPath string, out io.Writer) error {
	cfg, err := agent.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// emitMu serializes every out.Write: the emit closure is shared by the
	// result/error emits, the KG callback, and the eventWriter that
	// redirects charm/stdlib log output — concurrent emitters must not
	// interleave partial protocol lines.
	var emitMu sync.Mutex
	emit := func(ev api.WorkerEvent) {
		b, err := json.Marshal(ev)
		if err != nil {
			return
		}
		emitMu.Lock()
		defer emitMu.Unlock()
		_, _ = out.Write(append(b, '\n'))
	}

	evw := &eventWriter{emit: emit}
	log.SetOutput(evw)
	stdlog.SetOutput(evw)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	onKG := func(kg *matrix.KnowledgeGraph) {
		b, err := kg.ToJSONWithoutTestCases("")
		if err != nil {
			return
		}
		// Project onto the shared DTO (drops base_domain/session_cookies/
		// context from the wire) and stamp the protocol version. Resilience
		// over correctness: if parse or re-marshal fails, emit the raw
		// bytes — a degraded snapshot beats no snapshot. (The raw bytes are
		// v-stamped at the source since the KGWrapper "v" field; the DTO
		// stamping remains the safety net for legacy shapes.)
		if snap, perr := api.ParseKGSnapshot(b); perr != nil {
			log.Warnf("kg snapshot parse failed; emitting raw bytes: %v", perr)
		} else if mb, merr := snap.Marshal(); merr != nil {
			log.Warnf("kg snapshot marshal failed; emitting raw bytes: %v", merr)
		} else {
			b = mb
		}
		emit(api.WorkerEvent{Type: api.EventKG, Data: b})
	}

	result, err := runAgent(ctx, cfg.Target, cfg, onKG)
	if err != nil {
		emit(api.WorkerEvent{Type: api.EventError, Error: err.Error()})
		return err
	}
	emit(api.WorkerEvent{Type: api.EventFinished, Report: result})
	return nil
}

// eventWriter converts raw log output (charm logger, stdlib log, stray
// module prints) into log WorkerEvents using the shared classification, so
// worker logs render identically to in-process ones.
type eventWriter struct {
	emit func(api.WorkerEvent)
}

func (w *eventWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		text, ok := api.NormalizeLogLine(line)
		if !ok {
			continue
		}
		w.emit(api.WorkerEvent{Type: api.EventLog, Entry: api.ParseLogLine(text, time.Now())})
	}
	return len(p), nil
}
