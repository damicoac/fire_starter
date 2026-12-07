package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/api"
	"github.com/charmbracelet/log"
)

// scanRunner spawns one scan and returns a Closer that stops it
// (SIGTERM, grace, SIGKILL). The production implementation execs a
// -scan-worker subprocess of this binary; tests substitute a fake.
type scanRunner interface {
	start(ctx context.Context, cfg agent.Config, emit func(api.WorkerEvent)) (io.Closer, error)
}

type workerContextKey int

const (
	ctxKeyScanID workerContextKey = iota
	ctxKeyExtraEnv
)

func withWorkerEnv(ctx context.Context, scanID string, extraEnv []string) context.Context {
	ctx = context.WithValue(ctx, ctxKeyScanID, scanID)
	if len(extraEnv) > 0 {
		ctx = context.WithValue(ctx, ctxKeyExtraEnv, extraEnv)
	}
	return ctx
}

// subprocessRunner runs the worker subprocess of the server's own binary.
// The worker inherits the server's CWD and receives FIRE_STARTER_SCAN_ID and
// any OOB broker / egress policy env vars from the server context.
type subprocessRunner struct {
	self string
}

func (r subprocessRunner) start(ctx context.Context, cfg agent.Config, emit func(api.WorkerEvent)) (io.Closer, error) {
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	tmp, err := os.CreateTemp("", "fire-starter-scan-*.json")
	if err != nil {
		return nil, fmt.Errorf("create config temp file: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(cfgJSON); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return nil, fmt.Errorf("write config temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("close config temp file: %w", err)
	}

	cmd := exec.Command(r.self, "-scan-worker", "-config", tmpPath)
	env := os.Environ()
	if scanID, ok := ctx.Value(ctxKeyScanID).(string); ok && scanID != "" {
		env = append(env, "FIRE_STARTER_SCAN_ID="+scanID)
	}
	if extraEnv, ok := ctx.Value(ctxKeyExtraEnv).([]string); ok && len(extraEnv) > 0 {
		env = append(env, extraEnv...)
	}
	cmd.Env = env
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("worker stdout pipe: %w", err)
	}
	// Worker stderr (charm log, stray prints) goes to the server's own
	// stderr for operator visibility.
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("start worker: %w", err)
	}

	waitDone := make(chan struct{})
	stopper := &processStopper{cmd: cmd, waitDone: waitDone}

	go func() {
		defer close(waitDone)
		defer os.Remove(tmpPath)
		r.pumpStdout(cmd, stdout, emit)
	}()
	return stopper, nil
}

// pumpStdout decodes the worker protocol until the process exits, then
// synthesizes an error event if the worker died without a terminal event.
func (r subprocessRunner) pumpStdout(cmd *exec.Cmd, stdout io.Reader, emit func(api.WorkerEvent)) {
	scanner := bufio.NewScanner(stdout)
	// KG snapshots are single-line JSON and can be large; debounce keeps
	// them bounded but stay generous.
	scanner.Buffer(make([]byte, 0, 64*1024), 32*1024*1024)

	terminated := false
	for scanner.Scan() {
		var ev api.WorkerEvent
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			// Stray module print leaked into the protocol stream: log it
			// server-side with the scan worker pid and skip the line.
			log.Warnf("scan worker (pid %d): non-protocol stdout: %s", cmd.Process.Pid, strings.TrimSpace(scanner.Text()))
			continue
		}
		if ev.Type == api.EventFinished || ev.Type == api.EventError {
			terminated = true
		}
		emit(ev)
	}
	waitErr := cmd.Wait()
	if !terminated {
		emit(api.WorkerEvent{Type: api.EventError, Error: stdoutFailureDetail(scanner.Err(), waitErr, cmd.ProcessState)})
	}
}

// stdoutFailureDetail builds the error text synthesized for a worker that
// produced no terminal event. A non-nil scanErr (e.g. bufio.ErrTooLong when
// a KG line outgrew the scanner buffer) is a stream failure, not a clean
// exit, and must lead the detail so it is not misdiagnosed.
func stdoutFailureDetail(scanErr error, waitErr error, ps *os.ProcessState) string {
	reason := "exit status unknown"
	if waitErr != nil {
		reason = waitErr.Error()
	} else if ps != nil {
		reason = fmt.Sprintf("exit code %d", ps.ExitCode())
	}
	if scanErr != nil {
		return fmt.Sprintf("worker exited without terminal event: stdout stream error: %v; %s", scanErr, reason)
	}
	return "worker exited without terminal event: " + reason
}

// processStopper stops the worker: SIGTERM, stopGrace to exit, then SIGKILL.
type processStopper struct {
	cmd      *exec.Cmd
	waitDone chan struct{} // closed by the stdout monitor after Wait
	once     sync.Once
}

func (p *processStopper) signal(sig syscall.Signal) {
	if p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(sig)
}

// Close is idempotent and blocks until the process is reaped.
func (p *processStopper) Close() error {
	p.once.Do(func() {
		p.signal(syscall.SIGTERM)
		select {
		case <-p.waitDone:
		case <-time.After(stopGrace):
			p.signal(syscall.SIGKILL)
			<-p.waitDone
		}
	})
	return nil
}
