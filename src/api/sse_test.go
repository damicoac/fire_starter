package api

import (
	"errors"
	"strings"
	"testing"
)

func TestWriteReadRoundTrip(t *testing.T) {
	var sb strings.Builder
	events := []struct {
		event string
		data  string
	}{
		{"log", `{"category":"tools","text":"hi"}`},
		{"kg", `{"targets":[]}`},
		{"finished", `{"report":"done"}`},
	}
	for _, e := range events {
		if err := WriteEvent(&sb, e.event, []byte(e.data)); err != nil {
			t.Fatalf("WriteEvent(%s): %v", e.event, err)
		}
	}

	var got []struct {
		event string
		data  string
	}
	err := ReadEvents(strings.NewReader(sb.String()), func(event string, data []byte) error {
		got = append(got, struct {
			event string
			data  string
		}{event, string(data)})
		return nil
	})
	if err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(got) != len(events) {
		t.Fatalf("delivered %d events, want %d: %+v", len(got), len(events), got)
	}
	for i, e := range events {
		if got[i].event != e.event || got[i].data != e.data {
			t.Fatalf("event %d = (%q, %q), want (%q, %q)", i, got[i].event, got[i].data, e.event, e.data)
		}
	}
}

func TestReadEventsDefaultsToMessage(t *testing.T) {
	// data-only frame, no event line and no leading space after colon.
	stream := "data: hello\n\n"
	var names []string
	var payloads []string
	if err := ReadEvents(strings.NewReader(stream), func(event string, data []byte) error {
		names = append(names, event)
		payloads = append(payloads, string(data))
		return nil
	}); err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(names) != 1 || names[0] != "message" || payloads[0] != "hello" {
		t.Fatalf("got (%v, %v), want ([message], [hello])", names, payloads)
	}
}

func TestReadEventsMultiDataLinesAndSpaces(t *testing.T) {
	stream := "event: log\ndata: {\"a\":1,\ndata: \"b\":2}\n\n"
	var got string
	var name string
	if err := ReadEvents(strings.NewReader(stream), func(event string, data []byte) error {
		name = event
		got = string(data)
		return nil
	}); err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if name != "log" {
		t.Fatalf("event = %q, want log", name)
	}
	if got != "{\"a\":1,\n\"b\":2}" {
		t.Fatalf("data = %q", got)
	}
}

func TestReadEventsAbortOnClientError(t *testing.T) {
	stream := "event: a\ndata: 1\n\nevent: b\ndata: 2\n\n"
	err := ReadEvents(strings.NewReader(stream), func(event string, data []byte) error {
		if event == "b" {
			return errStop
		}
		return nil
	})
	if err != errStop {
		t.Fatalf("err = %v, want errStop", err)
	}
}

var errStop = &stopError{}

type stopError struct{}

func (*stopError) Error() string { return "stop" }

// sseCapture collects ReadEvents deliveries for assertion.
type sseCapture struct {
	names []string
	data  []string
}

func (c *sseCapture) collect(event string, data []byte) error {
	c.names = append(c.names, event)
	c.data = append(c.data, string(data))
	return nil
}

// TestReadEventsTailFlushEOF pins the end-of-stream flush: a frame whose
// last line is "data: x\n" (no trailing blank line, or no trailing newline
// at all) is still delivered once the reader hits EOF.
func TestReadEventsTailFlushEOF(t *testing.T) {
	for name, stream := range map[string]string{
		"no blank line":       "event: log\ndata: x\n",
		"no trailing newline": "data: tail\n",
	} {
		t.Run(name, func(t *testing.T) {
			var cap sseCapture
			if err := ReadEvents(strings.NewReader(stream), cap.collect); err != nil {
				t.Fatalf("ReadEvents: %v", err)
			}
			if len(cap.names) != 1 {
				t.Fatalf("EOF flush lost the frame: %+v", cap)
			}
			wantName := "message"
			if strings.HasPrefix(stream, "event:") {
				wantName = "log"
			}
			if cap.names[0] != wantName {
				t.Fatalf("event = %q, want %q", cap.names[0], wantName)
			}
			if len(cap.data) != 1 || cap.data[0] == "" {
				t.Fatalf("data lost: %+v", cap)
			}
		})
	}
}

// TestReadEventsIgnoresCommentAndBareData pins the parse guards: ":"
// comment lines and a bare "data" token without a colon produce no frames.
func TestReadEventsIgnoresCommentAndBareData(t *testing.T) {
	stream := ": keepalive comment\ndata\n:another colon line\n"
	var cap sseCapture
	if err := ReadEvents(strings.NewReader(stream), cap.collect); err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(cap.names) != 0 {
		t.Fatalf("comments/bare data produced frames: %+v", cap)
	}
}

// TestReadEventsEventFieldNoSpace pins "event:log" (no space after the
// colon) parsing to the event name "log".
func TestReadEventsEventFieldNoSpace(t *testing.T) {
	var cap sseCapture
	if err := ReadEvents(strings.NewReader("event:log\ndata: 1\n\n"), cap.collect); err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(cap.names) != 1 || cap.names[0] != "log" || len(cap.data) != 1 || cap.data[0] != "1" {
		t.Fatalf("got %+v, want [(log, 1)]", cap)
	}
}

// TestReadEventsCRLFLineEndings pins CRLF handling: the line scanner strips
// the \r, so event names and payloads carry no carriage returns.
func TestReadEventsCRLFLineEndings(t *testing.T) {
	var cap sseCapture
	if err := ReadEvents(strings.NewReader("event: log\r\ndata: hello world\r\n\r\n"), cap.collect); err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(cap.names) != 1 || cap.names[0] != "log" || len(cap.data) != 1 || cap.data[0] != "hello world" {
		t.Fatalf("got %+v, want [(log, hello world)]", cap)
	}
}

// TestWriteEventEscapesEmbeddedNewline pins WriteEvent's newline defense:
// the wire frame carries a literal backslash-n escape (no raw newline
// inside the data line) and ReadEvents delivers the data verbatim, escape
// intact.
func TestWriteEventEscapesEmbeddedNewline(t *testing.T) {
	var sb strings.Builder
	if err := WriteEvent(&sb, "log", []byte("{\"a\":1}\n{\"b\":2}")); err != nil {
		t.Fatalf("WriteEvent: %v", err)
	}
	want := "event: log\ndata: {\"a\":1}\\n{\"b\":2}\n\n"
	if sb.String() != want {
		t.Fatalf("wire = %q, want %q", sb.String(), want)
	}
	var cap sseCapture
	if err := ReadEvents(strings.NewReader(sb.String()), cap.collect); err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(cap.data) != 1 || cap.data[0] != "{\"a\":1}\\n{\"b\":2}" {
		t.Fatalf("reader got %+v, want escaped payload preserved verbatim", cap)
	}
}

type errWriteBoom struct{}

var errBoom = errors.New("boom")

func (*errWriteBoom) Write([]byte) (int, error) { return 0, errBoom }

// TestWriteEventWriterError pins error propagation: a failing io.Writer
// surfaces its error from WriteEvent.
func TestWriteEventWriterError(t *testing.T) {
	if err := WriteEvent(&errWriteBoom{}, "log", []byte("{}")); !errors.Is(err, errBoom) {
		t.Fatalf("err = %v, want errBoom", err)
	}
}
