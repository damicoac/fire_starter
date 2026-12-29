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
