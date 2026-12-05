package api

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// WriteEvent writes one Server-Sent-Events frame: "event: <event>" and one
// or more "data:" lines followed by a blank line. data must be UTF-8 JSON
// without raw newlines (json.Marshal output always is); any embedded
// newline is converted to \n escapes to keep the frame parseable, since
// ReadEvents joins data lines with "\n".
func WriteEvent(w io.Writer, event string, data []byte) error {
	payload := strings.ReplaceAll(string(data), "\n", "\\n")
	_, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, payload)
	return err
}

// ReadEvents parses an SSE stream, invoking fn once per event with the
// event name and raw data payload. Events without an "event:" field are
// delivered with the name "message" per the SSE spec. fn returning an error
// aborts the read; scanner errors (including a closed stream from the peer)
// are returned after the final delivered event.
func ReadEvents(r io.Reader, fn func(event string, data []byte) error) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 32*1024*1024)

	var event string
	var dataLines []string

	flush := func() error {
		if len(dataLines) == 0 && event == "" {
			return nil
		}
		name := event
		if name == "" {
			name = "message"
		}
		payload := []byte(strings.Join(dataLines, "\n"))
		event = ""
		dataLines = nil
		return fn(name, payload)
	}

	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimPrefix(strings.TrimPrefix(line, "event:"), " ")
		case strings.HasPrefix(line, "data:"):
			dataLines = append(dataLines, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		case line == "":
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	return scanner.Err()
}
