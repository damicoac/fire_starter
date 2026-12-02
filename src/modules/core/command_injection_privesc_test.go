// Package core_test drives command_injection_privesc end to end through the
// registry exactly the way the real executor does, against in-process
// httptest servers that emulate a command-injection sink.
package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	core "fire_starter/src/modules/core"
)

// privescCannedOutputs maps the exact injected command strings to the output
// the emulated sink "executes". Order matters: longer commands are matched
// first because short names ("id") are substrings of others.
var privescCannedOutputs = []struct{ command, output string }{
	{"find / -maxdepth 4 -perm -4000 -type f 2>/dev/null | head -20", "/usr/bin/sudo\n/usr/bin/pkexec\n"},
	{"cat /etc/os-release", "PRETTY_NAME=\"Debian GNU/Linux 12\"\nID=debian\n"},
	{"sudo -n -l", "User root may run the following commands:\nNOPASSWD: ALL\n"},
	{"uname -a", "Linux target 6.1.0-1-amd64 #1 SMP PREEMPT x86_64 GNU/Linux\n"},
	{"id", "uid=0(root) gid=0(root) groups=0(root)\n"},
}

// newPrivescSinkServer serves /vuln?cmd=<injected payload>: the handler finds
// the canned command inside the injected parameter value (emulating shell
// execution of the injected string) and echoes its output. It records whether
// the session Cookie header reached the sink.
func newPrivescSinkServer(t *testing.T) (*httptest.Server, *sync.Map) {
	t.Helper()
	var cookiesSeen sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := r.Header.Get("Cookie"); c != "" {
			cookiesSeen.Store(c, true)
		}
		injected := r.URL.Query().Get("cmd")
		for _, canned := range privescCannedOutputs {
			if strings.Contains(injected, canned.command) {
				fmt.Fprint(w, canned.output)
				return
			}
		}
		http.Error(w, "no matching command", http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &cookiesSeen
}

func findPrivescRowByCommand(results []map[string]any, command string) map[string]any {
	for _, r := range results {
		if r["command"] == command {
			return r
		}
	}
	return nil
}

func TestCommandInjectionPrivesc_ConfirmedRootAndSudo(t *testing.T) {
	srv, cookiesSeen := newPrivescSinkServer(t)

	payload := map[string]any{
		"url":     srv.URL,
		"cookies": "session=abc123",
		"injection": map[string]any{
			"url":              srv.URL + "/vuln",
			"method":           "GET",
			"param":            "cmd",
			"vector":           "query",
			"payload_template": "; {cmd}",
		},
	}
	resultJSON, pocs := runRegisteredModule(t, "command_injection_privesc", payload)

	var output map[string]any
	if err := json.Unmarshal([]byte(resultJSON), &output); err != nil {
		t.Fatalf("result JSON invalid: %v", err)
	}
	raw, _ := json.Marshal(output["command_injection_privesc_results"])
	var results []map[string]any
	if err := json.Unmarshal(raw, &results); err != nil {
		t.Fatalf("results not a list: %v", err)
	}
	if len(results) != 5 {
		t.Fatalf("expected one row per command, got %d: %v", len(results), results)
	}

	idRow := findPrivescRowByCommand(results, "id")
	if idRow == nil || idRow["status"] != "confirmed" || !strings.Contains(fmt.Sprint(idRow["detail"]), "uid=0") {
		t.Fatalf("expected confirmed uid=0 root row, got: %v", idRow)
	}
	sudoRow := findPrivescRowByCommand(results, "sudo -n -l")
	if sudoRow == nil || sudoRow["status"] != "confirmed" || !strings.Contains(fmt.Sprint(sudoRow["detail"]), "NOPASSWD") {
		t.Fatalf("expected confirmed NOPASSWD sudo row, got: %v", sudoRow)
	}
	for _, want := range []string{"uname -a", "cat /etc/os-release", privescCannedOutputs[0].command} {
		row := findPrivescRowByCommand(results, want)
		if row == nil || row["status"] != "informational" {
			t.Fatalf("expected informational row for %q, got: %v", want, row)
		}
	}
	if suid := findPrivescRowByCommand(results, privescCannedOutputs[0].command); !strings.Contains(fmt.Sprint(suid["detail"]), "/usr/bin/sudo") {
		t.Fatalf("expected SUID list in detail, got: %v", suid)
	}

	if _, ok := cookiesSeen.Load("session=abc123"); !ok {
		t.Fatalf("session cookies never reached the sink")
	}
	if len(pocs) != 5 {
		t.Fatalf("expected one full PoC per command, got %d", len(pocs))
	}
	for _, poc := range pocs {
		if poc.Response == "" || poc.Description == "" {
			t.Fatalf("PoC record incomplete: %+v", poc)
		}
	}
}

func TestCommandInjectionPrivesc_TemplateWithoutCmdPlaceholder(t *testing.T) {
	srv, _ := newPrivescSinkServer(t)

	payload := map[string]any{
		"url": srv.URL,
		"injection": map[string]any{
			"url":              srv.URL + "/vuln",
			"param":            "cmd",
			"payload_template": "; id", // no {cmd}: nothing can be substituted
		},
	}
	resultJSON, pocs := runRegisteredModule(t, "command_injection_privesc", payload)
	if len(pocs) != 0 {
		t.Fatalf("no PoC expected from a malformed template, got %d", len(pocs))
	}

	var output map[string]any
	if err := json.Unmarshal([]byte(resultJSON), &output); err != nil {
		t.Fatalf("result JSON invalid: %v", err)
	}
	raw, _ := json.Marshal(output["command_injection_privesc_results"])
	var results []map[string]any
	if err := json.Unmarshal(raw, &results); err != nil {
		t.Fatalf("results not a list: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected exactly one error row, got %d: %v", len(results), results)
	}
	if results[0]["status"] != "error" || !strings.Contains(fmt.Sprint(results[0]["detail"]), "{cmd}") {
		t.Fatalf("expected error row naming the missing {cmd} placeholder, got: %v", results[0])
	}
}

func TestCommandInjectionPrivesc_MissingInjectionPayload(t *testing.T) {
	factory, ok := core.GetModuleFactory("command_injection_privesc")
	if !ok {
		t.Fatalf("command_injection_privesc is not registered")
	}
	mod, err := factory(map[string]any{}, func(string) {})
	if err != nil {
		t.Fatalf("factory must construct even without an injection payload (executor session-awareness probe): %v", err)
	}
	if _, err := mod.Execute(context.Background()); err == nil {
		t.Fatalf("expected a missing-input error at Execute time for an empty payload")
	}
}
