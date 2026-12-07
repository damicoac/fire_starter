package tui

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fire_starter/src/api"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func scanFormValue(f *scanForm, key string) string {
	for i := range f.fields {
		if f.fields[i].jsonKey == key {
			return strings.TrimSpace(f.fields[i].input.Value())
		}
	}
	return ""
}

func setScanFormValue(f *scanForm, key, val string) bool {
	for i := range f.fields {
		if f.fields[i].jsonKey == key {
			f.fields[i].input.SetValue(val)
			return true
		}
	}
	return false
}

func TestScanFormPrefillsDefaultsAndMapsConfig(t *testing.T) {
	f := newScanForm(api.DefaultScanConfig())
	if scanFormValue(f, "target") != "" || scanFormValue(f, "provider") != "openrouter" || scanFormValue(f, "model") != "openai/gpt-4o" {
		t.Fatalf("form prefill wrong: provider=%q model=%q", scanFormValue(f, "provider"), scanFormValue(f, "model"))
	}
	if scanFormValue(f, "max_iters") != "50" || scanFormValue(f, "efficiency_mode") != "true" || scanFormValue(f, "db_uri") != "" {
		t.Fatalf("form numeric/bool/db prefill wrong: %q %q %q", scanFormValue(f, "max_iters"), scanFormValue(f, "efficiency_mode"), scanFormValue(f, "db_uri"))
	}
	if scanFormValue(f, "tls_skip_verify") != "false" || scanFormValue(f, "fresh_run") != "false" || scanFormValue(f, "verbose") != "false" {
		t.Fatalf("form bool prefills must default false")
	}

	setScanFormValue(f, "target", "http://127.0.0.1")
	setScanFormValue(f, "base_url", "http://127.0.0.1:9")
	setScanFormValue(f, "max_iters", "25")
	setScanFormValue(f, "target_domains", "a.com, b.com ,")
	setScanFormValue(f, "ip_whitelist", "10.0.0.1")
	setScanFormValue(f, "rules_of_engagement", "lab only")
	setScanFormValue(f, "credentials", "alice:s3cr3t, bob:hunter2")
	setScanFormValue(f, "oob_public_host", "oob.example.com:8080")

	cfg, err := f.config()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if cfg.Target != "http://127.0.0.1" || cfg.BaseURL != "http://127.0.0.1:9" {
		t.Fatalf("target/base_url mapping wrong: %+v", cfg)
	}
	if cfg.MaxIters != 25 {
		t.Fatalf("max_iters = %d, want 25", cfg.MaxIters)
	}
	if !cfg.EfficiencyMode {
		t.Fatal("efficiency_mode = false, want true from prefill")
	}
	if cfg.DBURI != "" {
		t.Fatalf("db_uri must stay empty by default (InitDB resolves), got %q", cfg.DBURI)
	}
	if len(cfg.TargetDomains) != 2 || cfg.TargetDomains[0] != "a.com" || cfg.TargetDomains[1] != "b.com" {
		t.Fatalf("target_domains = %v", cfg.TargetDomains)
	}
	if len(cfg.IPWhitelist) != 1 || cfg.IPWhitelist[0] != "10.0.0.1" {
		t.Fatalf("ip_whitelist = %v", cfg.IPWhitelist)
	}
	if cfg.RulesOfEngagement != "lab only" {
		t.Fatalf("rules_of_engagement = %q", cfg.RulesOfEngagement)
	}
	if cfg.OOBPublicHost != "oob.example.com:8080" {
		t.Fatalf("oob_public_host = %q", cfg.OOBPublicHost)
	}
	if len(cfg.Credentials) != 2 || cfg.Credentials[0].Username != "alice" || cfg.Credentials[0].Password != "s3cr3t" || cfg.Credentials[1].Username != "bob" {
		t.Fatalf("credentials = %+v", cfg.Credentials)
	}
}

func TestScanFormValidation(t *testing.T) {
	f := newScanForm(api.DefaultScanConfig())

	if _, err := f.config(); err == nil || !strings.Contains(err.Error(), "target") {
		t.Fatalf("empty target err = %v, want target required", err)
	}
	setScanFormValue(f, "target", "http://x")
	setScanFormValue(f, "max_iters", "abc")
	if _, err := f.config(); err == nil || !strings.Contains(err.Error(), "max_iters") {
		t.Fatalf("bad max_iters err = %v", err)
	}
	setScanFormValue(f, "max_iters", "")
	cfg, err := f.config()
	if err != nil {
		t.Fatalf("empty max_iters err = %v", err)
	}
	if cfg.MaxIters != 0 {
		t.Fatalf("empty max_iters must map to 0 (server default), got %d", cfg.MaxIters)
	}
	setScanFormValue(f, "efficiency_mode", "yes")
	if _, err := f.config(); err == nil || !strings.Contains(err.Error(), "efficiency_mode") {
		t.Fatalf("bad bool err = %v", err)
	}
	setScanFormValue(f, "efficiency_mode", "true")
	setScanFormValue(f, "credentials", "alice-no-colon")
	if _, err := f.config(); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("bad credentials err = %v", err)
	}
}

func TestScanFormBoolToggleViaSpace(t *testing.T) {
	f := newScanForm(api.DefaultScanConfig())
	// Navigate to the efficiency row (index 5) with j presses from Target.
	for range 5 {
		f.update(keyMsg("j"))
	}
	if f.fields[f.cursor].jsonKey != "efficiency_mode" {
		t.Fatalf("cursor on %q, want efficiency_mode", f.fields[f.cursor].jsonKey)
	}
	if got := scanFormValue(f, "efficiency_mode"); got != "true" {
		t.Fatalf("pre-toggle = %q, want true", got)
	}
	f.update(keyMsg(" "))
	if got := scanFormValue(f, "efficiency_mode"); got != "false" {
		t.Fatalf("post-toggle = %q, want false", got)
	}
	// Space on a text field must type a space, not toggle a bool.
	f.cursor = 9 // oob_public_host (text)
	f.refocus()
	if f.fields[f.cursor].jsonKey != "oob_public_host" {
		t.Fatalf("cursor on %q, want oob_public_host", f.fields[f.cursor].jsonKey)
	}
	f.update(keyMsg(" "))
	if got := f.fields[f.cursor].input.Value(); got != " " {
		t.Fatalf("space on text field must type a space, got %q", got)
	}
	if got := scanFormValue(f, "efficiency_mode"); got != "false" {
		t.Fatalf("text-field space must not toggle bools, efficiency now %q", got)
	}
}

func TestScanFormSubmitRow(t *testing.T) {
	f := newScanForm(api.DefaultScanConfig())
	// Navigate past all fields to the submit row and submit.
	f.cursor = len(f.fields)
	setScanFormValue(f, "target", "http://x")
	cfg, ok := f.update(keyMsg("enter"))
	if !ok || cfg.Target != "http://x" {
		t.Fatalf("submit = %+v ok=%v", cfg, ok)
	}
	// Invalid submit keeps the form open with an error message.
	setScanFormValue(f, "target", "")
	f.cursor = len(f.fields)
	if _, ok := f.update(keyMsg("enter")); ok {
		t.Fatal("invalid submit must not succeed")
	}
	if f.errMsg == "" {
		t.Fatal("invalid submit must set errMsg")
	}
	if view := f.view(100, 30); !strings.Contains(view, "Start scan") || !strings.Contains(view, f.errMsg) {
		t.Fatalf("form view missing submit row or error:\n%s", view)
	}
}

func TestRenderScanRowStatusGlyphs(t *testing.T) {
	created := time.Now().Add(-30 * time.Second)
	fin := created.Add(10 * time.Second)
	cases := []struct {
		status api.ScanStatus
		glyph  string
	}{
		{api.StatusRunning, "●"},
		{api.StatusFinished, "✔"},
		{api.StatusError, "✖"},
		{api.StatusStopped, "■"},
	}
	for _, tc := range cases {
		s := api.ScanSummary{ID: "s1", Target: "http://t", Model: "gpt-4o", Status: tc.status, CreatedAt: created, FinishedAt: &fin}
		row := renderScanRow(s)
		if !strings.Contains(row, tc.glyph) {
			t.Errorf("row for %q missing glyph %q: %q", tc.status, tc.glyph, row)
		}
		for _, want := range []string{"s1", string(tc.status), "http://t", "gpt-4o"} {
			if !strings.Contains(row, want) {
				t.Errorf("row for %q missing %q: %q", tc.status, want, row)
			}
		}
		// FinishedAt - CreatedAt == 10s for terminal rows; running rows
		// show live elapsed instead (covered below).
		if tc.status != api.StatusRunning && !strings.Contains(row, "10s") {
			t.Errorf("terminal row missing duration: %q", row)
		}
	}

	// Running rows show live elapsed time since CreatedAt.
	running := api.ScanSummary{ID: "s2", Target: "http://r", Status: api.StatusRunning, CreatedAt: time.Now().Add(-45 * time.Second)}
	if row := renderScanRow(running); !strings.Contains(row, "45s") {
		t.Errorf("running row missing elapsed time: %q", row)
	}
}

func TestUpdateScansListPreservesSelection(t *testing.T) {
	m := NewAppModel(nil)
	scan := func(id string, status api.ScanStatus) api.ScanSummary {
		return api.ScanSummary{ID: id, Target: "http://" + id, Status: status, CreatedAt: time.Now()}
	}
	first := []api.ScanSummary{scan("s1", api.StatusRunning), scan("s2", api.StatusRunning), scan("s3", api.StatusFinished)}
	m.updateScansList(first)
	m.scansList.Select(1) // s2

	m.updateScansList([]api.ScanSummary{scan("s1", api.StatusRunning), scan("s3", api.StatusFinished)})
	if it, ok := m.scansList.SelectedItem().(scanItem); !ok || it.summary.ID != "s3" {
		t.Fatalf("after removal cursor should sit on s3, got %+v", m.scansList.SelectedItem())
	}

	m.updateScansList([]api.ScanSummary{scan("s9", api.StatusError), scan("s2", api.StatusRunning), scan("s3", api.StatusFinished)})
	if it, ok := m.scansList.SelectedItem().(scanItem); !ok || it.summary.ID != "s3" {
		t.Fatalf("selection did not follow s3 across rebuilds: %+v", m.scansList.SelectedItem())
	}
}

func resizeModel(t *testing.T, m Model, w, h int) Model {
	t.Helper()
	updated, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return updated.(Model)
}

func TestStreamResetClearsScanState(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	kgJSON := []byte(`{"targets":{"a.example.com":{"value":"a.example.com","type":"url","score":5,"current_phase":"reconnaissance"}}}`)
	updated, _ := m.Update(KGUpdateMsg{Data: kgJSON})
	m = updated.(Model)
	updated, _ = m.Update(LogMsg{Entry: LogEntry{Category: LogCategoryGeneral, Text: "old scan log"}})
	m = updated.(Model)
	updated, _ = m.Update(AgentFinishedMsg{Report: "old report"})
	m = updated.(Model)
	if len(m.kgTargets) != 1 || len(m.allLogs) == 0 || m.finalReport == "" {
		t.Fatalf("seed state missing: targets=%d logs=%d report=%q", len(m.kgTargets), len(m.allLogs), m.finalReport)
	}

	updated, _ = m.Update(StreamResetMsg{Gen: 0})
	m = updated.(Model)
	if len(m.kgTargets) != 0 || len(m.allLogs) != 0 || m.finalReport != "" || m.reportMD != "" || m.finished {
		t.Fatalf("StreamResetMsg did not clear state: targets=%d logs=%d report=%q finished=%v", len(m.kgTargets), len(m.allLogs), m.finalReport, m.finished)
	}
}

func TestGenGuardDropsStaleMessages(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	m.streamGen = 2

	updated, _ := m.Update(LogMsg{Gen: 1, Entry: LogEntry{Category: LogCategoryGeneral, Text: "stale"}})
	m = updated.(Model)
	if len(m.allLogs) != 0 {
		t.Fatalf("stale LogMsg accepted: %v", m.allLogs)
	}

	updated, _ = m.Update(LogMsg{Gen: 2, Entry: LogEntry{Category: LogCategoryGeneral, Text: "current"}})
	m = updated.(Model)
	if len(m.allLogs) != 1 {
		t.Fatalf("current LogMsg dropped: %v", m.allLogs)
	}

	updated, _ = m.Update(KGUpdateMsg{Gen: 1, Data: []byte(`{"targets":{"a":{"value":"a","type":"url","score":1}}}`)})
	m = updated.(Model)
	if len(m.kgTargets) != 0 {
		t.Fatalf("stale KGUpdateMsg accepted")
	}

	updated, _ = m.Update(ScanErrorMsg{Gen: 1, Error: "stale error"})
	m = updated.(Model)
	if len(m.allLogs) != 1 || m.finished {
		t.Fatalf("stale ScanErrorMsg accepted: logs=%d finished=%v", len(m.allLogs), m.finished)
	}

	updated, _ = m.Update(ScanErrorMsg{Gen: 2, Error: "boom"})
	m = updated.(Model)
	if len(m.allLogs) != 2 || !m.finished {
		t.Fatalf("current ScanErrorMsg dropped: logs=%d finished=%v", len(m.allLogs), m.finished)
	}

	updated, _ = m.Update(ReportFetchedMsg{Gen: 1, Content: "stale report"})
	m = updated.(Model)
	if m.reportMD != "" {
		t.Fatalf("stale ReportFetchedMsg accepted: %q", m.reportMD)
	}

	updated, _ = m.Update(ReportFetchedMsg{Gen: 2, Content: "# Fresh"})
	m = updated.(Model)
	if m.reportMD != "# Fresh" {
		t.Fatalf("current ReportFetchedMsg dropped: %q", m.reportMD)
	}
}

func TestScansTabKeysDispatch(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30) // activeTab 0 == tabScans

	// n opens the modal form; esc closes it.
	updated, _ := m.Update(keyMsg("n"))
	m = updated.(Model)
	if m.form == nil {
		t.Fatal("n did not open the scan form")
	}
	if view := m.View(); !strings.Contains(view, "Start scan") {
		t.Fatalf("form view missing submit row:\n%s", view)
	}
	updated, _ = m.Update(keyMsg("esc"))
	m = updated.(Model)
	if m.form != nil {
		t.Fatal("esc did not close the form")
	}

	// x/d with an empty list are no-ops that must not panic.
	updated, _ = m.Update(keyMsg("x"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("d"))
	m = updated.(Model)

	// With scans listed: x on running issues stop, d on running is a no-op,
	// enter follows the scan.
	m.updateScansList([]api.ScanSummary{{
		ID: "s1", Target: "http://t", Status: api.StatusRunning, CreatedAt: time.Now(),
	}})
	updated, cmd := m.Update(keyMsg("x"))
	m = updated.(Model)
	if cmd == nil {
		t.Fatal("x on running scan issued no stop cmd")
	}
	updated, cmd = m.Update(keyMsg("d"))
	m = updated.(Model)
	if cmd != nil {
		t.Fatal("d on running scan must be a no-op")
	}

	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	if m.selected == nil || m.selected.ID != "s1" {
		t.Fatalf("enter did not select s1: %+v", m.selected)
	}
	if m.streamGen != 1 {
		t.Fatalf("streamGen = %d, want 1 after following", m.streamGen)
	}
	if m.activeTab != tabLogs {
		t.Fatalf("following a scan must jump to the Logs tab, got %d", m.activeTab)
	}

	// d on a finished scan issues delete (back on the Scans tab first —
	// following a scan switched to Logs).
	updated, _ = m.Update(keyMsg("1"))
	m = updated.(Model)
	finished := api.ScanSummary{ID: "s2", Target: "http://t2", Status: api.StatusFinished, CreatedAt: time.Now()}
	m.updateScansList([]api.ScanSummary{finished, {ID: "s1", Target: "http://t", Status: api.StatusRunning, CreatedAt: time.Now()}})
	m.scansList.Select(0) // highlight the finished s2
	updated, cmd = m.Update(keyMsg("d"))
	m = updated.(Model)
	if cmd == nil {
		t.Fatal("d on finished scan issued no delete cmd")
	}
}

func TestScansListRowRendersInPane(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	m.updateScansList([]api.ScanSummary{{
		ID: "s1", Target: "http://127.0.0.1", Model: "gpt-4o", Status: api.StatusRunning, CreatedAt: time.Now(),
	}})
	view := m.View()
	for _, want := range []string{"s1", "running", "http://127.0.0.1", "Scans"} {
		if !strings.Contains(view, want) {
			t.Fatalf("scans tab view missing %q:\n%s", want, view)
		}
	}

	// Not connected: the hint names the remedy.
	disconnected := resizeModel(t, NewAppModel(nil), 100, 30)
	if disconnected.client != nil {
		t.Fatal("NewAppModel(nil) must carry a nil client")
	}
	if view := disconnected.View(); !strings.Contains(view, notConnectedHint) {
		t.Fatalf("disconnected scans tab missing hint:\n%s", view)
	}

	// Connected but no scans yet: the empty state points at the form.
	connected := resizeModel(t, NewAppModel(&Client{BaseURL: "http://127.0.0.1:1"}), 100, 30)
	if view := connected.View(); !strings.Contains(view, noScansEmptyState) {
		t.Fatalf("empty connected scans tab missing empty state:\n%s", view)
	}
}

func TestUpdateScansListKeepsFilterCmd(t *testing.T) {
	m := resizeModel(t, NewAppModel(&Client{BaseURL: "http://127.0.0.1:1"}), 100, 30)
	m.updateScansList([]api.ScanSummary{{
		ID: "s1", Target: "http://127.0.0.1", Status: api.StatusRunning, CreatedAt: time.Now(),
	}})

	// Enter filtering mode and type a query; the list is then filtered.
	updated, _ := m.Update(keyMsg("/"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("s1"))
	m = updated.(Model)

	// Rebuilding rows while a filter is active must surface the async
	// filter command; dropping it blanks the list on the next poll.
	if cmd := m.updateScansList([]api.ScanSummary{{
		ID: "s1", Target: "http://127.0.0.1", Status: api.StatusRunning, CreatedAt: time.Now(),
	}}); cmd == nil {
		t.Fatal("updateScansList dropped the bubbles filter cmd while filtering")
	}
}

func TestMouseIgnoredWhileFormOpen(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	updated, _ := m.Update(keyMsg("n"))
	m = updated.(Model)
	if m.form == nil {
		t.Fatal("form did not open")
	}
	before := m.activeTab

	// A tab-bar click must not switch tabs while the modal form is open
	// (that would leave an invisible form swallowing all keys).
	x := lipgloss.Width(m.tabBarSegments()[0]) + 3
	updated, _ = m.Update(tea.MouseMsg(tea.MouseEvent{
		Type:   tea.MouseLeft,
		Button: tea.MouseButtonLeft,
		Action: tea.MouseActionPress,
		X:      x,
		Y:      m.height - 2,
	}))
	m = updated.(Model)
	if m.activeTab != before {
		t.Fatalf("mouse switched tabs while form open: %d -> %d", before, m.activeTab)
	}
	if m.form == nil {
		t.Fatal("form was closed by a mouse click")
	}
}

func TestActionErrorSurfacesWithoutForm(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)
	if m.form != nil {
		t.Fatal("precondition: no form open")
	}
	before := len(m.allLogs)
	updated, _ := m.Update(ScanCreateErrMsg{Error: "409 Conflict"})
	m = updated.(Model)
	if len(m.allLogs) != before+1 {
		t.Fatalf("action error not surfaced as a log entry: logs=%d", len(m.allLogs))
	}
	last := m.allLogs[len(m.allLogs)-1]
	if last.Category != LogCategoryErrors || !strings.Contains(last.Text, "409") {
		t.Fatalf("surfaced entry = %+v", last)
	}

	// With a form open, the error goes to the form footer instead.
	updated, _ = m.Update(keyMsg("n"))
	m = updated.(Model)
	updated, _ = m.Update(ScanCreateErrMsg{Error: "boom"})
	m = updated.(Model)
	if m.form.errMsg != "boom" {
		t.Fatalf("form errMsg = %q, want boom", m.form.errMsg)
	}
}

// isTickCmd reports whether cmd is a slow 2s-tick poll command: executing it
// must not produce a message immediately. Manual poll commands return
// pollResultMsg synchronously; tea.Tick closures sit in their timer. (%T
// cannot discriminate — both are anonymous `func() tea.Msg` values.)
func isTickCmd(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	select {
	case <-done:
		return false
	case <-time.After(100 * time.Millisecond):
		return true
	}
}

// TestScanListRearmsOnlyFromTick guards E1: manual (r-key) refresh results
// must never re-arm the 2s poll chain, tick-driven ones must re-arm exactly
// one chain.
func TestScanListRearmsOnlyFromTick(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)

	for i := range 3 {
		cmds := m.handleScanListMsg(ScanListMsg{FromTick: false})
		for _, cmd := range cmds {
			if isTickCmd(cmd) {
				t.Fatalf("manual ScanListMsg re-armed the 2s tick chain (iteration %d)", i)
			}
		}
	}

	cmds := m.handleScanListMsg(ScanListMsg{FromTick: true})
	n := 0
	for _, cmd := range cmds {
		if isTickCmd(cmd) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("tick ScanListMsg re-armed %d tick commands, want exactly 1", n)
	}

	// A failed manual poll must not re-arm either.
	for _, cmd := range m.handleScanListMsg(ScanListMsg{FromTick: false, Err: errors.New("boom")}) {
		if isTickCmd(cmd) {
			t.Fatal("failed manual ScanListMsg re-armed the 2s tick chain")
		}
	}
	cmds = m.handleScanListMsg(ScanListMsg{FromTick: true, Err: errors.New("boom")})
	n = 0
	for _, cmd := range cmds {
		if isTickCmd(cmd) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("failed tick ScanListMsg re-armed %d tick commands, want exactly 1 (chain must survive errors)", n)
	}
}

// TestPollTickRearmsOnlyFromTick asserts the same contract for pollTickMsg
// (nil-client / failed-poll path).
func TestPollTickRearmsOnlyFromTick(t *testing.T) {
	m := resizeModel(t, NewAppModel(nil), 100, 30)

	updated, cmd := m.Update(pollTickMsg{FromTick: false})
	m = updated.(Model)
	if cmd != nil {
		t.Fatalf("manual pollTickMsg re-armed a command (%T)", cmd)
	}

	updated, cmd = m.Update(pollTickMsg{FromTick: true})
	m = updated.(Model)
	if !isTickCmd(cmd) {
		t.Fatalf("tick pollTickMsg did not re-arm exactly one 2s tick chain (cmd=%v)", cmd)
	}
}

// TestConnDownMarkerAndRecovery: a failing registry poll flags the model and
// the top bar renders "server unreachable"; the next successful poll clears
// both.
func TestConnDownMarkerAndRecovery(t *testing.T) {
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer failSrv.Close()

	m := resizeModel(t, NewAppModel(&Client{BaseURL: failSrv.URL, HTTP: failSrv.Client()}), 100, 30)
	m.updateScansList([]api.ScanSummary{{ID: "s1", Target: "http://127.0.0.1", Status: api.StatusRunning}})

	msg := pollResultMsg(m.client, false)
	slm, ok := msg.(ScanListMsg)
	if !ok || slm.Err == nil {
		t.Fatalf("failing poll produced %T (%+v), want ScanListMsg with Err", msg, msg)
	}
	updated, cmd := m.Update(slm)
	m = updated.(Model)
	if !m.connDown {
		t.Fatal("failed poll did not set connDown")
	}
	if cmd != nil {
		t.Fatalf("failed manual poll re-armed a command: %T", cmd)
	}
	// The previously known list survives a failed poll untouched.
	if len(m.lastScans) != 1 || m.lastScans[0].ID != "s1" {
		t.Fatalf("failed poll clobbered the list: %+v", m.lastScans)
	}
	if view := m.View(); !strings.Contains(view, "server unreachable") {
		t.Fatalf("view missing server-unreachable marker:\n%s", view)
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"scans":[{"id":"s1","target":"http://127.0.0.1","status":"running"}]}`)
	}))
	defer okSrv.Close()
	m.client = &Client{BaseURL: okSrv.URL, HTTP: okSrv.Client()}

	msg = pollResultMsg(m.client, false)
	slm = msg.(ScanListMsg)
	if slm.Err != nil {
		t.Fatalf("healthy poll errored: %v", slm.Err)
	}
	updated, _ = m.Update(slm)
	m = updated.(Model)
	if m.connDown {
		t.Fatal("successful poll did not clear connDown")
	}
	if view := m.View(); strings.Contains(view, "server unreachable") {
		t.Fatal("unreachable marker still rendered after recovery")
	}
}
