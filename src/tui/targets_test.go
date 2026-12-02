package tui

import (
	"bytes"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/lipgloss"
)

func sampleTarget() KGTarget {
	return KGTarget{
		Value:        "web.example.com",
		Type:         "url",
		Score:        7,
		CurrentPhase: "exploitation",
		OpenPorts:    []int{80, 443},
		VulnerabilityDetails: []KGVulnerability{
			{Finding: "SQL injection in /login", Status: "confirmed", Severity: "high"},
			{Finding: "Server header disclosure", Status: "informational", Severity: "informational"},
		},
		Credentials: []struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}{{Username: "alice", Password: "s3cr3t-pw"}},
		Tokens: []string{strings.Repeat("tok", 30)},
	}
}

func TestRenderTargetRowContainsHostAndCounts(t *testing.T) {
	row := renderTargetRow(sampleTarget())
	for _, expected := range []string{
		"web.example.com",
		"Exploit", // phase badge short name
		"score 7",
		"P 2",
		"V 2",
		"C 1",
		"T 1",
	} {
		if !strings.Contains(row, expected) {
			t.Errorf("renderTargetRow missing %q in:\n%s", expected, row)
		}
	}
	if strings.Count(row, "│") != 6 {
		t.Errorf("renderTargetRow separator count = %d, want 6", strings.Count(row, "│"))
	}

	// The phase badge leads the row so it survives narrow-pane truncation.
	phaseIdx, hostIdx := strings.Index(row, "Exploit"), strings.Index(row, "web.example.com")
	if phaseIdx < 0 || phaseIdx > hostIdx {
		t.Errorf("phase badge not before host: phase@%d host@%d in %q", phaseIdx, hostIdx, row)
	}

	// ip type renders with the 46 name color.
	ipRow := renderTargetRow(KGTarget{Value: "10.0.0.5", Type: "ip", CurrentPhase: "reconnaissance"})
	if !strings.Contains(ipRow, "38;5;46") {
		t.Errorf("ip row missing 46 color escape:\n%s", ipRow)
	}
}

func TestTargetItemAndDelegate(t *testing.T) {
	target := sampleTarget()
	item := targetItem{target: target}

	if item.FilterValue() != "web.example.com" {
		t.Fatalf("FilterValue = %q, want target value", item.FilterValue())
	}

	l := list.New([]list.Item{item, targetItem{target: KGTarget{Value: "other.example.com"}}}, targetItemDelegate{}, 60, 10)
	l.Select(0)

	delegate := targetItemDelegate{}
	if delegate.Height() != 1 || delegate.Spacing() != 0 {
		t.Fatalf("delegate Height/Spacing = %d/%d, want 1/0", delegate.Height(), delegate.Spacing())
	}

	var buf bytes.Buffer
	delegate.Render(&buf, l, 0, l.Items()[0])
	selected := buf.String()
	if !strings.Contains(selected, "web.example.com") {
		t.Fatalf("selected render missing host: %q", selected)
	}
	if !strings.Contains(selected, "48;5;236") {
		t.Fatalf("selected render missing 236 background: %q", selected)
	}

	buf.Reset()
	delegate.Render(&buf, l, 1, l.Items()[1])
	unselected := buf.String()
	if strings.Contains(unselected, "48;5;236") {
		t.Fatalf("unselected render has selection background: %q", unselected)
	}

	// The delegate must not emit a trailing newline: bubbles/list writes its
	// own inter-item separator, so an extra "\n" inflates the pane one row
	// per target.
	buf.Reset()
	delegate.Render(&buf, l, 1, l.Items()[1])
	if strings.Count(buf.String(), "\n") != 0 {
		t.Fatalf("delegate render emitted %d newlines, want 0: %q", strings.Count(buf.String(), "\n"), buf.String())
	}
}

func TestTargetsListHeader(t *testing.T) {
	header := targetsListHeader(60)
	for _, expected := range []string{"Targets", "P ports", "V vulns", "C creds", "T tokens"} {
		if !strings.Contains(header, expected) {
			t.Errorf("targetsListHeader missing %q: %q", expected, header)
		}
	}
	if lines := strings.Split(header, "\n"); len(lines) != 2 {
		t.Fatalf("targetsListHeader lines = %d, want 2 (title + legend):\n%s", len(lines), header)
	}

	// Narrow pane: every header line truncates to the pane width, never wraps.
	narrow := targetsListHeader(12)
	for i, line := range strings.Split(narrow, "\n") {
		if w := lipgloss.Width(line); w > 12 {
			t.Errorf("narrow header line %d width = %d, want <= 12: %q", i, w, line)
		}
	}
}

func TestFitLines(t *testing.T) {
	if got := fitLines("a", 3); got != "a\n\n" {
		t.Errorf("fitLines pad = %q, want %q", got, "a\n\n")
	}
	if got := fitLines("a\nb\nc", 2); got != "a\nb" {
		t.Errorf("fitLines clip = %q, want %q", got, "a\nb")
	}
	for _, n := range []int{0, -1} {
		if got := fitLines("a\nb", n); got != "" {
			t.Errorf("fitLines(s, %d) = %q, want empty", n, got)
		}
	}
	if got := fitLines("", 2); got != "\n" {
		t.Errorf("fitLines empty pad = %q, want %q", got, "\n")
	}
}

func TestRenderInspectorMasksSecretsByDefault(t *testing.T) {
	insp := renderInspector(sampleTarget(), false, 80)

	if !strings.Contains(insp, "alice:••••••") {
		t.Fatalf("masked credentials missing:\n%s", insp)
	}
	if strings.Contains(insp, "s3cr3t-pw") {
		t.Fatalf("password leaked while masked:\n%s", insp)
	}

	revealed := renderInspector(sampleTarget(), true, 80)
	if !strings.Contains(revealed, "alice:s3cr3t-pw") {
		t.Fatalf("revealed credentials missing:\n%s", revealed)
	}
}

func TestRenderInspectorTruncatesTokensAndPacksPorts(t *testing.T) {
	target := sampleTarget()
	insp := renderInspector(target, false, 80)

	// Tokens truncated to 24 cells with ellipsis.
	full := target.Tokens[0]
	if strings.Contains(insp, full) {
		t.Fatalf("full token rendered:\n%s", insp)
	}
	if !strings.Contains(insp, truncateEllipsis(full, 24)) {
		t.Fatalf("truncated token missing:\n%s", insp)
	}

	// Ports packed into one comma-separated paragraph, not one per line.
	if !strings.Contains(insp, "80, 443") {
		t.Fatalf("packed ports missing:\n%s", insp)
	}
	if strings.Contains(insp, "• 80") {
		t.Fatalf("ports rendered as bullets:\n%s", insp)
	}

	// Vulnerability lines carry status and severity badges.
	if !strings.Contains(insp, "SQL injection in /login") {
		t.Fatalf("vulnerability finding missing:\n%s", insp)
	}
	if !strings.Contains(insp, "confirmed") || !strings.Contains(insp, "high") {
		t.Fatalf("status/severity labels missing:\n%s", insp)
	}

	// Header essentials.
	for _, expected := range []string{"web.example.com", "Type: url", "Score: 7"} {
		if !strings.Contains(insp, expected) {
			t.Errorf("inspector header missing %q:\n%s", expected, insp)
		}
	}

	// Long finding text wraps within the pane width.
	long := KGTarget{Value: "wide.example.com", CurrentPhase: "reconnaissance", VulnerabilityDetails: []KGVulnerability{
		{Finding: strings.Repeat("overflow ", 40), Status: "candidate", Severity: "medium"},
	}}
	wrapped := renderInspector(long, false, 40)
	for _, line := range strings.Split(wrapped, "\n") {
		if line == "" {
			continue
		}
		if w := lipgloss.Width(line); w > 40 {
			t.Fatalf("inspector line width %d exceeds 40: %q", w, line)
		}
	}
}
