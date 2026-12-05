package tui

import (
	"github.com/charmbracelet/bubbles/key"
)

// keyMap is the single consistent keymap shared by all tabs.
type keyMap struct {
	TabCycle     key.Binding
	Up           key.Binding
	Down         key.Binding
	Expand       key.Binding
	Collapse     key.Binding
	Secrets      key.Binding
	SiteFilter   key.Binding
	SiteTarget   key.Binding
	LogFilter    key.Binding
	LogGroup     key.Binding
	StatusFilter key.Binding
	TargetFilter key.Binding
	NewScan      key.Binding
	StopScan     key.Binding
	DeleteScan   key.Binding
	RefreshScans key.Binding
	Help         key.Binding
	Quit         key.Binding
}

func defaultKeys() keyMap {
	return keyMap{
		TabCycle:     key.NewBinding(key.WithKeys("tab", "shift+tab"), key.WithHelp("tab", "switch tab")),
		Up:           key.NewBinding(key.WithKeys("up", "k"), key.WithHelp("↑/k", "up")),
		Down:         key.NewBinding(key.WithKeys("down", "j"), key.WithHelp("↓/j", "down")),
		Expand:       key.NewBinding(key.WithKeys("space", "l", "right"), key.WithHelp("space/l", "expand")),
		Collapse:     key.NewBinding(key.WithKeys("h", "left"), key.WithHelp("h", "collapse/parent")),
		Secrets:      key.NewBinding(key.WithKeys("m"), key.WithHelp("m", "reveal secrets")),
		SiteFilter:   key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "status filter")),
		SiteTarget:   key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "next target")),
		LogFilter:    key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "log filter")),
		LogGroup:     key.NewBinding(key.WithKeys("g"), key.WithHelp("g", "group summaries")),
		StatusFilter: key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "status filter")),
		TargetFilter: key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filter targets")),
		NewScan:      key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "new scan")),
		StopScan:     key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "stop scan")),
		DeleteScan:   key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "delete scan")),
		RefreshScans: key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "refresh scans")),
		Help:         key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "more help")),
		Quit:         key.NewBinding(key.WithKeys("q", "ctrl+c"), key.WithHelp("q", "quit")),
	}
}

// ShortHelp is the one-line key hint shown in the footer. It must stay
// short: the line is padded, not truncated, and has to fit ~100 columns.
func (k keyMap) ShortHelp() []key.Binding {
	return []key.Binding{k.TabCycle, k.Up, k.Down, k.NewScan, k.LogFilter, k.Help, k.Quit}
}

// FullHelp is the expanded help shown in the "?" overlay.
func (k keyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{
		{k.TabCycle, k.Help, k.Quit},
		{k.NewScan, k.StopScan, k.DeleteScan, k.RefreshScans, k.TargetFilter},
		{k.Up, k.Down, k.Expand, k.Collapse, k.SiteFilter, k.SiteTarget},
		{k.LogFilter, k.LogGroup, k.Secrets, k.StatusFilter},
	}
}
