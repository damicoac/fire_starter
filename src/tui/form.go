package tui

import (
	"fmt"
	"strconv"
	"strings"

	"fire_starter/src/api"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type fieldKind int

const (
	fieldText fieldKind = iota
	fieldInt
	fieldBool
)

type scanField struct {
	label   string
	jsonKey string
	kind    fieldKind
	input   textinput.Model
}

// scanForm is the modal new-scan form: one text input per config field plus
// a submit row. Bool fields toggle with space; comma lists split on commas.
type scanForm struct {
	fields []scanField
	cursor int // len(fields) == submit row
	errMsg string
}

func joinCredentials(creds []api.Credential) string {
	parts := make([]string, 0, len(creds))
	for _, c := range creds {
		parts = append(parts, c.Username+":"+c.Password)
	}
	return strings.Join(parts, ",")
}

// newScanForm prefills every field from the default (or an existing) config.
func newScanForm(cfg api.ScanConfig) *scanForm {
	f := &scanForm{}
	add := func(label, key, val string, kind fieldKind) {
		ti := textinput.New()
		ti.SetValue(val)
		ti.CharLimit = 1024
		ti.PromptStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("205"))
		f.fields = append(f.fields, scanField{label: label, jsonKey: key, kind: kind, input: ti})
	}
	add("Target*", "target", cfg.Target, fieldText)
	add("Provider", "provider", cfg.Provider, fieldText)
	add("Model", "model", cfg.Model, fieldText)
	add("Base URL", "base_url", cfg.BaseURL, fieldText)
	add("Max Iters", "max_iters", strconv.Itoa(cfg.MaxIters), fieldInt)
	add("Efficiency", "efficiency_mode", strconv.FormatBool(cfg.EfficiencyMode), fieldBool)
	add("Fresh Run", "fresh_run", strconv.FormatBool(cfg.FreshRun), fieldBool)
	add("Verbose", "verbose", strconv.FormatBool(cfg.Verbose), fieldBool)
	add("TLS Skip Verify", "tls_skip_verify", strconv.FormatBool(cfg.TLSSkipVerify), fieldBool)
	add("OOB Public Host", "oob_public_host", cfg.OOBPublicHost, fieldText)
	add("DB Path", "db_path", cfg.DBPath, fieldText)
	add("Target Domains", "target_domains", strings.Join(cfg.TargetDomains, ","), fieldText)
	add("IP Whitelist", "ip_whitelist", strings.Join(cfg.IPWhitelist, ","), fieldText)
	add("Rules of Engagement", "rules_of_engagement", cfg.RulesOfEngagement, fieldText)
	add("Credentials", "credentials", joinCredentials(cfg.Credentials), fieldText)
	f.refocus()
	return f
}

func (f *scanForm) refocus() {
	for i := range f.fields {
		focus := i == f.cursor && f.fields[i].kind != fieldBool
		f.fields[i].input.Blur()
		if focus {
			f.fields[i].input.Focus()
		}
	}
}

// update handles one key press. It returns (config, true) on a valid submit;
// invalid submits set errMsg and keep the form open.
func (f *scanForm) update(msg tea.KeyMsg) (api.ScanConfig, bool) {
	switch msg.String() {
	case "up", "k":
		f.cursor = max(0, f.cursor-1)
		f.refocus()
	case "down", "j", "tab":
		f.cursor = min(len(f.fields), f.cursor+1)
		f.refocus()
	case "enter":
		if f.cursor == len(f.fields) {
			cfg, err := f.config()
			if err != nil {
				f.errMsg = err.Error()
				return api.ScanConfig{}, false
			}
			return cfg, true
		}
		f.cursor = min(len(f.fields), f.cursor+1)
		f.refocus()
	case " ":
		if f.cursor < len(f.fields) && f.fields[f.cursor].kind == fieldBool {
			fld := &f.fields[f.cursor]
			b, _ := strconv.ParseBool(strings.TrimSpace(fld.input.Value()))
			fld.input.SetValue(strconv.FormatBool(!b))
			return api.ScanConfig{}, false
		}
		f.typeInto(msg)
	default:
		f.typeInto(msg)
	}
	return api.ScanConfig{}, false
}

func (f *scanForm) typeInto(msg tea.KeyMsg) {
	if f.cursor < len(f.fields) {
		fld := &f.fields[f.cursor]
		fld.input, _ = fld.input.Update(msg)
	}
}

// config maps the form fields onto an api.ScanConfig, validating as it goes.
func (f *scanForm) config() (api.ScanConfig, error) {
	get := func(key string) string {
		for i := range f.fields {
			if f.fields[i].jsonKey == key {
				return strings.TrimSpace(f.fields[i].input.Value())
			}
		}
		return ""
	}
	getBool := func(key string) (bool, error) {
		v := get(key)
		if v == "" {
			return false, nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("%s must be true or false", key)
		}
		return b, nil
	}
	getList := func(key string) []string {
		var out []string
		for _, part := range strings.Split(get(key), ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	var cfg api.ScanConfig
	cfg.Target = get("target")
	if cfg.Target == "" {
		return cfg, fmt.Errorf("target is required")
	}
	cfg.Provider = get("provider")
	cfg.Model = get("model")
	cfg.BaseURL = get("base_url")
	if v := get("max_iters"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return cfg, fmt.Errorf("max_iters must be an integer")
		}
		cfg.MaxIters = n
	}
	var err error
	if cfg.EfficiencyMode, err = getBool("efficiency_mode"); err != nil {
		return cfg, err
	}
	if cfg.FreshRun, err = getBool("fresh_run"); err != nil {
		return cfg, err
	}
	if cfg.Verbose, err = getBool("verbose"); err != nil {
		return cfg, err
	}
	if cfg.TLSSkipVerify, err = getBool("tls_skip_verify"); err != nil {
		return cfg, err
	}
	cfg.OOBPublicHost = get("oob_public_host")
	cfg.DBPath = get("db_path")
	cfg.TargetDomains = getList("target_domains")
	cfg.IPWhitelist = getList("ip_whitelist")
	cfg.RulesOfEngagement = get("rules_of_engagement")
	for _, pair := range getList("credentials") {
		user, pass, found := strings.Cut(pair, ":")
		if !found || user == "" {
			return cfg, fmt.Errorf("credentials must be user:pass pairs (comma separated)")
		}
		cfg.Credentials = append(cfg.Credentials, api.Credential{Username: user, Password: pass})
	}
	return cfg, nil
}

// view renders the form pane.
func (f *scanForm) view(width, height int) string {
	labelStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("250"))
	focusedLabel := lipgloss.NewStyle().Foreground(lipgloss.Color("205")).Bold(true)
	muted := lipgloss.NewStyle().Foreground(lipgloss.Color("240"))

	lines := []string{lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86")).Render(" New scan"), ""}
	for i, fld := range f.fields {
		marker := "  "
		lbl := labelStyle.Render(fmt.Sprintf("%-*s", 20, fld.label))
		if i == f.cursor {
			marker = "▸ "
			lbl = focusedLabel.Render(fmt.Sprintf("%-*s", 20, fld.label))
		}
		lines = append(lines, marker+lbl+fld.input.View())
	}
	submit := muted.Render("  ► Start scan")
	if f.cursor == len(f.fields) {
		submit = focusedLabel.Render(" ▸ ► Start scan  (enter)")
	}
	lines = append(lines, "", submit)
	if f.errMsg != "" {
		lines = append(lines, "", lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Render(" "+f.errMsg))
	}
	body := lipgloss.JoinVertical(lipgloss.Left, lines...)
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("205")).
		Padding(0, 2).
		MaxWidth(max(20, width-4)).
		Render(body)
	return lipgloss.Place(width, max(1, height), lipgloss.Center, lipgloss.Center, box)
}
