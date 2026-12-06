// chrome.js — top bar (2-line status strip), tab bar, footer ShortHelp legend,
// and the help + connect modals (plan §6).
// Zero dependencies. The coordinator calls mountChrome() once, then
// renderChrome() / renderHelpModal() / renderConnectModal() on every state
// change; tickChrome() advances the braille spinner frame once per second.

import {
  getState, setState, TABS, getSeverityCounts, getPhaseCounts,
} from '/js/state.js';
import {
  escapeHTML, formatDuration, PHASE_ORDER, PHASE_SHORT,
  severityColorVar, phaseColorVar,
} from '/js/format.js';
import { normalizeBaseURL } from '/js/api.js';
import { getApi, testConnect } from '/js/actions.js';

const TAB_LABELS = {
  scans: 'Scans',
  logs: 'Logs',
  targets: 'Targets',
  sitemap: 'Sitemap',
  findings: 'Findings',
  report: 'Report',
};

// Session elapsed reference — mirrors the TUI's m.start (model.go:935).
const SESSION_START = Date.now();

const SPINNER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
let spinnerIdx = 0;

// Port of scanGlyph / scanStatusColor (src/tui/scans.go:30-56).
const SCAN_GLYPHS = { running: '●', finished: '✔', error: '✖', stopped: '■' };
const SCAN_STATUS_VARS = {
  running: '--green',      // ANSI 46
  finished: '--green-soft',// ANSI 42
  error: '--red',          // ANSI 196
  stopped: '--fg-muted',   // ANSI 240
};
const SCAN_STATUS_FG = {
  '--green': 'f-green',
  '--green-soft': 'f-gsoft',
  '--red': 'f-red',
  '--fg-muted': 'f-muted',
};

// CSS badge classes keyed by CSS custom-property name (styles.css:101-116).
const VAR_TO_BADGE = {
  '--pink': 'b-pink',
  '--cyan': 'b-cyan',
  '--blue': 'b-blue',
  '--chat-blue': 'b-chat',
  '--purple': 'b-purple',
  '--green': 'b-green',
  '--green-soft': 'b-gsoft',
  '--green-dark': 'b-gdark',
  '--yellow': 'b-yellow',
  '--yellow-bright': 'b-ybright',
  '--orange': 'b-orange',
  '--orange-deep': 'b-odeep',
  '--red': 'b-red',
  '--magenta': 'b-magenta',
  '--magenta-bright': 'b-mbright',
  '--gray-light': 'b-gray',
};

// badgeTextForeground (src/tui/styles.go:55-63): bright fills get dark text.
const BRIGHT_VARS = new Set([
  '--green', '--orange', '--yellow', '--yellow-bright',
  '--gray-light', '--cyan', '--chat-blue', '--pink',
]);

const SEVERITY_BADGES = [
  ['critical', 'Critical'],
  ['high', 'High'],
  ['medium', 'Medium'],
  ['low', 'Low'],
  ['informational', 'Informational'],
];

// FullHelp groups (src/tui/keys.go:59-66) plus the web-only additions column.
const HELP_GROUPS = [
  {
    title: 'Global',
    rows: [['tab', 'switch tab'], ['?', 'more help'], ['q', 'quit']],
  },
  {
    title: 'Scans',
    rows: [
      ['n', 'new scan'], ['x', 'stop scan'], ['d', 'delete scan'],
      ['r', 'refresh scans'], ['/', 'filter targets'],
    ],
  },
  {
    title: 'Navigate',
    rows: [
      ['↑/k', 'up'], ['↓/j', 'down'], ['space/l', 'expand'],
      ['h', 'collapse/parent'], ['x', 'status filter'], ['t', 'next target'],
    ],
  },
  {
    title: 'Filters',
    rows: [
      ['f', 'log filter'], ['g', 'group summaries'],
      ['m', 'reveal secrets'], ['s', 'status filter'],
    ],
  },
  {
    title: 'Web extras',
    rows: [
      ['v', 'graph/tree view'], ['a', 'target/all scope'], ['0', 'fit graph'],
      ['click', 'select node'], ['dbl-click', 'collapse node'],
    ],
  },
];

let mounted = false;
let connectOpen = false;

/** Advance the braille spinner frame; the coordinator calls this from its 1s
 * ticker right before renderChrome(). */
export function tickChrome() {
  spinnerIdx = (spinnerIdx + 1) % SPINNER_FRAMES.length;
}

// ── Small HTML helpers ─────────────────────────────────────────────────────

function badgeHTML(text, cssVar) {
  const cls = VAR_TO_BADGE[cssVar] || 'b-gray';
  const dark = BRIGHT_VARS.has(cssVar) ? ' b-dark' : '';
  return `<span class="badge ${cls}${dark}">${escapeHTML(text)}</span>`;
}

function serverButtonHTML(st) {
  let extra = '';
  if (st.token) extra += ' <span class="lock">🔒</span>';
  if (st.authRequired) extra += ' <span class="warn-dot">●</span>';
  return `<button class="top-server-btn" type="button">⚙ Server${extra}</button>`;
}

// ── Top bar line 1 (mirror of Model.topBarView, src/tui/model.go:918-956) ──

function selectedScan(st) {
  const id = st.selectedScanId || st.followedScanId;
  if (!id) return null;
  return (st.scans || []).find((s) => s.id === id) || null;
}

function scanElapsedText(s) {
  const created = Date.parse(s.created_at || '');
  if (Number.isNaN(created)) return '';
  if (s.status === 'running') return formatDuration(Math.max(0, Date.now() - created));
  if (s.finished_at) {
    const fin = Date.parse(s.finished_at);
    if (!Number.isNaN(fin)) return formatDuration(Math.max(0, fin - created));
  }
  return '';
}

function scanStatusHTML(sel) {
  const varName = SCAN_STATUS_VARS[sel.status] || '--fg-muted';
  const glyph = SCAN_GLYPHS[sel.status] || '·';
  const fg = SCAN_STATUS_FG[varName] || 'f-muted';
  const target = sel.target || '(no target)';
  let info = `${sel.id} · ${target} · ${sel.status}`;
  const elapsed = scanElapsedText(sel);
  if (elapsed) info += ` · ${elapsed}`;
  return `<span class="${fg}">${glyph}</span> <span class="top-dim">${escapeHTML(info)}</span>`;
}

function severityBadgesHTML(kg) {
  const counts = getSeverityCounts(kg);
  let total = 0;
  const out = [];
  for (const [sev, label] of SEVERITY_BADGES) {
    const n = counts[sev] || 0;
    total += n;
    if (n > 0) out.push(badgeHTML(`${label} ${n}`, severityColorVar(sev)));
  }
  if (total === 0) return '<span class="top-muted">Vulns 0</span>';
  return out.join(' ');
}

function topLine1HTML(st) {
  const parts = [];
  parts.push('<span class="top-title">🔥 Fire Starter</span>');

  const sel = selectedScan(st);
  if (sel) {
    parts.push(scanStatusHTML(sel));
  } else if (st.finishedReportLine) {
    parts.push('<span class="top-dim">Finished</span>');
  } else {
    parts.push(
      `<span class="spinner">${SPINNER_FRAMES[spinnerIdx]}</span> <span class="top-dim">Working…</span>`,
    );
  }

  if (st.connDown) parts.push('<span class="top-warn">⚠ server unreachable</span>');
  parts.push(`<span class="top-dim">⏱ ${escapeHTML(formatDuration(Math.max(0, Date.now() - SESSION_START)))}</span>`);

  const targets = st.kg && st.kg.targets ? Object.keys(st.kg.targets).length : 0;
  parts.push(`<span class="top-dim">Targets ${targets}</span>`);
  parts.push(severityBadgesHTML(st.kg));
  parts.push('<span class="top-actions">' + serverButtonHTML(st) +
    '<button class="top-help-btn" type="button" title="Help (?)">? Help</button></span>');
  return parts.join('<span class="top-sep">│</span>');
}

// ── Top bar line 2 (mirror of phaseBreakdown, src/tui/model.go:243-259) ────

function topLine2HTML(st) {
  const counts = getPhaseCounts(st.kg);
  const parts = [];
  for (const phase of PHASE_ORDER) {
    const n = counts[phase] || 0;
    if (n > 0) {
      parts.push(`${badgeHTML(PHASE_SHORT[phase] || phase, phaseColorVar(phase))} ${n}`);
    }
  }
  if (parts.length === 0) return '<span class="top-muted">No active phases yet</span>';
  return parts.join(' ');
}

// ── Modals ─────────────────────────────────────────────────────────────────

function helpPanelHTML() {
  const cols = HELP_GROUPS.map((g) => {
    const rows = g.rows
      .map(([key, desc]) =>
        `<div class="help-row"><span class="help-key">${escapeHTML(key)}</span><span>${escapeHTML(desc)}</span></div>`)
      .join('');
    return `<div class="help-col"><h3>${escapeHTML(g.title)}</h3>${rows}</div>`;
  }).join('');
  return `<h2>? Help — press ? or Esc to close</h2><div class="help-cols">${cols}</div>` +
    '<div class="form-actions"><button class="btn" type="button" id="help-close">Close</button></div>';
}

function connectPanelHTML() {
  const st = getState();
  return `
    <h2>⚙ Server Connection</h2>
    <div class="form-grid">
      <div class="form-row">
        <label class="f-label" for="connect-url">Server URL</label>
        <input type="text" id="connect-url" value="${escapeHTML(st.baseURL || '')}"
               placeholder="http://host:port (blank = same-origin)" autocomplete="url" spellcheck="false">
      </div>
      <div class="form-row">
        <label class="f-label" for="connect-token">API Token</label>
        <input type="password" id="connect-token" value="${escapeHTML(st.token || '')}"
               placeholder="bearer token (stored in sessionStorage)" autocomplete="off" spellcheck="false">
      </div>
      <div class="form-row">
        <label class="f-label" for="connect-reveal" style="flex:0 0 auto">Show token</label>
        <input type="checkbox" id="connect-reveal">
        <span class="f-muted">stored in sessionStorage, never persisted to disk</span>
      </div>
    </div>
    <div class="form-actions">
      <button class="btn" type="button" id="connect-clear">Clear Token</button>
      <button class="btn" type="button" id="connect-test">Connect &amp; Test</button>
    </div>
    <div class="form-err" id="connect-status"></div>`;
}

/** Toggle + populate the help overlay. Called by the coordinator on every
 * state change; visible iff activeModal === 'help'. */
export function renderHelpModal() {
  const backdrop = document.getElementById('modal-help');
  const panel = document.getElementById('modal-help-panel');
  if (!backdrop || !panel) return;
  const open = getState().activeModal === 'help';
  backdrop.hidden = !open;
  if (open) panel.innerHTML = helpPanelHTML();
}

/** Toggle + populate the connect modal. While already open the panel DOM is
 * left untouched so in-progress typing and focus survive re-renders; input
 * values are seeded from state only on the hidden→visible transition. */
export function renderConnectModal() {
  const backdrop = document.getElementById('modal-connect');
  const panel = document.getElementById('modal-connect-panel');
  if (!backdrop || !panel) return;
  const open = getState().activeModal === 'connect';
  if (!open) {
    backdrop.hidden = true;
    connectOpen = false;
    return;
  }
  if (connectOpen) return;
  panel.innerHTML = connectPanelHTML();
  backdrop.hidden = false;
  connectOpen = true;
}

// ── Connect modal actions ──────────────────────────────────────────────────

function submitConnect() {
  const urlInput = document.getElementById('connect-url');
  const tokenInput = document.getElementById('connect-token');
  if (!urlInput || !tokenInput) return;
  const status = document.getElementById('connect-status');
  if (status) status.textContent = '';

  const normalized = normalizeBaseURL(urlInput.value);
  if (normalized === null) {
    if (status) status.textContent = 'Invalid URL (must start http:// or https://)';
    return;
  }

  const api = getApi();
  api.setToken(tokenInput.value);
  api.setBaseURL(normalized);
  setState({ token: tokenInput.value, baseURL: normalized }, 'connect');

  // testConnect() (coordinator): lists scans, toasts + closes this modal on
  // success, writes the failure to #connect-status otherwise.
  try {
    const p = testConnect();
    if (p && typeof p.catch === 'function') p.catch(() => {});
  } catch {
    /* surfaced by the coordinator */
  }
}

function clearToken() {
  getApi().setToken('');
  setState({ token: '', authRequired: false }, 'connect');
  const status = document.getElementById('connect-status');
  if (status) status.textContent = '';
}

function onConnectPanelClick(e) {
  if (e.target.closest('#connect-test')) {
    submitConnect();
    return;
  }
  if (e.target.closest('#connect-clear')) clearToken();
}

function onConnectPanelChange(e) {
  if (e.target.id !== 'connect-reveal') return;
  const tokenInput = document.getElementById('connect-token');
  if (tokenInput) tokenInput.type = e.target.checked ? 'text' : 'password';
}

// ── Mount + render ─────────────────────────────────────────────────────────

/** Attach all chrome listeners and build the static pieces (tab bar buttons,
 * footer legend). Idempotent: only the first call has an effect. */
export function mountChrome() {
  if (mounted) return;
  mounted = true;

  // Tab bar: create the six buttons once.
  const tabBar = document.getElementById('tab-bar');
  if (tabBar) {
    tabBar.innerHTML = TABS.map((name, i) =>
      `<button class="tab-btn" type="button" data-tab="${name}"><span class="num">${i + 1}</span> ${TAB_LABELS[name] || name}</button>`)
      .join('');
    tabBar.addEventListener('click', (e) => {
      const btn = e.target.closest('.tab-btn');
      if (!btn) return;
      const name = btn.dataset.tab;
      if (getState().activeTab !== name) setState({ activeTab: name }, 'click:tab');
    });
  }

  // ⚙ Server button (re-rendered on every render → delegated listener).
  const topLine1 = document.getElementById('top-line1');
  if (topLine1) {
    topLine1.addEventListener('click', (e) => {
      if (e.target.closest('.top-help-btn')) {
        setState({ activeModal: 'help' }, 'click:help');
        return;
      }
      if (!e.target.closest('.top-server-btn')) return;
      setState({ activeModal: 'connect' }, 'click:server');
    });
  }

  // Backdrop click dismissal (help + connect; click on the backdrop itself,
  // not the panel inside it).
  for (const id of ['modal-help', 'modal-connect']) {
    const backdrop = document.getElementById(id);
    if (!backdrop) continue;
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop && getState().activeModal) {
        setState({ activeModal: null }, 'click:backdrop');
      }
    });
  }

  // Help modal panel: Close button (panel innerHTML is rebuilt per open;
  // the panel element itself is static in index.html, so delegation survives).
  const helpPanel = document.getElementById('modal-help-panel');
  if (helpPanel) {
    helpPanel.addEventListener('click', (e) => {
      if (!e.target.closest('#help-close')) return;
      setState({ activeModal: null }, 'click:help-close');
    });
  }

  // Connect modal panel: delegated click + reveal-toggle handlers.
  const connectPanel = document.getElementById('modal-connect-panel');
  if (connectPanel) {
    connectPanel.addEventListener('click', onConnectPanelClick);
    connectPanel.addEventListener('change', onConnectPanelChange);
  }

  // Footer ShortHelp legend (static).
  const footer = document.getElementById('footer-bar');
  if (footer) {
    footer.innerHTML =
      '<span class="key">1-6</span>/tab switch · <span class="key">↑/↓</span> nav · ' +
      '<span class="key">n</span> new · <span class="key">f</span> log filter · ' +
      '<span class="key">g</span> summaries · <span class="key">?</span> help';
  }

  renderChrome();
}

/** Re-render the chrome from state: top bar lines + active tab highlight.
 * Called on every state change (and by the coordinator's 1s ticker, after
 * tickChrome(), so elapsed times and the spinner frame stay live). */
export function renderChrome() {
  const st = getState();

  const line1 = document.getElementById('top-line1');
  if (line1) line1.innerHTML = topLine1HTML(st);
  const line2 = document.getElementById('top-line2');
  if (line2) line2.innerHTML = topLine2HTML(st);

  const active = st.activeTab || TABS[0];
  const tabBar = document.getElementById('tab-bar');
  if (tabBar) {
    for (const btn of tabBar.querySelectorAll('.tab-btn')) {
      btn.classList.toggle('active', btn.dataset.tab === active);
    }
  }
}
