// chrome.js — top bar (2-line status strip), tab bar, and footer ShortHelp
// legend, plus the help modal (the unified Settings modal lives in
// settings.js). Zero dependencies. The coordinator calls mountChrome() once,
// then renderChrome() / renderHelpModal() on every state change;
// tickChrome() advances the braille spinner frame once per second.

import {
  getState, setState, TABS, getSeverityCounts, getPhaseCounts,
} from '/js/state.js';
import {
  badgeHTML, escapeHTML, formatDuration, PHASE_ORDER, PHASE_SHORT,
  phaseColorVar, scanGlyph, scanStatusFgClass, severitySummaryBadgesHTML,
} from '/js/format.js';
import { scanElapsedText } from './scans.js';

const TAB_LABELS = {
  scans: 'Scans',
  logs: 'Logs',
  targets: 'Targets',
  sitemap: 'Sitemap',
  findings: 'Findings',
  report: 'Report',
};

// Sidebar nav icons, keyed by TABS names (stroke inherits currentColor).
const NAV_ICONS = {
  scans: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12h3.5l2.5-6 4.5 12 2.5-6H21"/></svg>',
  logs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 17l6-5-6-5"/><path d="M12 19h8"/></svg>',
  targets: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="7.5"/><path d="M12 2.5v4M12 17.5v4M2.5 12h4M17.5 12h4"/></svg>',
  sitemap: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="3" width="6" height="5" rx="1.2"/><rect x="3.5" y="16" width="6" height="5" rx="1.2"/><rect x="14.5" y="16" width="6" height="5" rx="1.2"/><path d="M12 8v3M12 11H6.5v5M12 11h5.5v5"/></svg>',
  findings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 2.8v5.4c0 4.6-3 7.6-7 9.3-4-1.7-7-4.7-7-9.3V5.8z"/><path d="M9 11.5l2 2 4-4"/></svg>',
  report: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 3h7l4 4v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path d="M14 3v4h4"/><path d="M9.5 13h5M9.5 16.5h5"/></svg>',
  menu: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg>',
};

// Session elapsed reference — session starts at page load.
const SESSION_START = Date.now();

const SPINNER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
let spinnerIdx = 0;

// Help overlay groups, verified against app.js onKeyDown (the keymap is the
// documented power layer over the hover buttons).
const HELP_GROUPS = [
  {
    title: 'Global',
    rows: [
      ['1–6', 'focus tab'], ['tab', 'cycle tabs'],
      ['esc', 'close modal / blur input'], ['?', 'toggle help'],
      ['n', 'new scan'], ['r', 'refresh scans'], ['m', 'reveal secrets'],
    ],
  },
  {
    title: 'Lists',
    rows: [
      ['↑/k', 'move selection up'], ['↓/j', 'move selection down'],
      ['enter', 'open selected (follow scan / target map / finding target)'],
      ['/', 'focus filter (scans, targets)'],
    ],
  },
  {
    title: 'Scans',
    rows: [
      ['space/l/→', 'follow selected scan'], ['x', 'stop selected scan'],
      ['d', 'delete selected scan — press twice'],
    ],
  },
  {
    title: 'Sitemap',
    rows: [
      ['t', 'next target'], ['x', 'cycle status filter'], ['v', 'graph/tree'],
      ['a', 'target/all scope'], ['0', 'fit graph'], ['space', 'expand node'],
      ['h', 'collapse/to parent'],
    ],
  },
  {
    title: 'Logs & Findings',
    rows: [
      ['f', 'cycle log filter'], ['g', 'collapse tool summaries'],
      ['s', 'cycle findings status filter'],
    ],
  },
  {
    title: 'Mouse',
    rows: [
      ['click', 'select row/node'],
      ['dbl-click', 'open (follow scan · target map · expand node)'],
    ],
  },
];

let mounted = false;

/** Advance the braille spinner frame; the coordinator calls this from its 1s
 * ticker right before renderChrome(). */
export function tickChrome() {
  spinnerIdx = (spinnerIdx + 1) % SPINNER_FRAMES.length;
}

// ── Small HTML helpers ─────────────────────────────────────────────────────

function serverButtonHTML() {
  return `<button class="top-server-btn" type="button">⚙ Settings</button>`;
}

// ── Top bar line 1 (mirror of Model.topBarView) ──

function selectedScan(st) {
  const id = st.selectedScanId || st.followedScanId;
  if (!id) return null;
  return (st.scans || []).find((s) => s.id === id) || null;
}

function scanStatusHTML(sel) {
  const glyph = scanGlyph(sel.status);
  const fg = scanStatusFgClass(sel.status);
  const target = sel.target || '(no target)';
  let info = `${sel.id} · ${target} · ${sel.status}`;
  const elapsed = scanElapsedText(sel);
  if (elapsed) info += ` · ${elapsed}`;
  return `<span class="${fg}">${glyph}</span> <span class="top-dim">${escapeHTML(info)}</span>`;
}

function severityBadgesHTML(kg) {
  return severitySummaryBadgesHTML(getSeverityCounts(kg), {
    emptyHTML: '<span class="top-muted">Vulns 0</span>',
  });
}

// Static line-1 skeleton: built ONCE at mount. Every span it contains is
// either static (brand, nav toggle, actions) or addressed by id and updated
// in place by renderChrome() — the buttons are never replaced, so clicks
// survive the 1s ticks.
function topLine1SkeletonHTML() {
  const app = document.getElementById('app');
  const navOpen = !!(app && app.classList.contains('nav-open'));
  return '<span class="top-brand"><button class="nav-toggle" type="button" title="Toggle sidebar" aria-label="Toggle navigation" aria-expanded="' + (navOpen ? 'true' : 'false') + '"><span class="nav-ico">' + NAV_ICONS.menu + '</span></button><span class="top-title">🔥 Fire Starter</span></span>' +
    '<span id="top-status"></span>' +
    '<span class="top-warn" id="top-connwarn" hidden>⚠ server unreachable</span>' +
    '<span class="top-dim" id="top-session"></span>' +
    '<span class="top-dim" id="top-targets"></span>' +
    '<span id="top-sev"></span>' +
    '<span class="top-actions">' + serverButtonHTML() +
    '<button class="top-help-btn" type="button" title="Help (?)">? Help</button></span>';
}

// ── Top bar line 2 (mirror of phaseBreakdown) ────

function topLine2HTML(st) {
  const counts = getPhaseCounts(st.kg);
  const parts = [];
  for (const phase of PHASE_ORDER) {
    const n = counts[phase] || 0;
    if (n > 0) {
      parts.push(`${badgeHTML(phaseColorVar(phase), PHASE_SHORT[phase] || phase)} ${n}`);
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
  return `<h2>? Help — press ? or Esc to close<button type="button" class="modal-close" id="help-x" aria-label="Close help">×</button></h2><div class="help-cols">${cols}</div>` +
    '<div class="form-actions"><button class="btn" type="button" id="help-close">Close</button></div>';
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

// ── Mount + render ─────────────────────────────────────────────────────────

/** Attach all chrome listeners and build the static pieces (tab bar buttons,
 * footer legend). Idempotent: only the first call has an effect. */
export function mountChrome() {
  if (mounted) return;
  mounted = true;

  // Section nav: create the six icon buttons once.
  const nav = document.getElementById('side-nav');
  if (nav) {
    nav.innerHTML = '<div class="nav-brand" aria-hidden="true"><span class="nav-brand-ico">🔥</span><span class="nav-brand-label">Fire Starter</span></div>' +
      TABS.map((name, i) =>
        `<button class="nav-btn" type="button" data-tab="${name}" title="${i + 1} ${TAB_LABELS[name] || name}" aria-label="${TAB_LABELS[name] || name}"><span class="nav-ico">${NAV_ICONS[name] || ''}</span><span class="nav-label">${TAB_LABELS[name] || name}</span></button>`)
      .join('');
    const app = document.getElementById('app');
    const savedNav = localStorage.getItem('fs.nav');
    if (app && (savedNav === 'mini' || (!savedNav && window.innerWidth < 700))) app.classList.remove('nav-open');
    nav.addEventListener('mouseenter', () => {
      const appEl = document.getElementById('app');
      if (appEl && !appEl.classList.contains('nav-open')) appEl.classList.add('nav-hover');
    });
    nav.addEventListener('mouseleave', () => {
      const appEl = document.getElementById('app');
      if (appEl) appEl.classList.remove('nav-hover');
    });
    nav.addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-btn');
      if (!btn) return;
      const name = btn.dataset.tab;
      if (getState().activeTab !== name) setState({ activeTab: name }, 'click:tab');
    });
  }

  // ⚙ Settings button + nav toggle + help (line 1 is now static → the
  // delegated listener is belt-and-suspenders; the buttons are never replaced).
  const topLine1 = document.getElementById('top-line1');
  if (topLine1) {
    topLine1.addEventListener('click', (e) => {
      const navToggle = e.target.closest('.nav-toggle');
      if (navToggle) {
        const app = document.getElementById('app');
        if (app) {
          const open = app.classList.toggle('nav-open');
          app.classList.remove('nav-hover');
          localStorage.setItem('fs.nav', open ? 'open' : 'mini');
          navToggle.setAttribute('aria-expanded', String(open));
        }
        return;
      }
      if (e.target.closest('.top-help-btn')) {
        setState({ activeModal: 'help' }, 'click:help');
        return;
      }
      if (!e.target.closest('.top-server-btn')) return;
      setState({ activeModal: 'settings', settingsFocus: 'connection' }, 'click:server');
    });
  }

  // Backdrop click dismissal (help + settings): click on the backdrop
  // itself, not the panel inside it.
  for (const id of ['modal-help', 'modal-settings']) {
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
      if (!e.target.closest('#help-close, #help-x')) return;
      setState({ activeModal: null }, 'click:help-close');
    });
  }

  // Footer ShortHelp legend (static).
  const footer = document.getElementById('footer-bar');
  if (footer) {
    footer.innerHTML =
      'Click rows to select · double-click to open · actions on row hover · <span class="key">?</span> for shortcuts';
  }

  const line1 = document.getElementById('top-line1');
  if (line1 && !line1.dataset.skeleton) {
    line1.dataset.skeleton = '1';
    line1.innerHTML = topLine1SkeletonHTML();
  }

  renderChrome();
}

/** Re-render the chrome from state: top bar lines + active tab highlight.
 * Called on every state change (and by the coordinator's 1s ticker, after
 * tickChrome(), so elapsed times and the spinner frame stay live). Line 1's
 * buttons are static — only text spans are patched — so clicks never land on
 * detached nodes. */
export function renderChrome() {
  const st = getState();

  const statusEl = document.getElementById('top-status');
  if (statusEl) {
    const sel = selectedScan(st);
    let statusHTML;
    if (sel) statusHTML = scanStatusHTML(sel);
    else if (st.finishedReportLine) statusHTML = '<span class="top-dim">Finished</span>';
    else statusHTML = `<span class="spinner">${SPINNER_FRAMES[spinnerIdx]}</span> <span class="top-dim">Working…</span>`;
    if (statusEl.innerHTML !== statusHTML) statusEl.innerHTML = statusHTML;
  }
  const warnEl = document.getElementById('top-connwarn');
  if (warnEl) warnEl.hidden = !st.connDown;
  const sessionEl = document.getElementById('top-session');
  if (sessionEl) sessionEl.textContent = '⏱ ' + formatDuration(Math.max(0, Date.now() - SESSION_START));
  const targetsEl = document.getElementById('top-targets');
  if (targetsEl) {
    const targets = st.kg && st.kg.targets ? Object.keys(st.kg.targets).length : 0;
    targetsEl.textContent = 'Targets ' + targets;
  }
  const sevEl = document.getElementById('top-sev');
  if (sevEl) {
    const sevHTML = severityBadgesHTML(st.kg);
    if (sevEl.innerHTML !== sevHTML) sevEl.innerHTML = sevHTML;
  }

  const line2 = document.getElementById('top-line2');
  if (line2) line2.innerHTML = topLine2HTML(st);

  const active = st.activeTab || TABS[0];
  const nav = document.getElementById('side-nav');
  if (nav) {
    for (const btn of nav.querySelectorAll('.nav-btn')) {
      btn.classList.toggle('active', btn.dataset.tab === active);
    }
  }
}
