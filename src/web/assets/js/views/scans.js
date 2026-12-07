// scans.js — Scans tab (port of src/tui/scans.go): registry list with live
// status glyphs, durations, filter, and per-row quick actions. Selection is
// preserved across the 2s poll by scan id; rows re-render only when the
// rendered signature (ids/statuses/durations/selection) changes.

import { getState, setState } from '/js/state.js';
import { escapeHTML, formatDuration, statusColorVar } from '/js/format.js';
import { followScan, stopScan, deleteScan, refreshScans } from '/js/actions.js';

const NO_SCANS_EMPTY = 'No scans yet — click + New Scan to configure and start one.';
const DISCONNECTED_EMPTY = '⚠ server unreachable — retrying…';
const FILTER_EMPTY = 'No scans match the current filter.';

let lastRoot = null;   // active .tab-view root (for focusFilter from the key router)
let prevSig = null;    // rendered signature of the list (null = force render)

// ── row helpers (ports of scanGlyph / scanStatusColor / scanElapsed) ───────

function glyphOf(status) {
  switch (status) {
    case 'running': return '●';
    case 'finished': return '✔';
    case 'error': return '✖';
    case 'stopped': return '■';
    default: return '·';
  }
}

/** Elapsed (running) or total (terminal) duration string, '' when unknown.
 * Shared by the Scans rows and the top-bar status line (chrome.js). */
export function scanElapsedText(sc, now = Date.now()) {
  const created = Date.parse(sc.created_at);
  if (!Number.isFinite(created)) return '';
  if (sc.status === 'running') return formatDuration(Math.max(0, now - created));
  if (sc.finished_at) {
    const fin = Date.parse(sc.finished_at);
    if (Number.isFinite(fin)) return formatDuration(Math.max(0, fin - created));
  }
  return '';
}

/** Scans matching the current filter (substring of id + target); the app.js
 * keyboard router's moveSelection reads the same list. */
export function filteredScans(s) {
  const q = (s.scansFilter || '').toLowerCase();
  const all = s.scans || [];
  if (!q) return all;
  return all.filter((sc) => ((sc.id || '') + ' ' + (sc.target || '')).toLowerCase().includes(q));
}

// ── skeleton + listeners (per activation root; app.js recreates it per tab) ─

function ensureSkeleton(root) {
  if (!root) return null;
  let list = root.querySelector('#scan-list');
  if (list) return list;

  root.innerHTML =
    '<div class="pane-header">' +
      '<span class="title">Scans</span>' +
      '<span class="legend">n new · enter follow · x stop · d delete · r refresh · / filter</span>' +
      '<span class="spacer"></span>' +
      '<button class="btn" id="scan-new">+ New Scan</button>' +
      '<button class="btn" id="scan-refresh">Refresh</button>' +
      '<input class="filter-input" id="scan-filter" placeholder="filter (id or target)" autocomplete="off" spellcheck="false">' +
    '</div>' +
    '<div class="scan-error" data-msg="" hidden></div>' +
    '<div id="scan-list" style="flex:1;min-height:0;overflow-y:auto"></div>';
  list = root.querySelector('#scan-list');

  // Double-click-to-follow via two rapid clicks on the same row (detected on
  // this stable container: rows re-render on selection, so the browser never
  // synthesizes a native dblclick here).
  let openId = '';
  let openAt = 0;
  root.addEventListener('click', (e) => {
    const actBtn = e.target.closest('[data-act]');
    if (actBtn) {
      e.stopPropagation();
      const row = actBtn.closest('.list-row');
      const id = row && row.dataset.id;
      if (!id) return;
      if (actBtn.dataset.act === 'follow') followScan(id, 'scans');
      else if (actBtn.dataset.act === 'stop') stopScan(id);
      else if (actBtn.dataset.act === 'delete') deleteScan(id);
      return;
    }
    if (e.target.closest('#scan-new')) {
      setState({ activeModal: 'new-scan' }, 'scan:new');
      return;
    }
    if (e.target.closest('#scan-refresh')) {
      refreshScans();
      return;
    }
    if (e.target.closest('.error-dismiss')) {
      setState({ statusBanner: '' }, 'scan:dismiss-error');
      return;
    }
    const row = e.target.closest('.list-row');
    if (row && row.dataset.id) {
      const now = Date.now();
      if (row.dataset.id === openId && now - openAt < 400) {
        openId = '';
        openAt = 0;
        followScan(row.dataset.id, 'scans');
        return;
      }
      openId = row.dataset.id;
      openAt = now;
      setState({ selectedScanId: row.dataset.id }, 'scan:select');
    }
  });

  root.addEventListener('input', (e) => {
    if (e.target.id === 'scan-filter') setState({ scansFilter: e.target.value }, 'scan:filter');
  });

  prevSig = null; // fresh skeleton → force first render
  return list;
}

// ── rendering ──────────────────────────────────────────────────────────────

function rowHTML(sc, now, s) {
  const status = sc.status || '';
  const color = statusColorVar(status) || '--fg-muted';
  const target = sc.target || '(no target)';
  const dur = scanElapsedText(sc, now);
  const sel = sc.id === s.selectedScanId ? ' selected' : '';
  const running = status === 'running';
  return (
    `<div class="list-row${sel}" data-id="${escapeHTML(sc.id || '')}">` +
      `<span style="color:var(${color})">${glyphOf(status)}</span>` +
      `<span class="f-muted">${escapeHTML(sc.id || '')}</span>` +
      `<span style="color:var(${color})">${escapeHTML(status)}</span>` +
      `<span style="overflow:hidden;text-overflow:ellipsis">${escapeHTML(target)}</span>` +
      (sc.model ? `<span class="f-muted">${escapeHTML(sc.model)}</span>` : '') +
      (dur ? `<span class="f-muted">${escapeHTML(dur)}</span>` : '') +
      '<span class="row-actions">' +
        '<button class="btn" data-act="follow">Follow</button>' +
        (running ? '<button class="btn" data-act="stop">Stop</button>' : '') +
        (!running ? '<button class="btn btn-danger" data-act="delete">Delete</button>' : '') +
      '</span>' +
    '</div>'
  );
}

function listHTML(list, now, s) {
  if (list.length === 0) {
    if (s.connDown) return `<div class="empty-state">${DISCONNECTED_EMPTY}</div>`;
    if (s.scansFilter) return `<div class="empty-state">${FILTER_EMPTY}</div>`;
    return `<div class="empty-state">${NO_SCANS_EMPTY}</div>`;
  }
  return list.map((sc) => rowHTML(sc, now, s)).join('');
}

function syncErrorSlot(root, s) {
  const slot = root.querySelector('.scan-error');
  if (!slot) return;
  const msg = s.statusBanner || '';
  if ((slot.dataset.msg || '') === msg) return;
  slot.dataset.msg = msg;
  if (!msg) {
    slot.hidden = true;
    slot.innerHTML = '';
    return;
  }
  slot.hidden = false;
  slot.innerHTML =
    `<div class="error-banner">${escapeHTML(msg)}` +
    '<button class="btn error-dismiss">dismiss</button></div>';
}

function syncFilterInput(root, s) {
  const input = root.querySelector('#scan-filter');
  const want = s.scansFilter || '';
  if (input && input.value !== want && document.activeElement !== input) {
    input.value = want;
  }
}

export function mount(root) {
  ensureSkeleton(root);
}

export function render(root) {
  if (root) lastRoot = root;
  const listEl = ensureSkeleton(root);
  if (!listEl || !root) return;
  const s = getState();

  syncErrorSlot(root, s);
  syncFilterInput(root, s);

  const list = filteredScans(s);
  const now = Date.now();
  const sig =
    list.map((sc) =>
      `${sc.id}:${sc.status}:${scanElapsedText(sc, now)}:${sc.id === s.selectedScanId ? 1 : 0}`
    ).join('|') + `#${s.connDown ? 'down' : 'up'}#${s.scans.length}#${s.scansFilter}`;
  if (sig === prevSig) return;
  prevSig = sig;
  listEl.innerHTML = listHTML(list, now, s);
}

/** Focus the filter input — wired to the `/` key by the app.js router. */
export function focusFilter() {
  const el = lastRoot && lastRoot.querySelector('#scan-filter');
  if (el) el.focus();
}
