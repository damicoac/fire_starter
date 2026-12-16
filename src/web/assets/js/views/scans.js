// scans.js — Scans tab: registry list with live
// status glyphs, durations, filter, and per-row quick actions. Selection is
// preserved across the 2s poll by scan id; rows re-render only when the
// rendered signature (ids/statuses/selection) changes. The live duration
// text is NOT part of the signature: updateDurations patches the duration
// span in place on every render so row DOM stays stable while a scan runs
// (a re-render every tick would swallow clicks landing on the old node).

import { getState, setState } from '/js/state.js';
import { escapeHTML, formatDuration, scanGlyph, scanStatusColorVar } from '/js/format.js';
import { followScan, stopScan, deleteScan, refreshScans } from '/js/actions.js';
import {
  createDblClickTracker,
  focusFilterInput,
  syncFilterInput as applyFilterInput,
} from '/js/dom.js';

const DISCONNECTED_EMPTY = '⚠ server unreachable — retrying…';
const FILTER_EMPTY = 'No scans match the current filter.';

let lastRoot = null;   // active .tab-view root (for focusFilter from the key router)
let prevSig = null;    // rendered signature of the list (null = force render)
let deleteArm = { id: null, timer: 0 }; // two-step delete confirm state

// ── row helpers ────────────────────────────────────────────────────────────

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
      '<span class="spacer"></span>' +
      '<button class="btn btn-primary" id="scan-new">+ New Scan</button>' +
      '<button class="btn" id="scan-refresh">Refresh</button>' +
      '<input class="filter-input" id="scan-filter" placeholder="filter (id or target)" autocomplete="off" spellcheck="false">' +
    '</div>' +
    '<div id="scan-list" style="flex:1;min-height:0;overflow-y:auto"></div>';
  list = root.querySelector('#scan-list');

  const isDblClick = createDblClickTracker();
  root.addEventListener('click', (e) => {
    const actBtn = e.target.closest('[data-act]');
    if (actBtn) {
      e.stopPropagation();
      const row = actBtn.closest('.list-row');
      const id = row && row.dataset.id;
      if (!id) return;
      if (actBtn.dataset.act === 'follow') followScan(id, 'scans');
      else if (actBtn.dataset.act === 'stop') stopScan(id);
      else if (actBtn.dataset.act === 'delete') armOrDeleteScan(id);
      return;
    }
    if (e.target.closest('#scan-new') || e.target.closest('.empty-new-scan')) {
      setState({ activeModal: 'settings', settingsFocus: 'scan' }, 'scan:new');
      return;
    }
    if (e.target.closest('#scan-refresh')) {
      refreshScans();
      return;
    }
    const row = e.target.closest('.list-row');
    if (row && row.dataset.id) {
      if (isDblClick(row.dataset.id)) {
        followScan(row.dataset.id, 'scans');
        return;
      }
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
  const color = scanStatusColorVar(status);
  const target = sc.target || '(no target)';
  const dur = scanElapsedText(sc, now);
  const sel = sc.id === s.selectedScanId ? ' selected' : '';
  const running = status === 'running';
  return (
    `<div class="list-row${sel}" data-id="${escapeHTML(sc.id || '')}">` +
      `<span style="color:var(${color})">${scanGlyph(status)}</span>` +
      `<span class="f-muted">${escapeHTML(sc.id || '')}</span>` +
      `<span style="color:var(${color})">${escapeHTML(status)}</span>` +
      `<span style="overflow:hidden;text-overflow:ellipsis">${escapeHTML(target)}</span>` +
      (sc.model ? `<span class="f-muted">${escapeHTML(sc.model)}</span>` : '') +
      `<span class="row-dur f-muted">${escapeHTML(dur)}</span>` +
      '<span class="row-actions">' +
        '<button class="btn" data-act="follow">Follow</button>' +
        (running ? '<button class="btn" data-act="stop">Stop</button>' : '') +
        (!running ? `<button class="btn btn-danger" data-act="delete">${sc.id === deleteArm.id ? 'Confirm delete?' : 'Delete'}</button>` : '') +
      '</span>' +
    '</div>'
  );
}

function listHTML(list, now, s) {
  if (list.length === 0) {
    if (s.connDown) return `<div class="empty-state">${DISCONNECTED_EMPTY}</div>`;
    if (s.scansFilter) return `<div class="empty-state">${FILTER_EMPTY}</div>`;
    return `<div class="empty-state">No scans yet — configure one to get started.<br>` +
      `<button class="btn btn-primary empty-new-scan" type="button">+ New Scan</button></div>`;
  }
  return list.map((sc) => rowHTML(sc, now, s)).join('');
}

function syncFilterInput(root, s) {
  applyFilterInput(root.querySelector('#scan-filter'), s.scansFilter || '');
}

export function mount(root) {
  ensureSkeleton(root);
}

/** Patch only the duration text of existing rows so row DOM is never
 * replaced while a scan runs (clicks survive the 1s ticks). Runs on every
 * render, changed or not. */
function updateDurations(listEl, list, now) {
  const byId = new Map(list.map((sc) => [sc.id, sc]));
  for (const row of listEl.querySelectorAll('.list-row')) {
    const sc = byId.get(row.dataset.id);
    if (!sc) continue;
    const el = row.querySelector('.row-dur');
    if (!el) continue;
    const text = scanElapsedText(sc, now) || '';
    if (el.textContent !== text) el.textContent = text;
  }
}

export function render(root) {
  if (root) lastRoot = root;
  const listEl = ensureSkeleton(root);
  if (!listEl || !root) return;
  const s = getState();

  syncFilterInput(root, s);

  const list = filteredScans(s);
  const now = Date.now();
  const sig =
    list.map((sc) =>
      `${sc.id}:${sc.status}:${sc.id === s.selectedScanId ? 1 : 0}`
    ).join('|') + `#${s.connDown ? 'down' : 'up'}#${s.scans.length}#${s.scansFilter}` +
    `#${deleteArm.id || ''}`; // arm/disarm must re-render (relabel the button)
  const changed = sig !== prevSig;
  prevSig = sig;
  if (changed) listEl.innerHTML = listHTML(list, now, s);
  updateDurations(listEl, list, now);
}

function disarmDelete() {
  deleteArm.id = null;
  if (deleteArm.timer) {
    clearTimeout(deleteArm.timer);
    deleteArm.timer = 0;
  }
}

/** Two-step delete confirm, mirroring the Settings shutdown arm: the first
 * call arms the row's Delete button (relabelled "Confirm delete?" via the
 * render signature) for 3s; a second call on the same row fires deleteScan
 * fire-and-forget (actions.js owns toasts/error surfacing). Wired to the row
 * Delete button and the `d` key. */
export function armOrDeleteScan(id) {
  if (!id) return;
  if (deleteArm.id === id) {
    disarmDelete();
    deleteScan(id);
    return;
  }
  clearTimeout(deleteArm.timer);
  deleteArm.id = id;
  deleteArm.timer = setTimeout(() => {
    disarmDelete();
    render(lastRoot); // detached root is harmless
  }, 3000);
  render(lastRoot);
}

/** Focus (and select) the filter input — wired to the `/` key by the app.js router. */
export function focusFilter() {
  focusFilterInput(lastRoot && lastRoot.querySelector('#scan-filter'));
}
