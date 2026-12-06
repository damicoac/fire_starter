// views/logs.js — Logs tab: filter pills, grouped/expanded toggle, incremental
// append-only rendering of renderLogEntry output, and pin-to-bottom autoscroll.

import { getState, setState } from '/js/state.js';
import { renderLogEntry } from '/js/format.js';

const FILTER_LABELS = [['', 'All'], ['tools', 'Tools'], ['chat', 'Chat'], ['errors', 'Errors']];

let refs = null;

// Incremental-render bookkeeping (module-level, one Logs tab at a time).
let prevSig = '';          // filter|collapse|count|first-ref signature of last full build
let renderedCount = 0;     // .log-line nodes already in the DOM (full-filter builds only)
let renderedFirst = null;  // allLogs[0] reference at last build — detects LOG_CAP trimming
let renderedFilter = null; // filter the current DOM was built under
let renderedCollapse = false;
let forceRebuild = false;  // set when a summary toggle must refresh the DOM

export function mount(root) {
  if (root.dataset.jsMounted === 'logs' && refs && refs.top.isConnected) return;
  root.dataset.jsMounted = 'logs';
  root.innerHTML = '';

  const top = document.createElement('div');
  top.className = 'tab-view';

  const header = document.createElement('div');
  header.className = 'pane-header';
  header.innerHTML =
    '<span class="title">Execution Log</span>' +
    '<span class="legend">— filter:</span>' +
    FILTER_LABELS.map(([f, label]) => `<button type="button" class="pill" data-filter="${f}">${label}</button>`).join('') +
    '<span class="legend">·</span>' +
    '<button type="button" class="pill" id="logs-collapse-toggle">expanded</button>' +
    '<span class="spacer"></span>' +
    '<span class="f-dim" id="logs-scroll-pct">100%</span>';

  const wrap = document.createElement('div');
  wrap.id = 'logs-scroll-wrap';
  const scroll = document.createElement('div');
  scroll.id = 'logs-scroll';
  const jump = document.createElement('button');
  jump.type = 'button';
  jump.className = 'jump-bottom';
  jump.hidden = true;
  jump.textContent = 'Jump to bottom';
  wrap.append(scroll, jump);
  top.append(header, wrap);
  root.appendChild(top);

  refs = {
    top,
    header,
    scroll,
    jump,
    pills: Array.from(header.querySelectorAll('.pill[data-filter]')),
    collapsePill: header.querySelector('#logs-collapse-toggle'),
    pct: header.querySelector('#logs-scroll-pct'),
  };

  header.addEventListener('click', (ev) => {
    const pill = ev.target.closest('.pill[data-filter]');
    if (pill) {
      setState({ logFilter: pill.dataset.filter }, 'key:f');
      return;
    }
    if (ev.target.closest('#logs-collapse-toggle')) {
      forceRebuild = true;
      // Indices in expandedSummaries shift as the LOG_CAP ring trims; resetting
      // on a collapse-mode change keeps overrides pointing at real entries.
      setState({ collapseSummaries: !getState().collapseSummaries, expandedSummaries: new Set() }, 'key:g');
    }
  });

  jump.addEventListener('click', () => {
    refs.scroll.scrollTop = refs.scroll.scrollHeight;
    setState({ logsPinnedBottom: true }, 'logs:jump');
  });

  // Delegated summary expand/collapse: toggle the entry's absolute index in
  // state.expandedSummaries, captured at render time via data-idx.
  wrap.addEventListener('click', (ev) => {
    const toggle = ev.target.closest('.log-summary-toggle');
    if (!toggle) return;
    const line = toggle.closest('.log-line');
    if (!line || !line.isConnected) return;
    const idx = Number(line.dataset.idx);
    const next = new Set(getState().expandedSummaries);
    if (next.has(idx)) next.delete(idx);
    else next.add(idx);
    forceRebuild = true;
    setState({ expandedSummaries: next }, 'logs:expand');
  });

  scroll.addEventListener('scroll', () => {
    const el = refs.scroll;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 4;
    if (getState().logsPinnedBottom !== atBottom) {
      setState({ logsPinnedBottom: atBottom }, 'logs:scroll');
    }
    updateScrollPct();
  });

  prevSig = '';
  renderedCount = 0;
  renderedFirst = null;
  renderedFilter = null;
  renderedCollapse = false;
  forceRebuild = false;
}

export function render(root) {
  if (!refs || !refs.top.isConnected) mount(root);
  const s = getState();
  for (const pill of refs.pills) {
    pill.classList.toggle('active', pill.dataset.filter === s.logFilter);
  }
  refs.collapsePill.textContent = s.collapseSummaries ? 'grouped' : 'expanded';
  refs.jump.hidden = s.logsPinnedBottom;
  updateScrollPct();
  updateBody(s);
}

function lineEl(entry, idx, collapse, expandedSet) {
  const div = document.createElement('div');
  div.className = 'log-line';
  div.dataset.idx = String(idx);
  div.innerHTML = renderLogEntry(entry, {
    collapseSummaries: collapse,
    expandedOverride: expandedSet.has(idx),
  });
  return div;
}

function updateBody(s) {
  const { allLogs, logFilter, collapseSummaries, expandedSummaries } = s;
  const sig = `${logFilter}\u0000${collapseSummaries}\u0000${allLogs.length}\u0000${allLogs.length ? allLogs[0] : ''}`;

  // Append-only fast path: unfiltered, same collapse mode, purely grown list
  // whose head reference is unchanged (no LOG_CAP trim happened) and whose
  // DOM holds exactly the previously rendered lines.
  const canAppend =
    !forceRebuild &&
    renderedFilter === '' &&
    logFilter === '' &&
    renderedCollapse === collapseSummaries &&
    allLogs.length > renderedCount &&
    renderedFirst === allLogs[0] &&
    refs.scroll.childElementCount === renderedCount;

  if (canAppend) {
    const frag = document.createDocumentFragment();
    for (let i = renderedCount; i < allLogs.length; i++) {
      frag.appendChild(lineEl(allLogs[i], i, collapseSummaries, expandedSummaries));
    }
    refs.scroll.appendChild(frag);
    renderedCount = allLogs.length;
    renderedFirst = allLogs[0];
  } else if (forceRebuild || sig !== prevSig || renderedFirst !== (allLogs[0] || null)) {
    refs.scroll.innerHTML = '';
    const matches = [];
    for (let i = 0; i < allLogs.length; i++) {
      if (logFilter && allLogs[i].category !== logFilter) continue;
      matches.push([allLogs[i], i]);
    }
    if (matches.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'No log entries for the current filter yet.';
      refs.scroll.appendChild(empty);
      renderedCount = 0;
      renderedFirst = null;
    } else {
      const frag = document.createDocumentFragment();
      for (const [entry, i] of matches) {
        frag.appendChild(lineEl(entry, i, collapseSummaries, expandedSummaries));
      }
      refs.scroll.appendChild(frag);
      renderedCount = logFilter === '' ? allLogs.length : matches.length;
      renderedFirst = allLogs[0] || null;
    }
    prevSig = sig;
    renderedFilter = logFilter;
    renderedCollapse = collapseSummaries;
  }
  forceRebuild = false;

  if (s.logsPinnedBottom) refs.scroll.scrollTop = refs.scroll.scrollHeight;
}

function updateScrollPct() {
  const el = refs.scroll;
  const max = el.scrollHeight - el.clientHeight;
  const pct = max <= 1 ? 100 : Math.min(100, Math.max(0, Math.round((el.scrollTop / max) * 100)));
  refs.pct.textContent = `${pct}%`;
}
