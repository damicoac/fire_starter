// views/findings.js — Findings tab: severity summary badges, status filter
// pills, sortable-receive table (pre-sorted by getAllFindings), detail pane.

import { getState, setState, getAllFindings, getSeverityCounts } from '/js/state.js';
import { escapeHTML, severityLabel, severityColorVar, statusColorVar } from '/js/format.js';

const STATUS_PILLS = [
  ['', 'all'],
  ['confirmed', 'confirmed'],
  ['candidate', 'candidate'],
  ['informational', 'informational'],
  ['disproven', 'disproven'],
];
const SEVERITY_SUMMARY_ORDER = ['critical', 'high', 'medium', 'low', 'informational'];

// TUI badgeTextForeground: these bright ANSI fills render #000 text.
const BRIGHT_FILLS = new Set(['--green', '--orange', '--yellow', '--yellow-bright', '--gray-light', '--cyan', '--chat-blue', '--pink']);

let refs = null;
let curRows = [];      // rows backing the current table render (click lookup)
let curSelected = null; // row object behind the current detail pane
let lastSelectedKey = ''; // scroll-into-view only when the selection moves

function badgeHTML(colorVar, label) {
  const dark = BRIGHT_FILLS.has(colorVar);
  return `<span class="badge${dark ? ' b-dark' : ''}" style="background:var(${colorVar})">${escapeHTML(label)}</span>`;
}
function severityBadgeHTML(sev) {
  return badgeHTML(severityColorVar(sev), severityLabel(sev));
}
function statusBadgeHTML(status) {
  const label = String(status || '').trim().toLowerCase();
  return badgeHTML(statusColorVar(label), label);
}

function rowKey(f) {
  return f.target + '\u0000' + f.finding;
}

function summaryHTML(kg) {
  const counts = getSeverityCounts(kg);
  const parts = [];
  let total = 0;
  for (const sev of SEVERITY_SUMMARY_ORDER) {
    const n = counts[sev] || 0;
    total += n;
    if (n > 0) parts.push(badgeHTML(severityColorVar(sev), `${sev} ${n}`));
  }
  if (total === 0) return '<span class="f-muted">No vulnerability records yet.</span>';
  return parts.join(' ');
}

export function mount(root) {
  if (root.dataset.jsMounted === 'findings' && refs && refs.top.isConnected) return;
  root.dataset.jsMounted = 'findings';
  root.innerHTML = '';

  const top = document.createElement('div');
  top.className = 'tab-view';

  const header = document.createElement('div');
  header.className = 'pane-header';
  header.innerHTML =
    '<span id="findings-summary"></span>' +
    '<span class="spacer"></span>' +
    '<span class="legend">status:</span>' +
    STATUS_PILLS.map(
      ([st, label]) => `<button type="button" class="pill" data-status="${st}">${label}</button>`,
    ).join('');

  const split = document.createElement('div');
  split.className = 'split-h';

  const left = document.createElement('div');
  left.className = 'pane pane-left w45';
  left.style.cssText = 'display:flex;flex-direction:column;overflow:hidden';

  const tableWrap = document.createElement('div');
  tableWrap.style.cssText = 'flex:1;overflow-y:auto;min-height:0';
  tableWrap.innerHTML =
    '<table class="data-table"><thead><tr>' +
    '<th>Severity</th><th>Status</th><th>Target</th><th>Finding</th>' +
    '</tr></thead><tbody id="findings-tbody"></tbody></table>' +
    '<div class="empty-state" id="findings-empty" hidden>No vulnerability records yet.</div>';

  const detail = document.createElement('div');
  detail.id = 'finding-detail';
  detail.className = 'pane pane-right detail-pane';

  left.appendChild(tableWrap);
  split.append(left, detail);
  top.append(header, split);
  root.appendChild(top);

  refs = {
    top,
    summary: header.querySelector('#findings-summary'),
    pills: Array.from(header.querySelectorAll('.pill[data-status]')),
    tbody: tableWrap.querySelector('#findings-tbody'),
    empty: tableWrap.querySelector('#findings-empty'),
    detail,
  };

  header.addEventListener('click', (ev) => {
    const pill = ev.target.closest('.pill[data-status]');
    if (pill) setState({ findingsStatusFilter: pill.dataset.status }, 'key:s');
  });

  // Double-click-to-view-target via two rapid clicks on the same row
  // (detected on this stable container: the tbody re-renders on selection,
  // so the browser never synthesizes a native dblclick here).
  let openKey = '';
  let openAt = 0;
  refs.tbody.addEventListener('click', (ev) => {
    const tr = ev.target.closest('tr.list-row[data-i]');
    if (!tr) return;
    const row = curRows[Number(tr.dataset.i)];
    if (!row) return;
    const key = rowKey(row);
    const now = Date.now();
    if (key === openKey && now - openAt < 400) {
      openKey = '';
      openAt = 0;
      setState({ selectedTargetKey: row.target, activeTab: 'targets' }, 'findings:view');
      return;
    }
    openKey = key;
    openAt = now;
    setState({ selectedFindingKey: key }, 'findings:select');
  });

  detail.addEventListener('click', (ev) => {
    if (!ev.target.closest('#finding-view-target')) return;
    if (curSelected) {
      setState({ selectedTargetKey: curSelected.target, activeTab: 'targets' }, 'findings:view');
    }
  });

  curRows = [];
  curSelected = null;
  lastSelectedKey = '';
}

export function render(root) {
  if (!refs || !refs.top.isConnected) mount(root);
  let s = getState();

  for (const pill of refs.pills) {
    pill.classList.toggle('active', pill.dataset.status === s.findingsStatusFilter);
  }
  refs.summary.innerHTML = summaryHTML(s.kg);

  const rows = (curRows = getAllFindings(s.kg, s.findingsStatusFilter));

  if (!s.selectedFindingKey && rows.length > 0) {
    setState({ selectedFindingKey: rowKey(rows[0]) }, 'findings:autoselect');
    s = getState();
  }
  const selKey = s.selectedFindingKey;
  curSelected = rows.find((f) => rowKey(f) === selKey) || null;

  const prevScroll = refs.tbody.parentElement.scrollTop;
  refs.empty.hidden = rows.length > 0;
  refs.tbody.innerHTML = rows
    .map((f, i) => {
      const sel = rowKey(f) === selKey ? ' selected' : '';
      return (
        `<tr class="list-row${sel}" data-i="${i}">` +
        `<td>${severityBadgeHTML(f.severity)}</td>` +
        `<td>${statusBadgeHTML(f.status)}</td>` +
        `<td>${escapeHTML(f.target)}</td>` +
        `<td class="finding-text">${escapeHTML(f.finding)}</td></tr>`
      );
    })
    .join('');
  refs.tbody.parentElement.scrollTop = prevScroll;

  if (curSelected && selKey !== lastSelectedKey) {
    const tr = refs.tbody.querySelector('tr.list-row.selected');
    if (tr) tr.scrollIntoView({ block: 'nearest' });
  }
  lastSelectedKey = selKey;

  if (!curSelected) {
    refs.detail.innerHTML = '';
  } else {
    refs.detail.innerHTML =
      `<div>${severityBadgeHTML(curSelected.severity)} ${statusBadgeHTML(curSelected.status)}</div>` +
      '<div style="margin-top:6px">' +
      '<span class="f-muted">Target: </span>' +
      `${escapeHTML(curSelected.target)} ` +
      '<button type="button" class="btn" id="finding-view-target">View target →</button></div>' +
      `<div class="finding-body">${escapeHTML(curSelected.finding)}</div>`;
  }
}
