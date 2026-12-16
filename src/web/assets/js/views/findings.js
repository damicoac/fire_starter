// views/findings.js — Findings tab: severity summary badges, status filter
// pills, sortable-receive table (pre-sorted by getAllFindings), detail pane.

import { getState, setState, getAllFindings, getSeverityCounts, FINDINGS_STATUS_CYCLE } from '/js/state.js';
import { escapeHTML, renderMarkdown, severitySummaryBadgesHTML, severityBadgeHTML, statusBadgeHTML } from '/js/format.js';
import { createDblClickTracker } from '/js/dom.js';

const STATUS_PILLS = FINDINGS_STATUS_CYCLE.map((st) => [st, st || 'all']);

let refs = null;
let curRows = [];      // rows backing the current table render (click lookup)
let curSelected = null; // row object behind the current detail pane
let lastSelectedKey = ''; // scroll-into-view only when the selection moves

export function findingRowKey(f) {
  return f.target + '\u0000' + f.finding;
}

function summaryHTML(kg) {
  return severitySummaryBadgesHTML(getSeverityCounts(kg), {
    lowercase: true,
    emptyHTML: '<span class="f-muted">No vulnerability records yet.</span>',
  });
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
    '<table class="data-table findings-table">' +
    '<colgroup><col style="width:96px"><col style="width:108px"><col style="width:26%"><col></colgroup>' +
    '<thead><tr><th>Severity</th><th>Status</th><th>Target</th><th>Finding</th></tr></thead>' +
    '<tbody id="findings-tbody"></tbody></table>' +
    '<div class="empty-state" id="findings-empty" hidden>No vulnerability records yet.<br>' +
    '<button class="btn btn-primary empty-new-scan" type="button">+ New Scan</button></div>';

  const detail = document.createElement('div');
  detail.id = 'finding-detail';
  detail.className = 'pane pane-right detail-pane';

  left.appendChild(tableWrap);
  split.append(left, detail);
  top.append(header, split);
  root.appendChild(top);

  refs = {
    top,
    left,
    summary: header.querySelector('#findings-summary'),
    pills: Array.from(header.querySelectorAll('.pill[data-status]')),
    tbody: tableWrap.querySelector('#findings-tbody'),
    empty: tableWrap.querySelector('#findings-empty'),
    detail,
  };

  tableWrap.addEventListener('click', (ev) => {
    if (ev.target.closest('.empty-new-scan')) {
      setState({ activeModal: 'settings', settingsFocus: 'scan' }, 'empty:new');
    }
  });

  header.addEventListener('click', (ev) => {
    const pill = ev.target.closest('.pill[data-status]');
    if (pill) setState({ findingsStatusFilter: pill.dataset.status }, 'key:s');
  });

  const isDblClick = createDblClickTracker();
  refs.tbody.addEventListener('click', (ev) => {
    const tr = ev.target.closest('tr.list-row[data-i]');
    if (!tr) return;
    const row = curRows[Number(tr.dataset.i)];
    if (!row) return;
    const key = findingRowKey(row);
    if (isDblClick(key)) {
      setState({ selectedTargetKey: row.target, activeTab: 'targets' }, 'findings:view');
      return;
    }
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

  const selKey = s.selectedFindingKey;
  curSelected = rows.find((f) => findingRowKey(f) === selKey) || null;

  const prevScroll = refs.tbody.parentElement.scrollTop;
  refs.empty.hidden = rows.length > 0;
  refs.tbody.innerHTML = rows
    .map((f, i) => {
      const sel = findingRowKey(f) === selKey ? ' selected' : '';
      return (
        `<tr class="list-row${sel}" data-i="${i}">` +
        `<td>${severityBadgeHTML(f.severity)}</td>` +
        `<td>${statusBadgeHTML(f.status)}</td>` +
        `<td>${escapeHTML(f.target)}</td>` +
        `<td><span class="row-summary">${escapeHTML(f.finding)}</span></td></tr>`
      );
    })
    .join('');
  refs.tbody.parentElement.scrollTop = prevScroll;

  if (curSelected && selKey !== lastSelectedKey) {
    const tr = refs.tbody.querySelector('tr.list-row.selected');
    if (tr) tr.scrollIntoView({ block: 'nearest' });
  }
  lastSelectedKey = selKey;

  refs.detail.hidden = !curSelected;
  refs.left.classList.toggle('w45', !!curSelected);
  refs.detail.innerHTML = '';
  if (curSelected) {
    const f = curSelected;
    const dt = f.dateTime ? new Date(f.dateTime) : null;
    const seen = dt && !isNaN(dt) && dt.getUTCFullYear() > 1900 ? dt.toLocaleString() : '';
    const metaRow = (label, value) =>
      `<div class="meta-row"><span class="meta-label">${label}</span><span class="meta-value">${value}</span></div>`;

    let meta = metaRow('Target', `${escapeHTML(f.target)} ` +
      '<button type="button" class="btn" id="finding-view-target">View target →</button>');
    if (f.vulnId)        meta += metaRow('Vuln ID', escapeHTML(f.vulnId));
    if (seen)            meta += metaRow('First seen', escapeHTML(seen));
    if (f.exploitable)   meta += metaRow('Exploitable', escapeHTML(f.exploitable));
    if (f.cvssVector || f.cvssScore)
      meta += metaRow('CVSS', escapeHTML(f.cvssVector ? (f.cvssScore ? `${f.cvssVector} (${f.cvssScore})` : f.cvssVector) : String(f.cvssScore)));
    if (f.attackTechnique) meta += metaRow('ATT&CK', escapeHTML(f.attackTechnique));
    if (f.testCode)      meta += metaRow('Test', escapeHTML(f.testCode));

    let poc = '';
    if (f.pocResponse || f.pocStatus) {
      const status = f.pocStatus ? `<span class="poc-status">HTTP ${f.pocStatus}</span>` : '';
      poc = '<div class="detail-section-label">PoC evidence</div>' +
        `<div>${status}</div><pre class="poc-response">${escapeHTML(f.pocResponse || '')}</pre>`;
    }

    refs.detail.innerHTML =
      `<div class="detail-badges">${severityBadgeHTML(f.severity)} ${statusBadgeHTML(f.status)}</div>` +
      meta +
      '<div class="detail-section-label">Finding</div>' +
      `<div class="finding-body md">${renderMarkdown(f.finding)}</div>` +
      poc;
  }
}
