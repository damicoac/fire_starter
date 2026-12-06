// sitemap.js — dual-mode Sitemap tab: interactive SVG Network Map (graph)
// or the faithful TUI tree explorer, sharing the same selection / collapse /
// filter state so toggling `v` preserves everything.

import { getState, setState, getSortedTargets, getTargetVulns, SITEMAP_FILTERS } from '/js/state.js';
import { escapeHTML } from '/js/format.js';
import { mountNetworkMap } from '/js/netmap.js';

const NO_DATA_EMPTY = 'No site map data discovered yet.';
const NO_FILTER_MATCH = 'No nodes match the current filter.';

let netmap = null; // { update, fit, zoomBy, destroy }
let prevSig = '';
let prevGraphSig = '';
let prevTreeKg = null; // snapshot identity for the tree cheap-path signature

// ── helpers (ports of src/tui/sitemap.go) ─────────────────────────────────

function joinSitePath(parent, segment) {
  return parent === '/' ? '/' + segment : parent + '/' + segment;
}

/** true when the filter hides a node with this status (structural 0 never). */
function filterMatches(filter, statusCode) {
  switch (filter) {
    case 'no3xx': return statusCode >= 300 && statusCode < 400;
    case 'no4xx': return statusCode >= 400;
    default: return false;
  }
}

function statusClass(statusCode) {
  if (statusCode >= 200 && statusCode < 300) return 'st2';
  if (statusCode >= 300 && statusCode < 400) return 'st3';
  if (statusCode >= 400) return 'st4';
  return 'st0';
}

function siteMapOf(target) {
  if (!target || !target.site_map || !target.site_map.root) return null;
  return target.site_map;
}

/** DFS flatten of the active target's sitemap under filter + collapse set. */
function flattenRows(root, collapsedSet, filter) {
  const rows = [];
  const walk = (node, fullPath, depth) => {
    const children = sortedChildren(node);
    const expandable = children.length > 0;
    const expanded = expandable && !collapsedSet.has(fullPath);
    rows.push({ fullPath, node, depth, expandable, expanded });
    if (!expanded) return;
    for (const child of children) {
      if (filterMatches(filter, child.status_code || 0)) continue;
      walk(child, joinSitePath(fullPath, child.path), depth + 1);
    }
  };
  walk(root, '/', 0);
  return rows;
}

function sortedChildren(node) {
  if (!node.children) return [];
  return Object.values(node.children).sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** Locate a node by absolute path (e.g. "/api/users"). */
function findNodeByPath(root, path) {
  if (path === '/') return root;
  let cur = root;
  for (const seg of path.split('/').filter(Boolean)) {
    if (!cur.children || !cur.children[seg]) return null;
    cur = cur.children[seg];
  }
  return cur;
}

function collapseSetOf(state, host) {
  let set = state.collapsedNodes.get(host);
  if (!set) {
    set = new Set();
    state.collapsedNodes.set(host, set);
  }
  return set;
}

function activeTarget() {
  const s = getState();
  const targets = getSortedTargets(s.kg);
  if (targets.length === 0) return { targets, target: null, idx: 0 };
  const idx = Math.min(Math.max(s.sitemapTargetIdx, 0), targets.length - 1);
  return { targets, target: targets[idx], idx };
}

// ── exported actions (wired by app.js key router) ─────────────────────────

export function cycleTarget() {
  const s = getState();
  const targets = getSortedTargets(s.kg);
  if (targets.length === 0) return;
  const next = (s.sitemapTargetIdx + 1) % targets.length;
  setState({
    sitemapTargetIdx: next,
    sitemapGraphScope: 'target',
    selectedNodePath: '/',
    selectedNodeHost: targets[next].value,
  }, 'key:t');
}

export function cycleFilter() {
  const cur = getState().sitemapFilter;
  const next = SITEMAP_FILTERS[(SITEMAP_FILTERS.indexOf(cur) + 1) % SITEMAP_FILTERS.length];
  setState({ sitemapFilter: next }, 'key:x');
}

export function toggleViewMode() {
  const mode = getState().sitemapViewMode === 'graph' ? 'tree' : 'graph';
  setState({ sitemapViewMode: mode }, 'key:v');
}

export function toggleScope() {
  const scope = getState().sitemapGraphScope === 'target' ? 'all' : 'target';
  setState({ sitemapGraphScope: scope }, 'key:a');
}

export function fitGraph() {
  if (netmap) netmap.fit();
}

export function moveCursor(delta) {
  const s = getState();
  const { target } = activeTarget();
  const sm = target && siteMapOf(target);
  if (!sm || s.sitemapViewMode !== 'tree') return;
  const rows = flattenRows(sm.root, collapseSetOf(s, target.value), s.sitemapFilter);
  if (rows.length === 0) return;
  let idx = rows.findIndex((r) => r.fullPath === s.selectedNodePath);
  if (idx === -1) idx = 0;
  idx = Math.min(Math.max(idx + delta, 0), rows.length - 1);
  setState({ selectedNodePath: rows[idx].fullPath, selectedNodeHost: target.value }, 'key:move');
}

export function toggleExpand() {
  const s = getState();
  const { target } = activeTarget();
  const sm = target && siteMapOf(target);
  if (!sm || s.sitemapViewMode !== 'tree') return;
  const rows = flattenRows(sm.root, collapseSetOf(s, target.value), s.sitemapFilter);
  const row = rows.find((r) => r.fullPath === s.selectedNodePath);
  if (!row || !row.expandable) return;
  const set = collapseSetOf(s, target.value);
  if (set.has(row.fullPath)) set.delete(row.fullPath);
  else set.add(row.fullPath);
  setState({ collapsedNodes: new Map(s.collapsedNodes) }, 'key:space');
}

/** Collapse the selected node when it is an expanded branch; otherwise jump
 * the cursor to the nearest ancestor row (port of collapseOrParent). */
export function collapseOrParent() {
  const s = getState();
  const { target } = activeTarget();
  const sm = target && siteMapOf(target);
  if (!sm || s.sitemapViewMode !== 'tree') return;
  const set = collapseSetOf(s, target.value);
  const rows = flattenRows(sm.root, set, s.sitemapFilter);
  const row = rows.find((r) => r.fullPath === s.selectedNodePath);
  if (row && row.expandable && row.expanded) {
    set.add(row.fullPath);
    setState({ collapsedNodes: new Map(s.collapsedNodes) }, 'key:h');
    return;
  }
  // nearest ancestor: longest strict prefix present in the rows
  const parts = s.selectedNodePath.split('/').filter(Boolean);
  for (let i = parts.length - 1; i > 0; i--) {
    const anc = '/' + parts.slice(0, i).join('/');
    if (rows.some((r) => r.fullPath === anc)) {
      setState({ selectedNodePath: anc }, 'key:h');
      return;
    }
  }
  if (s.selectedNodePath !== '/') setState({ selectedNodePath: '/' }, 'key:h');
}

// ── mount / render ────────────────────────────────────────────────────────

export function mount(root) {
  if (root.dataset.smMounted === '1' && root.isConnected) return;
  // Fresh activation root (tab revisit): the previous netmap instance is
  // bound to a detached root — destroy it so a fresh one gets mounted.
  if (netmap) {
    netmap.destroy();
    netmap = null;
    prevGraphSig = '';
    prevSig = '';
  }
  root.dataset.smMounted = '1';

  // Header controls + tree pointer interactions (click-select, caret toggle).
  root.addEventListener('click', (e) => {
    const caret = e.target.closest('.tree-row .caret');
    if (caret) {
      const row = caret.closest('.tree-row');
      if (row && row.dataset.path) {
        const host = activeTarget().target ? activeTarget().target.value : getState().selectedNodeHost;
        setState({ selectedNodePath: row.dataset.path, selectedNodeHost: host }, 'tree:caret');
        toggleExpand();
      }
      return;
    }
    const trow = e.target.closest('.tree-row');
    if (trow && trow.dataset.path) {
      setState({ selectedNodePath: trow.dataset.path }, 'tree:select');
      return;
    }
    const btn = e.target.closest('[data-ctl]');
    if (!btn) return;
    switch (btn.dataset.ctl) {
      case 'view': toggleViewMode(); break;
      case 'scope': toggleScope(); break;
      case 'target': cycleTarget(); break;
      case 'filter': {
        const f = btn.dataset.filter;
        if (f) setState({ sitemapFilter: f }, 'click');
        break;
      }
      case 'layout': {
        if (btn.dataset.layout) setState({ sitemapGraphLayout: btn.dataset.layout }, 'click');
        break;
      }
    }
  });

  root.addEventListener('dblclick', (e) => {
    const row = e.target.closest('.tree-row');
    if (!row) return;
    e.preventDefault();
    setState({ selectedNodePath: row.dataset.path }, 'dblclick');
    toggleExpand();
  });
}

export function render(root) {
  const s = getState();
  const { targets, target, idx } = activeTarget();

  renderHeader(root, s, targets, target, idx);

  const body = root.querySelector('#sitemap-body');
  if (!body) return;

  if (!target || !siteMapOf(target)) {
    destroyNetmap(body);
    body.className = '';
    body.innerHTML = `<div class="empty-state">${NO_DATA_EMPTY}</div>`;
    renderDetail(body, null);
    return;
  }

  if (s.sitemapViewMode === 'graph') {
    renderGraph(body, s, targets, target, idx);
  } else {
    renderTree(body, s, target);
  }
  renderDetail(body, s);
}

function renderHeader(root, s, targets, target, idx) {
  let header = root.querySelector('.pane-header');
  if (!header) {
    header = document.createElement('div');
    header.className = 'pane-header';
    root.appendChild(header);
    const body = document.createElement('div');
    body.id = 'sitemap-body';
    body.className = 'split-h';
    body.style.flex = '1';
    body.style.minHeight = '0';
    root.appendChild(body);
  }
  const title = !target
    ? '🌐 Sitemap'
    : (s.sitemapGraphScope === 'all' && s.sitemapViewMode === 'graph' && targets.length > 1)
      ? `🌐 Sitemap — All Targets (${targets.length})`
      : `🌐 Sitemap — target ${idx + 1}/${targets.length}: ${target.value} (score ${target.score})`;

  const filterLabels = { all: 'All', no3xx: 'No 3xx', no4xx: 'No 4xx+' };
  const filterPill = (f) =>
    `<button class="pill ${s.sitemapFilter === f ? 'active' : ''}" data-ctl="filter" data-filter="${f}">${filterLabels[f]}</button>`;
  const layoutPill = (l, label) =>
    `<button class="pill ${s.sitemapGraphLayout === l ? 'active' : ''}" data-ctl="layout" data-layout="${l}">${label}</button>`;

  header.innerHTML =
    `<span class="title">${escapeHTML(title)}</span>` +
    `<span class="legend">·</span>` +
    `<button class="pill ${s.sitemapViewMode === 'graph' ? 'active' : ''}" data-ctl="view" title="v">Graph</button>` +
    `<button class="pill ${s.sitemapViewMode === 'tree' ? 'active' : ''}" data-ctl="view" title="v">Tree</button>` +
    `<button class="pill" data-ctl="target" title="t">Target ›</button>` +
    `<span class="legend">filter:</span>` +
    SITEMAP_FILTERS.map(filterPill).join('') +
    (s.sitemapViewMode === 'graph'
      ? `<span class="legend">·</span>` +
        `<button class="pill ${s.sitemapGraphScope === 'target' ? 'active' : ''}" data-ctl="scope" title="a">Target scope</button>` +
        `<button class="pill ${s.sitemapGraphScope === 'all' ? 'active' : ''}" data-ctl="scope" title="a">All scope</button>` +
        `<span class="legend">layout:</span>` +
        layoutPill('tree', 'Tree') + layoutPill('radial', 'Radial') + layoutPill('force', 'Force')
      : '');
}

// ── graph mode ────────────────────────────────────────────────────────────

function renderGraph(body, s, targets, target, idx) {
  let wrap = body.querySelector('.netmap-wrap');
  let detail = body.querySelector('.detail-pane');
  if (!wrap) {
    destroyNetmap(body);
    body.className = 'split-h';
    body.innerHTML = '';
    wrap = document.createElement('div');
    wrap.className = 'netmap-wrap pane-left';
    wrap.style.flex = '0 0 65%';
    detail = document.createElement('div');
    detail.className = 'detail-pane';
    body.appendChild(wrap);
    body.appendChild(detail);
  }

  const sorted = targets;
  const model = {
    targets: sorted,
    scope: s.sitemapGraphScope,
    targetIdx: idx,
    filter: s.sitemapFilter,
    collapsed: collapseSetOf(s, target.value),
    selectedHost: s.selectedNodeHost,
    selectedPath: s.selectedNodePath,
    layout: s.sitemapGraphLayout,
    vulnRecords: s.kg && Array.isArray(s.kg.vulnerability_records) ? s.kg.vulnerability_records : [],
    fitRequested: prevGraphSig === '',
  };

  if (!netmap) {
    netmap = mountNetworkMap(wrap, {
      onSelect: (host, path) => setState({ selectedNodeHost: host, selectedNodePath: path }, 'map'),
      onToggleCollapse: (host, path) => {
        const set = collapseSetOf(getState(), host);
        if (set.has(path)) set.delete(path);
        else set.add(path);
        setState({ collapsedNodes: new Map(getState().collapsedNodes) }, 'map');
      },
      onControl: (name, value) => {
        if (name === 'layout') setState({ sitemapGraphLayout: value }, 'mapctl');
        else if (name === 'scope') setState({ sitemapGraphScope: value }, 'mapctl');
        else if (name === 'fit') fitGraph();
        else if (name === 'zoom' && netmap) netmap.zoomBy(value === 'in' ? 1.25 : 0.8);
      },
    });
  }
  const sig = JSON.stringify([
    s.kg && s.kg.v, s.sitemapGraphScope, idx, s.sitemapFilter, s.sitemapGraphLayout,
    [...model.collapsed].sort(), s.selectedNodeHost, s.selectedNodePath,
  ]);
  if (sig !== prevGraphSig) {
    netmap.update(model);
    prevGraphSig = sig;
  } else {
    netmap.update(model); // cheap: selection-only changes re-highlight
  }
}

function destroyNetmap(body) {
  if (netmap) {
    netmap.destroy();
    netmap = null;
  }
  prevGraphSig = '';
}

// ── tree mode ─────────────────────────────────────────────────────────────

function renderTree(body, s, target) {
  const sm = siteMapOf(target);
  if (!sm) return;
  let pane = body.querySelector('#sitemap-tree');
  let detail = body.querySelector('.detail-pane');
  if (!pane || !pane.classList.contains('w60')) {
    destroyNetmap(body);
    body.className = 'split-h';
    body.innerHTML = '';
    pane = document.createElement('div');
    pane.id = 'sitemap-tree';
    pane.className = 'pane pane-left w60';
    detail = document.createElement('div');
    detail.className = 'detail-pane';
    body.appendChild(pane);
    body.appendChild(detail);
  }

  const rows = flattenRows(sm.root, collapseSetOf(s, target.value), s.sitemapFilter);
  if (rows.length === 0) {
    pane.innerHTML = `<div class="empty-state">${NO_FILTER_MATCH}</div>`;
    return;
  }

  // Snapshot identity term: the backend mutates node fields in place, so a
  // new kg object with the same row count must still force a rebuild.
  const sig = (s.kg === prevTreeKg ? 'same' : 'new') + '|' + s.sitemapFilter + '|' + target.value + '|' + [...collapseSetOf(s, target.value)].sort().join(',') + '|' + rows.length + '|' + s.selectedNodePath;
  prevTreeKg = s.kg;
  if (sig === prevSig && pane.querySelector('.tree-row')) {
    // cheap path: just move the selection highlight
    pane.querySelectorAll('.tree-row.selected').forEach((el) => el.classList.remove('selected'));
    const sel = pane.querySelector(`.tree-row[data-path="${cssEscape(s.selectedNodePath)}"]`);
    if (sel) sel.classList.add('selected');
    return;
  }
  prevSig = sig;

  pane.innerHTML = rows.map((row) => {
    const marker = row.expandable ? (row.expanded ? '▾' : '▸') : ' ';
    const indent = `<span class="tree-indent" style="width:${row.depth * 2}ch"></span>`;
    const pathCls = row.expandable ? 'dir' + (row.expanded ? ' f-bold' : '') : '';
    const method = row.node.method ? ` <span class="method-tag">[${escapeHTML(row.node.method)}]</span>` : '';
    const status = row.node.status_code > 0 ? ` <span class="status-tag ${statusClass(row.node.status_code)}">[${row.node.status_code}]</span>` : '';
    const params = row.node.parameters && row.node.parameters.length > 0
      ? ` <span class="param-tag">?${escapeHTML(row.node.parameters.join(','))}</span>` : '';
    const collapsedBadge = row.expandable && !row.expanded
      ? ` <span class="counter-pill" style="background:var(--tab-inactive-bg);color:var(--fg-dim)">+${countVisible(row, s.sitemapFilter)}</span>` : '';
    return `<div class="tree-row${row.fullPath === s.selectedNodePath ? ' selected' : ''}" data-path="${escapeHTML(row.fullPath)}">` +
      indent + `<span class="caret">${marker}</span> ` +
      `<span class="${pathCls}">${escapeHTML(row.fullPath)}</span>` + method + status + params + collapsedBadge +
      `</div>`;
  }).join('');

  // scroll selected into view
  const sel = pane.querySelector('.tree-row.selected');
  if (sel) sel.scrollIntoView({ block: 'nearest' });
}

function countVisible(row, filter) {
  let n = 0;
  const walk = (node) => {
    for (const child of sortedChildren(node)) {
      if (filterMatches(filter, child.status_code || 0)) continue;
      n++;
      walk(child);
    }
  };
  walk(row.node);
  return n;
}

function cssEscape(s) {
  return (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/"/g, '\\"');
}

// ── node detail inspector (shared by graph & tree) ────────────────────────

function renderDetail(body, s) {
  const detail = body.querySelector('.detail-pane');
  if (!detail) return;
  const st = getState();
  const { target } = activeTarget();

  const host = st.selectedNodeHost || (target ? target.value : '');
  const path = st.selectedNodePath || '/';
  if (!target) {
    detail.innerHTML = `<div class="empty-state">${NO_DATA_EMPTY}</div>`;
    return;
  }

  // In all-targets scope the selected node may belong to a target other than
  // the active one: resolve the node against the HOST's own sitemap.
  const hostTarget = getSortedTargets(st.kg).find((t) => t.value === host) || target;
  const sm = siteMapOf(hostTarget);
  const node = (sm ? findNodeByPath(sm.root, path) : null) || (sm ? sm.root : null);
  if (!node) {
    detail.innerHTML = `<div class="empty-state">${NO_DATA_EMPTY}</div>`;
    return;
  }

  const vulns = getTargetVulns(st.kg, host);
  const method = node.method || '—';
  const status = node.status_code > 0 ? String(node.status_code) : '0';
  const contentType = node.content_type || '—';
  let discovered = 'unknown';
  if (node.discovered) {
    const d = new Date(node.discovered);
    if (!Number.isNaN(d.getTime())) discovered = d.toISOString().replace('T', ' ').replace('Z', 'Z');
  }
  const params = node.parameters || [];

  detail.innerHTML =
    `<h3 class="f-cyan" style="word-break:break-all">${escapeHTML(path)}</h3>` +
    `<div><span class="f-muted">Host: </span><span class="f-bold">${escapeHTML(host)}</span></div>` +
    `<div><span class="f-muted">Method: </span><span class="method-tag">${method === '—' ? '—' : '[' + escapeHTML(method) + ']'}</span></div>` +
    `<div><span class="f-muted">Status: </span><span class="status-tag ${statusClass(node.status_code || 0)}">${escapeHTML(status)}</span></div>` +
    `<div><span class="f-muted">Content-Type: </span>${escapeHTML(contentType)}</div>` +
    `<div><span class="f-muted">Parameters: </span>${params.length ? escapeHTML(params.join(', ')) : '—'}</div>` +
    `<div><span class="f-muted">Discovered: </span>${escapeHTML(discovered)}</div>` +
    `<section><h4 class="sec-vulns">Findings on this host (${vulns.length})</h4>` +
    (vulns.length === 0
      ? `<div class="f-muted">None</div>`
      : `<ul>${vulns.map((v) => v.candidate
          ? `<li class="vuln-line"><span class="badge b-gray b-dark">candidate</span> ${escapeHTML(v.summary)}</li>`
          : `<li class="vuln-line"><span class="badge ${statusBadgeClass(v.Status)}">${escapeHTML(statusLabel(v.Status))}</span> <span class="badge ${sevBadgeClass(v.Severity)}">${escapeHTML(sevLabel(v.Severity))}</span> ${escapeHTML(v.Finding)}</li>`).join('')}</ul>`);
}

function statusLabel(s) { return String(s || '').trim().toLowerCase() || '?'; }
function sevLabel(s) { return String(s || '').trim().toLowerCase() || '?'; }
function statusBadgeClass(s) {
  switch (statusLabel(s)) {
    case 'confirmed': return 'b-green b-dark';
    case 'candidate': return 'b-ybright b-dark';
    case 'informational': return 'b-gray b-dark';
    default: return 'b-gray b-dark';
  }
}
function sevBadgeClass(s) {
  switch (sevLabel(s)) {
    case 'critical': return 'b-red';
    case 'high': return 'b-odeep';
    case 'medium': return 'b-ybright b-dark';
    case 'low': return 'b-green b-dark';
    case 'informational': return 'b-gray b-dark';
    default: return 'b-gray b-dark';
  }
}
