// sitemap.js — dual-mode Sitemap tab: interactive SVG Network Map (graph)
// or the faithful tree explorer, sharing the same selection / collapse /
// filter state so toggling `v` preserves everything.

import { getState, setState, getSortedTargets, getTargetVulns, SITEMAP_FILTERS } from '/js/state.js';
import { escapeHTML, renderMarkdown, statusBand, statusBadgeHTML, severityBadgeHTML } from '/js/format.js';
import { filterMatches, joinSitePath, sortedChildren, countDescendants } from '/js/sitemap-shared.js';
import { mountNetworkMap } from '/js/netmap.js';

const NO_DATA_EMPTY = 'No site map data discovered yet.';
const NO_FILTER_MATCH = 'No nodes match the current filter.';

let netmap = null; // { update, fit, zoomBy, destroy }
let prevSig = '';
let graphFitted = false;
let prevTreeKg = null; // snapshot identity for the tree cheap-path signature
let prevHeaderSig = null; // rendered header signature (null = force rebuild)

// ── helpers (shared sitemap semantics; tree utils shared via
//    /js/sitemap-shared.js with the netmap engine) ──────────────────────────

/** status-tag CSS class for a node's HTTP status band (styles.css .st0–.st4). */
function statusClass(statusCode) {
  return 'st' + statusBand(statusCode);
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
    for (const [, child] of children) {
      if (filterMatches(filter, child.status_code || 0)) continue;
      walk(child, joinSitePath(fullPath, child.path), depth + 1);
    }
  };
  walk(root, '/', 0);
  return rows;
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
    prevSig = '';
  }
  root.dataset.smMounted = '1';
  prevHeaderSig = null; // fresh activation root → header must rebuild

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
    if (e.target.closest('.empty-new-scan')) {
      setState({ activeModal: 'settings', settingsFocus: 'scan' }, 'empty:new');
      return;
    }
    const btn = e.target.closest('[data-ctl]');
    if (!btn) return;
    switch (btn.dataset.ctl) {
      case 'view': toggleViewMode(); break;
      case 'scope': toggleScope(); break;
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

  root.addEventListener('change', (e) => {
    if (!e.target.matches('[data-ctl="target-select"]')) return;
    const targets = getSortedTargets(getState().kg);
    const i = Number(e.target.value);
    if (!Number.isInteger(i) || i < 0 || i >= targets.length) return;
    setState({
      sitemapTargetIdx: i,
      sitemapGraphScope: 'target',
      selectedNodePath: '/',
      selectedNodeHost: targets[i].value,
    }, 'sitemap:target-select');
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
    destroyNetmap();
    body.className = '';
    body.innerHTML = `<div class="empty-state">${NO_DATA_EMPTY}<br>` +
      `<button class="btn btn-primary empty-new-scan" type="button">+ New Scan</button></div>`;
    renderDetail(body);
    return;
  }

  if (s.sitemapViewMode === 'graph') {
    renderGraph(body, s, targets, target, idx);
  } else {
    renderTree(body, s, target);
  }
  renderDetail(body);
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
  const sig = [s.sitemapViewMode, s.sitemapFilter, s.sitemapGraphLayout, s.sitemapGraphScope,
               idx, targets.length, targets.map((t) => t.score).join(',')].join('|');
  if (header.dataset.built && sig === prevHeaderSig) return;
  prevHeaderSig = sig;
  header.dataset.built = '1';

  const filterLabels = { all: 'All', no3xx: 'No 3xx', no4xx: 'No 4xx+' };
  const filterPill = (f) =>
    `<button class="pill ${s.sitemapFilter === f ? 'active' : ''}" data-ctl="filter" data-filter="${f}">${filterLabels[f]}</button>`;
  const layoutPill = (l, label) =>
    `<button class="pill ${s.sitemapGraphLayout === l ? 'active' : ''}" data-ctl="layout" data-layout="${l}">${label}</button>`;

  const targetSelect =
    '<select class="pill-select" data-ctl="target-select" aria-label="Target">' +
    (targets.length === 0
      ? '<option value="-1">No targets</option>'
      : targets.map((t, i) =>
          `<option value="${i}"${i === idx ? ' selected' : ''}>${escapeHTML(t.value)} (score ${Number(t.score) || 0})</option>`).join('')) +
    '</select>';

  header.innerHTML =
    '<span class="title">🌐 Sitemap</span>' +
    `<button class="pill ${s.sitemapViewMode === 'graph' ? 'active' : ''}" data-ctl="view" title="v">Graph</button>` +
    `<button class="pill ${s.sitemapViewMode === 'tree' ? 'active' : ''}" data-ctl="view" title="v">Tree</button>` +
    targetSelect +
    `<span class="legend">filter:</span>` +
    SITEMAP_FILTERS.map(filterPill).join('') +
    (s.sitemapViewMode === 'graph'
      ? `<span class="legend">·</span>` +
        `<button class="pill ${s.sitemapGraphScope === 'target' ? 'active' : ''}" data-ctl="scope" title="a">Target scope</button>` +
        `<button class="pill ${s.sitemapGraphScope === 'all' ? 'active' : ''}" data-ctl="scope" title="a">All scope</button>` +
        `<span class="legend">layout:</span>` +
        layoutPill('tree', 'Tree') + layoutPill('radial', 'Radial')
      : '');
}

// ── graph mode ────────────────────────────────────────────────────────────

function renderGraph(body, s, targets, target, idx) {
  let wrap = body.querySelector('.netmap-wrap');
  let detail = body.querySelector('.detail-pane');
  if (!wrap) {
    destroyNetmap();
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
    kg: s.kg || null,
    fitRequested: !graphFitted,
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
        if (name === 'zoom') {
          if (value === 'fit') fitGraph();
          else if (netmap) netmap.zoomBy(value === 'in' ? 1.25 : 0.8);
        }
      },
    });
  }
  netmap.update(model);
  graphFitted = true;
}

function destroyNetmap() {
  if (netmap) {
    netmap.destroy();
    netmap = null;
  }
  graphFitted = false;
}

// ── tree mode ─────────────────────────────────────────────────────────────

function renderTree(body, s, target) {
  const sm = siteMapOf(target);
  if (!sm) return;
  let pane = body.querySelector('#sitemap-tree');
  let detail = body.querySelector('.detail-pane');
  if (!pane || !pane.classList.contains('w60')) {
    destroyNetmap();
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
    // Dimmed parent prefix + final segment; dir/f-bold (folder emphasis)
    // move onto the path span. The full path lives in the row title.
    const slashIdx = row.fullPath.lastIndexOf('/');
    const parent = row.fullPath.slice(0, slashIdx + 1);
    const seg = row.fullPath.slice(slashIdx + 1);
    const pathCls = row.expandable ? 'dir' + (row.expanded ? ' f-bold' : '') : '';
    const method = row.node.method ? ` <span class="method-tag">[${escapeHTML(row.node.method)}]</span>` : '';
    const status = row.node.status_code > 0 ? ` <span class="status-tag ${statusClass(row.node.status_code)}">[${row.node.status_code}]</span>` : '';
    const params = row.node.parameters && row.node.parameters.length > 0
      ? ` <span class="param-tag">?${escapeHTML(row.node.parameters.join(','))}</span>` : '';
    const collapsedBadge = row.expandable && !row.expanded
      ? ` <span class="counter-pill" style="--badge-bg:var(--fg-muted)">+${countDescendants(row.node, s.sitemapFilter)}</span>` : '';
    return `<div class="tree-row${row.fullPath === s.selectedNodePath ? ' selected' : ''}" data-path="${escapeHTML(row.fullPath)}" title="${escapeHTML(row.fullPath)}">` +
      indent + `<span class="caret">${marker}</span>` +
      `<span class="tree-path${pathCls ? ' ' + pathCls : ''}"><span class="tree-parent">${escapeHTML(parent)}</span>${escapeHTML(seg)}</span>` + method + status + params + collapsedBadge +
      `</div>`;
  }).join('');

  // scroll selected into view
  const sel = pane.querySelector('.tree-row.selected');
  if (sel) sel.scrollIntoView({ block: 'nearest' });
}

function cssEscape(s) {
  return (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/"/g, '\\"');
}

// ── node detail inspector (shared by graph & tree) ────────────────────────

function renderDetail(body) {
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
    if (!Number.isNaN(d.getTime())) discovered = d.toISOString().slice(0, 16).replace('T', ' ');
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
          ? `<li class="vuln-line"><span class="badge b-gray">candidate</span> ${renderMarkdown(v.summary)}</li>`
          : `<li class="vuln-line">${statusBadgeHTML(v.Status)} ${severityBadgeHTML(v.Severity)} ${renderMarkdown(v.Finding)}</li>`).join('')}</ul>`);
}
