// netmap.js — interactive SVG Network Map engine (plan §5).
// Zero dependencies. Exposes exactly one export:
//   mountNetworkMap(containerEl, callbacks) → { update(model), fit(), zoomBy(factor), destroy() }
//
// callbacks: { onSelect(host, path), onToggleCollapse(host, path), onControl(name, value) }
// model: { targets: KGTargetDTO[] (sorted), scope: 'target'|'all', targetIdx: int,
//          filter: 'all'|'no3xx'|'no4xx', collapsed: Set<string> (ACTIVE target's full paths),
//          selectedHost, selectedPath, layout: 'tree'|'radial'|'force', fitRequested? }
//
// Filter/collapse semantics mirror src/tui/sitemap.go exactly:
//   - siteFilter.matches(status): no3xx hides 300≤s<400, no4xx hides s≥400;
//     structural nodes (status 0) never match. A hidden child disappears
//     together with its whole subtree (the TUI walk simply skips it).
//   - a collapsed full-path renders the node itself with a +N badge
//     (N = filter-passing descendants) but no children.
//
// XSS posture: SVG text is set via textContent (markup-inert — the DOM text
// API cannot interpret tags, which is the netmap equivalent of escapeHTML);
// the two HTML overlays (tooltip, banner) interpolate ONLY escapeHTML() output
// or static strings. No eval, no external fetches.

import { escapeHTML, phaseColorVar } from './format.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const MIN_K = 0.15;
const MAX_K = 3.0;
const COL_GAP = 70;          // horizontal gap between depth columns (tree)
const ROW_GAP = 48;          // vertical gap between leaf slots (tree)
const R_STEP = 140;          // radial ring step per depth
const HOST_W = 180;
const HOST_H = 52;
const PILL_H = 26;
const HUB_W = 170;
const HUB_H = 42;
const AUTO_LIMIT = 300;      // visible nodes above which auto-collapse kicks in
const AUTO_DEPTH = 3;        // auto-collapse nodes at depth >= 3
const FORCE_TICKS = 120;     // synchronous force-simulation cap

// ─── small helpers ─────────────────────────────────────────────────────────

function clamp(v, lo, hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

function svgEl(name, attrs, parent) {
  const n = document.createElementNS(SVG_NS, name);
  if (attrs) for (const k in attrs) n.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(n);
  return n;
}

function htmlEl(tag, cls, parent) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (parent) parent.appendChild(n);
  return n;
}

/** Mirrors src/tui/sitemap.go siteFilter.matches: structural (0) never matches. */
function filterMatches(filter, statusCode) {
  const s = statusCode | 0;
  if (filter === 'no3xx') return s >= 300 && s < 400;
  if (filter === 'no4xx') return s >= 400;
  return false;
}

/** Mirrors src/tui/sitemap.go joinSitePath. */
function joinSitePath(parent, segment) {
  if (parent === '/') return '/' + segment;
  return parent + '/' + segment;
}

/** Mirror of matrix.SiteNode.SortedChildren: alphabetical by path key. */
function sortedChildren(node) {
  const kids = node && node.children ? Object.entries(node.children) : [];
  kids.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return kids;
}

function truncLabel(s, max) {
  s = String(s == null ? '' : s);
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

/** HTTP status → dot fill (2xx green / 3xx yellow / 4xx+ red / 0 gray). */
function statusDotColor(status) {
  const s = status | 0;
  if (s === 0) return 'var(--gray-dot)';
  if (s < 300) return 'var(--green)';
  if (s < 400) return 'var(--yellow)';
  return 'var(--red)';
}

/** Structured vuln records for one target from the KGSnapshot top-level list
 * (KGTargetDTO itself carries only legacy candidate strings). */
function recordsFor(t, records) {
  const host = t ? String(t.value || '') : '';
  const out = [];
  for (const r of records || []) {
    if (r && r.TargetDomain === host) out.push(r);
  }
  return out;
}

function vulnCountOf(t, records) {
  if (!t) return 0;
  const structured = recordsFor(t, records).length;
  if (structured > 0) return structured;
  if (Array.isArray(t.vulnerabilities)) return t.vulnerabilities.length;
  return 0;
}

/** Red pulse ring when confirmed / critical / high vulns exist on the target. */
function hasSevereVulns(t, records) {
  for (const r of recordsFor(t, records)) {
    const st = String(r.Status || '').trim().toLowerCase();
    const sev = String(r.Severity || '').trim().toLowerCase();
    if (st === 'confirmed' || sev === 'critical' || sev === 'high') return true;
  }
  return false;
}

/** Count of filter-passing descendants below a raw SiteNode (node excluded). */
function countDescendants(node, filter) {
  let n = 0;
  for (const [, child] of sortedChildren(node)) {
    if (filterMatches(filter, child.status_code)) continue;
    n += 1 + countDescendants(child, filter);
  }
  return n;
}

/**
 * Auto-collapse candidate collection: filter-passing nodes at depth >= AUTO_DEPTH
 * that actually have descendants to hide (a collapsed leaf would render a
 * pointless +0 badge). isProtected(host, path) spares the selected node and
 * its ancestor chain. Returns the number of filter-passing descendants below
 * the visited node (excluding it).
 */
function collectAutoPaths(node, fullPath, depth, host, filter, isProtected, out) {
  let below = 0;
  for (const [seg, child] of sortedChildren(node)) {
    if (filterMatches(filter, child.status_code)) continue;
    const p = joinSitePath(fullPath, seg);
    const belowChild = collectAutoPaths(child, p, depth + 1, host, filter, isProtected, out);
    below += 1 + belowChild;
    if (depth + 1 >= AUTO_DEPTH && belowChild > 0 && !isProtected(host, p)) {
      out.add(host + '|' + p);
    }
  }
  return below;
}

/** Graph mutators (module-level so buildGraph and walkChildren share them). */
function addNode(g, nd) {
  g.nodes.push(nd);
  g.byId.set(nd.id, nd);
  return nd;
}

function addLink(g, srcId, dstId) {
  g.links.push({ id: srcId + '→' + dstId, source: srcId, target: dstId });
  g.byId.get(srcId).childrenIds.push(dstId);
}

// ─── mount ──────────────────────────────────────────────────────────────────

export function mountNetworkMap(containerEl, callbacks) {
  const cb = callbacks || {};
  const call = (fn, ...args) => { if (!destroyed && typeof cb[fn] === 'function') cb[fn](...args); };

  // Ensure the container is a positioning context for the overlays.
  const cs = getComputedStyle(containerEl);
  if (cs.position === 'static' || cs.position === '') containerEl.style.position = 'relative';

  // ── DOM skeleton ────────────────────────────────────────────────────────
  const svg = svgEl('svg', { class: 'netmap-svg' });
  svg.style.touchAction = 'none';
  const viewport = svgEl('g', { class: 'viewport' }, svg);
  const linksG = svgEl('g', { class: 'links' }, viewport);
  const nodesG = svgEl('g', { class: 'nodes' }, viewport);
  containerEl.appendChild(svg);

  const controlsEl = htmlEl('div', 'netmap-controls', containerEl);

  function ctlGroup(label) {
    const wrap = htmlEl('div', null, controlsEl);
    const grp = htmlEl('div', 'ctl-group', wrap);
    grp.setAttribute('role', 'group');
    grp.setAttribute('aria-label', label);
    return grp;
  }
  function ctlButton(grp, ctl, val, text, title) {
    const b = htmlEl('button', 'pill', grp);
    b.type = 'button';
    b.textContent = text;
    b.dataset.ctl = ctl;
    b.dataset.val = val;
    if (title) b.title = title;
    b.addEventListener('click', () => call('onControl', ctl, val));
    return b;
  }

  const layoutGrp = ctlGroup('Graph layout');
  ctlButton(layoutGrp, 'layout', 'tree', 'Tree', 'Tidy tree layout');
  ctlButton(layoutGrp, 'layout', 'radial', 'Radial', 'Radial rings layout');
  ctlButton(layoutGrp, 'layout', 'force', 'Force', 'Force-directed layout');

  const scopeGrp = ctlGroup('Graph scope');
  ctlButton(scopeGrp, 'scope', 'target', 'Target', 'Active target only');
  ctlButton(scopeGrp, 'scope', 'all', 'All', 'All targets');

  const zoomGrp = ctlGroup('Zoom');
  ctlButton(zoomGrp, 'zoom', 'out', '−', 'Zoom out');
  ctlButton(zoomGrp, 'zoom', 'fit', '0', 'Fit graph');
  ctlButton(zoomGrp, 'zoom', 'in', '+', 'Zoom in');

  const legendWrap = htmlEl('div', null, controlsEl);
  const legend = htmlEl('div', 'netmap-legend ctl-group', legendWrap);
  // Static markup only — no dynamic interpolation.
  legend.innerHTML =
    '<span>2xx</span><span class="swatch" style="background:var(--green)"></span>' +
    '<span>3xx</span><span class="swatch" style="background:var(--yellow)"></span>' +
    '<span>4xx+</span><span class="swatch" style="background:var(--red)"></span>' +
    '<span>Host</span><span class="swatch" style="background:var(--surface-elevated);border:1px solid var(--border)"></span>' +
    '<span>Selected</span><span class="swatch" style="background:var(--pink)"></span>';

  const banner = htmlEl('div', 'netmap-banner', containerEl);
  banner.hidden = true;
  const bannerText = htmlEl('span', null, banner);
  bannerText.textContent = 'Large graph — auto-collapsed depth ≥ ' + AUTO_DEPTH;
  const bannerBtn = htmlEl('button', 'btn', banner);
  bannerBtn.type = 'button';
  bannerBtn.textContent = 'Expand all';
  bannerBtn.addEventListener('click', expandAll);

  const tooltip = htmlEl('div', 'netmap-tooltip', containerEl);
  tooltip.style.display = 'none';

  // ── view state ──────────────────────────────────────────────────────────
  let destroyed = false;
  let curModel = null;
  let G = { nodes: [], links: [], byId: new Map(), rootIds: [], totalSlots: 0 };

  let tx = 0, ty = 0, k = 1;                    // pan/zoom transform
  let firstUpdate = true;
  let buildKey = null;
  let lastTargets = null;                       // array identity comparison
  let targetsVersion = 0;

  // Auto-collapse overlay (NOT part of coordinator state; tracked here so
  // "Expand all" clears exactly what we added, never user-collapsed paths).
  const autoCollapsed = new Set();              // entries "host|fullPath"
  let lastAutoKey = null;

  const linkEls = new Map();                    // "src→dst" → <path>
  let selectedLinkEls = [];
  let suppressClick = false;

  // ── model helpers ───────────────────────────────────────────────────────

  function normalizeModel(m) {
    const collapsed = m && m.collapsed instanceof Set ? m.collapsed : new Set();
    return {
      targets: m && Array.isArray(m.targets) ? m.targets : [],
      scope: m && m.scope === 'all' ? 'all' : 'target',
      targetIdx: m ? m.targetIdx | 0 : 0,
      filter: m && (m.filter === 'no3xx' || m.filter === 'no4xx') ? m.filter : 'all',
      collapsed,
      selectedHost: m && m.selectedHost != null ? String(m.selectedHost) : '',
      selectedPath: m && m.selectedPath != null ? String(m.selectedPath) : '/',
      layout: m && (m.layout === 'radial' || m.layout === 'force') ? m.layout : 'tree',
      vulnRecords: m && Array.isArray(m.vulnRecords) ? m.vulnRecords : [],
      fitRequested: !!(m && m.fitRequested),
    };
  }

  function activeTarget() {
    return curModel.targets[curModel.targetIdx] || null;
  }
  function activeHost() {
    const t = activeTarget();
    return t ? String(t.value || '') : '';
  }
  function pickHosts() {
    if (curModel.scope === 'all' && curModel.targets.length > 1) return curModel.targets;
    const t = activeTarget();
    return t ? [t] : [];
  }

  /** Effective collapse for one full path of one host: user set (active target
   * only, per model contract) ∪ auto overlay. */
  function isCollapsed(host, path) {
    if (host === activeHost() && curModel.collapsed.has(path)) return true;
    return autoCollapsed.has(host + '|' + path);
  }
  function isUserCollapsed(host, path) {
    return host === activeHost() && curModel.collapsed.has(path);
  }

  /** Cheap structural signature of the targets snapshot (per-target object
   * identity + scalar fields). A fresh KG snapshot creates new DTO objects,
   * so identity alone catches live updates; scalars guard against copies. */
  function targetsSignature(targets) {
    let sig = targets.length + ';';
    for (const t of targets) {
      sig += (t && t.value) + '~' + (t ? t.score | 0 : 0) + '~' +
        ((t && t.current_phase) || '') + '~' + (t && t.site_map ? 1 : 0) + '~' +
        (t && Array.isArray(t.vulnerability_records) ? t.vulnerability_records.length : 0) + ';';
    }
    return sig;
  }

  function computeBuildKey() {
    const identChanged = !lastTargets ||
      lastTargets.length !== curModel.targets.length ||
      curModel.targets.some((t, i) => t !== lastTargets[i]);
    if (identChanged) targetsVersion++;
    lastTargets = curModel.targets;
    return [
      curModel.layout, curModel.scope, curModel.filter, curModel.targetIdx,
      targetsVersion, curModel.collapsed.size,
    ].join('|');
  }

  /** Identity of the graph inputs the auto-collapse guard is keyed on.
   * Read AFTER update() computed buildKey — no side effects here. */
  function autoKey() {
    return buildKey;
  }

  // ── graph construction ──────────────────────────────────────────────────

  /** First pass: visible node count under the user collapse set only —
   * the decision input for the >300 auto-collapse guard. */
  function countVisible(hosts) {
    let n = hosts.length + (curModel.scope === 'all' && curModel.targets.length > 1 ? 1 : 0);
    const host = activeHost();
    const countKids = (node, fullPath) => {
      let c = 0;
      for (const [seg, child] of sortedChildren(node)) {
        if (filterMatches(curModel.filter, child.status_code)) continue;
        const p = joinSitePath(fullPath, seg);
        c += isUserCollapsed(host, p) ? 1 : 1 + countKids(child, p);
      }
      return c;
    };
    for (const t of hosts) {
      const root = t && t.site_map && t.site_map.root;
      if (!root) continue;
      n += isUserCollapsed(String(t.value || ''), '/') ? 0 : countKids(root, '/');
    }
    return n;
  }

  function buildGraph() {
    const hosts = pickHosts();
    const hubbed = curModel.scope === 'all' && curModel.targets.length > 1;

    // Large-graph guard (new target/snapshot only — see lastAutoKey).
    const visible = countVisible(hosts);
    const akey = autoKey();
    if (visible > AUTO_LIMIT) {
      if (akey !== lastAutoKey) {
        autoCollapsed.clear();
        const isProtected = protectedPaths();
        for (const t of hosts) {
          const root = t && t.site_map && t.site_map.root;
          if (root) {
            collectAutoPaths(root, '/', 0, String(t.value || ''), curModel.filter, isProtected, autoCollapsed);
          }
        }
        lastAutoKey = akey;
      }
    } else {
      autoCollapsed.clear();
      lastAutoKey = akey;
    }

    const g = { nodes: [], links: [], byId: new Map(), rootIds: [], totalSlots: 0 };

    let rootParent = null;
    if (hubbed) {
      const hub = addNode(g, {
        id: '@hub', kind: 'hub', host: '', path: '/', label: 'Engagement',
        depth: 0, parentId: null, childrenIds: [],
        method: '', status: 0, contentType: '', params: [], discovered: '',
        collapsedHere: false, descCount: 0, rawChildCount: hosts.length,
        w: HUB_W, h: HUB_H, x: 0, y: 0,
        target: null, pulse: false, ports: 0, vulns: 0, phase: '', type: 'hub',
        score: 0, subtitle: curModel.targets.length + ' targets',
      });
      g.rootIds.push(hub.id);
      rootParent = hub.id;
    }

    for (const t of hosts) {
      const host = String(t.value || '');
      const hn = addNode(g, {
        id: '@host|' + host, kind: 'host', host, path: '/', label: truncLabel(host, 22),
        depth: hubbed ? 1 : 0, parentId: rootParent, childrenIds: [],
        method: '', status: 0, contentType: '', params: [], discovered: '',
        collapsedHere: false, descCount: 0,
        rawChildCount: t.site_map && t.site_map.root && t.site_map.root.children
          ? Object.keys(t.site_map.root.children).length : 0,
        w: HOST_W, h: HOST_H, x: 0, y: 0,
        target: t, pulse: hasSevereVulns(t, curModel.vulnRecords),
        ports: Array.isArray(t.open_ports) ? t.open_ports.length : 0,
        vulns: vulnCountOf(t, curModel.vulnRecords), phase: t.current_phase || '', type: t.type || '',
        score: t.score | 0, subtitle: '',
      });
      if (rootParent) addLink(g, rootParent, hn.id);
      else g.rootIds.push(hn.id);

      const root = t.site_map && t.site_map.root;
      if (!root) continue;
      if (isCollapsed(host, '/')) {
        hn.collapsedHere = true;
        hn.descCount = countDescendants(root, curModel.filter);
        continue;
      }
      walkChildren(g, root, '/', 1, host, hn.id);
    }

    G = g;
    layoutGraph();
  }

  function walkChildren(g, node, fullPath, depth, host, parentId) {
    for (const [seg, child] of sortedChildren(node)) {
      if (filterMatches(curModel.filter, child.status_code)) continue;
      const p = joinSitePath(fullPath, seg);
      const id = host + '|' + p;
      const nd = addNode(g, {
        id, kind: 'path', host, path: p, label: truncLabel(seg, 26),
        depth, parentId, childrenIds: [],
        method: child.method || '', status: child.status_code | 0,
        contentType: child.content_type || '',
        params: Array.isArray(child.parameters) ? child.parameters : [],
        discovered: child.discovered || '',
        collapsedHere: false, descCount: 0,
        rawChildCount: child.children ? Object.keys(child.children).length : 0,
        w: 0, h: PILL_H, x: 0, y: 0,
        target: null, pulse: false, ports: 0, vulns: 0, phase: '', type: '',
        score: 0, subtitle: '',
      });
      nd.w = pillWidth(nd);
      addLink(g, parentId, id);
      if (isCollapsed(host, p)) {
        nd.collapsedHere = true;
        nd.descCount = countDescendants(child, curModel.filter);
      } else {
        walkChildren(g, child, p, depth + 1, host, id);
      }
    }
  }

  /** Ancestor-chain protection for the auto-collapse pass. */
  function protectedPaths() {
    const selHost = curModel.selectedHost;
    const selPath = curModel.selectedPath || '/';
    return (host, path) => {
      if (host !== selHost) return false;
      if (path === selPath || path === '/') return true;
      const prefix = path + '/';
      return selPath.startsWith(prefix);
    };
  }

  // ── layouts (all deterministic, no randomness) ──────────────────────────

  /** Shared leaf-slot assignment: leaves get sequential slots, inner nodes the
   * mean of their children's slots. */
  function assignSlots() {
    let cursor = 0;
    const rec = (nd) => {
      if (!nd.childrenIds.length) { nd.slot = cursor++; return nd.slot; }
      let first = 0, last = 0;
      for (let i = 0; i < nd.childrenIds.length; i++) {
        const s = rec(G.byId.get(nd.childrenIds[i]));
        if (i === 0) first = s;
        last = s;
      }
      nd.slot = (first + last) / 2;
      return nd.slot;
    };
    for (const rid of G.rootIds) rec(G.byId.get(rid));
    G.totalSlots = cursor;
  }

  function layoutGraph() {
    if (curModel.layout === 'radial') layoutRadial();
    else if (curModel.layout === 'force') layoutForce();
    else layoutTree();
  }

  function layoutTree() {
    assignSlots();
    const maxW = new Map();
    for (const nd of G.nodes) maxW.set(nd.depth, Math.max(maxW.get(nd.depth) || 0, nd.w));
    const depths = [...maxW.keys()].sort((a, b) => a - b);
    const colX = new Map();
    let x = 0;
    for (const d of depths) {
      colX.set(d, x + maxW.get(d) / 2);
      x += maxW.get(d) + COL_GAP;
    }
    for (const nd of G.nodes) {
      nd.x = colX.get(nd.depth);
      nd.y = nd.slot * ROW_GAP;
    }
  }

  function layoutRadial() {
    layoutTree(); // seeds slots (and x/y as fallback)
    const total = Math.max(G.totalSlots, 1);
    const angleOf = (nd) => {
      if (nd._angle !== undefined) return nd._angle;
      if (!nd.childrenIds.length) {
        nd._angle = ((nd.slot + 0.5) / total) * Math.PI * 2;
      } else {
        let sum = 0;
        for (const cid of nd.childrenIds) sum += angleOf(G.byId.get(cid));
        nd._angle = sum / nd.childrenIds.length;
      }
      return nd._angle;
    };
    for (const nd of G.nodes) {
      const a = angleOf(nd);
      const r = nd.depth * R_STEP;
      nd.x = r * Math.cos(a);
      nd.y = r * Math.sin(a);
    }
  }

  /** Bounded spring-repulsion sim, capped at FORCE_TICKS synchronous ticks,
   * seeded from the tree layout (stable across repeated updates). */
  function layoutForce() {
    layoutTree();
    const N = G.nodes;
    if (!N.length) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const nd of N) {
      if (nd.x < minX) minX = nd.x;
      if (nd.x > maxX) maxX = nd.x;
      if (nd.y < minY) minY = nd.y;
      if (nd.y > maxY) maxY = nd.y;
    }
    const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
    const n = N.length;
    const px = new Float64Array(n), py = new Float64Array(n);
    const vx = new Float64Array(n), vy = new Float64Array(n);
    const size = new Float64Array(n);
    const idx = new Map();
    for (let i = 0; i < n; i++) {
      px[i] = N[i].x - cx;
      py[i] = N[i].y - cy;
      size[i] = Math.max(N[i].w, N[i].h);
      idx.set(N[i].id, i);
    }
    const links = [];
    for (const lk of G.links) {
      const a = idx.get(lk.source), b = idx.get(lk.target);
      if (a !== undefined && b !== undefined) links.push(a, b);
    }
    const bounds = Math.max(600, Math.max(maxX - minX, maxY - minY) * 1.2);
    const CUT2 = 700 * 700;
    for (let tick = 0; tick < FORCE_TICKS; tick++) {
      const fx = new Float64Array(n), fy = new Float64Array(n);
      // Pairwise repulsion + overlap separation (cutoff for speed).
      for (let i = 0; i < n; i++) {
        for (let j = i + 1; j < n; j++) {
          const dx = px[j] - px[i], dy = py[j] - py[i];
          const d2 = dx * dx + dy * dy;
          if (d2 > CUT2) continue;
          const d = Math.sqrt(d2) || 0.01;
          const minD = (size[i] + size[j]) / 2 + 34;
          let f = 26000 / d2;
          if (d < minD) f += (minD - d) * 0.6;
          const ux = dx / d, uy = dy / d;
          fx[i] -= ux * f; fy[i] -= uy * f;
          fx[j] += ux * f; fy[j] += uy * f;
        }
      }
      // Link springs.
      for (let li = 0; li < links.length; li += 2) {
        const a = links[li], b = links[li + 1];
        const dx = px[b] - px[a], dy = py[b] - py[a];
        const d = Math.hypot(dx, dy) || 0.01;
        const f = (d - 165) * 0.045;
        const ux = dx / d, uy = dy / d;
        fx[a] += ux * f; fy[a] += uy * f;
        fx[b] -= ux * f; fy[b] -= uy * f;
      }
      let moved = 0;
      for (let i = 0; i < n; i++) {
        fx[i] -= px[i] * 0.008; fy[i] -= py[i] * 0.008; // centering
        vx[i] = (vx[i] + fx[i]) * 0.82;
        vy[i] = (vy[i] + fy[i]) * 0.82;
        const vm = Math.hypot(vx[i], vy[i]);
        if (vm > 26) { vx[i] *= 26 / vm; vy[i] *= 26 / vm; }
        px[i] = clamp(px[i] + vx[i], -bounds, bounds);
        py[i] = clamp(py[i] + vy[i], -bounds, bounds);
        moved += Math.abs(vx[i]) + Math.abs(vy[i]);
      }
      if (tick > 10 && moved < 0.5) break;
    }
    for (let i = 0; i < n; i++) { N[i].x = px[i]; N[i].y = py[i]; }
  }

  // ── SVG rendering ───────────────────────────────────────────────────────

  function pillWidth(nd) {
    let w = 22 + 8; // left pad + status dot
    if (nd.method) w += (nd.method.length + 2) * 6.6 + 8; // "[GET]"
    w += nd.label.length * 7.3;
    if (nd.params.length) w += 26;
    if (nd.collapsedHere) w += 36;
    return Math.ceil(w + 12);
  }

  function linkD(s, t) {
    if (curModel.layout === 'force') {
      return 'M' + s.x + ' ' + s.y + 'L' + t.x + ' ' + t.y;
    }
    if (curModel.layout === 'radial') {
      const r1 = Math.hypot(s.x, s.y), r2 = Math.hypot(t.x, t.y);
      const a1 = Math.atan2(s.y, s.x), a2 = Math.atan2(t.y, t.x);
      const rm = (r1 + r2) / 2;
      const c1x = rm * Math.cos(a1), c1y = rm * Math.sin(a1);
      const c2x = rm * Math.cos(a2), c2y = rm * Math.sin(a2);
      return 'M' + s.x + ' ' + s.y +
        'C' + c1x + ' ' + c1y + ',' + c2x + ' ' + c2y + ',' + t.x + ' ' + t.y;
    }
    const x1 = s.x + s.w / 2, y1 = s.y;
    const x2 = t.x - t.w / 2, y2 = t.y;
    const mx = (x1 + x2) / 2;
    return 'M' + x1 + ' ' + y1 +
      'C' + mx + ' ' + y1 + ',' + mx + ' ' + y2 + ',' + x2 + ' ' + y2;
  }

  function renderGraph() {
    hideTip();
    linksG.textContent = '';
    nodesG.textContent = '';
    linkEls.clear();
    selectedLinkEls = [];
    for (const lk of G.links) {
      const s = G.byId.get(lk.source), t = G.byId.get(lk.target);
      const p = svgEl('path', { class: 'link', d: linkD(s, t) }, linksG);
      linkEls.set(lk.id, p);
    }
    for (const nd of G.nodes) nodesG.appendChild(buildNodeEl(nd));
  }

  function setTxt(el, s) {
    // Markup-inert by construction (DOM text API).
    el.textContent = String(s == null ? '' : s);
  }

  function buildNodeEl(nd) {
    const g = svgEl('g', { class: 'nnode' });
    g.setAttribute('transform', 'translate(' + nd.x + ' ' + nd.y + ')');
    g.dataset.host = nd.host;
    g.dataset.path = nd.path;
    nd._g = g;

    if (nd.kind === 'path') {
      const rect = svgEl('rect', {
        class: 'node-pill', x: -nd.w / 2, y: -PILL_H / 2,
        width: nd.w, height: PILL_H, rx: 13,
      }, g);
      nd._rect = rect;
      const isEndpoint = !!nd.method || nd.status > 0;
      svgEl('circle', {
        cx: -nd.w / 2 + 14, cy: 0, r: 3.5, fill: statusDotColor(nd.status),
      }, g);
      let cur = -nd.w / 2 + 24;
      if (nd.method) {
        const mt = svgEl('text', { x: cur, y: 0, dy: '0.35em', 'font-size': 10.5, fill: 'var(--orange)' }, g);
        setTxt(mt, '[' + nd.method.toUpperCase() + ']');
        cur += (nd.method.length + 2) * 6.6 + 8;
      }
      const st = svgEl('text', {
        x: cur, y: 0, dy: '0.35em', 'font-size': 12,
        'font-weight': isEndpoint ? 400 : 600,
      }, g);
      setTxt(st, nd.label);
      cur += nd.label.length * 7.3;
      if (nd.params.length) {
        const pt = svgEl('text', { x: cur + 4, y: 0, dy: '0.35em', 'font-size': 10.5, fill: 'var(--yellow)' }, g);
        setTxt(pt, '?' + nd.params.length);
      }
      if (nd.collapsedHere) {
        const bx = nd.w / 2 - 40;
        const bg = svgEl('g', { class: 'plus-badge' }, g);
        svgEl('rect', {
          x: bx, y: -9, width: 30, height: 18, rx: 9,
          fill: 'var(--surface-elevated)', stroke: 'var(--pink)',
        }, bg);
        const bt = svgEl('text', {
          x: bx + 15, y: 0, dy: '0.35em', 'font-size': 10.5,
          fill: 'var(--pink)', 'text-anchor': 'middle', 'font-weight': 700,
        }, bg);
        setTxt(bt, '+' + nd.descCount);
        const hit = svgEl('rect', {
          x: bx - 3, y: -12, width: 36, height: 24, fill: 'transparent',
        }, bg);
        hit.addEventListener('click', (e) => {
          e.stopPropagation();
          toggleNode(nd);
        });
      }
    } else {
      // Host / Engagement hub card.
      const w = nd.w, h = nd.h;
      if (nd.pulse) {
        const ring = svgEl('circle', { class: 'pulse-ring', r: Math.max(w, h) / 2 + 10 }, g);
        ring.style.animation = 'pulse 2s ease-in-out infinite';
      }
      const rect = svgEl('rect', {
        class: 'host-card', x: -w / 2, y: -h / 2, width: w, height: h, rx: 6,
      }, g);
      nd._rect = rect;
      svgEl('rect', {
        class: 'host-accent', x: -w / 2 + 1, y: -h / 2 + 1, width: 4, height: h - 2, rx: 2,
        fill: nd.kind === 'hub' ? 'var(--pink)' : 'var(' + phaseColorVar(nd.phase) + ')',
      }, g);
      const name = svgEl('text', {
        x: -w / 2 + 14, y: -h / 2 + 18, 'font-size': 12.5, 'font-weight': 700,
      }, g);
      setTxt(name, nd.kind === 'hub' ? '🌐 ' + nd.label : nd.label);
      const sub = svgEl('text', { x: -w / 2 + 14, y: h / 2 - 9, class: 'dim', 'font-size': 10.5 }, g);
      if (nd.kind === 'hub') {
        setTxt(sub, nd.subtitle);
      } else {
        const t1 = svgEl('tspan', null, sub);
        setTxt(t1, 'P ');
        const t2 = svgEl('tspan', { fill: 'var(--blue)' }, sub);
        setTxt(t2, nd.ports);
        const t3 = svgEl('tspan', null, sub);
        setTxt(t3, '  V ');
        const t4 = svgEl('tspan', { fill: 'var(--red)' }, sub);
        setTxt(t4, nd.vulns);
      }
      if (nd.collapsedHere) {
        const bt = svgEl('text', {
          x: w / 2 - 10, y: -h / 2 + 18, 'font-size': 10.5,
          fill: 'var(--pink)', 'text-anchor': 'end', 'font-weight': 700,
        }, g);
        setTxt(bt, '+' + nd.descCount);
      }
    }

    attachNodeEvents(nd, g);
    return g;
  }

  function canToggle(nd) {
    if (nd.kind === 'hub') return false;
    if (nd.collapsedHere) return nd.descCount > 0;
    return nd.rawChildCount > 0;
  }

  /** Double-click / +N toggle. Auto-collapsed nodes expand internally (they
   * were never in the coordinator's user set); real toggles go through the
   * action bus so graph and tree views stay in sync. */
  function toggleNode(nd) {
    if (!canToggle(nd)) return;
    if (!isUserCollapsed(nd.host, nd.path) && autoCollapsed.has(nd.host + '|' + nd.path)) {
      autoCollapsed.delete(nd.host + '|' + nd.path);
      forceRebuild(false);
      return;
    }
    call('onToggleCollapse', nd.host, nd.path);
  }

  function attachNodeEvents(nd, g) {
    g.addEventListener('click', () => {
      if (suppressClick || nd.kind === 'hub') return;
      call('onSelect', nd.host, nd.path);
    });
    g.addEventListener('dblclick', () => toggleNode(nd));
    g.addEventListener('pointerenter', (e) => showTip(nd, e));
    g.addEventListener('pointermove', (e) => moveTip(e));
    g.addEventListener('pointerleave', hideTip);
  }

  // ── tooltip ─────────────────────────────────────────────────────────────

  function tipLines(nd) {
    if (nd.kind === 'host') {
      const t = nd.target || {};
      return [
        '<b>' + escapeHTML(nd.host) + '</b>',
        escapeHTML('type: ' + (t.type || 'unknown') + ' · phase: ' + (nd.phase || 'unknown')),
        escapeHTML('score ' + nd.score + ' · ports ' + nd.ports + ' · vulns ' + nd.vulns),
      ];
    }
    if (nd.kind === 'hub') return ['<b>Engagement</b>', escapeHTML(nd.subtitle)];
    const lines = ['<b>' + escapeHTML(nd.path) + '</b>'];
    if (nd.method) lines.push(escapeHTML('method: ' + nd.method.toUpperCase()));
    lines.push(escapeHTML('status: ' + (nd.status > 0 ? nd.status : '—')));
    if (nd.contentType) lines.push(escapeHTML('content-type: ' + nd.contentType));
    if (nd.params.length) lines.push(escapeHTML('params: ' + nd.params.join(', ')));
    lines.push(escapeHTML('discovered: ' + (nd.discovered || 'unknown')));
    return lines;
  }

  function showTip(nd, e) {
    if (destroyed) return;
    tooltip.innerHTML = tipLines(nd).map((l) => '<div>' + l + '</div>').join('');
    tooltip.style.display = 'block';
    moveTip(e);
  }

  function moveTip(e) {
    if (tooltip.style.display === 'none') return;
    const r = containerEl.getBoundingClientRect();
    let x = e.clientX - r.left + 14;
    let y = e.clientY - r.top + 14;
    const tw = tooltip.offsetWidth, th = tooltip.offsetHeight;
    if (x + tw > r.width - 4) x = Math.max(4, x - tw - 28);
    if (y + th > r.height - 4) y = Math.max(4, y - th - 28);
    tooltip.style.left = x + 'px';
    tooltip.style.top = y + 'px';
  }

  function hideTip() {
    tooltip.style.display = 'none';
  }

  // ── pan / zoom ──────────────────────────────────────────────────────────

  function applyTransform() {
    viewport.setAttribute('transform', 'translate(' + tx + ' ' + ty + ') scale(' + k + ')');
  }

  function viewSize() {
    const r = containerEl.getBoundingClientRect();
    return { w: r.width || 800, h: r.height || 520 };
  }

  function zoomAt(cx, cy, factor) {
    const nk = clamp(k * factor, MIN_K, MAX_K);
    if (nk === k) return;
    const wx = (cx - tx) / k, wy = (cy - ty) / k;
    k = nk;
    tx = cx - wx * k;
    ty = cy - wy * k;
    applyTransform();
  }

  function fit() {
    if (destroyed) return;
    if (!G.nodes.length) {
      tx = 0; ty = 0; k = 1;
      applyTransform();
      return;
    }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const nd of G.nodes) {
      minX = Math.min(minX, nd.x - nd.w / 2);
      maxX = Math.max(maxX, nd.x + nd.w / 2);
      minY = Math.min(minY, nd.y - nd.h / 2);
      maxY = Math.max(maxY, nd.y + nd.h / 2);
    }
    const pad = 30;
    const bw = maxX - minX + pad * 2;
    const bh = maxY - minY + pad * 2;
    const { w, h } = viewSize();
    k = clamp(Math.min(w / bw, h / bh), MIN_K, MAX_K);
    tx = w / 2 - ((minX + maxX) / 2) * k;
    ty = h / 2 - ((minY + maxY) / 2) * k;
    applyTransform();
  }

  function zoomBy(factor) {
    const { w, h } = viewSize();
    zoomAt(w / 2, h / 2, factor);
  }

  let drag = null;
  svg.addEventListener('pointerdown', (e) => {
    if (destroyed || e.button !== 0) return;
    drag = { x: e.clientX, y: e.clientY, tx, ty, panned: false, id: e.pointerId };
    try { svg.setPointerCapture(e.pointerId); } catch { /* detached */ }
  });
  svg.addEventListener('pointermove', (e) => {
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!drag.panned && Math.hypot(dx, dy) > 3) {
      drag.panned = true;
      svg.classList.add('panning');
      hideTip();
    }
    if (drag.panned) {
      tx = drag.tx + dx;
      ty = drag.ty + dy;
      applyTransform();
    }
  });
  const endDrag = () => {
    if (!drag) return;
    const panned = drag.panned;
    drag = null;
    svg.classList.remove('panning');
    if (panned) {
      // Swallow the click that follows a drag.
      suppressClick = true;
      setTimeout(() => { suppressClick = false; }, 0);
    }
  };
  svg.addEventListener('pointerup', endDrag);
  svg.addEventListener('pointercancel', endDrag);
  svg.addEventListener('wheel', (e) => {
    if (destroyed) return;
    e.preventDefault();
    const r = svg.getBoundingClientRect();
    zoomAt(e.clientX - r.left, e.clientY - r.top, Math.exp(-e.deltaY * 0.0015));
  }, { passive: false });

  // ── refresh (cheap, per state change) ───────────────────────────────────

  function setNodeSelected(nd, on) {
    nd._rect.classList.toggle('selected', on);
    if (nd.kind !== 'path') {
      // .host-card has no .selected CSS rule — inline style wins over the
      // class-level default stroke.
      nd._rect.style.stroke = on ? 'var(--pink)' : '';
      nd._rect.style.strokeWidth = on ? '2' : '';
    }
  }

  function refresh() {
    const selHost = curModel.selectedHost;
    const selPath = curModel.selectedPath;
    for (const le of selectedLinkEls) le.classList.remove('selected-path');
    selectedLinkEls = [];
    let selNode = null;
    for (const nd of G.nodes) {
      const on = nd.kind !== 'hub' && nd.host === selHost && nd.path === selPath;
      setNodeSelected(nd, on);
      if (on) selNode = nd;
    }
    let cur = selNode;
    while (cur && cur.parentId) {
      const le = linkEls.get(cur.parentId + '→' + cur.id);
      if (le) { le.classList.add('selected-path'); selectedLinkEls.push(le); }
      cur = G.byId.get(cur.parentId);
    }
    for (const b of controlsEl.querySelectorAll('[data-ctl]')) {
      const c = b.dataset.ctl, v = b.dataset.val;
      if (c === 'layout') b.classList.toggle('active', v === curModel.layout);
      else if (c === 'scope') b.classList.toggle('active', v === curModel.scope);
    }
    banner.hidden = autoCollapsed.size === 0;
  }

  // ── rebuild plumbing ────────────────────────────────────────────────────

  function forceRebuild(andFit) {
    buildKey = computeBuildKey();
    buildGraph();
    renderGraph();
    refresh();
    if (andFit) fit();
  }

  // ── banner actions ──────────────────────────────────────────────────────

  function expandAll() {
    autoCollapsed.clear();
    lastAutoKey = autoKey();
    forceRebuild(true);
  }

  // ── public API ──────────────────────────────────────────────────────────

  function update(model) {
    if (destroyed) return;
    curModel = normalizeModel(model);
    const key = computeBuildKey();
    if (key !== buildKey) {
      buildKey = key;
      buildGraph();
      renderGraph();
    }
    refresh();
    if (curModel.fitRequested || firstUpdate) {
      // First mount fits the first non-empty graph; an explicit
      // fitRequested is always honored (even on an empty graph).
      if (G.nodes.length) {
        firstUpdate = false;
        fit();
      } else if (curModel.fitRequested) {
        fit();
      }
    }
  }

  function destroy() {
    destroyed = true;
    containerEl.textContent = ''; // removes svg, controls, banner, tooltip
  }

  return { update, fit, zoomBy, destroy };
}
