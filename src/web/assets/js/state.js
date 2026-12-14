// state.js — central reactive store + wire-shape constants.
// Zero dependencies. Views read via getState()/selectors and mutate only
// through setState(patch, reason); every mutation notifies subscribers.

import { severityRankOf } from './format.js';

// DEFAULT_SCAN_CONFIG mirrors api.DefaultScanConfig() verbatim (src/web/web_test.go
// drifts this literal against the Go defaults — keep both in lockstep).
export const DEFAULT_SCAN_CONFIG = {
  target: "",
  target_domains: [],
  provider: "openrouter",
  model: "openai/gpt-4o",
  base_url: "",
  api_key: "",
  max_iters: 50,
  verbose: false,
  efficiency_mode: true,
  ip_whitelist: [],
  rules_of_engagement: "",
  credentials: [],
  db_uri: "",
  tls_skip_verify: false,
  oob_public_host: "",
  fresh_run: false,
  report_path: "fire_starter_report.md",
};

export const TABS = ['scans', 'logs', 'targets', 'sitemap', 'findings', 'report'];

const LOG_CAP = 2000;
export const LOG_FILTERS = ['', 'tools', 'chat', 'errors'];

export const SITEMAP_FILTERS = ['all', 'no3xx', 'no4xx'];

export const FINDINGS_STATUS_CYCLE = ['', 'confirmed', 'candidate', 'informational', 'disproven'];

const initialState = {
  // Navigation
  activeTab: 'scans',

  // Connection
  connDown: false,        // last registry poll failed

  // Scans
  scans: [],
  scansFilter: '',
  selectedScanId: '',     // highlighted row in the Scans tab
  followedScanId: '',     // scan whose SSE stream we consume
  streamGen: 0,
  finishedReportLine: '', // the finished event's one-line report summary

  // Logs
  allLogs: [],
  logFilter: '',          // '' = All | 'tools' | 'chat' | 'errors'
  collapseSummaries: false,
  logsPinnedBottom: true,
  expandedSummaries: new Set(), // log indexes force-expanded while collapsed

  // Knowledge graph
  kg: null,               // parsed KGSnapshot or null
  targetsFilter: '',
  selectedTargetKey: '',  // target value
  revealSecrets: false,

  // Sitemap / network map
  sitemapTargetIdx: 0,
  sitemapFilter: 'all',   // 'all' | 'no3xx' | 'no4xx'
  sitemapViewMode: 'graph',     // 'graph' | 'tree'
  sitemapGraphScope: 'target',  // 'target' | 'all'
  sitemapGraphLayout: 'tree',   // 'tree' | 'radial' | 'force'
  collapsedNodes: new Map(),    // target value -> Set of collapsed node full paths
  selectedNodePath: '/',
  selectedNodeHost: '',

  // Findings
  findingsStatusFilter: '',
  selectedFindingKey: '',

  // Report
  reportMD: '',
  reportLoading: false,
  reportScrollTopPending: false,

  // Modals
  activeModal: null,      // null | 'settings' | 'help'
  settingsFocus: '',      // 'connection' | 'scan' | '' — section to focus when Settings opens
};

let state = initialState;
const listeners = new Set();

export function getState() {
  return state;
}

/** Shallow-merge patch into state and notify subscribers.
 * reason is a short tag ('poll', 'sse', 'key:x', ...) passed to listeners. */
export function setState(patch, reason = '') {
  state = Object.assign({}, state, patch);
  for (const fn of listeners) {
    try { fn(state, reason); } catch (e) { console.error('state subscriber failed', e); }
  }
}

export function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Replace the array capped at LOG_CAP (drop the oldest). */
export function appendLogs(entries) {
  const merged = state.allLogs.concat(entries);
  const overflow = merged.length - LOG_CAP;
  const patch = { allLogs: overflow > 0 ? merged.slice(overflow) : merged };
  // Rebase expandedSummaries when the ring trims: they index into allLogs,
  // so every surviving entry shifts down by the overflow count.
  if (overflow > 0 && state.expandedSummaries.size > 0) {
    const rebased = new Set();
    for (const i of state.expandedSummaries) {
      if (i - overflow >= 0) rebased.add(i - overflow);
    }
    patch.expandedSummaries = rebased;
  }
  setState(patch, 'sse');
}

// ── Pure derived selectors ────────────────────────────────────────────────
// Derived-selector invariants (unchanged since the terminal era): parseKG
// ordering (score desc, value asc) and findings
// aggregation. All take the raw KGSnapshot wire shape:
//   { v, targets: {value: KGTargetDTO}, vulnerability_records: [...] }
// KGTargetDTO: { value, type, score, current_phase, open_ports, tokens,
//                vulnerabilities, credentials, site_map }
// KGVulnerabilityDTO: { TargetDomain, Finding, Status, Severity, VulnID,
// TestCode, Exploitable, PoCResponse, PoCStatus, CVSSVector, CVSSScore,
// AttackTechnique, DateTime } (PascalCase wire keys — matrix.VulnInfo has
// no json tags).

/** Targets sorted score desc, then value asc (mirror of parseKG's sort). */
export function getSortedTargets(kg) {
  if (!kg || !kg.targets) return [];
  const list = Object.values(kg.targets);
  list.sort((a, b) => {
    if (a.score === b.score) return a.value < b.value ? -1 : a.value > b.value ? 1 : 0;
    return b.score - a.score;
  });
  return list;
}

/** Structured vuln records for one target (matched by TargetDomain),
 * falling back to the target's legacy candidate strings. */
export function getTargetVulns(kg, targetKey) {
  if (!kg) return [];
  const t = kg.targets ? kg.targets[targetKey] : null;
  const out = [];
  if (kg.vulnerability_records) {
    for (const v of kg.vulnerability_records) {
      if (v.TargetDomain === targetKey) out.push(v);
    }
  }
  if (out.length === 0 && t && t.vulnerabilities && t.vulnerabilities.length > 0) {
    for (const s of t.vulnerabilities) out.push({ candidate: true, summary: s });
  }
  return out;
}

/** All structured findings across targets, optionally filtered by status,
 * sorted severity rank → target domain → finding text. */
export function getAllFindings(kg, statusFilter = '') {
  if (!kg || !kg.vulnerability_records) return [];
  const rows = [];
  for (const v of kg.vulnerability_records) {
    if (!String(v.Finding || '').trim() || !String(v.Status || '').trim()) continue;
    rows.push({
      target: v.TargetDomain, finding: v.Finding, status: v.Status, severity: v.Severity,
      vulnId: v.VulnID, testCode: v.TestCode, exploitable: v.Exploitable,
      pocResponse: v.PoCResponse, pocStatus: v.PoCStatus,
      cvssVector: v.CVSSVector, cvssScore: v.CVSSScore,
      attackTechnique: v.AttackTechnique, dateTime: v.DateTime,
    });
  }
  rows.sort((a, b) => {
    const ra = severityRankOf(a.severity), rb = severityRankOf(b.severity);
    if (ra !== rb) return ra - rb;
    if (a.target !== b.target) return a.target < b.target ? -1 : 1;
    return a.finding < b.finding ? -1 : a.finding > b.finding ? 1 : 0;
  });
  if (!statusFilter) return rows;
  return rows.filter((r) => String(r.status).trim().toLowerCase() === statusFilter);
}

/** Severity → count over normalized severities. Memoized on the current KG
 * snapshot reference: hit every render + 1s tick, so the flatten+sort runs
 * only when a new KG snapshot lands. */
let sevCountsCache = { kg: undefined, counts: {} };
export function getSeverityCounts(kg) {
  if (sevCountsCache.kg === kg) return sevCountsCache.counts;
  const counts = {};
  for (const f of getAllFindings(kg, '')) {
    const sev = String(f.severity || '').trim().toLowerCase();
    counts[sev] = (counts[sev] || 0) + 1;
  }
  sevCountsCache = { kg, counts };
  return counts;
}

/** Phase → number of targets currently in it. */
export function getPhaseCounts(kg) {
  const counts = {};
  for (const t of getSortedTargets(kg)) {
    const p = t.current_phase || '';
    counts[p] = (counts[p] || 0) + 1;
  }
  return counts;
}
