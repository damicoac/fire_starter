// app.js — main coordinator: mounts chrome + tab views + modals, runs the
// registry poller and UI ticker, and owns the global keyboard router
// (port of src/tui/keys.go + web additions v/a/0).

import { getState, setState, subscribe, getSortedTargets, getAllFindings, TABS, LOG_FILTERS, FINDINGS_STATUS_CYCLE } from '/js/state.js';
import * as chrome from '/js/views/chrome.js';
import * as scans from '/js/views/scans.js';
import * as logs from '/js/views/logs.js';
import * as targets from '/js/views/targets.js';
import * as sitemap from '/js/views/sitemap.js';
import * as findings from '/js/views/findings.js';
import * as report from '/js/views/report.js';
import * as form from '/js/views/form.js';
import { followScan, stopScan, deleteScan, refreshScans, loadReport, abortStream, getApi, focusTab } from '/js/actions.js';

const views = { scans, logs, targets, sitemap, findings, report };

const content = document.getElementById('tab-content');
let activeName = '';
let activeRoot = null;

function activate(name) {
  if (name === activeName && activeRoot) return;
  activeName = name;
  activeRoot = document.createElement('div');
  activeRoot.className = 'tab-view';
  content.replaceChildren(activeRoot);
  const view = views[name];
  if (view && view.mount) view.mount(activeRoot);
  if (view && view.render) view.render(activeRoot);
  if (name === 'report') loadReport(getState().followedScanId); // best effort
}

// ── poller (2s, self-rearming) + UI ticker (1s) ───────────────────────────

let pollArmed = false;
let autoFollowDone = false; // initial-load auto-follow fires at most once

async function pollOnce() {
  await refreshScans();
  const s = getState();
  // Initial-load ergonomics: follow the first running scan when nothing is
  // followed yet (same as the TUI's poll behavior). Once per page load:
  // after the user deliberately unfollows/deletes, polls must not re-grab.
  if (!s.followedScanId && !autoFollowDone) {
    const running = s.scans.find((sc) => sc.status === 'running');
    if (running) {
      autoFollowDone = true;
      followScan(running.id);
    }
  }
}

function armPoller() {
  if (pollArmed) return;
  pollArmed = true;
  const loop = async () => {
    try {
      await pollOnce();
    } catch (e) {
      console.error('poll failed', e);
    }
    setTimeout(loop, 2000);
  };
  setTimeout(loop, 0);
}

function armTicker() {
  setInterval(() => {
    if (chrome.tickChrome) chrome.tickChrome();
    chrome.renderChrome();
    if (activeRoot && views[activeName] && views[activeName].render) {
      views[activeName].render(activeRoot); // keeps durations ticking
    }
  }, 1000);
}

// ── store subscription ────────────────────────────────────────────────────

function renderAll(reason) {
  chrome.renderChrome();
  chrome.renderHelpModal();
  chrome.renderConnectModal();
  form.renderModal();
  const s = getState();
  const want = s.activeTab || 'scans';
  if (!TABS.includes(want)) {
    focusTab('scans');
    return;
  }
  activate(want);
  const view = views[activeName];
  if (view && view.render && activeRoot) view.render(activeRoot);
  if (reason === 'tab' && activeName === 'targets' && views.targets.focusFilter) {
    // tab focus, not filter hotkey — do not steal focus automatically
  }
}

// ── keyboard router ───────────────────────────────────────────────────────

function moveSelection(delta) {
  const s = getState();
  switch (s.activeTab) {
    case 'scans': {
      const q = (s.scansFilter || '').toLowerCase();
      const list = s.scans.filter((sc) => !q || (sc.id + ' ' + (sc.target || '')).toLowerCase().includes(q));
      if (list.length === 0) return;
      let idx = list.findIndex((sc) => sc.id === s.selectedScanId);
      if (idx === -1) idx = delta > 0 ? -1 : 0;
      idx = Math.min(Math.max(idx + delta, 0), list.length - 1);
      setState({ selectedScanId: list[idx].id }, 'key:move');
      break;
    }
    case 'targets': {
      const q = (s.targetsFilter || '').toLowerCase();
      const list = getSortedTargets(s.kg).filter((t) => !q || t.value.toLowerCase().includes(q));
      if (list.length === 0) return;
      let idx = list.findIndex((t) => t.value === s.selectedTargetKey);
      if (idx === -1) idx = delta > 0 ? -1 : 0;
      idx = Math.min(Math.max(idx + delta, 0), list.length - 1);
      setState({ selectedTargetKey: list[idx].value }, 'key:move');
      break;
    }
    case 'sitemap':
      sitemap.moveCursor(delta);
      break;
    case 'findings': {
      const rows = getAllFindings(s.kg, s.findingsStatusFilter);
      if (rows.length === 0) return;
      const keyOf = (r) => r.target + '\u0000' + r.finding;
      let idx = rows.findIndex((r) => keyOf(r) === s.selectedFindingKey);
      if (idx === -1) idx = delta > 0 ? -1 : 0;
      idx = Math.min(Math.max(idx + delta, 0), rows.length - 1);
      setState({ selectedFindingKey: keyOf(rows[idx]) }, 'key:move');
      break;
    }
    default:
      break;
  }
}

function cycleLogFilter() {
  const cur = getState().logFilter;
  const next = LOG_FILTERS[(LOG_FILTERS.indexOf(cur) + 1) % LOG_FILTERS.length];
  setState({ logFilter: next }, 'key:f');
}

function cycleFindingsFilter() {
  const cur = getState().findingsStatusFilter;
  const next = FINDINGS_STATUS_CYCLE[(FINDINGS_STATUS_CYCLE.indexOf(cur) + 1) % FINDINGS_STATUS_CYCLE.length];
  setState({ findingsStatusFilter: next }, 'key:s');
}

function cycleTab(delta) {
  const s = getState();
  const cur = TABS.indexOf(s.activeTab || 'scans');
  const next = TABS[(cur + delta + TABS.length) % TABS.length];
  focusTab(next);
}

function followSelectedScan() {
  const s = getState();
  if (s.selectedScanId) followScan(s.selectedScanId, s.activeTab === 'scans' ? 'scans' : '');
}

function jumpToTargetMap() {
  const s = getState();
  const targets = getSortedTargets(s.kg);
  const idx = targets.findIndex((t) => t.value === s.selectedTargetKey);
  setState({
    activeTab: 'sitemap',
    sitemapTargetIdx: idx >= 0 ? idx : s.sitemapTargetIdx,
    selectedTargetKey: s.selectedTargetKey,
    selectedNodeHost: s.selectedTargetKey,
    selectedNodePath: '/',
    sitemapGraphScope: 'target',
  }, 'key:enter');
}

function jumpToTargetTab(targetValue) {
  setState({ activeTab: 'targets', selectedTargetKey: targetValue }, 'key:enter');
}

function onKeyDown(e) {
  const s = getState();
  const el = document.activeElement;
  const inInput = el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT');
  const modalOpen = s.activeModal !== null;

  if (e.key === 'Escape') {
    if (modalOpen) {
      setState({ activeModal: null }, 'key:esc');
      return;
    }
    if (inInput) el.blur();
    return;
  }
  if (modalOpen) {
    // any further key dismisses the help overlay; other modals keep focus
    if (s.activeModal === 'help' && (e.key === '?' || e.key === 'q')) {
      setState({ activeModal: null }, 'key:esc');
    }
    return;
  }
  if (inInput) return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;

  const tab = s.activeTab || 'scans';
  switch (e.key) {
    case '1': focusTab('scans'); break;
    case '2': focusTab('logs'); break;
    case '3': focusTab('targets'); break;
    case '4': focusTab('sitemap'); break;
    case '5': focusTab('findings'); break;
    case '6': focusTab('report'); break;
    case 'Tab': cycleTab(e.shiftKey ? -1 : 1); break;
    case 'ArrowUp': case 'k': moveSelection(-1); break;
    case 'ArrowDown': case 'j': moveSelection(1); break;
    case ' ': case 'l': case 'ArrowRight':
      if (tab === 'sitemap') sitemap.toggleExpand();
      else if (tab === 'scans') followSelectedScan();
      break;
    case 'h': case 'ArrowLeft':
      if (tab === 'sitemap') sitemap.collapseOrParent();
      break;
    case 'Enter':
      if (tab === 'scans') followSelectedScan();
      else if (tab === 'targets') jumpToTargetMap();
      else if (tab === 'findings') {
        const rows = getAllFindings(s.kg, s.findingsStatusFilter);
        const row = rows.find((r) => r.target + '\u0000' + r.finding === s.selectedFindingKey);
        if (row) jumpToTargetTab(row.target);
      } else if (tab === 'sitemap') sitemap.toggleExpand();
      break;
    case 'm': setState({ revealSecrets: !s.revealSecrets }, 'key:m'); break;
    case 'x':
      if (tab === 'scans') { if (s.selectedScanId) stopScan(s.selectedScanId); }
      else if (tab === 'sitemap') sitemap.cycleFilter();
      break;
    case 't': if (tab === 'sitemap') sitemap.cycleTarget(); break;
    case 'f': cycleLogFilter(); break;
    case 'g': setState({ collapseSummaries: !s.collapseSummaries, expandedSummaries: new Set() }, 'key:g'); break;
    case 's': if (tab === 'findings') cycleFindingsFilter(); break;
    case '/':
      if (tab === 'scans' && views.scans.focusFilter) views.scans.focusFilter();
      else if (tab === 'targets' && views.targets.focusFilter) views.targets.focusFilter();
      e.preventDefault();
      break;
    case 'n': setState({ activeModal: 'new-scan' }, 'key:n'); break;
    case 'd': if (tab === 'scans' && s.selectedScanId) deleteScan(s.selectedScanId); break;
    case 'r': refreshScans(); break;
    case '?': setState({ activeModal: 'help' }, 'key:?'); break;
    case 'v': if (tab === 'sitemap') sitemap.toggleViewMode(); break;
    case 'a': if (tab === 'sitemap') sitemap.toggleScope(); break;
    case '0': if (tab === 'sitemap') sitemap.fitGraph(); break;
    case 'q':
      // no quit on the web — mirror TUI by closing any open UI
      if (s.activeModal) setState({ activeModal: null }, 'key:q');
      break;
    default:
      break;
  }
}

// ── boot ──────────────────────────────────────────────────────────────────

function boot() {
  chrome.mountChrome();
  form.mount();
  activate(getState().activeTab || 'scans');
  chrome.renderChrome();
  renderAll('boot');

  document.addEventListener('keydown', onKeyDown);
  window.addEventListener('beforeunload', abortStream);
  subscribe(renderAll);

  armPoller();
  armTicker();

  // Expose a tiny debug handle (browser console).
  window.__fs = { getState, setState, getApi };
}

boot();
