// actions.js — the action bus: single ApiClient owner + state mutations for
// network operations. Views import these; app.js orchestrates pollers/keys
// on top. Keeps views free of transport concerns and import cycles.

import { ApiClient } from './api.js';
import { getState, setState, appendLogs } from './state.js';

let api = new ApiClient();
let stopStream = null; // abort fn of the live SSE stream

api.onAuthError = () => {
  const s = getState();
  if (!s.authRequired || s.activeModal !== 'settings') {
    setState({ authRequired: true, activeModal: 'settings', settingsFocus: 'connection' }, 'auth');
  }
};

export function getApi() {
  return api;
}

export function toast(msg, isError = false) {
  const holder = document.getElementById('toast-holder');
  if (!holder) return;
  const el = document.createElement('div');
  el.className = 'toast' + (isError ? ' toast-error' : '');
  el.textContent = msg;
  holder.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

export function focusTab(name) {
  setState({ activeTab: name }, 'tab');
}

export async function refreshScans() {
  try {
    const scans = await api.listScans();
    setState({ scans, connDown: false }, 'poll');
    return scans;
  } catch (e) {
    if (e && e.status === 0) setState({ connDown: true }, 'poll');
    return getState().scans; // keep cached list on failure
  }
}

/** Switch the SSE stream to a scan: bump gen, abort prior stream, reset
 * per-scan state, start streaming. fromTab 'scans' also switches to Logs. */
export function followScan(id, fromTab = '') {
  const gen = getState().streamGen + 1;
  if (stopStream) stopStream();
  stopStream = null;

  const patch = {
    followedScanId: id,
    selectedScanId: id,
    streamGen: gen,
    finishedReportLine: '',
    reportMD: '',
    reportLoading: false,
    reportScrollTopPending: false,
    allLogs: [],
    kg: null,
  };
  if (fromTab === 'scans') patch.activeTab = 'logs';
  setState(patch, 'follow');

  stopStream = api.streamScan(id, gen, {
    onReset: (g) => {
      if (g !== getState().streamGen) return;
      setState({ allLogs: [], kg: null, finishedReportLine: '', reportMD: '' }, 'sse');
    },
    onLog: (g, entry) => {
      if (g !== getState().streamGen) return;
      appendLogs([entry]);
    },
    onKG: (g, snapshot) => {
      if (g !== getState().streamGen) return;
      setState({ kg: snapshot }, 'sse');
    },
    onFinished: (g, report) => {
      if (g !== getState().streamGen) return;
      setState({ finishedReportLine: report, reportScrollTopPending: true }, 'sse');
      loadReport(id);
    },
    onError: (g, error) => {
      if (g !== getState().streamGen) return;
      setState({ finishedReportLine: '✖ ' + error }, 'sse');
    },
    onStopped: (g) => {
      if (g !== getState().streamGen) return;
      setState({ finishedReportLine: '■ scan stopped' }, 'sse');
    },
    onTerminalError: (g, msg) => {
      if (g !== getState().streamGen) return;
      setState({ finishedReportLine: '✖ ' + msg }, 'sse');
    },
  });

  // Terminal scans already have their report on disk: fetch it directly so
  // the Report tab is populated without waiting for a replayed event.
  loadReportIfReady(id);
}

async function loadReportIfReady(id) {
  try {
    const scan = await api.getScan(id);
    if (scan && scan.report_ready) await loadReport(id);
  } catch {
    // scan may be gone; the SSE stream surfaces its own errors
  }
}

export async function loadReport(id) {
  if (!id) return;
  setState({ reportLoading: true }, 'report');
  try {
    const r = await api.getReport(id);
    if (getState().followedScanId !== id) return;
    setState({ reportLoading: false, reportMD: r.ready ? r.markdown : '' }, 'report');
  } catch (e) {
    // 0 = transport failure. Never leave reportLoading stuck, and never
    // reject: callers are fire-and-forget (SSE finished, report-tab activation).
    if (getState().followedScanId === id) setState({ reportLoading: false }, 'report');
  }
}

export async function stopScan(id) {
  try {
    await api.stopScan(id);
    await refreshScans();
  } catch (e) {
    toast(e.message || String(e), true);
  }
}

export async function deleteScan(id) {
  try {
    await api.deleteScan(id);
    const s = getState();
    const patch = {};
    if (s.selectedScanId === id) patch.selectedScanId = '';
    if (s.followedScanId === id) {
      if (stopStream) stopStream();
      stopStream = null;
      patch.followedScanId = '';
      patch.kg = null;
    }
    setState(patch, 'delete');
    await refreshScans();
  } catch (e) {
    toast(e.message || String(e), true);
  }
}

/** Create + start a scan. Resolves with the summary (form closes itself via
 * state), rejects with ApiError so the form can render 409/400 inline. */
export async function createScan(cfg) {
  const summary = await api.createScan(cfg);
  setState({ activeModal: null }, 'created');
  await refreshScans();
  followScan(summary.id, 'scans');
  return summary;
}

/** Verify reachability for the Connect modal. Closes the modal and toasts
 * on success; throws so the modal can show the error inline. */
export async function testConnect() {
  try {
    await api.listScans();
  } catch (e) {
    const statusEl = document.getElementById('connect-status');
    if (statusEl) statusEl.textContent = e && e.message ? e.message : String(e);
    toast(e.message || String(e), true);
    throw e;
  }
  setState({ connDown: false, authRequired: false, activeModal: null }, 'settings:connected');
  toast('Connected');
  await refreshScans();
  return true;
}

/** Ask the server to shut down gracefully (Settings modal two-step).
 * Resolves on 2xx: toasts and closes the modal. Rejects with ApiError so
 * the modal can show the error inline. */
export async function shutdownServer() {
  await api.shutdownServer();
  toast('Server shutting down…');
  setState({ activeModal: null }, 'shutdown');
}

/** Abort the live SSE stream (shutdown path). */
export function abortStream() {
  if (stopStream) stopStream();
  stopStream = null;
}
