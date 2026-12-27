// settings.js — unified Settings modal: Connection (server URL),
// Scan (the former New Scan form), and Server Control (two-step graceful
// shutdown). Absorbs the old form.js and the connect modal from chrome.js.
// The panel lives in the persistent #modal-settings containers, so listeners
// attach once (module flag) and events are delegated over re-rendered
// content; while open the panel DOM is left untouched so in-progress typing
// and focus survive re-renders (1s ticker, SSE, polls).

import { DEFAULT_SCAN_CONFIG, getState, setState } from '/js/state.js';
import { escapeHTML } from '/js/format.js';
import { createScan, followScan, getApi, testConnect, shutdownServer } from '/js/actions.js';
import { normalizeBaseURL } from '/js/api.js';

const MAX_INPUT_LEN = 1024; // input cap kept from the terminal client

// Field table — grouped for the Settings modal; order within each group
// mirrors the original scanForm.newScanForm. db_uri is gone: the server
// force-overrides it (WithEnforceDBURI("")), so the field was dead weight.
const FIELDS = [
  { key: 'target', label: 'Target', type: 'text', required: true, group: 'Target' },
  { key: 'provider', label: 'Provider', type: 'text', list: 'provider-list', group: 'Engine' },
  { key: 'model', label: 'Model', type: 'text', group: 'Engine' },
  { key: 'base_url', label: 'LLM Provider URL', type: 'text', group: 'Engine', placeholderFor: providerURLPlaceholder, hint: 'OpenAI-compatible endpoint the scan engine calls for model access. Blank = provider default: https://openrouter.ai/api/v1 for openrouter, http://127.0.0.1:11434/v1 for local/Ollama. This is NOT the fire_starter server.' },
  { key: 'api_key', label: 'LLM API Key', type: 'password', group: 'Engine', placeholder: 'sk-... (optional)', hint: 'API key for the LLM provider above. Blank = server env OPENROUTER_API_KEY.' },
  { key: 'max_iters', label: 'Max Iters', type: 'number', group: 'Engine' },
  { key: 'target_domains', label: 'Target Domains', type: 'text', placeholder: 'comma separated', group: 'Scope' },
  { key: 'ip_whitelist', label: 'IP Whitelist', type: 'text', placeholder: 'comma separated', group: 'Scope' },
  { key: 'rules_of_engagement', label: 'Rules of Engagement', type: 'textarea', group: 'Scope' },
  { key: 'efficiency_mode', label: 'Efficiency Mode', type: 'bool', group: 'Run options' },
  { key: 'fresh_run', label: 'Fresh Run', type: 'bool', group: 'Run options' },
  { key: 'verbose', label: 'Verbose', type: 'bool', group: 'Run options' },
  { key: 'tls_skip_verify', label: 'TLS Skip Verify', type: 'bool', group: 'Run options' },
  { key: 'oob_public_host', label: 'OOB Public Host', type: 'text', group: 'Advanced' },
  { key: 'credentials', label: 'Credentials', type: 'text', placeholder: 'user:pass, user:pass', group: 'Advanced' },
];

const PROVIDERS = ['openrouter', 'local'];
const SHUTDOWN_CONFIRM_MS = 3000;

/** Placeholder for the LLM Provider URL field: shows the endpoint the server
 * resolves when the field is blank (workflow.go normalizeBaseURL defaults),
 * so "Blank = provider default" is never a mystery. */
function providerURLPlaceholder() {
  const p = String(draft.provider || '').trim().toLowerCase();
  if (p === 'local' || p === 'ollama') return 'http://127.0.0.1:11434/v1 (blank = default)';
  if (p === 'openrouter' || p === '') return 'https://openrouter.ai/api/v1 (blank = default)';
  return 'OpenAI-compatible base URL (blank = provider default)';
}

let mounted = false;
let lastOpen = false;
let draft = null;        // editable scan-form keys; rebuilt from defaults when null
let touched = new Set(); // draft keys the user edited since the modal opened
let errMsg = '';
let submitting = false;
let confirmArmed = false; // shutdown two-step state
let confirmTimer = null;

// ── draft helpers ──────────────────────────────────────────────────────────

/** Flatten a wire config (the api.ScanConfig JSON shape served by
 * GET /api/v1/config/defaults) into the editable draft keys — the same
 * mapping defaultDraft() applies to the DEFAULT_SCAN_CONFIG literal. */
function configToDraft(cfg) {
  const c = cfg || {};
  return {
    target: c.target || '',
    provider: c.provider || '',
    model: c.model || '',
    base_url: c.base_url || '',
    api_key: c.api_key || '',
    max_iters: String(c.max_iters ?? 50),
    efficiency_mode: !!c.efficiency_mode,
    fresh_run: !!c.fresh_run,
    verbose: !!c.verbose,
    tls_skip_verify: !!c.tls_skip_verify,
    oob_public_host: c.oob_public_host || '',
    target_domains: (c.target_domains || []).join(','),
    ip_whitelist: (c.ip_whitelist || []).join(','),
    rules_of_engagement: c.rules_of_engagement || '',
    credentials: (c.credentials || []).map((x) => `${x.username}:${x.password}`).join(','),
  };
}

/** Fill untouched form fields from the server's config defaults
 * (GET /api/v1/config/defaults via the ApiClient). The DEFAULT_SCAN_CONFIG
 * literal in state.js stays the offline fallback: on fetch failure, or for
 * fields the user already touched, nothing changes. Runs after the first
 * populate and updates inputs in place (no re-render, no focus steal). */
async function adoptServerDefaults(panel) {
  let defaults;
  try {
    defaults = await getApi().getConfigDefaults();
  } catch {
    return; // unreachable server: the literal defaults already populate the draft
  }
  if (!draft || !panel || getState().activeModal !== 'settings') return;
  const merged = configToDraft(defaults);
  for (const k of Object.keys(merged)) {
    if (!touched.has(k)) draft[k] = merged[k];
  }
  fillUntouchedInputs(panel);
}

/** Push draft values into inputs the user has not touched, writing only
 * where the value actually differs so focus and caret survive. */
function fillUntouchedInputs(panel) {
  panel.querySelectorAll('[data-field]').forEach((el) => {
    const k = el.dataset.field;
    if (!(k in draft) || touched.has(k)) return;
    if (el.type === 'checkbox') {
      const v = !!draft[k];
      if (el.checked !== v) el.checked = v;
    } else {
      const v = String(draft[k] ?? '');
      if (el.value !== v) el.value = v;
    }
  });
  const prov = panel.querySelector('[data-field="provider"]');
  if (prov) {
    const bu = prov.closest('form')?.querySelector('#nf-base_url');
    if (bu) bu.placeholder = providerURLPlaceholder();
  }
}

/** Flatten DEFAULT_SCAN_CONFIG into the editable draft fields. */
function defaultDraft() {
  const d = DEFAULT_SCAN_CONFIG;
  return {
    target: d.target || '',
    provider: d.provider || '',
    model: d.model || '',
    base_url: d.base_url || '',
    api_key: d.api_key || '',
    max_iters: String(d.max_iters),
    efficiency_mode: !!d.efficiency_mode,
    fresh_run: !!d.fresh_run,
    verbose: !!d.verbose,
    tls_skip_verify: !!d.tls_skip_verify,
    oob_public_host: d.oob_public_host || '',
    target_domains: (d.target_domains || []).join(','),
    ip_whitelist: (d.ip_whitelist || []).join(','),
    rules_of_engagement: d.rules_of_engagement || '',
    credentials: (d.credentials || []).map((c) => `${c.username}:${c.password}`).join(','),
  };
}

function syncDraftFromDOM(panel) {
  if (!draft || !panel) return;
  panel.querySelectorAll('[data-field]').forEach((el) => {
    const k = el.dataset.field;
    if (!(k in draft)) return;
    draft[k] = el.type === 'checkbox' ? el.checked : el.value;
  });
}

// ── validation + config build (port of scanForm.config) ────────────────────

function splitList(v) {
  return v.split(',').map((p) => p.trim()).filter((p) => p !== '');
}

function buildConfig() {
  const get = (k) => String(draft[k] ?? '').trim();
  const cfg = {
    target: '',
    provider: '',
    model: '',
    base_url: '',
    api_key: '',
    max_iters: 0,
    efficiency_mode: false,
    fresh_run: false,
    verbose: false,
    tls_skip_verify: false,
    oob_public_host: '',
    target_domains: [],
    ip_whitelist: [],
    rules_of_engagement: '',
    credentials: [],
  };

  cfg.target = get('target');
  if (cfg.target === '') return { error: 'target is required' };

  cfg.provider = get('provider');
  cfg.model = get('model');
  cfg.base_url = get('base_url');
  cfg.api_key = get('api_key');

  const iters = get('max_iters');
  if (iters !== '') {
    if (!/^[+-]?\d+$/.test(iters)) return { error: 'max_iters must be an integer' };
    cfg.max_iters = parseInt(iters, 10);
  }

  cfg.efficiency_mode = !!draft.efficiency_mode;
  cfg.fresh_run = !!draft.fresh_run;
  cfg.verbose = !!draft.verbose;
  cfg.tls_skip_verify = !!draft.tls_skip_verify;

  cfg.oob_public_host = get('oob_public_host');
  cfg.target_domains = splitList(get('target_domains'));
  cfg.ip_whitelist = splitList(get('ip_whitelist'));
  cfg.rules_of_engagement = get('rules_of_engagement');

  for (const pair of splitList(get('credentials'))) {
    const i = pair.indexOf(':'); // split on the FIRST colon
    if (i === -1 || pair.slice(0, i) === '') {
      return { error: 'credentials must be user:pass pairs (comma separated)' };
    }
    cfg.credentials.push({ username: pair.slice(0, i), password: pair.slice(i + 1) });
  }

  return { cfg };
}

// ── error display (in-place; never rebuilds inputs) ────────────────────────

function errorHTML(extraHTML = '') {
  if (!errMsg) return '';
  return escapeHTML(errMsg) + extraHTML;
}

function showError(msg, extraHTML = '') {
  errMsg = msg;
  // The panel holds several .form-err blocks (connection, form, shutdown);
  // scan-form validation belongs in the form's own.
  const el = document.querySelector('#modal-settings-panel #new-scan-form .form-err');
  if (el) el.innerHTML = errorHTML(extraHTML);
}

// ── connection section (moved from chrome.js submitConnect) ────────────────

function submitConnect() {
  const urlInput = document.getElementById('connect-url');
  if (!urlInput) return;
  const status = document.getElementById('connect-status');
  if (status) status.textContent = '';

  const normalized = normalizeBaseURL(urlInput.value);
  if (normalized === null) {
    if (status) status.textContent = 'Invalid URL (must start http:// or https://)';
    return;
  }

  const api = getApi();
  api.setBaseURL(normalized);

  // testConnect() (actions): lists scans, toasts + closes this modal on
  // success, writes the failure to #connect-status otherwise.
  try {
    const p = testConnect();
    if (p && typeof p.catch === 'function') p.catch(() => {});
  } catch {
    /* surfaced by the coordinator */
  }
}

// ── server control (two-step graceful shutdown) ────────────────────────────

function disarmShutdown() {
  confirmArmed = false;
  if (confirmTimer) {
    clearTimeout(confirmTimer);
    confirmTimer = null;
  }
  const btn = document.getElementById('shutdown-btn');
  if (btn) btn.textContent = 'Shutdown Server';
}

function onShutdownClick() {
  if (!confirmArmed) {
    confirmArmed = true;
    const btn = document.getElementById('shutdown-btn');
    if (btn) btn.textContent = 'Confirm Shutdown';
    confirmTimer = setTimeout(disarmShutdown, SHUTDOWN_CONFIRM_MS);
    return;
  }
  disarmShutdown();
  const btn = document.getElementById('shutdown-btn');
  if (btn) btn.disabled = true;
  shutdownServer().catch((err) => {
    if (btn) btn.disabled = false;
    const status = document.getElementById('shutdown-status');
    if (status) status.textContent = (err && err.message) || String(err);
  });
}

// ── events ─────────────────────────────────────────────────────────────────

function onInput(e) {
  const el = e.target;
  const k = el.dataset && el.dataset.field;
  if (!k || !draft || !(k in draft)) return; // connect inputs carry no data-field
  touched.add(k);
  draft[k] = el.type === 'checkbox' ? el.checked : el.value;
  if (k === 'provider') {
    // Keep the LLM Provider URL placeholder in sync with the selected
    // provider without re-rendering (a re-render would steal focus).
    const bu = el.closest('form')?.querySelector('#nf-base_url');
    if (bu) bu.placeholder = providerURLPlaceholder();
  }
}

async function onSubmit(e) {
  const form = e.target.closest('#new-scan-form');
  if (!form) return;
  e.preventDefault();
  if (submitting) return;

  const panel = document.getElementById('modal-settings-panel');
  syncDraftFromDOM(panel);
  errMsg = '';

  const { cfg, error } = buildConfig();
  if (error) {
    showError(error);
    return;
  }

  submitting = true;
  const submitBtn = panel && panel.querySelector('#form-submit');
  if (submitBtn) submitBtn.disabled = true;
  try {
    await createScan(cfg); // resolves → actions closes the modal via state
  } catch (err) {
    const existing = err && err.body && err.body.existing_id;
    if (existing) {
      showError(
        err.message || 'scan already exists',
        ` <button type="button" class="btn" id="follow-existing" data-id="${escapeHTML(existing)}">Follow existing scan (${escapeHTML(existing)})</button>`,
      );
    } else {
      showError((err && err.message) || String(err));
    }
  } finally {
    submitting = false;
    if (submitBtn) submitBtn.disabled = false;
  }
}

function onClick(e) {
  if (e.target.closest('#settings-close')) {
    setState({ activeModal: null }, 'form:close');
    return;
  }
  if (e.target.closest('#form-cancel')) {
    setState({ activeModal: null }, 'form:cancel');
    return;
  }
  if (e.target.closest('#connect-test')) {
    submitConnect();
    return;
  }
  if (e.target.closest('#shutdown-btn')) {
    onShutdownClick();
    return;
  }
  const followBtn = e.target.closest('#follow-existing');
  if (followBtn && followBtn.dataset.id) {
    setState({ activeModal: null }, 'form:follow-existing');
    followScan(followBtn.dataset.id, 'scans');
  }
}

export function mount() {
  if (mounted) return;
  const backdrop = document.getElementById('modal-settings');
  if (!backdrop) return;
  mounted = true;
  backdrop.addEventListener('submit', onSubmit); // bubbles from the form
  backdrop.addEventListener('input', onInput);
  backdrop.addEventListener('click', onClick);
}

// ── modal rendering ────────────────────────────────────────────────────────

function fieldRow(f) {
  const id = `nf-${f.key}`;
  const label = f.required
    ? `${f.label} <span class="req">*</span>`
    : f.label;
  const hint = f.hint ? `<div class="f-hint">${escapeHTML(f.hint)}</div>` : '';
  if (f.type === 'bool') {
    return (
      `<div class="form-row">` +
        `<label class="f-label" for="${id}">${label}</label>` +
        `<input type="checkbox" id="${id}" data-field="${f.key}"${draft[f.key] ? ' checked' : ''}>` +
      `</div>` + hint
    );
  }
  if (f.type === 'textarea') {
    return (
      `<div class="form-row">` +
        `<label class="f-label" for="${id}">${label}</label>` +
        `<textarea id="${id}" data-field="${f.key}" maxlength="${MAX_INPUT_LEN}" rows="2">${escapeHTML(String(draft[f.key] ?? ''))}</textarea>` +
      `</div>` + hint
    );
  }
  const list = f.list ? ` list="${f.list}"` : '';
  const phText = f.placeholderFor ? f.placeholderFor() : f.placeholder;
  const ph = phText ? ` placeholder="${escapeHTML(phText)}"` : '';
  const ac = f.type === 'password' ? ' autocomplete="off"' : '';
  return (
    `<div class="form-row">` +
      `<label class="f-label" for="${id}">${label}</label>` +
      `<input type="${f.type}" id="${id}" data-field="${f.key}" maxlength="${MAX_INPUT_LEN}"${list}${ph}${ac} value="${escapeHTML(String(draft[f.key] ?? ''))}">` +
    `</div>` + hint
  );
}

/** Render the scan form fields with a `<h3 class="settings-h">` header
 * whenever the field's group changes. */
function groupedFieldRows() {
  let html = '';
  let group = '';
  for (const f of FIELDS) {
    if (f.group !== group) {
      group = f.group;
      html += `<h3 class="settings-h">${escapeHTML(group)}</h3>`;
    }
    html += fieldRow(f);
  }
  return html;
}

function populate(panel) {
  const api = getApi();
  panel.innerHTML =
    `<h2>Settings<button type="button" class="modal-close" id="settings-close" aria-label="Close settings">×</button></h2>` +

    `<h3 class="settings-h">Connection</h3>` +
    `<div class="form-grid">` +
      `<div class="form-row">` +
        `<label class="f-label" for="connect-url">Server URL</label>` +
        `<input type="text" id="connect-url" value="${escapeHTML(api.baseURL)}"` +
               ` placeholder="http://host:port (empty = default)" autocomplete="url" spellcheck="false">` +
      `</div>` +
      `<div class="f-hint">Where this dashboard finds the fire_starter REST API. Defaults to http://localhost:8765 for local pages (all loopback spellings work), or this page's origin for remote deployments. Not the LLM endpoint.</div>` +
    `</div>` +
    `<div class="form-actions">` +
      `<button class="btn" type="button" id="connect-test">Test &amp; Save</button>` +
    `</div>` +
    `<div class="form-err" id="connect-status"></div>` +

    `<h3 class="settings-h">Scan</h3>` +
    `<form id="new-scan-form" class="form-grid" novalidate>` +
      groupedFieldRows() +
      `<datalist id="provider-list">${PROVIDERS.map((p) => `<option value="${p}"></option>`).join('')}</datalist>` +
      `<div class="form-actions">` +
        `<button type="button" class="btn" id="form-cancel">Cancel</button>` +
        `<button type="submit" class="btn btn-primary" id="form-submit"${submitting ? ' disabled' : ''}>Start Scan</button>` +
      `</div>` +
      `<div class="form-err">${errorHTML()}</div>` +
    `</form>` +

    `<h3 class="settings-h">Server Control</h3>` +
    `<div class="form-grid">` +
      `<div class="form-row">` +
        `<span class="f-muted">Gracefully stops all running scans and shuts the server down.</span>` +
      `</div>` +
    `</div>` +
    `<div class="form-actions">` +
      `<button type="button" class="btn btn-danger" id="shutdown-btn">Shutdown Server</button>` +
    `</div>` +
    `<div class="form-err" id="shutdown-status"></div>`;
}

export function renderModal() {
  const backdrop = document.getElementById('modal-settings');
  const panel = document.getElementById('modal-settings-panel');
  if (!backdrop || !panel) return;

  const open = getState().activeModal === 'settings';
  backdrop.hidden = !open;

  if (!open) {
    if (lastOpen) {
      // open → closed (submit accepted, cancel, Escape, or follow-existing):
      // reset the draft so the next open starts from DEFAULT_SCAN_CONFIG.
      draft = null;
      touched = new Set();
      errMsg = '';
      submitting = false;
    }
    lastOpen = false;
    return;
  }

  if (!lastOpen) {
    // closed → open: populate once; later renders leave the DOM alone so
    // typing focus and caret survive unrelated state changes (ticker, SSE).
    if (!draft) draft = defaultDraft();
    errMsg = '';
    disarmShutdown();
    populate(panel);
    // Refresh untouched fields from the server's live defaults (async;
    // touched-field tracking keeps it from clobbering in-progress typing).
    adoptServerDefaults(panel);
    const focus = getState().settingsFocus;
    const el = focus === 'connection'
      ? panel.querySelector('#connect-url')
      : panel.querySelector('#nf-target');
    if (el) el.focus();
  }
  lastOpen = true;
}
