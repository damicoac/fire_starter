// form.js — New Scan modal (port of src/tui/form.go): 15 fields in TUI order,
// prefilled from DEFAULT_SCAN_CONFIG, client-side validation mirroring
// scanForm.config(), and inline 400/409/503 errors without discarding input.
// The modal lives in the persistent #modal-new-scan containers, so listeners
// attach once (module flag) and events are delegated over re-rendered content.

import { DEFAULT_SCAN_CONFIG, getState, setState } from '/js/state.js';
import { escapeHTML } from '/js/format.js';
import { createScan, followScan } from '/js/actions.js';

const MAX_INPUT_LEN = 1024; // TUI textinput.CharLimit

// Field table — order mirrors scanForm.newScanForm (src/tui/form.go:55-69).
const FIELDS = [
  { key: 'target', label: 'Target', type: 'text', required: true },
  { key: 'provider', label: 'Provider', type: 'text', list: 'provider-list' },
  { key: 'model', label: 'Model', type: 'text' },
  { key: 'base_url', label: 'Base URL', type: 'text' },
  { key: 'max_iters', label: 'Max Iters', type: 'number' },
  { key: 'efficiency_mode', label: 'Efficiency Mode', type: 'bool' },
  { key: 'fresh_run', label: 'Fresh Run', type: 'bool' },
  { key: 'verbose', label: 'Verbose', type: 'bool' },
  { key: 'tls_skip_verify', label: 'TLS Skip Verify', type: 'bool' },
  { key: 'oob_public_host', label: 'OOB Public Host', type: 'text' },
  { key: 'db_path', label: 'DB Path', type: 'text' },
  { key: 'target_domains', label: 'Target Domains', type: 'text', placeholder: 'comma separated' },
  { key: 'ip_whitelist', label: 'IP Whitelist', type: 'text', placeholder: 'comma separated' },
  { key: 'rules_of_engagement', label: 'Rules of Engagement', type: 'textarea' },
  { key: 'credentials', label: 'Credentials', type: 'text', placeholder: 'user:pass, user:pass' },
];

const PROVIDERS = ['openai', 'anthropic', 'gemini', 'local'];

let mounted = false;
let lastOpen = false;
let draft = null;      // 15 editable keys; rebuilt from defaults when null
let errMsg = '';
let submitting = false;

// ── draft helpers ──────────────────────────────────────────────────────────

/** Flatten DEFAULT_SCAN_CONFIG into the 15 editable draft fields. */
function defaultDraft() {
  const d = DEFAULT_SCAN_CONFIG;
  return {
    target: d.target || '',
    provider: d.provider || '',
    model: d.model || '',
    base_url: d.base_url || '',
    max_iters: String(d.max_iters),
    efficiency_mode: !!d.efficiency_mode,
    fresh_run: !!d.fresh_run,
    verbose: !!d.verbose,
    tls_skip_verify: !!d.tls_skip_verify,
    oob_public_host: d.oob_public_host || '',
    db_path: d.db_path || '',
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
    max_iters: 0,
    efficiency_mode: false,
    fresh_run: false,
    verbose: false,
    tls_skip_verify: false,
    oob_public_host: '',
    db_path: '',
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
  cfg.db_path = get('db_path');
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
  const el = document.querySelector('#modal-new-scan-panel .form-err');
  if (el) el.innerHTML = errorHTML(extraHTML);
}

// ── events ─────────────────────────────────────────────────────────────────

function onInput(e) {
  const el = e.target;
  const k = el.dataset && el.dataset.field;
  if (!k || !draft || !(k in draft)) return;
  draft[k] = el.type === 'checkbox' ? el.checked : el.value;
}

async function onSubmit(e) {
  const form = e.target.closest('#new-scan-form');
  if (!form) return;
  e.preventDefault();
  if (submitting) return;

  const panel = document.getElementById('modal-new-scan-panel');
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
  if (e.target.closest('#form-cancel')) {
    setState({ activeModal: null }, 'form:cancel');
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
  const backdrop = document.getElementById('modal-new-scan');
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
  if (f.type === 'bool') {
    return (
      `<div class="form-row">` +
        `<label class="f-label" for="${id}">${label}</label>` +
        `<input type="checkbox" id="${id}" data-field="${f.key}"${draft[f.key] ? ' checked' : ''}>` +
      `</div>`
    );
  }
  if (f.type === 'textarea') {
    return (
      `<div class="form-row">` +
        `<label class="f-label" for="${id}">${label}</label>` +
        `<textarea id="${id}" data-field="${f.key}" maxlength="${MAX_INPUT_LEN}" rows="2">${escapeHTML(String(draft[f.key] ?? ''))}</textarea>` +
      `</div>`
    );
  }
  const list = f.list ? ` list="${f.list}"` : '';
  const ph = f.placeholder ? ` placeholder="${f.placeholder}"` : '';
  return (
    `<div class="form-row">` +
      `<label class="f-label" for="${id}">${label}</label>` +
      `<input type="${f.type}" id="${id}" data-field="${f.key}" maxlength="${MAX_INPUT_LEN}"${list}${ph} value="${escapeHTML(String(draft[f.key] ?? ''))}">` +
    `</div>`
  );
}

function populate(panel) {
  panel.innerHTML =
    '<h2>New Scan</h2>' +
    '<form id="new-scan-form" class="form-grid" novalidate>' +
      FIELDS.map(fieldRow).join('') +
      `<datalist id="provider-list">${PROVIDERS.map((p) => `<option value="${p}"></option>`).join('')}</datalist>` +
      '<div class="form-actions">' +
        '<button type="button" class="btn" id="form-cancel">Cancel</button>' +
        `<button type="submit" class="btn btn-primary" id="form-submit"${submitting ? ' disabled' : ''}>Submit</button>` +
      '</div>' +
      `<div class="form-err">${errorHTML()}</div>` +
    '</form>';
}

export function renderModal() {
  const backdrop = document.getElementById('modal-new-scan');
  const panel = document.getElementById('modal-new-scan-panel');
  if (!backdrop || !panel) return;

  const open = getState().activeModal === 'new-scan';
  backdrop.hidden = !open;

  if (!open) {
    if (lastOpen) {
      // open → closed (submit accepted, cancel, Escape, or follow-existing):
      // reset the draft so the next open starts from DEFAULT_SCAN_CONFIG.
      draft = null;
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
    populate(panel);
  }
  lastOpen = true;
}
