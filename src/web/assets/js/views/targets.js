// views/targets.js — Targets tab: 45/55 split of the sorted target list and
// the phase/secrets inspector (ports, vulns, tokens, credentials).

import { getState, setState, getSortedTargets, getTargetVulns } from '/js/state.js';
import {
  escapeHTML,
  PHASE_ORDER,
  PHASE_SHORT,
  phaseColorVar,
  severityLabel,
  severityColorVar,
  statusColorVar,
} from '/js/format.js';
import { toast } from '/js/actions.js';

// TUI badgeTextForeground: these bright ANSI fills render #000 text.
const BRIGHT_FILLS = new Set(['--green', '--orange', '--yellow', '--yellow-bright', '--gray-light', '--cyan', '--chat-blue', '--pink']);

let refs = null;
let curSorted = [];   // sorted targets backing the current render (map-button index lookup)
let curTokens = [];   // tokens of the inspected target (click-to-copy lookup)
let lastSelectedKey = ''; // scroll-into-view only when the selection moves

function badgeHTML(colorVar, label) {
  const dark = BRIGHT_FILLS.has(colorVar);
  return `<span class="badge${dark ? ' b-dark' : ''}" style="background:var(${colorVar})">${escapeHTML(label)}</span>`;
}
function phaseBadgeHTML(phase) {
  const p = phase || '';
  return badgeHTML(phaseColorVar(p), PHASE_SHORT[p] || p);
}
function severityBadgeHTML(sev) {
  return badgeHTML(severityColorVar(sev), severityLabel(sev));
}
function statusBadgeHTML(status) {
  const label = String(status || '').trim().toLowerCase();
  return badgeHTML(statusColorVar(label), label);
}
function grayBadgeHTML(label) {
  return badgeHTML('--gray-light', label);
}

function counterPill(label, n, colorVar, darkText) {
  return `<span class="counter-pill"${darkText ? ' style="background:var(' + colorVar + ');color:#000"' : ' style="background:var(' + colorVar + ')"'}>${label} ${n}</span>`;
}

function vulnCount(kg, value) {
  return getTargetVulns(kg, value).length;
}

function targetRowHTML(t, kg) {
  const sep = '<span class="f-muted">│</span>';
  const hostColor = t.type === 'ip' ? '--green' : '--blue';
  const parts = [
    phaseBadgeHTML(t.current_phase),
    `<span class="f-bold" style="color:var(${hostColor})">${escapeHTML(t.value)}</span>`,
    `<span class="f-muted">score ${Number(t.score) || 0}</span>`,
    counterPill('P', (t.open_ports || []).length, '--blue', false),
    counterPill('V', vulnCount(kg, t.value), '--red', false),
    counterPill('C', (t.credentials || []).length, '--yellow', true),
    counterPill('T', (t.tokens || []).length, '--purple', false),
  ];
  return parts.join(` ${sep} `);
}

function portsHTML(t) {
  const ports = t.open_ports || [];
  if (ports.length === 0) return 'None';
  const ps = t.port_services;
  if (ps && typeof ps === 'object' && !Array.isArray(ps)) {
    return ports
      .map((p) => (ps[p] ? `${p} (${escapeHTML(String(ps[p]))})` : String(p)))
      .join(', ');
  }
  return ports.join(', ');
}

function vulnsHTML(kg, t) {
  const vulns = getTargetVulns(kg, t.value);
  return vulns
    .map((v) => {
      if (v.candidate) {
        return `<div class="vuln-line"><span>[${grayBadgeHTML('candidate')}]</span> ${escapeHTML(v.summary)}</div>`;
      }
      return `<div class="vuln-line"><span>[${statusBadgeHTML(v.Status)} ${severityBadgeHTML(v.Severity)}]</span> ${escapeHTML(v.Finding)}</div>`;
    })
    .join('');
}

function tokensHTML(t, revealSecrets) {
  curTokens = t.tokens || [];
  return curTokens
    .map((token, i) => {
      const text = String(token);
      const shown = revealSecrets ? text : text.slice(0, 24) + (text.length > 24 ? '…' : '');
      const title = revealSecrets ? ` title="${escapeHTML(text)}"` : '';
      return `<li class="secret-masked" data-tok-i="${i}"${title}>• ${escapeHTML(shown)}</li>`;
    })
    .join('');
}

function credsHTML(t, revealSecrets) {
  return (t.credentials || [])
    .map((c) => `<li>• ${escapeHTML(c.username)}:${revealSecrets ? escapeHTML(c.password) : '••••••'}</li>`)
    .join('');
}

function inspectorHTML(s, kg, t) {
  const phase = t.current_phase || '';
  let phaseIdx = PHASE_ORDER.indexOf(phase);
  if (phaseIdx < 0) phaseIdx = 0;
  const pct = (phaseIdx / (PHASE_ORDER.length - 1)) * 100;

  let html =
    `<h3 class="insp-title"><span class="host">${escapeHTML(t.value)}</span>` +
    phaseBadgeHTML(phase) +
    '<button type="button" class="btn" id="view-in-map">View in Network Map →</button></h3>' +
    `<div class="f-muted">Type: ${escapeHTML(t.type || '')}   Score: ${Number(t.score) || 0}</div>` +
    `<div style="display:flex;align-items:center;gap:6px">` +
    `<span class="f-muted">${escapeHTML(PHASE_SHORT[phase] || phase)}</span>` +
    '<div class="progress-track" style="flex:1">' +
    `<div class="progress-fill" style="width:${pct}%;background:var(${phaseColorVar(phase)})"></div>` +
    '</div></div>';

  const ports = portsHTML(t);
  if (ports !== 'None' || (t.open_ports || []).length > 0) {
    html += `<section><h4 class="sec-ports">Open Ports</h4><div>${ports}</div></section>`;
  }
  const vulns = vulnsHTML(kg, t);
  if (vulns) {
    html += `<section><h4 class="sec-vulns">Vulnerabilities</h4>${vulns}</section>`;
  }
  if ((t.tokens || []).length > 0) {
    html += `<section><h4 class="sec-tokens">Tokens / Cookies</h4><ul>${tokensHTML(t, s.revealSecrets)}</ul></section>`;
  }
  if ((t.credentials || []).length > 0) {
    const btnLabel = s.revealSecrets ? 'Hide secrets (m)' : 'Reveal secrets (m)';
    html +=
      `<section><h4 class="sec-creds">Credentials <button type="button" class="btn" id="reveal-secrets">${btnLabel}</button></h4>` +
      `<ul>${credsHTML(t, s.revealSecrets)}</ul></section>`;
  }
  return html;
}

export function mount(root) {
  if (root.dataset.jsMounted === 'targets' && refs && refs.top.isConnected) return;
  root.dataset.jsMounted = 'targets';
  root.innerHTML = '';

  const top = document.createElement('div');
  top.className = 'tab-view';

  const split = document.createElement('div');
  split.className = 'split-h';

  const left = document.createElement('div');
  left.className = 'pane pane-left w45';
  left.style.cssText = 'display:flex;flex-direction:column;overflow:hidden';

  const header = document.createElement('div');
  header.className = 'pane-header';
  header.innerHTML =
    '<span class="title">Targets</span>' +
    '<span class="legend">P ports · V vulns · C creds · T tokens</span>' +
    '<span class="spacer"></span>' +
    '<input id="target-filter" class="filter-input" type="text" placeholder="/ filter" spellcheck="false">';

  const list = document.createElement('div');
  list.id = 'target-list';
  list.style.cssText = 'flex:1;overflow-y:auto;min-height:0';

  left.append(header, list);

  const inspector = document.createElement('div');
  inspector.id = 'target-inspector';
  inspector.className = 'pane pane-right inspector';

  split.append(left, inspector);
  top.appendChild(split);
  root.appendChild(top);

  refs = {
    top,
    filter: header.querySelector('#target-filter'),
    list,
    inspector,
  };

  refs.filter.addEventListener('input', () => {
    const v = refs.filter.value;
    if (getState().targetsFilter !== v) setState({ targetsFilter: v }, 'targets:filter');
  });

  // Double-click-to-open via two rapid clicks on the same row. The list
  // re-renders (innerHTML replace) on every selection change, so the browser
  // never synthesizes a native dblclick here — detect it on this stable
  // container instead.
  let openKey = '';
  let openAt = 0;
  list.addEventListener('click', (ev) => {
    const row = ev.target.closest('.list-row[data-key]');
    if (!row) return;
    setState({ selectedTargetKey: row.dataset.key }, 'targets:select');
    const now = Date.now();
    if (row.dataset.key === openKey && now - openAt < 400) {
      openKey = '';
      openAt = 0;
      let idx = curSorted.findIndex((t) => t.value === row.dataset.key);
      if (idx < 0) idx = 0;
      setState({ selectedTargetKey: row.dataset.key, sitemapTargetIdx: idx, activeTab: 'sitemap' }, 'targets:map');
      return;
    }
    openKey = row.dataset.key;
    openAt = now;
  });

  // Inspector content is replaced wholesale on render; delegate on the pane.
  inspector.addEventListener('click', (ev) => {
    if (ev.target.closest('#view-in-map')) {
      const key = getState().selectedTargetKey;
      let idx = curSorted.findIndex((t) => t.value === key);
      if (idx < 0) idx = 0;
      setState({ selectedTargetKey: key, sitemapTargetIdx: idx, activeTab: 'sitemap' }, 'targets:map');
      return;
    }
    if (ev.target.closest('#reveal-secrets')) {
      setState({ revealSecrets: !getState().revealSecrets }, 'key:m');
      return;
    }
    const tok = ev.target.closest('li[data-tok-i]');
    if (tok) {
      const token = curTokens[Number(tok.dataset.tokI)];
      if (token !== undefined) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(token).then(
            () => toast('Copied'),
            () => toast('Copy failed', true),
          );
        } else {
          toast('Copy failed', true);
        }
      }
    }
  });

  curSorted = [];
  curTokens = [];
  lastSelectedKey = '';
}

export function focusFilter() {
  if (!refs) return;
  refs.filter.scrollIntoView({ block: 'nearest' });
  refs.filter.focus();
}

export function render(root) {
  if (!refs || !refs.top.isConnected) mount(root);
  let s = getState();

  if (refs.filter.value !== s.targetsFilter) refs.filter.value = s.targetsFilter;

  const filter = s.targetsFilter.trim().toLowerCase();
  const visible = curSorted = getSortedTargets(s.kg).filter(
    (t) => !filter || String(t.value).toLowerCase().includes(filter),
  );

  if (!s.selectedTargetKey && visible.length > 0) {
    setState({ selectedTargetKey: visible[0].value }, 'targets:autoselect');
    s = getState();
  }

  const selected = visible.find((t) => t.value === s.selectedTargetKey) || null;

  const prevScroll = refs.list.scrollTop;
  if (visible.length === 0) {
    refs.list.innerHTML = '<div class="empty-state">No targets discovered yet.</div>';
  } else {
    refs.list.innerHTML = visible
      .map((t) => {
        const sel = t.value === s.selectedTargetKey ? ' selected' : '';
        return `<div class="list-row${sel}" data-key="${escapeHTML(t.value)}">${targetRowHTML(t, s.kg)}</div>`;
      })
      .join('');
  }
  refs.list.scrollTop = prevScroll;

  if (selected && s.selectedTargetKey !== lastSelectedKey) {
    const row = refs.list.querySelector('.list-row.selected');
    if (row) row.scrollIntoView({ block: 'nearest' });
  }
  lastSelectedKey = s.selectedTargetKey;

  refs.inspector.innerHTML = selected ? inspectorHTML(s, s.kg, selected) : '';
}
