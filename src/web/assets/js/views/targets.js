// views/targets.js — Targets tab: 45/55 split of the sorted target list and
// the phase/secrets inspector (ports, vulns, tokens, credentials).

import { getState, setState, getSortedTargets, getTargetVulns } from '/js/state.js';
import {
  escapeHTML,
  PHASE_ORDER,
  PHASE_SHORT,
  phaseColorVar,
  severityColorVar,
  badgeHTML,
  phaseBadgeHTML,
  severityBadgeHTML,
  statusBadgeHTML,
} from '/js/format.js';
import { toast } from '/js/actions.js';
import {
  createDblClickTracker,
  focusFilterInput,
  syncFilterInput,
} from '/js/dom.js';

let refs = null;
let curTokens = [];   // tokens of the inspected target (click-to-copy lookup)
let lastSelectedKey = ''; // scroll-into-view only when the selection moves

/** Targets matching the current filter; shared with app.js keyboard navigation. */
export function filteredTargets(s) {
  const filter = (s.targetsFilter || '').trim().toLowerCase();
  return getSortedTargets(s.kg).filter(
    (t) => !filter || String(t.value).toLowerCase().includes(filter),
  );
}

/** Switch to the Network Map focused on targetValue (using unfiltered KG index). */
export function jumpToTargetMap(targetValue, reason = 'targets:map') {
  const s = getState();
  const key = targetValue || s.selectedTargetKey;
  const all = getSortedTargets(s.kg);
  const idx = all.findIndex((t) => t.value === key);
  setState({
    activeTab: 'sitemap',
    sitemapTargetIdx: idx >= 0 ? idx : s.sitemapTargetIdx,
    selectedTargetKey: key,
    selectedNodeHost: key,
    selectedNodePath: '/',
    sitemapGraphScope: 'target',
  }, reason);
}

function grayBadgeHTML(label) {
  return badgeHTML('--gray-light', label);
}

function counterPill(label, n, colorVar, darkText) {
  return `<span class="counter-pill"${darkText ? ' style="background:var(' + colorVar + ');color:#000"' : ' style="background:var(' + colorVar + ')"'}>${label} ${n}</span>`;
}

function targetRowHTML(t, kg) {
  const hostColor = t.type === 'ip' ? '--green' : '--blue';
  return (
    '<div class="row-main">' +
      phaseBadgeHTML(t.current_phase) +
      `<span class="tgt-host f-bold" style="color:var(${hostColor})">${escapeHTML(t.value)}</span>` +
      '<span class="row-actions"><button class="btn" data-act="map">Map →</button></span>' +
    '</div>' +
    '<div class="row-sub">' +
      counterPill('P', (t.open_ports || []).length, '--blue', false) +
      counterPill('V', getTargetVulns(kg, t.value).length, '--red', false) +
      counterPill('C', (t.credentials || []).length, '--yellow', true) +
      counterPill('T', (t.tokens || []).length, '--purple', false) +
      `<span class="tgt-score f-muted">score ${Number(t.score) || 0}</span>` +
    '</div>'
  );
}

function vulnItemsHTML(vulns) {
  return vulns.map((v) => {
    const attrs = v.candidate
      ? ' class="vuln-item vuln-cand"'
      : ` class="vuln-item" style="border-left-color:var(${severityColorVar(v.Severity)})"`;
    const badges = v.candidate
      ? grayBadgeHTML('candidate')
      : `${statusBadgeHTML(v.Status)} ${severityBadgeHTML(v.Severity)}`;
    const text = v.candidate ? v.summary : v.Finding;
    return `<div${attrs}><div class="vuln-badges">${badges}</div><div class="vuln-text">${escapeHTML(text)}</div></div>`;
  }).join('');
}

function tokensHTML(t, revealSecrets) {
  curTokens = t.tokens || [];
  return curTokens
    .map((token, i) => {
      const text = String(token);
      const shown = revealSecrets ? text : text.slice(0, 24) + (text.length > 24 ? '…' : '');
      const title = revealSecrets ? ` title="${escapeHTML(text)}"` : '';
      return `<li class="tok-row secret-masked" data-tok-i="${i}"${title}>${escapeHTML(shown)}</li>`;
    })
    .join('');
}

function credsHTML(t, revealSecrets) {
  return (t.credentials || [])
    .map((c) => `<li class="cred-row"><span class="cred-user">${escapeHTML(c.username)}</span><span class="f-muted">:</span><span class="cred-pass">${revealSecrets ? escapeHTML(c.password) : '••••••'}</span></li>`)
    .join('');
}

function cardHTML(title, colorCls, count, bodyHTML) {
  return `<section class="insp-card"><h4 class="${colorCls}">${title} ${grayBadgeHTML(String(count))}</h4>${bodyHTML}</section>`;
}

function inspectorHTML(s, kg, t) {
  const phase = t.current_phase || '';
  const phaseIdx = Math.max(0, PHASE_ORDER.indexOf(phase));
  const pct = (phaseIdx / (PHASE_ORDER.length - 1)) * 100;
  const hasSecrets = ((t.tokens || []).length + (t.credentials || []).length) > 0;

  let html =
    '<div class="insp-head">' +
      `<div class="insp-titleline"><span class="host">${escapeHTML(t.value)}</span>${phaseBadgeHTML(phase)}</div>` +
      '<div class="insp-meta">' +
        `<span class="kv">Type<b>${escapeHTML(t.type || '')}</b></span>` +
        `<span class="kv">Score<b>${Number(t.score) || 0}</b></span>` +
        '<span class="insp-actions">' +
          '<button type="button" class="btn" id="view-in-map">View in Network Map →</button>' +
          (hasSecrets ? `<button type="button" class="btn" id="reveal-secrets">${s.revealSecrets ? 'Hide secrets' : 'Reveal secrets'}</button>` : '') +
        '</span>' +
      '</div>' +
      `<div class="insp-progress"><span class="f-muted">${escapeHTML(PHASE_SHORT[phase] || phase)}</span>` +
      `<div class="progress-track"><div class="progress-fill" style="width:${pct}%;background:var(${phaseColorVar(phase)})"></div></div></div>` +
    '</div>';

  const openPorts = [...(t.open_ports || [])].sort((a, b) => a - b);
  if (openPorts.length > 0) {
    html += cardHTML('Open Ports', 'sec-ports', openPorts.length,
      `<div class="port-chips">${openPorts.map((p) => `<span class="port-chip">${p}</span>`).join('')}</div>`);
  }
  const vulns = getTargetVulns(kg, t.value);
  if (vulns.length > 0) {
    html += cardHTML('Vulnerabilities', 'sec-vulns', vulns.length, vulnItemsHTML(vulns));
  }
  if ((t.tokens || []).length > 0) {
    html += cardHTML('Tokens / Cookies', 'sec-tokens', t.tokens.length, `<ul class="tok-list">${tokensHTML(t, s.revealSecrets)}</ul>`);
  }
  if ((t.credentials || []).length > 0) {
    html += cardHTML('Credentials', 'sec-creds', t.credentials.length, `<ul class="cred-list">${credsHTML(t, s.revealSecrets)}</ul>`);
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
    '<input id="target-filter" class="filter-input" type="text" placeholder="filter targets" spellcheck="false">';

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
    left,
    filter: header.querySelector('#target-filter'),
    list,
    inspector,
  };

  refs.filter.addEventListener('input', () => {
    const v = refs.filter.value;
    if (getState().targetsFilter !== v) setState({ targetsFilter: v }, 'targets:filter');
  });

  const isDblClick = createDblClickTracker();
  list.addEventListener('click', (ev) => {
    if (ev.target.closest('.empty-new-scan')) {
      setState({ activeModal: 'settings', settingsFocus: 'scan' }, 'empty:new');
      return;
    }
    const mapBtn = ev.target.closest('[data-act="map"]');
    if (mapBtn) {
      const row = mapBtn.closest('.list-row[data-key]');
      if (row) jumpToTargetMap(row.dataset.key, 'targets:map');
      return;
    }
    const row = ev.target.closest('.list-row[data-key]');
    if (!row) return;
    setState({ selectedTargetKey: row.dataset.key }, 'targets:select');
    if (isDblClick(row.dataset.key)) {
      jumpToTargetMap(row.dataset.key, 'targets:map');
    }
  });

  // Inspector content is replaced wholesale on render; delegate on the pane.
  inspector.addEventListener('click', (ev) => {
    if (ev.target.closest('#view-in-map')) {
      jumpToTargetMap(getState().selectedTargetKey, 'targets:map');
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

  curTokens = [];
  lastSelectedKey = '';
}

export function focusFilter() {
  if (!refs) return;
  refs.filter.scrollIntoView({ block: 'nearest' });
  focusFilterInput(refs.filter);
}

export function render(root) {
  if (!refs || !refs.top.isConnected) mount(root);
  let s = getState();

  syncFilterInput(refs.filter, s.targetsFilter);

  const visible = filteredTargets(s);

  if (!s.selectedTargetKey && visible.length > 0) {
    setState({ selectedTargetKey: visible[0].value }, 'targets:autoselect');
    s = getState();
  }

  const selected = visible.find((t) => t.value === s.selectedTargetKey) || null;

  const prevScroll = refs.list.scrollTop;
  if (visible.length === 0) {
    refs.list.innerHTML =
      '<div class="empty-state">No targets discovered yet.<br>' +
      '<button class="btn btn-primary empty-new-scan" type="button">+ New Scan</button></div>';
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

  refs.inspector.hidden = !selected;
  refs.left.classList.toggle('w45', !!selected);
  refs.inspector.innerHTML = selected ? inspectorHTML(s, s.kg, selected) : '';
}
