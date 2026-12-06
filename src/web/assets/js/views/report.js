// views/report.js — Report tab: followed-scan status chip, scroll %, copy /
// download actions, and the markdown document pane with scroll-to-top honors.

import { getState, setState } from '/js/state.js';
import { escapeHTML, renderMarkdown } from '/js/format.js';
import { toast } from '/js/actions.js';

const GLYPHS = {
  running: ['●', 'f-green'],
  finished: ['✔', 'f-gsoft'],
  error: ['✖', 'f-red'],
  stopped: ['■', 'f-muted'],
};

let refs = null;
let lastDocSig = null;
let lastMDRef = null;

function chipHTML(s) {
  if (!s.followedScanId) return '<span class="f-muted">no scan followed</span>';
  const scan = (s.scans || []).find((sc) => sc.id === s.followedScanId) || null;
  const status = scan ? String(scan.status) : '';
  const [glyph, cls] = GLYPHS[status] || ['●', 'f-muted'];
  let html = `<span class="${cls}">${glyph}</span> <span class="f-dim">${escapeHTML(s.followedScanId)}</span>`;
  if (status) html += ` <span class="${cls}">${escapeHTML(status)}</span>`;
  if (scan && scan.target) html += ` <span class="f-muted">· ${escapeHTML(scan.target)}</span>`;
  return html;
}

function docHTML(s) {
  if (String(s.reportMD || '').trim() !== '') {
    return `<div class="md">${renderMarkdown(s.reportMD)}</div>`;
  }
  if (String(s.finishedReportLine || '').trim() !== '') {
    return (
      '<div class="md"><p>--- Final Report ---</p>' +
      `<p>${escapeHTML(s.finishedReportLine)}</p></div>`
    );
  }
  const msg = s.reportLoading ? 'Report not ready' : 'No final report yet — it appears when the agent finishes.';
  return `<div class="empty-state">${escapeHTML(msg)}</div>`;
}

function reportSource(s) {
  return s.reportMD || s.finishedReportLine || '';
}

export function mount(root) {
  if (root.dataset.jsMounted === 'report' && refs && refs.top.isConnected) return;
  root.dataset.jsMounted = 'report';
  root.innerHTML = '';

  const top = document.createElement('div');
  top.className = 'tab-view';

  const header = document.createElement('div');
  header.className = 'pane-header';
  header.innerHTML =
    '<span id="report-chip"></span>' +
    '<span class="spacer"></span>' +
    '<span class="f-dim" id="report-scroll-pct">100%</span>' +
    '<button type="button" class="btn" id="report-copy">Copy Markdown</button>' +
    '<button type="button" class="btn" id="report-download">Download .md</button>';

  const doc = document.createElement('div');
  doc.id = 'report-doc';

  top.append(header, doc);
  root.appendChild(top);

  refs = {
    top,
    chip: header.querySelector('#report-chip'),
    pct: header.querySelector('#report-scroll-pct'),
    doc,
  };

  header.querySelector('#report-copy').addEventListener('click', () => {
    const md = reportSource(getState());
    if (!navigator.clipboard) {
      toast('Clipboard unavailable', true);
      return;
    }
    navigator.clipboard.writeText(md).then(
      () => toast('Copied markdown'),
      () => toast('Copy failed', true),
    );
  });

  header.querySelector('#report-download').addEventListener('click', () => {
    const s = getState();
    const md = reportSource(s);
    const id = s.followedScanId || 'scan';
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `fire_starter_report_${id}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  doc.addEventListener('scroll', updateScrollPct);

  lastDocSig = null;
  lastMDRef = null;
}

export function render(root) {
  if (!refs || !refs.top.isConnected) mount(root);
  const s = getState();

  refs.chip.innerHTML = chipHTML(s);

  const sig = `${s.reportMD.length}\u0000${s.finishedReportLine}\u0000${s.reportLoading}`;
  const changed = s.reportMD !== lastMDRef || sig !== lastDocSig;
  if (changed) {
    refs.doc.innerHTML = docHTML(s);
    lastDocSig = sig;
    lastMDRef = s.reportMD;
  }

  // One-shot scroll-to-top after the agent finished and the report loaded.
  if (s.reportScrollTopPending) {
    refs.doc.scrollTop = 0;
    setState({ reportScrollTopPending: false }, 'report:top');
  }

  updateScrollPct();
}

function updateScrollPct() {
  const el = refs.doc;
  const max = el.scrollHeight - el.clientHeight;
  const pct = max <= 1 ? 100 : Math.min(100, Math.max(0, Math.round((el.scrollTop / max) * 100)));
  refs.pct.textContent = `${pct}%`;
}
