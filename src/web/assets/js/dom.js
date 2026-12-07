// dom.js — small DOM helpers shared by the tab views. Zero dependencies.

/** Update a "NN%" scroll indicator: percentage of scrollTop over the
 * scrollable range of `scrollEl`, written into `pctEl`; reads 100% when the
 * content fits. Used by the Logs and Report tab bodies. */
export function updateScrollPct(scrollEl, pctEl) {
  const max = scrollEl.scrollHeight - scrollEl.clientHeight;
  const pct = max <= 1 ? 100 : Math.min(100, Math.max(0, Math.round((scrollEl.scrollTop / max) * 100)));
  pctEl.textContent = `${pct}%`;
}
