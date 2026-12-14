// dom.js — small DOM helpers shared by the tab views. Zero dependencies.

/** Update a "NN%" scroll indicator: percentage of scrollTop over the
 * scrollable range of `scrollEl`, written into `pctEl`; reads 100% when the
 * content fits. Used by the Logs and Report tab bodies. */
export function updateScrollPct(scrollEl, pctEl) {
  const max = scrollEl.scrollHeight - scrollEl.clientHeight;
  const pct = max <= 1 ? 100 : Math.min(100, Math.max(0, Math.round((scrollEl.scrollTop / max) * 100)));
  pctEl.textContent = `${pct}%`;
}

/** Focus a filter input and select its text; no-op on a null input. */
export function focusFilterInput(input) {
  if (!input) return;
  input.focus();
  input.select();
}

/** Write value into a filter input unless the user is editing it, so an
 * in-progress keystroke is never clobbered by a render. */
export function syncFilterInput(input, value) {
  if (input && input.value !== value && document.activeElement !== input) {
    input.value = value;
  }
}

/** Synthetic double-click detector for list containers whose rows are replaced
 * on selection (preventing native dblclick). Returns true on the second click
 * on the same key within windowMs, resetting the latch. */
export function createDblClickTracker(windowMs = 400) {
  let lastKey = '';
  let lastAt = 0;
  return (key) => {
    const now = Date.now();
    if (key && key === lastKey && now - lastAt < windowMs) {
      lastKey = '';
      lastAt = 0;
      return true;
    }
    lastKey = key;
    lastAt = now;
    return false;
  };
}
