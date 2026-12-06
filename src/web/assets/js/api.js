// api.js — HTTP + SSE transport for the Fire Starter REST API.
// Zero dependencies. The token lives in sessionStorage (never localStorage,
// never URL query strings); baseURL may be "" for same-origin embedding.

const TOKEN_KEY = 'fire_starter_token';
const BASE_KEY = 'fire_starter_base_url';

/** Normalize a user-typed server URL to origin form without trailing slash.
 * "" stays "" (same-origin). */
export function normalizeBaseURL(input) {
  const s = String(input || '').trim().replace(/\/+$/, '');
  if (s === '') return '';
  if (!/^https?:\/\//i.test(s)) return null; // invalid — caller surfaces error
  return s;
}

export class ApiError extends Error {
  constructor(status, body) {
    super(body && body.error ? body.error : `HTTP ${status}`);
    this.status = status;
    this.body = body || null;
  }
}

export class ApiClient {
  constructor() {
    this.baseURL = sessionStorage.getItem(BASE_KEY) || '';
    this.token = sessionStorage.getItem(TOKEN_KEY) || '';
    this.onAuthError = null; // set by app.js: (status) => void
  }

  setToken(tok) {
    this.token = tok || '';
    if (this.token) sessionStorage.setItem(TOKEN_KEY, this.token);
    else sessionStorage.removeItem(TOKEN_KEY);
  }

  setBaseURL(url) {
    this.baseURL = url || '';
    if (this.baseURL) localStorage.setItem(BASE_KEY, this.baseURL);
    else localStorage.removeItem(BASE_KEY);
  }

  #url(path) {
    return this.baseURL + path;
  }

  async #fetchJSON(method, path, body) {
    const headers = {};
    if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let resp;
    try {
      resp = await fetch(this.#url(path), {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(10000),
      });
    } catch (e) {
      throw new ApiError(0, { error: 'connection failed: ' + (e && e.message ? e.message : e) });
    }
    if (resp.status === 401 || resp.status === 403) {
      const err = new ApiError(resp.status, await safeJSON(resp));
      if (this.onAuthError) this.onAuthError(resp.status);
      throw err;
    }
    if (!resp.ok) throw new ApiError(resp.status, await safeJSON(resp));
    if (resp.status === 204) return null;
    return resp.json();
  }

  listScans() {
    return this.#fetchJSON('GET', '/api/v1/scans').then((d) => d.scans || []);
  }

  getScan(id) {
    return this.#fetchJSON('GET', `/api/v1/scans/${encodeURIComponent(id)}`);
  }

  async createScan(config) {
    const headers = {};
    if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
    headers['Content-Type'] = 'application/json';
    let resp;
    try {
      resp = await fetch(this.#url('/api/v1/scans'), {
        method: 'POST',
        headers,
        body: JSON.stringify(config),
        signal: AbortSignal.timeout(10000),
      });
    } catch (e) {
      throw new ApiError(0, { error: 'connection failed: ' + (e && e.message ? e.message : e) });
    }
    if (resp.status === 201) return resp.json();
    const body = await safeJSON(resp);
    if (resp.status === 401 || resp.status === 403) {
      const err = new ApiError(resp.status, body);
      if (this.onAuthError) this.onAuthError(resp.status);
      throw err;
    }
    throw new ApiError(resp.status, body); // 400 {error} · 409 {error, existing_id} · 503 {error}
  }

  async stopScan(id) {
    await this.#fetchJSON('POST', `/api/v1/scans/${encodeURIComponent(id)}/stop`);
  }

  async deleteScan(id) {
    await this.#fetchJSON('DELETE', `/api/v1/scans/${encodeURIComponent(id)}`);
  }

  async getKG(id) {
    try {
      return await this.#fetchJSON('GET', `/api/v1/scans/${encodeURIComponent(id)}/kg`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    }
  }

  async getReport(id) {
    const headers = {};
    if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
    let resp;
    try {
      resp = await fetch(this.#url(`/api/v1/scans/${encodeURIComponent(id)}/report`), {
        headers,
        signal: AbortSignal.timeout(10000),
      });
    } catch (e) {
      return { ready: false };
    }
    if (resp.status === 401 || resp.status === 403) {
      const err = new ApiError(resp.status, await safeJSON(resp));
      if (this.onAuthError) this.onAuthError(resp.status);
      throw err;
    }
    if (resp.status === 404) return { ready: false };
    if (!resp.ok) return { ready: false };
    return { ready: true, markdown: await resp.text() };
  }

  /** Subscribe to a scan's SSE stream.
   * handlers:
   *   onReset(gen)            — every (re)connect open, before replayed frames
   *   onLog(gen, entry)       — {category, text}
   *   onKG(gen, snapshot)     — KGSnapshot JSON
   *   onFinished(gen, report) — {report}
   *   onError(gen, error)     — {error}
   *   onStopped(gen)          — {}
   *   onAuthError(status)     — 401/403; reconnect stops
   *   onTerminalError(msg)    — 404 (scan gone); reconnect stops
   * Returns stop() which aborts the current connection. Reconnects use
   * exponential backoff (1s doubling to a 30s cap, reset to 1s after any
   * delivered event) exactly like src/tui/client.go.
   */
  streamScan(id, gen, handlers) {
    const ctrl = new AbortController();
    let stopped = false;
    let backoffMs = 1000;
    let delivered = false;

    const connect = async () => {
      while (!stopped) {
        let resp;
        try {
          const headers = { Accept: 'text/event-stream' };
          if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
          resp = await fetch(this.#url(`/api/v1/scans/${encodeURIComponent(id)}/events`), {
            headers,
            signal: ctrl.signal,
          });
        } catch (e) {
          if (stopped || ctrl.signal.aborted) return;
          await sleepBackoff();
          continue;
        }
        if (resp.status === 401 || resp.status === 403) {
          if (resp.body) resp.body.cancel().catch(() => {});
          if (handlers.onAuthError) handlers.onAuthError(resp.status);
          return;
        }
        if (resp.status === 404) {
          if (resp.body) resp.body.cancel().catch(() => {});
          if (handlers.onTerminalError) handlers.onTerminalError('scan not found (server restarted?)');
          return;
        }
        if (!resp.ok || !resp.body) {
          if (resp.body) resp.body.cancel().catch(() => {});
          if (!stopped) await sleepBackoff();
          continue;
        }

        if (handlers.onReset) handlers.onReset(gen);
        delivered = false;

        const ok = await pump(resp.body, (eventName, data) => {
          delivered = true;
          backoffMs = 1000;
          dispatch(eventName, data);
        });
        if (stopped || ctrl.signal.aborted) return;
        if (!ok) return; // terminal event seen: close cleanly, no reconnect
        // Connection dropped without a terminal event: the next retry sleeps
        // the base delay, then doubles per failed attempt until a connection
        // delivers again (mirrors src/tui/client.go).
        delivered = false;
        backoffMs = 1000;
        await sleepBackoff();
      }
    };

    const dispatch = (eventName, data) => {
      let parsed = {};
      try { parsed = data ? JSON.parse(data) : {}; } catch { parsed = {}; }
      switch (eventName) {
        case 'log': if (handlers.onLog) handlers.onLog(gen, parsed); break;
        case 'kg': if (handlers.onKG) handlers.onKG(gen, parsed); break;
        case 'finished': if (handlers.onFinished) handlers.onFinished(gen, parsed.report || ''); break;
        case 'error': if (handlers.onError) handlers.onError(gen, parsed.error || 'unknown error'); break;
        case 'stopped': if (handlers.onStopped) handlers.onStopped(gen); break;
        default: break; // unknown event names are ignored
      }
    };

    /** true to keep the stream open afterwards, false = terminal seen. */
    const pump = async (body, onFrame) => {
      const reader = body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buf = '';
      let terminal = false;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          // Bound the buffer: a peer streaming without frame delimiters must
          // not grow renderer memory without limit.
          if (buf.length > (1 << 20)) buf = '';
          let idx;
          while ((idx = buf.search(/\r?\n\r?\n/)) !== -1) {
            const frame = buf.slice(0, idx);
            buf = buf.slice(idx).replace(/^\r?\n\r?\n/, '');
            const { event, data } = parseFrame(frame);
            if (event === null) continue; // comment/keepalive
            onFrame(event, data);
            if (event === 'finished' || event === 'error' || event === 'stopped') terminal = true;
          }
        }
      } catch {
        // network drop mid-stream: fall through to reconnect logic
      }
      return !terminal;
    };

    const sleepBackoff = () => new Promise((res) => {
      const d = delivered ? 1000 : Math.min(backoffMs, 30000);
      if (!delivered) backoffMs = Math.min(backoffMs * 2, 30000);
      else backoffMs = 1000;
      const timer = setTimeout(res, d);
      ctrl.signal.addEventListener('abort', () => { clearTimeout(timer); res(); }, { once: true });
    });

    connect();
    return () => {
      stopped = true;
      ctrl.abort();
    };
  }
}

function parseFrame(frame) {
  let event = null;
  const dataLines = [];
  for (const rawLine of frame.split(/\r?\n/)) {
    if (rawLine === '' || rawLine.startsWith(':')) continue; // keepalive comment
    if (rawLine.startsWith('event:')) event = rawLine.slice(6).trim();
    else if (rawLine.startsWith('data:')) dataLines.push(rawLine.slice(5).replace(/^ /, ''));
    // other SSE fields (id:, retry:) are ignored
  }
  return { event, data: dataLines.join('\n') };
}

async function safeJSON(resp) {
  try {
    const text = await resp.text();
    return text ? JSON.parse(text) : null;
  } catch {
    return null;
  }
}
