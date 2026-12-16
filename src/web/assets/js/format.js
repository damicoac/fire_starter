// Shared formatters + XSS-safe renderers for the Fire Starter web client.
// Presentation semantics carried over 1:1 from the terminal-client era:
//   - renderLogEntry  (marker precedence, badges, quotes, collapsible tool summaries)
//   - formatDuration
//   - phaseOrder / phaseShortName
//   - phase/severity/status palettes (code names only; chip styling lives in CSS)
//   - severityRank / severityRankOf
// Every dynamic string passes through escapeHTML() before template insertion;
// renderers return HTML strings and never touch the DOM.

/* ── Escaping ─────────────────────────────────────────────── */

export function escapeHTML(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function ownGet(map, key) {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

/* ── Durations ────────────────────────────────────────────── */

export function formatDuration(ms) {
  const s = Math.round((Number(ms) || 0) / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h${String(m % 60).padStart(2, "0")}m`;
}

/* ── Phase / severity / status tables ─────────────────────── */

export const PHASE_ORDER = [
  "pre-engagement",
  "reconnaissance",
  "scanning-enumeration",
  "vulnerability-analysis",
  "exploitation",
  "post-exploitation",
  "reporting",
];

export const PHASE_SHORT = {
  "pre-engagement": "Pre",
  "reconnaissance": "Recon",
  "scanning-enumeration": "Scan",
  "vulnerability-analysis": "Vuln",
  "exploitation": "Exploit",
  "post-exploitation": "Post",
  "reporting": "Report",
};

const SEVERITY_RANK = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

const SCAN_GLYPHS = {
  running: '●',
  finished: '✔',
  error: '✖',
  stopped: '■',
};

const SCAN_STATUS_VARS = {
  running: '--green',
  finished: '--green-soft',
  error: '--red',
  stopped: '--fg-muted',
};

const SCAN_STATUS_FG = {
  '--green': 'f-green',
  '--green-soft': 'f-gsoft',
  '--red': 'f-red',
  '--fg-muted': 'f-muted',
};

export function scanGlyph(status, fallback = '·') {
  return ownGet(SCAN_GLYPHS, String(status ?? '')) ?? fallback;
}

export function scanStatusColorVar(status) {
  return ownGet(SCAN_STATUS_VARS, String(status ?? '')) ?? '--fg-muted';
}

export function scanStatusFgClass(status) {
  return ownGet(SCAN_STATUS_FG, scanStatusColorVar(status)) ?? 'f-muted';
}

const SEVERITY_SUMMARY_ORDER = [
  ['critical', 'Critical'],
  ['high', 'High'],
  ['medium', 'Medium'],
  ['low', 'Low'],
  ['informational', 'Informational'],
];

export function severitySummaryBadgesHTML(counts, { lowercase = false, emptyHTML = '' } = {}) {
  let total = 0;
  const out = [];
  for (const [sev, label] of SEVERITY_SUMMARY_ORDER) {
    const n = (counts && counts[sev]) || 0;
    total += n;
    if (n > 0) out.push(badgeHTML(severityColorVar(sev), `${lowercase ? sev : label} ${n}`));
  }
  return total === 0 ? emptyHTML : out.join(' ');
}

// ANSI-256 palettes (terminal-era, kept for parity).
const PHASE_ANSI = {
  "pre-engagement": 245,
  "reconnaissance": 33,
  "scanning-enumeration": 214,
  "vulnerability-analysis": 196,
  "exploitation": 129,
  "post-exploitation": 201,
  "reporting": 46,
};
const SEVERITY_ANSI = {
  critical: 196,
  high: 202,
  medium: 226,
  low: 46,
  informational: 245,
};
const STATUS_ANSI = {
  confirmed: 46,
  candidate: 226,
  informational: 245,
  disproven: 240,
};

// ANSI code → CSS custom property name (styles.css :root).
const ANSI_VAR = {
  205: "--pink",
  86: "--cyan",
  33: "--blue",
  111: "--chat-blue",
  99: "--purple",
  46: "--green",
  42: "--green-soft",
  28: "--green-dark",
  220: "--yellow",
  226: "--yellow-bright",
  214: "--orange",
  202: "--orange-deep",
  196: "--red",
  129: "--magenta",
  201: "--magenta-bright",
  245: "--gray-light",
  240: "--fg-muted",
};

// ANSI code → badge background class (styles.css).
const ANSI_BADGE = {
  205: "b-pink",
  86: "b-cyan",
  33: "b-blue",
  111: "b-chat",
  46: "b-green",
  28: "b-gdark",
  226: "b-ybright",
  214: "b-orange",
  202: "b-odeep",
  196: "b-red",
  129: "b-magenta",
  201: "b-mbright",
  245: "b-gray",
};

// Contrast note: the Go TUI (styles.go badgeTextForeground) still picks dark
// text on bright fills; web badges are CSS-tinted chips (styles.css `.badge`)
// whose foreground is the fill hue itself, so they need no dark-text logic.

function severityLabel(sev) {
  return String(sev ?? "").trim().toLowerCase();
}

export function severityRankOf(sev) {
  const r = ownGet(SEVERITY_RANK, severityLabel(sev));
  return r === undefined ? 5 : r; // unknown sorts last (Go len(severityRank))
}

export function severityColorVar(sev) {
  const ansi = ownGet(SEVERITY_ANSI, severityLabel(sev));
  return ANSI_VAR[ansi ?? 240];
}

/** Coarse HTTP status band: '2' | '3' | '4', else '0' (structural nodes,
 * 1xx). Shared by the sitemap tree status tags and the netmap node dots. */
export function statusBand(status) {
  const s = status | 0;
  if (s >= 200 && s < 300) return '2';
  if (s >= 300 && s < 400) return '3';
  if (s >= 400) return '4';
  return '0';
}

export function phaseColorVar(phase) {
  const ansi = ownGet(PHASE_ANSI, String(phase ?? ""));
  return ANSI_VAR[ansi ?? 214]; // phaseBadge fallback: orange 214
}

/* ── Badge builders ───────────────────────────────────────── */

function ansiBadgeHTML(label, ansi, { bold = true } = {}) {
  const cls = ownGet(ANSI_BADGE, ansi);
  const classes = ["badge"];
  let style = "";
  if (cls) classes.push(cls);
  else style = ` style="--badge-bg:var(${ANSI_VAR[ansi] ?? "--fg-muted"})"`;
  if (!bold) classes.push("b-nopad");
  return `<span class="${classes.join(" ")}"${style}>${escapeHTML(label)}</span>`;
}

export function severityBadgeHTML(sev) {
  const label = severityLabel(sev);
  return ansiBadgeHTML(label, ownGet(SEVERITY_ANSI, label) ?? 240, { bold: true });
}

export function statusBadgeHTML(status) {
  const label = String(status ?? "").trim().toLowerCase();
  return ansiBadgeHTML(label, ownGet(STATUS_ANSI, label) ?? 240, { bold: false });
}

export function phaseBadgeHTML(phase) {
  const key = String(phase ?? "");
  const label = ownGet(PHASE_SHORT, key) ?? key;
  return ansiBadgeHTML(label, ownGet(PHASE_ANSI, key) ?? 214, { bold: true });
}

/** Var-keyed badge for callers composing custom labels (count chips in the
 * top bar / findings summary, plain gray chips): sets --badge-bg inline; the
 * tint/colors come from styles.css `.badge`. Prefer the sev/status/phase
 * builders above when you have a raw value. */
export function badgeHTML(colorVar, label) {
  return `<span class="badge" style="--badge-bg:var(${colorVar})">${escapeHTML(label)}</span>`;
}

/* ── Go string unquoting (strconv.Unquote subset) ─────────── */


// Decodes a Go %q double-quoted literal (must start with `"` and consume the
// ENTIRE input, mirroring strconv.Unquote). Returns null on any parse error.
function unquoteGoString(src) {
  const s = String(src ?? "");
  if (!s.startsWith('"')) return null;
  let out = "";
  let k = 1;
  while (k < s.length) {
    const ch = s[k];
    if (ch === '"') {
      return k === s.length - 1 ? out : null; // trailing garbage → error
    }
    if (ch === "\\") {
      k++;
      if (k >= s.length) return null;
      const e = s[k];
      switch (e) {
        case "a": out += "\x07"; break;
        case "b": out += "\b"; break;
        case "f": out += "\f"; break;
        case "n": out += "\n"; break;
        case "r": out += "\r"; break;
        case "t": out += "\t"; break;
        case "v": out += "\v"; break;
        case "\\": out += "\\"; break;
        case '"': out += '"'; break;
        case "'": out += "'"; break;
        case "x": {
          const hex = s.slice(k + 1, k + 3);
          if (!/^[0-9a-fA-F]{2}$/.test(hex)) return null;
          out += String.fromCharCode(parseInt(hex, 16));
          k += 2;
          break;
        }
        case "u": {
          const hex = s.slice(k + 1, k + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
          out += String.fromCharCode(parseInt(hex, 16));
          k += 4;
          break;
        }
        case "U": {
          const hex = s.slice(k + 1, k + 9);
          if (!/^[0-9a-fA-F]{8}$/.test(hex)) return null;
          const cp = parseInt(hex, 16);
          if (cp > 0x10ffff) return null;
          out += String.fromCodePoint(cp);
          k += 8;
          break;
        }
        case "0": case "1": case "2": case "3":
        case "4": case "5": case "6": case "7": {
          let oct = e;
          while (oct.length < 3 && k + 1 < s.length && s[k + 1] >= "0" && s[k + 1] <= "7") {
            oct += s[++k];
          }
          const v = parseInt(oct, 8);
          if (v > 0xff) return null;
          out += String.fromCharCode(v);
          break;
        }
        default:
          return null;
      }
      k++;
      continue;
    }
    out += ch;
    k++;
  }
  return null; // unterminated literal
}

/* ── Log entry rendering (renderLogEntry) ─────────────────── */

function spliceBadge(line, marker, badge) {
  const idx = line.indexOf(marker);
  return escapeHTML(line.slice(0, idx)) + badge + escapeHTML(line.slice(idx + marker.length));
}

// entry: LogEntry {category, text}; opts: {collapseSummaries, expandedOverride}.
// Returns the entry's HTML WITHOUT the outer `.log-line` wrapper.
export function renderLogEntry(entry, opts = {}) {
  const text = entry && typeof entry.text === "string" ? entry.text : "";
  let ts = "";
  let line = text;
  if (text.length > 9 && text[2] === ":" && text[5] === ":" && text[8] === " ") {
    ts = `<span class="log-ts">${escapeHTML(text.slice(0, 8))}</span> `;
    line = text.slice(9);
  }

  if (line.includes("RED_TEAM_LOOP")) {
    return ts + spliceBadge(line, "RED_TEAM_LOOP", ansiBadgeHTML("RED_TEAM_LOOP", 205));
  }
  if (line.includes("TOOL_SELECTED")) {
    return ts + spliceBadge(line, "TOOL_SELECTED", ansiBadgeHTML("TOOL_SELECTED", 86));
  }
  if (line.includes("Helper tool call:")) {
    return ts + spliceBadge(line, "Helper tool call:", ansiBadgeHTML("HELPER_TOOL_CALL", 28));
  }
  if (line.includes("Helper tool execution success:")) {
    return ts + spliceBadge(line, "Helper tool execution success:", ansiBadgeHTML("HELPER_TOOL_SUCCESS", 28));
  }
  if (line.includes("LLM_CHAT_MESSAGE")) {
    const chatBadge = ansiBadgeHTML("LLM_CHAT_MESSAGE", 111);
    const idx = line.indexOf('text="');
    if (idx !== -1) {
      const unquoted = unquoteGoString(line.slice(idx + 5));
      if (unquoted !== null) {
        return ts + chatBadge + `<div class="log-quote md">${renderMarkdown(unquoted.trim())}</div>`;
      }
    }
    return ts + spliceBadge(line, "LLM_CHAT_MESSAGE", chatBadge);
  }
  const lowerLine = line.toLowerCase();
  if (
    line.includes("TOOL_ERROR") ||
    lowerLine.includes("analysis failed") ||
    lowerLine.includes("fatal") ||
    lowerLine.includes(" error ")
  ) {
    const errorBadge = ansiBadgeHTML("ERROR", 196);
    if (line.includes("TOOL_ERROR")) {
      return ts + spliceBadge(line, "TOOL_ERROR", errorBadge);
    }
    return ts + errorBadge + " " + escapeHTML(line);
  }
  if (line.includes("TOOL_EXECUTION_SUMMARY")) {
    const toolBadge = ansiBadgeHTML("TOOL_EXECUTION_SUMMARY", 86);
    const tIdx = line.indexOf("tool=");
    const tgtIdx = line.indexOf("target=");
    const sIdx = line.indexOf('summary="');
    if (tIdx !== -1 && sIdx !== -1) {
      let toolName;
      let targetName = "";
      if (tgtIdx !== -1 && tgtIdx < sIdx) {
        toolName = line.slice(tIdx + 5, tgtIdx).trim();
        targetName = line.slice(tgtIdx + 7, sIdx).trim();
      } else {
        toolName = line.slice(tIdx + 5, sIdx).trim();
      }
      const unquoted = unquoteGoString(line.slice(sIdx + 8));
      if (unquoted !== null) {
        const body = unquoted.replaceAll("\\n", "\n").trim();
        const headerText = targetName !== "" ? `(${toolName} on ${targetName})` : `(${toolName})`;
        const header =
          ts +
          toolBadge +
          `<span class="log-summary-header"> <span class="tool-on">${escapeHTML(headerText)}</span></span>`;
        let bodyHTML;
        if (opts.collapseSummaries && !opts.expandedOverride) {
          const lines = body.split("\n");
          const extra = lines.length - 1;
          if (extra > 0) {
            bodyHTML =
              `${escapeHTML(lines[0])} ` +
              `<button class="log-summary-toggle">[+${extra} lines]</button>`;
          } else {
            bodyHTML = escapeHTML(body);
          }
        } else {
          bodyHTML = escapeHTML(body);
        }
        return header + `<div class="log-summary">${bodyHTML}</div>`;
      }
    }
    return ts + spliceBadge(line, "TOOL_EXECUTION_SUMMARY", toolBadge);
  }
  return ts + escapeHTML(line);
}

/* ── Markdown (GFM subset, zero dependencies) ─────────────── */
// Raw HTML is escaped up-front, so blockquote markers arrive as "&gt;" and
// no injected markup can ever survive rendering.

const PH = "\uE000"; // code-span placeholder start
const PE = "\uE001"; // code-span placeholder end

function emphasis(t) {
  t = t.replace(/~~([^~\n]+)~~/g, "<del>$1</del>");
  t = t.replace(/\*\*(\S(?:[^*\n]*\S)?)\*\*/g, "<strong>$1</strong>");
  t = t.replace(/\*(\S(?:[^*\n]*\S)?)\*/g, "<em>$1</em>");
  return t;
}

function inline(text) {
  const codes = [];
  let t = text.replace(/`([^`\n]+)`/g, (_, code) => {
    codes.push(`<code>${code}</code>`);
    return `${PH}${codes.length - 1}${PE}`;
  });
  // Links: only http(s)/mailto targets become anchors; anything else renders
  // as its plain label text (no anchor, no scheme handler). Emitted anchors
  // are placeholder-protected so the emphasis pass below can never rewrite
  // their href attribute (e.g. a URL containing `**`).
  const anchors = [];
  t = t.replace(
    /\[([^\]\n]*)\]\(\s*([^()\s]*(?:\([^()\s]*\)[^()\s]*)*)\s*\)/g,
    (_, label, url) => {
    if (/^(?:https?:\/\/|mailto:)/i.test(url)) {
      anchors.push(`<a href="${url}" target="_blank" rel="noopener noreferrer">${emphasis(label)}</a>`);
      return `${PH}A${anchors.length - 1}${PE}`;
    }
    return emphasis(label);
  });
  t = emphasis(t);
  // Restore anchors (their labels may embed code placeholders), then codes.
  t = t.replace(new RegExp(`${PH}A(\\d+)${PE}`, "g"), (_, n) => anchors[Number(n)] ?? "");
  return t.replace(new RegExp(`${PH}(\\d+)${PE}`, "g"), (_, n) => codes[Number(n)] ?? "");
}

function isHR(l) {
  return /^ {0,3}([-*_])[ \t]*(?:\1[ \t]*){2,}$/.test(l);
}

function isSepRow(l) {
  return l.includes("-") && /^\s*\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?\s*$/.test(l);
}

function splitCells(row) {
  let r = row.trim();
  if (r.startsWith("|")) r = r.slice(1);
  if (r.endsWith("|") && !r.endsWith("\\|")) r = r.slice(0, -1);
  const parts = [];
  let cur = "";
  for (let k = 0; k < r.length; k++) {
    if (r[k] === "\\" && r[k + 1] === "|") {
      cur += "|";
      k++;
    } else if (r[k] === "|") {
      parts.push(cur);
      cur = "";
    } else {
      cur += r[k];
    }
  }
  parts.push(cur);
  return parts;
}

function alignOf(cell) {
  const t = cell.trim();
  if (!/^:?-+:?$/.test(t)) return "";
  if (t.startsWith(":") && t.endsWith(":")) return "center";
  if (t.endsWith(":")) return "right";
  return ""; // left (default)
}

function isBlockStart(l, lines, i) {
  if (/^ {0,3}(?:#{1,6}\s|`{3,}|~{3,}|&gt;)/.test(l)) return true;
  if (isHR(l)) return true;
  if (/^\s*(?:[-*+]\s+\S|\d+[.)]\s+\S)/.test(l)) return true;
  if (l.includes("|") && i + 1 < lines.length && isSepRow(lines[i + 1])) return true;
  return false;
}

function renderBlocks(lines) {
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }

    // Fenced code block
    const fence = line.match(/^ {0,3}(`{3,}|~{3,})\s*(.*)$/);
    if (fence) {
      const closeChar = fence[1][0];
      const closeRe = new RegExp(`^ {0,3}${closeChar === "`" ? "`" : "~"}{3,}\\s*$`);
      const info = fence[2].trim().split(/\s+/)[0] ?? "";
      const lang = /^[A-Za-z0-9_+#.-]+$/.test(info) ? info : "";
      const body = [];
      i++;
      while (i < lines.length && !closeRe.test(lines[i])) {
        body.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++; // consume closing fence
      const cls = lang ? ` class="language-${lang}"` : "";
      out.push(`<pre><code${cls}>${body.join("\n")}</code></pre>`);
      continue;
    }

    // Horizontal rule
    if (isHR(line)) {
      out.push("<hr>");
      i++;
      continue;
    }

    // ATX heading
    const h = line.match(/^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$/);
    if (h) {
      const lvl = h[1].length;
      out.push(`<h${lvl}>${inline(h[2])}</h${lvl}>`);
      i++;
      continue;
    }

    // Blockquote (marker is "&gt;" after up-front HTML escaping)
    if (/^ {0,3}&gt;/.test(line)) {
      const inner = [];
      while (i < lines.length && /^ {0,3}&gt;/.test(lines[i])) {
        inner.push(lines[i].replace(/^ {0,3}&gt; ?/, ""));
        i++;
      }
      out.push(`<blockquote>${renderBlocks(inner)}</blockquote>`);
      continue;
    }

    // Pipe table: header row + `---` separator row
    if (line.includes("|") && i + 1 < lines.length && isSepRow(lines[i + 1])) {
      const aligns = splitCells(lines[i + 1]).map(alignOf);
      const head = splitCells(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|") && !isBlockStart(lines[i], lines, i)) {
        rows.push(splitCells(lines[i]));
        i++;
      }
      const ths = head
        .map((c, k) => `<th${aligns[k] ? ` style="text-align:${aligns[k]}"` : ""}>${inline(c.trim())}</th>`)
        .join("");
      const trs = rows
        .map((r) => `<tr>${r.map((c) => `<td>${inline(c.trim())}</td>`).join("")}</tr>`)
        .join("");
      out.push(`<table><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table>`);
      continue;
    }

    // Unordered / ordered lists — nested via parseList (below)
    if (/^\s*(?:[-*+]\s+\S|\d+[.)]\s+\S)/.test(line)) {
      const parsed = parseList(lines, i);
      out.push(parsed.html);
      i = parsed.next;
      continue;
    }

    // Paragraph
    const para = [line];
    i++;
    while (i < lines.length && lines[i].trim() && !isBlockStart(lines[i], lines, i)) {
      para.push(lines[i]);
      i++;
    }
    out.push(`<p>${inline(para.join("\n"))}</p>`);
  }
  return out.join("");
}

function leadingSpaces(l) {
  return l.match(/^ */)[0].length;
}

// Nested list parser: consumes one list starting at lines[i] (whose first
// line carries a marker) and returns { html, next }. The first line's
// leading spaces set the item indent. A same-indent line with a matching
// marker kind starts a new item; a deeper-indented marker line opens a
// recursive child list appended to the current item; any other deeper
// line is lazy continuation (trimmed, like the flat parser's was). A
// shallower line closes the list; a blank line closes it too unless a
// deeper or same-indent marker follows (loose list). Same-indent block
// starts (other marker kinds, headings, fences, tables) close the list
// and are re-dispatched by the caller.
function parseList(lines, i) {
  const first = lines[i];
  const ordered = /^\s*\d+[.)]\s/.test(first);
  const itemIndent = leadingSpaces(first);
  const itemRe = ordered ? /^\s*\d+[.)]\s+(.*)$/ : /^\s*[-*+]\s+(.*)$/;
  const start = ordered ? parseInt(first.match(/^\s*(\d+)[.)]/)[1], 10) : 1;
  const items = [];
  let cur = { text: first.match(itemRe)[1], childHTML: "" };
  items.push(cur);
  i++;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      let j = i + 1;
      while (j < lines.length && !lines[j].trim()) j++;
      if (j >= lines.length || leadingSpaces(lines[j]) < itemIndent ||
          !/^\s*(?:[-*+]\s+\S|\d+[.)]\s+\S)/.test(lines[j])) {
        i = j; // close: end of input, shallower line, or non-list block
        break;
      }
      i = j; // loose-list continuation
      continue;
    }
    const indent = leadingSpaces(line);
    if (indent < itemIndent) break;
    if (indent === itemIndent) {
      const marker = line.match(itemRe);
      if (marker) {
        cur = { text: marker[1], childHTML: "" };
        items.push(cur);
        i++;
        continue;
      }
      if (isBlockStart(line, lines, i)) break;
      cur.text += "\n" + line.trim(); // same-indent lazy continuation
      i++;
      continue;
    }
    if (/^\s*(?:[-*+]\s+\S|\d+[.)]\s+\S)/.test(line)) {
      const child = parseList(lines, i); // deeper marker → child list
      cur.childHTML += child.html;
      i = child.next;
      continue;
    }
    cur.text += "\n" + line.trim(); // deeper lazy continuation
    i++;
  }
  const tag = ordered ? "ol" : "ul";
  const startAttr = ordered && start !== 1 ? ` start="${start}"` : "";
  const body = items
    .map((it) => `<li>${inline(it.text)}${it.childHTML}</li>`)
    .join("");
  return { html: `<${tag}${startAttr}>${body}</${tag}>`, next: i };
}

export function renderMarkdown(md) {
  const src = escapeHTML(String(md ?? "")).replace(/\r\n?/g, "\n");
  return renderBlocks(src.split("\n"));
}
