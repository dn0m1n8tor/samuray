// webpack-chunks.mjs — recover lazy-loaded chunk URLs from a webpack RUNTIME manifest.
//
// WHY THIS EXISTS (framework gap "F8")
// surface-mapper.mjs already recovers lazy chunks from two places:
//   - CRA / webpack `asset-manifest.json`
//   - Next.js `_buildManifest.js`
// Neither exists on a plain custom webpack build. There, the chunk list lives only inside the
// runtime bundle, as the body of `__webpack_require__.u(chunkId)` — a template built from one or
// more id->value object literals. A target with 270 code-split routes therefore presented about
// a dozen eagerly-loaded bundles to the crawler and hid everything else, because a route chunk is
// only requested when a user navigates to that route.
//
// This matters far beyond "a few more files". On one real engagement the lazy chunks carried 94%
// of the discovered API surface: 429 endpoints, of which 404 appeared in NO captured request and
// only 25 were ever seen live. Crawling cannot reach them by construction, so a crawl that misses
// the runtime manifest reports a small surface and exits 0 — the familiar shape where an
// infrastructure gap is indistinguishable from a target that simply has little to offer.
//
// SAFETY / DESIGN
// This module NEVER executes target JavaScript. It is a text parser over the runtime source and
// every export is pure, so the whole thing is testable from fixtures with no network and no
// browser. Running `eval` on a bundle pulled from the target would hand the target arbitrary code
// execution inside the tool that is assessing it.

/** Read a quoted string literal starting at `i` (which must be the quote). */
function readString(src, i) {
  const q = src[i];
  let out = '';
  let j = i + 1;
  while (j < src.length) {
    const c = src[j];
    if (c === '\\') {
      const n = src[j + 1];
      // Only the escapes that realistically appear in a path template; anything else passes through.
      out += n === 'n' ? '\n' : n === 't' ? '\t' : n === 'r' ? '\r' : n;
      j += 2;
      continue;
    }
    if (c === q) return { str: out, next: j + 1 };
    out += c;
    j++;
  }
  return { str: out, next: j };          // unterminated: take what we have
}

/** Read a balanced {...} / (...) / [...] run starting at `i` (which must be the opener). */
function readBalanced(src, i, open, close) {
  let depth = 0;
  let j = i;
  while (j < src.length) {
    const c = src[j];
    if (c === '"' || c === "'" || c === '`') { j = readString(src, j).next; continue; }
    if (c === open) depth++;
    else if (c === close) { depth--; if (depth === 0) return { body: src.slice(i, j + 1), next: j + 1 }; }
    j++;
  }
  return { body: src.slice(i), next: src.length };
}

/**
 * Parse an object literal of chunk id -> string, e.g. {12:"a1b2",34:"c3d4"} or {"a":"x"}.
 * Returns null when it is not that shape, so an unrelated object literal in the same expression
 * (an options bag, say) is skipped rather than contributing junk ids.
 */
export function parseIdMap(objSrc) {
  const inner = objSrc.replace(/^\{/, '').replace(/\}$/, '');
  if (!inner.trim()) return null;
  const map = new Map();
  const re = /(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_$]+))\s*:\s*(?:"([^"]*)"|'([^']*)'|(\d+))/g;
  let m;
  let pairs = 0;
  while ((m = re.exec(inner))) {
    const key = m[1] ?? m[2] ?? m[3];
    const val = m[4] ?? m[5] ?? m[6];
    if (key === undefined || val === undefined) continue;
    map.set(String(key), String(val));
    pairs++;
  }
  if (!pairs) return null;
  // A map of ids is overwhelmingly keyed by number-ish ids. Require that most keys look like ids
  // so that, e.g., a MIME-type lookup table does not masquerade as a chunk map.
  const idish = [...map.keys()].filter(k => /^[0-9]+$/.test(k) || /^[A-Za-z0-9_$-]+$/.test(k)).length;
  if (idish / map.size < 0.9) return null;
  return map;
}

/**
 * Tokenize a chunk-URL template expression into ordered parts.
 * Each part is one of:
 *   { lit: '…' }                 a literal path fragment
 *   { map: Map, fallback: bool } an id -> value lookup; `fallback` means `{…}[id]||id`
 *   { id: true }                 the chunk id itself, concatenated directly
 */
export function parseTemplate(expr, paramName = 'chunkId') {
  const parts = [];
  let i = 0;
  while (i < expr.length) {
    const c = expr[i];
    if (c === '"' || c === "'" || c === '`') {
      const r = readString(expr, i);
      if (r.str) parts.push({ lit: r.str });
      i = r.next;
      continue;
    }
    if (c === '{') {
      const r = readBalanced(expr, i, '{', '}');
      const map = parseIdMap(r.body);
      const after = expr.slice(r.next, r.next + 64);
      const lookup = after.match(/^\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*(\|\|\s*[A-Za-z_$][\w$]*)?/);
      if (map && lookup) parts.push({ map, fallback: Boolean(lookup[1]) });
      i = r.next + (lookup ? lookup[0].length : 0);
      continue;
    }
    // a bare reference to the chunk-id parameter, concatenated into the path
    const idm = expr.slice(i).match(/^([A-Za-z_$][\w$]*)/);
    if (idm) {
      if (idm[1] === paramName) parts.push({ id: true });
      i += idm[1].length;
      continue;
    }
    i++;
  }
  return parts;
}

/** Build the URL a given chunk id resolves to, or null when a required map has no entry for it. */
export function resolveChunk(parts, id) {
  let out = '';
  for (const p of parts) {
    if (p.lit !== undefined) { out += p.lit; continue; }
    if (p.id) { out += id; continue; }
    if (p.map) {
      if (p.map.has(id)) out += p.map.get(id);
      else if (p.fallback) out += id;
      else return null;                   // this id is not in this template's set
    }
  }
  return out || null;
}

/**
 * Locate every chunk-URL builder in a runtime source: `__webpack_require__.u` for JS and
 * `.miniCssF` for extracted CSS. Both have the same shape, so both are parsed the same way.
 * Returns [{ kind, paramName, expr }].
 */
export function findChunkFns(src) {
  const out = [];
  const re = /\.(u|miniCssF)\s*=\s*(?:function\s*)?\(?\s*([A-Za-z_$][\w$]*)?\s*\)?\s*(=>)?\s*/g;
  let m;
  while ((m = re.exec(src))) {
    const kind = m[1] === 'u' ? 'js' : 'css';
    const paramName = m[2] || 'chunkId';
    let i = re.lastIndex;
    let expr = null;
    if (src[i] === '{') {
      // function/arrow with a block body — take the `return …` expression
      const body = readBalanced(src, i, '{', '}').body;
      const r = body.match(/return\s+([\s\S]+?);?\s*\}$/);
      if (r) expr = r[1];
    } else {
      // concise arrow body: read to the end of the expression
      if (src[i] === '(') expr = readBalanced(src, i, '(', ')').body;
      else {
        let j = i;
        let depth = 0;
        while (j < src.length) {
          const c = src[j];
          if (c === '"' || c === "'" || c === '`') { j = readString(src, j).next; continue; }
          if (c === '{' || c === '(' || c === '[') depth++;
          else if (c === '}' || c === ')' || c === ']') { if (depth === 0) break; depth--; }
          else if ((c === ',' || c === ';') && depth === 0) break;
          j++;
        }
        expr = src.slice(i, j);
      }
    }
    if (expr && expr.trim()) out.push({ kind, paramName, expr: expr.trim() });
  }
  return out;
}

/** The webpack public path (`__webpack_require__.p = "…"`), used to resolve a chunk's relative URL. */
export function publicPathOf(src) {
  const m = src.match(/\.p\s*=\s*["']([^"']*)["']/);
  return m ? m[1] : '';
}

/** True when this source looks like a webpack runtime at all — cheap gate before parsing. */
export function looksLikeWebpackRuntime(src) {
  const s = String(src || '');
  return /__webpack_require__|webpackJsonp|webpackChunk|\.miniCssF\s*=/.test(s);
}

/**
 * Enumerate every lazy chunk URL a webpack runtime can build.
 *
 * @param src   the runtime bundle source (or any bundle; the gate rejects non-runtimes)
 * @returns {{ publicPath, chunks: Array<{id,kind,url}>, templates: number }}
 */
export function enumerateChunks(src) {
  const text = String(src || '');
  if (!looksLikeWebpackRuntime(text)) return { publicPath: '', chunks: [], templates: 0 };
  const publicPath = publicPathOf(text);
  const fns = findChunkFns(text);
  const seen = new Set();
  const chunks = [];
  let templates = 0;
  for (const fn of fns) {
    const parts = parseTemplate(fn.expr, fn.paramName);
    const maps = parts.filter(p => p.map);
    if (!maps.length) continue;           // nothing enumerable without at least one id map
    templates++;
    const ids = new Set();
    for (const p of maps) for (const k of p.map.keys()) ids.add(k);
    for (const id of ids) {
      const rel = resolveChunk(parts, id);
      if (!rel) continue;
      const url = publicPath && !/^(?:[a-z]+:)?\/\//i.test(rel) && !rel.startsWith('/')
        ? publicPath.replace(/\/?$/, '/') + rel.replace(/^\//, '')
        : rel;
      const key = fn.kind + ' ' + url;
      if (seen.has(key)) continue;
      seen.add(key);
      chunks.push({ id, kind: fn.kind, url });
    }
  }
  return { publicPath, chunks, templates };
}
