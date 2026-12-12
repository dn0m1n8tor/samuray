/**
 * response-class.mjs — shared response oracles for access-control work. Used by send-as.mjs (per
 * request), build-access-matrix.mjs (did a role really ACCESS an endpoint? do two roles' responses
 * really differ?) and second-order.mjs.
 *
 *   classifyResponse(status, text, contentType, location)
 *     → 'real-data' | 'empty' | 'empty-shell' | 'soft-deny' | 'login-page' | 'login-redirect' |
 *       'redirect' | 'hard-deny' | 'not-found' | 'client-error' | 'server-error'
 *     Only 'real-data' can ever be an access-control finding.
 *
 *   structuralDiff(bodyA, bodyB, contentType)
 *     → { differs:boolean, kind:'json'|'html'|'text', score:0..1, detail }
 *     JSON: compares the key-path set + leaf count (a 20 % byte difference from a timestamp or a
 *     longer list is NOT a different document; a missing/extra field IS). HTML: compares the visible
 *     text word-set (Jaccard). Text: length ratio as before.
 */

export function classifyResponse(status, text, contentType = '', location = '') {
  text = String(text || '');
  if (status >= 300 && status < 400) return /\/(login|sign-?in|sso|auth|oauth)(\/|\?|$)/i.test(location || '') ? 'login-redirect' : 'redirect';
  if (status >= 500) return 'server-error';
  if (status === 401 || status === 403) return 'hard-deny';
  if (status === 404) return 'not-found';
  if (status >= 400) return 'client-error';
  const len = text.length;
  if (len < 5) return 'empty';
  const snippet = text.slice(0, 2000);
  if (len < 100 && /^\s*(\{\s*\}|\[\s*\]|null|""|'')\s*$/.test(text.trim())) return 'empty-shell';
  if (/access\s+denied|permission\s+denied|not\s+authorized|insufficient\s+permission|not\s+allowed/i.test(snippet) ||
      /"(error|message)":\s*"[^"]*\b(denied|forbidden|unauthorized|not allowed)\b/i.test(snippet)) return 'soft-deny';
  if (/<input[^>]+type=["']?password/i.test(snippet)) return 'login-page';
  if (/json/i.test(contentType) || /^\s*[\[{]/.test(text)) {
    try {
      const j = JSON.parse(text);
      if (j && typeof j === 'object' && !Array.isArray(j)) {
        const keys = Object.keys(j);
        if (keys.length <= 1 && keys.every(k => /^(status|ok|success|message|code|result)$/i.test(k))) return 'empty-shell';
        if (keys.length <= 2 && keys.every(k => /^(data|items|results|records|status|ok|success|message|code|result)$/i.test(k)) && keys.every(k => j[k] == null || (Array.isArray(j[k]) && !j[k].length) || (typeof j[k] === 'object' && !Object.keys(j[k]).length) || typeof j[k] !== 'object')) return 'empty-shell';
      }
      if (Array.isArray(j) && j.length === 0) return 'empty-shell';
    } catch {}
    return 'real-data';
  }
  if (len < 200 && !/[<{[]/.test(text.trim()[0] || '')) return 'empty-shell';
  return 'real-data';
}

// ── structural signatures ──
function jsonPaths(v, prefix, out, depth) {
  if (depth > 4 || out.paths.size > 400) return;
  if (Array.isArray(v)) { out.leaves += v.length ? 0 : 1; out.paths.add(prefix + '[]'); for (const x of v.slice(0, 20)) jsonPaths(x, prefix + '[]', out, depth + 1); return; }
  if (v && typeof v === 'object') { for (const k of Object.keys(v)) { out.paths.add(prefix + '.' + k); jsonPaths(v[k], prefix + '.' + k, out, depth + 1); } return; }
  out.leaves++;
}
const visibleWords = (html) => {
  const txt = String(html).replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&[a-z#0-9]+;/gi, ' ');
  const words = new Set(); for (const w of txt.toLowerCase().split(/[^a-z0-9@._-]+/)) if (w.length >= 3 && !/^\d+$/.test(w)) words.add(w);
  return words;
};
const jaccard = (a, b) => { if (!a.size && !b.size) return 1; let inter = 0; for (const x of a) if (b.has(x)) inter++; return inter / (a.size + b.size - inter); };

export function structuralDiff(a, b, contentType = '') {
  a = String(a || ''); b = String(b || '');
  const isJson = /json/i.test(contentType) || (/^\s*[\[{]/.test(a) && /^\s*[\[{]/.test(b));
  if (isJson) {
    let ja, jb; try { ja = JSON.parse(a); jb = JSON.parse(b); } catch { ja = jb = undefined; }
    if (ja !== undefined) {
      const sa = { paths: new Set(), leaves: 0 }, sb = { paths: new Set(), leaves: 0 };
      jsonPaths(ja, '$', sa, 0); jsonPaths(jb, '$', sb, 0);
      const pathSim = jaccard(sa.paths, sb.paths);
      const leafRatio = Math.max(sa.leaves, sb.leaves) ? Math.min(sa.leaves, sb.leaves) / Math.max(sa.leaves, sb.leaves) : 1;
      const onlyA = [...sa.paths].filter(p => !sb.paths.has(p)).slice(0, 8), onlyB = [...sb.paths].filter(p => !sa.paths.has(p)).slice(0, 8);
      const differs = pathSim < 0.9 || leafRatio < 0.5;
      return { differs, kind: 'json', score: Math.round((1 - Math.min(pathSim, leafRatio)) * 100) / 100, detail: differs ? `key-path similarity ${Math.round(pathSim * 100)}%, leaf ratio ${Math.round(leafRatio * 100)}%${onlyA.length ? `; only in A: ${onlyA.join(',')}` : ''}${onlyB.length ? `; only in B: ${onlyB.join(',')}` : ''}` : 'same structure' };
    }
  }
  if (/html/i.test(contentType) || /<\s*(html|body|div|table)\b/i.test(a)) {
    const wa = visibleWords(a), wb = visibleWords(b);
    const sim = jaccard(wa, wb);
    return { differs: sim < 0.8, kind: 'html', score: Math.round((1 - sim) * 100) / 100, detail: `visible-text similarity ${Math.round(sim * 100)}% (${wa.size} vs ${wb.size} words)` };
  }
  const maxLen = Math.max(a.length, b.length); const diff = Math.abs(a.length - b.length);
  return { differs: maxLen > 0 && diff > 100 && diff / maxLen > 0.2, kind: 'text', score: maxLen ? Math.round(diff / maxLen * 100) / 100 : 0, detail: `length ${a.length} vs ${b.length}` };
}

/** Format-preserving throwaway for an id segment: same shape, guaranteed non-existent. */
export function throwawayFor(seg) {
  const s = String(seg);
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return '00000000-0000-4000-8000-000000000000';
  if (/^[0-9a-f]{24}$/i.test(s)) return '000000000000000000000000';
  if (/^\d+$/.test(s)) return '999000999';
  if (/^[0-9a-f]{8,}$/i.test(s)) return 'f'.repeat(s.length);
  return '999000999';
}
