// endpoint-inventory.mjs — turn an endpoint inventory into a test queue, and measure what of it
// was ever actually exercised.
//
// WHY THIS EXISTS
// A deep engagement can build an excellent inventory of the target's API surface by mining source
// maps and lazy chunks — far more than crawling reaches. On one real run that inventory held 429
// endpoints, of which only 25 had ever been seen in a captured request. Nothing in the framework
// read it:
//
//     $ grep -rln "endpoint-inventory" --include=*.mjs .
//     (no output)
//
// So the inventory was a document, not a work queue. The specialists tested whatever the crawl
// surfaced, and 139 of 267 endpoints classified SAFE TO CALL were never called even once — not
// because anyone judged them uninteresting, but because no stage routed work to them. That is the
// same defect as every other orphaned-output bug in this framework: a stage produces intel and no
// consumer reads it, so the gap is invisible and the run still exits 0.
//
// FAIL-CLOSED ON SAFETY
// The inventory's `safety` field is the only thing standing between an automated pass and a
// request that cancels a real order, sends a real SMS, or moves real money. This module therefore
// treats ONLY the exact string 'read-safe' as callable. A missing, misspelled, or unrecognised
// safety value is EXCLUDED, never defaulted to callable. A classifier that fails open on an
// endpoint it does not understand is worse than no classifier, because it looks like one.

/** The one safety value that may be called by an automated pass. */
export const CALLABLE = 'read-safe';

/** Safety values we recognise and deliberately refuse. Anything unlisted is refused too. */
export const REFUSED = ['DO-NOT-CALL', 'NEVER-CALL'];

/** Inventories are written as a JSON array or as an object keyed "0".."N". Accept both. */
export function normalizeInventory(raw) {
  if (Array.isArray(raw)) return raw.filter(e => e && typeof e === 'object');
  if (raw && typeof raw === 'object') return Object.values(raw).filter(e => e && typeof e === 'object');
  return [];
}

/**
 * Decide whether an entry may be called, and say why not when it may not.
 * @returns {{callable: boolean, reason: string}}
 */
export function classifySafety(entry) {
  const s = entry && entry.safety;
  if (s === CALLABLE) return { callable: true, reason: 'read-safe' };
  if (typeof s !== 'string' || !s.trim()) return { callable: false, reason: 'unclassified' };
  if (REFUSED.includes(s)) return { callable: false, reason: s };
  return { callable: false, reason: 'unrecognised-safety:' + s };
}

/** True when a path segment is a placeholder rather than a literal: {id}, {{0}}, :id. */
const isPlaceholder = (s) => /^\{\{?.*\}?\}$/.test(s) || /^:/.test(s);

/**
 * The comparison key used to ask "was this endpoint ever requested?" — the STABLE LITERAL PREFIX
 * of the path, truncated at the first placeholder and capped at `segs` segments.
 *
 * Truncating is the whole trick. The inventory holds `/1/orders/{orderId}/info` while a captured
 * request holds `/1/orders/ORD123/info`. Dropping the placeholder but keeping `info` yields
 * `1/orders/info`, which is NOT a substring of the real request, so every templated endpoint
 * would be misreported as never-requested — inflating the untested count with false gaps and
 * sending a second pass at endpoints that were already covered. Stopping at the placeholder gives
 * `1/orders`, which does match.
 *
 * This is still a HEURISTIC and is labelled as one wherever it is reported: a short stem can be
 * shared by sibling routes. It is for finding the untested bulk, not for certifying any single
 * endpoint as covered.
 */
export function pathStem(p, segs = 4) {
  const out = [];
  for (const seg of String(p || '').split(/[?#]/)[0].split('/')) {
    if (!seg) continue;
    if (isPlaceholder(seg)) break;             // stop at the first variable segment
    out.push(seg);
    if (out.length >= segs) break;
  }
  return out.join('/');
}

/**
 * Was this stem requested? Requires a path BOUNDARY after the stem, so `/api/1/epsilon` is not
 * counted as exercised merely because `/api/1/epsilon-unrelated` appears in the corpus. Without
 * the boundary the heuristic silently overcounts coverage, which is the one direction that
 * matters: it would hide an untested endpoint rather than invent one.
 */
export function exercisedIn(stem, corpus) {
  if (!stem) return false;
  const esc = stem.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  try { return new RegExp(esc + '(?:[/?"\'\\s,;:)\\]}\\\\]|$)').test(String(corpus || '')); }
  catch { return String(corpus || '').includes(stem); }
}

/**
 * Build the queue.
 *
 * @param entries              normalized inventory entries
 * @param opts.inScope         predicate from lib/scopefile.mjs; an out-of-scope path is excluded
 * @param opts.trafficCorpus   concatenated text of captured requests; used only to split the
 *                             callable set into exercised vs untested
 * @param opts.host            host to resolve a relative path against for the scope check
 */
export function buildQueue(entries, { inScope = null, trafficCorpus = '', host = '' } = {}) {
  const queue = [];
  const excluded = [];
  const byReason = {};
  const corpus = String(trafficCorpus || '');

  for (const e of entries) {
    const p = e.path || e.endpoint;
    if (!p) { excluded.push({ entry: e, reason: 'no-path' }); byReason['no-path'] = (byReason['no-path'] || 0) + 1; continue; }

    const safety = classifySafety(e);
    if (!safety.callable) {
      excluded.push({ path: p, reason: safety.reason });
      byReason[safety.reason] = (byReason[safety.reason] || 0) + 1;
      continue;
    }
    // The inventory's own scope annotations win outright — they were set by someone looking at
    // the ROE, which this module cannot see.
    if (e.out_of_scope_host) {
      excluded.push({ path: p, reason: 'out-of-scope-host' });
      byReason['out-of-scope-host'] = (byReason['out-of-scope-host'] || 0) + 1;
      continue;
    }
    if (inScope && host && !String(p).startsWith('http')) {
      if (!inScope(host)) {
        excluded.push({ path: p, reason: 'host-not-in-scope' });
        byReason['host-not-in-scope'] = (byReason['host-not-in-scope'] || 0) + 1;
        continue;
      }
    }
    if (inScope && /^https?:\/\//i.test(String(p))) {
      let h = '';
      try { h = new URL(String(p)).hostname; } catch { }
      if (h && !inScope(h)) {
        excluded.push({ path: p, reason: 'absolute-url-out-of-scope' });
        byReason['absolute-url-out-of-scope'] = (byReason['absolute-url-out-of-scope'] || 0) + 1;
        continue;
      }
    }

    const stem = pathStem(p);
    const exercised = exercisedIn(stem, corpus);
    queue.push({
      path: p,
      host: e.host || host || '',
      stem,
      exercised,
      observed_live: Boolean(e.observed_live),
      sources: e.sources ?? null,
      // A read-safe sibling of a restricted endpoint is still the better probe, but the operator
      // should know it sits next to something dangerous.
      warn: e.shadows_restricted ? 'shadows a restricted endpoint' : (e.warning || null),
      note: e.safety_note || e.scope_note || null,
      discovered_by: e.discovered_by || null,
    });
  }

  // Untested first — that is the entire point of building this.
  queue.sort((a, b) => (Number(a.exercised) - Number(b.exercised)) || a.path.localeCompare(b.path));

  const untested = queue.filter(q => !q.exercised);
  const byArea = {};
  for (const q of untested) {
    const k = '/' + q.path.split('/').filter(Boolean).slice(0, 2).join('/');
    byArea[k] = (byArea[k] || 0) + 1;
  }

  return {
    total: entries.length,
    callable: queue.length,
    exercised: queue.length - untested.length,
    untested: untested.length,
    queue,
    untestedPaths: untested.map(q => q.path),
    excluded,
    byReason,
    byArea,
  };
}

/** A short operator-facing report. Returns '' when the inventory yielded nothing callable. */
export function queueMarkdown(r, { limit = 80 } = {}) {
  if (!r.callable) return '';
  const pct = r.callable ? Math.round((r.untested / r.callable) * 100) : 0;
  let md = `# Endpoint test queue\n\n`;
  md += `| | |\n|---|---|\n`;
  md += `| inventory entries | ${r.total} |\n`;
  md += `| callable (\`safety == "${CALLABLE}"\`) | ${r.callable} |\n`;
  md += `| already exercised | ${r.exercised} |\n`;
  md += `| **never requested** | **${r.untested} (${pct}%)** |\n\n`;
  md += `Everything not callable was excluded, by reason:\n\n`;
  for (const [k, v] of Object.entries(r.byReason).sort((a, b) => b[1] - a[1])) md += `- \`${k}\` — ${v}\n`;
  md += `\n> "Exercised" is a heuristic. An endpoint counts as exercised when the literal prefix of\n`;
  md += `> its path — truncated at the first \`{placeholder}\` and capped at four segments — appears\n`;
  md += `> in the captured-traffic corpus followed by a path boundary. A heavily templated route\n`;
  md += `> such as \`/1/orders/{id}/info\` therefore matches on \`1/orders\` alone, so it can\n`;
  md += `> overcount: a sibling route under the same prefix also satisfies it. Treat this as a\n`;
  md += `> floor on the untested set, not as proof that any single endpoint was covered.\n\n`;
  if (Object.keys(r.byArea).length) {
    md += `## Untested, by area\n\n`;
    for (const [k, v] of Object.entries(r.byArea).sort((a, b) => b[1] - a[1])) md += `- **${k}** — ${v}\n`;
    md += `\n`;
  }
  md += `## Queue (untested first)\n\n| # | path | exercised | notes |\n|---|---|---|---|\n`;
  r.queue.slice(0, limit).forEach((q, i) => {
    const notes = [q.warn, q.note].filter(Boolean).join('; ');
    md += `| ${i + 1} | \`${q.path}\` | ${q.exercised ? 'yes' : '**no**'} | ${notes || ''} |\n`;
  });
  if (r.queue.length > limit) md += `\n_…and ${r.queue.length - limit} more — see endpoint-queue.json._\n`;
  return md;
}
