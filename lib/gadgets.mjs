/**
 * gadgets.mjs — read the signal bus as CHAIN INGREDIENTS.
 *
 * A gadget is a half-bug: something a specialist tested and found falls short on its own, but
 * which is exactly the missing link in another chain. "This parameter reflects my input but does
 * not execute." "This endpoint takes a URL but validates the scheme." "The session cookie has no
 * HttpOnly." "An auth token travels in a query string."
 *
 * Specialists write no finding for these, so until now they were discarded at the end of every
 * run, and build-chains.mjs could only ever combine CONFIRMED findings — the smallest possible
 * ingredient set, and the reason a well-built target yields "0 findings" rather than one good
 * chain assembled from four halves.
 *
 * THERE IS NO SEPARATE GADGET FILE. Specialists already have an append-only bus
 * (lib/signal.mjs -> out/<host>/signals.jsonl) with a documented CLI, MSYS path handling and
 * per-specialist routing. A parallel store would mean two places to write, two instruction blocks
 * competing in the briefing, and gadgets silently missing whenever an agent picked the wrong one.
 * This module is a READER over that bus: it maps signal `type` to the ingredient flags
 * build-chains tests, and adds nothing to the write path.
 *
 * As a library:
 *   import { readGadgets, gadgetIndex, renderGadgetsMd } from '../lib/gadgets.mjs';
 */
import { readSignals } from './signal.mjs';

/**
 * signal type -> what it means as a chain ingredient.
 * Several pre-existing routing types are gadgets by nature (a `reflection` signal IS the
 * "reflects but does not execute" gadget), so they map here too rather than being re-reported
 * under a new name.
 */
export const GADGET_KINDS = {
  // pre-existing signal types that are chain ingredients
  reflection: 'Parameter reflects attacker input into the response but does not execute.',
  'error-leak': 'Error response discloses internals (paths, SQL, stack, versions) without impact yet.',
  secret: 'A credential-shaped string was found; not yet shown to authenticate anything.',
  'internal-host': 'An internal hostname / IP observed in JS, config or an error.',
  cache: 'A caching layer was observed in front of the response.',
  csrf: 'A state-changing request appears to lack CSRF protection.',
  jwt: 'A JWT is in use; crypto not yet attacked.',
  // gadget-specific types
  'reflects-host': 'Response echoes the Host / X-Forwarded-Host header into a body or a link.',
  'no-httponly': 'Session-bearing cookie readable from JavaScript.',
  'parent-domain-cookie': 'Cookie scoped to the parent domain, so any subdomain can read it.',
  'token-in-url': 'An auth / reset / session token travels in a URL or Referer.',
  'predictable-id': 'Object identifiers are sequential or otherwise guessable (authz still holds).',
  'postmessage-origin': 'A message listener exists; origin check absent or unverified.',
  'cache-key-unkeyed': 'A request header influences the response but is not part of the cache key.',
  'takes-url-validated': 'Endpoint accepts a URL but validates it (scheme/allow-list) — needs a bypass.',
  'redirect-filtered': 'Redirect parameter exists but is filtered — needs a parser differential.',
  'auth-on-url-only': 'Authorization appears to key on the URL while the action keys on the body.',
  'step-skippable': 'A multi-step flow accepted an out-of-order request (no impact demonstrated).',
  'upload-accepted': 'File upload accepted a non-trivial type; retrieval path not yet reached.',
  'rate-limit-absent': 'No rate limit on an endpoint that is not itself sensitive yet.',
  'no-csrf-token': 'State-changing endpoint with no CSRF token and no SameSite protection.',
};

/** The signal types that build-chains treats as ingredients. */
export const GADGET_TYPES = new Set(Object.keys(GADGET_KINDS));

/**
 * Every gadget-bearing signal for this host, de-duplicated on (type, path, param, method).
 * @param {string} DIR out/<host>
 */
export function readGadgets(DIR) {
  const seen = new Set();
  const out = [];
  for (const s of readSignals(DIR)) {
    if (!s || !GADGET_TYPES.has(s.type)) continue;
    const k = `${s.type}|${s.path || ''}|${s.param || ''}|${s.method || ''}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({
      kind: s.type,
      detail: s.note || GADGET_KINDS[s.type] || '',
      where: s.path || '',
      method: s.method || '',
      param: s.param || '',
      specialist: s.from || '',
      at: s.ts || '',
    });
  }
  return out;
}

/** kind -> true, for cheap ingredient tests in build-chains. */
export function gadgetIndex(DIR) {
  const idx = {};
  for (const g of readGadgets(DIR)) idx[g.kind] = true;
  return idx;
}

/** Render the gadget list for a chain briefing. */
export function renderGadgetsMd(gadgets) {
  if (!gadgets || !gadgets.length) return '';
  const byKind = new Map();
  for (const g of gadgets) { if (!byKind.has(g.kind)) byKind.set(g.kind, []); byKind.get(g.kind).push(g); }
  let md = '';
  for (const [kind, list] of [...byKind.entries()].sort()) {
    md += `- **${kind}** — ${GADGET_KINDS[kind] || 'specialist-defined'}\n`;
    for (const g of list.slice(0, 6)) {
      const loc = `\`${g.method ? g.method + ' ' : ''}${g.where || '(no path)'}\``;
      md += `  - ${loc}${g.param ? ` param \`${g.param}\`` : ''}: ${g.detail}${g.specialist ? ` _(${g.specialist})_` : ''}\n`;
    }
    if (list.length > 6) md += `  - …and ${list.length - 6} more of this kind\n`;
  }
  return md;
}
