// csp.mjs — parse hostnames out of a Content-Security-Policy, and classify them.
//
// WHY THIS IS A SHARED MODULE
// CSP mining is one of the few sources that finds hosts no passive-DNS aggregator has: a CSP is
// written by the people who know which backends the page actually talks to. Two places in the
// framework mine it (crawl/csp-mine.mjs and the box's js-csp-mine.sh), so the parsing rule lives
// here once rather than being re-guessed in each.
//
// THE BUG THIS EXISTS TO PREVENT
// crawl/csp-mine.mjs used to keep only entries whose TEXT contained the target's first label:
//     if (d.includes(domainKeyword)) domains.add(d)       // domainKeyword = 'acmeshop'
// which discards the entire reason to read a CSP. The valuable entries are on a DIFFERENT
// registrable domain — the brand's CDN, its asset host, a sibling product. Measured on a
// representative policy, that filter kept 2 of 7 real hosts and dropped every cross-apex one.
// Classification is the caller's job (it has the scope file); extraction must not pre-judge.
import { baseDomain } from './scopefile.mjs';

/** CSP source-list keywords and scheme-only sources that are not hostnames. */
const NOT_A_HOST = /^(?:data|blob|filesystem|mediastream|about|self|none|unsafe-inline|unsafe-eval|unsafe-hashes|strict-dynamic|report-sample)$/i;

/**
 * Every hostname a CSP mentions, lowercased, de-duplicated, wildcards unwrapped.
 * Does NOT filter by relevance — see classifyCspHosts.
 */
export function extractCspHosts(csp) {
  const out = new Set();
  // Quoted keywords ('self', 'nonce-…', 'sha256-…') can contain base64 that looks like a
  // hostname, so strip them before matching.
  const cleaned = String(csp || '')
    .replace(/'[^']*'/g, ' ')
    // Scheme prefixes must become separators, not part of the token. Real policies are full of
    // `https://host`, `wss://host`, `http://host:8443` — anchoring only on whitespace silently
    // skipped every one of them, which on a representative policy meant missing the frame-src
    // and report-uri hosts entirely.
    .replace(/\b[a-z][a-z0-9+.-]*:\/\//gi, ' ');
  const re = /(?:^|[\s;,])(?:\*\.)?((?:[a-z0-9](?:[-a-z0-9]*[a-z0-9])?\.)+[a-z]{2,})(?=[\s;,:/]|$)/gi;
  let m;
  while ((m = re.exec(cleaned))) {
    const d = m[1].toLowerCase().replace(/\.$/, '');
    if (NOT_A_HOST.test(d)) continue;
    out.add(d);
  }
  return [...out].sort();
}

/**
 * Hosts that are somebody else's product, not the target's infrastructure. Filtered so a CSP's
 * 30 analytics and font vendors do not bury the two interesting entries — but reported as a
 * count, never dropped silently.
 */
export const THIRD_PARTY_NOISE = /(?:^|\.)(?:google|googleapis|googletagmanager|google-analytics|googleadservices|gstatic|doubleclick|facebook|fbcdn|twitter|linkedin|cloudflare|cloudflareinsights|jquery|jsdelivr|unpkg|cdnjs|bootstrapcdn|fontawesome|typekit|newrelic|nr-data|sentry|datadoghq|hotjar|segment|optimizely|adobedtm|omtrdc|demdex|youtube|ytimg|vimeo|recaptcha|hcaptcha|gravatar|stripe|paypal|braintreegateway)\.[a-z.]{2,}$/i;

/**
 * Split extracted hosts three ways relative to a target.
 *
 * @param hosts  from extractCspHosts
 * @param target the engagement target (any host under the apex of interest)
 * @param inScope optional predicate (e.g. lib/scopefile.mjs scopeMatcher) — when given, it
 *        decides `subs` instead of apex matching, so a multi-root scope file is honoured.
 * @returns {{subs:string[], related:string[], thirdParty:string[], apex:string}}
 *   subs       — in scope: feed the hunt queue
 *   related    — a DIFFERENT apex the target's own CSP trusts. The best single lead for "what
 *                else do they own", and a scope-expansion question for the program. Not testable
 *                without authorization, which is exactly why it is a separate bucket.
 *   thirdParty — known vendors, filtered but counted
 */
export function classifyCspHosts(hosts, target, inScope = null) {
  const apex = baseDomain(target || '');
  const subs = [], related = [], thirdParty = [];
  for (const h of hosts) {
    const mine = inScope ? !!inScope(h) : (!!apex && (h === apex || h.endsWith('.' + apex)));
    if (mine) subs.push(h);
    else if (THIRD_PARTY_NOISE.test(h)) thirdParty.push(h);
    else related.push(h);
  }
  return { subs, related, thirdParty, apex };
}
