#!/usr/bin/env node
/**
 * csp-mine.mjs — Extract subdomains from Content-Security-Policy headers.
 * Crawls live hosts and parses CSP directives (connect-src, script-src, img-src, etc.)
 * to find whitelisted internal subdomains.
 *
 * Reads:  deep-final/live-verified.txt
 * Writes: deep-final/csp-subs.txt        (discovered subdomains)
 *         deep-final/csp-mine.json        (structured CSP data)
 *
 * Usage:  node crawl/csp-mine.mjs --from <deep-final> --target domain.com [--concurrency 10]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { scopeMatcher } from '../lib/scopefile.mjs';
import { extractCspHosts, classifyCspHosts } from '../lib/csp.mjs';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const CONC = Number(opt('--concurrency', 10));
const SCOPE_FILE = opt('--scope', process.env.SCOPE_FILE || '');
if (!TARGET) { console.error('usage: node crawl/csp-mine.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };


async function fetchCSP(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 10000);
  try {
    const r = await fetch(url, { signal: ctl.signal, redirect: 'follow', headers: { 'User-Agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0' } });
    clearTimeout(t);
    const cspHeader = r.headers.get('content-security-policy') || '';
    const cspROHeader = r.headers.get('content-security-policy-report-only') || '';

    const html = await r.text();
    const metaCSP = [];
    const metaRe = /<meta[^>]+http-equiv=["']content-security-policy["'][^>]+content=["']([^"']+)/gi;
    let mm;
    while ((mm = metaRe.exec(html))) metaCSP.push(mm[1]);

    return { url, csp: cspHeader, cspRO: cspROHeader, metaCSP, status: r.status };
  } catch { clearTimeout(t); return null; }
}

async function main() {
  const lv = path.join(DIR, 'live-verified.txt');
  const hosts = existsSync(lv)
    ? readLines(lv).map(u => u.replace(/\/+$/, ''))
    : [`https://${TARGET}`];

  console.error(`[csp-mine] scanning ${hosts.length} host(s) for CSP headers…`);

  const allSubs = new Set();
  const results = [];
  const queue = [...hosts];
  const paths = ['/', '/login', '/api', '/app', '/admin'];

  async function worker() {
    while (queue.length) {
      const host = queue.shift();
      for (const p of paths) {
        const data = await fetchCSP(host + p);
        if (!data) continue;
        const allCSP = [data.csp, data.cspRO, ...data.metaCSP].filter(Boolean);
        if (!allCSP.length) continue;

        const domains = new Set();
        for (const csp of allCSP) {
          for (const d of extractCspHosts(csp)) domains.add(d);
        }

        if (domains.size) {
          results.push({ url: data.url + p, cspSources: allCSP.length, domains: [...domains] });
          for (const d of domains) allSubs.add(d);
        }
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));

  // Classify, the way recon/dns-chain.mjs already does for SPF/NS chains: keep BOTH halves.
  //   csp-subs.txt            subdomains of the target's own registrable domain → feed the queue
  //   csp-related-domains.txt a different apex the target's own CSP trusts → asset/scope intel,
  //                           and the single best lead for "what else do they own"
  // eTLD+1 via lib/scopefile.mjs so multi-level suffixes (co.uk, com.au, co.in…) are handled —
  // naive last-two-labels would call `example.co.uk` an apex of `co.uk` and mis-sort everything.
  const all = [...allSubs].sort();
  // SCOPE_FILE, when the engagement has one, beats apex matching: a multi-root scope (several
  // brands under one program) would otherwise have every root but the target's classed "related".
  const scopeFn = SCOPE_FILE && existsSync(path.resolve(SCOPE_FILE))
    ? (() => { const m = scopeMatcher(path.resolve(SCOPE_FILE)); return m.empty ? null : m; })()
    : null;
  const { subs, related, thirdParty, apex } = classifyCspHosts(all, TARGET, scopeFn);
  if (scopeFn) console.log(`[csp-mine] classifying against SCOPE_FILE (${scopeFn.inPats.length} in-scope pattern(s))`);

  writeFileSync(path.join(DIR, 'csp-subs.txt'), subs.join('\n') + (subs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'csp-related-domains.txt'), related.join('\n') + (related.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'csp-mine.json'), JSON.stringify({
    target: TARGET, apex, hostsScanned: hosts.length,
    subsFound: subs.length, relatedFound: related.length, thirdPartyFiltered: thirdParty.length,
    subs, related, thirdParty, results,
  }, null, 2));

  console.log(`[csp-mine] ${subs.length} in-apex subdomain(s) + ${related.length} related domain(s) from CSP across ${hosts.length} host(s)`);
  for (const s of subs.slice(0, 30)) console.log(`    sub      ${s}`);
  for (const s of related.slice(0, 30)) console.log(`    related  ${s}`);
  if (thirdParty.length) console.log(`  (${thirdParty.length} known third-party/CDN host(s) filtered out)`);
  if (!all.length) {
    // "No CSP header anywhere" and "a CSP that named nothing useful" are different results, and
    // an empty csp-subs.txt cannot tell them apart.
    const withCSP = results.length;
    console.log(`  note: ${withCSP} response(s) carried a CSP. ${withCSP ? 'They named no hostnames.' : 'NONE carried a CSP header — this is an absent test, not a clean negative.'}`);
  }
}
main().catch(e => { console.error(`[csp-mine] fatal: ${e.message}`); process.exit(1); });
