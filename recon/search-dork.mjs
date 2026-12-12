#!/usr/bin/env node
/**
 * search-dork.mjs — Discover subdomains via search engine dorking.
 * Uses Google Custom Search API, Bing Web Search API, and DuckDuckGo scraping.
 *
 * Env:    GOOGLE_CSE_KEY + GOOGLE_CSE_CX (optional, for Google Custom Search)
 *         BING_API_KEY (optional, for Bing Web Search)
 *
 * Writes: deep-final/dork-subs.txt       (discovered subdomains)
 *         deep-final/search-dork.json     (structured results)
 *
 * Usage:  node recon/search-dork.mjs --from <deep-final> --target domain.com [--max-pages 5]
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const MAX_PAGES = Number(opt('--max-pages', 5));
if (!TARGET) { console.error('usage: node recon/search-dork.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const GOOGLE_KEY = process.env.GOOGLE_CSE_KEY || '';
const GOOGLE_CX = process.env.GOOGLE_CSE_CX || '';
const BING_KEY = process.env.BING_API_KEY || '';

const allSubs = new Set();
const results = { google: [], bing: [], duckduckgo: [], crtsh: [], rapiddns: [] };

function extractSubdomains(text) {
  const re = new RegExp(`([a-z0-9][-a-z0-9]*\\.)*${TARGET.replace(/\./g, '\\.')}`, 'gi');
  const subs = new Set();
  let m;
  while ((m = re.exec(text))) subs.add(m[0].toLowerCase());
  return [...subs];
}

async function fetchText(url, headers = {}, timeout = 12000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeout);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', ...headers } });
    clearTimeout(t);
    return r.ok ? r.text() : null;
  } catch { clearTimeout(t); return null; }
}

async function fetchJSON(url, headers = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 12000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0', ...headers } });
    clearTimeout(t);
    return r.ok ? r.json() : null;
  } catch { clearTimeout(t); return null; }
}

async function googleCSE() {
  if (!GOOGLE_KEY || !GOOGLE_CX) return;
  console.error('[search] Google CSE…');
  const queries = [`site:*.${TARGET} -www`, `site:${TARGET} inurl:admin`, `site:${TARGET} inurl:api`, `site:${TARGET} inurl:dev OR inurl:staging`];
  for (const q of queries) {
    for (let start = 1; start <= MAX_PAGES * 10; start += 10) {
      const data = await fetchJSON(`https://www.googleapis.com/customsearch/v1?key=${GOOGLE_KEY}&cx=${GOOGLE_CX}&q=${encodeURIComponent(q)}&start=${start}&num=10`);
      if (!data?.items?.length) break;
      for (const item of data.items) {
        const subs = extractSubdomains(item.link + ' ' + (item.title || '') + ' ' + (item.snippet || ''));
        for (const s of subs) { allSubs.add(s); results.google.push({ query: q, url: item.link, sub: s }); }
      }
      await new Promise(ok => setTimeout(ok, 500));
    }
  }
}

async function bingSearch() {
  if (!BING_KEY) return;
  console.error('[search] Bing Web Search…');
  const queries = [`site:${TARGET} -www.${TARGET}`, `site:${TARGET} inurl:admin`, `site:${TARGET} inurl:api`];
  for (const q of queries) {
    for (let offset = 0; offset < MAX_PAGES * 10; offset += 10) {
      const data = await fetchJSON(`https://api.bing.microsoft.com/v7.0/search?q=${encodeURIComponent(q)}&count=10&offset=${offset}`, { 'Ocp-Apim-Subscription-Key': BING_KEY });
      if (!data?.webPages?.value?.length) break;
      for (const item of data.webPages.value) {
        const subs = extractSubdomains(item.url + ' ' + (item.name || '') + ' ' + (item.snippet || ''));
        for (const s of subs) { allSubs.add(s); results.bing.push({ query: q, url: item.url, sub: s }); }
      }
      await new Promise(ok => setTimeout(ok, 500));
    }
  }
}

async function duckduckgo() {
  console.error('[search] DuckDuckGo HTML…');
  const queries = [`site:${TARGET} -site:www.${TARGET}`, `${TARGET} admin portal`, `${TARGET} staging dev`];
  for (const q of queries) {
    const html = await fetchText(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(q)}`);
    if (!html) continue;
    const subs = extractSubdomains(html);
    for (const s of subs) { allSubs.add(s); results.duckduckgo.push(s); }
    await new Promise(ok => setTimeout(ok, 2000));
  }
}

async function crtshExpanded() {
  console.error('[search] crt.sh expanded…');
  const data = await fetchJSON(`https://crt.sh/?q=%.${TARGET}&output=json`);
  if (!data) return;
  for (const entry of data) {
    const names = (entry.name_value || '').split('\n');
    for (const name of names) {
      const lc = name.trim().toLowerCase().replace(/^\*\./, '');
      if (lc.endsWith(TARGET) && lc !== TARGET) { allSubs.add(lc); results.crtsh.push(lc); }
    }
  }
}

async function rapiddns() {
  console.error('[search] RapidDNS…');
  const html = await fetchText(`https://rapiddns.io/subdomain/${TARGET}?full=1`);
  if (!html) return;
  const subs = extractSubdomains(html);
  for (const s of subs) { allSubs.add(s); results.rapiddns.push(s); }
}

async function main() {
  console.error(`[search-dork] searching for ${TARGET} subdomains…`);

  await Promise.all([googleCSE(), bingSearch(), duckduckgo(), crtshExpanded(), rapiddns()]);

  const subs = [...allSubs].filter(s => s !== TARGET).sort();
  writeFileSync(path.join(DIR, 'dork-subs.txt'), subs.join('\n') + (subs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'search-dork.json'), JSON.stringify({
    target: TARGET, totalFound: subs.length,
    google: results.google.length, bing: results.bing.length,
    duckduckgo: [...new Set(results.duckduckgo)].length,
    crtsh: [...new Set(results.crtsh)].length,
    rapiddns: [...new Set(results.rapiddns)].length,
  }, null, 2));

  console.log(`[search-dork] ${subs.length} subdomain(s) from search engines`);
  console.log(`  Google: ${results.google.length} · Bing: ${results.bing.length} · DDG: ${[...new Set(results.duckduckgo)].length} · crt.sh: ${[...new Set(results.crtsh)].length} · RapidDNS: ${[...new Set(results.rapiddns)].length}`);
  if (!GOOGLE_KEY) console.log('  ℹ Set GOOGLE_CSE_KEY + GOOGLE_CSE_CX for Google Custom Search');
  if (!BING_KEY) console.log('  ℹ Set BING_API_KEY for Bing Web Search');
}
main().catch(e => { console.error(`[search-dork] fatal: ${e.message}`); process.exit(1); });
