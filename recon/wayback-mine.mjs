#!/usr/bin/env node
/**
 * wayback-mine.mjs — mine archived URLs from Wayback Machine, CommonCrawl, and AlienVault OTX.
 * Finds forgotten endpoints, parameters, and subdomains that current crawls miss.
 *
 * Reads:  deep-final/subdomains.txt (or --target domain)
 * Writes: deep-final/wayback-urls.txt      (unique URLs with params)
 *         deep-final/wayback-params.txt     (unique endpoint+param combos)
 *         deep-final/wayback-subs.txt       (subdomains not in subdomains.txt)
 *         deep-final/wayback-endpoints.json (structured: [{url,params,source}])
 *
 * Usage:  node recon/wayback-mine.mjs --from <deep-final> [--target domain.com]
 * Env:    OTX_KEY (optional, for AlienVault OTX)
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '');
const TARGET = opt('--target', '');
if (!FROM && !TARGET) { console.error('usage: node recon/wayback-mine.mjs --from <deep-final> [--target domain.com]'); process.exit(1); }
const DIR = FROM ? path.resolve(FROM) : '.';

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

function getDomains() {
  const doms = new Set();
  if (TARGET) doms.add(TARGET.toLowerCase());
  const subs = readLines(path.join(DIR, 'subdomains.txt'));
  for (const s of subs) {
    const h = s.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].toLowerCase();
    if (h) doms.add(h);
    const parts = h.split('.');
    if (parts.length >= 2) doms.add(parts.slice(-2).join('.'));
  }
  if (!doms.size) { console.error('[wayback] no domains found'); process.exit(1); }
  return doms;
}

const TIMEOUT = 30000;
async function fetchJson(url, headers = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), TIMEOUT);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers });
    clearTimeout(t);
    if (!r.ok) return null;
    return r.json();
  } catch { clearTimeout(t); return null; }
}

async function fetchText(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), TIMEOUT);
  try {
    const r = await fetch(url, { signal: ctl.signal });
    clearTimeout(t);
    if (!r.ok) return '';
    return r.text();
  } catch { clearTimeout(t); return ''; }
}

async function queryWayback(domain) {
  console.error(`  [wayback] web.archive.org *.${domain}…`);
  const url = `https://web.archive.org/cdx/search/cdx?url=*.${encodeURIComponent(domain)}/*&output=json&fl=original&collapse=urlkey&limit=10000`;
  const data = await fetchJson(url);
  if (!data || !Array.isArray(data)) return [];
  return data.slice(1).map(r => r[0]).filter(Boolean);
}

async function queryOTX(domain) {
  console.error(`  [wayback] OTX ${domain}…`);
  const headers = {};
  if (process.env.OTX_KEY) headers['X-OTX-API-KEY'] = process.env.OTX_KEY;
  const data = await fetchJson(`https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/url_list?limit=500`, headers);
  if (!data || !data.url_list) return [];
  return data.url_list.map(e => e.url).filter(Boolean);
}

async function queryCC(domain) {
  console.error(`  [wayback] CommonCrawl *.${domain}…`);
  const text = await fetchText(`https://index.commoncrawl.org/CC-MAIN-2024-33-index?url=*.${encodeURIComponent(domain)}&output=json&limit=5000`);
  if (!text) return [];
  const urls = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { const j = JSON.parse(line); if (j.url) urls.push(j.url); } catch {}
  }
  return urls;
}

const JUNK_EXT = /\.(png|jpg|jpeg|gif|svg|ico|css|woff2?|ttf|eot|mp[34]|avi|webm|webp|pdf|zip|gz|tar|bz2|rar|7z|exe|dll|dmg|deb|rpm|apk|ipa)(\?|$)/i;
const STATIC = /\/(wp-content\/uploads|static\/img|assets\/images|fonts|icons)\//i;

async function main() {
  const domains = getDomains();
  const roots = [...domains].filter(d => d.split('.').length === 2 || d.split('.').length === 3);
  console.error(`[wayback] mining ${roots.length} root domain(s): ${[...roots].slice(0, 5).join(', ')}${roots.length > 5 ? '…' : ''}`);

  const allUrls = new Set();
  for (const dom of roots) {
    const [wb, otx, cc] = await Promise.all([queryWayback(dom), queryOTX(dom), queryCC(dom)]);
    for (const u of [...wb, ...otx, ...cc]) {
      if (JUNK_EXT.test(u) || STATIC.test(u)) continue;
      allUrls.add(u);
    }
  }
  console.error(`[wayback] ${allUrls.size} unique URLs collected`);

  const knownSubs = new Set(readLines(path.join(DIR, 'subdomains.txt')).map(s => s.toLowerCase()));
  const newSubs = new Set();
  const paramUrls = new Set();
  const endpoints = [];

  for (const u of allUrls) {
    try {
      const parsed = new URL(u);
      const host = parsed.hostname.toLowerCase();
      if (!knownSubs.has(host)) newSubs.add(host);
      const params = [...parsed.searchParams.keys()];
      if (params.length) {
        const key = `${parsed.pathname}?${params.sort().join('&')}`;
        paramUrls.add(`${parsed.origin}${parsed.pathname}?${params.map(p => `${p}=FUZZ`).join('&')}`);
        endpoints.push({ url: parsed.origin + parsed.pathname, params, source: 'wayback' });
      }
    } catch {}
  }

  if (FROM) mkdirSync(DIR, { recursive: true });
  const write = (name, data) => { const p = path.join(DIR, name); writeFileSync(p, data); console.error(`  → ${name} (${data.split('\n').filter(Boolean).length} entries)`); };
  write('wayback-urls.txt', [...allUrls].join('\n') + '\n');
  write('wayback-params.txt', [...paramUrls].join('\n') + '\n');
  if (newSubs.size) write('wayback-subs.txt', [...newSubs].join('\n') + '\n');
  writeFileSync(path.join(DIR, 'wayback-endpoints.json'), JSON.stringify(endpoints.slice(0, 5000), null, 2));

  console.log(`[wayback-mine] ${allUrls.size} URLs · ${paramUrls.size} param combos · ${newSubs.size} new subdomains · ${endpoints.length} endpoints`);
}
main().catch(e => { console.error(`[wayback-mine] fatal: ${e.message}`); process.exit(1); });
