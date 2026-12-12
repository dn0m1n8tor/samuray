#!/usr/bin/env node
/**
 * favicon-hunt.mjs — Discover related hosts by favicon hash matching.
 * Fetches the target's favicon, computes the Shodan-compatible MMH3 hash,
 * then searches Shodan/FOFA for other hosts serving the same favicon.
 *
 * Reads:  deep-final/live-verified.txt
 * Writes: deep-final/favicon-hosts.txt    (discovered hostnames)
 *         deep-final/favicon-hunt.json    (structured results with hashes)
 *
 * Env:    SHODAN_API_KEY (optional but recommended)
 *         FOFA_KEY (optional, format: email:key)
 *
 * Usage:  node recon/favicon-hunt.mjs --from <deep-final> --target domain.com
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
if (!TARGET) { console.error('usage: node recon/favicon-hunt.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const SHODAN_KEY = process.env.SHODAN_API_KEY || '';
const FOFA_KEY = process.env.FOFA_KEY || '';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

function mmh3(buf) {
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  let h1 = 0;
  const len = buf.length;
  const roundedEnd = len & ~3;

  for (let i = 0; i < roundedEnd; i += 4) {
    let k1 = (buf[i] & 0xff) | ((buf[i + 1] & 0xff) << 8) | ((buf[i + 2] & 0xff) << 16) | ((buf[i + 3] & 0xff) << 24);
    k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2);
    h1 ^= k1; h1 = (h1 << 13) | (h1 >>> 19); h1 = Math.imul(h1, 5) + 0xe6546b64;
  }

  let k1 = 0;
  switch (len & 3) {
    case 3: k1 ^= (buf[roundedEnd + 2] & 0xff) << 16;
    case 2: k1 ^= (buf[roundedEnd + 1] & 0xff) << 8;
    case 1: k1 ^= (buf[roundedEnd] & 0xff);
      k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2); h1 ^= k1;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13; h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;
  return h1 | 0;
}

async function fetchFavicon(baseUrl) {
  const paths = ['/favicon.ico', '/assets/favicon.ico', '/static/favicon.ico', '/images/favicon.ico'];

  const htmlCtl = new AbortController();
  const htmlT = setTimeout(() => htmlCtl.abort(), 8000);
  try {
    const r = await fetch(baseUrl + '/', { signal: htmlCtl.signal });
    clearTimeout(htmlT);
    const html = await r.text();
    const m = html.match(/<link[^>]+rel=["'](?:shortcut )?icon["'][^>]+href=["']([^"']+)/i) ||
              html.match(/<link[^>]+href=["']([^"']+)["'][^>]+rel=["'](?:shortcut )?icon["']/i);
    if (m) {
      let href = m[1];
      if (href.startsWith('//')) href = 'https:' + href;
      else if (href.startsWith('/')) href = baseUrl + href;
      else if (!href.startsWith('http')) href = baseUrl + '/' + href;
      paths.unshift(href.startsWith('http') ? href : null);
    }
  } catch { clearTimeout(htmlT); }

  for (const p of paths.filter(Boolean)) {
    const url = p.startsWith('http') ? p : baseUrl + p;
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 8000);
    try {
      const r = await fetch(url, { signal: ctl.signal });
      clearTimeout(t);
      if (!r.ok) continue;
      const buf = Buffer.from(await r.arrayBuffer());
      if (buf.length < 10 || buf.length > 1_000_000) continue;
      return { buf, url };
    } catch { clearTimeout(t); }
  }
  return null;
}

async function searchShodan(hash) {
  if (!SHODAN_KEY) return [];
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(`https://api.shodan.io/shodan/host/search?key=${SHODAN_KEY}&query=http.favicon.hash:${hash}`, { signal: ctl.signal });
    clearTimeout(t);
    if (!r.ok) return [];
    const data = await r.json();
    return (data.matches || []).map(m => ({ ip: m.ip_str, port: m.port, hostnames: m.hostnames || [], org: m.org }));
  } catch { clearTimeout(t); return []; }
}

async function searchFOFA(b64Favicon) {
  if (!FOFA_KEY) return [];
  const [email, key] = FOFA_KEY.split(':');
  if (!email || !key) return [];
  const query = Buffer.from(`icon_hash="${b64Favicon}"`).toString('base64');
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(`https://fofa.info/api/v1/search/all?email=${email}&key=${key}&qbase64=${query}&size=100`, { signal: ctl.signal });
    clearTimeout(t);
    if (!r.ok) return [];
    const data = await r.json();
    return (data.results || []).map(row => ({ host: row[0], ip: row[1], port: row[2] }));
  } catch { clearTimeout(t); return []; }
}

async function main() {
  const lv = path.join(DIR, 'live-verified.txt');
  const hosts = existsSync(lv) ? readLines(lv).map(u => u.replace(/\/+$/, '')) : [`https://${TARGET}`];

  console.error(`[favicon] fetching favicons from ${hosts.length} host(s)…`);
  const hashes = new Map();
  const results = { hashes: [], shodanHits: [], fofaHits: [] };

  for (const h of hosts.slice(0, 10)) {
    const fav = await fetchFavicon(h);
    if (!fav) continue;
    const b64 = fav.buf.toString('base64');
    const hash = mmh3(Buffer.from(b64));
    const md5 = createHash('md5').update(fav.buf).digest('hex');
    if (hashes.has(hash)) continue;
    hashes.set(hash, { url: fav.url, size: fav.buf.length, md5 });
    results.hashes.push({ host: h, faviconUrl: fav.url, mmh3: hash, md5, size: fav.buf.length });
    console.error(`  ${h} → mmh3:${hash} md5:${md5} (${fav.buf.length}b)`);
  }

  if (!hashes.size) {
    console.log('[favicon-hunt] no favicons found');
    writeFileSync(path.join(DIR, 'favicon-hunt.json'), JSON.stringify(results, null, 2));
    process.exit(0);
  }

  const allHosts = new Set();
  for (const [hash, info] of hashes) {
    console.error(`[favicon] searching Shodan for mmh3:${hash}…`);
    const shodanHits = await searchShodan(hash);
    results.shodanHits.push(...shodanHits);
    for (const hit of shodanHits) {
      for (const hn of hit.hostnames) allHosts.add(hn);
      allHosts.add(hit.ip);
    }

    if (FOFA_KEY) {
      console.error(`[favicon] searching FOFA…`);
      const fofaHits = await searchFOFA(hash);
      results.fofaHits.push(...fofaHits);
      for (const hit of fofaHits) if (hit.host) allHosts.add(hit.host);
    }
  }

  const subs = [...allHosts].sort();
  writeFileSync(path.join(DIR, 'favicon-hosts.txt'), subs.join('\n') + (subs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'favicon-hunt.json'), JSON.stringify(results, null, 2));

  const hashList = [...hashes.keys()];
  console.log(`[favicon-hunt] ${hashList.length} unique hash(es) · ${subs.length} host(s) found`);
  console.log(`  Shodan: ${results.shodanHits.length} · FOFA: ${results.fofaHits.length}`);
  if (!SHODAN_KEY) console.log(`  ℹ Set SHODAN_API_KEY for automated search. Manual: https://www.shodan.io/search?query=http.favicon.hash:${hashList[0]}`);
  for (const h of hashList) console.log(`  hash: ${h}  →  shodan query: http.favicon.hash:${h}`);
}
main().catch(e => { console.error(`[favicon-hunt] fatal: ${e.message}`); process.exit(1); });
