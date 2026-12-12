#!/usr/bin/env node
/**
 * js-diff.mjs — fetch and diff JavaScript files from target hosts to discover new endpoints.
 * On first run, saves a baseline. On subsequent runs, diffs against the baseline and extracts
 * new URLs/endpoints from changed or added JS files.
 *
 * Reads:  deep-final/live-verified.txt
 * Writes: deep-final/_js-baseline/          (saved JS snapshots, keyed by host)
 *         deep-final/js-diff-endpoints.txt   (newly discovered endpoints)
 *         deep-final/js-diff.json            (structured diff results)
 *
 * Usage:  node crawl/js-diff.mjs --from <deep-final> [--max-hosts 30] [--max-js 20]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const MAX_HOSTS = Number(opt('--max-hosts', 30));
const MAX_JS = Number(opt('--max-js', 20));
if (!FROM) { console.error('usage: node crawl/js-diff.mjs --from <deep-final>'); process.exit(1); }
const DIR = path.resolve(FROM);
const BASELINE_DIR = path.join(DIR, '_js-baseline');
mkdirSync(BASELINE_DIR, { recursive: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };
const hashStr = (s) => createHash('sha256').update(s).digest('hex').slice(0, 16);

function getHosts() {
  const lv = path.join(DIR, 'live-verified.txt');
  if (!existsSync(lv)) return [];
  return readLines(lv).map(u => u.replace(/\/+$/, '')).slice(0, MAX_HOSTS);
}

async function fetchText(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0' } });
    clearTimeout(t);
    if (!r.ok) return null;
    return r.text();
  } catch { clearTimeout(t); return null; }
}

const JS_SRC_RE = /<script[^>]+src=["']([^"']+\.js[^"']*?)["']/gi;
const ENDPOINT_RE = /(?:"|')((\/[a-zA-Z0-9_\-/.]+(?:\?[^"']*)?))(?:"|')/g;
const API_RE = /(?:"|')(https?:\/\/[^"']{10,})(?:"|')/g;

async function discoverJsUrls(baseUrl) {
  const html = await fetchText(baseUrl + '/');
  if (!html) return [];
  const urls = new Set();
  let m;
  while ((m = JS_SRC_RE.exec(html))) {
    let src = m[1];
    if (src.startsWith('//')) src = 'https:' + src;
    else if (src.startsWith('/')) src = baseUrl + src;
    else if (!src.startsWith('http')) src = baseUrl + '/' + src;
    if (/\.(map|svg|png|jpg|css)$/i.test(src)) continue;
    urls.add(src);
  }
  JS_SRC_RE.lastIndex = 0;
  return [...urls].slice(0, MAX_JS);
}

function extractEndpoints(code) {
  const endpoints = new Set();
  let m;
  const re1 = new RegExp(ENDPOINT_RE.source, 'g');
  while ((m = re1.exec(code))) {
    const u = m[1];
    if (u.length > 5 && u.length < 200 && /\/[a-z]/i.test(u) && !/\.(css|png|jpg|svg|woff|ico|gif)$/i.test(u)) endpoints.add(u);
  }
  const re2 = new RegExp(API_RE.source, 'g');
  while ((m = re2.exec(code))) endpoints.add(m[1]);
  return [...endpoints];
}

async function processHost(baseUrl) {
  const hostKey = hashStr(baseUrl);
  const hostDir = path.join(BASELINE_DIR, hostKey);
  mkdirSync(hostDir, { recursive: true });
  const metaFile = path.join(hostDir, '_meta.json');

  const jsUrls = await discoverJsUrls(baseUrl);
  if (!jsUrls.length) return { host: baseUrl, jsCount: 0, newFiles: 0, changedFiles: 0, newEndpoints: [] };

  const prevMeta = existsSync(metaFile) ? JSON.parse(readFileSync(metaFile, 'utf8')) : {};
  const currMeta = {};
  let newFiles = 0, changedFiles = 0;
  const newEndpoints = new Set();

  for (const jsUrl of jsUrls) {
    const code = await fetchText(jsUrl);
    if (!code || code.length < 50) continue;

    const fileKey = hashStr(jsUrl);
    const hash = hashStr(code);
    currMeta[fileKey] = { url: jsUrl, hash, len: code.length, ts: new Date().toISOString() };

    if (!prevMeta[fileKey]) {
      newFiles++;
      for (const ep of extractEndpoints(code)) newEndpoints.add(ep);
      writeFileSync(path.join(hostDir, `${fileKey}.js`), code);
    } else if (prevMeta[fileKey].hash !== hash) {
      changedFiles++;
      const oldCode = existsSync(path.join(hostDir, `${fileKey}.js`)) ? readFileSync(path.join(hostDir, `${fileKey}.js`), 'utf8') : '';
      const oldEps = new Set(extractEndpoints(oldCode));
      for (const ep of extractEndpoints(code)) {
        if (!oldEps.has(ep)) newEndpoints.add(ep);
      }
      writeFileSync(path.join(hostDir, `${fileKey}.js`), code);
    }
  }

  writeFileSync(metaFile, JSON.stringify({ ...currMeta, _host: baseUrl, _updated: new Date().toISOString() }, null, 2));
  return { host: baseUrl, jsCount: jsUrls.length, newFiles, changedFiles, newEndpoints: [...newEndpoints] };
}

async function main() {
  const hosts = getHosts();
  if (!hosts.length) { console.error('[js-diff] no live hosts'); process.exit(0); }
  console.error(`[js-diff] scanning ${hosts.length} host(s) for JS changes…`);

  const results = [];
  const allNewEndpoints = new Set();

  for (const h of hosts) {
    process.stderr.write(`\r  ${h.slice(0, 60)}…`);
    const r = await processHost(h);
    results.push(r);
    for (const ep of r.newEndpoints) allNewEndpoints.add(ep);
  }
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  writeFileSync(path.join(DIR, 'js-diff.json'), JSON.stringify(results, null, 2));
  if (allNewEndpoints.size) writeFileSync(path.join(DIR, 'js-diff-endpoints.txt'), [...allNewEndpoints].join('\n') + '\n');

  const totalNew = results.reduce((a, r) => a + r.newFiles, 0);
  const totalChanged = results.reduce((a, r) => a + r.changedFiles, 0);
  console.log(`[js-diff] ${totalNew} new JS file(s) · ${totalChanged} changed · ${allNewEndpoints.size} new endpoint(s)`);
  if (allNewEndpoints.size) {
    console.log(`  new endpoints (first 20):`);
    for (const ep of [...allNewEndpoints].slice(0, 20)) console.log(`    ${ep}`);
  }
}
main().catch(e => { console.error(`[js-diff] fatal: ${e.message}`); process.exit(1); });
