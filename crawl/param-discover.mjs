#!/usr/bin/env node
/**
 * param-discover.mjs — discover hidden GET/POST parameters on live endpoints.
 * Sends baseline requests, then appends candidate params and detects response differences.
 *
 * Reads:  deep-final/live-verified.txt, wayback-endpoints.json (if exists)
 * Writes: deep-final/hidden-params.json  (discovered params with evidence)
 *
 * Usage:  node crawl/param-discover.mjs --from <deep-final> [--wordlist file] [--concurrency 8] [--max-hosts 50]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const WL = opt('--wordlist', '');
const CONC = Number(opt('--concurrency', 8));
const MAX_HOSTS = Number(opt('--max-hosts', 50));
if (!FROM) { console.error('usage: node crawl/param-discover.mjs --from <deep-final>'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const BUILTIN_PARAMS = [
  'debug', 'admin', 'test', 'verbose', 'dev', 'internal', 'hidden', 'secret', 'mode',
  'action', 'cmd', 'exec', 'command', 'run', 'do', 'func', 'function', 'handler',
  'page', 'view', 'template', 'layout', 'theme', 'lang', 'locale', 'language',
  'redirect', 'return', 'next', 'url', 'uri', 'path', 'dest', 'destination', 'redir', 'return_url', 'continue',
  'file', 'filename', 'filepath', 'document', 'doc', 'include', 'require', 'load',
  'id', 'uid', 'user_id', 'userid', 'account', 'account_id', 'pid', 'project_id',
  'role', 'type', 'status', 'state', 'level', 'access', 'permission', 'grant',
  'format', 'output', 'response', 'callback', 'jsonp', 'cors',
  'token', 'api_key', 'apikey', 'key', 'auth', 'session', 'csrf',
  'search', 'query', 'q', 's', 'keyword', 'filter', 'sort', 'order', 'limit', 'offset', 'skip', 'count',
  'email', 'username', 'password', 'name', 'phone', 'address',
  'config', 'settings', 'options', 'env', 'environment', 'version', 'v',
  '_method', 'method', 'X-HTTP-Method-Override',
  'source', 'ref', 'referrer', 'origin', 'from', 'via',
  'preview', 'draft', 'staging', 'beta', 'canary', 'feature', 'flag', 'toggle',
  'webhook', 'notify', 'event', 'hook', 'ping',
];

function loadWordlist() {
  if (WL && existsSync(WL)) {
    return readFileSync(WL, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(s => s && !s.startsWith('#')).slice(0, 500);
  }
  const sec = path.resolve('SecLists', 'Discovery', 'Web-Content', 'burp-parameter-names.txt');
  if (existsSync(sec)) {
    return readFileSync(sec, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(s => s && !s.startsWith('#')).slice(0, 300);
  }
  return BUILTIN_PARAMS;
}

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

function getTargets() {
  const targets = new Set();
  const lv = path.join(DIR, 'live-verified.txt');
  if (existsSync(lv)) readLines(lv).forEach(h => targets.add(h.replace(/\/+$/, '')));
  return [...targets].slice(0, MAX_HOSTS);
}

async function fetchLen(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const r = await fetch(url, { signal: ctl.signal, redirect: 'follow', headers: { 'User-Agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0' } });
    clearTimeout(t);
    const body = await r.text();
    return { status: r.status, len: body.length, ct: r.headers.get('content-type') || '' };
  } catch { clearTimeout(t); return null; }
}

async function probeHost(baseUrl, params) {
  const baseline = await fetchLen(baseUrl + '/');
  if (!baseline) return [];
  const found = [];

  const batches = [];
  for (let i = 0; i < params.length; i += 10) batches.push(params.slice(i, i + 10));

  for (const batch of batches) {
    const qs = batch.map(p => `${p}=1`).join('&');
    const r = await fetchLen(`${baseUrl}/?${qs}`);
    if (!r) continue;
    if (Math.abs(r.len - baseline.len) < 20 && r.status === baseline.status) continue;
    for (const p of batch) {
      const single = await fetchLen(`${baseUrl}/?${p}=1`);
      if (!single) continue;
      const diff = Math.abs(single.len - baseline.len);
      if (diff >= 20 || single.status !== baseline.status) {
        found.push({
          host: baseUrl, param: p,
          baselineLen: baseline.len, withParamLen: single.len,
          baselineStatus: baseline.status, withParamStatus: single.status,
          lenDiff: diff,
        });
      }
    }
  }
  return found;
}

async function main() {
  const targets = getTargets();
  const params = loadWordlist();
  if (!targets.length) { console.error('[param-discover] no live hosts'); process.exit(0); }
  console.error(`[param-discover] scanning ${targets.length} host(s) × ${params.length} params…`);

  const results = [];
  let done = 0;
  const queue = [...targets];

  async function worker() {
    while (queue.length) {
      const h = queue.shift();
      done++;
      process.stderr.write(`\r  host ${done}/${targets.length}: ${h.slice(0, 50)}…`);
      const found = await probeHost(h, params);
      results.push(...found);
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  writeFileSync(path.join(DIR, 'hidden-params.json'), JSON.stringify(results, null, 2));
  console.log(`[param-discover] ${results.length} hidden param(s) found across ${new Set(results.map(r => r.host)).size} host(s)`);
  for (const r of results.slice(0, 20)) console.log(`  ${r.host} → ?${r.param} (len diff: ${r.lenDiff}, status: ${r.baselineStatus}→${r.withParamStatus})`);
}
main().catch(e => { console.error(`[param-discover] fatal: ${e.message}`); process.exit(1); });
