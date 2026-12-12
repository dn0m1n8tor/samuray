#!/usr/bin/env node
/**
 * probe-live.mjs — fast liveness gate. Given a set of hosts (deep-discovery buckets and/or a plain
 * list), it checks which ones actually answer HTTP(S) and writes ONLY the live ones, with the scheme
 * that worked. This is the cheap filter in front of the queue: one request per host instead of a full
 * collect, so dead/parked subdomains never waste a hunting slot.
 *
 * "Live" = the host returned ANY HTTP response (even 401/403/500 — those are live, gated apps worth
 * testing). "Dead" = DNS failure, connection refused/reset, or timeout on both https and http.
 *
 * Input (any combination):
 *   --from <deep-final dir>   reads admin-hosts/api-hosts/dev-hosts/live-real[/subdomains with --all]
 *   --hosts <file>            a plain hosts/URLs file (one per line)
 * Options:
 *   --all                     include the raw subdomains bucket (widest)
 *   --out <file>              live hosts out (default: <from>/live-verified.txt, else ./live-verified.txt)
 *   --concurrency <n>         parallel probes (default 24)
 *   --timeout <ms>            per-attempt timeout (default 8000)
 *   --retest                  re-probe hosts already in the out file (default: skip them — incremental)
 * Output: <out> (one URL per line, scheme that answered) + <out>.json ([{host,url,scheme,status,server}]).
 * Exit prints: "<live>/<total> live".
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { readHosts } from '../lib/scopefile.mjs';

const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? (argv[i + 1] ?? true) : def; };
const flag = (name) => argv.includes(name);
const FROM = opt('--from'); const HOSTSF = opt('--hosts'); const ALL = flag('--all');
const CONC = Number(opt('--concurrency', 24)); const TIMEOUT = Number(opt('--timeout', 8000));
const RETEST = flag('--retest');
if (!FROM && !HOSTSF) { console.error('usage: node recon/probe-live.mjs --from <deep-final> | --hosts <file> [--all] [--out f] [--concurrency 24] [--timeout 8000] [--retest]'); process.exit(1); }
const OUT = opt('--out', FROM ? path.join(FROM, 'live-verified.txt') : 'live-verified.txt');
const OUTJSON = OUT.replace(/\.txt$/, '') + '.json';

// intentionally process-wide: this script's ONLY job is liveness probing — a broken cert is still "live"
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };
// Strip scope SYNTAX before anything reaches DNS. '=host' (exact-host scope), '*.host' (wildcard)
// and a stray leading '!' are pattern notation, not part of a hostname — and the failure mode when
// one slips through is the worst kind: resolving "=host" NXDOMAINs, the host is recorded DEAD, and
// a live, authorized target is dropped from the queue while the run still exits 0. Normalise here
// as well as at the caller, because "this host is dead" must never be an artefact of notation.
const hostOf = (s) => { const raw = String(s).trim().replace(/^!/, '').replace(/^(?:=|\*\.)/, ''); try { return new URL(raw.includes('://') ? raw : 'https://' + raw).hostname; } catch { return raw.replace(/^https?:\/\//, '').split('/')[0].split(':')[0]; } };
const portOf = (s) => { const m = String(s).replace(/^https?:\/\//, '').split('/')[0].match(/:(\d+)$/); return m ? m[1] : null; };

// ── gather candidate hosts ──
const cand = new Map(); // host:port → {host, port}
const add = (s) => { const h = hostOf(s); if (!h) return; const p = portOf(s); const key = p ? `${h}:${p}` : h; if (!cand.has(key)) cand.set(key, { host: h, port: p }); };
if (FROM) { const b = (f) => path.join(FROM, f);
  ['admin-hosts.txt', 'api-hosts.txt', 'dev-hosts.txt', 'live-real.txt'].forEach(f => readLines(b(f)).forEach(add));
  if (ALL) readLines(b('subdomains.txt')).forEach(add);
}
if (HOSTSF) readHosts(HOSTSF).forEach(add);

// ── incremental: keep already-verified live results, only probe new hosts ──
const prior = new Map();
if (!RETEST && existsSync(OUTJSON)) { try { JSON.parse(readFileSync(OUTJSON, 'utf8')).forEach(r => { const k = r.port ? `${r.host}:${r.port}` : r.host; prior.set(k, r); }); } catch {} }
const todo = [...cand.values()].filter(c => { const k = c.port ? `${c.host}:${c.port}` : c.host; return !prior.has(k); });

async function probeUrl(url) {
  const tryFetch = async (method) => {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), TIMEOUT);
    try { const res = await fetch(url, { method, redirect: 'manual', signal: ctrl.signal }); clearTimeout(t); return res; }
    catch (e) { clearTimeout(t); throw e; }
  };
  try {
    let res;
    try { res = await tryFetch('HEAD'); } catch { res = await tryFetch('GET'); }
    return { ok: true, status: res.status, server: res.headers.get('server') || '' };
  } catch { return { ok: false }; }
}

async function probeHost(c) {
  // honour an explicit port; try both schemes for non-standard ports (some serve HTTP on 8080/3000)
  const tries = c.port
    ? (c.port === '80' ? [`http://${c.host}/`] : c.port === '443' ? [`https://${c.host}/`] : [`https://${c.host}:${c.port}/`, `http://${c.host}:${c.port}/`])
    : [`https://${c.host}/`, `http://${c.host}/`];
  for (const url of tries) {
    const r = await probeUrl(url);
    if (r.ok) return { host: c.host, port: c.port || null, url, scheme: new URL(url).protocol.replace(':', ''), status: r.status, server: r.server };
  }
  return null; // dead on all tries
}

async function run() {
  const live = [...prior.values()];
  let done = 0; const total = todo.length;
  const queue = [...todo];
  async function worker() {
    while (queue.length) {
      const c = queue.shift();
      const r = await probeHost(c);
      done++;
      if (done % 25 === 0 || done === total) process.stdout.write(`\r  probing ${done}/${total} · live ${live.length}        `);
      if (r) live.push(r);
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, Math.max(1, total)) }, worker));
  process.stdout.write('\r' + ' '.repeat(60) + '\r');

  // stable order: gated/interesting statuses first, then 200s, then host name
  live.sort((a, b) => a.host.localeCompare(b.host));
  writeFileSync(OUT, live.map(r => r.url).join('\n') + (live.length ? '\n' : ''));
  writeFileSync(OUTJSON, JSON.stringify(live, null, 2));
  console.log(`[probe-live] ${live.length}/${cand.size} live  (new probed: ${total}, carried: ${prior.size})  → ${OUT}`);
}
run().catch(e => { console.error('[probe-live] fatal:', e.message); process.exit(1); });
