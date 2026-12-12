#!/usr/bin/env node
/**
 * port-scan.mjs — scan live hosts for web services on non-standard ports.
 * Finds admin panels, debug servers, and internal tools beyond 80/443.
 *
 * Reads:  deep-final/subdomains.txt or live-verified.txt
 * Writes: deep-final/extra-ports.txt    (host:port with live HTTP)
 *         deep-final/extra-ports.json   (structured results)
 *
 * Usage:  node recon/port-scan.mjs --from <deep-final> [--concurrency 30] [--timeout 3000]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { connect } from 'node:net';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const CONC = Number(opt('--concurrency', 30));
const TIMEOUT = Number(opt('--timeout', 3000));
if (!FROM) { console.error('usage: node recon/port-scan.mjs --from <deep-final>'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const PORTS = [8080, 8443, 8000, 8888, 3000, 3001, 4443, 5000, 5001, 9090, 9443, 9000,
  7443, 10443, 4000, 4200, 4443, 6443, 7000, 7001, 8001, 8008, 8081, 8082, 8180,
  8880, 8181, 8444, 9001, 9200, 9443, 10000, 2082, 2083, 2086, 2087, 2095, 2096];
const UNIQUE_PORTS = [...new Set(PORTS)];

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

function getHosts() {
  const hosts = new Set();
  const lv = path.join(DIR, 'live-verified.txt');
  const subs = path.join(DIR, 'subdomains.txt');
  if (existsSync(lv)) readLines(lv).forEach(h => {
    try { hosts.add(new URL(h).hostname); } catch { hosts.add(h.replace(/^https?:\/\//, '').split('/')[0].split(':')[0]); }
  });
  if (existsSync(subs)) readLines(subs).forEach(h => hosts.add(h.replace(/^https?:\/\//, '').split('/')[0].split(':')[0]));
  return [...hosts];
}

function tcpCheck(host, port) {
  return new Promise((resolve) => {
    const sock = connect({ host, port, timeout: TIMEOUT });
    sock.on('connect', () => { sock.destroy(); resolve(true); });
    sock.on('timeout', () => { sock.destroy(); resolve(false); });
    sock.on('error', () => { sock.destroy(); resolve(false); });
  });
}

async function httpProbe(host, port) {
  const schemes = port === 443 || port % 1000 === 443 || port === 8443 || port === 9443 ? ['https'] : port === 80 || port === 8080 ? ['http'] : ['https', 'http'];
  for (const scheme of schemes) {
    const url = `${scheme}://${host}:${port}/`;
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 5000);
    try {
      const r = await fetch(url, { signal: ctl.signal, redirect: 'manual' });
      clearTimeout(t);
      const server = r.headers.get('server') || '';
      const title = (await r.text().catch(() => '')).match(/<title[^>]*>([^<]+)/i)?.[1]?.trim() || '';
      return { host, port, scheme, url, status: r.status, server, title };
    } catch { clearTimeout(t); }
  }
  return null;
}

async function main() {
  const hosts = getHosts();
  if (!hosts.length) { console.error('[port-scan] no hosts found'); process.exit(0); }
  console.error(`[port-scan] scanning ${hosts.length} host(s) × ${UNIQUE_PORTS.length} ports…`);

  const results = [];
  let done = 0;
  const total = hosts.length * UNIQUE_PORTS.length;
  const queue = [];
  for (const h of hosts) for (const p of UNIQUE_PORTS) queue.push({ h, p });

  async function worker() {
    while (queue.length) {
      const { h, p } = queue.shift();
      done++;
      if (done % 100 === 0) process.stderr.write(`\r  ${done}/${total} (${results.length} open)…`);
      const open = await tcpCheck(h, p);
      if (!open) continue;
      const r = await httpProbe(h, p);
      if (r) results.push(r);
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  writeFileSync(path.join(DIR, 'extra-ports.json'), JSON.stringify(results, null, 2));
  writeFileSync(path.join(DIR, 'extra-ports.txt'), results.map(r => r.url).join('\n') + (results.length ? '\n' : ''));

  console.log(`[port-scan] ${results.length} web service(s) on non-standard ports`);
  for (const r of results) console.log(`  [${r.status}] ${r.url}${r.server ? ` (${r.server})` : ''}${r.title ? ` — ${r.title}` : ''}`);
}
main().catch(e => { console.error(`[port-scan] fatal: ${e.message}`); process.exit(1); });
