#!/usr/bin/env node
/**
 * vhost-discover.mjs — discover virtual hosts by sending requests with different Host headers.
 * Finds apps sharing IPs with in-scope targets that may share session handling.
 *
 * Also does reverse IP lookup via hackertarget API for free.
 *
 * Reads:  deep-final/live-verified.txt
 * Writes: deep-final/vhosts.json        (discovered virtual hosts)
 *         deep-final/vhost-hosts.txt     (new hostnames for the queue)
 *         deep-final/reverse-ip.json     (reverse IP results)
 *
 * Usage:  node recon/vhost-discover.mjs --from <deep-final> [--wordlist file] [--concurrency 8]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { resolve4 } from 'node:dns/promises';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const WL = opt('--wordlist', '');
const CONC = Number(opt('--concurrency', 8));
if (!FROM) { console.error('usage: node recon/vhost-discover.mjs --from <deep-final>'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const VHOST_PREFIXES = [
  'admin', 'api', 'app', 'dev', 'staging', 'stage', 'test', 'beta', 'internal',
  'portal', 'dashboard', 'panel', 'manage', 'cms', 'blog', 'shop', 'store',
  'mail', 'webmail', 'remote', 'vpn', 'git', 'gitlab', 'jenkins', 'ci', 'cd',
  'monitor', 'grafana', 'kibana', 'elastic', 'prometheus', 'status',
  'docs', 'wiki', 'jira', 'confluence', 'slack', 'chat',
  'cdn', 'static', 'assets', 'media', 'img', 'images',
  'auth', 'sso', 'login', 'oauth', 'id', 'identity',
  'graphql', 'ws', 'socket', 'realtime', 'push', 'notify',
  'old', 'legacy', 'v1', 'v2', 'new', 'next', 'preview',
];

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

function getHostsAndIPs() {
  const lv = path.join(DIR, 'live-verified.txt');
  if (!existsSync(lv)) return [];
  return readLines(lv).map(u => {
    try { return new URL(u).hostname; } catch { return u.replace(/^https?:\/\//, '').split('/')[0].split(':')[0]; }
  }).filter(Boolean);
}

async function resolveIP(host) {
  try { const ips = await resolve4(host); return ips[0] || null; } catch { return null; }
}

async function reverseIP(ip) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 10000);
  try {
    const r = await fetch(`https://api.hackertarget.com/reverseiplookup/?q=${ip}`, { signal: ctl.signal });
    clearTimeout(t);
    const text = await r.text();
    if (text.includes('error') || text.includes('API count exceeded')) return [];
    return text.split('\n').map(s => s.trim()).filter(s => s && !s.includes(' '));
  } catch { clearTimeout(t); return []; }
}

async function getBaseline(ip, port, scheme) {
  const url = `${scheme}://${ip}:${port || (scheme === 'https' ? 443 : 80)}/`;
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const r = await fetch(url, { signal: ctl.signal, redirect: 'manual', headers: { 'Host': 'nonexistent.invalid', 'User-Agent': 'Mozilla/5.0' } });
    clearTimeout(t);
    const body = await r.text();
    return { status: r.status, len: body.length, hash: body.slice(0, 200) };
  } catch { clearTimeout(t); return null; }
}

async function probeVhost(ip, vhost, port, scheme, baseline) {
  const url = `${scheme}://${ip}:${port || (scheme === 'https' ? 443 : 80)}/`;
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const r = await fetch(url, { signal: ctl.signal, redirect: 'manual', headers: { 'Host': vhost, 'User-Agent': 'Mozilla/5.0' } });
    clearTimeout(t);
    const body = await r.text();
    const different = r.status !== baseline.status || Math.abs(body.length - baseline.len) > 50;
    if (!different) return null;
    const title = body.match(/<title[^>]*>([^<]+)/i)?.[1]?.trim() || '';
    return { ip, vhost, scheme, port, status: r.status, len: body.length, title, baselineStatus: baseline.status, baselineLen: baseline.len };
  } catch { clearTimeout(t); return null; }
}

async function main() {
  const hosts = [...new Set(getHostsAndIPs())];
  if (!hosts.length) { console.error('[vhost] no live hosts'); process.exit(0); }

  // resolve IPs
  console.error(`[vhost] resolving ${hosts.length} host(s)…`);
  const ipMap = new Map();
  for (const h of hosts) {
    const ip = await resolveIP(h);
    if (ip && !ipMap.has(ip)) ipMap.set(ip, { ip, hosts: [h], baseDomain: h.split('.').slice(-2).join('.') });
    else if (ip) ipMap.get(ip).hosts.push(h);
  }
  const uniqueIPs = [...ipMap.values()];
  console.error(`  ${uniqueIPs.length} unique IP(s)`);

  // reverse IP lookup
  console.error(`[vhost] reverse IP lookups…`);
  const reverseResults = [];
  for (const entry of uniqueIPs.slice(0, 20)) {
    const domains = await reverseIP(entry.ip);
    if (domains.length) {
      reverseResults.push({ ip: entry.ip, knownHost: entry.hosts[0], domains });
      console.error(`  ${entry.ip} → ${domains.length} domain(s)`);
    }
    await new Promise(ok => setTimeout(ok, 1500));
  }

  // vhost brute
  console.error(`[vhost] brute-forcing virtual hosts…`);
  const vhostResults = [];
  const newHosts = new Set();

  for (const entry of uniqueIPs) {
    const baseDomain = entry.baseDomain;
    const candidates = VHOST_PREFIXES.map(p => `${p}.${baseDomain}`);
    if (WL && existsSync(WL)) {
      readLines(WL).slice(0, 100).forEach(p => candidates.push(`${p}.${baseDomain}`));
    }
    for (const rev of reverseResults) {
      if (rev.ip === entry.ip) rev.domains.forEach(d => candidates.push(d));
    }

    const baseline = await getBaseline(entry.ip, 443, 'https') || await getBaseline(entry.ip, 80, 'http');
    if (!baseline) continue;
    const scheme = baseline ? 'https' : 'http';
    const port = scheme === 'https' ? 443 : 80;

    const queue = [...new Set(candidates)];
    async function worker() {
      while (queue.length) {
        const vh = queue.shift();
        const r = await probeVhost(entry.ip, vh, port, scheme, baseline);
        if (r) { vhostResults.push(r); newHosts.add(vh); }
      }
    }
    await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  }

  writeFileSync(path.join(DIR, 'vhosts.json'), JSON.stringify(vhostResults, null, 2));
  writeFileSync(path.join(DIR, 'reverse-ip.json'), JSON.stringify(reverseResults, null, 2));
  if (newHosts.size) writeFileSync(path.join(DIR, 'vhost-hosts.txt'), [...newHosts].join('\n') + '\n');

  console.log(`[vhost-discover] ${vhostResults.length} virtual host(s) · ${reverseResults.reduce((a, r) => a + r.domains.length, 0)} reverse-IP domain(s)`);
  for (const v of vhostResults) console.log(`  [${v.status}] ${v.vhost} @ ${v.ip}${v.title ? ` — ${v.title}` : ''}`);
}
main().catch(e => { console.error(`[vhost-discover] fatal: ${e.message}`); process.exit(1); });
