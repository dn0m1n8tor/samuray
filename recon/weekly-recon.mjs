#!/usr/bin/env node
// weekly-recon.mjs — weekly deep recon tasks (10 tasks)
// Run standalone or called by continuous-recon.mjs on Fridays.
//
// Usage: node recon/weekly-recon.mjs [--programs programs.json] [--dry-run] [--task <name>]
//
// Tasks: shodan, favicon, acquisitions, asn, reverse-whois, buckets,
//        dns-records, domain-expiry, dnssec-walk, origin-ip
//
// Env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, SHODAN_API_KEY,
//      SECURITYTRAILS_KEY, GITHUB_TOKEN

import { execFile } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, appendFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import https from 'node:https';
import http from 'node:http';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';

const execFileP = promisify(execFile);

// ── auto-load API keys from creds.env ──
const HERE = path.dirname(fileURLToPath(import.meta.url));
(function loadCredsEnv() {
  for (const f of [process.env.CREDS, path.resolve('creds.env'), path.join(HERE, 'creds.env')].filter(Boolean)) {
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, 'utf8').split(/\r?\n/)) {
      const t = line.trim(); if (!t || t.startsWith('#')) continue;
      const eq = t.indexOf('='); if (eq < 1) continue;
      const k = t.slice(0, eq).trim(), v = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      if (!process.env[k]) process.env[k] = v;
    }
    break;
  }
})();

// ── CLI args ──
const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const flag = (name) => argv.includes(name);

const PROGRAMS_FILE = opt('--programs', path.join(HERE, 'programs.json'));
const DRY_RUN = flag('--dry-run');
const SINGLE_TASK = opt('--task', null);
const BASELINES_DIR = path.join(HERE, 'baselines');
const LOGS_DIR = path.join(HERE, 'logs');

mkdirSync(BASELINES_DIR, { recursive: true });
mkdirSync(LOGS_DIR, { recursive: true });

const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const TG_CHAT  = process.env.TELEGRAM_CHAT_ID;
const SH_KEY   = process.env.SHODAN_API_KEY;
const ST_KEY   = process.env.SECURITYTRAILS_KEY;
const GH_TOKEN = process.env.GITHUB_TOKEN;

const CONCURRENCY = Number(process.env.RECON_CONCURRENCY || 3);

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);

async function batchProcess(items, fn) {
  const results = [];
  for (let i = 0; i < items.length; i += CONCURRENCY) {
    if (shuttingDown) break;
    const batch = items.slice(i, i + CONCURRENCY);
    const batchResults = await Promise.all(batch.map(fn));
    for (const r of batchResults) if (r !== undefined) results.push(r);
  }
  return results;
}
const logDate = () => new Date().toISOString().slice(0, 10);

function writeLog(line) {
  try { appendFileSync(path.join(LOGS_DIR, `weekly-${logDate()}.log`), line + '\n'); } catch {}
}
const log = (...args) => { const msg = `[${ts()}] ${args.join(' ')}`; console.log(msg); writeLog(msg); };
const warn = (...args) => { const msg = `[${ts()}] WARN: ${args.join(' ')}`; console.warn(msg); writeLog(msg); };

let shuttingDown = false;
process.on('SIGTERM', () => { shuttingDown = true; log('SIGTERM — finishing current task then stopping'); });
process.on('SIGINT',  () => { shuttingDown = true; log('SIGINT — finishing current task then stopping'); });

// ── helpers ──

function escHtml(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

function formatDuration(ms) {
  const s = Math.floor(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

function priorityTag(payout) {
  if (payout >= 50000) return '🔴 HIGH';
  if (payout >= 10000) return '🟠 MEDIUM';
  if (payout >= 5000)  return '🟡 LOW';
  return '🟢 ENTRY';
}

function formatPayout(n) { return '$' + n.toLocaleString('en-US'); }

// ── Telegram ──
function sendTelegram(text) {
  if (!TG_TOKEN || !TG_CHAT || DRY_RUN) {
    if (DRY_RUN) log('[dry-run] Telegram:', text.slice(0, 120) + '...');
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const payload = JSON.stringify({ chat_id: TG_CHAT, text, parse_mode: 'HTML', disable_web_page_preview: true });
    const req = https.request({
      hostname: 'api.telegram.org',
      path: `/bot${TG_TOKEN}/sendMessage`,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
    }, (res) => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => {
        if (res.statusCode !== 200) warn('Telegram API error:', res.statusCode, body.slice(0, 200));
        resolve();
      });
    });
    req.on('error', (e) => { warn('Telegram request error:', e.message); resolve(); });
    req.write(payload);
    req.end();
  });
}

// ── HTTPS/HTTP GET ──
function httpsGet(url, headers = {}, timeout = 15000) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'GET',
      headers: { 'User-Agent': 'python-requests/2.31.0', ...headers },
      timeout,
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        const loc = res.headers.location.startsWith('http')
          ? res.headers.location
          : new URL(res.headers.location, url).href;
        res.resume();
        return httpsGet(loc, headers, timeout).then(resolve);
      }
      let body = '';
      const chunks = [];
      let isBuffer = false;
      res.on('data', c => {
        if (Buffer.isBuffer(c)) { chunks.push(c); isBuffer = true; }
        else body += c;
        if (body.length > 2_000_000) res.destroy();
      });
      res.on('end', () => {
        if (isBuffer && chunks.length) resolve({ status: res.statusCode, body: body || Buffer.concat(chunks).toString(), buffer: Buffer.concat(chunks) });
        else resolve({ status: res.statusCode, body });
      });
      res.on('error', () => resolve({ status: res.statusCode || 0, body }));
    });
    req.on('error', () => resolve({ status: 0, body: '' }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '' }); });
    req.end();
  });
}

function httpsGetBuffer(url, timeout = 10000) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'GET',
      headers: { 'User-Agent': 'python-requests/2.31.0' },
      timeout,
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        const loc = res.headers.location.startsWith('http')
          ? res.headers.location
          : new URL(res.headers.location, url).href;
        res.resume();
        return httpsGetBuffer(loc, timeout).then(resolve);
      }
      const chunks = [];
      res.on('data', c => { chunks.push(c); if (Buffer.concat(chunks).length > 500_000) res.destroy(); });
      res.on('end', () => resolve({ status: res.statusCode, buffer: Buffer.concat(chunks) }));
      res.on('error', () => resolve({ status: 0, buffer: Buffer.alloc(0) }));
    });
    req.on('error', () => resolve({ status: 0, buffer: Buffer.alloc(0) }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, buffer: Buffer.alloc(0) }); });
    req.end();
  });
}

function httpsHead(url, timeout = 8000) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'HEAD',
      headers: { 'User-Agent': 'python-requests/2.31.0' },
      timeout,
    }, (res) => {
      res.resume();
      resolve({ status: res.statusCode, headers: res.headers });
    });
    req.on('error', () => resolve({ status: 0, headers: {} }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, headers: {} }); });
    req.end();
  });
}

// ── tool availability ──
const toolCache = {};
async function checkTool(name) {
  if (toolCache[name] !== undefined) return toolCache[name];
  try {
    await execFileP('which', [name], { timeout: 5000 });
    toolCache[name] = true;
  } catch { toolCache[name] = false; }
  return toolCache[name];
}

import { mergeBaseline } from '../lib/baseline.mjs';
// ── baseline load/save for JSON baselines ──
function loadJsonBaseline(filename) {
  const f = path.join(BASELINES_DIR, filename);
  if (!existsSync(f)) return {};
  try { return JSON.parse(readFileSync(f, 'utf8')); } catch { return {}; }
}

function saveJsonBaseline(filename, data) {
  writeFileSync(path.join(BASELINES_DIR, filename), JSON.stringify(data, null, 2));
}

// ── load programs ──
function loadPrograms() {
  if (!existsSync(PROGRAMS_FILE)) {
    console.error(`FATAL: ${PROGRAMS_FILE} not found`);
    process.exit(1);
  }
  return JSON.parse(readFileSync(PROGRAMS_FILE, 'utf8')).programs || [];
}

// ── MurmurHash3 (32-bit, x86) — used by Shodan for favicon hashing ──
function murmurhash3_32(buf, seed = 0) {
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  const len = buf.length;
  const nblocks = Math.floor(len / 4);

  for (let i = 0; i < nblocks; i++) {
    let k1 = buf.readUInt32LE(i * 4);
    k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2);
    h1 ^= k1; h1 = (h1 << 13) | (h1 >>> 19); h1 = Math.imul(h1, 5) + 0xe6546b64;
  }

  let k1 = 0;
  const tail = nblocks * 4;
  switch (len & 3) {
    case 3: k1 ^= buf[tail + 2] << 16;
    case 2: k1 ^= buf[tail + 1] << 8;
    case 1: k1 ^= buf[tail];
      k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2); h1 ^= k1;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13; h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;

  return h1 | 0;
}

// ══════════════════════════════════════════════════════════════
// TASK 1: SHODAN FULL ASSET SEARCH
// ══════════════════════════════════════════════════════════════

async function taskShodan(programs) {
  if (!SH_KEY) { log('  [shodan] Skipped — no SHODAN_API_KEY'); return { newFinds: 0 }; }

  const baseline = loadJsonBaseline('_shodan-assets.json');
  const knownIPs = new Set(Object.keys(baseline));
  const newFinds = [];
  let queriesUsed = 0;

  for (const prog of programs) {
    if (shuttingDown) break;
    const mainDomain = (prog.domains || [])[0];
    if (!mainDomain) continue;

    const queries = [
      `hostname:${mainDomain}`,
      `ssl.cert.subject.cn:${mainDomain}`,
    ];
    const name = prog.name.toLowerCase();
    if (name.length > 3 && !['the', 'inc', 'com', 'net', 'app'].includes(name)) {
      queries.push(`org:"${prog.name}"`);
    }

    for (const query of queries) {
      if (shuttingDown) break;
      try {
        const { status, body } = await httpsGet(
          `https://api.shodan.io/shodan/host/search?key=${SH_KEY}&query=${encodeURIComponent(query)}&page=1`,
          {}, 20000
        );
        queriesUsed++;

        if (status === 200) {
          const data = JSON.parse(body);
          for (const match of (data.matches || [])) {
            const ip = match.ip_str;
            if (!ip || knownIPs.has(ip)) continue;
            knownIPs.add(ip);
            const entry = {
              ip,
              port: match.port,
              org: match.org || '',
              hostnames: match.hostnames || [],
              product: match.product || '',
              program: prog.name,
              query,
              found: new Date().toISOString(),
            };
            baseline[ip] = entry;
            newFinds.push(entry);
          }
        } else if (status === 401 || status === 403) {
          warn('[shodan] API key invalid or quota exceeded');
          return { newFinds: newFinds.length, queriesUsed };
        }
      } catch (e) {
        warn(`[shodan] Query error: ${e.message}`);
      }
      await sleep(1100);
    }
  }

  saveJsonBaseline('_shodan-assets.json', baseline);

  if (newFinds.length > 0) {
    let msg = `🔎 <b>Shodan Asset Search</b> — ${newFinds.length} new IP(s)\n\n`;
    for (const f of newFinds.slice(0, 15)) {
      const tag = priorityTag((programs.find(p => p.name === f.program) || {}).max_payout || 0);
      msg += `${tag} ${f.ip}:${f.port} (${escHtml(f.program)})\n`;
      if (f.hostnames.length) msg += `  Hosts: ${f.hostnames.slice(0, 3).join(', ')}\n`;
      if (f.product) msg += `  Product: ${escHtml(f.product)}\n`;
    }
    if (newFinds.length > 15) msg += `\n… and ${newFinds.length - 15} more`;
    await sendTelegram(msg);
  }

  log(`  [shodan] ${queriesUsed} queries, ${newFinds.length} new IPs`);
  return { newFinds: newFinds.length, queriesUsed };
}

// ══════════════════════════════════════════════════════════════
// TASK 2: FAVICON HASH SEARCH
// ══════════════════════════════════════════════════════════════

async function taskFavicon(programs) {
  if (!SH_KEY) { log('  [favicon] Skipped — no SHODAN_API_KEY'); return { newFinds: 0 }; }

  const baseline = loadJsonBaseline('_favicon-ips.json');
  const knownIPs = new Set(Object.keys(baseline));
  const newFinds = [];

  const CDN_ASNS = new Set(['13335', '20940', '16509', '15169', '8075', '54113', '209242']);

  for (const prog of programs) {
    if (shuttingDown) break;
    const mainDomain = (prog.domains || [])[0];
    if (!mainDomain) continue;

    // fetch favicon
    let faviconBuf;
    try {
      for (const proto of ['https', 'http']) {
        const { status, buffer } = await httpsGetBuffer(`${proto}://${mainDomain}/favicon.ico`, 8000);
        if (status === 200 && buffer.length > 0 && buffer.length < 200_000) {
          faviconBuf = buffer;
          break;
        }
      }
    } catch { /* invalid domain / URL */ }
    if (!faviconBuf) continue;

    // Shodan uses MurmurHash3 on base64-encoded favicon
    const b64 = faviconBuf.toString('base64');
    const hash = murmurhash3_32(Buffer.from(b64));
    if (hash === 0) continue;

    try {
      const { status, body } = await httpsGet(
        `https://api.shodan.io/shodan/host/search?key=${SH_KEY}&query=${encodeURIComponent(`http.favicon.hash:${hash}`)}&page=1`,
        {}, 20000
      );
      if (status === 200) {
        const data = JSON.parse(body);
        for (const match of (data.matches || [])) {
          const ip = match.ip_str;
          if (!ip || knownIPs.has(ip)) continue;
          if (match.asn && CDN_ASNS.has(String(match.asn).replace('AS', ''))) continue;
          knownIPs.add(ip);
          const entry = {
            ip,
            port: match.port,
            hostnames: match.hostnames || [],
            org: match.org || '',
            program: prog.name,
            faviconHash: hash,
            found: new Date().toISOString(),
          };
          baseline[ip] = entry;
          newFinds.push(entry);
        }
      }
    } catch {}

    await sleep(1100);
  }

  saveJsonBaseline('_favicon-ips.json', baseline);

  if (newFinds.length > 0) {
    let msg = `🖼️ <b>Favicon Hash Search</b> — ${newFinds.length} new IP(s)\n\n`;
    for (const f of newFinds.slice(0, 10)) {
      msg += `  ${f.ip}:${f.port} — ${escHtml(f.program)}\n`;
      if (f.hostnames.length) msg += `    Hosts: ${f.hostnames.slice(0, 3).join(', ')}\n`;
    }
    if (newFinds.length > 10) msg += `\n… and ${newFinds.length - 10} more`;
    await sendTelegram(msg);
  }

  log(`  [favicon] ${newFinds.length} new IPs from favicon hash`);
  return { newFinds: newFinds.length };
}

// ══════════════════════════════════════════════════════════════
// TASK 3: ACQUISITIONS LOOKUP
// ══════════════════════════════════════════════════════════════

async function taskAcquisitions(programs) {
  const baseline = loadJsonBaseline('_acquisitions.json');
  const newFinds = [];

  for (const prog of programs) {
    if (shuttingDown) break;
    const companyName = prog.name.replace(/\s+(Bug Bounty|VDP|Security).*$/i, '').trim();
    if (!companyName || companyName.length < 3) continue;

    try {
      // DuckDuckGo instant answers
      const { status, body } = await httpsGet(
        `https://api.duckduckgo.com/?q=${encodeURIComponent(companyName + ' acquisitions')}&format=json&no_html=1`,
        {}, 10000
      );
      if (status === 200 && body) {
        const data = JSON.parse(body);
        const abstract = (data.Abstract || '') + ' ' + (data.AbstractText || '');
        const relatedTopics = (data.RelatedTopics || []).map(t => t.Text || '').join(' ');
        const text = abstract + ' ' + relatedTopics;

        const acquiredPattern = /(?:acquired|bought|purchased|merged with)\s+([A-Z][a-zA-Z0-9\s&.-]+)/gi;
        let m;
        while ((m = acquiredPattern.exec(text)) !== null) {
          const acqName = m[1].trim().replace(/\s+(for|in|on|at|to)\s.*$/, '').trim();
          if (acqName.length < 3 || acqName.length > 50) continue;
          const key = `${prog.name}::${acqName.toLowerCase()}`;
          if (baseline[key]) continue;
          baseline[key] = { company: acqName, parent: prog.name, found: new Date().toISOString() };
          newFinds.push({ company: acqName, program: prog.name });
        }
      }
    } catch {}

    await sleep(1500);
  }

  saveJsonBaseline('_acquisitions.json', baseline);

  if (newFinds.length > 0) {
    let msg = `🏢 <b>Acquisitions Found</b> — ${newFinds.length} new\n\n`;
    for (const f of newFinds.slice(0, 10)) {
      msg += `  ${escHtml(f.company)} → acquired by ${escHtml(f.program)}\n`;
    }
    if (newFinds.length > 10) msg += `\n… and ${newFinds.length - 10} more`;
    await sendTelegram(msg);
  }

  log(`  [acquisitions] ${newFinds.length} new acquisition(s)`);
  return { newFinds: newFinds.length };
}

// ══════════════════════════════════════════════════════════════
// TASK 4: ASN ENUMERATION
// ══════════════════════════════════════════════════════════════

async function taskASN(programs) {
  const baseline = loadJsonBaseline('_asn-prefixes.json');
  const newFinds = [];

  for (const prog of programs) {
    if (shuttingDown) break;
    const companyName = prog.name.replace(/\s+(Bug Bounty|VDP|Security).*$/i, '').trim();
    if (!companyName || companyName.length < 3) continue;

    try {
      // search BGPView for ASNs
      const { status, body } = await httpsGet(
        `https://api.bgpview.io/search?query_term=${encodeURIComponent(companyName)}`,
        {}, 15000
      );
      if (status !== 200) { await sleep(1500); continue; }

      const data = JSON.parse(body);
      const asns = (data.data?.asns || []).slice(0, 3);

      for (const asn of asns) {
        if (shuttingDown) break;
        const asnNum = asn.asn;
        const key = `AS${asnNum}`;

        // get prefixes for this ASN
        const { status: s2, body: b2 } = await httpsGet(
          `https://api.bgpview.io/asn/${asnNum}/prefixes`,
          {}, 15000
        );
        if (s2 !== 200) continue;

        const prefixData = JSON.parse(b2);
        const ipv4Prefixes = (prefixData.data?.ipv4_prefixes || []).map(p => p.prefix);

        for (const prefix of ipv4Prefixes) {
          const pfxKey = `${prog.name}::${prefix}`;
          if (baseline[pfxKey]) continue;
          baseline[pfxKey] = {
            asn: key,
            prefix,
            program: prog.name,
            asnName: asn.name || asn.description || '',
            found: new Date().toISOString(),
          };
          newFinds.push({ asn: key, prefix, program: prog.name, asnName: asn.name || '' });
        }

        await sleep(1200);
      }
    } catch {}

    await sleep(1200);
  }

  saveJsonBaseline('_asn-prefixes.json', baseline);

  if (newFinds.length > 0) {
    let msg = `🌐 <b>ASN Enumeration</b> — ${newFinds.length} new prefix(es)\n\n`;
    for (const f of newFinds.slice(0, 10)) {
      msg += `  ${f.asn} ${f.prefix} (${escHtml(f.program)})\n`;
      if (f.asnName) msg += `    ${escHtml(f.asnName)}\n`;
    }
    if (newFinds.length > 10) msg += `\n… and ${newFinds.length - 10} more`;
    await sendTelegram(msg);
  }

  log(`  [asn] ${newFinds.length} new prefix(es)`);
  return { newFinds: newFinds.length };
}

// ══════════════════════════════════════════════════════════════
// TASK 5: REVERSE WHOIS
// ══════════════════════════════════════════════════════════════

async function taskReverseWhois(programs) {
  const baseline = loadJsonBaseline('_reverse-whois.json');
  const newFinds = [];

  // sort by max_payout descending, take top 50 for SecurityTrails
  const sorted = [...programs].sort((a, b) => (b.max_payout || 0) - (a.max_payout || 0));
  const stPrograms = ST_KEY ? sorted.slice(0, 50) : [];
  const stProgramNames = new Set(stPrograms.map(p => p.name));
  let stQuota = 50;

  for (const prog of programs) {
    if (shuttingDown) break;
    const mainDomain = (prog.domains || [])[0];
    if (!mainDomain) continue;

    // SecurityTrails associated domains (top 50 programs only)
    if (ST_KEY && stProgramNames.has(prog.name) && stQuota > 0) {
      try {
        const { status, body } = await httpsGet(
          `https://api.securitytrails.com/v1/domain/${encodeURIComponent(mainDomain)}/associated`,
          { APIKEY: ST_KEY }, 15000
        );
        if (status === 200) {
          const data = JSON.parse(body);
          for (const rec of (data.records || [])) {
            const domain = (rec.hostname || '').toLowerCase();
            if (!domain) continue;
            const key = `${prog.name}::${domain}`;
            if (baseline[key]) continue;
            baseline[key] = { domain, program: prog.name, source: 'securitytrails', found: new Date().toISOString() };
            newFinds.push({ domain, program: prog.name, source: 'securitytrails' });
          }
          stQuota--;
        } else if (status === 429) {
          stQuota = 0;
        }
      } catch {}
      await sleep(1200);
      continue;
    }

    // ViewDNS.info reverse whois (free tier, limited)
    const companyName = prog.name.replace(/\s+(Bug Bounty|VDP|Security).*$/i, '').trim();
    if (!companyName || companyName.length < 3) continue;

    try {
      const { status, body } = await httpsGet(
        `https://api.viewdns.info/reversewhois/?q=${encodeURIComponent(companyName)}&apikey=free&output=json`,
        {}, 15000
      );
      if (status === 200 && body) {
        const data = JSON.parse(body);
        const matches = data.response?.matches || [];
        for (const match of matches) {
          const domain = (match.domain || '').toLowerCase();
          if (!domain) continue;
          const key = `${prog.name}::${domain}`;
          if (baseline[key]) continue;
          baseline[key] = { domain, program: prog.name, source: 'viewdns', found: new Date().toISOString() };
          newFinds.push({ domain, program: prog.name, source: 'viewdns' });
        }
      }
    } catch {}

    await sleep(2000);
  }

  saveJsonBaseline('_reverse-whois.json', baseline);

  if (newFinds.length > 0) {
    let msg = `🔄 <b>Reverse WHOIS</b> — ${newFinds.length} new domain(s)\n\n`;
    for (const f of newFinds.slice(0, 15)) {
      msg += `  ${escHtml(f.domain)} (${escHtml(f.program)}) via ${f.source}\n`;
    }
    if (newFinds.length > 15) msg += `\n… and ${newFinds.length - 15} more`;
    await sendTelegram(msg);
  }

  log(`  [reverse-whois] ${newFinds.length} new domain(s)`);
  return { newFinds: newFinds.length };
}

// ══════════════════════════════════════════════════════════════
// TASK 6: CLOUD BUCKET ENUMERATION
// ══════════════════════════════════════════════════════════════

async function taskBuckets(programs) {
  const baseline = loadJsonBaseline('_cloud-buckets.json');
  const newFinds = [];
  const SUFFIXES = ['', '-backup', '-dev', '-staging', '-prod', '-assets', '-uploads', '-data', '-logs', '-internal', '-public', '-static', '-media', '-cdn', '-test'];

  async function checkBucketsForProg(prog) {
    const localFinds = [];
    const bases = new Set();
    const name = prog.name.replace(/\s+(Bug Bounty|VDP|Security).*$/i, '').trim().toLowerCase();
    if (name.length >= 3) {
      bases.add(name.replace(/\s+/g, '-'));
      bases.add(name.replace(/\s+/g, ''));
      bases.add(name.replace(/\s+/g, '.'));
    }
    for (const d of (prog.domains || []).slice(0, 2)) {
      const clean = d.replace(/^\*\./, '');
      const parts = clean.split('.');
      if (parts.length >= 2) bases.add(parts.slice(0, -1).join('-'));
      if (parts[0].length >= 3) bases.add(parts[0]);
    }

    for (const base of bases) {
      if (shuttingDown) break;
      for (const suffix of SUFFIXES) {
        const bucket = base + suffix;
        if (bucket.length < 3 || bucket.length > 63) continue;

        const providers = [
          { name: 's3', url: `https://${bucket}.s3.amazonaws.com/` },
          { name: 'azure', url: `https://${bucket}.blob.core.windows.net/` },
          { name: 'gcp', url: `https://storage.googleapis.com/${bucket}/` },
        ];

        for (const prov of providers) {
          const key = `${prov.name}::${bucket}`;
          if (baseline[key]) continue;

          try {
            const { status } = await httpsHead(prov.url, 5000);

            if (status === 200 || status === 403) {
              const isPublic = status === 200;
              baseline[key] = {
                bucket,
                provider: prov.name,
                public: isPublic,
                program: prog.name,
                found: new Date().toISOString(),
              };
              localFinds.push({ bucket, provider: prov.name, public: isPublic, program: prog.name });

              if (isPublic) {
                await sendTelegram(
                  `🔥 <b>PUBLIC BUCKET FOUND!</b>\n\n` +
                  `Bucket: ${escHtml(bucket)}\n` +
                  `Provider: ${prov.name.toUpperCase()}\n` +
                  `URL: ${escHtml(prov.url)}\n` +
                  `Program: ${escHtml(prog.name)} (${formatPayout(prog.max_payout || 0)})\n\n` +
                  `⚠️ Check immediately for sensitive data!`
                );
              }
            }
          } catch {}
        }
        await sleep(200);
      }
    }
    return localFinds;
  }

  const batchResults = await batchProcess(programs, checkBucketsForProg);
  for (const finds of batchResults) for (const f of finds) newFinds.push(f);

  saveJsonBaseline('_cloud-buckets.json', baseline);

  if (newFinds.length > 0) {
    const publicCount = newFinds.filter(f => f.public).length;
    const privateCount = newFinds.length - publicCount;
    let msg = `☁️ <b>Cloud Bucket Enum</b> — ${newFinds.length} found (${publicCount} public, ${privateCount} private)\n\n`;
    for (const f of newFinds.slice(0, 10)) {
      msg += `  ${f.public ? '🔥' : '🔍'} ${f.provider}://${escHtml(f.bucket)} (${escHtml(f.program)})\n`;
    }
    if (newFinds.length > 10) msg += `\n… and ${newFinds.length - 10} more`;
    await sendTelegram(msg);
  }

  log(`  [buckets] ${newFinds.length} bucket(s) found`);
  return { newFinds: newFinds.length };
}

// ══════════════════════════════════════════════════════════════
// TASK 7: DNS/SPF/TXT RECORD DIFF
// ══════════════════════════════════════════════════════════════

async function taskDnsRecords(programs) {
  if (!(await checkTool('dig'))) { log('  [dns-records] Skipped — dig not available'); return { changes: 0 }; }

  const baseline = loadJsonBaseline('_dns-records.json');
  const changes = [];
  const allDomains = new Set();

  for (const prog of programs) {
    for (const d of (prog.domains || [])) {
      allDomains.add(d.replace(/^\*\./, ''));
    }
  }

  await batchProcess([...allDomains], async (domain) => {
    const records = {};

    for (const type of ['TXT', 'MX', 'NS']) {
      try {
        const { stdout } = await execFileP('dig', [domain, type, '+short', '+timeout=5', '+tries=1'], { encoding: 'utf8', timeout: 10000 });
        records[type] = stdout.split(/\r?\n/).map(l => l.trim()).filter(Boolean).sort();
      } catch {
        records[type] = [];
      }
    }

    const prev = baseline[domain];
    if (prev) {
      for (const type of ['TXT', 'MX', 'NS']) {
        const oldSet = new Set(prev[type] || []);
        const newSet = new Set(records[type] || []);
        const added = records[type].filter(r => !oldSet.has(r));
        const removed = (prev[type] || []).filter(r => !newSet.has(r));
        if (added.length > 0 || removed.length > 0) {
          changes.push({ domain, type, added, removed });
        }
      }
    }

    baseline[domain] = records;
  });

  saveJsonBaseline('_dns-records.json', baseline);

  if (changes.length > 0) {
    let msg = `📋 <b>DNS Record Changes</b> — ${changes.length} change(s)\n\n`;
    for (const c of changes.slice(0, 10)) {
      msg += `<b>${escHtml(c.domain)}</b> (${c.type}):\n`;
      for (const a of c.added) msg += `  + ${escHtml(a)}\n`;
      for (const r of c.removed) msg += `  - ${escHtml(r)}\n`;
      msg += '\n';
    }
    if (changes.length > 10) msg += `… and ${changes.length - 10} more`;
    await sendTelegram(msg);
  }

  log(`  [dns-records] ${allDomains.size} domains checked, ${changes.length} change(s)`);
  return { changes: changes.length, domainsChecked: allDomains.size };
}

// ══════════════════════════════════════════════════════════════
// TASK 8: DOMAIN EXPIRY CHECK
// ══════════════════════════════════════════════════════════════

async function taskDomainExpiry(programs) {
  if (!(await checkTool('whois'))) { log('  [domain-expiry] Skipped — whois not available'); return { expiring: 0 }; }

  const expiryAlerts = [];
  const allDomains = new Set();

  for (const prog of programs) {
    for (const d of (prog.domains || [])) {
      const root = d.replace(/^\*\./, '');
      const parts = root.split('.');
      if (parts.length >= 2) allDomains.add(parts.slice(-2).join('.'));
    }
  }

  const EXPIRY_PATTERNS = [
    /Registry Expiry Date:\s*(.+)/i,
    /Expiration Date:\s*(.+)/i,
    /Expiry Date:\s*(.+)/i,
    /paid-till:\s*(.+)/i,
    /Registrar Registration Expiration Date:\s*(.+)/i,
    /Valid Until:\s*(.+)/i,
    /expire:\s*(.+)/i,
  ];

  const now = Date.now();
  const THIRTY_DAYS = 30 * 24 * 60 * 60 * 1000;
  const NINETY_DAYS = 90 * 24 * 60 * 60 * 1000;

  let checked = 0;
  await batchProcess([...allDomains], async (domain) => {
    try {
      const { stdout } = await execFileP('whois', [domain], { encoding: 'utf8', timeout: 15000 });
      for (const pattern of EXPIRY_PATTERNS) {
        const m = stdout.match(pattern);
        if (m) {
          const expiryDate = new Date(m[1].trim());
          if (isNaN(expiryDate.getTime())) break;
          const daysLeft = Math.floor((expiryDate.getTime() - now) / (24 * 60 * 60 * 1000));

          if (daysLeft <= 90) {
            expiryAlerts.push({ domain, expiryDate: expiryDate.toISOString().slice(0, 10), daysLeft });
          }
          break;
        }
      }
      checked++;
    } catch {}
    await sleep(1000);
  });

  if (expiryAlerts.length > 0) {
    expiryAlerts.sort((a, b) => a.daysLeft - b.daysLeft);

    const expiryFile = path.join(BASELINES_DIR, '_domain-expiry.json');
    writeFileSync(expiryFile, JSON.stringify(expiryAlerts, null, 2));

    let msg = `⏰ <b>Domain Expiry Alert</b>\n\n`;
    for (const a of expiryAlerts) {
      const urgency = a.daysLeft <= 30 ? '🔴' : '🟡';
      msg += `${urgency} ${escHtml(a.domain)} — expires ${a.expiryDate} (${a.daysLeft} days)\n`;
    }
    msg += `\n⚠️ Expiring domains may be vulnerable to takeover!`;
    await sendTelegram(msg);
  }

  log(`  [domain-expiry] ${checked} domains checked, ${expiryAlerts.length} expiring soon`);
  return { expiring: expiryAlerts.length, checked };
}

// ══════════════════════════════════════════════════════════════
// TASK 9: DNSSEC ZONE WALK
// ══════════════════════════════════════════════════════════════

async function taskDnssecWalk(programs) {
  if (!(await checkTool('dig'))) { log('  [dnssec] Skipped — dig not available'); return { newSubs: 0 }; }

  let newSubsTotal = 0;
  const allDomains = new Set();

  for (const prog of programs) {
    for (const d of (prog.domains || [])) {
      allDomains.add(d.replace(/^\*\./, ''));
    }
  }

  await batchProcess([...allDomains], async (domain) => {
    // check if DNSSEC is enabled
    try {
      const { stdout: dnskeyOut } = await execFileP('dig', [domain, 'DNSKEY', '+short', '+timeout=5', '+tries=1'], { encoding: 'utf8', timeout: 10000 });
      if (!dnskeyOut.trim()) return;
    } catch { return; }

    // NSEC walking
    const foundSubs = new Set();
    let current = domain;
    let maxSteps = 200;

    while (maxSteps-- > 0) {
      try {
        const { stdout } = await execFileP('dig', [current, 'NSEC', '+short', '+timeout=3', '+tries=1'], { encoding: 'utf8', timeout: 8000 });
        const next = stdout.trim().split(/\s+/)[0];
        if (!next || !next.endsWith(domain + '.') || next === current + '.' || foundSubs.has(next)) break;

        const sub = next.replace(/\.$/, '').toLowerCase();
        foundSubs.add(sub);
        current = sub;
      } catch { break; }
    }

    if (foundSubs.size > 0) {
      const { added } = mergeBaseline(BASELINES_DIR, domain, foundSubs);   // shared atomic writer (baseline.mjs)
      const newCount = added.length;
      if (newCount > 0) {
        newSubsTotal += newCount;
        log(`  [dnssec] ${domain}: ${newCount} new subdomain(s) from NSEC walk`);
      }
    }
  });

  if (newSubsTotal > 0) {
    await sendTelegram(`🔐 <b>DNSSEC Zone Walk</b> — ${newSubsTotal} new subdomain(s) enumerated via NSEC records`);
  }

  log(`  [dnssec] ${newSubsTotal} new subdomain(s) from zone walking`);
  return { newSubs: newSubsTotal };
}

// ══════════════════════════════════════════════════════════════
// TASK 10: DNS HISTORY / ORIGIN IP DISCOVERY
// ══════════════════════════════════════════════════════════════

async function taskOriginIP(programs) {
  if (!SH_KEY) { log('  [origin-ip] Skipped — no SHODAN_API_KEY'); return { newFinds: 0 }; }

  const baseline = loadJsonBaseline('_origin-ips.json');
  const newFinds = [];

  // Known CDN/WAF IP ranges (ASNs) to filter out — these aren't origin IPs
  const CDN_ASNS = new Set(['13335', '20940', '16509', '15169', '8075', '54113', '209242', '14618', '16625', '12222']);

  // Shodan DNS history + SSL cert search for ALL programs
  for (const prog of programs) {
    if (shuttingDown) break;
    const mainDomain = (prog.domains || [])[0];
    if (!mainDomain) continue;

    // Query Shodan for IPs that have hosted this domain (current + historical via SSL certs)
    const queries = [
      `ssl.cert.subject.cn:${mainDomain}`,
      `ssl.cert.issuer.cn:${mainDomain}`,
    ];

    for (const query of queries) {
      if (shuttingDown) break;
      try {
        const { status, body } = await httpsGet(
          `https://api.shodan.io/shodan/host/search?key=${SH_KEY}&query=${encodeURIComponent(query)}&page=1`,
          {}, 20000
        );
        if (status === 200) {
          const data = JSON.parse(body);
          for (const match of (data.matches || [])) {
            const ip = match.ip_str;
            if (!ip) continue;
            // skip CDN IPs
            if (match.asn && CDN_ASNS.has(String(match.asn).replace('AS', ''))) continue;
            const key = `${prog.name}::${ip}`;
            if (baseline[key]) continue;
            baseline[key] = {
              ip,
              program: prog.name,
              domain: mainDomain,
              source: 'shodan-ssl',
              org: match.org || '',
              hostnames: match.hostnames || [],
              found: new Date().toISOString(),
            };
            newFinds.push({ ip, program: prog.name, domain: mainDomain, source: 'shodan' });
          }
        } else if (status === 401 || status === 403) {
          warn('[origin-ip] Shodan API key invalid or quota exceeded');
          break;
        }
      } catch {}
      await sleep(1100);
    }
  }

  // SPF ip4: extraction (from _dns-records.json baseline if it exists)
  const dnsBaseline = loadJsonBaseline('_dns-records.json');
  for (const prog of programs) {
    if (shuttingDown) break;
    for (const d of (prog.domains || [])) {
      const domain = d.replace(/^\*\./, '');
      const records = dnsBaseline[domain];
      if (!records || !records.TXT) continue;

      for (const txt of records.TXT) {
        if (!txt.includes('v=spf1')) continue;
        const ip4Matches = txt.matchAll(/ip4:([0-9.\/]+)/g);
        for (const m of ip4Matches) {
          const ip = m[1].split('/')[0];
          const key = `${prog.name}::${ip}`;
          if (baseline[key]) continue;
          baseline[key] = {
            ip,
            program: prog.name,
            domain,
            source: 'spf-record',
            found: new Date().toISOString(),
          };
          newFinds.push({ ip, program: prog.name, domain, source: 'spf' });
        }
      }
    }
  }

  saveJsonBaseline('_origin-ips.json', baseline);

  if (newFinds.length > 0) {
    let msg = `🎯 <b>Origin IP Discovery</b> — ${newFinds.length} potential origin IP(s)\n\n`;
    for (const f of newFinds.slice(0, 15)) {
      const tag = priorityTag((programs.find(p => p.name === f.program) || {}).max_payout || 0);
      msg += `${tag} ${f.ip} → ${escHtml(f.domain)} (${escHtml(f.program)}) via ${f.source}\n`;
    }
    if (newFinds.length > 15) msg += `\n… and ${newFinds.length - 15} more`;
    msg += `\n\n💡 These IPs may bypass CDN/WAF — check for direct access!`;
    await sendTelegram(msg);
  }

  log(`  [origin-ip] ${newFinds.length} potential origin IP(s)`);
  return { newFinds: newFinds.length };
}

// ══════════════════════════════════════════════════════════════
// TASK 11: FULL SUBDOMAIN TAKEOVER SCAN
// ══════════════════════════════════════════════════════════════

const TAKEOVER_FINGERPRINTS = [
  { service: 'AWS S3', cname: /\.s3[.-]|\.s3-website/, body: /NoSuchBucket|The specified bucket does not exist/i },
  { service: 'AWS CloudFront', cname: /\.cloudfront\.net/, body: /ERROR: The request could not be satisfied|Bad Request|The distribution|CloudFront/i },
  { service: 'AWS Elastic Beanstalk', cname: /\.elasticbeanstalk\.com/, body: null },
  { service: 'Heroku', cname: /\.herokuapp\.com|\.herokucdn\.com|herokudns\.com|\.herokussl\.com/, body: /No such app|herokucdn\.com\/error-pages|no-such-app/i },
  { service: 'GitHub Pages', cname: /\.github\.io/, body: /There isn't a GitHub Pages site here/i },
  { service: 'Azure', cname: /\.azurewebsites\.net|\.cloudapp\.net|\.cloudapp\.azure\.com|\.azure-api\.net|\.azurefd\.net|\.trafficmanager\.net|\.blob\.core\.windows\.net|\.azurestaticapps\.net/, body: /404 Web Site not found|Azure Web App - Your web app is running/i },
  { service: 'Shopify', cname: /\.myshopify\.com/, body: /Sorry, this shop is currently unavailable/i },
  { service: 'Fastly', cname: /\.fastly\.net|\.fastlylb\.net/, body: /Fastly error: unknown domain/i },
  { service: 'Pantheon', cname: /\.pantheonsite\.io/, body: /404 error unknown site/i },
  { service: 'Tumblr', cname: /\.tumblr\.com/, body: /There's nothing here|Whatever you were looking for/i },
  { service: 'WordPress.com', cname: /\.wordpress\.com/, body: /Do you want to register/i },
  { service: 'Fly.io', cname: /\.fly\.dev/, body: /404 Not Found/i },
  { service: 'Surge.sh', cname: /\.surge\.sh/, body: /project not found/i },
  { service: 'Bitbucket', cname: /\.bitbucket\.io/, body: /Repository not found/i },
  { service: 'Ghost', cname: /\.ghost\.io/, body: /The thing you were looking for is no longer here/i },
  { service: 'Cargo', cname: /\.cargocollective\.com/, body: /404 Not Found/i },
  { service: 'SmugMug', cname: /\.smugmug\.com/, body: null },
  { service: 'Unbounce', cname: /\.unbounce\.com|unbouncepages\.com/, body: /The requested URL was not found/i },
  { service: 'Zendesk', cname: /\.zendesk\.com/, body: /Help Center Closed/i },
  { service: 'Netlify', cname: /\.netlify\.app|\.netlify\.com/, body: /Not Found.*Request ID/i },
  { service: 'Vercel', cname: /\.vercel\.app|cname\.vercel-dns\.com|\.now\.sh/, body: /The deployment could not be found|DEPLOYMENT_NOT_FOUND/i },
  { service: 'Statuspage', cname: /\.statuspage\.io/, body: /Status page not found|You are being redirected/i },
  { service: 'Readme.io', cname: /\.readme\.io/, body: /Project doesnt exist/i },
  { service: 'Tilda', cname: /\.tilda\.ws/, body: /Please renew your subscription/i },
  { service: 'Strikingly', cname: /\.s\.strikinglydns\.com|\.strikingly\.com/, body: /page not found/i },
  { service: 'Desk', cname: /\.desk\.com/, body: /Sorry, We Couldn't Find That Page/i },
  { service: 'Feedpress', cname: /redirect\.feedpress\.me/, body: /The feed has not been found/i },
  { service: 'HelpJuice', cname: /\.helpjuice\.com/, body: /We could not find what you're looking for/i },
  { service: 'HelpScout', cname: /\.helpscoutdocs\.com/, body: /No settings were found for this company/i },
  { service: 'Campaignmonitor', cname: /\.createsend\.com/, body: /Trying to access your account\?/i },
  { service: 'Canny', cname: /\.canny\.io/, body: /Company not found/i },
  { service: 'Gemfury', cname: /\.furyns\.com/, body: /404: This page could not be found/i },
  { service: 'Intercom', cname: /\.custom\.intercom\.help/, body: /This page is reserved for/i },
  { service: 'Ngrok', cname: /\.ngrok\.io/, body: /Tunnel .* not found|ERR_NGROK/i },
  { service: 'LaunchRock', cname: /\.launchrock\.com/, body: /It looks like you may have taken a wrong turn/i },
  { service: 'Pingdom', cname: /stats\.pingdom\.com/, body: /Public Report Not Activated/i },
  { service: 'UserVoice', cname: /\.uservoice\.com/, body: /This UserVoice subdomain is currently available/i },
  { service: 'Freshdesk', cname: /\.freshdesk\.com/, body: /There is no helpdesk here/i },
  { service: 'Agile CRM', cname: /\.agilecrm\.com/, body: /Sorry, this page is no longer available/i },
  { service: 'Aha', cname: /\.ideas\.aha\.io/, body: /There is no portal here/i },
  { service: 'Brightcove', cname: /\.bcvp0rtal\.com|\.brightcovegallery\.com|\.gallery\.video/, body: /Error Code: 404/i },
  { service: 'Teamwork', cname: /\.teamwork\.com/, body: null },
  { service: 'Proposify', cname: /\.proposify\.biz/, body: /If you need immediate assistance/i },
  { service: 'Simplebooklet', cname: /\.simplebooklet\.com/, body: /SimplebookletNotFound/i },
  { service: 'GetResponse', cname: /\.gr8\.com|\.getresponse\.com/, body: null },
  { service: 'Wix', cname: /\.wixdns\.net/, body: /Error ConnectYourDomain/i },
  { service: 'Kinsta', cname: /\.kinsta\.cloud/, body: null },
  { service: 'Webflow', cname: /proxy-ssl\.webflow\.com|proxy\.webflow\.com/, body: /The page you are looking for doesn't exist or has been moved/i },
  { service: 'HubSpot', cname: /\.hs-sites\.com|\.hubspot\.net/, body: /Domain not found/i },
];

async function taskFullTakeover(programs) {
  if (!(await checkTool('dig'))) { log('  [takeover] Skipped — dig not available'); return { checked: 0, vulnerable: 0 }; }

  // load ALL subdomains from baselines
  const allSubs = [];
  const subToProgram = new Map();

  for (const prog of programs) {
    for (const d of (prog.domains || [])) {
      const clean = d.replace(/^\*\./, '');
      const blFile = path.join(BASELINES_DIR, clean.replace(/[^a-z0-9.-]/gi, '_') + '.txt');
      if (!existsSync(blFile)) continue;
      const subs = readFileSync(blFile, 'utf8').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      for (const sub of subs) {
        if (!subToProgram.has(sub)) {
          subToProgram.set(sub, prog);
          allSubs.push(sub);
        }
      }
    }
  }

  log(`  [takeover] Scanning ${allSubs.length} total subdomains for dangling CNAMEs…`);

  const takeoverFile = path.join(BASELINES_DIR, '_takeover-findings.json');
  const existingFindings = existsSync(takeoverFile) ? JSON.parse(readFileSync(takeoverFile, 'utf8')) : [];
  const knownSubs = new Set(existingFindings.map(f => f.sub));

  const findings = [];
  let checked = 0;

  await batchProcess(allSubs, async (sub) => {
    checked++;

    if (checked % 500 === 0) {
      log(`  [takeover] Progress: ${checked}/${allSubs.length} (${(checked / allSubs.length * 100).toFixed(1)}%)`);
    }

    try {
      const { stdout } = await execFileP('dig', [sub, 'CNAME', '+short', '+timeout=3', '+tries=1'], { encoding: 'utf8', timeout: 8000 });
      const cname = stdout.trim().replace(/\.$/, '');
      if (!cname || cname.includes(';') || !cname.includes('.')) return;

      let matchedFP = null;
      for (const fp of TAKEOVER_FINGERPRINTS) {
        if (fp.cname.test(cname)) { matchedFP = fp; break; }
      }
      if (!matchedFP) return;

      let isDangling = false;
      let evidence = '';

      try {
        const { stdout: aResult } = await execFileP('dig', [cname, 'A', '+short', '+timeout=3', '+tries=1'], { encoding: 'utf8', timeout: 8000 });
        if (!aResult.trim() || aResult.includes('NXDOMAIN')) {
          isDangling = true;
          evidence = 'NXDOMAIN';
        }
      } catch { isDangling = true; evidence = 'DNS failure'; }

      if (!isDangling && matchedFP.body) {
        try {
          const { status, body } = await httpsGet(`https://${sub}`, {}, 8000);
          if (status > 0 && matchedFP.body.test(body)) {
            isDangling = true;
            evidence = body.match(matchedFP.body)?.[0] || 'fingerprint match';
          }
        } catch {}
        if (!isDangling) {
          try {
            const { status, body } = await httpsGet(`http://${sub}`, {}, 8000);
            if (status > 0 && matchedFP.body.test(body)) {
              isDangling = true;
              evidence = body.match(matchedFP.body)?.[0] || 'fingerprint match';
            }
          } catch {}
        }
      }

      if (isDangling) {
        const prog = subToProgram.get(sub);
        const finding = {
          sub, cname, service: matchedFP.service, evidence,
          program: prog?.name || 'unknown', platform: prog?.platform || '',
          max_payout: prog?.max_payout || 0, found: new Date().toISOString(),
        };
        findings.push(finding);

        if (!knownSubs.has(sub)) {
          knownSubs.add(sub);
          existingFindings.push(finding);
          writeFileSync(takeoverFile, JSON.stringify(existingFindings, null, 2));
        }

        log(`  [takeover] 🔥 VULNERABLE: ${sub} → ${cname} (${matchedFP.service}, ${evidence})`);

        let msg = `🔥 <b>SUBDOMAIN TAKEOVER — Weekly Scan</b>\n\n`;
        if (prog) msg += `${priorityTag(prog.max_payout || 0)} | ${escHtml(prog.name)} (${prog.platform} | ${formatPayout(prog.max_payout || 0)})\n`;
        msg += `  ${escHtml(sub)}\n`;
        msg += `  → CNAME: ${escHtml(cname)}\n`;
        msg += `  → Status: ${escHtml(evidence)}\n`;
        msg += `  → Service: ${escHtml(matchedFP.service)}\n`;
        await sendTelegram(msg);
      }
    } catch {}
  });

  log(`  [takeover] Done — checked ${checked}, vulnerable: ${findings.length}`);
  return { checked, vulnerable: findings.length };
}

// ══════════════════════════════════════════════════════════════
// MAIN — run all tasks sequentially
// ══════════════════════════════════════════════════════════════

const ALL_TASKS = [
  { name: 'shodan',        fn: taskShodan,       label: 'Shodan Asset Search' },
  { name: 'favicon',       fn: taskFavicon,       label: 'Favicon Hash Search' },
  { name: 'acquisitions',  fn: taskAcquisitions,  label: 'Acquisitions Lookup' },
  { name: 'asn',           fn: taskASN,           label: 'ASN Enumeration' },
  { name: 'reverse-whois', fn: taskReverseWhois,  label: 'Reverse WHOIS' },
  { name: 'buckets',       fn: taskBuckets,       label: 'Cloud Bucket Enum' },
  { name: 'dns-records',   fn: taskDnsRecords,    label: 'DNS Record Diff' },
  { name: 'domain-expiry', fn: taskDomainExpiry,  label: 'Domain Expiry Check' },
  { name: 'dnssec-walk',   fn: taskDnssecWalk,    label: 'DNSSEC Zone Walk' },
  { name: 'origin-ip',     fn: taskOriginIP,      label: 'Origin IP Discovery' },
  { name: 'takeover',      fn: taskFullTakeover,  label: 'Full Takeover Scan' },
];

async function main() {
  log('');
  log('═══════════════════════════════════════════════════════════');
  log('  WEEKLY DEEP RECON');
  log('═══════════════════════════════════════════════════════════');

  const programs = loadPrograms();
  log(`Loaded ${programs.length} programs`);
  log(`API keys: Shodan=${SH_KEY ? 'yes' : 'no'} ST=${ST_KEY ? 'yes' : 'no'} GitHub=${GH_TOKEN ? 'yes' : 'no'}`);
  log(`Telegram: ${TG_TOKEN && TG_CHAT ? 'configured' : 'NOT configured'}`);
  if (DRY_RUN) log('DRY RUN mode — no Telegram alerts will be sent');
  log('');

  const tasksToRun = SINGLE_TASK
    ? ALL_TASKS.filter(t => t.name === SINGLE_TASK)
    : ALL_TASKS;

  if (SINGLE_TASK && tasksToRun.length === 0) {
    console.error(`Unknown task: ${SINGLE_TASK}`);
    console.error(`Available: ${ALL_TASKS.map(t => t.name).join(', ')}`);
    process.exit(1);
  }

  const weeklyStart = Date.now();
  const results = {};

  for (let i = 0; i < tasksToRun.length; i++) {
    if (shuttingDown) break;
    const task = tasksToRun[i];
    log(`━━━ Task ${i + 1}/${tasksToRun.length}: ${task.label} ━━━`);
    const taskStart = Date.now();

    try {
      const result = await task.fn(programs);
      results[task.name] = { ...result, duration: Date.now() - taskStart, ok: true };
      log(`  Completed in ${formatDuration(Date.now() - taskStart)}`);
    } catch (e) {
      results[task.name] = { error: e.message, duration: Date.now() - taskStart, ok: false };
      warn(`  Task ${task.name} FAILED: ${e.message}`);
    }

    log('');
  }

  // ── weekly summary ──
  const totalDuration = Date.now() - weeklyStart;

  log('═══════════════════════════════════════════════════════════');
  log('  WEEKLY SUMMARY');
  log('═══════════════════════════════════════════════════════════');

  let summaryMsg = `📊 <b>Weekly Deep Recon Summary</b>\n`;
  summaryMsg += `Duration: ${formatDuration(totalDuration)}\n\n`;

  for (const task of tasksToRun) {
    const r = results[task.name];
    if (!r) continue;
    const status = r.ok ? '✅' : '❌';
    const dur = formatDuration(r.duration || 0);
    let detail = '';

    if (r.newFinds !== undefined) detail = `${r.newFinds} new`;
    else if (r.changes !== undefined) detail = `${r.changes} changes`;
    else if (r.expiring !== undefined) detail = `${r.expiring} expiring`;
    else if (r.newSubs !== undefined) detail = `${r.newSubs} new subs`;
    else if (r.error) detail = `error: ${r.error}`;
    else detail = 'done';

    summaryMsg += `${status} ${task.label}: ${detail} (${dur})\n`;
    log(`  ${status} ${task.label}: ${detail} (${dur})`);
  }

  const totalFinds =
    (results.shodan?.newFinds || 0) +
    (results.favicon?.newFinds || 0) +
    (results.acquisitions?.newFinds || 0) +
    (results.asn?.newFinds || 0) +
    (results['reverse-whois']?.newFinds || 0) +
    (results.buckets?.newFinds || 0) +
    (results['dns-records']?.changes || 0) +
    (results['domain-expiry']?.expiring || 0) +
    (results['dnssec-walk']?.newSubs || 0) +
    (results['origin-ip']?.newFinds || 0) +
    (results.takeover?.vulnerable || 0);

  summaryMsg += `\nTotal new discoveries: ${totalFinds}`;
  if (totalFinds === 0) summaryMsg += `\nQuiet week — no new findings.`;

  await sendTelegram(summaryMsg);
  log(`\n  Total new discoveries: ${totalFinds}`);
  log(`  Weekly recon completed in ${formatDuration(totalDuration)}`);
}

main().catch(e => { console.error('[weekly] fatal:', e); process.exit(1); });
