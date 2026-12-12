#!/usr/bin/env node
// continuous-recon.mjs — 24/7 subdomain enumeration loop
// Runs one full cycle per day through all watched domains using 4 passive sources
// in parallel, diffs against baseline, probes new subs, and alerts via Telegram.
//
// Usage:  node recon/continuous-recon.mjs [--cycle-hour 2] [--dry-run] [--resume]
//
// Env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, GITHUB_TOKEN,
//      SECURITYTRAILS_KEY, VIRUSTOTAL_KEY, SHODAN_API_KEY

import { execFile, execFileSync, spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, appendFileSync, mkdirSync, statSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import https from 'node:https';
import http from 'node:http';
import { promisify } from 'node:util';
import { randomBytes } from 'node:crypto';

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
const CYCLE_HOUR = Number(opt('--cycle-hour', 2));
const DRY_RUN = flag('--dry-run');
const RESUME = flag('--resume');

// ── config ──
const BASELINES_DIR = path.join(HERE, 'baselines');
const PROGRAMS_FILE = path.join(HERE, 'programs.json');
const FIRST_RUN_FLAG = path.join(HERE, '.first-run-done');
const PROGRESS_FILE = path.join(HERE, '.recon-progress');
const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const TG_CHAT  = process.env.TELEGRAM_CHAT_ID;
const GH_TOKEN = process.env.GITHUB_TOKEN;
const ST_KEY   = process.env.SECURITYTRAILS_KEY;
const VT_KEY   = process.env.VIRUSTOTAL_KEY;
const SH_KEY   = process.env.SHODAN_API_KEY;
const CHAOS_KEY = process.env.CHAOS_KEY;
const CONCURRENCY = Number(process.env.RECON_CONCURRENCY || 3);

mkdirSync(BASELINES_DIR, { recursive: true });
const LOGS_DIR = path.join(HERE, 'logs');
mkdirSync(LOGS_DIR, { recursive: true });

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);
const logDate = () => new Date().toISOString().slice(0, 10);
function writeLog(line) {
  try { appendFileSync(path.join(LOGS_DIR, `recon-${logDate()}.log`), line + '\n'); } catch {}
}
const log = (...args) => { const msg = `[${ts()}] ${args.join(' ')}`; console.log(msg); writeLog(msg); };
const warn = (...args) => { const msg = `[${ts()}] WARN: ${args.join(' ')}`; console.warn(msg); writeLog(msg); };

let shuttingDown = false;
process.on('SIGTERM', () => { shuttingDown = true; log('SIGTERM — finishing current domain then stopping'); });
process.on('SIGINT',  () => { shuttingDown = true; log('SIGINT — finishing current domain then stopping'); });
process.on('uncaughtException', (err) => { warn('Uncaught exception:', err.message); });
process.on('unhandledRejection', (reason) => { warn('Unhandled rejection:', reason?.message || String(reason)); });

// ── memory-safe helpers ──
function buildDomainIndex(programs) {
  const map = new Map();
  for (const p of programs) {
    for (const d of (p.domains || [])) {
      const clean = d.replace(/^\*\./, '');
      map.set(clean, p);
    }
  }
  return map;
}

function matchSubToProgram(sub, domainIndex) {
  const parts = sub.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const candidate = parts.slice(i).join('.');
    if (domainIndex.has(candidate)) return domainIndex.get(candidate);
  }
  return null;
}

function countJsonFileEntries(filePath) {
  try {
    const out = execFileSync('grep', ['-c', '},{', filePath], { encoding: 'utf8', timeout: 10000 });
    return (parseInt(out.trim()) || 0) + 1;
  } catch {
    if (existsSync(filePath) && statSync(filePath).size > 4) return 1;
    return 0;
  }
}

function countTotalBaseline() {
  if (!existsSync(BASELINES_DIR)) return 0;
  let total = 0;
  try {
    const files = readdirSync(BASELINES_DIR).filter(f => f.endsWith('.txt') && !f.startsWith('_'));
    for (const f of files) {
      try {
        const out = execFileSync('wc', ['-l', path.join(BASELINES_DIR, f)], { encoding: 'utf8', timeout: 5000 });
        total += parseInt(out.trim()) || 0;
      } catch {}
    }
  } catch {}
  return total;
}

// ── tool availability checks ──
const toolCache = {};
function hasTool(name) {
  if (toolCache[name] !== undefined) return toolCache[name];
  try {
    execFile.call(null, 'which', [name], { encoding: 'utf8', timeout: 5000 });
    toolCache[name] = true;
  } catch {
    try {
      execFile.call(null, 'command', ['-v', name], { encoding: 'utf8', timeout: 5000 });
      toolCache[name] = true;
    } catch { toolCache[name] = false; }
  }
  return toolCache[name];
}

async function checkTool(name) {
  if (toolCache[name] !== undefined) return toolCache[name];
  try {
    await execFileP('which', [name], { timeout: 5000 });
    toolCache[name] = true;
  } catch {
    toolCache[name] = false;
  }
  return toolCache[name];
}

// httpx hangs forever when stdin is an open pipe: ProjectDiscovery tools treat a
// non-TTY stdin as piped input and block waiting for an EOF that never arrives.
// Node's execFile always hands the child an stdin pipe and never closes it, so
// every httpx probe blocked until its timeout killed it, emitting nothing — which
// is why the probe stage reported "N total, 0 responded" on every batch. spawn with
// stdin 'ignore' is the fix. Verified: execFile hangs 20s/0 results, spawn with
// stdin ignored returns in 0.8s. dnsx and subfinder are unaffected (both tested),
// so they still go through execFileP.
// Mirrors execFileP's contract: resolves {stdout}, or rejects with err.stdout set
// so existing partial-recovery callers keep working.
function runHttpx(args, { timeout = 300000, maxBuffer = 50 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    let overflowed = false;
    let child;

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) { err.stdout = stdout; err.stderr = stderr; reject(err); }
      else resolve({ stdout, stderr });
    };

    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      const e = new Error(`httpx timed out after ${timeout}ms`);
      e.killed = true;
      e.signal = 'SIGKILL';
      finish(e);
    }, timeout);

    try {
      child = spawn('httpx', args, { stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) { finish(e); return; }

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => {
      if (overflowed) return;
      stdout += d;
      if (stdout.length > maxBuffer) { overflowed = true; try { child.kill('SIGKILL'); } catch {} }
    });
    child.stderr.on('data', (d) => { if (stderr.length < 65536) stderr += d; });
    child.on('error', (e) => finish(e));
    child.on('close', (code) => {
      if (code === 0 || stdout.length > 0 || overflowed) finish(null);
      else finish(new Error(`httpx exited ${code}: ${stderr.trim().slice(0, 200)}`));
    });
  });
}

// ── load programs ──
function loadPrograms() {
  if (!existsSync(PROGRAMS_FILE)) {
    console.error(`[recon] FATAL: ${PROGRAMS_FILE} not found`);
    process.exit(1);
  }
  const data = JSON.parse(readFileSync(PROGRAMS_FILE, 'utf8'));
  return data.programs || [];
}

// valid domain: only letters, digits, hyphens, dots — no spaces/underscores/descriptions
const VALID_DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;

// scope matching: check if a subdomain matches a scope pattern
function matchesPattern(sub, pattern) {
  const p = pattern.replace(/^\*\./, '');
  if (pattern.startsWith('*.')) return sub === p || sub.endsWith('.' + p);
  return sub === p;
}

// build scope filter for a program — returns a function that checks if a subdomain is in scope
function buildScopeFilter(program) {
  const scopeIn = (program.scope_in || []).filter(s => s.includes('.'));
  const scopeOut = (program.scope_out || []).filter(s => s.includes('.'));
  if (scopeIn.length === 0) return () => true;
  return (sub) => {
    const s = sub.toLowerCase();
    for (const pattern of scopeOut) {
      if (matchesPattern(s, pattern)) return false;
    }
    for (const pattern of scopeIn) {
      if (matchesPattern(s, pattern)) return true;
    }
    return false;
  };
}

// flatten programs into domain list with program info attached
function buildDomainList(programs) {
  const domains = [];
  for (const p of programs) {
    const scopeFilter = buildScopeFilter(p);
    for (const d of (p.domains || [])) {
      const clean = d.replace(/^\*\./, '').trim();
      if (!VALID_DOMAIN_RE.test(clean)) continue;
      domains.push({
        domain: clean,
        program: p.name,
        platform: p.platform,
        payout: p.max_payout || 0,
        url: p.url || '',
        scopeFilter,
      });
    }
  }
  return domains;
}

// ── priority tag based on payout ──
function priorityTag(payout) {
  if (payout >= 50000) return '🔴 HIGH';
  if (payout >= 10000) return '🟠 MEDIUM';
  if (payout >= 5000)  return '🟡 LOW';
  return '🟢 ENTRY';
}

function formatPayout(n) {
  return '$' + n.toLocaleString('en-US');
}

// ── baseline management (shared atomic writer — see baseline.mjs) ──
import { loadBaseline as _loadBaseline, mergeBaseline } from '../lib/baseline.mjs';
import { feedLive } from '../monitor/monitor-feed.mjs';   // item 41: monitor → hunt queue
const loadBaseline = (domain) => _loadBaseline(BASELINES_DIR, domain);

// ── Telegram alerting ──
// Telegram rejects any message over 4096 characters with HTTP 400, and the daily
// summary blew past that — Oct 22 logged five "message is too long" rejections, so
// those alerts were simply lost. sendTelegram() now splits on line boundaries, so
// every call site gets this for free without changing any of them.
const TG_LIMIT = 3900;
const TG_MAX_MESSAGES = Number(process.env.TG_MAX_MESSAGES || 15);

function sendTelegram(text) {
  const s = String(text == null ? '' : text);
  if (s.length <= TG_LIMIT) return sendTelegramOne(s);

  const chunks = [];
  let cur = [];
  let len = 0;
  for (const raw of s.split('\n')) {
    // a single line longer than the limit cannot be split safely without risking a
    // half-written HTML tag, so trim it and drop any dangling tag fragment
    const line = raw.length > TG_LIMIT - 32
      ? raw.slice(0, TG_LIMIT - 32).replace(/<[^>]*$/, '') + '…'
      : raw;
    if (len + line.length + 1 > TG_LIMIT && cur.length) { chunks.push(cur.join('\n')); cur = []; len = 0; }
    cur.push(line);
    len += line.length + 1;
  }
  if (cur.length) chunks.push(cur.join('\n'));

  const shown = chunks.slice(0, TG_MAX_MESSAGES);
  const omitted = chunks.length - shown.length;

  return (async () => {
    for (let i = 0; i < shown.length; i++) {
      const tag = shown.length > 1 ? `  (${i + 1}/${shown.length})\n` : '';
      let part = tag + shown[i];
      if (i === shown.length - 1 && omitted > 0) {
        part += `\n…${omitted} more section(s) omitted — full detail in reports/`;
      }
      await sendTelegramOne(part);
      if (i < shown.length - 1) await new Promise(r => setTimeout(r, 1200));
    }
  })();
}

function sendTelegramOne(text) {
  if (!TG_TOKEN || !TG_CHAT || DRY_RUN) {
    if (DRY_RUN) log('[dry-run] Would send Telegram:', text.slice(0, 100) + '...');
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

// ── HTTPS GET helper ──
const MAX_RESPONSE_BODY = 15_000_000; // 15MB — prevents OOM from giant crt.sh responses (tumblr.com etc.)
function httpsGet(url, headers = {}, timeout = 15000) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const req = https.request({
      hostname: u.hostname,
      path: u.pathname + u.search,
      method: 'GET',
      headers,
      timeout,
    }, (res) => {
      let body = '';
      let truncated = false;
      res.on('data', c => {
        if (truncated) return;
        body += c;
        if (body.length > MAX_RESPONSE_BODY) {
          truncated = true;
          res.destroy();
        }
      });
      res.on('end', () => resolve({ status: res.statusCode, body, truncated }));
      res.on('error', () => resolve({ status: res.statusCode || 0, body, truncated }));
      res.on('close', () => { if (truncated) resolve({ status: res.statusCode, body, truncated }); });
    });
    req.on('error', () => resolve({ status: 0, body: '', truncated: false }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: '', truncated: false }); });
    req.end();
  });
}

// ══════════════════════════════════════════════════════════════
// ENUMERATION SOURCES — all return Set of subdomains
// ══════════════════════════════════════════════════════════════

async function srcSubfinder(domain) {
  if (!(await checkTool('subfinder'))) return { subs: new Set(), source: 'subfinder', ok: false };
  try {
    const { stdout } = await execFileP('subfinder', [
      '-d', domain, '-silent', '-all', '-recursive',
    ], { encoding: 'utf8', timeout: 600000 });
    const subs = new Set(stdout.split(/\r?\n/).map(l => l.trim().toLowerCase()).filter(Boolean));
    return { subs, source: 'subfinder', ok: true };
  } catch {
    return { subs: new Set(), source: 'subfinder', ok: false };
  }
}

async function srcCrtsh(domain) {
  try {
    const { status, body, truncated } = await httpsGet(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {}, 30000);
    if (status !== 200) return { subs: new Set(), source: 'crt.sh', ok: false };
    if (truncated) warn(`crt.sh response truncated for ${domain} (>${(MAX_RESPONSE_BODY/1e6).toFixed(0)}MB) — using regex extraction`);
    const subs = new Set();
    if (body.length > 5_000_000 || truncated) {
      // Large/truncated response: extract names via regex to avoid OOM from JSON.parse
      const re = /"name_value"\s*:\s*"([^"]+)"/g;
      let m;
      while ((m = re.exec(body)) !== null) {
        for (const name of m[1].split(/\\n/)) {
          const clean = name.trim().toLowerCase().replace(/^\*\./, '');
          if (clean && clean.endsWith(domain)) subs.add(clean);
        }
      }
    } else {
      const entries = JSON.parse(body);
      for (const e of entries) {
        if (!e.name_value) continue;
        for (const name of e.name_value.split(/\n/)) {
          const clean = name.trim().toLowerCase().replace(/^\*\./, '');
          if (clean && clean.endsWith(domain)) subs.add(clean);
        }
      }
    }
    return { subs, source: 'crt.sh', ok: true };
  } catch {
    return { subs: new Set(), source: 'crt.sh', ok: false };
  }
}

async function srcGithubSubs(domain) {
  if (!GH_TOKEN || !(await checkTool('github-subdomains'))) return { subs: new Set(), source: 'github-subs', ok: false };
  try {
    const { stdout } = await execFileP('github-subdomains', ['-d', domain, '-t', GH_TOKEN, '-e', '-o', '/dev/stdout'], { encoding: 'utf8', timeout: 60000 });
    const subs = new Set(stdout.split(/\r?\n/).map(l => l.trim().toLowerCase()).filter(Boolean));
    return { subs, source: 'github-subs', ok: true };
  } catch {
    return { subs: new Set(), source: 'github-subs', ok: false };
  }
}

async function srcChaos(domain) {
  if (!CHAOS_KEY) return { subs: new Set(), source: 'chaos', ok: false };
  try {
    const { status, body } = await httpsGet(
      `https://dns.projectdiscovery.io/dns/${encodeURIComponent(domain)}/subdomains`,
      { Authorization: CHAOS_KEY },
      15000
    );
    if (status !== 200) return { subs: new Set(), source: 'chaos', ok: false };
    const data = JSON.parse(body);
    const subs = new Set();
    for (const sub of (data.subdomains || [])) {
      subs.add(`${sub}.${domain}`.toLowerCase());
    }
    return { subs, source: 'chaos', ok: true };
  } catch {
    return { subs: new Set(), source: 'chaos', ok: false };
  }
}

async function srcPassiveDns(domain, quotas) {
  const subs = new Set();
  const sources = [];

  // SecurityTrails
  if (ST_KEY && quotas.securitytrails > 0) {
    try {
      const { status, body } = await httpsGet(
        `https://api.securitytrails.com/v1/domain/${encodeURIComponent(domain)}/subdomains?children_only=false`,
        { APIKEY: ST_KEY },
        15000
      );
      if (status === 200) {
        const data = JSON.parse(body);
        for (const sub of (data.subdomains || [])) {
          subs.add(`${sub}.${domain}`.toLowerCase());
        }
        quotas.securitytrails--;
        sources.push('st');
      } else if (status === 429) {
        warn(`SecurityTrails rate limited for ${domain}`);
        quotas.securitytrails = 0;
      }
    } catch { /* skip */ }
  }

  // VirusTotal
  if (VT_KEY && quotas.virustotal > 0) {
    try {
      const { status, body } = await httpsGet(
        `https://www.virustotal.com/vtapi/v2/domain/report?apikey=${VT_KEY}&domain=${encodeURIComponent(domain)}`,
        {},
        15000
      );
      if (status === 200) {
        const data = JSON.parse(body);
        for (const sub of (data.subdomains || [])) {
          subs.add(sub.toLowerCase());
        }
        quotas.virustotal--;
        sources.push('vt');
      } else if (status === 429 || status === 204) {
        quotas.virustotal = 0;
      }
    } catch { /* skip */ }
    if (quotas.virustotal > 0) await sleep(250);
  }

  // Shodan
  if (SH_KEY && quotas.shodan > 0) {
    try {
      const { status, body } = await httpsGet(
        `https://api.shodan.io/dns/domain/${encodeURIComponent(domain)}?key=${SH_KEY}`,
        {},
        15000
      );
      if (status === 200) {
        const data = JSON.parse(body);
        for (const sub of (data.subdomains || [])) {
          subs.add(`${sub}.${domain}`.toLowerCase());
        }
        quotas.shodan--;
        sources.push('shodan');
      } else if (status === 429 || status === 401) {
        quotas.shodan = 0;
      }
    } catch { /* skip */ }
  }

  return { subs, source: sources.length ? `passive(${sources.join(',')})` : 'passive(none)', ok: sources.length > 0 };
}

// ══════════════════════════════════════════════════════════════
// WILDCARD CATCH-ALL DETECTION
// ══════════════════════════════════════════════════════════════

const SSO_HOSTS = /accounts\.google\.com|login\.microsoftonline\.com|.*\.okta\.com|.*\.auth0\.com|.*\.onelogin\.com|.*\.duosecurity\.com|sso\./i;

async function detectWildcard(domain) {
  const rand1 = randomBytes(8).toString('hex');
  const rand2 = randomBytes(8).toString('hex');
  const probes = [`${rand1}.${domain}`, `${rand2}.${domain}`];

  const tmpWc = path.join(HERE, '.recon-wildcard-probe.txt');
  writeFileSync(tmpWc, probes.join('\n') + '\n');

  // dns resolve first
  if (await checkTool('dnsx')) {
    try {
      const { stdout } = await execFileP('dnsx', [
        '-l', tmpWc, '-silent', '-retry', '1',
        '-r', '8.8.8.8,1.1.1.1', '-t', '50', '-a', '-resp', '-no-color',
      ], { encoding: 'utf8', timeout: 30000 });
      const lines = stdout.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      if (lines.length === 0) return null; // no wildcard DNS
      const privateRe = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0)\b/;
      const publicHosts = [];
      for (const line of lines) {
        const ips = line.match(/\[([^\]]+)\]/g);
        if (ips && ips.some(ip => privateRe.test(ip))) continue;
        const host = line.split(/\s/)[0];
        if (host) publicHosts.push(host);
      }
      if (publicHosts.length === 0) return null;
      writeFileSync(tmpWc, publicHosts.join('\n') + '\n');
    } catch { return null; }
  }

  // httpx probe the random subs
  if (await checkTool('httpx')) {
    try {
      const { stdout } = await runHttpx([
        '-l', tmpWc, '-silent', '-t', '10', '-timeout', '8',
        '-status-code', '-title', '-tech-detect', '-follow-redirects', '-no-color', '-json',
      ], { timeout: 30000 });
      const results = stdout.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      if (results.length === 0) return null;

      const fingerprints = results.map(line => {
        try {
          const j = JSON.parse(line);
          return { finalHost: j.host || '', title: j.title || '', tech: (j.tech || []).join(',') };
        } catch { return { finalHost: '', title: '', tech: '' }; }
      });

      // both random probes should match for confidence
      if (fingerprints.length >= 2 && fingerprints[0].title !== fingerprints[1].title) return null;

      const fp = fingerprints[0];
      log(`  [wildcard] ${domain} is catch-all → fingerprint: "${fp.title}" @ ${fp.finalHost}`);
      return fp;
    } catch { return null; }
  }

  return null;
}

// ══════════════════════════════════════════════════════════════
// DEAD DEPLOYMENT DETECTION (per-host path-sameness check)
// ══════════════════════════════════════════════════════════════

async function detectDeadHosts(hosts) {
  if (hosts.length === 0 || !(await checkTool('httpx'))) return new Set();

  const rand = randomBytes(6).toString('hex');
  const probeUrls = [];
  for (const h of hosts) {
    probeUrls.push(`https://${h}/`);
    probeUrls.push(`https://${h}/robots.txt`);
    probeUrls.push(`https://${h}/${rand}-nonexistent`);
  }

  const tmpDead = path.join(HERE, '.recon-dead-probe.txt');
  writeFileSync(tmpDead, probeUrls.join('\n') + '\n');

  try {
    const { stdout } = await runHttpx([
      '-l', tmpDead, '-silent', '-t', '50', '-timeout', '8',
      '-status-code', '-content-length', '-no-color',
    ], { timeout: 60000 });

    const lines = stdout.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const hostSizes = new Map();
    for (const line of lines) {
      const url = line.split(/\s+/)[0] || '';
      let host = '';
      try { host = new URL(url).hostname; } catch { continue; }
      const clMatch = line.match(/\[(\d+)\]/);
      if (!clMatch) continue;
      const cl = parseInt(clMatch[1]);
      if (!hostSizes.has(host)) hostSizes.set(host, []);
      hostSizes.get(host).push(cl);
    }

    const dead = new Set();
    for (const [host, sizes] of hostSizes) {
      if (sizes.length >= 2 && sizes.every(s => s === sizes[0]) && sizes[0] < 2000) {
        dead.add(host);
      }
    }
    return dead;
  } catch { return new Set(); }
}

// ══════════════════════════════════════════════════════════════
// PROBE — resolve + httpx on new subs
// ══════════════════════════════════════════════════════════════

async function probeNewSubs(newSubs) {
  if (newSubs.length === 0) return [];

  const tmpIn = path.join(HERE, '.recon-probe-in.txt');
  writeFileSync(tmpIn, newSubs.join('\n') + '\n');

  let resolved = newSubs;

  // dnsx resolve — filter out private/internal IPs (not reachable for hunting)
  if (await checkTool('dnsx')) {
    try {
      const { stdout } = await execFileP('dnsx', [
        '-l', tmpIn, '-silent', '-retry', '2',
        '-r', '8.8.8.8,1.1.1.1,9.9.9.9', '-t', '200',
        '-a', '-resp', '-no-color',
      ], { encoding: 'utf8', timeout: 120000 });
      const lines = stdout.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      const privateRe = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0)\b/;
      let privateCount = 0;
      resolved = [];
      for (const line of lines) {
        const ips = line.match(/\[([^\]]+)\]/g);
        if (ips && ips.some(ip => privateRe.test(ip))) { privateCount++; continue; }
        const host = line.split(/\s/)[0];
        if (host) resolved.push(host);
      }
      if (privateCount > 0) log(`  [dns] Filtered ${privateCount} subs resolving to private IPs`);
    } catch { /* use unresolved list */ }
  }

  if (resolved.length === 0) return [];

  // httpx probe — increased timeout, removed -follow-redirects (caused massive responses),
  // captures partial stdout on timeout instead of silently discarding all results
  if (await checkTool('httpx')) {
    const tmpResolved = path.join(HERE, '.recon-resolved.txt');
    writeFileSync(tmpResolved, resolved.join('\n') + '\n');
    const timeoutMs = Math.max(300000, resolved.length * 1500);
    const parseLines = (raw) => (raw || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean).map(line => {
      try {
        const j = JSON.parse(line);
        const codes = j.chain_status_codes || [j.status_code || 0];
        return {
          url: j.url || j.input || '',
          code: codes.join(','),
          title: j.title || '',
          tech: (j.tech || []).join(','),
          server: j.webserver || '',
          contentLength: j.content_length || 0,
          finalUrl: j.final_url || '',
        };
      } catch { return null; }
    }).filter(Boolean);

    try {
      const { stdout } = await runHttpx([
        '-l', tmpResolved, '-silent', '-t', '50', '-timeout', '10',
        '-status-code', '-title', '-tech-detect', '-web-server',
        '-content-length', '-no-color', '-json',
      ], { timeout: timeoutMs, maxBuffer: 50 * 1024 * 1024 });
      return parseLines(stdout);
    } catch (err) {
      const partial = parseLines(err.stdout);
      if (partial.length > 0) {
        log(`  [probe] httpx timed out after ${(timeoutMs/1000).toFixed(0)}s but recovered ${partial.length}/${resolved.length} results`);
        const seen = new Set(partial.map(p => { try { return new URL(p.url).hostname; } catch { return p.url; } }));
        const missing = resolved.filter(s => !seen.has(s));
        return [...partial, ...missing.map(s => ({ url: s.startsWith('http') ? s : `https://${s}`, code: '???' }))];
      }
      log(`  [probe] httpx failed: ${(err.message || 'unknown').slice(0, 120)}`);
    }
  }

  return resolved.map(s => ({ url: s.startsWith('http') ? s : `https://${s}`, code: '???' }));
}

// ══════════════════════════════════════════════════════════════
// MAIN CYCLE
// ══════════════════════════════════════════════════════════════

async function runCycle(programs) {
  const allDomains = buildDomainList(programs);
  const isFirstRun = !existsSync(FIRST_RUN_FLAG);
  const cycleStart = Date.now();

  if (!_cachedIP) _cachedIP = await getPublicIP();

  let startIdx = 0;
  if (existsSync(PROGRESS_FILE)) {
    try {
      const raw = readFileSync(PROGRESS_FILE, 'utf8').trim();
      const saved = Number(raw.split(':')[0]) || 0;
      if (saved > 0 && saved < allDomains.length) {
        const ageH = (Date.now() - statSync(PROGRESS_FILE).mtimeMs) / 3600000;
        if (ageH > 18) {
          startIdx = 0;
          log(`Ignoring stale resume pointer (#${saved}, ${ageH.toFixed(1)}h old) — starting a full cycle`);
        } else {
          startIdx = saved;
          log(`Resuming from domain #${startIdx} (${((startIdx / allDomains.length) * 100).toFixed(1)}% already done)`);
        }
      }
    } catch { startIdx = 0; }
  }
  const resumeStart = startIdx;
  writeFileSync(PROGRESS_FILE, `${startIdx}:${resumeStart}`);

  log(`Starting cycle — ${allDomains.length} domains across ${programs.length} programs`);
  if (isFirstRun) log('FIRST RUN — building baselines only, no alerts');
  if (!isFirstRun) {
    await sendTelegram(`🚀 <b>Daily Recon Started</b>\n\n🏢 ${programs.length} programs, 🌐 ${allDomains.length} domains\n⏱ ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC`);
  }

  // API quotas for the cycle
  const quotas = {
    securitytrails: ST_KEY ? 50 : 0,
    virustotal: VT_KEY ? 500 : 0,
    shodan: SH_KEY ? 1000 : 0,
  };

  let totalNewSubs = 0;
  let totalLiveHosts = 0;
  let totalDiscoveredSubs = 0;
  const topFinds = [];
  const cycleNewSubs = [];

  // process one domain: enumerate, diff, probe, alert — returns result object
  async function processDomain(entry) {
    const { domain, program, platform, payout, scopeFilter } = entry;
    const domStart = Date.now();

    const results = await Promise.all([
      srcSubfinder(domain),
      srcCrtsh(domain),
      srcGithubSubs(domain),
      srcChaos(domain),
      srcPassiveDns(domain, quotas),
    ]);

    const allSubs = new Set();
    const activeSources = [];
    for (const r of results) {
      for (const s of r.subs) allSubs.add(s);
      if (r.ok) activeSources.push(r.source);
    }

    const baseline = loadBaseline(domain);
    let newSubs = [...allSubs].filter(s => !baseline.has(s));

    // filter to in-scope only
    if (scopeFilter) {
      const before = newSubs.length;
      newSubs = newSubs.filter(scopeFilter);
      if (before !== newSubs.length) log(`  [scope] ${domain}: filtered ${before - newSubs.length} out-of-scope subs (${before} → ${newSubs.length})`);
    }

    mergeBaseline(BASELINES_DIR, domain, allSubs);   // atomic union — concurrent certstream/weekly writes are preserved

    const elapsed = ((Date.now() - domStart) / 1000).toFixed(1);

    return { domain, program, platform, payout, allSubs, activeSources, newSubs, elapsed };
  }

  log(`Concurrency: ${CONCURRENCY} domains in parallel`);

  for (let i = startIdx; i < allDomains.length; i += CONCURRENCY) {
    if (shuttingDown) {
      log(`Shutdown requested — saving progress at domain #${i}`);
      writeFileSync(PROGRESS_FILE, `${i}:${resumeStart}`);
      break;
    }

    const batchEnd = Math.min(i + CONCURRENCY, allDomains.length);
    const batch = allDomains.slice(i, batchEnd);

    const batchResults = await Promise.all(batch.map(entry => processDomain(entry)));

    for (let b = 0; b < batchResults.length; b++) {
      const { domain, program, platform, payout, allSubs, activeSources, newSubs, elapsed } = batchResults[b];
      const idx = i + b;

      if (newSubs.length === 0) {
        if ((idx + 1) % 50 === 0 || idx === allDomains.length - 1) {
          log(`Progress: ${idx + 1}/${allDomains.length} (${((idx + 1) / allDomains.length * 100).toFixed(1)}%) — ${totalDiscoveredSubs} new subs so far`);
        }
        continue;
      }

      log(`${domain} — ${activeSources.join('+')} — ${allSubs.size} total, ${newSubs.length} NEW (${elapsed}s)`);
      totalDiscoveredSubs += newSubs.length;

      if (!isFirstRun) {
        // detect wildcard catch-all before probing
        const wcFingerprint = await detectWildcard(domain);

        const rawProbeResults = await probeNewSubs(newSubs);
        const unprobed = rawProbeResults.filter(r => r.code === '???').length;
        const rawLiveResults = rawProbeResults.filter(r => r.code !== '???');
        if (unprobed > 0) log(`  [probe] ${rawProbeResults.length} total, ${rawLiveResults.length} responded, ${unprobed} unreachable`);

        // filter out 403/404/429 (CDN catch-alls, WAF blocks, rate-limited — not huntable)
        const liveResults = rawLiveResults.filter(r => {
          const codes = String(r.code).split(',').map(c => parseInt(c.trim()));
          const finalCode = codes[codes.length - 1];
          return finalCode !== 403 && finalCode !== 404 && finalCode !== 429;
        });

        // filter out root domains (sub === domain is not a new subdomain)
        const noRoots = liveResults.filter(r => {
          try {
            const host = new URL(r.url).hostname;
            const domParts = domain.split('.');
            const hostParts = host.split('.');
            return hostParts.length > domParts.length;
          } catch { return false; }
        });

        // filter wildcard catch-all subs (keep unique apps + SSO-protected)
        let huntable = noRoots;
        let wcFiltered = 0;
        if (wcFingerprint) {
          // if the wildcard itself lands on SSO, we can't distinguish legit from catch-all — keep all
          const wcIsSso = SSO_HOSTS.test(wcFingerprint.finalHost) ||
            /sign.in|log.in|accounts\.|sso\.|auth\.|okta|saml|adfs/i.test(wcFingerprint.title);
          if (wcIsSso) {
            log(`  [wildcard] ${domain} catch-all lands on SSO — keeping all subs (can't distinguish)`);
          } else {
            // extract brand keyword from wildcard title for fuzzy matching
            const wcBrand = wcFingerprint.title.split(/[\s|—–\-:]+/).filter(w => w.length > 3 && !/^(the|and|for|with|from)$/i.test(w))[0] || '';
            huntable = noRoots.filter(r => {
              // exact title match → catch-all → filter
              if (r.title === wcFingerprint.title) { wcFiltered++; return false; }
              // error/rate-limit variant of same brand → still catch-all → filter
              if (wcBrand && r.title && /too many|rate.limit|error|forbidden|not found|unavailable|maintenance/i.test(r.title) && r.title.toLowerCase().includes(wcBrand.toLowerCase())) { wcFiltered++; return false; }
              // sub has SSO/login title → login-protected app → keep
              if (/sign.in|log.in|accounts\.|sso\.|auth\.|okta|saml|adfs/i.test(r.title)) return true;
              // no title from either side → can't compare → keep to be safe
              if (!r.title && !wcFingerprint.title) return true;
              // different title → unique content → keep
              return true;
            });
            if (wcFiltered > 0) log(`  [wildcard] Filtered ${wcFiltered} catch-all subs for ${domain}`);
          }
        }

        // secondary wildcard check: if >80% of results share same tech fingerprint, filter duplicates
        if (huntable.length > 10 && !wcFingerprint) {
          const techCounts = {};
          for (const r of huntable) { const t = r.tech || ''; techCounts[t] = (techCounts[t] || 0) + 1; }
          const topTech = Object.entries(techCounts).sort((a,b) => b[1] - a[1])[0];
          if (topTech && topTech[1] / huntable.length > 0.8 && topTech[0]) {
            const commonTech = topTech[0];
            const titleCounts = {};
            for (const r of huntable) { const t = r.title || ''; titleCounts[t] = (titleCounts[t] || 0) + 1; }
            const topTitle = Object.entries(titleCounts).sort((a,b) => b[1] - a[1])[0];
            if (topTitle && topTitle[1] / huntable.length > 0.7) {
              const before = huntable.length;
              const commonTitle = topTitle[0];
              huntable = huntable.filter(r => r.title !== commonTitle || r.tech !== commonTech);
              const techWcFiltered = before - huntable.length;
              if (techWcFiltered > 0) log(`  [wildcard-tech] Filtered ${techWcFiltered} subs with identical tech+title fingerprint for ${domain}`);
              wcFiltered += techWcFiltered;
            }
          }
        }

        // filter dead deployments (every path returns identical small response)
        let deadFiltered = 0;
        if (huntable.length > 0) {
          const uniqueHosts = [...new Set(huntable.map(r => { try { return new URL(r.url).hostname; } catch { return ''; } }).filter(Boolean))];
          const deadHosts = await detectDeadHosts(uniqueHosts);
          if (deadHosts.size > 0) {
            const before = huntable.length;
            huntable = huntable.filter(r => { try { return !deadHosts.has(new URL(r.url).hostname); } catch { return true; } });
            deadFiltered = before - huntable.length;
            if (deadFiltered > 0) log(`  [dead] Filtered ${deadFiltered} subs on ${deadHosts.size} dead deployments for ${domain}`);
          }
        }

        totalLiveHosts += huntable.length;
        const removed403 = rawLiveResults.length - liveResults.length;
        const removedRoots = liveResults.length - noRoots.length;
        if (rawLiveResults.length !== huntable.length) {
          log(`  [filter] ${rawLiveResults.length} httpx → ${huntable.length} huntable (removed ${removed403} 403/404, ${removedRoots} root domains, ${wcFiltered} wildcard, ${deadFiltered} dead)`);
        }

        // only count huntable subs
        const liveSubs = huntable.map(r => { try { return new URL(r.url).hostname; } catch { return ''; } }).filter(Boolean);
        totalNewSubs += liveSubs.length;
        for (const s of liveSubs) cycleNewSubs.push(s);

        for (const r of huntable) {
          topFinds.push({ url: r.url, code: r.code, title: r.title, tech: r.tech, server: r.server, program, payout });
        }

        if (huntable.length > 0) {
          try { feedLive(HERE, huntable.map(r => ({ url: r.url, program, platform, payout, source: 'continuous-recon', code: r.code, title: r.title, tech: r.tech }))); } catch (e) { log(`hunt-feed append failed: ${e.message}`); }

          // generate per-domain findings page (only huntable subs)
          generateDomainFindings(domain, program, platform, payout, huntable, newSubs);
        }
      }
    }

    // progress log for batch
    const batchIdx = Math.min(i + batch.length, allDomains.length);
    if (batchIdx % 50 < CONCURRENCY || batchIdx === allDomains.length) {
      log(`Progress: ${batchIdx}/${allDomains.length} (${(batchIdx / allDomains.length * 100).toFixed(1)}%) — ${totalDiscoveredSubs} new subs, ${totalLiveHosts} live`);
    }

    writeFileSync(PROGRESS_FILE, `${batchIdx}:${resumeStart}`);
    await sleep(1000);
  }

  // mark first run done
  if (isFirstRun && !shuttingDown) {
    writeFileSync(FIRST_RUN_FLAG, new Date().toISOString());
    log('First run complete — baselines built. Alerts will fire from next cycle.');
  }

  // cycle summary
  const duration = Date.now() - cycleStart;
  const durStr = formatDuration(duration);

  log(`Cycle complete — ${allDomains.length} domains in ${durStr} — ${totalDiscoveredSubs} new subs, ${totalLiveHosts} live`);

  // clean up progress file
  if (!shuttingDown && existsSync(PROGRESS_FILE)) {
    try { writeFileSync(PROGRESS_FILE, '0'); } catch {}
  }

  // ── SAVE DAILY RESULTS + MD REPORT FIRST (critical output) ──
  let top100 = null;
  if (!isFirstRun && !shuttingDown) {
    try {
      saveDailyResults({ date: logDate(), cycleNewSubs, topFinds, programs, totalDiscoveredSubs });
      top100 = generateTop100(topFinds, programs);
      generateMdReport(logDate(), programs);
      const mdIP = await getPublicIP();
      const mdUrl = mdIP ? `http://${mdIP}:3000/reports/${logDate()}.md` : '';
      const top100Count = top100 ? top100.length : 0;
      const topScore = top100 && top100[0] ? top100[0].score : 0;
      const mdMsg = `📋 <b>Daily Recon Report — ${logDate()}</b>\n\n`
        + `🆕 <b>${totalDiscoveredSubs.toLocaleString()}</b> new subdomains discovered\n`
        + `🌐 <b>${cycleNewSubs.length.toLocaleString()}</b> live hosts (httpx verified)\n`
        + `🎯 <b>${top100Count}</b> top hunt targets (score ${topScore}+)\n`
        + `🏢 <b>${programs.length}</b> programs monitored\n`
        + (mdUrl ? `\n📄 <a href="${mdUrl}">View Full MD Report</a>` : '');
      await sendTelegram(mdMsg);
    } catch (e) { warn('Daily results/MD save failed:', e.message); }
  }

  // ── daily task: subdomain takeover check ──
  let takeoverResult = { checked: 0, vulnerable: 0, findings: [] };
  if (!isFirstRun && !shuttingDown && cycleNewSubs.length > 0) {
    try {
      takeoverResult = await runTakeoverCheck(cycleNewSubs, programs);
    } catch (e) { warn('Takeover check failed:', e.message); }
  }

  // ── daily task: GitHub code leak search ──
  let githubLeakResult = { searched: 0, newLeaks: 0 };
  if (!isFirstRun && !shuttingDown) {
    try {
      githubLeakResult = await runGithubLeakSearch(programs);
    } catch (e) { warn('GitHub leak search failed:', e.message); }
  }

  // ── daily task: CSP header mining ──
  let cspResult = { scanned: 0, newDomains: 0 };
  if (!isFirstRun && !shuttingDown) {
    try {
      cspResult = await runCspMining(programs);
    } catch (e) { warn('CSP mining failed:', e.message); }
  }

  // ── daily task: paste monitoring ──
  let pasteResult = { searched: 0, newPastes: 0 };
  if (!isFirstRun && !shuttingDown) {
    try {
      pasteResult = await runPasteMonitoring(programs);
    } catch (e) { warn('Paste monitoring failed:', e.message); }
  }

  // ── tracker reverse lookup (post-cycle) ──
  let trackerNewDomains = 0;
  const TRACKER_FILE = path.join(HERE, 'tracker-ids.json');
  const TRACKER_BASELINE = path.join(BASELINES_DIR, '_tracker-domains.txt');
  if (!isFirstRun && !shuttingDown && existsSync(TRACKER_FILE)) {
    log('Running tracker reverse lookup…');
    trackerNewDomains = await runTrackerLookup(TRACKER_FILE, TRACKER_BASELINE);
  }

  // ── generate daily HTML report ──
  const reportUrl = await generateDailyReport({
    date: logDate(),
    duration: durStr,
    isFirstRun,
    totalDomains: allDomains.length,
    totalPrograms: programs.length,
    totalNewSubs: totalDiscoveredSubs,
    totalLiveHosts,
    cycleNewSubs,
    topFinds,
    takeoverResult,
    githubLeakResult,
    cspResult,
    pasteResult,
    trackerNewDomains,
    programs,
  });

  // send HTML report notification via Telegram
  if (!shuttingDown && !isFirstRun) {
    const ip = await getPublicIP();
    let htmlMsg = `📊 <b>Daily Recon Complete — ${logDate()}</b>\n\n`;
    htmlMsg += `⏱ Duration: ${durStr}\n`;
    htmlMsg += `🆕 ${totalDiscoveredSubs.toLocaleString()} new subs | 🌐 ${totalLiveHosts.toLocaleString()} live\n`;
    if (top100 && top100.length > 0) {
      htmlMsg += `🎯 Top ${top100.length} hunt targets ready (score ${top100[0].score}+)\n`;
    }
    if (takeoverResult.vulnerable > 0) {
      const nsCount = (takeoverResult.findings || []).filter(f => f.claimable && f.service === 'NS Takeover').length;
      const svcCount = takeoverResult.vulnerable - nsCount;
      let tkMsg = `🔥 ${takeoverResult.vulnerable} VERIFIED subdomain takeover(s)!`;
      if (nsCount > 0) tkMsg += ` (${nsCount} NS takeover!)`;
      htmlMsg += tkMsg + '\n';
      for (const f of (takeoverResult.findings || []).filter(f => f.claimable).slice(0, 5)) {
        htmlMsg += `  → ${f.sub} (${f.service})\n`;
      }
    }
    if (takeoverResult.dangling > 0) htmlMsg += `⚠ ${takeoverResult.dangling} dangling CNAMEs (not claimable)\n`;
    if (githubLeakResult.newLeaks > 0) htmlMsg += `🔑 ${githubLeakResult.newLeaks} GitHub leak(s)\n`;
    if (ip && reportUrl) {
      const fullUrl = reportUrl.includes('summary-') ? reportUrl.replace('summary-', 'recon-') : reportUrl;
      htmlMsg += `\n📄 <a href="${fullUrl}">Full HTML Report</a>`;
    }
    await sendTelegram(htmlMsg);
  }

  return { totalNewSubs: totalDiscoveredSubs, totalLiveHosts, trackerNewDomains, takeoverResult, githubLeakResult, cspResult, pasteResult, duration };
}

// ══════════════════════════════════════════════════════════════
// TOP-100 SCORER — ranks huntable hosts for daily hunt list
// ══════════════════════════════════════════════════════════════

const TOP100_FILE = path.join(HERE, 'reports', '_top-100.json');

const HOSTED_PLATFORMS = [
  'tumblr.com', 'wordpress.com', 'blogspot.com', 'wixsite.com',
  'squarespace.com', 'shopify.com', 'webflow.io', 'carrd.co',
  'ghost.io', 'substack.com', 'medium.com',
];

function isHostedPlatform(host) {
  return HOSTED_PLATFORMS.some(p => host.endsWith('.' + p) || host === p);
}

function scoreHost(host, title, tech, codeStr, payout, allFingerprints) {
  const combo = (host + ' ' + title).toLowerCase();
  const techCombo = (host + ' ' + title + ' ' + tech).toLowerCase();
  const hosted = isHostedPlatform(host);

  // 1. Environment (0-25)
  let sEnv = 0;
  const envRules = [
    [25, ['stg-', 'staging', '-staging', '.staging.', 'uat-', '-uat', '.uat.']],
    [22, ['dev-', '-dev.', '.dev.', 'develop', 'devl-', 'dev1', 'dev2', 'dev3']],
    [20, ['test-', '-test.', '.test.', 'testing', '-qa', 'qa-', '.qa.']],
    [18, ['beta-', '-beta.', '.beta.', 'canary', 'preview', 'draft-', 'alpha']],
    [15, ['internal', '-corp', 'corp-', 'intranet', 'vpn-', 'private']],
    [14, ['preprod', 'pre-prod', 'sandbox']],
    [12, ['demo-', '-demo.', '.demo.']],
    [10, ['api-', '-api.', 'api1', 'api2', 'gateway', 'graphql']],
    [8, ['old-', 'legacy', 'archive', 'deprecated', 'v1-', 'v2-']],
  ];
  for (const [pts, kws] of envRules) {
    if (kws.some(k => combo.includes(k))) { sEnv = pts; break; }
  }

  // 2. Exposed tools (0-25) — skip for hosted platforms
  let sTools = 0;
  if (!hosted) {
    const toolRules = [
      [25, ['jenkins', 'gitlab', 'argocd', 'argo cd', 'argo-cd', 'gitea', 'drone', 'bamboo']],
      [25, ['grafana', 'kibana', 'prometheus', 'zabbix', 'nagios']],
      [22, ['swagger', 'openapi', 'graphql playground', 'graphiql']],
      [22, ['phpmyadmin', 'adminer', 'phpinfo', 'wp-login', 'elmah']],
      [20, ['actuator', 'spring boot', 'profiler', 'diagnostic']],
      [18, ['sonarqube', 'portainer', 'rancher', 'consul', 'vault']],
      [15, ['wordpress', 'wp-admin', 'joomla', 'drupal']],
      [15, ['admin-', '-admin', 'admin.', 'backoffice', 'cpanel']],
      [12, ['webmail', 'owa', 'exchange', 'roundcube', 'zimbra']],
      [10, ['jira', 'confluence', 'bitbucket']],
      [8, ['minio', 'redis', 'rabbitmq', 'elasticsearch', 'solr']],
    ];
    for (const [pts, kws] of toolRules) {
      if (kws.some(k => techCombo.includes(k))) { sTools = Math.max(sTools, pts); }
    }
  }

  // 3. Auth signal (0-15)
  let sAuth = 3;
  const codes = String(codeStr).split(',').map(c => parseInt(c.trim())).filter(n => !isNaN(n));
  const finalCode = codes.length ? codes[codes.length - 1] : 0;
  if (finalCode === 401) sAuth = 15;
  else if (['login', 'sign in', 'log in', 'authenticate', 'sso', 'saml', 'oauth'].some(k => title.toLowerCase().includes(k))) sAuth = 12;
  else if (finalCode === 200) sAuth = 10;
  else if ([301, 302, 307, 308].includes(finalCode)) sAuth = 8;
  else if (finalCode === 403) sAuth = 5;

  // 4. Bounty (0-15)
  const pay = parseInt(payout) || 0;
  let sBounty = 3;
  if (pay >= 10000) sBounty = 15;
  else if (pay >= 5000) sBounty = 12;
  else if (pay >= 2000) sBounty = 10;
  else if (pay >= 500) sBounty = 7;
  else if (pay > 0) sBounty = 5;

  // 5. Uniqueness (0-10)
  const fp = (title + '|' + tech).toLowerCase();
  const fpCount = allFingerprints.get(fp) || 1;
  let sUnique = 0;
  if (fpCount === 1) sUnique = 10;
  else if (fpCount <= 3) sUnique = 6;
  else if (fpCount <= 10) sUnique = 3;

  // 6. Content richness (0-10)
  let sContent = 0;
  const cl = parseInt(codeStr) || 0; // will be overridden by actual content-length if available
  // content-length isn't always in topFinds, so we skip or use 0

  // 7. Platform penalty
  const penalty = hosted ? -20 : 0;

  return {
    score: Math.max(0, sEnv + sTools + sAuth + sBounty + sUnique + sContent + penalty),
    breakdown: { environment: sEnv, tools: sTools, auth: sAuth, bounty: sBounty, uniqueness: sUnique, content: sContent, platform_penalty: penalty },
  };
}

function generateTop100(topFinds, programs) {
  if (!topFinds || topFinds.length === 0) return;

  const domainIdx = buildDomainIndex(programs);

  // build fingerprint counts per program
  const progFP = new Map();
  for (const f of topFinds) {
    const prog = f.program || 'Unknown';
    if (!progFP.has(prog)) progFP.set(prog, new Map());
    const fp = ((f.title || '') + '|' + (f.tech || '')).toLowerCase();
    const m = progFP.get(prog);
    m.set(fp, (m.get(fp) || 0) + 1);
  }

  // flatten per-program counts into a single map for scoring
  const allFP = new Map();
  for (const [, m] of progFP) { for (const [fp, c] of m) allFP.set(fp, (allFP.get(fp) || 0) + c); }

  // score each host
  const scored = topFinds.map(f => {
    let host = '';
    try { host = new URL(f.url).hostname; } catch { host = f.url || ''; }
    const { score, breakdown } = scoreHost(
      host, f.title || '', f.tech || '', String(f.code || ''),
      f.payout || 0, allFP,
    );
    return { url: f.url, host, code: f.code, title: (f.title || '').slice(0, 60), tech: (f.tech || '').slice(0, 60),
      program: f.program || 'Unknown', payout: f.payout || 0, score, breakdown };
  });

  scored.sort((a, b) => b.score - a.score);

  // diversity cap: max 3 per parent domain
  const MAX_PER_DOMAIN = 3;
  const domainCount = {};
  const top100 = [];
  for (const r of scored) {
    if (top100.length >= 100) break;
    const parts = r.host.split('.');
    const parent = parts.length >= 2 ? parts.slice(-2).join('.') : r.host;
    domainCount[parent] = (domainCount[parent] || 0) + 1;
    if (domainCount[parent] <= MAX_PER_DOMAIN) top100.push(r);
  }

  writeFileSync(TOP100_FILE, JSON.stringify({
    date: logDate(),
    total_scored: scored.length,
    diversity_cap: MAX_PER_DOMAIN,
    top100,
  }, null, 2));

  log(`Top-100 hunt list generated: ${top100.length} hosts (scored ${scored.length} total, top score: ${top100[0]?.score || 0})`);
  return top100;
}

// ══════════════════════════════════════════════════════════════
// DAILY MD LOG — one unified file per day, regenerated after weekly
// ══════════════════════════════════════════════════════════════

const DAILY_RESULTS_FILE = path.join(HERE, 'reports', '_daily-results.json');
const WEEKLY_RESULTS_FILE = path.join(HERE, 'reports', '_weekly-results.json');

function saveDailyResults({ date, cycleNewSubs, topFinds, programs, totalDiscoveredSubs = 0 }) {
  const domainIdx = buildDomainIndex(programs);
  const probeMap = new Map();
  for (const f of topFinds) { if (f.url) try { probeMap.set(new URL(f.url).hostname, f); } catch {} }
  const subs = cycleNewSubs.map(sub => {
    const matched = matchSubToProgram(sub, domainIdx);
    const probe = probeMap.get(sub);
    return {
      sub, program: matched?.name || 'Unknown', platform: matched?.platform || '-',
      payout: matched?.max_payout || 0, status: probe ? String(probe.code) : '-',
      title: probe?.title || '-', source: 'Daily',
    };
  });
  writeFileSync(DAILY_RESULTS_FILE, JSON.stringify({ date, discovered: totalDiscoveredSubs || subs.length, live: subs.length, subs }, null, 2));
  log(`Daily results saved: ${subs.length} live subs (${totalDiscoveredSubs || subs.length} discovered)`);
}

function generateMdReport(date, programs) {
  const mdFile = path.join(HERE, 'reports', `${date}.md`);

  // load daily subs
  let allSubs = [];
  if (existsSync(DAILY_RESULTS_FILE)) {
    try {
      const daily = JSON.parse(readFileSync(DAILY_RESULTS_FILE, 'utf8'));
      if (daily.date === date) allSubs = daily.subs || [];
    } catch {}
  }

  // load weekly subs (DNSSEC zone walk finds)
  if (existsSync(WEEKLY_RESULTS_FILE)) {
    try {
      const weekly = JSON.parse(readFileSync(WEEKLY_RESULTS_FILE, 'utf8'));
      if (weekly.date === date) allSubs = allSubs.concat(weekly.subs || []);
    } catch {}
  }

  // group by program
  const progMap = new Map();
  for (const s of allSubs) {
    if (!progMap.has(s.program)) progMap.set(s.program, { platform: s.platform, payout: s.payout, subs: [] });
    progMap.get(s.program).subs.push(s);
  }
  const sorted = [...progMap.entries()].sort((a, b) => b[1].subs.length - a[1].subs.length);

  const weeklyCount = allSubs.filter(s => s.source === 'Weekly').length;
  const hasWeeklySubs = weeklyCount > 0;

  let md = `# Recon Findings — ${date}\n\n`;
  const discoveredCount = (() => { try { const d = JSON.parse(readFileSync(DAILY_RESULTS_FILE, 'utf8')); return d.discovered || allSubs.length; } catch { return allSubs.length; } })();
  md += `**Total discovered:** ${discoveredCount} | **Live (huntable):** ${allSubs.length}`;
  if (hasWeeklySubs) md += ` (Daily: ${allSubs.length - weeklyCount}, Weekly: ${weeklyCount})`;
  md += `  \n`;
  md += `**Programs with findings:** ${sorted.length}  \n\n`;

  for (const [progName, info] of sorted) {
    md += `### ${progName} (${info.platform} | $${info.payout.toLocaleString()})\n\n`;
    if (hasWeeklySubs) {
      md += `| # | Subdomain | Status | Title | Source |\n`;
      md += `|---|-----------|--------|-------|--------|\n`;
    } else {
      md += `| # | Subdomain | Status | Title |\n`;
      md += `|---|-----------|--------|-------|\n`;
    }
    let i = 1;
    for (const s of info.subs) {
      if (hasWeeklySubs) {
        const src = s.source === 'Weekly' ? 'Weekly ✓' : 'Daily';
        md += `| ${i++} | ${s.sub} | ${s.status} | ${s.title} | ${src} |\n`;
      } else {
        md += `| ${i++} | ${s.sub} | ${s.status} | ${s.title} |\n`;
      }
    }
    md += `\n`;
  }

  // weekly-only sections (takeovers, expiry, Shodan, etc.)
  const hasWeekly = existsSync(WEEKLY_RESULTS_FILE);
  if (hasWeekly) {
    try {
      const weekly = JSON.parse(readFileSync(WEEKLY_RESULTS_FILE, 'utf8'));
      if (weekly.date === date) {
        md += `---\n\n## Weekly Deep Recon — Additional Findings\n\n`;

        if (weekly.takeovers?.length > 0) {
          md += `### Subdomain Takeover Candidates (${weekly.takeovers.length})\n\n`;
          md += `| # | Subdomain | CNAME | Service | Evidence | Program | Payout |\n`;
          md += `|---|-----------|-------|---------|----------|---------|--------|\n`;
          let i = 1;
          for (const f of weekly.takeovers) {
            md += `| ${i++} | ${f.sub || '-'} | ${f.cname || '-'} | ${f.service || '-'} | ${(f.evidence || '-').slice(0, 50)} | ${f.program || '-'} | $${(f.max_payout || 0).toLocaleString()} |\n`;
          }
          md += `\n`;
        }

        if (weekly.expiring?.length > 0) {
          md += `### Expiring Domains (${weekly.expiring.length})\n\n`;
          md += `| # | Domain | Expiry Date | Days Left |\n`;
          md += `|---|--------|------------|----------|\n`;
          let i = 1;
          for (const e of weekly.expiring) md += `| ${i++} | ${e.domain} | ${e.expiryDate} | ${e.daysLeft} |\n`;
          md += `\n`;
        }

        if (weekly.shodan) md += `### Shodan\n\n**IPs found:** ${weekly.shodan.toLocaleString()}  \n\n`;
        if (weekly.buckets) md += `### Cloud Buckets\n\n**Buckets found:** ${weekly.buckets.toLocaleString()}  \n\n`;
        if (weekly.originIPs) md += `### Origin IPs\n\n**IPs found:** ${weekly.originIPs.toLocaleString()}  \n\n`;
      }
    } catch {}
  }

  md += `---\n`;
  writeFileSync(mdFile, md);
  log(`MD report ${hasWeekly ? 'regenerated with weekly data' : 'created'}: reports/${date}.md`);
}

function appendWeeklyToMd(date) {
  // read weekly data files and save as JSON
  const weekly = { date, subs: [], takeovers: [], expiring: [], shodan: 0, buckets: 0, originIPs: 0 };

  const tkFile = path.join(BASELINES_DIR, '_takeover-findings.json');
  if (existsSync(tkFile)) { try { weekly.takeovers = JSON.parse(readFileSync(tkFile, 'utf8')); } catch {} }

  const expFile = path.join(BASELINES_DIR, '_domain-expiry.json');
  if (existsSync(expFile)) { try { weekly.expiring = JSON.parse(readFileSync(expFile, 'utf8')).filter(e => e.daysLeft <= 90); } catch {} }

  for (const [file, key] of [['_shodan-assets.json', 'shodan'], ['_cloud-buckets.json', 'buckets'], ['_origin-ips.json', 'originIPs']]) {
    const f = path.join(BASELINES_DIR, file);
    if (existsSync(f)) weekly[key] = countJsonFileEntries(f);
  }

  writeFileSync(WEEKLY_RESULTS_FILE, JSON.stringify(weekly, null, 2));
  log(`Weekly results saved — regenerating MD report`);

  // load programs for regeneration
  const programs = loadPrograms();
  generateMdReport(date, programs);
}

// ══════════════════════════════════════════════════════════════
// DAILY HTML REPORT GENERATOR
// ══════════════════════════════════════════════════════════════

const REPORTS_DIR = path.join(HERE, 'reports');
const FINDINGS_DIR = path.join(REPORTS_DIR, 'findings');
mkdirSync(REPORTS_DIR, { recursive: true });
mkdirSync(FINDINGS_DIR, { recursive: true });

let _cachedIP = null;

function generateDomainFindings(domain, program, platform, payout, liveResults, newSubs) {
  const e = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  const ts = new Date().toISOString().slice(0, 19).replace('T', ' ');
  let rows = '';
  for (const r of liveResults) {
    const codeClass = r.code === 200 ? 'ok' : (r.code === 403 || r.code === 401) ? 'auth' : r.code >= 500 ? 'err' : 'ot';
    rows += `<tr><td class="m">${e(r.url)}</td><td class="${codeClass}">${r.code}</td><td>${e(r.title || '-')}</td><td>${e(r.tech || '-')}</td><td>${e(r.server || '-')}</td></tr>\n`;
  }
  // only show httpx-confirmed live subs — dead/private-IP subs excluded
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${e(program)} — ${e(domain)}</title>
<style>
:root{--bg:#0d1117;--c:#161b22;--c2:#1c2128;--b:#30363d;--t:#c9d1d9;--d:#8b949e;--a:#58a6ff;--g:#3fb950;--r:#f85149;--o:#d29922}
*{box-sizing:border-box;margin:0;padding:0}body{background:var(--bg);color:var(--t);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:16px;max-width:960px;margin:0 auto}
h1{color:#fff;font-size:18px;margin-bottom:2px}
.s{color:var(--d);font-size:12px;margin-bottom:12px}
.cards{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
.cd{background:var(--c);border:1px solid var(--b);border-radius:6px;padding:10px 14px;text-align:center}
.cd .v{font-size:20px;font-weight:700;color:#fff}.cd .l{font-size:10px;color:var(--d);text-transform:uppercase}
.cd.g .v{color:var(--g)}
table{width:100%;border-collapse:collapse;background:var(--c);border-radius:6px;overflow:hidden;font-size:12px}
th{background:var(--c2);text-align:left;padding:6px 8px;color:var(--d);font-weight:600;font-size:10px;text-transform:uppercase}
td{padding:6px 8px;border-top:1px solid var(--b);word-break:break-all}
tr:hover td{background:rgba(88,166,255,.04)}
.m{font-family:monospace;font-size:11px}
.ok{color:var(--g);font-weight:700}.auth{color:var(--o);font-weight:700}.err{color:var(--r);font-weight:700}.ot{color:var(--d)}
a{color:var(--a)}
.f{width:100%;padding:6px 8px;background:var(--c);border:1px solid var(--b);border-radius:4px;color:var(--t);font-size:12px;margin-bottom:8px;outline:none}
.f:focus{border-color:var(--a)}
</style></head><body>
<h1>${e(program)} — ${e(domain)}</h1>
<p class="s">${platform} | ${e('$' + (payout || 0).toLocaleString())} | ${ts} UTC</p>
<div class="cards">
<div class="cd g"><div class="v">${newSubs.length}</div><div class="l">New Subs</div></div>
<div class="cd g"><div class="v">${liveResults.length}</div><div class="l">Live</div></div>
</div>
<input type="text" class="f" placeholder="Filter…" oninput="(function(v,t){for(const r of t.tBodies[0].rows)r.style.display=r.textContent.toLowerCase().includes(v)?'':'none'})(this.value.toLowerCase(),document.getElementById('t'))">
<table id="t"><thead><tr><th>Host / URL</th><th>Status</th><th>Title</th><th>Tech</th><th>Server</th></tr></thead>
<tbody>${rows}</tbody></table>
</body></html>`;

  const safe = domain.replace(/[^a-z0-9.-]/gi, '_');
  const filename = `${safe}.html`;
  writeFileSync(path.join(FINDINGS_DIR, filename), html);
  if (_cachedIP) return `http://${_cachedIP}:3000/reports/findings/${filename}`;
  return null;
}

async function getPublicIP() {
  try {
    const { body } = await httpsGet('http://169.254.169.254/latest/meta-data/public-ipv4', {}, 3000);
    if (body && /^\d+\.\d+\.\d+\.\d+$/.test(body.trim())) return body.trim();
  } catch {}
  try {
    const { body } = await httpsGet('https://ifconfig.me/ip', {}, 5000);
    if (body && /^\d+\.\d+\.\d+\.\d+$/.test(body.trim())) return body.trim();
  } catch {}
  return null;
}

async function generateDailyReport(data) {
  const { date, duration, isFirstRun, totalDomains, totalPrograms, totalNewSubs,
    totalLiveHosts, cycleNewSubs, topFinds, takeoverResult, githubLeakResult,
    cspResult, pasteResult, trackerNewDomains, programs } = data;

  const e = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

  // build new subs table rows grouped by program
  const reportDomainIdx = buildDomainIndex(programs);
  const subsByProgram = new Map();
  for (const sub of cycleNewSubs) {
    const matched = matchSubToProgram(sub, reportDomainIdx);
    const progName = matched ? matched.name : 'Unknown';
    if (!subsByProgram.has(progName)) subsByProgram.set(progName, { program: matched, subs: [] });
    subsByProgram.get(progName).subs.push(sub);
  }

  let subsRows = '';
  let subsShown = 0;
  const MAX_HTML_ROWS = 2000;
  const probeMap = new Map();
  for (const f of topFinds) { if (f.url) try { probeMap.set(new URL(f.url).hostname, f); } catch {} }
  for (const [progName, { program: prog, subs }] of subsByProgram) {
    if (subsShown >= MAX_HTML_ROWS) break;
    for (const sub of subs) {
      if (subsShown >= MAX_HTML_ROWS) break;
      const probeInfo = probeMap.get(sub);
      const status = probeInfo ? probeInfo.code : '-';
      const title = probeInfo?.title || '-';
      const tech = probeInfo?.tech || '-';
      const server = probeInfo?.server || '-';
      const payout = prog ? '$' + (prog.max_payout || 0).toLocaleString() : '-';
      const platform = prog ? prog.platform : '-';
      subsRows += `<tr>
        <td class="sub">${e(sub)}</td>
        <td>${e(progName)}</td>
        <td>${e(platform)}</td>
        <td>${e(payout)}</td>
        <td class="code-${status === '200' ? 'ok' : status === '403' || status === '401' ? 'auth' : status >= '500' ? 'err' : 'other'}">${e(status)}</td>
        <td>${e(title)}</td>
        <td>${e(tech)}</td>
        <td>${e(server)}</td>
      </tr>`;
      subsShown++;
    }
  }
  if (cycleNewSubs.length > MAX_HTML_ROWS) {
    subsRows += `<tr><td colspan="8" class="empty">… and ${(cycleNewSubs.length - MAX_HTML_ROWS).toLocaleString()} more (see MD report for full list)</td></tr>`;
  }

  // takeover rows — verified claimable first, then dangling
  let takeoverRows = '';
  const sortedFindings = [...(takeoverResult.findings || [])].sort((a, b) => (b.claimable ? 1 : 0) - (a.claimable ? 1 : 0));
  for (const f of sortedFindings) {
    const rowClass = f.claimable ? 'vuln' : '';
    const tier = f.service === 'NS Takeover' ? '🔥 NS TAKEOVER' : f.claimable ? (f.status === 'vulnerable' ? '🔥 VERIFIED' : '🟡 LIKELY') : '⚠ dangling';
    takeoverRows += `<tr class="${rowClass}">
      <td>${e(f.sub)}</td>
      <td>${e(f.cname)}</td>
      <td>${e(f.service)}</td>
      <td>${tier}</td>
      <td>${e(f.claimable ? (f.claim || f.evidence) : (f.verifyNote || f.evidence))}</td>
      <td>${typeof f.program === 'string' ? e(f.program) : f.program ? e(f.program.name) : '-'}</td>
    </tr>`;
  }

  // github leak rows
  let githubRows = '';
  const ghBaseline = path.join(BASELINES_DIR, '_github-leaks.json');
  if (existsSync(ghBaseline)) {
    try {
      const ghData = JSON.parse(readFileSync(ghBaseline, 'utf8'));
      for (const [domain, urls] of Object.entries(ghData)) {
        for (const url of (urls || []).slice(-5)) {
          githubRows += `<tr><td>${e(domain)}</td><td><a href="${e(url)}" target="_blank">${e(url.replace('https://github.com/', ''))}</a></td></tr>`;
        }
      }
    } catch {}
  }

  // CSP domains rows
  let cspRows = '';
  const cspBaseline = path.join(BASELINES_DIR, '_csp-domains.json');
  if (existsSync(cspBaseline)) {
    try {
      const cspData = JSON.parse(readFileSync(cspBaseline, 'utf8'));
      for (const [domain, domains] of Object.entries(cspData)) {
        for (const d of (domains || []).slice(-10)) {
          cspRows += `<tr><td>${e(domain)}</td><td>${e(d)}</td></tr>`;
        }
      }
    } catch {}
  }

  // baseline stats — use wc -l to avoid loading 57MB of baselines into memory
  let baselineRows = '';
  const programStats = new Map();
  for (const p of programs) {
    let totalSubs = 0;
    for (const d of (p.domains || [])) {
      const clean = d.replace(/^\*\./, '');
      const bl = path.join(BASELINES_DIR, clean.replace(/[^a-z0-9.-]/gi, '_') + '.txt');
      if (existsSync(bl)) {
        try {
          const out = execFileSync('wc', ['-l', bl], { encoding: 'utf8', timeout: 5000 });
          totalSubs += parseInt(out.trim()) || 0;
        } catch {}
      }
    }
    programStats.set(p.name, totalSubs);
  }
  const sortedStats = [...programStats.entries()].sort((a, b) => b[1] - a[1]);
  for (const [name, count] of sortedStats) {
    const prog = programs.find(p => p.name === name);
    baselineRows += `<tr>
      <td>${e(name)}</td>
      <td>${prog ? e(prog.platform) : '-'}</td>
      <td>${prog ? '$' + (prog.max_payout || 0).toLocaleString() : '-'}</td>
      <td>${count.toLocaleString()}</td>
    </tr>`;
  }

  const html = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recon Report — ${e(date)}</title>
<style>
:root{--bg:#0d1117;--card:#161b22;--card2:#1c2128;--border:#30363d;--text:#c9d1d9;--dim:#8b949e;--accent:#58a6ff;--green:#3fb950;--red:#f85149;--orange:#d29922;--purple:#bc8cff}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;padding:24px;max-width:1400px;margin:0 auto}
h1{color:#fff;font-size:24px;margin-bottom:4px}
h2{color:#fff;font-size:18px;margin:32px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--border)}
.subtitle{color:var(--dim);margin-bottom:24px;font-size:14px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px}
.card .value{font-size:28px;font-weight:700;color:#fff}
.card .label{font-size:12px;color:var(--dim);margin-top:4px;text-transform:uppercase}
.card.alert{border-color:var(--red)}
.card.alert .value{color:var(--red)}
.card.success .value{color:var(--green)}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:8px;overflow:hidden;margin-bottom:16px;font-size:13px}
th{background:var(--card2);text-align:left;padding:10px 12px;color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;position:sticky;top:0;cursor:pointer}
th:hover{color:var(--accent)}
td{padding:8px 12px;border-top:1px solid var(--border);word-break:break-all}
tr:hover td{background:rgba(88,166,255,.04)}
tr.vuln td{background:rgba(248,81,73,.08)}
.sub{font-family:'SF Mono',Monaco,Consolas,monospace;font-size:12px}
.code-ok{color:var(--green);font-weight:700}
.code-auth{color:var(--orange);font-weight:700}
.code-err{color:var(--red);font-weight:700}
.code-other{color:var(--dim)}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.empty{color:var(--dim);padding:24px;text-align:center}
.filter{width:100%;padding:8px 12px;background:var(--card);border:1px solid var(--border);border-radius:6px;color:var(--text);font-size:13px;margin-bottom:12px;outline:none}
.filter:focus{border-color:var(--accent)}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600}
.badge-first{background:rgba(88,166,255,.15);color:var(--accent)}
.section{margin-bottom:32px}
.tab-bar{display:flex;gap:4px;margin-bottom:16px;border-bottom:1px solid var(--border);padding-bottom:0}
.tab{padding:8px 16px;cursor:pointer;color:var(--dim);border-bottom:2px solid transparent;font-size:13px;font-weight:500}
.tab:hover{color:var(--text)}
.tab.active{color:var(--accent);border-bottom-color:var(--accent)}
.tab-content{display:none}
.tab-content.active{display:block}
</style>
</head><body>
<h1>🔍 Daily Recon Report</h1>
<p class="subtitle">${e(date)} — ${e(duration)} — ${isFirstRun ? '<span class="badge badge-first">Baseline Run</span>' : 'Regular Cycle'}</p>

<div class="cards">
  <div class="card"><div class="value">${totalPrograms}</div><div class="label">Programs</div></div>
  <div class="card"><div class="value">${totalDomains.toLocaleString()}</div><div class="label">Domains Scanned</div></div>
  <div class="card ${totalNewSubs > 0 ? 'success' : ''}"><div class="value">${totalNewSubs.toLocaleString()}</div><div class="label">New Subdomains</div></div>
  <div class="card ${totalLiveHosts > 0 ? 'success' : ''}"><div class="value">${totalLiveHosts}</div><div class="label">Live Hosts</div></div>
  <div class="card ${takeoverResult.vulnerable > 0 ? 'alert' : ''}"><div class="value">${takeoverResult.vulnerable}</div><div class="label">Verified Takeovers</div></div>
  <div class="card"><div class="value">${githubLeakResult.newLeaks}</div><div class="label">GitHub Leaks</div></div>
  <div class="card"><div class="value">${cspResult.newDomains}</div><div class="label">CSP Domains</div></div>
  <div class="card"><div class="value">${pasteResult.newPastes}</div><div class="label">Paste Mentions</div></div>
</div>

<div class="tab-bar">
  <div class="tab active" onclick="showTab('subs')">New Subdomains (${totalNewSubs})</div>
  <div class="tab" onclick="showTab('takeover')">Takeovers (${takeoverResult.vulnerable} verified${takeoverResult.dangling ? ', ' + takeoverResult.dangling + ' dangling' : ''})</div>
  <div class="tab" onclick="showTab('github')">GitHub Leaks</div>
  <div class="tab" onclick="showTab('csp')">CSP Domains</div>
  <div class="tab" onclick="showTab('baseline')">Baseline Stats</div>
</div>

<div id="tab-subs" class="tab-content active">
  <input type="text" class="filter" placeholder="Filter subdomains…" oninput="filterTable(this,'subs-table')">
  ${subsRows ? `<table id="subs-table">
    <thead><tr><th onclick="sortTable('subs-table',0)">Subdomain</th><th onclick="sortTable('subs-table',1)">Program</th><th onclick="sortTable('subs-table',2)">Platform</th><th onclick="sortTable('subs-table',3)">Max Payout</th><th onclick="sortTable('subs-table',4)">Status</th><th onclick="sortTable('subs-table',5)">Title</th><th onclick="sortTable('subs-table',6)">Tech</th><th onclick="sortTable('subs-table',7)">Server</th></tr></thead>
    <tbody>${subsRows}</tbody>
  </table>` : '<p class="empty">No new subdomains this cycle</p>'}
</div>

<div id="tab-takeover" class="tab-content">
  ${takeoverRows ? `<table>
    <thead><tr><th>Subdomain</th><th>CNAME</th><th>Service</th><th>Status</th><th>Detail</th><th>Program</th></tr></thead>
    <tbody>${takeoverRows}</tbody>
  </table>` : '<p class="empty">No takeover candidates found</p>'}
</div>

<div id="tab-github" class="tab-content">
  ${githubRows ? `<table>
    <thead><tr><th>Domain</th><th>GitHub URL</th></tr></thead>
    <tbody>${githubRows}</tbody>
  </table>` : '<p class="empty">No GitHub code leaks found</p>'}
</div>

<div id="tab-csp" class="tab-content">
  <input type="text" class="filter" placeholder="Filter CSP domains…" oninput="filterTable(this,'csp-table')">
  ${cspRows ? `<table id="csp-table">
    <thead><tr><th>Program Domain</th><th>CSP Domain</th></tr></thead>
    <tbody>${cspRows}</tbody>
  </table>` : '<p class="empty">No CSP domains found</p>'}
</div>

<div id="tab-baseline" class="tab-content">
  <input type="text" class="filter" placeholder="Filter programs…" oninput="filterTable(this,'baseline-table')">
  <table id="baseline-table">
    <thead><tr><th onclick="sortTable('baseline-table',0)">Program</th><th onclick="sortTable('baseline-table',1)">Platform</th><th onclick="sortTable('baseline-table',2)">Max Payout</th><th onclick="sortTable('baseline-table',3)">Total Subdomains</th></tr></thead>
    <tbody>${baselineRows}</tbody>
  </table>
</div>

<script>
function showTab(id){
  document.querySelectorAll('.tab-content').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active');
  event.target.classList.add('active');
}
function filterTable(input,tableId){
  const v=input.value.toLowerCase();
  const tbl=document.getElementById(tableId);
  if(!tbl)return;
  for(const row of tbl.tBodies[0].rows){
    row.style.display=row.textContent.toLowerCase().includes(v)?'':'none';
  }
}
function sortTable(tableId,col){
  const tbl=document.getElementById(tableId);
  if(!tbl)return;
  const rows=[...tbl.tBodies[0].rows];
  const dir=tbl.dataset.sortCol==col&&tbl.dataset.sortDir=='asc'?'desc':'asc';
  tbl.dataset.sortCol=col;tbl.dataset.sortDir=dir;
  rows.sort((a,b)=>{
    let av=a.cells[col].textContent.trim(),bv=b.cells[col].textContent.trim();
    const an=parseFloat(av.replace(/[$,]/g,'')),bn=parseFloat(bv.replace(/[$,]/g,''));
    if(!isNaN(an)&&!isNaN(bn))return dir=='asc'?an-bn:bn-an;
    return dir=='asc'?av.localeCompare(bv):bv.localeCompare(av);
  });
  const tbody=tbl.tBodies[0];
  for(const r of rows)tbody.appendChild(r);
}
</script>
</body></html>`;

  const filename = `recon-${date}.html`;
  writeFileSync(path.join(REPORTS_DIR, filename), html);
  log(`Report saved: reports/${filename}`);

  // generate lightweight per-program summary
  const summaryFilename = `summary-${date}.html`;
  generateProgramSummary({ date, duration, totalDomains, totalPrograms, totalNewSubs, totalLiveHosts,
    takeoverResult, githubLeakResult, cspResult, pasteResult, trackerNewDomains,
    cycleNewSubs, topFinds, programs, fullReportFile: filename });
  log(`Summary saved: reports/${summaryFilename}`);

  const ip = await getPublicIP();
  if (ip) {
    const fullUrl = `http://${ip}:3000/reports/${filename}`;
    const summaryUrl = `http://${ip}:3000/reports/${summaryFilename}`;
    log(`Report URL: ${fullUrl}`);
    log(`Summary URL: ${summaryUrl}`);
    return summaryUrl;
  }
  return null;
}

function generateProgramSummary(data) {
  const { date, duration, totalDomains, totalPrograms, totalNewSubs, totalLiveHosts,
    takeoverResult, githubLeakResult, cspResult, pasteResult, trackerNewDomains,
    cycleNewSubs, topFinds, programs, fullReportFile } = data;
  const e = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

  // aggregate per-program stats
  const domainIdx = buildDomainIndex(programs);
  const probeIdx = new Map();
  for (const f of topFinds) { if (f.url) try { probeIdx.set(new URL(f.url).hostname, f); } catch {} }
  const progMap = new Map();
  for (const sub of cycleNewSubs) {
    const matched = matchSubToProgram(sub, domainIdx);
    const name = matched ? matched.name : 'Unknown';
    if (!progMap.has(name)) progMap.set(name, { program: matched, newSubs: 0, liveHosts: 0, takeovers: 0, topSubs: [] });
    const entry = progMap.get(name);
    entry.newSubs++;
    const probe = probeIdx.get(sub);
    if (probe) { entry.liveHosts++; if (entry.topSubs.length < 5) entry.topSubs.push({ url: probe.url, code: probe.code }); }
  }
  for (const f of (takeoverResult.findings || [])) {
    const name = f.program?.name || 'Unknown';
    if (progMap.has(name)) progMap.get(name).takeovers++;
  }

  const sorted = [...progMap.entries()].sort((a, b) => b[1].newSubs - a[1].newSubs);
  let rows = '';
  for (const [name, s] of sorted) {
    const p = s.program;
    const payout = p ? '$' + (p.max_payout || 0).toLocaleString() : '-';
    const platform = p ? e(p.platform) : '-';
    const tkClass = s.takeovers > 0 ? ' class="vuln"' : '';
    rows += `<tr${tkClass}><td>${e(name)}</td><td>${platform}</td><td>${payout}</td><td>${s.newSubs.toLocaleString()}</td><td>${s.liveHosts}</td><td>${s.takeovers}</td></tr>\n`;
  }

  const html = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recon Summary — ${e(date)}</title>
<style>
:root{--bg:#0d1117;--card:#161b22;--card2:#1c2128;--border:#30363d;--text:#c9d1d9;--dim:#8b949e;--accent:#58a6ff;--green:#3fb950;--red:#f85149;--orange:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;padding:20px;max-width:900px;margin:0 auto}
h1{color:#fff;font-size:20px;margin-bottom:4px}
.sub{color:var(--dim);font-size:13px;margin-bottom:16px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px;text-align:center}
.card .v{font-size:22px;font-weight:700;color:#fff}
.card .l{font-size:10px;color:var(--dim);text-transform:uppercase;margin-top:2px}
.card.g .v{color:var(--green)} .card.r .v{color:var(--red)}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:8px;overflow:hidden;font-size:13px}
th{background:var(--card2);text-align:left;padding:8px 10px;color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;cursor:pointer}
th:hover{color:var(--accent)}
td{padding:8px 10px;border-top:1px solid var(--border)}
tr:hover td{background:rgba(88,166,255,.04)}
tr.vuln td{background:rgba(248,81,73,.08)}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
.filter{width:100%;padding:6px 10px;background:var(--card);border:1px solid var(--border);border-radius:6px;color:var(--text);font-size:13px;margin-bottom:8px;outline:none}
.filter:focus{border-color:var(--accent)}
.ft{text-align:center;margin-top:16px;font-size:12px;color:var(--dim)}
</style>
</head><body>
<h1>Daily Recon Summary</h1>
<p class="sub">${e(date)} &mdash; ${e(duration)} &mdash; <a href="${e(fullReportFile)}">Full Report</a></p>
<div class="cards">
<div class="card"><div class="v">${totalPrograms}</div><div class="l">Programs</div></div>
<div class="card"><div class="v">${totalDomains.toLocaleString()}</div><div class="l">Domains</div></div>
<div class="card${totalNewSubs > 0 ? ' g' : ''}"><div class="v">${totalNewSubs.toLocaleString()}</div><div class="l">New Subs</div></div>
<div class="card${totalLiveHosts > 0 ? ' g' : ''}"><div class="v">${totalLiveHosts}</div><div class="l">Live Hosts</div></div>
<div class="card${takeoverResult.vulnerable > 0 ? ' r' : ''}"><div class="v">${takeoverResult.vulnerable}</div><div class="l">Takeovers</div></div>
<div class="card"><div class="v">${githubLeakResult.newLeaks}</div><div class="l">GH Leaks</div></div>
</div>
<input type="text" class="filter" placeholder="Filter programs…" oninput="(function(v,t){for(const r of t.tBodies[0].rows)r.style.display=r.textContent.toLowerCase().includes(v)?'':'none'})(this.value.toLowerCase(),document.getElementById('t'))">
<table id="t">
<thead><tr><th>Program</th><th>Platform</th><th>Max Payout</th><th>New Subs</th><th>Live Hosts</th><th>Takeovers</th></tr></thead>
<tbody>${rows || '<tr><td colspan="6" style="text-align:center;color:var(--dim);padding:20px">No new discoveries this cycle</td></tr>'}</tbody>
</table>
<p class="ft">Generated ${new Date().toISOString()}</p>
</body></html>`;

  writeFileSync(path.join(REPORTS_DIR, `summary-${date}.html`), html);
}

// ══════════════════════════════════════════════════════════════
// TRACKER REVERSE LOOKUP — finds new domains sharing the same
// analytics/tracker IDs as our watched programs
// ══════════════════════════════════════════════════════════════

async function runTrackerLookup(trackerFile, baselineFile) {
  const data = JSON.parse(readFileSync(trackerFile, 'utf8'));
  const allIds = data.all_tracker_ids || {};
  const trackerIds = Object.keys(allIds);

  if (trackerIds.length === 0) { log('  No tracker IDs to lookup'); return 0; }

  // load known domains from tracker baseline
  const knownDomains = new Set();
  if (existsSync(baselineFile)) {
    for (const line of readFileSync(baselineFile, 'utf8').split(/\r?\n/)) {
      if (line.trim()) knownDomains.add(line.trim().toLowerCase());
    }
  }

  log(`  ${trackerIds.length} tracker IDs to reverse lookup`);
  const newFinds = [];

  for (const trackerId of trackerIds) {
    if (shuttingDown) break;
    const info = allIds[trackerId];
    const programName = (info.programs || [])[0] || 'unknown';

    // SpyOnWeb reverse lookup (free, no key needed for basic)
    try {
      const endpoint = info.type === 'google_analytics'
        ? `https://api.spyonweb.com/${encodeURIComponent(trackerId)}?access_token=${process.env.SPYONWEB_KEY || ''}`
        : null;

      // HackerTarget free reverse analytics (no key needed)
      const { status, body } = await httpsGet(
        `https://api.hackertarget.com/analyticslookup/?q=${encodeURIComponent(trackerId)}`,
        {}, 10000
      );

      if (status === 200 && body && !body.includes('error') && !body.includes('API count exceeded')) {
        const domains = body.split(/\r?\n/).map(l => l.trim().toLowerCase()).filter(d => d && d.includes('.'));
        for (const domain of domains) {
          if (!knownDomains.has(domain)) {
            knownDomains.add(domain);
            newFinds.push({ domain, trackerId, program: programName, type: info.type });
          }
        }
      }
    } catch { /* skip */ }

    await sleep(2000);
  }

  // save updated baseline
  writeFileSync(baselineFile, [...knownDomains].sort().join('\n') + '\n');

  if (newFinds.length > 0) {
    log(`  Tracker lookup found ${newFinds.length} new domain(s)`);
  } else {
    log('  Tracker lookup: no new domains');
  }

  return newFinds.length;
}

// ══════════════════════════════════════════════════════════════
// DAILY TASK: SUBDOMAIN TAKEOVER CHECK
// ══════════════════════════════════════════════════════════════

// ── 2026 research-backed takeover fingerprints ──
// status: 'vulnerable' = confirmed claimable in 2026
//         'conditional' = may work, needs service-specific deep check
// NOT listed here = NOT vulnerable (CloudFront ACM cert, Firebase TXT, Cloudflare Pages, GCS, Fly.io, Render, Freshdesk)
const TAKEOVER_SERVICES = [
  // ── TIER 1: CONFIRMED VULNERABLE ──
  { service: 'AWS S3', status: 'vulnerable', cname: /\.s3[.-]|\.s3-website/, body: /NoSuchBucket|The specified bucket does not exist/i, claim: 'Create bucket with same name in correct region (use dig + IP geo)' },
  { service: 'AWS Elastic Beanstalk', status: 'vulnerable', cname: /\.elasticbeanstalk\.com/, body: null, claim: 'Create EB environment with same prefix in same region' },
  { service: 'Azure Traffic Manager', status: 'vulnerable', cname: /\.trafficmanager\.net/, body: null, claim: 'Register Traffic Manager profile with same name' },
  { service: 'Azure Blob', status: 'vulnerable', cname: /\.blob\.core\.windows\.net/, body: /BlobNotFound|ContainerNotFound|The specified container does not exist/i, claim: 'Create storage account + container with same name' },
  { service: 'Heroku', status: 'vulnerable', cname: /\.herokuapp\.com|\.herokucdn\.com|herokudns\.com|\.herokussl\.com/, body: /No such app|herokucdn\.com\/error-pages|no-such-app/i, claim: 'heroku create <app-name> (reclaimable after ~7 day cooldown)' },
  { service: 'Shopify', status: 'vulnerable', cname: /\.myshopify\.com/, body: /Sorry, this shop is currently unavailable/i, claim: 'Register shop, add custom domain in admin' },
  { service: 'WordPress.com', status: 'vulnerable', cname: /\.wordpress\.com/, body: /Do you want to register/i, claim: 'Register WordPress site with matching slug' },
  { service: 'Surge.sh', status: 'vulnerable', cname: /\.surge\.sh/, body: /project not found/i, claim: 'surge --domain <sub>' },
  { service: 'Ghost', status: 'vulnerable', cname: /\.ghost\.io/, body: /The thing you were looking for is no longer here|Site not found/i, claim: 'Register Ghost site, add custom domain' },
  { service: 'Campaignmonitor', status: 'vulnerable', cname: /\.createsend\.com/, body: /Trying to access your account\?|Double check the URL/i, claim: 'Create CM landing page' },
  { service: 'Canny', status: 'vulnerable', cname: /\.canny\.io/, body: /Company not found/i, claim: 'Register Canny company with slug' },
  { service: 'UserVoice', status: 'vulnerable', cname: /\.uservoice\.com/, body: /This UserVoice subdomain is currently available/i, claim: 'Register UserVoice subdomain' },
  { service: 'Readme.io', status: 'vulnerable', cname: /\.readme\.io/, body: /Project doesnt exist/i, claim: 'Claim project on Readme' },
  { service: 'Statuspage', status: 'vulnerable', cname: /\.statuspage\.io/, body: /Status page not found|You are being redirected/i, claim: 'Create Statuspage instance' },
  { service: 'HelpJuice', status: 'vulnerable', cname: /\.helpjuice\.com/, body: /We could not find what you're looking for/i, claim: 'Register HelpJuice site' },
  { service: 'HelpScout', status: 'vulnerable', cname: /\.helpscoutdocs\.com/, body: /No settings were found for this company/i, claim: 'Register HelpScout docs site' },
  { service: 'Feedpress', status: 'vulnerable', cname: /redirect\.feedpress\.me/, body: /The feed has not been found/i, claim: 'Register Feedpress feed' },
  { service: 'Agile CRM', status: 'vulnerable', cname: /\.agilecrm\.com/, body: /Sorry, this page is no longer available/i, claim: 'Register Agile CRM instance' },
  { service: 'Aha', status: 'vulnerable', cname: /\.ideas\.aha\.io/, body: /There is no portal here/i, claim: 'Register Aha ideas portal' },
  { service: 'Simplebooklet', status: 'vulnerable', cname: /\.simplebooklet\.com/, body: /SimplebookletNotFound/i },
  { service: 'LaunchRock', status: 'vulnerable', cname: /\.launchrock\.com/, body: /It looks like you may have taken a wrong turn/i },
  { service: 'Proposify', status: 'vulnerable', cname: /\.proposify\.biz/, body: /If you need immediate assistance/i },
  { service: 'Gemfury', status: 'vulnerable', cname: /\.furyns\.com/, body: /404: This page could not be found/i },
  { service: 'Pingdom', status: 'vulnerable', cname: /stats\.pingdom\.com/, body: /Public Report Not Activated/i },
  { service: 'Brightcove', status: 'vulnerable', cname: /\.bcvp0rtal\.com|\.brightcovegallery\.com|\.gallery\.video/, body: /Error Code: 404/i },
  { service: 'Ngrok', status: 'vulnerable', cname: /\.ngrok\.io/, body: /Tunnel .* not found|ERR_NGROK/i },
  // ── TIER 2: CONDITIONAL (service-specific deep check required) ──
  { service: 'GitHub Pages', status: 'conditional', cname: /\.github\.io/, body: /There isn't a GitHub Pages site here/i, verify: 'github', claim: 'Create repo + CNAME file (blocked if org has domain verification)' },
  { service: 'Azure App Service', status: 'conditional', cname: /\.azurewebsites\.net|\.azurestaticapps\.net/, body: /404 Web Site not found/i, verify: 'azure_asuid', claim: 'If no asuid TXT record → create App Service with same name' },
  { service: 'Azure CDN/FD', status: 'conditional', cname: /\.azurefd\.net|\.azureedge\.net|\.cloudapp\.net|\.cloudapp\.azure\.com|\.azure-api\.net/, body: /404 Web Site not found|Azure/i, verify: 'azure_generic', claim: 'Check resource availability in Azure' },
  { service: 'Fastly', status: 'conditional', cname: /\.fastly\.net|\.fastlylb\.net/, body: /Fastly error: unknown domain/i, verify: 'fastly', claim: 'Generic fastly.net MAY work; MAP domains (.map.fastly.net) are NOT claimable' },
  { service: 'Netlify', status: 'conditional', cname: /\.netlify\.app|\.netlify\.com/, body: /Not Found.*Request ID/i, verify: 'netlify', claim: 'Deploy site + add custom domain in Netlify dashboard' },
  { service: 'Vercel', status: 'conditional', cname: /\.vercel\.app|cname\.vercel-dns\.com|\.now\.sh/, body: /The deployment could not be found|DEPLOYMENT_NOT_FOUND/i, verify: 'vercel', claim: 'Deploy project + add domain in Vercel dashboard' },
  { service: 'Pantheon', status: 'conditional', cname: /\.pantheonsite\.io/, body: /404 error unknown site/i, verify: 'pantheon', claim: 'Requires Pantheon subscription; may need DNS ownership proof (2026)' },
  { service: 'Zendesk', status: 'conditional', cname: /\.zendesk\.com/, body: /Help Center Closed/i, verify: 'zendesk', claim: 'Create Zendesk instance + add custom domain (may need paid account)' },
  { service: 'Tumblr', status: 'conditional', cname: /\.tumblr\.com/, body: /There's nothing here|Whatever you were looking for/i, verify: 'tumblr', claim: 'Register Tumblr blog + set custom domain (reclaim inconsistent)' },
  { service: 'Webflow', status: 'conditional', cname: /proxy-ssl\.webflow\.com|proxy\.webflow\.com|\.webflow\.io/, body: /The page you are looking for doesn't exist or has been moved|page not found/i },
  { service: 'Unbounce', status: 'conditional', cname: /\.unbounce\.com|unbouncepages\.com/, body: /The requested URL was not found/i, claim: 'Only works when CNAME exists but no project was created (rare)' },
  { service: 'Tilda', status: 'conditional', cname: /\.tilda\.ws/, body: /Please renew your subscription/i },
  { service: 'Strikingly', status: 'conditional', cname: /\.s\.strikinglydns\.com|\.strikingly\.com/, body: /page not found/i },
  { service: 'Intercom', status: 'conditional', cname: /\.custom\.intercom\.help/, body: /This page is reserved for/i },
  { service: 'HubSpot', status: 'conditional', cname: /\.hs-sites\.com|\.hubspot\.net/, body: /Domain not found/i },
  { service: 'Wix', status: 'conditional', cname: /\.wixdns\.net/, body: /Error ConnectYourDomain/i },
  { service: 'Bitbucket', status: 'conditional', cname: /\.bitbucket\.io/, body: /Repository not found/i },
  { service: 'Cargo', status: 'conditional', cname: /\.cargocollective\.com/, body: /404 Not Found/i },
  { service: 'Desk', status: 'conditional', cname: /\.desk\.com/, body: /Sorry, We Couldn't Find That Page/i },
  { service: 'Teamwork', status: 'conditional', cname: /\.teamwork\.com/, body: null },
  { service: 'SmugMug', status: 'conditional', cname: /\.smugmug\.com/, body: null },
  { service: 'GetResponse', status: 'conditional', cname: /\.gr8\.com|\.getresponse\.com/, body: null },
  { service: 'Kinsta', status: 'conditional', cname: /\.kinsta\.cloud/, body: null },
];

// CNAME patterns for services confirmed NOT VULNERABLE — skip entirely (zero false positives)
const TAKEOVER_SKIP_CNAMES = [
  /\.cloudfront\.net$/i,           // CloudFront: ACM cert ownership proof required since 2022
  /\.firebaseapp\.com$/i,          // Firebase: TXT record verification required
  /\.web\.app$/i,                  // Firebase Hosting
  /\.pages\.dev$/i,                // Cloudflare Pages: domain verification required
  /\.r2\.dev$/i,                   // Cloudflare R2
  /\.storage\.googleapis\.com$/i,  // GCS: bucket tied to project billing
  /\.run\.app$/i,                  // Cloud Run: IAM-gated
  /\.fly\.dev$/i,                  // Fly.io: DNS verification required
  /\.onrender\.com$/i,             // Render: dashboard verification step
  /\.freshdesk\.com$/i,            // Freshdesk: domain verification now required
];

// ── service-specific deep verification for conditional services ──
async function verifyConditionalTakeover(svc, sub, cname) {
  const v = svc.verify;

  // Fastly: MAP domains are never claimable; generic fastly.net needs parent check
  if (v === 'fastly') {
    if (/\.map\.fastly\.net$/i.test(cname))
      return { ok: false, note: 'MAP domain — parent org registered on Fastly (not claimable)' };
    const parent = sub.split('.').slice(-2).join('.');
    try {
      const { stdout } = await execFileP('dig', [parent, 'CNAME', '+short'], { encoding: 'utf8', timeout: 5000 });
      if (/fastly/i.test(stdout))
        return { ok: false, note: 'Parent domain is Fastly customer — domain reservation blocks claim' };
    } catch {}
    return { ok: true, note: 'Generic fastly.net CNAME — may be claimable (needs manual Fastly account test)' };
  }

  // Azure App Service: check for asuid TXT record (blocks takeover when present)
  if (v === 'azure_asuid') {
    try {
      const { stdout } = await execFileP('dig', [`asuid.${sub}`, 'TXT', '+short'], { encoding: 'utf8', timeout: 8000 });
      if (stdout.trim().length > 10)
        return { ok: false, note: `asuid TXT record exists (${stdout.trim().slice(0, 40)}…) — Azure domain verification blocks claim` };
    } catch {}
    return { ok: true, note: 'No asuid TXT record — App Service name may be reclaimable' };
  }

  // Azure generic (CDN, Front Door, etc) — check resource NXDOMAIN
  if (v === 'azure_generic') {
    try {
      const { stdout } = await execFileP('dig', [cname, 'A', '+short'], { encoding: 'utf8', timeout: 8000 });
      if (!stdout.trim() || /NXDOMAIN/i.test(stdout))
        return { ok: true, note: 'Azure resource NXDOMAIN — profile name may be reclaimable' };
    } catch {}
    return { ok: false, note: 'Azure resource still resolves — not a dangling record' };
  }

  // GitHub Pages: check org-level domain verification via TXT record
  if (v === 'github') {
    try {
      const domain = sub.split('.').slice(-2).join('.');
      const { stdout } = await execFileP('dig', [`_github-pages-challenge-*.${domain}`, 'TXT', '+short'], { encoding: 'utf8', timeout: 8000 });
      if (stdout.trim())
        return { ok: false, note: 'GitHub org-level domain verification TXT record found — blocked' };
    } catch {}
    const ghUser = cname.replace(/\.github\.io\.?$/, '');
    return { ok: true, note: `GitHub user/org "${ghUser}" — check if username is available or repo has no CNAME file` };
  }

  // Netlify: try to detect if the site name is reclaimable
  if (v === 'netlify') {
    return { ok: true, note: 'Netlify domain — claim by deploying site + adding custom domain (needs manual test)' };
  }

  // Vercel: try to detect if project is truly deleted
  if (v === 'vercel') {
    return { ok: true, note: 'Vercel domain — claim by deploying project + adding domain (needs manual test)' };
  }

  // Pantheon, Zendesk, Tumblr — can't auto-verify, mark as needs manual check
  if (['pantheon', 'zendesk', 'tumblr'].includes(v)) {
    return { ok: true, note: `${svc.service} — likely claimable but needs manual registration test` };
  }

  return { ok: true, note: 'Conditional — needs manual verification' };
}

// ── NS takeover: check if subdomain NS records point to unregistered domains ──
async function checkNSTakeover(sub) {
  try {
    const { stdout } = await execFileP('dig', [sub, 'NS', '+short'], { encoding: 'utf8', timeout: 10000 });
    const nsRecords = stdout.trim().split('\n').map(l => l.trim().replace(/\.$/, '')).filter(Boolean);
    if (nsRecords.length === 0) return null;

    for (const ns of nsRecords) {
      if (!ns.includes('.')) continue;
      try {
        const { stdout: aRes } = await execFileP('dig', [ns, 'A', '+short'], { encoding: 'utf8', timeout: 5000 });
        if (!aRes.trim() || /NXDOMAIN/i.test(aRes)) {
          const nsDomain = ns.split('.').slice(-2).join('.');
          try {
            const { stdout: whoisRes } = await execFileP('dig', [nsDomain, 'SOA', '+short'], { encoding: 'utf8', timeout: 5000 });
            if (!whoisRes.trim() || /NXDOMAIN/i.test(whoisRes)) {
              return {
                type: 'NS', ns, nsDomain,
                note: `NS record points to NXDOMAIN nameserver "${ns}" — domain "${nsDomain}" may be registerable for full zone control`,
              };
            }
          } catch {}
        }
      } catch {}
    }
  } catch {}
  return null;
}

async function runTakeoverCheck(cycleNewSubs, programs) {
  if (cycleNewSubs.length === 0) return { checked: 0, vulnerable: 0, findings: [] };
  const taskStart = Date.now();
  log('[takeover] Checking ' + cycleNewSubs.length + ' new subdomain(s) for takeover…');

  const takeoverFile = path.join(BASELINES_DIR, '_takeover-findings.json');
  const existingFindings = existsSync(takeoverFile) ? JSON.parse(readFileSync(takeoverFile, 'utf8')) : [];
  const knownSubs = new Set(existingFindings.map(f => f.sub));

  const programMap = new Map();
  for (const p of programs) {
    for (const d of (p.domains || [])) {
      programMap.set(d.replace(/^\*\./, '').toLowerCase(), p);
    }
  }

  const findings = [];
  let checked = 0, skippedPatched = 0;

  for (const sub of cycleNewSubs) {
    if (shuttingDown) break;
    checked++;

    try {
      // ── Stage 1: resolve CNAME chain ──
      const { stdout } = await execFileP('dig', [sub, 'CNAME', '+short'], { encoding: 'utf8', timeout: 10000 });
      const cname = stdout.trim().replace(/\.$/, '');

      // ── Stage 1b: NS takeover check (even without CNAME) ──
      if (!cname || !cname.includes('.')) {
        const nsHit = await checkNSTakeover(sub);
        if (nsHit) {
          let prog = null;
          for (const [d, p] of programMap) { if (sub.endsWith(d)) { prog = p; break; } }
          const finding = {
            sub, cname: nsHit.ns, service: 'NS Takeover', evidence: nsHit.note,
            claimable: true, verifyNote: nsHit.note, status: 'vulnerable', claim: `Register domain "${nsHit.nsDomain}" for full DNS zone control`,
            program: prog?.name || 'unknown', platform: prog?.platform || '', max_payout: prog?.max_payout || 0,
            found: new Date().toISOString(),
          };
          findings.push(finding);
          if (!knownSubs.has(sub)) { knownSubs.add(sub); existingFindings.push(finding); writeFileSync(takeoverFile, JSON.stringify(existingFindings, null, 2)); }
          log(`[takeover] 🔥 NS TAKEOVER: ${sub} → NS ${nsHit.ns} — domain "${nsHit.nsDomain}" appears unregistered`);
        }
        continue;
      }
      if (cname.includes(';')) continue;

      // ── Stage 2: skip services confirmed NOT VULNERABLE ──
      let isPatched = false;
      for (const skip of TAKEOVER_SKIP_CNAMES) {
        if (skip.test(cname)) { isPatched = true; break; }
      }
      if (isPatched) { skippedPatched++; continue; }

      // ── Stage 3: match against known takeover-vulnerable services ──
      let svc = null;
      for (const s of TAKEOVER_SERVICES) {
        if (s.cname.test(cname)) { svc = s; break; }
      }
      if (!svc) continue;

      // ── Stage 4: DNS resolution check ──
      let isDangling = false;
      let evidence = '';
      try {
        const { stdout: aResult } = await execFileP('dig', [cname, 'A', '+short'], { encoding: 'utf8', timeout: 10000 });
        if (!aResult.trim() || /NXDOMAIN/i.test(aResult)) {
          isDangling = true;
          evidence = 'NXDOMAIN';
        }
      } catch { isDangling = true; evidence = 'DNS failure'; }

      // ── Stage 5: HTTP body fingerprint ──
      if (!isDangling && svc.body) {
        for (const proto of ['https', 'http']) {
          try {
            const { body } = await httpGet(`${proto}://${sub}`, {}, 10000, 1);
            if (svc.body.test(body)) {
              isDangling = true;
              evidence = body.match(svc.body)?.[0] || 'fingerprint match';
              break;
            }
          } catch {}
        }
      }
      if (!isDangling) continue;

      // ── Stage 6: verify DNS chain is reachable (NXDOMAIN + ENOTFOUND = broken) ──
      let claimable = true;
      let verifyNote = '';

      if (evidence === 'NXDOMAIN' || evidence === 'DNS failure') {
        try {
          await httpGet(`http://${sub}`, {}, 5000, 1);
        } catch (e) {
          if (/ENOTFOUND|EAI_AGAIN/.test(e?.message || '')) {
            claimable = false;
            verifyNote = 'DNS chain broken — CNAME target NXDOMAIN and host unreachable';
          }
        }
      }

      // ── Stage 7: service-specific deep verification for conditional services ──
      if (claimable && svc.status === 'conditional') {
        const result = await verifyConditionalTakeover(svc, sub, cname);
        claimable = result.ok;
        verifyNote = result.note;
      }

      // ── Stage 8: record finding ──
      let prog = null;
      for (const [d, p] of programMap) { if (sub.endsWith(d)) { prog = p; break; } }
      const finding = {
        sub, cname, service: svc.service, evidence,
        claimable, verifyNote: verifyNote || (svc.claim || ''),
        status: svc.status, claim: svc.claim || '',
        program: prog?.name || 'unknown', platform: prog?.platform || '',
        max_payout: prog?.max_payout || 0, found: new Date().toISOString(),
      };
      findings.push(finding);

      if (!knownSubs.has(sub)) {
        knownSubs.add(sub);
        existingFindings.push(finding);
        writeFileSync(takeoverFile, JSON.stringify(existingFindings, null, 2));
      }

      if (claimable) {
        const tier = svc.status === 'vulnerable' ? 'VERIFIED' : 'LIKELY';
        log(`[takeover] 🔥 ${tier}: ${sub} → ${cname} (${svc.service}, ${evidence}) — ${svc.claim || ''}`);
      } else {
        log(`[takeover] ⚠ DANGLING (not claimable): ${sub} → ${cname} (${svc.service}) — ${verifyNote}`);
      }
    } catch { /* skip sub */ }
  }

  const elapsed = ((Date.now() - taskStart) / 1000).toFixed(1);
  const claimableCount = findings.filter(f => f.claimable).length;
  const danglingCount = findings.filter(f => !f.claimable).length;
  log(`[takeover] Done — checked ${checked}, skipped ${skippedPatched} patched services, verified claimable: ${claimableCount}, dangling: ${danglingCount} (${elapsed}s)`);

  return { checked, vulnerable: claimableCount, dangling: danglingCount, findings };
}

// ══════════════════════════════════════════════════════════════
// DAILY TASK: GITHUB CODE LEAK SEARCH
// ══════════════════════════════════════════════════════════════

async function runGithubLeakSearch(programs) {
  if (!GH_TOKEN) { log('[github-leak] Skipped — no GITHUB_TOKEN'); return { searched: 0, newLeaks: 0 }; }

  const taskStart = Date.now();
  const BASELINE_FILE = path.join(BASELINES_DIR, '_github-leaks.json');
  let baseline = {};
  if (existsSync(BASELINE_FILE)) {
    try { baseline = JSON.parse(readFileSync(BASELINE_FILE, 'utf8')); } catch { baseline = {}; }
  }

  log('[github-leak] Searching GitHub for code leaks across ' + programs.length + ' programs…');

  let searched = 0;
  let totalNew = 0;
  const allFindings = [];

  for (const p of programs) {
    if (shuttingDown) break;
    const domain = (p.domains || [])[0];
    if (!domain) continue;

    searched++;
    const query = encodeURIComponent(`"${domain}" NOT site:${domain}`);

    try {
      const { status, body } = await httpsGet(
        `https://api.github.com/search/code?q=${query}&per_page=10`,
        {
          Authorization: `token ${GH_TOKEN}`,
          'User-Agent': 'python-requests/2.31.0',
          Accept: 'application/vnd.github.v3+json',
        },
        15000
      );

      if (status === 200) {
        const data = JSON.parse(body);
        const items = data.items || [];
        const knownUrls = baseline[domain] || [];
        const knownSet = new Set(knownUrls);
        const newItems = items.filter(it => !knownSet.has(it.html_url));

        if (newItems.length > 0) {
          totalNew += newItems.length;
          allFindings.push({ program: p, domain, items: newItems });
          baseline[domain] = [...knownUrls, ...newItems.map(it => it.html_url)];
        }
      } else if (status === 403 || status === 429) {
        warn('[github-leak] Rate limited — stopping search');
        break;
      }
    } catch { /* skip */ }

    await sleep(2200);
  }

  // save baseline
  writeFileSync(BASELINE_FILE, JSON.stringify(baseline, null, 2));

  const elapsed = ((Date.now() - taskStart) / 1000).toFixed(1);
  log(`[github-leak] Done — searched ${searched} programs, ${totalNew} new leak(s) (${elapsed}s)`);
  return { searched, newLeaks: totalNew };
}

// ══════════════════════════════════════════════════════════════
// DAILY TASK: CSP HEADER MINING
// ══════════════════════════════════════════════════════════════

const CSP_COMMON_CDNS = new Set([
  'googleapis.com', 'cloudflare.com', 'amazonaws.com', 'gstatic.com',
  'google.com', 'googletagmanager.com', 'google-analytics.com', 'doubleclick.net',
  'facebook.com', 'facebook.net', 'fbcdn.net', 'twitter.com',
  'jquery.com', 'jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com',
  'bootstrapcdn.com', 'fontawesome.com', 'fonts.googleapis.com',
  'youtube.com', 'ytimg.com', 'linkedin.com', 'stripe.com',
  'sentry.io', 'intercom.io', 'zendesk.com', 'hotjar.com',
  'newrelic.com', 'nr-data.net', 'segment.com', 'segment.io',
  'optimizely.com', 'akamai.net', 'akamaized.net', 'cloudfront.net',
  'fastly.net', 'maxcdn.com', 'stackpath.com', 'w3.org',
]);

function parseCspDomains(cspHeader) {
  const directives = ['connect-src', 'script-src', 'img-src', 'font-src', 'frame-src', 'default-src', 'style-src', 'media-src'];
  const found = new Map();

  for (const directive of directives) {
    const re = new RegExp(`${directive}\\s+([^;]+)`, 'i');
    const match = cspHeader.match(re);
    if (!match) continue;

    const tokens = match[1].trim().split(/\s+/);
    for (const token of tokens) {
      const cleaned = token.replace(/^['"].*['"]$/, '').replace(/^\*\./, '').replace(/^https?:\/\//, '').replace(/[/:].*/,'');
      if (!cleaned || !cleaned.includes('.') || cleaned.startsWith("'") || cleaned === '*') continue;
      const rootDomain = cleaned.split('.').slice(-2).join('.');
      if (CSP_COMMON_CDNS.has(rootDomain) || CSP_COMMON_CDNS.has(cleaned)) continue;
      found.set(cleaned, directive);
    }
  }
  return found;
}

function httpGet(url, headers = {}, timeout = 10000, maxRedirects = 3) {
  return new Promise((resolve) => {
    if (maxRedirects <= 0) return resolve({ status: 0, headers: {}, body: '' });
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      hostname: u.hostname,
      path: u.pathname + u.search,
      method: 'GET',
      headers: { 'User-Agent': 'python-requests/2.31.0', ...headers},
      timeout,
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        let loc = res.headers.location;
        if (loc.startsWith('/')) loc = `${u.protocol}//${u.hostname}${loc}`;
        res.resume();
        return httpGet(loc, headers, timeout, maxRedirects - 1).then(resolve);
      }
      let body = '';
      res.on('data', c => { body += c; if (body.length > 200000) res.destroy(); });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      res.on('error', () => resolve({ status: 0, headers: res.headers || {}, body }));
    });
    req.on('error', () => resolve({ status: 0, headers: {}, body: '' }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, headers: {}, body: '' }); });
    req.end();
  });
}

async function runCspMining(programs) {
  const taskStart = Date.now();
  const BASELINE_FILE = path.join(BASELINES_DIR, '_csp-domains.json');
  let baseline = {};
  if (existsSync(BASELINE_FILE)) {
    try { baseline = JSON.parse(readFileSync(BASELINE_FILE, 'utf8')); } catch { baseline = {}; }
  }

  log('[csp-mining] Scanning CSP headers for ' + programs.length + ' programs…');

  let scanned = 0;
  let totalNewDomains = 0;
  const allFindings = [];

  for (const p of programs) {
    if (shuttingDown) break;
    const domain = (p.domains || [])[0];
    if (!domain) continue;

    scanned++;

    try {
      const { status, headers } = await httpGet(`https://${domain}`, {}, 10000, 3);
      const csp = headers['content-security-policy'] || '';
      if (!csp) continue;

      const cspDomains = parseCspDomains(csp);
      if (cspDomains.size === 0) continue;

      const knownSet = new Set(baseline[domain] || []);
      const newDomains = [];
      for (const [d, directive] of cspDomains) {
        if (!knownSet.has(d)) {
          knownSet.add(d);
          newDomains.push({ domain: d, directive });
        }
      }

      baseline[domain] = [...knownSet];

      if (newDomains.length > 0) {
        totalNewDomains += newDomains.length;
        allFindings.push({ program: p, domain, newDomains });
      }
    } catch { /* skip */ }

    await sleep(1000);
  }

  writeFileSync(BASELINE_FILE, JSON.stringify(baseline, null, 2));

  if (totalNewDomains > 0) {
  }

  const elapsed = ((Date.now() - taskStart) / 1000).toFixed(1);
  log(`[csp-mining] Done — scanned ${scanned} programs, ${totalNewDomains} new CSP domain(s) (${elapsed}s)`);
  return { scanned, newDomains: totalNewDomains };
}

// ══════════════════════════════════════════════════════════════
// DAILY TASK: PASTE MONITORING
// ══════════════════════════════════════════════════════════════

async function runPasteMonitoring(programs) {
  const taskStart = Date.now();
  const BASELINE_FILE = path.join(BASELINES_DIR, '_paste-finds.json');
  let baseline = {};
  if (existsSync(BASELINE_FILE)) {
    try { baseline = JSON.parse(readFileSync(BASELINE_FILE, 'utf8')); } catch { baseline = {}; }
  }

  log('[paste-monitor] Searching paste sites for ' + programs.length + ' programs…');

  let searched = 0;
  let totalNew = 0;
  const allFindings = [];

  for (const p of programs) {
    if (shuttingDown) break;
    const domain = (p.domains || [])[0];
    if (!domain) continue;

    searched++;

    try {
      const { status, body } = await httpsGet(
        `https://psbdmp.ws/api/v3/search/${encodeURIComponent(domain)}`,
        { 'User-Agent': 'bugbounty-recon/1.0' },
        15000
      );

      if (status === 200 && body) {
        let data;
        try { data = JSON.parse(body); } catch { continue; }

        const pastes = Array.isArray(data) ? data : (data.data || []);
        const knownIds = new Set(baseline[domain] || []);
        const newPastes = [];

        for (const paste of pastes) {
          const id = paste.id || paste.key || '';
          if (!id || knownIds.has(id)) continue;
          knownIds.add(id);
          newPastes.push({
            id,
            url: paste.url || `https://pastebin.com/${id}`,
            time: paste.time || paste.date || '',
          });
        }

        baseline[domain] = [...knownIds];

        if (newPastes.length > 0) {
          totalNew += newPastes.length;
          allFindings.push({ program: p, domain, pastes: newPastes });
        }
      }
    } catch { /* skip */ }

    await sleep(2200);
  }

  writeFileSync(BASELINE_FILE, JSON.stringify(baseline, null, 2));


  const elapsed = ((Date.now() - taskStart) / 1000).toFixed(1);
  log(`[paste-monitor] Done — searched ${searched} programs, ${totalNew} new paste(s) (${elapsed}s)`);
  return { searched, newPastes: totalNew };
}

function escHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function formatDuration(ms) {
  const s = Math.floor(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

// ══════════════════════════════════════════════════════════════
// MAIN LOOP — run one cycle, sleep until next day, repeat
// ══════════════════════════════════════════════════════════════

async function main() {
  log('═══════════════════════════════════════════════════════════');
  log('  CONTINUOUS RECON — subdomain monitoring');
  log('═══════════════════════════════════════════════════════════');

  const programs = loadPrograms();
  const allDomains = buildDomainList(programs);

  log(`Loaded ${programs.length} programs, ${allDomains.length} domains`);
  log(`API keys: GitHub=${GH_TOKEN ? 'yes' : 'no'} ST=${ST_KEY ? 'yes' : 'no'} VT=${VT_KEY ? 'yes' : 'no'} Shodan=${SH_KEY ? 'yes' : 'no'} Chaos=${CHAOS_KEY ? 'yes' : 'no'}`);
  log(`Telegram: ${TG_TOKEN && TG_CHAT ? 'configured' : 'NOT configured'}`);

  // check tools
  const tools = ['subfinder', 'dnsx', 'httpx', 'github-subdomains'];
  for (const t of tools) {
    const ok = await checkTool(t);
    log(`  ${ok ? '✓' : '✗'} ${t}`);
  }

  log(`Cycle start hour: ${CYCLE_HOUR}:00 UTC`);
  log('');

  while (!shuttingDown) {
    await runCycle(programs);

    if (shuttingDown) break;

    // Friday (or first run) → trigger weekly deep recon to build baselines
    const WEEKLY_BASELINE_FLAG = path.join(HERE, '.weekly-run-done');
    const isFirstWeekly = !existsSync(WEEKLY_BASELINE_FLAG);
    const today = new Date();
    if (today.getUTCDay() === 5 || isFirstWeekly) {
      log(isFirstWeekly ? 'First run — launching weekly deep recon to build baselines…' : 'Friday — launching weekly deep recon…');
      await sendTelegram(`📅 <b>Weekly Deep Recon Started</b>\n\n⏱ ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC\nThis may take several hours…`);
      try {
        const weeklyScript = path.join(HERE, 'weekly-recon.mjs');
        if (existsSync(weeklyScript)) {
          const totalBaselineBefore = countTotalBaseline();
          const { execFile: execFileCb } = await import('node:child_process');
          await new Promise((resolve) => {
            const child = execFileCb(process.execPath, [weeklyScript], {
              cwd: HERE,
              timeout: 24 * 60 * 60 * 1000,
              stdio: ['ignore', 'pipe', 'pipe'],
            }, async (err) => {
              if (err) warn('Weekly recon error:', err.message);
              else {
                log('Weekly recon completed');
                if (isFirstWeekly) writeFileSync(WEEKLY_BASELINE_FLAG, new Date().toISOString());
                appendWeeklyToMd(logDate());
                const totalBaselineAfter = countTotalBaseline();
                const weeklyNew = totalBaselineAfter - totalBaselineBefore;
                const ip = await getPublicIP();
                const mdUrl = ip ? `http://${ip}:3000/reports/${logDate()}.md` : '';
                let wkMsg = `📅 <b>Weekly Deep Recon Complete — ${logDate()}</b>\n\n`;
                wkMsg += `📊 Total baseline: <b>${totalBaselineAfter.toLocaleString()}</b> subdomains\n`;
                wkMsg += `🆕 Weekly found: <b>${weeklyNew.toLocaleString()}</b> new subdomains\n`;
                if (mdUrl) wkMsg += `\n📋 <a href="${mdUrl}">Updated MD Report (Daily + Weekly)</a>`;
                if (ip) wkMsg += `\n📄 <a href="http://${ip}:3000/reports/recon-${logDate()}.html">Full HTML Report</a>`;
                await sendTelegram(wkMsg);
              }
              resolve();
            });
            child.stdout?.on('data', (d) => process.stdout.write(d));
            child.stderr?.on('data', (d) => process.stderr.write(d));
          });
        } else {
          warn('weekly-recon.mjs not found — skipping weekly tasks');
        }
      } catch (e) {
        warn('Weekly recon failed to launch:', e.message);
      }
    }

    if (shuttingDown) break;

    // calculate sleep until next cycle start
    const now = new Date();
    const next = new Date(now);
    next.setUTCHours(CYCLE_HOUR, 0, 0, 0);
    if (next <= now) next.setUTCDate(next.getUTCDate() + 1);

    const sleepMs = next.getTime() - Date.now();
    log(`Next cycle at ${next.toISOString()} — sleeping ${formatDuration(sleepMs)}`);

    // sleep in 60s chunks so SIGTERM is responsive
    const sleepEnd = Date.now() + sleepMs;
    while (Date.now() < sleepEnd && !shuttingDown) {
      await sleep(Math.min(60000, sleepEnd - Date.now()));
    }
  }

  log('Continuous recon stopped.');
}

main().catch(e => { console.error('[recon] fatal:', e); process.exit(1); });
