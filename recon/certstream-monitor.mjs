#!/usr/bin/env node
// certstream-monitor.mjs — real-time CT log monitoring for bug bounty programs.
// Connects to Certstream WebSocket, watches for new certs matching our program
// watchlist, probes new subdomains with httpx, and alerts via Telegram.
//
// Usage: node recon/certstream-monitor.mjs [--programs programs.json] [--baselines ./baselines]
//
// Env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID (loaded from creds.env automatically)
// Requires: Node.js 22+ (native WebSocket)
import { existsSync, readFileSync, writeFileSync, appendFileSync, mkdirSync, unlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import https from 'node:https';
import path from 'node:path';
import os from 'node:os';

// ── auto-load API keys from creds.env ──
(function loadCredsEnv() {
  const HERE_ = path.dirname(fileURLToPath(import.meta.url));
  for (const f of [process.env.CREDS, path.resolve('creds.env'), path.join(HERE_, 'creds.env')].filter(Boolean)) {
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

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };

const PROGRAMS_FILE = opt('--programs', path.join(HERE, 'programs.json'));
const BASELINES_DIR = opt('--baselines', path.join(HERE, 'baselines'));
const CERTSTREAM_URLS = [
  'wss://certstream.calidog.io',
  'wss://certstream.calidog.io/',   // some proxies treat trailing slash differently
];
let certstreamIdx = 0;
const CERTSTREAM_URL = () => CERTSTREAM_URLS[certstreamIdx % CERTSTREAM_URLS.length];
const BATCH_INTERVAL_MS = 5 * 60 * 1000;
const STATS_INTERVAL_MS = 60 * 60 * 1000;
const CRTSH_POLL_INTERVAL_MS = 10 * 60 * 1000; // poll crt.sh every 10 min as fallback
const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const TG_CHAT = process.env.TELEGRAM_CHAT_ID;

mkdirSync(BASELINES_DIR, { recursive: true });
const LOGS_DIR = path.join(HERE, 'logs');
mkdirSync(LOGS_DIR, { recursive: true });

const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);
const logDate = () => new Date().toISOString().slice(0, 10);
function writeLog(line) {
  try { appendFileSync(path.join(LOGS_DIR, `certstream-${logDate()}.log`), line + '\n'); } catch {}
}
const log = (...a) => { const msg = `[${ts()}] ${a.join(' ')}`; console.log(msg); writeLog(msg); };
const logErr = (...a) => { const msg = `[${ts()}] ERROR: ${a.join(' ')}`; console.error(msg); writeLog(msg); };

// ── load watchlist ──
if (!existsSync(PROGRAMS_FILE)) { logErr(`programs file not found: ${PROGRAMS_FILE}`); process.exit(1); }
const programsData = JSON.parse(readFileSync(PROGRAMS_FILE, 'utf8'));
const programs = programsData.programs || [];

// domain → program info lookup (supports matching against SAN suffixes)
const domainMap = new Map();
for (const prog of programs) {
  for (const d of prog.domains) {
    domainMap.set(d.toLowerCase(), prog);
  }
}
const watchedDomains = [...domainMap.keys()].sort((a, b) => b.length - a.length);

log(`Loaded ${programs.length} programs, watching ${watchedDomains.length} domains`);

// ── baseline management (shared atomic writer — see baseline.mjs) ──
import { loadBaseline as _loadBaseline, mergeBaseline } from '../lib/baseline.mjs';
import { feedLive } from '../monitor/monitor-feed.mjs';   // item 41: monitor → hunt queue
const loadBaseline = (domain) => _loadBaseline(BASELINES_DIR, domain);

// ── domain matching ──
function matchDomain(san) {
  const s = san.toLowerCase().replace(/^\*\./, '');
  for (const wd of watchedDomains) {
    if (s === wd || s.endsWith('.' + wd)) return wd;
  }
  return null;
}

// ── Telegram ──
function sendTelegram(text) {
  if (!TG_TOKEN || !TG_CHAT) { log('Telegram not configured, skipping alert'); return; }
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
      if (res.statusCode !== 200) logErr(`Telegram API ${res.statusCode}: ${body.slice(0, 200)}`);
    });
  });
  req.on('error', (e) => logErr('Telegram request failed:', e.message));
  req.write(payload);
  req.end();
}

// Telegram rejects anything over 4096 characters with HTTP 400, and the alert used
// to be built as one line per subdomain. So the batches that mattered most — one
// flush carried 1,427 new subs / 1,188 live — were rejected whole and never reached
// the phone, while only tiny finds got through. Split on line boundaries instead,
// and cap the burst so one huge batch cannot flood the chat.
const TG_LIMIT = 3900;        // 4096 minus headroom for header/footer
// Every new subdomain should be named in the chat, so this is sized to cover even
// the largest batch seen so far (1,427 subs in one flush ~= 15 messages) rather
// than truncating it. It stays a cap only as a safety valve against a pathological
// batch, and Telegram's group limit is ~20 messages/min so 15 x 1.2s is well clear.
const TG_MAX_MESSAGES = Number(process.env.CT_TG_MAX_MESSAGES || 15);

function sendTelegramAsync(text) {
  return new Promise((resolve) => {
    if (!TG_TOKEN || !TG_CHAT) { log('Telegram not configured, skipping alert'); resolve(false); return; }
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
        if (res.statusCode !== 200) { logErr(`Telegram API ${res.statusCode}: ${body.slice(0, 200)}`); resolve(false); }
        else resolve(true);
      });
    });
    req.on('error', (e) => { logErr('Telegram request failed:', e.message); resolve(false); });
    req.write(payload);
    req.end();
  });
}

async function sendTelegramLines(header, lines, footer) {
  const chunks = [];
  let cur = [];
  let len = 0;
  for (const line of lines) {
    if (len + line.length + 1 > TG_LIMIT && cur.length) { chunks.push(cur); cur = []; len = 0; }
    cur.push(line);
    len += line.length + 1;
  }
  if (cur.length) chunks.push(cur);
  if (chunks.length === 0) return;

  const shown = chunks.slice(0, TG_MAX_MESSAGES);
  const dropped = chunks.slice(TG_MAX_MESSAGES)
    .reduce((n, c) => n + c.filter(l => l.trimStart().startsWith('+ ')).length, 0);

  let sent = 0;
  for (let i = 0; i < shown.length; i++) {
    const part = shown.length > 1 ? ` (${i + 1}/${shown.length})` : '';
    let body = `${header}${part}\n\n${shown[i].join('\n')}`;
    if (i === shown.length - 1) {
      if (dropped > 0) body += `\n…and ${dropped} more — full list in hunt-feed/live.jsonl`;
      body += `\n\n${footer}`;
    }
    if (await sendTelegramAsync(body)) sent++;
    if (i < shown.length - 1) await new Promise(r => setTimeout(r, 1200));
  }
  log(`Telegram: sent ${sent}/${shown.length} message(s)${dropped ? `, ${dropped} sub(s) listed on disk only` : ''}`);
}

// ── priority tag ──
function priorityTag(payout) {
  if (payout >= 50000) return '🔴 HIGH';
  if (payout >= 10000) return '🟠 MEDIUM';
  if (payout >= 5000) return '🟡 LOW';
  return '🟢 ENTRY';
}

function fmtPayout(n) {
  return '$' + n.toLocaleString('en-US');
}

// ── probing ──────────────────────────────────────────────────────────────────
// Returns host → { code, title, len, srv }. The old version captured only the
// status code, which is too coarse to tell a catch-all apart from a real host
// (everything is "200"), so title/length/server come back too.
function probeHosts(hosts) {
  const results = new Map();
  if (hosts.length === 0) return results;
  const tmpFile = path.join(os.tmpdir(), `certstream-probe-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.txt`);
  try {
    writeFileSync(tmpFile, hosts.join('\n') + '\n');
    const out = execFileSync('httpx', [
      '-l', tmpFile, '-silent', '-t', '30', '-timeout', '8',
      '-status-code', '-title', '-content-length', '-web-server', '-no-color', '-json',
    ], { encoding: 'utf8', timeout: 120000, maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
    for (const line of out.split(/\r?\n/).filter(l => l.trim())) {
      try {
        const j = JSON.parse(line);
        const host = String(j.input || j.host || '').replace(/^https?:\/\//, '').replace(/\/+$/, '').replace(/:\d+$/, '');
        if (!host) continue;
        results.set(host, {
          code: String(j.status_code || '?'),
          title: j.title || '',
          len: Number(j.content_length) || 0,
          srv: j.webserver || '',
        });
      } catch { /* skip malformed line */ }
    }
  } catch (e) {
    logErr(`probe failed: ${(e.message || 'unknown').slice(0, 120)}`);
  } finally {
    try { unlinkSync(tmpFile); } catch { /* best effort */ }
  }
  return results;
}

// Back-compat shim: callers that only want the status code per host.
function probeSubdomains(subs) {
  const rich = probeHosts(subs);
  const flat = new Map();
  for (const s of subs) flat.set(s, rich.has(s) ? rich.get(s).code : '?');
  return flat;
}

// ── catch-all (wildcard) detection ───────────────────────────────────────────
// A domain can be a catch-all AND still host one genuinely distinct service, and
// that distinct host is precisely the one worth finding. So nothing is ever
// collapsed as a batch: every new host is probed, compared against the catch-all
// response individually, and dropped only on positive evidence that it IS that
// response. Anything we cannot confidently match is kept.
const CT_RAW = process.env.CT_RAW === '1';
const CT_CATCHALL_MIN = Number(process.env.CT_CATCHALL_MIN || 3);
const SSO_TITLE_RE = /sign.?in|log.?in|accounts|sso|auth|okta|saml|adfs|single sign/i;

function nonExistentHost(domain) {
  return `zz${Math.random().toString(36).slice(2, 12)}-nx.${domain}`;
}

// Two never-existed names; both must answer identically or we treat the domain as
// not a catch-all. One sample could be a fluke, and a wrong fingerprint would make
// us discard real hosts.
function detectCatchAll(domain) {
  const probes = [nonExistentHost(domain), nonExistentHost(domain)];
  const res = probeHosts(probes);
  const a = res.get(probes[0]);
  const b = res.get(probes[1]);
  if (!a || !b) return null;                                   // no answer → not a catch-all
  if (a.code !== b.code) return null;
  if ((a.title || '') !== (b.title || '')) return null;
  if (Math.abs(a.len - b.len) > Math.max(32, b.len * 0.01)) return null;
  const fp = { ...a, isSso: SSO_TITLE_RE.test(a.title || '') };
  log(`  [catch-all] ${domain} answers wildcards: code=${fp.code} len=${fp.len} title=${JSON.stringify(fp.title || null)}${fp.isSso ? ' (SSO — will keep everything)' : ''}`);
  return fp;
}

// true == this host is just the catch-all answering. Default is false (keep).
function isCatchAllResponse(rec, fp) {
  if (!fp || fp.isSso) return false;              // no fingerprint, or indistinguishable
  if (!rec) return false;                          // never probed → keep
  if (rec.code === '?' || rec.code === '???') return false;
  if (String(rec.code) !== String(fp.code)) return false;   // different status → keep

  const t = (rec.title || '').trim();
  const ft = (fp.title || '').trim();

  if (SSO_TITLE_RE.test(t)) return false;          // login-protected app → keep

  if (t && ft) {
    if (t === ft) return true;                     // identical title → catch-all
    // an error/rate-limit variant of the same branded catch-all page
    const brand = ft.split(/[\s|—–\-:]+/).find(w => w.length > 3 && !/^(the|and|for|with|from)$/i.test(w)) || '';
    if (brand && /too many|rate.?limit|error|forbidden|not found|unavailable|maintenance/i.test(t)
        && t.toLowerCase().includes(brand.toLowerCase())) return true;
    return false;                                  // different title → unique content → keep
  }
  if (t && !ft) return false;                      // host has a title, catch-all does not → keep

  // Neither side has a title (the common case for API/JSON hosts), so fall back to
  // body size + server. Both must line up before we drop anything.
  if ((rec.srv || '') !== (fp.srv || '')) return false;
  if (!rec.len && !fp.len) return false;           // no size info → keep
  return Math.abs(rec.len - fp.len) <= Math.max(32, fp.len * 0.01);
}

// ── alert batching ──
// pendingAlerts: Map<rootDomain, {prog, subs: Set<string>}>
const pendingAlerts = new Map();

function addPending(rootDomain, subdomain) {
  const prog = domainMap.get(rootDomain);
  if (!prog) return;
  if (!pendingAlerts.has(rootDomain)) {
    pendingAlerts.set(rootDomain, { prog, subs: new Set() });
  }
  pendingAlerts.get(rootDomain).subs.add(subdomain);
}

// ── per-day findings file ────────────────────────────────────────────────────
// A dated record of what CT discovery turned up AFTER catch-all filtering, so there
// is a standing worklist of hosts worth hunting that have not been hunted yet.
// The JSON is the store (dedupes across the day's many flushes and survives a
// restart); the Markdown is regenerated from it so it stays grouped and sorted.
const CT_DAILY_DIR = path.join(HERE, 'reports', 'ct-daily');

function renderCtDaily(store) {
  const all = Object.entries(store.hosts);
  const byProgram = new Map();
  for (const [host, r] of all) {
    if (!byProgram.has(r.program)) byProgram.set(r.program, { payout: r.payout, platform: r.platform, rows: [] });
    byProgram.get(r.program).rows.push({ host, ...r });
  }
  const progs = [...byProgram.entries()].sort((a, b) => (b[1].payout || 0) - (a[1].payout || 0));
  const pending = all.filter(([, r]) => !r.hunted).length;

  const out = [];
  out.push(`# CT Monitor — new subdomains ${store.date}`);
  out.push('');
  out.push('Found in Certificate Transparency logs, **after catch-all filtering** — these are');
  out.push('the hosts that answered differently from their domain\'s wildcard response.');
  out.push('An unchecked box means it has not been hunted yet.');
  out.push('');
  out.push(`- **${all.length}** host(s) recorded`);
  out.push(`- **${pending}** not yet hunted`);
  out.push(`- **${progs.length}** program(s)`);
  out.push('');

  for (const [name, { payout, platform, rows }] of progs) {
    rows.sort((a, b) => String(a.code).localeCompare(String(b.code)) || a.host.localeCompare(b.host));
    out.push(`## ${name}`);
    out.push('');
    out.push(`*${platform || '?'} · max payout ${payout ? '$' + Number(payout).toLocaleString('en-US') : 'n/a'} · ${rows.length} host(s)*`);
    out.push('');
    for (const r of rows) {
      const bits = ['`' + r.code + '`'];
      if (r.title) bits.push('"' + String(r.title).replace(/"/g, "'").slice(0, 60) + '"');
      if (r.srv) bits.push(r.srv);
      bits.push('found ' + r.found);
      out.push(`- [${r.hunted ? 'x' : ' '}] \`${r.host}\` — ${bits.join(' · ')}`);
    }
    out.push('');
  }

  out.push('---');
  out.push('');
  out.push('Raw feed with full fingerprints: `hunt-feed/live.jsonl`');
  out.push('');
  return out.join('\n');
}

function recordCtDaily(found) {
  if (!found || found.length === 0) return;
  try {
    mkdirSync(CT_DAILY_DIR, { recursive: true });
    const date = logDate();
    const jsonPath = path.join(CT_DAILY_DIR, `${date}.json`);
    const mdPath = path.join(CT_DAILY_DIR, `${date}.md`);

    let store = { date, hosts: {} };
    try {
      const prev = JSON.parse(readFileSync(jsonPath, 'utf8'));
      if (prev && prev.hosts) store = prev;
    } catch { /* first write of the day */ }

    let added = 0;
    for (const f of found) {
      if (store.hosts[f.host]) continue;          // already recorded today
      store.hosts[f.host] = {
        program: f.program, platform: f.platform, payout: f.payout,
        code: f.code, title: f.title || '', srv: f.srv || '',
        found: ts(), hunted: false,
      };
      added++;
    }
    if (added === 0) return;

    writeFileSync(jsonPath, JSON.stringify(store, null, 2));
    writeFileSync(mdPath, renderCtDaily(store));
    log(`  [daily] +${added} host(s) → reports/ct-daily/${date}.md (${Object.keys(store.hosts).length} total today)`);
  } catch (e) {
    logErr(`ct-daily write failed: ${e.message}`);
  }
}

async function flushAlerts() {
  if (pendingAlerts.size === 0) return;

  const entries = [];
  const allNewSubs = [];
  for (const [rd, { prog, subs }] of pendingAlerts) {
    entries.push({ rootDomain: rd, prog, subs: [...subs] });
    allNewSubs.push(...subs);
  }
  pendingAlerts.clear();

  log(`Flushing ${allNewSubs.length} new sub(s) across ${entries.length} domain(s) — probing...`);
  const probed = probeHosts(allNewSubs);

  // Baseline every sub, including ones filtered below, or a catch-all host would be
  // rediscovered and re-alerted on every single sweep.
  for (const entry of entries) {
    try { mergeBaseline(BASELINES_DIR, entry.rootDomain, entry.subs); }
    catch (e) { logErr(`baseline merge failed for ${entry.rootDomain}: ${e.message}`); }
  }

  // One catch-all fingerprint per root domain, reused across all of its subs.
  // Only worth the two extra probes once a domain brings in a few at once; a
  // one-off find is a single line either way.
  const fingerprints = new Map();
  if (!CT_RAW) {
    for (const entry of entries) {
      if (fingerprints.has(entry.rootDomain)) continue;
      fingerprints.set(entry.rootDomain,
        entry.subs.length >= CT_CATCHALL_MIN ? detectCatchAll(entry.rootDomain) : null);
    }
  }

  // Decide per host — never per batch.
  const keptByProgram = new Map();
  const filteredBy = new Map();
  let filtered = 0;
  let totalLive = 0;

  for (const entry of entries) {
    const fp = fingerprints.get(entry.rootDomain) || null;
    for (const sub of entry.subs) {
      const rec = probed.get(sub);
      if (isCatchAllResponse(rec, fp)) {
        filtered++;
        filteredBy.set(entry.rootDomain, (filteredBy.get(entry.rootDomain) || 0) + 1);
        continue;
      }
      const key = entry.prog.name;
      if (!keptByProgram.has(key)) keptByProgram.set(key, { prog: entry.prog, items: [] });
      keptByProgram.get(key).items.push({ sub, rec });
    }
  }

  const lines = [];
  const perProgram = [];
  const ctFound = [];
  let programCount = 0;

  for (const [, { prog, items }] of keptByProgram) {
    if (items.length === 0) continue;
    programCount++;
    perProgram.push({ name: prog.name, count: items.length });
    lines.push(`<b>${escHtml(prog.name)}</b>`);
    const liveForFeed = [];
    for (const { sub, rec } of items) {
      const code = rec ? rec.code : '?';
      lines.push(`  + ${escHtml(sub)}${code && code !== '?' ? ` [${code}]` : ''}`);
      if (code !== '?' && code !== '???' && code !== '0') {
        totalLive++;
        liveForFeed.push({
          url: `https://${sub}`, program: prog.name, platform: prog.platform,
          payout: prog.max_payout, source: 'certstream', code,
          title: (rec && rec.title) || null,
        });
        ctFound.push({
          host: sub, program: prog.name, platform: prog.platform,
          payout: prog.max_payout, code,
          title: (rec && rec.title) || '', srv: (rec && rec.srv) || '',
        });
      }
    }
    lines.push('');
    if (liveForFeed.length) {
      try { feedLive(HERE, liveForFeed); } catch (e) { logErr(`hunt-feed append failed: ${e.message}`); }
    }
  }

  recordCtDaily(ctFound);

  if (filtered > 0) {
    const detail = [...filteredBy.entries()].map(([d, n]) => `${n} on ${d}`).join(', ');
    log(`  [catch-all] Filtered ${filtered}/${allNewSubs.length} as catch-all responses (${detail})`);
  }

  const kept = allNewSubs.length - filtered;

  if (lines.length === 0) {
    log(`Nothing distinct in this batch — all ${allNewSubs.length} matched the catch-all response, no alert sent`);
    stats.totalNewSubs += allNewSubs.length;
    return;
  }

  const header = `🆕 <b>New subdomain(s) found</b> — ${ts()} UTC`;
  const footer = filtered > 0
    ? `Total: ${kept} distinct of ${allNewSubs.length} new (${filtered} catch-all filtered), ${totalLive} live, ${programCount} program(s)`
    : `Total: ${allNewSubs.length} new sub(s), ${totalLive} live, across ${programCount} program(s)`;

  // Big batches get their name list capped, so lead with per-program counts — that
  // always fits, keeping the real scale visible even when individual names are cut.
  const body = kept > 60
    ? ['<b>Summary</b>', ...perProgram.map(p => `  ${escHtml(p.name)} — ${p.count} new`), '', ...lines]
    : lines;

  log(footer);
  sendTelegramLines(header, body, footer).catch(e => logErr('Telegram send failed:', e.message));

  stats.alertsSent++;
  stats.totalNewSubs += allNewSubs.length;
}

function escHtml(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

// ── stats ──
const stats = { certsProcessed: 0, matches: 0, totalNewSubs: 0, alertsSent: 0, startTime: Date.now(), reconnects: 0 };

function logStats() {
  const uptimeH = ((Date.now() - stats.startTime) / 3600000).toFixed(1);
  const src = wsHealthy ? 'WS' : 'crt.sh-poll';
  log(`STATS — uptime: ${uptimeH}h | source: ${src} | certs: ${stats.certsProcessed} | matches: ${stats.matches} | new subs: ${stats.totalNewSubs} | alerts: ${stats.alertsSent} | reconnects: ${stats.reconnects}`);
}

// ── WebSocket connection with auto-reconnect ──
let ws = null;
let reconnectDelay = 1000;
const MAX_RECONNECT_DELAY = 3600000; // 1h: calidog's public firehose accepts the
                                     // socket, sends zero certs and closes at 60s,
                                     // so retry cheaply instead of 240x/day
let shuttingDown = false;
let lastConnectTime = 0;
let wsHealthy = false;  // true only if we received actual cert data
let consecutiveQuickDrops = 0;

function connect() {
  if (shuttingDown) return;
  const url = CERTSTREAM_URL();
  log(`Connecting to ${url}...`);

  try {
    ws = new WebSocket(url);
  } catch (e) {
    logErr('WebSocket constructor failed:', e.message);
    scheduleReconnect();
    return;
  }

  lastConnectTime = Date.now();
  let gotData = false;

  ws.addEventListener('open', () => {
    log('Connected to Certstream');
  });

  ws.addEventListener('message', (event) => {
    try {
      const msg = JSON.parse(typeof event.data === 'string' ? event.data : event.data.toString());
      if (msg.message_type !== 'certificate_update') return;

      if (!gotData) {
        gotData = true;
        wsHealthy = true;
        consecutiveQuickDrops = 0;
        reconnectDelay = 1000;
      }

      stats.certsProcessed++;
      const domains = msg.data?.leaf_cert?.all_domains;
      if (!Array.isArray(domains) || domains.length === 0) return;

      for (const raw of domains) {
        const san = raw.toLowerCase().replace(/^\*\./, '').trim();
        if (!san || san.includes(' ')) continue;

        const rootDomain = matchDomain(san);
        if (!rootDomain) continue;

        stats.matches++;
        const baseline = loadBaseline(rootDomain);
        if (baseline.has(san)) continue;

        log(`NEW: ${san} (matches ${rootDomain})`);
        addPending(rootDomain, san);
      }
    } catch (e) {
      // malformed message, skip silently
    }
  });

  ws.addEventListener('close', (event) => {
    const connDuration = (Date.now() - lastConnectTime) / 1000;
    log(`WebSocket closed (code ${event.code}) after ${connDuration.toFixed(0)}s`);

    if (!gotData && connDuration < 120) {
      consecutiveQuickDrops++;
      wsHealthy = false;
      if (consecutiveQuickDrops >= 3) {
        reconnectDelay = Math.min(reconnectDelay * 2, MAX_RECONNECT_DELAY);
        certstreamIdx++;
        log(`Quick-drop #${consecutiveQuickDrops} — server seems broken, backoff ${reconnectDelay / 1000}s, trying next URL`);
      }
    }

    if (!shuttingDown) scheduleReconnect();
  });

  ws.addEventListener('error', (event) => {
    logErr('WebSocket error:', event.message || 'unknown');
    wsHealthy = false;
  });
}

function scheduleReconnect() {
  stats.reconnects++;
  log(`Reconnecting in ${reconnectDelay / 1000}s...`);
  setTimeout(() => connect(), reconnectDelay);
}

// ── crt.sh fallback poller ──
// When WebSocket is unhealthy, poll crt.sh for recent certs matching our watched domains.
const crtshSeen = new Set();
let crtshActive = false;

// ── CT data sources ──────────────────────────────────────────────────────────
// SecurityTrails was the original poll source, but its free tier answers HTTP 429
// ("exceeded the usage limits for your account"). Polling 30 domains every 10 min
// is ~4.3k requests/day against a far smaller quota, so every poll came back empty
// and the caller counted that as an error. crt.sh is keyless, fast and unmetered,
// so it is primary now; certspotter is only a backstop because its unauthenticated
// limit is 10 req/hour (x-ratelimit-limit: 10), hence the budget below.
const ST_KEY = process.env.SECURITYTRAILS_KEY;
const CT_UA = 'Mozilla/5.0 (compatible; bb-monitor/1.0)';
const CT_MAX_BODY = 24 * 1024 * 1024;
const CT_CURSOR_FILE = path.join(HERE, '.certstream-ct-cursor');
const CT_BATCH = Number(process.env.CT_BATCH || 20);
const CT_DOMAIN_DELAY_MS = Number(process.env.CT_DOMAIN_DELAY_MS || 6000);
const CS_HOURLY_BUDGET = 8;
const CT_SEEN_CAP = 400000;   // bound memory on a 1.9GB box

let csBudget = CS_HOURLY_BUDGET;
let csBudgetResetAt = Date.now() + 3600000;

function httpGetJson(url, headers, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    let req;
    const hardTimer = setTimeout(() => { try { req?.destroy(); } catch {} done({ status: 'error', reason: 'timeout' }); }, timeoutMs + 2000);
    req = https.get(url, { headers, timeout: timeoutMs }, (res) => {
      let body = '';
      let truncated = false;
      res.on('data', (c) => {
        body += c;
        if (body.length > CT_MAX_BODY) { truncated = true; try { req.destroy(); } catch {} }
      });
      res.on('end', () => {
        clearTimeout(hardTimer);
        if (res.statusCode !== 200) return done({ status: 'error', reason: `http ${res.statusCode}` });
        if (truncated) return done({ status: 'error', reason: 'body over cap' });
        try { done({ status: 'ok', data: JSON.parse(body) }); }
        catch { done({ status: 'error', reason: 'bad json' }); }
      });
    });
    req.on('error', (e) => { clearTimeout(hardTimer); done({ status: 'error', reason: e.message }); });
    req.on('timeout', () => { try { req.destroy(); } catch {} clearTimeout(hardTimer); done({ status: 'error', reason: 'timeout' }); });
  });
}

function collectNames(into, raw) {
  for (const part of String(raw || '').split(/[\n,]/)) {
    const name = part.toLowerCase().replace(/^\*\./, '').trim();
    if (name && !name.includes(' ') && name.includes('.')) into.add(name);
  }
}

// crt.sh answers 429/502 when it is loaded, so a single failure is usually not a
// real "no data" answer. Wait and give it exactly one more try before we fall back.
const CT_TRANSIENT_RE = /^(http (?:429|5\d\d)|timeout|read\b)/;

async function fetchCrtSh(domain) {
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json&exclude=expired`;
  for (let attempt = 0; attempt < 2; attempt++) {
    const r = await httpGetJson(url, { 'User-Agent': CT_UA, Accept: 'application/json' }, 45000);
    if (r.status === 'ok') {
      if (!Array.isArray(r.data)) return { status: 'error', reason: 'unexpected shape' };
      const subs = new Set();
      for (const row of r.data) { collectNames(subs, row.name_value); collectNames(subs, row.common_name); }
      return { status: 'ok', subs: [...subs] };
    }
    if (attempt === 0 && CT_TRANSIENT_RE.test(r.reason || '')) {
      await new Promise(done => setTimeout(done, 8000));
      continue;
    }
    return r;
  }
}

async function fetchCertSpotter(domain) {
  if (Date.now() > csBudgetResetAt) { csBudget = CS_HOURLY_BUDGET; csBudgetResetAt = Date.now() + 3600000; }
  if (csBudget <= 0) return { status: 'error', reason: 'certspotter hourly budget spent' };
  csBudget--;
  const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`;
  const r = await httpGetJson(url, { 'User-Agent': CT_UA, Accept: 'application/json' }, 20000);
  if (r.status !== 'ok') return r;
  if (!Array.isArray(r.data)) return { status: 'error', reason: 'unexpected shape' };
  const subs = new Set();
  for (const iss of r.data) for (const n of (iss.dns_names || [])) collectNames(subs, n);
  return { status: 'ok', subs: [...subs] };
}

// crt.sh first; fall through to certspotter only when crt.sh actually FAILED,
// never when it simply returned nothing — an empty answer is a real answer.
async function ctFetch(domain) {
  const primary = await fetchCrtSh(domain);
  if (primary.status === 'ok') return { ...primary, source: 'crt.sh' };
  const backup = await fetchCertSpotter(domain);
  if (backup.status === 'ok') return { ...backup, source: 'certspotter' };
  return { status: 'error', reason: `crt.sh: ${primary.reason}; certspotter: ${backup.reason}`, source: 'none' };
}

// ── watched-domain list for API polling ──
// Collapsing every name to its last two labels turned e.g. mercadopago.com.pe into
// com.pe — a public suffix that can never match anything we watch, so those slots
// were wasted on every sweep. Keep three labels when the last two are a known suffix.
const VALID_DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
const MULTI_LABEL_SUFFIXES = new Set([
  'com.au','com.ar','com.bo','com.br','com.cn','com.co','com.cr','com.do','com.ec','com.eg','com.gh','com.gt','com.hk','com.hn','com.mx','com.my','com.ng','com.ni','com.pa','com.pe','com.ph','com.pk','com.py','com.sa','com.sg','com.sv','com.tr','com.tw','com.ua','com.uy','com.ve','com.vn',
  'co.id','co.il','co.in','co.jp','co.ke','co.kr','co.nz','co.th','co.tz','co.ug','co.uk','co.za','co.zw',
  'net.au','net.br','net.cn','net.co','net.mx','net.nz','net.pe','net.tr',
  'org.au','org.br','org.cn','org.in','org.mx','org.nz','org.uk','org.za',
  'gov.au','gov.br','gov.in','gov.uk','gov.za',
  'ac.in','ac.jp','ac.uk','ac.za',
  'edu.au','edu.br','edu.in','edu.mx',
]);

function registrableDomain(d) {
  const parts = d.split('.');
  if (parts.length <= 2) return d;
  if (MULTI_LABEL_SUFFIXES.has(parts.slice(-2).join('.'))) return parts.slice(-3).join('.');
  return parts.slice(-2).join('.');
}

const validApiDomains = [...new Set(
  watchedDomains
    .filter(d => VALID_DOMAIN_RE.test(d) && !d.startsWith('*.') && d.includes('.') && d.split('.').pop().length >= 2)
    .map(registrableDomain)
)].filter(d => d.split('.').length >= 2 && !MULTI_LABEL_SUFFIXES.has(d));

// Rotating cursor so a sweep covers EVERY watched domain instead of re-polling the
// first 30 forever, and so a restart resumes where the last one stopped.
let ctCursor = 0;
try { const v = Number(readFileSync(CT_CURSOR_FILE, 'utf8').trim()); if (Number.isFinite(v) && v >= 0) ctCursor = v; } catch {}

async function pollCT() {
  if (wsHealthy || shuttingDown) return;
  if (crtshActive) return;
  crtshActive = true;
  try {
    const total = validApiDomains.length;
    if (total === 0) { log('CT poll: no valid domains to poll'); return; }
    if (ctCursor >= total) ctCursor = 0;
    if (crtshSeen.size > CT_SEEN_CAP) crtshSeen.clear();

    const size = Math.min(CT_BATCH, total);
    const batch = [];
    for (let i = 0; i < size; i++) batch.push(validApiDomains[(ctCursor + i) % total]);

    const from = ctCursor;
    let newCount = 0, okCount = 0, emptyCount = 0, errCount = 0;

    for (const wd of batch) {
      if (shuttingDown || wsHealthy) break;
      const r = await ctFetch(wd);
      if (r.status !== 'ok') {
        errCount++;
        logErr(`CT poll ${wd}: ${r.reason}`);
      } else if (r.subs.length === 0) {
        emptyCount++;
      } else {
        okCount++;
        for (const name of r.subs) {
          if (crtshSeen.has(name)) continue;
          crtshSeen.add(name);
          const rootDomain = matchDomain(name);
          if (!rootDomain) continue;
          if (loadBaseline(rootDomain).has(name)) continue;
          stats.matches++;
          newCount++;
          log(`NEW (CT/${r.source}): ${name} (matches ${rootDomain})`);
          addPending(rootDomain, name);
        }
      }
      await new Promise(done => setTimeout(done, CT_DOMAIN_DELAY_MS));
    }

    ctCursor = (from + batch.length) % total;
    try { writeFileSync(CT_CURSOR_FILE, String(ctCursor)); } catch {}

    const perHour = (3600000 / CRTSH_POLL_INTERVAL_MS) * size;
    const sweepH = perHour > 0 ? (total / perHour).toFixed(1) : '?';
    log(`CT poll: ${newCount} new | ${okCount} ok, ${emptyCount} empty, ${errCount} err | cursor ${from}→${ctCursor} of ${total} (~${sweepH}h per full sweep)`);
  } finally {
    crtshActive = false;
  }
}

// ── graceful shutdown ──
function shutdown(sig) {
  log(`Received ${sig}, shutting down...`);
  shuttingDown = true;
  flushAlerts();
  if (ws) { try { ws.close(); } catch {} }
  logStats();
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// ── main ──
if (!TG_TOKEN || !TG_CHAT) log('WARNING: Telegram not configured — alerts will only go to stdout');

log('');
log('═══════════════════════════════════════════════════════════');
log('  CERTSTREAM MONITOR');
log(`  Watching ${watchedDomains.length} domains across ${programs.length} programs`);
log(`  Batch interval: ${BATCH_INTERVAL_MS / 1000}s`);
log(`  Baselines dir: ${BASELINES_DIR}`);
log('═══════════════════════════════════════════════════════════');
log('');

connect();
setInterval(flushAlerts, BATCH_INTERVAL_MS);
setInterval(logStats, STATS_INTERVAL_MS);

// CT polling — primary discovery path while the certstream firehose is down
setInterval(() => pollCT().catch(e => logErr('CT poll crash:', e.message)), CRTSH_POLL_INTERVAL_MS);
setTimeout(() => pollCT().catch(e => logErr('CT poll crash:', e.message)), 30000);
