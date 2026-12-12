#!/usr/bin/env node
/**
 * dispatch.mjs — Dispatcher agent (pipeline stage 3).
 *
 * Reads a Surface Mapper + Analyzer dump (out/<host>/: targets.json, surface-map.json, storage.json)
 * and routes work to the hunt-* specialists using the PROBE → SELECTIVE-DEEP model:
 *
 *   1. DEDUP by template     — collapse /users/1,2,3… → /users/{id} (one unit), keep sample values
 *   2. COVERAGE grid         — every param is a candidate for its name-tags ∪ the injection classes
 *                              THAT FIT ITS TYPE (path {id}/{uuid} → idor/access-control; integer →
 *                              sqli/idor; string → the full set). Spec/wayback-only params never seen
 *                              in live traffic are kept as `unverified` coverage (briefing tail, no
 *                              checklist line) so agents spend context on real surface. FULL_GRID=1
 *                              restores the old "every param × every class" behaviour.
 *   3. PHASE A — PROBE       — [opt-in] fire cheap BENIGN canaries at each param AS THE LOWEST
 *                              AUTHED ROLE (never the admin session), with {id} filled from an id the
 *                              probing role owns (or a random high id) — never object 1.
 *   4. PHASE B — route       — emit ranked per-specialist job bundles (observed signals first, then
 *                              priors) + HOST-LEVEL jobs (host-jobs.mjs: race, cache, csrf, host-header,
 *                              websocket, smuggling, proto-pollution, oauth, saml, mfa, deser, nosqli,
 *                              grpc, tech-specific…) + a ledger. Nothing is deleted; "none" is recorded.
 *
 * Plan-only by default (sends NOTHING). Active probe requires PROBE=1 AUTHORIZED=1 (authorized targets only).
 *
 * Usage:  node core/dispatch.mjs out/<host>
 *         PROBE=1 AUTHORIZED=1 node core/dispatch.mjs out/<host>      # active probe (throttled, scope-locked)
 * Env:    PROBE(0) AUTHORIZED(0) DELAY_MS(300) CONCURRENCY(4) MAX_PROBES(300) FULL_GRID(0)
 *         PROBE_ROLE(<auto: lowest authed role>) ROLE_ORDER SKILLS_DIR(~/.claude/skills) DOS_JOBS(0)
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, rmSync, readdirSync } from 'node:fs';
import { PROMPT_ONLY_AGENTS } from '../lib/agent-kinds.mjs';
import { randomUUID } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { detectWaf, backoffMs } from '../lib/waf.mjs';
import { buildHostJobs } from '../hunt/host-jobs.mjs';

if (process.env.INSECURE_TLS === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';  // targets with broken/expired certs
const arg = process.argv[2];
if (!arg) { console.error('usage: node core/dispatch.mjs <out/<host> | host>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'surface-map.json'))) DIR = path.resolve(OUTROOT, arg);
const TF = path.join(DIR, 'targets.json');
if (!existsSync(TF)) { console.error('no targets.json in ' + DIR + ' — run analyze.mjs first'); process.exit(1); }
const rj = (p) => { try { return JSON.parse(readFileSync(path.join(DIR, p), 'utf8')); } catch { return null; } };
const targetsIn = JSON.parse(readFileSync(TF, 'utf8')).targets || [];
const map = rj('surface-map.json') || {};
const analysis = rj('analysis.json') || {};
const traffic = rj('traffic.json') || [];
const storage = rj('storage.json') || {};
const notes = map.notes || [];
const seed = map.target || `https://${path.basename(DIR)}/`;
const origin = (() => { try { return new URL(seed).origin; } catch { return seed.replace(/\/$/, ''); } })();
const SCOPE = (map.scope || [new URL(seed).hostname]).map(s => {
  const t = String(s).trim().toLowerCase();
  if (!t) return t;
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(t)) { try { return new URL(t).hostname; } catch { return t; } }
  return t.replace(/^\/+/, '').split('/')[0];
}).filter(Boolean);
const JOBSDIR = path.join(DIR, 'jobs');

const PROBE = process.env.PROBE === '1';
const AUTHORIZED = process.env.AUTHORIZED === '1';
const DELAY_MS = Number(process.env.DELAY_MS || 300);
const CONCURRENCY = Number(process.env.CONCURRENCY || 4);
const MAX_PROBES = Number(process.env.MAX_PROBES || 300);
const FULL_GRID = process.env.FULL_GRID === '1';

const CORE_INJECTION = ['sqli', 'xss-reflected', 'ssti', 'lfi', 'rce', 'ssrf', 'open-redirect'];
// coverage grid BY PARAM TYPE (item 9): the classes that can plausibly fire for each kind of input
const GRID = {
  path:    ['idor', 'access-control'],              // {id}/{uuid}/{hash}/{token} segment
  uuid:    ['idor', 'access-control'],
  int:     ['sqli', 'idor'],
  'id-name': ['sqli', 'idor'],                      // id-like NAME, no sample value
  string:  CORE_INJECTION,
  none:    [],
};
const SPECIALIST_OF = { sqli: 'hunt-sqli', 'xss-reflected': 'hunt-xss', 'xss-dom': 'hunt-dom', ssti: 'hunt-ssti', lfi: 'hunt-lfi', 'path-traversal': 'hunt-lfi', rce: 'hunt-rce', ssrf: 'hunt-ssrf', 'open-redirect': 'hunt-open-redirect', idor: 'hunt-idor', 'access-control': 'hunt-access-control', 'auth-bypass': 'hunt-auth-bypass', 'brute-force': 'hunt-brute-force', graphql: 'hunt-graphql', 'shadow-api': 'hunt-shadow-api', cors: 'hunt-cors', xxe: 'hunt-xxe', 'business-logic': 'hunt-business-logic', 'source-leak': 'hunt-source-leak', 'jwt-crypto': 'hunt-jwt-crypto', session: 'hunt-session', clickjacking: 'hunt-clickjacking', 'vuln-lib': 'hunt-xss', 'mass-assignment': 'hunt-api-misconfig', ato: 'hunt-ato', 'forgot-password': 'hunt-forgot-password', 'cloud-misconfig': 'hunt-cloud-misconfig',
  'file-upload': 'hunt-file-upload', websocket: 'hunt-websocket', 'html-injection': 'hunt-html-injection', csrf: 'hunt-csrf', 'race-condition': 'hunt-race-condition', 'cache-poison': 'hunt-cache-poison', 'host-header': 'hunt-host-header', 'http-smuggling': 'hunt-http-smuggling', 'prototype-pollution': 'hunt-prototype-pollution', oauth: 'hunt-oauth', saml: 'hunt-saml', 'mfa-bypass': 'hunt-mfa-bypass', deserialization: 'hunt-deserialization', nosqli: 'hunt-nosqli', grpc: 'hunt-grpc', nextjs: 'hunt-nextjs', nodejs: 'hunt-nodejs', laravel: 'hunt-laravel', springboot: 'hunt-springboot', aspnet: 'hunt-aspnet', sharepoint: 'hunt-sharepoint', k8s: 'hunt-k8s', 'captcha-bypass': 'hunt-captcha-bypass', cicd: 'hunt-cicd', ldap: 'hunt-ldap', 'ntlm-info': 'hunt-ntlm-info', 'fintech-graphql': 'hunt-fintech-graphql', 'spa-api': 'hunt-spa-api', 'rag-vector': 'hunt-rag-vector', 'error-leak': 'hunt-exceptional-conditions', 'tls-crypto': 'hunt-tls-network', 'crypto-misuse': 'hunt-tls-network', 'mobile-api': 'hunt-mobile-backend',
  'android-ipc': 'hunt-android-client', 'android-webview': 'hunt-android-client', 'android-deeplink': 'hunt-android-client', 'android-storage': 'hunt-android-client', 'android-crypto': 'hunt-android-client', 'android-provider': 'hunt-android-client',
  'ios-urlscheme': 'hunt-ios-client', 'ios-transport': 'hunt-ios-client', 'ios-storage': 'hunt-ios-client', 'ios-deeplink': 'hunt-ios-client', 'ios-keychain': 'hunt-ios-client', 'ios-webview': 'hunt-ios-client',
  'mobile-backend': 'hunt-mobile-backend', 'mobile-receipt': 'hunt-mobile-backend', 'mobile-session': 'hunt-mobile-backend', 'mobile-ratelimit': 'hunt-mobile-backend',
  // phantom specialists (item 16): these skills are NOT installed — alias to the nearest real one
  'xs-leak': 'hunt-misc', 'xs-search': 'hunt-misc', timing: 'hunt-misc', 'side-channel': 'hunt-misc',
  'llm-injection': 'hunt-llm-ai', 'mcp-exploit': 'hunt-llm-ai', 'prompt-injection': 'hunt-llm-ai' };
// DoS classes are dropped by default (programs forbid DoS); DOS_JOBS=1 routes them to hunt-misc as review-only.
if (process.env.DOS_JOBS === '1') Object.assign(SPECIALIST_OF, { dos: 'hunt-misc', redos: 'hunt-misc', slowloris: 'hunt-misc' });

// ── installed-skill check (item 16): never emit a briefing for a skill that does not exist ──
const SKILLS_DIR = process.env.SKILLS_DIR || path.join(os.homedir(), '.claude', 'skills');
const skillsKnown = existsSync(SKILLS_DIR);
const installed = new Set(skillsKnown ? readdirSync(SKILLS_DIR) : []);
const ALWAYS_OK = PROMPT_ONLY_AGENTS;   // shared with pipeline/hunt so they stop printing 'load <nonexistent skill>'
const unroutable = new Map();   // requested specialist → count
const resolveSpecialist = (spec) => {
  if (!spec) return null;
  if (!skillsKnown || installed.has(spec) || ALWAYS_OK.has(spec)) return spec;
  unroutable.set(spec, (unroutable.get(spec) || 0) + 1);
  return installed.has('hunt-misc') ? 'hunt-misc' : null;
};

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
async function pool(items, limit, fn) { let i = 0; const run = async () => { while (i < items.length) { const idx = i++; await fn(items[idx], idx); } }; await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run)); }
const inScope = (u) => { try { const h = new URL(u).hostname.toLowerCase(); return SCOPE.some(s => h === s || h.endsWith('.' + s)); } catch { return false; } };

// ───────────── 1) DEDUP by template ─────────────
// targets are already normalized by the analyzer ({id}/{uuid}); collapse to distinct (method, path, param)
const units = new Map();
const ukey = (u) => `${u.method} ${u.host || ''}${u.path}?${u.param || ''}#${u.loc || 'query'}`;   // host + loc keeps cross-host same-path endpoints distinct
for (const t of targetsIn) {
  const key = ukey(t);
  if (units.has(key)) { const u = units.get(key); u.examples = [...new Set([...(u.examples || []), ...(t.examples || [])])].slice(0, 3); u.score = Math.max(u.score, t.score || 0); u.sources = [...new Set([...(u.sources || []), ...(t.sources || [])])]; continue; }
  units.set(key, { method: t.method, path: t.path, host: t.host || null, offHost: !!t.offHost, param: t.param || null, loc: t.loc || 'query', tags: [...(t.tags || [])], authState: t.authState || 'unknown', examples: (t.examples || []).slice(0, 3), score: t.score || 0, sources: [...new Set(t.sources || (t.source ? [t.source] : []))] });
}
const unitList = [...units.values()];

// ───────────── 2) COVERAGE grid (name-tags ∪ type-fitting injection classes) ─────────────
// offHost targets are INSPECT-ONLY: we record what the app sends to them (token/secret leaks,
// session exposure) but never inject into a third-party system we don't have authorization for.
const INSPECT_CLASSES = new Set(['source-leak', 'session', 'info', 'cloud-misconfig']);
const LIVE_SOURCES = /^(xhr|form|link|select|traffic-body|websocket|mobile-dynamic)$/;
const seenPaths = new Set();   // paths observed in live traffic (normalized like the analyzer)
const normSeg = (s) => { if (/^\d+$/.test(s)) return '{id}'; if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return '{uuid}'; if (/^[0-9a-f]{24,}$/i.test(s)) return '{hash}'; if (s.length >= 20 && /\d/.test(s) && /[A-Za-z]/.test(s) && /^[A-Za-z0-9_\-]+$/.test(s)) return '{token}'; return s; };
for (const e of (Array.isArray(traffic) ? traffic : [])) { try { seenPaths.add(new URL(e.url, seed).pathname.split('/').map(normSeg).join('/') || '/'); } catch {} }
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function paramKind(u) {
  if (!u.param) return 'none';
  if ((u.loc || 'query') === 'path') return 'path';
  const ex = (u.examples || []).map(String).filter(Boolean);
  if (ex.length && ex.every(v => /^\d+$/.test(v))) return 'int';
  if (ex.length && ex.every(v => UUID_RE.test(v))) return 'uuid';
  if (!ex.length && /^(id|uid|.*_id|.*id)$/i.test(u.param) && !/^(sid|guid|uuid|valid|paid|hid)$/i.test(u.param)) return 'id-name';
  return 'string';
}
const ledger = new Map(); // key → { classes: {class: verdict}, unit }
let unverifiedN = 0, trimmedN = 0;
for (const u of unitList) {
  const candidates = new Set(u.tags);
  const kind = paramKind(u); u.kind = kind;
  if (u.param && !u.offHost) { const grid = FULL_GRID ? CORE_INJECTION : (GRID[kind] || CORE_INJECTION); grid.forEach(c => candidates.add(c)); if (!FULL_GRID && grid.length < CORE_INJECTION.length) trimmedN++; }
  if (u.offHost) for (const c of candidates) { if (!INSPECT_CLASSES.has(c)) candidates.delete(c); }
  // unverified = never seen in live traffic/forms/links (spec, wayback, js-only) AND its path never appeared in traffic
  u.unverified = !FULL_GRID && !u.offHost && !(u.sources || []).some(s => LIVE_SOURCES.test(s)) && !seenPaths.has(u.path);
  if (u.unverified) unverifiedN++;
  u.candidates = [...candidates];
  const classes = {}; u.candidates.forEach(c => classes[c] = u.tags.includes(c) ? 'prior' : 'coverage');
  ledger.set(ukey(u), { unit: u, classes });
}

// ───────────── 3) PHASE A — active probe (opt-in, benign canaries) ─────────────
let probed = 0, signalsFound = 0;
if (PROBE && !AUTHORIZED) { console.log('\n[dispatch] PROBE=1 requires AUTHORIZED=1 (active testing hits the target). Refusing to probe — running plan-only.\n'); }
const doProbe = PROBE && AUTHORIZED;

// ── probe identity (item 3): the LOWEST authed role, never the highest. The host-level storage.json
// is the promoted highest-privilege role's session, so it is only used when no role dirs exist.
const DEFAULT_PRIV = { anon: 0, anonymous: 0, guest: 0, public: 0, none: 0, user: 1, member: 1, customer: 1, basic: 1, free: 1, staff: 2, agent: 2, manager: 2, moderator: 2, premium: 2, admin: 3, administrator: 3, superadmin: 4, super_admin: 4, root: 4, owner: 4 };
const orderRaw = (process.env.ROLE_ORDER || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const orderMap = new Map(); orderRaw.forEach((g, i) => g.split('=').forEach(r => orderMap.set(r.trim(), i)));
const rank = (r) => { const k = r.toLowerCase(); if (orderMap.size) { const v = orderMap.get(k); if (v !== undefined) return v; } return DEFAULT_PRIV[k] ?? 1; };
let cookieHeader = '', UA = process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0', probeRole = null;
let authHeaders = {};   // header-carried session (SPAs that keep the token in localStorage, not a cookie)
{
  const rolesDir = path.join(DIR, 'roles');
  const roles = existsSync(rolesDir) ? readdirSync(rolesDir).filter(r => existsSync(path.join(rolesDir, r, 'storage.json'))) : [];
  const authed = roles.filter(r => rank(r) > 0 && !/^(anon|anonymous|guest|public|none|default)$/i.test(r)).sort((a, b) => rank(a) - rank(b));
  if (process.env.PROBE_ROLE && roles.includes(process.env.PROBE_ROLE)) probeRole = process.env.PROBE_ROLE;
  else if (authed.length) probeRole = authed[0];
  else if (roles.length) probeRole = roles.find(r => /^anon/i.test(r)) || null;   // only anon passes exist → probe anonymously
  const stFile = probeRole ? path.join(rolesDir, probeRole, 'storage.json') : (roles.length ? null : path.join(DIR, 'storage.json'));
  if (probeRole && /^(anon|anonymous|guest|public|none)$/i.test(probeRole)) cookieHeader = '';
  else if (stFile) {
    try {
      const st = JSON.parse(readFileSync(stFile, 'utf8'));
      cookieHeader = (st.cookies || []).map(c => `${c.name}=${c.value}`).join('; ');
      // HEADER-CARRIED SESSIONS. A cookie jar is not the only way an app holds a session: an SPA
      // commonly keeps its token in localStorage and replays it as a request header (one customer
      // portal used a custom `x-<app>-token` and returned 412 without it). Reading only st.cookies
      // meant such a run LOOKED authenticated — a role was picked, a Cookie was sent — while every
      // authed endpoint answered as logged out. That is the worst failure shape: a clean report
      // with the authenticated surface silently untested.
      //
      // HUNT_HEADERS carries them, one 'Name: value' per line (or '|'-separated). A {{ls:<key>}}
      // placeholder resolves from the CAPTURED session's localStorage, so the token follows a
      // re-capture instead of being pasted in and going stale.
      const lsMap = {};
      for (const o of (st.origins || [])) for (const it of (o.localStorage || [])) {
        const n = Array.isArray(it) ? it[0] : it.name, v = Array.isArray(it) ? it[1] : it.value;
        if (n != null && lsMap[n] === undefined) lsMap[n] = String(v ?? '');
      }
      const LS_RE = /\{\{ls:([^}]+)\}\}/g;
      for (const raw of (process.env.HUNT_HEADERS || '').split(/[\r\n|]+/).map(x => x.trim()).filter(Boolean)) {
        const j = raw.indexOf(':'); if (j <= 0) continue;
        const name = raw.slice(0, j).trim();
        const val = raw.slice(j + 1).trim().replace(LS_RE, (_, k) => lsMap[k.trim()] ?? '');
        if (name && val) authHeaders[name] = val;
        else if (name) console.error(`  [dispatch] HUNT_HEADERS: '${name}' resolved EMPTY — is that key in the captured session's localStorage?`);
      }
    } catch {}
  }
  if (!probeRole && !roles.length) probeRole = 'default (host-level storage.json)';
}
// {id} filling (item 3): an id the probing role itself owns (from the access-matrix idPool), else a
// random HIGH id — never object 1, never another user's real id.
const matrix = rj('access-matrix.json') || {};
const idPool = matrix.idPool || {};
const ownedId = (tp, kind) => { const arr = idPool[tp] || []; const mine = arr.filter(x => probeRole && x.role === probeRole && (kind !== 'uuid' || UUID_RE.test(x.id)) && (kind !== 'id' || /^\d+$/.test(x.id))); return mine.length ? mine[0].id : null; };
const randHigh = () => String(900000000 + Math.floor(Math.random() * 99999999));
const fillTpl = (p) => {
  const tp = p.replace(/\{uuid\}|\{hash\}|\{token\}/g, '{id}');
  return p.replace(/\{id\}/g, () => ownedId(tp, 'id') || ownedId(p, 'id') || randHigh())
    .replace(/\{uuid\}/g, () => ownedId(tp, 'uuid') || randomUUID())
    .replace(/\{(hash|token)\}/g, () => ownedId(tp) || 'f'.repeat(24));
};
let wafStreak = 0;   // consecutive WAF blocks → back off harder (politeness, avoid bans)
async function req(u) {
  try {
    const h = { 'User-Agent': UA }; if (cookieHeader && inScope(u)) h['Cookie'] = cookieHeader;
    if (inScope(u)) Object.assign(h, authHeaders);   // header-carried session, same in-scope gate as the cookie
    const r = await fetch(u, { headers: h, redirect: 'manual' });
    const body = (await r.text()).slice(0, 120000);
    const rh = {}; r.headers.forEach((v, k) => rh[k] = v);
    const w = detectWaf({ status: r.status, headers: rh, body });
    if (w.blocked) { wafStreak++; const wait = backoffMs(Math.min(wafStreak, 6), rh); console.error(`  [waf] blocked (${w.signal}) — backing off ${Math.round(wait / 1000)}s`); await sleep(wait); }
    else wafStreak = Math.max(0, wafStreak - 1);
    return { status: r.status, body, location: r.headers.get('location') || '', waf: w };
  } catch (e) { return { status: 0, body: '', location: '', error: String(e.message || e) }; }
}

const SQL_ERR = /(sql syntax|you have an error in your sql|mysql_fetch|ORA-\d{5}|SQLSTATE|unclosed quotation|pg_query|sqlite3?\.|syntax error at or near|PDOException|Npgsql|SQLException|valid MySQL result|quoted string not properly terminated)/i;
const PASSWD = /root:.*?:0:0:/;
// canary oracles (item 15): SSTI uses 1337*1337 → 1787569 (a value no page contains by accident —
// "49" matched pagination, prices and years); the error canary only promotes the classes a 500 can
// actually imply (sqli / ssti / rce), not all seven.
const SSTI_VAL = '1787569';
const sstiHit = (r, b, payload) => r.body.includes(SSTI_VAL) && !b.body.includes(SSTI_VAL) && !r.body.includes(payload);
const CANARIES = [
  { cls: 'sqli', payload: "'", detect: (r, b) => SQL_ERR.test(r.body) && !SQL_ERR.test(b.body), ev: 'SQL error on single quote' },
  { cls: 'xss-reflected', payload: '<x9z83img>', detect: (r) => r.body.includes('<x9z83img>'), ev: 'canary reflected unencoded' },
  { cls: 'ssti', payload: '{{1337*1337}}', detect: (r, b) => sstiHit(r, b, '{{1337*1337}}'), ev: '{{1337*1337}} evaluated to 1787569' },
  { cls: 'ssti', payload: '${1337*1337}', detect: (r, b) => sstiHit(r, b, '${1337*1337}'), ev: '${1337*1337} evaluated to 1787569' },
  { cls: 'ssti', payload: '<%= 1337*1337 %>', detect: (r, b) => sstiHit(r, b, '<%= 1337*1337 %>'), ev: '<%= 1337*1337 %> evaluated to 1787569' },
  { cls: 'lfi', payload: '../../../../../../etc/passwd', detect: (r) => PASSWD.test(r.body), ev: '/etc/passwd contents returned' },
  { cls: 'open-redirect', payload: 'https://evil.example/x', detect: (r) => [301, 302, 303, 307, 308].includes(r.status) && /^https?:\/\/evil\.example/.test(r.location), ev: '3xx Location to attacker host' },
  { cls: 'error', payload: `'"<svg>`, detect: (r, b) => r.status >= 500 && b.status < 500, ev: 'payload triggers 500' },
];
const ERROR_PROMOTES = new Set(['sqli', 'ssti', 'rce']);

async function probeUnit(u) {
  if (!u.param || (u.loc || 'query') !== 'query') return;   // auto-probe only query params (body/path injected by the agent)
  if (u.offHost) return;                                     // never probe a third-party host we don't have authorization for
  const scheme = (() => { try { return new URL(origin).protocol; } catch { return 'https:'; } })();
  const base = (u.host ? `${scheme}//${u.host}` : origin) + fillTpl(u.path);
  let bu; try { bu = new URL(base); } catch { return; }
  if (!inScope(bu.href)) return;
  const mk = (val) => { const x = new URL(base); x.searchParams.set(u.param, val); return x.href; };
  const baseline = await req(mk('abc123zzq')); await sleep(DELAY_MS);
  const rec = ledger.get(ukey(u));
  for (const c of CANARIES) {
    const r = await req(mk(c.payload)); await sleep(DELAY_MS);
    if (c.detect(r, baseline)) {
      signalsFound++;
      if (c.cls === 'error') { if (rec) for (const k of Object.keys(rec.classes)) if (ERROR_PROMOTES.has(k) && rec.classes[k] === 'coverage') rec.classes[k] = 'signal-weak'; }
      else if (rec) { rec.classes[c.cls] = 'CONFIRMED'; rec.evidence = rec.evidence || []; rec.evidence.push({ class: c.cls, evidence: c.ev, payload: c.payload, status: r.status }); if (rec.unit.unverified) rec.unit.unverified = false; }
    }
  }
  probed++;
}

if (doProbe) {
  const probeable = unitList.filter(u => u.param && (u.loc || 'query') === 'query').sort((a, b) => b.score - a.score).slice(0, MAX_PROBES);
  console.log(`\n[dispatch] PROBE active (authorized) — ${probeable.length} params, benign canaries, ${DELAY_MS}ms throttle, conc ${CONCURRENCY}, identity: ${probeRole || 'anonymous'}${cookieHeader ? ' (cookies)' : ' (no cookies)'}${Object.keys(authHeaders).length ? ` (+${Object.keys(authHeaders).length} auth header(s): ${Object.keys(authHeaders).join(', ')})` : ''}`);
  await pool(probeable, CONCURRENCY, probeUnit);
  console.log(`[dispatch] probe done: ${probed} params probed, ${signalsFound} behavioural signals observed`);
}

// ───────────── 4) PHASE B — route to per-specialist job bundles ─────────────
const jobs = new Map(); // specialist → [job]
const EXCLUDE = new Set((process.env.HUNT_EXCLUDE || '').split(',').map(s => s.trim().toLowerCase().replace(/^hunt-/, '')).filter(Boolean));
const excluded = (specialist, cls) => EXCLUDE.has((specialist || '').replace(/^hunt-/, '')) || EXCLUDE.has((cls || '').toLowerCase());
const addJob = (specialistIn, job) => { const specialist = resolveSpecialist(specialistIn); if (!specialist) return; if (excluded(specialistIn, job && job.class) || excluded(specialist, job && job.class)) return; if (specialist !== specialistIn && job) job.requestedSpecialist = specialistIn; if (!jobs.has(specialist)) jobs.set(specialist, []); jobs.get(specialist).push(job); };
const CONF_RANK = { CONFIRMED: 3, 'signal-weak': 2, prior: 1, coverage: 0 };

for (const [, rec] of ledger) {
  const u = rec.unit;
  for (const [cls, verdict] of Object.entries(rec.classes)) {
    const spec = SPECIALIST_OF[cls]; if (!spec) continue;
    const ev = (rec.evidence || []).filter(e => e.class === cls);
    const jurl = (u.loc || 'query') === 'query' ? (u.path + (u.param ? `?${u.param}=` : '')) : u.path;
    addJob(spec, { method: u.method, url: jurl, path: u.path, ...(u.host ? { host: u.host } : {}), ...(u.offHost ? { offHost: true, inspectOnly: true } : {}), param: u.param, loc: u.loc || 'query', kind: u.kind, class: cls, basis: verdict, examples: u.examples, authState: u.authState, sources: u.sources, ...(u.unverified && verdict === 'coverage' ? { unverified: true } : {}), score: u.score + (CONF_RANK[verdict] || 0) * 5 - (u.unverified && verdict === 'coverage' ? 2 : 0), evidence: ev });
  }
}
// route non-param NOTES (dom-sink, jwt, cors, cloud-bucket, secret, outdated-lib…) to their specialists too
for (const n of notes) { const spec = n.specialist && n.specialist.split(',')[0].trim(); if (!spec) continue; addJob(spec, { note: n.type, label: n.label || n.match, path: n.path || n.file, basis: 'note', recommendation: n.recommendation, score: n.weak ? 3 : 4 }); }

// ── feature-model → seed ABUSE-CASE jobs (from the comprehension agent) ──
// Each hypothesis becomes a real (checklist-accounted) job on the specialist(s) it maps to, carrying
// the feature's purpose + the invariant it would break + an oracle. These are LEADS to verify, not
// findings; revalidation still re-proves anything that lands. Absent file → no-op (gate skipped it).
let abuseSeeded = 0; let FM = [];
try {
  const fm = JSON.parse(readFileSync(path.join(DIR, 'features', 'feature-model.json'), 'utf8'));
  FM = Array.isArray(fm) ? fm : (fm.features || []);
  for (const f of FM) {
    for (const ac of (f.abuse_cases || [])) {
      const epStr = ac.endpoint || (f.endpoints && f.endpoints[0]) || '';
      const m = String(epStr).trim().match(/^([A-Z]+)\s+(\S+)/);
      const method = m ? m[1] : 'POST';
      const epath = (m ? m[2] : String(epStr)).split('?')[0] || '/';
      const cls = ac.class || 'business-logic';
      const route = (ac.maps_to && ac.maps_to.length) ? ac.maps_to : ['hunt-business-logic'];
      for (const spec of route) {
        addJob(spec, {
          method, url: epath, path: epath, param: null, loc: 'query',
          class: cls, basis: 'signal-weak', score: 14,
          abuse: ac.idea, feature: f.feature || f.id, invariant: (f.invariants || [])[0],
          oracle: ac.oracle, purpose: f.purpose,
          evidence: [{ note: `abuse: ${ac.idea}${ac.oracle ? ` · oracle: ${ac.oracle}` : ''}` }],
        });
        abuseSeeded++;
      }
    }
  }
  if (abuseSeeded) console.log(`[dispatch] seeded ${abuseSeeded} abuse-case job(s) from feature-model.json`);
} catch {}

// ── mobile-surface.json / mobile-dynamic.json → mobile specialists ──
// In-scope mobile ENDPOINTS were already turned into normal surfaces by analyze.mjs (item 30), so
// they get the full web coverage grid above; here only components/webviews/deeplinks/secrets and
// OFF-SCOPE endpoints (inspect-only) are routed.
let mobileSeeded = 0;
for (const msName of ['mobile-surface.json', 'mobile-dynamic.json']) try {
  const msf = process.env.MOBILE_SURFACE && msName === 'mobile-surface.json' ? path.resolve(process.env.MOBILE_SURFACE) : path.join(DIR, msName);
  if (existsSync(msf)) {
    const ms = JSON.parse(readFileSync(msf, 'utf8'));
    const platform = ms.platform || 'android';
    const pkg = ms.package || ms.bundleId || '';
    const isAndroid = platform === 'android';
    const clientSpec = isAndroid ? 'hunt-android-client' : 'hunt-ios-client';

    for (const comp of (ms.components || ms.exported_components || [])) {
      const cls = comp.class || (isAndroid ? 'android-ipc' : 'ios-urlscheme');
      addJob(clientSpec, {
        method: 'STATIC', url: comp.name || comp.component, path: pkg,
        param: null, loc: 'manifest', class: cls, basis: comp.exported ? 'prior' : 'coverage',
        score: comp.exported ? 8 : 3, evidence: [{ note: `${comp.type || 'component'}: ${comp.name || comp.component}${comp.exported ? ' (exported)' : ''}` }],
      });
      mobileSeeded++;
    }

    for (const ep of (ms.endpoints || [])) {
      const epUrl = ep.url || ep.path || '';
      let inS = false; try { inS = inScope(new URL(epUrl, seed).href); } catch {}
      if (inS) continue;   // already a normal surface via analyze.mjs (full coverage grid)
      addJob('hunt-mobile-backend', {
        method: ep.method || 'GET', url: epUrl, path: epUrl,
        param: null, loc: msName === 'mobile-dynamic.json' ? 'mobile-dynamic' : 'mobile-static', class: 'mobile-api', basis: 'prior', offHost: true, inspectOnly: true,
        score: 5, evidence: [{ note: `mobile endpoint (OFF-SCOPE host — inspect only) from ${platform} ${msName === 'mobile-dynamic.json' ? 'runtime capture' : 'static analysis'}` }],
      });
      mobileSeeded++;
    }

    for (const wv of (ms.webviews || [])) {
      const cls = isAndroid ? 'android-webview' : 'ios-webview';
      addJob(clientSpec, {
        method: 'STATIC', url: wv.class || wv.component, path: pkg,
        param: null, loc: 'code', class: cls, basis: wv.jsInterface ? 'prior' : 'coverage',
        score: wv.jsInterface ? 12 : wv.fileAccess ? 10 : 5,
        evidence: [{ note: `WebView: ${wv.class || wv.component}${wv.jsInterface ? ' +JSInterface' : ''}${wv.fileAccess ? ' +fileAccess' : ''}` }],
      });
      mobileSeeded++;
    }

    for (const dl of (ms.deeplinks || ms.deep_links || [])) {
      const cls = isAndroid ? 'android-deeplink' : 'ios-deeplink';
      addJob(clientSpec, {
        method: 'DEEPLINK', url: dl.uri || dl.scheme || dl.url || (dl.host ? `${dl.scheme || 'https'}://${dl.host}${dl.path || ''}` : ''), path: dl.handler || pkg,
        param: null, loc: 'manifest', class: cls, basis: 'prior',
        score: dl.verified === false ? 9 : 5,
        evidence: [{ note: `deep link: ${dl.uri || dl.scheme || dl.host}${dl.verified === false ? ' (not app-link verified)' : ''}` }],
      });
      mobileSeeded++;
    }

    for (const sec of (ms.secrets || [])) {
      addJob('hunt-mobile-backend', {
        method: 'STATIC', url: sec.file || pkg, path: sec.file || pkg,
        param: null, loc: 'code', class: 'source-leak', basis: 'prior',
        score: 10, evidence: [{ note: `${sec.type || sec.name || 'secret'}: ${String(sec.value || '').slice(0, 20)}…${sec.verified ? ' (VERIFIED live)' : ''}` }],
      });
      mobileSeeded++;
    }
    for (const t of (ms.transport || [])) {   // iOS ATS / Android cleartext findings
      addJob(clientSpec, { method: 'STATIC', url: t.label || t.key || 'transport', path: pkg, param: null, loc: 'plist', class: isAndroid ? 'android-crypto' : 'ios-transport', basis: 'prior', score: 7, evidence: [{ note: t.note || t.label || JSON.stringify(t).slice(0, 120) }] });
      mobileSeeded++;
    }

    if (mobileSeeded) console.log(`[dispatch] seeded ${mobileSeeded} mobile job(s) from ${msName} (${platform})`);
  }
} catch {}

// ── access-matrix.json → inject forced-browse / vertical / lateral / IDOR jobs ──
let matrixSeeded = 0;
try {
  if (matrix.jobs) {
    for (const j of (matrix.jobs || [])) {
      const spec = j.specialist || (j.family === 'idor' ? 'hunt-idor' : 'hunt-access-control');
      const cls = j.family === 'idor' ? 'idor' : 'access-control';
      addJob(spec, {
        method: j.method, url: j.replayUrl || j.requestUrl, path: j.templatePath,
        param: null, loc: 'query', class: cls, basis: 'matrix',
        score: j.family === 'vertical' ? 12 : j.family === 'response-differs' ? 11 : j.family === 'idor' ? 10 : 8,
        matrix: { family: j.family, owner: j.owner, replayAs: j.replayAs, requestUrl: j.requestUrl, replayUrl: j.replayUrl, expect: j.expect, neutralized: j.neutralized, ownerResp: j.ownerResp, responseDiff: j.responseDiff || null },
        evidence: [{ note: `access-matrix ${j.family}: replay ${j.method} ${j.requestUrl} as ${j.replayAs} (owner: ${j.owner})${j.responseDiff && j.responseDiff.detail ? ` · ${j.responseDiff.detail}` : ''}` }],
      });
      matrixSeeded++;
    }
    if (matrixSeeded) console.log(`[dispatch] seeded ${matrixSeeded} access-matrix job(s) (vertical/lateral/idor/response-differs)`);
  }
} catch {}

// ── access-control-candidates.json (surface-diff) → additional cross-role tests from surface maps ──
let diffSeeded = 0;
try {
  const candFile = path.join(DIR, 'access-control-candidates.json');
  if (existsSync(candFile)) {
    const candData = JSON.parse(readFileSync(candFile, 'utf8'));
    for (const c of (candData.candidates || [])) {
      const spec = c.specialist || 'hunt-access-control';
      const diffUrl = (c.host ? `https://${c.host}` : '') + c.path + (c.param ? `?${c.param}=` : '');
      addJob(spec, {
        method: c.method, url: diffUrl, path: c.path,
        ...(c.host ? { host: c.host } : {}),
        param: c.param || null, loc: 'query', class: c.type === 'anon-reaches-sensitive' ? 'access-control' : (spec === 'hunt-idor' ? 'idor' : 'access-control'),
        basis: 'surface-diff', score: c.direction === 'vertical' ? 11 : 7,
        surfaceDiff: { direction: c.direction || 'vertical', seenBy: c.seenBy, deniedTo: c.deniedTo, test: c.test },
        evidence: [{ note: `surface-diff: ${c.test}` }],
      });
      diffSeeded++;
    }
    if (diffSeeded) console.log(`[dispatch] seeded ${diffSeeded} surface-diff candidate(s)`);
  }
} catch {}

// ── HOST-LEVEL jobs (item 25): fingerprint/header/feature-keyed jobs for the specialists the param
// grid can never reach (race, cache, csrf, host-header, websocket, smuggling, proto-pollution, oauth,
// saml, mfa, deser, nosqli, grpc, tech-specific…) ──
let hostSeeded = 0;
try {
  const hostJobs = buildHostJobs({ dir: DIR, seed, origin, scope: SCOPE, map, analysis, traffic: Array.isArray(traffic) ? traffic : [], units: unitList, notes, featureModel: FM, storage, inScope });
  for (const { specialist, job } of hostJobs) { addJob(specialist, job); hostSeeded++; }
  if (hostSeeded) console.log(`[dispatch] seeded ${hostSeeded} host-level job(s): ${hostJobs.map(h => h.specialist.replace(/^hunt-/, '')).join(', ')}`);
} catch (e) { console.error(`[dispatch] host-jobs failed: ${e.message}`); }

mkdirSync(JOBSDIR, { recursive: true });
try { rmSync(JOBSDIR, { recursive: true, force: true }); } catch {} mkdirSync(JOBSDIR, { recursive: true });
let totalJobs = 0;
const summary = {};
for (const [spec, arr] of [...jobs.entries()].sort((a, b) => b[1].length - a[1].length)) {
  arr.sort((a, b) => (b.score || 0) - (a.score || 0));
  writeFileSync(path.join(JOBSDIR, `${spec}.json`), JSON.stringify({ specialist: spec, target: seed, count: arr.length, generatedAt: new Date().toISOString(), jobs: arr }, null, 2));
  summary[spec] = arr.length; totalJobs += arr.length;
}
const ledgerOut = [...ledger.values()].map(r => ({ method: r.unit.method, path: r.unit.path, param: r.unit.param, kind: r.unit.kind, unverified: !!r.unit.unverified, classes: r.classes, evidence: r.evidence || [] }));
writeFileSync(path.join(DIR, 'ledger.json'), JSON.stringify({ target: seed, probed: doProbe, probeRole: doProbe ? probeRole : null, generatedAt: new Date().toISOString(), units: ledgerOut.length, ledger: ledgerOut }, null, 2));

// ───────────── report ─────────────
console.log(`\n[dispatch] ${DIR}`);
const offHostUnits = unitList.filter(u => u.offHost).length;
console.log(`  input        : ${targetsIn.length} targets → ${unitList.length} distinct units (deduped by template)${offHostUnits ? ` · ${offHostUnits} off-host (inspect-only)` : ''}`);
console.log(`  coverage     : ${FULL_GRID ? `every in-scope param × ${CORE_INJECTION.length} injection classes (FULL_GRID=1)` : `type-fitted grid (path/uuid → idor+access-control · int → sqli+idor · string → ${CORE_INJECTION.length} classes); ${trimmedN} unit(s) trimmed, ${unverifiedN} spec/wayback-only unit(s) marked unverified (briefing tail, no checklist line)`}; off-host params get inspect-only`);
console.log(`  probe        : ${doProbe ? `${probed} probed as '${probeRole}', ${signalsFound} confirmed/behavioural signals` : 'OFF (plan-only — set PROBE=1 AUTHORIZED=1 to probe)'}`);
if (mobileSeeded) console.log(`  mobile       : ${mobileSeeded} jobs from mobile-surface/mobile-dynamic`);
if (hostSeeded) console.log(`  host-level   : ${hostSeeded} jobs (fingerprint/header/feature keyed)`);
if (unroutable.size) console.log(`  ⚠ unroutable : ${[...unroutable.entries()].map(([s, n]) => `${s}×${n}`).join(', ')} — skill not installed under ${SKILLS_DIR}; routed to hunt-misc${installed.has('hunt-misc') ? '' : ' (NOT installed either → dropped)'}`);
console.log(`  jobs         : ${totalJobs} across ${jobs.size} specialists  → ${JOBSDIR}\\`);
console.log(`  dispatch load per specialist:`);
for (const [spec, n] of Object.entries(summary).sort((a, b) => b[1] - a[1])) console.log(`     ${spec.padEnd(22)} ${n}`);
console.log(`  wrote: jobs/<specialist>.json  +  ledger.json`);
