#!/usr/bin/env node
/**
 * surface-mapper.mjs — the unified "Surface Mapper" agent.
 *
 * ONE crawl pass over the target that does BOTH jobs at each page:
 *   (1) SURFACE  → links/forms/XHR params → tag taxonomy → surfaces[] + notes[]
 *   (2) JAVASCRIPT → inventory + download ALL js (inline, external, cross-domain,
 *                    and click-triggered chunks) → out/<host>/js/*.js + maps
 *
 * Drives the real signed-in Chrome via Interceptor:
 *   navigate → arm JS observer → scroll → click-ALL (except delete/logout)
 *   → harvest links/forms/XHR + JS inventory → (after crawl) download JS bodies.
 *
 * Usage: node crawl/surface-mapper.mjs "https://target/"
 * Env:   MAX_PAGES(50) MAX_DEPTH(4) MAX_CLICKS(40) SCROLLS(2) DELAY_MS(500)
 *        GROUP(sm) SCOPE("a.com,b.co.uk") OUTROOT(out) TIMESTAMP=1 | KEEP=1
 *
 * AUTH-AWARE MULTI-PASS (anonymous / authenticated / per-role):
 *   ROLE=<name>        write this pass to out/<host>/roles/<name>/ (else out/<host>/)
 *   Auth precedence per role: a CAPTURED session (out/_creds/session-<role>.json, from the
 *     hunt-login agent — restores cookies + localStorage, so passwordless/SSO/MFA + SPA JWT logins
 *     crawl AUTHENTICATED) → else scripted form login (ROLE_<role> in creds.env) → else current session.
 *   ROLE=anon          (or CLEAR_SESSION=1) clear cookies + web storage first → logged-out surface
 *   Run once per role (put the browser in that role's session first), e.g.:
 *       ROLE=anon  node crawl/surface-mapper.mjs "https://t/"      # logged-out pass (self-clears)
 *       ROLE=user  node crawl/surface-mapper.mjs "https://t/"      # logged in as a normal user
 *       ROLE=admin node crawl/surface-mapper.mjs "https://t/"      # logged in as admin
 *   Then diff them:  node crawl/surface-diff.mjs out/<host>
 */
import { execFileSync } from 'node:child_process';
import { crawlLimits } from '../lib/crawl-limits.mjs';
import { writeFileSync, mkdirSync, rmSync, readFileSync, existsSync, readdirSync, appendFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

if (process.env.INSECURE_TLS === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';  // targets with broken/expired certs
const BIN = process.env.INTERCEPTOR_BIN ||
  'C:\\Users\\YOUR-USERNAME\\AppData\\Local\\Programs\\Interceptor\\interceptor.exe';
const seed = process.argv[2];
if (!seed) { console.error('usage: node crawl/surface-mapper.mjs "https://target/"   (env: SCOPE, MAX_PAGES=50, MAX_DEPTH=4, MAX_CLICKS=40, SCROLLS=2, TIMESTAMP=1, KEEP=1)'); process.exit(1); }
const MAX_PAGES = Number(process.env.MAX_PAGES || 50);
const MAX_DEPTH = Number(process.env.MAX_DEPTH || 4);
// Role-aware via lib/crawl-limits.mjs: an authenticated role gets 0 clicks unless
// CLICK_AUTHED=1, and an operator-set MAX_CLICKS=0 is honoured rather than defaulted away.
const LIMITS = crawlLimits({ role: process.env.ROLE, anonDefault: 40 });
const MAX_CLICKS = LIMITS.maxClicks;
const SCROLLS = LIMITS.scrolls;
const DELAY_MS = Number(process.env.DELAY_MS || 500);
const GROUP = process.env.GROUP || 'sm';
const scopeHost = new URL(seed).hostname;
// output-dir key preserves a non-standard port (host_8443); scope checks stay port-agnostic on scopeHost.
const siteKey = (() => { try { const u = new URL(seed); const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) || (u.protocol === 'http:' && (!u.port || u.port === '80')); return u.hostname + (def ? '' : '_' + u.port); } catch { return scopeHost; } })();
import { baseDomain, scopeMatcher } from '../lib/scopefile.mjs';   // eTLD+1 aware (handles co.il / co.uk / com.au …)
import { loadSession, sessionHasCookies, cookiesFor, localStorageFor } from '../lib/session.mjs';
import { classifySurvivors } from '../lib/cookie-class.mjs';   // anon-baseline contamination rules
import { enumerateChunks, looksLikeWebpackRuntime } from '../lib/webpack-chunks.mjs';   // (F8) custom-webpack lazy chunk recovery
// The scope FILE wins over the flattened SCOPE env list when it is available. pipeline.mjs
// exports `SCOPE` by stripping '=' and '*.' off each pattern, which destroys the one distinction a
// narrow client scope depends on: '=host' means that host and NOT its subdomains. Flattened to a
// bare domain and then suffix-matched here, it authorized every subdomain of it. Reading the file
// through the shared matcher keeps hunt-queue, hunt-batch, hunt-feed, http-crawl, this collector
// and the outbound-request guard on ONE definition of in-scope.
const SCOPE_FILE = process.env.SCOPE_FILE || '';
const fileMatch = SCOPE_FILE ? scopeMatcher(SCOPE_FILE) : null;
const usingFile = !!(fileMatch && !fileMatch.empty);
// ENGAGEMENT scope — deliberately SEPARATE from the navigation scope below, and used for exactly
// two things: (1) what is DENIED, (2) whether a redirect landed somewhere we are allowed to be.
// It is NOT used to widen navigation. Pointing SCOPE at the whole engagement would let a crawl
// seeded at host A wander across the entire estate and file B's pages under A's output dir, so
// navigation stays pinned to the seed host while permission questions consult the real scope.
// Without this, the sweep path (sweep -> hunt -> recon-roles -> here) set neither SCOPE_FILE nor
// HOST_DENY, so isDenied() returned false for EVERY host: the collector ran this engagement with
// no deny list at all, and in-scope redirects were rejected because SCOPE was just the seed host.
const ENG_SCOPE_FILE = process.env.ENG_SCOPE_FILE || "";
const engRaw = ENG_SCOPE_FILE ? scopeMatcher(ENG_SCOPE_FILE) : null;
const engMatch = (engRaw && !engRaw.empty) ? engRaw : null;
const SCOPE = (process.env.SCOPE ? process.env.SCOPE.split(',') : [scopeHost])
  .map(s => s.trim().toLowerCase()).filter(Boolean);

// SCOPE governs NAVIGATION (which hosts we actively browse). HOST_DENY governs what is forbidden
// outright — the scope.md `!` lines (production). Deny ALWAYS wins over everything below.
const DENY = (process.env.HOST_DENY || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const isDenied = (u) => { let h; try { h = new URL(u).hostname.toLowerCase(); } catch { return false; } return DENY.some(d => h === d || h.endsWith('.' + d)) || !!(fileMatch && fileMatch.denies(h)) || !!(engMatch && engMatch.denies(h)); };
// MAP_ALL (default on): once we are crawling an IN-SCOPE host, map every endpoint that host talks
// to — sibling APIs (ajax.*), third-party integrations, payment/KYC vendors — because that is where
// the application's real data flows. Only endpoint MAPPING widens; navigation stays inside SCOPE,
// and session cookies are still sent to in-scope hosts ONLY. Denied hosts and pure analytics
// trackers are never mapped.
const MAP_ALL = process.env.MAP_ALL !== '0';

// SEED DENY GATE — the frontier starts as [{ url: seed }] with no check, so a denied host handed
// in as the seed was crawled regardless of every guard further down: the deny list only ever
// filtered links DISCOVERED during the crawl. Refuse before the browser is touched, so this costs
// the target zero requests. Exit 0, not 1: declining a forbidden target is correct behaviour, not
// a collector failure, and a non-zero exit would read as a broken host to the queue above.
const inScopeHost = (h) => usingFile ? !!fileMatch(h) : SCOPE.some(s2 => h === s2 || h.endsWith('.' + s2));
if (isDenied(seed)) {
  console.error('[surface-mapper] REFUSING ' + seed + ' — host is on the HARD DENY list. Nothing was requested.');
  console.error('[surface-mapper] deny sources: HOST_DENY=' + (DENY.length ? DENY.join(',') : '(empty)') + ' engScope=' + (ENG_SCOPE_FILE || '(none)') + ' scopeFile=' + (SCOPE_FILE || '(none)'));
  process.exit(0);
}
// DENY_CHECK_ONLY=1 — report the scope/deny verdict for the seed and exit WITHOUT crawling.
// Exists so the guard can be regression-tested in both directions (denied host refused, in-scope
// sibling allowed) at zero cost to the target. Verifying a deny list by actually crawling is the
// one test you cannot afford to get wrong, and "it printed REFUSING for the hosts I expected" is
// only half the check — a list that blocks everything would pass that too.
if (process.env.DENY_CHECK_ONLY === '1') {
  let h = ''; try { h = new URL(seed).hostname.toLowerCase(); } catch {}
  const inEng = engMatch ? !!engMatch(h) : null;
  console.log('ALLOWED  ' + h + '  denied=false  engagementScope=' + (inEng === null ? 'n/a' : inEng) + '  navScope=' + inScopeHost(h));
  process.exit(0);
}

const OUTROOT = process.env.OUTROOT || 'out';
const STAMP = process.env.TIMESTAMP === '1';
const ROLE = (process.env.ROLE || '').trim().replace(/[^a-zA-Z0-9_-]/g, '_');
const CLEAR_SESSION = process.env.CLEAR_SESSION === '1' || ROLE.toLowerCase() === 'anon';
// role-aware output: ROLE set → out/<host>/roles/<role>/ ; else legacy out/<host>/
const HOSTROOT = path.resolve(OUTROOT, siteKey);
const ROLEDIR = ROLE ? path.join(HOSTROOT, 'roles', ROLE) : HOSTROOT;
const OUTDIR = STAMP ? path.join(ROLEDIR, new Date().toISOString().replace(/[:.]/g, '-')) : ROLEDIR;

// ── append-only action log (F7) ──────────────────────────────────────────────────────────────
// pages[] and the click tally were only persisted in the final write at the end of the run. Two
// background crawls were killed by the host low-memory watchdog, and the record of what had been
// clicked died with the process — after a click incident on a real account there was no way to
// prove what had been touched, only to infer it from unchanged account state. An action log that
// survives only a clean exit is not an audit trail. One appendFileSync per page and per click.
const ACTION_LOG = path.join(ROLEDIR, 'crawl-actions.log');
let actionLogReady = false;
const logAction = (o) => {
  try {
    if (!actionLogReady) { mkdirSync(ROLEDIR, { recursive: true }); actionLogReady = true; }
    appendFileSync(ACTION_LOG, JSON.stringify({ ts: new Date().toISOString(), role: ROLE || 'anon', ...o }) + '\n');
  } catch {}
};

// ── credentials for automated per-role login (creds.env; never commit it) ──
// format:  LOGIN_URL=... USER_SEL=... PASS_SEL=... SUBMIT_SEL=... SUCCESS=...
//          ROLE_user=alice@x.com:pass     ROLE_admin=bob@x.com:pass   (password may contain ':')
function parseCreds(file) {
  const cfg = { roles: {} };
  if (!existsSync(file)) return cfg;
  for (const raw of readFileSync(file, 'utf8').split(/\r?\n/)) {
    const l = raw.trim(); if (!l || l.startsWith('#')) continue;
    const eq = l.indexOf('='); if (eq < 0) continue;
    const k = l.slice(0, eq).trim(); let v = l.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    if (/^ROLE_/i.test(k)) { const role = k.slice(5); const c = v.indexOf(':'); if (c > 0) cfg.roles[role] = { user: v.slice(0, c), pass: v.slice(c + 1) }; }
    else cfg[k] = v;
  }
  return cfg;
}
const CREDS = parseCreds(process.env.CREDS || path.resolve('creds.env'));
const ROLE_CREDS = (ROLE && CREDS.roles[ROLE]) ? CREDS.roles[ROLE] : null;
const mask = (u) => { const s = String(u || ''); return s.length <= 2 ? '**' : s.slice(0, 2) + '***'; };
const JSDIR = path.join(OUTDIR, 'js');
const MAPDIR = path.join(OUTDIR, 'maps');
const PAGESDIR = path.join(OUTDIR, 'pages');
const SPECSDIR = path.join(OUTDIR, 'specs');
const FRESH = process.env.KEEP !== '1' && !STAMP;
if (FRESH) { try { rmSync(OUTDIR, { recursive: true, force: true }); } catch {} }
[JSDIR, MAPDIR, PAGESDIR, SPECSDIR].forEach(d => mkdirSync(d, { recursive: true }));

// ── run-status marker (_run.json) ───────────────────────────────────────────────
// A crawl that is KILLED (stage timeout, OOM, Ctrl-C, browser bridge death) never
// reaches the surface-map.json write, so downstream code used to see "no roles" and
// report it as "target produced no surface" — an infrastructure failure masquerading
// as a clean negative. That is the worst possible lie for a pentest tool.
// We stamp status:'running' BEFORE the crawl and overwrite it with status:'complete'
// only after the report is written. A leftover 'running' is therefore positive proof
// the pass died mid-flight, and callers can tell "didn't finish" from "found nothing".
const RUNFILE = path.join(OUTDIR, '_run.json');
const writeRun = (o) => { try { writeFileSync(RUNFILE, JSON.stringify({ role: ROLE || 'default', seed, pid: process.pid, ...o }, null, 2)); } catch {} };
writeRun({ status: 'running', startedAt: new Date().toISOString() });
const RUN_T0 = Date.now();
// Mark a deliberate, orderly abort (bad seed, no bridge) as 'aborted' rather than
// leaving it indistinguishable from a kill — aborted is a real verdict, kill is not.
const abortRun = (reason) => writeRun({ status: 'aborted', reason: String(reason).slice(0, 200), startedAt: new Date(RUN_T0).toISOString(), endedAt: new Date().toISOString() });
process.on('uncaughtException', (e) => { abortRun('uncaughtException: ' + (e && e.message)); throw e; });

// ───────────── Interceptor driver ─────────────
function ic(args) { try {
  const out = execFileSync(BIN, [...args, '--group', GROUP], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 45000, maxBuffer: 64 * 1024 * 1024, });
  const i = out.indexOf('{'); return i === -1 ? null : JSON.parse(out.slice(i)); } catch { return null; } }
function icRaw(args) { try { execFileSync(BIN, [...args, '--group', GROUP], { stdio: 'ignore', timeout: 45000 }); } catch {} }
function icText(args) { try { return execFileSync(BIN, [...args, '--group', GROUP], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 45000, maxBuffer: 64 * 1024 * 1024, }); } catch (e) { return (e.stdout || '') + ''; } }
// Synchronous pause WITHOUT spinning: Atomics.wait parks the thread for `ms` at zero CPU, so parallel
// role passes / hosts on the same box no longer contend (the old busy-wait pegged a core per pause).
const __sleepCell = new Int32Array(new SharedArrayBuffer(4));
const sleep = (ms) => { if (ms > 0) Atomics.wait(__sleepCell, 0, 0, ms); };
// OS-level Chrome cert-interstitial bypass: Interceptor's extension is barred from the
// chrome-error page, but REAL keystrokes land on it. Focus the "Privacy error" window and type
// the "thisisunsafe" backdoor. Windows-only (WScript.Shell). Chrome then remembers proceed per host.
// SendKeys goes to whatever window holds keyboard focus, NOT to the window AppActivate picked:
// Windows' foreground lock lets a background process' AppActivate report success while the window
// only flashes in the taskbar, so the keystrokes landed in the operator's editor/terminal instead.
// Re-read the real foreground window title via Win32 and only type if it IS the interstitial.
function osCertBypass() {
  if (process.platform !== 'win32') return false;
  const ps = `
Add-Type -Namespace W -Name N -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);'
$ws = New-Object -ComObject WScript.Shell
$a = $false
foreach ($t in @('Privacy error','Your connection is not private')) { if ($ws.AppActivate($t)) { $a = $true; break } }
if (-not $a) { Write-Output 'False'; exit }
Start-Sleep -Milliseconds 700
$sb = New-Object System.Text.StringBuilder 512
[void][W.N]::GetWindowText([W.N]::GetForegroundWindow(), $sb, 512)
if ($sb.ToString() -match 'Privacy error|Your connection is not private') { $ws.SendKeys('thisisunsafe'); Write-Output 'True' } else { Write-Output 'False' }
`;
  try { const out = execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', timeout: 15000 }); return /True/i.test(out); } catch { return false; }
}
// Interceptor list commands have returned results under different keys across versions; a SPA's
// XHR were silently lost when `?.data` was undefined (0 traffic despite ~60 calls). Normalize to
// an array regardless of the wrapper key.
function icList(args) { const r = ic(args); if (!r) return []; if (Array.isArray(r)) return r; return r.data || r.entries || r.requests || r.items || r.links || r.forms || r.cookies || []; }
const netEntries = () => icList(['net', 'log', '--json']);
// SPAs fire API calls asynchronously after `wait-stable` returns (and may poll forever). Wait until
// the net-log count stops growing (or a cap), so the XHR are actually captured.
function settleNet(maxMs = 5000) {
  let prev = -1, stable = 0; const t0 = Date.now();
  while (Date.now() - t0 < maxMs) { const n = netEntries().length; if (n === prev) { if (++stable >= 2) break; } else stable = 0; prev = n; sleep(400); }
}
function evalMain(js, _noReload) {
  const out = icText(['eval', js]);
  return out.split(/\r?\n/).filter(l => l.trim() && !/^\[[0-9a-f]+\]\s*→/.test(l)).join('\n').trim();
}
function parseEval(t) { if (!t) return null; try { const v = JSON.parse(t); return (v && typeof v === 'object' && 'value' in v) ? JSON.parse(v.value) : v; } catch { return null; } }
function readBigString(expr) {
  const tmpFile = path.join(process.env.TEMP || '/tmp', `sm-big-${process.pid}-${Date.now()}.txt`);
  try {
    execFileSync(BIN, ['save', '--isolated', '--out', tmpFile, `new Blob([(${expr})+''],{type:'text/plain'})`, '--group', GROUP],
      { stdio: 'ignore', timeout: 60000 });
    if (existsSync(tmpFile)) {
      const s = readFileSync(tmpFile, 'utf8');
      try { rmSync(tmpFile); } catch {}
      return s.length ? s : null;
    }
  } catch {}
  try { rmSync(tmpFile); } catch {}
  const lenStr = evalMain(`(function(){try{var t=(${expr})+'';window.__b=btoa(unescape(encodeURIComponent(t)));return window.__b.length;}catch(e){window.__b='';return -1;}})()`);
  const len = Number((lenStr || '').trim());
  if (!Number.isFinite(len) || len <= 0) return null;
  let b64 = ''; const CH = 40000;
  for (let i = 0; i < len; i += CH) b64 += evalMain(`window.__b.slice(${i},${i + CH})`).replace(/\s+/g, '');
  try { const s = Buffer.from(b64, 'base64').toString('utf8'); return s.length ? s : null; } catch { return null; }
}
const isSourceMap = (t) => { try { const j = JSON.parse(t); return !!(j && (j.version === 3 || typeof j.mappings === 'string')); } catch { return false; } };
const pageSlug = (u) => { try { const x = new URL(u); let n = (x.pathname + (x.search ? '_' + x.search : '')).replace(/[^a-zA-Z0-9._-]/g, '_'); if (!n || n === '_') n = 'index'; return n.slice(0, 120) + '_' + createHash('md5').update(u).digest('hex').slice(0, 6); } catch { return 'p_' + createHash('md5').update(u).digest('hex').slice(0, 8); } };
// bounded-concurrency pool (parallelize the Node-fetch download phase)
async function pool(items, limit, fn) { let i = 0; const run = async () => { while (i < items.length) { const idx = i++; await fn(items[idx]); } }; await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run)); }

// ───────────── session + automated login ─────────────
function inScopeCookieCount() {
  const inScope = (dom) => { const d = String(dom || '').replace(/^\./, '').toLowerCase();
    return !!d && (d === scopeHost || scopeHost.endsWith('.' + d) || SCOPE.some(s => d === s || d.endsWith('.' + s))); };
  const seen = new Set();
  let ok = false;
  for (const dom of [...new Set([...SCOPE, scopeHost])]) {
    const c = ic(['cookies', String(dom), '--json']);
    const arr = Array.isArray(c) ? c : (c?.data || c?.cookies || []);
    if (c === null) continue;                       // this query failed — try the others
    ok = true;
    for (const k of arr) if (inScope(k.domain)) seen.add(`${k.name}@${k.domain}`);
  }
  if (ok) return seen.size;
  // every domain-scoped query failed — fall back to the full dump (now with a big maxBuffer)
  const c = ic(['cookies', '--json']);
  if (c === null) return -1;                        // -1 = probe broken, NOT "zero cookies"
  const arr = Array.isArray(c) ? c : (c?.data || c?.cookies || []);
  return arr.filter(k => inScope(k.domain)).length;
}
// List the in-scope cookies currently in the browser, with enough detail to delete them.
// Domain-scoped queries only: a full \`cookies --json\` dump can be thousands of cookies.
function inScopeCookieList() {
  const inScope = (dom) => { const d = String(dom || '').replace(/^\./, '').toLowerCase();
    return !!d && (d === scopeHost || scopeHost.endsWith('.' + d) || SCOPE.some(s => d === s || d.endsWith('.' + s))); };
  const out = new Map();
  for (const dom of [...new Set([...SCOPE, scopeHost])]) {
    const c = ic(['cookies', String(dom), '--json']);
    if (c === null) continue;
    const arr = Array.isArray(c) ? c : (c?.data || c?.cookies || []);
    for (const k of arr) if (inScope(k.domain)) out.set(`${k.name}@${k.domain}${k.path || '/'}`, k);
  }
  return [...out.values()];
}
// A TRUE anon pass. The Interceptor CLI has no bulk cookie-clear: 'cookies clear',
// 'cookies delete --all' and 'cookies clear-all' DO NOT EXIST, and because the CLI exits 0
// even on error, the old loop reported "cookies cleared" while clearing nothing — leaving the
// authenticated session in place and making the anon baseline identical to the authed passes.
// Delete in-scope cookies ONE BY ONE via the real command ('cookies delete <url> <name>').
// Deliberately NOT using 'interceptor clear cookies': that wipes the whole browser profile,
// logging the operator out of every unrelated site on the machine.
function clearSession() {
  const before = inScopeCookieList();
  let deleted = 0;
  for (const c of before) {
    const dom = String(c.domain || scopeHost).replace(/^\./, '');
    const pth = c.path || '/';
    const url = `${c.secure === false ? 'http' : 'https'}://${dom}${pth}`;
    try {
      const out = execFileSync(BIN, ['cookies', 'delete', url, c.name, '--group', GROUP],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000 }) || '';
      if (!/(^|\n)\s*error:/i.test(out)) deleted++;
    } catch {}
  }
  icRaw(['navigate', seed]); icRaw(['wait-stable']);
  try { evalMain('try{localStorage.clear();sessionStorage.clear();}catch(e){};"ok"', false); } catch {}
  // Navigating after the delete makes the server issue FRESH anonymous cookies (Cloudflare
  // __cf_bm, device, campaign…). Those are what a real anonymous visitor gets, so their presence
  // is CORRECT and must not be reported as contamination. Only a cookie that survived the delete
  // UNCHANGED (same name AND same value) means the clear actually failed.
  // Whether a survivor invalidates the anon baseline depends on whether it can CARRY A
  // SESSION — not on whether its name happens to be in a list. See lib/cookie-class.mjs
  // for the rules; it is shared + unit-tested so this judgement has one definition.
  const beforeVals = new Map(before.map(c => [`${c.name}@${c.domain}`, String(c.value)]));
  const after = inScopeCookieList();
  const survived = after.filter(c => beforeVals.get(`${c.name}@${c.domain}`) === String(c.value));
  const reissued = after.filter(c => !survived.includes(c));
  const { sessionBearing: authSurvived, benign: benignSurvived } = classifySurvivors(survived);
  if (authSurvived.length) {
    console.log(`[surface-mapper] *** WARNING: anon clear FAILED — ${authSurvived.length} session cookie(s) survived unchanged: ${authSurvived.map(c => c.name).join(', ')}. This pass is NOT a clean anon baseline; role comparison against it is invalid. ***`);
    if (benignSurvived.length) console.log(`[surface-mapper]     (${benignSurvived.length} non-session cookie(s) also survived (locale/analytics/widget) — ignored: ${benignSurvived.map(c => c.name).join(', ')})`);
    try { writeFileSync(path.join(OUTDIR, '_anon_contaminated'), `${authSurvived.map(c => c.name).join(', ')}\n`); } catch {}
  } else {
    console.log(`[surface-mapper] anon clear OK — deleted ${deleted}/${before.length}; ${reissued.length} fresh anonymous cookie(s) re-issued by the server (${reissued.map(c => c.name).join(', ') || 'none'}) — expected.${benignSurvived.length ? ` (${benignSurvived.length} non-session cookies survived (locale/analytics/widget) — ignored)` : ''}`);
  }
  return authSurvived.length === 0;
}
// fill an input (React/Vue-safe: native value setter + input/change events). value never logged.
function fillField(sel, value) {
  return evalMain(`(function(){try{var el=document.querySelector(${JSON.stringify(sel)});if(!el)return 'no-el';var proto=el.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;var set=Object.getOwnPropertyDescriptor(proto,'value').set;set.call(el,${JSON.stringify(value)});el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));return 'ok';}catch(e){return 'err:'+e.message;}})()`, false);
}
const DEFAULT_USER_SEL = 'input[type=email],input[name=email],input[name=username],input[name=user],input[name=login],input[name=userName],#username,#email,#user';
const DEFAULT_PASS_SEL = 'input[type=password],input[name=password],input[name=pass],#password,#pass';
function doLogin(role, creds, cfg) {
  const loginUrl = cfg.LOGIN_URL || seed;
  clearSession();                                   // clean slate so roles never bleed together
  icRaw(['navigate', loginUrl]); icRaw(['wait-stable']); sleep(600);
  if (!/^https?:/i.test(evalMain('location.href') || '')) { if (osCertBypass()) { icRaw(['navigate', loginUrl]); icRaw(['wait-stable']); sleep(800); } }   // OS-level cert-interstitial bypass
  const userSel = cfg.USER_SEL || DEFAULT_USER_SEL;
  const passSel = cfg.PASS_SEL || DEFAULT_PASS_SEL;
  const fu = fillField(userSel, creds.user);
  const fp = fillField(passSel, creds.pass);
  if (fu !== 'ok' || fp !== 'ok') { console.log(`[login] ${role}: login fields not found (user:${fu} pass:${fp}) — set USER_SEL / PASS_SEL / LOGIN_URL in creds.env`); return false; }
  if (cfg.SUBMIT_SEL) icRaw(['click', '--selector', cfg.SUBMIT_SEL]);
  else evalMain(`(function(){var p=document.querySelector(${JSON.stringify(passSel)});if(p&&p.form){if(p.form.requestSubmit)p.form.requestSubmit();else p.form.submit();return 'submit';}return 'no-form';})()`, false);
  icRaw(['wait-stable']); sleep(1400);
  const href = evalMain('location.href') || '';
  let ok;
  if (cfg.SUCCESS) { const s = cfg.SUCCESS; ok = /^[.#\[]/.test(s) ? evalMain(`document.querySelector(${JSON.stringify(s)})?'y':'n'`, false) === 'y' : href.includes(s); }
  else { const n = inScopeCookieCount(); ok = !/login|sign-?in|auth/i.test(href) && n !== 0; }   // moved off login + got a cookie (n<0 = probe broken, don't fail on it)
  console.log(`[login] ${role}: ${ok ? 'OK' : 'UNVERIFIED'}  (user=${mask(creds.user)}, cookies=${inScopeCookieCount()}, at ${href.slice(0, 60)})`);
  return ok;
}

// Reuse a captured browser session (out/_creds/session-<role>.json) instead of force-logging-in.
// This is how non-scriptable logins (passwordless email code / SSO / MFA) reach the crawl: the
// hunt-login agent captured the session once; here we restore it so the authed SPA actually boots.
// Vue/React SPAs usually keep the JWT in localStorage (restorable via eval) and send it as a Bearer
// header — so localStorage injection alone often authenticates the app even without the cookie.
function applyCapturedSession(role, s) {
  icRaw(['navigate', seed]); icRaw(['wait-stable']); sleep(400);
  let origin = seed; try { origin = new URL(seed).origin; } catch {}
  // localStorage (+ sessionStorage best-effort) for the seed origin
  let lsN = 0;
  let ls = localStorageFor(s, origin);
  // HEADER-BORNE SESSION FALLBACK (2026-12-03).
  // A capture made at the LOGIN origin carries an `origins` entry only for that origin (e.g.
  // https://login.example-app.test), but the token it holds is replayed as a REQUEST HEADER (a
  // custom x-<app>-token, Authorization: Bearer ...) and is origin-independent. Crawling any
  // OTHER host of the same engagement therefore asked for its own origin, got [], injected
  // nothing, and the pass ran ANONYMOUS while still being labelled with the role — poisoning
  // every downstream access-control job.
  //
  // lib/session.mjs stays STRICT on purpose (its own test asserts no cross-origin leak, including
  // between siblings of one eTLD+1), because that library is also used by code with no scope
  // context. The decision to widen belongs HERE, where the engagement scope is known: we inject
  // the captured keys only when the host we are crawling is IN SCOPE and not explicitly denied.
  // A third-party origin the crawl wanders onto can therefore never receive the token.
  if (!ls.length) {
    const denied = fileMatch ? fileMatch.denies(scopeHost) : false;
    const allowed = !denied && (fileMatch ? fileMatch(scopeHost)
      : SCOPE.some(d => scopeHost === d || scopeHost.endsWith('.' + d)));
    if (allowed) {
      const seen = new Set(); const union = [];
      for (const o of (s.origins || [])) for (const it of (Array.isArray(o.localStorage) ? o.localStorage : [])) {
        if (!it || !it.name || seen.has(it.name)) continue;
        seen.add(it.name); union.push(it);
      }
      if (union.length) {
        ls = union;
        console.log(`[surface-mapper] header-borne session: capture has no origins entry for ${origin}, reusing ${union.length} captured localStorage key(s) (host is in scope).`);
      }
    } else {
      console.log(`[surface-mapper] no captured localStorage for ${origin} and the host is ${denied ? 'DENIED by scope' : 'outside scope'} — injecting nothing.`);
    }
  }
  if (ls.length) { try { const payload = JSON.stringify(ls.map(x => ({ name: x.name, value: x.value }))); const r = evalMain(`(function(){try{var a=${payload};a.forEach(function(x){localStorage.setItem(x.name,x.value)});return String(a.length);}catch(e){return 'err:'+e.message;}})()`, false); lsN = /^\d+$/.test((r || '').trim()) ? Number(r.trim()) : 0; } catch {} }
  // cookies: best-effort via Interceptor's cookie-set CLI (schema varies); non-httpOnly also via JS
  let ckN = 0, ckFail = 0;
  const failed = [];
  // Interceptor/Chrome cookies.set: ONE json arg; 'url' is REQUIRED; sameSite must be one of
  // lax|no_restriction|strict|unspecified (NOT Playwright's Lax/None/Strict). The CLI exits 0 even
  // on error (it prints "error:" on stdout), so success MUST be detected from the output, never
  // from execFileSync throwing.
  const SS = { strict: 'strict', lax: 'lax', none: 'no_restriction', no_restriction: 'no_restriction', unspecified: 'unspecified' };
  for (const c of cookiesFor(s, scopeHost)) {
    const dom = String(c.domain || scopeHost).replace(/^\./, '');
    const pth = c.path || '/';
    const details = { url: `${c.secure === false ? 'http' : 'https'}://${dom}${pth}`, name: c.name, value: String(c.value), path: pth };
    if (c.domain && String(c.domain).startsWith('.')) details.domain = c.domain;   // host-only unless the capture said otherwise
    if (c.secure !== undefined) details.secure = !!c.secure;
    if (c.httpOnly !== undefined) details.httpOnly = !!c.httpOnly;
    const ss = SS[String(c.sameSite || '').toLowerCase()]; if (ss) details.sameSite = ss;
    if (typeof c.expires === 'number' && c.expires > 0) details.expirationDate = c.expires;
    let set = false;
    try {
      const out = execFileSync(BIN, ['cookies', 'set', JSON.stringify(details), '--group', GROUP],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000 }) || '';
      if (!/(^|\n)\s*error:/i.test(out) && /"name"\s*:/.test(out)) set = true;
    } catch {}
    // last resort for non-httpOnly cookies only (httpOnly is unreachable from JS by design)
    if (!set && !c.httpOnly) {
      try { const r = evalMain(`document.cookie=${JSON.stringify(`${c.name}=${c.value}; path=${pth}`)};"ok"`, false); if ((r || '').trim() === 'ok') set = true; } catch {}
    }
    if (set) ckN++; else { ckFail++; failed.push(c.name); }
  }
  // reload so the SPA boots with the restored session
  icRaw(['navigate', seed]); icRaw(['wait-stable']); sleep(900);
  const ck = inScopeCookieCount();
  console.log(`[surface-mapper] CAPTURED session for '${role}': restored ${ckN}/${ckN + ckFail} cookie(s) + ${lsN} localStorage key(s) (in-scope cookies now ${ck}). Skipping form login.`);
  if (ckFail) console.log(`[surface-mapper] WARNING: ${ckFail} cookie(s) FAILED to restore: ${failed.join(', ')}`);
  // A role pass that could not restore a session is NOT an authenticated pass. Say so loudly:
  // silently crawling logged-out while labelled '<role>' poisons every downstream access-control job.
  // A header-borne session carries NO useful cookie for the crawled origin by design: the token
  // sits in localStorage and is replayed as a request header. Judging "logged-out" on cookies
  // alone therefore cried wolf on every such pass (and stayed silent when lsN was the thing that
  // was 0). Only an empty restore on BOTH axes means this pass is really anonymous.
  if (ck === 0 && lsN === 0) console.log(`[surface-mapper] *** WARNING: restored 0 in-scope cookies AND 0 localStorage keys — this '${role}' pass is effectively LOGGED-OUT. Do not trust role-comparison results from it. Re-capture with hunt-login. ***`);
  else if (ck === 0) console.log(`[surface-mapper] note: 0 in-scope cookies, but ${lsN} localStorage key(s) restored — treating '${role}' as a HEADER-BORNE session (token replayed as a request header).`);
  else if (ck < 0) console.log(`[surface-mapper] WARNING: could not read the cookie store (probe failed) — auth state for '${role}' is UNKNOWN, not confirmed.`);
  if (!ckN && !lsN) console.log(`[surface-mapper] WARNING: captured session had nothing for ${origin} — crawl may still be logged-out. Re-capture with hunt-login.`);
  return ckN > 0 || lsN > 0;
}

// ───────────── tag taxonomy ─────────────
import { PARAM_RULES, PATH_RULES, FIELD_TYPE_RULES, classifyParam, classifyPath, loadCustomRules } from '../lib/taxonomy.mjs';   // single source of truth (item 37)
loadCustomRules(HOSTROOT);

// tracking-param + ad-host denylists (drop noise before tagging)
const TRACK_PREFIX = ['at_', 'utm_', 'ns_', 'ga_', 'mc_', '_hs', 'pk_', 'matomo_', 'piwik_', 'wt_', 'wt.'];
const TRACK_EXACT = new Set(['xtor', 'ocid', 'cmp', 'cmpid', 'icid', 'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'igshid', 'mkt_tok', '_ga', '_gl', 'yclid', 'spm', 'scm', 'vero_id', 'ref_src', 'ref_url', 'source', 'referrer', 'xtatc']);
const isTracking = (n) => { const x = String(n).toLowerCase(); return TRACK_EXACT.has(x) || TRACK_PREFIX.some(p => x.startsWith(p)); };
const TRACK_HOSTS = [/doubleverify/, /permutive/, /optimizely/, /privacy-mgmt/, /google-analytics/, /googletagmanager/, /doubleclick/, /scorecardresearch/, /chartbeat/, /nr-data/, /newrelic/, /\bsegment\./, /amplitude/, /hotjar/, /cookielaw/, /onetrust/, /quantserve/, /criteo/, /adsystem/, /adservice/, /\bbat\.bing/, /facebook\.com\/tr/, /branch\.io/, /mparticle/];
const isTrackHost = (h) => TRACK_HOSTS.some(re => re.test(h));
let trackingDropped = 0;

// ───────────── click gate (click all except delete/logout) ─────────────
const CLICKABLE = 'button,[role=button],[role=tab],[role=menuitem],[role=menuitemcheckbox],[role=menuitemradio],[role=link],[role=option],[role=switch],[role=treeitem],summary,[aria-expanded],[aria-haspopup],[aria-pressed],[aria-checked],a[href="#"],a[href=""],a[href^="javascript:"],[onclick],[ng-click],[data-ng-click],[data-toggle],[data-bs-toggle],[data-action],[data-click],[jsaction]';
const FW_CLICK_ATTRS = ['(click)', '@click', 'v-on:click', 'wire:click', 'x-on:click'];
const LOGOUT_RE = /(logout|log\s*out|sign\s*out|signout)/i;
const DELETE_RE = /(delete|remove|destroy|trash|wipe|erase)/i;
function clickDecision(e) {
  const hay = `${e.text || ''} ${e.aria || ''} ${e.title || ''} ${e.id || ''} ${e.classes || ''}`.toLowerCase();
  if (LOGOUT_RE.test(hay)) return 'deny-logout';
  if (DELETE_RE.test(hay)) return 'deny-delete';
  return 'click';
}
const elLabel = (e) => { const t = (e.text || e.aria || e.title || '').trim(); return t ? t : `[${e.classes || e.id || 'el'}]`; };
const ENUM_JS = `(()=>{const S='${CLICKABLE}';const FW=${JSON.stringify(FW_CLICK_ATTRS)};var set=new Set();var els=[...document.querySelectorAll(S)];els.forEach(function(el){set.add(el);});var all=document.getElementsByTagName('*');for(var i=0;i<all.length;i++){var el=all[i];if(set.has(el))continue;for(var j=0;j<FW.length;j++){if(el.hasAttribute(FW[j])){els.push(el);set.add(el);break;}}}return JSON.stringify(els.map((el,i)=>{el.setAttribute('data-spider-idx',i);const cn=(el.className&&el.className.toString)?el.className.toString():'';return{idx:i,text:(el.innerText||'').trim().slice(0,80),aria:(el.getAttribute('aria-label')||'').slice(0,80),title:(el.getAttribute('title')||'').slice(0,80),id:el.id||'',classes:cn.slice(0,80)};}));})()`;

function enumerateClickables() { const r = parseEval(evalMain(ENUM_JS, false)); return Array.isArray(r) ? r : []; }

// ───────────── JS inventory (browser, tiny JSON) ─────────────
const OBS_JS = `window.__sj=window.__sj||[];var __add=function(u){try{var a=new URL(u,location.href).href;if(/\\.m?js(\\?|$)/i.test(a)&&window.__sj.indexOf(a)<0)window.__sj.push(a);}catch(e){}};try{new PerformanceObserver(function(l){l.getEntries().forEach(function(e){if(e.initiatorType==='script'||/\\.m?js(\\?|$)/i.test(e.name))__add(e.name);});}).observe({type:'resource',buffered:true});}catch(e){}performance.getEntriesByType('resource').forEach(function(e){if(e.initiatorType==='script'||/\\.m?js(\\?|$)/i.test(e.name))__add(e.name);});Array.prototype.slice.call(document.scripts).forEach(function(s){if(s.src)__add(s.src);});'ok';`;
const INLINE_META_JS = `JSON.stringify(Array.prototype.slice.call(document.scripts).map(function(s,i){return {i:i,src:!!s.src,len:(s.textContent||'').length};}).filter(function(x){return !x.src && x.len>20;}))`;
// (item 23/43) In-page hooks. Interceptor's net log has RESPONSE bodies + request HEADERS but never the
// request BODY — so every POST/PUT/PATCH param was invisible (analyze's body decomposition was dead code).
// This wraps fetch / XMLHttpRequest to record method, url, headers and body (8 KB cap) into
// window.__reqs, and WebSocket / EventSource to record the URL + first frames into window.__ws.
// Idempotent per page (window.__hkd); re-armed after every navigation.
const HOOK_JS = `(function(){if(window.__hkd)return 'ok';window.__hkd=1;window.__reqs=[];window.__ws=[];var cap=function(m,u,b,h){try{var o={m:String(m||'GET').toUpperCase(),u:new URL(u,location.href).href,h:h||{},b:null};if(b!=null){if(typeof b==='string')o.b=b.slice(0,8192);else if(typeof URLSearchParams!=='undefined'&&b instanceof URLSearchParams)o.b=b.toString().slice(0,8192);else if(typeof FormData!=='undefined'&&b instanceof FormData){var p=[];b.forEach(function(v,k){p.push(encodeURIComponent(k)+'='+(typeof v==='string'?encodeURIComponent(v):'[file]'));});o.b=p.join('&').slice(0,8192);}else if(typeof Blob!=='undefined'&&b instanceof Blob){o.b='[blob:'+b.size+']';}else if(b instanceof ArrayBuffer||ArrayBuffer.isView(b)){o.b='[binary:'+(b.byteLength||0)+']';}else{try{o.b=JSON.stringify(b).slice(0,8192);}catch(e){o.b='[obj]';}}}if(window.__reqs.length<400)window.__reqs.push(o);}catch(e){}};var of=window.fetch;if(of){window.fetch=function(i,init){try{var u=(typeof i==='string')?i:(i&&i.url)||'';var m=(init&&init.method)||(i&&i.method)||'GET';var h={};var hh=(init&&init.headers)||(i&&i.headers);if(hh){if(typeof hh.forEach==='function')hh.forEach(function(v,k){h[k]=String(v).slice(0,200);});else for(var k in hh)h[k]=String(hh[k]).slice(0,200);}cap(m,u,init&&init.body,h);}catch(e){}return of.apply(this,arguments);};}var XP=XMLHttpRequest.prototype,oo=XP.open,os=XP.send,osh=XP.setRequestHeader;XP.open=function(m,u){this.__m=m;this.__u=u;this.__h={};return oo.apply(this,arguments);};XP.setRequestHeader=function(k,v){try{this.__h[k]=String(v).slice(0,200);}catch(e){}return osh.apply(this,arguments);};XP.send=function(b){cap(this.__m,this.__u,b,this.__h);return os.apply(this,arguments);};var OW=window.WebSocket;if(OW){var W=function(u,p){var s=p===undefined?new OW(u):new OW(u,p);var rec={u:String(u),sent:[],recv:[],t:Date.now()};window.__ws.push(rec);var osd=s.send;s.send=function(d){try{if(rec.sent.length<20)rec.sent.push(typeof d==='string'?d.slice(0,2048):'[binary]');}catch(e){}return osd.apply(this,arguments);};s.addEventListener('message',function(ev){try{if(rec.recv.length<20)rec.recv.push(typeof ev.data==='string'?ev.data.slice(0,2048):'[binary]');}catch(e){}});return s;};W.prototype=OW.prototype;W.CONNECTING=0;W.OPEN=1;W.CLOSING=2;W.CLOSED=3;window.WebSocket=W;}var OE=window.EventSource;if(OE){var E=function(u,c){window.__ws.push({u:String(u),sse:true,sent:[],recv:[],t:Date.now()});return c===undefined?new OE(u):new OE(u,c);};E.prototype=OE.prototype;window.EventSource=E;}return 'ok';})()`;
function armPage() { try { evalMain(HOOK_JS, false); } catch {} evalMain(OBS_JS, false); }
let pageReqs = [], pageWs = [];
function drainReqs() {
  const r = parseEval(evalMain(`JSON.stringify({r:window.__reqs||[],w:window.__ws||[]})`)) || {};
  for (const x of (r.r || [])) pageReqs.push(x);
  for (const w of (r.w || [])) if (!pageWs.some(y => y.u === w.u && y.t === w.t)) pageWs.push(w);
  try { evalMain('window.__reqs=[];"ok"', false); } catch {}
}
let reqBodiesCaptured = 0, wsCaptured = 0; const wsSeen = new Set();

// ───────────── stores ─────────────
const surfaces = new Map();
function addSurface({ url, method, param, source }) {
  if (param && isTracking(param)) { trackingDropped++; return; }
  let u; try { u = new URL(url); } catch { return; }
  const p = u.pathname;
  const key = `${method} ${u.host}${p}?${param || ''}`;   // host in the key: cross-host same-path endpoints must not merge
  if (surfaces.has(key)) { surfaces.get(key).seen++; return; }
  const tagSet = new Map();
  const record = (r) => r.tags.forEach(t => tagSet.set(t, { specialist: r.specialist, signal: r.signal }));
  if (param) classifyParam(param).forEach(record);
  classifyPath(p).forEach(record);
  const offHost = u.hostname.toLowerCase() !== scopeHost.toLowerCase() && !SCOPE.some(s => u.hostname.toLowerCase() === s || u.hostname.toLowerCase().endsWith('.' + s));
  surfaces.set(key, { id: 's' + (surfaces.size + 1), url: p + (param ? `?${param}=` : ''), path: p, host: offHost ? u.host : undefined, origin: u.origin, absUrl: u.origin + p + (param ? `?${param}=` : ''), offHost, method, param: param || null, source, seen: 1,
    tags: [...tagSet.keys()], specialists: [...new Set([...tagSet.values()].map(v => v.specialist))], signals: [...new Set([...tagSet.values()].map(v => v.signal))], status: 'pending' });
}
let totalClicked = 0, totalSkipped = 0;
const notes = []; const noteKeys = new Set();
function addNote(n) { let p; try { p = new URL(n.page).pathname; } catch { p = n.page; } const k = `${n.type}|${p}|${n.label}`; if (noteKeys.has(k)) return; noteKeys.add(k); notes.push({ ...n, path: p }); }
const external = new Set(); const inline = [];
const deniedHits = new Set();   // out-of-scope URLs the app referenced — refused, and reported
const allUrls = new Set(); const traffic = []; const failedPages = []; const redirectedPages = []; let storageDump = null; let scopedCookies = [];

function harvestForms(pageUrl) {
  for (const f of icList(['forms', '--json'])) {
    const method = (typeof f.method === 'string' && f.method ? f.method : 'get').toUpperCase(); // <input name="method"> (e.g. Kratos) shadows form.method
    let action; try { action = new URL(f.action || pageUrl, pageUrl).href; } catch { action = pageUrl; }
    if (isDenied(action)) { deniedHits.add(action); continue; }
    if (!inScope(action)) continue;
    for (const field of f.fields || []) {
      if (!field.name) continue;
      addSurface({ url: action, method, param: field.name, source: 'form' });
      for (const r of FIELD_TYPE_RULES) if (r.type.test(field.type || '')) {
        let au; try { au = new URL(action); } catch { continue; }
        const s = surfaces.get(`${method} ${au.host}${au.pathname}?${field.name}`);
        if (s) { r.tags.forEach(t => { if (!s.tags.includes(t)) s.tags.push(t); }); if (!s.specialists.includes(r.specialist)) s.specialists.push(r.specialist); if (!s.signals.includes(r.signal)) s.signals.push(r.signal); }
      }
    }
  }
}
function clickPass(pageUrl, depth) {
  const els = enumerateClickables();
  const base = (() => { try { return new URL(pageUrl).pathname; } catch { return null; } })();
  const toClick = [];
  for (const e of els) {
    const d = clickDecision(e);
    if (d === 'deny-delete') { totalSkipped++; addNote({ type: 'delete-control', page: pageUrl, label: elLabel(e), tags: ['access-control', 'idor'], specialist: 'hunt-access-control, hunt-idor', recommendation: 'Delete/remove control present but NOT clicked. Manually test broken access control: can user A delete user B\'s resource? Verify authz + IDOR on the id + CSRF.' }); continue; }
    if (d === 'deny-logout') { totalSkipped++; addNote({ type: 'logout-control', page: pageUrl, label: elLabel(e), tags: ['session'], specialist: 'hunt-session', recommendation: 'Logout control skipped to preserve the session.' }); continue; }
    toClick.push(e.idx);
  }
  let clicked = 0;
  for (const idx of toClick) {
    if (clicked >= MAX_CLICKS) break;
    // logged BEFORE the click: a process killed mid-click must still leave the attempt on disk
    logAction({ act: 'click', page: pageUrl, idx, label: String(elLabel(els.find(x => x.idx === idx) || {}) || '').slice(0, 80) });
    icRaw(['click', '--selector', `[data-spider-idx='${idx}']`]);
    clicked++; totalClicked++;
    sleep(300); icRaw(['wait-stable']);
    harvestForms(pageUrl);
    const href = evalMain('location.href'); let p = null; try { p = new URL(href).pathname; } catch {}
    if (base && p && p !== base) {
      if (!seen.has(tmpl(href)) && inScope(href) && !isDenied(href)) queue.unshift({ url: href, depth: depth + 1 });
      drainReqs(); icRaw(['navigate', pageUrl]); icRaw(['wait-stable']); sleep(250); armPage(); enumerateClickables();
    }
  }
  return clicked;
}

// ───────────── crawl (one pass: surface + JS) ─────────────
const inScope = (href) => { let h; try { h = new URL(href).hostname.toLowerCase(); } catch { return false; } return usingFile ? fileMatch(h) : SCOPE.some(s => h === s || h.endsWith('.' + s)); };
const tmpl = (href) => { const u = new URL(href); const names = [...u.searchParams.keys()].filter(n => !isTracking(n)).sort().join(','); return u.pathname + (names ? `?{${names}}` : ''); };
const queue = [{ url: seed, depth: 0 }]; const seen = new Set(); const pages = [];

// EXTRA START URLS (SEED_URLS, space/comma separated) — additional entry points the OPERATOR
// listed, not candidates we discovered. A programme that hands over two start URLs on one host
// ("/en-pl/" customer, "/pro/en-pl/" business) is describing two applications; one output dir per
// host is right, but crawling only the first URL leaves the second application untested while the
// run still reports that host as done. These go in at depth 0, ahead of and exempt from the
// FRONTIER_SEED cap, because an authorized entry point must never lose its slot to a wayback row.
const EXTRA_SEEDS = String(process.env.SEED_URLS || '').split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
if (EXTRA_SEEDS.length) {
  const kept = [];
  for (const s of EXTRA_SEEDS) {
    let u; try { u = new URL(s, seed).href; } catch { console.log(`[surface-mapper] extra seed skipped (unparseable): ${s}`); continue; }
    if (isDenied(u)) { console.log(`[surface-mapper] extra seed DENIED by scope guard: ${u}`); continue; }
    if (!inScope(u)) { console.log(`[surface-mapper] extra seed out of scope: ${u}`); continue; }
    if (u === seed || queue.some(q => q.url === u)) continue;
    queue.push({ url: u, depth: 0 }); kept.push(u);
  }
  if (kept.length) console.log(`[surface-mapper] +${kept.length} operator-listed start URL(s): ${kept.join('  ')}`);
}

console.log(`[surface-mapper] seed=${seed} scope=${SCOPE.join(',')} maxPages=${MAX_PAGES} depth=${MAX_DEPTH}${ROLE ? ` role=${ROLE}` : ''}`);
console.log(`[surface-mapper] mapping=${MAP_ALL ? 'ALL hosts this target talks to (integrations + 3rd-party APIs)' : 'in-scope only'}  ·  DENY=${DENY.length ? DENY.join(',') : '(none)'}`);
console.log(`[surface-mapper] output: ${OUTDIR}  (${STAMP ? 'timestamped' : FRESH ? 'fresh/wiped' : 'additive'})`);
icRaw(['open', seed]);

// ── auth state for this pass: anon (clear) · role (auto-login from creds.env) · default (current session) ──
// auth precedence for a role: captured session (non-scriptable logins) → scripted form login → current session
const CAP = (ROLE && !CLEAR_SESSION) ? loadSession(ROLE, OUTROOT, scopeHost) : null;
const hasCap = !!CAP && (sessionHasCookies(CAP) || (Array.isArray(CAP.origins) && CAP.origins.some(o => (o.localStorage || []).length)));
if (CLEAR_SESSION) {
  const cleared = clearSession();
  const residual = inScopeCookieCount();
  console.log(`[surface-mapper] ANON pass: session cleared (${cleared ? 'cookies cleared' : 'no clear cmd — relied on profile'}; storage cleared; ${residual} in-scope cookies remain${residual > 0 ? ' — LOG OUT in the browser for a true anon pass' : ''})`);
} else if (hasCap) {
  applyCapturedSession(ROLE, CAP);
} else if (ROLE_CREDS) {
  const ok = doLogin(ROLE, ROLE_CREDS, CREDS);
  if (!ok) console.log(`[surface-mapper] WARNING: login as '${ROLE}' could not be verified — the crawl may be running logged-out. Check LOGIN_URL / USER_SEL / PASS_SEL / SUCCESS in creds.env, or capture a session with hunt-login.`);
} else if (ROLE && ROLE.toLowerCase() !== 'default') {
  console.log(`[surface-mapper] role='${ROLE}' set but no ROLE_${ROLE} creds and no captured session — crawling with the browser's CURRENT session (log in manually, add creds, or run hunt-login).`);
}

// Failed pages (cert error / blocked / no response) do NOT consume the MAX_PAGES budget — only real
// pages count. A separate attempt cap stops a dead site from looping forever.
const MAX_FAILED = Number(process.env.MAX_FAILED || Math.max(10, MAX_PAGES));
// ── self-imposed crawl deadline ──────────────────────────────────────────────────
// The parent (core/hunt.mjs) kills this process at STAGE_TIMEOUT. Being killed is the
// worst outcome: surface-map.json is never written, so everything collected so far is
// thrown away and the host looks like it has no surface at all. Instead we stop
// crawling at a fraction of that budget and fall through to the normal report write,
// so a slow or click-heavy target yields PARTIAL-BUT-REAL surface rather than nothing.
// CRAWL_BUDGET_MS overrides; default is 80% of the parent's STAGE_TIMEOUT.
const STAGE_BUDGET_MS = Number(process.env.STAGE_TIMEOUT || 30) * 60 * 1000;
const CRAWL_BUDGET_MS = Number(process.env.CRAWL_BUDGET_MS || Math.floor(STAGE_BUDGET_MS * 0.8));
let budgetHit = false;
console.log(`[surface-mapper] crawl budget: ${Math.round(CRAWL_BUDGET_MS / 60000)} min (parent stage timeout ${Math.round(STAGE_BUDGET_MS / 60000)} min)`);

let waybackPre = null;   // set by frontier seeding below; reused by the post-crawl wayback block
// ───────────── FRONTIER SEEDING — the SPA crawl gap (do not remove) ─────────────
// The crawl frontier is built exclusively from document.querySelectorAll('a[href]') plus the
// Interceptor `links` verb. That is an MPA assumption, and it fails completely on a single-page
// app: the shell ships a root <div> and a bundle, every route lives in the JS router, and there
// are literally zero anchors to discover. The loop below then crawls exactly ONE page, finds no
// surfaces, and the host is written off — measured on one engagement at a host called app-a
// here (an OutSystems React app: 2,561-byte shell, 0 anchors, 0 forms, 8 script tags, 1 page crawled).
//
// Worse, the collector ALREADY discovered the routes and threw them away: robots.txt, sitemap.xml
// and the Wayback CDX are all fetched AFTER this loop, so their URLs land in `allUrls` (inflating
// urlsSeen to 516) and feed the frontier not at all. app-a had 504 known URLs sitting unused
// next to a one-page crawl; a sibling host had 157.
//
// So: discover BEFORE crawling, and seed the queue. Three sources, cheapest first. Everything is
// scope-checked and deny-checked exactly like a discovered link, deduped through tmpl(), and
// capped by FRONTIER_SEED so a 5,000-row CDX cannot blow the MAX_PAGES budget on junk.
{
  const CAP = Number(process.env.FRONTIER_SEED || 40);
  const UA0 = process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0';
  // fetchRaw() is declared further down and closes over UA/cookieHeader, which are still in their
  // temporal dead zone up here — calling it would silently return ok:false. Use a local GET.
  const get = async (u) => {
    try {
      const r = await fetch(u, { headers: { 'User-Agent': UA0 }, redirect: 'follow' });
      return r.ok ? await r.text() : null;
    } catch { return null; }
  };
  const ASSET = /\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|pdf|zip|mp4|webm|avif)(?:\?|$)/i;
  const cand = new Map();                       // tmpl -> absolute url (first wins)
  const offer = (raw, why) => {
    let u; try { u = new URL(raw, seed); } catch { return; }
    u.hash = '';
    if (!/^https?:$/.test(u.protocol)) return;
    if (ASSET.test(u.pathname)) return;
    if (isDenied(u.href)) { deniedHits.add(u.href); return; }
    if (!inScope(u.href)) return;               // navigation stays pinned to the seed host
    if (LOGOUT_RE.test(u.href) || /logoff|sign-?off|doLogout/i.test(u.href)) return;
    let t; try { t = tmpl(u.href); } catch { return; }
    if (t === tmpl(seed) || cand.has(t)) return;
    cand.set(t, { url: u.href, why });
  };

  const origin = new URL(seed).origin;

  // (1) robots.txt — Allow/Disallow paths are author-declared surface, and the most honest
  //     source of "places the site knows about". Sitemap: lines are followed below.
  const smUrls = [];
  const rb = await get(new URL('/robots.txt', origin).href);
  if (rb) {
    for (const m of rb.matchAll(/^[ \t]*(?:dis)?allow[ \t]*:[ \t]*(\S+)/gim)) {
      const p = m[1]; if (!p || p === '/' || p.includes('*')) continue; offer(p, 'robots');
    }
    for (const m of rb.matchAll(/^[ \t]*sitemap[ \t]*:[ \t]*(\S+)/gim)) smUrls.push(m[1]);
  }

  // (2) sitemap(s) — declared URLs, already canonical.
  for (const sm of [...new Set([...smUrls, new URL('/sitemap.xml', origin).href])].slice(0, 3)) {
    const x = await get(sm); if (!x) continue;
    for (const m of x.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) offer(m[1], 'sitemap');
  }

  // (3) SPA ROUTE MINING. An OutSystems/React/Angular/Vue shell declares its screens inside the
  //     bundle, so fetch the shell's own <script src> files and pull path-shaped string literals
  //     out of them. This is the only source that recovers routes for a shell with no anchors,
  //     no robots.txt and no sitemap — which is precisely the case that produced the 1-page crawls.
  const shell = await get(seed);
  if (shell) {
    const anchors = (shell.match(/<a\s[^>]*href=/gi) || []).length;
    const srcs = [...shell.matchAll(/<script[^>]+src\s*=\s*["']([^"']+)["']/gi)].map(m => m[1]);
    const spa = anchors === 0 && srcs.length > 0;
    if (spa) {
      console.log(`[surface-mapper] SPA shell detected (0 anchors, ${srcs.length} script src) — mining routes from the bundle`);
      // Prefer the files most likely to hold the router: OutSystems appDefinition/index, and any
      // chunk whose name hints at routes. Then fall back to the rest, capped.
      const rank = (u) => (/appDefinition|\.index\.|router|routes|manifest/i.test(u) ? 0 : 1);
      const pick = [...new Set(srcs)].sort((a, b) => rank(a) - rank(b)).slice(0, Number(process.env.SPA_JS_MAX || 6));
      let mined = 0;
      for (const sr of pick) {
        let abs; try { abs = new URL(sr, seed).href; } catch { continue; }
        if (isDenied(abs)) { deniedHits.add(abs); continue; }
        const js = await get(abs); if (!js) continue;
        // Path-shaped literals: "/Foo", '/api/bar', "/Screen/Detail". Deliberately conservative —
        // one leading slash, no spaces, bounded length — because a bundle is full of strings and a
        // loose pattern would enqueue CSS selectors, regex fragments and MIME types.
        for (const m of js.matchAll(/["'](\/[A-Za-z0-9][A-Za-z0-9_\-./]{1,60})["']/g)) {
          const p = m[1];
          if (/\/\//.test(p) || ASSET.test(p)) continue;
          const before = cand.size; offer(p, 'spa-bundle:' + sr.split('/').pop());
          if (cand.size > before) mined++;
        }
      }
      console.log(`[surface-mapper] route mining → ${mined} candidate route(s) from ${pick.length} bundle file(s)`);
    }
  }

  // (4) Wayback CDX — historical URLs for this host. Cached here so the post-crawl block that
  //     writes wayback.txt reuses it instead of asking the archive twice.
  try {
    const wu = `http://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(scopeHost)}/*&output=json&collapse=urlkey&fl=original&limit=5000`;
    const wt = await get(wu);
    if (wt) {
      const rows = JSON.parse(wt);
      waybackPre = rows.slice(1).map(x => x[0]).filter(Boolean);
      for (const w of waybackPre) offer(w, 'wayback');
    }
  } catch {}

  // RANK before capping. A URL carrying query parameters is a real surface (it names its own
  // inputs); an api/admin/json/export path is high-value; a bare marketing path is filler. Taking
  // the first N in discovery order would have handed the whole budget to the archive's oldest junk.
  const score = (c) => {
    let s = 0;
    try { const u = new URL(c.url); if ([...u.searchParams.keys()].length) s -= 4; } catch {}
    if (/(?:api|admin|internal|json|graphql|export|download|upload|account|user|profile|order|invoice|config|debug|actuator)/i.test(c.url)) s -= 3;
    if (c.why.startsWith('spa-bundle')) s -= 2;     // the router's own declared routes
    if (c.why === 'sitemap' || c.why === 'robots') s -= 1;
    return s;
  };
  const ranked = [...cand.values()].sort((a, b) => score(a) - score(b)).slice(0, CAP);
  for (const c of ranked) if (!seen.has(tmpl(c.url))) queue.push({ url: c.url, depth: 1 });
  if (ranked.length) {
    const by = {}; for (const c of ranked) { const k = c.why.split(':')[0]; by[k] = (by[k] || 0) + 1; }
    console.log(`[surface-mapper] frontier seeded: +${ranked.length} url(s) from ${cand.size} candidate(s) — ${Object.entries(by).map(([k, v]) => k + ':' + v).join(' ')}`);
  } else {
    console.log(`[surface-mapper] frontier seeding found nothing beyond the seed (robots/sitemap/bundle/wayback all empty or out of scope)`);
  }
}

// The crawl loop is a FUNCTION so it can be re-entered: see WAVE 2 below. A single pass can
// only follow what the shell exposed, which is nothing on an SPA until its bundles are read.
async function crawlWave(wave) {
while (queue.length && pages.length < MAX_PAGES && failedPages.length < MAX_FAILED) {
  if (Date.now() - RUN_T0 > CRAWL_BUDGET_MS) {
    budgetHit = true;
    console.log(`\n[surface-mapper] ⏱ crawl budget reached after ${pages.length} page(s) — stopping early and writing what we have.`);
    console.log(`   ${queue.length} queued URL(s) not visited. This pass is PARTIAL, not a clean sweep.`);
    console.log(`   Raise headroom with STAGE_TIMEOUT=<min>, or narrow the crawl with MAX_PAGES / MAX_CLICKS.`);
    break;
  }
  let { url, depth } = queue.shift();   // `url` is re-attributed below if the target redirects us in-scope
  const t = tmpl(url); if (seen.has(t)) continue; seen.add(t);
  icRaw(['net', 'clear']); icRaw(['navigate', url]); icRaw(['wait-stable']);

  // error-page detection: a dead/blocked page is flagged, never silently empty
  let loc = evalMain('location.href');
  if (!/^https?:/i.test(loc)) {
    // OS-level cert-interstitial bypass (real keystrokes to the "Privacy error" window — works
    // where Interceptor's extension cannot). Chrome then remembers proceed for this host.
    if (osCertBypass()) { icRaw(['navigate', url]); icRaw(['wait-stable']); sleep(800); const l2 = evalMain('location.href'); if (/^https?:/i.test(l2)) { loc = l2; console.log(`[surface-mapper] cert interstitial bypassed via OS keystrokes`); } }
  }
  if (!/^https?:/i.test(loc)) {
    const alt = url.startsWith('http://') ? url.replace('http://', 'https://') : url.startsWith('https://') ? url.replace('https://', 'http://') : null;
    if (alt && depth === 0) {
      console.log(`[surface-mapper] seed failed with ${url.split(':')[0]} — trying ${alt.split(':')[0]}…`);
      icRaw(['navigate', alt]); icRaw(['wait-stable']); sleep(400);
      const l3 = evalMain('location.href');
      if (/^https?:/i.test(l3)) { loc = l3; console.log(`[surface-mapper] protocol fallback succeeded: ${alt.split('://')[0]}:// works`); }
    }
  }
  if (!/^https?:/i.test(loc)) {
    failedPages.push({ url, reason: (loc || 'no response / cert-error / blocked page').slice(0, 140) });
    console.log(`[${pages.length}/${MAX_PAGES} · fail ${failedPages.length}/${MAX_FAILED}] d${depth} ${url}  FAILED (${(loc || 'error page').slice(0, 50)}) — not counted against MAX_PAGES; if cert error, use http-crawl.mjs`);
    continue;
  }

  pageReqs = []; pageWs = []; armPage();                    // arm request/WebSocket hooks + JS observer
  for (let k = 0; k < SCROLLS; k++) { icRaw(['scroll', 'down']); sleep(300); }
  harvestForms(url);                                        // forms (initial)
  const clicks = clickPass(url, depth);                      // click-all → triggers lazy JS + reveals forms
  sleep(DELAY_MS);

  // HOST ATTRIBUTION GATE — do not remove.
  // Interceptor's --group does not isolate tabs, so an eval can land on a tab that
  // another engagement opened in the same group. Everything downstream (raw HTML,
  // surface-map, feature model, dispatch plan) is then a confident description of
  // SOMEONE ELSE'S SITE. This has now bitten twice: a Stripe tab inside the Eternal
  // hunt, and a ExampleCorp "House of Fun" casino page saved as ClassDojo's
  // dev-external surface while both hunts ran in parallel. Ask the tab where it
  // actually is before trusting anything it hands back.
  // Fail OPEN if the probe itself cannot run (never block a legitimate crawl);
  // fail CLOSED on a real mismatch — a missing page is recoverable, a confidently
  // mislabelled one is not.
  // Read location AND body in ONE eval. Two separate Interceptor calls can straddle a
  // tab switch, returning a correct href beside a foreign document -- which passes a
  // naive gate and saves the wrong site under this host. Interceptor's own reported
  // URL is NOT usable as the reference either: it has been observed reporting
  // https://webhook.site/... for a tab that actually held ClassDojo. So the reference
  // is `url` (this crawler's own queue intent) and the evidence is location.href read
  // atomically beside the HTML it claims to describe.
  let html = null, liveHref = null;
  {
    const env = readBigString('JSON.stringify({h:location.href,b:document.documentElement.outerHTML})');
    if (env) { try { const o = JSON.parse(env); liveHref = o.h; html = o.b; } catch {} }
    if (html === null) {
      // Envelope unavailable (older Interceptor, or oversized payload): fall back to the
      // two-call path. That path is non-atomic, so the body check below carries the weight.
      liveHref = parseEval(evalMain('JSON.stringify(location.href)'));
      html = readBigString('document.documentElement.outerHTML');
    }
  }

  {
    let liveHost = null, wantHost = null;
    try { liveHost = new URL(String(liveHref || '')).hostname.toLowerCase().replace(/^www\./, ''); } catch {}
    try { wantHost = new URL(url).hostname.toLowerCase().replace(/^www\./, ''); } catch {}
    // WRONG-TAB RECOVERY, before any verdict. Per the note above, --group does not isolate tabs,
    // so the overwhelmingly likely cause of a mismatch is that this eval read a DIFFERENT tab, not
    // that the target redirected. That is a transient, retryable condition: re-issue the navigate
    // and re-read the atomic envelope. Previously the first bad read was final, so every wrong-tab
    // read cost a page outright (or, worse, got rationalised into a fake redirect and saved under
    // the wrong host). Recover first, judge only what survives.
    for (let attempt = 1; liveHost && wantHost && liveHost !== wantHost && attempt <= Number(process.env.TAB_RETRY || 2); attempt++) {
      console.log(`[surface-mapper] tab read landed on ${liveHost}, expected ${wantHost} — re-navigating (attempt ${attempt})`);
      icRaw(['navigate', url]); icRaw(['wait-stable']); sleep(600);
      const env2 = readBigString('JSON.stringify({h:location.href,b:document.documentElement.outerHTML})');
      if (env2) { try { const o2 = JSON.parse(env2); if (o2 && o2.h) { liveHref = o2.h; html = o2.b; } } catch {} }
      try { liveHost = new URL(String(liveHref || '')).hostname.toLowerCase().replace(/^www\./, ''); } catch {}
      if (liveHost === wantHost) console.log(`[surface-mapper] recovered on attempt ${attempt} — tab is now on ${liveHost}`);
    }
    if (liveHost && wantHost && liveHost !== wantHost) {
      // Two very different things land here, and conflating them is what silently cost this
      // engagement 99 live hosts (every one reported "CRAWL YIELD: ZERO" while serving HTTP 200):
      //   (a) genuine Interceptor tab bleed — a FOREIGN site's tab (Stripe inside Eternal, a
      //       casino page saved as ClassDojo). Must still fail CLOSED. That is what the big
      //       comment above is about and it is preserved exactly.
      //   (b) the target's OWN redirect — a login/OIDC shell (e.g. b2c-login.* at 926 B) that
      //       302s or JS-redirects to its SSO host. The landed page is legitimate, in-scope
      //       surface. Discarding it set pagesCrawled=0 and hunt.mjs then aborted the host.
      // Decide with the engagement's own scope list, not hostname equality — and note that the
      // BODY gate immediately below already compares registrable domains, so an exact-hostname
      // test here was strictly stricter than the check that follows it.
      // A host mismatch has exactly two causes and they demand opposite handling:
      //   (a) the navigation DID NOT LAND and we are reading a stale tab from the previous host
      //       ("tab bleed"). Recording that page files one host's surface under another's name.
      //       Must fail CLOSED. This is the common case and the reason this gate exists.
      //   (b) the target genuinely redirected (302, or a JS/meta redirect) to another in-scope
      //       host — a login shell handing off to its SSO host. Real surface, worth keeping.
      // The tab's own location CANNOT tell these apart: it reads the same either way. An earlier
      // revision of this gate guessed from the hostname shape (same registrable domain => treat as
      // a redirect) and got it wrong on one engagement — host app-a was recorded as "redirecting"
      // to its sibling app-b when it serves HTTP 200 with no redirect of any kind and contains not
      // one reference to app-b; the tab was simply still on app-b from the previous host. 18 pages
      // were mislabelled that way.
      // So ASK THE SERVER instead of guessing: follow the requested URL's redirect chain with a
      // plain HTTP client and see where it actually ends up. Confirmed => case (b). Not confirmed
      // => case (a), fail closed. A JS-only redirect is not provable this way and lands in (a),
      // which is the safe direction: we lose a page rather than mislabel one.
      let serverLanding = null;
      try {
        let cur = url;
        for (let hop = 0; hop < 4; hop++) {
          const rr = await fetch(cur, { method: 'GET', redirect: 'manual', headers: { 'User-Agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0' } });
          const loc = rr.headers.get('location');
          if (rr.status >= 300 && rr.status < 400 && loc) { cur = new URL(loc, cur).href; continue; }
          break;
        }
        serverLanding = new URL(cur).hostname.toLowerCase().replace(/^www\./, '');
      } catch {}
      const realRedirect = !!serverLanding && serverLanding === liveHost;
      let landedOk = false;
      try {
        const lh = new URL(liveHref).hostname.toLowerCase();
        landedOk = (engMatch ? !!engMatch(lh) : inScope(liveHref)) && !isDenied(liveHref);
      } catch { landedOk = false; }
      if (!realRedirect || !landedOk) {
        const why = !realRedirect
          ? `navigation did not land (stale tab) — ${wantHost} serves no redirect to ${liveHost}${serverLanding ? `; it resolves to ${serverLanding}` : ''}`
          : `redirect target ${liveHost} is not in engagement scope, or is denied`;
        failedPages.push({ url, reason: `tab attribution mismatch: tab is on ${liveHost}, expected ${wantHost} — ${why}` });
        console.log(`[${pages.length}/${MAX_PAGES} · fail ${failedPages.length}/${MAX_FAILED}] d${depth} ${url}  SKIPPED — ${why} (nothing saved)`);
        continue;
      }
      // Accepted as a legitimate in-scope redirect. RE-ATTRIBUTE to where we actually landed so
      // nothing is ever filed under the host we merely asked for — mislabelled surface is the
      // harm the gate exists to prevent, and that protection is kept here.
      redirectedPages.push({ from: url, to: liveHref, serverVerified: true, serverLanding, inScopeLanding: landedOk });
      console.log(`[surface-mapper] d${depth} ${url} → redirected in-scope to ${liveHref} — crawling and recording under the landed URL`);
      url = liveHref;
      try { wantHost = new URL(url).hostname.toLowerCase().replace(/^www\./, ''); } catch {}
    }
    // Independent of the href: the BODY must not belong to another site. Covers the
    // fallback path's non-atomic window, where href can be right and html wrong.
    if (html && wantHost) {
      const head = html.slice(0, 4000);
      const canon = (/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i.exec(head) || [])[1] || '';
      const title = (/<title>([^<]{0,160})<\/title>/i.exec(head) || [])[1] || '';
      let canonHost = null;
      try { canonHost = new URL(canon).hostname.toLowerCase().replace(/^www\./, ''); } catch {}
      const reg = (h) => h.split('.').slice(-2).join('.');
      if (canonHost && reg(canonHost) !== reg(wantHost)) {
        failedPages.push({ url, reason: `body attribution mismatch: canonical=${canonHost} title="${title.trim().slice(0, 60)}" expected ${wantHost}` });
        console.log(`[${pages.length}/${MAX_PAGES} · fail ${failedPages.length}/${MAX_FAILED}] d${depth} ${url}  SKIPPED — body canonical is ${canonHost}, not ${wantHost} (tab bleed; nothing saved)`);
        continue;
      }
    }
  }

  if (html) writeFileSync(path.join(PAGESDIR, pageSlug(url) + '.html'), html);

  // SURFACE + URL inventory: own params + links (verb ∪ eval = UNCAPPED) + XHR
  try { allUrls.add(url); const u = new URL(url); for (const n of u.searchParams.keys()) addSurface({ url, method: 'GET', param: n, source: 'link' }); } catch {}
  const linkVerb = icList(['links', '--json']).map(l => l.href);
  const linkEval = parseEval(evalMain(`JSON.stringify(Array.prototype.slice.call(document.querySelectorAll('a[href]')).map(function(a){return a.href;}))`)) || [];
  const allLinks = [...new Set([...linkVerb, ...linkEval].filter(Boolean))];
  for (const href of allLinks) {
    allUrls.add(href);
    if (isDenied(href)) { deniedHits.add(href); continue; }          // out-of-scope host: never navigate
    if (!inScope(href)) continue;
    if (LOGOUT_RE.test(href) || /logoff|sign-?off|doLogout/i.test(href)) continue;   // never follow logout — it kills the authed session
    let lu; try { lu = new URL(href); } catch { continue; }
    for (const n of lu.searchParams.keys()) addSurface({ url: href, method: 'GET', param: n, source: 'link' });
    if (depth < MAX_DEPTH && !seen.has(tmpl(href))) queue.push({ url: href, depth: depth + 1 });
  }

  // id-bearing <select> harvest: GET the form action with the first option value so a REAL id
  // (e.g. an account number) lands in traffic for downstream IDOR enumeration (parity with http-crawl).
  if (depth < MAX_DEPTH && html) {
    const idSelects = [];
    for (const sel of html.match(/<select\b[\s\S]*?<\/select>/gi) || []) {
      const nm = (sel.match(/name\s*=\s*["']([^"']*)["']/i) || [])[1];
      if (!nm || !/^(.*account.*|acct.*|.*_id|id|user|order|invoice|doc|file|listaccounts)$/i.test(nm)) continue;
      const opt = (sel.match(/<option[^>]*\bvalue\s*=\s*["']([^"']+)["']/i) || [])[1]; if (opt) idSelects.push([nm, opt]);
    }
    if (idSelects.length) {
      const actions = [...html.matchAll(/<form\b[^>]*action\s*=\s*["']([^"']*)["']/gi)].map(m => { try { return new URL(m[1], url).href; } catch { return null; } }).filter(Boolean);
      for (const [nm, opt] of idSelects) for (const act of (actions.length ? actions : [url])) {
        if (isDenied(act)) { deniedHits.add(act); continue; }        // never submit a form to an out-of-scope host
        if (!inScope(act)) continue;
        const g = act + (act.includes('?') ? '&' : '?') + encodeURIComponent(nm) + '=' + encodeURIComponent(opt);
        if (!seen.has(tmpl(g))) { queue.unshift({ url: g, depth: depth + 1 }); addSurface({ url: g, method: 'GET', param: nm, source: 'select' }); }
      }
    }
  }

  // RAW traffic + XHR surfaces + all resource URLs
  settleNet();                                              // let the SPA's async XHR land before reading
  drainReqs();
  const net = netEntries(); let xhr = 0;
  // (item 23) join hooked request bodies/headers onto the net-log entries (method + url); entries the
  // net log missed are appended from the hook (status unknown). Bodies are decomposed by analyze.mjs.
  const hookIdx = new Map(); for (const q of pageReqs) { const k = `${q.m} ${q.u}`; if (!hookIdx.has(k)) hookIdx.set(k, []); hookIdx.get(k).push(q); }
  const used = new Set();
  for (const e of net) {
    if (!e.url) continue;
    const k = `${(e.method || 'GET').toUpperCase()} ${(() => { try { return new URL(e.url, seed).href; } catch { return e.url; } })()}`;
    const q = (hookIdx.get(k) || []).find(x => !used.has(x)); if (!q) continue; used.add(q);
    if (q.b != null) { e.requestBody = q.b; reqBodiesCaptured++; }
    if (q.h && Object.keys(q.h).length) e.requestHeaders = { ...(e.requestHeaders || {}), ...q.h };
  }
  for (const q of pageReqs) { if (used.has(q)) continue; if (isDenied(q.u)) continue; net.push({ method: q.m, url: q.u, status: null, requestBody: q.b, requestHeaders: q.h, fromHook: true }); if (q.b != null) reqBodiesCaptured++; }
  // (item 43) WebSocket / SSE endpoints the page opened: traffic entries (frames) + WS surfaces
  for (const w of pageWs) {
    if (!w.u || isDenied(w.u) || wsSeen.has(w.u)) continue; wsSeen.add(w.u); wsCaptured++;
    traffic.push({ method: 'WS', url: w.u, status: null, sse: !!w.sse, frames: { sent: w.sent || [], recv: w.recv || [] }, page: url });
    allUrls.add(w.u);
    if (MAP_ALL || inScope(w.u)) { addSurface({ url: w.u, method: 'WS', param: null, source: w.sse ? 'sse' : 'websocket' }); addNote({ type: 'websocket', page: url, label: w.u, tags: ['websocket'], specialist: 'hunt-websocket', recommendation: `${w.sse ? 'EventSource' : 'WebSocket'} opened by the page — replay the captured frames (traffic.json method WS); test Origin check (CSWSH), auth on upgrade, message-level IDOR/injection.` }); }
  }
  for (const e of net) {
    if (!e.url) continue; traffic.push(e); allUrls.add(e.url);
    if (isDenied(e.url)) { deniedHits.add(e.url); continue; }      // never map an out-of-scope host
    if (!MAP_ALL && !inScope(e.url)) continue;                       // MAP_ALL=0 → legacy in-scope-only mapping
    let nu; try { nu = new URL(e.url, seed); } catch { continue; } if (isTrackHost(nu.hostname)) continue; xhr++;
    const m = (e.method || 'GET').toUpperCase();
    if ([...nu.searchParams.keys()].length === 0) addSurface({ url: e.url, method: m, param: null, source: 'xhr' });
    for (const n of nu.searchParams.keys()) addSurface({ url: e.url, method: m, param: n, source: 'xhr' });
  }
  (parseEval(evalMain(`JSON.stringify(performance.getEntriesByType('resource').map(function(e){return e.name;}))`)) || []).forEach(r => allUrls.add(r));

  // JAVASCRIPT inventory (external + inline)
  const ext = parseEval(evalMain('JSON.stringify(window.__sj||[])')) || [];
  // __sj lives on the window the observer was injected into. A redirect (302 or in-page JS) swaps
  // the document and takes the array with it, so on exactly the pages that navigate away __sj comes
  // back EMPTY while the DOM plainly holds <script src> tags. On this engagement that cost the two
  // redirecting hosts their whole JS corpus — externalJs:0 recorded against 8 and 22 real script
  // tags — and with it every downstream secret, endpoint and route analysis that reads js/.
  // Union a live DOM read with the observer: the observer catches scripts injected dynamically
  // after load, the DOM read catches everything present right now. Neither alone is sufficient.
  const extDom = parseEval(evalMain('JSON.stringify(Array.prototype.slice.call(document.querySelectorAll("script[src]")).map(function(s){return s.src;}))')) || [];
  const before = external.size;
  for (const u of [...ext, ...extDom]) { if (!u) continue; try { external.add(new URL(u, url).href); } catch {} }
  const inlMeta = parseEval(evalMain(INLINE_META_JS)) || [];
  for (const b of inlMeta) { const code = readBigString(`document.scripts[${b.i}].textContent`); inline.push({ page: url, domIndex: b.i, expectedLen: b.len, code: code || '', truncated: !code || code.length < b.len }); }

  // storage dump once, on the seed origin (cookies handled post-crawl)
  if (!storageDump) { try { if (new URL(url).origin === new URL(seed).origin) storageDump = parseEval(evalMain(`JSON.stringify({localStorage:Object.keys(localStorage).reduce(function(o,k){o[k]=localStorage.getItem(k);return o;},{}),sessionStorage:Object.keys(sessionStorage).reduce(function(o,k){o[k]=sessionStorage.getItem(k);return o;},{})})`)); } catch {} }

  pages.push(url);
  logAction({ act: 'page', url, depth });
  console.log(`[${pages.length}/${MAX_PAGES}] d${depth} ${url}  (links:${allLinks.length} clicks:${clicks} xhr:${xhr} +${external.size - before}js inline:${inlMeta.length})`);
}
}
await crawlWave(1);

// ───────────── post-crawl collection: cookies, JS, well-known/specs, wayback ─────────────
// An EXPLICIT HUNT_UA outranks the driven browser's own UA. Some programmes require every request
// to carry their tracking identifier; taking navigator.userAgent first meant that on exactly those
// programmes the post-crawl fetches (JS, specs, well-known, wayback) went out unidentified, which
// is a rules breach, not a cosmetic difference. Unset HUNT_UA still prefers the real browser UA.
const UA = process.env.HUNT_UA || process.env.UA || evalMain('navigator.userAgent') || 'Mozilla/5.0';
let cookieHeader = '';
try { const c = ic(['cookies', '--json']);
  const arr = Array.isArray(c) ? c : (Array.isArray(c?.data) ? c.data : (Array.isArray(c?.cookies) ? c.cookies : []));
  scopedCookies = arr.filter(k => { const d = String(k.domain || '').replace(/^\./, '').toLowerCase(); return d && (d === scopeHost || scopeHost.endsWith('.' + d) || SCOPE.some(s => d === s || d.endsWith('.' + s))); });
  cookieHeader = scopedCookies.map(k => `${k.name}=${k.value}`).join('; ');
  console.log(`\n[surface-mapper] ${arr.length} cookies in profile → ${scopedCookies.length} in-scope`);
} catch {}
async function fetchRaw(u, opts = {}) {
  try { const h = { 'User-Agent': UA, 'Referer': seed }; if (cookieHeader && inScope(u) && !isDenied(u)) h['Cookie'] = cookieHeader;
    if (opts.headers) Object.assign(h, opts.headers);
    const r = await fetch(u, { method: opts.method || 'GET', headers: h, body: opts.body, redirect: 'follow' });
    const text = await r.text(); return { ok: r.ok, status: r.status, type: r.headers.get('content-type') || '', text };
  } catch (e) { return { ok: false, status: 0, error: String(e.message || e), text: '' }; }
}
async function fetchText(u) { const r = await fetchRaw(u); if (!r.ok) throw new Error('HTTP ' + (r.status || r.error)); return r.text; }
const safeName = (u) => { try { const x = new URL(u); let n = (x.hostname + x.pathname).replace(/[^a-zA-Z0-9._-]/g, '_'); if (!/\.m?js$/i.test(n)) n += '.js'; return n.slice(0, 150) + '_' + createHash('md5').update(u).digest('hex').slice(0, 6); } catch { return 'x_' + createHash('md5').update(u).digest('hex').slice(0, 8) + '.js'; } };

// (item 43) lazy chunks: asset-manifest.json (CRA/webpack) + Next.js _buildManifest → add every JS chunk
// to the download list so code-split routes (admin pages nobody clicked) are mined too.
{
  const addJs = (u) => { try { const a = new URL(u, seed).href; if (/\.m?js(\?|$)/i.test(a) && !isDenied(a)) external.add(a); } catch {} };
  let fromManifest = 0;
  for (const mf of ['asset-manifest.json', 'manifest.json']) {
    const r = await fetchRaw(new URL(mf, new URL(seed).origin).href);
    if (!r.ok || !/^\s*\{/.test(r.text || '')) continue;
    try { const j = JSON.parse(r.text); const walk = (o, d) => { if (!o || d > 4) return; if (typeof o === 'string') { if (/\.m?js(\?|$)/i.test(o)) { const before = external.size; addJs(o); if (external.size > before) fromManifest++; } return; } if (typeof o === 'object') for (const v of Object.values(o)) walk(v, d + 1); }; walk(j, 0); } catch {}
  }
  // Next.js: buildId from any crawled page → _buildManifest.js lists every route chunk
  let buildId = null;
  try { for (const f of readdirSync(PAGESDIR).slice(0, 10)) { const m = readFileSync(path.join(PAGESDIR, f), 'utf8').match(/"buildId"\s*:\s*"([^"]+)"/); if (m) { buildId = m[1]; break; } } } catch {}
  if (buildId) {
    for (const mf of [`/_next/static/${buildId}/_buildManifest.js`, `/_next/static/${buildId}/_ssgManifest.js`]) {
      const r = await fetchRaw(new URL(mf, new URL(seed).origin).href);
      if (!r.ok) continue;
      for (const m of (r.text.match(/static\/(?:chunks|${buildId})\/[^"'\s]+\.js/g) || [])) { const before = external.size; addJs('/_next/' + m); if (external.size > before) fromManifest++; }
    }
  }
  if (fromManifest) console.log(`[surface-mapper] +${fromManifest} lazy chunk(s) from asset/build manifests`);
}

// download ALL external JS (parallel) + validated source maps
const jsFiles = [];
console.log(`[surface-mapper] downloading ${external.size} external JS (parallel)…`);
await pool([...external], 6, async (u) => {
  const file = safeName(u);
  try {
    const body = await fetchText(u);
    writeFileSync(path.join(JSDIR, file), body);
    const entry = { url: u, file: `js/${file}`, bytes: body.length, sha256: createHash('sha256').update(body).digest('hex').slice(0, 16) };
    let mapText = null, mapFrom = null;
    const m = body.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/);
    if (m) { const smu = m[1].trim();
      if (smu.startsWith('data:')) { try { const comma = smu.indexOf(','); const meta = smu.slice(5, comma); const data = smu.slice(comma + 1); const txt = /base64/.test(meta) ? Buffer.from(data, 'base64').toString('utf8') : decodeURIComponent(data); if (isSourceMap(txt)) { mapText = txt; mapFrom = 'data-uri'; } } catch {} }
      else { try { const su = new URL(smu, u).href; const t = await fetchText(su); if (isSourceMap(t)) { mapText = t; mapFrom = su; } } catch {} }
    }
    if (!mapText) { try { const t = await fetchText(u + '.map'); if (isSourceMap(t)) { mapText = t; mapFrom = u + '.map'; } } catch {} }
    if (mapText) { const mf = `${file}.map`; writeFileSync(path.join(MAPDIR, mf), mapText); entry.sourceMap = `maps/${mf}`; entry.sourceMapBytes = mapText.length; entry.sourceMapFrom = mapFrom; }
    jsFiles.push(entry);
  } catch (e) { jsFiles.push({ url: u, file: null, error: String(e.message || e) }); }
});
inline.forEach((b, i) => { const f = `inline_${i}.js`; writeFileSync(path.join(JSDIR, f), b.code); jsFiles.push({ url: `${b.page}#inline[${b.domIndex}]`, file: `js/${f}`, bytes: b.code.length, inline: true, truncated: b.truncated }); });

// (F8) lazy chunks from a webpack RUNTIME manifest — the case asset-manifest.json does NOT cover.
// A custom webpack build publishes no manifest file: the chunk list exists only as the body of
// `__webpack_require__.u(chunkId)` inside the runtime bundle. Route chunks are fetched on
// navigation, so a crawler that never visits /some/route never sees that route's code.
//
// This is not a marginal gain. On a real engagement the lazy chunks held 94% of the discovered
// API surface — 429 endpoints, 404 of which appeared in no captured request. Without this the
// crawl reports a small surface and exits 0, which reads exactly like a target that has little.
// Measured on that target's real runtime: 280 js + 261 css chunks, a superset of the 270 that
// had to be pulled by hand.
{
  const addJs2 = (u) => { try { const a = new URL(u, seed).href; if (!/\.m?js(\?|$)/i.test(a)) return null; return a; } catch { return null; } };
  const enumerated = new Set(); const denied = new Set(); let runtimes = 0;
  for (const e of jsFiles) {
    if (!e.file) continue;
    let src = ''; try { src = readFileSync(path.join(OUTDIR, e.file), 'utf8'); } catch { continue; }
    if (!looksLikeWebpackRuntime(src)) continue;
    let r; try { r = enumerateChunks(src); } catch { continue; }
    if (!r.chunks.length) continue;
    runtimes++;
    for (const c of r.chunks) {
      if (c.kind !== 'js') continue;                 // css chunks carry no endpoints
      const abs = addJs2(c.url);
      if (!abs) continue;
      enumerated.add(abs);
      // The deny list still rules. A static-asset CDN is frequently a DIFFERENT host that the
      // client has not authorized, and 280 chunks is 280 requests to it.
      if (isDenied(abs)) { denied.add(abs); deniedHits.add(abs); continue; }
      external.add(abs);
    }
  }
  if (runtimes) {
    const fetchable = enumerated.size - denied.size;
    console.log(`[surface-mapper] webpack runtime manifest: ${runtimes} runtime(s) → ${enumerated.size} lazy js chunk(s), ${fetchable} fetchable`);
    // An enumerate-everything/fetch-nothing outcome must be LOUD. Silently skipping the whole
    // chunk set would leave a thin surface map that is indistinguishable from a thin target.
    if (denied.size) {
      const hosts = [...new Set([...denied].map(u => { try { return new URL(u).hostname; } catch { return '?'; } }))];
      console.log(`[surface-mapper]   !! ${denied.size} chunk(s) NOT fetched — deny-listed host(s): ${hosts.join(', ')}`);
      if (!fetchable) console.log(`[surface-mapper]   !! EVERY lazy chunk is on a deny-listed host. The code-split surface is UNMAPPED, not absent. Get a scope ruling on ${hosts.join(', ')} before reading this run as complete.`);
    }
  }
}

// download wave 2: anything the runtime manifest added that wave 1 did not already have
{
  const pending = [...external].filter(u => !jsFiles.some(e => e.url === u));
  if (pending.length) {
    console.log(`[surface-mapper] downloading ${pending.length} lazy chunk(s) (wave 2)…`);
    await pool(pending, 6, async (u) => {
      const file = safeName(u);
      try {
        const body = await fetchText(u);
        writeFileSync(path.join(JSDIR, file), body);
        const entry = { url: u, file: `js/${file}`, bytes: body.length, sha256: createHash('sha256').update(body).digest('hex').slice(0, 16), lazyChunk: true };
        let mapText = null, mapFrom = null;
        const m = body.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/);
        if (m) { const smu = m[1].trim();
          if (!smu.startsWith('data:')) { try { const su = new URL(smu, u).href; const t = await fetchText(su); if (isSourceMap(t)) { mapText = t; mapFrom = su; } } catch {} }
        }
        if (!mapText) { try { const t = await fetchText(u + '.map'); if (isSourceMap(t)) { mapText = t; mapFrom = u + '.map'; } } catch {} }
        if (mapText) { const mf = `${file}.map`; writeFileSync(path.join(MAPDIR, mf), mapText); entry.sourceMap = `maps/${mf}`; entry.sourceMapBytes = mapText.length; entry.sourceMapFrom = mapFrom; }
        jsFiles.push(entry);
      } catch (e) { jsFiles.push({ url: u, file: null, error: String(e.message || e), lazyChunk: true }); }
    });
  }
}

// ───────────── WAVE 2 — routes mined from the JS corpus (the SPA crawl gap) ─────────────
// Wave 1 could only seed itself from the shell: robots, sitemap, the bundles the shell links
// directly, and the archive. For a modern SPA that is not where the router lives. The routes sit
// in the LAZY module bundles the page pulls at runtime — on the OutSystems app measured here
// (host app-b) the shell's own 8 scripts yielded zero routes while the 73 files the page actually
// loaded held three SPA routes under one app area plus a SOAP endpoint at a /<service>.asmx path.
// Those files are downloaded by the block above —
// i.e. discovery already happened, one step too late to be used.
// So re-enter the crawl with what the corpus revealed. Wave 1 and wave 2 share queue/seen/pages,
// so MAX_PAGES still caps the total and nothing is visited twice.
// Known limitation, stated rather than hidden: external JS referenced only by a wave-2 page is not
// downloaded, because the JS collection above has already run. Wave 2 is for recovering SURFACE.
if (!budgetHit && pages.length < MAX_PAGES) {
  const ASSET2 = /\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|pdf|zip|mp4|webm|avif)(?:\?|$)/i;
  // String literals in a bundle are mostly NOT routes. Reject the families that look path-shaped
  // but never are, or a wave-2 crawl burns its budget on MIME types and CSS selectors.
  const NOTROUTE = /^\/(?:json|xml|html|text|plain|javascript|css|octet-stream|form-data|www-form-urlencoded|UTC|GMT|en|fr|de|nl|es|it)$/i;
  const cand = new Map();
  let files = []; try { files = readdirSync(JSDIR); } catch {}
  for (const f of files) {
    let txt = ''; try { txt = readFileSync(path.join(JSDIR, f), 'utf8'); } catch { continue; }
    for (const m of txt.matchAll(/["'](\/[A-Za-z0-9][A-Za-z0-9_\-./]{2,60})["']/g)) {
      const p = m[1];
      if (/\/\//.test(p) || ASSET2.test(p) || NOTROUTE.test(p)) continue;
      if (!/\//.test(p.slice(1)) && p.length < 5) continue;      // a single very short segment is noise
      let u; try { u = new URL(p, seed); } catch { continue; }
      u.hash = '';
      if (isDenied(u.href)) { deniedHits.add(u.href); continue; }
      if (!inScope(u.href)) continue;
      if (LOGOUT_RE.test(u.href) || /logoff|sign-?off|doLogout/i.test(u.href)) continue;
      let t; try { t = tmpl(u.href); } catch { continue; }
      if (seen.has(t) || cand.has(t)) continue;
      cand.set(t, u.href);
    }
  }
  const take = [...cand.values()].slice(0, Number(process.env.ROUTE_SEED || 30));
  if (take.length) {
    console.log(`[surface-mapper] wave 2: ${cand.size} route(s) mined from ${files.length} JS file(s) — crawling ${take.length} (budget: ${MAX_PAGES - pages.length} page(s) left)`);
    for (const u of take) queue.push({ url: u, depth: 1 });
    const before2 = pages.length, beforeS = surfaces.size;
    await crawlWave(2);
    console.log(`[surface-mapper] wave 2 done: +${pages.length - before2} page(s), +${surfaces.size - beforeS} surface(s)`);
  } else {
    console.log(`[surface-mapper] wave 2: no new in-scope routes found in ${files.length} JS file(s)`);
  }
}

// well-known + spec files (fetched RAW — downstream agent parses them)
const seedOrigin = new URL(seed).origin;
const specs = [];
const WK = ['robots.txt', 'sitemap.xml', 'sitemap_index.xml', 'sitemap-index.xml', 'asset-manifest.json', '.well-known/security.txt', 'security.txt', 'manifest.json', 'swagger-json', 'swagger.json', 'openapi.json', 'api-docs', 'v2/api-docs', 'swagger/v1/swagger.json', '.git/config', '.env'];
for (const p of WK) { const u = new URL(p, seedOrigin).href; const r = await fetchRaw(u); if (r.ok && r.text && r.text.trim().length) { const f = p.replace(/[^a-zA-Z0-9._-]/g, '_'); writeFileSync(path.join(SPECSDIR, f), r.text); specs.push({ url: u, file: `specs/${f}`, status: r.status, bytes: r.text.length, type: r.type }); } }
// (item 43) sitemap INDEX recursion: a sitemap_index lists child sitemaps (often per-section, thousands of
// URLs). Fetch up to SITEMAP_CHILDREN (20) in-scope children into specs/sitemap_child_N.xml for the analyzer.
{
  const MAXC = Number(process.env.SITEMAP_CHILDREN || 20); let n = 0; const seenSm = new Set();
  for (const s of specs.filter(x => /sitemap/i.test(x.file))) {
    let txt = ''; try { txt = readFileSync(path.join(OUTDIR, s.file), 'utf8'); } catch { continue; }
    for (const m of txt.matchAll(/<sitemap>[\s\S]*?<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
      const cu = m[1]; if (n >= MAXC || seenSm.has(cu) || !inScope(cu) || isDenied(cu)) continue; seenSm.add(cu);
      const r = await fetchRaw(cu); if (!r.ok || !/<urlset|<sitemapindex/i.test(r.text || '')) continue;
      const f = `sitemap_child_${++n}.xml`; writeFileSync(path.join(SPECSDIR, f), r.text); specs.push({ url: cu, file: `specs/${f}`, status: r.status, bytes: r.text.length, type: r.type, child: true });
    }
  }
  if (n) console.log(`[surface-mapper] sitemap index → ${n} child sitemap(s) fetched`);
}

// GraphQL introspection (POST) — save raw schema if any endpoint answers
const INTRO = JSON.stringify({ query: '{__schema{queryType{name} mutationType{name} types{name kind}}}' });
for (const p of ['graphql', 'api/graphql', 'v1/graphql', 'query', 'graphiql']) {
  const u = new URL(p, seedOrigin).href;
  const r = await fetchRaw(u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: INTRO });
  if (r.ok && /"__schema"|"data"|"types"/.test(r.text || '')) { const f = `graphql_${p.replace(/[^a-z0-9]/gi, '_')}.json`; writeFileSync(path.join(SPECSDIR, f), r.text); specs.push({ url: u, file: `specs/${f}`, status: r.status, bytes: r.text.length, graphql: true }); break; }
}

// historical URLs (Wayback CDX) — raw list
let wayback = [];
// Reuse the CDX response the frontier-seeding stage already fetched. Asking the archive for the
// same 5,000 rows twice is pure waste, and the seeding stage needs them BEFORE the crawl while
// this block needs them after it.
if (Array.isArray(waybackPre)) {
  wayback = waybackPre;
  try { writeFileSync(path.join(OUTDIR, 'wayback.txt'), wayback.join('\n')); } catch {}
  wayback.forEach(w => allUrls.add(w));
} else try { const wu = `http://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(scopeHost)}/*&output=json&collapse=urlkey&fl=original&limit=5000`; const r = await fetchRaw(wu); if (r.ok) { const rows = JSON.parse(r.text); wayback = rows.slice(1).map(x => x[0]).filter(Boolean); writeFileSync(path.join(OUTDIR, 'wayback.txt'), wayback.join('\n')); wayback.forEach(w => allUrls.add(w)); } } catch {}

// raw dumps
writeFileSync(path.join(OUTDIR, 'urls.txt'), [...allUrls].sort().join('\n'));
writeFileSync(path.join(OUTDIR, 'traffic.json'), JSON.stringify(traffic, null, 2));
writeFileSync(path.join(OUTDIR, 'storage.json'), JSON.stringify({ cookies: scopedCookies, storage: storageDump || {} }, null, 2));

// ───────────── unified index (surface-map.json) ─────────────
const all = [...surfaces.values()];
const bySpecialist = {}; for (const s of all) for (const sp of s.specialists) for (const one of sp.split(',').map(x => x.trim())) bySpecialist[one] = (bySpecialist[one] || 0) + 1;
const bySource = {}; for (const s of all) bySource[s.source] = (bySource[s.source] || 0) + 1;
const report = {
  target: seed, scope: SCOPE, role: ROLE || 'default', anonPass: CLEAR_SESSION, generatedAt: new Date().toISOString(),
  stats: {
    pagesCrawled: pages.length, pagesFailed: failedPages.length, pagesAttempted: pages.length + failedPages.length, pagesRedirectedInScope: redirectedPages.length, urlsSeen: allUrls.size, trafficEntries: traffic.length,
    surfaces: all.length, tagged: all.filter(s => s.tags.length).length,
    clicksPerformed: totalClicked, clicksSkipped: totalSkipped,
    notes: notes.length, deleteControls: notes.filter(n => n.type === 'delete-control').length,
    externalJs: external.size, inlineJs: inline.length, sourceMaps: jsFiles.filter(f => f.sourceMap).length,
    inlineTruncated: inline.filter(b => b.truncated).length, jsFailed: jsFiles.filter(f => f.error).length,
    specs: specs.length, waybackUrls: wayback.length, trackingDropped, requestBodies: reqBodiesCaptured, websockets: wsCaptured, bySource, bySpecialist,
  },
  artifacts: { surfaceMap: 'surface-map.json', urls: 'urls.txt', traffic: 'traffic.json', storage: 'storage.json', pages: 'pages/', js: 'js/', maps: 'maps/', specs: 'specs/', wayback: wayback.length ? 'wayback.txt' : null },
  pages, failedPages, redirectedPages, surfaces: all, notes,
  javascript: { external: [...external], inlineBlocks: inline.length, files: jsFiles },
  specs, cookieNames: scopedCookies.map(c => c.name),
};
writeFileSync(path.join(OUTDIR, 'surface-map.json'), JSON.stringify(report, null, 2));
// The report is on disk, so this pass genuinely finished. Record the outcome —
// including a 0-page finish, which IS a real verdict (unlike a kill).
writeRun({
  // 'complete' = this pass ran to its own end and wrote a report. 'partial' = it ran to
  // its end but stopped at the time budget, so coverage is incomplete BY DESIGN and the
  // absence of a surface is not evidence it is not there. Both are real verdicts; a
  // missing/'running' marker is not.
  status: budgetHit ? 'partial' : 'complete',
  partial: budgetHit, unvisitedQueued: budgetHit ? queue.length : 0,
  startedAt: new Date(RUN_T0).toISOString(), endedAt: new Date().toISOString(), ms: Date.now() - RUN_T0,
  pages: pages.length, failedPages: failedPages.length, surfaces: all.length,
  tagged: report.stats.tagged, urls: allUrls.size, traffic: traffic.length,
  jsExternal: external.size, jsInline: inline.length,
  reachedPageCap: pages.length >= MAX_PAGES,
});
if (budgetHit) {
  console.log(`[surface-mapper] NOTE: pass marked PARTIAL — ${queue.length} URL(s) left unvisited.`);
  console.log(`   Treat "not found" on this host as "not looked at", for those paths.`);
}

console.log(`\n[surface-mapper] DONE  → ${OUTDIR}`);
console.log(`  pages      : ${pages.length} crawled, ${failedPages.length} failed`);
console.log(`  urls       : ${allUrls.size} unique    traffic: ${traffic.length} entries (${reqBodiesCaptured} with request bodies, ${wsCaptured} websocket/sse)`);
console.log(`  surfaces   : ${all.length} (${report.stats.tagged} tagged)    notes: ${notes.length} (delete: ${report.stats.deleteControls})`);
console.log(`  javascript : ${external.size} external, ${inline.length} inline, ${report.stats.sourceMaps} maps, ${report.stats.jsFailed} failed`);
console.log(`  specs      : ${specs.length}    wayback: ${wayback.length}`);
console.log(`  artifacts  : surface-map.json urls.txt traffic.json storage.json pages/ js/ maps/ specs/${wayback.length ? ' wayback.txt' : ''}`);
for (const [sp, n] of Object.entries(bySpecialist).sort((a, b) => b[1] - a[1])) console.log(`     ${sp.padEnd(22)} ${n}`);

if (pages.length === 0) {
  console.error('[surface-mapper] ZERO pages crawled — exiting non-zero so the pipeline sees a failure');
  process.exit(1);
}
