#!/usr/bin/env node
/**
 * hunt.mjs — one resumable driver for the whole hunt. Runs the next batch of SCRIPT stages,
 * then stops at each agent boundary and prints exactly what to spawn; re-run it to continue.
 *
 * A pure script cannot spawn Claude agents, so the flow has 4 agent boundaries
 * (specialists -> revalidate -> chain -> report). hunt.mjs runs everything *around* them and is idempotent:
 * it auto-detects the current phase from the artifacts on disk and does the next thing.
 *
 * Also handles layout standardisation (#1): the highest-privilege role's surface is promoted to
 * the host dir so analyze/dispatch/findings/report are all consistent at out/<host>/.
 *
 * Usage:  node core/hunt.mjs "https://target/"        # run next segment; prints what to spawn, then stop
 *         node core/hunt.mjs "https://target/" --status
 * Env:    all collector/dispatch/run knobs pass through (MAX_PAGES, WAVE_SIZE, AUTHORIZED, INSECURE_TLS, …)
 */
import { execFileSync } from 'node:child_process';
import { spawnLine } from '../lib/agent-kinds.mjs';
import { readFileSync, writeFileSync, existsSync, readdirSync, copyFileSync, cpSync, statSync, unlinkSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { logEvent } from '../lib/telemetry.mjs';

// ── auto-load API keys from creds.env so all child scripts inherit them ──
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

const seed = process.argv[2];
if (!seed || seed.startsWith('--')) { console.error('usage: node core/hunt.mjs "https://target/" [--status]'); process.exit(1); }
const STATUS_ONLY = process.argv.includes('--status');
const host = (() => { try { return new URL(seed).hostname; } catch { console.error('bad url'); process.exit(1); } })();
// siteKey = output-dir key: bare hostname for 80/443, host_<port> for a non-standard port (so a
// service found on 8443 is hunted+stored separately from 443 and the two never collide). The full
// `seed` (with its port) is what every collector actually requests.
const siteKey = (() => { try { const u = new URL(seed); const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) || (u.protocol === 'http:' && (!u.port || u.port === '80')); return u.hostname + (def ? '' : '_' + u.port); } catch { return host; } })();
const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUTROOT = path.resolve(process.env.OUTROOT || 'out');
process.env.OUTROOT = OUTROOT;
const D = path.join(OUTROOT, siteKey);
const rel = path.relative(process.cwd(), D).replace(/\\/g, '/');
const FW_DIRS = ['', 'core', 'lib', 'auth', 'recon', 'crawl', 'analyze', 'hunt', 'report', 'submit', 'monitor', 'net', 'mobile'];
const S = (n) => {
  const direct = path.join(HERE, n);
  if (existsSync(direct)) return direct;
  for (const d of FW_DIRS) {
    const c = path.join(HERE, '..', d, n);
    if (existsSync(c)) return c;
  }
  return direct;
};
const has = (p) => existsSync(path.join(D, p));
const ls = (p) => { try { return readdirSync(path.join(D, p)); } catch { return []; } };
const rj = (p) => { try { return JSON.parse(readFileSync(path.join(D, p), 'utf8')); } catch { return null; } };
const STAGE_TIMEOUT = Number(process.env.STAGE_TIMEOUT || 30) * 60 * 1000;
const run = (script, args = [], env = {}, yield_ = null) => {
  const stage = path.basename(script).replace(/\.mjs$/, ''); const t0 = Date.now();
  console.log(`\n$ node ${path.basename(script)} ${args.join(' ')}`);
  try { execFileSync(process.execPath, [script, ...args], { stdio: 'inherit', env: { ...process.env, ...env }, timeout: STAGE_TIMEOUT }); logEvent({ event: 'stage', target: siteKey, stage, ms: Date.now() - t0, ok: true, ...(yield_ || {}) }); return true; }
  catch (e) { console.error(`  (stage failed: ${e.message})`); logEvent({ event: 'stage', target: siteKey, stage, ms: Date.now() - t0, ok: false, err: String(e.message || e).slice(0, 120), ...(yield_ || {}) }); return false; }
};

const CREDS_FILE = process.env.CREDS || path.resolve('creds.env');
const ROLE_ORDER = process.env.ROLE_ORDER || (() => { try { const m = readFileSync(CREDS_FILE, 'utf8').match(/^ROLE_ORDER\s*=\s*"?([^"\r\n]*)"?/im); return m ? m[1] : ''; } catch { return ''; } })();
const DEFAULT_PRIV = { anon: 0, guest: 0, user: 1, member: 1, staff: 2, manager: 2, admin: 3, superadmin: 4, root: 4, owner: 4 };
const orderRaw = ROLE_ORDER.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const orderMap = new Map(); orderRaw.forEach((g, i) => g.split('=').forEach(r => orderMap.set(r.trim(), i)));
const rank = (r) => { const k = r.toLowerCase(); if (orderMap.size) { const v = orderMap.get(k); if (v !== undefined) return v; } return DEFAULT_PRIV[k] ?? 1; };

function promotePrimaryRole() {
  const rolesDir = path.join(D, 'roles');
  const roles = ls('roles').filter(r => existsSync(path.join(rolesDir, r, 'surface-map.json')));
  if (!roles.length) return null;
  const primary = roles.sort((a, b) => rank(b) - rank(a))[0];
  for (const f of ['surface-map.json', 'traffic.json', 'storage.json']) { const src = path.join(rolesDir, primary, f); if (existsSync(src)) { try { copyFileSync(src, path.join(D, f)); } catch {} } }
  for (const d of ['js', 'maps', 'pages', 'specs']) { const src = path.join(rolesDir, primary, d); if (existsSync(src)) { try { cpSync(src, path.join(D, d), { recursive: true, force: true }); } catch {} } }
  return primary;
}

// ── state detection ──
function state() {
  const roles = ls('roles').filter(r => has(path.join('roles', r, 'surface-map.json')));
  const diff = has('surface-diff.json'), matrix = has('access-matrix.json');
  const jobs = ls('jobs').filter(f => f.endsWith('.json'));
  const briefs = ls('briefings').filter(f => f.endsWith('.md') && !f.endsWith('.checklist.md') && !f.startsWith('_')).map(f => f.replace(/\.md$/, ''));
  const finds = ls('findings').filter(f => f.endsWith('.json')).map(f => f.replace(/\.json$/, ''));
  const mJobs = matrix ? (rj('access-matrix.json')?.jobs || []).length : 0;
  // specialists we expect findings from = briefed ∪ (idor/access-control if the matrix has jobs)
  const expect = new Set(briefs); if (mJobs) { expect.add('hunt-idor'); expect.add('hunt-access-control'); }
  const missing = [...expect].filter(s => !finds.includes(s));
  const verdicts = has(path.join('validation', 'verdicts.json'));
  const report = has('report.json');
  const reports = ls('reports').filter(f => f.endsWith('.md') && !f.startsWith('_'));
  return { roles, diff, matrix, mJobs, jobs, briefs, finds, expect: [...expect], missing, verdicts, report, reports };
}

function banner(t) { console.log(`\n${'─'.repeat(64)}\n${t}\n${'─'.repeat(64)}`); }
function printStatus(st) { console.log(`[hunt] ${host}  ·  roles:${st.roles.join(',') || '—'}  diff:${st.diff ? '✓' : '○'}  matrix:${st.matrix ? st.mJobs + 'jobs' : '○'}  jobs:${st.jobs.length}  briefs:${st.briefs.length}  findings:${st.finds.length}/${st.expect.length}  verdicts:${st.verdicts ? '✓' : '○'}  report:${st.report ? '✓' : '○'}  writeups:${st.reports.length}`); }

if (STATUS_ONLY) { printStatus(state()); run(S('hunt-status.mjs'), [rel]); process.exit(0); }

// ───────────── drive the next segment ─────────────
banner(`HUNT  ·  ${seed}`);
let st = state();

// 1) COLLECT — compare crawled roles against configured roles; re-crawl if any are missing
const expectedRoles = ['anon'];
if (existsSync(CREDS_FILE)) {
  for (const raw of readFileSync(CREDS_FILE, 'utf8').split(/\r?\n/)) {
    const l = raw.trim(); if (!l || l.startsWith('#')) continue;
    if (/^ROLE_ORDER\s*=/i.test(l)) continue;
    const m = l.match(/^ROLE_([A-Za-z0-9_-]+)\s*=/i); if (m) expectedRoles.push(m[1]);
  }
}
if (!expectedRoles.some(r => r !== 'anon')) expectedRoles.push('default');
const missingRoles = expectedRoles.filter(r => !st.roles.includes(r));
if (!st.roles.length || missingRoles.length) {
  if (missingRoles.length && st.roles.length) console.log(`[hunt] missing roles: ${missingRoles.join(', ')} — re-crawling`);
  run(S('recon-roles.mjs'), [seed]); st = state();
}
// Distinguish "the crawl never finished" (infrastructure failure: stage timeout, killed
// browser bridge, crash) from "the crawl finished and the target has no surface".
// Both leave zero usable roles, but only the second is a finding about the TARGET.
// Reporting the first as "no surface" produces a clean-looking report for a host that
// was never actually tested.
function incompleteRoles() {
  const out = [];
  for (const r of ls('roles')) {
    if (has(path.join('roles', r, 'surface-map.json'))) continue;   // finished (even if empty)
    const run_ = rj(path.join('roles', r, '_run.json'));
    // 'running' left behind = killed mid-flight. Missing _run.json with no surface-map
    // = died before it could even stamp the marker (older build, or instant failure).
    if (!run_ || run_.status === 'running') out.push({ role: r, why: run_ ? 'killed mid-crawl (status still "running")' : 'died before writing a run marker' });
    else if (run_.status === 'aborted') out.push({ role: r, why: 'aborted: ' + (run_.reason || 'unknown') });
  }
  return out;
}
if (!st.roles.length) {
  const bad = incompleteRoles();
  if (bad.length) {
    banner('⚠ CRAWL INCOMPLETE — the collection stage never finished; this is NOT a "no surface" verdict');
    for (const b of bad) console.log(`  role ${b.role}: ${b.why}`);
    console.log('  The target was NOT tested. Do not treat this run as a clean result.');
    console.log(`  Most common cause: the stage exceeded STAGE_TIMEOUT (currently ${STAGE_TIMEOUT / 60000} min).`);
    console.log(`  Retry with more headroom / a smaller crawl, e.g.:`);
    console.log(`    STAGE_TIMEOUT=90 MAX_PAGES=25 node core/hunt.mjs "${seed}"`);
    logEvent({ event: 'crawl-incomplete', target: siteKey, roles: bad.map(b => b.role), reasons: bad.map(b => b.why) });
    try { writeFileSync(path.join(D, '_crawl_incomplete'), JSON.stringify({ at: new Date().toISOString(), roles: bad }, null, 2)); } catch {}
    process.exit(3);   // 3 = INCOMPLETE (infrastructure), distinct from 1 = tested, nothing found
  }
  console.log('[hunt] collection produced no roles — check the target / creds.env.');
  process.exit(1);
}

// yield gate: verify the crawl actually collected something
{
  let totalPages = 0, totalJs = 0, totalSurfaces = 0;
  for (const r of st.roles) {
    const sm = rj(path.join('roles', r, 'surface-map.json'));
    if (!sm) continue;
    // The http-crawl fallback writes surface-map.json WITHOUT a `stats` block (it still fills
    // `surfaces`), and the browser pass's real stats survive only in surface-map.browser.json.
    // Reading `sm.stats` alone therefore scored a successful crawl as zero and aborted the host
    // before analyze/dispatch ever ran — on this engagement that is the mechanism that actually
    // stalled the pipeline, not the target. Count what is on disk, wherever it is.
    const smb = rj(path.join('roles', r, 'surface-map.browser.json'));
    const s = (sm.stats && Object.keys(sm.stats).length) ? sm.stats
            : ((smb && smb.stats && Object.keys(smb.stats).length) ? smb.stats : null);
    if (s) {
      totalPages += s.pagesCrawled || 0;
      totalJs += (s.externalJs || 0) + (s.inlineJs || 0);
      totalSurfaces += s.surfaces || 0;
    }
    // Array fallback: a stats-less stub still proves yield by what it actually contains.
    if (!s || !(s.pagesCrawled || s.surfaces)) {
      totalPages += Array.isArray(sm.pages) ? sm.pages.length : 0;
      totalSurfaces += Array.isArray(sm.surfaces) ? sm.surfaces.length : 0;
      if (smb) {
        totalPages += Array.isArray(smb.pages) ? smb.pages.length : 0;
        totalSurfaces += Array.isArray(smb.surfaces) ? smb.surfaces.length : 0;
      }
    }
  }
  logEvent({ event: 'crawl-yield', target: siteKey, roles: st.roles.length, pages: totalPages, js: totalJs, surfaces: totalSurfaces });
  // Abort only when there is genuinely nothing: no pages AND no surfaces. A pass that recovered
  // surfaces plainly did not have "every page fail", and aborting it threw away real work.
  if (totalPages === 0 && totalSurfaces === 0) {
    banner('⚠ CRAWL YIELD: ZERO — every page failed; nothing to analyze');
    console.log('  The crawler ran but collected 0 pages. Check surface-mapper output above for CSP/frame/timeout errors.');
    console.log('  Fix the root cause, then re-run: node core/hunt.mjs "' + seed + '"');
    process.exit(1);
  }
  if (totalJs === 0 && totalSurfaces === 0) {
    banner('⚠ CRAWL YIELD: EMPTY — pages visited but 0 JS files and 0 surfaces recovered');
    console.log('  The crawl produced no JS inventory and no attack surface. Downstream stages will have nothing to work with.');
    console.log('  This usually means CSP blocked in-page eval, the SPA didn\'t render, or the target returned error pages.');
    console.log('  Fix the root cause, then re-run: node core/hunt.mjs "' + seed + '"');
    if (process.env.FORCE_EMPTY !== '1') process.exit(1);
    console.log('  (FORCE_EMPTY=1 detected — continuing with empty surface)');
  }
}

// (item 24) cross-host traffic join: pull every request addressed to THIS host from the other hosts'
// role passes (the web host's session calls the API host), so the matrix/analyze see real traffic.
// If it added entries, the access matrix (traffic-based) is rebuilt.
if (process.env.TRAFFIC_JOIN !== '0') {
  run(S('traffic-join.mjs'), [rel]);
  const tj = rj('_traffic-join.json');
  if (tj && tj.added > 0 && st.matrix) { try { unlinkSync(path.join(D, 'access-matrix.json')); } catch {} console.log(`[hunt] traffic-join added ${tj.added} entr${tj.added === 1 ? 'y' : 'ies'} (+${tj.cookiesAdded} cookies) — access matrix will be rebuilt`); st = state(); }
}

// #1 standardise layout: promote the highest-priv role's surface to host level
const primary = promotePrimaryRole();
console.log(`[hunt] primary role for single-surface hunting: ${primary}`);

// ── AUTHED-CHECK + auto-escalation: never silently hunt a logged-out "authenticated" crawl.
// For each non-anon role, verify the session actually authenticated (needs AUTH_CHECK_URL in
// creds.env). If a role came back LOGGED-OUT, escalate ONCE to hunt-login (agent captures a real
// session) instead of analyzing a useless surface; on the next pass, proceed DEGRADED so a shared
// run never hangs. AUTH_CHECK=0 disables.
if (process.env.AUTH_CHECK !== '0' && !STATUS_ONLY) {
  const authRoles = st.roles.filter(r => !['anon', 'default'].includes(r.toLowerCase()));
  const loggedOut = [];
  for (const r of authRoles) { run(S('authed-check.mjs'), [rel, r]); const a = rj(path.join('roles', r, '_auth.json')); if (a && a.authVerified === false) loggedOut.push(r); }
  if (loggedOut.length) {
    if (!has('_auth_escalated')) {
      writeFileSync(path.join(D, '_auth_escalated'), new Date().toISOString());
      logEvent({ event: 'auth-escalation', target: siteKey, roles: loggedOut });
      banner(`⚠ AUTH ESCALATION — role(s) [${loggedOut.join(', ')}] crawled LOGGED-OUT (session didn't authenticate)`);
      console.log('  Not analyzing a logged-out surface. Capture a real session, then re-run:');
      console.log('    1) node auth/validate-creds.mjs          (confirms what\'s needed)');
      console.log(`    2) spawn hunt-login → it logs in per role in a browser (reads any emailed code via Gmail),`);
      console.log(`       saving out/_creds/session-<role>.json (the crawler then reuses it).`);
      console.log(`    3) re-run: node core/hunt.mjs "${seed}"`);
      console.log('  (set AUTH_CHECK=0 to bypass; the next run proceeds DEGRADED/logged-out automatically.)');
      process.exit(0);
    }
    writeFileSync(path.join(D, '_auth_degraded'), new Date().toISOString());
    logEvent({ event: 'auth-degraded', target: siteKey, roles: loggedOut });
    banner(`⚠ AUTH DEGRADED — role(s) [${loggedOut.join(', ')}] still logged-out after escalation — proceeding logged-out`);
    console.log('  findings from these roles will reflect the logged-out surface only. Capture a session + re-run to improve.');
  }
}

// anon contamination gate: if the anon baseline has auth cookies that survived clearing,
// cross-role comparison is invalid — block surface-diff and access-matrix until resolved.
const anonContaminated = st.roles.includes('anon') && has(path.join('roles', 'anon', '_anon_contaminated'));
// Single-role case: no cross-role diff runs, so there is nothing to hard-stop, but the
// operator must still know the "anon" inventory was collected while logged IN — every
// "reachable without auth" reading off this pass is unsafe.
if (anonContaminated && st.roles.length < 2) {
  console.log('[hunt] ⚠ the anon pass carried a live session (see roles/anon/_anon_contaminated).');
  console.log('       Do NOT read this pass as "reachable without authentication".');
  logEvent({ event: 'anon-contaminated-single-role', target: siteKey });
}
if (anonContaminated && st.roles.length >= 2) {
  const cookies = (() => { try { return readFileSync(path.join(D, 'roles', 'anon', '_anon_contaminated'), 'utf8').trim(); } catch { return '?'; } })();
  banner('⚠ ANON BASELINE CONTAMINATED — session cookies survived clearing: ' + cookies);
  console.log('  The anon pass is NOT a clean logged-out baseline. Cross-role diff/matrix would compare two authenticated surfaces.');
  console.log('  Fix: log out of the target in the browser, delete the anon role dir, then re-crawl:');
  console.log(`    rm -rf ${rel}/roles/anon && node core/hunt.mjs "${seed}"`);
  console.log('  (set FORCE_ANON=1 to bypass this gate and diff anyway)');
  logEvent({ event: 'anon-contaminated-gate', target: siteKey, cookies });
  if (process.env.FORCE_ANON !== '1') process.exit(1);
  console.log('  (FORCE_ANON=1 detected — proceeding with contaminated baseline)');
}

// 2) cross-role access matrix (hard-stop on failure when multi-role)
if (!st.matrix) {
  const matrixOk = run(S('build-access-matrix.mjs'), [rel], ROLE_ORDER ? { ROLE_ORDER } : {});
  if (!matrixOk && st.roles.length >= 2) {
    banner('⚠ ACCESS MATRIX FAILED — multi-role engagement needs cross-role comparison');
    console.log('  fix the issue above, then re-run: node core/hunt.mjs "' + seed + '"');
    console.log('  (set ACCESS_MATRIX_REQUIRED=0 to bypass)');
    if (process.env.ACCESS_MATRIX_REQUIRED !== '0') process.exit(1);
  }
}
// 2b) surface-diff (complementary: surface-map differences catch JS-mined endpoints not in traffic)
if (!st.diff && st.roles.length >= 2) run(S('surface-diff.mjs'), [rel], ROLE_ORDER ? { ROLE_ORDER } : {});

// 2c) optional MOBILE-DYNAMIC stage (item 44): with MOBILE_DYNAMIC=1 and a static mobile-surface.json present,
// stop once for the mobile-dynamic-rig agent to capture runtime endpoints + sessions (mobile-dynamic.json).
if (process.env.MOBILE_DYNAMIC === '1' && has('mobile-surface.json') && !has('mobile-dynamic.json') && !has(path.join('briefings', '_mobile-dynamic.skip'))) {
  run(S('mobile-dynamic-briefing.mjs'), [rel]);
  banner('NEXT → spawn the MOBILE-DYNAMIC-RIG agent (then re-run: node core/hunt.mjs "' + seed + '")');
  console.log(`  agent: load mobile-dynamic-rig · prompt = out/${siteKey}/briefings/_mobile-dynamic.md · writes out/${siteKey}/mobile-dynamic.json (+ out/_creds/session-<role>@<domain>.json)`);
  console.log('  (no device / unbypassable pinning → the agent writes briefings/_mobile-dynamic.skip and the pipeline continues on the static surface)');
  process.exit(0);
}

// 3) analyze — re-run when inputs are newer than targets.json (catches re-promoted surfaces)
const analyzeStale = () => { try { const tg = statSync(path.join(D, 'targets.json')).mtimeMs; const sm = statSync(path.join(D, 'surface-map.json')).mtimeMs; let tr = 0; try { tr = statSync(path.join(D, 'traffic.json')).mtimeMs; } catch {} return sm > tg || tr > tg; } catch { return false; } };
if (!has('targets.json') || analyzeStale()) run(S('analyze.mjs'), [rel]);

// 3b) endpoint inventory → test queue.
// A deep run mines far more API surface out of source maps and lazy chunks than the crawl ever
// reaches: on one real target 429 endpoints, of which only 25 had been seen in a captured
// request. Nothing in the framework read that inventory, so the endpoints it listed were never
// routed to and the gap was invisible — 136 of 267 endpoints marked read-safe went unrequested.
// This stage turns it into a queue, untested first, and prints the coverage number. It is skipped
// silently when no inventory exists, so targets without one are not logged as a failed stage.
{
  const invHere = [
    path.join(D, 'endpoint-inventory.json'),
    path.join(D, '_baseline', 'endpoint-inventory.json'),
    path.join(OUTROOT, '_baseline', 'endpoint-inventory.json'),
  ];
  if (invHere.some(p => existsSync(p))) run(S('endpoint-queue.mjs'), [rel]);
}


// ── AGENT BOUNDARY 0: COMPREHEND (gated) — model each feature's purpose/invariants/abuse-cases
// BEFORE dispatch, so the business context flows into every specialist's jobs. feature-cluster
// sorts the already-scraped surface (free); the gate skips low-value/static targets.
const fmDone = has(path.join('features', 'feature-model.json')) || has(path.join('features', '_skip'));
if (!fmDone) {
  run(S('feature-cluster.mjs'), [rel]);                       // → features/_clusters.json  or  features/_skip
  if (has(path.join('features', '_clusters.json'))) {
    if (!has(path.join('briefings', '_comprehend.md'))) run(S('run-comprehend.mjs'), [rel]);
    if (!has(path.join('features', 'feature-model.json'))) {
      banner('NEXT → spawn the COMPREHEND agent (then re-run: node core/hunt.mjs "' + seed + '")');
      console.log(`  ${spawnLine('hunt-comprehend', `out/${siteKey}/briefings/_comprehend.md`)} · writes out/${siteKey}/features/feature-model.json`);
      console.log('  (models each feature\'s purpose + invariants + abuse cases — enriches every specialist; "thin model" is fine, no invention)');
      process.exit(0);
    }
  }
}

// ── SESSION HEALTH GATE: before expensive stages, verify sessions are still alive ──
function sessionHealthCheck(label) {
  if (process.env.AUTH_CHECK === '0') return;
  const authRoles = st.roles.filter(r => !['anon', 'default'].includes(r.toLowerCase()));
  if (!authRoles.length) return;
  const expired = [];
  for (const r of authRoles) {
    run(S('authed-check.mjs'), [rel, r]);
    const a = rj(path.join('roles', r, '_auth.json'));
    if (a && a.authVerified === false) expired.push(r);
  }
  // (item 36) try to refresh expired sessions ourselves before stopping: form-login roles (ROLE_<r> in
  // creds.env) or a recorded login-flow.json go through auto-login.mjs, keyed by this engagement's domain.
  if (expired.length && process.env.AUTO_RELOGIN !== '0') {
    const credsTxt = existsSync(CREDS_FILE) ? readFileSync(CREDS_FILE, 'utf8') : '';
    const scriptable = (r) => new RegExp(`^ROLE_${r}\\s*=`, 'im').test(credsTxt) || existsSync(path.join(OUTROOT, '_creds', 'login-flow.json'));
    for (const r of expired.slice()) {
      if (!scriptable(r)) continue;
      console.log(`[hunt] session for '${r}' expired — attempting auto-login (auto-login.mjs ${r})`);
      const ok = run(S('auto-login.mjs'), [r], { TARGET: seed, CREDS: CREDS_FILE });
      if (!ok) continue;
      run(S('authed-check.mjs'), [rel, r]);
      const a = rj(path.join('roles', r, '_auth.json'));
      if (!(a && a.authVerified === false)) { expired.splice(expired.indexOf(r), 1); logEvent({ event: 'session-relogin', target: siteKey, role: r, stage: label }); console.log(`[hunt] '${r}' re-authenticated.`); }
    }
  }
  if (expired.length) {
    banner(`⚠ SESSION EXPIRED before ${label} — role(s) [${expired.join(', ')}] no longer authenticated`);
    console.log('  Sessions have expired since the crawl. The pipeline would waste time on dead sessions.');
    console.log('  Capture fresh sessions, then re-run:');
    console.log(`    1) log in again per role → save out/_creds/session-<role>.json`);
    console.log(`    2) re-run: node core/hunt.mjs "${seed}"`);
    console.log('  (set AUTH_CHECK=0 to force through with expired sessions)');
    logEvent({ event: 'session-expired-gate', target: siteKey, stage: label, roles: expired });
    process.exit(0);
  }
}

// 4) dispatch (feature-model.json, if present, seeds abuse-case jobs) + briefings
const dispatchStale = () => { try { const fm = path.join(D, 'features', 'feature-model.json'); if (!existsSync(fm)) return false; const jd = path.join(D, 'jobs'); if (!existsSync(jd)) return true; return statSync(fm).mtimeMs > statSync(jd).mtimeMs; } catch { return false; } };
sessionHealthCheck('DISPATCH');
if (!st.jobs.length || dispatchStale()) run(S('dispatch.mjs'), [rel]);
if (!st.briefs.length) run(S('run-specialists.mjs'), [rel], { AUTHORIZED: process.env.AUTHORIZED || '1' });
else {
  // (item 28) specialists leave signals.jsonl for each other; when new signals exist since the briefings
  // were rendered, re-render so the next wave starts from that evidence (checklists/ticks are preserved).
  const signalsStale = () => { try { const sf = path.join(D, 'signals.jsonl'); if (!existsSync(sf)) return false; const pf = path.join(D, 'briefings', '_plan.json'); return !existsSync(pf) || statSync(sf).mtimeMs > statSync(pf).mtimeMs; } catch { return false; } };
  if (signalsStale()) { console.log('[hunt] new inter-specialist signals since the briefings were written — re-rendering briefings (ticks preserved)'); run(S('run-specialists.mjs'), [rel], { AUTHORIZED: process.env.AUTHORIZED || '1' }); }
}
st = state();

// ── AGENT BOUNDARY 1: specialists ──
if (st.missing.length) {
  const plan = rj(path.join('briefings', '_plan.json'));
  const parallel = plan ? (plan.waveSize || 3) : 3;
  banner('NEXT → spawn SPECIALIST agents IN PARALLEL (then re-run: node core/hunt.mjs "' + seed + '")');
  console.log(`  concurrency: PARALLEL=${parallel} — launch up to ${parallel} specialists at the same time`);
  if (plan && plan.waves) plan.waves.forEach((w, i) => console.log(`  wave ${i + 1}: ${w.map(x => x.specialist).join('  ')}${i === 0 ? '  ← START HERE (launch all in parallel)' : ''}`));
  console.log(`\n  each agent: load hunt-<vuln> skill · work out/${siteKey}/briefings/<vuln>.md · write out/${siteKey}/findings/<vuln>.json`);
  console.log(`  + account for EVERY job in out/${siteKey}/briefings/<vuln>.checklist.md (tick [x] with evidence, or [~] blocked)`);
  console.log(`  + leave signals for later waves: node lib/signal.mjs ${rel} add --from <skill> --type <reflection|sql-error|ssrf|idor|stored-marker|…> --path … --note …`);
  console.log(`  + stuck/stale agents: node core/next-specialists.mjs ${rel} re-launches a specialist silent > SPECIALIST_TIMEOUT (45m)`);
  if (st.mJobs) console.log(`  + access-control/IDOR agent: work out/${siteKey}/access-matrix.json via send-as (AUTHORIZED=1 INSECURE_TLS=1) → findings/hunt-idor.json`);
  console.log(`\n  progress: node core/next-specialists.mjs ${rel}  — shows running/done/next (call between spawns)`);
  console.log(`  still missing: ${st.missing.join(', ')}`);
  process.exit(0);
}

// ── WAF SATURATION CHECK: detect if specialists were rate-limited into garbage results ──
if (!st.verdicts && has(path.join('evidence', 'request-log.jsonl'))) {
  run(S('check-waf-saturation.mjs'), [rel]);
  const wafCheck = rj(path.join('evidence', '_waf-saturation.json'));
  if (!wafCheck) {
    try {
      const wafOut = execFileSync(process.execPath, [S('check-waf-saturation.mjs'), rel], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      const wafResult = JSON.parse(wafOut);
      if (wafResult.requeue) {
        banner('⚠ WAF SATURATION — specialists were rate-limited, findings are unreliable');
        console.log(`  ${wafResult.overall.blocked}/${wafResult.overall.total} requests blocked (${wafResult.overall.pct}%)`);
        if (wafResult.saturatedRoles.length) wafResult.saturatedRoles.forEach(r => console.log(`  role '${r.role}': ${r.pct}% blocked`));
        console.log(`  recommendation: wait 15–30 min, then re-run: FORCE=1 node core/run-specialists.mjs ${rel}`);
        console.log(`  (set WAF_THRESHOLD=0.7 to be more lenient, or continue: AUTH_CHECK=0 node core/hunt.mjs "${seed}")`);
      }
    } catch {}
  }
}

// ── COVERAGE GATE: no specialist may leave jobs unaccounted-for (skipped/claimed-without-evidence) ──
if (!st.verdicts) {
  run(S('checklist-verify.mjs'), [rel]);
  const cov = rj(path.join('briefings', '_coverage.json'));
  if (cov && cov.complete === false) {
    const open = (cov.specialists || []).filter(s => s.open > 0);
    // A STALLED gate is not a re-spawn instruction. The same open set has already been asked for
    // twice, so asking a third time reproduces the same failure — see checklist-verify.mjs (F13).
    // Exit non-zero so an auto-driver stops here instead of looping a specialist that cannot
    // close its checklist.
    if (cov.stalled) {
      banner('COVERAGE GATE STALLED — re-spawning will NOT close these (tooling/policy debt)');
      (cov.specialists || []).filter(s => s.stalled).forEach(s => {
        console.log(`  ${s.specialist}: ${s.open} open / ${s.total}, unchanged across ${s.asks} asks`);
        if (s.systemic) console.log(`      cause: ${s.systemic.reason} (${s.systemic.count}/${s.systemic.of})`);
      });
      console.log(`  Resolve the CAUSE (route authority, scope permission, credentials, rate limit),`);
      console.log(`  or mark the items [~] blocked: <reason> so the gap is recorded as coverage debt.`);
      console.log(`  Then re-run: node core/hunt.mjs "${seed}"`);
      process.exit(1);
    }
    banner('COVERAGE GATE — specialists left jobs unaccounted-for (re-spawn to finish the checklist)');
    open.forEach(s => {
      console.log(`  ${s.specialist}: ${s.open} open / ${s.total}  → out/${siteKey}/briefings/${s.specialist}.checklist.md`);
      if (s.systemic) console.log(`      SYSTEMIC: ${s.systemic.reason} (${s.systemic.count}/${s.systemic.of}) — fix the cause, not the endpoints`);
    });
    console.log(`  re-spawn ONLY those specialists; each finishes its checklist (tick [x] with evidence, or [~] blocked: reason),`);
    console.log(`  then re-run: node core/hunt.mjs "${seed}"   (the pipeline will not advance until coverage is complete)`);
    process.exit(0);
  }
}

// 4b) SECOND-ORDER pass (item 32): what the lower roles stored, do the higher roles render? Needs ≥2 roles,
// AUTHORIZED=1 and stored-marker signals; writes findings/_second-order.json (needs-validation) for revalidation.
if (!st.verdicts && process.env.SECOND_ORDER !== '0' && st.roles.length >= 2 && !has(path.join('second-order', 'second-order.json')) && !has(path.join('second-order', '_skip'))) {
  run(S('second-order.mjs'), [rel], { AUTHORIZED: process.env.AUTHORIZED || '1' });
  st = state();
}

// 5) BARRIER: build the revalidation worklist
if (!st.verdicts) {
  sessionHealthCheck('REVALIDATE');
  run(S('validate-findings.mjs'), [rel]); st = state();
  banner('NEXT → spawn the ONE revalidation agent (then re-run: node core/hunt.mjs "' + seed + '")');
  console.log(`  agent: load hunt-revalidate · prompt = out/${siteKey}/validation/briefing.md · writes out/${siteKey}/validation/verdicts.json`);
  process.exit(0);
}

// 6) merge (first pass — verdict-gated, from the specialists)
run(S('merge-findings.mjs'), [rel]);
st = state();

// 6b) LATE SPECIALISTS: a specialist that finished after the worklist was built has
// findings with no verdict. merge-findings correctly refuses to treat the finder's own
// self-assessment as confirmation, but without re-opening the barrier those findings are
// stuck at needs-validation forever — a real bug ends up in an appendix, never confirmed.
// Re-offer ONLY the unverified ones. Guarded by validation/_reoffered.json so we re-open
// at most once per distinct set of fids and can never loop.
if (process.env.REOFFER_LATE !== '0') {
  const rep = rj('report.json');
  const unverified = [...((rep && rep.confirmed) || []), ...((rep && rep.pending) || []), ...((rep && rep.needsValidation) || [])]
    .filter(f => f.notRevalidated === true || /NOT REVALIDATED/i.test(String(f.validation || '')));
  if (unverified.length) {
    const RO = path.join('validation', '_reoffered.json');
    const prev = new Set(((rj(RO) || {}).fids) || []);
    const fidsNow = unverified.map(f => f.fid).filter(Boolean);
    const fresh = fidsNow.filter(x => !prev.has(x));
    // If fids are missing entirely we cannot track them; re-offer once by count instead.
    const anyNew = fidsNow.length ? fresh.length > 0 : !prev.has(`count:${unverified.length}`);
    if (anyNew) {
      banner(`⚠ ${unverified.length} finding(s) reached the report WITHOUT an independent verdict`);
      console.log('  These came from specialists that finished after the revalidation worklist was built.');
      console.log('  Re-opening the revalidation barrier for just those findings.');
      const okInc = run(S('validate-findings.mjs'), [rel, '--unverified-only']);
      try {
        mkdirSync(path.join(D, 'validation'), { recursive: true });
        writeFileSync(path.join(D, RO), JSON.stringify({
          at: new Date().toISOString(),
          fids: [...prev, ...(fidsNow.length ? fidsNow : [`count:${unverified.length}`])],
        }, null, 2));
      } catch {}
      if (okInc) {
        logEvent({ event: 'revalidate-reopened', target: siteKey, count: unverified.length });
        banner('NEXT → spawn the revalidation agent again for the LATE findings (then re-run: node core/hunt.mjs "' + seed + '")');
        console.log(`  agent: load hunt-revalidate · prompt = out/${siteKey}/validation/briefing.md`);
        console.log(`  IMPORTANT: it must APPEND to validation/verdicts.json, not overwrite it —`);
        console.log(`             the existing verdicts are still valid and must be preserved.`);
        process.exit(0);
      }
      console.log('  (nothing left to re-offer — every finding already has a verdict)');
    }
  }
}

// ── AGENT BOUNDARY 3: exploit CHAINS (combine confirmed findings into higher impact) ──
const chainBrief = has(path.join('chains', 'briefing.md'));
const chainDone = has(path.join('chains', 'chains.json')) || has(path.join('chains', '_skip'));
if (!chainDone) {
  run(S('build-chains.mjs'), [rel]);
  if (has(path.join('chains', 'briefing.md')) && !has(path.join('chains', 'chains.json'))) {
    banner('NEXT → spawn the CHAIN agent (then re-run: node core/hunt.mjs "' + seed + '")');
    console.log(`  ${spawnLine('hunt-chain', `out/${siteKey}/chains/briefing.md`)} · writes out/${siteKey}/chains/chains.json`);
    console.log(`  (it combines CONFIRMED findings into higher-impact chains; "no chain" is a valid result)`);
    process.exit(0);
  }
}
// chains resolved (built or skipped) → re-merge so confirmed chains land in the report
if (has(path.join('chains', 'chains.json'))) { run(S('merge-findings.mjs'), [rel]); st = state(); }

// 7) evidence + report scaffolds, then AGENT BOUNDARY 4: report-writer
if (!st.reports.length) {
  const rep = rj('report.json'); const confirmed = (rep && rep.confirmed) || [];
  // real screenshots: in AUTO mode capture one per confirmed finding (best-effort — never fatal, never faked)
  const fidOf = (f) => createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
  const seedOrigin = (() => { try { return new URL(seed).origin; } catch { return seed.replace(/\/+$/,''); } })();
  if (process.env.HUNT_AUTO === '1' && confirmed.length) {
    console.log(`[hunt] AUTO: capturing screenshots for ${confirmed.length} confirmed finding(s) (best-effort)…`);
    for (const f of confirmed) {
      const fid = fidOf(f);
      if (existsSync(path.join(D, 'evidence', `${fid}.png`))) continue;
      let url = f.url && /^https?:\/\//.test(f.url) ? f.url : seedOrigin + (f.path || '/') + (f.param && !(f.path||'').includes('?') ? `?${f.param}=test` : '');
      run(S('capture-evidence.mjs'), [rel, fid, f.method || 'GET', url, f.role || ''].filter(Boolean), { AUTHORIZED: process.env.AUTHORIZED || '1' });
    }
    st = state();
  }
  run(S('write-reports.mjs'), [rel]); st = state();
  run(S('report-quality-gate.mjs'), [rel]);
  banner('NEXT → spawn the report-writer agent (then re-run: node core/hunt.mjs "' + seed + '")');
  console.log(`  agent: load hunt-report · prompt = out/${siteKey}/reports/_briefing.md · finishes each out/${siteKey}/reports/<fid>.md`);
  console.log(`  evidence: AUTHORIZED=1 node report/capture-evidence.mjs ${rel} <fid> <METHOD> <url> [role]`);
  console.log(`           AUTHORIZED=1 node report/capture-evidence.mjs ${rel} <fid> --steps <steps.json> [role]  (per-step screenshots)`);
  console.log(`  burp:     node report/render-burp.mjs ${rel}  (HTTP captures → Burp-style PNGs)`);
  console.log(`  report:   node report/render-report.mjs ${rel}  (professional HTML report with embedded evidence)`);
  console.log(`  gate:     node report/report-quality-gate.mjs ${rel} — checks submission readiness`);
  console.log(`  confirmed so far: ${confirmed.length}`);
  process.exit(0);
}

// 8) render Burp-style evidence screenshots + final HTML report
run(S('render-burp.mjs'), [rel]);
run(S('render-report.mjs'), [rel]);

banner('HUNT COMPLETE');
printStatus(st);
console.log(`  report:  out/${siteKey}/report-final.html (open in browser → Ctrl+P for PDF)`);
console.log(`  raw:     out/${siteKey}/report.md   writeups: out/${siteKey}/reports/`);
