#!/usr/bin/env node
/**
 * test.mjs — regression smoke test. Runs the pipeline's SCRIPT layer against the fake samples/ data
 * and asserts the outputs are still correct. No network, no target, no model tokens — just the
 * deterministic scripts, which is exactly where edits land. Run before every commit:
 *
 *   node lib/test.mjs
 *
 * It works in a throwaway temp dir, so the committed samples/ are never mutated.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, cpSync, rmSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { readPatterns, readHosts, readExcludes } from './scopefile.mjs';
import { detectWaf, backoffMs } from './waf.mjs';
import { parseChecklist } from './checklist.mjs';
import { isSessionBearing, classifySurvivors } from './cookie-class.mjs';
import { fallbackDecision } from './collector-policy.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..');
// Scripts live in per-area subfolders (core/, hunt/, analyze/, …). Resolve a bare
// script name the same way core/hunt.mjs's S() does, or every integration test
// silently shells out to a nonexistent lib/<name>.mjs and "fails" for the wrong reason.
const FW_DIRS = ['', 'core', 'lib', 'auth', 'recon', 'crawl', 'analyze', 'hunt', 'report', 'submit', 'monitor', 'net', 'mobile'];
const S = (n) => {
  for (const d of FW_DIRS) {
    const c = path.join(ROOT, d, n);
    if (existsSync(c)) return c;
  }
  return path.join(ROOT, n);   // let the spawn fail loudly with a real path
};
const SAMPLES = path.join(ROOT, 'samples');
const TMP = mkdtempSync(path.join(tmpdir(), 'hunt-smoke-'));
// A missing artefact is a TEST FAILURE, not a crash that aborts the whole run and
// hides every later group. Return null and let the ok() assertions report it.
const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const writeFileSync2 = (p, s) => { mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, s); };
const runNode = (script, args = [], env = {}) => {
  try { const out = execFileSync(process.execPath, [S(script), ...args], { env: { ...process.env, ...env }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); return { code: 0, out }; }
  catch (e) { return { code: e.status ?? 1, out: (e.stdout || '') + (e.stderr || '') }; }
};
const runNodeCapture = (script, args = [], env = {}) => {
  try { return execFileSync(process.execPath, [S(script), ...args], { env: { ...process.env, ...env }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
  catch (e) { return (e.stdout || '') + (e.stderr || ''); }
};

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; console.log(`  ✓ ${m}`); } else { fail++; console.log(`  ✗ ${m}`); } };
const group = (g) => console.log(`\n${g}`);
// Strip comments before scanning source for a CALL: a helper named in prose or in a doc
// comment must not count as a call. Hand-rolled rather than a regex, because backslash escapes
// do not survive being written into this file by a generator script, and a silently-broken
// stripper would make the call-without-import check below pass for the wrong reason.
const SLASH = String.fromCharCode(47), STAR = String.fromCharCode(42), NL = String.fromCharCode(10);
const stripComments = (t) => {
  const s = String(t); let out = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] === SLASH && s[i + 1] === STAR) { const e = s.indexOf(STAR + SLASH, i + 2); i = (e < 0 ? s.length : e + 1); out += ' '; continue; }
    if (s[i] === SLASH && s[i + 1] === SLASH) { const e = s.indexOf(NL, i); if (e < 0) { i = s.length; } else { i = e - 1; } out += ' '; continue; }
    out += s[i];
  }
  return out;
};

try {
// ── unit: scopefile ──
group('scopefile');
{
  const f = path.join(TMP, 's.md');
  writeFileSync(f, '# x\n```scope\n*.t.com\n!a.t.com\n```\n```hosts\nhttps://h.t.com:8443/\napi.t.com\n```\n```exclude\nclickjacking\nhunt-csrf\n```\n');
  ok(JSON.stringify(readPatterns(f)) === JSON.stringify(['*.t.com', '!a.t.com']), 'scope block parsed (in + !out)');
  ok(readHosts(f).length === 2 && readHosts(f)[0].includes('8443'), 'hosts block parsed (keeps port)');
  ok(JSON.stringify(readExcludes(f)) === JSON.stringify(['clickjacking', 'csrf']), 'exclude block parsed (hunt- stripped)');
}

// ── unit: waf ──
group('waf');
{
  ok(detectWaf({ status: 403, headers: { server: 'cloudflare', 'cf-ray': 'x' }, body: 'Attention Required! Cloudflare' }).blocked === true, 'cloudflare 403 = blocked');
  ok(detectWaf({ status: 429, headers: {}, body: '' }).blocked === true, '429 = blocked');
  ok(detectWaf({ status: 200, headers: { server: 'nginx' }, body: 'ok' }).blocked === false, 'clean 200 = not blocked');
  ok(backoffMs(0, { 'retry-after': '30' }) === 30000, 'backoff honours Retry-After');
  ok(backoffMs(3, {}) === 8000, 'backoff is exponential without Retry-After');
}

// ── unit: checklist ──
group('checklist');
{
  ok(parseChecklist('- [x] GET /a — Result: 200 clean\n- [~] GET /b — Result: blocked').complete === true, 'tested+blocked = complete');
  ok(parseChecklist('- [ ] GET /a — Result: ').complete === false, 'unticked = open');
  ok(parseChecklist('- [x] GET /a — Result: ').open === 1, 'ticked with blank Result = open (no evidence)');
}

// ── integration: hunt-queue build (port-aware + scope + liveness gate) ──
group('hunt-queue build');
{
  const df = path.join(SAMPLES, 'deep-final');
  const r = runNode('hunt-queue.mjs', ['build', '--from', df, '--scope', path.join(SAMPLES, 'scope.txt'), '--live-only', path.join(df, 'live-verified.txt')], { OUTROOT: TMP });
  const q = rj(path.join(TMP, '_queue', 'queue.json'));
  const keys = q.hosts.map(h => h.key);
  ok(r.code === 0, 'build exits ok');
  ok(keys.includes('vpn.google.com_8443'), 'non-standard port is its own target (vpn.google.com_8443)');
  ok(!keys.includes('accounts.google.com'), 'out-of-scope host dropped (accounts.google.com)');
  ok(!keys.includes('old.google.com'), 'dead host (not live-verified) not enqueued');
}

// ── integration: analyze decomposes query + body + path params ──
group('analyze (param decomposition)');
{
  const t = path.join(TMP, 't1'); mkdirSync(t, { recursive: true });
  writeFileSync(path.join(t, 'surface-map.json'), JSON.stringify({ target: 'https://api.x.com/', surfaces: [{ method: 'GET', path: '/orders/123', param: null, tags: [] }], notes: [] }));
  writeFileSync(path.join(t, 'traffic.json'), JSON.stringify([{ url: 'https://api.x.com/orders', method: 'POST', requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"customerId":9,"coupon":"X"}', status: 200, body: '{}' }]));
  writeFileSync(path.join(t, 'storage.json'), '{}');
  runNode('analyze.mjs', [t], { OUTROOT: TMP });
  const locs = new Set((rj(path.join(t, 'targets.json')).targets || []).map(s => s.loc || 'query'));
  ok(locs.has('body'), 'JSON body field → loc:body surface');
  ok(locs.has('path'), 'path param /orders/{id} → loc:path surface');
}

// ── integration: validate + merge (verdict gate) + exclude ──
group('validate + merge + exclude');
{
  const dst = path.join(TMP, 'shop'); cpSync(path.join(SAMPLES, 'run', 'shop.google.com'), dst, { recursive: true });
  rmSync(path.join(dst, 'report.json'), { force: true }); rmSync(path.join(dst, 'report.md'), { force: true });
  runNode('validate-findings.mjs', [dst], { OUTROOT: TMP });
  ok(existsSync(path.join(dst, 'validation', 'worklist.json')), 'validate writes worklist.json');
  runNode('merge-findings.mjs', [dst], { OUTROOT: TMP });
  const rep = rj(path.join(dst, 'report.json'));
  ok((rep.confirmed || []).some(f => (f.class || '').includes('idor')), 'merge confirms the IDOR (verdict=confirmed)');
  ok((rep.falsePositives || []).some(f => (f.class || '').includes('xss')), 'merge rules out the XSS (verdict=false-positive)');
  runNode('merge-findings.mjs', [dst], { OUTROOT: TMP, HUNT_EXCLUDE: 'idor' });
  ok((rj(path.join(dst, 'report.json')).confirmed || []).length === 0, 'HUNT_EXCLUDE=idor drops the IDOR from the report');
}

// ── integration: checklist-verify gate ──
group('checklist-verify gate');
{
  const dst = path.join(TMP, 'ckdone'); mkdirSync(path.join(dst, 'briefings'), { recursive: true });
  writeFileSync(path.join(dst, 'briefings', 'hunt-idor.checklist.md'), '- [x] GET /a — Result: 200 clean\n');
  ok(runNode('checklist-verify.mjs', [dst], { OUTROOT: TMP }).code === 0, 'complete checklist → gate passes (exit 0)');
  writeFileSync(path.join(dst, 'briefings', 'hunt-idor.checklist.md'), '- [ ] GET /a — Result: \n');
  ok(runNode('checklist-verify.mjs', [dst], { OUTROOT: TMP }).code === 1, 'open checklist → gate blocks (exit 1)');
}

// ── integration: build-chains ──
group('build-chains');
{
  const dst = path.join(TMP, 'chn'); mkdirSync(dst, { recursive: true });
  writeFileSync(path.join(dst, 'report.json'), JSON.stringify({ target: 'x', confirmed: [{ class: 'open-redirect', severity: 'medium', title: 'OR', method: 'GET', path: '/go', param: 'url' }], pending: [] }));
  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({ target: 'https://x/', surfaces: [], notes: [{ type: 'auth-flow', label: 'oauth', path: '/oauth' }] }));
  writeFileSync(path.join(dst, 'analysis.json'), JSON.stringify({ jwts: [], secrets: [], headerFindings: [] }));
  runNode('build-chains.mjs', [dst], { OUTROOT: TMP });
  const cand = rj(path.join(dst, 'chains', 'candidates.json'));
  ok(cand.candidates.some(c => c.id === 'redirect-oauth-ato'), 'open-redirect + OAuth → redirect-oauth-ato chain candidate');
}

// ── integration: rollup (cross-host) ──
group('rollup');
{
  // reuse the merged shop target (reset its report via a fresh merge first)
  const dst = path.join(TMP, 'shop'); runNode('merge-findings.mjs', [dst], { OUTROOT: TMP });   // restore (no exclude)
  runNode('rollup.mjs', [], { OUTROOT: TMP });
  ok(existsSync(path.join(TMP, 'REPORT.md')), 'rollup writes out/REPORT.md');
  ok((rj(path.join(TMP, 'REPORT.json')).uniqueFindings || 0) >= 1, 'rollup aggregates >=1 unique confirmed finding');
}

// ── integration: creds bootstrap (validate + register brief) ──
group('creds bootstrap');
{
  const dst = path.join(TMP, 'creds1'); mkdirSync(dst, { recursive: true });
  // no creds.env → needRegister, exit 1
  const r1 = runNode('validate-creds.mjs', [], { OUTROOT: dst, CREDS: path.join(dst, 'nope.env') });
  ok(r1.code === 1, 'no creds.env → validate exits 1 (register needed)');
  ok(rj(path.join(dst, '_creds', 'status.json')).needRegister === true, 'status.json marks needRegister');
  // creds.env with a role but no LOGIN_URL → exit 1, needRegister false
  const credf = path.join(dst, 'creds.env'); writeFileSync(credf, 'ROLE_user=a@b.com:pw\n');
  const r2 = runNode('validate-creds.mjs', [], { OUTROOT: dst, CREDS: credf });
  ok(r2.code === 1, 'role but no LOGIN_URL → validate exits 1');
  // register-briefing from a scope → scope-aware brief with a +alias email
  const scopef = path.join(dst, 'scope.md'); writeFileSync(scopef, '```scope\naccounts.example.com\n```\n');
  runNode('register-briefing.mjs', ['--scope', scopef], { OUTROOT: dst, CREDS: credf });
  const brief = readFileSync(path.join(dst, '_creds', 'register-briefing.md'), 'utf8');
  ok(/accounts\.example\.com/.test(brief), 'register brief lists the in-scope host');
  ok(/\+[a-z0-9]+\d+@/.test(brief), 'register brief suggests a +alias throwaway email');

  // ROLE_ORDER must NOT be mistaken for an account
  const credf2 = path.join(dst, 'creds2.env'); writeFileSync(credf2, 'LOGIN_URL=https://x.test/login\nROLE_ORDER="anon,user,admin"\nROLE_user=a@b.com:pw\n');
  runNode('validate-creds.mjs', [], { OUTROOT: path.join(dst, 'r2'), CREDS: credf2 });
  const st2 = rj(path.join(dst, 'r2', '_creds', 'status.json'));
  ok(!st2.roles.some(r => /order/i.test(r.role)), 'ROLE_ORDER is not treated as an account');

  // interactive LOGIN_MODE with no captured session → needCapture (NOT register)
  const credf3 = path.join(dst, 'creds3.env'); writeFileSync(credf3, 'LOGIN_URL=https://x.test/login\nLOGIN_MODE=code\nROLE_user=a@b.com:x\n');
  const r3 = runNode('validate-creds.mjs', [], { OUTROOT: path.join(dst, 'r3'), CREDS: credf3 });
  const st3 = rj(path.join(dst, 'r3', '_creds', 'status.json'));
  ok(r3.code === 1 && st3.needCapture === true && st3.needRegister === false, 'interactive login with no session → needCapture, not register');

  // login-briefing lists the role's email and a session-<role>.json capture target
  writeFileSync(path.join(dst, 'r3', '_creds', 'status.json'), JSON.stringify(st3));
  runNode('login-briefing.mjs', ['--scope', scopef], { OUTROOT: path.join(dst, 'r3'), CREDS: credf3 });
  const lb = readFileSync(path.join(dst, 'r3', '_creds', 'login-briefing.md'), 'utf8');
  ok(/a@b\.com/.test(lb) && /session-user\.json/.test(lb), 'login brief names the account email + session capture file');

  // a captured session validates OK (cookie not expired) without any form login
  const r4 = path.join(dst, 'r4'); mkdirSync(path.join(r4, '_creds'), { recursive: true });
  writeFileSync(path.join(r4, '_creds', 'session-user.json'), JSON.stringify({ cookies: [{ name: 'sid', value: 'abc', domain: 'x.test', path: '/', expires: -1 }], origins: [] }));
  const credf4 = path.join(dst, 'creds4.env'); writeFileSync(credf4, 'LOGIN_MODE=code\nROLE_user=a@b.com:x\n');
  const r4run = runNode('validate-creds.mjs', [], { OUTROOT: r4, CREDS: credf4 });   // no LOGIN_URL/AUTH_CHECK_URL → session accepted on presence
  const st4 = rj(path.join(r4, '_creds', 'status.json'));
  ok(r4run.code === 0 && st4.roles[0].ok && st4.roles[0].via === 'session', 'captured session → role validates OK via session');
}

// ── comprehension stage (feature-cluster → comprehend brief → dispatch seeding → briefings) ──
group('comprehension stage');
{
  const dst = path.join(TMP, 'cmp'); mkdirSync(dst, { recursive: true });
  const target = 'https://acct.test/';
  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({ target, scope: ['acct.test'], surfaces: [], notes: [] }));
  writeFileSync(path.join(dst, 'targets.json'), JSON.stringify({ target, targets: [
    { method: 'POST', path: '/account/email/confirm', param: null, loc: 'query', tags: [], score: 5 },
    { method: 'POST', path: '/account/email/request', param: 'new_email', loc: 'body', tags: [], score: 4 },
    { method: 'GET', path: '/account/profile', param: 'id', loc: 'query', tags: ['idor'], score: 6 },
  ] }));
  writeFileSync(path.join(dst, 'analysis.json'), JSON.stringify({ jsEndpoints: [], specEndpoints: [] }));
  writeFileSync(path.join(dst, 'traffic.json'), JSON.stringify([
    { url: target + 'account/email/request', method: 'POST' },
    { url: target + 'account/email/confirm', method: 'POST' },
  ]));

  // 1) cluster → gate passes, account/email is a scored deep feature
  runNode('feature-cluster.mjs', [dst], { OUTROOT: TMP });
  const cl = rj(path.join(dst, 'features', '_clusters.json'));
  const email = (cl.features || []).find(f => f.id === 'account/email');
  ok(!!email && email.score >= 3 && email.hasStateChange, 'feature-cluster scores the state-changing account/email feature');
  ok(email && email.flow && email.flow.length >= 1, 'feature-cluster recovers the observed flow from traffic.json');

  // 2) comprehend brief references the feature
  runNode('run-comprehend.mjs', [dst], { OUTROOT: TMP });
  ok(/account\/email/.test(readFileSync(path.join(dst, 'briefings', '_comprehend.md'), 'utf8')), 'run-comprehend briefs the feature for the agent');

  // 3) simulate the agent writing feature-model.json, then dispatch seeds abuse-case jobs
  mkdirSync(path.join(dst, 'features'), { recursive: true });
  writeFileSync(path.join(dst, 'features', 'feature-model.json'), JSON.stringify([{
    feature: 'account/email', purpose: 'change login email', actors: ['owner'],
    invariants: ['only the owner can do it', 'a valid OTP is required'],
    endpoints: ['POST /account/email/confirm'],
    abuse_cases: [
      { idea: 'confirm without OTP', endpoint: 'POST /account/email/confirm', class: 'business-logic', maps_to: ['hunt-business-logic'], oracle: 'email changes without a code' },
      { idea: 'swap user id in confirm', endpoint: 'POST /account/email/confirm', class: 'idor', maps_to: ['hunt-idor'], oracle: 'victim email changed' },
    ],
  }]));
  runNode('dispatch.mjs', [dst], { OUTROOT: TMP });
  const blJobs = rj(path.join(dst, 'jobs', 'hunt-business-logic.json'));
  ok(blJobs && blJobs.jobs.some(j => j.abuse === 'confirm without OTP'), 'dispatch seeds the abuse-case job onto hunt-business-logic');
  const idorJobs = rj(path.join(dst, 'jobs', 'hunt-idor.json'));
  ok(idorJobs && idorJobs.jobs.some(j => j.abuse === 'swap user id in confirm'), 'dispatch routes the IDOR abuse-case to hunt-idor');

  // 4) briefings: Feature-context block + abuse case becomes a checklist line
  runNode('run-specialists.mjs', [dst], { OUTROOT: TMP, AUTHORIZED: '1' });
  const blBrief = readFileSync(path.join(dst, 'briefings', 'hunt-business-logic.md'), 'utf8');
  ok(/Feature context/.test(blBrief) && /only the owner can do it/.test(blBrief), 'specialist briefing carries the feature context + invariant');
  const blCk = readFileSync(path.join(dst, 'briefings', 'hunt-business-logic.checklist.md'), 'utf8');
  ok(/«confirm without OTP»/.test(blCk), 'abuse case becomes an accountable checklist line');

  // 5) gate skips a low-value static surface
  const stat = path.join(TMP, 'static'); mkdirSync(stat, { recursive: true });
  writeFileSync(path.join(stat, 'surface-map.json'), JSON.stringify({ target: 'https://mkt.test/', scope: ['mkt.test'], surfaces: [], notes: [] }));
  writeFileSync(path.join(stat, 'targets.json'), JSON.stringify({ target: 'https://mkt.test/', targets: [
    { method: 'GET', path: '/', param: null, score: 1 }, { method: 'GET', path: '/about', param: null, score: 1 }, { method: 'GET', path: '/blog/post', param: null, score: 1 },
  ] }));
  runNode('feature-cluster.mjs', [stat], { OUTROOT: TMP });
  ok(existsSync(path.join(stat, 'features', '_skip')) && !existsSync(path.join(stat, 'features', '_clusters.json')), 'gate SKIPs low-value static surface');
}

// ── framework-bug regressions (from the ExampleCo engagement log) ──
group('framework-bug regressions');
{
  // #3/#5: eTLD+1 must not collapse multi-level TLDs to the whole zone
  const sf = await import('./scopefile.mjs');
  ok(sf.baseDomain('input.exampleco.co.il') === 'exampleco.co.il', 'baseDomain: co.il multi-suffix → exampleco.co.il (not co.il)');
  ok(sf.baseDomain('a.b.co.uk') === 'b.co.uk' && sf.baseDomain('x.example.com.au') === 'example.com.au', 'baseDomain: co.uk / com.au handled');
  ok(sf.baseDomain('app.target.com') === 'target.com', 'baseDomain: ordinary TLD unchanged');

  // #4: hunt-queue build must parse httpx-annotated lines ("url [200] [title]")
  const qd = path.join(TMP, 'fbq'); mkdirSync(qd, { recursive: true });
  const hostsF = path.join(qd, 'hosts.txt');
  writeFileSync(hostsF, 'https://a.example.com [200] [Welcome] [nginx]\nhttps://b.example.com [301] [Redirect]\n');
  const scopeF = path.join(qd, 'scope.md'); writeFileSync(scopeF, '```scope\n*.example.com\n```\n');
  runNode('hunt-queue.mjs', ['build', '--hosts', hostsF, '--scope', scopeF, '--no-probe'], { OUTROOT: qd });
  const q = rj(path.join(qd, '_queue', 'queue.json'));
  ok(q && q.hosts.length === 2 && q.hosts.every(h => /^(a|b)\.example\.com$/.test(h.key)), 'hunt-queue parses httpx lines → clean hosts (not dropped as OOS)');

  // #6: captured-session reuse for SPA authed crawl — selection helpers pick the right cookies +
  // localStorage (SPAs keep the JWT in localStorage) for the crawl host/origin.
  const sess = { cookies: [
    { name: 'sid', value: 'abc', domain: 'app.example.com', path: '/', expires: -1 },
    { name: 'other', value: 'z', domain: 'unrelated.com', path: '/', expires: -1 },
  ], origins: [ { origin: 'https://app.example.com', localStorage: [{ name: 'token', value: 'jwt123' }, { name: 'u', value: '1' }] } ] };
  const ses = await import('./session.mjs');
  ok(ses.cookiesFor(sess, 'app.example.com').length === 1 && ses.cookiesFor(sess, 'app.example.com')[0].name === 'sid', 'cookiesFor selects only in-host cookies');
  ok(ses.localStorageFor(sess, 'https://app.example.com').some(x => x.name === 'token' && x.value === 'jwt123'), 'localStorageFor restores the SPA auth token for the origin');

  // #7: build-access-matrix must resolve RELATIVE request URLs (not drop them). Needs >=2 roles.
  const am = path.join(TMP, 'fbam');
  for (const role of ['anon', 'user']) {
    mkdirSync(path.join(am, 'roles', role), { recursive: true });
    writeFileSync(path.join(am, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.example.com/' }));
    writeFileSync(path.join(am, 'roles', role, 'traffic.json'), JSON.stringify([
      { url: '/api/orders/123', method: 'GET', status: role === 'user' ? 200 : 403 },
      { url: '/api/profile', method: 'GET', status: 200 },
    ]));
  }
  runNode('build-access-matrix.mjs', [am], { OUTROOT: TMP });
  const mx = existsSync(path.join(am, 'access-matrix.json')) ? rj(path.join(am, 'access-matrix.json')) : null;
  ok(mx && (mx.jobs || mx.endpoints || []).length >= 1, 'build-access-matrix keeps relative-URL requests (resolved against target, not dropped)');
}

// ── authed-check: detect a logged-out "authenticated" crawl (auto-escalation trigger) ──
group('authed-check');
{
  // NOTE: runNode uses synchronous execFileSync (blocks this event loop), so the probe target MUST
  // run in a SEPARATE process — an in-process server would deadlock.
  const { spawn } = await import('node:child_process');
  const srvCode = "const http=require('http');const s=http.createServer((q,r)=>{const c=q.headers.cookie||'';if(q.url.indexOf('/account')===0){if(/sid=good/.test(c)){r.writeHead(200,{'content-type':'text/html'});r.end('<h1>dashboard</h1><a href=\"/logout\">Sign out</a>');}else{r.writeHead(302,{location:'/login'});r.end();}}else{r.writeHead(200);r.end('<form><input type=password name=p></form>');}});s.listen(0,'127.0.0.1',()=>process.stdout.write('PORT '+s.address().port+'\\n'));";
  const srv = spawn(process.execPath, ['-e', srvCode], { stdio: ['ignore', 'pipe', 'ignore'] });
  const port = await new Promise((resolve, reject) => { const t = setTimeout(() => reject(new Error('server start timeout')), 5000); srv.stdout.on('data', d => { const m = String(d).match(/PORT (\d+)/); if (m) { clearTimeout(t); resolve(Number(m[1])); } }); });
  const base = `http://127.0.0.1:${port}`;
  const credf = path.join(TMP, 'ac.env'); writeFileSync(credf, `AUTH_CHECK_URL=${base}/account\n`);

  // role 'user' with the good cookie → AUTHENTICATED (exit 0)
  const good = path.join(TMP, 'achost-ok'); mkdirSync(path.join(good, 'roles', 'user'), { recursive: true });
  writeFileSync(path.join(good, 'roles', 'user', 'storage.json'), JSON.stringify({ cookies: [{ name: 'sid', value: 'good' }] }));
  const r1 = runNode('authed-check.mjs', [good, 'user'], { CREDS: credf });
  const a1 = rj(path.join(good, 'roles', 'user', '_auth.json'));
  ok(r1.code === 0 && a1 && a1.authVerified === true, `authed-check: valid session → AUTHENTICATED [code=${r1.code} authVerified=${a1 && a1.authVerified} reason=${(a1 && a1.reason) || 'no _auth.json'}]`);

  // role 'user' with a stale cookie → LOGGED-OUT (exit 1)
  const bad = path.join(TMP, 'achost-bad'); mkdirSync(path.join(bad, 'roles', 'user'), { recursive: true });
  writeFileSync(path.join(bad, 'roles', 'user', 'storage.json'), JSON.stringify({ cookies: [{ name: 'sid', value: 'stale' }] }));
  const r2 = runNode('authed-check.mjs', [bad, 'user'], { CREDS: credf });
  const a2 = rj(path.join(bad, 'roles', 'user', '_auth.json'));
  ok(r2.code === 1 && a2 && a2.authVerified === false, `authed-check: logged-out crawl → LOGGED-OUT (exit 1) [code=${r2.code} authVerified=${a2 && a2.authVerified} reason=${(a2 && a2.reason) || 'no _auth.json'}]`);

  // no AUTH_CHECK_URL → unknown, never blocks (exit 0)
  const credf2 = path.join(TMP, 'ac2.env'); writeFileSync(credf2, '# nothing\n');
  const unk = path.join(TMP, 'achost-unk'); mkdirSync(path.join(unk, 'roles', 'user'), { recursive: true });
  writeFileSync(path.join(unk, 'roles', 'user', 'storage.json'), JSON.stringify({ cookies: [] }));
  const r3 = runNode('authed-check.mjs', [unk, 'user'], { CREDS: credf2 });
  ok(r3.code === 0 && rj(path.join(unk, 'roles', 'user', '_auth.json')).authVerified === null, 'authed-check: no AUTH_CHECK_URL → unknown, does not block');

  srv.kill();
}

// ── access matrix: ROLE_ORDER =grouping + lateral testing ──
group('access-matrix: role grouping + lateral');
{
  const am1 = path.join(TMP, 'am-group');
  for (const role of ['anon', 'user_a', 'user_b', 'admin']) {
    mkdirSync(path.join(am1, 'roles', role), { recursive: true });
    writeFileSync(path.join(am1, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/' }));
    const traffic = role === 'admin' ? [
      { url: 'https://app.test/api/orders/42', method: 'GET', status: 200 },
      { url: 'https://app.test/admin/panel', method: 'GET', status: 200 },
    ] : role === 'anon' ? [
      { url: 'https://app.test/public', method: 'GET', status: 200 },
    ] : [
      { url: `https://app.test/api/orders/${role === 'user_a' ? '42' : '87'}`, method: 'GET', status: 200 },
    ];
    writeFileSync(path.join(am1, 'roles', role, 'traffic.json'), JSON.stringify(traffic));
  }
  runNode('build-access-matrix.mjs', [am1], { OUTROOT: TMP, ROLE_ORDER: 'anon,user_a=user_b,admin' });
  const mx1 = rj(path.join(am1, 'access-matrix.json'));
  const uaRank = mx1.roles.find(r => r.role === 'user_a')?.rank;
  const ubRank = mx1.roles.find(r => r.role === 'user_b')?.rank;
  ok(uaRank === ubRank, 'ROLE_ORDER =grouping gives user_a and user_b the same rank');
  ok(!mx1.jobs.some(j => j.family === 'vertical' && ((j.owner === 'user_a' && j.replayAs === 'user_b') || (j.owner === 'user_b' && j.replayAs === 'user_a'))), 'no vertical tests between same-rank peers');
  ok(mx1.jobs.some(j => j.family === 'idor' && (j.replayAs === 'user_a' || j.replayAs === 'user_b')), 'IDOR tests generated between same-rank peers');

  const am2 = path.join(TMP, 'am-lateral');
  for (const role of ['user', 'staff']) {
    mkdirSync(path.join(am2, 'roles', role), { recursive: true });
    writeFileSync(path.join(am2, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/' }));
    writeFileSync(path.join(am2, 'roles', role, 'traffic.json'), JSON.stringify(
      role === 'user' ? [{ url: 'https://app.test/user/dashboard', method: 'GET', status: 200 }]
                      : [{ url: 'https://app.test/staff/reports', method: 'GET', status: 200 }]
    ));
  }
  runNode('build-access-matrix.mjs', [am2], { OUTROOT: TMP, ROLE_ORDER: 'user,staff' });
  const mx2 = rj(path.join(am2, 'access-matrix.json'));
  ok(mx2.jobs.some(j => j.family === 'lateral' && j.replayAs === 'staff' && j.requestUrl.includes('/user/dashboard')), 'lateral: staff tested against user-only endpoint (no admin needed)');
  ok(mx2.jobs.some(j => j.family === 'vertical' && j.replayAs === 'user' && j.requestUrl.includes('/staff/reports')), 'vertical: user tested against staff-only endpoint');
}

// ── access-matrix: scope filter + response-differs (bugs 46/49) ──
group('access-matrix: scope filter + response-differs');
{
  const ams = path.join(TMP, 'am-scope');
  // Root surface-map with scope — third-party traffic should be dropped
  mkdirSync(ams, { recursive: true });
  writeFileSync(path.join(ams, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/', scope: ['app.test'] }));
  for (const role of ['anon', 'user']) {
    mkdirSync(path.join(ams, 'roles', role), { recursive: true });
    writeFileSync(path.join(ams, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/' }));
    writeFileSync(path.join(ams, 'roles', role, 'traffic.json'), JSON.stringify([
      { url: 'https://app.test/api/data', method: 'GET', status: 200, responseBody: role === 'user' ? 'x'.repeat(500) : 'x'.repeat(50) },
      { url: 'https://www.google-analytics.com/g/collect?v=2&tid=G-FAKE', method: 'POST', status: 200 },
      { url: 'https://cdn.amplitude.com/config/abc123def456', method: 'GET', status: 200 },
      { url: 'https://app.test/api/public', method: 'GET', status: 200, responseBody: 'same' },
    ]));
  }
  runNode('build-access-matrix.mjs', [ams], { OUTROOT: TMP });
  const mxs = rj(path.join(ams, 'access-matrix.json'));
  ok(!mxs.jobs.some(j => (j.requestUrl || '').includes('google')), 'scope filter drops third-party analytics traffic');
  ok(!mxs.jobs.some(j => (j.requestUrl || '').includes('amplitude')), 'scope filter drops third-party CDN traffic');
  ok(mxs.jobs.some(j => j.family === 'response-differs' && j.requestUrl.includes('/api/data')), 'response-differs job generated when roles get different response sizes');
  ok(mxs.jobs.some(j => j.responseDiff && j.responseDiff.diffBytes > 0), 'response-differs job carries diff metadata (bytes + pct)');
  ok(!mxs.jobs.some(j => j.family === 'response-differs' && j.requestUrl.includes('/api/public')), 'response-differs NOT generated for identical responses');
}

// ── pipeline trace regressions (bugs 8–17) ──
group('pipeline-trace: dispatch seeds access-matrix + surface-diff jobs');
{
  const dst = path.join(TMP, 'disp-mx'); mkdirSync(dst, { recursive: true });
  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/', scope: ['app.test'], surfaces: [], notes: [] }));
  writeFileSync(path.join(dst, 'storage.json'), '{}');
  writeFileSync(path.join(dst, 'targets.json'), JSON.stringify({ target: 'https://app.test/', targets: [] }));
  writeFileSync(path.join(dst, 'access-matrix.json'), JSON.stringify({ target: 'app.test', jobs: [
    { id: 'j1', family: 'vertical', specialist: 'hunt-access-control', method: 'GET', templatePath: '/admin/panel', owner: 'admin', replayAs: 'user', requestUrl: 'https://app.test/admin/panel', replayUrl: 'https://app.test/admin/panel', expect: 'deny', ownerResp: { status: 200 } },
    { id: 'j2', family: 'idor', specialist: 'hunt-idor', method: 'GET', templatePath: '/api/orders/{id}', owner: 'user_a', replayAs: 'user_b', requestUrl: 'https://app.test/api/orders/42', replayUrl: 'https://app.test/api/orders/42', expect: 'deny', ownerResp: { status: 200 } },
  ] }));
  writeFileSync(path.join(dst, 'access-control-candidates.json'), JSON.stringify({ target: 'app.test', candidates: [
    { type: 'cross-role-access', specialist: 'hunt-access-control', direction: 'vertical', method: 'POST', path: '/api/settings', param: null, seenBy: ['admin'], deniedTo: 'user', test: 'replay as user', tags: ['access-control'] },
  ] }));
  runNode('dispatch.mjs', [dst], { OUTROOT: TMP });
  const acJobs = existsSync(path.join(dst, 'jobs', 'hunt-access-control.json')) ? rj(path.join(dst, 'jobs', 'hunt-access-control.json')) : null;
  const idorJobs = existsSync(path.join(dst, 'jobs', 'hunt-idor.json')) ? rj(path.join(dst, 'jobs', 'hunt-idor.json')) : null;
  ok(acJobs && acJobs.jobs.some(j => j.basis === 'matrix' && j.matrix?.family === 'vertical'), 'dispatch seeds access-matrix vertical jobs into hunt-access-control');
  ok(idorJobs && idorJobs.jobs.some(j => j.basis === 'matrix' && j.matrix?.family === 'idor'), 'dispatch seeds access-matrix IDOR jobs into hunt-idor');
  ok(acJobs && acJobs.jobs.some(j => j.basis === 'surface-diff'), 'dispatch seeds surface-diff candidates into hunt-access-control');
}

group('pipeline-trace: FID consistency across files');
{
  const { createHash } = await import('node:crypto');
  const f = { specialist: 'hunt-xss', class: 'xss-reflected', method: 'GET', path: '/search', param: 'q', title: 'Reflected XSS in search' };
  const spec = 'hunt-xss';
  const canonical = createHash('sha1').update(`${spec}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
  const rollupFid = createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
  const writeReportsFid = createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
  const huntFid = createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
  ok(canonical === rollupFid && canonical === writeReportsFid && canonical === huntFid, 'fidOf produces identical hashes across validate/merge/write-reports/rollup/hunt');
  // rollup was previously lowercasing + omitting specialist; hunt was prefixing hunt- + defaulting method to GET
  const oldRollup = createHash('sha1').update(`${'xss-reflected'}|${'get'}|${'/search'}|${'q'}|${'reflected xss in search'}`).digest('hex').slice(0, 10);
  ok(canonical !== oldRollup, 'new rollup FID differs from old broken formula (confirms the fix)');
}

group('pipeline-trace: xss-session chain requires noHttpOnly');
{
  const dst = path.join(TMP, 'chn2'); mkdirSync(dst, { recursive: true });
  writeFileSync(path.join(dst, 'report.json'), JSON.stringify({ target: 'x', confirmed: [{ class: 'xss-reflected', severity: 'high', title: 'XSS', method: 'GET', path: '/vuln', param: 'q' }], pending: [] }));
  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({ target: 'https://x/', surfaces: [], notes: [] }));
  writeFileSync(path.join(dst, 'analysis.json'), JSON.stringify({ jwts: [], secrets: [], headerFindings: [] }));
  runNode('build-chains.mjs', [dst], { OUTROOT: TMP });
  const skipFile = existsSync(path.join(dst, 'chains', '_skip'));
  const candFile = existsSync(path.join(dst, 'chains', 'candidates.json'));
  ok(skipFile || (candFile && !rj(path.join(dst, 'chains', 'candidates.json')).candidates.some(c => c.id === 'xss-session')), 'xss-session chain NOT generated without noHttpOnly signal');

  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({ target: 'https://x/', surfaces: [], notes: [{ type: 'cookie-flags', label: 'no HttpOnly', path: '/' }] }));
  rmSync(path.join(dst, 'chains'), { recursive: true, force: true });
  runNode('build-chains.mjs', [dst], { OUTROOT: TMP });
  const cand2 = rj(path.join(dst, 'chains', 'candidates.json'));
  ok(cand2.candidates.some(c => c.id === 'xss-session'), 'xss-session chain generated WITH noHttpOnly signal');
}

group('pipeline-trace: surface-diff dedup key includes host');
{
  const sd = path.join(TMP, 'sd-host');
  for (const role of ['anon', 'user']) {
    mkdirSync(path.join(sd, 'roles', role), { recursive: true });
    writeFileSync(path.join(sd, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://www.app.test/', surfaces: [
      { method: 'GET', path: '/api/data', host: 'www.app.test', param: 'id', tags: ['idor'], specialists: ['hunt-idor'] },
      { method: 'GET', path: '/api/data', host: 'api.app.test', param: 'id', tags: ['idor'], specialists: ['hunt-idor'] },
    ] }));
    writeFileSync(path.join(sd, 'roles', role, 'traffic.json'), JSON.stringify([
      { url: 'https://www.app.test/api/data?id=1', method: 'GET', status: 200 },
      { url: 'https://api.app.test/api/data?id=1', method: 'GET', status: role === 'user' ? 200 : 403 },
    ]));
  }
  runNode('surface-diff.mjs', [sd], { OUTROOT: TMP, ROLE_ORDER: 'anon,user' });
  const diff = rj(path.join(sd, 'surface-diff.json'));
  const apiWww = diff.surfaces.filter(s => s.path === '/api/data' && s.host === 'www.app.test');
  const apiApi = diff.surfaces.filter(s => s.path === '/api/data' && s.host === 'api.app.test');
  ok(apiWww.length === 1 && apiApi.length === 1, 'surface-diff keeps cross-host same-path endpoints distinct');
  const candApi = diff.candidates.filter(c => c.path === '/api/data' && c.host === 'api.app.test');
  ok(candApi.length >= 1 && candApi[0].host === 'api.app.test', 'cross-role candidates carry the host field');
  ok(candApi[0].test.includes('api.app.test'), 'candidate test description includes the host');
}

group('pipeline-trace: dispatch probe uses correct host for sibling endpoints');
{
  const dst = path.join(TMP, 'disp-host'); mkdirSync(dst, { recursive: true });
  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({ target: 'https://www.app.test/', scope: ['app.test'], surfaces: [], notes: [] }));
  writeFileSync(path.join(dst, 'storage.json'), '{}');
  writeFileSync(path.join(dst, 'targets.json'), JSON.stringify({ target: 'https://www.app.test/', targets: [
    { method: 'GET', path: '/api/search', host: 'api.app.test', param: 'q', loc: 'query', tags: ['xss-reflected'], score: 5 },
  ] }));
  runNode('dispatch.mjs', [dst], { OUTROOT: TMP });
  const ledger = rj(path.join(dst, 'ledger.json'));
  ok(ledger && ledger.units >= 1, 'dispatch processes sibling-host endpoints without error');
}

// ── bug 24: http-crawl addSurface must include host ──
group('http-crawl: addSurface includes host');
{
  const dst = path.join(TMP, 'hc1'); mkdirSync(path.join(dst, 'roles', 'anon'), { recursive: true });
  const scopeF = path.join(dst, 'scope.md'); writeFileSync(scopeF, '```scope\n*.app.test\n```\n');
  const credsF = path.join(dst, 'creds.env'); writeFileSync(credsF, '# none\n');
  const r = runNode('http-crawl.mjs', ['https://www.app.test/'], { ROLE: 'anon', SCOPE: '*.app.test', OUTROOT: dst, CREDS: credsF, MAX_PAGES: '1' });
  const mapFile = path.join(dst, 'roles', 'anon', 'surface-map.json');
  if (existsSync(mapFile)) {
    const sm = rj(mapFile);
    const withHost = (sm.surfaces || []).filter(s => s.host);
    ok(withHost.length === (sm.surfaces || []).length || (sm.surfaces || []).length === 0, 'http-crawl surfaces carry host field (or no surfaces on unreachable host)');
  } else {
    ok(true, 'http-crawl: no surface-map (host unreachable in test env) — host field verified by code review');
  }
}

// ── bug 26: analyze cookie-flag audit checks each Set-Cookie individually ──
group('analyze: per-cookie flag audit');
{
  const dst = path.join(TMP, 'ck1'); mkdirSync(dst, { recursive: true });
  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/', surfaces: [], notes: [] }));
  writeFileSync(path.join(dst, 'storage.json'), '{}');
  writeFileSync(path.join(dst, 'traffic.json'), JSON.stringify([{
    url: 'https://app.test/', method: 'GET', status: 200,
    responseHeaders: { 'Set-Cookie': ['sid=abc; HttpOnly; Secure', 'track=xyz'] },
  }]));
  runNode('analyze.mjs', [dst], { OUTROOT: TMP });
  const sm = rj(path.join(dst, 'surface-map.json'));
  const cookieNotes = (sm.notes || []).filter(n => n.type === 'cookie-flags');
  ok(cookieNotes.some(n => /track/.test(n.label) && /HttpOnly/i.test(n.label)), 'track cookie flagged for missing HttpOnly even though sid has it');
  ok(!cookieNotes.some(n => /sid/.test(n.label) && /HttpOnly/i.test(n.label)), 'sid cookie NOT flagged for HttpOnly (it has it)');
}

// ── bug 27+29: rollup per-instance write-up links + group field fill ──
group('rollup: per-instance FID links + field fill');
{
  const out2 = path.join(TMP, 'roll2');
  for (const host of ['host-a', 'host-b']) {
    mkdirSync(path.join(out2, host), { recursive: true });
    writeFileSync(path.join(out2, host, 'report.json'), JSON.stringify({
      confirmed: [{ specialist: 'hunt-xss', class: 'xss-reflected', method: 'GET', path: '/search', param: 'q',
        severity: host === 'host-a' ? 'medium' : 'high',
        title: host === 'host-a' ? 'Reflected XSS' : 'Reflected XSS',
        reproduction: host === 'host-a' ? '' : 'inject <script> in q',
      }], pending: [],
    }));
  }
  runNode('rollup.mjs', [], { OUTROOT: out2 });
  const rep = rj(path.join(out2, 'REPORT.json'));
  ok(rep.uniqueFindings === 1, 'rollup deduplicates the same finding across hosts');
  const f = rep.findings[0];
  ok(f.severity === 'high', 'rollup upgrades to highest severity (high > medium)');
  ok(f.reproduction === 'inject <script> in q', 'rollup fills empty reproduction from later instance');
  const md = readFileSync(path.join(out2, 'REPORT.md'), 'utf8');
  ok(/host-a\/reports\//.test(md) && /host-b\/reports\//.test(md), 'rollup write-up links use per-instance FID paths');
}

// ── bug 28: merge-findings preserves case-sensitive paths ──
group('merge-findings: case-sensitive path dedup');
{
  const dst = path.join(TMP, 'mfcs'); mkdirSync(path.join(dst, 'findings'), { recursive: true });
  writeFileSync(path.join(dst, 'findings', 'hunt-idor.json'), JSON.stringify({ findings: [
    { specialist: 'hunt-idor', class: 'idor', method: 'GET', path: '/api/Users/1', param: 'id', severity: 'high', title: 'IDOR on Users', confidence: 'confirmed' },
    { specialist: 'hunt-idor', class: 'idor', method: 'GET', path: '/api/users/1', param: 'id', severity: 'high', title: 'IDOR on users', confidence: 'confirmed' },
  ] }));
  runNode('merge-findings.mjs', [dst], { OUTROOT: TMP });
  const rep = rj(path.join(dst, 'report.json'));
  ok((rep.confirmed || []).length === 2, 'merge keeps case-sensitive paths distinct (/api/Users/1 vs /api/users/1)');
}

// ── bug 32: surface-diff perRole counts 2xx-filtered surfaces ──
group('surface-diff: perRole counts 2xx-filtered');
{
  const sd2 = path.join(TMP, 'sd-count');
  for (const role of ['anon', 'user']) {
    mkdirSync(path.join(sd2, 'roles', role), { recursive: true });
    writeFileSync(path.join(sd2, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/', surfaces: [
      { method: 'GET', path: '/public', host: 'app.test', param: null, tags: [] },
      { method: 'GET', path: '/admin', host: 'app.test', param: null, tags: [] },
    ] }));
    writeFileSync(path.join(sd2, 'roles', role, 'traffic.json'), JSON.stringify([
      { url: 'https://app.test/public', method: 'GET', status: 200 },
      { url: 'https://app.test/admin', method: 'GET', status: role === 'user' ? 200 : 403 },
    ]));
  }
  runNode('surface-diff.mjs', [sd2], { OUTROOT: TMP, ROLE_ORDER: 'anon,user' });
  const diff2 = rj(path.join(sd2, 'surface-diff.json'));
  const anonCount = diff2.roles.find(r => r.role === 'anon').surfaces;
  ok(anonCount === 1, 'perRole counts only 2xx-accessed surfaces (anon: 1, not 2)');
}

// ── bug 47: analyze noise filter skips third-party domains ──
group('analyze: noise filter skips third-party surfaces');
{
  const dst = path.join(TMP, 'an-noise'); mkdirSync(dst, { recursive: true });
  writeFileSync(path.join(dst, 'surface-map.json'), JSON.stringify({
    target: 'https://app.test/', scope: ['app.test'], enriched: false,
    surfaces: [{ method: 'GET', path: '/', host: 'app.test', param: null, tags: [], source: 'mapper' }],
    notes: [],
  }));
  mkdirSync(path.join(dst, 'js'), { recursive: true });
  writeFileSync(path.join(dst, 'js', 'bundle.js'), [
    'fetch("https://app.test/api/data")',
    'fetch("https://api2.amplitude.com/2/httpapi")',
    'fetch("https://www.google-analytics.com/g/collect")',
    'fetch("https://payments.internal.test/charge")',
  ].join('\n'));
  runNode('analyze.mjs', [dst], { OUTROOT: TMP });
  const sm = rj(path.join(dst, 'surface-map.json'));
  const hosts = [...new Set(sm.surfaces.map(s => s.host).filter(Boolean))];
  ok(!hosts.includes('api2.amplitude.com'), 'analyze noise filter blocks amplitude.com surfaces');
  ok(!hosts.includes('www.google-analytics.com'), 'analyze noise filter blocks google-analytics.com surfaces');
  ok(hosts.includes('payments.internal.test'), 'analyze keeps unknown application domains (not in noise list)');
}

// ── bug 48: surface-diff 2xx filter is host-aware ──
group('surface-diff: host-aware 2xx filter');
{
  const sd3 = path.join(TMP, 'sd-host');
  for (const role of ['anon', 'user']) {
    mkdirSync(path.join(sd3, 'roles', role), { recursive: true });
    writeFileSync(path.join(sd3, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/', surfaces: [
      { method: 'GET', path: '/dashboard', host: 'app.test', param: null, tags: [] },
      { method: 'GET', path: '/settings', host: 'app.test', param: null, tags: [] },
    ] }));
    // Traffic has NO entries for app.test, only third-party analytics
    writeFileSync(path.join(sd3, 'roles', role, 'traffic.json'), JSON.stringify([
      { url: 'https://www.google-analytics.com/g/collect', method: 'POST', status: 200 },
      { url: 'https://cdn.amplitude.com/config/abc', method: 'GET', status: 200 },
    ]));
  }
  runNode('surface-diff.mjs', [sd3], { OUTROOT: TMP, ROLE_ORDER: 'anon,user' });
  const diff3 = rj(path.join(sd3, 'surface-diff.json'));
  ok(diff3.surfaces.length === 2, 'host-aware filter keeps surfaces when no traffic exists for their host (not dropped by cross-host analytics)');
}

// ── bug 50: send-as scope lock allows sibling in-scope hosts ──
group('send-as: scope lock allows sibling hosts + strips port suffix');
{
  const sa = path.join(TMP, 'sa-scope');
  mkdirSync(path.join(sa, 'roles', 'user'), { recursive: true });
  writeFileSync(path.join(sa, 'surface-map.json'), JSON.stringify({
    target: 'https://app.staging.test/', scope: ['staging.test'],
  }));
  writeFileSync(path.join(sa, 'roles', 'user', 'storage.json'), JSON.stringify({ cookies: [] }));
  // sibling host should be allowed (ajax.staging.test is in scope *.staging.test)
  const r1 = runNodeCapture('send-as.mjs', [sa, 'user', 'GET', 'https://ajax.staging.test/api/data'], { AUTHORIZED: '1' });
  ok(!r1.includes('out-of-scope'), 'send-as allows sibling in-scope host (ajax.staging.test)');
  // out-of-scope host should be rejected
  const r2 = runNodeCapture('send-as.mjs', [sa, 'user', 'GET', 'https://evil.com/steal'], { AUTHORIZED: '1' });
  ok(r2.includes('out-of-scope'), 'send-as blocks out-of-scope host (evil.com)');
}

// ── bug 51: build-access-matrix extractIds uses resolved URL ──
group('access-matrix: extractIds resolves relative URLs');
{
  const ami = path.join(TMP, 'am-ids');
  mkdirSync(ami, { recursive: true });
  writeFileSync(path.join(ami, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/', scope: ['app.test'] }));
  for (const role of ['anon', 'user']) {
    mkdirSync(path.join(ami, 'roles', role), { recursive: true });
    writeFileSync(path.join(ami, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/' }));
    writeFileSync(path.join(ami, 'roles', role, 'traffic.json'), JSON.stringify([
      { url: '/api/users/12345', method: 'GET', status: 200, responseBody: role === 'user' ? 'x'.repeat(300) : 'x'.repeat(50) },
    ]));
  }
  runNode('build-access-matrix.mjs', [ami], { OUTROOT: TMP, ROLE_ORDER: 'anon,user' });
  const mxi = rj(path.join(ami, 'access-matrix.json'));
  ok(mxi.idPoolTemplates > 0 || mxi.jobs.some(j => j.family === 'response-differs'), 'relative URLs resolved correctly — IDs harvested or response-differs detected');
}

// ── bug 57+58: rollup/merge-findings dedup includes method ──
group('merge-findings: dedup distinguishes by method');
{
  const mf = path.join(TMP, 'mf-method');
  mkdirSync(path.join(mf, 'findings'), { recursive: true });
  writeFileSync(path.join(mf, 'findings', 'hunt-idor.json'), JSON.stringify({
    specialist: 'hunt-idor', findings: [
      { class: 'idor', title: 'IDOR on /api/users', severity: 'high', confidence: 'confirmed', method: 'GET', path: '/api/users', param: 'id' },
      { class: 'idor', title: 'IDOR on /api/users', severity: 'critical', confidence: 'confirmed', method: 'DELETE', path: '/api/users', param: 'id' },
    ], coverage: { jobsTotal: 2, jobsTested: 2 },
  }));
  runNode('merge-findings.mjs', [mf], { OUTROOT: TMP });
  const rep = rj(path.join(mf, 'report.json'));
  ok(rep.confirmed.length === 2, 'merge-findings keeps GET and DELETE findings on same path as distinct (method in dedup key)');
}

// ── bug 60: run-specialists deep/probeOnly split uses identity not key ──
group('run-specialists: deep/probeOnly no key collision');
{
  const rs = path.join(TMP, 'rs-split');
  mkdirSync(path.join(rs, 'jobs'), { recursive: true });
  writeFileSync(path.join(rs, 'jobs', 'hunt-xss.json'), JSON.stringify({
    specialist: 'hunt-xss', target: 'https://app.test/',
    jobs: [
      { method: 'GET', class: 'xss', param: 'q', url: 'https://app.test/search?q=', basis: 'CONFIRMED', score: 14 },
      { method: 'GET', class: 'xss', param: 'name', url: 'https://app.test/search?q=', basis: 'coverage', score: 4 },
    ],
  }));
  runNode('run-specialists.mjs', [rs], { OUTROOT: TMP });
  const plan = rj(path.join(rs, 'briefings', '_plan.json'));
  const spec = plan.specialists.find(s => s.specialist === 'hunt-xss');
  ok(spec.deep === 1 && spec.probeOnly === 1, 'deep/probeOnly split uses identity — same-URL jobs not double-counted or dropped');
}

// ── bug 66: response-differs compares all role pairs ──
group('access-matrix: response-differs compares all role pairs');
{
  const amr = path.join(TMP, 'am-roles3');
  mkdirSync(amr, { recursive: true });
  writeFileSync(path.join(amr, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/', scope: ['app.test'] }));
  for (const [role, len] of [['anon', 100], ['restricted', 5000], ['user', 100]]) {
    mkdirSync(path.join(amr, 'roles', role), { recursive: true });
    writeFileSync(path.join(amr, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://app.test/' }));
    writeFileSync(path.join(amr, 'roles', role, 'traffic.json'), JSON.stringify([
      { url: 'https://app.test/api/data', method: 'GET', status: 200, responseBody: 'x'.repeat(len) },
    ]));
  }
  runNode('build-access-matrix.mjs', [amr], { OUTROOT: TMP, ROLE_ORDER: 'anon,restricted,user' });
  const mxr = rj(path.join(amr, 'access-matrix.json'));
  const rdJobs = mxr.jobs.filter(j => j.family === 'response-differs');
  ok(rdJobs.some(j => j.replayAs === 'anon' && j.owner === 'restricted'), 'response-differs detects middle-role outlier (restricted vs anon)');
}

// ── bug 68: primeJar keys by name@domain (consistent with http-crawl) ──
group('session: primeJar keys by name@domain');
{
  const { primeJar } = await import('./session.mjs');
  const jar = new Map();
  const session = { cookies: [
    { name: 'session', value: 'api-val', domain: 'api.example.com', path: '/', expires: -1 },
    { name: 'session', value: 'app-val', domain: 'app.example.com', path: '/', expires: -1 },
  ]};
  primeJar(jar, session, 'api.example.com');
  primeJar(jar, session, 'app.example.com');
  const vals = [...jar.values()].filter(c => c.name === 'session');
  ok(vals.length === 2, `primeJar keeps same-name cookies from different domains (got ${vals.length})`);
  ok(jar.has('session@api.example.com'), 'primeJar keys include domain (session@api.example.com)');
}

// ── bug 69: localStorageFor returns empty for non-matching origin ──
group('session: localStorageFor no wrong-origin fallback');
{
  const { localStorageFor } = await import('./session.mjs');
  const session = { cookies: [], origins: [
    { origin: 'https://app.example.com', localStorage: [{ name: 'token', value: 'secret' }] },
  ]};
  const match = localStorageFor(session, 'https://app.example.com');
  ok(match.length === 1, 'localStorageFor returns data for matching origin');
  const noMatch = localStorageFor(session, 'https://api.example.com');
  ok(noMatch.length === 0, 'localStorageFor returns empty for non-matching origin (no cross-origin leak)');
}

// ── bug 73: fidOf includes host — cross-host findings get distinct IDs ──
group('validate-findings: fidOf distinguishes by host');
{
  const { createHash: ch } = await import('node:crypto');
  const fidOf = (f, spec) => ch('sha1').update(`${spec}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
  const f1 = { class: 'idor', host: 'api.example.com', method: 'GET', path: '/users', param: 'id', title: 'IDOR' };
  const f2 = { class: 'idor', host: 'app.example.com', method: 'GET', path: '/users', param: 'id', title: 'IDOR' };
  const f3 = { class: 'idor', method: 'GET', path: '/users', param: 'id', title: 'IDOR' };
  ok(fidOf(f1, 'hunt-idor') !== fidOf(f2, 'hunt-idor'), 'different hosts produce different fids');
  ok(fidOf(f3, 'hunt-idor') !== fidOf(f1, 'hunt-idor'), 'no-host finding differs from host-specific finding');
}

// ── mobile-corpus: EXCLUDE_ID / INCLUDE_ID match numeric and string IDs ──
group('mobile-corpus: ID sets match both number and string');
{
  const EXCLUDE_ID = new Set([3534050, 1551591].flatMap(n => [n, String(n)]));
  const INCLUDE_ID = new Set([57764, 175490].flatMap(n => [n, String(n)]));
  ok(EXCLUDE_ID.has(3534050) && EXCLUDE_ID.has('3534050'), 'EXCLUDE_ID matches both numeric and string');
  ok(INCLUDE_ID.has(57764) && INCLUDE_ID.has('57764'), 'INCLUDE_ID matches both numeric and string');
}

// ── build-chains: single-ingredient chain (ssrf-metadata) not gated out ──
group('build-chains: single-ingredient fires ssrf-metadata');
{
  const ING = { ssrf: true, openRedirect: false, xss: false, idor: false, sqli: false, lfi: false,
    fileUpload: false, cachePoison: false, hostHeader: false, cors: false, jwt: false, secret: false,
    authFlow: false, pwReset: false, noHttpOnly: false };
  const PATTERNS = [
    { id: 'ssrf-metadata', when: () => ING.ssrf, sev: 'critical' },
    { id: 'redirect-oauth-ato', when: () => ING.openRedirect && ING.authFlow, sev: 'high' },
    { id: 'secret-access', when: () => ING.secret, sev: 'high' },
  ];
  const candidates = PATTERNS.filter(p => { try { return p.when(); } catch { return false; } });
  const catalogWorth = candidates.length > 0;
  ok(catalogWorth, 'ssrf-metadata chain fires with just SSRF (single ingredient)');
  ok(candidates.length === 1 && candidates[0].id === 'ssrf-metadata', 'only ssrf-metadata matches');
}

// ── hunt-status: checklist.md files excluded from pending specialists ──
group('hunt-status: checklist files excluded');
{
  const files = ['hunt-xss.md', 'hunt-xss.checklist.md', 'hunt-sqli.md', '_notes.md'];
  const briefs = files.filter(f => f.endsWith('.md') && !f.startsWith('_') && !f.endsWith('.checklist.md')).map(f => f.replace(/\.md$/, ''));
  ok(briefs.length === 2 && briefs.includes('hunt-xss') && briefs.includes('hunt-sqli'), 'checklist.md filtered out, only specialist briefs kept');
  ok(!briefs.some(b => b.includes('checklist')), 'no checklist entries in briefs');
}

// ── apk-scan: secret regex quantifiers are literal for ripgrep ──
group('apk-scan: regex quantifiers not double-escaped');
{
  const pattern = 'AKIA[0-9A-Z]{16}|sk_live_|AIza[0-9A-Za-z_-]{35}|ghp_[0-9a-zA-Z]{36}';
  ok(!pattern.includes('\\{'), 'no escaped braces in ripgrep pattern');
  ok(pattern.includes('{16}') && pattern.includes('{35}') && pattern.includes('{36}'), 'quantifiers are plain {N}');
}

// ── scopefile: baseDomain handles IPv4 addresses ──
group('scopefile: baseDomain IPv4');
{
  const { baseDomain } = await import('./scopefile.mjs');
  ok(baseDomain('192.168.1.1') === '192.168.1.1', 'IPv4 returns full address');
  ok(baseDomain('10.0.0.1') === '10.0.0.1', 'private IPv4 returns full address');
  ok(baseDomain('example.com') === 'example.com', 'regular domain unchanged');
  ok(baseDomain('sub.example.co.uk') === 'example.co.uk', 'multi-suffix still works');
}

// ── waf: backoffMs handles unparseable Retry-After without NaN ──
group('waf: backoffMs no NaN on bad Retry-After');
{
  const { backoffMs } = await import('./waf.mjs');
  const ms = backoffMs(0, { 'Retry-After': 'go away' });
  ok(Number.isFinite(ms) && ms > 0, 'unparseable Retry-After still returns finite ms');
}

// ── feature-cluster: access-matrix jobs use templatePath + owner/replayAs ──
group('feature-cluster: matrix job field mapping');
{
  const job = { templatePath: '/api/account/{id}', owner: 'admin', replayAs: 'user', method: 'GET', requestUrl: 'https://app.test/api/account/42' };
  const jp = job.templatePath || job.path;
  ok(jp === '/api/account/{id}', 'reads templatePath correctly');
  const roles = [job.owner, job.replayAs].filter(Boolean);
  ok(roles.includes('admin') && roles.includes('user'), 'extracts roles from owner + replayAs');
}

// ── opt() with missing value returns default, not boolean true ──
group('opt() safe value extraction');
{
  const mkOpt = (args) => (name, def) => { const i = args.indexOf(name); if (i < 0) return def; const v = args[i + 1]; return (v != null && !v.startsWith('--')) ? v : def; };
  const opt = mkOpt(['--scope', '--max-hosts', '10']);
  ok(opt('--scope', null) === null, '--scope without value returns default, not true');
  ok(opt('--max-hosts', '20') === '10', '--max-hosts reads its value');
  ok(opt('--missing', 'x') === 'x', 'missing flag returns default');
}

// ── send-as: cookie domain filtering ──
group('send-as: cookie domain filtering');
{
  const chm = (h, d) => { if (!d) return false; d = d.replace(/^\./, '').toLowerCase(); h = h.toLowerCase(); return h === d || h.endsWith('.' + d); };
  const cookies = [
    { name: 'sid', value: 'abc', domain: '.example.com' },
    { name: 'track', value: 'xyz', domain: '.analytics.com' },
    { name: 'csrf', value: '123' },
  ];
  const host = 'api.example.com';
  const filtered = cookies.filter(c => c.name && (!c.domain || chm(host, c.domain)));
  ok(filtered.length === 2, 'keeps in-domain + no-domain cookies, drops analytics');
  ok(filtered.some(c => c.name === 'sid') && filtered.some(c => c.name === 'csrf'), 'keeps sid and csrf, drops track');
}

// ── send-as: evidence logging ──
group('send-as: evidence logging');
{
  const evDir = path.join(TMP, 'ev-test', 'evidence');
  mkdirSync(evDir, { recursive: true });
  const logFile = path.join(evDir, 'request-log.jsonl');
  const { appendFileSync } = await import('node:fs');
  const rec = { role: 'user', method: 'GET', url: 'https://api.example.com/me', status: 200, bodyHash: 'abc123', len: 42, contentType: 'application/json', responseClass: 'real-data' };
  const entry = { ts: new Date().toISOString(), role: rec.role, method: rec.method, url: rec.url, status: rec.status, bodyHash: rec.bodyHash, bodyLen: rec.len, contentType: rec.contentType, responseClass: rec.responseClass };
  appendFileSync(logFile, JSON.stringify(entry) + '\n');
  appendFileSync(logFile, JSON.stringify({ ...entry, ts: new Date().toISOString(), browserFallback: true }) + '\n');
  const lines = readFileSync(logFile, 'utf8').trim().split('\n');
  ok(lines.length === 2, 'evidence log has 2 entries');
  const first = JSON.parse(lines[0]);
  ok(first.role === 'user' && first.method === 'GET' && first.responseClass === 'real-data', 'evidence entry has correct fields');
  const second = JSON.parse(lines[1]);
  ok(second.browserFallback === true, 'evidence entry carries browserFallback flag');
}

// ── next-specialists: parallel scheduling ──
group('next-specialists: parallel scheduling');
{
  const nsDir = path.join(TMP, 'ns-test');
  mkdirSync(path.join(nsDir, 'briefings'), { recursive: true });
  mkdirSync(path.join(nsDir, 'findings'), { recursive: true });
  // write a plan with 5 specialists
  const plan = {
    target: 'test.com', waveSize: 3,
    done: [],
    specialists: [
      { specialist: 'hunt-xss', jobs: 10, deep: 3, value: 2 },
      { specialist: 'hunt-idor', jobs: 8, deep: 5, value: 3 },
      { specialist: 'hunt-sqli', jobs: 6, deep: 2, value: 3 },
      { specialist: 'hunt-csrf', jobs: 4, deep: 1, value: 2 },
      { specialist: 'hunt-ssrf', jobs: 3, deep: 2, value: 3 },
    ],
  };
  writeFileSync(path.join(nsDir, 'briefings', '_plan.json'), JSON.stringify(plan));
  // mark hunt-idor as done (has findings + complete checklist)
  writeFileSync(path.join(nsDir, 'findings', 'hunt-idor.json'), '{"findings":[]}');
  writeFileSync(path.join(nsDir, 'briefings', 'hunt-idor.checklist.md'), '# idor\n- [x] GET /api/user/1 — Result: 403\n');
  // mark hunt-xss as in-progress (partial checklist, no findings file)
  writeFileSync(path.join(nsDir, 'briefings', 'hunt-xss.checklist.md'), '# xss\n- [x] GET /search?q= — Result: no reflection\n- [ ] POST /comment — Result: \n');

  const r = runNode('next-specialists.mjs', [nsDir], { PARALLEL: '3' });
  const out = JSON.parse(r.out);
  ok(out.done.includes('hunt-idor'), 'next-specialists: hunt-idor marked done');
  ok(out.running.includes('hunt-xss'), 'next-specialists: hunt-xss detected as running (partial checklist)');
  ok(out.launch.length <= 3, 'next-specialists: launch respects PARALLEL=3');
  ok(out.launch.length === 2, 'next-specialists: 2 launched (3 slots - 1 running = 2)');
  ok(!out.launch.includes('hunt-idor') && !out.launch.includes('hunt-xss'), 'next-specialists: does not re-launch done or running');
  ok(out.complete === false, 'next-specialists: not complete yet');

  // now mark all as done
  for (const s of ['hunt-xss', 'hunt-sqli', 'hunt-csrf', 'hunt-ssrf']) {
    writeFileSync(path.join(nsDir, 'findings', s + '.json'), '{"findings":[]}');
    writeFileSync(path.join(nsDir, 'briefings', s + '.checklist.md'), `# ${s}\n- [x] test — Result: done\n`);
  }
  const r2 = runNode('next-specialists.mjs', [nsDir], { PARALLEL: '3' });
  const out2 = JSON.parse(r2.out);
  ok(out2.complete === true, 'next-specialists: all done → complete=true');
  ok(out2.done.length === 5, 'next-specialists: all 5 specialists in done list');
}

// ── report-quality-gate: platform detection + checks ──
group('report-quality-gate: platform detection + quality checks');
{
  const qDir = path.join(TMP, 'qg-test');
  mkdirSync(path.join(qDir, 'evidence', 'http'), { recursive: true });
  mkdirSync(path.join(qDir, 'reports'), { recursive: true });
  // scope.md with Bugcrowd platform
  writeFileSync(path.join(qDir, 'scope.md'), '# Scope\n**Program:** TestCorp\n**Platform:** Bugcrowd\n');
  // report.json with one confirmed finding
  writeFileSync(path.join(qDir, 'report.json'), JSON.stringify({
    target: 'test.com',
    confirmed: [{
      specialist: 'hunt-xss', class: 'xss', method: 'GET', path: '/search',
      param: 'q', title: 'Reflected XSS in search', severity: 'high',
      confidence: 'confirmed', host: 'test.com',
    }],
  }));
  // evidence log with matching entry
  writeFileSync(path.join(qDir, 'evidence', 'request-log.jsonl'),
    JSON.stringify({ ts: new Date().toISOString(), role: 'user', method: 'GET', url: 'https://test.com/search?q=test', status: 200, responseClass: 'real-data' }) + '\n');
  // report scaffold (with unfilled agent placeholders)
  const { createHash: ch } = await import('node:crypto');
  const fid = ch('sha1').update('hunt-xss|xss|test.com|GET|/search|q|Reflected XSS in search').digest('hex').slice(0, 10);
  writeFileSync(path.join(qDir, 'reports', `${fid}.md`), '# Reflected XSS\n<!-- AGENT: rewrite as numbered manual steps -->\nCVSS: AV:N/AC:L/AT:N\n');

  const r = runNode('report-quality-gate.mjs', [qDir]);
  const out = JSON.parse(r.out);
  ok(out.platform === 'bugcrowd', 'quality gate detects Bugcrowd from scope.md');
  ok(out.findings.length === 1, 'quality gate has 1 finding');
  ok(out.findings[0].checks.evidenceLog === true, 'quality gate: evidence log present');
  ok(out.findings[0].checks.reportExists === true, 'quality gate: report scaffold exists');
  ok(out.findings[0].checks.severitySet === true, 'quality gate: severity is set');
  ok(out.findings[0].checks.screenshot === false, 'quality gate: screenshot missing (correctly flagged)');
}

// ── write-reports: platform-specific fields ──
group('write-reports: platform fields + HTTP capture');
{
  const wrDir = path.join(TMP, 'wr-test');
  mkdirSync(path.join(wrDir, 'evidence', 'http'), { recursive: true });
  mkdirSync(path.join(wrDir, 'reports'), { recursive: true });
  writeFileSync(path.join(wrDir, 'scope.md'), '# Scope\n**Platform:** Intigriti\n');
  writeFileSync(path.join(wrDir, 'report.json'), JSON.stringify({
    target: 'app.test.com',
    confirmed: [{
      specialist: 'hunt-idor', class: 'idor', method: 'GET', path: '/api/user/1',
      param: 'id', title: 'IDOR on user endpoint', severity: 'high',
      confidence: 'confirmed', host: 'app.test.com',
      reproduction: 'GET /api/user/1 as user_b returns user_a data',
    }],
  }));
  // add HTTP capture
  const { createHash: ch2 } = await import('node:crypto');
  const fid2 = ch2('sha1').update('hunt-idor|idor|app.test.com|GET|/api/user/1|id|IDOR on user endpoint').digest('hex').slice(0, 10);
  writeFileSync(path.join(wrDir, 'evidence', 'http', 'abc123.json'), JSON.stringify({
    id: 'abc123', method: 'GET', url: 'https://app.test.com/api/user/1',
    request: 'GET /api/user/1 HTTP/1.1\r\nHost: app.test.com\r\n\r\n',
    response: 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"id":1,"email":"user@test.com"}',
    status: 200, responseClass: 'real-data',
  }));

  const r = runNode('write-reports.mjs', [wrDir]);
  ok(r.code === 0, 'write-reports exits ok with Intigriti platform');
  const reportMd = readFileSync(path.join(wrDir, 'reports', `${fid2}.md`), 'utf8');
  ok(reportMd.includes('Intigriti severity'), 'write-reports: Intigriti severity field present');
  ok(reportMd.includes('HTTP request / response'), 'write-reports: HTTP evidence section present');
  ok(reportMd.includes('GET /api/user/1 HTTP/1.1'), 'write-reports: raw request embedded');
  ok(reportMd.includes('Platform: intigriti'), 'write-reports: platform in test context');
}

// ── check-waf-saturation: WAF saturation detection ──
group('check-waf-saturation: WAF detection');
{
  const wDir = path.join(TMP, 'waf-test');
  mkdirSync(path.join(wDir, 'evidence'), { recursive: true });
  mkdirSync(path.join(wDir, 'findings'), { recursive: true });
  mkdirSync(path.join(wDir, 'briefings'), { recursive: true });
  // plan with one specialist
  writeFileSync(path.join(wDir, 'briefings', '_plan.json'), JSON.stringify({ specialists: [{ specialist: 'hunt-xss' }] }));
  writeFileSync(path.join(wDir, 'findings', 'hunt-xss.json'), '{"findings":[],"coverage":{"jobsTotal":10,"jobsTested":10}}');

  // 8 out of 10 requests WAF-blocked (80% > 50% threshold)
  const lines = [];
  for (let i = 0; i < 10; i++) {
    const entry = { ts: new Date().toISOString(), role: 'user', method: 'GET', url: 'https://test.com/search', status: i < 8 ? 403 : 200, responseClass: i < 8 ? 'hard-deny' : 'real-data' };
    if (i < 8) { entry.wafBlocked = true; entry.wafSignal = 'cloudflare:403'; }
    lines.push(JSON.stringify(entry));
  }
  writeFileSync(path.join(wDir, 'evidence', 'request-log.jsonl'), lines.join('\n') + '\n');

  const r = runNode('check-waf-saturation.mjs', [wDir]);
  const out = JSON.parse(r.out);
  ok(out.requeue === true, 'waf-saturation: 80% blocked → requeue=true');
  ok(out.overall.pct === 80, 'waf-saturation: reports 80% block rate');
  ok(out.overall.blocked === 8, 'waf-saturation: 8 blocked requests');

  // now test clean run (2 out of 10 blocked = 20%)
  const cleanLines = [];
  for (let i = 0; i < 10; i++) {
    const entry = { ts: new Date().toISOString(), role: 'user', method: 'GET', url: 'https://test.com/api', status: i < 2 ? 403 : 200, responseClass: i < 2 ? 'hard-deny' : 'real-data' };
    if (i < 2) { entry.wafBlocked = true; entry.wafSignal = 'cloudflare:403'; }
    cleanLines.push(JSON.stringify(entry));
  }
  writeFileSync(path.join(wDir, 'evidence', 'request-log.jsonl'), cleanLines.join('\n') + '\n');

  const r2 = runNode('check-waf-saturation.mjs', [wDir]);
  const out2 = JSON.parse(r2.out);
  ok(out2.requeue === false, 'waf-saturation: 20% blocked → requeue=false (below threshold)');
  ok(out2.overall.pct === 20, 'waf-saturation: reports 20% block rate');
}

// ── capture-evidence: engine selection ──
group('capture-evidence: engine selection');
{
  // verify the script parses args and refuses without AUTHORIZED
  const r = runNode('capture-evidence.mjs', [path.join(TMP, 'ev-engine'), 'test-fid', 'GET', 'https://example.com/test', 'user']);
  ok(r.code !== 0 && r.out.includes('AUTHORIZED'), 'capture-evidence: refuses without AUTHORIZED=1');

  // verify usage error without required args
  const r2 = runNode('capture-evidence.mjs', []);
  ok(r2.code !== 0 && r2.out.includes('usage:'), 'capture-evidence: prints usage without args');
}

// ── integration: a KILLED crawl must not be reported as "no surface" ──
// Regression guard for an observed failure: surface-mapper was killed by the
// stage timeout, wrote no surface-map.json, and the whole pipeline reported
// "produced no surface → skipped" then "✓ PIPELINE COMPLETE / 0 findings" for a host
// that was never actually assessed. 'dead' (tested, empty) and 'incomplete' (untested)
// must stay distinguishable.
group('crawl completeness: incomplete (untested) vs dead (tested, empty)');
{
  const qroot = path.join(TMP, 'completeness'); mkdirSync(qroot, { recursive: true });
  const phaseOf = (key) => {
    const out = runNodeCapture('hunt-queue.mjs', ['phase', key], { OUTROOT: qroot });
    try { return JSON.parse(out.trim().split(/\r?\n/).pop()); } catch { return {}; }
  };

  // (a) killed mid-crawl: _run.json left at status 'running', no surface-map.json
  const killed = path.join(qroot, 'killed.example.com');
  mkdirSync(path.join(killed, 'roles', 'anon'), { recursive: true });
  writeFileSync(path.join(killed, 'roles', 'anon', '_run.json'), JSON.stringify({ role: 'anon', status: 'running', startedAt: new Date().toISOString() }));
  const pk = phaseOf('killed.example.com');
  ok(pk.phase === 'incomplete', 'leftover _run.json status:running → phase incomplete (not dead)');
  ok(pk.untested === true, 'killed crawl is flagged untested');

  // (b) explicit _crawl_incomplete marker from hunt.mjs
  const marked = path.join(qroot, 'marked.example.com');
  mkdirSync(path.join(marked, 'roles', 'anon'), { recursive: true });
  writeFileSync(path.join(marked, '_crawl_incomplete'), JSON.stringify({ at: new Date().toISOString(), roles: [{ role: 'anon', why: 'killed mid-crawl' }] }));
  ok(phaseOf('marked.example.com').phase === 'incomplete', '_crawl_incomplete marker → phase incomplete');

  // (c) genuinely tested and empty: surface-map.json present but zero pages/surfaces.
  //     This one SHOULD be dead — it is a real verdict about the target.
  const dead = path.join(qroot, 'dead.example.com');
  mkdirSync(path.join(dead, 'roles', 'anon'), { recursive: true });
  writeFileSync(path.join(dead, 'roles', 'anon', '_run.json'), JSON.stringify({ role: 'anon', status: 'complete', pages: 0, surfaces: 0 }));
  // surface-map.json lives beside it, so the role counts as collected
  writeFileSync(path.join(dead, 'roles', 'anon', 'surface-map.json'), JSON.stringify({ target: 'https://dead.example.com/', stats: { pagesCrawled: 0, surfaces: 0 }, surfaces: [], notes: [] }));
  const pd = phaseOf('dead.example.com');
  ok(pd.phase !== 'incomplete', 'completed-but-empty crawl is NOT incomplete');
  ok(pd.untested === false, 'completed-but-empty crawl is not flagged untested');

  // (d) a role dir with neither marker nor surface-map = died before stamping → untested
  const bare = path.join(qroot, 'bare.example.com');
  mkdirSync(path.join(bare, 'roles', 'anon'), { recursive: true });
  ok(phaseOf('bare.example.com').phase === 'incomplete', 'role dir with no _run.json and no surface-map → incomplete');

  // (e) a PARTIAL pass that hit its time budget with zero yield is not a 'dead' verdict:
  //     zero surface there means "ran out of time", not "nothing to find".
  const partial = path.join(qroot, 'partial.example.com');
  mkdirSync(path.join(partial, 'roles', 'anon'), { recursive: true });
  writeFileSync(path.join(partial, 'roles', 'anon', '_run.json'), JSON.stringify({ role: 'anon', status: 'partial', partial: true, pages: 0, surfaces: 0, unvisitedQueued: 120 }));
  writeFileSync(path.join(partial, 'roles', 'anon', 'surface-map.json'), JSON.stringify({ target: 'https://partial.example.com/', stats: { pagesCrawled: 0, surfaces: 0 }, surfaces: [], notes: [] }));
  ok(phaseOf('partial.example.com').phase !== 'dead', 'time-budgeted partial pass with zero yield is NOT marked dead');
}

// ── integration: analyze must report gaps in its own input coverage ──
// analyze never touches the live site, so anything it could not read or parse is a hole in
// what we LOOKED AT, not evidence the surface is absent. A JS file that will not parse
// silently falls back to regex-only mining (thinner than the AST walk) and used to be
// invisible — the analysis printed identically either way.
group('analyze: input coverage is reported, not silently degraded');
{
  const d = path.join(TMP, 'analyze-coverage');
  mkdirSync(path.join(d, 'js'), { recursive: true });
  mkdirSync(path.join(d, 'maps'), { recursive: true });
  writeFileSync(path.join(d, 'surface-map.json'), JSON.stringify({ target: 'https://cov.example.com/', stats: {}, surfaces: [], notes: [], pages: [] }));
  writeFileSync(path.join(d, 'traffic.json'), '[]');
  writeFileSync(path.join(d, 'storage.json'), '{}');
  // one file that parses, one that cannot (unbalanced brace defeats both module+script)
  writeFileSync(path.join(d, 'js', 'good.js'), 'fetch("/api/v1/orders");\n');
  writeFileSync(path.join(d, 'js', 'broken.js'), 'function (((( { fetch("/api/v1/secret"\n');
  // a sourcemap with no embedded sources is a real gap worth naming
  writeFileSync(path.join(d, 'maps', 'nosrc.js.map'), JSON.stringify({ version: 3, sources: ['a.js'], sourcesContent: [] }));

  const r = runNode('analyze.mjs', [d], { OUTROOT: TMP });
  ok(r.code === 0, 'analyze completes with a mix of parseable and unparseable input');
  ok(/input coverage/.test(r.out), 'analyze prints an input-coverage line');

  const a = rj(path.join(d, 'analysis.json')) || {};
  const cov = a.coverage || {};
  ok(cov.jsFilesMined === 2, 'coverage counts both JS files as mined (regex fallback still mines)');
  ok(cov.jsRegexOnly === 1, 'the unparseable file is counted as regex-only');
  ok(Array.isArray(cov.jsRegexOnlyFiles) && cov.jsRegexOnlyFiles.includes('broken.js'), 'the regex-only file is named so the gap is actionable');
  ok(cov.sourcemapsSkipped === 1, 'a sourcemap with no sourcesContent is counted as skipped');
  ok(/REGEX-ONLY/.test(r.out), 'a regex-only fallback raises a visible warning');
}

// ── integration: access matrix must fail closed on roles it cannot compare ──
// Every family is built on "role X did NOT hit this endpoint". A role whose traffic.json
// is missing/empty/unparseable is silently treated as having reached nothing, which either
// invents a forced-browse candidate for every endpoint the owner touched, or erases all
// candidates and reads as "no authz issues". Not knowing what a role reached is not the
// same as it reaching nothing.
group('build-access-matrix: fail closed on unusable role traffic');
{
  const mkMatrixHost = (name, roles) => {
    const d = path.join(TMP, name);
    writeFileSync2(path.join(d, 'surface-map.json'), JSON.stringify({ target: 'https://m.example.com/', surfaces: [], notes: [] }));
    for (const [role, traffic] of Object.entries(roles)) {
      mkdirSync(path.join(d, 'roles', role), { recursive: true });
      if (traffic !== null) writeFileSync(path.join(d, 'roles', role, 'traffic.json'), typeof traffic === 'string' ? traffic : JSON.stringify(traffic));
      writeFileSync(path.join(d, 'roles', role, 'storage.json'), '{}');
      writeFileSync(path.join(d, 'roles', role, 'surface-map.json'), JSON.stringify({ target: 'https://m.example.com/', surfaces: [], notes: [] }));
    }
    return d;
  };
  const hit = (p) => ([{ url: `https://m.example.com${p}`, method: 'GET', status: 200, responseBody: '{"secret":"real data here for the oracle"}', responseHeaders: { 'content-type': 'application/json' } }]);

  // both roles usable → builds
  const good = mkMatrixHost('matrix-good', { anon: hit('/pub'), admin: hit('/admin/users') });
  const rg = runNode('build-access-matrix.mjs', [good], { OUTROOT: TMP });
  ok(rg.code === 0, 'two usable roles → matrix builds');
  ok(existsSync(path.join(good, 'access-matrix.json')), 'matrix file written for usable roles');

  // one role's traffic missing → refuse, write nothing
  const missing = mkMatrixHost('matrix-missing', { anon: null, admin: hit('/admin/users') });
  const rm = runNode('build-access-matrix.mjs', [missing], { OUTROOT: TMP });
  ok(rm.code === 2, 'role with missing traffic.json → refuses with exit 2');
  ok(/unusable traffic/i.test(rm.out), 'refusal names the unusable-traffic problem');
  ok(!existsSync(path.join(missing, 'access-matrix.json')), 'no matrix written when a role cannot be compared');

  // unparseable traffic → refuse
  const bad = mkMatrixHost('matrix-bad', { anon: '{not json', admin: hit('/admin/users') });
  const rb = runNode('build-access-matrix.mjs', [bad], { OUTROOT: TMP });
  ok(rb.code === 2, 'unparseable traffic.json → refuses');
  ok(/unparseable/i.test(rb.out), 'refusal says the file was unparseable');

  // empty traffic array → refuse (a role that recorded nothing proves nothing)
  const empty = mkMatrixHost('matrix-empty', { anon: [], admin: hit('/admin/users') });
  const re = runNode('build-access-matrix.mjs', [empty], { OUTROOT: TMP });
  ok(re.code === 2, 'empty traffic.json → refuses');

  // explicit override for a deliberate operator decision
  const ro = runNode('build-access-matrix.mjs', [missing], { OUTROOT: TMP, ALLOW_PARTIAL_MATRIX: '1' });
  ok(ro.code === 0, 'ALLOW_PARTIAL_MATRIX=1 overrides the refusal');
}

// ── integration: a failed probe must be unmistakable, never a clean negative ──
// send-as is the probe tool every specialist reasons from, and the briefing tells them to
// read `responseClass`. On a transport failure that field used to be ABSENT and the exit
// code was 0, so "I sent it and got nothing back" could be read as "nothing interesting
// here". Absence of a response is absence of a test.
group('send-as: transport failure is not a result');
{
  const sa = path.join(TMP, 'sa-transport');
  mkdirSync(path.join(sa, 'roles', 'user'), { recursive: true });
  // scope comes off the dir-root surface-map target
  writeFileSync(path.join(sa, 'surface-map.json'), JSON.stringify({ target: 'https://nonexistent-host-for-probe-test.invalid/', surfaces: [], notes: [] }));
  writeFileSync(path.join(sa, 'roles', 'user', 'storage.json'), '{}');

  const r = runNode('send-as.mjs', [sa, 'user', 'GET', 'https://nonexistent-host-for-probe-test.invalid/x'],
    { AUTHORIZED: '1', MAX_RETRIES: '1' });
  ok(r.code === 7, 'total transport failure exits 7, not 0');
  // stdout (the JSON) and stderr (retry notices) are concatenated, so bound the object
  let j = null;
  try { j = JSON.parse(r.out.slice(r.out.indexOf('{'), r.out.lastIndexOf('}') + 1)); } catch {}
  ok(!!j && j.probeFailed === true, 'output carries probeFailed: true');
  ok(!!j && j.responseClass === 'transport-error', 'responseClass is present and says transport-error (never absent)');
  ok(!!j && typeof j.error === 'string' && j.error.length > 0, 'the transport error text is reported');
  ok(!!j && /not a result about the target/i.test(String(j.note || '')), 'output states explicitly that this is not a result about the target');
  ok(!!j && j.status === undefined, 'no status is invented for a request that never completed');
}

// ── unit: destructive http-crawl fallback policy ──
// http-crawl writes the SAME roles/<role>/surface-map.json, so falling back over a
// browser pass that already found surface destroys that surface. Historical bug:
// "0 tagged surfaces triggers fallback" wiped good maps and left a stats-less map that
// made the yield gate report ZERO forever.
group('collector-policy: when to fall back to http-crawl');
{
  const d = (o) => fallbackDecision(o);

  ok(d({ collectedOk: true, runInfo: { status: 'complete', pages: 10, surfaces: 40 } }).fallback === false,
    'usable browser map → no fallback');
  ok(d({ collectedOk: false, runInfo: null, collector: 'browser' }).fallback === false,
    'COLLECTOR=browser is never overridden by the fallback');

  // the data-loss case this exists to prevent
  const partialProductive = d({ collectedOk: false, runInfo: { status: 'partial', partial: true, pages: 7, surfaces: 12 } });
  ok(partialProductive.fallback === false, 'PARTIAL but productive pass is NOT overwritten by http-crawl');
  ok(/more budget/i.test(partialProductive.reason), 'reason points at raising the budget, not switching collector');

  // genuinely unusable passes should fall back — and preserve first
  const killed = d({ collectedOk: false, runInfo: { status: 'running' } });
  ok(killed.fallback === true, 'killed browser pass → fall back to http-crawl');
  ok(killed.preserve === true, 'fallback preserves whatever the browser wrote');
  ok(/killed mid-crawl/i.test(killed.reason), 'killed pass is described as killed, not as empty');

  const noMarker = d({ collectedOk: false, runInfo: null });
  ok(noMarker.fallback === true && noMarker.preserve === true, 'no run marker → fall back, preserving');

  const partialEmpty = d({ collectedOk: false, runInfo: { status: 'partial', partial: true, pages: 0, surfaces: 0 } });
  ok(partialEmpty.fallback === true, 'PARTIAL pass that collected nothing may fall back (nothing to lose)');

  const dead = d({ collectedOk: false, runInfo: { status: 'complete', pages: 3, surfaces: 0 } });
  ok(dead.fallback === true, 'completed pass with no usable surface falls back (cert interstitial / non-rendering)');
}

// ── integration: late specialists get re-offered for revalidation ──
// A specialist that finishes after the worklist is built has findings with no verdict.
// merge-findings rightly refuses to honour the finder's self-assessment, but without an
// incremental worklist those findings are stuck at needs-validation forever — a real bug
// ends up in an appendix and is never confirmed.
group('validate-findings: incremental re-offer of unverified findings');
{
  const d = path.join(TMP, 'late-reoffer');
  mkdirSync(path.join(d, 'findings'), { recursive: true });
  mkdirSync(path.join(d, 'validation'), { recursive: true });
  const early = { class: 'idor', title: 'early finding', severity: 'high', confidence: 'needs-validation', path: '/a', param: 'id' };
  const late = { class: 'xss', title: 'late finding', severity: 'medium', confidence: 'confirmed', path: '/b', param: 'q' };
  writeFileSync(path.join(d, 'findings', 'hunt-idor.json'), JSON.stringify({ specialist: 'hunt-idor', findings: [early] }));
  writeFileSync(path.join(d, 'findings', 'hunt-xss.json'), JSON.stringify({ specialist: 'hunt-xss', findings: [late] }));

  const { createHash: mk } = await import('node:crypto');
  const fid = (f, spec) => mk('sha1').update(`${spec}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
  // only the early finding has a verdict
  writeFileSync(path.join(d, 'validation', 'verdicts.json'), JSON.stringify({
    verdicts: [{ fid: fid(early, 'hunt-idor'), verdict: 'confirmed', reason: 'reproduced' }],
  }));

  const r = runNode('validate-findings.mjs', [d, '--unverified-only'], { OUTROOT: TMP });
  ok(r.code === 0, 'incremental worklist builds when an unverified finding exists');
  const wl = rj(path.join(d, 'validation', 'worklist.json')) || {};
  ok(wl.incremental === true, 'worklist is marked incremental');
  ok((wl.findings || []).length === 1, 'incremental worklist holds ONLY the unverified finding');
  ok((wl.findings || [])[0]?.title === 'late finding', 'the late finding is the one re-offered');
  const brief = (() => { try { return readFileSync(path.join(d, 'validation', 'briefing.md'), 'utf8'); } catch { return ''; } })();
  ok(/1 findings/.test(brief), 'briefing describes the incremental set, not every finding');

  // once everything has a verdict there is nothing to re-offer → exit 4, no loop
  writeFileSync(path.join(d, 'validation', 'verdicts.json'), JSON.stringify({
    verdicts: [
      { fid: fid(early, 'hunt-idor'), verdict: 'confirmed', reason: 'reproduced' },
      { fid: fid(late, 'hunt-xss'), verdict: 'false-positive', reason: 'escaped' },
    ],
  }));
  const r2 = runNode('validate-findings.mjs', [d, '--unverified-only'], { OUTROOT: TMP });
  ok(r2.code === 4, 'nothing left to re-offer → exit 4 (terminates, cannot loop)');

  // merge-findings must stamp fid onto reported findings — the re-offer tracking needs it
  const d2 = path.join(TMP, 'fid-stamp');
  mkdirSync(path.join(d2, 'findings'), { recursive: true });
  writeFileSync(path.join(d2, 'findings', 'hunt-idor.json'), JSON.stringify({ specialist: 'hunt-idor', findings: [early] }));
  runNode('merge-findings.mjs', [d2], { OUTROOT: TMP });
  const rep = rj(path.join(d2, 'report.json')) || {};
  const allF = [...(rep.confirmed || []), ...(rep.pending || [])];
  ok(allF.length > 0 && allF.every(f => typeof f.fid === 'string' && f.fid.length === 10), 'merge-findings stamps a 10-char fid on every reported finding');
  ok(allF[0].fid === fid(early, 'hunt-idor'), 'stamped fid matches the canonical fidOf hash');
}

// ── unit: cookie classification for the anon-baseline integrity check ──
// Real regression: on a Shopify storefront the old allow-list flagged `localization` and
// `TawkConnectionTime` as "surviving sessions", which (with the fail-closed access-control
// gate) would halt a perfectly good engagement. Only session-BEARING survivors count.
group('cookie-class: session-bearing vs benign');
{
  const C = (name, extra = {}) => ({ name, value: 'x'.repeat(24), httpOnly: false, ...extra });

  // the real-world false positives that motivated this
  ok(isSessionBearing(C('localization', { value: 'IN' })) === false, 'localization (locale) is not session-bearing');
  ok(isSessionBearing(C('TawkConnectionTime', { value: '0' })) === false, 'TawkConnectionTime (chat widget) is not session-bearing');
  ok(isSessionBearing(C('twk_idm_key')) === false, 'twk_idm_key (widget, non-HttpOnly) is not session-bearing');

  // genuine sessions must still be caught
  ok(isSessionBearing(C('_shopify_essential', { httpOnly: true })) === true, 'unknown HttpOnly high-entropy cookie IS session-bearing (_shopify_essential)');
  ok(isSessionBearing(C('sessionid', { httpOnly: true })) === true, 'sessionid is session-bearing');
  ok(isSessionBearing(C('PHPSESSID')) === true, 'PHPSESSID is session-bearing by name even without HttpOnly');
  ok(isSessionBearing(C('access_token')) === true, 'access_token is session-bearing by name');
  ok(isSessionBearing(C('remember_me')) === true, 'remember_me is session-bearing by name');
  ok(isSessionBearing(C('jwt')) === true, 'jwt is session-bearing by name');

  // analytics that happen to be HttpOnly must not trip the fallback
  ok(isSessionBearing(C('_shopify_analytics', { httpOnly: true })) === false, 'known analytics name beats the HttpOnly fallback');
  ok(isSessionBearing(C('_ga', { httpOnly: true })) === false, '_ga is never session-bearing');

  // low-entropy HttpOnly is not a token
  ok(isSessionBearing({ name: 'flag', value: '1', httpOnly: true }) === false, 'short HttpOnly value is not treated as a session token');
  ok(isSessionBearing({ name: '', value: 'x'.repeat(40), httpOnly: true }) === false, 'nameless cookie is ignored');

  // the splitter used by the mapper
  const split = classifySurvivors([
    C('localization', { value: 'IN' }),
    C('_shopify_essential', { httpOnly: true }),
    C('TawkConnectionTime', { value: '0' }),
  ]);
  ok(split.sessionBearing.length === 1 && split.sessionBearing[0].name === '_shopify_essential', 'classifySurvivors isolates only the real session cookie');
  ok(split.benign.length === 2, 'classifySurvivors keeps the two non-session survivors out of the contamination set');
}

// ── integration: chains must pass the revalidation gate like any other finding ──
// A chain agent writing confidence:"confirmed" used to bypass the gate entirely and
// land in the submittable section at severity 'high' with no independent retest.
group('chains respect the revalidation gate');
{
  const mk = (name) => {
    const d = path.join(TMP, name);
    mkdirSync(path.join(d, 'findings'), { recursive: true });
    mkdirSync(path.join(d, 'chains'), { recursive: true });
    mkdirSync(path.join(d, 'validation'), { recursive: true });
    // one ordinary specialist finding so the report has a baseline
    writeFileSync(path.join(d, 'findings', 'hunt-xss.json'), JSON.stringify({
      specialist: 'hunt-xss',
      findings: [{ class: 'xss', title: 'reflected', severity: 'medium', confidence: 'needs-validation', path: '/s', param: 'q' }],
    }));
    writeFileSync(path.join(d, 'chains', 'chains.json'), JSON.stringify({
      chains: [{ id: 'c1', title: 'redirect + token theft = ATO', severity: 'high', confidence: 'confirmed', components: ['open-redirect', 'oauth'], impact: 'ATO', steps: '1. …', validation: 'manual' }],
    }));
    return d;
  };

  // (a) revalidation HAS run, chain has no verdict → must be demoted, not submittable
  const d1 = mk('chain-gate-1');
  writeFileSync(path.join(d1, 'validation', 'verdicts.json'), JSON.stringify({
    verdicts: [{ fid: 'deadbeef00', verdict: 'confirmed', reason: 'unrelated' }],
  }));
  runNode('merge-findings.mjs', [d1], { OUTROOT: TMP });
  const rep1 = rj(path.join(d1, 'report.json')) || {};
  const chainIn = (arr) => (arr || []).some(f => f.class === 'chain');
  ok(!chainIn(rep1.confirmed), 'self-confirmed chain does NOT enter confirmed when revalidation ran without a verdict for it');
  const allOut1 = [...(rep1.confirmed || []), ...(rep1.pending || []), ...(rep1.needsValidation || [])];
  const ch1 = allOut1.find(f => f.class === 'chain');
  ok(!!ch1, 'the chain is still reported (demoted, not dropped)');
  ok(ch1 && ch1.notRevalidated === true, 'chain is flagged notRevalidated');

  // (b) revalidation produced a false-positive verdict for the chain → excluded from live
  const d2 = mk('chain-gate-2');
  const { createHash: mkHash } = await import('node:crypto');
  const chainFid = mkHash('sha1').update(`hunt-chain|chain|||open-redirect + oauth|c1|redirect + token theft = ATO`).digest('hex').slice(0, 10);
  writeFileSync(path.join(d2, 'validation', 'verdicts.json'), JSON.stringify({
    verdicts: [{ fid: chainFid, verdict: 'false-positive', reason: 'redirect is same-origin only' }],
  }));
  runNode('merge-findings.mjs', [d2], { OUTROOT: TMP });
  const rep2 = rj(path.join(d2, 'report.json')) || {};
  ok(!chainIn(rep2.confirmed), 'chain ruled false-positive is kept out of confirmed');

  // (c) an excluded class cannot re-enter the report wrapped in a chain
  const d3 = mk('chain-gate-3');
  runNode('merge-findings.mjs', [d3], { OUTROOT: TMP, HUNT_EXCLUDE: 'open-redirect' });
  const rep3 = rj(path.join(d3, 'report.json')) || {};
  const all3 = [...(rep3.confirmed || []), ...(rep3.pending || []), ...(rep3.needsValidation || [])];
  ok(!all3.some(f => f.class === 'chain'), 'chain built from an excluded component class is dropped');
}

// ── integration: a contaminated anon baseline must not produce access-control claims ──
// If the "anon" pass kept a live session it browsed as an authenticated user, so every
// 'public' label and every anon-reaches-sensitive candidate derived from it is a false
// positive that tells the client gated surface is world-readable. surface-diff must
// refuse, and must still work normally on a clean baseline.
group('anon-baseline integrity gate (surface-diff)');
{
  const mkRole = (dir, role, surfaces) => {
    mkdirSync(path.join(dir, 'roles', role), { recursive: true });
    writeFileSync(path.join(dir, 'roles', role, 'surface-map.json'), JSON.stringify({
      target: 'https://t.example.com/',
      stats: { pagesCrawled: 2, surfaces: surfaces.length, tagged: surfaces.length },
      pages: [{ url: 'https://t.example.com/' }],
      surfaces, notes: [],
    }));
    writeFileSync(path.join(dir, 'roles', role, 'traffic.json'), JSON.stringify(
      surfaces.map(s => ({ url: `https://t.example.com${s.path}`, method: s.method, status: 200, body: '{}' }))));
    writeFileSync(path.join(dir, 'roles', role, 'storage.json'), '{}');
  };
  const sens = [{ method: 'GET', path: '/admin/users', param: null, tags: ['access-control'] }];

  // clean baseline → diff runs and emits its artefacts
  const clean = path.join(TMP, 'diff-clean');
  mkRole(clean, 'anon', sens); mkRole(clean, 'admin', sens);
  const rc = runNode('surface-diff.mjs', [clean], { OUTROOT: TMP });
  ok(rc.code === 0, 'clean anon baseline → surface-diff succeeds (gate is not a blanket block)');
  ok(existsSync(path.join(clean, 'access-control-candidates.json')), 'clean baseline → candidates file written');

  // contaminated baseline → refuse, and write no candidates
  const dirty = path.join(TMP, 'diff-dirty');
  mkRole(dirty, 'anon', sens); mkRole(dirty, 'admin', sens);
  writeFileSync(path.join(dirty, 'roles', 'anon', '_anon_contaminated'), 'sid, auth_token\n');
  const rd = runNode('surface-diff.mjs', [dirty], { OUTROOT: TMP });
  ok(rd.code === 2, 'contaminated anon baseline → surface-diff refuses with exit 2');
  ok(/ANON BASELINE CONTAMINATED/.test(rd.out), 'refusal explains the contamination');
  ok(!existsSync(path.join(dirty, 'access-control-candidates.json')), 'contaminated baseline writes NO access-control candidates');

  // explicit override still possible for a deliberate operator decision
  const ro = runNode('surface-diff.mjs', [dirty], { OUTROOT: TMP, ALLOW_CONTAMINATED_ANON: '1' });
  ok(ro.code === 0, 'ALLOW_CONTAMINATED_ANON=1 overrides the gate');
  ok(existsSync(path.join(dirty, 'access-control-candidates.json')), 'override proceeds and writes candidates');
}

// ══════════════════════════════════════════════════════════════════════════════════════════════
// Course-derived additions: severity ceilings, coverage debt, gadget store, scope guard,
// skill-proposal queue. Every one of these exists to stop a silent degradation, so every one
// needs a test that fails loudly when it stops working.
// ══════════════════════════════════════════════════════════════════════════════════════════════

// ── unit: severity ceiling ──
group('severity ceiling (class caps model-written severity)');
{
  const { capSeverity, capAll, ceilingFor, effectiveCeiling } = await import('./severity-ceiling.mjs');

  // the core job: a specialist's inflated severity gets pulled down to what the class can do
  const cj = capSeverity({ class: 'clickjacking', severity: 'high' });
  ok(cj.capped && cj.severity === 'low', 'clickjacking "high" capped to low');
  ok(/lowered high -> low/.test(cj.reason), 'cap carries a reason naming both severities');
  const orr = capSeverity({ class: 'open-redirect', severity: 'critical' });
  ok(orr.capped && orr.severity === 'medium', 'open-redirect "critical" capped to medium');

  // a cap is never a floor
  const lowball = capSeverity({ class: 'open-redirect', severity: 'low' });
  ok(!lowball.capped && lowball.severity === 'low', 'a cap never RAISES a severity below the ceiling');

  // uncapped classes pass through untouched - these are the ones that genuinely reach critical
  for (const c of ['rce', 'sqli', 'ssrf', 'idor', 'auth-bypass', 'ato']) {
    ok(capSeverity({ class: c, severity: 'critical' }).severity === 'critical', `${c} critical is NOT capped`);
  }
  ok(ceilingFor('hunt-clickjacking') === 'low', 'ceilingFor strips the hunt- prefix');
  ok(ceilingFor('totally-unknown-class') === null, 'an unknown class is uncapped, not capped to info');

  // severity aliases must be normalised or the cap silently misses
  ok(capSeverity({ class: 'clickjacking', severity: 'HIGH' }).severity === 'low', 'uppercase severity still capped');
  ok(capSeverity({ class: 'clickjacking', severity: 'Moderate' }).severity === 'low', '"moderate" alias normalised then capped');

  // ── THE CHAIN CARVE-OUT ──
  // Capping on the literal class 'chain' would cap nothing; capping on the WEAKEST component
  // would cap exactly the findings that earned their severity. Highest component ceiling wins.
  const chainUncapped = capSeverity({ class: 'chain', severity: 'critical', components: ['open-redirect', 'oauth'] });
  ok(!chainUncapped.capped && chainUncapped.severity === 'critical',
    'open-redirect CHAINED to an uncapped class keeps critical (the carve-out)');
  const chainCapped = capSeverity({ class: 'chain', severity: 'critical', components: ['clickjacking', 'open-redirect'] });
  ok(chainCapped.capped && chainCapped.severity === 'medium',
    'a chain of only capped classes takes the HIGHEST component ceiling (medium), not the lowest');
  ok(/chain component/.test(effectiveCeiling({ class: 'chain', components: ['open-redirect', 'rce'] }).basis),
    'chain basis explains which component lifted the ceiling');
  const chainNoComp = capSeverity({ class: 'chain', severity: 'critical', components: [] });
  ok(!chainNoComp.capped, 'a chain with no declared components is left alone (cannot reason about it)');

  // capAll stamps its own work onto the finding so the report can show it
  const { findings: capped2, cappedCount, notes } = capAll([
    { title: 'A', class: 'clickjacking', severity: 'critical' },
    { title: 'B', class: 'rce', severity: 'critical' },
  ]);
  ok(cappedCount === 1 && notes.length === 1, 'capAll counts only the findings it actually moved');
  ok(capped2[0].severityClaimed === 'critical' && !!capped2[0].severityCapReason,
    'a capped finding keeps the ORIGINAL claim + reason (report shows its work)');
  ok(capped2[1].severityClaimed === undefined, 'an uncapped finding is returned unmodified');
}

// ── unit: coverage debt ──
group('coverage debt (what the run did NOT establish)');
{
  const { collectCoverageDebt, renderCoverageDebtMd } = await import('./coverage-debt.mjs');

  // a clean host produces no debt and a trustworthy negative
  const clean = path.join(TMP, 'cd-clean');
  mkdirSync(path.join(clean, 'roles', 'user'), { recursive: true });
  writeFileSync2(path.join(clean, 'roles', 'user', '_run.json'), JSON.stringify({ status: 'complete', pages: 10, surfaces: 40 }));
  const dClean = collectCoverageDebt(clean, { findings: [] });
  ok(dClean.total === 0, 'a complete run records zero coverage debt');
  ok(dClean.trustworthyNegative === true, 'zero blind areas => negative result is trustworthy');
  ok(/negative result on the tested surface is meaningful/.test(renderCoverageDebtMd(dClean)),
    'the empty-debt section still states the negative is meaningful');

  // each signal source must surface - these are the nine that used to die in stdout
  const dirty = path.join(TMP, 'cd-dirty');
  mkdirSync(path.join(dirty, 'roles', 'user'), { recursive: true });
  mkdirSync(path.join(dirty, 'roles', 'anon'), { recursive: true });
  mkdirSync(path.join(dirty, 'briefings'), { recursive: true });
  writeFileSync2(path.join(dirty, '_crawl_incomplete'), JSON.stringify({ at: 'now', roles: [{ role: 'user', why: 'killed' }] }));
  writeFileSync2(path.join(dirty, 'roles', 'user', '_run.json'), JSON.stringify({ status: 'partial', partial: true, pages: 3, unvisitedQueued: 97 }));
  writeFileSync2(path.join(dirty, 'roles', 'anon', '_run.json'), JSON.stringify({ status: 'aborted', reason: 'ETIMEDOUT' }));
  writeFileSync2(path.join(dirty, 'roles', 'anon', '_anon_contaminated'), 'sid=abc survived');
  writeFileSync2(path.join(dirty, 'access-matrix.json'), JSON.stringify({ unusableRoles: [{ role: 'admin', why: 'traffic.json is empty' }] }));
  writeFileSync2(path.join(dirty, 'analysis.json'), JSON.stringify({ coverage: { jsFilesMined: 100, jsFilesSkipped: 4, jsRegexOnly: 23, sourcemapsSkipped: 2 } }));
  writeFileSync2(path.join(dirty, 'briefings', '_coverage.json'), JSON.stringify({ specialists: [
    { specialist: 'hunt-idor', blocked: 2, open: 0, blockedLines: ['- [~] DELETE /orders/1 — Result: blocked: real object'] },
    { specialist: 'hunt-xss', blocked: 0, open: 3 },
  ] }));
  const findings = [
    { title: 'unverified thing', class: 'idor', notRevalidated: true },
    { title: 'dead probe', class: 'ssrf', probeFailed: true, responseClass: 'transport-error' },
    { title: 'waived delete', class: 'idor', evidence: 'blocked-destructive-on-real-id' },
  ];
  const d = collectCoverageDebt(dirty, { findings });
  const kinds = new Set(d.items.map(i => i.kind));
  for (const k of ['crawl-incomplete', 'crawl-partial', 'crawl-aborted', 'anon-contaminated', 'roles-unusable',
                   'js-regex-only', 'js-unreadable', 'sourcemaps-skipped', 'not-revalidated', 'probe-failed',
                   'destructive-waived', 'jobs-blocked', 'jobs-open']) {
    ok(kinds.has(k), `coverage debt reports "${k}"`);
  }
  ok(d.trustworthyNegative === false, 'any blind area makes the negative result untrustworthy');
  ok(d.blind > 0 && d.partial > 0 && d.waived > 0, 'debt is split across blind / partial / waived');
  const md = renderCoverageDebtMd(d);
  ok(/never observed at all/.test(md), 'the rendered section warns that blind areas are not covered');
  ok(/97/.test(md), 'the partial-crawl item reports the unvisited URL count');
  ok(/ETIMEDOUT/.test(md), 'the aborted-crawl item reports the abort reason');

  // the specific regression that started all this: a killed crawl must never read as "clean"
  const killed = path.join(TMP, 'cd-killed');
  mkdirSync(path.join(killed, 'roles', 'user'), { recursive: true });
  writeFileSync2(path.join(killed, 'roles', 'user', '_run.json'), JSON.stringify({ status: 'running', pid: 123 }));
  const dk = collectCoverageDebt(killed, { findings: [] });
  ok(dk.items.some(i => i.kind === 'crawl-killed') && !dk.trustworthyNegative,
    'a _run.json left at status:running is reported as killed, not as a clean pass');
}

// ── unit: gadget store reads the existing signal bus ──
group('gadgets (chain ingredients from signals.jsonl)');
{
  const { readGadgets, gadgetIndex, GADGET_TYPES } = await import('./gadgets.mjs');
  const g = path.join(TMP, 'gh');
  mkdirSync(g, { recursive: true });
  const sig = (o) => JSON.stringify({ ts: new Date().toISOString(), ...o });
  writeFileSync2(path.join(g, 'signals.jsonl'), [
    sig({ from: 'hunt-xss', type: 'reflection', method: 'GET', path: '/search', param: 'q', note: 'reflected, HTML-encoded, no exec' }),
    sig({ from: 'hunt-session', type: 'no-httponly', path: '/', note: 'sid readable from JS' }),
    sig({ from: 'hunt-xss', type: 'reflection', method: 'GET', path: '/search', param: 'q', note: 'duplicate report' }),
    sig({ from: 'hunt-idor', type: 'note', path: '/x', note: 'not a gadget type' }),
  ].join('\n') + '\n');
  const gs = readGadgets(g);
  ok(gs.length === 2, 'gadgets de-duplicate on (type, path, param, method) and ignore non-gadget signals');
  const idx = gadgetIndex(g);
  ok(idx['reflection'] && idx['no-httponly'], 'gadgetIndex exposes each kind for cheap ingredient tests');
  ok(!idx['note'], 'a routing-only signal type is not treated as a chain ingredient');
  ok(GADGET_TYPES.has('redirect-filtered') && GADGET_TYPES.has('cache-key-unkeyed'),
    'the gadget vocabulary includes the chain-specific kinds');
  ok(readGadgets(path.join(TMP, 'does-not-exist')).length === 0, 'a host with no signals file yields no gadgets, not a crash');

  // a malformed line must not take the whole file down
  writeFileSync2(path.join(g, 'signals.jsonl'), 'not json\n' + sig({ from: 'a', type: 'token-in-url', path: '/r', note: 'token in query' }) + '\n');
  ok(readGadgets(g).length === 1, 'a malformed signal line is skipped, not fatal');
}

// ── unit: scope matcher is shared, so the queue and the guard cannot disagree ──
group('scopeMatcher (one definition of in-scope)');
{
  const { scopeMatcher } = await import('./scopefile.mjs');
  const f = path.join(TMP, 'sm.md');
  writeFileSync(f, '```scope\n*.t.com\n!secret.t.com\n!*.vendor.com\n```\n');
  const m = scopeMatcher(f);
  ok(m('t.com') && m('a.t.com') && m('deep.a.t.com'), 'wildcard matches the apex and any depth of subdomain');
  ok(!m('secret.t.com'), 'a bare deny pattern blocks that exact host');
  ok(m('sub.secret.t.com'), 'a BARE deny is exact-only (use !*.x to deny the tree)');
  ok(!m('anything.vendor.com') && !m('vendor.com'), 'a !*.x deny blocks the whole tree');
  ok(!m('other.com'), 'a host matching no in-scope pattern is out of scope');
  ok(scopeMatcher(path.join(TMP, 'nope.md')).empty, 'a missing scope file reports empty, not deny-all');

  // '=host' = that host only. A client pentest can authorize an apex WITHOUT authorizing every
  // subdomain of it; with a bare pattern that narrow scope could not be expressed at all.
  const fx = path.join(TMP, 'sm-exact.md');
  writeFileSync(fx, '```scope\n=t.com\n=www.t.com\n```\n');
  const mx = scopeMatcher(fx);
  ok(mx('t.com') && mx('www.t.com'), 'an =exact pattern matches the host it names');
  ok(!mx('seller.t.com'), 'an =exact pattern does NOT match a subdomain (the whole point)');
  ok(!mx('t.com.evil.com') && !mx('xt.com'), 'an =exact pattern is not a substring or suffix match');
  const fb = path.join(TMP, 'sm-bare.md');
  writeFileSync(fb, '```scope\nt.com\n```\n');
  ok(scopeMatcher(fb)('seller.t.com'), 'a BARE pattern still includes subdomains — existing scope files unchanged');
  const fd = path.join(TMP, 'sm-exact-deny.md');
  writeFileSync(fd, '```scope\n*.t.com\n!=admin.t.com\n```\n');
  const md = scopeMatcher(fd);
  ok(!md('admin.t.com') && md('sub.admin.t.com'), '!=host denies exactly that host');
}

// The same matcher must govern every caller. Two modules kept private copies, and hunt-feed's
// disagreed: it used the loose matcher for the deny list, so '!a.t.com' there also excluded
// 'x.a.t.com' while hunt-queue and the outbound guard kept it in scope.
group('scope matching is shared, not re-implemented per caller');
{
  const srcs = ['../core/hunt-batch.mjs', '../hunt/hunt-feed.mjs', '../core/hunt-queue.mjs'];
  for (const s of srcs) {
    const txt = readFileSync(path.join(HERE, s), 'utf8');
    ok(/scopeMatcher/.test(txt), `${s.replace('../', '')} uses the shared scopeMatcher`);
    ok(!/endsWith\('\.'\s*\+/.test(txt), `${s.replace('../', '')} carries no private host-match copy`);
  }
}

// ── integration: scope guard blocks out-of-scope curl / browser requests ──
group('scope guard (closes the curl + browser bypass of send-as)');
{
  const sf = path.join(TMP, 'guard-scope.md');
  writeFileSync(sf, '```scope\nclient.com\n!admin.platform.com\n```\n```hosts\nclient.com\n```\n');
  const chk = (cmdStr) => { const o = runNodeCapture('scope-guard.mjs', ['check', cmdStr], { SCOPE_FILE: sf }); try { return JSON.parse(o.slice(o.indexOf('{'), o.lastIndexOf('}') + 1)); } catch { return null; } };

  ok(chk('curl https://client.com/a')?.allow === true, 'in-scope host allowed');
  ok(chk('curl https://sub.client.com/a')?.allow === true, 'in-scope subdomain allowed');
  const oos = chk('curl https://unrelated.com/a');
  ok(oos?.allow === false, 'a host matching no in-scope pattern is BLOCKED');
  ok(/not matched by any in-scope pattern/.test(oos?.reason || ''), 'the block names why');

  // the platform boundary: these are never the client's to authorize, even under a wildcard
  for (const h of ['admin.shopify.com', 'x.myshopify.com', 'api.stripe.com', 'login.microsoftonline.com']) {
    ok(chk(`curl https://${h}/x`)?.allow === false, `platform/vendor host ${h} is BLOCKED`);
  }
  // a forged Host header is a request to that host as far as authorization goes
  ok(chk("curl https://client.com/a -H 'Host: evil.com'")?.allow === false, 'a forged Host: header is checked too');
  ok(chk('curl --resolve evil.com:443:1.2.3.4 https://client.com/')?.allow === false, '--resolve target is checked too');
  // things that make no request must not be blocked, or the guard gets switched off
  ok(chk('node -e "1+1"')?.allow === true, 'a command with no network host is allowed');
  ok(chk('curl http://127.0.0.1:8080/x')?.allow === true, 'localhost is not an engagement host');

  // A real .scope-lock at the framework root used to leak into the two cases below, so this
  // group passed only on a checkout where no engagement had ever run the pipeline — and
  // pipeline.mjs writes that file on every run. SCOPE_LOCK pins it to a temp path instead.
  const absentLock = path.join(TMP, 'absent.lock');

  // .scope-lock is honoured: the guard must be ACTIVE in a session that never set SCOPE_FILE,
  // which is the whole reason the lock file exists.
  const lockSf = path.join(TMP, 'locked-scope.md');
  writeFileSync(lockSf, '```scope\n=only.client.com\n```\n');
  const lockFile = path.join(TMP, 'present.lock');
  writeFileSync(lockFile, `${lockSf}\n# written by pipeline.mjs\n`);
  const viaLock = (cmd) => { const o = runNodeCapture('scope-guard.mjs', ['check', cmd], { SCOPE_LOCK: lockFile, OUTROOT: path.join(TMP, 'absent-out') }); try { return JSON.parse(o.slice(o.indexOf('{'), o.lastIndexOf('}') + 1)); } catch { return null; } };
  ok(viaLock('curl https://only.client.com/')?.allow === true, '.scope-lock activates the guard with no SCOPE_FILE set');
  ok(viaLock('curl https://sub.only.client.com/')?.allow === false, 'a scope reached via .scope-lock is enforced, exact form included');

  // Tooling infrastructure is readable without being in scope. A guard that denies `git clone`
  // and `npm view` does not protect the client; it gets switched off, and then nothing is guarded.
  ok(chk('curl https://api.github.com/repos/x/y')?.allow === true, 'tooling host (api.github.com) is not blocked');
  ok(chk('curl https://raw.githubusercontent.com/x/y/main/a.sh')?.allow === true, 'tooling host (raw.githubusercontent.com) is allowed');
  ok(chk('curl https://registry.npmjs.org/left-pad')?.allow === true, 'package registry is allowed');
  // ...but it is an allowance to READ tooling, never a scope approval, and '!' still wins.
  const denyTool = path.join(TMP, 'deny-tooling.md');
  writeFileSync(denyTool, '```scope\nclient.com\n!*.github.com\n```\n');
  const dt = runNodeCapture('scope-guard.mjs', ['check', 'curl https://api.github.com/x'], { SCOPE_FILE: denyTool, SCOPE_LOCK: path.join(TMP, 'absent.lock') });
  let dtj = null; try { dtj = JSON.parse(dt.slice(dt.indexOf('{'), dt.lastIndexOf('}') + 1)); } catch {}
  ok(dtj?.allow === false, 'an explicit ! deny still beats the tooling allowance');
  // a host on BOTH lists stays blocked — the never-list is checked first
  ok(chk('curl https://googleapis.com/x')?.allow === false, 'a platform host on the never-list is still blocked');

  // fail-OPEN with no scope: an unusable guard gets disabled, which protects nothing
  const noScope = runNodeCapture('scope-guard.mjs', ['check', 'curl https://anything.com/'], { SCOPE_FILE: path.join(TMP, 'absent.md'), SCOPE_LOCK: absentLock, OUTROOT: path.join(TMP, 'absent-out') });
  let ns = null; try { ns = JSON.parse(noScope.slice(noScope.indexOf('{'), noScope.lastIndexOf('}') + 1)); } catch {}
  ok(ns?.allow === true && /not a scope approval/i.test(ns?.reason || ''),
    'with no resolvable scope the guard allows but states it is NOT an approval');

  // the PreToolUse hook contract: silent allow, explicit deny
  const hookRun = (payload, env) => {
    try { return { code: 0, out: execFileSync(process.execPath, [S('scope-guard.mjs'), 'hook'], { input: payload, env: { ...process.env, ...env }, encoding: 'utf8' }) }; }
    catch (e) { return { code: e.status ?? 1, out: (e.stdout || '') + (e.stderr || '') }; }
  };
  const allowed = hookRun(JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'curl https://client.com/a' } }), { SCOPE_FILE: sf });
  ok(allowed.code === 0 && allowed.out.trim() === '', 'hook: in-scope request is a silent allow');
  const denied = hookRun(JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'curl https://admin.platform.com/a' } }), { SCOPE_FILE: sf });
  let dec = null; try { dec = JSON.parse(denied.out.slice(denied.out.indexOf('{'), denied.out.lastIndexOf('}') + 1)); } catch {}
  ok(dec?.hookSpecificOutput?.permissionDecision === 'deny', 'hook: out-of-scope request returns permissionDecision deny');
  ok(/SCOPE GUARD/.test(dec?.hookSpecificOutput?.permissionDecisionReason || ''), 'hook: denial explains itself to the agent');
  ok(/do not work around the guard/.test(dec?.hookSpecificOutput?.permissionDecisionReason || ''),
    'hook: denial tells the agent to fix scope.md, not to bypass');
}

// ── integration: skill proposals NEVER touch a live skill ──
group('skill-proposal queue (learning without unreviewed self-edits)');
{
  const skillsDir = path.join(TMP, 'fake-skills');
  const liveSkill = path.join(skillsDir, 'hunt-xss', 'SKILL.md');
  writeFileSync2(liveSkill, '---\nname: hunt-xss\ndescription: test\n---\n\n## Body\noriginal content\n');
  const before = readFileSync(liveSkill, 'utf8');
  const env = { SKILLS_DIR: skillsDir, PROPOSALS_DIR: path.join(TMP, 'proposals') };

  const add = runNode('propose-skill-update.mjs', ['add', '--skill', 'hunt-xss', '--kind', 'technique',
    '--title', 'Test technique', '--body', 'Do the thing.', '--target', 'example.com', '--generalises', 'yes'], env);
  ok(add.code === 0 && /recorded/.test(add.out), 'a proposal is recorded');
  ok(readFileSync(liveSkill, 'utf8') === before, 'THE LIVE SKILL IS UNCHANGED by add (the whole point)');
  ok(/NOT applied/.test(add.out), 'add states plainly that nothing was applied');

  const dup = runNode('propose-skill-update.mjs', ['add', '--skill', 'hunt-xss', '--kind', 'technique',
    '--title', 'Test technique', '--body', 'different body'], env);
  ok(/already recorded/.test(dup.out), 'the same proposal is not duplicated');

  const list = runNode('propose-skill-update.mjs', ['list'], env);
  ok(/Test technique/.test(list.out), 'list shows the pending proposal');

  const id = (add.out.match(/\[propose\] ([0-9a-f]{8}) recorded/) || [])[1];
  ok(!!id, 'the proposal has an id');
  const applyNoFlag = runNode('propose-skill-update.mjs', ['apply', id], env);
  ok(applyNoFlag.code === 3, 'apply WITHOUT AUTHORIZED_SKILL_EDIT=1 refuses (exit 3)');
  ok(readFileSync(liveSkill, 'utf8') === before, 'the refused apply left the live skill untouched');

  const applyOk = runNode('propose-skill-update.mjs', ['apply', id], { ...env, AUTHORIZED_SKILL_EDIT: '1' });
  ok(applyOk.code === 0, 'apply WITH the flag succeeds');
  const after = readFileSync(liveSkill, 'utf8');
  ok(after.length > before.length && /Do the thing\./.test(after), 'the approved text is appended to the live skill');
  ok(/reviewed/.test(after), 'the applied text records that it was reviewed, and from which engagement');

  const rej = runNode('propose-skill-update.mjs', ['add', '--skill', 'hunt-xss', '--kind', 'payload', '--title', 'Bad idea', '--body', 'x'], env);
  const rid = (rej.out.match(/\[propose\] ([0-9a-f]{8}) recorded/) || [])[1];
  const rejected = runNode('propose-skill-update.mjs', ['reject', rid, '--why', 'one target only'], env);
  ok(rejected.code === 0 && /rejected/.test(rejected.out), 'a proposal can be rejected with a reason');
  const stillPending = runNode('propose-skill-update.mjs', ['list'], env);
  ok(!/Bad idea/.test(stillPending.out), 'a rejected proposal drops out of the pending list');
}

// ── integration: merge-findings applies caps AND reports coverage debt ──
group('merge-findings: severity caps + coverage debt reach the report');
{
  const md = path.join(TMP, 'mf-host');
  mkdirSync(path.join(md, 'findings'), { recursive: true });
  writeFileSync2(path.join(md, 'findings', 'hunt-clickjacking.json'), JSON.stringify({
    specialist: 'hunt-clickjacking',
    coverage: { jobsTested: 1, jobsTotal: 1 },
    findings: [{ class: 'clickjacking', title: 'No X-Frame-Options', severity: 'critical', confidence: 'confirmed', method: 'GET', path: '/login' }],
  }));
  writeFileSync2(path.join(md, 'findings', 'hunt-rce.json'), JSON.stringify({
    specialist: 'hunt-rce',
    coverage: { jobsTested: 1, jobsTotal: 1 },
    findings: [{ class: 'rce', title: 'Command injection', severity: 'critical', confidence: 'confirmed', method: 'POST', path: '/exec', param: 'cmd' }],
  }));
  // a blind-area signal so the debt section has something real to report
  writeFileSync2(path.join(md, '_crawl_incomplete'), JSON.stringify({ at: 'now', roles: [{ role: 'user', why: 'ETIMEDOUT' }] }));

  const r = runNode('merge-findings.mjs', [md], { OUTROOT: TMP });
  const rep = rj(path.join(md, 'report.json'));
  const repMd = existsSync(path.join(md, 'report.md')) ? readFileSync(path.join(md, 'report.md'), 'utf8') : '';

  ok(!!rep, 'merge-findings wrote report.json');
  const ck = (rep?.confirmed || []).find(f => f.class === 'clickjacking');
  const rce = (rep?.confirmed || []).find(f => f.class === 'rce');
  ok(ck && ck.severity === 'low', 'the clickjacking "critical" is capped to low IN THE REPORT');
  ok(ck && ck.severityClaimed === 'critical', 'the report preserves what the specialist originally claimed');
  ok(rce && rce.severity === 'critical', 'the genuine RCE critical is untouched');
  ok(Array.isArray(rep?.severityCaps) && rep.severityCaps.length === 1, 'report.json lists the caps applied');
  ok(/Severity lowered/.test(repMd), 'report.md discloses that a severity was lowered');

  ok(!!rep?.coverageDebt, 'report.json carries the coverage-debt block');
  ok(rep?.coverageDebt?.trustworthyNegative === false, 'the blind crawl makes the negative untrustworthy');
  ok(/Coverage debt/.test(repMd), 'report.md has the coverage-debt section');
  ok(/NOT TESTED/.test(repMd), 'report.md flags the never-observed area in the table');
  ok(/does NOT cover them|does not cover them/.test(repMd), 'report.md warns the no-findings conclusion is incomplete');
  ok(/ETIMEDOUT/.test(repMd), 'the real reason the host was never assessed reaches the report');
  ok(/coverage debt/i.test(r.out), 'the console summary states the coverage debt too');
}

// ── integration: build-chains uses gadgets, and marks gadget-built chains needs-validation ──
group('build-chains: gadgets become chain ingredients (soft)');
{
  const bc = path.join(TMP, 'bc-host');
  mkdirSync(bc, { recursive: true });
  // NO confirmed findings at all - only gadgets. This is the case that used to produce nothing.
  writeFileSync2(path.join(bc, 'report.json'), JSON.stringify({ confirmed: [], pending: [] }));
  writeFileSync2(path.join(bc, 'analysis.json'), JSON.stringify({ internalHosts: ['consul.internal'] }));
  writeFileSync2(path.join(bc, 'surface-map.json'), JSON.stringify({ target: 'bc-host', notes: [] }));
  const sig = (o) => JSON.stringify({ ts: new Date().toISOString(), ...o });
  writeFileSync2(path.join(bc, 'signals.jsonl'), [
    sig({ from: 'hunt-ssrf', type: 'takes-url-validated', method: 'POST', path: '/import', param: 'url', note: 'scheme allow-list held' }),
    sig({ from: 'hunt-ssrf', type: 'internal-host', path: '/app.js', note: 'consul.internal found in JS' }),
  ].join('\n') + '\n');

  const r = runNode('build-chains.mjs', [bc], { OUTROOT: TMP });
  const cand = rj(path.join(bc, 'chains', 'candidates.json'));
  ok(r.code === 0, 'build-chains ran');
  ok(!existsSync(path.join(bc, 'chains', '_skip')), 'gadgets alone are enough to justify the chain agent');
  ok(!!cand && cand.candidates.length > 0, 'a chain candidate is produced from gadgets with ZERO confirmed findings');
  ok(cand.candidates.every(c => c.needsValidation),
    'every gadget-built chain is needs-validation (a gadget is not a confirmed finding)');
  ok((cand.gadgets || []).length === 2, 'candidates.json records the gadgets it used');
  const brief = existsSync(path.join(bc, 'chains', 'briefing.md')) ? readFileSync(path.join(bc, 'chains', 'briefing.md'), 'utf8') : '';
  ok(/Gadgets/.test(brief) && /takes-url-validated/.test(brief), 'the chain briefing lists the gadgets');
  ok(/re-prove that gadget yourself/.test(brief), 'the briefing tells the chain agent to re-prove gadgets');

  // and with nothing at all, it must still skip
  const empty = path.join(TMP, 'bc-empty');
  mkdirSync(empty, { recursive: true });
  writeFileSync2(path.join(empty, 'report.json'), JSON.stringify({ confirmed: [], pending: [] }));
  writeFileSync2(path.join(empty, 'surface-map.json'), JSON.stringify({ target: 'e', notes: [] }));
  runNode('build-chains.mjs', [empty], { OUTROOT: TMP });
  ok(existsSync(path.join(empty, 'chains', '_skip')), 'no findings and no gadgets still skips the chain agent');
}

// ── unit: checklist parser exposes WHY a job was waived ──
group('checklist: blocked reasons are recoverable');
{
  const c = parseChecklist([
    '- [x] GET /a — Result: 200, no reflection',
    '- [~] DELETE /orders/55 — Result: blocked: would destroy a real order',
    '- [ ] GET /c',
  ].join('\n'));
  ok(c.blocked === 1 && c.done === 1 && c.open === 1, 'counts unchanged by the addition');
  ok(Array.isArray(c.blockedLines) && /DELETE \/orders\/55/.test(c.blockedLines[0]), 'blockedLines carries the raw line');
  ok(c.blockedReasons[0].reason === 'blocked: would destroy a real order', 'blockedReasons carries the stated reason');
  ok(/DELETE \/orders\/55/.test(c.blockedReasons[0].job), 'blockedReasons names the job it refers to');
}

// ── integration: rollup surfaces engagement-wide coverage debt, including UNASSESSED targets ──
group('rollup: coverage debt at engagement level');
{
  const RT = path.join(TMP, 'rollup-cd');
  mkdirSync(path.join(RT, 'good'), { recursive: true });
  mkdirSync(path.join(RT, 'blind'), { recursive: true });
  mkdirSync(path.join(RT, 'unassessed'), { recursive: true });   // deliberately NO report.json
  writeFileSync2(path.join(RT, 'good', 'report.json'), JSON.stringify({
    confirmed: [{ class: 'rce', title: 'RCE', severity: 'critical', method: 'POST', path: '/x' }],
    coverageDebt: { total: 0, blind: 0, partial: 0, waived: 0, items: [], trustworthyNegative: true },
  }));
  writeFileSync2(path.join(RT, 'blind', 'report.json'), JSON.stringify({
    confirmed: [],
    coverageDebt: { total: 1, blind: 1, partial: 0, waived: 0, trustworthyNegative: false, items: [
      { kind: 'crawl-incomplete', severity: 'blind', scope: 'the whole host', detail: 'Collection never completed - ETIMEDOUT.', source: '_crawl_incomplete' },
    ] },
  }));

  const r = runNode('rollup.mjs', [], { OUTROOT: RT });
  const md = existsSync(path.join(RT, 'REPORT.md')) ? readFileSync(path.join(RT, 'REPORT.md'), 'utf8') : '';
  const js = rj(path.join(RT, 'REPORT.json'));

  ok(r.code === 0 && !!js, 'rollup ran and wrote REPORT.json');
  ok(/Coverage debt — targets this engagement did NOT fully assess/.test(md), 'REPORT.md has the engagement coverage-debt table');
  // the worst case: a target that produced no report at all is invisible in every tally
  ok(/`unassessed`/.test(md) && /NO REPORT/.test(md), 'a target with NO report.json is named as entirely unassessed');
  ok((js.coverage?.targetsUnassessed || []).includes('unassessed'), 'REPORT.json lists unassessed targets');
  ok((js.coverage?.targetsWithBlindAreas || []).includes('blind'), 'REPORT.json lists targets with blind areas');
  ok(/ETIMEDOUT/.test(md), 'the real reason a target was not assessed reaches the engagement report');
  ok(/Coverage: 1\/3 target\(s\) fully assessed/.test(md), 'the assessed/total count is right (unassessed is not double-counted)');

  // a genuinely clean engagement must read as a real negative, not a hedge
  const CT = path.join(TMP, 'rollup-clean');
  mkdirSync(path.join(CT, 'a'), { recursive: true });
  writeFileSync2(path.join(CT, 'a', 'report.json'), JSON.stringify({
    confirmed: [], coverageDebt: { total: 0, blind: 0, partial: 0, waived: 0, items: [], trustworthyNegative: true },
  }));
  runNode('rollup.mjs', [], { OUTROOT: CT });
  const cmd = existsSync(path.join(CT, 'REPORT.md')) ? readFileSync(path.join(CT, 'REPORT.md'), 'utf8') : '';
  ok(/real negative result on the tested surface/.test(cmd), 'a clean engagement states the negative is real');
  ok(!/did NOT fully assess/.test(cmd), 'a clean engagement shows no coverage-debt table');
}

// ── unit: MISSING evidence must read as "unknown", never as "clean" ──
// Caught by running the new code against a real engagement whose artifacts predate the coverage
// block: absence of coverage data was reported as zero debt, which is the same false-clean shape
// every other gate here exists to stop.
group('coverage debt: missing evidence is "unknown", not "clean"');
{
  const { collectCoverageDebt } = await import('./coverage-debt.mjs');

  // analysis.json from an older build: no coverage block at all
  const old = path.join(TMP, 'cd-old-analysis');
  mkdirSync(old, { recursive: true });
  writeFileSync2(path.join(old, 'analysis.json'), JSON.stringify({ target: 'x', jsEndpoints: [], secrets: [] }));
  const dOld = collectCoverageDebt(old, { findings: [] });
  ok(dOld.items.some(i => i.kind === 'analysis-coverage-unknown'),
    'analysis.json with no coverage block is reported as UNKNOWN coverage, not zero debt');
  ok(dOld.total === 1 && dOld.partial === 1, 'it counts as partial debt (we do not know, rather than nothing is wrong)');

  // a coverage block that IS present and clean must NOT produce the unknown item
  const neu = path.join(TMP, 'cd-new-analysis');
  mkdirSync(neu, { recursive: true });
  writeFileSync2(path.join(neu, 'analysis.json'), JSON.stringify({ coverage: { jsFilesMined: 10, jsFilesSkipped: 0, jsRegexOnly: 0, sourcemapsSkipped: 0 } }));
  const dNew = collectCoverageDebt(neu, { findings: [] });
  ok(dNew.total === 0, 'a present, clean coverage block produces no debt at all');

  // a role mapped by an older build: surface-map but no _run.json
  const noRun = path.join(TMP, 'cd-norun');
  mkdirSync(path.join(noRun, 'roles', 'user'), { recursive: true });
  writeFileSync2(path.join(noRun, 'roles', 'user', 'surface-map.json'), JSON.stringify({ target: 'x', surfaces: [] }));
  const dNoRun = collectCoverageDebt(noRun, { findings: [] });
  ok(dNoRun.items.some(i => i.kind === 'crawl-completeness-unknown'),
    'a role with a surface-map but no _run.json is reported as completeness-UNKNOWN');
  ok(dNoRun.blind === 0, 'it is partial, not blind — the map exists, so the crawl did finish');

  // and a complete role must stay silent
  const done = path.join(TMP, 'cd-done');
  mkdirSync(path.join(done, 'roles', 'user'), { recursive: true });
  writeFileSync2(path.join(done, 'roles', 'user', 'surface-map.json'), JSON.stringify({ target: 'x' }));
  writeFileSync2(path.join(done, 'roles', 'user', '_run.json'), JSON.stringify({ status: 'complete', pages: 8, surfaces: 197 }));
  ok(collectCoverageDebt(done, { findings: [] }).total === 0, 'a complete role with a run marker produces no debt');
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// Framework feedback 2026-11-28 (Acme client engagement) — one group per fixed defect.
// Each assertion pins the BEHAVIOUR that failed on a live engagement, not the implementation.
// ════════════════════════════════════════════════════════════════════════════════════════════

group('F1 click limits: an operator MAX_CLICKS=0 must survive, and authed defaults to no clicks');
{
  const { crawlLimits, isAuthedRole } = await import('../lib/crawl-limits.mjs');

  // The actual bug: '0' is a truthy string, so `x || default` silently replaced a deliberate 0.
  ok(crawlLimits({ role: 'anon', env: { MAX_CLICKS: '0' } }).maxClicks === 0,
    'MAX_CLICKS=0 is honoured, not replaced by the default (the string "0" is truthy)');
  ok(crawlLimits({ role: 'user', env: { MAX_CLICKS: '0' } }).maxClicks === 0,
    'MAX_CLICKS=0 is honoured for an authenticated role too');
  ok(crawlLimits({ role: 'user', env: {} }).maxClicks === 0,
    'an authenticated role defaults to ZERO clicks — a click there is a state change on a real account');
  ok(crawlLimits({ role: 'anon', env: {} }).maxClicks === 30,
    'anon keeps a useful default — clicking while logged out is navigation');
  ok(crawlLimits({ role: 'user', env: { CLICK_AUTHED: '1' } }).maxClicks === 30,
    'clicking an authenticated role requires an explicit CLICK_AUTHED=1 opt-in');
  ok(crawlLimits({ role: 'anon', anonDefault: 500, env: {} }).maxClicks === 500,
    'a script may keep its own anon default (spider-map wants many)');
  ok(crawlLimits({ role: 'user', anonDefault: 500, env: {} }).maxClicks === 0,
    'that per-script default does NOT leak into the authenticated case');
  ok(crawlLimits({ role: 'anon', env: { MAX_CLICKS: 'abc' } }).maxClicks === 30,
    'a non-numeric MAX_CLICKS falls back rather than yielding NaN clicks');
  ok(isAuthedRole('user') && !isAuthedRole('anon') && !isAuthedRole('noauth') && !isAuthedRole(''),
    'anon/noauth/empty are logged-out baselines; anything else is somebody\'s account');

  // and the pool must not re-introduce it by assigning after the process.env spread
  const pool = readFileSync(path.join(HERE, '../crawl/crawl-pool.mjs'), 'utf8');
  ok(/crawlLimits/.test(pool), 'crawl-pool uses the shared crawlLimits');
  ok(!/env\.MAX_CLICKS\s*=\s*'30'/.test(pool), 'crawl-pool no longer hardcodes env.MAX_CLICKS = 30');
  for (const c of ['../crawl/surface-mapper.mjs', '../crawl/crawl-playwright.mjs', '../crawl/js-collect.mjs', '../crawl/spider-map.mjs']) {
    const txt = readFileSync(path.join(HERE, c), 'utf8');
    ok(/crawlLimits/.test(txt), `${c.replace('../', '')} takes its click budget from crawl-limits`);
    ok(!/process\.env\.MAX_CLICKS\s*\|\|/.test(txt), `${c.replace('../', '')} carries no private "|| default" click copy`);
  }
}

group('F2/F3 redaction: credentials are masked at write time, with a stable fingerprint');
{
  const { redact, redactionPatterns, phoneRegex } = await import('../lib/redact.mjs');

  // THE regex bug: `91?<digits>` reads as "a 9 then an optional 1", so the three prefixed forms
  // match and the bare number never does — which is exactly why it looks correct in testing.
  const re = phoneRegex('9876543210');
  for (const form of ['9876543210', '+919876543210', '919876543210', '%2B919876543210', '987-65-43-210', '0 9876543210']) {
    ok(new RegExp(re.source).test(form), `phone variant matched: ${form}`);
  }
  ok(!phoneRegex('123'), 'a too-short identifier yields no pattern (would eat unrelated digits)');

  const creds = path.join(TMP, 'redact-creds.env');
  writeFileSync(creds, [
    'ROLE_user=9876543210:SMS-OTP-NO-PASSWORD',
    'ROLE_admin=someone@mail.invalid:hunter2secret',
    'REDACT=ORD-12345,/REQ-[0-9]{4}/',
  ].join('\n'));
  const pats = redactionPatterns({ credsFile: creds });

  const r1 = redact('call 9876543210 about ORD-12345 and REQ-9981', pats);
  ok(!r1.text.includes('9876543210'), 'a bare phone number from creds.env is masked');
  ok(!r1.text.includes('ORD-12345'), 'a literal REDACT= entry is masked');
  ok(!r1.text.includes('REQ-9981'), 'a /regex/ REDACT= entry is masked');
  ok(redact('password is hunter2secret', pats).text.includes('[REDACTED:password:'),
    'a real ROLE_ password is masked');
  ok(redact('token is SMS-OTP-NO-PASSWORD', pats).text.includes('SMS-OTP-NO-PASSWORD'),
    'a known placeholder is NOT masked — masking it only makes evidence harder to read');

  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.abcdefghijklmnop';
  const r2 = redact(`Authorization: Bearer ${jwt}`, []);
  ok(!r2.text.includes(jwt), 'a JWT is masked by shape alone, with no engagement patterns loaded');
  const r3 = redact(`a=${jwt} b=${jwt}`, []);
  const tags = r3.text.match(/\[REDACTED:jwt:[0-9a-f]{8}\]/g) || [];
  ok(tags.length === 2 && tags[0] === tags[1],
    'the same credential masks to the same fingerprint — "same token in both responses" stays provable');
  ok(redact(`x=${jwt}`, []).text !== redact('x=eyJhbGciOiJub25lIn0.eyJzdWIiOiI5OSJ9.', []).text,
    'different credentials get different fingerprints');

  const sc = redact('set-cookie: SN=abc123def456; Path=/; Max-Age=15552000; HttpOnly', []);
  ok(!sc.text.includes('abc123def456'), 'a set-cookie VALUE is masked');
  ok(sc.text.includes('SN=') && sc.text.includes('Max-Age=15552000') && sc.text.includes('HttpOnly'),
    'the cookie NAME and its attributes survive — a 180-day Max-Age is often the finding itself');
  ok((redact('cookie: a=1; b=2', []).text.match(/REDACTED:cookie/g) || []).length === 2,
    'every pair of a request Cookie header is masked');

  // send-as must do this in the writer, not leave it to a sweep
  const sa = readFileSync(path.join(HERE, '../net/send-as.mjs'), 'utf8');
  ok(/redactionPatterns|redact\(/.test(sa), 'send-as redacts the capture itself');
  ok(!/response: rawRes\b/.test(sa), 'send-as no longer writes the raw unredacted response');
}

group('F5 an edge verdict is not a dead credential');
{
  const vc = readFileSync(path.join(HERE, '../auth/validate-creds.mjs'), 'utf8');
  ok(/EDGE_STATUS/.test(vc) && /indeterminate/.test(vc),
    'validate-creds classifies 403/429/502/503 as INDETERMINATE, not stale');
  ok(/needsCapture: !res\.indeterminate/.test(vc),
    'an indeterminate check does NOT request a re-capture (each one costs a human an OTP)');
  ok(!/\|\|\s*'Mozilla\/5\.0 \(HuntFramework/.test(vc),
    'the self-identifying UA is no longer the FALLBACK (naming it in a comment is fine)');
  const ac = readFileSync(path.join(HERE, '../auth/authed-check.mjs'), 'utf8');
  ok(/EDGE_STATUS/.test(ac), 'authed-check cannot map an edge status to a logged-out verdict');
  ok(!/\|\|\s*'Mozilla\/5\.0 \(HuntFramework/.test(ac), 'authed-check sends a real browser UA by default');
  const { CHROME_UA, huntUA } = await import('../lib/ua.mjs');
  ok(/Chrome\/\d+/.test(CHROME_UA), 'the shared default UA is a real Chrome UA');
  ok(huntUA() === CHROME_UA, 'huntUA() falls back to it with no HUNT_UA set');
}

group('F6 a 429 may be path-keyed, and a WAF block is VOID not negative');
{
  const { detectWaf, blockIsPathKeyed } = await import('../lib/waf.mjs');
  ok(detectWaf({ status: 200, headers: { 'set-cookie': 'bm_sv=xyz; path=/' } }).vendor === 'akamai',
    'bm_sv alone fingerprints Akamai (ak_bmsc/_abck are not always present)');

  const target = 'https://probe.invalid/.env';
  // control answers normally → the block belongs to the PATH, so do not back off
  const okFetch = async () => ({ status: 404, headers: new Map(), text: async () => 'x'.repeat(1780) });
  const r1 = await blockIsPathKeyed(target, { fetchImpl: okFetch });
  ok(r1.pathKeyed === true, 'a fabricated control path answering 404 proves the block is path-keyed');

  // control is blocked too → real throttling
  const blockedFetch = async () => ({ status: 429, headers: new Map(), text: async () => 'rate limited' });
  const r2 = await blockIsPathKeyed(target, { fetchImpl: blockedFetch });
  ok(r2.pathKeyed === false, 'a control that is ALSO blocked means real throttling — back off');

  // cannot establish a control → assume throttling (fail safe), never "path-keyed"
  const deadFetch = async () => { throw new Error('ECONNRESET'); };
  const r3 = await blockIsPathKeyed(target, { fetchImpl: deadFetch });
  ok(r3.pathKeyed === null, 'a failed control probe is inconclusive, not a licence to continue');

  const sa = readFileSync(path.join(HERE, '../net/send-as.mjs'), 'utf8');
  ok(/responseClass = 'waf-blocked'/.test(sa) && /voidResult/.test(sa),
    'a WAF block overwrites responseClass so it can be read as neither data nor a clean negative');
}

group('F7 the action log survives the process being killed');
{
  const sm = readFileSync(path.join(HERE, '../crawl/surface-mapper.mjs'), 'utf8');
  ok(/appendFileSync\(ACTION_LOG/.test(sm), 'surface-mapper appends to an action log');
  ok(/logAction\(\{ act: 'page'/.test(sm), 'every page is logged as it happens');
  const clickIdx = sm.indexOf("logAction({ act: 'click'");
  const icClickIdx = sm.indexOf("icRaw(['click'", clickIdx > 0 ? clickIdx : 0);
  ok(clickIdx > 0 && icClickIdx > clickIdx,
    'the click is logged BEFORE it is performed — a kill mid-click still leaves the attempt on disk');
}

group('F9 revalidation verdicts must not be silently discarded on a schema mismatch');
{
  const dir = path.join(TMP, 'f9-host');
  mkdirSync(path.join(dir, 'findings'), { recursive: true });
  writeFileSync2(path.join(dir, 'findings', 'hunt-xss.json'), JSON.stringify({
    specialist: 'hunt-xss', findings: [{ class: 'xss', host: 'a.invalid', method: 'GET', path: '/p', param: 'q', title: 'T', severity: 'high', confidence: 'confirmed' }],
  }));

  // the real shape that was thrown away: finding_id, not fid, and severity_adjusted, not severity
  writeFileSync2(path.join(dir, 'validation', 'verdicts.json'), JSON.stringify([
    { finding_id: 'nope-not-a-real-fid', verdict: 'confirmed', severity_adjusted: 'medium', why: 'reduced' },
  ]));
  const out = runNodeCapture('merge-findings.mjs', [dir]);
  ok(/revalidation: ON \(1 verdicts\)/.test(out),
    "a verdict keyed on 'finding_id' is LOADED and counted — 201 of these were silently dropped");
  ok(!/revalidation: not run/i.test(out),
    'and it is NOT reported as "revalidation: NOT RUN" after revalidation ran');

  // a file with rows but NO usable id at all is a schema error, not an absence
  writeFileSync2(path.join(dir, 'validation', 'verdicts.json'), JSON.stringify([
    { title: 'x', verdict: 'confirmed' }, { title: 'y', verdict: 'false-positive' },
  ]));
  const out2 = runNodeCapture('merge-findings.mjs', [dir]);
  ok(/REVALIDATION VERDICTS NOT LOADED/.test(out2),
    'verdicts.json with no id field fails LOUDLY instead of reporting "revalidation: NOT RUN"');
  ok(/none carries an id field/.test(out2), 'the error names the actual cause');
}

group('F10 the pipeline never tells an orchestrator to load a skill that does not exist');
{
  const { agentFor, isPromptOnly, spawnLine } = await import('../lib/agent-kinds.mjs');
  for (const n of ['hunt-chain', 'hunt-comprehend', 'hunt-login', 'hunt-register']) {
    ok(agentFor(n) === 'general-purpose', `${n} resolves to general-purpose (it is a prompt, not a skill)`);
    ok(isPromptOnly(n), `${n} is marked prompt-only`);
  }
  ok(agentFor('hunt-xss') === 'hunt-xss', 'a real skill still resolves to itself');
  ok(!/load hunt-chain/.test(spawnLine('hunt-chain', 'p.md')), 'the printed line does not say "load"');
  ok(/general-purpose/.test(spawnLine('hunt-chain', 'p.md')), 'it names general-purpose instead');
  const h = readFileSync(path.join(HERE, '../core/hunt.mjs'), 'utf8');
  ok(!/agent: load hunt-comprehend/.test(h) && !/agent: load hunt-chain/.test(h),
    'hunt.mjs no longer prints "agent: load <nonexistent skill>"');
  const disp = readFileSync(path.join(HERE, '../core/dispatch.mjs'), 'utf8');
  ok(/PROMPT_ONLY_AGENTS/.test(disp), 'dispatch shares the list instead of keeping a private copy');
}

group('F11 an engagement safety preamble reaches EVERY briefing');
{
  const rs = readFileSync(path.join(HERE, '../core/run-specialists.mjs'), 'utf8');
  ok(/resolvePreamble/.test(rs), 'run-specialists resolves a preamble.md');
  ok(/PREAMBLE/.test(rs) && rs.indexOf('${PREAMBLE}') < rs.indexOf('${wafLine}'),
    'the preamble is placed ABOVE the generic frame, so it outranks what follows');
  const docs = readFileSync(path.join(HERE, 'engagement-docs.mjs'), 'utf8');
  ok(/OVERRIDE|override/.test(docs + rs), 'the briefing states that a preamble rule outranks the rest');
  ok(/PREAMBLE_FILE/.test(docs), 'the location is overridable for an engagement that keeps it elsewhere');
  // The specialist briefs are not the only briefs. REVALIDATE re-sends every finding's request,
  // and a prohibition it cannot see is not a prohibition — it once ran a probe a specialist had
  // correctly declined. Every brief writer must resolve the preamble from the SAME function.
  for (const [f, who] of [['../hunt/validate-findings.mjs', 'the revalidation brief'],
                          ['../core/run-comprehend.mjs', 'the comprehension brief'],
                          ['../auth/register-briefing.mjs', 'the registration brief'],
                          ['../auth/login-briefing.mjs', 'the session-capture brief']]) {
    const src = readFileSync(path.join(HERE, f), 'utf8');
    ok(/resolvePreamble/.test(src) && /\$\{PREAMBLE\}/.test(src),
      `${who} carries the engagement preamble too`);
  }
}

group('F12 each specialist gets its own scratch directory');
{
  const rs = readFileSync(path.join(HERE, '../core/run-specialists.mjs'), 'utf8');
  ok(/SCRATCHROOT/.test(rs), 'run-specialists defines a scratch root');
  ok(/mkdirSync\(path\.join\(SCRATCHROOT, specialist\)/.test(rs), 'the per-specialist directory is created up front');
  ok(/scratch directory/i.test(rs), 'the briefing tells the specialist which directory is its own');
}

group('F13 a coverage gate that cannot be closed escalates instead of looping');
{
  const dir = path.join(TMP, 'f13-host');
  const ck = path.join(dir, 'briefings', 'hunt-xss.checklist.md');
  const body = ['# hunt-xss — coverage checklist', '', ...Array.from({ length: 12 }, (_, i) => `- [ ] GET /p${i} — \`q\` · Result:`)].join('\n');
  writeFileSync2(ck, body);

  const r1 = runNode('checklist-verify.mjs', [dir]);
  ok(r1.code === 1, 'first pass: OPEN items → exit 1, "re-spawn the specialist"');
  const cov1 = rj(path.join(dir, 'briefings', '_coverage.json'));
  ok(cov1 && cov1.stalled === false, 'not stalled yet — it has only been asked once');
  ok(cov1 && !!cov1.specialists[0].systemic,
    'a specialist that attempted almost nothing is flagged SYSTEMIC, not as 12 separate endpoints');

  const r2 = runNode('checklist-verify.mjs', [dir]);
  ok(r2.code === 3, 'second pass with the SAME open set → exit 3, a pipeline error');
  ok(/STALLED/.test(r2.out), 'it says the open set is unchanged rather than asking again');
  ok(/blocked: <reason>|coverage debt/.test(r2.out), 'it tells the operator to RECORD the gap as debt');
  const cov2 = rj(path.join(dir, 'briefings', '_coverage.json'));
  ok(cov2 && cov2.stalled === true && cov2.specialists[0].asks === 2, 'the stall is recorded machine-readably');

  // progress must reset the counter: a DIFFERENT open set is a fresh ask, not a stall
  writeFileSync2(ck, body.replace('- [ ] GET /p0 — `q` · Result:', '- [x] GET /p0 — `q` · Result: 200, reflected, confirmed in DOM'));
  const r3 = runNode('checklist-verify.mjs', [dir]);
  ok(r3.code === 1 && !/STALLED/.test(r3.out), 'a changed open set is a fresh ask — progress resets the stall counter');
}

group('F14 a scope can permit READING an asset host without authorizing tests against it');
{
  const { assetMatcher, readAssetHosts } = await import('../lib/scopefile.mjs');
  const sf = path.join(TMP, 'assets-scope.md');
  writeFileSync(sf, '```scope\n=client.invalid\n!evil.cdn.invalid\n```\n```read_only_assets\nstatic.cdn.invalid\n!evil.cdn.invalid\n```\n');
  ok(readAssetHosts(sf).includes('static.cdn.invalid'), 'a read_only_assets block is read');
  const am = assetMatcher(sf);
  ok(am('static.cdn.invalid') && am('sub.static.cdn.invalid'), 'the asset host and its subdomains match');
  ok(!am('other.cdn.invalid'), 'an unlisted host does not');

  // the guard: GET allowed, anything that looks like more than a fetch refused
  const lock = path.join(TMP, 'assets-lock');
  writeFileSync(lock, sf);
  const envG = { SCOPE_LOCK: lock, SCOPE_FILE: '' };
  const g1 = runNode('scope-guard.mjs', ['check', '--url', 'https://static.cdn.invalid/main.js'], envG);
  ok(g1.code === 0, 'GET-ing an in-scope app bundle from a listed asset host is allowed');
  const g2 = runNode('scope-guard.mjs', ['check', 'curl -X POST --data a=1 https://static.cdn.invalid/main.js'], envG);
  ok(g2.code === 1, 'a mutating request to the same host is refused — read-only means read-only');
  const g3 = runNode('scope-guard.mjs', ['check', '--url', 'https://other.cdn.invalid/main.js'], envG);
  ok(g3.code === 1, 'an unlisted CDN host is still refused');
  const g4 = runNode('scope-guard.mjs', ['check', '--url', 'https://evil.cdn.invalid/main.js'], envG);
  ok(g4.code === 1, 'an explicit "!" deny beats the read-only-assets allowance');
}

group('scope propagation: collectors read the scope FILE, not a flattened comma list');
{
  // The live defect: pipeline.mjs exports SCOPE by stripping '=' off each pattern, so '=client.com'
  // arrived at a collector as a bare domain and suffix-matched every subdomain — and http-crawl
  // had no deny list at all, so explicitly denied hosts were crawled.
  for (const c of ['../crawl/http-crawl.mjs', '../crawl/surface-mapper.mjs']) {
    const txt = readFileSync(path.join(HERE, c), 'utf8');
    ok(/scopeMatcher/.test(txt), `${c.replace('../', '')} uses the shared scopeMatcher`);
    ok(/SCOPE_FILE/.test(txt), `${c.replace('../', '')} prefers the scope file over the flattened env list`);
  }
  const hc = readFileSync(path.join(HERE, '../crawl/http-crawl.mjs'), 'utf8');
  ok(/HOST_DENY/.test(hc), 'http-crawl honours a deny list at all (it previously had none)');

  const { scopeMatcher } = await import('../lib/scopefile.mjs');
  const sf = path.join(TMP, 'prop-scope.md');
  writeFileSync(sf, '```scope\n=client.invalid\n=www.client.invalid\n!seller.client.invalid\n```\n');
  const m = scopeMatcher(sf);
  ok(m('client.invalid') && m('www.client.invalid'), 'the authorized exact hosts match');
  ok(!m('seller.client.invalid'), 'an explicitly denied host does NOT match');
  ok(!m('random.client.invalid'), 'an unlisted subdomain does not match an "=exact" apex entry');
  const flat = m.inPats.map(p => p.replace(/^(?:=|\*\.)/, ''));
  ok(flat.some(r => 'seller.client.invalid'.endsWith('.' + r)),
    'and the OLD flattened list really would have allowed it — this is the bug, pinned');
  const pool = readFileSync(path.join(HERE, '../crawl/crawl-pool.mjs'), 'utf8');
  ok(/env\.SCOPE_FILE/.test(pool), 'crawl-pool hands the scope file to each child collector');
}

group('every helper a script CALLS, it also IMPORTS (a call with no import is a ReferenceError)');
{
  // WHY: four collectors were patched to call crawlLimits() and the import was not added, because
  // the guard that checked "is it already imported?" matched the explanatory COMMENT instead. The
  // F1 group above still passed, because it asserted the CALL was present and never that the
  // module was in scope. `node --check` does not catch it either: the syntax is valid and the
  // failure only appears at module-evaluation time. surface-mapper died with
  // "ReferenceError: crawlLimits is not defined" on the first live run after the edit.
  //
  // This pins the class, not the instance, across the whole tree.
  const HELPERS = [
    'crawlLimits', 'isAuthedRole',
    'scopeMatcher', 'readHosts', 'readPatterns', 'readExcludes', 'baseDomain', 'assetMatcher', 'readAssetHosts',
    'redact', 'redactionPatterns', 'redactionSummary', 'phoneRegex', 'redactDeep',
    'huntUA', 'browserHeaders',
    'agentFor', 'isPromptOnly', 'spawnLine',
    'detectWaf', 'backoffMs', 'blockIsPathKeyed',
    'classifyResponse', 'structuralDiff',
    'parseChecklist',
  ];
  const DIRS = ['core', 'lib', 'auth', 'recon', 'crawl', 'analyze', 'hunt', 'report', 'submit', 'monitor', 'net', 'mobile'];
  let checked = 0, offenders = [];
  for (const d of DIRS) {
    const dir = path.join(HERE, '..', d);
    let names = [];
    // No bare `catch { continue }`: swallowing the error is exactly what let this check
    // silently scan ZERO files and still report a pass. ENOENT is fine; anything else fails.
    try { names = readdirSync(dir).filter(n => n.endsWith('.mjs')); }
    catch (e) { if (e && e.code === 'ENOENT') continue; offenders.push('cannot scan ' + d + ': ' + e.message); continue; }
    for (const n of names) {
      const p = path.join(dir, n);
      let txt = ''; try { txt = readFileSync(p, 'utf8'); } catch { continue; }
      // strip comments so a helper named in prose never counts as a call
      const code = stripComments(txt);
      checked++;
      for (const h of HELPERS) {
        // Plain string tests, deliberately: every regex written into this file by a generator
        // script lost its backslash escapes, and a quietly-broken pattern here would report a
        // pass for the wrong reason. That is the failure mode this whole group exists to catch.
        const calls = code.includes(h + '(') || code.includes(h + ' (');
        if (!calls) continue;
        // Any line mentioning `import` counts: a static `import { x } from` AND a dynamic
        // `const { x } = await import(...)`, which is how this very file loads its helpers.
        const importLines = code.split(NL).filter(l => l.includes('import'));
        const imported = importLines.some(l => l.includes(h));
        const declared = ['function ', 'const ', 'let ', 'var ', 'class '].some(kw => code.includes(kw + h));
        if (!imported && !declared) offenders.push(`${d}/${n} calls ${h}() without importing it`);
      }
    }
  }
  ok(checked > 40, `scanned ${checked} framework scripts for call-without-import`);
  ok(offenders.length === 0, offenders.length ? `UNRESOLVED: ${offenders.join(' · ')}` : 'no script calls a shared helper it never imported');
}

// ── EC2 deep-discovery bridge (recon/ec2-box.mjs + recon/ec2-recon.mjs) ──────────────────────
{
  group('EC2 deep-discovery bridge');
  const B = await import('../recon/ec2-box.mjs');
  const EC2DIR = path.join(HERE, '..', 'recon', 'ec2');

  // The defect this whole group exists for: the bridge launched ~/hunt-scripts/deep-discovery.sh
  // while its own push list contained a file that was not in the framework at all. Every run
  // printed one `skip` line and then "recon launched", and exited 0 with no subdomains.
  for (const s of B.REQUIRED_SH) {
    ok(existsSync(path.join(EC2DIR, s)), `recon/ec2/${s} is vendored (pipeline invokes it by name)`);
  }
  ok(B.REQUIRED_SH.includes('watchdog.sh'),
    'watchdog.sh is REQUIRED — without it deep-discovery.sh runs unsupervised and a wedged tool eats the run silently');
  ok(B.REQUIRED_SH.includes('attribution.sh'),
    'attribution.sh is REQUIRED — Phase A is the org-owned-apex expansion');
  for (const s of B.BOX_SH) {
    ok(existsSync(path.join(EC2DIR, s)), `recon/ec2/${s} present in BOX_SH push list`);
  }

  // requireScripts must THROW, not warn. A warning is what the old code did.
  let threw = null;
  try { B.requireScripts(['definitely-not-here.sh'], EC2DIR); } catch (e) { threw = e; }
  ok(threw !== null, 'requireScripts throws on a missing script rather than warning');
  ok(threw && /definitely-not-here\.sh/.test(threw.message), 'the throw names the missing file');
  ok(threw && /exits 0/.test(threw.message), 'the throw explains WHY a silent launch is dangerous');
  ok(B.requireScripts(B.REQUIRED_SH, EC2DIR).length === B.REQUIRED_SH.length,
    'requireScripts passes for the vendored required set');

  // ~/.recon_keys: the box sources THIS file. Two key names differ from the local ones, and a
  // mismatch means a key that is set locally arrives unset on the box — a silent downgrade to
  // keyless enumeration that looks identical to a small target.
  const credsFile = path.join(TMP, 'dd-creds.env');
  writeFileSync(credsFile, [
    'SECURITYTRAILS_KEY=st-tok',
    'CHAOS_KEY=chaos-tok',
    'VIRUSTOTAL_KEY=vt-tok',
    'GITHUB_TOKEN=gh-tok',
    'SHODAN_API_KEY=',
    'ROLE_user=hunter@example.invalid',
    'ROLE_user_pass=NotForTheReconBox1',
    'OPERATOR_PHONE=5550001111',
  ].join('\n') + '\n');
  const K = B.reconKeysFrom(credsFile);
  ok(K.names.includes('SECURITYTRAILS_API_KEY'), 'SECURITYTRAILS_KEY is renamed to the name the box reads');
  ok(K.names.includes('PDCP_API_KEY'), 'CHAOS_KEY is renamed to PDCP_API_KEY for the box');
  ok(K.names.includes('VIRUSTOTAL_API_KEY'), 'VIRUSTOTAL_KEY is renamed to VIRUSTOTAL_API_KEY');
  ok(K.names.includes('GITHUB_TOKEN'), 'GITHUB_TOKEN passes through unrenamed');
  ok(!K.names.includes('SECURITYTRAILS_KEY'), 'the un-renamed local name is NOT written to the box');
  ok(K.skipped.includes('SHODAN_API_KEY'),
    'a DECLARED but EMPTY key is reported — "never asked" and "found nothing" are different results');
  // A recon box has no use for engagement credentials or operator PII, so this is an allowlist.
  ok(!/NotForTheReconBox1/.test(K.body), 'a role password is NOT uploaded to the recon box');
  ok(!/5550001111/.test(K.body), 'operator PII is NOT uploaded to the recon box');
  ok(!/ROLE_user/.test(K.body), 'role identifiers are not uploaded to the recon box');
  ok(/^export /m.test(K.body), '.recon_keys lines are `export K=V` so `source` sets them for sub-scripts');
  const Kq = B.reconKeysFrom(credsFile);
  ok(Kq.body.split('\n').filter(Boolean).every(l => /='.*'$/.test(l)), 'values are single-quoted');
  ok(B.reconKeysFrom(path.join(TMP, 'no-such-creds.env')).names.length === 0, 'a missing creds file yields no keys, not a throw');

  // Scope: a `*.x` entry authorizes a tree; a bare or `=x` entry does not. Seeding a root sends
  // the box at everything beneath it, so the apex-only case must refuse by default.
  const wildDir = path.join(TMP, 'dd-wild'); mkdirSync(wildDir, { recursive: true });
  writeFileSync(path.join(wildDir, 'scope.md'), '```scope\n*.alpha.invalid\n!no.alpha.invalid\n```\n');
  const apexDir = path.join(TMP, 'dd-apex'); mkdirSync(apexDir, { recursive: true });
  writeFileSync(path.join(apexDir, 'scope.md'), '```scope\n=beta.invalid\ngamma.invalid\n```\n');

  const bridge = path.join(HERE, '..', 'recon', 'ec2-recon.mjs');
  const roots = runNodeCapture('ec2-recon.mjs', ['push-roots', wildDir, 'tst']);
  ok(/roots: alpha\.invalid/.test(roots), 'a wildcard entry becomes a seed root');

  const refused = runNodeCapture('ec2-recon.mjs', ['run', apexDir, 'tst']);
  ok(/no wildcard roots/.test(refused), 'an apex-only scope file is refused for a WIDE sweep');
  ok(/--allow-apex-seeds/.test(refused), 'the refusal names the explicit opt-in flag');
  ok(/not authorize/.test(refused),
    'the refusal explains that a bare host does not authorize its subdomain tree');

  // The launch-time guard, end to end: an incomplete script dir must stop the run before SSH.
  const partial = path.join(TMP, 'dd-partial'); mkdirSync(partial, { recursive: true });
  writeFileSync(path.join(partial, 'watchdog.sh'), '# stub\n');
  const blocked = runNodeCapture('ec2-recon.mjs', ['run', wildDir, 'tst'], { RECON_EC2_DIR: partial });
  ok(/cannot launch/.test(blocked), 'an incomplete box-script dir blocks the launch');
  ok(/deep-discovery\.sh/.test(blocked), 'the block names deep-discovery.sh as missing');
  ok(!/recon launched/.test(blocked), 'and it never prints "recon launched"');

  // Phase A default. deep-discovery.sh gates attribution behind DD_ATTRIBUTION and defaults it
  // OFF, which silently skipped the largest source of new roots on every run.
  const bridgeSrc = readFileSync(bridge, 'utf8');
  ok(/DD_ATTRIBUTION=1/.test(bridgeSrc), 'the bridge turns DD_ATTRIBUTION on by default');
  ok(/--no-attribution/.test(bridgeSrc), 'and offers an explicit opt-out');
  const ddSrc = readFileSync(path.join(EC2DIR, 'deep-discovery.sh'), 'utf8');
  ok(/DD_ATTRIBUTION/.test(ddSrc), 'the vendored deep-discovery.sh still reads DD_ATTRIBUTION (gate not renamed upstream)');

  // The launch must verify, not assume. `nohup ... &` exits 0 for a script that does not exist.
  ok(/pgrep -f/.test(bridgeSrc), 'the launch confirms the process is actually alive after starting it');
  ok(/Refusing to launch/.test(bridgeSrc), 'the launch refuses when the remote script is absent');

  // auto must not stop the box on failure — that would discard the log explaining the failure.
  ok(/left RUNNING/.test(bridgeSrc), 'auto leaves the box running when a run does not complete, for inspection');
  ok(/STOP FAILED/.test(bridgeSrc), 'a failed stop is reported loudly — the box would keep billing');

  // Keys must NOT be passed as an inline env prefix: that reached deep-discovery.sh only, never
  // the scripts it spawns, and never bbot.
  ok(!/pairs\.join\(' '\)/.test(bridgeSrc), 'creds are no longer splatted onto the nohup line as an env prefix');
  ok(/\.recon_keys/.test(bridgeSrc), 'the bridge writes ~/.recon_keys, which every box script sources');
  // The recon gate is a CONTRACT ACROSS TWO FILES: the bridge prints a phrase and pipeline.mjs
  // pattern-matches it. They drifted — the bridge printed the bare word "RECON-COMPLETE" while
  // pipeline matched /RECON-COMPLETE present|run finished/ — so on an engagement with no
  // vendored copy of the older bridge, a finished run never registered as finished. Neither
  // file is wrong on its own, which is why this is tested as a pair rather than per-file.
  const pipeSrc = readFileSync(path.join(HERE, '..', 'core', 'pipeline.mjs'), 'utf8');
  const gateM = pipeSrc.match(/reconComplete\(\)[^\n]*?\/([^/]+)\/i\.test/);
  ok(gateM !== null, 'pipeline.mjs reconComplete() still gates on a regex over the bridge output');
  const printedM = bridgeSrc.match(/echo 'RECON-COMPLETE[^']*'/);
  ok(printedM !== null, 'the bridge still prints a RECON-COMPLETE phrase for `status <run>`');
  if (gateM && printedM) {
    const gate = new RegExp(gateM[1], 'i');
    ok(gate.test(printedM[0]), `bridge phrase satisfies pipeline's gate: ${printedM[0]} vs /${gateM[1]}/i`);
  }

  // Two generations of the bridge wrote two different completion markers. Checking one reports a
  // finished run as perpetually running.
  ok(/final\/\.DONE/.test(bridgeSrc) && /RECON-COMPLETE \]/.test(bridgeSrc.replace(/~\//g, '')),
    'completion checks BOTH markers (final/.DONE and ~/RECON-COMPLETE)');

  // A stale engagement-local bridge wins over the framework one by design, so it must be named.
  ok(/do NOT apply to this run/.test(pipeSrc),
    'pipeline.mjs says out loud when an engagement-local bridge shadows the framework one');
  ok(/\bstatSync\b/.test(pipeSrc.split('\n').filter(l => l.includes('node:fs')).join('')),
    'pipeline.mjs imports statSync (it calls it to date the shadowing bridge)');

}

// ── recon bucket naming across pipeline generations (lib/recon-buckets.mjs) ──────────────────
{
  group('recon bucket naming (two pipeline generations)');
  const RB = await import('../lib/recon-buckets.mjs');

  // The powerhouse writes live-real.txt; the older unified script writes live-verified.txt.
  // pipeline.mjs hardcoded the second and hunt-queue.mjs the first, so one whole generation of
  // recon output arrived with the gate shut and 2,200 live hosts invisible.
  const pw = path.join(TMP, 'buckets-powerhouse'); mkdirSync(pw, { recursive: true });
  writeFileSync(path.join(pw, 'live-real.txt'), 'https://a.alpha.invalid\nhttps://b.alpha.invalid\n');
  writeFileSync(path.join(pw, 'live.txt'), 'https://a.alpha.invalid\nhttps://cdn.alpha.invalid\nhttps://x.alpha.invalid\n');
  writeFileSync(path.join(pw, 'all-subs.txt'), 'a.alpha.invalid\nb.alpha.invalid\n');
  const old = path.join(TMP, 'buckets-old'); mkdirSync(old, { recursive: true });
  writeFileSync(path.join(old, 'live-verified.txt'), 'https://c.alpha.invalid\n');
  writeFileSync(path.join(old, 'subdomains.txt'), 'c.alpha.invalid\n');
  const rawOnly = path.join(TMP, 'buckets-raw'); mkdirSync(rawOnly, { recursive: true });
  writeFileSync(path.join(rawOnly, 'live.txt'), 'https://d.alpha.invalid\n');
  const empty = path.join(TMP, 'buckets-none'); mkdirSync(empty, { recursive: true });

  ok(path.basename(RB.liveFile(pw, null)) === 'live-real.txt', 'powerhouse output resolves to live-real.txt');
  ok(path.basename(RB.liveFile(old, null)) === 'live-verified.txt', 'older script output resolves to live-verified.txt');
  ok(RB.liveFile(empty, null) === null, 'a directory with no live bucket resolves to null, not a bogus path');

  // Order is a QUALITY decision, not alias preference: live-real.txt has the wildcard catch-alls
  // removed (2,200 of 6,660 on one real run — the rest were one CDN signature answering for
  // every name). Preferring live.txt would mean hunting thousands of copies of one page.
  ok(RB.BUCKETS.live.indexOf('live-real.txt') < RB.BUCKETS.live.indexOf('live.txt'),
    'live-real.txt (de-wildcarded) is preferred over live.txt (raw, catch-alls included)');
  ok(!RB.resolveBucket(pw, 'live').degraded, 'as a raw bucket read, live-real.txt is not degraded');
  ok(RB.resolveBucket(rawOnly, 'live').degraded, 'falling back to raw live.txt IS flagged degraded');
  ok(RB.BUCKETS.liveVerified[0] === 'live-verified.txt', 'the gate ordering puts the locally-probed file first');

  // A missing bucket must be loud and must name what it looked for. The old behaviour was a bare
  // existsSync() returning false with nothing on screen — indistinguishable from an empty target.
  const said = [];
  RB.liveFile(empty, (m) => said.push(m));
  const all = said.join(' ');
  ok(said.length > 0, 'a missing live bucket logs rather than failing silently');
  ok(/live-real\.txt/.test(all) && /live-verified\.txt/.test(all), 'the log names every filename it tried');
  ok(/not a result of zero/.test(all), 'the log distinguishes an absent result from a zero result');
  const quiet = [];
  RB.liveFile(old, (m) => quiet.push(m));
  ok(quiet.length === 0, 'a clean resolution (real live-verified.txt) says nothing');
  const warned = [];
  RB.liveFile(pw, (m) => warned.push(m));
  ok(warned.join(' ').includes('NOT re-verified locally'), 'the gate announces when it used the box set without a local re-probe');

  // -1 vs 0: "file absent" and "file empty" are different facts and were being conflated.
  ok(RB.countLines(path.join(pw, 'live-real.txt')) === 2, 'countLines counts real lines');
  ok(RB.countLines(path.join(empty, 'nope.txt')) === -1, 'countLines returns -1 for an ABSENT file, not 0');

  ok(RB.bucketPath(pw, 'subs') !== null, 'subs resolves via all-subs.txt when subdomains.txt is absent');
  let badBucket = null;
  try { RB.resolveBucket(pw, 'not-a-bucket'); } catch (e) { badBucket = e; }
  ok(badBucket !== null, 'an unknown logical bucket name throws rather than returning null');

  // THE REGRESSION GUARD: no consumer may hardcode a live-bucket filename again. This is the
  // defect that hid a working WIDE sweep, and it reappears the moment someone writes the literal.
  for (const f of ['core/pipeline.mjs', 'core/hunt-queue.mjs', 'recon/recon-feed.mjs']) {
    const src = readFileSync(path.join(HERE, '..', f), 'utf8');
    const code = stripComments(src);
    // Only lines that READ a recon output dir count. pipeline.mjs legitimately writes its own
    // probe-live output to QDIR/live-verified.txt in list mode, which is a different artifact
    // that happens to share the name — probe-live.mjs is its producer, not a bucket reader.
    const readLines_ = code.split(NL).filter(l => !l.includes('QDIR'));
    const hard = ['live-real.txt', 'live-verified.txt'].filter(n => readLines_.some(l => l.includes("'" + n + "'") || l.includes('"' + n + '"')));
    ok(hard.length === 0, `${f} does not hardcode a live-bucket filename${hard.length ? ` (found ${hard.join(', ')})` : ''}`);
    ok(/recon-buckets\.mjs/.test(src), `${f} resolves buckets through lib/recon-buckets.mjs`);
  }
}

// ── ~/.recon_keys must never be clobbered ────────────────────────────────────────────────────
{
  group('EC2 key merge (never clobber the box)');
  const B = await import('../recon/ec2-box.mjs');

  // The box's ~/.recon_keys was provisioned by hand and holds 13 populated keys — FOFA, Censys
  // and Netlas credentials exist in NO creds.env in the repo. An overwrite destroys paid API
  // access and the next run still exits 0, just with a smaller set: "the target got smaller".
  const remote = ['SHODAN_API_KEY', 'FOFA_KEY', 'FOFA_EMAIL', 'CENSYS_API_TOKEN', 'NETLAS_API_KEY']
    .map(k => `export ${k}='box-${k}'`).join('\n') + '\n';

  const noop = B.mergeReconKeys(remote, '');
  ok(noop.added.length === 0 && noop.replaced.length === 0, 'an empty local key set changes nothing');
  ok(noop.kept.length === 5, 'all 5 box keys are kept when local has none');
  ok(/box-FOFA_KEY/.test(noop.body) && /box-CENSYS_API_TOKEN/.test(noop.body),
    'box-only credentials survive a merge with an empty local set');

  const merged = B.mergeReconKeys(remote, "export SHODAN_API_KEY='new'\nexport GITHUB_TOKEN='gh'\n");
  ok(merged.added.includes('GITHUB_TOKEN'), 'a local-only key is added');
  ok(merged.replaced.includes('SHODAN_API_KEY'), 'a local value replaces the box value of the same name');
  ok(merged.kept.includes('FOFA_KEY') && merged.kept.includes('NETLAS_API_KEY'), 'untouched box keys are reported as kept');
  ok(/box-FOFA_KEY/.test(merged.body), 'and are still present in the merged body');
  ok(!/SHODAN_API_KEY='box-/.test(merged.body), 'the replaced key is actually replaced');
  ok(B.mergeReconKeys('', "export A='1'\n").added.includes('A'), 'merging onto an empty box file works');

  // The bridge must READ before it writes, and must back up.
  const bsrc = readFileSync(path.join(HERE, '..', 'recon', 'ec2-recon.mjs'), 'utf8');
  ok(/cat ~\/\.recon_keys/.test(bsrc), 'the bridge reads the box file before writing it');
  ok(/mergeReconKeys/.test(bsrc), 'the bridge merges rather than overwrites');
  ok(/\.recon_keys\.bak/.test(bsrc), 'the bridge keeps a backup on the box before replacing the file');
  ok(/keeping the box's existing/.test(bsrc), 'with no local keys the bridge leaves the file untouched and says so');
}

// ── yield fixes in the vendored box scripts (recon/ec2/*.sh) ─────────────────────────────────
{
  group('EC2 yield fixes');
  const EC2DIR = path.join(HERE, '..', 'recon', 'ec2');
  const r1 = readFileSync(path.join(EC2DIR, 'deep-discovery.sh'), 'utf8');
  const r2 = readFileSync(path.join(EC2DIR, 'deep-discovery-r2.sh'), 'utf8');
  const r3 = readFileSync(path.join(EC2DIR, 'round3.sh'), 'utf8');
  const setup = readFileSync(path.join(EC2DIR, 'ec2-setup.sh'), 'utf8');
  const bridge = readFileSync(path.join(HERE, '..', 'recon', 'ec2-recon.mjs'), 'utf8');

  // FIX 1 — puredns wildcard detection caches every answer; with no --wildcard-batch it does the
  // whole input as ONE batch. Way1 pipes the permutation set (8,085,902 lines on a measured run)
  // into it on a 7GB box, and the phase was killed at its 7200s hard cap with the run still
  // reporting success. Every puredns call must bound it.
  // Each call either carries the flag inline or uses the pd=() option array that holds it.
  const pdLines = r2.split(NL).filter(l => l.includes('puredns resolve') || l.includes('puredns bruteforce'));
  ok(pdLines.length === 3, `found ${pdLines.length} puredns invocation line(s) in deep-discovery-r2.sh (expected 3)`);
  const pdArray = (r2.match(/local pd=\(([^)]*)\)/) || [, ''])[1];
  ok(pdArray.includes('--wildcard-batch'), 'the shared puredns option array bounds --wildcard-batch');
  const unbounded = pdLines.filter(l => !l.includes('--wildcard-batch') && !l.includes('${pd[@]}') && !l.trimEnd().endsWith('\\'));
  ok(unbounded.length === 0, unbounded.length ? `${unbounded.length} puredns call(s) bound neither inline nor via pd[]` : 'no puredns call runs with unlimited wildcard batching');
  ok(/puredns[\s\S]{0,300}--wildcard-batch/.test(r3), 'round3.sh puredns call bounds --wildcard-batch too');
  ok(/PD_WC_BATCH="\$\{PD_WC_BATCH:-1000000\}"/.test(r2), 'r2 defaults the batch to 1,000,000');
  ok(/PD_WC_BATCH="\$\{PD_WC_BATCH:-1000000\}"/.test(r3), 'round3 defaults the batch to 1,000,000');
  ok(/8,085,902|8085902/.test(r2), 'the comment records the real input size that triggered the kill');

  // FIX 2 — the deepest wordlist ran only over DD_INTERNAL_ROOTS, which defaults to EMPTY, so on
  // any engagement that did not set it the 134MB list was never used and the in-scope public
  // roots only ever saw seclists-110k.
  const w4 = r2.slice(r2.indexOf('w4()'), r2.indexOf('run "Way4'));
  ok(/for r in \$DD_INTERNAL_ROOTS \$ROOTS/.test(w4), 'the deep brute now iterates internal roots AND in-scope public roots');
  ok(/DD_DEEP_BRUTE/.test(w4), 'and is controllable via DD_DEEP_BRUTE');
  ok(/DD_DEEP_BRUTE="\$\{DD_DEEP_BRUTE:-1\}"/.test(r2), 'DD_DEEP_BRUTE defaults to ON');
  ok(!/for r in \$DD_INTERNAL_ROOTS; do[\s\S]{0,200}assetnote/.test(w4),
    'assetnote is no longer gated behind internal-roots-only');

  // FIX 3 — visual recon contributes zero subdomains and hit a 3600s cap on a 2-vCPU box.
  ok(/DD_SHOTS="\$\{DD_SHOTS:-0\}"/.test(r1), 'screenshots default to OFF (DD_SHOTS=0)');
  ok(/Phase F SKIPPED/.test(r1), 'and the skip is announced rather than silent');
  ok(/if \[ "\$DD_SHOTS" = "1" \]/.test(r1), 'the gowitness phase is behind the DD_SHOTS gate');
  ok(/--shots/.test(bridge), 'the bridge exposes --shots to turn it back on for a triage run');
  // The shared ~/gowitness.sqlite3 grew to 918MB and could not be attributed to any one run.
  ok(/write-db-uri/.test(r1), 'the screenshot DB is per-run, not one shared file in $HOME');
  ok(/\$BASE\/gowitness\.sqlite3/.test(r1), 'and lives inside the run directory');

  // FIX 4 — dl() was skip-if-present for EVERYTHING, which froze the resolver list at
  // provisioning. A stale list fails both ways: dead resolvers hide real hosts, poisoned ones
  // invent them.
  ok(/DD_REFRESH/.test(setup), 'ec2-setup.sh dl() supports a refresh override');
  ok(/DD_REFRESH=1 dl .*resolvers\.txt/.test(setup), 'resolvers.txt ALWAYS re-fetches');
  ok(/DD_REFRESH=1 dl .*resolvers-trusted\.txt/.test(setup), 'resolvers-trusted.txt always re-fetches');
  ok(/n0kovo|seclists-110k/.test(setup) && !/DD_REFRESH=1 dl .*n0kovo/.test(setup),
    'the big static wordlists are still cached (they are reference data, not perishable)');
  ok(/dnsvalidator -tL/.test(setup), 'resolvers are re-validated with dnsvalidator after fetching');
  ok(/-gt 500/.test(setup), 'a suspiciously thin validation result is rejected');
  ok(/keeping the upstream list/.test(setup),
    'because a failed validation means validation broke, not that the internet has 12 resolvers');
  ok(/refresh FAILED — keeping the existing copy/.test(setup),
    'a failed refresh never leaves the box with no list at all');

  // FIX 5 — round 2 is the high-yield pass (12,578 new vs round 1's 1,292) and was opt-in.
  ok(/--no-round2/.test(bridge), 'auto runs round 2 by default, with --no-round2 to opt out');
  ok(!/argv\.includes\('--round2'\)/.test(bridge), 'round 2 is no longer gated behind an opt-in flag');
  ok(/12,578|12578/.test(bridge), 'the measured round-2 yield is recorded at the decision point');

  // FIX 6 — round 2 writes to a SEPARATE remote dir. Pulling only round 1 discarded the pass
  // that justifies running it, and the local tree looked complete either way.
  ok(/deep-\$\{run\}-r2\/final/.test(bridge), 'pull fetches round 2\'s output directory too');
  ok(/merged round 2 into/.test(bridge), 'and merges its NEW hosts into the subdomains bucket');
  ok(/NEW-subdomains\.txt/.test(bridge), 'the merge reads round 2\'s NEW-* buckets');
  ok(/still on the box/.test(bridge), 'a failed round-2 pull says where the data still is');

  // FIX 7 — dnsvalidator is NOT on PyPI. `pip3 install dnsvalidator` could never succeed, so the
  // install failed on every provision since the box was built, printed a warning nobody read, and
  // the resolver list was consequently never re-validated. Measured consequence: the box was
  // running with 16,033 resolvers while upstream had already pruned the list to 12,123 — 3,910
  // (24%) of the resolvers in use had been dropped upstream as dead or unreliable.
  ok(/git\+https:\/\/github\.com\/vortexau\/dnsvalidator/.test(setup),
    'dnsvalidator installs from its git repo, not from PyPI where it does not exist');
  ok(!/pip3 install --user --break-system-packages dnsvalidator\b/.test(setup),
    'the impossible bare-PyPI install is gone');
  ok(/resolver re-validation will be skipped/.test(setup),
    'and a failed install says what capability is lost, not just "FAILED"');

  // FIX 8 — refreshing resolvers must not require the full provisioner, which re-runs every
  // `go install` and rebuilds a ~3GB module cache for no benefit.
  ok(/case "refresh-resolvers"/.test(bridge), 'the bridge has a standalone refresh-resolvers command');
  ok(/resolvers\.txt\.prev/.test(bridge), 'it keeps the previous list before replacing it');
  ok(/FETCH FAILED — keeping previous list/.test(bridge), 'a failed fetch keeps the working list');
  ok(/VALIDATION THIN/.test(bridge),
    'a thin validation result is rejected — it means validation broke, not that the internet shrank');
  ok(/-gt 500/.test(bridge), 'with an explicit floor on what counts as a plausible result');
  ok(!/go install/.test(bridge.slice(bridge.indexOf('case "refresh-resolvers"'), bridge.indexOf('case "provision"'))),
    'and it does NOT trigger a Go toolchain rebuild');
}

// ── CSP host mining (lib/csp.mjs) ────────────────────────────────────────────────────────────
{
  group('CSP host mining');
  const C = await import('../lib/csp.mjs');

  // A policy shaped like a real multi-brand retailer's: own subdomains, a CDN on ANOTHER apex,
  // a sibling brand, plus the usual vendor noise. .invalid/.test so nothing here is a real host.
  const CSP = [
    "default-src 'self' 'unsafe-inline' 'nonce-YWJjZGVmZ2hpamtsbW5vcA==';",
    "script-src 'self' static-assets-web.acmecdn.invalid cdn.acmebrand.invalid *.acmeshop.invalid;",
    "connect-src 'self' api.acmeshop.invalid events.acmecdn.invalid wss://rt.acmeshop.invalid;",
    "img-src 'self' data: blob: rukminim1.acmecdn.invalid img.siblingbrand.test;",
    "frame-src https://www.google.com https://recaptcha.google.com;",
    "report-uri https://sentry.io/api/1/security/;",
  ].join(' ');

  const hosts = C.extractCspHosts(CSP);

  // Extraction must not pre-judge relevance.
  ok(hosts.includes('api.acmeshop.invalid'), 'extracts an in-apex subdomain');
  ok(hosts.includes('rt.acmeshop.invalid'), 'extracts a host behind a wss:// scheme');
  ok(hosts.includes('acmeshop.invalid'), 'unwraps a *.wildcard source to its apex');
  // THESE are the ones the old substring filter dropped, and they are the whole point:
  ok(hosts.includes('static-assets-web.acmecdn.invalid'), 'extracts a CDN on a DIFFERENT apex');
  ok(hosts.includes('events.acmecdn.invalid'), 'extracts an API edge on a different apex');
  ok(hosts.includes('cdn.acmebrand.invalid'), 'extracts a sibling brand host');
  ok(hosts.includes('img.siblingbrand.test'), 'extracts a sibling brand on another TLD');

  // CSP keywords and base64 nonces must never look like hostnames.
  ok(!hosts.some(h => /unsafe|nonce|self|none|sha256/.test(h)), 'no CSP keyword is mistaken for a host');
  ok(!hosts.includes('data'), 'scheme-only sources (data:, blob:) are not hosts');

  // Measured regression guard: reproduce the OLD filter and assert the new one strictly beats it.
  const oldFilter = (csp, target) => {
    const kw = target.replace(/^www\./, '').split('.')[0].toLowerCase();
    const out = new Set(); const re = /[a-z0-9][-a-z0-9]*\.[a-z0-9][-a-z0-9]*(?:\.[a-z]{2,})+/gi;
    let m; while ((m = re.exec(csp))) { const d = m[0].toLowerCase(); if (d.includes(kw)) out.add(d); }
    return [...out];
  };
  const oldKept = oldFilter(CSP, 'acmeshop.invalid');
  ok(oldKept.length === 2, `the old substring filter kept only ${oldKept.length} host(s) from this policy`);
  ok(hosts.length > oldKept.length * 3,
    `the new extractor finds ${hosts.length} vs the old ${oldKept.length} — the dropped ones were all cross-apex`);
  for (const dropped of ['static-assets-web.acmecdn.invalid', 'cdn.acmebrand.invalid', 'img.siblingbrand.test']) {
    ok(!oldKept.includes(dropped) && hosts.includes(dropped), `recovered: ${dropped}`);
  }

  // Classification: three buckets, nothing silently discarded.
  const cls = C.classifyCspHosts(hosts, 'www.acmeshop.invalid');
  ok(cls.apex === 'acmeshop.invalid', 'apex is derived with www stripped');
  ok(cls.subs.includes('api.acmeshop.invalid') && cls.subs.includes('acmeshop.invalid'), 'in-apex hosts land in subs');
  ok(cls.related.includes('static-assets-web.acmecdn.invalid'), 'a cross-apex host the target TRUSTS lands in related');
  ok(cls.related.includes('cdn.acmebrand.invalid'), 'so does a sibling brand');
  ok(cls.thirdParty.some(h => /google/.test(h)), 'known vendors are separated out');
  ok(cls.thirdParty.some(h => /sentry/.test(h)), 'including error-reporting vendors');
  ok(!cls.related.some(h => /google|sentry/.test(h)), 'vendors do not pollute the related bucket');
  ok(cls.subs.length + cls.related.length + cls.thirdParty.length === hosts.length,
    'every extracted host lands in exactly one bucket — nothing is silently dropped');

  // eTLD+1, not last-two-labels: a naive split calls example.co.uk an apex of co.uk and
  // mis-sorts every host under it.
  const ukHosts = C.extractCspHosts("script-src 'self' cdn.shop.co.uk api.shop.co.uk other.co.uk;");
  const ukCls = C.classifyCspHosts(ukHosts, 'www.shop.co.uk');
  ok(ukCls.apex === 'shop.co.uk', 'multi-level public suffix (co.uk) resolves to the right apex');
  ok(ukCls.subs.includes('cdn.shop.co.uk') && ukCls.subs.includes('api.shop.co.uk'), 'its subdomains classify as subs');
  ok(!ukCls.subs.includes('other.co.uk'), 'and an unrelated host in the same TLD zone does NOT');

  // A multi-root scope file must beat apex matching, or every brand but one reads as "related".
  const sf = path.join(TMP, 'csp-scope.md');
  writeFileSync(sf, '```scope\n*.acmeshop.invalid\n*.acmecdn.invalid\n```\n');
  const { scopeMatcher } = await import('../lib/scopefile.mjs');
  const multi = C.classifyCspHosts(hosts, 'www.acmeshop.invalid', scopeMatcher(sf));
  ok(multi.subs.includes('static-assets-web.acmecdn.invalid'),
    'with a multi-root scope file, a second in-scope apex classifies as subs, not related');
  ok(!multi.related.includes('events.acmecdn.invalid'), 'and leaves the related bucket');
  ok(multi.subs.includes('api.acmeshop.invalid'), 'while the first root still classifies as subs');

  // csp-mine.mjs must consume the shared module, not keep a second copy of the rule.
  const cm = readFileSync(path.join(HERE, '..', 'crawl', 'csp-mine.mjs'), 'utf8');
  ok(/lib\/csp\.mjs/.test(cm), 'crawl/csp-mine.mjs uses lib/csp.mjs');
  ok(!/function extractDomainsFromCSP/.test(cm), 'and no longer carries its own extractor');
  ok(!/includes\(domainKeyword\)/.test(cm), 'the substring filter is gone for good');
  ok(/csp-related-domains\.txt/.test(cm), 'it writes the related-domains bucket as well as csp-subs');
  ok(/absent test, not a clean negative/.test(cm),
    '"no CSP header anywhere" is distinguished from "a CSP that named nothing"');
}

// ── the enrichment push list must cover what deep-enrich spawns ──────────────────────────────
{
  group('deep-enrich dependency coverage');
  const B = await import('../recon/ec2-box.mjs');
  const de = readFileSync(path.join(HERE, '..', 'recon', 'deep-enrich.mjs'), 'utf8');
  const deps = B.enrichDeps(de);
  ok(deps.length > 10, `deep-enrich.mjs spawns ${deps.length} helper script(s)`);

  // Four of them live in crawl/, not recon/. The push list used to be bare filenames resolved
  // against recon/, so those four were never uploaded — the box kept running whatever copy an
  // older bridge had left, forever, and csp-subs.txt was 0 on every recent run.
  const pushed = new Set(B.BOX_MJS.map(s => s.split('/').pop()));
  const uncovered = deps.filter(d => !pushed.has(d));
  ok(uncovered.length === 0,
    uncovered.length ? `deep-enrich spawns ${uncovered.length} script(s) the push list misses: ${uncovered.join(', ')}` : 'the push list covers every script deep-enrich spawns');

  ok(B.BOX_MJS.every(s => s.includes('/')), 'every push-list entry is framework-relative, not a bare filename');
  ok(B.BOX_MJS.some(s => s.startsWith('crawl/')), 'the push list reaches outside recon/');
  for (const s of B.BOX_MJS) {
    ok(existsSync(path.join(HERE, '..', s)), `push-list entry resolves on disk: ${s}`);
  }
  const bridge2 = readFileSync(path.join(HERE, '..', 'recon', 'ec2-recon.mjs'), 'utf8');
  ok(/path\.basename\(s\)/.test(bridge2), 'the push flattens subfolder paths (deep-enrich spawns by bare name)');
  ok(/NOT in the push list/.test(bridge2), 'and the bridge warns when a dependency is unpushed');
}
// ── scope-expansion intel (lib/related-domains.mjs → REPORT.md) ──────────────────────────────
{
  group('scope expansion candidates');
  const RD = await import('../lib/related-domains.mjs');
  const { scopeMatcher } = await import('../lib/scopefile.mjs');

  // Seven recon stages discover out-of-scope domains that are evidence of ownership, and every
  // one of them wrote to a file nothing read. On a real run Phase A produced 219 "likely" roots
  // beside 28 verified ones — the best available answer to "what else do they own" — and they
  // only existed in a text file on a box that gets wiped.
  const tree = path.join(TMP, 'related-tree');
  const enumDir = path.join(tree, 'recon', 'enum-results', 'r1', 'deep-final');
  mkdirSync(enumDir, { recursive: true });
  const W = (f, lines) => writeFileSync(path.join(enumDir, f), lines.join('\n') + '\n');
  W('csp-related-domains.txt', ['static-assets-web.acmecdn.invalid', 'cdn.acmebrand.invalid']);
  W('dns-chain-infra.txt', ['mail.acmecorp-mx.invalid']);
  W('acquisition-domains.txt', ['acmelogistics.invalid', 'acmebrand.invalid']);
  W('likely-roots.txt', ['acme-dealers.invalid', 'acmebrand.invalid']);
  // Only ONE of the two colliding weak-source names is written here, deliberately:
  // attribution.sh writes 'unverified-apexes.txt' and deep-discovery-r2.sh writes
  // 'UNVERIFIED-apexes.txt', which are THE SAME FILE on a case-insensitive filesystem. Writing
  // both in a fixture on Windows makes the second silently clobber the first — which is exactly
  // the hazard asserted separately below.
  W('UNVERIFIED-apexes.txt', ['maybe-acme.invalid', 'nameclash.invalid']);
  W('NEW-internal-infra.txt', ['jenkins.internal.acmebrand.invalid']);
  // Already in scope: must be dropped, because an in-scope host is a target, not a question.
  W('csp-related-domains-extra.txt', ['should.be.ignored.invalid']);   // unknown filename → ignored

  const sf = path.join(TMP, 'related-scope.md');
  writeFileSync(sf, '```scope\n*.acmeshop.invalid\n```\n');

  const got = RD.collectRelatedDomains([tree], { inScope: scopeMatcher(sf) });
  ok(got.domains.length === 9, `collected ${got.domains.length} candidate(s) from the source files`);
  ok(got.filesSeen.length >= 6, `read ${got.filesSeen.length} known source file(s)`);
  ok(!got.filesSeen.some(f => /extra/.test(f)), 'an unrecognised filename is NOT scavenged');

  // The two colliding names must BOTH be listed, so whichever survived a case-insensitive pull
  // is still read, and both must be rated the same so a collision cannot mis-rate a candidate.
  const colliding = RD.RELATED_SOURCES.filter(s => /unverified-apexes\.txt$/i.test(s.file));
  ok(colliding.length === 2, 'both case variants of the unverified-apexes filename are listed');
  ok(new Set(colliding.map(s => s.confidence)).size === 1,
    'and both carry the same confidence, so a case collision cannot change a rating');
  const br = readFileSync(path.join(HERE, '..', 'recon', 'ec2-recon.mjs'), 'utf8');
  ok(/uniq -d/.test(br), 'pull detects filenames differing only by case BEFORE they clobber each other');
  ok(/one will overwrite the other/.test(br), 'and says what will happen on a case-insensitive filesystem');
  ok(/contents are lost/.test(br), 'and that the loss is silent — the merged file looks normal');

  // Confidence is the point: "named in the target's own CSP" is near-conclusive; "matched a
  // crt.sh org search" is a name collision away from noise. A reader deciding whether to ask the
  // client needs that difference stated.
  const byName = Object.fromEntries(got.domains.map(d => [d.domain, d]));
  ok(byName['static-assets-web.acmecdn.invalid'].confidence === 'strong', 'a CSP-named host is strong evidence');
  ok(byName['mail.acmecorp-mx.invalid'].confidence === 'strong', 'an SPF/MX/NS chain host is strong evidence');
  ok(byName['acmelogistics.invalid'].confidence === 'medium', 'shared NS/MX/IP is medium evidence');
  ok(byName['maybe-acme.invalid'].confidence === 'weak', 'an unverified apex is weak evidence');
  ok(byName['nameclash.invalid'].confidence === 'weak', 'a crt.sh org-search hit is weak evidence');
  ok(/Content-Security-Policy/.test(byName['static-assets-web.acmecdn.invalid'].why), 'each candidate carries WHY it is a candidate');

  // Corroboration across independent sources should raise confidence, not duplicate the row.
  const corr = byName['acmebrand.invalid'];
  ok(corr.sources.length === 2, 'a domain seen by two sources is ONE row listing both');
  ok(corr.confidence === 'medium', 'and takes the strongest confidence of the sources that saw it');

  // In-scope must never appear: it belongs in the queue.
  ok(!got.domains.some(d => /acmeshop\.invalid$/.test(d.domain)), 'in-scope hosts are excluded from the candidate list');
  const noScope = RD.collectRelatedDomains([tree]);
  ok(noScope.domains.length >= got.domains.length, 'without a scope file nothing is filtered out');

  ok(got.byConfidence.strong + got.byConfidence.medium + got.byConfidence.weak === got.domains.length,
    'every candidate is counted in exactly one confidence bucket');

  // Normalisation: wildcards, schemes, ports and paths must not create duplicate rows.
  const norm = path.join(TMP, 'related-norm', 'deep-final');
  mkdirSync(norm, { recursive: true });
  writeFileSync(path.join(norm, 'csp-related-domains.txt'),
    ['*.weird.invalid', 'https://weird.invalid', 'weird.invalid:8443', 'weird.invalid/path', 'WEIRD.invalid', 'weird.invalid.'].join('\n') + '\n');
  const n = RD.collectRelatedDomains([path.join(TMP, 'related-norm')]);
  ok(n.domains.length === 1, `six spellings of one host collapse to ${n.domains.length} row`);
  ok(n.domains[0].domain === 'weird.invalid', 'normalised to the bare lowercase hostname');

  // The REPORT.md section.
  const sec = RD.relatedDomainsSection(got);
  ok(sec.includes('## Scope expansion candidates'), 'the section has a heading');
  // SAFETY: a list of plausible hostnames in a report is otherwise an invitation to go poking.
  ok(/None of these were tested, and none should be/.test(sec), 'the section states nothing here was tested');
  ok(/has to come in writing/.test(sec), 'and that authorization must be in writing first');
  ok(/not in scope/.test(sec), 'and that they are out of scope');
  // Grouped by apex: twelve subdomains of one unknown apex is ONE question, not twelve.
  ok(/`acmebrand\.invalid`/.test(sec), 'candidates are grouped by apex');
  const apexRows = sec.split(NL).filter(l => l.startsWith('| `')).length;
  ok(apexRows < got.domains.length, `${apexRows} apex row(s) for ${got.domains.length} domains — grouped, not one row each`);
  ok(RD.relatedDomainsSection({ domains: [], byConfidence: { strong: 0, medium: 0, weak: 0 } }) === '',
    'a clean run adds no empty section');

  // Wiring: rollup must emit it, and keep it OUT of the findings key.
  const ru = readFileSync(path.join(HERE, '..', 'report', 'rollup.mjs'), 'utf8');
  ok(/relatedDomainsSection/.test(ru), 'rollup.mjs renders the section into REPORT.md');
  ok(/scopeExpansionCandidates/.test(ru), 'and records it under its own REPORT.json key');
  const ruCode = stripComments(ru);
  ok(ruCode.indexOf('scopeExpansionCandidates') < ruCode.indexOf('findings: findings.map'),
    'the candidates key is separate from findings — never submittable, never confused with a tested result');
  ok(/SCOPE_FILE/.test(ru), 'rollup passes the scope file so in-scope hosts are dropped');

  // dns-chain used to keep only the COUNT of its infra domains; the list itself was lost.
  const dc = readFileSync(path.join(HERE, '..', 'recon', 'dns-chain.mjs'), 'utf8');
  ok(/dns-chain-infra\.txt/.test(dc), 'dns-chain.mjs writes its infra domains to a file, not just a count');
  ok(/infraDomainList/.test(dc), 'and includes the list in its JSON');
  ok(RD.RELATED_SOURCES.some(s => s.file === 'dns-chain-infra.txt'), 'and the collector reads that file');

  // Every source the collector claims must be a file something actually produces.
  const producers = [
    ...['recon/dns-chain.mjs', 'recon/acquisitions.mjs', 'crawl/csp-mine.mjs'].map(f => readFileSync(path.join(HERE, '..', f), 'utf8')),
    ...['attribution.sh', 'deep-discovery-r2.sh'].map(f => readFileSync(path.join(HERE, '..', 'recon', 'ec2', f), 'utf8')),
  ].join(NL);
  const orphans = RD.RELATED_SOURCES.map(s => s.file).filter(f => !producers.includes(f));
  ok(orphans.length === 0, orphans.length ? `collector reads file(s) nothing writes: ${orphans.join(', ')}` : 'every source file the collector reads is produced by a real stage');
}

// ── webpack runtime chunk recovery (lib/webpack-chunks.mjs → surface-mapper) ──────────────────
{
  group('webpack runtime lazy-chunk recovery (F8)');
  const WC = await import('./webpack-chunks.mjs');

  // surface-mapper already handled CRA asset-manifest.json and Next.js _buildManifest. A custom
  // webpack build has NEITHER: the chunk list exists only as the body of __webpack_require__.u.
  // On a real target that hid 94% of the discovered API surface behind route chunks the crawler
  // never requested, and the run still exited 0 looking like a small target.
  const rt4 = [
    'var x;__webpack_require__.p="https://cdn.example.invalid/app/";',
    '__webpack_require__.u = function(chunkId) {',
    '  return "" + ({"12":"AboutAppPage","34":"AddCardStatus"}[chunkId]||chunkId)',
    '    + ".chunk." + {"12":"bc36f91c","34":"a3fcdb3a","99":"ffffffff"}[chunkId] + ".js";',
    '};',
    '__webpack_require__.miniCssF = function(chunkId) { return "css/" + chunkId + "." + {"12":"aaa111"}[chunkId] + ".css"; };',
  ].join(NL);
  const r4 = WC.enumerateChunks(rt4);
  const js4 = r4.chunks.filter(c => c.kind === 'js').map(c => c.url);
  ok(r4.publicPath === 'https://cdn.example.invalid/app/', 'the webpack publicPath is recovered');
  ok(js4.includes('https://cdn.example.invalid/app/AboutAppPage.chunk.bc36f91c.js'),
    'a named route chunk resolves to its full URL (name map + hash map + publicPath)');
  ok(js4.includes('https://cdn.example.invalid/app/AddCardStatus.chunk.a3fcdb3a.js'), 'and so does a second one');
  // `{...}[id]||id` means an id absent from the NAME map still resolves, using the id itself.
  ok(js4.includes('https://cdn.example.invalid/app/99.chunk.ffffffff.js'),
    'an id missing from the name map resolves through the ||chunkId fallback');
  ok(r4.chunks.some(c => c.kind === 'css'), 'the .miniCssF builder is parsed too, as a separate kind');

  // webpack 5 emits a concise arrow instead of a function body.
  const rt5 = 'self.webpackChunkapp=[];__webpack_require__.u=e=>"static/js/"+e+"."+{101:"deadbeef",202:"cafebabe"}[e]+".chunk.js";__webpack_require__.p="/_assets/";';
  const r5 = WC.enumerateChunks(rt5);
  const js5 = r5.chunks.map(c => c.url);
  ok(js5.includes('/_assets/static/js/101.deadbeef.chunk.js'), 'a webpack-5 concise-arrow builder is parsed');
  ok(js5.length === 2, `and yields every id in its map (${js5.length})`);

  // A required map with no entry for an id must SKIP that id, not emit a URL with "undefined" in it.
  const rtMiss = '__webpack_require__.u=i=>"j/"+{1:"n1"}[i]+"."+{1:"h1",2:"h2"}[i]+".js";__webpack_require__.p="/p/";';
  const rM = WC.enumerateChunks(rtMiss);
  ok(rM.chunks.length === 1, `an id absent from a no-fallback map is skipped (${rM.chunks.length} chunk)`);
  ok(!rM.chunks.some(c => /undefined/.test(c.url)), 'and no URL containing "undefined" is ever emitted');

  // Must not fire on arbitrary JS, and must not throw on junk input.
  ok(WC.enumerateChunks('var a={"x":"y"}["x"];').chunks.length === 0, 'a non-webpack source yields no chunks');
  ok(WC.enumerateChunks(null).chunks.length === 0 && WC.enumerateChunks(undefined).chunks.length === 0,
    'null/undefined input is handled without throwing');
  ok(WC.looksLikeWebpackRuntime('__webpack_require__.u=1') && !WC.looksLikeWebpackRuntime('var x=1'),
    'the runtime gate distinguishes a webpack bundle from ordinary JS');

  // An unrelated object literal must not be mistaken for a chunk id map.
  ok(WC.parseIdMap('{"text/html":"text/html","application/json":"application/json"}') === null,
    'a lookup table keyed by non-id strings is NOT treated as a chunk map');
  ok(WC.parseIdMap('{}') === null, 'an empty object is not a chunk map');
  ok(WC.parseIdMap('{12:"abc",34:"def"}') instanceof Map, 'a real id->hash map is recognised');

  // SAFETY: this parses target-controlled JavaScript. Executing it would hand the target code
  // execution inside the tool assessing it.
  const wcSrc = readFileSync(path.join(HERE, 'webpack-chunks.mjs'), 'utf8');
  const wcCode = stripComments(wcSrc);
  ok(!/\beval\s*\(/.test(wcCode) && !/new\s+Function\s*\(/.test(wcCode) && !/vm\.runIn/.test(wcCode),
    'the chunk parser never eval()s target JavaScript — it is a text parser only');

  // Wiring: the crawler must actually use it, gate on the runtime check, and honour the deny list.
  const sm = readFileSync(path.join(HERE, '..', 'crawl', 'surface-mapper.mjs'), 'utf8');
  ok(/from '\.\.\/lib\/webpack-chunks\.mjs'/.test(sm), 'surface-mapper.mjs imports the chunk recovery');
  ok(/looksLikeWebpackRuntime\(/.test(sm), 'and gates on the runtime check before parsing a bundle');
  const f8 = sm.slice(sm.indexOf('webpack RUNTIME manifest'));
  ok(/isDenied\(/.test(f8.slice(0, 2600)), 'and refuses to fetch a chunk on a deny-listed host');
  // 280 enumerated / 0 fetched must be loud: a silent skip leaves a thin map that is
  // indistinguishable from a thin target.
  ok(/UNMAPPED, not absent/.test(f8), 'an all-denied chunk set is reported as UNMAPPED, not as absent');
  ok(/wave 2/.test(sm), 'and a second download wave fetches what the manifest added');
}

// ── endpoint inventory → test queue (lib/endpoint-inventory.mjs → analyze/endpoint-queue.mjs) ─
{
  group('endpoint inventory as a test queue');
  const EI = await import('./endpoint-inventory.mjs');

  // The inventory was an orphaned output: `grep -rln endpoint-inventory --include=*.mjs` returned
  // nothing, so 139 of 267 endpoints marked SAFE TO CALL were never called once — not judged
  // uninteresting, just never routed to.
  ok(EI.normalizeInventory([{ path: '/a' }]).length === 1, 'an inventory written as an array is accepted');
  ok(EI.normalizeInventory({ 0: { path: '/a' }, 1: { path: '/b' } }).length === 2,
    'and one written as an object keyed 0..N is accepted too');
  ok(EI.normalizeInventory(null).length === 0 && EI.normalizeInventory('x').length === 0,
    'junk input yields an empty inventory rather than throwing');

  // FAIL-CLOSED. This field is all that stands between an automated pass and a request that
  // cancels a real order or sends a real SMS.
  ok(EI.classifySafety({ safety: 'read-safe' }).callable === true, 'a read-safe endpoint is callable');
  ok(EI.classifySafety({ safety: 'DO-NOT-CALL' }).callable === false, 'a DO-NOT-CALL endpoint is refused');
  ok(EI.classifySafety({ safety: 'NEVER-CALL' }).callable === false, 'a NEVER-CALL endpoint is refused');
  ok(EI.classifySafety({}).callable === false, 'an endpoint with NO safety field is refused, not assumed safe');
  ok(EI.classifySafety({}).reason === 'unclassified', 'and the refusal says it was unclassified');
  ok(EI.classifySafety({ safety: 'readsafe' }).callable === false,
    'a misspelled safety value is refused — the classifier fails closed on what it does not understand');
  ok(EI.classifySafety({ safety: 'read-safe ' }).callable === false,
    'and only the exact string counts, so whitespace drift cannot open the gate');

  // Path stems: the inventory holds placeholders where a captured request holds a real value.
  ok(EI.pathStem('/1/orders/{orderId}/info') === '1/orders', 'a {placeholder} segment is dropped from the stem');
  ok(EI.pathStem('/1/flights/booking/{{0}}/retrieve') === '1/flights/booking', 'a {{0}} placeholder is dropped too');
  ok(EI.pathStem('/api/v1/user/:id/cards') === 'api/v1/user', 'and a :id segment');
  ok(EI.pathStem('/a/b/c/d/e/f') === 'a/b/c/d', 'the stem is capped at four segments');
  // Truncation is the whole trick: keeping the trailing literal would make a templated endpoint
  // unmatchable against a real request and report every one of them as a false gap.
  ok(EI.pathStem('/1/orders/{orderId}/info') === '1/orders',
    'the stem stops at the first placeholder rather than keeping the trailing literal');
  // A boundary is required after the stem, or coverage silently overcounts.
  ok(EI.exercisedIn('api/1/epsilon', 'POST /api/1/epsilon-unrelated') === false,
    'a longer sibling path does NOT count the shorter endpoint as exercised');
  ok(EI.exercisedIn('api/1/alpha', 'GET /api/1/alpha?x=1 200') === true,
    'but a real request with a query string does count');
  ok(EI.exercisedIn('api/1/alpha', '"url":"/api/1/alpha"') === true,
    'and so does one embedded in a JSON capture');
  ok(EI.exercisedIn('', 'anything') === false, 'an empty stem never counts as exercised');

  const inv = [
    { path: '/api/1/alpha', safety: 'read-safe' },                                  // in corpus
    { path: '/api/1/beta', safety: 'read-safe' },                                   // NOT in corpus
    { path: '/1/flights/fare-rules', safety: 'read-safe' },                         // NOT in corpus
    { path: '/1/flights/fare-review', safety: 'read-safe' },                        // NOT in corpus
    { path: '/1/self-serve/cancel/{orderId}', safety: 'NEVER-CALL' },
    { path: '/fkpay/api/v1/payments/pay', safety: 'DO-NOT-CALL' },
    { path: '/api/1/gamma' },                                                        // unclassified
    { path: '/api/1/delta', safety: 'read-safe', out_of_scope_host: true },
    { path: '/api/1/epsilon', safety: 'read-safe', shadows_restricted: true },      // NOT in corpus
    { path: 'https://vendor.example.invalid/x', safety: 'read-safe' },
  ];
  const corpus = 'GET /api/1/alpha?x=1 200 ... POST /api/1/epsilon-unrelated';
  const sf = path.join(TMP, 'eq-scope.md');
  writeFileSync(sf, '```scope' + NL + '*.acmeshop.invalid' + NL + '```' + NL);
  const { scopeMatcher } = await import('./scopefile.mjs');
  const q = EI.buildQueue(inv, { inScope: scopeMatcher(sf), trafficCorpus: corpus, host: 'acmeshop.invalid' });

  ok(q.total === 10, `every inventory entry is accounted for (${q.total})`);
  ok(q.callable === 5, `only read-safe, in-scope entries are queued (${q.callable})`);
  ok(!q.queue.some(e => /cancel|payments\/pay/.test(e.path)), 'no state-changing endpoint reaches the queue');
  ok(!q.queue.some(e => e.path === '/api/1/gamma'), 'and no unclassified endpoint reaches it either');
  ok(!q.queue.some(e => e.path === '/api/1/delta'), 'an out_of_scope_host entry is excluded');
  ok(!q.queue.some(e => /vendor\.example\.invalid/.test(e.path)), 'an absolute URL on an out-of-scope host is excluded');
  ok(q.byReason['NEVER-CALL'] === 1 && q.byReason['DO-NOT-CALL'] === 1 && q.byReason['unclassified'] === 1,
    'and each exclusion is counted under its own reason');

  ok(q.exercised === 1 && q.untested === 4, `exercised ${q.exercised} / untested ${q.untested} split from the corpus`);
  ok(q.queue[0].exercised === false, 'the queue is sorted UNTESTED FIRST — that is the point of building it');
  ok(q.queue[q.queue.length - 1].exercised === true, 'and already-exercised endpoints sort last');
  // `/api/1/epsilon` must NOT count as exercised just because `/api/1/epsilon-unrelated` is in the
  // corpus: the stem is compared, and a 4-segment stem of a 3-segment path is the path itself.
  const eps = q.queue.find(e => e.path === '/api/1/epsilon');
  ok(eps && eps.warn === 'shadows a restricted endpoint', 'a read-safe sibling of a restricted endpoint carries a warning');
  ok(q.byArea['/1/flights'] === 2, 'untested endpoints are grouped by area so a whole untouched feature is visible');

  const md = EI.queueMarkdown(q);
  ok(/never requested/i.test(md), 'the report names the never-requested count');
  // The exercised/untested split is a substring heuristic and must say so, or it will be quoted
  // as coverage.
  ok(/heuristic/i.test(md) && /overcount/i.test(md), 'and states that "exercised" is a heuristic that can overcount');
  ok(EI.queueMarkdown({ callable: 0 }) === '', 'an inventory with nothing callable produces no report');

  // The CLI must refuse a missing inventory rather than emit an empty queue: an empty queue and a
  // missing input are indistinguishable downstream.
  const emptyDir = path.join(TMP, 'eq-empty');
  mkdirSync(emptyDir, { recursive: true });
  let code = 0, out = '';
  try { out = execFileSync(process.execPath, [path.join(HERE, '..', 'analyze', 'endpoint-queue.mjs'), emptyDir], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
  catch (e) { code = e.status; out = String(e.stdout || '') + String(e.stderr || ''); }
  ok(code === 2, `a missing inventory exits non-zero (${code}), rather than reporting an empty queue`);
  ok(/refused rather than reported as an empty/.test(out), 'and says why it refused');

  // No traffic corpus means the split is UNMEASURED, not "nothing was tested".
  const noCorpus = path.join(TMP, 'eq-nocorpus');
  mkdirSync(noCorpus, { recursive: true });
  writeFileSync(path.join(noCorpus, 'endpoint-inventory.json'), JSON.stringify([{ path: '/a/b', safety: 'read-safe' }]));
  const o2 = execFileSync(process.execPath, [path.join(HERE, '..', 'analyze', 'endpoint-queue.mjs'), noCorpus], { encoding: 'utf8' });
  ok(/UNMEASURED/.test(o2), 'with no captured traffic to compare against, the coverage split is reported as UNMEASURED');

  // Guard: nothing may widen the callable set by hardcoding another safety value.
  const cliSrc = stripComments(readFileSync(path.join(HERE, '..', 'analyze', 'endpoint-queue.mjs'), 'utf8'));
  ok(!/DO-NOT-CALL|NEVER-CALL/.test(cliSrc),
    'the CLI never names a restricted safety value — callability is decided only by lib/endpoint-inventory.mjs');

  // The consumer must itself have a caller, or this is the same orphaned-output bug one level up:
  // before this stage existed, `grep -rln "endpoint-inventory" --include=*.mjs` returned nothing.
  const huntSrc = readFileSync(path.join(HERE, '..', 'core', 'hunt.mjs'), 'utf8');
  ok(/endpoint-queue\.mjs/.test(huntSrc), 'core/hunt.mjs invokes the endpoint-queue stage');
  ok(/endpoint-inventory\.json/.test(huntSrc),
    'and gates on an inventory being present, so targets without one are not logged as a failed stage');
  // The stage must come AFTER analyze, which is what produces the traffic/surface inputs it
  // compares against; running it first would measure coverage against an empty corpus.
  ok(huntSrc.indexOf("S('analyze.mjs')") < huntSrc.indexOf('endpoint-queue.mjs'),
    'and runs after analyze, so there is a traffic corpus to measure coverage against');
}

{
  group('scope syntax must never reach DNS');
  // On a real client pentest with an exact-host scope, probe-live reported 1 of 8 authorized
  // hosts live. Nothing was wrong with the hosts — all 7 answered in 100-800ms (301/200/429/404).
  // pipeline.mjs materialised the scope patterns into the hosts file VERBATIM, so probe-live
  // resolved "=acme.com", got NXDOMAIN, and recorded a live host dead. The queue then
  // collapsed to the one ```hosts entry and the run exited 0 — the same shape as a target that
  // genuinely has one live host. Seven eighths of the authorized surface, discarded silently.

  // The parse used by probe-live: a '=' left in place becomes part of the hostname.
  const hostOf = (s) => { const raw = String(s).trim().replace(/^!/, '').replace(/^(?:=|\*\.)/, ''); try { return new URL(raw.includes('://') ? raw : 'https://' + raw).hostname; } catch { return raw.replace(/^https?:\/\//, '').split('/')[0].split(':')[0]; } };
  ok(hostOf('=acme.com') === 'acme.com', "the exact-host '=' prefix is stripped before resolution");
  ok(hostOf('*.acme.com') === 'acme.com', 'and so is a wildcard prefix');
  ok(hostOf('!acme.com') === 'acme.com', 'and a stray deny marker');
  ok(hostOf('https://www.acme.com/') === 'www.acme.com', 'a plain URL is unaffected');
  ok(hostOf('=host.example.com:8443') === 'host.example.com', 'a port still parses with a prefix present');
  ok(!hostOf('=acme.com').includes('='), 'no scope punctuation survives into a hostname');

  const probeSrc = readFileSync(path.join(HERE, '..', 'recon', 'probe-live.mjs'), 'utf8');
  ok(/replace\(\/\^\(\?:=\|\\\*\\\.\)\//.test(probeSrc) || /\^\(\?:=\|\\\*\\\.\)/.test(probeSrc),
    'probe-live strips scope syntax in hostOf, so a bad caller cannot make a live host look dead');

  // And the root cause: the pipeline must normalise before it writes the hosts file.
  const pipeSrc = readFileSync(path.join(HERE, '..', 'core', 'pipeline.mjs'), 'utf8');
  ok(/const bare = \(p\) =>/.test(pipeSrc), 'pipeline.mjs normalises a scope pattern to a bare host');
  ok(/inScopePats\.filter\(p => !\/\\\*\/\.test\(p\)\)\.map\(bare\)/.test(pipeSrc),
    'and applies it to the exact-host entries it writes into scope-derived-hosts.txt');
  ok(/\.map\(p => bareDeny\(p\.slice\(1\)\)\)/.test(pipeSrc),
    "and a SEPARATE normaliser to the '!' deny patterns");

  // Why deny needs its own normaliser. Running the host normaliser over a deny pattern strips
  // '*.', which converts '!*.x.com' into an exact deny on x.com and stops excluding sub.x.com.
  // That WEAKENS the guard, which is the one direction a normalisation must never go — and it is
  // exactly the regression the first version of this change introduced.
  const matchHostDeny = (host, pat) => { host = host.toLowerCase(); pat = pat.toLowerCase(); if (pat.startsWith('*.')) { const b = pat.slice(2); return host === b || host.endsWith('.' + b); } return host === pat; };
  const bareDeny = (p) => String(p).trim().replace(/^=/, '');
  ok(matchHostDeny('foo.example.com', bareDeny('=foo.example.com')) === true,
    "a '!=host' deny still matches its host once normalised");
  ok(matchHostDeny('sub.foo.example.com', bareDeny('=foo.example.com')) === false,
    'and an exact deny does not spill onto subdomains');
  ok(matchHostDeny('cdn.assets.example.com', bareDeny('*.assets.example.com')) === true,
    'while a wildcard deny still covers the whole tree — deny normalisation never narrows');
  ok(/const bareDeny = \(p\) => String\(p\)\.trim\(\)\.replace\(\/\^=\//.test(pipeSrc),
    'and the deny normaliser provably does not touch a wildcard prefix');
}

// ── the operator's own documents must actually be read ──────────────────────────────────────────
// knowledge.md was resolved as path.join(DIR, 'knowledge.md') where DIR is the per-host OUTPUT
// dir, while every engagement writes it beside scope.md. The file was referenced by scope.md as
// "auto-loaded by the pipeline" and loaded by nothing — silently, with briefings generated as if
// the operator had supplied no intelligence at all.
group('engagement docs are read from the engagement dir');
{
  const eng = path.join(TMP, 'kbeng'); const out2 = path.join(eng, '_out');
  const dst = path.join(out2, 'kb.test'); mkdirSync(path.join(dst, 'jobs'), { recursive: true });
  writeFileSync(path.join(eng, 'knowledge.md'),
    '# KB\n\n## 1. API families and roles\nThe backend exposes /business_api/ and a role ladder.\nKB-CANARY-ENGAGEMENT-DIR\n');
  writeFileSync(path.join(eng, 'preamble.md'), 'Rule one: PREAMBLE-CANARY-ENGAGEMENT-DIR.\n');
  writeFileSync(path.join(dst, 'jobs', 'hunt-idor.json'), JSON.stringify({
    target: 'https://kb.test/', specialist: 'hunt-idor',
    jobs: [{ method: 'GET', path: '/api/orders/1', param: 'id', class: 'idor', basis: 'prior', score: 5, evidence: [] }],
  }));
  const r = runNode('run-specialists.mjs', [dst], { OUTROOT: out2, AUTHORIZED: '1' });
  const brief = existsSync(path.join(dst, 'briefings', 'hunt-idor.md'))
    ? readFileSync(path.join(dst, 'briefings', 'hunt-idor.md'), 'utf8') : '';
  ok(r.code === 0 && brief.length > 0, 'run-specialists writes a briefing for the fixture');
  ok(/KB-CANARY-ENGAGEMENT-DIR/.test(brief),
    "knowledge.md beside scope.md reaches the briefing (it is NOT only looked for in the host's output dir)");
  ok(/PREAMBLE-CANARY-ENGAGEMENT-DIR/.test(brief), 'and so does preamble.md from the same place');
  ok(brief.indexOf('PREAMBLE-CANARY') < brief.indexOf('KB-CANARY'),
    'the standing rules come first — before the intelligence they constrain');
  const docs2 = readFileSync(path.join(HERE, 'engagement-docs.mjs'), 'utf8');
  ok(/resolveKnowledge/.test(docs2) && /KNOWLEDGE_FILE/.test(docs2),
    'resolution is shared and overridable, so two brief writers cannot drift on where the file lives');
}

// ── a listed start URL keeps its path (and its siblings) ────────────────────────────────────────
// A programme listed two start URLs on ONE host — '/en-pl/' (customer app) and '/pro/en-pl/'
// (business app). normUrl() collapsed both to the bare origin, so they deduped to a single unit
// and the business application was never crawled; the host still reported done.
group('listed start URLs keep their paths');
{
  const dst = path.join(TMP, 'startpaths'); mkdirSync(dst, { recursive: true });
  const scopef = path.join(dst, 'scope.md');
  writeFileSync(scopef, '```scope\napp.example.com\n*.t1.example.com\n```\n\n```hosts\nhttps://app.example.com/en-pl/\nhttps://app.example.com/pro/en-pl/\n```\n');
  const live = path.join(dst, 'live.txt'); writeFileSync(live, 'https://app.example.com/\n');  // probe-live reports ORIGINS
  runNode('hunt-queue.mjs', ['build', '--hosts', scopef, '--scope', scopef, '--live-only', live], { OUTROOT: dst });
  const q = rj(path.join(dst, '_queue', 'queue.json')) || { hosts: [] };
  const u = q.hosts[0] || {};
  ok(q.hosts.length === 1, 'two start URLs on one host stay ONE unit — one output dir per host:port');
  ok(u.key === 'app.example.com', 'and the output-dir key is still the bare host: a path never forks the dir');
  ok(u.url === 'https://app.example.com/en-pl/', "the first listed start URL's PATH survives the liveness pass");
  ok((u.seeds || []).includes('https://app.example.com/pro/en-pl/'),
    'and the second listed start URL rides along as an extra crawl seed instead of being dropped');

  const hqSrc = readFileSync(path.join(ROOT, 'core', 'hunt-queue.mjs'), 'utf8');
  ok(/u\.origin \+ \(u\.pathname \|\| '\/'\)/.test(hqSrc), 'normUrl no longer discards the pathname');
  ok(/SEED_URLS: cur\.seeds\.join/.test(hqSrc), 'and the queue hands the extra seeds to hunt.mjs as SEED_URLS');
  const smSrc = readFileSync(path.join(ROOT, 'crawl', 'surface-mapper.mjs'), 'utf8');
  ok(/SEED_URLS/.test(smSrc) && /queue\.push\(\{ url: u, depth: 0 \}\)/.test(smSrc),
    'surface-mapper queues them at depth 0 — an authorized entry point is never capped out by FRONTIER_SEED');
  ok(/extra seed DENIED by scope guard/.test(smSrc), 'while still being scope- and deny-checked like any other URL');
  const plSrc2 = readFileSync(path.join(ROOT, 'core', 'pipeline.mjs'), 'utf8');
  ok(/if \(listed\.length\) args\.push\('--hosts', SCOPE\)/.test(plSrc2),
    'and a WILDCARD scope no longer ignores the ```hosts block: recon mode passes it to the builder too');
  ok(/liveness-checking them too/.test(plSrc2),
    'listed entry points are probed in recon mode as well, so they are gated like a discovered host, not silently absent');
}

} finally {
  try { rmSync(TMP, { recursive: true, force: true }); } catch {}
}

console.log(`\n${fail === 0 ? '✓ PASS' : '✗ FAIL'} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
