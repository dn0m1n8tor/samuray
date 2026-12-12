#!/usr/bin/env node
/**
 * validate-creds.mjs — pre-flight credential check. Before any testing, confirm each role in
 * creds.env can actually log in. Roles that fail (or a missing creds.env) are reported so the
 * pipeline can register an account first (see AUTO-MODE.md → creds bootstrap).
 *
 * For each ROLE_<name>=user:pass it fetches LOGIN_URL, submits the login form, and checks the
 * result (SUCCESS substring in the post-login URL/body, or a new session cookie).
 *
 * Reads  ./creds.env            (CREDS env to override)
 * Writes out/_creds/status.json [{role, ok, reason}]
 * Exit   0 = at least one role is valid · 1 = none valid / no creds (→ register)
 *
 * Usage: node auth/validate-creds.mjs      Env: CREDS, INSECURE_TLS
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import path from 'node:path';
import { loadSession, sessionHasCookies, cookieHeaderFor } from '../lib/session.mjs';
import { huntUA, browserHeaders } from '../lib/ua.mjs';

if (process.env.INSECURE_TLS === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const OUTROOT = process.env.OUTROOT || 'out';
const CREDS = process.env.CREDS || path.resolve('creds.env');
const outDir = path.join(OUTROOT, '_creds'); mkdirSync(outDir, { recursive: true });
// A self-identifying UA is the wrong default on any bot-managed target: Akamai answers
// 'Mozilla/5.0 (HuntFramework creds-check)' with 502, and this script then reported two perfectly
// good sessions as "stale (502)". See lib/ua.mjs. Still overridable with HUNT_UA.
const UA = huntUA('creds-check');

// Statuses that are a verdict about the REQUEST, not about the credential. A bot manager refusing
// our request shape says nothing about whether the cookie jar is still valid, so these must never
// map to "stale" — that sends the operator to re-capture a working session, which on an SMS-OTP
// login costs a human a code each time.
const EDGE_STATUS = new Set([403, 429, 502, 503]);

if (!existsSync(CREDS)) {
  console.log(`[validate-creds] no creds.env at ${CREDS} — unauthenticated only (register to get a session).`);
  writeFileSync(path.join(outDir, 'status.json'), JSON.stringify({ loginUrl: null, roles: [], needRegister: true }, null, 2));
  process.exit(1);
}

// ── parse creds.env ──
const env = {}; const roles = [];
for (const raw of readFileSync(CREDS, 'utf8').split(/\r?\n/)) {
  const l = raw.trim(); if (!l || l.startsWith('#')) continue;
  const m = l.match(/^([A-Za-z0-9_]+)\s*=\s*(.*)$/); if (!m) continue;
  const k = m[1], v = m[2].replace(/^["']|["']$/g, '');
  // ROLE_ORDER is a reserved config key (role ranking), not an account — don't treat it as one.
  const rm = /^ROLE_ORDER$/i.test(k) ? null : k.match(/^ROLE_([A-Za-z0-9_-]+)$/i);
  if (rm) { const i = v.indexOf(':'); roles.push({ role: rm[1], user: i >= 0 ? v.slice(0, i) : v, pass: i >= 0 ? v.slice(i + 1) : '' }); }
  else env[k] = v;
}
const LOGIN_URL = env.LOGIN_URL;
// LOGIN_MODE: form (default, scripted form POST) | code/otp/sso/manual (interactive → captured session).
const LOGIN_MODE = (env.LOGIN_MODE || 'form').trim().toLowerCase();
const INTERACTIVE = /^(code|otp|email|email-code|sso|oauth|magic|magic-link|manual|mfa)$/.test(LOGIN_MODE);
const AUTH_CHECK_URL = env.AUTH_CHECK_URL || '';   // an authed-only URL to probe a captured session against
if (!roles.length) { console.log('[validate-creds] creds.env has no ROLE_ entries — register to get a session.'); writeFileSync(path.join(outDir, 'status.json'), JSON.stringify({ loginUrl: LOGIN_URL || null, loginMode: LOGIN_MODE, roles: [], needRegister: true, needCapture: false }, null, 2)); process.exit(1); }
if (!LOGIN_URL && !INTERACTIVE && !AUTH_CHECK_URL) { console.error('[validate-creds] creds.env has roles but no LOGIN_URL — add it (or set LOGIN_MODE=code for browser capture).'); writeFileSync(path.join(outDir, 'status.json'), JSON.stringify({ loginUrl: null, loginMode: LOGIN_MODE, roles: roles.map(r => ({ role: r.role, ok: false, reason: 'no LOGIN_URL' })), needRegister: false, needCapture: true }, null, 2)); process.exit(1); }

// ── header-carried sessions ────────────────────────────────────────────────────────────────
// A captured session is not always a cookie jar. An SPA commonly keeps its token in localStorage
// and replays it as a request header (one portal used a custom `x-<app>-token`; without it
// the API answers 412). Probing with cookies alone then reports a PERFECTLY GOOD session as "stale",
// which in --auto sends the run back to the login bootstrap that re-captures the same session
// and fails the same way — an infinite loop that never tests anything authenticated.
//
// HUNT_HEADERS: one 'Name: value' per line (or '|'-separated). {{ls:<key>}} resolves from the
// captured session's own localStorage, so it follows a re-capture instead of going stale.
function authHeadersFrom(s) {
  const out = {};
  if (!s) return out;
  const lsMap = {};
  for (const o of (s.origins || [])) for (const it of (o.localStorage || [])) {
    const n = Array.isArray(it) ? it[0] : it.name, v = Array.isArray(it) ? it[1] : it.value;
    if (n != null && lsMap[n] === undefined) lsMap[n] = String(v ?? '');
  }
  const LS_RE = /\{\{ls:([^}]+)\}\}/g;
  // creds.env is parsed into the local `env`, not process.env, so check both.
  const spec = env.HUNT_HEADERS || process.env.HUNT_HEADERS || '';
  for (const raw of spec.split(/[\r\n|]+/).map(x => x.trim()).filter(Boolean)) {
    const j = raw.indexOf(':'); if (j <= 0) continue;
    const name = raw.slice(0, j).trim();
    const val = raw.slice(j + 1).trim().replace(LS_RE, (_, k) => lsMap[k.trim()] ?? '');
    if (name && val) out[name] = val;
  }
  return out;
}

// ── check a captured browser session (for interactive logins) ──
async function checkSession(r) {
  const s = loadSession(r.role, OUTROOT, AUTH_CHECK_URL || LOGIN_URL || '');
  const authHdrs = authHeadersFrom(s);
  const hasHdrAuth = Object.keys(authHdrs).length > 0;
  // usable == a live cookie jar OR a resolvable header-carried token
  if (!sessionHasCookies(s) && !hasHdrAuth) return null;
  const probe = AUTH_CHECK_URL || LOGIN_URL;
  if (!probe) return { role: r.role, ok: true, reason: `captured session (${s.cookies.length} cookies; no AUTH_CHECK_URL to verify)`, via: 'session' };
  try {
    const host = new URL(probe).hostname;
    const cookie = cookieHeaderFor(s, host);
    const res = await fetch(probe, { headers: { ...browserHeaders(), ...(cookie ? { 'Cookie': cookie } : {}), ...authHdrs }, redirect: 'follow' });
    const txt = (await res.text()).slice(0, 4000);
    const bounced = /login|sign-?in/i.test(res.url || '') && (res.url || '') !== probe;
    // Decide INDETERMINATE before deciding stale. We already sent browser-shaped headers, so an
    // edge status here is the edge's verdict on the request and not evidence about the credential.
    if (EDGE_STATUS.has(res.status) && !bounced) {
      return {
        role: r.role, ok: false, indeterminate: res.status, via: 'session',
        reason: `session check INDETERMINATE (${res.status}) — this is an edge/bot-manager verdict about the REQUEST, not about the credential. The jar has ${s.cookies.length} cookies and may be fine. Check by hand with a real browser UA before re-capturing; set HUNT_UA if the programme mandates one.`,
      };
    }
    const ok = env.SUCCESS ? ((res.url || '').includes(env.SUCCESS) || txt.includes(env.SUCCESS.replace(/^[.#\[]/, ''))) : (res.status >= 200 && res.status < 400 && !bounced);
    return { role: r.role, ok, reason: ok ? `captured session valid (${res.status}, ${s.cookies.length} cookies${hasHdrAuth ? ', ' + Object.keys(authHdrs).length + ' auth header(s)' : ''})` : `captured session stale (${res.status}${bounced ? ', bounced to login' : ''}${hasHdrAuth ? `, sent ${Object.keys(authHdrs).length} auth header(s)` : ', COOKIES ONLY — if this app carries its session in a header, set HUNT_HEADERS'}) — re-capture`, via: 'session' };
  } catch (e) { return { role: r.role, ok: false, reason: 'session probe failed: ' + String(e.message || e).slice(0, 60), via: 'session' }; }
}

const mask = (s) => s ? s.slice(0, 2) + '***' : '';
const pickField = (inputs, sel, kinds) => {
  if (sel) {
    const extracted = sel.replace(/^.*[\[=]\s*["']?|["']?\].*$/g, '').trim();
    const needle = extracted || sel;
    const byName = inputs.find(i => i.name === needle) || inputs.find(i => sel.includes(`name=${i.name}`));
    if (byName) return byName.name;
  }
  for (const k of kinds) { const hit = inputs.find(i => k.test(i.type || '') || k.test(i.name || '')); if (hit) return hit.name; }
  return null;
};

async function tryLogin(r) {
  try {
    const page = await fetch(LOGIN_URL, { headers: { 'User-Agent': UA }, redirect: 'follow' });
    const html = await page.text();
    // find the login form
    const forms = [...html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/gi)];
    const form = forms.find(f => /password/i.test(f[0])) || forms[0];
    if (!form) return { role: r.role, ok: false, reason: 'no form on LOGIN_URL' };
    const open = form[0].match(/<form\b[^>]*>/i)[0];
    let action = (open.match(/action\s*=\s*["']([^"']*)["']/i) || [])[1] || LOGIN_URL;
    try { action = new URL(action, LOGIN_URL).href; } catch {}
    const method = ((open.match(/method\s*=\s*["']([^"']*)["']/i) || [])[1] || 'POST').toUpperCase();
    const inputs = [...form[1].matchAll(/<input\b[^>]*>/gi)].map(m => ({
      name: (m[0].match(/name\s*=\s*["']([^"']*)["']/i) || [])[1] || '',
      type: (m[0].match(/type\s*=\s*["']([^"']*)["']/i) || [])[1] || 'text',
      value: (m[0].match(/value\s*=\s*["']([^"']*)["']/i) || [])[1] || '',
    })).filter(i => i.name);
    const body = new URLSearchParams();
    for (const i of inputs) if (i.value) body.set(i.name, i.value);   // keep hidden/CSRF
    const userField = pickField(inputs, env.USER_SEL, [/email/i, /user/i, /login/i, /identifier/i]);
    const passField = pickField(inputs, env.PASS_SEL, [/password/i, /passwd/i, /pass/i]);
    if (!userField || !passField) return { role: r.role, ok: false, reason: `couldn't map fields (user:${userField} pass:${passField})` };
    body.set(userField, r.user); body.set(passField, r.pass);

    const rawSetCookie = page.headers.get('set-cookie') || '';
    const cookieBefore = rawSetCookie.split(/,(?=[^;,]*=)/).map(s => s.trim().split(';')[0]).filter(Boolean).join('; ');
    const res = await fetch(action, { method, headers: { 'User-Agent': UA, 'Content-Type': 'application/x-www-form-urlencoded', 'Referer': LOGIN_URL, ...(cookieBefore ? { 'Cookie': cookieBefore } : {}) }, body: body.toString(), redirect: 'follow' });
    const resText = await res.text();
    const setCookie = res.headers.get('set-cookie') || '';
    const finalUrl = res.url || '';
    // success heuristics
    if (env.SUCCESS) {
      const ok = finalUrl.includes(env.SUCCESS) || (env.SUCCESS.startsWith('.') || env.SUCCESS.startsWith('#') || env.SUCCESS.startsWith('[') ? resText.includes(env.SUCCESS.replace(/^[.#\[]/, '')) : resText.includes(env.SUCCESS));
      return { role: r.role, ok, reason: ok ? `SUCCESS marker matched (${res.status})` : `SUCCESS marker '${env.SUCCESS}' not found (${res.status} → ${finalUrl.slice(0, 60)})` };
    }
    const offLogin = !/login|sign-?in/i.test(finalUrl) && res.status >= 200 && res.status < 400;
    const gotSession = /session|sess|sid|auth|token|csrf/i.test(setCookie) && setCookie.length > (cookieBefore.length);
    const errText = /invalid|incorrect|wrong|failed|not match|try again/i.test(resText.slice(0, 4000));
    const ok = (offLogin || gotSession) && !errText;
    return { role: r.role, ok, reason: ok ? `logged in (${res.status}${gotSession ? ', session cookie' : ''})` : `login not confirmed (${res.status}${errText ? ', error text' : ''})` };
  } catch (e) { return { role: r.role, ok: false, reason: 'request failed: ' + String(e.message || e).slice(0, 80) }; }
}

const results = [];
for (const r of roles) {
  process.stdout.write(`  checking ${r.role} (${mask(r.user)})… `);
  let res = await checkSession(r);                     // 1) reuse a captured browser session if present
  if (!res || !res.ok) {
    if (INTERACTIVE) {                                  // 2) interactive login can't be scripted → needs capture
      res = res && res.via === 'session'
        // An INDETERMINATE check must not request a re-capture: we have no evidence the session is
        // dead, and on an SMS/OTP login every capture costs a human a one-time code.
        ? { ...res, needsCapture: !res.indeterminate }
        : { role: r.role, ok: false, reason: `interactive login (LOGIN_MODE=${LOGIN_MODE}) — needs browser capture`, via: 'capture', needsCapture: true };
    } else {                                            // 3) scripted form login
      res = await tryLogin(r);
    }
  }
  results.push(res);
  console.log(res.ok ? `OK — ${res.reason}` : `${res.indeterminate ? 'INDETERMINATE' : res.needsCapture ? 'CAPTURE' : 'FAIL'} — ${res.reason}`);
}

const anyOk = results.some(r => r.ok);
const anyIndeterminate = results.some(r => r.indeterminate);
// Decision: valid session → go. Else if accounts exist → CAPTURE (browser login); never suggest
// registering when the user already has accounts. Register only when there are literally no roles
// (handled above). Interactive mode always routes to capture.
// An indeterminate check is not a reason to capture. Capturing on a 502 is how a working session
// gets thrown away; the operator has to resolve the edge verdict first.
const needCapture = !anyOk && !anyIndeterminate;
writeFileSync(path.join(outDir, 'status.json'), JSON.stringify({ loginUrl: LOGIN_URL || null, loginMode: LOGIN_MODE, authCheckUrl: AUTH_CHECK_URL || null, roles: results, needRegister: false, needCapture, indeterminate: anyIndeterminate, checkedAt: new Date().toISOString() }, null, 2));
console.log(`[validate-creds] ${results.filter(r => r.ok).length}/${results.length} role(s) valid → ${OUTROOT}/_creds/status.json`);
if (anyIndeterminate) console.log(`[validate-creds] at least one check was INDETERMINATE — the credential was NOT disproved. Resolve the edge verdict (UA/header shape, geo, rate) before re-capturing; do not treat this as a dead session.`);
else if (needCapture) console.log(`[validate-creds] no working session — log in via browser to capture one (see AUTO-MODE.md → creds bootstrap).`);
process.exit(anyOk ? 0 : 1);
