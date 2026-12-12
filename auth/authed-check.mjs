#!/usr/bin/env node
/**
 * authed-check.mjs — after a role's crawl, VERIFY the session is actually authenticated, so the
 * pipeline never silently proceeds on a logged-out crawl (the ExampleCo failure). It probes an
 * authed-only URL with the cookies the crawl actually ended up with (captured session preferred,
 * else the crawl's storage.json) and records the verdict.
 *
 * Reads  creds.env (AUTH_CHECK_URL, SUCCESS)
 *        out/<host>/_creds/session-<role>.json  (captured) or out/<host>/roles/<role>/storage.json
 * Writes out/<host>/roles/<role>/_auth.json  { role, authVerified, reason, status, finalUrl }
 * Exit   0 = authenticated OR unknown/unverifiable · 1 = CONFIRMED logged-out
 *        Only a CONFIRMED logged-out crawl is ever nonzero. "Cannot verify" (no
 *        AUTH_CHECK_URL, probe error, ambiguous status) exits 0 with
 *        authVerified:null, so a missing config can never halt a run. Callers must
 *        gate on _auth.json's authVerified === false, never on the exit code.
 *
 * Usage: node auth/authed-check.mjs <host-dir> <role>   Env: CREDS, OUTROOT, INSECURE_TLS
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { huntUA } from '../lib/ua.mjs';
import { loadSession, cookiesFor } from '../lib/session.mjs';

if (process.env.INSECURE_TLS === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const [rel, roleArg] = process.argv.slice(2);
if (!rel || !roleArg) { console.error('usage: node auth/authed-check.mjs <host-dir> <role>'); process.exit(0); }
const DIR = path.resolve(rel);
const role = roleArg;
const OUTROOT = process.env.OUTROOT || 'out';
const CREDS = process.env.CREDS || path.resolve('creds.env');
// A self-identifying UA is the wrong default on a bot-managed target (Akamai 502s it). lib/ua.mjs.
const UA = huntUA('authed-check');
// Edge/bot-manager verdicts: about the REQUEST, never evidence that a credential died.
const EDGE_STATUS = new Set([403, 429, 502, 503]);
const outFile = path.join(DIR, 'roles', role, '_auth.json');
const write = (o) => { try { writeFileSync(outFile, JSON.stringify({ role, checkedAt: new Date().toISOString(), ...o }, null, 2)); } catch {} };

// creds.env → AUTH_CHECK_URL + SUCCESS (no secrets needed here)
let AUTH_CHECK_URL = '', SUCCESS = '';
if (existsSync(CREDS)) for (const l of readFileSync(CREDS, 'utf8').split(/\r?\n/)) {
  const m = l.trim().match(/^(AUTH_CHECK_URL|SUCCESS)\s*=\s*(.*)$/); if (!m) continue;
  const v = m[2].replace(/^["']|["']$/g, ''); if (m[1] === 'AUTH_CHECK_URL') AUTH_CHECK_URL = v; else SUCCESS = v;
}
// Unverifiable is NOT a failure: exit 0 so no caller that checks the exit status can
// stall the pipeline on an engagement that simply has no AUTH_CHECK_URL configured.
if (!AUTH_CHECK_URL) { write({ authVerified: null, reason: 'no AUTH_CHECK_URL in creds.env — cannot verify' }); console.error(`[authed-check] ${role}: no AUTH_CHECK_URL in creds.env — auth verification is DISABLED. Add AUTH_CHECK_URL=<a page that requires login> to creds.env.`); process.exit(0); }

// cookies the crawl actually has: captured session first, else the role's storage.json
let cookiePairs = [];
const host = (() => { try { return new URL(AUTH_CHECK_URL).hostname; } catch { return ''; } })();
const sess = loadSession(role, OUTROOT, host);
if (sess) cookiePairs = cookiesFor(sess, host).map(c => [c.name, c.value]);
if (!cookiePairs.length) {
  try {
    const st = JSON.parse(readFileSync(path.join(DIR, 'roles', role, 'storage.json'), 'utf8'));
    const arr = Array.isArray(st) ? st : (st.cookies || []);
    const chm = (h, d) => { if (!d) return false; d = d.replace(/^\./, '').toLowerCase(); h = h.toLowerCase(); return h === d || h.endsWith('.' + d); };
    if (Array.isArray(arr) && arr.length && typeof arr[0] === 'object') cookiePairs = arr.filter(c => c.name && (!c.domain || chm(host, c.domain))).map(c => [c.name, c.value]);
    else if (st && typeof st === 'object' && !Array.isArray(st)) cookiePairs = Object.entries(st).filter(([, v]) => typeof v === 'string');
  } catch {}
}
const cookieHeader = cookiePairs.filter(([n]) => n).map(([n, v]) => `${n}=${v}`).join('; ');

// A single transport failure must not decide this. authVerified:null disables the auth gate for
// the WHOLE run (by design — unverifiable is not a failure), so one transient connection reset
// would silently switch off the check that stops a logged-out crawl being reported as
// authenticated surface. A connection error is absence of a test, so retry before accepting it.
const probe = async () => {
  let last = '';
  for (let attempt = 1; attempt <= 3; attempt++) {
    const r = await fetch(AUTH_CHECK_URL, { headers: { 'User-Agent': UA, ...(cookieHeader ? { Cookie: cookieHeader } : {}) }, redirect: 'follow' })
      .catch(e => ({ _err: String((e && e.message) || e) }));
    if (!r._err) return r;
    last = r._err;
    if (attempt < 3) await new Promise(s => setTimeout(s, 250 * attempt));
  }
  return { _err: last, _attempts: 3 };
};
const res = await probe();
if (res._err) {
  write({ authVerified: null, reason: `probe failed after 3 attempts: ${res._err.slice(0, 80)}` });
  console.log(`[authed-check] ${role}: probe error after 3 attempts — unknown.`);
} else {
  const body = (await res.text()).slice(0, 8000);
  const finalUrl = res.url || AUTH_CHECK_URL;
  const normUrl = (u) => u.replace(/\/+$/, '').replace(/^https?:\/\/(www\.)?/i, '');
  const bouncedToLogin = /\/(login|sign-?in|sso)(\/|\?|$)/i.test(finalUrl) && normUrl(finalUrl) !== normUrl(AUTH_CHECK_URL);
  const loginForm = /<input[^>]+type=["']?password/i.test(body) && !/(logout|sign ?out|my account|dashboard)/i.test(body);
  let authVerified, reason;
  // An edge status with no login bounce is NOT a logged-out verdict. Without this the SUCCESS
  // branch below reports "marker missing (502)" as authVerified:false — a live session reported
  // dead, which escalates to a re-capture. A bounce to login or a password form still wins, since
  // those are positive evidence of being logged out.
  if (EDGE_STATUS.has(res.status) && !bouncedToLogin && !loginForm) {
    authVerified = null;
    reason = `INDETERMINATE (${res.status}) — edge/bot-manager verdict about the request, not the credential. Resolve the UA/header shape before concluding the session is dead.`;
  } else if (SUCCESS) {
    const hit = finalUrl.includes(SUCCESS) || body.includes(SUCCESS.replace(/^[.#\[]/, ''));
    authVerified = hit; reason = hit ? `SUCCESS marker present (${res.status})` : `SUCCESS marker missing (${res.status}${bouncedToLogin ? ', bounced to login' : ''})`;
  } else if (bouncedToLogin || loginForm) {
    authVerified = false; reason = `logged-out (${res.status}${bouncedToLogin ? ', bounced to login' : ', login form on authed URL'})`;
  } else if (res.status >= 200 && res.status < 400) {
    authVerified = true; reason = `reached authed URL (${res.status}) with no login bounce`;
  } else {
    authVerified = null; reason = `inconclusive (${res.status}) — not a clear login bounce`;
  }
  write({ authVerified, reason, status: res.status, finalUrl: finalUrl.slice(0, 120), hadCookies: cookiePairs.length });
  console.log(`[authed-check] ${role}: ${authVerified === true ? 'AUTHENTICATED' : authVerified === false ? 'LOGGED-OUT' : 'UNKNOWN'} — ${reason}`);
  process.exitCode = authVerified === false ? 1 : 0;
}
