/**
 * session.mjs — shared helpers for a CAPTURED authenticated session.
 *
 * Some logins can't be scripted (passwordless email-code, SSO, MFA). For those a `hunt-login` agent
 * logs in once in a real browser, reads any emailed code over Gmail MCP, and saves the browser's
 * storage state (Playwright `browser_storage_state` format) to:
 *
 *     out/_creds/session-<role>@<etld+1>.json   (keyed by engagement domain — item 36)
 *     out/_creds/session-<role>.json            (legacy / unkeyed — still read as a fallback)
 *
 * Keying by eTLD+1 means two engagements sharing one OUTROOT (or one role name) never overwrite each
 * other's sessions. Readers pass the target host; the keyed file wins when it exists, else legacy.
 *
 * The collectors (http-crawl) and specialist agents then REUSE that one session instead of each
 * logging in again — so the authenticated crawl actually sees the real surface.
 */
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { baseDomain } from './scopefile.mjs';

const safeRole = (role) => String(role || 'user').replace(/[^a-zA-Z0-9_-]/g, '_');
const hostOf = (h) => { if (!h) return ''; try { return new URL(String(h).includes('://') ? h : 'https://' + h).hostname.toLowerCase(); } catch { return String(h).toLowerCase(); } };
/** engagement key for a host: eTLD+1 (co.uk-aware), e.g. api.staging.example.com → example.com */
export const sessionKey = (host) => { const h = hostOf(host); if (!h) return ''; try { return baseDomain(h) || h; } catch { return h; } };

/** Path of the session file. With a host → keyed `session-<role>@<etld+1>.json`; without → legacy. */
export const sessionPath = (role, outroot = process.env.OUTROOT || 'out', host = '') => {
  const k = sessionKey(host);
  return path.resolve(outroot, '_creds', `session-${safeRole(role)}${k ? '@' + k : ''}.json`);
};
/** All paths a reader should try, keyed first then legacy. */
export const sessionCandidates = (role, outroot = process.env.OUTROOT || 'out', host = '') => {
  const out = []; if (host) out.push(sessionPath(role, outroot, host)); out.push(sessionPath(role, outroot)); return [...new Set(out)];
};
/** First existing session file for the role (keyed → legacy), or null. */
export const findSessionFile = (role, outroot, host) => sessionCandidates(role, outroot, host).find(p => existsSync(p)) || null;

export function loadSession(role, outroot, host = '') {
  const p = findSessionFile(role, outroot, host);
  if (!p) return null;
  try {
    const s = JSON.parse(readFileSync(p, 'utf8'));
    if (!s || !Array.isArray(s.cookies)) return null;
    return { cookies: s.cookies, origins: Array.isArray(s.origins) ? s.origins : [], path: p };
  } catch { return null; }
}

// a captured session is "present" if it carries at least one cookie that hasn't expired.
export function sessionHasCookies(s) {
  if (!s || !Array.isArray(s.cookies)) return false;
  const now = Date.now() / 1000;
  return s.cookies.some(c => c && c.name && (c.expires == null || c.expires < 0 || c.expires > now));
}

const cookieHostMatch = (host, domain) => {
  host = String(host).toLowerCase(); domain = String(domain || '').replace(/^\./, '').toLowerCase();
  return !!domain && (host === domain || host.endsWith('.' + domain));
};

// Cookie: header string for a given request host, from the captured cookies that apply to it.
export function cookieHeaderFor(s, host) {
  if (!s || !Array.isArray(s.cookies)) return '';
  const now = Date.now() / 1000;
  return s.cookies
    .filter(c => c && c.name && cookieHostMatch(host, c.domain) && (c.expires == null || c.expires < 0 || c.expires > now))
    .map(c => `${c.name}=${c.value}`).join('; ');
}

// captured cookies that apply to a given request host (non-expired).
export function cookiesFor(s, host) {
  if (!s || !Array.isArray(s.cookies)) return [];
  const now = Date.now() / 1000;
  return s.cookies.filter(c => c && c.name && cookieHostMatch(host, c.domain) && (c.expires == null || c.expires < 0 || c.expires > now));
}

// captured localStorage for an origin (Playwright storage_state `origins`). SPAs often keep the
// auth token here, so restoring it logs the app in without a cookie.
export function localStorageFor(s, origin) {
  if (!s || !Array.isArray(s.origins)) return [];
  const m = s.origins.find(o => o.origin === origin);
  return (m && Array.isArray(m.localStorage)) ? m.localStorage : [];
}

// seed a Map-based cookie jar from a captured session, for a given request host.
// stores full cookie objects (name, value, domain, path, secure, httpOnly, sameSite).
export function primeJar(jar, s, host) {
  if (!s || !Array.isArray(s.cookies)) return 0;
  const now = Date.now() / 1000; let n = 0;
  for (const c of s.cookies) {
    if (!c || !c.name || !cookieHostMatch(host, c.domain)) continue;
    if (!(c.expires == null || c.expires < 0 || c.expires > now)) continue;
    const dom = (c.domain || host).replace(/^\./, '');
    jar.set(`${c.name}@${dom}`, {
      name: c.name, value: c.value,
      domain: dom, path: c.path || '/',
      secure: !!c.secure, httpOnly: !!c.httpOnly,
      sameSite: c.sameSite || 'Lax',
    }); n++;
  }
  return n;
}
