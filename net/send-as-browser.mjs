#!/usr/bin/env node
/**
 * send-as-browser.mjs — browser-backed "send-as" for CSRF-protected endpoints.
 *
 * Same interface as send-as.mjs but uses Playwright to:
 *   1. Load the role's stored session (cookies + localStorage) into an isolated BrowserContext.
 *   2. Navigate to the target origin to let JS set CSRF tokens (x-xsrf-token, _csrf, etc.).
 *   3. Execute the request from inside the browser's JS context with fetch(), so the CSRF
 *      token, cookies, and any JS-set headers are sent automatically.
 *   4. Return the same JSON shape as send-as.mjs for seamless pipeline integration.
 *
 * When to use this vs send-as.mjs:
 *   - send-as.mjs: fast, curl-level testing — works for GET endpoints and POST endpoints
 *     without CSRF protection. Use by default.
 *   - send-as-browser.mjs: required for POST/PUT/DELETE endpoints that need a CSRF token
 *     set by JavaScript (x-xsrf-token from cookie, meta tag, or /init endpoint). Use when
 *     send-as.mjs gets 401 "invalid csrf token" or 403 from a CSRF check.
 *
 * SAFETY: same guards as send-as.mjs — scope lock, destructive-write guard, AUTHORIZED=1.
 *
 * Usage:
 *   AUTHORIZED=1 node net/send-as-browser.mjs out/<host> <role> <METHOD> <url> [--body '<json>'] [--ct <content-type>] [--disposable] [--init-url <url>]
 * Output (stdout JSON): { role, method, url, status, len, bodyHash, contentType, location, bodySnippet, csrfSource }
 *
 * --init-url: optional URL to navigate to before sending the request (defaults to target origin root).
 *   The browser loads this page first so JS can set CSRF cookies/headers.
 */
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { chromium } from 'playwright';
import { loadSession, sessionHasCookies, cookiesFor, localStorageFor } from '../lib/session.mjs';

const [, , outArg, role, methodArg, url, ...rest] = process.argv;
if (!outArg || !role || !methodArg || !url) {
  console.error("usage: AUTHORIZED=1 node net/send-as-browser.mjs out/<host> <role> <METHOD> <url> [--body '<json>'] [--ct <type>] [--disposable] [--init-url <url>]");
  process.exit(1);
}
const method = methodArg.toUpperCase();
const getFlag = (name) => { const i = rest.indexOf(name); return i >= 0 ? (rest[i + 1] || '') : null; };
const body = getFlag('--body');
const ct = getFlag('--ct') || 'application/json';
const disposable = rest.includes('--disposable');
const initUrl = getFlag('--init-url');

const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(outArg);
if (!existsSync(path.join(DIR, 'roles'))) DIR = path.resolve(OUTROOT, outArg);
const hostDir = path.basename(DIR);

// scope lock
let SCOPE = [];
try {
  const sm = JSON.parse(readFileSync(path.join(DIR, 'surface-map.json'), 'utf8'));
  if (sm.scope && sm.scope.length) SCOPE = sm.scope.map(s => s.toLowerCase());
  else if (sm.target) { try { SCOPE = [new URL(sm.target).hostname.toLowerCase()]; } catch {} }
} catch {}
if (!SCOPE.length) { const bare = hostDir.replace(/_\d+$/, '').toLowerCase(); SCOPE = [bare]; }
const inScope = (h) => { const hl = h.toLowerCase(); return SCOPE.some(s => hl === s || hl.endsWith('.' + s)); };
let host; try { host = new URL(url).hostname; } catch { console.error('bad url'); process.exit(1); }
if (!inScope(host)) {
  console.error(JSON.stringify({ error: 'out-of-scope', host, scope: SCOPE })); process.exit(2);
}

// destructive-write guard
const looksId = (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) || /^[0-9a-f]{24}$/i.test(s) || (/^\d{2,}$/.test(s) && Number(s) > 9) || (/^[0-9a-f]{10,}$/i.test(s));
const THROWAWAY = '999000999';
const destructive = method === 'DELETE' || (method === 'POST' && /delete|remove|destroy|cancel|revoke|disable|ban|wipe|reset|deactivate/i.test(url));
if (destructive && !disposable) {
  let realId = false;
  try { const u = new URL(url); u.pathname.split('/').forEach(s => { if (looksId(s) && s !== THROWAWAY) realId = true; }); } catch {}
  if (realId) { console.error(JSON.stringify({ error: 'blocked-destructive-on-real-id', hint: `use the throwaway id (${THROWAWAY}) to test the authz gate, or pass --disposable` })); process.exit(3); }
}

if (process.env.AUTHORIZED !== '1') { console.error(JSON.stringify({ error: 'not-authorized', hint: 'set AUTHORIZED=1' })); process.exit(4); }

async function main() {
  const targetOrigin = new URL(url).origin;
  const sess = loadSession(role, OUTROOT, new URL(url).hostname);
  const hasSess = !!sess && sessionHasCookies(sess);

  const browser = await chromium.launch({ headless: true });
  const contextOpts = {
    userAgent: process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36',
    viewport: { width: 1280, height: 720 },
    ignoreHTTPSErrors: true,
  };

  if (hasSess) {
    const sessHost = new URL(url).hostname;
    const cookies = cookiesFor(sess, sessHost);
    const pwCookies = cookies.map(c => {
      const domain = (c.domain || sessHost).replace(/^\./, '');
      return {
        name: c.name, value: String(c.value), domain,
        path: c.path || '/', secure: c.secure !== false,
        httpOnly: !!c.httpOnly,
        sameSite: c.sameSite === 'strict' ? 'Strict' : c.sameSite === 'lax' ? 'Lax' : 'None',
      };
    }).filter(c => c.name && c.value);
    contextOpts.storageState = { cookies: pwCookies, origins: [] };

    const lsItems = localStorageFor(sess, targetOrigin);
    if (lsItems.length) {
      contextOpts.storageState.origins = [{
        origin: targetOrigin,
        localStorage: lsItems.map(it => Array.isArray(it) ? { name: it[0], value: String(it[1]) } : { name: it.name, value: String(it.value) }),
      }];
    }
  }

  const context = await browser.newContext(contextOpts);
  const page = await context.newPage();

  // helper: read CSRF token from context cookies (Playwright can read httpOnly)
  const findCsrfCookie = async () => {
    const cookies = await context.cookies();
    const xsrf = cookies.find(c => /^xsrf[-_]?token$/i.test(c.name));
    if (xsrf) return { source: 'cookie', header: 'x-xsrf-token', value: xsrf.value };
    const csrf = cookies.find(c => /^csrf[-_]?token$/i.test(c.name));
    if (csrf) return { source: 'cookie', header: 'x-csrf-token', value: csrf.value };
    return null;
  };

  // Strategy 1: check if CSRF token is already in the session cookies
  let csrfSource = 'none';
  let finalCsrf = await findCsrfCookie();
  if (finalCsrf) { csrfSource = 'session-cookie'; }

  // Strategy 2: navigate to the target page (init-url or origin root) to trigger JS
  if (!finalCsrf) {
    const navTarget = initUrl || targetOrigin + '/';
    try {
      await page.goto(navTarget, { waitUntil: 'domcontentloaded', timeout: 20000 });
      await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {});
    } catch {}
    finalCsrf = await findCsrfCookie();
    if (finalCsrf) csrfSource = 'page-load';
  }

  // Strategy 3: try page-level JS extraction (visible cookies, meta tags, hidden inputs)
  if (!finalCsrf) {
    finalCsrf = await page.evaluate(() => {
      const xsrf = document.cookie.split(';').map(c => c.trim()).find(c => /^xsrf[-_]?token=/i.test(c));
      if (xsrf) return { source: 'js-cookie', header: 'x-xsrf-token', value: xsrf.split('=').slice(1).join('=') };
      const csrf = document.cookie.split(';').map(c => c.trim()).find(c => /^csrf[-_]?token=/i.test(c));
      if (csrf) return { source: 'js-cookie', header: 'x-csrf-token', value: csrf.split('=').slice(1).join('=') };
      const meta = document.querySelector('meta[name="csrf-token"]');
      if (meta) return { source: 'meta-tag', header: 'x-csrf-token', value: meta.getAttribute('content') };
      const input = document.querySelector('input[name="_csrf"], input[name="csrf_token"], input[name="_token"]');
      if (input) return { source: 'hidden-input', header: 'x-csrf-token', value: input.value };
      return null;
    }).catch(() => null);
    if (finalCsrf) csrfSource = finalCsrf.source;
  }

  // Strategy 4: fetch init/csrf endpoints — prefer discovered URLs from crawl, then common fallbacks
  if (!finalCsrf) {
    const apiHost = (() => { try { return new URL(url).origin; } catch { return targetOrigin; } })();
    let discoveredInits = [];
    try {
      const sm = JSON.parse(readFileSync(path.join(DIR, 'surface-map.json'), 'utf8'));
      if (Array.isArray(sm.csrfInitUrls)) discoveredInits = sm.csrfInitUrls;
    } catch {}
    const fallbackPaths = ['/ajax/1/init', '/api/init', '/api/csrf', '/api/v1/init'];
    const initPaths = [
      ...discoveredInits,
      ...fallbackPaths.map(p => apiHost + p),
    ].filter((v, i, a) => a.indexOf(v) === i);
    for (const initEndpoint of initPaths) {
      try {
        const r = await context.request.get(initEndpoint, { timeout: 10000 });
        if (r.ok()) {
          // check if init set a CSRF cookie
          finalCsrf = await findCsrfCookie();
          if (finalCsrf) { csrfSource = 'init-cookie'; break; }
          // parse the response body for common CSRF token field names
          try {
            const body = await r.text();
            const json = JSON.parse(body);
            const search = (obj, depth = 0) => {
              if (depth > 3 || !obj || typeof obj !== 'object') return null;
              for (const [k, v] of Object.entries(obj)) {
                if (/^csrf[-_]?token$/i.test(k) && typeof v === 'string' && v.length > 8)
                  return { source: 'init-body', header: 'x-xsrf-token', value: v };
                if (/^xsrf[-_]?token$/i.test(k) && typeof v === 'string' && v.length > 8)
                  return { source: 'init-body', header: 'x-xsrf-token', value: v };
                if (typeof v === 'object' && v && !Array.isArray(v)) {
                  const found = search(v, depth + 1);
                  if (found) return found;
                }
              }
              return null;
            };
            finalCsrf = search(json);
            if (finalCsrf) { csrfSource = 'init-body'; break; }
          } catch {}
        }
      } catch {}
    }
  }

  // execute the actual request via Playwright API request (shares the cookie jar)
  const headers = {};
  if (!['GET', 'HEAD'].includes(method)) headers['Content-Type'] = ct;
  if (finalCsrf) headers[finalCsrf.header] = finalCsrf.value;

  let result;
  try {
    const opts = { headers, timeout: 20000, ignoreHTTPSErrors: true, maxRedirects: 0 };
    if (!['GET', 'HEAD'].includes(method)) opts.data = body != null ? body : '{}';
    const r = await context.request.fetch(url, { method, ...opts });
    const text = await r.text();
    result = {
      status: r.status(), len: text.length,
      contentType: r.headers()['content-type'] || '',
      location: r.headers()['location'] || '',
      bodySnippet: text.slice(0, 800),
      bodyFull: text,
    };
  } catch (e) {
    result = { error: String(e.message || e) };
  }

  await context.close();
  await browser.close();

  if (result.error) {
    console.log(JSON.stringify({ role, method, url, error: result.error, csrfSource }, null, 2));
  } else {
    console.log(JSON.stringify({
      role, roleCookie: hasSess ? 'present(masked)' : 'none',
      method, url,
      status: result.status, len: result.len,
      bodyHash: createHash('sha256').update(result.bodyFull || '').digest('hex').slice(0, 12),
      contentType: result.contentType,
      location: result.location,
      bodySnippet: result.bodySnippet,
      csrfSource,
    }, null, 2));
  }
}

main().catch(e => {
  console.error(JSON.stringify({ error: 'fatal', message: String(e.message || e).slice(0, 200) }));
  process.exitCode = 1;
});
