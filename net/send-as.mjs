#!/usr/bin/env node
/**
 * send-as.mjs — the access-control agent's "hands": send ONE request as a given role.
 *
 * It is dumb muscle. It does NOT decide anything — no oracle, no findings. The
 * hunt-access-control / hunt-idor AGENT calls it per request, reads the response,
 * and does all the judging (blocked vs got-through, owner-data check, severity).
 *
 * It reads the role's saved cookie from out/<host>/roles/<role>/storage.json (never
 * prints it), sends the request, and returns the response as JSON for the agent.
 *
 * SAFETY (mechanical, non-negotiable — so the agent can test freely without risk):
 *   - sends nothing unless AUTHORIZED=1.
 *   - url host must match the <host> directory (scope lock).
 *   - GET/HEAD/PUT/PATCH: allowed (PUT/PATCH is how the agent does the idempotent
 *     no-op write-back — recoverable by construction).
 *   - DELETE or destructive-looking POST against a REAL id: REFUSED unless the id is
 *     the throwaway (999000999) or you pass --disposable (operator says the object is
 *     safe to destroy). This guarantees real data is never destroyed.
 *
 * Auto-fallback: when a non-GET/HEAD request gets a CSRF error in the response body
 * (e.g. "invalid csrf token"), send-as automatically retries via send-as-browser.mjs
 * which uses Playwright to extract and send the CSRF token. The output JSON gains
 * `browserFallback: true` and `csrfSource` when this happens. Disable with --no-browser-fallback.
 *
 * Usage:
 *   AUTHORIZED=1 node net/send-as.mjs out/<host> <role> <METHOD> <url> [--body '<json>'] [--ct <content-type>] [--disposable] [--no-browser-fallback] [--no-retry] [--init-url <url>] [--capture] [--burst N]
 *
 * RACE primitive (item 42): --burst N sends N identical copies with LAST-BYTE SYNC — every request is
 * written except its final byte, then all final bytes are released in one tight loop — over ONE HTTP/2
 * connection (multiplexed streams) when the server speaks h2, else N parallel HTTP/1.1 sockets. Output is
 * one JSON with per-copy status/len/hash/responseClass + a summary (statuses, distinct bodies, 2xx count).
 * The destructive guard + scope lock + AUTHORIZED gate apply exactly as for a single request.
 * Output (stdout JSON): { role, method, url, status, len, bodyHash, contentType, location, bodySnippet,
 *   [browserFallback, csrfSource, retries, sessionExpired, transientFailure, wafBlocked, wafVendor, captured] }
 */
import { readFileSync, writeFileSync, appendFileSync, existsSync, statSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { detectWaf, backoffMs } from '../lib/waf.mjs';
import { classifyResponse } from '../lib/response-class.mjs';   // shared oracle (item 29)
import { findSessionFile, sessionPath } from '../lib/session.mjs';
import { redact, redactionPatterns, redactionSummary } from '../lib/redact.mjs';
import http2 from 'node:http2';
import tls from 'node:tls';
import net from 'node:net';

// pentest targets often have broken/expired TLS — allow ignoring cert validation when asked
if (process.env.INSECURE_TLS === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

// Burp Suite proxy: set BURP_PROXY=127.0.0.1:8080 to route requests through Burp
const BURP_PROXY = process.env.BURP_PROXY || '';
let proxyAgent = null;
if (BURP_PROXY) {
  try {
    const { ProxyAgent } = await import('undici');
    const proxyUrl = BURP_PROXY.includes('://') ? BURP_PROXY : `http://${BURP_PROXY}`;
    proxyAgent = new ProxyAgent(proxyUrl);
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  } catch {
    console.error('[send-as] BURP_PROXY set but undici ProxyAgent unavailable — requests will NOT go through Burp');
  }
}

const [, , outArg, role, methodArg, url, ...rest] = process.argv;
if (!outArg || !role || !methodArg || !url) {
  console.error("usage: AUTHORIZED=1 node net/send-as.mjs out/<host> <role> <METHOD> <url> [--body '<json>'] [--ct <type>] [--disposable] [--no-browser-fallback] [--no-retry] [--init-url <url>]");
  process.exit(1);
}
const method = methodArg.toUpperCase();
const getFlag = (name) => { const i = rest.indexOf(name); return i >= 0 ? (rest[i + 1] || '') : null; };
const body = getFlag('--body');
const ct = getFlag('--ct') || 'application/json';
const disposable = rest.includes('--disposable');
// --header 'Name: value' (repeatable) — needed for header-override / client-IP-spoof authz probes
const EXTRA_HEADERS = {};
for (let i = 0; i < rest.length; i++) {
  if (rest[i] !== '--header' && rest[i] !== '-H') continue;
  const raw = rest[i + 1] || ''; const j = raw.indexOf(':');
  if (j > 0) EXTRA_HEADERS[raw.slice(0, j).trim()] = raw.slice(j + 1).trim();
}
const BURST = Math.min(200, Math.max(0, Number(getFlag('--burst') || 0)));

const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(outArg);
if (!existsSync(path.join(DIR, 'roles'))) DIR = path.resolve(OUTROOT, outArg);
const hostDir = path.basename(DIR);

// scope lock: url host must be in scope (reads scope from surface-map, falls back to hostDir match)
let SCOPE = [];
try { const sm = JSON.parse(readFileSync(path.join(DIR, 'surface-map.json'), 'utf8'));
  if (sm.scope && sm.scope.length) SCOPE = sm.scope.map(s => {
    // scope entries may be bare hostnames OR full origins ("https://host") — normalize to hostname
    const t = String(s).trim().toLowerCase();
    if (!t) return t;
    if (/^[a-z][a-z0-9+.-]*:\/\//.test(t)) { try { return new URL(t).hostname; } catch { return t; } }
    return t.replace(/^\/+/, '').split('/')[0];
  }).filter(Boolean);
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
  const isThrowaway = (s) => s === THROWAWAY || /^0{8}-0{4}-4000-8000-0{12}$/i.test(s) || /^0{24}$/.test(s) || /^f{10,}$/i.test(s);
  try { const u = new URL(url); u.pathname.split('/').forEach(s => { if (looksId(s) && !isThrowaway(s)) realId = true; }); for (const [, v] of u.searchParams) if (looksId(v) && !isThrowaway(v)) realId = true; } catch {}
  // ids in a JSON body count too (item 2 was skipped by the operator; this only widens the DELETE/destructive-POST check)
  if (!realId && body) { try { const walk = (o, d) => { if (!o || typeof o !== 'object' || d > 3) return; for (const [k, v] of Object.entries(o)) { if (/(^|_)(id|uuid|guid)$/i.test(k) && looksId(String(v)) && !isThrowaway(String(v))) realId = true; walk(v, d + 1); } }; walk(JSON.parse(body), 0); } catch {} }
  if (realId) { console.error(JSON.stringify({ error: 'blocked-destructive-on-real-id', hint: `use the throwaway id (${THROWAWAY}) to test the authz gate, or pass --disposable if this object is operator-sanctioned to destroy` })); process.exit(3); }
}

if (process.env.AUTHORIZED !== '1') { console.error(JSON.stringify({ error: 'not-authorized', hint: 'set AUTHORIZED=1 to actually send (authorized targets only)' })); process.exit(4); }

// load the role's cookie: prefer captured session (fresh, from hunt-login), fall back to crawl storage
const capFile = findSessionFile(role, OUTROOT, host) || sessionPath(role, OUTROOT, host);   // keyed (session-<role>@<etld+1>) → legacy (item 36)
const stFile = path.join(DIR, 'roles', role, 'storage.json');
const cookieHostMatch = (h, d) => { if (!d) return false; d = d.replace(/^\./, '').toLowerCase(); h = h.toLowerCase(); return h === d || h.endsWith('.' + d); };
let sessionLoadedAt = 0;

function loadCookies() {
  try {
    const src = existsSync(capFile) ? capFile : stFile;
    sessionLoadedAt = statSync(src).mtimeMs;
    const st = JSON.parse(readFileSync(src, 'utf8'));
    return (st.cookies || []).filter(c => c.name && (!c.domain || cookieHostMatch(host, c.domain))).map(c => `${c.name}=${c.value}`).join('; ');
  } catch { return ''; }
}

async function tryAutoLogin() {
  const loginScript = path.join(__dirname, 'auto-login.mjs');
  if (!existsSync(loginScript)) return false;
  const CREDS = process.env.CREDS || path.resolve('creds.env');
  if (!existsSync(CREDS)) return false;
  console.error(`[send-as] session expired — auto-login attempt for role '${role}'`);
  try {
    const sp = spawnSync(process.execPath, [loginScript, role], {
      env: { ...process.env, CREDS }, encoding: 'utf8', timeout: 90000,
    });
    if (sp.stderr) console.error(sp.stderr.trimEnd());
    return sp.status === 0 && existsSync(capFile);
  } catch (e) {
    console.error(`[send-as] auto-login failed: ${String(e.message || e).slice(0, 100)}`);
    return false;
  }
}

let cookie = loadCookies();
const haveCookie = !!cookie;

const CSRF_RX = [
  /invalid\s+csrf/i, /csrf\s+token\s+(is\s+)?(invalid|missing|expired|required)/i,
  /missing\s+csrf/i, /xsrf\s+token\s+(is\s+)?(invalid|missing|expired|required)/i,
  /bad\s+csrf/i, /csrf.{0,20}(failed|rejected|mismatch)/i,
];
const noBrowserFallback = rest.includes('--no-browser-fallback');
const isMutating = !['GET', 'HEAD'].includes(method);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const browserScript = path.join(__dirname, 'send-as-browser.mjs');

const RETRYABLE = new Set([429, 502, 503, 504]);
const MAX_RETRIES = rest.includes('--no-retry') ? 0 : 2;
const BACKOFF = [1500, 4000];
const SESSION_EXPIRED_RX = [
  /session\s+(has\s+)?expired/i, /session\s+timed?\s*out/i, /session\s+invalid/i,
  /token\s+(has\s+)?expired/i, /token\s+invalid/i, /jwt\s+expired/i,
  /please\s+(re-?)?log\s*in/i, /please\s+sign\s*in/i, /authentication\s+required/i,
  /not\s+authenticated/i, /unauthorized\s+access/i,
];

async function sendRequest() {
  const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 15000);
  try {
    const headers = { 'User-Agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0 (access-control-agent)' };
    if (cookie) headers['Cookie'] = cookie;
    const opts = { method, headers, redirect: 'manual', signal: ctl.signal };
    if (isMutating) { headers['Content-Type'] = ct; opts.body = body != null ? body : '{}'; }
    Object.assign(headers, EXTRA_HEADERS);
    if (proxyAgent) opts.dispatcher = proxyAgent;
    const r = await fetch(url, opts);
    const text = await r.text();
    return { r, text };
  } finally { clearTimeout(timer); }
}

const toHeaders = (r) => { const o = {}; for (const [k, v] of r.headers.entries()) o[k] = v; return o; };

// ── RACE primitive: --burst N (last-byte sync over one h2 connection, h1 fallback) ──
async function burstH2(u, n, hdrs, payload) {
  return new Promise((resolve, reject) => {
    const session = http2.connect(u.origin, { rejectUnauthorized: process.env.INSECURE_TLS !== '1' });
    const t0 = Date.now(); const results = []; let settled = 0; let streams = [];
    const finish = () => { try { session.close(); } catch {} resolve(results); };
    const timer = setTimeout(() => { if (settled < n) { results.push(...Array.from({ length: n - settled }, (_, i) => ({ i: settled + i, status: 0, len: 0, error: 'timeout' }))); finish(); } }, 20000);
    session.on('error', (e) => { clearTimeout(timer); try { session.close(); } catch {} reject(e); });
    session.on('connect', () => {
      if (session.alpnProtocol && session.alpnProtocol !== 'h2') { clearTimeout(timer); try { session.close(); } catch {} return reject(new Error('no-h2')); }
      const last = payload.length ? payload.slice(-1) : '';
      const head = payload.length ? payload.slice(0, -1) : '';
      for (let i = 0; i < n; i++) {
        const h = { ':method': method, ':path': u.pathname + u.search, ':authority': u.host, ':scheme': u.protocol.replace(':', ''), ...hdrs };
        if (payload.length) h['content-length'] = String(Buffer.byteLength(payload));
        const s = session.request(h, { endStream: !payload.length });
        const rec = { i, status: 0, len: 0, body: '', headers: {}, ms: 0 };
        s.on('response', (rh) => { rec.status = Number(rh[':status'] || 0); for (const [k, v] of Object.entries(rh)) if (!k.startsWith(':')) rec.headers[k] = Array.isArray(v) ? v.join('; ') : String(v); });
        s.setEncoding('utf8'); s.on('data', (c) => { if (rec.body.length < 200000) rec.body += c; });
        const done = () => { if (rec._done) return; rec._done = true; rec.ms = Date.now() - t0; rec.len = rec.body.length; results.push(rec); if (++settled >= n) { clearTimeout(timer); finish(); } };
        s.on('end', done); s.on('close', done); s.on('error', (e) => { rec.error = String(e.message || e); done(); });
        if (payload.length && head.length) s.write(head);
        streams.push({ s, last });
      }
      // release every final byte in one tight loop (single-packet style)
      if (payload.length) for (const { s, last: lb } of streams) { try { s.end(lb); } catch {} }
    });
  });
}
function burstH1(u, n, hdrs, payload) {
  return new Promise((resolve) => {
    const port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
    const headLines = [`${method} ${u.pathname + u.search} HTTP/1.1`, `Host: ${u.host}`, 'Connection: close', ...Object.entries(hdrs).map(([k, v]) => `${k}: ${v}`)];
    if (payload.length) headLines.push(`Content-Length: ${Buffer.byteLength(payload)}`);
    const head = headLines.join('\r\n') + '\r\n\r\n';
    const full = head + payload; const last = full.slice(-1); const first = full.slice(0, -1);
    const socks = []; const results = []; let ready = 0, settled = 0; const t0 = Date.now();
    const finishAll = () => resolve(results);
    const timer = setTimeout(() => { for (const x of socks) try { x.sock.destroy(); } catch {} ; finishAll(); }, 20000);
    const release = () => { for (const x of socks) { try { x.sock.write(last); } catch {} } };
    for (let i = 0; i < n; i++) {
      const rec = { i, status: 0, len: 0, body: '', headers: {}, ms: 0 }; let raw = '';
      const onData = (c) => { raw += c; };
      const onEnd = () => { if (rec._done) return; rec._done = true; const sep = raw.indexOf('\r\n\r\n'); const hdr = sep >= 0 ? raw.slice(0, sep) : raw; rec.body = sep >= 0 ? raw.slice(sep + 4) : ''; rec.status = Number((hdr.match(/^HTTP\/\d\.\d (\d{3})/) || [])[1] || 0); for (const ln of hdr.split('\r\n').slice(1)) { const j = ln.indexOf(':'); if (j > 0) rec.headers[ln.slice(0, j).toLowerCase()] = ln.slice(j + 1).trim(); } if (/chunked/i.test(rec.headers['transfer-encoding'] || '')) { rec.body = rec.body.replace(/^[0-9a-f]+(;[^\r\n]*)?\r\n/gim, '').replace(/\r\n0\r\n\r\n$/, ''); } rec.len = rec.body.length; rec.ms = Date.now() - t0; results.push(rec); if (++settled >= n) { clearTimeout(timer); finishAll(); } };
      const sock = u.protocol === 'https:' ? tls.connect({ host: u.hostname, port, servername: u.hostname, rejectUnauthorized: process.env.INSECURE_TLS !== '1', ALPNProtocols: ['http/1.1'] }) : net.connect({ host: u.hostname, port });
      sock.setEncoding('utf8'); sock.on('data', onData); sock.on('end', onEnd); sock.on('close', onEnd); sock.on('error', (e) => { rec.error = String(e.message || e); onEnd(); });
      sock.on(u.protocol === 'https:' ? 'secureConnect' : 'connect', () => { sock.write(first); if (++ready >= n) setTimeout(release, 50); });
      socks.push({ sock });
    }
  });
}
if (BURST > 0) {
  const u = new URL(url);
  const hdrs = { 'user-agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0 (access-control-agent burst)' };
  if (cookie) hdrs['cookie'] = cookie;
  const payload = isMutating ? (body != null ? body : '{}') : '';
  if (isMutating) hdrs['content-type'] = ct;
  let results, transport = 'h2', h2err = null;
  try { results = await burstH2(u, BURST, hdrs, payload); } catch (e) { h2err = String(e.message || e); }
  if (!results) { transport = 'h1'; results = await burstH1(u, BURST, hdrs, payload); }
  results.sort((a, b) => a.i - b.i);
  const rows = results.map(x => ({ i: x.i, status: x.status, len: x.len, ms: x.ms, bodyHash: createHash('sha256').update(x.body || '').digest('hex').slice(0, 12), responseClass: classifyResponse(x.status, x.body || '', x.headers?.['content-type'] || '', x.headers?.['location'] || ''), ...(x.error ? { error: x.error } : {}) }));
  const statuses = {}; for (const x of rows) statuses[x.status] = (statuses[x.status] || 0) + 1;
  const distinct = new Set(rows.map(x => x.bodyHash)).size;
  const ok2xx = rows.filter(x => x.status >= 200 && x.status < 300).length;
  const out = { role, roleCookie: haveCookie ? 'present(masked)' : 'none', method, url, burst: BURST, transport, ...(h2err ? { h2Fallback: h2err } : {}), summary: { statuses, distinctBodies: distinct, success2xx: ok2xx, note: ok2xx > 1 ? `${ok2xx} copies succeeded — if the action should be once-only (coupon/transfer/vote), that is the race finding; verify the side effect server-side` : 'at most one copy succeeded — likely serialized/locked' }, results: rows, sampleBody: (results.find(x => x.status >= 200 && x.status < 300) || results[0] || {}).body?.slice(0, 600) || '' };
  try { const evDir = path.join(DIR, 'evidence'); mkdirSync(evDir, { recursive: true }); appendFileSync(path.join(evDir, 'request-log.jsonl'), JSON.stringify({ ts: new Date().toISOString(), role, method, url, burst: BURST, transport, statuses, distinctBodies: distinct, success2xx: ok2xx }) + '\n'); } catch {}
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}

let r, text, retries = 0, wafInfo = null;
try {
  ({ r, text } = await sendRequest());
  const shouldRetry = () => {
    if (RETRYABLE.has(r.status)) return true;
    const waf = detectWaf({ status: r.status, headers: toHeaders(r), body: text });
    if (waf.blocked) { wafInfo = waf; return true; }
    return false;
  };
  while (shouldRetry() && retries < MAX_RETRIES) {
    const hdrs = toHeaders(r);
    const delay = wafInfo
      ? backoffMs(retries, hdrs)
      : (r.status === 429 ? Math.min(parseInt(r.headers.get('retry-after') || '0', 10) * 1000 || BACKOFF[retries], 10000) : BACKOFF[retries]);
    console.error(`[send-as] ${r.status}${wafInfo ? ` (WAF: ${wafInfo.signal})` : ''} — retry ${retries + 1}/${MAX_RETRIES} in ${delay}ms`);
    await new Promise(ok => setTimeout(ok, delay));
    retries++;
    wafInfo = null;
    ({ r, text } = await sendRequest());
  }
} catch (e) {
  if (retries < MAX_RETRIES) {
    for (let i = retries; i < MAX_RETRIES; i++) {
      console.error(`[send-as] network error — retry ${i + 1}/${MAX_RETRIES} in ${BACKOFF[i]}ms`);
      await new Promise(ok => setTimeout(ok, BACKOFF[i]));
      retries = i + 1;
      try { ({ r, text } = await sendRequest()); break; } catch {}
    }
  }
  if (!r) {
    // TRANSPORT FAILURE — we never got a response. This is NOT evidence about the target.
    // Emit it in the same shape the consumer expects, with an explicit responseClass so an
    // agent told to "read responseClass" cannot silently read a missing field as a boring
    // result and conclude the endpoint is not vulnerable. Absence of a response is absence
    // of a test, not a negative finding.
    console.log(JSON.stringify({
      role, method, url,
      probeFailed: true,
      responseClass: 'transport-error',
      error: String(e.message || e),
      retries,
      note: 'NO RESPONSE RECEIVED — the request never completed. This is not a result about the target. Do NOT record a finding or a negative from this probe; fix connectivity/WAF/timeout and re-run.',
    }, null, 2));
    process.exit(7);   // 7 = transport failure, distinct from 0 = a response was obtained
  }
}

const result = {
  role, roleCookie: haveCookie ? 'present(masked)' : 'none',
  method, url,
  status: r.status, len: text.length,
  bodyHash: createHash('sha256').update(text).digest('hex').slice(0, 12),
  contentType: r.headers.get('content-type') || '',
  location: r.headers.get('location') || '',
  bodySnippet: text.slice(0, 800),
};
if (retries > 0) result.retries = retries;
result.responseClass = classifyResponse(r.status, text, result.contentType, result.location);

const looksSessionExpired = (r.status === 401 || r.status === 403) && SESSION_EXPIRED_RX.some(p => p.test(text));
if (looksSessionExpired) {
  result.sessionExpired = true;
  // attempt 1: check if session file was refreshed on disk since we loaded it
  let refreshed = false;
  try {
    const src = existsSync(capFile) ? capFile : stFile;
    if (statSync(src).mtimeMs > sessionLoadedAt) {
      cookie = loadCookies();
      if (cookie) {
        console.error(`[send-as] session file refreshed on disk — retrying with new cookies`);
        ({ r, text } = await sendRequest());
        const still401 = (r.status === 401 || r.status === 403) && SESSION_EXPIRED_RX.some(p => p.test(text));
        if (!still401) {
          refreshed = true;
          result.status = r.status; result.len = text.length;
          result.bodyHash = createHash('sha256').update(text).digest('hex').slice(0, 12);
          result.contentType = r.headers.get('content-type') || '';
          result.location = r.headers.get('location') || '';
          result.bodySnippet = text.slice(0, 800);
          result.responseClass = classifyResponse(r.status, text, result.contentType, result.location);
          result.sessionExpired = false;
          result.sessionRefreshed = 'disk-reload';
        }
      }
    }
  } catch {}
  // attempt 2: auto-login if creds.env has scriptable credentials
  if (!refreshed) {
    const loggedIn = await tryAutoLogin();
    if (loggedIn) {
      cookie = loadCookies();
      if (cookie) {
        ({ r, text } = await sendRequest());
        const still401 = (r.status === 401 || r.status === 403) && SESSION_EXPIRED_RX.some(p => p.test(text));
        if (!still401) {
          result.status = r.status; result.len = text.length;
          result.bodyHash = createHash('sha256').update(text).digest('hex').slice(0, 12);
          result.contentType = r.headers.get('content-type') || '';
          result.location = r.headers.get('location') || '';
          result.bodySnippet = text.slice(0, 800);
          result.responseClass = classifyResponse(r.status, text, result.contentType, result.location);
          result.sessionExpired = false;
          result.sessionRefreshed = 'auto-login';
        }
      }
    }
  }
}

if (RETRYABLE.has(r.status)) result.transientFailure = true;

// WAF detection on final response
const finalWaf = detectWaf({ status: r.status, headers: toHeaders(r), body: text });
if (finalWaf.blocked) {
  result.wafBlocked = true; result.wafVendor = finalWaf.vendor || 'unknown'; result.wafSignal = finalWaf.signal;
  // The flag used to be purely ADVISORY: nothing downstream voided the arm, so a block body mixed
  // into a length-comparison set silently corrupted it — one arm at ~3.8 KB against siblings at
  // ~1.8 KB reads as a dramatic behavioural difference when it is just the block page. Overwrite
  // responseClass so a consumer that reads only that field cannot score this as data OR as a
  // clean negative: 'waf-blocked' is not 'real-data', so it can never be a finding, and it is not
  // a 2xx/empty either, so it can never be a disproof. Same contract as 'transport-error'.
  result.responseClass = 'waf-blocked';
  result.voidResult = true;
  result.voidReason = `WAF/edge block (${finalWaf.signal}) — this response is evidence about the edge, not about the target. Absence of a usable response is absence of a test: do not record a finding OR a negative from it.`;
}

// ── raw HTTP capture (for Burp-style request/response in reports) ──
const captureFlag = rest.includes('--capture');
if (captureFlag) {
  try {
    const httpDir = path.join(DIR, 'evidence', 'http');
    mkdirSync(httpDir, { recursive: true });
    const reqLine = `${method} ${new URL(url).pathname}${new URL(url).search} HTTP/1.1`;
    const reqHeaders = [`Host: ${new URL(url).host}`, `Cookie: [masked]`];
    if (isMutating) reqHeaders.push(`Content-Type: ${ct}`);
    const rawReq = [reqLine, ...reqHeaders, '', isMutating ? (body || '{}') : ''].join('\r\n');
    const resHeaders = [...r.headers.entries()].map(([k, v]) => `${k}: ${v}`).join('\r\n');
    const rawRes = [`HTTP/1.1 ${r.status} ${r.statusText || ''}`, resHeaders, '', text].join('\r\n');
    const captureId = result.bodyHash;
    // The request cookie was masked above; the RESPONSE was not, and it carries every set-cookie
    // the server issued plus the whole body. That put live session JWTs, long-lived bearer
    // credentials, the operator's phone number and real third-party order IDs on disk inside the
    // directory the report cites. Redaction happens HERE, at write time: a sweep afterwards has
    // to be remembered, and the gap is when the tree gets copied or attached. Credentials keep a
    // SHA-256 fingerprint so "same token in both responses" is still provable.
    // The URL is redacted too — a token in a query string is just as live as one in a header.
    const pats = redactionPatterns({ credsFile: process.env.CREDS || path.resolve('creds.env') });
    const safeReq = redact(rawReq, pats);
    const safeRes = redact(rawRes, pats);
    const safeUrl = redact(url, pats);
    const hits = { ...safeReq.hits };
    for (const k in safeRes.hits) hits[k] = (hits[k] || 0) + safeRes.hits[k];
    for (const k in safeUrl.hits) hits[k] = (hits[k] || 0) + safeUrl.hits[k];
    writeFileSync(path.join(httpDir, `${captureId}.json`), JSON.stringify({
      id: captureId, ts: new Date().toISOString(), role, method, url: safeUrl.text,
      request: safeReq.text, response: safeRes.text,
      status: r.status, responseClass: result.responseClass,
      redacted: redactionSummary(hits),
    }, null, 2));
    result.captured = `evidence/http/${captureId}.json`;
  } catch {}
}

// ── evidence logging ──
function logEvidence(rec) {
  try {
    const evDir = path.join(DIR, 'evidence');
    mkdirSync(evDir, { recursive: true });
    const entry = {
      ts: new Date().toISOString(),
      role: rec.role, method: rec.method, url: rec.url,
      status: rec.status, bodyHash: rec.bodyHash, bodyLen: rec.len,
      contentType: rec.contentType, responseClass: rec.responseClass,
    };
    if (rec.retries) entry.retries = rec.retries;
    if (rec.browserFallback) entry.browserFallback = true;
    if (rec.sessionExpired) entry.sessionExpired = true;
    if (rec.sessionRefreshed) entry.sessionRefreshed = rec.sessionRefreshed;
    if (rec.transientFailure) entry.transientFailure = true;
    if (rec.wafBlocked) { entry.wafBlocked = true; entry.wafSignal = rec.wafSignal; }
    appendFileSync(path.join(evDir, 'request-log.jsonl'), JSON.stringify(entry) + '\n');
  } catch {}
}

const csrfDetected = isMutating && CSRF_RX.some(p => p.test(text));
if (csrfDetected && !noBrowserFallback && existsSync(browserScript)) {
  console.error(`[send-as] CSRF error detected — retrying via send-as-browser.mjs`);
  const args = [browserScript, outArg, role, method, url];
  if (body != null) args.push('--body', body);
  if (ct !== 'application/json') args.push('--ct', ct);
  if (disposable) args.push('--disposable');
  const fwdInit = getFlag('--init-url');
  if (fwdInit) args.push('--init-url', fwdInit);
  const sp = spawnSync(process.execPath, args, {
    env: { ...process.env, AUTHORIZED: '1' },
    encoding: 'utf8', timeout: 90000,
  });
  if (sp.stderr) console.error(sp.stderr.trimEnd());
  if (sp.stdout && sp.stdout.trim()) {
    try {
      const parsed = JSON.parse(sp.stdout.trim());
      parsed.browserFallback = true;
      if (retries > 0) parsed.retries = retries;
      logEvidence(parsed);
      console.log(JSON.stringify(parsed, null, 2));
    } catch { process.stdout.write(sp.stdout); }
  } else {
    result.browserFallbackFailed = true;
    result.browserError = (sp.stderr || '').slice(0, 200);
    logEvidence(result);
    console.log(JSON.stringify(result, null, 2));
  }
} else {
  logEvidence(result);
  console.log(JSON.stringify(result, null, 2));
}
