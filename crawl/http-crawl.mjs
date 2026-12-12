#!/usr/bin/env node
/**
 * http-crawl.mjs — cert-tolerant, no-browser collector. A robust fallback/alternative to the
 * Interceptor browser (surface-mapper) for server-rendered or broken-cert sites.
 *
 * Logs in per role via creds.env (parses the real login form, posts it, keeps the cookie jar),
 * crawls same-host pages, and writes the SAME role-dump shape the rest of the pipeline consumes:
 *   out/<host>/roles/<role>/traffic.json  (method,url,status,responseBody — real statuses: a 302 is
 *                                           recorded as denied, never followed, so access-control is honest)
 *   out/<host>/roles/<role>/surface-map.json  (surfaces = only 2xx-accessed endpoints, tagged)
 *   out/<host>/roles/<role>/storage.json      (the role's cookie jar)
 *
 * Usage:  node crawl/http-crawl.mjs "https://target/"
 * Env:    ROLE(anon) CREDS(creds.env) MAX_PAGES(20) MAX_DEPTH(2) SCOPE OUTROOT(out)
 *         INSECURE_TLS(1 to skip cert validation for broken/expired certs)
 */
if (process.env.INSECURE_TLS === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import path from 'node:path';
import { detectWaf, backoffMs, sleep } from '../lib/waf.mjs';
import { loadSession, sessionHasCookies, primeJar } from '../lib/session.mjs';

const seed = process.argv[2];
if (!seed) { console.error('usage: node crawl/http-crawl.mjs "https://target/"   (env: ROLE, CREDS, MAX_PAGES, MAX_DEPTH, SCOPE)'); process.exit(1); }
const ROLE = (process.env.ROLE || 'anon').trim().replace(/[^a-zA-Z0-9_-]/g, '_');
const MAX_PAGES = Number(process.env.MAX_PAGES || 20);
const MAX_DEPTH = Number(process.env.MAX_DEPTH || 2);
const OUTROOT = process.env.OUTROOT || 'out';
const scopeHost = new URL(seed).hostname;
// output-dir key preserves a non-standard port (host_8443); scope checks stay port-agnostic on scopeHost.
const siteKey = (() => { try { const u = new URL(seed); const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) || (u.protocol === 'http:' && (!u.port || u.port === '80')); return u.hostname + (def ? '' : '_' + u.port); } catch { return scopeHost; } })();
import { baseDomain, scopeMatcher } from '../lib/scopefile.mjs';   // eTLD+1 aware (handles co.il / co.uk / com.au …)
// ── in-scope ─────────────────────────────────────────────────────────────────────────────────
// This was a FOURTH private notion of "in scope" — a comma list of roots, suffix-matched, with NO
// DENY LIST AT ALL. It is the only collector that never read HOST_DENY. Two things followed:
//
//  1. pipeline.mjs flattens the scope file into `SCOPE`, stripping the '=' that means "this host
//     and NOT its subdomains". So `=acme.com` arrived here as `acme.com` and matched every
//     subdomain — the exact opposite of what the scope file said.
//  2. With no deny list, explicitly excluded hosts were crawled. On a live client engagement that
//     meant 5 pages actually NAVIGATED on hosts the scope file denied by name, two of them a
//     separate engagement's asset and one an advertising portal, including signup and login forms.
//
// Fixed by reading the scope FILE through the shared matcher — the same definition hunt-queue,
// hunt-batch, hunt-feed and the outbound-request guard use. The flattened env list stays as a
// fallback for callers that pass only SCOPE (crawl-pool), but the file wins when it is available.
const SCOPE_FILE = process.env.SCOPE_FILE || '';
const fileMatch = SCOPE_FILE ? scopeMatcher(SCOPE_FILE) : null;
const usingFile = !!(fileMatch && !fileMatch.empty);
const SCOPE = (process.env.SCOPE ? process.env.SCOPE.split(',') : [baseDomain(scopeHost)]).map(s => s.trim().toLowerCase()).filter(Boolean);
// HOST_DENY is honoured even in the fallback path: previously nothing stopped a denied host here.
const DENY = (process.env.HOST_DENY || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const denied = (h) => DENY.some(d => h === d || h.endsWith('.' + d));
const inScope = (u) => {
  let h; try { h = new URL(u).hostname.toLowerCase(); } catch { return false; }
  if (usingFile) return fileMatch(h);
  if (denied(h)) return false;
  return SCOPE.some(s => h === s || h.endsWith('.' + s));
};
const OUTDIR = path.resolve(OUTROOT, siteKey, 'roles', ROLE);
mkdirSync(OUTDIR, { recursive: true });

// ── creds.env ──
function parseCreds(file) { const cfg = { roles: {} }; if (!existsSync(file)) return cfg;
  for (const raw of readFileSync(file, 'utf8').split(/\r?\n/)) { const l = raw.trim(); if (!l || l.startsWith('#')) continue; const eq = l.indexOf('='); if (eq < 0) continue; const k = l.slice(0, eq).trim(); let v = l.slice(eq + 1).trim(); if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1); if (/^ROLE_/i.test(k)) { const role = k.slice(5); const c = v.indexOf(':'); if (c > 0) cfg.roles[role] = { user: v.slice(0, c), pass: v.slice(c + 1) }; } else cfg[k] = v; } return cfg; }
const CREDS = parseCreds(process.env.CREDS || path.resolve('creds.env'));
const selName = (sel) => { const m = (sel || '').match(/name\s*=\s*["']?([^"'\]\s]+)/i); return m ? m[1] : (sel || '').replace(/^[#.]/, '') || null; };

// ── cookie jar (stores full Set-Cookie attributes for storage.json) ──
const jar = new Map();
const setCookies = (r) => {
  let arr = []; try { arr = r.headers.getSetCookie ? r.headers.getSetCookie() : (r.headers.get('set-cookie') ? [r.headers.get('set-cookie')] : []); } catch {}
  for (const c of arr) {
    const parts = c.split(';'); const kv = parts[0]; const i = kv.indexOf('='); if (i <= 0) continue;
    const name = kv.slice(0, i).trim(), value = kv.slice(i + 1).trim();
    const attrs = { name, value, domain: scopeHost, path: '/' };
    for (const p of parts.slice(1)) {
      const t = p.trim().toLowerCase(), eq = t.indexOf('=');
      const k = eq > 0 ? t.slice(0, eq).trim() : t, v = eq > 0 ? p.trim().slice(eq + 1).trim() : true;
      if (k === 'domain' && typeof v === 'string') attrs.domain = v.replace(/^\./, '');
      else if (k === 'path' && typeof v === 'string') attrs.path = v;
      else if (k === 'secure') attrs.secure = true;
      else if (k === 'httponly') attrs.httpOnly = true;
      else if (k === 'samesite' && typeof v === 'string') attrs.sameSite = v;
    }
    if (!attrs.secure) attrs.secure = false;
    if (!attrs.httpOnly) attrs.httpOnly = false;
    if (!attrs.sameSite) attrs.sameSite = 'Lax';
    jar.set(`${name}@${attrs.domain}`, attrs);
  }
};
const cookieHeader = () => [...jar.values()].map(c => `${c.name}=${c.value}`).join('; ');
const UA = process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0 (http-crawl)';
let wafStreak = 0;   // consecutive WAF/rate-limit blocks → back off (politeness, avoid bans)
async function req(url, { method = 'GET', body = null, ct = null, follow = false } = {}) {
  const h = { 'User-Agent': UA }; const cj = cookieHeader(); if (cj) h['Cookie'] = cj; if (ct) h['Content-Type'] = ct;
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(url, { method, headers: h, body, redirect: follow ? 'follow' : 'manual', signal: ctl.signal }); setCookies(r);
    const text = await r.text();
    const rh = {}; r.headers.forEach((v, k) => rh[k] = v);
    const w = detectWaf({ status: r.status, headers: rh, body: text });
    if (w.blocked) { wafStreak++; const wait = backoffMs(Math.min(wafStreak, 6), rh); console.log(`  [waf] ${w.signal} — backing off ${Math.round(wait / 1000)}s`); await sleep(wait); }
    else wafStreak = Math.max(0, wafStreak - 1);
    return { status: r.status, text, location: r.headers.get('location') || '', type: r.headers.get('content-type') || '', waf: w };
  }
  catch (e) { return { status: 0, text: '', location: '', type: '', error: String(e.message || e) }; }
  finally { clearTimeout(t); }
}

// ── login (parse the real form) ──
async function login(creds) {
  const loginUrl = CREDS.LOGIN_URL || seed;
  const g = await req(loginUrl, { follow: true });       // GET login page (collect form + cookies)
  const forms = g.text.match(/<form\b[\s\S]*?<\/form>/gi) || [];
  let form = forms.find(f => /type\s*=\s*["']?password/i.test(f)) || forms[0];
  let action = loginUrl, method = 'POST'; const fields = {};
  if (form) {
    const am = form.match(/action\s*=\s*["']([^"']*)["']/i); if (am) { try { action = new URL(am[1], loginUrl).href; } catch {} }
    const mm = form.match(/method\s*=\s*["']([^"']*)["']/i); if (mm) method = mm[1].toUpperCase();
    let pwName = null, firstText = null;
    for (const inp of form.match(/<input\b[^>]*>/gi) || []) {
      const nm = (inp.match(/name\s*=\s*["']([^"']*)["']/i) || [])[1]; if (!nm) continue;
      const ty = (inp.match(/type\s*=\s*["']([^"']*)["']/i) || [])[1] || 'text';
      const val = (inp.match(/value\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
      fields[nm] = val;                                   // keep hidden/default values (CSRF tokens etc.)
      if (/password/i.test(ty)) pwName = nm;
      else if (!firstText && /^(text|email|tel|)$/i.test(ty)) firstText = nm;
    }
    const userField = CREDS.USER_FIELD || selName(CREDS.USER_SEL) || firstText || 'username';
    const passField = CREDS.PASS_FIELD || selName(CREDS.PASS_SEL) || pwName || 'password';
    fields[userField] = creds.user; fields[passField] = creds.pass;
  } else {                                                 // no form found — try explicit creds.env config
    action = CREDS.LOGIN_ACTION || loginUrl; const uf = CREDS.USER_FIELD || 'username', pf = CREDS.PASS_FIELD || 'password';
    fields[uf] = creds.user; fields[pf] = creds.pass;
  }
  for (const kv of (CREDS.LOGIN_EXTRA || '').split('&').filter(Boolean)) { const i = kv.indexOf('='); if (i > 0) fields[kv.slice(0, i)] = kv.slice(i + 1); }
  const body = Object.entries(fields).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
  const p = await req(action, { method, body, ct: 'application/x-www-form-urlencoded' });
  // verify
  let ok;
  if (CREDS.SUCCESS) ok = /^[.#\[]/.test(CREDS.SUCCESS) ? false : ((p.location || '').includes(CREDS.SUCCESS));
  else ok = (p.status >= 300 && p.status < 400 && !/login|signin/i.test(p.location || '')) || jar.size > 0;
  const mask = (u) => (u || '').slice(0, 2) + '***';
  console.log(`[http-crawl] login ${ROLE}: ${ok ? 'OK' : 'UNVERIFIED'} (user=${mask(creds.user)}, cookies=${jar.size}, post ${p.status} -> ${(p.location || '').slice(0, 40)})`);
  return ok;
}

// ── tiny tagger ──
const PARAM_TAG = [[/^(url|uri|redirect|next|return|callback|dest|link|target|u|to|goto|out|feed|host|domain|img|image)$/i, ['ssrf', 'open-redirect']], [/^(id|.*_id|.*id|uid|account|.*account.*|order|invoice|doc|file|user|member)$/i, ['idor']], [/^(q|s|search|query|term|keyword|name|comment|message|title|content)$/i, ['xss-reflected', 'sqli']], [/^(file|path|page|include|template|download|dir)$/i, ['lfi']], [/^(cmd|exec|run|command|code|op)$/i, ['rce']]];
const tagParam = (n) => { const out = new Set(); for (const [re, tags] of PARAM_TAG) if (re.test(n)) tags.forEach(t => out.add(t)); return [...out]; };

// ── crawl ──
const tmpl = (u) => { try { const x = new URL(u); return x.pathname + '?' + [...x.searchParams.keys()].sort().join(','); } catch { return u; } };
const queue = [{ url: seed, depth: 0 }]; const seen = new Set(); const traffic = []; const surfByKey = new Map();
function addSurface(method, url, source) { try { const u = new URL(url); const isSameHost = u.hostname.toLowerCase() === scopeHost.toLowerCase(); const host = isSameHost ? undefined : u.host; const params = [...u.searchParams.keys()]; if (!params.length) { const k = `${method} ${host || ''}${u.pathname}?`; if (!surfByKey.has(k)) surfByKey.set(k, { method, path: u.pathname, host: host || null, param: null, tags: [], specialists: [], url: u.pathname, source }); } for (const p of params) { const k = `${method} ${host || ''}${u.pathname}?${p}`; if (!surfByKey.has(k)) surfByKey.set(k, { method, path: u.pathname, host: host || null, param: p, tags: tagParam(p), specialists: [], url: u.pathname + `?${p}=`, source }); } } catch {} }

// Auth precedence for a non-anon role:
//   1) a captured browser session (out/_creds/session-<role>.json) → prime the jar, skip form login
//      (this is how passwordless / SSO / MFA logins reach the crawler)
//   2) else scripted form login from creds.env
const capSession = ROLE.toLowerCase() !== 'anon' ? loadSession(ROLE, OUTROOT, scopeHost) : null;
if (ROLE.toLowerCase() === 'anon') { console.log(`[http-crawl] anon pass (no login)`); }
else if (sessionHasCookies(capSession)) { const n = primeJar(jar, capSession, scopeHost); console.log(`[http-crawl] using captured session for '${ROLE}' (${n} cookies for ${scopeHost}) — skipping form login`); }
else if (CREDS.roles[ROLE]) { await login(CREDS.roles[ROLE]); }
else console.log(`[http-crawl] role '${ROLE}' has no ROLE_${ROLE} in creds.env and no captured session — crawling unauthenticated`);

console.log(`[http-crawl] crawl ${seed} scope=${usingFile ? fileMatch.inPats.join(',') + ' (from ' + SCOPE_FILE + ', deny: ' + (fileMatch.outPats.join(',') || 'none') + ')' : SCOPE.join(',') + ' (env; deny: ' + (DENY.join(',') || 'NONE') + ')'} maxPages=${MAX_PAGES} depth=${MAX_DEPTH} role=${ROLE}`);
while (queue.length && traffic.length < MAX_PAGES) {
  const { url, depth } = queue.shift(); const key = tmpl(url); if (seen.has(key)) continue; seen.add(key);
  const r = await req(url, { follow: false });
  traffic.push({ method: 'GET', url, status: r.status, responseBody: (r.text || '').slice(0, 4000) });
  const ok2xx = r.status >= 200 && r.status < 300;
  // record this url's own params as surface only if accessed (2xx)
  if (ok2xx) addSurface('GET', url, 'crawl');
  console.log(`  [${traffic.length}/${MAX_PAGES}] d${depth} ${r.status}  ${url}`);
  if (!ok2xx || depth >= MAX_DEPTH) continue;             // never follow a denied/redirected page
  // links
  for (const m of r.text.matchAll(/(?:href|src|action)\s*=\s*["']([^"'#]+)["']/gi)) {
    let abs; try { abs = new URL(m[1], url).href; } catch { continue; } if (!inScope(abs)) continue;
    if (/log\s*-?out|logoff|signoff|sign\s*-?off|doLogout|logout\.jsp|\/logout/i.test(abs)) continue;   // never follow logout — it kills the authed session
    if (new URL(abs).searchParams.toString()) addSurface('GET', abs, 'link');
    if (!seen.has(tmpl(abs)) && !/\.(css|js|mjs|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|mp[34]|avi|webm|mov|pdf|zip|gz|tar|rar|7z|map|xml|rss|atom)(\?|$)/i.test(new URL(abs).pathname)) queue.push({ url: abs, depth: depth + 1 });
  }
  // forms
  for (const fm of r.text.match(/<form\b[\s\S]*?<\/form>/gi) || []) {
    let action = url; const am = fm.match(/action\s*=\s*["']([^"']*)["']/i); if (am) { try { action = new URL(am[1], url).href; } catch {} }
    const method = ((fm.match(/method\s*=\s*["']([^"']*)["']/i) || [])[1] || 'GET').toUpperCase();
    if (!inScope(action)) continue;
    for (const inp of fm.match(/<(?:input|select|textarea)\b[^>]*>/gi) || []) { const nm = (inp.match(/name\s*=\s*["']([^"']*)["']/i) || [])[1]; if (nm) addSurface(method, action + (action.includes('?') ? '&' : '?') + nm + '=', 'form'); }
  }
  // PAGE-LEVEL: harvest a REAL id from any id-bearing <select> (e.g. an account dropdown) so
  // downstream IDOR enumeration has a concrete value to swap. GET the form action(s) on the page
  // with the first option value, prioritised (unshift) so it is fetched promptly.
  const idSelects = [];
  for (const sel of r.text.match(/<select\b[\s\S]*?<\/select>/gi) || []) {
    const nm = (sel.match(/name\s*=\s*["']([^"']*)["']/i) || [])[1];
    if (!nm || !/^(.*account.*|acct.*|.*_id|id|user|order|invoice|doc|file|listaccounts)$/i.test(nm)) continue;
    const opt = (sel.match(/<option[^>]*\bvalue\s*=\s*["']([^"']+)["']/i) || [])[1]; if (opt) idSelects.push([nm, opt]);
  }
  if (idSelects.length) {
    const actions = [...r.text.matchAll(/<form\b[^>]*action\s*=\s*["']([^"']*)["']/gi)].map(m => { try { return new URL(m[1], url).href; } catch { return null; } }).filter(Boolean);
    for (const [nm, opt] of idSelects) for (const act of (actions.length ? actions : [url])) {
      if (!inScope(act)) continue;
      const g = act + (act.includes('?') ? '&' : '?') + encodeURIComponent(nm) + '=' + encodeURIComponent(opt);
      if (!seen.has(tmpl(g))) queue.unshift({ url: g, depth: depth + 1 });
    }
  }
}

const cookies = [...jar.values()];
const surfaces = [...surfByKey.values()];
writeFileSync(path.join(OUTDIR, 'traffic.json'), JSON.stringify(traffic, null, 2));
writeFileSync(path.join(OUTDIR, 'surface-map.json'), JSON.stringify({ target: seed, role: ROLE, scope: usingFile ? fileMatch.inPats : SCOPE, scopeSource: usingFile ? SCOPE_FILE : 'SCOPE env (no scope file)', generatedAt: new Date().toISOString(), surfaces }, null, 2));
writeFileSync(path.join(OUTDIR, 'storage.json'), JSON.stringify({ cookies, storage: {} }, null, 2));
const n2xx = traffic.filter(t => t.status >= 200 && t.status < 300).length;
console.log(`[http-crawl] done role=${ROLE}: ${traffic.length} pages (${n2xx} 2xx), ${surfaces.length} surfaces, ${cookies.length} cookies -> ${OUTDIR}`);
