#!/usr/bin/env node
/**
 * analyze.mjs — Analyzer / Expander agent (pipeline stage 2).
 *
 * Mines EVERYTHING in a Surface Mapper dump (out/<host>/) — never touches the live site:
 *   specs/   OpenAPI/Swagger + GraphQL endpoints/params; parse collected .env/.git/robots/sitemap
 *   js/      endpoints, secrets, DOM sinks, outdated libs, comments
 *   maps/    de-obfuscate (sourcesContent) and re-mine original source
 *   traffic  RESPONSE-body mining (reflections, stack traces, secrets, fields) + headers (CORS/sec/Set-Cookie) + status + JWTs
 *            [note: interceptor net log captures RESPONSE bodies + request HEADERS, not request bodies]
 *   storage  JWTs + weak cookie flags
 *   pages/   HTML comments, hidden inputs, <meta generator>
 *   wayback  historical params + backup/source files
 * Normalizes & dedups endpoints, tags auth-state, scores/ranks → enriched surface-map.json + analysis.json + targets.json.
 *
 * Usage:  node analyze/analyze.mjs out/<host>     (or:  node analyze/analyze.mjs <host>)
 */
import { readFileSync, writeFileSync, readdirSync, existsSync, copyFileSync } from 'node:fs';
import path from 'node:path';
import { parse as acornParse } from 'acorn';
import * as acornWalk from 'acorn-walk';
import { detectWaf } from '../lib/waf.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node analyze/analyze.mjs <out/<host>  |  host>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'surface-map.json'))) DIR = path.resolve(OUTROOT, arg);
const MAP = path.join(DIR, 'surface-map.json');
if (!existsSync(MAP)) { console.error('no surface-map.json in ' + DIR + ' — run surface-mapper first'); process.exit(1); }
const JSDIR = path.join(DIR, 'js'), MAPDIR = path.join(DIR, 'maps'), SPECSDIR = path.join(DIR, 'specs'), PAGESDIR = path.join(DIR, 'pages');
const map = JSON.parse(readFileSync(MAP, 'utf8'));
const scopeHost = (() => { try { return new URL(map.target).hostname; } catch { return ''; } })();
const targetHost = (() => { try { return new URL(map.target).host; } catch { return scopeHost; } })();
const SCOPE = map.scope || [scopeHost];

const safeReaddir = (d) => { try { return readdirSync(d); } catch { return []; } };
const isHtml = (t) => /^\s*<(?:!doctype|html|\?xml)/i.test(t);
const mask = (v) => { v = String(v); return v.length <= 10 ? '****' : `${v.slice(0, 4)}…${v.slice(-4)} (len ${v.length})`; };
const cmpVer = (a, b) => { const A = a.split('.').map(Number), B = b.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((A[i] || 0) !== (B[i] || 0)) return (A[i] || 0) - (B[i] || 0); } return 0; };
const pathOf = (u) => { try { return new URL(u, map.target).pathname; } catch { return u; } };
const inScopeHost = (h) => SCOPE.some(s => h === s || h.endsWith('.' + s));
// known third-party infrastructure — never application surface worth testing.
// Unknown domains NOT on this list are kept (they may be undiscovered in-scope hosts).
const NOISE_DOMAINS = [
  'google-analytics.com', 'googletagmanager.com', 'googlesyndication.com', 'doubleclick.net', 'googleadservices.com',
  'amplitude.com', 'segment.com', 'segment.io', 'mixpanel.com',
  'hotjar.com', 'fullstory.com', 'heap.io', 'heapanalytics.com', 'mouseflow.com', 'crazyegg.com',
  'newrelic.com', 'nr-data.net', 'sentry.io', 'bugsnag.com', 'rollbar.com', 'datadoghq.com',
  'facebook.net', 'fbcdn.net', 'connect.facebook.com', 'ads-twitter.com',
  'cdn.jsdelivr.net', 'cdnjs.cloudflare.com', 'unpkg.com',
  'ajax.googleapis.com', 'fonts.googleapis.com', 'fonts.gstatic.com',
  'privacy-center.org', 'onetrust.com', 'cookiebot.com', 'osano.com',
  'framerusercontent.com',
  'intercom.io', 'intercomcdn.com', 'hubspot.com', 'hsforms.com', 'hs-analytics.net',
  'crisp.chat', 'tawk.to', 'zendesk.com',
  'cloudflareinsights.com',
];
const isNoiseDomain = (h) => { const hl = (h || '').toLowerCase(); return NOISE_DOMAINS.some(d => hl === d || hl.endsWith('.' + d)); };
const lc = (h) => { const o = {}; for (const k in (h || {})) o[String(k).toLowerCase()] = Array.isArray(h[k]) ? h[k].join('; ') : String(h[k]); return o; };
const dedup = (arr, keyFn) => { const seen = new Set(); return arr.filter(x => { const k = keyFn(x); if (seen.has(k)) return false; seen.add(k); return true; }); };
const JWT_RE = /eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*/;
function decodeJwt(tok) { try { const p = tok.split('.'); if (p.length < 2) return null; const d = (s) => JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); const H = d(p[0]), P = d(p[1]); return { alg: H.alg, typ: H.typ, claims: Object.keys(P), exp: P.exp, iss: P.iss, sub: P.sub, role: P.role || P.roles || P.scope }; } catch { return null; } }
// (1) endpoint normalization — collapse /users/123, /users/<uuid> → /users/{id} so dupes don't explode
const normSeg = (s) => { if (/^\d+$/.test(s)) return '{id}'; if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return '{uuid}'; if (/^[0-9a-f]{24,}$/i.test(s)) return '{hash}'; if (s.length >= 20 && /\d/.test(s) && /[A-Za-z]/.test(s) && /^[A-Za-z0-9_\-]+$/.test(s)) return '{token}'; return s; };
const normalizePath = (p) => { try { return p.split('/').map(normSeg).join('/') || '/'; } catch { return p; } };
// (5) secret confidence helpers
const PLACEHOLDER = /^(test|example|changeme|password|secret|xxx+|0+$|your[_-]?|placeholder|dummy|sample|none|null|undefined|redacted|<)/i;
const entropy = (s) => { const m = {}; for (const c of s) m[c] = (m[c] || 0) + 1; let e = 0; for (const k in m) { const p = m[k] / s.length; e -= p * Math.log2(p); } return e; };

// ───────────── taxonomy ─────────────
import { PARAM_RULES, PATH_RULES, classifyParam, classifyPath, loadCustomRules, TAG_SPECIALIST } from '../lib/taxonomy.mjs';   // single source of truth (item 37)
loadCustomRules(DIR);

// ───────────── surface + note stores (seeded from existing map; normalized keys) ─────────────
const surfaces = new Map();
// loc = where the input lives: query (default) | body (JSON/form field) | path ({id} segment).
// Keep query keys identical to before (no loc suffix) so dedup doesn't regress.
const keyFor = (method, p, param, loc = 'query', host = '') => `${method} ${host}${p}?${param || ''}${loc && loc !== 'query' ? '#' + loc : ''}`;
for (const s of map.surfaces || []) { const p = normalizePath(s.path || ''); s.path = p; surfaces.set(keyFor(s.method, p, s.param, s.loc, s.host), s); }
// tag → specialist lookup (from the rule tables) so extraTags on a surface still route correctly
const TAG_SPEC = TAG_SPECIALIST;
const addedKeys = new Set();
function addSurface({ url, method = 'GET', param = null, source, loc = 'query', extraTags = [] }) {
  let u; try { u = new URL(url, map.target); } catch { return; }
  if (isNoiseDomain(u.hostname)) return;
  const p = normalizePath(u.pathname.replace(/%7b/gi, '{').replace(/%7d/gi, '}'));
  const host = u.host !== targetHost ? u.host : undefined;
  const key = keyFor(method, p, param, loc, host);
  if (surfaces.has(key)) { const e = surfaces.get(key); e.sources = [...new Set([...(e.sources || [e.source]), source])]; e.seen = (e.seen || 1) + 1; return; }
  addedKeys.add(key);
  const tagSet = new Map(); const rec = (r) => r.tags.forEach(t => tagSet.set(t, { specialist: r.specialist, signal: r.signal }));
  if (param) classifyParam(param).forEach(rec); classifyPath(p).forEach(rec);
  for (const t of extraTags) if (!tagSet.has(t)) tagSet.set(t, { specialist: TAG_SPEC[t] || '', signal: t });
  const offHost = host ? !inScopeHost(u.hostname.toLowerCase()) : undefined;
  surfaces.set(key, { id: 's' + (surfaces.size + 1), url: p + (loc === 'query' && param ? `?${param}=` : ''), path: p, ...(host ? { host, offHost } : {}), method, param, loc, source, seen: 1, tags: [...tagSet.keys()], specialists: [...new Set([...tagSet.values()].map(v => v.specialist))].filter(Boolean), signals: [...new Set([...tagSet.values()].map(v => v.signal))], authState: 'unknown', status: 'pending' });
}
const notes = [...(map.notes || [])];
const noteKeys = new Set(notes.map(n => `${n.type}|${n.file || n.path || ''}|${n.label || n.match || ''}`));
function addNote(n) { const k = `${n.type}|${n.file || n.path || ''}|${n.label || n.match || ''}`; if (noteKeys.has(k)) return; noteKeys.add(k); notes.push(n); }

// ───────────── 1) specs (OpenAPI/Swagger + GraphQL) ─────────────
const specEndpoints = [];
function collectProps(schema, out, root, depth = 0) {
  if (!schema || depth > 4) return;
  if (schema.$ref) { const r = schema.$ref.split('/').pop(); return collectProps((root.components?.schemas || root.definitions || {})[r], out, root, depth + 1); }
  if (schema.properties) for (const k of Object.keys(schema.properties)) out.push(k);
  if (schema.items) collectProps(schema.items, out, root, depth + 1);
  (schema.allOf || schema.oneOf || schema.anyOf || []).forEach(s => collectProps(s, out, root, depth + 1));
}
for (const f of safeReaddir(SPECSDIR)) {
  let txt; try { txt = readFileSync(path.join(SPECSDIR, f), 'utf8'); } catch { continue; }
  if (isHtml(txt)) continue;
  let j; try { j = JSON.parse(txt); } catch { continue; }
  if (j.paths && typeof j.paths === 'object') {
    const base = (j.servers && j.servers[0] && j.servers[0].url) || j.basePath || '';
    for (const [p, item] of Object.entries(j.paths)) for (const [method, op] of Object.entries(item)) {
      if (!/^(get|post|put|delete|patch|head|options)$/i.test(method)) continue;
      const full = (String(base).replace(/\/$/, '') + p) || p;
      const qp = (op.parameters || []).map(x => x.name).filter(Boolean);
      const bp = []; try { collectProps(op.requestBody?.content?.['application/json']?.schema, bp, j); } catch {}
      const allP = [...new Set([...qp, ...bp])];
      const noAuth = Array.isArray(op.security) && op.security.length === 0;
      specEndpoints.push({ path: full, method: method.toUpperCase(), params: allP, from: f, unauth: noAuth });
      if (allP.length) allP.forEach(pr => addSurface({ url: full, method: method.toUpperCase(), param: pr, source: 'openapi' })); else addSurface({ url: full, method: method.toUpperCase(), param: null, source: 'openapi' });
      if (noAuth) addNote({ type: 'unauth-endpoint', path: normalizePath(pathOf(full)), label: `${method.toUpperCase()} (security:[])`, tags: ['access-control'], specialist: 'hunt-access-control', recommendation: 'Spec marks this endpoint public — verify it should be.' });
    }
  }
  const schema = j.data?.__schema || j.__schema;
  if (schema) { const roots = [schema.queryType?.name, schema.mutationType?.name].filter(Boolean); for (const type of (schema.types || [])) { if (!roots.includes(type.name)) continue; for (const fld of (type.fields || [])) { specEndpoints.push({ path: '/graphql', method: 'POST', gql: `${type.name}.${fld.name}`, params: (fld.args || []).map(a => a.name), from: f }); addSurface({ url: '/graphql', method: 'POST', param: fld.name, source: 'graphql' }); } } }
}

// parse collected recon files (.env, .git/config, robots.txt, sitemap.xml) — raw files we already fetched
const readSpec = (n) => { try { const t = readFileSync(path.join(SPECSDIR, n), 'utf8'); return isHtml(t) ? null : t; } catch { return null; } };
{ const env = readSpec('.env'); if (env && /^[A-Z0-9_]{3,}\s*=/m.test(env)) { addNote({ type: 'exposed-file', path: '/.env', label: '.env reachable', tags: ['source-leak'], specialist: 'hunt-source-leak', recommendation: 'Environment file served — HIGH severity if live; harvest credentials, rotate.' }); let m, n = 0; const re = /^\s*([A-Z0-9_]{3,})\s*=\s*(.+)$/gmi; while ((m = re.exec(env)) && n < 100) { const k = m[1], v = m[2].trim().replace(/^["']|["']$/g, ''); if (v && !PLACEHOLDER.test(v)) { addNote({ type: 'env-var', path: '/.env', label: k, match: /secret|key|token|pass|pwd|dsn|cred/i.test(k) ? mask(v) : v.slice(0, 40), tags: ['source-leak'], specialist: 'hunt-source-leak', recommendation: 'Credential from exposed .env — confirm live, rotate.' }); n++; } } } }
{ const gc = readSpec('.git_config'); if (gc && /\[core\]|\[remote/.test(gc)) { const m = gc.match(/url\s*=\s*(\S+)/i); addNote({ type: 'exposed-file', path: '/.git/config', label: `.git exposed${m ? ' → ' + m[1] : ''}`, tags: ['source-leak'], specialist: 'hunt-source-leak', recommendation: '.git/config served — attempt full repo dump (git-dumper) for source + secrets.' }); } }
{ const rob = readSpec('robots.txt'); if (rob) { let m; const re = /Disallow:\s*(\/\S*)/gi; while ((m = re.exec(rob))) { const p = m[1]; if (p && p !== '/' && !p.includes('*')) addSurface({ url: p, method: 'GET', param: null, source: 'robots' }); } } }
{ const sm = safeReaddir(SPECSDIR).filter(f => /^sitemap/i.test(f)).map(readSpec).filter(Boolean).join('\n'); if (sm) { let m, n = 0; const re = /<loc>\s*([^<\s]+)\s*<\/loc>/gi; while ((m = re.exec(sm)) && n < 2000) { try { const u = new URL(m[1]); if (inScopeHost(u.hostname.toLowerCase())) { const ps = [...u.searchParams.keys()]; if (ps.length) ps.forEach(p => addSurface({ url: u.href, method: 'GET', param: p, source: 'sitemap' })); else addSurface({ url: u.href, method: 'GET', param: null, source: 'sitemap' }); } } catch {} n++; } } }
// (item 30) mobile endpoints: in-scope endpoints from APK/IPA static analysis (mobile-surface.json) or the
// dynamic rig (mobile-dynamic.json) become NORMAL surfaces — full coverage grid + hunt-mobile-backend via
// the mobile-api tag — instead of param-less jobs invisible to the web specialists.
let mobileEndpoints = 0;
for (const msName of ['mobile-surface.json', 'mobile-dynamic.json']) {
  const f = (process.env.MOBILE_SURFACE && msName === 'mobile-surface.json') ? path.resolve(process.env.MOBILE_SURFACE) : path.join(DIR, msName);
  let ms; try { ms = JSON.parse(readFileSync(f, 'utf8')); } catch { continue; }
  const src = msName === 'mobile-dynamic.json' ? 'mobile-dynamic' : 'mobile';
  for (const ep of (ms.endpoints || [])) {
    const u = ep.url || ep.path; if (!u) continue;
    let abs; try { abs = new URL(u, map.target); } catch { continue; }
    if (!inScopeHost(abs.hostname.toLowerCase())) continue;
    const m = (ep.method || 'GET').toUpperCase();
    const ps = [...new Set([...(ep.params || []), ...abs.searchParams.keys()])];
    if (ps.length) ps.forEach(p => addSurface({ url: abs.href, method: m, param: p, source: src, extraTags: ['mobile-api'] }));
    else addSurface({ url: abs.href, method: m, param: null, source: src, extraTags: ['mobile-api'] });
    for (const bp of (ep.bodyParams || ep.body || [])) if (typeof bp === 'string') addSurface({ url: abs.href, method: m, param: bp, loc: 'body', source: src, extraTags: ['mobile-api'] });
    mobileEndpoints++;
  }
}
if (mobileEndpoints) console.log(`[analyze] +${mobileEndpoints} in-scope mobile endpoint(s) promoted to web surfaces`);


// ───────────── 2) JS mining (over bundles AND de-obfuscated source-map sources) ─────────────
const SECRET_RES = [
  { t: 'aws-access-key', c: 'high', re: /AKIA[0-9A-Z]{16}/g }, { t: 'google-api-key', c: 'high', re: /AIza[0-9A-Za-z_\-]{35}/g },
  { t: 'firebase-db', c: 'medium', re: /https?:\/\/[\w-]+\.firebaseio\.com/g }, { t: 'slack-token', c: 'high', re: /xox[baprs]-[0-9A-Za-z\-]{10,}/g },
  { t: 'slack-webhook', c: 'high', re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9\/]+/g }, { t: 'stripe-secret', c: 'high', re: /sk_live_[0-9a-zA-Z]{20,}/g },
  { t: 'github-token', c: 'high', re: /gh[pousr]_[0-9A-Za-z]{30,}/g }, { t: 'sendgrid', c: 'high', re: /SG\.[\w\-]{20,}\.[\w\-]{20,}/g },
  { t: 'mailgun', c: 'medium', re: /key-[0-9a-f]{32}/g }, { t: 'twilio-sid', c: 'medium', re: /AC[0-9a-f]{32}/g }, { t: 'npm-token', c: 'high', re: /npm_[A-Za-z0-9]{36}/g },
  { t: 'sentry-dsn', c: 'medium', re: /https:\/\/[0-9a-f]{16,}@[\w.\-]+\/\d+/g }, { t: 'basic-auth-url', c: 'medium', re: /[a-z]+:\/\/[^:@\/\s]{3,}:[^@\/\s]{3,}@[\w.\-]+/gi },
  { t: 'gcp-sa-json', c: 'high', re: /"type"\s*:\s*"service_account"/g }, { t: 'jwt', c: 'medium', re: /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g },
  { t: 'private-key', c: 'high', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
  { t: 'generic-secret', c: 'low', re: /(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)["']?\s*[:=]\s*["']([^"'\s]{8,45})["']/gi },
];
const SINK_RES = [
  { s: 'innerHTML', re: /\.innerHTML\s*=/g }, { s: 'outerHTML', re: /\.outerHTML\s*=/g }, { s: 'insertAdjacentHTML', re: /insertAdjacentHTML\s*\(/g },
  { s: 'document.write', re: /document\.write(?:ln)?\s*\(/g }, { s: 'eval', re: /\beval\s*\(/g }, { s: 'Function-ctor', re: /new\s+Function\s*\(/g },
  { s: 'setTimeout-string', re: /setTimeout\s*\(\s*["'`]/g }, { s: 'dangerouslySetInnerHTML', re: /dangerouslySetInnerHTML/g },
  { s: 'jquery-.html()', re: /\.html\s*\(\s*[^)]/g }, { s: 'location-assign', re: /location(?:\.href)?\s*=\s*[A-Za-z_$]/g },
  { s: 'postMessage', re: /\.postMessage\s*\(/g }, { s: 'addEventListener-message', re: /addEventListener\s*\(\s*["']message["']/g },
];
const LIB_RES = [
  { lib: 'angularjs', re: /AngularJS v(\d+\.\d+\.\d+)/, oldBelow: '1.8.0', note: 'AngularJS <1.8 — CSTI / sandbox-escape XSS' },
  { lib: 'jquery', re: /jQuery (?:JavaScript Library )?v?(\d+\.\d+\.\d+)/, oldBelow: '3.5.0', note: 'jQuery <3.5 — htmlPrefilter XSS (CVE-2020-11022/11023)' },
  { lib: 'vue', re: /Vue\.js v(\d+\.\d+\.\d+)/ }, { lib: 'lodash', re: /lodash[@ ]?(\d+\.\d+\.\d+)/i, oldBelow: '4.17.21', note: 'lodash <4.17.21 — prototype pollution (CVE-2021-23337)' },
  { lib: 'bootstrap', re: /Bootstrap v(\d+\.\d+\.\d+)/ },
];
const ENDPOINT_RES = [
  /\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?)\s*\(\s*[`'"]([^`'"]+)[`'"]/g,
  /\$\.(?:get|post|ajax)\s*\(\s*[`'"]([^`'"]+)[`'"]/g,
  /\.open\s*\(\s*[`'"][A-Z]+[`'"]\s*,\s*[`'"]([^`'"]+)[`'"]/g,
  /[`'"](\/(?:api|v\d+|rest|graphql|auth|user|users|admin|account|internal)\/[^`'"\s]{1,120})[`'"]/g,
];
const COMMENT_RE = /(?:\/\/|\/\*|\*)\s*(TODO|FIXME|HACK|XXX|BUG|DEPRECATED|INTERNAL|PASSWORD|SECRET|API[_ ]?KEY|DO NOT|INSECURE|TEMPORARY|BACKDOOR|REMOVE)\b[^\n*]{0,140}/gi;
const HIGH_SIGNAL_COMMENT = /PASSWORD|SECRET|API[_ ]?KEY|BACKDOOR|INSECURE|INTERNAL|DO NOT/i;
const ASSET_RE = /\.(png|jpe?g|gif|svg|css|woff2?|ttf|ico|map|mp4|webp)(\?|$)/i;
// AST-lite: template-literal URLs + fetch/axios body objects (recovers request-body params from code)
const TL_CALL = /\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\.open)\s*\(\s*`([^`]+)`/g;
const FETCH_CALL = /\bfetch\s*\(\s*([`'"][^`'"]+[`'"])\s*,\s*(\{[\s\S]{0,500}?\})\s*\)/g;
const AXIOS_DATA = /\baxios\.(post|put|patch|delete)\s*\(\s*([`'"][^`'"]+[`'"])\s*,\s*(\{[^{}]{0,400}\})/g;
const normTpl = (raw) => raw.replace(/^[`'"]|[`'"]$/g, '').replace(/\$\{[^}]*\}/g, '{param}');
const objKeys = (s) => { const out = new Set(); let m; const re = /['"]?([A-Za-z_$][\w$]*)['"]?\s*:/g; while ((m = re.exec(s))) out.add(m[1]); return [...out]; };
// internal hosts/IPs + cloud buckets
const HOST_RES = [
  { t: 'private-ip', re: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.169\.254|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g },
  { t: 'internal-host', re: /(?<![\w.])[a-z0-9][a-z0-9-]{1,40}\.(?:internal|local|corp|intranet|lan|consul)\b/g },
  { t: 'k8s-metadata', re: /metadata\.google\.internal|\bkubernetes\.default\b/g },
];
const BUCKET_RES = [
  { t: 's3', re: /[a-z0-9.\-]{3,}\.s3[a-z0-9.\-]*\.amazonaws\.com|s3:\/\/[a-z0-9.\-]{3,}/gi },
  { t: 'gcs', re: /storage\.googleapis\.com\/[a-z0-9._\-]{3,}|[a-z0-9._\-]{3,}\.storage\.googleapis\.com/gi },
  { t: 'azure-blob', re: /[a-z0-9]{3,}\.blob\.core\.windows\.net/gi },
  { t: 'r2', re: /[a-z0-9]{3,}\.r2\.cloudflarestorage\.com/gi },
];
const internalHosts = [], cloudBuckets = [];
function mineHostsBuckets(text, label) { for (const { t, re } of HOST_RES) { re.lastIndex = 0; let m; while ((m = re.exec(text))) internalHosts.push({ file: label, type: t, value: m[0] }); } for (const { t, re } of BUCKET_RES) { re.lastIndex = 0; let m; while ((m = re.exec(text))) cloudBuckets.push({ file: label, type: t, value: m[0] }); } }
// sample param values (give hunters real values to mutate)
const paramValues = new Map();
function collectValues(u) { try { const x = new URL(u, map.target); for (const [k, v] of x.searchParams) { if (v && v !== '{param}') { if (!paramValues.has(k)) paramValues.set(k, new Set()); const s = paramValues.get(k); if (s.size < 5) s.add(v.slice(0, 60)); } } } catch {} }

const secrets = [], domSinks = [], libraries = [], comments = [], jsEndpoints = [];
// Coverage gaps in our OWN inputs. analyze never touches the live site, so anything it
// could not read or parse is a hole in what we looked at — not evidence the surface is
// absent. These are reported at the end and recorded in analysis.json, because a thin
// analysis that looks complete is how "no findings" comes to mean the wrong thing.
const inputSkipped = [];   // {kind:'js'|'sourcemap'|'spec', file, why} — not mined at all
const astFallback = [];    // JS files that would not parse → regex-only extraction (thinner)

// ───────────── true AST extraction (acorn) — structure-aware endpoints + request-body params ─────────────
function litValue(node, consts) {
  if (!node) return null;
  if (node.type === 'Literal') return typeof node.value === 'string' ? node.value : null;
  if (node.type === 'TemplateLiteral') return node.quasis.map((q, i) => (q.value.cooked ?? q.value.raw ?? '') + (i < node.expressions.length ? '{param}' : '')).join('');
  if (node.type === 'Identifier' && consts && consts.has(node.name)) return consts.get(node.name);
  if (node.type === 'BinaryExpression' && node.operator === '+') { const l = litValue(node.left, consts), r = litValue(node.right, consts); if (l != null || r != null) return (l ?? '{param}') + (r ?? '{param}'); }
  return null;
}
function objectKeysNode(node) {
  if (!node) return [];
  let obj = node;
  if (obj.type === 'CallExpression' && obj.callee?.type === 'MemberExpression' && obj.callee.property?.name === 'stringify') obj = obj.arguments[0];
  if (obj?.type === 'ObjectExpression') { const ks = []; for (const pr of obj.properties) { if (pr.key && (pr.type === 'Property' || pr.type === 'ObjectProperty')) { const k = pr.key.name ?? pr.key.value; if (k != null) ks.push(String(k)); } } return ks; }
  return [];
}
function calleeName(c) {
  if (!c) return '';
  if (c.type === 'Identifier') return c.name.toLowerCase();
  if (c.type === 'MemberExpression') { const o = c.object.type === 'Identifier' ? c.object.name : (c.object.type === 'ThisExpression' ? 'this' : ''); const p = c.property.name ?? c.property.value ?? ''; return `${o}.${p}`.toLowerCase(); }
  return '';
}
const pathish = (u) => u && u.length < 200 && !ASSET_RE.test(u) && (/^https?:/i.test(u) || /^\//.test(u) || /\/(api|v\d|rest|graphql|auth|user|admin|account|internal)/i.test(u));
function astMine(code, label) {
  let ast; const opts = { ecmaVersion: 'latest', allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowImportExportEverywhere: true, allowSuperOutsideMethod: true };
  try { ast = acornParse(code, { ...opts, sourceType: 'module' }); } catch { try { ast = acornParse(code, { ...opts, sourceType: 'script' }); } catch { return false; } }
  const consts = new Map();
  acornWalk.simple(ast, { VariableDeclarator(n) { if (n.id.type === 'Identifier' && n.init) { const v = litValue(n.init, null); if (v != null && v.length < 200 && /^[\/a-zA-Z0-9._:{}-]/.test(v)) consts.set(n.id.name, v); } } });
  const rec = (url, method, param, source) => { jsEndpoints.push({ file: label, url }); addSurface({ url, method, param, source }); };
  acornWalk.simple(ast, {
    CallExpression(n) {
      const name = calleeName(n.callee);
      const isFetch = name === 'fetch' || name.endsWith('.fetch');
      const isAxiosM = /^axios\.(get|post|put|patch|delete|request)$/.test(name);
      const isAxios0 = name === 'axios';
      const isJQajax = name === '$.ajax' || name === 'jquery.ajax';
      const isJQm = /^(\$|jquery)\.(get|post)$/.test(name);
      const isOpen = name.endsWith('.open');
      if (!(isFetch || isAxiosM || isAxios0 || isJQajax || isJQm || isOpen)) return;
      let url = null, method = 'GET', bodyKeys = [], queryKeys = [];
      if (isOpen) { method = n.arguments[0]?.type === 'Literal' ? String(n.arguments[0].value).toUpperCase() : 'GET'; url = litValue(n.arguments[1], consts); }
      else if (isJQajax || isAxios0) { const cfg = n.arguments[0]; if (cfg?.type === 'ObjectExpression') for (const pr of cfg.properties) { const k = pr.key && (pr.key.name ?? pr.key.value); if (k === 'url') url = litValue(pr.value, consts); else if (k === 'method' || k === 'type') method = pr.value?.type === 'Literal' ? String(pr.value.value).toUpperCase() : method; else if (k === 'data') bodyKeys = objectKeysNode(pr.value); else if (k === 'params') queryKeys = objectKeysNode(pr.value); } }
      else { url = litValue(n.arguments[0], consts); const opt = n.arguments[1];
        if (isAxiosM) method = name.split('.')[1].toUpperCase();
        if (isFetch && opt?.type === 'ObjectExpression') { for (const pr of opt.properties) { const k = pr.key && (pr.key.name ?? pr.key.value); if (k === 'method') method = pr.value?.type === 'Literal' ? String(pr.value.value).toUpperCase() : method; else if (k === 'body') bodyKeys = objectKeysNode(pr.value); } }
        else if (isJQm) { method = name.split('.')[1].toUpperCase(); if (opt) bodyKeys = objectKeysNode(opt); }
        else if (/^axios\.(post|put|patch)$/.test(name) && opt) bodyKeys = objectKeysNode(opt);
      }
      if (!pathish(url)) return;
      if (isFetch && method === 'GET' && bodyKeys.length) method = 'POST';   // fetch GET can't carry a body; jQuery/axios data respects its own method
      queryKeys.forEach(k => rec(url, 'GET', k, 'js-body'));
      if (bodyKeys.length) bodyKeys.forEach(k => rec(url, method, k, 'js-body')); else rec(url, method, null, 'js');
    },
    Literal(n) { if (typeof n.value === 'string' && n.value.length < 200 && /^\/(api|v\d|rest|graphql|auth|user|users|admin|account|internal)\//i.test(n.value) && !ASSET_RE.test(n.value)) rec(n.value, 'GET', null, 'js'); },
    TemplateLiteral(n) { const s = n.quasis.map((q, i) => (q.value.cooked ?? '') + (i < n.expressions.length ? '{param}' : '')).join(''); if (s.length < 200 && /^\/(api|v\d|rest|graphql|auth|user|admin|account|internal)\//i.test(s)) rec(s, 'GET', null, 'js-tpl'); }
  });
  return true;
}

const FP_SECRET_CONTEXT = /\b(parse|detect|verify|validate|check|test|example|sample|demo|mock|stub|fake|regex|regexp|pattern|constant|header|startsWith|indexOf|includes|===|!==|match|replace|split)\b/i;
function pushSecret(label, t, c, raw) {
  const val = String(raw);
  if (t === 'generic-secret' && (PLACEHOLDER.test(val) || entropy(val) < 3.0)) return;
  if (t === 'private-key') {
    const idx = currentCode.indexOf(val);
    if (idx >= 0) {
      const ctx = currentCode.slice(Math.max(0, idx - 120), idx + val.length + 60);
      if (FP_SECRET_CONTEXT.test(ctx)) return;
    }
    if (!/-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/.test(currentCode)) return;
  }
  if (t === 'jwt' && /^eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJzdWIiOiIxMjM0NTY3ODkw/.test(val)) return;
  secrets.push({ file: label, type: t, match: mask(val), confidence: c });
}
// (item 26) config objects, feature flags, WebSocket URLs, embedded GraphQL ops, API version prefixes,
// postMessage target origins, web-storage token sinks, prototype-write patterns.
const WS_RE = /wss?:\/\/[a-z0-9.\-]+(?::\d+)?(?:\/[^\s'"`<>)]*)?/gi;
const GQL_TPL = /gql\s*`([\s\S]{0,600}?)`/g;
const GQL_OP = /\b(query|mutation|subscription)\s+([A-Za-z_][\w]*)\s*[({]/g;
const OPNAME = /operationName["']?\s*[:=]\s*["']([A-Za-z_]\w*)["']/g;
const CONFIG_OBJ = /(?:window\.|globalThis\.|self\.)?(__NEXT_DATA__|__NUXT__|__INITIAL_STATE__|__PRELOADED_STATE__|__CONFIG__|__APP_CONFIG__|__ENV__|APP_CONFIG|appConfig|runtimeConfig|__APOLLO_STATE__|__REDUX_STATE__)\s*=\s*(\{[\s\S]{0,4000}?\})\s*[;<\n]/g;
const FLAG_RE = /\b(featureFlags?|feature_flags?|experiments?|toggles?|enabledFeatures|FEATURES)\s*[:=]\s*(\{[^{}]{0,600}\}|\[[^\[\]]{0,600}\])/g;
const FLAG_FN = /\b(isEnabled|isFeatureEnabled|hasFeature|getFlag|getFeatureFlag|variation|isOn|useFlag|useFeatureFlag|useFeature)\s*\(\s*["']([A-Za-z0-9_.\-]{3,60})["']/g;
const VER_RE = /["'`\/](\/v\d+(?:\.\d+)?)\//g;
const PM_RE = /\.postMessage\s*\(\s*[^,]{1,200},\s*["']([^"']+)["']/g;
const PM_STAR = /\.postMessage\s*\(\s*[^,]{1,200},\s*["']\*["']/;
const LS_SINK = /(localStorage|sessionStorage)\.setItem\s*\(\s*["']([A-Za-z0-9_.\-]*(?:token|jwt|auth|session|secret|apikey|api_key|password|refresh)[A-Za-z0-9_.\-]*)["']/gi;
const PROTO_RE = /__proto__|constructor\s*\[\s*["']prototype["']\s*\]|\.prototype\s*\[\s*[a-z_$][\w$]*\s*\]\s*=/i;
const wsUrls = new Set(), gqlOps = new Map(), apiVersions = new Map(), pmOrigins = new Map(), lsSinks = new Map(), flags = new Map(), configObjs = [], protoPollSignals = [];
function mineConfigAndFlags(code, label) {
  let m;
  WS_RE.lastIndex = 0; while ((m = WS_RE.exec(code)) && wsUrls.size < 100) wsUrls.add(m[0]);
  GQL_TPL.lastIndex = 0; while ((m = GQL_TPL.exec(code))) { const tpl = m[1]; let o; GQL_OP.lastIndex = 0; while ((o = GQL_OP.exec(tpl))) if (!gqlOps.has(o[2]) && gqlOps.size < 400) gqlOps.set(o[2], { kind: o[1], file: label }); }
  GQL_OP.lastIndex = 0; while ((m = GQL_OP.exec(code))) if (!gqlOps.has(m[2]) && gqlOps.size < 400) gqlOps.set(m[2], { kind: m[1], file: label });
  OPNAME.lastIndex = 0; while ((m = OPNAME.exec(code))) if (!gqlOps.has(m[1]) && gqlOps.size < 400) gqlOps.set(m[1], { kind: 'op', file: label });
  CONFIG_OBJ.lastIndex = 0; while ((m = CONFIG_OBJ.exec(code)) && configObjs.length < 40) { configObjs.push({ file: label, name: m[1], keys: objKeys(m[2]).slice(0, 40) }); for (const u of (m[2].match(/https?:\/\/[^\s'"`,;)]+/g) || []).slice(0, 30)) { try { const abs = new URL(u); if (/^https?:/.test(abs.protocol) && !ASSET_RE.test(abs.pathname)) addSurface({ url: abs.href, method: 'GET', param: null, source: 'js-config' }); } catch {} } }
  FLAG_RE.lastIndex = 0; while ((m = FLAG_RE.exec(code)) && flags.size < 300) for (const k of objKeys(m[2]).concat((m[2].match(/["']([A-Za-z0-9_.\-]{3,60})["']/g) || []).map(x => x.slice(1, -1))).slice(0, 60)) if (!flags.has(k)) flags.set(k, label);
  FLAG_FN.lastIndex = 0; while ((m = FLAG_FN.exec(code)) && flags.size < 300) if (!flags.has(m[2])) flags.set(m[2], label);
  VER_RE.lastIndex = 0; while ((m = VER_RE.exec(code))) { const v = m[1]; if (!apiVersions.has(v)) apiVersions.set(v, new Set()); apiVersions.get(v).add(label); }
  PM_RE.lastIndex = 0; while ((m = PM_RE.exec(code))) pmOrigins.set(m[1], label);
  if (PM_STAR.test(code)) pmOrigins.set('*', label);
  LS_SINK.lastIndex = 0; while ((m = LS_SINK.exec(code))) lsSinks.set(m[2], { file: label, store: m[1] });
  if (PROTO_RE.test(code) && protoPollSignals.length < 20) protoPollSignals.push(label);
}
let currentCode = '';
function mineCode(code, label) {
  currentCode = code;
  const eset = new Set();
  for (const re of ENDPOINT_RES) { re.lastIndex = 0; let m; while ((m = re.exec(code))) { const u = m[1]; if (u && u.length < 200 && !ASSET_RE.test(u) && /\//.test(u)) eset.add(u); } }
  for (const u of eset) { jsEndpoints.push({ file: label, url: u }); let abs; try { abs = new URL(u, map.target); } catch { abs = null; } if (abs && /^https?:/.test(abs.protocol)) { const ps = [...abs.searchParams.keys()]; if (ps.length) ps.forEach(p => addSurface({ url: abs.href, method: 'GET', param: p, source: 'js' })); else addSurface({ url: abs.href, method: 'GET', param: null, source: 'js' }); } }
  for (const { t, c, re } of SECRET_RES) { re.lastIndex = 0; let m; while ((m = re.exec(code))) pushSecret(label, t, c, m[1] || m[0]); }
  const isAnalytics = /\b(gtag|analytics|gtm|segment|hotjar|sentry|datadog|newrelic|fullstory|heap|mixpanel|amplitude|clarity|tag[-_]?manager)\b/i.test(label);
  for (const { s, re } of SINK_RES) { const n = (code.match(re) || []).length; if (n && !(isAnalytics && /^(eval|innerHTML|document\.write)$/.test(s))) domSinks.push({ file: label, sink: s, count: n }); }
  for (const { lib, re, oldBelow, note } of LIB_RES) { const m = code.match(re); if (m) { const rec = { file: label, lib, version: m[1] }; if (oldBelow && m[1] && cmpVer(m[1], oldBelow) < 0) { rec.outdated = true; rec.note = note; } libraries.push(rec); } }
  { COMMENT_RE.lastIndex = 0; let m, n = 0; while ((m = COMMENT_RE.exec(code)) && n < 40) { comments.push({ file: label, text: m[0].trim().slice(0, 160) }); n++; } }
  mineConfigAndFlags(code, label);
  // real AST (acorn); regex AST-lite only as fallback when the file won't parse.
  // Track the fallback: regex mining recovers less than the AST walk does, so a bundle
  // that silently fell back means the surface derived from it is thinner than it looks.
  // Without this counter the analysis reads as complete either way.
  if (!astMine(code, label)) {
    astFallback.push(label);
    let mm;
    TL_CALL.lastIndex = 0; while ((mm = TL_CALL.exec(code))) { const u = normTpl('`' + mm[1] + '`'); if (/^https?:|^\//.test(u) || /\/(api|v\d|rest|graphql|auth|user|admin|account)/.test(u)) { jsEndpoints.push({ file: label, url: u }); addSurface({ url: u, method: 'GET', param: null, source: 'js-tpl' }); } }
    FETCH_CALL.lastIndex = 0; while ((mm = FETCH_CALL.exec(code))) { const u = normTpl(mm[1]); const opts = mm[2]; const meth = ((opts.match(/method\s*:\s*['"](\w+)['"]/i) || [])[1] || (/\bbody\s*:/.test(opts) ? 'POST' : 'GET')).toUpperCase(); const bm = opts.match(/body\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{([^{}]{0,400})\}/); if (bm) { const ks = objKeys(bm[1]); if (ks.length) ks.forEach(k => addSurface({ url: u, method: meth, param: k, source: 'js-body' })); else addSurface({ url: u, method: meth, param: null, source: 'js' }); } else addSurface({ url: u, method: meth, param: null, source: 'js' }); }
    AXIOS_DATA.lastIndex = 0; while ((mm = AXIOS_DATA.exec(code))) { const meth = mm[1].toUpperCase(); const u = normTpl(mm[2]); const ks = objKeys(mm[3]); if (ks.length) ks.forEach(k => addSurface({ url: u, method: meth, param: k, source: 'js-body' })); else addSurface({ url: u, method: meth, param: null, source: 'js' }); }
  }
  mineHostsBuckets(code, label);
}
const jsList = safeReaddir(JSDIR).filter(f => !/\.map$/i.test(f));
for (const f of jsList) {
  let code;
  // An unreadable collected file is a gap in coverage, not an absence of surface.
  try { code = readFileSync(path.join(JSDIR, f), 'utf8'); } catch (e) { inputSkipped.push({ kind: 'js', file: f, why: String(e.message).slice(0, 80) }); continue; }
  mineCode(code, f);
}
let mapSources = 0;
for (const mf of safeReaddir(MAPDIR)) { let j; try { j = JSON.parse(readFileSync(path.join(MAPDIR, mf), 'utf8')); } catch (e) { inputSkipped.push({ kind: 'sourcemap', file: mf, why: String(e.message).slice(0, 80) }); continue; } const srcs = j.sourcesContent || [], names = j.sources || []; if (!srcs.length) inputSkipped.push({ kind: 'sourcemap', file: mf, why: 'no sourcesContent — original source not embedded' }); for (let i = 0; i < srcs.length; i++) if (srcs[i] && typeof srcs[i] === 'string') { mapSources++; mineCode(srcs[i], `map:${String(names[i] || 'src' + i).split('/').pop()}`); } }
const secretsU = dedup(secrets, s => s.type + '|' + s.match);
const libsU = dedup(libraries, l => l.lib + '|' + l.version);
const commentsU = dedup(comments, c => c.text);
for (const s of secretsU) addNote({ type: 'secret', file: s.file, label: `${s.type} (${s.confidence})`, match: s.match, tags: ['source-leak'], specialist: 'hunt-source-leak', recommendation: 'Confirm the credential is live and in-scope; recommend rotation.' });
for (const d of domSinks) addNote({ type: 'dom-sink', file: d.file, label: `${d.sink} ×${d.count}`, tags: ['xss-dom'], specialist: 'hunt-dom', recommendation: 'Trace user-controlled input (location/postMessage/param) to this sink for DOM XSS.' });
for (const l of libsU.filter(x => x.outdated)) addNote({ type: 'outdated-lib', file: l.file, label: `${l.lib} ${l.version}`, tags: ['vuln-lib'], specialist: 'hunt-xss', recommendation: l.note });
for (const c of commentsU.filter(x => HIGH_SIGNAL_COMMENT.test(x.text))) addNote({ type: 'comment', file: c.file, label: c.text, tags: ['info'], specialist: '', recommendation: 'Developer comment flags sensitive logic — review.' });

// ───────────── 3) traffic: RESPONSE-body mining + headers + status + JWTs ─────────────
// net log captures RESPONSE bodies + request HEADERS (not request bodies).
let reflections = 0, stackTraces = 0, respSecrets = 0, xmlReq = 0;
const responseFields = [], fingerprint = new Set(), jwts = [], headerFindings = [], seenHost = new Set(), authState = new Map();
const wafVendors = new Set(); let wafBlocks = 0;
const ERROR_RE = /(Exception in|Traceback \(most recent|at [\w.$]+\([^)]*:\d+\)|org\.[a-z]+\.[A-Za-z.]+Exception|System\.[A-Za-z.]+Exception|ORA-\d{5}|SQLSTATE\[|SQL syntax|Warning: [\w_]+\(\)|Fatal error:|\.java:\d+\)|line \d+, in )/;
try {
  const traffic = JSON.parse(readFileSync(path.join(DIR, 'traffic.json'), 'utf8'));
  for (const e of (Array.isArray(traffic) ? traffic : [])) {
    if (!e || !e.url) continue;
    const method = (e.method || 'GET').toUpperCase();
    const rh = lc(e.responseHeaders), qh = lc(e.requestHeaders);
    let host = '', np = ''; try { const u = new URL(e.url, map.target); host = u.hostname; np = normalizePath(u.pathname); } catch {}
    const reqCT = (qh['content-type'] || '').toLowerCase(); const inAuth = !!(qh['authorization'] || qh['cookie']);
    collectValues(e.url);
    // WAF fingerprint + block detection (a blocked response is NOT "clean" — flag it so specialists know)
    try {
      const w = detectWaf({ status: e.status, headers: e.responseHeaders, body: e.body ? String(e.body) : '' });
      if (w.vendor) wafVendors.add(w.vendor);
      if (w.blocked) wafBlocks++;
      if (w.vendor || w.blocked) addNote({ type: 'waf', path: np || host, label: `${w.vendor || 'WAF'}${w.blocked ? ` · blocked ${e.status}` : ''}`, tags: ['waf'], specialist: '', recommendation: 'WAF present. A blocked response (403/406/429/challenge) is NOT a clean result — specialists must try their skill\'s bypass/encoding variants and mark blocked tests as `[~] blocked: WAF`, never as no-signal.' });
    } catch {}
    // (#2) decompose an observed REQUEST body (JSON or form-encoded) into per-field BODY surfaces
    const reqBodyRaw = e.requestBody ?? e.postData ?? e.reqBody ?? (e.request && (e.request.body ?? e.request.postData));
    if (reqBodyRaw && /^(POST|PUT|PATCH|DELETE)$/.test(method)) {
      const addBody = (name) => { const nm = String(name).trim().slice(0, 60); if (nm) addSurface({ url: e.url, method, param: nm, loc: 'body', source: 'traffic-body' }); };
      let handled = false, n = 0;
      if (/json/.test(reqCT) || /^\s*[\[{]/.test(String(reqBodyRaw))) {
        try {
          const jb = typeof reqBodyRaw === 'object' ? reqBodyRaw : JSON.parse(String(reqBodyRaw));
          const root = (jb && typeof jb === 'object' && jb.variables && typeof jb.variables === 'object') ? jb.variables : jb; // GraphQL: decompose variables
          const walk = (o, pfx, d) => { if (!o || typeof o !== 'object' || d > 3 || n > 60) return; for (const k of Object.keys(o)) { const name = pfx ? `${pfx}.${k}` : k; addBody(name); n++; if (o[k] && typeof o[k] === 'object') walk(o[k], name, d + 1); } };
          walk(root, '', 0); handled = n > 0;
        } catch {}
      }
      if (!handled && (/urlencoded/.test(reqCT) || /^[^=&\s]+=[^=&]*(?:&|$)/.test(String(reqBodyRaw)))) {
        try { for (const [k] of new URLSearchParams(String(reqBodyRaw))) { addBody(k); if (++n > 60) break; } } catch {}
      }
    }
    // (4) auth-state
    if (np) { if (e.status === 401 || e.status === 403) authState.set(np, 'auth-required'); else if (e.status >= 200 && e.status < 300 && !inAuth && !authState.has(np)) authState.set(np, 'public'); }
    if (e.status === 401 || e.status === 403) addNote({ type: 'auth-gated', path: np, label: `${method} → ${e.status}`, tags: ['access-control'], specialist: 'hunt-access-control', recommendation: 'Auth-gated endpoint — test authorization bypass / IDOR with lower-priv or no creds.' });
    // XXE candidate from REQUEST content-type (reliable; response CT is not)
    if (/xml/.test(reqCT) && /^(POST|PUT|PATCH)$/.test(method)) { xmlReq++; addNote({ type: 'xml-endpoint', path: np, label: `${method} consumes ${reqCT}`, tags: ['xxe'], specialist: 'hunt-xxe', recommendation: 'Endpoint consumes XML — test XXE (external-entity file read / SSRF).' }); }
    // JWT in request headers
    const tok = (JSON.stringify(qh).match(JWT_RE) || [])[0]; if (tok) { const d = decodeJwt(tok); if (d) jwts.push({ where: 'request-header', url: np, ...d, token: mask(tok) }); }
    // (2) RESPONSE-body mining
    const body = e.body ? String(e.body) : '';
    if (body) {
      // (item 27) reflection CONTEXT: HTML → XSS lead (with script/attribute/text context); JSON / other → weak
      // SSTI / HTML-injection lead only; Location header → open-redirect lead. A JSON echo is not an XSS lead.
      try { const u = new URL(e.url, map.target); const ct = String(e.contentType || rh['content-type'] || '').toLowerCase(); const htmlResp = /html/.test(ct) || (!ct && isHtml(body)); const jsonResp = /json/.test(ct) || (!ct && /^\s*[\[{]/.test(body)); const loc = rh['location'] || '';
        for (const [k, v] of u.searchParams) { if (!(v && v.length >= 3 && !/^\d+$/.test(v))) continue;
          if (loc.includes(v)) { reflections++; addNote({ type: 'reflection-header', path: np, label: `param '${k}' reflected in Location`, tags: ['open-redirect'], specialist: 'hunt-open-redirect', recommendation: 'Param value lands in the Location header — test open redirect / header injection.' }); }
          if (!body.includes(v)) continue; reflections++;
          if (htmlResp) { const idx = body.indexOf(v); const before = body.slice(Math.max(0, idx - 300), idx); const ctx = /<script[^>]*>[^<]*$/i.test(before) ? 'script' : /<[a-z][^>]*=\s*["']?[^"'>]*$/i.test(before) ? 'attribute' : /<!--[^>]*$/.test(before) ? 'comment' : 'text';
            addNote({ type: 'reflection', path: np, label: `param '${k}' reflected in HTML (${ctx} context)`, tags: ['xss-reflected'], specialist: 'hunt-xss', recommendation: `Reflected in HTML ${ctx} context — test reflected XSS with the ${ctx}-appropriate breakout; check encoding.` }); }
          else if (jsonResp) addNote({ type: 'reflection-json', path: np, label: `param '${k}' reflected in JSON`, tags: ['ssti', 'html-injection'], specialist: 'hunt-ssti, hunt-html-injection', weak: true, recommendation: 'Reflected inside a JSON response — NOT an XSS lead by itself. Test SSTI ({{1337*1337}}) and whether any HTML consumer renders this field unescaped.' });
          else addNote({ type: 'reflection-other', path: np, label: `param '${k}' reflected in ${ct.split(';')[0] || 'non-HTML'} response`, tags: ['html-injection'], specialist: 'hunt-html-injection', weak: true, recommendation: 'Reflected in a non-HTML response — weak lead; only matters if an HTML page embeds this response.' });
        } } catch {}
      if (ERROR_RE.test(body)) { stackTraces++; addNote({ type: 'error-leak', path: np, label: 'stack trace / error in response', tags: ['info'], specialist: '', recommendation: 'Verbose error/stack trace leaked — note tech/paths; may aid injection.' }); }
      for (const { t, c, re } of SECRET_RES) { re.lastIndex = 0; let m; while ((m = re.exec(body))) { const val = m[1] || m[0]; if (t === 'generic-secret' && (PLACEHOLDER.test(val) || entropy(val) < 3.0)) continue; respSecrets++; addNote({ type: 'secret', path: np, label: `${t} in response (${c})`, match: mask(val), tags: ['source-leak'], specialist: 'hunt-source-leak', recommendation: 'Secret returned in an HTTP response — confirm live + in-scope; rotate.' }); } }
      if (/json/.test(e.contentType || rh['content-type'] || '')) { try { const j = JSON.parse(body); const keys = []; const walk = (o, d) => { if (!o || d > 2 || typeof o !== 'object') return; for (const k of Object.keys(o)) { keys.push(k); if (o[k] && typeof o[k] === 'object') walk(o[k], d + 1); } }; walk(j, 0); if (keys.length) responseFields.push({ path: np, fields: [...new Set(keys)].slice(0, 30) }); } catch {} }
      mineHostsBuckets(body, 'response:' + np);
    }
    // per-host header audit (once per host, on the first 2xx response — skip error/CDN pages)
    if (host && !seenHost.has(host) && e.status >= 200 && e.status < 300) { seenHost.add(host);
      if (rh['server']) fingerprint.add(`Server: ${rh['server']}`); if (rh['x-powered-by']) fingerprint.add(`X-Powered-By: ${rh['x-powered-by']}`); if (rh['x-aspnet-version']) fingerprint.add(`ASP.NET: ${rh['x-aspnet-version']}`);
      const csp = rh['content-security-policy'] || ''; const missing = [];
      if (!csp) missing.push('CSP'); if (!rh['strict-transport-security']) missing.push('HSTS'); if (!rh['x-content-type-options']) missing.push('X-Content-Type-Options');
      const noFrame = !rh['x-frame-options'] && !/frame-ancestors/i.test(csp); if (noFrame) missing.push('X-Frame-Options');
      if (missing.length) { headerFindings.push({ host, type: 'missing-security-headers', detail: missing.join(', ') }); if (noFrame) addNote({ type: 'missing-header', path: host, label: 'no X-Frame-Options / frame-ancestors', tags: ['clickjacking'], specialist: 'hunt-clickjacking', recommendation: 'No framing protection — test clickjacking on sensitive actions.' }); }
      const aco = rh['access-control-allow-origin']; if (aco && (aco === '*' || (qh['origin'] && aco === qh['origin']))) { const acc = rh['access-control-allow-credentials']; headerFindings.push({ host, type: 'cors', detail: `ACAO=${aco}${acc ? ' ACAC=' + acc : ''}` }); addNote({ type: 'cors', path: host, label: `ACAO ${aco}${acc === 'true' ? ' + credentials' : ''}`, tags: ['cors'], specialist: 'hunt-cors', recommendation: 'Permissive CORS — test cross-origin data theft (critical if reflected origin + ACAC:true).' }); }
      const rawSC = (e.responseHeaders || e.headers || {}); const scKey = Object.keys(rawSC).find(k => k.toLowerCase() === 'set-cookie'); const scArr = scKey ? (Array.isArray(rawSC[scKey]) ? rawSC[scKey] : [String(rawSC[scKey])]) : [];
      for (const ck of scArr) { const fl = []; if (!/httponly/i.test(ck)) fl.push('no HttpOnly'); if (!/secure/i.test(ck)) fl.push('no Secure'); if (!/samesite/i.test(ck)) fl.push('no SameSite'); if (fl.length) { const cn = (ck.match(/^\s*([^=;]+)/) || ['', ''])[1].trim(); addNote({ type: 'cookie-flags', path: host, label: `${cn || 'cookie'}: ${fl.join(', ')}`, tags: ['session'], specialist: 'hunt-session', recommendation: 'Response sets a cookie missing protections.' }); } }
    }
  }
} catch {}

// (item 14) sensitive RESPONSE keys (role/plan/balance/verified/kyc/price…) → mass-assignment leads: the
// same keys sent back on the matching write endpoint are the classic privilege / money self-escalation.
const SENSITIVE_KEY = /^(role|roles|is_?admin|admin|is_?staff|is_?superuser|permissions?|scopes?|plan|tier|subscription|balance|credits?|wallet|price|amount|discount|verified|is_?verified|email_?verified|phone_?verified|kyc|kyc_?status|kyc_?level|status|active|enabled|approved|owner|owner_?id|user_?id|account_?id|org_?id|tenant_?id|group|groups|level|limit|quota|trusted|premium|paid|internal|featured|locked|banned|is_?2fa|mfa_?enabled|two_?factor)$/i;
let sensitiveFieldNotes = 0, massAssignSurfaces = 0;
{
  const writeMethods = new Map();
  for (const s of surfaces.values()) if (/^(POST|PUT|PATCH)$/.test(s.method)) { if (!writeMethods.has(s.path)) writeMethods.set(s.path, new Set()); writeMethods.get(s.path).add(s.method); }
  for (const rf of responseFields) {
    const sens = [...new Set(rf.fields.filter(k => SENSITIVE_KEY.test(k)))]; if (!sens.length) continue;
    addNote({ type: 'sensitive-response-field', path: rf.path, label: sens.slice(0, 8).join(','), tags: ['mass-assignment'], specialist: 'hunt-api-misconfig', recommendation: `Response exposes privilege/money/verification fields (${sens.slice(0, 5).join(', ')}) — send them back in a PUT/PATCH/POST on this or the matching write endpoint (mass assignment / self-escalation).` });
    sensitiveFieldNotes++;
    for (const p of new Set([rf.path, rf.path.replace(/\/\{(id|uuid|hash)\}$/, '')])) for (const m of (writeMethods.get(p) || [])) for (const k of sens.slice(0, 8)) { const before = surfaces.size; addSurface({ url: p, method: m, param: k, loc: 'body', source: 'response-field', extraTags: ['mass-assignment'] }); if (surfaces.size > before) massAssignSurfaces++; }
  }
}

// storage: JWTs + weak cookie flags
try {
  const st = JSON.parse(readFileSync(path.join(DIR, 'storage.json'), 'utf8'));
  const scan = (obj, where) => { for (const [k, v] of Object.entries(obj || {})) { const m = (String(v).match(JWT_RE) || [])[0]; if (m) { const d = decodeJwt(m); if (d) jwts.push({ where, key: k, ...d, token: mask(m) }); } } };
  scan(st.storage?.localStorage, 'localStorage'); scan(st.storage?.sessionStorage, 'sessionStorage');
  for (const c of (st.cookies || [])) { const m = (String(c.value).match(JWT_RE) || [])[0]; if (m) { const d = decodeJwt(m); if (d) jwts.push({ where: 'cookie', key: c.name, ...d, token: mask(m) }); } if (/sess|token|auth|jwt|sid|login/i.test(c.name) && ('httpOnly' in c || 'secure' in c)) { const fl = []; if (c.httpOnly === false) fl.push('no HttpOnly'); if (c.secure === false) fl.push('no Secure'); if (!c.sameSite || /no_restriction|none|unspecified/i.test(String(c.sameSite))) fl.push('weak SameSite'); if (fl.length) addNote({ type: 'cookie-flags', path: c.domain || '', label: `${c.name}: ${fl.join(', ')}`, tags: ['session'], specialist: 'hunt-session', recommendation: 'Session-like cookie missing protections.' }); } }
} catch {}
const jwtsU = dedup(jwts, j => (j.token || '') + '|' + j.where);
for (const j of jwtsU) addNote({ type: 'jwt', path: j.url || j.key || '', label: `alg=${j.alg} claims=[${(j.claims || []).slice(0, 6).join(',')}]`, tags: ['jwt-crypto'], specialist: 'hunt-jwt-crypto', recommendation: j.alg === 'none' ? 'alg:none — attempt token forgery!' : 'Test alg-confusion (RS256→HS256), weak HMAC secret, no-expiry reuse, kid/jku injection.' });

// HTML pages
let htmlComments = [], hiddenInputs = [];
for (const f of safeReaddir(PAGESDIR)) {
  let html; try { html = readFileSync(path.join(PAGESDIR, f), 'utf8'); } catch { continue; }
  { const CMT = /<!--([\s\S]{1,300}?)-->/g; let m, n = 0; while ((m = CMT.exec(html)) && n < 60) { const c = m[1].trim(); if (c && !/^\[if |^\s*$/.test(c)) { htmlComments.push({ file: f, text: c.slice(0, 160) }); n++; } } }
  { const HID = /<input\b[^>]*\btype=["']?hidden["']?[^>]*>/gi; let h; while ((h = HID.exec(html))) { const nm = (h[0].match(/\bname=["']?([^"'\s>]+)/i) || [])[1]; const vl = (h[0].match(/\bvalue=["']([^"']*)["']/i) || [])[1]; if (nm) hiddenInputs.push({ file: f, name: nm, value: (vl || '').slice(0, 40) }); } }
  const gen = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i); if (gen) fingerprint.add(`generator: ${gen[1]}`);
  const nd = html.match(/<script[^>]+id=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i);
  if (nd) { fingerprint.add('framework: Next.js'); mineConfigAndFlags('window.__NEXT_DATA__ = ' + nd[1] + ';\n', `page:${f}`); for (const q of (nd[1].match(/"(\/(?:api|v\d+|rest|graphql|auth|user|users|admin|account|internal)\/[^"\s]{1,120})"/g) || []).slice(0, 60)) addSurface({ url: q.slice(1, -1), method: 'GET', param: null, source: 'next-data' }); }
  const nuxt = html.match(/window\.__NUXT__\s*=\s*([\s\S]{0,4000}?)<\/script>/i); if (nuxt) { fingerprint.add('framework: Nuxt'); mineConfigAndFlags('window.__NUXT__ = ' + nuxt[1], `page:${f}`); }
}
// (item 26) notes from the JS/page extractors
const gqlPath = ([...surfaces.values()].find(s => /graphql/i.test(s.path)) || {}).path || '/graphql';
for (const u of wsUrls) { addNote({ type: 'websocket', file: 'js', label: u, tags: ['websocket'], specialist: 'hunt-websocket', recommendation: 'WebSocket endpoint referenced in JS — test CSWSH (Origin check), auth on the upgrade, message-level IDOR/injection.' }); try { const wu = new URL(u); if (inScopeHost(wu.hostname.toLowerCase())) addSurface({ url: u, method: 'WS', param: null, source: 'js-ws', extraTags: ['websocket'] }); } catch {} }
for (const [op] of gqlOps) addSurface({ url: gqlPath, method: 'POST', param: op, source: 'js-gql', extraTags: ['graphql'] });
if (gqlOps.size) addNote({ type: 'graphql-op', path: gqlPath, label: `${gqlOps.size} GraphQL op(s) in JS: ${[...gqlOps.entries()].slice(0, 12).map(([k, v]) => `${v.kind === 'mutation' ? 'M:' : ''}${k}`).join(', ')}`, tags: ['graphql'], specialist: 'hunt-graphql', recommendation: 'Operations compiled into the bundle (introspection may be off) — test each mutation for authz/IDOR and each query for over-fetch.' });
if (apiVersions.size > 1) addNote({ type: 'api-version', path: [...apiVersions.keys()][0] + '/', label: `API version prefixes in JS: ${[...apiVersions.keys()].join(', ')}`, tags: ['shadow-api'], specialist: 'hunt-shadow-api', recommendation: 'Multiple API versions referenced — enumerate sibling/legacy versions (v0, v1, beta, internal) and diff auth/validation/rate limits.' });
else if (apiVersions.size === 1) { const v = [...apiVersions.keys()][0]; const n = Number((v.match(/\d+/) || [1])[0]); addNote({ type: 'api-version', path: v + '/', label: `API prefix ${v} — probe /v${Math.max(0, n - 1)}/ /v${n + 1}/ /beta/ /internal/`, tags: ['shadow-api'], specialist: 'hunt-shadow-api', recommendation: 'Only one version referenced — older versions often linger with weaker auth; probe siblings and the Wayback specs.' }); }
for (const [o, f] of pmOrigins) addNote({ type: 'postmessage-origin', file: f, label: o === '*' ? "postMessage to '*' (no target origin)" : `postMessage target origin ${o}`, tags: ['xss-dom'], specialist: 'hunt-dom', recommendation: o === '*' ? 'Message sent with wildcard target — readable by any embedding origin; pair with a listener lacking an event.origin check.' : 'Explicit target origin — verify the receiving listener validates event.origin.' });
for (const [k, v] of lsSinks) addNote({ type: 'storage-token', file: v.file, label: `${v.store}.setItem('${k}')`, tags: ['session', 'xss-dom'], specialist: 'hunt-session, hunt-dom', recommendation: 'Auth token kept in web storage — any XSS = full token theft (no HttpOnly); check expiry/rotation/revocation.' });
if (flags.size) addNote({ type: 'feature-flag', file: 'js', label: `${flags.size} feature flag(s): ${[...flags.keys()].slice(0, 15).join(', ')}`, tags: ['access-control', 'business-logic'], specialist: 'hunt-access-control, hunt-business-logic', recommendation: 'Flag-gated features are usually hidden client-side only — call the gated endpoints directly / flip the flag in storage and test server enforcement.' });
for (const c of configObjs.slice(0, 10)) addNote({ type: 'config-object', file: c.file, label: `${c.name} {${c.keys.slice(0, 12).join(',')}}`, tags: ['info'], specialist: 'hunt-source-leak', recommendation: 'Client config object — review for API base URLs, keys, internal hostnames and env-specific toggles.' });
if (protoPollSignals.length) addNote({ type: 'proto-pollution', file: protoPollSignals[0], label: `__proto__ / prototype-write pattern in ${protoPollSignals.length} file(s)`, tags: ['prototype-pollution'], specialist: 'hunt-prototype-pollution', recommendation: 'Recursive merge / prototype write in client code — test ?__proto__[x]=1, #__proto__ and JSON {"__proto__":{}} bodies.' });
htmlComments = dedup(htmlComments, c => c.text); hiddenInputs = dedup(hiddenInputs, i => i.name + '|' + i.value);
for (const c of htmlComments.filter(x => HIGH_SIGNAL_COMMENT.test(x.text))) addNote({ type: 'html-comment', file: c.file, label: c.text, tags: ['info'], specialist: '', recommendation: 'HTML comment flags sensitive info — review.' });
for (const i of hiddenInputs) addNote({ type: 'hidden-input', file: i.file, label: `${i.name}=${i.value}`, tags: ['mass-assignment'], specialist: 'hunt-api-misconfig', recommendation: 'Hidden field — test mass-assignment / tampering; if CSRF token, test enforcement.' });

// wayback
let waybackParams = 0, backupFiles = [];
const INTERESTING_EXT = /\.(bak|old|orig|save|swp|sql|db|sqlite|zip|tar|gz|tgz|rar|7z|conf|config|env|log|json|xml|yml|yaml|ini|git|svn|pem|key|p12|csv|xlsx?)(\?|$)/i;
try {
  const lines = readFileSync(path.join(DIR, 'wayback.txt'), 'utf8').split(/\r?\n/).filter(Boolean); let added = 0;
  for (const line of lines) { let u; try { u = new URL(line); } catch { continue; } if (!inScopeHost(u.hostname.toLowerCase())) continue; collectValues(line); if (INTERESTING_EXT.test(u.pathname)) backupFiles.push(u.href); const ps = [...u.searchParams.keys()]; if (ps.length && added < 800) { ps.forEach(p => { addSurface({ url: u.href, method: 'GET', param: p, source: 'wayback' }); waybackParams++; }); added++; } }
  backupFiles = [...new Set(backupFiles)];
  for (const b of backupFiles.slice(0, 100)) addNote({ type: 'backup-file', path: pathOf(b), label: b, tags: ['source-leak'], specialist: 'hunt-source-leak', recommendation: 'Historical URL points at a backup/config/source file — check if still live.' });
} catch {}

// internal hosts + cloud buckets → notes
const internalU = dedup(internalHosts, x => x.value), bucketsU = dedup(cloudBuckets, x => x.value);
for (const h of internalU) addNote({ type: 'internal-host', file: h.file, label: `${h.type}: ${h.value}`, tags: ['ssrf'], specialist: 'hunt-ssrf', recommendation: 'Internal host/IP referenced — SSRF target / shadow asset.' });
for (const b of bucketsU) addNote({ type: 'cloud-bucket', file: b.file, label: `${b.type}: ${b.value}`, tags: ['cloud-misconfig'], specialist: 'hunt-cloud-misconfig', recommendation: 'Cloud storage bucket referenced — test public read/list + takeover.' });
try { readFileSync(path.join(DIR, 'urls.txt'), 'utf8').split(/\r?\n/).forEach(l => collectValues(l)); } catch {}

// (#3) PATH parameters: every id-like segment ({id}/{uuid}/{hash}/{token}) is a testable surface —
// classic IDOR/BOLA and often injectable. Emit one loc='path' surface per placeholder per (method,path).
{
  const seenPP = new Set();
  for (const s of [...surfaces.values()]) {
    for (const token of (s.path.match(/\{(?:id|uuid|hash|token)\}/g) || [])) {
      const k = `${s.method} ${s.path} ${token}`; if (seenPP.has(k)) continue; seenPP.add(k);
      addSurface({ url: s.path, method: s.method, param: token, loc: 'path', source: 'path', extraTags: ['idor', 'access-control'] });
    }
  }
}

// ───────────── (4) auth-state tagging + prioritization scoring ─────────────
const all = [...surfaces.values()];
for (const s of all) { if (s.authState === 'unknown' || !s.authState) s.authState = authState.get(s.path) || 'unknown'; if (s.param && paramValues.has(s.param)) s.examples = [...paramValues.get(s.param)].slice(0, 3); }
const SEV = { websocket: 5, 'prototype-pollution': 6, 'html-injection': 3, 'mobile-api': 4, rce: 10, deserialization: 10, sqli: 9, ssti: 9, xxe: 8, ssrf: 8, ato: 8, idor: 7, lfi: 7, 'path-traversal': 7, 'auth-bypass': 7, 'jwt-crypto': 7, 'access-control': 6, 'business-logic': 6, 'source-leak': 6, 'forgot-password': 6, 'xss-reflected': 5, 'xss-dom': 5, 'vuln-lib': 5, 'mass-assignment': 5, 'open-redirect': 4, cors: 4, 'brute-force': 4, session: 3, graphql: 3, clickjacking: 2, 'shadow-api': 2, info: 1 };
for (const s of all) { if (!Array.isArray(s.tags)) s.tags = []; if (s.method === 'WS' && !s.tags.includes('websocket')) { s.tags.push('websocket'); s.specialists = [...new Set([...(s.specialists || []), 'hunt-websocket'])]; } const sev = Math.max(1, ...s.tags.map(t => SEV[t] || 1)); const authB = s.authState === 'public' ? 2 : s.authState === 'auth-required' ? 1 : 0; const srcB = (s.sources || [s.source]).some(x => /openapi|graphql|js/.test(x)) ? 1 : 0; s.score = Math.round((sev + authB + srcB + Math.min(2, Math.log2((s.seen || 1) + 1))) * 10) / 10; }
all.sort((a, b) => (b.score || 0) - (a.score || 0));
const targets = all.filter(s => s.tags.length).map(s => ({ method: s.method, url: s.url, path: s.path, ...(s.host ? { host: s.host } : {}), ...(s.offHost ? { offHost: true } : {}), param: s.param, loc: s.loc || 'query', tags: s.tags, specialists: s.specialists, authState: s.authState, examples: s.examples || [], sources: s.sources || (s.source ? [s.source] : []), score: s.score }));
writeFileSync(path.join(DIR, 'targets.json'), JSON.stringify({ target: map.target, generatedAt: new Date().toISOString(), count: targets.length, targets }, null, 2));

// ───────────── write enriched map + analysis.json ─────────────
if (!existsSync(path.join(DIR, 'surface-map.raw.json'))) copyFileSync(MAP, path.join(DIR, 'surface-map.raw.json'));
const bySpecialist = {}; for (const s of all) for (const sp of (s.specialists || [])) for (const one of sp.split(',').map(x => x.trim())) if (one) bySpecialist[one] = (bySpecialist[one] || 0) + 1;
const bySource = {}; for (const s of all) bySource[s.source] = (bySource[s.source] || 0) + 1;
const byAuth = {}; for (const s of all) byAuth[s.authState] = (byAuth[s.authState] || 0) + 1;
map.enriched = true; map.analyzedAt = new Date().toISOString(); map.surfaces = all; map.notes = notes; map.fingerprint = [...fingerprint];
map.analysis = { specEndpoints: specEndpoints.length, jsEndpoints: jsEndpoints.length, sourceMapsMined: mapSources, secrets: secretsU.length, domSinks: domSinks.length, libraries: libsU.length, outdatedLibraries: libsU.filter(l => l.outdated).length, comments: commentsU.length, reflections, stackTraces, respSecrets, xmlReq, responseFields: responseFields.length, jwts: jwtsU.length, headerFindings: headerFindings.length, htmlComments: htmlComments.length, hiddenInputs: hiddenInputs.length, internalHosts: internalU.length, cloudBuckets: bucketsU.length, paramsSampled: paramValues.size, waybackParams, backupFiles: backupFiles.length, surfacesAdded: addedKeys.size };
map.stats = { ...map.stats, surfaces: all.length, tagged: all.filter(s => s.tags.length).length, notes: notes.length, bySource, bySpecialist, byAuth, analysis: map.analysis };
writeFileSync(MAP, JSON.stringify(map, null, 2));
writeFileSync(path.join(DIR, 'analysis.json'), JSON.stringify({ target: map.target, analyzedAt: map.analyzedAt, fingerprint: [...fingerprint], waf: { vendors: [...wafVendors], blocks: wafBlocks }, specEndpoints, jsEndpoints, secrets: secretsU, domSinks, libraries: libsU, comments: commentsU, jwts: jwtsU, headerFindings, responseFields, htmlComments, hiddenInputs, internalHosts: internalU, cloudBuckets: bucketsU, backupFiles, jsExtract: { websockets: [...wsUrls], graphqlOps: [...gqlOps.keys()], apiVersions: [...apiVersions.keys()], postMessageOrigins: [...pmOrigins.keys()], storageTokenSinks: [...lsSinks.keys()], featureFlags: [...flags.keys()].slice(0, 100), configObjects: configObjs.map(c => c.name), protoPollutionFiles: protoPollSignals }, sensitiveFieldNotes, coverage: { jsFilesMined: jsList.length - inputSkipped.filter(x => x.kind === 'js').length, jsFilesSkipped: inputSkipped.filter(x => x.kind === 'js').length, jsRegexOnly: astFallback.length, jsRegexOnlyFiles: astFallback.slice(0, 50), sourcemapsSkipped: inputSkipped.filter(x => x.kind === 'sourcemap').length, skipped: inputSkipped.slice(0, 100) } }, null, 2));
if (wafVendors.size || wafBlocks) console.log(`  WAF            : ${[...wafVendors].join(', ') || 'signals'}${wafBlocks ? ` · ${wafBlocks} blocked response(s) — specialists must treat blocks as NOT-clean` : ''}`);

console.log(`[analyze] ${DIR}`);
console.log(`  specs           : ${specEndpoints.length} endpoints`);
console.log(`  js mined        : ${jsList.length} files + ${mapSources} map-sources → ${jsEndpoints.length} endpoint refs`);
console.log(`  secrets         : ${secretsU.length} (js) + ${respSecrets} (response)    DOM sinks: ${domSinks.length}    comments: ${commentsU.length}`);
console.log(`  libraries       : ${libsU.length} (${libsU.filter(l => l.outdated).length} outdated)`);
console.log(`  response mining : ${reflections} reflections, ${stackTraces} error-leaks, ${responseFields.length} json-field sets, ${xmlReq} xml→xxe`);
console.log(`  JWTs decoded    : ${jwtsU.length}    header findings: ${headerFindings.length}`);
console.log(`  HTML            : ${htmlComments.length} comments, ${hiddenInputs.length} hidden inputs`);
console.log(`  hosts/buckets   : ${internalU.length} internal hosts/IPs, ${bucketsU.length} cloud buckets    sampled values: ${paramValues.size} params`);
console.log(`  wayback         : ${waybackParams} params, ${backupFiles.length} backup/source files`);
console.log(`  js extract      : ${wsUrls.size} websocket, ${gqlOps.size} graphql ops, ${apiVersions.size} api versions, ${flags.size} flags, ${pmOrigins.size} postMessage origins, ${lsSinks.size} storage-token sinks, ${configObjs.length} config objects`);
console.log(`  mass-assignment : ${sensitiveFieldNotes} endpoint(s) expose sensitive fields → ${massAssignSurfaces} body surface(s) on write endpoints`);
console.log(`  fingerprint     : ${[...fingerprint].join(' | ') || '(none)'}`);
console.log(`  surfaces        : +${addedKeys.size} → ${all.length} total (${map.stats.tagged} tagged)   notes: ${notes.length}`);
console.log(`  auth-state      : ${JSON.stringify(byAuth)}`);
console.log(`  targets.json    : ${targets.length} ranked (top score ${all[0]?.score ?? 0})`);
console.log(`  dispatch load   :`);
for (const [sp, n] of Object.entries(bySpecialist).sort((a, b) => b[1] - a[1])) console.log(`     ${sp.padEnd(22)} ${n}`);
// ── coverage gaps in our own inputs ──────────────────────────────────────────────
// Say plainly how much of the collected material we actually mined. A thin analysis
// that prints like a complete one is how "no findings" ends up meaning "we did not look".
{
  const jsSkipped = inputSkipped.filter(x => x.kind === 'js');
  const mapSkipped = inputSkipped.filter(x => x.kind === 'sourcemap');
  const mined = jsList.length - jsSkipped.length;
  console.log(`  input coverage  : ${mined}/${jsList.length} JS file(s) mined · ${astFallback.length} regex-only (would not parse) · ${jsSkipped.length} unreadable · ${mapSkipped.length} sourcemap(s) skipped`);
  if (astFallback.length) {
    const pct = jsList.length ? Math.round((astFallback.length / jsList.length) * 100) : 0;
    console.log(`     ⚠ ${astFallback.length} file(s) (${pct}%) fell back to REGEX-ONLY extraction — the AST walk recovers more.`);
    console.log(`       Endpoints/params in these files may be MISSING from the surface: ${astFallback.slice(0, 5).join(', ')}${astFallback.length > 5 ? ` +${astFallback.length - 5} more` : ''}`);
  }
  for (const x of [...jsSkipped, ...mapSkipped].slice(0, 5)) console.log(`     ⚠ not mined: ${x.kind} ${x.file} — ${x.why}`);
  if (jsList.length && mined === 0) console.log(`     ⚠⚠ NOTHING was mined from js/ — treat this analysis as incomplete, not as a clean target.`);
}
console.log(`  wrote: surface-map.json (enriched), analysis.json, targets.json  [backup: surface-map.raw.json]`);
