#!/usr/bin/env node
/**
 * second-order.mjs — the SECOND-ORDER pass (audit item 32): what role A stored, does role B render?
 *
 * Specialists plant markers while testing (stored XSS / HTML injection / SSTI / template fields) and
 * record each one as a `stored-marker` signal (signal.mjs … --type stored-marker --marker so-xxxx
 * --role user --path /profile --param bio). After the specialist waves, this script re-fetches, as
 * every OTHER role (admin panels, moderation queues, support views, public pages), the pages that
 * role saw in its crawl plus admin-looking surfaces, and searches the bodies for the markers.
 *
 * A hit = user-controlled content reaching another role's view → candidate stored XSS / injection
 * into admin panels. Hits are written as `needs-validation` findings (findings/_second-order.json)
 * so the revalidation agent proves execution, and as `second-order-hit` signals.
 *
 * Reads  signals.jsonl (stored-marker), roles/<role>/traffic.json + storage.json, surface-map.json
 * Writes second-order/second-order.json · findings/_second-order.json · second-order/_skip
 * Env    AUTHORIZED=1 (required to send) · DELAY_MS(250) · CONCURRENCY(4) · MAX_URLS(150) · ROLE_ORDER
 *
 * Usage: AUTHORIZED=1 node hunt/second-order.mjs out/<host>
 */
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { readSignals, appendSignal } from '../lib/signal.mjs';
import { loadSession, cookiesFor } from '../lib/session.mjs';

if (process.env.INSECURE_TLS === '1') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const arg = process.argv[2];
if (!arg) { console.error('usage: AUTHORIZED=1 node hunt/second-order.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'roles'))) DIR = path.resolve(OUTROOT, arg);
const SODIR = path.join(DIR, 'second-order'); mkdirSync(SODIR, { recursive: true });
const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const skip = (why) => { writeFileSync(path.join(SODIR, '_skip'), why + '\n'); console.log(`[second-order] skip — ${why}`); process.exit(0); };

const DELAY_MS = Number(process.env.DELAY_MS || 250), CONCURRENCY = Number(process.env.CONCURRENCY || 4), MAX_URLS = Number(process.env.MAX_URLS || 150);
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// ── markers ──
const MARKER_RE = /\bso-[a-z0-9]{4,16}\b/i;
const markers = readSignals(DIR).filter(s => s.type === 'stored-marker' && s.marker && MARKER_RE.test(s.marker));
// also accept markers specialists put into their findings (field `marker`, or a so-xxxx token in reproduction)
try { for (const f of readdirSync(path.join(DIR, 'findings')).filter(f => f.endsWith('.json') && !f.startsWith('_'))) { const d = rj(path.join(DIR, 'findings', f)) || {}; for (const x of (d.findings || [])) { const m = x.marker || (String(x.reproduction || '').match(MARKER_RE) || [])[0]; if (m && !markers.some(k => k.marker === m)) markers.push({ from: d.specialist || f.replace(/\.json$/, ''), type: 'stored-marker', marker: m, class: x.class, method: x.method, path: x.path, param: x.param, role: x.role || null }); } } } catch {}
if (!markers.length) skip('no stored-marker signals (specialists planted nothing to look for)');
if (process.env.AUTHORIZED !== '1') skip('AUTHORIZED!=1 — second-order pass needs to send requests');

// ── roles ──
const DEFAULT_PRIV = { anon: 0, anonymous: 0, guest: 0, public: 0, user: 1, member: 1, customer: 1, staff: 2, agent: 2, manager: 2, moderator: 2, admin: 3, administrator: 3, superadmin: 4, root: 4, owner: 4 };
const orderRaw = (process.env.ROLE_ORDER || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const orderMap = new Map(); orderRaw.forEach((g, i) => g.split('=').forEach(r => orderMap.set(r.trim(), i)));
const rank = (r) => { const k = String(r || '').toLowerCase(); if (orderMap.size && orderMap.has(k)) return orderMap.get(k); return DEFAULT_PRIV[k] ?? 1; };
const roles = existsSync(path.join(DIR, 'roles')) ? readdirSync(path.join(DIR, 'roles')).filter(r => existsSync(path.join(DIR, 'roles', r, 'traffic.json'))) : [];
if (roles.length < 2) skip(`need ≥2 role passes, found ${roles.length}`);
const map = rj(path.join(DIR, 'surface-map.json')) || {};
const seed = map.target || `https://${path.basename(DIR)}/`;
const SCOPE = map.scope || [new URL(seed).hostname];
const inScope = (u) => { try { const h = new URL(u).hostname.toLowerCase(); return SCOPE.some(s => h === s || h.endsWith('.' + s)); } catch { return false; } };
const scopeHost = new URL(seed).hostname;

function cookieHeaderFor(role) {
  const s = loadSession(role, OUTROOT, scopeHost);
  let pairs = s ? cookiesFor(s, scopeHost).map(c => `${c.name}=${c.value}`) : [];
  if (!pairs.length) { const st = rj(path.join(DIR, 'roles', role, 'storage.json')) || {}; pairs = (st.cookies || []).filter(c => c.name && (!c.domain || scopeHost.endsWith(String(c.domain).replace(/^\./, '')))).map(c => `${c.name}=${c.value}`); }
  return pairs.join('; ');
}
const ADMINISH = /\/(admin|administrator|manage|moderat|review|support|staff|backoffice|dashboard|console|internal|queue|tickets?|reports?|users?|members?|customers?|comments?|posts?|messages?|inbox|notifications?|activity|feed|profile|orders?)(\/|$|\?)/i;
function urlsFor(role) {
  const out = new Map();   // url → source
  const tr = rj(path.join(DIR, 'roles', role, 'traffic.json')) || [];
  for (const e of (Array.isArray(tr) ? tr : [])) {
    if (!e || !e.url || (e.method || 'GET').toUpperCase() !== 'GET') continue;
    if (!(e.status >= 200 && e.status < 300) || !inScope(e.url)) continue;
    const ct = String(e.contentType || (e.responseHeaders || {})['content-type'] || '').toLowerCase();
    if (ct && !/html|json|xml|text/.test(ct)) continue;
    if (/\.(js|css|png|jpe?g|gif|svg|woff2?|ttf|ico|map|mp4|webp)(\?|$)/i.test(e.url)) continue;
    out.set(e.url, ADMINISH.test(e.url) ? 'admin-ish' : 'crawl');
  }
  for (const s of (map.surfaces || [])) { if (s.method === 'GET' && !s.offHost && ADMINISH.test(s.path) && !/\{(id|uuid|hash|token)\}/.test(s.path)) { const u = (s.origin || new URL(seed).origin) + s.path; if (!out.has(u)) out.set(u, 'admin-ish'); } }
  return [...out.entries()].sort((a, b) => (b[1] === 'admin-ish') - (a[1] === 'admin-ish')).slice(0, MAX_URLS);
}

const hits = []; let fetched = 0;
async function pool(items, limit, fn) { let i = 0; const run = async () => { while (i < items.length) { const idx = i++; await fn(items[idx]); } }; await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run)); }
for (const viewer of roles.slice().sort((a, b) => rank(b) - rank(a))) {
  const relevant = markers.filter(m => !m.role || m.role !== viewer || true);   // same-role views count too (self-stored XSS still matters for CSRF chains)
  if (!relevant.length) continue;
  const cookie = cookieHeaderFor(viewer);
  const urls = urlsFor(viewer);
  console.log(`[second-order] viewer '${viewer}' (rank ${rank(viewer)}): ${urls.length} URL(s), ${relevant.length} marker(s)${cookie ? '' : ' — NO cookies (anonymous view)'}`);
  await pool(urls, CONCURRENCY, async ([url, src]) => {
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 10000);
    try {
      const h = { 'User-Agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0 (HuntFramework second-order)' }; if (cookie) h['Cookie'] = cookie;
      const r = await fetch(url, { headers: h, redirect: 'follow', signal: ctl.signal });
      const text = (await r.text()).slice(0, 2000000); fetched++;
      for (const m of relevant) {
        const idx = text.indexOf(m.marker); if (idx < 0) continue;
        const ctx = text.slice(Math.max(0, idx - 160), idx + m.marker.length + 160).replace(/\s+/g, ' ');
        const escaped = /&lt;|&#x3c;|\\u003c/i.test(text.slice(Math.max(0, idx - 40), idx));
        hits.push({ marker: m.marker, viewer, viewerRank: rank(viewer), plantedBy: m.role || null, plantedRank: m.role ? rank(m.role) : null, fromSpecialist: m.from, class: m.class || null, planted: { method: m.method, path: m.path, param: m.param }, url, status: r.status, contentType: r.headers.get('content-type') || '', source: src, escapedNearby: escaped, context: ctx });
      }
    } catch {} finally { clearTimeout(timer); await sleep(DELAY_MS); }
  });
}

// ── outputs ──
const uniq = new Map(); for (const h of hits) { const k = `${h.marker}|${h.viewer}|${h.url}`; if (!uniq.has(k)) uniq.set(k, h); }
const out = [...uniq.values()].sort((a, b) => (b.viewerRank - (b.plantedRank ?? 0)) - (a.viewerRank - (a.plantedRank ?? 0)));
writeFileSync(path.join(SODIR, 'second-order.json'), JSON.stringify({ target: seed, generatedAt: new Date().toISOString(), markers: markers.length, roles, fetched, hits: out }, null, 2));
try { if (existsSync(path.join(SODIR, '_skip'))) writeFileSync(path.join(SODIR, '_skip'), ''); } catch {}
if (out.length) {
  for (const h of out) appendSignal(DIR, { from: 'second-order', type: 'second-order-hit', class: h.class || 'xss', method: 'GET', path: (() => { try { return new URL(h.url).pathname; } catch { return h.url; } })(), marker: h.marker, role: h.viewer, note: `marker planted by ${h.plantedBy || '?'} via ${h.planted.method || ''} ${h.planted.path || ''} ${h.planted.param || ''} renders in ${h.viewer}'s view${h.escapedNearby ? ' (looks HTML-escaped — check context)' : ''}` });
  const findings = out.map(h => {
    const esc = h.viewerRank > (h.plantedRank ?? 0);
    const cls = (h.class || 'xss').replace(/-reflected$/, '');
    return { class: `${cls}-stored`, title: `Stored ${cls} payload planted as ${h.plantedBy || 'a user'} renders in ${h.viewer}'s view of ${(() => { try { return new URL(h.url).pathname; } catch { return h.url; } })()}`, severity: esc ? 'high' : 'medium', confidence: 'needs-validation', method: 'GET', path: (() => { try { return new URL(h.url).pathname; } catch { return h.url; } })(), param: h.planted.param || h.marker, role: h.viewer, marker: h.marker,
      oracle: `marker ${h.marker} found in ${h.viewer}'s response (${h.status}, ${h.contentType})${h.escapedNearby ? ' — HTML-escaped nearby, may be safe' : ''}`,
      reproduction: `1) as ${h.plantedBy || 'the planting role'}: ${h.planted.method || 'POST'} ${h.planted.path || '?'}${h.planted.param ? ` field ${h.planted.param}` : ''} = payload containing ${h.marker}\n2) as ${h.viewer}: GET ${h.url}\n3) response contains the marker; context: …${h.context.slice(0, 240)}…`,
      impact: esc ? `Content controlled by a ${h.plantedBy || 'lower'} role reaches a ${h.viewer} view — stored XSS / injection into a privileged panel (session theft / admin action forgery) if it executes.` : 'Stored content re-rendered to the same/lower privilege — self or peer stored injection; chain with CSRF/share features.',
      validation: 'Revalidation must prove EXECUTION (DOM/alert/callback) for XSS, or rendering without escaping for HTML injection; the marker alone only proves the content path.',
      falsePositiveChecks: 'marker found verbatim; escaping checked only heuristically', jobRef: h.url };
  });
  mkdirSync(path.join(DIR, 'findings'), { recursive: true });
  writeFileSync(path.join(DIR, 'findings', '_second-order.json'), JSON.stringify({ specialist: 'hunt-second-order', target: seed, generatedAt: new Date().toISOString(), findings, coverage: { jobsTotal: markers.length, jobsTested: markers.length, noSignal: markers.length - new Set(out.map(h => h.marker)).size, routedElsewhere: [] } }, null, 2));
}
console.log(`[second-order] ${markers.length} marker(s) × ${roles.length} role(s): fetched ${fetched} page(s) → ${out.length} hit(s)${out.length ? ` (${out.filter(h => h.viewerRank > (h.plantedRank ?? 0)).length} cross-privilege) → findings/_second-order.json (needs-validation) + signals` : ''}`);
