#!/usr/bin/env node
/**
 * traffic-join.mjs — cross-host traffic join (audit item 24).
 *
 * When the WEB host (www.x) is crawled, its browser session calls the API host (api.x) dozens of
 * times per role — but those entries live under out/www.x/roles/<role>/traffic.json, and when api.x
 * is hunted on its own, build-access-matrix only sees api.x's own (near-empty) role traffic → a
 * 0/0/0/0 matrix on exactly the host that matters. This merges every traffic entry addressed to
 * host H, from every other host dir's role passes, into H's matching role dirs — plus the cookies
 * those passes hold for H's domain, so send-as can replay them.
 *
 * Reads  <OUTROOT>/<other>/roles/<role>/traffic.json + storage.json   (and legacy <other>/traffic.json)
 * Writes <OUTROOT>/<H>/roles/<role>/traffic.json (+storage.json cookies)   — dedup, entries tagged joinedFrom
 *        <OUTROOT>/<H>/_traffic-join.json                                   — summary (hunt.mjs reads `added`)
 *
 * Usage: node analyze/traffic-join.mjs out/<host>
 */
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node analyze/traffic-join.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = path.resolve(process.env.OUTROOT || 'out');
let DIR = path.resolve(arg);
if (!existsSync(DIR) && existsSync(path.join(OUTROOT, arg))) DIR = path.join(OUTROOT, arg);
const siteKey = path.basename(DIR);
const host = siteKey.replace(/_(\d+)$/, '').toLowerCase();
const port = (siteKey.match(/_(\d+)$/) || [])[1] || null;
const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const ROOT = path.dirname(DIR);

const matchesHost = (u) => { try { const x = new URL(u); if (x.hostname.toLowerCase() !== host) return false; if (port) return x.port === port; return !x.port || x.port === '443' || x.port === '80'; } catch { return false; } };
const cookieMatch = (d) => { d = String(d || '').replace(/^\./, '').toLowerCase(); return !!d && (host === d || host.endsWith('.' + d)); };
const ekey = (e) => `${(e.method || 'GET').toUpperCase()} ${e.url} ${e.status || 0}`;

// ── collect foreign entries per role ──
const perRole = new Map();     // role → { entries: [], cookies: Map(name@domain → cookie), sources: Set }
const take = (role, src, entries, cookies) => {
  const r = perRole.get(role) || { entries: [], cookies: new Map(), sources: new Set() };
  for (const e of entries) if (e && e.url && matchesHost(e.url)) { r.entries.push({ ...e, joinedFrom: src }); r.sources.add(src); }
  for (const c of cookies) if (c && c.name && cookieMatch(c.domain)) r.cookies.set(`${c.name}@${String(c.domain || '').replace(/^\./, '')}`, c);
  perRole.set(role, r);
};
let scanned = 0;
for (const other of readdirSync(ROOT)) {
  if (other === siteKey || other.startsWith('_') || other.startsWith('.')) continue;
  const od = path.join(ROOT, other);
  const rolesDir = path.join(od, 'roles');
  if (existsSync(rolesDir)) {
    for (const role of readdirSync(rolesDir)) {
      const tf = path.join(rolesDir, role, 'traffic.json'); if (!existsSync(tf)) continue;
      const tr = rj(tf) || []; const st = rj(path.join(rolesDir, role, 'storage.json')) || {};
      take(role, `${other}/roles/${role}`, Array.isArray(tr) ? tr : [], st.cookies || []); scanned++;
    }
  } else if (existsSync(path.join(od, 'traffic.json'))) {
    const tr = rj(path.join(od, 'traffic.json')) || []; const st = rj(path.join(od, 'storage.json')) || {};
    take('default', `${other}`, Array.isArray(tr) ? tr : [], st.cookies || []); scanned++;
  }
}

// ── merge into H ──
const hasRoles = existsSync(path.join(DIR, 'roles'));
let added = 0, cookiesAdded = 0; const touched = [];
for (const [role, r] of perRole) {
  if (!r.entries.length && !r.cookies.size) continue;
  const target = hasRoles ? path.join(DIR, 'roles', role) : DIR;
  if (hasRoles && !existsSync(target)) { mkdirSync(target, { recursive: true }); writeFileSync(path.join(target, '_joined'), `role dir created by traffic-join from ${[...r.sources].join(', ')}\n`); }
  else if (!hasRoles && role !== 'default' && !existsSync(target)) continue;
  const tf = path.join(target, 'traffic.json');
  const cur = Array.isArray(rj(tf)) ? rj(tf) : [];
  const seen = new Set(cur.map(ekey));
  let n = 0;
  for (const e of r.entries) { const k = ekey(e); if (seen.has(k)) continue; seen.add(k); cur.push(e); n++; }
  if (n) { writeFileSync(tf, JSON.stringify(cur, null, 2)); added += n; }
  // cookies for H's domain that this role holds elsewhere (e.g. set by the web host's login)
  const sf = path.join(target, 'storage.json');
  const st = rj(sf) || { cookies: [], storage: {} };
  st.cookies = st.cookies || [];
  const have = new Set(st.cookies.map(c => `${c.name}@${String(c.domain || '').replace(/^\./, '')}`));
  let cn = 0;
  for (const [k, c] of r.cookies) if (!have.has(k)) { st.cookies.push(c); have.add(k); cn++; }
  if (cn) { writeFileSync(sf, JSON.stringify(st, null, 2)); cookiesAdded += cn; }
  if (n || cn) touched.push({ role, entries: n, cookies: cn, from: [...r.sources] });
}

const summary = { host, siteKey, joinedAt: new Date().toISOString(), scannedPasses: scanned, added, cookiesAdded, roles: touched };
writeFileSync(path.join(DIR, '_traffic-join.json'), JSON.stringify(summary, null, 2));
console.log(`[traffic-join] ${siteKey}: scanned ${scanned} pass(es) in ${ROOT} → +${added} traffic entr${added === 1 ? 'y' : 'ies'}, +${cookiesAdded} cookie(s)${touched.length ? ' — ' + touched.map(t => `${t.role}:+${t.entries}/${t.cookies}c (${t.from.join(',')})`).join('  ') : ''}`);
