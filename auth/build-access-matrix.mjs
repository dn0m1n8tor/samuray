#!/usr/bin/env node
/**
 * build-access-matrix.mjs — assemble the cross-role access-control test plan.
 *
 * Reads  out/<host>/roles/<role>/traffic.json  (requests each role made + responses)
 *        out/<host>/roles/<role>/storage.json  (that role's cookies — read by replay-access, not stored here)
 * Writes out/<host>/access-matrix.json          (the replay plan — NO credentials inside)
 *
 * Three test families, built from what each role actually touched:
 *   VERTICAL (forced-browse): an endpoint a HIGHER role hit that a LOWER role did not →
 *                             replay it as the lower role + anon (should be denied).
 *   LATERAL:                  an endpoint one role hit but a same/higher-ranked role did not →
 *                             catches non-hierarchical permission models (user vs staff disjoint access).
 *   HORIZONTAL (IDOR):        a request carrying an object id owned by one role →
 *                             replay as another identity KEEPING that id (cross-tenant read),
 *                             plus swap in other harvested ids.
 * Verb classes drive the SAFE protocol in replay-access:
 *   read / idempotent → replay as-is;  create → benign body;
 *   destructive (DELETE/overwrite) → id substituted to a THROWAWAY so nothing real is touched;
 *   the oracle is always "blocked at the gate (401/403) vs got through".
 *
 * Usage:  node auth/build-access-matrix.mjs out/<host>
 * Env:    ROLE_ORDER="anon,user_a=user_b,staff,admin"  (low→high; = groups same-rank peers)
 */
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { classifyResponse, structuralDiff, throwawayFor } from '../lib/response-class.mjs';   // item 29: real oracles

const arg = process.argv[2];
if (!arg) { console.error('usage: node auth/build-access-matrix.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'roles'))) DIR = path.resolve(OUTROOT, arg);
const ROLESDIR = path.join(DIR, 'roles');
if (!existsSync(ROLESDIR)) { console.error(`no roles/ in ${DIR} — run the per-role passes first`); process.exit(1); }

const DEFAULT_PRIV = { anon: 0, anonymous: 0, guest: 0, public: 0, none: 0, user: 1, member: 1, customer: 1, basic: 1, free: 1, staff: 2, agent: 2, manager: 2, moderator: 2, premium: 2, admin: 3, administrator: 3, superadmin: 4, super_admin: 4, root: 4, owner: 4 };
const orderRaw = (process.env.ROLE_ORDER || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const orderMap = new Map(); orderRaw.forEach((g, i) => g.split('=').forEach(r => orderMap.set(r.trim(), i)));
const rank = (r) => { const k = r.toLowerCase(); if (orderMap.size) { const v = orderMap.get(k); if (v !== undefined) return v; } return DEFAULT_PRIV[k] ?? 1; };

// ── id detection ──
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OBJID = /^[0-9a-f]{24}$/i;
const HEX = /^[0-9a-f]{8,}$/i;
const INT = /^\d{2,}$/;                         // 2+ digits (skip /v1, /0)
const looksId = (seg) => UUID.test(seg) || OBJID.test(seg) || (INT.test(seg) && Number(seg) > 9) || (HEX.test(seg) && seg.length >= 10);
const ID_PARAM = /^(id|.*_id|.*id|uid|guid|key|ref|token|order|invoice|.*account.*|.*acct.*|user|member|doc|file|post|product|cart|org|team|tenant|num|number)$/i;
function templatize(pathname) {
  return pathname.split('/').map(s => looksId(s) ? '{id}' : s).join('/');
}
function extractIds(u) {
  const ids = [];
  try { const url = new URL(u);
    url.pathname.split('/').forEach((s, i, arr) => { if (looksId(s)) ids.push({ where: 'path', seg: i, id: s, prev: arr[i - 1] || '' }); });
    for (const [k, v] of url.searchParams) if (ID_PARAM.test(k) && looksId(v)) ids.push({ where: 'query', param: k, id: v });
  } catch {}
  return ids;
}
const verbClass = (m, u) => {
  m = (m || 'GET').toUpperCase();
  if (m === 'GET' || m === 'HEAD') return 'read';
  if (m === 'DELETE') return 'destructive';
  if (m === 'PUT' || m === 'PATCH') return 'idempotent';          // overwrite-in-place; replay substitutes id if it also looks destructive
  if (m === 'POST') return /delete|remove|destroy|cancel|revoke|disable|ban|wipe|reset/i.test(u) ? 'destructive' : 'create';
  return 'create';
};
const THROWAWAY_ID = '999000999';                                 // non-existent id for destructive replays (numeric)
// item 29: FORMAT-PRESERVING throwaway — a numeric 999000999 on a UUID/ObjectId route is a 400 "bad id",
// not an authz test. throwawayFor() keeps the id's shape (nil UUID, zero ObjectId, ffff… hex).
const substituteId = (u) => { try { const url = new URL(u); url.pathname = url.pathname.split('/').map(s => looksId(s) ? throwawayFor(s) : s).join('/'); for (const [k, v] of [...url.searchParams]) if (ID_PARAM.test(k) && looksId(v)) url.searchParams.set(k, throwawayFor(v)); return url.href; } catch { return u; } };
// replace a SPECIFIC id value with another (for same-role object-swap IDOR)
const replaceIdInUrl = (u, oldId, newId) => { try { const url = new URL(u); url.pathname = url.pathname.split('/').map(s => s === oldId ? String(newId) : s).join('/'); for (const [k, v] of [...url.searchParams]) if (v === oldId) url.searchParams.set(k, String(newId)); return url.href; } catch { return u; } };
// numeric neighbours of an integer id — enables enumeration-style IDOR without a second account
const neighborsOf = (id) => { if (!/^\d+$/.test(id)) return []; const n = Number(id); if (!Number.isFinite(n)) return []; return [n - 1, n - 2, n + 1, n + 2].filter(x => x > 0).map(String); };

// ── scope filter (skip third-party traffic: analytics, CDN, pixels) ──
const scopeHost = path.basename(DIR).toLowerCase().replace(/_\d+$/, '');
let SCOPE = [scopeHost];
try { const rootMap = JSON.parse(readFileSync(path.join(DIR, 'surface-map.json'), 'utf8'));
  if (rootMap.scope && rootMap.scope.length) SCOPE = rootMap.scope.map(s => s.toLowerCase());
  else if (rootMap.target) { try { SCOPE = [new URL(rootMap.target).hostname.toLowerCase()]; } catch {} }
} catch {
  try { for (const d of readdirSync(ROLESDIR)) {
    try { const sm = JSON.parse(readFileSync(path.join(ROLESDIR, d, 'surface-map.json'), 'utf8'));
      if (sm.scope && sm.scope.length) { SCOPE = sm.scope.map(s => s.toLowerCase()); break; }
      if (sm.target) { try { SCOPE = [new URL(sm.target).hostname.toLowerCase()]; } catch {} break; }
    } catch {}
  } } catch {}
}
const inScope = (u) => { try { const h = new URL(u).hostname.toLowerCase(); return SCOPE.some(s => h === s || h.endsWith('.' + s)); } catch { return false; } };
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
let droppedOOS = 0;

// ── load per-role traffic ──
// Consider EVERY directory that looks like a crawl pass, not only those that happen to
// have a traffic.json. Filtering here silently dropped a role whose traffic was missing,
// so the operator was told "need >=2 role passes" without being told which role was
// broken or why. The per-role classification below reports that precisely instead.
const roleDirs = readdirSync(ROLESDIR).filter(d => {
  const rd = path.join(ROLESDIR, d);
  try { if (!statSync(rd).isDirectory()) return false; } catch { return false; }
  return existsSync(path.join(rd, 'traffic.json')) || existsSync(path.join(rd, 'surface-map.json'));
});
if (!roleDirs.length) { console.error(`no role passes in ${ROLESDIR} — run the crawler per role first`); process.exit(1); }
let target = (() => { try { const sm = JSON.parse(readFileSync(path.join(DIR, 'surface-map.json'), 'utf8')); return sm.target || null; } catch { return null; } })() || `https://${scopeHost}/`;
const reqByRole = {};        // role → Map(method+url → {method,url,status,len})
const idPool = new Map();    // templatePath → [{id, role, where, param}]
// Roles whose traffic we could not actually read. Every family below is built on
// "role X did NOT hit this endpoint", so a role with unusable traffic is catastrophic in
// BOTH directions: as the candidate side it makes every endpoint the owner touched look
// like a forced-browse candidate (a flood of false access-control findings), and as the
// owner side it yields no candidates at all (a false "no authz issues"). An unreadable
// file is not evidence that a role reached nothing — we simply do not know what it
// reached, and that is never a basis for an access-control claim.
const unusableRoles = [];
for (const role of roleDirs) {
  const rows = new Map();
  let traffic = [];
  const tPath = path.join(ROLESDIR, role, 'traffic.json');
  if (!existsSync(tPath)) unusableRoles.push({ role, why: 'traffic.json missing' });
  else {
    try {
      traffic = JSON.parse(readFileSync(tPath, 'utf8'));
      if (!Array.isArray(traffic)) { unusableRoles.push({ role, why: `traffic.json is ${typeof traffic}, expected an array` }); traffic = []; }
      else if (traffic.length === 0) unusableRoles.push({ role, why: 'traffic.json is empty — the role made no recorded requests' });
    } catch (e) { unusableRoles.push({ role, why: `traffic.json unparseable: ${String(e.message).slice(0, 80)}` }); traffic = []; }
  }
  try { const sm = JSON.parse(readFileSync(path.join(ROLESDIR, role, 'surface-map.json'), 'utf8')); target = sm.target || target; } catch {}
  for (const e of traffic) {
    if (!e || !e.url) continue;
    const m = (e.method || 'GET').toUpperCase();
    // resolve relative request URLs (e.g. "/api/foo") against the role's target — otherwise
    // new URL() throws and the request is silently dropped → 0 requests per role (framework bug #7).
    let origin; try { origin = new URL(e.url, target); } catch { continue; }
    if (isNoiseDomain(origin.hostname) || !inScope(origin.href)) { droppedOOS++; continue; }
    const key = `${m} ${origin.pathname}${origin.search}`;
    const rawBody = e.responseBody ?? e.body ?? e.response; const hasBody = rawBody != null;
    const bodyTxt = hasBody ? String(rawBody) : '';
    const len = bodyTxt.length || e.responseLength || 0;
    const rh = e.responseHeaders || e.headers || {}; const ctKey = Object.keys(rh).find(k => k.toLowerCase() === 'content-type');
    const ct = String(e.contentType || (ctKey ? rh[ctKey] : '') || ''); const locKey = Object.keys(rh).find(k => k.toLowerCase() === 'location');
    if (!rows.has(key)) rows.set(key, { method: m, url: origin.href, status: e.status || 0, len, body: hasBody ? bodyTxt.slice(0, 40000) : null, contentType: ct, location: locKey ? String(rh[locKey]) : '' });
    const tp = templatize(origin.pathname);
    for (const idf of extractIds(origin.href)) { const arr = idPool.get(tp) || []; if (!arr.find(x => x.id === idf.id && x.role === role)) arr.push({ ...idf, role }); idPool.set(tp, arr); }
  }
  reqByRole[role] = rows;
}
// ── fail closed on roles we cannot actually compare ──────────────────────────────
// Dropping such a role is not enough: if it is the ONLY low-rank role, every vertical
// test disappears and the engagement silently loses its forced-browse coverage. So say
// so loudly, exclude the role from comparisons, and refuse outright if nothing
// comparable is left. ALLOW_PARTIAL_MATRIX=1 overrides for a deliberate operator call.
if (unusableRoles.length) {
  console.error(`\n[build-access-matrix] ⚠ ${unusableRoles.length} role(s) have unusable traffic:`);
  for (const u of unusableRoles) console.error(`    ${u.role}: ${u.why}`);
  console.error(`  "did not reach" cannot be inferred for these roles — not knowing what a role`);
  console.error(`  reached is not the same as it reaching nothing. Including them would either`);
  console.error(`  invent forced-browse candidates or hide real ones.`);
  console.error(`  Re-crawl those roles (check the session and the crawl yield), then re-run.`);
}
const usableRoleDirs = roleDirs.filter(r => !unusableRoles.some(u => u.role === r));
const ALLOW_PARTIAL = process.env.ALLOW_PARTIAL_MATRIX === '1';
if (usableRoleDirs.length < 2 && !ALLOW_PARTIAL) {
  console.error(`\n[build-access-matrix] REFUSING to build a matrix: only ${usableRoleDirs.length} role(s) with usable traffic (need >=2).`);
  console.error(`  Writing no access-matrix.json rather than one that asserts access boundaries we did not observe.`);
  console.error(`  (ALLOW_PARTIAL_MATRIX=1 to build anyway — every candidate it emits is then suspect.)`);
  process.exit(2);   // 2 = refused on integrity grounds
}
if (unusableRoles.length && ALLOW_PARTIAL) console.error(`  (ALLOW_PARTIAL_MATRIX=1 — proceeding; treat every candidate as suspect)\n`);
const roles = usableRoleDirs.slice().sort((a, b) => rank(a) - rank(b));

// ── union of endpoints with the set of roles that hit each, and the top (owner) role ──
const endpoints = new Map();  // key → {method,url,templatePath,ids,byRole:{role:{status,len}}}
for (const role of roles) for (const [key, r] of reqByRole[role]) {
  let tp; try { tp = templatize(new URL(r.url).pathname); } catch { tp = r.url; }
  if (!endpoints.has(key)) endpoints.set(key, { method: r.method, url: r.url, templatePath: tp, ids: extractIds(r.url), byRole: {} });
  // a role only ACCESSED an endpoint if it got a 2xx WITH real data (item 29): a 200 that is an empty
  // shell / soft-deny / login page is a DENIAL, not access; a 302/401/403 means DENIED (not accessed).
  // body not captured by the collector → cannot judge the body, keep the legacy status-only rule ("uncaptured");
  // a short plain-text body (not a JSON shell) still counts as data.
  let rc = r.body == null ? 'uncaptured' : classifyResponse(r.status, r.body, r.contentType || '', r.location || '');
  if (rc === 'empty-shell' && r.body && r.body.length >= 5 && !/^s*[[{]/.test(r.body) && !/json/i.test(r.contentType || '')) rc = 'text';
  const ep = endpoints.get(key);
  if (r.status >= 200 && r.status < 300 && (rc === 'real-data' || rc === 'uncaptured' || rc === 'text')) ep.byRole[role] = { status: r.status, len: r.len, responseClass: rc, body: r.body || '', contentType: r.contentType };
  else { ep.weakByRole = ep.weakByRole || {}; ep.weakByRole[role] = { status: r.status, responseClass: rc }; }
}
let weakAccess = 0; for (const [, ep] of endpoints) if (ep.weakByRole) weakAccess += Object.values(ep.weakByRole).filter(w => w.status >= 200 && w.status < 300).length;

// ── build jobs ──
let jid = 0;
const jobs = [];
for (const [, ep] of endpoints) {
  const sawRoles = Object.keys(ep.byRole);
  if (!sawRoles.length) continue;
  const ranks = sawRoles.map(rank);
  const maxRank = Math.max(...ranks);
  const owner = sawRoles.filter(r => rank(r) === maxRank)[0];
  const vc = verbClass(ep.method, ep.url);
  const hasId = ep.ids.length > 0;

  // ACCESS CONTROL: any role that did NOT hit this endpoint — vertical (lower rank) or lateral (same/higher rank)
  for (const candidate of roles) {
    if (sawRoles.includes(candidate)) continue;
    const family = rank(candidate) < maxRank ? 'vertical' : 'lateral';
    const replayUrl = vc === 'destructive' ? substituteId(ep.url) : ep.url;
    jobs.push({ id: 'j' + (++jid), family, specialist: hasId ? 'hunt-idor' : 'hunt-access-control',
      method: ep.method, verbClass: vc, templatePath: ep.templatePath,
      owner, ownerResp: { status: ep.byRole[owner].status, len: ep.byRole[owner].len, responseClass: ep.byRole[owner].responseClass }, replayAs: candidate,
      requestUrl: ep.url, replayUrl, neutralized: replayUrl !== ep.url,
      expect: family === 'vertical' ? 'deny (401/403); anything else = got through the authz gate' : `${candidate} did not access this but ${owner} did — non-hierarchical access boundary test`,
    });
  }

  // RESPONSE-DIFFERS (item 29): compare role pairs STRUCTURALLY — JSON key-paths / leaf counts, HTML
  // visible-text similarity — not raw byte length (timestamps and list lengths are not data leaks).
  if (sawRoles.length >= 2) {
    const rs = sawRoles.map(r => ({ role: r, rank: rank(r), ...ep.byRole[r] })).sort((a, b) => a.rank - b.rank);
    const emitted = new Set();
    for (let i = 0; i < rs.length; i++) {
      for (let j = i + 1; j < rs.length; j++) {
        const lo = rs[i], hi = rs[j];
        const d = structuralDiff(lo.body || '', hi.body || '', hi.contentType || lo.contentType || '');
        if (!d.differs) continue;
        const pairKey = `${lo.role}|${hi.role}`;
        if (emitted.has(pairKey)) continue;
        emitted.add(pairKey);
        jobs.push({ id: 'j' + (++jid), family: 'response-differs', specialist: 'hunt-access-control',
          method: ep.method, verbClass: vc, templatePath: ep.templatePath,
          owner: hi.role, ownerResp: { status: hi.status, len: hi.len, responseClass: hi.responseClass }, replayAs: lo.role,
          requestUrl: ep.url, replayUrl: ep.url, neutralized: false,
          responseDiff: { [hi.role]: hi.len, [lo.role]: lo.len, diffBytes: Math.abs(hi.len - lo.len), diffPct: Math.max(hi.len, lo.len) ? Math.round(Math.abs(hi.len - lo.len) / Math.max(hi.len, lo.len) * 100) : 0, kind: d.kind, score: d.score, detail: d.detail },
          expect: `both ${hi.role} and ${lo.role} got real-data 2xx but the ${d.kind} structure differs (${d.detail}) — replay as ${lo.role} and compare field-by-field for data the lower role should not see`,
        });
      }
    }
  }

  // HORIZONTAL (IDOR): endpoint carries an object id → replay as another identity KEEPING the id (read) ,
  // or substituting another harvested id. Reads only keep real foreign ids (safe); writes use throwaway.
  if (hasId) {
    for (const other of roles) {
      if (other === owner) continue;
      const keepId = vc === 'read' || vc === 'idempotent';
      const replayUrl = keepId ? ep.url : substituteId(ep.url);
      jobs.push({ id: 'j' + (++jid), family: 'idor', specialist: 'hunt-idor',
        method: ep.method, verbClass: vc, templatePath: ep.templatePath,
        owner, ownerResp: { status: ep.byRole[owner].status, len: ep.byRole[owner].len, responseClass: ep.byRole[owner].responseClass }, replayAs: other,
        requestUrl: ep.url, replayUrl, neutralized: replayUrl !== ep.url,
        objectIds: ep.ids.map(i => i.id),
        expect: keepId ? `${other} should NOT receive ${owner}'s object; same body as ${owner} = cross-tenant exposure` : 'deny (401/403); reached-handler = authz not enforced',
      });
    }

    // SAME-ROLE horizontal IDOR (no second account needed): the owner swaps the object id to
    // NEIGHBOURS (id±1,±2) and to other harvested ids, replaying as ITSELF. Reads/idempotent only
    // (safe). If the owner gets a DIFFERENT object's data back, that is IDOR by enumeration.
    if (vc === 'read' || vc === 'idempotent') {
      const oldId = ep.ids[0].id;
      const cands = new Set(neighborsOf(oldId));
      for (const e of (idPool.get(ep.templatePath) || [])) if (e.id !== oldId) cands.add(e.id);
      let made = 0;
      for (const cand of cands) {
        if (made >= 5 || cand === oldId) continue;
        const replayUrl = replaceIdInUrl(ep.url, oldId, cand);
        if (replayUrl === ep.url) continue;
        jobs.push({ id: 'j' + (++jid), family: 'idor', specialist: 'hunt-idor',
          method: ep.method, verbClass: vc, templatePath: ep.templatePath,
          owner, ownerResp: { status: ep.byRole[owner].status, len: ep.byRole[owner].len, responseClass: ep.byRole[owner].responseClass }, replayAs: owner,
          requestUrl: ep.url, replayUrl, neutralized: false, objectIds: [cand], swappedFrom: oldId,
          expect: `as ${owner} (same session) id ${oldId}->${cand}: a DIFFERENT object's data (distinct from ${owner}'s own ${oldId}) = horizontal IDOR by enumeration; 401/403/404/empty = enforced`,
        });
        made++;
      }
    }
  }
}
// dedup
const seen = new Set(); const uniq = jobs.filter(j => { const k = `${j.family}|${j.method} ${j.replayUrl}|${j.replayAs}`; if (seen.has(k)) return false; seen.add(k); return true; });

const idPoolOut = {}; for (const [tp, arr] of idPool) idPoolOut[tp] = arr;
writeFileSync(path.join(DIR, 'access-matrix.json'), JSON.stringify({
  target, generatedAt: new Date().toISOString(),
  roles: roles.map(r => ({ role: r, rank: rank(r), requests: reqByRole[r].size })),
  idPoolTemplates: Object.keys(idPoolOut).length, idPool: idPoolOut,
  counts: { vertical: uniq.filter(j => j.family === 'vertical').length, lateral: uniq.filter(j => j.family === 'lateral').length, idor: uniq.filter(j => j.family === 'idor').length, 'response-differs': uniq.filter(j => j.family === 'response-differs').length },
  jobs: uniq,
}, null, 2));

console.log(`[build-access-matrix] ${DIR}`);
console.log(`  roles: ${roles.map(r => `${r}(r${rank(r)}:${reqByRole[r].size}req)`).join('  ')}`);
console.log(`  harvested id templates: ${Object.keys(idPoolOut).length}`);
const rd = uniq.filter(j => j.family === 'response-differs').length;
console.log(`  jobs: ${uniq.length}  (vertical ${uniq.filter(j => j.family === 'vertical').length} · lateral ${uniq.filter(j => j.family === 'lateral').length} · idor ${uniq.filter(j => j.family === 'idor').length}${rd ? ` · response-differs ${rd}` : ''})`);
if (droppedOOS) console.log(`  scope: ${SCOPE.join(',')} — dropped ${droppedOOS} out-of-scope traffic entries`);
if (weakAccess) console.log(`  oracle: ${weakAccess} 2xx response(s) were empty-shell / soft-deny / login-page → NOT counted as access (item 29)`);
console.log(`  wrote: access-matrix.json   → next: AUTHORIZED=1 node replay-access.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')}`);
