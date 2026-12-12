#!/usr/bin/env node
/**
 * surface-diff.mjs — compare the per-role Surface Mapper passes and label the
 * authentication boundary.
 *
 * Reads  out/<host>/roles/<role>/surface-map.json   (one per pass: anon, user, admin, …)
 * Writes out/<host>/surface-diff.json  +  surface-diff.md
 *        out/<host>/access-control-candidates.json   (ready for dispatch/hunt-access-control)
 *
 * For every endpoint it records WHICH roles could see it and classifies:
 *   public         — reachable by the anonymous pass
 *   authed-common  — seen by every authenticated role (not anon)
 *   role-gated     — seen by some roles but not others
 * and emits CROSS-ROLE candidates: an endpoint a higher-privilege role reached
 * that a lower role did NOT — i.e. the exact thing to test for vertical/horizontal
 * privilege escalation (hunt-access-control / hunt-idor), with the role pair.
 *
 * Usage:  node crawl/surface-diff.mjs out/<host>
 * Env:    ROLE_ORDER="anon,user_a=user_b,staff,admin"  (low→high; = groups same-rank peers)
 */
import { readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node crawl/surface-diff.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'roles'))) DIR = path.resolve(OUTROOT, arg);
const ROLESDIR = path.join(DIR, 'roles');
if (!existsSync(ROLESDIR)) { console.error(`no roles/ in ${DIR} — run the mapper per role first (ROLE=anon|user|admin … node crawl/surface-mapper.mjs <seed>)`); process.exit(1); }

// ── load each role pass ──
const roleDirs = readdirSync(ROLESDIR).filter(d => existsSync(path.join(ROLESDIR, d, 'surface-map.json')));
if (roleDirs.length < 2) { console.error(`need >=2 role passes to diff; found ${roleDirs.length} in ${ROLESDIR}`); process.exit(1); }
const maps = {};
for (const r of roleDirs) { try { maps[r] = JSON.parse(readFileSync(path.join(ROLESDIR, r, 'surface-map.json'), 'utf8')); } catch (e) { console.error(`  skip ${r}: ${e.message}`); } }
const roles = Object.keys(maps);

// ── privilege ranking (low→high) ──
const DEFAULT_PRIV = { anon: 0, anonymous: 0, guest: 0, public: 0, none: 0, user: 1, member: 1, customer: 1, basic: 1, free: 1, staff: 2, agent: 2, manager: 2, moderator: 2, premium: 2, admin: 3, administrator: 3, superadmin: 4, super_admin: 4, root: 4, owner: 4 };
const orderRaw = (process.env.ROLE_ORDER || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const orderMap = new Map(); orderRaw.forEach((g, i) => g.split('=').forEach(r => orderMap.set(r.trim(), i)));
const rank = (r) => { const k = r.toLowerCase(); if (orderMap.size) { const v = orderMap.get(k); if (v !== undefined) return v; } return DEFAULT_PRIV[k] ?? 1; };
const hasAnon = roles.some(r => rank(r) === 0);
const authedRoles = roles.filter(r => rank(r) > 0);

// ── anon-baseline integrity (fail closed) ────────────────────────────────────────
// Every "public" label and every anon-reaches-sensitive candidate below rests on one
// assumption: the rank-0 pass was genuinely logged OUT. If session cookies survived
// the clear, that pass browsed as an AUTHENTICATED user, so authed-only surface gets
// labelled 'public' and we emit phantom "anonymous reached a sensitive surface"
// candidates. A specialist then "confirms" an auth bypass that does not exist, and the
// client gets told their gated surface is world-readable. Refuse rather than lie.
// ALLOW_CONTAMINATED_ANON=1 (or FORCE_ANON=1) overrides, deliberately and loudly.
const contaminatedAnon = roles.filter(r => rank(r) === 0 && existsSync(path.join(ROLESDIR, r, '_anon_contaminated')));
if (contaminatedAnon.length) {
  const which = contaminatedAnon.map(r => {
    let ck = '?'; try { ck = readFileSync(path.join(ROLESDIR, r, '_anon_contaminated'), 'utf8').trim(); } catch {}
    return `${r} (cookies: ${ck})`;
  }).join('; ');
  const override = process.env.ALLOW_CONTAMINATED_ANON === '1' || process.env.FORCE_ANON === '1';
  console.error(`\n[surface-diff] ⚠ ANON BASELINE CONTAMINATED — ${which}`);
  console.error(`  That pass carried a live session, so it is NOT a logged-out baseline.`);
  console.error(`  Refusing to emit public/authed labels or access-control candidates from it:`);
  console.error(`  they would be false positives claiming gated surface is publicly reachable.`);
  console.error(`  Fix: log out in the browser, delete roles/${contaminatedAnon[0]}/, re-crawl that pass.`);
  if (!override) {
    console.error(`  (ALLOW_CONTAMINATED_ANON=1 to override and diff anyway)\n`);
    process.exit(2);   // 2 = refused on integrity grounds, distinct from 1 = usage/too-few-roles
  }
  console.error(`  (override set — proceeding; treat every access-control candidate as suspect)\n`);
}

// a role ACCESSED a path only if it got a 2xx (a 302/401/403 = denied). Derive the accessed-path
// set from each role's traffic.json so a denied request never counts as "seen" (no 302-poisoning).
// Index by HOST so cross-host traffic (analytics/CDN) never masks same-host surfaces.
const targetHostname = (() => { try { return new URL(maps[roles[0]].target).hostname.toLowerCase(); } catch { return ''; } })();
const accessed2xx = {};
for (const r of roleDirs) {
  const hostPaths = new Map(); let hasTraffic = false;
  try { const tr = JSON.parse(readFileSync(path.join(ROLESDIR, r, 'traffic.json'), 'utf8')); hasTraffic = true;
    for (const e of tr) { if (e && e.status >= 200 && e.status < 300 && e.url) {
      try { const u = new URL(e.url); const h = u.hostname.toLowerCase();
        if (!hostPaths.has(h)) hostPaths.set(h, new Set());
        hostPaths.get(h).add(u.pathname);
      } catch {} } } } catch {}
  accessed2xx[r] = hasTraffic ? hostPaths : null;   // null = no traffic data, fall back to surface presence
}

// ── union of surfaces, keyed by (method path ?param) ──
const U = new Map();
for (const r of roles) {
  for (const s of (maps[r].surfaces || [])) {
    // only count a surface as "seen" when traffic for the SAME host had a 2xx for this path;
    // if no traffic exists for this host at all, keep the surface (can't determine → assume present).
    if (accessed2xx[r]) {
      const sh = (s.host || targetHostname || '').toLowerCase().replace(/:\d+$/, '');
      const hostSet = accessed2xx[r].get(sh);
      if (hostSet && !hostSet.has(s.path)) continue;
    }
    const key = `${s.method} ${s.host || ''}${s.path}?${s.param || ''}`;
    if (!U.has(key)) U.set(key, { method: s.method, path: s.path, host: s.host || null, param: s.param || null, tags: new Set(s.tags || []), specialists: new Set(), roles: new Set() });
    const rec = U.get(key); rec.roles.add(r); (s.tags || []).forEach(t => rec.tags.add(t));
    (s.specialists || []).forEach(sp => sp.split(',').forEach(x => rec.specialists.add(x.trim())));
  }
}

const classify = (roleSet) => {
  if (hasAnon && roles.some(r => rank(r) === 0 && roleSet.has(r))) return 'public';
  if (authedRoles.length && authedRoles.every(r => roleSet.has(r))) return 'authed-common';
  return 'role-gated';
};

const surfaces = [];
const candidates = [];      // cross-role access-control / idor candidates
for (const [key, rec] of U) {
  const roleSet = rec.roles;
  const seenBy = [...roleSet].sort((a, b) => rank(a) - rank(b));
  const authClass = classify(roleSet);
  const maxRank = Math.max(...seenBy.map(rank));
  surfaces.push({ key, method: rec.method, path: rec.path, host: rec.host, param: rec.param, authClass, seenBy, tags: [...rec.tags] });

  // CROSS-ROLE: any role that did NOT see this endpoint — vertical (lower) or lateral (same/higher rank)
  for (const candidate of roles) {
    if (roleSet.has(candidate)) continue;
    const isObj = !!rec.param && [...rec.tags].includes('idor');
    const spec = isObj ? 'hunt-idor' : 'hunt-access-control';
    const dir = rank(candidate) < maxRank ? 'vertical' : 'lateral';
    candidates.push({
      type: 'cross-role-access', specialist: spec, direction: dir,
      method: rec.method, path: rec.path, host: rec.host, param: rec.param,
      seenBy, deniedTo: candidate,
      test: `as ${candidate}, request ${rec.method} ${rec.host ? rec.host : ''}${rec.path}${rec.param ? `?${rec.param}=` : ''} — ${seenBy[seenBy.length - 1]} reached it but ${candidate} did not; expect 401/403/404`,
      tags: [...rec.tags],
    });
  }
  // anon reaching a sensitive surface is a finding candidate on its own
  if (authClass === 'public' && [...rec.tags].some(t => ['access-control', 'auth-bypass', 'idor'].includes(t))) {
    candidates.push({ type: 'anon-reaches-sensitive', specialist: 'hunt-access-control', method: rec.method, path: rec.path, host: rec.host, param: rec.param, seenBy, deniedTo: null, test: `anonymous pass reached a sensitive surface ${rec.method} ${rec.host ? rec.host : ''}${rec.path} — confirm it exposes data/action without auth`, tags: [...rec.tags] });
  }
}

const counts = { public: 0, 'authed-common': 0, 'role-gated': 0 };
surfaces.forEach(s => counts[s.authClass]++);
const perRole = {}; roles.forEach(r => perRole[r] = 0); for (const [, rec] of U) for (const r of rec.roles) perRole[r]++;

// dedup candidates
const seenC = new Set(); const cand = candidates.filter(c => { const k = `${c.type}|${c.method} ${c.host || ''}${c.path}?${c.param || ''}|${c.deniedTo || ''}`; if (seenC.has(k)) return false; seenC.add(k); return true; });

writeFileSync(path.join(DIR, 'surface-diff.json'), JSON.stringify({
  target: maps[roles[0]].target, roles: roles.map(r => ({ role: r, rank: rank(r), surfaces: perRole[r] })),
  counts, generatedAt: new Date().toISOString(), surfaces: surfaces.sort((a, b) => a.authClass.localeCompare(b.authClass) || a.path.localeCompare(b.path)), candidates: cand,
}, null, 2));
writeFileSync(path.join(DIR, 'access-control-candidates.json'), JSON.stringify({ target: maps[roles[0]].target, generatedAt: new Date().toISOString(), count: cand.length, candidates: cand }, null, 2));

// markdown
const roleGated = surfaces.filter(s => s.authClass === 'role-gated');
let md = `# Surface diff — ${path.basename(DIR)}

_Generated ${new Date().toISOString()} · roles: ${roles.map(r => `${r}(r${rank(r)})`).join(', ')}_

## Per-role surface size
${roles.sort((a, b) => rank(a) - rank(b)).map(r => `- **${r}** (priv ${rank(r)}): ${perRole[r]} surfaces`).join('\n')}

## Authentication boundary
- **public** (anon-reachable): ${counts.public}
- **authed-common** (all authed roles): ${counts['authed-common']}
- **role-gated** (some roles only): ${counts['role-gated']}

## Cross-role access-control candidates (${cand.length})
> Each is an endpoint a HIGHER role reached that a LOWER role did not — test the lower role against it. Routed to the named specialist.

| test as | endpoint | seen by | tags | specialist |
|---|---|---|---|---|
${cand.slice(0, 80).map(c => `| ${c.deniedTo || 'anon'} | \`${c.method} ${c.path}${c.param ? `?${c.param}=` : ''}\` | ${c.seenBy.join(', ')} | ${c.tags.join(', ') || '—'} | ${c.specialist} |`).join('\n') || '| — | (none) | — | — | — |'}
${cand.length > 80 ? `\n…and ${cand.length - 80} more in access-control-candidates.json` : ''}

## Role-gated surfaces (${roleGated.length})
${roleGated.slice(0, 60).map(s => `- \`${s.method} ${s.path}${s.param ? `?${s.param}=` : ''}\` — seen by: ${s.seenBy.join(', ')}`).join('\n') || '_none_'}

---
_Next: feed access-control-candidates.json to hunt-access-control / hunt-idor (high priority — these are concrete, two-role privilege tests), and run the per-role dumps through analyze.mjs + dispatch.mjs individually._
`;
writeFileSync(path.join(DIR, 'surface-diff.md'), md);

console.log(`[surface-diff] ${DIR}`);
console.log(`  roles: ${roles.map(r => `${r}(r${rank(r)}:${perRole[r]})`).join('  ')}`);
console.log(`  boundary: ${counts.public} public · ${counts['authed-common']} authed-common · ${counts['role-gated']} role-gated`);
console.log(`  cross-role access-control candidates: ${cand.length}`);
console.log(`  wrote: surface-diff.json + surface-diff.md + access-control-candidates.json`);
