#!/usr/bin/env node
/**
 * recon-roles.mjs — one command to map a target from every angle and diff them.
 *
 * Reads creds.env (role logins), then runs the Surface Mapper once per pass —
 *   anon (logged-out, self-clearing)  +  one per ROLE_* in creds.env (auto-login) —
 * and finally surface-diff.mjs to label the auth boundary and emit the cross-role
 * access-control candidates.
 *
 * Usage:  node auth/recon-roles.mjs "https://target/"
 * Env:    CREDS(creds.env)  NO_ANON=1 (skip anon pass)  ROLE_ORDER="anon,user,admin"
 *         + all surface-mapper knobs (MAX_PAGES, MAX_DEPTH, SCOPE, …) pass straight through.
 *
 * creds.env is secret — never commit it. See creds.env.example for the format.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync, copyFileSync, writeFileSync } from 'node:fs';
import { fallbackDecision } from '../lib/collector-policy.mjs';   // destructive-fallback policy (unit-tested)
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const seed = process.argv[2];
if (!seed) { console.error('usage: node auth/recon-roles.mjs "https://target/"'); process.exit(1); }
const host = new URL(seed).hostname;
// output-dir key: bare hostname for 80/443, host_<port> for a non-standard port (keeps a service on
// e.g. 8443 separate from 443). The full seed (with port) is what the collectors request.
const siteKey = (() => { try { const u = new URL(seed); const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) || (u.protocol === 'http:' && (!u.port || u.port === '80')); return u.hostname + (def ? '' : '_' + u.port); } catch { return host; } })();
const OUTROOT = process.env.OUTROOT || 'out';
const CREDS_FILE = process.env.CREDS || path.resolve('creds.env');
const HERE = path.dirname(fileURLToPath(import.meta.url));

// ───────── SCOPE + DENY RESOLUTION (do not remove) ─────────
// The collectors read the engagement scope from ENG_SCOPE_FILE and the hard prohibitions from
// HOST_DENY. core/pipeline.mjs exports both, but the SWEEP path never goes through pipeline.mjs:
// sweep -> hunt -> recon-roles -> surface-mapper. So on a swept engagement both arrived UNSET,
// which meant isDenied() returned false for every host on earth — the crawler ran with no deny
// list at all — and inScope() collapsed to the seed host, rejecting legitimate in-scope redirects.
// Resolve them here, in the one process that spawns both collectors, so the guard cannot depend on
// which entry point the operator happened to use.
//
// Two SEPARATE files on purpose, because neither is sufficient alone and neither is self-policing:
//   scope.md       - what the PROGRAM says is in scope (its fenced scope block, ! = out).
//   deny-hosts.txt - what the OPERATOR additionally forbids. Required because scope.md scores
//                    telematicsd/telematicsd2/b2c-idm/tas600-huapps as IN scope, and
//                    _out/in-scope-hosts.txt lists some of them outright.
// Deny always wins over scope. If NEITHER resolves we say so loudly rather than crawl blind.
const ENGDIR = path.dirname(path.resolve(OUTROOT));
if (!process.env.ENG_SCOPE_FILE) {
  for (const c of [path.join(ENGDIR, 'scope.md'), path.join(ENGDIR, 'scope.txt')]) {
    if (existsSync(c)) { process.env.ENG_SCOPE_FILE = c; break; }
  }
}
if (!process.env.HOST_DENY) {
  const df = path.join(ENGDIR, 'deny-hosts.txt');
  if (existsSync(df)) {
    const d = readFileSync(df, 'utf8').split(/\r?\n/).map(x => x.trim().toLowerCase())
      .filter(x => x && !x.startsWith('#'));
    if (d.length) process.env.HOST_DENY = d.join(',');
  }
}
{
  const sf = process.env.ENG_SCOPE_FILE, dn = process.env.HOST_DENY;
  console.log('[recon-roles] engagement scope: ' + (sf || 'NONE FOUND'));
  console.log('[recon-roles] HARD DENY (never touched): ' + (dn ? dn.split(',').length + ' host(s) - ' + dn : 'NONE'));
  if (!sf && !dn) console.log('[recon-roles] WARNING: no scope file and no deny list resolved from ' + ENGDIR + ' - the collector cannot tell a forbidden host from an allowed one. Create scope.md and/or deny-hosts.txt there, or export ENG_SCOPE_FILE / HOST_DENY.');
}
const mapper = path.join(HERE, '..', 'crawl', 'surface-mapper.mjs');
const crawler = path.join(HERE, '..', 'crawl', 'http-crawl.mjs');
const differ = path.join(HERE, '..', 'crawl', 'surface-diff.mjs');

// discover roles from creds.env
const roles = [];
let roleOrder = process.env.ROLE_ORDER || '';
if (existsSync(CREDS_FILE)) {
  for (const raw of readFileSync(CREDS_FILE, 'utf8').split(/\r?\n/)) {
    const l = raw.trim(); if (!l || l.startsWith('#')) continue;
    const ro = l.match(/^ROLE_ORDER\s*=\s*"?([^"]*)"?\s*$/i);
    if (ro) { roleOrder = roleOrder || ro[1]; continue; }
    const m = l.match(/^ROLE_([A-Za-z0-9_-]+)\s*=/i); if (m) roles.push(m[1]);
  }
} else {
  console.log(`[recon-roles] no creds.env at ${CREDS_FILE} — will run anon + a 'default' (current-session) pass only.`);
  console.log(`[recon-roles] create creds.env (see creds.env.example) to add authenticated roles.`);
}

const passes = [];
if (process.env.NO_ANON !== '1') passes.push('anon');
if (roles.length) passes.push(...roles);
else passes.push('default');

console.log(`[recon-roles] target=${seed}`);
console.log(`[recon-roles] passes: ${passes.join(', ')}   (creds.env: ${existsSync(CREDS_FILE) ? roles.length + ' roles' : 'none'})`);
if (process.env.DRY_RUN === '1') { console.log('[recon-roles] DRY_RUN=1 — plan only, nothing executed.'); process.exit(0); }

const PASS_TIMEOUT = Number(process.env.PASS_TIMEOUT || 30) * 60 * 1000;
const run = (script, args, extraEnv = {}) => {
  try { execFileSync(process.execPath, [script, ...args], { stdio: 'inherit', env: { ...process.env, ...extraEnv }, timeout: PASS_TIMEOUT }); return true; }
  catch (e) { console.error(`[recon-roles] pass failed: ${e.message}`); return false; }
};

const COLLECTOR = (process.env.COLLECTOR || 'auto').toLowerCase();   // auto | browser | http
const roleDirOf = (role) => path.join(OUTROOT, siteKey, 'roles', role);
const runInfo = (role) => { try { return JSON.parse(readFileSync(path.join(roleDirOf(role), '_run.json'), 'utf8')); } catch { return null; } };
const collectedOk = (role) => { try { const sm = JSON.parse(readFileSync(path.join(roleDirOf(role), 'surface-map.json'), 'utf8')); const st = sm.stats || {}; const surf = (sm.surfaces || []).length || st.surfaces || 0; const allFailed = (st.pagesCrawled || 0) === 0 && (st.pagesFailed || 0) > 0; return surf > 0 && !allFailed; } catch { return false; } };

for (const role of passes) {
  console.log(`\n========== PASS: ${role} ==========`);
  if (COLLECTOR === 'http') { run(crawler, [seed], { ROLE: role }); continue; }
  run(mapper, [seed], { ROLE: role });
  // AUTO-FALLBACK to http-crawl. The decision is DESTRUCTIVE (http-crawl overwrites the
  // same surface-map.json), so the policy lives in lib/collector-policy.mjs where it is
  // unit-tested rather than inline in a path that needs a real browser to exercise.
  {
    const info = runInfo(role);
    const decision = fallbackDecision({ collectedOk: collectedOk(role), runInfo: info, collector: COLLECTOR });
    if (!decision.fallback) {
      if (!collectedOk(role)) {
        console.log(`[recon-roles] not falling back for '${role}': ${decision.reason}`);
        console.log(`[recon-roles] re-run with more headroom instead:  STAGE_TIMEOUT=90 node auth/recon-roles.mjs "${seed}"`);
      }
      continue;
    }
    if (decision.preserve) {
      const smPath = path.join(roleDirOf(role), 'surface-map.json');
      if (existsSync(smPath)) {
        try { copyFileSync(smPath, path.join(roleDirOf(role), 'surface-map.browser.json')); console.log(`[recon-roles] kept the browser map at roles/${role}/surface-map.browser.json before falling back`); } catch {}
      }
    }
    console.log(`[recon-roles] ${decision.reason} → auto-falling back to http-crawl for '${role}'`);
    const fellBack = run(crawler, [seed], { ROLE: role, INSECURE_TLS: process.env.INSECURE_TLS || '1' });
    // Record which collector actually produced the map, and never leave a stale
    // 'running' marker behind — it would misreport this pass as killed mid-crawl.
    try {
      writeFileSync(path.join(roleDirOf(role), '_run.json'), JSON.stringify({
        role, seed, collector: 'http-crawl (fallback)',
        // 'aborted' must mean the collection FAILED — not that it ran fine and found nothing.
        // collectedOk() requires surfaces>0, so a perfectly good crawl of a host with no
        // parameters (a static page, a login shell, an API root) was stamped 'aborted'.
        // hunt-queue then had to choose between trusting that label and calling such hosts
        // 'dead'; on one engagement it scored 259 of them 'dead/unreachable', i.e.
        // hidden from the operator forever. Separate the two facts instead of merging them:
        // `status` = did the collection run, `yield` = did it find anything.
        status: fellBack ? 'complete' : 'aborted',
        yield: fellBack && !collectedOk(role) ? 'zero-surfaces' : undefined,
        reason: fellBack ? undefined : 'http-crawl fallback also failed',
        browserPassStatus: info ? info.status : 'no marker (killed before stamping)',
        endedAt: new Date().toISOString(),
      }, null, 2));
    } catch {}
  }
}

if (passes.length >= 2) {
  console.log(`\n========== DIFF ==========`);
  run(differ, [path.join(OUTROOT, siteKey)], roleOrder ? { ROLE_ORDER: roleOrder } : {});
  console.log(`\n[recon-roles] done. See ${path.join(OUTROOT, siteKey, 'surface-diff.md')} and access-control-candidates.json`);
  console.log(`[recon-roles] next per role:  node analyze/analyze.mjs ${path.join(OUTROOT, siteKey, 'roles', '<role>')}  &&  node core/dispatch.mjs …  (then hunt-run)`);
} else {
  console.log(`\n[recon-roles] only one pass ran — nothing to diff.`);
}
