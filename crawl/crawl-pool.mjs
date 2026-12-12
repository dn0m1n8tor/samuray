#!/usr/bin/env node
/**
 * crawl-pool.mjs — parallel crawl orchestrator: Playwright + HTTP + Interceptor.
 *
 * ALL THREE TIERS RUN IN PARALLEL:
 *   playwright — default for web hosts. Each (host,role) gets its own isolated BrowserContext
 *                (separate cookie jar). FULLY PARALLEL — no cookie contamination even on same host.
 *   http       — http-crawl.mjs (no browser; fast). Auto for api/ajax/cdn/graphql hosts.
 *   interceptor — runs alongside PW+HTTP. Pre-routed hosts (known bot-protected) start here.
 *                 PW failures are routed to IC IMMEDIATELY (not batched). Sequential per host.
 *
 * FAILURE DETECTION (triggers immediate Interceptor routing):
 *   - HTTP 403 with Cloudflare/bot challenge body (>30% of responses)
 *   - Zero surfaces found
 *   - Auth check fails after crawl (session rejected in headless)
 *   - Playwright crash / timeout
 *
 * Usage:
 *   node crawl/crawl-pool.mjs --targets hosts.txt [--scope scope.md] [--roles "anon,user"]
 *     [--pw-slots 6] [--http-slots 6] [--ic-slots 2] [--max-pages 50] [--max-depth 3]
 *   node crawl/crawl-pool.mjs --from out/queue.json  [options]
 *   --force-interceptor "host1,host2"   skip Playwright for these hosts (known bot-protected)
 *   --force-http "host3,host4"          force HTTP-only tier
 *   --no-fallback                       don't retry failures via Interceptor
 *   --dry-run                           show the plan, don't execute
 *
 * Env: OUTROOT(out), CREDS(creds.env), HOST_DENY, INSECURE_TLS
 */
import { spawn, execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { crawlLimits } from '../lib/crawl-limits.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PW_CRAWL = path.join(HERE, 'crawl-playwright.mjs');
const HTTP_CRAWL = path.join(HERE, 'http-crawl.mjs');
const SURFACE_MAPPER = path.join(HERE, 'surface-mapper.mjs');
const ANALYZE = path.join(HERE, '..', 'analyze', 'analyze.mjs');
const AUTHED_CHECK = path.join(HERE, '..', 'auth', 'authed-check.mjs');

const argv = process.argv.slice(2);
const opt = (name, def) => {
  const i = argv.indexOf(name);
  if (i < 0) return def;
  const v = argv[i + 1];
  return (v != null && !v.startsWith('--')) ? v : def;
};
const flag = (name) => argv.includes(name);

const PW_SLOTS = Number(opt('--pw-slots', 6));
const HTTP_SLOTS = Number(opt('--http-slots', 6));
const IC_SLOTS = Number(opt('--ic-slots', 2));
const MAX_PAGES = opt('--max-pages', '50');
const MAX_DEPTH = opt('--max-depth', '3');
const OUTROOT = process.env.OUTROOT || opt('--outroot', 'out');
const CREDS = process.env.CREDS || opt('--creds', 'creds.env');
const SCOPE_FILE = opt('--scope', '');
const HOST_DENY = process.env.HOST_DENY || opt('--deny', '');
const NO_FALLBACK = flag('--no-fallback');
const SKIP_ANALYZE = flag('--no-analyze');
const DRY_RUN = flag('--dry-run');
const ROLES = (opt('--roles', '') || process.env.ROLE_ORDER || 'anon,user')
  .split(',').map(s => s.trim()).filter(Boolean);

const IC_FORCE = new Set((opt('--force-interceptor', '') || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean));
const HTTP_FORCE = new Set((opt('--force-http', '') || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean));
const API_PATTERNS = /^(api|ajax|cdn|static|assets|ws|wss|graphql|grpc|socket|media|img|images|fonts)\./i;

// failure tracking: host patterns that always fail Playwright → auto-route to Interceptor
const failureLog = [];

function classifyHost(host) {
  const h = host.toLowerCase();
  if (HTTP_FORCE.has(h)) return 'http';
  if (IC_FORCE.has(h)) return 'interceptor';
  if (API_PATTERNS.test(h)) return 'http';
  return 'playwright';
}

// ── scope string for env ──
let SCOPE_STR = '';
if (SCOPE_FILE && existsSync(path.resolve(SCOPE_FILE))) {
  const lines = readFileSync(path.resolve(SCOPE_FILE), 'utf8').split(/\r?\n/)
    .map(s => s.trim()).filter(s => s && !s.startsWith('#') && !s.startsWith('!'));
  SCOPE_STR = lines.join(',');
}

// ── load targets ──
function loadTargets() {
  const targetsFile = opt('--targets', '');
  const fromFile = opt('--from', '');
  if (targetsFile) {
    return readFileSync(path.resolve(targetsFile), 'utf8')
      .split(/\r?\n/).map(s => s.trim()).filter(s => s && !s.startsWith('#'));
  }
  if (fromFile) {
    const q = JSON.parse(readFileSync(path.resolve(fromFile), 'utf8'));
    if (q.hosts) return q.hosts.filter(h => h.status !== 'done').map(h => `${h.scheme || 'https'}://${h.host}/`);
    if (Array.isArray(q)) return q;
  }
  console.error('usage: node crawl/crawl-pool.mjs --targets hosts.txt | --from queue.json  [--roles ...] [--pw-slots 6] [--http-slots 6]');
  process.exit(1);
}

const targets = loadTargets();
if (!targets.length) { console.error('no targets found'); process.exit(1); }

// ── build job queues ──
const pwJobs = [];
const httpJobs = [];
const icJobs = [];    // starts empty; Playwright failures land here
const allJobs = [];

for (const url of targets) {
  let host;
  try { host = new URL(url).hostname; } catch { console.error(`bad url: ${url}`); continue; }
  const tier = classifyHost(host);
  for (const role of ROLES) {
    const job = { url, host, role, tier, status: 'pending', attempt: 0 };
    allJobs.push(job);
    if (tier === 'http') httpJobs.push(job);
    else if (tier === 'interceptor') icJobs.push(job);
    else pwJobs.push(job);
  }
}

console.log(`\n${'═'.repeat(72)}`);
console.log(`CRAWL POOL  ·  ${targets.length} hosts × ${ROLES.length} roles = ${allJobs.length} jobs`);
console.log(`  Playwright slots: ${PW_SLOTS} (${pwJobs.length} jobs, fully parallel with isolated contexts)`);
console.log(`  HTTP slots: ${HTTP_SLOTS} (${httpJobs.length} jobs, fully parallel)`);
console.log(`  Interceptor slots: ${IC_SLOTS} (${icJobs.length} pre-routed${NO_FALLBACK ? ', no auto-fallback' : ' + PW failures routed immediately'})`);
console.log(`  roles: ${ROLES.join(',')}`);
console.log(`${'═'.repeat(72)}\n`);

if (DRY_RUN) {
  console.log('DRY RUN — job plan:\n');
  if (pwJobs.length) { console.log('Playwright tier (fully parallel, isolated contexts):');
    for (const j of pwJobs) console.log(`  ${j.host} as ${j.role}  →  ${j.url}`); }
  if (httpJobs.length) { console.log('\nHTTP tier (fully parallel):');
    for (const j of httpJobs) console.log(`  ${j.host} as ${j.role}  →  ${j.url}`); }
  if (icJobs.length) { console.log('\nInterceptor tier (sequential per host):');
    for (const j of icJobs) console.log(`  ${j.host} as ${j.role}  →  ${j.url}`); }
  if (!NO_FALLBACK) console.log('\nPlaywright failures will auto-retry via Interceptor.');
  process.exit(0);
}

// ── siteKey helper (port-aware dir naming) ──
function siteKey(url) {
  try {
    const u = new URL(url);
    const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) ||
                (u.protocol === 'http:' && (!u.port || u.port === '80'));
    return u.hostname + (def ? '' : '_' + u.port);
  } catch { return new URL(url).hostname; }
}

// ── run a single crawl job ──
function runJob(job, slotLabel) {
  return new Promise((resolve) => {
    const started = Date.now();
    const tierIcon = job.tier === 'playwright' ? 'PW' : job.tier === 'http' ? 'HTTP' : 'IC';
    const label = `[${slotLabel}|${tierIcon}] ${job.host}/${job.role}`;
    console.log(`${label}  START`);
    job.status = 'running';
    job.attempt++;

    const env = {
      ...process.env,
      ROLE: job.role,
      OUTROOT: path.resolve(OUTROOT),
      CREDS: path.resolve(CREDS),
      MAX_PAGES,
      MAX_DEPTH,
      INSECURE_TLS: process.env.INSECURE_TLS || '1',
    };
    if (SCOPE_STR) env.SCOPE = SCOPE_STR;
    // Hand the child the scope FILE, not just the flattened comma list. SCOPE_STR loses the '='
    // (exact-host) and '*.' prefixes and carries no deny list, so a collector given only SCOPE
    // cannot reconstruct what the scope file actually authorized.
    if (SCOPE_FILE && existsSync(path.resolve(SCOPE_FILE))) env.SCOPE_FILE = path.resolve(SCOPE_FILE);
    if (HOST_DENY) env.HOST_DENY = HOST_DENY;

    // These used to be assigned unconditionally, AFTER the {...process.env} spread above — so an
    // operator-set MAX_CLICKS=0 was honoured by the single-crawler scripts and silently discarded
    // by the pool. See lib/crawl-limits.mjs for what that cost on a live engagement. An
    // authenticated role now gets 0 clicks unless CLICK_AUTHED=1, because a click on a real
    // account is a state change, not navigation.
    const limits = crawlLimits({ role: job.role });
    if (limits.authed && limits.maxClicks > 0) console.log(`${label}  clicks ON for authed role: ${limits.reason}`);
    env.MAX_CLICKS = String(limits.maxClicks);
    env.SCROLLS = String(limits.scrolls);

    let script;
    if (job.tier === 'playwright') {
      script = PW_CRAWL;
      env.HEADLESS = '1';
    } else if (job.tier === 'http') {
      script = HTTP_CRAWL;
    } else {
      script = SURFACE_MAPPER;
      env.GROUP = `pool-${slotLabel}`;
    }

    const child = spawn(process.execPath, [script, job.url], {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      cwd: process.cwd(),
    });

    let output = '';
    child.stdout.on('data', (d) => { output += d.toString(); });
    child.stderr.on('data', (d) => { output += d.toString(); });

    child.on('close', (code) => {
      const elapsed = ((Date.now() - started) / 1000).toFixed(0);
      job.elapsed = Number(elapsed);
      job.exitCode = code;

      // ── failure detection ──
      const sk = siteKey(job.url);
      const roleDir = path.join(path.resolve(OUTROOT), sk, 'roles', job.role);
      let failed = code !== 0;

      if (!failed) {
        // check for bot-detection / empty crawl
        try {
          const sm = JSON.parse(readFileSync(path.join(roleDir, 'surface-map.json'), 'utf8'));
          const surfaceCount = (sm.surfaces || []).length;
          const pageCount = (sm.pages || []).length;
          if (surfaceCount === 0 && pageCount <= 1) {
            failed = true;
            job.failReason = `zero surfaces (${pageCount} pages) — likely bot-blocked`;
          }
        } catch {
          failed = true;
          job.failReason = 'no surface-map.json produced';
        }
      }

      if (!failed && job.tier === 'playwright') {
        // check for Cloudflare challenge in traffic
        try {
          const tr = JSON.parse(readFileSync(path.join(roleDir, 'traffic.json'), 'utf8'));
          const challenges = tr.filter(t =>
            t.status === 403 && /cloudflare|challenge|captcha|cf-mitigated/i.test(t.bodySnippet || '')
          );
          if (challenges.length > tr.length * 0.3 && tr.length > 3) {
            failed = true;
            job.failReason = `${challenges.length}/${tr.length} responses are Cloudflare challenges`;
          }
        } catch {}
      }

      // ── auth check after the crawl (documented in the header as a fallback trigger) ──
      // Headless Playwright often gets a session rejected where a real browser does not.
      // Without this, a crawl that silently fell back to LOGGED-OUT still reports DONE and
      // its surface-map is filed under an authenticated role name — so every later
      // "role X could reach this" statement is wrong, and genuine authz gaps are missed.
      // Only a CONFIRMED logged-out verdict counts; "cannot verify" must never fail a crawl.
      if (!failed && job.role && !['anon', 'default'].includes(String(job.role).toLowerCase())) {
        try {
          execFileSync(process.execPath, [AUTHED_CHECK, path.join(path.resolve(OUTROOT), sk), job.role], {
            stdio: ['ignore', 'ignore', 'ignore'],
            env: { ...process.env, OUTROOT: path.resolve(OUTROOT) },
            timeout: 60000,
          });
        } catch { /* exit 1 = confirmed logged-out; verdict is read from _auth.json below */ }
        try {
          const a = JSON.parse(readFileSync(path.join(roleDir, '_auth.json'), 'utf8'));
          if (a && a.authVerified === false) {
            failed = true;
            job.failReason = `session rejected after crawl (role '${job.role}' crawled LOGGED-OUT: ${a.reason || 'no reason given'})`;
          }
        } catch { /* no _auth.json (e.g. no AUTH_CHECK_URL) → unverifiable, not a failure */ }
      }

      if (failed && job.tier === 'playwright' && !NO_FALLBACK && job.attempt <= 1) {
        // ── route to Interceptor immediately ──
        job.status = 'fallback';
        const reason = job.failReason || `exit code ${code}`;
        console.log(`${label}  FAILED (${elapsed}s) — ${reason} → Interceptor queue (picked up immediately)`);
        failureLog.push({ host: job.host, role: job.role, reason, tier: 'playwright' });

        const fallbackJob = { ...job, tier: 'interceptor', status: 'pending', attempt: job.attempt };
        icJobs.push(fallbackJob);
        allJobs.push(fallbackJob);
        wakeIcSlots();
        resolve(job);
        return;
      }

      job.status = failed ? 'failed' : 'done';
      if (!failed) {
        console.log(`${label}  DONE (${elapsed}s)`);
        // run analyze in the background
        if (!SKIP_ANALYZE && existsSync(path.join(roleDir, 'surface-map.json'))) {
          const aC = spawn(process.execPath, [ANALYZE, roleDir], {
            env: { ...process.env, OUTROOT: path.resolve(OUTROOT) },
            stdio: 'ignore',
          });
          aC.on('close', (c) => {
            if (c === 0) console.log(`${label}  analyzed`);
            else console.log(`${label}  analyze failed (${c})`);
          });
        }
      } else {
        console.log(`${label}  FAILED (${elapsed}s) — ${job.failReason || `exit ${code}`}`);
        const lines = output.trim().split('\n');
        lines.slice(-3).forEach(l => console.log(`  ${l.slice(0, 120)}`));
      }
      resolve(job);
    });

    // 15 min timeout
    setTimeout(() => {
      if (job.status === 'running') {
        console.log(`${label}  TIMEOUT (15min)`);
        job.status = 'timeout';
        job.failReason = 'timeout';
        try { child.kill('SIGTERM'); } catch {}
        setTimeout(() => { try { child.kill('SIGKILL'); } catch {} }, 5000);
        if (job.tier === 'playwright' && !NO_FALLBACK && job.attempt <= 1) {
          const fallbackJob = { ...job, tier: 'interceptor', status: 'pending', attempt: job.attempt };
          icJobs.push(fallbackJob);
          allJobs.push(fallbackJob);
          failureLog.push({ host: job.host, role: job.role, reason: 'timeout', tier: 'playwright' });
          wakeIcSlots();
        }
        resolve(job);
      }
    }, 15 * 60 * 1000);
  });
}

// ── slot runners ──

// signal: resolves when PW+HTTP are done (IC uses this to know when no more fallbacks will arrive)
let primaryDoneResolve;
const primaryDone = new Promise(r => { primaryDoneResolve = r; });
let primaryFinished = false;

// IC queue wake signal: resolves each time a new job arrives so IC slots stop sleeping
let icWakeResolve;
let icWake = new Promise(r => { icWakeResolve = r; });
function wakeIcSlots() {
  icWakeResolve();
  icWake = new Promise(r => { icWakeResolve = r; });
}

// Playwright: fully parallel, each job is independent (isolated contexts)
let pwIdx = 0;
async function runPwSlot(slotId) {
  while (true) {
    const idx = pwIdx++;
    if (idx >= pwJobs.length) break;
    await runJob(pwJobs[idx], `pw${slotId}`);
  }
}

// HTTP: fully parallel
let httpIdx = 0;
async function runHttpSlot(slotId) {
  while (true) {
    const idx = httpIdx++;
    if (idx >= httpJobs.length) break;
    await runJob(httpJobs[idx], `http${slotId}`);
  }
}

// Interceptor: runs IN PARALLEL with PW+HTTP, picks up jobs as they arrive.
// Sequential per host (shared cookie jar), but multiple hosts in parallel slots.
async function runIcSlot(slotId) {
  while (true) {
    // find next pending IC job (skip hosts another IC slot is already working on)
    const job = icJobs.find(j => j.status === 'pending' && !icHostLock.has(j.host));
    if (job) {
      icHostLock.add(job.host);
      await runJob(job, `ic${slotId}`);
      icHostLock.delete(job.host);
      continue;
    }
    // no pending jobs right now — if primaries are done, we're finished
    if (primaryFinished && !icJobs.some(j => j.status === 'pending')) break;
    // otherwise wait for a new job to arrive or a short poll
    await Promise.race([icWake, new Promise(r => setTimeout(r, 2000))]);
  }
}
const icHostLock = new Set();

// ── main ──
async function main() {
  const startTime = Date.now();

  // ALL tiers run in parallel — IC picks up failures immediately
  const pwPromises = [];
  for (let i = 0; i < PW_SLOTS; i++) pwPromises.push(runPwSlot(i));

  const httpPromises = [];
  for (let i = 0; i < HTTP_SLOTS; i++) httpPromises.push(runHttpSlot(i));

  const icPromises = [];
  if (!NO_FALLBACK || icJobs.length) {
    for (let i = 0; i < IC_SLOTS; i++) icPromises.push(runIcSlot(i));
  }

  // when PW+HTTP finish, signal IC that no more fallbacks will arrive
  Promise.all([...pwPromises, ...httpPromises]).then(() => {
    primaryFinished = true;
    primaryDoneResolve();
    wakeIcSlots();
  });

  await Promise.all([...pwPromises, ...httpPromises, ...icPromises]);

  const elapsed = ((Date.now() - startTime) / 1000 / 60).toFixed(1);
  const done = allJobs.filter(j => j.status === 'done').length;
  const failed = allJobs.filter(j => j.status === 'failed').length;
  const timedOut = allJobs.filter(j => j.status === 'timeout').length;
  const fallbacks = allJobs.filter(j => j.status === 'fallback').length;

  console.log(`\n${'═'.repeat(72)}`);
  console.log(`CRAWL POOL COMPLETE  ·  ${elapsed} min`);
  console.log(`  done: ${done}   failed: ${failed}   timeout: ${timedOut}   fallback→IC: ${fallbacks}   total: ${allJobs.length}`);
  if (failureLog.length) {
    console.log(`\n  Playwright → Interceptor fallbacks:`);
    for (const f of failureLog) console.log(`    ${f.host}/${f.role}: ${f.reason}`);
  }
  console.log(`${'═'.repeat(72)}`);

  // write summary
  const summaryPath = path.join(path.resolve(OUTROOT), '_crawl-pool-summary.json');
  writeFileSync(summaryPath, JSON.stringify({
    completedAt: new Date().toISOString(),
    elapsedMin: Number(elapsed),
    targets: targets.length,
    roles: ROLES,
    pwSlots: PW_SLOTS,
    httpSlots: HTTP_SLOTS,
    icSlots: IC_SLOTS,
    failureLog,
    jobs: allJobs.map(j => ({
      host: j.host, role: j.role, tier: j.tier, status: j.status,
      elapsed: j.elapsed, exitCode: j.exitCode, attempt: j.attempt,
      failReason: j.failReason,
    })),
  }, null, 2));
  console.log(`  summary: ${summaryPath}`);

  if (failed + timedOut > 0) {
    console.log(`\nFailed/timed-out jobs (even after fallback):`);
    allJobs.filter(j => j.status === 'failed' || j.status === 'timeout')
      .forEach(j => console.log(`  ${j.host}/${j.role} [${j.tier}] → ${j.status} (${j.failReason || `exit ${j.exitCode}`})`));
  }
}

main().catch(e => { console.error('crawl-pool fatal:', e.message); process.exit(1); });
