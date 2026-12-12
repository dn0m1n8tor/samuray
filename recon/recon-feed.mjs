#!/usr/bin/env node
/**
 * recon-feed.mjs — continuous recon-to-hunt bridge.
 *
 * Launches the unified deep-discovery pipeline on EC2 and continuously pulls
 * partial results into the hunt queue as they become available — so testing starts
 * on the FIRST batch of live hosts while enumeration keeps finding more.
 *
 * Key design: hunt-queue.mjs build is non-destructive — hosts already marked `done`
 * (tested by pipeline.mjs) stay done; only new hosts get added as `pending`.
 * This means the feed can re-merge as often as it wants without re-testing anything.
 *
 * Timeline on a typical run:
 *   t+0m   recon launched on EC2
 *   t+5m   subfinder + crt.sh done → first subdomains in final/
 *   t+10m  httpx done → live-verified.txt ready → FEED PULLS → queue starts filling
 *   t+10m  ← you can start "node core/hunt-queue.mjs next" NOW
 *   t+20m  permutation + expansion done → more hosts added to queue
 *   t+40m  enrichment done → final hosts added → .DONE
 *   t+40m  feed does final pull, stops EC2
 *
 * Usage:
 *   node recon/recon-feed.mjs <engagement-dir> <run> [--scope f] [--interval 300] [--all]
 *                       [--org "Legal Org"] [--no-stop] [--once]
 *                       [--target domain.com] [--enrich-local]
 *
 * Env: OUTROOT, RECON_MAX_RUNTIME (seconds, default 4h)
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { bucketPath, liveFile as resolveLive } from '../lib/recon-buckets.mjs';

// ── auto-load API keys from creds.env ──
(function loadCredsEnv() {
  const HERE_ = path.dirname(fileURLToPath(import.meta.url));
  for (const f of [process.env.CREDS, path.resolve('creds.env'), path.join(HERE_, 'creds.env')].filter(Boolean)) {
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, 'utf8').split(/\r?\n/)) {
      const t = line.trim(); if (!t || t.startsWith('#')) continue;
      const eq = t.indexOf('='); if (eq < 1) continue;
      const k = t.slice(0, eq).trim(), v = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      if (!process.env[k]) process.env[k] = v;
    }
    break;
  }
})();

const argv = process.argv.slice(2);
const pos = argv.filter((a, i) => !a.startsWith('--') && !(i > 0 && argv[i - 1].startsWith('--') && !['--all', '--no-stop', '--once', '--enrich-local'].includes(argv[i - 1])));
const opt = (name, def) => { const i = argv.indexOf(name); if (i < 0) return def; const v = argv[i + 1]; return (v != null && !v.startsWith('--')) ? v : def; };
const flag = (name) => argv.includes(name);

const ENG = pos[0]; const RUN = pos[1];
if (!ENG || !RUN) { console.error('usage: node recon/recon-feed.mjs <engagement-dir> <run> [options]'); process.exit(1); }
const ENGDIR = path.resolve(ENG);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const BRIDGE = [path.join(ENGDIR, '.claude', 'scripts', 'ec2-recon.mjs'), path.join(HERE, 'ec2-recon.mjs')].find(existsSync);
if (!BRIDGE) { console.error('no EC2 bridge found'); process.exit(1); }
const HUNTQ = path.join(HERE, '..', 'core', 'hunt-queue.mjs');
const PROBE = path.join(HERE, 'probe-live.mjs');
const ENRICH = path.join(HERE, 'deep-enrich.mjs');

const SCOPE = opt('--scope'); const INTERVAL = Number(opt('--interval', 300)) * 1000;
const ALL = flag('--all'); const ORG = opt('--org'); const NOSTOP = flag('--no-stop'); const ONCE = flag('--once');
const TARGET = opt('--target', ''); const ENRICHLOCAL = flag('--enrich-local');
const DEEPFINAL = path.join(ENGDIR, 'recon', 'enum-results', RUN, 'deep-final');
const MAX_RUNTIME_MS = Number(process.env.RECON_MAX_RUNTIME || 4 * 3600) * 1000;
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// track what we've already fed into the queue
let prevLiveCount = 0;
let prevSubCount = 0;

const bridge = (args, opts = {}) => {
  try {
    return execFileSync(process.execPath, [BRIDGE, ...args], {
      cwd: ENGDIR, encoding: 'utf8',
      stdio: opts.capture ? ['ignore', 'pipe', 'pipe'] : 'inherit',
      timeout: 20 * 60 * 1000,
    });
  } catch (e) {
    const out = (e.stdout || '') + (e.stderr || '');
    if (/ETIMEDOUT|ECONNREFUSED|ssh.*timeout/i.test(out) || /ETIMEDOUT|ECONNREFUSED/i.test(e.message || '')) {
      console.error(`[feed] FATAL: SSH connection failed — is the EC2 instance running?`);
      process.exit(3);
    }
    return out;
  }
};

const banner = (t) => console.log(`\n${'═'.repeat(72)}\n${t}\n${'═'.repeat(72)}`);
const ts = () => new Date().toLocaleTimeString();

function readStage() {
  try { return readFileSync(path.join(DEEPFINAL, '.stage'), 'utf8').trim(); } catch { return 'unknown'; }
}

function countLines(file) {
  try { return readFileSync(file, 'utf8').split(/\r?\n/).filter(l => l.trim()).length; } catch { return 0; }
}

function pullAndMerge(label) {
  banner(`[feed] ${label}  (${ts()})`);

  // pull whatever the box has in final/
  bridge(['pull', ENGDIR, RUN]);
  if (!existsSync(DEEPFINAL)) { console.log('[feed] nothing yet — recon still warming up.'); return 0; }

  const stage = readStage();
  const subCount = countLines(bucketPath(DEEPFINAL, 'subs') || '');
  const liveFile = resolveLive(DEEPFINAL, null) || '';   // name differs per box-script generation

  console.log(`[feed] EC2 stage: ${stage}  |  subdomains: ${subCount}  |  live: ${countLines(liveFile)}`);

  // LIVENESS GATE — probe candidates locally (catches any httpx missed or newly discovered)
  const probeArgs = ['--from', DEEPFINAL]; if (ALL) probeArgs.push('--all');
  try { execFileSync(process.execPath, [PROBE, ...probeArgs], { stdio: 'inherit' }); } catch {}

  // optional local enrichment
  if (ENRICHLOCAL && existsSync(ENRICH) && existsSync(liveFile)) {
    const enrichArgs = ['--from', DEEPFINAL];
    if (TARGET) enrichArgs.push('--target', TARGET);
    if (ORG) enrichArgs.push('--org', ORG);
    try { execFileSync(process.execPath, [ENRICH, ...enrichArgs], { stdio: 'inherit', timeout: 30 * 60 * 1000 }); } catch {}
    try { execFileSync(process.execPath, [PROBE, ...probeArgs], { stdio: 'inherit' }); } catch {}
  }

  // merge into hunt queue (non-destructive: done hosts stay done)
  const buildArgs = ['build', '--from', DEEPFINAL];
  if (SCOPE) buildArgs.push('--scope', SCOPE);
  if (ALL) buildArgs.push('--all');
  if (existsSync(liveFile)) buildArgs.push('--live-only', liveFile);
  try { execFileSync(process.execPath, [HUNTQ, ...buildArgs], { cwd: process.cwd(), stdio: 'inherit' }); } catch {}

  // report delta
  const nowLive = countLines(liveFile);
  const newHosts = nowLive - prevLiveCount;
  const newSubs = subCount - prevSubCount;
  if (newHosts > 0 || newSubs > 0) {
    console.log(`[feed] +${newSubs} subdomains, +${newHosts} live hosts added to queue this pull`);
  } else {
    console.log('[feed] no new hosts this pull');
  }
  prevLiveCount = nowLive;
  prevSubCount = subCount;
  return newHosts;
}

function reconDone() {
  const out = bridge(['status', RUN], { capture: true }) || '';
  return /RECON-COMPLETE/i.test(out);
}

async function main() {
  if (ONCE) {
    pullAndMerge('one-shot pull');
    console.log('\n[feed] --once done. Drive: node core/hunt-queue.mjs next');
    return;
  }

  banner(`RECON-FEED  ·  ${path.basename(ENGDIR)}  ·  run ${RUN}  ·  pull every ${INTERVAL / 1000}s`);
  const feedStart = Date.now();

  // start EC2 + launch recon
  bridge(['start']);
  const runArgs = ['run', ENGDIR, RUN];
  if (ORG) runArgs.push('--org', ORG);
  bridge(runArgs);

  console.log('');
  console.log('[feed] Recon launched on EC2. The first live hosts should appear in ~5-10 minutes.');
  console.log('[feed] Once hosts start flowing, open another terminal and run:');
  console.log('');
  console.log('       node core/hunt-queue.mjs next');
  console.log('');
  console.log('[feed] The queue will grow as more subdomains are discovered.');
  console.log('[feed] Hosts you finish testing stay "done" — they won\'t be re-tested.');

  // first pull comes sooner (2 min) to catch the fast passive enum results
  await sleep(Math.min(INTERVAL, 120000));

  let tick = 0;
  while (true) {
    if (Date.now() - feedStart > MAX_RUNTIME_MS) {
      banner(`WARNING: MAX RUNTIME (${MAX_RUNTIME_MS / 3600000}h) exceeded — stopping EC2`);
      bridge(['stop']);
      process.exit(4);
    }

    tick++;
    const stage = readStage();
    pullAndMerge(`pull #${tick} (EC2: ${stage})`);

    if (reconDone()) {
      console.log('[feed] EC2 recon finished (.DONE marker found)');
      break;
    }

    // adaptive interval: pull more frequently when hosts are actively landing
    const elapsed = (Date.now() - feedStart) / 1000;
    let nextWait = INTERVAL;
    if (elapsed < 600) nextWait = Math.min(INTERVAL, 120000); // first 10 min: pull every 2 min
    else if (stage === 'enrichment') nextWait = Math.min(INTERVAL, 300000); // enrichment: every 5 min

    console.log(`[feed] next pull in ${nextWait / 1000}s  |  elapsed: ${(elapsed / 60).toFixed(0)}m`);
    await sleep(nextWait);
  }

  // final pull — guaranteed complete set
  pullAndMerge('FINAL (complete set)');
  bridge(['mark-done', RUN]);

  const liveResolved = resolveLive(DEEPFINAL, console.log);
  const liveN = liveResolved ? countLines(liveResolved) : 0;
  if (liveN === 0) {
    banner('WARNING: 0 LIVE HOSTS — likely a seed/path problem');
    console.log('  Leaving EC2 running so you can inspect it.');
    process.exit(2);
  }

  if (!NOSTOP) { banner('[feed] stopping EC2 (recon done, full set enqueued)'); bridge(['stop']); }
  else console.log('[feed] --no-stop: EC2 left running.');

  banner(`RECON-FEED COMPLETE — ${liveN} live hosts in the queue`);
  console.log('  Hosts already tested by pipeline stayed "done" — no re-testing.');
  console.log('  Continue:  node core/hunt-queue.mjs status');
  console.log('             node core/hunt-queue.mjs next');
}
main().catch(e => { console.error('[feed] fatal:', e.message); process.exit(1); });
