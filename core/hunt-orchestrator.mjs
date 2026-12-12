#!/usr/bin/env node
/**
 * hunt-orchestrator.mjs — fully automated batch hunt launcher.
 *
 * Reads the master queue (_hunt-queue.json), launches N hunts in parallel
 * (each in its own Windows Terminal tab with full Claude Code TUI),
 * monitors their _hunt-status/*.json files for completion, and auto-advances
 * to the next batch when slots free up.
 *
 * Usage:
 *   node core/hunt-orchestrator.mjs [--parallel 3] [--start-from N] [--dry-run]
 *
 * The orchestrator keeps exactly `parallel` hunts running at all times until
 * the queue is drained. It polls status files every 60 seconds.
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { execSync, spawn } from 'node:child_process';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const flag = (name) => argv.includes(name);

const PARALLEL = Number(opt('--parallel', 3));
const START_FROM = Number(opt('--start-from', 0));
const DRY_RUN = flag('--dry-run');
const POLL_INTERVAL = Number(opt('--poll', 60)) * 1000;

const BB_ROOT = 'C:\\path\\to\\bounty';
const FW_DIR = 'C:\\path\\to\\bounty\\new system';
const QUEUE_FILE = path.join(BB_ROOT, '_hunt-queue.json');
const STATUS_DIR = path.join(BB_ROOT, '_hunt-status');

mkdirSync(STATUS_DIR, { recursive: true });

const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const now = () => new Date().toISOString();
const log = (msg) => console.log(`[${new Date().toLocaleTimeString()}] ${msg}`);

// Track what we've launched
const launched = new Set();
const running = new Map(); // dir -> { launchedAt, pid }

function loadQueue() {
  const q = rj(QUEUE_FILE);
  if (!q) { log('ERROR: No queue file at ' + QUEUE_FILE); process.exit(1); }
  return q;
}

function getStatus(dir) {
  const statusFile = path.join(STATUS_DIR, `${dir}.json`);
  return rj(statusFile);
}

function isProgramDone(dir) {
  const status = getStatus(dir);
  if (!status) return false;
  return status.status === 'complete' || status.status === 'blocked';
}

function isProgramRunning(dir) {
  const status = getStatus(dir);
  if (!status) return false;
  return status.status === 'running';
}

function hasEngagementDir(dir) {
  const engDir = path.join(BB_ROOT, dir);
  return existsSync(engDir) && existsSync(path.join(engDir, 'scope.md'));
}

function launchHunt(program) {
  const dir = program.dir;
  const engPath = path.join(BB_ROOT, dir);

  if (!existsSync(engPath)) {
    mkdirSync(engPath, { recursive: true });
  }

  if (!existsSync(path.join(engPath, 'scope.md'))) {
    log(`SKIP: ${dir} — no scope.md`);
    return false;
  }

  const title = `Hunt: ${program.program || dir}`;
  const outroot = path.join(BB_ROOT, dir, '_out');

  if (DRY_RUN) {
    log(`DRY RUN: would launch "${title}" (OUTROOT=${outroot})`);
    return true;
  }

  // Ensure isolated OUTROOT exists for parallel safety
  mkdirSync(outroot, { recursive: true });

  // Create a batch file for clean terminal launch
  // Uses interactive mode (no -p) so the TUI is visible
  const batFile = path.join(BB_ROOT, `_hunt-run-${dir}.bat`);
  const batContent = [
    '@echo off',
    `title ${title}`,
    `cd /d "${FW_DIR}"`,
    `set "OUTROOT=${outroot}"`,
    `echo ========================================`,
    `echo   Hunting: ${program.program || dir}`,
    `echo   Dir: ${engPath}`,
    `echo   OUTROOT: ${outroot}`,
    `echo   Started: %date% %time%`,
    `echo ========================================`,
    `echo.`,
    `claude --dangerously-skip-permissions --max-turns 200 "/hunt ${engPath} auto"`,
    `echo.`,
    `echo Hunt completed. Press any key to close.`,
    `pause >nul`
  ].join('\r\n');
  writeFileSync(batFile, batContent, 'ascii');

  // Launch in a new Windows Terminal tab
  try {
    const wtArgs = `new-tab --title "${title}" cmd /k "${batFile}"`;
    spawn('wt', wtArgs.split(' '), {
      detached: true,
      stdio: 'ignore',
      shell: true
    }).unref();

    running.set(dir, { launchedAt: now(), program: program.program });
    launched.add(dir);
    log(`LAUNCHED: ${program.program || dir} (${engPath})`);
    return true;
  } catch (e) {
    log(`ERROR launching ${dir}: ${e.message}`);
    return false;
  }
}

function getActiveCount() {
  let active = 0;
  for (const [dir] of running) {
    if (!isProgramDone(dir)) {
      active++;
    }
  }
  return active;
}

function cleanupCompleted() {
  for (const [dir, info] of running) {
    if (isProgramDone(dir)) {
      const status = getStatus(dir);
      const findings = status?.findings || 0;
      const statusText = status?.status || 'unknown';
      log(`COMPLETE: ${info.program || dir} — ${statusText}, ${findings} finding(s)`);
      running.delete(dir);
    }
  }
}

function printDashboard() {
  const q = loadQueue();
  const total = q.queue.length;
  let done = 0, blocked = 0, runningCount = 0, pending = 0;

  for (const p of q.queue) {
    const status = getStatus(p.dir);
    if (status?.status === 'complete') done++;
    else if (status?.status === 'blocked') blocked++;
    else if (status?.status === 'running' || running.has(p.dir)) runningCount++;
    else pending++;
  }

  log('');
  log('═══════════════════════════════════════════════════');
  log(`  HUNT ORCHESTRATOR — ${total} programs`);
  log(`  Done: ${done} | Blocked: ${blocked} | Running: ${runningCount} | Pending: ${pending}`);
  log('═══════════════════════════════════════════════════');

  if (running.size > 0) {
    log('  Active hunts:');
    for (const [dir, info] of running) {
      const status = getStatus(dir);
      const phase = status?.phase || 'starting';
      const detail = status?.detail?.slice(0, 60) || '';
      log(`    ▶ ${(info.program || dir).padEnd(25)} phase=${phase} ${detail}`);
    }
  }
  log('');
}

async function orchestrate() {
  log('Starting hunt orchestrator...');
  log(`Parallel slots: ${PARALLEL} | Poll interval: ${POLL_INTERVAL / 1000}s`);

  const q = loadQueue();
  const programs = q.queue.slice(START_FROM);

  log(`Queue has ${programs.length} programs (starting from index ${START_FROM})`);

  // Build the pending list — skip already done/blocked
  const pending = [];
  for (const p of programs) {
    if (isProgramDone(p.dir)) {
      log(`  SKIP (already done): ${p.program}`);
      continue;
    }
    if (!hasEngagementDir(p.dir)) {
      log(`  SKIP (no scope.md): ${p.dir}`);
      continue;
    }
    pending.push(p);
  }

  log(`${pending.length} programs to hunt`);

  if (pending.length === 0) {
    log('Nothing to do — all programs are complete or have no scope.');
    return;
  }

  let pendingIdx = 0;

  // Initial launch — fill all slots
  while (pendingIdx < pending.length && running.size < PARALLEL) {
    const p = pending[pendingIdx++];
    if (!isProgramDone(p.dir) && !running.has(p.dir)) {
      launchHunt(p);
      // Small delay between launches to avoid terminal overlap
      await new Promise(r => setTimeout(r, 3000));
    }
  }

  printDashboard();

  if (DRY_RUN) {
    log('DRY RUN complete.');
    return;
  }

  // Main monitoring loop
  while (true) {
    await new Promise(r => setTimeout(r, POLL_INTERVAL));

    // Check for completed hunts
    cleanupCompleted();

    // Fill empty slots
    while (pendingIdx < pending.length && running.size < PARALLEL) {
      const p = pending[pendingIdx++];
      if (!isProgramDone(p.dir) && !running.has(p.dir) && !launched.has(p.dir)) {
        launchHunt(p);
        await new Promise(r => setTimeout(r, 3000));
      }
    }

    printDashboard();

    // Check if everything is done
    if (running.size === 0 && pendingIdx >= pending.length) {
      log('');
      log('════════════════════════════════════════');
      log('  ALL HUNTS COMPLETE');
      log('════════════════════════════════════════');

      // Final summary
      const finalQ = loadQueue();
      let totalFindings = 0;
      const results = [];
      for (const p of finalQ.queue) {
        const s = getStatus(p.dir);
        if (s) {
          totalFindings += (s.findings || 0);
          if (s.findings > 0) {
            results.push(`  ${p.program}: ${s.findings} finding(s)`);
          }
        }
      }
      log(`Total findings: ${totalFindings}`);
      if (results.length) {
        log('Programs with findings:');
        results.forEach(r => log(r));
      }
      break;
    }
  }
}

orchestrate().catch(e => { log(`FATAL: ${e.message}`); process.exit(1); });
