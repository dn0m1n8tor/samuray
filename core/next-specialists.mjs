#!/usr/bin/env node
/**
 * next-specialists.mjs — "what should I spawn next?" utility for parallel specialist execution.
 *
 * Reads _plan.json (from run-specialists.mjs) and checks which specialists already have
 * findings. Outputs the next batch to launch in parallel, respecting the PARALLEL limit.
 *
 * The orchestrating agent calls this between spawns to know:
 *   - which specialists are DONE (findings exist + checklist complete)
 *   - which are still RUNNING (launched recently, or their checklist/findings changed recently)
 *   - which are STALE (launched / started ticking, then silent for > SPECIALIST_TIMEOUT) → re-launched
 *   - which are STUCK (stale again after MAX_RELAUNCH re-launches) → reported, not re-launched
 *   - which to LAUNCH NEXT (fills available concurrency slots)
 *
 * Item 35: before this, a crashed agent that had ticked one box counted as "running" forever and
 * the wave stalled. Launches are now recorded in briefings/_launched.json ({spec: {startedAt,
 * relaunches}}) so liveness is time-based: a specialist is alive only if it was launched within the
 * timeout OR its checklist / findings file changed within the timeout.
 *
 * Usage:  node core/next-specialists.mjs out/<host> [--dry]
 * Env:    PARALLEL(3) — max concurrent specialists · SPECIALIST_TIMEOUT(45) minutes · MAX_RELAUNCH(2)
 * Output: JSON to stdout with { done, running, stale, stuck, launch, pending, complete }
 *         + human-readable summary to stderr
 */
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { parseChecklist } from '../lib/checklist.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node core/next-specialists.mjs <out/<host>> [--dry]'); process.exit(1); }
const DRY = process.argv.includes('--dry');
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'briefings'))) DIR = path.resolve(OUTROOT, arg);
const PARALLEL = Number(process.env.PARALLEL || process.env.WAVE_SIZE || 3);
const TIMEOUT_MS = Number(process.env.SPECIALIST_TIMEOUT || 45) * 60 * 1000;
const MAX_RELAUNCH = Number(process.env.MAX_RELAUNCH || 2);

const planPath = path.join(DIR, 'briefings', '_plan.json');
if (!existsSync(planPath)) { console.error('[next] no _plan.json — run run-specialists.mjs first'); process.exit(1); }
const plan = JSON.parse(readFileSync(planPath, 'utf8'));

const FINDDIR = path.join(DIR, 'findings');
const BRIEFDIR = path.join(DIR, 'briefings');
const LAUNCHED = path.join(BRIEFDIR, '_launched.json');
const launched = (() => { try { return JSON.parse(readFileSync(LAUNCHED, 'utf8')); } catch { return {}; } })();
const finds = (() => { try { return readdirSync(FINDDIR).filter(f => f.endsWith('.json')).map(f => f.replace(/\.json$/, '')); } catch { return []; } })();
const mtime = (p) => { try { return statSync(p).mtimeMs; } catch { return 0; } };
const now = Date.now();

function isDone(specialist) {
  if (!finds.includes(specialist)) return false;
  const ckPath = path.join(BRIEFDIR, specialist + '.checklist.md');
  if (!existsSync(ckPath)) return true;
  try { return parseChecklist(readFileSync(ckPath, 'utf8')).complete; } catch { return true; }
}
function activity(specialist) {
  // last time this specialist visibly did something: ticked its checklist or wrote findings
  const ckPath = path.join(BRIEFDIR, specialist + '.checklist.md');
  let ck = 0, ticks = 0;
  if (existsSync(ckPath)) { try { const c = parseChecklist(readFileSync(ckPath, 'utf8')); ticks = c.done + c.blocked; if (ticks > 0) ck = mtime(ckPath); } catch {} }
  const fp = path.join(FINDDIR, specialist + '.json');
  const fm = existsSync(fp) ? mtime(fp) : 0;
  return { last: Math.max(ck, fm), ticks, hasFind: fm > 0 };
}

const all = (plan.specialists || []).map(s => s.specialist);
const doneAlready = plan.done || [];
const done = all.filter(s => isDone(s) || doneAlready.includes(s));
const notDone = all.filter(s => !done.includes(s));

const running = [], stale = [], stuck = [], pending = [];
for (const s of notDone) {
  const L = launched[s] || null;
  const act = activity(s);
  const startedAt = L && L.startedAt ? Date.parse(L.startedAt) : 0;
  const aliveByLaunch = startedAt && (now - startedAt) < TIMEOUT_MS;
  const aliveByActivity = act.last && (now - act.last) < TIMEOUT_MS;
  const everStarted = startedAt > 0 || act.ticks > 0 || act.hasFind;
  if (aliveByLaunch || aliveByActivity) running.push(s);
  else if (everStarted) { if ((L?.relaunches || 0) >= MAX_RELAUNCH) stuck.push(s); else stale.push(s); }
  else pending.push(s);
}

const slots = Math.max(0, PARALLEL - running.length);
const launchStale = stale.slice(0, slots);
const launchNew = pending.slice(0, Math.max(0, slots - launchStale.length));
const launch = [...launchStale, ...launchNew];
const waiting = [...stale.slice(launchStale.length), ...pending.slice(launchNew.length)];
const complete = notDone.length === 0;

// record the launches so a crashed agent becomes STALE after the timeout instead of "running" forever
if (!DRY && launch.length) {
  const iso = new Date().toISOString();
  for (const s of launch) { const prev = launched[s] || { relaunches: 0 }; launched[s] = { startedAt: iso, relaunches: stale.includes(s) ? (prev.relaunches || 0) + 1 : (prev.relaunches || 0), firstStartedAt: prev.firstStartedAt || iso }; }
  try { writeFileSync(LAUNCHED, JSON.stringify(launched, null, 2)); } catch {}
}

const result = { done, running, stale: launchStale, stuck, launch, pending: waiting, complete, parallel: PARALLEL, timeoutMin: TIMEOUT_MS / 60000 };
console.log(JSON.stringify(result, null, 2));

console.error(`\n[next-specialists] ${path.basename(DIR)}  (PARALLEL=${PARALLEL}, SPECIALIST_TIMEOUT=${TIMEOUT_MS / 60000}m)`);
if (done.length) console.error(`  ✓ done (${done.length}): ${done.join(', ')}`);
if (running.length) console.error(`  ◐ running (${running.length}): ${running.join(', ')}`);
if (launchStale.length) console.error(`  ↻ STALE → re-launch (${launchStale.length}): ${launchStale.join(', ')}  (silent > ${TIMEOUT_MS / 60000}m)`);
if (stuck.length) console.error(`  ✗ STUCK (${stuck.length}, re-launched ${MAX_RELAUNCH}× already — finish by hand or FORCE=1): ${stuck.join(', ')}`);
if (launchNew.length) console.error(`  → LAUNCH NOW (${launchNew.length}): ${launchNew.join(', ')}`);
if (waiting.length) console.error(`  ○ queued (${waiting.length}): ${waiting.join(', ')}`);
if (complete) console.error(`  ✓ ALL SPECIALISTS COMPLETE — run: node core/hunt.mjs to continue pipeline`);
else console.error(`\n  ${done.length}/${all.length} done · ${running.length} running · ${launch.length} to launch · ${waiting.length} queued${stuck.length ? ` · ${stuck.length} stuck` : ''}`);
