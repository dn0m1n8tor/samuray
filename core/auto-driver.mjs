#!/usr/bin/env node
/**
 * auto-driver.mjs — UNATTENDED orchestration (audit item 34). Before this, --auto mode still needed a
 * human (or an interactive Claude session) to re-run the pipeline and spawn each agent wave. This
 * script IS that driver: it loops `pipeline.mjs … --auto`, reads out/_auto/next.json, launches the
 * requested agents as headless `claude -p` processes (up to PARALLEL at a time, each told to load its
 * skill and work its briefing), records their duration + token usage in the telemetry log, and
 * repeats until the queue is complete — overnight, multi-host, no prompts.
 *
 * Usage:  node core/auto-driver.mjs <the same arguments you would give pipeline.mjs>
 *         node core/auto-driver.mjs --scope scope.md
 *         node core/auto-driver.mjs <engagement-dir> <run> --scope scope.md
 * Env:    PARALLEL(3) · AGENT_TIMEOUT(60 min) · MAX_ITER(400) · MAX_WALL_H(0=∞) · IDLE_WAIT(600 s, recon still enumerating)
 *         CLAUDE_BIN(claude) · CLAUDE_ARGS("--dangerously-skip-permissions") · CLAUDE_MODEL · DRIVER_DRY=1 (print, don't spawn)
 *
 * Every agent run appends {event:'agent', target, skill, phase, ms, tokens, cost} to <OUTROOT>/_run/log.jsonl,
 * so `node lib/telemetry.mjs` finally shows real per-host agent cost.
 */
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, mkdirSync, appendFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { logEvent } from '../lib/telemetry.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
if (!argv.length || argv.includes('--help')) { console.error('usage: node core/auto-driver.mjs <pipeline.mjs args…>   e.g.  node core/auto-driver.mjs --scope scope.md'); process.exit(1); }
const PARALLEL = Number(process.env.PARALLEL || 3);
const AGENT_TIMEOUT = Number(process.env.AGENT_TIMEOUT || 60) * 60 * 1000;
const MAX_ITER = Number(process.env.MAX_ITER || 400);
const MAX_WALL = Number(process.env.MAX_WALL_H || 0) * 3600 * 1000;
const IDLE_WAIT = Number(process.env.IDLE_WAIT || 600) * 1000;
const CLAUDE_BIN = process.env.CLAUDE_BIN || 'claude';
const CLAUDE_ARGS = (process.env.CLAUDE_ARGS || '--dangerously-skip-permissions').split(/\s+/).filter(Boolean);
const DRY = process.env.DRIVER_DRY === '1';
const OUTROOT = path.resolve(process.env.OUTROOT || 'out'); process.env.OUTROOT = OUTROOT;
process.env.HUNT_AUTO = '1'; process.env.AUTHORIZED = process.env.AUTHORIZED || '1'; process.env.INSECURE_TLS = process.env.INSECURE_TLS || '1';
const AUTODIR = path.join(OUTROOT, '_auto'); mkdirSync(AUTODIR, { recursive: true });
const NEXT = path.join(AUTODIR, 'next.json');
const DRIVER_LOG = path.join(AUTODIR, 'driver.log');
const log = (m) => { const line = `[${new Date().toISOString()}] ${m}`; console.log(line); try { appendFileSync(DRIVER_LOG, line + '\n'); } catch {} };
const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const pipelineArgs = argv.includes('--auto') || argv.includes('automatic') ? argv : [...argv, '--auto'];

function runPipeline() {
  log(`pipeline: node core/pipeline.mjs ${pipelineArgs.join(' ')}`);
  try { execFileSync(process.execPath, [path.join(HERE, 'pipeline.mjs'), ...pipelineArgs], { stdio: 'inherit', env: process.env, cwd: HERE }); return 0; }
  catch (e) { return e.status ?? 1; }
}

function agentPrompt(a, next) {
  const dir = next.dir || '';
  const lines = [
    `You are an autonomous bug-bounty specialist agent inside the Hunt Framework (cwd: ${HERE}).`,
    `FIRST: invoke the Skill tool with skill "${a.skill}" and follow it as your method.`,
    `THEN: read and work the briefing file "${a.prompt}" exactly as it says.`,
    a.checklist ? `As you test, edit "${a.checklist}" in place: [x] with evidence in Result, or [~] blocked: <reason>. Never tick an item you did not exercise.` : '',
    a.writes ? `Write your output to "${a.writes}" in the exact schema the briefing gives.` : '',
    `You are AUTHORIZED (AUTHORIZED=1, INSECURE_TLS=1 are set). Stay strictly in scope. Never destructive (no delete/drop/DoS/mass-write).`,
    `Record cross-class observations with: node lib/signal.mjs ${dir} add --from ${a.skill} --type <type> --path … --note "…"`,
    `Do NOT ask questions and do not wait for a human — if blocked, write the blocker into your output/checklist and continue. When done, reply with one summary line.`,
  ].filter(Boolean);
  return lines.join('\n');
}

function runAgent(a, next) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const args = ['-p', '--output-format', 'json', ...CLAUDE_ARGS]; if (process.env.CLAUDE_MODEL) args.push('--model', process.env.CLAUDE_MODEL);
    const prompt = agentPrompt(a, next);
    if (DRY) { log(`[dry] would spawn ${CLAUDE_BIN} ${args.join(' ')} for ${a.skill} (${a.prompt})`); return resolve({ ok: true, ms: 0, tokens: 0 }); }
    log(`spawn ${a.skill} ← ${a.prompt}`);
    const child = spawn(CLAUDE_BIN, args, { cwd: HERE, env: { ...process.env }, shell: process.platform === 'win32', stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '';
    child.stdout.on('data', d => { out += d; });
    child.stderr.on('data', d => { err += d; if (err.length > 20000) err = err.slice(-20000); });
    const timer = setTimeout(() => { log(`TIMEOUT ${a.skill} after ${AGENT_TIMEOUT / 60000}m — killing`); try { child.kill('SIGKILL'); } catch {} }, AGENT_TIMEOUT);
    child.on('close', (code) => {
      clearTimeout(timer);
      const ms = Date.now() - t0;
      let res = null; try { res = JSON.parse(out); } catch { const m = out.match(/\{[\s\S]*\}\s*$/); if (m) { try { res = JSON.parse(m[0]); } catch {} } }
      const u = (res && res.usage) || {};
      const tokens = (u.input_tokens || 0) + (u.output_tokens || 0) + (u.cache_read_input_tokens || 0) + (u.cache_creation_input_tokens || 0);
      const cost = res && res.total_cost_usd != null ? res.total_cost_usd : undefined;
      const ok = code === 0 && !(res && res.is_error);
      logEvent({ event: 'agent', target: next.target || null, skill: a.skill, phase: next.phase || next.state, ms, tokens, ...(cost != null ? { cost } : {}), ok, turns: res && res.num_turns });
      log(`done ${a.skill}: ${ok ? 'ok' : 'FAILED(' + code + ')'} in ${(ms / 60000).toFixed(1)}m, ${tokens ? (tokens / 1000).toFixed(0) + 'k tokens' : 'tokens n/a'}${cost != null ? `, $${cost.toFixed(2)}` : ''}${res && res.result ? ' — ' + String(res.result).replace(/\s+/g, ' ').slice(0, 160) : ''}`);
      if (!ok && err) log(`stderr(${a.skill}): ${err.slice(-600).replace(/\s+/g, ' ')}`);
      resolve({ ok, ms, tokens });
    });
    child.stdin.end(prompt);
  });
}

async function runWave(agents, next) {
  for (let i = 0; i < agents.length; i += PARALLEL) {
    const batch = agents.slice(i, i + PARALLEL);
    log(`wave ${Math.floor(i / PARALLEL) + 1}: ${batch.map(a => a.skill).join(', ')}`);
    await Promise.all(batch.map(a => runAgent(a, next)));
  }
}

const sig = (n) => JSON.stringify({ s: n.state, t: n.target, p: n.phase, a: (n.agents || []).map(a => a.skill + '|' + a.prompt), ag: n.agent && n.agent.prompt });
const t0 = Date.now(); let lastSig = null, repeats = 0;
log(`auto-driver start · PARALLEL=${PARALLEL} · agent timeout ${AGENT_TIMEOUT / 60000}m · ${DRY ? 'DRY RUN' : CLAUDE_BIN + ' ' + CLAUDE_ARGS.join(' ')}`);
for (let iter = 1; iter <= MAX_ITER; iter++) {
  if (MAX_WALL && Date.now() - t0 > MAX_WALL) { log(`wall-clock limit reached (${process.env.MAX_WALL_H}h) — stopping`); break; }
  runPipeline();
  const next = rj(NEXT);
  if (!next) { log('no out/_auto/next.json after the pipeline run — stopping'); break; }
  const s = sig(next);
  if (s === lastSig) { repeats++; if (repeats >= 3) { log(`same next.json three times in a row (${next.state}${next.phase ? '/' + next.phase : ''}) — agents are not producing their outputs; stopping. See ${DRIVER_LOG} and _auto/blockers.md`); try { appendFileSync(path.join(AUTODIR, 'blockers.md'), `- [${new Date().toISOString()}] driver stalled at ${next.state}/${next.phase || ''} for ${next.target || ''}\n`); } catch {} break; } } else { repeats = 0; lastSig = s; }
  log(`iter ${iter}: state=${next.state}${next.phase ? ' phase=' + next.phase : ''}${next.target ? ' target=' + next.target : ''}`);
  if (next.state === 'complete') { log('✓ PIPELINE COMPLETE'); break; }
  if (next.state === 'need-eng' || next.state === 'empty') { log(`cannot proceed (${next.state}) — fix the scope/engagement args`); break; }
  if (next.state === 'idle') { log(`idle — recon still discovering; waiting ${IDLE_WAIT / 1000}s`); await sleep(IDLE_WAIT); continue; }
  if (next.state === 'login' || next.state === 'register') {
    if (next.agent) await runWave([next.agent], next);
    continue;
  }
  if (next.state === 'agents') {
    const agents = next.agents || [];
    if (!agents.length) { log('agents state with an empty list — re-running'); continue; }
    await runWave(agents, next);
    continue;
  }
  log(`unknown state ${next.state} — stopping`); break;
}
log(`auto-driver end · ${((Date.now() - t0) / 3600000).toFixed(2)}h · timeline: node lib/telemetry.mjs`);
