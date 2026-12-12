#!/usr/bin/env node
/**
 * telemetry.mjs — a run event log + timeline. Scripts append events (stage name, target, duration,
 * ok/fail) to <OUTROOT>/_run/log.jsonl; the autonomous driver also appends one line per agent
 * (skill, duration, approx tokens). This is written by scripts → costs ~0 model tokens; it's just
 * observability so you can see what ran, how long it took, and where time/tokens went.
 *
 * As a library:  import { logEvent } from './telemetry.mjs'   (used by hunt.mjs / pipeline.mjs)
 * As a CLI:
 *   node lib/telemetry.mjs add '{"event":"agent","target":"shop.x","skill":"hunt-xss","ms":64000,"tokens":66139}'
 *   node lib/telemetry.mjs            # print the timeline / totals
 */
import { appendFileSync, readFileSync, existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const logPath = () => { const root = process.env.OUTROOT || 'out'; return path.join(root, '_run', 'log.jsonl'); };

export function logEvent(e) {
  try {
    const p = logPath(); mkdirSync(path.dirname(p), { recursive: true });
    appendFileSync(p, JSON.stringify({ ts: new Date().toISOString(), ...e }) + '\n');
  } catch { /* telemetry must never break a run */ }
}

function readLog() {
  const p = logPath(); if (!existsSync(p)) return [];
  return readFileSync(p, 'utf8').split(/\r?\n/).filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}

function printTimeline() {
  const rows = readLog();
  if (!rows.length) { console.log(`[telemetry] no events yet (${logPath()})`); return; }
  const fmtMs = (ms) => ms == null ? '—' : ms >= 60000 ? `${(ms / 60000).toFixed(1)}m` : ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`;
  const fmtTok = (t) => t == null ? '' : t >= 1000 ? `${(t / 1000).toFixed(0)}k` : String(t);

  // per-target rollup
  const byTarget = new Map();
  let scriptMs = 0, agentMs = 0, agentTok = 0, stageFails = 0;
  for (const e of rows) {
    const key = e.target || '(global)';
    const t = byTarget.get(key) || { scriptMs: 0, agentMs: 0, tokens: 0, stages: 0, agents: 0, fails: 0 };
    if (e.event === 'stage') { t.scriptMs += e.ms || 0; t.stages++; scriptMs += e.ms || 0; if (e.ok === false) { t.fails++; stageFails++; } }
    else if (e.event === 'agent') { t.agentMs += e.ms || 0; t.tokens += e.tokens || 0; t.agents++; agentMs += e.ms || 0; agentTok += e.tokens || 0; }
    byTarget.set(key, t);
  }
  const span = rows.length > 1 ? (new Date(rows[rows.length - 1].ts) - new Date(rows[0].ts)) : 0;

  console.log(`\n── RUN TIMELINE ──  ${rows.length} events · wall ${fmtMs(span)}  (${logPath()})`);
  console.log(`  target                                 script   agents   tokens   stages/agents`);
  for (const [k, t] of byTarget) {
    console.log(`  ${k.padEnd(36)} ${fmtMs(t.scriptMs).padStart(7)} ${fmtMs(t.agentMs).padStart(8)} ${fmtTok(t.tokens).padStart(8)}   ${t.stages}/${t.agents}${t.fails ? ` · ${t.fails} fail` : ''}`);
  }
  console.log(`  ${''.padEnd(36)} ${'─'.repeat(7)}`);
  console.log(`  TOTAL: script ${fmtMs(scriptMs)} · agents ${fmtMs(agentMs)} · tokens ${fmtTok(agentTok) || '0'} · stage-fails ${stageFails}`);

  // slowest stages (where script time goes)
  const stages = rows.filter(e => e.event === 'stage' && e.ms != null).sort((a, b) => b.ms - a.ms).slice(0, 8);
  if (stages.length) { console.log(`  slowest script stages:`); stages.forEach(s => console.log(`     ${fmtMs(s.ms).padStart(7)}  ${s.stage}  (${s.target || '-'})${s.ok === false ? ' ✗' : ''}`)); }
  // agent spend
  const agents = rows.filter(e => e.event === 'agent');
  if (agents.length) { console.log(`  agents:`); agents.forEach(a => console.log(`     ${fmtMs(a.ms).padStart(7)} ${fmtTok(a.tokens).padStart(6)}  ${a.skill}  (${a.target || '-'})`)); }
}

// ── CLI ──
if (path.resolve(process.argv[1] || '') === fileURLToPath(import.meta.url)) {
  const cmd = process.argv[2];
  if (cmd === 'add') {
    let e = {}; const raw = process.argv.slice(3).join(' ');
    try { e = JSON.parse(raw); } catch { for (const kv of process.argv.slice(3)) { const i = kv.indexOf('='); if (i > 0) { const k = kv.slice(0, i), v = kv.slice(i + 1); e[k] = /^\d+$/.test(v) ? Number(v) : v; } } }
    logEvent(e); console.log('[telemetry] logged:', JSON.stringify(e));
  } else {
    printTimeline();
  }
}
