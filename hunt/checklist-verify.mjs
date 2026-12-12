#!/usr/bin/env node
/**
 * checklist-verify.mjs — the COVERAGE GATE. Every specialist gets a script-generated checklist of
 * the endpoints it must test (briefings/<specialist>.checklist.md). This checks that each one was
 * accounted for: tested-with-evidence, or explicitly marked blocked. Unticked items — or items
 * ticked with no evidence in Result — are OPEN, and the pipeline must NOT advance past specialists
 * until they're resolved (re-spawn the specialist to finish its checklist).
 *
 * Reads  out/<host>/briefings/*.checklist.md
 * Writes out/<host>/briefings/_coverage.json   (machine summary for the hunt.mjs gate)
 * Exit   0 = all checklists complete · 1 = open items remain (or no checklists found)
 *
 * Usage: node hunt/checklist-verify.mjs out/<host> [specialist]
 */
import { readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { parseChecklist } from '../lib/checklist.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node hunt/checklist-verify.mjs <out/<host>> [specialist]'); process.exit(2); }
const only = process.argv[3];
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'briefings'))) DIR = path.resolve(OUTROOT, arg);
const BRIEFDIR = path.join(DIR, 'briefings');
if (!existsSync(BRIEFDIR)) { console.error(`no briefings/ in ${DIR} — run run-specialists.mjs first`); process.exit(2); }

const files = readdirSync(BRIEFDIR).filter(f => f.endsWith('.checklist.md') && (!only || f === `${only}.checklist.md` || f === `hunt-${only}.checklist.md`));
if (!files.length) { console.error('[checklist-verify] no checklists found — nothing to verify.'); process.exit(1); }

// ── re-emit memory (F13) ─────────────────────────────────────────────────────────────────────
// The gate's only remedy for open items is "re-spawn that specialist", and it had no memory, so an
// open set that CANNOT be closed loops forever. On one engagement hunt-xss completed 3 of 252 jobs
// because its route authority answered UNKNOWN for every HTML page and UNKNOWN fails closed. It
// followed the rule and was right to stop — and re-spawning it would have failed identically, then
// stalled hunt-dom (347 jobs), hunt-html-injection, hunt-clickjacking and hunt-source-leak the
// same way. A gate that cannot tell "tooling blocked me" from "not yet tested" has to escalate
// rather than ask again. One identical re-ask is the budget.
const HIST = path.join(BRIEFDIR, '_coverage-history.json');
let history = {};
if (existsSync(HIST)) { try { history = JSON.parse(readFileSync(HIST, 'utf8')) || {}; } catch {} }
const sig = (lines) => createHash('sha1').update((lines || []).slice().sort().join('\n')).digest('hex').slice(0, 12);

const specialists = [];
let anyOpen = false;
let anyStalled = false;
for (const f of files.sort()) {
  const specialist = f.replace(/\.checklist\.md$/, '');
  const c = parseChecklist(readFileSync(path.join(BRIEFDIR, f), 'utf8'));
  if (c.open > 0) anyOpen = true;

  // Has this exact open set been asked about before? Same signature twice = the re-ask did not
  // move it, and a third ask will not either.
  const s = sig(c.openLines);
  const prev = history[specialist] || {};
  const asks = c.open > 0 ? (prev.sig === s ? (prev.asks || 1) + 1 : 1) : 0;
  const stalled = c.open > 0 && asks >= 2;
  if (stalled) anyStalled = true;
  history[specialist] = c.open > 0 ? { sig: s, asks, lastSeen: new Date().toISOString() } : {};

  // A SYSTEMIC block is a different failure from a handful of individually-blocked endpoints: one
  // cause took out most of the specialist's work, so the gap is a tooling/policy problem to fix
  // once, not a list of endpoints to retry. Distinguishing them is what lets the operator act.
  const reasons = (c.blockedReasons || []).map(r => String(r || '').toLowerCase().trim()).filter(Boolean);
  const tally = {};
  for (const r of reasons) { const k = r.slice(0, 60); tally[k] = (tally[k] || 0) + 1; }
  const top = Object.entries(tally).sort((a, b) => b[1] - a[1])[0];
  const untested = c.total - c.done;
  const systemic = (top && c.total >= 10 && top[1] >= Math.max(5, Math.ceil(c.total * 0.5)))
    ? { reason: top[0], count: top[1], of: c.total }
    : (untested >= 10 && c.done <= Math.max(3, Math.ceil(c.total * 0.05)))
      ? { reason: `only ${c.done}/${c.total} jobs were attempted — a single cause stopped this specialist, not ${untested} separate endpoints`, count: untested, of: c.total }
      : null;

  specialists.push({ specialist, total: c.total, done: c.done, blocked: c.blocked, open: c.open, complete: c.complete, openLines: c.openLines, blockedLines: c.blockedLines, blockedReasons: c.blockedReasons, tickedWeakLines: c.tickedWeakLines, asks, stalled, systemic });
}

const complete = !anyOpen;
try { writeFileSync(HIST, JSON.stringify(history, null, 2)); } catch {}
writeFileSync(path.join(BRIEFDIR, '_coverage.json'), JSON.stringify({ target: path.basename(DIR), generatedAt: new Date().toISOString(), complete, stalled: anyStalled, specialists }, null, 2));

console.log(`[checklist-verify] ${DIR}`);
for (const s of specialists) {
  const mark = s.complete ? '✓' : '✗';
  console.log(`  ${mark} ${s.specialist.padEnd(22)} ${s.done}/${s.total} tested${s.blocked ? ` · ${s.blocked} blocked` : ''}${s.open ? `  ·  ${s.open} OPEN` : ''}`);
  if (s.open) {
    s.openLines.slice(0, 8).forEach(l => console.log(`        ↳ ${l}`));
    if (s.openLines.length > 8) console.log(`        ↳ …and ${s.openLines.length - 8} more`);
    if (s.tickedWeakLines.length) console.log(`        (⚠ ${s.tickedWeakLines.length} ticked with NO evidence in Result — not credited)`);
  }
}
for (const s2 of specialists) {
  if (s2.systemic) console.log(`  ! ${s2.specialist}: SYSTEMIC GAP — ${s2.systemic.reason} (${s2.systemic.count}/${s2.systemic.of}). Fix the cause; re-spawning will reproduce it.`);
}
if (complete) { console.log('  → coverage complete: every job tested-with-evidence or explicitly blocked.'); process.exit(0); }
if (anyStalled) {
  // Exit 3, not 1: a stalled gate is a PIPELINE ERROR for the operator, not another re-spawn
  // instruction. Absence of a test is not a negative result, so the run must not advance quietly
  // either — the coverage debt stays recorded and `trustworthyNegative` stays false.
  console.log('  → STALLED: the same open set has now been reported twice. Re-spawning will NOT close it.');
  for (const s2 of specialists.filter(x => x.stalled)) {
    console.log(`     ${s2.specialist}: ${s2.open} open, unchanged across ${s2.asks} asks${s2.systemic ? ` — ${s2.systemic.reason}` : ''}`);
  }
  console.log('     This is tooling/policy debt, not an untested endpoint list. Resolve the cause');
  console.log('     (route authority, scope permission, credentials, rate limit), or mark the items');
  console.log('     [~] blocked: <reason> so the gap is RECORDED as coverage debt rather than retried.');
  process.exit(3);
}
console.log('  → OPEN items remain. Re-spawn the specialists above; each must finish its checklist');
console.log('    (tick [x] with evidence in Result, or mark [~] blocked: <reason>). Then re-run the hunt.');
process.exit(1);
