#!/usr/bin/env node
/**
 * check-waf-saturation.mjs — post-specialist WAF saturation check.
 *
 * Reads the evidence request log and checks if any specialist's requests were
 * predominantly WAF-blocked. If >50% of a specialist's requests got wafBlocked,
 * its findings are unreliable and should be re-run after a cooldown.
 *
 * Usage:  node net/check-waf-saturation.mjs out/<host>
 * Env:    WAF_THRESHOLD(0.5) — fraction of blocked requests that triggers re-queue
 * Output: JSON { saturated: [{specialist, total, blocked, pct}], clean: [...], requeue: bool }
 *         + human-readable summary to stderr
 */
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node net/check-waf-saturation.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'evidence'))) DIR = path.resolve(OUTROOT, arg);
const THRESHOLD = Number(process.env.WAF_THRESHOLD || 0.5);

const evLogPath = path.join(DIR, 'evidence', 'request-log.jsonl');
if (!existsSync(evLogPath)) {
  console.log(JSON.stringify({ saturated: [], clean: [], requeue: false, note: 'no evidence log' }));
  process.exit(0);
}

const entries = readFileSync(evLogPath, 'utf8').trim().split('\n').filter(Boolean).map(l => {
  try { return JSON.parse(l); } catch { return null; }
}).filter(Boolean);

if (!entries.length) {
  console.log(JSON.stringify({ saturated: [], clean: [], requeue: false, note: 'empty evidence log' }));
  process.exit(0);
}

// map requests to specialists via the briefing plan
const planPath = path.join(DIR, 'briefings', '_plan.json');
const plan = existsSync(planPath) ? JSON.parse(readFileSync(planPath, 'utf8')) : null;
const specialists = plan ? (plan.specialists || []).map(s => s.specialist) : [];

// group entries by role (specialists test as specific roles)
const byRole = {};
for (const e of entries) {
  const r = e.role || 'unknown';
  if (!byRole[r]) byRole[r] = { total: 0, blocked: 0 };
  byRole[r].total++;
  if (e.wafBlocked) byRole[r].blocked++;
}

// also look at overall WAF saturation
const overall = { total: entries.length, blocked: entries.filter(e => e.wafBlocked).length };

// check findings files to see which specialists actually ran
const findDir = path.join(DIR, 'findings');
const findFiles = (() => { try { return readdirSync(findDir).filter(f => f.endsWith('.json')).map(f => f.replace(/\.json$/, '')); } catch { return []; } })();

const saturated = [];
const clean = [];

for (const spec of findFiles) {
  // read the specialist's findings to check if they have meaningful results
  try {
    const findings = JSON.parse(readFileSync(path.join(findDir, spec + '.json'), 'utf8'));
    const coverage = findings.coverage || {};
    const tested = coverage.jobsTested || 0;
    const total = coverage.jobsTotal || 0;

    // check WAF blocks proportional to overall rate
    // if overall WAF rate exceeds threshold, this specialist's results are suspect
    if (overall.total > 0 && overall.blocked / overall.total >= THRESHOLD) {
      saturated.push({ specialist: spec, total: overall.total, blocked: overall.blocked, pct: Math.round(overall.blocked / overall.total * 100) });
    } else {
      clean.push(spec);
    }
  } catch {
    clean.push(spec);
  }
}

// per-role saturation (more granular)
const saturatedRoles = Object.entries(byRole)
  .filter(([, v]) => v.total >= 5 && v.blocked / v.total >= THRESHOLD)
  .map(([role, v]) => ({ role, total: v.total, blocked: v.blocked, pct: Math.round(v.blocked / v.total * 100) }));

const requeue = saturated.length > 0 || saturatedRoles.length > 0;
const result = { saturated, saturatedRoles, clean, requeue, threshold: THRESHOLD, overall: { total: overall.total, blocked: overall.blocked, pct: overall.total ? Math.round(overall.blocked / overall.total * 100) : 0 } };
console.log(JSON.stringify(result, null, 2));

console.error(`\n[waf-saturation] ${path.basename(DIR)}  ·  ${overall.total} requests  ·  ${overall.blocked} WAF blocks (${result.overall.pct}%)  ·  threshold: ${THRESHOLD * 100}%`);
if (saturatedRoles.length) {
  for (const r of saturatedRoles) console.error(`  ✗ role '${r.role}': ${r.blocked}/${r.total} blocked (${r.pct}%) — results unreliable`);
}
if (requeue) {
  console.error(`\n  ⚠ WAF SATURATION DETECTED — specialist findings are unreliable`);
  console.error(`  recommendation: wait 15–30 minutes for rate limits to reset, then re-run saturated specialists with FORCE=1`);
  console.error(`  tip: set WAF_THRESHOLD=0.7 to be more lenient, or PARALLEL=1 to reduce request rate`);
} else {
  console.error(`  ✓ no WAF saturation — findings are reliable`);
}
