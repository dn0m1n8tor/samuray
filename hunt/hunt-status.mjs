#!/usr/bin/env node
/**
 * hunt-status.mjs — checkpoint view: what is done vs pending for a target, so a run can be
 * stopped and resumed across sessions without redoing finished work.
 *
 * Usage:  node hunt/hunt-status.mjs out/<host>
 */
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { parseChecklist } from '../lib/checklist.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node hunt/hunt-status.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(DIR)) DIR = path.resolve(OUTROOT, arg);
if (!existsSync(DIR)) { console.error(`no such dir: ${DIR}`); process.exit(1); }

const has = (p) => existsSync(path.join(DIR, p));
const ls = (p) => { try { return readdirSync(path.join(DIR, p)); } catch { return []; } };
const jlen = (p, key) => { try { const d = JSON.parse(readFileSync(path.join(DIR, p), 'utf8')); return key ? (d[key] || []).length : (Array.isArray(d) ? d.length : Object.keys(d).length); } catch { return 0; } };
const mark = (ok) => ok ? '✓' : '○';

console.log(`\n[hunt-status] ${DIR}\n`);

// Phase 1 — collection (per role)
const roles = ls('roles').filter(r => existsSync(path.join(DIR, 'roles', r, 'surface-map.json')));
console.log(`${mark(roles.length)} 1  collect        roles: ${roles.length ? roles.join(', ') : '(none — run recon-roles / surface-mapper)'}`);
// Phase 2 — diff
console.log(`${mark(has('surface-diff.json'))} 2  surface-diff   ${has('surface-diff.json') ? 'done' : '(run surface-diff.mjs)'}`);
// Phase 3 — access-control
const am = has('access-matrix.json');
console.log(`${mark(am)} 3  access-matrix  ${am ? `${jlen('access-matrix.json', 'jobs')} replay jobs (hunt-access-control agent tests via send-as)` : '(run build-access-matrix.mjs)'}`);
// Phase 4 — dispatch
const jobs = ls('jobs').filter(f => f.endsWith('.json'));
console.log(`${mark(jobs.length)} 4  dispatch       ${jobs.length ? `${jobs.length} job bundles` : '(run analyze.mjs + dispatch.mjs)'}`);
// Phase 5 — specialists (briefings vs findings)
const briefs = ls('briefings').filter(f => f.endsWith('.md') && !f.startsWith('_') && !f.endsWith('.checklist.md')).map(f => f.replace(/\.md$/, ''));
const findings = ls('findings').filter(f => f.endsWith('.json')).map(f => f.replace(/\.json$/, ''));
const pendingSpec = briefs.filter(b => !findings.includes(b));
console.log(`${mark(briefs.length && !pendingSpec.length)} 5  specialists    ${findings.length}/${briefs.length || '?'} done${pendingSpec.length ? `  · PENDING: ${pendingSpec.join(', ')}` : ''}`);
// Phase 5b — checklist progress (per-specialist job completion)
const checklists = ls('briefings').filter(f => f.endsWith('.checklist.md'));
if (checklists.length) {
  for (const cf of checklists.sort()) {
    const spec = cf.replace(/\.checklist\.md$/, '');
    try {
      const c = parseChecklist(readFileSync(path.join(DIR, 'briefings', cf), 'utf8'));
      const pct = c.total ? Math.round((c.done + c.blocked) / c.total * 100) : 0;
      const bar = '█'.repeat(Math.round(pct / 5)) + '░'.repeat(20 - Math.round(pct / 5));
      const hasFinding = findings.includes(spec);
      const status = c.complete ? '✓' : hasFinding ? '◐' : c.done > 0 ? '◔' : '○';
      console.log(`     ${status} ${spec.padEnd(22)} ${bar} ${pct}%  (${c.done}/${c.total} tested${c.blocked ? ` · ${c.blocked} blocked` : ''}${c.open ? ` · ${c.open} open` : ''})`);
    } catch {}
  }
}
// Phase 6 — revalidation
const verd = has('validation/verdicts.json');
const worklist = jlen('validation/worklist.json', 'findings');
console.log(`${mark(verd)} 6  revalidate     ${verd ? `${jlen('validation/verdicts.json')} verdicts present` : worklist ? `worklist ready (${worklist}) — run the hunt-revalidate agent` : '(run validate-findings.mjs after all specialists)'}`);
// Phase 7 — merged report
const rep = has('report.json');
let csum = '';
if (rep) { try { const r = JSON.parse(readFileSync(path.join(DIR, 'report.json'), 'utf8')); csum = `confirmed ${(r.confirmed || []).length} · pending ${(r.pending || []).length} · false-pos ${(r.falsePositives || []).length}${r.revalidated ? '' : ' · (revalidation not run)'}`; } catch {} }
console.log(`${mark(rep)} 7  report         ${rep ? csum : '(run merge-findings.mjs)'}`);
// Phase 8 — evidence + reports
const shots = ls('evidence').filter(f => /\.(png|jpe?g|webp)$/i.test(f)).length;
const httpCaps = ls(path.join('evidence', 'http')).filter(f => f.endsWith('.json')).length;
const writeups = ls('reports').filter(f => f.endsWith('.md') && !f.startsWith('_')).length;
console.log(`${mark(writeups)} 8  reports        ${writeups} writeup(s) · ${shots} screenshot(s) · ${httpCaps} HTTP capture(s)${writeups ? '' : '  (run capture-evidence.mjs + write-reports.mjs + hunt-report)'}`);

// ── evidence activity log ──
const evLogPath = path.join(DIR, 'evidence', 'request-log.jsonl');
if (existsSync(evLogPath)) {
  try {
    const lines = readFileSync(evLogPath, 'utf8').trim().split('\n').filter(Boolean);
    const entries = lines.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
    const total = entries.length;
    const byRole = {};
    const bySpec = {};
    let lastTs = null;
    let wafBlocks = 0;
    for (const e of entries) {
      byRole[e.role] = (byRole[e.role] || 0) + 1;
      if (e.url) {
        try {
          const p = new URL(e.url).pathname;
          for (const b of briefs) {
            if (p) { bySpec[b] = bySpec[b] || 0; }
          }
        } catch {}
      }
      if (e.wafBlocked) wafBlocks++;
      if (e.ts && (!lastTs || e.ts > lastTs)) lastTs = e.ts;
    }
    const roleStr = Object.entries(byRole).map(([r, c]) => `${r}:${c}`).join('  ');
    const ago = lastTs ? (() => { const ms = Date.now() - new Date(lastTs).getTime(); if (ms < 60000) return `${Math.round(ms / 1000)}s ago`; if (ms < 3600000) return `${Math.round(ms / 60000)}m ago`; return `${Math.round(ms / 3600000)}h ago`; })() : '—';
    console.log(`\n  evidence log: ${total} request(s)  ·  last activity: ${ago}  ·  by role: ${roleStr}${wafBlocks ? `  ·  WAF blocks: ${wafBlocks}` : ''}`);
  } catch {}
}

console.log(`\n  resume tip: re-running run-specialists.mjs SKIPS specialists that already have findings (FORCE=1 to redo). merge/report are cheap scripts — safe to re-run anytime.`);
console.log(`  quality check: node report/report-quality-gate.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} — validates reports are submission-ready\n`);
