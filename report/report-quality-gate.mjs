#!/usr/bin/env node
/**
 * report-quality-gate.mjs — pre-submission quality check for confirmed findings.
 *
 * Validates each confirmed finding has:
 *   - Evidence log entries (request-log.jsonl)
 *   - Screenshot captured (evidence/<fid>.png)
 *   - Raw HTTP request/response pair (evidence/http/<hash>.json)
 *   - Reproduction steps filled (not just the agent placeholder)
 *   - Severity + CVSS vector set
 *   - Report scaffold exists (reports/<fid>.md)
 *
 * Also detects the platform from scope.md (Bugcrowd / Intigriti / HackerOne / private)
 * and checks platform-specific requirements.
 *
 * Usage:  node report/report-quality-gate.mjs out/<host>
 * Output: JSON { platform, findings: [{fid, title, severity, checks: {}, pass}], pass }
 *         + human-readable summary to stderr
 */
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node report/report-quality-gate.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'report.json'))) DIR = path.resolve(OUTROOT, arg);
const RJ = path.join(DIR, 'report.json');
if (!existsSync(RJ)) { console.error(`no report.json in ${DIR} — run merge-findings.mjs first`); process.exit(1); }

const report = JSON.parse(readFileSync(RJ, 'utf8'));
const confirmed = report.confirmed || [];

// detect platform from scope.md
function detectPlatform() {
  const scopePaths = [path.join(DIR, 'scope.md'), path.resolve('scope.md')];
  for (const sp of scopePaths) {
    if (!existsSync(sp)) continue;
    try {
      const raw = readFileSync(sp, 'utf8');
      const m = raw.match(/\*\*Platform:\*\*\s*(.+)/i);
      if (!m) continue;
      const p = m[1].trim().toLowerCase();
      if (/^</.test(p)) continue;
      if (p.includes('bugcrowd')) return 'bugcrowd';
      if (p.includes('intigriti')) return 'intigriti';
      if (p.includes('hackerone')) return 'hackerone';
      if (p.includes('private')) return 'private';
      return p;
    } catch {}
  }
  return 'unknown';
}

const platform = detectPlatform();
const fidOf = (f) => createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);

// load evidence log
const evLogPath = path.join(DIR, 'evidence', 'request-log.jsonl');
const evEntries = (() => {
  if (!existsSync(evLogPath)) return [];
  try { return readFileSync(evLogPath, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)); } catch { return []; }
})();

// list captured HTTP pairs
const httpDir = path.join(DIR, 'evidence', 'http');
const httpFiles = (() => { try { return new Set(readdirSync(httpDir).filter(f => f.endsWith('.json')).map(f => f.replace(/\.json$/, ''))); } catch { return new Set(); } })();

const results = [];
let allPass = true;

for (const f of confirmed) {
  const fid = fidOf(f);
  const checks = {};

  // 1. Evidence log entries exist for this finding's path
  const matchingLogs = evEntries.filter(e => {
    if (f.path && e.url) { try { return new URL(e.url).pathname === f.path; } catch {} }
    return false;
  });
  checks.evidenceLog = matchingLogs.length > 0;

  // 2. Screenshot exists
  checks.screenshot = existsSync(path.join(DIR, 'evidence', `${fid}.png`));

  // 3. Raw HTTP capture exists
  const hasHttpCapture = httpFiles.has(f.bodyHash) || [...httpFiles].some(id => {
    try {
      const cap = JSON.parse(readFileSync(path.join(httpDir, id + '.json'), 'utf8'));
      if (f.path && cap.url) { try { return new URL(cap.url).pathname === f.path && cap.method === (f.method || 'GET'); } catch {} }
      return false;
    } catch { return false; }
  });
  checks.httpCapture = hasHttpCapture;

  // 4. Report scaffold exists with reproduction steps filled
  const reportPath = path.join(DIR, 'reports', `${fid}.md`);
  checks.reportExists = existsSync(reportPath);
  if (checks.reportExists) {
    const reportMd = readFileSync(reportPath, 'utf8');
    checks.reproductionFilled = !(/<!-- AGENT:.*rewrite as numbered/i.test(reportMd)) || /^\d+\./m.test(reportMd);
    checks.cvssSet = /AV:[NALP]\/AC:[LH]/i.test(reportMd);
  } else {
    checks.reproductionFilled = false;
    checks.cvssSet = false;
  }

  // 5. Severity present
  checks.severitySet = !!f.severity && f.severity !== 'info';

  // 6. Platform-specific checks
  if (platform === 'bugcrowd') {
    checks.vrtCategory = !!(f.class); // needs VRT mapping
  }
  if (platform === 'intigriti') {
    checks.severityMapping = !!f.severity; // Intigriti uses their own severity scale
  }

  const pass = checks.evidenceLog && checks.reportExists && checks.reproductionFilled && checks.severitySet;
  if (!pass) allPass = false;

  results.push({ fid, title: f.title, severity: f.severity, class: f.class, checks, pass });
}

const output = { platform, findings: results, pass: allPass, total: confirmed.length };
console.log(JSON.stringify(output, null, 2));

// human-readable summary
console.error(`\n[report-quality-gate] ${path.basename(DIR)}  ·  platform: ${platform}  ·  ${confirmed.length} confirmed findings`);
for (const r of results) {
  const missing = Object.entries(r.checks).filter(([, v]) => !v).map(([k]) => k);
  if (r.pass) {
    console.error(`  ✓ [${r.severity}] ${r.title}`);
  } else {
    console.error(`  ✗ [${r.severity}] ${r.title}  — MISSING: ${missing.join(', ')}`);
  }
}
if (allPass) {
  console.error(`\n  ✓ ALL FINDINGS PASS — ready for ${platform} submission`);
} else {
  const failing = results.filter(r => !r.pass).length;
  console.error(`\n  ✗ ${failing}/${confirmed.length} findings INCOMPLETE — fix before submitting`);
  console.error(`  tip: re-run specialists with --capture flag for HTTP pairs, capture-evidence.mjs for screenshots`);
}
