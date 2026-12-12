#!/usr/bin/env node
/**
 * merge-findings.mjs — pipeline stage 4b: merge the per-specialist findings into
 * ONE triaged report.
 *
 * Reads  out/<host>/findings/<specialist>.json   (written by each specialist agent)
 * Writes out/<host>/report.md  +  out/<host>/report.json
 *
 * Triage gate:
 *   - CONFIRMED findings headline the report, ranked by severity.
 *   - PROBABLE / NEEDS-VALIDATION go in an appendix (not submittable until confirmed).
 *   - dedup by (class, path, param) keeping the highest confidence×severity instance.
 *   - a coverage table shows what each specialist tested (so gaps are visible).
 *
 * Usage:  node hunt/merge-findings.mjs out/<host>
 */
import { readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { capAll } from '../lib/severity-ceiling.mjs';
import { collectCoverageDebt, renderCoverageDebtMd, coverageDebtLine } from '../lib/coverage-debt.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node hunt/merge-findings.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'findings'))) DIR = path.resolve(OUTROOT, arg);
const FINDDIR = path.join(DIR, 'findings');
if (!existsSync(FINDDIR)) { console.error('no findings/ in ' + DIR + ' — run the specialists first (see run-specialists.mjs / hunt-run)'); process.exit(1); }

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const CONF_RANK = { confirmed: 2, probable: 1, 'needs-validation': 0 };
const norm = s => (s || '').toString().toLowerCase().trim();
// Specialists spell the bottom and middle bands several ways. An unmapped spelling falls out of
// SEV_RANK, which drops the finding from every summary bucket and sorts it as NaN — it still
// renders, so the report silently disagrees with its own headline count.
const SEV_ALIAS = { informational: 'info', information: 'info', none: 'info', med: 'medium', moderate: 'medium', crit: 'critical' };
const normSev = s => { const n = norm(s); return SEV_ALIAS[n] || n; };
const fidOf = (f, spec) => createHash('sha1').update(`${spec}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);

// ── Phase-7 revalidation verdicts ────────────────────────────────────────────────────────────
// SCHEMA, because it was never written down and the revalidate agent invented its own. Accepted
// id field: `fid` (canonical), or `finding_id`/`id` as aliases. Duplicate marking: either
// `duplicate_of: "<fid>"` on the DUPLICATE, or `primary: true` on the entry that was KEPT — those
// two mean opposite things and both appeared in the same file.
//
// WHY THE LOADER IS LOUD NOW
// It used to be `if (r && r.fid) verdicts.set(...)`, with no else. A real engagement wrote 201
// verdicts keyed on `finding_id` and NOT ONE had `fid`, so every one was silently dropped,
// `validated` came out false, and the report said "revalidation: NOT RUN" after a full
// revalidation pass — discarding 34 duplicate collapses, 9 primaries and every severity
// adjustment. A file that exists and yields nothing is a schema error, not an absence.
const verdicts = new Map();
const VF = path.join(DIR, 'validation', 'verdicts.json');
let verdictSchemaError = '';
if (existsSync(VF)) {
  try {
    const v = JSON.parse(readFileSync(VF, 'utf8'));
    const rows = (Array.isArray(v) ? v : v.verdicts || []).filter(r => r && typeof r === 'object');
    const idField = ['fid', 'finding_id', 'id'].find(k => rows.some(r => r[k]));
    let dropped = 0;
    for (const r of rows) {
      const key = idField ? r[idField] : null;
      if (!key) { dropped++; continue; }
      // Canonicalise the duplicate flags so downstream reads ONE field. `primary: true` marks the
      // entry that was KEPT; reading it as "is a duplicate" and discarding those entries produced
      // a false "0 confirmed high" on an engagement that had one.
      const isDup = !!r.duplicate_of && !r.primary;
      verdicts.set(String(key), {
        ...r, fid: String(key), isDuplicate: isDup, primaryId: r.duplicate_of || null,
        // Field aliases, for the same reason as the id: the revalidate agent writes
        // `severity_adjusted` / `why`, this file reads `severity` / `reason`. Without these a
        // loaded verdict still silently loses its severity change and its justification.
        severity: r.severity || r.severity_adjusted || '',
        reason: r.reason || r.why || '',
      });
    }
    if (rows.length && !verdicts.size) {
      verdictSchemaError = `verdicts.json has ${rows.length} row(s) but none carries an id field (looked for fid / finding_id / id) — every verdict was discarded`;
    } else if (dropped) {
      verdictSchemaError = `verdicts.json: ${dropped}/${rows.length} row(s) had no ${idField} and were discarded`;
    }
    if (idField && idField !== 'fid') console.error(`  verdicts.json: id field is '${idField}', canonical is 'fid' — accepted, but emit 'fid' next time`);
  } catch (e) { verdictSchemaError = `bad verdicts.json: ${e.message}`; }
}
if (verdictSchemaError) {
  // Fail loudly. Reporting "revalidation: NOT RUN" when it DID run and was thrown away on a
  // schema mismatch is a false negative in the deliverable — the exact failure this framework
  // exists to prevent.
  console.error(`\n  !! REVALIDATION VERDICTS NOT LOADED: ${verdictSchemaError}`);
  console.error(`     validation/verdicts.json exists, so revalidation RAN. Its results are being`);
  console.error(`     discarded, and every finding below will read as specialist self-assessment.`);
  console.error(`     Fix the id field and re-run this merge before shipping anything.\n`);
  process.exitCode = 3;
}
const validated = verdicts.size > 0;

const EXCLUDE = new Set((process.env.HUNT_EXCLUDE || '').split(',').map(s => s.trim().toLowerCase().replace(/^hunt-/, '')).filter(Boolean));
const isExcluded = (spec, cls) => EXCLUDE.has((spec || '').replace(/^hunt-/, '')) || EXCLUDE.has((cls || '').toLowerCase());
let excludedCount = 0;
const all = [];
const coverage = [];
for (const f of readdirSync(FINDDIR).filter(f => f.endsWith('.json'))) {
  let d; try { d = JSON.parse(readFileSync(path.join(FINDDIR, f), 'utf8')); } catch (e) { console.error(`  skip ${f}: bad JSON (${e.message})`); continue; }
  const spec = d.specialist || f.replace(/\.json$/, '');
  coverage.push({ specialist: spec, ...(d.coverage || {}), findings: (d.findings || []).length });
  for (const x of (d.findings || [])) {
    if (isExcluded(spec, x.class)) { excludedCount++; continue; }   // out-of-scope class per scope.md
    // carry the fid into the report: it is the only stable handle that ties a reported
    // finding back to its verdict, and downstream code (late-finding re-offer, operator
    // cross-referencing) cannot work without it.
    const item = { ...x, fid: fidOf(x, spec), specialist: spec, severity: normSev(x.severity) || 'info', confidence: norm(x.confidence) || 'needs-validation' };
    const v = verdicts.get(fidOf(x, spec));
    if (v) {
      item.verdict = norm(v.verdict); item.verdictReason = v.reason || ''; item.retest = v.retest || '';
      if (item.verdict === 'confirmed' || item.verdict === 'browser-confirmed') { item.confidence = 'confirmed'; if (v.severity) item.severity = normSev(v.severity); }
      else if (item.verdict === 'false-positive') { item.falsePositive = true; }
      else { item.confidence = 'needs-validation'; }
    } else if (validated) {
      // Revalidation ran, but this finding was not among the verdicts — it was missing from
      // worklist.json, or added by a specialist that finished after the worklist was built.
      // Its `confidence` is the specialist's own self-assessment, and a specialist that writes
      // confidence:"confirmed" would otherwise walk straight into the submittable section having
      // never been independently tested. Confirmation is the gate's to grant, never the finder's.
      if (item.confidence === 'confirmed') item.notRevalidated = true;
      item.confidence = 'needs-validation';
      item.validation = item.validation
        || 'NOT REVALIDATED — absent from validation/worklist.json; specialist self-assessment only';
    }
    all.push(item);
  }
}

// fold in exploit chains (from the chain agent) as findings — class 'chain', high-impact.
// These go through the SAME exclusion + revalidation gate as specialist findings. They
// used to be appended after the gate, so a chain agent writing confidence:"confirmed"
// walked into the submittable section at severity 'high' without any independent
// retest, and an out-of-scope class could re-enter the report wrapped in a chain.
// Confirmation is the gate's to grant, never the finder's — chains included.
try {
  const cf = path.join(DIR, 'chains', 'chains.json');
  if (existsSync(cf)) { const cj = JSON.parse(readFileSync(cf, 'utf8')); for (const c of (cj.chains || [])) {
    const spec = 'hunt-chain';
    const item = {
      class: 'chain', specialist: spec, title: c.title, fid: '',   // set below once shape is final
      severity: normSev(c.severity) || 'high',
      confidence: norm(c.confidence) || 'needs-validation',
      path: (c.components || []).join(' + '), param: c.id || '',
      host: c.host || '', method: c.method || '',
      impact: c.impact || '', reproduction: c.steps || '', oracle: c.validation || '',
      components: c.components || [],
    };
    // a chain whose class OR any component class is excluded by scope.md stays out
    const compExcluded = (c.components || []).some(k => isExcluded(String(k), String(k)));
    if (isExcluded(spec, item.class) || compExcluded) { excludedCount++; continue; }
    item.fid = fidOf(item, spec);
    const v = verdicts.get(item.fid);
    if (v) {
      item.verdict = norm(v.verdict); item.verdictReason = v.reason || ''; item.retest = v.retest || '';
      if (item.verdict === 'confirmed' || item.verdict === 'browser-confirmed') { item.confidence = 'confirmed'; if (v.severity) item.severity = normSev(v.severity); }
      else if (item.verdict === 'false-positive') { item.falsePositive = true; }
      else { item.confidence = 'needs-validation'; }
    } else if (validated) {
      if (item.confidence === 'confirmed') item.notRevalidated = true;
      item.confidence = 'needs-validation';
      item.validation = item.validation
        || 'NOT REVALIDATED — chain absent from validation/verdicts.json; chain-agent self-assessment only';
    }
    all.push(item);
  } }
} catch (e) { console.error(`  bad chains.json: ${e.message}`); }

// ── severity ceiling by class ──────────────────────────────────────────────────────────────
// Severity is written by the model that found the bug, and a specialist holding a fresh result
// reliably over-rates it (missing X-Frame-Options -> "High"). Nothing downstream disagreed, so
// the headline count and the submission queue both inherited the inflation. Cap BEFORE dedup so
// the "keep the best instance" comparison ranks on real severities, not claimed ones.
// Chains are capped by the best ceiling among their COMPONENTS, never by the literal class
// 'chain' — combining primitives into higher impact is the entire point of a chain.
const { findings: capped, cappedCount, notes: capNotes } = capAll(all);
all.length = 0; all.push(...capped);

// dedup by (class, path, param): keep the best (confidence then severity)
const better = (a, b) => (CONF_RANK[a.confidence] - CONF_RANK[b.confidence]) || (SEV_RANK[a.severity] - SEV_RANK[b.severity]);
const dedup = new Map();
for (const x of all) {
  const key = `${norm(x.method || 'GET')}|${norm(x.class || x.specialist)}|${x.path || ''}|${x.param || ''}`;
  if (!dedup.has(key) || better(x, dedup.get(key)) > 0) dedup.set(key, x);
}
const findings = [...dedup.values()].sort((a, b) =>
  (CONF_RANK[b.confidence] - CONF_RANK[a.confidence]) || (SEV_RANK[b.severity] - SEV_RANK[a.severity]));

const falsePositives = findings.filter(f => f.falsePositive);
const live = findings.filter(f => !f.falsePositive);
const confirmed = live.filter(f => f.confidence === 'confirmed');
const pending = live.filter(f => f.confidence !== 'confirmed');
const bySev = s => confirmed.filter(f => f.severity === s).length;

// ── coverage debt ──────────────────────────────────────────────────────────────────────────
// Nine separate "we never actually looked at this" signals exist by now (killed crawl, partial
// crawl, contaminated anon baseline, unusable roles, unreadable JS, failed probes, unrevalidated
// findings, waived destructive tests, unfinished checklists) and the report read NONE of them.
// Without this section "0 confirmed findings" reads identically whether we tested the whole app
// or never got past the front page, which is the exact false-negative-as-good-news failure the
// rest of this framework's gates exist to prevent.
const debt = collectCoverageDebt(DIR, { findings: all });

const target = path.basename(DIR);
// Specialists emit `evidence` / `steps_to_reproduce` / `description`; the chain agent emits
// `oracle` / `reproduction`; the Phase-7 revalidation agent emits `retest`. Render whichever
// name the producer actually used, and never drop the retest — an empty proof field in a
// report headed "submittable" is worse than no report at all.
const numbered = (v) => Array.isArray(v)
  ? v.map((s, i) => `${i + 1}. ${String(s).trim().replace(/\s*\n+\s*/g, ' ')}`).join('\n')
  : String(v || '').trim();
const fenced = (v) => {
  const s = (Array.isArray(v) ? v.join('\n') : String(v || '')).trim();
  return s ? ['', '```', s, '```'].join('\n') : ' —';
};

const fmt = (f) => {
  const repro = f.reproduction || f.steps_to_reproduce;
  const L = [
    `### [${f.severity.toUpperCase()}] ${f.title || f.class}`,
    `- **class / specialist:** ${f.class || ''} · ${f.specialist}`,
    `- **location:** \`${f.method || 'GET'} ${f.path || f.endpoint || ''}\`${f.param ? ` param \`${f.param}\`` : ''}`,
  ];
  if (f.description) L.push(`- **what it is:** ${String(f.description).trim()}`);
  L.push(`- **reproduction:**${repro ? `\n\n${numbered(repro)}` : ' —'}`);
  L.push(`- **oracle (what proved it):**${fenced(f.oracle || f.evidence)}`);
  L.push(`- **impact:** ${f.impact || '—'}`);
  if (f.retest) L.push(`- **live revalidation${f.verdict ? ` (${f.verdict})` : ''}:**${fenced(f.retest)}`);
  // The retest block already states how it was validated, so only ask for a separate
  // validation line when there is no retest to stand in for it.
  if (f.validation || !f.retest) L.push(`- **validation:** ${f.validation || '—'}`);
  // The revalidation agent's `reason` IS the false-positive analysis (which 7Q questions the
  // finding passed and why), so use it when the specialist did not write its own checks.
  L.push(`- **false-positive checks:** ${f.falsePositiveChecks || f.false_positive_checks || f.verdictReason || '—'}`);
  return `${L.join('\n')}\n`;
};

let md = `# Hunt report — ${target}

_Generated ${new Date().toISOString()} · merged from ${coverage.length} specialists · revalidation: ${validated ? `ON (${verdicts.size} verdicts)` : 'NOT RUN'}_

> **INTERNAL — do not send to the program.** This file reproduces specialist evidence verbatim, so
> it can contain unredacted third-party PII and live credentials captured during testing. The
> redacted, per-finding submission copies are in \`reports/\`. The raw capture here is the proof
> record.
>
> This warning used to be the framework's ENTIRE redaction story — it told the operator to redact
> and shipped nothing that could. There is now a tool, so use it rather than a hand-rolled grep:
>
> \`\`\`
> node report/redact-evidence.mjs --check <this directory>   # what would be masked
> node report/redact-evidence.mjs --apply <this directory>   # mask in place (.bak kept)
> \`\`\`
>
> \`net/send-as.mjs\` already masks credentials in \`evidence/http/\` at write time. The sweep above
> covers everything an agent wrote by hand, and it reports non-text files separately — a screenshot
> of a session cookie is still a leaked session cookie.

## Summary
- **Confirmed findings: ${confirmed.length}**  (critical ${bySev('critical')} · high ${bySev('high')} · medium ${bySev('medium')} · low ${bySev('low')} · info ${bySev('info')})
- Pending validation: ${pending.length}${live.filter(f => f.notRevalidated).length ? `\n- **${live.filter(f => f.notRevalidated).length} finding(s) claimed \`confirmed\` by their specialist but were never revalidated** — absent from \`validation/worklist.json\`. Demoted to pending; re-run the revalidation agent over them before submitting.` : ''}
- Ruled out as false positive: ${falsePositives.length}${validated ? '' : '  _(run Phase-7 revalidation to populate confirmed / false-positive)_'}
- Specialists run: ${coverage.length}
- Coverage debt: ${debt.total ? `**${debt.blind} area(s) NOT TESTED** · ${debt.partial} partial · ${debt.waived} waived — see below` : 'none — every stage completed and every job was accounted for'}${cappedCount ? `\n- Severity lowered to its class ceiling on ${cappedCount} finding(s): ${capNotes.map(n => `${n.title} (${n.from}→${n.to})`).join('; ')}` : ''}
${debt.trustworthyNegative ? '' : `
> **Read the coverage-debt table before treating this report as a clean bill of health.**
> ${debt.blind} area(s) were never observed, so "no findings" does not cover them.
`}

## Confirmed findings (submittable)
${confirmed.length ? confirmed.map(fmt).join('\n') : '_None confirmed. Either the target is clean on the tested surface, or confirmed-grade proof was not achieved — see pending below._'}

## Pending validation (NOT submittable until confirmed)
${pending.length ? pending.map(f => `- **[${f.severity}/${f.confidence}]** ${f.title || f.class} — \`${f.method || 'GET'} ${f.path || ''}\`${f.param ? ` \`${f.param}\`` : ''} · needs: ${f.validation || 'confirmation'} (${f.specialist})`).join('\n') : '_None._'}

## Ruled out as false positive (${falsePositives.length})
${falsePositives.length ? falsePositives.map(f => `- **[${f.severity}]** ${f.title || f.class} — \`${f.method || 'GET'} ${f.path || ''}\`${f.param ? ` \`${f.param}\`` : ''} · ${f.verdictReason || 'failed revalidation'} (${f.specialist})`).join('\n') : (validated ? '_None — every finding survived revalidation._' : '_Revalidation not run yet._')}

${renderCoverageDebtMd(debt)}
## Coverage (what was tested)
| specialist | findings | jobs tested / total | no-signal | routed elsewhere |
|---|---|---|---|---|
${coverage.sort((a, b) => (b.findings || 0) - (a.findings || 0)).map(c => {
  const routed = (c.routedElsewhere || []).map(r => typeof r === 'string' ? r : `${r.jobs || r.job || '?'} → ${r.routeTo || '?'}`).join('; ') || '—';
  return `| ${c.specialist} | ${c.findings} | ${c.jobsTested ?? '?'} / ${c.jobsTotal ?? '?'} | ${c.noSignal ?? '?'} | ${routed} |`;
}).join('\n')}

---
_Triage rule: only CONFIRMED findings are submittable. ${validated ? 'Confirmed = survived the independent revalidation agent. ' : 'Run Phase-7 revalidation (validate-findings.mjs → revalidation agent → re-merge) to separate real from false-positive. '}Pending items still need their named validation step._
`;

writeFileSync(path.join(DIR, 'report.md'), md);
writeFileSync(path.join(DIR, 'report.json'), JSON.stringify({ target, generatedAt: new Date().toISOString(), revalidated: validated, confirmed, pending, falsePositives, coverage, coverageDebt: debt, severityCaps: capNotes }, null, 2));

console.log(`[merge-findings] ${DIR}`);
console.log(`  revalidation: ${validated ? `ON (${verdicts.size} verdicts)` : 'not run'}`);
console.log(`  confirmed: ${confirmed.length} (crit ${bySev('critical')} / high ${bySev('high')} / med ${bySev('medium')} / low ${bySev('low')} / info ${bySev('info')})`);
console.log(`  pending  : ${pending.length}   ·   false-positive: ${falsePositives.length}   ·   specialists: ${coverage.length}`);
if (excludedCount) console.log(`  excluded : ${excludedCount} finding(s) dropped (out-of-scope classes per scope.md)`);
if (cappedCount) {
  console.log(`  severity : ${cappedCount} finding(s) capped at their class ceiling`);
  for (const n of capNotes.slice(0, 8)) console.log(`      ${n.from} -> ${n.to}  ${n.title}`);
}
console.log(`  ${coverageDebtLine(debt)}`);
if (!debt.trustworthyNegative) {
  console.log(`  ⚠ ${debt.blind} area(s) were NEVER OBSERVED — a "no findings" conclusion does not cover them:`);
  for (const i of debt.items.filter(x => x.severity === 'blind').slice(0, 6)) console.log(`      ${i.scope}: ${i.kind}`);
}
console.log(`  wrote: report.md + report.json`);
