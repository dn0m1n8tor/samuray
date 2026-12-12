#!/usr/bin/env node
/**
 * rollup.mjs — engagement-level report. Aggregates every target's confirmed findings into ONE
 * ranked, cross-host-deduped document: the thing you actually submit / review. The same bug on many
 * subdomains (shared framework) collapses to a single entry listing all affected hosts.
 *
 * Reads  out/<target>/report.json  (for every target)
 * Writes out/REPORT.md  +  out/REPORT.json
 *
 * Usage:  node report/rollup.mjs            (OUTROOT=out by default)
 */
import { readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { scopeMatcher } from '../lib/scopefile.mjs';
import { collectRelatedDomains, relatedDomainsSection } from '../lib/related-domains.mjs';

const OUTROOT = process.env.OUTROOT || process.argv[2] || 'out';
if (!existsSync(OUTROOT)) { console.error(`no ${OUTROOT}/ — run the pipeline first`); process.exit(1); }
const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const norm = (s) => String(s ?? '').trim().toLowerCase();
const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

// gather confirmed findings from every target
const targets = readdirSync(OUTROOT, { withFileTypes: true })
  .filter(d => d.isDirectory() && !d.name.startsWith('_'))
  .map(d => d.name);

const groups = new Map();   // dedup key → { ...finding, hosts:Set, count }
let totalConfirmed = 0, targetsWithFindings = 0, scanned = 0;
// Coverage debt per target. The engagement report is the document someone reads to decide whether
// the assessment was any good, so "3 findings across 12 targets" must not hide that 4 of those
// targets were never actually reached. A host that produced no report.json at all is the worst
// case of this — it is invisible in every tally below unless we count it here.
const debtByTarget = [];
const noReport = [];
for (const t of targets) {
  const rep = rj(path.join(OUTROOT, t, 'report.json'));
  if (!rep) { noReport.push(t); continue; }
  scanned++;
  const d = rep.coverageDebt;
  if (d && d.total) debtByTarget.push({ target: t, ...d });
  const confirmed = rep.confirmed || [];
  if (confirmed.length) targetsWithFindings++;
  for (const f of confirmed) {
    totalConfirmed++;
    // cross-host dedup: same method+class+path+param+title = one systemic issue across hosts
    const key = `${norm(f.method || 'GET')}|${norm(f.class || f.specialist)}|${norm(f.path)}|${norm(f.param)}|${norm(f.title)}`;
    const g = groups.get(key) || { ...f, hosts: new Set(), instances: [] };
    g.hosts.add(t);
    g.instances.push({ host: t, ...f });
    if ((SEV_RANK[norm(f.severity)] || 0) > (SEV_RANK[norm(g.severity)] || 0)) g.severity = f.severity;
    if (f.reproduction && (!g.reproduction || f.reproduction.length > g.reproduction.length)) g.reproduction = f.reproduction;
    if (f.impact && (!g.impact || f.impact.length > g.impact.length)) g.impact = f.impact;
    if (f.oracle && (!g.oracle || f.oracle.length > g.oracle.length)) g.oracle = f.oracle;
    groups.set(key, g);
  }
}

const findings = [...groups.values()].sort((a, b) =>
  (SEV_RANK[norm(b.severity)] || 0) - (SEV_RANK[norm(a.severity)] || 0) || b.hosts.size - a.hosts.size);
const fidOf = (f) => createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
const bySev = (s) => findings.filter(f => norm(f.severity) === s).length;

// ── REPORT.md ──
let md = `# Engagement report — ${path.basename(path.resolve(OUTROOT, '..'))}\n\n`;
md += `_Generated ${new Date().toISOString()} · ${scanned} target(s) scanned · ${targetsWithFindings} with findings_\n\n`;
md += `## Summary\n`;
md += `- **Unique confirmed findings: ${findings.length}**  (critical ${bySev('critical')} · high ${bySev('high')} · medium ${bySev('medium')} · low ${bySev('low')} · info ${bySev('info')})\n`;
md += `- Raw confirmed across all hosts: ${totalConfirmed} (deduped into ${findings.length} systemic issue(s))\n`;

// ── coverage debt roll-up ──
const blindTargets = debtByTarget.filter(d => !d.trustworthyNegative);
const totalBlind = debtByTarget.reduce((n, d) => n + (d.blind || 0), 0);
const totalPartial = debtByTarget.reduce((n, d) => n + (d.partial || 0), 0);
const totalWaived = debtByTarget.reduce((n, d) => n + (d.waived || 0), 0);
// `scanned` counts only targets that produced a report.json, so noReport targets are already
// outside it — subtracting them again would under-report the assessed count.
md += `- Coverage: ${scanned - blindTargets.length}/${scanned + noReport.length} target(s) fully assessed`;
md += (blindTargets.length || noReport.length)
  ? `  ·  **${blindTargets.length + noReport.length} with areas never observed**\n\n`
  : ` — no blind areas\n\n`;

if (noReport.length || blindTargets.length) {
  md += `## ⚠ Coverage debt — targets this engagement did NOT fully assess\n\n`;
  md += `A "no findings" result below covers only what was actually tested. These targets were not:\n\n`;
  md += `| target | state | detail |\n|---|---|---|\n`;
  for (const t of noReport) {
    md += `| \`${t}\` | **NO REPORT** | The stage never produced \`report.json\` — this target is entirely unassessed and is counted in no tally above. |\n`;
  }
  for (const d of blindTargets) {
    const worst = (d.items || []).filter(i => i.severity === 'blind').slice(0, 3)
      .map(i => `${i.scope}: ${String(i.detail).split('.')[0]}`).join('; ');
    md += `| \`${d.target}\` | ${d.blind} area(s) NOT TESTED | ${worst.replace(/\|/g, '\\|')} |\n`;
  }
  md += `\n_Across the engagement: ${totalBlind} never-observed · ${totalPartial} partial · ${totalWaived} deliberately waived. Per-target detail is in each \`out/<target>/report.md\`._\n\n`;
} else if (debtByTarget.length) {
  md += `_Coverage debt: ${totalPartial} partial · ${totalWaived} waived, no blind areas — negatives below are meaningful. See each target's report.md._\n\n`;
}

if (findings.length) {
  md += `| # | sev | finding | class | hosts |\n|---|---|---|---|---|\n`;
  findings.forEach((f, i) => { md += `| ${i + 1} | ${norm(f.severity)} | ${f.title || f.class} | ${f.class || ''} | ${f.hosts.size} |\n`; });
  md += `\n---\n\n`;
  findings.forEach((f, i) => {
    const fid = fidOf(f);
    md += `## ${i + 1}. [${norm(f.severity).toUpperCase()}] ${f.title || f.class}\n`;
    md += `- **class:** ${f.class || f.specialist || ''}  ·  **endpoint:** \`${f.method || 'GET'} ${f.path || ''}\`${f.param ? ` \`${f.param}\`` : ''}\n`;
    md += `- **affected hosts (${f.hosts.size}):** ${[...f.hosts].map(h => `\`${h}\``).join(', ')}\n`;
    if (f.impact) md += `- **impact:** ${f.impact}\n`;
    if (f.oracle) md += `- **proof:** ${f.oracle}\n`;
    if (f.reproduction) md += `- **reproduction:** ${f.reproduction}\n`;
    // write-reports.mjs names each file from the finding AS STORED in that host's report.json,
    // which carries no `host` key. rollup attaches `host` to every instance while grouping, so
    // hashing `inst` directly yields a different fid and every link here 404s - strip it back off.
    md += `- **write-ups:** ${f.instances.map(inst => `out/${inst.host}/reports/${fidOf({ ...inst, host: undefined })}.md`).join(' · ')}\n\n`;
  });
} else {
  md += (blindTargets.length || noReport.length)
    ? `_No confirmed findings across the ${scanned} assessed target(s) — but see the coverage-debt table above: ${blindTargets.length + noReport.length} target(s) had areas that were never observed, so this is NOT a clean bill of health for them._\n`
    : `_No confirmed findings across ${scanned} target(s). Every stage completed and every assigned job was accounted for, so this is a real negative result on the tested surface._\n`;
}
// ── Scope expansion candidates ──
// Several recon stages discover domains that are strong evidence of ownership but are out of
// scope, and each wrote to a file nothing read. On one engagement Phase A produced 219 "likely"
// org-owned roots beside 28 verified ones; those 219 are the best available answer to "what else
// do they own", and they only ever existed in a text file on a box that gets wiped.
// SCOPE_FILE is used to drop anything already in scope — an in-scope host is a target, not a
// question — and the section itself states plainly that nothing here was or should be tested.
const scopeFile = process.env.SCOPE_FILE || '';
let scopeFn = null;
if (scopeFile && existsSync(path.resolve(scopeFile))) {
  const m = scopeMatcher(path.resolve(scopeFile));
  if (!m.empty) scopeFn = m;
}
const related = collectRelatedDomains([OUTROOT, path.join(OUTROOT, '..')], { inScope: scopeFn });
md += relatedDomainsSection(related);

writeFileSync(path.join(OUTROOT, 'REPORT.md'), md);
writeFileSync(path.join(OUTROOT, 'REPORT.json'), JSON.stringify({
  generatedAt: new Date().toISOString(), targetsScanned: scanned, targetsWithFindings,
  uniqueFindings: findings.length, rawConfirmed: totalConfirmed,
  coverage: {
    targetsUnassessed: noReport,
    targetsWithBlindAreas: blindTargets.map(d => d.target),
    blind: totalBlind, partial: totalPartial, waived: totalWaived,
    perTarget: debtByTarget,
  },
  // Out of scope by definition, hence a separate key from `findings` — never submittable, and
  // never to be confused with something that was tested.
  scopeExpansionCandidates: {
    total: related.domains.length,
    byConfidence: related.byConfidence,
    sourceFiles: related.filesSeen,
    domains: related.domains,
  },
  findings: findings.map(f => ({ ...f, hosts: [...f.hosts], fid: fidOf(f) })),
}, null, 2));

console.log(`[rollup] ${OUTROOT}/REPORT.md`);
console.log(`  ${findings.length} unique confirmed finding(s) across ${targetsWithFindings}/${scanned} targets (from ${totalConfirmed} raw)`);
console.log(`  crit ${bySev('critical')} · high ${bySev('high')} · med ${bySev('medium')} · low ${bySev('low')} · info ${bySev('info')}`);
if (noReport.length || blindTargets.length) {
  console.log(`  ⚠ coverage debt: ${noReport.length} target(s) with NO report at all, ${blindTargets.length} with never-observed areas`);
  for (const t of noReport.slice(0, 8)) console.log(`      UNASSESSED  ${t}`);
  for (const d of blindTargets.slice(0, 8)) console.log(`      ${String(d.blind).padStart(2)} blind    ${d.target}`);
  console.log(`  → "no findings" does NOT cover those. See the coverage-debt table in REPORT.md.`);
} else if (debtByTarget.length) {
  console.log(`  coverage debt: ${totalPartial} partial · ${totalWaived} waived, no blind areas`);
} else {
  console.log(`  coverage: no debt recorded — every target fully assessed`);
}
if (related.domains.length) {
  const c = related.byConfidence;
  console.log(`  scope expansion: ${related.domains.length} out-of-scope domain(s) found — ${c.strong} strong · ${c.medium} medium · ${c.weak} weak evidence of ownership`);
  for (const d of related.domains.filter(x => x.confidence === 'strong').slice(0, 5)) {
    console.log(`      ${d.domain.padEnd(38)} ${d.why}`);
  }
  console.log(`  → NOT tested and not to be tested. Ask the program before anything there is touched.`);
} else if (related.filesSeen.length) {
  console.log(`  scope expansion: none — ${related.filesSeen.length} source file(s) read, all empty or already in scope`);
}
