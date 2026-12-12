#!/usr/bin/env node
/**
 * validate-findings.mjs — Phase 7 prep: assemble EVERY specialist's findings into one
 * worklist for the independent revalidation agent.
 *
 * Runs as a BARRIER: only after all specialist agents have finished and written their
 * out/<host>/findings/<vuln>.json files.
 *
 * Reads  out/<host>/findings/*.json
 * Writes out/<host>/validation/worklist.json   (every finding, with a stable fid)
 *        out/<host>/validation/briefing.md      (the revalidation agent's prompt)
 *
 * The revalidation agent then re-tests each finding INDEPENDENTLY (tries to DISPROVE it),
 * and writes out/<host>/validation/verdicts.json = [{fid, verdict, severity?, reason, retest}].
 * merge-findings.mjs then gates the report on those verdicts.
 *
 * Usage:  node hunt/validate-findings.mjs out/<host>
 */
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { resolvePreamble } from '../lib/engagement-docs.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node hunt/validate-findings.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'findings'))) DIR = path.resolve(OUTROOT, arg);
const FINDDIR = path.join(DIR, 'findings');
if (!existsSync(FINDDIR)) { console.error(`no findings/ in ${DIR} — run the specialists first`); process.exit(1); }
const VALDIR = path.join(DIR, 'validation');
mkdirSync(VALDIR, { recursive: true });

export const fidOf = (f, spec) => createHash('sha1').update(`${spec}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);

let target = path.basename(DIR);
const items = [];
for (const file of readdirSync(FINDDIR).filter(f => f.endsWith('.json'))) {
  let d; try { d = JSON.parse(readFileSync(path.join(FINDDIR, file), 'utf8')); } catch { continue; }
  const spec = d.specialist || file.replace(/\.json$/, '');
  target = d.target || target;
  for (const f of (d.findings || [])) items.push({
    fid: fidOf(f, spec), specialist: spec, class: f.class || '', severity: (f.severity || 'info'),
    claimedConfidence: f.confidence || 'needs-validation',
    method: f.method || 'GET', path: f.path || '', param: f.param || null,
    title: f.title || '', oracle: f.oracle || '', reproduction: f.reproduction || '', impact: f.impact || '', jobRef: f.jobRef || '',
  });
}
// ── incremental mode (--unverified-only) ─────────────────────────────────────────
// The worklist is normally built once, as a barrier before the revalidation agent runs.
// But a specialist that finishes AFTER that point has findings with no verdict, and
// hunt.mjs only called this script while verdicts.json was absent — so those findings
// were never re-offered and merge-findings demoted them to needs-validation forever.
// A real finding then sits in an appendix and is never confirmed. With this flag we
// emit only the findings that still lack a verdict, so the barrier can be re-opened
// for the late arrivals without re-testing everything that already has a verdict.
const UNVERIFIED_ONLY = process.argv.includes('--unverified-only');
let emit = items;
if (UNVERIFIED_ONLY) {
  const verdictFids = new Set();
  const VF = path.join(VALDIR, 'verdicts.json');
  if (existsSync(VF)) {
    try {
      const v = JSON.parse(readFileSync(VF, 'utf8'));
      for (const r of (Array.isArray(v) ? v : v.verdicts || [])) if (r && r.fid) verdictFids.add(r.fid);
    } catch (e) { console.error(`  bad verdicts.json: ${e.message} — treating all findings as unverified`); }
  }
  emit = items.filter(i => !verdictFids.has(i.fid));
  if (!emit.length) {
    console.log(`[validate-findings] every finding already has a verdict (${items.length} total) — nothing to re-offer.`);
    process.exit(4);   // 4 = nothing to do, distinct from 1 = usage/no findings
  }
  console.log(`[validate-findings] incremental: ${emit.length} of ${items.length} finding(s) still lack a verdict.`);
}
const items_ = emit;
writeFileSync(path.join(VALDIR, 'worklist.json'), JSON.stringify({ target, generatedAt: new Date().toISOString(), incremental: UNVERIFIED_ONLY, count: items_.length, findings: items_ }, null, 2));

const bySev = s => items_.filter(i => i.severity === s).length;
// The revalidation agent re-SENDS every finding's request. It is the last brief that may be
// unaware of an engagement prohibition — see lib/preamble.mjs for the incident where it was.
const { text: PREAMBLE, sources: preambleSources } = resolvePreamble({ OUTROOT, DIR });
if (PREAMBLE) console.log(`  preamble: ${preambleSources.join(', ')} → prepended to the revalidation briefing`);
else console.log(`  note: no preamble.md found — the revalidation briefing carries no engagement-wide rules.`);

const briefing = `# Revalidation briefing — ${target}
${PREAMBLE}
> ${items_.length} findings from ${new Set(items_.map(i => i.specialist)).size} specialists to re-check.
> You are the INDEPENDENT REVALIDATION agent. You did NOT find these — your job is to try to DISPROVE each one.
> A finding survives only if YOU can reproduce it fresh. Default suspicion: false positive until re-proven.

## Load your method
Invoke **triage-validation** (the 7-Question Gate, always-rejected list, pre-submission gates) and,
for each finding, the relevant **hunt-<class>** skill for its class-specific false-positive rules.

## For EACH finding in validation/worklist.json
1. **Re-test fresh — do not trust the prior response.** Re-send the request yourself (use \`send-as.mjs\`
   for access-control/IDOR with the right role; a direct request for the rest). Capture the real response now.
2. **Apply the class false-positive gate**, e.g.:
   - access-control / idor: a 2xx only counts if the body is the REAL protected/owner data — not a generic
     shell, empty list, redacted fields, or an in-body "access denied" with 200. Compare to a control (your own account).
   - sqli: the error/timing must reproduce vs a benign control, not be a one-off.
   - xss: must actually EXECUTE (not merely reflect). ssrf: an OOB callback must actually arrive (no callback = FP).
   - open-redirect: must actually redirect off-domain. source-leak: the secret must be live/valid, not a placeholder.
3. **Run the triage-validation 7-Question Gate.** One wrong answer → false-positive.
4. **Verdict** — write to validation/verdicts.json (one object per finding):
   \`{ "fid": "<from worklist>", "verdict": "confirmed" | "false-positive" | "inconclusive",
      "severity": "<corrected severity if confirmed>", "reason": "<why>", "retest": "<what you sent + got>" }\`
   - **confirmed** = you reproduced it and it passes the gate (submittable).
   - **false-positive** = you could not reproduce it, or it fails the gate (the #1 case — do not be shy).
   - **inconclusive** = needs a manual step you can't take here (e.g. real destructive action, external OOB infra).
   - **browser-confirmed** = the finding was originally confirmed via browser (Playwright) but cannot be
     reproduced via curl because the endpoint requires a CSRF token, browser-set header, or JS-mediated auth.
     Use this verdict when the specialist's reproduction includes browser evidence (Playwright MCP, DOM queries,
     browser navigation) and you can confirm the GET endpoints in the same flow work, but the POST endpoints
     specifically fail with "invalid csrf token" via curl. This is NOT inconclusive — it is a real finding
     blocked only by the revalidation method, not by the target.
5. Do NOT edit the specialists' findings files. Only write verdicts.json. Be adversarial and honest — a
   dropped false positive is a WIN (it protects the submission's validity ratio).

Severity spread claimed: critical ${bySev('critical')} · high ${bySev('high')} · medium ${bySev('medium')} · low ${bySev('low')} · info ${bySev('info')}.
When done: \`revalidation: <confirmed>/<total> confirmed, <fp> false-positive, <inc> inconclusive\`.
`;
writeFileSync(path.join(VALDIR, 'briefing.md'), briefing);

console.log(`[validate-findings] ${VALDIR}`);
console.log(`  findings to revalidate: ${items_.length}  (crit ${bySev('critical')} / high ${bySev('high')} / med ${bySev('medium')} / low ${bySev('low')} / info ${bySev('info')})`);
console.log(`  wrote: validation/worklist.json + validation/briefing.md`);
console.log(`  next: launch ONE revalidation agent with validation/briefing.md → it writes validation/verdicts.json → then re-run merge-findings.mjs`);
