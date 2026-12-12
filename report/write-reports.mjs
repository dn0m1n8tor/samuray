#!/usr/bin/env node
/**
 * write-reports.mjs — Phase 8 prep: scaffold one submittable report per CONFIRMED finding,
 * following REPORTING-FORMAT-TEMPLATE.md (field order + web adaptation).
 *
 * Reads  out/<host>/report.json      (confirmed findings, after revalidation)
 * Writes out/<host>/reports/<fid>.md (one scaffold per finding — pre-filled with known data)
 *        out/<host>/reports/_briefing.md  (the hunt-report agent's prompt + tone rules)
 *
 * The scaffold holds the facts (title, taxonomy, endpoint, steps, evidence). The hunt-report
 * AGENT then rewrites the prose in the professional register, sets the CVSS v4.0 vector, and
 * runs the pre-submission checklist. Only CONFIRMED findings are written (never pending/FP).
 *
 * Usage:  node report/write-reports.mjs out/<host>
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node report/write-reports.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'report.json'))) DIR = path.resolve(OUTROOT, arg);
const RJ = path.join(DIR, 'report.json');
if (!existsSync(RJ)) { console.error(`no report.json in ${DIR} — run merge-findings.mjs (after revalidation) first`); process.exit(1); }
const report = JSON.parse(readFileSync(RJ, 'utf8'));
const confirmed = report.confirmed || [];
const REPDIR = path.join(DIR, 'reports');
mkdirSync(REPDIR, { recursive: true });

// web vuln class → OWASP 2021 category + VRT-ish name + CWE
const TAX = {
  sqli: ['A03:2021 Injection', 'SQL Injection', 'CWE-89'],
  nosqli: ['A03:2021 Injection', 'NoSQL Injection', 'CWE-943'],
  'xss': ['A03:2021 Injection', 'Cross-Site Scripting (Reflected/Stored)', 'CWE-79'],
  'xss-reflected': ['A03:2021 Injection', 'Cross-Site Scripting (Reflected)', 'CWE-79'],
  'xss-dom': ['A03:2021 Injection', 'Cross-Site Scripting (DOM)', 'CWE-79'],
  dom: ['A03:2021 Injection', 'Cross-Site Scripting (DOM)', 'CWE-79'],
  ssti: ['A03:2021 Injection', 'Server-Side Template Injection', 'CWE-1336'],
  rce: ['A03:2021 Injection', 'Remote Code Execution', 'CWE-94'],
  lfi: ['A01:2021 Broken Access Control', 'Path Traversal / File Inclusion', 'CWE-22'],
  'path-traversal': ['A01:2021 Broken Access Control', 'Path Traversal', 'CWE-22'],
  xxe: ['A05:2021 Security Misconfiguration', 'XML External Entity (XXE)', 'CWE-611'],
  ldap: ['A03:2021 Injection', 'LDAP Injection', 'CWE-90'],
  idor: ['A01:2021 Broken Access Control', 'Insecure Direct Object Reference (IDOR/BOLA)', 'CWE-639'],
  'access-control': ['A01:2021 Broken Access Control', 'Broken Access Control / Privilege Escalation', 'CWE-862'],
  ssrf: ['A10:2021 Server-Side Request Forgery', 'Server-Side Request Forgery (SSRF)', 'CWE-918'],
  'open-redirect': ['A01:2021 Broken Access Control', 'Open Redirect', 'CWE-601'],
  csrf: ['A01:2021 Broken Access Control', 'Cross-Site Request Forgery', 'CWE-352'],
  cors: ['A05:2021 Security Misconfiguration', 'CORS Misconfiguration', 'CWE-942'],
  'auth-bypass': ['A07:2021 Identification and Authentication Failures', 'Authentication Bypass', 'CWE-287'],
  'jwt-crypto': ['A02:2021 Cryptographic Failures', 'JWT Signature/Crypto Forgery', 'CWE-347'],
  'business-logic': ['A04:2021 Insecure Design', 'Business Logic Error', 'CWE-840'],
  'source-leak': ['A05:2021 Security Misconfiguration', 'Sensitive Information Disclosure', 'CWE-200'],
  'host-header': ['A03:2021 Injection', 'Host Header Injection', 'CWE-644'],
  'cache-poison': ['A05:2021 Security Misconfiguration', 'Web Cache Poisoning', 'CWE-444'],
  'http-smuggling': ['A05:2021 Security Misconfiguration', 'HTTP Request Smuggling', 'CWE-444'],
};
const tax = (cls) => TAX[cls] || ['A05:2021 Security Misconfiguration', (cls || 'Web Vulnerability'), 'CWE-noinfo'];
const BAND = { critical: '9.0–10.0', high: '7.0–8.9', medium: '4.0–6.9', low: '0.1–3.9', info: 'no exploit path' };

const fidOf = (f) => createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);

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

// load raw HTTP captures for Burp-style evidence
function findHttpCapture(f) {
  const httpDir = path.join(DIR, 'evidence', 'http');
  if (!existsSync(httpDir)) return null;
  try {
    const files = readdirSync(httpDir).filter(fn => fn.endsWith('.json'));
    for (const fn of files) {
      const cap = JSON.parse(readFileSync(path.join(httpDir, fn), 'utf8'));
      if (f.path && cap.url) {
        try { if (new URL(cap.url).pathname === f.path && cap.method === (f.method || 'GET')) return cap; } catch {}
      }
    }
  } catch {}
  return null;
}

// platform-specific header fields
function platformFields(f, owasp, vrt, cwe) {
  const lines = [];
  if (platform === 'bugcrowd') {
    lines.push(`**Bugcrowd VRT:** ${vrt}`);
    lines.push(`**Bugcrowd severity:** ${f.severity ? f.severity.charAt(0).toUpperCase() + f.severity.slice(1) : 'Medium'} (P${f.severity === 'critical' ? '1' : f.severity === 'high' ? '2' : f.severity === 'medium' ? '3' : f.severity === 'low' ? '4' : '5'})`);
  }
  if (platform === 'intigriti') {
    lines.push(`**Intigriti severity:** ${f.severity ? f.severity.charAt(0).toUpperCase() + f.severity.slice(1) : 'Medium'}`);
    lines.push(`**Domain/asset:** ${f.host || report.target || '—'}`);
  }
  if (platform === 'hackerone') {
    lines.push(`**Weakness:** ${vrt} (${cwe})`);
    lines.push(`**Asset:** ${f.host || report.target || '—'}`);
  }
  return lines.length ? lines.join('\n') + '\n' : '';
}

const written = [];
for (const f of confirmed) {
  const [owasp, vrt, cwe] = tax(f.class);
  const fid = fidOf(f);
  const httpCap = findHttpCapture(f);
  const httpBlock = httpCap ? `
### Request
\`\`\`http
${httpCap.request}
\`\`\`

### Response
\`\`\`http
${httpCap.response.length > 3000 ? httpCap.response.slice(0, 3000) + '\n[... truncated ...]' : httpCap.response}
\`\`\`
` : `<!-- No raw HTTP capture found. Re-run the proving request with --capture flag:
     AUTHORIZED=1 node net/send-as.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} ${f.role || 'user'} ${f.method || 'GET'} <url> --capture -->`;

  const md = `# ${f.title || (vrt + ' in ' + (f.path || 'the application'))}

**Asset type:** Web Application
**Vulnerability type (OWASP):** ${owasp}
**VRT / CWE:** ${vrt} / ${cwe}
**CVE:** ${f.cve || '—'}
**CVSS v4.0:** \`<!-- AGENT: set all metrics; web is usually AV:N. e.g. AV:N/AC:L/AT:N/PR:?/UI:?/VC:?/VI:?/VA:?/SC:N/SI:N/SA:N -->\` → **<score> (${(f.severity || 'medium')[0].toUpperCase() + (f.severity || 'medium').slice(1)}, band ${BAND[f.severity] || '4.0–6.9'})**
**OWASP risk rating:** Likelihood <1–9> / Impact <1–9>
${platformFields(f, owasp, vrt, cwe)}
## Background
<!-- AGENT: 1–3 sentences on the WEAKNESS CLASS (${vrt}, ${cwe}), separate from this instance. Formal register. -->

## Description
<!-- AGENT: what we found, where, and why it matters. Formal "we". Forward-framed. End with the Affected endpoints block below. -->

**Affected endpoints:**

${f.method || 'GET'} ${f.path || '/'}${f.param ? `  (parameter: ${f.param})` : ''}

## Steps to reproduce
<!-- AGENT: rewrite as numbered manual steps with verbatim request/response in code blocks; no timestamps.
     After EACH step, embed the matching screenshot if it exists: ![Step N](../evidence/${fidOf(f)}-step-NN.png)
     Per-step screenshots: AUTHORIZED=1 node report/capture-evidence.mjs out/<host> ${fidOf(f)} --steps <steps.json> [role]
     Source material: -->
${f.reproduction ? '```text\n' + f.reproduction + '\n```' : '<!-- no reproduction captured — reconstruct from the finding -->'}
${(() => {
    const evDir = path.join(DIR, 'evidence');
    const stepShots = existsSync(evDir) ? readdirSync(evDir).filter(fn => fn.startsWith(fidOf(f) + '-step-') && fn.endsWith('.png')).sort() : [];
    if (stepShots.length) return stepShots.map(fn => `![${fn.replace('.png','')}](../evidence/${fn})`).join('\n');
    if (existsSync(path.join(DIR, 'evidence', fidOf(f) + '.png'))) return `\n![Evidence — reproduced in-browser${f.class ? ' (' + f.class + ')' : ''}](../evidence/${fidOf(f)}.png)\n`;
    return `\n<!-- Per-step: AUTHORIZED=1 node report/capture-evidence.mjs out/<host> ${fidOf(f)} --steps <steps.json> [role]\n     Single:   AUTHORIZED=1 node report/capture-evidence.mjs out/<host> ${fidOf(f)} ${f.method || 'GET'} <url> [role]\n     Embed ONLY if genuinely captured; never fabricate. -->`;
  })()}

## HTTP request / response (Burp-style evidence)
<!-- For Burp-style PNG screenshots: node report/render-burp.mjs out/<host> -->
${httpBlock}
${existsSync(path.join(DIR, 'evidence', fidOf(f) + '-burp-req.png'))
    ? `![Burp Suite — Request](../evidence/${fidOf(f)}-burp-req.png)\n` : ''}${existsSync(path.join(DIR, 'evidence', fidOf(f) + '-burp-res.png'))
    ? `![Burp Suite — Response](../evidence/${fidOf(f)}-burp-res.png)\n` : ''}

## Impact
<!-- AGENT: business impact, forward-framed. Source: -->
${f.impact || '<!-- state what the attacker achieves -->'}

## Remediation
<!-- AGENT: specific, polite, actionable fix for ${vrt}. -->

## CIA impact
- Confidentiality (<None/Low/High/Critical>): <one line>
- Integrity (<None/Low/High/Critical>): <one line>
- Availability (<None/Low/High/Critical>): <one line>

## Evidence
<!-- AGENT: the verbatim request/response that proves it. The in-browser screenshot is embedded above in Steps to reproduce (../evidence/${fidOf(f)}.png). NEVER fabricate or stage evidence. -->
- Oracle: ${f.oracle || '—'}
- Revalidation retest: ${f.retest || '—'}

## Test context
Tools: ${(f.tools || 'surface-mapper; send-as; manual request').toString()}
Platform: ${platform}

<!-- SOURCE FINDING (do not submit this block): class=${f.class} specialist=${f.specialist} confidence=${f.confidence} jobRef=${f.jobRef || '—'} -->
`;
  writeFileSync(path.join(REPDIR, fid + '.md'), md);
  written.push({ fid, file: `reports/${fid}.md`, title: f.title, severity: f.severity, class: f.class });
}

// agent briefing with the tone rules (the thing the user cares about most)
const briefing = `# Report-writer briefing — ${report.target || path.basename(DIR)}

${written.length} CONFIRMED findings scaffolded in reports/. Write each into a professional,
submittable report by filling the \`<!-- AGENT: ... -->\` sections. Load the **hunt-report** skill
and follow REPORTING-FORMAT-TEMPLATE.md exactly.

## TONE (non-negotiable)
- Formal, professional, third-person corporate register. Use **"we"** for the team ("we confirmed", "we retrieved"). NEVER "I".
- **No contractions** — "do not / is not / cannot / it is".
- **No casual idioms** ("keys to the kingdom", "grab", "open door", "soft spot").
- **Honesty is paramount.** Only state "we did X" where the evidence proves it. Proving an access *grant* is not the same as performing the action. Never fabricate or stage evidence or screenshots.
- **No half-pentesting hedges** — do not write "(not completed)", "exploitation not performed", "could not confirm". If a safe oracle proved the condition, state the condition and its impact factually; do not apologise for not detonating.
- **Forward-framed impact** — "An attacker is able to…", with the realistic exploitation path + CVE/CWE — not "could/may allow".

## Platform: ${platform}
${platform === 'bugcrowd' ? '- Each report includes **Bugcrowd VRT** category and **P1–P5 priority** — verify VRT matches the finding class.' : ''}${platform === 'intigriti' ? '- Each report includes **Intigriti severity** and **domain/asset** — verify these match the program scope.' : ''}${platform === 'hackerone' ? '- Each report includes **Weakness** (CWE-mapped) and **Asset** — verify these match HackerOne taxonomy.' : ''}
- Reports include a **HTTP request/response** section with **real Burp Suite screenshots** (not rendered lookalikes).
- Ensure **browser screenshots** are embedded next to each reproduction step (one per step).
- Request/response evidence MUST be captured from Burp Suite — use \`BURP_PROXY=127.0.0.1:8080\` when sending proving requests through \`send-as.mjs\`, then screenshot Burp.

## Evidence capture workflow
1. Send the proving request through Burp: \`BURP_PROXY=127.0.0.1:8080 AUTHORIZED=1 node net/send-as.mjs out/<host> <role> <METHOD> <url> --capture\`
2. Capture Burp window (request): \`node report/capture-burp.mjs out/<host> <fid> --request\`
3. Navigate Burp to the Response tab, capture: \`node report/capture-burp.mjs out/<host> <fid> --response\`
4. Browser screenshots per step: \`AUTHORIZED=1 node report/capture-evidence.mjs out/<host> <fid> --steps <steps.json> [role]\`
5. Generate final HTML report: \`node report/render-report.mjs out/<host>\`

## Per report
1. Fill Background (the class), Description (what/where/why + the Affected endpoints block), Steps (numbered, verbatim, code blocks), Impact (forward-framed), Remediation (specific/polite), CIA (3 lines).
2. Set the full CVSS v4.0 vector (all 11 metrics) so its score matches the severity band; web is usually AV:N.
3. Verify the HTTP request/response has a REAL Burp Suite screenshot — if missing, run the proving request through Burp and capture: \`node report/capture-burp.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} <fid> --request --response\`
4. Run the pre-submission checklist (§6 of the template): title = weakness + impact (no hedges), every claim evidenced, forward-framed, formal "we", vector set, remediation specific.
5. Leave the finding free of the SOURCE comment block.
6. Run: \`node report/report-quality-gate.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')}\` — checks all findings are submission-ready.

Findings: ${written.map(w => `\n- [${w.severity}] ${w.title} (${w.class}) → ${w.file}`).join('')}
`;
writeFileSync(path.join(REPDIR, '_briefing.md'), briefing);

console.log(`[write-reports] ${REPDIR}`);
console.log(`  confirmed findings scaffolded: ${written.length}`);
if (!written.length) console.log(`  (nothing confirmed — run revalidation + merge first, or there were no confirmed findings)`);
for (const w of written) console.log(`     [${w.severity}] ${w.file}  — ${w.title}`);
console.log(`  next: launch the hunt-report agent with reports/_briefing.md → it writes each report in professional tone`);
