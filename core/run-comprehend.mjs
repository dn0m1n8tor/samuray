#!/usr/bin/env node
/**
 * run-comprehend.mjs — writes the brief for the ONE comprehension agent (hunt-comprehend).
 * Runs after feature-cluster.mjs, before dispatch. The agent reads the clustered feature map +
 * the actual JS/specs/traffic that collect already saved, works out each feature's PURPOSE and
 * INVARIANTS, and derives ABUSE CASES (hypotheses) that downstream specialists will test.
 *
 * Reads  out/<host>/features/_clusters.json
 * Writes out/<host>/briefings/_comprehend.md     (the agent prompt)
 *   — the agent then writes out/<host>/features/feature-model.json
 *
 * Usage: node core/run-comprehend.mjs <host-dir>
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import path from 'node:path';
import { resolvePreamble, resolveKnowledge } from '../lib/engagement-docs.mjs';

const rel = process.argv[2];
if (!rel) { console.error('usage: node core/run-comprehend.mjs <host-dir>'); process.exit(1); }
const DIR = path.resolve(rel);
const siteKey = path.basename(DIR);
const CL = path.join(DIR, 'features', '_clusters.json');
if (!existsSync(CL)) { console.log('[run-comprehend] no features/_clusters.json — nothing to brief (gate skipped it).'); process.exit(0); }
const clusters = JSON.parse(readFileSync(CL, 'utf8'));
mkdirSync(path.join(DIR, 'briefings'), { recursive: true });

const deep = clusters.features.filter(f => f.deep);
const facts = clusters.features.filter(f => !f.deep);
const featRow = (f) => `- **${f.id}**${f.name && f.name !== f.id ? ` — “${f.name}”` : ''}  ·  score ${f.score}  ·  assets: ${f.assets.join(', ') || '—'}
  - endpoints: ${f.endpoints.slice(0, 10).map(e => `${e.method} ${e.path}${e.param ? ' ?' + e.param : ''}`).join(' · ')}${f.endpoints.length > 10 ? ` … (+${f.endpoints.length - 10})` : ''}
  - params: ${f.params.slice(0, 12).join(', ') || '—'}${(f.flow && f.flow.length) ? `\n  - observed flow: ${f.flow.join(' → ')}` : ''}${f.spec_ops.length ? `\n  - spec ops: ${f.spec_ops.join(', ')}` : ''}${f.roles_seen.length ? `\n  - roles seen: ${f.roles_seen.join(', ')}` : ''}${f.js_refs.length ? `\n  - JS: ${f.js_refs.join(', ')}` : ''}`;

// knowledge.md lives beside scope.md in the engagement dir — resolved along the engagement → host
// chain, not from DIR alone (DIR is the per-host OUTPUT dir, so the operator's file was unread).
const OUTROOT_ = process.env.OUTROOT || path.resolve(DIR, '..');
const { text: knowledge, sources: kbSources } = resolveKnowledge({ OUTROOT: OUTROOT_, DIR });
if (knowledge) console.log(`[run-comprehend] loaded knowledge.md from ${kbSources.join(', ')} (${knowledge.length} chars)`);
else console.log(`[run-comprehend] no knowledge.md found (looked beside scope.md, in ${OUTROOT_}, and in the host dir)`);
const { text: PREAMBLE, sources: preambleSources } = resolvePreamble({ OUTROOT: OUTROOT_, DIR });
if (PREAMBLE) console.log(`[run-comprehend] preamble: ${preambleSources.join(', ')} → prepended to the comprehension brief`);

const brief = `# Comprehension brief — understand the features, then model abuse
${PREAMBLE}
> Target: **${clusters.target}**   ·   ${clusters.features.length} features (${deep.length} to deep-read)
> You are the ONE comprehension agent. You do NOT test anything. Your job is to understand what each
> feature is for and what must always be true, then hand that context to the vulnerability specialists.
${knowledge ? `
## Target knowledge base (provided by the operator)
The following intelligence was gathered about the target. Use it to inform your understanding of the
technology stack, architecture, authentication mechanisms, and attack surface. Factor it into your
invariants and abuse cases — e.g. if the backend is Go/gRPC, consider deserialization and type-confusion
angles; if cert pinning is used on mobile, note that for mobile specialists; if specific auth mechanisms
(2FA, Passkeys, HMAC) are mentioned, model their bypass scenarios.

${knowledge}

---` : ''}

## What to produce
Write \`${path.relative(process.cwd(), path.join(DIR, 'features', 'feature-model.json')).replace(/\\/g, '/')}\` — a JSON array, one object per feature (schema below).

## How to understand a feature (use what collect already saved — do NOT re-crawl)
For each feature, read the evidence on disk under \`out/${siteKey}/\`:
- **\`maps/\`** (reconstructed source — real function names/comments) and **\`js/\`** (raw chunks): the client logic, call sequences, client-side validation, hidden params, signed-token formats, role checks.
- **\`specs/\`** (OpenAPI/GraphQL): the devs' own operation names + param descriptions = stated intent.
- **\`pages/\`** (HTML): button/form labels = human-readable purpose.
- **\`traffic.json\`**: the real request/response **sequence** the client runs (multi-step flows).
- **\`access-matrix.json\` / \`surface-diff.json\`**: who is *supposed* to reach each endpoint (actors + half your invariants).

**Deep-read the JS for these ${deep.length} features** (highest value):
${deep.map(featRow).join('\n') || '- (none)'}

**Facts-only for the rest** (reason from the cluster data; skim JS only if cheap):
${facts.map(f => `- **${f.id}** (score ${f.score}, ${f.assets.join('/') || '—'}) — ${f.endpoints.slice(0, 5).map(e => `${e.method} ${e.path}`).join(' · ')}`).join('\n') || '- (none)'}

## Per-feature schema
\`\`\`jsonc
{
  "feature": "account/email",
  "purpose": "what the feature is for, in one line",
  "actors": ["owner"],                 // who is SUPPOSED to use it
  "inputs": ["new_email","current_password","otp"],
  "flow": ["request change","email OTP","confirm","email swapped"],
  "invariants": ["only the owner can trigger it","OTP must bind to this user+new email","old email is notified"],
  "assets_at_stake": ["account takeover","PII"],
  "client_logic": ["OTP checked in JS before submit","state in a signed token"],
  "endpoints": ["POST /account/email/request","POST /account/email/confirm"],
  "abuse_cases": [
    { "idea": "confirm email change with the OTP field omitted — does the server re-check?",
      "endpoint": "POST /account/email/confirm",     // the ONE request that would break the invariant
      "class": "business-logic",                      // primary class
      "maps_to": ["hunt-business-logic","hunt-mfa-bypass"],  // specialists that should test it
      "oracle": "email changes without a valid OTP" }
  ]
}
\`\`\`

## Rules (non-negotiable)
- **Abuse cases are HYPOTHESES, not findings.** You are not testing — you are giving specialists leads
  to verify. Each needs a concrete \`endpoint\` and a clear \`oracle\` (how you'd know the invariant broke).
- **Ground every claim in the evidence.** If the JS/spec/traffic doesn't show it, don't assert it —
  say "unknown". Never invent endpoints, params, or flows. A thin model is better than a fictional one.
- **Prefer invariant-violations** (business-logic, IDOR, access-control, race, mfa-bypass, oauth) —
  the complex bugs the per-parameter specialists miss without context.
- Route each abuse case to the right specialist(s) in \`maps_to\` so dispatch can hand it off.

## Report back
One line: \`comprehend: <N> features modelled, <M> abuse cases (by class)\`.
`;

writeFileSync(path.join(DIR, 'briefings', '_comprehend.md'), brief);
console.log(`[run-comprehend] wrote briefings/_comprehend.md (${deep.length} deep / ${clusters.features.length} features) → agent writes features/feature-model.json`);
