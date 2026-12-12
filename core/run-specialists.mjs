#!/usr/bin/env node
/**
 * run-specialists.mjs — pipeline stage 4a: turn dispatcher job bundles into
 * per-vulnerability SPECIALIST BRIEFINGS (one agent per vuln class).
 *
 * Reads  out/<host>/jobs/<specialist>.json   (from dispatch.mjs)
 * Writes out/<host>/briefings/<specialist>.md  — a self-contained prompt for ONE
 *        subagent that loads the matching hunt-<vuln> skill and works that job list.
 *        + out/<host>/briefings/_plan.json     — the spawn plan (specialists, counts, budgets)
 *
 * This script does NOT touch the target. It only prepares the work packages.
 * The actual "agent per vulnerability" is a Claude subagent (Agent tool) launched
 * with the briefing as its prompt — see the hunt-run skill for the loop.
 *
 * Usage:  node core/run-specialists.mjs out/<host>
 * Env:    DEEP_SCORE(12)  MAX_DEEP(40)  AUTHORIZED(0)
 *         - DEEP_SCORE: jobs at/above this score (or basis CONFIRMED/signal-weak) get DEEP testing
 *         - MAX_DEEP:   hard cap on deep-tested jobs per specialist (rest are probe-only)
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { parseChecklist } from '../lib/checklist.mjs';
import { signalsFor } from '../lib/signal.mjs';
import { resolvePreamble, resolveKnowledge } from '../lib/engagement-docs.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node core/run-specialists.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'jobs'))) DIR = path.resolve(OUTROOT, arg);
const JOBSDIR = path.join(DIR, 'jobs');
if (!existsSync(JOBSDIR)) { console.error('no jobs/ in ' + DIR + ' — run dispatch.mjs first'); process.exit(1); }
const BRIEFDIR = path.join(DIR, 'briefings');
// Per-specialist scratch (F12). Created up front so a specialist never has to mkdir -p a shared
// path and never finds another specialist's leftover script sitting where its own should go.
const SCRATCHROOT = path.join(DIR, 'scratch');
const FINDDIR = path.join(DIR, 'findings');
mkdirSync(BRIEFDIR, { recursive: true });

const DEEP_SCORE = Number(process.env.DEEP_SCORE || 12);
const MAX_DEEP = Number(process.env.MAX_DEEP || 40);
const AUTHORIZED = process.env.AUTHORIZED === '1';
const PARALLEL = Number(process.env.PARALLEL || process.env.WAVE_SIZE || 3);
const WAVE_SIZE = PARALLEL;   // back-compat alias
const FORCE = process.env.FORCE === '1';                // re-run specialists even if findings already exist
const CHECKLIST_UNVERIFIED = process.env.CHECKLIST_UNVERIFIED === '1';   // item 9: spec/wayback-only params get a checklist line only when asked
// value tiers for wave ordering (highest-impact classes go first, so a short budget still gets them)
const VALUE = { rce: 3, sqli: 3, ssrf: 3, idor: 3, 'access-control': 3, 'auth-bypass': 3, deserialization: 3, ssti: 3, xxe: 3, 'jwt-crypto': 3, nosqli: 3, 'race-condition': 3, oauth: 3, saml: 3, 'mfa-bypass': 3, ato: 3, 'api-misconfig': 3, 'forgot-password': 3, lfi: 2, xss: 2, dom: 2, 'business-logic': 2, 'open-redirect': 2, csrf: 2, 'file-upload': 2, graphql: 2, 'fintech-graphql': 2, 'host-header': 2, 'http-smuggling': 2, 'cache-poison': 2, 'source-leak': 2, 'shadow-api': 2, 'prototype-pollution': 2, websocket: 2, grpc: 2, nextjs: 2, springboot: 2, laravel: 2, aspnet: 2, sharepoint: 2, k8s: 2, 'llm-ai': 2, 'mobile-backend': 2, 'android-client': 2, 'ios-client': 2, 'cloud-misconfig': 2, 'spa-api': 1, nodejs: 1, 'html-injection': 1, 'captcha-bypass': 1, cicd: 2, ldap: 2, 'ntlm-info': 1, 'rag-vector': 2, 'exceptional-conditions': 1, 'tls-network': 0, misc: 0, cors: 1, clickjacking: 1, session: 1, 'brute-force': 1 };
const valueOf = (spec) => VALUE[spec.replace(/^hunt-/, '')] ?? 1;

const BASIS_RANK = { CONFIRMED: 3, 'signal-weak': 2, note: 2, prior: 1, coverage: 0 };
const isDeep = (j) => j.basis === 'CONFIRMED' || j.basis === 'signal-weak' || (j.score || 0) >= DEEP_SCORE;

const files = readdirSync(JOBSDIR).filter(f => f.endsWith('.json'));
const plan = [];
// WAF status for this target (from analyze.mjs) → tell specialists blocks are NOT "clean"
let wafLine = '';
try { const a = JSON.parse(readFileSync(path.join(DIR, 'analysis.json'), 'utf8')); const w = a.waf || {}; if ((w.vendors && w.vendors.length) || w.blocks) wafLine = `\n## ⚠ WAF present (${(w.vendors || []).join(', ') || 'signals'}${w.blocks ? `, ${w.blocks} blocked responses` : ''})\nA blocked response (403/406/429/challenge/CAPTCHA) is **NOT** a clean result. If a payload is blocked: try your skill's bypass/encoding variants; if still blocked, mark that checklist item **\`[~] blocked: WAF\`** with the status. **Never** record a WAF block as no-signal or tested-clean.\n`; } catch {}
// Captured auth session (from step-0 bootstrap) → tell browser-based specialists to reuse it so
// they test authenticated without logging in again.
let sessLine = '';
try {
  const OUTROOT = process.env.OUTROOT || 'out';
  const credsDir = path.resolve(OUTROOT, '_creds');
  const sfiles = existsSync(credsDir) ? readdirSync(credsDir).filter(f => /^session-.+\.json$/.test(f)) : [];
  if (sfiles.length) {
    const pick = sfiles.find(f => /session-user\.json$/i.test(f)) || sfiles[0];
    const role = pick.replace(/^session-|\.json$/g, '').replace(/@.*$/, '');
    const rel = path.relative(process.cwd(), path.join(credsDir, pick)).replace(/\\/g, '/');
    sessLine = `\n## Authenticated session available (role \`${role}\`)\nA captured browser session exists at \`${rel}\`. If you drive a browser, load it first with the\nPlaywright MCP (\`browser_set_storage_state\` using that file) so you test **logged-in** — don't log in\nagain. For raw HTTP, send its cookies as the \`Cookie\` header. Other roles: \`${sfiles.join('`, `')}\`.\n`;
  }
} catch {}

// Feature model (from the comprehension agent) → a per-specialist "Feature context" block.
// Additive only: it gives the specialist business leads (purpose + invariants + abuse cases mapped
// to it) to verify. It never removes jobs; the checklist + coverage gate are unchanged.
let FM = null;
try { const fm = JSON.parse(readFileSync(path.join(DIR, 'features', 'feature-model.json'), 'utf8')); FM = Array.isArray(fm) ? fm : (fm.features || []); } catch {}
function featBlock(specialist) {
  if (!FM || !FM.length) return '';
  const cls = specialist.replace(/^hunt-/, '');
  const rel2 = FM.filter(f => (f.abuse_cases || []).some(a => (a.maps_to || []).includes(specialist) || a.class === cls));
  if (!rel2.length) return '';
  const lines = rel2.slice(0, 6).map(f => {
    const cases = (f.abuse_cases || []).filter(a => (a.maps_to || []).includes(specialist) || a.class === cls);
    return `- **${f.feature || f.id}** — ${f.purpose || ''}\n  - invariants: ${(f.invariants || []).join(' · ') || '—'}\n  - try: ${cases.map(a => `${a.endpoint ? a.endpoint + ' — ' : ''}${a.idea}${a.oracle ? ` (oracle: ${a.oracle})` : ''}`).join('\n         ')}`;
  });
  return `\n## Feature context (from comprehension — the business logic to exploit)\nLEADS to verify (hypotheses), not facts. They tell you what each feature is FOR and what MUST stay\ntrue; your job is to prove the server lets you break it. Each maps to a checklist item above.\n${lines.join('\n')}\n`;
}

// Knowledge base — operator-provided target intelligence, filtered per specialist.
// Resolved along the engagement → host chain (NOT just DIR, the per-host output dir: engagements
// write knowledge.md beside scope.md, and looking only in DIR meant it was never read).
const { text: fullKnowledge, sources: kbSources } = resolveKnowledge({ OUTROOT, DIR });
if (fullKnowledge) console.error(`  knowledge: ${kbSources.join(', ')} (${fullKnowledge.length} chars, filtered per specialist)`);

// ── engagement safety preamble (F11) ─────────────────────────────────────────────────────────
// knowledge.md is filtered per specialist by keyword, so a rule that must reach EVERY specialist
// has nowhere to live there. Resolution lives in lib/engagement-docs.mjs because the specialist briefs
// are not the only briefs — validate-findings writes the revalidation agent's prompt and must
// carry the same rules. See that file for the incident this prevents.
const { text: PREAMBLE, sources: preambleSources } = resolvePreamble({ OUTROOT, DIR });
if (!PREAMBLE) console.error(`  note: no preamble.md found (looked beside scope.md, in ${OUTROOT}, and in the host dir) — briefings carry no engagement-wide safety rules.`);
else console.error(`  preamble: ${preambleSources.join(', ')} → prepended to every briefing`);

const KB_RELEVANCE = {
  'hunt-idor':             ['api', 'backend', 'auth', 'database', 'endpoint', 'graphql', 'rest', 'role', 'permission'],
  'hunt-access-control':   ['api', 'backend', 'auth', 'role', 'permission', 'admin', 'endpoint', 'session', 'jwt', 'token'],
  'hunt-xss':              ['frontend', 'web', 'framework', 'react', 'angular', 'vue', 'csp', 'sanitiz', 'template'],
  'hunt-dom':              ['frontend', 'web', 'javascript', 'react', 'angular', 'vue', 'dom', 'client'],
  'hunt-sqli':             ['backend', 'database', 'sql', 'mysql', 'postgres', 'rds', 'oracle', 'api', 'graphql'],
  'hunt-nosqli':           ['backend', 'database', 'mongo', 'nosql', 'dynamo', 'api', 'graphql'],
  'hunt-ssrf':             ['backend', 'infra', 'aws', 'cloud', 'kubernetes', 'eks', 'docker', 'api', 'internal'],
  'hunt-rce':              ['backend', 'infra', 'aws', 'cloud', 'kubernetes', 'server', 'language', 'framework', 'deserializ'],
  'hunt-auth-bypass':      ['auth', 'login', '2fa', 'mfa', 'passkey', 'hmac', 'sso', 'oauth', 'session', 'jwt', 'token', 'otp'],
  'hunt-business-logic':   ['api', 'feature', 'payment', 'checkout', 'auth', 'flow', 'rate', 'limit', 'quirk'],
  'hunt-jwt-crypto':       ['jwt', 'token', 'hmac', 'auth', 'session', 'api', 'key', 'sign'],
  'hunt-android-client':   ['android', 'mobile', 'kotlin', 'java', 'apk', 'cert', 'pin', 'deep.?link', 'webview', 'intent'],
  'hunt-ios-client':       ['ios', 'mobile', 'swift', 'xcode', 'cert', 'pin', 'deep.?link', 'webview', 'scheme'],
  'hunt-mobile-backend':   ['mobile', 'api', 'backend', 'android', 'ios', 'endpoint', 'auth', 'token', 'hmac'],
  'hunt-graphql':          ['graphql', 'api', 'query', 'mutation', 'schema', 'introspect'],
  'hunt-file-upload':      ['upload', 'file', 's3', 'bucket', 'cloud', 'storage', 'cdn'],
  'hunt-csrf':             ['frontend', 'web', 'form', 'token', 'session', 'cookie', 'auth'],
  'hunt-cors':             ['cors', 'origin', 'api', 'frontend', 'cdn'],
  'hunt-open-redirect':    ['redirect', 'login', 'oauth', 'sso', 'url', 'callback'],
  'hunt-ssti':             ['template', 'backend', 'framework', 'jinja', 'twig', 'freemarker', 'handlebars'],
  'hunt-lfi':              ['backend', 'file', 'path', 'include', 'server', 'config'],
  'hunt-xxe':              ['xml', 'api', 'soap', 'upload', 'parse', 'backend'],
  'hunt-cache-poison':     ['cdn', 'cloudfront', 'cloudflare', 'cache', 'varnish', 'akamai', 'header'],
  'hunt-http-smuggling':   ['nginx', 'haproxy', 'proxy', 'load.?balance', 'backend', 'cloudflare'],
  'hunt-source-leak':      ['git', 'source', 'backup', 'config', 'env', '.git', 'debug', 'trace', 'error'],
};

function knowledgeFor(specialist) {
  if (!fullKnowledge) return '';
  const keys = KB_RELEVANCE[specialist];
  if (!keys) return `\n## Target knowledge base (operator intel)\n${fullKnowledge}\n`;
  const sections = fullKnowledge.split(/^(?=##\s)/m);
  const relevant = sections.filter(sec => {
    const low = sec.toLowerCase();
    return keys.some(k => new RegExp(k, 'i').test(low));
  });
  if (!relevant.length) return '';
  return `\n## Target knowledge base (filtered for ${specialist})\n${relevant.join('\n').trim()}\n`;
}

// Technique corpus (from webhacklist.com) — inject top-10 breakthrough techniques into each specialist's briefing
function corpusBlock(specialist) {
  const corpusFile = path.join('corpus', 'by-specialist', specialist + '.md');
  if (!existsSync(corpusFile)) return '';
  const raw = readFileSync(corpusFile, 'utf8');
  // extract top-10 entries (highest-value peer-voted research)
  const top10Match = raw.match(/## Top-10 Winners[\s\S]*?(?=\n## |$)/);
  if (!top10Match) return '';
  const top10Lines = top10Match[0].split('\n').filter(l => l.startsWith('###') || l.startsWith('- URL:')).slice(0, 30);
  if (!top10Lines.length) return '';
  return `\n## Technique corpus (webhacklist.com — peer-voted breakthrough research)\nThese are the highest-impact published techniques for your class. Study titles + URLs for novel vectors\nthat go beyond your skill's standard payloads. Fetch the URL if a technique looks directly applicable.\n${top10Lines.join('\n')}\n`;
}

for (const f of files) {
  const data = JSON.parse(readFileSync(path.join(JOBSDIR, f), 'utf8'));
  const specialist = data.specialist || f.replace(/\.json$/, '');
  const target = data.target || '(target)';
  const jobs = (data.jobs || []).slice().sort((a, b) =>
    (BASIS_RANK[b.basis] || 0) - (BASIS_RANK[a.basis] || 0) || (b.score || 0) - (a.score || 0));

  // split: deep-tested (behavioural signal or high score, capped) vs probe-only tail
  const deep = jobs.filter(isDeep).slice(0, MAX_DEEP);
  const deepSet = new Set(deep);
  const unverified = jobs.filter(j => !deepSet.has(j) && j.unverified);          // item 9: spec/wayback-only, never seen live
  const unvSet = new Set(unverified);
  const probeOnly = jobs.filter(j => !deepSet.has(j) && !unvSet.has(j));
  const sigs = signalsFor(DIR, specialist);                                         // item 28: what other specialists observed

  const roleOf = (j) => j.matrix ? `${j.matrix.owner || '?'}→${j.matrix.replayAs || '?'}` : j.surfaceDiff ? `${(j.surfaceDiff.seenBy || []).join('/') || '?'}→${(j.surfaceDiff.deniedTo || []).join('/') || '?'}` : (j.role || '');
  const exOf = (j) => (j.examples || []).slice(0, 2).map(x => String(x).slice(0, 24)).join(' · ');
  const urlOf = (j) => `${j.host ? (j.offHost ? '⚠off-host ' : '') + j.host : ''}${j.url || j.path || ''}${j.inspectOnly ? ' (inspect-only)' : ''}`;
  const evOf = (j) => (j.loc === 'host' ? [`targets: ${(j.targets || []).slice(0, 6).join(', ')}${(j.targets || []).length > 6 ? ' …' : ''}`, j.hint || ''] : (j.evidence || []).map(e => e.signal || e.note || e.evidence || '')).filter(Boolean).join('; ').slice(0, 160);
  const row = (j) => j.note
    ? `| NOTE | \`${j.note}\` | ${j.label || ''} | ${j.path || ''} | ${j.basis} | ${(j.score ?? '').toString()} | — | — | — | ${j.recommendation || ''} |`
    : `| ${j.method || 'GET'} | \`${j.class || ''}\` | \`${j.param || ''}${j.loc && j.loc !== 'query' ? '@' + j.loc : ''}\` | \`${urlOf(j)}\` | ${j.basis}${j.unverified ? ' (unverified)' : ''} | ${(j.score ?? '').toString()} | ${j.authState || ''} | ${exOf(j)} | ${roleOf(j)} | ${evOf(j)} |`;

  const briefing = `# Specialist briefing — ${specialist}

> Target: **${target}**   ·   Jobs: **${jobs.length}** (${deep.length} deep, ${probeOnly.length} probe-only${unverified.length ? `, ${unverified.length} unverified spec/wayback-only` : ''})
> You are ONE vulnerability specialist. Work ONLY ${specialist}'s class on the jobs below.
${PREAMBLE}
## Your scratch directory — use ONLY this one
\`${path.relative(process.cwd(), path.join(SCRATCHROOT, specialist)).replace(/\\/g, '/')}/\`

Write every helper script, intermediate file and scratch output there and nowhere else. All
specialists used to share one directory: one specialist's findings script failed to write, another
specialist's generic \`mk.py\` was still sitting at that path, and it ran THAT instead — rewriting
\`findings/hunt-source-leak.json\`. It survived intact by luck. Much of this evidence is not
reproducible (every response carries a fresh REQUEST-ID), so a collision can destroy work that
cannot be re-obtained.
${wafLine}${sessLine}${knowledgeFor(specialist)}${featBlock(specialist)}${corpusBlock(specialist)}

## Engagement frame (non-negotiable)
- **Authorized, scope-bounded.** Test only ${target} and in-scope hosts. An out-of-scope host ends the step, it does not widen it.
- **Active testing requires explicit authorization.** ${AUTHORIZED ? 'AUTHORIZED=1 was set — you may send benign, throttled test requests.' : 'AUTHORIZED is NOT set — treat this as PLAN-ONLY: describe exactly what you WOULD send and the oracle you would look for; send nothing.'}
- **The deliverable is a FINDING, not an exploit.** Reproducible proof of the defect, enough to demonstrate impact, no further. Never destructive (no delete/drop/DoS/mass-write).

## Step 1 — load your skill
Invoke the **${specialist}** skill (Skill tool). It is your method source: payloads, the detection oracle (what response PROVES the bug), the validation gate, and the false-positive rules. Follow it. Respect its ownership boundaries — if a job really belongs to another class, record that in \`routedElsewhere\`, don't force it.

## Step 2 — work the jobs (PROBE → SELECTIVE-DEEP)
- **Probe every job** with the one cheapest benign canary from the skill and read the response for the skill's oracle signal.
- **Go deep ONLY where a probe shows a signal** (error, reflection, timing, differential) — then escalate per the skill to prove impact.
- A probe that shows nothing is **not** a closed param — record it as \`tested: no-signal\`. You have NO veto; "no finding" is a logged outcome, not a deletion.
- The ${deep.length} jobs marked DEEP (behavioural signal or high score) are your priority budget; the rest are probe-only unless a probe lights up.

### DEEP jobs (priority)
Columns: **auth** = observed auth state of the endpoint (public / auth-required / unknown) · **examples** = real
values seen for the param (mutate these, don't guess) · **role** = owner→replay-as for matrix/diff jobs.
HOST-method rows are host-level leads (fingerprint/header/feature keyed) — start from their targets list.
| method | class | param | url/path | basis | score | auth | examples | role | evidence / targets |
|---|---|---|---|---|---|---|---|---|---|
${deep.map(row).join('\n') || '| — | — | — | (none) | — | — | — |'}

${probeOnly.length ? `### Probe-only tail (${probeOnly.length} jobs — probe cheaply, deepen only on a signal)
${probeOnly.slice(0, 60).map(j => `- ${j.method || 'GET'} \`${j.class || j.note || ''}\` \`${j.param || j.label || ''}\` — \`${urlOf(j)}\`${j.authState && j.authState !== 'unknown' ? ` [${j.authState}]` : ''}${exOf(j) ? ` e.g. ${exOf(j)}` : ''}`).join('\n')}${probeOnly.length > 60 ? `\n- …and ${probeOnly.length - 60} more in jobs/${specialist}.json` : ''}` : ''}
${unverified.length ? `### Unverified tail (${unverified.length} jobs from specs/wayback/JS only — never seen in live traffic; ${CHECKLIST_UNVERIFIED ? 'ON the checklist' : 'NOT on the checklist'})
Probe only if cheap and the endpoint actually exists (expect many 404/410). A live hit here is a shadow-API lead.
${unverified.slice(0, 40).map(j => `- ${j.method || 'GET'} \`${j.class || ''}\` \`${j.param || ''}\` — \`${urlOf(j)}\` (${(j.sources || []).join(',')})`).join('\n')}${unverified.length > 40 ? `\n- …and ${unverified.length - 40} more in jobs/${specialist}.json` : ''}` : ''}
${sigs.length ? `### Signals from other specialists (${sigs.length}) — start from these, they are observed facts on THIS target
${sigs.slice(0, 40).map(s => `- [${s.from}] **${s.type}**${s.class ? ` (${s.class})` : ''}${s.path ? ` — \`${s.method || ''} ${s.path}${s.param ? ' ?' + s.param : ''}\`` : ''}${s.role ? ` as ${s.role}` : ''}${s.marker ? ` marker=${s.marker}` : ''}: ${s.note || ''}`).join('\n')}${sigs.length > 40 ? `\n- …and ${sigs.length - 40} more: node lib/signal.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} list --for ${specialist}` : ''}` : ''}

## Step 2b — account for EVERY job in your checklist (non-negotiable)
Open \`briefings/${specialist}.checklist.md\` — it lists every endpoint you are responsible for.
As you work, **edit that file in place**, one line per job:
- \`[x]\` = you actually SENT the test → put the proof in **Result** (status code / payload / what you observed).
- \`[~]\` = you genuinely could not test it → put the **reason** in Result (e.g. \`404 for my role\`, \`needs MFA\`).
- Leave \`[ ]\` only if not yet done. **Never tick an item you did not exercise, and never leave Result blank on a \`[x]\`.**
The coverage gate reads this file; the hunt will NOT advance while any item is still open. This checklist
is also your coverage record in the final report — reviewers see exactly what surface you touched.

## Step 2c — use \`responseClass\` to filter noise (access-control / IDOR agents especially)
When you call \`send-as.mjs\`, the output JSON includes a \`responseClass\` field. Use it:
- **\`empty\`** / **\`empty-shell\`** — the server returned 200 but the body is empty or a generic wrapper (\`{}\`, \`[]\`, status-only JSON). This is NOT an access-control bypass — no real data leaked.
- **\`soft-deny\`** — the server returned 200 but the body says "access denied" / "not authorized" / "forbidden". This is a DENIAL, not a bypass, even though the status is 2xx.
- **\`login-page\`** / **\`login-redirect\`** — the response is a login page or redirect. The session expired or the endpoint requires auth. Not a bypass.
- **\`hard-deny\`** — 401/403 — explicit denial.
- **\`real-data\`** — the body contains substantive data. ONLY this class can be an access-control finding, and still requires the data to belong to a different user (compare to the owner's response).
- **\`transientFailure\`** flag — if present, the response came after retries on 429/5xx. The result is unreliable — do not base a finding on it.
- **\`sessionExpired\`** flag — if present, the session died mid-test. Re-sending will fail until the session is refreshed.
- **\`wafBlocked\`** flag — if present, the response was a WAF block (Cloudflare challenge, Akamai 403, etc). The result is NOT reliable — try bypass/encoding or mark as blocked.
- **\`transport-error\`** / **\`probeFailed: true\`** — NO RESPONSE WAS RECEIVED (DNS failure, connection reset, timeout, TLS failure). send-as exits 7. This tells you **nothing about the target**: absence of a response is absence of a test, not a negative result. Never write a finding from it, and never tick a checklist item as tested/clean because of it — fix connectivity and re-run, or mark the item \`blocked\` with the error text.

**Rule: never record a finding from a non-\`real-data\` response.** An empty JSON body or soft-deny is the server correctly blocking access, just with a 200 instead of 403.

**Rule: never record a NEGATIVE from a failed probe.** "I sent it and got nothing back" is not "not vulnerable". A clean negative requires a real response AND a positive control — something that SHOULD succeed actually succeeding — otherwise you cannot tell a hardened endpoint from a broken probe.

## Step 2e — leave SIGNALS for the other specialists (cheap, high value)
Whenever you observe something that is evidence for ANOTHER class — a reflection (→ xss/ssti), a SQL/stack
error (→ sqli), an internal hostname (→ ssrf), an id that returns another user's data (→ access-control/ato),
a stored payload you planted (type \`stored-marker\`, with \`--marker\`), a WAF block — append one line:
\`\`\`
node lib/signal.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} add --from ${specialist} --type <reflection|sql-error|ssrf|open-redirect|idor|auth-bypass|stored-marker|error-leak|jwt|race|csrf|cache|secret|internal-host|mass-assignment|graphql|websocket|file-upload|xxe|blocked-waf|note> --method <M> --path </p> [--param x] [--role r] [--marker so-xxxx] --note "<what you saw>"
\`\`\`
Later waves receive these in their briefing. Stored markers also drive the second-order pass (admin views).

### Also record GADGETS — the things that *almost* worked (this is not optional)
A **gadget** is something you tested that falls short on its own but is the missing half of another
chain. You will hit several per run, and they are the ingredients the chain stage builds from: a
reflection only matters once something caches it, a filtered redirect only matters once someone
finds the parser differential, a cookie without HttpOnly only matters once something can read it.
Recording one costs you nothing, is **never** counted against your coverage, and is **never** a
finding — no severity, not in the report, not submitted. Use the same command with these types:

\`reflection\` (reflects but will not execute) · \`reflects-host\` (Host header echoed into the body/link)
· \`no-httponly\` · \`parent-domain-cookie\` · \`token-in-url\` · \`predictable-id\` (ids guessable, authz
still holds) · \`postmessage-origin\` · \`cache-key-unkeyed\` (a header changes the response but is not
in the cache key) · \`takes-url-validated\` (takes a URL, validator held) · \`redirect-filtered\` (filter
held) · \`auth-on-url-only\` (authz keys on the URL, the action keys on the body) · \`step-skippable\` ·
\`upload-accepted\` (accepted, retrieval URL not found) · \`rate-limit-absent\` · \`no-csrf-token\` ·
\`secret\` (credential-shaped, not yet proven to authenticate) · \`error-leak\` · \`internal-host\`

Put what you actually OBSERVED in \`--note\`, not what it might allow. If the thing turned out to be
exploitable on its own, write the finding as well — gadgets are for where you tested it and it
stopped short.

## Step 2d — capture HTTP evidence for confirmed findings
When you confirm a real finding (not just a probe), re-send the PROVING request with \`--capture\`:
\`\`\`
AUTHORIZED=1 node net/send-as.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} <role> <METHOD> <url> --capture [--body '<json>']
\`\`\`
This saves the raw HTTP request + response to \`evidence/http/\` — the report needs it as Burp-style proof.

## Step 3 — validate before you claim (false-positive gate)
Apply the skill's validation gate. In general: a 200/reflection alone is not proof; confirm the oracle (SQL error vs control, OOB callback with a unique marker for blind, two-account proof for access-control/IDOR, rendered-DOM for XSS). Mark each finding's \`confidence\` honestly.

## Step 4 — write your findings file (exact schema)
Write JSON to \`${path.join(FINDDIR, specialist + '.json').replace(/\\/g, '/')}\`:
\`\`\`json
{
  "specialist": "${specialist}",
  "target": "${target}",
  "generatedAt": "<ISO8601>",
  "findings": [
    {
      "class": "${specialist.replace(/^hunt-/, '')}",
      "title": "one-line defect statement",
      "severity": "critical|high|medium|low|info",
      "confidence": "confirmed|probable|needs-validation",
      "method": "GET", "path": "/...", "param": "...",
      "oracle": "the exact response/behaviour that proved it",
      "reproduction": "exact request or step list to reproduce",
      "impact": "what an attacker gains",
      "validation": "how confirmed (OOB marker / two-account / control-diff) or what's still needed",
      "falsePositiveChecks": "what you ruled out",
      "jobRef": "the job url this came from"
    }
  ],
  "coverage": { "jobsTotal": ${jobs.length}, "jobsTested": 0, "noSignal": 0, "routedElsewhere": [] }
}
\`\`\`
If you found nothing real, still write the file with \`"findings": []\` and fill \`coverage\` — a clean negative is a result, not a failure. Do NOT invent findings to fill the file.

## Step 5 — report back (to the orchestrator)
One line: \`${specialist}: <N> findings (<sev breakdown>), <jobsTested>/${jobs.length} jobs tested\`.

## Step 6 — propose a skill update if you learned something GENERAL (optional)
If this run taught you a technique that would have helped you from the start and would hold on
OTHER targets too, propose it. Do **not** edit your own skill file — a target-specific quirk baked
in as a general rule silently degrades every future hunt, and nobody would see it happen.
\`\`\`
node hunt/propose-skill-update.mjs add --skill ${specialist} --kind <technique|false-positive-rule|payload|validation-gate|correction> \\
  --title "<one line>" --body "<what to add, written as a general rule>" \\
  --evidence "<what you saw here>" --target ${path.basename(DIR)} --generalises <yes|no|unsure>
\`\`\`
This only queues it for operator review; the live skill is untouched. A fact that is true of THIS
target and not of others is not a skill update — it belongs in this engagement's \`knowledge.md\`.
`;

  mkdirSync(path.join(SCRATCHROOT, specialist), { recursive: true });
  writeFileSync(path.join(BRIEFDIR, specialist + '.md'), briefing);

  // coverage checklist — one line per testable job. Generated from the jobs so the agent can't
  // shrink the scope. Do NOT clobber an existing one (it holds the agent's ticks) unless FORCE.
  const testable = jobs.filter(j => !j.note && (CHECKLIST_UNVERIFIED || !j.unverified));
  const ckItem = (j) => {
    const m = j.method || 'GET'; const pth = j.path || j.url || '';
    if (j.loc === 'host') return `- [ ] HOST ${j.class}  «${(j.targets || []).slice(0, 4).join(', ') || pth}${(j.targets || []).length > 4 ? ' …' : ''}»  — Result: `;   // host-level lead (item 25)
    if (j.abuse) return `- [ ] ${m} ${pth}  «${j.abuse}»  — Result: `;   // business-logic abuse case (from comprehension)
    if (j.loc === 'body') return `- [ ] ${m} ${pth}  {body: ${j.param}}  — Result: `;
    if (j.loc === 'path') return `- [ ] ${m} ${pth}  [path: ${j.param}]  — Result: `;
    const u = j.url || pth; const needP = j.param && !u.includes('?'); return `- [ ] ${m} ${u}${needP ? ` ?${j.param}` : ''}  — Result: `;
  };
  const ckPath = path.join(BRIEFDIR, specialist + '.checklist.md');
  if (FORCE || !existsSync(ckPath)) {
    writeFileSync(ckPath, `# ${specialist} — coverage checklist · ${target}
${testable.length} item(s). Edit THIS file as you test:
  [x] = you SENT the test — put proof in Result (status / payload / what you observed)
  [~] = you genuinely could not test it — put the reason in Result
  [ ] = not yet done.  Never tick an item you did not actually exercise; never leave a [x] Result blank.

${testable.map(ckItem).join('\n') || '(no testable jobs)'}
`);
  }
  // resume = already has findings AND its checklist is fully accounted for
  const ckComplete = existsSync(ckPath) ? parseChecklist(readFileSync(ckPath, 'utf8')).complete : false;
  const done = !FORCE && existsSync(path.join(FINDDIR, specialist + '.json')) && ckComplete;
  plan.push({ specialist, jobs: jobs.length, deep: deep.length, probeOnly: probeOnly.length, unverified: unverified.length, signals: sigs.length, value: valueOf(specialist), done, checklistItems: testable.length, briefing: `briefings/${specialist}.md` });
}

// RESUME: skip specialists already done. WAVES: order pending by value then deep, chunk into WAVE_SIZE.
const doneList = plan.filter(p => p.done).map(p => p.specialist);
const pending = plan.filter(p => !p.done).sort((a, b) => b.value - a.value || b.deep - a.deep || b.jobs - a.jobs);
const waves = [];
for (let i = 0; i < pending.length; i += WAVE_SIZE) waves.push(pending.slice(i, i + WAVE_SIZE));
writeFileSync(path.join(BRIEFDIR, '_plan.json'), JSON.stringify({ target: path.basename(DIR), authorized: AUTHORIZED, generatedAt: new Date().toISOString(), waveSize: WAVE_SIZE, done: doneList, waves: waves.map(w => w.map(p => ({ specialist: p.specialist, jobs: p.jobs, deep: p.deep, value: p.value }))), specialists: plan }, null, 2));

console.log(`[run-specialists] ${BRIEFDIR}`);
console.log(`  ${plan.length} briefings written · ${pending.length} to run · ${doneList.length} already done (skipped${FORCE ? ' — FORCE overrides' : ''})`);
console.log(`  mode: ${AUTHORIZED ? 'AUTHORIZED (active probing allowed)' : 'PLAN-ONLY (set AUTHORIZED=1 to enable active probing)'}`);
if (doneList.length) console.log(`  resume: already have findings for ${doneList.join(', ')} — not re-run (FORCE=1 to redo)`);
console.log(`  PARALLEL=${PARALLEL} — launch up to ${PARALLEL} specialists simultaneously (set PARALLEL=N to change):`);
waves.forEach((w, i) => console.log(`     wave ${i + 1}: ${w.map(p => `${p.specialist}(${p.deep}d/${p.jobs})`).join('  ')}`));
if (!pending.length) console.log(`     (nothing pending — all specialists already have findings)`);
console.log(`\n  use: node core/next-specialists.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} — shows what to spawn next (respects PARALLEL)`);
console.log(`  when all done → node hunt/validate-findings.mjs ${path.relative(process.cwd(), DIR).replace(/\\/g, '/')} → merge-findings.mjs`);
