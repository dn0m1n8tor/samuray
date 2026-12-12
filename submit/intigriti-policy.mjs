#!/usr/bin/env node
// intigriti-policy.mjs — pull a program's FULL policy text (out-of-scope list, known issues, FAQs,
// bounty table, testing requirements) from the Intigriti *web* API.
//
// Why this exists, and why it is not intigriti-programs.mjs:
//   The external researcher API (api.intigriti.com/external/researcher/v1), which
//   intigriti-programs.mjs uses with an API key, returns `outOfScopes: null`, `inScopes: null` and
//   `faqs: null` for every program. The exclusion list simply is not in that API. It is only in the
//   web app's own API (app.intigriti.com/api/core/researcher), which is cookie-authenticated.
//   Writing a scope.md without it means hunting a class the program already excludes — that is
//   a real outcome more than once: two finished reports, both excluded from the start.
//
// Cookies come from the logged-in browser via Interceptor (the only browser tool in this framework).
//
//   node submit/intigriti-policy.mjs <company>/<programhandle>
//   node submit/intigriti-policy.mjs <company>/<programhandle> --json
//   node submit/intigriti-policy.mjs <company>/<programhandle> --scope-md   # paste-ready scope.md block
//
// Exit 2 = no session cookie (log in to app.intigriti.com in the browser first).
import { execFileSync } from 'node:child_process';

const INTERCEPTOR = process.env.INTERCEPTOR
  || 'C:/Users/YOUR-USERNAME/AppData/Local/Programs/Interceptor/interceptor.exe';

const argv = process.argv.slice(2);
const flag = (n) => argv.includes(n);
const target = argv.find((a) => !a.startsWith('--'));
if (!target || !target.includes('/')) {
  console.error('usage: intigriti-policy.mjs <companyHandle>/<programHandle> [--json] [--scope-md]');
  process.exit(1);
}
const [companyHandle, programHandle] = target.split('/');

// The web API returns these as bare ints; the external API returns {id, value}. Accept both.
const STATUS = { 1: 'Draft', 2: 'Closed', 3: 'Open', 4: 'Suspended' };
const CONFIDENTIALITY = { 1: 'InviteOnly', 2: 'Registered', 3: 'Public' };

function cookies() {
  let out;
  try {
    out = execFileSync(INTERCEPTOR, ['cookies', 'app.intigriti.com'], { encoding: 'utf8' });
  } catch (e) {
    console.error(`could not run Interceptor at ${INTERCEPTOR}: ${e.message}`);
    process.exit(2);
  }
  const jar = [...out.matchAll(/(__Host-Intigriti\.[^=\s]+)=([^\s]+)/g)]
    .map(([, k, v]) => `${k}=${v}`);
  if (!jar.some((c) => c.startsWith('__Host-Intigriti.Web.Researcher='))) {
    console.error('no __Host-Intigriti.Web.Researcher cookie — log in to app.intigriti.com in the browser first');
    process.exit(2);
  }
  return jar.join('; ');
}

const r = await fetch(
  `https://app.intigriti.com/api/core/researcher/programs/${companyHandle}/${programHandle}`,
  { headers: { Cookie: cookies(), Accept: 'application/json' } },
);
if (!r.ok) {
  console.error(`${r.status} ${r.statusText} — check the handles (companyHandle/programHandle, not the display name)`);
  process.exit(1);
}
const d = await r.json();

// Every policy field is a LIST OF REVISIONS, oldest first is not guaranteed — sort by createdAt and
// take the last. Reading revision [0] gives you years-old policy text.
const latest = (field) => {
  const revs = d[field];
  if (!Array.isArray(revs) || !revs.length) return null;
  return [...revs].sort((a, b) => (a.createdAt ?? 0) - (b.createdAt ?? 0)).at(-1);
};
// A revision's payload is sometimes wrapped one extra level: rev.content.content holds the real
// object/markdown while rev.content also carries `attachments`. Unwrap until we have the payload.
const payload = (field) => {
  let c = latest(field)?.content;
  if (c && typeof c === 'object' && !Array.isArray(c)
      && 'content' in c && !('description' in c) && !('bountyRows' in c)) c = c.content;
  return c ?? null;
};
const markdown = (field) => {
  const c = payload(field);
  if (typeof c === 'string') return c;
  return c?.content ?? c?.description ?? null;
};

const assets = ((payload('assetsCollection')?.assetsAndGroups) ?? [])
  .flatMap((a) => (a.assets ?? a.children ?? [a]))
  .filter((a) => a && (a.name || a.endpoint));
const skillsFor = (a) => (d.assetsMetadata ?? [])
  .find((m) => m.assetId === a.companyAssetId)?.requiredSkills?.join(',') ?? '';

const roe = payload('rulesOfEngagements') ?? {};
const bounty = payload('bountyTables') ?? {};

const policy = {
  program: d.name,
  handle: `${d.companyHandle}/${d.handle}`,
  status: STATUS[d.status?.id ?? d.status] ?? d.status?.value ?? d.status,
  confidentiality: CONFIDENTIALITY[d.confidentialityLevel?.id ?? d.confidentialityLevel]
    ?? d.confidentialityLevel?.value ?? d.confidentialityLevel,
  identityCheckRequired: d.identityCheckedRequired,
  twoFactorRequired: d.twoFactorRequired,
  safeHarbour: roe.safeHarbour,
  testingRequirements: roe.testingRequirements ?? null,
  assets: assets.map((a) => ({
    name: a.name ?? a.endpoint,
    bountyTierId: a.bountyTierId,
    requiredSkills: skillsFor(a),
    description: a.description ?? null,
  })),
  inScopeText: markdown('inScopes'),
  outOfScopeText: markdown('outOfScopes'),
  faqText: markdown('faqs'),
  rulesText: roe.description ?? null,
  bountyRows: bounty.bountyRows ?? null,
  currency: bounty.currency ?? null,
  stats: {
    submissionCount: d.submissionCount,
    acceptedSubmissionCount: d.acceptedSubmissionCount,
    averagePayout: d.averagePayout,
  },
};

if (flag('--json')) { console.log(JSON.stringify(policy, null, 2)); process.exit(0); }

if (flag('--scope-md')) {
  console.log('```scope');
  for (const a of policy.assets) console.log(a.name);
  console.log('```');
  console.log('\n## Out-of-scope vulnerabilities  (VERBATIM from the program, pulled '
    + new Date().toISOString().slice(0, 10) + ')\n');
  console.log(policy.outOfScopeText ?? '(none returned)');
  if (policy.faqText) console.log('\n## Program FAQ (VERBATIM)\n\n' + policy.faqText);
  if (policy.testingRequirements) {
    console.log('\n## Testing requirements\n');
    console.log('```json\n' + JSON.stringify(policy.testingRequirements, null, 2) + '\n```');
  }
  process.exit(0);
}

const line = '='.repeat(78);
console.log(`${policy.program}  [${policy.handle}]  ${policy.status}  ${policy.confidentiality}`);
console.log(`identity check: ${policy.identityCheckRequired} | 2FA: ${policy.twoFactorRequired} | safe harbour: ${policy.safeHarbour}`);
console.log(`submissions: ${policy.stats.submissionCount} | accepted: ${policy.stats.acceptedSubmissionCount}`);
if (policy.testingRequirements) {
  const t = policy.testingRequirements;
  // automatedTooling is a REQUESTS-PER-SECOND CEILING, not an allow/deny enum. Verified against the
  // on a rendered program page a value of `2` displays as "max. 2 requests /sec". 0 = not stated.
  console.log('\nTESTING REQUIREMENTS');
  console.log(`  @intigriti.me account : ${t.intigritiMe ? 'REQUIRED' : 'not required'}`);
  console.log(`  automated tooling     : ${t.automatedTooling ? `max. ${t.automatedTooling} requests/sec` : 'not stated'}`);
  console.log(`  user agent            : ${t.userAgent || 'not applicable'}`);
  console.log(`  request header        : ${t.requestHeader || 'not applicable'}`);
  if (t.intigritiMe) console.log('  ^ test accounts MUST be registered with your @intigriti.me alias');
  if (t.automatedTooling) {
    console.log(`  ^ HARD RATE CEILING ${t.automatedTooling} req/s — rules out default-speed scanners`
      + ' AND concurrency/race testing.');
  }
}
console.log(`\n${line}\nIN SCOPE (${policy.assets.length})\n${line}`);
for (const a of policy.assets) {
  console.log(`  ${String(a.name).padEnd(44)} tier=${a.bountyTierId ?? '?'}  skills=${a.requiredSkills}`);
}
if (policy.bountyRows) {
  console.log(`\n${line}\nBOUNTY TABLE (${policy.currency})\n${line}`);
  for (const row of policy.bountyRows) {
    console.log(`  tier ${row.bountyTierId}:`);
    for (const b of row.bountyRanges ?? []) {
      const lo = b.minBounty?.value, hi = b.maxBounty?.value;
      console.log(`    CVSS ${String(b.minScore).padStart(4)}–${String(b.maxScore).padEnd(4)}  `
        + (lo === hi ? `${lo}` : `${lo}–${hi}`));
    }
  }
}
for (const [label, text] of [
  ['IN-SCOPE NOTES / FOCUS', policy.inScopeText],
  ['OUT OF SCOPE  <-- READ THIS BEFORE YOU TEST ANYTHING', policy.outOfScopeText],
  ['FAQ', policy.faqText],
  ['RULES OF ENGAGEMENT', policy.rulesText],
]) {
  if (!text) continue;
  console.log(`\n${line}\n${label}\n${line}`);
  console.log(text.trim());
}
