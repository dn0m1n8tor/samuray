#!/usr/bin/env node
/**
 * register-briefing.mjs — writes the agent brief for the credential-bootstrap REGISTER step.
 * Reached only when validate-creds found no usable role. Registration needs a real browser and a
 * live email inbox (verification link), so it can't be a plain script — a Claude agent does it
 * using the Playwright MCP + the connected Gmail MCP, then writes the new creds back into creds.env.
 *
 * Reads  out/_creds/status.json   (from validate-creds.mjs)
 *        creds.env                 (REGISTER_URL / EMAIL_BASE hints, if present)
 *        scope.md                  (in-scope hosts → where it's allowed to register)
 * Writes out/_creds/register-briefing.md
 *
 * Usage: node auth/register-briefing.mjs [--scope scope.md]
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import path from 'node:path';
import { resolvePreamble } from '../lib/engagement-docs.mjs';
import { readPatterns, readHosts } from '../lib/scopefile.mjs';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const SCOPE = opt('--scope', existsSync('scope.md') ? 'scope.md' : null);
const OUTROOT = process.env.OUTROOT || 'out';
const CREDS = process.env.CREDS || path.resolve('creds.env');
const outDir = path.join(OUTROOT, '_creds'); mkdirSync(outDir, { recursive: true });

// hints from creds.env (don't parse ROLE_ secrets here — we only want the register knobs)
let REGISTER_URL = '', EMAIL_BASE = 'youraccount@gmail.com', LOGIN_URL = '';
if (existsSync(CREDS)) for (const l of readFileSync(CREDS, 'utf8').split(/\r?\n/)) {
  const m = l.trim().match(/^(REGISTER_URL|EMAIL_BASE|LOGIN_URL)\s*=\s*(.*)$/); if (!m) continue;
  const v = m[2].replace(/^["']|["']$/g, '');
  if (m[1] === 'REGISTER_URL') REGISTER_URL = v; else if (m[1] === 'EMAIL_BASE') EMAIL_BASE = v; else if (m[1] === 'LOGIN_URL') LOGIN_URL = v;
}
const inScope = SCOPE ? [...readPatterns(SCOPE).filter(p => !p.startsWith('!') && !/\*/.test(p)), ...readHosts(SCOPE)] : [];
const hosts = [...new Set(inScope)];
const status = (() => { try { return JSON.parse(readFileSync(path.join(outDir, 'status.json'), 'utf8')); } catch { return null; } })();

// an email alias unlikely to collide, derived from the engagement dir name
const tag = path.basename(process.cwd()).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 12) || 'hunt';
const [local, domain] = EMAIL_BASE.includes('@') ? EMAIL_BASE.split('@') : [EMAIL_BASE, 'gmail.com'];
const alias = `${local}+${tag}${Math.floor(Math.random() * 900 + 100)}@${domain}`;

// The registration agent creates accounts on the target. It needs the engagement's standing
// rules as much as any specialist does — which environment is the test environment, which OTP
// bypass applies, which identity it may use — and those live in preamble.md.
const { text: PREAMBLE } = resolvePreamble({ OUTROOT });

const md = `# Credential bootstrap — REGISTER a throwaway account
${PREAMBLE}

**Why you're here:** step-0 validation found no usable login${status && status.roles?.length ? ` (${status.roles.map(r => `${r.role}: ${r.reason}`).join('; ')})` : ' (no creds.env / no ROLE_ entries)'}.
Register ONE throwaway account so authenticated testing can run, then hand the credentials back.

## Guardrails (read first)
- Register **only** on an in-scope host below. Never register anywhere else.
- This is **your own** account — it exists only for testing. Never touch, view, or use any real
  user's data or account. If a flow exposes another user's data, stop and report it; don't proceed.
- Respect the program RoE: no brute-force, no automated mass sign-ups — **one** account, by hand.
- If registration needs something you can't satisfy (payment, phone/SMS, invite code, CAPTCHA that
  blocks you), **stop** and record the blocker — don't work around it. The pipeline continues
  unauthenticated and you resolve it later.

## In-scope hosts you may register on
${hosts.length ? hosts.map(h => `- ${h}`).join('\n') : '- (none parsed from scope — use the registration/login host from the engagement brief)'}

## Steps
1. **Find the registration flow.** ${REGISTER_URL ? `Start at \`${REGISTER_URL}\`.` : LOGIN_URL ? `Start from the login page \`${LOGIN_URL}\` and follow its "sign up / create account" link.` : 'Open an in-scope auth host above and find its sign-up / create-account page.'}
2. **Use this email:** \`${alias}\`
   - It's a +alias on the connected Gmail inbox (${domain}), so the verification mail lands there.
   - Pick a strong random password; record it for step 5.
3. **Fill and submit** the registration form with the Playwright MCP (\`browser_navigate\`,
   \`browser_fill_form\`, \`browser_click\`). Fill only required fields; use obviously-fake, non-PII
   values for anything optional (name "Test Hunter", etc.).
4. **Verify the email.** Use the Gmail MCP (\`search_threads\` for the newest message to
   \`${alias}\` / from the target's domain, \`get_message\` to read it), open the verification link
   (navigate to it in the browser or hit the confirm endpoint), and confirm the account is active.
5. **Write the creds back.** Append to \`creds.env\` (NEVER commit it):
   \`\`\`
   LOGIN_URL=${LOGIN_URL || '<the login URL you used>'}
   ROLE_user=${alias}:<the password you set>
   \`\`\`
   If a second account is useful for IDOR/BOLA testing, repeat with \`${local}+${tag}b@${domain}\`
   and add \`ROLE_user2=...\`.
6. **Re-validate.** Run \`node auth/validate-creds.mjs\` — it should now report the role as OK. Then the
   pipeline resumes with an authenticated session.

## If you could not register
Record why in \`${OUTROOT}/_creds/register-blocked.md\` (one line: host + reason, e.g.
"accounts.example.com — sign-up gated behind an invite code"). The pipeline will test logged-out
and surface this as a blocker to resolve later.
`;

writeFileSync(path.join(outDir, 'register-briefing.md'), md);
console.log(`[register-briefing] wrote ${path.join(outDir, 'register-briefing.md')} (suggested alias ${alias})`);
