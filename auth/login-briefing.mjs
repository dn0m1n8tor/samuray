#!/usr/bin/env node
/**
 * login-briefing.mjs — writes the agent brief for the credential-bootstrap CAPTURE step.
 * Reached when accounts EXIST but their login can't be scripted (passwordless email-code, SSO, MFA).
 * A Claude `hunt-login` agent logs in once in a real browser (Playwright MCP), reads any emailed
 * code over Gmail MCP, and saves the browser's storage state so the collectors + specialists reuse
 * that one session — no re-login per agent, and the authed crawl finally sees the real surface.
 *
 * Reads  out/_creds/status.json   (which roles need capture)
 *        creds.env                 (LOGIN_URL, LOGIN_MODE, ROLE_ emails — password NOT shown)
 *        scope.md                  (in-scope hosts)
 * Writes out/_creds/login-briefing.md
 *
 * Usage: node auth/login-briefing.mjs [--scope scope.md]
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import path from 'node:path';
import { resolvePreamble } from '../lib/engagement-docs.mjs';
import { readPatterns, readHosts } from '../lib/scopefile.mjs';
import { sessionPath } from '../lib/session.mjs';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const SCOPE = opt('--scope', existsSync('scope.md') ? 'scope.md' : null);
const OUTROOT = process.env.OUTROOT || 'out';
const CREDS = process.env.CREDS || path.resolve('creds.env');
const outDir = path.join(OUTROOT, '_creds'); mkdirSync(outDir, { recursive: true });

// parse creds.env: login config + role → email (user part only; never surface the password)
let LOGIN_URL = '', LOGIN_MODE = 'form';
const roleEmail = {};
if (existsSync(CREDS)) for (const raw of readFileSync(CREDS, 'utf8').split(/\r?\n/)) {
  const l = raw.trim(); if (!l || l.startsWith('#')) continue;
  const m = l.match(/^([A-Za-z0-9_]+)\s*=\s*(.*)$/); if (!m) continue;
  const k = m[1], v = m[2].replace(/^["']|["']$/g, '');
  if (/^ROLE_ORDER$/i.test(k)) continue;
  const rm = k.match(/^ROLE_([A-Za-z0-9_-]+)$/i);
  if (rm) { const i = v.indexOf(':'); roleEmail[rm[1]] = i >= 0 ? v.slice(0, i) : v; }
  else if (k === 'LOGIN_URL') LOGIN_URL = v;
  else if (k === 'LOGIN_MODE') LOGIN_MODE = v.toLowerCase();
}

const status = (() => { try { return JSON.parse(readFileSync(path.join(outDir, 'status.json'), 'utf8')); } catch { return null; } })();
// roles that still need a session = those not OK in status.json (fallback: every role in creds.env)
let targetRoles = status && Array.isArray(status.roles)
  ? status.roles.filter(r => !r.ok).map(r => r.role)
  : Object.keys(roleEmail);
if (!targetRoles.length) targetRoles = Object.keys(roleEmail);

const inScope = SCOPE ? [...readPatterns(SCOPE).filter(p => !p.startsWith('!') && !/\*/.test(p)), ...readHosts(SCOPE)] : [];
const hosts = [...new Set(inScope)];
const isCode = /code|otp|email|magic/.test(LOGIN_MODE);

const relSession = (role) => path.relative(process.cwd(), sessionPath(role, OUTROOT)).replace(/\\/g, '/');

const perRole = targetRoles.map(role => {
  const email = roleEmail[role] || '<the account email for this role>';
  return `### role \`${role}\`  —  ${email}
1. Open the login page${LOGIN_URL ? ` \`${LOGIN_URL}\`` : ' for the in-scope host'} in the browser (\`browser_navigate\`).
${isCode ? `2. Choose the email option (e.g. click **"Sign in with E-Mail"**), enter \`${email}\`, submit.
3. The site emails a sign-in **code/link**. Read it with the Gmail MCP: \`search_threads\` for the newest
   message to \`${email}\` (or from the target's domain), \`get_message\` to extract the code/link.
4. Enter the code (or open the magic link) to complete sign-in.` : `2. Complete the login flow (SSO / MFA / whatever this account uses) by hand in the browser.
   If a one-time code is emailed, read it via the Gmail MCP (\`search_threads\` → \`get_message\`).`}
5. Confirm you're actually logged in (you can reach an account/settings page, not bounced to login).
6. **Capture the session:** call \`browser_storage_state\` and save the returned JSON to
   \`${relSession(role)}\` (create the folder if needed). That file is what every later agent reuses.`;
}).join('\n\n');

const { text: PREAMBLE } = resolvePreamble({ OUTROOT });   // the capture agent drives a real
// browser against the target, so it is governed by the same standing rules as everything else.

const md = `# Credential bootstrap — CAPTURE a browser session
${PREAMBLE}

**Why you're here:** the accounts in \`creds.env\` exist, but their login can't be scripted
(LOGIN_MODE=\`${LOGIN_MODE}\`${isCode ? ' — passwordless email code' : ''}), so step-0's form check couldn't get a
session. Log in **once per role** in a real browser, then save the session so the crawler and the
specialists run authenticated. You are **not** registering a new account — use the existing ones.

## Guardrails (read first)
- Use **only** these existing accounts, on the in-scope hosts below. Don't create new accounts here.
- These are **your own** test accounts. Never touch, view, or act on any real user's data. If a flow
  exposes another user's data, stop and report it.
- No brute-force, no automated retries on the code entry — this is a one-time manual login per role.
- If login needs something you can't satisfy (the code never arrives, SSO blocks automation, a CAPTCHA
  blocks you), **stop** and write one line to \`${OUTROOT}/_creds/register-blocked.md\`
  (role + reason). The pipeline then tests logged-out and leaves it for the human.

## In-scope hosts
${hosts.length ? hosts.map(h => `- ${h}`).join('\n') : '- (none parsed — use the login host from the engagement brief)'}

## Capture a session for each role
${perRole}

## When done
Run \`node auth/validate-creds.mjs\` — each captured role should now read **OK — captured session valid**,
and the pipeline resumes with the crawler + specialists loading these sessions
(\`${OUTROOT}/_creds/session-<role>.json\`) so the authenticated crawl sees the real surface.

> Sessions expire. If a later run reports "captured session stale", just re-run this capture for that role.
`;

writeFileSync(path.join(outDir, 'login-briefing.md'), md);
console.log(`[login-briefing] wrote ${path.join(outDir, 'login-briefing.md')} for role(s): ${targetRoles.join(', ')}`);
