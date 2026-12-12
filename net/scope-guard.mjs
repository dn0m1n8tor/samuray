#!/usr/bin/env node
/**
 * scope-guard.mjs — refuse an outbound request to a host the engagement does not authorize.
 *
 * WHAT GAP THIS CLOSES
 * net/send-as.mjs already enforces scope (it exits 2 on an out-of-scope host). But send-as is not
 * the only thing that makes requests: raw `curl` in a shell, and Interceptor driving the real
 * browser, both bypass it entirely. On a merchant engagement the dangerous neighbours are one
 * character away — the platform's own admin and checkout hosts, a third-party app vendor's
 * infrastructure, an SSO provider — and none of those are the client's to authorize. A single
 * probe against them is unauthorized testing of a party who never agreed to it.
 *
 * FAIL-OPEN vs FAIL-CLOSED, deliberately
 *   No resolvable engagement scope  -> ALLOW (and say so). Blocking every curl whenever no hunt
 *                                     is active would make the shell unusable for ordinary work,
 *                                     and an unusable guard gets disabled, which protects nothing.
 *   A scope IS active, host not in it -> BLOCK. This is the case that matters.
 *   A scope IS active, no host found  -> ALLOW (the command makes no network request we can see).
 *
 * Scope resolution order:
 *   1. SCOPE_FILE env (pipeline.mjs exports this)
 *   2. .scope-lock              in the framework root (written by pipeline.mjs at start)
 *   3. ./scope.md               in the current directory
 *   4. <OUTROOT>/../scope.md    when OUTROOT is set
 *
 * Usage (CLI):
 *   node net/scope-guard.mjs check "curl https://example.com/x"      # exit 0 allow / 1 block
 *   node net/scope-guard.mjs check --url https://example.com/x
 *   node net/scope-guard.mjs status                                  # what scope is active
 *
 * Usage (Claude Code PreToolUse hook): reads the hook JSON on stdin and emits a hook decision.
 *   node net/scope-guard.mjs hook
 */
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { scopeMatcher, readHosts, assetMatcher } from '../lib/scopefile.mjs';

// Does this command look like it MUTATES or PROBES, rather than just fetching a file? Used only to
// police the read-only-assets class: an asset host may be GET-ed and nothing else. Anything that
// looks like more than a fetch fails closed, because the cost of being wrong here is testing a
// third party who never authorized it.
const MUTATING_CMD = /(-X\s*(?!GET\b)[A-Z]+)|(--request\s*(?!GET\b)[A-Z]+)|(--data\b)|(--data-\w+)|(\s-d\s)|(\s-F\s)|(--form\b)|(--form-string\b)|(\s-T\s)|(--upload-file\b)/;

const HERE = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const ROOT = path.join(HERE, '..');

// Hosts that are never the merchant's / client's to authorize, even if a wildcard would match.
// These are the ones a careless probe most often lands on during a commerce engagement. A finding
// against them belongs in that vendor's own programme, not this engagement's report.
export const NEVER_IN_SCOPE = [
  'shopify.com', 'myshopify.com', 'shopifycloud.com', 'shopifycdn.com', 'shopifyapps.com',
  'shop.app', 'shopifysvc.com', 'shopifypreview.com',
  'accounts.google.com', 'login.microsoftonline.com', 'okta.com', 'auth0.com', 'onelogin.com',
  'paypal.com', 'stripe.com', 'braintreegateway.com', 'adyen.com', 'razorpay.com',
  'cloudflare.com', 'amazonaws.com', 'googleapis.com', 'gstatic.com', 'facebook.com', 'doubleclick.net',
];

// Developer/tooling infrastructure: never a pentest target, but routinely READ while working —
// cloning a tool, checking a package version, reading an advisory. The guard used to deny these,
// which does not protect the client and does train the operator to switch the guard off. They are
// allowed as tooling, NOT as engagement scope: an explicit '!' entry in scope.md still wins, and
// nothing here is a licence to test them. If one of these ever IS the target, it belongs in that
// vendor's own programme.
export const TOOLING_INFRA = [
  'github.com', 'githubusercontent.com', 'codeload.github.com', 'github.io',
  'gitlab.com', 'bitbucket.org',
  'registry.npmjs.org', 'npmjs.com', 'pypi.org', 'files.pythonhosted.org',
  'crates.io', 'static.crates.io', 'rubygems.org', 'proxy.golang.org',
  'nvd.nist.gov', 'cve.org', 'cve.mitre.org',
];
const toolingInfra = (host) => TOOLING_INFRA.find(d => host === d || host.endsWith('.' + d));

const resolveScope = () => {
  const cands = [];
  if (process.env.SCOPE_FILE) cands.push({ file: process.env.SCOPE_FILE, how: 'SCOPE_FILE env' });
  // SCOPE_LOCK overrides where the lock is read from. The default is a single file at the
  // framework root, which is also why it is overridable: two engagements running in parallel
  // otherwise share one lock, and the second pipeline to start silently re-points the first
  // one's guard at its own scope.
  const lock = process.env.SCOPE_LOCK ? path.resolve(process.env.SCOPE_LOCK) : path.join(ROOT, '.scope-lock');
  if (existsSync(lock)) {
    try {
      const p = readFileSync(lock, 'utf8').trim().split(/\r?\n/)[0];
      if (p) cands.push({ file: p, how: '.scope-lock (set by pipeline.mjs)' });
    } catch {}
  }
  cands.push({ file: path.resolve('scope.md'), how: './scope.md' });
  if (process.env.OUTROOT) cands.push({ file: path.resolve(process.env.OUTROOT, '..', 'scope.md'), how: '<OUTROOT>/../scope.md' });
  for (const c of cands) {
    if (!c.file || !existsSync(c.file)) continue;
    const m = scopeMatcher(c.file);
    let hosts = [];
    try { hosts = readHosts(c.file).map(h => String(h).replace(/^\w+:\/\//, '').split('/')[0].split(':')[0].toLowerCase()).filter(Boolean); } catch {}
    // A scope file with neither patterns nor hosts locks nothing - keep looking.
    const assets = assetMatcher(c.file);
    if (m.empty && !hosts.length && assets.empty) continue;
    return { file: c.file, how: c.how, match: m, hosts, assets };
  }
  return null;
};

/** Pull every host a command appears to contact. */
export function hostsInCommand(cmd) {
  const s = String(cmd || '');
  const out = new Set();
  for (const m of s.matchAll(/\bhttps?:\/\/([^\s/"'`$,;)\]}>\\]+)/gi)) {
    const h = m[1].replace(/^[^@]*@/, '').split(':')[0].toLowerCase();
    if (h) out.add(h);
  }
  // curl/wget with a bare host, and an explicit Host: header override
  for (const m of s.matchAll(/-H\s+['"]?Host:\s*([^\s'"]+)/gi)) out.add(m[1].split(':')[0].toLowerCase());
  for (const m of s.matchAll(/--resolve\s+['"]?([^\s:'"]+)/gi)) out.add(m[1].toLowerCase());
  return [...out].filter(h => /\./.test(h) && !/^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[?::1\]?)$/i.test(h));
}

const neverInScope = (host) => NEVER_IN_SCOPE.find(d => host === d || host.endsWith('.' + d));

/**
 * @returns {{allow:boolean, reason:string, scope:object|null, blocked:string[], checked:string[]}}
 */
export function decide(hosts, cmdText = '') {
  const scope = resolveScope();
  const mutating = MUTATING_CMD.test(String(cmdText || ''));
  const checked = hosts || [];
  if (!checked.length) return { allow: true, reason: 'no network host in the command', scope, blocked: [], checked };
  if (!scope) {
    return { allow: true, reason: 'no engagement scope resolvable (SCOPE_FILE / .scope-lock / ./scope.md) — guard is inactive, NOT a scope approval', scope: null, blocked: [], checked };
  }
  const blocked = [];
  for (const h of checked) {
    const never = neverInScope(h);
    if (never && !scope.hosts.includes(h)) { blocked.push(`${h} (third-party/platform: *.${never} is never the client's to authorize)`); continue; }
    // Tooling infrastructure passes unless the operator denied it outright. Checked AFTER the
    // never-list so a host on both (e.g. a vendor's github.io page) still blocks.
    if (toolingInfra(h) && !scope.match.denies(h)) continue;
    // Read-only asset host: GET a static file, nothing else. This exists so the IN-SCOPE app's own
    // JavaScript can be read when it is served from a CDN on another registrable domain — not
    // being able to read it left the largest surface of one engagement unexamined. A '!' entry
    // still wins, and anything that looks like more than a fetch is refused.
    if (scope.assets && scope.assets(h) && !scope.match.denies(h)) {
      if (mutating) { blocked.push(`${h} (read-only asset host: GET only, and this command mutates or probes)`); continue; }
      continue;
    }
    if (!scope.match(h) && !scope.hosts.includes(h)) blocked.push(`${h} (not matched by any in-scope pattern)`);
  }
  return blocked.length
    ? { allow: false, reason: `out of scope: ${blocked.join('; ')}`, scope, blocked, checked }
    : { allow: true, reason: `all ${checked.length} host(s) in scope per ${path.basename(scope.file)}`, scope, blocked: [], checked };
}

// ── CLI ──
const argv = process.argv.slice(2);
const cmd = argv[0];

if (cmd === 'status') {
  const s = resolveScope();
  if (!s) {
    console.log('[scope-guard] INACTIVE — no scope file resolvable.');
    console.log('  looked at: SCOPE_FILE env, .scope-lock, ./scope.md, <OUTROOT>/../scope.md');
    console.log('  Outbound requests are NOT being checked. This is not a scope approval.');
    process.exit(0);
  }
  console.log(`[scope-guard] ACTIVE via ${s.how}`);
  console.log(`  scope file : ${s.file}`);
  console.log(`  allow      : ${s.match.inPats.join(', ') || '(none — allow-all patterns)'}`);
  console.log(`  deny       : ${s.match.outPats.join(', ') || '(none)'}`);
  console.log(`  fixed hosts: ${s.hosts.join(', ') || '(none)'}`);
  console.log(`  read-only  : ${(s.assets && s.assets.pats.join(', ')) || '(none)'}   (GET a static asset only — never testable)`);
  console.log(`  always out : ${NEVER_IN_SCOPE.length} third-party/platform domains (unless listed above)`);
  process.exit(0);
}

if (cmd === 'check') {
  const i = argv.indexOf('--url');
  const hosts = i >= 0 ? hostsInCommand(argv[i + 1]) : hostsInCommand(argv.slice(1).join(' '));
  const d = decide(hosts, i >= 0 ? argv[i + 1] : argv.slice(1).join(' '));
  console.log(JSON.stringify({ allow: d.allow, reason: d.reason, checked: d.checked, blocked: d.blocked, scopeFile: d.scope ? d.scope.file : null }, null, 2));
  process.exit(d.allow ? 0 : 1);
}

if (cmd === 'hook') {
  // Claude Code PreToolUse hook: hook JSON on stdin, decision on stdout.
  let raw = '';
  for await (const chunk of process.stdin) raw += chunk;
  let ev = {};
  try { ev = JSON.parse(raw || '{}'); } catch {}
  const ti = ev.tool_input || ev.toolInput || {};
  const text = [ti.command, ti.url, ti.file_path, JSON.stringify(ti.args || '')].filter(Boolean).join(' ');
  const d = decide(hostsInCommand(text), text);
  if (d.allow) { process.exit(0); }   // silent allow
  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason:
        `SCOPE GUARD: ${d.reason}.\n` +
        `Scope: ${d.scope ? d.scope.file : '(none)'}\n` +
        `This host is not authorized by this engagement. If it genuinely is in scope, add it to the ` +
        `\`\`\`scope or \`\`\`hosts block in that file — do not work around the guard. If it belongs ` +
        `to a platform or vendor, it belongs in THEIR bug bounty programme, not this report.`,
    },
  }));
  process.exit(0);
}

console.error(`usage:
  node net/scope-guard.mjs status
  node net/scope-guard.mjs check "<shell command>"
  node net/scope-guard.mjs check --url <url>
  node net/scope-guard.mjs hook            # PreToolUse hook (hook JSON on stdin)`);
process.exit(2);
