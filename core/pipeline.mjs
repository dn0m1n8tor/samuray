#!/usr/bin/env node
/**
 * pipeline.mjs — the single front door. One command that runs the whole flow for a wide-scope
 * engagement: recon (fed in the background) → liveness gate → queue → hunt, one live target at a
 * time, in discovery order, resumable. It advances every free (script) stage by itself and only
 * stops when it needs you to spawn the specialist / revalidate / report agents for the current
 * target — then you re-run the same command to continue.
 *
 * Two ways in:
 *
 *   A) WIDE SCOPE (enumerate first):
 *      node core/pipeline.mjs <engagement-dir> <run> [--scope f] [--all] [--interval N] [--no-recon] [--max-hosts N]
 *
 *   B) FIXED LIST (program gave the in-scope hosts — NO recon, NO subdomain enumeration):
 *      node core/pipeline.mjs --hosts <file> [--scope f] [--no-probe] [--max-hosts N]
 *
 *     <engagement-dir>  program dir (for recon); ec2-recon.mjs is in the framework dir (override: .claude/scripts/)
 *     <run>             run name (e.g. 2026-10-08a)
 *     --hosts f         a plain list of in-scope hosts/URLs (one per line) → skip recon entirely
 *     --scope f         in-scope patterns file (strongly recommended)
 *     --all             include the raw subdomains bucket (widest)
 *     --interval N      recon-feed pull interval in seconds (default 600)
 *     --org "Org"       legal org name for crt.sh cert pivot (also read from ORG= in creds.env)
 *     --no-recon        don't launch/feed recon; just hunt what's already pulled under <run>
 *     --no-probe        (list mode) enqueue the given hosts verbatim, skip the liveness check
 *     --max-hosts N     cap how many NEW targets this session starts (default: unlimited)
 *
 * What one invocation does:
 *   1. ensures recon is feeding the queue in the background (unless --no-recon or already complete),
 *   2. refreshes the queue from the latest verified-live hosts,
 *   3. drives `hunt-queue next` until it reaches an agent boundary (or the queue drains),
 *   4. tells you exactly what to do next.
 *
 * Re-run the same command after spawning the agents it asks for. Nothing is ever re-tested.
 */
import { execFileSync, spawn } from 'node:child_process';
import { agentFor, isPromptOnly } from '../lib/agent-kinds.mjs';
import { liveFile } from '../lib/recon-buckets.mjs';
import { existsSync, readFileSync, writeFileSync, mkdirSync, openSync, readdirSync, appendFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readPatterns, readHosts, readExcludes } from '../lib/scopefile.mjs';
import { parseChecklist } from '../lib/checklist.mjs';
import { logEvent } from '../lib/telemetry.mjs';

// ── auto-load API keys from creds.env so all child scripts inherit them ──
(function loadCredsEnv() {
  const HERE_ = path.dirname(fileURLToPath(import.meta.url));
  for (const f of [process.env.CREDS, path.resolve('creds.env'), path.join(HERE_, 'creds.env')].filter(Boolean)) {
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, 'utf8').split(/\r?\n/)) {
      const t = line.trim(); if (!t || t.startsWith('#')) continue;
      const eq = t.indexOf('='); if (eq < 1) continue;
      const k = t.slice(0, eq).trim(), v = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      if (!process.env[k]) process.env[k] = v;
    }
    break;
  }
})();

const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? (argv[i + 1] ?? true) : def; };
const flag = (name) => argv.includes(name);
const BOOL_FLAGS = ['--all', '--no-recon', '--no-probe', '--auto'];
const pos = argv.filter((a, i) => a !== 'automatic' && !a.startsWith('--') && !(i > 0 && argv[i - 1].startsWith('--') && !BOOL_FLAGS.includes(argv[i - 1])));

const SCOPE = opt('--scope');             // scope.md (or plain .txt)
const explicitHosts = opt('--hosts');     // force a fixed list regardless of scope
const ENG = pos[0]; const RUN = pos[1];

// AUTO-ROUTE from the scope: any in-scope wildcard (*.x) → deep recon; otherwise test the listed
// domains directly (no recon). An explicit --hosts always forces direct list mode.
const scopePatterns = SCOPE ? readPatterns(SCOPE) : [];
const inScopePats = scopePatterns.filter(p => !p.startsWith('!'));
const wildcards = inScopePats.filter(p => /\*/.test(p));
const hasWildcard = wildcards.length > 0;

let MODE;   // 'recon' (wide) | 'list' (explicit --hosts) | 'derived' (hosts from scope) | 'need-eng' | 'usage'
if (explicitHosts) MODE = 'list';
else if (!SCOPE) MODE = (ENG && RUN) ? 'recon' : 'usage';
else if (hasWildcard) MODE = (ENG && RUN) ? 'recon' : 'need-eng';
else MODE = 'derived';
if (MODE === 'usage') {
  console.error('usage:\n  node core/pipeline.mjs --scope scope.md                          # auto-route: wildcard → recon (needs <eng> <run>); else test listed domains\n  node core/pipeline.mjs <engagement-dir> <run> --scope scope.md   # wide scope / deep recon\n  node core/pipeline.mjs --hosts <file> [--scope scope.md]         # force an explicit fixed list\n  add --auto (or "automatic")                                 # hands-off autonomous mode — see AUTO-MODE.md');
  process.exit(1);
}
let HOSTSF = explicitHosts;               // for MODE==='derived' this is materialised during orchestrate
const DIRECT = MODE !== 'recon';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const HUNTQ = path.join(HERE, 'hunt-queue.mjs');
const FEED = path.join(HERE, '..', 'recon', 'recon-feed.mjs');
const PROBE = path.join(HERE, '..', 'recon', 'probe-live.mjs');
const RLUP = path.join(HERE, '..', 'report', 'rollup.mjs');
const VCREDS = path.join(HERE, '..', 'auth', 'validate-creds.mjs');
const REGBRIEF = path.join(HERE, '..', 'auth', 'register-briefing.mjs');
const LOGINBRIEF = path.join(HERE, '..', 'auth', 'login-briefing.mjs');
// OUTROOT defaults to ./out, which is right when cwd is the engagement dir (the /pentest
// shape) and a silent trap when cwd is the framework itself (the /hunt shape: `cd $FW` then
// run). Forgetting the env var there would write a whole engagement into the framework repo,
// untracked and invisible. Refuse instead of guessing.
const FWROOT = path.resolve(HERE, '..');
if (!process.env.OUTROOT && path.resolve(process.cwd()) === FWROOT) {
  console.error(`
  OUTROOT is not set and the working directory is the framework itself:
    ${FWROOT}

  Defaulting to ./out here would write engagement output into the framework repo.
  Set OUTROOT to the engagement's own output directory, e.g.

    OUTROOT=C:/path/to/bounty/<program>/_out node core/pipeline.mjs --scope <scope.md>

  Reuse the engagement's existing out/ or _out/ if it already has one, so a resume lands on
  the existing work instead of starting a second run beside it.
`);
  process.exit(2);
}
const OUTROOT = path.resolve(process.env.OUTROOT || 'out');
process.env.OUTROOT = OUTROOT;
const QDIR = path.join(OUTROOT, '_queue');
const QFILE = path.join(QDIR, 'queue.json');
const PIDF = path.join(QDIR, 'recon-feed.pid');
const FEEDLOG = path.join(QDIR, 'recon-feed.log');
const ENGDIR = ENG ? path.resolve(ENG) : null;
const BRIDGE_ENG = ENGDIR ? path.join(ENGDIR, '.claude', 'scripts', 'ec2-recon.mjs') : null;
const BRIDGE_FW = path.join(HERE, '..', 'recon', 'ec2-recon.mjs');
// An engagement-local bridge WINS over the framework one, because the older generation of it
// pairs with a different on-box layout (~/deep-discovery.sh + seeds-<run>.txt via a recon-run.sh
// wrapper, vs the framework's ~/hunt-scripts/ + recon-roots-<run>.txt) and switching an in-flight
// engagement to the other one would point at paths that do not exist there.
//
// But a shadow has to be VISIBLE. Seventeen engagements carry a copy from Sept/Oct 2026, so a
// framework fix can land, pass its tests, and still not be what runs — with nothing on screen
// saying which bridge executed. Name it, with its date.
const BRIDGE = (BRIDGE_ENG && existsSync(BRIDGE_ENG)) ? BRIDGE_ENG : existsSync(BRIDGE_FW) ? BRIDGE_FW : null;
if (BRIDGE && BRIDGE === BRIDGE_ENG && existsSync(BRIDGE_FW)) {
  let when = '';
  try { when = ` (${statSync(BRIDGE_ENG).mtime.toISOString().slice(0, 10)})`; } catch { }
  console.log(`[pipeline] NOTE: using the engagement's own EC2 bridge${when}, not the framework's.`);
  console.log(`[pipeline]   ${BRIDGE_ENG}`);
  console.log(`[pipeline]   Framework fixes to recon/ec2-recon.mjs do NOT apply to this run.`);
  console.log(`[pipeline]   Delete the engagement copy to pick up the framework bridge.`);
}
const DEEPFINAL = (ENGDIR && RUN) ? path.join(ENGDIR, 'recon', 'enum-results', RUN, 'deep-final') : null;
// Resolved across both pipeline generations — see lib/recon-buckets.mjs. Hardcoding
// 'live-verified.txt' here meant a powerhouse run (which writes live-real.txt) could never open
// this gate, so a sweep that found thousands of live hosts reported as a dead target.
// Re-resolved on access because the recon phase CREATES this file mid-run.
const liveNow = () => (DEEPFINAL ? liveFile(DEEPFINAL, null) : null);
const LIVEF = liveNow();

const ALL = flag('--all'); const INTERVAL = opt('--interval', '600');
const NORECON = flag('--no-recon'); const NOPROBE = flag('--no-probe'); const MAXHOSTS = opt('--max-hosts');
let ORG = opt('--org');
// AUTO = hands-off mode: the driver (a Claude session) runs the whole loop with no prompts, spawns
// every agent wave itself, logs blockers and keeps going. --auto forces active testing + cert
// tolerance and emits out/_auto/next.json describing the single next action for the driver.
const AUTO = flag('--auto') || flag('automatic');
if (AUTO) { process.env.AUTHORIZED = process.env.AUTHORIZED || '1'; process.env.INSECURE_TLS = process.env.INSECURE_TLS || '1'; process.env.HUNT_AUTO = '1'; }
const AUTODIR = path.join(QDIR, '..', '_auto');
// out-of-scope vuln classes from scope.md's ```exclude block → skipped by dispatch + merge (via env, which
// propagates through hunt-queue → hunt.mjs → dispatch/merge). Set once here.
// Hand the crawler the program boundary from scope.md:
//   SCOPE     = in-scope roots (wildcards stripped) → which hosts may be NAVIGATED
//   HOST_DENY = the `!` lines  → hosts that must never be navigated, mapped or cookie'd
// Endpoint mapping itself is wider (MAP_ALL in surface-mapper): once we are on an in-scope host we
// follow its integrations. Without these two exports the crawler falls back to seed-host-only and
// silently fails to map sibling API hosts such as ajax.staging.<target>.
// A leading '=' (exact-host scope) is stripped here too: it is scope syntax, not part of the
// hostname, and leaving it in makes the crawler's navigation root an unmatchable string.
const inScopeRoots = scopePatterns.filter(x => !String(x).startsWith('!')).map(x => String(x).replace(/^(?:=|\*\.)/, '').toLowerCase()).filter(Boolean);
const hostDenies = scopePatterns.filter(x => String(x).startsWith('!')).map(x => String(x).slice(1).replace(/^(?:=|\*\.)/, '').toLowerCase()).filter(Boolean);
if (SCOPE) process.env.SCOPE_FILE = path.resolve(SCOPE);   // taxonomy.mjs reads a ```tags block from it (item 37)
// Publish the active scope for net/scope-guard.mjs. The guard runs as a PreToolUse hook in a
// DIFFERENT process (the Claude Code session), so it cannot see this process's SCOPE_FILE — and
// without it the guard stays inactive and raw curl / Interceptor keep bypassing scope entirely,
// which is the whole gap it exists to close.
if (SCOPE) {
  try {
    writeFileSync(path.join(HERE, '..', '.scope-lock'), `${path.resolve(SCOPE)}\n# engagement scope active since ${new Date().toISOString()} — net/scope-guard.mjs reads line 1\n`);
    console.log(`[pipeline] scope lock written — outbound-request guard ACTIVE for ${path.basename(path.resolve(SCOPE))}`);
  } catch (e) { console.error(`[pipeline] ⚠ could not write .scope-lock (${e.message}) — scope-guard will stay INACTIVE for raw curl / browser requests`); }
}
if (inScopeRoots.length) { process.env.SCOPE = inScopeRoots.join(','); console.log(`[pipeline] crawler navigation scope: ${inScopeRoots.join(', ')}`); }
if (hostDenies.length) { process.env.HOST_DENY = hostDenies.join(','); console.log(`[pipeline] crawler HARD DENY (never touched): ${hostDenies.join(', ')}`); }
const EXCLUDES = SCOPE ? readExcludes(SCOPE) : [];
if (EXCLUDES.length) { process.env.HUNT_EXCLUDE = EXCLUDES.join(','); console.log(`[pipeline] excluding out-of-scope classes: ${EXCLUDES.join(', ')}`); }
if (!process.env.ROLE_ORDER) {
  const _creds = process.env.CREDS || path.resolve('creds.env');
  try { const m = readFileSync(_creds, 'utf8').match(/^ROLE_ORDER\s*=\s*"?([^"\r\n]*)"?/im); if (m) { process.env.ROLE_ORDER = m[1]; console.log(`[pipeline] role ranking: ${m[1]}`); } } catch {}
  if (!ORG) { try { const m = readFileSync(_creds, 'utf8').match(/^ORG\s*=\s*"?([^"\r\n]*)"?/im); if (m) { ORG = m[1].trim(); console.log(`[pipeline] org (from creds.env): ${ORG}`); } } catch {} }
}
const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const banner = (t) => console.log(`\n${'═'.repeat(72)}\n${t}\n${'═'.repeat(72)}`);
const node = (args, extra = {}) => { try { execFileSync(process.execPath, args, { stdio: 'inherit', env: { ...process.env }, ...extra }); return 0; } catch (e) { return e.status ?? 1; } };
const bridgeOut = (args) => { try { return execFileSync(process.execPath, [BRIDGE, ...args], { cwd: ENGDIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { return (e.stdout || '') + (e.stderr || ''); } };

const pidAlive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
function reconComplete() { if (!existsSync(BRIDGE)) return true; return /RECON-COMPLETE present|run finished/i.test(bridgeOut(['status', RUN]) || ''); }

// ── AUTO mode: machine-readable handoff for the hands-off driver ──
function logBlocker(reason, detail) {
  if (!AUTO) return;
  mkdirSync(AUTODIR, { recursive: true });
  try { appendFileSync(path.join(AUTODIR, 'blockers.md'), `- [${new Date().toISOString()}] ${reason}${detail ? ` — ${detail}` : ''}\n`); } catch {}
}
function emitNext(r) {
  if (!AUTO) return null;
  mkdirSync(AUTODIR, { recursive: true });
  let next = { state: r.kind };
  if (r.kind === 'agent') {
    const dir = path.resolve(OUTROOT, r.target);
    const rel = path.relative(process.cwd(), dir).replace(/\\/g, '/');
    let agents = [];
    if (r.phase === 'comprehend') {
      agents = [{ skill: 'hunt-comprehend', agent: agentFor('hunt-comprehend'), prompt: `${rel}/briefings/_comprehend.md`, writes: `${rel}/features/feature-model.json` }];
    } else if (r.phase === 'specialists') {
      const bdir = path.join(dir, 'briefings');
      for (const f of (existsSync(bdir) ? readdirSync(bdir) : [])) {
        if (!f.endsWith('.md') || f.startsWith('_') || f.endsWith('.checklist.md')) continue;
        const spec = f.replace(/\.md$/, '');
        const hasFind = existsSync(path.join(dir, 'findings', spec + '.json'));
        const ckPath = path.join(bdir, spec + '.checklist.md');
        const ckComplete = existsSync(ckPath) ? parseChecklist(readFileSync(ckPath, 'utf8')).complete : false;
        if (hasFind && ckComplete) continue;   // already fully done — skip
        agents.push({ skill: spec, agent: agentFor(spec), prompt: `${rel}/briefings/${spec}.md`, checklist: `${rel}/briefings/${spec}.checklist.md`, writes: `${rel}/findings/${spec}.json` });
      }
    } else if (r.phase === 'revalidate') {
      agents = [{ skill: 'hunt-revalidate', agent: agentFor('hunt-revalidate'), prompt: `${rel}/validation/briefing.md`, writes: `${rel}/validation/verdicts.json` }];
    } else if (r.phase === 'chain') {
      agents = [{ skill: 'hunt-chain', agent: agentFor('hunt-chain'), prompt: `${rel}/chains/briefing.md`, writes: `${rel}/chains/chains.json` }];
    } else if (r.phase === 'reporting') {
      agents = [{ skill: 'hunt-report', agent: agentFor('hunt-report'), prompt: `${rel}/reports/_briefing.md`, writes: `${rel}/reports/` }];
    }
    next = { state: 'agents', target: r.target, phase: r.phase, dir: rel, agents };
  } else if (r.kind === 'drained') {
    next = (DIRECT || reconComplete()) ? { state: 'complete' } : { state: 'idle' };
  }
  next.generatedAt = new Date().toISOString();
  writeFileSync(path.join(AUTODIR, 'next.json'), JSON.stringify(next, null, 2));
  return next;
}

// ── STEP 0: credential bootstrap — validate the creds, register an account if none work ──
// Runs before any testing and ALWAYS prints a visible CREDS banner so you can see, the moment a
// test starts, whether you're authenticated and as whom. If no role logs in, it hands off to a
// register agent (auto: via next.json; manual: prints the briefing path) and then testing proceeds
// with whatever session exists (authenticated if registration succeeded, else logged-out).
function credsBootstrap() {
  const code = node([VCREDS]);          // writes out/_creds/status.json, exit 0 = a role is valid
  const st = rj(path.join(OUTROOT, '_creds', 'status.json')) || {};
  const roles = st.roles || [];
  const okN = roles.filter(r => r.ok).length;
  banner('STEP 0 · CREDENTIALS');
  if (!roles.length && !st.loginUrl) {
    console.log('  no creds.env / no LOGIN_URL — nothing to validate.');
  } else {
    for (const r of roles) console.log(`  ${r.ok ? '✓' : '✗'} ${r.role.padEnd(12)} ${r.reason}`);
    console.log(`  → ${okN}/${roles.length || 0} role(s) usable · session: ${okN ? 'AUTHENTICATED' : 'logged-out'}`);
  }
  if (code === 0) return 'ok';           // at least one role valid → go
  // TRUST THE ARTIFACT, NOT THE EXIT CODE. validate-creds.mjs has twice been seen
  // exiting non-zero on a libuv teardown assertion AFTER it successfully validated
  // roles and wrote status.json. Gating on the exit code alone threw a working
  // authenticated session away and sent the engagement down the register/capture
  // path, which is how one engagement ended up logged-out with a valid session in hand.
  if (okN > 0) {
    console.log(`  validate-creds exited ${code}, but status.json reports ${okN}/${roles.length} usable role(s).`);
    console.log('  The exit code is unreliable (libuv teardown); trusting the validated roles and proceeding AUTHENTICATED.');
    return 'ok';
  }
  // A prior bootstrap attempt already hit a wall (code never arrives, SSO/CAPTCHA blocked, sign-up
  // gated) → don't loop forever: proceed logged-out and leave it for the human.
  if (existsSync(path.join(OUTROOT, '_creds', 'register-blocked.md'))) {
    console.log('  a prior login/registration attempt was blocked (out/_creds/register-blocked.md) — proceeding logged-out.');
    logBlocker('credential bootstrap blocked — testing logged-out', 'out/_creds/register-blocked.md');
    return 'degraded';
  }
  // Two routes when there's no working session:
  //   CAPTURE  — accounts exist but login can't be scripted (passwordless/SSO/MFA) → browser login
  //   REGISTER — there are literally no accounts → sign one up
  const capture = !!st.needCapture && (st.roles || []).length > 0;
  const brief = capture ? LOGINBRIEF : REGBRIEF;
  const briefName = capture ? 'login-briefing.md' : 'register-briefing.md';
  const skill = capture ? 'hunt-login' : 'hunt-register';
  node([brief, ...(SCOPE ? ['--scope', SCOPE] : [])]);
  const briefRel = path.relative(process.cwd(), path.join(OUTROOT, '_creds', briefName)).replace(/\\/g, '/');
  const writes = capture ? `${path.relative(process.cwd(), path.join(OUTROOT, '_creds')).replace(/\\/g, '/')}/session-<role>.json` : 'creds.env';
  if (AUTO) {
    mkdirSync(AUTODIR, { recursive: true });
    writeFileSync(path.join(AUTODIR, 'next.json'), JSON.stringify({
      state: capture ? 'login' : 'register',
      agent: { skill, prompt: briefRel, writes, revalidate: 'node auth/validate-creds.mjs' },
      note: capture
        ? 'Log in once per role in a browser (read any emailed code over Gmail), save the session, then re-run the pipeline to resume authenticated.'
        : 'Register a throwaway in-scope account, then re-run the pipeline to resume authenticated.',
      generatedAt: new Date().toISOString(),
    }, null, 2));
    logBlocker(capture ? 'no working session — browser login capture needed' : 'no accounts — registration needed', briefRel);
    console.log(`  [auto] no usable session → ${skill.toUpperCase()} agent needed. Brief: ${briefRel}`);
    console.log(`  [auto] plan → ${path.join(AUTODIR, 'next.json').replace(/\\/g, '/')}. Spawn ${skill}, write ${writes}, re-run.`);
    return capture ? 'capture' : 'register';
  }
  console.log(capture
    ? `  accounts exist but login isn't scriptable. Capture a browser session to test authenticated:`
    : `  no accounts. To test authenticated, register one first:`);
  console.log(`     brief → ${briefRel}   (then: node auth/validate-creds.mjs && re-run)`);
  console.log('  proceeding logged-out for now.');
  return capture ? 'capture' : 'register';
}

// ── 1. ensure recon is feeding the queue in the background ──
function ensureRecon() {
  if (NORECON) { console.log('[pipeline] --no-recon: not launching recon; hunting the already-pulled set.'); return 'skipped'; }
  if (!existsSync(BRIDGE)) { console.log(`[pipeline] no EC2 bridge at ${BRIDGE} — skipping recon, hunting what's present.`); return 'skipped'; }
  const prev = rj(PIDF);
  if (prev && pidAlive(prev.pid)) { console.log(`[pipeline] recon-feed already running (pid ${prev.pid}) → log ${FEEDLOG}`); return 'running'; }
  if (reconComplete()) { console.log('[pipeline] recon already COMPLETE on the box — full set should be pulled.'); return 'complete'; }
  mkdirSync(QDIR, { recursive: true });
  const feedArgs = [FEED, ENGDIR, RUN, '--interval', String(INTERVAL)]; if (SCOPE) feedArgs.push('--scope', SCOPE); if (ALL) feedArgs.push('--all'); if (ORG) feedArgs.push('--org', ORG);
  const out = openSync(FEEDLOG, 'a');
  const child = spawn(process.execPath, feedArgs, { cwd: process.cwd(), detached: true, stdio: ['ignore', out, out] });
  writeFileSync(PIDF, JSON.stringify({ pid: child.pid, run: RUN, startedAt: new Date().toISOString() }));
  child.unref();
  console.log(`[pipeline] launched recon-feed in the background (pid ${child.pid}). It starts the box, enumerates, and merges verified-live hosts into the queue every ${INTERVAL}s.`);
  console.log(`[pipeline]   watch it:  tail -f ${FEEDLOG}`);
  return 'launched';
}

// ── 2. refresh the queue from the latest verified-live hosts (non-destructive) ──
function refreshQueue() {
  // Re-resolve: the recon phase may have created the bucket since startup, and which NAME it
  // created depends on which generation of the box script ran. Logged (not silent) so a fallback
  // to the box's own un-re-probed set is visible in the run output.
  const live = DEEPFINAL ? liveFile(DEEPFINAL, console.log) : null;
  if (!live) return false;
  let liveArg = live;
  // ── listed start URLs survive a WILDCARD scope too ──────────────────────────────────────────
  // A ```hosts entry is in scope by assertion — the programme named it. But recon mode built the
  // queue from the box's buckets alone, so in a scope that mixes a wildcard with hand-listed
  // entry points (`*.x.pm` plus two exact start URLs on a host OUTSIDE that subtree), every
  // listed entry point was dropped: not enumerated, so not live-verified, so never a candidate.
  // The run then hunted whatever recon happened to find and exited 0. Probe the listed entries
  // and union them into the liveness set, so they are gated exactly like a discovered host —
  // present if they answer, counted as "no live port" if they do not, never silently absent.
  const listed = SCOPE ? readHosts(SCOPE) : [];
  if (listed.length) {
    mkdirSync(QDIR, { recursive: true });
    const listedF = path.join(QDIR, 'listed-hosts.txt');
    const listedLive = path.join(QDIR, 'listed-live.txt');
    writeFileSync(listedF, listed.join('\n') + '\n');
    console.log(`[pipeline] scope lists ${listed.length} explicit start URL(s) alongside the wildcard — liveness-checking them too`);
    if (node([PROBE, '--hosts', listedF, '--out', listedLive]) === 0 && existsSync(listedLive)) {
      const lines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };
      const union = [...new Set([...lines(live), ...lines(listedLive)])];
      const unionF = path.join(QDIR, 'live-union.txt');
      writeFileSync(unionF, union.join('\n') + '\n');
      liveArg = unionF;   // no companion .json → hunt-queue reads the .txt URLs directly
    }
  }
  const args = [HUNTQ, 'build', '--from', DEEPFINAL]; if (SCOPE) { args.push('--scope', SCOPE); if (listed.length) args.push('--hosts', SCOPE); } if (ALL) args.push('--all'); args.push('--live-only', liveArg);
  node(args);
  return true;
}

// ── 3. drive hunt-queue next until an agent boundary or the queue drains ──
const AGENT_PHASES = new Set(['comprehend', 'specialists', 'revalidate', 'chain', 'reporting']);
const sigOf = (q) => q.hosts.map(h => `${h.key}:${h.state}:${h.phase || ''}`).join('|');
function driveToBoundary() {
  let prevSig = null;
  for (let guard = 0; guard < 2000; guard++) {
    const nextArgs = [HUNTQ, 'next']; if (MAXHOSTS) nextArgs.push('--max-hosts', String(MAXHOSTS));
    node(nextArgs);
    const q = rj(QFILE); if (!q) return { kind: 'noqueue' };
    const active = q.hosts.find(h => h.state === 'active' && AGENT_PHASES.has(h.phase));
    if (active) return { kind: 'agent', target: active.key || active.host, phase: active.phase };
    const pending = q.hosts.some(h => h.state === 'pending');
    const anyActive = q.hosts.some(h => h.state === 'active');
    if (!pending && !anyActive) return { kind: 'drained', q };
    const sig = sigOf(q);
    if (sig === prevSig) return { kind: 'stalled', q };  // next made no progress (e.g. --max-hosts cap hit)
    prevSig = sig;
    // else a target just completed/skipped and more remain → loop to the next target
  }
  return { kind: 'guard' };
}

// ── list mode: build the queue straight from the provided hosts (no recon) ──
function buildFromList() {
  mkdirSync(QDIR, { recursive: true });
  let liveArg = null;
  if (!NOPROBE) {
    const liveOut = path.join(QDIR, 'live-verified.txt');
    console.log('[pipeline] liveness-checking the provided hosts (probe-live)…');
    if (node([PROBE, '--hosts', HOSTSF, '--out', liveOut]) === 0 && existsSync(liveOut)) liveArg = liveOut;
  } else {
    console.log('[pipeline] --no-probe: enqueuing the provided hosts verbatim (no liveness check).');
  }
  // derived mode: the host list IS the authoritative in-scope set, so don't re-filter it by the
  // scope patterns (they'd drop hosts-block entries). Explicit --hosts mode keeps --scope as a guard.
  const args = [HUNTQ, 'build', '--hosts', HOSTSF]; if (SCOPE && MODE !== 'derived') args.push('--scope', SCOPE);
  if (liveArg) args.push('--live-only', liveArg);
  node(args);
}

// ── orchestrate ──
const RERUN =
  MODE === 'recon'  ? `node core/pipeline.mjs ${ENG} ${RUN}${SCOPE ? ' --scope ' + SCOPE : ''}${ALL ? ' --all' : ''}` :
  MODE === 'derived' ? `node core/pipeline.mjs --scope ${SCOPE}${NOPROBE ? ' --no-probe' : ''}` :
                       `node core/pipeline.mjs --hosts ${explicitHosts}${SCOPE ? ' --scope ' + SCOPE : ''}${NOPROBE ? ' --no-probe' : ''}`;

if (MODE === 'need-eng') {
  banner('PIPELINE  ·  wildcard scope → deep recon needed');
  console.error(`  scope has wildcard(s): ${wildcards.join(', ')}`);
  console.error('  deep recon runs on the EC2 box, so it needs an engagement dir + run name:');
  console.error(`\n     node core/pipeline.mjs <engagement-dir> <run> --scope ${SCOPE}\n`);
  logBlocker('wildcard scope needs an engagement dir + run for recon', wildcards.join(', '));
  if (AUTO) { mkdirSync(AUTODIR, { recursive: true }); writeFileSync(path.join(AUTODIR, 'next.json'), JSON.stringify({ state: 'need-eng', wildcards, generatedAt: new Date().toISOString() }, null, 2)); }
  process.exit(1);
}

// STEP 0 — always run the credential bootstrap first, so the first thing you see when a test
// starts is who you're authenticated as. In AUTO mode, if registration is needed, stop here and
// let the driver spawn the register agent (then re-run); testing shouldn't start unauthenticated
// when we could register first.
const credsState = credsBootstrap();
if (AUTO && (credsState === 'register' || credsState === 'capture')) process.exit(0);

let reconState = 'skipped';
if (DIRECT) {
  if (MODE === 'derived') {
    mkdirSync(QDIR, { recursive: true });
    // union of the scope-block exact hosts + the hosts-block entries, minus anything the !out lines exclude
    const hostnameOf = (s) => { try { return new URL(s.includes('://') ? s : 'https://' + s).hostname; } catch { return String(s).replace(/^https?:\/\//, '').split('/')[0].split(':')[0]; } };
    const matchHost = (host, pat) => { host = host.toLowerCase(); pat = pat.toLowerCase(); if (pat.startsWith('*.')) { const b = pat.slice(2); return host === b || host.endsWith('.' + b); } return host === pat || host.endsWith('.' + pat); };
    const matchHostDeny = (host, pat) => { host = host.toLowerCase(); pat = pat.toLowerCase(); if (pat.startsWith('*.')) { const b = pat.slice(2); return host === b || host.endsWith('.' + b); } return host === pat; };
    // A scope PATTERN is not a hostname. '=host' means "this exact host, no subdomains" and the
    // '=' is syntax; '*.' likewise. Writing a pattern through verbatim made probe-live resolve
    // "=host", which NXDOMAINs, so every exact-host entry in the scope block was recorded DEAD and
    // the queue silently collapsed to whatever the ```hosts block happened to list. On a client
    // pentest — the exact case '=' was added for — that threw away almost the whole authorized
    // scope while still exiting 0, which is indistinguishable from a target with one live host.
    const bare = (p) => String(p).trim().replace(/^(?:=|\*\.)/, '');
    // A DENY pattern is normalised differently, and the difference matters. Stripping '=' is safe
    // (it only ever meant "exact", which is already matchHostDeny's default), but stripping '*.'
    // would turn '!*.x.com' into an exact deny on x.com and stop excluding sub.x.com — i.e. it
    // would WEAKEN the guard. Deny semantics only ever widen here.
    const bareDeny = (p) => String(p).trim().replace(/^=/, '');
    const outPats = scopePatterns.filter(p => p.startsWith('!')).map(p => bareDeny(p.slice(1)));
    const hosts = [...new Set([...readHosts(SCOPE), ...inScopePats.filter(p => !/\*/.test(p)).map(bare)])]
      .filter(h => !outPats.some(p => matchHostDeny(hostnameOf(h), p)));
    if (!hosts.length) { console.error(`\n[pipeline] ${SCOPE} has no wildcard and no explicit hosts — add an in-scope domain / a \`\`\`hosts entry, or a *.wildcard for recon.`); logBlocker('no in-scope hosts in scope.md (no wildcard, no listed domains)'); if (AUTO) { mkdirSync(AUTODIR, { recursive: true }); writeFileSync(path.join(AUTODIR, 'next.json'), JSON.stringify({ state: 'empty', generatedAt: new Date().toISOString() }, null, 2)); } process.exit(1); }
    HOSTSF = path.join(QDIR, 'scope-derived-hosts.txt');
    writeFileSync(HOSTSF, hosts.join('\n') + '\n');
    banner(`PIPELINE  ·  no wildcard in scope → testing ${hosts.length} listed domain(s) directly (no recon)`);
    console.log(`  ${hosts.join('  ')}`);
  } else {
    banner(`PIPELINE  ·  fixed host list  ·  ${HOSTSF}`);
  }
  console.log('[pipeline] list mode — no recon / no subdomain enumeration.');
  buildFromList();
  if (!existsSync(QFILE)) { console.log('\n[pipeline] no in-scope live hosts from the list — check the file / scope.'); process.exit(0); }
} else {
  banner(`PIPELINE  ·  ${ENG}  ·  run ${RUN}${hasWildcard ? `  ·  wildcard scope (${wildcards.join(', ')}) → deep recon` : ''}`);
  reconState = ensureRecon();
  const built = refreshQueue();
  if (!built && !existsSync(QFILE)) {
    console.log(`\n[pipeline] no verified-live hosts yet and no existing queue.`);
    if (DEEPFINAL) liveFile(DEEPFINAL, console.log);   // names every bucket it looked for
    console.log(reconState === 'launched' || reconState === 'running'
      ? `[pipeline] recon is warming up — re-run in a few minutes:  ${RERUN}`
      : `[pipeline] run deep-discovery first (or drop --no-recon), then re-run.`);
    process.exit(0);
  }
}

const r = driveToBoundary();
const nx = emitNext(r);
if (r.kind === 'agent') {
  banner(`⚡ AGENT BOUNDARY — ${r.target}  (${r.phase})`);
  if (AUTO) {
    console.log(`  [auto] spawn ${nx.agents.length} agent(s) for ${r.phase}: ${nx.agents.map(a => isPromptOnly(a.skill) ? `${a.skill} [general-purpose, no skill]` : a.skill).join(', ')}`);
    console.log(`  [auto] plan written → ${path.join(AUTODIR, 'next.json').replace(/\\/g, '/')}`);
  } else {
    console.log('  Spawn the agents printed just above for THIS target, write their output under');
    console.log(`  ${OUTROOT}/${r.target}/, then re-run to continue:`);
    console.log(`\n     ${RERUN}\n`);
  }
} else if (r.kind === 'drained') {
  const done = r.q.hosts.filter(h => h.state === 'done').length, skip = r.q.hosts.filter(h => h.state === 'skipped').length;
  // Hosts whose crawl never finished are UNTESTED. They must never be folded into a
  // completion claim, or the run reads as "all clear" for targets nobody looked at.
  const errored = r.q.hosts.filter(h => h.state === 'error');
  const untested = errored.length;
  if (DIRECT || reconComplete()) {
    if (existsSync(PIDF)) { const p = rj(PIDF); if (p && pidAlive(p.pid)) { try { process.kill(p.pid); } catch {} } }
    if (AUTO) { // write a run summary for when you come back
      const confirmedOf = (h) => { const rep = rj(path.join(OUTROOT, h.key, 'report.json')); return rep ? (rep.confirmed || []).length : 0; };
      const rows = r.q.hosts.map(h => ({ key: h.key, state: h.state, confirmed: h.state === 'done' ? confirmedOf(h) : 0 }));
      const totalConfirmed = rows.reduce((a, b) => a + b.confirmed, 0);
      let md = `# Auto run summary — ${new Date().toISOString()}\n\ndone ${done} · skipped ${skip} · untested ${untested} · confirmed findings ${totalConfirmed}\n\n`;
      if (untested) md += `> **WARNING: ${untested} target(s) were never assessed** — their crawl stage failed (timeout/crash).\n> Zero findings for these hosts means "not tested", NOT "nothing found". Retry them.\n\n`;
      md += `| target | state | confirmed |\n|---|---|---|\n`;
      rows.forEach(x => md += `| ${x.key} | ${x.state}${x.state === 'error' ? ' (UNTESTED)' : ''} | ${x.confirmed} |\n`);
      md += `\nReports: out/<target>/reports/ · blockers: _auto/blockers.md\n`;
      mkdirSync(AUTODIR, { recursive: true }); writeFileSync(path.join(AUTODIR, 'summary.md'), md);
    }
    node([RLUP], { cwd: process.cwd() });   // engagement-level rollup → out/REPORT.md (cross-host deduped)
    logEvent({ event: 'complete', done, skipped: skip, untested });
    if (untested) {
      banner(`⚠ PIPELINE FINISHED WITH ${untested} UNTESTED TARGET(S) — this is NOT a clean run`);
      console.log(`  These hosts' crawl stage never finished, so they were never assessed:`);
      for (const h of errored) console.log(`    ✗ ${h.key}${h.attempts ? `  (attempts: ${h.attempts})` : ''} — ${h.note || 'crawl did not finish'}`);
      console.log(`  Treat their 0 findings as "unknown", not "clean". Retry with more headroom:`);
      console.log(`    STAGE_TIMEOUT=90 MAX_PAGES=25 ${RERUN}`);
    } else {
      banner(`✓ PIPELINE COMPLETE — every ${DIRECT ? 'in-scope' : 'verified-live'} target handled`);
    }
    console.log(`  done ${done} · skipped ${skip}${untested ? ` · untested ${untested}` : ''}. Consolidated report → ${OUTROOT}/REPORT.md · per-target → ${OUTROOT}/<target>/reports/.`);
    console.log(`  run timeline (time/tokens): node "${path.join(HERE, '..', 'lib', 'telemetry.mjs')}"`);
    if (AUTO) console.log(`  [auto] summary → ${path.join(AUTODIR, 'summary.md').replace(/\\/g, '/')}`);
  } else {
    banner('PIPELINE IDLE — all current live targets handled, recon still discovering');
    console.log('  recon-feed is still enumerating; it will add more live targets to the queue.');
    console.log(`  re-run shortly:  ${RERUN}`);
  }
} else if (r.kind === 'stalled') {
  banner('PIPELINE PAUSED — no new target started');
  console.log(MAXHOSTS ? `  --max-hosts ${MAXHOSTS} cap reached this session. Re-run without the cap (or in a new session) to continue:` : '  the next target could not start — check: node core/hunt-queue.mjs status');
  console.log(`  ${RERUN}`);
} else {
  console.log(`\n[pipeline] stopped (${r.kind}). Check: node core/hunt-queue.mjs status`);
}
