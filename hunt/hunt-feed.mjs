#!/usr/bin/env node
/**
 * hunt-feed.mjs — monitor → hunt bridge, hunting side (audit item 41). Pulls the monitor box's live
 * host feed (hunt-feed/live.jsonl, written by continuous-recon + certstream via monitor-feed.mjs),
 * filters it, and merges the hosts into the hunt queue (hunt-queue build --hosts … is
 * non-destructive: existing queue state is kept). Then: node core/pipeline.mjs --hosts <file> --scope …
 *
 * Usage:
 *   node hunt/hunt-feed.mjs pull [--program "Name"] [--since 2026-10-20] [--scope scope.md] [--min-payout N] [--local] [--no-build]
 *   node hunt/hunt-feed.mjs list [--program "Name"] [--since ISO]           # show what the feed holds
 *
 *   --local    don't scp from the box; use ./monitor-feed/live.jsonl already pulled
 *   --no-build only write out/_queue/monitor-hosts.txt, don't touch the queue
 * Env: OUTROOT(out) + ec2-monitor's MONITOR_* overrides
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { scopeMatcher } from '../lib/scopefile.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2); const cmd = argv[0];
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const flag = (n) => argv.includes(n);
if (!cmd || !['pull', 'list'].includes(cmd)) { console.error('usage: node hunt/hunt-feed.mjs pull|list [--program N] [--since ISO] [--scope f] [--min-payout N] [--local] [--no-build]'); process.exit(1); }
const OUTROOT = path.resolve(process.env.OUTROOT || 'out');
const LOCAL = path.join(HERE, 'monitor-feed'); mkdirSync(LOCAL, { recursive: true });
const FEED = path.join(LOCAL, 'live.jsonl');

if (!flag('--local')) {
  try { execFileSync(process.execPath, [path.join(HERE, '..', 'monitor', 'ec2-monitor.mjs'), 'pull-feed'], { stdio: 'inherit', timeout: 120000 }); }
  catch (e) { console.error(`[hunt-feed] pull from the monitor box failed (${String(e.message || e).slice(0, 100)}) — using the local copy if present`); }
}
if (!existsSync(FEED)) { console.error(`[hunt-feed] no feed at ${FEED} — is the monitor running with monitor-feed.mjs deployed? (node monitor/ec2-monitor.mjs deploy)`); process.exit(1); }
let rows = readFileSync(FEED, 'utf8').split(/\r?\n/).filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
const program = opt('--program'); const since = opt('--since'); const minPay = Number(opt('--min-payout', 0));
if (program) rows = rows.filter(r => (r.program || '').toLowerCase().includes(program.toLowerCase()));
if (since) { const t = Date.parse(since); rows = rows.filter(r => Date.parse(r.ts) >= t); }
if (minPay) rows = rows.filter(r => (r.payout || 0) >= minPay);
const SCOPE = opt('--scope');
if (SCOPE) {
  // Shared matcher, not a local copy: this one used the LOOSE matcher for the deny list too,
  // so '!a.t.com' here also excluded 'x.a.t.com' while hunt-queue and the guard kept it in.
  const inScope = scopeMatcher(SCOPE);
  rows = rows.filter(r => inScope(r.host));
}
// newest event per host
const byHost = new Map(); for (const r of rows) byHost.set(r.host, r);
const hosts = [...byHost.values()].sort((a, b) => (b.payout || 0) - (a.payout || 0) || a.host.localeCompare(b.host));
if (cmd === 'list') { for (const r of hosts) console.log(`${r.ts.slice(0, 16)}  ${(r.program || '-').padEnd(28)} ${String(r.payout ?? '-').padStart(7)}  ${r.url}${r.code ? ` [${r.code}]` : ''}${r.title ? ` ${r.title}` : ''}`); console.error(`[hunt-feed] ${hosts.length} host(s)`); process.exit(0); }

mkdirSync(path.join(OUTROOT, '_queue'), { recursive: true });
const outF = path.join(OUTROOT, '_queue', 'monitor-hosts.txt');
writeFileSync(outF, hosts.map(r => r.url).join('\n') + (hosts.length ? '\n' : ''));
console.log(`[hunt-feed] ${hosts.length} live host(s) from the monitor${program ? ` (program ~ ${program})` : ''}${since ? ` since ${since}` : ''} → ${path.relative(process.cwd(), outF).replace(/\\/g, '/')}`);
if (!hosts.length) process.exit(0);
if (!flag('--no-build')) {
  const args = [path.join(HERE, '..', 'core', 'hunt-queue.mjs'), 'build', '--hosts', outF]; if (SCOPE) args.push('--scope', SCOPE);
  try { execFileSync(process.execPath, args, { stdio: 'inherit', env: { ...process.env, OUTROOT } }); } catch {}
  console.log(`[hunt-feed] next: node core/pipeline.mjs --hosts ${path.relative(process.cwd(), outF).replace(/\\/g, '/')}${SCOPE ? ' --scope ' + SCOPE : ''}   (or --auto / node core/auto-driver.mjs …)`);
}
