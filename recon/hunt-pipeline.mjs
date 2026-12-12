#!/usr/bin/env node
/**
 * hunt-pipeline.mjs — recon-to-hunt bridge for the continuous monitor.
 *
 * The monitor server scores every newly-discovered live host and writes the result
 * to reports/_top-100.json. Turning that into actual hunts was manual: copy the
 * file down, eyeball it, make engagement dirs, write scope.md, launch /hunt. This
 * closes that gap end to end.
 *
 * What it does:
 *   1. pulls the scored list off the monitor server (or reads a local copy)
 *   2. drops hosts that are already queued, already hunted, or known noise
 *   3. optionally control-probes each domain and drops catch-all phantoms
 *   4. creates the engagement dir and scope.md -- MERGING into an existing
 *      scope.md rather than skipping it, which is where expand-queue.mjs stops
 *   5. emits a prioritised plan plus ready-to-run /hunt commands and .bat launchers
 *
 * Why the filtering matters: a scored list is not a hunt list. One night's feed
 * carried 935 hosts, of which 779 were bare redirects and several hundred were
 * customer-owned subdomains (Tumblr blogs, FANBOX creator pages, per-tenant
 * consoles). Those look perfect -- 200, unique titles -- and are never the
 * target's attack surface.
 *
 * Usage:
 *   node recon/hunt-pipeline.mjs --pull                      # preview (dry-run)
 *   node recon/hunt-pipeline.mjs --pull --write --runners    # commit + launchers
 *   node recon/hunt-pipeline.mjs --from top.json --verify    # control-probe first
 *
 * Options:
 *   --pull                 scp reports/_top-100.json from the monitor server
 *   --from <file>          read a local scored JSON instead of pulling
 *   --min-score N          drop hosts scoring below N          (default 25)
 *   --max-per-program N    cap hosts taken per program         (default 15)
 *   --top N                plan only the N best programs       (default 6)
 *   --verify               control-probe each domain, drop catch-all matches
 *   --skip-complete        drop programs whose last hunt already finished
 *   --write                actually write files (default: preview only)
 *   --runners              also emit _hunt-run-<dir>.bat launchers
 *   --host <ip>            monitor server            (default YOUR-MONITOR-HOST)
 *   --key <path>           ssh key      (default ~/Downloads/recon.pem via env)
 *
 * Env: MONITOR_HOST, MONITOR_KEY, BB_ROOT, FRAMEWORK_DIR
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';

// ── args ─────────────────────────────────────────────────────────────────────
const argv = process.argv.slice(2);
const has = (f) => argv.includes(f);
const opt = (f, d) => { const i = argv.indexOf(f); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };

const PULL            = has('--pull');
const FROM            = opt('--from', null);
const MIN_SCORE       = Number(opt('--min-score', 25));
const MAX_PER_PROGRAM = Number(opt('--max-per-program', 15));
const TOP_PROGRAMS    = Number(opt('--top', 6));
const VERIFY          = has('--verify');
const SKIP_COMPLETE   = has('--skip-complete');
const WRITE           = has('--write');
const RUNNERS         = has('--runners');

const BB_ROOT       = process.env.BB_ROOT       || 'C:\\path\\to\\bounty';
const FRAMEWORK_DIR = process.env.FRAMEWORK_DIR || 'C:\\path\\to\\bounty\\samuray';
const MONITOR_HOST  = opt('--host', process.env.MONITOR_HOST || 'YOUR-MONITOR-HOST');
const MONITOR_KEY   = opt('--key',  process.env.MONITOR_KEY  || path.join(os.homedir(), 'Downloads', 'recon.pem'));

const QUEUE_FILE  = path.join(BB_ROOT, '_hunt-queue.json');
const STATUS_DIR  = path.join(BB_ROOT, '_hunt-status');
const PLAN_JSON   = path.join(BB_ROOT, '_recon-hunt-plan.json');
const PLAN_MD     = path.join(BB_ROOT, '_recon-hunt-plan.md');

const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const log = (...a) => console.log(...a);

// ── program name -> engagement dir ───────────────────────────────────────────
// Mirrors analyze/expand-queue.mjs so both land on the same directory for a
// program; an engagement split across two dirs would hunt the same host twice.
// Add your own entries when a platform's program TITLE should map to a shorter
// directory name, e.g. 'acme managed bug bounty engagement': 'acme'. Empty by
// default: slugify() below handles every title that needs no special-casing.
const SLUG_OVERRIDES = {
};
const slugify = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').replace(/--+/g, '-').slice(0, 50);
const dirName = (program) => SLUG_OVERRIDES[program.toLowerCase().trim()] || slugify(program);

// ── noise suppression ────────────────────────────────────────────────────────
// Domains whose subdomains belong to CUSTOMERS, not the program. Each of these
// was confirmed a dead end during hunting: the subdomain is user content or a
// per-tenant console, so it is live and uniquely titled but has no attack
// surface of the target's own.
const TENANT_DOMAINS = [
  'tumblr.com',               // user blogs; tumblelog sink not reachable from blog hosts
  'fanbox.cc',                // FANBOX creator pages are a thin React shell
  'unifi-hosting.ui.com',     // per-customer UniFi consoles, UUID-named
  'myshopify.com',
  'wordpress.com',
  'substack.com',
  'zendesk.com',
  'statuspage.io',
  'vhx.tv',                   // Vimeo OTT: one branded site per customer
  'hubspotpagebuilder.eu',    // HubSpot CMS landing pages, <portal-id> in the label
  'hubspotpagebuilder.com',
  'hubspotemail.net',         // per-portal email tracking, not HubSpot app surface
];
// a leftmost label that is a UUID or long hex blob is a provisioned tenant, not
// a hand-deployed service someone named
const MACHINE_LABEL_RE = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$/i;
// A long leftmost label mixing digits and letters with no word structure is a
// generated probe name, not a service someone deployed and named.
const RANDOM_LABEL_RE = /^(?=.*[0-9])(?=.*[a-z])[a-z0-9]{12,}$/i;
// A whole domain sitting in the MIDDLE of a hostname (facebook.com.beta.target.net)
// is the fingerprint of someone probing a DNS wildcard: the name only resolves
// because every name on that zone resolves. Real services are not named this way.
const EMBEDDED_DOMAIN_RE = /\.(?:com|net|org|io|co|cn|ru|de|uk)\.(?!$)/i;

const cell = (s) => String(s || '').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ');
const normHost = (u) => String(u || '').replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '').toLowerCase();

function noiseReason(host) {
  const h = normHost(host);
  for (const d of TENANT_DOMAINS) if (h === d || h.endsWith('.' + d)) return `tenant domain (${d})`;
  if (MACHINE_LABEL_RE.test(h.split('.')[0])) return 'machine-generated label (tenant)';
  if (RANDOM_LABEL_RE.test(h.split('.')[0])) return 'random generated label (wildcard probe artifact)';
  if (EMBEDDED_DOMAIN_RE.test(h)) return 'embedded domain label (wildcard artifact)';
  return null;
}

// ── inputs ───────────────────────────────────────────────────────────────────
function pullScored() {
  const dest = path.join(os.tmpdir(), `top-100-${Date.now()}.json`);
  log(`Pulling reports/_top-100.json from ${MONITOR_HOST} ...`);
  execFileSync('scp', ['-i', MONITOR_KEY, '-o', 'StrictHostKeyChecking=no',
    `ubuntu@${MONITOR_HOST}:~/monitor/reports/_top-100.json`, dest], { stdio: ['ignore', 'pipe', 'pipe'] });
  return dest;
}

function loadScored() {
  const file = PULL ? pullScored() : FROM;
  if (!file) { console.error('need --pull or --from <file>'); process.exit(1); }
  const j = rj(file);
  if (!j) { console.error('cannot read ' + file); process.exit(1); }
  const rows = j.top100 || j.top200 || j.hosts || (Array.isArray(j) ? j : []);
  log(`Loaded ${rows.length} scored host(s)${j.date ? ' from ' + j.date : ''}`);
  return rows;
}

// Hosts already in the master queue. Read-only: the orchestrator owns that file.
function alreadyQueued() {
  const q = rj(QUEUE_FILE);
  const set = new Set();
  for (const p of (q?.queue || [])) for (const u of (p.urls || [])) set.add(normHost(u));
  return set;
}

// dir -> status, from the orchestrator's per-engagement status files
function huntedDirs() {
  const m = new Map();
  try {
    for (const f of readdirSync(STATUS_DIR)) {
      if (!f.endsWith('.json')) continue;
      const j = rj(path.join(STATUS_DIR, f));
      if (j?.dir) m.set(j.dir, j.status || 'unknown');
    }
  } catch { /* no status dir yet */ }
  return m;
}

// Hosts already written into a program's scope.md, so a re-run is idempotent.
function scopeHosts(file) {
  const out = new Set();
  try {
    const m = readFileSync(file, 'utf8').match(/```scope\r?\n([\s\S]*?)```/);
    if (m) for (const l of m[1].split(/\r?\n/)) {
      const t = l.trim();
      if (t && !t.startsWith('!')) out.add(normHost(t));
    }
  } catch { /* no scope.md yet */ }
  return out;
}

// ── catch-all verification ───────────────────────────────────────────────────
// A top score means nothing if every name on the domain answers the same way.
// Compare the candidate against a name that cannot exist; if they match, the
// candidate is the wildcard answering, not a real host.
async function fetchSig(url) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 12000);
  try {
    const r = await fetch(url, { redirect: 'manual', signal: ac.signal, headers: { 'User-Agent': 'Mozilla/5.0 (compatible; bb-recon/1.0)' } });
    const body = await r.text().catch(() => '');
    return { code: String(r.status), len: body.length, loc: r.headers.get('location') || '' };
  } catch { return null; }
  finally { clearTimeout(t); }
}

// A host that CNAMEs onto a third party's shared infrastructure is that vendor's
// asset, not the program's. Probing autodiscover.<target> -> autodiscover.outlook.com
// is attacking Microsoft's multi-tenant front-end, which no program authorises, and
// the scorer rates these well because they are "live" with a real server banner.
// The one legitimate finding class -- a dangling CNAME takeover -- requires the target
// NOT to resolve, so a live vendor CNAME has nothing for us either way.
const CNAME_VENDORS = [
  'outlook.com', 'microsoftonline-p.net', 'microsoftonline.com', 'office.com',
  'office365.com', 'sharepointonline.com', 'skypeforbusiness.com', 'lync.com',
  'zendesk.com', 'statuspage.io', 'pagerduty.com', 'mtasv.net', 'sendgrid.net',
  'mandrillapp.com', 'hubspot.net', 'marketo.com', 'salesforce.com', 'force.com',
  'myshopify.com', 'squarespace.com', 'wixdns.net', 'ghs.google.com',
];
async function cnameVendor(host) {
  let dns;
  try { dns = await import('node:dns/promises'); } catch { return null; }
  let name = String(host || '').toLowerCase();
  // follow the chain a few hops; a vendor can sit behind an intermediate alias
  for (let hop = 0; hop < 5; hop++) {
    let targets = [];
    try { targets = await dns.resolveCname(name); } catch { break; }
    if (!targets.length) break;
    name = String(targets[0]).toLowerCase().replace(/\.$/, '');
    const hit = CNAME_VENDORS.find(v => name === v || name.endsWith('.' + v));
    if (hit) return `${name} (${hit})`;
  }
  return null;
}

async function isWildcardPhantom(url) {
  const host = normHost(url);
  const parts = host.split('.');
  if (parts.length < 3) return false;
  const parent = parts.slice(1).join('.');
  const control = `zz${Math.random().toString(36).slice(2, 10)}-nx.${parent}`;
  // Match the candidate's scheme. Probing the control over https while the
  // candidate only answers on http made the control look dead, which read as
  // "not a catch-all" and let pure wildcard-DNS hosts through.
  const scheme = /^http:\/\//i.test(url) ? 'http' : 'https';
  const [real, ctrl] = await Promise.all([
    fetchSig(url.startsWith('http') ? url : `${scheme}://${host}`),
    fetchSig(`${scheme}://${control}`),
  ]);
  if (!real) return false;                                 // candidate itself is dead; let triage see it
  if (!ctrl) return false;                                 // control silent -> genuinely not a catch-all
  if (real.code !== ctrl.code) return false;
  if ((real.loc || '') !== (ctrl.loc || '')) return false;
  return Math.abs(real.len - ctrl.len) <= Math.max(32, ctrl.len * 0.01);
}

// ── scope.md create / merge ──────────────────────────────────────────────────
function renderScopeMd(progName, hosts, maxPayout, topScore) {
  const rows = hosts.map(h => `| ${h.score ?? '-'} | ${h.url} | ${(h.title || '').slice(0, 40)} | ${(h.tech || '').slice(0, 30)} |`).join('\n');
  return `# ${progName}

Max payout: ${maxPayout ? 'USD ' + maxPayout : 'Unknown'}
Top score: ${topScore}

## Scope

\`\`\`scope
${hosts.map(h => h.url.replace(/\/$/, '')).join('\n')}
\`\`\`

## Targets

| Score | URL | Title | Tech |
|-------|-----|-------|------|
${rows}
`;
}

// Surgical merge: add the new hosts to the fenced scope block and the targets
// table, leaving every other byte -- including anything hand-written -- intact.
function mergeScopeMd(file, fresh) {
  let src = readFileSync(file, 'utf8');
  const nl = src.includes('\r\n') ? '\r\n' : '\n';

  if (!/```scope\r?\n[\s\S]*?```/.test(src)) return { ok: false, why: 'no ```scope block to merge into' };

  src = src.replace(/(```scope\r?\n)([\s\S]*?)(```)/, (_m, open, body, fence) => {
    const add = fresh.map(h => h.url.replace(/\/$/, '')).join(nl);
    const sep = body.endsWith('\n') || body.endsWith('\r\n') ? '' : nl;
    return open + body + sep + add + nl + fence;
  });

  const rows = fresh.map(h => `| ${h.score ?? '-'} | ${h.url} | ${cell(h.title).slice(0, 40)} | ${cell(h.tech).slice(0, 30)} |`);
  if (/^\|/m.test(src)) {
    const lines = src.split(/\r?\n/);
    let last = -1;
    for (let i = 0; i < lines.length; i++) if (lines[i].trimStart().startsWith('|')) last = i;
    lines.splice(last + 1, 0, ...rows);
    src = lines.join(nl);
  } else {
    src = src.replace(/\s*$/, nl) + nl + rows.join(nl) + nl;
  }
  return { ok: true, content: src };
}

function renderRunner(progName, dir) {
  const engDir = path.join(BB_ROOT, dir);
  return `@echo off\r\ntitle Hunt: ${progName}\r\ncd /d "${FRAMEWORK_DIR}"\r\nset "OUTROOT=${path.join(engDir, '_out')}"\r\nset "CLAUDE_CODE_FORCE_SESSION_PERSISTENCE=1"\r\nset "CLAUDE_CODE_CHILD_SESSION="\r\necho ========================================\r\necho   Hunting: ${progName}\r\necho   Dir: ${engDir}\r\necho   OUTROOT: %OUTROOT%\r\necho   Started: %date% %time%\r\necho ========================================\r\necho.\r\nclaude --dangerously-skip-permissions --max-turns 200 "/hunt ${engDir} auto"\r\necho.\r\necho Hunt completed. Press any key to close.\r\npause >nul\r\n`;
}

// ── main ─────────────────────────────────────────────────────────────────────
const rows = loadScored();
const queued = alreadyQueued();
const hunted = huntedDirs();
log(`Known: ${queued.size} host(s) already queued, ${hunted.size} engagement(s) with hunt status`);

const dropped = { score: 0, queued: 0, noise: 0, inScope: 0, hunted: 0, phantom: 0 , vendor: 0 };
let candidates = [];

for (const r of rows) {
  const url = r.url || (r.host ? `https://${r.host}` : null);
  if (!url) continue;
  const host = normHost(url);
  const program = r.program || 'Unknown';
  const dir = dirName(program);

  if ((r.score ?? 0) < MIN_SCORE) { dropped.score++; continue; }
  if (queued.has(host)) { dropped.queued++; continue; }
  const noise = noiseReason(host);
  if (noise) { dropped.noise++; continue; }
  // A 'complete' status means the last hunt finished, not that the program has no
  // surface left -- a host discovered today was not in that hunt. So prior status is
  // reported and used to rank, never to silently discard, unless asked.
  if (SKIP_COMPLETE && hunted.get(dir) === 'complete') { dropped.hunted++; continue; }

  candidates.push({ ...r, url, host, program, dir });
}

// skip hosts already written into that program's scope.md (idempotent re-runs)
for (const c of candidates) c._inScope = scopeHosts(path.join(BB_ROOT, c.dir, 'scope.md')).has(c.host);
candidates = candidates.filter(c => { if (c._inScope) { dropped.inScope++; return false; } return true; });

if (VERIFY && candidates.length) {
  log(`Control-probing ${candidates.length} candidate(s) for catch-all responses ...`);
  const keep = [];
  for (const c of candidates) {
    const vendor = await cnameVendor(c.host);
    if (vendor) { dropped.vendor++; log(`  vendor CNAME (${vendor}): ${c.host}`); continue; }
    const phantom = await isWildcardPhantom(c.url);
    if (phantom) { dropped.phantom++; log(`  phantom (matches wildcard): ${c.host}`); }
    else keep.push(c);
  }
  candidates = keep;
}

log(`\nFiltered out: ${dropped.score} below score, ${dropped.queued} already queued, ` +
    `${dropped.noise} tenant/noise, ${dropped.inScope} already in scope.md, ` +
    `${dropped.hunted} program complete (--skip-complete)${VERIFY ? `, ${dropped.phantom} wildcard phantoms, ${dropped.vendor} vendor CNAMEs` : ''}`);
log(`${candidates.length} candidate host(s) remain\n`);

if (!candidates.length) { log('Nothing new to hunt.'); process.exit(0); }

// group, rank, cap
const byProgram = new Map();
for (const c of candidates) {
  if (!byProgram.has(c.dir)) byProgram.set(c.dir, { program: c.program, dir: c.dir, hosts: [] });
  byProgram.get(c.dir).hosts.push(c);
}
const plans = [...byProgram.values()].map(p => {
  p.hosts.sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
  p.hosts = p.hosts.slice(0, MAX_PER_PROGRAM);
  p.topScore = Math.max(...p.hosts.map(h => h.score ?? 0));
  p.maxPayout = Math.max(...p.hosts.map(h => h.payout || 0));
  p.status = hunted.get(p.dir) || 'new';
  // A program we already failed to get into (SSO wall, Cloudflare challenge) should
  // not outrank a fresh one on score alone -- the score measures surface richness,
  // not whether we can reach it.
  p.rank = p.topScore
    - (p.status === 'blocked' ? 20 : 0)
    - (p.status === 'running' ? 25 : 0)   // already in flight; do not start a second
    - (p.status === 'error'   ? 10 : 0);
  return p;
}).sort((a, b) => b.rank - a.rank).slice(0, TOP_PROGRAMS);

log(`${plans.length} program(s) planned (top ${TOP_PROGRAMS} by score)\n`);

const actions = [];
for (const [i, p] of plans.entries()) {
  const engDir = path.join(BB_ROOT, p.dir);
  const scopeFile = path.join(engDir, 'scope.md');
  const warn = p.status === 'running' ? '  <- hunt already IN FLIGHT, do not start a second'
             : p.status === 'blocked' ? '  <- previously BLOCKED, check the status file before spending time'
             : p.status === 'complete' ? '  <- previously hunted; these hosts are new since then' : '';
  log(`${i + 1}. ${p.program}  ->  ${p.dir}/   score ${p.topScore}, ${p.hosts.length} host(s), status=${p.status}${warn}`);
  for (const h of p.hosts.slice(0, 5)) log(`     ${String(h.score ?? '-').padStart(3)} ${String(h.code || '?').padEnd(4)} ${h.host}`);
  if (p.hosts.length > 5) log(`     ... and ${p.hosts.length - 5} more`);

  if (!existsSync(engDir)) { actions.push(['mkdir', engDir]); if (WRITE) mkdirSync(engDir, { recursive: true }); log(`     + create dir`); }

  if (!existsSync(scopeFile)) {
    actions.push(['scope-create', scopeFile]);
    if (WRITE) writeFileSync(scopeFile, renderScopeMd(p.program, p.hosts, p.maxPayout, p.topScore), 'utf8');
    log(`     + create scope.md (${p.hosts.length} hosts)`);
  } else {
    const merged = mergeScopeMd(scopeFile, p.hosts);
    if (!merged.ok) log(`     ! scope.md exists but ${merged.why} — add these by hand`);
    else { actions.push(['scope-merge', scopeFile]); if (WRITE) writeFileSync(scopeFile, merged.content, 'utf8'); log(`     + merge ${p.hosts.length} host(s) into existing scope.md`); }
  }

  if (!existsSync(path.join(engDir, 'creds.env'))) log(`     ! no creds.env — unauthenticated only (try registering: youraccount+${p.dir}@gmail.com)`);

  if (RUNNERS) {
    const bat = path.join(BB_ROOT, `_hunt-run-${p.dir}.bat`);
    actions.push(['runner', bat]);
    if (WRITE) writeFileSync(bat, renderRunner(p.program, p.dir), 'utf8');
    log(`     + ${path.basename(bat)}`);
  }
  log('');
}

// ── plan output ──────────────────────────────────────────────────────────────
const planObj = {
  generated: new Date().toISOString(),
  source: PULL ? `${MONITOR_HOST}:reports/_top-100.json` : FROM,
  filters: { min_score: MIN_SCORE, max_per_program: MAX_PER_PROGRAM, top_programs: TOP_PROGRAMS, verified: VERIFY },
  dropped,
  programs: plans.map(p => ({
    program: p.program, dir: p.dir, top_score: p.topScore, max_payout: p.maxPayout,
    prior_status: p.status, host_count: p.hosts.length,
    hunt_command: `/hunt ${path.join(BB_ROOT, p.dir)} auto`,
    outroot: path.join(BB_ROOT, p.dir, '_out'),
    hosts: p.hosts.map(h => ({ url: h.url, score: h.score, code: h.code, title: h.title || '', tech: h.tech || '' })),
  })),
};

const md = [
  `# Recon -> hunt plan ${new Date().toISOString().slice(0, 16).replace('T', ' ')}`,
  '',
  `Source: \`${planObj.source}\``,
  `Filters: score >= ${MIN_SCORE}, <= ${MAX_PER_PROGRAM} hosts/program, top ${TOP_PROGRAMS} programs${VERIFY ? ', wildcard-verified' : ''}`,
  '',
  '## Run these, at most 3 in parallel (framework cap: 3 agents/engagement, 6 total)',
  '',
  '```',
  ...plans.map(p => `/hunt ${path.join(BB_ROOT, p.dir)} auto`),
  '```',
  '',
  ...plans.flatMap((p, i) => [
    `## ${i + 1}. ${p.program}`,
    '',
    `dir \`${p.dir}\` | top score ${p.topScore} | payout ${p.maxPayout ? '$' + p.maxPayout.toLocaleString('en-US') : 'n/a'} | prior status: ${p.status}`,
    '',
    '| Score | Code | Host | Title |',
    '|------:|:-----|------|-------|',
    ...p.hosts.map(h => `| ${h.score ?? '-'} | ${h.code || '?'} | \`${h.host}\` | ${cell(h.title).slice(0, 40)} |`),
    '',
  ]),
].join('\n');

if (WRITE) {
  writeFileSync(PLAN_JSON, JSON.stringify(planObj, null, 2), 'utf8');
  writeFileSync(PLAN_MD, md, 'utf8');
}

log('─'.repeat(64));
log(WRITE ? `Wrote ${actions.length} change(s):` : `DRY RUN — ${actions.length} change(s) would be made (add --write):`);
for (const [kind, target] of actions) log(`  ${kind.padEnd(13)} ${target}`);
log('');
log(`Plan: ${PLAN_MD}`);
log('');
log('Run these in order, at most 3 at a time:');
for (const p of plans) log(`  /hunt ${path.join(BB_ROOT, p.dir)} auto`);
