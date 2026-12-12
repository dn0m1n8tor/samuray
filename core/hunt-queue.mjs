#!/usr/bin/env node
/**
 * hunt-queue.mjs — feed a big set of live hosts through the full hunt pipeline, ONE AT A TIME,
 * thoroughly, resumably, across as many sessions as it takes.
 *
 * The problem this solves: deep-discovery hands you hundreds of live hosts. Hunting each one fully
 * (specialists → revalidate → report) costs real agent tokens, so you cannot run them in parallel
 * and you will not finish them all in one session. This runner owns the QUEUE: ordering (juice-first
 * so the best hosts complete first), durable state (so a new session resumes exactly where the last
 * left off), a per-session cap, and the one-by-one guarantee. It does NOT re-implement the hunt — it
 * delegates each host to hunt.mjs (the idempotent per-host driver) and just advances the board.
 *
 * Because a script cannot spawn Claude agents, `next` runs the free script stages for the current
 * host and then STOPS at each agent boundary, printing exactly what to spawn (host-tagged). You (or
 * the driving agent) spawn them, write the findings/verdicts/reports, then call `next` again — it
 * resumes the same host, and when that host reports COMPLETE it auto-moves to the next pending host.
 *
 * Commands:
 *   build  --from <deep-final dir> [--hosts <file>] [--scope <file>] [--all]
 *                                   build/refresh the queue from deep-discovery buckets (+ a hosts
 *                                   file). Enqueues EVERY in-scope host. Orders by juice if an
 *                                   out/batch.json (from hunt-batch.mjs) exists, else by bucket prio.
 *   next   [--max-hosts N]          advance the frontmost not-done host by one segment; print the
 *                                   boundary/plan; auto-mark done/skipped; roll to the next host.
 *                                   --max-hosts caps how many NEW hosts this session will start.
 *   status                          print the queue board.
 *   skip <host> [reason]            mark a host skipped (won't be hunted/retried).
 *   reset <host>                    put a host back to pending (re-hunt from its current artifacts).
 *
 * Env: passes through to hunt.mjs (AUTHORIZED, INSECURE_TLS, WAVE_SIZE, MAX_PAGES, OUTROOT, …).
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readHosts, scopeMatcher } from '../lib/scopefile.mjs';
import { bucketPath } from '../lib/recon-buckets.mjs';

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (name, def) => { const i = argv.indexOf(name); if (i < 0) return def; const v = argv[i + 1]; return (v != null && !v.startsWith('--')) ? v : def; };
const flag = (name) => argv.includes(name);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const S = (n) => path.join(HERE, n);
const OUTROOT = process.env.OUTROOT || 'out';
const QDIR = path.join(OUTROOT, '_queue');
const QFILE = path.join(QDIR, 'queue.json');

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };
// httpx/naabu default output is "url [status] [title] [tech]…" — keep only the first whitespace
// token (the URL/host) so annotated lines aren't parsed as a bogus host (framework bug #4).
const firstTok = (s) => String(s).trim().split(/\s+/)[0] || '';
const hostOf = (s) => { s = firstTok(s); try { return new URL(s.includes('://') ? s : 'https://' + s).hostname; } catch { return s.replace(/^https?:\/\//, '').split('/')[0]; } };
// siteKey = output-dir key: bare hostname for 80/443, host_<port> for a non-standard port (so a
// service on 8443 is hunted+stored separately from 443). Must match the collectors + hunt.mjs.
const siteKey = (s) => { s = firstTok(s); try { const u = new URL(s.includes('://') ? s : 'https://' + s); const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) || (u.protocol === 'http:' && (!u.port || u.port === '80')); return u.hostname + (def ? '' : '_' + u.port); } catch { return hostOf(s); } };
// A listed entry's PATH is scope information, not decoration. Collapsing to u.origin+'/' threw
// away the only thing distinguishing two start URLs a programme supplied for one host, so they
// deduped to a single unit and the second application was never crawled. Keep the path; drop
// query and fragment (they are per-request, not an entry point).
const normUrl = (s) => {
  s = firstTok(s); try {
    const u = new URL(s.includes('://') ? s : 'https://' + s);
    return u.origin + (u.pathname || '/');
  } catch { return 'https://' + s.replace(/^https?:\/\//, '').split('/')[0] + '/'; }
};
const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const loadQ = () => rj(QFILE);
const saveQ = (q) => { mkdirSync(QDIR, { recursive: true }); writeFileSync(QFILE, JSON.stringify(q, null, 2)); };
const banner = (t) => console.log(`\n${'─'.repeat(70)}\n${t}\n${'─'.repeat(70)}`);

// ── crawl-retry budget ────────────────────────────────────────────────────────────
// A killed crawl is usually just a big click-heavy pass outgrowing STAGE_TIMEOUT, so
// each retry gets more time and a smaller page cap instead of failing the host.
// CRAWL_RETRIES counts total attempts (default 3 → the original plus 2 retries).
const CRAWL_RETRIES = Math.max(1, Number(process.env.CRAWL_RETRIES || 3));
const BASE_STAGE_TIMEOUT = Number(process.env.STAGE_TIMEOUT || 30);   // minutes
const BASE_MAX_PAGES = Number(process.env.MAX_PAGES || 50);
const stageTimeoutFor = (attempt) => BASE_STAGE_TIMEOUT * (attempt >= 1 ? attempt + 1 : 1);
const maxPagesFor = (attempt) => Math.max(10, Math.floor(BASE_MAX_PAGES / (attempt >= 1 ? attempt + 1 : 1)));

// ── scope matching (same semantics as hunt-batch.mjs) ──
// Scope matching lives in lib/scopefile.mjs (scopeMatcher) so the queue, the crawler and the
// outbound-request guard cannot disagree on what "in scope" means — a guard more permissive
// than the queue is worse than no guard at all.
const scopeFns = (scopeFile) => scopeMatcher(scopeFile);

// ── per-site doneness, read straight from on-disk artifacts (authoritative). `key` = siteKey dir ──
function hostPhase(key) {
  const D = path.resolve(OUTROOT, key);
  const has = (p) => existsSync(path.join(D, p));
  const ls = (p) => { try { return readdirSync(path.join(D, p)); } catch { return []; } };
  if (!existsSync(D)) return { phase: 'pending', confirmed: null };
  const roles = ls('roles').filter(r => existsSync(path.join(D, 'roles', r, 'surface-map.json')));
  const collected = has('roles') ;
  // 'dead' means WE TESTED IT AND THERE IS NOTHING THERE. A crawl that was killed
  // (stage timeout / browser bridge death / crash) must never borrow that verdict:
  // the host is untested, and calling it dead hides it from the operator forever.
  //
  // A pass that reaches the end ALWAYS writes surface-map.json — it is written before
  // the zero-page exit — so "a roles/ dir exists but no role has a surface-map" can
  // only mean no pass ever finished. That is UNTESTED, never 'dead'. Fail closed:
  // absence of proof-of-completion is not evidence of absence of surface.
  if (collected && !roles.length) return { phase: 'incomplete', confirmed: null };
  // Conversely, a FINISHED pass that collected nothing is a genuine 'dead' verdict.
  // Deciding this here (rather than leaving it to fall through) also fixes the old
  // stall where a zero-yield host was reported 'ready' forever and the queue looped.
  if (roles.length) {
    const allEmpty = roles.every(r => {
      const sm = rj(path.join(D, 'roles', r, 'surface-map.json'));
      if (!sm) return false;
      // A pass that stopped at its TIME budget proves nothing about the target: zero
      // yield there means "ran out of time", not "nothing to find". Never call it dead.
      const run_ = rj(path.join(D, 'roles', r, '_run.json'));
      if (run_ && (run_.status === 'partial' || run_.partial)) return false;
      // ...and NEITHER does any other run that failed to COMPLETE. Only 'partial' was honoured
      // here, so an 'aborted' collection scored as a finished one that found nothing. On one
      // engagement that single omission put 354 hosts — ~99 of them serving HTTP 200 —
      // into a 'dead' verdict, i.e. "we tested it and there is nothing there", which is exactly
      // the outcome the comment at the top of this block warns must never happen. Fail closed:
      // treat any non-complete status as untested.
      if (run_ && run_.status && run_.status !== 'complete') return false;
      // The http-crawl fallback writes a stats-less STUB over surface-map.json, masking the
      // browser pass's real result that still sits in surface-map.browser.json. Read the
      // browser map's stats when the primary map carries none, or a successful browser crawl
      // gets scored as zero yield.
      const smb = rj(path.join(D, 'roles', r, 'surface-map.browser.json'));
      const s = (sm.stats && Object.keys(sm.stats).length) ? sm.stats
              : ((smb && smb.stats && Object.keys(smb.stats).length) ? smb.stats : {});
      if (smb && !Object.keys(s).length) {
        const bp = Array.isArray(smb.pages) ? smb.pages.length : 0;
        const bs = Array.isArray(smb.surfaces) ? smb.surfaces.length : 0;
        if (bp || bs) return false;
      }
      const pages = s.pagesCrawled ?? (Array.isArray(sm.pages) ? sm.pages.length : 0);
      const surfaces = s.surfaces ?? (Array.isArray(sm.surfaces) ? sm.surfaces.length : 0);
      return pages === 0 && surfaces === 0;
    });
    if (allEmpty) return { phase: 'dead', confirmed: null };
  }
  // chain boundary: after revalidation, a chain briefing exists but isn't resolved yet (checked
  // before 'report' because the first merge has already written report.json by this point)
  if (has(path.join('validation', 'verdicts.json')) && has(path.join('chains', 'briefing.md')) && !has(path.join('chains', 'chains.json')) && !has(path.join('chains', '_skip'))) return { phase: 'chain', confirmed: null };
  const report = rj(path.join(D, 'report.json'));
  const writeups = ls('reports').filter(f => f.endsWith('.md') && !f.startsWith('_'));
  if (report) {
    const confirmed = (report.confirmed || []);
    // done = report built AND (no confirmed findings to write, or every write-up exists)
    const needWriteups = confirmed.length;
    if (!needWriteups || writeups.length >= needWriteups) return { phase: 'done', confirmed: confirmed.length };
    return { phase: 'reporting', confirmed: confirmed.length };
  }
  if (has(path.join('validation', 'verdicts.json'))) return { phase: 'reporting', confirmed: null };
  if (has(path.join('validation', 'worklist.json'))) return { phase: 'revalidate', confirmed: null };
  // comprehend boundary: feature map + brief written, but the agent hasn't modelled yet (and the
  // gate didn't skip it). Comes before specialists.
  if (has(path.join('features', '_clusters.json')) && has(path.join('briefings', '_comprehend.md')) && !has(path.join('features', 'feature-model.json')) && !has(path.join('features', '_skip'))) return { phase: 'comprehend', confirmed: null };
  const finds = ls('findings').filter(f => f.endsWith('.json'));
  if (finds.length) return { phase: 'specialists', confirmed: null };
  // specialists boundary: per-class briefings generated, agents not yet run (no findings yet).
  const specBriefs = ls('briefings').filter(f => f.endsWith('.md') && !f.endsWith('.checklist.md') && !f.startsWith('_'));
  if (specBriefs.length) return { phase: 'specialists', confirmed: null };
  if (roles.length) return { phase: 'ready', confirmed: null };
  return { phase: 'pending', confirmed: null };
}

// ══════════════════════════════════════ build ══════════════════════════════════════
if (cmd === 'build') {
  const FROM = opt('--from'); const HOSTSF = opt('--hosts'); const SCOPEF = opt('--scope'); const ALL = flag('--all');
  const LIVEONLY = opt('--live-only'); // verified-live set (probe-live output; URLs WITH ports)
  if (!FROM && !HOSTSF) { console.error('usage: node core/hunt-queue.mjs build --from <deep-final dir> [--hosts f] [--scope f] [--all] [--live-only f]'); process.exit(1); }
  const cand = new Map(); // host → {host, prio, tags:Set} — tags/priority come from the buckets (per host)
  const rawSeen = []; // original lines (keep scheme+port) for the no-liveness path
  const add = (h, prio, tag) => { const host = hostOf(h); if (!host) return; rawSeen.push(h); const c = cand.get(host) || { host, prio: 0, tags: new Set() }; c.prio = Math.max(c.prio, prio); if (tag) c.tags.add(tag); cand.set(host, c); };
  if (FROM) { const b = (f) => path.join(FROM, f);
    readLines(b('admin-hosts.txt')).forEach(h => add(h, 3, 'admin'));
    readLines(b('api-hosts.txt')).forEach(h => add(h, 2, 'api'));
    readLines(b('dev-hosts.txt')).forEach(h => add(h, 2, 'dev'));
    // Resolved, not hardcoded: the powerhouse writes live-real.txt and the older unified script
    // writes live-verified.txt. Reading one name meant a whole generation of recon output came
    // through this builder with zero 'live' candidates — the hosts were there, under another name.
    const liveB = bucketPath(FROM, 'live');
    if (liveB) readLines(liveB).forEach(h => add(h, 1, 'live'));
    if (ALL) { const subsB = bucketPath(FROM, 'subs'); if (subsB) readLines(subsB).forEach(h => add(h, 0, 'sub')); }
  }
  if (HOSTSF) readHosts(HOSTSF).forEach(h => add(h, 1, 'listed'));
  const inScope = scopeFns(SCOPEF);

  // ── UNITS: one hunt target per verified-live URL (so host:443 and host:8443 are separate units,
  //    each with its own output dir). The URL (with scheme+port) is the hunt seed; dir key = siteKey.
  let liveUrls = [];
  if (LIVEONLY) {
    const js = rj(LIVEONLY.replace(/\.txt$/, '') + '.json');   // probe-live's companion json: [{host,url,...}]
    liveUrls = (js && Array.isArray(js)) ? js.map(r => r.url) : readLines(LIVEONLY); // else the .txt (URLs)
  }
  const candInScope = [...cand.values()].filter(c => inScope(c.host)).length;
  const unitMap = new Map(); // key → unit
  const addUnit = (url) => { const host = hostOf(url); if (!inScope(host)) return; const key = siteKey(url); if (!unitMap.has(key)) unitMap.set(key, { key, url: normUrl(url), host, seeds: [] }); };
  if (liveUrls.length) liveUrls.forEach(addUnit);
  else rawSeen.forEach(addUnit); // no liveness info → enqueue the lines as given (keeps explicit scheme+port)

  // ── re-apply the paths of OPERATOR-LISTED start URLs ────────────────────────────────────────
  // siteKey is the output-dir key and must stay one dir per host:port, so two listed start URLs
  // on one host legitimately become ONE unit. What is not legitimate is losing the second one:
  // a programme that lists https://h/en-pl/ (customer) and https://h/pro/en-pl/ (business) has
  // named two applications, and probe-live reports only origins, so the liveness pass replaced
  // both with https://h/ — the bare origin, which on a locale-prefixed SPA is often not even the
  // app. The run then crawled one entry point, found no link into the other, and marked the host
  // done. Silent, and indistinguishable from a host that really has one application.
  // First listed path becomes the unit's seed; the rest ride along as extra crawl seeds.
  const listedPaths = new Map();                       // siteKey → [pathname, …] in listed order
  for (const r of rawSeen) {
    let p; try { p = new URL(String(r).includes('://') ? String(r) : 'https://' + r).pathname; } catch { continue; }
    if (!p || p === '/') continue;
    const k = siteKey(r); const arr = listedPaths.get(k) || [];
    if (!arr.includes(p)) arr.push(p);
    listedPaths.set(k, arr);
  }
  for (const u of unitMap.values()) {
    const paths = listedPaths.get(u.key); if (!paths || !paths.length) continue;
    const abs = paths.map(p => { try { return new URL(p, u.url).href; } catch { return null; } }).filter(Boolean);
    if (!abs.length) continue;
    u.url = abs[0];                                    // keeps the live scheme + port, gains the path
    for (const a of abs.slice(1)) if (!u.seeds.includes(a)) u.seeds.push(a);
    if (u.seeds.length) console.log(`[queue] ${u.key}: ${abs.length} listed start URL(s) → seed ${u.url} + ${u.seeds.length} extra (same out dir)`);
  }
  let units = [...unitMap.values()];
  const hostsRepresented = new Set(units.map(u => u.host)).size;
  const droppedDead = LIVEONLY ? Math.max(0, candInScope - hostsRepresented) : 0;

  // NO ranking — targets stay in discovery order (the order hosts were found/listed). Every in-scope
  // live target is tested regardless of order; order only decides which finishes first.
  const tagsOf = (host) => [...(cand.get(host)?.tags || [])];

  // merge with an existing queue so build is non-destructive (keeps per-site state/progress), keyed by siteKey
  const prev = loadQ();
  const prevByKey = new Map((prev?.hosts || []).map(h => [h.key || h.host, h]));
  const now = new Date().toISOString();
  const qhosts = units.map(u => {
    const p = prevByKey.get(u.key);
    const tags = [...new Set([...(p?.tags || []), ...tagsOf(u.host)])];
    return p ? { ...p, key: u.key, url: u.url, host: u.host, tags, seeds: u.seeds || [] }
             : { key: u.key, url: u.url, host: u.host, tags, seeds: u.seeds || [], state: 'pending', note: null, startedAt: null, finishedAt: null, confirmed: null };
  });
  // carry over any previously-queued sites no longer in the source (don't lose in-progress work)
  for (const p of (prev?.hosts || [])) { const k = p.key || p.host; if (!qhosts.find(h => h.key === k)) qhosts.push({ ...p, key: k, url: p.url || `https://${p.host}/` }); }

  const q = { createdAt: prev?.createdAt || now, updatedAt: now, source: FROM || HOSTSF, scope: SCOPEF || null, hosts: qhosts };
  saveQ(q);
  console.log(`[queue] built ${qhosts.length} target(s)${SCOPEF ? ` · dropped ${cand.size - candInScope} out-of-scope` : ''}${LIVEONLY ? ` · ${droppedDead} host(s) had no live port (gated out)` : ''} · discovery order (no ranking)`);
  const nonDefault = qhosts.filter(h => h.key !== h.host).length;
  if (nonDefault) console.log(`  ${nonDefault} target(s) on non-standard ports (own out/ dir, e.g. ${qhosts.find(h => h.key !== h.host).key})`);
  const pend = qhosts.filter(h => h.state === 'pending').length, done = qhosts.filter(h => h.state === 'done').length;
  console.log(`  pending ${pend} · done ${done} · other ${qhosts.length - pend - done}`);
  console.log(`  next: node core/hunt-queue.mjs next`);
  process.exit(0);
}

// ══════════════════════════════════════ status ══════════════════════════════════════
function syncStates(q) { // reconcile recorded state with on-disk reality
  for (const h of q.hosts) {
    if (h.state === 'skipped') continue;
    const { phase, confirmed } = hostPhase(h.key || h.host);
    if (phase === 'done') { h.state = 'done'; if (confirmed != null) h.confirmed = confirmed; if (!h.finishedAt) h.finishedAt = new Date().toISOString(); }
    else if (phase === 'dead') { h.state = 'skipped'; h.note = h.note || 'no surface (dead/unreachable)'; }
    else if (phase === 'pending') { if (h.state !== 'pending') h.state = 'pending'; }
    else { h.state = 'active'; h.phase = phase; }
  }
  return q;
}

if (cmd === 'status') {
  const q = loadQ(); if (!q) { console.error('no queue — run: node core/hunt-queue.mjs build ...'); process.exit(1); }
  // READ-ONLY. syncStates() recomputes every host state from the on-disk artifacts, so the display
  // is accurate without persisting anything — and `status` must NOT persist. A reporting command
  // that writes is a measuring instrument that changes what it measures: on this engagement a
  // single `status` run stamped state:"skipped" onto 323 hosts, which then had to be recovered
  // from a backup, and it silently corrupted an A/B comparison of two builds by feeding the first
  // run's verdict in as the second run's input. Mutation belongs in `next`/`phase`/`reset`, which
  // the operator invokes deliberately.
  syncStates(q);
  const by = (s) => q.hosts.filter(h => h.state === s);
  banner(`QUEUE  ·  ${q.hosts.length} hosts  ·  src ${q.source}`);
  console.log(`  pending ${by('pending').length} · active ${by('active').length} · done ${by('done').length} · skipped ${by('skipped').length}`);
  console.log('');
  q.hosts.slice(0, 60).forEach((h, i) => {
    const mark = h.state === 'done' ? '✓' : h.state === 'skipped' ? '✗' : h.state === 'active' ? '▶' : '·';
    const extra = h.state === 'active' ? `  @${h.phase || '?'}` : h.state === 'done' && h.confirmed != null ? `  confirmed:${h.confirmed}` : h.note ? `  (${h.note})` : '';
    console.log(`  ${mark} ${String(i + 1).padStart(3)}. ${(h.key || h.host).padEnd(38)} [${(h.tags || []).join(',')}]${extra}`);
  });
  if (q.hosts.length > 60) console.log(`  … and ${q.hosts.length - 60} more`);
  process.exit(0);
}

// ══════════════════════════════════════ skip / reset ══════════════════════════════════════
if (cmd === 'skip' || cmd === 'reset') {
  const q = loadQ(); if (!q) { console.error('no queue.'); process.exit(1); }
  const arg = argv[1] || ''; const target = hostOf(arg); const key = siteKey(arg);
  const h = q.hosts.find(x => (x.key || x.host) === key) || q.hosts.find(x => x.host === target);
  if (!h) { console.error(`not in queue: ${arg}`); process.exit(1); }
  if (cmd === 'skip') { h.state = 'skipped'; h.note = argv.slice(2).join(' ') || 'manually skipped'; }
  else { h.state = 'pending'; h.note = null; h.finishedAt = null; }
  // reset clears the retry counter too — the operator is asserting the blocker is fixed
  if (cmd === 'reset') h.attempts = 0;
  saveQ(q); console.log(`[queue] ${h.key || h.host} → ${h.state}`); process.exit(0);
}

// ── phase: report the state machine's read of one host's output dir ───────────────
// Diagnostic + testable: tells you whether a host is genuinely 'dead' (assessed, no
// surface) or 'incomplete' (crawl never finished → UNTESTED), which are easy to confuse.
if (cmd === 'phase') {
  const arg = argv[1] || '';
  if (!arg) { console.error('usage: node core/hunt-queue.mjs phase <host-key>'); process.exit(1); }
  const { phase, confirmed } = hostPhase(siteKey(arg));
  console.log(JSON.stringify({ key: siteKey(arg), phase, confirmed, untested: phase === 'incomplete' }));
  process.exit(0);
}

// ══════════════════════════════════════ next ══════════════════════════════════════
if (cmd === 'next') {
  const MAXNEW = Number(opt('--max-hosts', Infinity));
  const q = loadQ(); if (!q) { console.error('no queue — run: node core/hunt-queue.mjs build ...'); process.exit(1); }
  syncStates(q); saveQ(q);

  // prefer an already-active host (finish it before starting a new one); else the frontmost pending
  let cur = q.hosts.find(h => h.state === 'active');
  let startingNew = false;
  if (!cur) {
    const startedThisBuild = q.hosts.filter(h => h.state === 'active' || h.state === 'done').length; // informational
    cur = q.hosts.find(h => h.state === 'pending');
    startingNew = true;
    if (cur && Number.isFinite(MAXNEW)) {
      // enforce per-session new-host cap via a session marker file
      const sess = path.join(QDIR, 'session.json');
      const s = rj(sess) || { startedNew: 0, since: new Date().toISOString() };
      if (s.startedNew >= MAXNEW) { console.log(`[queue] per-session cap reached (--max-hosts ${MAXNEW}). Done hosts this session: ${s.startedNew}. Re-run without the cap or in a new session.`); process.exit(0); }
      s.startedNew += 1; writeFileSync(sess, JSON.stringify(s, null, 2));
    }
  }
  if (!cur) {
    const done = q.hosts.filter(h => h.state === 'done').length, skip = q.hosts.filter(h => h.state === 'skipped').length;
    banner('QUEUE DRAINED'); console.log(`  all hosts resolved — done ${done}, skipped ${skip}. Nothing pending.`); process.exit(0);
  }

  if (startingNew) { cur.state = 'active'; cur.startedAt = new Date().toISOString(); saveQ(q); }
  const seed = cur.url || `https://${cur.host}/`;   // full URL WITH port — a non-standard port is hunted on that port
  const sk = cur.key || cur.host;
  const remaining = q.hosts.filter(h => h.state === 'pending').length;
  banner(`QUEUE → target ${q.hosts.indexOf(cur) + 1}/${q.hosts.length}  ·  ${seed}  ·  ${remaining} still pending after this`);
  console.log(`  tags [${(cur.tags || []).join(',')}]  out dir: ${OUTROOT}/${sk}/  — delegating to hunt.mjs (one segment)`);

  // delegate the actual work to hunt.mjs (it runs the next script segment and prints any agent boundary)
  // A retry of a previously-killed crawl gets a bigger time budget and a smaller page
  // cap, so the same host does not fail the same way twice for the same reason.
  const att = cur.attempts || 0;
  const retryEnv = att >= 1
    ? { STAGE_TIMEOUT: String(stageTimeoutFor(att)), MAX_PAGES: String(maxPagesFor(att)) }
    : {};
  if (att >= 1) console.log(`  retry ${att}: STAGE_TIMEOUT=${retryEnv.STAGE_TIMEOUT}min MAX_PAGES=${retryEnv.MAX_PAGES}`);
  // Extra operator-listed start URLs for this host (a second application under another path).
  // They travel as env because siteKey — and therefore the output dir — is deliberately one per
  // host:port; the collectors add them to the frontier instead of getting their own run.
  const seedEnv = (cur.seeds && cur.seeds.length) ? { SEED_URLS: cur.seeds.join(' ') } : {};
  if (seedEnv.SEED_URLS) console.log(`  extra listed start URL(s): ${seedEnv.SEED_URLS}`);
  try {
    execFileSync(process.execPath, [S('hunt.mjs'), seed], { stdio: 'inherit', env: { ...process.env, ...retryEnv, ...seedEnv } });
  } catch (e) { /* hunt.mjs exits non-zero on 'no roles' / boundary — fall through to re-read phase */ }

  // re-read phase and update the board
  const { phase, confirmed } = hostPhase(sk);
  if (phase === 'done') { cur.state = 'done'; cur.confirmed = confirmed; cur.finishedAt = new Date().toISOString(); saveQ(q);
    banner(`✓ ${sk} COMPLETE  (confirmed findings: ${confirmed})`);
    console.log(`  report: ${OUTROOT}/${sk}/report.md   writeups: ${OUTROOT}/${sk}/reports/`);
    console.log(`  → next target: node core/hunt-queue.mjs next`);
  } else if (phase === 'dead') { cur.state = 'skipped'; cur.note = 'no surface (dead/unreachable)'; saveQ(q);
    console.log(`\n[queue] ${sk} produced no surface — skipped. → node core/hunt-queue.mjs next`);
  } else if (phase === 'incomplete') {
    // Infrastructure failure, not a verdict. Keep it OFF the 'skipped' pile so the run
    // summary cannot present an untested host as a handled one. Retry a bounded number
    // of times with more headroom and a smaller crawl, since the usual cause is simply
    // that a big click-heavy crawl outgrew STAGE_TIMEOUT.
    cur.attempts = (cur.attempts || 0) + 1;
    if (cur.attempts < CRAWL_RETRIES) {
      // wipe the half-written roles so the retry starts clean (a partial roles/ dir
      // otherwise makes hostPhase think collection already happened)
      try { rmSync(path.join(path.resolve(OUTROOT, sk), 'roles'), { recursive: true, force: true }); } catch {}
      try { rmSync(path.join(path.resolve(OUTROOT, sk), '_crawl_incomplete'), { force: true }); } catch {}
      cur.state = 'pending'; cur.phase = null;
      cur.note = `crawl attempt ${cur.attempts} did not finish — requeued with more headroom`;
      saveQ(q);
      banner(`⟳ ${sk} crawl did not finish — retry ${cur.attempts}/${CRAWL_RETRIES - 1} queued`);
      console.log(`  Next attempt gets STAGE_TIMEOUT=${stageTimeoutFor(cur.attempts)}min and MAX_PAGES=${maxPagesFor(cur.attempts)}.`);
      console.log(`  → node core/hunt-queue.mjs next`);
    } else {
      cur.state = 'error';
      cur.note = `crawl did not finish after ${cur.attempts} attempts (timeout/crash) — UNTESTED`;
      saveQ(q);
      banner(`⚠ ${sk} UNTESTED — the crawl stage never finished after ${cur.attempts} attempts`);
      console.log(`  This host has NOT been assessed. It is marked 'error', not 'skipped'.`);
      console.log(`  Its 0 findings mean "unknown", not "clean".`);
      console.log(`  Investigate, then:  node core/hunt-queue.mjs reset ${sk}`);
      console.log(`  Or park it:         node core/hunt-queue.mjs skip ${sk} "reason"`);
    }
  } else { cur.state = 'active'; cur.phase = phase; saveQ(q);
    // hunt.mjs already printed the spawn plan above. Remind which target + how to resume.
    console.log(`\n[queue] ${sk} is at an AGENT BOUNDARY (${phase}). Spawn the agents shown above for THIS target,`);
    console.log(`        write their findings/verdicts/reports under ${OUTROOT}/${sk}/, then re-run: node core/hunt-queue.mjs next`);
  }
  process.exit(0);
}

console.error('usage: node core/hunt-queue.mjs <build|next|status|skip|reset> …');
console.error('  build --from <deep-final> [--hosts f] [--scope f] [--all] [--live-only f]   next [--max-hosts N]   status   skip <host> [reason]   reset <host>');
process.exit(1);
