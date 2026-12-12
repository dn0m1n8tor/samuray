// recon-buckets.mjs — one place that knows what the recon output files are called.
//
// WHY THIS EXISTS
// Two different enumeration pipelines have run on the EC2 box over the project's life and they
// write DIFFERENT filenames for the same thing:
//
//   the powerhouse (recon/ec2/deep-discovery.sh)   live-real.txt, live.txt, all-subs.txt
//   the older unified script (~/hunt-scripts/)     live-verified.txt, subdomains.txt
//
// THE TWO FILES ARE NOT ALIASES — they sit at different points in the flow:
//
//   powerhouse  →  live-real.txt + admin/api/dev-hosts.txt      (box-side httpx, de-wildcarded)
//                      ↓  recon/probe-live.mjs re-probes them locally
//                  live-verified.txt                            (locally verified; URLs + .json)
//                      ↓
//                  10 enrichment/crawl scripts, and pipeline.mjs's recon gate
//
//   live-real.txt      box-side live set with wildcard catch-alls REMOVED. On one real run this
//                      was 2,200 of 6,660 — the other 4,460 were one CDN/portal signature
//                      answering for every name.
//   live-verified.txt  the LOCAL re-probe of those buckets (probe-live.mjs's output), and also
//                      what the older unified box script wrote directly.
//   live.txt           the RAW box probe, catch-alls included. Hunting it means hunting
//                      thousands of copies of one page, so it is last and it warns.
//
// So there are two legitimate preferences, not one:
//   'live'          raw box set, best-first — what a bucket reader (hunt-queue) wants.
//   'liveVerified'  locally-probed set preferred — what the recon gate wants.
//
// The real gap this module closes: pipeline.mjs's gate requires live-verified.txt, which only
// exists after probe-live has run — and probe-live only runs inside the background recon-feed.
// Pull a finished powerhouse run and invoke the pipeline directly and the gate stays shut with
// 2,200 live hosts sitting in the directory, reporting "no verified-live hosts yet". Falling
// back to the box's own live set is correct there, but it SKIPS the local liveness re-check, so
// the fallback is announced rather than silent.
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

/** Logical bucket → candidate filenames, best first. */
export const BUCKETS = {
  // Raw box-side live set. For a bucket reader that is merging discovery buckets.
  live: ['live-real.txt', 'live-verified.txt', 'live.txt'],
  // Locally re-probed set preferred; the box's own set is a fallback that skips that re-probe.
  liveVerified: ['live-verified.txt', 'live-real.txt', 'live.txt'],
  subs: ['subdomains.txt', 'all-subs.txt'],
  admin: ['admin-hosts.txt'],
  api: ['api-hosts.txt'],
  dev: ['dev-hosts.txt'],
  wildcard: ['live-wildcard.txt'],
  hosts: ['live-hosts.txt'],
};

/** Resolutions worth announcing, because they mean a step was skipped or quality is lower. */
const DEGRADED = {
  // raw box probe — catch-alls not split out
  live: new Set(['live.txt']),
  // the local probe-live re-check has NOT run; these came straight off the box
  liveVerified: new Set(['live-real.txt', 'live.txt']),
};

/**
 * Resolve a logical bucket to a real path in `dir`.
 * @returns {{path:string|null, name:string|null, degraded:boolean, tried:string[]}}
 *   degraded — resolved, but to a lower-quality fallback worth telling the operator about.
 */
export function resolveBucket(dir, logical) {
  const tried = BUCKETS[logical];
  if (!tried) throw new Error(`unknown recon bucket "${logical}" (have: ${Object.keys(BUCKETS).join(', ')})`);
  if (!dir) return { path: null, name: null, degraded: false, tried };
  for (const name of tried) {
    const p = path.join(dir, name);
    if (existsSync(p)) return { path: p, name, degraded: !!DEGRADED[logical]?.has(name), tried };
  }
  return { path: null, name: null, degraded: false, tried };
}

/** Just the path, or null. */
export const bucketPath = (dir, logical) => resolveBucket(dir, logical).path;

/**
 * The live-host file for `dir`, with a one-line explanation when the answer is interesting.
 * `log` is called with operator-facing strings; pass null to stay quiet.
 *
 * The "neither name present" case prints the names it looked for, because the previous failure
 * mode was a bare `existsSync` returning false with nothing on screen naming the file — which is
 * indistinguishable from an empty internet.
 */
export function liveFile(dir, log = console.log, logical = 'liveVerified') {
  const r = resolveBucket(dir, logical);
  if (!r.path) {
    if (log && dir) {
      log(`[recon] no live-host bucket in ${dir}`);
      log(`[recon]   looked for: ${r.tried.join(', ')}`);
      log(`[recon]   A missing bucket is an absent RESULT, not a result of zero. Check the run's`);
      log(`[recon]   STATUS/run.log before treating this host set as empty.`);
    }
    return null;
  }
  if (r.degraded && log) {
    if (logical === 'liveVerified') {
      log(`[recon] using ${r.name} (the box's own live set) — probe-live.mjs has not run here, so`);
      log(`[recon]   these hosts were NOT re-verified locally. Some may already be gone.`);
      if (r.name === 'live.txt') log(`[recon]   It is also the RAW set: CDN/portal catch-alls are not split out.`);
    } else {
      log(`[recon] using ${r.name} — the de-wildcarded set (live-real.txt) is absent, so this`);
      log(`[recon]   includes CDN/portal catch-alls that answer for every name. Expect duplicates.`);
    }
  }
  return r.path;
}

/** Count non-blank, non-comment lines; -1 when the file is absent (distinct from 0). */
export function countLines(file) {
  if (!file || !existsSync(file)) return -1;
  try { return readFileSync(file, 'utf8').split(/\r?\n/).filter(l => l.trim() && !l.startsWith('#')).length; }
  catch { return -1; }
}

/** Everything resolvable in `dir`, for diagnostics. */
export function describeBuckets(dir) {
  const out = {};
  for (const logical of Object.keys(BUCKETS)) {
    const r = resolveBucket(dir, logical);
    out[logical] = { name: r.name, count: countLines(r.path), degraded: r.degraded };
  }
  return out;
}
