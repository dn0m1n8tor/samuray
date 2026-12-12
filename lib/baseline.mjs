/**
 * baseline.mjs — the ONE writer for the monitor's per-domain subdomain baselines
 * (baselines/<domain>.txt). Shared by certstream-monitor, continuous-recon and weekly-recon so three
 * services that run concurrently never clobber each other's additions:
 *
 *   - loadBaseline()  re-reads the file whenever its mtime changed (a per-process cache is fine
 *                     for the hot certstream path, but it must notice the daily recon's writes).
 *   - mergeBaseline() re-reads → unions → writes via temp+rename (atomic) — never "write what I
 *                     had in memory", which erased daily-recon additions and re-alerted them.
 *
 * Usage: import { loadBaseline, mergeBaseline, baselineFile } from './baseline.mjs'
 */
import { existsSync, readFileSync, writeFileSync, renameSync, statSync, mkdirSync, unlinkSync } from 'node:fs';
import path from 'node:path';

const cache = new Map();   // file → { mtime, subs:Set }

export const baselineFile = (dir, domain) => path.join(dir, String(domain).toLowerCase().replace(/[^a-z0-9.-]/gi, '_') + '.txt');

function readSet(file) {
  const subs = new Set();
  if (!existsSync(file)) return subs;
  for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) { const t = line.trim().toLowerCase(); if (t) subs.add(t); }
  return subs;
}

/** Current baseline as a Set. Re-reads the file if it changed on disk since the last read. */
export function loadBaseline(dir, domain) {
  const file = baselineFile(dir, domain);
  let mtime = 0; try { mtime = statSync(file).mtimeMs; } catch {}
  const c = cache.get(file);
  if (c && c.mtime === mtime) return c.subs;
  const subs = readSet(file);
  cache.set(file, { mtime, subs });
  return subs;
}

/** Atomically union `newSubs` into the on-disk baseline. Returns { added, total }. */
export function mergeBaseline(dir, domain, newSubs) {
  mkdirSync(dir, { recursive: true });
  const file = baselineFile(dir, domain);
  const cur = readSet(file);                       // ALWAYS re-read: another service may have written
  const added = [];
  for (const s of newSubs || []) { const t = String(s).trim().toLowerCase(); if (t && !cur.has(t)) { cur.add(t); added.push(t); } }
  if (added.length || !existsSync(file)) {
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmp, [...cur].sort().join('\n') + '\n');
    try { renameSync(tmp, file); } catch (e) { try { unlinkSync(tmp); } catch {} throw e; }
  }
  let mtime = 0; try { mtime = statSync(file).mtimeMs; } catch {}
  cache.set(file, { mtime, subs: cur });
  return { added, total: cur.size };
}

/** Replace the whole baseline (first-run build). Atomic. */
export function saveBaseline(dir, domain, subs) {
  mkdirSync(dir, { recursive: true });
  const file = baselineFile(dir, domain);
  const set = new Set([...subs].map(s => String(s).trim().toLowerCase()).filter(Boolean));
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(tmp, [...set].sort().join('\n') + '\n');
  try { renameSync(tmp, file); } catch (e) { try { unlinkSync(tmp); } catch {} throw e; }
  let mtime = 0; try { mtime = statSync(file).mtimeMs; } catch {}
  cache.set(file, { mtime, subs: set });
  return set.size;
}
