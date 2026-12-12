#!/usr/bin/env node
/**
 * endpoint-queue.mjs — read an endpoint inventory, emit a test queue, and report coverage.
 *
 * A deep run can mine a far better picture of the API surface from source maps and lazy chunks
 * than crawling ever reaches. Until now nothing consumed that picture, so the inventory was a
 * document and the untested remainder was invisible. This turns it into a work queue, untested
 * endpoints first, and prints the coverage number nobody was computing.
 *
 * Usage:
 *   node analyze/endpoint-queue.mjs <host-out-dir> [--limit 80] [--json]
 *
 *   node analyze/endpoint-queue.mjs _out/www.example.com
 *   INVENTORY=path/to/endpoint-inventory.json node analyze/endpoint-queue.mjs _out/www.example.com
 *
 * Env:
 *   INVENTORY   explicit inventory path (else searched for, see below)
 *   SCOPE_FILE  scope.md — an out-of-scope endpoint is excluded from the queue
 *
 * Writes <host-out-dir>/endpoint-queue.json and endpoint-queue.md.
 *
 * SAFETY: only entries whose `safety` field is exactly "read-safe" enter the queue. A missing or
 * unrecognised value is excluded, never assumed safe — see lib/endpoint-inventory.mjs.
 */
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { normalizeInventory, buildQueue, queueMarkdown, CALLABLE } from '../lib/endpoint-inventory.mjs';
import { scopeMatcher } from '../lib/scopefile.mjs';

const DIR = process.argv[2];
if (!DIR) {
  console.error('usage: node analyze/endpoint-queue.mjs <host-out-dir> [--limit N] [--json]');
  console.error('   e.g. node analyze/endpoint-queue.mjs _out/www.example.com');
  process.exit(1);
}
if (!existsSync(DIR) || !statSync(DIR).isDirectory()) { console.error(`not a directory: ${DIR}`); process.exit(1); }
const LIMIT = Number((process.argv.find(a => a.startsWith('--limit')) || '').split(/[= ]/)[1] || process.argv[process.argv.indexOf('--limit') + 1] || 80) || 80;
const AS_JSON = process.argv.includes('--json');

// ── locate the inventory ─────────────────────────────────────────────────────────────────────
// It is written by the COMPREHEND/source-mining stage and has lived in a few places, so search
// rather than hardcode one. Refusing loudly beats emitting an empty queue that reads like "there
// is nothing to test".
const CANDIDATES = [
  process.env.INVENTORY,
  path.join(DIR, 'endpoint-inventory.json'),
  path.join(DIR, '_baseline', 'endpoint-inventory.json'),
  path.join(DIR, '..', '_baseline', 'endpoint-inventory.json'),
  path.join(DIR, '..', '..', '_baseline', 'endpoint-inventory.json'),
].filter(Boolean);
const invPath = CANDIDATES.find(p => existsSync(p));
if (!invPath) {
  console.error('cannot find an endpoint inventory. Looked in:');
  CANDIDATES.forEach(p => console.error('    ' + p));
  console.error('\nNo inventory means no queue — this is refused rather than reported as an empty');
  console.error('queue, because an empty queue and a missing input look identical downstream.');
  console.error('Set INVENTORY=<path> if it lives somewhere else.');
  process.exit(2);
}

let raw;
try { raw = JSON.parse(readFileSync(invPath, 'utf8')); }
catch (e) { console.error(`inventory is not readable JSON (${invPath}): ${e.message}`); process.exit(2); }
const entries = normalizeInventory(raw);
if (!entries.length) { console.error(`inventory at ${invPath} parsed but held no entries`); process.exit(2); }

// ── the captured-traffic corpus: used only to split callable into exercised vs untested ──────
const CORPUS_FILES = ['traffic.json', 'ledger.json', 'signals.jsonl', 'surface-map.json'];
let corpus = '';
const corpusUsed = [];
for (const f of CORPUS_FILES) {
  const p = path.join(DIR, f);
  if (!existsSync(p)) continue;
  try { corpus += readFileSync(p, 'utf8'); corpusUsed.push(f); } catch { }
}
// Also fold in per-role captures, which is where an authenticated pass records its requests.
try {
  const rolesDir = path.join(DIR, 'roles');
  if (existsSync(rolesDir)) for (const role of readdirSync(rolesDir)) {
    for (const f of CORPUS_FILES) {
      const p = path.join(rolesDir, role, f);
      if (!existsSync(p)) continue;
      try { corpus += readFileSync(p, 'utf8'); corpusUsed.push(`roles/${role}/${f}`); } catch { }
    }
  }
} catch { }

const host = path.basename(path.resolve(DIR)).replace(/_\d+$/, '');
const inScope = process.env.SCOPE_FILE && existsSync(process.env.SCOPE_FILE) ? scopeMatcher(process.env.SCOPE_FILE) : null;

const result = buildQueue(entries, { inScope, trafficCorpus: corpus, host });
result.inventory = invPath;
result.corpusFiles = corpusUsed;
result.corpusBytes = corpus.length;
result.generated = new Date().toISOString();
result.host = host;

writeFileSync(path.join(DIR, 'endpoint-queue.json'), JSON.stringify(result, null, 2));
const md = queueMarkdown(result, { limit: LIMIT });
if (md) writeFileSync(path.join(DIR, 'endpoint-queue.md'), md);

if (AS_JSON) { console.log(JSON.stringify({ total: result.total, callable: result.callable, exercised: result.exercised, untested: result.untested, byArea: result.byArea })); process.exit(0); }

const pct = result.callable ? Math.round((result.untested / result.callable) * 100) : 0;
console.log(`[endpoint-queue] inventory: ${invPath}`);
console.log(`[endpoint-queue] ${entries.length} entries → ${result.callable} callable (safety == "${CALLABLE}")`);
if (!corpusUsed.length) {
  // No corpus means every endpoint looks untested. That is a measurement failure, not a result.
  console.log(`[endpoint-queue] !! no captured-traffic files found in ${DIR} (looked for ${CORPUS_FILES.join(', ')}).`);
  console.log(`[endpoint-queue] !! every endpoint will read as "never requested" because there is nothing to compare against.`);
  console.log(`[endpoint-queue] !! treat the exercised/untested split below as UNMEASURED.`);
} else {
  console.log(`[endpoint-queue] traffic corpus: ${corpusUsed.length} file(s), ${corpus.length} bytes`);
}
console.log(`[endpoint-queue] exercised ${result.exercised}  |  NEVER REQUESTED ${result.untested} (${pct}%)`);
if (Object.keys(result.byReason).length) {
  console.log(`[endpoint-queue] excluded:`);
  for (const [k, v] of Object.entries(result.byReason).sort((a, b) => b[1] - a[1])) console.log(`                   ${String(v).padStart(4)}  ${k}`);
}
if (Object.keys(result.byArea).length) {
  console.log(`[endpoint-queue] untested by area:`);
  for (const [k, v] of Object.entries(result.byArea).sort((a, b) => b[1] - a[1]).slice(0, 12)) console.log(`                   ${String(v).padStart(4)}  ${k}`);
}
console.log(`[endpoint-queue] wrote endpoint-queue.json${md ? ' + endpoint-queue.md' : ''} → ${DIR}`);
