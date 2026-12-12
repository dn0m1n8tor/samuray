#!/usr/bin/env node
/**
 * redact-evidence.mjs — find and mask live credentials / operator PII across an output tree.
 *
 * net/send-as.mjs now redacts at WRITE time (lib/redact.mjs), which is the version that holds.
 * This exists for the rest of the tree: specialist notes, chain docs, reports, anything written by
 * an agent rather than by send-as, and any evidence captured before the write-time masking landed.
 *
 *   node report/redact-evidence.mjs --check <dir>    # report what WOULD be masked, change nothing
 *   node report/redact-evidence.mjs --apply <dir>    # mask in place (writes .bak alongside)
 *
 * Env: CREDS (creds.env, for the engagement's own pattern list — phone numbers, account ids,
 *      passwords, plus anything in a REDACT= line)
 *
 * Exit 0 = nothing to mask · 1 = matches found (--check) · 2 = usage/IO error
 *
 * TWO DEFECTS THIS DELIBERATELY AVOIDS, both found the hard way in a hand-written predecessor:
 *   1. It WALKS, it does not glob. A `*.md` pattern anchored at the host root never recursed into
 *      reports/ — the deliverable — and the sweep reported a clean tree while the report itself
 *      carried the credentials.
 *   2. Phone-number variants come from lib/redact.mjs's phoneRegex, where the country/trunk prefix
 *      is optional AS A GROUP. Writing it inline as `91?<digits>` means "a 9 then an optional 1",
 *      which matches the +91/91/%2B91 forms and silently never matches the bare number. Three of
 *      four forms hitting is exactly why that bug reads as correct.
 */
import { readFileSync, writeFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import path from 'node:path';
import { redact, redactionPatterns, redactionSummary } from '../lib/redact.mjs';

const argv = process.argv.slice(2);
const mode = argv.includes('--apply') ? 'apply' : argv.includes('--check') ? 'check' : '';
const dir = argv.find(a => !a.startsWith('--'));
if (!mode || !dir) {
  console.error('usage: node report/redact-evidence.mjs --check|--apply <dir>   (env: CREDS)');
  process.exit(2);
}
const ROOT = path.resolve(dir);
if (!existsSync(ROOT)) { console.error(`no such directory: ${ROOT}`); process.exit(2); }

// Text-ish files only. A binary (screenshot, pcap, zip) is left alone: masking it would corrupt it,
// and it is reported separately so it can be reviewed by hand rather than silently assumed clean.
const TEXT_EXT = new Set(['.json', '.md', '.txt', '.log', '.html', '.htm', '.js', '.mjs', '.csv', '.yaml', '.yml', '.xml', '.har', '.jsonl', '.env', '.header']);
const SKIP_DIR = new Set(['node_modules', '.git', '_PRIVATE-operator-account-DO-NOT-SHIP']);

const files = [];
const binaries = [];
(function walk(d) {
  let entries;
  try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) {
      // Quarantine directories are skipped by name: they exist precisely so their contents never
      // ship, and rewriting them would destroy the record of what was quarantined.
      if (SKIP_DIR.has(e.name)) { console.log(`  (skipping ${path.relative(ROOT, p) || e.name}/ — quarantined by name)`); continue; }
      walk(p);
    } else if (e.isFile()) {
      if (e.name.endsWith('.bak')) continue;
      (TEXT_EXT.has(path.extname(e.name).toLowerCase()) ? files : binaries).push(p);
    }
  }
})(ROOT);

const pats = redactionPatterns({ credsFile: process.env.CREDS || path.resolve('creds.env') });
console.log(`[redact-evidence] ${mode.toUpperCase()} ${ROOT}`);
console.log(`  ${files.length} text file(s), ${binaries.length} binary/other (not scanned)`);
console.log(`  ${pats.length} engagement pattern(s) from ${process.env.CREDS || 'creds.env'} + built-in credential shapes`);
if (!pats.length) console.log(`  ! no engagement patterns loaded — only built-in shapes (JWT, cookies, bearer, AWS keys) will match.`);

let touched = 0, totalHits = {};
for (const f of files) {
  let src;
  try { src = readFileSync(f, 'utf8'); } catch { continue; }
  const r = redact(src, pats);
  if (r.text === src) continue;
  touched++;
  for (const k in r.hits) totalHits[k] = (totalHits[k] || 0) + r.hits[k];
  const rel = path.relative(ROOT, f).replace(/\\/g, '/');
  console.log(`  ${mode === 'apply' ? 'MASKED' : 'WOULD MASK'}  ${rel}   ${redactionSummary(r.hits)}`);
  if (mode === 'apply') {
    try { writeFileSync(f + '.bak', src); writeFileSync(f, r.text); }
    catch (e) { console.error(`    ! failed to write ${rel}: ${e.message}`); }
  }
}

console.log(`\n  ${touched}/${files.length} file(s) ${mode === 'apply' ? 'masked' : 'would be masked'} · ${redactionSummary(totalHits)}`);
if (binaries.length) {
  console.log(`  ${binaries.length} non-text file(s) were NOT scanned. A screenshot of a session cookie is still a`);
  console.log(`  leaked session cookie — review these by hand before anything ships:`);
  for (const b of binaries.slice(0, 10)) console.log(`      ${path.relative(ROOT, b).replace(/\\/g, '/')}`);
  if (binaries.length > 10) console.log(`      …and ${binaries.length - 10} more`);
}
if (mode === 'check' && touched) {
  console.log(`\n  Run again with --apply to mask them (originals are kept as <file>.bak).`);
  process.exit(1);
}
process.exit(0);
