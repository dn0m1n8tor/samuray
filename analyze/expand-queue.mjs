#!/usr/bin/env node
/**
 * expand-queue.mjs — takes a scored top-N JSON (from the EC2 scorer) and:
 *   1. Creates engagement dirs + scope.md for any new programs
 *   2. Updates _hunt-queue.json with ALL entries, preserving existing state
 *
 * Usage:
 *   node analyze/expand-queue.mjs C:\path\to\bounty\_scratch\today-top200.json [--dry-run]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const INPUT = process.argv[2];
if (!INPUT) { console.error('usage: node analyze/expand-queue.mjs <scored-json> [--dry-run]'); process.exit(1); }
const DRY_RUN = process.argv.includes('--dry-run');

const BB_ROOT = 'C:\\path\\to\\bounty';
const QUEUE_FILE = path.join(BB_ROOT, '_hunt-queue.json');

const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };

// Load scored data
const scored = rj(INPUT);
if (!scored) { console.error('Cannot read ' + INPUT); process.exit(1); }
const entries = scored.top200 || scored.top100 || [];
console.log(`Loaded ${entries.length} scored entries from ${path.basename(INPUT)}`);

// Load existing queue
const existingQ = rj(QUEUE_FILE) || { generated: new Date().toISOString().slice(0, 10), total_programs: 0, total_hosts: 0, queue: [] };
const existingByDir = new Map(existingQ.queue.map(p => [p.dir, p]));

// Group entries by program
const byProgram = new Map();
for (const e of entries) {
  const prog = e.program || 'unknown';
  if (!byProgram.has(prog)) byProgram.set(prog, []);
  byProgram.get(prog).push(e);
}

console.log(`${byProgram.size} unique programs`);

// Slugify program name to dir name
function slugify(name) {
  return name.toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/--+/g, '-')
    .slice(0, 50);
}

// Known slug overrides (match existing dirs)
// Add your own entries when a platform's program TITLE should map to a shorter
// directory name, e.g. 'acme managed bug bounty engagement': 'acme'. Empty by
// default: slugify() below handles every title that needs no special-casing.
const SLUG_OVERRIDES = {
};

function dirName(program) {
  const lower = program.toLowerCase().trim();
  if (SLUG_OVERRIDES[lower]) return SLUG_OVERRIDES[lower];
  return slugify(program);
}

// Process each program
const newQueue = [];
let createdDirs = 0;
let createdScopes = 0;
let updatedPrograms = 0;
let skippedExisting = 0;

for (const [progName, hosts] of byProgram) {
  const dir = dirName(progName);
  const engDir = path.join(BB_ROOT, dir);
  const scopeFile = path.join(engDir, 'scope.md');
  const topScore = Math.max(...hosts.map(h => h.score));
  const maxPayout = Math.max(...hosts.map(h => h.payout || 0));
  const urls = hosts.map(h => h.url);
  const platform = hosts[0]?.platform || '?';

  // Create engagement dir if needed
  if (!existsSync(engDir)) {
    if (!DRY_RUN) mkdirSync(engDir, { recursive: true });
    createdDirs++;
    console.log(`  CREATE DIR: ${dir}/`);
  }

  // Create scope.md if needed
  if (!existsSync(scopeFile)) {
    const scopeLines = hosts.map(h => h.url.replace(/\/$/, ''));
    const targetRows = hosts.map(h =>
      `| ${h.score} | ${h.url} | ${(h.title || '').slice(0, 40)} | ${(h.tech || '').slice(0, 30)} |`
    ).join('\n');

    const scopeContent = `# ${progName}

Max payout: ${maxPayout ? 'USD ' + maxPayout : 'Unknown'}
Top score: ${topScore}

## Scope

\`\`\`scope
${scopeLines.join('\n')}
\`\`\`

## Targets

| Score | URL | Title | Tech |
|-------|-----|-------|------|
${targetRows}
`;
    if (!DRY_RUN) writeFileSync(scopeFile, scopeContent, 'utf8');
    createdScopes++;
    console.log(`  CREATE SCOPE: ${dir}/scope.md (${hosts.length} hosts)`);
  }

  // Build queue entry — preserve existing state if this program was already in queue
  const existing = existingByDir.get(dir);
  if (existing) {
    // Update host count and URLs but keep status/findings/notes
    existing.host_count = hosts.length;
    existing.urls = urls;
    existing.top_score = topScore;
    existing.max_payout = maxPayout;
    newQueue.push(existing);
    skippedExisting++;
  } else {
    newQueue.push({
      rank: 0, // will be set below
      program: progName,
      dir: dir,
      top_score: topScore,
      max_payout: maxPayout,
      host_count: hosts.length,
      urls: urls,
      status: 'pending',
      findings: 0,
      notes: ''
    });
    updatedPrograms++;
    console.log(`  NEW PROGRAM: ${progName} (${dir}) — ${hosts.length} hosts, score ${topScore}, payout $${maxPayout}`);
  }
}

// Sort by top_score descending, assign ranks
newQueue.sort((a, b) => b.top_score - a.top_score);
newQueue.forEach((p, i) => p.rank = i + 1);

// Count total hosts
const totalHosts = newQueue.reduce((s, p) => s + p.host_count, 0);

// Write updated queue
const updatedQueue = {
  generated: new Date().toISOString().slice(0, 10),
  total_programs: newQueue.length,
  total_hosts: totalHosts,
  queue: newQueue
};

if (!DRY_RUN) {
  // Backup existing queue
  if (existsSync(QUEUE_FILE)) {
    writeFileSync(QUEUE_FILE + '.bak', readFileSync(QUEUE_FILE));
  }
  writeFileSync(QUEUE_FILE, JSON.stringify(updatedQueue, null, 2));
}

console.log(`\n${'='.repeat(60)}`);
console.log(`Queue updated:`);
console.log(`  Programs: ${newQueue.length} (${updatedPrograms} new, ${skippedExisting} existing)`);
console.log(`  Total hosts: ${totalHosts}`);
console.log(`  Dirs created: ${createdDirs}`);
console.log(`  Scopes created: ${createdScopes}`);
console.log(`  Queue file: ${QUEUE_FILE}`);
if (DRY_RUN) console.log(`  ** DRY RUN — nothing written **`);
console.log(`${'='.repeat(60)}`);
