#!/usr/bin/env node
/**
 * install.mjs — install Samuray's skills and slash commands into your Claude Code profile.
 *
 *   node lib/install.mjs
 *
 * What it does:
 *   1. installs deps at the repo root (npm install)
 *   2. copies commands/*.md -> ~/.claude/commands/   (the slash commands)
 *   3. copies skills/*      -> ~/.claude/skills/     (the vulnerability-class playbooks)
 *
 * Re-run it after you pull. Editing the .mjs pipeline scripts needs NO re-install: the slash
 * commands invoke the live files in this folder. Only skills and commands are copied.
 *
 * They install at USER level (~/.claude), not project level, deliberately. Engagement folders
 * live OUTSIDE this repo, so a project-scoped skill would not load during an actual hunt.
 *
 * Existing files of the same name are overwritten. Nothing is ever deleted.
 */
import { execFileSync } from 'node:child_process';
import { readdirSync, copyFileSync, mkdirSync, existsSync, cpSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { homedir } from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOME = path.join(homedir(), '.claude');

console.log('[install] samuray ->', ROOT);
console.log('[install] profile  ->', HOME);

// 1) deps, at the repo root (that is where package.json lives)
if (existsSync(path.join(ROOT, 'node_modules'))) {
  console.log('[install] deps already present - skipping npm install.');
} else {
  try {
    console.log('[install] npm install ...');
    execFileSync('npm', ['install', '--no-audit', '--no-fund'], { cwd: ROOT, stdio: 'inherit' });
  } catch (e) {
    console.log('[install] npm install failed - run it yourself:  npm install  (' + e.message + ')');
  }
}

// 2) slash commands -> ~/.claude/commands/
const cmdSrc = path.join(ROOT, 'commands');
const cmdDst = path.join(HOME, 'commands');
let nCmd = 0;
if (existsSync(cmdSrc)) {
  mkdirSync(cmdDst, { recursive: true });
  for (const f of readdirSync(cmdSrc)) {
    if (!f.endsWith('.md')) continue;
    copyFileSync(path.join(cmdSrc, f), path.join(cmdDst, f));
    nCmd++;
  }
}
console.log(`[install] ${nCmd} slash command(s) -> ${cmdDst}`);

// 3) skills -> ~/.claude/skills/
const skSrc = path.join(ROOT, 'skills');
const skDst = path.join(HOME, 'skills');
let nSk = 0;
if (existsSync(skSrc)) {
  mkdirSync(skDst, { recursive: true });
  for (const d of readdirSync(skSrc, { withFileTypes: true })) {
    if (!d.isDirectory()) continue;
    cpSync(path.join(skSrc, d.name), path.join(skDst, d.name), { recursive: true, force: true });
    nSk++;
  }
}
console.log(`[install] ${nSk} skill(s) -> ${skDst}`);

if (!nCmd && !nSk) {
  console.log('[install] nothing was copied - are you running this from inside the samuray repo?');
  process.exitCode = 1;
} else {
  console.log('[install] done. Restart Claude Code, then:  /hunt <engagement-dir>');
}
