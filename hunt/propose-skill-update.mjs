#!/usr/bin/env node
/**
 * propose-skill-update.mjs — the review queue for skill learning.
 *
 * WHY THIS EXISTS INSTEAD OF SELF-EDITING SKILLS
 * The obvious design (and the one the course demonstrates interactively) is: after a run, the
 * specialist rewrites its own SKILL.md with what it learned. Done unattended that is the worst
 * failure mode this framework has: a specialist encodes ONE target's quirk as a general rule, no
 * one reads the change, and every later engagement inherits a slightly wronger skill. The damage
 * is invisible and compounding — the same "degradation that reads like success" class as a
 * timeout becoming a clean negative, except it degrades the thing that finds all the bugs.
 *
 * So nothing here ever writes to a live skill. A proposal is a file in skill-proposals/ that an
 * operator reads and applies. The learning loop is kept; the human stays in it.
 *
 *   add      record a proposal (this is what an agent calls)
 *   list     show pending proposals
 *   show     print one proposal in full
 *   apply    append an APPROVED proposal to the live skill (operator-run, explicit)
 *   reject   close a proposal with a reason
 *
 * Usage:
 *   node hunt/propose-skill-update.mjs add --skill hunt-xss --kind technique \
 *        --title "section-rendering API reflects into a JSON string context" \
 *        --body "..." --evidence "..." --target app.example.com [--generalises yes|no|unsure]
 *   node hunt/propose-skill-update.mjs list [--skill hunt-xss] [--all]
 *   node hunt/propose-skill-update.mjs show <id>
 *   node hunt/propose-skill-update.mjs apply <id>        # asks for AUTHORIZED_SKILL_EDIT=1
 *   node hunt/propose-skill-update.mjs reject <id> --why "one target only"
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync, appendFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import os from 'node:os';

const HERE = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const ROOT = path.join(HERE, '..');
// Overridable so the regression suite can run against a throwaway dir. Without this the suite
// writes real proposals into the repo and stops being idempotent (the second run hits the
// duplicate guard and "fails" for the wrong reason).
const PROPDIR = process.env.PROPOSALS_DIR || path.join(ROOT, 'skill-proposals');
const SKILLROOT = process.env.SKILLS_DIR || path.join(os.homedir(), '.claude', 'skills');

const KINDS = ['technique', 'false-positive-rule', 'payload', 'validation-gate', 'scope-note', 'correction'];

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (n, d = undefined) => { const i = argv.indexOf(n); return i >= 0 ? (argv[i + 1] ?? '') : d; };
const has = (n) => argv.includes(n);

const usage = () => {
  console.error(`usage:
  add    --skill <name> --kind <${KINDS.join('|')}> --title "..." --body "..."
         [--evidence "..."] [--target <host>] [--generalises yes|no|unsure]
  list   [--skill <name>] [--all]
  show   <id>
  apply  <id>            (needs AUTHORIZED_SKILL_EDIT=1)
  reject <id> --why "..."`);
  process.exit(2);
};

const slug = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48);
const ymd = () => new Date().toISOString().slice(0, 10);
const idOf = (skill, title) => createHash('sha1').update(`${skill}|${title}`).digest('hex').slice(0, 8);
const propPath = (id) => {
  if (!existsSync(PROPDIR)) return null;
  const hit = readdirSync(PROPDIR).find(f => f.startsWith(`${id}-`) && f.endsWith('.md'));
  return hit ? path.join(PROPDIR, hit) : null;
};
const parseProp = (file) => {
  const txt = readFileSync(file, 'utf8');
  const m = txt.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!m) return { meta: {}, body: txt, file };
  const meta = {};
  for (const ln of m[1].split(/\r?\n/)) { const kv = ln.match(/^([a-z_]+):\s?(.*)$/i); if (kv) meta[kv[1]] = kv[2]; }
  return { meta, body: m[2], file };
};

if (cmd === 'add') {
  const skill = opt('--skill'), kind = opt('--kind'), title = opt('--title'), body = opt('--body');
  if (!skill || !kind || !title || !body) usage();
  if (!KINDS.includes(kind)) { console.error(`--kind must be one of: ${KINDS.join(', ')}`); process.exit(2); }
  // A proposal naming a skill that does not exist is almost always a typo, and a silently
  // misfiled proposal is one nobody ever reviews.
  const live = path.join(SKILLROOT, skill, 'SKILL.md');
  if (!existsSync(live)) console.error(`  ⚠ note: ${skill} has no SKILL.md under ${SKILLROOT} — recording anyway, but check the name.`);

  mkdirSync(PROPDIR, { recursive: true });
  const id = idOf(skill, title);
  const existing = propPath(id);
  if (existing) { console.log(`[propose] already recorded as ${id} (${path.basename(existing)}) — not duplicating.`); process.exit(0); }

  const file = path.join(PROPDIR, `${id}-${slug(skill)}-${slug(title)}.md`);
  const meta = [
    '---',
    `id: ${id}`,
    `skill: ${skill}`,
    `kind: ${kind}`,
    `status: pending`,
    `proposed: ${new Date().toISOString()}`,
    `target: ${opt('--target', '') || '(unspecified)'}`,
    `generalises: ${opt('--generalises', 'unsure')}`,
    '---',
    '',
  ].join('\n');
  const md = `${meta}# ${title}

## Proposed addition to \`${skill}\`
${body.trim()}

## Evidence from this run
${(opt('--evidence', '') || '_(none supplied)_').trim()}

## Reviewer questions — answer before applying
- Does this hold on targets **other** than \`${opt('--target', '(unspecified)')}\`, or is it one stack's quirk?
- Does it contradict anything already in the skill?
- Would it make the skill report MORE findings that triage would reject?
- Is it a technique (keep) or a target fact (belongs in that engagement's \`knowledge.md\` instead)?

## Decision
_pending — \`node hunt/propose-skill-update.mjs apply ${id}\` or \`reject ${id} --why "..."\`_
`;
  writeFileSync(file, md);
  console.log(`[propose] ${id} recorded → skill-proposals/${path.basename(file)}`);
  console.log(`  NOT applied. The live skill is unchanged. Review with: node hunt/propose-skill-update.mjs show ${id}`);
  process.exit(0);
}

if (cmd === 'list') {
  if (!existsSync(PROPDIR)) { console.log('[propose] no proposals yet.'); process.exit(0); }
  const only = opt('--skill');
  const rows = readdirSync(PROPDIR).filter(f => f.endsWith('.md')).map(f => parseProp(path.join(PROPDIR, f)))
    .filter(p => (has('--all') || (p.meta.status || 'pending') === 'pending') && (!only || p.meta.skill === only));
  if (!rows.length) { console.log(`[propose] nothing ${has('--all') ? '' : 'pending '}${only ? `for ${only}` : ''}.`); process.exit(0); }
  console.log(`[propose] ${rows.length} proposal(s):\n`);
  for (const p of rows) {
    const title = (p.body.match(/^#\s+(.*)$/m) || [, '(untitled)'])[1];
    console.log(`  ${p.meta.id}  [${(p.meta.status || 'pending').padEnd(8)}] ${String(p.meta.skill).padEnd(22)} ${p.meta.kind}`);
    console.log(`            ${title}`);
    console.log(`            target=${p.meta.target} generalises=${p.meta.generalises}`);
  }
  console.log(`\n  review: node hunt/propose-skill-update.mjs show <id>`);
  process.exit(0);
}

if (cmd === 'show') {
  const id = argv[1]; if (!id) usage();
  const f = propPath(id); if (!f) { console.error(`no proposal ${id}`); process.exit(1); }
  console.log(readFileSync(f, 'utf8'));
  process.exit(0);
}

if (cmd === 'apply') {
  const id = argv[1]; if (!id) usage();
  const f = propPath(id); if (!f) { console.error(`no proposal ${id}`); process.exit(1); }
  const p = parseProp(f);
  if ((p.meta.status || 'pending') !== 'pending') { console.error(`proposal ${id} is already ${p.meta.status}`); process.exit(1); }
  // Applying EDITS A LIVE SKILL, which changes every future engagement. It stays behind an
  // explicit env flag so it can never happen as a side effect of an automated run.
  if (process.env.AUTHORIZED_SKILL_EDIT !== '1') {
    console.error(`[propose] refusing to edit a live skill without AUTHORIZED_SKILL_EDIT=1.`);
    console.error(`  This is the one operation that changes behaviour for every future hunt — read it first:`);
    console.error(`    node hunt/propose-skill-update.mjs show ${id}`);
    console.error(`  Then: AUTHORIZED_SKILL_EDIT=1 node hunt/propose-skill-update.mjs apply ${id}`);
    process.exit(3);
  }
  const live = path.join(SKILLROOT, p.meta.skill, 'SKILL.md');
  if (!existsSync(live)) { console.error(`live skill not found: ${live}`); process.exit(1); }
  const section = (p.body.match(/## Proposed addition to[^\n]*\n([\s\S]*?)(?=\n## |$)/) || [, ''])[1].trim();
  if (!section) { console.error(`proposal ${id} has no "Proposed addition" body to apply`); process.exit(1); }
  const title = (p.body.match(/^#\s+(.*)$/m) || [, 'Learned technique'])[1];
  appendFileSync(live, `\n\n## ${title}\n_Added ${ymd()} from engagement ${p.meta.target} (proposal ${id}, reviewed)._\n\n${section}\n`);
  writeFileSync(f, readFileSync(f, 'utf8').replace(/^status: pending$/m, `status: applied`).replace(/_pending — .*$/m, `_applied ${ymd()} to ${path.relative(os.homedir(), live)}_`));
  console.log(`[propose] ${id} applied → ${live}`);
  console.log(`  git-diff the skill before you rely on it; nothing validated this text but you.`);
  process.exit(0);
}

if (cmd === 'reject') {
  const id = argv[1]; const why = opt('--why');
  if (!id || !why) usage();
  const f = propPath(id); if (!f) { console.error(`no proposal ${id}`); process.exit(1); }
  writeFileSync(f, readFileSync(f, 'utf8').replace(/^status: pending$/m, 'status: rejected').replace(/_pending — .*$/m, `_rejected ${ymd()}: ${why}_`));
  console.log(`[propose] ${id} rejected: ${why}`);
  process.exit(0);
}

usage();
