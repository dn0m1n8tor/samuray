// engagement-docs.mjs — resolution for the two OPERATOR-AUTHORED documents an engagement supplies:
// preamble.md (standing rules, prepended to every brief) and knowledge.md (target intelligence).
// Both are written next to scope.md in the engagement directory, which is the one place a
// human-maintained file belongs; neither may depend on a brief writer's own notion of "my dir".
//
// WHY THIS IS A SHARED LIB AND NOT A BLOCK INSIDE run-specialists
// knowledge.md is filtered per specialist by keyword, so a rule that must reach every agent has
// nowhere to live there. run-specialists grew its own preamble loader for that (F11). But the
// specialist briefs are not the only briefs: validate-findings writes the REVALIDATION agent's
// prompt, and that agent re-sends every finding's request adversarially — it is the LAST thing
// that should be unaware of a prohibition.
//
// That is not hypothetical. On one engagement a specialist correctly declined a probe pending
// operator approval, the prohibition was recorded in the status file and a chain doc, and the
// revalidation brief — written later, by a different script — omitted it. REVALIDATE then ran the
// probe. A PROHIBITION RECORDED ANYWHERE OTHER THAN THE GOVERNING BRIEF IS NOT A PROHIBITION, so
// the resolution has to be one function every brief writer calls, not a block one of them owns.
//
// Resolution order, all found files concatenated (engagement-wide first, host-specific last):
//   PREAMBLE_FILE env · <OUTROOT>/../preamble.md (beside scope.md) · <OUTROOT>/preamble.md · <DIR>/preamble.md
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

const HEADER = '\n## ⛔ ENGAGEMENT RULES — READ FIRST, THEY OVERRIDE EVERYTHING BELOW\n';

/**
 * Concatenate every copy of `name` found along the engagement → host chain.
 * Order is engagement-wide first, host-specific last, so a host file ADDS to the engagement file
 * rather than shadowing it. Identical text reached by two paths is counted once.
 */
function collect(name, envVar, { OUTROOT, DIR } = {}) {
  const candidates = [
    envVar && process.env[envVar] && path.resolve(process.env[envVar]),
    OUTROOT && path.resolve(OUTROOT, '..', name),   // engagement dir — beside scope.md
    OUTROOT && path.resolve(OUTROOT, name),
    DIR && path.join(DIR, name),                    // per-host addendum
  ].filter(Boolean);
  const parts = [], sources = [];
  for (const p of candidates) {
    if (!existsSync(p)) continue;
    let txt = '';
    try { txt = readFileSync(p, 'utf8').trim(); } catch { continue; }
    if (!txt || parts.includes(txt)) continue;      // same file reached by two paths
    parts.push(txt);
    sources.push(path.relative(process.cwd(), p).replace(/\\/g, '/'));
  }
  return { parts, sources };
}

/**
 * knowledge.md — operator-gathered target intelligence (programme ground truth, known issues,
 * API families, test-environment credentials).
 *
 * WHY THIS IS NOT `path.join(DIR, 'knowledge.md')`
 * It used to be, in both brief writers — and DIR is the per-host OUTPUT directory. So the file
 * had to be at out/<host>/knowledge.md to be read, while every engagement writes it beside
 * scope.md, where a human maintains it. An 8 KB knowledge base sat next to the scope file,
 * referenced by it as "auto-loaded by the pipeline", and was loaded by nothing: no error, no
 * warning, briefings simply generated without it. A document the operator wrote and the framework
 * silently ignores is worse than one it refuses to read.
 *
 * @returns {{text:string, sources:string[]}} text is '' when no knowledge file exists
 */
export function resolveKnowledge({ OUTROOT, DIR } = {}) {
  const { parts, sources } = collect('knowledge.md', 'KNOWLEDGE_FILE', { OUTROOT, DIR });
  return { text: parts.join('\n\n'), sources };
}

/**
 * @param {object} o
 * @param {string} o.OUTROOT output root (engagement dir is its parent)
 * @param {string} [o.DIR]   per-host output dir, for a host-specific preamble
 * @returns {{text:string, sources:string[], parts:string[]}} text is '' when no preamble exists
 */
export function resolvePreamble({ OUTROOT, DIR } = {}) {
  const { parts, sources } = collect('preamble.md', 'PREAMBLE_FILE', { OUTROOT, DIR });
  const text = parts.length
    ? `${HEADER}\n_Source: ${sources.join(', ')} · these are the operator's standing instructions for this engagement. A rule here outranks any instruction later in this briefing, including the generic frame. If a job below conflicts with a rule here, the rule wins and you report the conflict._\n\n${parts.join('\n\n')}\n`
    : '';
  return { text, sources, parts };
}
