/**
 * coverage-debt.mjs — collect every "we did not actually look at this" signal the pipeline
 * produces, so the report can answer the question that decides whether a clean result means
 * anything: WHAT DID THIS RUN FAIL TO ESTABLISH?
 *
 * The framework already detects nine distinct kinds of blindness (each one added to close a
 * false-negative path), but every one of them died in stdout or in an unread JSON file. A report
 * that lists only findings makes "0 confirmed" look identical whether we tested the whole app or
 * never reached the login page. This module is the single reader for all nine.
 *
 * Severity of a debt item:
 *   'blind'   — a whole area was never observed. A negative over it is worthless.
 *   'partial' — the area was observed incompletely. A negative over it is weak.
 *   'waived'  — deliberately not tested (policy / safety). Not a defect, but must be disclosed.
 *
 * As a library:
 *   import { collectCoverageDebt, renderCoverageDebtMd } from '../lib/coverage-debt.mjs';
 *   const debt = collectCoverageDebt('out/example.com', { findings });
 */
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import path from 'node:path';

const rj = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const rt = (p) => { try { return readFileSync(p, 'utf8').trim(); } catch { return ''; } };
const DEBT_RANK = { blind: 3, partial: 2, waived: 1 };

/**
 * @param {string} DIR  out/<host>
 * @param {{findings?: Array<object>}} [opts] findings already merged (for notRevalidated / probeFailed)
 * @returns {{items: Array<object>, blind: number, partial: number, waived: number, total: number,
 *            trustworthyNegative: boolean}}
 */
export function collectCoverageDebt(DIR, opts = {}) {
  const items = [];
  const add = (kind, severity, scope, detail, source) => items.push({ kind, severity, scope, detail, source });

  // 1. crawl never finished (hunt.mjs incompleteRoles -> exit 3)
  const ci = rj(path.join(DIR, '_crawl_incomplete'));
  if (ci) {
    const roles = (ci.roles || []).map(r => (typeof r === 'string' ? r : `${r.role}: ${r.why || r.status || '?'}`));
    add('crawl-incomplete', 'blind', 'the whole host',
      `Collection never completed${roles.length ? ` — ${roles.join('; ')}` : ''}. No surface map was produced, so NOTHING on this host was assessed.`,
      '_crawl_incomplete');
  }

  // 2. crawl stopped at its own budget (surface-mapper self-deadline)
  const ROLES = path.join(DIR, 'roles');
  if (existsSync(ROLES)) {
    let roleDirs = [];
    try { roleDirs = readdirSync(ROLES, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name); } catch {}
    for (const r of roleDirs) {
      const run = rj(path.join(ROLES, r, '_run.json'));
      const hasMap = existsSync(path.join(ROLES, r, 'surface-map.json'));
      if (!run && hasMap) {
        // The crawl finished (surface-map.json is only written at the end) but this role was
        // mapped by a build that predates the run markers, so we cannot tell whether it stopped
        // at its budget. Staying silent here would report "no debt" purely because the evidence
        // is missing — the same false-clean shape every other gate in this framework exists to
        // stop. Say "unknown" out loud instead.
        add('crawl-completeness-unknown', 'partial', `role "${r}"`,
          'Surface was mapped but no _run.json exists, so whether the crawl ran to completion or stopped at its budget is UNKNOWN. Re-crawl this role to get a definite answer.',
          `roles/${r}/ (no _run.json)`);
      }
      if (run) {
        if (run.status === 'partial' || run.partial) {
          add('crawl-partial', 'partial', `role "${r}"`,
            `Crawl hit its time budget and stopped early: ${run.pages ?? '?'} page(s) mapped, ${run.unvisitedQueued ?? '?'} URL(s) still queued and never visited. Raise CRAWL_BUDGET_MS or STAGE_TIMEOUT to finish the map.`,
            `roles/${r}/_run.json`);
        } else if (run.status === 'aborted') {
          add('crawl-aborted', 'blind', `role "${r}"`,
            `Crawl aborted: ${run.reason || 'unknown reason'}. This role's surface was never mapped.`,
            `roles/${r}/_run.json`);
        } else if (run.status === 'running') {
          add('crawl-killed', 'blind', `role "${r}"`,
            'Crawl was still marked running — the process was killed mid-flight. This role\'s map is absent or truncated.',
            `roles/${r}/_run.json`);
        }
      }
      // 3. anonymous baseline was contaminated (surface-diff -> exit 2)
      const cont = path.join(ROLES, r, '_anon_contaminated');
      if (existsSync(cont)) {
        add('anon-contaminated', 'blind', `access-control comparison for role "${r}"`,
          `The anonymous pass still carried a session-bearing cookie (${rt(cont).slice(0, 120) || 'see file'}), so "reachable without logging in" could not be established. Every public-exposure reading on this host is unsafe.`,
          `roles/${r}/_anon_contaminated`);
      }
    }
  }

  // 4. access matrix refused / built on unobserved roles
  const am = rj(path.join(DIR, 'access-matrix.json'));
  if (am && Array.isArray(am.unusableRoles) && am.unusableRoles.length) {
    add('roles-unusable', 'blind', 'cross-role access control',
      `${am.unusableRoles.length} role(s) produced no usable traffic (${am.unusableRoles.map(u => `${u.role}: ${u.why}`).join('; ')}), so privilege-boundary comparisons involving them were never made.`,
      'access-matrix.json');
  }

  // 5. analyze could not fully read its own inputs
  const an = rj(path.join(DIR, 'analysis.json'));
  const cov = an && an.coverage;
  if (an && !cov) {
    // analysis.json written before analyze.mjs reported its own input coverage. Without this,
    // an old artifact yields "no debt" and the report claims full JS coverage it cannot back up.
    add('analysis-coverage-unknown', 'partial', 'JavaScript analysis',
      'analysis.json carries no coverage block (written by an older build), so how much of the JavaScript was actually parsed rather than skipped or regex-mined is UNKNOWN. Re-run analyze to find out.',
      'analysis.json (no coverage block)');
  }
  if (cov) {
    if (cov.jsRegexOnly) {
      add('js-regex-only', 'partial', 'JavaScript analysis',
        `${cov.jsRegexOnly} of ${(cov.jsFilesMined || 0) + (cov.jsFilesSkipped || 0)} JS file(s) would not parse and were mined by regex only, which extracts fewer endpoints, secrets and DOM sinks than an AST pass.`,
        'analysis.json -> coverage.jsRegexOnly');
    }
    if (cov.jsFilesSkipped) {
      add('js-unreadable', 'partial', 'JavaScript analysis',
        `${cov.jsFilesSkipped} JS file(s) could not be read at all — any endpoint or secret they contain is invisible to this run.`,
        'analysis.json -> coverage.jsFilesSkipped');
    }
    if (cov.sourcemapsSkipped) {
      add('sourcemaps-skipped', 'partial', 'original source recovery',
        `${cov.sourcemapsSkipped} source map(s) carried no sourcesContent, so the original (pre-minification) source for those bundles was never reviewed.`,
        'analysis.json -> coverage.sourcemapsSkipped');
    }
  }

  // 6 + 7. findings-derived debt: never revalidated, and probes that never completed
  const finds = Array.isArray(opts.findings) ? opts.findings : [];
  const unver = finds.filter(f => f && (f.notRevalidated || /NOT REVALIDATED/i.test(String(f.validation || ''))));
  if (unver.length) {
    add('not-revalidated', 'partial', `${unver.length} finding(s)`,
      `Claimed by their specialist but never independently re-tested: ${unver.map(f => f.title || f.class).slice(0, 6).join('; ')}${unver.length > 6 ? `; +${unver.length - 6} more` : ''}. Specialist self-assessment is not confirmation.`,
      'report.json -> notRevalidated');
  }
  const failed = finds.filter(f => f && (f.probeFailed || String(f.responseClass || '') === 'transport-error'));
  if (failed.length) {
    add('probe-failed', 'blind', `${failed.length} probe(s)`,
      'The request never completed (transport error), so the endpoint\'s behaviour is unknown — this is NOT evidence that it is safe. Re-run those probes.',
      'findings -> probeFailed / transport-error');
  }
  const waived = finds.filter(f => f && /blocked-destructive-on-real-id/.test(JSON.stringify(f)));
  if (waived.length) {
    add('destructive-waived', 'waived', `${waived.length} endpoint(s)`,
      'Deliberately not exercised because the test would have destroyed a real object. The authorization gate on those endpoints is therefore unverified.',
      'findings -> blocked-destructive-on-real-id');
  }

  // 8. specialist checklist items explicitly marked blocked, and jobs never accounted for
  const cv = rj(path.join(DIR, 'briefings', '_coverage.json'));
  if (cv && Array.isArray(cv.specialists)) {
    for (const s of cv.specialists) {
      if (s.blocked > 0) {
        const why = (s.blockedLines || []).slice(0, 4).map(l => String(l).replace(/^\s*[-*]\s*\[~\]\s*/, '').trim());
        add('jobs-blocked', 'waived', `${s.specialist} (${s.blocked} job(s))`,
          `Marked untestable by the specialist${why.length ? `: ${why.join(' · ')}` : ''}. Those endpoints carry no verdict either way.`,
          'briefings/_coverage.json');
      }
      if (s.open > 0) {
        add('jobs-open', 'blind', `${s.specialist} (${s.open} job(s))`,
          'Assigned but never accounted for — neither tested-with-evidence nor marked blocked. The specialist did not finish its checklist.',
          'briefings/_coverage.json');
      }
    }
  }

  items.sort((a, b) => (DEBT_RANK[b.severity] || 0) - (DEBT_RANK[a.severity] || 0));
  const count = (s) => items.filter(i => i.severity === s).length;
  return {
    items,
    blind: count('blind'), partial: count('partial'), waived: count('waived'),
    total: items.length,
    // A negative result ("we found nothing here") is only worth stating if nothing is BLIND.
    trustworthyNegative: count('blind') === 0,
  };
}

const ICON = { blind: 'NOT TESTED', partial: 'PARTIAL', waived: 'WAIVED' };

/** Render the debt as the report's "what this run did not establish" section. */
export function renderCoverageDebtMd(debt, { heading = '## Coverage debt — what this run did NOT establish' } = {}) {
  if (!debt || !debt.total) {
    return `${heading}\n\n_None recorded. Every stage completed, every assigned job was accounted for, and every reported finding was independently revalidated — so a negative result on the tested surface is meaningful._\n`;
  }
  let md = `${heading}\n\n`;
  md += debt.trustworthyNegative
    ? `_${debt.total} item(s). Nothing is fully blind, so "no findings" on the tested surface is a real result — but the partial items below thin it._\n\n`
    : `> **WARNING: ${debt.blind} area(s) were never observed at all. A "no findings" conclusion does NOT cover them.**\n\n`;
  md += '| | area | what is missing | source |\n|---|---|---|---|\n';
  for (const i of debt.items) {
    md += `| ${ICON[i.severity] || i.severity} | ${i.scope} | ${String(i.detail).replace(/\|/g, '\\|')} | \`${i.source}\` |\n`;
  }
  md += `\n_${debt.blind} not tested · ${debt.partial} partial · ${debt.waived} waived._\n`;
  return md;
}

/** One-line console summary for a stage that wants to print the debt without the table. */
export const coverageDebtLine = (debt) =>
  debt.total
    ? `coverage debt: ${debt.blind} NOT-TESTED · ${debt.partial} partial · ${debt.waived} waived`
    : 'coverage debt: none';
