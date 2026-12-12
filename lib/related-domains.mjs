// related-domains.mjs — collect every "probably theirs, but NOT authorized" domain the recon
// stages turned up, and say where each one came from.
//
// WHY THIS EXISTS
// Several stages discover domains that are strong evidence of ownership but are not in scope, and
// every one of them wrote to a file nothing ever read:
//
//   csp-related-domains.txt   a DIFFERENT apex the target's own CSP trusts  (crawl/csp-mine.mjs)
//   dns-chain-infra.txt       apexes in the target's SPF/MX/NS/CNAME chain  (recon/dns-chain.mjs)
//   acquisition-domains.txt   apexes sharing NS/MX/IP with the target       (recon/acquisitions.mjs)
//   likely-roots.txt          Phase A: ownership LIKELY, not verified       (ec2/attribution.sh)
//   unverified-apexes.txt     Phase A: ownership unverified                 (ec2/attribution.sh)
//   UNVERIFIED-apexes.txt     crt.sh org-SQL hits outside the scope suffix  (ec2/…-r2.sh)
//   NEW-internal-infra.txt    internal-looking infra found in round 2       (ec2/…-r2.sh)
//
// On a real engagement Phase A produced 219 "likely" roots next to 28 verified ones. Those 219
// are the single best answer to "what else does this target own" — the question that decides
// whether next quarter's scope is bigger — and they died in a text file on a box that gets wiped.
//
// THESE ARE NOT TARGETS. Everything here is out of scope by definition: that is why it is in this
// bucket and not in the queue. The output is a question to put to the program, and the report
// says so, because a list of plausible hostnames in a pentest report is otherwise an invitation
// to go and poke at them.
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { baseDomain } from './scopefile.mjs';

/**
 * Each source, with how strongly it implies the target actually owns the domain. The label is the
 * point: "named in the target's own CSP" is near-conclusive that the target depends on it,
 * whereas "appeared in a crt.sh organization search" is a name collision away from being noise.
 * A reader deciding whether to ask the client about a domain needs that distinction.
 */
export const RELATED_SOURCES = [
  { file: 'csp-related-domains.txt', confidence: 'strong', why: "named as a trusted source in the target's own Content-Security-Policy" },
  { file: 'dns-chain-infra.txt', confidence: 'strong', why: "appears in the target's SPF / MX / NS / CNAME chain" },
  { file: 'acquisition-domains.txt', confidence: 'medium', why: 'shares nameservers, MX or hosting IPs with the target' },
  { file: 'likely-roots.txt', confidence: 'medium', why: 'attribution Phase A rated ownership LIKELY but could not verify it' },
  { file: 'NEW-internal-infra.txt', confidence: 'medium', why: 'internal-looking infrastructure surfaced in round 2' },
  { file: 'unverified-apexes.txt', confidence: 'weak', why: 'attribution Phase A could not establish ownership' },
  // CASE COLLISION, DELIBERATELY TOLERATED HERE
  // attribution.sh writes `unverified-apexes.txt` and deep-discovery-r2.sh writes
  // `UNVERIFIED-apexes.txt`. Both can exist side by side on the Linux box, but the moment a run
  // is pulled to a case-insensitive filesystem (Windows, macOS default) one silently overwrites
  // the other and half the intel is gone with no error. Both names are listed so whichever
  // survived is still read; both are 'weak', so a collision cannot mis-rate a candidate.
  // The real fix belongs at pull time — see the note in recon/ec2-recon.mjs.
  { file: 'UNVERIFIED-apexes.txt', confidence: 'weak', why: 'matched a crt.sh organization search but sits outside the scope suffix' },
];

const CONF_RANK = { strong: 3, medium: 2, weak: 1 };

const readLines = (f) => {
  try {
    return readFileSync(f, 'utf8').split(/\r?\n/)
      .map(s => s.trim().toLowerCase())
      .filter(s => s && !s.startsWith('#'));
  } catch { return []; }
};

/** Directories worth looking in: the tree root, and anything under it, to a shallow depth. */
function candidateDirs(root, maxDepth = 4) {
  const out = [];
  const walk = (d, depth) => {
    out.push(d);
    if (depth >= maxDepth) return;
    let entries;
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      if (e.name === 'node_modules' || e.name === '.git' || e.name.startsWith('_PRIVATE')) continue;
      walk(path.join(d, e.name), depth + 1);
    }
  };
  if (root && existsSync(root)) { try { if (statSync(root).isDirectory()) walk(root, 0); } catch { } }
  return out;
}

/**
 * Collect related-domain intel from a tree.
 *
 * @param roots      one or more directories to search (engagement dir, OUTROOT, enum-results…)
 * @param opts.inScope predicate from lib/scopefile.mjs — anything already in scope is DROPPED,
 *                     because an in-scope host belongs in the queue, not in a scope question.
 * @returns {{domains:Array<{domain,confidence,why,sources:string[],files:string[]}>, byConfidence:object, filesSeen:string[]}}
 */
export function collectRelatedDomains(roots, { inScope = null } = {}) {
  const found = new Map();      // domain → record
  const filesSeen = [];
  const dirs = [...new Set((Array.isArray(roots) ? roots : [roots]).flatMap(r => candidateDirs(r)))];

  for (const dir of dirs) {
    for (const src of RELATED_SOURCES) {
      const p = path.join(dir, src.file);
      if (!existsSync(p)) continue;
      const lines = readLines(p);
      if (!lines.length) continue;
      filesSeen.push(p);
      for (const raw of lines) {
        // Normalise to a hostname: strip scheme, port, path, leading wildcard.
        const host = raw.replace(/^\*\./, '').replace(/^[a-z]+:\/\//, '').replace(/[:/].*$/, '').replace(/\.$/, '');
        if (!/^[a-z0-9][-a-z0-9.]*\.[a-z]{2,}$/.test(host)) continue;
        if (inScope && inScope(host)) continue;     // in scope → it is a target, not a question
        const prev = found.get(host);
        if (!prev) {
          found.set(host, { domain: host, apex: baseDomain(host), confidence: src.confidence, why: src.why, sources: [src.file], files: [p] });
        } else {
          if (!prev.sources.includes(src.file)) prev.sources.push(src.file);
          if (!prev.files.includes(p)) prev.files.push(p);
          // Corroboration from a second source raises confidence to the strongest one that saw it.
          if (CONF_RANK[src.confidence] > CONF_RANK[prev.confidence]) { prev.confidence = src.confidence; prev.why = src.why; }
        }
      }
    }
  }

  const domains = [...found.values()].sort((a, b) =>
    (CONF_RANK[b.confidence] - CONF_RANK[a.confidence])
    || (b.sources.length - a.sources.length)
    || a.domain.localeCompare(b.domain));

  const byConfidence = { strong: 0, medium: 0, weak: 0 };
  for (const d of domains) byConfidence[d.confidence]++;
  return { domains, byConfidence, filesSeen: [...new Set(filesSeen)] };
}

/**
 * The REPORT.md section. Returns '' when there is nothing, so a clean run gains no empty heading.
 * Groups by apex: twelve subdomains of one unknown apex is ONE scope question, not twelve.
 */
export function relatedDomainsSection(collected, { limit = 60 } = {}) {
  const { domains, byConfidence } = collected;
  if (!domains.length) return '';

  const byApex = new Map();
  for (const d of domains) {
    const k = d.apex || d.domain;
    if (!byApex.has(k)) byApex.set(k, { apex: k, hosts: [], confidence: d.confidence, why: d.why, sources: new Set() });
    const g = byApex.get(k);
    g.hosts.push(d.domain);
    d.sources.forEach(s => g.sources.add(s));
    if (CONF_RANK[d.confidence] > CONF_RANK[g.confidence]) { g.confidence = d.confidence; g.why = d.why; }
  }
  const groups = [...byApex.values()].sort((a, b) =>
    (CONF_RANK[b.confidence] - CONF_RANK[a.confidence]) || (b.hosts.length - a.hosts.length) || a.apex.localeCompare(b.apex));

  let md = `## Scope expansion candidates\n\n`;
  md += `${domains.length} domain(s) across ${groups.length} apex(es) turned up during recon that are **not in scope** `;
  md += `(${byConfidence.strong} strong · ${byConfidence.medium} medium · ${byConfidence.weak} weak evidence of ownership).\n\n`;
  md += `> **None of these were tested, and none should be.** They are out of scope, which is why\n`;
  md += `> they are in this list rather than in the results. This section exists to answer one\n`;
  md += `> question for the program owner — *"is this ours, and do you want it in scope?"* — and a\n`;
  md += `> "yes" has to come in writing before anything here is touched.\n\n`;
  md += `| apex | hosts | evidence | why it is a candidate |\n|---|---|---|---|\n`;
  for (const g of groups.slice(0, limit)) {
    const shown = g.hosts.slice(0, 4).map(h => `\`${h}\``).join(', ') + (g.hosts.length > 4 ? ` +${g.hosts.length - 4}` : '');
    md += `| \`${g.apex}\` | ${shown} | ${g.confidence} | ${g.why} |\n`;
  }
  if (groups.length > limit) md += `\n_…and ${groups.length - limit} more apex(es) — see REPORT.json._\n`;
  md += `\n`;
  return md;
}
