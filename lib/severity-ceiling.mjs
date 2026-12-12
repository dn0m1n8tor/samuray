/**
 * severity-ceiling.mjs — cap a finding's severity by what its CLASS can actually achieve.
 *
 * The severity on a finding is written by the model that found it, and a specialist with a fresh
 * result reliably over-rates it: a missing X-Frame-Options comes back "High", an open redirect
 * comes back "Critical". Nothing downstream disagreed, so the headline count and the submission
 * queue both inherited the inflation. Over-rating costs more than under-rating here — a Critical
 * that triages to Low burns program goodwill and our signal-to-noise ratio.
 *
 * The ceiling is a cap, never a floor: a class listed at 'medium' can still be reported low or
 * info. Classes absent from the table are uncapped (they are the ones whose impact genuinely
 * ranges to critical: rce, sqli, ssrf, idor, auth-bypass, ato...).
 *
 * THE CHAIN CARVE-OUT (this is the part that is easy to get wrong):
 *   An open redirect alone is at most Medium. An open redirect chained into OAuth code theft is
 *   genuinely Critical. A chain's own class is the literal string 'chain', so capping on that
 *   would cap nothing — and capping on its components would cap exactly the findings that have
 *   earned a high severity. So a chain is capped by the HIGHEST ceiling among its components
 *   (and is uncapped if any component class is uncapped), because combining primitives is the
 *   whole point of a chain.
 *
 * As a library:
 *   import { capSeverity, SEVERITY_CEILING } from '../lib/severity-ceiling.mjs';
 *   const { severity, capped, reason } = capSeverity(finding);
 */

export const SEV_ORDER = ['info', 'low', 'medium', 'high', 'critical'];
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/**
 * class (hunt- prefix stripped) -> the highest severity that class can justify ON ITS OWN.
 * Keep this list to classes whose stand-alone impact is genuinely bounded. Everything else is
 * deliberately absent, i.e. uncapped.
 */
export const SEVERITY_CEILING = {
  // Presentation / header hygiene — needs a demonstrated victim action to matter at all.
  clickjacking: 'low',
  'clickjacking-ui-redress': 'low',
  'security-headers': 'info',
  'missing-security-header': 'info',
  'cookie-flags': 'low',
  'tls-network': 'low',
  'tls-config': 'low',
  // Information disclosure without a demonstrated use of the information.
  'info-disclosure': 'low',
  'version-disclosure': 'info',
  'banner-disclosure': 'info',
  'stack-trace': 'low',
  'verbose-error': 'low',
  'html-comment': 'info',
  'source-map': 'low',
  'directory-listing': 'low',
  // Redirect / navigation primitives: phishing-grade alone, critical only when chained.
  'open-redirect': 'medium',
  'tabnabbing': 'low',
  // Enumeration and rate limits: real, but bounded without a password/token consequence.
  'user-enumeration': 'low',
  'email-enumeration': 'low',
  'rate-limit': 'low',
  'no-rate-limit': 'low',
  'brute-force': 'medium',
  'captcha-bypass': 'medium',
  // Client-side issues that need a further sink to become impact.
  'html-injection': 'medium',
  'content-spoofing': 'low',
  'text-injection': 'info',
  'csv-injection': 'medium',
  'post-message': 'medium',
  'dom-clobbering': 'medium',
  // Protocol / config observations.
  cors: 'medium',
  'cors-misconfig': 'medium',
  csrf: 'medium',
  'graphql-introspection': 'info',
  'graphql-field-suggestion': 'info',
  'shadow-api': 'medium',
  'api-misconfig': 'medium',
  'cache-poison': 'high',
  'host-header': 'high',
  session: 'high',
  'session-fixation': 'high',
  'mail-auth': 'medium',
  'spf-dmarc': 'medium',
  dmarc: 'medium',
  'subdomain-takeover': 'high',
  'dangling-dns': 'medium',
  'best-practice': 'info',
  misconfiguration: 'medium',
};

const normClass = (s) => String(s || '').toLowerCase().trim().replace(/^hunt-/, '');
const normSev = (s) => {
  const n = String(s || '').toLowerCase().trim();
  const ALIAS = { informational: 'info', information: 'info', none: 'info', med: 'medium', moderate: 'medium', crit: 'critical' };
  return ALIAS[n] || n;
};

/** The ceiling for a bare class name, or null when that class is uncapped. */
export const ceilingFor = (cls) => SEVERITY_CEILING[normClass(cls)] || null;

/**
 * The effective ceiling for a finding, honouring the chain carve-out.
 * @returns {{ceiling: string|null, basis: string}}
 */
export function effectiveCeiling(f) {
  const cls = normClass(f && (f.class || f.specialist));
  const comps = Array.isArray(f && f.components) ? f.components : [];

  // A chain earns the best ceiling of its parts — that is what chaining buys.
  if (cls === 'chain' || comps.length) {
    if (!comps.length) return { ceiling: null, basis: 'chain with no declared components — uncapped' };
    let best = null; let bestFrom = '';
    for (const c of comps) {
      const cc = ceilingFor(c);
      if (cc === null) return { ceiling: null, basis: `chain component "${c}" is an uncapped class` };
      if (best === null || RANK[cc] > RANK[best]) { best = cc; bestFrom = String(c); }
    }
    return { ceiling: best, basis: `highest ceiling among chain components (from "${bestFrom}")` };
  }

  const c = ceilingFor(cls);
  return c === null
    ? { ceiling: null, basis: `class "${cls}" is uncapped` }
    : { ceiling: c, basis: `class "${cls}" caps at ${c} on its own` };
}

/**
 * Apply the ceiling. Pure — returns a new severity rather than mutating.
 * @param {object} f a finding (uses .class, .specialist, .severity, .components)
 * @returns {{severity: string, capped: boolean, from: string, ceiling: string|null, reason: string}}
 */
export function capSeverity(f) {
  const claimed = normSev(f && f.severity) || 'info';
  const { ceiling, basis } = effectiveCeiling(f);
  if (ceiling === null || !(claimed in RANK) || RANK[claimed] <= RANK[ceiling]) {
    return { severity: claimed, capped: false, from: claimed, ceiling, reason: '' };
  }
  return {
    severity: ceiling,
    capped: true,
    from: claimed,
    ceiling,
    reason: `severity lowered ${claimed} -> ${ceiling}: ${basis}. Raise it only with a demonstrated chain to higher impact.`,
  };
}

/**
 * Cap a list in place-ish: returns {findings, cappedCount, notes[]}.
 * Stamps `severityClaimed` + `severityCapReason` onto any finding that moved, so the report can
 * show its own work instead of silently disagreeing with the specialist.
 */
export function capAll(findings) {
  const notes = [];
  const out = (findings || []).map((f) => {
    const r = capSeverity(f);
    if (!r.capped) return f;
    notes.push({ title: f.title || f.class, from: r.from, to: r.severity, reason: r.reason });
    return { ...f, severity: r.severity, severityClaimed: r.from, severityCapReason: r.reason };
  });
  return { findings: out, cappedCount: notes.length, notes };
}
