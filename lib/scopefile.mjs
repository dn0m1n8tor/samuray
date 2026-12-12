// scopefile.mjs — read scope + host list from either a plain .txt (one entry per line) OR a
// single scope.md engagement file. In scope.md the machine-read parts live in fenced code blocks:
//
//   ```scope            ```hosts
//   *.target.com        https://app.target.com/
//   !out.target.com     api.target.com
//   ```                 ```
//
// Everything else in scope.md (rules of engagement, out-of-scope vulns, notes) is for humans and
// ignored here. A plain .txt file is read as before: every non-comment, non-blank line.
import { readFileSync } from 'node:fs';

const readRaw = (file) => { try { return readFileSync(file, 'utf8'); } catch { return ''; } };
const strip = (text) => text.split(/\r?\n/).map(s => s.trim()).filter(l => l && !l.startsWith('#'));
// first fenced block whose info string begins with <name> (``` or ~~~)
function fenced(text, name) {
  const re = new RegExp('(?:```|~~~)[ \\t]*' + name + '\\b[^\\n]*\\n([\\s\\S]*?)(?:```|~~~)', 'i');
  const m = text.match(re);
  return m ? m[1] : null;
}
function fromFile(file, block) {
  if (!file) return [];
  if (/\.md$/i.test(file)) { const b = fenced(readRaw(file), block); return b !== null ? strip(b) : []; }
  return strip(readRaw(file));
}
// Registrable domain (eTLD+1). The naive "last two labels" breaks on multi-level public suffixes
// (co.il, co.uk, com.au, …): it yields the whole TLD zone (e.g. co.il), so a crawler/scope default
// treats the ENTIRE zone as in-scope. This curated set covers the common multi-level suffixes; for
// anything not listed, last-two-labels is correct.
const MULTI_SUFFIX = new Set([
  'co.il', 'org.il', 'ac.il', 'gov.il', 'net.il', 'muni.il', 'k12.il',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'ltd.uk', 'plc.uk', 'me.uk', 'net.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp', 'ad.jp',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr', 're.kr',
  'co.in', 'net.in', 'org.in', 'gen.in', 'firm.in', 'gov.in', 'ac.in',
  'co.za', 'org.za', 'net.za', 'gov.za', 'ac.za',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr',
  'com.mx', 'com.ar', 'com.sg', 'com.hk', 'com.tw', 'com.my', 'com.ua', 'com.ph', 'com.co', 'com.pk', 'com.sa', 'com.eg', 'com.ng',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'com.ru', 'net.ru', 'org.ru', 'gov.ru',
]);
export function baseDomain(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return h;
  const labels = h.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  return (MULTI_SUFFIX.has(lastTwo) ? labels.slice(-3) : labels.slice(-2)).join('.');
}

export const readPatterns = (file) => fromFile(file, 'scope'); // in/out scope patterns (! = out)

/**
 * Build the in-scope predicate for a scope file. Lifted out of hunt-queue.mjs so the queue, the
 * crawler and the outbound-request guard cannot drift apart on what "in scope" means — a guard
 * that is more permissive than the queue is worse than no guard at all.
 *
 * Patterns come from the ```scope block. `*.x.com` matches x.com and any subdomain; a bare
 * `x.com` matches x.com and subdomains. A leading `!` denies, and a bare deny pattern is EXACT
 * (use `!*.x.com` to deny the whole tree). Deny always beats allow. No allow patterns means
 * allow-all, which is why the guard treats an empty scope file as "no lock", not "deny all".
 *
 * @param {string} scopeFile path to scope.md (or a plain .txt of patterns)
 * @returns {((host:string)=>boolean) & {inPats:string[], outPats:string[], empty:boolean}}
 */
export function scopeMatcher(scopeFile) {
  const scope = readPatterns(scopeFile || '');
  const inPats = scope.filter(l => !l.startsWith('!')).map(l => l.toLowerCase());
  const outPats = scope.filter(l => l.startsWith('!')).map(l => l.slice(1).toLowerCase());
  // '=host' means THAT HOST ONLY — no subdomains. A bare 'target.com' has always meant
  // "and everything under it", which is right for a bug-bounty wildcard but makes a narrow
  // client-pentest scope inexpressible: there was no way to authorize an apex without also
  // authorizing every subdomain of it. Opt-in prefix, so existing scope files are unchanged.
  const m = (host, pat) => { host = host.toLowerCase(); if (pat.startsWith('=')) return host === pat.slice(1); if (pat.startsWith('*.')) { const b = pat.slice(2); return host === b || host.endsWith('.' + b); } return host === pat || host.endsWith('.' + pat); };
  const mDeny = (host, pat) => { host = host.toLowerCase(); if (pat.startsWith('=')) return host === pat.slice(1); if (pat.startsWith('*.')) { const b = pat.slice(2); return host === b || host.endsWith('.' + b); } return host === pat; };
  const fn = (host) => { if (outPats.some(p => mDeny(host, p))) return false; if (!inPats.length) return true; return inPats.some(p => m(host, p)); };
  // Was this host EXPLICITLY denied, as opposed to merely unmatched? Callers that grant a host
  // an allowance for some other reason still have to honour an operator's '!' entry, and asking
  // fn() cannot tell the two apart — it returns false either way.
  fn.denies = (host) => outPats.some(p => mDeny(host, p));
  fn.inPats = inPats; fn.outPats = outPats; fn.empty = !inPats.length && !outPats.length;
  return fn;
}
export const readHosts = (file) => fromFile(file, 'hosts');    // fixed host list (bare host or URL)

/**
 * Hosts that may be READ but never TESTED — a ```assets (or ```read_only_assets) block.
 *
 * WHY THIS CLASS EXISTS
 * On a client engagement 168 of the storefront's script tags pointed at a CDN on a DIFFERENT
 * registrable domain, which was not on the client's asset sheet. The scope guard correctly refused
 * it and was correctly not worked around — and the consequence was that the IN-SCOPE application's
 * own client-side route table and API client went unread, which is coverage debt on the largest
 * surface of the engagement. "Fetch the in-scope app's own JavaScript" and "test the CDN vendor"
 * are different acts, and the scope file had no way to say yes to one and no to the other.
 *
 * An entry here authorizes GET-ing a static asset and NOTHING else: no probes, no parameters, no
 * mutating verbs, and a finding against the host itself still belongs to that vendor's programme.
 */
export const readAssetHosts = (file) => {
  const raw = readRaw(file);
  const b = /\.md$/i.test(file || '')
    ? (fenced(raw, 'read_only_assets') ?? fenced(raw, 'assets'))
    : null;
  return (b !== null && b !== undefined ? strip(b) : []).map(s => s.toLowerCase());
};

/** Predicate form of readAssetHosts. Same pattern syntax as the scope block ('=' / '*.' / bare). */
export function assetMatcher(scopeFile) {
  const pats = readAssetHosts(scopeFile || '');
  const fn = (host) => {
    const h = String(host || '').toLowerCase();
    return pats.some(p => (p.startsWith('=') ? h === p.slice(1)
      : p.startsWith('*.') ? (h === p.slice(2) || h.endsWith('.' + p.slice(2)))
      : (h === p || h.endsWith('.' + p))));
  };
  fn.pats = pats;
  fn.empty = !pats.length;
  return fn;
}
// vuln classes the program excludes — the pipeline skips testing + reporting these.
// From an ```exclude block in scope.md (or a plain .txt): one class/specialist per line.
export const readExcludes = (file) => fromFile(file, 'exclude').map(s => s.toLowerCase().replace(/^hunt-/, '').trim()).filter(Boolean);
