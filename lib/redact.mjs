// redact.mjs — mask live credentials and operator PII at WRITE time.
//
// WHY THIS EXISTS
// hunt/merge-findings.mjs told the operator that the evidence tree "can contain unredacted
// third-party PII and live credentials" and to "redact at submission time" — and the framework
// shipped nothing that could do it. `grep -rn 'redact|scrub|sanitiz' --include=*.mjs` returned
// only prose. On one client engagement that left 12 session JWTs, 9 opaque tokens, 6 long-lived
// bearer credentials, the operator's IP, a real phone number and 8 real order IDs on disk inside
// the directory the report cites.
//
// WRITE TIME, NOT SWEEP TIME
// A post-hoc sweeper has to be remembered, and the gap between writing and sweeping is exactly
// when a tree gets zipped, copied or attached. Masking happens in the writer.
//
// MASKING KEEPS A FINGERPRINT, SO EVIDENCE SURVIVES
// A credential is replaced by `[REDACTED:<kind>:<8 hex>]`, where the hex is a SHA-256 prefix of
// the value. That is deliberate: a report often has to prove "the token in response A is the SAME
// token as in response B" (session reuse, token-not-rotated, cross-account leakage), and a blanket
// `[masked]` destroys exactly that. The fingerprint preserves identity and linkage and discards
// usability.
//
// WHAT THIS DOES *NOT* TOUCH
// Secrets that are THE FINDING — an API key hardcoded in a JS bundle, a token leaked to a third
// party — are the evidence. This masks credentials belonging to OUR session and PII belonging to
// the operator or to real third parties. Redacting a finding's own payload would be a false clean.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const fp = (v) => createHash('sha256').update(String(v)).digest('hex').slice(0, 8);
const tag = (kind, v) => `[REDACTED:${kind}:${fp(v)}]`;

// ── phone numbers ───────────────────────────────────────────────────────────────────────────
// A naive `(?:\+|%2[Bb])?91?9876543210` reads as "a 9 followed by an OPTIONAL 1", so it matches
// +919876543210 / %2B919876543210 / 919876543210 and NEVER matches the bare 9876543210. Three of
// four forms hitting is why that bug looks correct in testing. The country/trunk prefix has to be
// optional AS A WHOLE GROUP, and the digits need to tolerate the separators a real page uses.
const SEP = '[\\s.\\-()\\u2013\\u2014]*';
export function phoneRegex(digits) {
  const d = String(digits || '').replace(/\D/g, '');
  if (d.length < 7) return null;                       // too short to be unambiguous
  const core = d.split('').join(SEP);
  const prefix = `(?:(?:\\+|%2[Bb]|00)${SEP}(?:91)?${SEP}|\\b0)?`;
  return new RegExp(prefix + core, 'g');
}

// ── built-in credential shapes ──────────────────────────────────────────────────────────────
const BUILTINS = [
  // JWT: three dot-separated b64url segments starting with the `{"` header. Signature may be empty
  // (alg:none), which is itself a finding shape, so allow a zero-length third segment.
  { kind: 'jwt', re: /eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g },
  // Authorization / Proxy-Authorization header values, any scheme.
  { kind: 'authz', re: /((?:proxy-)?authorization:\s*)([^\r\n]+)/gi, group: 2 },
  // Bare Bearer/Token in a body or a JSON field.
  { kind: 'bearer', re: /\b(bearer|token)\s+([A-Za-z0-9._~+/=-]{16,})/gi, group: 2 },
  // AWS access key ids and secrets are unmistakable and always live.
  { kind: 'aws-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
];

// set-cookie / cookie need the NAME kept and the VALUE masked: "which cookie" is evidence,
// "what it equals" is a live credential. Handled separately because it is per-pair, not per-line.
const COOKIE_HEADER = /^((?:set-)?cookie):[ \t]*([^\r\n]*)$/gim;
const maskCookiePairs = (value, forRequest) => value
  .split(forRequest ? /;\s*/ : /;/)
  .map((part, i) => {
    // On set-cookie only the FIRST pair is the credential; Path/Domain/Expires/HttpOnly/SameSite
    // are attributes and are worth keeping — they are often the finding (missing Secure/HttpOnly,
    // SameSite=None, a 180-day Max-Age).
    if (!forRequest && i > 0) return part;
    const eq = part.indexOf('=');
    if (eq < 0) return part;
    const name = part.slice(0, eq);
    const val = part.slice(eq + 1);
    if (!val.trim()) return part;
    return `${name}=${tag('cookie', val.trim())}`;
  })
  .join(forRequest ? '; ' : ';');

/**
 * Build the engagement's pattern list. Reads creds.env so the things that must never ship are
 * named in exactly one place — the same file that already holds them.
 *
 * Honoured keys:
 *   REDACT=a,b,c         explicit literal strings or /regex/ to mask
 *   ROLE_<name>=id:pass  the identifier AND the password are both masked
 * Plus every e-mail address and phone-shaped identifier found among those values.
 */
export function redactionPatterns({ credsFile, extra = [] } = {}) {
  const pats = [];
  const add = (kind, re) => { if (re) pats.push({ kind, re }); };
  const lit = (kind, s) => {
    const v = String(s || '').trim();
    if (v.length < 4) return;                          // too short to mask without eating prose
    add(kind, new RegExp(v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g'));
  };

  let raw = '';
  if (credsFile) { try { raw = readFileSync(credsFile, 'utf8'); } catch {} }
  for (const line of raw.split(/\r?\n/)) {
    const l = line.trim();
    if (!l || l.startsWith('#')) continue;
    const m = l.match(/^([A-Za-z0-9_]+)\s*=\s*(.*)$/);
    if (!m) continue;
    const k = m[1], v = m[2].replace(/^["']|["']$/g, '');
    if (/^REDACT$/i.test(k)) {
      for (const item of v.split(',').map(s => s.trim()).filter(Boolean)) {
        const rx = item.match(/^\/(.*)\/([gimsu]*)$/);
        if (rx) { try { add('engagement', new RegExp(rx[1], rx[2].includes('g') ? rx[2] : rx[2] + 'g')); } catch {} }
        else lit('engagement', item);
      }
      continue;
    }
    if (/^ROLE_ORDER$/i.test(k)) continue;
    if (/^ROLE_/i.test(k)) {
      const i = v.indexOf(':');
      const id = i >= 0 ? v.slice(0, i) : v;
      const pass = i >= 0 ? v.slice(i + 1) : '';
      // A placeholder is not a credential; masking it only makes evidence harder to read.
      if (pass && !/^(SMS-OTP-NO-PASSWORD|none|n\/a|-|placeholder)$/i.test(pass)) lit('password', pass);
      if (/^\+?[\d\s.\-()]{7,}$/.test(id)) add('phone', phoneRegex(id));
      else lit('account', id);
    }
    if (/^(LOGIN_EMAIL|EMAIL|USERNAME|API_KEY|TOKEN|SESSION|COOKIE)$/i.test(k)) lit('secret', v);
  }
  for (const e of extra) {
    if (e instanceof RegExp) add('extra', e);
    else lit('extra', e);
  }
  return pats;
}

/**
 * Mask credentials and PII in a blob of text (a raw HTTP exchange, a log line, a report body).
 * @param {string} text
 * @param {Array<{kind:string,re:RegExp,group?:number}>} patterns from redactionPatterns()
 * @returns {{text:string, hits:Record<string,number>}}
 */
export function redact(text, patterns = []) {
  let s = String(text ?? '');
  const hits = {};
  const bump = (k, n = 1) => { hits[k] = (hits[k] || 0) + n; };

  s = s.replace(COOKIE_HEADER, (_m, name, value) => {
    bump('cookie');
    return `${name}: ${maskCookiePairs(value, /^cookie$/i.test(name))}`;
  });

  for (const p of [...BUILTINS, ...patterns]) {
    if (!p.re) continue;
    const re = new RegExp(p.re.source, p.re.flags.includes('g') ? p.re.flags : p.re.flags + 'g');
    s = s.replace(re, (...args) => {
      const m = args[0];
      if (p.group) {
        const captured = args[p.group];
        if (!captured) return m;
        bump(p.kind);
        return m.replace(captured, tag(p.kind, captured));
      }
      bump(p.kind);
      return tag(p.kind, m);
    });
  }
  return { text: s, hits };
}

/** Convenience: redact an object's string leaves in place (shallow-deep, no cycles expected). */
export function redactDeep(obj, patterns = []) {
  const hits = {};
  const merge = (h) => { for (const k in h) hits[k] = (hits[k] || 0) + h[k]; };
  const walk = (v) => {
    if (typeof v === 'string') { const r = redact(v, patterns); merge(r.hits); return r.text; }
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') { const o = {}; for (const k in v) o[k] = walk(v[k]); return o; }
    return v;
  };
  return { value: walk(obj), hits };
}

export const redactionSummary = (hits) => Object.entries(hits).map(([k, n]) => `${k}=${n}`).join(' ') || 'none';
