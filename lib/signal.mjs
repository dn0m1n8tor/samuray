#!/usr/bin/env node
/**
 * signal.mjs — inter-specialist signal bus (audit item 28). Specialists append what they OBSERVED
 * (a reflection, a SQL error, an internal host, a stored payload marker, an auth quirk…) so later
 * waves start from earlier evidence instead of the same cold briefing. run-specialists.mjs injects
 * the relevant signals into each briefing; hunt.mjs re-renders briefings between waves when new
 * signals exist.
 *
 * Append:
 *   node lib/signal.mjs out/<host> add --from hunt-xss --type reflection --method GET --path search --param q \n *        (path: leading slash optional — from Git Bash write "api/x", since MSYS rewrites "/api/x" into a Windows path; the script undoes that too)
 *        --note "value echoed inside <script> context" [--class ssti] [--to hunt-ssti,hunt-html-injection] [--marker so-ab12]
 * List:
 *   node lib/signal.mjs out/<host> list [--for hunt-ssti]
 *
 * Types (free text, these are the routed ones): reflection, sql-error, ssrf, open-redirect, idor,
 * auth-bypass, stored-marker, error-leak, jwt, race, csrf, cache, secret, internal-host,
 * mass-assignment, graphql, websocket, file-upload, xxe, second-order-hit, blocked-waf, note.
 *
 * File: out/<host>/signals.jsonl  (one JSON object per line: {ts, from, type, class, method, path, param, note, to, marker, role})
 */
import { readFileSync, appendFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

export const SIGNAL_ROUTES = {
  reflection: ['hunt-xss', 'hunt-ssti', 'hunt-html-injection', 'hunt-dom'],
  'sql-error': ['hunt-sqli', 'hunt-nosqli', 'hunt-exceptional-conditions'],
  ssrf: ['hunt-ssrf', 'hunt-cloud-misconfig', 'hunt-rce', 'hunt-k8s'],
  'open-redirect': ['hunt-oauth', 'hunt-ato', 'hunt-ssrf', 'hunt-open-redirect'],
  idor: ['hunt-access-control', 'hunt-business-logic', 'hunt-ato', 'hunt-graphql', 'hunt-idor'],
  'auth-bypass': ['hunt-ato', 'hunt-access-control', 'hunt-mfa-bypass', 'hunt-session'],
  'stored-marker': ['hunt-xss', 'hunt-html-injection', 'hunt-dom'],
  'second-order-hit': ['hunt-xss', 'hunt-html-injection', 'hunt-ssti'],
  'error-leak': ['hunt-exceptional-conditions', 'hunt-sqli', 'hunt-source-leak', 'hunt-rce'],
  jwt: ['hunt-jwt-crypto', 'hunt-ato', 'hunt-session'],
  race: ['hunt-business-logic', 'hunt-race-condition'],
  csrf: ['hunt-csrf', 'hunt-xss'],
  cache: ['hunt-cache-poison', 'hunt-host-header'],
  secret: ['hunt-source-leak', 'hunt-cloud-misconfig', 'hunt-api-misconfig'],
  'internal-host': ['hunt-ssrf', 'hunt-k8s', 'hunt-cloud-misconfig'],
  'mass-assignment': ['hunt-api-misconfig', 'hunt-access-control', 'hunt-business-logic'],
  graphql: ['hunt-graphql', 'hunt-fintech-graphql', 'hunt-idor'],
  websocket: ['hunt-websocket'],
  'file-upload': ['hunt-file-upload', 'hunt-xss', 'hunt-xxe'],
  xxe: ['hunt-xxe', 'hunt-ssrf'],
  'blocked-waf': ['*'],
  note: ['*'],
  // ── GADGET types: half-bugs that are not findings on their own ────────────────────────────
  // A specialist constantly proves something "almost" exploitable — a reflection that will not
  // execute, a filter that holds, a cookie nothing can read yet. It writes no finding, so the one
  // fact that completes another chain used to be discarded at the end of the run. These types are
  // routed like any other signal AND read by build-chains.mjs as soft chain ingredients.
  // See lib/gadgets.mjs for the chain-ingredient mapping.
  'reflects-host': ['hunt-host-header', 'hunt-cache-poison', 'hunt-forgot-password', 'hunt-ato'],
  'no-httponly': ['hunt-xss', 'hunt-session', 'hunt-dom', 'hunt-ato'],
  'parent-domain-cookie': ['hunt-session', 'hunt-subdomain', 'hunt-ato'],
  'token-in-url': ['hunt-ato', 'hunt-oauth', 'hunt-session', 'hunt-open-redirect'],
  'predictable-id': ['hunt-idor', 'hunt-access-control', 'hunt-business-logic'],
  'postmessage-origin': ['hunt-dom', 'hunt-xss', 'hunt-oauth'],
  'cache-key-unkeyed': ['hunt-cache-poison', 'hunt-host-header'],
  'takes-url-validated': ['hunt-ssrf', 'hunt-open-redirect', 'hunt-cloud-misconfig'],
  'redirect-filtered': ['hunt-open-redirect', 'hunt-oauth', 'hunt-ssrf'],
  'auth-on-url-only': ['hunt-access-control', 'hunt-idor', 'hunt-api-misconfig'],
  'step-skippable': ['hunt-business-logic', 'hunt-mfa-bypass', 'hunt-access-control'],
  'upload-accepted': ['hunt-file-upload', 'hunt-xss', 'hunt-rce'],
  'rate-limit-absent': ['hunt-brute-force', 'hunt-race-condition', 'hunt-business-logic'],
  'no-csrf-token': ['hunt-csrf', 'hunt-xss', 'hunt-business-logic'],
};

export const signalsFile = (dir) => path.join(dir, 'signals.jsonl');
export function readSignals(dir) {
  const f = signalsFile(dir); if (!existsSync(f)) return [];
  return readFileSync(f, 'utf8').split(/\r?\n/).filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}
/** Signals relevant to `specialist` (routed by type / explicit `to` / same class), excluding its own. */
export function signalsFor(dir, specialist) {
  const cls = specialist.replace(/^hunt-/, '');
  return readSignals(dir).filter(s => {
    if (!s || s.from === specialist) return false;
    if (Array.isArray(s.to) && s.to.length) return s.to.includes(specialist) || s.to.includes('*');
    const route = SIGNAL_ROUTES[s.type] || [];
    return route.includes('*') || route.includes(specialist) || (s.class && s.class === cls);
  });
}
export function appendSignal(dir, sig) {
  mkdirSync(dir, { recursive: true });
  const rec = { ts: new Date().toISOString(), ...sig };
  appendFileSync(signalsFile(dir), JSON.stringify(rec) + '\n');
  return rec;
}

// ── CLI ──
if (process.argv[1] && /signal\.mjs$/.test(process.argv[1])) {
  const [, , dirArg, cmd, ...rest] = process.argv;
  if (!dirArg || !cmd) { console.error('usage: node lib/signal.mjs <out/<host>> add --from <specialist> --type <type> [--method M --path P --param X --class C --note "..." --to a,b --marker so-xxxx --role r]\n       node lib/signal.mjs <out/<host>> list [--for <specialist>]'); process.exit(1); }
  const OUTROOT = process.env.OUTROOT || 'out';
  let DIR = path.resolve(dirArg); if (!existsSync(path.join(DIR, 'surface-map.json')) && !existsSync(path.join(DIR, 'jobs'))) DIR = path.resolve(OUTROOT, dirArg);
  const opt = (n) => { const i = rest.indexOf(n); return i >= 0 ? (rest[i + 1] ?? '') : undefined; };
  if (cmd === 'add') {
    const from = opt('--from'), type = opt('--type');
    if (!from || !type) { console.error('add needs --from <specialist> --type <type>'); process.exit(1); }
    // Git Bash (MSYS) rewrites a leading "/api/x" argument into "C:/Program Files/Git/api/x" — undo that, and
    // accept "api/x" without the slash (recommended from a bash tool).
    const fixPath = (p) => {
      if (!p) return p;
      let q = String(p).replace(/\\/g, '/');
      // EXEPATH is e.g. C:\Program Files\Git\bin — the mangled prefix is the Git root (one level up)
      const exe = (process.env.EXEPATH || '').replace(/\\/g, '/').replace(/\/bin\/?$/i, '').replace(/\/$/, '');
      if (exe && q.toLowerCase().startsWith(exe.toLowerCase() + '/')) q = q.slice(exe.length);
      else { const m = q.match(/^[A-Za-z]:\/(?:Program Files(?: \(x86\))?\/Git|Users\/[^/]+\/AppData\/Local\/Programs\/Git|Git|msys64|msys32)(\/.*)$/i); if (m) q = m[1]; }
      return q.startsWith('/') ? q : '/' + q;
    };
    const rec = appendSignal(DIR, { from, type, class: opt('--class'), method: (opt('--method') || '').toUpperCase() || undefined, path: fixPath(opt('--path')), param: opt('--param'), note: opt('--note'), marker: opt('--marker'), role: opt('--role'), to: opt('--to') ? opt('--to').split(',').map(s => s.trim()).filter(Boolean) : undefined });
    console.log(`[signal] +${rec.type} from ${rec.from}${rec.path ? ` @ ${rec.method || ''} ${rec.path}` : ''} → ${path.relative(process.cwd(), signalsFile(DIR)).replace(/\\/g, '/')}`);
  } else if (cmd === 'list') {
    const forSpec = opt('--for');
    const rows = forSpec ? signalsFor(DIR, forSpec) : readSignals(DIR);
    console.log(JSON.stringify(rows, null, 2));
    console.error(`[signal] ${rows.length} signal(s)${forSpec ? ` for ${forSpec}` : ''}`);
  } else { console.error(`unknown command ${cmd}`); process.exit(1); }
}
