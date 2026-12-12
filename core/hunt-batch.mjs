#!/usr/bin/env node
/**
 * hunt-batch.mjs — turn a big subdomain set (from the kit's deep-discovery powerhouse) into a
 * ranked, budget-aware hunt. Enumeration is deep-discovery's job (EC2: BBOT/subfinder/crt.sh/httpx…
 * → live-real/api-hosts/admin-hosts/dev-hosts/subdomains). This is the CONSUMER: it ingests those
 * buckets, prioritises, CHEAPLY triages each host (http-crawl → analyze → dispatch, all scripts, ~0
 * tokens), ranks them by "juice", and leaves the top ones at boundary-1 ready for hunt.mjs.
 *
 * You then spend agent tokens only on the top hosts:  node core/hunt.mjs "https://<host>/"
 *
 * Input (one of):
 *   --from <dir>     deep-discovery deep-final dir (reads admin-hosts.txt, api-hosts.txt,
 *                    dev-hosts.txt, live-real.txt, subdomains.txt)
 *   --hosts <file>   a plain hosts/URLs file (one per line)
 * Options:
 *   --scope <file>   in-scope patterns (one per line; "!pattern" = out-of-scope). Honoured strictly.
 *   --max-hosts <n>  how many hosts to triage (default 20)
 *   --all            include the full subdomains bucket (not just admin/api/dev/live)
 *   --pages <n>      http-crawl pages per host during triage (default 8)
 * Usage:  node core/hunt-batch.mjs --from recon/enum-results/<run>/deep-final --scope scope.txt --max-hosts 20
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync, cpSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readHosts, scopeMatcher } from '../lib/scopefile.mjs';

const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 ? (argv[i + 1] ?? true) : def; };
const flag = (name) => argv.includes(name);
const FROM = opt('--from'); const HOSTSF = opt('--hosts'); const SCOPEF = opt('--scope');
const MAX = Number(opt('--max-hosts', 20)); const PAGES = Number(opt('--pages', 8)); const ALL = flag('--all');
if (!FROM && !HOSTSF) { console.error('usage: node core/hunt-batch.mjs --from <deep-final dir> | --hosts <file> [--scope f] [--max-hosts 20] [--all]'); process.exit(1); }
const HERE = path.dirname(fileURLToPath(import.meta.url));
const FW_DIRS = ['', 'core', 'lib', 'auth', 'recon', 'crawl', 'analyze', 'hunt', 'report', 'submit', 'monitor', 'net', 'mobile'];
const S = (n) => {
  const direct = path.join(HERE, n);
  if (existsSync(direct)) return direct;
  for (const d of FW_DIRS) {
    const c = path.join(HERE, '..', d, n);
    if (existsSync(c)) return c;
  }
  return direct;
};
const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };
const hostOf = (s) => { try { return new URL(s.includes('://') ? s : 'https://' + s).hostname; } catch { return s.replace(/^https?:\/\//, '').split('/')[0].split(':')[0]; } };
const portOf = (s) => { try { const u = new URL(s.includes('://') ? s : 'https://' + s); return u.port || null; } catch { const m = String(s).replace(/^https?:\/\//, '').split('/')[0].match(/:(\d+)$/); return m ? m[1] : null; } };
const schemeOf = (s) => { try { return new URL(s.includes('://') ? s : 'https://' + s).protocol.replace(':', ''); } catch { return null; } };
const siteKeyOf = (host, port) => { if (!port || port === '443' || port === '80') return host; return `${host}_${port}`; };

// ── gather candidate hosts with priority + tags ──
const cand = new Map(); // host:port → {host, port, prio, tags:Set, scheme}
const add = (h, prio, tag) => { const host = hostOf(h); if (!host) return; const port = portOf(h); const key = port ? `${host}:${port}` : host; const c = cand.get(key) || { host, port, prio: 0, tags: new Set(), scheme: null }; c.prio = Math.max(c.prio, prio); if (tag) c.tags.add(tag); if (!c.scheme && schemeOf(h)) c.scheme = schemeOf(h); cand.set(key, c); };
if (FROM) {
  const b = (f) => path.join(FROM, f);
  readLines(b('admin-hosts.txt')).forEach(h => add(h, 3, 'admin'));
  readLines(b('api-hosts.txt')).forEach(h => add(h, 2, 'api'));
  readLines(b('dev-hosts.txt')).forEach(h => add(h, 2, 'dev'));
  readLines(b('live-real.txt')).forEach(h => add(h, 1, 'live'));
  if (ALL) readLines(b('subdomains.txt')).forEach(h => add(h, 0, 'sub'));
}
if (HOSTSF) readHosts(HOSTSF).forEach(h => add(h, 1, 'listed'));

// ── scope filter (strict) ──
// One definition of in-scope, shared with hunt-queue and the outbound-request guard. A local
// copy here drifted from it before (and silently disagreed about '=exact' patterns).
const inScope = scopeMatcher(SCOPEF || '');

let hosts = [...cand.values()].filter(c => inScope(c.host)).sort((a, b) => b.prio - a.prio || a.host.localeCompare(b.host));
const dropped = [...cand.values()].length - hosts.length;
hosts = hosts.slice(0, MAX);

console.log(`[hunt-batch] candidates: ${cand.size}${SCOPEF ? ` · in-scope: ${cand.size - dropped} (dropped ${dropped})` : ''} · triaging top ${hosts.length}`);
if (!hosts.length) { console.error('no in-scope hosts to triage.'); process.exit(1); }

// ── cheap triage per host (scripts only): http-crawl → analyze → dispatch, then score "juice" ──
const run = (script, args, env = {}) => { try { execFileSync(process.execPath, [script, ...args], { stdio: ['ignore', 'ignore', 'ignore'], env: { ...process.env, ...env, INSECURE_TLS: process.env.INSECURE_TLS || '1' }, timeout: 6 * 60 * 1000 }); return true; } catch { return false; } };
const CLASS_W = { rce: 3, sqli: 3, ssrf: 3, idor: 3, 'access-control': 3, ssti: 3, 'auth-bypass': 3, lfi: 2, xss: 2, xxe: 2, 'open-redirect': 2, csrf: 2, 'business-logic': 2, 'shadow-api': 2, 'source-leak': 2 };
const OUTROOT = process.env.OUTROOT || 'out';
const results = [];
let n = 0;
for (const c of hosts) {
  n++; process.stdout.write(`\r  triaging ${n}/${hosts.length}: ${c.host}                    `);
  const liveFile = FROM ? path.join(FROM, 'live-verified.json') : null;
  let liveScheme = null;
  if (liveFile) { try { const lv = JSON.parse(readFileSync(liveFile, 'utf8')); const lr = lv.find(r => r.host === c.host && (!c.port || r.port === c.port)); if (lr) liveScheme = lr.scheme; } catch {} }
  const hostPort = c.port && c.port !== '443' && c.port !== '80' ? `${c.host}:${c.port}` : c.host;
  const seed = `${liveScheme || c.scheme || 'https'}://${hostPort}/`;
  run(S('http-crawl.mjs'), [seed], { ROLE: 'anon', MAX_PAGES: String(PAGES), MAX_DEPTH: '2' });
  const sk = siteKeyOf(c.host, c.port);
  const D = path.join(OUTROOT, sk);
  // promote anon surface to host level for analyze/dispatch
  try { for (const f of ['surface-map.json', 'traffic.json', 'storage.json']) { const src = path.join(D, 'roles', 'anon', f); if (existsSync(src)) writeFileSync(path.join(D, f), readFileSync(src)); } for (const d of ['js', 'maps', 'pages', 'specs']) { const src = path.join(D, 'roles', 'anon', d); if (existsSync(src)) cpSync(src, path.join(D, d), { recursive: true, force: true }); } } catch {}
  run(S('analyze.mjs'), [path.relative(process.cwd(), D).replace(/\\/g, '/')]);
  run(S('dispatch.mjs'), [path.relative(process.cwd(), D).replace(/\\/g, '/')]);
  // score
  let jobs = 0, juice = 0; const byClass = {};
  for (const jf of (existsSync(path.join(D, 'jobs')) ? readdirSync(path.join(D, 'jobs')) : [])) { if (!jf.endsWith('.json')) continue; try { const d = JSON.parse(readFileSync(path.join(D, 'jobs', jf), 'utf8')); const spec = (d.specialist || jf.replace(/\.json$/, '')).replace(/^hunt-/, ''); const cnt = (d.jobs || []).length; jobs += cnt; byClass[spec] = cnt; juice += cnt * (CLASS_W[spec] || 1); } catch {} }
  let surfaces = 0, auth = false, live = false; try { const sm = JSON.parse(readFileSync(path.join(D, 'surface-map.json'), 'utf8')); surfaces = (sm.surfaces || []).length; const notes = JSON.stringify(sm.notes || sm.surfaces || []); auth = /login|signin|auth/i.test(notes); } catch {}
  try { const tr = JSON.parse(readFileSync(path.join(D, 'roles', 'anon', 'traffic.json'), 'utf8')); live = tr.some(t => t.status >= 200 && t.status < 400); } catch {}
  if (c.tags.has('admin')) juice += 15; if (c.tags.has('api')) juice += 8; if (c.tags.has('dev')) juice += 6; if (auth) juice += 5;
  results.push({ host: sk, scheme: liveScheme || c.scheme || 'https', tags: [...c.tags], live, surfaces, jobs, juice, top: Object.entries(byClass).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${k}:${v}`) });
}
process.stdout.write('\r' + ' '.repeat(70) + '\r');

results.sort((a, b) => b.juice - a.juice);
mkdirSync(OUTROOT, { recursive: true });
writeFileSync(path.join(OUTROOT, 'batch.json'), JSON.stringify({ generatedAt: new Date().toISOString(), from: FROM || HOSTSF, scope: SCOPEF || null, triaged: results.length, hosts: results }, null, 2));
let md = `# Batch triage — ${results.length} hosts ranked by juice\n\n_Enumeration: deep-discovery · triage: http-crawl+dispatch (scripts) · ${new Date().toISOString()}_\n\n`;
md += `| # | host | tags | live | surfaces | jobs | juice | top classes |\n|---|---|---|---|---|---|---|---|\n`;
results.forEach((r, i) => { md += `| ${i + 1} | ${r.host} | ${r.tags.join(',')} | ${r.live ? '✓' : '○'} | ${r.surfaces} | ${r.jobs} | **${r.juice}** | ${r.top.join(' ')} |\n`; });
md += `\n**Hunt the top hosts** (spend agent tokens where it pays):\n\`\`\`\n${results.slice(0, 5).map(r => `node core/hunt.mjs "${r.scheme || 'https'}://${r.host}/"`).join('\n')}\n\`\`\`\n`;
writeFileSync(path.join(OUTROOT, 'batch-report.md'), md);

console.log(`[hunt-batch] triaged ${results.length} hosts → ${path.join(OUTROOT, 'batch-report.md')}`);
console.log(`  top by juice:`);
results.slice(0, Math.min(8, results.length)).forEach((r, i) => console.log(`   ${String(i + 1).padStart(2)}. ${r.host.padEnd(34)} juice ${String(r.juice).padStart(4)}  [${r.tags.join(',')}]  jobs ${r.jobs}  ${r.top.join(' ')}`));
console.log(`\n  next: node core/hunt.mjs "${results[0] ? (results[0].scheme || 'https') : 'https'}://${results[0] ? results[0].host : '<host>'}/"   (runs the full agent pipeline on a top host)`);
