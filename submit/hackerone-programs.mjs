#!/usr/bin/env node
// hackerone-programs.mjs — list the HackerOne programs visible to the researcher account, and
// optionally one program's structured scope. Reads HACKERONE_USERNAME + HACKERONE_API_TOKEN from
// the environment or the framework-root creds.env (Basic auth username:token).
//
//   node submit/hackerone-programs.mjs                     # all programs, one line each
//   node submit/hackerone-programs.mjs --paid              # only programs that pay bounties
//   node submit/hackerone-programs.mjs --grep shopify      # handle/name substring (case-insensitive)
//   node submit/hackerone-programs.mjs --json              # raw JSON records to stdout
//   node submit/hackerone-programs.mjs --detail <handle>   # structured scopes (asset, type, eligible, severity)
//
// Flags combine. Pagination follows links.next (100 per page).
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
(function loadCredsEnv() {
  for (const f of [process.env.CREDS, path.resolve('creds.env'), path.join(HERE, '..', 'creds.env')].filter(Boolean)) {
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, 'utf8').split(/\r?\n/)) {
      const t = line.trim(); if (!t || t.startsWith('#')) continue;
      const eq = t.indexOf('='); if (eq < 1) continue;
      const k = t.slice(0, eq).trim(), v = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      if (!process.env[k]) process.env[k] = v;
    }
  }
})();

const USER = process.env.HACKERONE_USERNAME, TOKEN = process.env.HACKERONE_API_TOKEN;
if (!USER || !TOKEN) { console.error('HACKERONE_USERNAME / HACKERONE_API_TOKEN not set (env or creds.env)'); process.exit(2); }

const argv = process.argv.slice(2);
const flag = (n) => argv.includes(n);
const opt = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const BASE = 'https://api.hackerone.com/v1/hackers';
const AUTH = 'Basic ' + Buffer.from(`${USER}:${TOKEN}`).toString('base64');

async function api(url) {
  const r = await fetch(url.startsWith('http') ? url : BASE + url, { headers: { Authorization: AUTH, Accept: 'application/json' } });
  if (!r.ok) throw new Error(`${r.status} ${r.statusText} for ${url}: ${(await r.text()).slice(0, 300)}`);
  return r.json();
}

async function paged(first) {
  const out = [];
  for (let url = first; url; ) {
    const page = await api(url);
    out.push(...(page.data || []));
    url = page.links?.next;
  }
  return out;
}

const detail = opt('--detail');
if (detail) {
  const p = await api(`/programs/${encodeURIComponent(detail)}`);
  const a = p.data?.attributes ?? p.attributes ?? {};
  if (flag('--json')) { console.log(JSON.stringify(p, null, 2)); process.exit(0); }
  console.log(`${a.name}  [${a.handle}]  state=${a.state}  bounties=${a.offers_bounties ? 'yes' : 'no'}  submission=${a.submission_state}`);
  const scopes = await paged(`/programs/${encodeURIComponent(detail)}/structured_scopes?page%5Bsize%5D=100`);
  const inS = scopes.filter(s => s.attributes.eligible_for_submission), outS = scopes.filter(s => !s.attributes.eligible_for_submission);
  const row = (s) => `  ${(s.attributes.asset_identifier ?? '').padEnd(50)} ${(s.attributes.asset_type ?? '').padEnd(16)} ${(s.attributes.max_severity ?? '').padEnd(9)} ${s.attributes.eligible_for_bounty ? 'bounty' : 'no-bounty'}`;
  if (inS.length) { console.log('\nin scope:'); inS.forEach(s => console.log(row(s))); }
  if (outS.length) { console.log('\nout of scope:'); outS.forEach(s => console.log(row(s))); }
  if (a.policy) console.log('\npolicy:\n' + a.policy.slice(0, 2000));
  process.exit(0);
}

let progs = await paged('/programs?page%5Bsize%5D=100');
if (flag('--paid')) progs = progs.filter(p => p.attributes.offers_bounties);
const g = opt('--grep');
if (g) { const q = g.toLowerCase(); progs = progs.filter(p => p.attributes.handle?.toLowerCase().includes(q) || p.attributes.name?.toLowerCase().includes(q)); }
progs.sort((a, b) => Number(b.attributes.offers_bounties) - Number(a.attributes.offers_bounties) || a.attributes.handle.localeCompare(b.attributes.handle));

if (flag('--json')) { console.log(JSON.stringify(progs, null, 2)); process.exit(0); }
for (const p of progs) {
  const a = p.attributes;
  console.log(`${a.handle.padEnd(36)} ${(a.offers_bounties ? 'bounty' : 'vdp').padEnd(7)} ${(a.state ?? '').padEnd(14)} ${(a.submission_state ?? '').padEnd(10)} ${a.name}`);
}
console.error(`\n${progs.length} programs`);
