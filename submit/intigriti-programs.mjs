#!/usr/bin/env node
// intigriti-programs.mjs — list Intigriti programs (and optionally one program's scope) via the
// researcher API. Reads INTIGRITI_API_KEY from the environment or the framework-root creds.env.
//
//   node submit/intigriti-programs.mjs                      # all programs, one line each
//   node submit/intigriti-programs.mjs --paid               # only programs with a max bounty > 0
//   node submit/intigriti-programs.mjs --open               # only status Open
//   node submit/intigriti-programs.mjs --grep exampleco        # handle/name substring (case-insensitive)
//   node submit/intigriti-programs.mjs --json               # raw JSON records to stdout
//   node submit/intigriti-programs.mjs --detail <handle|id> # one program: description + in-scope domains
//
// Flags combine. Pagination is handled (the API caps a page at 500).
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

const KEY = process.env.INTIGRITI_API_KEY;
if (!KEY) { console.error('INTIGRITI_API_KEY not set (env or creds.env)'); process.exit(2); }

const argv = process.argv.slice(2);
const flag = (n) => argv.includes(n);
const opt = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const BASE = 'https://api.intigriti.com/external/researcher/v1';

async function api(p) {
  const r = await fetch(BASE + p, { headers: { Authorization: `Bearer ${KEY}`, Accept: 'application/json' } });
  if (!r.ok) throw new Error(`${r.status} ${r.statusText} for ${p}: ${(await r.text()).slice(0, 300)}`);
  return r.json();
}

async function allPrograms() {
  const out = []; const limit = 500;
  for (let offset = 0; ; offset += limit) {
    const page = await api(`/programs?limit=${limit}&offset=${offset}`);
    out.push(...(page.records || []));
    if (!page.records?.length || out.length >= (page.maxCount ?? 0)) break;
  }
  return out;
}

const detail = opt('--detail');
if (detail) {
  let id = detail;
  if (!/^[0-9a-f-]{36}$/i.test(detail)) {
    const hit = (await allPrograms()).find(p => p.handle?.toLowerCase() === detail.toLowerCase());
    if (!hit) { console.error(`no program with handle "${detail}"`); process.exit(1); }
    id = hit.id;
  }
  const d = await api(`/programs/${id}`);
  if (flag('--json')) { console.log(JSON.stringify(d, null, 2)); process.exit(0); }
  console.log(`${d.name}  [${d.handle}]  ${d.status?.value}  ${d.type?.value}  ${d.confidentialityLevel?.value}`);
  console.log(`bounty: ${d.minBounty?.value ?? 0}–${d.maxBounty?.value ?? 0} ${d.maxBounty?.currency ?? ''}`);
  const domains = d.domains?.content ?? d.domains ?? [];
  if (domains.length) {
    console.log('\nin scope:');
    for (const x of domains) {
      const tier = x.tier?.value ?? ''; const type = x.type?.value ?? '';
      console.log(`  ${(x.endpoint ?? x.name ?? '').padEnd(50)} ${tier.padEnd(12)} ${type}`);
    }
  }
  const oos = d.outOfScopes?.content ?? d.outOfScopes ?? [];
  if (oos.length) {
    console.log('\nout of scope:');
    for (const x of oos) console.log(`  ${x.endpoint ?? x.name ?? x.content?.description ?? JSON.stringify(x)}`);
  }
  if (d.rulesOfEngagement?.content?.description) {
    console.log('\nrules of engagement:\n' + d.rulesOfEngagement.content.description.slice(0, 2000));
  }
  process.exit(0);
}

let progs = await allPrograms();
if (flag('--paid')) progs = progs.filter(p => (p.maxBounty?.value ?? 0) > 0);
if (flag('--open')) progs = progs.filter(p => p.status?.value === 'Open');
const g = opt('--grep');
if (g) { const q = g.toLowerCase(); progs = progs.filter(p => p.handle?.toLowerCase().includes(q) || p.name?.toLowerCase().includes(q)); }
progs.sort((a, b) => (b.maxBounty?.value ?? 0) - (a.maxBounty?.value ?? 0) || a.handle.localeCompare(b.handle));

if (flag('--json')) { console.log(JSON.stringify(progs, null, 2)); process.exit(0); }
for (const p of progs) {
  const b = `${p.minBounty?.value ?? 0}–${p.maxBounty?.value ?? 0} ${p.maxBounty?.currency ?? ''}`.padEnd(18);
  console.log(`${p.handle.padEnd(32)} ${b} ${(p.status?.value ?? '').padEnd(10)} ${(p.confidentialityLevel?.value ?? '').padEnd(12)} ${p.name}`);
}
console.error(`\n${progs.length} programs`);
