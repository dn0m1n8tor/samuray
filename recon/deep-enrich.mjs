#!/usr/bin/env node
/**
 * deep-enrich.mjs — orchestrate all deep discovery enrichment scripts against a target.
 * Runs after EC2 recon pull, before hunt-queue build — adds attack surface the shell recon misses.
 *
 * Scripts run in order (each feeds the next):
 *
 *   --- Subdomain enumeration (run first to expand target list) ---
 *   1.  passive-dns      — aggregate 10+ passive DNS sources (Chaos, SecurityTrails, VT, OTX…)
 *   2.  dns-chain        — chase SPF/DMARC/MX/NS records for related domains
 *   3.  dns-brute        — smart DNS brute with pattern-learned wordlists
 *   4.  asn-enum         — ASN IP range → reverse DNS + TLS SAN harvesting
 *   5.  dnssec-walk      — NSEC zone walking (if DNSSEC enabled)
 *   6.  search-dork      — Google/Bing/DDG/crt.sh/RapidDNS subdomain dorking
 *   7.  csp-mine         — extract subdomains from CSP headers
 *   8.  favicon-hunt     — favicon hash → Shodan/FOFA for related hosts
 *   9.  cloud-range      — scan cloud IP ranges for target TLS certs
 *   10. acquisitions     — discover subsidiaries via cert cross-refs + shared infra
 *
 *   --- Attack surface enrichment (run after subdomain expansion) ---
 *   11. wayback-mine     — archived URLs, params, subdomains
 *   12. github-dork      — leaked secrets, internal URLs (needs GITHUB_TOKEN)
 *   13. js-diff          — JS file changes → new endpoints
 *   14. api-discover     — API docs, debug endpoints, actuators
 *   15. cloud-enum       — S3/Azure/GCP bucket enumeration
 *   16. param-discover   — hidden GET parameter fuzzing
 *   17. port-scan        — non-standard port web services
 *   18. vhost-discover   — virtual host + reverse IP discovery
 *
 * Usage:  node recon/deep-enrich.mjs --from <deep-final> --target domain.com [--org "Org"] [--skip step,…]
 *
 * Reads:  deep-final/live-verified.txt, subdomains.txt
 * Writes: all outputs go into deep-final/ so probe-live → hunt-queue picks them up.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, appendFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const ORG = opt('--org', '');
const SKIP = (opt('--skip', '') || '').split(',').map(s => s.trim()).filter(Boolean);
if (!FROM) { console.error('usage: node recon/deep-enrich.mjs --from <deep-final> --target domain.com [--org "Org"] [--skip step,…]'); process.exit(1); }

const DIR = path.resolve(FROM);
const HERE = path.dirname(fileURLToPath(import.meta.url));

// ── auto-load API keys from creds.env ──
function loadCredsEnv() {
  const candidates = [
    process.env.CREDS,
    path.resolve('creds.env'),
    path.join(HERE, 'creds.env'),
  ].filter(Boolean);
  for (const f of candidates) {
    if (!existsSync(f)) continue;
    const lines = readFileSync(f, 'utf8').split(/\r?\n/);
    let loaded = 0;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq < 1) continue;
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      if (!process.env[key]) { process.env[key] = val; loaded++; }
    }
    if (loaded) console.log(`[enrich] loaded ${loaded} env var(s) from ${f}`);
    return;
  }
}
loadCredsEnv();

const STEPS = [
  // --- Phase 1: Subdomain enumeration (expand target list before enrichment) ---
  {
    name: 'passive-dns',
    script: 'passive-dns.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'dns-chain',
    script: 'dns-chain.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'dns-brute',
    script: 'dns-brute.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'asn-enum',
    script: 'asn-enum.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'dnssec-walk',
    script: 'dnssec-walk.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'search-dork',
    script: 'search-dork.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'csp-mine',
    script: 'csp-mine.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET && existsSync(path.join(DIR, 'live-verified.txt')),
  },
  {
    name: 'favicon-hunt',
    script: 'favicon-hunt.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'cloud-range',
    script: 'cloud-range.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'acquisitions',
    script: 'acquisitions.mjs',
    args: () => {
      const a = ['--from', DIR, '--target', TARGET];
      if (ORG) a.push('--org', ORG);
      return a;
    },
    needs: () => !!TARGET,
  },
  // --- Phase 2: Attack surface enrichment (after subdomain expansion) ---
  {
    name: 'wayback-mine',
    script: 'wayback-mine.mjs',
    args: () => ['--from', DIR, '--target', TARGET],
    needs: () => !!TARGET,
  },
  {
    name: 'github-dork',
    script: 'github-dork.mjs',
    args: () => {
      const a = ['--from', DIR, '--target', TARGET];
      if (ORG) a.push('--org', ORG);
      return a;
    },
    needs: () => !!TARGET && !!process.env.GITHUB_TOKEN,
  },
  {
    name: 'js-diff',
    script: 'js-diff.mjs',
    args: () => ['--from', DIR],
    needs: () => existsSync(path.join(DIR, 'live-verified.txt')),
  },
  {
    name: 'api-discover',
    script: 'api-discover.mjs',
    args: () => ['--from', DIR],
    needs: () => existsSync(path.join(DIR, 'live-verified.txt')),
  },
  {
    name: 'cloud-enum',
    script: 'cloud-enum.mjs',
    args: () => {
      const a = ['--from', DIR, '--target', TARGET];
      if (ORG) a.push('--org', ORG);
      return a;
    },
    needs: () => !!TARGET,
  },
  {
    name: 'param-discover',
    script: 'param-discover.mjs',
    args: () => ['--from', DIR],
    needs: () => existsSync(path.join(DIR, 'live-verified.txt')),
  },
  {
    name: 'port-scan',
    script: 'port-scan.mjs',
    args: () => ['--from', DIR],
    needs: () => existsSync(path.join(DIR, 'live-verified.txt')) || existsSync(path.join(DIR, 'subdomains.txt')),
  },
  {
    name: 'vhost-discover',
    script: 'vhost-discover.mjs',
    args: () => ['--from', DIR],
    needs: () => existsSync(path.join(DIR, 'live-verified.txt')),
  },
];

function mergeNewHosts() {
  const lv = path.join(DIR, 'live-verified.txt');
  const existing = new Set();
  if (existsSync(lv)) readFileSync(lv, 'utf8').split(/\r?\n/).forEach(l => { if (l.trim()) existing.add(l.trim()); });

  const sources = [
    // subdomain enumeration outputs
    { file: 'passive-subs.txt', prefix: true },
    { file: 'dns-chain-subs.txt', prefix: true },
    { file: 'brute-subs.txt', prefix: true },
    { file: 'asn-subs.txt', prefix: true },
    { file: 'dnssec-subs.txt', prefix: true },
    { file: 'dork-subs.txt', prefix: true },
    { file: 'csp-subs.txt', prefix: true },
    { file: 'favicon-hosts.txt', prefix: true },
    { file: 'cloud-range-subs.txt', prefix: true },
    { file: 'acquisition-subs.txt', prefix: true },
    // attack surface enrichment outputs
    { file: 'wayback-subs.txt', prefix: true },
    { file: 'github-urls.txt', prefix: false },
    { file: 'vhost-hosts.txt', prefix: true },
    { file: 'extra-ports.txt', prefix: false },
    { file: 'api-hosts.txt', prefix: false },
  ];

  const newHosts = [];
  for (const src of sources) {
    const f = path.join(DIR, src.file);
    if (!existsSync(f)) continue;
    const lines = readFileSync(f, 'utf8').split(/\r?\n/).filter(l => l.trim());
    for (let line of lines) {
      line = line.trim();
      if (src.prefix && !line.startsWith('http')) line = `https://${line}`;
      if (!existing.has(line)) { newHosts.push(line); existing.add(line); }
    }
  }

  if (newHosts.length) {
    appendFileSync(path.join(DIR, 'enrichment-hosts.txt'), newHosts.join('\n') + '\n');
    console.log(`[enrich] ${newHosts.length} new host(s) queued for liveness probe`);
  }
  return newHosts.length;
}

async function main() {
  console.log(`\n${'═'.repeat(60)}`);
  console.log(`  DEEP ENRICHMENT — ${TARGET || 'auto'}`);
  console.log(`  from: ${DIR}`);
  console.log(`${'═'.repeat(60)}\n`);

  const results = [];
  for (const step of STEPS) {
    if (SKIP.includes(step.name)) { console.log(`[enrich] ⏭ ${step.name} (skipped)`); results.push({ step: step.name, status: 'skipped' }); continue; }
    if (!step.needs()) { console.log(`[enrich] ⏭ ${step.name} (prereqs not met)`); results.push({ step: step.name, status: 'prereqs-missing' }); continue; }

    const script = path.join(HERE, step.script);
    if (!existsSync(script)) { console.log(`[enrich] ⏭ ${step.name} (script not found: ${step.script})`); results.push({ step: step.name, status: 'not-found' }); continue; }

    console.log(`\n[enrich] ▶ ${step.name}…`);
    const t0 = Date.now();
    try {
      execFileSync(process.execPath, [script, ...step.args()], { stdio: 'inherit', timeout: 10 * 60 * 1000 });
      const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
      console.log(`[enrich] ✓ ${step.name} (${elapsed}s)`);
      results.push({ step: step.name, status: 'ok', elapsed });
    } catch (e) {
      const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
      console.error(`[enrich] ✗ ${step.name} failed (${elapsed}s): ${e.message?.slice(0, 120)}`);
      results.push({ step: step.name, status: 'error', elapsed, error: e.message?.slice(0, 120) });
    }
  }

  const newHosts = mergeNewHosts();

  console.log(`\n${'═'.repeat(60)}`);
  console.log('  ENRICHMENT SUMMARY');
  console.log(`${'═'.repeat(60)}`);
  for (const r of results) {
    const icon = r.status === 'ok' ? '✓' : r.status === 'skipped' ? '⏭' : r.status === 'prereqs-missing' ? '—' : '✗';
    console.log(`  ${icon}  ${r.step.padEnd(18)} ${r.status}${r.elapsed ? ` (${r.elapsed}s)` : ''}`);
  }
  console.log(`  ${newHosts} new host(s) merged for probe`);
  console.log(`${'═'.repeat(60)}\n`);
}
main().catch(e => { console.error(`[deep-enrich] fatal: ${e.message}`); process.exit(1); });
