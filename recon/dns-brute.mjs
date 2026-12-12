#!/usr/bin/env node
/**
 * dns-brute.mjs — Smart DNS bruteforce with target-specific wordlist generation.
 * Combines technique #5 (DNS brute with smart wordlists) and #10 (regex permutation).
 *
 * Flow:
 *   1. Analyze known subdomains to learn naming patterns
 *   2. Generate permutations from those patterns (service-version-env combos)
 *   3. Add common prefixes from built-in + optional wordlist
 *   4. DNS resolve all candidates
 *
 * Reads:  deep-final/subdomains.txt (existing known subs for pattern learning)
 * Writes: deep-final/brute-subs.txt     (newly discovered subdomains)
 *         deep-final/dns-brute.json      (structured results)
 *
 * Usage:  node recon/dns-brute.mjs --from <deep-final> --target domain.com [--wordlist file] [--concurrency 20]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { resolve4, resolveCname } from 'node:dns/promises';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const WL = opt('--wordlist', '');
const CONC = Number(opt('--concurrency', 20));
if (!TARGET) { console.error('usage: node recon/dns-brute.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

const COMMON_PREFIXES = [
  'www', 'mail', 'remote', 'blog', 'webmail', 'server', 'ns1', 'ns2',
  'smtp', 'secure', 'vpn', 'mx', 'cloud', 'git', 'admin', 'api',
  'dev', 'staging', 'stage', 'test', 'beta', 'internal', 'prod',
  'app', 'portal', 'dashboard', 'panel', 'manage', 'cms', 'auth', 'sso',
  'cdn', 'static', 'assets', 'media', 'docs', 'wiki', 'jira', 'confluence',
  'jenkins', 'ci', 'cd', 'grafana', 'kibana', 'elastic', 'prometheus',
  'monitor', 'status', 'health', 'metrics', 'logs', 'backup',
  'db', 'database', 'redis', 'mongo', 'mysql', 'postgres', 'kafka',
  'queue', 'rabbit', 'worker', 'cron', 'scheduler', 'job',
  'gateway', 'proxy', 'lb', 'edge', 'origin', 'upstream',
  'payment', 'checkout', 'billing', 'invoice', 'order',
  'search', 'elastic', 'solr', 'graphql', 'rest', 'rpc', 'grpc',
  'mobile', 'ios', 'android', 'web', 'desktop', 'client',
  'v1', 'v2', 'v3', 'legacy', 'old', 'new', 'next', 'preview',
  'uat', 'qa', 'sandbox', 'demo', 'trial', 'canary', 'green', 'blue',
  'dc1', 'dc2', 'us', 'eu', 'ap', 'east', 'west', 'central',
];

function learnPatterns(knownSubs) {
  const prefixes = knownSubs.map(s => s.replace(`.${TARGET}`, '').replace(/\.$/, ''));
  const patterns = { separators: new Set(), parts: { services: new Set(), envs: new Set(), versions: new Set(), regions: new Set() } };

  const ENV_WORDS = new Set(['dev', 'development', 'staging', 'stage', 'stg', 'prod', 'production', 'test', 'testing', 'qa', 'uat', 'sandbox', 'demo', 'canary', 'beta', 'alpha', 'preview', 'internal', 'int', 'ext', 'external']);
  const VERSION_RE = /^v\d+$/;
  const REGION_RE = /^(us|eu|ap|east|west|central|north|south|dc\d+|az\d+)$/i;

  for (const prefix of prefixes) {
    if (prefix.includes('-')) patterns.separators.add('-');
    if (prefix.includes('.')) patterns.separators.add('.');
    if (prefix.includes('_')) patterns.separators.add('_');

    const parts = prefix.split(/[-._]/);
    for (const part of parts) {
      const lc = part.toLowerCase();
      if (ENV_WORDS.has(lc)) patterns.parts.envs.add(lc);
      else if (VERSION_RE.test(lc)) patterns.parts.versions.add(lc);
      else if (REGION_RE.test(lc)) patterns.parts.regions.add(lc);
      else if (lc.length > 1) patterns.parts.services.add(lc);
    }
  }
  return patterns;
}

function generatePermutations(patterns) {
  const candidates = new Set();
  const seps = [...patterns.separators];
  if (!seps.length) seps.push('-');
  const services = [...patterns.parts.services];
  const envs = [...patterns.parts.envs, 'dev', 'staging', 'prod', 'test', 'qa', 'uat'];
  const versions = [...patterns.parts.versions, 'v1', 'v2', 'v3'];
  const regions = [...patterns.parts.regions];

  for (const sep of seps) {
    for (const svc of services) {
      for (const env of [...new Set(envs)]) {
        candidates.add(`${svc}${sep}${env}`);
        candidates.add(`${env}${sep}${svc}`);
        for (const ver of [...new Set(versions)]) {
          candidates.add(`${svc}${sep}${ver}${sep}${env}`);
          candidates.add(`${svc}${sep}${env}${sep}${ver}`);
        }
        for (const reg of [...new Set(regions)]) {
          candidates.add(`${svc}${sep}${env}${sep}${reg}`);
        }
      }
      for (const ver of [...new Set(versions)]) {
        candidates.add(`${svc}${sep}${ver}`);
      }
      candidates.add(`${svc}2`);
      candidates.add(`${svc}-new`);
      candidates.add(`${svc}-old`);
      candidates.add(`${svc}-backup`);
      candidates.add(`${svc}-internal`);
    }
  }
  return candidates;
}

async function dnsResolve(fqdn) {
  try { const ips = await resolve4(fqdn); return { fqdn, ips, type: 'A' }; } catch {}
  try { const cnames = await resolveCname(fqdn); return { fqdn, cnames, type: 'CNAME' }; } catch {}
  return null;
}

async function main() {
  const subsFile = path.join(DIR, 'subdomains.txt');
  const knownSubs = existsSync(subsFile) ? readLines(subsFile).filter(s => s.endsWith(TARGET)) : [];

  console.error(`[dns-brute] learning patterns from ${knownSubs.length} known subdomain(s)…`);
  const patterns = learnPatterns(knownSubs);
  console.error(`  services: ${patterns.parts.services.size} · envs: ${patterns.parts.envs.size} · versions: ${patterns.parts.versions.size} · regions: ${patterns.parts.regions.size}`);

  const candidates = new Set(COMMON_PREFIXES);
  const perms = generatePermutations(patterns);
  for (const p of perms) candidates.add(p);

  if (WL && existsSync(WL)) {
    readLines(WL).slice(0, 2000).forEach(w => candidates.add(w.toLowerCase()));
  }
  const secLists = path.resolve('SecLists', 'Discovery', 'DNS', 'subdomains-top1million-5000.txt');
  if (existsSync(secLists)) {
    readLines(secLists).slice(0, 5000).forEach(w => candidates.add(w.toLowerCase()));
  }

  const known = new Set(knownSubs.map(s => s.toLowerCase()));
  const fqdns = [...candidates]
    .map(c => `${c}.${TARGET}`.toLowerCase())
    .filter(f => !known.has(f));

  console.error(`[dns-brute] resolving ${fqdns.length} candidates (${perms.size} from patterns, rest from wordlists)…`);

  const found = [];
  const queue = [...fqdns];
  let done = 0;

  async function worker() {
    while (queue.length) {
      const fqdn = queue.shift();
      done++;
      if (done % 100 === 0) process.stderr.write(`\r  ${done}/${fqdns.length} (${found.length} found)…`);
      const r = await dnsResolve(fqdn);
      if (r) found.push(r);
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  const newSubs = found.map(f => f.fqdn).sort();
  writeFileSync(path.join(DIR, 'brute-subs.txt'), newSubs.join('\n') + (newSubs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'dns-brute.json'), JSON.stringify({
    target: TARGET, knownSubs: knownSubs.length, candidatesTested: fqdns.length,
    patternsGenerated: perms.size, found: found.length, results: found,
  }, null, 2));

  console.log(`[dns-brute] ${fqdns.length} candidates → ${found.length} resolved`);
  for (const r of found.slice(0, 30)) {
    console.log(`  ${r.fqdn} → ${r.ips ? r.ips.join(', ') : r.cnames?.join(', ')}`);
  }
}
main().catch(e => { console.error(`[dns-brute] fatal: ${e.message}`); process.exit(1); });
