#!/usr/bin/env node
// generate-watchlist.mjs — builds programs.json watchlist from bounty-targets-data.
// Fetches latest Bugcrowd + HackerOne program data, applies filters, outputs a
// flat watchlist that certstream-monitor and continuous-recon consume.
//
// Usage:
//   node recon/generate-watchlist.mjs                     # default filters
//   node recon/generate-watchlist.mjs --min-payout 5000   # override min payout
//   node recon/generate-watchlist.mjs --refresh           # re-fetch even if < 24h old
//
// Output: programs.json in the same directory

import https from 'node:https';
import { writeFileSync, existsSync, readFileSync, statSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, 'programs.json');
const CACHE_DIR = path.join(HERE, '.monitor-cache');

const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const flag = (name) => argv.includes(name);

const MIN_PAYOUT = Number(opt('--min-payout', 1000));
const MIN_EFFICIENCY = Number(opt('--min-efficiency', 60));
const REFRESH = flag('--refresh');

const BASE = 'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data';

function fetch(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'monitor-watchlist/1.0' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return fetch(res.headers.location).then(resolve, reject);
      }
      if (res.statusCode !== 200) return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve(Buffer.concat(chunks).toString()));
      res.on('error', reject);
    }).on('error', reject);
  });
}

async function fetchCached(name, url) {
  mkdirSync(CACHE_DIR, { recursive: true });
  const cached = path.join(CACHE_DIR, name);
  if (!REFRESH && existsSync(cached)) {
    const age = Date.now() - statSync(cached).mtimeMs;
    if (age < 24 * 3600 * 1000) {
      console.log(`  [cache] ${name} is fresh (${(age / 3600000).toFixed(1)}h old)`);
      return JSON.parse(readFileSync(cached, 'utf8'));
    }
  }
  console.log(`  [fetch] ${name}…`);
  const data = await fetch(url);
  writeFileSync(cached, data);
  return JSON.parse(data);
}

function extractWildcards(scopes) {
  const wildcards = [];
  for (const t of scopes) {
    const target = t.target || t.asset_identifier || '';
    if (target.includes('*')) {
      const clean = target.replace(/^\*\./, '').replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^\*\./, '');
      if (clean && clean.includes('.')) wildcards.push(clean);
    }
  }
  return [...new Set(wildcards)];
}

function extractScopeRules(inScope, outScope) {
  const scopeIn = [];
  for (const t of (inScope || [])) {
    const target = (t.target || t.asset_identifier || '').toLowerCase().trim();
    const type = (t.asset_type || t.type || '').toLowerCase();
    if (!target || type === 'apple_store_app_id' || type === 'google_play_app_id' || type === 'other' || type === 'hardware' || type === 'downloadable_executables') continue;
    let pattern = target.replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();
    if (!pattern || !pattern.includes('.')) continue;
    scopeIn.push(pattern);
  }
  const scopeOut = [];
  for (const t of (outScope || [])) {
    const target = (t.target || t.asset_identifier || '').toLowerCase().trim();
    let pattern = target.replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();
    if (!pattern || !pattern.includes('.')) continue;
    scopeOut.push(pattern);
  }
  return { scope_in: [...new Set(scopeIn)], scope_out: [...new Set(scopeOut)] };
}

function priorityTag(payout) {
  if (payout >= 50000) return 'HIGH';
  if (payout >= 10000) return 'MEDIUM';
  if (payout >= 5000) return 'LOW';
  return 'ENTRY';
}

async function main() {
  console.log(`\nGenerating watchlist (min payout: $${MIN_PAYOUT}, min efficiency: ${MIN_EFFICIENCY}%)\n`);

  const [bcRaw, h1Raw] = await Promise.all([
    fetchCached('bugcrowd_data.json', `${BASE}/bugcrowd_data.json`),
    fetchCached('hackerone_data.json', `${BASE}/hackerone_data.json`),
  ]);

  const programs = [];

  // ── Bugcrowd ──
  let bcCount = 0;
  for (const p of bcRaw) {
    const payout = p.max_payout || 0;
    if (payout < MIN_PAYOUT) continue;
    const harbor = (p.safe_harbor || '').toLowerCase();
    if (harbor !== 'full' && harbor !== 'partial') continue;
    const domains = extractWildcards(p.targets?.in_scope || []);
    if (domains.length === 0) continue;
    const { scope_in, scope_out } = extractScopeRules(p.targets?.in_scope, p.targets?.out_of_scope);
    bcCount++;
    programs.push({
      name: p.name,
      platform: 'bugcrowd',
      url: p.url,
      max_payout: payout,
      priority: priorityTag(payout),
      response_efficiency: null,
      managed: p.managed || false,
      domains,
      scope_in,
      scope_out,
    });
  }

  // ── HackerOne ──
  let h1Count = 0, h1Dropped = 0;
  for (const p of h1Raw) {
    if (!p.offers_bounties) continue;
    if (p.submission_state !== 'open') continue;
    const eff = p.response_efficiency_percentage;
    if (eff != null && eff <= MIN_EFFICIENCY) { h1Dropped++; continue; }
    const inScope = (p.targets?.in_scope || []).filter(t => t.eligible_for_bounty);
    const domains = extractWildcards(inScope);
    if (domains.length === 0) continue;
    const { scope_in, scope_out } = extractScopeRules(p.targets?.in_scope, p.targets?.out_of_scope);
    const payout = p.max_bounty || p.max_payout || 0;
    h1Count++;
    programs.push({
      name: p.name,
      platform: 'hackerone',
      url: `https://hackerone.com/${p.handle}`,
      max_payout: payout,
      priority: priorityTag(payout),
      response_efficiency: eff,
      managed: p.managed || false,
      domains,
      scope_in,
      scope_out,
    });
  }

  // sort by payout desc
  programs.sort((a, b) => b.max_payout - a.max_payout);

  const allDomains = [...new Set(programs.flatMap(p => p.domains))];

  const output = {
    generated: new Date().toISOString(),
    filters: { min_payout: MIN_PAYOUT, min_efficiency: MIN_EFFICIENCY },
    stats: {
      total_programs: programs.length,
      bugcrowd: bcCount,
      hackerone: h1Count,
      h1_dropped_efficiency: h1Dropped,
      total_domains: allDomains.length,
    },
    programs,
  };

  writeFileSync(OUT, JSON.stringify(output, null, 2));

  console.log(`\n  Programs:  ${programs.length} (${bcCount} Bugcrowd + ${h1Count} HackerOne)`);
  console.log(`  H1 dropped by efficiency: ${h1Dropped}`);
  console.log(`  Unique domains to watch:  ${allDomains.length}`);
  console.log(`\n  Written to: ${OUT}\n`);
}

main().catch(e => { console.error('fatal:', e.message); process.exit(1); });
