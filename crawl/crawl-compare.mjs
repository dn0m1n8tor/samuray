#!/usr/bin/env node
/**
 * crawl-compare.mjs — head-to-head comparison of Playwright vs Interceptor crawls.
 *
 * Crawls the same target with both engines (same role, same settings) and produces a
 * side-by-side report: pages found, surfaces mapped, JS collected, traffic captured,
 * unique findings per engine, timing, and a verdict on which is better for this target.
 *
 * Usage:
 *   node crawl/crawl-compare.mjs "https://target/" [--role user] [--max-pages 30]
 *
 * Env: OUTROOT, CREDS, SCOPE, HOST_DENY (forwarded to both crawlers)
 *
 * Output: out/<host>/_crawl-comparison.json  +  console summary
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync, mkdirSync, cpSync, rmSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PW_CRAWL = path.join(HERE, 'crawl-playwright.mjs');
const SURFACE_MAPPER = path.join(HERE, 'surface-mapper.mjs');
const ANALYZE = path.join(HERE, '..', 'analyze', 'analyze.mjs');

const argv = process.argv.slice(2);
const seed = argv.find(a => a.startsWith('http'));
if (!seed) { console.error('usage: node crawl/crawl-compare.mjs "https://target/" [--role user] [--max-pages 30]'); process.exit(1); }

const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const ROLE = opt('--role', 'anon');
const MAX_PAGES = opt('--max-pages', '30');
const MAX_DEPTH = opt('--max-depth', '3');
const OUTROOT = process.env.OUTROOT || opt('--outroot', 'out');
const CREDS = process.env.CREDS || 'creds.env';
const GROUP = opt('--group', 'compare');

const siteKey = (() => {
  const u = new URL(seed);
  const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) ||
              (u.protocol === 'http:' && (!u.port || u.port === '80'));
  return u.hostname + (def ? '' : '_' + u.port);
})();

const COMPARE_DIR = path.join(path.resolve(OUTROOT), siteKey, '_comparison');
const PW_DIR = path.join(COMPARE_DIR, `pw_${ROLE}`);
const IC_DIR = path.join(COMPARE_DIR, `ic_${ROLE}`);

mkdirSync(COMPARE_DIR, { recursive: true });

const banner = (t) => console.log(`\n${'═'.repeat(72)}\n${t}\n${'═'.repeat(72)}`);

function runCrawl(label, script, extraEnv = {}) {
  banner(`${label} — crawling ${seed} as ${ROLE}`);
  const start = Date.now();
  const env = {
    ...process.env,
    ROLE,
    OUTROOT: path.resolve(OUTROOT),
    CREDS: path.resolve(CREDS),
    MAX_PAGES,
    MAX_DEPTH,
    MAX_CLICKS: '30',
    SCROLLS: '2',
    INSECURE_TLS: process.env.INSECURE_TLS || '1',
    ...extraEnv,
  };
  if (process.env.SCOPE) env.SCOPE = process.env.SCOPE;
  if (process.env.HOST_DENY) env.HOST_DENY = process.env.HOST_DENY;

  const result = spawnSync(process.execPath, [script, seed], {
    env, stdio: 'inherit', cwd: process.cwd(), timeout: 20 * 60 * 1000,
  });

  const elapsed = ((Date.now() - start) / 1000).toFixed(1);
  console.log(`\n${label} finished in ${elapsed}s (exit ${result.status})`);
  return { elapsed: Number(elapsed), exitCode: result.status };
}

function readStats(roleDir) {
  const stats = {
    pages: 0, surfaces: 0, taggedSurfaces: 0, traffic: 0,
    urls: 0, jsFiles: 0, maps: 0, inlineJs: 0, wayback: 0,
    surfaceList: [], pageList: [], hosts: new Set(),
    secrets: 0, domSinks: 0, reflections: 0,
  };

  try {
    const sm = JSON.parse(readFileSync(path.join(roleDir, 'surface-map.json'), 'utf8'));
    stats.pages = (sm.pages || []).length;
    stats.surfaces = (sm.surfaces || []).length;
    stats.taggedSurfaces = (sm.surfaces || []).filter(s => s.tags && s.tags.length > 0).length;
    stats.surfaceList = (sm.surfaces || []).map(s => s.absUrl || s.url);
    stats.pageList = sm.pages || [];
    for (const s of sm.surfaces || []) {
      if (s.host) stats.hosts.add(s.host);
      else if (s.origin) try { stats.hosts.add(new URL(s.origin).host); } catch {}
    }
  } catch {}

  try { stats.traffic = JSON.parse(readFileSync(path.join(roleDir, 'traffic.json'), 'utf8')).length; } catch {}
  try { stats.urls = readFileSync(path.join(roleDir, 'urls.txt'), 'utf8').split('\n').filter(l => l.trim()).length; } catch {}
  try { stats.jsFiles = readdirSync(path.join(roleDir, 'js')).filter(f => /\.m?js$/i.test(f)).length; } catch {}
  try { stats.maps = readdirSync(path.join(roleDir, 'maps')).length; } catch {}
  try { stats.wayback = readFileSync(path.join(roleDir, 'wayback.txt'), 'utf8').split('\n').filter(l => l.trim()).length; } catch {}

  // analysis stats (if analyze was run)
  try {
    const an = JSON.parse(readFileSync(path.join(roleDir, 'analysis.json'), 'utf8'));
    stats.secrets = an.secrets?.length || 0;
    stats.domSinks = an.domSinks?.length || 0;
    stats.reflections = an.reflections?.length || 0;
  } catch {}

  stats.hosts = [...stats.hosts];
  return stats;
}

function diff(label, pwSet, icSet) {
  const pw = new Set(pwSet);
  const ic = new Set(icSet);
  const pwOnly = [...pw].filter(x => !ic.has(x));
  const icOnly = [...ic].filter(x => !pw.has(x));
  const both = [...pw].filter(x => ic.has(x));
  return { both: both.length, pwOnly: pwOnly.length, icOnly: icOnly.length, pwOnlyItems: pwOnly.slice(0, 20), icOnlyItems: icOnly.slice(0, 20) };
}

async function main() {
  banner(`CRAWL COMPARISON  ·  ${seed}  ·  role: ${ROLE}  ·  max_pages: ${MAX_PAGES}`);

  // ── Run Playwright crawl ──
  const pwResult = runCrawl('PLAYWRIGHT', PW_CRAWL, { HEADLESS: '1' });

  // Copy PW output to comparison dir
  const pwRoleDir = path.join(path.resolve(OUTROOT), siteKey, 'roles', ROLE);
  try { rmSync(PW_DIR, { recursive: true, force: true }); } catch {}
  try { cpSync(pwRoleDir, PW_DIR, { recursive: true }); } catch {}

  // Run analyze on PW output
  try { execFileSync(process.execPath, [ANALYZE, PW_DIR], { stdio: 'inherit', timeout: 120000 }); } catch {}

  // ── Run Interceptor crawl (wipe the role dir first so it's fresh) ──
  try { rmSync(pwRoleDir, { recursive: true, force: true }); } catch {}
  const icResult = runCrawl('INTERCEPTOR', SURFACE_MAPPER, { GROUP });

  // Copy IC output to comparison dir
  try { rmSync(IC_DIR, { recursive: true, force: true }); } catch {}
  try { cpSync(pwRoleDir, IC_DIR, { recursive: true }); } catch {}

  // Run analyze on IC output
  try { execFileSync(process.execPath, [ANALYZE, IC_DIR], { stdio: 'inherit', timeout: 120000 }); } catch {}

  // ── Compare ──
  const pw = readStats(PW_DIR);
  const ic = readStats(IC_DIR);
  const surfaceDiff = diff('surfaces', pw.surfaceList, ic.surfaceList);
  const pageDiff = diff('pages', pw.pageList, ic.pageList);

  banner('COMPARISON RESULTS');

  const table = [
    ['Metric', 'Playwright', 'Interceptor', 'Winner'],
    ['Time (sec)', pwResult.elapsed, icResult.elapsed, pwResult.elapsed < icResult.elapsed ? 'PW' : 'IC'],
    ['Pages crawled', pw.pages, ic.pages, pw.pages > ic.pages ? 'PW' : pw.pages < ic.pages ? 'IC' : 'TIE'],
    ['Surfaces found', pw.surfaces, ic.surfaces, pw.surfaces > ic.surfaces ? 'PW' : pw.surfaces < ic.surfaces ? 'IC' : 'TIE'],
    ['Tagged surfaces', pw.taggedSurfaces, ic.taggedSurfaces, pw.taggedSurfaces > ic.taggedSurfaces ? 'PW' : pw.taggedSurfaces < ic.taggedSurfaces ? 'IC' : 'TIE'],
    ['Traffic entries', pw.traffic, ic.traffic, pw.traffic > ic.traffic ? 'PW' : pw.traffic < ic.traffic ? 'IC' : 'TIE'],
    ['Unique URLs', pw.urls, ic.urls, pw.urls > ic.urls ? 'PW' : pw.urls < ic.urls ? 'IC' : 'TIE'],
    ['JS files', pw.jsFiles, ic.jsFiles, pw.jsFiles > ic.jsFiles ? 'PW' : pw.jsFiles < ic.jsFiles ? 'IC' : 'TIE'],
    ['Source maps', pw.maps, ic.maps, pw.maps > ic.maps ? 'PW' : pw.maps < ic.maps ? 'IC' : 'TIE'],
    ['Wayback URLs', pw.wayback, ic.wayback, pw.wayback > ic.wayback ? 'PW' : pw.wayback < ic.wayback ? 'IC' : 'TIE'],
    ['External hosts', pw.hosts.length, ic.hosts.length, pw.hosts.length > ic.hosts.length ? 'PW' : pw.hosts.length < ic.hosts.length ? 'IC' : 'TIE'],
    ['Secrets (post-analyze)', pw.secrets, ic.secrets, pw.secrets > ic.secrets ? 'PW' : pw.secrets < ic.secrets ? 'IC' : 'TIE'],
    ['DOM sinks', pw.domSinks, ic.domSinks, pw.domSinks > ic.domSinks ? 'PW' : pw.domSinks < ic.domSinks ? 'IC' : 'TIE'],
    ['Reflections', pw.reflections, ic.reflections, pw.reflections > ic.reflections ? 'PW' : pw.reflections < ic.reflections ? 'IC' : 'TIE'],
  ];

  // print table
  const colW = table[0].map((_, ci) => Math.max(...table.map(r => String(r[ci]).length)));
  for (const [ri, row] of table.entries()) {
    const line = row.map((c, ci) => String(c).padEnd(colW[ci] + 2)).join('');
    console.log(line);
    if (ri === 0) console.log('─'.repeat(line.length));
  }

  // surface overlap
  console.log(`\nSurface overlap:`);
  console.log(`  Both engines found: ${surfaceDiff.both}`);
  console.log(`  PW only: ${surfaceDiff.pwOnly}`);
  console.log(`  IC only: ${surfaceDiff.icOnly}`);
  if (surfaceDiff.pwOnlyItems.length) console.log(`  PW-only samples: ${surfaceDiff.pwOnlyItems.slice(0, 5).join(', ')}`);
  if (surfaceDiff.icOnlyItems.length) console.log(`  IC-only samples: ${surfaceDiff.icOnlyItems.slice(0, 5).join(', ')}`);

  // page overlap
  console.log(`\nPage overlap:`);
  console.log(`  Both: ${pageDiff.both}   PW-only: ${pageDiff.pwOnly}   IC-only: ${pageDiff.icOnly}`);

  // overall verdict
  let pwWins = 0, icWins = 0;
  for (const row of table.slice(1)) {
    if (row[3] === 'PW') pwWins++;
    else if (row[3] === 'IC') icWins++;
  }

  const speedRatio = (icResult.elapsed / pwResult.elapsed).toFixed(1);
  const surfaceRatio = pw.surfaces && ic.surfaces ? (pw.surfaces / ic.surfaces * 100).toFixed(0) : '?';

  console.log(`\nVERDICT:`);
  console.log(`  Playwright won ${pwWins}/${table.length - 1} metrics, Interceptor won ${icWins}/${table.length - 1}`);
  console.log(`  Speed: Playwright ${speedRatio}x ${Number(speedRatio) > 1 ? 'faster' : 'slower'}`);
  console.log(`  Surface coverage: Playwright at ${surfaceRatio}% of Interceptor`);

  if (pwWins > icWins && Number(surfaceRatio) >= 80) {
    console.log(`  → PLAYWRIGHT recommended for this target (faster + sufficient coverage)`);
  } else if (Number(surfaceRatio) < 60) {
    console.log(`  → INTERCEPTOR recommended (Playwright missed too many surfaces — likely bot detection)`);
  } else {
    console.log(`  → EITHER works; Playwright for speed, Interceptor for completeness`);
  }

  // save comparison
  const report = {
    target: seed, role: ROLE, maxPages: MAX_PAGES, comparedAt: new Date().toISOString(),
    playwright: { ...pwResult, stats: pw },
    interceptor: { ...icResult, stats: ic },
    surfaceDiff, pageDiff,
    verdict: { pwWins, icWins, speedRatio: Number(speedRatio), surfaceCoverage: Number(surfaceRatio) },
  };
  const reportPath = path.join(COMPARE_DIR, `comparison_${ROLE}.json`);
  writeFileSync(reportPath, JSON.stringify(report, null, 2));
  console.log(`\n  Full report: ${reportPath}`);
}

main().catch(e => { console.error('crawl-compare fatal:', e.message); process.exit(1); });
