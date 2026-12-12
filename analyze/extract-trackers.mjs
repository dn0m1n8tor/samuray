#!/usr/bin/env node
// extract-trackers.mjs — one-time extraction of analytics/tracker IDs from program homepages.
// Crawls the main domain of each program, extracts GA/GTM/FB Pixel/Adsense IDs,
// saves to tracker-ids.json for daily reverse lookup by continuous-recon.
//
// Usage:  node analyze/extract-trackers.mjs [--programs programs.json] [--refresh]
//
// Output: tracker-ids.json

import https from 'node:https';
import http from 'node:http';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const flag = (name) => argv.includes(name);

const PROGRAMS_FILE = opt('--programs', path.join(HERE, 'programs.json'));
const OUTPUT = path.join(HERE, 'tracker-ids.json');
const REFRESH = flag('--refresh');

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);
const log = (...a) => console.log(`[${ts()}]`, ...a);

// tracker regex patterns
const PATTERNS = {
  google_analytics: [
    /UA-\d{4,10}-\d{1,4}/g,
    /G-[A-Z0-9]{8,12}/g,
  ],
  gtm: [
    /GTM-[A-Z0-9]{4,10}/g,
  ],
  fb_pixel: [
    /fbq\s*\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]/g,
    /facebook\.com\/tr\?id=(\d{10,20})/g,
  ],
  adsense: [
    /ca-pub-\d{10,16}/g,
  ],
  hotjar: [
    /hjid['":\s]*(\d{6,10})/g,
  ],
};

function extractTrackers(html) {
  const found = {};
  for (const [type, regexes] of Object.entries(PATTERNS)) {
    const ids = new Set();
    for (const re of regexes) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(html)) !== null) {
        const id = m[1] || m[0];
        ids.add(id);
      }
    }
    if (ids.size > 0) found[type] = [...ids];
  }
  return found;
}

function fetchPage(url, timeout = 10000, maxRedirects = 3) {
  return new Promise((resolve) => {
    if (maxRedirects <= 0) return resolve('');
    const mod = url.startsWith('https') ? https : http;
    const req = mod.get(url, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml',
      },
      timeout,
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        let loc = res.headers.location;
        if (loc.startsWith('/')) loc = new URL(loc, url).href;
        res.resume();
        return fetchPage(loc, timeout, maxRedirects - 1).then(resolve);
      }
      let body = '';
      res.on('data', c => { body += c; if (body.length > 500000) res.destroy(); });
      res.on('end', () => resolve(body));
      res.on('error', () => resolve(body));
    });
    req.on('error', () => resolve(''));
    req.on('timeout', () => { req.destroy(); resolve(''); });
  });
}

async function main() {
  if (!existsSync(PROGRAMS_FILE)) {
    console.error(`programs.json not found: ${PROGRAMS_FILE}`);
    process.exit(1);
  }

  let existing = {};
  if (!REFRESH && existsSync(OUTPUT)) {
    existing = JSON.parse(readFileSync(OUTPUT, 'utf8'));
    log(`Loaded ${Object.keys(existing.programs || {}).length} existing tracker entries`);
  }

  const data = JSON.parse(readFileSync(PROGRAMS_FILE, 'utf8'));
  const programs = data.programs || [];

  log(`\n  TRACKER EXTRACTION — ${programs.length} programs\n`);

  const result = {
    extracted: new Date().toISOString(),
    stats: { total: 0, with_trackers: 0, no_trackers: 0, failed: 0 },
    programs: {},
    all_tracker_ids: {},
  };

  for (let i = 0; i < programs.length; i++) {
    const p = programs[i];
    const name = p.name;

    // skip if already extracted and not refreshing
    if (!REFRESH && existing.programs && existing.programs[name] && existing.programs[name].trackers) {
      result.programs[name] = existing.programs[name];
      result.stats.total++;
      if (Object.keys(existing.programs[name].trackers).length > 0) result.stats.with_trackers++;
      else result.stats.no_trackers++;
      continue;
    }

    // pick the main domain (first one, usually the primary)
    const mainDomain = (p.domains || [])[0];
    if (!mainDomain) continue;

    const url = `https://${mainDomain}`;
    process.stdout.write(`  [${i + 1}/${programs.length}] ${name} (${mainDomain})… `);

    try {
      const html = await fetchPage(url);
      if (!html) {
        // try www variant
        const wwwUrl = `https://www.${mainDomain}`;
        const html2 = await fetchPage(wwwUrl);
        if (html2) {
          const trackers = extractTrackers(html2);
          result.programs[name] = { domain: mainDomain, url: wwwUrl, trackers };
          const count = Object.values(trackers).flat().length;
          console.log(count > 0 ? `${count} tracker(s) found` : 'no trackers');
          result.stats.total++;
          if (count > 0) result.stats.with_trackers++; else result.stats.no_trackers++;
        } else {
          console.log('failed (no response)');
          result.programs[name] = { domain: mainDomain, url, trackers: {}, error: 'no response' };
          result.stats.total++;
          result.stats.failed++;
        }
      } else {
        const trackers = extractTrackers(html);
        result.programs[name] = { domain: mainDomain, url, trackers };
        const count = Object.values(trackers).flat().length;
        console.log(count > 0 ? `${count} tracker(s) found` : 'no trackers');
        result.stats.total++;
        if (count > 0) result.stats.with_trackers++; else result.stats.no_trackers++;
      }
    } catch (e) {
      console.log(`error: ${e.message}`);
      result.programs[name] = { domain: mainDomain, url, trackers: {}, error: e.message };
      result.stats.total++;
      result.stats.failed++;
    }

    await sleep(1000);
  }

  // build reverse index: tracker_id → [program names]
  for (const [name, info] of Object.entries(result.programs)) {
    for (const [type, ids] of Object.entries(info.trackers || {})) {
      for (const id of ids) {
        if (!result.all_tracker_ids[id]) result.all_tracker_ids[id] = { type, programs: [] };
        result.all_tracker_ids[id].programs.push(name);
      }
    }
  }

  writeFileSync(OUTPUT, JSON.stringify(result, null, 2));

  log(`\n  EXTRACTION COMPLETE`);
  log(`  Total: ${result.stats.total} programs`);
  log(`  With trackers: ${result.stats.with_trackers}`);
  log(`  No trackers: ${result.stats.no_trackers}`);
  log(`  Failed: ${result.stats.failed}`);
  log(`  Unique tracker IDs: ${Object.keys(result.all_tracker_ids).length}`);
  log(`  Saved to: ${OUTPUT}\n`);
}

main().catch(e => { console.error('fatal:', e); process.exit(1); });
