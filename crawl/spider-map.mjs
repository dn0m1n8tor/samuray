#!/usr/bin/env node
/**
 * spider-map.mjs â€” the "--spider" Interceptor doesn't ship. (v2, hardened)
 *
 * Drives the PUBLIC Interceptor CLI (open/navigate/eval/links/forms/net) in a
 * BFS crawl that EXERCISES each page (scroll â†’ trigger lazy-load + XHR), filters
 * tracking-param noise, classifies params/fields through the tag taxonomy, and
 * writes app-map.json â€” the surface catalog the dispatcher reads.
 *
 * v2 hardening: tracking denylist Â· interaction (scroll) pass Â· per-page XHR capture.
 *
 * Usage:   node crawl/spider-map.mjs "https://app.example.com/"
 * Env:     MAX_PAGES(25) MAX_DEPTH(3) DELAY_MS(400) GROUP(spider) OUT(app-map.json)
 *          SCROLLS(3) INTERCEPTOR_BIN(installed path)
 */
import { execFileSync } from 'node:child_process';
import { crawlLimits } from '../lib/crawl-limits.mjs';
import { writeFileSync } from 'node:fs';

const BIN   = process.env.INTERCEPTOR_BIN ||
  'C:\\Users\\YOUR-USERNAME\\AppData\\Local\\Programs\\Interceptor\\interceptor.exe';
const seed  = process.argv[2] || '';
if (!seed) { console.error('usage: node crawl/spider-map.mjs "https://host/"  (no default target)'); process.exit(2); }
const MAX_PAGES = Number(process.env.MAX_PAGES || 25);
const MAX_DEPTH = Number(process.env.MAX_DEPTH || 3);
const DELAY_MS  = Number(process.env.DELAY_MS  || 400);
const SCROLLS   = crawlLimits({ role: process.env.ROLE, anonDefault: 500 }).scrolls;
const GROUP     = process.env.GROUP || 'spider';
const scopeHost = new URL(seed).hostname;
// scope by registrable-ish domain (last 2 labels), overridable via SCOPE="a.com,b.co.uk"
import { baseDomain } from '../lib/scopefile.mjs';   // eTLD+1 aware (handles co.il / co.uk / com.au …)
const SCOPE = (process.env.SCOPE ? process.env.SCOPE.split(',') : [baseDomain(scopeHost)])
  .map(s => s.trim().toLowerCase()).filter(Boolean);
// third-party ad/analytics/consent hosts â€” drop from XHR capture even if in scope
const TRACK_HOSTS = [/doubleverify/, /permutive/, /optimizely/, /privacy-mgmt/, /google-analytics/,
  /googletagmanager/, /doubleclick/, /scorecardresearch/, /chartbeat/, /nr-data/, /newrelic/,
  /\bsegment\./, /amplitude/, /hotjar/, /cookielaw/, /onetrust/, /quantserve/, /criteo/,
  /adsystem/, /adservice/, /\bbat\.bing/, /facebook\.com\/tr/, /branch\.io/, /mparticle/];
const isTrackHost = (h) => TRACK_HOSTS.some(re => re.test(h));

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ TRACKING-PARAM DENYLIST (v2) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Dropped BEFORE tagging: analytics/marketing params carry no attack surface
// and caused false positives (e.g. at_bbc_team â†’ idor).
const TRACK_PREFIX = ['at_', 'utm_', 'ns_', 'ga_', 'mc_', '_hs', 'pk_', 'matomo_', 'piwik_', 'wt_', 'wt.'];
const TRACK_EXACT  = new Set(['xtor', 'ocid', 'cmp', 'cmpid', 'icid', 'fbclid', 'gclid', 'gclsrc',
  'dclid', 'msclkid', 'igshid', 'mkt_tok', '_ga', '_gl', 'yclid', 'spm', 'scm', 'vero_id',
  'ref_src', 'ref_url', 'source', 'referrer', 'xtatc']);
const isTracking = (name) => {
  const n = String(name).toLowerCase();
  return TRACK_EXACT.has(n) || TRACK_PREFIX.some(p => n.startsWith(p));
};
let trackingDropped = 0;

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ TAG TAXONOMY â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
import { PARAM_RULES, PATH_RULES, FIELD_TYPE_RULES, classifyParam, classifyPath, loadCustomRules } from '../lib/taxonomy.mjs';   // single source of truth (item 37)
loadCustomRules();

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ CLICK PASS (v5) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Click EVERY clickable except delete/logout. Enumerate via eval --main (no 20-cap),
// click by a stable data-attribute. Don't-click controls become notes.
// Was 500 — "effectively all buttons" — and not role-aware, which on an authenticated session
// means clicking every button in somebody real account. Role-aware via lib/crawl-limits.mjs.
const MAX_CLICKS = crawlLimits({ role: process.env.ROLE, anonDefault: 500 }).maxClicks;
const CLICKABLE = 'button,[role=button],summary,[aria-expanded],[aria-haspopup],a[href="#"],[onclick]';
const LOGOUT_RE = /(logout|log\s*out|sign\s*out|signout)/i;         // skip: would kill the session
const DELETE_RE = /(delete|remove|destroy|trash|wipe|erase)/i;      // skip + note for BAC testing
function clickDecision(e) {
  const hay = `${e.text || ''} ${e.aria || ''} ${e.title || ''} ${e.id || ''} ${e.classes || ''}`.toLowerCase();
  if (LOGOUT_RE.test(hay)) return 'deny-logout';
  if (DELETE_RE.test(hay)) return 'deny-delete';
  return 'click';                                                   // everything else gets clicked
}
const elLabel = (e) => { const t = (e.text || e.aria || e.title || '').trim();
  return t ? t : `[${e.classes || e.id || 'el'}]`; };

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ Interceptor driver â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function ic(args) {                       // JSON-returning verbs; resilient
  try {
    const out = execFileSync(BIN, [...args, '--group', GROUP],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 45000 });
    const i = out.indexOf('{');
    return i === -1 ? null : JSON.parse(out.slice(i));
  } catch { return null; }
}
function icList(args) {
  const r = ic(args); if (!r) return [];
  if (Array.isArray(r)) return r;
  for (const k of ['data', 'entries', 'forms', 'links', 'items', 'results', 'log']) if (Array.isArray(r[k])) return r[k];
  return [];
}
function icRaw(args) {                     // fire-and-forget verbs (navigate/scroll/net clear)
  try { execFileSync(BIN, [...args, '--group', GROUP],
    { encoding: 'utf8', stdio: 'ignore', timeout: 45000 }); } catch {}
}
function icText(args) {                    // returns stdout (for act's navigation signal)
  try { return execFileSync(BIN, [...args, '--group', GROUP],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 45000 }); }
  catch (e) { return (e.stdout || '') + ''; }
}
const sleep = (ms) => { const until = Date.now() + ms; while (Date.now() < until) {} };

// run JS in the page (main world) and return its serialized result as a string
function evalMain(js, noReload = true) {
  const args = ['eval', js, '--main']; if (noReload) args.push('--no-reload');
  const out = icText(args);
  const lines = out.split(/\r?\n/).filter(l => l.trim() && !/^\[[0-9a-f]+\]\s*â†’/.test(l));
  return lines.join('\n').trim();
}
function parseEval(text) {
  if (!text) return null;
  try { const v = JSON.parse(text);
    return (v && typeof v === 'object' && 'value' in v) ? JSON.parse(v.value) : v; }  // unwrap CSP-bypass {value,...}
  catch { return null; }
}
// tag EVERY clickable with data-spider-idx and return [{idx,text,aria,title,id,classes}] â€” no 20-cap
const ENUM_JS = `(()=>{const S='${CLICKABLE}';const els=[...document.querySelectorAll(S)];return JSON.stringify(els.map((el,i)=>{el.setAttribute('data-spider-idx',i);const cn=(el.className&&el.className.toString)?el.className.toString():'';return{idx:i,text:(el.innerText||'').trim().slice(0,80),aria:(el.getAttribute('aria-label')||'').slice(0,80),title:(el.getAttribute('title')||'').slice(0,80),id:el.id||'',classes:cn.slice(0,80)};}));})()`;
function enumerateClickables() { const r = parseEval(evalMain(ENUM_JS, false)); return Array.isArray(r) ? r : []; }
function currentPath() { const h = evalMain('location.href'); try { return new URL(h).pathname; } catch { return null; } }

// exercise a page: clear buffer, navigate, settle, SCROLL to trigger lazy-load + XHR
function exercise(url) {
  icRaw(['net', 'clear']);
  icRaw(['navigate', url]);
  icRaw(['wait-stable']);
  for (let k = 0; k < SCROLLS; k++) { icRaw(['scroll', 'down']); sleep(400); }  // native verb (eval --main not available)
  icRaw(['scroll', 'bottom']);
  icRaw(['wait-stable']);
  sleep(DELAY_MS);
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ surface store â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const surfaces = new Map();
function addSurface({ url, method, param, source }) {
  if (param && isTracking(param)) { trackingDropped++; return; }   // v2: drop tracking noise
  let u; try { u = new URL(url); } catch { return; }
  const path = u.pathname;
  const key = `${method} ${path}?${param || ''}`;
  if (surfaces.has(key)) { surfaces.get(key).seen++; return; }

  const tagSet = new Map();
  const record = (r) => r.tags.forEach(t => tagSet.set(t, { specialist: r.specialist, signal: r.signal }));
  if (param) classifyParam(param).forEach(record);
  classifyPath(path).forEach(record);

  const isSameHost = (() => { try { return new URL(url).hostname.toLowerCase() === scopeHost.toLowerCase(); } catch { return true; } })();
  const host = isSameHost ? null : (() => { try { return new URL(url).host; } catch { return null; } })();
  surfaces.set(key, {
    id: 's' + (surfaces.size + 1),
    url: path + (param ? `?${param}=` : ''),
    path, method, param: param || null, host, source, seen: 1,
    tags: [...tagSet.keys()],
    specialists: [...new Set([...tagSet.values()].map(v => v.specialist))],
    signals: [...new Set([...tagSet.values()].map(v => v.signal))],
    status: 'pending',
  });
}

// harvest <form> surfaces (shared by initial read + post-click reveals)
function harvestForms(pageUrl) {
  const forms = icList(['forms', '--json']);
  for (const f of forms) {
    const method = (f.method || 'get').toUpperCase();
    let action; try { action = new URL(f.action || pageUrl, pageUrl).href; } catch { action = pageUrl; }
    for (const field of f.fields || []) {
      if (!field.name) continue;
      addSurface({ url: action, method, param: field.name, source: 'form' });
      for (const r of FIELD_TYPE_RULES) if (r.type.test(field.type || '')) {
        let ap; try { ap = new URL(action).pathname; } catch { continue; }
        const s = surfaces.get(`${method} ${ap}?${field.name}`);
        if (s) { r.tags.forEach(t => { if (!s.tags.includes(t)) s.tags.push(t); });
                 if (!s.specialists.includes(r.specialist)) s.specialists.push(r.specialist);
                 if (!s.signals.includes(r.signal)) s.signals.push(r.signal); }
      }
    }
  }
}

// NOTES: controls we deliberately did NOT click, kept for manual/later testing
let totalClicked = 0, totalSkipped = 0;
const notes = [];
const noteKeys = new Set();
function addNote(n) {
  let p; try { p = new URL(n.page).pathname; } catch { p = n.page; }
  const k = `${n.type}|${p}|${n.label}`;
  if (noteKeys.has(k)) return;
  noteKeys.add(k);
  notes.push({ ...n, path: p });
}

// click pass: enumerate ALL clickables; click every one except delete/logout (noted); harvest reveals
function clickPass(pageUrl) {
  const els = enumerateClickables();                // tags DOM, returns full list (no 20-cap)
  const basePath = (() => { try { return new URL(pageUrl).pathname; } catch { return null; } })();
  const toClick = [];
  for (const e of els) {
    const d = clickDecision(e);
    if (d === 'deny-delete') { totalSkipped++;
      addNote({ type: 'delete-control', page: pageUrl, label: elLabel(e),
        tags: ['access-control', 'idor'], specialist: 'hunt-access-control, hunt-idor',
        recommendation: 'Delete/remove control present but NOT exercised by the crawler. Manually test for broken access control: can user A delete user B\'s resource? Verify authz on the delete endpoint, IDOR on the target id, and CSRF/token requirement.' });
      continue; }
    if (d === 'deny-logout') { totalSkipped++;
      addNote({ type: 'logout-control', page: pageUrl, label: elLabel(e),
        tags: ['session'], specialist: 'hunt-session',
        recommendation: 'Logout control skipped to preserve the session. Optionally test session invalidation and logout-CSRF separately.' });
      continue; }
    toClick.push(e.idx);
  }
  let clicked = 0;
  for (const idx of toClick) {
    if (clicked >= MAX_CLICKS) break;
    icRaw(['click', '--selector', `[data-spider-idx='${idx}']`]);
    clicked++; totalClicked++;
    sleep(350); icRaw(['wait-stable']);
    harvestForms(pageUrl);                          // capture menu/overlay forms the click revealed
    if (basePath && currentPath() !== basePath) {   // a click navigated away â†’ reset + re-tag
      icRaw(['navigate', pageUrl]); icRaw(['wait-stable']); sleep(300);
      enumerateClickables();                        // re-tag so remaining [data-spider-idx] resolve
    }
  }
  return clicked;
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ crawl (BFS) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const inScope = (href) => { try { const h = new URL(href).hostname.toLowerCase();
  return SCOPE.some(s => h === s || h.endsWith('.' + s)); } catch { return false; } };
const template = (href) => {
  const u = new URL(href);
  const names = [...u.searchParams.keys()].filter(n => !isTracking(n)).sort().join(',');
  return u.pathname + (names ? `?{${names}}` : '');
};

const queue = [{ url: seed, depth: 0 }];
const seenPages = new Set();
const crawled = [];

console.log(`[spider v5] seed=${seed} scope=${scopeHost} maxPages=${MAX_PAGES} depth=${MAX_DEPTH} scrolls=${SCROLLS}`);
icRaw(['open', seed]);
icRaw(['net', 'monitor', 'on']);          // arm ws/beacon capture too

while (queue.length && crawled.length < MAX_PAGES) {
  const { url, depth } = queue.shift();
  const tmpl = template(url);
  if (seenPages.has(tmpl)) continue;
  seenPages.add(tmpl);

  exercise(url);                           // v2: navigate + scroll + settle
  crawled.push(url);

  try { const u = new URL(url);
    for (const name of u.searchParams.keys()) addSurface({ url, method: 'GET', param: name, source: 'link' });
  } catch {}

  const links = icList(['links', '--json']);
  for (const l of links) {
    if (!inScope(l.href)) continue;
    const lu = new URL(l.href);
    for (const name of lu.searchParams.keys()) addSurface({ url: l.href, method: 'GET', param: name, source: 'link' });
    if (depth < MAX_DEPTH && !seenPages.has(template(l.href))) queue.push({ url: l.href, depth: depth + 1 });
  }

  harvestForms(url);                       // initial forms
  const clicked = clickPass(url);          // v3: gated safe-reveal clicks (may expose more forms)

  // per-page XHR â€” buffer cleared before navigate, so this is load + scroll + click traffic
  const net = icList(['net', 'log', '--json']);
  let xhrCount = 0;
  for (const e of net) {
    if (!e.url || !inScope(e.url)) continue;
    const nu = new URL(e.url);
    if (isTrackHost(nu.hostname)) continue;   // drop third-party ad/analytics XHR
    xhrCount++;
    const m = (e.method || 'GET').toUpperCase();
    if ([...nu.searchParams.keys()].length === 0) addSurface({ url: e.url, method: m, param: null, source: 'xhr' });
    for (const name of nu.searchParams.keys()) addSurface({ url: e.url, method: m, param: name, source: 'xhr' });
  }
  console.log(`[${crawled.length}/${MAX_PAGES}] d${depth} ${url}  (links:${links?.data?.length||0} clicked:${clicked} xhr:${xhrCount})`);
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ emit app-map.json â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const all = [...surfaces.values()];
const bySpecialist = {};
for (const s of all) for (const sp of s.specialists) for (const one of sp.split(',').map(x => x.trim()))
  bySpecialist[one] = (bySpecialist[one] || 0) + 1;
const bySource = {};
for (const s of all) bySource[s.source] = (bySource[s.source] || 0) + 1;

const appMap = {
  target: seed, scopeHost, generatedAt: new Date().toISOString(),
  stats: {
    pagesCrawled: crawled.length, surfaces: all.length,
    tagged: all.filter(s => s.tags.length).length,
    trackingDropped, clicksPerformed: totalClicked, clicksSkipped: totalSkipped,
    notesRecorded: notes.length,
    deleteControls: notes.filter(n => n.type === 'delete-control').length,
    bySource, bySpecialist,
  },
  pages: crawled, surfaces: all, notes,
};
const outPath = process.env.OUT || 'app-map.json';
writeFileSync(outPath, JSON.stringify(appMap, null, 2));

console.log(`\n[spider v5] done. pages=${crawled.length} surfaces=${all.length} tagged=${appMap.stats.tagged} clicked=${totalClicked} skipped=${totalSkipped} notes=${notes.length} (delete-controls=${appMap.stats.deleteControls})`);
if (notes.length) { console.log('[spider v5] NOTES (not clicked, kept for testing):');
  for (const n of notes) console.log(`   ${n.type.padEnd(15)} "${n.label}"  @ ${n.path}  â†’ ${n.specialist}`); }
console.log('[spider v5] surfaces by source:', JSON.stringify(bySource));
console.log('[spider v5] dispatch load per specialist:');
for (const [sp, n] of Object.entries(bySpecialist).sort((a, b) => b[1] - a[1])) console.log(`   ${sp.padEnd(22)} ${n}`);
console.log(`[spider v5] wrote ${outPath}`);


