#!/usr/bin/env node
/**
 * js-collect.mjs — Haddix "JS discover + download" bedrock.
 * Captures ALL JavaScript a site loads — inline, external, cross-domain, AND
 * lazy/chunk JS that only loads on click/scroll — then downloads the bodies.
 *
 * How: drive the real browser (Interceptor) to TRIGGER loads (scroll + click-all),
 * inventory every loaded .js via PerformanceObserver + Resource Timing (tiny JSON,
 * no truncation), then DOWNLOAD bodies with Node fetch carrying the browser's
 * cookies + UA (full size, beats bot protection — eval truncates at ~50KB, save is buggy).
 *
 * Usage:  node crawl/js-collect.mjs "https://ginandjuice.shop/"
 * Env:    MAX_PAGES(10) MAX_DEPTH(2) MAX_CLICKS(30) SCROLLS(2) DELAY_MS(500)
 *         GROUP(jsc) SCOPE("a.com,b.co.uk") OUTROOT(out)
 */
import { execFileSync } from 'node:child_process';
import { crawlLimits } from '../lib/crawl-limits.mjs';
import { writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

const BIN = process.env.INTERCEPTOR_BIN ||
  'C:\\Users\\YOUR-USERNAME\\AppData\\Local\\Programs\\Interceptor\\interceptor.exe';
const seed = process.argv[2] || 'https://ginandjuice.shop/';
const MAX_PAGES = Number(process.env.MAX_PAGES || 10);
const MAX_DEPTH = Number(process.env.MAX_DEPTH || 2);
// Role-aware via lib/crawl-limits.mjs: an authenticated role gets 0 clicks unless
// CLICK_AUTHED=1, and an operator-set MAX_CLICKS=0 is honoured rather than defaulted away.
const LIMITS = crawlLimits({ role: process.env.ROLE, anonDefault: 30 });
const MAX_CLICKS = LIMITS.maxClicks;
const SCROLLS = LIMITS.scrolls;
const DELAY_MS = Number(process.env.DELAY_MS || 500);
const GROUP = process.env.GROUP || 'jsc';
const scopeHost = new URL(seed).hostname;
import { baseDomain } from '../lib/scopefile.mjs';   // eTLD+1 aware (handles co.il / co.uk / com.au …)
const SCOPE = (process.env.SCOPE ? process.env.SCOPE.split(',') : [baseDomain(scopeHost)])
  .map(s => s.trim().toLowerCase()).filter(Boolean);
const OUTROOT = process.env.OUTROOT || 'out';
// output dir strategy: default = fresh (wipe) each run; TIMESTAMP=1 = versioned history; KEEP=1 = additive
const STAMP = process.env.TIMESTAMP === '1';
const OUTDIR = STAMP ? path.resolve(OUTROOT, scopeHost, new Date().toISOString().replace(/[:.]/g, '-'))
                     : path.resolve(OUTROOT, scopeHost);
const JSDIR = path.join(OUTDIR, 'js');
const MAPDIR = path.join(OUTDIR, 'maps');
const FRESH = process.env.KEEP !== '1' && !STAMP;
if (FRESH) { try { rmSync(OUTDIR, { recursive: true, force: true }); } catch {} }   // no stale residue between runs
mkdirSync(JSDIR, { recursive: true }); mkdirSync(MAPDIR, { recursive: true });
console.log(`[js-collect] output: ${OUTDIR}  (${STAMP ? 'timestamped' : FRESH ? 'fresh/wiped' : 'additive/KEEP'})`);

// ───────────── Interceptor driver ─────────────
function ic(args) { try {
  const out = execFileSync(BIN, [...args, '--group', GROUP], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 45000 });
  const i = out.indexOf('{'); return i === -1 ? null : JSON.parse(out.slice(i)); } catch { return null; } }
function icRaw(args) { try { execFileSync(BIN, [...args, '--group', GROUP], { stdio: 'ignore', timeout: 45000 }); } catch {} }
function icText(args) { try { return execFileSync(BIN, [...args, '--group', GROUP], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 45000 }); } catch (e) { return (e.stdout || '') + ''; } }
const sleep = (ms) => { const until = Date.now() + ms; while (Date.now() < until) {} };
function evalMain(js, noReload = true) {
  const args = ['eval', js, '--main']; if (noReload) args.push('--no-reload');
  const out = icText(args);
  return out.split(/\r?\n/).filter(l => l.trim() && !/^\[[0-9a-f]+\]\s*→/.test(l)).join('\n').trim();
}
function parseEval(t) { if (!t) return null; try { const v = JSON.parse(t); return (v && typeof v === 'object' && 'value' in v) ? JSON.parse(v.value) : v; } catch { return null; } }

// read an arbitrarily LARGE page string past eval's ~50KB cap: base64 it in-page (newline-free
// ASCII → perfect reassembly), then pull it in 40KB slices and decode in Node.
function readBigString(expr) {
  const lenStr = evalMain(`(function(){try{var t=(${expr})+'';window.__b=btoa(unescape(encodeURIComponent(t)));return window.__b.length;}catch(e){window.__b='';return -1;}})()`, false);
  const len = Number((lenStr || '').trim());
  if (!Number.isFinite(len) || len <= 0) return null;
  let b64 = ''; const CH = 40000;
  for (let i = 0; i < len; i += CH) b64 += evalMain(`window.__b.slice(${i},${i + CH})`, false).replace(/\s+/g, '');
  try { const s = Buffer.from(b64, 'base64').toString('utf8'); return s.length ? s : null; } catch { return null; }
}
// a body is only a source map if it parses as JSON with version:3 / a mappings string
function isSourceMap(t) { try { const j = JSON.parse(t); return !!(j && (j.version === 3 || typeof j.mappings === 'string')); } catch { return false; } }

// ───────────── click-all trigger (skip delete/logout) ─────────────
const CLICKABLE = 'button,[role=button],summary,[aria-expanded],[aria-haspopup],a[href="#"],[onclick]';
const LOGOUT_RE = /(logout|log\s*out|sign\s*out|signout)/i;
const DELETE_RE = /(delete|remove|destroy|trash|wipe|erase)/i;
const ENUM_JS = `(()=>{const S='${CLICKABLE}';const els=[...document.querySelectorAll(S)];return JSON.stringify(els.map((el,i)=>{el.setAttribute('data-spider-idx',i);const cn=(el.className&&el.className.toString)?el.className.toString():'';return{idx:i,text:(el.innerText||'').trim().slice(0,80),aria:(el.getAttribute('aria-label')||'').slice(0,80),id:el.id||'',classes:cn.slice(0,80)};}));})()`;
function triggerClicks(pageUrl) {
  const els = parseEval(evalMain(ENUM_JS, false)) || [];
  const base = (() => { try { return new URL(pageUrl).pathname; } catch { return null; } })();
  let n = 0;
  for (const e of els) {
    if (n >= MAX_CLICKS) break;
    const hay = `${e.text} ${e.aria} ${e.id} ${e.classes}`.toLowerCase();
    if (LOGOUT_RE.test(hay) || DELETE_RE.test(hay)) continue;   // don't click destructive; we only want to trigger loads
    icRaw(['click', '--selector', `[data-spider-idx='${e.idx}']`]); n++;
    sleep(250); icRaw(['wait-stable']);
    const href = evalMain('location.href'); let p = null; try { p = new URL(href).pathname; } catch {}
    if (base && p && p !== base) { icRaw(['navigate', pageUrl]); icRaw(['wait-stable']); sleep(250); evalMain(OBS_JS, false); parseEval(evalMain(ENUM_JS, false)); }
  }
  return n;
}

// ───────────── JS inventory (in browser, tiny JSON) ─────────────
const OBS_JS = `window.__sj=window.__sj||[];var __add=function(u){try{var a=new URL(u,location.href).href;if(/\\.m?js(\\?|$)/i.test(a)&&window.__sj.indexOf(a)<0)window.__sj.push(a);}catch(e){}};try{new PerformanceObserver(function(l){l.getEntries().forEach(function(e){if(e.initiatorType==='script'||/\\.m?js(\\?|$)/i.test(e.name))__add(e.name);});}).observe({type:'resource',buffered:true});}catch(e){}performance.getEntriesByType('resource').forEach(function(e){if(e.initiatorType==='script'||/\\.m?js(\\?|$)/i.test(e.name))__add(e.name);});Array.prototype.slice.call(document.scripts).forEach(function(s){if(s.src)__add(s.src);});'ok';`;
// metadata only (indices + lengths) — bodies are pulled per-block via readBigString (no 50KB cap)
const INLINE_META_JS = `JSON.stringify(Array.prototype.slice.call(document.scripts).map(function(s,i){return {i:i,src:!!s.src,len:(s.textContent||'').length};}).filter(function(x){return !x.src && x.len>20;}))`;

const external = new Set();
const inline = [];   // {page, idx, code}

// ───────────── crawl + collect ─────────────
const inScope = (href) => { try { const h = new URL(href).hostname.toLowerCase(); return SCOPE.some(s => h === s || h.endsWith('.' + s)); } catch { return false; } };
const tmpl = (href) => { const u = new URL(href); const names = [...u.searchParams.keys()].sort().join(','); return u.pathname + (names ? `?{${names}}` : ''); };
const queue = [{ url: seed, depth: 0 }];
const seen = new Set();
const pages = [];

console.log(`[js-collect] seed=${seed} scope=${SCOPE.join(',')} maxPages=${MAX_PAGES}`);
icRaw(['open', seed]);

while (queue.length && pages.length < MAX_PAGES) {
  const { url, depth } = queue.shift();
  const t = tmpl(url); if (seen.has(t)) continue; seen.add(t);
  icRaw(['navigate', url]); icRaw(['wait-stable']);
  evalMain(OBS_JS, false);                         // arm observer + seed from buffer
  for (let k = 0; k < SCROLLS; k++) { icRaw(['scroll', 'down']); sleep(300); }
  const clicks = triggerClicks(url);               // trigger lazy/chunk JS
  sleep(DELAY_MS);

  const ext = parseEval(evalMain('JSON.stringify(window.__sj||[])')) || [];
  const before = external.size; ext.forEach(u => external.add(u));
  const inlMeta = parseEval(evalMain(INLINE_META_JS)) || [];
  for (const b of inlMeta) {
    const code = readBigString(`document.scripts[${b.i}].textContent`);
    inline.push({ page: url, domIndex: b.i, expectedLen: b.len, code: code || '', truncated: !code || code.length < b.len });
  }
  pages.push(url);
  console.log(`[${pages.length}/${MAX_PAGES}] d${depth} ${url}  (clicks:${clicks} +${external.size - before} js, inline:${inlMeta.length})`);

  const linksRaw = ic(['links', '--json']);
  const linkArr = Array.isArray(linksRaw) ? linksRaw : (linksRaw?.data || linksRaw?.links || linksRaw?.entries || []);
  for (const l of linkArr) { if (inScope(l.href) && depth < MAX_DEPTH && !seen.has(tmpl(l.href))) queue.push({ url: l.href, depth: depth + 1 }); }
}

// ───────────── download bodies (Node fetch + browser cookies/UA) ─────────────
const UA = evalMain('navigator.userAgent') || process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0';
let cookieHeader = '';
try { const c = ic(['cookies', '--json']);
  const arr = Array.isArray(c) ? c : (Array.isArray(c?.data) ? c.data : (Array.isArray(c?.cookies) ? c.cookies : []));
  const want = arr.filter(k => { const d = String(k.domain || '').replace(/^\./, '').toLowerCase();
    return d && (d === scopeHost || scopeHost.endsWith('.' + d) || SCOPE.some(s => d === s || d.endsWith('.' + s))); });
  cookieHeader = want.map(k => `${k.name}=${k.value}`).join('; ');
  console.log(`[js-collect] ${arr.length} cookies in profile → ${want.length} in-scope attached (others ignored)`);
} catch {}

const safeName = (u) => { try { const x = new URL(u); let n = (x.hostname + x.pathname).replace(/[^a-zA-Z0-9._-]/g, '_'); if (!/\.m?js$/i.test(n)) n += '.js'; return n.slice(0, 150) + '_' + createHash('md5').update(u).digest('hex').slice(0, 6); } catch { return 'x_' + createHash('md5').update(u).digest('hex').slice(0, 8) + '.js'; } };
async function fetchText(u) {
  const h = { 'User-Agent': UA, 'Referer': seed };
  if (cookieHeader && inScope(u)) h['Cookie'] = cookieHeader;   // only send target cookies to target hosts
  const r = await fetch(u, { headers: h }); if (!r.ok) throw new Error('HTTP ' + r.status); return await r.text();
}

const manifest = [];
console.log(`\n[js-collect] downloading ${external.size} external JS (+ source maps)…`);
for (const u of external) {
  const file = safeName(u);
  try {
    const body = await fetchText(u);
    writeFileSync(path.join(JSDIR, file), body);
    const entry = { url: u, file: `js/${file}`, bytes: body.length, sha256: createHash('sha256').update(body).digest('hex').slice(0, 16) };
    // source map: prefer the sourceMappingURL comment (incl. data: URI); VALIDATE before saving; .map probe only as validated fallback
    let mapText = null, mapFrom = null;
    const m = body.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/);
    if (m) { const smu = m[1].trim();
      if (smu.startsWith('data:')) {
        try { const comma = smu.indexOf(','); const meta = smu.slice(5, comma); const data = smu.slice(comma + 1);
          const txt = /base64/.test(meta) ? Buffer.from(data, 'base64').toString('utf8') : decodeURIComponent(data);
          if (isSourceMap(txt)) { mapText = txt; mapFrom = 'data-uri'; } } catch {}
      } else { try { const su = new URL(smu, u).href; const t = await fetchText(su); if (isSourceMap(t)) { mapText = t; mapFrom = su; } } catch {} }
    }
    if (!mapText) { try { const t = await fetchText(u + '.map'); if (isSourceMap(t)) { mapText = t; mapFrom = u + '.map'; } } catch {} }
    if (mapText) { const mf = `${file}.map`; writeFileSync(path.join(MAPDIR, mf), mapText); entry.sourceMap = `maps/${mf}`; entry.sourceMapBytes = mapText.length; entry.sourceMapFrom = mapFrom; }
    manifest.push(entry);
    console.log(`   ok  ${body.length.toString().padStart(7)}B  ${u}${entry.sourceMap ? '  [+map]' : ''}`);
  } catch (e) { manifest.push({ url: u, file: null, error: String(e.message || e) }); console.log(`   ERR ${u} → ${e.message || e}`); }
}
inline.forEach((b, i) => { const f = `inline_${i}.js`; writeFileSync(path.join(JSDIR, f), b.code); manifest.push({ url: `${b.page}#inline[${b.domIndex}]`, file: `js/${f}`, bytes: b.code.length, inline: true, truncated: b.truncated }); });

const report = { target: seed, scope: SCOPE, generatedAt: new Date().toISOString(),
  stats: { pages: pages.length, externalJs: external.size, inlineBlocks: inline.length, sourceMaps: manifest.filter(m => m.sourceMap).length, inlineTruncated: inline.filter(b => b.truncated).length, failed: manifest.filter(m => m.error).length },
  pages, files: manifest };
writeFileSync(path.join(OUTDIR, 'js-manifest.json'), JSON.stringify(report, null, 2));
console.log(`\n[js-collect] done. pages=${pages.length} external=${external.size} inline=${inline.length} maps=${report.stats.sourceMaps} failed=${report.stats.failed}`);
console.log(`[js-collect] saved to ${OUTDIR}\\  (js-manifest.json)`);
