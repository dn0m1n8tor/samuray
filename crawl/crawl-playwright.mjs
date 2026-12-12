#!/usr/bin/env node
/**
 * crawl-playwright.mjs — parallel-capable Playwright crawler with isolated BrowserContexts.
 *
 * Produces the SAME output shape as surface-mapper.mjs so the downstream pipeline
 * (analyze, build-access-matrix, dispatch, specialists) works identically:
 *   out/<host>/roles/<role>/surface-map.json   (surfaces, pages, target, scope)
 *   out/<host>/roles/<role>/traffic.json       (request+response log)
 *   out/<host>/roles/<role>/urls.txt           (all discovered URLs)
 *   out/<host>/roles/<role>/storage.json       (cookies at end of crawl)
 *   out/<host>/roles/<role>/pages/*.html       (raw HTML per page)
 *   out/<host>/roles/<role>/js/*.js            (external JS bodies)
 *   out/<host>/roles/<role>/maps/*             (source maps)
 *   out/<host>/roles/<role>/specs/*            (robots.txt, openapi specs)
 *   out/<host>/roles/<role>/wayback.txt        (wayback URLs)
 *
 * KEY ADVANTAGE: each crawl runs in its own BrowserContext = fully isolated cookie jar,
 * localStorage, sessionStorage. Multiple crawls on the SAME host with different roles
 * can run simultaneously without interference.
 *
 * Usage:  node crawl/crawl-playwright.mjs "https://target/"
 * Env:    ROLE(anon) MAX_PAGES(50) MAX_DEPTH(3) MAX_CLICKS(30) SCROLLS(2) DELAY_MS(500)
 *         SCOPE("a.com,b.co.uk") OUTROOT(out) CREDS(creds.env) HOST_DENY
 *         HEADLESS(1) STEALTH(1)
 */
import { chromium } from 'playwright';
import { crawlLimits } from '../lib/crawl-limits.mjs';
import { writeFileSync, mkdirSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { baseDomain } from '../lib/scopefile.mjs';
import { loadSession, sessionHasCookies, cookiesFor, localStorageFor } from '../lib/session.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

const seed = process.argv[2];
if (!seed) { console.error('usage: node crawl/crawl-playwright.mjs "https://target/"'); process.exit(1); }

const ROLE = (process.env.ROLE || 'anon').trim().replace(/[^a-zA-Z0-9_-]/g, '_');
const MAX_PAGES = Number(process.env.MAX_PAGES || 50);
const MAX_DEPTH = Number(process.env.MAX_DEPTH || 3);
// Role-aware via lib/crawl-limits.mjs: an authenticated role gets 0 clicks unless
// CLICK_AUTHED=1, and an operator-set MAX_CLICKS=0 is honoured rather than defaulted away.
const LIMITS = crawlLimits({ role: process.env.ROLE, anonDefault: 30 });
const MAX_CLICKS = LIMITS.maxClicks;
const SCROLLS = LIMITS.scrolls;
const DELAY_MS = Number(process.env.DELAY_MS || 500);
const HEADLESS = process.env.HEADLESS !== '0';
const OUTROOT = process.env.OUTROOT || 'out';
const CREDS = process.env.CREDS || 'creds.env';

const scopeHost = new URL(seed).hostname;
const siteKey = (() => {
  const u = new URL(seed);
  const def = (u.protocol === 'https:' && (!u.port || u.port === '443')) ||
              (u.protocol === 'http:' && (!u.port || u.port === '80'));
  return u.hostname + (def ? '' : '_' + u.port);
})();

const SCOPE = (process.env.SCOPE ? process.env.SCOPE.split(',') : [scopeHost])
  .map(s => s.trim().toLowerCase()).filter(Boolean);
const DENY = (process.env.HOST_DENY || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const isDenied = (u) => { try { const h = new URL(u).hostname.toLowerCase(); return DENY.some(d => h === d || h.endsWith('.' + d)); } catch { return false; } };
const inScope = (href) => { try { const h = new URL(href).hostname.toLowerCase(); return SCOPE.some(s => h === s || h.endsWith('.' + s)); } catch { return false; } };

const OUTDIR = path.resolve(OUTROOT, siteKey, 'roles', ROLE);
const JSDIR = path.join(OUTDIR, 'js');
const MAPDIR = path.join(OUTDIR, 'maps');
const PAGESDIR = path.join(OUTDIR, 'pages');
const SPECSDIR = path.join(OUTDIR, 'specs');

try { rmSync(OUTDIR, { recursive: true, force: true }); } catch {}
[JSDIR, MAPDIR, PAGESDIR, SPECSDIR].forEach(d => mkdirSync(d, { recursive: true }));

// ── tag taxonomy (same as surface-mapper) ──
const PARAM_RULES = [
  { signal: 'takes-a-url', re: /^(url|uri|redirect|redir|redirect_uri|next|return|returnurl|returnto|callback|cb|dest|destination|link|site|host|domain|fetch|proxy|webhook|feed|target|continue|img|image|imageurl|avatar|load|to|back|goto|out|u)$/i, tags: ['ssrf', 'open-redirect'] },
  { signal: 'object-reference', re: /^(id|uid|guid|userid|user_id|accountid|account_id|orderid|order_id|invoiceid|docid|doc_id|fileid|file_id|postid|post_id|productid|product_id|cartid|cart_id|storeid|store_id|profileid|customerid|memberid|groupid|teamid|orgid|tenantid)$/i, tags: ['idor'] },
  { signal: 'reflected-input', re: /^(q|s|search|searchterm|query|term|keyword|kw|name|comment|message|msg|title|desc|description|text|content|body|feedback|subject|note|label|tag)$/i, tags: ['xss-reflected'] },
  { signal: 'file-path', re: /^(file|path|page|include|inc|template|tpl|doc|document|download|dir|folder|filename|filepath|view|read)$/i, tags: ['lfi', 'path-traversal'] },
  { signal: 'command-ish', re: /^(cmd|exec|execute|run|command|ping|code|eval|shell|system|func|op)$/i, tags: ['rce'] },
  { signal: 'db-query-context', re: /^(sort|orderby|order_by|column|col|table|filter|where|category|cat|field|limit|offset|groupby)$/i, tags: ['sqli'] },
  { signal: 'biz-logic', re: /^(quantity|qty|amount|price|total|discount|coupon|promo|voucher|credit|balance|points)$/i, tags: ['business-logic'] },
];
const PATH_RULES = [
  { signal: 'admin-area', re: /\/(admin|administrator|manage|console|internal|backend)(\/|$)/i, tags: ['access-control'] },
  { signal: 'auth-flow', re: /\/(login|signin|sign-in|my-account|account|auth|session|logout)(\/|$)/i, tags: ['auth-bypass', 'brute-force'] },
  { signal: 'pw-reset', re: /\/(forgot|reset|recover|password)(\/|$)/i, tags: ['ato', 'forgot-password'] },
  { signal: 'graphql', re: /\/(graphql|graphiql)(\/|$)/i, tags: ['graphql'] },
  { signal: 'api', re: /\/(api|rest|v\d+|swagger|fd)(\/|$)/i, tags: ['shadow-api'] },
];
const TRACK_EXACT = new Set(['xtor', 'ocid', 'cmp', 'cmpid', 'icid', 'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'igshid', 'mkt_tok', '_ga', '_gl', 'yclid', 'spm', 'scm', 'vero_id', 'ref_src', 'ref_url', 'source', 'referrer', 'xtatc']);
const TRACK_PREFIX = ['at_', 'utm_', 'ns_', 'ga_', 'mc_', '_hs', 'pk_', 'matomo_', 'piwik_', 'wt_', 'wt.'];
const isTracking = (n) => { const x = String(n).toLowerCase(); return TRACK_EXACT.has(x) || TRACK_PREFIX.some(p => x.startsWith(p)); };
const TRACK_HOSTS = [/doubleverify/, /permutive/, /optimizely/, /privacy-mgmt/, /google-analytics/, /googletagmanager/, /doubleclick/, /scorecardresearch/, /chartbeat/, /nr-data/, /newrelic/, /\bsegment\./, /amplitude/, /hotjar/, /cookielaw/, /onetrust/, /quantserve/, /criteo/, /adsystem/, /adservice/, /\bbat\.bing/, /facebook\.com\/tr/, /branch\.io/, /mparticle/];
const isTrackHost = (h) => TRACK_HOSTS.some(re => re.test(h));
const LOGOUT_RE = /(logout|log\s*out|sign\s*out|signout)/i;
const DELETE_RE = /(delete|remove|destroy|trash|wipe|erase)/i;

// ── click selectors (match surface-mapper.mjs exactly) ──
const CLICKABLE = 'button,[role=button],[role=tab],[role=menuitem],[role=menuitemcheckbox],[role=menuitemradio],[role=link],[role=option],[role=switch],[role=treeitem],summary,[aria-expanded],[aria-haspopup],[aria-pressed],[aria-checked],a[href="#"],a[href=""],a[href^="javascript:"],[onclick],[ng-click],[data-ng-click],[data-toggle],[data-bs-toggle],[data-action],[data-click],[jsaction]';
const FW_CLICK_ATTRS = ['(click)', '@click', 'v-on:click', 'wire:click', 'x-on:click'];

// ── PerformanceObserver JS (injected via addInitScript — runs before any page script) ──
const OBS_INIT_JS = `
window.__sj = window.__sj || [];
window.__add = function(u) {
  try {
    var a = new URL(u, location.href).href;
    if (/\\.m?js(\\?|$)/i.test(a) && window.__sj.indexOf(a) < 0) window.__sj.push(a);
  } catch(e) {}
};
try {
  new PerformanceObserver(function(l) {
    l.getEntries().forEach(function(e) {
      if (e.initiatorType === 'script' || /\\.m?js(\\?|$)/i.test(e.name)) window.__add(e.name);
    });
  }).observe({ type: 'resource', buffered: true });
} catch(e) {}
`;

// ── harvest JS URLs accumulated in window.__sj + retroactive scan ──
const HARVEST_JS_EVAL = `(() => {
  // retroactive: performance entries + script tags (in case observer missed any)
  try { performance.getEntriesByType('resource').forEach(e => {
    if (e.initiatorType === 'script' || /\\.m?js(\\?|$)/i.test(e.name)) window.__add(e.name);
  }); } catch(e) {}
  Array.from(document.scripts).forEach(s => { if (s.src) window.__add(s.src); });
  return window.__sj || [];
})()`;

// ── enumerate clickables (two-phase: CSS + framework attrs, matches surface-mapper) ──
const ENUM_CLICKABLES_EVAL = `(() => {
  const S = ${JSON.stringify(CLICKABLE)};
  const FW = ${JSON.stringify(FW_CLICK_ATTRS)};
  const set = new Set();
  const els = [...document.querySelectorAll(S)];
  els.forEach(el => set.add(el));
  const all = document.getElementsByTagName('*');
  for (let i = 0; i < all.length; i++) {
    const el = all[i];
    if (set.has(el)) continue;
    for (const attr of FW) {
      if (el.hasAttribute(attr)) { els.push(el); set.add(el); break; }
    }
  }
  return els.map((el, i) => {
    el.setAttribute('data-pw-idx', i);
    return {
      idx: i,
      text: (el.innerText || '').trim().slice(0, 80),
      aria: (el.getAttribute('aria-label') || '').slice(0, 80),
      title: (el.getAttribute('title') || '').slice(0, 80),
    };
  });
})()`;

const classifyParam = (name) => PARAM_RULES.filter(r => r.re.test(name));
const classifyPath = (p) => PATH_RULES.filter(r => r.re.test(p));

// ── stores ──
const surfaces = new Map();
function addSurface({ url, method, param, source }) {
  if (param && isTracking(param)) return;
  let u; try { u = new URL(url); } catch { return; }
  const p = u.pathname;
  const key = `${method} ${u.host}${p}?${param || ''}`;
  if (surfaces.has(key)) { surfaces.get(key).seen++; return; }
  const tagSet = [];
  if (param) classifyParam(param).forEach(r => tagSet.push(...r.tags));
  classifyPath(p).forEach(r => tagSet.push(...r.tags));
  const offHost = u.hostname.toLowerCase() !== scopeHost.toLowerCase() &&
    !SCOPE.some(s => u.hostname.toLowerCase() === s || u.hostname.toLowerCase().endsWith('.' + s));
  surfaces.set(key, {
    id: 's' + (surfaces.size + 1), url: p + (param ? `?${param}=` : ''), path: p,
    host: offHost ? u.host : undefined, origin: u.origin,
    absUrl: u.origin + p + (param ? `?${param}=` : ''), offHost,
    method, param: param || null, source, seen: 1,
    tags: [...new Set(tagSet)], status: 'pending',
  });
}
const allUrls = new Set();
const traffic = [];
const externalJs = new Set();
const inlineJs = [];
const notes = [];
const failedPages = [];
const csrfInitUrls = [];
const pageSlug = (u) => {
  try { const x = new URL(u); let n = (x.pathname + (x.search ? '_' + x.search : '')).replace(/[^a-zA-Z0-9._-]/g, '_');
    if (!n || n === '_') n = 'index'; return n.slice(0, 120) + '_' + createHash('md5').update(u).digest('hex').slice(0, 6);
  } catch { return 'p_' + createHash('md5').update(u).digest('hex').slice(0, 8); }
};
const tmpl = (href) => {
  try { const u = new URL(href); const names = [...u.searchParams.keys()].filter(n => !isTracking(n)).sort().join(',');
    return u.pathname + (names ? `?{${names}}` : '');
  } catch { return href; }
};

// ── bounded concurrency pool ──
async function pool(items, limit, fn) {
  let i = 0;
  const run = async () => { while (i < items.length) { const idx = i++; await fn(items[idx]); } };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
}

// ── main ──
async function main() {
  console.log(`[pw-crawl] seed=${seed} scope=${SCOPE.join(',')} maxPages=${MAX_PAGES} depth=${MAX_DEPTH} role=${ROLE}`);
  console.log(`[pw-crawl] output: ${OUTDIR}`);

  const browser = await chromium.launch({
    headless: HEADLESS,
    args: ['--disable-blink-features=AutomationControlled', '--no-first-run'],
  });

  // ── create isolated context with session cookies ──
  const contextOpts = {
    userAgent: process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36',
    viewport: { width: 1536, height: 864 },
    ignoreHTTPSErrors: true,
  };

  const isAnon = ROLE.toLowerCase() === 'anon';
  const sess = !isAnon ? loadSession(ROLE, OUTROOT, scopeHost) : null;
  const hasSess = !!sess && sessionHasCookies(sess);

  if (hasSess) {
    const host = new URL(seed).hostname;
    const cookies = cookiesFor(sess, host);
    const pwCookies = cookies.map(c => {
      const domain = (c.domain || host).replace(/^\./, '');
      return {
        name: c.name,
        value: String(c.value),
        domain: domain,
        path: c.path || '/',
        secure: c.secure !== false,
        httpOnly: !!c.httpOnly,
        sameSite: c.sameSite === 'strict' ? 'Strict' : c.sameSite === 'lax' ? 'Lax' : 'None',
      };
    }).filter(c => c.name && c.value);
    contextOpts.storageState = { cookies: pwCookies, origins: [] };

    const lsItems = localStorageFor(sess, new URL(seed).origin);
    if (lsItems.length) {
      contextOpts.storageState.origins = [{
        origin: new URL(seed).origin,
        localStorage: lsItems.map(it => Array.isArray(it) ? { name: it[0], value: String(it[1]) } : { name: it.name, value: String(it.value) }),
      }];
    }
    console.log(`[pw-crawl] restored ${pwCookies.length} cookies + ${lsItems.length} localStorage for '${ROLE}'`);
  } else if (!isAnon) {
    console.log(`[pw-crawl] WARNING: no captured session for '${ROLE}' — crawling without auth`);
  }

  const context = await browser.newContext(contextOpts);

  // inject PerformanceObserver BEFORE any page script runs — zero timing gap
  await context.addInitScript(OBS_INIT_JS);

  const page = await context.newPage();

  // ── capture ALL network traffic ──
  page.on('request', (req) => {
    const url = req.url();
    allUrls.add(url);
    if (/\.m?js(\?|$)/i.test(url)) {
      externalJs.add(url);
    }
  });

  page.on('response', async (resp) => {
    try {
      const req = resp.request();
      const url = req.url();
      const method = req.method();
      const status = resp.status();
      let body = '';
      try { body = await resp.text(); } catch {}
      const ct = resp.headers()['content-type'] || '';

      traffic.push({
        method, url, status,
        requestHeaders: req.headers(),
        responseHeaders: resp.headers(),
        contentType: ct,
        bodyLen: body.length,
        bodySnippet: body.slice(0, 2000),
        bodyHash: createHash('sha256').update(body).digest('hex').slice(0, 12),
      });

      // mine API endpoints + params from XHR/fetch URLs
      if (/json|xml|text|html/i.test(ct) || status < 300) {
        try {
          const u = new URL(url);
          const host = u.hostname.toLowerCase();
          const isApi = /\/api\/|\/ajax\/|\/graphql|\/rest\/|\/v\d+\//i.test(u.pathname) ||
            (host !== scopeHost.toLowerCase() && inScope(url) && method !== 'GET') ||
            (/json/i.test(ct) && method !== 'GET');
          if (isApi || u.searchParams.size > 0) {
            if (u.searchParams.size > 0) {
              for (const n of u.searchParams.keys()) {
                if (!isTracking(n)) addSurface({ url, method, param: n, source: 'xhr' });
              }
            }
            if (isApi) addSurface({ url, method, param: null, source: 'xhr-api' });
          }
        } catch {}
      }

      // detect CSRF init endpoints: responses containing csrf/xsrf token fields
      if (/json/i.test(ct) && status >= 200 && status < 300 && body.length > 10 && body.length < 200000) {
        try {
          const j = JSON.parse(body);
          const hasCsrf = (obj, depth = 0) => {
            if (depth > 3 || !obj || typeof obj !== 'object') return false;
            for (const [k, v] of Object.entries(obj)) {
              if (/^(csrf|xsrf)[-_]?token$/i.test(k) && typeof v === 'string' && v.length > 8) return true;
              if (typeof v === 'object' && v && !Array.isArray(v) && hasCsrf(v, depth + 1)) return true;
            }
            return false;
          };
          if (hasCsrf(j) && !csrfInitUrls.includes(url)) csrfInitUrls.push(url);
        } catch {}
      }
    } catch {}
  });

  // ── crawl loop ──
  const queue = [{ url: seed, depth: 0 }];
  const seen = new Set();
  const pageList = [];

  while (queue.length && pageList.length < MAX_PAGES) {
    const { url, depth } = queue.shift();
    if (depth > MAX_DEPTH) continue;
    const t = tmpl(url);
    if (seen.has(t)) continue;
    seen.add(t);
    allUrls.add(url);

    try {
      const resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
      if (!resp) { failedPages.push({ url, reason: 'no response' }); continue; }
      await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {});

      // scroll
      for (let k = 0; k < SCROLLS; k++) {
        await page.evaluate(() => window.scrollBy(0, window.innerHeight));
        await page.waitForTimeout(300);
      }

      // harvest forms
      const forms = await page.evaluate(() => {
        return Array.from(document.forms).map(f => ({
          action: f.action, method: f.method || 'get',
          fields: Array.from(f.elements).filter(e => e.name).map(e => ({
            name: e.name, type: e.type || 'text',
          })),
        }));
      });
      for (const f of forms) {
        const method = (f.method || 'GET').toUpperCase();
        let action; try { action = new URL(f.action || url, url).href; } catch { action = url; }
        if (isDenied(action)) continue;
        for (const field of f.fields) {
          if (field.name) addSurface({ url: action, method, param: field.name, source: 'form' });
        }
      }

      // harvest links
      const links = await page.evaluate(() =>
        Array.from(document.querySelectorAll('a[href]')).map(a => a.href).filter(h => h.startsWith('http'))
      );
      for (const href of links) {
        allUrls.add(href);
        if (isDenied(href)) continue;
        try {
          const u = new URL(href);
          for (const n of u.searchParams.keys()) {
            if (!isTracking(n)) addSurface({ url: href, method: 'GET', param: n, source: 'link' });
          }
        } catch {}
        if (inScope(href) && !seen.has(tmpl(href)) && depth + 1 <= MAX_DEPTH) {
          queue.push({ url: href, depth: depth + 1 });
        }
      }

      // click interactive elements (full selector set matching surface-mapper)
      let clicked = 0;
      const clickables = await page.evaluate(ENUM_CLICKABLES_EVAL);

      for (const el of clickables) {
        if (clicked >= MAX_CLICKS) break;
        const hay = `${el.text || ''} ${el.aria || ''} ${el.title || ''}`.toLowerCase();
        if (LOGOUT_RE.test(hay) || DELETE_RE.test(hay)) continue;
        try {
          await page.click(`[data-pw-idx='${el.idx}']`, { timeout: 3000 }).catch(() => {});
          clicked++;
          await page.waitForTimeout(300);
          await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => {});

          // re-harvest forms after each click (clicks reveal hidden forms/modals)
          const postClickForms = await page.evaluate(() => {
            return Array.from(document.forms).map(f => ({
              action: f.action, method: f.method || 'get',
              fields: Array.from(f.elements).filter(e => e.name).map(e => ({
                name: e.name, type: e.type || 'text',
              })),
            }));
          });
          for (const f of postClickForms) {
            const fm = (f.method || 'GET').toUpperCase();
            let fa; try { fa = new URL(f.action || url, url).href; } catch { fa = url; }
            if (isDenied(fa)) continue;
            for (const field of f.fields) {
              if (field.name) addSurface({ url: fa, method: fm, param: field.name, source: 'form' });
            }
          }

          const currentUrl = page.url();
          if (new URL(currentUrl).pathname !== new URL(url).pathname) {
            if (inScope(currentUrl) && !seen.has(tmpl(currentUrl))) {
              queue.unshift({ url: currentUrl, depth: depth + 1 });
            }
            await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
            // addInitScript re-arms OBS_JS automatically on navigation — no manual re-inject needed
            await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
            // re-enumerate clickables after navigating back (DOM may have changed)
            await page.evaluate(ENUM_CLICKABLES_EVAL).catch(() => {});
          }
        } catch {}
      }

      // let late-firing lazy chunks settle (matches IC's sleep(DELAY_MS) + settleNet)
      await page.waitForTimeout(DELAY_MS);
      await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});

      // harvest JS URLs from PerformanceObserver + retroactive scan
      const obsJsUrls = await page.evaluate(HARVEST_JS_EVAL).catch(() => []);
      for (const jsUrl of obsJsUrls) {
        externalJs.add(jsUrl);
        allUrls.add(jsUrl);
      }

      // harvest ALL resource URLs (not just JS) for allUrls
      const resourceUrls = await page.evaluate(() => {
        try { return performance.getEntriesByType('resource').map(e => e.name); } catch { return []; }
      }).catch(() => []);
      for (const ru of resourceUrls) allUrls.add(ru);

      // collect inline JS
      const inlineScripts = await page.evaluate(() =>
        Array.from(document.scripts).filter(s => !s.src && s.textContent.length > 20)
          .map((s, i) => ({ i, len: s.textContent.length, text: s.textContent.slice(0, 50000) }))
      );
      inlineJs.push(...inlineScripts.map(s => ({ page: url, ...s })));

      // save HTML
      const html = await page.content();
      writeFileSync(path.join(PAGESDIR, pageSlug(url) + '.html'), html);

      // own params
      try { const u = new URL(url); for (const n of u.searchParams.keys()) addSurface({ url, method: 'GET', param: n, source: 'link' }); } catch {}

      pageList.push(url);
      console.log(`[${pageList.length}/${MAX_PAGES}] d${depth} ${url}  (links:${links.length} clicks:${clicked} xhr:${traffic.length} +${externalJs.size}js obs:${obsJsUrls.length} inline:${inlineScripts.length})`);

    } catch (e) {
      failedPages.push({ url, reason: String(e.message || e).slice(0, 140) });
      pageList.push(url);
      console.log(`[${pageList.length}/${MAX_PAGES}] d${depth} ${url}  FAILED: ${(e.message || '').slice(0, 60)}`);
    }
  }

  // ── save storage (cookies at end of crawl) ──
  const cookies = await context.cookies();
  const storage = {
    cookies: cookies.map(c => ({
      name: c.name, value: c.value, domain: c.domain, path: c.path,
      secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite,
    })),
    capturedAt: new Date().toISOString(),
  };
  writeFileSync(path.join(OUTDIR, 'storage.json'), JSON.stringify(storage, null, 2));

  // ── download external JS (parallel, fast) ──
  const jsUrls = [...externalJs].filter(u => /\.m?js(\?|$)/i.test(u));
  console.log(`[pw-crawl] downloading ${jsUrls.length} external JS (parallel)...`);
  let jsOk = 0, jsFail = 0;
  await pool(jsUrls, 20, async (jsUrl) => {
    try {
      const r = await fetch(jsUrl, {
        headers: { 'User-Agent': contextOpts.userAgent },
        signal: AbortSignal.timeout(15000),
      });
      if (!r.ok) { jsFail++; return; }
      const text = await r.text();
      let name = createHash('md5').update(jsUrl).digest('hex').slice(0, 10) + '_' +
        path.basename(new URL(jsUrl).pathname).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 60);
      if (!/\.m?js$/i.test(name)) name += '.js';
      writeFileSync(path.join(JSDIR, name), text);
      jsOk++;

      // check for source map
      const mapMatch = text.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/);
      if (mapMatch) {
        try {
          const mapUrl = new URL(mapMatch[1], jsUrl).href;
          const mr = await fetch(mapUrl, { signal: AbortSignal.timeout(10000) });
          if (mr.ok) {
            const mapText = await mr.text();
            writeFileSync(path.join(MAPDIR, name + '.map'), mapText);
          }
        } catch {}
      }
    } catch { jsFail++; }
  });

  // ── save inline JS ──
  for (const s of inlineJs) {
    const name = `inline_${createHash('md5').update(s.text).digest('hex').slice(0, 10)}.js`;
    try { writeFileSync(path.join(JSDIR, name), s.text); } catch {}
  }

  // ── fetch wayback URLs ──
  let waybackLines = [];
  try {
    const wbUrl = `https://web.archive.org/cdx/search/cdx?url=*.${baseDomain(scopeHost)}/*&output=text&fl=original&collapse=urlkey&limit=500`;
    const r = await fetch(wbUrl, { signal: AbortSignal.timeout(15000) });
    if (r.ok) waybackLines = (await r.text()).split('\n').filter(l => l.trim());
  } catch {}
  if (waybackLines.length) writeFileSync(path.join(OUTDIR, 'wayback.txt'), waybackLines.join('\n'));

  // ── fetch robots.txt / sitemap ──
  try {
    const origin = new URL(seed).origin;
    const rr = await fetch(`${origin}/robots.txt`, { signal: AbortSignal.timeout(10000) });
    if (rr.ok) writeFileSync(path.join(SPECSDIR, 'robots.txt'), await rr.text());
  } catch {}

  // ── write surface-map.json ──
  const surfaceList = [...surfaces.values()];
  const tagged = surfaceList.filter(s => s.tags.length > 0);
  const surfaceMap = {
    target: seed,
    scope: SCOPE,
    role: ROLE,
    crawledAt: new Date().toISOString(),
    crawler: 'playwright',
    pages: pageList,
    failedPages,
    surfaces: surfaceList,
    notes,
    csrfInitUrls,
  };
  writeFileSync(path.join(OUTDIR, 'surface-map.json'), JSON.stringify(surfaceMap, null, 2));

  // ── write traffic.json ──
  writeFileSync(path.join(OUTDIR, 'traffic.json'), JSON.stringify(traffic, null, 2));

  // ── write urls.txt ──
  writeFileSync(path.join(OUTDIR, 'urls.txt'), [...allUrls].sort().join('\n'));

  await context.close();
  await browser.close();

  console.log(`\n[pw-crawl] DONE  → ${OUTDIR}`);
  console.log(`  pages      : ${pageList.length} crawled, ${failedPages.length} failed`);
  console.log(`  urls       : ${allUrls.size} unique    traffic: ${traffic.length} entries`);
  console.log(`  surfaces   : ${surfaceList.length} (${tagged.length} tagged)    notes: ${notes.length}`);
  console.log(`  javascript : ${jsOk} external (${jsFail} failed), ${inlineJs.length} inline, ${waybackLines.length} wayback`);
}

main().catch(e => {
  console.error(`[pw-crawl] FATAL: ${e.message}`);
  process.exit(1);
});
