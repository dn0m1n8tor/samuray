#!/usr/bin/env node
/**
 * render-burp.mjs — render raw HTTP captures as Burp Suite-styled PNG screenshots.
 *
 * Takes the HTTP capture JSON files (from send-as.mjs --capture) and generates
 * professional Burp Repeater-style images for embedding in pentest reports.
 *
 * Reads:  out/<host>/evidence/http/*.json   (raw req/res pairs)
 *         out/<host>/report.json             (to map captures to finding IDs)
 * Writes: out/<host>/evidence/<fid>-burp-req.png
 *         out/<host>/evidence/<fid>-burp-res.png
 *
 * Usage:  node report/render-burp.mjs out/<host>
 * Env:    OUTROOT(out)
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node report/render-burp.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'report.json'))) DIR = path.resolve(OUTROOT, arg);
const RJ = path.join(DIR, 'report.json');
if (!existsSync(RJ)) { console.error(`no report.json in ${DIR}`); process.exit(1); }

const report = JSON.parse(readFileSync(RJ, 'utf8'));
const confirmed = report.confirmed || [];
const EVDIR = path.join(DIR, 'evidence');
const HTTPDIR = path.join(EVDIR, 'http');
mkdirSync(EVDIR, { recursive: true });

const fidOf = (f) => createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);
const esc = (s) => String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function findCapture(f) {
  if (!existsSync(HTTPDIR)) return null;
  try {
    for (const fn of readdirSync(HTTPDIR).filter(x => x.endsWith('.json'))) {
      const cap = JSON.parse(readFileSync(path.join(HTTPDIR, fn), 'utf8'));
      if (f.path && cap.url) {
        try { if (new URL(cap.url).pathname === f.path && cap.method === (f.method || 'GET')) return cap; } catch {}
      }
    }
  } catch {}
  return null;
}

function highlightHttp(raw, type) {
  if (!raw) return '';
  const lines = String(raw).split(/\r?\n/);
  let html = '';
  const first = lines[0] || '';
  if (type === 'request') {
    const m = first.match(/^(\w+)\s+(\S+)(\s+HTTP\/[\d.]+)?/);
    if (m) html += `<span style="color:#89b4fa;font-weight:bold">${esc(m[1])}</span> <span style="color:#a6e3a1">${esc(m[2])}</span>${m[3] ? ` <span style="color:#9399b2">${esc(m[3].trim())}</span>` : ''}\n`;
    else html += esc(first) + '\n';
  } else {
    const m = first.match(/^(HTTP\/[\d.]+)\s+(\d+)\s*(.*)/);
    if (m) {
      const col = m[2][0] === '2' ? '#a6e3a1' : m[2][0] === '3' ? '#89b4fa' : '#f38ba8';
      html += `<span style="color:#9399b2">${esc(m[1])}</span> <span style="color:${col};font-weight:bold">${esc(m[2])} ${esc(m[3])}</span>\n`;
    } else html += esc(first) + '\n';
  }
  let inBody = false;
  for (let i = 1; i < lines.length; i++) {
    const ln = lines[i];
    if (!inBody && ln.trim() === '') { inBody = true; html += '\n'; continue; }
    if (inBody) { html += esc(ln) + '\n'; continue; }
    const hm = ln.match(/^([A-Za-z][\w-]*):\s*(.*)/);
    if (hm) html += `<span style="color:#89b4fa">${esc(hm[1])}</span>: <span style="color:#bac2de">${esc(hm[2])}</span>\n`;
    else html += esc(ln) + '\n';
  }
  return html.replace(/\n$/, '');
}

function burpHtml(httpRaw, type, targetUrl) {
  const truncated = httpRaw.length > 5000 ? httpRaw.slice(0, 5000) + '\n[... truncated ...]' : httpRaw;
  const tabLabel = type === 'request' ? 'Request' : 'Response';
  const urlHost = (() => { try { return new URL(targetUrl).host; } catch { return ''; } })();
  return `<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { background: #1e1e2e; font-family: 'Segoe UI', system-ui, sans-serif; width: 920px; }
.header { background: #11111b; padding: 6px 14px; display: flex; align-items: center; gap: 12px; border-bottom: 1px solid #313244; }
.header-title { color: #cdd6f4; font-size: 13px; font-weight: 600; }
.header-host { color: #9399b2; font-size: 12px; }
.tabs { background: #181825; display: flex; border-bottom: 1px solid #313244; }
.tab { color: #6c7086; padding: 8px 18px; font-size: 12px; cursor: default; }
.tab.active { color: #cdd6f4; background: #1e1e2e; border-bottom: 2px solid #89b4fa; }
.tab.inactive { border-bottom: 2px solid transparent; }
.body { padding: 14px 18px; font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace; font-size: 12px; line-height: 1.55; color: #cdd6f4; white-space: pre-wrap; word-break: break-all; }
.footer { background: #11111b; padding: 4px 14px; border-top: 1px solid #313244; color: #585b70; font-size: 11px; display: flex; justify-content: space-between; }
</style></head><body>
<div class="header">
  <svg width="16" height="16" viewBox="0 0 16 16" fill="none"><circle cx="8" cy="8" r="7" stroke="#f38ba8" stroke-width="1.5"/><circle cx="8" cy="8" r="3" fill="#f38ba8"/></svg>
  <span class="header-title">Repeater</span>
  <span class="header-host">${esc(urlHost)}</span>
</div>
<div class="tabs">
  <span class="tab ${type === 'request' ? 'active' : 'inactive'}">Request</span>
  <span class="tab ${type === 'response' ? 'active' : 'inactive'}">Response</span>
</div>
<div class="body">${highlightHttp(truncated, type)}</div>
<div class="footer">
  <span>${esc(urlHost)}</span>
  <span>${type === 'response' ? `${truncated.split('\n').length} lines` : ''}</span>
</div>
</body></html>`;
}

async function renderWithPlaywright(htmlContent, outPath) {
  let chromium;
  try { ({ chromium } = await import('playwright')); } catch {
    console.error('[render-burp] playwright not available — install with: npm i playwright');
    return false;
  }
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({ viewport: { width: 920, height: 600 } });
    await page.setContent(htmlContent, { waitUntil: 'load' });
    const bodyHandle = await page.$('body');
    const box = await bodyHandle.boundingBox();
    await page.screenshot({ path: outPath, clip: { x: 0, y: 0, width: box.width, height: Math.min(box.height, 900) } });
    return true;
  } catch (e) {
    console.error(`[render-burp] screenshot failed: ${e.message}`);
    return false;
  } finally {
    await browser.close();
  }
}

import { execFileSync } from 'node:child_process';
const __here = path.dirname(fileURLToPath(import.meta.url));

async function main() {
  if (!existsSync(HTTPDIR)) { console.log('[render-burp] no evidence/http/ directory — nothing to render'); process.exit(0); }
  const MODE = process.env.BURP_EVIDENCE || 'auto'; // 'live' = real Burp only, 'rendered' = HTML only, 'auto' = live first
  let rendered = 0;
  for (const f of confirmed) {
    const fid = fidOf(f);
    const cap = findCapture(f);
    if (!cap) continue;
    const targetUrl = cap.url || '';
    // skip if real Burp screenshots already exist (captured by agent or capture-burp.mjs)
    const reqPath = path.join(EVDIR, `${fid}-burp-req.png`);
    const resPath = path.join(EVDIR, `${fid}-burp-res.png`);
    if (cap.request && !existsSync(reqPath)) {
      if (MODE === 'live') {
        console.log(`  ⚠ ${fid}-burp-req.png — skipped (BURP_EVIDENCE=live: use capture-burp.mjs or cursor agent to capture from real Burp)`);
      } else {
        const html = burpHtml(cap.request, 'request', targetUrl);
        if (await renderWithPlaywright(html, reqPath)) {
          console.log(`  ✓ ${fid}-burp-req.png (rendered)`);
          rendered++;
        }
      }
    }
    if (cap.response && !existsSync(resPath)) {
      if (MODE === 'live') {
        console.log(`  ⚠ ${fid}-burp-res.png — skipped (BURP_EVIDENCE=live: use capture-burp.mjs or cursor agent to capture from real Burp)`);
      } else {
        const resp = cap.response.length > 5000 ? cap.response.slice(0, 5000) + '\n[... truncated ...]' : cap.response;
        const html = burpHtml(resp, 'response', targetUrl);
        if (await renderWithPlaywright(html, resPath)) {
          console.log(`  ✓ ${fid}-burp-res.png (rendered)`);
          rendered++;
        }
      }
    }
    if (existsSync(reqPath)) console.log(`  ✓ ${fid}-burp-req.png (exists)`);
    if (existsSync(resPath)) console.log(`  ✓ ${fid}-burp-res.png (exists)`);
  }
  console.log(`[render-burp] ${rendered} screenshot(s) generated · mode: ${MODE}`);
  if (MODE !== 'rendered') {
    console.log(`  tip: for real Burp screenshots, use: node report/capture-burp.mjs out/<host> <fid> --request --response`);
    console.log(`  or set BURP_PROXY=127.0.0.1:8080 when running send-as.mjs, then screenshot Burp`);
  }
}

main().catch(e => { console.error(`[render-burp] fatal: ${e.message}`); process.exit(1); });
