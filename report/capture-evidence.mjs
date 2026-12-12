#!/usr/bin/env node
/**
 * capture-evidence.mjs — take a REAL screenshot of a finding's proof, in-browser, as a role.
 *
 * Strategy: Playwright first (portable, headless), Interceptor fallback (if Playwright unavailable).
 * Injects the role's saved cookies, navigates to the proving URL, waits for it to settle, and
 * captures a genuine full-page screenshot to out/<host>/evidence/<fid>.png.
 *
 * HONESTY: this captures the live rendered state at test time. It never fabricates, stages, or
 * edits an image. If capture fails, NO file is written and the report must fall back to the
 * verbatim request/response (never a placeholder/fake image).
 *
 * Usage:  AUTHORIZED=1 node report/capture-evidence.mjs out/<host> <fid> <METHOD> <url> [role]
 *         AUTHORIZED=1 node report/capture-evidence.mjs out/<host> <fid> --steps <steps.json> [role]
 *
 * Steps mode: takes a JSON file with an array of step objects:
 *   [{"url":"https://...","desc":"Login page"},{"url":"https://...","desc":"Access admin panel"}]
 * Each step gets its own screenshot: evidence/<fid>-step-01.png, evidence/<fid>-step-02.png, ...
 *
 * Env:    INTERCEPTOR_BIN, GROUP(sm), DELAY_MS(800), EVIDENCE_ENGINE(auto|playwright|interceptor)
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync, mkdirSync, readdirSync, renameSync, statSync } from 'node:fs';
import path from 'node:path';
import { findSessionFile } from '../lib/session.mjs';

const DELAY_MS = Number(process.env.DELAY_MS || 800);
const ENGINE = (process.env.EVIDENCE_ENGINE || 'auto').toLowerCase();
const argv = process.argv.slice(2);
const outArg = argv[0];
const fid = argv[1];
const stepsMode = argv[2] === '--steps';
let methodArg, url, role, stepsFile;
if (stepsMode) {
  stepsFile = argv[3];
  role = argv[4];
  methodArg = 'GET';
} else {
  methodArg = argv[2];
  url = argv[3];
  role = argv[4];
}
if (!outArg || !fid || (!stepsMode && (!methodArg || !url))) { console.error('usage: AUTHORIZED=1 node report/capture-evidence.mjs out/<host> <fid> <METHOD> <url> [role]\n       AUTHORIZED=1 node report/capture-evidence.mjs out/<host> <fid> --steps <steps.json> [role]'); process.exit(1); }
const method = (methodArg || 'GET').toUpperCase();
if (process.env.AUTHORIZED !== '1') { console.error('refused: set AUTHORIZED=1 (authorized targets only)'); process.exit(4); }

const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(outArg);
if (!existsSync(path.join(DIR, 'roles')) && !existsSync(path.join(DIR, 'report.json'))) DIR = path.resolve(OUTROOT, outArg);
const EVID = path.join(DIR, 'evidence');
mkdirSync(EVID, { recursive: true });

function loadSession() {
  if (!role) return null;
  const capFile = findSessionFile(role, OUTROOT, (() => { try { return new URL(process.argv[5] || '').hostname; } catch { return ''; } })()) || path.join(path.resolve(OUTROOT), '_creds', `session-${role}.json`);
  const stFile = path.join(DIR, 'roles', role, 'storage.json');
  const sessFile = existsSync(capFile) ? capFile : existsSync(stFile) ? stFile : null;
  if (!sessFile) return null;
  try { return JSON.parse(readFileSync(sessFile, 'utf8')); } catch { return null; }
}

// ── Playwright engine ──
async function capturePlaywright() {
  let chromium;
  try { ({ chromium } = await import('playwright')); } catch {
    console.error('[evidence] playwright not available — falling back');
    return null;
  }
  const session = loadSession();
  const dest = path.join(EVID, fid + '.png');

  const browser = await chromium.launch({ headless: true });
  try {
    const contextOpts = {
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36',
      viewport: { width: 1280, height: 720 },
      ignoreHTTPSErrors: true,
    };
    if (session) contextOpts.storageState = { cookies: session.cookies || [], origins: session.origins || [] };
    const context = await browser.newContext(contextOpts);
    const page = await context.newPage();

    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20000 });
    await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {});
    await page.waitForTimeout(DELAY_MS);

    await page.screenshot({ path: dest, fullPage: true });
    await context.close();

    const injected = session ? (session.cookies || []).length : 0;
    return { fid, saved: `evidence/${fid}.png`, via: 'playwright', role: role || '(current session)', cookiesInjected: injected, method, url };
  } catch (e) {
    console.error(`[evidence] playwright capture failed: ${String(e.message || e).slice(0, 150)}`);
    return null;
  } finally {
    await browser.close();
  }
}

// ── Interceptor engine (fallback) ──
function captureInterceptor() {
  const BIN = process.env.INTERCEPTOR_BIN || 'C:\\Users\\YOUR-USERNAME\\AppData\\Local\\Programs\\Interceptor\\interceptor.exe';
  const GROUP = process.env.GROUP || 'sm';
  if (!existsSync(BIN)) {
    console.error(`[evidence] interceptor not found at ${BIN}`);
    return null;
  }

  const icRaw = (args, opts = {}) => { try { execFileSync(BIN, [...args, '--group', GROUP], { stdio: 'ignore', timeout: 45000, ...opts }); return true; } catch { return false; } };
  const sleep = (ms) => { const u = Date.now() + ms; while (Date.now() < u) {} };

  let injected = 0;
  const session = loadSession();
  if (session) {
    for (const c of (session.cookies || [])) {
      const json = JSON.stringify({ name: c.name, value: c.value, domain: c.domain, path: c.path || '/', secure: !!c.secure, httpOnly: !!c.httpOnly });
      if (icRaw(['cookies', 'set', json])) injected++;
    }
  }

  icRaw(['open', url]); icRaw(['navigate', url]); icRaw(['wait-stable']); sleep(DELAY_MS);

  const before = new Set(readdirSync(EVID));
  const ok = icRaw(['screenshot', '--save', '--format', 'png'], { cwd: EVID });
  sleep(300);
  const imgs = readdirSync(EVID).filter(f => !before.has(f) && /\.(png|jpe?g|webp)$/i.test(f));
  if (ok && imgs.length) {
    const newest = imgs.map(f => ({ f, t: statSync(path.join(EVID, f)).mtimeMs })).sort((a, b) => b.t - a.t)[0].f;
    const dest = path.join(EVID, fid + '.png');
    try { renameSync(path.join(EVID, newest), dest); } catch {}
    return { fid, saved: `evidence/${fid}.png`, via: 'interceptor', role: role || '(current session)', cookiesInjected: injected, method, url };
  }
  return null;
}

// ── multi-step Playwright capture ──
async function captureSteps(stepsJson) {
  let steps;
  try { steps = JSON.parse(readFileSync(stepsJson, 'utf8')); } catch (e) {
    console.error(`[evidence] failed to read steps file: ${e.message}`);
    return null;
  }
  if (!Array.isArray(steps) || !steps.length) { console.error('[evidence] steps file must be a non-empty JSON array'); return null; }

  let chromium;
  try { ({ chromium } = await import('playwright')); } catch {
    console.error('[evidence] playwright not available for steps mode');
    return null;
  }
  const session = loadSession();
  const browser = await chromium.launch({ headless: true });
  const results = [];
  try {
    const contextOpts = {
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36',
      viewport: { width: 1280, height: 720 },
      ignoreHTTPSErrors: true,
    };
    if (session) contextOpts.storageState = { cookies: session.cookies || [], origins: session.origins || [] };
    const context = await browser.newContext(contextOpts);
    const page = await context.newPage();

    for (let i = 0; i < steps.length; i++) {
      const step = steps[i];
      const stepNum = String(i + 1).padStart(2, '0');
      const dest = path.join(EVID, `${fid}-step-${stepNum}.png`);
      try {
        if (step.url) {
          await page.goto(step.url, { waitUntil: 'domcontentloaded', timeout: 20000 });
          await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {});
        }
        if (step.click) await page.click(step.click, { timeout: 5000 }).catch(() => {});
        if (step.fill) {
          for (const [sel, val] of Object.entries(step.fill)) {
            await page.fill(sel, val, { timeout: 5000 }).catch(() => {});
          }
        }
        if (step.wait) await page.waitForTimeout(Number(step.wait));
        await page.waitForTimeout(DELAY_MS);
        await page.screenshot({ path: dest, fullPage: step.fullPage || false });
        results.push({ step: i + 1, desc: step.desc || `Step ${i + 1}`, saved: `evidence/${fid}-step-${stepNum}.png` });
        console.error(`  ✓ step ${i + 1}: ${step.desc || step.url || 'action'}`);
      } catch (e) {
        console.error(`  ✗ step ${i + 1} failed: ${String(e.message).slice(0, 100)}`);
        results.push({ step: i + 1, desc: step.desc || `Step ${i + 1}`, saved: null, error: e.message });
      }
    }
    await context.close();
  } finally {
    await browser.close();
  }
  return { fid, mode: 'steps', steps: results, role: role || '(current session)' };
}

// ── main ──
async function main() {
  if (stepsMode) {
    if (!stepsFile) { console.error('[evidence] --steps requires a JSON file path'); process.exit(1); }
    const result = await captureSteps(stepsFile);
    if (result) {
      console.log(JSON.stringify(result, null, 2));
      const ok = result.steps.filter(s => s.saved).length;
      if (!ok) process.exit(5);
    } else {
      process.exit(5);
    }
    return;
  }

  let result = null;

  if (ENGINE === 'auto' || ENGINE === 'playwright') {
    console.error(`[evidence] trying playwright for ${fid}…`);
    result = await capturePlaywright();
  }

  if (!result && (ENGINE === 'auto' || ENGINE === 'interceptor')) {
    console.error(`[evidence] trying interceptor for ${fid}…`);
    result = captureInterceptor();
  }

  if (result) {
    result.note = method === 'GET'
      ? 'live render captured'
      : `NOTE: ${method} is a state-changing action — this screenshot shows the resulting/contextual page state, not the action itself; keep the verbatim request/response as the primary proof.`;
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(JSON.stringify({ fid, saved: null, role: role || '(current session)', method, url, error: 'screenshot failed (both playwright and interceptor) — attach NO image; fall back to verbatim request/response (never fabricate)' }, null, 2));
    process.exit(5);
  }
}

main().catch(e => {
  console.error(`[evidence] fatal: ${String(e.message || e).slice(0, 200)}`);
  process.exit(5);
});
