#!/usr/bin/env node
/**
 * auto-login.mjs — Playwright-based session refresh. Replays a recorded login flow
 * (login-flow.json) or auto-detects a simple form login to capture a fresh session.
 *
 * Supports any login flow: password-only, multi-step, OTP (TOTP/command/file).
 * Set up login-flow.json once per engagement; auto-login replays it whenever
 * a session expires.
 *
 * OTP methods (configure in creds.env or login-flow.json):
 *   - TOTP:    OTP_SECRET=<base32 secret>  — computes the 6-digit code (RFC 6238)
 *   - Command: OTP_CMD=<shell command>      — runs a command, reads stdout for the code
 *   - File:    OTP_FILE=<path>              — polls a file for the code (manual paste or external tool)
 *
 * Reads  out/_creds/login-flow.json   (if exists — recorded login steps)
 *        creds.env                     (LOGIN_URL, ROLE_<name>=email:password, OTP_*)
 * Writes out/_creds/session-<role>.json
 * Exit   0 = success · 1 = failure
 *
 * Usage: node auth/auto-login.mjs <role>
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { execSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import path from 'node:path';
import { chromium } from 'playwright';
import { sessionPath } from '../lib/session.mjs';

const roleArg = process.argv[2];
if (!roleArg) { console.error('usage: node auth/auto-login.mjs <role>'); process.exit(1); }

const OUTROOT = process.env.OUTROOT || 'out';
const CREDS = process.env.CREDS || path.resolve('creds.env');
const CREDS_DIR = path.join(OUTROOT, '_creds');
mkdirSync(CREDS_DIR, { recursive: true });
const LOGIN_HOST_HINT = process.env.TARGET || process.env.LOGIN_URL || "";
let SESSION_FILE = path.join(CREDS_DIR, `session-${roleArg}.json`);   // re-keyed by eTLD+1 once creds.env is parsed (item 36)
const FLOW_FILE = path.join(CREDS_DIR, 'login-flow.json');

// ── parse creds.env ──
const env = {};
if (existsSync(CREDS)) {
  for (const raw of readFileSync(CREDS, 'utf8').split(/\r?\n/)) {
    const l = raw.trim(); if (!l || l.startsWith('#')) continue;
    const m = l.match(/^([A-Za-z0-9_]+)\s*=\s*(.*)$/); if (!m) continue;
    env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
}

const roleKey = Object.keys(env).find(k => k.toLowerCase() === `role_${roleArg}`.toLowerCase());
if (!roleKey) { console.error(`[auto-login] no ROLE_${roleArg} in creds.env`); process.exit(1); }
const credVal = env[roleKey];
const sep = credVal.indexOf(':');
const email = sep >= 0 ? credVal.slice(0, sep) : credVal;
const password = sep >= 0 ? credVal.slice(sep + 1) : '';
const LOGIN_URL = env.LOGIN_URL || '';
{ const keyHost = process.env.TARGET || LOGIN_URL || env.AUTH_CHECK_URL || ''; if (keyHost) SESSION_FILE = sessionPath(roleArg, OUTROOT, keyHost); }

// ── TOTP computation (RFC 6238) ──
function computeTotp(secret, digits = 6, period = 30) {
  const base32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = secret.replace(/[\s=-]/g, '').toUpperCase();
  let bits = '';
  for (const c of cleaned) { const v = base32.indexOf(c); if (v >= 0) bits += v.toString(2).padStart(5, '0'); }
  const key = Buffer.from((bits.match(/.{8}/g) || []).map(b => parseInt(b, 2)));
  const counter = Math.floor(Date.now() / 1000 / period);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter & 0xFFFFFFFF, 4);
  const hmac = createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24 | hmac[offset + 1] << 16 | hmac[offset + 2] << 8 | hmac[offset + 3]) % (10 ** digits);
  return code.toString().padStart(digits, '0');
}

// ── OTP resolver ──
async function resolveOtp(config = {}) {
  const otpSecret = config.otpSecret || env.OTP_SECRET;
  const otpCmd = config.otpCmd || env.OTP_CMD;
  const otpFile = config.otpFile || env.OTP_FILE;
  const pattern = new RegExp(config.otpPattern || env.OTP_PATTERN || '\\b(\\d{4,8})\\b');

  if (otpSecret) {
    const code = computeTotp(otpSecret, config.otpDigits || 6);
    console.log(`[auto-login] TOTP code computed`);
    return code;
  }
  if (otpCmd) {
    try {
      const raw = execSync(otpCmd, { encoding: 'utf8', timeout: 30000 }).trim();
      const m = raw.match(pattern);
      console.log(`[auto-login] OTP from command: ${m ? 'found' : 'not found in output'}`);
      return m ? (m[1] || m[0]) : raw.slice(0, 10);
    } catch (e) { console.error(`[auto-login] OTP_CMD failed: ${e.message}`); return null; }
  }
  if (otpFile) {
    const maxWait = (config.otpWaitSeconds || 60) * 1000;
    const poll = (config.otpPollMs || 3000);
    const start = Date.now();
    let lastMtime = 0;
    try { lastMtime = existsSync(otpFile) ? statSync(otpFile).mtimeMs : 0; } catch {}
    console.log(`[auto-login] waiting for OTP in ${otpFile} (${maxWait / 1000}s timeout)...`);
    while (Date.now() - start < maxWait) {
      try {
        if (existsSync(otpFile) && statSync(otpFile).mtimeMs > lastMtime) {
          const raw = readFileSync(otpFile, 'utf8').trim();
          if (raw) {
            const m = raw.match(pattern);
            return m ? (m[1] || m[0]) : raw.slice(0, 10);
          }
        }
      } catch {}
      await new Promise(ok => setTimeout(ok, poll));
    }
    console.error('[auto-login] OTP_FILE timeout — no code received');
    return null;
  }
  if (process.stdin.isTTY || !process.env.HUNT_AUTO) {
    console.log('[auto-login] Enter OTP code (check your email/phone):');
    const code = await new Promise((resolve) => {
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      rl.question('  OTP> ', (ans) => { rl.close(); resolve(ans.trim()); });
    });
    if (code) {
      const m = code.match(pattern);
      return m ? (m[1] || m[0]) : code.slice(0, 10);
    }
    console.error('[auto-login] no OTP code entered');
    return null;
  }
  console.error('[auto-login] no OTP method configured (set OTP_SECRET, OTP_CMD, or OTP_FILE in creds.env)');
  return null;
}

// ── template substitution ──
function sub(str) {
  if (!str) return str;
  return str
    .replace(/\{\{email\}\}/gi, email)
    .replace(/\{\{password\}\}/gi, password)
    .replace(/\{\{user\}\}/gi, email)
    .replace(/\{\{loginUrl\}\}/gi, LOGIN_URL)
    .replace(/\{\{role\}\}/gi, roleArg);
}

// ── step executor ──
async function executeSteps(page, context, steps, flow) {
  let otpCode = null;
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    const action = step.action;
    console.log(`[auto-login] step ${i + 1}/${steps.length}: ${action}${step.selector ? ' → ' + step.selector : ''}`);
    try {
      switch (action) {
        case 'navigate':
          await page.goto(sub(step.url), { waitUntil: 'domcontentloaded', timeout: step.timeout || 20000 });
          await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
          break;

        case 'fill': {
          const sel = sub(step.selector);
          await page.waitForSelector(sel, { timeout: step.timeout || 10000 });
          let val = step.credential === 'email' || step.credential === 'user' ? email
            : step.credential === 'password' ? password
            : step.credential === 'otp' ? (otpCode || await resolveOtp(flow))
            : sub(step.value || '');
          if (step.credential === 'otp' && !otpCode) otpCode = val;
          await page.fill(sel, val || '');
          break;
        }

        case 'click':
          await page.waitForSelector(sub(step.selector), { timeout: step.timeout || 10000 });
          await page.click(sub(step.selector));
          break;

        case 'wait':
          await page.waitForTimeout(step.ms || 2000);
          break;

        case 'wait-for':
          await page.waitForSelector(sub(step.selector), { timeout: step.timeout || 15000 });
          break;

        case 'wait-navigation':
          await page.waitForLoadState('networkidle', { timeout: step.timeout || 15000 }).catch(() => {});
          break;

        case 'otp': {
          otpCode = await resolveOtp(flow);
          if (!otpCode) { console.error('[auto-login] could not obtain OTP'); return false; }
          if (step.fillSelector) {
            await page.waitForSelector(sub(step.fillSelector), { timeout: step.timeout || 10000 });
            await page.fill(sub(step.fillSelector), otpCode);
          }
          break;
        }

        case 'select':
          await page.waitForSelector(sub(step.selector), { timeout: step.timeout || 10000 });
          await page.selectOption(sub(step.selector), sub(step.value));
          break;

        case 'press':
          await page.keyboard.press(step.key || 'Enter');
          break;

        case 'assert-logged-in': {
          const url = page.url();
          const loginPattern = step.pattern || '/login|/sign-?in|/sso|/auth';
          if (new RegExp(loginPattern, 'i').test(url)) {
            console.error(`[auto-login] assert-logged-in failed — still on: ${url}`);
            return false;
          }
          break;
        }

        case 'assert-url': {
          const url = page.url();
          if (step.contains && !url.includes(sub(step.contains))) {
            console.error(`[auto-login] assert-url failed — expected "${step.contains}" in ${url}`);
            return false;
          }
          if (step.notContains && url.includes(sub(step.notContains))) {
            console.error(`[auto-login] assert-url failed — unexpected "${step.notContains}" in ${url}`);
            return false;
          }
          break;
        }

        default:
          console.error(`[auto-login] unknown step action: ${action}`);
      }
    } catch (e) {
      console.error(`[auto-login] step ${i + 1} (${action}) failed: ${String(e.message || e).slice(0, 120)}`);
      return false;
    }
  }
  return true;
}

// ── basic form auto-detect (fallback when no login-flow.json) ──
function buildBasicSteps() {
  if (!LOGIN_URL) return null;
  return [
    { action: 'navigate', url: '{{loginUrl}}' },
    { action: 'fill', selector: 'input[type="email"], input[name="email"], input[name="username"], input[name="user"], input[name="login"], input[type="text"]:first-of-type', credential: 'email' },
    { action: 'click', selector: 'button[type="submit"], input[type="submit"], button:has-text("Sign in"), button:has-text("Log in"), button:has-text("Next"), button:has-text("Continue")' },
    { action: 'wait', ms: 2000 },
    { action: 'fill', selector: 'input[type="password"]', credential: 'password' },
    { action: 'click', selector: 'button[type="submit"], input[type="submit"], button:has-text("Sign in"), button:has-text("Log in")' },
    { action: 'wait-navigation', timeout: 10000 },
    { action: 'assert-logged-in' },
  ];
}

// ── main ──
async function main() {
  let flow = null;
  if (existsSync(FLOW_FILE)) {
    try { flow = JSON.parse(readFileSync(FLOW_FILE, 'utf8')); } catch (e) {
      console.error(`[auto-login] bad login-flow.json: ${e.message}`);
      process.exit(1);
    }
  }

  let steps = flow && Array.isArray(flow.steps) ? flow.steps : buildBasicSteps();
  if (!steps) {
    console.error('[auto-login] no login-flow.json and no LOGIN_URL — cannot auto-login');
    process.exit(1);
  }

  // if flow has OTP steps but basic auto-detect doesn't, inject OTP step if OTP is configured
  const hasOtpStep = steps.some(s => s.action === 'otp' || s.credential === 'otp');
  const otpConfigured = env.OTP_SECRET || env.OTP_CMD || env.OTP_FILE || (flow && (flow.otpSecret || flow.otpCmd || flow.otpFile));
  if (!hasOtpStep && otpConfigured && !flow) {
    steps.push(
      { action: 'otp', fillSelector: 'input[name="otp"], input[name="code"], input[name="token"], input[type="tel"], input[inputmode="numeric"]' },
      { action: 'click', selector: 'button[type="submit"], input[type="submit"]' },
      { action: 'wait-navigation', timeout: 10000 },
      { action: 'assert-logged-in' },
    );
  }

  console.log(`[auto-login] role=${roleArg}  steps=${steps.length}  flow=${flow ? 'login-flow.json' : 'auto-detect'}  otp=${otpConfigured ? 'configured' : 'none'}`);

  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    userAgent: process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36',
    viewport: { width: 1280, height: 720 },
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();

  const ok = await executeSteps(page, context, steps, flow || {});

  if (ok) {
    const state = await context.storageState();
    writeFileSync(SESSION_FILE, JSON.stringify({
      cookies: state.cookies.map(c => ({
        name: c.name, value: c.value, domain: c.domain, path: c.path,
        secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite,
        expires: c.expires,
      })),
      origins: state.origins || [],
      capturedAt: new Date().toISOString(),
      via: 'auto-login',
      role: roleArg,
    }, null, 2));
    console.log(`[auto-login] SUCCESS — saved session to ${SESSION_FILE} (${state.cookies.length} cookies)`);
  } else {
    console.error(`[auto-login] FAILED — could not complete login for role '${roleArg}'`);
  }

  await context.close();
  await browser.close();
  process.exitCode = ok ? 0 : 1;
}

main().catch(e => {
  console.error(`[auto-login] fatal: ${String(e.message || e).slice(0, 200)}`);
  process.exitCode = 1;
});
