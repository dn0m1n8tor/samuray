#!/usr/bin/env node
/**
 * mobile-dynamic-briefing.mjs — optional MOBILE-DYNAMIC stage (audit item 44). Writes the briefing for
 * the `mobile-dynamic-rig` agent: boot the emulator/device, unpin, MITM the app, exercise every
 * feature as each test account, and write the RUNTIME endpoints + sessions in the shape the web
 * pipeline consumes:
 *
 *   out/<host>/mobile-dynamic.json   { platform, package, capturedAt, endpoints:[{method,url,params,bodyParams,headers,role}], notes:[] }
 *   out/_creds/session-<role>@<etld+1>.json   (cookies/bearer the app obtained — reused by send-as / crawlers)
 *
 * analyze.mjs promotes in-scope runtime endpoints to normal surfaces (full coverage grid); dispatch
 * routes the rest to hunt-mobile-backend. Triggered by hunt.mjs when MOBILE_DYNAMIC=1 and a
 * mobile-surface.json exists for the host (static scan done first).
 *
 * Usage: node mobile/mobile-dynamic-briefing.mjs out/<host> [--package com.x.app] [--platform android|ios] [--apk path] [--ipa path]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node mobile/mobile-dynamic-briefing.mjs <out/<host>> [--package P] [--platform android|ios] [--apk f] [--ipa f]'); process.exit(1); }
const argv = process.argv.slice(3); const opt = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg); if (!existsSync(DIR)) DIR = path.resolve(OUTROOT, arg);
const rj = (p) => { try { return JSON.parse(readFileSync(path.join(DIR, p), 'utf8')); } catch { return null; } };
const ms = rj('mobile-surface.json') || {};
const platform = opt('--platform') || ms.platform || 'android';
const pkg = opt('--package') || ms.package || ms.bundleId || '(unknown — pass --package)';
const map = rj('surface-map.json') || {};
const target = map.target || `https://${path.basename(DIR)}/`;
const scope = map.scope || [new URL(target).hostname];
const roles = (() => { try { const f = process.env.CREDS || path.resolve('creds.env'); return readFileSync(f, 'utf8').split(/\r?\n/).map(l => (l.match(/^ROLE_([A-Za-z0-9_-]+)\s*=/) || [])[1]).filter(Boolean); } catch { return []; } })();
const endpoints = (ms.endpoints || []).slice(0, 40).map(e => `${e.method || 'GET'} ${e.url || e.path}`);
const BR = path.join(DIR, 'briefings'); mkdirSync(BR, { recursive: true });
const rel = path.relative(process.cwd(), DIR).replace(/\\/g, '/');
const out = path.join(DIR, 'mobile-dynamic.json').replace(/\\/g, '/');

const md = `# Mobile dynamic capture — ${pkg} (${platform}) → ${target}

> You are the **mobile-dynamic-rig** agent. Load the \`mobile-dynamic-rig\` skill (emulator/device, Frida,
> mitmproxy, unpinning). Goal: capture the app's REAL runtime API surface + the sessions it obtains, in the
> exact file shape below, so the web pipeline tests it with full coverage. No exploitation here.

## Inputs
- package / bundle: \`${pkg}\`${opt('--apk') ? ` · apk: \`${opt('--apk')}\`` : ''}${opt('--ipa') ? ` · ipa: \`${opt('--ipa')}\`` : ''}
- in-scope hosts: ${scope.join(', ')}  (capture everything the app talks to; off-scope hosts are recorded, never tested)
- test accounts (creds.env roles): ${roles.length ? roles.join(', ') : '(none — capture anonymous/registration flows only)'}
- static endpoints already known (${(ms.endpoints || []).length}): ${endpoints.slice(0, 15).join(' · ') || '—'}${endpoints.length > 15 ? ' …' : ''}

## Steps
1. Rig: boot the device/emulator, install the build, push frida-server, start mitmproxy with the system CA; unpin (\`frida/ssl-unpin.js\`), bypass root/JB checks if needed. Verify one HTTPS request shows in mitmproxy before continuing.
2. For EACH role (${roles.join(', ') || 'anonymous'}): log in inside the app, then exercise every screen/feature (profile, settings, money flows, uploads, invites, notifications, search, deep links from \`mobile-surface.json\`). Keep it benign — no destructive actions.
3. Export the flows (mitmproxy \`-w\` + \`mitmdump -nr … --set\` or the mitmweb export) and reduce to one entry per (method, url-template, role) with the parameter names (query + JSON/form body keys) and the auth headers (names only; values masked except the session cookie/bearer saved separately).
4. Save the sessions the app obtained: \`out/_creds/session-<role>@<etld+1>.json\` (Playwright storage-state shape: \`{cookies:[{name,value,domain,path,expires}], origins:[]}\`; a bearer token goes into \`origins[0].localStorage\` as \`{name:'Authorization', value:'Bearer …'}\`).
5. Write \`${out}\`:
\`\`\`json
{ "platform": "${platform}", "package": "${pkg}", "capturedAt": "<ISO8601>",
  "endpoints": [ { "method": "POST", "url": "https://api.example.com/v2/transfer", "params": ["currency"], "bodyParams": ["amount","to_account","note"], "headers": ["Authorization","X-Device-Id","X-Signature"], "role": "user", "feature": "send money" } ],
  "signing": { "present": true, "header": "X-Signature", "note": "HMAC over body; hook exposed via frida/signing-oracle.js (RPC) — see send-as.mjs --sign" },
  "notes": ["cert pinning via OkHttp (bypassed)", "refresh token in SharedPreferences (world-readable?)"] }
\`\`\`
6. Reply with one line: \`mobile-dynamic: <N> endpoints across <R> roles, sessions saved for <roles>\`.
If the rig cannot be brought up (no device, pinning unbypassable), write \`${path.join(DIR, 'briefings', '_mobile-dynamic.skip').replace(/\\/g, '/')}\` with the reason and stop — the pipeline continues on the static surface.
`;
writeFileSync(path.join(BR, '_mobile-dynamic.md'), md);
console.log(`[mobile-dynamic-briefing] ${rel}/briefings/_mobile-dynamic.md → agent writes ${rel}/mobile-dynamic.json`);
