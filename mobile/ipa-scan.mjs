#!/usr/bin/env node
/**
 * ipa-scan.mjs — iOS IPA static analysis (audit item 44, the iOS counterpart of apk-scan.mjs).
 *
 *   1. EXTRACT     — unzip the IPA (unzip → PowerShell Expand-Archive fallback), locate Payload/*.app
 *   2. INFO.PLIST  — XML or binary plist: bundle id, executable, URL schemes (CFBundleURLTypes),
 *                    ATS (NSAppTransportSecurity: arbitrary loads, exception domains), permissions (NS*UsageDescription)
 *   3. PROVISION   — embedded.mobileprovision: entitlements, associated domains (applinks:) → universal links
 *   4. BINARY      — Mach-O: encryption state (cryptid), frameworks, strings → URLs/endpoints/paths/secrets,
 *                    WebView / keychain / pasteboard / pinning / jailbreak-detection indicators
 *   5. FINGERPRINT — native Swift/ObjC · Flutter · React Native · Cordova/Capacitor · Unity · Xamarin
 *   6. OUTPUT      — out/<bundleId>/mobile-surface.json (same shape dispatch/analyze consume) + findings.json + checklist.md
 *
 * Usage:  node mobile/ipa-scan.mjs <app.ipa> [--out <dir>]
 * Notes:  an App-Store IPA has an ENCRYPTED main binary (cryptid=1) — strings are sparse; decrypt first
 *         (bagbak / frida-ios-dump on a jailbroken device) and re-run. No device needed for this script.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, statSync, rmSync, copyFileSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const ipa = argv.find(a => !a.startsWith('--') && /\.ipa$/i.test(a) && existsSync(a));
if (!ipa) { console.error('usage: node mobile/ipa-scan.mjs <app.ipa> [--out <dir>]'); process.exit(1); }
const log = (s, m) => console.log(`[${s}] ${m}`);

// ───────────── 1) extract ─────────────
const WORK = path.join(os.tmpdir(), `ipa-${process.pid}-${Date.now()}`); mkdirSync(WORK, { recursive: true });
let extracted = false;
try { execFileSync('unzip', ['-q', '-o', path.resolve(ipa), '-d', WORK], { stdio: 'ignore', timeout: 300000 }); extracted = true; } catch {}
if (!extracted) { try { const z = path.join(WORK, 'app.zip'); copyFileSync(ipa, z); execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', `Expand-Archive -LiteralPath '${z}' -DestinationPath '${WORK}' -Force`], { stdio: 'ignore', timeout: 300000 }); extracted = true; } catch {} }
if (!extracted) { console.error('[fatal] could not extract the IPA (need unzip or PowerShell Expand-Archive)'); process.exit(1); }
const payload = path.join(WORK, 'Payload');
const appDir = existsSync(payload) ? readdirSync(payload).map(d => path.join(payload, d)).find(d => /\.app$/i.test(d) && statSync(d).isDirectory()) : null;
if (!appDir) { console.error('[fatal] no Payload/*.app in the IPA'); process.exit(1); }
log('extract', `${path.basename(appDir)}`);

// ───────────── plist parsing (XML + binary) ─────────────
function parseBplist(buf) {
  if (buf.toString('latin1', 0, 6) !== 'bplist') return null;
  const trailer = buf.length - 32;
  const offSize = buf[trailer + 6], refSize = buf[trailer + 7];
  const numObjects = Number(buf.readBigUInt64BE(trailer + 8)), top = Number(buf.readBigUInt64BE(trailer + 16)), tableOff = Number(buf.readBigUInt64BE(trailer + 24));
  const rd = (pos, n) => { let v = 0; for (let i = 0; i < n; i++) v = v * 256 + buf[pos + i]; return v; };
  const offsets = []; for (let i = 0; i < numObjects; i++) offsets.push(rd(tableOff + i * offSize, offSize));
  const seen = new Set();
  function readLen(pos, lo) { if (lo < 15) return { len: lo, pos: pos + 1 }; const m = buf[pos + 1]; const n = 1 << (m & 0x0f); return { len: rd(pos + 2, n), pos: pos + 2 + n }; }
  function obj(i, depth = 0) {
    if (depth > 40 || i >= offsets.length) return null;
    const pos = offsets[i]; const b = buf[pos]; const hi = b >> 4, lo = b & 0x0f;
    switch (hi) {
      case 0x0: return lo === 8 ? false : lo === 9 ? true : null;
      case 0x1: { const n = 1 << lo; let v = 0n; for (let k = 0; k < n; k++) v = (v << 8n) + BigInt(buf[pos + 1 + k]); return Number(v); }
      case 0x2: return lo === 2 ? buf.readFloatBE(pos + 1) : buf.readDoubleBE(pos + 1);
      case 0x3: return new Date((buf.readDoubleBE(pos + 1) + 978307200) * 1000).toISOString();
      case 0x4: { const { len, pos: p } = readLen(pos, lo); return `<data:${len}b>`; }
      case 0x5: { const { len, pos: p } = readLen(pos, lo); return buf.toString('latin1', p, p + len); }
      case 0x6: { const { len, pos: p } = readLen(pos, lo); return buf.subarray(p, p + len * 2).swap16().toString('utf16le'); }
      case 0x8: return rd(pos + 1, lo + 1);   // uid
      case 0xa: { const { len, pos: p } = readLen(pos, lo); const arr = []; for (let k = 0; k < len; k++) arr.push(obj(rd(p + k * refSize, refSize), depth + 1)); return arr; }
      case 0xd: { const { len, pos: p } = readLen(pos, lo); const o = {}; for (let k = 0; k < len; k++) { const key = obj(rd(p + k * refSize, refSize), depth + 1); o[String(key)] = obj(rd(p + (len + k) * refSize, refSize), depth + 1); } return o; }
      default: return null;
    }
  }
  try { return obj(top); } catch { return null; }
}
function parseXmlPlist(txt) {
  // tiny recursive XML plist reader (enough for Info.plist / entitlements)
  const tokens = [...txt.matchAll(/<(\/?)(dict|array|key|string|integer|real|true|false|date|data)(?:\s[^>]*)?(\/?)>([^<]*)/g)];
  let i = 0;
  function node() {
    const t = tokens[i++]; if (!t) return undefined;
    const [, close, tag, selfClose, text] = t;
    if (close) return undefined;
    if (tag === 'true') return true; if (tag === 'false') return false;
    if (tag === 'string' || tag === 'date' || tag === 'data') return selfClose ? '' : text.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
    if (tag === 'integer' || tag === 'real') return Number(text);
    if (tag === 'dict') { const o = {}; while (i < tokens.length && !(tokens[i][1] && tokens[i][2] === 'dict')) { const k = tokens[i++]; if (!k || k[2] !== 'key') continue; o[k[4]] = node(); } i++; return o; }
    if (tag === 'array') { const a = []; while (i < tokens.length && !(tokens[i][1] && tokens[i][2] === 'array')) a.push(node()); i++; return a; }
    return undefined;
  }
  return node() ?? {};
}
function readPlist(file) { if (!existsSync(file)) return {}; const buf = readFileSync(file); const b = parseBplist(buf); if (b) return b; try { return parseXmlPlist(buf.toString('utf8')); } catch { return {}; } }

// ───────────── 2) Info.plist ─────────────
const info = readPlist(path.join(appDir, 'Info.plist'));
const bundleId = info.CFBundleIdentifier || path.basename(appDir, '.app');
const exe = info.CFBundleExecutable || path.basename(appDir, '.app');
const version = `${info.CFBundleShortVersionString || '?'} (${info.CFBundleVersion || '?'})`;
const schemes = []; for (const t of (info.CFBundleURLTypes || [])) for (const s of (t.CFBundleURLSchemes || [])) schemes.push({ scheme: s, role: t.CFBundleTypeRole || '', name: t.CFBundleURLName || '' });
const ats = info.NSAppTransportSecurity || {};
const permissions = Object.keys(info).filter(k => /UsageDescription$/.test(k)).map(k => ({ key: k, text: String(info[k]).slice(0, 120) }));
const queriesSchemes = info.LSApplicationQueriesSchemes || [];
log('plist', `${bundleId} v${version} · ${schemes.length} url scheme(s) · ATS arbitrary=${!!ats.NSAllowsArbitraryLoads} · ${permissions.length} permission(s)`);

// ───────────── 3) provisioning profile / entitlements ─────────────
let entitlements = {}, applinks = [], teamId = null, provisionKind = 'unknown';
const prov = path.join(appDir, 'embedded.mobileprovision');
if (existsSync(prov)) {
  const raw = readFileSync(prov).toString('latin1');
  const xml = raw.slice(raw.indexOf('<?xml'), raw.lastIndexOf('</plist>') + 8);
  try { const p = parseXmlPlist(xml); entitlements = p.Entitlements || {}; teamId = (p.TeamIdentifier || [])[0] || null; provisionKind = p.ProvisionsAllDevices ? 'enterprise' : (p.ProvisionedDevices || []).length ? 'development/adhoc' : 'appstore/distribution'; } catch {}
  applinks = (entitlements['com.apple.developer.associated-domains'] || []).filter(d => /^applinks:/i.test(d)).map(d => d.replace(/^applinks:/i, '').trim());
}
const archivedEnt = path.join(appDir, 'archived-expanded-entitlements.xcent'); if (!Object.keys(entitlements).length && existsSync(archivedEnt)) entitlements = readPlist(archivedEnt);
log('provision', `${provisionKind}${teamId ? ` · team ${teamId}` : ''} · ${applinks.length} applinks domain(s) · entitlements: ${Object.keys(entitlements).slice(0, 8).join(', ') || '—'}`);

// ───────────── 4) binary ─────────────
const binPath = path.join(appDir, exe);
let cryptid = null, archs = [];
function machoInfo(buf) {
  const out = { cryptid: null, archs: [] };
  const parseOne = (off) => {
    const magic = buf.readUInt32LE(off);
    const is64 = magic === 0xfeedfacf; if (!is64 && magic !== 0xfeedface) return;
    const cputype = buf.readInt32LE(off + 4); out.archs.push(cputype === 0x0100000c ? 'arm64' : cputype === 12 ? 'arm' : cputype === 0x01000007 ? 'x86_64' : String(cputype));
    const ncmds = buf.readUInt32LE(off + 16); let p = off + (is64 ? 32 : 28);
    for (let i = 0; i < ncmds && p + 8 <= buf.length; i++) { const cmd = buf.readUInt32LE(p), size = buf.readUInt32LE(p + 4); if (cmd === 0x21 || cmd === 0x2c) { out.cryptid = buf.readUInt32LE(p + 16); } if (!size) break; p += size; }
  };
  const magic = buf.readUInt32BE(0);
  if (magic === 0xcafebabe) { const n = buf.readUInt32BE(4); for (let i = 0; i < n; i++) { const off = buf.readUInt32BE(8 + i * 20 + 8); parseOne(off); } } else parseOne(0);
  return out;
}
let strings = [];
if (existsSync(binPath)) {
  const buf = readFileSync(binPath);
  try { const mi = machoInfo(buf); cryptid = mi.cryptid; archs = mi.archs; } catch {}
  const txt = buf.toString('latin1');
  const re = /[\x20-\x7e]{6,}/g; let m; while ((m = re.exec(txt)) && strings.length < 400000) strings.push(m[0]);
  log('binary', `${exe}: ${(buf.length / 1048576).toFixed(1)} MB · archs ${archs.join(',') || '?'} · encrypted=${cryptid === 1 ? 'YES (decrypt with bagbak/frida-ios-dump for full strings)' : cryptid === 0 ? 'no' : '?'} · ${strings.length} strings`);
} else log('binary', `executable ${exe} not found`);
// also mine bundled JS (React Native / Cordova) and plists/json in the app dir (bounded)
const extraText = [];
(function walk(d, depth) { if (depth > 4) return; for (const f of readdirSync(d)) { const p = path.join(d, f); let st; try { st = statSync(p); } catch { continue; } if (st.isDirectory()) { if (!/\.(lproj|car|momd|nib|storyboardc)$/i.test(f)) walk(p, depth + 1); } else if (/\.(js|jsbundle|json|html|plist|strings|txt|xml|yaml|yml|env)$/i.test(f) && st.size < 8 * 1048576 && extraText.length < 60) { try { const b = readFileSync(p); const t = f.endsWith('.plist') ? JSON.stringify(readPlist(p)) : b.toString('utf8'); extraText.push({ file: path.relative(appDir, p), text: t }); } catch {} } } })(appDir, 0);
const frameworks = existsSync(path.join(appDir, 'Frameworks')) ? readdirSync(path.join(appDir, 'Frameworks')) : [];
const allText = strings.join('\n') + '\n' + extraText.map(x => x.text).join('\n');

// fingerprint
const fw = frameworks.join(' ');
const framework = /Flutter\.framework|App\.framework/.test(fw) || /libflutter|flutter_assets/i.test(allText) ? 'flutter'
  : /main\.jsbundle|React Native|RCTBridge|hermes/i.test(allText) || extraText.some(x => /main\.jsbundle$/.test(x.file)) ? 'react-native'
  : /UnityFramework/.test(fw) ? 'unity' : /Xamarin|libmonosgen|Mono\.Android/i.test(fw + allText) ? 'xamarin'
  : extraText.some(x => /^(www|public)\/index\.html$/i.test(x.file)) || /cordova\.js|capacitor/i.test(allText) ? 'cordova/capacitor'
  : /libswiftCore|_swift_|Swift\./.test(fw + allText) ? 'native-swift' : 'native-objc';

// strings → surface
const urls = new Set(), paths = new Set(); const NOISE = /apple\.com|googleapis\.com|google-analytics|crashlytics|firebaseio\.com\/?$|facebook\.com|w3\.org|schemas\.|cocoapods|github\.com\/[^\/]+\/[^\/]+$|swift\.org|example\.com|localhost/i;
for (const m of allText.matchAll(/https?:\/\/[A-Za-z0-9.\-_]+(?::\d+)?(?:\/[^\s"'<>\\)\]}]*)?/g)) { const u = m[0].replace(/[.,;)]+$/, ''); if (u.length < 200 && !NOISE.test(u)) urls.add(u); }
for (const m of allText.matchAll(/(?:^|[\s"'`])(\/(?:api|v\d+|rest|graphql|auth|oauth|user|users|account|accounts|internal|mobile|app|me|wallet|payment|kyc|transfer|order)\/[A-Za-z0-9_\-\/{}.:%]{1,120})/g)) paths.add(m[1]);
const hostCount = new Map(); for (const u of urls) { try { const h = new URL(u).hostname; hostCount.set(h, (hostCount.get(h) || 0) + 1); } catch {} }
const topHosts = [...hostCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(x => x[0]);
const apiBase = topHosts.find(h => /api|mobile|app|gateway|backend/i.test(h)) || topHosts[0] || null;
const endpoints = [];
for (const u of urls) endpoints.push({ url: u, method: 'GET', source: 'strings' });
for (const p of paths) endpoints.push({ url: apiBase ? `https://${apiBase}${p}` : p, path: p, method: /\/(login|register|signup|transfer|send|withdraw|verify|otp|upload|create|update|delete)/i.test(p) ? 'POST' : 'GET', source: 'strings-path' });

// secrets
const SECRET_RES = [
  { t: 'aws-access-key', c: 'high', re: /AKIA[0-9A-Z]{16}/g }, { t: 'google-api-key', c: 'medium', re: /AIza[0-9A-Za-z_\-]{35}/g },
  { t: 'firebase-db', c: 'medium', re: /https?:\/\/[\w-]+\.firebaseio\.com/g }, { t: 'slack-token', c: 'high', re: /xox[baprs]-[0-9A-Za-z\-]{10,}/g },
  { t: 'stripe-live', c: 'high', re: /sk_live_[0-9a-zA-Z]{20,}/g }, { t: 'stripe-pub', c: 'low', re: /pk_live_[0-9a-zA-Z]{20,}/g }, { t: 'github-token', c: 'high', re: /gh[pousr]_[0-9A-Za-z]{30,}/g },
  { t: 'sendgrid', c: 'high', re: /SG\.[\w\-]{20,}\.[\w\-]{20,}/g }, { t: 'twilio-sid', c: 'medium', re: /AC[0-9a-f]{32}/g }, { t: 'private-key', c: 'high', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
  { t: 'jwt', c: 'medium', re: /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g }, { t: 'sentry-dsn', c: 'low', re: /https:\/\/[0-9a-f]{16,}@[\w.\-]+\/\d+/g },
  { t: 'generic-secret', c: 'low', re: /(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|password)["']?\s*[:=]\s*["']([^"'\s]{10,60})["']/gi },
];
const mask = (v) => v.length <= 10 ? '****' : `${v.slice(0, 4)}…${v.slice(-4)} (len ${v.length})`;
const secrets = []; const seenSec = new Set();
for (const { t, c, re } of SECRET_RES) { re.lastIndex = 0; let m; while ((m = re.exec(allText)) && secrets.length < 200) { const v = m[1] || m[0]; if (/^(test|example|xxx|your)/i.test(v) || seenSec.has(v)) continue; seenSec.add(v); secrets.push({ type: t, name: t, value: v, masked: mask(v), confidence: c }); } }

// indicators
const has = (re) => re.test(allText);
const webviews = []; if (has(/WKWebView/)) webviews.push({ class: 'WKWebView', jsInterface: has(/WKScriptMessageHandler|addScriptMessageHandler/), fileAccess: has(/allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs/), evalJs: has(/evaluateJavaScript/) }); if (has(/UIWebView/)) webviews.push({ class: 'UIWebView (deprecated)', jsInterface: has(/stringByEvaluatingJavaScript/), fileAccess: true });
const indicators = {
  pinning: has(/TrustKit|pinnedCertificates|SSLPinning|AFSecurityPolicy|SecTrustEvaluate|kTSKPublicKeyHashes/),
  jailbreakDetection: has(/\/Applications\/Cydia\.app|cydia|jailbroken|\/bin\/bash|apt\.sauriks|frida|substrate/i),
  keychain: has(/kSecAttrAccessible|SecItemAdd|KeychainAccess|kSecClassGenericPassword/),
  keychainWeakAccessibility: has(/kSecAttrAccessibleAlways|kSecAttrAccessibleAlwaysThisDeviceOnly/),
  userDefaultsTokens: has(/NSUserDefaults[\s\S]{0,80}(token|password|secret|jwt)/i),
  pasteboard: has(/UIPasteboard/),
  biometrics: has(/LAContext|evaluatePolicy|kSecAccessControlBiometry/),
  localAuthOnlyClientSide: has(/LAContext/) && !has(/kSecAccessControlBiometry/),
  customUrlOpen: has(/openURL|handleOpenURL|application:openURL/),
  universalLinks: applinks.length > 0,
  insecureRandom: has(/\barc4random\b|\brand\(\)|srand\(/),
  logging: has(/NSLog\(|os_log|print\(/),
};
const atsFindings = [];
if (ats.NSAllowsArbitraryLoads === true) atsFindings.push({ key: 'NSAllowsArbitraryLoads', label: 'ATS disabled globally', note: 'App may use cleartext HTTP / invalid TLS anywhere — look for http:// endpoints and MITM-able traffic.', severity: 'medium' });
if (ats.NSAllowsArbitraryLoadsInWebContent === true) atsFindings.push({ key: 'NSAllowsArbitraryLoadsInWebContent', label: 'ATS disabled for web content', note: 'WebViews may load cleartext — JS injection via MITM into WKWebView.', severity: 'low' });
for (const [dom, cfg] of Object.entries(ats.NSExceptionDomains || {})) if (cfg && (cfg.NSExceptionAllowsInsecureHTTPLoads || cfg.NSTemporaryExceptionAllowsInsecureHTTPLoads)) atsFindings.push({ key: `NSExceptionDomains.${dom}`, label: `cleartext allowed for ${dom}`, note: 'Insecure HTTP permitted for this domain (+subdomains if NSIncludesSubdomains).', severity: 'medium' });

// ───────────── 6) output ─────────────
const OUTDIR = path.resolve(opt('--out', path.join('out', bundleId))); mkdirSync(OUTDIR, { recursive: true });
const components = [...schemes.map(s => ({ type: 'url-scheme', name: s.scheme, component: `${s.scheme}://`, class: 'ios-urlscheme', exported: true, role: s.role })), ...(indicators.customUrlOpen ? [{ type: 'url-handler', name: 'application:openURL:', component: 'openURL handler', class: 'ios-deeplink', exported: true }] : [])];
const deeplinks = [...schemes.map(s => ({ scheme: s.scheme, uri: `${s.scheme}://`, verified: null, kind: 'custom-scheme' })), ...applinks.map(h => ({ scheme: 'https', host: h, uri: `https://${h}/`, verified: 'apple-app-site-association (fetch https://' + h + '/.well-known/apple-app-site-association)', kind: 'universal-link' }))];
const surface = {
  platform: 'ios', bundleId, package: bundleId, executable: exe, version, framework, archs, encrypted: cryptid === 1, provisionKind, teamId,
  ipa: path.basename(ipa), scannedAt: new Date().toISOString(),
  protection: { pinning: indicators.pinning, jailbreakDetection: indicators.jailbreakDetection, atsArbitraryLoads: !!ats.NSAllowsArbitraryLoads },
  components, exported_components: components, deeplinks, deep_links: deeplinks, queriesSchemes,
  permissions, entitlements: Object.keys(entitlements), applinks, frameworks,
  endpoints: endpoints.slice(0, 600), hosts: topHosts, apiBase,
  webviews, transport: atsFindings, indicators,
  secrets: secrets.map(s => ({ type: s.type, name: s.name, value: s.value, masked: s.masked, confidence: s.confidence, verified: false })),
};
writeFileSync(path.join(OUTDIR, 'mobile-surface.json'), JSON.stringify(surface, null, 2));
const findings = [
  ...atsFindings.map(a => ({ id: a.key, class: 'ios-transport', severity: a.severity, title: a.label, detail: a.note })),
  ...(cryptid === 1 ? [{ id: 'encrypted', class: 'info', severity: 'info', title: 'Main binary is App-Store encrypted', detail: 'Decrypt (bagbak / frida-ios-dump) and re-run for full string coverage.' }] : []),
  ...(indicators.keychainWeakAccessibility ? [{ id: 'keychain-always', class: 'ios-keychain', severity: 'low', title: 'Keychain items use kSecAttrAccessibleAlways*', detail: 'Readable from backups / locked device — check what is stored.' }] : []),
  ...(indicators.userDefaultsTokens ? [{ id: 'userdefaults-token', class: 'ios-storage', severity: 'medium', title: 'Token-like values near NSUserDefaults', detail: 'Secrets in the plist-backed defaults are world-readable on a jailbroken device and in backups.' }] : []),
  ...(!indicators.pinning ? [{ id: 'no-pinning', class: 'ios-transport', severity: 'info', title: 'No certificate pinning indicators', detail: 'MITM with the system CA will work — good for the dynamic rig, note for the report.' }] : []),
  ...(webviews.some(w => w.jsInterface) ? [{ id: 'wkwebview-bridge', class: 'ios-webview', severity: 'medium', title: 'WKWebView with a script-message bridge', detail: 'Find which URLs load in it (deep links? remote?) — a bridge reachable from attacker content = native code reach.' }] : []),
  ...(schemes.length ? [{ id: 'url-schemes', class: 'ios-urlscheme', severity: 'info', title: `${schemes.length} custom URL scheme(s): ${schemes.map(s => s.scheme).join(', ')}`, detail: 'Any app can invoke these — test every parameter the handler reads (open redirect to WebView, auth-token hijack, path traversal).' }] : []),
  ...(secrets.filter(s => s.confidence === 'high').map(s => ({ id: `secret-${s.type}`, class: 'source-leak', severity: 'high', title: `${s.type} in binary/bundle`, detail: s.masked }))),
];
writeFileSync(path.join(OUTDIR, 'findings.json'), JSON.stringify(findings, null, 2));
const ck = [`# ${bundleId} — iOS static checklist (IOS-ST)`, '', ...components.map(c => `- [ ] ${c.type} ${c.component} — Result: `), ...deeplinks.filter(d => d.kind === 'universal-link').map(d => `- [ ] universal link ${d.uri} (verify AASA) — Result: `), ...atsFindings.map(a => `- [ ] ATS ${a.key} — Result: `), ...webviews.map(w => `- [ ] WebView ${w.class}${w.jsInterface ? ' +bridge' : ''} — Result: `), `- [ ] keychain/defaults storage review — Result: `, `- [ ] ${endpoints.length} endpoint(s) → feed mobile-surface.json to the web pipeline (copy to out/<host>/) — Result: `];
writeFileSync(path.join(OUTDIR, 'checklist.md'), ck.join('\n') + '\n');
writeFileSync(path.join(OUTDIR, 'ipa-urls.txt'), [...urls].sort().join('\n') + '\n');
try { rmSync(WORK, { recursive: true, force: true }); } catch {}

console.log(`\n[ipa-scan] ${bundleId} (${framework}) → ${OUTDIR}`);
console.log(`  schemes ${schemes.length} · applinks ${applinks.length} · endpoints ${endpoints.length} (hosts: ${topHosts.slice(0, 5).join(', ') || '—'}) · secrets ${secrets.length} · webviews ${webviews.length} · ATS findings ${atsFindings.length}`);
console.log(`  pinning=${indicators.pinning} jailbreakDetection=${indicators.jailbreakDetection} keychain=${indicators.keychain} encrypted=${cryptid === 1}`);
console.log(`  files: mobile-surface.json · findings.json · checklist.md · ipa-urls.txt`);
console.log(`  next:  copy mobile-surface.json into out/<api-host>/ then node core/hunt.mjs "https://<api-host>/"  (MOBILE_DYNAMIC=1 for the runtime capture stage)`);
