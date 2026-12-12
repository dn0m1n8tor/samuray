#!/usr/bin/env node
/**
 * mobile-corpus.mjs — carve the mobile-app reports out of the HackerOne dump and bucket them by
 * technique, so the mobile skills are grounded in what actually got triaged/paid.
 *
 * Reads  feeds/research/hackerone/reports.jsonl + reports-web.jsonl   (deduped by id)
 * Writes feeds/research/hackerone/by-skill/mobile-<bucket>.jsonl
 *        feeds/research/hackerone/digest/mobile-<bucket>.md          (same shape as the web digests)
 *        feeds/research/hackerone/digest/mobile-INDEX.md              (counts, platforms, top payouts)
 *
 * Usage:  node mobile/mobile-corpus.mjs [h1dir]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const H1 = process.argv[2] || 'feeds/research/hackerone';
if (!existsSync(path.join(H1, 'reports.jsonl'))) { console.error(`no ${H1}/reports.jsonl`); process.exit(1); }

// ---- 1. load + dedupe ------------------------------------------------------------------------
const seen = new Map();
for (const f of ['reports.jsonl', 'reports-web.jsonl']) {
  const p = path.join(H1, f);
  if (!existsSync(p)) continue;
  for (const ln of readFileSync(p, 'utf8').split(/\r?\n/)) {
    if (!ln.trim()) continue;
    try { const r = JSON.parse(ln); if (!seen.has(r.id)) seen.set(r.id, r); } catch { /* skip bad line */ }
  }
}
const all = [...seen.values()];

// ---- 2. is it a mobile-app report? -----------------------------------------------------------
const MOBILE = /\b(android|ios|iphone|ipad|apk|ipa|mobile apps?|play ?store|google play|testflight|deep ?links?|deeplinks?|app ?links?|universal links?|url schemes?|custom schemes?|content ?providers?|fileprovider|broadcast ?receivers?|broadcastreceiver|pendingintent|wkwebview|uiwebview|javascriptinterface|jailbr\w*|ssl pinning|certificate pinning|nsuserdefaults|shared ?preferences|logcat|smali|aidl|exported (activity|component|service|receiver)|embedded intent|face ?id|touch ?id|in-app browser|inappbrowser)\b/i;
// keyword hits that are NOT mobile apps (Cisco IOS, desktop clients, curl, web "activity" apps, …)
const EXCLUDE_ID = new Set([3534050, 1551591, 1087489, 1234760, 1379656, 1166766, 2778350,
  1781102, 1741430, 761329, 439912, 19210, 73276].flatMap(n => [n, String(n)]));
const EXCLUDE_RE = /\bcisco ios\b|\bios xe\b|\bios-xe\b|\bdesktop client\b|mobile\.\w+\.(com|sg|me)|mobile (site|version|browser user agents?)|mobile number|phone number/i;
// mobile-app reports the keywords miss
const INCLUDE_ID = new Set([57764, 175490, 55530, 3085742, 2212950].flatMap(n => [n, String(n)]));

const isMobile = (r) => {
  if (EXCLUDE_ID.has(r.id)) return false;
  if (INCLUDE_ID.has(r.id)) return true;
  const t = `${r.title}\n${r.summary || ''}`;
  if (!MOBILE.test(t)) return false;
  // "mobile number"/"mobile.x.com" alone is a web report
  if (EXCLUDE_RE.test(t) && !/\b(android|ios app|iphone|apk|webview|deep ?link)\b/i.test(t)) return false;
  return true;
};
const mobile = all.filter(isMobile);

// ---- 3. platform + technique buckets (first match wins, most specific first) -------------------
const platformOf = (t) => {
  const a = /\bandroid|\bapk\b|com\.[a-z0-9_.]+|logcat|content ?provider|fileprovider|broadcast|pendingintent|intent\b/i.test(t);
  const i = /\bios\b|iphone|ipad|wkwebview|uiwebview|testflight|face ?id|touch ?id|url scheme|keychain/i.test(t);
  return a && i ? 'both' : a ? 'android' : i ? 'ios' : 'unspecified';
};
const BUCKETS = [
  ['mobile-browser',  'Mobile browser / wallet-browser bugs (UXSS, address-bar spoofing, reader mode, CSP)', /\bbrave\b|metamask browser|address bar|url (eliding|spoof)|reader ?mode|private tab|fido u2f|playlist feature|safe ?browsing|phishing\/malware site blocking/i],
  ['mobile-local-auth', 'Local authentication bypass (app PIN / passcode / biometrics / lock screens)', /\bpin\b|passcode|biometric|face ?id|touch ?id|protection lock|lock bypass|warp lock|app lock|underage|re-authentication/i],
  ['mobile-ipc', 'Android IPC — exported components, intents, providers, receivers, PendingIntent', /exported|embedded intent|intent handling|intent redirect|content ?provider|contentprovider|broadcast|pendingintent|fragment injection|aidl|startactivity|third.party app|malicious app|installed (android )?app|any installed app/i],
  ['mobile-deeplink', 'Deep links / URL schemes / app links → token theft, CSRF, WebView loads, ATO', /deep ?links?|deeplinks?|url scheme|custom scheme|app ?links?|universal links?|monero:\/\/|oauth.*(intercept|code)|authorization code/i],
  ['mobile-webview', 'WebView — JS bridges, XSS/UXSS in app WebViews, file access, HTML rendering', /webview|javascript ?interface|js (bridge|interface)|xss|html (injection|rendering)|markup|lynxview|inappbrowser|in-app browser|content-security-policy/i],
  ['mobile-file-theft', 'File theft / path traversal / zip slip / arbitrary file write on device', /path traversal|directory traversal|zip|arbitrary file|protected files|private (application )?files|steal .*files|file write|cache corruption|\bdb\b|cache/i],
  ['mobile-tls', 'Transport — certificate validation, MITM, cleartext', /certificate|\btls\b|\bssl\b|mitm|man-in-the-middle|cleartext|public key is not properly verified/i],
  ['mobile-secrets', 'Hardcoded secrets / cloud config in the app binary (keys, buckets, Firebase, test builds)', /hardcoded|hard-coded|credential|api keys?|firebase|s3 bucket|aws bucket|cloud storage|test build|devbuilds|zombie endpoint|exposed .* in apk/i],
  ['mobile-data-storage', 'Data at rest / leakage — insecure storage, logs, keys not cleared, location/data to other apps', /storage|logs?\b|not clear|post deletion|leak|exposing|location|deserializ/i],
  ['mobile-backend', 'Backend bugs reached through the app — authz, session, 2FA, rate limits, account logic', /./],
];
const bucketOf = (r) => {
  const t = `${r.title}\n${r.summary || ''}`;
  for (const [key, , re] of BUCKETS) if (re.test(t)) return key;
  return 'mobile-backend';
};

const byBucket = new Map(BUCKETS.map(([k]) => [k, []]));
for (const r of mobile) {
  const t = `${r.title}\n${r.summary || ''}`;
  byBucket.get(bucketOf(r)).push({ ...r, platform: platformOf(t), bucket: bucketOf(r) });
}

// ---- 4. write jsonl + digests -----------------------------------------------------------------
const bySkill = path.join(H1, 'by-skill'), digest = path.join(H1, 'digest');
mkdirSync(bySkill, { recursive: true }); mkdirSync(digest, { recursive: true });
const SEV = { critical: 5, high: 4, medium: 3, low: 2, none: 1 };
const rank = (a, b) => (b.award || 0) - (a.award || 0) || (SEV[(b.severity || '').toLowerCase()] || 0) - (SEV[(a.severity || '').toLowerCase()] || 0);

const index = [];
for (const [key, label] of BUCKETS) {
  const rows = byBucket.get(key).sort(rank);
  writeFileSync(path.join(bySkill, `${key}.jsonl`), rows.map(r => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : ''));
  const md = [`# ${key} — ${rows.length} disclosed mobile reports`, '', `_${label}_`, ''];
  for (const r of rows) {
    md.push(`- [${r.title.trim()}](${r.url}) [${r.award ? '$' + r.award : '$?'}] [${r.severity || '?'}] [${r.platform}]`);
    if (r.summary) md.push(`  ${r.summary.trim()}`);
  }
  writeFileSync(path.join(digest, `${key}.md`), md.join('\n') + '\n');
  const plat = rows.reduce((m, r) => (m[r.platform] = (m[r.platform] || 0) + 1, m), {});
  const paid = rows.filter(r => r.award);
  index.push({ key, label, n: rows.length, plat, paid: paid.length, max: paid.length ? Math.max(...paid.map(r => r.award)) : 0 });
}

const total = mobile.length;
const plat = mobile.reduce((m, r) => { const p = platformOf(`${r.title}\n${r.summary || ''}`); m[p] = (m[p] || 0) + 1; return m; }, {});
const lines = [
  '# Mobile slice of the HackerOne corpus', '',
  `${total} of ${all.length} unique disclosed reports (${(100 * total / all.length).toFixed(1)}%) are about a mobile app.`,
  `Platforms: android ${plat.android || 0} · ios ${plat.ios || 0} · both ${plat.both || 0} · unspecified ${plat.unspecified || 0}.`, '',
  '| Bucket | Reports | Android | iOS | Both | Paid | Max $ | What |', '|---|---|---|---|---|---|---|---|',
  ...index.map(b => `| [${b.key}](${b.key}.md) | ${b.n} | ${b.plat.android || 0} | ${b.plat.ios || 0} | ${b.plat.both || 0} | ${b.paid} | ${b.max || '—'} | ${b.label} |`),
  '', 'Regenerate: `node mobile/mobile-corpus.mjs`. Each mobile skill cites the buckets it owns.',
];
writeFileSync(path.join(digest, 'mobile-INDEX.md'), lines.join('\n') + '\n');
console.log(lines.slice(2, 4 + index.length + 2).join('\n'));
