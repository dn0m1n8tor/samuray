#!/usr/bin/env node
/**
 * github-dork.mjs — search GitHub for leaked secrets, internal URLs, and staging hosts
 * related to the target domain. Requires GITHUB_TOKEN env var.
 *
 * Reads:  scope.md or --target domain
 * Writes: deep-final/github-findings.json   (matches with file+context)
 *         deep-final/github-urls.txt         (URLs/hosts extracted from code)
 *         deep-final/github-secrets.json     (potential leaked secrets)
 *
 * Usage:  node recon/github-dork.mjs --from <deep-final> --target domain.com [--org "Company Name"]
 * Env:    GITHUB_TOKEN (required)
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const ORG = opt('--org', '');
const TOKEN = process.env.GITHUB_TOKEN || '';
if (!TARGET) { console.error('usage: node recon/github-dork.mjs --from <deep-final> --target domain.com [--org "Org"]'); process.exit(1); }
if (!TOKEN) { console.error('[github-dork] GITHUB_TOKEN required — create at https://github.com/settings/tokens (no scopes needed for public code search)'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const DORKS = [
  { label: 'domain-refs', query: `"${TARGET}"` },
  { label: 'api-keys', query: `"${TARGET}" (api_key OR apikey OR api-key OR access_key)` },
  { label: 'secrets', query: `"${TARGET}" (secret OR password OR token OR credential OR auth)` },
  { label: 'internal-urls', query: `"${TARGET}" (staging OR internal OR dev OR test OR admin OR localhost)` },
  { label: 'config-files', query: `"${TARGET}" filename:.env OR filename:.yml OR filename:.json OR filename:.xml OR filename:.conf` },
  { label: 'aws-keys', query: `"${TARGET}" (AKIA OR aws_access_key OR aws_secret)` },
  { label: 'private-keys', query: `"${TARGET}" "BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY"` },
  { label: 'jwt-secrets', query: `"${TARGET}" (jwt_secret OR JWT_SECRET OR jwt_key)` },
  { label: 'database', query: `"${TARGET}" (mongodb OR postgres OR mysql OR redis) (password OR uri OR connection)` },
];
if (ORG) {
  DORKS.push({ label: 'org-refs', query: `org:${ORG.replace(/\s+/g, '-')} (secret OR password OR token OR key)` });
  DORKS.push({ label: 'org-internal', query: `"${ORG}" (staging OR internal OR vpn OR admin)` });
}

const RATE_DELAY = 6000;
const sleep = (ms) => new Promise(ok => setTimeout(ok, ms));

async function searchGitHub(query) {
  const url = `https://api.github.com/search/code?q=${encodeURIComponent(query)}&per_page=30`;
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 20000);
  try {
    const r = await fetch(url, {
      signal: ctl.signal,
      headers: { 'Authorization': `token ${TOKEN}`, 'Accept': 'application/vnd.github.v3.text-match+json', 'User-Agent': 'security-research' },
    });
    clearTimeout(t);
    if (r.status === 403 || r.status === 429) {
      console.error('    rate limited — waiting 60s');
      await sleep(60000);
      return [];
    }
    if (!r.ok) { console.error(`    HTTP ${r.status}`); return []; }
    const data = await r.json();
    return (data.items || []).map(item => ({
      repo: item.repository?.full_name || '',
      file: item.path || '',
      url: item.html_url || '',
      score: item.score || 0,
      matches: (item.text_matches || []).map(m => m.fragment || '').filter(Boolean),
    }));
  } catch (e) { clearTimeout(t); console.error(`    error: ${e.message}`); return []; }
}

const URL_RE = /https?:\/\/[^\s"'<>\])}]+/g;
const SECRET_PATTERNS = [
  { type: 'aws-key', re: /AKIA[0-9A-Z]{16}/g },
  { type: 'generic-secret', re: /(?:secret|password|token|key|api.?key)\s*[:=]\s*['"]([^'"]{8,})['"]/gi },
  { type: 'jwt', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { type: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { type: 'connection-string', re: /(?:mongodb|postgres|mysql|redis):\/\/[^\s"']+/gi },
];

async function main() {
  console.error(`[github-dork] searching GitHub for ${TARGET}${ORG ? ` (org: ${ORG})` : ''}…`);
  const allFindings = [];
  const foundUrls = new Set();
  const foundSecrets = [];

  for (const dork of DORKS) {
    console.error(`  [${dork.label}] ${dork.query.slice(0, 80)}…`);
    const items = await searchGitHub(dork.query);
    for (const item of items) {
      allFindings.push({ ...item, dork: dork.label });
      const text = item.matches.join(' ');
      for (const m of text.matchAll(URL_RE)) {
        const u = m[0].replace(/[),;.']+$/, '');
        if (u.includes(TARGET) || u.includes('staging') || u.includes('internal')) foundUrls.add(u);
      }
      for (const { type, re } of SECRET_PATTERNS) {
        for (const sm of text.matchAll(re)) {
          foundSecrets.push({ type, match: sm[0].slice(0, 100), repo: item.repo, file: item.file, url: item.url });
        }
      }
    }
    console.error(`    ${items.length} results`);
    await sleep(RATE_DELAY);
  }

  const dedup = (arr, fn) => { const seen = new Set(); return arr.filter(x => { const k = fn(x); if (seen.has(k)) return false; seen.add(k); return true; }); };
  const uniqFindings = dedup(allFindings, f => `${f.repo}|${f.file}`);
  const uniqSecrets = dedup(foundSecrets, s => `${s.type}|${s.match}|${s.repo}`);

  writeFileSync(path.join(DIR, 'github-findings.json'), JSON.stringify(uniqFindings, null, 2));
  if (foundUrls.size) writeFileSync(path.join(DIR, 'github-urls.txt'), [...foundUrls].join('\n') + '\n');
  if (uniqSecrets.length) writeFileSync(path.join(DIR, 'github-secrets.json'), JSON.stringify(uniqSecrets, null, 2));

  console.log(`[github-dork] ${uniqFindings.length} findings · ${foundUrls.size} URLs · ${uniqSecrets.length} potential secrets`);
  if (uniqSecrets.length) console.log(`  ⚠ ${uniqSecrets.length} potential leaked secret(s) — verify manually!`);
}
main().catch(e => { console.error(`[github-dork] fatal: ${e.message}`); process.exit(1); });
