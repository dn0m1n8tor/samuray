#!/usr/bin/env node
/**
 * cloud-enum.mjs — enumerate cloud storage buckets (S3, Azure Blob, GCP) for the target.
 * Generates permutations from the company/domain name and checks for existence + public access.
 *
 * Writes: deep-final/cloud-buckets.json   (found buckets with access info)
 *
 * Usage:  node recon/cloud-enum.mjs --from <deep-final> --target domain.com [--org "Company"] [--concurrency 15]
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const ORG = opt('--org', '');
const CONC = Number(opt('--concurrency', 15));
if (!TARGET) { console.error('usage: node recon/cloud-enum.mjs --from <deep-final> --target domain.com [--org "Company"]'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const base = TARGET.split('.')[0].toLowerCase();
const orgBase = ORG ? ORG.toLowerCase().replace(/[^a-z0-9]/g, '') : '';
const bases = [...new Set([base, orgBase, base.replace(/-/g, ''), `${base}app`, `${base}web`].filter(Boolean))];

const SUFFIXES = ['', '-dev', '-staging', '-stage', '-prod', '-production', '-test', '-testing', '-qa', '-uat',
  '-backup', '-backups', '-bak', '-data', '-assets', '-static', '-media', '-uploads', '-files', '-docs',
  '-internal', '-private', '-public', '-cdn', '-logs', '-db', '-database', '-config', '-infra',
  '-api', '-admin', '-portal', '-app', '-web', '-mobile', '-frontend', '-backend', '-ci', '-deploy',
  '-temp', '-tmp', '-old', '-archive', '-legacy', '-dr', '-reports', '-images', '-videos'];

function generateNames() {
  const names = new Set();
  for (const b of bases) {
    for (const s of SUFFIXES) {
      names.add(b + s);
      if (s) names.add(b + s.replace('-', ''));
    }
  }
  return [...names];
}

const PROVIDERS = [
  { name: 's3', urlFn: (n) => `https://${n}.s3.amazonaws.com/`, listSignal: /<ListBucketResult|<Error><Code>AccessDenied/ },
  { name: 'azure', urlFn: (n) => `https://${n}.blob.core.windows.net/?comp=list`, listSignal: /<EnumerationResults|BlobServiceProperties|AuthenticationFailed/ },
  { name: 'gcp', urlFn: (n) => `https://storage.googleapis.com/${n}/`, listSignal: /<ListBucketResult|AccessDenied|NoSuchBucket/ },
];

async function checkBucket(name, provider) {
  const url = provider.urlFn(name);
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 6000);
  try {
    const r = await fetch(url, { signal: ctl.signal, redirect: 'follow' });
    clearTimeout(t);
    const body = await r.text();
    if (r.status === 404) return null;
    const exists = r.status === 200 || r.status === 403 || r.status === 401;
    if (!exists) return null;
    const listable = r.status === 200 && provider.listSignal.test(body) && !body.includes('NoSuchBucket');
    const accessDenied = r.status === 403 || body.includes('AccessDenied') || body.includes('AuthenticationFailed');
    return {
      name, provider: provider.name, url: url.replace(/\?.*/, ''),
      status: r.status, exists: true,
      public: listable, accessDenied,
      snippet: body.slice(0, 300),
    };
  } catch { clearTimeout(t); return null; }
}

async function main() {
  const names = generateNames();
  console.error(`[cloud-enum] checking ${names.length} bucket names × ${PROVIDERS.length} providers (${names.length * PROVIDERS.length} total)…`);

  const results = [];
  const queue = [];
  for (const n of names) for (const p of PROVIDERS) queue.push({ n, p });
  let done = 0;

  async function worker() {
    while (queue.length) {
      const { n, p } = queue.shift();
      const r = await checkBucket(n, p);
      done++;
      if (done % 50 === 0) process.stderr.write(`\r  checking ${done}/${names.length * PROVIDERS.length}…`);
      if (r) results.push(r);
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  writeFileSync(path.join(DIR, 'cloud-buckets.json'), JSON.stringify(results, null, 2));

  const pub = results.filter(r => r.public);
  const priv = results.filter(r => r.accessDenied);
  console.log(`[cloud-enum] ${results.length} bucket(s) found: ${pub.length} PUBLIC · ${priv.length} private (exist but access denied)`);
  if (pub.length) {
    console.log(`  ⚠ PUBLIC buckets:`);
    for (const b of pub) console.log(`    ${b.provider}: ${b.name} → ${b.url}`);
  }
}
main().catch(e => { console.error(`[cloud-enum] fatal: ${e.message}`); process.exit(1); });
