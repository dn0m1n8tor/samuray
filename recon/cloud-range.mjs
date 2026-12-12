#!/usr/bin/env node
/**
 * cloud-range.mjs — Scan cloud provider IP ranges for the target's TLS certificates.
 * Downloads AWS/Azure/GCP public IP ranges, samples IPs, checks TLS certs for target domains.
 *
 * Writes: deep-final/cloud-range-subs.txt  (discovered hostnames from cloud certs)
 *         deep-final/cloud-range.json      (structured results)
 *
 * Usage:  node recon/cloud-range.mjs --from <deep-final> --target domain.com [--sample 200] [--concurrency 20]
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { connect as tlsConnect } from 'node:tls';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const SAMPLE_PER_PROVIDER = Number(opt('--sample', 200));
const CONC = Number(opt('--concurrency', 20));
if (!TARGET) { console.error('usage: node recon/cloud-range.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const baseDomain = TARGET.replace(/^www\./, '');
const domainKeyword = baseDomain.split('.')[0].toLowerCase();

async function fetchJSON(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 30000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0' } });
    clearTimeout(t);
    return r.ok ? r.json() : null;
  } catch { clearTimeout(t); return null; }
}

function cidrToSampleIPs(cidr, max) {
  const [base, bits] = cidr.split('/');
  const mask = parseInt(bits, 10);
  if (mask < 16 || mask > 30) return [];
  const parts = base.split('.').map(Number);
  if (parts.length !== 4) return [];
  const start = (parts[0] << 24 | parts[1] << 16 | parts[2] << 8 | parts[3]) >>> 0;
  const count = 1 << (32 - mask);
  const step = Math.max(1, Math.floor(count / max));
  const ips = [];
  for (let i = 1; i < count - 1 && ips.length < max; i += step) {
    const ip = start + i;
    ips.push(`${(ip >>> 24) & 255}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`);
  }
  return ips;
}

async function getAWSRanges() {
  console.error('[cloud-range] fetching AWS IP ranges…');
  const data = await fetchJSON('https://ip-ranges.amazonaws.com/ip-ranges.json');
  if (!data?.prefixes) return [];
  const webPrefixes = data.prefixes.filter(p => ['AMAZON', 'EC2', 'CLOUDFRONT', 'S3', 'GLOBALACCELERATOR'].includes(p.service));
  const sampled = [];
  for (const p of webPrefixes) {
    sampled.push(...cidrToSampleIPs(p.prefix, 1));
  }
  return shuffleAndSlice(sampled, SAMPLE_PER_PROVIDER).map(ip => ({ ip, provider: 'aws' }));
}

async function getAzureRanges() {
  console.error('[cloud-range] fetching Azure IP ranges…');
  const data = await fetchJSON('https://azservicetags.azurewebsites.net/');
  if (!data) return [];
  const sampled = [];
  const values = Array.isArray(data.values) ? data.values : (data.value || []);
  for (const svc of values.slice(0, 50)) {
    const prefixes = svc.properties?.addressPrefixes || [];
    for (const p of prefixes) {
      if (!p.includes(':')) sampled.push(...cidrToSampleIPs(p, 1));
    }
  }
  return shuffleAndSlice(sampled, SAMPLE_PER_PROVIDER).map(ip => ({ ip, provider: 'azure' }));
}

async function getGCPRanges() {
  console.error('[cloud-range] fetching GCP IP ranges…');
  const data = await fetchJSON('https://www.gstatic.com/ipranges/cloud.json');
  if (!data?.prefixes) return [];
  const sampled = [];
  for (const p of data.prefixes) {
    if (p.ipv4Prefix) sampled.push(...cidrToSampleIPs(p.ipv4Prefix, 1));
  }
  return shuffleAndSlice(sampled, SAMPLE_PER_PROVIDER).map(ip => ({ ip, provider: 'gcp' }));
}

function shuffleAndSlice(arr, max) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr.slice(0, max);
}

function extractSANs(ip, timeout = 3000) {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(null), timeout);
    try {
      const sock = tlsConnect(443, ip, { rejectUnauthorized: false, timeout }, () => {
        clearTimeout(t);
        const cert = sock.getPeerCertificate();
        sock.destroy();
        const sans = new Set();
        if (cert.subject?.CN) sans.add(cert.subject.CN);
        if (cert.subjectaltname) {
          for (const entry of cert.subjectaltname.split(',')) {
            const m = entry.trim().match(/^DNS:(.+)/i);
            if (m) sans.add(m[1].toLowerCase());
          }
        }
        resolve([...sans]);
      });
      sock.on('error', () => { clearTimeout(t); resolve(null); });
      sock.on('timeout', () => { sock.destroy(); clearTimeout(t); resolve(null); });
    } catch { clearTimeout(t); resolve(null); }
  });
}

async function main() {
  const [awsIPs, azureIPs, gcpIPs] = await Promise.all([getAWSRanges(), getAzureRanges(), getGCPRanges()]);
  const allIPs = [...awsIPs, ...azureIPs, ...gcpIPs];
  console.error(`[cloud-range] scanning ${allIPs.length} cloud IPs for ${baseDomain} certs (AWS:${awsIPs.length} Azure:${azureIPs.length} GCP:${gcpIPs.length})…`);

  const found = new Set();
  const hits = [];
  const queue = [...allIPs];
  let done = 0;

  async function worker() {
    while (queue.length) {
      const { ip, provider } = queue.shift();
      done++;
      if (done % 50 === 0) process.stderr.write(`\r  ${done}/${allIPs.length} (${found.size} match)…`);
      const sans = await extractSANs(ip);
      if (!sans) continue;
      const matching = sans.filter(s => s.includes(domainKeyword) && !s.startsWith('*'));
      if (matching.length) {
        for (const s of matching) found.add(s);
        hits.push({ ip, provider, sans: matching });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  const subs = [...found].sort();
  writeFileSync(path.join(DIR, 'cloud-range-subs.txt'), subs.join('\n') + (subs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'cloud-range.json'), JSON.stringify({
    target: TARGET, ipsScanned: allIPs.length, hits: hits.length, subsFound: subs.length,
    byProvider: { aws: awsIPs.length, azure: azureIPs.length, gcp: gcpIPs.length },
    results: hits,
  }, null, 2));

  console.log(`[cloud-range] ${allIPs.length} cloud IPs scanned → ${subs.length} subdomain(s) from ${hits.length} cert hit(s)`);
  for (const s of subs.slice(0, 20)) console.log(`    ${s}`);
}
main().catch(e => { console.error(`[cloud-range] fatal: ${e.message}`); process.exit(1); });
