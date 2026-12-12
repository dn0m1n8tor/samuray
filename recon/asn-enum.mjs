#!/usr/bin/env node
/**
 * asn-enum.mjs — Discover subdomains via ASN IP range enumeration.
 * Combines techniques #1 (TLS SAN harvesting) and #3 (reverse DNS on ASN).
 *
 * Flow: target domain → ASN lookup → IP prefixes → sample IPs → PTR + TLS SAN extraction
 *
 * Reads:  (nothing, works from --target)
 * Writes: deep-final/asn-subs.txt        (discovered subdomains)
 *         deep-final/asn-enum.json        (structured results)
 *
 * Usage:  node recon/asn-enum.mjs --from <deep-final> --target domain.com [--sample 50] [--concurrency 15]
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { resolve4, reverse } from 'node:dns/promises';
import { connect as tlsConnect } from 'node:tls';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const SAMPLE = Number(opt('--sample', 50));
const CONC = Number(opt('--concurrency', 15));
if (!TARGET) { console.error('usage: node recon/asn-enum.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });
const baseDomain = TARGET.replace(/^www\./, '');

async function fetchJSON(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0' } });
    clearTimeout(t);
    return r.ok ? r.json() : null;
  } catch { clearTimeout(t); return null; }
}

async function findASNs() {
  const ips = await resolve4(baseDomain).catch(() => []);
  if (!ips.length) { console.error(`[asn] cannot resolve ${baseDomain}`); return []; }

  const asns = new Set();
  for (const ip of ips.slice(0, 3)) {
    const data = await fetchJSON(`https://api.bgpview.io/ip/${ip}`);
    if (data?.data?.prefixes) {
      for (const p of data.data.prefixes) {
        if (p.asn?.asn) asns.add(p.asn.asn);
      }
    }
  }

  const searchData = await fetchJSON(`https://api.bgpview.io/search?query_term=${encodeURIComponent(baseDomain.split('.')[0])}`);
  if (searchData?.data?.asns) {
    for (const a of searchData.data.asns) {
      if (a.asn) asns.add(a.asn);
    }
  }
  return [...asns];
}

async function getIPPrefixes(asn) {
  const data = await fetchJSON(`https://api.bgpview.io/asn/${asn}/prefixes`);
  if (!data?.data?.ipv4_prefixes) return [];
  return data.data.ipv4_prefixes.map(p => p.prefix).filter(Boolean);
}

function cidrToIPs(cidr, max) {
  const [base, bits] = cidr.split('/');
  const mask = parseInt(bits, 10);
  if (mask < 16) return [];
  const parts = base.split('.').map(Number);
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

function extractSANs(ip, timeout = 4000) {
  return new Promise((resolve) => {
    const t = setTimeout(() => { resolve([]); }, timeout);
    try {
      const sock = tlsConnect(443, ip, { rejectUnauthorized: false, servername: baseDomain, timeout }, () => {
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
      sock.on('error', () => { clearTimeout(t); resolve([]); });
      sock.on('timeout', () => { sock.destroy(); clearTimeout(t); resolve([]); });
    } catch { clearTimeout(t); resolve([]); }
  });
}

async function reverseDNS(ip) {
  try { return await reverse(ip); } catch { return []; }
}

async function main() {
  console.error(`[asn] finding ASNs for ${baseDomain}…`);
  const asns = await findASNs();
  if (!asns.length) { console.error('[asn] no ASNs found'); process.exit(0); }
  console.error(`  ASNs: ${asns.join(', ')}`);

  const allPrefixes = [];
  for (const asn of asns.slice(0, 5)) {
    await new Promise(ok => setTimeout(ok, 1000));
    const prefixes = await getIPPrefixes(asn);
    console.error(`  ASN ${asn}: ${prefixes.length} prefix(es)`);
    allPrefixes.push(...prefixes);
  }

  const sampleIPs = [];
  const perPrefix = Math.max(3, Math.floor(SAMPLE / Math.max(1, allPrefixes.length)));
  for (const prefix of allPrefixes) {
    sampleIPs.push(...cidrToIPs(prefix, perPrefix));
  }
  const uniqueIPs = [...new Set(sampleIPs)].slice(0, SAMPLE * 3);
  console.error(`[asn] sampling ${uniqueIPs.length} IPs for PTR + TLS SAN…`);

  const foundSubs = new Set();
  const results = { asns, prefixes: allPrefixes, ptrHits: [], sanHits: [], ipsScanned: uniqueIPs.length };
  const queue = [...uniqueIPs];
  let done = 0;

  async function worker() {
    while (queue.length) {
      const ip = queue.shift();
      done++;
      if (done % 20 === 0) process.stderr.write(`\r  ${done}/${uniqueIPs.length} (${foundSubs.size} subs)…`);

      const [ptrs, sans] = await Promise.all([reverseDNS(ip), extractSANs(ip)]);

      for (const ptr of ptrs) {
        const lc = ptr.toLowerCase().replace(/\.$/, '');
        if (lc.endsWith(baseDomain) || lc.endsWith(baseDomain.split('.').slice(-2).join('.'))) {
          foundSubs.add(lc);
          results.ptrHits.push({ ip, ptr: lc });
        }
      }
      for (const san of sans) {
        const lc = san.toLowerCase();
        if (lc.includes(baseDomain.split('.')[0]) && !lc.startsWith('*')) {
          foundSubs.add(lc);
          results.sanHits.push({ ip, san: lc });
        }
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  const subs = [...foundSubs].sort();
  writeFileSync(path.join(DIR, 'asn-subs.txt'), subs.join('\n') + (subs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'asn-enum.json'), JSON.stringify(results, null, 2));

  console.log(`[asn-enum] ${asns.length} ASN(s) · ${allPrefixes.length} prefix(es) · ${uniqueIPs.length} IPs sampled · ${subs.length} subdomain(s)`);
  console.log(`  PTR: ${results.ptrHits.length} · TLS SAN: ${results.sanHits.length}`);
  for (const s of subs.slice(0, 20)) console.log(`    ${s}`);
}
main().catch(e => { console.error(`[asn-enum] fatal: ${e.message}`); process.exit(1); });
