#!/usr/bin/env node
/**
 * dnssec-walk.mjs — NSEC zone walking to enumerate all records in a DNSSEC-signed zone.
 * If the zone uses NSEC (not NSEC3), we can walk the entire zone deterministically.
 *
 * Uses DNS-over-HTTPS (Cloudflare/Google) so no special DNS libraries needed.
 *
 * Writes: deep-final/dnssec-subs.txt     (discovered names)
 *         deep-final/dnssec-walk.json     (walk metadata)
 *
 * Usage:  node recon/dnssec-walk.mjs --from <deep-final> --target domain.com [--max 2000] [--resolver cloudflare]
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const MAX = Number(opt('--max', 2000));
const RESOLVER = opt('--resolver', 'cloudflare');
if (!TARGET) { console.error('usage: node recon/dnssec-walk.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const DOH = RESOLVER === 'google'
  ? (name, type) => `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}&do=1`
  : (name, type) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;

const HEADERS = RESOLVER === 'google'
  ? { 'User-Agent': 'Mozilla/5.0' }
  : { 'Accept': 'application/dns-json', 'User-Agent': 'Mozilla/5.0' };

async function dohQuery(name, type) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const r = await fetch(DOH(name, type), { signal: ctl.signal, headers: HEADERS });
    clearTimeout(t);
    return r.ok ? r.json() : null;
  } catch { clearTimeout(t); return null; }
}

async function checkDNSSEC(zone) {
  const data = await dohQuery(zone, 'DNSKEY');
  if (!data) return { signed: false };
  const hasDNSKEY = data.Answer?.some(a => a.type === 48);
  if (!hasDNSKEY) return { signed: false };

  const nsecData = await dohQuery(`_nonexistent_test_xyz.${zone}`, 'A');
  const hasNSEC = nsecData?.Authority?.some(a => a.type === 47);
  const hasNSEC3 = nsecData?.Authority?.some(a => a.type === 50);
  return { signed: true, nsec: hasNSEC, nsec3: hasNSEC3 };
}

function parseNSECNextName(record) {
  if (!record?.data) return null;
  const parts = record.data.split(/\s+/);
  return parts[0]?.replace(/\.$/, '').toLowerCase() || null;
}

async function walkNSEC(zone) {
  const found = new Set();
  let current = zone;
  let iterations = 0;

  console.error(`[dnssec] walking NSEC chain from ${zone}…`);

  while (iterations < MAX) {
    iterations++;
    if (iterations % 50 === 0) process.stderr.write(`\r  walked ${iterations} records (${found.size} names)…`);

    const data = await dohQuery(current, 'NSEC');
    let nsecRecord = data?.Answer?.find(a => a.type === 47);

    if (!nsecRecord) {
      const nxData = await dohQuery(`_walk_${iterations}.${current === zone ? '' : current.replace(`.${zone}`, '') + '.'}${zone}`, 'A');
      nsecRecord = nxData?.Authority?.find(a => a.type === 47);
    }

    if (!nsecRecord) break;

    const nextName = parseNSECNextName(nsecRecord);
    if (!nextName) break;

    if (nsecRecord.name) {
      const name = nsecRecord.name.replace(/\.$/, '').toLowerCase();
      if (name.endsWith(zone)) found.add(name);
    }

    if (nextName.endsWith(zone) || nextName === zone) {
      found.add(nextName);
    }

    if (nextName === zone || nextName === current || found.has(nextName) && iterations > 10) break;
    current = nextName;

    await new Promise(ok => setTimeout(ok, 100));
  }
  process.stderr.write('\r' + ' '.repeat(60) + '\r');
  return { names: [...found], iterations };
}

async function walkNSEC3(zone) {
  console.error(`[dnssec] zone uses NSEC3 — trying common-name probing instead…`);
  const PROBES = [
    '_dmarc', '_domainkey', 'mail', 'mx', 'ns1', 'ns2', 'www', 'ftp',
    'api', 'dev', 'staging', 'test', 'admin', 'portal', 'app', 'cdn',
    'blog', 'shop', 'store', 'auth', 'sso', 'vpn', 'remote',
    'git', 'ci', 'jenkins', 'grafana', 'status', 'docs', 'wiki',
  ];

  const found = new Set();
  for (const probe of PROBES) {
    const name = `${probe}.${zone}`;
    const data = await dohQuery(name, 'A');
    if (data?.Answer?.length) found.add(name);
    const cname = await dohQuery(name, 'CNAME');
    if (cname?.Answer?.length) found.add(name);
    await new Promise(ok => setTimeout(ok, 50));
  }
  return { names: [...found], iterations: PROBES.length, method: 'nsec3-probe' };
}

async function main() {
  console.error(`[dnssec] checking DNSSEC for ${TARGET}…`);
  const status = await checkDNSSEC(TARGET);

  if (!status.signed) {
    console.log(`[dnssec-walk] ${TARGET} is NOT DNSSEC-signed — zone walk not possible`);
    writeFileSync(path.join(DIR, 'dnssec-walk.json'), JSON.stringify({ target: TARGET, signed: false }, null, 2));
    process.exit(0);
  }

  console.error(`  DNSSEC signed: yes · NSEC: ${status.nsec} · NSEC3: ${status.nsec3}`);

  let result;
  if (status.nsec) {
    result = await walkNSEC(TARGET);
  } else if (status.nsec3) {
    result = await walkNSEC3(TARGET);
  } else {
    console.log('[dnssec-walk] DNSSEC signed but no NSEC/NSEC3 found');
    writeFileSync(path.join(DIR, 'dnssec-walk.json'), JSON.stringify({ target: TARGET, signed: true, walkable: false }, null, 2));
    process.exit(0);
  }

  const subs = result.names.filter(n => n !== TARGET).sort();
  writeFileSync(path.join(DIR, 'dnssec-subs.txt'), subs.join('\n') + (subs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'dnssec-walk.json'), JSON.stringify({
    target: TARGET, ...status, method: result.method || 'nsec-walk',
    iterations: result.iterations, subsFound: subs.length,
  }, null, 2));

  console.log(`[dnssec-walk] ${status.nsec ? 'NSEC walk' : 'NSEC3 probe'} — ${subs.length} name(s) discovered in ${result.iterations} iterations`);
  for (const s of subs.slice(0, 30)) console.log(`    ${s}`);
}
main().catch(e => { console.error(`[dnssec-walk] fatal: ${e.message}`); process.exit(1); });
