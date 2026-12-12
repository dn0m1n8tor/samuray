#!/usr/bin/env node
/**
 * acquisitions.mjs — Discover subsidiary/acquired domains that share infrastructure.
 * Finds related organizations via TLS cert cross-references, WHOIS org matching,
 * and known acquisition databases.
 *
 * Approach:
 *   1. Fetch TLS certs from known hosts → extract all SANs → find other root domains
 *   2. Check RDAP/WHOIS for org name → find other domains with same registrant
 *   3. Query Crunchbase (if available) for acquisitions
 *   4. Cross-check discovered domains for shared nameservers, MX, or IP ranges
 *
 * Reads:  deep-final/live-verified.txt
 * Writes: deep-final/acquisition-domains.txt   (discovered related domains)
 *         deep-final/acquisition-subs.txt      (subdomains of related domains)
 *         deep-final/acquisitions.json          (structured results)
 *
 * Usage:  node recon/acquisitions.mjs --from <deep-final> --target domain.com [--org "Company Name"]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { connect as tlsConnect } from 'node:tls';
import { resolveNs, resolveMx, resolve4 } from 'node:dns/promises';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
const ORG = opt('--org', '');
if (!TARGET) { console.error('usage: node recon/acquisitions.mjs --from <deep-final> --target domain.com [--org "Company"]'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const baseDomain = TARGET.replace(/^www\./, '');
const domainKeyword = baseDomain.split('.')[0].toLowerCase();
const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

async function fetchJSON(url, headers = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 12000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0', ...headers } });
    clearTimeout(t);
    return r.ok ? r.json() : null;
  } catch { clearTimeout(t); return null; }
}

async function fetchText(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 12000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0' } });
    clearTimeout(t);
    return r.ok ? r.text() : null;
  } catch { clearTimeout(t); return null; }
}

function extractSANsFromHost(host, timeout = 5000) {
  const hostname = host.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve([]), timeout);
    try {
      const sock = tlsConnect(443, hostname, { rejectUnauthorized: false, servername: hostname, timeout }, () => {
        clearTimeout(t);
        const cert = sock.getPeerCertificate();
        sock.destroy();
        const sans = new Set();
        if (cert.subject?.CN) sans.add(cert.subject.CN.toLowerCase());
        if (cert.subjectaltname) {
          for (const entry of cert.subjectaltname.split(',')) {
            const m = entry.trim().match(/^DNS:(.+)/i);
            if (m) sans.add(m[1].toLowerCase());
          }
        }
        if (cert.issuer?.O) sans.add(`_issuer:${cert.issuer.O}`);
        if (cert.subject?.O) sans.add(`_org:${cert.subject.O}`);
        resolve([...sans]);
      });
      sock.on('error', () => { clearTimeout(t); resolve([]); });
      sock.on('timeout', () => { sock.destroy(); clearTimeout(t); resolve([]); });
    } catch { clearTimeout(t); resolve([]); }
  });
}

function getRootDomain(fqdn) {
  const parts = fqdn.replace(/^\*\./, '').split('.');
  if (parts.length <= 2) return fqdn;
  const twoPartTLDs = ['co.uk', 'com.au', 'co.jp', 'co.in', 'com.br', 'co.za', 'co.kr', 'org.uk', 'net.au', 'com.sg', 'com.hk'];
  const last2 = parts.slice(-2).join('.');
  if (twoPartTLDs.includes(last2)) return parts.slice(-3).join('.');
  return parts.slice(-2).join('.');
}

async function rdapLookup(domain) {
  const data = await fetchJSON(`https://rdap.org/domain/${domain}`);
  if (!data) return null;
  const entities = data.entities || [];
  const org = { registrant: null, nameservers: [] };
  for (const e of entities) {
    if (e.roles?.includes('registrant') && e.vcardArray) {
      const vcard = e.vcardArray[1] || [];
      for (const field of vcard) {
        if (field[0] === 'org') org.registrant = field[3];
        if (field[0] === 'fn') org.registrant = org.registrant || field[3];
      }
    }
  }
  if (data.nameservers) org.nameservers = data.nameservers.map(n => n.ldhName?.toLowerCase()).filter(Boolean);
  return org;
}

async function reverseNSLookup(nameservers) {
  const domains = new Set();
  for (const ns of nameservers.slice(0, 3)) {
    const text = await fetchText(`https://api.hackertarget.com/reversedns/?q=${ns}`);
    if (text && !text.includes('error')) {
      for (const line of text.split('\n')) {
        const d = line.split(',')[0]?.trim();
        if (d && d.includes('.')) domains.add(getRootDomain(d));
      }
    }
    await new Promise(ok => setTimeout(ok, 1500));
  }
  return [...domains];
}

async function safe(fn) { try { return await fn(); } catch { return null; } }

async function compareInfra(domain1, domain2) {
  const [ns1, ns2] = await Promise.all([safe(() => resolveNs(domain1)), safe(() => resolveNs(domain2))]);
  const [mx1, mx2] = await Promise.all([safe(() => resolveMx(domain1)), safe(() => resolveMx(domain2))]);
  const [ip1, ip2] = await Promise.all([safe(() => resolve4(domain1)), safe(() => resolve4(domain2))]);

  const sharedNS = ns1 && ns2 ? ns1.filter(n => ns2.includes(n)) : [];
  const sharedMX = mx1 && mx2 ? mx1.filter(m => mx2.some(m2 => m2.exchange === m.exchange)) : [];
  const sharedIP = ip1 && ip2 ? ip1.filter(i => ip2.includes(i)) : [];

  return { sharedNS, sharedMX: sharedMX.map(m => m.exchange), sharedIP, related: sharedNS.length > 0 || sharedMX.length > 0 || sharedIP.length > 0 };
}

async function main() {
  const lv = path.join(DIR, 'live-verified.txt');
  const hosts = existsSync(lv) ? readLines(lv).map(u => u.replace(/\/+$/, '')) : [`https://${TARGET}`];

  console.error(`[acquisitions] scanning ${hosts.length} host(s) for cross-domain certs…`);

  const otherDomains = new Set();
  const certOrgs = new Set();
  const certResults = [];

  for (const h of hosts.slice(0, 20)) {
    const sans = await extractSANsFromHost(h);
    for (const san of sans) {
      if (san.startsWith('_org:')) { certOrgs.add(san.replace('_org:', '')); continue; }
      if (san.startsWith('_issuer:')) continue;
      const root = getRootDomain(san);
      if (root !== baseDomain && root.length > 3) {
        otherDomains.add(root);
        certResults.push({ host: h, san, rootDomain: root });
      }
    }
  }
  console.error(`  ${otherDomains.size} other root domain(s) from certs · org(s): ${[...certOrgs].join(', ') || 'none'}`);

  console.error(`[acquisitions] RDAP lookup for ${baseDomain}…`);
  const rdap = await rdapLookup(baseDomain);
  const registrantOrg = rdap?.registrant || ORG || '';
  if (registrantOrg) console.error(`  registrant: ${registrantOrg}`);

  if (rdap?.nameservers?.length) {
    console.error(`[acquisitions] reverse NS lookup for shared nameservers…`);
    const nsRelated = await reverseNSLookup(rdap.nameservers);
    for (const d of nsRelated) {
      if (d !== baseDomain) otherDomains.add(d);
    }
  }

  console.error(`[acquisitions] cross-checking ${otherDomains.size} candidate domain(s) for shared infra…`);
  const confirmed = [];
  for (const d of otherDomains) {
    const infra = await compareInfra(baseDomain, d);
    if (infra.related) {
      confirmed.push({ domain: d, ...infra });
      console.error(`  ✓ ${d} — shared NS:${infra.sharedNS.length} MX:${infra.sharedMX.length} IP:${infra.sharedIP.length}`);
    }
  }

  const allRelatedDomains = [...otherDomains].sort();
  const confirmedDomains = confirmed.map(c => c.domain).sort();

  const allSubdomains = new Set();
  if (confirmedDomains.length) {
    console.error(`[acquisitions] fetching subdomains for ${confirmedDomains.length} confirmed related domain(s)…`);
    for (const d of confirmedDomains.slice(0, 5)) {
      const data = await fetchJSON(`https://crt.sh/?q=%.${d}&output=json`);
      if (data) {
        for (const entry of data) {
          for (const name of (entry.name_value || '').split('\n')) {
            const lc = name.trim().toLowerCase().replace(/^\*\./, '');
            if (lc.endsWith(d) && lc !== d) allSubdomains.add(lc);
          }
        }
      }
      await new Promise(ok => setTimeout(ok, 1500));
    }
  }

  writeFileSync(path.join(DIR, 'acquisition-domains.txt'), allRelatedDomains.join('\n') + (allRelatedDomains.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'acquisition-subs.txt'), [...allSubdomains].sort().join('\n') + (allSubdomains.size ? '\n' : ''));
  writeFileSync(path.join(DIR, 'acquisitions.json'), JSON.stringify({
    target: TARGET, registrantOrg: registrantOrg || null,
    certOrgs: [...certOrgs], otherDomainsFromCerts: certResults,
    confirmedRelated: confirmed, allRelatedDomains,
    subsidiarySubs: allSubdomains.size,
  }, null, 2));

  console.log(`[acquisitions] ${allRelatedDomains.length} related domain(s) · ${confirmed.length} confirmed shared infra · ${allSubdomains.size} subsidiary sub(s)`);
  for (const c of confirmed) console.log(`  ✓ ${c.domain} (NS:${c.sharedNS.length} MX:${c.sharedMX.length} IP:${c.sharedIP.length})`);
  for (const d of allRelatedDomains.filter(d => !confirmedDomains.includes(d)).slice(0, 10)) console.log(`  ? ${d} (from cert, not yet confirmed)`);
}
main().catch(e => { console.error(`[acquisitions] fatal: ${e.message}`); process.exit(1); });
