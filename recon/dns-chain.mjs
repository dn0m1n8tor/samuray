#!/usr/bin/env node
/**
 * dns-chain.mjs — Chase SPF/DMARC/MX/NS/SOA records to discover related infrastructure.
 * Follows SPF include:/redirect= chains, extracts domains from MX/NS/CNAME/TXT records.
 *
 * Writes: deep-final/dns-chain-subs.txt   (discovered subdomains/domains)
 *         deep-final/dns-chain.json        (full record chain)
 *
 * Usage:  node recon/dns-chain.mjs --from <deep-final> --target domain.com
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { resolveMx, resolveNs, resolveSoa, resolveTxt, resolveCname, resolve4 } from 'node:dns/promises';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
if (!TARGET) { console.error('usage: node recon/dns-chain.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const allDomains = new Set();
const records = { spf: [], dmarc: [], mx: [], ns: [], soa: [], txt: [], cname: [] };

async function safe(fn) { try { return await fn(); } catch { return null; } }

function extractDomains(text) {
  const domains = new Set();
  const re = /[a-z0-9][-a-z0-9]*\.[a-z0-9][-a-z0-9]*\.[a-z]{2,}/gi;
  let m;
  while ((m = re.exec(text))) domains.add(m[0].toLowerCase().replace(/\.$/, ''));
  return [...domains];
}

async function chaseSPF(domain, depth = 0) {
  if (depth > 5) return;
  const txts = await safe(() => resolveTxt(domain));
  if (!txts) return;
  for (const chunks of txts) {
    const txt = chunks.join('');
    if (!txt.startsWith('v=spf1')) continue;
    records.spf.push({ domain, spf: txt, depth });

    const includes = [...txt.matchAll(/include:([^\s]+)/g)].map(m => m[1]);
    const redirects = [...txt.matchAll(/redirect=([^\s]+)/g)].map(m => m[1]);
    const ips = [...txt.matchAll(/ip[46]:([^\s]+)/g)].map(m => m[1]);
    const mechanisms = [...txt.matchAll(/(?:a|mx):([^\s]+)/g)].map(m => m[1]);

    for (const d of [...includes, ...redirects, ...mechanisms]) {
      allDomains.add(d.toLowerCase());
      await chaseSPF(d, depth + 1);
    }
    for (const d of extractDomains(txt)) allDomains.add(d);
  }
}

async function chaseDMARC(domain) {
  const txts = await safe(() => resolveTxt(`_dmarc.${domain}`));
  if (!txts) return;
  for (const chunks of txts) {
    const txt = chunks.join('');
    if (!txt.includes('v=DMARC1')) continue;
    records.dmarc.push({ domain, dmarc: txt });
    const ruaRuf = [...txt.matchAll(/ru[af]=mailto:([^;,\s]+)/g)].map(m => m[1]);
    for (const email of ruaRuf) {
      const d = email.split('@')[1];
      if (d) allDomains.add(d.toLowerCase());
    }
    for (const d of extractDomains(txt)) allDomains.add(d);
  }
}

async function getMX(domain) {
  const mx = await safe(() => resolveMx(domain));
  if (!mx) return;
  for (const r of mx) {
    const host = r.exchange.replace(/\.$/, '').toLowerCase();
    records.mx.push({ domain, exchange: host, priority: r.priority });
    allDomains.add(host);
    for (const d of extractDomains(host)) allDomains.add(d);
  }
}

async function getNS(domain) {
  const ns = await safe(() => resolveNs(domain));
  if (!ns) return;
  for (const host of ns) {
    const h = host.replace(/\.$/, '').toLowerCase();
    records.ns.push({ domain, nameserver: h });
    allDomains.add(h);
  }
}

async function getSOA(domain) {
  const soa = await safe(() => resolveSoa(domain));
  if (!soa) return;
  records.soa.push({ domain, nsname: soa.nsname, hostmaster: soa.hostmaster });
  allDomains.add(soa.nsname.replace(/\.$/, '').toLowerCase());
  const mailDomain = soa.hostmaster.replace(/\.$/, '').replace(/^[^.]+\./, '').toLowerCase();
  if (mailDomain.includes('.')) allDomains.add(mailDomain);
}

async function getTXT(domain) {
  const txts = await safe(() => resolveTxt(domain));
  if (!txts) return;
  for (const chunks of txts) {
    const txt = chunks.join('');
    if (txt.startsWith('v=spf1') || txt.includes('v=DMARC1')) continue;
    records.txt.push({ domain, txt: txt.slice(0, 300) });
    for (const d of extractDomains(txt)) allDomains.add(d);
    const verifyDomains = [...txt.matchAll(/(?:google-site-verification|facebook-domain-verification|ms=|v=verifydns|docusign=|atlassian-domain-verification)[:=]([^\s;]+)/gi)];
    for (const m of verifyDomains) {
      for (const d of extractDomains(m[1])) allDomains.add(d);
    }
  }
}

async function getCNAME(domain) {
  const cnames = await safe(() => resolveCname(domain));
  if (!cnames) return;
  for (const c of cnames) {
    const d = c.replace(/\.$/, '').toLowerCase();
    records.cname.push({ from: domain, to: d });
    allDomains.add(d);
  }
}

async function main() {
  console.error(`[dns-chain] chasing DNS records for ${TARGET}…`);

  await Promise.all([
    chaseSPF(TARGET),
    chaseDMARC(TARGET),
    getMX(TARGET),
    getNS(TARGET),
    getSOA(TARGET),
    getTXT(TARGET),
    getCNAME(TARGET),
  ]);

  const subChecks = ['_dmarc', 'mail', 'mx', 'autoconfig', 'autodiscover',
    '_caldav._tcp', '_carddav._tcp', '_imaps._tcp', '_pop3s._tcp', '_submission._tcp',
    '_sip._tls', '_sipfederationtls._tcp', '_xmpp-server._tcp', 'selector1._domainkey',
    'selector2._domainkey', 'google._domainkey', 'default._domainkey',
    'lyncdiscover', 'sip', 'enterpriseregistration', 'enterpriseenrollment',
    'msoid', '_mta-sts',
  ];

  console.error(`[dns-chain] checking ${subChecks.length} common service records…`);
  for (const sub of subChecks) {
    const fqdn = `${sub}.${TARGET}`;
    const cname = await safe(() => resolveCname(fqdn));
    if (cname) {
      for (const c of cname) {
        const d = c.replace(/\.$/, '').toLowerCase();
        records.cname.push({ from: fqdn, to: d });
        allDomains.add(d);
      }
    }
    const a = await safe(() => resolve4(fqdn));
    if (a?.length) allDomains.add(fqdn);
  }

  const baseDomain = TARGET.split('.').slice(-2).join('.');
  const relatedSubs = [...allDomains].filter(d =>
    d.endsWith(baseDomain) || d.includes(TARGET.split('.')[0])
  ).sort();

  const infraDomains = [...allDomains].filter(d => !relatedSubs.includes(d)).sort();

  writeFileSync(path.join(DIR, 'dns-chain-subs.txt'), relatedSubs.join('\n') + (relatedSubs.length ? '\n' : ''));
  // The infra half used to survive only as a COUNT in the JSON and a few lines on stdout, so the
  // apexes themselves were lost. A domain in the target's own SPF/MX/NS/CNAME chain is strong
  // evidence they depend on it — that is scope-expansion intel, collected by
  // lib/related-domains.mjs and surfaced in REPORT.md. Writing a count and discarding the list
  // is the same mistake as reporting "3 findings" without saying which.
  writeFileSync(path.join(DIR, 'dns-chain-infra.txt'), infraDomains.join('\n') + (infraDomains.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'dns-chain.json'), JSON.stringify({
    target: TARGET, records,
    relatedSubs: relatedSubs.length,
    infraDomains: infraDomains.length,
    infraDomainList: infraDomains,
    allDomains: [...allDomains].sort(),
  }, null, 2));

  console.log(`[dns-chain] ${relatedSubs.length} related subdomain(s) · ${infraDomains.length} infrastructure domain(s)`);
  console.log(`  SPF chains: ${records.spf.length} · MX: ${records.mx.length} · NS: ${records.ns.length} · CNAME: ${records.cname.length}`);
  for (const s of relatedSubs.slice(0, 20)) console.log(`    ${s}`);
  if (infraDomains.length) {
    console.log(`  infrastructure (3rd party):`);
    for (const d of infraDomains.slice(0, 10)) console.log(`    ${d}`);
  }
}
main().catch(e => { console.error(`[dns-chain] fatal: ${e.message}`); process.exit(1); });
