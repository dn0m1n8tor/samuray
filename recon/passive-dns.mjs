#!/usr/bin/env node
/**
 * passive-dns.mjs — Aggregate subdomains from passive DNS sources.
 * Queries: RapidDNS, AlienVault OTX, HackerTarget, URLScan, ThreatCrowd,
 *          SecurityTrails (API key), VirusTotal (API key), Chaos (API key).
 *
 * Env:    SECURITYTRAILS_KEY, VIRUSTOTAL_KEY, CHAOS_KEY (all optional)
 *
 * Writes: deep-final/passive-subs.txt    (all discovered subdomains)
 *         deep-final/passive-dns.json     (per-source results)
 *
 * Usage:  node recon/passive-dns.mjs --from <deep-final> --target domain.com
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '.');
const TARGET = opt('--target', '');
if (!TARGET) { console.error('usage: node recon/passive-dns.mjs --from <deep-final> --target domain.com'); process.exit(1); }
const DIR = path.resolve(FROM);
mkdirSync(DIR, { recursive: true });

const ST_KEY = process.env.SECURITYTRAILS_KEY || '';
const VT_KEY = process.env.VIRUSTOTAL_KEY || '';
const CHAOS_KEY = process.env.CHAOS_KEY || '';
const CENSYS_KEY = process.env.CENSYS_API_KEY || '';
const NETLAS_KEY = process.env.NETLAS_API_KEY || '';
const FULLHUNT_KEY = process.env.FULLHUNT_API_KEY || '';
const BEVIGIL_KEY = process.env.BEVIGIL_API_KEY || '';
const ZOOMEYE_KEY = process.env.ZOOMEYE_API_KEY || '';

const allSubs = new Set();
const perSource = {};

async function fetchText(url, headers = {}, timeout = 15000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeout);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0', ...headers } });
    clearTimeout(t);
    return r.ok ? r.text() : null;
  } catch { clearTimeout(t); return null; }
}

async function fetchJSON(url, headers = {}, timeout = 15000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeout);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'Mozilla/5.0', ...headers } });
    clearTimeout(t);
    return r.ok ? r.json() : null;
  } catch { clearTimeout(t); return null; }
}

function addSubs(source, subs) {
  perSource[source] = subs.length;
  for (const s of subs) allSubs.add(s.toLowerCase());
}

function filterTarget(list) {
  return list.filter(s => s.endsWith(TARGET) && s !== TARGET && !s.startsWith('*'));
}

async function rapiddns() {
  const html = await fetchText(`https://rapiddns.io/subdomain/${TARGET}?full=1`);
  if (!html) return addSubs('rapiddns', []);
  const re = new RegExp(`([a-z0-9][-a-z0-9]*\\.)*${TARGET.replace(/\./g, '\\.')}`, 'gi');
  const subs = new Set();
  let m; while ((m = re.exec(html))) subs.add(m[0].toLowerCase());
  addSubs('rapiddns', filterTarget([...subs]));
}

async function alienVaultOTX() {
  const data = await fetchJSON(`https://otx.alienvault.com/api/v1/indicators/domain/${TARGET}/passive_dns`);
  if (!data?.passive_dns) return addSubs('otx', []);
  const subs = data.passive_dns.map(r => r.hostname).filter(Boolean);
  addSubs('otx', filterTarget(subs));
}

async function hackerTarget() {
  const text = await fetchText(`https://api.hackertarget.com/hostsearch/?q=${TARGET}`);
  if (!text) return addSubs('hackertarget', []);
  const subs = text.split('\n').map(l => l.split(',')[0].trim()).filter(Boolean);
  addSubs('hackertarget', filterTarget(subs));
}

async function urlscan() {
  const data = await fetchJSON(`https://urlscan.io/api/v1/search/?q=domain:${TARGET}&size=1000`);
  if (!data?.results) return addSubs('urlscan', []);
  const subs = new Set();
  for (const r of data.results) {
    if (r.page?.domain) subs.add(r.page.domain);
    if (r.task?.domain) subs.add(r.task.domain);
  }
  addSubs('urlscan', filterTarget([...subs]));
}

async function threatcrowd() {
  const data = await fetchJSON(`https://www.threatcrowd.org/searchApi/v2/domain/report/?domain=${TARGET}`);
  if (!data?.subdomains) return addSubs('threatcrowd', []);
  addSubs('threatcrowd', filterTarget(data.subdomains));
}

async function securityTrails() {
  if (!ST_KEY) return;
  const data = await fetchJSON(`https://api.securitytrails.com/v1/domain/${TARGET}/subdomains`, { APIKEY: ST_KEY });
  if (!data?.subdomains) return addSubs('securitytrails', []);
  const subs = data.subdomains.map(s => `${s}.${TARGET}`);
  addSubs('securitytrails', subs);
}

async function virusTotal() {
  if (!VT_KEY) return;
  let url = `https://www.virustotal.com/api/v3/domains/${TARGET}/subdomains?limit=40`;
  const subs = [];
  for (let page = 0; page < 5 && url; page++) {
    const data = await fetchJSON(url, { 'x-apikey': VT_KEY });
    if (!data?.data) break;
    for (const item of data.data) {
      if (item.id) subs.push(item.id);
    }
    url = data.links?.next || null;
    await new Promise(ok => setTimeout(ok, 1000));
  }
  addSubs('virustotal', filterTarget(subs));
}

async function chaosProjectDiscovery() {
  if (!CHAOS_KEY) return;
  const data = await fetchJSON(`https://dns.projectdiscovery.io/dns/${TARGET}/subdomains`, { Authorization: CHAOS_KEY });
  if (!data?.subdomains) return addSubs('chaos', []);
  const subs = data.subdomains.map(s => `${s}.${TARGET}`);
  addSubs('chaos', subs);
}

async function censys() {
  if (!CENSYS_KEY) return;
  const data = await fetchJSON(`https://search.censys.io/api/v2/certificates/search?q=${TARGET}&per_page=100`, { Authorization: `Bearer ${CENSYS_KEY}` });
  if (!data?.result?.hits) return addSubs('censys', []);
  const subs = new Set();
  for (const hit of data.result.hits) {
    for (const name of (hit.names || [])) {
      const lc = name.toLowerCase().replace(/^\*\./, '');
      if (lc.endsWith(TARGET)) subs.add(lc);
    }
  }
  addSubs('censys', filterTarget([...subs]));
}

async function netlas() {
  if (!NETLAS_KEY) return;
  const data = await fetchJSON(`https://app.netlas.io/api/domains/?q=domain:*.${TARGET}&source_type=include&start=0&indices=`, { 'X-API-Key': NETLAS_KEY });
  if (!data?.items) return addSubs('netlas', []);
  const subs = data.items.map(i => i.data?.domain).filter(d => d && d.endsWith(TARGET));
  addSubs('netlas', filterTarget(subs));
}

async function fullhunt() {
  if (!FULLHUNT_KEY) return;
  const data = await fetchJSON(`https://fullhunt.io/api/v1/domain/${TARGET}/subdomains`, { 'X-API-KEY': FULLHUNT_KEY });
  if (!data?.hosts) return addSubs('fullhunt', []);
  addSubs('fullhunt', filterTarget(data.hosts));
}

async function bevigil() {
  if (!BEVIGIL_KEY) return;
  const data = await fetchJSON(`https://osint.bevigil.com/api/${TARGET}/subdomains/`, { 'X-Access-Token': BEVIGIL_KEY });
  if (!data?.subdomains) return addSubs('bevigil', []);
  addSubs('bevigil', filterTarget(data.subdomains));
}

async function zoomeye() {
  if (!ZOOMEYE_KEY) return;
  const data = await fetchJSON(`https://api.zoomeye.ai/domain/search?q=${TARGET}&type=1&page=1`, { 'API-KEY': ZOOMEYE_KEY });
  if (!data?.list) return addSubs('zoomeye', []);
  const subs = data.list.map(i => i.name).filter(Boolean);
  addSubs('zoomeye', filterTarget(subs));
}

async function webArchive() {
  const text = await fetchText(`https://web.archive.org/cdx/search/cdx?url=*.${TARGET}/*&output=text&fl=original&collapse=urlkey&limit=5000`);
  if (!text) return addSubs('webarchive', []);
  const subs = new Set();
  for (const line of text.split('\n')) {
    try { subs.add(new URL(line.trim()).hostname.toLowerCase()); } catch {}
  }
  addSubs('webarchive', filterTarget([...subs]));
}

async function certSpotter() {
  const data = await fetchJSON(`https://api.certspotter.com/v1/issuances?domain=${TARGET}&include_subdomains=true&expand=dns_names`);
  if (!Array.isArray(data)) return addSubs('certspotter', []);
  const subs = new Set();
  for (const cert of data) {
    for (const name of (cert.dns_names || [])) {
      const lc = name.toLowerCase().replace(/^\*\./, '');
      if (lc.endsWith(TARGET)) subs.add(lc);
    }
  }
  addSubs('certspotter', filterTarget([...subs]));
}

async function main() {
  const sources = [rapiddns, alienVaultOTX, hackerTarget, urlscan, threatcrowd,
    securityTrails, virusTotal, chaosProjectDiscovery, censys, netlas,
    fullhunt, bevigil, zoomeye, webArchive, certSpotter];
  console.error(`[passive-dns] querying up to ${sources.length} sources for ${TARGET}…`);

  await Promise.all(sources.map(fn => fn()));

  const subs = [...allSubs].filter(s => s !== TARGET).sort();
  writeFileSync(path.join(DIR, 'passive-subs.txt'), subs.join('\n') + (subs.length ? '\n' : ''));
  writeFileSync(path.join(DIR, 'passive-dns.json'), JSON.stringify({ target: TARGET, totalUnique: subs.length, perSource }, null, 2));

  console.log(`[passive-dns] ${subs.length} unique subdomain(s) from ${Object.keys(perSource).length} source(s)`);
  for (const [src, count] of Object.entries(perSource).sort((a, b) => b[1] - a[1])) {
    console.log(`  ${src.padEnd(16)} ${count}`);
  }
}
main().catch(e => { console.error(`[passive-dns] fatal: ${e.message}`); process.exit(1); });
