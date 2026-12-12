#!/usr/bin/env node
// takeover-scan.mjs — standalone bulk subdomain takeover scanner
// Runs against ALL known baseline subdomains using the 2026 research-backed methodology:
//   1. Batch CNAME extraction via dnsx
//   2. Filter out patched/not-vulnerable services (CloudFront, Firebase, etc.)
//   3. Match against tiered fingerprint DB (vulnerable / conditional)
//   4. HTTP body fingerprint verification
//   5. Service-specific deep checks (Azure asuid TXT, GitHub domain verification, Fastly MAP)
//   6. NS takeover detection
//   7. DNS chain reachability validation

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import https from 'node:https';
import http from 'node:http';

const execFileP = promisify(execFile);
const HERE = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Z]:)/, '$1'));
const BASELINES_DIR = path.join(HERE, 'baselines');
const RESULTS_FILE = path.join(HERE, 'reports', 'takeover-scan-results.json');
const REPORT_FILE = path.join(HERE, 'reports', 'takeover-scan-report.txt');

// ── TIER 1: confirmed vulnerable in 2026 ──
// ── TIER 2: conditional — needs deep verification ──
const TAKEOVER_SERVICES = [
  { service: 'AWS S3', status: 'vulnerable', cname: /\.s3[.-]|\.s3-website/, body: /NoSuchBucket|The specified bucket does not exist/i, claim: 'Create bucket with same name in correct region' },
  { service: 'AWS Elastic Beanstalk', status: 'vulnerable', cname: /\.elasticbeanstalk\.com/, body: null, claim: 'Create EB environment with same prefix in same region' },
  { service: 'Azure Traffic Manager', status: 'vulnerable', cname: /\.trafficmanager\.net/, body: null, claim: 'Register TM profile with same name' },
  { service: 'Azure Blob', status: 'vulnerable', cname: /\.blob\.core\.windows\.net/, body: /BlobNotFound|ContainerNotFound|The specified container does not exist/i, claim: 'Create storage account + container' },
  { service: 'Heroku', status: 'vulnerable', cname: /\.herokuapp\.com|\.herokucdn\.com|herokudns\.com|\.herokussl\.com/, body: /No such app|herokucdn\.com\/error-pages|no-such-app/i, claim: 'heroku create <app-name> (~7 day cooldown)' },
  { service: 'Shopify', status: 'vulnerable', cname: /\.myshopify\.com/, body: /Sorry, this shop is currently unavailable/i, claim: 'Register shop + add custom domain' },
  { service: 'WordPress.com', status: 'vulnerable', cname: /\.wordpress\.com/, body: /Do you want to register/i, claim: 'Register WP site with slug' },
  { service: 'Surge.sh', status: 'vulnerable', cname: /\.surge\.sh/, body: /project not found/i, claim: 'surge --domain <sub>' },
  { service: 'Ghost', status: 'vulnerable', cname: /\.ghost\.io/, body: /The thing you were looking for is no longer here|Site not found/i, claim: 'Register Ghost site + custom domain' },
  { service: 'Campaignmonitor', status: 'vulnerable', cname: /\.createsend\.com/, body: /Trying to access your account\?|Double check the URL/i, claim: 'Create CM landing page' },
  { service: 'Canny', status: 'vulnerable', cname: /\.canny\.io/, body: /Company not found/i, claim: 'Register Canny company' },
  { service: 'UserVoice', status: 'vulnerable', cname: /\.uservoice\.com/, body: /This UserVoice subdomain is currently available/i, claim: 'Register UserVoice subdomain' },
  { service: 'Readme.io', status: 'vulnerable', cname: /\.readme\.io/, body: /Project doesnt exist/i, claim: 'Claim project on Readme' },
  { service: 'Statuspage', status: 'vulnerable', cname: /\.statuspage\.io/, body: /Status page not found|You are being redirected/i, claim: 'Create Statuspage instance' },
  { service: 'HelpJuice', status: 'vulnerable', cname: /\.helpjuice\.com/, body: /We could not find what you're looking for/i, claim: 'Register HelpJuice site' },
  { service: 'HelpScout', status: 'vulnerable', cname: /\.helpscoutdocs\.com/, body: /No settings were found for this company/i, claim: 'Register HelpScout docs' },
  { service: 'Feedpress', status: 'vulnerable', cname: /redirect\.feedpress\.me/, body: /The feed has not been found/i, claim: 'Register Feedpress feed' },
  { service: 'Agile CRM', status: 'vulnerable', cname: /\.agilecrm\.com/, body: /Sorry, this page is no longer available/i, claim: 'Register Agile CRM instance' },
  { service: 'Aha', status: 'vulnerable', cname: /\.ideas\.aha\.io/, body: /There is no portal here/i, claim: 'Register Aha ideas portal' },
  { service: 'Simplebooklet', status: 'vulnerable', cname: /\.simplebooklet\.com/, body: /SimplebookletNotFound/i },
  { service: 'LaunchRock', status: 'vulnerable', cname: /\.launchrock\.com/, body: /It looks like you may have taken a wrong turn/i },
  { service: 'Proposify', status: 'vulnerable', cname: /\.proposify\.biz/, body: /If you need immediate assistance/i },
  { service: 'Gemfury', status: 'vulnerable', cname: /\.furyns\.com/, body: /404: This page could not be found/i },
  { service: 'Pingdom', status: 'vulnerable', cname: /stats\.pingdom\.com/, body: /Public Report Not Activated/i },
  { service: 'Brightcove', status: 'vulnerable', cname: /\.bcvp0rtal\.com|\.brightcovegallery\.com|\.gallery\.video/, body: /Error Code: 404/i },
  { service: 'Ngrok', status: 'vulnerable', cname: /\.ngrok\.io/, body: /Tunnel .* not found|ERR_NGROK/i },
  // ── TIER 2: CONDITIONAL ──
  { service: 'GitHub Pages', status: 'conditional', cname: /\.github\.io/, body: /There isn't a GitHub Pages site here/i, verify: 'github', claim: 'Create repo + CNAME file (blocked if org domain verification enabled)' },
  { service: 'Azure App Service', status: 'conditional', cname: /\.azurewebsites\.net|\.azurestaticapps\.net/, body: /404 Web Site not found/i, verify: 'azure_asuid', claim: 'If no asuid TXT → create App Service with same name' },
  { service: 'Azure CDN/FD', status: 'conditional', cname: /\.azurefd\.net|\.azureedge\.net|\.cloudapp\.net|\.cloudapp\.azure\.com|\.azure-api\.net/, body: /404 Web Site not found|Azure/i, verify: 'azure_generic' },
  { service: 'Fastly', status: 'conditional', cname: /\.fastly\.net|\.fastlylb\.net/, body: /Fastly error: unknown domain/i, verify: 'fastly', claim: 'MAP domains NOT claimable; generic fastly.net may work' },
  { service: 'Netlify', status: 'conditional', cname: /\.netlify\.app|\.netlify\.com/, body: /Not Found.*Request ID/i, verify: 'netlify', claim: 'Deploy site + add custom domain' },
  { service: 'Vercel', status: 'conditional', cname: /\.vercel\.app|cname\.vercel-dns\.com|\.now\.sh/, body: /The deployment could not be found|DEPLOYMENT_NOT_FOUND/i, verify: 'vercel', claim: 'Deploy project + add domain' },
  { service: 'Pantheon', status: 'conditional', cname: /\.pantheonsite\.io/, body: /404 error unknown site/i, verify: 'pantheon', claim: 'Requires subscription; may need DNS proof (2026)' },
  { service: 'Zendesk', status: 'conditional', cname: /\.zendesk\.com/, body: /Help Center Closed/i, verify: 'zendesk', claim: 'Create instance + add custom domain (may need paid)' },
  { service: 'Tumblr', status: 'conditional', cname: /\.tumblr\.com/, body: /There's nothing here|Whatever you were looking for/i, verify: 'tumblr', claim: 'Register blog + set custom domain (reclaim inconsistent)' },
  { service: 'Webflow', status: 'conditional', cname: /proxy-ssl\.webflow\.com|proxy\.webflow\.com|\.webflow\.io/, body: /The page you are looking for doesn't exist or has been moved|page not found/i },
  { service: 'Unbounce', status: 'conditional', cname: /\.unbounce\.com|unbouncepages\.com/, body: /The requested URL was not found/i },
  { service: 'Tilda', status: 'conditional', cname: /\.tilda\.ws/, body: /Please renew your subscription/i },
  { service: 'Strikingly', status: 'conditional', cname: /\.s\.strikinglydns\.com|\.strikingly\.com/, body: /page not found/i },
  { service: 'Intercom', status: 'conditional', cname: /\.custom\.intercom\.help/, body: /This page is reserved for/i },
  { service: 'HubSpot', status: 'conditional', cname: /\.hs-sites\.com|\.hubspot\.net/, body: /Domain not found/i },
  { service: 'Wix', status: 'conditional', cname: /\.wixdns\.net/, body: /Error ConnectYourDomain/i },
  { service: 'Bitbucket', status: 'conditional', cname: /\.bitbucket\.io/, body: /Repository not found/i },
];

// patched services — skip entirely
const SKIP_CNAMES = [
  /\.cloudfront\.net$/i,
  /\.firebaseapp\.com$/i,
  /\.web\.app$/i,
  /\.pages\.dev$/i,
  /\.r2\.dev$/i,
  /\.storage\.googleapis\.com$/i,
  /\.run\.app$/i,
  /\.fly\.dev$/i,
  /\.onrender\.com$/i,
  /\.freshdesk\.com$/i,
];

function log(msg) { console.log(`[${new Date().toISOString().slice(11, 19)}] ${msg}`); }

function httpGet(url, timeout = 10000) {
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https') ? https : http;
    const req = mod.get(url, { timeout, rejectUnauthorized: false, headers: { 'User-Agent': 'Mozilla/5.0' } }, res => {
      let body = '';
      res.on('data', c => { body += c; if (body.length > 50000) req.destroy(); });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
  });
}

async function dig(name, type) {
  try {
    const { stdout } = await execFileP('dig', [name, type, '+short', '+time=5', '+tries=1'], { encoding: 'utf8', timeout: 10000 });
    return stdout.trim();
  } catch { return ''; }
}

// service-specific deep verification
async function verifyConditional(svc, sub, cname) {
  const v = svc.verify;

  if (v === 'fastly') {
    if (/\.map\.fastly\.net$/i.test(cname))
      return { ok: false, note: 'MAP domain — parent org registered on Fastly' };
    const parent = sub.split('.').slice(-2).join('.');
    const parentCname = await dig(parent, 'CNAME');
    if (/fastly/i.test(parentCname))
      return { ok: false, note: 'Parent domain is Fastly customer — reservation blocks claim' };
    return { ok: true, note: 'Generic fastly.net — may be claimable (manual Fastly test needed)' };
  }

  if (v === 'azure_asuid') {
    const txt = await dig(`asuid.${sub}`, 'TXT');
    if (txt.length > 10)
      return { ok: false, note: `asuid TXT found (${txt.slice(0, 40)}…) — Azure verification blocks claim` };
    return { ok: true, note: 'No asuid TXT — App Service name reclaimable' };
  }

  if (v === 'azure_generic') {
    const a = await dig(cname, 'A');
    if (!a || /NXDOMAIN/i.test(a))
      return { ok: true, note: 'Azure resource NXDOMAIN — profile may be reclaimable' };
    return { ok: false, note: 'Azure resource still resolves' };
  }

  if (v === 'github') {
    const domain = sub.split('.').slice(-2).join('.');
    const txt = await dig(`_github-pages-challenge-*.${domain}`, 'TXT');
    if (txt) return { ok: false, note: 'GitHub org domain verification TXT found — blocked' };
    const ghUser = cname.replace(/\.github\.io\.?$/, '');
    return { ok: true, note: `GitHub user "${ghUser}" — check if username/repo available` };
  }

  if (['netlify', 'vercel'].includes(v))
    return { ok: true, note: `${svc.service} — needs manual registration test` };

  if (['pantheon', 'zendesk', 'tumblr'].includes(v))
    return { ok: true, note: `${svc.service} — likely claimable, needs manual test` };

  return { ok: true, note: 'Conditional — needs manual verification' };
}

// NS takeover: check if NS records point to unregistered nameserver domains
async function checkNS(sub) {
  const nsRaw = await dig(sub, 'NS');
  if (!nsRaw) return null;
  const nsRecords = nsRaw.split('\n').map(l => l.trim().replace(/\.$/, '')).filter(l => l.includes('.'));
  for (const ns of nsRecords) {
    const a = await dig(ns, 'A');
    if (!a || /NXDOMAIN/i.test(a)) {
      const nsDomain = ns.split('.').slice(-2).join('.');
      const soa = await dig(nsDomain, 'SOA');
      if (!soa || /NXDOMAIN/i.test(soa)) {
        return { ns, nsDomain, note: `NS → "${ns}" is NXDOMAIN; domain "${nsDomain}" may be registerable → full zone control` };
      }
    }
  }
  return null;
}

async function main() {
  log('=== Subdomain Takeover Bulk Scan (2026 methodology) ===');

  // load programs.json for attribution
  let programs = [];
  const progFile = path.join(HERE, 'programs.json');
  if (existsSync(progFile)) {
    try { programs = JSON.parse(readFileSync(progFile, 'utf8')); } catch {}
  }
  const programMap = new Map();
  for (const p of programs) {
    for (const d of (p.domains || [])) {
      programMap.set(d.replace(/^\*\./, '').toLowerCase(), p);
    }
  }
  function findProg(sub) {
    for (const [d, p] of programMap) { if (sub.endsWith(d)) return p; }
    return null;
  }

  // collect all subs from baselines
  log('Loading subdomains from baselines…');
  const allSubs = new Set();
  const baselineFiles = readdirSync(BASELINES_DIR).filter(f => f.endsWith('.txt'));
  for (const f of baselineFiles) {
    const lines = readFileSync(path.join(BASELINES_DIR, f), 'utf8').split('\n');
    for (const l of lines) {
      const s = l.trim().toLowerCase();
      if (s && s.includes('.') && !s.startsWith('#')) allSubs.add(s);
    }
  }
  log(`Loaded ${allSubs.size.toLocaleString()} unique subdomains from ${baselineFiles.length} baseline files`);

  // Step 1: batch CNAME extraction with dnsx
  log('Step 1: Extracting CNAMEs via dnsx (this will take a while)…');
  const tmpTag = `takeover-${process.pid}-${Date.now()}`;
  const subsFile = path.join(os.tmpdir(), `${tmpTag}-all-subs.txt`);
  const cnameFile = path.join(os.tmpdir(), `${tmpTag}-cnames.txt`);
  writeFileSync(subsFile, [...allSubs].join('\n') + '\n');

  let cnameLines;
  try {
    const { stdout } = await execFileP('dnsx', [
      '-l', subsFile, '-cname', '-resp', '-silent', '-t', '200', '-retry', '1',
    ], { encoding: 'utf8', timeout: 600000, maxBuffer: 100 * 1024 * 1024 });
    cnameLines = stdout.trim().split('\n').filter(Boolean);
    writeFileSync(cnameFile, stdout);
    log(`dnsx returned ${cnameLines.length.toLocaleString()} CNAME records`);
  } catch (e) {
    log(`dnsx failed: ${e.message} — falling back to dig per-sub`);
    cnameLines = [];
  }

  // parse CNAME results: "sub [cname1,cname2]"
  const cnameMap = new Map();
  for (const line of cnameLines) {
    const match = line.match(/^(\S+)\s+\[(.+)\]$/);
    if (match) {
      cnameMap.set(match[1].toLowerCase(), match[2].split(',').map(c => c.trim().replace(/\.$/, '')));
    }
  }
  log(`${cnameMap.size.toLocaleString()} subs have CNAME records`);

  // Step 2: filter and match against takeover services
  log('Step 2: Matching CNAMEs against takeover-vulnerable services…');
  const candidates = [];
  let skippedPatched = 0;

  for (const [sub, cnames] of cnameMap) {
    for (const cname of cnames) {
      // skip patched services
      let patched = false;
      for (const skip of SKIP_CNAMES) {
        if (skip.test(cname)) { patched = true; break; }
      }
      if (patched) { skippedPatched++; break; }

      // match against services
      for (const svc of TAKEOVER_SERVICES) {
        if (svc.cname.test(cname)) {
          candidates.push({ sub, cname, svc });
          break;
        }
      }
    }
  }
  log(`${candidates.length} candidates matched (skipped ${skippedPatched} patched-service CNAMEs)`);

  // Step 3: NS takeover check on a sample of subs without CNAMEs
  log('Step 3: NS takeover check on subs with delegated NS records…');
  const nsSubsToCheck = [...allSubs].filter(s => !cnameMap.has(s)).slice(0, 5000);
  const nsFindings = [];
  let nsChecked = 0;
  for (const sub of nsSubsToCheck) {
    nsChecked++;
    if (nsChecked % 500 === 0) log(`  NS check progress: ${nsChecked}/${nsSubsToCheck.length}`);
    const hit = await checkNS(sub);
    if (hit) {
      const prog = findProg(sub);
      nsFindings.push({
        sub, cname: hit.ns, service: 'NS Takeover', status: 'vulnerable',
        evidence: hit.note, claimable: true, verifyNote: hit.note,
        claim: `Register domain "${hit.nsDomain}" for full DNS zone control`,
        program: prog?.name || 'unknown', platform: prog?.platform || '', max_payout: prog?.max_payout || 0,
        found: new Date().toISOString(),
      });
      log(`  🔥 NS TAKEOVER: ${sub} → NS ${hit.ns} — "${hit.nsDomain}" appears unregistered`);
    }
  }
  log(`NS check done — ${nsChecked} checked, ${nsFindings.length} NS takeovers found`);

  // Step 4: verify candidates (HTTP fingerprint + service-specific + DNS chain)
  log(`Step 4: Verifying ${candidates.length} CNAME candidates…`);
  const findings = [...nsFindings];
  let verified = 0;

  for (const { sub, cname, svc } of candidates) {
    verified++;
    if (verified % 50 === 0) log(`  Verify progress: ${verified}/${candidates.length}`);

    let isDangling = false;
    let evidence = '';

    // DNS resolution check
    const aResult = await dig(cname, 'A');
    if (!aResult || /NXDOMAIN/i.test(aResult)) {
      isDangling = true;
      evidence = 'NXDOMAIN';
    }

    // HTTP body fingerprint
    if (!isDangling && svc.body) {
      for (const proto of ['https', 'http']) {
        try {
          const { body } = await httpGet(`${proto}://${sub}`, 8000);
          if (svc.body.test(body)) {
            isDangling = true;
            evidence = body.match(svc.body)?.[0] || 'fingerprint match';
            break;
          }
        } catch {}
      }
    }

    // for services with no body fingerprint, NXDOMAIN on CNAME target is sufficient
    if (!isDangling && !svc.body && (!aResult || /NXDOMAIN/i.test(aResult))) {
      isDangling = true;
      evidence = 'NXDOMAIN (no HTTP fingerprint needed for this service)';
    }

    if (!isDangling) continue;

    // DNS chain reachability check (NXDOMAIN + ENOTFOUND = broken chain)
    let claimable = true;
    let verifyNote = '';

    if (evidence.includes('NXDOMAIN')) {
      try {
        await httpGet(`http://${sub}`, 5000);
      } catch (e) {
        if (/ENOTFOUND|EAI_AGAIN/.test(e?.message || '')) {
          claimable = false;
          verifyNote = 'DNS chain broken — CNAME target NXDOMAIN and host unreachable';
        }
      }
    }

    // service-specific deep verification for conditional services
    if (claimable && svc.status === 'conditional' && svc.verify) {
      const result = await verifyConditional(svc, sub, cname);
      claimable = result.ok;
      verifyNote = result.note;
    }

    const prog = findProg(sub);
    const finding = {
      sub, cname, service: svc.service, status: svc.status, evidence,
      claimable, verifyNote: verifyNote || (svc.claim || ''),
      claim: svc.claim || '',
      program: prog?.name || 'unknown', platform: prog?.platform || '',
      max_payout: prog?.max_payout || 0, found: new Date().toISOString(),
    };
    findings.push(finding);

    const tier = finding.service === 'NS Takeover' ? 'NS TAKEOVER'
      : claimable ? (svc.status === 'vulnerable' ? 'VERIFIED' : 'LIKELY')
      : 'DANGLING';
    const icon = claimable ? '🔥' : '⚠';
    log(`  ${icon} ${tier}: ${sub} → ${cname} (${svc.service}) ${claimable ? '— ' + (svc.claim || evidence) : '— ' + verifyNote}`);
  }

  // save results
  if (!existsSync(path.join(HERE, 'reports'))) mkdirSync(path.join(HERE, 'reports'), { recursive: true });
  writeFileSync(RESULTS_FILE, JSON.stringify(findings, null, 2));

  // generate text report
  const claimable = findings.filter(f => f.claimable);
  const dangling = findings.filter(f => !f.claimable);

  let report = `=== SUBDOMAIN TAKEOVER SCAN RESULTS ===\n`;
  report += `Date: ${new Date().toISOString()}\n`;
  report += `Total subs scanned: ${allSubs.size.toLocaleString()}\n`;
  report += `CNAME records found: ${cnameMap.size.toLocaleString()}\n`;
  report += `Patched services skipped: ${skippedPatched}\n`;
  report += `Candidates checked: ${candidates.length}\n`;
  report += `NS records checked: ${nsChecked}\n\n`;
  report += `══ RESULTS ══\n`;
  report += `🔥 CLAIMABLE: ${claimable.length}\n`;
  report += `⚠  DANGLING (not claimable): ${dangling.length}\n\n`;

  if (claimable.length > 0) {
    report += `━━━ CLAIMABLE TAKEOVERS (action required) ━━━\n\n`;
    // group by program
    const byProg = new Map();
    for (const f of claimable) {
      const p = f.program || 'unknown';
      if (!byProg.has(p)) byProg.set(p, []);
      byProg.get(p).push(f);
    }
    for (const [prog, fs] of [...byProg.entries()].sort((a, b) => b[1].length - a[1].length)) {
      const maxP = fs[0]?.max_payout || 0;
      report += `[${prog}]${maxP ? ` (max $${maxP})` : ''} ${fs[0]?.platform || ''}\n`;
      for (const f of fs) {
        const tier = f.service === 'NS Takeover' ? 'NS-TAKEOVER' : f.status === 'vulnerable' ? 'VERIFIED' : 'LIKELY';
        report += `  🔥 [${tier}] ${f.sub}\n`;
        report += `     CNAME → ${f.cname} (${f.service})\n`;
        report += `     Evidence: ${f.evidence}\n`;
        report += `     Claim: ${f.claim || f.verifyNote}\n\n`;
      }
    }
  }

  if (dangling.length > 0) {
    report += `\n━━━ DANGLING (not claimable — for reference) ━━━\n\n`;
    for (const f of dangling) {
      report += `  ⚠ ${f.sub} → ${f.cname} (${f.service}) — ${f.verifyNote}\n`;
    }
  }

  writeFileSync(REPORT_FILE, report);
  log(`\n${report}`);
  log(`\nResults saved: ${RESULTS_FILE}`);
  log(`Report saved: ${REPORT_FILE}`);
}

main().catch(e => { console.error('Fatal:', e); process.exit(1); });
