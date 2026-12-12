// ec2-box.mjs — what the EC2 recon box needs in order to run, and where it comes from.
//
// WHY THIS EXISTS
// The bridge used to carry a hand-written list of filenames, push whatever it happened to find,
// print `skip <name> (not found locally)` for the rest, and then launch the pipeline anyway.
// `deep-discovery.sh` was not in that framework directory at all, so EVERY run printed one skip
// line and then started a script that had never been uploaded. If the box still held an old copy
// it silently ran the stale one; if it did not, bash wrote "No such file or directory" into
// run.log, `nohup` returned 0, and the bridge printed "recon launched". The operator got an exit
// code of 0 and no subdomains, which is the same shape as a target with no subdomains.
//
// So: one list, checked before launch, and a launch that refuses to start when a script it is
// about to invoke is absent.
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * Where the box-side shell scripts live. Vendored into the framework at recon/ec2/ so they are
 * version-controlled next to the bridge that pushes them — the previous arrangement had them in
 * a sibling toolkit checkout that the framework had no reference to and never read.
 * RECON_EC2_DIR overrides for a working copy elsewhere.
 */
export function boxDir(here = import.meta.dirname) {
  const override = process.env.RECON_EC2_DIR;
  if (override) {
    const p = path.resolve(override);
    if (!existsSync(p)) throw new Error(`RECON_EC2_DIR=${override} does not exist`);
    return p;
  }
  return path.join(here, 'ec2');
}

/**
 * Scripts that MUST be present, because something invokes them by name.
 *
 * watchdog.sh is required and is the subtle one: deep-discovery.sh sources it from its OWN
 * directory ($SCRIPT_DIR) and degrades to "running WITHOUT per-step supervision" when it is
 * missing. Unsupervised is exactly the mode in which one wedged tool eats the whole run budget
 * and the run ends with partial buckets and no indication that anything was cut short — so this
 * is a required file, not a nice-to-have. attribution.sh is likewise sourced from $SCRIPT_DIR.
 */
export const REQUIRED_SH = ['deep-discovery.sh', 'watchdog.sh', 'attribution.sh'];

/** Round 2 / round 3 / supporting scripts — required only for the command that invokes them. */
export const ROUND2_SH = ['deep-discovery-r2.sh', 'watchdog.sh'];
export const ROUND3_SH = ['round3.sh'];

/** Everything pushed to ~/hunt-scripts/ on the box. Shell scripts must land beside each other. */
export const BOX_SH = [
  'deep-discovery.sh', 'deep-discovery-r2.sh', 'round3.sh', 'attribution.sh',
  'watchdog.sh', 'js-csp-mine.sh', 'subwiz-run.sh', 'service-scan.sh',
  'ec2-setup.sh', 'recon-run.sh',
];

/** Resolver lists. These go to $HOME, not ~/hunt-scripts — that is where the scripts read them. */
export const BOX_HOME_FILES = ['resolvers.txt', 'resolvers-trusted.txt'];

/**
 * Node enrichment scripts, as `[framework-relative path]`. deep-enrich.mjs spawns each of these
 * BY BARE NAME from its own directory on the box, so all of them have to land flat in
 * ~/hunt-scripts/ regardless of which framework subfolder they live in.
 *
 * FOUR OF THEM LIVE IN crawl/, NOT recon/ — api-discover, csp-mine, js-diff, param-discover.
 * The push list used to be bare filenames resolved against recon/, so those four silently
 * resolved to nothing and were never uploaded. The box still had copies from an older bridge
 * that pushed from a flat layout, so deep-enrich kept finding *something* and never errored —
 * it just ran whatever version was last pushed by a predecessor, forever. csp-mine is one of the
 * four, and `csp-subs.txt` has been 0 on every recent run.
 */
export const BOX_MJS = [
  'recon/deep-enrich.mjs', 'recon/passive-dns.mjs', 'recon/dns-chain.mjs', 'recon/dns-brute.mjs',
  'recon/asn-enum.mjs', 'recon/dnssec-walk.mjs', 'recon/search-dork.mjs',
  'recon/favicon-hunt.mjs', 'recon/cloud-range.mjs', 'recon/acquisitions.mjs',
  'recon/wayback-mine.mjs', 'recon/github-dork.mjs',
  'recon/cloud-enum.mjs', 'recon/port-scan.mjs', 'recon/vhost-discover.mjs',
  'crawl/csp-mine.mjs', 'crawl/js-diff.mjs', 'crawl/api-discover.mjs', 'crawl/param-discover.mjs',
];

/**
 * Every script deep-enrich.mjs spawns, by bare name. Used to verify the push list covers the
 * dependency set — a name deep-enrich calls that nothing uploads is a step that silently
 * produces an empty bucket.
 */
export const enrichDeps = (deepEnrichSrc) =>
  [...new Set((String(deepEnrichSrc).match(/'[a-z0-9-]+\.mjs'/g) || []).map(s => s.slice(1, -1)))]
    .filter(n => n !== 'deep-enrich.mjs');

/**
 * Shared-library modules a pushed script `import`s, resolved transitively.
 *
 * WHY THIS IS NEEDED
 * Pushed scripts land FLAT in ~/hunt-scripts/ because deep-enrich.mjs spawns each by bare name.
 * A script that imports `../lib/foo.mjs` therefore resolves it to ~/lib/foo.mjs, so the lib files
 * have to be pushed to $HOME/lib — not into hunt-scripts. Every enrichment script used to be
 * self-contained, so this never came up; the moment one of them shares code it would have failed
 * at import time on the box and written an empty bucket, which is indistinguishable from a
 * source that found nothing.
 *
 * Returns framework-relative paths (e.g. 'lib/csp.mjs'), following imports from lib → lib too.
 */
export function libDepsOf(scriptPaths, frameworkRoot, readFile) {
  const out = new Set();
  const seen = new Set();
  const visit = (relPath, fromDir) => {
    let src;
    try { src = readFile(path.join(frameworkRoot, relPath)); } catch { return; }
    for (const m of String(src).matchAll(/^import\s[^'"]*from\s*['"](\.\.?\/[^'"]+)['"]/gm)) {
      // Resolve the import against the importing file's directory, framework-relative.
      const target = path.posix.normalize(path.posix.join(fromDir, m[1]));
      if (!target.startsWith('lib/')) continue;         // only shared libs travel
      if (seen.has(target)) continue;
      seen.add(target);
      out.add(target);
      visit(target, path.posix.dirname(target));         // transitive: lib importing lib
    }
  };
  for (const s of scriptPaths) visit(s, path.posix.dirname(s.replace(/\\/g, '/')));
  return [...out].sort();
}

/**
 * Check the required set and return the paths, or throw naming every missing file.
 * Called BEFORE a launch, so "the script is not there" is an error and not a log line.
 */
export function requireScripts(names, dir) {
  const d = dir || boxDir();
  const missing = names.filter(n => !existsSync(path.join(d, n)));
  if (missing.length) {
    throw new Error(
      `cannot launch: ${missing.length} required box script(s) missing from ${d}\n` +
      missing.map(m => `    ${m}`).join('\n') +
      `\n  The pipeline invokes these by name. Launching without them produces an empty run that\n` +
      `  exits 0, so this is refused. Restore them or set RECON_EC2_DIR to a complete copy.`
    );
  }
  return names.map(n => path.join(d, n));
}

/**
 * The box's shell scripts read API keys by sourcing ~/.recon_keys. The bridge was uploading
 * creds.env to ~/hunt-scripts/creds.env and also passing every pair as an inline env prefix, so
 * the keys reached deep-discovery.sh's own environment but NOT the sub-scripts it spawns, and
 * never reached bbot (which reads ~/.config/bbot/secrets.yml, generated by ec2-setup.sh FROM
 * ~/.recon_keys). Two of the names also differ between the two worlds, so a key that was set
 * locally arrived unset on the box:
 */
export const KEY_ALIASES = {
  SECURITYTRAILS_KEY: 'SECURITYTRAILS_API_KEY',
  VIRUSTOTAL_KEY: 'VIRUSTOTAL_API_KEY',
  CHAOS_KEY: 'PDCP_API_KEY',
};

/** Recon-relevant keys only. creds.env also holds target passwords and the operator's phone
 *  number; none of that belongs on a recon box, so this is an allowlist, not a filter. */
export const RECON_KEY_NAMES = new Set([
  'SECURITYTRAILS_API_KEY', 'VIRUSTOTAL_API_KEY', 'SHODAN_API_KEY', 'CENSYS_API_ID',
  'CENSYS_API_SECRET', 'CENSYS_API_KEY', 'FULLHUNT_API_KEY', 'BEVIGIL_API_KEY',
  'ZOOMEYE_API_KEY', 'NETLAS_API_KEY', 'BINARYEDGE_API_KEY', 'INTELX_KEY',
  'WHOISXML_KEY', 'PDCP_API_KEY', 'CHAOS_KEY', 'GITHUB_TOKEN', 'GITHUB_TOKENS',
  'HUNTERIO_KEY', 'LEAKIX_API_KEY', 'URLSCAN_API_KEY', 'SPYSE_API_KEY',
]);

/**
 * Merge a local key set over whatever the box already has.
 *
 * WHY THIS IS NOT A PLAIN OVERWRITE
 * The box's ~/.recon_keys was provisioned by hand and holds 13 populated keys — including FOFA,
 * Censys and Netlas credentials that exist NOWHERE ELSE, not in any creds.env in the repo. The
 * framework's own creds.env has none of them. So writing the local set over the remote file
 * destroys the paid API access the whole powerhouse depends on, and the next run still exits 0:
 * subfinder and bbot just quietly fall back to free sources and return a smaller set. The damage
 * would show up as "the target got smaller", which is unfalsifiable.
 *
 * So remote wins for any key the local side does not have a value for, and a local value only
 * replaces a remote one of the same name. A key is never removed.
 *
 * @param remoteBody current ~/.recon_keys contents (may be '')
 * @param localNames/localBody from reconKeysFrom()
 * @returns {{body:string, added:string[], replaced:string[], kept:string[]}}
 */
export function mergeReconKeys(remoteBody, localBody) {
  const parse = (txt) => {
    const m = new Map();
    for (const line of String(txt || '').split(/\r?\n/)) {
      const t = line.trim().replace(/^export\s+/, '');
      if (!t || t.startsWith('#')) continue;
      const eq = t.indexOf('=');
      if (eq < 1) continue;
      const k = t.slice(0, eq).trim();
      const v = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      if (v) m.set(k, v);
    }
    return m;
  };
  const remote = parse(remoteBody), local = parse(localBody);
  const added = [], replaced = [], kept = [];
  const out = new Map(remote);
  for (const [k, v] of local) {
    if (!remote.has(k)) { out.set(k, v); added.push(k); }
    else if (remote.get(k) !== v) { out.set(k, v); replaced.push(k); }
  }
  for (const k of remote.keys()) if (!local.has(k)) kept.push(k);
  const names = [...out.keys()].sort();
  const body = names.map(k => `export ${k}='${out.get(k).replace(/'/g, "'\\''")}'`).join('\n');
  return { body: body ? body + '\n' : '', added: added.sort(), replaced: replaced.sort(), kept: kept.sort() };
}

/**
 * Build the body of ~/.recon_keys from a creds.env, applying the alias map and the allowlist.
 * @returns {{body:string, names:string[], skipped:string[]}}
 *   names   — keys that will be on the box
 *   skipped — recon keys that are DECLARED but empty. Reported, because an empty key is the
 *             difference between "this source found nothing" and "this source was never asked",
 *             and the two are indistinguishable downstream.
 */
export function reconKeysFrom(credsPath) {
  if (!credsPath || !existsSync(credsPath)) return { body: '', names: [], skipped: [] };
  const out = new Map();
  const skipped = [];
  for (const line of readFileSync(credsPath, 'utf8').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const eq = t.indexOf('=');
    if (eq < 1) continue;
    const rawName = t.slice(0, eq).trim();
    const name = KEY_ALIASES[rawName] || rawName;
    if (!RECON_KEY_NAMES.has(name)) continue;
    const val = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    if (!val) { skipped.push(name); continue; }
    out.set(name, val);
  }
  const names = [...out.keys()].sort();
  const body = names.map(k => `export ${k}='${out.get(k).replace(/'/g, "'\\''")}'`).join('\n');
  return { body: body ? body + '\n' : '', names, skipped };
}

/**
 * Tools the pipeline shells out to, grouped by which script needs them. `check` compares this
 * against the box so a missing tool is named before a run rather than inferred from a thin
 * result afterwards.
 */
export const BOX_TOOLS = {
  'round 1 (deep-discovery.sh)': ['bbot', 'subfinder', 'dnsx', 'naabu', 'httpx', 'gowitness', 'anew', 'jq'],
  'round 1 attribution (attribution.sh)': ['dnstwist', 'python3', 'curl'],
  'round 2 (deep-discovery-r2.sh)': ['github-subdomains', 'tlsx', 'alterx', 'puredns', 'massdns', 'cewl', 'cero'],
  'round 3 (round3.sh)': ['amass', 'gau', 'waybackurls', 'katana'],
  'ml prediction (subwiz-run.sh)': ['subwiz'],
};
