#!/usr/bin/env node
// ec2-recon.mjs — lifecycle + orchestration bridge for the EC2 recon node.
//
// The heavy subdomain enumeration runs ONLY on the box (see the deep-discovery skill). This file
// is the thin driver: it uploads seed roots and the box scripts, launches the pipeline, polls,
// pulls the results back, and powers the box off again.
//
// Lifecycle (AWS API only — IAM user has NO terminate permission):
//   status          instance state (running/stopped/…)
//   status <run>    check if a recon run is complete (reads remote .DONE marker)
//   ip              public DNS / IP of the running box
//   start           start the instance, wait until running, print IP
//   stop            stop the instance
//   check           box reachable + every pipeline script and tool present (run this BEFORE a run)
//
// Orchestration (SSH/SCP into the box):
//   auto <engdir> <run> [--org "Org"] [--no-round2] [--round3] [--shots] [--no-stop]
//       THE INTENDED PATH. start → push → round1 → round2 → poll → pull → stop, so the box is
//       billed only
//       while it is working. Long-running (tens of minutes to hours) — launch it in background.
//   run <engdir> <run> [--org "Org"] [--no-attribution]
//       Round 1: push roots + scripts + keys, launch deep-discovery.sh detached.
//   round2 <engdir> <run> [--org "Org"]       second pass, emits only hosts NEW vs round 1
//   round3 <engdir> <run>                     third pass: deeper passive + leftovers
//   push-scripts | push-roots <engdir> <run> | pull <engdir> <run> | tail <run> | mark-done <run>
//   refresh-resolvers  re-fetch + dnsvalidator-revalidate the resolver lists (do this weekly;
//                      a stale list hides real hosts AND invents fake ones)
//   provision       full box provisioning via recon/ec2/ec2-setup.sh (Go tools, massdns, bbot…)
//   install-tools   minimal Go-tool install only — prefer `provision`
//
// NOTE: a stop→start cycle gives the instance a NEW public IP/DNS (no Elastic IP), so always
// re-query `ip` after a start; never hardcode the host across a stop/start.
//
// Env overrides:
//   RECON_AWS_PROFILE (recon), RECON_AWS_REGION (us-east-2), RECON_INSTANCE_ID
//   RECON_SSH_KEY     (~\Downloads\recon.pem)
//   RECON_SSH_USER    (ubuntu)
//   RECON_EC2_DIR     (recon/ec2) — where the box-side shell scripts are read from
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, existsSync, renameSync, readdirSync, copyFileSync, cpSync, statSync, rmSync } from "node:fs";
import path from "node:path";
import { boxDir, requireScripts, reconKeysFrom, mergeReconKeys, enrichDeps, libDepsOf, BOX_SH, BOX_MJS, BOX_HOME_FILES, BOX_TOOLS, REQUIRED_SH, ROUND2_SH, ROUND3_SH } from "./ec2-box.mjs";
import { bucketPath } from '../lib/recon-buckets.mjs';

const PROFILE  = process.env.RECON_AWS_PROFILE || "recon";
const REGION   = process.env.RECON_AWS_REGION  || "us-east-2";
const INSTANCE = process.env.RECON_INSTANCE_ID || "i-YOURRECONINSTANCE";
const SSH_KEY  = process.env.RECON_SSH_KEY  || path.join(process.env.USERPROFILE || process.env.HOME, "Downloads", "recon.pem");
const SSH_USER = process.env.RECON_SSH_USER || "ubuntu";

function aws(args, opts = {}) {
  const out = execFileSync("aws", ["--profile", PROFILE, "--region", REGION, "ec2", ...args],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...opts });
  return (out || "").trim();
}
const q = (expr) =>
  aws(["describe-instances", "--instance-ids", INSTANCE, "--query", expr, "--output", "text"]);
const state = () => q("Reservations[].Instances[].State.Name");
const dns   = () => q("Reservations[].Instances[].PublicDnsName");
const ipv4  = () => q("Reservations[].Instances[].PublicIpAddress");
const host  = () => dns() || ipv4();

const SSH_OPTS = ["-i", SSH_KEY, "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30"];
const sshTarget = () => `${SSH_USER}@${host()}`;
const HERE = path.dirname(process.argv[1]);

function ssh(cmd, opts = {}) {
  const args = [...SSH_OPTS, sshTarget(), cmd];
  if (opts.capture) {
    return execFileSync("ssh", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: opts.timeout || 60000 });
  }
  execFileSync("ssh", args, { stdio: opts.stdio || "inherit", timeout: opts.timeout || 60000 });
}

function scp(from, to, opts = {}) {
  execFileSync("scp", ["-r", ...SSH_OPTS, from, to],
    { stdio: opts.stdio || "inherit", timeout: opts.timeout || 10 * 60 * 1000 });
}

const sleepSync = (ms) => { try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { } };

const credsPath = () => {
  const a = process.env.CREDS || path.resolve('creds.env');
  const b = path.join(HERE, '..', 'creds.env');
  return existsSync(a) ? a : existsSync(b) ? b : null;
};

/**
 * Upload the box scripts. Shell scripts all land in ONE directory because deep-discovery.sh
 * sources watchdog.sh and attribution.sh from its own $SCRIPT_DIR; split them up and the pipeline
 * runs unsupervised and without Phase A while still reporting success.
 */
function pushScriptsToEC2() {
  const dir = boxDir(HERE);
  ssh('mkdir -p ~/hunt-scripts', { timeout: 15000 });

  const shPresent = BOX_SH.filter(s => existsSync(path.join(dir, s)));
  const shMissing = BOX_SH.filter(s => !existsSync(path.join(dir, s)));
  for (const s of shPresent) scp(path.join(dir, s), `${sshTarget()}:~/hunt-scripts/${s}`, { timeout: 60000 });
  ssh('chmod +x ~/hunt-scripts/*.sh 2>/dev/null || true', { timeout: 15000 });
  console.log(`[ec2-recon] ${shPresent.length}/${BOX_SH.length} box script(s) → ~/hunt-scripts/  (from ${dir})`);
  if (shMissing.length) console.log(`[ec2-recon] ! absent from ${dir}: ${shMissing.join(', ')}`);

  // Resolver lists go to $HOME — that is where puredns/shuffledns read them from. The scripts
  // self-download from upstream when absent, so this is a speed-up, not a requirement.
  for (const f of BOX_HOME_FILES) {
    const p = path.join(dir, f);
    if (existsSync(p)) scp(p, `${sshTarget()}:~/${f}`, { timeout: 120000 });
  }

  // BOX_MJS entries are framework-relative (e.g. 'crawl/csp-mine.mjs') but must land FLAT in
  // ~/hunt-scripts/, because deep-enrich.mjs spawns each by bare name from its own directory.
  const FW = path.join(HERE, '..');
  const mjsMissing = BOX_MJS.filter(s => !existsSync(path.join(FW, s)));
  const mjsPresent = BOX_MJS.filter(s => existsSync(path.join(FW, s)));
  for (const s of mjsPresent) scp(path.join(FW, s), `${sshTarget()}:~/hunt-scripts/${path.basename(s)}`, { timeout: 30000 });
  console.log(`[ec2-recon] ${mjsPresent.length}/${BOX_MJS.length} enrichment script(s) uploaded`);
  if (mjsMissing.length) console.log(`[ec2-recon] ! not found in the framework: ${mjsMissing.join(', ')}`);

  // Shared libs go to $HOME/lib, NOT hunt-scripts: the scripts land flat in ~/hunt-scripts/, so
  // an `import '../lib/x.mjs'` inside one resolves to ~/lib/x.mjs. Get this wrong and the script
  // throws at import time and writes an empty bucket — which looks like a source finding nothing.
  const libs = libDepsOf(mjsPresent, FW, (p) => readFileSync(p, 'utf8'));
  if (libs.length) {
    ssh('mkdir -p ~/lib', { timeout: 15000 });
    for (const l of libs) scp(path.join(FW, l), `${sshTarget()}:~/${l}`, { timeout: 30000 });
    console.log(`[ec2-recon] ${libs.length} shared lib(s) → ~/lib/: ${libs.map(l => path.basename(l)).join(', ')}`);
  }

  // A name deep-enrich spawns that nothing uploads is a step that runs a STALE copy left by an
  // older bridge, or fails and writes an empty bucket. Either way it reads as "found nothing".
  try {
    const de = readFileSync(path.join(FW, 'recon', 'deep-enrich.mjs'), 'utf8');
    const pushed = new Set(BOX_MJS.map(s => path.basename(s)));
    const unpushed = enrichDeps(de).filter(n => !pushed.has(n));
    if (unpushed.length) {
      console.log(`[ec2-recon] ! deep-enrich.mjs spawns ${unpushed.length} script(s) that are NOT in the push list:`);
      console.log(`[ec2-recon]   ${unpushed.join(', ')}`);
      console.log(`[ec2-recon]   Those steps will run a stale copy or write an empty bucket.`);
    }
  } catch { }

  writeReconKeys();
}

/**
 * Write ~/.recon_keys on the box. This is the file every box-side shell script sources, and the
 * file ec2-setup.sh turns into bbot's secrets.yml. The old bridge uploaded creds.env and passed
 * each pair as an inline `K=V` prefix on the nohup line instead, which (a) reached only
 * deep-discovery.sh's own environment and not the scripts it spawns, (b) never reached bbot at
 * all, (c) used two key names the box does not read, and (d) put the engagement's target
 * passwords and the operator's phone number on a recon box that has no use for them.
 */
function writeReconKeys() {
  const creds = credsPath();
  const { body, names, skipped } = reconKeysFrom(creds);

  // Read what the box already has FIRST. It was provisioned by hand and holds keys that exist in
  // no creds.env anywhere — overwriting them silently downgrades every future run to free
  // sources, which looks like a smaller target rather than a broken box.
  let remoteBody = '';
  try { remoteBody = ssh('cat ~/.recon_keys 2>/dev/null || true', { capture: true, timeout: 20000 }); } catch { }
  const remoteCount = (remoteBody.match(/^(export\s+)?[A-Z_0-9]+=\S/gm) || []).length;

  if (!names.length) {
    if (remoteCount) {
      console.log(`[ec2-recon] ~/.recon_keys: keeping the box's existing ${remoteCount} key(s) — local creds.env has none to add.`);
      return;   // nothing to merge; do NOT touch the file
    }
    console.log(`[ec2-recon] ! no recon API keys locally AND none on the box.`);
    console.log('[ec2-recon]   Every key-gated source will be SKIPPED, not empty. A thin result from a');
    console.log('[ec2-recon]   keyless run is not evidence that the target is small.');
    return;
  }

  const { body: merged, added, replaced, kept } = mergeReconKeys(remoteBody, body);
  if (!added.length && !replaced.length) {
    console.log(`[ec2-recon] ~/.recon_keys: already current (${kept.length} key(s) on box, nothing to change)`);
    return;
  }
  console.log(`[ec2-recon] ~/.recon_keys: +${added.length} added, ${replaced.length} replaced, ${kept.length} kept from box`);
  if (added.length) console.log(`[ec2-recon]   added:    ${added.join(', ')}`);
  if (replaced.length) console.log(`[ec2-recon]   replaced: ${replaced.join(', ')}`);
  if (skipped.length) console.log(`[ec2-recon] ! declared but EMPTY locally (left as-is on box): ${skipped.join(', ')}`);

  // Back the file up before replacing it, so a mistake here is recoverable on the box itself.
  try { ssh('[ -f ~/.recon_keys ] && cp -n ~/.recon_keys ~/.recon_keys.bak || true', { timeout: 15000 }); } catch { }
  const tmp = path.join(process.env.TEMP || '/tmp', `recon_keys_${process.pid}`);
  writeFileSync(tmp, merged, { mode: 0o600 });
  try {
    scp(tmp, `${sshTarget()}:~/.recon_keys`, { timeout: 15000 });
    ssh('chmod 600 ~/.recon_keys', { timeout: 10000 });
  } finally { try { rmSync(tmp, { force: true }); } catch { } }
}

/**
 * Launch a box script detached, then PROVE it started.
 *
 * `nohup … &` returns 0 whether or not the script exists, so the previous version printed
 * "recon launched" for a script that had never been uploaded. A run that never started and a
 * target with no subdomains produce the same empty output directory, so this verifies instead:
 * the remote file must exist before launch, and the process must be alive a few seconds after.
 */
function launchOnBox({ script, args, run, env = '', logDir }) {
  const remote = `~/hunt-scripts/${script}`;
  const there = ssh(`[ -f ${remote} ] && echo YES || echo NO`, { capture: true, timeout: 15000 }).trim();
  if (there !== 'YES') {
    throw new Error(`${script} is not on the box at ${remote} — push-scripts first. ` +
      `Refusing to launch: nohup would exit 0 and leave an empty run that looks like a clean negative.`);
  }
  ssh(`mkdir -p ${logDir}`, { timeout: 15000 });
  ssh(`${env}nohup bash ${remote} ${args} > ${logDir}/run.log 2>&1 &`, { timeout: 30000 });
  sleepSync(6000);
  const alive = ssh(`pgrep -f '${script}' >/dev/null && echo ALIVE || echo GONE`, { capture: true, timeout: 15000 }).trim();
  if (alive !== 'ALIVE') {
    let tail = '';
    try { tail = ssh(`tail -n 15 ${logDir}/run.log 2>/dev/null || true`, { capture: true, timeout: 15000 }); } catch { }
    throw new Error(`${script} exited within 6s of launch — it did not start.\n--- ${logDir}/run.log ---\n${tail}`);
  }
  console.log(`[ec2-recon] ${script} running (pid alive), log: ${logDir}/run.log`);
}

/** Is this run finished? Mirrors the .DONE marker deep-discovery.sh writes into final/. */
function runDone(run) {
  try {
    return ssh(`{ [ -f ~/recon/deep-${run}/final/.DONE ] || [ -f ~/RECON-COMPLETE ]; } && echo DONE || echo RUNNING`,
      { capture: true, timeout: 20000 }).trim() === 'DONE';
  } catch { return false; }
}

function ensureNodeOnEC2() {
  try {
    const ver = ssh('node --version 2>/dev/null || echo MISSING', { capture: true, timeout: 15000 }).trim();
    if (ver !== 'MISSING') { console.log(`[ec2-recon] Node.js: ${ver}`); return; }
  } catch {}
  console.log('[ec2-recon] installing Node.js on EC2…');
  ssh('curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - && sudo apt-get install -y nodejs', { timeout: 5 * 60 * 1000 });
  const ver = ssh('node --version', { capture: true, timeout: 15000 }).trim();
  console.log(`[ec2-recon] Node.js installed: ${ver}`);
}

/**
 * Seed roots for a WIDE sweep, read from the engagement's scope file.
 *
 * Only `*.x` entries become roots. This is a scope decision, not a parsing convenience: the box
 * pipeline treats each root as a suffix and enumerates everything beneath it, so seeding a root
 * authorizes the whole tree. A bare `x` or `=x` entry in a client scope file means that host —
 * on an apex-only ROE, turning it into a root would send the powerhouse at subdomains nobody
 * authorized. `--allow-apex-seeds` exists for the case where the operator has confirmed the tree
 * is in scope but the file is written as bare hosts; it has to be typed, so it appears in the
 * command history next to the run it justified.
 */
function extractRoots(engdir, { allowApex = false } = {}) {
  const scopeFile = path.join(engdir, "scope.md");
  if (!existsSync(scopeFile)) throw new Error(`no scope.md in ${engdir}`);
  const text = readFileSync(scopeFile, "utf8");
  const roots = [], apexOnly = [];
  for (const line of text.split(/\r?\n/)) {
    const l = line.trim();
    if (l.startsWith("!") || !l || l.startsWith("#") || l.startsWith("```")) continue;
    const m = l.match(/^\*\.(.+)$/);
    if (m) { roots.push(m[1].toLowerCase()); continue; }
    const bare = l.replace(/^=/, "").trim().toLowerCase();
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(bare)) apexOnly.push(bare);
  }
  if (roots.length) return [...new Set(roots)];
  if (allowApex && apexOnly.length) {
    console.log(`[ec2-recon] --allow-apex-seeds: seeding ${apexOnly.length} non-wildcard host(s) as roots`);
    console.log(`[ec2-recon]   The box will enumerate the FULL TREE under each. Confirm that is in scope.`);
    return [...new Set(apexOnly)];
  }
  throw new Error(
    `no wildcard roots (*.domain) in ${scopeFile}` +
    (apexOnly.length
      ? `\n  ${apexOnly.length} non-wildcard entr(y/ies) present: ${apexOnly.slice(0, 5).join(', ')}${apexOnly.length > 5 ? ', …' : ''}` +
      `\n  A WIDE sweep enumerates the whole tree under a root, which those entries do not authorize.` +
      `\n  If the tree IS in scope, re-run with --allow-apex-seeds.`
      : `\n  Nothing to enumerate — a fixed host list needs no WIDE sweep; test those hosts directly.`)
  );
}

const argv = process.argv.slice(2);
const cmd = (argv[0] || "status").toLowerCase();
const arg1 = argv[1], arg2 = argv[2];
const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : null; };

try {
  switch (cmd) {
    case "status": {
      if (arg1) {
        const s = state();
        if (s !== "running") { console.log(`instance ${s || "unknown"} — cannot check run`); break; }
        try {
          // Two markers, because two generations of this bridge wrote different ones:
          //   final/.DONE        — deep-discovery.sh writes it when round 1 completes
          //   ~/RECON-COMPLETE   — recon-run.sh's EXIT trap (the wrapper the older bridge used)
          // Checking only one of them reports a finished run as still running forever.
          //
          // The printed phrase is a CONTRACT, not cosmetic: core/pipeline.mjs gates the whole
          // recon phase on /RECON-COMPLETE present|run finished/. This bridge used to print the
          // bare word "RECON-COMPLETE", which does not match that pattern, so on any engagement
          // without a vendored copy of the older bridge the gate could never see completion.
          const out = ssh(
            `if [ -f ~/recon/deep-${arg1}/final/.DONE ] || [ -f ~/RECON-COMPLETE ]; then ` +
            `echo 'RECON-COMPLETE present (run finished)'; else echo 'in-progress'; fi`,
            { capture: true, timeout: 15000 }
          );
          console.log(out.trim());
        } catch { console.log("in-progress (ssh check failed)"); }
      } else {
        console.log(state() || "unknown");
      }
      break;
    }

    case "ip": console.log(host() || "(no public IP — instance not running?)"); break;

    case "start": {
      const s = state();
      if (s !== "running") {
        aws(["start-instances", "--instance-ids", INSTANCE], { stdio: "ignore" });
        aws(["wait", "instance-running", "--instance-ids", INSTANCE], { stdio: "ignore" });
      }
      console.log(`running  ${host()}`);
      break;
    }

    case "stop": {
      const s = state();
      if (s === "running" || s === "pending") {
        aws(["stop-instances", "--instance-ids", INSTANCE], { stdio: "ignore" });
        console.log("stopping");
      } else {
        console.log(`no-op (state=${s || "unknown"})`);
      }
      break;
    }

    case "push-scripts": {
      console.log('[ec2-recon] uploading scripts + creds to EC2…');
      ensureNodeOnEC2();
      pushScriptsToEC2();
      break;
    }

    case "install-tools": {
      console.log('[ec2-recon] installing recon tools on EC2…');
      ensureNodeOnEC2();
      ssh([
        'sudo apt-get update -qq',
        'sudo apt-get install -y -qq nmap curl dnsutils jq',
        'command -v go >/dev/null || { wget -q https://go.dev/dl/go1.22.5.linux-amd64.tar.gz -O /tmp/go.tar.gz && sudo tar -C /usr/local -xzf /tmp/go.tar.gz && echo "export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin" >> ~/.bashrc; }',
        'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin',
        'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null',
        'go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest 2>/dev/null',
        'go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest 2>/dev/null',
        'go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest 2>/dev/null',
        'go install -v github.com/gwen001/github-subdomains@latest 2>/dev/null',
        'go install -v github.com/Josue87/gotator@latest 2>/dev/null',
        'echo "Tools installed. Add to PATH: export PATH=$PATH:$HOME/go/bin"',
      ].join(' && '), { timeout: 10 * 60 * 1000 });
      console.log('[ec2-recon] tools installed');
      break;
    }

    case "check": {
      const s = state();
      console.log(`instance: ${s || 'unknown'}`);
      if (s !== 'running') { console.log('start it first: node recon/ec2-recon.mjs start'); process.exitCode = 1; break; }
      console.log(`host:     ${host()}`);
      const dir = boxDir(HERE);
      const localMissing = BOX_SH.filter(f => !existsSync(path.join(dir, f)));
      console.log(`\nlocal box scripts (${dir}): ${BOX_SH.length - localMissing.length}/${BOX_SH.length}`);
      if (localMissing.length) console.log(`  MISSING: ${localMissing.join(', ')}`);
      const remote = ssh(`ls ~/hunt-scripts/ 2>/dev/null || true`, { capture: true, timeout: 20000 });
      const onBox = new Set(remote.split(/\s+/).filter(Boolean));
      const notPushed = BOX_SH.filter(f => !onBox.has(f));
      console.log(`on box (~/hunt-scripts): ${BOX_SH.length - notPushed.length}/${BOX_SH.length}`);
      if (notPushed.length) console.log(`  NOT PUSHED: ${notPushed.join(', ')}  → run push-scripts`);
      const keys = ssh(`[ -f ~/.recon_keys ] && grep -c '^export' ~/.recon_keys || echo 0`, { capture: true, timeout: 15000 }).trim();
      console.log(`~/.recon_keys: ${keys} key(s)`);
      if (keys === '0') console.log('  ! keyless — passive sources will be a fraction of the real surface');
      console.log('');
      let anyMissing = notPushed.length > 0 || localMissing.length > 0;
      for (const [group, tools] of Object.entries(BOX_TOOLS)) {
        const probe = tools.map(t => `printf '%-22s' ${t}; command -v ${t} >/dev/null 2>&1 && echo ok || echo MISSING`).join('; ');
        const out = ssh(`export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin; ${probe}`, { capture: true, timeout: 40000 });
        const miss = out.split('\n').filter(l => /MISSING/.test(l)).map(l => l.split(/\s+/)[0]);
        console.log(`${group}: ${tools.length - miss.length}/${tools.length}${miss.length ? `   MISSING: ${miss.join(', ')}` : ''}`);
        if (miss.length) anyMissing = true;
      }
      if (anyMissing) {
        console.log('\n! Something is missing. A run with a missing tool still exits 0 and still writes');
        console.log('  buckets — just emptier ones. Fix these first: node recon/ec2-recon.mjs provision');
        process.exitCode = 1;
      } else {
        console.log('\n✓ box is ready');
      }
      break;
    }

    /**
     * refresh-resolvers — re-fetch the resolver lists and re-validate them, WITHOUT running the
     * full provisioner.
     *
     * `provision` would do this too, but it also re-runs every `go install`, which repopulates
     * the ~3GB Go module cache for no benefit when nothing needs rebuilding. The resolver lists
     * are ~200KB and perishable; the Go toolchain is neither. Separating them means the thing you
     * need weekly does not cost a 3GB rebuild.
     */
    case "refresh-resolvers": {
      const before = ssh(`wc -l < ~/resolvers.txt 2>/dev/null || echo 0`, { capture: true, timeout: 20000 }).trim();
      console.log(`[ec2-recon] current list: ${before} resolver(s)`);
      console.log('[ec2-recon] re-fetching + re-validating (dnsvalidator can take several minutes)…');
      ssh([
        'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin',
        // Keep a copy: a failed validation must never leave the box with a crippled list.
        '[ -s ~/resolvers.txt ] && cp -f ~/resolvers.txt ~/resolvers.txt.prev || true',
        'wget -q --timeout=60 https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt -O ~/resolvers.new && [ -s ~/resolvers.new ] && mv -f ~/resolvers.new ~/resolvers.txt || { rm -f ~/resolvers.new; echo "FETCH FAILED — keeping previous list"; }',
        'wget -q --timeout=60 https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt -O ~/resolvers-trusted.new && [ -s ~/resolvers-trusted.new ] && mv -f ~/resolvers-trusted.new ~/resolvers-trusted.txt || rm -f ~/resolvers-trusted.new',
        'echo "fetched: $(wc -l < ~/resolvers.txt) resolver(s), $(wc -l < ~/resolvers-trusted.txt) trusted"',
        'if command -v dnsvalidator >/dev/null 2>&1; then ' +
        '  timeout 1800 dnsvalidator -tL ~/resolvers.txt -threads 50 -o ~/resolvers.validated >/dev/null 2>&1; ' +
        '  n=$(wc -l < ~/resolvers.validated 2>/dev/null || echo 0); ' +
        '  if [ "$n" -gt 500 ]; then mv -f ~/resolvers.validated ~/resolvers.txt; echo "validated: $n survived"; ' +
        '  else rm -f ~/resolvers.validated; echo "VALIDATION THIN ($n) — kept the upstream list; validation itself likely failed"; fi; ' +
        'else echo "dnsvalidator absent — run provision to install it"; fi',
        'echo "final: $(wc -l < ~/resolvers.txt) resolver(s)"',
      ].join('; '), { timeout: 35 * 60 * 1000 });
      break;
    }

    case "provision": {
      console.log('[ec2-recon] provisioning box via recon/ec2/ec2-setup.sh (10-20 min, idempotent)…');
      ensureNodeOnEC2();
      pushScriptsToEC2();
      ssh('bash ~/hunt-scripts/ec2-setup.sh', { timeout: 40 * 60 * 1000 });
      console.log('[ec2-recon] provisioned — verify with: node recon/ec2-recon.mjs check');
      break;
    }

    case "push-roots":
    case "run":
    case "round2":
    case "round3": {
      if (!arg1 || !arg2) { console.error(`usage: node recon/ec2-recon.mjs ${cmd} <engagement-dir> <run> [--org "Org"]`); process.exit(2); }
      const engdir = path.resolve(arg1);
      const run = arg2;
      const org = opt("--org");
      const roots = extractRoots(engdir, { allowApex: argv.includes("--allow-apex-seeds") });
      console.log(`[ec2-recon] roots: ${roots.join(", ")}`);

      // Fail before touching the box if a script the launch invokes by name is absent locally.
      const need = cmd === "round2" ? ROUND2_SH : cmd === "round3" ? ROUND3_SH : REQUIRED_SH;
      if (cmd !== "push-roots") requireScripts(need, boxDir(HERE));

      const rootsTmp = path.join(process.env.TEMP || "/tmp", `recon-roots-${run}.txt`);
      writeFileSync(rootsTmp, roots.join("\n") + "\n");
      scp(rootsTmp, `${sshTarget()}:~/recon-roots-${run}.txt`);
      console.log(`[ec2-recon] roots uploaded → ~/recon-roots-${run}.txt`);

      if (cmd === "push-roots") break;

      console.log('[ec2-recon] ensuring scripts + keys + Node.js on EC2…');
      ensureNodeOnEC2();
      pushScriptsToEC2();

      // Env for the box scripts. Keys come from ~/.recon_keys (which every box script sources),
      // NOT from an inline prefix — see writeReconKeys. Only the run-shaping knobs go here.
      let env = '';
      if (org) env += `DD_ORG="${org}" ORG="${org}" `;
      for (const k of ['DD_INTERNAL_ROOTS', 'DD_APK_PKGS', 'DD_SEED_URL', 'DD_NEW_ZONES', 'DD_EXTRA_SVCS',
        'SCOPE_COVERS_IPS', 'RATE', 'DD_SHOTS', 'DD_DEEP_BRUTE', 'PD_WC_BATCH', 'PD_WC_TESTS']) {
        if (process.env[k]) env += `${k}="${process.env[k]}" `;
      }
      // Screenshots are off in the box script by default; --shots turns them back on for a run
      // whose purpose is visual triage rather than enumeration.
      if (argv.includes('--shots')) env += 'DD_SHOTS=1 ';

      if (cmd === "round2") {
        env += `RUN="${run}" `;
        launchOnBox({ script: 'deep-discovery-r2.sh', args: `~/recon-roots-${run}.txt ~/recon/deep-${run}/final`, run, env, logDir: `~/recon/deep-${run}-r2` });
        console.log(`[ec2-recon] round 2 launched — emits only hosts NEW vs round 1`);
        break;
      }
      if (cmd === "round3") {
        launchOnBox({ script: 'round3.sh', args: `~/recon-roots-${run}.txt ${run}`, run, env, logDir: `~/recon/deep-${run}/round3` });
        console.log(`[ec2-recon] round 3 launched`);
        break;
      }

      // Phase A (attribution.sh) is the org-owned-apex expansion: reverse-WHOIS, SEC EDGAR
      // Exhibit-21, tracker-ID, dnstwist, SPF/DMARC chain, Entra tenant, crt.sh org-SQL,
      // favicon/ssl-org — then ownership VERIFICATION. deep-discovery.sh gates it behind
      // DD_ATTRIBUTION and defaults it OFF, so every run so far has skipped the single biggest
      // source of new roots. Default it ON here; --no-attribution opts out.
      if (!argv.includes("--no-attribution")) {
        env += `DD_ATTRIBUTION=1 `;
        if (!org) console.log('[ec2-recon] ! Phase A is ON but no --org given — the crt.sh org-SQL cert pivot needs the legal org name and will be weak without it.');
      } else {
        console.log('[ec2-recon] Phase A (attribution) disabled by --no-attribution — seed roots only');
      }

      launchOnBox({ script: 'deep-discovery.sh', args: `~/recon-roots-${run}.txt ${run}`, run, env, logDir: `~/recon/deep-${run}` });
      console.log(`[ec2-recon] round 1 launched: run=${run}, box=${host()}`);
      console.log(`[ec2-recon] monitor:  node recon/ec2-recon.mjs tail ${run}`);
      console.log(`[ec2-recon] status:   node recon/ec2-recon.mjs status ${run}`);
      break;
    }

    /**
     * auto — the intended path. Powers the box on, runs, polls, pulls, powers it off, so the box
     * is billed only while it is working. Long-running; launch it as a background task.
     *
     * On ANY failure the box is deliberately left RUNNING so the half-finished run can be
     * inspected. Stopping it would discard ~/recon/deep-<run>/ work and the log that explains
     * what went wrong, and the whole point of the run is that its absence of findings should be
     * explicable rather than assumed.
     */
    case "auto": {
      if (!arg1 || !arg2) { console.error('usage: node recon/ec2-recon.mjs auto <engagement-dir> <run> [--org "Org"] [--no-round2] [--round3] [--shots] [--no-stop]'); process.exit(2); }
      const engdir = path.resolve(arg1), run = arg2;
      const org = opt("--org");
      const wantStop = !argv.includes("--no-stop");
      const maxMin = Number(opt("--max-minutes") || process.env.RECON_MAX_MINUTES || 480);
      requireScripts(REQUIRED_SH, boxDir(HERE));
      extractRoots(engdir, { allowApex: argv.includes("--allow-apex-seeds") }); // validate scope BEFORE paying for a box

      if (state() !== "running") {
        console.log('[auto] starting box…');
        aws(["start-instances", "--instance-ids", INSTANCE], { stdio: "ignore" });
        aws(["wait", "instance-running", "--instance-ids", INSTANCE], { stdio: "ignore" });
      }
      console.log(`[auto] box running: ${host()}`);
      for (let i = 0; i < 20; i++) {           // SSH comes up after the instance does
        try { ssh('true', { capture: true, timeout: 15000 }); break; } catch { sleepSync(15000); }
      }

      const self = process.argv[1];
      const node = process.execPath;
      const sub = (args) => execFileSync(node, [self, ...args], { stdio: 'inherit' });

      let ok = false;
      try {
        sub(['run', engdir, run, ...(org ? ['--org', org] : []), ...(argv.includes('--allow-apex-seeds') ? ['--allow-apex-seeds'] : []), ...(argv.includes('--no-attribution') ? ['--no-attribution'] : [])]);

        const deadline = Date.now() + maxMin * 60000;
        console.log(`[auto] polling every 2 min (cap ${maxMin} min)…`);
        while (Date.now() < deadline) {
          sleepSync(120000);
          if (runDone(run)) { console.log('[auto] round 1 DONE'); ok = true; break; }
          let last = '';
          try { last = ssh(`tail -n 1 ~/recon/deep-${run}/STATUS 2>/dev/null || true`, { capture: true, timeout: 20000 }).trim(); } catch { }
          const left = Math.round((deadline - Date.now()) / 60000);
          console.log(`[auto] running… ${last || '(no STATUS line yet)'}   [${left} min before cap]`);
        }
        if (!ok) throw new Error(`round 1 did not finish within ${maxMin} min — box left RUNNING for inspection (tail ${run})`);

        // Round 2 runs BY DEFAULT. It is not an optional extra: on a measured run it produced
        // 12,578 new subdomains against round 1's 1,292 — roughly 9.7x — because it is where
        // github-subdomains, direct CT, tlsx cert-SAN harvesting and permutation live. Round 1 is
        // ~88% BBOT, i.e. the same passive set everyone else already has. Opt out with --no-round2.
        if (!argv.includes('--no-round2')) {
          sub(['round2', engdir, run, ...(org ? ['--org', org] : [])]);
          const d2 = Date.now() + maxMin * 60000;
          while (Date.now() < d2) {
            sleepSync(120000);
            let done = false;
            try { done = ssh(`[ -f ~/recon/deep-${run}-r2/final/.DONE ] && echo DONE || echo RUNNING`, { capture: true, timeout: 20000 }).trim() === 'DONE'; } catch { }
            if (done) { console.log('[auto] round 2 DONE'); break; }
            console.log('[auto] round 2 running…');
          }
        }
        if (argv.includes('--round3')) sub(['round3', engdir, run]);

        sub(['pull', engdir, run]);
      } finally {
        if (ok && wantStop) {
          console.log('[auto] stopping box…');
          try { aws(["stop-instances", "--instance-ids", INSTANCE], { stdio: "ignore" }); console.log('[auto] stopped — billing ends at state=stopped'); }
          catch (e) { console.error(`[auto] ! STOP FAILED — the box is still billing. Stop it by hand: node recon/ec2-recon.mjs stop`); }
        } else if (!ok) {
          console.error('[auto] box left RUNNING (run did not complete) — inspect, then stop it by hand:');
          console.error('[auto]   node recon/ec2-recon.mjs tail ' + run);
          console.error('[auto]   node recon/ec2-recon.mjs stop');
        } else {
          console.log('[auto] --no-stop: box left running and BILLING.');
        }
      }
      break;
    }

    case "tail": {
      if (!arg1) { console.error("usage: node recon/ec2-recon.mjs tail <run>"); process.exit(2); }
      console.log(`[ec2-recon] tailing ~/recon/deep-${arg1}/run.log (Ctrl+C to stop)…`);
      try {
        ssh(`tail -f ~/recon/deep-${arg1}/run.log`, { timeout: 30 * 60 * 1000 });
      } catch (e) {
        if (e.status === 130 || /SIGINT/i.test(e.message || '')) break;
        throw e;
      }
      break;
    }

    case "pull": {
      if (!arg1 || !arg2) { console.error("usage: node recon/ec2-recon.mjs pull <engagement-dir> <run>"); process.exit(2); }
      const engdir = path.resolve(arg1);
      const run = arg2;
      const parentDir = path.join(engdir, "recon", "enum-results", run);
      mkdirSync(parentDir, { recursive: true });
      const localDir = path.join(parentDir, "deep-final");
      const remoteDir = `~/recon/deep-${run}/final`;
      console.log(`[ec2-recon] pulling ${sshTarget()}:${remoteDir} → ${localDir}`);
      scp(`${sshTarget()}:${remoteDir}`, parentDir, { timeout: 5 * 60 * 1000 });
      // scp -r copies remote "final" as "final/" inside parentDir — rename to deep-final
      const landed = path.join(parentDir, "final");
      if (existsSync(landed) && !existsSync(localDir)) {
        renameSync(landed, localDir);
      } else if (existsSync(landed) && existsSync(localDir)) {
        for (const f of readdirSync(landed)) {
          const s = path.join(landed, f);
          try {
            if (statSync(s).isFile()) copyFileSync(s, path.join(localDir, f));
            else cpSync(s, path.join(localDir, f), { recursive: true, force: true });
          } catch {}
        }
        rmSync(landed, { recursive: true, force: true });
      }
      // ── ROUND 2's output lives in a SEPARATE remote directory (deep-<run>-r2/final) and was
      // never pulled. Round 2 is the high-yield pass — 12,578 new hosts vs round 1's 1,292 on a
      // measured run — so pulling only round 1 threw away the part worth having, and the local
      // tree looked complete either way. Its files are NEW-* prefixed, so they merge without
      // colliding with round 1's buckets.
      // CASE-COLLIDING FILENAMES ACROSS A PULL
      // attribution.sh writes `unverified-apexes.txt`; deep-discovery-r2.sh writes
      // `UNVERIFIED-apexes.txt`. Both exist happily on the Linux box. Pull them onto a
      // case-insensitive filesystem (Windows here, macOS by default) and one silently overwrites
      // the other — no error, half the scope-expansion intel gone. Warn with the names, because
      // the merged file looks perfectly normal afterwards.
      try {
        const clash = ssh(
          `for d in ~/recon/deep-${run}/final ~/recon/deep-${run}-r2/final ~/recon/attrib-*/final; do ` +
          `[ -d "$d" ] && ls -1 "$d" 2>/dev/null; done | tr 'A-Z' 'a-z' | sort | uniq -d`,
          { capture: true, timeout: 20000 }).trim();
        if (clash) {
          console.log(`[ec2-recon] ! filename(s) differing only by case exist on the box:`);
          for (const c of clash.split('\n').filter(Boolean)) console.log(`[ec2-recon]     ${c}`);
          console.log(`[ec2-recon]   On this filesystem one will overwrite the other during the pull.`);
          console.log(`[ec2-recon]   Both are read by lib/related-domains.mjs, so whichever survives is still used,`);
          console.log(`[ec2-recon]   but the other one's contents are lost. Rename on the box to keep both.`);
        }
      } catch { }

      const r2Remote = `~/recon/deep-${run}-r2/final`;
      const hasR2 = (() => {
        try { return ssh(`[ -d ${r2Remote} ] && echo YES || echo NO`, { capture: true, timeout: 20000 }).trim() === 'YES'; }
        catch { return false; }
      })();
      if (hasR2) {
        const r2Local = path.join(parentDir, "deep-final-r2");
        console.log(`[ec2-recon] pulling round 2: ${r2Remote} → ${r2Local}`);
        try {
          scp(`${sshTarget()}:${r2Remote}`, parentDir, { timeout: 5 * 60 * 1000 });
          const r2Landed = path.join(parentDir, "final");
          if (existsSync(r2Landed)) {
            if (!existsSync(r2Local)) renameSync(r2Landed, r2Local);
            else {
              for (const f of readdirSync(r2Landed)) {
                const s = path.join(r2Landed, f);
                try {
                  if (statSync(s).isFile()) copyFileSync(s, path.join(r2Local, f));
                  else cpSync(s, path.join(r2Local, f), { recursive: true, force: true });
                } catch { }
              }
              rmSync(r2Landed, { recursive: true, force: true });
            }
          }
          // Merge round 2's NEW hosts into round 1's subdomains bucket so every downstream
          // consumer (probe-live, hunt-queue, the enrichment scripts) sees the full set. Keeping
          // them in a sibling directory nothing reads would make the 9.7x invisible again.
          const subsTarget = bucketPath(localDir, 'subs') || path.join(localDir, 'subdomains.txt');
          const newSubs = ['NEW-subdomains.txt', 'NEW-live.txt', 'NEW-live-real.txt', 'NEW-internal-infra.txt', 'mobile-hosts-ALL.txt']
            .map(f => path.join(r2Local, f)).filter(existsSync);
          if (newSubs.length) {
            const have = new Set(existsSync(subsTarget)
              ? readFileSync(subsTarget, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean) : []);
            const before = have.size;
            for (const f of newSubs) {
              for (const line of readFileSync(f, 'utf8').split(/\r?\n/)) {
                const h = line.trim().replace(/^https?:\/\//, '').replace(/[:/].*$/, '').toLowerCase();
                if (h && /^[a-z0-9.*_-]+\.[a-z]{2,}$/.test(h)) have.add(h);
              }
            }
            writeFileSync(subsTarget, [...have].sort().join('\n') + '\n');
            console.log(`[ec2-recon] merged round 2 into ${path.basename(subsTarget)}: ${before} → ${have.size} host(s) (+${have.size - before})`);
          }
        } catch (e) {
          console.error(`[ec2-recon] ! round 2 pull failed: ${(e.message || e).toString().split('\n')[0]}`);
          console.error(`[ec2-recon]   Round 1 is pulled; round 2's NEW hosts are still on the box at ${r2Remote}.`);
        }
      } else {
        console.log(`[ec2-recon] no round-2 output on the box (${r2Remote} absent) — round 1 only.`);
      }

      console.log(`[ec2-recon] pull complete → ${localDir}`);
      if (existsSync(path.join(localDir, ".DONE"))) {
        console.log("[ec2-recon] .DONE marker present — recon finished");
      } else {
        console.log("[ec2-recon] no .DONE yet — run still in progress (partial pull OK)");
      }
      break;
    }

    case "mark-done": {
      if (!arg1) { console.error("usage: node recon/ec2-recon.mjs mark-done <run>"); process.exit(2); }
      ssh(`touch ~/recon/deep-${arg1}/.DONE-ALL`, { timeout: 15000 });
      console.log(`[ec2-recon] marked run ${arg1} as complete`);
      break;
    }

    default:
      console.error([
        "commands:",
        "  auto <engdir> <run> [--org \"Org\"] [--no-round2] [--round3] [--shots] [--no-stop]",
        "       start→round1→round2→poll→pull→stop   (round 2 is DEFAULT: ~9.7x the new hosts)",
        "  check | provision | refresh-resolvers | status [run] | ip | start | stop",
        "  run|round2|round3 <engdir> <run> [--org \"Org\"]",
        "  pull <engdir> <run> | push-scripts | push-roots <engdir> <run> | tail <run>",
        "  install-tools | mark-done <run>",
      ].join("\n"));
      process.exit(2);
  }
} catch (e) {
  // A subprocess failure (aws/ssh/scp) carries pages of stderr, so that is trimmed to one line.
  // An Error thrown by this script is deliberate guidance — "re-run with --allow-apex-seeds",
  // "these scripts are missing", the tail of a failed launch — and printing only its first line
  // discarded exactly the part that said what to do about it.
  if (e && e.stderr) console.error("ec2-recon error:", e.stderr.toString().split("\n").filter(Boolean)[0] || e.message);
  else console.error("ec2-recon error:", (e && e.message) || String(e));
  process.exit(1);
}
