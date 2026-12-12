#!/usr/bin/env node
// ec2-monitor.mjs — lifecycle + deployment bridge for the Monitor-Server (t3.micro).
//
// Commands:
//   status            instance state
//   ip                public IP
//   start             start instance, wait, print IP
//   stop              stop instance
//   push              upload all monitor scripts + creds.env + programs.json to ~/monitor/
//   setup             push + run monitor-setup.sh (install tools + create services)
//   deploy            push + restart both services
//   logs <service>    live-tail a service log (certstream-monitor or continuous-recon)
//   ssh               open interactive SSH session
//   refresh-watchlist re-generate programs.json from latest bounty-targets-data, then push
//
// Env overrides:
//   MONITOR_AWS_PROFILE (recon), MONITOR_AWS_REGION (us-east-2), MONITOR_INSTANCE_ID
//   MONITOR_SSH_KEY (~\Downloads\recon.pem), MONITOR_SSH_USER (ubuntu)

import { execFileSync, execSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));

const PROFILE  = process.env.MONITOR_AWS_PROFILE || "recon";
const REGION   = process.env.MONITOR_AWS_REGION  || "us-east-2";
const INSTANCE = process.env.MONITOR_INSTANCE_ID || "i-YOURMONITORINSTANCE";
const SSH_KEY  = process.env.MONITOR_SSH_KEY  || path.join(process.env.USERPROFILE || process.env.HOME, "Downloads", "recon.pem");
const SSH_USER = process.env.MONITOR_SSH_USER || "ubuntu";

function aws(args) {
  return execFileSync("aws", ["--profile", PROFILE, "--region", REGION, "ec2", ...args],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}
const q = (expr) =>
  aws(["describe-instances", "--instance-ids", INSTANCE, "--query", expr, "--output", "text"]);
const state = () => q("Reservations[].Instances[].State.Name");
const ipv4  = () => q("Reservations[].Instances[].PublicIpAddress");
const dnsName = () => q("Reservations[].Instances[].PublicDnsName");
const host  = () => dnsName() || ipv4();

const SSH_OPTS = ["-i", SSH_KEY, "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30"];
const sshTarget = () => `${SSH_USER}@${host()}`;

function ssh(cmd, opts = {}) {
  const args = [...SSH_OPTS, sshTarget(), cmd];
  if (opts.capture) {
    return execFileSync("ssh", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: opts.timeout || 60000 });
  }
  execFileSync("ssh", args, { stdio: "inherit", timeout: opts.timeout || 60000 });
}

function scp(from, to) {
  execFileSync("scp", ["-r", ...SSH_OPTS, from, to], { stdio: "inherit", timeout: 5 * 60 * 1000 });
}

const MONITOR_SCRIPTS = [
  'baseline.mjs',
  'monitor-feed.mjs',
  'certstream-monitor.mjs',
  'continuous-recon.mjs',
  'weekly-recon.mjs',
  'report-server.mjs',
  'generate-watchlist.mjs',
  'extract-trackers.mjs',
  'monitor-setup.sh',
  'programs.json',
  'creds.env',
];

const cmd = process.argv[2];
const arg1 = process.argv[3];

switch (cmd) {
  case 'status': {
    const s = state();
    const ip = s === 'running' ? ipv4() : '-';
    console.log(`Monitor-Server: ${s}  IP: ${ip}`);
    if (s === 'running') {
      try {
        const out = ssh('systemctl is-active certstream-monitor continuous-recon 2>/dev/null || true', { capture: true });
        const [cs, cr] = out.trim().split('\n');
        console.log(`  certstream-monitor: ${cs || 'unknown'}`);
        console.log(`  continuous-recon:   ${cr || 'unknown'}`);
      } catch {}
    }
    break;
  }

  case 'ip':
    console.log(host());
    break;

  case 'start': {
    const cur = state();
    if (cur === 'running') { console.log(`Already running: ${ipv4()}`); break; }
    console.log('Starting Monitor-Server…');
    aws(["start-instances", "--instance-ids", INSTANCE]);
    process.stdout.write('Waiting');
    for (let i = 0; i < 60; i++) {
      await new Promise(r => setTimeout(r, 3000));
      process.stdout.write('.');
      if (state() === 'running') break;
    }
    console.log(`\nRunning: ${ipv4()}`);
    break;
  }

  case 'stop':
    console.log('Stopping Monitor-Server…');
    aws(["stop-instances", "--instance-ids", INSTANCE]);
    console.log('Stop initiated.');
    break;

  case 'push': {
    console.log('Uploading monitor scripts to ~/monitor/…');
    ssh('mkdir -p ~/monitor/baselines');
    for (const f of MONITOR_SCRIPTS) {
      const local = path.join(HERE, f);
      if (!existsSync(local)) { console.log(`  skip ${f} (not found)`); continue; }
      scp(local, `${sshTarget()}:~/monitor/${f}`);
      console.log(`  ✓ ${f}`);
    }
    console.log('Push complete.');
    break;
  }

  case 'setup': {
    console.log('Running full setup (push + install)…');
    ssh('mkdir -p ~/monitor/baselines');
    for (const f of MONITOR_SCRIPTS) {
      const local = path.join(HERE, f);
      if (!existsSync(local)) continue;
      scp(local, `${sshTarget()}:~/monitor/${f}`);
      console.log(`  ✓ ${f}`);
    }
    console.log('\nRunning monitor-setup.sh on server…');
    ssh('bash ~/monitor/monitor-setup.sh', { timeout: 10 * 60 * 1000 });
    break;
  }

  case 'deploy': {
    console.log('Deploying (push + restart services)…');
    ssh('mkdir -p ~/monitor/baselines');
    for (const f of MONITOR_SCRIPTS) {
      const local = path.join(HERE, f);
      if (!existsSync(local)) continue;
      scp(local, `${sshTarget()}:~/monitor/${f}`);
      console.log(`  ✓ ${f}`);
    }
    console.log('\nRestarting services…');
    ssh('sudo systemctl restart certstream-monitor continuous-recon');
    console.log('Services restarted.');
    ssh('sleep 2 && systemctl is-active certstream-monitor continuous-recon', { capture: false });
    break;
  }

  case 'logs': {
    const svc = arg1 || 'certstream-monitor';
    if (!['certstream-monitor', 'continuous-recon'].includes(svc)) {
      console.error('Usage: logs <certstream-monitor|continuous-recon>');
      process.exit(1);
    }
    console.log(`Tailing ${svc} logs (Ctrl+C to stop)…\n`);
    try {
      execFileSync("ssh", [...SSH_OPTS, sshTarget(), `journalctl -u ${svc} -f --no-pager -n 50`],
        { stdio: "inherit", timeout: 30 * 60 * 1000 });
    } catch {}
    break;
  }

  case 'pull-feed': {
    const localFeed = path.join(HERE, 'monitor-feed');
    if (!existsSync(localFeed)) execSync(`mkdir "${localFeed}"`);
    scp(`${sshTarget()}:~/monitor/hunt-feed/live.jsonl`, path.join(localFeed, 'live.jsonl'));
    console.log(`✓ hunt feed saved to ${localFeed}/live.jsonl  →  node hunt/hunt-feed.mjs pull --local`);
    break;
  }
  case 'pull-logs': {
    console.log('Pulling log files from Monitor-Server…');
    const localLogs = path.join(HERE, 'monitor-logs');
    if (!existsSync(localLogs)) execSync(`mkdir "${localLogs}"`);
    scp(`${sshTarget()}:~/monitor/logs/*.log`, localLogs);
    console.log(`✓ Logs saved to ${localLogs}/`);
    break;
  }

  case 'ssh':
    console.log(`Connecting to Monitor-Server…`);
    try {
      execFileSync("ssh", [...SSH_OPTS, sshTarget()], { stdio: "inherit", timeout: 30 * 60 * 1000 });
    } catch {}
    break;

  case 'refresh-watchlist': {
    console.log('Regenerating programs.json from latest bounty-targets-data…');
    execFileSync(process.execPath, [path.join(HERE, '..', 'recon', 'generate-watchlist.mjs'), '--refresh'], { stdio: 'inherit' });
    console.log('\nPushing updated programs.json to server…');
    scp(path.join(HERE, 'programs.json'), `${sshTarget()}:~/monitor/programs.json`);
    console.log('✓ Watchlist updated. Restart services to pick it up:');
    console.log('  node monitor/ec2-monitor.mjs deploy');
    break;
  }

  default:
    console.log(`ec2-monitor.mjs — Monitor-Server management

Commands:
  status              Instance state + service status
  ip                  Public IP
  start               Start the instance
  stop                Stop the instance
  push                Upload scripts to ~/monitor/
  setup               Push + install tools + create systemd services
  deploy              Push + restart services
  logs <service>      Live-tail service logs
  ssh                 Interactive SSH session
  refresh-watchlist   Regenerate programs.json + push

Services: certstream-monitor, continuous-recon`);
}
