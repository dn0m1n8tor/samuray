#!/usr/bin/env node
// report-server.mjs — HTTP report server + Telegram bot command handler.
// Serves daily/weekly HTML reports and responds to Telegram commands.
//
// Usage: node report/report-server.mjs [--port 3000]
//
// Telegram commands: /status, /progress, /stats, /report, /logs

import http from 'node:http';
import https from 'node:https';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const execFileP = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const PORT = Number(opt('--port', 3000));
const REPORTS_DIR = path.join(HERE, 'reports');
const LOGS_DIR = path.join(HERE, 'logs');
const BASELINES_DIR = path.join(HERE, 'baselines');

// ── auto-load creds.env ──
(function loadCredsEnv() {
  for (const f of [process.env.CREDS, path.resolve('creds.env'), path.join(HERE, 'creds.env')].filter(Boolean)) {
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, 'utf8').split(/\r?\n/)) {
      const t = line.trim(); if (!t || t.startsWith('#')) continue;
      const eq = t.indexOf('='); if (eq < 1) continue;
      const k = t.slice(0, eq).trim(), v = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
      if (!process.env[k]) process.env[k] = v;
    }
    break;
  }
})();

const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const TG_CHAT  = process.env.TELEGRAM_CHAT_ID;

const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);
const log = (...a) => console.log(`[${ts()}]`, ...a);

// ══════════════════════════════════════════════════════════════
// TELEGRAM BOT — poll for commands and respond
// ══════════════════════════════════════════════════════════════

function tgApi(method, body = {}) {
  return new Promise((resolve) => {
    const payload = JSON.stringify(body);
    const req = https.request({
      hostname: 'api.telegram.org',
      path: `/bot${TG_TOKEN}/${method}`,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
    }, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); } catch { resolve({ ok: false }); }
      });
    });
    req.on('error', () => resolve({ ok: false }));
    req.write(payload);
    req.end();
  });
}

function sendReply(chatId, text) {
  return tgApi('sendMessage', { chat_id: chatId, text, parse_mode: 'HTML', disable_web_page_preview: true });
}

// ── get public IP ──
async function getPublicIP() {
  try {
    const resp = await new Promise((resolve) => {
      http.get('http://169.254.169.254/latest/meta-data/public-ipv4', { timeout: 2000 }, (res) => {
        let b = ''; res.on('data', c => b += c); res.on('end', () => resolve(b.trim()));
      }).on('error', () => resolve(null));
    });
    if (resp && /^\d+\.\d+\.\d+\.\d+$/.test(resp)) return resp;
  } catch {}
  return null;
}

let cachedIP = null;

// ── /status command ──
async function cmdStatus() {
  const services = ['certstream-monitor', 'continuous-recon', 'report-server'];
  const lines = [`<b>📡 Monitor Status</b>\n`];

  for (const svc of services) {
    try {
      const { stdout } = await execFileP('systemctl', ['show', svc, '--property=ActiveState,SubState,ExecMainStartTimestamp'], { encoding: 'utf8', timeout: 5000 });
      const props = {};
      for (const line of stdout.split('\n')) {
        const [k, ...v] = line.split('=');
        if (k) props[k.trim()] = v.join('=').trim();
      }
      const state = props.ActiveState || 'unknown';
      const sub = props.SubState || '';
      const started = props.ExecMainStartTimestamp || '';
      const icon = state === 'active' ? '🟢' : state === 'failed' ? '🔴' : '🟡';
      lines.push(`${icon} <b>${svc}</b>`);
      lines.push(`   State: ${state} (${sub})`);
      if (started) lines.push(`   Started: ${started}`);
    } catch {
      lines.push(`⚪ <b>${svc}</b> — unable to query`);
    }
  }

  // check if daily or weekly is running
  const progressFile = path.join(HERE, '.recon-progress');
  const firstRunFlag = path.join(HERE, '.first-run-done');
  const weeklyFlag = path.join(HERE, '.weekly-run-done');

  lines.push('');
  if (!existsSync(firstRunFlag)) {
    lines.push('📋 Cycle: <b>First run</b> (building baselines)');
  } else {
    lines.push('📋 Cycle: Regular (alerting on new finds)');
  }

  if (!existsSync(weeklyFlag)) {
    lines.push('📅 Weekly: <b>First run pending</b>');
  } else {
    const weeklyDate = readFileSync(weeklyFlag, 'utf8').trim().slice(0, 10);
    lines.push(`📅 Weekly: Last ran ${weeklyDate}`);
  }

  // weekly task progress from logs
  try {
    const { stdout: logOut } = await execFileP('journalctl', ['-u', 'continuous-recon', '--no-pager', '-n', '200'], { encoding: 'utf8', timeout: 5000 });
    const taskLines = logOut.split('\n').filter(l => l.includes('━━━ Task') || l.includes('Completed in') || l.includes('FAILED') || l.includes('WARN:'));
    let currentTask = null;
    const tasks = [];
    for (const l of taskLines) {
      const taskMatch = l.match(/Task (\d+)\/(\d+): (.+?) ━/);
      if (taskMatch) {
        currentTask = { num: taskMatch[1], total: taskMatch[2], name: taskMatch[3], status: '⏳ running' };
        tasks.push(currentTask);
        continue;
      }
      if (currentTask) {
        if (l.includes('Completed in')) {
          const dur = l.match(/Completed in (.+)/);
          currentTask.status = `✅ ${dur ? dur[1] : 'done'}`;
          currentTask = null;
        } else if (l.includes('FAILED')) {
          currentTask.status = '❌ failed';
          currentTask = null;
        } else if (l.includes('WARN:') && l.includes('invalid')) {
          currentTask.status = '⚠️ error';
          currentTask = null;
        }
      }
    }
    if (tasks.length > 0) {
      lines.push('');
      lines.push('<b>📋 Weekly Tasks:</b>');
      for (const t of tasks) {
        lines.push(`  ${t.num}/${t.total} ${t.name} — ${t.status}`);
      }
    }
  } catch {}

  // uptime
  try {
    const { stdout } = await execFileP('uptime', ['-p'], { encoding: 'utf8', timeout: 3000 });
    lines.push(`\n⏱️ Server uptime: ${stdout.trim()}`);
  } catch {}

  // memory
  try {
    const { stdout } = await execFileP('free', ['-h'], { encoding: 'utf8', timeout: 3000 });
    const memLine = stdout.split('\n').find(l => l.startsWith('Mem:'));
    if (memLine) {
      const parts = memLine.split(/\s+/);
      lines.push(`💾 Memory: ${parts[2]} used / ${parts[1]} total (${parts[6]} available)`);
    }
  } catch {}

  // disk usage
  try {
    const { stdout } = await execFileP('df', ['-h', '/'], { encoding: 'utf8', timeout: 3000 });
    const diskLine = stdout.split('\n').find(l => l.includes('/'));
    if (diskLine) {
      const parts = diskLine.split(/\s+/);
      lines.push(`💿 Disk: ${parts[2]} used / ${parts[1]} total (${parts[4]} used)`);
    }
  } catch {}

  // CPU info
  try {
    const { stdout } = await execFileP('nproc', [], { encoding: 'utf8', timeout: 3000 });
    const cores = stdout.trim();
    const { stdout: loadAvg } = await execFileP('cat', ['/proc/loadavg'], { encoding: 'utf8', timeout: 3000 });
    const loads = loadAvg.trim().split(/\s+/).slice(0, 3);
    lines.push(`🖥️ CPU: ${cores} cores | Load: ${loads.join(' / ')} (1/5/15 min)`);
  } catch {}

  return lines.join('\n');
}

// ── /progress command ──
async function cmdProgress() {
  const progressFile = path.join(HERE, '.recon-progress');
  const programsFile = path.join(HERE, 'programs.json');
  const lines = [`<b>⏳ Cycle Progress</b>\n`];

  // read programs count
  let totalPrograms = 0;
  let totalDomains = 0;
  let programs = [];
  if (existsSync(programsFile)) {
    try {
      const data = JSON.parse(readFileSync(programsFile, 'utf8'));
      programs = data.programs || [];
      totalPrograms = programs.length;
      for (const p of programs) totalDomains += (p.domains || []).length;
    } catch {}
  }

  // read progress — format is "currentIdx:resumeStart" or just "currentIdx"
  let currentIdx = 0;
  let resumeStart = 0;
  if (existsSync(progressFile)) {
    try {
      const raw = readFileSync(progressFile, 'utf8').trim();
      const parts = raw.split(':');
      currentIdx = Number(parts[0]) || 0;
      resumeStart = Number(parts[1]) || 0;
    } catch {}
  }

  if (currentIdx === 0 && existsSync(path.join(HERE, '.first-run-done'))) {
    lines.push('✅ No cycle running — waiting for next scheduled cycle');
  } else {
    const pct = totalDomains > 0 ? (currentIdx / totalDomains * 100).toFixed(1) : '0';
    lines.push(`Domains: <b>${currentIdx} / ${totalDomains}</b> (${pct}%)`);

    // figure out which program is currently being scanned
    let domainCount = 0;
    let currentProgram = '';
    let programIdx = 0;
    for (let i = 0; i < programs.length; i++) {
      const domCount = (programs[i].domains || []).length;
      if (domainCount + domCount > currentIdx) {
        currentProgram = programs[i].name;
        programIdx = i + 1;
        break;
      }
      domainCount += domCount;
    }

    if (currentProgram) {
      lines.push(`Program: <b>${currentProgram}</b> (${programIdx}/${totalPrograms})`);
    }

    // progress bar
    const filled = Math.round(Number(pct) / 5);
    const bar = '█'.repeat(filled) + '░'.repeat(20 - filled);
    lines.push(`\n[${bar}] ${pct}%`);

    // estimate time remaining based on log
    const logFile = path.join(LOGS_DIR, `recon-${new Date().toISOString().slice(0, 10)}.log`);
    if (existsSync(logFile)) {
      try {
        const logContent = readFileSync(logFile, 'utf8');
        const logLines = logContent.split('\n').filter(l => l.includes('Starting cycle'));
        if (logLines.length > 0) {
          const startMatch = logLines[logLines.length - 1].match(/\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]/);
          if (startMatch) {
            const startTime = new Date(startMatch[1] + 'Z');
            const elapsed = Date.now() - startTime.getTime();
            const elapsedMin = Math.floor(elapsed / 60000);
            const domainsDone = currentIdx - resumeStart;
            const rate = domainsDone > 0 ? elapsed / domainsDone : 0;
            const remaining = rate * (totalDomains - currentIdx);
            const remMin = Math.floor(remaining / 60000);
            const remHrs = Math.floor(remMin / 60);
            lines.push(`\n⏱️ Elapsed: ${elapsedMin}m (${domainsDone} domains this run)`);
            if (domainsDone > 10) {
              lines.push(`🕐 ETA: ~${remHrs > 0 ? remHrs + 'h ' : ''}${remMin % 60}m remaining`);
            }
          }
        }
      } catch {}
    }
  }

  // check if weekly is running
  try {
    const { stdout } = await execFileP('pgrep', ['-f', 'weekly-recon'], { encoding: 'utf8', timeout: 3000 });
    if (stdout.trim()) lines.push('\n📅 <b>Weekly recon is also running</b>');
  } catch {}

  return lines.join('\n');
}

// ── /quick command ──
async function cmdQuick() {
  const lines = [`<b>⚡ Quick Summary</b>\n`];

  let totalSubs = 0;
  let scannedDomains = 0;
  const scannedPrograms = new Set();

  if (existsSync(BASELINES_DIR)) {
    const files = readdirSync(BASELINES_DIR).filter(f => f.endsWith('.txt') && !f.startsWith('_'));
    scannedDomains = files.length;
    for (const f of files) {
      try {
        const content = readFileSync(path.join(BASELINES_DIR, f), 'utf8');
        totalSubs += content.split('\n').filter(l => l.trim()).length;
      } catch {}
    }
  }

  const programsFile = path.join(HERE, 'programs.json');
  let totalPrograms = 0;
  let totalDomains = 0;
  if (existsSync(programsFile)) {
    try {
      const data = JSON.parse(readFileSync(programsFile, 'utf8'));
      const programs = data.programs || [];
      totalPrograms = programs.length;
      const VALID_DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
      const domainToProgram = {};
      for (const p of programs) {
        for (const d of (p.domains || [])) {
          const clean = d.replace(/^\*\./, '').trim();
          if (!VALID_DOMAIN_RE.test(clean)) continue;
          totalDomains++;
          domainToProgram[clean] = p.name;
        }
      }
      const baselineFiles = existsSync(BASELINES_DIR) ? readdirSync(BASELINES_DIR).filter(f => f.endsWith('.txt') && !f.startsWith('_')) : [];
      for (const f of baselineFiles) {
        const dom = f.replace('.txt', '');
        if (domainToProgram[dom]) scannedPrograms.add(domainToProgram[dom]);
      }
    } catch {}
  }

  lines.push(`🌐 Subdomains found: <b>${totalSubs.toLocaleString()}</b>`);
  lines.push(`📁 Domains scanned: <b>${scannedDomains} / ${totalDomains}</b>`);
  lines.push(`🏢 Programs covered: <b>${scannedPrograms.size} / ${totalPrograms}</b>`);

  return lines.join('\n');
}

// ── /subs command (returns array of messages to handle Telegram 4096 char limit) ──
async function cmdSubs() {
  if (!existsSync(BASELINES_DIR)) {
    return ['No baselines yet.'];
  }

  const files = readdirSync(BASELINES_DIR).filter(f => f.endsWith('.txt') && !f.startsWith('_'));
  const domainCounts = [];
  let totalSubs = 0;

  for (const f of files) {
    try {
      const content = readFileSync(path.join(BASELINES_DIR, f), 'utf8');
      const count = content.split('\n').filter(l => l.trim()).length;
      totalSubs += count;
      domainCounts.push({ domain: f.replace('.txt', ''), count });
    } catch {}
  }

  domainCounts.sort((a, b) => b.count - a.count);

  const header = `<b>🌐 Subdomain Collection</b>\n\n📁 Domains scanned: <b>${files.length}</b>\n🔢 Total subdomains: <b>${totalSubs.toLocaleString()}</b>\n`;

  const messages = [];
  let current = header;

  for (let i = 0; i < domainCounts.length; i++) {
    const line = `\n${i + 1}. ${domainCounts[i].domain} — <b>${domainCounts[i].count.toLocaleString()}</b>`;
    if (current.length + line.length > 3900) {
      messages.push(current);
      current = `<b>🌐 Subdomains (contd.)</b>\n`;
    }
    current += line;
  }
  if (current) messages.push(current);

  return messages;
}

// ── /stats command ──
async function cmdStats() {
  const lines = [`<b>📊 Recon Stats</b>\n`];

  // count baselines
  let totalBaselines = 0;
  let totalSubs = 0;
  if (existsSync(BASELINES_DIR)) {
    const files = readdirSync(BASELINES_DIR).filter(f => f.endsWith('.txt') && !f.startsWith('_'));
    totalBaselines = files.length;
    for (const f of files) {
      try {
        const content = readFileSync(path.join(BASELINES_DIR, f), 'utf8');
        totalSubs += content.split('\n').filter(l => l.trim()).length;
      } catch {}
    }
  }

  lines.push(`📁 Baseline domains: ${totalBaselines.toLocaleString()}`);
  lines.push(`🌐 Total subdomains: ${totalSubs.toLocaleString()}`);

  // JSON baselines stats
  const jsonBaselines = [
    { file: '_shodan-assets.json', label: 'Shodan IPs' },
    { file: '_favicon-ips.json', label: 'Favicon IPs' },
    { file: '_asn-prefixes.json', label: 'ASN prefixes' },
    { file: '_reverse-whois.json', label: 'Reverse WHOIS domains' },
    { file: '_cloud-buckets.json', label: 'Cloud buckets' },
    { file: '_origin-ips.json', label: 'Origin IPs' },
    { file: '_github-leaks.json', label: 'GitHub leak URLs' },
    { file: '_csp-domains.json', label: 'CSP domains' },
    { file: '_paste-finds.json', label: 'Paste finds' },
  ];

  lines.push('');
  for (const { file, label } of jsonBaselines) {
    const fp = path.join(BASELINES_DIR, file);
    if (existsSync(fp)) {
      try {
        const data = JSON.parse(readFileSync(fp, 'utf8'));
        const count = Object.keys(data).length;
        lines.push(`  ${label}: ${count.toLocaleString()}`);
      } catch {}
    }
  }

  // today's log stats
  const logFile = path.join(LOGS_DIR, `recon-${new Date().toISOString().slice(0, 10)}.log`);
  if (existsSync(logFile)) {
    try {
      const content = readFileSync(logFile, 'utf8');
      const newSubMatches = content.match(/NEW/g);
      lines.push(`\n📅 Today:`);
      lines.push(`  Log entries: ${content.split('\n').length}`);
      if (newSubMatches) lines.push(`  New sub mentions: ${newSubMatches.length}`);
    } catch {}
  }

  // certstream stats
  const csLogFile = path.join(LOGS_DIR, `certstream-${new Date().toISOString().slice(0, 10)}.log`);
  if (existsSync(csLogFile)) {
    try {
      const content = readFileSync(csLogFile, 'utf8');
      const statsLine = content.split('\n').filter(l => l.includes('STATS')).pop();
      if (statsLine) {
        lines.push(`\n🔒 Certstream: ${statsLine.replace(/.*STATS — /, '')}`);
      }
    } catch {}
  }

  return lines.join('\n');
}

// ── /report command ──
async function cmdReport() {
  if (!cachedIP) cachedIP = await getPublicIP();
  const lines = [`<b>📄 Reports</b>\n`];

  if (!existsSync(REPORTS_DIR)) {
    lines.push('No reports generated yet.');
    return lines.join('\n');
  }

  const files = readdirSync(REPORTS_DIR)
    .filter(f => f.endsWith('.html'))
    .map(f => ({ name: f, mtime: statSync(path.join(REPORTS_DIR, f)).mtime }))
    .sort((a, b) => b.mtime - a.mtime);

  if (files.length === 0) {
    lines.push('No reports generated yet. First cycle still running…');
    if (cachedIP) lines.push(`\nReport dashboard: http://${cachedIP}:${PORT}/`);
    return lines.join('\n');
  }

  const latest = files[0];
  const sizeKB = (statSync(path.join(REPORTS_DIR, latest.name)).size / 1024).toFixed(1);

  lines.push(`Latest: <b>${latest.name}</b>`);
  lines.push(`Generated: ${latest.mtime.toISOString().replace('T', ' ').slice(0, 19)} UTC`);
  lines.push(`Size: ${sizeKB} KB`);

  if (cachedIP) {
    lines.push(`\n🔗 <a href="http://${cachedIP}:${PORT}/reports/${latest.name}">Open Latest Report</a>`);
    lines.push(`📋 <a href="http://${cachedIP}:${PORT}/">All Reports</a>`);
  }

  if (files.length > 1) {
    lines.push(`\nPrevious reports: ${files.length - 1}`);
    for (const f of files.slice(1, 4)) {
      lines.push(`  • ${f.name}`);
    }
  }

  return lines.join('\n');
}

// ── /logs command ──
async function cmdLogs() {
  const lines = [`<b>📜 Recent Logs</b>\n`];

  // recon logs
  const reconLog = path.join(LOGS_DIR, `recon-${new Date().toISOString().slice(0, 10)}.log`);
  if (existsSync(reconLog)) {
    try {
      const content = readFileSync(reconLog, 'utf8');
      const logLines = content.split('\n').filter(l => l.trim()).slice(-8);
      lines.push('<b>Continuous Recon:</b>');
      for (const l of logLines) {
        lines.push(`<code>${l.slice(0, 120)}</code>`);
      }
    } catch {}
  } else {
    lines.push('No recon logs for today.');
  }

  // certstream logs
  const csLog = path.join(LOGS_DIR, `certstream-${new Date().toISOString().slice(0, 10)}.log`);
  if (existsSync(csLog)) {
    try {
      const content = readFileSync(csLog, 'utf8');
      const logLines = content.split('\n').filter(l => l.trim()).slice(-5);
      lines.push('\n<b>Certstream:</b>');
      for (const l of logLines) {
        lines.push(`<code>${l.slice(0, 120)}</code>`);
      }
    } catch {}
  }

  // weekly logs
  const weeklyLog = path.join(LOGS_DIR, `weekly-${new Date().toISOString().slice(0, 10)}.log`);
  if (existsSync(weeklyLog)) {
    try {
      const content = readFileSync(weeklyLog, 'utf8');
      const logLines = content.split('\n').filter(l => l.trim()).slice(-5);
      lines.push('\n<b>Weekly Recon:</b>');
      for (const l of logLines) {
        lines.push(`<code>${l.slice(0, 120)}</code>`);
      }
    } catch {}
  }

  return lines.join('\n');
}

// ── Telegram polling loop ──
let lastUpdateId = 0;

async function pollTelegram() {
  if (!TG_TOKEN || !TG_CHAT) return;

  try {
    const result = await tgApi('getUpdates', { offset: lastUpdateId + 1, timeout: 30, allowed_updates: ['message'] });
    if (!result.ok || !result.result) return;

    for (const update of result.result) {
      lastUpdateId = update.update_id;
      const msg = update.message;
      if (!msg || !msg.text) continue;

      // only respond to messages in our configured chat
      if (String(msg.chat.id) !== String(TG_CHAT)) continue;

      const cmd = msg.text.trim().toLowerCase().split(/\s+/)[0];
      let reply = '';

      switch (cmd) {
        case '/status':
          reply = await cmdStatus();
          break;
        case '/progress':
          reply = await cmdProgress();
          break;
        case '/stats':
          reply = await cmdStats();
          break;
        case '/quick':
          reply = await cmdQuick();
          break;
        case '/subs': {
          const msgs = await cmdSubs();
          for (const m of msgs) await sendReply(msg.chat.id, m);
          continue;
        }
        case '/report':
          reply = await cmdReport();
          break;
        case '/logs':
          reply = await cmdLogs();
          break;
        case '/help':
          reply = `<b>🤖 Bot Commands</b>\n\n` +
            `/status — Service status, uptime, daily/weekly state\n` +
            `/progress — Current cycle progress, ETA\n` +
            `/stats — Baseline stats, totals, today's activity\n` +
            `/quick — Total subs + programs scanned\n` +
            `/subs — Subdomain counts per domain (full list)\n` +
            `/report — Latest HTML report link\n` +
            `/logs — Last few log lines\n` +
            `/help — This message`;
          break;
        default:
          continue;
      }

      if (reply) await sendReply(msg.chat.id, reply);
    }
  } catch (e) {
    log('Telegram poll error:', e.message);
  }
}

// poll every 5 seconds
function startPolling() {
  if (!TG_TOKEN || !TG_CHAT) {
    log('Telegram not configured — bot commands disabled');
    return;
  }
  log('Telegram bot polling started — listening for commands');
  setInterval(pollTelegram, 5000);
}

// ══════════════════════════════════════════════════════════════
// HTTP REPORT SERVER
// ══════════════════════════════════════════════════════════════

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

function escHtml(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

function renderMarkdown(md) {
  let html = escHtml(md);
  html = html.replace(/^### (.+)$/gm, '<h3>$1</h3>');
  html = html.replace(/^## (.+)$/gm, '<h2>$1</h2>');
  html = html.replace(/^# (.+)$/gm, '<h1>$1</h1>');
  html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  html = html.replace(/\*(.+?)\*/g, '<em>$1</em>');
  html = html.replace(/`([^`]+)`/g, '<code>$1</code>');
  html = html.replace(/^---$/gm, '<hr>');
  html = html.replace(/^\- (.+)$/gm, '<li>$1</li>');
  html = html.replace(/(<li>.*<\/li>\n?)+/g, (m) => `<ul>${m}</ul>`);
  html = html.replace(/^\| (.+) \|$/gm, (line) => {
    const cells = line.slice(1, -1).split('|').map(c => c.trim());
    return '<tr>' + cells.map(c => `<td>${c}</td>`).join('') + '</tr>';
  });
  html = html.replace(/(<tr>.*<\/tr>\n?)+/g, (m) => `<table>${m}</table>`);
  html = html.replace(/\n{2,}/g, '\n<br>\n');
  return html;
}

function mdPage(title, mdContent) {
  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escHtml(title)}</title>
<style>
  :root { --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #c9d1d9; --accent: #58a6ff; --green: #3fb950; --red: #f85149; --orange: #d29922; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; padding: 24px; max-width: 960px; margin: 0 auto; line-height: 1.6; }
  h1 { color: #fff; margin: 24px 0 16px; font-size: 28px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  h2 { color: #fff; margin: 20px 0 12px; font-size: 22px; }
  h3 { color: var(--accent); margin: 16px 0 8px; font-size: 18px; }
  hr { border: none; border-top: 1px solid var(--border); margin: 24px 0; }
  strong { color: #fff; }
  code { background: #1c2128; padding: 2px 6px; border-radius: 4px; font-size: 14px; color: var(--orange); }
  table { width: 100%; border-collapse: collapse; background: var(--card); border-radius: 8px; overflow: hidden; margin: 12px 0; }
  td { padding: 8px 12px; border-top: 1px solid var(--border); font-size: 14px; }
  tr:first-child td { font-weight: 600; background: #1c2128; color: #8b949e; font-size: 12px; text-transform: uppercase; }
  ul { margin: 8px 0 8px 24px; }
  li { margin: 4px 0; }
  a { color: var(--accent); }
  .back { display: inline-block; margin-bottom: 16px; color: #8b949e; text-decoration: none; }
  .back:hover { color: var(--accent); }
</style>
</head><body>
<a class="back" href="/">← Back to Reports</a>
${renderMarkdown(mdContent)}
</body></html>`;
}

function buildIndex() {
  if (!existsSync(REPORTS_DIR)) return '<p>No reports yet. Waiting for first recon cycle…</p>';

  const files = readdirSync(REPORTS_DIR)
    .filter(f => f.endsWith('.html') || f.endsWith('.md'))
    .map(f => ({ name: f, mtime: statSync(path.join(REPORTS_DIR, f)).mtime }))
    .sort((a, b) => b.mtime - a.mtime);

  if (files.length === 0) return '<p>No reports yet. Waiting for first recon cycle…</p>';

  let rows = '';
  for (const f of files) {
    const date = f.mtime.toISOString().replace('T', ' ').slice(0, 19);
    const sizeKB = (statSync(path.join(REPORTS_DIR, f.name)).size / 1024).toFixed(1);
    const type = f.name.endsWith('.md') ? '📋 MD Report' : f.name.startsWith('weekly-') ? '📅 Weekly' : '📊 Daily';
    rows += `<tr>
      <td>${type}</td>
      <td><a href="/reports/${escHtml(f.name)}">${escHtml(f.name)}</a></td>
      <td>${date} UTC</td>
      <td>${sizeKB} KB</td>
    </tr>`;
  }

  return `<table>
    <thead><tr><th>Type</th><th>Report</th><th>Generated</th><th>Size</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function indexPage() {
  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recon Reports</title>
<style>
  :root { --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #c9d1d9; --accent: #58a6ff; --green: #3fb950; --red: #f85149; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; padding: 24px; }
  h1 { color: #fff; margin-bottom: 8px; }
  .subtitle { color: #8b949e; margin-bottom: 24px; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border-radius: 8px; overflow: hidden; }
  th { background: #1c2128; text-align: left; padding: 12px 16px; color: #8b949e; font-weight: 600; font-size: 12px; text-transform: uppercase; }
  td { padding: 12px 16px; border-top: 1px solid var(--border); }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  p { color: #8b949e; padding: 40px; text-align: center; }
</style>
</head><body>
<h1>🔍 Recon Reports</h1>
<p class="subtitle">Bug Bounty Monitoring — Daily & Weekly Reports</p>
${buildIndex()}
</body></html>`;
}

const server = http.createServer((req, res) => {
  const url = decodeURIComponent(req.url.split('?')[0]);

  if (url === '/' || url === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(indexPage());
    return;
  }

  if (url.startsWith('/reports/')) {
    const rel = decodeURIComponent(url.slice('/reports/'.length)).replace(/\.\./g, '');
    const filePath = path.join(REPORTS_DIR, rel);
    if (existsSync(filePath) && filePath.startsWith(REPORTS_DIR)) {
      const ext = path.extname(filePath);
      if (ext === '.md') {
        const raw = readFileSync(filePath, 'utf8');
        const title = rel.replace('.md', '') + ' — Recon Report';
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(mdPage(title, raw));
        return;
      }
      const mime = MIME[ext] || 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': mime });
      res.end(readFileSync(filePath));
      return;
    }
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not Found');
});

server.listen(PORT, '0.0.0.0', () => {
  log(`Serving reports on http://0.0.0.0:${PORT}`);
  log(`Reports dir: ${REPORTS_DIR}`);
  startPolling();
});
