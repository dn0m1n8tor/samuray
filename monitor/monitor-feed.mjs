/**
 * monitor-feed.mjs — monitor → hunt bridge, monitor side (audit item 41). The recon services used
 * to send new live hosts to Telegram only; now every live host also lands in a durable feed that
 * the hunting machine pulls into its queue (hunt-feed.mjs):
 *
 *   ~/monitor/hunt-feed/live.jsonl    one line per live host event {ts, url, host, program, platform, payout, source, code, title, tech}
 *   ~/monitor/hunt-feed/live-hosts.txt   deduped host list (atomic rewrite)
 *
 * As a library: import { feedLive } from './monitor-feed.mjs'
 */
import { existsSync, mkdirSync, appendFileSync, readFileSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';
import path from 'node:path';

const hostOf = (u) => { try { return new URL(String(u).includes('://') ? u : 'https://' + u).hostname.toLowerCase(); } catch { return String(u).replace(/^https?:\/\//, '').split('/')[0].toLowerCase(); } };

export function feedDir(base) { return path.join(base, 'hunt-feed'); }

/** Append live-host events; returns the number of NEW hosts (not previously in live-hosts.txt). */
export function feedLive(base, entries) {
  const dir = feedDir(base); mkdirSync(dir, { recursive: true });
  const jsonl = path.join(dir, 'live.jsonl'), hostsF = path.join(dir, 'live-hosts.txt');
  const known = new Set(existsSync(hostsF) ? readFileSync(hostsF, 'utf8').split(/\r?\n/).map(s => s.trim().toLowerCase()).filter(Boolean) : []);
  const ts = new Date().toISOString(); let added = 0; const lines = [];
  for (const e of entries || []) {
    if (!e || !e.url) continue;
    const host = hostOf(e.url); if (!host) continue;
    lines.push(JSON.stringify({ ts, url: e.url, host, program: e.program || null, platform: e.platform || null, payout: e.payout ?? null, source: e.source || 'monitor', code: e.code ?? null, title: e.title || null, tech: e.tech || null, isNew: !known.has(host) }));
    if (!known.has(host)) { known.add(host); added++; }
  }
  if (lines.length) appendFileSync(jsonl, lines.join('\n') + '\n');
  if (added) { const tmp = `${hostsF}.${process.pid}.tmp`; writeFileSync(tmp, [...known].sort().join('\n') + '\n'); try { renameSync(tmp, hostsF); } catch (e) { try { unlinkSync(tmp); } catch {} throw e; } }
  return added;
}
