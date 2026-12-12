#!/usr/bin/env node
/**
 * scrape-blogs.mjs — drive the real browser (Interceptor) to scrape research blog posts
 * into a local markdown corpus the skill-upgrade pipeline can read offline.
 *
 * Reads  feeds/research/urls/<source>.txt   (one post URL per line, # = comment)
 * Writes feeds/research/<source>/<slug>.md  (title + url + extracted article text)
 *
 * Usage: node recon/scrape-blogs.mjs <source>        e.g.  node recon/scrape-blogs.mjs orange-tsai
 * Env:   DELAY_MS(700)  GROUP(scrape)
 */
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const BIN = process.env.INTERCEPTOR_BIN || 'C:\\Users\\YOUR-USERNAME\\AppData\\Local\\Programs\\Interceptor\\interceptor.exe';
const source = process.argv[2];
if (!source) { console.error('usage: node recon/scrape-blogs.mjs <source>'); process.exit(1); }
const DELAY_MS = Number(process.env.DELAY_MS || 700);
const GROUP = process.env.GROUP || 'scrape';
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), 'feeds', 'research');
const urlsFile = path.join(ROOT, 'urls', source + '.txt');
const outDir = path.join(ROOT, source);
mkdirSync(outDir, { recursive: true });
const urls = readFileSync(urlsFile, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(l => l && !l.startsWith('#'));

const icRaw = (a) => { try { execFileSync(BIN, [...a, '--group', GROUP], { stdio: 'ignore', timeout: 60000 }); } catch {} };
const icText = (a) => { try { return execFileSync(BIN, [...a, '--group', GROUP], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 60000 }); } catch (e) { return (e.stdout || '') + ''; } };
const evalMain = (js) => { const out = icText(['eval', js, '--main', '--no-reload']); return out.split(/\r?\n/).filter(l => l.trim() && !/^\[[0-9a-f]+\]\s*→/.test(l)).join('\n').trim(); };
function readBig(expr) {
  const len = Number(evalMain(`(function(){try{var t=(${expr})+'';window.__b=btoa(unescape(encodeURIComponent(t)));return window.__b.length;}catch(e){return -1;}})()`));
  if (!(len > 0)) return '';
  let b = ''; for (let i = 0; i < len; i += 40000) b += evalMain(`window.__b.slice(${i},${i + 40000})`).replace(/\s+/g, '');
  try { return Buffer.from(b, 'base64').toString('utf8'); } catch { return ''; }
}
const sleep = (ms) => { const u = Date.now() + ms; while (Date.now() < u) {} };

console.log(`[scrape] ${source}: ${urls.length} urls -> ${outDir}`);
icRaw(['open', 'about:blank']);
let n = 0, total = 0;
for (const url of urls) {
  icRaw(['navigate', url]); icRaw(['wait-stable']); sleep(DELAY_MS);
  const title = (evalMain('document.title') || '').slice(0, 160);
  const text = readBig("(function(){var s=['.article-entry','.post-body','.post-content','.post','article','main','#content'];var b=(document.body&&document.body.innerText)||'';for(var i=0;i<s.length;i++){var e=document.querySelector(s[i]);if(e&&e.innerText&&e.innerText.length>b.length)b=e.innerText;}return b;})()");
  const slug = (url.split('/').filter(Boolean).pop() || 'post').replace(/[^a-z0-9._-]/gi, '_').slice(0, 80);
  if (text && text.length > 300) {
    writeFileSync(path.join(outDir, slug + '.md'), `# ${title}\n\nsource: <${url}>\nscraped: ${new Date().toISOString()}\n\n---\n\n${text}`);
    n++; total += text.length; console.log(`  ok   ${slug}.md  (${Math.round(text.length / 1024)} KB)`);
  } else { console.log(`  skip ${url}  (thin: ${text.length} chars)`); }
  sleep(400);
}
console.log(`\n[scrape] ${source}: saved ${n}/${urls.length} posts, ${Math.round(total / 1024)} KB total`);
