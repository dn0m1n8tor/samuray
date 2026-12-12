// Replace {{file.png|alt text}} placeholders in a Bugcrowd description with inline embeds.
// Usage: node embed.mjs <description-with-placeholders.md> <attachment-urls.json> <out.md>
//   attachment-urls.json = {"file.png": "https://bugcrowd.com/engagements/<p>/submissions/<id>/attachments/<aid>", ...}
//   (scrape it from the draft page; it may be a JSON string saved by browser_evaluate, which is handled)
import fs from 'node:fs';
const [inp, mapFile, out] = process.argv.slice(2);
if (!inp || !mapFile || !out) { console.error('usage: node embed.mjs <in.md> <urls.json> <out.md>'); process.exit(1); }
let m = fs.readFileSync(mapFile, 'utf8'); if (m.startsWith('"')) m = JSON.parse(m);
const map = JSON.parse(m);
let s = fs.readFileSync(inp, 'utf8').replace(/\r\n/g, '\n');
const missing = []; let n = 0;
s = s.replace(/\{\{([^|}]+)\|([^}]*)\}\}/g, (all, f, alt) => {
  f = f.trim(); if (!map[f]) { missing.push(f); return all; }
  n++; return `![${alt.trim()}](${map[f]} "${f}")`;
});
if (/\.pdf/i.test(s)) console.error('WARNING: description mentions a PDF. House rule: never reference or attach the PDF.');
fs.writeFileSync(out, s);
console.log(`embeds ${n}, missing ${JSON.stringify(missing)}, chars ${s.length}${s.length > 25000 ? ' (OVER 25,000 LIMIT)' : ''}`);
if (missing.length) process.exit(2);
