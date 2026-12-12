#!/usr/bin/env node
/**
 * render-report.mjs — generate a professional penetration test report (self-contained HTML)
 * from confirmed findings, evidence screenshots, and HTTP captures.
 *
 * Reads:  out/<host>/report.json, reports/<fid>.md, evidence/*.png, evidence/http/*.json
 * Writes: out/<host>/report-final.html (all images embedded as base64, print-to-PDF ready)
 *
 * Usage:  node report/render-report.mjs out/<host>
 * Env:    OUTROOT(out), REPORT_TITLE, ASSESSOR_NAME, ASSESSOR_ORG
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

const arg = process.argv[2];
if (!arg) { console.error('usage: node report/render-report.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'report.json'))) DIR = path.resolve(OUTROOT, arg);
const RJ = path.join(DIR, 'report.json');
if (!existsSync(RJ)) { console.error(`no report.json in ${DIR}`); process.exit(1); }

const report = JSON.parse(readFileSync(RJ, 'utf8'));
const confirmed = report.confirmed || [];
const target = report.target || path.basename(DIR);
const now = new Date();

const ASSESSOR = process.env.ASSESSOR_NAME || 'Security Assessment Team';
const ORG = process.env.ASSESSOR_ORG || '';
const TITLE = process.env.REPORT_TITLE || `Penetration Test Report — ${target}`;

const esc = (s) => String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const fidOf = (f) => createHash('sha1').update(`${f.specialist || ''}|${f.class || ''}|${f.host || ''}|${f.method || ''}|${f.path || ''}|${f.param || ''}|${f.title || ''}`).digest('hex').slice(0, 10);

function toDataUri(filePath) {
  if (!existsSync(filePath)) return null;
  const ext = path.extname(filePath).toLowerCase();
  const mime = ext === '.png' ? 'image/png' : ext === '.jpg' || ext === '.jpeg' ? 'image/jpeg' : ext === '.webp' ? 'image/webp' : 'image/png';
  return `data:${mime};base64,${readFileSync(filePath).toString('base64')}`;
}

function loadScope() {
  for (const sp of [path.join(DIR, 'scope.md'), path.resolve('scope.md')]) {
    if (!existsSync(sp)) continue;
    try { return readFileSync(sp, 'utf8'); } catch {}
  }
  return '';
}

function loadFindingMd(fid) {
  const fp = path.join(DIR, 'reports', `${fid}.md`);
  if (!existsSync(fp)) return null;
  return readFileSync(fp, 'utf8');
}

function loadScreenshots(fid) {
  const evDir = path.join(DIR, 'evidence');
  if (!existsSync(evDir)) return { main: null, steps: [], burpReq: null, burpRes: null };
  const files = readdirSync(evDir).filter(f => f.startsWith(fid));
  const main = files.find(f => f === `${fid}.png`) ? toDataUri(path.join(evDir, `${fid}.png`)) : null;
  const steps = files.filter(f => /^.+-step-\d+\.png$/.test(f)).sort()
    .map(f => ({ file: f, step: parseInt(f.match(/-step-(\d+)/)[1], 10), uri: toDataUri(path.join(evDir, f)) }));
  const burpReq = files.find(f => f === `${fid}-burp-req.png`) ? toDataUri(path.join(evDir, `${fid}-burp-req.png`)) : null;
  const burpRes = files.find(f => f === `${fid}-burp-res.png`) ? toDataUri(path.join(evDir, `${fid}-burp-res.png`)) : null;
  return { main, steps, burpReq, burpRes };
}

function loadHttpCapture(f) {
  const httpDir = path.join(DIR, 'evidence', 'http');
  if (!existsSync(httpDir)) return null;
  try {
    for (const fn of readdirSync(httpDir).filter(x => x.endsWith('.json'))) {
      const cap = JSON.parse(readFileSync(path.join(httpDir, fn), 'utf8'));
      if (f.path && cap.url) { try { if (new URL(cap.url).pathname === f.path && cap.method === (f.method || 'GET')) return cap; } catch {} }
    }
  } catch {}
  return null;
}

// ── HTTP syntax highlighting (Burp style) ──
function highlightHttp(raw, type) {
  if (!raw) return '';
  const lines = String(raw).split(/\r?\n/);
  let html = '';
  const first = lines[0] || '';
  if (type === 'request') {
    const m = first.match(/^(\w+)\s+(\S+)(\s+HTTP\/[\d.]+)?/);
    if (m) html += `<span class="hl-method">${esc(m[1])}</span> <span class="hl-path">${esc(m[2])}</span>${m[3] ? ` <span class="hl-ver">${esc(m[3].trim())}</span>` : ''}\n`;
    else html += esc(first) + '\n';
  } else {
    const m = first.match(/^(HTTP\/[\d.]+)\s+(\d+)\s*(.*)/);
    if (m) {
      const cls = m[2][0] === '2' ? 'hl-2xx' : m[2][0] === '3' ? 'hl-3xx' : 'hl-err';
      html += `<span class="hl-ver">${esc(m[1])}</span> <span class="${cls}">${esc(m[2])} ${esc(m[3])}</span>\n`;
    } else html += esc(first) + '\n';
  }
  let inBody = false;
  for (let i = 1; i < lines.length; i++) {
    const ln = lines[i];
    if (!inBody && ln.trim() === '') { inBody = true; html += '\n'; continue; }
    if (inBody) { html += esc(ln) + '\n'; continue; }
    const hm = ln.match(/^([A-Za-z][\w-]*):\s*(.*)/);
    if (hm) html += `<span class="hl-hname">${esc(hm[1])}</span>: <span class="hl-hval">${esc(hm[2])}</span>\n`;
    else html += esc(ln) + '\n';
  }
  return html.replace(/\n$/, '');
}

// ── Markdown section parser ──
function parseMdSections(md) {
  if (!md) return {};
  const sections = {};
  let current = '_header';
  sections[current] = [];
  for (const line of md.split(/\r?\n/)) {
    const hm = line.match(/^##\s+(.+)/);
    if (hm) { current = hm[1].trim().toLowerCase(); sections[current] = []; continue; }
    if (!sections[current]) sections[current] = [];
    sections[current].push(line);
  }
  for (const k of Object.keys(sections)) sections[k] = sections[k].join('\n').trim();
  return sections;
}

function mdInlineToHtml(text) {
  return esc(text)
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
}

function mdBlockToHtml(block) {
  if (!block) return '';
  let html = '';
  const lines = block.split(/\r?\n/);
  let inCode = false, codeLang = '', codeLines = [];
  let inList = false;
  for (const line of lines) {
    if (/^```/.test(line)) {
      if (inCode) {
        const content = codeLines.join('\n');
        if (/^https?/i.test(codeLang) || codeLang === 'http') {
          const type = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s/i.test(content) ? 'request' : 'response';
          html += `<div class="burp-panel"><div class="burp-tabs"><span class="burp-tab active">${type === 'request' ? 'Request' : 'Response'}</span></div><pre class="burp-body">${highlightHttp(content, type)}</pre></div>`;
        } else {
          html += `<pre class="code-block"><code>${esc(content)}</code></pre>`;
        }
        inCode = false; codeLines = [];
      } else { inCode = true; codeLang = line.replace(/^```\s*/, '').trim(); }
      continue;
    }
    if (inCode) { codeLines.push(line); continue; }
    if (/^<!--/.test(line.trim())) continue;
    if (line.trim() === '') { if (inList) { html += '</ol>'; inList = false; } html += '\n'; continue; }
    const nm = line.match(/^(\d+)\.\s+(.*)/);
    if (nm) {
      if (!inList) { html += '<ol class="steps">'; inList = true; }
      html += `<li>${mdInlineToHtml(nm[2])}</li>`;
      continue;
    }
    if (inList) { html += '</ol>'; inList = false; }
    const imgm = line.match(/^!\[([^\]]*)\]\(([^)]+)\)/);
    if (imgm) {
      const imgPath = path.resolve(path.join(DIR, 'reports'), imgm[2]);
      const uri = toDataUri(imgPath);
      if (uri) html += `<figure class="evidence-fig"><img src="${uri}" alt="${esc(imgm[1])}" class="evidence-img"><figcaption>${esc(imgm[1]) || 'Evidence screenshot'}</figcaption></figure>`;
      continue;
    }
    html += `<p>${mdInlineToHtml(line)}</p>`;
  }
  if (inList) html += '</ol>';
  if (inCode) html += `<pre class="code-block"><code>${esc(codeLines.join('\n'))}</code></pre>`;
  return html;
}

// ── Severity helpers ──
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Informational' };
const SEV_COLOR = { critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#2563eb', info: '#6b7280' };

function sevBadge(sev) {
  const s = sev || 'medium';
  return `<span class="sev-badge sev-${s}">${SEV_LABEL[s] || s}</span>`;
}

function sevCounts() {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of confirmed) c[f.severity || 'medium']++;
  return c;
}

// ── HTML sections ──
function coverPage() {
  return `<section class="cover">
  <div class="cover-inner">
    <div class="cover-badge">CONFIDENTIAL</div>
    <h1 class="cover-title">${esc(TITLE)}</h1>
    <div class="cover-meta">
      <div class="cover-target">${esc(target)}</div>
      <div class="cover-date">${now.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })}</div>
      <div class="cover-assessor">${esc(ASSESSOR)}${ORG ? ` — ${esc(ORG)}` : ''}</div>
    </div>
    <div class="cover-notice">This document contains confidential information about security vulnerabilities.<br>
    Distribution is restricted to authorized personnel only.</div>
  </div>
</section>`;
}

function tocSection() {
  let html = `<section class="toc"><h2>Table of Contents</h2><ol class="toc-list">
  <li><a href="#exec">Executive Summary</a></li>
  <li><a href="#summary">Findings Summary</a></li>
  <li><a href="#findings">Detailed Findings</a><ol>`;
  confirmed.forEach((f, i) => {
    html += `<li><a href="#f-${fidOf(f)}">${esc(f.title || f.class || 'Finding')}</a></li>`;
  });
  html += `</ol></li><li><a href="#appendix">Appendix</a></li></ol></section>`;
  return html;
}

function executiveSummary() {
  const c = sevCounts();
  const total = confirmed.length;
  const barMax = Math.max(...Object.values(c), 1);
  let bars = '';
  for (const s of ['critical', 'high', 'medium', 'low', 'info']) {
    const pct = Math.round((c[s] / barMax) * 100);
    bars += `<div class="bar-row"><span class="bar-label">${SEV_LABEL[s]}</span><div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${SEV_COLOR[s]}"></div></div><span class="bar-count">${c[s]}</span></div>`;
  }
  return `<section id="exec"><h2>1. Executive Summary</h2>
  <p>A penetration test was conducted against <strong>${esc(target)}</strong>. The assessment identified
  <strong>${total} confirmed vulnerabilit${total === 1 ? 'y' : 'ies'}</strong>.</p>
  <div class="sev-chart">${bars}</div>
  <div class="sev-pills">${['critical','high','medium','low','info'].map(s => c[s] ? `<span class="sev-pill sev-${s}">${c[s]} ${SEV_LABEL[s]}</span>` : '').filter(Boolean).join(' ')}</div>
  ${c.critical || c.high ? `<p class="risk-note"><strong>Immediate attention required:</strong> ${c.critical + c.high} finding(s) rated High or Critical severity require prompt remediation.</p>` : ''}
  </section>`;
}

function findingsSummaryTable() {
  let rows = '';
  const sorted = [...confirmed].sort((a, b) => (SEV_ORDER[a.severity] || 3) - (SEV_ORDER[b.severity] || 3));
  sorted.forEach((f, i) => {
    rows += `<tr>
      <td>${i + 1}</td>
      <td>${sevBadge(f.severity)}</td>
      <td><a href="#f-${fidOf(f)}">${esc(f.title || f.class || 'Finding')}</a></td>
      <td><code>${esc(f.method || 'GET')} ${esc(f.path || '/')}</code></td>
      <td>${esc(f.class || '—')}</td>
    </tr>`;
  });
  return `<section id="summary"><h2>2. Findings Summary</h2>
  <table class="summary-table"><thead><tr><th>#</th><th>Severity</th><th>Title</th><th>Endpoint</th><th>Class</th></tr></thead>
  <tbody>${rows}</tbody></table></section>`;
}

function renderFindingDetail(f, idx) {
  const fid = fidOf(f);
  const md = loadFindingMd(fid);
  const shots = loadScreenshots(fid);
  const httpCap = loadHttpCapture(f);
  const sections = parseMdSections(md);

  const titleText = f.title || (f.class ? `${f.class} in ${f.path || 'the application'}` : 'Finding');

  // Steps to reproduce with interleaved screenshots
  let stepsHtml = '';
  const stepsSection = sections['steps to reproduce'] || f.reproduction || '';
  if (stepsSection) {
    const stepLines = stepsSection.split(/\r?\n/);
    let stepNum = 0;
    let inCode = false, codeBuf = [], codeLang = '';
    for (const line of stepLines) {
      if (/^```/.test(line)) {
        if (inCode) {
          const content = codeBuf.join('\n');
          if (/^https?/i.test(codeLang) || codeLang === 'http') {
            const type = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s/i.test(content) ? 'request' : 'response';
            stepsHtml += `<div class="burp-panel"><div class="burp-tabs"><span class="burp-tab active">${type === 'request' ? 'Request' : 'Response'}</span></div><pre class="burp-body">${highlightHttp(content, type)}</pre></div>`;
          } else {
            stepsHtml += `<pre class="code-block"><code>${esc(content)}</code></pre>`;
          }
          inCode = false; codeBuf = [];
        } else { inCode = true; codeLang = line.replace(/^```\s*/, '').trim(); }
        continue;
      }
      if (inCode) { codeBuf.push(line); continue; }
      if (/^<!--/.test(line.trim())) continue;
      const nm = line.match(/^(\d+)\.\s+(.*)/);
      if (nm) {
        stepNum = parseInt(nm[1], 10);
        stepsHtml += `<div class="step"><div class="step-num">${stepNum}</div><div class="step-body"><p>${mdInlineToHtml(nm[2])}</p>`;
        const stepShot = shots.steps.find(s => s.step === stepNum);
        if (stepShot && stepShot.uri) {
          stepsHtml += `<figure class="evidence-fig"><img src="${stepShot.uri}" alt="Step ${stepNum}" class="evidence-img"><figcaption>Screenshot — Step ${stepNum}</figcaption></figure>`;
        }
        stepsHtml += `</div></div>`;
        continue;
      }
      if (line.trim()) stepsHtml += `<p>${mdInlineToHtml(line)}</p>`;
    }
    if (inCode) stepsHtml += `<pre class="code-block"><code>${esc(codeBuf.join('\n'))}</code></pre>`;
  }

  // Main browser screenshot (if no per-step shots)
  if (shots.main && !shots.steps.length) {
    stepsHtml += `<figure class="evidence-fig"><img src="${shots.main}" alt="Browser evidence" class="evidence-img"><figcaption>End-to-end browser screenshot — reproduced state</figcaption></figure>`;
  }

  // HTTP evidence (Burp-style)
  let httpHtml = '';
  if (httpCap) {
    httpHtml += '<div class="burp-evidence"><h4>HTTP Evidence (Request / Response)</h4>';
    if (httpCap.request) {
      httpHtml += `<div class="burp-panel"><div class="burp-tabs"><span class="burp-tab active">Request</span></div><pre class="burp-body">${highlightHttp(httpCap.request, 'request')}</pre></div>`;
    }
    if (httpCap.response) {
      const resp = httpCap.response.length > 4000 ? httpCap.response.slice(0, 4000) + '\n[... response truncated ...]' : httpCap.response;
      httpHtml += `<div class="burp-panel"><div class="burp-tabs"><span class="burp-tab active">Response</span></div><pre class="burp-body">${highlightHttp(resp, 'response')}</pre></div>`;
    }
    httpHtml += '</div>';
  }
  // Burp screenshot PNGs (from render-burp.mjs)
  if (shots.burpReq) {
    httpHtml += `<figure class="evidence-fig"><img src="${shots.burpReq}" alt="Burp Suite — Request" class="evidence-img"><figcaption>Burp Suite — Request</figcaption></figure>`;
  }
  if (shots.burpRes) {
    httpHtml += `<figure class="evidence-fig"><img src="${shots.burpRes}" alt="Burp Suite — Response" class="evidence-img"><figcaption>Burp Suite — Response</figcaption></figure>`;
  }

  const descHtml = mdBlockToHtml(sections['description'] || f.impact || '');
  const bgHtml = mdBlockToHtml(sections['background'] || '');
  const impactHtml = mdBlockToHtml(sections['impact'] || f.impact || '');
  const remHtml = mdBlockToHtml(sections['remediation'] || '');
  const ciaHtml = mdBlockToHtml(sections['cia impact'] || '');

  // Metadata from the markdown header
  const hdr = sections['_header'] || '';
  const cvss = (hdr.match(/CVSS v4\.0:.*?`([^`]+)`/) || [])[1] || '';
  const cwe = (hdr.match(/CWE-\d+/) || [''])[0];
  const owasp = (hdr.match(/A\d{2}:2021[^*]*/) || [''])[0].trim();

  return `<section class="finding" id="f-${fid}">
  <div class="finding-header">
    <h3>${idx + 1}. ${esc(titleText)}</h3>
    ${sevBadge(f.severity)}
  </div>
  <table class="finding-meta">
    <tr><td><strong>Endpoint</strong></td><td><code>${esc(f.method || 'GET')} ${esc(f.path || '/')}</code>${f.param ? ` (parameter: <code>${esc(f.param)}</code>)` : ''}</td></tr>
    <tr><td><strong>Class</strong></td><td>${esc(f.class || '—')}</td></tr>
    ${owasp ? `<tr><td><strong>OWASP</strong></td><td>${esc(owasp)}</td></tr>` : ''}
    ${cwe ? `<tr><td><strong>CWE</strong></td><td>${esc(cwe)}</td></tr>` : ''}
    ${cvss ? `<tr><td><strong>CVSS v4.0</strong></td><td><code>${esc(cvss)}</code></td></tr>` : ''}
    <tr><td><strong>Specialist</strong></td><td>${esc(f.specialist || '—')}</td></tr>
  </table>

  ${bgHtml ? `<div class="finding-section"><h4>Background</h4>${bgHtml}</div>` : ''}
  ${descHtml ? `<div class="finding-section"><h4>Description</h4>${descHtml}</div>` : ''}

  <div class="finding-section"><h4>Steps to Reproduce</h4>
    ${stepsHtml || `<p>${esc(f.reproduction || 'Reproduction steps not yet documented.')}</p>`}
  </div>

  ${httpHtml ? `<div class="finding-section">${httpHtml}</div>` : ''}

  ${impactHtml ? `<div class="finding-section"><h4>Impact</h4>${impactHtml}</div>` : ''}
  ${remHtml ? `<div class="finding-section"><h4>Remediation</h4>${remHtml}</div>` : ''}
  ${ciaHtml ? `<div class="finding-section"><h4>CIA Impact</h4>${ciaHtml}</div>` : ''}

  <div class="finding-section"><h4>Evidence Metadata</h4>
    <table class="finding-meta">
      <tr><td>Oracle</td><td>${esc(f.oracle || '—')}</td></tr>
      <tr><td>Revalidation</td><td>${esc(f.retest || '—')}</td></tr>
      <tr><td>Confidence</td><td>${esc(f.confidence || '—')}</td></tr>
      <tr><td>Finding ID</td><td><code>${fid}</code></td></tr>
    </table>
  </div>
</section>`;
}

function appendixSection() {
  const scope = loadScope();
  const scopeLines = scope ? scope.split(/\r?\n/).filter(l => !l.startsWith('#')).map(l => `<li>${esc(l)}</li>`).join('') : '<li>See scope.md</li>';
  return `<section id="appendix"><h2>Appendix</h2>
  <h3>A. Scope</h3><ul>${scopeLines}</ul>
  <h3>B. Tools</h3><p>Custom security assessment framework (surface-mapper, send-as, specialists pipeline), Interceptor browser automation, Burp Suite (HTTP evidence).</p>
  <h3>C. Methodology</h3><p>Automated surface discovery and mapping across authenticated roles, followed by specialist-driven vulnerability testing per OWASP class. All confirmed findings were independently revalidated before inclusion.</p>
  <h3>D. Classification</h3>
  <table class="summary-table"><thead><tr><th>Rating</th><th>CVSS v4.0</th><th>Description</th></tr></thead><tbody>
  <tr><td>${sevBadge('critical')}</td><td>9.0–10.0</td><td>Immediate risk of significant data breach or system compromise</td></tr>
  <tr><td>${sevBadge('high')}</td><td>7.0–8.9</td><td>Serious vulnerability exploitable with moderate effort</td></tr>
  <tr><td>${sevBadge('medium')}</td><td>4.0–6.9</td><td>Exploitable under specific conditions or with limited impact</td></tr>
  <tr><td>${sevBadge('low')}</td><td>0.1–3.9</td><td>Minor risk or defense-in-depth concern</td></tr>
  <tr><td>${sevBadge('info')}</td><td>—</td><td>Observation with no direct exploit path</td></tr>
  </tbody></table></section>`;
}

// ── CSS ──
const CSS = `
:root {
  --bg: #ffffff; --fg: #1a1a2e; --fg2: #4a4a6a; --border: #e5e7eb;
  --accent: #0f3460; --cover-bg: #16213e;
  --sev-critical: #dc2626; --sev-high: #ea580c; --sev-medium: #d97706; --sev-low: #2563eb; --sev-info: #6b7280;
  --burp-bg: #1e1e2e; --burp-tab-bg: #181825; --burp-fg: #cdd6f4;
  --burp-method: #89b4fa; --burp-path: #a6e3a1; --burp-hname: #89b4fa; --burp-hval: #bac2de;
  --burp-2xx: #a6e3a1; --burp-3xx: #89b4fa; --burp-err: #f38ba8; --burp-ver: #9399b2;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; color: var(--fg); background: var(--bg); line-height: 1.6; font-size: 14px; }
a { color: var(--accent); }
code { font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace; font-size: 0.9em; background: #f3f4f6; padding: 1px 5px; border-radius: 3px; }
h2 { color: var(--accent); border-bottom: 2px solid var(--accent); padding-bottom: 6px; margin: 40px 0 20px; font-size: 1.5em; }
h3 { color: var(--cover-bg); margin: 24px 0 12px; font-size: 1.2em; }
h4 { color: var(--fg); margin: 18px 0 8px; font-size: 1.05em; border-bottom: 1px solid var(--border); padding-bottom: 4px; }
p { margin: 8px 0; }
.page { max-width: 900px; margin: 0 auto; padding: 16px 32px; }

/* Cover */
.cover { background: var(--cover-bg); color: white; min-height: 100vh; display: flex; align-items: center; justify-content: center; text-align: center; }
.cover-inner { padding: 60px 40px; }
.cover-badge { display: inline-block; border: 2px solid rgba(255,255,255,0.5); padding: 6px 24px; font-size: 0.85em; letter-spacing: 3px; text-transform: uppercase; margin-bottom: 40px; border-radius: 4px; }
.cover-title { font-size: 2.2em; font-weight: 700; margin-bottom: 30px; line-height: 1.3; }
.cover-meta { font-size: 1.1em; opacity: 0.9; line-height: 2; }
.cover-notice { margin-top: 50px; font-size: 0.85em; opacity: 0.6; max-width: 500px; margin-left: auto; margin-right: auto; }

/* TOC */
.toc { padding: 40px 32px; max-width: 900px; margin: 0 auto; }
.toc-list { padding-left: 20px; }
.toc-list ol { padding-left: 20px; margin: 4px 0; }
.toc-list li { margin: 4px 0; }
.toc-list a { text-decoration: none; }

/* Severity badges */
.sev-badge { display: inline-block; padding: 2px 10px; border-radius: 4px; color: white; font-size: 0.8em; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; vertical-align: middle; }
.sev-critical { background: var(--sev-critical); }
.sev-high { background: var(--sev-high); }
.sev-medium { background: var(--sev-medium); }
.sev-low { background: var(--sev-low); }
.sev-info { background: var(--sev-info); }
.sev-pill { display: inline-block; padding: 4px 14px; border-radius: 20px; color: white; font-weight: 600; font-size: 0.9em; margin: 4px 2px; }
.sev-pills { margin: 16px 0; }

/* Severity chart */
.sev-chart { margin: 20px 0; }
.bar-row { display: flex; align-items: center; margin: 6px 0; }
.bar-label { width: 100px; font-size: 0.85em; color: var(--fg2); }
.bar-track { flex: 1; height: 22px; background: #f3f4f6; border-radius: 4px; overflow: hidden; margin: 0 10px; }
.bar-fill { height: 100%; border-radius: 4px; transition: width 0.3s; min-width: 2px; }
.bar-count { width: 30px; text-align: right; font-weight: 600; }
.risk-note { background: #fef2f2; border-left: 4px solid var(--sev-critical); padding: 12px 16px; margin: 16px 0; border-radius: 0 4px 4px 0; }

/* Summary table */
.summary-table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 0.9em; }
.summary-table th { background: var(--cover-bg); color: white; padding: 10px 12px; text-align: left; }
.summary-table td { padding: 8px 12px; border-bottom: 1px solid var(--border); }
.summary-table tr:hover td { background: #f9fafb; }

/* Findings */
.finding { padding: 32px; max-width: 900px; margin: 0 auto; border-top: 3px solid var(--accent); margin-top: 30px; }
.finding-header { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }
.finding-header h3 { margin: 0; flex: 1; }
.finding-meta { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 0.9em; }
.finding-meta td { padding: 4px 12px; border-bottom: 1px solid #f3f4f6; }
.finding-meta td:first-child { width: 140px; color: var(--fg2); }
.finding-section { margin: 20px 0; }

/* Steps */
.steps { padding-left: 0; list-style: none; counter-reset: step; }
.steps li { counter-increment: step; padding: 8px 0 8px 36px; position: relative; border-bottom: 1px solid #f9fafb; }
.steps li::before { content: counter(step); position: absolute; left: 0; top: 8px; width: 24px; height: 24px; border-radius: 50%; background: var(--accent); color: white; text-align: center; line-height: 24px; font-size: 0.8em; font-weight: 600; }
.step { display: flex; gap: 12px; margin: 12px 0; padding: 10px 0; border-bottom: 1px solid #f9fafb; }
.step-num { width: 28px; height: 28px; border-radius: 50%; background: var(--accent); color: white; text-align: center; line-height: 28px; font-size: 0.85em; font-weight: 600; flex-shrink: 0; }
.step-body { flex: 1; }

/* Code blocks */
.code-block { background: #1e1e2e; color: #cdd6f4; padding: 14px 18px; border-radius: 6px; overflow-x: auto; font-size: 0.85em; line-height: 1.5; margin: 10px 0; white-space: pre-wrap; word-break: break-all; }

/* Burp-style panels */
.burp-panel { background: var(--burp-bg); border-radius: 8px; margin: 12px 0; overflow: hidden; border: 1px solid #313244; }
.burp-tabs { background: var(--burp-tab-bg); display: flex; border-bottom: 1px solid #313244; }
.burp-tab { color: var(--burp-fg); padding: 8px 18px; font-size: 0.85em; font-weight: 500; }
.burp-tab.active { background: var(--burp-bg); border-bottom: 2px solid var(--burp-method); }
.burp-body { color: var(--burp-fg); font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace; font-size: 0.82em; padding: 14px 18px; margin: 0; line-height: 1.5; white-space: pre-wrap; word-break: break-all; overflow-x: auto; background: transparent; }
.hl-method { color: var(--burp-method); font-weight: bold; }
.hl-path { color: var(--burp-path); }
.hl-ver { color: var(--burp-ver); }
.hl-hname { color: var(--burp-hname); }
.hl-hval { color: var(--burp-hval); }
.hl-2xx { color: var(--burp-2xx); font-weight: bold; }
.hl-3xx { color: var(--burp-3xx); font-weight: bold; }
.hl-err { color: var(--burp-err); font-weight: bold; }
.burp-evidence { margin: 16px 0; }

/* Evidence images */
.evidence-fig { margin: 16px 0; text-align: center; }
.evidence-img { max-width: 100%; border: 1px solid var(--border); border-radius: 4px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }
.evidence-fig figcaption { color: var(--fg2); font-size: 0.82em; margin-top: 6px; font-style: italic; }

/* Print */
@media print {
  .cover { min-height: auto; padding: 80px 40px; page-break-after: always; }
  .toc { page-break-after: always; }
  #exec, #summary { page-break-after: always; }
  .finding { page-break-before: always; border-top: none; }
  .evidence-img { max-height: 400px; object-fit: contain; }
  .burp-panel { break-inside: avoid; }
  body { font-size: 11pt; }
  a { color: var(--fg); text-decoration: none; }
}
@page { margin: 20mm 15mm; }
`;

// ── Assemble ──
const sorted = [...confirmed].sort((a, b) => (SEV_ORDER[a.severity] || 3) - (SEV_ORDER[b.severity] || 3));
const findingsHtml = sorted.map((f, i) => renderFindingDetail(f, i)).join('\n');

const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(TITLE)}</title>
<style>${CSS}</style>
</head>
<body>
${coverPage()}
<div class="page">
${tocSection()}
${executiveSummary()}
${findingsSummaryTable()}
<section id="findings"><h2>3. Detailed Findings</h2></section>
${findingsHtml}
${appendixSection()}
<footer style="text-align:center;color:var(--fg2);font-size:0.8em;margin:40px 0;border-top:1px solid var(--border);padding-top:16px;">
  Generated ${now.toISOString()} · ${confirmed.length} confirmed finding(s) · ${esc(target)}
</footer>
</div>
</body>
</html>`;

const outPath = path.join(DIR, 'report-final.html');
writeFileSync(outPath, html);
console.log(`[render-report] ${outPath}`);
console.log(`  ${confirmed.length} findings rendered · open in browser to view / Ctrl+P to export PDF`);
