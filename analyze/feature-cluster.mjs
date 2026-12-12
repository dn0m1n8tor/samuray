#!/usr/bin/env node
/**
 * feature-cluster.mjs — SORT the already-scraped surface into a per-feature map for the
 * comprehension agent. Pure script (~0 tokens). No network: it only reads what collect+analyze
 * already wrote to disk, so the agent gets clean, pre-structured context instead of raw scrape.
 *
 * Reads  out/<host>/: targets.json, surface-map.json, analysis.json, access-matrix.json,
 *                     surface-diff.json, specs/, pages/   (all optional, read defensively)
 * Writes out/<host>/features/_clusters.json   — features grouped, scored, deep-flagged
 *    or  out/<host>/features/_skip            — a one-line reason when the gate says "not worth it"
 *
 * Gate (so we don't spend an agent on low-value surface):
 *   COMPREHEND=0           → skip entirely
 *   COMPREHEND_SCORE_MIN=n → a feature must score ≥ n (default 3) for the stage to run
 *   COMPREHEND_TOPN=n      → how many top features get the deep JS read (default 6)
 *
 * Usage: node analyze/feature-cluster.mjs <host-dir-or-rel>
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from 'node:fs';
import path from 'node:path';

const rel = process.argv[2];
if (!rel) { console.error('usage: node analyze/feature-cluster.mjs <host-dir>'); process.exit(1); }
const DIR = path.resolve(rel);
const FDIR = path.join(DIR, 'features'); mkdirSync(FDIR, { recursive: true });
const SCORE_MIN = Number(process.env.COMPREHEND_SCORE_MIN || 3);
const TOPN = Number(process.env.COMPREHEND_TOPN || 6);

if (process.env.COMPREHEND === '0') { writeFileSync(path.join(FDIR, '_skip'), 'COMPREHEND=0 (disabled)\n'); console.log('[feature-cluster] COMPREHEND=0 — skipping.'); process.exit(0); }

const rj = (p) => { try { return JSON.parse(readFileSync(path.join(DIR, p), 'utf8')); } catch { return null; } };
const readDirSafe = (p) => { try { return readdirSync(path.join(DIR, p)); } catch { return []; } };

const targets = (rj('targets.json') || {}).targets || [];
const smap = rj('surface-map.json') || {};
const surfaces = smap.surfaces || [];
const notes = smap.notes || [];
const analysis = rj('analysis.json') || {};
const matrix = rj('access-matrix.json') || {};
const diff = rj('surface-diff.json') || {};
const target = smap.target || (rj('targets.json') || {}).target || rel;

// ── endpoint set: union of targets + surfaces (targets carry score; surfaces carry loc/tags) ──
const EP = new Map();   // key method+path+param+loc → {method,path,param,loc,tags,score,specialists,source}
const put = (e) => {
  if (!e || !e.path) return;
  const k = `${e.method || 'GET'} ${e.path} ${e.param || ''} ${e.loc || 'query'}`;
  const cur = EP.get(k) || { method: e.method || 'GET', path: e.path, param: e.param || null, loc: e.loc || 'query', tags: [], specialists: [], score: 0, source: e.source || '' };
  cur.tags = [...new Set([...(cur.tags || []), ...(e.tags || [])])];
  cur.specialists = [...new Set([...(cur.specialists || []), ...(e.specialists || [])])];
  if (typeof e.score === 'number') cur.score = Math.max(cur.score, e.score);
  EP.set(k, cur);
};
for (const t of targets) put(t);
for (const s of surfaces) put(s);

// scope fence: drop endpoints whose host is not in the engagement scope
const SCOPE_HOSTS = (smap.scope || []).map(s => {
  const t = String(s).trim().toLowerCase();
  if (!t) return t;
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(t)) { try { return new URL(t).hostname; } catch { return t; } }
  return t.replace(/^\/+/, '').split('/')[0];
}).filter(Boolean);
if (!SCOPE_HOSTS.length && target) { try { SCOPE_HOSTS.push(new URL(target).hostname.toLowerCase()); } catch {} }
const hostInScope = (p) => {
  if (!SCOPE_HOSTS.length) return true;
  try { const h = new URL(p).hostname.toLowerCase(); return SCOPE_HOSTS.some(s => h === s || h.endsWith('.' + s)); } catch { return true; }
};
let droppedOos = 0;
for (const [k, ep] of EP) { if (!hostInScope(ep.path)) { EP.delete(k); droppedOos++; } }
if (droppedOos) console.log(`[feature-cluster] Dropped ${droppedOos} out-of-scope endpoints`);
const endpoints = [...EP.values()];

// ── feature key: strip ids/versions/extensions, drop api prefixes, keep the first 2 real segments ──
const DROP = /^(v\d+|\d+|[0-9a-f]{8,}|[0-9a-f][0-9a-f-]{18,}|\{[^}]+\}|:[^/]+)$/i;
const PREFIX = /^(api|rest|graphql|gql|public|internal|self-service|backend|services?|_next|static)$/i;
function featureKey(p) {
  let segs = String(p || '/').split('?')[0].split('/').filter(Boolean)
    .map(s => s.replace(/\.[a-z0-9]{1,5}$/i, ''))
    .filter(s => s && !DROP.test(s));
  while (segs.length > 1 && PREFIX.test(segs[0])) segs.shift();
  return segs.slice(0, 2).join('/').toLowerCase() || '(root)';
}

// ── value buckets → score + assets-at-stake ──
const BUCKETS = [
  { asset: 'auth/ATO', w: 4, re: /login|signin|sign-?in|logout|session|auth|oauth|sso|token|mfa|otp|2fa|verif|password|passwd|credential|recover|reset|forgot/i },
  { asset: 'money', w: 4, re: /pay|payment|checkout|order|invoice|price|amount|coupon|promo|voucher|refund|wallet|balance|credit|billing|subscription|cart|purchase|transfer|payout/i },
  { asset: 'privilege', w: 3, re: /admin|role|permission|grant|manage|owner|staff|moderator|settings|config|entitlement/i },
  { asset: 'PII/account', w: 3, re: /account|profile|user|member|email|phone|address|kyc|identity|personal|contact/i },
  { asset: 'scoping', w: 2, re: /invite|party|friend|team|org|group|share|tenant|workspace|project/i },
  { asset: 'data-io', w: 2, re: /upload|import|export|file|attachment|avatar|document|report|download/i },
  { asset: 'api', w: 1, re: /graphql|webhook|integration/i },
];
const STATE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

// ── labels from crawled HTML (titles / h1 / form-submit text keyed by action path) ──
const labels = new Map();  // featureKey → Set(label)
const pageFiles = readDirSafe('pages').filter(f => /\.html?$/i.test(f)).slice(0, 80);
const addLabel = (p, txt) => { if (!p || !txt) return; txt = txt.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 60); if (!txt || txt.length < 2) return; const k = featureKey(p); if (!labels.has(k)) labels.set(k, new Set()); if (labels.get(k).size < 6) labels.get(k).add(txt); };
for (const f of pageFiles) {
  let html; try { html = readFileSync(path.join(DIR, 'pages', f), 'utf8'); } catch { continue; }
  const title = (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1];
  const h1 = (html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i) || [])[1];
  // forms: map action path → submit button / h1 text
  for (const fm of (html.match(/<form\b[\s\S]*?<\/form>/gi) || []).slice(0, 20)) {
    const action = (fm.match(/action\s*=\s*["']([^"']+)["']/i) || [])[1];
    const btn = (fm.match(/<button[^>]*>([\s\S]*?)<\/button>/i) || [])[1] || (fm.match(/<input[^>]*type=["']submit["'][^>]*value=["']([^"']+)["']/i) || [])[1];
    if (action) { try { addLabel(new URL(action, target).pathname, btn || h1 || title); } catch { addLabel(action, btn || h1 || title); } }
  }
}

// ── spec operation names keyed by path (devs' own intent) ──
const specOps = new Map();  // featureKey → Set(op)
for (const se of (analysis.specEndpoints || [])) { if (!se.path) continue; const k = featureKey(se.path); if (!specOps.has(k)) specOps.set(k, new Set()); specOps.get(k).add(se.gql || se.operationId || `${se.method || ''} ${se.path}`); }

// ── roles that can reach each path (from access-matrix) → actors hint ──
const rolesByKey = new Map();
for (const j of (matrix.jobs || [])) { const jp = j.templatePath || j.path; if (!jp) continue; const k = featureKey(jp); if (!rolesByKey.has(k)) rolesByKey.set(k, new Set()); [j.owner, j.replayAs].filter(Boolean).forEach(r => rolesByKey.get(k).add(r)); }

// ── js files that mention each path (where the agent should read) ──
const jsByKey = new Map();
for (const je of (analysis.jsEndpoints || [])) { if (!je.url) continue; let p; try { p = new URL(je.url, target).pathname; } catch { p = je.url; } const k = featureKey(p); if (!jsByKey.has(k)) jsByKey.set(k, new Set()); if (je.file) jsByKey.get(k).add(je.file); }

// ── observed FLOW + GraphQL ops from the real traffic the crawler already captured ──
// The request sequence is where multi-step business logic lives; capture it in order per feature.
const flowByKey = new Map(); const gqlByKey = new Map();
try {
  const traffic = JSON.parse(readFileSync(path.join(DIR, 'traffic.json'), 'utf8'));
  for (const e of (Array.isArray(traffic) ? traffic : [])) {
    if (!e || !e.url) continue;
    let p; try { p = new URL(e.url, target).pathname; } catch { continue; }
    const k = featureKey(p); const sig = `${(e.method || 'GET').toUpperCase()} ${p}`;
    if (!flowByKey.has(k)) flowByKey.set(k, []);
    const arr = flowByKey.get(k); if (arr[arr.length - 1] !== sig && arr.length < 14) arr.push(sig);
    if (/graphql|gql/i.test(p)) {
      const raw = e.requestBody ?? e.postData ?? e.reqBody ?? (e.request && (e.request.body ?? e.request.postData));
      if (raw) { try { const b = typeof raw === 'object' ? raw : JSON.parse(String(raw)); const op = b.operationName || (String(b.query || '').match(/\b(?:query|mutation)\s+(\w+)/) || [])[1]; if (op) { if (!gqlByKey.has(k)) gqlByKey.set(k, new Set()); gqlByKey.get(k).add(op); } } catch {} }
    }
  }
} catch {}

// ── build features ──
const byKey = new Map();
for (const e of endpoints) {
  const k = featureKey(e.path);
  if (!byKey.has(k)) byKey.set(k, { id: k, endpoints: [], params: new Set(), methods: new Set(), tags: new Set() });
  const f = byKey.get(k);
  if (f.endpoints.length < 40) f.endpoints.push({ method: e.method, path: e.path, param: e.param, loc: e.loc });
  if (e.param) f.params.add(e.param);
  f.methods.add(e.method);
  (e.tags || []).forEach(t => f.tags.add(t));
}

const features = [];
for (const [k, f] of byKey) {
  const lbls = [...(labels.get(k) || [])];
  const ops = [...new Set([...(specOps.get(k) || []), ...(gqlByKey.get(k) || [])])];
  const flow = flowByKey.get(k) || [];
  const text = [k, ...lbls, ...[...f.params], ...ops].join(' ');
  const assets = new Set(); let bucketScore = 0;
  for (const b of BUCKETS) if (b.re.test(text)) { assets.add(b.asset); bucketScore += b.w; }
  const hasStateChange = [...f.methods].some(m => STATE_METHODS.has(m));
  const score = bucketScore + (hasStateChange ? 2 : 0) + Math.min(f.endpoints.length, 6) * 0.5 + ((f.tags.has('business-logic') || f.tags.has('access-control')) ? 1 : 0);
  features.push({
    id: k,
    name: lbls[0] || ops[0] || k,
    score: Math.round(score * 10) / 10,
    assets: [...assets],
    hasStateChange,
    methods: [...f.methods],
    endpoints: f.endpoints,
    params: [...f.params].slice(0, 30),
    labels: lbls,
    flow: flow.slice(0, 14),
    spec_ops: ops.slice(0, 10),
    roles_seen: [...(rolesByKey.get(k) || [])],
    js_refs: [...(jsByKey.get(k) || [])].slice(0, 8),
  });
}
features.sort((a, b) => b.score - a.score);
features.slice(0, TOPN).forEach((f, i) => { if (f.score >= SCORE_MIN) f.deep = true; });

// ── gate ──
const topFeatures = features.filter(f => f.score >= SCORE_MIN);
// Pass when a top feature changes state OR touches money / auth-ATO assets regardless of method —
// a read-only API that exposes balances or sessions still needs business-logic modelling.
const HIGH_ASSET = /^(money|auth\/ATO)$/;
const passed = topFeatures.length > 0 && (topFeatures.some(f => f.hasStateChange) || topFeatures.some(f => (f.assets || []).some(a => HIGH_ASSET.test(a))));
if (!passed) {
  const reason = !features.length ? 'no endpoints clustered' : `no state-changing or money/auth feature scored ≥ ${SCORE_MIN} (top ${features[0]?.score ?? 0}) — low-value/static surface`;
  writeFileSync(path.join(FDIR, '_skip'), reason + '\n');
  console.log(`[feature-cluster] gate: SKIP — ${reason}`);
  process.exit(0);
}

const out = {
  target, generatedAt: new Date().toISOString(),
  gate: { scoreMin: SCORE_MIN, topN: TOPN, passed, deepCount: features.filter(f => f.deep).length },
  roleNote: diff.roles ? `roles crawled: ${(diff.roles || []).map(r => typeof r === 'object' ? (r.role || r.name || JSON.stringify(r)) : r).join(', ')}` : undefined,
  features: features.slice(0, 24),   // cap the map the agent sees
};
writeFileSync(path.join(FDIR, '_clusters.json'), JSON.stringify(out, null, 2));
console.log(`[feature-cluster] ${features.length} features (${features.filter(f => f.deep).length} deep, ≥${SCORE_MIN}: ${topFeatures.length}) → features/_clusters.json`);
console.log(`  top: ${features.slice(0, 6).map(f => `${f.id}(${f.score})`).join('  ')}`);
