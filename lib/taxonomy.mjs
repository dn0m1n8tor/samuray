/**
 * taxonomy.mjs — the ONE source of truth for the surface tag taxonomy (param-name rules, path rules,
 * form-field-type rules). surface-mapper.mjs, analyze.mjs and spider-map.mjs all import from here, so
 * the three copies can no longer drift (auth-flow already differed between them).
 *
 * Per-program custom rules: a ```tags fenced block in scope.md or knowledge.md adds/overrides rules
 * without editing the framework. One rule per line:
 *
 *   ```tags
 *   param  /^(acct|accno|accountnumber)$/i   idor,access-control   hunt-idor
 *   path   /\/partner\//i                    access-control        hunt-access-control
 *   field  /otp/i                            mfa-bypass            hunt-mfa-bypass
 *   ```
 *
 * Resolution order for the custom file: TAXONOMY_FILE env → SCOPE_FILE env (pipeline exports it) →
 * ./scope.md → <OUTROOT>/<host>/knowledge.md (when a host dir is given) → ./knowledge.md.
 *
 * As a library:  import { PARAM_RULES, PATH_RULES, FIELD_TYPE_RULES, classifyParam, classifyPath, loadCustomRules } from './taxonomy.mjs'
 */
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';

export const PARAM_RULES = [
  { signal: 'takes-a-url', re: /^(url|uri|redirect|redir|redirect_uri|next|return|returnurl|returnto|callback|cb|dest|destination|link|site|host|domain|fetch|proxy|webhook|feed|target|continue|img|image|imageurl|avatar|load|to|back|goto|out|r|u)$/i, tags: ['ssrf', 'open-redirect'], specialist: 'hunt-ssrf, hunt-open-redirect' },
  { signal: 'object-reference', re: /^(id|uid|guid|userid|user_id|accountid|account_id|orderid|order_id|invoiceid|docid|doc_id|fileid|file_id|postid|post_id|productid|product_id|cartid|cart_id|storeid|store_id|profileid|customerid|memberid|groupid|teamid|orgid|tenantid)$/i, tags: ['idor'], specialist: 'hunt-idor' },
  { signal: 'reflected-input', re: /^(q|s|search|searchterm|query|term|keyword|kw|name|comment|message|msg|title|desc|description|text|content|body|feedback|subject|note|label|tag)$/i, tags: ['xss-reflected'], specialist: 'hunt-xss' },
  { signal: 'file-path', re: /^(file|path|page|include|inc|template|tpl|doc|document|download|dir|folder|filename|filepath|view|read)$/i, tags: ['lfi', 'path-traversal'], specialist: 'hunt-lfi' },
  { signal: 'command-ish', re: /^(cmd|exec|execute|run|command|ping|code|eval|shell|system|func|op)$/i, tags: ['rce'], specialist: 'hunt-rce' },
  { signal: 'db-query-context', re: /^(sort|orderby|order_by|column|col|table|filter|where|category|cat|field|limit|offset|groupby)$/i, tags: ['sqli'], specialist: 'hunt-sqli' },
  { signal: 'biz-logic', re: /^(quantity|qty|amount|price|total|discount|coupon|promo|voucher|credit|balance|points)$/i, tags: ['business-logic'], specialist: 'hunt-business-logic' },
];
export const PATH_RULES = [
  { signal: 'admin-area', re: /\/(admin|administrator|manage|console|internal|backend)(\/|$)/i, tags: ['access-control'], specialist: 'hunt-access-control' },
  { signal: 'auth-flow', re: /\/(login|signin|sign-in|my-account|account|auth|session|logout|token|oauth)(\/|$)/i, tags: ['auth-bypass', 'brute-force'], specialist: 'hunt-auth-bypass, hunt-brute-force' },
  { signal: 'pw-reset', re: /\/(forgot|reset|recover|password)(\/|$)/i, tags: ['ato', 'forgot-password'], specialist: 'hunt-forgot-password, hunt-ato' },
  { signal: 'graphql', re: /\/(graphql|graphiql)(\/|$)/i, tags: ['graphql'], specialist: 'hunt-graphql' },
  { signal: 'api', re: /\/(api|rest|v\d+|swagger|fd)(\/|$)/i, tags: ['shadow-api'], specialist: 'hunt-shadow-api' },
];
export const FIELD_TYPE_RULES = [
  { signal: 'password-field', type: /password/i, tags: ['auth-bypass', 'brute-force'], specialist: 'hunt-auth-bypass, hunt-brute-force' },
  { signal: 'file-upload', type: /file/i, tags: ['file-upload'], specialist: 'hunt-file-upload' },
];

// tag → first specialist that owns it (for extraTags routing)
export const TAG_SPECIALIST = {};
for (const r of [...PARAM_RULES, ...PATH_RULES, ...FIELD_TYPE_RULES]) for (const t of r.tags) if (!TAG_SPECIALIST[t]) TAG_SPECIALIST[t] = r.specialist;
Object.assign(TAG_SPECIALIST, { 'mobile-api': 'hunt-mobile-backend', websocket: 'hunt-websocket', 'mass-assignment': 'hunt-api-misconfig', 'xss-dom': 'hunt-dom', 'vuln-lib': 'hunt-xss', session: 'hunt-session', cors: 'hunt-cors', 'source-leak': 'hunt-source-leak', 'jwt-crypto': 'hunt-jwt-crypto', xxe: 'hunt-xxe', clickjacking: 'hunt-clickjacking', 'cloud-misconfig': 'hunt-cloud-misconfig' });

// ── custom rules from a ```tags block ──
const parseLine = (line) => {
  const m = line.trim().match(/^(param|path|field)\s+\/(.+)\/([a-z]*)\s+([a-z0-9,\-_]+)(?:\s+(\S.*))?$/i);
  if (!m) return null;
  let re; try { re = new RegExp(m[2], m[3] || ''); } catch { return null; }
  const tags = m[4].split(',').map(s => s.trim()).filter(Boolean);
  const specialist = (m[5] || '').trim() || tags.map(t => TAG_SPECIALIST[t] || `hunt-${t}`).join(', ');
  const kind = m[1].toLowerCase();
  const rule = { signal: `custom:${tags[0]}`, tags, specialist, custom: true };
  if (kind === 'field') rule.type = re; else rule.re = re;
  return { kind, rule };
};
export function parseTagsBlock(text) {
  const out = { param: [], path: [], field: [] };
  const m = String(text || '').match(/```tags\s*\n([\s\S]*?)```/i);
  if (!m) return out;
  for (const line of m[1].split(/\r?\n/)) { if (!line.trim() || line.trim().startsWith('#')) continue; const r = parseLine(line); if (r) out[r.kind].push(r.rule); }
  return out;
}
let _loaded = false;
/** Load custom rules once and PREPEND them (custom wins over built-in for `signal` naming; tags merge). */
export function loadCustomRules(hostDir) {
  if (_loaded) return; _loaded = true;
  const cands = [process.env.TAXONOMY_FILE, process.env.SCOPE_FILE, path.resolve('scope.md'), hostDir ? path.join(hostDir, 'knowledge.md') : null, path.resolve('knowledge.md')].filter(Boolean);
  for (const f of cands) {
    if (!existsSync(f)) continue;
    let txt; try { txt = readFileSync(f, 'utf8'); } catch { continue; }
    const r = parseTagsBlock(txt);
    const n = r.param.length + r.path.length + r.field.length;
    if (!n) continue;
    PARAM_RULES.unshift(...r.param); PATH_RULES.unshift(...r.path); FIELD_TYPE_RULES.unshift(...r.field);
    for (const rule of [...r.param, ...r.path, ...r.field]) for (const t of rule.tags) if (!TAG_SPECIALIST[t]) TAG_SPECIALIST[t] = rule.specialist;
    console.log(`[taxonomy] +${n} custom rule(s) from ${f}`);
    break;   // first file with a tags block wins
  }
}
export const classifyParam = (name) => PARAM_RULES.filter(r => r.re.test(name));
export const classifyPath = (p) => PATH_RULES.filter(r => r.re.test(p));
