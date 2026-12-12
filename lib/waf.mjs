// waf.mjs — WAF fingerprinting + block detection + polite backoff. Shared by analyze/dispatch/
// http-crawl/probe-live so the pipeline (a) knows a WAF is in play, (b) never records a blocked
// request as "clean", and (c) slows down instead of getting the IP banned.
export const sleep = (ms) => new Promise(r => setTimeout(r, ms));

const lc = (h) => { const o = {}; for (const k in (h || {})) o[String(k).toLowerCase()] = Array.isArray(h[k]) ? h[k].join('; ') : String(h[k] ?? ''); return o; };

// vendor fingerprints (header/cookie signals)
const VENDORS = [
  { v: 'cloudflare', test: (h) => /cloudflare/i.test(h['server'] || '') || 'cf-ray' in h || 'cf-mitigated' in h || /__cf_bm|__cfduid/i.test(h['set-cookie'] || '') },
  // bm_sv/bm_so/bm_mi are Bot Manager cookies that appear WITHOUT ak_bmsc/_abck on some
  // configurations, so an Akamai host could fingerprint as 'unknown' and lose the vendor-specific
  // handling below.
  { v: 'akamai', test: (h) => /akamaighost|akamai/i.test(h['server'] || '') || Object.keys(h).some(k => k.startsWith('x-akamai')) || /ak_bmsc|_abck|bm_s[vo]|bm_mi/i.test(h['set-cookie'] || '') },
  { v: 'aws-waf/cloudfront', test: (h) => /awselb|cloudfront/i.test(h['server'] || '') || 'x-amz-cf-id' in h || 'x-amzn-requestid' in h || 'x-amzn-waf-action' in h },
  { v: 'imperva/incapsula', test: (h) => 'x-iinfo' in h || /incapsula/i.test(h['x-cdn'] || '') || /incap_ses|visid_incap/i.test(h['set-cookie'] || '') },
  { v: 'sucuri', test: (h) => /sucuri/i.test(h['server'] || '') || 'x-sucuri-id' in h || 'x-sucuri-cache' in h },
  { v: 'f5-big-ip', test: (h) => /big-?ip|bigip/i.test(h['server'] || '') || /^TS[0-9a-f]{6,}=/m.test(h['set-cookie'] || '') || 'x-waf-event' in h },
  { v: 'fastly', test: (h) => /fastly/i.test((h['x-served-by'] || '') + (h['via'] || '')) },
  { v: 'barracuda', test: (h) => /barra_counter/i.test(h['set-cookie'] || '') },
  { v: 'fortiweb', test: (h) => /fortiwaf|cookiesession1/i.test(h['set-cookie'] || '') },
];

const BLOCK_BODY = /attention required|access denied|request (?:blocked|rejected|unsuccessful)|you have been blocked|blocked by|web application firewall|\bWAF\b|cloudflare ray id|incident id|not acceptable|captcha|are you a (?:human|robot)|ddos protection|this request has been blocked/i;
const BLOCK_STATUS = new Set([406, 429, 451, 503, 418]);

/** detectWaf({status, headers, body}) → { vendor|null, blocked, signal } */
export function detectWaf({ status, headers, body } = {}) {
  const h = lc(headers);
  let vendor = null;
  for (const V of VENDORS) { try { if (V.test(h)) { vendor = V.v; break; } } catch {} }
  const b = typeof body === 'string' ? body.slice(0, 4000) : '';
  const bodyBlock = BLOCK_BODY.test(b);
  const statusBlock = BLOCK_STATUS.has(status) || (status === 403 && (!!vendor || bodyBlock));
  const blocked = !!(statusBlock || (bodyBlock && status >= 400));
  const signal = blocked ? (vendor ? `${vendor}:${status}` : `block:${status}`) : (vendor || '');
  return { vendor, blocked, signal };
}

/** how long to wait before the next request, given a (maybe-blocked) response + attempt count */
export function backoffMs(attempt = 0, headers = {}) {
  const h = lc(headers);
  const ra = h['retry-after'];
  let retry = 0;
  if (ra) { const n = Number(ra); if (Number.isFinite(n)) { retry = n * 1000; } else { const dp = Date.parse(ra); if (Number.isFinite(dp)) retry = Math.max(0, dp - Date.now()); } }
  const exp = Math.min(60000, 1000 * Math.pow(2, attempt)); // 1s,2s,4s… capped 60s
  return Math.min(120000, Math.max(retry, exp));            // honour Retry-After, cap 2m
}

/**
 * Is this block keyed to the PATH, or is our IP actually being throttled?
 *
 * WHY THIS EXISTS
 * detectWaf correctly flags a 429, and the old remedy was always "back off exponentially". On a
 * signature-based WAF that remedy is wrong and expensive: on one engagement a single 429 was read
 * as "the limiter is engaged, the IP is effectively flagged", whole specialist sweeps were marked
 * VOID and hunt-brute-force was deferred on that basis. Re-testing with 5 probes 5s apart showed
 * every fabricated and benign path returning 404/1780 bytes and ONLY `/.env` returning 429 — the
 * edge was matching a signature on that one path. The IP was never flagged, and re-running the
 * abandoned sweep turned a VOID into a clean negative with a built-in control.
 *
 * A fabricated path is the control: it cannot exist, so a normal answer for it proves the edge is
 * still serving us, and the block belongs to the path we asked for.
 *
 * @returns {{pathKeyed:boolean|null, control:{status:number,len:number}|null, advice:string}}
 *   pathKeyed === true  → do NOT back off; tag that path `signature-blocked` and continue
 *   pathKeyed === false → real throttling; back off
 *   pathKeyed === null  → could not establish a control; treat as throttling (fail safe)
 */
export async function blockIsPathKeyed(url, { headers = {}, fetchImpl = fetch, timeoutMs = 10000 } = {}) {
  let control = null;
  try {
    const u = new URL(url);
    // Fabricated, benign, and unique per call so it cannot be cached or itself be a signature.
    u.pathname = `/${Math.random().toString(36).slice(2, 10)}-${Date.now().toString(36)}`;
    u.search = '';
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const r = await fetchImpl(u.toString(), { headers, redirect: 'manual', signal: ctl.signal });
      const body = await r.text().catch(() => '');
      control = { status: r.status, len: body.length };
      const blocked = detectWaf({ status: r.status, headers: Object.fromEntries(r.headers || []), body }).blocked;
      return blocked
        ? { pathKeyed: false, control, advice: 'control path is ALSO blocked → real throttling or IP-level block; back off' }
        : { pathKeyed: true, control, advice: `control path answered ${r.status} → the block is path-keyed; do not wait, tag the path signature-blocked and continue` };
    } finally { clearTimeout(t); }
  } catch (e) {
    return { pathKeyed: null, control, advice: `control probe failed (${String((e && e.message) || e).slice(0, 60)}) — cannot distinguish; assume throttling` };
  }
}
