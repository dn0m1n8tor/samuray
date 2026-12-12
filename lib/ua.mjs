// ua.mjs — one User-Agent for every request the framework makes.
//
// WHY THIS EXISTS
// The browser-driving scripts (crawl-playwright, auto-login, send-as-browser) already sent a real
// Chrome UA. The plain-fetch scripts each invented their own self-identifying string:
// 'Mozilla/5.0 (HuntFramework creds-check)', '(HuntFramework authed-check)', '(http-crawl)',
// '(access-control-agent)'. On a bot-managed target that is not a cosmetic difference — Akamai
// answers those with 502. On one client engagement BOTH captured sessions were reported
// `stale (502)` while the SAME cookie jar with a Chrome UA returned 200 + isLoggedIn:true, and the
// operator re-captured working sessions twice before finding out.
//
// A self-identifying UA is also the wrong default for a second reason: several programmes require
// traffic to carry THEIR tracking identifier, not ours, and a UA nobody asked for is neither.
//
// Override with HUNT_UA (or UA) when a programme mandates a specific identifier. That is the only
// supported way to change it, so a grep for HUNT_UA finds every engagement that did.
export const CHROME_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36';

/** The UA to send. `label` is kept for call-site readability only — it is NOT appended. */
export const huntUA = (_label) => process.env.HUNT_UA || process.env.UA || CHROME_UA;

// Browser-shaped headers, not just the UA. A bare UA on an Akamai/Cloudflare host still looks
// automated (no Accept-Language, no sec-fetch-*) and can tarpit for 30s with zero bytes and no
// status — which reads as a dead host, making every negative from it an artefact.
export const browserHeaders = (extra = {}) => ({
  'User-Agent': huntUA(),
  'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9',
  'Sec-Fetch-Dest': 'document',
  'Sec-Fetch-Mode': 'navigate',
  'Sec-Fetch-Site': 'none',
  'Upgrade-Insecure-Requests': '1',
  ...extra,
});
