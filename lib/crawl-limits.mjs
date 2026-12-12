// crawl-limits.mjs — one definition of how many clicks and scrolls a crawl may perform.
//
// WHY THIS EXISTS
// Clicking is how a crawler reaches an SPA's real surface. On an AUTHENTICATED session it is also
// a state change on a real account: "add to cart", "cancel order", "save address", "apply coupon".
// The limits were four different inline defaults (surface-mapper 40, crawl-playwright 30,
// js-collect 30, spider-map 500 — "effectively all buttons") and NONE of them was role-aware.
//
// Worse, crawl/crawl-pool.mjs built `env = {...process.env, …}` and then assigned
// `env.MAX_CLICKS = '30'` unconditionally, so an operator-set `MAX_CLICKS=0` was honoured by the
// single-crawler scripts and silently discarded by the pool. One client engagement carried
// MAX_CLICKS=0 as a mandatory post-incident banner in creds.env; a pipeline advance re-crawled the
// operator's REAL personal account with the default and performed 139 clicks across 27 pages,
// over a surface that included saved cards, addresses and order history. Nothing broke, but that
// was luck, not control.
//
// RULES
//   1. An explicit operator MAX_CLICKS/SCROLLS always wins — INCLUDING 0.
//   2. An authenticated role defaults to 0 clicks. Raising it needs an explicit CLICK_AUTHED=1.
//   3. anon keeps a useful default, because clicking while logged out is navigation.

/** anon/noauth/guest are deliberate logged-out baselines; anything else is somebody's account. */
export const isAuthedRole = (role) => !!role && !/^(anon|anonymous|noauth|guest|public)$/i.test(String(role).trim());

// '0' is a TRUTHY string but a falsy intent, so `Number(process.env.X || 40)` happens to work
// while `env.X = process.env.X || '30'` silently replaces a deliberate 0 with the default. Every
// caller goes through here so that distinction is made in exactly one place.
const envNum = (raw, def) => {
  if (raw == null || String(raw).trim() === '') return def;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : def;
};

/**
 * @param {{role?:string, anonDefault?:number, env?:object}} opts
 *   anonDefault lets a script keep its own idea of "enough clicks" for the logged-out case
 *   (spider-map wants many, js-collect few) without re-deriving the authenticated rule.
 * @returns {{maxClicks:number, scrolls:number, authed:boolean, reason:string}}
 */
export function crawlLimits({ role, anonDefault = 30, env = process.env } = {}) {
  const authed = isAuthedRole(role);
  const optedIn = env.CLICK_AUTHED === '1';
  const set = env.MAX_CLICKS != null && String(env.MAX_CLICKS).trim() !== '';
  const maxClicks = envNum(env.MAX_CLICKS, (authed && !optedIn) ? 0 : anonDefault);
  const scrolls = envNum(env.SCROLLS, 2);
  const reason = set
    ? `MAX_CLICKS=${maxClicks} (set by operator)`
    : authed
      ? (optedIn ? `${maxClicks} clicks (authenticated, CLICK_AUTHED=1)` : `0 clicks (authenticated role '${role}' — set CLICK_AUTHED=1 to allow)`)
      : `${maxClicks} clicks (anon default)`;
  return { maxClicks, scrolls, authed, reason };
}
