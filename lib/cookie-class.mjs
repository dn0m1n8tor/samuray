/**
 * cookie-class.mjs — decide whether a cookie can CARRY A SESSION.
 *
 * Used by the anon-baseline integrity check: after deleting in-scope cookies for the
 * anonymous pass, any cookie that survived UNCHANGED means the clear failed. But only a
 * session-bearing survivor invalidates the baseline — a surviving locale or chat-widget
 * cookie does not, and treating it as contamination needlessly halts the engagement at
 * the access-control gate (seen on a Shopify store: `localization`, `TawkConnectionTime`).
 *
 * Classification order (order matters):
 *   1. known-noise name            → not session-bearing
 *   2. conventional session name    → session-bearing
 *   3. unknown + HttpOnly + >=16ch  → session-bearing (fail closed on the unrecognised)
 *   4. otherwise                    → not session-bearing
 *
 * Rule 3 is deliberately conservative: a cookie we do not recognise that is HttpOnly with
 * real entropy is exactly the shape of a session token (e.g. Shopify's `_shopify_essential`),
 * and a false "contaminated" is far cheaper than silently labelling authenticated surface
 * as publicly reachable.
 */

// Analytics, consent, CDN, locale/display, and common third-party widget cookies. These
// never gate access, so their survival says nothing about whether we are logged in.
export const BENIGN_COOKIE_RE = /^(__cf_bm|__cflb|cf_country|cf_clearance|_cfuvid|campaign|_ga|_gid|_gat|_gat_[\w-]+|_ga_[\w-]+|_gcl_au|_gcl_aw|_fbp|_fbc|__utm[a-z]|NID|CONSENT|__Secure-ENID|localization|locale|lang|language|currency|country|timezone|tz|theme|cookie_?consent|cookieyes|OptanonConsent|OptanonAlertBoxClosed|euconsent(-v2)?|_shopify_analytics|_shopify_marketing|_shopify_cmp|_shopify_y|_shopify_s|_shopify_sa_[pt]|_landing_page|_orig_referrer|keep_alive|_tracking_consent|twk_[\w-]*|Tawk[\w-]*|__stripe_mid|__stripe_sid|_hjSession[\w-]*|_clck|_clsk|ajs_anonymous_id|_pk_id[\w.-]*|_pk_ses[\w.-]*|_uetsid|_uetvid|intercom-device-id[\w-]*)$/i;

// Names that are session-bearing by convention whatever their flags say.
export const AUTH_COOKIE_NAME_RE = /(sess|sid$|^sid|_sid|token|jwt|auth|login|logged|remember|identity|credential|passport|oauth|saml|customer_account|user_id|uid$|account)/i;

/** Minimum value length before an unrecognised HttpOnly cookie counts as session-bearing. */
export const MIN_SESSION_VALUE_LEN = 16;

export const isBenignCookie = (c) => BENIGN_COOKIE_RE.test(String(c?.name || ''));

/**
 * @param {{name:string, value?:string, httpOnly?:boolean}} c
 * @returns {boolean} true if this cookie could carry an authenticated session
 */
export function isSessionBearing(c) {
  const name = String(c?.name || '');
  if (!name) return false;
  if (BENIGN_COOKIE_RE.test(name)) return false;                 // 1. known noise
  if (AUTH_COOKIE_NAME_RE.test(name)) return true;               // 2. conventional
  return c?.httpOnly === true && String(c?.value ?? '').length >= MIN_SESSION_VALUE_LEN; // 3.
}

/**
 * Split survivors into the ones that invalidate an anon baseline and the ones that don't.
 * @param {Array<object>} survived cookies that survived the clear UNCHANGED
 */
export function classifySurvivors(survived) {
  const list = Array.isArray(survived) ? survived : [];
  return {
    sessionBearing: list.filter(isSessionBearing),
    benign: list.filter(c => !isSessionBearing(c)),
  };
}
