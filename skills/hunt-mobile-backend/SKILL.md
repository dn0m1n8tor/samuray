---
name: hunt-mobile-backend
description: >
  Mobile-specific backend attacks — the bugs you only find by proxying the app's traffic and comparing
  it to the web API. Client-trusted fields (isPremium, price, role), mobile-only rate-limit gaps, IAP
  receipt replay, force-update bypass, device-binding swap, privacy-setting override, session non-revocation.
  These are remote, no-device-needed findings and historically the highest-paid mobile bugs. Run after
  mobile-dynamic-rig captures authed traffic and mobile-surface.json lists the endpoints. Generic IDOR/
  access-control/session checks are handled by hunt-idor, hunt-access-control, hunt-session — this skill
  covers what those miss because it only appears in mobile API flows.
sources: hackerone, google-mobile-vrp
report_count: 31
---

# hunt-mobile-backend — mobile-specific backend attacks

## Why this skill exists

31 of 145 disclosed mobile reports (21%) are backend bugs reached through the app — and they pay the
most: up to $5,040. Generic backend tests (IDOR, authz, session) are already covered by web specialists.
This skill targets the **mobile-only** backend surface:

- endpoints the web client never calls
- fields the server trusts because "only the app sends them"
- rate limits missing on the mobile path but enforced on web
- purchase/payment validation that only the app triggers

## Crown jewel targets (from disclosed reports)

1. **Privacy settings overridden by mobile API** — Twitter Android: changing email via the app silently
   unset "Protect your Tweets" ($2,940); phone-number lookup bypassed discoverability restriction ($5,040).
2. **Mobile-only rate-limit gap** — Slack iOS: `/api/auth.signin` had no rate limit on the mobile path,
   enabling 2FA brute force ($500). Uber iOS: promo code enumeration via mobile endpoint ($3,000).
3. **Session not revoked on mobile logout** — Shopify POS: Xauth token survived logout, allowing
   continued authenticated requests. Multiple iOS apps: session persisted after "Log out".
4. **Client-trusted fields** — mobile APIs that accept `isPremium`, `price`, `kycStatus`, `role`,
   `isVerified` in the request body because the web client never sends them.
5. **Force-update / old API bypass** — mobile apps hit versioned endpoints (`/v1/`, `/v2/`); the server
   still answers old versions with weaker controls.
6. **Device-binding bypass** — swap the `X-Device-ID` / `X-Installation-ID` header to hijack sessions.
7. **IAP receipt replay** — replay a sandbox or cross-account purchase receipt to unlock premium.

## Prerequisites

- Captured traffic from `mobile-dynamic-rig` (mitmproxy flows or Burp project).
- `mobile-surface.json` listing discovered endpoints (from `mobile-recon` static pass).
- Two test accounts (A and B) with authed sessions saved in `session.mjs` format.
- If the app signs requests: the Frida signing oracle from `mobile-dynamic-rig` must be running, and
  `send-as.mjs` configured to call it before each request.

## Request signing

Many mobile apps add HMAC, nonce, or timestamp headers. Replayed or edited requests fail silently
(200 OK but no effect, or 403). **Detect early:**

```bash
# compare two requests to the same endpoint — look for headers that change
diff <(grep -iE "x-sig|x-hmac|x-nonce|x-timestamp|x-checksum|signature|authorization" req1.txt) \
     <(grep -iE "x-sig|x-hmac|x-nonce|x-timestamp|x-checksum|signature|authorization" req2.txt)
```

If present, you need the signing oracle (Frida hook that exposes the app's signing function over a
local HTTP endpoint). Without it, **every test below will produce false negatives**. Mark the whole
phase BLOCKED if the oracle isn't available and the backend rejects unsigned requests.

---

## COM-BE-07 · Client-trusted fields / mass assignment

**What to look for:** POST/PUT/PATCH bodies with fields the UI doesn't expose — `role`, `isPremium`,
`isVerified`, `kycLevel`, `price`, `discount`, `balance`, `planId`, `permissions[]`.

**How to test:**
```bash
# capture a legitimate request, then add/modify the field
node send-as.mjs --as userA POST /api/profile '{"name":"test","isPremium":true}'
node send-as.mjs --as userA PUT /api/order/123 '{"quantity":1,"price":0}'
# verify the change stuck
node send-as.mjs --as userA GET /api/profile | jq .isPremium
```

**Impact framing:** "An authenticated user can escalate their own privileges / modify pricing by
adding undocumented fields to the mobile API request."

**Hand off to:** `hunt-api-misconfig` for systematic parameter pollution, `hunt-business-logic` for
pricing/payment flow abuse.

## COM-BE-08 · In-app purchase receipt validation

**What to look for:** POST to `/api/purchase/verify`, `/api/subscription/validate`, or similar after
a Google Play / App Store purchase. The body contains a receipt/token and sometimes a product ID.

**Tests:**
1. **Replay:** send the same receipt token again → does it grant premium twice?
2. **Sandbox receipt in prod:** use a Google Play test card or App Store sandbox receipt against the
   production endpoint.
3. **Cross-account:** send user A's receipt from user B's session.
4. **Product ID swap:** change `productId` from "basic" to "enterprise" while keeping the receipt.
5. **Downgrade replay:** buy monthly, cancel, replay the receipt after expiry.

```bash
# capture the receipt from mitmproxy
node send-as.mjs --as userB POST /api/purchase/verify "$RECEIPT_BODY"
```

**Impact:** "An attacker can obtain premium features without payment by replaying a purchase receipt."

## COM-BE-09 · Force-update bypass / old API versions

**What to look for:** `X-App-Version`, `X-Client-Version`, `User-Agent` with version strings, or
versioned base paths (`/api/v1/`, `/api/v2/`).

**Tests:**
1. Set `X-App-Version: 1.0.0` (ancient) — does the server still respond, or force-update?
2. Replace `/v3/` with `/v1/` in every endpoint — do old versions lack rate limits, 2FA, or authz?
3. Remove the version header entirely.

```bash
node send-as.mjs --as userA -H "X-App-Version: 1.0.0" GET /api/v1/users/me
```

**Impact:** "Old API versions remain live and lack security controls added in later versions."

**Hand off to:** `hunt-shadow-api` for systematic old-version discovery.

## COM-BE-10 · Device-binding bypass

**What to look for:** headers like `X-Device-ID`, `X-Installation-ID`, `X-Device-Token`,
`X-Fingerprint`, or a device identifier in the JWT claims.

**Tests:**
1. Copy A's device ID into B's requests — does the server accept it?
2. Rotate device IDs: generate a new UUID — does the server create a new binding?
3. Remove the device header entirely — is it optional?
4. Does changing the device ID invalidate the session or trigger a re-auth?

```bash
node send-as.mjs --as userA -H "X-Device-ID: $(uuidgen)" GET /api/account
```

**Impact:** "Device binding can be bypassed by swapping the device identifier header, allowing
session hijacking from an unregistered device."

**Hand off to:** `hunt-ato` for full account-takeover chain.

## COM-BE-11 · Race conditions on wallet / coupon / referral

**What to look for:** endpoints that modify balances, apply coupons, or credit referrals.

```bash
# send 20 concurrent requests to redeem the same coupon
for i in $(seq 1 20); do
  node send-as.mjs --as userA POST /api/coupon/redeem '{"code":"SAVE10"}' &
done; wait
# check balance
node send-as.mjs --as userA GET /api/wallet
```

**Hand off to:** `hunt-race-condition` for the full methodology.

## COM-BE-12 · GraphQL / gRPC surface

Mobile apps often expose GraphQL or gRPC endpoints that the web client doesn't use.

**How to find:** static analysis surfaces `.graphql` operations and `.proto` definitions. Captured
traffic shows `Content-Type: application/grpc` or `POST /graphql`.

**Hand off to:** `hunt-graphql` for introspection, query depth, batch, and field-level authz;
`hunt-grpc` for reflection, method enumeration, and message fuzzing.

## COM-BE-13 · Excessive data in API responses

**What to look for:** mobile API responses that return more fields than the UI displays — PII of
other users, internal IDs, admin flags, full objects when only a count is needed.

```bash
node send-as.mjs --as userA GET /api/users/search?q=test | jq '.[0] | keys'
# compare with the web API response for the same query
```

**Impact:** "The mobile API returns excessive user data including [email, phone, address] that the
application does not display, constituting an information disclosure."

**Hand off to:** `hunt-idor` for per-field access control testing.

## COM-BE-14 · File upload endpoints

Mobile apps often have upload endpoints for profile photos, documents, KYC, or chat attachments that
accept different content types or have different size limits than web.

**Hand off to:** `hunt-file-upload` for content-type bypass, path traversal, and stored XSS.

---

## Mobile-specific backend patterns (not in generic web skills)

### Privacy settings ignored by mobile API

From the Twitter reports: the mobile API endpoint for updating profile fields had a side effect that
reset privacy settings. **Test:** capture the mobile "update profile" request, send it, then verify
all account settings via a GET — compare before/after for unrelated field changes.

### Mobile-only 2FA / OTP rate limits

The web login may enforce rate limiting while the mobile endpoint (`/api/mobile/auth/verify-otp`)
does not. **Test:** send 100 OTP attempts in rapid succession from the mobile endpoint. Compare
with the web endpoint's behaviour.

```bash
for i in $(seq 100000 100099); do
  node send-as.mjs --as userA POST /api/auth/verify-otp "{\"otp\":\"$i\"}" &
done; wait
```

### OTP / magic link in response body

Some mobile APIs return the OTP or magic-link token in the response body (for "auto-fill"), making
it capturable by any proxy. **Test:** trigger an OTP send, check the response for the code.

### Client-side-only enforcement

The mobile app may enforce a cooldown, character limit, or feature gate purely in the UI. Strip it:
replay the request without the delay, with a longer string, or with the gated feature's endpoint.

---

## Patterns from disclosed reports (31 backend-via-mobile)

### Pattern 1: Privacy settings silently overridden ($5,040 + $2,940)
Twitter Android: two separate bugs in the same API surface.
- **Phone-number lookup bypass ($5,040):** Authorization flow in the Android client let anyone
  obtain a Twitter ID from a phone number or email, even when the user set "Don't let others find
  me by phone/email" in privacy settings. The duplication-check endpoint ignored the privacy flag.
- **Email change resets Protected Tweets ($2,940):** Changing email via the Android app silently
  unset "Protect your Tweets" as a side effect. The mobile `POST /account/settings` endpoint
  treated absent fields as "set to default" instead of "leave unchanged".

**How to hunt:** capture the mobile "update profile/settings" request. Send it with ONLY the field
you're changing. Then `GET /account/settings` and diff EVERY field — look for fields that reset to
defaults. This is a mobile-specific mass assignment where the bug is in what the server INFERS
from missing fields.

### Pattern 2: Mobile-only 2FA bypass ($500 + multiple)
- **Slack iOS ($500):** `/api/auth.signin` had no rate limit on the mobile path. Web had rate
  limiting, mobile didn't. 100 OTP guesses in rapid succession = brute-force 2FA.
- **Grab Android:** separate `login-by-phone` flow entirely skipped the 2FA step that the
  email-login flow enforced. Two auth paths, only one had 2FA.
- **Generic pattern:** mobile login endpoints are often separate codepaths from web. They may
  skip 2FA enforcement, have different rate limits, or accept credentials the web flow rejects.

**How to hunt:** identify ALL authentication endpoints (web vs. mobile vs. API). Compare rate
limits, 2FA requirements, and accepted credential types across each path.

### Pattern 3: Promo/coupon code brute force ($3,000)
Uber iOS: the promo code redemption endpoint had no rate limiting. Enumerate valid promo codes
by sending 10K requests with sequential/dictionary codes. Valid ones return 200 with discount
details. **Also works for:** referral codes, invite codes, gift card PINs.

### Pattern 4: Session non-revocation (Shopify POS + multiple)
- **Shopify POS:** Xauth token survived logout. `POST /logout` cleared local state but didn't
  invalidate the token server-side. Captured token continued working.
- **iOS apps (Shopify, Nextcloud, generic):** "Expire User Sessions" in admin console didn't
  invalidate mobile tokens. The mobile session used a different token type or the revocation
  endpoint missed the mobile token store.

**How to hunt:**
1. Log in on mobile, capture the auth token
2. Log out on mobile → replay the token → should fail but often doesn't
3. Log out on WEB → replay the MOBILE token → often still works
4. Admin "expire all sessions" → replay the mobile token
5. Change password → replay the mobile token

### Pattern 5: Download permission bypass ($250)
The file owner disabled downloads for shared files. The web UI enforced this, but the mobile API
endpoint for file download didn't check the `downloadable` flag. Any authenticated user with
share access could download via the mobile endpoint.

**How to hunt:** find actions the web UI disables for certain users/roles. Try those same actions
via the mobile API endpoint — the enforcement may be client-side only.

### Pattern 6: Deactivated account still works on mobile
Staff account deactivated in admin panel. Web login correctly rejects the credentials. But the
mobile app's cached session token still works, OR the mobile login endpoint doesn't check the
`deactivated` flag.

### Pattern 7: Login brute force via mobile bypasses account lock
Web login locks the account after 5 failed attempts. Mobile login endpoint either:
- Doesn't increment the failure counter
- Has its own separate counter (so 5 more attempts before lock)
- Doesn't check the lock flag at all

### Pattern 8: OTP returned in response body
Some mobile APIs return the OTP in the API response for "convenience" (auto-fill). The response
body contains `{"otp": "123456"}` or the OTP is in a response header. Any MITM or proxy sees it.
**Test:** trigger OTP send, inspect the FULL response (headers + body) — not just what the UI shows.

### Pattern 9: Local port listener for OAuth (Oversecured banking research)
Some mobile apps run a localhost HTTP server (loopback callback) for OAuth flows instead of
custom URL schemes. On Android, loopback servers are reachable by other apps on the same device.
A malicious app connects to the port and captures the OAuth authorization code.
**Test:** `netstat -tlnp` during OAuth flow → if a port opens on `0.0.0.0` or `127.0.0.1`,
try connecting from another app or `adb forward` + curl from host.
**Mitigation:** use AppAuth or Custom Tabs with PKCE instead of localhost callbacks.

### Pattern 10: AIDL/IPC service abuse for auth actions (Oversecured banking + TikTok)
Exported services with AIDL binder interfaces that perform auth actions (login, token refresh,
device binding) without checking `Binder.getCallingUid()` or requiring a signature permission.
TikTok case: unprotected download service exposed `tryDownload` → download attacker file to
attacker-chosen path inside the app's private directory.
**Test:** enumerate AIDL interfaces in decompiled code → `grep -r "Stub.onTransact\|Stub.asInterface"`
→ check for missing `checkCallingPermission()` or `getCallingUid()` checks.

### Pattern 11: Weak biometric binding (Oversecured banking research)
Backend accepts requests authenticated only by a biometric-check boolean. The app sends
`{"biometric_verified": true}` after a successful local check. Frida bypasses the local check
→ the boolean is always true → backend trusts it.
**Properly bound:** backend requires a signature from a `CryptoObject`-bound key that only
unlocks after biometric success. The bypass produces no valid signature → backend rejects.
**Test:** bypass biometric with Frida, check if the backend request still succeeds.

## What gets paid vs. rejected (mobile backend)

### Pays well ($500+)
- Privacy settings overridden by mobile API side effects ($2,940–$5,040)
- Rate-limit gap on mobile auth endpoint → 2FA brute force ($500)
- Promo/coupon code enumeration via mobile endpoint ($3,000)
- Separate mobile auth flow skips 2FA entirely ($?)
- Client-trusted fields with financial impact (price, isPremium) ($?)

### Pays modest ($100–$500)
- Session token survives logout ($?–$100)
- Download permission bypass on mobile ($250)
- OTP in response body (Medium, $?)
- Force-update bypass → old API surface available ($?)
- Admin session-expire doesn't affect mobile tokens ($?)

### Gets rejected
- "Mobile API returns more fields than the UI shows" without sensitive data
- Rate limiting difference without demonstrated exploit (just "faster" isn't enough)
- Device-binding header is optional (only matters if it enables session hijack)
- Force-update bypass without demonstrated weaker security in old version
- "No certificate pinning on mobile API" (testing prerequisite)

### Framing that works
- "A remote attacker can [action] by sending a request to the mobile-only endpoint [path]"
- "The mobile API accepts [field] which the web interface does not expose, allowing [impact]"
- "Rate limiting on [endpoint] is enforced on the web but absent on the mobile path"
- Always include: web endpoint behavior vs. mobile endpoint behavior comparison

## Output contract

Write findings to `findings/mobile-backend.json` in the standard shape:
```json
{
  "id": "COM-BE-07",
  "title": "Mass assignment via mobile API — isPremium field accepted",
  "severity": "High",
  "threat_model": "remote",
  "evidence": { "request": "...", "response": "...", "before": "...", "after": "..." },
  "specialist_handoff": null
}
```

Update `checklist.mjs` lines for COM-BE-07 through COM-BE-14 with results.
