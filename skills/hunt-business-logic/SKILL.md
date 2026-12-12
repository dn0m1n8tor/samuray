---
name: hunt-business-logic
description: Hunting skill for business logic vulnerabilities. Built from disclosed paid HackerOne reports. Covers coupon-race-stacking & no-usage-tracking reuse (Instacart, Stripe, Reverb), negative/out-of-range quantity & amount tampering (Upserve, Shopify PoS), decimal/fraction price-field overflow (Shipt), negative-file-size quota bypass, client-side checkout amount trust on payment redirect (Steam/Smart2Pay, WordPress.org), price-per-unit mass-assignment (Krisp), archived-price swap / cart-TOCTOU (Stripe), wallet top-up / provider-txn-id swap (Zomato, Reddit), quota/limit bypass via race & via pending state (SingleStore, Gravatar, Weblate), free-tier/premium entitlement bypass (pixiv, Streamlabs, X, lemlist), OTP/email-verification bypass by omission or response-flip (hover.com), workflow/approval & status-field tampering (Meta ad approval, GitLab visibility), state-machine/batch abuse (Tumblr, batch-cancel), and KYC/identity verification bypass (Exness). Use when hunting business logic — heavy emphasis on financial-impact-demonstrated cases.
sources: hackerone_public, github
report_count: 45
---

## Crown Jewel Targets

Business logic vulnerabilities pay highest in platforms where financial transactions, identity verification, and access controls intersect with real-world consequences. The richest targets are:

- **E-commerce & payment platforms** (Valve/Steam, Shopify) — payment flow manipulation, free goods, price tampering
- **Marketplace & gig economy apps** (Airbnb, Uber) — identity/verification bypass enabling fraud or unsafe interactions
- **SaaS with tiered access** (Mozilla Monitor) — bypassing verification to unlock monitoring features without entitlement
- **High-traffic consumer apps** (Snapchat, Yelp) — rate-limit bypass enabling spam, enumeration, or abuse at scale

Asset types that pay: checkout flows, subscription endpoints, callback/verification systems, webhook handlers, employee/internal portals exposed to the internet, and any endpoint that trusts client-supplied data to make authorization decisions.

---

## Attack Surface Signals

**URL patterns to watch:**
- `/checkout`, `/order`, `/subscribe`, `/payment`, `/verify`, `/confirm`, `/callback`
- `/internal`, `/employee`, `/summit`, `/staff`, `/admin` — internal pages accidentally public
- `/api/v*/payment`, `/api/v*/notify`, `/webhook` — payment provider callbacks
- Endpoints accepting `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP` headers

**Response/header signals:**
- `Set-Cookie` with unvalidated session state tied to cart or order data
- Payment provider names in responses: `Smart2Pay`, `Stripe`, `PayPal`, `Braintree`
- Redirect chains through third-party payment pages (in-flight data opportunity)
- `200 OK` on subscription/verification endpoints with no CAPTCHA or token

**JS patterns:**
- Hardcoded internal URLs in frontend bundles (`/employee/`, `/staff/`, `/internal/`)
- Client-side price calculation before server submission
- Verification logic that only checks on the frontend (`if (verified) { ... }`)
- `fetch('/api/subscribe', { method: 'POST', body: ... })` with no anti-CSRF token or rate-limit token

**Tech stack signals:**
- Shopify storefronts with draft/unpublished channel pages
- Apps using IP-based rate limiting without session/account binding
- Payment webhooks with no HMAC signature validation
- SMS/phone callback flows that don't verify ownership before enabling features

---

## Step-by-Step Hunting Methodology

1. **Map all authentication boundaries.** Spider the target. Identify pages/endpoints that serve authenticated content (employee portals, premium features, order pages) and test each unauthenticated. Look for internal pages indexed in JS bundles or linked from robots.txt/sitemap.xml.

2. **Identify every verification flow.** Enumerate: email verification, phone/SMS verification, payment verification, CAPTCHA, age gates. For each, test: what happens if you skip the verification step entirely? What happens if you replay a valid token on a different account?

3. **Test rate-limiting controls on every form.** For every POST endpoint (subscribe, login, OTP, search), send 50+ rapid requests. Vary: remove cookies, rotate `X-Forwarded-For` / `X-Real-IP` headers, change `User-Agent`. Check if the server uses IP from headers rather than connection IP.

4. **Intercept and tamper with payment flows.** Use Burp Suite to intercept every request between your browser, the application, and the payment provider. Identify where price, currency, order ID, or status fields are set. Attempt to modify amounts to $0.01 or currency to a low-value currency. Look for POST-back/webhook endpoints that accept payment confirmation — test if they validate HMAC/signature.

5. **Test phone/callback number verification.** Whenever a platform accepts a callback number, test: can you set it to a number you don't own? Does the platform call/text that number and grant trust based solely on submission? Try setting it to a victim's number.

6. **Check for unprotected employee/internal surfaces.** Search Shodan, GitHub, JS bundles, and Wayback Machine for internal subdomain/path references. Test access without authentication. Check if these surfaces allow order placement, data access, or privilege escalation.

7. **Validate business impact.** For each finding, determine: does this result in financial loss, unauthorized access, or data exposure? Document the end-to-end chain.

---

## Payload & Detection Patterns

**Rate limit bypass via header rotation:**
```bash
# Rotate X-Forwarded-For to bypass IP rate limiting
for i in $(seq 1 100); do
  curl -s -X POST https://target.com/api/subscribe \
    -H "X-Forwarded-For: 10.0.0.$i" \
    -H "X-Real-IP: 10.0.0.$i" \
    -H "Content-Type: application/json" \
    -d '{"email":"victim+'"$i"'@example.com"}' \
    -o /dev/null -w "%{http_code}\n"
done
```

**Payment tampering — modify in-flight price:**
```http
POST /payment/initiate HTTP/1.1
Host: target.com

amount=0.01&currency=USD&order_id=12345&product_id=99
```
```bash
# Look for unvalidated webhook endpoints
curl -X POST https://target.com/payment/callback \
  -H "Content-Type: application/json" \
  -d '{"status":"success","amount":"0.01","order_id":"12345","transaction_id":"fake-txn"}'
```

**Unauthenticated internal page discovery:**
```bash
# Check robots.txt and sitemap for internal paths
curl -s https://target.com/robots.txt | grep -iE "(disallow|allow)" 
curl -s https://target.com/sitemap.xml | grep -iE "(employee|internal|staff|summit|admin)"

# Grep JS bundles for internal paths
curl -s https://target.com/assets/app.js | grep -oE '"/[a-zA-Z0-9/_-]{3,50}"' | sort -u
```

**Email verification bypass:**
```bash
# Skip the verification step: hit the post-verification API endpoint directly
# with an unverified session. If it succeeds, the gate is UI-only.
curl -s -X POST https://monitor.target.com/api/monitoring/enable \
  -H "Cookie: session=<your_unverified_session>" \
  -H "Content-Type: application/json" \
  -d '{"email":"victim@example.com"}'

# Replay verification token on different account
curl -X POST https://target.com/verify \
  -d 'token=VALID_TOKEN_FROM_ACCOUNT_A&email=account_b@example.com'
```

**Grep patterns for client-side logic issues:**
```bash
# Find price calculations in JS
grep -iE "(price|amount|total|cost)\s*[=*+]" app.js

# Find internal URLs in JS bundles
grep -oE '"/(employee|internal|staff|admin|summit)[^"]*"' *.js

# Find unvalidated IP header usage in server code
grep -iE "x-forwarded-for|x-real-ip|cf-connecting-ip" src/ -r
```

---

## Common Root Causes

1. **Server trusts client-supplied data for financial decisions.** Developers offload price calculation to the frontend or pass amount fields through forms/URLs without re-validating on the server against a canonical source (the product database).

2. **Verification is enforced only in the UI, not the API.** Frontend hides features behind a verification gate, but the backend API endpoints are fully functional without a verified status — any authenticated request succeeds.

3. **IP-based rate limiting reads from spoofable headers.** Developers implement rate limits using `request.headers['X-Forwarded-For']` instead of the actual connection IP, allowing trivial bypass by header manipulation.

4. **Payment webhooks lack signature validation.** Developers implement "success" webhooks without verifying the HMAC signature provided by the payment provider, allowing anyone to POST a fake success notification.

5. **Internal/employee pages aren't access-controlled.** Internal tools are deployed to production domains without authentication middleware, either because developers assume obscurity (unlisted URL) or forgot to apply auth to a new route.

6. **Phone/callback verification is advisory, not enforced.** Systems accept a phone number and grant trust to whoever submitted it, without confirming the submitter owns or controls that number.

7. **Draft/channel-specific storefronts inherit full order functionality.** Platforms like Shopify allow creating storefronts for specific channels (employee events) that are unlisted but still fully functional for order placement if the URL is known.

---

## Bypass Techniques

| Defense | Bypass |
|---|---|
| IP-based rate limiting | Rotate `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` headers per request |
| CAPTCHA on subscription forms | Use header-based bypass first; if CAPTCHA is only on the web form, call the underlying API endpoint directly |
| Email verification gate | Access the post-verification API endpoint directly; replay valid tokens; check if `verified=true` is a client-set cookie/param |
| Payment amount server validation | Modify currency to a lower-value currency; test with $0.00 or negative amounts; manipulate order IDs to reference different products |
| Webhook HMAC validation | Test with no/empty signature header (is validation enforced at all — a modified payload only "passes" if it isn't); replay an UNMODIFIED captured webhook to test missing idempotency/anti-replay |
| Auth on internal pages | Try unauthenticated; try with a low-privilege account; try path traversal variants (`/employee/../employee/`) |
| Phone verification (OTP sent) | Submit someone else's number without OTP validation; check if the system grants trust on submission vs. OTP confirmation |

---

## Gate 0 Validation

Before writing any report, answer all three:

1. **What can the attacker DO right now?**
   Be specific: "An unauthenticated user can place an order for physical goods at $0 cost" or "An attacker can bypass email verification and monitor any email address without owning it" or "An attacker can send unlimited subscription emails to any address." Vague impact = reject.

2. **What does the victim LOSE?**
   Identify a concrete, attributable loss: financial loss (free goods, fraudulent payments), privacy loss (phone number spoofed, unauthorized monitoring), service abuse (spam campaigns via rate-limit bypass), or security degradation (unverified identity trusted for sensitive actions). If the loss is purely theoretical, re-evaluate severity.

3. **Can it be reproduced in 10 minutes from scratch?**
   Create a fresh account (or use no account). Follow your documented steps. Achieve the impact. If you can't reliably reproduce it end-to-end in under 10 minutes with the steps you've written, your methodology is incomplete — refine before submitting.

---

## Real Impact Examples

**Scenario 1 — Free Physical Goods via Exposed Internal Storefront (Shopify-style)**
An employee summit page was deployed to a public Shopify storefront as a private channel for distributing free books to staff. The URL was discoverable via JS bundle analysis or link sharing. An anonymous user who navigated to the URL could browse and complete a checkout with no authentication required, receiving physical merchandise shipped at the company's expense. Impact: direct financial loss per order, potential for bulk ordering if not caught quickly.

**Scenario 2 — Payment Manipulation via In-Flight Tampering (Valve/Steam-style)**
A payment flow passed order amount and currency through client-controlled parameters before redirecting to a third-party payment provider (Smart2Pay). By intercepting the redirect with Burp Suite and modifying the amount field, an attacker could complete a real payment for $0.01 while the application's webhook — lacking HMAC validation — accepted the provider's confirmation and credited the full item/service to the account. Impact: critical financial loss; attacker receives full value goods/services for near-zero cost, infinitely repeatable.

**Scenario 3 — Email Verification Bypass for Unauthorized Monitoring (Mozilla-style)**
A breach-monitoring service required email verification before enabling monitoring alerts for an address. The verification check was enforced in the UI flow but the underlying API accepted monitoring setup requests for any address using a valid session — skipping the verification step entirely. An attacker could set up monitoring for email addresses they don't own, receiving breach notification data (potentially including credential exposure status) for victim accounts. Impact: privacy violation; attacker gains intelligence on whether a target's email was in a breach without the target's knowledge or consent.

---

## Financial-Impact Case Studies

Real, verified bug-bounty / coordinated-disclosure cases. All five share a measurable financial-impact angle (actual $ loss demonstrated or quantifiable platform-wide exposure).

1. **Stripe — Fee discount race redemption** ([H1 #1849626](https://hackerone.com/reports/1849626))
    - Subclass: coupon/discount race-multi-redemption + financial primitive
    - Payload: Stripe Support applied a one-time $20,000 fee-credit. Researcher captured the "accept-discount" POST and replayed it 30× in parallel via Burp Turbo Intruder, each acceptance crediting the account anew
    - Root cause: idempotency missing on discount-acceptance endpoint; no unique constraint on (account_id, discount_id)
    - Year: 2023 — **$5,000**, $600,000 of fee-free transactions accrued before fix (~$18,000 real Stripe loss at 3% take rate)

2. **Reverb.com — Gift-card race multi-redemption** ([H1 #759247](https://hackerone.com/reports/759247))
    - Subclass: gift-card / store-credit race-redemption
    - Payload: single valid gift card, parallel-POST to `/redeem` from 10 sockets via Turbo Intruder. Balance credits N× the face value
    - Root cause: no row-level lock on gift_card table; balance debit and credit live in separate transactions
    - Year: 2019 — **$1,500**

3. **Upserve / OLO — Negative-quantity price manipulation** ([H1 #364843](https://hackerone.com/reports/364843))
    - Subclass: negative-quantity-in-cart price tampering
    - Payload: `POST /api/order {"items":[{"id":1,"qty":1,"price":50},{"id":2,"qty":-3,"price":50}]}` — order total computes to `-$100`, floors to ~$0 at payment capture, food still fulfills
    - Root cause: server multiplies `qty * price` with no `qty >= 1` guard
    - Year: 2018 — textbook citation for the subclass (acknowledged-only program)

4. **Krisp — Pay-less-per-seat via PUT tampering** ([H1 #1446090](https://hackerone.com/reports/1446090))
    - Subclass: price-per-unit mass-assignment / quantity-discount manipulation
    - Payload: `PUT /v2/seats` body includes a server-trusted `price` field. Set `price=1` instead of $60. Subscription updates, billing engine charges $1/seat for 100 seats
    - Root cause: server reads price from request body instead of looking it up by plan_id; classic mass-assignment
    - Year: 2021 — Stripe-billed SaaS pricing exposure

5. **Stripe — Pay using archived price via mid-flow swap** ([H1 #1328278](https://hackerone.com/reports/1328278))
    - Subclass: cart-state TOCTOU / cancel-then-deliver (price-version race at checkout)
    - Payload: merchant archives an old price (e.g., $5 instead of new $50). Buyer starts checkout via the new payment-link, then mid-flow swaps `price_id` back to the archived one. Stripe charges $5; subscription provisions at the new tier
    - Root cause: payment-link validates "is active", price object validates "exists" — but the join "price.active AND price ∈ link.allowed_prices" is missing
    - Year: 2021 — Stripe Medium (per-subscription recurring loss)

---

## Techniques From Disclosed Paid Reports (HackerOne)

Concrete methods mined from disclosed, paid/triaged reports. Each is self-contained: manipulation + detection + report refs. Grouped by method, not by target.

### T1 — Quota / limit bypass via parallel-request race
Any "one per account / N per tier" counter that reads-then-inserts without a row lock or unique constraint is racey. Fire the create request from many sockets at once (Burp Turbo Intruder single-packet / `engine=THREADED`, or `curl` under `xargs -P30`). All in-flight requests pass the count check before any commits.
- Confirmed: workspace-per-org limit (SingleStore [#3295500](https://hackerone.com/reports/3295500), [#3226838](https://hackerone.com/reports/3226838)), 5-subscriber alert limit ([#3221185](https://hackerone.com/reports/3221185)), 1 free custom domain — modify the `meta` param (Gravatar/WordPress [#2616045](https://hackerone.com/reports/2616045)), 10-folder limit — delete 1 then burst-create ([#3104355](https://hackerone.com/reports/3104355)), free-trial count with no IP limit (Weblate [#1087188](https://hackerone.com/reports/1087188)), duplicate team invite ([#1285538](https://hackerone.com/reports/1285538)).
- Detection: send 20–50 identical create requests in one packet; success count > allowed limit. Chain: `hunt-race-condition`.

### T2 — Quota bypass via pending / uncounted state (non-race)
Limits that count only *active* rows ignore *pending* ones. Invite users up to the seat cap, then keep inviting — pending invitations aren't counted, and each invitee who signs up joins an already-"full" workspace, blowing past the paid seat limit ([#3102890](https://hackerone.com/reports/3102890)). Generalize to any counter that excludes draft / pending / archived / soft-deleted records.

### T3 — Free-tier / premium entitlement bypass
Server never re-checks subscription tier for the gated action; the gate is UI-only or trusts a client/response field.
- **Response flip**: intercept the "am I premium?" response and Burp Match-&-Replace every `false`→`true` / `"isPro":false`→`true` → full premium unlocked (Streamlabs Prime [#1070510](https://hackerone.com/reports/1070510)).
- **Direct preference write**: non-premium user POSTs the ad-disable preference directly → ads off without premium (pixiv [#3183520](https://hackerone.com/reports/3183520), **$3000**).
- **Restricted-role issuance**: free user crafts the invite-creation request to assign a Pro-only "Read Access" role ([#3591764](https://hackerone.com/reports/3591764)).
- **Plan-toggle timing**: upgrade then immediately downgrade to keep a one-time premium action (unlimited verified profile-pic changes / blue check, X [#2257374](https://hackerone.com/reports/2257374), **$250**); or add seats then cancel the subscription to retain paid features (lemlist [#1420697](https://hackerone.com/reports/1420697)).
- **Premium-asset reuse**: free account saves/uses premium templates (Stripo [#1166993](https://hackerone.com/reports/1166993), [#1009046](https://hackerone.com/reports/1009046)); subscription checkout tampered to 0.00 (LinkedIn Sales Navigator [#2131224](https://hackerone.com/reports/2131224)).
- Detection: perform the premium action on a free account via the raw API; diff client-trusted entitlement fields.

### T4 — OTP / email-verification bypass by omitting the field or flipping the response
- **Omit the param**: drop the `code`/`otp` field entirely from the signup/verify request → backend treats it as "no check" and returns a valid session (hover.com [#3255473](https://hackerone.com/reports/3255473)). Also try `code=`, `code=null`, `code=000000`.
- **Response-status flip**: intercept the verify response and change `{"verified":false}` / `status:error` → `true` / `success`, or HTTP `403`→`200` → client proceeds as verified ([#1943252](https://hackerone.com/reports/1943252), [#1181253](https://hackerone.com/reports/1181253); account-create-without-auth [#2061982](https://hackerone.com/reports/2061982)).
- **Token reuse / leak**: replay a valid token against another account/email; harvest the token from an adjacent API (Mozilla Monitor token exposed by `/api/v1/user/breaches` [#2712583](https://hackerone.com/reports/2712583)).
- **Email-change without re-verify** → later ATO when the victim registers that email ([#3324823](https://hackerone.com/reports/3324823), [#2305880](https://hackerone.com/reports/2305880), [#906790](https://hackerone.com/reports/906790)).

### T5 — Workflow / approval / status-field tampering
Approval and lifecycle state is often a client-writable field the server trusts.
- **Set the decision field directly**: `admin_approval=APPROVED&effective_status=ACTIVE` activates an ad campaign with no payment method and skips review (Meta [#1543159](https://hackerone.com/reports/1543159), **$5000**).
- **Skip the integrity check**: omit the `etag`/freshness param so the approver approves a file state different from the one they reviewed ([#3610332](https://hackerone.com/reports/3610332), **$150**).
- **Restricted-setting override via raw API**: PUT project visibility to `public` even when an admin locked it to private/internal (GitLab [#1086781](https://hackerone.com/reports/1086781), **$1370**).
- Detection: enumerate state/status/role/visibility enums in responses; replay the mutation with the privileged value set and the gating step removed.

### T6 — State-machine / batch & object-lifecycle abuse
- **Sub-item status change on a batch-only flow**: cancel one trip inside a one-parcel batch → batch stuck inconsistent, partner locked ([#3295503](https://hackerone.com/reports/3295503)).
- **Reactivate a dead object**: swap an active object's id for an inactive one in the subscribe URL (`blogMembershipsId`) → inactive Post+ creator reactivated and billable (Tumblr [#1322334](https://hackerone.com/reports/1322334)).
- **Eligibility reset by chaining endpoints**: a Bronze driver with negative wallet balance chains three backend calls to reset availability and submit bids despite the block ([#2868164](https://hackerone.com/reports/2868164)).
- Hunt: diagram the intended state graph; attempt every transition out of order and at the wrong granularity (item vs batch).

### T7 — Identity / KYC verification bypass
- Change identity fields *after* passing KYC (name/DoB/address still editable post-verification), or verify with documents that don't match the entered info → trade under another identity (Exness [#1446107](https://hackerone.com/reports/1446107)).
- **Offline-trigger bypass**: set DoB underage to trigger a support-only lock, then use airplane mode to self-run the gov-ID unlock flow with no support interaction ([#3136790](https://hackerone.com/reports/3136790), **$300**).

### T8 — Payment amount / price trust beyond the in-flight redirect
(The in-flight Smart2Pay tamper is covered in Scenario 2.) Additional primitives:
- **Arbitrary wallet top-up**: pay less than the order's face value against a generated top-up order → wallet credited the full amount (Zomato ₹10K [#1408782](https://hackerone.com/reports/1408782), **$2000**).
- **Swap the provider transaction id**: change the PayPal `order_id`/transaction id to one from a cheaper purchase → receive the expensive coin pack for the small price (Reddit coins [#1213765](https://hackerone.com/reports/1213765), **$500**).
- **Inject an extra field into the provider POST**: add an `amount` field the app never sent (Steam [#1295844](https://hackerone.com/reports/1295844), **$7500**).

### T9 — Coupon / discount with no server-side usage tracking (non-race)
Distinct from the coupon *race*: here the code simply has no usage counter. Apply the same free-shipping / discount code to unlimited orders — it never decrements or binds to one order ([#3426839](https://hackerone.com/reports/3426839)). "One free X" offers that let you add two by replaying the add-to-cart API (two free bags [#2402010](https://hackerone.com/reports/2402010)). Fee-discount redeemable repeatedly (Stripe [#1849626](https://hackerone.com/reports/1849626), **$5000**).

### T10 — Restricted-object access / limit bypass via hidden parameter or flag
- **Flip a request flag to reach hidden records**: `live=false` returns inactive/suspended products (TikTok Shop [#2295958](https://hackerone.com/reports/2295958), **$1000**); flag/report a *draft* to disclose its details (LinkedIn draft job [#1675674](https://hackerone.com/reports/1675674)); unverified user hits the create-newsletter API the UI hides ([#1691603](https://hackerone.com/reports/1691603)).
- **Out-of-range quantity / amount** (server trusts client bounds the UI enforces): order above the 1–20 cap via param tampering ([#3185001](https://hackerone.com/reports/3185001)); submit an arbitrarily low/absent bid where min-value isn't validated ([#3328343](https://hackerone.com/reports/3328343)); inflate your own rating by raising the `rating` value ([#2125049](https://hackerone.com/reports/2125049)); negative file `size` passes the storage quota check while the real file still uploads ([#1068301](https://hackerone.com/reports/1068301), **$500**); negative payment fields overcharge/refund in PoS ([#1089978](https://hackerone.com/reports/1089978)).

---

## PortSwigger gap-fill (2026-09-05)
Two more logic classes: **encryption oracle** — the app encrypts attacker-influenced input and
returns the ciphertext somewhere (e.g. a "remember me" or error token); reuse it as an oracle to
encrypt/decrypt values you shouldn't control. **Email-address parser discrepancy** — the validator
and the consumer parse the address differently (sub-addressing `a+admin@`, unicode/quoted local
part, encoded `@`, trailing data) so you register/verify as a privileged domain or bypass an
allowlist (e.g. become `@target-internal.com`). Prove the business impact, not just the parse diff.

---

## Related Skills & Chains

- **`hunt-race-condition`** — Every uniqueness/quota check in a logic flow is a race candidate. Chain primitive: Business logic (coupon/credit/promotion) + race condition → coupon redeemed N times in a single TCP packet via Turbo Intruder.
- **`hunt-idor`** — Logic flows that trust a client-supplied identifier (order_id, tenant_id, beneficiary_id) overlap directly with IDOR. Chain primitive: business-logic step-skip + IDOR on beneficiary_id → transfer funds from victim account.
- **`hunt-api-misconfig`** — Step-skip and verification-bypass often live next to mass-assignment fields. Chain primitive: business-logic email-verify skip + API mass assignment (`verified:true, role:admin`) → ATO without email control.
- **`hunt-ato`** — Logic bugs in password reset, email change, and recovery flows are core ATO paths. Chain primitive: business logic (email change accepts without re-auth) + `hunt-ato` Path 2 → silent victim email swap → password reset to attacker mailbox.
- **`security-arsenal`** — Load the Business-Logic Probe Checklist (negative quantity, decimal overflow, currency swap, step-skip via direct URL nav, state-machine reverse) and the Always-Rejected list to avoid filing self-inflicted bugs.
- **`triage-validation`** — Apply the 7-Question Gate (especially Q4 "Is this exploitable by an outside attacker without unrealistic preconditions?"): logic bugs need a concrete dollar/PII/state impact, not just "the flow looks weird".
