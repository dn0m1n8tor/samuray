---
name: hunt-race-condition
description: Hunting skill for race condition vulnerabilities. Built from 29 disclosed bug-bounty / CVE reports plus modern HTTP/2 single-packet attack research (James Kettle DEF CON 2023 "Smashing the State Machine"; RyotaK / Flatt Security 10,000-request first-sequence-sync expansion 2024). Covers coupon double-redemption, gift-card double-spend, resource/quota-creation limit overrun (workspaces/subscribers/folders/API-keys/seats/trials), free-trial entitlement multiplier, MFA/2FA-reset race, one-time-action duplication (invite/group-join/feedback), balance/ledger inflation on purchase-verify, vote/upvote inflation, email-send flood race, state-transition-window ACL-retention races (repo transfer/detach), faucet/crypto token double-mint, email-activation race, password-reset token race, slot-recycling retry-round races, rate-limit bypass via concurrent requests. Use when hunting race conditions, TOCTOU bugs, MFA-bypass-via-timing.
sources: github, hackerone_public, portswigger_research, flatt_security
report_count: 29
---

## Firing a race — two primitives (tooling-agnostic)

Winning a race needs requests that arrive in the *same* narrow window — sequential sends never
work. Use a single-packet / synchronized-send tool: **Burp Repeater** "Send group in parallel"
(HTTP/2 single-packet attack), **Turbo Intruder** (`engine=Engine.BURP2`, `gate` sync), or any
client that can flush N requests simultaneously. Two shapes:

- **Identical-copies race** — fire N IDENTICAL copies of one request at once (limit-overrun:
  double-spend a coupon/gift-card, exceed a one-per-user quota). Success = ≥2 of the N return 2xx.
- **Different-requests race (partial construction)** — fire a LIST of DIFFERENT requests in one
  synchronized window, repeated over several rounds. For register-then-confirm / TOCTOU races
  where the object exists in a usable state mid-creation. Example (email-verification bypass —
  register an arbitrary email, then confirm it through the construction window with a blank token):
  ```
  Request A:  POST /register   body: csrf=<csrf>&username=hacker&email=anything@exploit.net&password=pw
  Request B:  GET  /confirm    params: token=   (empty)
  Fire A and B together, repeat ~20 rounds.
  ```
  Get a fresh CSRF from `GET /register` first, then fire the batch. After it succeeds, log in as the
  new account and perform the objective (e.g. a state-changing admin action such as deleting a user).
  The blank-token confirm wins during the window where the user row exists but its verification
  token isn't set yet.
- **Slot-recycling race (retry rounds)** — when a quota blocks you at the limit, free one unit then
  immediately race N creates in the same window; repeat over rounds. Two real shapes: delete one
  folder then fire parallel create (folder limit 10 → >10, [H1 #3104355](https://hackerone.com/reports/3104355)),
  and cancel a sent invite to "refund" it then race new invites ([FetLife H1 #1460373](https://hackerone.com/reports/1460373)).
  Success = unit count ends above the hard limit after the round. Run 10–20 rounds; reliability
  climbs because each round only needs to win a 2-wide race, not an N-wide one.

## Techniques From Disclosed Reports (HackerOne)

Each pattern below is an actionable recipe: the endpoint shape to target, the exact concurrent-send,
the success signal, and the impact to claim. Default tool is Burp Repeater **"Send group in
parallel"** (HTTP/2 single-packet) or Turbo Intruder `Engine.BURP2`; fall back to `curl &` only on
HTTP/1.1-only targets.

### Resource/quota-creation limit overrun (identical-copies race)
The most common paying pattern. Target any `POST /create…` that enforces a per-org/per-user cap:
workspaces, subscribers, folders, API keys, seats, email monitors, free domains, trials.
- **Recipe:** reach the cap minus one (or start fresh), then fire **N identical** create requests in
  one parallel group. Start N=20–30; the limit check reads a stale count for the whole batch.
- **Success signal:** the created-unit count ends **above the hard limit** (e.g. 6 workspaces when 5
  is max; 11 folders when 10 is max; >1 "one free" domain).
- **Impact:** quota/tier bypass → unauthorized compute/billing, abuse of "one-per-user" offers.
- Reports: SingleStore workspace limit ([#3295500](https://hackerone.com/reports/3295500), free-tier
  5-workspace [#3226838](https://hackerone.com/reports/3226838)), SingleStore alert-subscriber cap
  ([#3221185](https://hackerone.com/reports/3221185)), Enjin API-key limit
  ([#2682392](https://hackerone.com/reports/2682392)), Krisp `/v2/seats` seat limit
  ([#1418419](https://hackerone.com/reports/1418419)), Gravatar one-free-domain — race
  `public-api.wordpress.com` with the `meta` param set ([#2616045](https://hackerone.com/reports/2616045)),
  Mozilla Monitor 5-email cap ([#1913309](https://hackerone.com/reports/1913309)).

### Free-trial / entitlement multiplier (parallel trial-grant)
Target `POST /trial`, `/activate`, `/upgrade` where the only gate is a weak per-account/per-IP
check. Fire **N identical** trial-start requests in parallel.
- **Success signal:** multiple active trials / entitlement counters (languages, strings, premium
  features) exceeding the single-trial allowance.
- **Impact:** free premium access, cost shift to the vendor.
- Report: Weblate — no IP-based rate limit let parallel trial requests stack
  ([#1087188](https://hackerone.com/reports/1087188)).

### One-time-action concurrency bypass (duplicate a "once per X" action)
Target invite-accept, group-join, feedback-submit, 2FA/MFA-reset — anything meant to happen once.
Fire **N identical** copies of the single action in one window (Turbo Intruder, ~20–50).
- **Success signal:** the action's side-effect appears **≥2 times** (duplicate roster entry,
  duplicate feedback, N invites consumed for the cost of 1, multiple live reset flows).
- **Impact:** varies — invite/credit inflation, state corruption, and for MFA-reset a security
  downgrade: race multiple parallel 2FA-reset requests; cancelling one leaves the others live, so
  2FA is still removed after the timer (HackerOne 2FA reset, [#2598548](https://hackerone.com/reports/2598548)).
- Reports: CTF-group join dupes via Turbo Intruder ([#1540969](https://hackerone.com/reports/1540969)),
  team-invite same-member dupes ([#1285538](https://hackerone.com/reports/1285538)),
  feedback-to-hacker flood ([#1132171](https://hackerone.com/reports/1132171)),
  FetLife unlimited invites ([#1460373](https://hackerone.com/reports/1460373)).

### Balance / ledger inflation on purchase-verify (identical-copies race)
Target `POST …/verify_purchase`, top-up, or any endpoint that credits a balance after validating a
receipt/token. Replay the single successful credit request **N× in parallel** before the
consumed-flag flips.
- **Success signal:** balance credited **N× from one receipt/charge** (e.g. buy coins once, receive
  many).
- **Impact:** direct financial loss / currency fabrication at scale.
- Report: Reddit coin inflation on `oauth.reddit.com/api/v2/gold/android/verify_purchase`
  ([#801743](https://hackerone.com/reports/801743)). See also the Stripe/Reverb/Cosmos/nopCommerce
  cases in Disclosed Report Citations below.

### Vote / counter inflation (identical-copies race)
Target `/vote`, `/upvote`, `/like` where one identity should count once. Fire **N identical** votes
in one parallel group.
- **Success signal:** vote/reputation counter shows **+N from one account**.
- **Impact:** ranking/reputation manipulation.
- Report: dictionary up/down-vote double-count via parallel threads ([#183837](https://hackerone.com/reports/183837)).

### Email/notification send race (resource abuse via parallelism)
Target `POST …/requestAuthEmail`, resend-verification, or similar send-on-demand endpoints with no
atomic per-user throttle. Fire **N identical** sends in parallel.
- **Success signal:** a single trigger emits **many messages** (victim inbox flooded, often with
  invalid/expiring links).
- **Impact:** mail-bomb / spam-amplification, sender-reputation and victim-nuisance harm.
- Report: Khan Academy `/api/internal/graphql/requestAuthEmail` ([#1293377](https://hackerone.com/reports/1293377)).

### State-transition window race (multi-endpoint / check-then-act on a moving object)
Sharper than identical-copies: race a **privileged mutation against a state transition** (transfer,
detach, conversion, upgrade) so the mutation lands while authorization context is in flux. Fire the
**different** requests — the transition trigger and the mutation — together, repeated over rounds.
- **Recipe (GitHub Enterprise cluster):** start a repo transfer / user→org conversion, and in the
  same window fire a `updateTeamsRepository` GraphQL mutation (or add-collaborator / REST perms call)
  that should be rejected post-transition.
- **Success signal:** the actor **retains admin/collaborator access** on the object after the
  transition completes — a permission that should have been stripped.
- **Impact:** covert, persistent privileged access across an ownership boundary (High-value ACL
  bypass).
- Reports: REST-update + GraphQL mutation retention ([#2357443](https://hackerone.com/reports/2357443)),
  transfer + GraphQL mutation retention ([#2216036](https://hackerone.com/reports/2216036)),
  collaborator-add during transfer ([#2190827](https://hackerone.com/reports/2190827)),
  user-to-org conversion admin access ([#2185545](https://hackerone.com/reports/2185545)).

---

## Crown Jewel Targets

Race conditions are high-severity findings because they break financial, access control, and integrity assumptions that defenders rarely stress-test. Highest payouts come from:

- **Monetary/credit systems** — double-spending gift cards, coupons, referral bonuses, promotional credits, wallet balances
- **Vote/reputation manipulation** — upvoting the same content multiple times, gaming leaderboards or trending algorithms
- **Account limits bypass** — exceeding free-tier quotas, bypassing "one per user" restrictions on invites, trial activations, or API key generation
- **Privilege escalation** — racing role assignment or permission checks during user creation/upgrade flows
- **Deletion bypass** — reading or exfiltrating data during a narrow window between "marked for deletion" and "actually deleted"
- **Payment flows** — charging a card once but receiving multiple fulfillments

**Best-paying asset types:** Fintech apps, SaaS platforms with credit/subscription models, social platforms with reputation systems, e-commerce checkout flows, OAuth/SSO token endpoints.

---

## Attack Surface Signals

### URL Patterns
```
/vote, /upvote, /like, /favorite
/redeem, /apply-coupon, /use-code, /claim
/purchase, /checkout, /confirm-order, /pay
/transfer, /withdraw, /send-money
/invite, /referral, /accept-invite
/upgrade, /activate, /trial
/delete, /deactivate, /cancel
/follow, /subscribe
```

### Response Headers That Signal Race-Prone Backends
```
X-RateLimit-*        # rate limiting exists, but may not be atomic
X-Request-Id         # each request independently tracked
No Cache-Control     # stateful ops not idempotent
```

### JavaScript Patterns to Grep
```javascript
// Single-use action buttons with client-side disable
button.disabled = true
$('#btn').prop('disabled', true)
// Optimistic UI updates (state set before server confirms)
setState({ used: true })
// Sequential async calls without locking
await useVoucher(); await deductBalance();
```

### Tech Stack Signals
- **Ruby on Rails** without `with_lock` / `lock!` — ActiveRecord doesn't lock by default
- **Node.js** with async/await chains — non-atomic DB reads then writes
- **PHP** without `SELECT ... FOR UPDATE` — common in legacy codebases
- **Microservices** — inter-service calls introduce natural TOCTOU windows
- **Redis counters** without Lua scripts or `INCR` atomicity checks
- **Message queues** — idempotency keys often missing

---

## Step-by-Step Hunting Methodology

1. **Enumerate one-time or limited-use actions** — Map every endpoint that enforces a "once per user", "limited quantity", or "deduct balance" constraint. These are your primary targets.

2. **Understand the state machine** — For each target action, identify: (a) what state is read, (b) what state is written, (c) what validation sits between read and write. The gap between read and write is your window.

3. **Capture a clean baseline request** — Perform the action once legitimately with Burp Suite intercepting. Confirm you get the expected single-use behavior (e.g., coupon marked used, vote counted once).

4. **Set up parallel request tooling** — Use one of:
   - Burp Suite Repeater → "Send group in parallel" (Turbo Intruder for HTTP/2 single-packet attacks)
   - Turbo Intruder with `engine=Engine.BURP2` for last-byte sync (template under Payload & Detection Patterns)
   - `curl` with `&` backgrounding
   - Python `threading` or `asyncio` with pre-built connections

5. **Execute the race** — Send 10–50 identical requests simultaneously. Key technique: **pre-connect and buffer all requests, release the final byte of all simultaneously** (single-packet attack when HTTP/2 is available).

6. **Analyze responses** — Look for:
   - Multiple `200 OK` where only one should succeed
   - Duplicate success messages
   - Database constraint errors (signals the race worked but hit the last-line-of-defense)
   - Inconsistent response times (one fast, rest slow = serialized; all same speed = parallel processing)

7. **Verify the effect** — Check the actual state: Was the credit applied twice? Did the vote count increment multiple times? Is the coupon still marked unused despite two successes?

8. **Determine exploitability window** — Re-run with decreasing parallelism (5 requests, 3 requests, 2 requests) to understand how tight the window is and reliability of exploitation.

9. **Test across account types** — Sometimes the race only works for new accounts, specific subscription tiers, or under specific server load. Test varied conditions.

10. **Document reproducibility** — Record exact timing, number of parallel requests needed, and success rate across 5 independent attempts before reporting.

---

## Payload & Detection Patterns

### Turbo Intruder — single-packet race (canonical template)
```python
# The ONE canonical template. Engine.BURP2 = HTTP/2 single-packet engine (last-byte-sync).
# N=20-30: single-packet caps ~20-30 at MTU; >30 needs the Flatt first-sequence-sync extension.
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,     # one TCP connection, multiplex all streams
                           requestsPerConnection=30,    # keep consistent with N below (≤ ~30)
                           engine=Engine.BURP2)
    for i in range(30):                 # for PIN/OTP brute-force, vary the body per request
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')            # release every final byte in one TCP write
    engine.complete(timeout=10)         # REQUIRED — collect responses/times (omit this and nothing fires)

def handleResponse(req, interesting):
    if req.status in (200, 201):        # race won = ≥2 "mutually exclusive" successes
        table.add(req)
```

### curl — Parallel Requests (bash)
```bash
# Fire 15 simultaneous vote/redeem requests
for i in $(seq 1 15); do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -X POST "https://target.com/api/vote" \
    -H "Cookie: session=YOUR_SESSION" \
    -H "Content-Type: application/json" \
    -d '{"report_id": "12345", "vote": "up"}' &
done
wait
```

### Python asyncio Race
```python
import asyncio, aiohttp

async def race_request(session, url, payload, headers):
    async with session.post(url, json=payload, headers=headers) as r:
        return await r.text()

async def main():
    url = "https://target.com/redeem"
    payload = {"code": "GIFT50"}
    headers = {"Cookie": "session=XXXXX"}
    async with aiohttp.ClientSession() as session:
        tasks = [race_request(session, url, payload, headers) for _ in range(20)]
        results = await asyncio.gather(*tasks)
    for r in results:
        print(r[:100])  # print first 100 chars of each response

asyncio.run(main())
```

### Grep Patterns for Source Code Auditing
```bash
# Look for read-then-write without locking
grep -rn "find_by\|where.*first" --include="*.rb" | grep -v "lock"
grep -rn "SELECT.*WHERE" --include="*.php" | grep -v "FOR UPDATE"

# JavaScript async without atomicity
grep -rn "await.*get\|await.*find" --include="*.js" -A2 | grep "await.*update\|await.*save"

# Python Django ORM without select_for_update
grep -rn "\.get(\|\.filter(" --include="*.py" | grep -v "select_for_update"
```

### HTTP/2 Single-Packet Check
```bash
# Verify target supports HTTP/2 (prerequisite for single-packet attack)
curl -sI --http2 https://target.com | grep -i "HTTP/2\|h2"
```

---

## Common Root Causes

1. **Check-Then-Act without atomic operations** — Developer reads state (`if voucher.used == false`), then writes state (`voucher.update(used: true)`) in two separate database operations. Any thread can read the same "unused" state before either writes.

2. **Missing database-level locking** — Using ORM methods like `find` or `filter` instead of `SELECT ... FOR UPDATE`. The fix is one line but developers don't think about concurrency.

3. **Optimistic concurrency without version checking** — Systems increment counters or mark records without checking if the record changed since it was read.

4. **Microservice TOCTOU** — Service A validates eligibility, Service B executes the action. No shared atomic transaction spans both services.

5. **Client-side "protection"** — Developers disable the button in JavaScript after first click, assuming that prevents duplicate submissions. Server-side logic is never hardened.

6. **Counter increments outside transactions** — `votes_count += 1; save()` instead of an atomic SQL `UPDATE SET votes = votes + 1 WHERE id = ?`.

7. **Async background jobs** — Eligibility checked synchronously, fulfillment done asynchronously. A second request passes the check before the first job completes.

8. **Caching without invalidation** — Cached "has user voted?" check returns stale `false` during a cache miss window when the first write hasn't propagated yet.

---

## Bypass Techniques

### What Defenders Implement (and How to Bypass)

**Defense: Per-user rate limiting**
- Bypass: Rate limits are checked before the action executes. Send requests simultaneously — all pass the rate-limit check before any is counted.

**Defense: Idempotency keys / unique request tokens**
- Bypass: If the server generates or reuses the token, try sending parallel requests without the token. Or check if the uniqueness check itself has a race window.

**Defense: Database unique constraints**
- Bypass: The constraint catches duplicates *after* the race. The first two may both succeed before DB enforces. Look for partial fulfillment — sometimes one succeeds and one errors but both are honored.

**Defense: Short time windows / expiring tokens**
- Bypass: Pre-stage all requests with valid tokens. Use single-packet HTTP/2 to release all in one TCP frame — server processes them in the same scheduler slot.

**Defense: Queue-based serialization**
- Bypass: Multiple queues (or multiple workers consuming the same queue) can pick up duplicate messages. Test by overwhelming the queue during the window.

**Defense: Application-layer mutex / locks**
- Bypass: Distributed systems running multiple app servers don't share in-process locks. Send requests to the same endpoint via different CDN nodes or load-balanced servers.

**Defense: "Already used" checks in application code**
- Bypass: The check and the update are separate. The check passes for both racing requests before either update completes. Only an atomic `UPDATE ... WHERE used=false RETURNING id` truly prevents this.

---

## Gate 0 Validation

Before writing the report, confirm all three:

1. **What can the attacker DO right now?**
   Can you demonstrate — with screenshots or logs — that the same one-time action succeeded more than once? (e.g., vote count shows +2 from one user, credit balance shows double-credit, coupon shows redeemed twice)

2. **What does the victim LOSE?**
   Is there concrete, measurable harm? Financial loss (credits issued in excess), integrity loss (manipulated rankings/votes), or security loss (access granted beyond entitlement)? "The counter went up twice" is only valid if that counter has real-world value.

3. **Can it be reproduced in 10 minutes from scratch?**
   Can you write a 20-line script, run it against a fresh test account, and reliably demonstrate the duplicate effect at least 3/5 attempts? If it requires perfect timing you cannot reliably control, the exploitability claim is weak.

---

## Disclosed Report Citations (2016-2024)

The following real, verified bug-bounty / coordinated-disclosure cases extend this skill. Citations **#1, #8, #9** use the modern **HTTP/2 single-packet attack** technique (Kettle DEF CON 31, 2023; Flatt Security expansion 2024) — the technique that makes most modern race exploits viable today.

1. **GitLab — CVE-2022-4037 email-verification race (Kettle DEF CON 31 case study)** ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-4037) · [PortSwigger Research](https://portswigger.net/research/smashing-the-state-machine))
    - Subclass: password-reset / email-change token race (TOCTOU on email verification)
    - Single-packet HTTP/2: **YES** — flagship case study in "Smashing the State Machine"
    - Payload: two concurrent `POST /-/profile` requests changing email to two different addresses; the verification token sent to address A becomes valid for address B because state transitions weren't atomic
    - Root cause: Devise (Rails auth) builds the confirmation token before the new email is persisted; concurrent updates misroute the token
    - Year: 2022 (disclosed 2023), CVSS 6.4, patched 15.7.2 / 15.6.4 / 15.5.7

2. **Worldcoin (Tools for Humanity) — World ID action-verification race** ([H1 #2110030](https://hackerone.com/reports/2110030) · [Medium writeup](https://medium.com/@gonzo-hacks/the-fast-and-the-curious-finding-a-race-condition-in-worldcoin-621c89bfbd61))
    - Subclass: vote/upvote inflation (one-human-one-action enforcement bypass)
    - Payload: ~20 parallel requests via Burp "Send in Parallel" against the verification endpoint
    - Root cause: `canVerifyForAction` appended to an in-memory array without DB-level locking; the max-verifications check wasn't synchronized across parallel requests to the cloud backend. Fix made the **database the source of truth** (enforced the cap in the DB) — added a `nullifiers` table with atomic UPSERT
    - Year: 2023 — **$3,000** (High)

3. **Stripe — Promotion code redeemed past limit** ([H1 #1717650](https://hackerone.com/reports/1717650))
    - Subclass: coupon double-redemption
    - Payload: create promo with redemption limit = 1; open two payment-link tabs of same merchant, apply coupon in both, click Pay simultaneously → both succeed
    - Root cause: redemption counter incremented post-charge, not atomically with charge; no row-level lock on `promotion_code.times_redeemed`
    - Year: 2022 — **$250**

4. **Stripe — Fee discounts redeemed many times** ([H1 #1849626](https://hackerone.com/reports/1849626))
    - Subclass: wallet/balance double-spend (Connect fee discount could be redeemed repeatedly)
    - Payload: parallel POSTs to redemption endpoint of a one-shot promotional credit before the credit-consumed flag flipped
    - Root cause: non-atomic check-then-decrement on the credit balance object
    - Year: 2023 — **$5,000**, ~$600 platform fee loss per redemption

5. **Reverb.com — Gift card multi-redemption** ([H1 #759247](https://hackerone.com/reports/759247))
    - Subclass: coupon double-redemption (gift card)
    - Payload: capture `POST /gift_cards/redeem` → duplicate N× → fire parallel → balance credited N× from a single card
    - Root cause: gift-card consumption marker written after balance credit, no `SELECT…FOR UPDATE` around the redemption read
    - Year: 2019 — **$1,500** (foundational/widely cited)

6. **Cosmos / Starport faucet — Double-mint race** ([H1 #1438052](https://hackerone.com/reports/1438052))
    - Subclass: wallet/balance double-spend (crypto faucet token issuance)
    - Payload: simultaneous `/faucet/transfer` requests; the `Transfer` Go function executes two state-mutating actions per request, both non-atomic
    - Root cause: faucet handler did not lock per-recipient; transfer() read-modify-write was not serialized
    - Year: 2022 — **$5,000** (CVSS 9.3)

7. **InnoGames — Email-activation race → unlimited diamonds** ([H1 #509629](https://hackerone.com/reports/509629))
    - Subclass: referral abuse multiplier / account-create race (one activation token → multiple "first activation bonus" payouts)
    - Payload: race the email-activation endpoint with the same one-time token before `token_used` flag committed → reward granted on every winning request
    - Root cause: token-consumption flag set in same transaction as reward grant, but transaction isolation level too low (READ COMMITTED)
    - Year: 2019 — **$2,000**

8. **RyotaK / Flatt Security — "First Sequence Sync" PIN-bruteforce (10,000-req single-packet expansion)** ([Flatt Security Research](https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/))
    - Subclass: rate-limit bypass via race / MFA-OTP-validate race (6-digit PIN with 5-attempt cap)
    - Single-packet HTTP/2: **YES** — extends Kettle's single-packet from ~30 requests to 10,000 requests in 166 ms by splitting across IP fragments with synchronized TCP first-sequence
    - Payload: ~10,000 concurrent `POST /verify-pin` requests in 166 ms, each with a different 4-6 digit guess, all landing inside the rate-limit window
    - Root cause: rate-limit counter incremented per-request asynchronously; "5 attempts" gate read stale counter for the entire batch
    - Year: 2024 — **must-reference modern single-packet example**

9. **nopCommerce — CVE-2024-58248 gift-card double-redemption** ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-58248))
    - Subclass: coupon double-redemption (e-commerce checkout TOCTOU)
    - Single-packet HTTP/2: **YES** — single-packet attack reproduces it reliably
    - Payload: two parallel `POST /checkout/PlaceOrder` requests both applying the same gift card → both orders complete, gift card balance debited once
    - Root cause: order-placement code path did not implement locking on gift-card balance row → check-then-debit non-atomic
    - Year: 2024 (versions before 4.80.0)

---

## HTTP/2 Single-Packet Attack — Reference

The single-packet attack collapses the race window from "tens of ms of TCP-handshake jitter" to the
server's own atomicity-failure window (typically < 1 ms). It pre-stages N HTTP/2 requests on one
connection — all but the last byte of each — then releases every final byte in a single TCP write, so
all N land in the same scheduler tick. Default tool: Turbo Intruder `Engine.BURP2` (canonical template
in **Payload & Detection Patterns** above).

- **N / sizing:** use `Engine.BURP2` with **N=20–30** (single-packet caps ~20–30 at MTU; **>30 needs the
  Flatt first-sequence-sync extension**, which reaches ~10,000 requests in ~166 ms by splitting across IP
  fragments with synchronized TCP SEQ — use it for PIN/OTP brute-force inside a 5-attempt rate-limit window).
- **Prerequisite:** target must speak HTTP/2. Check `curl -sI --http2 https://target.com | grep -i HTTP/2`.
  No `h2` → fall back to parallel HTTP/1.1 (much wider window; usually loses to modern backends, still
  useful for naive ones).
- **h2.cl variant:** front-end speaks h2, back-end h1 → smuggling-adjacent; pairs with `hunt-http-smuggling`.
  Useful when single-packet h2 is filtered at the front-end but the back-end is reachable over HTTP/1.1.
- **Validate high-value claims:** tcpdump/Wireshark the attack and confirm all N `END_STREAM` frames in
  **one** TCP segment. N TLS records / N TCP segments = your tool is sequencing, not single-packet —
  the window is your inter-segment gap and triagers downgrade it.
- **Don't** claim a race from Burp Repeater "Send group in parallel" alone (HTTP/1.1 ms-spread), and
  **don't** fire single-packet at endpoints with real row-level locks — the window-estimation step exists
  to filter those out before you build the PoC.

Research: James Kettle, "Smashing the State Machine" (DEF CON 31, 2023)
[portswigger.net/research/smashing-the-state-machine](https://portswigger.net/research/smashing-the-state-machine);
RyotaK / Flatt Security, "Beyond the Limit: Expanding Single-Packet Race Condition with First Sequence Sync" (2024)
[flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/](https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/).

### Cross-references
- `hunt-http-smuggling` — h2.cl multi-frame variant
- `hunt-mfa-bypass` — OTP rate-limit window single-packet bypass (Flatt PIN-bruteforce class)
- `hunt-business-logic` — coupon / wallet / promo state-machine races where single-packet is the enabling primitive
- Disclosed Report Citations above — **#1, #8, #9** are the canonical single-packet exemplars (GitLab CVE-2022-4037, Flatt 10k-req PIN brute-force, nopCommerce CVE-2024-58248)

---

## Related Skills & Chains

- **`hunt-business-logic`** — Race conditions are the "concurrency arm" of every business-logic state machine. Chain primitive: business logic (coupon/promo) + race-condition single-packet attack → coupon redeemed N times → direct financial loss.
- **`hunt-mfa-bypass`** — OTP-expiry windows and replay protection are classic race targets. Chain primitive: race + MFA-validate endpoint → bypass OTP expiry by submitting N concurrent validations within the validity window.
- **`hunt-ato`** — Race conditions on password reset, email change, and account creation enable persistent ATO. Chain primitive: race on email-change endpoint + atomic-update missing → swap victim email + read reset token before user notice.
- **`hunt-api-misconfig`** — Wallet/balance/credit endpoints without atomic UPDATE are double-spend candidates. Chain primitive: race + atomic-update missing → double-spend balance → withdraw N× user balance.
- **`security-arsenal`** — Load the Turbo Intruder single-packet template, h2.cl smuggling for atomic submit, and `curl --next` parallel multi-request patterns.
- **`triage-validation`** — Apply the Statistical-Sampling gate: a single anomalous response is noise; require 1 successful + N duplicate / over-quota / stale-state demonstrations with response screenshots before reporting.

## PortSwigger gap-fill (2026-09-05)
**Multi-endpoint race + connection warming** — race two *different* endpoints whose combined effect
breaks an invariant (e.g. add-to-cart on one while applying a gift-card on another); first send a
few inconsequential "warming" requests on the connection to smooth server-side latency so the
single-packet/last-byte-sync window lands. Also detect **session-based request locking** (framework
serializes per-session) — use distinct sessions to actually parallelize.

## Cutting-edge techniques (webhacklist.com corpus)

> Peer-voted top techniques. Fetch the URL when a technique looks directly applicable to a target.

### Smashing the state machine: the true potential of web race conditions (2023, #1 top-10)
- **What:** James Kettle's definitive single-packet attack research — send N requests in one TCP packet so they arrive at the server within microseconds
- **When to use:** every race condition test — this is the current state-of-the-art technique replacing all older timing-based approaches
- **Key insight:** HTTP/2 single-packet attack (all requests in one TCP frame) eliminates network jitter; for HTTP/1.1, last-byte sync (send all requests minus final byte, then send all final bytes together) achieves similar precision. Also introduces limit-overrun, multi-endpoint, and single-endpoint race patterns
- URL: https://portswigger.net/research/smashing-the-state-machine

### Beyond the Limit: expanding single-packet race with first-sequence sync (2024)
- **What:** Breaks the 65,535 byte limit of single-packet attacks by using TCP first-sequence synchronization
- **When to use:** you need to race more than ~20 requests simultaneously (the single-packet limit caps at ~65KB of request data)
- **Key insight:** instead of fitting everything in one packet, synchronize the TCP sequence numbers so the kernel sends all packets in the same scheduler tick — achieves the same microsecond-level precision with unlimited request count
- URL: https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync/

### DOM-based race condition: racing in the browser (2023)
- **What:** Race conditions in client-side JavaScript — exploit async operations (fetch, setTimeout, Promise) that don't properly serialize
- **When to use:** SPA with client-side state management (React, Vue, Angular) that makes multiple async API calls
- **Key insight:** client-side race windows are wider than server-side because browser JS uses cooperative multitasking (event loop) — if two async operations share mutable state without locks, you can trigger them from different tabs/frames for deterministic exploitation
- URL: https://blog.ryotak.net/post/dom-based-race-condition/

### Single-Packet Shovel: desync-powered request tunnelling (2025)
- **What:** Combine HTTP desync with single-packet timing to tunnel racing requests through a reverse proxy as one connection
- **When to use:** target behind a reverse proxy (nginx, HAProxy, CDN) that serializes requests per-connection
- **Key insight:** desync the front-end proxy to interpret boundaries differently from the backend — the proxy sees one request but the backend processes N, arriving simultaneously because they were in one TCP packet
- URL: https://www.assured.se/posts/the-single-packet-shovel-desync-powered-request-tunnelling

### Race condition in GitHub Actions artifacts leaks tokens (2024)
- **What:** Race between artifact upload and cleanup in GitHub Actions allows stealing CI/CD tokens
- **When to use:** target uses GitHub Actions with artifact upload steps (common in CI/CD)
- **Key insight:** during the window between artifact creation and workflow completion, tokens are accessible — poll the artifacts API during a workflow run to extract GITHUB_TOKEN and other secrets before they're cleaned up
- URL: https://unit42.paloaltonetworks.com/github-repo-artifacts-leak-tokens/
