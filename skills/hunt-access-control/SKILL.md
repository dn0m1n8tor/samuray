---
name: hunt-access-control
description: >
  Hunt broken access control — VERTICAL privilege escalation and URL/method/path authorization
  bypasses (the half hunt-idor doesn't cover; hunt-idor owns object-level/horizontal IDOR/BOLA).
  Vertical: unprotected admin functionality, predictable/brute-forced admin URLs, security-by-
  obscurity (admin path leaked in JS/robots), parameter-based roles (hidden field/cookie/query
  is_admin), HTTP header overrides (X-Original-URL / X-Rewrite-URL), HTTP method manipulation
  (GET vs POST vs arbitrary verb), URL-path-normalization + Spring suffix matching
  (/admin/deleteUser.anything, trailing slash, case), Referer-based and location-based control
  bypass, horizontal-to-vertical escalation, and multi-step-process step-skipping. Use on any
  authenticated app with roles/admin functions, or when a request is gated by URL/method/header/role.
sources: portswigger-web-security-academy (techniques distilled, cited), disclosed-reports
---

# hunt-access-control

Broken access control = the app doesn't enforce *who may do what*. `hunt-idor` covers **horizontal**
(one user reaching another user's object). This skill covers **vertical** (a low-priv user reaching
admin functionality) and the URL/method/header/path bypasses that defeat platform-level authz.

> Technique taxonomy aligned with the PortSwigger Web Security Academy access-control topic (cited);
> methodology/payloads are our own. Pair with `hunt-idor` (object-level), `hunt-api-misconfig`
> (mass-assignment role fields), `hunt-jwt-crypto`/`hunt-auth-bypass` (identity-layer bypass).

## Attack-surface signals
- Any app with roles (user/admin/staff/support), an admin panel, or "manage/console/internal" paths.
- Authz that looks enforced only in the UI (menu hidden) but the endpoint still answers.
- Reverse proxies / gateways doing path- or method-based allow rules in front of the app.

## VERTICAL privilege escalation
1. **Unprotected functionality** — admin endpoints reachable directly though not linked for your role.
   Forced-browse `/admin`, `/admin/deleteUser`, `/administrator`, and wordlist the admin surface.
2. **Predictable / obscured admin URLs** — admin at `/admin-panel-ybf3` "hidden" by obscurity;
   the path leaks in JS bundles, `robots.txt`, sitemaps, or error pages. Grep JS for admin routes.
3. **Parameter-based roles** — role carried in a hidden field, cookie, or query param the client
   sends: `role=admin`, `isAdmin=true`, `admin=1`, `X-Role: admin`. Flip it. (Body role-injection =
   mass assignment → `hunt-api-misconfig`.)
4. **HTTP header override** — front-end enforces authz on a URL, back-end trusts a rewrite header:
   `X-Original-URL: /admin`, `X-Rewrite-URL: /admin/deleteUser`, `X-Original-Host`. Send the allowed
   URL in the path and the real target in the header.
5. **HTTP method manipulation** — authz enforced on POST but not GET (or vice-versa); try
   `GET`/`POST`/`PUT`/`PATCH`/`DELETE`/`HEAD`/arbitrary verb (`FOO`) on the protected action.
6. **URL-path-normalization / framework quirks** — proxy and app disagree on the path:
   trailing slash (`/admin/`), case (`/ADMIN`), `%2e`/`;`/`..;/`, double-encoding, and **Spring
   suffix matching**: `/admin/deleteUser.anything` or `/admin/deleteUser;.css` slips a rule that
   matched the exact path. Also `/admin%00`, `/./admin`, `/admin..;/`.
7. **Referer-based control** — sub-pages "protected" only by checking `Referer: …/admin`; forge it.
8. **Location / IP-trust control** — (a) geo-blocks via IP/client-side geolocation; bypass with a
   proxy. (b) **Internal-IP trust** — an endpoint "restricted to internal/localhost" trusts a
   spoofable client-IP header. Send `X-Forwarded-For: 127.0.0.1` (also `X-Real-IP`, `X-Client-IP`,
   `True-Client-IP`, `X-Originating-IP`, `Forwarded: for=127.0.0.1`) to pose as internal and reach
   admin/internal-only endpoints or IP-allowlisted resources. [report 1011767, 1591412]

## Horizontal → vertical, and workflow flaws
- **Horizontal-to-vertical**: use a horizontal IDOR to reach an *admin* user's object (their
  password-change/API-key/session) → become admin. Chain with `hunt-idor`.
- **Multi-step process** — authz checked at step 1 but not step 3; submit the final step's request
  directly (skip the gate). Common in checkout, admin-create-user, approval flows.

## Method
1. Enumerate every privileged action as the admin/high-priv account (two accounts: low + high).
2. Replay each as the LOW-priv account and as UNAUTH — expect 403; a 200 with the action performed
   is the finding. Run the local `unauth-battery.mjs` for the header/method/normalization matrix.
3. For each, cycle: method swap → rewrite headers → path-normalization variants → role param flip.
4. Prove impact: the low-priv/unauth actor actually performed the admin action (user deleted, role
   granted, data read) — not just a 200 on the login page.

## Validation gate
- 200 ≠ finding if the body is the login page / an empty result. Show the privileged action's
  effect (state change or admin-only data) done by an actor who must not be able to do it.
- Use TWO of your own accounts (low + high) + an unauth session; never a real user's data.

## Chains
- Header-override/method bypass on a *legacy* route → unauth admin data (with `hunt-idor` for bulk).
- Parameter-role flip + `hunt-api-misconfig` mass-assignment → self-promote to admin.
- Multi-step skip + business-logic → free purchase / approval bypass (`hunt-business-logic`).

## Techniques From Disclosed Paid Reports (HackerOne)

Methods mined from real paid disclosures. Each is self-contained; URLs are evidence, not required reading.

### T1 — Stale privileges: authz checked at grant-time, not use-time
The single most common paid pattern. The app verifies permission when access is *granted* but never
re-checks when the action is *performed later*, so revocation/removal/role-downgrade/ban/deactivation
leaves a working path. Test matrix — for every "remove / revoke / downgrade / disable / ban / delete"
control, retry the privileged action afterward through **every** channel:
- **API key / token survives the state change.** Ban or deactivate an account, then replay its old
  API key or generate a new one — often still works. [report 1577940, 2081930]
- **Session survives a security change.** Enabling 2FA or changing the password does NOT kill other
  live sessions; the old session still changes the password / acts. [report 2234736, 1927360]
- **Removed/downgraded user keeps access via a *different* endpoint or the API/Git/GraphQL** even
  when the UI path is gone (role changed super-admin→analyst still publishes; revoked user still
  reads merge requests via API; removed collaborators keep READ/WRITE via alternate API).
  [report 1587246, 962604, 1479894, 1192460]
- **Pending invites / tokens stay valid after the inviter is removed or the invite is cancelled.**
  [report 3303136, 1486820]
- **Access to another org's/company's customer data persists after the user is removed from it.**
  [report 2855610]
Prove it: perform the admin/owner action *after* the revoke event, as the revoked actor.

### T2 — UI-only gating: disabled button / hidden menu, backend never re-checks
The permission is enforced purely client-side (greyed-out button, hidden nav, `disabled` attribute,
feature-flag in JS). The backend endpoint still answers. Steps:
1. As the HIGH-priv account, capture the exact request behind each privileged UI action.
2. As the LOW-priv account (whose UI hides/disables it), replay that request verbatim.
3. Also force the UI: a "disabled" button is often still interactable (remove `disabled`, click), or
   the handler fires regardless. [report 3101858, 1538004]
Recurring hits: read-only admin edits settings by stripping `disabled` from the HTML [1538004];
member creates tables/adds data behind a greyed button [3101858]; staff with only `Customers`
permission reads full orders [1392032]; low-priv staff add/remove register cash by replaying the
request [905543]; staff create/install custom apps via direct API despite missing scope [1555502].

### T3 — GraphQL mutation / hidden-operation replay for vertical escalation
Privileged operations exist as GraphQL mutations (or internal REST ops) the UI never renders for
your role, but the resolver only checks you're authenticated — not that you hold the role. Steps:
1. Run introspection (or diff the high-priv account's traffic) to list all mutations/operations.
2. Replay role-gated mutations as the low-priv account: self-add to default admin groups, delete/
   edit others' content, toggle admin-only flags, create workflows.
3. Watch for internal GraphQL routes (`/admin/internal/.../graphql`) reachable with a lesser scope.
Evidence: self-assign to default admin groups → full program control [2372018]; org member deletes
restricted-team reports via mutation [2203432]; `marketing`-only staff create workflows via
`/admin/internal/web/graphql/flow` [1521336]; Editor toggles admin-only workspace features [3371414].

### T4 — Token / API-key scope exceeds UI role (and can self-widen)
Tokens frequently carry more authority than the role that minted them, or can modify their own scope.
- Replay actions with a raw **API key / PAT** to bypass UI-role or ban restrictions. [report 2081930]
- A scoped app-token can **widen its own scope** via a PUT to the token-settings endpoint; enumerate
  token IDs and escalate. [report 1193321]
- A token "lacking a scope" still reaches data through a *sibling* API (search/issues/PR endpoints)
  that only checks a weaker permission. [report 3522254, 2184950]
- Access another program/tenant's data with an API key scoped to a different one. [report 2965723]

### T5 — Hidden admin-creation endpoints & default/weak admin creds
Don't just forced-browse the admin *panel* — look for the admin **account-creation / self-signup**
endpoint and default logins:
- POST to `create_admin` / `users/create` / `register` / `provisionuser` / `signup` on an admin host
  to mint an admin account with no authz. [report 1245736, 2801787, 2442229]
- Auto-login / "execution-after-redirect": the page returns the admin view *before* the auth redirect
  fires — stop the redirect (intercept 302, or read the body) to use admin functions. [report 2190808, 1991290]
- Try default creds on any admin/console login (`admin`/`admin`, vendor defaults). [report 2262365, 1297480, 1195325]
Also hit debug/staging/internal surfaces: Django debug panel, `phpinfo()`, unauth debug file-upload
pages, `*-staging*.host` admin endpoints, unauth internal APIs. [report 2078707, 1714767, 1394982, 1627980]

### T6 — Indirect-action bypass: clone / copy / move / zip / duplicate / export
When a *direct* action is blocked, an indirect operation that touches the same resource often isn't
re-checked. Enumerate every clone/copy/move/import/export/zip path:
- **Clone/duplicate** a resource then rename it to bypass a creation restriction, or clone an
  admin-managed object so disabling the original no longer stops you. [report 2388183, 3114554]
- **Copy** a locked/restricted folder to a location you control → read its contents. [report 2447316]
- **Zip/export/"download all"** a view-only folder to pull files whose direct download is denied,
  or move an item via a "Move to" feature you shouldn't reach. [report 2247457, 1112297]
- **Duplicate/transfer** a record into a context you don't own (duplicate a report to an unrelated
  program). [report 2516250, 2513082]

### T7 — View-only / download-disabled / watermark bypass
When "Allow download" is off or a secure/watermarked view is enforced, the restriction usually lives
in one renderer while other paths serve the raw bytes:
- Append `/contents` (or hit the raw/export/WOPI endpoint) to pull the unwatermarked original.
  [report 1724021, 1194606]
- Use the **preview/thumbnail** endpoint — previews and first-page renders ignore the flag. [report 1745766]
- Fetch via a **different client** (mobile app, mail app, federated share) that doesn't honor the
  server-side download flag. [report 2380133, 1878255]
- A **resharer** can re-share a read-only item with higher permissions to itself. [report 2289425]

### T8 — Step-up / confirmation / approval bypass (context-dependent access control)
A sensitive action is "protected" by an extra gate (password re-prompt, OTP, admin approval,
moderation). The gate is UI-driven; the final request doesn't enforce it:
- Send the final request directly and omit the confirmation (DELETE the workflow without the password
  prompt; generate a new app-password without re-auth). [report 2120667, 2067572]
- Hit the gated resource via an alternate endpoint that skips the OTP/step-up. [report 1948506]
- **Status/state tampering:** submit the final-state value directly to skip approval/moderation
  (flip `submitted`→`reviewed`, publish without admin approval, alter dag-run details via notes).
  [report 2040756, 1861487, 2144868]

### T9 — Tenant / organization isolation break
Multi-tenant apps often scope by a client-supplied org/tenant/board/project ID without verifying
membership. Swap it (predictable/auto-increment IDs help) to read or mutate another tenant's data —
including data from **deleted** projects whose records outlive the tenant. [report 2327238, 3459285, 3543475, 3674940]

### T10 — Privilege via email identity (internal domain, support-email "Ticket Trick", lookalike)
Identity, not a role, grants access:
- Signing up with an **`@company.com`** address auto-grants employee/internal privileges or perks.
  [report 1296584]
- **Ticket Trick:** register an account whose email equals the org's support address (or create a
  ticketing inbox under a domain they forward to) → receive internal invites/verification mail and
  land inside employee workspaces. [report 1534465]
- Register a **lookalike/similar domain** to pass an email-domain allowlist on a self-service portal.
  [report 1010787]

## Cross-role replay testing (you own this — data-driven, when a role matrix exists)
When the pipeline has mapped the target as multiple roles, `build-access-matrix.mjs` leaves
`out/<host>/access-matrix.json` (the role×request plan, with real ids harvested) and each role's
session at `out/<host>/roles/<role>/storage.json`. **You** perform the test — send each planned
request as a *lower* role and judge the response. Your hands are `send-as.mjs`:
```
AUTHORIZED=1 node send-as.mjs out/<host> <role> <METHOD> <url>   # returns {status,len,bodyHash,bodySnippet,location}
```
Procedure per matrix job (family `vertical`):
1. Send the endpoint as the lower role (and as `anon`).
2. **Gate oracle:** `401/403` (or a redirect to login) = enforced, **not** a finding. A `2xx` = got
   through → finding. On a write, a reached-handler `400/404/409/500` (vs the expected `403`) = the
   authz gate is missing → finding.
3. **Judge the body (don't just trust the status):** a `2xx` only counts if `bodySnippet` is the real
   protected data/action result — not a generic shell, empty list, or an in-body "access denied". This
   judgment is the whole reason a human-grade agent does this and a scanner can't.
4. Write the confirmed finding to `findings/hunt-access-control.json` (schema per the hunt-run briefing),
   with the two sessions used and the status/body proof.

Recoverable writes only: `send-as` passes GET/HEAD/PUT/PATCH (use PUT/PATCH as an idempotent
**no-op write-back** — read the current value as the owner, write the *same* value back as the lower
role: proves write-authz, changes nothing). It refuses DELETE / destructive POST against a real id —
use the throwaway id `999000999` for the gate oracle, or `--disposable` for a sacrificial object.

## Related skills
`hunt-idor` (object-level/horizontal — the other half; same replay method, keep the real id to test
cross-tenant reads), `hunt-api-misconfig` (role via mass assignment; verb tampering), `hunt-auth-bypass`
(identity-layer), `hunt-misc`/`hunt-host-header` (`X-Original-URL` also appears there). The
`unauth-battery.mjs` script automates the header/method/path-normalization probes for resource endpoints.

## Cutting-edge techniques (webhacklist.com corpus)

> Peer-voted top techniques. Fetch the URL when a technique looks directly applicable to a target.

### Permission Hijacking at Scale (2025)
- **What:** Systematic role/permission escalation across multi-tenant SaaS — escalating from low-priv to admin by abusing permission assignment APIs
- **When to use:** target has role management (invite, assign-role, create-team endpoints) — test if the permission-granting API checks the caller actually holds the role they're assigning
- **Key insight:** many apps validate "can user X call the assign-role endpoint" but NOT "does user X themselves have the role they're granting" — a Member who can invite users sends `role=admin` in the invite request to self-escalate
- URL: https://albertofdr.github.io/post/permission-hijacking-2025/

### Authorization bypass due to cache misconfiguration (2024)
- **What:** Authz bypass via CDN/app cache — cached response for user A served to user B because the cache key doesn't include auth state
- **When to use:** target uses CDN or reverse proxy cache (Cloudflare, Akamai, Varnish) and returns user-specific data on GET endpoints — check `Vary` header, `Cache-Control`, and whether two sessions receive different or identical cached data
- **Key insight:** request the same user-specific GET endpoint with session A, then immediately with session B — if B sees A's data, the cache key omits the auth header; this is especially common on `/api/me`, `/api/profile`, `/dashboard` style endpoints behind CDNs
- URL: https://rikeshbaniya.medium.com/authorization-bypass-due-to-cache-misconfiguration-fde8b2332d2d

### One Token to rule them all — Entra ID Actor Tokens (2025)
- **What:** Token exchange flows in Azure AD/Entra ID that allow cross-tenant privilege escalation via actor tokens
- **When to use:** target authenticates via Microsoft Entra ID — check on-behalf-of (OBO) flows and whether actor tokens validate tenant boundaries
- **Key insight:** actor tokens in OBO flows can be replayed across tenants when the multi-tenant app doesn't validate `tid` claim — a compromised service principal token in one tenant grants Global Admin in any trusting tenant
- URL: https://dirkjanm.io/obtaining-global-admin-in-every-entra-id-tenant-with-actor-tokens/

### AUTHSCOPE: Automatic Discovery of Vulnerable Access Control (2017)
- **What:** Automated detection of broken access control by diffing HTTP traces between roles — finds missing authorization checks by comparing high-priv vs low-priv request/response pairs
- **When to use:** after collecting role-based traffic (which `build-access-matrix.mjs` already does) — this validates the methodology of comparing surfaces across roles
- **Key insight:** endpoints that return `2xx` with real data for both admin and regular user, but were only ever navigated-to by admin in the UI, are the highest-confidence access-control bugs — automate by diffing admin-only URLs against low-priv replays
- URL: https://acmccs.github.io/papers/p799-zuoA.pdf
