---
name: hunt-cache-poison
description: Hunting skill for cache poison vulnerabilities. Built from 10 public bug bounty reports including X-Forwarded-Host poisoning, X-HTTP-Method-Override / GCS cache, reflected→stored XSS via cache, classic Omer-Gil Web Cache Deception, Cloudflare Cache Deception Armor bypass, session-token cache deception, Akamai hop-by-hop smuggling → server-side edge poisoning, and Kettle's 2024 path-normalization WCD against Cloudflare/Fastly/GCP. Host/X-Forwarded-Host injection that reaches app logic (reset-link poisoning, routing SSRF, OAuth issuer) is owned by hunt-host-header; this skill owns the case where the poisoned response is CACHED and served to other users. Use when hunting cache poisoning, Web Cache Deception, CDN-fronted apps.
sources: github, hackerone_public, portswigger_research, orange_tsai, omergil_research, youstin_research
report_count: 11
---

## Crown Jewel Targets

Cache poisoning is high-value because a single poisoned cache entry can affect thousands or millions of victims simultaneously — one request, mass exploitation. Payout scales with blast radius.

**Highest-value targets:**
- **CDN-served assets** (cdn.shopify.com, cloudfront distributions, Fastly/Akamai edges) — poisoning these affects every visitor globally
- **E-commerce platforms** with affiliate/referral flows (Shopify, WooCommerce storefronts) — session hijack or affiliate fraud potential
- **Gaming platforms with update servers** (rockstargames updates.* domains) — DoS on update delivery = widespread client breakage
- **Authentication endpoints** served through caches — leads to account takeover (the highest severity variant)
- **Asset CDNs** (JS/CSS delivery) — XSS payload delivery at scale
- **SaaS multi-tenant platforms** — one poisoned response bleeds into all tenants sharing a cache key

**Asset types that pay most:** CDN hostnames, subdomain-per-tenant patterns, update/download servers, login/account pages cached incorrectly, affiliate link shorteners.

---

## Autonomous Testing Priority

**Scope gate first.** Host / `X-Forwarded-Host` injection that reaches *application logic* —
password-reset-link poisoning, routing SSRF, OAuth issuer rewriting — is owned by
**hunt-host-header**, not this skill. This skill owns only the case where the poisoned response is
**CACHED and served to other users**. A reset-poisoning PoC whose only proof is "2xx + reset-email
sent" is a hunt-host-header finding; it is in-scope here *only* if you can show the poisoned
response is stored in a shared cache and returned to a separate client.

**Primary attack — Web Cache Poisoning:**

Inject the attacker-controlled hostname into `X-Forwarded-Host` (or another unkeyed header, see the
canonical candidate list below) on a GET request for a cacheable page. If the value is reflected in
the response body AND the response is cached, subsequent visitors receive the poisoned response.

Check for cache signals using the canonical **Response headers that signal a cache** list below
(`X-Cache: HIT`, `CF-Cache-Status: HIT`, nonzero `Age`, `Via: …`).

**Proof (required):** the injected value is reflected in a response that a *separate,
unauthenticated client* then receives on a cache HIT — not merely your own request, and not an
email-sent confirmation.

---

## Attack Surface Signals

**URL patterns to look for:**
- `cdn.`, `assets.`, `static.`, `updates.`, `downloads.` subdomains
- URL path structures with extensions that look static: `/path/to/page.css`, `/account.php/nonexistent.jpg`
- Affiliate/link shortener endpoints: `/link/`, `/go/`, `/ref/`, `/out/`
- Paths that mix dynamic content with cacheable-looking URLs

**Response headers that signal a cache:**
```
X-Cache: HIT / MISS
X-Cache-Status: HIT
CF-Cache-Status: HIT / MISS (Cloudflare)
Age: <nonzero>
Via: 1.1 varnish / cloudfront / fastly
Cache-Control: public, max-age=...
Surrogate-Control: max-age=...
X-Served-By: cache-...
```

**JS/tech stack signals:**
- Fastly, Varnish, Cloudfront, Akamai, Nginx proxy_cache in response headers
- Shopify/Linkpop stacks with third-party integrations
- Platforms using path-based routing without normalizing trailing segments
- Servers that reflect unvalidated headers into responses (Host, X-Forwarded-Host, X-Original-URL)

**Dangerous header candidates (unkeyed inputs) — CANONICAL LIST** (use this everywhere a
poison-header wordlist is needed; Param Miner's "Guess headers" mode automates discovery):
```
X-Forwarded-Host
X-Host
X-Forwarded-Server
X-HTTP-Host-Override
X-Forwarded-Scheme
X-Forwarded-Proto
X-Forwarded-Port
X-Original-URL
X-Rewrite-URL
Forwarded
X-HTTP-Method-Override
True-Client-IP
Origin
```

---

## Step-by-Step Hunting Methodology

1. **Map cache infrastructure.** Send a GET to the target and inspect response headers. Identify the caching layer (Cloudflare, Fastly, Varnish, Nginx). Note `Age`, `X-Cache`, `CF-Cache-Status` headers.

2. **Identify cache key components.** Send two identical requests — if `Age` increments, the response is cached. Vary headers one-by-one (e.g., add `X-Forwarded-Host`) to determine which headers are NOT included in the cache key (unkeyed).

3. **Test unkeyed header reflection.** Add `X-Forwarded-Host: evil.com` and check if the value appears in the response body (redirects, canonical links, CSP headers, JS src attributes, meta tags). Append a unique cache-busting query parameter (e.g. `?cb=<random>`) so the probe lands on a cache MISS under a throwaway key — this verifies reflection without prematurely storing a live poison entry under the real, victim-shared cache key. (Param Miner's "Guess headers" mode is the canonical Burp tool for discovering these unkeyed headers/parameters automatically.)

4. **Test URL path manipulation (Web Cache Deception).** Append fake static extensions to dynamic endpoints:
   - `GET /account/profile.css`
   - `GET /dashboard/settings.jpg`
   - `GET /affiliate-link/target.js`
   Check if the server returns dynamic content AND the cache stores it.

5. **Test for DoS via cache poisoning.** Send a request with a header that causes a 4xx/5xx error and check if that error response gets cached:
   - Malformed `Host` header
   - `X-Forwarded-Host` pointing to an invalid host
   - Oversized headers that trigger backend errors

6. **Confirm unkeyed parameter poisoning.** Try query parameter fatigue or HTTP parameter pollution:
   - `GET /page?utm_source="><script>alert(1)</script>`
   Check if the param is reflected and cached for clean requests to `/page`.

7. **Validate cache storage.** After sending a potentially poisoned request, immediately request the same URL WITHOUT the malicious header from a different IP or incognito session. If you receive the poisoned response — it's confirmed.

8. **Measure cache TTL.** Check `Cache-Control: max-age` and `Age` to understand how long the poison persists and whether it's exploitable before expiry.

9. **Check affiliate/link flows specifically.** For platforms like Linkpop, test whether the referrer/product URL is embedded in a cacheable response that another user will receive.

10. **Document blast radius.** Determine: global CDN edge (worldwide), regional cache, or single-server cache. This directly affects severity rating.

---

## Payload & Detection Patterns

**Confirm caching behavior:**
```bash
# Send twice, compare Age header
curl -s -I "https://target.com/page" | grep -i "age\|x-cache\|cf-cache"
curl -s -I "https://target.com/page" | grep -i "age\|x-cache\|cf-cache"
```

**Test unkeyed X-Forwarded-Host:**
```bash
curl -s -H "X-Forwarded-Host: evil.attacker.com" \
  "https://target.com/page" | grep -i "evil.attacker.com"
```

**Test Web Cache Deception (path appending):**
```bash
# Authenticated session cookie required
curl -s -b "session=YOUR_SESSION" \
  "https://target.com/account/profile.css"

# Then fetch without auth from another client
curl -s "https://target.com/account/profile.css"
```

**Force cache miss to test poison without hitting cached version:**
```bash
# Use a unique cache-busting query param to land on a fresh key — do NOT rely on
# client-sent "Cache-Control: no-cache" (per RFC 7234 it requests revalidation, not
# skip-storage, and Cloudflare/Fastly/Akamai generally ignore it on cacheable assets).
curl -s -H "X-Forwarded-Host: canary.attacker.com" \
     "https://target.com/page?cb=$RANDOM"
```

**DoS via poisoned error response:**
```bash
curl -s -H "X-Forwarded-Host: aaaaaaaaaaa.invalid" \
  "https://target.com/js/app.js" -I
# Check if next clean request returns error
curl -s -I "https://target.com/js/app.js" | grep "HTTP/"
```

**Grep patterns in Burp/ZAP response history:** (for cache-hit signals use the canonical
*Response headers that signal a cache* list above)
```
# Reflected unkeyed input in body
evil\.attacker\.com
canary\d+\.

# Web cache deception indicators
Content-Type: text/css  (but response is HTML/JSON)
Cache-Control: public.*max-age  (on authenticated endpoint)
```

**Parameter pollution test:**
```bash
curl -s "https://target.com/page?cb=1&param=CANARY_VALUE" | grep CANARY_VALUE
# Then check if clean request returns poisoned version
curl -s "https://target.com/page?cb=1"
```

**Burp Intruder / Param Miner wordlist for unkeyed headers:** use the canonical *Dangerous header
candidates* list above (it already includes `X-Forwarded-Proto`, `True-Client-IP`, `Origin`, etc.).

---

### Origin header → ACAO cache poisoning
Add `Origin` to the unkeyed-header set. Test whether it is reflected into `Access-Control-Allow-Origin` and then cached: `curl -H "Origin: evil.example" URL -I` on two consecutive hits. A cached attacker/`*` ACAO breaks CORS for legit users (cache-DoS); a cached permissive ACAO enables cross-user data reads. Disclosed: reports/591302.

## Common Root Causes

1. **CDN misconfiguration — caching based on URL path only.** Engineers configure cache rules like "cache everything matching `*.js`" without realizing the path can be appended to dynamic routes. The origin server ignores the extra path segments, but the CDN uses them as cache keys.

2. **Unkeyed header forwarding.** Developers configure reverse proxies to forward `X-Forwarded-Host` to backends for URL generation (canonical links, redirects, password reset emails) without including it in the cache key. The CDN caches the poisoned response.

3. **Web Cache Deception via permissive routing.** Frameworks that normalize URLs (e.g., Rails, Express) accept `/account/settings.css` and serve the same response as `/account/settings`. The CDN sees a `.css` extension and applies aggressive caching rules.

4. **Shared caching of multi-tenant responses.** SaaS platforms that use a single CDN without tenant isolation in the cache key allow cross-tenant cache poisoning.

5. **Error responses cached without thought.** Backend errors (404, 500) triggered by attacker-controlled input get cached, causing DoS for legitimate users. Developers implement caching without excluding error status codes.

6. **Lazy `Vary` header implementation.** Developers know they should add `Vary: X-Forwarded-Host` but forget, or CDNs strip/ignore `Vary` headers entirely (Cloudflare historically strips Vary on some asset types).

7. **Third-party integrations with URL reflection.** Affiliate/link tracking systems (like Shopify Linkpop) reflect the destination URL in metadata, canonical tags, or redirects — and these get cached globally.

---

## Bypass Techniques

**Defense: WAF blocking known poison headers**
- Bypass: Use less-common variants from the canonical *Dangerous header candidates* list (e.g. `Forwarded: host=evil.com` instead of `X-Forwarded-Host`)
- Bypass: Header value encoding: `X-Forwarded-Host: evil%2ecom`
- Bypass: Case variation: `x-forwarded-host`, `X-FORWARDED-HOST`

**Defense: Stripping attacker-supplied headers at edge**
- Bypass: Use HTTP/2 pseudo-header manipulation if the proxy downgrades to HTTP/1.1
- Bypass: Inject via HTTP Request Smuggling — smuggle a request with poison headers past the WAF to hit the cache server directly

**Defense: Require authentication before caching**
- Bypass: Web Cache Deception — trick the cache into storing authenticated content by appending `.css`/`.js` to the URL, which matches a cache rule that ignores auth

**Defense: Cache key includes full URL with query string**
- Bypass: HTTP Parameter Pollution — some parsers take the first occurrence, caches key on full string; inject `?legit=1&param=evil` and cache stores it under `?legit=1&param=evil` but victim visits `?legit=1`
- Bypass: Fat GET request — send body parameters that the backend processes but the cache ignores

**Defense: Short TTL / rapid cache purging**
- Bypass: Automate re-poisoning; send the poison request in a loop just ahead of TTL expiry
- Bypass: Target CDN nodes with longer default TTLs by routing requests through specific PoPs

**Defense: `Cache-Control: private` on sensitive endpoints**
- Bypass: Check if CDN respects this header (some CDNs ignore it if an admin has overridden cache rules globally)
- Bypass: Find adjacent cacheable endpoints that reflect the same sensitive data

---

## Gate 0 Validation

1. **What can the attacker DO right now?**
   The attacker must be able to poison a cache entry and then demonstrate that a *separate, unauthenticated request* from a different client/IP receives the poisoned response — not just their own browser. If only the attacker sees the effect, it's not cache poisoning.

2. **What does the victim LOSE?**
   Must be one of: (a) session/account compromise via reflected credentials in poisoned response, (b) execution of attacker-controlled JS via poisoned asset, (c) service denial where legitimate requests return error responses, or (d) sensitive data disclosure (account details cached and served to other users). "Weird response headers" alone is not impact.

3. **Can it be reproduced in 10 minutes from scratch?**
   You must be able to: send the poisoning request → wait for cache store → fetch the URL from incognito/different IP → observe poisoned response. If you can't demonstrate this clean reproduction with a second client, the cache may not actually be storing the poison and the report isn't ready.

---

## Real Impact Examples

**Scenario 1 — Mass DoS on CDN Asset Delivery (Shopify CDN)**
An attacker identified that CDN-served JavaScript assets on `cdn.shopify.com` could be poisoned by sending a request with a crafted header that caused the origin to return a 4xx error. The CDN cached this error response. Any merchant storefront loading that asset then received the cached error instead of the valid JS file — breaking checkout flows and storefront functionality across all stores sharing that CDN path. One HTTP request, global merchant impact, persisting until cache TTL expired.

**Scenario 2 — Account Takeover via Web Cache Deception**
On a platform serving authenticated account pages, an attacker crafted a URL like `/account/profile/photo.jpg` and sent it to a victim (via phishing link). When the victim (authenticated) visited the URL, the server responded with their full account profile page (name, email, session tokens). Because the URL ended in `.jpg`, the CDN cached the authenticated response publicly. The attacker then fetched `/account/profile/photo.jpg` without authentication and received the victim's account data — enabling full account takeover. Impact was amplified because the cache served the same response to any subsequent requester.

**Scenario 3 — Affiliate Link Hijacking via URL Path Manipulation (Shopify Linkpop)**
An attacker discovered that the Linkpop affiliate link service would cache responses based on URL path but reflected a manipulated product destination URL in the cached HTML. By visiting a specially crafted path before legitimate users, the attacker poisoned the cache to redirect affiliate clicks to an attacker-controlled domain instead of the legitimate Amazon product. Victims clicking what appeared to be valid merchant links were sent to attacker infrastructure, enabling credential phishing and loss of affiliate commission revenue for the legitimate merchant.

---

## Disclosed Report Citations (2017-2024)

The following real, verified bug-bounty / coordinated-disclosure cases extend this skill. Spans the two major families: cache **poisoning** (attacker influences a cached response served to victims) and cache **deception** (attacker tricks the cache into storing a victim's private response).

1. **Shopify — Cache poisoning via X-Forwarded-Host** ([H1 #977851](https://hackerone.com/reports/977851))
    - Subclass: X-Forwarded-Host header poisoning (unkeyed input → redirect/script-src corruption)
    - Payload: `GET /any-path` with `X-Forwarded-Host: attacker.com` — single request persisted attacker host in cached response across `apps.shopify.com` and localized subdomains
    - Root cause: X-Forwarded-Host influenced asset/redirect URL generation but was NOT part of the cache key
    - Year: 2020 — **$1,300 → escalated to $6,300** (one-shot poison, multi-host blast radius)

2. **HackerOne — Cache poisoning DoS via X-Forwarded-Port** ([H1 #409370](https://hackerone.com/reports/409370))
    - Subclass: X-Forwarded-Host / X-Forwarded-Port DoS (poisoned redirect to invalid port)
    - Payload: `GET /<redirect-path>` with `X-Forwarded-Port: 1` — cached 301 redirect pointed legitimate users at port 1, breaking access
    - Root cause: trusted X-Forwarded-* headers in 301 redirect generation; cache stored the bad Location
    - Year: 2018 — **$2,500** (foundational H1-on-H1 case)

3. **GitLab — Cache poisoning DoS via X-HTTP-Method-Override** ([H1 #1160407](https://hackerone.com/reports/1160407))
    - Subclass: method-cloaking / GCS cache-key bleed (HEAD response stored under GET key)
    - Payload: `GET /assets/webpack/*.js` with `X-HTTP-Method-Override: HEAD` — GCS backend honored the override and returned an empty body; CDN cached it as the canonical GET response
    - Root cause: CDN cache not method-aware; HEAD body (empty) overwrote GET entry for cached static assets
    - Year: 2021 — **$2,500** (DoS normally OOS, paid for novelty)

4. **PayPal — Web Cache Deception (Omer Gil original)** ([Blog](https://omergil.blogspot.com/2017/02/web-cache-deception-attack.html))
    - Subclass: classic WCD via `.css`/`.jpg`/etc. path appending on authenticated routes
    - Payload: `GET https://www.paypal.com/myaccount/home/foo.css` — origin served full authenticated account page; CDN cached it as "static .css" for ~5 hours
    - Root cause: origin routed unknown path suffixes to the parent dynamic handler; CDN cached based purely on the static-looking file extension
    - Year: 2017 — **$3,000** (PortSwigger Top-10 Web Hacking Technique of 2017, #2)

5. **Cloudflare PBB — Cache Deception Armor bypass via `.avif`** ([H1 #1391635](https://hackerone.com/reports/1391635))
    - Subclass: CDN-specific allowlist bypass (Cloudflare's WCD protection feature) using an obscure image extension
    - Payload: `GET https://<protected-origin>/account/me.avif` — Cloudflare's Cache Deception Armor extension list omitted `.avif`, so the authenticated HTML response was cached
    - Root cause: Cache Deception Armor used a static, incomplete extension allowlist that did not cover modern image MIME types
    - Year: 2022 — Cloudflare PBB bounty (amount undisclosed)

6. **Akamai (PayPal/Airbnb/Goldman Sachs) — Hop-by-hop header smuggling → server-side edge poisoning** ([Tediosi & Mariani writeup](https://medium.com/@jacopotediosi/worldwide-server-side-cache-poisoning-on-all-akamai-edge-nodes-50k-bounty-earned-f97d80f3922b))
    - Subclass: CDN-specific request-smuggling that lands attacker responses in Akamai's edge cache for nearby IPs
    - Payload: `Connection: Content-Length` + crafted request — Akamai's first proxy stripped Content-Length as hop-by-hop, second proxy treated body as a second request whose response was cached at the edge
    - Root cause: inconsistent handling of hop-by-hop headers across Akamai proxy tiers caused desync; smuggled responses were server-side cached globally
    - Year: 2022 — **>$50K total** across affected programs (PayPal $25,200 + Airbnb $14,875 + Goldman Sachs $100), PortSwigger Top-10 Web Hacking Techniques 2022 nominee

7. **James Kettle (PortSwigger) — "Gotta cache 'em all": path-normalization & WCD against Cloudflare/Fastly/GCP** ([PortSwigger Research](https://portswigger.net/research/gotta-cache-em-all))
    - Subclass: cache-key path normalization discrepancies and Web Cache Deception across major CDNs (Cloudflare, Fastly, GCP/Google Cloud) — the 2024 research named in this skill's description
    - Payload: origin-vs-cache delimiter/normalization disagreements (e.g. encoded path segments and static-suffix tricks) that cause the cache to store a dynamic/authenticated response under a static-looking key
    - Root cause: cache and origin disagree on how to normalize/parse the URL path, so the cache key does not match the resource the origin actually served
    - Year: 2024 — coordinated CDN-vendor disclosure; methodology research (no single bounty), PortSwigger Top-10 Web Hacking Techniques 2024 entry

**Additional confirming cases** (reinforce techniques already documented above): X-HTTP-Method-Override HEAD → empty-`200` cached ([#2860983](https://hackerone.com/reports/2860983), addons.allizom.org, same as the GitLab GCS case); X-Forwarded-Host bad value → cached-`404` DoS ([#1976449](https://hackerone.com/reports/1976449), developer.mozilla.org); session token reflected on a static-extension URL → cache-deception ATO ([#1698316](https://hackerone.com/reports/1698316), Scenario 2); affiliate-product path-manipulation poisoning ([#1848940](https://hackerone.com/reports/1848940), $500, Shopify Linkpop, Scenario 3).

---

## Related Skills & Chains

- **`hunt-xss`** — Cache poisoning is the multiplier that turns reflected XSS (low-severity self-inflicted) into stored XSS across every CDN-edge visitor. Chain primitive: `X-Forwarded-Host: attacker.com` poisons cached script src → cached response now contains `<script src="//attacker.com/x.js">` → every visitor to that CDN edge executes attacker JS, persistent for the full Cache-Control max-age.
- **`hunt-http-smuggling`** — Smuggling bypasses front-end cache-key normalization and WAF stripping of poison headers, hitting the cache server directly. Chain primitive: CL.TE smuggle delivers `X-Forwarded-Host: attacker.com` to the cache backend past the WAF that stripped it at the edge → poisoned entry stored under the victim's normal URL → de-sync poisoning where the smuggled request becomes the cached response for the next victim.
- **`hunt-auth-bypass`** — Web Cache Deception turns authenticated pages into publicly-cached responses, leaking session-bound content to unauthenticated attackers. Chain primitive: `/account/profile.css` served as authenticated HTML, cached as static asset → attacker fetches same URL without auth and reads victim's email/tokens → session cookies in body → full ATO.
- **`security-arsenal`** — Reach for the canonical unkeyed-header list (see *Dangerous header candidates* above) and the WCD path-extension list (`.css`, `.js`, `.jpg`, `.ico`, `;.css`, `%2e%2ecss`) before hand-fuzzing.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical: the poisoned response MUST be reproducible from a separate IP/incognito without your poison headers. If only your own browser sees the effect, it's a self-cache and N/A.
## PortSwigger gap-fill (2026-09-05)
**Web-cache-deception — path-mapping discrepancy** (adds to the delimiter/normalization coverage):
origin uses REST-style routing that IGNORES trailing path segments (`/api/orders/123/anything` →
same handler) while the CDN caches by full path + static-extension rule. Request
`/account/settings/wp.css` → origin serves your private settings, cache stores it under the `.css`
rule and serves it to others. Enumerate with a cache-buster; confirm via `X-Cache: hit`/`Age`.

## Techniques From Disclosed Paid Reports (HackerOne)

**Backslash/forward-slash cache-key equivalence → cached-404 DoS** ([#1695604](https://hackerone.com/reports/1695604), $3800, cdn.shopify.com / shopify-assets.shopifycdn.com).
A specific normalization discrepancy not covered by the general Kettle path-normalization note: the CDN/cache treats `\` and `/` as **equivalent** when computing the cache key, but the origin treats them differently and returns **404** for backslash paths. Request a live asset with a backslash variant — the origin 404s, but the cache stores that 404 under the key for the legitimate forward-slash resource, making a real file permanently unreachable (DoS).
- Unkeyed/confusable input: backslash in the path (`\`, and try `%5c`, `..%5c`, mixed `/foo\bar`).
- Cache-buster + detection: `curl -s -I "https://cdn.target.com/path/to\app.js?cb=$RANDOM"` → expect origin 404; then fetch the clean forward-slash URL `GET /path/to/app.js` from a second client/IP and confirm it now returns the cached 404 (check `X-Cache: HIT` / nonzero `Age`). Severity = blast radius of the dead asset (checkout/storefront JS = High).
- Generalizes to any cache/origin that disagree on delimiter folding (`\`↔`/`, `;`, `//`, dot-segments) — test each against a known-good asset.

---

## Techniques From Researcher Blogs

Generalizable cache-key / normalization primitives distilled from long-form research, with exact probe shapes.

### Cache-key normalization & delimiter discrepancy taxonomy (the WCD engine)
Source: [PortSwigger "Gotta cache 'em all"](https://portswigger.net/research/gotta-cache-em-all) + [Web Cache Deception](https://portswigger.net/web-security/web-cache-deception).
Every WCD / path-based poison reduces to ONE fact: **the cache and the origin parse the URL path differently.** Find the discrepancy, then craft a URL the cache keys as cacheable while the origin serves dynamic/private content. Five classes, each with a probe:

| Class | Origin behavior | Probe URL | Cache-side confirm |
|---|---|---|---|
| **Path-mapping** | REST routing ignores trailing segments (`/orders/123/x` → `/orders/123`) | `/account/profile/wcd.css` returns your private page | `X-Cache: hit` / nonzero `Age` on the `.css` |
| **Delimiter** | origin truncates at a char the cache keeps | `/profile;wcd.css` (`;` Spring matrix), `/profile.css` (`.` Rails) | static suffix cached under that key |
| **Delimiter-decoding** | origin decodes `%XX` that the cache leaves raw | `/profile%23wcd.css` (`#`), `/myaccount%3fwcd.css` (`?`), `%00` (OpenLiteSpeed), `%0a` (Nginx rewrite) | cache stores under the `.css` key |
| **Normalization (dot-segment)** | origin resolves `..%2f`, cache does not (or vice-versa) | `/assets/..%2fprofile` → cache sees `/assets`, origin serves `/profile` | still `X-Cache: hit` after traversal |
| **Static dir / file** | origin ignores suffix; cache matches `/static`,`/assets`,`/wp-content`,`/robots.txt`,`/favicon.ico` | `/profile;..%2ffavicon.ico` | cached under the static dir/file rule |

**Detection method (origin side — probe against a NON-cacheable POST / `no-store` endpoint so you never store poison while hunting):** baseline `/home` → `/homeabcd` (should differ) → `/home<CHAR>abcd`; if the last matches `/home`, `<CHAR>` is an origin delimiter. Then move to a cacheable resource and confirm the suffix survives in the cache key via `X-Cache`/`Age`.

**CDN normalization-order table — picks which traversal direction works:**
- Normalize BEFORE applying cache rules → **CloudFront, Azure, Imperva**: use `/<static_dir>/..%2f<dynamic>` (cache keeps the static prefix; origin resolves to the dynamic path).
- Do NOT normalize before rules → **Cloudflare, Google Cloud, Fastly**: use `/<dynamic><delimiter>..%2f<static_dir>` (a back-end delimiter stops origin normalization while the cache still matches the static rule).

### Cache POISONING (not deception) via path normalization
Source: PortSwigger "Gotta cache 'em all". If the **cache** normalizes before keying but the origin maps the raw path, store a malicious response under a popular key: `/error404/..%2fhomepage` → cache key resolves to `/homepage`, origin serves `/error404` (reflected XSS / attacker content) → every visitor to `/homepage` gets the poison for the full TTL. Front-end-delimiter variant: `/<poisoned_path>#..%2f<backend_path>` where one parser treats `#` as a fragment and the other as a path char. This upgrades the backslash/`%5c` cached-404 DoS case already in this skill into stored-XSS-at-scale.

### Apache httpd `%3F` filename truncation → cache / handler confusion
Source: [Orange Tsai "Confusion Attacks"](https://blog.orange.tw/posts/2024-08-confusion-attacks-en/) (Apache ≤ 2.4.59, fixed 2.4.60). `mod_rewrite`/`mod_proxy` treat `r->filename` as a URL and truncate it at `?`/`%3F` *after* rules/ACLs matched the literal path — so add `%3F` as an origin delimiter to the table above. `GET /static/app.js%3F.css` or `GET /admin.php%3Fwcd.css`: the origin serves `app.js`/`admin.php` (truncated), while a cache keying on the full `.css`-suffixed string stores that dynamic response. The same primitive also discloses server-side source and bypasses `<Files>` ACLs (→ `hunt-auth-bypass`), so a cached entry here can leak source code to every subsequent visitor.

### IIS Output Caching — HTTP Parameter Pollution cache-key poison
Source: [Orange Tsai "Let's Dance in the Cache"](https://blog.orange.tw/posts/2022-08-lets-dance-in-the-cache-destabilizing-hash-table-on-microsoft-iis/). IIS Output Caching keys on the **first** occurrence of a duplicated query-string key; the ASP.NET back-end **concatenates all** occurrences. Cache and app therefore disagree on the value of a parameter that shaped the response. Probe a cached ASP.NET/IIS page: `GET /page?x=legit&x=<poison>` — IIS caches under `x=legit`, but the back-end rendered the body from `legit,<poison>`. If `<poison>` reaches a reflected sink (redirect, canonical link, `script-src`), the poisoned body is served to everyone requesting the clean `?x=legit`. This is the concrete, named version of the generic HPP bypass in the *Bypass Techniques* section above — test it specifically when you see `Server: Microsoft-IIS` plus output-cache signals (`X-Cache`/`Age`).

---

## Cutting-edge techniques (webhacklist.com corpus)

> Peer-voted top techniques and recent research. Fetch the URL when a technique looks directly applicable to a target.

### ChatGPT Account Takeover via Wildcard Web Cache Deception (2024, #9)
- **What:** full ATO on ChatGPT by exploiting Web Cache Deception — trick the CDN into caching an authenticated API response under an attacker-controlled URL
- **When to use:** target uses a CDN (Cloudflare, CloudFront, Fastly, Akamai) and serves authenticated JSON/API responses — test path-based cache rules against dynamic endpoints
- **Key insight:** append a static-looking extension to a dynamic API path: `/api/auth/session/logo.png` — the CDN matches `.png` → caches the response, but the origin routes on the path prefix `/api/auth/session` and returns the victim's auth tokens; attacker sends the victim a link to this URL, CDN caches their session, attacker fetches the cached response
- URL: https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html

### Zimbra Email — stealing credentials via Memcache injection (2022, #3)
- **What:** inject memcached commands through CRLF in Zimbra's internal memcache protocol to overwrite cached IMAP/SMTP credentials in cleartext
- **When to use:** target runs Zimbra mail server — check for memcached on port 11211 and CRLF injection in any value flowing to the cache layer
- **Key insight:** Zimbra stores cleartext IMAP credentials in memcached keyed by session; CRLF injection in a header value lets you issue `set` commands that overwrite any cache key — replace the victim's cached credentials with your own, or read theirs via `get` — the memcached protocol has no authentication
- URL: https://www.sonarsource.com/blog/zimbra-mail-stealing-clear-text-credentials-via-memcache-injection/

### Worldwide Akamai Edge Node Cache Poisoning ($50K) (2022, #7)
- **What:** server-side cache poisoning affecting all Akamai edge nodes globally — a single poisoned request propagates to every edge PoP
- **When to use:** target uses Akamai CDN — test for unkeyed headers that influence the response body
- **Key insight:** Akamai's edge servers propagate cached objects between PoPs; a cache-poison at one node can spread globally within the TTL — the researcher found an unkeyed header that controlled the response body, poisoned one edge, and the poisoned response replicated worldwide; $50K bounty
- URL: https://medium.com/@jacopotediosi/worldwide-server-side-cache-poisoning-on-all-akamai-edge-nodes-50k-bounty-earned-f97d80f3922b

### Cache Poisoning at Scale (2021, #6)
- **What:** systematic methodology for finding cache poisoning at scale — automated detection of unkeyed inputs across thousands of sites
- **When to use:** when running broad cache-poison scans or building tooling — methodology reference for cache-key discovery at scale
- **Key insight:** automate the workflow: 1) identify cacheable responses (`Age`/`X-Cache`), 2) fuzz headers to find unkeyed inputs (use `Param Miner`), 3) check if unkeyed inputs reach reflected sinks, 4) verify the poisoned response is served to other users; the research found cache poisoning on major sites by systematically testing `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL` and custom headers
- URL: https://youst.in/posts/cache-poisoning-at-scale/

### Sitecore Cache Poisoning to RCE (2025)
- **What:** chain cache poisoning in Sitecore Experience Platform through RCE — poison the cache to serve a response that triggers server-side code execution
- **When to use:** target runs Sitecore CMS — check for cache-poisoning vectors that can influence server-side rendering
- **Key insight:** Sitecore's rendering pipeline caches rendered components; poisoning a cached component with a payload that reaches a server-side eval/template sink escalates from cache poison to full RCE — the cached malicious component executes on every subsequent request
- URL: https://labs.watchtowr.com/cache-me-if-you-can-sitecore-experience-platform-cache-poisoning-to-rce/

### Next.js cache poisoning: a quest for the black hole (2024)
- **What:** exploit Next.js ISR (Incremental Static Regeneration) and data cache to poison server-rendered pages — stale-while-revalidate creates a window for poison injection
- **When to use:** target uses Next.js with ISR or server-side caching enabled (`Cache-Control` with `s-maxage` / `stale-while-revalidate`)
- **Key insight:** Next.js caches server-rendered pages and API routes; if you can influence the rendered output via an unkeyed input (headers, cookies) during the revalidation window, the poisoned page is cached and served to all users until the next revalidation cycle; test `x-forwarded-host`, `x-middleware-prefetch`, and internal Next.js headers
- URL: https://zhero-web-sec.github.io/research-and-things/nextjs-and-cache-poisoning-a-quest-for-the-black-hole

### CPDoS: Cache Poisoned Denial of Service (2019)
- **What:** three attack methods to cause DoS via cache poisoning — HTTP Header Oversize (HHO), HTTP Meta Character (HMC), and HTTP Method Override (HMO)
- **When to use:** when cache poison doesn't reach an XSS sink but you can still cache error responses — CPDoS turns a non-exploitable cache poison into a DoS
- **Key insight:** send a request with an oversized header → the CDN forwards it → the origin returns `400 Bad Request` → the CDN caches the error → all users get 400. Works because CDNs may cache error responses. Also: inject a meta character (`\n`, `\r`) in a header value → origin returns error → cached; or use `X-HTTP-Method-Override: DELETE` → origin processes as DELETE → error cached
- URL: https://cpdos.org/

### Permanent URL Hijack via 301 cache poisoning (2019)
- **What:** poison a CDN cache with a 301 redirect to an attacker-controlled domain — the redirect persists for the full TTL and affects all users
- **When to use:** when you can influence the `Location` header in a redirect response that gets cached (e.g., via `Host` header or `X-Forwarded-Host`)
- **Key insight:** if the origin reflects the `Host` header into a `Location: https://{host}/path` redirect AND that redirect is cached, inject `Host: evil.com` → origin returns `301 Location: https://evil.com/path` → CDN caches it → all users visiting the page get permanently redirected to the attacker's domain for the cache TTL
- URL: https://blog.duszynski.eu/posts/domain-hijack-through-http-301-cache-poisoning/
