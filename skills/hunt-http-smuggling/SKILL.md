---
name: hunt-http-smuggling
description: "Hunt HTTP request smuggling (CL.TE, TE.CL, H2.CL, H2.TE). Cause: front-end proxy and back-end server disagree on where one request ends and the next begins (Content-Length vs Transfer-Encoding header parsing inconsistency). CL.TE: front-end uses CL, back uses TE → smuggle by sending TE: chunked but with body that fits CL count. TE.CL: opposite. H2.CL: HTTP/2 downgrade, smuggle CL into HTTP/1.1 back-end. Detection tools: Burp HTTP Request Smuggler extension, smuggler.py, h2csmuggler. Confirm: time-delay technique (smuggled GET with 30s timeout) — if front-end returns slow on next victim request, smuggling works. Validate: cache poisoning chain (smuggle request that gets cached for victim), credential theft (smuggle X-Forwarded-For override that captures next user's cookies), bypass auth (smuggled internal-path request). Real paid examples from major CDN deployments. Use when hunting H1 paid programs running CDN+origin stacks, when targeting load balancer / WAF bypass."
sources: hackerone_public, cve_database, portswigger_research, orange_tsai, public_research
report_count: 35
---

# HUNT-HTTP-SMUGGLING — HTTP Request Smuggling (Desync)
> Lowest dup rate. $5K–$30K. PortSwigger research by James Kettle.

### CL.TE (Content-Length front, Transfer-Encoding back)
```http
POST / HTTP/1.1
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

### Detection — safe timing probes (run the CL.TE probe FIRST)
Burp HTTP Request Smuggler automates this; the manual probes below are the ground truth. Order matters: the CL.TE probe is non-destructive (only the CL-counted bytes are forwarded, nothing leaks onto another user), so run it first to rule out that direction before sending the TE.CL probe, which *can* poison a real user if the server is actually CL.TE. Source: [PortSwigger "HTTP Desync Attacks"](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn).

**CL.TE probe** — front-end honors `Content-Length: 4` and forwards only the first 4 bytes `1\r\nZ`; back-end reads `Transfer-Encoding: chunked`, parses `1\r\n` as a 1-byte chunk size and `Z` as its data, then hangs waiting for the chunk's terminating CRLF and the next chunk (the `Q` never arrives):
```http
POST /about HTTP/1.1
Host: target
Transfer-Encoding: chunked
Content-Length: 4

1
Z
Q
```
A ~10s hang on YOUR request = CL.TE confirmed, no collateral.

**TE.CL probe** — only after CL.TE is excluded. Front-end sees the `0` terminating chunk and stops; back-end honors `Content-Length: 6` and hangs waiting for `X`:
```http
POST /about HTTP/1.1
Host: target
Transfer-Encoding: chunked
Content-Length: 6

0

X
```

1. Burp extension: HTTP Request Smuggler → right-click → Smuggle probe (sends both directions safely).
2. Then prove exploitability on YOUR OWN follow-up only: smuggle a `GET /404` prefix and watch your next request on the same connection return the 404. A timing delta alone is parser disagreement — not proven smuggling (see triage gate).

### Impact Chain
```
Poison next request → access admin as victim
Steal credentials → capture victim's session
Cache poisoning → stored XSS at scale
```

### Severity

| Severity | Condition |
|---|---|
| **Critical** | Confirmed desync affecting *another* client/session — credential/session capture (collector or storage gadget), request hijack, or a cached poison served to other users. The smuggled effect lands on a request you did not issue. |
| **High** | Smuggled request bypasses a front-end control (WAF/auth proxy) to reach an internal-only route, or drives an authed state change, proven on your own follow-up on the same connection. |
| **Medium** | Reproducible parser-differential / desync primitive (timing-split or duplicate-request confirmed) with no demonstrated cross-client impact yet, or a cache-key/response-queue anomaly not yet weaponized. |

A timing delta on *your own* request alone is parser disagreement, not exploitable smuggling — see the triage gate; do not score it.

---

## Target-Suitability Matrix (2026 reality check)

The classic CL.TE / TE.CL payloads are NOT universally exploitable in 2026. Modern proxies are RFC 9112 strict by default. Fingerprint the front-end BEFORE investing time.

| Front-end | CL.TE | TE.CL | H2.CL | H2.TE | Notes |
|---|---|---|---|---|---|
| **Nginx ≥ 1.21** | NO | NO | partial (H2 ingress) | partial | RFC-strict; rejects CL+TE with HTTP 400. Verified locally on Nginx 1.27 — all 9 documented variants killed by front-end ([docs/verification/phase2h-smuggling-cachepoison.md](../../docs/verification/phase2h-smuggling-cachepoison.md)). |
| **Caddy 2.x** | NO | NO | — | — | Hardened by default |
| **Envoy ≥ 1.20** | NO | NO | partial | partial | Hardened in most paths |
| **HAProxy ≤ 2.4** | ✓ | ✓ | — | — | **Vulnerable**, see CVE-2021-40346 |
| **AWS ALB + specific upstream** | partial | partial | ✓ | ✓ | Several disclosed-paid reports 2022-2024 |
| **Cloudflare → S3 / Lambda chains** | — | — | ✓ | ✓ | H2-downgrade attacks remain viable |
| **Older F5 BIG-IP (TMM < 16)** | ✓ | — | — | — | Vendor advisories |
| **Citrix ADC / NetScaler (older firmware)** | ✓ | ✓ | — | — | Disclosed in 2020-2022 |
| **Squid 3.x** | ✓ | — | — | — | Older deployments |
| **Apache Traffic Server (older)** | ✓ | ✓ | ✓ | ✓ | PortSwigger research |
| **Apache mod_proxy_ajp → Tomcat** | — | — | — | — | Cross-protocol HTTP→AJP desync (CVE-2022-26377); smuggled request is opaque to the WAF and reaches internal AJP admin/status paths that lack the external auth controls |
| **Custom Python / Go proxies** | ✓ | ✓ | — | — | Frequently miss RFC enforcement |

### Operator fingerprint quick-check

```bash
curl -sI https://target/ | grep -i "Server:"
```

- `nginx/1.21+`, `Caddy`, `envoy` → CL/TE classic is dead — pivot to H2.CL/H2.TE if the front-end speaks HTTP/2, or look for legacy proxies upstream
- `HAProxy`, header points to AWS/CDN → run the full payload matrix
- No Server header → assume hardened, but run a single quick `space-before-colon` probe; if it doesn't 400, dig deeper

### H2.CL / H2.TE (the modern dominant vector)

H2-downgrade smuggling attacks rely on the front-end speaking HTTP/2 to the client and HTTP/1.1 to origin. The downgrade introduces CL/TE confusion because HTTP/2's frame-length headers don't survive the conversion cleanly. Most CDN+origin chains in 2024-2026 use this exact topology.

Tools that send HTTP/2 raw frames (Burp Pro's HTTP Request Smuggler extension, `h2csmuggler`, `smuggler.py`) are the right starting point against CDN-fronted targets. Avoid HTTP/1.1-only test clients (curl, raw sockets) against H2-front-ended targets — you'll send the wrong protocol entirely.

### Mass credential harvesting — the "collector gadget"
The highest-impact smuggling outcome needs no per-victim interaction. Instead of blindly poisoning the queue, smuggle a request aimed at a **back-end handler that echoes the full request** — a search endpoint that reflects headers, or a redirect that mirrors the request line. The next victim's headers (`Cookie`, `Authorization`, `X-Access-Token`) get attributed to your smuggled request, and the reflecting handler returns them **in a response you read**. Repeated on a busy keep-alive socket, this harvests live credentials from arbitrary users at scale — and it works even through a CDN (Akamai/Cloudflare) when the CDN↔origin hop desyncs. Chains to `hunt-ato`.

---

## Related Skills & Chains

- **`hunt-cache-poison`** — Smuggling + cache is the canonical critical chain; one smuggled request becomes the cached response for every subsequent victim. Chain primitive: CL.TE smuggle a request whose response body contains attacker HTML/JS → front-end cache stores it under a popular URL (`/`, `/login`) → de-sync poisoning where the smuggled request becomes the cached response for the next N victims, persisting for the cache TTL.
- **`hunt-auth-bypass`** — Smuggling reaches internal-only routes that the front-end WAF/auth-proxy filters out. Chain primitive: smuggle `GET /admin/users HTTP/1.1` past the front-end ACL that blocks external `/admin/*` → backend processes the smuggled request as if from a trusted internal source → bypass front-end auth by smuggling internal-routed request → admin data in the response queue.
- **`hunt-idor`** — Smuggling attaches the NEXT user's session cookies to an attacker-controlled request path. Chain primitive: smuggle `GET /api/me HTTP/1.1` with no cookies → backend pairs it with the next legitimate user's incoming connection cookies → victim's session cookie attached to attacker's smuggled request → attacker reads the response containing victim's PII/tokens.
- **`hunt-xss`** — Smuggling injects XSS payloads into the response stream of the next victim without ever appearing in a URL parameter. Chain primitive: smuggled request body contains reflected payload that the backend renders into the next response in the queue → next visitor to `/` receives attacker HTML inline → reflected XSS at every visitor without any URL parameter visible to them or to logs.
- **`security-arsenal`** — Reach for the smuggling payload bank (CL.TE / TE.CL / TE.TE obfuscations, H2.CL downgrade probes, h2csmuggler one-liners, Burp HTTP Request Smuggler extension config) and the time-delay confirmation template before manual hex-editing.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical: the smuggled-request effect MUST land on a request issued by a different client/session, not your own follow-up. A timing delta in your own browser alone is parser disagreement, not exploitable smuggling.



## PortSwigger gap-fill (2026-09-05)
Modern/browser-powered variants beyond CL.TE/TE.CL/H2: **CL.0** (back-end ignores Content-Length on
some endpoints → the body is treated as the next request) and **0.CL**; **H2.0**. **Client-side
desync (CSD)** — a browser-triggerable desync needing no malformed request, exploited from
attacker JS. **Pause-based desync** — hold the connection mid-request; timing splits it. **Request
tunneling** (HEAD-based non-blind, and blind) — tunnel a request through an H2→H1 downgrade to reach
internal-only paths / leak another user's data. Confirm with the timing/duplicate technique; never
DoS. Turbo Intruder / Burp HTTP Request Smuggler for the single-connection sends.

---

## Techniques From Disclosed Paid Reports (HackerOne)

These are concrete, self-contained parser-differential primitives distilled from disclosed reports. The pattern is always the same: find ONE byte-level construct the front-end proxy and the back-end parser disagree on. The front-end must either (a) ignore your framing header while forwarding it verbatim, or (b) accept it while the back-end ignores it. Test each obfuscation against a Content-Length AND a Transfer-Encoding carrier. Node.js `llhttp` is the back-end in most of these, but the obfuscations generalize to any lenient parser sitting behind a strict one.

### Header-framing obfuscations (the llhttp byte-level bank)

Send a CL.TE / TE.CL probe but mutate the framing header so only one side honors it. Confirm with the timing split (smuggled body incomplete → back-end hangs ~10s) or the duplicate-request technique — never DoS.

| Obfuscation | Exact construct (shown `\r\n` = CRLF literally present) | Why it desyncs | Report |
|---|---|---|---|
| **Space before header name** | `POST / HTTP/1.1\r\nHost: x\r\n Content-Length: 6\r\n...` (one leading SP before `Content-Length`) | Proxy treats ` Content-Length` as obs-fold continuation of the prior header and ignores it; Node reads it as a real CL → length disagreement | [2237099](https://hackerone.com/reports/2237099) |
| **Space before colon** | `Content-Length : 6\r\n` (SP between name and `:`) | Proxy rejects/ignores the malformed CL but forwards verbatim; llhttp accepts `name ` + `:` and honors the CL | [1238709](https://hackerone.com/reports/1238709) |
| **Bare LF line delimiter** | Delimit a smuggled `Transfer-Encoding: chunked\n` (LF only, no CR) | llhttp accepts a lone LF as a header terminator (violates RFC7230 §3); strict proxy requires CRLF → only Node sees the TE | [1630669](https://hackerone.com/reports/1630669) (CVE-2022-32214), [1524692](https://hackerone.com/reports/1524692) |
| **Bare CR line delimiter / empty header** | Insert a lone `\r` (no LF) between header fields, e.g. `X: y\rTransfer-Encoding: chunked\r\n` | llhttp treats the bare CR as a field delimiter; proxy does not → smuggled TE invisible to the front-end | [2032842](https://hackerone.com/reports/2032842) ($1800), [2001873](https://hackerone.com/reports/2001873) |
| **Malformed header-block terminator** | End the header block with `\r\n\rX` instead of `\r\n\r\n` (any non-LF byte `X`) | Node 20 llhttp (pre-v9) accepts `\r\n\r` + junk as end-of-headers; the leftover `X...` becomes a smuggled request | [2054283](https://hackerone.com/reports/2054283) |
| **No-CRLF header termination** | Header field not terminated by CRLF before the next field (bare CR/LF variants, Node 18.7.0) | Incorrect field termination lets a smuggled framing header through one parser only | [1888760](https://hackerone.com/reports/1888760) ($1800), [1675191](https://hackerone.com/reports/1675191) |
| **Connection: close + TAB** | `Connection: close\t\r\n` (HT after the `close` token) | Node HTTP server ignores the `close` directive when followed by a tab → keeps the socket open → your second (smuggled) request is served on the same connection | [3723248](https://hackerone.com/reports/3723248) |
| **Silent header truncation** | Send more headers than the configured max-header count; place the framing header beyond the cutoff | Node parser drops over-limit headers from the *visible* set but still uses them *internally* for message framing → forwarding-proxy desync | [3564941](https://hackerone.com/reports/3564941) |

### Transfer-Encoding smuggling variants

All rely on llhttp honoring a `Transfer-Encoding: chunked` that an upstream proxy does NOT recognize (so the proxy falls back to Content-Length → classic TE.CL / CL.TE split).

- **Invalid duplicated value** — `Transfer-Encoding: chunkedchunked` is normalized to `chunked` by Node but rejected/ignored upstream. [1524555](https://hackerone.com/reports/1524555), [1630668](https://hackerone.com/reports/1630668) (CVE-2022-32213, $1800).
- **obs-fold TE** — fold the value onto a continuation line so the proxy mis-parses it but Node reconstructs `chunked`:
  ```http
  Transfer-Encoding:
   chunked
  ```
  Bypasses the CVE-2022-32213 fix. [1630336](https://hackerone.com/reports/1630336).
- **Multi-line Transfer-Encoding** — spread the TE header across multiple lines; Node 16.16.0/18.7.0 still treats the request as chunked (improper fix for CVE-2022-32215). [1501679](https://hackerone.com/reports/1501679), [1665156](https://hackerone.com/reports/1665156), [1630667](https://hackerone.com/reports/1630667) ($1800).
- **Duplicate TE headers (TE.TE)** — send two `Transfer-Encoding` headers; proxy and Node pick different ones to honor. [1002188](https://hackerone.com/reports/1002188) ($250).
- **Chunk-extension ignore** — put a chunk extension on the size line, e.g. `5;ext=1\r\nAAAAA\r\n`; Node ignores the extension while an Apache Traffic Server front-end parses it differently → desync. [1238099](https://hackerone.com/reports/1238099) ($250).

### Tomcat trailer-header smuggling + client-side desync

- **Trailer-header request splitting (CVE-2023-45648)** — behind a reverse proxy, send a chunked request whose trailer section contains a malformed/over-limit trailer header. Tomcat (11.0.0-M1→M11, 10.1.0-M1→10.1.13, 9.0.0-M1→9.0.80, 8.5.0→8.5.93) mis-parses the oversized trailer and treats the single request as two → the second is smuggled past the proxy to internal paths.
  ```http
  POST / HTTP/1.1
  Host: target
  Transfer-Encoding: chunked

  0
  Foo: <very long value exceeding the trailer size limit, followed by a smuggled request line>
  ```
  [2299692](https://hackerone.com/reports/2299692) ($4660), [2280391](https://hackerone.com/reports/2280391) ($4660).
- **Client-side desync / info disclosure (CVE-2024-21733)** — Tomcat 9.0.0-M11→9.0.43, 8.5.7→8.5.63. Send an *incomplete* POST (fewer body bytes than Content-Length); the error response leaks body data from a **previous request by another user**. Browser-triggerable and non-blind. [2327341](https://hackerone.com/reports/2327341) ($4660).

### Response-queue poisoning via bare CR in the status line

The response-side parser (llhttp ≤ v9.3.1 / Node ≤ 24.14.1) unconditionally accepts a bare CR as a valid status-line terminator — an asymmetry present on the response path but not the request path, even in strict mode. If you control any upstream that can emit a crafted status line, you can poison the response queue so later responses are mis-attributed to other clients. Detection: look for Node acting as a forwarding/response proxy and fuzz the status line with `HTTP/1.1 200 OK\r` (no LF). [3648681](https://hackerone.com/reports/3648681).

### 0.CL desync (front-end sees no body, back-end reads Content-Length)

The front-end concludes the request has zero body (ends at the headers) while the back-end honors a `Content-Length` and keeps reading — so the bytes the front-end treats as a *new* request are consumed by the back-end as the first request's body, and your smuggled request line surfaces on the next victim's connection. Lets an attacker control other users' requests (→ DoS, request hijack). Pair with the timing-split confirmation. [3589269](https://hackerone.com/reports/3589269).

### CDN config-layer CRLF injection (edge→origin smuggling)

Distinct from client-sent malformed requests: abuse a CDN's own header-rewrite feature to inject CR/LF/arbitrary headers into the request the edge forwards to origin — the smuggled bytes are opaque to the WAF because they originate from a trusted edge rewrite.
- **Cloudflare Origin Rules `host_header`** — newlines in the `host_header` action parameter were not validated, letting an attacker inject arbitrary headers / smuggle a request edge→origin and reach internal origin servers. Mitigation noted: verify the Cloudflare Access `Authorization` JWT at origin. [1575912](https://hackerone.com/reports/1575912) ($3100).
- **Cloudflare Transform Rules `concat()` hex escapes** — hexadecimal-escaped characters in `concat()` let an attacker manufacture control characters in rewritten headers → request smuggling, viewing internal origin content. [1478633](https://hackerone.com/reports/1478633) ($6000).

Takeaway: when the target is CDN-fronted and you can influence any edge rule / header transform (customer-config, open redirect of a rule param, etc.), test CR/LF/hex injection into rewritten headers — not just the raw socket.

### Pause-based desync (Apache HTTPD)

Apache HTTP Server ≤ 2.4.52 failed to close the inbound connection after an error while discarding a request body. Send a request that triggers that error path but leave the body incomplete / hold the connection; because the socket is reused instead of closed, the leftover bytes desync onto the next request. Timing is the trigger, so confirm with the delay technique and never escalate to DoS. Fixed in 2.4.53. [1667974](https://hackerone.com/reports/1667974) ($4000).

---

## Techniques From Researcher Blogs

Generalizable desync/confusion primitives distilled from long-form research. Each is an actionable method, not a transcription.

### Client-side desync (CSD) — browser-triggered, no malformed request
Source: [PortSwigger "Browser-Powered Desync Attacks"](https://portswigger.net/research/browser-powered-desync-attacks).
A CSD needs two properties: (1) the server **ignores the request's Content-Length** on some endpoint, and (2) the request is reproducible cross-domain from a browser (`fetch` POST). No header obfuscation required — the victim's own browser issues the poisoning request, so it works with zero attacker-in-path and reaches single-server sites that have no front-end proxy at all.

- **Candidate endpoints** (servers that commonly drop the body): `/favicon.ico`, other static files, server-level redirects, and error pages (trigger with an over-long URL or a path like `/%2e%2e`).
- **HTTP/2 filter FIRST:** browsers prefer H2 and CSD does not survive H2. Only viable when the client reaches the target over HTTP/1.1 — i.e. through an H1-only forward/corporate proxy or VPN, or an H1-only origin.
- **Detect:** POST a candidate with an inflated `Content-Length`; if the server answers without waiting for the body, it is a candidate. Confirm by sending two requests down ONE connection (Burp Repeater → "Send sequence over single connection") and checking the first body lands on the second response.
- **Confirm in a browser PoC** (DevTools → Network, enable the "Connection ID" column + Preserve log):
  ```javascript
  fetch('https://target/', {method:'POST', body:"GET /hopefully404 HTTP/1.1\r\nX: Y",
         mode:'no-cors', credentials:'include'}).then(()=>location='https://target/')
  ```
  Success = two rows share a Connection ID and the second is an unexpected 404.
- **Escalate:** *store* (exfil the victim's cookies/auth headers to a logging endpoint), *chain/pivot* (inject browser-forbidden headers to reach internal services), or *attack* (response-injection XSS via a HEAD gadget or a `Host: attacker` 301-redirect gadget that hijacks a JS import). Chains to `hunt-xss`, `hunt-ato`.

### Connection-state attacks (first-request validation / first-request routing)
Source: [PortSwigger "Browser-Powered Desync Attacks"](https://portswigger.net/research/browser-powered-desync-attacks).
When a front-end validates or routes on only the **first** request of a keep-alive connection, every later request on that socket inherits the first one's trust/route — no CL/TE desync needed.
- **First-request validation:** front-end checks `Host` only once. Send an allowed `Host` first, then a restricted/internal `Host` on the same connection → reach a vhost the edge should block.
- **First-request routing:** front-end picks the back-end from request #1's `Host`, then pins the socket. Send a legit `Host` first, then an attacker `Host` → the second request is served by a back-end it should never reach → feeds straight into `hunt-host-header` (reset poisoning) and `hunt-cache-poison`.
- **Detect:** HTTP Request Smuggler's "connection-state probe" option, or hand-send two requests on one socket with differing `Host` values and diff the responses.

### CL.0 — sharpen the hunt
Source: PortSwigger browser-powered research. CL.0 is the server-side twin of CSD (back-end ignores `Content-Length` → treats the body as the next request) and needs no browser. Same candidate set as CSD: static files, server-level redirects, error pages, `/favicon.ico`. Method: POST with an inflated CL; if the server ignores the body, send two requests on one connection and check whether request-1's trailing bytes are parsed as request-2. Pairs with the 0.CL case already documented above.

### Apache httpd Confusion → reach internal paths / split responses
Source: [Orange Tsai "Confusion Attacks"](https://blog.orange.tw/posts/2024-08-confusion-attacks-en/) (Apache ≤ 2.4.59, fixed 2.4.60).
Two Apache primitives yield smuggling-adjacent outcomes — reaching internal paths and controlling the response stream — without a classic CL/TE desync:
- **`r->filename` URL/path confusion (`%3F` truncation):** `mod_rewrite`/`mod_proxy` treat `r->filename` as a URL and truncate it at `?`/`%3F` *after* ACLs matched the literal path. The front-end ACL sees one path; the back-end (PHP-FPM, proxied handler) resolves a different file post-truncation. Probe a protected single-file path with an appended `%3F`+suffix: `GET /admin.php%3Fooo.php` — a `<Files "admin.php">` auth block does not match, but PHP-FPM still executes `admin.php`. This is a WAF/auth-proxy bypass by path confusion — the same effect smuggling buys for reaching gated routes. Pairs with `hunt-auth-bypass`.
- **Backend header-injection → response splitting / handler confusion (CVE-2023-38709, CVE-2024-38476):** if any CGI/backend reflects attacker input into the response status line or `Location`/`Content-Type`, Apache's 1996-era `ap_invoke_handler` turns a `200` + `Location:/…` into an internal redirect that honors an attacker-chosen `Content-Type` *as the handler name*. Generalizable signal: a backend you can coerce into emitting CR/LF or a crafted `Content-Type` in its response headers gives response-queue/handler desync — not merely "CRLF = XSS". Confirm by invoking a local-only handler (`Content-Type: server-status`) or `proxy:` for full SSRF.

### Request-queue poisoning — gadget selection
Source: [PortSwigger "HTTP Desync Attacks"](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn). Beyond the collector/reflection gadget above: a **storage** endpoint (profile bio, comment, saved-search) that *persists* the smuggled victim request is often better than a reflecting one — the victim's `Cookie`/`Authorization` and the front-end's injected `X-Forwarded-*`/internal auth headers get written as attacker-readable content, so you read them later instead of racing the response. Leaked internal headers (e.g. `X-Forwarded-Proto`, gateway/account-id headers) then bypass front-end auth directly against the back-end.

---

## Cutting-edge techniques (webhacklist.com corpus)

> Peer-voted top techniques and recent research. Fetch the URL when a technique looks directly applicable to a target.

### TE.0 HTTP Request Smuggling (2024, #3)
- **What:** a new smuggling variant where the front-end proxy ignores `Transfer-Encoding: chunked` entirely (treating it as zero-length), while the back-end honors it — the "TE.0" desync
- **When to use:** target sits behind a reverse proxy / CDN (especially Google Cloud) — test whenever you see a multi-tier HTTP stack
- **Key insight:** unlike CL.TE or TE.CL, the front-end doesn't parse TE at all — it forwards the body as-is based on Content-Length (or zero), while the back-end treats it as chunked. Send `Transfer-Encoding: chunked` + a chunked body; if the proxy forwards without consuming chunks, the leftover bytes become the next request on the back-end connection
- URL: https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/

### HTTP/2 CONNECT method smuggling (2025, #9)
- **What:** abuse the HTTP/2 CONNECT method to create a tunnel through a proxy and smuggle requests that bypass front-end routing/ACLs
- **When to use:** target accepts HTTP/2 and sits behind a proxy that supports CONNECT — test on any HTTP/2 endpoint where you need to reach internal services
- **Key insight:** HTTP/2 CONNECT creates a bidirectional stream; if the proxy forwards CONNECT but the back-end interprets the tunnel data as new HTTP requests, you can reach internal endpoints or bypass path-based ACLs — the proxy sees a tunnel, the back-end sees a new request
- URL: https://blog.flomb.net/posts/http2connect/

### Parser Differentials: interpretation as vulnerability (2025, #10)
- **What:** systematic framework for finding smuggling via parser differentials — how different HTTP implementations disagree on parsing the same bytes
- **When to use:** any multi-tier HTTP stack — use as a methodology guide when probing for smuggling
- **Key insight:** every HTTP implementation makes subtly different choices about whitespace, line endings, header folding, chunk extensions, and field delimiters — systematically test each ambiguity point rather than trying known payloads; the differential IS the vulnerability class
- URL: https://youtu.be/Dq_KVLXzxH8

### HTTP/1.1 must die: the desync endgame (2025)
- **What:** James Kettle's latest research on closing out HTTP/1.1 smuggling classes — new techniques and the argument for deprecating HTTP/1.1 entirely
- **When to use:** reference for the latest smuggling primitives and bypasses against patched stacks
- **Key insight:** even with all known fixes applied, HTTP/1.1's ambiguous grammar guarantees new desync variants will keep appearing; the research documents the latest bypass techniques against "fixed" implementations
- URL: https://portswigger.net/research/http1-must-die

### Funky chunks: ambiguous chunk line terminators (2025)
- **What:** exploit parsing differences in how servers handle chunk-size line terminators — `\r\n` vs `\n` vs trailing spaces vs chunk extensions
- **When to use:** when standard CL.TE / TE.CL payloads are patched — try variant chunk terminators to find parsers that still disagree
- **Key insight:** some servers accept `\n` alone as a chunk terminator while others require `\r\n`; injecting a bare `\n` in the chunk-size line creates a desync where one parser sees the chunk boundary and the other doesn't — also test spaces after the chunk size and non-standard chunk extensions
- URL: https://w4ke.info/2025/06/18/funky-chunks.html

### Single-Packet Shovel: desync-powered request tunnelling (2025)
- **What:** combine single-packet attack timing (HTTP/2 first-byte sync) with CL.0/TE.0 desync to achieve reliable request tunnelling through proxies
- **When to use:** you have a desync but it's unreliable due to timing — use single-packet technique to synchronize the attack
- **Key insight:** send the smuggled prefix and the victim's request in a single TCP packet (or HTTP/2 frame) to eliminate network jitter; the proxy processes them as one unit, but the back-end splits them — this makes previously-timing-dependent smuggling attacks deterministic
- URL: https://www.assured.se/posts/the-single-packet-shovel-desync-powered-request-tunnelling

### HTTP Trailer parsing discrepancies (2025)
- **What:** exploit differences in how servers handle HTTP trailers (headers sent after the chunked body) — some servers process trailer fields as regular headers, others ignore them
- **When to use:** target uses chunked encoding and you need another desync vector — trailers are rarely tested
- **Key insight:** send `Transfer-Encoding: chunked` with trailer fields like `Transfer-Encoding: chunked` or `Content-Length: X` in the trailer section; if the back-end processes trailers as headers for the NEXT request, you get a novel desync that WAFs don't inspect
- URL: https://www.sebsrt.xyz/blog/trailing-danger/

### Syntax confusion: exploiting ambiguous parsing (2025)
- **What:** systematic exploitation of syntax ambiguity across protocols and parsers — URL, HTTP, and content-type boundaries where interpretation diverges
- **When to use:** when you need to bypass WAF/security middleware — find where the security layer and the application parse the same syntax differently
- **Key insight:** the "minefield between syntaxes" — every boundary between two parsers (URL parser → HTTP parser → application parser) is a potential confusion point; test each transition with ambiguous characters that one parser consumes and another doesn't
- URL: https://www.yeswehack.com/learn-bug-bounty/syntax-confusion-ambiguous-parsing-exploits

### HTTP/2 CONTINUATION Flood (2024)
- **What:** denial-of-service via flooding HTTP/2 CONTINUATION frames — some servers allocate unbounded memory for header reassembly
- **When to use:** HTTP/2 endpoint — while primarily DoS, the memory exhaustion can also destabilize smuggling-adjacent parsing
- **Key insight:** HTTP/2 allows HEADERS to be split across CONTINUATION frames with no size limit; send thousands of CONTINUATION frames without END_HEADERS — servers that buffer the entire header block exhaust memory and crash; affects Apache, Node.js, Go stdlib, and more
- URL: https://nowotarski.info/http2-continuation-flood-technical-details/

### CL.0 smuggling as a covert C2 channel (2025)
- **What:** repurpose CL.0 desync not for attack but as a stealthy command-and-control channel — hide C2 traffic inside legitimate-looking HTTP connections
- **When to use:** understanding this technique helps detect advanced smuggling abuse and informs defensive testing
- **Key insight:** CL.0 lets you append arbitrary bytes after the body that the front-end ignores but the back-end processes — this creates a side channel invisible to WAFs and logging that inspect only the front-end's view of the request
- URL: https://blog.malicious.group/the-quiet-side-channel-smuggling-with-cl-0-for-c2/
