# /hunt — End-to-End Bug Bounty Framework Knowledge Base

## What Is /hunt

A complete, automated bug bounty hunting framework with **79 scripts**, **90+ hunt skills**, and a full pipeline from **recon → surface mapping → offline analysis → vulnerability hunting → exploit chaining → reporting**. Built in Node.js (ESM) with zero npm dependencies (except acorn for AST parsing + Playwright for fallback browser automation). Uses Claude Code as the AI agent layer and Interceptor CLI for browser automation. Two major subsystems:

1. **The Hunt Pipeline** — end-to-end vulnerability hunting workflow driven by AI specialist agents (local)
2. **The Recon Monitor** — continuous subdomain monitoring deployed on EC2

---

## Complete Script Inventory (79 .mjs files)

### Pipeline Orchestration
| Script | Purpose |
|--------|---------|
| `pipeline.mjs` | **THE FRONT DOOR** — single command that runs the entire flow: recon → queue → hunt per target. Stops at agent boundaries, fully resumable. Modes: wide scope (recon) or fixed list (direct) |
| `hunt.mjs` | Full agent pipeline on a single target |
| `hunt-batch.mjs` | Batch triage: ingest deep-discovery hosts, cheap script-only triage, rank by "juice", output top hosts |
| `hunt-queue.mjs` | Queue management: pending/in-progress/done targets |
| `hunt-status.mjs` | Pipeline status reporter |
| `dispatch.mjs` | **Stage 4** — dedup, coverage grid, optional canary probe, route to 30+ specialists |
| `rollup.mjs` | Engagement report: cross-host dedup of confirmed findings → REPORT.md |
| `next-specialists.mjs` | Decides which specialist agents to spawn next |
| `merge-findings.mjs` | Merges findings from multiple specialists |

### Surface Mapping & Crawling
| Script | Purpose |
|--------|---------|
| `surface-mapper.mjs` | **Unified Surface Mapper** — auth-aware multi-pass (anon/user/admin) using Interceptor. Real Chrome, BFS crawl, forms/XHR/JS, tag taxonomy |
| `spider-map.mjs` | BFS spider v5 — simpler Interceptor crawler, writes app-map.json |
| `http-crawl.mjs` | HTTP-based crawler (no browser) for quick triage |
| `crawl-compare.mjs` | Compare crawl results between roles |
| `crawl-playwright.mjs` | Alternative Playwright-based crawler |
| `crawl-pool.mjs` | Pooled crawling for multiple targets |
| `js-collect.mjs` | JS Discovery — captures ALL JavaScript (inline, external, lazy chunks) with browser cookies |
| `js-diff.mjs` | Diff JS files between versions to find new endpoints/secrets |

### Analysis & Intelligence
| Script | Purpose |
|--------|---------|
| `analyze.mjs` | **Stage 3** — offline mining of surface dump WITHOUT touching live site: OpenAPI/GraphQL specs, JS endpoints/secrets/DOM sinks, traffic response mining (reflections, stack traces, JWTs), cookie flags, HTML comments, wayback params. Uses acorn AST parser. → enriched surface-map.json + analysis.json + targets.json |
| `feature-cluster.mjs` | Clusters features for comprehension agent. Scores by business value (auth/ATO=4, money=4, PII=3) |
| `build-access-matrix.mjs` | Cross-role access control test plan: vertical, lateral, horizontal/IDOR |
| `surface-diff.mjs` | Diffs surface maps between roles for access control gaps |
| `build-chains.mjs` | Exploit-chain prep: matches confirmed findings against 10 chain patterns |

### Authentication & Sessions
| Script | Purpose |
|--------|---------|
| `session.mjs` | Shared helpers for captured sessions (Playwright storage_state format) |
| `validate-creds.mjs` | Pre-flight credential validation (form login + interactive modes) |
| `auto-login.mjs` | Automated login via Interceptor |
| `login-briefing.mjs` | Generates login briefing for hunt-login agent |
| `register-briefing.mjs` | Generates registration briefing for hunt-register agent |
| `authed-check.mjs` | Verifies authenticated session is working |
| `recon-roles.mjs` | Per-role reconnaissance coordination |

### WAF & Security
| Script | Purpose |
|--------|---------|
| `waf.mjs` | WAF fingerprinting (9 vendors) + block detection + exponential backoff |
| `check-waf-saturation.mjs` | Checks if WAF is rate-limiting/blocking |
| `scopefile.mjs` | Scope file parser (scope.md / .txt), eTLD+1 aware |

### EC2 Recon (deep-discovery pipeline)
| Script | Purpose |
|--------|---------|
| `ec2-recon.mjs` | EC2 recon node lifecycle + orchestration (SEPARATE instance from monitoring) |
| `recon-feed.mjs` | Continuous recon→hunt bridge: launches EC2 recon, pulls results into hunt queue as they arrive |
| `probe-live.mjs` | Liveness probing of discovered hosts |
| `passive-dns.mjs` | Passive DNS enumeration (SecurityTrails, VirusTotal, Shodan) |
| `dns-brute.mjs` | DNS brute-forcing |
| `dns-chain.mjs` | DNS chain resolution |
| `dnssec-walk.mjs` | DNSSEC zone walking |
| `asn-enum.mjs` | ASN enumeration |
| `search-dork.mjs` | Search engine dorking |
| `csp-mine.mjs` | CSP header mining |
| `favicon-hunt.mjs` | Favicon hash hunting |
| `cloud-range.mjs` | Cloud IP range enumeration |
| `cloud-enum.mjs` | Cloud resource enumeration |
| `acquisitions.mjs` | Company acquisition lookup |
| `wayback-mine.mjs` | Wayback Machine mining |
| `github-dork.mjs` | GitHub code dorking |
| `api-discover.mjs` | API endpoint discovery |
| `param-discover.mjs` | Parameter discovery |
| `port-scan.mjs` | Port scanning |
| `vhost-discover.mjs` | Virtual host discovery |
| `deep-enrich.mjs` | Deep enrichment of discovered hosts |

### Testing & Validation
| Script | Purpose |
|--------|---------|
| `send-as.mjs` | Send HTTP requests as a specific role |
| `send-as-browser.mjs` | Send requests through real browser as a role |
| `validate-findings.mjs` | Independent finding revalidation |
| `checklist.mjs` | Checklist parsing (shared library) |
| `checklist-verify.mjs` | Verify checklist completion — pipeline gate |

### Reporting
| Script | Purpose |
|--------|---------|
| `write-reports.mjs` | Per-finding write-up generation |
| `render-report.mjs` | Report rendering |
| `render-burp.mjs` | Burp-format report rendering |
| `capture-burp.mjs` | Burp Suite evidence capture |
| `capture-evidence.mjs` | Screenshot/evidence capture |
| `report-quality-gate.mjs` | Report quality validation |

### Mobile
| Script | Purpose |
|--------|---------|
| `apk-scan.mjs` | 8-stage Android APK static analysis (818 lines) |
| `mobile-corpus.mjs` | HackerOne mobile report corpus builder |

### EC2 Monitoring (continuous subdomain surveillance)
| Script | Purpose |
|--------|---------|
| `continuous-recon.mjs` | Daily subdomain enumeration engine (1515 lines) |
| `weekly-recon.mjs` | 11 deep weekly recon tasks (1299 lines) |
| `certstream-monitor.mjs` | Real-time CT log monitor (346 lines) |
| `report-server.mjs` | HTTP + Telegram bot (700+ lines) |
| `ec2-monitor.mjs` | EC2 monitoring lifecycle management |
| `generate-watchlist.mjs` | programs.json builder from bounty-targets-data |
| `extract-trackers.mjs` | Analytics tracker extraction |

### Infrastructure & Utilities
| Script | Purpose |
|--------|---------|
| `install.mjs` | Framework installation |
| `telemetry.mjs` | Pipeline telemetry/logging |
| `test.mjs` | Test runner |
| `scrape-blogs.mjs` | Research blog scraper (offline corpus for skill training) |

---

## SYSTEM 1: The Hunt Pipeline (End-to-End Vuln Hunting)

### Full Pipeline Flow

```
/hunt <engagement-dir> [auto]
  │
  ├── Step 0: CREDENTIAL BOOTSTRAP
  │   validate-creds.mjs → needs registration? → hunt-register agent
  │                      → needs capture (OTP/SSO)? → hunt-login agent
  │
  ├── Step 1: RECON (if wildcard scope)
  │   ec2-recon.mjs → deep-discovery.sh on EC2 (20 recon scripts)
  │   recon-feed.mjs → continuously pulls results → hunt-queue
  │   (testing starts on FIRST batch while recon keeps running)
  │
  ├── Step 2: PER-TARGET PIPELINE (for each live host)
  │   │
  │   ├── STAGE 1: SCOPE (scopefile.mjs)
  │   │   Parse scope.md → in/out patterns, hosts, excludes
  │   │
  │   ├── STAGE 2: SURFACE MAP (surface-mapper.mjs, multi-role)
  │   │   Interceptor/Chrome crawl: anon → user → admin
  │   │   → surface-map.json + js/ + pages/ + traffic.json + storage.json
  │   │
  │   ├── STAGE 3: ANALYZE (analyze.mjs, offline)
  │   │   Mine OpenAPI/GraphQL specs, JS AST (acorn), traffic responses
  │   │   → enriched surface-map.json + analysis.json + targets.json
  │   │
  │   ├── STAGE 4: DISPATCH (dispatch.mjs)
  │   │   Dedup → coverage grid → optional canary probes → route to specialists
  │   │   → jobs/hunt-*.json + ledger.json
  │   │
  │   ├── STAGE 5: ROLE DIFF (surface-diff.mjs)
  │   │   Compare per-role surfaces → access-control-candidates.json
  │   │
  │   ├── STAGE 6: ACCESS MATRIX (build-access-matrix.mjs)
  │   │   Vertical/lateral/IDOR test plan → access-matrix.json
  │   │
  │   ├── [AGENT BOUNDARY: COMPREHEND]
  │   │   feature-cluster.mjs → features/feature-model.json
  │   │   hunt-comprehend agent → abuse-case analysis
  │   │
  │   ├── [AGENT BOUNDARY: SPECIALISTS] (60+ hunt-* skills, parallel)
  │   │   hunt-xss, hunt-sqli, hunt-idor, hunt-rce, etc.
  │   │   → confirmed findings per specialist
  │   │
  │   ├── [AGENT BOUNDARY: REVALIDATE]
  │   │   validate-findings.mjs → independent re-test
  │   │
  │   ├── [AGENT BOUNDARY: CHAINS]
  │   │   build-chains.mjs → 10 chain patterns → briefing
  │   │   hunt-chain agent → exploit chains
  │   │
  │   └── [AGENT BOUNDARY: REPORT]
  │       write-reports.mjs → per-finding write-ups
  │       capture-evidence.mjs → screenshots + Burp evidence
  │       report-quality-gate.mjs → quality check
  │
  └── rollup.mjs → REPORT.md + REPORT.json (cross-host deduplicated)
```

### Stage 1: Scope Definition (`scopefile.mjs`, 58 lines)

**Purpose:** Parse scope from either a plain `.txt` or a structured `scope.md` file.

**Exports:**
- `readPatterns(file)` — in/out scope patterns (`!` = exclude)
- `readHosts(file)` — fixed host list
- `readExcludes(file)` — vuln classes the program excludes (pipeline skips these)
- `baseDomain(host)` — registrable domain (eTLD+1) with 44 multi-level suffix entries (co.uk, co.il, com.au, etc.)

**scope.md format:**
```markdown
```scope
*.target.com
!out-of-scope.target.com
```

```hosts
https://app.target.com/
api.target.com
```

```exclude
hunt-clickjacking
hunt-dos
```
```

### Stage 2: Surface Mapping (`surface-mapper.mjs`, ~670 lines)

**Purpose:** THE core crawler. Drives a real signed-in Chrome browser via Interceptor CLI. One crawl pass that does BOTH surface discovery AND JavaScript collection.

**Key capabilities:**
- **Auth-aware multi-pass:** `ROLE=anon|user|admin` — runs separate crawls per role
- **Session management:** Captured sessions (`session.mjs`) for non-scriptable logins (SSO/MFA/passwordless), OR automated form login from `creds.env`
- **Anon session clearing:** Per-cookie deletion (not bulk clear), validates no auth cookies survived
- **BFS crawl:** MAX_PAGES(50), MAX_DEPTH(4), MAX_CLICKS(40), SCROLLS(2)
- **Click-all:** Clicks every interactive element EXCEPT delete/logout (safety gates), notes skipped controls
- **Tag taxonomy:** Classifies every parameter and path segment into vuln classes:
  - PARAM_RULES: takes-a-url → ssrf/open-redirect, object-reference → idor, reflected-input → xss, file-path → lfi, command-ish → rce, db-query → sqli, biz-logic → business-logic
  - PATH_RULES: admin-area → access-control, auth-flow → auth-bypass, pw-reset → ato, graphql, api → shadow-api
  - FIELD_TYPE_RULES: password → auth-bypass, file → file-upload
- **JS collection:** PerformanceObserver + script enumeration → download all external + inline JS → source map detection → parallel download (6 concurrent)
- **Well-known files:** robots.txt, sitemap.xml, security.txt, swagger.json, openapi.json, .git/config, .env
- **GraphQL introspection:** POST introspection query to common endpoints
- **Wayback Machine:** CDX API for historical URLs
- **Tracking filter:** Drops analytics params (utm_, ga_, fbclid, etc.) and ad/analytics hosts (30+ patterns)
- **MAP_ALL mode:** Maps cross-origin API calls (integrations, payment vendors) — doesn't navigate to them
- **HOST_DENY:** scope.md `!` lines enforced — denied hosts never navigated or mapped
- **Cert bypass:** OS-level Chrome cert interstitial bypass (Win32 SendKeys)
- **WAF awareness:** Via `waf.mjs` — detects and backs off

**Outputs (all in `out/<host>/`):**
- `surface-map.json` — master index: surfaces[], notes[], pages[], javascript, specs, stats
- `pages/*.html` — full raw HTML of each crawled page
- `js/*.js` + `maps/*.map` — all JavaScript + source maps
- `specs/` — well-known files, OpenAPI specs, GraphQL schemas
- `urls.txt` — every URL seen
- `traffic.json` — raw network traffic
- `storage.json` — cookies + localStorage/sessionStorage
- `wayback.txt` — historical Wayback URLs

**Depends on:** `scopefile.mjs`, `session.mjs`, `waf.mjs`

### Stage 2 (alt): Spider Map (`spider-map.mjs`, ~344 lines)

Older/simpler spider that writes `app-map.json`. Same tag taxonomy but less thorough — no JS collection, no multi-role, no auth management. `surface-mapper.mjs` is the current version.

### Stage 3: Offline Analysis (`analyze.mjs`)

**Purpose:** THE INTELLIGENCE LAYER. Mines everything in a surface dump **WITHOUT touching the live site**. Runs entirely on saved files from Stage 2.

**What it mines:**
- **OpenAPI/GraphQL specs** — parses swagger.json, openapi.json, GraphQL schemas from `specs/` dir → extracts all endpoints, params, auth requirements
- **JavaScript AST analysis** — uses acorn parser on all `js/*.js` files → extracts: API endpoints, hardcoded secrets, DOM sinks (innerHTML, eval, document.write), outdated libraries, internal URLs
- **Source map mining** — if `maps/*.map` exist, mines original source code for secrets and endpoints
- **Traffic response mining** — analyzes `traffic.json` for: reflected parameters, stack traces, JWTs in responses, error messages, debug info
- **Cookie security flags** — checks httpOnly, secure, sameSite from `storage.json`
- **HTML comments** — scans `pages/*.html` for developer comments containing secrets, TODOs, internal URLs
- **Wayback Machine params** — extracts historical parameters from `wayback.txt`
- **Backup file probing** — checks for common backup extensions

**Outputs:** enriched `surface-map.json` + `analysis.json` + `targets.json` (prioritized attack target list)

### Stage 4: Dispatch (`dispatch.mjs`, ~332 lines)

**Purpose:** The ROUTER. Reads surface-map + analyzer output, deduplicates, builds a coverage grid, optionally probes with canaries, and routes work to 60+ hunt-* specialists.

**4-phase process:**
1. **DEDUP by template** — collapse `/users/1,2,3…` → `/users/{id}` (one unit)
2. **COVERAGE grid** — every param gets its name-tags ∪ core injection set (sqli, xss, ssti, lfi, rce, ssrf, open-redirect). Off-host targets are inspect-only.
3. **PHASE A: PROBE** (opt-in, `PROBE=1 AUTHORIZED=1`) — fire benign canaries: `'` (SQLi), `<x9z83img>` (XSS), `${7*7}`/`{{7*7}}` (SSTI), `../../etc/passwd` (LFI), redirect (open-redirect). Re-tag by observed behavior.
4. **PHASE B: ROUTE** — emit ranked per-specialist job bundles

**Additional input sources:**
- `features/feature-model.json` → abuse-case jobs
- `mobile-surface.json` → mobile client jobs (Android/iOS)
- `access-matrix.json` → forced-browse/vertical/lateral/IDOR jobs
- `access-control-candidates.json` → surface-diff cross-role tests

**30+ specialist mappings** including: sqli, xss, ssti, lfi, rce, ssrf, open-redirect, idor, access-control, auth-bypass, brute-force, graphql, shadow-api, cors, xxe, business-logic, source-leak, jwt-crypto, session, clickjacking, cloud-misconfig, android-client, ios-client, mobile-backend, xs-leak, tls-crypto, dos, llm-injection, mcp-exploit, prompt-injection

**Outputs:**
- `jobs/<specialist>.json` — per-specialist job bundles (ranked by score)
- `ledger.json` — coverage audit trail

### Stage 4: Role Diff (`surface-diff.mjs`, ~164 lines)

**Purpose:** Compare per-role surface maps to find the authentication boundary.

**Process:**
- Load `roles/<role>/surface-map.json` for each role
- Only count a surface as "seen" if traffic had 2xx (not 302/401/403)
- Classify each endpoint: public / authed-common / role-gated
- Emit cross-role candidates: endpoint seen by higher role but NOT lower → test for privilege escalation

**Privilege ranking:** Built-in defaults (anon=0, user=1, staff=2, admin=3, superadmin=4) + customizable via `ROLE_ORDER` env var

**Outputs:**
- `surface-diff.json` — full diff with per-endpoint role visibility
- `surface-diff.md` — human-readable summary
- `access-control-candidates.json` — ready for dispatch

### Stage 5: Access Matrix (`build-access-matrix.mjs`, ~250 lines)

**Purpose:** Build the cross-role access-control test plan from actual traffic.

**Three test families:**
1. **VERTICAL (forced-browse):** endpoint higher role hit but lower didn't → replay as lower
2. **LATERAL:** endpoint one role hit but same-ranked role didn't
3. **HORIZONTAL (IDOR):** request with object ID owned by role A → replay as role B keeping the ID
   - Plus: same-role IDOR by enumeration (id±1, id±2, neighbor IDs)
   - Response-differs: both roles got 2xx but body size differs by >20% → data leakage

**Safety:**
- Destructive verbs (DELETE, POST with /delete) get throwaway ID substitution
- Reads are safe to replay with real IDs
- Scope-locked: drops noise domains (analytics, CDN, etc.)

**Outputs:**
- `access-matrix.json` — full replay plan with id pool, role pairs, expectations

### Stage 6: Hunt Specialists (60+ AI Agent Skills)

Each `hunt-*` skill is a Claude Code skill that:
1. Reads its `jobs/<specialist>.json`
2. Tests each job against the live target (with authorization)
3. Uses appropriate techniques (injection, replay, manipulation)
4. Confirms or refutes each finding
5. Writes a report

**Full specialist list (from skills):**
```
hunt-access-control     hunt-android-client     hunt-api-misconfig
hunt-aspnet             hunt-ato                hunt-auth-bypass
hunt-brute-force        hunt-business-logic     hunt-cache-poison
hunt-captcha-bypass     hunt-cicd               hunt-clickjacking
hunt-cloud-misconfig    hunt-cors               hunt-csrf
hunt-deserialization    hunt-dom                hunt-exceptional-conditions
hunt-file-upload        hunt-fintech-graphql    hunt-forgot-password
hunt-graphql            hunt-grpc               hunt-host-header
hunt-html-injection     hunt-http-smuggling     hunt-idor
hunt-ios-client         hunt-jwt-crypto         hunt-k8s
hunt-laravel            hunt-ldap               hunt-lfi
hunt-llm-ai             hunt-mfa-bypass         hunt-misc
hunt-mobile-backend     hunt-nextjs             hunt-nodejs
hunt-nosqli             hunt-ntlm-info          hunt-oauth
hunt-open-redirect      hunt-prototype-pollution hunt-race-condition
hunt-rag-vector         hunt-rce                hunt-report
hunt-revalidate         hunt-saml               hunt-session
hunt-shadow-api         hunt-sharepoint         hunt-source-leak
hunt-spa-api            hunt-springboot         hunt-sqli
hunt-ssrf               hunt-ssti               hunt-subdomain
hunt-tls-network        hunt-websocket          hunt-xss
hunt-xxe
```

### Stage 7: Rollup (`rollup.mjs`, ~88 lines)

**Purpose:** Aggregate all targets' confirmed findings into one ranked, cross-host-deduped report.

**Process:**
- Reads `out/<target>/report.json` for every target
- Cross-host dedup: same method+class+path+param+title = one systemic issue
- Severity ranking: critical > high > medium > low > info
- Lists affected hosts per finding

**Outputs:**
- `out/REPORT.md` — submission-ready report
- `out/REPORT.json` — machine-readable

### Batch Mode (`hunt-batch.mjs`, ~113 lines)

**Purpose:** Turn a large subdomain set into a ranked, budget-aware hunt. Triage many hosts cheaply (scripts only, ~0 tokens), then spend agent tokens on the top ones.

**Input:** deep-discovery `deep-final/` dir (admin-hosts, api-hosts, dev-hosts, live-real) or a plain hosts file

**Process per host:** http-crawl → analyze → dispatch → score "juice" (weighted by vuln class + host type)

**Output:** `batch.json` + `batch-report.md` — ranked host list with `node core/hunt.mjs "https://<host>/"` commands

---

### Recon-to-Hunt Bridge (`recon-feed.mjs`, ~229 lines)

**Purpose:** CRITICAL BRIDGE between EC2 recon and local hunting. Launches deep-discovery on a **separate EC2 recon instance** (i-YOURRECONINSTANCE, different from the monitoring instance) and continuously pulls partial results into the hunt queue — so testing starts on the FIRST batch of live hosts while enumeration keeps running.

**Flow:**
```
t+0m:  Recon launched on EC2 (deep-discovery.sh)
t+2m:  First pull (fast passive enum: subfinder + crt.sh)
t+5m:  Subdomains arriving
t+10m: httpx done → live hosts → hunt queue filling → HUNTING CAN START
t+20m: Permutation + expansion done → more hosts
t+40m: Enrichment done → .DONE → EC2 stopped
```

**EC2 Recon Instance** uploads 20 scripts including: passive-dns, dns-brute, dns-chain, dnssec-walk, asn-enum, search-dork, csp-mine, favicon-hunt, cloud-range, cloud-enum, acquisitions, wayback-mine, github-dork, api-discover, param-discover, port-scan, vhost-discover, deep-enrich

**Adaptive pull interval:** First 10min → 2min, enrichment stage → 5min, else → configured interval. Safety: RECON_MAX_RUNTIME (4h default) → force stop.

---

### APK Static Analysis (`apk-scan.mjs`, ~818 lines)

**Purpose:** Single-command Android APK analysis pipeline with 8 stages.

**8-Stage Pipeline:**
1. **DECOMPILE** — jadx (3-level OOM fallback: full → no-res → 8g heap → baksmali) + apktool for manifest. Handles split APKs.
2. **FINGERPRINT** — Detects framework: native / React Native / Flutter / Xamarin / Cordova / Unity
3. **MANIFEST** — Parses AndroidManifest.xml: exported components, deep links, permissions, FileProvider paths, debuggable/allowBackup/cleartext flags
4. **TIERED GREP** — 3 tiers of regex patterns:
   - Tier 1 (~70% of finds): WebView (addJavascriptInterface, setAllowFileAccess, loadUrl, DSBridge), deep links (getIntent().getData()), IPC (Intent.parseUri, PendingIntent)
   - Tier 2: crypto (ECB, weak Random), RCE (Runtime.exec), path traversal, SQLi (rawQuery)
   - Tier 3: dynamic code loading, deserialization, AI/LLM patterns
5. **TRACE** — Sink-to-source tracing: checks if source is intent/deeplink/broadcast/network → marks exploitable
6. **FRAMEWORK-SPECIFIC** — RN bundle analysis, Unity metadata, Flutter libapp.so, Cordova www/ XSS
7. **SECRETS** — strings.xml, Firebase config, code-level (AKIA, sk_live_, AIza, ghp_), HMAC/signing keys
8. **VERIFY** (optional) — Firebase signup test + RTDB access, Google API key restriction check

**Outputs:** `mobile-surface.json` (feeds into dispatch), `findings.json`, `checklist.md`

---

## Supporting Scripts

### `session.mjs` (~83 lines)
Shared helpers for captured authenticated sessions. Loads Playwright `browser_storage_state` format from `out/_creds/session-<role>.json`. Exports: `loadSession`, `sessionHasCookies`, `cookieHeaderFor`, `cookiesFor`, `localStorageFor`, `primeJar`.

### `waf.mjs` (~46 lines)
WAF fingerprinting + block detection + polite backoff. Detects 9 vendors: Cloudflare, Akamai, AWS WAF/CloudFront, Imperva/Incapsula, Sucuri, F5 Big-IP, Fastly, Barracuda, FortiWeb. Block detection via status codes + body patterns. Exponential backoff with Retry-After header support.

### `validate-creds.mjs`
Validates credentials in creds.env before a hunt.

### `build-chains.mjs`
Builds attack chains from individual findings.

### `feature-cluster.mjs`
Clusters features for targeted testing.

### `js-collect.mjs`
Standalone JS collection from a target.

### `apk-scan.mjs`
Android APK static analysis → mobile-surface.json.

### `mobile-corpus.mjs`
Mobile app corpus management.

### `scrape-blogs.mjs`
Scrapes bug bounty blogs for technique research.

### `checklist-verify.mjs`
Verifies hunt checklist completion.

### `install.mjs`
Framework installation/setup.

### `telemetry.mjs`
Usage telemetry.

### `rollup.mjs`
Final engagement-level report generation.

---

## SYSTEM 2: The Recon Monitor (EC2 Continuous Monitoring)

### Overview
Deployed on EC2 t8i.small (2 vCPU, 2GB RAM). Monitors 173 programs (755 valid domains, 1.35M+ subdomains). 3 systemd services.

### Scripts
| Script | Purpose |
|--------|---------|
| `continuous-recon.mjs` (~1515 lines) | Daily subdomain enumeration: 5 sources × 755 domains (3 parallel), diff baselines, probe, alert, 5 post-cycle tasks, HTML report |
| `weekly-recon.mjs` (~1299 lines) | 11 deep tasks: Shodan, Favicon, Acquisitions, ASN, Reverse WHOIS, Cloud Buckets, DNS Records, Domain Expiry, DNSSEC Walk, Origin IP, Full Takeover |
| `certstream-monitor.mjs` (~346 lines) | Real-time CT log via WebSocket, batch every 5min |
| `report-server.mjs` (~700+ lines) | HTTP :3000 + Telegram bot (/status /progress /quick /subs /report /logs /stats) |
| `generate-watchlist.mjs` (~165 lines) | Builds programs.json from bounty-targets-data |
| `extract-trackers.mjs` (~197 lines) | Analytics ID extraction for reverse lookup |
| `ec2-monitor.mjs` (~215 lines) | Local CLI: start/stop/push/deploy/ssh/logs |
| `monitor-setup.sh` (~201 lines) | Bootstrap: Node, Go, recon tools, systemd services |

### Recon Pipeline Timeline
```
02:00 UTC (7:30 IST) — Daily cycle
  ├── Enumerate 755 domains × 5 sources (3 parallel) ........ ~2.5h
  ├── Probe new subs (dnsx + httpx) .......................... ~30min
  ├── Post-cycle: takeover, leaks, CSP, pastes, trackers .... ~1.5h
  ├── HTML report
  └── Total: ~4-5 hours

Fridays / first run:
  └── Weekly deep recon (11 tasks) ........................... ~12-20h

Always running:
  └── Certstream (real-time, batches every 5min)
```

---

## Data Flow Between Systems

```
RECON MONITOR (EC2)                    HUNT PIPELINE (Local)
━━━━━━━━━━━━━━━━━━━                    ━━━━━━━━━━━━━━━━━━━━
programs.json ─────────────────┐
  173 programs                 │
  755 domains                  ├──── generate-watchlist.mjs builds this
                               │
continuous-recon.mjs           │
  → baselines/*.txt            │     hunt-batch.mjs
  → Telegram alerts            │       reads deep-discovery results
  → HTML reports               │       → cheap triage per host
                               │       → ranked host list
weekly-recon.mjs               │
  → _shodan-assets.json        │     surface-mapper.mjs
  → _cloud-buckets.json        │       crawls top hosts per role
  → _origin-ips.json           │       → surface-map.json
  → _reverse-whois.json        │       → js/ maps/ specs/
                               │
certstream-monitor.mjs         │     dispatch.mjs
  → real-time new subs         │       routes to 60+ hunt-* agents
                               │
                               │     hunt-* specialists
                               │       → confirmed findings
                               │
                               │     rollup.mjs
                               │       → REPORT.md (submit to program)
```

---

## Tag Taxonomy (shared by spider-map + surface-mapper + dispatch)

| Signal | Parameter Pattern | Tags | Specialist(s) |
|--------|-------------------|------|---------------|
| takes-a-url | url, redirect, callback, dest, next, proxy, webhook, target, goto | ssrf, open-redirect | hunt-ssrf, hunt-open-redirect |
| object-reference | id, uid, userid, orderid, fileid, productid, cartid, tenantid | idor | hunt-idor |
| reflected-input | q, search, query, name, comment, message, title, content, body | xss-reflected | hunt-xss |
| file-path | file, path, page, include, template, doc, download, dir | lfi, path-traversal | hunt-lfi |
| command-ish | cmd, exec, run, command, ping, code, eval, shell | rce | hunt-rce |
| db-query-context | sort, orderby, column, filter, where, category, limit, offset | sqli | hunt-sqli |
| biz-logic | quantity, amount, price, discount, coupon, promo, credit, balance | business-logic | hunt-business-logic |
| admin-area | /admin, /manage, /console, /internal, /backend | access-control | hunt-access-control |
| auth-flow | /login, /signin, /account, /auth, /session | auth-bypass, brute-force | hunt-auth-bypass |
| pw-reset | /forgot, /reset, /recover, /password | ato, forgot-password | hunt-forgot-password |
| graphql | /graphql, /graphiql | graphql | hunt-graphql |
| api | /api, /rest, /v\d+, /swagger | shadow-api | hunt-shadow-api |
| password-field | type=password | auth-bypass, brute-force | hunt-auth-bypass |
| file-upload | type=file | file-upload | hunt-file-upload |

---

## WAF Detection (`waf.mjs`)

| Vendor | Detection Signals |
|--------|-------------------|
| Cloudflare | `server: cloudflare`, `cf-ray`, `__cf_bm` cookie |
| Akamai | `server: akamaighost`, `x-akamai-*` headers, `ak_bmsc` cookie |
| AWS WAF/CloudFront | `server: awselb/cloudfront`, `x-amz-cf-id`, `x-amzn-waf-action` |
| Imperva/Incapsula | `x-iinfo` header, `incap_ses` cookie |
| Sucuri | `server: sucuri`, `x-sucuri-id` |
| F5 Big-IP | `server: big-ip`, `TS*` cookie |
| Fastly | `x-served-by` / `via` containing fastly |
| Barracuda | `barra_counter` cookie |
| FortiWeb | `fortiwaf` / `cookiesession1` |

---

## Output Directory Structure

```
out/
├── <host>/
│   ├── surface-map.json         ← master surface index
│   ├── surface-map.raw.json     ← raw pre-analysis
│   ├── targets.json             ← normalized targets for dispatch
│   ├── analysis.json            ← analyzer output
│   ├── ledger.json              ← dispatch coverage audit
│   ├── surface-diff.json        ← role comparison
│   ├── surface-diff.md
│   ├── access-matrix.json       ← access control test plan
│   ├── access-control-candidates.json
│   ├── urls.txt                 ← all URLs seen
│   ├── traffic.json             ← raw network traffic
│   ├── storage.json             ← cookies + web storage
│   ├── wayback.txt              ← historical URLs
│   ├── roles/
│   │   ├── anon/                ← anonymous crawl pass
│   │   │   ├── surface-map.json
│   │   │   ├── traffic.json
│   │   │   ├── storage.json
│   │   │   ├── pages/*.html
│   │   │   ├── js/*.js
│   │   │   ├── maps/*.map
│   │   │   └── specs/
│   │   ├── user/                ← authenticated user pass
│   │   └── admin/               ← admin pass
│   ├── jobs/
│   │   ├── hunt-sqli.json
│   │   ├── hunt-xss.json
│   │   ├── hunt-idor.json
│   │   ├── hunt-access-control.json
│   │   └── ... (60+ specialists)
│   ├── features/
│   │   └── feature-model.json   ← comprehension agent output
│   ├── report.json              ← per-target findings
│   └── reports/                 ← per-finding write-ups
├── _creds/
│   ├── session-anon.json
│   ├── session-user.json
│   └── session-admin.json
├── batch.json                   ← batch triage results
├── batch-report.md
├── REPORT.md                    ← final engagement report
└── REPORT.json
```

---

## Environment Variables

| Variable | Used By | Default | Purpose |
|----------|---------|---------|---------|
| `INTERCEPTOR_BIN` | surface-mapper, spider-map | local install path | Interceptor CLI binary |
| `MAX_PAGES` | surface-mapper | 50 | Pages to crawl |
| `MAX_DEPTH` | surface-mapper | 4 | BFS crawl depth |
| `MAX_CLICKS` | surface-mapper | 40 | Clicks per page |
| `SCROLLS` | surface-mapper | 2 | Scroll-down passes per page |
| `DELAY_MS` | surface-mapper, dispatch | 500/300 | Delay between requests |
| `SCOPE` | surface-mapper | seed hostname | Comma-separated scope domains |
| `HOST_DENY` | surface-mapper | (none) | Denied hosts from scope.md |
| `MAP_ALL` | surface-mapper | 1 | Map cross-origin API calls |
| `ROLE` | surface-mapper | (none) | anon/user/admin/custom |
| `CLEAR_SESSION` | surface-mapper | 0 | Force anonymous session |
| `OUTROOT` | all | out | Output directory root |
| `TIMESTAMP` | surface-mapper | 0 | Timestamped output dirs |
| `KEEP` | surface-mapper | 0 | Don't wipe previous output |
| `PROBE` | dispatch | 0 | Enable active canary probing |
| `AUTHORIZED` | dispatch | 0 | Confirm authorized testing |
| `CONCURRENCY` | dispatch, hunt-batch | 4 | Parallel probe connections |
| `MAX_PROBES` | dispatch | 300 | Max params to probe |
| `HUNT_EXCLUDE` | dispatch | (none) | Skip specialists by name |
| `ROLE_ORDER` | surface-diff, access-matrix | built-in defaults | Custom privilege ranking |
| `INSECURE_TLS` | surface-mapper, dispatch, hunt-batch | 0 | Accept broken certs |
| `RECON_CONCURRENCY` | continuous-recon, weekly-recon | 3 | EC2 parallel domains |

---

## Key Design Decisions

1. **Zero npm deps** (except Playwright) — everything is Node.js built-ins. Reduces supply chain risk and deploy complexity.
2. **Interceptor-driven** — uses the real signed-in Chrome, not a headless browser. Sees the REAL page including SSO, MFA, WAF challenges.
3. **Tag taxonomy as the routing layer** — parameters are classified by NAME pattern, then dispatched to specialist agents. This means the framework catches vuln classes the tester didn't think to check.
4. **Multi-role diffing** — by crawling as anon/user/admin separately and comparing, it automatically finds the access control boundary. No manual mapping needed.
5. **PROBE → SELECTIVE-DEEP model** — cheap canaries triage the surface before expensive AI agents run. Budget-efficient.
6. **Safety gates** — delete/logout controls are never clicked. Destructive replays use throwaway IDs. Off-host targets are inspect-only. `AUTHORIZED=1` required for active testing.
7. **WAF-aware** — detects WAF vendor, backs off on blocks, never gets the IP banned.
8. **Cross-host dedup in rollup** — same bug on many subdomains (shared framework) becomes one finding listing all affected hosts.
9. **Ledger-tracked coverage** — every test is recorded in `ledger.json` (prior → coverage → CONFIRMED). Nothing tested twice, nothing missed.
10. **Recon-feed streaming** — testing starts on first batch of live hosts while EC2 recon keeps finding more. No waiting for full enumeration.

---

## Exploit Chain Patterns (`build-chains.mjs`)

| # | Pattern | Ingredients | Impact |
|---|---------|-------------|--------|
| 1 | redirect-oauth-ato | open-redirect + OAuth flow | Account takeover via redirect |
| 2 | ssrf-metadata | SSRF + cloud metadata endpoint | Cloud credential theft |
| 3 | xss-session | XSS (reflected/stored) + session cookie | Session hijacking |
| 4 | cors-exfil | CORS misconfiguration + sensitive data | Cross-origin data exfiltration |
| 5 | idor-ato | IDOR + password reset or email change | Account takeover via object reference |
| 6 | jwt-forge | JWT weakness + privileged endpoint | Privilege escalation |
| 7 | upload-rce | File upload bypass + execution context | Remote code execution |
| 8 | cache-mass | Cache poisoning + reflected input | Mass user compromise |
| 9 | hosthdr-reset | Host header injection + password reset | Account takeover via reset link |
| 10 | secret-access | Exposed secret/key + privileged API | Unauthorized access |

---

## Sample Output Data (brokencrystals.com test run)

**surface-map.json stats:** 5 pages crawled, 381 URLs seen, 177 surfaces found, 157 tagged. Sources: openapi (126), form (9), link (9), js (19), xhr (2), wayback (12). Specialist routing: hunt-rce (11), hunt-shadow-api (152), hunt-auth-bypass (40), hunt-xss (14), hunt-idor (6), hunt-lfi (8).

**targets.json:** 157 prioritized attack targets, each with method, url, path, param, tags (vuln classes), specialists, authState, examples, score.

**ledger.json:** 157 units tracked. Each: method, path, param, per-class status (prior → coverage → CONFIRMED). Evidence array with class, description, payload, HTTP status.

**jobs/hunt-xss.json:** 122 jobs sorted by score. Each: method, url, param, class (xss-reflected), basis (CONFIRMED/coverage/prior), evidence from probe phase.
