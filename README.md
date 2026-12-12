<div align="center">

<img src="docs/banner.svg" alt="Samuray — Hunt Framework" width="100%">

<br>

![Node](https://img.shields.io/badge/node-%E2%89%A520-5a9cf8?style=flat-square&logo=node.js&logoColor=white)
![Skills](https://img.shields.io/badge/skills-97-9b7cf0?style=flat-square)
![Commands](https://img.shields.io/badge/slash%20commands-8-9b7cf0?style=flat-square)
![Tests](https://img.shields.io/badge/tests-788%20passing-3fb950?style=flat-square)
![Scope](https://img.shields.io/badge/scope-enforced%20in%20code-da3633?style=flat-square)

**Recon → test every endpoint → revalidate → chain → report.**
One agent per vulnerability class · fully resumable · hands-off with `--auto`.

</div>

---

## What it is

An orchestration framework for **authorized** web, API and mobile security testing. It automates the
boring 80% of an engagement — recon, crawling, surface mapping, endpoint inventory, coverage
tracking, evidence capture, report scaffolding — and hands the remaining 20% to AI agents driven by
**97 vulnerability-class playbooks**.

It is built around one idea:

> **A finding is not a finding until something that did not find it has tried to kill it.**

Every claim passes an adversarial revalidation gate before it can reach a report. The specialist
that found a bug has a stake in it being real; the revalidator does not, and a dropped false
positive counts as a win for it.

<div align="center">
<img src="docs/flow.svg" alt="scope.md → recon → live gate → queue → specialists → revalidate → chain → report" width="100%">
</div>

---

## ⚠️ Before you run anything

This tool sends real traffic to real servers.

- **Only test what you are authorized to test** — a public programme's scope page, a signed pentest
  agreement, or your own infrastructure. Nothing else.
- **Scope is enforced in code, not by good intentions.** `net/scope-guard.mjs` runs as a pre-tool
  hook and blocks any request to a host your `scope.md` does not allow. If it blocks you, **fix
  `scope.md`** — never disable the guard. That guard is the line between a pentest and a crime.
- **Respect rate limits.** Many programmes publish a requests/second ceiling; honour it with
  `DELAY_MS` / `CONCURRENCY`. On some platforms a scanner sweep is itself a scope violation.
- The framework **never deletes anything** on a target and performs no destructive action. Keep it
  that way.
- Unauthorized testing is illegal in most jurisdictions. You are responsible for where you point it.

---

## Install

```bash
git clone https://github.com/dn0m1n8tor/samuray.git
cd samuray
npm install
npm test        # must print: ✓ PASS — 788 passed, 0 failed
```

If the suite does not pass, stop and fix that first — it is the only thing standing between you and
a silently broken pipeline.

<details>
<summary><b>Requirements</b> — what you need, and what is optional</summary>

<br>

| Requirement | Why | Needed? |
|---|---|---|
| **Node.js 20+** | the framework is ESM JavaScript | **required** (24.x tested) |
| `npm install` | 3 deps: `acorn`, `acorn-walk`, `playwright` | **required** |
| **Claude Code** | runs the agents that read the skills | **required** for the agent stages |
| `subfinder`, `httpx`, `dnsx`, `naabu` | subdomain enum + liveness probing | only for wide-scope recon |
| `bbot` | deeper passive enumeration | optional |
| Python 3 | evidence/redaction helpers | optional |
| `jadx`, `apktool` | Android static analysis | only for `/pentest-apk` |
| `frida`, `mitmproxy` | mobile dynamic capture | only for the dynamic rig |

Install the ProjectDiscovery tools from [projectdiscovery.io](https://github.com/projectdiscovery).
Without them, fixed-host-list mode still works fully — you only lose subdomain discovery.

</details>

---

## What you need to provide

The repo ships the engine. Everything below is an **input you supply**. The framework runs without
most of it — but it yields less, and in several cases it will not tell you that it is yielding less.

### 1 · Minimum to run at all

| You provide | How |
|---|---|
| **Node.js 20+** | 24.x is what the suite is tested on |
| **Dependencies** | `npm install` (3 packages) |
| **Claude Code** | runs the agent stages; the script stages work without it |
| **The skills + commands** | `node lib/install.mjs` — without them you have a crawler, not a hunt |
| **A `scope.md` per engagement** | the authorization boundary — copy `scope.md.example` |

### 2 · To get real recon yield

This is the tier that decides whether wide-scope recon finds thousands of hosts or dozens.

**Binaries** — the local pipeline shells out to `httpx`; the server-side scripts use the rest:

```
subfinder  httpx  dnsx  naabu  nuclei  katana  tlsx  asnmap  shuffledns
puredns  massdns  amass  bbot  subwiz  gowitness  ffuf  gau  waybackurls  anew  jq  notify
```

Get the ProjectDiscovery set from [projectdiscovery.io](https://github.com/projectdiscovery).
Without any of them, **fixed-host-list mode still works fully** — you only lose discovery.

**API keys** — put them in `creds.env`. These names are the ones the framework recognises:

```
SECURITYTRAILS_API_KEY   VIRUSTOTAL_API_KEY   SHODAN_API_KEY      CENSYS_API_ID
CENSYS_API_SECRET        CENSYS_API_KEY       FULLHUNT_API_KEY    BEVIGIL_API_KEY
ZOOMEYE_API_KEY          NETLAS_API_KEY       BINARYEDGE_API_KEY  INTELX_KEY
WHOISXML_KEY             PDCP_API_KEY         CHAOS_KEY           GITHUB_TOKEN
GITHUB_TOKENS            HUNTERIO_KEY         LEAKIX_API_KEY      URLSCAN_API_KEY
SPYSE_API_KEY
```

Free tiers of SecurityTrails, VirusTotal, Shodan, Chaos and a `GITHUB_TOKEN` already make a large
difference. The authoritative list is `RECON_KEY_NAMES` in `recon/ec2-box.mjs` — a key whose name
is not in that set is **not** synced to the recon server, so spell them exactly as above.

> [!CAUTION]
> **Missing keys fail silently.** With an empty key set, `subfinder` and `bbot` quietly fall back
> to free sources, return a smaller host list, and **exit 0**. Nothing errors and no warning is
> printed. The damage shows up only as "the target looks small", which you cannot falsify after
> the fact. If a wide-scope run returns a suspiciously thin set, check your keys before believing
> the result.

### 3 · For authenticated testing

Authenticated testing reaches IDOR, privilege escalation and business-logic flaws that
unauthenticated testing simply cannot. Copy `creds.env.example` to `creds.env` and fill in:

| Field | What it is |
|---|---|
| `ROLE_<name>=user:pass` | one line per role — two roles minimum for access-control work |
| `LOGIN_URL` | the login form |
| `USER_SEL` / `PASS_SEL` / `SUBMIT_SEL` | field selectors — omit to auto-detect |
| `SUCCESS` | proof login worked (URL fragment or a logged-in-only selector) |
| `AUTH_CHECK_URL` | an authed-only URL — **strongly recommended**; it is what catches a crawl that silently ran logged-out |
| `LOGIN_MODE` | `form` (default), or `code`/`otp`/`sso`/`mfa`/`magic` when login cannot be scripted |
| `EMAIL_BASE` | registration aliases become `<base>+<program>@…` |

For the passwordless modes an agent logs in once in a browser and reads the emailed code — that
needs a **mail connector** (Gmail MCP) wired into Claude Code.

### 4 · For browser automation, mobile, and submissions

| Need | You provide |
|---|---|
| Browser-driven crawl | `INTERCEPTOR_BIN` pointing at your automation binary (the shipped value is a placeholder) |
| Android (`/pentest-apk`) | `jadx`, `apktool`, `unzip`, and `adb` for a device |
| Mobile dynamic rig | `frida`, `objection`, `mitmproxy` — plus a rooted device or jailbroken phone |
| iOS static (`ipa-scan`) | an IPA. **An App Store IPA is FairPlay-encrypted** — strings come back sparse and "0 endpoints" is an artefact, not a result |
| Submission helpers | `BUGCROWD_HANDLE`, `HACKERONE_USERNAME`, `HACKERONE_API_TOKEN`, `INTIGRITI_API_KEY` |
| Wordlists | `SecLists` (2.6 GB) and `PayloadsAllTheThings` — clone separately |

### 5 · For the optional recon server

You bring your own EC2 box; `recon/ec2/ec2-setup.sh` provisions it in 7 steps — APT packages, Go,
the Go-based tools, build-from-source (`massdns`, `zdns`), pipx tools, wordlists + trusted
resolvers, and a BBOT `secrets.yml` generated from `~/.recon_keys`. Then set:

| Variable | Default | Needed for |
|---|---|---|
| `RECON_INSTANCE_ID` / `MONITOR_INSTANCE_ID` | `i-YOURRECONINSTANCE` placeholder | **required** — start/stop the box |
| `RECON_SSH_KEY` / `MONITOR_SSH_KEY` | `~/Downloads/recon.pem` | **required** — your own `.pem` |
| `RECON_AWS_PROFILE` / `MONITOR_AWS_PROFILE` | `recon` | a named AWS CLI profile |
| `RECON_AWS_REGION` / `MONITOR_AWS_REGION` | `us-east-2` | your region |
| `RECON_SSH_USER` / `MONITOR_SSH_USER` | `ubuntu` | the AMI's login user |
| `MONITOR_HOST`, `MONITOR_KEY` | placeholders | pulling the report feed |
| `RECON_MAX_MINUTES` | `480` | run ceiling |

You also need the **AWS CLI** with that named profile configured. The box keeps its own
`~/.recon_keys`; the push **merges** rather than overwrites, so a key that exists only on the box
is never destroyed by a local run that lacks it.

---

## Quick start

### 1 · Create an engagement directory

Engagements live **outside** the framework, one directory each:

```
~/bounty/
├── samuray/          ← this repo
└── acme/             ← your engagement
    ├── scope.md      ← REQUIRED — what you may touch
    ├── creds.env     ← optional — test accounts (never commit)
    ├── preamble.md   ← optional — rules every agent must obey
    └── knowledge.md  ← optional — what you know about the target
```

### 2 · Write `scope.md`

````markdown
```scope
*.acme.example           # wildcard: the host and everything under it
=api.acme.example        # EXACT host only — no subdomains
staging.acme.example     # bare host = that host + its subdomains
!internal.acme.example   # deny (exact host)
!*.partner.example       # deny the whole tree — the *. is required
```

```hosts
https://app.acme.example/dashboard   # explicit start URLs, paths preserved
```

```exclude
/logout
/admin/delete
```
````

> [!WARNING]
> **The deny rule that bites everyone:** a bare `!acme.example` denies *only* that exact host —
> `www.acme.example` stays in scope. Write `!*.acme.example` to deny the tree.

### 3 · Run it

```bash
# Fixed host list — the programme told you exactly what is in scope, no enumeration
OUTROOT="$PWD/../acme/_out" CREDS="$PWD/../acme/creds.env" \
  node core/pipeline.mjs --hosts ../acme/hosts.txt --scope ../acme/scope.md

# Wide scope — a wildcard, so enumerate first
OUTROOT="$PWD/../acme/_out" CREDS="$PWD/../acme/creds.env" \
  node core/pipeline.mjs ../acme 2026-01-15a --scope ../acme/scope.md
```

Or from inside Claude Code, which does the wiring for you:

```
/hunt ~/bounty/acme            # interactive
/hunt ~/bounty/acme auto       # hands-off
```

`pipeline.mjs` advances every free (script) stage by itself and **stops at agent boundaries**,
telling you which agent to spawn. Re-run the same command to continue — nothing is ever re-tested,
so it is fully resumable. Kill it and restart whenever you like.

> [!IMPORTANT]
> **Every engagement needs its own `OUTROOT`.** Use `<program>/_out`, never the shared parent —
> two hunts sharing an `OUTROOT` will overwrite each other's `_queue/`, `_creds/` and `_auto/`.

---

## How a hunt actually runs

<div align="center">
<img src="docs/pipeline-anim.svg" alt="Full pipeline: ingest, per-target state machine, specialists, coverage gate, revalidation, chaining, report" width="100%">
</div>

Reading the diagram: **plain boxes are scripts** and cost roughly zero tokens; **⚡ boxes are agents**
and spend them. Everything a script can do deterministically, a script does — agents are reserved
for judgment.

| Stage | What happens | Agent? |
|---|---|---|
| **ingest** | `scope.md` parsed, auto-routed: wildcard → recon, explicit list → direct | script |
| **recon** | subfinder / CT logs / permutations / wayback / ASN, fed continuously | script |
| **liveness gate** | `httpx` probe — dead hosts never enter the queue | script |
| **queue** | one target at a time, in discovery order, resumable | script |
| **collect** | crawl, JS + sourcemap harvest, OpenAPI/GraphQL spec discovery | script |
| **access-matrix** | log in as each role, record who can reach what, diff them | script |
| **analyze** | cluster endpoints into features, build the coverage grid | script |
| **comprehend** | works out each feature's *purpose* and *invariants*, derives abuse cases | ⚡ 1 agent |
| **dispatch** | routes each surface to the right specialists | script |
| **specialists** | one agent per vulnerability class, each with its own playbook | ⚡ many |
| **coverage gate** | refuses to advance while a reachable endpoint is untested | script |
| **revalidate** | re-tests every finding adversarially, kills false positives | ⚡ 1 agent |
| **chain** | combines confirmed findings into higher-impact chains | ⚡ 1 agent |
| **report** | write-ups + screenshots, then a rollup across targets | ⚡ + script |

Only **`CONFIRMED`** findings reach the submittable report.

<details>
<summary><b>Directory map</b></summary>

<br>

```
core/      pipeline.mjs (front door) · hunt.mjs (per-target state machine)
           hunt-queue · dispatch · run-comprehend · run-specialists
lib/       scopefile · session · waf · taxonomy · checklist · telemetry
           redact · engagement-docs · test (the 788-assertion suite)
auth/      validate-creds · auto-login · authed-check · access matrix
           register/login briefings
recon/     continuous-recon · passive-dns · dns-brute · cloud-enum
           certstream · takeover-scan · generate-watchlist
crawl/     http-crawl · surface-mapper · spider-map · js-collect · api-discover
analyze/   analyze · feature-cluster · endpoint-queue · expand-queue
hunt/      host-jobs · build-chains · validate-findings · merge-findings
           propose-skill-update
report/    render-report · write-reports · capture-evidence · capture-burp · rollup
submit/    hackerone / intigriti programme + policy fetchers
mobile/    apk-scan · ipa-scan · mobile-dynamic-briefing
net/       scope-guard · send-as · send-as-browser · check-waf-saturation
monitor/   ec2-monitor · monitor-feed      (optional continuous recon server)
skills/    97 vulnerability-class playbooks  → install to ~/.claude/skills/
commands/  8 slash commands                  → install to ~/.claude/commands/
docs/      the diagrams on this page
samples/   synthetic example output (safe placeholder data)
.claude/   settings.json — wires net/scope-guard.mjs as a PreToolUse hook (keep it)
```

</details>

---

## Installing the skills and commands

The framework writes the briefs; the **skills** are what the agents read to do the testing. Without
them you have a crawler and a report scaffold, not a hunt.

One command does it — deps, all 8 slash commands, all 97 skills:

```bash
node lib/install.mjs
```

<details>
<summary>Or copy them by hand</summary>

```bash
# macOS / Linux
mkdir -p ~/.claude/skills ~/.claude/commands
cp -r skills/*   ~/.claude/skills/
cp    commands/* ~/.claude/commands/
```

```powershell
# Windows
New-Item -ItemType Directory -Force "$HOME\.claude\skills","$HOME\.claude\commands"
Copy-Item -Recurse -Force skills\*   "$HOME\.claude\skills\"
Copy-Item -Force commands\*          "$HOME\.claude\commands\"
```

</details>

Restart Claude Code. The slash commands appear, and `hunt-*` skills auto-load when a matching
surface is discovered.

> [!NOTE]
> These install at **user** level (`~/.claude`), not into this repo's `.claude/`. That is
> deliberate: your engagement folders live outside this repo, and a project-scoped skill would not
> load during an actual hunt. Re-run the installer after you `git pull`. Editing the `.mjs` pipeline
> scripts needs no re-install — the commands invoke the live files in this folder.

### Slash commands

| Command | What it does |
|---|---|
| `/hunt <dir> [auto]` | start or resume a full engagement |
| `/pentest [auto]` | run the pipeline against the current dir's `scope.md` |
| `/pentest-apk <target> [auto]` | Android pipeline — apk, split apks, folder or package name |
| `/triage` | run findings through the validation gate |
| `/validate` | re-test a single finding adversarially |
| `/pickup` | resume whatever was in flight |
| `/remember`, `/memory-gc` | engagement memory upkeep |

### The 97 skills

<details>
<summary><b>Recon &amp; discovery</b> (9)</summary>

`deep-discovery` · `web2-recon` · `recon-scope-triage` · `hunt-subdomain` · `hunt-source-leak`
· `hunt-shadow-api` · `offensive-osint` · `osint-methodology` · `supply-chain-attack-recon`

`hunt-source-leak` is the one to run first — source maps, exposed `.git`/`.env`, Swagger endpoints
and webpack chunks with hardcoded keys often unlock the entire rest of the surface.

</details>

<details>
<summary><b>Injection &amp; execution</b> (11)</summary>

`hunt-xss` *(built from 174 disclosed reports)* · `hunt-sqli` *(24 reports/CVEs)* · `hunt-nosqli`
· `hunt-rce` · `hunt-ssti` · `hunt-lfi` · `hunt-xxe` · `hunt-ldap` · `hunt-deserialization`
· `hunt-prototype-pollution` · `hunt-html-injection`

</details>

<details>
<summary><b>Access control &amp; authentication</b> (12)</summary>

`hunt-idor` *(object-level / horizontal)* · `hunt-access-control` *(vertical privilege escalation)*
· `hunt-auth-bypass` · `hunt-oauth` · `hunt-saml` · `hunt-jwt-crypto` · `hunt-mfa-bypass`
· `hunt-session` · `hunt-ato` · `hunt-forgot-password` · `hunt-brute-force` · `hunt-captcha-bypass`

The ownership split matters: `hunt-idor` owns object-level/horizontal access control,
`hunt-access-control` owns vertical escalation and URL/method/header bypasses, and
`hunt-jwt-crypto` owns signature forgery (`alg:none`, key confusion, `kid`/`jku`).

</details>

<details>
<summary><b>Server-side &amp; infrastructure</b> (12)</summary>

`hunt-ssrf` *(41 disclosed reports — AWS/GCP/Azure metadata, DNS rebinding, gopher→Redis)*
· `hunt-host-header` · `hunt-cache-poison` · `hunt-http-smuggling` · `hunt-cors` · `hunt-csrf`
· `hunt-websocket` · `hunt-tls-network` · `hunt-cloud-misconfig` · `cloud-iam-deep` · `hunt-k8s`
· `hunt-cicd`

</details>

<details>
<summary><b>Business logic &amp; APIs</b> (12)</summary>

`hunt-business-logic` · `hunt-race-condition` · `hunt-api-misconfig` · `hunt-graphql` · `hunt-grpc`
· `hunt-spa-api` · `hunt-fintech-graphql` · `hunt-file-upload` · `hunt-open-redirect`
· `hunt-clickjacking` · `hunt-dom` · `hunt-exceptional-conditions`

`hunt-business-logic` is built from paid disclosed reports with demonstrated financial impact —
coupon stacking, negative quantities, price tampering, wallet top-up and quota races.

</details>

<details>
<summary><b>Stack-specific</b> (7)</summary>

`hunt-nextjs` · `hunt-nodejs` · `hunt-springboot` · `hunt-laravel` · `hunt-aspnet`
· `hunt-sharepoint` · `hunt-ntlm-info`

</details>

<details>
<summary><b>Mobile</b> (7)</summary>

`mobile-recon` *(static)* · `mobile-baseline` · `mobile-dynamic-rig` *(proxy + unpinning)*
· `hunt-android-client` · `hunt-ios-client` · `ios-frida-control` · `hunt-mobile-backend`

</details>

<details>
<summary><b>AI/LLM, web3 &amp; red team</b> (11)</summary>

`hunt-llm-ai` · `hunt-rag-vector` · `web3-audit` · `meme-coin-audit` · `redteam-mindset`
· `enterprise-vpn-attack` · `m365-entra-attack` · `okta-attack` · `vmware-vcenter-attack`
· `mid-engagement-ir-detection` · `security-arsenal`

</details>

<details>
<summary><b>Triage &amp; reporting</b> (9)</summary>

`triage-validation` — **the 7-question gate; read it before writing any report**
· `report-writing` · `hunt-revalidate` · `evidence-hygiene` · `hackerone-reporting`
· `bugcrowd-reporting` · `bugcrowd-submission` · `intigriti-reporting` · `redteam-report-template`

</details>

<details>
<summary><b>Orchestration</b> (7)</summary>

`bug-bounty` · `bb-methodology` · `bb-local-toolkit` · `hunt-run` · `hunt-dispatch` · `hunt-report`
· `hunt-misc`

</details>

---

## Configuration

### `creds.env` — authenticated testing

Authenticated testing reaches IDOR, privilege escalation and business-logic flaws that
unauthenticated testing simply cannot. Copy `creds.env.example` and fill it in.

```bash
LOGIN_URL=https://app.acme.example/login
EMAIL_BASE=youraccount@gmail.com      # +aliases derived: youraccount+acme@gmail.com

ROLE_user=user@mail.example:password1
ROLE_admin=admin@mail.example:password2
ROLE_ORDER="anon,user,admin"          # low → high privilege, drives the access matrix

# LOGIN_MODE=code|otp|sso|mfa|magic   # when login cannot be scripted
# USER_SEL=input[name=email]          # selector override if autodetect misses
```

Roles are the engine behind the **access matrix**: the framework records what each role can reach,
diffs them, and hands the differences to `hunt-idor` / `hunt-access-control` as leads. Two roles is
the minimum to prove any cross-account finding — you need A→B *and* the positive control that A→A
works.

> [!CAUTION]
> `creds.env` is gitignored and must stay that way. Never commit credentials, and prefer a
> throwaway identity — a hunt will register, log in and exercise features as these accounts.

### `preamble.md` — rules that bind every agent

Anything here is injected at the top of **every** brief the framework writes — comprehension, each
specialist, revalidation, registration, login — and outranks everything below it.

```markdown
# Acme — standing engagement rules

- TEST ENVIRONMENT ONLY: staging.acme.example. Production is denied in scope.md.
- Rate ceiling: 5 requests/second. No scanners, no fuzzing sweeps, no race testing.
- Every request's User-Agent must contain `hunter@example.com`.
- Do not test: DoS, brute force, CAPTCHA bypass, TLS configuration.
- Known issues (already reported — never write these up): ...
```

A rule recorded anywhere *other* than the governing brief is not a rule. `knowledge.md` is the
other half — target intelligence, split on `##` headings, keyword-filtered so each specialist gets
only the sections relevant to it. **Anything that must reach everyone belongs in `preamble.md`.**

### Environment overrides

| Variable | Default | What it does |
|---|---|---|
| `OUTROOT` | `<engagement>/_out` | output root — **isolate per engagement** |
| `CREDS` | `./creds.env` | credentials file |
| `COLLECTOR` | auto | `http` (fetch, fast) or `browser` (real browser) |
| `DELAY_MS` / `CONCURRENCY` | — | rate limiting — set these to honour a programme ceiling |
| `MOBILE_DYNAMIC` | `0` | `1` stops for the dynamic mobile rig |
| `INTERCEPTOR_BIN` | placeholder path | browser-automation binary, if you use one |
| `MONITOR_HOST`, `RECON_INSTANCE_ID` | placeholders | only for the optional recon server |

---

## Mobile

### Android

```bash
/pentest-apk ./app.apk
/pentest-apk com.acme.app auto
node mobile/apk-scan.mjs ./app.apk --out ./_out
```

### iOS

```bash
node mobile/ipa-scan.mjs ./App.ipa --out ./_out
```

Extracts `Info.plist` (URL schemes, ATS exceptions, permissions), `embedded.mobileprovision`
(entitlements, `applinks:` universal-link domains) and Mach-O data (encryption state, frameworks,
strings → endpoints/secrets, WebView/keychain/pinning/jailbreak indicators).

> [!WARNING]
> **An App Store IPA has an encrypted main binary** (`cryptid=1`). Strings are sparse, so
> "0 endpoints, 0 secrets" is an artifact, not a result. Decrypt first (`bagbak`, `frida-ios-dump`,
> TrollDecrypt) and re-run — or ask the client for an ad-hoc/enterprise build, which is far less
> work than a jailbreak.

### Dynamic capture — where the real findings are

```bash
MOBILE_DYNAMIC=1 node core/hunt.mjs _out/<host>
```

The pipeline stops and writes a brief for the `mobile-dynamic-rig` agent: boot the device, unpin,
MITM, exercise every feature as each role. It produces `mobile-dynamic.json` (real runtime
endpoints) and `_creds/session-<role>@<domain>.json` (the sessions the app obtained).

That is the payoff: **`analyze.mjs` promotes in-scope mobile endpoints to normal web surfaces**, so
the full specialist fan-out and coverage grid runs against API surface the web crawler never sees.
Off-scope mobile hosts go to `hunt-mobile-backend` as inspect-only, and the captured sessions are
reused by `send-as` and the crawlers.

No device, or unbypassable pinning? The agent writes `briefings/_mobile-dynamic.skip` and the run
continues on the static surface.

---

## Browser automation

```bash
COLLECTOR=http      # plain fetch — fastest, no browser
COLLECTOR=browser   # real browser, for SPA bundles / CDN challenges
```

Two things worth knowing, both learned the hard way:

- **A driven tab's `fetch`/`XHR` may not carry your `User-Agent`.** If a programme mandates a
  traffic-identifier UA, send those requests with `curl` and its own cookie jar — otherwise you are
  testing under the wrong identity and will not know it.
- **A shared browser profile shares cookies.** Automation driving your own signed-in browser lets
  parallel runs cross-contaminate sessions between targets. Use an isolated profile.

---

## Optional: continuous recon on a server

```bash
node recon/generate-watchlist.mjs     # build your own programs.json
node monitor/ec2-monitor.mjs push     # upload scripts + watchlist
node monitor/ec2-monitor.mjs status
```

`recon/certstream-monitor.mjs` watches Certificate Transparency logs for newly issued in-scope
certs — often the fastest route to a host nobody has looked at yet.

---

## Testing & contributing

```bash
npm test        # 788 assertions, ~2 minutes
```

Covers scope parsing, the queue state machine, session handling, redaction, the preamble resolver
and a set of integration smoke tests.

**Run it before and after every change.** It was silently dead once, and every integration test
"passed" by never running.

Conventions:

- Don't modify framework scripts except to fix a bug — behaviour changes go behind a flag.
- Every bug fix gets a regression assertion pinning it. A fix without a test is a fix that comes
  back.
- `hunt/propose-skill-update.mjs` records a technique learned during a hunt as a **proposal** in
  `skill-proposals/` for human review. Nothing ever writes to a live skill automatically.

> [!CAUTION]
> Proposals and the technique corpus **quote the target they were learned on**. Both are gitignored
> here for exactly that reason. Review before sharing a repo that contains them.

---

## Not included in this repo

| Missing | Why / what to do |
|---|---|
| `creds.env` | credentials — copy `creds.env.example` |
| `programs.json` | a personal target list — run `recon/generate-watchlist.mjs` |
| `skill-proposals/`, `corpus/` | quote the engagements they came from |
| `PayloadsAllTheThings` | was a broken submodule ref — clone it yourself |
| `SecLists` | 2.6 GB — `git clone https://github.com/danielmiessler/SecLists` |
| skills' `node_modules` | run `npm install` inside a skill's `scripts/` dir if it has one |

**Set before your first run:** `EMAIL_BASE` in `creds.env`, plus `BUGCROWD_HANDLE` /
`HACKERONE_USERNAME` if you use the submission helpers, and `INTERCEPTOR_BIN` if you use browser
automation. The shipped values are placeholders, not working accounts.

The `ios-frida-control` agents ship with **placeholder** target identifiers (bundle id, API host
patterns, native class names). They are templates — point them at your own authorized target first.

---

<div align="center">

### Licence & disclaimer

Provided as-is for **authorized** security testing and education. No warranty.
The authors are not responsible for how you use it.

Testing systems you do not have permission to test is illegal.
**Get written authorization, keep it, and stay inside it.**

</div>
