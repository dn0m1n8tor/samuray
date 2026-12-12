# Bug Bounty Hunt Framework — Samuray

Clean copy of the hunt framework, organized into subfolders. Read the memory files for complete history.

## Directory Structure

```
core/     — pipeline.mjs, hunt.mjs, hunt-queue.mjs, dispatch.mjs, auto-driver.mjs, specialists
lib/      — shared libraries: session, scopefile, waf, taxonomy, checklist, telemetry, signal
auth/     — validate-creds, auto-login, authed-check, login-briefing, build-access-matrix
recon/    — continuous-recon, passive-dns, dns-brute, cloud-enum, certstream, ec2-recon, etc
crawl/    — http-crawl, surface-mapper, spider-map, js-collect, crawl-playwright, api-discover
analyze/  — analyze, feature-cluster, expand-queue, extract-trackers
hunt/     — host-jobs, build-chains, validate-findings, merge-findings, checklist-verify
report/   — render-report, write-reports, capture-evidence, capture-burp, rollup
submit/   — hackerone-programs, intigriti-programs, intigriti-policy
monitor/  — ec2-monitor, monitor-feed
net/      — send-as, send-as-browser, check-waf-saturation
mobile/   — apk-scan, ipa-scan, mobile-dynamic-briefing
```

## Quick Start

```bash
# Run a hunt on a program
/hunt C:\path\to\bounty\<program> auto

# Or manually:
cd "C:\path\to\bounty\samuray"
OUTROOT="C:/path/to/bounty/<program>/_out" CREDS="C:/path/to/bounty/<program>/creds.env" \
  node core/pipeline.mjs --scope "C:/path/to/bounty/<program>/scope.md" --auto
```

## CRITICAL Rules

1. **Interceptor.exe** for ALL browser automation — NOT Playwright MCP. Binary: `C:\Users\YOUR-USERNAME\AppData\Local\Programs\Interceptor\interceptor.exe`
2. **Don't modify framework scripts** unless fixing bugs
3. **OUTROOT isolation** — each parallel hunt MUST use `<program>/_out`
4. **Max 3 agents per engagement, 6 total** across parallel hunts
5. Registration email: set `EMAIL_BASE` in `creds.env` (aliases become `<base>+<program>@...`); platform handles: set `BUGCROWD_HANDLE` / `HACKERONE_USERNAME` there too
6. Passwords go in `creds.env` ONLY
7. Framework never deletes anything on the target
8. No timeout/max-time on subfinder

## Memory — READ THESE FIRST

- `session-handoff-oct25.md` — Full history of everything built
- `framework-architecture.md` — Pipeline flow, scripts, state machine, output structure
- `hunt-command-end-to-end.md` — Complete /hunt flow from invocation to report
- `monitor-server-end-to-end.md` — EC2 recon/monitor server setup end-to-end
- `pipeline-debugging-playbook.md` — Common stalls and fixes
- `user-profile.md` — User preferences and rules

## SecLists

Not copied (2.6GB). If needed: `C:\path\to\bounty\new system\SecLists\`

## Hunt Status Reporting (REQUIRED for /hunt sessions)

When running `/hunt <program> auto`, you MUST write status updates to `C:\path\to\bounty\_hunt-status\` so the orchestrator session can monitor progress. The orchestrator may also send you messages — follow its instructions.

### Status file format

Write to `C:\path\to\bounty\_hunt-status\<dir-name>.json` (where `<dir-name>` is the engagement directory name, e.g., `acme`, `example-corp`).

**Update this file at every phase transition:**

```json
{
  "program": "Program Name",
  "dir": "acme",
  "status": "running|complete|error|blocked",
  "phase": "CREDS|COMPREHEND|SPECIALISTS|REVALIDATE|CHAINS|REPORT",
  "detail": "Short description of current activity",
  "started": "ISO timestamp",
  "updated": "ISO timestamp",
  "findings": 0,
  "errors": ["error message if any"],
  "specialists_done": ["hunt-xss", "hunt-idor"],
  "specialists_pending": ["hunt-sqli", "hunt-ssrf"]
}
```

### When to update

1. **Before starting**: Write status `"running"`, phase `"CREDS"`
2. **After each pipeline.mjs run**: Update phase to whatever pipeline says is next
3. **After each specialist completes**: Update `specialists_done` and `specialists_pending`
4. **On any error**: Set status to `"error"`, add error message to `errors` array. Then check if `_hunt-status\_fixes\<dir-name>.md` exists — the orchestrator may have written a fix there. Apply it and continue.
5. **On completion**: Set status to `"complete"`, update findings count
6. **On blocked**: Set status to `"blocked"`, describe what's blocking in `detail`

### After a program completes

Check `C:\path\to\bounty\_hunt-status\_next\<dir-name>.txt` — the orchestrator writes the next program to hunt there. Run it:
```
/hunt C:\path\to\bounty\<next-program> auto
```

If no next file exists, ask the user or wait for the orchestrator's message.

### Error recovery

If you hit an error you can't solve:
1. Write the error to the status file
2. Check `_hunt-status\_fixes\<dir-name>.md` for orchestrator-provided fixes
3. If no fix available, set status to `"blocked"` and continue to the next phase if possible

## OUTROOT Isolation (CRITICAL for parallel hunts)

When multiple hunts run in parallel, each MUST use its own isolated OUTROOT to avoid collisions on `_queue/`, `_creds/`, and `_auto/`. Set:
```
OUTROOT=C:\path\to\bounty\<program>\_out
```
NOT `OUTROOT=C:\path\to\bounty`. The `/hunt` skill defaults OUTROOT to `<engagement-dir>\_out`, reusing an existing `out\` or `_out\` if one is already there — so a resume lands on the existing work. Never point it at the shared parent.

## Registration / Authentication (IMPORTANT)

No `creds.env` does NOT mean "test unauthenticated only". It means you need to TRY to register:

1. **Check if the target has a signup/register page** — visit the main domain (not just the subdomain). For example, for `stg-app1.example.com`, check `example.com` for registration.
2. **If signup exists**: Register a throwaway account using `youraccount+<program>@gmail.com` as the email. Save credentials to `<engagement-dir>\creds.env`.
3. **If signup requires invite/SSO/corporate email only**: Note this in the status file and proceed unauthenticated. That's fine.
4. **After registering**: Try those creds on the in-scope subdomains (staging/dev environments often share auth with production).

The goal is to maximize attack surface. Authenticated testing finds IDOR, privilege escalation, business logic flaws that unauthenticated testing cannot reach.

## Hunt Queue

The master hunt queue is at `C:\path\to\bounty\_hunt-queue.json`. Do NOT modify it — the orchestrator manages it. Only read it if you need to know the program order.

## Framework Location

The hunt framework is at `C:\path\to\bounty\samuray`. All engagement directories are under `C:\path\to\bounty\<program>\`.
