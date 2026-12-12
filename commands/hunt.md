---
name: hunt
description: "Start or resume a bug bounty engagement. Provide the engagement folder path (with scope.md + creds.env inside). Usage: /hunt <engagement-dir> [auto] [run-name]"
argument-hint: <engagement-dir> [auto] [run-name]
---

# /hunt — run the Hunt Framework on an engagement

**CRITICAL: This framework uses `interceptor.exe` (Interceptor CLI) for ALL browser automation — NOT Playwright, NOT Puppeteer, NOT any MCP browser tool. Every framework script drives Chrome via `interceptor.exe --group sm`. Do NOT use Playwright MCP or any other browser tool. If Playwright MCP is connected, IGNORE it entirely for this workflow. All browser interaction happens through the framework's own scripts which call Interceptor internally.**

Arguments: `$ARGUMENTS`

Framework location: `C:\path\to\bounty\samuray` (referred to as `$FW` below).

**`$FW` is the only current framework.** `C:\path\to\bounty\new system` is an abandoned snapshot
(last touched 2026-10-22, flat script layout, separate git history that will never receive the
current fixes). Never run from it, even if another file still points there.

Scripts live in subfolders under `$FW`:
- `core/pipeline.mjs` — the pipeline (Step 1)
- `core/hunt-queue.mjs` — queue status (Progress check)
- `core/run-comprehend.mjs`, `core/run-specialists.mjs` — briefing generators
- also `lib/ auth/ recon/ crawl/ analyze/ hunt/ report/ submit/ monitor/ net/ mobile/`

`core/pipeline.mjs` resolves its own siblings from its own directory, so the layout is handled for
you — but any script you invoke **by hand** needs its folder prefix, e.g.
`node hunt/validate-findings.mjs <host-dir>`, `node report/write-reports.mjs <host-dir>`.
Interceptor binary: `C:\Users\YOUR-USERNAME\AppData\Local\Programs\Interceptor\interceptor.exe`
Browser group: `sm` (all framework scripts use `--group sm` to drive the user's real Chrome profile).

### Read these first — they do not load on their own

The framework's own operating rules live in `$FW\CLAUDE.md`, and its deep knowledge lives in a
memory folder keyed to samuray as the *project*. Neither reaches you unless this session's working
directory happens to be `$FW`. Read them by absolute path at the start of any run:

- `C:\path\to\bounty\samuray\CLAUDE.md` — the framework rules, including the ones this file
  used to omit (see "Orchestrator reporting" below)
- `C:\Users\YOUR-USERNAME\.claude\projects\C--Work-bugbounty-samuray\memory\pipeline-debugging-playbook.md`
  — common stalls and their env-var escapes. The one you will actually want when a stage hangs.
- same folder: `framework-architecture.md`, `hunt-command-end-to-end.md`, `user-profile.md`,
  `session-handoff-oct25.md`

### Orchestrator reporting (REQUIRED, and this file is the only place that will tell you)

Write `C:\path\to\bounty\_hunt-status\<engagement-dir-name>.json` at **every phase transition** —
an orchestrator session reads it to monitor progress. Schema and the full field list are in
`$FW\CLAUDE.md` -> "Hunt Status Reporting". In short: `status` (running|complete|error|blocked),
`phase` (CREDS|COMPREHEND|SPECIALISTS|REVALIDATE|CHAINS|REPORT), `detail`, `started`, `updated`,
`findings`, `errors[]`, `specialists_done[]`, `specialists_pending[]`.

- **Use forward slashes in every path you write into that JSON.** A raw `C:\Work\...` is an invalid
  escape and breaks the orchestrator's `monitor.mjs`.
- **On error**, record it in `errors[]`, then check `_hunt-status\_fixes\<dir>.md` — the orchestrator
  may have left a fix there. Apply it and continue.
- **On completion**, check `_hunt-status\_next\<dir>.txt` for the next program to hunt and run it.
  If there is no such file, stop and say so; do not pick a program yourself.

### Agent caps

Max **3 agents per engagement**, and max **6 in flight across all parallel hunts**. The "up to 3 at a
time" in Step 2 is the per-engagement half; the global 6 is the one that bites when several hunts
run at once.

`hunt-comprehend`, `hunt-login`, `hunt-register` and `hunt-chain` are named by the pipeline but exist
as neither skills nor agent types. Spawn a general-purpose agent and hand it the briefing the
pipeline wrote — the briefings are self-contained, so this works. Do not waste a turn trying to
load those skills.

## Step 0 — parse arguments and validate

1. Parse `$ARGUMENTS`:
   - First arg = engagement directory path (REQUIRED). Can be absolute or relative. Examples:
     - `C:\path\to\bounty\acme`
     - `../acme` (relative to cwd)
     - `acme` (resolved relative to `C:\path\to\bounty\`)
   - If the arg is a bare name (no slashes), resolve it as `C:\path\to\bounty\<name>`.
     **Only** bare names resolve there. An engagement outside that tree (e.g. a client pentest at
     `C:\Work\Pentest\<client>\<engagement>`) MUST be given as a full absolute path, quoted if it
     contains spaces. A bare name for such an engagement silently resolves to a nonexistent
     `C:\path\to\bounty\<name>` and scaffolds an empty one.
   - `auto` anywhere in args = autonomous mode (hands-off, no questions).
   - Any other token = run name for recon (e.g. `r1`, `2026-10-18a`).
   - If no run name given, generate one: today's date + `a` (e.g. `2026-10-18a`).

2. Validate the engagement directory exists. If not, tell the user to create it:
   ```
   mkdir <dir>
   cp "$FW\scope.md.example" <dir>\scope.md
   cp "$FW\creds.env.example" <dir>\creds.env
   ```
   Then stop.

3. Require `<dir>\scope.md`. If missing, same guidance as above — stop.

4. Check optional files and inform:
   - `<dir>\creds.env` — "Credentials found, will test authenticated" / "No creds.env, testing unauthenticated only"
   - `<dir>\knowledge.md` — "Knowledge base loaded" / (silent if absent)

5. Set environment variables for all commands:
   ```
   OUTROOT=<engagement dir>\_out         (e.g. C:\path\to\bounty\acme\_out)
   CREDS=<dir>\creds.env                 (if it exists)
   ```

   **OUTROOT is per-engagement — never the shared `C:\path\to\bounty` parent.** Resolve it in this
   order, so a resume lands on the existing work instead of starting a second run beside it:
   1. `<dir>\out\` already exists → use `<dir>\out` (7 older engagements use that name: exampleco,
      hypixel, coindesk-mobile, broadcom-tdm, cybersecuritycoalition, …)
   2. else `<dir>\_out\` exists → use `<dir>\_out`
   3. else → use `<dir>\_out` (the convention; 62 of 69 engagements)

   Pointing OUTROOT at the parent collides `_queue/`, `_creds/` and `_auto/` between parallel hunts
   and is what left the stray `C:\path\to\bounty\_queue`, `_creds` and `_auto` directories. Print
   the chosen OUTROOT in the Step 0 summary and use the **identical** value on every re-run.

   Since Step 1 runs with cwd = `$FW`, forgetting OUTROOT entirely would default to `./out` inside
   the framework repo. `core/pipeline.mjs` now refuses that case outright (exit 2) rather than
   writing there, so if you see that error you forgot the env var -- set it and re-run.

6. Read the `scope` fenced block in `<dir>\scope.md` to detect mode:
   - Any line matching `*.domain` → **wildcard mode** (recon needed)
   - No wildcards → **direct mode** (test listed domains, no recon)

7. Print a summary before starting:
   ```
   Hunt: <engagement-name>
   Mode: wildcard (recon) / direct (no recon)
   Scope: <list the in-scope entries>
   Roles: <list from creds.env or "anon only">
   OUTROOT: <path>
   ```

## Step 1 — launch pipeline.mjs

Build and run the command (always run from the framework directory as cwd):

**Direct mode (no wildcards):**
```bash
cd "$FW"
OUTROOT=<outroot> CREDS=<creds> node core/pipeline.mjs --scope <dir>\scope.md
```
Add `--auto` if autonomous mode was requested.

**Wildcard mode (recon):**
```bash
cd "$FW"
OUTROOT=<outroot> CREDS=<creds> node core/pipeline.mjs <dir> <run-name> --scope <dir>\scope.md
```
Add `--auto` if autonomous mode was requested.
Add `--org "Legal Org Name"` if the creds.env has `ORG=...` or the user specified one (enables crt.sh org cert pivot in recon).
Recon runs all 3 rounds by default: R1 (BBOT/crt.sh/httpx), R2 (github-subdomains/APK/permutation), R3 (vhost/service-scan).

Run this command and read its output carefully.

## Step 2 — drive the agent boundaries

`pipeline.mjs` runs all script stages automatically and stops at each **agent boundary**, printing exactly what needs to happen. Read its output and act:

### Credential bootstrap (Step 0 of pipeline)
The pipeline validates creds first and prints a CREDS banner.
- If it says **`needCapture`** (OTP/SSO/MFA login) → spawn a `hunt-login` agent: it logs in per role in a browser, reads any emailed code via Gmail MCP, saves `session-<role>.json`. Then re-run.
- If it says **`needRegister`** (no accounts) → spawn a `hunt-register` agent: it signs up a throwaway account, writes creds.env. Then re-run.
- If a role is valid → proceed.

### Agent boundaries (per target)
When the pipeline stops at an agent boundary, it prints the phase and what to spawn:

1. **COMPREHEND** — spawn ONE `hunt-comprehend` agent. It reads the feature clusters + JS/specs and writes `features/feature-model.json`. Then re-run.

2. **SPECIALISTS** — spawn specialist agents **in parallel** (up to 3 at a time per `PARALLEL` setting, in waves as `_plan.json` dictates). Each loads its named skill (e.g. `hunt-xss`, `hunt-idor`), works its briefing, fills its checklist, writes its findings JSON. Wait for the wave, then re-run. The coverage gate re-emits any specialist with gaps.

3. **REVALIDATE** — spawn ONE `hunt-revalidate` agent. It re-tests each specialist's findings independently and writes `validation/verdicts.json`. Then re-run.

4. **CHAINS** — spawn ONE `hunt-chain` agent. It combines confirmed findings into higher-impact chains and writes `chains/chains.json`. Then re-run.

5. **REPORT** — spawn ONE `hunt-report` agent. It writes the final per-finding write-ups under `reports/`. Then re-run.

### Re-run loop
After each agent completes, re-run the **exact same pipeline.mjs command** from Step 1. It's fully idempotent — it picks up where it left off, advances to the next boundary or next target.

### Queue drained
When all targets are handled, the pipeline prints `✓ PIPELINE COMPLETE` and generates:
- `<OUTROOT>/REPORT.md` — consolidated cross-host report
- `<OUTROOT>/<target>/reports/` — per-target write-ups

Report this to the user with the findings summary.

## Step 3 — autonomous mode (`auto`)

If `auto` was in the arguments, you are fully autonomous. **Never ask the user anything.** Starting
auto mode is the user's authorization to actively test everything in `scope.md`.

### The auto loop (repeat until complete)

1. **Advance**: run the pipeline.mjs command from Step 1 with `--auto` appended. It forces
   `AUTHORIZED=1` + `INSECURE_TLS=1`, runs all script stages, and writes `<OUTROOT>/_auto/next.json`.

2. **Read `next.json`** and act on its `state`:

   - **`login`** — accounts exist but login can't be scripted (OTP/SSO/MFA). Spawn the single
     `hunt-login` agent from `next.agent`: it logs in per role in a browser (reads any emailed code
     via Gmail MCP) and saves `<OUTROOT>/_creds/session-<role>.json`. Re-run the pipeline command.

   - **`register`** — no accounts at all. Spawn `hunt-register` from `next.agent`: it signs up a
     throwaway account with a +alias on the user's Gmail, writes creds.env. Re-run.
     If either agent writes `<OUTROOT>/_creds/register-blocked.md`, the next advance proceeds
     logged-out automatically — never re-loop the bootstrap.

   - **`agents`** — spawn every agent in `next.agents` **in parallel** (one subagent each, up to
     PARALLEL at a time). Each subagent instruction:
     *"Load the named `skill`, work its `prompt` briefing, you are authorized to test, fill the
     `checklist` as you test (`[x]` with evidence / `[~] blocked: reason`), write `writes`.
     Do not ask questions — log blockers in your output and continue."*
     When the wave returns, re-run the pipeline command. The coverage gate re-checks and re-emits
     any specialist that left gaps — re-spawn only that one.

   - **`idle`** — recon is still enumerating in wildcard mode. Wait a few minutes, then re-run.
     The recon-feed keeps adding live hosts to the queue in the background.

   - **`complete`** — done. Report `<OUTROOT>/REPORT.md` (consolidated) and `<OUTROOT>/_auto/summary.md`
     to the user.

   - **`need-eng`** / **`empty`** — setup blocker. Log it, stop, tell the user what to fix.

### Error handling and blockers (never halt the whole run)

- **Any error running a command** → read the error, try to fix it yourself (missing file, wrong path,
  stale session, timeout). If fixable, fix and retry. If not, log to `<OUTROOT>/_auto/blockers.md`
  and continue to the next target/step.

- **Dead/unreachable host** → auto-skipped by the queue, run continues.

- **Specialist can't finish its checklist after 2 attempts** → mark remaining open items
  `[~] blocked: auto — <reason>` so the coverage gate passes. Log reason to
  `<OUTROOT>/_auto/blockers.md`. Move on.

- **Stalled target** (can't progress, isn't dead) → log it as a blocker, move to next target.

- **Destructive/irreversible action needed** or out-of-scope step → **never perform it**. Log as
  blocker for the user.

- **Session expired mid-run** → try to re-capture/re-login. If can't, log as blocker and proceed
  with whatever surface is available.

- **EC2 recon errors** (instance won't start, SSH fails) → retry once. If still failing, log blocker
  and proceed with whatever hosts are already known.

### When the run finishes

Report to the user:
- `<OUTROOT>/_auto/summary.md` — targets done/skipped, confirmed findings per target
- `<OUTROOT>/REPORT.md` — consolidated cross-host report
- `<OUTROOT>/<target>/reports/` — per-target submittable write-ups
- `<OUTROOT>/_auto/blockers.md` — everything that was skipped and why

The user can re-run `/hunt <dir> auto` anytime to pick up blockers — everything is resumable.

## Progress check (anytime)

```bash
cd "$FW"
OUTROOT=<outroot> node core/hunt-queue.mjs status
```

## Notes
- Never modify framework scripts — only read briefings and write findings/verdicts/reports.
- Everything is resumable. Re-running continues from disk; done targets are never re-tested.
- Starting a run is the user's authorization to actively test in-scope hosts. Only in-scope hosts are touched.
- `knowledge.md` is automatically picked up by `core/run-comprehend.mjs` and `core/run-specialists.mjs` — no extra flags needed.
- Sessions live at `<OUTROOT>/_creds/session-<role>.json` (shared across all targets, not per-engagement).
