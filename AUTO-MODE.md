# Automatic mode — hands-off autonomous hunting

Give me a filled **`scope.md`** and **`creds.env`**, say "run automatic" (or run the pipeline with
`--auto`), and I drive the entire hunt myself with **no questions and no human in the loop**. I spawn
every agent wave, enforce the gates, **log blockers and keep going**, and leave reports + a summary for
you to review whenever you come back.

> Starting auto mode is your authorization to actively test everything in `scope.md`. I only ever
> touch in-scope hosts, never do destructive/irreversible actions (the `send-as` guard refuses
> DELETE / destructive-POST on real IDs), and record anything I couldn't safely do as a blocker for
> you to resolve later — so "whatever can be tested, gets tested."

## Start it

```bash
# no wildcard in scope → tests the listed domains directly, fully autonomous:
node core/pipeline.mjs --scope scope.md --auto

# wildcard in scope → deep recon first (needs the engagement dir + run):
node core/pipeline.mjs <engagement-dir> <run> --scope scope.md --auto
```
`--auto` forces `AUTHORIZED=1` + `INSECURE_TLS=1`, never prompts, and writes a machine-readable
`out/_auto/next.json` after each step describing the single next action for me to execute.

## Step 0 — credential bootstrap (before any testing)

The first thing every run does, before recon or hunting, is sort out credentials — so the moment a
test starts you can see who you're authenticated as:

1. **Validate** (`validate-creds.mjs`, a script): for each `ROLE_<name>` in `creds.env` it first
   checks for a **captured browser session** (`out/_creds/session-<role>.json`); otherwise, when
   `LOGIN_MODE=form` (default), it submits `LOGIN_URL`'s form and confirms it worked (SUCCESS marker,
   or moved off login + got a cookie). It prints a **CREDS banner** (`✓/✗` per role) and writes
   `out/_creds/status.json`. (`ROLE_ORDER` is config, not an account — it's ignored.)
2. Then one of three outcomes:
   - **a valid role → proceed authenticated.**
   - **`needCapture` — accounts exist but login can't be scripted** (`LOGIN_MODE=code/otp/sso/mfa`:
     passwordless email code, SSO, MFA). A **`hunt-login`** agent logs in **once per role** in a real
     browser (Playwright MCP), reads any emailed code over the Gmail MCP, confirms it's logged in,
     and saves the browser storage state to `out/_creds/session-<role>.json`. The collectors
     (`http-crawl` primes its cookie jar from it, skipping form login) and the specialists
     (`browser_set_storage_state`) **reuse that one session** — so the authenticated crawl finally
     sees the real surface instead of logging out. We never register when accounts already exist.
   - **`needRegister` — there are literally no accounts.** A **`hunt-register`** agent signs up **one
     throwaway** in-scope account with a `+alias` on your Gmail (e.g. `youraccount+hypixel629@…`),
     verifies the mail over Gmail MCP, writes `ROLE_user=<email>:<pass>` into `creds.env`.
3. **Guardrails (both agents):** only in-scope hosts; your own accounts only; never touch real
   player/user data; one login/sign-up by hand (no brute-force/mass sign-up); if it needs something
   it can't satisfy (code never arrives, SSO/CAPTCHA/payment/SMS/invite blocks it), it **stops** and
   writes one line to `out/_creds/register-blocked.md`.
4. **Proceed.** After capture/registration it re-validates and testing runs authenticated. If the
   bootstrap was blocked, testing runs **logged-out** and the blocker is left for you — the run never
   re-loops the bootstrap.

## The loop I run (the driver protocol)

I repeat this until the queue is drained — no check-ins:

1. **Advance**: run `node core/pipeline.mjs … --auto`. It runs all free script stages for the current
   target and writes `out/_auto/next.json`.
2. **Read `next.json`** and act on its `state`:
   - **`login`** — step 0 found accounts whose login can't be scripted. Spawn the single
     **`hunt-login`** agent from `next.agent` (`prompt` = `out/_creds/login-briefing.md`): it logs in
     per role in a browser (reading any emailed code over Gmail MCP) and writes
     `out/_creds/session-<role>.json`. Re-run — the pipeline now sees valid sessions and tests
     authenticated (crawler + specialists reuse them).
   - **`register`** — step 0 found no accounts at all. Spawn the single **`hunt-register`** agent from
     `next.agent` (`prompt` = `out/_creds/register-briefing.md`). When it has written `creds.env` and
     re-validated, go back to step 1.
   - For both: if the agent wrote `out/_creds/register-blocked.md`, the next advance proceeds
     logged-out automatically (no re-loop).
   - **`agents`** (phase `comprehend`) — the first per-target agent (gated to high-value targets).
     Spawn the single **`hunt-comprehend`** agent: it reads the clustered feature map + the JS/specs
     already scraped and writes `features/feature-model.json` (purpose / invariants / abuse cases).
     Re-run — dispatch then seeds those abuse cases into the specialists' jobs + checklists. Thin
     model / no abuse cases is fine; the gate may skip the stage entirely (`features/_skip`).
   - **`agents`** (phase `specialists`/`revalidate`/`chain`/`reporting`) — spawn every agent in `next.agents` **in parallel** (one subagent each, ~4–6 at a
     time). Each subagent prompt: *load the named `skill`, work its `prompt` briefing, you are
     authorized, fill the `checklist` as you test (`[x]` with evidence / `[~] blocked: reason`), write
     `writes`; do not ask questions — log blockers in your output and continue.* When the wave
     returns, **log telemetry** for each agent (so the run timeline shows where time/tokens went):
     `node lib/telemetry.mjs add '{"event":"agent","target":"<t>","skill":"<skill>","ms":<wallms>,"tokens":<approx>}'`
     (tokens is a best-effort estimate; `ms` is wall time). Then go back to step 1 (the **coverage
     gate** re-checks; if a specialist left gaps, pipeline re-emits only that one and I re-spawn it).
   - **`complete`** — done. The pipeline has already written the consolidated `out/REPORT.md`
     (cross-host-deduped) + `out/_auto/summary.md`. Then **notify**: email a summary to the user (see
     below), and report results here.
   - **`idle`** — recon (wildcard mode) is still enumerating; I wait and resume (scheduled wake-up for
     long runs), because the feeder keeps adding live hosts.
   - **`need-eng` / `empty`** — a setup blocker (wildcard with no engagement, or empty scope). Log it,
     stop, and tell you what to fix.
3. **Blocker handling (never halt the whole run):**
   - A **dead/unreachable host** → auto-skipped by the queue, run continues.
   - A **specialist that can't finish its checklist** after 2 attempts → I mark its remaining open
     items `[~] blocked: auto — <reason>` so the coverage gate passes, append the reason to
     `out/_auto/blockers.md`, and move on.
   - A **stalled target** (can't progress, isn't dead) → `node core/hunt-queue.mjs skip <target> "<reason>"`,
     log it, continue.
   - Anything needing a **destructive/irreversible** action or an out-of-scope step → **not performed**;
     logged as a blocker for you.
4. **Finish**: every target ends `done` or `skipped`. `out/_auto/summary.md` lists each target, its
   state, and confirmed-finding count; `out/_auto/blockers.md` lists everything I couldn't do.

## Screenshots (automatic)
In `--auto`, `hunt.mjs` captures a real screenshot per confirmed finding (`capture-evidence.mjs`,
best-effort) *before* the report-writer runs, so the write-ups embed genuine evidence. If a capture
fails (browser unavailable), it's non-fatal and never faked — that report falls back to the verbatim
request/response, and I note it in `out/_auto/blockers.md`.

## Completion notification (email you when done)
When the run reaches `complete`, I email a summary to **youraccount@gmail.com** via the connected Gmail
tool so you know it's finished without watching it. The email contains: targets done/skipped, unique
confirmed findings (by severity) from `out/REPORT.md`, and the blocker count. Body is drawn from
`out/REPORT.md` + `out/_auto/summary.md`; I send it to your own address (that's the point of the
ping). If Gmail is unavailable, I log that and the summary still sits in `out/REPORT.md`.

## When you come back

- `out/_auto/summary.md` — the run board (targets · state · confirmed findings).
- `out/<target>/reports/` — a submittable write-up per confirmed finding (with screenshots).
- `out/_auto/blockers.md` — what was skipped and why, for you to resolve, then just re-run
  `--auto` to pick up exactly where it left off (everything is resumable from disk).

## Honest notes
- **A chat session isn't literally days long.** The loop is fully resumable, so for very long runs I
  resume on a schedule (periodic wake-ups) rather than one endless session; either way nothing is re-done.
- **No budget cap** (your choice) — auto mode runs until the whole in-scope live set is handled.
  Many hosts = large token spend; the run is resumable if it's interrupted.
- **Spawning the agents is done by me (a Claude session).** `--auto` is the signal + the per-step plan;
  the autonomy is this driver protocol, not an unattended background daemon.
