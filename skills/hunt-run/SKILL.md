---
name: hunt-run
description: >
  Orchestrate a full web hunt as "one agent per vulnerability". After the collection
  pipeline (surface-mapper -> analyze -> dispatch) has produced per-vuln job bundles,
  this skill runs the SPECIALIST layer: generate one briefing per vulnerability class,
  launch one subagent per briefing (each loads its hunt-<vuln> skill and works only its
  jobs via probe->selective-deep, no veto), then merge every specialist's findings into
  one triaged report (confirmed first, dedup, severity-ranked). Use when you have an
  out/<host>/ dump with jobs/ and want to execute the hunt end-to-end against an
  AUTHORIZED target. Not a vuln skill itself — it is the runner that drives the others.
sources: community
report_count: 0
---

# hunt-run — the specialist runner (one agent per vulnerability)

This is the execution layer. The collection pipeline finds *where* to look; this skill
turns that into *action* by running a dedicated specialist per vulnerability class and
consolidating the result.

## Driver — `hunt.mjs` (how you run a whole hunt)
`hunt.mjs` is the resumable one-command driver. It auto-detects the phase from the on-disk
artifacts, runs the next batch of **script** stages (and promotes the highest-privilege role's
surface to `out/<host>/` so everything stays consistent), then stops at each of the 3 agent
boundaries and prints exactly what to spawn. A script cannot spawn Claude agents, so **you drive it**:
```
node hunt.mjs "https://target/"     # → runs scripts, prints the SPECIALIST wave plan, stops
  → spawn one agent per briefing in that wave (load hunt-<vuln>, work briefings/<vuln>.md,
    write findings/<vuln>.json) + the access-control/IDOR agent on access-matrix.json
node hunt.mjs "https://target/"     # → builds the revalidation worklist, prints REVALIDATE
  → spawn ONE hunt-revalidate agent (prompt = validation/briefing.md)
node hunt.mjs "https://target/"     # → merges the report + scaffolds, prints REPORT-WRITER
  → spawn the hunt-report agent (prompt = reports/_briefing.md)   → hunt complete
node hunt.mjs "https://target/" --status
```
So the loop is: **run `hunt.mjs` → spawn the agents it names (in waves of ~4, highest-value first) →
re-run `hunt.mjs` → repeat** until the report. The budget rules below (waves, resume, single
revalidation) still apply. Everything beyond this section is the detail of each stage.

## Engagement frame
Active testing happens only against a target the operator has **written authorization**
to test, inside its scope. Plan-only by default. The deliverable is a reproducible
**finding**, never a weaponized or destructive exploit. An out-of-scope host ends the
step; it never widens the run.

## Pipeline position
```
surface-mapper.mjs   → collect everything from the site      (out/<host>/  or  out/<host>/roles/<role>/)
analyze.mjs          → mine the dump into targets.json
dispatch.mjs         → route to per-vuln job bundles          (out/<host>/jobs/<vuln>.json)
run-specialists.mjs  → one briefing per vuln class            (out/<host>/briefings/<vuln>.md)   ← this skill
  ↳ one SUBAGENT per briefing (loads hunt-<vuln>, works its jobs) → out/<host>/findings/<vuln>.json
validate-findings.mjs→ [BARRIER: all specialists done] worklist (out/<host>/validation/worklist.json)
  ↳ one hunt-revalidate agent re-tests every finding adversarially → out/<host>/validation/verdicts.json
merge-findings.mjs   → final report, gated on verdicts        (out/<host>/report.md)
capture-evidence.mjs → REAL in-browser screenshot per confirmed (out/<host>/evidence/<fid>.png)
write-reports.mjs    → scaffold one report per confirmed       (out/<host>/reports/<fid>.md)
  ↳ hunt-report agent writes each in professional house tone, screenshot embedded in Steps → reports/<fid>.md → [operator reviews & submits]
```

## Auth-aware multi-pass (anonymous / authenticated / per-role)
A site's surface differs by who is looking: the logged-out surface, the normal-user
surface, and the admin surface are three different maps. Map each one, then diff them —
the DIFFERENCE is where the access-control and IDOR bugs live.

```
ROLE=anon  node surface-mapper.mjs "https://t/"     # logged-out pass (self-clears cookies + storage)
ROLE=user  node surface-mapper.mjs "https://t/"     # log the browser in as a normal user first
ROLE=admin node surface-mapper.mjs "https://t/"     # log the browser in as admin first
node surface-diff.mjs out/<host>                    # compare the passes
  → ROLE_ORDER="anon,user,staff,admin"  sets the privilege order (low→high) if the names aren't obvious
```
Each pass writes a full dump to `out/<host>/roles/<role>/`. `ROLE=anon` clears the session
itself (and warns if in-scope cookies survive — log out manually then).

### Automated per-role login (creds.env) — one command
Instead of logging the browser in by hand per role, drop a `creds.env` next to the scripts
and the mapper logs itself in for each role. Format (see `creds.env.example`):
```
LOGIN_URL=https://t/login      # the login form
USER_SEL=input[name=email]     # optional — omit to use default email/username/password selectors
PASS_SEL=input[name=password]
SUBMIT_SEL=button[type=submit] # optional — omit to submit the form
SUCCESS=/dashboard             # optional — proof login worked (URL substring or a CSS selector)
ROLE_user=alice@x.com:userpass
ROLE_admin=bob@x.com:adminpass # password may contain ':'; only the first ':' splits user:pass
```
Then the whole thing is ONE command:
```
node recon-roles.mjs "https://t/"
```
It runs the anon pass (self-clearing) + one auto-login pass per `ROLE_*` + the diff.
Each role login clears the session first so roles never bleed together; verifies success
(`SUCCESS`, else "moved off /login + got a cookie"); and **never logs the password**.

**creds.env is secret — never commit it** (the shipped `.gitignore` already excludes it).
Auto-login handles standard form logins; SSO / MFA flows may need a manual pass instead
(log in by hand, then `ROLE=user node surface-mapper.mjs <seed>`). Only ever run this against
a target you are authorized to test.

`surface-diff.mjs` writes:
- `surface-diff.md` / `.json` — every endpoint labelled **public** (anon-reachable),
  **authed-common** (all logged-in roles), or **role-gated** (some roles only), with which roles saw it.
- `access-control-candidates.json` — the payoff: every endpoint a HIGHER-privilege role
  reached that a LOWER role did **not**, phrased as a concrete two-role test ("as `user`,
  request `GET /admin/...` — a higher role reached it; you should get 401/403/404, not the
  resource"), pre-routed to `hunt-access-control` (URL/verb authz) or `hunt-idor` (object-ref params).

Feed `access-control-candidates.json` to the `hunt-access-control` / `hunt-idor` specialists
as **high-priority** jobs — they are real privilege boundaries observed on this target, not
guesses. Then run analyze → dispatch → specialists per role as usual (each role hunts its own surface).

### Access-control by cross-role REPLAY (owned by the access-control AGENT)
`surface-diff` finds *where* the roles differ; the **hunt-access-control / hunt-idor agent**
does the testing itself — collection prepares the data, the agent reasons and tests. The
collector already saved, per role, the requests+responses (`traffic.json`) and the session
cookie (`storage.json`).

Preparation (no traffic):
```
node build-access-matrix.mjs out/<host>   # harvest real ids + build the role×request replay plan (access-matrix.json)
```
Then the access-control agent is launched (as a specialist) with the matrix and the per-role
sessions, and it performs the replays itself using the **`send-as.mjs`** tool as its hands:
```
AUTHORIZED=1 node send-as.mjs out/<host> <role> <METHOD> <url>   # send ONE request as that role; returns the response
```
The agent's method (this is in the hunt-access-control / hunt-idor skills):
- **Vertical (forced-browse):** take an endpoint a higher role hit that a lower role did not → `send-as` it as the lower role + anon. Oracle: a denied caller must get **401/403**; a **2xx** (or a reached-handler **404/400/500** on a write) = it got **through the authz gate** → test the body, write the finding.
- **Horizontal (IDOR):** `send-as` an id-bearing request under another identity **keeping the real id** → if the response body is the *owner's* object (not a generic page), that's cross-tenant exposure.
- **Writes, recoverable only:** `send-as` lets GET/HEAD/PUT/PATCH through (PUT/PATCH is used as an idempotent **no-op write-back** — read current value, write the same value back as the lower role: proves write-authz, changes nothing). It **refuses** a DELETE or destructive POST against a *real* id — use the throwaway id (`999000999`) for the gate oracle, or `--disposable` for an operator-sanctioned throwaway object. So real data is never destroyed.

The agent writes confirmed findings to `findings/hunt-access-control.json` / `findings/hunt-idor.json`
itself (owner-data checked, not mechanical guesses), then `merge-findings.mjs` folds them in.

## Why one agent per vulnerability (not one agent for all)
A single agent testing every class suffers **completion bias** — it checks a box and
moves on. A specialist that owns exactly one class, loaded with that class's skill, goes
deep where a generalist stops. The specialists share a **no-veto ledger**: a specialist
finding "nothing" records `no-signal`, it does not close the param for anyone else. The
dispatcher already guarantees **coverage** (every param is a candidate for every core
injection class) and **dedup** (templated URLs collapsed), so specialists spend budget on
depth, not breadth.

## Run it

### 1. Prepare briefings (no traffic)
```
node run-specialists.mjs out/<host>
```
Writes `out/<host>/briefings/<vuln>.md` (one per specialist) and `_plan.json` (the spawn
plan, highest deep-budget first). Plan-only unless you pass `AUTHORIZED=1`.
Tunables: `DEEP_SCORE` (default 12) and `MAX_DEEP` (default 40) control how many jobs each
specialist tests deeply vs probe-only.

### 2. Launch one subagent per briefing
For each entry in `_plan.json`, spawn a general-purpose subagent whose **prompt is the
briefing file's contents**. Guidance:
- **Batch it.** Launch the specialists with the largest `deep` budget first; run several
  concurrently but keep the batch sane (≈5-8 at a time) so results stay manageable.
- Each subagent: loads its `hunt-<vuln>` skill, works ONLY its jobs, applies
  probe→selective-deep, validates before claiming, and **writes `out/<host>/findings/<vuln>.json`** in the schema its briefing specifies (even if empty).
- Subagents edit files only — they do not commit. They report back one summary line.
- Never let a specialist test out of scope or run a destructive payload, whatever its jobs say.

### 3. Revalidate — BARRIER: only after EVERY specialist has finished
Wait for all specialist subagents to finish writing `findings/<vuln>.json`, then run the
independent false-positive gate (Phase 7):
```
node validate-findings.mjs out/<host>      # assemble all findings → validation/worklist.json + briefing.md
```
Launch **ONE `hunt-revalidate` agent** with `validation/briefing.md` as its prompt. It is
independent of the specialists — it re-tests each finding FRESH and adversarially (tries to
disprove it), applies the `triage-validation` 7-Question Gate + each class's false-positive
rules, and writes a verdict per finding to `validation/verdicts.json`
(`confirmed` / `false-positive` / `inconclusive`). This is a hard barrier: do not start it
until the whole fan-out is done, and do not write the final report until it has run.

### 4. Merge into the final report
```
node merge-findings.mjs out/<host>
```
Writes `out/<host>/report.md` + `report.json`. With verdicts present, **only findings the
revalidation agent CONFIRMED are submittable**; false positives are listed in a "Ruled out"
section with the reason; inconclusive ones stay pending. (Without verdicts it still runs, but
labels the report "revalidation NOT RUN" — always run Phase 3 first.)

### 5. Write submittable reports (Phase 8)
First capture a REAL screenshot for each confirmed finding (in-browser, as the finding's role):
```
AUTHORIZED=1 node capture-evidence.mjs out/<host> <fid> <METHOD> <url> [role]   # → evidence/<fid>.png
```
(Run it per confirmed finding — the `fid` is in `report.json`/the scaffold. It injects the role's
session, navigates to the proving URL, and screenshots the live render. Genuine captures only; if it
fails, no image is written and the report keeps the verbatim output — never fabricate one.)
Then scaffold and write:
```
node write-reports.mjs out/<host>      # scaffold one report per CONFIRMED finding (OWASP/CWE pre-filled; embeds evidence/<fid>.png in Steps if present)
```
Launch the **`hunt-report`** agent with `reports/_briefing.md`. It follows
`REPORTING-FORMAT-TEMPLATE.md` and writes each `reports/<fid>.md` in the house tone — formal
third-person "we", no contractions, no hedges, honesty-first, forward-framed impact — and sets the
CVSS v4.0 vector. Only confirmed findings get a report. **Submission to the platform stays human:**
the operator reviews each report and submits it.

## Running within a token / session budget (waves + resume)
Agents cost tokens; scripts are ~free. Keep the fan-out affordable:

- **Spawn specialists in WAVES, not all at once.** `run-specialists.mjs` groups them into waves of
  `WAVE_SIZE` (default 4), **highest-value classes first** (rce/sqli/ssrf/idor/access-control/auth…),
  and prints the wave list + `_plan.json`. Launch one wave, let it finish, then the next. If the
  session runs low, the important classes are already done.
- **Resume, never restart.** Every specialist writes `findings/<vuln>.json`. Re-running
  `run-specialists.mjs` **skips any specialist that already has findings** (set `FORCE=1` to redo one).
  So across sessions you only run what's left. `node hunt-status.mjs out/<host>` shows, per phase,
  what is done vs pending — check it on resume.
- **Revalidation is ONE agent**, not one per finding — it sweeps the whole worklist in a single
  context. Keep it single.
- **merge-findings / write-reports / surface-diff / build-access-matrix are scripts** — safe and cheap
  to re-run anytime; never burn an agent on work a script already does.
- Tighten knobs for a first pass: `MAX_PAGES`/`MAX_DEPTH` (mapper), `DEEP_SCORE`/`MAX_DEEP`
  (run-specialists), `MAX_REPLAYS` (access testing); widen only on promising areas.

## Operating rules
- **Authorization is a precondition, not a step.** If the target is not authorized, stop
  at briefings (plan-only) and hand those to the operator.
- **A clean negative is a result.** An empty findings file with filled coverage is
  success, not failure. Never invent findings to fill a report.
- **Validation before submission.** The merge step will not promote anything to
  "confirmed" that a specialist did not prove; fix that in the specialist, not the report.
- **Re-runnable.** Re-running a specialist overwrites only its own findings file; re-merge
  to refresh the report.

## Related
- `hunt-dispatch` — fingerprints the target and loads the right skill set (the stage before this).
- Every `hunt-<vuln>` skill — the method source each specialist loads.
- `triage-validation` — the confirmation discipline the specialists and the merge gate enforce.
