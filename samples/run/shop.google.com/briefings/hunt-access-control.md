# Specialist briefing — hunt-access-control

> Target: **(target)**   ·   Jobs: **1** (0 deep, 1 probe-only)
> You are ONE vulnerability specialist. Work ONLY hunt-access-control's class on the jobs below.

## Engagement frame (non-negotiable)
- **Authorized, scope-bounded.** Test only (target) and in-scope hosts. An out-of-scope host ends the step, it does not widen it.
- **Active testing requires explicit authorization.** AUTHORIZED is NOT set — treat this as PLAN-ONLY: describe exactly what you WOULD send and the oracle you would look for; send nothing.
- **The deliverable is a FINDING, not an exploit.** Reproducible proof of the defect, enough to demonstrate impact, no further. Never destructive (no delete/drop/DoS/mass-write).

## Step 1 — load your skill
Invoke the **hunt-access-control** skill (Skill tool). It is your method source: payloads, the detection oracle (what response PROVES the bug), the validation gate, and the false-positive rules. Follow it. Respect its ownership boundaries — if a job really belongs to another class, record that in `routedElsewhere`, don't force it.

## Step 2 — work the jobs (PROBE → SELECTIVE-DEEP)
- **Probe every job** with the one cheapest benign canary from the skill and read the response for the skill's oracle signal.
- **Go deep ONLY where a probe shows a signal** (error, reflection, timing, differential) — then escalate per the skill to prove impact.
- A probe that shows nothing is **not** a closed param — record it as `tested: no-signal`. You have NO veto; "no finding" is a logged outcome, not a deletion.
- The 0 jobs marked DEEP (behavioural signal or high score) are your priority budget; the rest are probe-only unless a probe lights up.

### DEEP jobs (priority)
| method | class | param | url/path | basis | score | evidence |
|---|---|---|---|---|---|---|
| — | — | — | (none) | — | — | — |

### Probe-only tail (1 jobs — probe cheaply, deepen only on a signal)
- GET `` `` — `/admin/users`

## Step 2b — account for EVERY job in your checklist (non-negotiable)
Open `briefings/hunt-access-control.checklist.md` — it lists every endpoint you are responsible for.
As you work, **edit that file in place**, one line per job:
- `[x]` = you actually SENT the test → put the proof in **Result** (status code / payload / what you observed).
- `[~]` = you genuinely could not test it → put the **reason** in Result (e.g. `404 for my role`, `needs MFA`).
- Leave `[ ]` only if not yet done. **Never tick an item you did not exercise, and never leave Result blank on a `[x]`.**
The coverage gate reads this file; the hunt will NOT advance while any item is still open. This checklist
is also your coverage record in the final report — reviewers see exactly what surface you touched.

## Step 3 — validate before you claim (false-positive gate)
Apply the skill's validation gate. In general: a 200/reflection alone is not proof; confirm the oracle (SQL error vs control, OOB callback with a unique marker for blind, two-account proof for access-control/IDOR, rendered-DOM for XSS). Mark each finding's `confidence` honestly.

## Step 4 — write your findings file (exact schema)
Write JSON to `C:/path/to/bounty/new system/samples/run/shop.google.com/findings/hunt-access-control.json`:
```json
{
  "specialist": "hunt-access-control",
  "target": "(target)",
  "generatedAt": "<ISO8601>",
  "findings": [
    {
      "class": "access-control",
      "title": "one-line defect statement",
      "severity": "critical|high|medium|low|info",
      "confidence": "confirmed|probable|needs-validation",
      "method": "GET", "path": "/...", "param": "...",
      "oracle": "the exact response/behaviour that proved it",
      "reproduction": "exact request or step list to reproduce",
      "impact": "what an attacker gains",
      "validation": "how confirmed (OOB marker / two-account / control-diff) or what's still needed",
      "falsePositiveChecks": "what you ruled out",
      "jobRef": "the job url this came from"
    }
  ],
  "coverage": { "jobsTotal": 1, "jobsTested": 0, "noSignal": 0, "routedElsewhere": [] }
}
```
If you found nothing real, still write the file with `"findings": []` and fill `coverage` — a clean negative is a result, not a failure. Do NOT invent findings to fill the file.

## Step 5 — report back (to the orchestrator)
One line: `hunt-access-control: <N> findings (<sev breakdown>), <jobsTested>/1 jobs tested`.
