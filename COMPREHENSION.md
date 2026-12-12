# Comprehension stage — understand the feature, then hunt it

> Status: **BUILT** (2026-10-09). Gated per target; `COMPREHEND=0` disables it (pipeline behaves
> exactly as before). The collector was left untouched — the flow sequence + GraphQL op names come
> from the `traffic.json` the crawler already writes, read at sort-time by `feature-cluster.mjs`.

## Why this exists

Most business-logic bugs are not payloads — they are a developer **invariant** that isn't enforced
server-side. "Only the owner can change this email." "You can't buy at a price you set." "An invite
only grants access to the party that sent it." You cannot see those invariants by fuzzing
parameters; you have to understand **what the feature is for, who it's for, and what must always be
true**. Traditional per-parameter testing skips this entirely.

The comprehension stage adds one agent per high-value target that **reads the JavaScript + endpoints,
works out each feature's purpose and invariants, derives abuse cases, and hands that business context
down to every other agent** — so they hunt with intent instead of blind.

It reframes business logic as: **find where an assumed invariant isn't enforced server-side.**

## Non-negotiable guardrails (why it never lowers quality)

The stage is built to be a **one-way ratchet on quality**: enriched where it helps, identical to
today everywhere else, with no path for a bad guess to become a bad report.

1. **Context is ammo, never a filter.** Feature context only *adds* checklist lines and jobs. It
   never removes an endpoint, never lets an agent skip testing, and the **coverage gate is
   unchanged** — an agent still cannot close an endpoint it did not test. "The model found nothing
   interesting here" is not permission to skip.
2. **Abuse cases are hypotheses, not findings.** Downstream agents treat them as *leads to verify*.
   The **revalidation gate is unchanged** — every finding is still re-proven adversarially. A
   hallucinated invariant costs a little wasted probing; it can never produce a false report.

Because unmodeled/skipped surface still gets exactly today's treatment, the **worst case for any
endpoint is the current baseline.** Quality only goes up or stays equal.

## Cost model (this does NOT multiply agents)

The comprehension agent does **not** spawn specialists. It changes *what the existing agents know*,
not *how many run*. Per target: `N specialists` → `N + 1` (one comprehend agent). Abuse cases become
checklist lines / jobs on the specialists that **already run**, never new agents.

Cost is bounded by:
- a **script pre-pass** (`feature-cluster.mjs`, ~0 tokens) that does all the grep/clustering, so the
  agent is fed a compact map, not raw JS dumps;
- **feature scoring + a top-N cap** — the agent deep-reads only the highest-value features (money /
  auth / PII / privilege); the tail is still tested, just unmodeled;
- **gating** — comprehension runs only when it's worth it (authenticated app, has forms / multi-step
  flows, surface above a threshold). Static marketing pages skip it.
- one compact `feature-model.json`, written once, read many times by scripts (free).

Net effect is roughly token-neutral: the business-logic specialist stops flailing (guessing intent,
re-reading JS, probing low-value endpoints) and spends its budget on real abuse cases.

## Where it sits in the pipeline

```
collect (crawl + js-collect)
      → analyze
      → feature-cluster.mjs        (script, ~0 tok — structure the surface)
      → ⚡ COMPREHEND agent          (NEW boundary — write feature-model.json)   [gated]
      → dispatch                    (inject feature context + seed jobs)
      → ⚡ specialists               (hunt with context)
      → coverage gate               (unchanged)
      → ⚡ revalidate                (unchanged)
      → ⚡ chain                     (now feature-aware)
      → report → rollup
```

## The flow, end to end

**1. feature-cluster.mjs (script, ~0 tokens)** — turn the raw surface into a feature map.
   - group endpoints by resource/path prefix (`/account/email`, `/store/checkout`, `/party/invite`)
   - tie each JS module/chunk + its fetch/XHR/GraphQL call sites + UI route + form to its cluster
   - cheap JS extraction: API call sites, client-side validation rules, feature flags, browser-side
     role checks, multi-step call sequences, signed/encoded param formats
   - **score** each feature by assets at stake (money / auth / PII / privilege / state change)
   - emit `features/_clusters.json` (the agent's worklist) + which features are above the deep-read
     cap and which are facts-only

**2. COMPREHEND agent (one per target, gated)** — understand, then model.
   - reads `_clusters.json`; for the top-N scored features, opens the actual JS (can drill into raw
     JS on demand); for the rest, reasons over the extracted facts
   - writes **`features/feature-model.json`** — per feature: purpose, actors, inputs, flow,
     **invariants**, assets at stake, client-side logic, and **abuse_cases** (each tagged to the
     specialist class(es) that should test it)
   - abuse_cases are explicitly labeled hypotheses

**3. dispatch.mjs enrichment** — push context down.
   - for each specialist job, look up the endpoint's feature and inject a **"Feature context"** block
     (purpose + invariants + relevant abuse_cases) into that specialist's briefing
   - seed `hunt-business-logic`'s jobs directly from abuse_cases → each becomes a **checklist line**
     (accountability: must be tested and ticked, or marked blocked with a reason)
   - route each abuse_case to the specialist(s) in its `maps_to` (idor / access-control / race /
     mfa-bypass / oauth / …)
   - hand `feature-model.json` to `build-chains.mjs` so chains reason at the feature level

**4. specialists / run-specialists.mjs** — the feature model is referenced in every briefing (like
   the existing WAF / session lines), so idor, access-control, race, oauth, business-logic all test
   *with intent*. Checklist and coverage gate unchanged.

**5. build-chains.mjs** — chain candidates now include feature-level logic, e.g. "email-change IDOR +
   no old-email notification = silent ATO."

## `feature-model.json` schema (per feature)

```jsonc
{
  "feature": "account-email-change",
  "purpose": "let a user change their login email",
  "actors": ["owner"],
  "inputs": ["new_email", "current_password", "otp"],
  "flow": ["request change", "email OTP", "confirm", "email swapped"],
  "invariants": [
    "only the account owner can trigger it",
    "the OLD email must be notified",
    "OTP must bind to this user + this new email"
  ],
  "assets_at_stake": ["account takeover", "PII"],
  "score": 9,
  "client_logic": ["OTP checked in JS before submit", "state held in a signed token"],
  "endpoints": ["POST /account/email/request", "POST /account/email/confirm"],
  "js_refs": ["account.chunk.js:..."],
  "abuse_cases": [
    {"hypothesis": true, "idea": "confirm email change without the OTP (server doesn't re-check)", "class": "business-logic", "maps_to": ["hunt-business-logic", "hunt-mfa-bypass"]},
    {"hypothesis": true, "idea": "swap the user id in the confirm step → change someone else's email", "class": "idor", "maps_to": ["hunt-idor"]},
    {"hypothesis": true, "idea": "race the confirm vs. OTP-invalidate", "class": "race", "maps_to": ["hunt-race-condition"]}
  ]
}
```

## Config knobs

- `COMPREHEND=0` — disable the stage entirely (pipeline behaves exactly as today).
- `COMPREHEND_SCORE_MIN=<n>` — gate: only run when any feature scores ≥ n.
- `COMPREHEND_TOPN=<n>` — how many features get the deep JS read (rest are facts-only).
- gated by default to authenticated apps / targets with forms or multi-step flows.

## Worked example

Take a target with an account area, a shop and a group-invite feature:

- `accounts.example.com` — email/password change (invariants: owner-only, OTP binds to user+new-email,
  old email notified). Comprehend tells `hunt-idor` to try the user-id swap in the confirm step, and
  `hunt-business-logic`/`hunt-mfa-bypass` to try confirming with an omitted/replayed code.
- `store.example.com` — checkout (invariants: price/quantity integrity, can't buy at a self-set
  price). Comprehend flags price/qty tampering and coupon-stacking as abuse_cases and tells
  `hunt-idor` the order object leaks purchase amounts cross-tenant.
- group/friend invites — invariants: an invite scopes only to the inviting group; abuse: invite-id
  reuse / scope widening.

## What shipped

1. ✅ `feature-cluster.mjs` — reads targets/surface-map/analysis/traffic/specs/pages/access-matrix,
   clusters by resource, scores by assets-at-stake, recovers the observed flow + GraphQL ops from
   `traffic.json`, applies the gate → `features/_clusters.json` or `features/_skip`.
2. ✅ `run-comprehend.mjs` → `briefings/_comprehend.md`; new boundary in `hunt.mjs` between analyze
   and dispatch; `hunt-queue.mjs` reports phase `comprehend`; `pipeline.mjs` emits the
   `hunt-comprehend` agent in `next.json` (`state:"agents", phase:"comprehend"`). (This also fixed a
   latent gap where the first specialists wave reported phase `ready` and the auto-driver couldn't
   spawn it — `hostPhase` now returns the precise boundary phase from the briefings on disk.)
3. ✅ `dispatch.mjs` seeds abuse-case jobs routed by `maps_to`; `run-specialists.mjs` renders them as
   accountable checklist lines (`«idea»`) and adds a per-specialist **Feature context** block.
4. ✅ `build-chains.mjs` consumes `feature-model.json` for feature-level chains (and will run a chain
   pass when there's ≥1 confirmed finding + modelled invariants, even with no catalog pattern).
5. ✅ `test.mjs` — 8 checks (cluster/score/flow, brief, dispatch seeding + routing, context block,
   checklist line, gate-skip). 43 total, all passing.

## Chosen defaults (resolved)

- **Placement:** separate stage feeding all agents, **gated to authenticated / high-value targets**
  (reusable context for every specialist; cheapest for the signal).
- **JS depth:** **deep per-feature read for the top-N scored features**, script-extracted facts for
  the tail, agent may drill into raw JS on demand.
