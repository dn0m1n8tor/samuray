---
name: hackerone-reporting
description: "Everything for filing a HackerOne report — our house style for writing it, plus the platform mechanics that differ from Intigriti/Bugcrowd. Writing: the report skeleton and what each section is for, first-person voice with contractions and an em-dash budget, the mandatory 'What I haven't proven' section, per-step inline {F<id>} images, and the evidence rules that catch mislabelled or duplicate screenshots before they ship (hash every file; a filename is a claim; OS window capture for cross-origin iframes because DOM capture renders them blank; prove negatives with a positive control). Platform: the four-step form (Asset -> Weakness -> Severity -> Proof of Concept) and its exact field names and selectors, the 150-character Title limit, HackerOne's CVSS 3.0 calculator and its forced CR:H/IR:H/AR:H inflation (NOT 3.1, NOT 4.0), severity-band-to-bounty and asset-tier mapping, program-restricted weakness taxonomies, Report Assistant vs free-form, attachment handling and removal, why Create Draft silently fails, the hard rule that reports CANNOT be edited after submission, identity verification and Signal/trial reports as submit-blockers, auto-triage bots that close reports in under a minute, Informative/N-A reputation damage, Request Mediation, and browser-automation notes. Use when writing, reviewing, drafting or submitting anything on HackerOne. Pairs with triage-validation (the submit/no-submit gate) and evidence-hygiene (redaction)."
sources: hackerone, engagement-notes
---

# HACKERONE REPORTING

One skill for HackerOne: **how we write the report** and **how the platform behaves**.
`triage-validation` decides whether to file at all; `evidence-hygiene` owns redaction.

Everything here was read off the live platform or learned the hard way on report **#4156116**
(ExampleCorp, ExampleAuth widget token disclosure, submitted 2026-10-29, High, 8 inline images). Where a
value is program-configurable it says so.

---

## 0. The two rules that cost the most

> **1. You cannot edit a report after you submit it.**
> The form says so on the review step: *"Please review your report details before submitting your
> report as editing after report submission is not possible."* You get follow-up comments and that's
> all. A typo'd endpoint, a wrong vector, a duplicate screenshot: permanent. Proofread in Preview.

> **2. A report can be closed by a bot in under a minute, and it counts against you.**
> Observed live: submitted 4:15pm UTC, auto-comment 4:16pm, closed **Informative** 4:16pm, severity
> auto-dropped Critical → None. The bot's canned message was about *OTP bypass* and had nothing to do
> with the report (a hardcoded PCI credential). Mis-triage is not rare and it's fast. See §13.

---

# PART A — Writing the report

## 1. The skeleton

Section order, as shipped on #4156116. Keep it unless the finding genuinely needs otherwise.

```
Summary                                  3 short paragraphs, no more
Vulnerability Details                    type / CWEs / CVSS vector / affected URLs / the vulnerable code
Steps to Reproduce                       numbered, each step with its own screenshot
<the obvious follow-up question>         a named section answering what the triager will ask next
Impact                                   what the attacker walks away with
Two things I expect to be raised         pre-empt the two likeliest pushbacks, by name
Recommended Fix                          primary fix first, then hardening
What I haven't proven                    MANDATORY — see §3
Test artifacts I created                 accounts made, state changed, what to clean up
Attachments                              token -> file -> step table
```

Two of those headings do unusual work and are worth keeping:

- **"Can't the user just change their password?"** — titled as the *triager's question*, not as a
  feature of the bug. If you can predict the follow-up, answer it inline and save a round trip.
- **"Two things I expect to be raised"** — name the downgrade arguments (*"reCAPTCHA protects this"*,
  *"this needs unlikely user interaction"*) and kill them with evidence before triage raises them.

### Summary is three paragraphs

1. What the bug is, mechanically, in one breath.
2. What *I* did to confirm it, with concrete artefacts (origin, account, what came back).
3. What the attacker needs — usually a list of what they *don't* need.

No preamble, no "this report describes". The first sentence is the vulnerability.

## 2. Voice

Write like a person who found a bug and wants it fixed, not like a document.

- **First person.** "I confirmed this with my own test account", not "it was confirmed".
- **Contractions.** `don't`, `isn't`, `that's`, `there's`, `couldn't`. Zero contractions across 14k
  characters reads as machine-generated. Roughly one per 500 characters of prose.
- **Em-dash budget: under ~12 in a full report**, preferring notation (CVSS lines, tables) over prose.
  Twenty-plus in body text is the loudest tell.

  ```
  BAD   redeemed the same token again — it still worked.
  GOOD  redeemed the same token again. It still worked.

  BAD   Create the frame after `load` — written statically, the widget's scale() reads …
  GOOD  Build the frame after `load`. If you write it statically the widget's scale() reads …
  ```
- **Never "could potentially", "may allow", "an attacker could".** Either it does it or you haven't
  proven it. If unproven, it belongs in §3, not in Impact.
- **Don't over-bold.** Bold the two or three facts that decide severity. Forty bold runs means none land.
- **Short declaratives at the decisive moments.** "That's the whole attack, in five steps."

## 3. "What I haven't proven" is mandatory

Every report gets this section, listing real limits, not decorative ones.

> - **That the server grants a game session.** I showed the captured values are the four the game SDK
>   stores, and that injecting them switches the stored identity. I couldn't get the server-side
>   loader to accept them. […] Client-side identity acceptance is proven; a server-granted session is
>   not, and I'm not claiming it.

Why it earns its place:

- It's the clearest signal a human tested this and knows the edges. Nothing generated writes an
  unprompted limitation against its own severity.
- It pre-empts the question triage would otherwise send back.
- It protects the claims you *do* make. Three honest limits make the rest read as trustworthy.

**Corollary:** if a specialist, chain agent or earlier draft claims something the evidence doesn't
carry, the claim moves here or comes out. It never stays in Impact in softened form.

## 4. Evidence discipline

### Every step gets its own image, embedded inline

Mechanics in §10. An attachment listed only at the bottom is evidence nobody connects to a step.

A step with no image says so, and says why:

> **No screenshot for this step.** The `trial` / `dormant` baseline can't be re-captured — the defect
> consumed it, and the account has been `subscribed` / `active` ever since. A screenshot taken today
> would show the post-exploit state and wouldn't evidence this step.

Never borrow a nearby screenshot to fill the gap.

### Hash every file before it goes up

```bash
sha256sum evidence/*.png | sort      # identical hashes = the same capture under two names
```

On #4156116 a file named `PROD-password-changed.png` was **byte-identical** to a capture taken
2h44m earlier during a *preproduction* run, and it had been uploaded **four times**. Caught by
hashing, not by looking.

- **A filename is a claim.** `PROD-` asserts which environment produced those pixels. Can't back it,
  rename it.
- **Never present one image as two steps.** If two steps would use the same bytes, one has no
  screenshot — write that instead.
- **De-duplicate before creating the draft.** Re-uploading adds another `F<id>`, it doesn't replace.

### The caption must describe what the pixels actually show

The worst catch on #4156116: two screenshots showed an **empty** red dashed box captioned
"Everything inside the red dashed border is ExampleCorp's genuine login widget". The widget was missing.

Cause: a **DOM-render screenshot**, and a browser never hands cross-origin iframe pixels to one. The
frame was alive — the console *in the same image* logged `[frame] created ->` the CDN URL and seven
messages back — but a triager shouldn't have to reason that out from a blank box. It reads as "the
attack doesn't work", or as fabrication.

- **For anything involving a cross-origin iframe, capture at OS level** (window capture through the
  compositor). Tab-capture APIs may also refuse with `tabCapture failed … activeTab permission`.
- **Look at every screenshot before it ships** and ask: does the viewer *see* the claim?
- The replacement put the attacker origin in the address bar, the production frame URL in the
  console, and the rendered widget inside the border, in one frame. One honest image beat two.

### Prove negatives with a positive control

A "nothing happened" claim is worth nothing unless the thing that *should* happen does.

```
POST {}                              -> 400 "subscriptionType" is required     control
POST {"subscriptionType":"MONTHLY"}  -> 400 "token" is required                control
subscribed-since before/after        -> identical          => the route alone writes nothing
```

Same for endpoints you cite as proof. On a sibling engagement a report claimed
`GET /api/credit-card-details` → "200, no card returned" as proof no payment instrument existed. The
endpoint didn't exist: it returned the SPA index, byte-identical to a deliberately invented control
route, with `Server: AmazonS3` instead of `CloudFront`. **The request never reached the API.** Check
`Server`/`Via` headers and a nonexistent-path control before citing any endpoint as evidence.

## 5. Disclose what you left behind

If testing changed state on the target, say so plainly and ask them to undo it. This is remediation
input, not an apology.

> As a direct result of this defect, **two accounts are currently sitting as paying subscribers with
> no payment instrument**, and I couldn't clean them up myself. […] I deliberately didn't attempt a
> cancellation: `POST /api/cancel-subscription` and `DELETE /api/churn` are irreversible on a shared
> test account. **Please reset the subscription state of customers 412574 and 412577.**

Include what changed, which identifiers, why you didn't revert it, what you want them to do, and
re-verify it's still true the day you submit. List under **Test artifacts I created**: accounts
registered, passwords changed, where the attacker page was served from, and an explicit line that no
other user's data was touched.

---

# PART B — The platform

## 6. The submission form — four numbered steps

Draft opens at `hackerone.com/<program>/reports/new?type=team&report_type=vulnerability`.

| # | Step | Notes |
|---|---|---|
| **1** | **Asset** | *"Select the attack surface of this issue."* Each row shows its **maximum eligible severity** and whether it's **Eligible for bounty** — read before writing, it caps your payout. Domains, mobile package names, Steam app ids and bare numeric app ids share one list. |
| **2** | **Weakness** | *"…Select the best match or **submit a separate report for each distinct weakness**."* That clause is the platform telling you not to bundle. |
| **3** | **Severity** | Calculator + "Submit report with severity" toggle. **CVSS 3.0, not 3.1** — §8. |
| **4** | **Proof of Concept** | *"The proof of concept is the most important part of your report submission."* Required: **Title\***, **Description\***, **Impact\***. Attachments live here. |

Then **Review and Submit**, with `Create Draft` / `Submit Report`.

- **Title: 150 characters** (live counter). Intigriti's limit is 100 — don't reuse a title across
  platforms without re-checking. *"A clear and concise title includes the type of vulnerability and
  the impacted asset."*
- **Description\***: *"What is the vulnerability? In clear steps, how do you reproduce it?"* Markdown,
  `Write`/`Preview` tabs. Steps go here — there's **no separate Steps field** unless you use Report
  Assistant (§9).
- **Impact\***: *"What security impact can an attacker achieve?"*
- Everything is **Parsed with Markdown**. Fenced code renders as collapsible `Code • <N> Bytes`;
  images render inline with their `F<id>` label.

## 7. Asset selection sets your ceiling

Many programs tier their assets, so the *same bug* pays differently by domain:

| Tier | Critical | High | Medium | Low |
|---|---|---|---|---|
| Tier 1 | $5,000 | $1,000 – $1,500 | $300 | $100 |
| Tier 2 | $3,000 | $750 | $150 | $0 |
| Tier 3 | $1,500 | $500 | $0 | $0 |

- **A Medium on a Tier 3 asset pays nothing.** Check the tier before writing.
- **If a bug reproduces on several assets, file against the highest-tier one** and name the others in
  the body. The wrong row silently caps the reward.
- Honour per-asset narrowing like *"we accept only critical submissions"*, or it closes N/A.

## 8. CVSS — 3.0, and the calculator inflates it

The calculator is labelled **"CVSS 3.0 HackerOne"**:

```
CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N/CR:X/IR:X/AR:X
```

1. **It's 3.0, not 3.1.** Base metrics match in practice, but write the vector the platform asked for.
2. **It's not 4.0.** Rescore anything scored 4.0 internally; the band can move (7.1 under 4.0 can land
   6.5 under 3.x, High → Medium).
3. **It carries CR / IR / AR** (environmental requirements), starting at `X`.

**The calculator forces `CR:H/IR:H/AR:H` and there's no control to change it.** There are exactly 22
metric buttons (AV 4, AC 2, PR 3, UI 2, S 2, C 3, I 3, A 3); the environmental metrics aren't exposed.
So the sidebar records the inflated number:

```
CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N/CR:H/IR:H/AR:H   ->  sidebar: High (8.6)
                                      same vector, base score ->  7.1
```

Don't let that silently contradict your write-up. State both:

```
**CVSS 3.0 (base):** 7.1 (High) — `CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N`
*(HackerOne's calculator appends CR:H/IR:H/AR:H by default, which displays as 8.6.
The base score is 7.1, and 7.1 is what I'm claiming.)*
```

| Band | CVSS range |
|---|---|
| Low | 0.1 – 3.9 |
| Medium | 4.0 – 6.9 |
| High | 7.0 – 8.9 |
| Critical | 9.0 – 10.0 |

**Severity is triager-set and contestable.** The band must match what Impact demonstrates — if your
prose argues Medium and your vector says High, you've handed them the downgrade. When the honest
vector lands a band low, argue the gap in prose on business grounds; CVSS has no metric for revenue
loss. An unexplained `S:C` reads as padding.

### When the program's taxonomy lacks your CWE

Weakness lists are **program-restricted**. Confirm absence with a **positive control**:

```
search "Session"  -> Insufficient Session Expiration(CWE-613); Session Fixation(CWE-384)   search works
search "Origin"   -> 0 results                                                              genuinely absent
search "346"      -> 0 results
```

Without the control you can't tell "absent" from "my search is broken". File under the weakness
matching the **defining mechanism** and name the real CWEs in Vulnerability Details. #4156116 went in
as `Information Disclosure (CWE-200)` with CWE-1021 / 346 / 613 in the body, because ExampleCorp's list
has none of them.

## 9. Report Assistant vs. plain submission

The choice is visible in the submitted report forever (*"Submitted with Report Assistant"*).

- **With Assistant** — scaffolds Description into `Summary:` / `Steps To Reproduce:` /
  `Recommendations:` / `Supporting Material/References:`.
- **Submit without Report Assistant** — free-form markdown.

**Which:** the Assistant's headings match what triagers scan for and cost nothing. Go free-form when
you need structure it can't express (a causal argument, a table of ruled-out alternatives, a severity
section) — then reproduce those headings by hand so the triager's eye lands where it expects.

**It is not a quality shield.** A report submitted *with* Report Assistant, with a 401→200
differential and working PoC, was still auto-closed Informative in one minute.

## 10. Attachments and the `{F<id>}` token

- Upload by drag-and-drop or file picker in the PoC step. **Max 250MB per file.** There's also
  **Record a demo** for video.
- Each upload gets `F<id>: <filename>`. In the rendered report images appear as
  `Image • <size> • F<id>: <name>`.

**Embed inline** with the id in braces on its own line:

```markdown
**1.** Confirm framing is not restricted:

{F7129095}

**2.** Serve this from any non-ExampleCorp origin:
```

Unlike Intigriti's `{code}`, **no indentation is required** — H1 steps are usually bold-numbered
paragraphs, not list items, so the token sits flush left.

- **Uploading auto-inserts the token into the body**, usually at the very top. After three uploads
  you'll find `{F7129094}{F7129096}` stuck to the front. Strip and place them deliberately.
- **Write the whole body in one pass**, with every token already positioned.
- **Verify by reloading and counting rendered `<img>` elements**, not by trusting the markdown.

**Attachments on a draft CAN be removed**, though the control is unlabelled: each row carries an
`i.icon-cross` (no text, no aria-label); click its enclosing `a`/`button`. Free before submission,
impossible after.

## 11. Draft mechanics

**`Create Draft` fails silently until Asset, Weakness and Severity are all set.** With only
Title/Description/Impact it returns no error, shows no red field, and creates nothing.

Form content auto-saves server-side (not `localStorage`) and survives a reload, so it *looks* saved.
Verify properly:

```
hackerone.com/bugs?subject=user&view=draft   -> the draft must be listed, with an #id
```

Then confirm the sidebar reads `Editing (Draft)` with your Asset, Weakness and Severity. A form that
still shows your text is not evidence a draft exists.

**Uploads orphan themselves, then re-attach.** Files uploaded to the form persist against your
account and re-display on every fresh load even with no draft — easy to mistake for "my draft is
still there". When a draft is finally created, **every orphaned upload attaches to it**, duplicates
included.

**Editing a draft is a different surface from creating one.** Once a draft exists,
`/<program>/reports/new` **redirects to it** and `report_title` / `report_vulnerability_information` /
`report_impact` no longer exist. Editing happens via **Edit information**, a dialog with a **single**
`#description` textarea holding **Description and Impact concatenated** (Impact last), the attachment
list, and `Cancel`/`Save`. Read the current value and rebuild the whole body.

## 12. Submit-blockers that aren't form errors

- **Identity verification.** *"Verify your identity to submit to Bug Bounty Programs… Your draft
  report is auto-saved, and you can submit once you're verified."* Do it **before** you finish a report.
- **Signal requirement / trial reports.**
  > *"<Program> enforces a Signal Requirement that you do not currently meet. Submitting now consumes
  > a trial report… Failure to do so will result in your inability to submit additional reports."*
  > *"Signal Required: 1.0 — Your past-year Signal: not yet calculated — needs three closed reports"*

  Signal isn't computed until **three closed reports**. Until then every submission to such a program
  spends a trial report. Spend them on the finding with the strongest oracle, not the one you
  finished first.
- **Program-specific requirements** — mandated test-account domain, required header on all test
  traffic. Read Program Guidelines; breaking these closes the report N/A regardless of merit.

**Before writing**, the program page also tells you: average time to first response / triage /
bounty / resolution, response efficiency %, per-band average bounty **and the share of resolved
reports in each band** (51% Low tells you what they actually pay for), and whether it's **Managed by
HackerOne** (staff triage first — more consistent, one extra hop).

## 13. Triage outcomes, reputation, mediation

States: `New` → `Needs more info` → `Informative (Closed)`, with a sidebar carrying **Report Id,
Severity, Visibility, Asset, Weakness, CVE ID, Bounty, Retest**.

| State | Effect |
|---|---|
| Resolved | reputation + bounty |
| Triaged | reputation, bounty pending |
| Informative | **no bounty, reputation damage** |
| Not Applicable | **no bounty, worse reputation damage** |
| Duplicate | no bounty, no damage |
| Spam | severe damage |

Programs know this: one bot message read *"Please consider self-closing your report if it falls under
this vulnerability **to avoid reputation**."*

**Self-closing is a real lever.** If a bot's canned exclusion genuinely matches your finding,
self-closing costs less than an Informative. If it doesn't — and auto-responses frequently cite an
unrelated exclusion — don't self-close.

### Duplicate closes: check the original before accepting it

A `Duplicate` costs no reputation, so there's no damage to control — but automated triage closes
duplicates on surface similarity, and the sidebar gives you enough to audit the call. On #4156116 an
agent named `hackerone-agent` closed the report **8 minutes** after submission against a report from
**September 2024** that was still **Triaged** (i.e. unfixed, 25 months on) and rated **Low (0.1–3.9)**.

Read these three fields together, because they can contradict the closing message:

| Sidebar field | What it tells you |
|---|---|
| `Duplicate of #<id>` + `Duplicate title` | usually **Redacted** — you cannot read the original |
| `Duplicate submitted at` | an old original that is still open means the bug is unfixed |
| `Duplicate severity` | **the tell** — if it's far below yours, the two reports likely aren't describing the same impact |

**A severity gap is the argument.** If the agent says the original covers your finding, but the
original is rated Low and yours is High, one of those is wrong. Either the original doesn't contain
what the closing message claims, or it does and has been under-rated. Ask which — naming the specific
behaviour that drove your severity, with the transcript:

> Does #<id> actually document <the specific differentiator>? If yes I'm happy to be the duplicate,
> but the Low severity on it looks like it understates the impact. If it covers <the common part> but
> not <the differentiator>, I'd ask that this report be reconsidered on that part specifically.

Rules for the reply: ask a question rather than dispute the close, offer to accept either answer,
never demand a bounty, and state plainly what you can't verify (you can't see a redacted original).
Mention that the behaviour is still live if you re-checked it — that's useful to them regardless of
classification.

**Comment first, mediate only if they won't engage.** A duplicate close with a plausible original is
not a "clearly mis-triaged" close, so leading with mediation is the wrong move.

**Request Mediation** is for a clearly mis-triaged close (the stated reason doesn't describe your
finding, or a proven impact was waved off), not for a severity disagreement. Bring the specific line
of evidence that contradicts the close.

## 14. Evidence hygiene — H1 reports are permanent

Reports can be made public later, and live forever in the program's queue regardless.

- **Redact live secrets in the body.** If the finding *is* a leaked credential it has to appear, but
  nothing else should. Session cookies, bearer tokens, incidental third-party PII get blacked out.
- **Mask tokens in screenshots, not just text.** A redacted `Cookie:` line is undone by a screenshot
  of the same request with the cookie visible.

Route every artifact through `evidence-hygiene` before the upload box.

---

## 15. Pre-submit checklist

**Writing**

- [ ] Summary ≤ 3 paragraphs; first sentence is the vulnerability.
- [ ] Every reproduction step has an inline `{F<id>}`, or a sentence saying why it can't.
- [ ] **Opened every screenshot** and confirmed it shows what its caption claims.
- [ ] `sha256sum` across the evidence dir — no duplicate hashes, no filename claiming an environment
      the pixels can't support.
- [ ] "What I haven't proven" exists and lists real limits.
- [ ] No "could potentially" / "may allow" anywhere.
- [ ] Contractions present; prose em-dashes under ~12.
- [ ] State left on the target disclosed, with identifiers, re-verified today.

**Platform**

- [ ] Title ≤ **150** chars, names the vulnerability type **and** the impacted asset.
- [ ] **Asset** is the highest-tier row the bug reproduces on; cap and eligibility checked.
- [ ] **Weakness** is the best available match; absent CWEs named in the body with a positive control run.
- [ ] CVSS vector is **`CVSS:3.0/...`**; any platform-inflated score explained in the body.
- [ ] Claimed band matches what Impact demonstrates.
- [ ] No duplicate `F<id>` on the draft.
- [ ] Secrets masked in body **and** screenshots.
- [ ] Program Guidelines re-read for mandated accounts / headers / exclusions.
- [ ] Identity verification done; trial-report cost accepted if applicable.
- [ ] **Previewed every field** — you cannot edit after submitting.

---

## 16. What actually sells the report

In order:

1. **A screenshot that shows the claim**, with the attacker origin visible.
2. **Controls that exclude the boring explanation** — caching, a background job, coincidence, the
   route merely being touched.
3. **An honest limits section**, which is what makes a triager believe the rest.
4. **A named answer to the obvious follow-up**, before they ask it.

Not length. #4156116 is ~14k characters, mostly transcripts and screenshots, not prose.

---

## 17. Driving the form via browser automation

`eval` **works** on hackerone.com (unlike Intigriti, where CSP blocks it).

| Control | Selector | How to set it |
|---|---|---|
| Title | `#report_title` (`report[title]`, `maxlength=150`) | native value setter + `input` event |
| Description | `#report_vulnerability_information` | same |
| Impact | `#report_impact` | same |
| Draft body (edit mode) | `#description` | same — holds Description + Impact |
| Asset type | `#react-select-2-input` | **trusted keys only** |
| Weakness cluster | `#react-select-3-input` (aria-label `Search Weaknessess`, sic) | **trusted keys only** |
| Asset / Weakness rows | `li.result-list-item > button` | synthetic `.click()` works |
| CVSS metrics | 22 `<button>`s, in metric order | synthetic `.click()` works |
| Attachment remove | `i.icon-cross` in `.attachment-uploaded` | click enclosing `a`/`button` |

- **react-select menus don't open from synthetic events** — not `.click()`, not a dispatched
  `mousedown`, not setting the value. Focus the input via `eval`, then send a **trusted** `ArrowDown`,
  navigate with `ArrowDown`, commit with `Enter`. The focused option carries
  `daisy-dropdown__option--is-focus` (note `--is-focus`, not `focused`); `aria-selected=true` marks
  the *currently selected* value, a different thing.
- **You usually don't need the dropdowns.** Both asset and weakness lists render as
  `li.result-list-item` rows without picking a type or cluster, and those rows take a synthetic
  `.click()`. Selection confirms as `class="result-list-item active"` + `aria-pressed="true"`.
- **The two search boxes accept the native-setter trick** even though the dropdowns don't.
- **Large payloads** exceed the arg-length limit: base64 the text, append to `window.__buf` in ~24KB
  chunks across several `eval` calls, decode in-page with
  `new TextDecoder().decode(Uint8Array.from(atob(window.__buf), c => c.charCodeAt(0)))`.
- **Programmatic upload works.** Build a `File` in-page from decoded bytes, attach via `DataTransfer`
  to `input[type=file].dz-hidden-input`, dispatch `change`. You cannot drive the native file picker.
- **Always verify against the Drafts list**, never the form's own state (§11). For inline images,
  reload the report and count rendered `<img>` elements pointing at the attachment host.

---

## Related skills

- **`triage-validation`** — the 7-Question Gate. Run it **before** opening a draft; on a trial-report
  program, a failed gate is a trial report saved.
- **`evidence-hygiene`** — redaction of screenshots, HARs and logs before upload.
- **`report-writing`** — generic cross-platform templates and formulas. This skill overrides it for
  anything HackerOne.
- **`intigriti-reporting`** / **`bugcrowd-reporting`** — sibling platforms. Differences that bite:
  **Title 150 (H1) vs 100 (Intigriti)**; **CVSS 3.0 (H1) vs 3.1 (Intigriti)**; inline images by
  `{F<id>}` flush left (H1) vs `{code}` indented 3 spaces (Intigriti); **no post-submission editing (H1)**.
