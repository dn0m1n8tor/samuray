---
name: bugcrowd-submission
description: "Write and file a Bugcrowd submission in the operator's house format: a SHORT, plain, first-person report a triager understands in two minutes (Summary, Setup, numbered Steps to reproduce with ONE screenshot indented under each step, an optional 'It gets worse' max-impact section, a 'For comparison' list of what is correctly blocked, Impact, Suggested fix, Severity with CVSS vector + honest fallback). Covers evidence rules (UI screenshot + real Burp Repeater capture, no PDF upload, inline embeds via Bugcrowd 'Copy as Markdown' URLs, max 20 attachments) and the exact Playwright workflow for the Bugcrowd form (target select, VRT search box, autosaving draft, clipboard paste of the description, attachment upload, Preview check, never clicking Report on the user's behalf). Use when a finding has passed triage-validation and is ready to be written up and filed on Bugcrowd. Pairs with bugcrowd-reporting (VRT/severity tactics) and triage-validation (kill-or-confirm gate)."
---

# Bugcrowd submission: house format and filing workflow

This was distilled from the Soteri FINDING-001 submission (2026-10-12), after the operator asked for a report that is "simple, clean and clear… so that a triager understands it and it sounds like a human is writing it".

Run `triage-validation` first. Use `bugcrowd-reporting` for VRT choice and severity rebuttals. This skill covers **what the report looks like** and **how to put it into Bugcrowd**.

---

## 1. Hard rules (operator decisions, do not re-litigate)

1. **Never upload the PDF** (or any generated report document) as an attachment, and never write "see the attached PDF". The submission must stand on its own in the description. The PDF is a local deliverable only.
2. **Short beats complete.** Target roughly 4–6k characters. Leave out the internal engineering record: rig traps, harness names, control-matrix tables, file paths of evidence JSON, dead-end lists. Keep that in `report/findings/*.md`, not on the platform.
3. **Human, first person, plain English.** "I opened…", "Soteri hides the finding as expected…". Use no marketing tone, no "could potentially", and no AI-ish hedging lists. Short sentences. Explain each step's *point* in a few words.
4. **One screenshot per step, indented under the step.** Steps form a real Markdown ordered list, and each image line is indented 4 spaces so it renders inside its list item. **No blank `&nbsp;` spacer lines.** The operator rejected those and asked for a "tab space".
5. **Honest severity.** State the CVSS 3.1 vector, the one-line reason for any contested metric (e.g. S:C), and the conservative fallback score. Never inflate. If a privilege test failed (e.g. a plain member got 403), say so under "For comparison". It makes the rest of the report more credible.
6. **Draft, not submit.** Fill and autosave the draft, verify the Preview, then hand over. The **terms checkbox, the Cloudflare check and "Report vulnerability" are the operator's** to click. Before handing over, tell them to invalidate any test session whose token appears in a Burp capture. The house rule is to not black out requests, so sessions get invalidated instead.
7. **Don't drive a browser the operator is using.** If the active tab is something you didn't open (another engagement's draft, Payments…), stop and ask.

---

## 2. Report template

Copy `template.md` (next to this file). The section order and tone are:

```
## Summary            2 short paragraphs: what is protected, what bypasses it, what leaks, one line on scope/versions
## Setup              own test site + 2 accounts (role of each), the objects created, relevant settings
## Steps to reproduce numbered list, 4–6 steps, **bold step title.** + one sentence, screenshot indented under it
## It gets worse: …   (optional) the max-impact variant in 2–3 sentences + 1–2 screenshots
                      then "For comparison:" bullets = what is correctly blocked / not affected
## Impact             1 paragraph, concrete, this app's threat model, no theoretical claims
## Suggested fix      1–2 sentences, root cause ("check X the same way Y already does")
## Severity           CVSS 3.1 score + vector, why the contested metric, the fallback score
```

**Title formula:** `"<feature name as shown in the UI>" <does what> <to whom/what>`. For example: *"Reviewed false positives" export leaks plaintext secrets from Jira issues the user is not allowed to see.* Use the UI's own words so the triager can find the button.

**Step-writing pattern:** `N. **As User X, <action>.** <where to click / what you see, one sentence>.` The first step is the victim/setup action if one is needed. The last step is the result, quoting the leaked value (truncated, e.g. `Zq7Lr2Vx9…`).

**Which screenshots (pick about 5–7, not all):**
- the UI step where the victim/admin does the precondition;
- the attacker being correctly denied by the platform (proves the boundary exists);
- the app's own UI correctly hiding it (proves the bug is an inconsistency, not a design choice);
- the attacker clicking the vulnerable feature;
- the **Burp Repeater capture of the leaking response**, with the leaked value highlighted via Burp's response search box;
- the max-impact result (one request, many objects).

---

## 3. Evidence rules

- UI screenshots: Playwright `page.screenshot` from the *attacker's* browser context at 1440×900. Never a full-desktop grab.
- Burp captures: real Repeater sends, cropped below the tab strip so the Burp title bar and other projects' tabs never appear. Use Burp's search box to highlight the key value (request `"path"`, response leaked string), then Esc to close the search-history dropdown. See `.claude/BURP-EVIDENCE.md` and the project's `scratch/soteri-burp-step.ps1` and `soteri-burp-chain.ps1` for the DPI-safe, foreground-verified GUI helpers.
- If the Burp instance belongs to another client project: use a fresh Repeater tab only, never screenshot shared HTTP history, crop tightly, and delete any navigation screenshot that shows the other client's data.
- One-time artefacts (for example signed download links usable once): run create → link → fetch as **one consistent chain** in Burp so the IDs in consecutive screenshots match.

---

## 4. Filing workflow (Bugcrowd form, Playwright)

URL: `https://bugcrowd.com/engagements/<program>/submissions/new`. The operator must be signed in, which needs 2FA: open the page and let them sign in.

Field ids, as observed 2026-10:

| Field | How |
|---|---|
| Title | `#submission_caption` (fill) |
| Target | `#submission_target_id` (select). List options first; pick the exact app and hosting. **Selecting a target immediately creates an autosaved draft** (URL becomes `/submissions/<id>/edit`). |
| VRT | Searchable combobox (textbox "Select a vulnerability type…"). Type with `pressSequentially`, read `[role=option]`, click the exact option, press Escape. It stores a slug (e.g. `broken_access_control`). |
| URL | `#submission_bug_url` (optional) |
| Description | `#submission_description`. Max 25,000 chars. Fill it by **clipboard**: `Set-Clipboard` from the UTF-8 file in PowerShell, then click the textarea, Ctrl+A, Ctrl+V in Playwright. Dispatch `input`/`change` and blur afterwards so the autosave fires. |
| Attachments | The **last** `input[type=file]` on the page, via `setInputFiles([...])`. **Maximum 20 files**: a larger batch is rejected as a whole ("Too many files selected"). |
| Terms checkbox, Report button | **Operator only.** |

**Inline images:** after the upload, each attachment has a "Copy `<file>` as Markdown" button. The embed format is:

```
![alt](https://bugcrowd.com/engagements/<program>/submissions/<draftId>/attachments/<attachmentId> "<file>")
```

Scrape the map rather than clicking 20 buttons:
`[...document.querySelectorAll('a')].filter(a => /\/attachments\//.test(a.href)).map(a => [a.childNodes[0].textContent.trim(), a.href])`.
Then write the description with `{{file.png|alt text}}` placeholders and replace them with `embed.mjs` (next to this file).

**Autosave:** "Save draft" stays disabled when nothing is unsaved, which is not an error. Look for "Saved less than a minute ago". Always **reload the edit URL and re-read every field** (title, target, VRT slug, URL, description length, attachment count, no `.pdf` attached) before handing over.

**Preview check:** click the Preview tab, scroll every `img[src*="/attachments/"]` into view, and assert that `complete && naturalWidth > 0` for all of them and that each sits inside an `li` (indented under its step).

**If the edit URL returns 404**, the draft has been submitted (or deleted). Do not keep editing. Report back and ask the operator.

---

## 5. Hand-over message (what to tell the operator)

- the draft link;
- a table of what is filled (title, target, VRT, URL, description length, attachments: N images, **no PDF**);
- the 3 remaining operator actions: invalidate the test sessions visible in the captures, tick the terms box, complete Cloudflare and click Report;
- any open scope question (e.g. pending support confirmation), and whether it blocks this finding.
