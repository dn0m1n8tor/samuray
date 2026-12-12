---
name: intigriti-reporting
description: "Intigriti-specific submission mechanics that complement report-writing/triage-validation — the platform details that differ from HackerOne/Bugcrowd and are easy to get wrong. Covers the draft submission form fields and their exact names, the 100-character Title limit, asset (Tier/Type) selection, the vulnerability-type taxonomy including the Generative AI & LLMs category (Prompt Injection, Insecure Output Handling, Sensitive Information Disclosure, etc.), Intigriti's CVSS 3.1 calculator (NOT 4.0) and vector mapping, the three markdown editors (Proof of Concept / description, Impact, Recommended solution), inline image embedding via the {code} attachment token (upload -> copy the {NNNNNN} code -> paste, indent 3 spaces to nest under a numbered step), markdown gotchas (data-URI images are stripped; the renderer prepends /api/file/), the per-researcher concurrent-submission limit ('Submission limit reached! Wait for your submission to be triaged') and what frees it, and browser-automation gotchas when driving the portal (CodeMirror content only persists on focus+real-edit; native inputs need a focused window for trusted keystrokes). Use when filing or drafting an Intigriti submission, mapping a finding to an Intigriti type/CVSS, embedding screenshots inline in steps, or scripting the Intigriti submission form. Pairs with report-writing (tone/templates), triage-validation (gates) and evidence-hygiene (redaction)."
sources: intigriti, engagement-notes
---

# INTIGRITI REPORTING — Platform-Specific Mechanics

`report-writing` owns tone/templates/CVSS-reasoning; `triage-validation` owns the submit/no-submit gates; `evidence-hygiene` owns redaction. This skill owns only the **Intigriti platform quirks** — the things that waste time if you don't know them.

## 1. The submission form (fields, in order)

A draft opens at `app.intigriti.com/researcher/inbox/submissions/draft/<program>/<draft>/create`. Fields:

| Field | Notes |
|---|---|
| **Title** | **Hard limit: 100 characters.** Over 100 → field is invalid (red border) and Submit stays disabled. Keep it a name+impact, ≤100. |
| **Select asset** | Pick from the program's in-scope asset list (each row shows asset · Type · **Tier**). A wildcard like `*.example.com` covers subdomains with no dedicated asset row — select the wildcard for those. Required. |
| **Endpoint / vulnerable component** | The affected URL (placeholder `https://example.com/vulnerable`). |
| **Type** | Vulnerability taxonomy (see §2). Required. |
| **Severity** | CVSS **3.1** calculator + a severity selector (see §3). |
| **Proof of Concept / description** | Markdown editor (CodeMirror). Main body. |
| **Impact** | Markdown editor. |
| **Recommended solution** | Markdown editor. |
| **Motivation** | Required free text on some programs (severity/justification). |
| **Attachments** | Upload files; also how inline images are stored (see §4). |

## 2. Type taxonomy

Types are grouped (Access Control Issues, Injection, Broken Authentication, Cryptographic issues, **Generative AI & LLMs**, …). Use the **Filter text** box to find one. Notable:
- **Generative AI & LLMs**: `Prompt Injection`, `Insecure Output Handling`, `Sensitive Information Disclosure`, `Training Data Poisoning`, `Model Denial of Service`, `Supply Chain Vulnerabilities`. Use these for LLM/chatbot findings instead of forcing a generic CWE.
- XSS lives under **Cross site scripting**: `CWE-79 Reflected / Stored / DOM-Based / Blind / Self Cross-Site Scripting (Cross site scripting)` — there is a parallel `(Mobile)` set; pick the web one.
- Many entries are `CWE-xxx <name> (Other)` — use when no precise group exists.
- Mapping tip: pick the type that matches the **defining mechanism**. Chained LLM "injection → data exfil via rendered link" is usually filed as **Prompt Injection** (lead) with Insecure Output Handling noted in the body; or Insecure Output Handling if you want to emphasise the output-rendering defect.

## 3. CVSS — Intigriti uses 3.1, not 4.0

The calculator metrics are **AV / AC / PR / UI / Scope / C / I / A** (that's CVSS **3.1**). Do not paste a 4.0 vector. Reference vectors:
- Reflected/DOM XSS, link-delivered, reaching another security scope (e.g., stealing a cross-subdomain session/identity): `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` ≈ **6.1 Medium**. Use `S:C` only when the vulnerable component's impact crosses into a different component/authority.
- LLM prompt-injection leaking the victim's own data via a clicked link, same app scope: `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` ≈ **5.4 Medium**.
- `UI:R` whenever the victim must open a link/click. `PR:N` for unauthenticated-reachable entry even if the payload runs in the victim's authed session.
Set all 8 metrics; the band must match the written severity.

## 4. Inline images in steps — the `{code}` token (the non-obvious part)

Intigriti does **not** embed images by URL or data-URI in the markdown. Instead:
1. Upload the image (Insert Image button, or Add attachments). It appears in the attachment list as `filename.png {NNNNNN}` — the `{NNNNNN}` is its **embed code**.
2. Put `{NNNNNN}` on its own line in a markdown editor → it renders the image inline. (The attachment's **copy** icon copies exactly this `{code}`.)
3. To nest an image **under a numbered step** (so it reads as part of that step), indent the token **3 spaces** (CommonMark list-item continuation):
   ```
   1. Do the thing.

      {178202}

   2. Next step...
   ```
   Indent the step's fenced code blocks 3 spaces too so the whole item stays together. **Do not indent 4 spaces** — that becomes a literal code block and the token won't render.

Markdown gotchas:
- **`data:` URI images are stripped** (render nothing). Don't bother.
- The preview renderer prepends `https://app.intigriti.com/api/file/` to image srcs, so bare paths/`file/<id>` break — only the `{code}` token works for uploaded attachments.
- Standard CommonMark otherwise (fenced code, tables, links).

## 4b. Check the program is ACCEPTING submissions before you do any live work

A program can be **suspended**. The detail page still renders normally — bounty table, rules of
engagement, scope, the lot — but every submission URL 404s and the platform says:

> *"This program is currently suspended. Suspended programs temporarily do not accept new
> submissions. However, we do expect this program to become active again in the near future.
> Existing submissions for this program will still be handled by the company without any exception."*

This is distinct from the per-researcher submission limit in §5: that one disables the Submit button
on a working draft, while a suspension removes the draft form entirely.

**Check it first, because live re-verification is not free.** House rule is to re-verify a finding on
the day you submit, and for some findings that means sending requests at production. On ExampleCo
(2026-10-29) a mutating request was sent to re-capture a screenshot, and only afterwards did the
suspension surface — so a production write happened for a submission that could not be made. Cheap
check, expensive omission. Order of operations:

1. Open the program and confirm a draft form actually loads.
2. Confirm you have a submission slot (§5).
3. *Then* re-verify the finding and capture evidence.

**A suspension is not a reason to drop a finding.** Existing submissions are still handled, the
program is expected to return, and the report keeps. Park it complete — fields, screenshots and
tokens ready — so it submits in one pass when the program reopens.

**If testing left state on the target, the suspension is a problem of its own.** You can't reach the
program through the platform, and that state keeps sitting on their production system. Note it, keep
the report's disclosure section accurate, and raise the channel question with the operator rather
than letting it drift.

## 5. Submission limit (why Submit is disabled)

Banner: **"Submission limit reached! Wait for your submission to be triaged."** Intigriti caps the number of submissions a researcher can have **awaiting triage** (trust/tier-based, counts across programs and includes open drafts in the slot view). When reached, **Submit stays disabled on every draft** — it is NOT a form error.
- The program page shows `N submission slot(s) remaining`; drafts consume the visible slots.
- **What frees a slot:** an existing pending submission gets **triaged/closed**; the cap also grows with reputation/tier.
- Prepare all drafts fully meanwhile — they submit in one click once a slot opens.
- **Do not attempt to bypass this limit.** It is the platform's own anti-abuse control, not an in-scope target; circumventing it is out of scope and against Intigriti's terms, even if asked.

## 6. Driving the form via browser automation (if scripting it)

- **CSP blocks `eval`** on app.intigriti.com; tools that reload-with-CSP-stripped work, but a stateful page gets wiped on reload — fill, then let autosave run before navigating.
- **CodeMirror editors only persist when focused + a real edit fires.** Setting `CodeMirror.setValue(...)` alone does NOT save to the server — on reload the editor is empty. Reliable pattern: `cm.focus(); cm.setValue(text); replaceRange(' ', end); replaceRange('', end-1, end); cm.save();` then wait for autosave. Verify by reloading and re-reading.
- **Native inputs (Title, Endpoint)** persist with a dispatched `input` event, but may show `ng-invalid` until the window is actually focused; trusted keystrokes only land when the browser window is the OS-foreground window.
- **Large payloads can't be passed as one command arg** (arg-length limit) — chunk base64 into a `window.__buf += "..."` across calls, then decode in-page.
- **Programmatic file upload**: the Insert-Image hidden `<input type=file>` accepts a `File` built in-page from bytes + `DataTransfer` → `input.files = dt.files` + dispatch `change`; the real uploader fires and the attachment appears (then grab its `{code}`). You cannot drive the native OS file picker.

## 7. Pre-submit checklist (Intigriti-specific)

- [ ] Title ≤ 100 chars, not red/invalid.
- [ ] Asset selected (correct Tier; wildcard for subdomains).
- [ ] Type set from the right group (AI findings → Generative AI & LLMs).
- [ ] CVSS **3.1** vector set, all 8 metrics, band matches severity.
- [ ] PoC / Impact / Recommended solution all filled **and persisted** (reload-verify if scripted).
- [ ] Screenshots uploaded and embedded inline via `{code}`, nested under their steps (3-space indent).
- [ ] Motivation filled if required.
- [ ] No `data:` images, no broken `![](https://)` left by a failed auto-insert.
- [ ] Separate reports for separate vulns/assets (don't merge unrelated findings).
