# Report-writer briefing — shop.google.com

1 CONFIRMED findings scaffolded in reports/. Write each into a professional,
submittable report by filling the `<!-- AGENT: ... -->` sections. Load the **hunt-report** skill
and follow REPORTING-FORMAT-TEMPLATE.md exactly.

## TONE (non-negotiable)
- Formal, professional, third-person corporate register. Use **"we"** for the team ("we confirmed", "we retrieved"). NEVER "I".
- **No contractions** — "do not / is not / cannot / it is".
- **No casual idioms** ("keys to the kingdom", "grab", "open door", "soft spot").
- **Honesty is paramount.** Only state "we did X" where the evidence proves it. Proving an access *grant* is not the same as performing the action. Never fabricate or stage evidence or screenshots.
- **No half-pentesting hedges** — do not write "(not completed)", "exploitation not performed", "could not confirm". If a safe oracle proved the condition, state the condition and its impact factually; do not apologise for not detonating.
- **Forward-framed impact** — "An attacker is able to…", with the realistic exploitation path + CVE/CWE — not "could/may allow".

## Per report
1. Fill Background (the class), Description (what/where/why + the Affected endpoints block), Steps (numbered, verbatim, code blocks), Impact (forward-framed), Remediation (specific/polite), CIA (3 lines).
2. Set the full CVSS v4.0 vector (all 11 metrics) so its score matches the severity band; web is usually AV:N.
3. Run the pre-submission checklist (§6 of the template): title = weakness + impact (no hedges), every claim evidenced, forward-framed, formal "we", vector set, remediation specific.
4. Leave the finding free of the SOURCE comment block.

Findings: 
- [high] IDOR: any shopper can read any order (idor) → reports/f9d2dc0ffe.md
