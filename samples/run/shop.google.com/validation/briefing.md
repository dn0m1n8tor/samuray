# Revalidation briefing — shop.google.com

> 2 findings from 2 specialists to re-check.
> You are the INDEPENDENT REVALIDATION agent. You did NOT find these — your job is to try to DISPROVE each one.
> A finding survives only if YOU can reproduce it fresh. Default suspicion: false positive until re-proven.

## Load your method
Invoke **triage-validation** (the 7-Question Gate, always-rejected list, pre-submission gates) and,
for each finding, the relevant **hunt-<class>** skill for its class-specific false-positive rules.

## For EACH finding in validation/worklist.json
1. **Re-test fresh — do not trust the prior response.** Re-send the request yourself (use `send-as.mjs`
   for access-control/IDOR with the right role; a direct request for the rest). Capture the real response now.
2. **Apply the class false-positive gate**, e.g.:
   - access-control / idor: a 2xx only counts if the body is the REAL protected/owner data — not a generic
     shell, empty list, redacted fields, or an in-body "access denied" with 200. Compare to a control (your own account).
   - sqli: the error/timing must reproduce vs a benign control, not be a one-off.
   - xss: must actually EXECUTE (not merely reflect). ssrf: an OOB callback must actually arrive (no callback = FP).
   - open-redirect: must actually redirect off-domain. source-leak: the secret must be live/valid, not a placeholder.
3. **Run the triage-validation 7-Question Gate.** One wrong answer → false-positive.
4. **Verdict** — write to validation/verdicts.json (one object per finding):
   `{ "fid": "<from worklist>", "verdict": "confirmed" | "false-positive" | "inconclusive",
      "severity": "<corrected severity if confirmed>", "reason": "<why>", "retest": "<what you sent + got>" }`
   - **confirmed** = you reproduced it and it passes the gate (submittable).
   - **false-positive** = you could not reproduce it, or it fails the gate (the #1 case — do not be shy).
   - **inconclusive** = needs a manual step you can't take here (e.g. real destructive action, external OOB infra).
5. Do NOT edit the specialists' findings files. Only write verdicts.json. Be adversarial and honest — a
   dropped false positive is a WIN (it protects the submission's validity ratio).

Severity spread claimed: critical 0 · high 1 · medium 1 · low 0 · info 0.
When done: `revalidation: <confirmed>/<total> confirmed, <fp> false-positive, <inc> inconclusive`.
