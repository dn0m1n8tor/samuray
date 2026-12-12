# IDOR: any shopper can read any order

**Asset type:** Web Application
**Vulnerability type (OWASP):** A01:2021 Broken Access Control
**VRT / CWE:** Insecure Direct Object Reference (IDOR/BOLA) / CWE-639
**CVE:** —
**CVSS v4.0:** `<!-- AGENT: set all metrics; web is usually AV:N. e.g. AV:N/AC:L/AT:N/PR:?/UI:?/VC:?/VI:?/VA:?/SC:N/SI:N/SA:N -->` → **<score> (High, band 7.0–8.9)**
**OWASP risk rating:** Likelihood <1–9> / Impact <1–9>

## Background
<!-- AGENT: 1–3 sentences on the WEAKNESS CLASS (Insecure Direct Object Reference (IDOR/BOLA), CWE-639), separate from this instance. Formal register. -->

## Description
<!-- AGENT: what we found, where, and why it matters. Formal "we". Forward-framed. End with the Affected endpoints block below. -->

**Affected endpoints:**

GET /api/orders  (parameter: id)

## Steps to reproduce
<!-- AGENT: rewrite as numbered manual steps with verbatim request/response in code blocks; no timestamps. Source material: -->
```text
Login as shopper01 (own order id 10024). GET /api/orders?id=10023 -> 200 with another customer's order, shipping address and email.
```

<!-- AGENT: attach the REAL screenshot here — run: AUTHORIZED=1 node capture-evidence.mjs out/<host> f9d2dc0ffe GET <url> [role] → ../evidence/f9d2dc0ffe.png. Embed it ONLY if genuinely captured; never fabricate. -->

## Impact
<!-- AGENT: business impact, forward-framed. Source: -->
Full horizontal access to every customer's orders and PII.

## Remediation
<!-- AGENT: specific, polite, actionable fix for Insecure Direct Object Reference (IDOR/BOLA). -->

## CIA impact
- Confidentiality (<None/Low/High/Critical>): <one line>
- Integrity (<None/Low/High/Critical>): <one line>
- Availability (<None/Low/High/Critical>): <one line>

## Evidence
<!-- AGENT: the verbatim request/response that proves it. The in-browser screenshot is embedded above in Steps to reproduce (../evidence/f9d2dc0ffe.png). NEVER fabricate or stage evidence. -->
- Oracle: changing id to a neighbour returns another user's order (200 + different name/address)
- Revalidation retest: GET /api/orders?id=<neighbour> with shopper01 session cookie

## Test context
Tools: surface-mapper; send-as; manual request

<!-- SOURCE FINDING (do not submit this block): class=idor specialist=hunt-idor confidence=confirmed jobRef=idor-01 -->
