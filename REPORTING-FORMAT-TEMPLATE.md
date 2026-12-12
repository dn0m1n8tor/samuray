# Vulnerability Reporting Format & Tone Guide

Reusable template for network / infrastructure pentest findings.
Matches the style used on the Nagpur engagement (Bureau Veritas "SESC Mobile" register).

---

## 1. Field structure (per finding)

Every finding is written to these fields, in this order:

| Field | Purpose | Notes |
|---|---|---|
| **Title** | Vulnerability name + impact | NO IP addresses, NO host/device counts, NO hedges ("verify and close"). Name the weakness and what it enables. |
| **Asset type** | Network / Infrastructure | (Drives the OWASP list.) |
| **Vulnerability type (OWASP)** | A0x:2021 category | e.g. A02 Cryptographic Failures, A05 Security Misconfiguration, A06 Vulnerable & Outdated Components. |
| **VRT category (Bugcrowd) + CWE** | Taxonomy | e.g. `Cleartext Transmission of Sensitive Data` / CWE-319. |
| **CVE** | If a named CVE applies | Cite the real CVE; match the NVD CVSS where sensible. |
| **CVSS v4.0 vector** | Severity (locked to score) | Set all 11 metrics; the badge derives from the computed score. See §4. |
| **OWASP risk rating** | Likelihood + Impact (0–9) | Plots on the risk matrix; keep consistent with the CVSS band. |
| **Background** | Vulnerability-class context | 1–3 sentences on the weakness class, separate from this instance. |
| **Description** | The issue in detail + Affected hosts | What was found, where, and why it matters. Ends with the **Affected hosts** block (§3). |
| **Steps to reproduce** | Numbered, manual, public tools | A triager must be able to follow them independently. Include real command output. See §3. |
| **Impact** | Business impact for the customer | What an attacker achieves. Forward-framed (§2). |
| **Remediation** | The fix | Polite, specific, actionable. |
| **CIA impact** | 3 short qualitative notes | Confidentiality / Integrity / Availability, each None/Low/High/Critical + one line. |
| **Evidence** | One cropped screenshot per field | Terminal only; combine multiple shots into one stacked image. See §3. |
| **Test context** | Tool / Environment | Plain tool list e.g. `nmap; responder; impacket`. No parentheticals like "(not completed)". |

---

## 2. Tone rules (non-negotiable)

- **Formal, professional, third-person corporate register.** Use **"we"** for the testing team ("we connected", "we retrieved", "we confirmed"). NEVER "I".
- **No contractions** — write "do not / is not / cannot / it is".
- **No casual idioms** — avoid "keys to the kingdom", "soft spots", "open door", "grab", "knock out", "one device away".
- **Honesty is paramount — never fabricate.** Only state "we did X" when a captured output file proves it. Proving an access *grant* (e.g. nmap shows READ/WRITE) is NOT the same as proving you performed the action. The client can ask for proof of anything claimed.
- **No "half-pentesting" hedges.** Do not write "(not completed)", "exploitation not performed", "I did not attempt it", "could not confirm exploitability", "rather than a confirmed compromise". If exploitation was not run (ROE / destructive), STOP at the confirmed condition and state its impact factually — do not apologise for not detonating.
- **Forward-framed impact, not negative caveats.** Instead of "only the port was confirmed / the service was not confirmed", state what is exposed and the realistic exploitation path: *"This port is open and an attacker on the segment is positioned to impact the IPMI/AMT service (e.g. via CVE-xxxx), a realistic path that should be closed."*
- **State conditions, not weasel words.** Prefer "An attacker is able to…" over "could/may allow". Cite CVE/CWE.

---

## 3. Formatting conventions

**Affected hosts block** (end of Description):
```
**Affected hosts:**

Zone 1 — 192.168.1.11, 192.168.1.13, 192.168.1.14
Zone 2 — 192.168.2.11, 192.168.2.12
```
- Bold label is ALWAYS exactly `**Affected hosts:**` — no descriptive variants.
- One line per zone/segment, IPs comma-separated (consolidated, not one-per-line).
- Device annotations in parens where useful: `Zone 4 — 192.168.4.1 (UTM gateway)`.
- List real IPs, not counts.

**Steps to reproduce:**
- Start at step 1 — no meta/intro lines ("Reproduction uses only public tooling…").
- Manual commands with real, verbatim output mapped from the evidence.
- Commands/output in fenced code blocks (```bash / ```text / ```python).
- No dates/timestamps in the step text.
- Optionally include a runnable PoC script block the reader can save and run.

**Screenshots (proof):**
- **Attach a REAL screenshot at every reproduction step** — the reader must see the evidence inline with each step, not just at the end.
- **Browser screenshots** for navigation/UI steps (login, page state, visible outcome): captured end-to-end via `capture-evidence.mjs --steps` → `evidence/<fid>-step-01.png`, `evidence/<fid>-step-02.png`, etc.
- **Burp Suite screenshots** for HTTP request/response evidence: captured from the actual Burp Suite window via `capture-burp.mjs` → `evidence/<fid>-burp-req.png`, `evidence/<fid>-burp-res.png`. Route proving requests through Burp with `BURP_PROXY=127.0.0.1:8080`.
- Request/response evidence MUST be real Burp Suite screenshots, NOT rendered lookalikes.
- **Never fabricate, stage, or doctor evidence.** Do not recreate a screenshot after the fact or edit pixels. Genuine captures keep their own timestamps.
- Only a finding with genuinely no capture available falls back to the text procedure + recorded output — never substitute a faked image for a missing one.

---

## 4. CVSS v4.0 banding (quick reference)

| Band | Score |
|---|---|
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 0.1–3.9 |
| Informational | no exploit path |

Internal LAN findings typically use `AV:A` (Adjacent). Scoring insight: **all-Low impacts (VC:L/VI:L) land ~2.3 even with the attack-requirement present — reaching Medium needs at least one High impact metric (VC:H, VI:H, or VA:H).** Use `AT:P` (attack requirement present) and `AC:H` honestly when exploitation has real preconditions or was version/condition-confirmed only.

Example vectors:
- Low exposure: `AV:A/AC:H/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` = 2.3
- Cleartext credential capture: `AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:N/VA:N/…` = 5.9
- Integrity-only (e.g. Terrapin): `AV:A/AC:H/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/…` = 6.0
- DoS CVE (version-confirmed): `AV:A/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/…` = 6.0

---

## 5. Worked example (reference finding)

> **Title:** Gateway admin login served over cleartext HTTP — admin credentials sniffable on the LAN
>
> **Asset type:** Network / Infrastructure · **OWASP:** A02:2021 · **VRT:** Cleartext Transmission of Sensitive Data / CWE-319
> **CVSS v4.0:** `AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` → **5.9 (Medium)**
> **OWASP:** Likelihood 5 / Impact 4
>
> **Background**
> This finding concerns the cleartext transmission of sensitive information (CWE-319). The gateway administrative panel is served over plain HTTP, and the credentials submitted to it therefore traverse the network without encryption.
>
> **Description**
> The ONT/gateway at 192.168.1.1 serves its administrative login over plain HTTP on port 80 (/admin/login_en.asp), with no TLS. The username, password, and CAPTCHA are submitted by POST in cleartext; consequently, any party able to observe LAN traffic — by means of a switch-port tap, ARP spoofing, or any already-compromised host on the segment — is able to capture the gateway administrative credentials as an operator logs in. These credentials control the device that routes and filters traffic for the entire network. No HTTPS is offered on the administrative path.
>
> **Affected hosts:**
>
> Zone 1 — 192.168.1.1
>
> **Steps to reproduce**
> 1. Fetch the admin login over plain HTTP
> ```text
> curl -i http://192.168.1.1/admin/login_en.asp
> HTTP/1.1 200 OK
> Server: Boa/0.93.15
> Content-Type: text/html
> <form action="/admin/login.cgi" method="POST"> ... </form>
> ```
> 2. Capture the credentials as an admin authenticates
> ```bash
> tcpdump -i eth0 -A 'tcp port 80 and host 192.168.1.1'
> ```
> The login form POSTs username and password over the same unencrypted channel — no HTTPS is offered on the admin path, so the credentials are recoverable by any LAN sniffer.
>
> **Impact**
> Any party that captures these credentials obtains control of the gateway, including DNS, routing, and firewall configuration. On a flat LAN, intercepting the traffic is straightforward, whether through ARP spoofing or from any compromised host on the segment. Gateway administrative access permits an attacker to redirect or intercept traffic for every user behind it; a passive interception therefore translates directly into control of the network edge.
>
> **Remediation**
> Serve the administrative interface over HTTPS only and redirect HTTP requests to it. Restrict administrative access to a management VLAN rather than the user LAN. Where the ONT cannot provide TLS on its administrative panel, place it behind a component that can, or replace the device. Rotate the administrative password once these measures are in place, as it may already have been exposed.
>
> **CIA impact**
> - Confidentiality (High): administrative credentials and all traffic transiting the gateway are exposed to an on-path attacker.
> - Integrity (Low): gateway configuration can be altered once credentials are captured.
> - Availability (None): no direct availability impact.

---

## 6. Pre-submission checklist

- [ ] Title = vulnerability name + impact; no IPs, no counts, no hedges.
- [ ] Every "we did X" is backed by a captured evidence file.
- [ ] No "(not completed)", "not performed", "rather than demonstrated", apologetic language.
- [ ] Impact is forward-framed (exposure + realistic exploitation path).
- [ ] Formal "we", no contractions, no casual idioms.
- [ ] Affected hosts block uses the exact bold label, one line per zone, real IPs.
- [ ] Steps are manual, reproducible, with verbatim output in code blocks; no timestamps.
- [ ] A REAL screenshot captured during testing is attached as proof (cropped to terminal only); nothing staged, recreated, or doctored.
- [ ] CVSS vector set (all 11 metrics) and its band matches the OWASP rating.
- [ ] Remediation is specific and polite.
