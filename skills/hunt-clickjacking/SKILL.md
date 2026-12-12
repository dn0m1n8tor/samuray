---
name: hunt-clickjacking
description: "Hunt Clickjacking — missing X-Frame-Options / CSP frame-ancestors lets an attacker embed the target page in an invisible iframe and trick victims into clicking buttons they cannot see (UI redressing). Targets: login flows, money transfers, account settings, OAuth confirmation pages. Confirm by fetching the page, then PROVE it frames in a real browser and a sensitive state-changing action survives the cross-site context (SameSite cookies / framebusting JS can defeat it) — header-absence alone is not a finding."
sources: hackerone_public, public_research
report_count: 8
---

## What is Clickjacking

Clickjacking (UI Redressing) lets an attacker load a target page inside a transparent iframe on a malicious site. The victim sees the attacker's decoy UI but clicks the hidden target UI beneath it. No JavaScript on the target is required.

**Highest-value targets:**
- Login / authentication pages — force login with attacker credentials
- Money transfer / checkout / "confirm payment" buttons
- Account settings (email change, password change, 2FA disable)
- OAuth / social-login "Authorize app" confirmation dialogs
- Admin actions (delete, promote user, change role)

## Protection Headers

Two mechanisms prevent framing:

```
X-Frame-Options: DENY              # strongest — blocks all framing
X-Frame-Options: SAMEORIGIN        # allows same-origin frames only
Content-Security-Policy: frame-ancestors 'none'     # CSP equivalent of DENY
Content-Security-Policy: frame-ancestors 'self'     # CSP equivalent of SAMEORIGIN
```

If NEITHER is present, the page is frameable from any origin.

## How to Test

Header-absence is the **trigger for investigation, not the finding**. Two steps:

**Step 1 — Header check (screening).** Fetch the target page and inspect the response headers:

```
curl -sI https://target.example/account/transfer | grep -iE 'x-frame-options|content-security-policy'
```
If BOTH `X-Frame-Options` and CSP `frame-ancestors` are absent, the page is a *candidate*. If either is present and restrictive (`DENY`/`SAMEORIGIN`/`frame-ancestors 'none'|'self'`), stop — it's protected.

**Step 2 — Prove it actually frames and clicks (required for a real finding).** Build a minimal PoC and load it in a real browser:

```html
<!doctype html>
<h1>Win a prize — click below</h1>
<iframe src="https://target.example/account/transfer"
        style="opacity:0.1;position:absolute;top:0;left:0;width:1000px;height:800px"></iframe>
```
Confirm ALL of the following, or it is not exploitable:
- The page **actually renders inside the iframe** (no framebusting JS that blanks/redirects it — e.g. `if(top!==self)` breakout, or a `Sec-Fetch-Dest`/JS frame check).
- The **sensitive action still works while framed** — critically, the action must succeed *cross-site*. If it relies on a session cookie set `SameSite=Lax` or `SameSite=Strict` (the modern default), the cookie is **not** sent on the cross-site framed request, and the clickjack fails. Verify the victim's authenticated state carries into the frame.
- The target is a **state-changing action** (transfer, settings/email/password change, 2FA disable, OAuth authorize, admin action), not a read-only page.

**Strategy:** target the most sensitive action pages first — severity scales directly with what the victim is tricked into doing.

## False Positives

- Public, read-only pages (home/marketing) lacking frame protection are low/informational — no sensitive action to redress.
- APIs and non-HTML endpoints (JSON, images) are not clickjacking targets.
- **Header-absence alone is NOT a finding.** SameSite cookies, framebusting JS, or the lack of any sensitive framed action can each fully defeat it — which is why Step 2 is mandatory.

## Proof Requirements

A valid clickjacking report shows: (1) the target page rendered inside an attacker-controlled iframe in a real browser, (2) a sensitive state-changing action reachable by a framed click while the victim is authenticated (cookies survive the cross-site context), and (3) a screenshot/recording of the overlay. Reporting missing headers with no working frame PoC is a documentation-quality issue, not a vulnerability.

## PortSwigger gap-fill (2026-09-05)
Beyond header-absence: **prefilled-form clickjacking** — pre-populate a sensitive form via GET
params in the iframe `src`, overlay a decoy button over Submit. **Frame-buster bypass** — neutralize
framebusting JS with `<iframe sandbox="allow-forms allow-scripts">` (omit `allow-top-navigation`).
**Multistep** — stack multiple positioned divs/iframes so sequential clicks complete a 2-step action.
**Clickjacking → DOM XSS** — set the iframe `src` to a DOM-XSS URL so the lured click fires JS in the
target origin (defeats "no sensitive action" objections). PortSwigger **Clickbandit** builds the PoC.
Confirm the action survives SameSite/framebusting in a real browser.

## Techniques From Disclosed Paid Reports (HackerOne)

Most of this corpus is the core pattern already covered above — missing XFO/CSP on a
sensitive state-changing action (email/password change, delete, ATO): pixiv Sketch
`/draw` → ATO ([2119892](https://hackerone.com/reports/2119892), $200), lemlist →
ATO/delete/password ([1574017](https://hackerone.com/reports/1574017)), email change
([783191](https://hackerone.com/reports/783191)), CrossClip clip-deletion
([1294767](https://hackerone.com/reports/1294767)), profile changes
([1198907](https://hackerone.com/reports/1198907)), open.rocket.chat
([1584034](https://hackerone.com/reports/1584034)). One genuinely distinct method and one
scoping nuance are worth adding:

**Self-hosted / same-origin clickjacking via allowed `<frame>`/`<frameset>` in an HTML
editor.** When the target's own rich-text/HTML editor (profile bio, help-desk article,
comment, note, signature) does not strip `<frame>`/`<frameset>` (or `<iframe>`), the
attacker's framing page is served *from the target's own origin*. This defeats the two
defenses that usually kill clickjacking: `X-Frame-Options: SAMEORIGIN` and CSP
`frame-ancestors 'self'` both ALLOW it (same origin), and `SameSite=Lax/Strict` cookies
ARE sent because the top document is the target domain. Ref:
[285609 — Frameset/Frame allowed in HTML editor → clickjacking](https://hackerone.com/reports/285609).
- *Framable action*: any sensitive in-app page, now framed from a stored-content URL on
  the same site (e.g. `target.com/u/attacker/bio` frames `target.com/account/delete`).
- *PoC skeleton*: inject into the editor and save, then lure the victim to the stored page.
  ```html
  <frameset rows="100%">
    <frame src="https://target.example/account/settings?confirm=1"
           style="opacity:0.0">
  </frameset>
  <!-- or, if only iframe passes the sanitizer: -->
  <iframe src="https://target.example/account/delete"
          style="opacity:0.01;position:absolute;top:0;left:0;width:1200px;height:900px"></iframe>
  <h1 style="position:absolute;top:420px;left:380px">Claim your reward</h1>
  ```
- *Detection*: save `<frameset>`, `<frame>`, `<iframe>` in every HTML/markdown/WYSIWYG
  field; re-fetch the stored page and confirm the tag survives the sanitizer in the
  rendered DOM (not just the stored source). If it frames an in-app page, XFO/SameSite no
  longer protect — this is the high-value variant because it bypasses the usual defenses.
  Chains with stored HTML injection (see hunt-html-injection).

**Aggregating low-sensitivity actions + whole-origin fix.** Yelp
([305128](https://hackerone.com/reports/305128)) was paid for framing several individually
minor actions (report a profile, follow a user, send a compliment) — the fix was a
site-wide CSP, not a per-page header. Takeaway: when no single framed action is "critical,"
enumerate ALL state-changing one-click actions and report them as one finding; and when
recommending/verifying a fix, check for an origin-wide `frame-ancestors` policy rather than
page-by-page XFO (gaps on any un-headered sibling page remain exploitable).

## Cutting-edge techniques (webhacklist.com corpus)

> Peer-voted top techniques. Fetch the URL when a technique looks directly applicable to a target.

### DoubleClickjacking: A New Era of UI Redressing (2024, #6 top-10)
- **What:** Exploit the timing gap between two rapid clicks to hijack the second click onto a different origin's action — bypasses X-Frame-Options and `frame-ancestors` CSP entirely
- **When to use:** any target with state-changing one-click actions — this works even when framing is fully blocked
- **Key insight:** open a popup with attacker content, have user double-click; between clicks, swap the popup content to the target's sensitive action page — the second click lands on the real button. No iframe needed, so XFO/CSP `frame-ancestors` are irrelevant
- URL: http://paulosyibelo.com/2024/12/doubleclickjacking-what.html

### SVG Filters — Clickjacking 2.0 (2025)
- **What:** Use SVG filter primitives to visually overlay attacker content on top of a framed page while keeping the frame interactive underneath
- **When to use:** target allows framing (no `frame-ancestors`) or you have an XSS that can remove the header
- **Key insight:** SVG `<feImage>`, `<feBlend>`, and `<feComposite>` filters can composite attacker-controlled visuals over the iframe without changing DOM structure — defeats visual-only clickjacking defenses and makes pixel-perfect overlays trivial
- URL: https://lyra.horse/blog/2025/12/svg-clickjacking/

### DOM-based Extension Clickjacking (2025)
- **What:** Exploit browser extension UI (password managers, autofill, crypto wallets) rendered in the page's DOM to steal credentials via clickjacking
- **When to use:** target users likely have password managers or crypto wallet extensions installed
- **Key insight:** extensions inject UI elements into the page DOM that the page's JavaScript can position, overlay, and capture clicks on — tricking users into autofilling credentials into attacker-controlled fields or approving transactions
- URL: https://marektoth.com/blog/dom-based-extension-clickjacking/

### Tapjacking on mobile (2010, still relevant)
- **What:** Mobile-specific clickjacking using overlay/toast windows to trick users into tapping on hidden app actions
- **When to use:** Android targets — especially apps that don't set `filterTouchesWhenObscured`
- **Key insight:** Android `TYPE_APPLICATION_OVERLAY` windows can sit atop any app; combined with `FLAG_NOT_TOUCHABLE`, taps pass through the overlay to the victim app underneath. Modern Android (12+) blocks some overlay types but `TYPE_APPLICATION_OVERLAY` with partial transparency still works on many devices
- URL: https://www.youtube.com/watch?v=8GC7lqjJU6s
