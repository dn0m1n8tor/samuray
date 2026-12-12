---
name: hunt-ios-client
description: >
  iOS client-side exploitation — phase 8B of the mobile pipeline. Covers IOS-CL-01..22: URL scheme
  hijacking / OAuth interception, Universal Link issues, WKWebView JS bridge abuse, deep-link CSRF,
  keychain misuse, data-at-rest, biometric bypass, pasteboard and backup exposure. Windows host assumed —
  uses pymobiledevice3, ipsw, objection, not macOS-only tools. Grounded in 15 disclosed HackerOne iOS
  reports (CSRF $2940, URL scheme $500, info disclosure). Pairs with hunt-mobile-backend (API bugs) and
  mobile-baseline (VAPT hygiene). Output: findings JSON with threat_model field + IOS-CL checklist.
sources: hackerone, oversecured, google-mobile-vrp
report_count: 15
---

# hunt-ios-client — phase 8B iOS exploitation

Run AFTER mobile-recon (static analysis of the IPA) and the dynamic rig (proxy + Frida). Input is the
URL scheme list, Universal Link domains, WebView config, entitlements and data-storage map from mobile-recon.

## Crown jewels (what actually gets paid)

| Pattern | Top payout | Report example |
|---|---|---|
| Deep link CSRF — follow/action via URL scheme | $2,940 | Periscope iOS deeplink follow |
| URL scheme misconfiguration → sensitive action | $500 | TikTok iOS URL scheme |
| Custom-scheme OAuth hijack → ATO | paid (undisclosed) | Shop App OAuth interception via deep link |
| WebView JS bridge reachable from attacker content | $1,000+ | Zomato/Grab exported WebView (Android parallel) |
| Insecure deeplink → info disclosure | paid (undisclosed) | Grab Android/iOS deeplink |

**High-value iOS findings** come from the app's attack surface, not hygiene:
1. Deep link / URL scheme → state-changing action or token leak (1-click)
2. Custom-scheme OAuth/magic-link callback hijack → ATO
3. WebView JS bridge reachable from attacker-controlled content
4. `loadFileURL` or `WKURLSchemeHandler` file read
5. Hardcoded backend secrets with proven impact
6. API bugs (IDOR/authz) found by proxying the app's traffic

## Pre-flight: Windows toolchain

```
pymobiledevice3 usbmux list                  # UDID, iOS version
frida-ps -Uai                                # bundle IDs + PIDs
pymobiledevice3 mounter auto-mount           # mount DDI (for jailed Frida)
# iOS 17+: Admin shell → python -m pymobiledevice3 remote tunneld
```

| Need | Windows tool |
|---|---|
| Device ops, syslog, backups | `pymobiledevice3` |
| Frida | `pip install -U frida-tools` (version must match server) |
| Objection | `pip install -U objection` |
| Mach-O inspection | `ipsw`, `rabin2`/`r2`, `llvm-objdump` |
| plist | Python `plistlib` |
| IPA download | `ipatool` |
| Decrypt (JB) | `bagbak` (frida-only, works from Windows) |
| WebView devtools | inspect.dev (Safari Inspector is macOS-only) |
| Container access | `pymobiledevice3 apps afc` (dev-signed), SSH (JB) |

Rootless jailbreak paths: `/var/jb/usr/bin`, `/var/jb/Library/MobileSubstrate/DynamicLibraries`.
TrollStore (iOS 14–16.6.1/17.0): permanent sideload. TrollDecrypt decrypts IPAs without jailbreak.

## Gap 1 — URL schemes and deep links (IOS-CL-01..03)

### IOS-CL-01 Custom URI handlers / deep links
Schemes from `CFBundleURLTypes`. Handlers: `application:openURL:options:`,
`scene:openURLContexts:`, SwiftUI `.onOpenURL`.

```bash
# trigger from device (no simctl on Windows):
# Notes/Messages: paste myapp://..., long-press → Open
# Safari: host <a href="myapp://...">tap</a>
# [JB] uiopen "myapp://debug?action=reset&token=AAAA"    # /var/jb/usr/bin/uiopen on rootless
```

Test matrix:
- Parameters that flow into a WebView or `UIApplication.open` → open redirect / token theft
- Actions performed without confirmation (follow, pay, change email, logout = CSRF-like)
- `javascript:` in URL params
- Auth tokens carried in the link (magic links, OAuth `redirect_uri=myapp://cb`)
- `x-success`/`x-error`/`x-cancel` callback URLs → rogue app receives results

Bypass attempts: overlong values, `%00`, `%252f`, duplicate keys, nested `redirect=https://evil`.

Hook handlers:
```js
// frida -U -n Target -l deeplink.js
const del = ObjC.classes.UIApplication.sharedApplication().delegate().$className;
['- application:openURL:options:', '- application:continueUserActivity:restorationHandler:'].forEach(s => {
  const m = ObjC.classes[del][s];
  if (m) Interceptor.attach(m.implementation, { onEnter(a) {
    console.log(s + ' -> ' + new ObjC.Object(a[s.includes('URL') ? 3 : 3]));
  } });
});
```

### IOS-CL-02 URL scheme hijacking — HIGH VALUE
When two apps register the same scheme, which opens is **undefined**. A malicious app registers the
target's scheme and receives OAuth codes, magic links, invite tokens.

Modern variant (ASWebAuthenticationSession): the malicious app opens
`ASWebAuthenticationSession(callbackURLScheme: "<victim-scheme>")`. It loads the IdP
`/authorize?...&redirect_uri=victimscheme://cb&prompt=none`. Safari cookies give silent SSO, and the
code is delivered to the **attacker's** session. **PKCE does not help** because the attacker generates
the verifier.

Confirm: find a `redirect_uri` with a custom scheme in proxy history. Check whether the IdP accepts
`prompt=none` and returns the code to that scheme.

Threat model: malicious app on the device + one tap. Usually High/Critical when it ends in ATO.

### IOS-CL-03 Universal Link issues
```bash
for d in example.com www.example.com; do
  curl -s "https://$d/.well-known/apple-app-site-association" | jq .
  curl -s "https://app-site-association.cdn-apple.com/a/v1/$d" | jq .
done
```
AASA requirements: HTTPS, `application/json`, **no redirects**. Mine `paths`/`components` for hidden or
admin routes. `components` are evaluated in order — first match wins.

Real Universal Link hijack requires: control of an associated domain/subdomain (a wildcard
`applinks:*.example.com` plus subdomain takeover), or a writable path where you can serve the AASA.

Testing: **typing the URL in Safari does NOT trigger the app.** Tap the link from Notes, Messages, or a
page on a different domain.

## Gap 2 — WebView exploitation (IOS-CL-04..05)

### IOS-CL-04 WKWebView JS bridge abuse — HIGH VALUE
`addScriptMessageHandler:name:` registers a bridge. From JS:
`window.webkit.messageHandlers.<name>.postMessage(obj)`.

The bug: a handler with no check on `message.frameInfo.securityOrigin` or `isMainFrame`. Any origin that
reaches the WebView can call it.

Enumerate bridges:
```js
// frida -U -n Target -l wk-bridges.js
const U = ObjC.classes.WKUserContentController;
['- addScriptMessageHandler:name:', '- addScriptMessageHandler:contentWorld:name:',
 '- addScriptMessageHandlerWithReply:contentWorld:name:'].forEach(s => {
  if (U[s]) Interceptor.attach(U[s].implementation, { onEnter(a) {
    const name = new ObjC.Object(s.includes('World') ? a[4] : a[3]);
    console.log('[bridge] ' + name);
  } });
});
```

Confirm: load your page in the WebView through a deep link or `url=` parameter, call
`window.webkit.messageHandlers.X.postMessage({action:'getToken'})`, and exfil the reply.

### IOS-CL-05 WebView file access
`loadFileURL:allowingReadAccessToURL:` with a broad directory + attacker-influenced HTML at `file://`
origin → XHR reads sibling files:
```js
xhr.open('GET','file:///var/mobile/Containers/Data/Application/<UUID>/Library/Preferences/<bundle>.plist')
```
Also check `WKURLSchemeHandler` for path traversal: `app://local/..%2f..%2fLibrary/Preferences/x.plist`.

Runtime WebView config check:
```js
ObjC.choose(ObjC.classes.WKWebView, { onMatch(wk) {
  const c = wk.configuration(), p = c.preferences();
  console.log(wk.URL() + ' js=' + p.javaScriptEnabled() +
    ' fileFromFile=' + p.valueForKey_('allowFileAccessFromFileURLs') +
    ' universal=' + c.valueForKey_('allowUniversalAccessFromFileURLs'));
}, onComplete() {} });
```

## Gap 3 — Data at rest (IOS-CL-06..12, 22)

### Getting the container
```bash
# [JB] SSH
iproxy 2222 22; ssh -p 2222 root@localhost
tar czf /tmp/d.tgz /var/mobile/Containers/Data/Application/<UUID>
scp -P 2222 root@localhost:/tmp/d.tgz .
# [NOJB + dev-signed] House Arrest
pymobiledevice3 apps afc com.target.app
pymobiledevice3 apps pull com.target.app Library ./Library
```

Process: snapshot after install → login → use every feature → logout → login as second user. Diff at
each step. Remnants of the previous user after logout are the strongest finding.

| ID | Check | Location | Tooling |
|---|---|---|---|
| IOS-CL-06 | Plist files | `Library/Preferences/*.plist` | `plistlib`; `objection ios plist cat` |
| IOS-CL-07 | NSUserDefaults | same | `objection ios nsuserdefaults get` |
| IOS-CL-08 | Local databases | `Library/Application Support/*.sqlite` | `sqlite3` — copy `-wal` + `-shm` together |
| IOS-CL-11 | Cached files | `Library/Caches/<bundle>/Cache.db` | `cfurl_cache_receiver_data` has API responses |
| IOS-CL-12 | Snapshots | `Library/SplashBoard/Snapshots/` | Background on sensitive screen |
| IOS-CL-22 | Data after logout | Re-check all above | Tokens/DB rows reusable after logout |

Threat model: container storage is readable only on a JB device, through a backup, or with dev-signed
access. Bounty value is ~none unless data is in a backup-reachable location, in `Documents/` with
`UIFileSharingEnabled` (Files app sees it), or survives logout.

## Gap 4 — Keychain (IOS-CL-09)

```bash
objection ios keychain dump --json kc.json
objection ios keychain dump_raw
# [JB] all items: keychain_dumper -a   (rootless build, needs wildcard entitlement)
```

Flag these:
- `kSecAttrAccessibleAlways` / `AlwaysThisDeviceOnly` — deprecated, always flag
- Items that survive app uninstall → auto-login on reinstall (reseller/shared-device threat)
- `kSecAttrSynchronizable=YES` → iCloud Keychain sync (bad for device-binding secrets)
- No `kSecAccessControlBiometryCurrentSet` on biometric-gated secrets

Hook writes:
```js
Interceptor.attach(Module.getGlobalExportByName('SecItemAdd'), { onEnter(a) {
  console.log('SecItemAdd ' + new ObjC.Object(a[0]));
} });
```

## Gap 5 — Local authentication bypass (IOS-CL-17..19)

### IOS-CL-17/18 Touch ID / Face ID bypass
Two implementations:
1. **Event-based** (bypassable): `LAContext evaluatePolicy:` → a `BOOL` → app unlocks
2. **Keychain-bound** (not bypassable): secret stored with `biometryCurrentSet` SecAccessControl

```bash
objection ios ui biometrics_bypass    # hooks evaluatePolicy, forces success=YES
```
```js
const m = ObjC.classes.LAContext['- evaluatePolicy:localizedReason:reply:'];
Interceptor.attach(m.implementation, { onEnter(a) {
  const blk = new ObjC.Block(a[4]); const orig = blk.implementation;
  blk.implementation = function (ok, err) { return orig(1, null); };
} });
```
Confirm: fail the biometric with the hook on. If the protected screen opens and server calls succeed,
it is event-based and bypassable. If `errSecAuthFailed` still fires, it is keychain-bound — not
vulnerable.

### IOS-CL-19 Local passcode brute force
Client-side PIN check → Frida enumerate; no lockout. Check if the PIN is stored in a plist (backup
tamper bypasses it — see backups section).

## Gap 6 — Miscellaneous (IOS-CL-13..16, 20..21)

| ID | Check | How | Threat |
|---|---|---|---|
| IOS-CL-13 | Pasteboard | `objection ios pasteboard monitor`; copy sensitive data, check `localOnly` | Low |
| IOS-CL-14 | Keyboard cache | Sensitive fields without `secureTextEntry` | Low |
| IOS-CL-15 | Logs | `pymobiledevice3 syslog live -m Target` during every flow | Low–Med |
| IOS-CL-16 | Backup exposure | `pymobiledevice3 backup2 backup --full ./bk` (no JB needed) | Low–Med |
| IOS-CL-20 | Memory | `fridump` after logout; `objection memory search "eyJhbGci"` | Low |
| IOS-CL-21 | App extensions | `PlugIns/*.appex` — shared App Group data, `NSExtensionActivationRule: TRUEPREDICATE` | Med |

### Backup tamper (no JB needed)
Edit a plist/DB in the backup (`pin_enabled`, `is_premium`, `failed_attempts`), rebuild, restore with
`pymobiledevice3 backup2 restore`. Client-side locks stored in plists are bypassable.

Encrypted backups also include keychain items that are NOT `*ThisDeviceOnly`. Session tokens or device-
binding keys that migrate let an attacker clone the session by restoring to attacker hardware.

## Output contract

### Findings JSON
```json
{
  "id": "IOS-CL-02",
  "title": "Custom URL scheme hijacking allows OAuth code theft via ASWebAuthenticationSession",
  "severity": "High",
  "threat_model": "co-installed-app",
  "attacker": "Malicious app registers same custom scheme, victim taps one link",
  "evidence": "PoC app receives OAuth authorization code via myapp:// callback",
  "poc": "attacker-app.zip + trigger page",
  "checklist": "[x] IOS-CL-02 URL scheme hijacking — OAuth redirect_uri uses custom scheme without UL; PoC app intercepts code"
}
```

### Threat model tags
| Tag | Meaning | Typical severity |
|---|---|---|
| `remote` | No device access (backend, 0-click) | Full |
| `one-click` | Victim taps a link | High |
| `co-installed-app` | Malicious app, no special permissions | Med–High |
| `mitm` | Same network, no device access | Med |
| `physical` | Physical / jailbroken device | Low–Info |

### Checklist lines
```
- [x] IOS-CL-02 URL scheme hijacking — redirect_uri=myapp://cb without Universal Link; PoC intercepts OAuth code
- [~] IOS-CL-04 WKWebView bridge — no jailbroken device available (blocked: JB needed for Frida attach)
- [ ] IOS-CL-09 Keychain misuse — pending: need to dump keychain accessibility classes
```

## Patterns from disclosed reports (15 iOS + cross-platform)

### Pattern 1: PIN bypass via device clock manipulation (3 reports, $100–High)
App implements PIN lockout (e.g., 5 failed attempts → 5 min lockout). The lockout timer uses
`NSDate()` / device local time. Attacker changes Settings → Date & Time → forward 5 minutes →
lockout expires → unlimited PIN attempts.
**Test:** fail PIN until locked, change device time forward, retry. If lockout resets, it's
vulnerable. Also try: kill app during lockout, reopen — does the lockout survive?
**Severity:** Low alone (physical access), Medium–High if the PIN protects financial actions.

### Pattern 2: Deep link bypasses app lock screen (Nextcloud, $?)
App has a PIN/biometric lock screen. Deep link handler processes the link BEFORE checking the lock.
`application:openURL:options:` navigates directly to the linked content, skipping the lock.
**Test:** set app lock, background the app, trigger `uiopen "myapp://files/secret.pdf"` — does it
open without the lock challenge?

### Pattern 3: Notification click bypasses app lock (Nextcloud Talk, $?)
Similar: tapping a push notification opens the conversation directly, bypassing the passcode screen.
The notification's `userNotificationCenter:didReceive:withCompletionHandler:` launches the chat view
without calling the lock-check flow.
**Test:** lock the app, send a message from another account, tap the notification.

### Pattern 4: Repeatedly opening/closing app bypasses lock (Nextcloud $200)
Race condition in the lock screen lifecycle. Rapidly backgrounding and foregrounding the app
causes `applicationDidBecomeActive` to sometimes skip the lock-check call.
**Test:** tap app icon → home → app icon → home rapidly 10+ times.

### Pattern 5: Airplane mode bypasses age/identity verification ($300)
App blocks account and requires support contact for underage users. But with airplane mode ON,
the app falls through to an alternative verification flow (government ID) that doesn't require
support interaction. Client-side enforcement relied on network availability.
**Test:** trigger any "contact support to proceed" block, then enable airplane mode and retry.

### Pattern 6: WARP lock bypass patterns (Cloudflare $1,000 + $500)
Two separate bypasses of the "Lock WARP" enterprise feature:
1. Enable BOTH "Disable for cellular" AND "Disable for Wi-Fi" simultaneously → WARP disconnects
2. Delete VPN profile directly despite lock → policies/restrictions bypassed
**Lesson:** enterprise lock features often have edge cases with conflicting toggle states or
OS-level VPN profile management that the app doesn't control.

### Pattern 7: Session survives logout (Shopify POS + multiple iOS apps)
The iOS app calls a logout UI flow but doesn't revoke the Xauth/OAuth token server-side. The token
remains valid for authenticated requests. Also: `Expire User Sessions` in admin console doesn't
invalidate the iOS app's session — the token is cached locally and works until natural expiry.
**Test:** log out, capture the last auth token, replay it against any authenticated endpoint.
Also: have an admin expire all sessions, check if the mobile token still works.

### Pattern 8: E2E encryption keys not cleared after account removal (Nextcloud $100)
User removes their account from the app. E2E keys and mnemonic remain in the keychain/filesystem.
An attacker who later gains access to the device can decrypt all previously encrypted files.
**Test:** add account → enable E2E → remove account → search keychain and filesystem for key material.

### Pattern 9: OAuth code interception via custom scheme (Shop App $900)
App uses `ASWebAuthenticationSession` with a custom URL scheme for OAuth callback. A malicious app
registers the same scheme. When the IdP redirects to `shopapp://oauth/callback?code=xxx`, the OS
may deliver it to the malicious app. PKCE was added as mitigation but wasn't initially present.
**Key insight:** even with PKCE, if the attacker generates the verifier (they initiated
`ASWebAuthenticationSession`), PKCE doesn't help — the attacker has the verifier.

### Pattern 10: URL parser bugs leaking session data (Venmo, Medium)
The Venmo app used a built-in URL parser with a known logic bug on certain characters. An external
URL passed to the app activity bypassed validation, exposing session data to a third party.
**Lesson:** don't trust custom URL parsers. Test with: `@`, `#`, `\`, `%00`, Unicode,
right-to-left override characters, and authority confusion (`scheme://user:pass@evil.tld`).

## What gets paid vs. rejected (iOS client)

### Pays well ($500+)
- Custom-scheme OAuth hijack → account takeover (co-installed app, $900+)
- Deep link CSRF → state-changing action without confirmation ($2,940 for follow)
- WKWebView bridge callable from attacker origin → token theft ($1,000+)
- Enterprise feature bypass (WARP lock, MDM, etc.) — $500–$1,000
- PIN/biometric bypass with practical attack scenario — $100–$500

### Pays modest ($50–$500)
- URL scheme loads attacker URL in internal WebView ($500)
- Session non-revocation after logout ($?–$100)
- Data survives account deletion (keys, tokens) — $100
- Local auth bypass via clock manipulation — $100
- App lock bypass via deep link / notification — $?–$200

### Gets rejected (don't report alone)
- Missing SSL pinning / pinning bypass (testing prerequisite, not a finding)
- Missing jailbreak detection (testing prerequisite)
- Missing Frida / debug detection
- Binary protections: PIE, ARC, stack canaries (IOS-ST-06..09)
- "No obfuscation" or "symbols not stripped"
- App-switcher snapshots of sensitive screens
- Keyboard cache on non-sensitive fields
- Pasteboard exposure without demonstrated cross-app read
- Memory retention after logout (requires JB + physical)
- Data readable only on jailbroken device with no backup path
- "Runs on jailbroken device" as the finding itself

### Phrasing that triagers accept
- "A malicious app installed on the same device registers the same URL scheme"
- "A link the victim taps opens in the internal WebView"
- "Web content the victim visits triggers the URL scheme handler"
- "An attacker with brief physical access to an unlocked device" (for PIN bypass)

### Phrasing that gets rejected
- "An attacker with a jailbroken victim device" (assumes too much)
- "Physical access plus the device passcode" (game over anyway)
- "If the attacker can install a provisioning profile" (not realistic)

## Kill rules (bug bounty mode)

Auto-drop (unless chained to demonstrated impact):
- Missing pinning / pinning bypass (setup, not a finding)
- Missing JB/Frida/debug detection
- Binary protections: PIE, ARC, canary, unsafe functions (IOS-ST-06..09)
- Snapshots, keyboard cache, pasteboard (IOS-CL-12..14)
- Memory retention (IOS-CL-20)
- Data readable only on JB device with no backup/Files exposure
- "No obfuscation"

**Threat-model phrasing triagers accept:** "a malicious app installed on the same device", "a link the
victim taps", "web content the victim visits". **Gets rejected:** "an attacker with a jailbroken victim
device" or "physical access plus the passcode".
