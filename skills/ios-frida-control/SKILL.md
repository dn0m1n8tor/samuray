---
name: ios-frida-control
description: >
  Drive and inspect a jailbroken iPhone from Windows (or any host) with Frida 17 only: no Mac, no
  libimobiledevice, no WebDriverAgent. Provides real coordinate taps, swipes, long-presses and typing,
  full-screen screenshots (any app, system alerts, lock screen), home/launch, plus pentest primitives:
  decrypt the IPA from memory, dump Keychain/NSUserDefaults/cookies/files with protection classes, trace
  deep links / WKWebView JS bridges with the calling origin, fire openURL / universal links as an external
  app, run JS in WebViews, and decode app-switcher snapshots. Use for any iOS mobile pentest where Claude
  needs to operate the device itself ("tap", "open the app", "go to the payment page", "take a screenshot
  of the phone", "decrypt the app", "dump the keychain", "test the deep link", "check the WebView bridge").
  Pairs with mobile-dynamic-rig (proxy/unpinning), hunt-ios-client (exploitation), mobile-recon (static).
---

# iOS device control and pentest primitives over Frida

Everything runs through **frida-server on the device plus the `frida` Python package on the host**. It was proven on an iPhone 7 Plus, iOS 15.8.8, Dopamine (rootless), Frida 17.18.0, Windows 11 host.

## Prerequisites (check them in this order)

1. **Jailbreak active.** Run `python -I scripts/ios.py devices`. The output should show `access=full`. If it shows `access=jailed`, the device rebooted (re-jailbreak in Dopamine/palera1n) or frida-server is not installed (Sileo → `https://build.frida.re` → Frida).
2. **Host:** `pip install frida frida-tools pillow` and, for snapshots, `pip install texture2ddecoder pyliblzfse`. Node.js is needed only once, to build the agents.
3. **Build the agents once** (Frida 17 no longer ships the ObjC bridge, so the agents are bundled with `frida-objc-bridge`):
   ```bash
   cd ~/.claude/skills/ios-frida-control/scripts && npm install && npm run build
   ```
   After editing any `agents/*_agent.js`, run `npm run build` again.
4. SSH needs no iproxy: Frida can open `dev.open_channel('tcp:22')` over usbmux.

## Commands (`python -I scripts/ios.py …`)

Coordinates are in **screen points**. `shot --small` saves an image whose pixel size equals the point size (414×736 on a Plus model), so read x,y straight off the screenshot.

| Purpose | Command |
|---|---|
| See the screen | `shot out.png --small`, then Read the `_small.png` |
| Tap / long-press | `tap 254 552` · `longpress 254 552 1200` |
| Swipe / scroll | `swipe 360 368 60 368 300` · `scroll down` |
| Type | first tap a text field, then `type "hello"` · `key return` · `key delete` |
| Home / launch / list apps | `home` · `launch com.apple.Preferences` · `apps` · `info` |
| In-app element text and tap (no coordinates) | `-b <bundle> screen` · `-b <bundle> etap "Add to cart"` · `taps "v1.2.3" 10` |
| Tabs / back | `tabs` · `tab 3` · `back` · `escroll 800` |
| WebViews | `webviews` · `wkeval "location.href"` · `wkeval @payload.js` |
| Deep links | `-b <bundle> openurl "scheme://host/path?x=1"` (spoofed external source app) · `universal "https://host/path"` |
| Decrypt app | `-b <bundle> dump-ipa outdir` (main binary and frameworks decrypted from memory, plus the whole bundle) |
| Storage | `-b <bundle> storage outdir --pull --groups group.x.y` (Keychain with `pdmn`, defaults, cookies, pasteboard, every file with its NSFileProtection class, and pulls DB/plist files) |
| Tracer | `-b <bundle> trace out.jsonl` logs openURL, userActivity, WK loads, nav policy, JS-bridge registration and **every WKScriptMessage with frame origin and isMainFrame**, NSLog, pasteboard and LAContext. Add hooks with `--extra '[["Cls","- sel:"]]'` |
| App-switcher snapshot | `-b <bundle> snapshot outdir` backgrounds the app, pulls the `.ktx` and decodes it to PNG |

Work loop for driving the UI: **shot → read → tap/type → shot**. Use `screen` and `etap` inside the app when the element has text. They are faster and independent of resolution.

## How the touch injection works (keep it this way)

- Build an IOHIDEvent digitizer event: a parent `IOHIDEventCreateDigitizerEvent` (transducer Hand=3) plus a child `IOHIDEventCreateDigitizerFingerEvent`, with field `0xB0019` (IsDisplayIntegrated)=1, sender ID `0x000000010000027F`.
- **x/y are POINTS, not normalized.** Normalized values land at (1,1) on the status bar.
- Tag the event with `BKSHIDEventSetDigitizerInfo(event, contextId)`, where `contextId` is the hit window's `_contextId`.
- Deliver it with `[UIApplication _enqueueHIDEvent:]` **inside the frontmost process**: the app itself, or SpringBoard for the home screen and alerts. The frontmost app comes from SpringBoard `_accessibilityFrontMostApplication`. Frida's `get_frontmost_application()` returned None on iOS 15.
- Type with `[UIApplication sendAction:@selector(insertText:) to:nil from:<NSString> forEvent:nil]`. This goes through the responder chain to the focused field and returns NO safely if nothing is focused.

## Hard-won rules (each of these cost a respring)

1. **Never attach Frida to `backboardd`.** The attach fails and backboardd dies, which resprings the device. The phone then waits at the passcode screen for the user to unlock it.
2. **Never inject text or raw selector calls into SpringBoard.** `insertText:` there killed SpringBoard. `ios.py type` refuses when the frontmost app is SpringBoard.
3. **Never wrap a BOOL or int return value in `ObjC.Object`** (for example in an `onLeave` of `-isSomething:`). It segfaults the target app. Use `retval.toInt32()`.
4. On iOS 15 the bridge throws `not a function` for many **underscore private selectors** (`_contextId`, `_enqueueHIDEvent:`, `_accessibilityFrontMostApplication`). Call them through a raw `objc_msgSend` / `method.implementation` NativeFunction.
5. Raw `IOHIDEventRef` and other CF types are not ObjC objects to the bridge. Pass the raw pointers.
6. `python -I` ignores `PYTHONIOENCODING`. The scripts call `sys.stdout.reconfigure(encoding='utf-8')`. Passing JS with quotes through the Windows command line mangles them, so use `@file.js`.
7. Watch host RAM. Long-running tracers get killed under memory pressure. Run at most two at a time and stop them when done.
8. Never enter the user's passcode or interact with the lock-screen keypad. Ask the user to unlock.
9. A suspended (backgrounded) app cannot be attached to: Frida reports a timeout. `launch` it to the foreground first.

## Pentest checklist this skill accelerates (IOS-CL / MASVS)

- **Decrypt and static:** `dump-ipa`, then LIEF for PIE/canary/ARC/imports, strings for hosts and keys, `hermes-dec` for RN `.hbc`/OTA bundles. `PlugIns/*.appex` stay encrypted.
- **Storage:** `storage --pull`, then grep the pulled files for the live Keychain token values. In this project's engagement this found AT/RT in `Library/Caches/<bundle>/Cache.db-wal` (NSURLCache with `Cache-Control: private` but no `no-store`). Flag `NSFileProtectionNone` files that contain PII.
- **Deep links:** fire every scheme and route with `openurl`/`universal` while `trace` runs. Look at which VC opens (`screen`) and what the WebView loads (`webviews`).
- **WebView bridge:** open an in-app WebView, `wkeval 'location.href="https://example.com"'`, then check whether the handler still exists and call it from there. Build an origin matrix: own domain (control), `example.com`, each wildcard in the app's allowlist (e.g. `.google.com`, `.youtube.com`), and a `data:` iframe. The tracer's `wk.msg` origin and `mainFrame` fields show whether the app checks the frame origin. Redact tokens in evidence and read back only length and keys.
- **Snapshot:** `snapshot`, then look at the PNG for PII or financial data.
- **Debug gates:** `taps "<version label>" 10`, and look for `DebugViewController`-style classes in `ObjC.classes`.

## Files

- `scripts/ios.py`: the CLI.
- `scripts/agents/*.js`: sources (`phone` = SpringBoard: shot/home/launch/frontmost; `touch` and `type` = frontmost process; `ui` = in-app elements/WebView/deep links; `dump` = decryption; `data` = storage; `trace` = generic tracer).
- `scripts/ktx2png.py`: snapshot decoder.
- `scripts/build.js`: bundles the agents.
