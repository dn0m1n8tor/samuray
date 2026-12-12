---
name: mobile-dynamic-rig
description: >
  Set up Android emulator or iOS device for dynamic analysis: Frida + mitmproxy + system CA install +
  SSL unpinning + root/JB bypass. Captures authed traffic into session.mjs format for the web pipeline.
  Covers MOBILE-PENTEST.md phases 6–7 (COM-DY-01..07, COM-CP-01..04). Windows-native (Git Bash, no WSL
  required). Ships Frida scripts: ssl-unpin.js, root-bypass.js, biometric-bypass.js, signing-oracle.js.
  Pairs with mobile-recon (static), hunt-android-client / hunt-ios-client (exploitation), and
  hunt-mobile-backend (API bugs).
sources: field-engagement, hackerone
report_count: 2
---

# Mobile dynamic rig — Android emulator + iOS device, Frida + mitmproxy

## When to use

A MOBILE-PENTEST.md row needs **D** (rooted/JB device) or **A** (adb): MITM the app's HTTPS for backend
testing, exploit deep links / WebView / exported components on-device, capture authed sessions, or
bypass protections. Static-only rows (AND-ST / IOS-ST) do NOT need the rig.

## Scripts (shipped under `skills/mobile-dynamic-rig/scripts/`)

| Script | Purpose |
|---|---|
| `frida/ssl-unpin.js` | Universal SSL/TLS unpinning — TrustManager, OkHttp, Conscrypt, BoringSSL, Flutter, WebView, iOS SecTrust, AFNetworking, TrustKit |
| `frida/root-bypass.js` | Root/JB/emulator/Frida detection bypass — File.exists, Build props, PackageManager, iOS fileExistsAtPath, canOpenURL, fork() |
| `frida/biometric-bypass.js` | BiometricPrompt / FingerprintManager / LAContext bypass — reports CryptoObject presence |
| `frida/signing-oracle.js` | Hook the app's request-signing function and expose via RPC for send-as.mjs |

Usage: `frida -U -f <package> -l <script>`. All scripts are Frida 17 compatible.

---

## Android rig — emulator

### 1. Boot the AVD

```bash
# Your AVD: fp_api33 (google_apis x86_64, adb root works)
MSYS_NO_PATHCONV=1 emulator -avd fp_api33 -writable-system -no-snapshot-load &
adb wait-for-device && adb root
```

**Crash = hardware acceleration.** Windows: enable "Windows Hypervisor Platform" + "Virtual Machine
Platform" in Windows Features. Set `hw.gpu.enabled=yes` in the AVD's `config.ini`. This fixes QEMU
exit 139 / window vanishing. It is NOT the fix for splash freeze (that is networking).

### 2. Push frida-server

```bash
MSYS_NO_PATHCONV=1 adb push ~/tools/mobile/frida-server-17.18.0-android-x86_64 /data/local/tmp/fs
adb shell chmod 755 /data/local/tmp/fs
adb shell '/data/local/tmp/fs -D'
frida-ps -Uai   # must list apps with PIDs
```

Version pinning: frida-server **must** match host frida-tools (17.18.x ↔ 17.18.x). Mismatch →
transport error. Stealth: phantom-frida renames Frida strings/ports.

### 3. Install system CA (mitmproxy/Burp)

Your API-33 AVD uses `/system/etc/security/cacerts` (no APEX yet). Tmpfs overlay, no reboot:

```bash
# Prepare cert: openssl x509 -inform DER -in burp.der -out burp.pem
H=$(openssl x509 -inform PEM -subject_hash_old -in burp.pem -noout)
cp burp.pem $H.0

MSYS_NO_PATHCONV=1 adb push $H.0 /data/local/tmp/
adb shell '
mkdir -p -m 700 /data/local/tmp/ca && cp /system/etc/security/cacerts/* /data/local/tmp/ca/
mount -t tmpfs tmpfs /system/etc/security/cacerts
cp /data/local/tmp/ca/* /data/local/tmp/'$H'.0 /system/etc/security/cacerts/
chown root:root /system/etc/security/cacerts/* ; chmod 644 /system/etc/security/cacerts/*
chcon u:object_r:system_file:s0 /system/etc/security/cacerts/*'
```

**Android 14+ (APEX mode):** after the above, also bind-mount into Zygote namespaces:
```bash
adb shell '
for Z in $(pidof zygote) $(pidof zygote64); do
  nsenter --mount=/proc/$Z/ns/mnt -- /bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts
done'
```

**Magisk devices:** install as user CA, then add **AlwaysTrustUserCerts** module (NVISOsecurity) and reboot.

### 4. Set proxy

```bash
# mitmproxy on Windows host
mitmdump -w ~/mitmcap/flows.mitm --listen-port 8080 &

# Emulator proxy (10.0.2.2 = host loopback from guest)
adb shell settings put global http_proxy 10.0.2.2:8080
# Alternative: adb reverse tcp:8080 tcp:8080 with proxy 127.0.0.1:8080
```

**Clear proxy:** `adb shell settings put global http_proxy :0`

### 5. Install and spawn

```bash
adb install app.apk  # or: adb install-multiple base.apk split_config.*.apk

# Disable Cronet BEFORE EVERY SPAWN (GMS regenerates it under chimera/)
adb shell 'for f in /data/data/com.google.android.gms/app_chimera/m/*/CronetDynamite.apk; do mv "$f" "$f.disabled" 2>/dev/null; done'

# Spawn with SSL unpin
frida -U -f com.target.app -l skills/mobile-dynamic-rig/scripts/frida/ssl-unpin.js
```

**Gotchas:**
- Splash freeze = network, not GPU. Proxy must be ON during spawn.
- No `am start` after `frida -f` — Frida already resumes; a second start restarts Splash.
- ANR on Splash → re-run spawn (emulator networking is fragile).
- Frida 17: `--no-pause` is removed (spawn resumes by default), use `--pause` to stay suspended.

### 6. Per-framework unpinning

| Framework | Smell | Unpin method |
|---|---|---|
| Native Java/Kotlin | OkHttp, custom TrustManager | `ssl-unpin.js` handles it |
| Flutter | `libflutter.so` | `frida --codeshare TheDauntless/disable-flutter-tls-v1`, or reFlutter |
| React Native | `index.android.bundle`, OkHttp underneath | Standard OkHttp hooks in ssl-unpin.js |
| Xamarin / MAUI | `libmonosgen`, `.dll` assemblies | `GoSecure/frida-xamarin-unpin` (attach, don't spawn) |
| Cordova / Capacitor | `assets/www/` | `ssl-unpin.js` WebView hook + force proxy |
| Cronet / gRPC | `org.chromium.net` | `ssl-unpin.js` native BoringSSL hooks |

**Flutter routing fix:** Flutter ignores system proxy. Use emulator Settings > Proxy (manual
10.0.2.2:8080), or DNAT: `iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to 10.0.2.2:8080`
with Burp invisible proxying.

**Proxy-unaware apps:** same DNAT approach, or use mitmproxy WireGuard mode.

---

## iOS rig — jailbroken device (or stock + FridaGadget)

### Windows host setup (one-time)

```bash
# Apple Mobile Device Service (required for USB)
# Install "Apple Devices" from Microsoft Store

pip install -U pymobiledevice3 frida-tools objection
# Admin shell for iOS 17+ tunnel:
python -m pymobiledevice3 remote tunneld

# Verify:
pymobiledevice3 usbmux list
frida-ps -Uai
```

### Jailbroken device

```bash
# Install frida-server via Sileo: add repo https://build.frida.re
# Or push manually:
iproxy 2222 22
scp -P 2222 frida-server root@localhost:/var/jb/usr/sbin/
ssh -p 2222 root@localhost 'chmod 755 /var/jb/usr/sbin/frida-server && /var/jb/usr/sbin/frida-server -D'
```

**Rootless layout:** jailbreak files under `/var/jb`. Rootful scripts that hardcode `/usr/bin/` or
`/Library/MobileSubstrate` fail silently on rootless jailbreaks.

### Non-jailbroken (FridaGadget injection)

```bash
# Sideloadly: load the IPA with -l FridaGadget.dylib injected
# zsign: zsign -z 9 -l FridaGadget.dylib -m profile.mobileprovision -k dev.p12 -p pw app.ipa -o out.ipa
# The app connects to the default Frida port on launch
```

### Proxy setup

1. Wi-Fi → (i) → Configure Proxy → Manual → `<host-ip>:8080`
2. Open `http://burp` in Safari → download CA profile
3. Settings → General → VPN & Device Management → install profile
4. **Settings → About → Certificate Trust Settings → toggle PortSwigger CA** (commonly missed step)

**No Wi-Fi:** `iproxy 2222 22; ssh -p 2222 -R 8080:127.0.0.1:8080 root@localhost` with device proxy
127.0.0.1:8080.

### Spawn with hooks

```bash
frida -U -f com.target.app -l skills/mobile-dynamic-rig/scripts/frida/ssl-unpin.js
# Add root-bypass if needed:
frida -U -f com.target.app -l ssl-unpin.js -l root-bypass.js
```

---

## Phase 6 checklist (COM-DY)

| ID | Test | Script/Command | Needs |
|---|---|---|---|
| COM-DY-01 | No SSL pinning | Traffic visible with only proxy CA installed (no Frida) | D |
| COM-DY-02 | SSL pinning bypass | `ssl-unpin.js` — check mitm capture shows HTTPS traffic | D |
| COM-DY-03 | Root/JB detection bypass | `root-bypass.js` — app runs on rooted/JB device | D |
| COM-DY-04 | Emulator detection (Android) | App runs fully on AVD | A |
| COM-DY-05 | Frida detection bypass | Attach Frida, hook methods — `root-bypass.js` | D |
| COM-DY-06 | Code integrity / tamper | `apktool b` + sign / re-sign IPA — does app + backend accept it | A/D |
| COM-DY-07 | Play Integrity / App Attest | Does backend reject requests without attestation token | N |

## Phase 7 — capture and merge (COM-CP)

### Capture authed sessions

Drive every feature for both test accounts. Save in session.mjs format:

```bash
# Export from mitmproxy to HAR:
mitmdump -r ~/mitmcap/flows.mitm --set flow_detail=3 -w ~/mitmcap/flows.har --set export_format=har

# Convert to session.mjs format (same as web pipeline):
node session.mjs import-har ~/mitmcap/flows.har --user A --out out/<app>/session-A.json
node session.mjs import-har ~/mitmcap/flows-B.har --user B --out out/<app>/session-B.json
```

### Request-signing oracle

If the app signs requests (HMAC, nonce, JWT):
1. Load `signing-oracle.js` with the app
2. Make a request in the app — watch console for `Mac.doFinal` call stacks
3. Update `config.className` and `config.methodName` in the script
4. Use `rpc.exports.sign(url, body)` from send-as.mjs before each request

Without the oracle, edited requests will fail and backend testing can't run.

### Static ↔ runtime diff (COM-CP-03)

```bash
# Endpoints from mobile-recon static pass:
jq '.endpoints[].url' out/<app>/mobile-surface.json | sort > static-endpoints.txt
# Endpoints captured in traffic:
mitmdump -r flows.mitm --set flow_detail=0 -n | awk '{print $2}' | sort -u > runtime-endpoints.txt
# Diff → shadow API candidates:
comm -23 static-endpoints.txt runtime-endpoints.txt > shadow-api-candidates.txt
```

Endpoints found in code but never seen in traffic are the best shadow-API candidates.

### Cleartext traffic (COM-CP-04)

```bash
# Check for non-TLS traffic in capture:
mitmdump -r flows.mitm -n --set flow_detail=0 | grep -i 'http://' > cleartext.txt
```

## Two human steps that stay human

- **Login (OTP/CAPTCHA):** done ONCE by a person in the emulator/device, then the captured token is
  reused. Never auto-retry a login. No session → BLOCKED "needs human OTP", not a fake DONE.
- **A 2nd account** for IDOR proof: replaying A's token against A's object is NOT IDOR. Capture B's
  object IDs, then replay from A. No second account → BLOCKED, named.

---

## Frida 17 API changes (fix old scripts)

| Old (Frida ≤16) | New (Frida 17+) |
|---|---|
| `Module.findExportByName(null, 'x')` | `Module.findGlobalExportByName('x')` |
| `Module.findExportByName('lib.so', 'x')` | `Process.getModuleByName('lib.so').findExportByName('x')` |
| `Module.findBaseAddress('lib')` | `Process.findModuleByName('lib').base` |
| `Memory.readU32(p)` | `p.readU32()` |
| `--no-pause` flag | removed (spawn resumes by default; use `--pause`) |
| `Java`/`ObjC` in compiled agents | `import Java from "frida-java-bridge"` |

## Patterns from disclosed reports and field experience

### COM-DY-01/02: Pinning-related gotchas
- **Certificate pinning bypass is NOT a finding.** It is a testing prerequisite. Every major
  program (Google VRP, HackerOne) explicitly excludes "I bypassed SSL pinning" as a submission.
- **Empty `checkServerTrusted` IS a finding** ($2,100). This is broken TLS validation, not
  pinning. The app trusts ALL certificates without Frida, without a proxy CA — any network
  attacker gets MITM. Report it under AND-ST-17, not as a pinning issue.
- **Cronet regeneration:** Google Mobile Services regenerates `CronetDynamite.apk` under
  `chimera/`. Disabling it once isn't enough — disable BEFORE EVERY spawn.

### COM-DY-03/05: Detection bypass field notes
- **RootBeer + SafetyNet/Play Integrity combo:** apps that check both need root-bypass.js for
  RootBeer AND a Magisk module (PlayIntegrityFix) for Play Integrity. Frida hooks alone don't
  fix attestation.
- **Frida port detection:** some apps scan for the default Frida port (27042). phantom-frida
  renames Frida strings. Or: `frida-server -l 0.0.0.0:1337` with a non-default port.
- **Native `/proc/self/maps` scanner:** some apps read `/proc/self/maps` in a tight loop
  looking for `frida-agent`. root-bypass.js has a lightweight openat filter, but for apps with
  aggressive native detection (DexGuard, Promon Shield), use `Magisk + Zygisk + Shamiko` to
  hide from the process entirely.

### Signing oracle: field-tested workflow
1. Spawn with `signing-oracle.js` loaded
2. Make ONE request that triggers signing (e.g., change profile name)
3. Watch console for `Mac.doFinal [HmacSHA256] data=XXB` + call stack
4. The call stack shows: `com.target.network.RequestSigner.sign()` — copy class + method
5. Edit `signing-oracle.js`: set `config.className`, `config.methodName`, `config.methodSig`
6. Re-spawn. Now `rpc.exports.sign(url, body)` returns valid signatures
7. Configure `send-as.mjs` to call the oracle before each request

**Without the oracle, every backend test produces false negatives.** The server returns 200 OK
but ignores the unsigned request body. Always verify: send a request with and without the oracle,
compare server-side state changes.

### Static ↔ runtime endpoint diff: what to do with results
Endpoints found in code but never seen in traffic are the best targets:
- **Zombie APIs:** old versions (`/v1/`) the current app doesn't call but the server still answers
- **Admin/debug endpoints:** `/api/debug/`, `/api/internal/`, `/api/admin/` paths in code
- **Feature-flagged endpoints:** code exists but the feature is disabled client-side
- Feed ALL shadow API candidates into `hunt-shadow-api` and `hunt-mobile-backend`

## What gets paid vs. rejected (dynamic setup findings)

### Never report alone
- "I bypassed SSL pinning" (testing prerequisite)
- "App runs on rooted device" (testing prerequisite)
- "App runs on emulator" (testing prerequisite)
- "Frida attaches to the app" (testing prerequisite)
- "App accepts resigned/tampered APK" (Low, usually informative)

### Report as supporting evidence
- App has NO pinning at all (COM-DY-01) — mention in the report's setup section
- Play Integrity / App Attest not enforced on backend — only if it enables a concrete attack

## Output contract

- Checklist lines: `[x] COM-DY-01 No SSL pinning — Result: traffic visible without Frida`
- Findings: `findings/mobile-dynamic.json` with `threat_model` field (remote / one-click / co-installed / MITM / physical)
- Sessions: `out/<app>/session-{A,B}.json` in session.mjs format for the web pipeline
