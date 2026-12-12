---
name: mobile-recon
description: >
  Static recon for Android APK and iOS IPA — acquire the app, fingerprint the framework, run static
  analysis, verify discovered secrets. Produces mobile-surface.json (endpoints, secrets, components,
  deep links) and findings/mobile-static.json for the web pipeline. Covers MOBILE-PENTEST.md phases
  1–4: COM-AQ, COM-FP, AND-ST, IOS-ST, COM-VS test IDs. Includes expanded framework-specific
  methodology for React Native (Hermes decompile, RNFS sinks, OTA update hijack, postMessage bridges),
  Unity/IL2CPP (Il2CppDumper, global-metadata.dat string extraction, AssetBundle loading), and jadx
  OOM fallback chain (--no-res → increased heap → baksmali → strings). Replaces the static halves of
  apk-redteam-pipeline and ios-redteam-pipeline. Use when scope includes a mobile app (APK, IPA,
  package ID, or bundle ID). No device needed — everything here runs on the Windows host.
sources: hackerone_public, owasp_mastg, hacktricks, oversecured, google-mobile-vrp, mobilehackinglab (25 labs)
report_count: 20
digests_owned: mobile-secrets (9, $2900 max), mobile-tls (2, $2100 max), mobile-deeplink (URL extraction)
---

## When to use

- scope.md lists a mobile app (package ID, bundle ID, Play Store / App Store link)
- recon surfaces a developer page, APK hosted on a subdomain, or TestFlight link
- program scope says "Android" or "iOS"
- stealer-log or asset-inventory mentions `com.<brand>.*` package names

Do NOT use for: web-only targets, server-side-only assessments, or apps already covered by JS bundle
analysis on the web side.

## Crown jewel targets (what actually gets paid)

| Pattern | Reports | Max $ | Example |
|---|---|---|---|
| Hardcoded cloud credential with proven read/write | 9 | $2900 | S3 bucket with public access via key in IPA |
| Firebase DB takeover via extracted API key | subset | — | `/.json` open after signup enabled |
| Zombie / staging endpoint → IDOR | 1 | — | Hardcoded legacy `/v1/` endpoint leaks trip data |
| Deep-link URL inventory → phase 8B exploitation | 16 | $6337 | `proceed_to` param → bearer token theft |
| Broken TLS validation (no device needed) | 2 | $2100 | Empty `checkServerTrusted` → MITM |

The static pass itself rarely produces the final report — it feeds the backend hunt (8A) and client
hunt (8B). Its direct outputs are **verified live secrets** and **broken TLS validation**.

---

## Phase 1 — Acquire (COM-AQ)

### Android
```bash
# COM-AQ-01  current build
# Option A: apkeep (pip install apkeep)
apkeep -a com.target.app .

# Option B: APKPure direct (no auth)
curl -skL --max-time 60 "https://d.apkpure.net/b/APK/com.target.app?version=latest" -o target.apk

# Option C: APKMirror search
curl -sk -A "Mozilla/5.0" "https://www.apkmirror.com/?post_type=app_release&searchtype=apk&s=targetbrand" \
  | grep -oE 'href="[^"]+\.apk[^"]*"' | sort -u
```

**Split APKs** (`.xapk` / `.apks`): unzip the outer, then process `base.apk`. Truncated downloads
(missing EOCD) → `7z x` is more lenient than `unzip`.

```bash
# COM-AQ-02  older builds (2–3 versions back — old API surfaces are where bugs hide)
# Search apkmirror / apkpure version history
```

### iOS
```bash
# COM-AQ-01  ipatool (Windows binary)
ipatool auth login -e you@mail.com
ipatool purchase -b com.target.app
ipatool download -b com.target.app -o target.ipa
```

The ipatool IPA is **FairPlay-encrypted**. Decryption needs a jailbroken device (`bagbak`,
`frida-ios-dump`). But an encrypted IPA is still useful for: Info.plist, entitlements (outside the
encrypted range), `embedded.mobileprovision`, `GoogleService-Info.plist`, `*.json`, `*.strings`,
RN `main.jsbundle`, Cordova `www/`, Frameworks (some unencrypted).

**Partial-mode rule:** never trust `strings` output or disassembly from a Mach-O range with
`cryptid 1`. Check each binary:
```bash
rabin2 -I Payload/T.app/T | findstr /i "crypto pic canary"
# or: llvm-objdump --macho --private-headers Payload/T.app/T | findstr cryptid
# or: ipsw macho info Payload/T.app/T | findstr /i encrypt
```

```bash
# COM-AQ-04  hosted binaries
# Search target web hosts for *.apk, *.ipa, manifest.plist, TestFlight links, enterprise installs
```

---

## Phase 2 — Fingerprint (COM-FP)

The framework decides which tools and unpinning hooks work. Without this step, static analysis
targets the wrong layer.

### COM-FP-01: framework detection
```bash
# Android
unzip -l app.apk | grep -iE "libflutter|libapp\.so|index\.android\.bundle|assemblies|libmonosgen|libxamarin|libaot-|assets/www|capacitor|cordova|libil2cpp|libunity"

# iOS (unzipped IPA)
ls Payload/T.app/Frameworks/ | grep -iE "Flutter|App\.framework|hermes|mono|Xamarin|Cordova|Capacitor"
ls Payload/T.app/ | grep -iE "main\.jsbundle|www"
```

| Framework | Android smell | iOS smell | Static tool | Unpinning note |
|---|---|---|---|---|
| Native Java/Kotlin / Swift/ObjC | default | default | jadx / class-dump, Ghidra | standard hooks |
| Flutter | `libflutter.so` + `libapp.so` | `Flutter.framework` + `App.framework` | blutter (arm64 only), `pp.txt` for strings | Java hooks do nothing; need BoringSSL pattern hook or reFlutter |
| React Native | `index.android.bundle` | `main.jsbundle` | If Hermes (`file` → "Hermes bytecode"): hermes-dec; else beautify JS | OkHttp hooks work (RN uses OkHttp underneath) |
| Xamarin / MAUI | `assemblies/*.dll` or `assemblies.blob` | `*.dll` in bundle | ILSpy / dnSpyEx; XALZ-compressed → `xamarin-decompress.py` | `frida-xamarin-unpin`; **attach after launch** |
| Cordova / Capacitor | `assets/www/` | `www/` | Treat as web app; `cordova_plugins.js` for plugin audit | standard; the JS bridge is the target |
| Unity | `libil2cpp.so` + `global-metadata.dat` | `Il2Cpp*` | Il2CppDumper / Cpp2IL | CVE-2025-59489: exported `UnityPlayerActivity` dlopen |

### COM-FP-02: third-party SDK inventory
```bash
# Android — library versions from gradle metadata or classes
rg -n "implementation|api\s" decompiled/ --glob "*.gradle" 2>/dev/null
ls decompiled/sources/com/ | head -30   # top-level package namespaces

# iOS
ls Payload/T.app/Frameworks/
```
Cross-reference versions with known CVEs. Flag outdated OkHttp, WebView libs, analytics SDKs.

### COM-FP-03: protection SDKs
```bash
# Android
apkid app.apk 2>/dev/null   # identifies packer, obfuscator, anti-debug
rg -in "dexguard|ixguard|promon|appdome|talsec|freerasp|arxan" decompiled/ | head -10
```

---

## Phase 3 — Static analysis

### Setup (both platforms)

```bash
# Android decompile
JADX="$HOME/tools/mobile/jadx/bin/jadx"
$JADX -d decompiled app.apk
java -jar "$HOME/tools/mobile/apktool.jar" d app.apk -o decoded

# iOS unpack
mkdir -p ipa && tar -xf target.ipa -C ipa
```

**jadx fallback for large APKs** (>100MB APKs like KYC-Me at 164MB will OOM):
```bash
# Step 1: retry with reduced features
$JADX --no-res --no-debug-info -d decompiled app.apk

# Step 2: if still OOM, increase heap
$JADX -Xmx8g --no-res -d decompiled app.apk

# Step 3: if still fails, fall back to baksmali (always works, smali is greppable)
java -jar "$HOME/tools/mobile/apktool.jar" d app.apk -o decoded -s  # -s = don't decompile sources
java -jar baksmali.jar d app.apk -o smali_out
# Grep patterns still work on smali:
rg -n "Ljavax/crypto/SecretKeySpec|setJavaScriptEnabled|addJavascriptInterface" smali_out/

# Step 4: for string extraction only (fastest, no decompile needed)
strings app.apk | grep -iE "https?://|api[_-]?key|secret|firebase|sentry" | sort -u
```

The framework's grep patterns work on both jadx Java output and baksmali smali output. Prefer jadx
for readability but never let OOM block the analysis — fall back immediately.

**Windows / Git Bash gotcha:** MSYS rewrites `/data/local/tmp` to `C:/Program Files/Git/...`.
Prefix adb commands with `MSYS_NO_PATHCONV=1` or double the leading slash (`//data/local/tmp`).

---

### Android static — `AND-ST` checks

Run against `decompiled/` (jadx) and `decoded/` (apktool) trees.

#### Manifest checks
```bash
M=decoded/AndroidManifest.xml

# AND-ST-01  allowBackup
grep -i "allowBackup" $M

# AND-ST-02  debuggable
grep -i "debuggable" $M

# AND-ST-03  exported components
grep -E 'exported="true"' $M
# Pre-API 31: any component with <intent-filter> is implicitly exported
grep -B2 '<intent-filter' $M | grep -E '<(activity|service|receiver|provider)'

# AND-ST-04  permission protection
grep -i "protectionLevel" $M

# AND-ST-05  deep link inventory
grep -E 'scheme=|host=|pathPattern=|pathPrefix=|autoVerify' $M

# AND-ST-06  network security config
grep -i "networkSecurityConfig\|cleartextTrafficPermitted\|usesCleartextTraffic" $M
# If NSC exists:
cat decoded/res/xml/network_security_config.xml 2>/dev/null

# AND-ST-07  min/target SDK
grep -i "minSdkVersion\|targetSdkVersion" decoded/apktool.yml

# AND-ST-08  Janus (v1-only signature + minSdk < 24)
apksigner verify -v app.apk 2>/dev/null | grep -i "verified using"

# AND-ST-09  signing
apksigner verify --print-certs app.apk 2>/dev/null
```

#### Code checks
```bash
SRC=decompiled/sources

# AND-ST-10 + AND-ST-11  secrets (validate in phase 4)
rg -in "api[_-]?key|secret[_-]?key|password|token|bearer|authorization" $SRC --glob "*.java" | head -40
rg -rn "AKIA[0-9A-Z]{16}" $SRC
rg -rn "AIza[0-9A-Za-z_-]{35}" $SRC
rg -rn "sk_live_|sk_test_" $SRC
cat decoded/res/values/strings.xml | grep -iE "key|secret|token|password|api|url|host|endpoint"

# AND-ST-12  staging/dev endpoints
rg -in "staging|\.dev\.|\.test\.|\.internal\.|\.local\.|localhost|127\.0\.0\.1|10\.0\." $SRC | head -20

# AND-ST-13  test code in release
rg -in "BuildConfig\.DEBUG|Stetho|Flipper|HttpLoggingInterceptor.*BODY|mock" $SRC | head -10

# AND-ST-14  obfuscation level
ls $SRC/com/ | wc -l   # many single-letter dirs = obfuscated

# AND-ST-15 + AND-ST-16  crypto
rg -in 'Cipher\.getInstance.*"(DES|3DES|RC4|AES/ECB|AES")' $SRC
rg -in "java\.util\.Random\b|Math\.random" $SRC | grep -iv test

# AND-ST-17  broken TLS validation (HIGH — MITM without a device)
rg -in "checkServerTrusted|ALLOW_ALL_HOSTNAME|onReceivedSslError.*proceed" $SRC

# AND-ST-18  WebView config
rg -in "addJavascriptInterface|setAllowFileAccess\|setAllowUniversalAccess\|setWebContentsDebugging" $SRC

# AND-ST-19  mutable PendingIntent
rg -in "PendingIntent\.(getActivity|getBroadcast|getService)" $SRC | grep -iv IMMUTABLE

# AND-ST-20  FileProvider paths
cat decoded/res/xml/*path*.xml 2>/dev/null

# AND-ST-23  dynamic code loading
rg -in "DexClassLoader|PathClassLoader|loadDex|createPackageContext" $SRC

# AND-ST-25  SQL injection sinks
rg -in "rawQuery|execSQL" $SRC | grep -v "\"SELECT\|'SELECT" | head -10

# AND-ST-26  zip slip
rg -in "ZipEntry\|getName\(\)" $SRC | head -5

# AND-ST-27  Firebase config
cat decoded/res/values/strings.xml | grep -iE "firebase|google_api_key|google_storage_bucket|project_id"
```

---

### iOS static — `IOS-ST` checks

Run against the unzipped IPA at `ipa/Payload/T.app/`.

```bash
APP=ipa/Payload/T.app
BIN=$APP/T   # main binary name — adjust

# IOS-ST-01  all plists
python -I -c "
import plistlib, sys, json, pathlib
for p in pathlib.Path('$APP').rglob('*.plist'):
    try:
        d = plistlib.load(open(p,'rb'))
        print(f'--- {p} ---')
        print(json.dumps(d, indent=1, default=str)[:2000])
    except: pass
"

# IOS-ST-02  ATS
python -I -c "
import plistlib, json
d = plistlib.load(open('$APP/Info.plist','rb'))
ats = d.get('NSAppTransportSecurity',{})
print(json.dumps(ats, indent=1, default=str))
"

# IOS-ST-03  permissions
python -I -c "
import plistlib
d = plistlib.load(open('$APP/Info.plist','rb'))
for k,v in d.items():
    if 'Usage' in k: print(f'{k}: {v}')
"

# IOS-ST-04  entitlements (Windows — no codesign)
ipsw macho info --ent $BIN 2>/dev/null
# Fallback: carve embedded plists
python -I -c "
import re, plistlib, sys
b = open('$BIN','rb').read()
for m in re.finditer(rb'<\?xml.*?</plist>', b, re.S):
    try:
        d = plistlib.loads(m.group(0))
        if any(k in d for k in ('application-identifier','keychain-access-groups','com.apple.developer.team-identifier')):
            print(plistlib.dumps(d).decode())
    except: pass
"

# IOS-ST-05  provisioning profile
openssl cms -inform DER -in "$APP/embedded.mobileprovision" -noverify -noout -print 2>/dev/null | head -30
# Windows fallback: openssl smime -inform DER -verify -noverify -in embedded.mobileprovision

# IOS-ST-06/07/08  binary protections (PIE, ARC, canary)
rabin2 -I $BIN 2>/dev/null | grep -iE "pic|canary|crypto"
# or: ipsw macho info $BIN

# IOS-ST-09  unsafe functions
rabin2 -i $BIN 2>/dev/null | grep -iE "strcpy|strcat|sprintf|gets|memcpy|malloc\b|NSLog"

# IOS-ST-10 + IOS-ST-11  strings and secrets (only from unencrypted ranges!)
strings -a $BIN 2>/dev/null | grep -iE "http://|https://|api[_-]?key|secret|firebase|sentry" | head -30

# IOS-ST-14  URL schemes + Universal Links
python -I -c "
import plistlib, json
d = plistlib.load(open('$APP/Info.plist','rb'))
print('URL schemes:', json.dumps(d.get('CFBundleURLTypes',[]), default=str))
"

# IOS-ST-16  WebView
rg -rn "WKWebView|UIWebView|messageHandler|loadFileURL|allowFileAccessFromFileURLs" $APP/ 2>/dev/null

# IOS-ST-17  jailbreak detection strings
strings -a $BIN 2>/dev/null | grep -iE "cydia|/bin/bash|jailbreak|substrate" | head -10

# IOS-ST-20  Firebase config
cat "$APP/GoogleService-Info.plist" 2>/dev/null
```

---

### Framework-specific static (both platforms)

#### Flutter
```bash
# arm64 libapp.so → blutter (gives pp.txt with all strings)
# x86_64 or no blutter: fall back to strings on libflutter.so + libapp.so
strings lib/*/libapp.so | grep -iE "https://|api[_.-]|firebase|sentry|graphql" | sort -u
# Bridge channels:
rg -n "MethodChannel\|EventChannel\|setMethodCallHandler" decompiled/ 2>/dev/null
```

#### React Native (expanded — NexMart MHL lab validated these checks)
```bash
F=decoded/assets/index.android.bundle  # or: ipa/Payload/T.app/main.jsbundle
file $F   # "Hermes JavaScript bytecode" → hermes-dec; else plain JS

# Step 1: decompile Hermes bytecode (if applicable)
# hermes-dec or hbc-decompiler produce readable JS from Hermes bytecode
hermes-dec $F -o rn_source/   2>/dev/null
# Fallback: hbcdump (from Hermes repo) extracts string table + function names
# Fallback 2: strings still catches URLs, keys, and bridge names
strings $F | grep -iE "https?://|api[_-]?key|secret|token|firebase|sentry|codepush" | sort -u

# Step 2: standard secret + endpoint grep (plain JS or decompiled output)
grep -oE "https?://[a-zA-Z0-9._/-]+" $F | sort -u | head -30
grep -iE "api[_-]?key|secret|token|firebase|sentry|codepush|DeploymentKey" $F | head -20
```

**React Native-specific attack surface** (NOT covered by standard Java grep):
```bash
# RN-01: WebView JS bridge via postMessage (NexMart: nexmartDownload() exposed file download)
rg -n "ReactNativeWebView\.postMessage|onMessage.*nativeEvent|window\.ReactNativeWebView" $F 2>/dev/null
rg -n "postMessage\|onMessage" $SRC --glob "*.java"   # Java-side handler

# RN-02: RNFS (React Native File System) — path traversal sinks
rg -n "RNFS\.\|downloadFile\|writeFile\|readFile\|moveFile\|copyFile" $F 2>/dev/null
rg -n "new File\(.*getString\|toFile" $SRC --glob "RNFSManager.java"   # Java RNFS implementation
# NexMart: RNFS downloadFile accepted absolute paths and ../ traversal — no validation

# RN-03: OTA update mechanisms (CodePush, Expo Updates, custom)
rg -n "codePush\|CodePush\|DeploymentKey\|expo-updates\|ota_config\|bundlePath\|loadBundle" $F 2>/dev/null
rg -n "OtaUpdate\|CodePush\|loadBundle\|loadScript" $SRC --glob "*.java"
# NexMart: custom OtaUpdateManager loaded bundlePath from ota_config.json without signature verification
# If OTA has no signing → overwrite config + bundle = RCE

# RN-04: Native modules exposed to JS (check for dangerous native methods)
rg -n "@ReactMethod|@ReactProp" $SRC --glob "*.java" | head -20
# Look for: file I/O, exec, crypto, network calls exposed as React methods

# RN-05: Deep link handling in RN (may bypass Java-level validation)
rg -n "Linking\.addEventListener\|DeepLinking\|useURL\|getInitialURL" $F 2>/dev/null
```

**Key insight from MHL benchmark:** React Native apps hide their critical logic in the JS bundle,
not in Java. The Java layer is mostly React Native boilerplate. Always decompile/grep the bundle
as the primary source, with Java grep as secondary for native module implementations.

#### Xamarin / MAUI
```bash
# assemblies/*.dll → ILSpy
ilspycmd -p -o src decoded/assemblies/TargetApp.dll
rg -rn "HttpClient|BaseAddress|ApiKey|Secret" src/ | head -20
```

#### Unity / IL2CPP (expanded — RuntimeToad MHL lab validated this methodology)

**Critical:** jadx decompilation of Unity apps produces ONLY engine boilerplate (`UnityPlayerActivity`,
`UnityPlayer`). All game/app logic lives in `libil2cpp.so` (compiled C#). Skip Java source review
for Unity apps and follow this workflow instead:

```bash
# Step 1: Confirm it's Unity
unzip -l app.apk | grep -E "libil2cpp\.so|libunity\.so|global-metadata\.dat"

# Step 2: Extract C# class/method stubs (Il2CppDumper — primary tool)
# Download: github.com/Perfare/Il2CppDumper
Il2CppDumper libil2cpp.so global-metadata.dat output/
# Produces: dump.cs (full C# class stubs), script.json (IDA/Ghidra script)
# Browse dump.cs for: deep link handlers, URL downloads, file I/O, crypto

# Step 3: If Il2CppDumper unavailable, extract from symbol table + metadata
# libil2cpp.so is often NOT stripped — C++ mangled symbols map to C# method names
strings lib/arm64-v8a/libil2cpp.so | grep -E "GameManager|HandleDeepLink|Download|Update|Load|Save|Encrypt|Decrypt" | head -30

# Step 4: Extract ALL string literals from global-metadata.dat
strings assets/bin/Data/Managed/Metadata/global-metadata.dat | grep -iE "https?://|api[_-]?key|secret|update|download|patch|token|password" | sort -u

# Step 5: Manifest analysis STILL works (Unity apps still use AndroidManifest.xml)
# Check for exported UnityPlayerActivity with deep link schemes
grep -E 'scheme=|host=|exported="true"' decoded/AndroidManifest.xml
```

**Unity-specific attack patterns:**
```bash
# UNITY-01: Deep link → update/patch download (RuntimeToad: runtimetoad://update)
strings global-metadata.dat | grep -iE "://.*update\|://.*patch\|://.*download"
# If the app downloads files from URLs received via deep link → URL validation bypass + arbitrary file write

# UNITY-02: AssetBundle loading from writable path
strings global-metadata.dat | grep -iE "AssetBundle\|LoadFromFile\|LoadFromMemory\|persistentDataPath"
# If AssetBundles are loaded from Application.persistentDataPath without signature check → code exec

# UNITY-03: CVE-2025-59489 — exported UnityPlayerActivity reads -xrsdk-pre-init-library extra → dlopen
grep "UnityPlayerActivity" decoded/AndroidManifest.xml
# If exported (it usually is), check if the Unity version is vulnerable

# UNITY-04: URL validation in C# (weak patterns common in Unity)
strings global-metadata.dat | grep -iE "Contains\|StartsWith\|EndsWith\|example\.com\|trusted"
# Unity C# devs often use String.Contains/StartsWith/EndsWith for URL validation — same bypasses as Java
```

**Key insight from MHL benchmark:** even without full C# decompilation, manifest analysis + string
extraction from `global-metadata.dat` + symbol table analysis is sufficient to identify the
vulnerability class and build an exploit chain. The `strings` command on metadata alone revealed the
download URL pattern, host validation strings, and update mechanism in RuntimeToad.

#### Cordova / Capacitor
```bash
cat decoded/assets/www/cordova_plugins.js 2>/dev/null   # plugin list
cat decoded/assets/capacitor.config.json 2>/dev/null
rg -rn "eval\(|innerHTML|document\.write" decoded/assets/www/ | head -10
```

---

## Phase 4 — Verify secrets (COM-VS)

Every key found in phase 3 gets tested against its real service. This is where cheap, no-device
findings come from.

```bash
# COM-VS-01  Firebase RTDB
curl -s "https://<project>.firebaseio.com/.json"
# If 401 → try COM-VS-02 first, then retry with token

# COM-VS-02  Firebase Auth open signup
curl -s -X POST "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=<API_KEY>" \
  -H "Content-Type: application/json" -d '{"returnSecureToken":true}'
# Success → use the idToken to retry COM-VS-01:
curl -s "https://<project>.firebaseio.com/.json?auth=<idToken>"

# COM-VS-03  Firebase Remote Config
curl -s -X POST "https://firebaseremoteconfig.googleapis.com/v1/projects/<project>/namespaces/firebase:fetch?key=<API_KEY>" \
  -H "Content-Type: application/json" -d '{"appId":"<mobilesdk_app_id>","appInstanceId":"nonexistent"}'

# COM-VS-04  Google API key restriction check
curl -s "https://maps.googleapis.com/maps/api/staticmap?center=0,0&zoom=1&size=100x100&key=<KEY>" -o /dev/null -w "%{http_code}"
curl -s "https://maps.googleapis.com/maps/api/geocode/json?address=test&key=<KEY>" | head -5

# COM-VS-05  Firestore
curl -s "https://firestore.googleapis.com/v1/projects/<project>/databases/(default)/documents/<collection>"
# Storage
curl -s "https://firebasestorage.googleapis.com/v0/b/<bucket>/o"

# COM-VS-06  staging/dev hosts
# Feed discovered hosts into probe-live.mjs or curl them directly
for H in staging.target.com dev.target.com api-test.target.com; do
  curl -sk -o /dev/null -w "$H → %{http_code}\n" "https://$H"
done

# COM-VS-07  link verification files
curl -s "https://target.com/.well-known/assetlinks.json"
curl -s "https://target.com/.well-known/apple-app-site-association"
```

### Third-party key checks (COM-VS-05)
```bash
# AWS — caller identity (read-only proof, no destructive action)
AWS_ACCESS_KEY_ID=AKIA... AWS_SECRET_ACCESS_KEY=... aws sts get-caller-identity

# Stripe
curl -s https://api.stripe.com/v1/charges -u sk_live_...: | head -5

# Algolia admin
curl -s "https://<appId>-dsn.algolia.net/1/keys" -H "X-Algolia-Application-Id: <appId>" -H "X-Algolia-API-Key: <key>"

# Sentry auth token
curl -s "https://sentry.io/api/0/organizations/" -H "Authorization: Bearer <token>" | head -5

# Twilio
curl -s "https://api.twilio.com/2010-04-01/Accounts" -u "<SID>:<token>" | head -5
```

---

## Output contract

### 1. mobile-surface.json

Write to `out/<app>/mobile-surface.json`. Same feature-cluster format the web pipeline uses, so
`dispatch` and the hunt-* specialists consume it without changes.

```json
{
  "platform": "android|ios|both",
  "package": "com.target.app",
  "framework": "native|flutter|react-native|xamarin|cordova|unity",
  "protection": { "obfuscated": false, "packer": null, "anti_tamper": null },
  "endpoints": [
    { "method": "GET", "url": "https://api.target.com/v2/users/{id}", "source": "static", "auth": "bearer" }
  ],
  "graphql": [],
  "grpc_protos": [],
  "secrets": [
    { "type": "firebase_api_key", "value": "AIza...", "verified": true, "impact": "open signup + RTDB read" }
  ],
  "deep_links": [
    { "scheme": "target", "host": "open", "path": "/redirect", "params": ["url"], "auto_verify": false }
  ],
  "exported_components": [
    { "type": "activity", "name": ".WebViewActivity", "permission": null, "browsable": true,
      "extras": ["url"], "risk": "webview_load" }
  ],
  "providers": [
    { "authority": "com.target.fileprovider", "grant_uri": true, "paths_xml": "root-path" }
  ],
  "firebase": { "project_id": "...", "rtdb_open": true, "storage_listable": false, "signup_enabled": true },
  "staging_hosts": ["staging.target.com"],
  "url_schemes": ["target://"],
  "universal_links": ["applinks:target.com"],
  "binary_protections": { "pie": true, "canary": true, "arc": true }
}
```

### 2. findings/mobile-static.json

One entry per verified finding. Shape matches the web pipeline:
```json
{
  "id": "COM-VS-01",
  "title": "Firebase Realtime Database publicly readable",
  "severity": "high",
  "threat_model": "remote",
  "evidence": "curl https://proj.firebaseio.com/.json → 200, 14 KB of user data",
  "verified": true
}
```

### 3. Checklist lines

Append to `out/<app>/checklist.md` using MOBILE-PENTEST.md IDs:
```
- [x] AND-ST-01 Unrestricted backup — allowBackup="true", targetSdk 28
- [x] AND-ST-10 Hardcoded secrets — AIzaSy... in strings.xml → COM-VS-04
- [~] IOS-ST-04 Entitlements — IPA encrypted, no jailbreak to decrypt
- [ ] AND-ST-17 Broken TLS validation
```

---

## Kill rules (bug bounty mode)

In `mode: bugbounty`, do NOT report these as standalone findings (drop from checklist unless chained):
- AND-ST-01 allowBackup (unless sensitive data proven in AND-CL-20)
- AND-ST-04 excessive permissions
- AND-ST-07 min SDK version
- AND-ST-08 Janus vulnerability
- AND-ST-09 insecure signing
- AND-ST-14 obfuscation level
- AND-ST-21 tapjacking protection
- IOS-ST-03 excessive permissions
- IOS-ST-05 provisioning profile
- IOS-ST-06/07/08 PIE/ARC/canary
- IOS-ST-09 unsafe functions
- IOS-ST-17/18/19 missing jailbreak/pinning/Frida detection

**Always report** regardless of mode:
- Verified live secrets with proven impact (COM-VS-01..05)
- Broken TLS validation (AND-ST-17) — remote MITM, no device needed
- Reachable staging/dev hosts (COM-VS-06)
- Firebase DB takeover (COM-VS-01 + COM-VS-02)

---

## Patterns from disclosed reports (20 static-discovery reports)

### Pattern 1: Firebase chain — config → signup → auth → read DB ($2,900 max)
The highest-value static-only finding. Chain: extract `google-services.json` or
`GoogleService-Info.plist` → get `project_id` + `API_KEY` → test signup endpoint → if
`accounts:signUp` returns `idToken` → use `idToken` as `?auth=` param on RTDB → if data comes
back, it's a High/Critical. **Key:** the API key alone is informative. The CHAIN is what pays.
Always complete all steps before reporting.

### Pattern 2: Zombie / staging endpoint → IDOR (trip data leak, $?)
Hardcoded legacy `/v1/` endpoint found in APK strings. The endpoint was still live, had no auth,
and returned trip data with driver PII. The app had migrated to `/v3/` with proper auth, but
`/v1/` was never decommissioned. **Hunt for:** version-prefixed paths where current app uses a
higher version. Feed ALL versions into `probe-live.mjs`.

### Pattern 3: Test/debug build published on store
APK with `BuildConfig.DEBUG=true`, Stetho enabled, `HttpLoggingInterceptor` set to `BODY`,
or Flipper integration. The test build leaks all HTTP traffic to logcat, often including auth
tokens. Some test builds disable certificate pinning by default.
**Detection grep:** `BuildConfig.DEBUG` without negation, `Stetho.initializeWithDefaults`,
`HttpLoggingInterceptor()`+ `Level.BODY`, `FlipperClient`.

### Pattern 4: Unrestricted Google API key
Key found in `strings.xml` or plist. Test against EVERY Google API, not just Maps:
- `maps.googleapis.com` (Static Maps, Directions, Places, Geocoding)
- `translation.googleapis.com`
- `texttospeech.googleapis.com`
- `vision.googleapis.com`
- `language.googleapis.com`
If ANY non-Maps API accepts it, the key is unrestricted → billable API abuse.
**Severity decision:** unrestricted key alone = Medium. With proof of billable API access = High.

### Pattern 5: Broken TLS validation ($2,100 — no device needed)
Empty `checkServerTrusted()` body, `ALLOW_ALL_HOSTNAME_VERIFIER`, or
`onReceivedSslError` calling `handler.proceed()`. These are REMOTE MITM findings — no root/JB
device needed. A network attacker intercepts all HTTPS traffic including auth tokens.
**Severity:** High. This is one of the few static findings worth reporting directly.

### Pattern 6: FileProvider `<root-path>` misconfiguration
`file_paths.xml` with `<root-path path=""/>` exposes the ENTIRE filesystem through the content
provider. If combined with an intent-redirection bug (AND-CL-02), the attacker reads any file.
Even without the redirect, flag it — it's an unnecessary exposure.
**Detection:** `cat decoded/res/xml/*path*.xml` → look for `root-path` with empty or `/` path.

### Pattern 7: SDK-introduced attack surface (Oversecured SDK security research)
Third-party SDKs run in the host app's process with the same UID, file access, and permissions.
SDKs add exported components to the MERGED manifest that the developer may not know about.
**Key SDK vulnerability patterns:**
- **EngageSDK (CVE, April 2026):** `MTCommonActivity` exported without caller verification →
  intent redirection → content provider access → host app's private storage
- **CanHub Android Image Cropper (2024):** `CropImageActivity` accepted `customOutputUri` →
  `writeBitmapToUri` with no path/extension/overwrite check → arbitrary file overwrite
- **SparkCat (Feb 2025):** malicious SDK exfiltrating wallet recovery phrases
- **LiveEventBus:** broadcast receiver accepts JSON, uses Gson to build arbitrary objects
  including those with native pointers → memory corruption
**How to check:** examine the MERGED manifest (after build), not just the app's own manifest.
`aapt dump xmltree app.apk AndroidManifest.xml | grep -B2 'exported="true"'` — flag any
exported component from a third-party package namespace.

### Pattern 8: MavenGate supply chain attack (Oversecured, Jan 2024)
14.18% of Maven Central groupIds have abandoned domains that can be purchased. Attacker buys
the domain → adds DNS TXT record → claims the groupId → publishes malicious library version.
Transitive dependencies are resolved using the consuming project's repos, so a hijacked
transitive dep reaches apps that never reference it directly.
**How to check:**
```bash
# List all dependencies (direct + transitive)
grep -rE "implementation|api\s" decompiled/ --include="*.gradle" | grep -oP "'[^']+'" | sort -u
# Check for abandoned domains in groupIds
# e.g., groupId co.fs2 → check if fs2.co domain is available for purchase
```
GitHub-based namespaces (`io.github.*`) have the same risk if the GitHub user renames their account.

### Pattern 9: createPackageContext module squatting (Oversecured, 1 in 50 apps)
App discovers "modules" by scanning installed packages matching a prefix, then loads code via
`createPackageContext(pkg, CONTEXT_INCLUDE_CODE | CONTEXT_IGNORE_SECURITY)`. Attacker publishes
`com.victim.module.evil` on Play Store → code runs in victim's process with victim's permissions.
**Detection grep:** `createPackageContext`, `CONTEXT_INCLUDE_CODE`, `getInstalledPackages` +
`loadClass` or `getClassLoader`. Flag if no `checkSignatures()` before loading.

### Pattern 10: Play Core Library version (CVE-2020-8913)
Google Play Core Library < 1.7.2 has an unprotected broadcast receiver + path traversal that
enables persistent code execution in any app using it. Many apps still ship vulnerable versions.
**Detection:** `grep -r "play-core\|play.core" decompiled/ | grep -i version`

## What gets paid vs. rejected (static findings)

### Always report (any mode)
- Verified live secret with proven impact (Firebase DB read, S3 bucket access) — $500–$2,900
- Broken TLS validation (empty TrustManager, proceed on SSL error) — $2,100
- Reachable staging/dev host with weaker auth — depends on access level
- Firebase DB takeover chain (complete with data read proof) — High/Critical

### Report with caveats
- Unrestricted Google API key — Medium, only if billable APIs accept it
- Hardcoded third-party key (Stripe test, Algolia admin) — severity depends on access
- Outdated SDK with known CVE — only if the vulnerable codepath is reachable

### Don't report alone (bug bounty)
- API key present in APK without proven impact (most keys are read-only or restricted)
- `allowBackup="true"` without demonstrated sensitive data in backup
- Missing obfuscation / ProGuard
- Binary protections (PIE, canary, ARC) — hygiene items
- Excessive app permissions without demonstrated abuse
- Min SDK version too low — informative
- Janus vulnerability (v1 signing) — theoretical, needs APK replacement vector
- `debuggable=false` missing — only matters if `run-as` works (targetSdk < 30 or bug)

## Handoff

After phase 4:
1. **mobile-surface.json → dispatch** — endpoints feed hunt-idor, hunt-access-control, hunt-shadow-api,
   hunt-api-misconfig, hunt-graphql, hunt-grpc. Old API versions are prime shadow-API candidates.
2. **Exported components + deep links → hunt-android-client / hunt-ios-client** (phase 8B)
3. **Verified secrets → findings/mobile-static.json** (direct output, reported as-is)
4. **If a device is available → mobile-dynamic-rig** (phase 6) for runtime capture
