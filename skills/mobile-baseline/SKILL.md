---
name: mobile-baseline
description: >
  Standard finding library for mobile VAPT hygiene checks — the binary protections, detection mechanisms,
  and data-handling items that bug bounty programs reject but VAPT clients expect in every report. For each
  check: exact command, evidence criteria, standard report title/description/remediation, CVSS, and BB
  viability. Mode-aware: in bugbounty mode skip these unless chained to proven impact. Covers both Android
  and iOS platforms. Use after mobile-recon static pass and mobile-dynamic-rig setup.
sources: owasp_mastg, masvs
report_count: 0
---

# mobile-baseline — VAPT hygiene checklist

## Mode gate

```
if (scope.mode === 'bugbounty') {
  // skip every check below unless it chains to real impact
  // e.g. allowBackup + sensitive tokens in backup → report the chain, not the flag
  return 'SKIPPED — hygiene checks are out of scope for bug bounty';
}
```

In `vapt` mode, report every item at its baseline severity. Use the exact titles and descriptions
below for consistency across engagements.

---

## Android baseline checks

### AND-ST-01 · Unrestricted backup

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 3.3 (AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N) |
| BB | ✗ (⛓ if tokens in backup) |

**Command:**
```bash
aapt2 dump xmltree app.apk --file AndroidManifest.xml | grep -i allowBackup
# or from decoded manifest:
grep -i "allowBackup\|fullBackupContent\|dataExtractionRules" decoded/AndroidManifest.xml
```

**Evidence:** `android:allowBackup="true"` or attribute absent (defaults to true). For targetSdk ≥ 31,
also check `android:dataExtractionRules` — if absent, cloud backup is enabled by default.

**Title:** Application Data Backup Enabled (android:allowBackup)
**Description:** The Android application allows its data to be included in device backups via `adb backup` or cloud backup. An attacker with physical access or ADB access can extract application data including databases, shared preferences, and cached files. On Android 12+ (targetSdk 31), `adb backup` no longer returns app data, but cloud backup still applies unless `dataExtractionRules` restricts it.
**Remediation:** Set `android:allowBackup="false"` or define restrictive `dataExtractionRules` / `fullBackupContent` to exclude sensitive files.

---

### AND-ST-02 · Debuggable application

| Field | Value |
|---|---|
| Severity | High |
| CVSS | 7.7 (AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N) |
| BB | ✓ |

**Command:**
```bash
aapt2 dump xmltree app.apk --file AndroidManifest.xml | grep -i debuggable
```

**Evidence:** `android:debuggable="true"` in a release/production build.

**Title:** Application is Debuggable in Release Build
**Description:** The application has the `android:debuggable` flag set to true in its release build. This allows any user with ADB access to attach a debugger (JDWP), execute `run-as <package>` to access private data, inspect memory, and modify application behaviour at runtime.
**Remediation:** Ensure `android:debuggable` is set to `false` in release builds. Use build variants to restrict this to debug builds only.

---

### AND-ST-04 · Excessive permissions

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
aapt2 dump permissions app.apk
# cross-reference with app features — flag permissions the app doesn't use
```

**Evidence:** Dangerous permissions (CAMERA, CONTACTS, LOCATION, MICROPHONE, SMS, CALL_LOG, etc.) declared but not used by any feature.

**Title:** Excessive Android Permissions Requested
**Description:** The application requests permissions beyond what its features require, increasing the attack surface if the application is compromised.
**Remediation:** Remove unused permission declarations. Apply the principle of least privilege.

---

### AND-ST-07 · Minimum SDK version

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
aapt2 dump badging app.apk | grep -i sdkVersion
```

**Evidence:** `minSdkVersion` < 23. Note the security implications: < 19 (WebView CVEs), < 21 (no ART, TLS 1.2 not default), < 23 (runtime permissions not enforced), < 24 (Janus vulnerable).

**Title:** Low Minimum SDK Version
**Description:** The application supports Android versions below API 23, which lack runtime permission enforcement and contain known security vulnerabilities in the WebView and platform components.
**Remediation:** Raise `minSdkVersion` to at least 23 (Android 6.0). Evaluate raising to 26+ based on user base.

---

### AND-ST-08 · Janus vulnerability

| Field | Value |
|---|---|
| Severity | Medium |
| CVSS | 5.3 (AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L) |
| BB | ✗ |

**Command:**
```bash
apksigner verify -v app.apk 2>&1 | grep -E "Verified using|v1|v2|v3"
```

**Evidence:** APK is signed with v1 scheme only AND `minSdkVersion` < 24. The Janus vulnerability (CVE-2017-13156) allows prepending a DEX file to a v1-signed APK.

**Title:** APK Vulnerable to Janus Attack (v1 Signature Only)
**Description:** The application uses only the v1 (JAR) signing scheme with a minimum SDK below 24, making it vulnerable to the Janus attack where malicious code can be prepended without invalidating the signature.
**Remediation:** Sign the APK with v2 or v3 signature schemes using `apksigner`.

---

### AND-ST-09 · Insecure signing

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 2.0 |
| BB | ✗ |

**Command:**
```bash
apksigner verify --print-certs app.apk
```

**Evidence:** Debug certificate (`CN=Android Debug`), SHA-1 or MD5 signature algorithm, RSA key < 2048 bits.

**Title:** Insecure Application Signing Mechanism
**Description:** The application is signed with a debug certificate or uses a weak signature algorithm / short key length, reducing the integrity guarantees of the code signature.
**Remediation:** Sign release builds with a production keystore using SHA-256 and RSA ≥ 2048.

---

### AND-ST-14 · Code obfuscation

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
# count readable vs obfuscated class names in jadx output
find jadx_out/sources -name "*.java" | head -200 | xargs grep -l "^package " | \
  sed 's|.*/sources/||;s|/[^/]*$||' | sort -u | head -20
# many single-letter packages (a/b/c) = obfuscated; full names = not
```

**Evidence:** Percentage of readable class/method names. Full package names like `com.target.utils.NetworkHelper` indicate no obfuscation. Single-letter names (`a.b.c`) indicate R8/ProGuard.

**Title:** Source Code Not Obfuscated / Partial Obfuscation
**Description:** The application's compiled code is not obfuscated (or only partially), allowing easy reverse engineering of business logic, API structures, and security mechanisms.
**Remediation:** Enable R8/ProGuard with appropriate rules for release builds.

---

### AND-ST-28 / COM-DY-06 · Code integrity checks

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
# static: look for signature verification in code
grep -rE "PackageManager.*getPackageInfo.*GET_SIGNATURES\|checkSignature\|getSigningInfo" jadx_out/
# runtime: repackage and install
apktool b decoded/ -o repacked.apk
java -jar uber-apk-signer.jar -a repacked.apk
adb install -r repacked-aligned-debugSigned.apk
# does the app run? does the backend accept requests?
```

**Evidence:** Repackaged app runs and backend accepts its requests = no integrity check.

**Title:** Application Does Not Verify Code Integrity at Runtime
**Description:** The application does not verify its own code signature or integrity at runtime. A repackaged and re-signed version runs without restriction, allowing an attacker to inject malicious code.
**Remediation:** Implement runtime signature verification and server-side attestation (Play Integrity API).

---

### COM-DY-03 · Root detection

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
# run on rooted device / AVD with adb root
adb install app.apk && adb shell monkey -p $P -c android.intent.category.LAUNCHER 1
# does the app start and function?
```

**Evidence:** App runs fully on a rooted device with no warning or restriction.

**Title:** Root Detection Not Implemented
**Description:** The application does not detect or respond to running on a rooted device. Rooted devices allow modification of application data, runtime hooking, and bypassing of client-side security controls.
**Remediation:** Implement root detection using SafetyNet/Play Integrity and respond appropriately (warn, restrict sensitive features, or refuse to run).

---

### COM-DY-04 · Emulator detection

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
# run on emulator
adb shell getprop ro.kernel.qemu  # 1 = emulator
# does the app function normally on the AVD?
```

**Evidence:** App runs fully on an Android emulator with no warning or restriction.

**Title:** Missing Emulator Detection
**Description:** The application does not detect running on an Android emulator, which can be used for automated analysis and tampering.
**Remediation:** Implement emulator detection by checking `Build.*` properties, device sensors, and telephony state.

---

### COM-DY-05 · Frida / runtime manipulation detection

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
frida -U -f $P -l test.js   # any hook script; does the app detect and exit?
# test.js: Java.perform(()=>{console.log("attached");})
```

**Evidence:** Frida attaches and hooks succeed without the app crashing, exiting, or alerting.

**Title:** Runtime Manipulation Detection Not Implemented
**Description:** The application does not detect runtime instrumentation tools such as Frida. An attacker can hook and modify application behaviour, bypass security controls, and extract sensitive data at runtime.
**Remediation:** Implement runtime integrity checks: detect Frida (port 27042, `/tmp/frida-*`, thread names), debugger attachment, and hooking frameworks.

---

### AND-CL-19 · Screenshot protection

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 1.8 |
| BB | ✗ |

**Command:**
```bash
adb shell screencap /sdcard/screen.png   # on sensitive screens (login, OTP, balance, profile)
adb pull /sdcard/screen.png
# also check recent apps thumbnail
```

**Evidence:** Sensitive screens are captured in screenshots and visible in the recent apps switcher.

**Title:** Sensitive Screens Not Protected from Screenshots
**Description:** Sensitive application screens (login, financial data, personal information) do not set `FLAG_SECURE`, allowing screenshots and exposure in the recent apps switcher.
**Remediation:** Set `getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, ...)` on sensitive activities.

---

### AND-CL-29 · Clipboard caching

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 1.8 |
| BB | ✗ |

**Command:**
```bash
# long-press on a sensitive field (password, OTP, token) — is copy available?
# on Android < 10, read clipboard from another app
```

**Evidence:** Sensitive fields allow copy to clipboard. On Android < 10, clipboard is globally readable.

**Title:** Sensitive Data Copyable to Clipboard
**Description:** Sensitive input fields (passwords, tokens, financial data) allow copying to the system clipboard, which is accessible to all apps on Android versions below 10.
**Remediation:** Disable copy/paste on sensitive fields or clear the clipboard after a timeout.

---

### AND-CL-30 · Keyboard cache

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 1.8 |
| BB | ✗ |

**Command:**
```bash
# type in sensitive fields and observe autocomplete suggestions
# check: grep -r "textNoSuggestions\|textPassword\|TYPE_TEXT_FLAG_NO_SUGGESTIONS" jadx_out/
```

**Evidence:** Sensitive non-password fields show autocomplete suggestions, and code does not set `textNoSuggestions` input type.

**Title:** Keyboard Cache Not Disabled for Sensitive Fields
**Description:** Sensitive input fields do not disable keyboard caching / autocomplete, allowing previously entered sensitive data to appear as suggestions.
**Remediation:** Set `android:inputType="textNoSuggestions"` on sensitive non-password fields.

---

## iOS baseline checks

### IOS-ST-06 · PIE flag

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
rabin2 -I Payload/T.app/T | grep -i pic       # pic: true
# or: llvm-objdump --macho --private-headers Payload/T.app/T | grep PIE
# or: ipsw macho info Payload/T.app/T | grep -i pie
```

**Evidence:** `PIE` flag absent from Mach-O header (extremely rare in modern iOS).

**Title:** Binary Not Compiled with PIE (Position Independent Executable)
**Description:** The application binary is not compiled as a Position Independent Executable, reducing the effectiveness of ASLR.
**Remediation:** Compile with `-fPIE` and link with `-pie`. All modern Xcode versions enable this by default.

---

### IOS-ST-07 · ARC flag

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
rabin2 -I Payload/T.app/T | grep -i "objc_release\|objc_retain"
# or: llvm-nm Payload/T.app/T | grep -c "objc_release"   # non-zero = ARC
```

**Evidence:** Absence of `objc_release` / `objc_retain` symbols indicates manual memory management (non-ARC).

**Title:** Binary Not Compiled with ARC (Automatic Reference Counting)
**Description:** The application does not use Automatic Reference Counting, increasing the risk of use-after-free and double-free memory corruption vulnerabilities.
**Remediation:** Enable ARC in Xcode build settings (`-fobjc-arc`).

---

### IOS-ST-08 · Stack canary

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
rabin2 -I Payload/T.app/T | grep canary       # canary: true
# or: llvm-nm Payload/T.app/T | grep "stack_chk"
```

**Evidence:** `__stack_chk_fail` / `__stack_chk_guard` symbols absent.

**Title:** Stack Canaries Not Enabled
**Description:** The application binary was compiled without stack canaries (`-fstack-protector-all`), reducing protection against stack buffer overflow attacks.
**Remediation:** Compile with `-fstack-protector-all` in Xcode build settings.

---

### IOS-ST-09 · Unsafe functions

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
rabin2 -i Payload/T.app/T | grep -iE "strcpy|strcat|sprintf|gets|memcpy|malloc|rand$|random$|system$"
```

**Evidence:** Presence of unsafe C functions in the import table.

**Title:** Use of Unsafe and Deprecated C Functions
**Description:** The application binary imports unsafe C functions (`strcpy`, `sprintf`, `gets`, etc.) that are susceptible to buffer overflow vulnerabilities.
**Remediation:** Replace with safer alternatives (`strncpy`, `snprintf`, `fgets`, `arc4random`).

---

### IOS-ST-17 · Jailbreak detection

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
# run on jailbroken device — does the app start and function?
# static check:
strings Payload/T.app/T | grep -iE "cydia|/bin/bash|/usr/sbin/sshd|/var/jb|jailbreak|substrate"
```

**Evidence:** App runs on jailbroken device without detection, or no jailbreak-related strings found.

**Title:** Jailbreak Detection Not Implemented
**Description:** The application does not detect or respond to running on a jailbroken iOS device.
**Remediation:** Implement jailbreak detection by checking for known files, URL schemes, and sandbox integrity.

---

### IOS-ST-18 · SSL pinning implementation

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
# install proxy CA, configure proxy — does traffic appear without bypass?
strings Payload/T.app/T | grep -iE "TrustKit\|AFSecurityPolicy\|pinnedCertificates\|\.cer\|\.der"
```

**Evidence:** App traffic is interceptable with only the proxy CA installed (no pinning). Or no pinning library/configuration found in static analysis.

**Title:** SSL/TLS Certificate Pinning Not Implemented
**Description:** The application does not implement certificate pinning, allowing traffic interception with a user-installed CA certificate.
**Remediation:** Implement certificate pinning using TrustKit, Alamofire's `ServerTrustManager`, or native `URLSession` delegate methods.

---

### IOS-ST-19 · Frida detection

| Field | Value |
|---|---|
| Severity | Info |
| CVSS | 0.0 |
| BB | ✗ |

**Command:**
```bash
frida -U -f com.target.app -l test.js   # does the app detect and exit?
strings Payload/T.app/T | grep -iE "frida|27042|gum-js-loop|PT_DENY_ATTACH"
```

**Evidence:** Frida attaches successfully, or no anti-instrumentation strings found.

**Title:** Runtime Manipulation Detection Not Implemented (iOS)
**Description:** The application does not detect runtime instrumentation tools such as Frida on iOS.
**Remediation:** Implement runtime integrity checks: detect Frida server, dylib injection, and debugger attachment.

---

### IOS-CL-12 · Snapshot caching

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 1.8 |
| BB | ✗ |

**Command:**
```bash
# [JB] background the app on a sensitive screen, then check:
ls /var/mobile/Containers/Data/Application/<UUID>/Library/SplashBoard/Snapshots/
# or use iMazing to browse the container
```

**Evidence:** Snapshot images contain sensitive data (balances, PII, messages) captured when the app was backgrounded.

**Title:** Sensitive Data Visible in Application Snapshots
**Description:** The iOS application does not obscure sensitive content when backgrounded, causing it to be captured in system snapshots visible in the app switcher.
**Remediation:** Implement `applicationDidEnterBackground` to overlay or blur sensitive content.

---

### IOS-CL-13 · Pasteboard leakage

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 1.8 |
| BB | ✗ |

**Command:**
```bash
# [JB] objection -g com.target.app explore
# ios pasteboard monitor
```

**Evidence:** Sensitive data (passwords, tokens, account numbers) placed on `UIPasteboard.general`.

**Title:** Sensitive Data Exposed via System Pasteboard
**Description:** The application copies sensitive data to the general pasteboard, which is accessible to other applications.
**Remediation:** Use `UIPasteboard` with `localOnly` and expiration, or avoid copying sensitive data.

---

### IOS-CL-14 · Keyboard cache

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 1.8 |
| BB | ✗ |

**Command:**
```bash
# type sensitive data in non-password fields and observe autocorrect suggestions
# [JB] check: /var/mobile/Library/Keyboard/dynamic-text.dat
# static: grep -r "secureTextEntry\|autocorrectionType.*no\|isSecureTextEntry" jadx_out/
```

**Evidence:** Sensitive non-password fields show autocomplete and keyboard learns the input.

**Title:** Keyboard Cache Not Disabled for Sensitive Input Fields
**Description:** Sensitive input fields do not set `secureTextEntry` or disable `autocorrectionType`, allowing the keyboard to cache sensitive input.
**Remediation:** Set `textField.autocorrectionType = .no` and `textField.secureTextEntry = true` on sensitive fields.

---

### IOS-CL-16 · Backup exposure

| Field | Value |
|---|---|
| Severity | Low |
| CVSS | 2.4 |
| BB | ✗ |

**Command:**
```bash
# create an unencrypted device backup via Finder/iTunes/idevicebackup2
# extract and search for app data:
# idevicebackup2 backup --full .
# find . -path "*com.target.app*" -exec file {} \;
```

**Evidence:** App data (databases, preferences, cached files) present in the unencrypted backup and not marked with `isExcludedFromBackup`.

**Title:** Sensitive Application Data Included in Device Backups
**Description:** The application does not exclude sensitive files from iOS device backups using the `isExcludedFromBackup` resource value. An unencrypted backup exposes application data.
**Remediation:** Set `isExcludedFromBackup = true` on files containing sensitive data.

---

## What gets paid vs. rejected (VAPT hygiene checks)

These 22 checks are primarily for VAPT/compliance engagements. In bug bounty, most are
informational and get rejected as standalone findings. The table below summarizes acceptance
based on 145 disclosed HackerOne reports and program rules.

### Checks that DO get accepted in bug bounty (when proven)
| Check | Condition | Typical severity |
|---|---|---|
| AND-ST-17 Broken TLS | Empty `checkServerTrusted` → remote MITM | High ($2,100) |
| AND-CL-22/23 Plaintext storage | Auth tokens in cleartext SharedPrefs/SQLite accessible via backup or SD card | Medium |
| AND-CL-27 Sensitive data in logs | Auth tokens logged to logcat (readable by any app on API < 24) | Medium |
| IOS-CL-06/08 Plaintext plist/DB | Auth tokens in plaintext accessible via iTunes backup | Low–Medium |
| AND-ST-02 Debuggable | `run-as PKG` works → reads private data without root | Medium |

### Checks that only matter in VAPT (rejected in bug bounty)
| Check | Why rejected |
|---|---|
| AND-ST-01 allowBackup | No demonstrated data theft in most cases |
| AND-ST-03/07/08/09 Manifest hygiene | Informational without exploit chain |
| AND-ST-14 Obfuscation | Not a security finding |
| AND-CL-17 Tapjacking | Android 12+ mitigates; needs critical one-tap action |
| AND-CL-19 Snapshots | Physical access + app switcher = unlikely threat |
| IOS-ST-06/07/08 Binary protections | PIE/ARC/canary are compiler defaults |
| IOS-ST-09 Unsafe functions | Static presence doesn't mean exploitable |
| IOS-CL-12 Snapshots | Same as Android |
| IOS-CL-13 Pasteboard | Low without cross-app demonstrated read |
| IOS-CL-14 Keyboard cache | Low, rarely accepted |

### Mode-gating reminder
In `mode: bugbounty`, skip the "rejected" checks entirely — don't waste time testing them.
In `mode: vapt`, test everything but flag the severity accurately. Clients pay for the report,
not for high-severity findings, so Low/Info is fine.

## Reporting template

For each finding above, the report entry follows:

```
### [ID] [Title]

**Severity:** [Info/Low/Medium/High] | **CVSS:** [score]

**Description:** [standard description from above]

**Evidence:** [screenshot / command output / file excerpt]

**Remediation:** [standard remediation from above]

**Reference:** OWASP MASTG [test ID], MASVS [requirement]
```
