#!/usr/bin/env node
/**
 * apk-scan.mjs — Single-command Android APK static analysis pipeline.
 *
 * Runs the full mobile-recon + hunt-android-client skill methodology:
 *   1. DECOMPILE  — jadx (with OOM fallback chain) + apktool for manifest
 *   2. FINGERPRINT — detect framework (native/RN/Flutter/Unity/Xamarin/Cordova)
 *   3. MANIFEST   — exported components, deep links, permissions, flags
 *   4. GREP TIERS — Tier 1 (WebView/deeplink/exported) → Tier 2 (crypto/cmd/path) → Tier 3 (native/deser/AI)
 *   5. TRACE      — sink-to-source for each hit
 *   6. FRAMEWORK  — RN bundle, Unity metadata, Flutter strings
 *   7. SECRETS    — extract and optionally verify (Firebase, API keys)
 *   8. OUTPUT     — mobile-surface.json + findings.json + checklist.md
 *
 * Usage:  node mobile/apk-scan.mjs <apk-path>
 *         node mobile/apk-scan.mjs <apk-path> --out <dir>
 *         node mobile/apk-scan.mjs <apk-path> --mode vapt
 *         node mobile/apk-scan.mjs <apk-path> --verify-secrets
 *         node mobile/apk-scan.mjs <apk-path> --skip-decompile
 *         node mobile/apk-scan.mjs <split-apk-folder>              # folder with base.apk + split_*.apk
 *         node mobile/apk-scan.mjs base.apk split_config.arm64.apk  # multiple split APK files
 *         node mobile/apk-scan.mjs com.target.app                   # pull from connected device
 *
 * Env:    JADX_PATH (default: ~/tools/mobile/jadx/bin/jadx.bat)
 *         APKTOOL_PATH (default: ~/tools/mobile/apktool.jar)
 *         JADX_HEAP (default: 4g)
 */
import { execSync, execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, statSync, copyFileSync } from 'node:fs';
import path from 'node:path';
import { homedir } from 'node:os';

const HOME = homedir();
const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; };
const flag = (name) => argv.includes(name);

function sh0(cmd, opts = {}) {
  try { return execSync(cmd, { encoding: 'utf8', maxBuffer: 50 * 1024 * 1024, windowsHide: true, timeout: 120000, ...opts }).trim(); }
  catch (e) { return e.stdout ? e.stdout.trim() : ''; }
}

function resolveApk() {
  const positional = argv.filter(a => !a.startsWith('--') && (argv.indexOf(a) === 0 || !argv[argv.indexOf(a) - 1]?.startsWith('--')));
  const apkArgs = positional.filter(a => !['bugbounty', 'vapt'].includes(a));

  // Case D: package name (com.x.y pattern, no file extension)
  const pkgCandidate = apkArgs.find(a => /^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*){2,}$/i.test(a) && !a.endsWith('.apk'));
  if (pkgCandidate) {
    console.log(`[init] pulling APK from device for package: ${pkgCandidate}`);
    const pmOutput = sh0(`adb shell pm path "${pkgCandidate}"`);
    if (!pmOutput) { console.error(`[fatal] package ${pkgCandidate} not found on device`); process.exit(1); }
    const paths = pmOutput.split('\n').map(l => l.replace('package:', '').trim()).filter(Boolean);
    const pullDir = path.join('out', pkgCandidate, '_pulled');
    mkdirSync(pullDir, { recursive: true });
    for (const p of paths) sh0(`adb pull "${p}" "${pullDir}"`, { timeout: 300000 });
    const pulled = readdirSync(pullDir).filter(f => f.endsWith('.apk'));
    if (pulled.length === 0) { console.error('[fatal] no APKs pulled from device'); process.exit(1); }
    if (pulled.length === 1) return { apk: path.resolve(pullDir, pulled[0]), splits: null, pkg: pkgCandidate };
    const base = pulled.find(f => f === 'base.apk') || pulled[0];
    return { apk: path.resolve(pullDir, base), splits: pulled.map(f => path.resolve(pullDir, f)), pkg: pkgCandidate };
  }

  // Case B: folder containing base.apk + splits
  const folderArg = apkArgs.find(a => existsSync(a) && statSync(a).isDirectory());
  if (folderArg) {
    const files = readdirSync(folderArg).filter(f => f.endsWith('.apk'));
    const base = files.find(f => f === 'base.apk');
    if (!base) { console.error(`[fatal] folder ${folderArg} has no base.apk`); process.exit(1); }
    return { apk: path.resolve(folderArg, base), splits: files.map(f => path.resolve(folderArg, f)), pkg: null };
  }

  // Case C: multiple .apk files listed
  const apkFiles = apkArgs.filter(a => a.endsWith('.apk') && existsSync(a));
  if (apkFiles.length > 1) {
    const base = apkFiles.find(f => path.basename(f) === 'base.apk') || apkFiles[0];
    return { apk: path.resolve(base), splits: apkFiles.map(f => path.resolve(f)), pkg: null };
  }

  // Case A: single APK
  const single = apkFiles[0] || apkArgs.find(a => existsSync(a));
  if (single && existsSync(single)) return { apk: path.resolve(single), splits: null, pkg: null };

  // Case E: check cwd
  const cwdApks = readdirSync('.').filter(f => f.endsWith('.apk'));
  if (cwdApks.length === 1) return { apk: path.resolve(cwdApks[0]), splits: null, pkg: null };
  if (cwdApks.find(f => f === 'base.apk')) {
    return { apk: path.resolve('base.apk'), splits: cwdApks.map(f => path.resolve(f)), pkg: null };
  }

  console.error('usage: node mobile/apk-scan.mjs <apk-path|split-folder|package-name> [--out dir] [--mode bugbounty|vapt] [--verify-secrets] [--skip-decompile]');
  process.exit(1);
}

const resolved = resolveApk();
const APKFULL = resolved.apk;
const SPLITS = resolved.splits;
const PULLED_PKG = resolved.pkg;

if (SPLITS) {
  console.log(`[init] split APK detected (${SPLITS.length} parts):`);
  for (const s of SPLITS) console.log(`  → ${path.basename(s)}`);
  console.log(`[init] using ${path.basename(APKFULL)} for code analysis (all Java/Kotlin lives here)`);
}
const MODE = opt('--mode', 'bugbounty');
const VERIFY = flag('--verify-secrets');
const SKIP_DECOMPILE = flag('--skip-decompile');
const JADX = process.env.JADX_PATH || path.join(HOME, 'tools/mobile/jadx/bin/jadx.bat');
const APKTOOL = process.env.APKTOOL_PATH || path.join(HOME, 'tools/mobile/apktool.jar');
const JADX_HEAP = process.env.JADX_HEAP || '4g';

const APKNAME = PULLED_PKG || path.basename(APKFULL, '.apk');
const OUTDIR = path.resolve(opt('--out', path.join('out', APKNAME)));
mkdirSync(OUTDIR, { recursive: true });

const DECOMPILED = path.join(OUTDIR, 'decompiled');
const DECODED = path.join(OUTDIR, 'decoded');
const SRC = path.join(DECOMPILED, 'sources');
const RES = path.join(DECOMPILED, 'resources');

const log = (phase, msg) => console.log(`[${phase}] ${msg}`);
const hr = () => console.log('─'.repeat(72));

function sh(cmd, opts = {}) {
  try {
    return execSync(cmd, { encoding: 'utf8', maxBuffer: 50 * 1024 * 1024, windowsHide: true, timeout: 600000, ...opts }).trim();
  } catch (e) { return e.stdout ? e.stdout.trim() : ''; }
}

function rg(pattern, searchPath, extraArgs = '') {
  if (!existsSync(searchPath)) return [];
  const cmd = `rg -n ${extraArgs} "${pattern}" "${searchPath}" --glob "*.java" --glob "*.kt" --glob "*.xml" --glob "*.json" 2>NUL`;
  const out = sh(cmd);
  if (!out) return [];
  return out.split('\n').filter(Boolean).map(line => {
    const m = line.match(/^(.+?):(\d+):(.*)$/);
    return m ? { file: m[1].replace(searchPath + path.sep, ''), line: parseInt(m[2]), text: m[3].trim() } : { file: '', line: 0, text: line };
  });
}

function rgCount(pattern, searchPath) {
  if (!existsSync(searchPath)) return 0;
  const cmd = `rg -c "${pattern}" "${searchPath}" --glob "*.java" --glob "*.kt" 2>NUL`;
  const out = sh(cmd);
  return out.split('\n').filter(Boolean).reduce((sum, l) => { const m = l.match(/:(\d+)$/); return sum + (m ? parseInt(m[1]) : 0); }, 0);
}

// ───────────── 1) DECOMPILE ─────────────
function decompile() {
  if (SKIP_DECOMPILE && existsSync(SRC)) { log('decompile', 'skipped (--skip-decompile)'); return true; }

  log('decompile', `APK: ${APKFULL} (${(statSync(APKFULL).size / 1048576).toFixed(1)} MB)`);

  // apktool — always needed for manifest + resources
  if (!existsSync(DECODED)) {
    log('decompile', 'apktool decode...');
    sh(`java -jar "${APKTOOL}" d "${APKFULL}" -o "${DECODED}" -f 2>&1`);
  }

  // jadx — with OOM fallback chain
  if (!existsSync(SRC)) {
    log('decompile', `jadx decompile (heap=${JADX_HEAP})...`);
    let ok = false;

    // attempt 1: full jadx
    const r1 = sh(`"${JADX}" -d "${DECOMPILED}" "${APKFULL}" 2>&1`, { timeout: 600000 });
    if (existsSync(SRC) && readdirSync(SRC).length > 0) { ok = true; }

    // attempt 2: --no-res --no-debug-info
    if (!ok) {
      log('decompile', 'jadx OOM — retrying with --no-res --no-debug-info...');
      sh(`"${JADX}" --no-res --no-debug-info -d "${DECOMPILED}" "${APKFULL}" 2>&1`, { timeout: 600000 });
      if (existsSync(SRC) && readdirSync(SRC).length > 0) ok = true;
    }

    // attempt 3: increased heap
    if (!ok) {
      log('decompile', `jadx OOM — retrying with -Xmx8g...`);
      sh(`"${JADX}" -Xmx8g --no-res --no-debug-info -d "${DECOMPILED}" "${APKFULL}" 2>&1`, { timeout: 600000 });
      if (existsSync(SRC) && readdirSync(SRC).length > 0) ok = true;
    }

    // attempt 4: baksmali fallback
    if (!ok) {
      log('decompile', 'jadx failed — falling back to apktool smali (grep still works on smali)');
      // apktool already decoded, smali is at decoded/smali*/
    }
  }

  // For split APKs, extract native libs from arch splits into decoded/lib/
  if (SPLITS) {
    const libDir = path.join(DECODED, 'lib');
    const archSplits = SPLITS.filter(s => /split_config\.(arm|x86|mips)/i.test(path.basename(s)));
    for (const s of archSplits) {
      log('decompile', `extracting native libs from ${path.basename(s)}...`);
      sh(`jar xf "${s}" lib/ 2>NUL`, { cwd: DECODED });
    }
    if (existsSync(libDir)) {
      const soFiles = sh(`dir /s /b "${libDir}\\*.so" 2>NUL`).split('\n').filter(Boolean);
      log('decompile', `extracted ${soFiles.length} native libraries from split APKs`);
    }
  }

  const hasSrc = existsSync(SRC) && readdirSync(SRC).length > 0;
  log('decompile', hasSrc ? `done — sources at ${SRC}` : 'WARNING: no Java sources (using smali/strings fallback)');
  return hasSrc;
}

// ───────────── 2) FINGERPRINT ─────────────
function fingerprint() {
  log('fingerprint', 'detecting framework...');
  let apkContents = sh(`"${JADX}" --list "${APKFULL}" 2>NUL`) ||
                    sh(`jar tf "${APKFULL}" 2>NUL`) ||
                    sh(`unzip -l "${APKFULL}" 2>NUL`);

  // For split APKs, also list the arch/config splits — native libs live there
  if (SPLITS) {
    for (const s of SPLITS) {
      if (s === APKFULL) continue;
      const listing = sh(`jar tf "${s}" 2>NUL`) || sh(`unzip -l "${s}" 2>NUL`);
      apkContents += '\n' + listing;
    }
  }

  const fw = {
    flutter: /libflutter\.so|libapp\.so/.test(apkContents),
    reactNative: /index\.android\.bundle/.test(apkContents),
    xamarin: /assemblies.*\.dll|libmonosgen/.test(apkContents),
    cordova: /assets\/www\//.test(apkContents),
    unity: /libil2cpp\.so|libunity\.so/.test(apkContents),
  };

  let framework = 'native';
  if (fw.flutter) framework = 'flutter';
  else if (fw.reactNative) framework = 'react-native';
  else if (fw.xamarin) framework = 'xamarin';
  else if (fw.cordova) framework = 'cordova';
  else if (fw.unity) framework = 'unity';

  log('fingerprint', `framework: ${framework}`);
  return framework;
}

// ───────────── 3) MANIFEST ANALYSIS ─────────────
function manifestAnalysis() {
  log('manifest', 'parsing AndroidManifest.xml...');
  const mPath = path.join(DECODED, 'AndroidManifest.xml');
  if (!existsSync(mPath)) { log('manifest', 'WARNING: no manifest found'); return {}; }
  const manifest = readFileSync(mPath, 'utf8');

  const pkg = (manifest.match(/package="([^"]+)"/) || [])[1] || APKNAME;
  const minSdk = (manifest.match(/minSdkVersion.*?(\d+)/) || [])[1] || '?';
  const targetSdk = (manifest.match(/targetSdkVersion.*?(\d+)/) || [])[1] || '?';
  const debuggable = /debuggable="true"/.test(manifest);
  const allowBackup = !/allowBackup="false"/.test(manifest);
  const cleartext = /usesCleartextTraffic="true"/.test(manifest);

  // exported components
  const exported = [];
  const compRe = /<(activity|service|receiver|provider)\s[^>]*?android:name="([^"]+)"[^>]*?android:exported="true"/g;
  let m;
  while ((m = compRe.exec(manifest)) !== null) exported.push({ type: m[1], name: m[2] });

  // pre-API 31 implicit exports (intent-filter without explicit exported=false)
  const ifRe = /<(activity|service|receiver)\s[^>]*?android:name="([^"]+)"[^>]*?>([\s\S]*?)<\/\1>/g;
  while ((m = ifRe.exec(manifest)) !== null) {
    if (!/exported=/.test(m[0]) && /<intent-filter/.test(m[3])) {
      if (!exported.find(e => e.name === m[2])) exported.push({ type: m[1], name: m[2], implicit: true });
    }
  }

  // deep links
  const deepLinks = [];
  const dataRe = /<data\s([^>]*?)\/?\s*>/g;
  while ((m = dataRe.exec(manifest)) !== null) {
    const attrs = m[1];
    const scheme = (attrs.match(/android:scheme="([^"]+)"/) || [])[1];
    const host = (attrs.match(/android:host="([^"]+)"/) || [])[1];
    if (scheme && (!['http', 'https'].includes(scheme) || host)) deepLinks.push({ scheme, host: host || '' });
  }

  // permissions
  const perms = [];
  const permRe = /uses-permission.*?android:name="([^"]+)"/g;
  while ((m = permRe.exec(manifest)) !== null) perms.push(m[1]);

  // providers with file_paths
  const providers = [];
  const provTagRe = /<provider\s([^>]*?)\/?\s*>/g;
  while ((m = provTagRe.exec(manifest)) !== null) {
    const a = m[1];
    const name = (a.match(/android:name="([^"]+)"/) || [])[1];
    const authority = (a.match(/android:authorities="([^"]+)"/) || [])[1];
    if (name && authority) providers.push({ name, authority, exported: /android:exported="true"/.test(a), grantUri: /android:grantUriPermissions="true"/.test(a) });
  }

  // FileProvider paths
  let fileProviderPaths = '';
  const pathFiles = sh(`dir /s /b "${DECODED}\\res\\xml\\*path*" 2>NUL`).split('\n').filter(Boolean);
  for (const pf of pathFiles) { if (existsSync(pf)) fileProviderPaths += readFileSync(pf, 'utf8'); }

  const result = {
    package: pkg, minSdk, targetSdk, debuggable, allowBackup, cleartext,
    exported, deepLinks, permissions: perms, providers, fileProviderPaths,
  };

  log('manifest', `package: ${pkg} | minSdk: ${minSdk} | targetSdk: ${targetSdk}`);
  log('manifest', `exported: ${exported.length} | deep links: ${deepLinks.length} | debuggable: ${debuggable} | allowBackup: ${allowBackup}`);
  return result;
}

// ───────────── 4) TIERED GREP PATTERNS ─────────────
function runTieredGrep(searchDir) {
  log('grep', 'running tiered patterns...');
  const findings = [];

  function addHits(id, severity, category, pattern, description, hits) {
    if (hits.length === 0) return;
    findings.push({ id, severity, category, description, pattern, hits: hits.slice(0, 15) });
  }

  // ── TIER 1: WebView + deep links + exported (catches ~70% of vulns) ──
  log('grep', 'TIER 1 — WebView + deep links + exported components');

  addHits('AND-CL-14', 'high', 'webview', 'addJavascriptInterface', 'WebView JS bridge — attacker page can call exposed methods',
    rg('addJavascriptInterface', searchDir));
  addHits('AND-CL-14', 'high', 'webview', 'setJavaScriptEnabled', 'JavaScript enabled in WebView',
    rg('setJavaScriptEnabled\\(true\\)', searchDir));
  addHits('AND-CL-15', 'critical', 'webview', 'setAllowFileAccessFromFileURLs', 'File access from file URLs in WebView — XHR reads app-private files',
    rg('setAllowFileAccessFromFileURLs\\(true\\)|setAllowUniversalAccessFromFileURLs\\(true\\)', searchDir));
  addHits('AND-CL-14', 'high', 'webview', 'loadUrl', 'WebView loads URL (check if attacker-controlled)',
    rg('loadUrl\\(|loadDataWithBaseURL\\(', searchDir));
  addHits('AND-CL-14', 'high', 'webview', 'evaluateJavascript', 'JS injection via evaluateJavascript (check for string concat)',
    rg('evaluateJavascript\\(', searchDir));
  addHits('AND-CL-14', 'high', 'webview-bridge', 'DSBridge/JsBridge', 'Third-party JS bridge library',
    rg('DWebView|DSBridge|WebViewJavascriptBridge|BridgeWebView', searchDir));
  addHits('AND-CL-14', 'high', 'webview-bridge', 'ReactNativeWebView bridge', 'RN WebView postMessage bridge',
    rg('ReactNativeWebView\\.postMessage|onMessage.*nativeEvent', searchDir));

  addHits('AND-CL-12', 'high', 'deeplink', 'getIntent().getData()', 'Deep link data read — check URL validation',
    rg('getIntent\\(\\)\\.getData|getStringExtra|getQueryParameter', searchDir));

  addHits('AND-CL-02', 'high', 'ipc', 'Intent redirection', 'Parcelable Intent forwarded to startActivity — intent redirect',
    rg('getParcelableExtra.*|Intent\\.parseUri', searchDir));
  addHits('AND-CL-16', 'high', 'webview', 'shouldOverrideUrlLoading + Intent.parseUri', 'intent:// handling in WebView',
    rg('Intent\\.parseUri|URI_INTENT_SCHEME|URI_ALLOW_UNSAFE', searchDir));

  // ── TIER 2: crypto + command injection + path traversal ──
  log('grep', 'TIER 2 — crypto + command injection + path traversal');

  addHits('AND-CL-27', 'high', 'crypto', 'Hardcoded crypto key', 'SecretKeySpec with hardcoded key material',
    rg('SecretKeySpec|SIGNING_KEY|HMAC_SECRET|hmac_key', searchDir));
  addHits('AND-CL-27', 'medium', 'crypto', 'AES ECB mode', 'AES without mode spec defaults to ECB',
    rg('Cipher\\.getInstance\\(\\"AES\\"\\)|AES/ECB', searchDir));
  addHits('AND-CL-27', 'medium', 'crypto', 'Weak random', 'java.util.Random used for security (predictable)',
    rg('java\\.util\\.Random\\b|Math\\.random', searchDir));

  addHits('AND-CL-35', 'critical', 'rce', 'Runtime.exec', 'Command execution — check for user input in args',
    rg('Runtime\\.exec|Runtime\\.getRuntime\\(\\)\\.exec', searchDir));
  addHits('AND-CL-35', 'critical', 'rce', 'ProcessBuilder', 'Process execution — check for user input in args',
    rg('ProcessBuilder|new ProcessBuilder', searchDir));
  addHits('AND-CL-35', 'critical', 'rce', 'system() native', 'Native system() call',
    rg('system\\(|exec\\(.*\\/bin\\/sh', searchDir));

  addHits('OS-08', 'high', 'path-traversal', 'getLastPathSegment()', 'URI last segment — decodes %2F before split → traversal',
    rg('getLastPathSegment|openFile', searchDir));
  addHits('OS-08', 'high', 'path-traversal', 'File from user input', 'new File() with user-controlled string',
    rg('new File\\(.*getString|new File\\(.*getParameter|new File\\(.*extra', searchDir));

  addHits('AND-CL-20', 'high', 'sqli', 'SQL injection sinks', 'rawQuery/execSQL with string concatenation',
    rg('rawQuery\\(|execSQL\\(', searchDir));
  addHits('AND-CL-20', 'medium', 'sqli', 'NoSQL injection', 'N1QL/Couchbase query with string concat',
    rg('N1qlQuery|createQuery.*where|createAllDocumentsQuery', searchDir));

  // ── TIER 3: native + deserialization + AI + dynamic code loading ──
  log('grep', 'TIER 3 — native + deserialization + AI + dynamic code loading');

  addHits('AND-CL-12', 'critical', 'dynamic-load', 'DexClassLoader', 'Dynamic code loading from potentially writable path',
    rg('DexClassLoader|PathClassLoader|loadDex|createPackageContext.*INCLUDE_CODE', searchDir));
  addHits('OS-08', 'critical', 'dynamic-load', 'System.load from writable path', 'Native lib loaded from non-standard path',
    rg('System\\.load\\(|System\\.loadLibrary\\(', searchDir));

  addHits('AND-CL-35', 'high', 'deserialization', 'Unsafe deserialization', 'ObjectInputStream / SnakeYAML / Gson polymorphism',
    rg('ObjectInputStream|SnakeYAML|Yaml\\.load|fromJson.*class|readObject\\(\\)', searchDir));
  addHits('AND-CL-35', 'high', 'deserialization', 'ZipEntry path traversal', 'ZIP extraction without path sanitization',
    rg('ZipEntry|getName\\(\\).*File', searchDir));

  addHits('AND-CL-40', 'medium', 'ai-llm', 'Prompt sanitizer', 'AI prompt guard / blocklist (check all input channels)',
    rg('sanitize\\(|PromptGuard|BLOCKED_PHRASES|filterInput|cleanPrompt', searchDir));
  addHits('AND-CL-40', 'medium', 'ai-llm', 'Voice/Speech input', 'SpeechRecognizer (may bypass text sanitizers)',
    rg('SpeechRecognizer|onResults|RecognitionListener|voiceInput|transcript', searchDir));

  // ── URL validation patterns (from MHL benchmark) ──
  log('grep', 'URL validation bypass checks');

  addHits('AND-CL-38', 'high', 'url-bypass', 'Uri.parse().getHost()', 'Parser differential — Uri.parse vs Chromium disagree on host',
    rg('Uri\\.parse.*\\.getHost\\(\\)', searchDir));
  addHits('OS-01', 'high', 'url-bypass', 'Weak URL validation', 'contains/startsWith/endsWith for URL validation — bypassable',
    rg('\\.contains\\(.*\\.com|\\.endsWith\\(.*\\.com|\\.startsWith\\(.*http', searchDir));

  // ── Data at rest ──
  log('grep', 'data-at-rest checks');

  addHits('AND-CL-27', 'medium', 'logging', 'Sensitive data in logs', 'Log.d/i/v/w/e with potential sensitive data',
    rg('Log\\.(d|i|v|w|e)\\(', searchDir).filter(h => /token|password|key|secret|auth|session|credit/i.test(h.text)));
  addHits('AND-HY-08', 'medium', 'storage', 'MODE_WORLD_READABLE SharedPrefs', 'SharedPreferences with world-readable mode',
    rg('getSharedPreferences.*,\\s*1|MODE_WORLD_READABLE', searchDir));

  // ── Broken TLS ──
  addHits('AND-ST-17', 'high', 'tls', 'Broken TLS validation', 'Empty checkServerTrusted / ALLOW_ALL_HOSTNAME / proceed on SSL error',
    rg('checkServerTrusted|ALLOW_ALL_HOSTNAME|onReceivedSslError.*proceed', searchDir));

  // ── Cross-app / multi-APK ──
  addHits('AND-CL-41', 'medium', 'cross-app', 'Cross-app FileProvider grant', 'FLAG_GRANT_*_URI_PERMISSION for cross-app sharing',
    rg('FLAG_GRANT_READ_URI_PERMISSION|FLAG_GRANT_WRITE_URI_PERMISSION', searchDir));
  addHits('AND-CL-09', 'medium', 'pending-intent', 'Mutable PendingIntent', 'PendingIntent without FLAG_IMMUTABLE',
    rg('PendingIntent\\.(getActivity|getBroadcast|getService)', searchDir).filter(h => !/IMMUTABLE/.test(h.text)));

  // ── sendBroadcast without setPackage ──
  addHits('AND-CL-03', 'medium', 'ipc', 'Implicit broadcast', 'sendBroadcast without setPackage — any app can receive',
    rg('sendBroadcast\\(', searchDir).filter(h => !/setPackage/.test(h.text)));

  return findings;
}

// ───────────── 5) SINK-TO-SOURCE TRACING ─────────────
function traceFindings(findings, searchDir) {
  log('trace', 'running sink-to-source tracing on high-severity hits...');
  const traced = [];

  for (const f of findings) {
    if (!['critical', 'high'].includes(f.severity)) continue;
    for (const hit of f.hits.slice(0, 5)) {
      const method = extractMethodName(hit.text);
      if (!method) continue;

      const callers = rg(method.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), searchDir, '--glob "*.java"').slice(0, 5);
      const hasIntentSource = callers.some(c =>
        /getStringExtra|getParcelableExtra|getData\(\)|getQueryParameter|getIntent/.test(c.text));
      const hasBroadcastSource = callers.some(c => /onReceive|BroadcastReceiver/.test(c.text));
      const hasNetworkSource = callers.some(c => /onResponse|Callback|retrofit|OkHttp/.test(c.text));

      if (hasIntentSource || hasBroadcastSource || hasNetworkSource) {
        traced.push({
          finding: f.id,
          sink: `${hit.file}:${hit.line}`,
          source: hasIntentSource ? 'intent/deeplink' : hasBroadcastSource ? 'broadcast' : 'network',
          exploitable: true,
          callers: callers.slice(0, 3).map(c => `${c.file}:${c.line}`),
        });
      }
    }
  }

  log('trace', `traced ${traced.length} exploitable chains`);
  return traced;
}

function extractMethodName(text) {
  const m = text.match(/(\w+)\s*\(/);
  return m ? m[1] : null;
}

// ───────────── 6) FRAMEWORK-SPECIFIC CHECKS ─────────────
function frameworkChecks(framework) {
  log('framework', `running ${framework}-specific checks...`);
  const extra = [];

  if (framework === 'react-native') {
    const bundle = path.join(DECODED, 'assets', 'index.android.bundle');
    if (existsSync(bundle)) {
      const content = readFileSync(bundle, 'utf8').slice(0, 5000000);

      // RN-01: postMessage bridges
      const bridges = (content.match(/(?:postMessage|onMessage|callHandler)\s*\(/g) || []).length;
      if (bridges > 0) extra.push({ id: 'RN-01', severity: 'high', category: 'rn-bridge', description: `${bridges} postMessage/bridge calls in JS bundle` });

      // RN-02: RNFS sinks
      if (/RNFS\.|downloadFile|writeFile/.test(content)) extra.push({ id: 'RN-02', severity: 'high', category: 'rn-fs', description: 'RNFS file operations in bundle — check for path traversal' });

      // RN-03: OTA update
      if (/codePush|CodePush|DeploymentKey|ota_config|loadBundle/.test(content)) extra.push({ id: 'RN-03', severity: 'critical', category: 'rn-ota', description: 'OTA update mechanism — check for unsigned bundle loading' });

      // secrets in bundle
      const secrets = content.match(/(?:api[_-]?key|secret|token|firebase|sentry|AKIA[0-9A-Z]{16}|sk_live_)\S{10,}/gi) || [];
      if (secrets.length > 0) extra.push({ id: 'RN-SECRETS', severity: 'high', category: 'secrets', description: `${secrets.length} potential secrets in JS bundle`, hits: secrets.slice(0, 10).map(s => ({ text: s.slice(0, 60) + '...' })) });

      log('framework', `RN bundle: ${bridges} bridges, RNFS=${/RNFS/.test(content)}, OTA=${/codePush|ota_config/.test(content)}, secrets=${secrets.length}`);
    }
  }

  if (framework === 'unity') {
    const metadataPath = findFile(DECODED, 'global-metadata.dat') || findFile(path.dirname(APKFULL), 'global-metadata.dat');
    const il2cppPath = findFile(DECODED, 'libil2cpp.so');

    if (metadataPath) {
      log('framework', 'extracting strings from global-metadata.dat...');
      const metaStrings = sh(`strings "${metadataPath}" 2>NUL`);

      // URLs
      const urls = (metaStrings.match(/https?:\/\/[^\s"'<>]{5,}/g) || []);
      if (urls.length > 0) extra.push({ id: 'UNITY-URLS', severity: 'info', category: 'unity', description: `${urls.length} URLs in metadata`, hits: [...new Set(urls)].slice(0, 15).map(u => ({ text: u })) });

      // update/download/patch patterns
      if (/update|patch|download|AssetBundle|LoadFromFile/i.test(metaStrings)) {
        extra.push({ id: 'UNITY-01', severity: 'high', category: 'unity-update', description: 'Update/patch/download mechanism in Unity metadata — check for unsigned file loading' });
      }

      // secrets
      const uSecrets = (metaStrings.match(/(?:api[_-]?key|secret|password|token|AKIA[0-9A-Z]{16})\S{5,}/gi) || []);
      if (uSecrets.length > 0) extra.push({ id: 'UNITY-SECRETS', severity: 'high', category: 'secrets', description: `${uSecrets.length} potential secrets in Unity metadata` });
    }

    if (il2cppPath) {
      const symbols = sh(`strings "${il2cppPath}" 2>NUL | findstr /i "HandleDeepLink Download Update Encrypt Decrypt Login Auth Token Password" 2>NUL`);
      const symCount = symbols.split('\n').filter(Boolean).length;
      if (symCount > 0) extra.push({ id: 'UNITY-SYMBOLS', severity: 'info', category: 'unity', description: `${symCount} security-relevant symbols in libil2cpp.so` });
    }

    log('framework', `Unity: metadata=${!!metadataPath}, il2cpp=${!!il2cppPath}`);
  }

  if (framework === 'flutter') {
    const libapp = findFile(DECODED, 'libapp.so');
    if (libapp) {
      const flutterStrings = sh(`strings "${libapp}" 2>NUL | findstr /i "https:// api key secret firebase sentry" 2>NUL`);
      const count = flutterStrings.split('\n').filter(Boolean).length;
      if (count > 0) extra.push({ id: 'FLUTTER-STRINGS', severity: 'medium', category: 'flutter', description: `${count} URLs/secrets in libapp.so` });
    }
    extra.push({ id: 'FLUTTER-NOTE', severity: 'info', category: 'flutter', description: 'Flutter app — Java hooks do nothing. Use reFlutter or BoringSSL pattern hook for unpinning. Run blutter on arm64 libapp.so for full analysis.' });
  }

  if (framework === 'cordova') {
    const wwwDir = path.join(DECODED, 'assets', 'www');
    if (existsSync(wwwDir)) {
      const xssHits = rg('eval\\(|innerHTML|document\\.write|\\$\\.html\\(', wwwDir, '--glob "*.js" --glob "*.html"');
      if (xssHits.length > 0) extra.push({ id: 'CORDOVA-XSS', severity: 'high', category: 'cordova', description: `${xssHits.length} potential XSS sinks in www/ (XSS → plugin access)` });
    }
  }

  return extra;
}

function findFile(dir, name) {
  if (!existsSync(dir)) return null;
  const result = sh(`dir /s /b "${dir}\\${name}" 2>NUL`);
  return result.split('\n').filter(Boolean)[0] || null;
}

// ───────────── 7) SECRET EXTRACTION ─────────────
function extractSecrets(searchDir) {
  log('secrets', 'extracting secrets...');
  const secrets = [];

  // strings.xml
  const stringsXml = path.join(DECODED, 'res', 'values', 'strings.xml');
  if (existsSync(stringsXml)) {
    const content = readFileSync(stringsXml, 'utf8');
    const entries = content.match(/<string name="[^"]*(?:key|secret|token|password|api|firebase)[^"]*">[^<]+<\/string>/gi) || [];
    for (const e of entries) {
      const nm = (e.match(/name="([^"]+)"/) || [])[1];
      const val = (e.match(/>([^<]+)</) || [])[1];
      if (val && val.length > 5 && !/\{|@string|TODO|REPLACE|YOUR_/i.test(val)) secrets.push({ source: 'strings.xml', name: nm, value: val.slice(0, 80) });
    }
  }

  // Firebase config
  const firebaseFields = ['google_api_key', 'firebase_database_url', 'project_id', 'google_storage_bucket', 'gcm_defaultSenderId'];
  if (existsSync(stringsXml)) {
    const content = readFileSync(stringsXml, 'utf8');
    for (const f of firebaseFields) {
      const m = content.match(new RegExp(`<string name="${f}">([^<]+)<`));
      if (m) secrets.push({ source: 'firebase', name: f, value: m[1] });
    }
  }

  // Code-level secrets
  const codeSecrets = rg('AKIA[0-9A-Z]{16}|sk_live_|AIza[0-9A-Za-z_-]{35}|ghp_[0-9a-zA-Z]{36}', searchDir);
  for (const h of codeSecrets.slice(0, 10)) secrets.push({ source: 'code', name: 'hardcoded_key', value: h.text.slice(0, 80), location: `${h.file}:${h.line}` });

  const hmacKeys = rg('SIGNING_KEY.*=.*"|HMAC_SECRET.*=.*"|SecretKeySpec\\(.*\\.getBytes', searchDir);
  for (const h of hmacKeys.slice(0, 5)) secrets.push({ source: 'code', name: 'signing_key', value: h.text.slice(0, 80), location: `${h.file}:${h.line}` });

  log('secrets', `found ${secrets.length} potential secrets`);
  return secrets;
}

// ───────────── 8) SECRET VERIFICATION (optional) ─────────────
async function verifySecrets(secrets) {
  if (!VERIFY) return [];
  log('verify', 'verifying secrets against live services...');
  const verified = [];

  const firebaseKey = secrets.find(s => s.name === 'google_api_key');
  const projectId = secrets.find(s => s.name === 'project_id');
  const dbUrl = secrets.find(s => s.name === 'firebase_database_url');

  // Firebase signup test
  if (firebaseKey) {
    try {
      const r = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${firebaseKey.value}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"returnSecureToken":true}'
      });
      if (r.ok) {
        const data = await r.json();
        verified.push({ type: 'firebase_signup', key: firebaseKey.value, impact: 'open signup enabled', token: data.idToken?.slice(0, 20) + '...' });
        log('verify', 'Firebase open signup: CONFIRMED');

        // try RTDB with token
        if (dbUrl) {
          const rtdb = await fetch(`${dbUrl.value}/.json?auth=${data.idToken}`);
          if (rtdb.ok) {
            verified.push({ type: 'firebase_rtdb', url: dbUrl.value, impact: 'database readable with signup token' });
            log('verify', 'Firebase RTDB readable: CONFIRMED — HIGH SEVERITY');
          }
        }
      }
    } catch (e) { log('verify', `Firebase check failed: ${e.message}`); }
  }

  // Google API key restriction check
  if (firebaseKey) {
    try {
      const r = await fetch(`https://maps.googleapis.com/maps/api/staticmap?center=0,0&zoom=1&size=100x100&key=${firebaseKey.value}`);
      if (r.ok) verified.push({ type: 'google_maps', key: firebaseKey.value, impact: 'unrestricted API key — billable Maps API access' });
    } catch {}
  }

  log('verify', `verified ${verified.length} live secrets`);
  return verified;
}

// ───────────── 9) GENERATE OUTPUT ─────────────
function generateOutput(manifest, framework, findings, traces, frameworkExtra, secrets, verifiedSecrets) {
  // mobile-surface.json
  const surface = {
    platform: 'android',
    package: manifest.package,
    framework,
    apk: path.basename(APKFULL),
    splitApk: SPLITS ? SPLITS.map(s => path.basename(s)) : null,
    scannedAt: new Date().toISOString(),
    protection: { debuggable: manifest.debuggable, allowBackup: manifest.allowBackup },
    exported_components: manifest.exported,
    deep_links: manifest.deepLinks,
    permissions: manifest.permissions,
    providers: manifest.providers,
    secrets: secrets.map(s => ({ ...s, verified: verifiedSecrets.some(v => v.key === s.value) })),
    firebase: secrets.filter(s => s.source === 'firebase').reduce((o, s) => { o[s.name] = s.value; return o; }, {}),
  };
  writeFileSync(path.join(OUTDIR, 'mobile-surface.json'), JSON.stringify(surface, null, 2));

  // findings.json
  const allFindings = [
    ...findings.map(f => ({ ...f, traces: traces.filter(t => t.finding === f.id) })),
    ...frameworkExtra,
  ];
  writeFileSync(path.join(OUTDIR, 'findings.json'), JSON.stringify(allFindings, null, 2));

  // checklist.md
  const checklistLines = [];
  checklistLines.push(`# APK Scan Checklist — ${manifest.package}`);
  checklistLines.push(`**APK:** ${path.basename(APKFULL)} | **Framework:** ${framework} | **Mode:** ${MODE}`);
  checklistLines.push(`**Date:** ${new Date().toISOString().split('T')[0]}`);
  checklistLines.push('');

  // manifest flags
  checklistLines.push('## Manifest');
  checklistLines.push(manifest.debuggable ? '- [x] AND-HY-02 Debuggable — `android:debuggable="true"` in release build' : '- [ ] AND-HY-02 Debuggable — not set');
  checklistLines.push(manifest.allowBackup ? '- [x] AND-HY-01 AllowBackup — backup enabled' : '- [ ] AND-HY-01 AllowBackup — backup disabled');
  checklistLines.push(manifest.cleartext ? '- [x] AND-HY-07 Cleartext — `usesCleartextTraffic="true"`' : '- [ ] AND-HY-07 Cleartext — not enabled');
  checklistLines.push(`- [x] AND-ST-03 Exported components — ${manifest.exported.length} exported`);
  for (const e of manifest.exported.slice(0, 10)) checklistLines.push(`  - ${e.type}: \`${e.name}\`${e.implicit ? ' (implicit)' : ''}`);
  checklistLines.push(`- [x] AND-ST-05 Deep links — ${manifest.deepLinks.length} schemes`);
  for (const d of manifest.deepLinks) checklistLines.push(`  - \`${d.scheme}://${d.host}\``);
  checklistLines.push('');

  // findings by severity
  const crit = allFindings.filter(f => f.severity === 'critical');
  const high = allFindings.filter(f => f.severity === 'high');
  const med = allFindings.filter(f => f.severity === 'medium');

  checklistLines.push('## Findings Summary');
  checklistLines.push(`**Critical:** ${crit.length} | **High:** ${high.length} | **Medium:** ${med.length}`);
  checklistLines.push('');

  if (crit.length > 0) {
    checklistLines.push('### Critical');
    for (const f of crit) {
      checklistLines.push(`- [x] ${f.id} ${f.description}`);
      for (const h of (f.hits || []).slice(0, 3)) checklistLines.push(`  - \`${h.file || ''}:${h.line || ''}\` ${h.text?.slice(0, 100) || ''}`);
    }
    checklistLines.push('');
  }
  if (high.length > 0) {
    checklistLines.push('### High');
    for (const f of high) {
      checklistLines.push(`- [x] ${f.id} ${f.description}`);
      for (const h of (f.hits || []).slice(0, 3)) checklistLines.push(`  - \`${h.file || ''}:${h.line || ''}\` ${h.text?.slice(0, 100) || ''}`);
    }
    checklistLines.push('');
  }
  if (med.length > 0) {
    checklistLines.push('### Medium');
    for (const f of med) checklistLines.push(`- [x] ${f.id} ${f.description}`);
    checklistLines.push('');
  }

  // exploitable traces
  if (traces.length > 0) {
    checklistLines.push('## Exploitable Chains (sink-to-source confirmed)');
    for (const t of traces) {
      checklistLines.push(`- **${t.finding}** — sink: \`${t.sink}\` ← source: **${t.source}**`);
      for (const c of t.callers) checklistLines.push(`  - caller: \`${c}\``);
    }
    checklistLines.push('');
  }

  // secrets
  if (secrets.length > 0) {
    checklistLines.push('## Secrets');
    for (const s of secrets) checklistLines.push(`- \`${s.name}\` (${s.source}): \`${s.value.slice(0, 40)}...\`${s.location ? ` at ${s.location}` : ''}`);
    checklistLines.push('');
  }

  if (verifiedSecrets.length > 0) {
    checklistLines.push('## Verified Live Secrets');
    for (const v of verifiedSecrets) checklistLines.push(`- **${v.type}**: ${v.impact}`);
    checklistLines.push('');
  }

  writeFileSync(path.join(OUTDIR, 'checklist.md'), checklistLines.join('\n'));

  return allFindings;
}

// ───────────── MAIN ─────────────
async function main() {
  console.log(`\n${'═'.repeat(72)}`);
  console.log(`  APK SCAN — ${path.basename(APKFULL)}`);
  if (SPLITS) console.log(`  Split APK — ${SPLITS.length} parts (code analysis on ${path.basename(APKFULL)})`);
  if (PULLED_PKG) console.log(`  Pulled from device — ${PULLED_PKG}`);
  console.log(`  Mode: ${MODE} | Output: ${OUTDIR}`);
  console.log(`${'═'.repeat(72)}\n`);

  // 1. Decompile
  hr();
  const hasSource = decompile();
  const searchDir = hasSource ? SRC : path.join(DECODED, 'smali');

  // 2. Fingerprint
  hr();
  const framework = fingerprint();

  // 3. Manifest
  hr();
  const manifest = manifestAnalysis();

  // 4. Tiered grep
  hr();
  const findings = runTieredGrep(searchDir);
  log('grep', `total: ${findings.length} patterns with hits`);

  // 5. Sink-to-source
  hr();
  const traces = traceFindings(findings, searchDir);

  // 6. Framework-specific
  hr();
  const frameworkExtra = frameworkChecks(framework);

  // 7. Secrets
  hr();
  const secrets = extractSecrets(searchDir);

  // 8. Verify (optional)
  hr();
  const verifiedSecrets = await verifySecrets(secrets);

  // 9. Output
  hr();
  const allFindings = generateOutput(manifest, framework, findings, traces, frameworkExtra, secrets, verifiedSecrets);

  // Summary
  hr();
  const crit = allFindings.filter(f => f.severity === 'critical').length;
  const high = allFindings.filter(f => f.severity === 'high').length;
  const med = allFindings.filter(f => f.severity === 'medium').length;

  console.log(`\n${'═'.repeat(72)}`);
  console.log('  SCAN COMPLETE');
  console.log(`${'═'.repeat(72)}`);
  console.log(`  Package:    ${manifest.package}`);
  console.log(`  Framework:  ${framework}`);
  console.log(`  Exported:   ${manifest.exported?.length || 0} components`);
  console.log(`  Deep links: ${manifest.deepLinks?.length || 0} schemes`);
  console.log(`  Findings:   ${crit} critical, ${high} high, ${med} medium`);
  console.log(`  Traces:     ${traces.length} exploitable chains`);
  console.log(`  Secrets:    ${secrets.length} extracted, ${verifiedSecrets.length} verified`);
  console.log(`  Output:     ${OUTDIR}/`);
  console.log(`              ├── mobile-surface.json`);
  console.log(`              ├── findings.json`);
  console.log(`              └── checklist.md`);
  console.log(`${'═'.repeat(72)}\n`);

  if (crit > 0 || high > 0) {
    console.log('  NEXT STEPS:');
    if (manifest.deepLinks?.length > 0) console.log('  → Test deep links on device: adb shell am start -a android.intent.action.VIEW -d "scheme://host/path"');
    if (findings.some(f => f.category === 'webview')) console.log('  → Set up dynamic rig: invoke mobile-dynamic-rig skill');
    if (secrets.length > 0 && !VERIFY) console.log('  → Verify secrets: re-run with --verify-secrets');
    console.log('  → Feed mobile-surface.json to dispatch.mjs for backend hunt');
    console.log('  → Run hunt-android-client skill for full exploitation');
    console.log('');
  }
}

main().catch(e => { console.error('[fatal]', e); process.exit(1); });
