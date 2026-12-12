// ssl-unpin.js — Universal SSL/TLS pinning bypass for authorized mobile security testing
// Usage: frida -U -f <package> -l ssl-unpin.js
// Covers: TrustManager, OkHttp3/4, Conscrypt, HostnameVerifier, TrustKit, WebView,
//         Cronet/gRPC (native BoringSSL), Flutter (libflutter pattern scan), Xamarin
// Frida 17 compatible (no deprecated APIs)
//
// Codeshare fallbacks (if this script doesn't cover a framework):
//   Flutter:  frida --codeshare TheDauntless/disable-flutter-tls-v1 -U -f <pkg>
//   Xamarin:  frida --codeshare GoSecure/frida-xamarin-unpin -U -f <pkg>
//   General:  frida --codeshare pcipolloni/universal-android-ssl-pinning-bypass-with-frida -U -f <pkg>

'use strict';

function log(tag, msg) {
  console.log('[unpin][' + tag + '] ' + msg);
}

// ---- Android (Java layer) ----
function hookAndroid() {
  Java.perform(function () {
    // 1. Replace TrustManager — keeps KeyManager for mTLS
    try {
      var X509TM = Java.use('javax.net.ssl.X509TrustManager');
      var SSLCtx  = Java.use('javax.net.ssl.SSLContext');
      var TrustAll = Java.registerClass({
        name: 'x.TrustAll',
        implements: [X509TM],
        methods: {
          checkClientTrusted: function () {},
          checkServerTrusted: function () {},
          getAcceptedIssuers: function () { return []; }
        }
      });
      var init = SSLCtx.init.overload(
        '[Ljavax.net.ssl.KeyManager;',
        '[Ljavax.net.ssl.TrustManager;',
        'java.security.SecureRandom'
      );
      init.implementation = function (km, tm, sr) {
        log('TrustManager', 'replaced');
        return init.call(this, km,
          Java.array('javax.net.ssl.TrustManager', [TrustAll.$new()]), sr);
      };
    } catch (e) { log('TrustManager', 'skip: ' + e.message); }

    // 2. OkHttp3 CertificatePinner
    try {
      var CP = Java.use('okhttp3.CertificatePinner');
      try { CP.check.overload('java.lang.String', 'java.util.List').implementation = function () {}; } catch (_) {}
      try { CP['check$okhttp'].implementation = function () {}; } catch (_) {}
      log('OkHttp', 'CertificatePinner neutralized');
    } catch (e) { log('OkHttp', 'skip: ' + e.message); }

    // 3. Conscrypt TrustManagerImpl (Android NSC engine)
    try {
      var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      TMI.verifyChain.implementation = function (untrusted) {
        log('Conscrypt', 'verifyChain pass-through');
        return untrusted;
      };
    } catch (e) { log('Conscrypt', 'skip: ' + e.message); }

    // 4. HostnameVerifier
    try {
      var HV = Java.use('javax.net.ssl.HttpsURLConnection');
      var AllowAll = Java.registerClass({
        name: 'x.AllowAllHV',
        implements: [Java.use('javax.net.ssl.HostnameVerifier')],
        methods: { verify: function () { return true; } }
      });
      HV.setDefaultHostnameVerifier.call(HV, AllowAll.$new());
      log('HostnameVerifier', 'set to allow-all');
    } catch (e) { log('HostnameVerifier', 'skip: ' + e.message); }

    // 5. TrustKit
    try {
      var TK = Java.use('com.datatheorem.android.trustkit.pinning.PinningTrustManager');
      TK.checkServerTrusted.implementation = function () {};
      log('TrustKit', 'neutralized');
    } catch (e) { /* TrustKit not present */ }

    // 6. WebView SSL errors
    try {
      var WV = Java.use('android.webkit.SslErrorHandler');
      WV.proceed.implementation = function () { this.proceed(); };
      log('WebView', 'SslErrorHandler.proceed forced');
    } catch (e) { /* no WebView SSL handler */ }

    // 7. Network Security Config RootTrustManager
    try {
      var RTM = Java.use('android.security.net.config.RootTrustManager');
      RTM.checkServerTrusted.overload('[Ljava.security.cert.X509Certificate;', 'java.lang.String')
        .implementation = function () {};
      log('NSC', 'RootTrustManager neutralized');
    } catch (e) { /* not present */ }

    // 8. Cronet CronetEngine.Builder — setPublicKeyPins noop
    try {
      var CB = Java.use('org.chromium.net.CronetEngine$Builder');
      CB.setPublicKeyPins.implementation = function () { return this; };
      CB.enablePublicKeyPinningBypassForLocalTrustAnchors.implementation = function () { return this; };
      log('Cronet', 'Java pin hooks applied');
    } catch (e) { /* Cronet not present */ }

    // 9. Anti-exit: prevent the app from killing itself on pin failure
    try {
      var Sys = Java.use('java.lang.System');
      Sys.exit.implementation = function (code) {
        log('anti-exit', 'blocked System.exit(' + code + ')');
      };
    } catch (e) {}
  });
}

// ---- Native layer (Cronet / gRPC BoringSSL) ----
function hookNativeSSL() {
  try {
    var fn = Module.findGlobalExportByName('SSL_CTX_set_custom_verify');
    if (fn) {
      Interceptor.attach(fn, {
        onEnter: function (args) {
          args[1] = ptr(0);
          args[2] = NULL;
        }
      });
      log('native', 'SSL_CTX_set_custom_verify hooked');
    }
  } catch (e) { log('native', 'SSL_CTX_set_custom_verify skip: ' + e.message); }

  try {
    var fn2 = Module.findGlobalExportByName('SSL_set_custom_verify');
    if (fn2) {
      Interceptor.attach(fn2, {
        onEnter: function (args) {
          args[1] = ptr(0);
          args[2] = NULL;
        }
      });
      log('native', 'SSL_set_custom_verify hooked');
    }
  } catch (e) { log('native', 'SSL_set_custom_verify skip: ' + e.message); }

  try {
    var fn3 = Module.findGlobalExportByName('SSL_get_verify_result');
    if (fn3) {
      Interceptor.attach(fn3, {
        onLeave: function (ret) { ret.replace(0); }
      });
      log('native', 'SSL_get_verify_result -> 0');
    }
  } catch (e) { log('native', 'SSL_get_verify_result skip: ' + e.message); }
}

// ---- Flutter (libflutter.so pattern scan) ----
function hookFlutter() {
  var m = Process.findModuleByName('libflutter.so');
  if (!m) return;

  // Pattern for ssl_crypto_x509_session_verify_cert_chain return
  // The function returns 0 (fail) or 1 (pass). We force return 1.
  // Common x86_64 patterns near the verify function's epilog
  var patterns = [
    'FF 25 ?? ?? ?? ?? 55 48 89 E5',  // x86_64 variant
    'C3 55 48 89 E5 41 57 41 56',     // x86_64 variant 2
  ];

  // Simpler approach: hook ssl_verify_peer_cert via symbol scan
  var exports = m.enumerateExports();
  for (var i = 0; i < exports.length; i++) {
    if (exports[i].name.indexOf('ssl_verify') !== -1 ||
        exports[i].name.indexOf('verify_cert') !== -1) {
      Interceptor.attach(exports[i].address, {
        onLeave: function (ret) { ret.replace(0x1); }
      });
      log('Flutter', 'hooked ' + exports[i].name);
      return;
    }
  }

  // Fallback: NVISO disable-flutter-tls-v1 style — scan for the verify function
  // by looking for the pattern that returns ssl_verify_ok
  log('Flutter', 'no symbol found, try TheDauntless/disable-flutter-tls-v1 Codeshare');
}

// ---- iOS (ObjC layer) ----
function hookiOS() {
  if (!ObjC.available) return;

  // SecTrustEvaluateWithError — return true (trusted)
  try {
    var fn = Module.findGlobalExportByName('SecTrustEvaluateWithError');
    if (fn) {
      Interceptor.attach(fn, {
        onLeave: function (ret) { ret.replace(0x1); }
      });
      log('iOS', 'SecTrustEvaluateWithError -> true');
    }
  } catch (e) {}

  // Legacy SecTrustEvaluate — set result to kSecTrustResultProceed (1)
  try {
    var fn2 = Module.findGlobalExportByName('SecTrustEvaluate');
    if (fn2) {
      Interceptor.attach(fn2, {
        onEnter: function (args) { this.result = args[1]; },
        onLeave: function (ret) {
          if (this.result && !this.result.isNull()) {
            this.result.writeU32(1);
          }
          ret.replace(0);
        }
      });
      log('iOS', 'SecTrustEvaluate -> proceed');
    }
  } catch (e) {}

  // AFNetworking
  try {
    var cls = ObjC.classes['AFSecurityPolicy'];
    if (cls) {
      Interceptor.attach(cls['- evaluateServerTrust:forDomain:'].implementation, {
        onLeave: function (ret) { ret.replace(0x1); }
      });
      log('iOS', 'AFSecurityPolicy bypassed');
    }
  } catch (e) {}

  // TrustKit
  try {
    var tk = ObjC.classes['TSKPinningValidator'];
    if (tk) {
      Interceptor.attach(tk['+ evaluateTrust:forHostname:'].implementation, {
        onLeave: function (ret) { ret.replace(0x0); } // TSKTrustEvaluationSuccess
      });
      log('iOS', 'TrustKit bypassed');
    }
  } catch (e) {}
}

// ---- Xamarin / .NET MAUI ----
function hookXamarin() {
  if (!Java.available) return;
  Java.perform(function () {
    try {
      var SHCB = Java.use('Xamarin.Android.Net.AndroidMessageHandler');
      SHCB.TrustEvaluationCallback.implementation = function () { return true; };
      log('Xamarin', 'AndroidMessageHandler TrustEvaluationCallback -> true');
    } catch (e) { /* Xamarin not present */ }
    try {
      var mono = Java.use('Mono.Net.Security.MonoTlsStream');
      mono.CreateStream.implementation = function (innerStream) {
        log('Xamarin', 'MonoTlsStream — use codeshare GoSecure/frida-xamarin-unpin for full bypass');
        return this.CreateStream(innerStream);
      };
    } catch (e) { /* Mono not present */ }
  });
}

// ---- Entry ----
log('init', 'Universal SSL unpinning — authorized security testing');
if (Java.available) {
  hookAndroid();
}
hookNativeSSL();
hookFlutter();
hookXamarin();
hookiOS();

// Retry Flutter hook after 3s for apps that lazy-load libflutter.so
setTimeout(function () {
  if (!Process.findModuleByName('libflutter.so')) return;
  hookFlutter();
}, 3000);

log('init', 'done');
