// signing-oracle.js — Expose the app's request-signing function via an RPC endpoint
// Usage: frida -U -f <package> -l signing-oracle.js
//        Then from host: frida.get_device().get_frontmost_application(); script.exports.sign(url, body)
// Purpose: When the app signs requests (HMAC, nonce headers, JWT-based signatures),
//          replayed or edited requests fail. This script hooks the signing function
//          and exposes it so send-as.mjs can re-sign modified requests.
// Frida 17 compatible
//
// If the app uses a custom native signing lib, check codeshare.frida.re for
// framework-specific interceptors (e.g. OkHttp, Retrofit request interceptors)

'use strict';

function log(msg) { console.log('[sign-oracle] ' + msg); }

// ---- Configuration ----
// Update these after identifying the app's signing function via jadx/Ghidra
var config = {
  // Common signing patterns — uncomment and adapt the one that matches:
  // Pattern A: HMAC signing utility class
  // className: 'com.target.network.RequestSigner',
  // methodName: 'sign',
  // methodSig: ['java.lang.String', 'java.lang.String'], // (url, body) -> signature

  // Pattern B: OkHttp Interceptor that adds signature headers
  // interceptorClass: 'com.target.network.SigningInterceptor',

  // Pattern C: Custom header generator
  // className: 'com.target.auth.HmacUtil',
  // methodName: 'generateHmac',
};

// ---- Auto-detection: find common signing patterns ----
var signerInfo = null;

function detectSigner() {
  if (!Java.available) return;

  Java.perform(function () {
    // Look for common signing class/method name patterns
    var patterns = [
      { cls: 'okhttp3.Interceptor', method: 'intercept' },
    ];

    var candidates = [];
    try {
      Java.enumerateLoadedClasses({
        onMatch: function (name) {
          if (candidates.length >= 50) return;
          var lower = name.toLowerCase();
          if (lower.indexOf('sign') !== -1 || lower.indexOf('hmac') !== -1 ||
              lower.indexOf('requestauth') !== -1 || lower.indexOf('apiauth') !== -1) {
            if (lower.indexOf('android.') === -1 && lower.indexOf('java.') === -1 &&
                lower.indexOf('kotlin.') === -1 && lower.indexOf('javax.') === -1) {
              candidates.push(name);
            }
          }
        },
        onComplete: function () {}
      });
    } catch (e) { log('class enum error (app too large?): ' + e.message); }

    if (candidates.length > 0) {
      log('Signing candidates found:');
      candidates.forEach(function (c) { log('  ' + c); });
      log('Update config in signing-oracle.js with the correct class/method');
    } else {
      log('No obvious signing class found in loaded classes');
      log('Check jadx output for HMAC/signature/nonce generation');
    }

    // Hook Mac.doFinal to see when HMAC signing happens
    try {
      var Mac = Java.use('javax.crypto.Mac');
      Mac.doFinal.overload('[B').implementation = function (data) {
        var result = this.doFinal(data);
        var algo = this.getAlgorithm();
        var caller = Java.use('java.lang.Thread').currentThread().getStackTrace();
        var callerStr = '';
        for (var i = 2; i < Math.min(caller.length, 8); i++) {
          callerStr += '\n    ' + caller[i].toString();
        }
        log('Mac.doFinal [' + algo + '] data=' + data.length + 'B' + callerStr);
        signerInfo = {
          algorithm: algo,
          lastCaller: caller.length > 3 ? caller[3].toString() : 'unknown'
        };
        return result;
      };
      log('Mac.doFinal instrumented — make a request in the app to see the call stack');
    } catch (e) {}

    // Hook MessageDigest for hash-based signing
    try {
      var MD = Java.use('java.security.MessageDigest');
      MD.digest.overload('[B').implementation = function (data) {
        var result = this.digest(data);
        var algo = this.getAlgorithm();
        if (algo !== 'SHA-256' && algo !== 'MD5') return result; // skip common non-signing
        var caller = Java.use('java.lang.Thread').currentThread().getStackTrace();
        if (caller.length > 3) {
          var c = caller[3].toString();
          if (c.indexOf('com.') !== -1 || c.indexOf('org.') !== -1) {
            log('MessageDigest.digest [' + algo + '] caller=' + c);
          }
        }
        return result;
      };
    } catch (e) {}
  });
}

// ---- RPC interface for send-as.mjs ----
rpc.exports = {
  // Call from Python/Node: session.script.exports.sign(url, body, headers_json)
  sign: function (url, body, headersJson) {
    if (!Java.available) return JSON.stringify({ error: 'Java not available' });

    var result = {};
    Java.performNow(function () {
      if (!config.className) {
        result = { error: 'config.className not set — see signing candidates in console log' };
        return;
      }

      try {
        var cls = Java.use(config.className);
        var method = cls[config.methodName];

        if (config.methodSig && config.methodSig.length === 2) {
          var sig = method.overload(config.methodSig[0], config.methodSig[1])
            .call(cls, url, body);
          result = { signature: sig.toString() };
        } else if (config.methodSig && config.methodSig.length === 1) {
          var sig2 = method.overload(config.methodSig[0])
            .call(cls, body);
          result = { signature: sig2.toString() };
        } else {
          result = { error: 'config.methodSig not set correctly' };
        }
      } catch (e) {
        result = { error: e.message };
      }
    });

    return JSON.stringify(result);
  },

  // Get info about the detected signer
  info: function () {
    return JSON.stringify(signerInfo || { status: 'no signing detected yet, make a request in the app' });
  },

  // List signing candidates
  candidates: function () {
    var found = [];
    if (!Java.available) return JSON.stringify(found);

    Java.performNow(function () {
      Java.enumerateLoadedClasses({
        onMatch: function (name) {
          var lower = name.toLowerCase();
          if ((lower.indexOf('sign') !== -1 || lower.indexOf('hmac') !== -1) &&
              lower.indexOf('android.') === -1 && lower.indexOf('java.') === -1) {
            found.push(name);
          }
        },
        onComplete: function () {}
      });
    });

    return JSON.stringify(found);
  }
};

// ---- iOS: CommonCrypto HMAC detection ----
function detectiOSSigner() {
  if (!ObjC.available) return;
  try {
    var CCHmac = Module.findGlobalExportByName('CCHmac');
    if (CCHmac) {
      Interceptor.attach(CCHmac, {
        onEnter: function (args) {
          var algo = args[0].toInt32(); // kCCHmacAlgSHA256 = 2
          var keyLen = args[2].toInt32();
          var dataLen = args[4].toInt32();
          log('CCHmac algo=' + algo + ' keyLen=' + keyLen + ' dataLen=' + dataLen);
          log('  caller: ' + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join('\n    '));
        }
      });
      log('iOS CCHmac instrumented — make a request to see signing call stack');
    }
  } catch (e) {}
}

// ---- Entry ----
log('Signing oracle — authorized security testing');
log('Step 1: Make a request in the app. Watch for Mac.doFinal / CCHmac call stacks.');
log('Step 2: Update config.className/methodName in this file.');
log('Step 3: Use rpc.exports.sign(url, body) from send-as.mjs.');
detectSigner();
detectiOSSigner();
