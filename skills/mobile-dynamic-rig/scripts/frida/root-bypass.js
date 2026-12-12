// root-bypass.js — Bypass root/jailbreak/emulator detection for authorized security testing
// Usage: frida -U -f <package> -l root-bypass.js
// Tests COM-DY-03/04/05: detection mechanisms
// Frida 17 compatible
//
// Codeshare fallbacks:
//   Android 11+ biometric: frida --codeshare krapgras/android-biometric-bypass-update-android-11 -U -f <pkg>
//   Keystore audit:        frida --codeshare WithSecureLabs/android-keystore-audit -U -f <pkg>
//   Tapjacking PoC:        frida --codeshare carlospolop/Tapjacking-ExportedActivity -U -f <pkg>

'use strict';

function log(msg) { console.log('[root-bypass] ' + msg); }

// ---- Android ----
function hookAndroidRoot() {
  Java.perform(function () {
    // 1. File.exists — hide su, Magisk, Frida, Xposed paths
    var blockedPaths = [
      '/sbin/su', '/system/bin/su', '/system/xbin/su', '/system/sd/xbin/su',
      '/data/local/bin/su', '/data/local/xbin/su',
      '/system/app/Superuser.apk', '/system/app/SuperSU',
      '/data/local/tmp/fs', '/data/local/tmp/frida',
      '/system/xbin/daemonsu', '/su/bin',
      '/sbin/.magisk', '/data/adb/magisk',
      '/system/xbin/busybox',
      '/data/data/com.topjohnwu.magisk',
      '/data/data/de.robv.android.xposed.installer',
    ];

    try {
      var File = Java.use('java.io.File');
      File.exists.implementation = function () {
        var path = this.getAbsolutePath();
        for (var i = 0; i < blockedPaths.length; i++) {
          if (path.indexOf(blockedPaths[i]) !== -1) {
            log('File.exists("' + path + '") -> false');
            return false;
          }
        }
        return this.exists();
      };
    } catch (e) {}

    // 2. Runtime.exec — hide su, which, id commands
    try {
      var Runtime = Java.use('java.lang.Runtime');
      var execCmd = Runtime.exec.overload('java.lang.String');
      execCmd.implementation = function (cmd) {
        if (cmd.indexOf('su') !== -1 || cmd.indexOf('which') !== -1) {
          log('Runtime.exec("' + cmd + '") -> IOException');
          throw Java.use('java.io.IOException').$new('not found');
        }
        return execCmd.call(this, cmd);
      };

      var execArr = Runtime.exec.overload('[Ljava.lang.String;');
      execArr.implementation = function (cmds) {
        var joined = cmds.join(' ');
        if (joined.indexOf('su') !== -1) {
          log('Runtime.exec([' + joined + ']) -> IOException');
          throw Java.use('java.io.IOException').$new('not found');
        }
        return execArr.call(this, cmds);
      };
    } catch (e) {}

    // 3. Build properties — hide emulator fingerprints
    try {
      var Build = Java.use('android.os.Build');
      Build.FINGERPRINT.value = 'google/cheetah/cheetah:13/TQ3A.230901.001/10750268:user/release-keys';
      Build.MODEL.value = 'Pixel 7 Pro';
      Build.MANUFACTURER.value = 'Google';
      Build.BRAND.value = 'google';
      Build.HARDWARE.value = 'tensor';
      Build.PRODUCT.value = 'cheetah';
      Build.BOARD.value = 'cheetah';
      Build.HOST.value = 'abfarm-release';
      Build.TAGS.value = 'release-keys';
      log('Build properties spoofed (Pixel 7 Pro)');
    } catch (e) {}

    // 4. SystemProperties.get — hide qemu/goldfish
    try {
      var SP = Java.use('android.os.SystemProperties');
      var origGet = SP.get.overload('java.lang.String', 'java.lang.String');
      origGet.implementation = function (key, def) {
        if (key === 'ro.kernel.qemu' || key === 'ro.hardware.chipname') return def;
        if (key === 'ro.build.tags') return 'release-keys';
        if (key === 'ro.debuggable') return '0';
        if (key === 'ro.secure') return '1';
        return origGet.call(this, key, def);
      };
    } catch (e) {}

    // 5. PackageManager — hide root/Frida/Xposed packages
    var blockedPkgs = [
      'com.topjohnwu.magisk', 'eu.chainfire.supersu',
      'com.koushikdutta.superuser', 'com.noshufou.android.su',
      'de.robv.android.xposed.installer', 'io.va.exposed',
      'com.saurik.substrate', 'org.lsposed.manager',
    ];

    try {
      var PM = Java.use('android.app.ApplicationPackageManager');
      PM.getPackageInfo.overload('java.lang.String', 'int').implementation = function (pkg, flags) {
        for (var i = 0; i < blockedPkgs.length; i++) {
          if (pkg === blockedPkgs[i]) {
            log('getPackageInfo("' + pkg + '") -> NameNotFoundException');
            throw Java.use('android.content.pm.PackageManager$NameNotFoundException').$new(pkg);
          }
        }
        return this.getPackageInfo(pkg, flags);
      };
    } catch (e) {}

    // 6. Block System.exit (anti-detection kill switch)
    try {
      var Sys = Java.use('java.lang.System');
      Sys.exit.implementation = function (code) {
        log('blocked System.exit(' + code + ')');
      };
    } catch (e) {}

    // 7. Debug detection
    try {
      var Debug = Java.use('android.os.Debug');
      Debug.isDebuggerConnected.implementation = function () { return false; };
    } catch (e) {}

    log('Android root/emulator/debug bypass applied');
  });
}

// ---- Native: ptrace and /proc/self/maps ----
function hookNativeDetection() {
  // ptrace(PT_DENY_ATTACH) — common anti-debug
  var ptrace = Module.findGlobalExportByName('ptrace');
  if (ptrace) {
    Interceptor.attach(ptrace, {
      onEnter: function (args) {
        // PT_DENY_ATTACH = 31 on iOS, PTRACE_TRACEME = 0 on Android
        var req = args[0].toInt32();
        if (req === 31 || req === 0) {
          log('ptrace(' + req + ') -> noop');
          args[0] = ptr(-1);
        }
      }
    });
  }

  // access() — hide su paths at native level (apps bypass Java File.exists)
  try {
    var access = Module.findGlobalExportByName('access');
    if (access) {
      var nativeBlockedPaths = ['/sbin/su', '/system/bin/su', '/system/xbin/su',
        '/data/local/tmp/frida', '/data/local/bin/su', '/sbin/.magisk'];
      Interceptor.attach(access, {
        onEnter: function (args) {
          var p = args[0].readCString();
          if (p) {
            for (var i = 0; i < nativeBlockedPaths.length; i++) {
              if (p.indexOf(nativeBlockedPaths[i]) !== -1) {
                this.block = true;
                break;
              }
            }
          }
        },
        onLeave: function (ret) {
          if (this.block) { ret.replace(-1); }
        }
      });
      log('native access() hooked for su path hiding');
    }
  } catch (e) {}

  // Filter /proc/self/maps reads (hide frida-agent entries)
  var openat = Module.findGlobalExportByName('openat');
  if (openat) {
    Interceptor.attach(openat, {
      onEnter: function (args) {
        var path = args[1].readCString();
        if (path && path.indexOf('/proc/self/maps') !== -1) {
          this.isMaps = true;
        }
      },
      onLeave: function (ret) {
        if (this.isMaps) {
          log('/proc/self/maps opened (fd=' + ret + ') — Frida entries visible');
        }
      }
    });
  }
}

// ---- iOS: Jailbreak detection ----
function hookiOSJailbreak() {
  if (!ObjC.available) return;

  // NSFileManager fileExistsAtPath — hide JB paths
  var jbPaths = [
    '/Applications/Cydia.app', '/Applications/Sileo.app', '/Applications/Zebra.app',
    '/usr/sbin/sshd', '/usr/bin/ssh', '/bin/bash', '/usr/libexec/sftp-server',
    '/var/jb', '/private/preboot',
    '/Library/MobileSubstrate/MobileSubstrate.dylib',
    '/var/jb/Library/MobileSubstrate', '/var/jb/usr/bin',
    '/etc/apt', '/var/lib/dpkg',
    '/usr/sbin/frida-server', '/var/jb/usr/sbin/frida-server',
  ];

  try {
    var FM = ObjC.classes['NSFileManager'];
    Interceptor.attach(FM['- fileExistsAtPath:'].implementation, {
      onEnter: function (args) {
        this.path = new ObjC.Object(args[2]).toString();
      },
      onLeave: function (ret) {
        for (var i = 0; i < jbPaths.length; i++) {
          if (this.path.indexOf(jbPaths[i]) !== -1) {
            ret.replace(0x0);
            log('fileExistsAtPath("' + this.path + '") -> NO');
            return;
          }
        }
      }
    });
  } catch (e) {}

  // canOpenURL — hide cydia:// and sileo://
  try {
    var App = ObjC.classes['UIApplication'];
    Interceptor.attach(App['- canOpenURL:'].implementation, {
      onEnter: function (args) {
        this.url = new ObjC.Object(args[2]).toString();
      },
      onLeave: function (ret) {
        if (this.url.indexOf('cydia://') !== -1 || this.url.indexOf('sileo://') !== -1) {
          ret.replace(0x0);
          log('canOpenURL("' + this.url + '") -> NO');
        }
      }
    });
  } catch (e) {}

  // fork() — some apps call fork() expecting it to fail on non-JB
  try {
    var fork = Module.findGlobalExportByName('fork');
    if (fork) {
      Interceptor.attach(fork, {
        onLeave: function (ret) {
          ret.replace(-1);
          log('fork() -> -1');
        }
      });
    }
  } catch (e) {}

  log('iOS jailbreak/Frida bypass applied');
}

// ---- Entry ----
log('Root/jailbreak/emulator bypass — authorized security testing');
if (Java.available) hookAndroidRoot();
hookNativeDetection();
hookiOSJailbreak();
log('done');
