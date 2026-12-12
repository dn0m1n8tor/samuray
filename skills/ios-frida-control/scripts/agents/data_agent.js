import ObjC from "frida-objc-bridge";
// Runtime data-storage inspection agent (runs inside TargetApp process).

const C = ObjC.classes;
function str(o) { return o === null ? null : o.toString(); }

function nsToJs(o, depth = 0) {
  if (o === null || depth > 6) return null;
  try {
    if (o.isKindOfClass_(C.NSDictionary)) {
      const out = {}; const keys = o.allKeys();
      for (let i = 0; i < keys.count(); i++) { const k = keys.objectAtIndex_(i); out[str(k)] = nsToJs(o.objectForKey_(k), depth + 1); }
      return out;
    }
    if (o.isKindOfClass_(C.NSArray)) {
      const out = []; for (let i = 0; i < Math.min(o.count(), 200); i++) out.push(nsToJs(o.objectAtIndex_(i), depth + 1)); return out;
    }
    if (o.isKindOfClass_(C.NSData)) {
      const s = C.NSString.alloc().initWithData_encoding_(o, 4);
      if (s !== null) return { utf8: str(s).slice(0, 4000) };
      return { b64: str(o.base64EncodedStringWithOptions_(0)).slice(0, 4000), len: o.length() };
    }
    return str(o).slice(0, 4000);
  } catch (e) { return '<' + e + '>'; }
}

const Sec = Process.getModuleByName('Security');
const SecItemCopyMatching = new NativeFunction(Sec.getExportByName('SecItemCopyMatching'), 'int', ['pointer', 'pointer']);
function secConst(name) { return new ObjC.Object(Sec.getExportByName(name).readPointer()); }

rpc.exports = {
  keychain() {
    const classes = ['kSecClassGenericPassword', 'kSecClassInternetPassword', 'kSecClassCertificate', 'kSecClassKey', 'kSecClassIdentity'];
    const results = [];
    for (const cls of classes) {
      const q = C.NSMutableDictionary.alloc().init();
      q.setObject_forKey_(secConst(cls), secConst('kSecClass'));
      q.setObject_forKey_(secConst('kSecMatchLimitAll'), secConst('kSecMatchLimit'));
      q.setObject_forKey_(C.NSNumber.numberWithBool_(1), secConst('kSecReturnAttributes'));
      q.setObject_forKey_(C.NSNumber.numberWithBool_(1), secConst('kSecReturnData'));
      const out = Memory.alloc(Process.pointerSize); out.writePointer(NULL);
      const rc = SecItemCopyMatching(q, out);
      if (rc !== 0) { results.push({ cls, rc }); continue; }
      const arr = new ObjC.Object(out.readPointer());
      for (let i = 0; i < arr.count(); i++) {
        const it = arr.objectAtIndex_(i);
        const j = nsToJs(it);
        results.push({ cls, item: j });
      }
    }
    return results;
  },
  defaults(groups) {
    const out = { standard: nsToJs(C.NSUserDefaults.standardUserDefaults().dictionaryRepresentation()) };
    for (const id of (groups || [])) { const g = C.NSUserDefaults.alloc().initWithSuiteName_(id); out[id] = g ? nsToJs(g.dictionaryRepresentation()) : null; }
    return out;
  },
  containers(groups) {
    const fm = C.NSFileManager.defaultManager();
    const out = { home: str(C.NSString.stringWithString_('~').stringByExpandingTildeInPath()), bundle: str(C.NSBundle.mainBundle().bundlePath()), groups: {} };
    for (const id of (groups || [])) { const u = fm.containerURLForSecurityApplicationGroupIdentifier_(id); out.groups[id] = u ? str(u.path()) : null; }
    return out;
  },
  cookies() {
    const cs = C.NSHTTPCookieStorage.sharedHTTPCookieStorage().cookies();
    const out = [];
    for (let i = 0; i < cs.count(); i++) {
      const c = cs.objectAtIndex_(i);
      out.push({ domain: str(c.domain()), name: str(c.name()), value: str(c.value()).slice(0, 300), secure: !!c.isSecure(), httpOnly: !!c.isHTTPOnly(), session: !!c.isSessionOnly(), expires: str(c.expiresDate()) });
    }
    return out;
  },
  files(root) {
    const fm = C.NSFileManager.defaultManager();
    const e = fm.enumeratorAtPath_(root);
    const out = []; let p;
    while ((p = e.nextObject()) !== null) {
      const full = root + '/' + str(p);
      const a = fm.attributesOfItemAtPath_error_(full, NULL);
      if (!a) continue;
      const t = str(a.objectForKey_('NSFileType'));
      if (t !== 'NSFileTypeRegular') continue;
      out.push([str(p), parseInt(str(a.objectForKey_('NSFileSize'))), str(a.objectForKey_('NSFileProtectionKey'))]);
    }
    return out;
  },
  getFile(path) {
    const d = C.NSData.dataWithContentsOfFile_(path);
    if (d === null) return -1;
    if (d.length() == 0) return 0;
    const b = d.bytes().readByteArray(d.length());
    const CH = 4 * 1024 * 1024;
    for (let i = 0; i < b.byteLength; i += CH) send({ t: 'file', path, off: i }, b.slice(i, Math.min(i + CH, b.byteLength)));
    return b.byteLength;
  },
  pasteboard() {
    const pb = C.UIPasteboard.generalPasteboard();
    return { string: str(pb.string()), types: nsToJs(pb.pasteboardTypes()) };
  },
  jailbreak() {
    const out = {};
    const H = C['_TtC9TargetApp15JailBreakHelper'] || C['TargetApp.JailBreakHelper'];
    if (!H) return { error: 'JailBreakHelper class not found' };
    out.classMethods = H.$ownMethods;
    return out;
  },
  classes(pattern) {
    const re = new RegExp(pattern, 'i');
    return Object.keys(C).filter(n => re.test(n)).slice(0, 500);
  },
  methods(name) {
    const k = C[name]; return k ? k.$ownMethods : null;
  }
};
