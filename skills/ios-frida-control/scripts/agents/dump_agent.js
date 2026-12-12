import ObjC from "frida-objc-bridge";
// Frida agent: dumps decrypted Mach-O images of the app bundle + lists bundle files.
const NSData = ObjC.classes.NSData;
const NSFileManager = ObjC.classes.NSFileManager;

function bundlePath() {
  return ObjC.classes.NSBundle.mainBundle().bundlePath().toString();
}

function readFile(path) {
  const d = NSData.dataWithContentsOfFile_(path);
  if (d === null) return null;
  return d.bytes().readByteArray(d.length());
}

function decryptImage(mod) {
  const buf = readFile(mod.path);
  if (buf === null) return null;
  const u8 = new Uint8Array(buf);
  const dv = new DataView(buf);
  const magic = dv.getUint32(0, true);
  if (magic !== 0xfeedfacf) return { buf, note: 'not thin 64-bit (magic ' + magic.toString(16) + ')' };
  const ncmds = dv.getUint32(16, true);
  let off = 32, note = 'no LC_ENCRYPTION_INFO_64';
  for (let i = 0; i < ncmds; i++) {
    const cmd = dv.getUint32(off, true), size = dv.getUint32(off + 4, true);
    if (cmd === 0x2c) { // LC_ENCRYPTION_INFO_64
      const cryptoff = dv.getUint32(off + 8, true), cryptsize = dv.getUint32(off + 12, true), cryptid = dv.getUint32(off + 16, true);
      if (cryptid !== 0) {
        const mem = new Uint8Array(mod.base.add(cryptoff).readByteArray(cryptsize));
        u8.set(mem, cryptoff);
        dv.setUint32(off + 16, 0, true);
        note = 'decrypted off=' + cryptoff + ' size=' + cryptsize;
      } else note = 'cryptid already 0';
    }
    off += size;
  }
  return { buf, note };
}

rpc.exports = {
  info() {
    const bp = bundlePath();
    const home = ObjC.classes.NSString.stringWithString_('~').stringByExpandingTildeInPath().toString();
    return { bundle: bp, home, modules: Process.enumerateModules().filter(m => m.path.startsWith(bp) || m.path.indexOf('/Bundle/Application/') >= 0).map(m => ({ name: m.name, path: m.path, size: m.size })) };
  },
  dumpModule(path) {
    const mod = Process.enumerateModules().find(m => m.path === path);
    if (!mod) return 'not loaded';
    const r = decryptImage(mod);
    if (!r) return 'read failed';
    const CH = 4 * 1024 * 1024;
    for (let i = 0; i < r.buf.byteLength; i += CH) send({ t: 'chunk', path, off: i }, r.buf.slice(i, Math.min(i + CH, r.buf.byteLength)));
    return r.note + ' total=' + r.buf.byteLength;
  },
  listFiles(root) {
    const fm = NSFileManager.defaultManager();
    const e = fm.enumeratorAtPath_(root);
    const out = [];
    let p;
    while ((p = e.nextObject()) !== null) {
      const full = root + '/' + p.toString();
      const attrs = fm.attributesOfItemAtPath_error_(full, NULL);
      const type = attrs ? attrs.objectForKey_('NSFileType').toString() : '?';
      const size = attrs ? attrs.objectForKey_('NSFileSize').toString() : '0';
      out.push([p.toString(), type, parseInt(size)]);
    }
    return out;
  },
  getFile(path) {
    const b = readFile(path);
    if (b === null) return -1;
    const CH = 4 * 1024 * 1024;
    for (let i = 0; i < b.byteLength; i += CH) send({ t: 'file', path, off: i }, b.slice(i, Math.min(i + CH, b.byteLength)));
    return b.byteLength;
  }
};
