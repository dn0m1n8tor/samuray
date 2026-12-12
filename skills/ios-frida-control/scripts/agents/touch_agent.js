import ObjC from "frida-objc-bridge";
// Injected into the FRONTMOST process (an app, or SpringBoard for home/lock screen/alerts).
// Builds IOHIDEvent digitizer events, tags them with the target window's context id and
// enqueues them into UIKit's own HID event queue: [UIApplication _enqueueHIDEvent:].
const C = ObjC.classes;
const exp = n => Module.getGlobalExportByName(n);
const opt = n => { try { return Module.getGlobalExportByName(n); } catch (e) { return null; } };

const mach_absolute_time = new NativeFunction(exp('mach_absolute_time'), 'uint64', []);
const MkDigi = new NativeFunction(exp('IOHIDEventCreateDigitizerEvent'), 'pointer',
  ['pointer', 'uint64', 'uint32', 'uint32', 'uint32', 'uint32', 'uint32', 'double', 'double', 'double', 'double', 'double', 'uint8', 'uint8', 'uint32']);
const MkFinger = new NativeFunction(exp('IOHIDEventCreateDigitizerFingerEvent'), 'pointer',
  ['pointer', 'uint64', 'uint32', 'uint32', 'uint32', 'double', 'double', 'double', 'double', 'double', 'uint8', 'uint8', 'uint32']);
const Append = new NativeFunction(exp('IOHIDEventAppendEvent'), 'void', ['pointer', 'pointer', 'uint32']);
const SetInt = new NativeFunction(exp('IOHIDEventSetIntegerValue'), 'void', ['pointer', 'uint32', 'int64']);
const SetSender = new NativeFunction(exp('IOHIDEventSetSenderID'), 'void', ['pointer', 'uint64']);
const CFRelease = new NativeFunction(exp('CFRelease'), 'void', ['pointer']);
const pSetDigiInfo = opt('BKSHIDEventSetDigitizerInfo');
const SetDigiInfo = pSetDigiInfo ? new NativeFunction(pSetDigiInfo, 'void', ['pointer', 'uint32', 'uint8', 'uint8', 'pointer', 'double', 'float']) : null;

function onMain(fn) { return new Promise((res, rej) => ObjC.schedule(ObjC.mainQueue, () => { try { res(fn()); } catch (e) { rej(e); } })); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

function windowAt(x, y) {
  const app = C.UIApplication.sharedApplication();
  const ws = app.windows();
  let best = null;
  for (let i = ws.count() - 1; i >= 0; i--) {
    const w = ws.objectAtIndex_(i);
    if (w.isHidden() || w.alpha() < 0.01) continue;
    const p = w.convertPoint_fromWindow_([x, y], NULL);
    if (w.hitTest_withEvent_(p, NULL) !== null) { if (!best || w.windowLevel() > best.windowLevel()) best = w; }
  }
  return best || app.keyWindow();
}

let ctx = 0;
const msgU32 = new NativeFunction(Module.getGlobalExportByName('objc_msgSend'), 'uint32', ['pointer', 'pointer']);
const contextIdOf = w => msgU32(w.handle, ObjC.selector('_contextId'));
const enqueue = new NativeFunction(C.UIApplication['- _enqueueHIDEvent:'].implementation, 'void', ['pointer', 'pointer', 'pointer']);
function ev(phase, x, y) {
  const b = C.UIScreen.mainScreen().bounds();
  const nx = x, ny = y; // UIKit consumes points
  const ts = mach_absolute_time(), down = phase !== 'up';
  const mask = phase === 'move' ? 4 : 3;
  const p = MkDigi(NULL, ts, 3, 0, 0, mask, 0, nx, ny, 0, 0, 0, down ? 1 : 0, down ? 1 : 0, 0);
  SetInt(p, 0xB0019, 1);
  const f = MkFinger(NULL, ts, 1, 2, mask, nx, ny, 0, down ? 1 : 0, 0, down ? 1 : 0, down ? 1 : 0, 0);
  SetInt(f, 0xB0019, 1);
  Append(p, f, 0);
  SetSender(p, uint64('0x000000010000027F'));
  if (SetDigiInfo) SetDigiInfo(p, ctx, 0, 0, NULL, 0, 0);
  const app = C.UIApplication.sharedApplication();
  enqueue(app.handle, ObjC.selector('_enqueueHIDEvent:'), p);
  CFRelease(f); CFRelease(p);
}
const touch = (phase, x, y) => onMain(() => ev(phase, x, y));

rpc.exports = {
  info() { return onMain(() => ({ hasDigiInfo: !!SetDigiInfo, windows: C.UIApplication.sharedApplication().windows().count(), bundle: C.NSBundle.mainBundle().bundleIdentifier().toString() })); },
  async tap(x, y, hold) {
    await onMain(() => { const w = windowAt(x, y); ctx = contextIdOf(w); });
    await touch('down', x, y); await sleep(hold || 70); await touch('up', x, y);
    return `tap ${x},${y} ctx=${ctx}` + (hold ? ` hold=${hold}` : '');
  },
  async swipe(x1, y1, x2, y2, d) {
    d = d || 300; const n = Math.max(8, Math.round(d / 16));
    await onMain(() => { const w = windowAt(x1, y1); ctx = contextIdOf(w); });
    await touch('down', x1, y1); await sleep(16);
    for (let i = 1; i <= n; i++) { const t = i / n; await touch('move', x1 + (x2 - x1) * t, y1 + (y2 - y1) * t); await sleep(d / n); }
    await touch('up', x2, y2);
    return `swipe ${x1},${y1}->${x2},${y2} ${d}ms ctx=${ctx}`;
  }
};
