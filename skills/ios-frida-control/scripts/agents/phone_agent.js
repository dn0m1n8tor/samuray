import ObjC from "frida-objc-bridge";
// Runs inside SpringBoard. System-wide touch injection (IOHIDEvent), screenshots, home, launch.
const C = ObjC.classes;
const exp = n => Module.getGlobalExportByName(n);

const mach_absolute_time = new NativeFunction(exp('mach_absolute_time'), 'uint64', []);
const IOHIDEventSystemClientCreate = new NativeFunction(exp('IOHIDEventSystemClientCreate'), 'pointer', ['pointer']);
const IOHIDEventSystemClientDispatchEvent = new NativeFunction(exp('IOHIDEventSystemClientDispatchEvent'), 'void', ['pointer', 'pointer']);
const IOHIDEventCreateDigitizerEvent = new NativeFunction(exp('IOHIDEventCreateDigitizerEvent'), 'pointer',
  ['pointer', 'uint64', 'uint32', 'uint32', 'uint32', 'uint32', 'uint32', 'double', 'double', 'double', 'double', 'double', 'uint8', 'uint8', 'uint32']);
const IOHIDEventCreateDigitizerFingerEvent = new NativeFunction(exp('IOHIDEventCreateDigitizerFingerEvent'), 'pointer',
  ['pointer', 'uint64', 'uint32', 'uint32', 'uint32', 'double', 'double', 'double', 'double', 'double', 'uint8', 'uint8', 'uint32']);
const IOHIDEventAppendEvent = new NativeFunction(exp('IOHIDEventAppendEvent'), 'void', ['pointer', 'pointer', 'uint32']);
const IOHIDEventSetIntegerValue = new NativeFunction(exp('IOHIDEventSetIntegerValue'), 'void', ['pointer', 'uint32', 'int64']);
const IOHIDEventSetSenderID = new NativeFunction(exp('IOHIDEventSetSenderID'), 'void', ['pointer', 'uint64']);
const CFRelease = new NativeFunction(exp('CFRelease'), 'void', ['pointer']);

const client = IOHIDEventSystemClientCreate(NULL);
const kTransducerHand = 3;
const kFieldIsDisplayIntegrated = 0xB0019;
const EV_RANGE = 1, EV_TOUCH = 2, EV_POSITION = 4;

let SCREEN = null; // points
function screen() {
  if (!SCREEN) { const b = C.UIScreen.mainScreen().bounds(); SCREEN = { w: b[1][0], h: b[1][1], scale: C.UIScreen.mainScreen().scale() }; }
  return SCREEN;
}

// phase: 'down' | 'move' | 'up'
function touch(phase, x, y) {
  const s = screen();
  const nx = x / s.w, ny = y / s.h;
  const ts = mach_absolute_time();
  const down = phase !== 'up';
  const mask = phase === 'move' ? EV_POSITION : (EV_RANGE | EV_TOUCH);
  const parent = IOHIDEventCreateDigitizerEvent(NULL, ts, kTransducerHand, 0, 0, mask, 0, nx, ny, 0, 0, 0, down ? 1 : 0, down ? 1 : 0, 0);
  IOHIDEventSetIntegerValue(parent, kFieldIsDisplayIntegrated, 1);
  const finger = IOHIDEventCreateDigitizerFingerEvent(NULL, ts, 1, 2, mask, nx, ny, 0, down ? 1.0 : 0, 0, down ? 1 : 0, down ? 1 : 0, 0);
  IOHIDEventAppendEvent(parent, finger, 0);
  IOHIDEventSetSenderID(parent, uint64('0x000000010000027F'));
  IOHIDEventSystemClientDispatchEvent(client, parent);
  CFRelease(finger); CFRelease(parent);
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

const msgP = new NativeFunction(exp('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
function frontApp() {
  const p = msgP(C.SpringBoard.sharedApplication().handle, ObjC.selector('_accessibilityFrontMostApplication'));
  if (p.isNull()) return null;
  const a = new ObjC.Object(p);
  let pid = -1; try { pid = a.processState().pid(); } catch (e) {}
  return { bundle: a.bundleIdentifier().toString(), pid };
}
function onMain(fn) { return new Promise((res, rej) => ObjC.schedule(ObjC.mainQueue, () => { try { res(fn()); } catch (e) { rej(e); } })); }

rpc.exports = {
  info() { return onMain(() => { const s = screen(); return { screen: s, frontmost: frontApp() }; }); },
  async tap(x, y, holdMs) {
    touch('down', x, y); await sleep(holdMs || 60); touch('up', x, y);
    return `tap ${x},${y}` + (holdMs ? ` hold ${holdMs}ms` : '');
  },
  async swipe(x1, y1, x2, y2, durMs) {
    const d = durMs || 300, steps = Math.max(6, Math.round(d / 16));
    touch('down', x1, y1); await sleep(16);
    for (let i = 1; i <= steps; i++) { const t = i / steps; touch('move', x1 + (x2 - x1) * t, y1 + (y2 - y1) * t); await sleep(d / steps); }
    touch('up', x2, y2);
    return `swipe ${x1},${y1} -> ${x2},${y2} in ${d}ms`;
  },
  shot() {
    return onMain(() => {
      const f = new NativeFunction(exp('_UICreateScreenUIImage'), 'pointer', []);
      const img = f();
      const png = new ObjC.Object(new NativeFunction(exp('UIImagePNGRepresentation'), 'pointer', ['pointer'])(img));
      const buf = png.bytes().readByteArray(png.length());
      CFRelease(img);
      return buf;
    });
  },
  home() { return onMain(() => { C.SBUIController.sharedInstance().handleHomeButtonSinglePressUp(); return 'home'; }); },
  launch(bundleId) { return onMain(() => { C.UIApplication.sharedApplication().launchApplicationWithIdentifier_suspended_(bundleId, 0); return 'launched ' + bundleId; }); },
  frontmostPid() { return onMain(() => frontApp()); }
};
