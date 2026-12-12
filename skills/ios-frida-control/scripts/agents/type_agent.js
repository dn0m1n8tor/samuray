import ObjC from "frida-objc-bridge";
// Runs inside the frontmost app. Types into the focused text field via the responder chain:
// [UIApplication sendAction:@selector(insertText:) to:nil from:<text> forEvent:nil]
// -> calls [firstResponder insertText:<text>]. Returns NO (no crash) if nothing is focused.
const C = ObjC.classes;
function onMain(fn) { return new Promise((res, rej) => ObjC.schedule(ObjC.mainQueue, () => { try { res(fn()); } catch (e) { rej(e); } })); }
function act(sel, arg) {
  const app = C.UIApplication.sharedApplication();
  return !!app.sendAction_to_from_forEvent_(ObjC.selector(sel), NULL, arg, NULL);
}
rpc.exports = {
  type(text) {
    return onMain(() => act('insertText:', C.NSString.stringWithString_(text)) ? 'typed ' + text.length + ' chars' : 'no focused text field (tap one first)');
  },
  key(name) {
    return onMain(() => {
      if (name === 'return') return act('insertText:', C.NSString.stringWithString_('\n')) ? 'key return' : 'no focused field';
      if (name === 'delete') return act('deleteBackward', NULL) ? 'key delete' : 'no focused field';
      return 'unknown key';
    });
  }
};
