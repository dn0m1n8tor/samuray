import ObjC from "frida-objc-bridge";
// UI driver: inspect screen, select tabs, "tap" elements by text via accessibilityActivate / UIControl actions.
const C = ObjC.classes;
const main = fn => new Promise((res, rej) => ObjC.schedule(ObjC.mainQueue, () => { try { res(fn()); } catch (e) { rej(e); } }));
const str = o => (o === null || o === undefined) ? null : o.toString();

function keyWindow() {
  const ws = C.UIApplication.sharedApplication().windows();
  for (let i = ws.count() - 1; i >= 0; i--) { const w = ws.objectAtIndex_(i); if (w.isKeyWindow()) return w; }
  return C.UIApplication.sharedApplication().keyWindow();
}
function topVC() {
  let vc = keyWindow().rootViewController();
  for (let i = 0; i < 20; i++) {
    if (vc.presentedViewController() !== null) { vc = vc.presentedViewController(); continue; }
    if (vc.isKindOfClass_(C.UITabBarController)) { vc = vc.selectedViewController(); continue; }
    if (vc.isKindOfClass_(C.UINavigationController)) { vc = vc.visibleViewController(); continue; }
    break;
  }
  return vc;
}
function tabBar() {
  let vc = keyWindow().rootViewController();
  for (let i = 0; i < 6 && vc; i++) { if (vc.isKindOfClass_(C.UITabBarController)) return vc; vc = vc.childViewControllers().count() ? vc.childViewControllers().objectAtIndex_(0) : null; }
  return null;
}
function textOf(v) {
  let t = null;
  try { if (v.respondsToSelector_(ObjC.selector('text')) && !v.isKindOfClass_(C.UITextView) ) t = str(v.text()); } catch (e) {}
  if (!t) try { const a = v.accessibilityLabel(); if (a) t = str(a); } catch (e) {}
  if (!t && v.isKindOfClass_(C.UIButton)) try { t = str(v.currentTitle()); } catch (e) {}
  return t;
}
function visible(v) {
  if (v.isHidden() || v.alpha() < 0.05) return false;
  const w = keyWindow(); const r = v.convertRect_toView_(v.bounds(), w); const b = w.bounds();
  const x = r[0][0], y = r[0][1], wd = r[1][0], ht = r[1][1];
  return wd > 1 && ht > 1 && x + wd > 0 && y + ht > 0 && x < b[1][0] && y < b[1][1];
}
function walk(v, out, depth) {
  if (depth > 60 || out.length > 1500) return;
  if (!visible(v)) return;
  const t = textOf(v);
  if (t && t.trim()) out.push({ v, t: t.trim().slice(0, 80), cls: v.$className });
  const subs = v.subviews();
  for (let i = 0; i < subs.count(); i++) walk(subs.objectAtIndex_(i), out, depth + 1);
}
function activate(v) {
  for (let cur = v, i = 0; cur && i < 12; cur = cur.superview(), i++) {
    if (cur.isKindOfClass_(C.UIControl) && cur.isEnabled()) { cur.sendActionsForControlEvents_(1 << 6); return 'UIControl ' + cur.$className; }
    try { if (cur.accessibilityActivate()) return 'accessibilityActivate ' + cur.$className; } catch (e) {}
    const grs = cur.gestureRecognizers();
    if (grs) for (let j = 0; j < grs.count(); j++) {
      const g = grs.objectAtIndex_(j);
      if (g.isKindOfClass_(C.UITapGestureRecognizer)) {
        // fire targets of the tap recognizer
        const targets = g.$ivars._targets;
        if (targets) for (let k = 0; k < targets.count(); k++) {
          const t = targets.objectAtIndex_(k);
          const tgt = t.$ivars._target, act = t.$ivars._action;
          if (tgt && act) { tgt.performSelector_withObject_(act, g); return 'tapGR ' + cur.$className; }
        }
      }
    }
  }
  return null;
}
rpc.exports = {
  screen() {
    return main(() => {
      const vc = topVC(); const out = []; walk(keyWindow(), out, 0);
      return { vc: vc.$className, title: str(vc.title()), texts: out.map(o => o.t + '  <' + o.cls + '>') };
    });
  },
  tabs() {
    return main(() => {
      const tb = tabBar(); if (!tb) return 'no tabbar';
      const vcs = tb.viewControllers(); const r = [];
      for (let i = 0; i < vcs.count(); i++) { const v = vcs.objectAtIndex_(i); r.push(i + ': ' + v.$className + ' title=' + str(v.title()) + ' item=' + str(v.tabBarItem().title())); }
      return { selected: tb.selectedIndex(), tabs: r };
    });
  },
  selectTab(i) {
    return main(() => { const tb = tabBar(); const v = tb.viewControllers().objectAtIndex_(i); const d = tb.delegate(); if (d && d.respondsToSelector_(ObjC.selector('tabBarController:shouldSelectViewController:'))) d.tabBarController_shouldSelectViewController_(tb, v); tb.setSelectedIndex_(i); if (d && d.respondsToSelector_(ObjC.selector('tabBarController:didSelectViewController:'))) d.tabBarController_didSelectViewController_(tb, v); return 'selected ' + i; });
  },
  tap(text, nth) {
    return main(() => {
      const out = []; walk(keyWindow(), out, 0);
      const re = new RegExp(text, 'i');
      const m = out.filter(o => re.test(o.t));
      if (!m.length) return 'not found: ' + text;
      const o = m[nth || 0];
      return 'tapped "' + o.t + '" via ' + activate(o.v);
    });
  },
  frame(text, nth) {
    return main(() => {
      const out = []; walk(keyWindow(), out, 0);
      const re = new RegExp(text, 'i');
      const m = out.filter(o => re.test(o.t));
      if (!m.length) return 'not found: ' + text;
      const w = keyWindow();
      const res = m.map(o => { const r = o.v.convertRect_toView_(o.v.bounds(), w); return { t: o.t.slice(0,40), cls: o.cls, cx: r[0][0] + r[1][0]/2, cy: r[0][1] + r[1][1]/2, w: r[1][0], h: r[1][1] }; });
      return (nth === undefined || nth === null) ? res : res[nth];
    });
  },
  taps(text, count) {
    return main(() => {
      const out = []; walk(keyWindow(), out, 0);
      const m = out.filter(o => o.t.toLowerCase() === text.toLowerCase());
      if (!m.length) return 'not found: ' + text;
      const r = []; for (let i = 0; i < count; i++) r.push(activate(m[m.length - 1].v));
      return r;
    });
  },
  webviews() {
    return main(() => {
      const out = [];
      (function f(v) { if (v.isKindOfClass_(C.WKWebView)) out.push({ url: str(v.URL()), title: str(v.title()), loading: !!v.isLoading() }); const s = v.subviews(); for (let i = 0; i < s.count(); i++) f(s.objectAtIndex_(i)); })(keyWindow());
      return out;
    });
  },
  universal(u) {
    return main(() => {
      const ua = C.NSUserActivity.alloc().initWithActivityType_('NSUserActivityTypeBrowsingWeb');
      ua.setWebpageURL_(C.NSURL.URLWithString_(u));
      const app = C.UIApplication.sharedApplication();
      const r = app.delegate().application_continueUserActivity_restorationHandler_(app, ua, NULL);
      return 'continueUserActivity returned ' + r;
    });
  },
  wkEval(js) {
    return new Promise(res => ObjC.schedule(ObjC.mainQueue, () => {
      let wv = null;
      (function f(v) { if (!wv && v.isKindOfClass_(C.WKWebView)) wv = v; const s = v.subviews(); for (let i = 0; i < s.count() && !wv; i++) f(s.objectAtIndex_(i)); })(keyWindow());
      if (!wv) return res('no webview');
      const blk = new ObjC.Block({ retType: 'void', argTypes: ['object', 'object'], implementation: (r, e) => res({ url: str(wv.URL()), result: r ? str(new ObjC.Object(r)) : null, error: e ? str(new ObjC.Object(e).localizedDescription()) : null }) });
      wv.evaluateJavaScript_completionHandler_(js, blk);
    }));
  },
  openUrlAsExternal(u) {
    return main(() => {
      const app = C.UIApplication.sharedApplication();
      const opts = C.NSMutableDictionary.alloc().init();
      opts.setObject_forKey_('com.attacker.app', 'UIApplicationOpenURLOptionsSourceApplicationKey');
      const r = app.delegate().application_openURL_options_(app, C.NSURL.URLWithString_(u), opts);
      return 'application:openURL:options: returned ' + r;
    });
  },
  scroll(dy) {
    return main(() => {
      const vc = topVC(); const out = [];
      (function find(v, d) { if (d > 30) return; if (v.isKindOfClass_(C.UIScrollView) && visible(v) && v.contentSize()[1] > v.bounds()[1][1]) out.push(v); const s = v.subviews(); for (let i = 0; i < s.count(); i++) find(s.objectAtIndex_(i), d + 1); })(vc.view(), 0);
      if (!out.length) return 'no scrollview';
      out.sort((a, b) => b.bounds()[1][1] - a.bounds()[1][1]);
      const sv = out[0]; const off = sv.contentOffset();
      const maxY = Math.max(0, sv.contentSize()[1] - sv.bounds()[1][1]);
      const ny = Math.min(maxY, Math.max(0, off[1] + dy));
      sv.setContentOffset_animated_([off[0], ny], false);
      return sv.$className + ' y=' + ny + '/' + maxY;
    });
  },
  back() {
    return main(() => {
      const vc = topVC();
      if (vc.navigationController() && vc.navigationController().viewControllers().count() > 1) { vc.navigationController().popViewControllerAnimated_(false); return 'popped'; }
      if (vc.presentingViewController()) { vc.dismissViewControllerAnimated_completion_(false, NULL); return 'dismissed'; }
      return 'nothing to go back from';
    });
  }
};
