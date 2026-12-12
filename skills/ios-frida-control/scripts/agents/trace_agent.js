import ObjC from "frida-objc-bridge";
// Generic iOS app tracer: deep links, universal links, WKWebView loads + navigation policy,
// JS bridge registration AND every WKScriptMessage with the calling frame's origin, SFSafariVC,
// pasteboard writes, NSLog, LAContext. App-specific hooks: pass {"extra": [["Class","- sel:"], ...]} to load().
// All return values of BOOL/int methods are read with toInt32() — never wrap a non-object return in ObjC.Object.
const C = ObjC.classes;
const log = (t, d) => send({ t, ts: Date.now(), d });
const s = p => { try { return p.isNull() ? null : new ObjC.Object(p).toString(); } catch (e) { return String(p); } };

function hook(cls, sel, cb) {
  const k = C[cls];
  if (!k) return log('miss', cls);
  const m = k[sel];
  if (!m) return log('miss', cls + ' ' + sel);
  try { Interceptor.attach(m.implementation, cb); } catch (e) { log('hookerr', cls + ' ' + sel + ' ' + e); }
}
// AppDelegate is app-specific: find the class actually set as delegate.
function delegateClass() { try { return C.UIApplication.sharedApplication().delegate().$className; } catch (e) { return 'AppDelegate'; } }

function install(extra) {
  ObjC.schedule(ObjC.mainQueue, () => {
    const AD = delegateClass();
    log('appDelegate', AD);
    hook(AD, '- application:openURL:options:', { onEnter(a) { log('openURL', { url: s(a[3]), opts: s(a[4]) }); } });
    hook(AD, '- application:continueUserActivity:restorationHandler:', { onEnter(a) { const u = new ObjC.Object(a[3]); log('userActivity', { type: s(u.activityType()), url: s(u.webpageURL()) }); } });
  });
  // Scene-based apps
  for (const k of Object.keys(C)) {
    if (!/SceneDelegate$/.test(k) || /^(UI|_|SB|CK|GUL)/.test(k)) continue;
    hook(k, '- scene:openURLContexts:', { onEnter(a) { log('sceneOpenURL', s(a[3])); } });
    hook(k, '- scene:continueUserActivity:', { onEnter(a) { const u = new ObjC.Object(a[3]); log('sceneUserActivity', s(u.webpageURL())); } });
  }
  hook('WKWebView', '- loadRequest:', { onEnter(a) { log('wk.loadRequest', s(new ObjC.Object(a[2]).URL())); } });
  hook('WKWebView', '- loadHTMLString:baseURL:', { onEnter(a) { log('wk.loadHTML', { base: s(a[3]), html: (s(a[2]) || '').slice(0, 200) }); } });
  hook('WKWebView', '- evaluateJavaScript:completionHandler:', { onEnter(a) { log('wk.evalJS', (s(a[2]) || '').slice(0, 300)); } });
  hook('WKUserContentController', '- addScriptMessageHandler:name:', { onEnter(a) {
    const h = new ObjC.Object(a[2]); log('wk.jsBridge', { handler: h.$className, name: s(a[3]) });
    const sel = '- userContentController:didReceiveScriptMessage:';
    if (h[sel] && !globalThis['__h_' + h.$className]) {
      globalThis['__h_' + h.$className] = 1;
      Interceptor.attach(h[sel].implementation, { onEnter(b) {
        const m = new ObjC.Object(b[3]); let origin = null, main = null;
        try { const fi = m.frameInfo(); const so = fi.securityOrigin(); origin = s(so.protocol()) + '://' + s(so.host()); main = !!fi.isMainFrame(); } catch (e) {}
        log('wk.msg', { handler: h.$className, name: s(m.name()), origin, mainFrame: main, body: (s(m.body()) || '').slice(0, 1500) });
      } });
    }
  } });
  hook('WKUserContentController', '- addScriptMessageHandlerWithReply:contentWorld:name:', { onEnter(a) { log('wk.jsBridgeReply', { handler: new ObjC.Object(a[2]).$className, name: s(a[4]) }); } });
  hook('WKUserContentController', '- addUserScript:', { onEnter(a) { const us = new ObjC.Object(a[2]); log('wk.userScript', { mainOnly: !!us.isForMainFrameOnly(), src: (s(us.source()) || '').slice(0, 300) }); } });
  hook('WKPreferences', '- setJavaScriptCanOpenWindowsAutomatically:', { onEnter(a) { log('wk.jsOpenWindows', a[2].toInt32()); } });
  hook('SFSafariViewController', '- initWithURL:', { onEnter(a) { log('safariVC', s(a[2])); } });
  hook('SFSafariViewController', '- initWithURL:configuration:', { onEnter(a) { log('safariVC', s(a[2])); } });
  hook('UIPasteboard', '- setString:', { onEnter(a) { log('pasteboard.setString', s(a[2])); } });
  hook('UIPasteboard', '- setItems:', { onEnter(a) { log('pasteboard.setItems', (s(a[2]) || '').slice(0, 300)); } });
  hook('LAContext', '- evaluatePolicy:localizedReason:reply:', { onEnter(a) { log('LAContext.evaluatePolicy', { policy: a[2].toInt32(), reason: s(a[3]) }); } });
  try { Interceptor.attach(Process.getModuleByName('Foundation').getExportByName('NSLogv'), { onEnter(a) { log('NSLog', (s(a[0]) || '').slice(0, 300)); } }); } catch (e) {}
  // Navigation policy of every WKNavigationDelegate that is set
  hook('WKWebView', '- setNavigationDelegate:', { onEnter(a) {
    if (a[2].isNull()) return;
    const d = new ObjC.Object(a[2]); const sel = '- webView:decidePolicyForNavigationAction:decisionHandler:';
    if (d[sel] && !globalThis['__n_' + d.$className]) {
      globalThis['__n_' + d.$className] = 1;
      Interceptor.attach(d[sel].implementation, { onEnter(b) { const na = new ObjC.Object(b[3]); let main = null; try { main = !!na.targetFrame().isMainFrame(); } catch (e) {} log('wk.navPolicy', { delegate: d.$className, url: s(na.request().URL()), type: na.navigationType(), mainFrame: main }); } });
    }
  } });
  for (const [cls, sel] of (extra || [])) hook(cls, sel, { onEnter(a) { log('extra', { cls, sel, a2: s(a[2]) }); }, onLeave(r) { log('extra.ret', { cls, sel, ret: r.toString() }); } });
  log('ready', null);
}
rpc.exports = { install };
