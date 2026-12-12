import ObjC from "frida-objc-bridge";
// Capture checkout responses at JSON-parse time: hook +[NSJSONSerialization JSONObjectWithData:options:error:]
// and record inputs that look like a 5/checkout response (contain the listing/product id or checkout markers).
const C = ObjC.classes;
let hits = [];
let needle = null;   // substring to match (e.g., productId)

rpc.exports = {
  arm(n){ needle = n || null; hits = []; return 'armed needle='+needle; },
  drain(){ const r = hits.slice(); hits = []; return r; },
  start(){
    const cls = C.NSJSONSerialization;
    const m = cls['+ JSONObjectWithData:options:error:'];
    Interceptor.attach(m.implementation, { onEnter(a){
      try{
        const data = new ObjC.Object(a[2]);
        const len = data.length();
        if (len < 40 || len > 400000) return;
        let s=''; try{ const ns=C.NSString.alloc().initWithData_encoding_(data,4); s=(ns&&!ns.isNull())?ns.toString():''; }catch(e){ return; }
        if (!s) return;
        const isCheckout = (needle && s.indexOf(needle)>=0) ||
          /order_summary|amountPayable|payableAmount|"totalAmount"|checkoutResponse|ERROR_MESSAGE/i.test(s);
        if (!isCheckout) return;
        // only keep ones that also smell like checkout/cart (avoid generic errors everywhere)
        if (!/checkout|cart|amount|payable|price|quantity|order/i.test(s)) return;
        hits.push(s.slice(0, 60000));
      }catch(e){}
    }});
    return 'hooked NSJSONSerialization';
  }
};
