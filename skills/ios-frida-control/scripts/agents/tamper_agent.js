import ObjC from "frida-objc-bridge";
// <FINDING-ID> in-flight quantity tamper: rewrite "quantity":N in the outgoing 5/checkout body so the
// app sends it with its own auth/cookies. order_summary only (pricing compute) — never places an order.
const C = ObjC.classes;
let target = null;      // target quantity string, or null = off
let flipFlags = false;  // flip cashify/vulcan discount flags false->true
let coins = null;       // inject fromPoints = N (SuperCoin) into checkout context
let log = [];

rpc.exports = {
  arm(q){ target = (q===null||q===undefined) ? null : String(q); return 'armed quantity='+target; },
  armFlags(b){ flipFlags = !!b; return 'armFlags='+flipFlags; },
  armCoins(n){ coins = (n===null||n===undefined) ? null : String(n); return 'armCoins='+coins; },
  drainlog(){ const r=log.slice(); log=[]; return r; },
  start(){
    const MR = C.NSMutableURLRequest;
    const sb = MR && MR['- setHTTPBody:'];
    if(!sb) return 'no setHTTPBody:';
    Interceptor.attach(sb.implementation, { onEnter(a){
      try{
        if(target===null && !flipFlags && coins===null) return;
        const req=new ObjC.Object(a[0]);
        let url=''; try{ const uu=req.URL(); url=(uu&&!uu.isNull())?uu.absoluteString().toString():''; }catch(e){}
        if(!/5\/checkout/.test(url)) return;
        const d=new ObjC.Object(a[2]);
        let body=''; try{ const ns=C.NSString.alloc().initWithData_encoding_(d,4); body=(ns&&!ns.isNull())?ns.toString():''; }catch(e){}
        const orig=body; const ev={url:url};
        if(target!==null){ const m=/("quantity"\s*:\s*)(-?\d+)/.exec(body);
          if(m){ body=body.slice(0,m.index)+m[1]+target+body.slice(m.index+m[0].length); ev.oldQ=m[2]; ev.newQ=target; } }
        if(flipFlags){
          const before=body;
          body=body.replace(/"cashifyDiscountApplied"\s*:\s*false/g,'"cashifyDiscountApplied":true')
                   .replace(/"vulcanDiscountApplied"\s*:\s*false/g,'"vulcanDiscountApplied":true');
          ev.flagsFlipped = (body!==before);
        }
        if(coins!==null){
          const before=body;
          // inject fromPoints into each cart-context item (after previousQuantity)
          body=body.replace(/("previousQuantity"\s*:\s*-?\d+)/g, '$1,"fromPoints":'+coins);
          ev.coinsInjected = (body!==before); ev.coins = coins;
        }
        if(body===orig) return;
        const newData = C.NSString.stringWithString_(body).dataUsingEncoding_(4);
        a[2]=newData.handle;
        log.push(ev);
      }catch(e){ log.push({err:''+e}); }
    }});
    return 'tamper hook installed';
  }
};
