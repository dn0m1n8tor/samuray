import ObjC from "frida-objc-bridge";
// Capture FULL header set of outgoing TargetApp api.example requests, to faithfully re-prove <FINDING-ID>
// (Sn-only auth). Accumulates every header set on each NSMutableURLRequest, filters to api.example hosts.
const C = ObjC.classes;
const byReq = {};          // reqPtr -> {url, method, headers:{}}
let finished = [];         // completed api.example captures
let sessionHeaders = {};   // NSURLSessionConfiguration.HTTPAdditionalHeaders (merged)
let commerce = [];         // checkout/cart requests with bodies
let newrelic = [];         // analytics requests (New Relic / nr-data / mobile-collector)
const bodyByReq = {};      // reqPtr -> body string

function ensure(ptr){ const k=ptr.toString(); if(!byReq[k]) byReq[k]={url:'',method:'',headers:{}}; return byReq[k]; }

rpc.exports = {
  start(){
    let n=0;
    const MR = C.NSMutableURLRequest;
    // setValue:forHTTPHeaderField:
    const sv = MR && MR['- setValue:forHTTPHeaderField:'];
    if (sv){ Interceptor.attach(sv.implementation, { onEnter(a){
      try{
        const req=new ObjC.Object(a[0]); const val=new ObjC.Object(a[2]).toString(); const field=new ObjC.Object(a[3]).toString();
        const e=ensure(req.handle);
        e.headers[field]=val;
        try{ const u=req.URL(); if(u&&!u.isNull()) e.url=u.absoluteString().toString(); }catch(x){}
        try{ const m=req.HTTPMethod(); if(m&&!m.isNull()) e.method=m.toString(); }catch(x){}
        if (/api\.example\.(net|com)/.test(e.url) && (field.toLowerCase()==='sn')){
          finished.push({url:e.url, method:e.method, headers:Object.assign({},e.headers)});
        }
      }catch(x){}
    }}); n++; }
    // addValue:forHTTPHeaderField:
    const av = MR && MR['- addValue:forHTTPHeaderField:'];
    if (av){ Interceptor.attach(av.implementation, { onEnter(a){
      try{ const req=new ObjC.Object(a[0]); const val=new ObjC.Object(a[2]).toString(); const field=new ObjC.Object(a[3]).toString();
        const e=ensure(req.handle); e.headers[field]=val;
        try{ const u=req.URL(); if(u&&!u.isNull()) e.url=u.absoluteString().toString(); }catch(x){}
      }catch(x){}
    }}); n++; }
    // setAllHTTPHeaderFields:
    const sa = MR && MR['- setAllHTTPHeaderFields:'];
    if (sa){ Interceptor.attach(sa.implementation, { onEnter(a){
      try{ const req=new ObjC.Object(a[0]); const dict=new ObjC.Object(a[2]);
        const e=ensure(req.handle);
        const keys=dict.allKeys(); const n2=keys.count();
        for(let i=0;i<n2;i++){ const k=keys.objectAtIndex_(i).toString(); e.headers[k]=dict.objectForKey_(keys.objectAtIndex_(i)).toString(); }
        try{ const u=req.URL(); if(u&&!u.isNull()) e.url=u.absoluteString().toString(); }catch(x){}
        if (/api\.example\.(net|com)/.test(e.url) && Object.keys(e.headers).some(h=>h.toLowerCase()==='sn')){
          finished.push({url:e.url, method:e.method, headers:Object.assign({},e.headers)});
        }
      }catch(x){}
    }}); n++; }
    // capture request bodies (setHTTPBody:) for commerce endpoints
    const sb2 = MR && MR['- setHTTPBody:'];
    if (sb2){ Interceptor.attach(sb2.implementation, { onEnter(a){
      try{
        const req=new ObjC.Object(a[0]); const d=new ObjC.Object(a[2]);
        let body=''; try{ const ns=C.NSString.alloc().initWithData_encoding_(d,4); body=(ns&&!ns.isNull())?ns.toString():''; }catch(x){}
        const e=ensure(req.handle); bodyByReq[req.handle.toString()]=body;
        try{ const u=req.URL(); if(u&&!u.isNull()) e.url=u.absoluteString().toString(); }catch(x){}
        try{ const m=req.HTTPMethod(); if(m&&!m.isNull()) e.method=m.toString(); }catch(x){}
        if (/5\/checkout|5\/cart|\/cart\/|COIN_EXCHANGE|exchange/i.test(e.url||'')){
          commerce.push({url:e.url, method:e.method, headers:Object.assign({},e.headers), body:body});
        }
        if (/newrelic|nr-data|mobile-collector|bam\.|insights-collector/i.test(e.url||'')){
          newrelic.push({url:e.url, method:e.method, body:body});
        }
      }catch(x){}
    }}); n++; }
    // New Relic / analytics often use the standard NSURLSession - capture those requests too
    const SESS = C.NSURLSession;
    ['- dataTaskWithRequest:completionHandler:','- dataTaskWithRequest:','- uploadTaskWithRequest:fromData:completionHandler:','- uploadTaskWithRequest:fromData:'].forEach(sel=>{
      const mm = SESS && SESS[sel];
      if(!mm) return;
      try{ Interceptor.attach(mm.implementation, { onEnter(a){
        try{ const req=new ObjC.Object(a[2]); const uu=req.URL(); const url=(uu&&!uu.isNull())?uu.absoluteString().toString():'';
          if(!/newrelic|nr-data|mobile-collector|bam\.|insights-collector/i.test(url)) return;
          let body=''; try{ const bd=req.HTTPBody(); if(bd&&!bd.isNull()){ const ns=C.NSString.alloc().initWithData_encoding_(bd,4); body=(ns&&!ns.isNull())?ns.toString():''; } }catch(e){}
          // uploadTask fromData is arg3
          if(!body && sel.indexOf('fromData')>=0){ try{ const dd=new ObjC.Object(a[3]); const ns=C.NSString.alloc().initWithData_encoding_(dd,4); body=(ns&&!ns.isNull())?ns.toString():''; }catch(e){} }
          newrelic.push({url:url, method:(req.HTTPMethod&&req.HTTPMethod())?req.HTTPMethod().toString():'', body:body});
        }catch(e){}
      }}); n++; }catch(e){}
    });
    // session-level additional headers (User-Agent, X-User-Agent, Device-Id, etc.)
    const cfg = C.NSURLSessionConfiguration;
    const sh = cfg && cfg['- setHTTPAdditionalHeaders:'];
    if (sh){ Interceptor.attach(sh.implementation, { onEnter(a){
      try{ if(a[2].isNull()) return; const dict=new ObjC.Object(a[2]);
        const keys=dict.allKeys(); const m=keys.count();
        for(let i=0;i<m;i++){ const kk=keys.objectAtIndex_(i); const k=kk.toString();
          sessionHeaders[k]=dict.objectForKey_(kk).toString(); }
      }catch(x){}
    }}); n++; }
    return 'hooked '+n+' header setters';
  },
  drain(){ const r=finished.slice(); finished=[]; return r; },
  drainCommerce(){ const r=commerce.slice(); commerce=[]; return r; },
  drainNewRelic(){ const r=newrelic.slice(); newrelic=[]; return r; },
  sessionHeaders(){ return sessionHeaders; },
  cookieDetails(visitorId){
    const out=[];
    try{
      const store = C.NSHTTPCookieStorage.sharedHTTPCookieStorage();
      const cookies = store.cookies(); const n = cookies.count();
      for (let i=0;i<n;i++){ const ck=cookies.objectAtIndex_(i);
        let dom=''; try{ dom=ck.domain().toString(); }catch(e){}
        if (dom.indexOf('example')<0) continue;
        let val=''; try{ val=ck.value().toString(); }catch(e){}
        let httpOnly=false, secure=false;
        try{ httpOnly=!!ck.isHTTPOnly(); }catch(e){}
        try{ secure=!!ck.isSecure(); }catch(e){}
        out.push({name:ck.name().toString(), domain:dom, httpOnly:httpOnly, secure:secure,
                  valueLen:val.length, containsVisitorId: visitorId? (val.indexOf(visitorId)>=0):false});
      }
    }catch(e){ return {err:''+e}; }
    return out;
  },
  liveCookies(){
    // Cookie header string for example hosts, from the shared cookie storage
    try{
      const store = C.NSHTTPCookieStorage.sharedHTTPCookieStorage();
      const cookies = store.cookies();
      const parts = []; const n = cookies.count();
      for (let i=0;i<n;i++){ const ck=cookies.objectAtIndex_(i);
        let dom=''; try{ dom=ck.domain().toString(); }catch(e){}
        if (dom.indexOf('example')<0) continue;
        parts.push(ck.name().toString()+'='+ck.value().toString());
      }
      return parts.join('; ');
    }catch(e){ return '<'+e+'>'; }
  },
  liveSessionHeaders(){
    // read HTTPAdditionalHeaders from all live NSURLSession configurations
    const merged = {};
    try{
      const arr = ObjC.chooseSync(C.NSURLSession);
      for (let i=0;i<arr.length;i++){
        try{
          const cfg = arr[i].configuration();
          if (!cfg || cfg.isNull()) continue;
          const dict = cfg.HTTPAdditionalHeaders();
          if (!dict || dict.isNull()) continue;
          const keys = dict.allKeys(); const m = keys.count();
          for (let j=0;j<m;j++){ const kk=keys.objectAtIndex_(j); merged[kk.toString()] = dict.objectForKey_(kk).toString(); }
        }catch(e){}
      }
    }catch(e){ return {err:''+e}; }
    return merged;
  }
};
