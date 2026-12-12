import ObjC from "frida-objc-bridge";
// Capture NSURLSession RESPONSE bodies for 5/checkout (delegate-based networking).
// Hooks every class implementing URLSession:dataTask:didReceiveData: + didCompleteWithError:,
// accumulates data per task whose request URL matches checkout, decodes on completion.
const C = ObjC.classes;
const acc = {};     // taskPtr -> {url, chunks:[], len}
let done = [];

function urlOf(task){
  try{ const r=task.currentRequest?task.currentRequest():null; let u=r&&!r.isNull()?r.URL():null;
    if(!u||u.isNull()){ const o=task.originalRequest(); u=o&&!o.isNull()?o.URL():null; }
    return (u&&!u.isNull())?u.absoluteString().toString():''; }catch(e){ return ''; }
}

rpc.exports = {
  start(){
    let nRecv=0, nDone=0;
    const recvSel='- URLSession:dataTask:didReceiveData:';
    const doneSel='- URLSession:task:didCompleteWithError:';
    for (const name in C){
      let cls; try{ cls=C[name]; }catch(e){ continue; }
      let m; try{ m=cls[recvSel]; }catch(e){ m=null; }
      if (m){
        try{ Interceptor.attach(m.implementation, { onEnter(a){
          try{ const task=new ObjC.Object(a[3]); const data=new ObjC.Object(a[4]);
            const url=urlOf(task);
            if (!/5\/checkout/.test(url)) return;
            const k=task.handle.toString();
            if(!acc[k]) acc[k]={url:url, bytes:[], n:0};
            const len=data.length(); const p=data.bytes();
            const buf=Memory.readByteArray(p, len);
            acc[k].bytes.push(Array.from(new Uint8Array(buf))); acc[k].n+=len;
          }catch(e){}
        }}); nRecv++; }catch(e){}
      }
      let dm; try{ dm=cls[doneSel]; }catch(e){ dm=null; }
      if (dm){
        try{ Interceptor.attach(dm.implementation, { onEnter(a){
          try{ const task=new ObjC.Object(a[3]); const k=task.handle.toString();
            if(acc[k]){ let all=[]; acc[k].bytes.forEach(c=>all=all.concat(c));
              let s=''; const slc=all.slice(0,120000);
              for(let i=0;i<slc.length;i+=4096){ s+=String.fromCharCode.apply(null, slc.slice(i,i+4096)); }
              done.push({url:acc[k].url, len:acc[k].n, body:s}); delete acc[k]; }
          }catch(e){}
        }}); nDone++; }catch(e){}
      }
    }
    return 'hooked recv on '+nRecv+' classes, done on '+nDone;
  },
  drain(){ const r=done.slice(); done=[]; return r; }
};
