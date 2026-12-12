import ObjC from "frida-objc-bridge";
// FK Learning / Games RN-bridge impact probe (authorized pentest, test device/account).
// The JS bundle review (JS-01/JS-12) confirmed these RN WebViews have originWhitelist:['*'] and an
// onMessage handler with NO origin check that forwards {moduleName,methodName,data} to native modules.
// Here we confirm IMPACT: the native leaf modules hand the real AT / session to their RN caller.
// READ-ONLY calls only (getATToken, getUserStateResponse). refreshATToken (mint/rotate) is NOT called.
// All token values redacted to field-name+length before leaving the device.
const C = ObjC.classes;
function onMain(fn){ return new Promise((res,rej)=>ObjC.schedule(ObjC.mainQueue,()=>{ try{res(fn());}catch(e){rej(''+e);} })); }

function redactStr(s){
  if (s===null||s===undefined) return null;
  const t=''+s;
  if (t.startsWith('{')||t.startsWith('[')){ try{ const o=JSON.parse(t); return redactObj(o);}catch(e){} }
  return {len:t.length, pfx:t.slice(0,4)};
}
function redactObj(o){
  if (o===null||typeof o!=='object') { if(typeof o==='string') return 'len='+o.length+' pfx='+o.slice(0,3); return o; }
  const out=Array.isArray(o)?[]:{};
  for (const k in o){ const v=o[k];
    if (typeof v==='string') out[k]= (v.length>12? 'len='+v.length+' pfx='+v.slice(0,3) : v);
    else if (v&&typeof v==='object') out[k]=redactObj(v);
    else out[k]=v; }
  return out;
}

rpc.exports = {
  modinstances(){
    return onMain(()=>{
      const out={};
      ['RefreshKevlarTokenModule','UserStateModule','TargetAppNativeUserStateModule'].forEach(cn=>{
        const cls=C[cn]; if(!cls){ out[cn]='<not loaded>'; return; }
        try{ const arr=ObjC.chooseSync(cls); out[cn]=arr.map(o=>o.handle.toString()); }catch(e){ out[cn]='<'+e+'>'; }
      });
      return out;
    });
  },
  // Call a read-only promise-returning RN module method and capture the resolved value.
  // sel e.g. 'resolver:rejecter:' (getATToken) or 'getUserStateResponse:rejecter:'
  callmod(cls, sel){
    return new Promise((res)=>{
      ObjC.schedule(ObjC.mainQueue, ()=>{
        try{
          const k=C[cls]; if(!k){ res({err:cls+' not loaded'}); return; }
          let inst;
          const arr=ObjC.chooseSync(k);
          inst = (arr && arr.length)? arr[0] : k.alloc().init();
          let done=false;
          const resolve=new ObjC.Block({retType:'void', argTypes:['object'], implementation:(v)=>{
            if(done) return; done=true;
            let s=null; try{ s=(v&&!v.isNull())? new ObjC.Object(v).toString():null; }catch(e){ s='<'+e+'>'; }
            res({ok:true, source:(arr&&arr.length)?'live-instance':'fresh-instance', resolvedRedacted: redactStr(s)});
          }});
          const reject=new ObjC.Block({retType:'void', argTypes:['object','object','object'], implementation:(code,msg,err)=>{
            if(done) return; done=true;
            let c=''; try{ c=(code&&!code.isNull())?new ObjC.Object(code).toString():''; }catch(e){}
            let m=''; try{ m=(msg&&!msg.isNull())?new ObjC.Object(msg).toString():''; }catch(e){}
            res({ok:false, rejectCode:c, rejectMsg:m});
          }});
          inst[sel.replace(/:/g,'_')](resolve, reject);
          setTimeout(()=>{ if(!done){ done=true; res({ok:null, note:'no resolve/reject within timeout (async/network pending)'}); } }, 4000);
        }catch(e){ res({err:''+e}); }
      });
    });
  },
  rnwebviews(){
    return onMain(()=>{
      const res=[];
      ['RNCWebViewImpl','WKWebView'].forEach(cn=>{
        const cls=C[cn]; if(!cls) return;
        try{ const arr=ObjC.chooseSync(cls);
          for(let i=0;i<arr.length;i++){ const w=arr[i]; let url='',nd='';
            try{ const u=w.URL(); url=(u&&!u.isNull())?u.absoluteString().toString():''; }catch(e){}
            try{ const n=w.navigationDelegate?w.navigationDelegate():null; nd=(n&&!n.isNull())?n.$className:''; }catch(e){}
            res.push({cls:w.$className, url:url, navDelegate:nd, ptr:w.handle.toString()}); }
        }catch(e){}
      });
      return res;
    });
  },
  deeplink(u){
    return onMain(()=>{
      const url=C.NSURL.URLWithString_(C.NSString.stringWithString_(u));
      C.UIApplication.sharedApplication().openURL_options_completionHandler_(url, C.NSDictionary.dictionary(), NULL);
      return 'opened '+u;
    });
  }
};
