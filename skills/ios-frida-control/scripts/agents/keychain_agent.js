import ObjC from "frida-objc-bridge";
// Read-only keychain enumeration: validates <FINDING-ID> (no biometric SecAccessControl binding) and
// <FINDING-ID> (session items WhenUnlocked, backup-migratable). Service/account redacted.
const C = ObjC.classes;

rpc.exports = {
  dumpkc(){
    const SecItemCopyMatching = new NativeFunction(Module.getGlobalExportByName('SecItemCopyMatching'), 'int', ['pointer','pointer']);
    function cst(name){ try{ const p=Module.getGlobalExportByName(name); return p.isNull()?null:p.readPointer(); }catch(e){ return null; } }
    const kClass=cst('kSecClass'), kGenp=cst('kSecClassGenericPassword'), kInet=cst('kSecClassInternetPassword');
    const kRetAttr=cst('kSecReturnAttributes'), kMatchLimit=cst('kSecMatchLimit'), kAll=cst('kSecMatchLimitAll');
    const kAccessible=cst('kSecAttrAccessible'), kAccessControl=cst('kSecAttrAccessControl');
    const kSvc=cst('kSecAttrService'), kAcct=cst('kSecAttrAccount');
    if(!kClass) return {err:'Security constants unavailable'};
    const results={};
    [['genp',kGenp],['inet',kInet]].forEach(([tag,clsVal])=>{
      if(!clsVal) return;
      const q=C.NSMutableDictionary.dictionary();
      q.setObject_forKey_(new ObjC.Object(clsVal), new ObjC.Object(kClass));
      q.setObject_forKey_(C.NSNumber.numberWithBool_(1), new ObjC.Object(kRetAttr));
      q.setObject_forKey_(new ObjC.Object(kAll), new ObjC.Object(kMatchLimit));
      const resPtr=Memory.alloc(Process.pointerSize);
      const st=SecItemCopyMatching(q.handle, resPtr);
      if(st!==0){ results[tag]={status:st, items:[]}; return; }
      const arr=new ObjC.Object(resPtr.readPointer());
      const items=[]; const n=arr.count();
      for(let i=0;i<n;i++){
        const it=arr.objectAtIndex_(i);
        const get=(k)=>{ try{ if(!k) return null; const v=it.objectForKey_(new ObjC.Object(k)); return (v&&!v.isNull())?v:null; }catch(e){ return null; } };
        const red=(v)=>{ if(!v) return null; try{ const s=v.toString(); return 'len='+s.length+' pfx='+s.slice(0,10); }catch(e){ return '<obj>'; } };
        const acc=get(kAccessible), ac=get(kAccessControl);
        items.push({
          service: red(get(kSvc)), account: red(get(kAcct)),
          accessible: acc? acc.toString() : null,
          hasAccessControl: !!ac
        });
      }
      results[tag]={status:0, count:n, items:items};
    });
    return results;
  }
};
