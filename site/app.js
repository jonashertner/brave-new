// brave.new v1.0.0 Swiss Optical Instrument Controller
const ENC=new TextEncoder(),MAX=50*1024*1024,MD=["burn","1h","24h","7d","offline"],RMS=["send","open","receive","verify","method"];
const fmt=n=>n<1024?`${n} B`:n<1048576?`${(n/1024).toFixed(1)} KB`:n<1073741824?`${(n/1048576).toFixed(2)} MB`:`${(n/1073741824).toFixed(2)} GB`;
const fsz=f=>typeof f.size==="number"?f.size:f.bytes instanceof Uint8Array?f.bytes.byteLength:0;
function init(){
const D=document,R=D.documentElement,$=i=>D.getElementById(i),on=(i,e,f)=>$(i)?.addEventListener(e,f),won=(e,f)=>addEventListener(e,f),sa=(e,k,v)=>e?.setAttribute("aria-"+k,""+v);
const el=(t,c,x)=>{const e=D.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e;};
const flow=()=>import("./seal-flow.js"),ag=()=>import("./agents.js"),gd=()=>import("./guide.js"),auth=()=>import("./safety-auth.js"),om=()=>import("./open.js");
const noteEl=$("note-input"),burnTr=$("burn-trigger"),burnMu=$("burn-menu"),pi=$("pass-input"),pt=$("pass-toggle"),pr=$("pass-reveal"),ss=$("sealed-state"),cs=$("composer-state"),ptg=$("p2p-toggle"),sg=$("sign-toggle"),si=$("sign-info"),BL={burn:"Burns after 1 open","1h":"1 hour","24h":"24 hours","7d":"7 days"};
const st={room:"send",mode:"burn",kdfProfile:1,dualCipher:true,signEnabled:false,senderIdentity:null,p2p:false,autoP2p:false,files:[],last:null,openCleanup:null,openId:null,drag:0,verifyLoaded:false,methodLoaded:false,pwa:null,pwaReady:false,theme:"light",sealed:false};
let busy=false,loading=0;
const onPad=()=>st.room==="send"&&ss.hidden,isP2p=()=>st.mode!=="offline"&&(st.p2p||st.autoP2p),fine=()=>globalThis.matchMedia?.("(pointer:fine)")?.matches,err=m=>{$("send-error").textContent=m||"";$("send-error").hidden=!m;},hideFb=()=>{$("fallback-box").hidden=true;};
const showFb=(m,l)=>{$("fallback-msg").textContent=m;$("fallback-btn").textContent=l;$("fallback-btn").onclick=()=>{handleSeal("offline");};$("fallback-box").hidden=false;};
const dropOpen=()=>{try{st.openCleanup?.();}catch{}st.openCleanup=st.openId=null;};
let vc=0;const loadV=()=>{if(vc)return;vc=1;const l=D.createElement("link");l.rel="stylesheet";l.href="/views.css";D.head.append(l);};setTimeout(loadV,0);
(typeof requestIdleCallback==="function"?requestIdleCallback:f=>setTimeout(f,700))(()=>{import("./wasm-accel.js").then(m=>m.initWasmAccel()).catch(()=>{});import("./bne2.js").catch(()=>{});flow().catch(()=>{});});
const syncMeta=()=>{const dk=st.theme==="dark"||st.sealed,mc=D.querySelector('meta[name="theme-color"]');if(mc)mc.content=dk?"#070707":"#ECECEA";const tb=$("theme-toggle");if(tb){sa(tb,"pressed",st.theme==="dark");sa(tb,"label",st.theme==="dark"?"Switch to light room":"Switch to dark room");}};
const setTheme=t=>{st.theme=t==="dark"?"dark":"light";if(st.theme==="dark")R.dataset.theme="dark";else delete R.dataset.theme;syncMeta();};
const setSealed=f=>{st.sealed=Boolean(f);if(st.sealed)R.dataset.sealed="true";else delete R.dataset.sealed;if($("hero-copy"))$("hero-copy").hidden=st.sealed;syncMeta();};
st.setSealed=f=>setSealed(f&&st.room==="send");
try{setTheme(sessionStorage.getItem("brave-theme")==="dark"?"dark":"light");}catch{setTheme("light");}
on("theme-toggle","click",()=>{const n=st.theme==="dark"?"light":"dark";setTheme(n);try{sessionStorage.setItem("brave-theme",n);}catch{}});
const sw=navigator.serviceWorker;if(sw){const hc=Boolean(sw.controller);let rl=0;sw.addEventListener("controllerchange",()=>{if(hc&&!rl&&!loading&&onPad()&&!noteEl.value&&!st.files.length&&!pi.value&&!st.signEnabled&&!busy&&!st.openCleanup&&!st.openId){rl=1;location.reload();}});sw.register("/sw.js").then(r=>r?.update?.().catch(()=>{})).catch(()=>{});sw.ready?.then(()=>{st.pwaReady=true;}).catch(()=>{});}
won("beforeinstallprompt",e=>{e.preventDefault();st.pwa=e;});won("appinstalled",()=>{st.pwa=null;});
const syncOn=()=>{if(navigator.onLine===false&&st.mode!=="offline"&&ss.hidden)setMode("offline");};
won("offline",syncOn);won("online",syncOn);
const setView=v=>{loadV();st.room=v;R.dataset.room=v;setSealed(v==="send"&&!ss.hidden);for(const k of RMS)$(`view-${k}`).hidden=k!==v;for(const b of D.querySelectorAll("[role='tab'][data-room-tab]")){const a=b.dataset.roomTab===v;b.classList.toggle("is-on",a);sa(b,"selected",a);}syncMeta();};
const closeMenu=()=>{if(burnMu&&!burnMu.hidden){burnMu.hidden=true;sa(burnTr,"expanded",false);}};
const menuOpts=()=>[...(burnMu?.querySelectorAll(".burn-opt")||[])];
const openMenu=idx=>{if(!burnMu)return;burnMu.hidden=false;sa(burnTr,"expanded",true);const os=menuOpts(),i=typeof idx==="number"?idx:Math.max(0,os.findIndex(o=>o.classList.contains("is-on")));os[i]?.focus();};
const setMode=m=>{if(!MD.includes(m))return;st.mode=m;if(m!=="offline"){if($("burn-label"))$("burn-label").textContent=BL[m]||BL.burn;if(burnTr)burnTr.dataset.braveMode=m;for(const o of menuOpts()){const a=o.dataset.mode===m;o.classList.toggle("is-on",a);sa(o,"selected",a);}}checkCap();};
on("burn-trigger","click",e=>{e.stopPropagation();if(burnMu.hidden)openMenu();else closeMenu();});
on("burn-trigger","keydown",e=>{if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();openMenu(e.key==="ArrowUp"?menuOpts().length-1:undefined);}});
on("burn-menu","click",e=>{const o=e.target.closest(".burn-opt");if(o?.dataset.mode){setMode(o.dataset.mode);closeMenu();burnTr?.focus();}});
on("burn-menu","keydown",e=>{const os=menuOpts(),i=os.indexOf(D.activeElement);if(e.key==="Escape"){e.preventDefault();closeMenu();burnTr?.focus();}else if(e.key==="ArrowDown"){e.preventDefault();os[(i+1+os.length)%os.length]?.focus();}else if(e.key==="ArrowUp"){e.preventDefault();os[(i-1+os.length)%os.length]?.focus();}else if(e.key==="Home"){e.preventDefault();os[0]?.focus();}else if(e.key==="End"){e.preventDefault();os[os.length-1]?.focus();}});
D.addEventListener("click",e=>{if(burnMu&&!burnMu.hidden&&!e.target.closest(".burn-select-wrap"))closeMenu();});
const syncAdv=()=>{const p=isP2p();if(ptg)ptg.disabled=st.signEnabled;if(sg)sg.disabled=p&&!st.signEnabled;$("adv-toggle")?.classList.toggle("has-value",st.signEnabled||st.p2p);};
function upEnt(){const p=pi.value,l=$("pass-entropy"),mx=st.kdfProfile===2,b="Slows down password guessing even on supercomputers.";if(!p){l.textContent=mx?b+" Maximum is best on desktop.":b;return;}auth().then(m=>{const r=m.estimatePassphraseEntropy(p);l.textContent=`${r.label} password · ${mx?"Maximum (best on desktop)":"Standard"}`;}).catch(()=>{});}
const setKdf=p=>{st.kdfProfile=p===2?2:1;for(const[i,v]of[["kdf-64",1],["kdf-256",2]]){$(i)?.classList.toggle("is-on",st.kdfProfile===v);sa($(i),"checked",st.kdfProfile===v);}upEnt();};
on("kdf-64","click",()=>setKdf(1));on("kdf-256","click",()=>setKdf(2));
on("pass-gen","click",async()=>{const r=(await auth()).generateDicewarePassphrase(6);pi.value=r.passphrase;pi.type="text";pr.textContent="Hide";checkCap();upEnt();});
async function ensureSigner(n=false){loading++;try{const m=await auth();if(!st.senderIdentity||n||!st.senderIdentity.pq)st.senderIdentity=await m.generateSenderIdentity("",{pq:true});$("sign-words").textContent=`Signature words: ${st.senderIdentity.safetyWords}`;si.hidden=!st.signEnabled;}finally{loading--;}}
on("adv-toggle","click",()=>{const o=$("adv-row").hidden;$("adv-row").hidden=!o;$("adv-toggle").classList.toggle("is-on",o);sa($("adv-toggle"),"expanded",o);});
on("sign-toggle","change",async e=>{st.signEnabled=e.target.checked;if(st.signEnabled){st.p2p=false;if(ptg)ptg.checked=false;}checkCap();if(st.signEnabled){try{await ensureSigner(false);}catch(ex){e.target.checked=st.signEnabled=false;checkCap();err(ex.message);}}else si.hidden=true;});
on("p2p-toggle","change",e=>{st.p2p=e.target.checked;if(st.p2p){st.signEnabled=false;if(sg)sg.checked=false;si.hidden=true;}checkCap();});
on("sign-rotate","click",()=>ensureSigner(true).catch(ex=>err(ex.message)));
function checkCap(){
const nf=st.files.length,tot=ENC.encode(noteEl.value).byteLength+st.files.reduce((a,f)=>a+fsz(f),0);
pt.classList.toggle("has-value",pi.value.length>0);
if($("size-meter"))$("size-meter").textContent=tot?`${fmt(tot)}${nf?` · ${nf} file${nf>1?"s":""}`:""}`:"";
st.autoP2p=st.mode!=="offline"&&tot>MAX;
const p=isP2p(),c=$("p2p-caption");
syncAdv();
if(c){c.hidden=!p;c.textContent=p&&st.signEnabled?"Direct transfer cannot include this signature. Save offline instead.":(st.autoP2p?"Over 50 MB. ":"")+"Keep this tab open during direct transfer. Signatures unavailable.";}
refreshLabel();hideFb();
}
function refreshLabel(){const p=isP2p();$("seal-btn-label").textContent=st.mode==="offline"?"Save offline .html":p?"Create direct link":"Seal & copy link";
}
function renderChips(){
const w=$("file-chips");w.textContent="";w.hidden=!st.files.length;
st.files.forEach((f,i)=>{const c=el("span","chip"),r=el("button","chip-rm","×");r.type="button";sa(r,"label",`Remove ${f.name}`);r.onclick=()=>{if(st.files[i].bytes instanceof Uint8Array)st.files[i].bytes.fill(0);st.files.splice(i,1);renderChips();checkCap();};c.append(el("span","chip-name",f.name),el("span","chip-size",fmt(fsz(f))),r);w.append(c);});
}
const wipeSend=()=>{st.senderCleanup?.();st.senderCleanup=null;st.files.forEach(f=>{if(f.bytes instanceof Uint8Array)f.bytes.fill(0);});st.files=[];if(st.last){st.last.ciphertext?.fill(0);st.last.keyBytes?.fill(0);st.last.rawPlain?.fill(0);st.last.deleteToken=null;st.last.offlineFile=null;st.last=null;}};
const wipe=()=>{dropOpen();wipeSend();};
won("pagehide",wipe);
function resetToSend(){
wipeSend();setSealed(false);if(location.pathname!=="/"||location.hash||location.search)history.pushState(null,"","/");
noteEl.value="";noteEl.rows=5;pi.value="";pi.type="password";pr.textContent="Show";
$("pass-row").hidden=true;pt.classList.remove("is-on","has-value");sa(pt,"expanded",false);setKdf(1);
st.p2p=st.autoP2p=false;if(ptg)ptg.checked=false;syncAdv();
ss.hidden=true;ss.replaceChildren();st.sealedWired=false;cs.hidden=false;if(st.mode==="offline")st.mode="burn";
err("");hideFb();renderChips();setMode(st.mode);setView("send");if(fine())noteEl.focus();
}
st.onNewDrop=resetToSend;
const goHome=()=>location.pathname!=="/"&&history.pushState(null,"","/"),fail=(i,e)=>{$(i).textContent=`Load failed: ${e.message}`;};
const clearOpen=()=>{st.openCleanup=st.openId=null;},toSend=()=>goRoom("send");
async function mountOpen(k,fn){setView("open");if(st.openId===k)return;dropOpen();st.openId=k;try{const c=await fn();if(st.openId===k)st.openCleanup=c;else c?.();}catch(e){if(st.openId===k)st.openId=null;fail("open-mount",e);}}
const openDrop=id=>mountOpen(id,async()=>(await om()).mountOpenView($("open-mount"),id,toSend,{onClear:clearOpen}));
const openP2p=id=>mountOpen("p:"+id,async()=>(await import("./p2p.js")).mountP2pReceiver($("open-mount"),id,()=>{dropOpen();toSend();}));
async function openHub(f=null){setView("open");if((st.openCleanup||st.openId)&&!f)return;goHome();dropOpen();try{await(await om()).mountOpenHub($("open-mount"),{openReceive,openP2p,initialFile:f,onNewDrop:toSend,setCleanup:(c,id="local")=>{st.openCleanup=c;st.openId=c?id:null;},onClear:clearOpen});}catch(e){fail("open-mount",e);}}
async function openReceive(id=null,fo=false){setView("receive");if(!id)goHome();try{const m=await import("./pq-drop.js");await(id?m.mountSendTo($("receive-mount"),id):m.mountReceiveHub($("receive-mount"),{focusOpen:fo}));}catch(e){fail("receive-mount",e);}}
async function openVerify(){setView("verify");goHome();if(!st.verifyLoaded){st.verifyLoaded=true;try{await(await ag()).mountAgentsConsole($("verify-mount"));}catch(e){st.verifyLoaded=false;fail("verify-mount",e);}}}
async function openMethod(){setView("method");goHome();if(!st.methodLoaded){st.methodLoaded=true;try{await(await gd()).mountMethodRoom($("method-mount"),{st,onOpenVerify:openVerify,onOpenLocal:openHub});}catch(e){st.methodLoaded=false;fail("method-mount",e);}}}
const goRoom=r=>{if(r==="send"){goHome();setView("send");if(!st.sealed&&fine())noteEl.focus();}else if(r===st.room&&location.pathname==="/")return;else if(r==="open")openHub();else if(r==="receive")openReceive();else if(r==="verify")openVerify();else if(r==="method")openMethod();};
on("brand-link","click",e=>{e.preventDefault();goRoom("send");});
for(const b of D.querySelectorAll("[data-room-tab]"))b.addEventListener("click",()=>goRoom(b.dataset.roomTab));
async function addFiles(l,ns=null){
if(busy)return;
loading++;try{
let tot=ENC.encode(noteEl.value).byteLength+st.files.reduce((a,f)=>a+fsz(f),0),arr=Array.from(l||[]);
for(let i=0;i<arr.length;i++){
const f=arr[i],tp=f.type||"application/octet-stream",ext=tp.startsWith("image/")?`.${tp.split("/")[1].replace(/[^a-z0-9]/gi,"")||"png"}`:".bin",nm=(ns&&ns[i])||f.name||`pasted-${Date.now()}${ext}`,sz=fsz(f),isB=typeof Blob!=="undefined"&&f instanceof Blob;
if(isB&&(sz>MAX||tot+sz+65536>MAX))st.files.push({name:nm,type:tp,size:sz,file:f,bytes:null});
else{const b=f.bytes instanceof Uint8Array?f.bytes:new Uint8Array(await f.arrayBuffer());st.files.push({name:nm,type:tp,size:b.byteLength,file:isB?f:null,bytes:b});}
tot+=sz;
}
renderChips();checkCap();
}catch(e){err(e.message);}finally{loading--;}
}
on("attach-btn","click",()=>$("file-picker").click());on("file-picker","change",async e=>{await addFiles(e.target.files);e.target.value="";});
noteEl.addEventListener("input",()=>{noteEl.rows=Math.min(10,Math.max(5,noteEl.value.split("\n").reduce((a,l)=>a+Math.max(1,Math.ceil((l.length||1)/50)),0)));checkCap();});
D.addEventListener("paste",async e=>{if(busy||!onPad()||!e.clipboardData)return;const cd=e.clipboardData,ls=cd.files?.length?[...cd.files]:[...(cd.items||[])].filter(x=>x.kind==="file").map(x=>x.getAsFile()).filter(Boolean);if(ls.length){e.preventDefault();await addFiles(ls);}});
const pad=$("scratchpad"),setDrag=v=>{pad.classList.toggle("is-drag",v);R.classList.toggle("is-win-drag",v);};
won("dragenter",e=>{if(onPad()&&e.dataTransfer?.types?.includes("Files")){e.preventDefault();st.drag++;setDrag(true);}});
won("dragover",e=>{if(onPad()&&(st.drag>0||e.dataTransfer?.types?.includes("Files")))e.preventDefault();});
won("dragleave",()=>{if(st.drag>0&&--st.drag===0){setDrag(false);checkCap();}});
won("drop",async e=>{
if(!st.drag&&st.room!=="send")return;e.preventDefault();st.drag=0;setDrag(false);if(!onPad())return;
if(busy)return;
const ens=[...(e.dataTransfer?.items||[])].map(x=>x.webkitGetAsEntry?.()).filter(Boolean);
if(ens.some(x=>x.isDirectory)){loading++;try{const {readEntry}=await flow(),r=[];for(const x of ens)r.push(...await readEntry(x));if(r.length)await addFiles(r.map(x=>x.f),r.map(x=>x.n));}catch(e){err(e.message);}finally{loading--;}return;}
if(e.dataTransfer?.files?.length)await addFiles(e.dataTransfer.files);
});
on("pass-toggle","click",()=>{const o=$("pass-row").hidden;$("pass-row").hidden=!o;pt.classList.toggle("is-on",o);sa(pt,"expanded",o);if(o){pi.focus();upEnt();}else{pi.value="";pi.type="password";pr.textContent="Show";}checkCap();});
on("pass-input","input",()=>{checkCap();upEnt();});on("pass-input","keydown",e=>{if(e.key==="Enter"&&!e.metaKey&&!e.ctrlKey){e.preventDefault();handleSeal();}});
on("pass-reveal","click",()=>{const s=pi.type==="password";pi.type=s?"text":"password";pr.textContent=s?"Hide":"Show";});
const wireDlg=$("wire-proof-dialog");on("wire-proof-close","click",()=>wireDlg.close());wireDlg?.addEventListener("click",e=>{e.target===wireDlg&&wireDlg.close();});wireDlg?.addEventListener("close",()=>{const r=wireDlg._ret;wireDlg._ret=null;r?.focus?.();});
async function handleSeal(fm=null){
if(busy||!onPad())return null;
if(loading){err("Still preparing files or keys. Try again shortly.");return null;}
loadV();err("");hideFb();const note=noteEl.value;if(!note.trim()&&!st.files.length){err("Write a note or attach a file first.");noteEl.focus();return null;}
const pass=pi.value,b=$("seal-btn"),ob=$("offline-seal-btn"),rm=fm||st.mode,p2p=rm==="p2p"||(!fm&&isP2p());
busy=b.disabled=cs.inert=true;if(ob)ob.disabled=true;
$("seal-btn-label").textContent=p2p?"Creating direct link...":rm==="offline"?"Saving offline file...":pass?"Locking with password...":st.signEnabled?"Signing & sealing...":"Sealing locally...";
try{
if(st.signEnabled&&!st.senderIdentity)throw Error("Prepare a signing key first.");
if(p2p){
if(st.signEnabled)throw Error("Direct transfer cannot include this signature. Choose a signed offline file instead.");
return await(await import("./p2p.js")).startP2pSender({$,st,note,pass,onNewDrop:resetToSend});}
for(const f of st.files)if(!(f.bytes instanceof Uint8Array)&&f.file)f.bytes=new Uint8Array(await f.file.arrayBuffer());
return await(await flow()).runSealFlow({$,st,note,pass,runMode:rm,showFb});
}catch(e){err(e.message||"Could not seal drop.");return null;}finally{busy=b.disabled=cs.inert=false;if(ob)ob.disabled=false;refreshLabel();}
}
on("seal-btn","click",()=>handleSeal());on("offline-seal-btn","click",()=>handleSeal("offline"));
D.addEventListener("keydown",e=>{
if(e.key==="Escape"&&burnMu&&!burnMu.hidden){closeMenu();burnTr?.focus();return;}
if((e.metaKey||e.ctrlKey)&&e.key==="Enter"&&onPad()){e.preventDefault();handleSeal();return;}
const t=e.target,ty=t&&(t.tagName==="INPUT"||t.tagName==="TEXTAREA"||t.tagName==="SELECT"||t.isContentEditable);
if(ty||e.metaKey||e.ctrlKey||e.altKey||D.querySelector("dialog[open]"))return;
if(e.key>="1"&&e.key<="5"){e.preventDefault();goRoom(RMS[Number(e.key)-1]);}
else if(t?.matches?.('[role="tab"]')&&(e.key==="ArrowLeft"||e.key==="ArrowRight")){const tl=t.closest?.('[role="tablist"]')||t.parentNode;const tabs=[...(tl?.querySelectorAll('[role="tab"]')||[])];if(tabs.length>1){e.preventDefault();const b=tabs[(tabs.indexOf(t)+(e.key==="ArrowRight"?1:-1)+tabs.length)%tabs.length];b.click();b.focus();}}
});
if(navigator.modelContext?.registerTool)ag().then(m=>m.registerWebMcp({$,st,noteEl,resetToSend,setMode,checkCap,handleSeal})).catch(()=>{});
window.launchQueue?.setConsumer?.(async lp=>{const h=lp?.files?.[0];if(h)try{await openHub(await h.getFile());}catch{}});
async function route(){
const p=location.pathname,ms=/^\/s\/([A-Za-z0-9_-]{12,64})\/?$/.exec(p),mt=/^\/to\/([A-Za-z0-9_-]{12,64})\/?$/.exec(p),mp=/^\/p\/([A-Za-z0-9_-]{12,64})\/?$/.exec(p);
if(ms){await openDrop(ms[1]);return;}
if(mt){await openReceive(mt[1]);return;}
if(mp){await openP2p(mp[1]);return;}
setView("send");setMode(st.mode);syncOn();if(location.search.includes("shared="))await(await flow()).consumeShared({$,st,noteEl,renderChips,checkCap});
}
won("popstate",route);route();
}
if(typeof document!=="undefined")init();