// brave.new v2.0.1 Swiss Optical Instrument Controller
const ENC=new TextEncoder(),MAX=50*1024*1024,MD=["burn","1h","24h","7d","offline"],RMS=["send","open","receive","files","verify","method"];
const fmt=n=>n<1024?`${n} B`:n<1048576?`${(n/1024).toFixed(1)} KB`:n<1073741824?`${(n/1048576).toFixed(2)} MB`:`${(n/1073741824).toFixed(2)} GB`;
const fsz=f=>typeof f.size==="number"?f.size:f.bytes instanceof Uint8Array?f.bytes.byteLength:0;
function init(){
const D=document,R=D.documentElement,$=i=>D.getElementById(i),on=(i,e,f)=>$(i)?.addEventListener(e,f),won=(e,f)=>addEventListener(e,f),sa=(e,k,v)=>e?.setAttribute("aria-"+k,""+v);
const tx=(i,v)=>{const e=$(i);if(e)e.textContent=v;},hd=(i,v)=>{const e=$(i);if(e)e.hidden=v;};
const flow=()=>import("./seal-flow.js"),ag=()=>import("./agents.js"),auth=()=>import("./safety-auth.js");
const noteEl=$("note-input"),burnTr=$("burn-trigger"),burnMu=$("burn-menu"),pi=$("pass-input"),pt=$("pass-toggle"),pr=$("pass-reveal"),ss=$("sealed-state"),cs=$("composer-state"),ptg=$("p2p-toggle"),sg=$("sign-toggle"),si=$("sign-info"),BL={burn:"Burns after 1 open","1h":"1 hour","24h":"24 hours","7d":"7 days",offline:"Offline file"};
const st={room:"send",mode:"burn",kdfProfile:1,dualCipher:true,signEnabled:false,senderIdentity:null,p2p:false,autoP2p:false,files:[],last:null,openCleanup:null,openId:null,recvKey:null,recvCtrl:null,filesCtrl:null,filesLoading:false,drag:0,verifyLoaded:false,methodLoaded:false,pwa:null,pwaReady:false,theme:"light",sealed:false};
let busy=false,loading=0,gen=0,sealAc=null,vc=0;
const onPad=()=>st.room==="send"&&ss.hidden,isP2p=()=>st.mode!=="offline"&&(st.p2p||st.autoP2p),fine=()=>globalThis.matchMedia?.("(pointer:fine)")?.matches;
const err=m=>{tx("send-error",m||"");hd("send-error",!m);},hideFb=()=>hd("fallback-box",true);
const showFb=(m,l)=>{tx("fallback-msg",m);tx("fallback-btn",l);$("fallback-btn").onclick=()=>handleSeal("offline");hd("fallback-box",false);};
const syncLock=()=>{const lk=busy||loading>0;for(const i of["seal-btn","offline-seal-btn"])if($(i))$(i).disabled=lk;if(!busy)tx("seal-btn-label",loading>0?"Preparing...":st.mode==="offline"?"Save offline .html":isP2p()?"Create direct link":"Seal & copy link");};
const withLoad=async f=>{const g=gen;loading++;syncLock();try{return await f();}finally{if(g===gen){loading=Math.max(0,loading-1);syncLock();}}};
const dropOpen=()=>{try{st.openCleanup?.();}catch{}st.openCleanup=st.openId=null;},dropRecv=()=>{try{st.recvCtrl?.dispose?.();}catch{}st.recvCtrl=st.recvKey=null;};
const loadV=()=>{if(vc)return;vc=1;const l=D.createElement("link");l.rel="stylesheet";l.href="/views.css";D.head.append(l);};setTimeout(loadV,0);
(typeof requestIdleCallback==="function"?requestIdleCallback:f=>setTimeout(f,700))(()=>{import("./wasm-accel.js").then(m=>m.initWasmAccel()).catch(()=>{});import("./bne2.js").catch(()=>{});flow().catch(()=>{});});
const syncMeta=()=>{const dk=st.theme==="dark"||st.sealed,mc=D.querySelector('meta[name="theme-color"]');if(mc)mc.content=dk?"#070707":"#ECECEA";const tb=$("theme-toggle");if(tb){sa(tb,"pressed",st.theme==="dark");sa(tb,"label",`Switch to ${st.theme==="dark"?"light":"dark"} room`);}};
const setTheme=t=>{st.theme=t==="dark"?"dark":"light";t==="dark"?R.dataset.theme="dark":delete R.dataset.theme;syncMeta();};
const setSealed=f=>{st.sealed=Boolean(f);st.sealed?R.dataset.sealed="true":delete R.dataset.sealed;hd("hero-copy",st.sealed);syncMeta();};
st.setSealed=f=>setSealed(f&&st.room==="send");
try{setTheme(sessionStorage.getItem("brave-theme")==="dark"?"dark":"light");}catch{setTheme("light");}
on("theme-toggle","click",()=>{const n=st.theme==="dark"?"light":"dark";setTheme(n);try{sessionStorage.setItem("brave-theme",n);}catch{}});
const sw=navigator.serviceWorker;if(sw){const hc=Boolean(sw.controller);let rl=0;sw.addEventListener("controllerchange",()=>{if(hc&&!rl&&!loading&&onPad()&&!noteEl.value&&!st.files.length&&!pi.value&&!st.signEnabled&&!busy&&!st.openCleanup&&!st.openId&&!st.recvCtrl&&!st.filesCtrl){rl=1;location.reload();}});sw.register("/sw.js").then(r=>r?.update?.().catch(()=>{})).catch(()=>{});sw.ready?.then(()=>{st.pwaReady=true;}).catch(()=>{});}
won("beforeinstallprompt",e=>{e.preventDefault();st.pwa=e;});won("appinstalled",()=>{st.pwa=null;});
const syncOn=()=>{if(navigator.onLine===false&&st.mode!=="offline"&&ss.hidden)setMode("offline");};
won("offline",syncOn);won("online",syncOn);
const setView=v=>{loadV();st.room=v;R.dataset.room=v;setSealed(v==="send"&&!ss.hidden);for(const k of RMS)hd(`view-${k}`,k!==v);for(const b of D.querySelectorAll("[role='tab'][data-room-tab]")){const a=b.dataset.roomTab===v;b.classList.toggle("is-on",a);sa(b,"selected",a);}syncMeta();};
const smn=()=>D.querySelector(".stage-main"),closeMenu=()=>{if(burnMu&&!burnMu.hidden){burnMu.hidden=true;burnMu.classList.remove("is-up");smn()?.classList?.remove("has-open-menu");sa(burnTr,"expanded",false);}};
const menuOpts=()=>[...(burnMu?.querySelectorAll(".burn-opt")||[])];
const openMenu=idx=>{if(!burnMu)return;burnMu.hidden=false;smn()?.classList?.add("has-open-menu");sa(burnTr,"expanded",true);const r=burnTr?.getBoundingClientRect?.();if(r&&typeof innerHeight==="number"){const b=innerHeight-(innerWidth<=640?96:48)-r.bottom;burnMu.classList.toggle("is-up",b<(burnMu.offsetHeight||152)&&r.top>b);}const os=menuOpts();os[typeof idx==="number"?idx:Math.max(0,os.findIndex(o=>o.classList.contains("is-on")))]?.focus();};
const setMode=m=>{if(!MD.includes(m))return;st.mode=m;tx("burn-label",BL[m]||BL.burn);if(burnTr)burnTr.dataset.braveMode=m;for(const o of menuOpts()){const a=o.dataset.mode===m;o.classList.toggle("is-on",a);sa(o,"selected",a);}checkCap();};
on("burn-trigger","click",e=>{e.stopPropagation();burnMu.hidden?openMenu():closeMenu();});
on("burn-trigger","keydown",e=>{if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();openMenu(e.key==="ArrowUp"?menuOpts().length-1:undefined);}});
on("burn-menu","click",e=>{const o=e.target.closest(".burn-opt");if(o?.dataset.mode){setMode(o.dataset.mode);closeMenu();burnTr?.focus();}});
on("burn-menu","keydown",e=>{const os=menuOpts(),i=os.indexOf(D.activeElement),k=e.key;if(k==="Escape"){e.preventDefault();closeMenu();burnTr?.focus();}else if(k==="ArrowDown"||k==="ArrowUp"||k==="Home"||k==="End"){e.preventDefault();os[k==="Home"?0:k==="End"?os.length-1:(i+(k==="ArrowDown"?1:-1)+os.length)%os.length]?.focus();}});
D.addEventListener("click",e=>{if(burnMu&&!burnMu.hidden&&!e.target.closest(".burn-select-wrap"))closeMenu();});
const syncAdv=()=>{const p=isP2p();if(ptg)ptg.disabled=st.signEnabled;if(sg)sg.disabled=p&&!st.signEnabled;$("adv-toggle")?.classList.toggle("has-value",st.signEnabled||st.p2p);};
function upEnt(){const p=pi.value,mx=st.kdfProfile===2,b="Slows down automated password guessing.";if(!p){tx("pass-entropy",mx?b+" Best on desktop.":b);return;}auth().then(m=>tx("pass-entropy",`${m.estimatePassphraseEntropy(p).label} password · ${mx?"Maximum (best on desktop)":"Standard"}`)).catch(()=>{});}
const setKdf=p=>{st.kdfProfile=p===2?2:1;for(const[i,v]of[["kdf-64",1],["kdf-256",2]]){$(i)?.classList.toggle("is-on",st.kdfProfile===v);sa($(i),"checked",st.kdfProfile===v);}upEnt();};
on("kdf-64","click",()=>setKdf(1));on("kdf-256","click",()=>setKdf(2));
on("pass-gen","click",()=>flow().then(m=>m.generatePassInput($,()=>{checkCap();upEnt();})));
const ensureSigner=(r=false)=>withLoad(async()=>{const g=gen;await(await flow()).prepareSenderKey(st,$,{rotate:r,isStale:()=>g!==gen});});
on("adv-toggle","click",()=>{const o=$("adv-row").hidden;hd("adv-row",!o);$("adv-toggle").classList.toggle("is-on",o);sa($("adv-toggle"),"expanded",o);});
on("sign-toggle","change",async e=>{st.signEnabled=e.target.checked;if(st.signEnabled){st.p2p=false;if(ptg)ptg.checked=false;}checkCap();if(st.signEnabled){try{await ensureSigner(false);}catch(ex){e.target.checked=st.signEnabled=false;checkCap();err(ex.message);}}else si.hidden=true;});
on("p2p-toggle","change",e=>{st.p2p=e.target.checked;if(st.p2p){st.signEnabled=false;if(sg)sg.checked=false;si.hidden=true;}checkCap();});
on("sign-rotate","click",()=>ensureSigner(true).catch(ex=>err(ex.message)));
function checkCap(){
const nf=st.files.length,tot=ENC.encode(noteEl.value).byteLength+st.files.reduce((a,f)=>a+fsz(f),0),hp=pi.value.length>0;
pt.classList.toggle("has-value",hp);tx("pass-lbl",hp?"Passphrase set":"Passphrase");
hd("pass-clear",!hp);hd("pass-rm-inline",!hp||!$("pass-row").hidden);
tx("size-meter",tot?`${fmt(tot)}${nf?` · ${nf} file${nf>1?"s":""}`:""}`:"");
st.autoP2p=st.mode!=="offline"&&tot>MAX;
const p=isP2p(),px=hp?" Password required.":"",a="Anyone with the full link can open it",k=" Keep your original.";
syncAdv();
hd("p2p-caption",!p);if(p)tx("p2p-caption",(st.signEnabled?"Direct transfer does not support signatures. Save offline instead.":(st.autoP2p?"Over 50 MB: switched to direct transfer. ":"")+"Keep this tab open until delivery finishes. No signatures."));
tx("send-decision",st.mode==="offline"?`Saved on your device as .html. Nothing is uploaded.${hp?px:" Keep the unlock code separate."}`:p?`Streams directly between browsers; encrypted pairing only. Keep this tab open.${px}`:st.mode==="burn"?`${a}. One download attempt.${k}${px}`:`${a} (${BL[st.mode]}, up to 50 downloads).${k}${px}`);
tx("seam-dest","Encrypted in browser · "+(st.mode==="offline"?"Local .html only":p?"Direct transfer":`Hosted (${st.mode==="burn"?"1 open":BL[st.mode]})`));
syncLock();hideFb();
}
const wipeSend=()=>{st.senderCleanup?.();st.senderCleanup=null;st.files.forEach(f=>{if(f.bytes instanceof Uint8Array)f.bytes.fill(0);f.file=null;});st.files=[];if(st.last){for(const k of["ciphertext","keyBytes","rawPlain"])st.last[k]?.fill(0);st.last=null;}};
const closeDlgs=()=>{for(const i of["wire-proof-dialog","qr-dialog","about-dialog"])if($(i)?.open)try{$(i).close();}catch{}tx("wire-proof-body","");tx("qr-dialog-svg","");};
function resetToSend(o={}){
gen++;try{sealAc?.abort();}catch{}sealAc=null;busy=cs.inert=false;loading=0;
wipeSend();closeDlgs();closeMenu();setSealed(false);if(location.pathname!=="/"||location.hash||location.search)history.pushState(null,"","/");
noteEl.value="";noteEl.rows=5;pi.value="";pi.type="password";pr.textContent="Show";
hd("pass-row",true);pt.classList.remove("is-on","has-value");sa(pt,"expanded",false);setKdf(1);
st.p2p=st.autoP2p=false;if(ptg)ptg.checked=false;
if(!o.keepSign){st.signEnabled=false;st.senderIdentity=null;if(sg)sg.checked=false;if(si)si.hidden=true;tx("sign-words","");}
syncAdv();ss.hidden=true;ss.replaceChildren();st.sealedWired=false;cs.hidden=false;if(!o.keepMode&&st.mode==="offline")st.mode="burn";
err("");hideFb();tx("file-chips","");hd("file-chips",true);setMode(st.mode);setView("send");if(fine())noteEl.focus();
}
function disposeAll(){dropOpen();dropRecv();try{st.filesCtrl?.dispose?.();}catch{}st.filesCtrl=null;$("open-mount")?.replaceChildren();$("receive-mount")?.replaceChildren();$("files-mount")?.replaceChildren();st.mode="burn";resetToSend();}
won("pagehide",disposeAll);st.onNewDrop=()=>resetToSend({keepSign:true});
const goHome=()=>location.pathname!=="/"&&history.pushState(null,"","/"),clearOpen=()=>{st.openCleanup=st.openId=null;},toSend=()=>goRoom("send"),reopenHub=()=>{dropOpen();ldR("open");};
const ldR=(k,x={})=>{setView(k==="drop"||k==="p2p"?"open":k);const g=gen;return flow().then(m=>m.loadRoomView(k,{$,st,setView,goHome,dropOpen,dropRecv,clearOpen,toSend,reopenHub,openReceive:(id=null,fo=false,fs=false)=>ldR("receive",{id,focusOpen:fo,focusSend:fs}),openP2p:id=>ldR("p2p",{id}),openVerify:()=>ldR("verify"),openHub:(f=null)=>ldR("open",{file:f}),openFiles:(o={})=>ldR("files",o),isStale:()=>g!==gen,...x}));};
const goRoom=r=>{if(r==="send"){goHome();setView("send");if(!st.sealed&&fine())noteEl.focus();}else if(r===st.room&&location.pathname==="/")return;else ldR(r);};
on("brand-link","click",e=>{e.preventDefault();goRoom("send");});
on("send-to-addr-btn","click",()=>ldR("receive",{focusSend:true}));
for(const b of D.querySelectorAll("[data-room-tab]"))b.addEventListener("click",()=>goRoom(b.dataset.roomTab));
const drawChips=m=>m.renderFileChips($,st,{isLocked:()=>busy||loading>0,onChange:checkCap});
const addFiles=(l,ns=null)=>(busy||!l?.length)?Promise.resolve():withLoad(async()=>{
const g=gen;try{
const m=await flow(),tot=ENC.encode(noteEl.value).byteLength+st.files.reduce((a,f)=>a+fsz(f),0),batch=await m.readFileBatch(l,ns,tot,MAX);
if(g!==gen){batch.forEach(x=>x.bytes?.fill(0));return;}
st.files.push(...batch);err("");drawChips(m);checkCap();
}catch(e){if(g===gen){err(e?.message||"Could not read files.");flow().then(drawChips).catch(()=>{});checkCap();}}
});
on("attach-btn","click",()=>$("file-picker").click());on("file-picker","change",async e=>{await addFiles(e.target.files);e.target.value="";});
noteEl.addEventListener("input",()=>{noteEl.rows=Math.min(10,Math.max(5,noteEl.value.split("\n").reduce((a,l)=>a+Math.max(1,Math.ceil((l.length||1)/50)),0)));checkCap();});
D.addEventListener("paste",async e=>{if(busy||!onPad()||!e.clipboardData)return;const cd=e.clipboardData,ls=cd.files?.length?[...cd.files]:[...(cd.items||[])].filter(x=>x.kind==="file").map(x=>x.getAsFile()).filter(Boolean);if(ls.length){e.preventDefault();await addFiles(ls);}});
const pad=$("scratchpad"),setDrag=v=>{pad.classList.toggle("is-drag",v);R.classList.toggle("is-win-drag",v);};
won("dragenter",e=>{if(onPad()&&e.dataTransfer?.types?.includes("Files")){e.preventDefault();st.drag++;setDrag(true);}});
won("dragover",e=>{if(onPad()&&(st.drag>0||e.dataTransfer?.types?.includes("Files")))e.preventDefault();});
won("dragleave",()=>{if(st.drag>0&&--st.drag===0){setDrag(false);checkCap();}});
won("drop",async e=>{if(!st.drag&&st.room!=="send")return;e.preventDefault();st.drag=0;setDrag(false);if(!onPad()||busy)return;await withLoad(async()=>{const g=gen;try{const r=await(await flow()).readDroppedItems(e.dataTransfer);if(g===gen&&r.files.length)await addFiles(r.files,r.names);}catch(ex){if(g===gen)err(ex?.message||"Could not read drop.");}});});
const clearPass=()=>{pi.value="";pi.type="password";pr.textContent="Show";upEnt();checkCap();};
on("pass-clear","click",clearPass);on("pass-rm-inline","click",clearPass);
on("pass-toggle","click",()=>{const o=$("pass-row").hidden;hd("pass-row",!o);pt.classList.toggle("is-on",o);sa(pt,"expanded",o);if(o){pi.focus();upEnt();}else{pi.type="password";pr.textContent="Show";}checkCap();});
on("pass-input","input",()=>{checkCap();upEnt();});on("pass-input","keydown",e=>{if(e.key==="Enter"&&!e.metaKey&&!e.ctrlKey){e.preventDefault();handleSeal();}});
on("pass-reveal","click",()=>{const s=pi.type==="password";pi.type=s?"text":"password";pr.textContent=s?"Hide":"Show";});
const wireDlg=$("wire-proof-dialog");on("wire-proof-close","click",()=>wireDlg.close());wireDlg?.addEventListener("click",e=>{e.target===wireDlg&&wireDlg.close();});wireDlg?.addEventListener("close",()=>{const r=wireDlg._ret;wireDlg._ret=null;r?.focus?.();});
on("about-btn","click",()=>{loadV();flow().then(m=>m.openAboutDialog($)).catch(()=>{});});
async function handleSeal(fm=null){
if(busy||!onPad())return{ok:false,error:"Busy."};
if(loading){const m="Still reading files or keys. Try again in a moment.";err(m);return{ok:false,error:m};}
loadV();err("");hideFb();const note=noteEl.value;if(!note.trim()&&!st.files.length){const m="Write a note or attach a file first.";err(m);noteEl.focus();return{ok:false,error:m};}
const g=gen,isStale=()=>g!==gen,pass=pi.value,rm=fm||st.mode,p2p=rm==="p2p"||(!fm&&isP2p());
sealAc=typeof AbortController==="function"?new AbortController():null;
busy=cs.inert=true;syncLock();
tx("seal-btn-label",p2p?"Creating direct link...":rm==="offline"?"Saving offline file...":pass?"Locking with password...":st.signEnabled?"Signing & sealing...":"Sealing locally...");
try{return await(await flow()).executeSeal({$,st,note,pass,runMode:rm,p2p,showFb,onNewDrop:st.onNewDrop,signal:sealAc?.signal||null,isStale});}
catch(e){const m=e?.message||"Could not seal drop.";if(!isStale())err(m);return{ok:false,error:m};}finally{if(g===gen){sealAc=null;busy=cs.inert=false;syncLock();}}
}
on("seal-btn","click",()=>handleSeal());on("offline-seal-btn","click",()=>handleSeal("offline"));
D.addEventListener("keydown",e=>{
if(e.key==="Escape"&&burnMu&&!burnMu.hidden){closeMenu();burnTr?.focus();return;}
if((e.metaKey||e.ctrlKey)&&e.key==="Enter"&&onPad()){e.preventDefault();handleSeal();return;}
const t=e.target,ty=t&&(t.tagName==="INPUT"||t.tagName==="TEXTAREA"||t.tagName==="SELECT"||t.isContentEditable);
if(ty||e.metaKey||e.ctrlKey||e.altKey||D.querySelector("dialog[open]"))return;
if(e.key>="1"&&e.key<="6"){e.preventDefault();goRoom(RMS[Number(e.key)-1]);}
else if(t?.matches?.('[role="tab"]')&&(e.key==="ArrowLeft"||e.key==="ArrowRight")){const tabs=[...((t.closest?.('[role="tablist"]')||t.parentNode)?.querySelectorAll('[role="tab"]')||[])];if(tabs.length>1){e.preventDefault();const b=tabs[(tabs.indexOf(t)+(e.key==="ArrowRight"?1:-1)+tabs.length)%tabs.length];b.click();b.focus();}}
});
if(navigator.modelContext?.registerTool)ag().then(m=>m.registerWebMcp({$,st,noteEl,resetToSend,disposeAll,setMode,checkCap,handleSeal})).catch(()=>{});
window.launchQueue?.setConsumer?.(async lp=>{const h=lp?.files?.[0];if(h)try{const f=await h.getFile();if(/\.bravefs$/i.test(f.name))await ldR("files",{archiveFile:f});else await ldR("open",{file:f});}catch{}});
async function route(){
const p=location.pathname,ms=/^\/s\/([A-Za-z0-9_-]{12,64})\/?$/.exec(p),mt=/^\/to\/([A-Za-z0-9_-]{12,64})\/?$/.exec(p),mp=/^\/p\/([A-Za-z0-9_-]{12,64})\/?$/.exec(p);
if(ms){await ldR("drop",{id:ms[1]});return;}
if(mt){await ldR("receive",{id:mt[1]});return;}
if(mp){await ldR("p2p",{id:mp[1]});return;}
setView("send");setMode(st.mode);syncOn();if(location.search.includes("shared="))await(await flow()).consumeShared({$,st,noteEl,renderChips:()=>flow().then(drawChips),checkCap,err});
}
won("popstate",route);route();
}
if(typeof document!=="undefined")init();
