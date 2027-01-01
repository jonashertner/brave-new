// Run from the repository root under Node 26:
// node --permission --allow-fs-read=. worker/test/receive-recovery.test.mjs
// This is an in-process integration test, not browser or production evidence.
// No domain resolution, actual file downloads or system clipboard access.
import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import worker, { VaultBlobDO, VaultDropBoxDO, VaultQuotaDO } from "../src/index.ts";
import { mountSendTo, mountReceiveHub, decryptPivaultContainer } from "../../site/pq-drop.js";
import { mountOpenView } from "../../site/open.js";
import { initWasmAccel } from "../../site/wasm-accel.js";
import { packEnvelope, sealSymmetric, base64UrlEncode, encodeUnlockCode } from "../../site/bne2.js";

await initWasmAccel();

function createMockEnv() {
  // Sequential integration only. The Worker suite covers transactional races.
  const objects = new Map();
  const env = {
    VAULT_BLOBS: {
      async put(key, bytes) { objects.set(key, new Blob([bytes])); },
      async get(key) {
        const value = objects.get(key);
        return value ? { size: value.size, body: value.stream() } : null;
      },
      async delete(key) { objects.delete(key); },
    },
  };
  function namespace(DO) {
    const instances = new Map();
    return {
      idFromName: key => key,
      get(key) {
        if (!instances.has(key)) {
          const map = new Map();
          const storage = {
            async get(k) { return structuredClone(map.get(k)); },
            async put(k, value) { map.set(k, structuredClone(value)); },
            async delete(k) { return map.delete(k); },
            async deleteAll() { map.clear(); },
            async setAlarm() {},
            async deleteAlarm() {},
            async transaction(fn) { return fn(this); },
          };
          instances.set(key, new DO({ storage }, env));
        }
        return { fetch: (url, opts) => instances.get(key).fetch(new Request(url, opts)) };
      },
    };
  }
  env.VAULT_BLOB_DO = namespace(VaultBlobDO);
  env.VAULT_DROPBOX_DO = namespace(VaultDropBoxDO);
  env.VAULT_QUOTA_DO = namespace(VaultQuotaDO);
  const pending = [];
  return { env, ctx: { waitUntil(p) { pending.push(p); } }, flush: () => Promise.all(pending) };
}

const downloads = new Map();
const store = new Map();
const { env, ctx, flush } = createMockEnv();
const loc = new URL('https://example.invalid/');

class TestNode {
  constructor(tag = "div") {
    this.tag = tag;
    this.children = [];
    this.value = "";
    this.handlers = {};
    this.classList = { toggle() {}, add() {}, remove() {} };
  }
  append(...children) { this.children.push(...children); }
  appendChild(e) { this.append(e); }
  remove() {}
  querySelectorAll(tag) { return this.all.filter(e => e.tag === tag); }
  set textContent(t) { this.children = []; this.content = t; }
  get textContent() { return this.content || ""; }
  get all() { return [this, ...this.children.filter(n => n instanceof TestNode).flatMap(n => n.all)]; }
  setAttribute(k,v) { this[k] = k === "hidden" ? true : v; }
  addEventListener(k,f) { this.handlers[k] = f; }
  removeEventListener(k) { delete this.handlers[k]; }
  focus() {}
  select() {}
  async click() {
    if (this.tag === "a") {
      downloads.set(this.download, resolveObjectURL(this.href));
      return;
    }
    return this.handlers.click?.({ stopPropagation() {}, preventDefault() {} });
  }
  byName(text) {
    const result = this.all.find(e => e.textContent === text);
    assert.ok(result, "Missing " + text);
    return result;
  }
}

Object.defineProperty(globalThis, "navigator", { value: { onLine: true } });
Object.defineProperty(globalThis, "localStorage", { value: {
  setItem: (k, v) => store.set(k, v),
  getItem: k => store.get(k),
  removeItem: k => store.delete(k),
  key: i => Array.from(store.keys())[i],
  get length() { return store.size; },
} });
Object.assign(globalThis, {
  location: loc,
  history: { replaceState(a,b,url) { loc.href = new URL(url,loc.origin).href; } },
  window: new TestNode(),
  document: { createElement: t => new TestNode(t), body: new TestNode() },
});

const calls = [];
let fail = 0;
globalThis.fetch = async (path, opts={}) => {
  const req = new Request(new URL(path,loc.origin),opts);
  assert.equal(new URL(req.url).origin, loc.origin);
  calls.push([req.method, new URL(req.url).pathname]);
  if (fail) {
    const f = fail;
    fail = 0;
    if (f === "off") throw Error("Offline");
    return Response.json({ error: "try again" }, { status: f });
  }
  return worker.fetch(req,env,ctx);
};
const recv=new TestNode();await mountReceiveHub(recv);
await recv.byName('Create receiving link').click();
const receiver=recv.all.find(e=>e.value.includes('/to/'))?.value;
if(!receiver)throw Error('Missing receive URL '+JSON.stringify(recv.all.filter(e=>e.role==='alert').map(e=>e.textContent)));
const recvUrl=new URL(receiver);
assert.match(recvUrl.hash,/^#v\.[A-Za-z0-9_-]{43}$/);
const pkId=recvUrl.pathname.split('/').pop();
const count=async()=>Number((await fetch('/api/v1/pubkeys/'+pkId)).headers.get('X-Brave-Prekeys-Remaining'));
await recv.byName('Download private key').click();
const baseSec=new Uint8Array(await [...downloads.values()][0].arrayBuffer());
const n0=await count();loc.href=recvUrl.href;const sender=new TestNode();await mountSendTo(sender,pkId);
const claims = () => calls.filter(([,p])=>p.endsWith('/claim')).length;
const uploads = () => calls.filter(([m,p])=>m==='POST' && p==='/api/v1/blobs').length;
const openBtn=m=>m.all.find(e=>e['data-brave-action']==='break-seal');
const alert=m=>m.all.find(e=>e.role==='alert'&&!e.hidden)?.textContent;
const rendered=m=>m.all.find(e=>e.tag==='pre')?.textContent;
const keyFile=m=>m.all.find(e=>e.type==='file');
const codeField=m=>m.all.find(e=>e['aria-label']==='Separate unlock code');
const passField=m=>m.all.find(e=>e['data-brave-input']==='open-passphrase');
const setFile=async(m,f)=>{const inp=keyFile(m);inp.files=[f];await inp.handlers.change()};
const primary=new File([baseSec],"sample.sec");
const open=async url=>{
  const m=new TestNode();
  loc.href=url.href;
  const dispose=await mountOpenView(m,url.pathname.split('/').pop(),()=>{});
  assert.equal(loc.hash,''); return {m,dispose};
};
const seal=async(m,note)=>{
  m.all.find(e=>e.tag==='textarea').value=note;
  await m.byName('Seal & copy link').click();
  assert.equal(alert(m),undefined);
  return new URL(m.all.find(e=>e.value.includes('/s/')).value);
};
const newSym=async({note,passphrase='',kind='auto'})=>{
  const sealed=await sealSymmetric(packEnvelope({note}),{passphrase});
  const res=await fetch('/api/v1/blobs',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:sealed.ciphertext});
  assert.equal(res.status,201);
  const ret=await res.json();const url=new URL('/s/'+ret.id,loc.origin);
  if(kind!=='bare')url.hash=(kind==='auto'?(passphrase?'p':'k'):kind)+'.'+base64UrlEncode(sealed.keyBytes);
  return {url,code:encodeUnlockCode(sealed.keyBytes)};
};
assert.equal(n0,32);assert.equal(await count(),n0);
console.log('PASS A recipient visit left the prekey pool intact.');
sender.all.find(e=>e.tag==='textarea').value='offline note';
await sender.byName('Save file').click();await sender.byName('Save offline file').click();
const offline=new Uint8Array(await [...downloads.values()].at(-1).arrayBuffer());
assert.equal((await decryptPivaultContainer(offline,{secFileBytes:baseSec})).note,'offline note');
assert.equal(await count(),n0);
await recv.byName('Recovery sheet').click();
const sheet=await [...downloads.values()].at(-1).text();
const paper=sheet.match(/Private recovery key \(keep strictly private\)<\/div><div class="mono">([^<]+)/)[1];
assert.equal((await decryptPivaultContainer(offline,{paperKeyText:paper})).note,'offline note');
console.log('PASS Saved .pivault opened with the primary .sec and recovery sheet.');
await recv.byName('One-time keys backup').click();
const backup=new File([[...downloads.values()].at(-1)],'sample.json');
await sender.byName('1 open').click();
const before=uploads();fail=503;await sender.byName('Seal & copy link').click();
assert.equal(uploads(),before);assert.match(alert(sender),/retrieve a one-time key/i);
console.log('PASS No upload after a temporary one-time key error.');
const a=await seal(sender,'demo 2');const b=await seal(sender,'demo 3');
assert.notEqual(a.pathname,b.pathname);assert.notEqual(a.hash,b.hash);
assert.match(a.hash,/^#pq\./);assert.match(b.hash,/^#pq\./);assert.equal(await count(),30);
for(const [url,expected] of [[a,'demo 2'],[b,'demo 3']]){
 const {m,dispose}=await open(url); await openBtn(m).click();assert.equal(rendered(m),expected);dispose();
 const gone=await open(url);gone.m.byName('This drop is no longer available.');gone.dispose();
}
console.log('PASS Two sends in one tab used different one-time keys. Both opened exactly once.');
const other=await seal(sender,'recovery');
store.clear();
{
 const {m,dispose}=await open(other);const n=claims();
 await openBtn(m).click();assert.equal(claims(),n);assert.match(alert(m),/backup/i);
 await setFile(m,backup);await openBtn(m).click();assert.equal(rendered(m),'recovery');dispose();
}
console.log('PASS Missing prekey backup blocked the claim. Importing the backup worked.');
const timed=new TestNode();await mountSendTo(timed,pkId);await timed.byName('24 hours').click();
const t=await seal(timed,'timed');assert.equal(t.hash,'#pq');
for(let i=0;i<2;i++){
 const {m,dispose}=await open(t); const n=claims();
 await openBtn(m).click();assert.equal(claims(),n);assert.match(alert(m),/private key/i);
 await setFile(m,primary);await openBtn(m).click();assert.equal(rendered(m),'timed');dispose();
}
assert.equal((await (await fetch('/api/v1/blobs/'+t.pathname.split('/').pop()+'/meta')).json()).remainingDownloads,48);
console.log('PASS Timed drop required its primary key before claim. Two opens, 48 reads left.');
for(const failure of ['off',429,503]){
 const {url}=await newSym({note:'retry'});fail=failure;const n=calls.length;
 const {m,dispose}=await open(url);await m.byName('Try again').click();
 assert.equal(calls.length-n,2);await openBtn(m).click();assert.equal(rendered(m),'retry');dispose();
}
console.log('PASS Metadata recovery after offline, 429 and 503 retained the fragment in this tab.');
{
 const {url}=await newSym({note:'claim'});const {m,dispose}=await open(url);
 for(const failure of [429,503]){fail=failure;await openBtn(m).click();assert.ok(alert(m));assert.ok(openBtn(m))}
 await openBtn(m).click();assert.equal(rendered(m),'claim');dispose();
}
console.log('PASS Claim 429 and 503 did not report permanent erasure. Manual retry worked.');
for(const passphrase of ['','demo only']){
 const {url,code}=await newSym({note:'split delivery',passphrase,kind:'bare'});const {m,dispose}=await open(url);
 const n=claims();await openBtn(m).click();assert.equal(claims(),n);
 codeField(m).value=code;passField(m).value=passphrase;
 const task=openBtn(m).click();passField(m).handlers.keydown({key:'Enter',preventDefault(){}});await task;
 assert.equal(claims(),n+1);assert.equal(rendered(m),'split delivery');dispose();
}
console.log('PASS Separate code with and without passphrase. Empty code blocked. Overlapping Enter issued one claim.');
for(const kind of ['k','p']){
 const {url}=await newSym({note:'with password',passphrase:'demo only',kind});
 const {m,dispose}=await open(url);const n=claims();
 await openBtn(m).click();assert.equal(claims(),n+(kind==='k'?1:0));assert.match(alert(m),/passphrase/i);
 passField(m).value='demo only';await openBtn(m).click();assert.equal(rendered(m),'with password');
 assert.equal(claims(),n+1);dispose();
}
console.log('PASS Both a reassembled #k fragment and a #p fragment with a passphrase can open. No repeated burn.');
await flush();
