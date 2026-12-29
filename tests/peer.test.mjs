// Standalone regression harness. No network, shared clipboard or browser.
import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { startP2pSender, mountP2pReceiver } from '../site/p2p.js';
import { generateSenderIdentity, signEnvelopeAuth } from '../site/safety-auth.js';

class E extends EventTarget {
  attrs = {};
  nodes = [];
  label = '';
  classList = { toggle() {}, add() {}, remove() {} };
  setAttribute(k, v) { this.attrs[k] = v; }
  append(...cs) { this.nodes.push(...cs); }
  set textContent(t) { this.label = t; this.nodes = []; }
  get textContent() { return this.label + this.nodes.map(x=>x.textContent || x).join(' '); }
  find(label) { if (this.label === label) return this; for (const n of this.nodes) {const m = n.find?.(label);if(m)return m;} }
  click(){ this.dispatchEvent(new Event('click')); }
}

const timeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...args) => timeout(fn, ms === 1200 ? 15 : ms === 15000 ? 200 : ms,...args);
globalThis.document = {createElement:()=>new E(),createElementNS:()=>new E()};
globalThis.window = new EventTarget();
globalThis.history = {replaceState(){ location.hash = ''; }};
globalThis.location = {origin:'https://example.invalid',pathname:'/'};
let peer, channel, delivery, offer, answer, count, controls, reqs;
class Channel extends EventTarget {
  readyState = 'connecting';
  bufferedAmount = 0;
  receive(data) {this.dispatchEvent(Object.assign(new Event('message'),{data}));}
  send(data){
    assert.equal(this.readyState,'open');
    if(this === channel) {
      queueMicrotask(()=>this.remote.receive(data));
    } else {
      controls.push(data[0]);
      if(data[0] === 3){
        if(delivery === 'noAck') return;
        if(delivery === 'close') return this.close();
        if(delivery === 'cancel') return this.remote.receive(Uint8Array.of(4));
        if(delivery === 'error') return this.remote.dispatchEvent(new Event('error'));
      }
      queueMicrotask(()=>this.remote.receive(data));
    }
  }
  close(){
    if(this.readyState === 'closed') return;
    this.readyState = 'closed';
    queueMicrotask(()=>this.dispatchEvent(new Event('close')));
    this.remote?.close();
  }
}
class Peer extends EventTarget {
  iceGatheringState = 'complete';
  constructor(){ super(); count++; }
  createDataChannel(){return channel = new Channel();}
  createOffer(){return {type:'offer',sdp:'test offer'};}
  createAnswer(){return {type:'answer',sdp:'test answer'};}
  setLocalDescription(s){this.localDescription = s;}
  setRemoteDescription(s){
    if(s.type==='offer') {peer = this;return;}
    channel.remote = new Channel();
    channel.remote.remote = channel;
    peer.dispatchEvent(Object.assign(new Event('datachannel'),{channel:channel.remote}));
    channel.readyState = channel.remote.readyState = 'open';
    queueMicrotask(()=>channel.dispatchEvent(new Event('open')));
  }
  close(){}
}
globalThis.RTCPeerConnection = Peer;
globalThis.fetch = async (url, opt) => {
  reqs++;
  if(url === '/api/v1/p2p') {
    offer = opt.body;
    return Response.json({id:'example_room_id',token:'dummy'});
  }
  if(url.endsWith('/offer')) return new Response(offer);
  if(url.endsWith('/answer')){
    if(opt.method === 'POST'){ answer = opt.body; return Response.json({ok:true}); }
    return answer ? new Response(answer) : new Response(null,{status:204});
  }
  if(opt.method === 'DELETE') return Response.json({ok:true});
  throw new Error('No network allowed');
};
async function until(ok){
  for(let i=0;i<2000;i++){if(ok())return;await wait(5);}
  throw new Error('test timed out');
}
async function flow(mode, signed=false) {
  offer = answer = null;
  controls = [];
  delivery = mode;
  const dom = {}, $ = k=>dom[k] ||= new E();
  const files = [
    {name:'examples/a.txt',type:'text/plain',bytes:new Uint8Array([0,2,7])},
    {name:'.notes.html',type:'text/html',bytes:new Uint8Array([3])},
    {name:'empty',bytes:new Uint8Array(0)},
    {name:'binary',bytes:new Uint8Array(65537)},
  ];
  const note = 'Übung';
  const st = {files,signEnabled:signed};
  const authMeta = signed ? await signEnvelopeAuth({note,files},await generateSenderIdentity()) : null;
  const sent = await startP2pSender({$,st,note,authMeta});
  const receipt = $('sealed-state');
  location.hash = new URL(sent.url).hash;
  const mount = new E();
  const cleanup = await mountP2pReceiver(mount,sent.id,()=>{});
  mount.find('Connect & receive').click();
  await until(()=>/Verified & complete|Transfer interrupted|Cancelled by receiver/.test(receipt.textContent));
  if(mode==='ok'){
    assert.match(receipt.textContent,/Verified & complete/);
    assert.match(mount.textContent,/Received directly/);
    assert.match(mount.textContent,/a.txt/);
    assert.match(mount.textContent,/Übung/);
    if(signed) assert.match(mount.textContent,/Verified Ed25519 sender/);
    assert.deepEqual(controls, [2,3]);
  } else {
    await wait(230);
    assert.doesNotMatch(receipt.textContent,/Verified & complete|Delivered directly/);
    if(mode==='noAck') assert.match(receipt.textContent,/Delivery unconfirmed/);
  }
  cleanup();
  st.senderCleanup();
}

for (const mode of ['ok','noAck','close','error','cancel']) test('sender acknowledgement: '+mode,()=>flow(mode));
test('preserve signed MIME and filename across legitimate file transfer',()=>flow('ok',true));
test('preflight rejects overlong note, missing signature, oversized signed batch and overlong manifest before any signaling',async()=>{
  reqs=count=0;
  const st={files:[]};
  await assert.rejects(startP2pSender({st,note:'a'.repeat(65536)}),/limit/);
  st.signEnabled=true;
  await assert.rejects(startP2pSender({st,note:'a'}),/cannot sign/);
  const identity=await generateSenderIdentity('',{pq:true});
  const authMeta=await signEnvelopeAuth({note:'a',files:[]}, identity);
  assert.equal(authMeta.slhSigB64.length,66476);
  await assert.rejects(startP2pSender({st,note:'a',authMeta}),/manifest/);
  st.files=[{name:'large',size:26*1024*1024}];
  await assert.rejects(startP2pSender({st,note:'a',authMeta}),/25 MiB/);
  assert.equal(reqs,0);
  assert.equal(count,0);
});
