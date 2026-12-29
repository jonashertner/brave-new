// C3 regression tests: P2P local cancellation must inspect actual server DELETE status,
// never claim confirmed cleanup on 500 or network failure, never imply remote data erasure,
// resist late CTRL_DONE after cancellation, and distinguish signaling from file bytes.
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import { mountP2pReceiver, startP2pSender } from "../site/p2p.js";

class E extends EventTarget {
  attrs = {};
  nodes = [];
  label = "";
  hidden = false;
  disabled = false;
  classList = { toggle() {}, add() {}, remove() {} };
  setAttribute(k, v) { this.attrs[k] = v; }
  append(...cs) { this.nodes.push(...cs.filter((x) => x != null)); }
  set textContent(t) { this.label = String(t ?? ""); this.nodes = []; }
  get textContent() { return this.label + " " + this.nodes.map((x) => x.textContent || x).join(" "); }
  find(label) {
    if (this.label === label) return this;
    for (const n of this.nodes) { const m = n.find?.(label); if (m) return m; }
    return null;
  }
  click() { this.dispatchEvent(new Event("click")); }
}

const realTimeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...args) => realTimeout(fn, ms === 1200 ? 15 : ms === 15000 ? 200 : ms, ...args);
globalThis.document = { createElement: () => new E(), createElementNS: () => new E(), querySelector: () => null };
globalThis.window = new EventTarget();
globalThis.history = { replaceState() { location.hash = ""; } };
globalThis.location = { origin: "https://example.invalid", pathname: "/" };

let peer, channel, offer, answer, deleteMode, holdDone = false, deleteCalls = 0;

class Channel extends EventTarget {
  readyState = "connecting";
  bufferedAmount = 0;
  receive(data) { this.dispatchEvent(Object.assign(new Event("message"), { data })); }
  send(data) {
    assert.equal(this.readyState, "open");
    if (this === channel) {
      queueMicrotask(() => { if (this.remote?.readyState === "open") this.remote.receive(data); });
    } else {
      if (data[0] === 3 && holdDone) return; // hold CTRL_DONE so sender cancels before ack
      queueMicrotask(() => { if (this.remote?.readyState === "open") this.remote.receive(data); });
    }
  }
  close() {
    if (this.readyState === "closed") return;
    this.readyState = "closed";
    queueMicrotask(() => this.dispatchEvent(new Event("close")));
    this.remote?.close();
  }
}

class Peer extends EventTarget {
  iceGatheringState = "complete";
  createDataChannel() { return (channel = new Channel()); }
  createOffer() { return { type: "offer", sdp: "test offer" }; }
  createAnswer() { return { type: "answer", sdp: "test answer" }; }
  setLocalDescription(s) { this.localDescription = s; }
  setRemoteDescription(s) {
    if (s.type === "offer") { peer = this; return; }
    channel.remote = new Channel();
    channel.remote.remote = channel;
    peer.dispatchEvent(Object.assign(new Event("datachannel"), { channel: channel.remote }));
    channel.readyState = channel.remote.readyState = "open";
    queueMicrotask(() => channel.dispatchEvent(new Event("open")));
  }
  close() {}
}

globalThis.RTCPeerConnection = Peer;
globalThis.fetch = async (url, opt = {}) => {
  if (url === "/api/v1/p2p") {
    offer = opt.body;
    return Response.json({ id: "p2p_c3_example_room", token: "tok_c3" });
  }
  if (url.endsWith("/offer")) return new Response(offer);
  if (url.endsWith("/answer")) {
    if (opt.method === "POST") { answer = opt.body; return Response.json({ ok: true }); }
    return answer ? new Response(answer) : new Response(null, { status: 204 });
  }
  if (opt.method === "DELETE") {
    deleteCalls++;
    if (deleteMode === "200") return Response.json({ ok: true }, { status: 200 });
    if (deleteMode === "404") return Response.json({ ok: false, error: "Not found" }, { status: 404 });
    if (deleteMode === "500") return Response.json({ ok: false, error: "Server error" }, { status: 500 });
    if (deleteMode === "network") throw new TypeError("Network error on DELETE");
  }
  throw new Error("Unexpected fetch: " + url);
};

async function until(ok) {
  for (let i = 0; i < 1600; i++) {
    if (ok()) return;
    await wait(5);
  }
  throw new Error("Timed out waiting for condition");
}

for (const stage of ["before-pairing", "after-pairing"]) {
  for (const mode of ["200", "404", "500", "network"]) {
    test(`C3 cancellation (${stage}, DELETE=${mode}): accurate server cleanup reporting and late ack rejection`, async () => {
      offer = answer = null;
      deleteMode = mode;
      deleteCalls = 0;
      holdDone = stage === "after-pairing";
      const dom = {}, $ = (k) => (dom[k] ||= new E());
      const st = { files: [{ name: "sample.bin", type: "application/octet-stream", bytes: new Uint8Array([1, 2, 3, 4]) }], signEnabled: false };
      const sent = await startP2pSender({ $, st, note: "c3 cancel test" });
      const receipt = $("sealed-state");

      let recvCleanup = null;
      if (stage === "after-pairing") {
        location.hash = new URL(sent.url).hash;
        const mount = new E();
        recvCleanup = await mountP2pReceiver(mount, sent.id, () => {});
        mount.find("Connect & receive").click();
        await until(() => /Waiting for receiver confirmation/.test(receipt.textContent));
      }

      const cancelBtn = receipt.find("Cancel & burn");
      assert.ok(cancelBtn, "Cancel button must exist");
      cancelBtn.click();

      // Inject a late CTRL_DONE right after clicking cancel!
      if (stage === "after-pairing") {
        channel.receive(Uint8Array.of(3));
      }

      await until(() => /Transfer stopped on this device/.test(receipt.textContent));
      await wait(60);

      assert.equal(deleteCalls, 1, "Cancel must attempt room DELETE");
      assert.doesNotMatch(receipt.textContent, /Verified & complete|Delivered directly/);
      assert.doesNotMatch(receipt.textContent, /wiped immediately|Nothing remains on our servers|Nothing touched our servers/i);

      if (mode === "200" || mode === "404") {
        assert.match(receipt.textContent, /Transfer stopped on this device\. Server cleanup confirmed\./);
      } else {
        assert.match(receipt.textContent, /Transfer stopped on this device\. Server cleanup is unconfirmed\./);
      }
      if (stage === "after-pairing") {
        assert.match(receipt.textContent, /already received|not removed|not erased/i);
      }
      recvCleanup?.();
    });
  }
}

test("C3 success receipts: sender and receiver both distinguish encrypted signaling from zero-server file bytes", async () => {
  offer = answer = null;
  holdDone = false;
  deleteMode = "200";
  const dom = {}, $ = (k) => (dom[k] ||= new E());
  const st = { files: [{ name: "doc.txt", type: "text/plain", bytes: new Uint8Array([65, 66, 67]) }], signEnabled: false };
  const sent = await startP2pSender({ $, st, note: "honest signaling receipt" });
  const receipt = $("sealed-state");

  location.hash = new URL(sent.url).hash;
  const mount = new E();
  const recvCleanup = await mountP2pReceiver(mount, sent.id, () => {});
  mount.find("Connect & receive").click();
  await until(() => /Verified & complete/.test(receipt.textContent));

  assert.doesNotMatch(receipt.textContent, /Nothing touched our servers/i);
  assert.match(receipt.textContent, /signaling/i);
  assert.doesNotMatch(mount.textContent, /Nothing touched our servers/i);
  assert.match(mount.textContent, /signaling/i);

  recvCleanup();
  st.senderCleanup();
});
