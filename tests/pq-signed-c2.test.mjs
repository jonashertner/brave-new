// C2 regression tests: decryption -> verification -> display -> disposal must be explicit.
// Never burn a local one-time key before sender verification and rendering succeed.
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import * as engine from "../site/crypto-engine.js";
import * as pivault2 from "../site/pivault2.js";
import * as safetyAuth from "../site/safety-auth.js";
import { base64UrlEncode, packEnvelope } from "../site/bne2.js";
import { mountOpenView } from "../site/open.js";
import { initWasmAccel } from "../site/wasm-accel.js";

await initWasmAccel();

class MockNode {
  constructor(tag = "div") {
    this.tag = tag;
    this.children = [];
    this.value = "";
    this.hidden = false;
    this.disabled = false;
    this.handlers = {};
    this.attrs = {};
    this.classList = { toggle() {}, add() {}, remove() {} };
  }
  append(...cs) { this.children.push(...cs.filter((x) => x != null)); }
  appendChild(e) { this.append(e); return e; }
  remove() {}
  set textContent(t) { this.children = []; this.content = String(t ?? ""); }
  get textContent() { return (this.content || "") + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(" "); }
  get all() { return [this, ...this.children.filter((n) => n instanceof MockNode).flatMap((n) => n.all)]; }
  setAttribute(k, v) { this.attrs[k] = String(v); this[k] = k === "hidden" ? true : v; }
  addEventListener(k, f) { this.handlers[k] = f; }
  removeEventListener(k) { delete this.handlers[k]; }
  focus() {}
  select() {}
  async click() { return this.handlers.click?.({ stopPropagation() {}, preventDefault() {} }); }
}

function bytesToB64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

async function makeSignedOneTimeFixture({ tamperSignature = false } = {}) {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const suiteBitmap = pivault2.PIVAULT2_CONSTANTS.BITMAP_V2_5FAM_ONLINE;
  const kp = await pivault2.pivault2KeyGenFromSeed(seed, { suiteBitmap, cryptoEngine: engine });
  const senderId = await safetyAuth.generateSenderIdentity("Alice", { pq: true });
  const note = "Signed confidential one-time message";
  const auth = await safetyAuth.signEnvelopeAuth({ note, files: [], recipientFp: kp.fingerprint }, senderId);
  if (tamperSignature) {
    // Flip a byte in the Ed25519 signature hex so it is genuinely invalid
    const first = auth.sigHex.slice(0, 2);
    auth.sigHex = (first === "00" ? "ff" : "00") + auth.sigHex.slice(2);
  }
  const plain = packEnvelope({ note, files: [], auth });
  const enc = await pivault2.pivault2Encrypt(kp.pubFile, plain, { cryptoEngine: engine });
  const prekeyId = base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)));
  const backupRecord = {
    inboxId: "inbox_test_c2",
    createdAt: new Date().toISOString(),
    keys: { [prekeyId]: { seedB64: bytesToB64(seed), suiteBitmap } },
  };
  const sha = Buffer.from(await crypto.subtle.digest("SHA-256", enc.sealedBytes)).toString("hex");
  return { prekeyId, sealedBytes: enc.sealedBytes, sha, backupRecord, senderWords: senderId.safetyWords, note };
}

function setupEnv(fixture, { withLocalStorage = true } = {}) {
  const store = new Map();
  if (withLocalStorage) {
    store.set("brave-prekeys:inbox_test_c2", JSON.stringify(fixture.backupRecord));
  }
  const loc = new URL(`https://example.invalid/s/c2drop0123456789#pq.${fixture.prekeyId}`);
  const win = new MockNode("window");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      setItem: (k, v) => store.set(k, v),
      getItem: (k) => store.get(k) ?? null,
      removeItem: (k) => store.delete(k),
      key: (i) => Array.from(store.keys())[i],
      get length() { return store.size; },
    },
  });
  Object.assign(globalThis, {
    location: loc,
    window: win,
    history: { replaceState(_a, _b, u) { loc.href = new URL(u, loc.origin).href; } },
    document: { createElement: (t) => new MockNode(t), body: new MockNode("body"), querySelector: () => null },
  });
  let claimCalls = 0;
  let burned = false;
  globalThis.fetch = async (url, opts = {}) => {
    const p = new URL(url, loc.origin).pathname;
    if (p.endsWith("/meta")) {
      if (burned) return Response.json({ error: "Not found" }, { status: 404 });
      return Response.json({
        exists: true,
        burnAfterRead: true,
        sizeBytes: fixture.sealedBytes.byteLength,
        ciphertextSha256: fixture.sha,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      });
    }
    if (p.endsWith("/claim") && opts.method === "POST") {
      claimCalls++;
      if (burned) return Response.json({ error: "Not found" }, { status: 404 });
      burned = true;
      return new Response(fixture.sealedBytes, { status: 200, headers: { "X-Brave-Burned": "true" } });
    }
    return Response.json({}, { status: 404 });
  };
  return { store, getClaimCalls: () => claimCalls };
}

for (const mode of ["original-device", "imported-backup"]) {
  test(`C2 (${mode}): Temporary verification-module failure does NOT burn one-time key; retry succeeds locally`, async () => {
    const fx = await makeSignedOneTimeFixture();
    const { store, getClaimCalls } = setupEnv(fx, { withLocalStorage: mode === "original-device" });
    const mount = new MockNode("div");

    let failAuthLoad = true;
    const dispose = await mountOpenView(mount, "c2drop0123456789", () => {}, {
      loadAuth: async () => {
        if (failAuthLoad) throw new Error("Failed to fetch dynamically imported module: ./safety-auth.js");
        return safetyAuth;
      },
    });

    if (mode === "imported-backup") {
      const fileInp = mount.all.find((n) => n.type === "file");
      assert.ok(fileInp, "Expected backup file input when local prekey is absent");
      fileInp.files = [new File([JSON.stringify(fx.backupRecord)], "backup.json", { type: "application/json" })];
      await fileInp.handlers.change();
    }

    const openBtn = mount.all.find((n) => n.attrs["data-brave-action"] === "break-seal");
    await openBtn.click();
    await wait(20);

    // Must NOT label sender as verified and must NOT have burned the local one-time key!
    assert.doesNotMatch(mount.textContent, /Verified sender/i);
    assert.ok(mount.all.some((n) => n.attrs.role === "alert" && !n.hidden), "Expected visible verification-load error");
    if (mode === "original-device") {
      const stored = JSON.parse(store.get("brave-prekeys:inbox_test_c2") || "{}");
      assert.ok(stored.keys && fx.prekeyId in stored.keys, "Local one-time key MUST NOT be burned before verification succeeds!");
    }

    // Restore verification module and retry locally with ZERO second /claim!
    failAuthLoad = false;
    await openBtn.click();
    await wait(20);
    assert.equal(getClaimCalls(), 1, "Local retry must issue ZERO second /claim requests");
    assert.match(mount.textContent, /Verified sender/i);
    assert.match(mount.textContent, new RegExp(fx.senderWords));
    assert.match(mount.textContent, new RegExp(fx.note));

    // NOW the local one-time key MUST be burned!
    if (mode === "original-device") {
      const after = store.get("brave-prekeys:inbox_test_c2");
      assert.equal(after, undefined, "Local one-time key must be burned after verification AND display succeed");
    }
    dispose();
  });

  test(`C2 (${mode}): Temporary rendering exception (DOM createElement failure) does NOT burn one-time key; retry succeeds locally`, async () => {
    const fx = await makeSignedOneTimeFixture();
    const { store, getClaimCalls } = setupEnv(fx, { withLocalStorage: mode === "original-device" });
    const mount = new MockNode("div");

    let failRender = true;
    const origCreate = globalThis.document.createElement;
    globalThis.document.createElement = (tag) => {
      if (failRender && tag === "pre") throw new Error("Simulated DOM render failure");
      return origCreate(tag);
    };
    const dispose = await mountOpenView(mount, "c2drop0123456789", () => {});

    if (mode === "imported-backup") {
      const fileInp = mount.all.find((n) => n.type === "file");
      fileInp.files = [new File([JSON.stringify(fx.backupRecord)], "backup.json", { type: "application/json" })];
      await fileInp.handlers.change();
    }

    const openBtn = mount.all.find((n) => n.attrs["data-brave-action"] === "break-seal");
    await openBtn.click();
    await wait(20);

    assert.ok(mount.all.some((n) => n.attrs.role === "alert" && !n.hidden), "Expected visible render error");
    if (mode === "original-device") {
      const stored = JSON.parse(store.get("brave-prekeys:inbox_test_c2") || "{}");
      assert.ok(stored.keys && fx.prekeyId in stored.keys, "Local one-time key MUST NOT be burned when rendering fails!");
    }

    failRender = false;
    await openBtn.click();
    await wait(20);
    assert.equal(getClaimCalls(), 1);
    assert.match(mount.textContent, new RegExp(fx.note));
    assert.match(mount.textContent, /Verified sender/i);
    if (mode === "original-device") {
      assert.equal(store.get("brave-prekeys:inbox_test_c2"), undefined, "Local one-time key must be burned after render succeeds");
    }
    dispose();
  });
}

test("C2: Genuinely invalid sender signature is clearly distinguished from missing verification module and never labeled verified", async () => {
  const fx = await makeSignedOneTimeFixture({ tamperSignature: true });
  const { store } = setupEnv(fx, { withLocalStorage: true });
  const mount = new MockNode("div");

  const dispose = await mountOpenView(mount, "c2drop0123456789", () => {});
  const openBtn = mount.all.find((n) => n.attrs["data-brave-action"] === "break-seal");
  await openBtn.click();
  await wait(20);

  const alert = mount.all.find((n) => n.attrs.role === "alert" && !n.hidden);
  assert.ok(alert, "Expected alert for invalid signature");
  assert.match(alert.textContent, /signature verification failed|altered/i);
  assert.doesNotMatch(alert.textContent, /load sender verification|connection recovers/i);
  assert.doesNotMatch(mount.textContent, /Verified sender/i);
  assert.doesNotMatch(mount.textContent, new RegExp(fx.note));

  // Explicit discard burns the already-decrypted one-time key so it cannot be reused
  dispose();
  assert.equal(store.get("brave-prekeys:inbox_test_c2"), undefined, "Explicit discard after decrypt must dispose the one-time key");
});
