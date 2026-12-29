// C1 regression tests: leaving Open via tabs, brand link, keyboard, or Back must NOT destroy
// the only remaining copy held in RAM, and an interrupted claim must report uncertain status
// without issuing an automatic second claim.
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import { base64UrlEncode, packEnvelope, sealSymmetric } from "../site/bne2.js";

class MockNode extends EventTarget {
  constructor(tag = "div") {
    super();
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.dataset = {};
    this.attrs = {};
    this.hidden = false;
    this.disabled = false;
    this.value = "";
    this.text = "";
    this.classList = {
      set: new Set(),
      add(c) { this.set.add(c); },
      remove(c) { this.set.delete(c); },
      toggle(c, f) { if (f === undefined) { if (this.set.has(c)) this.set.delete(c); else this.set.add(c); } else if (f) this.set.add(c); else this.set.delete(c); },
      contains(c) { return this.set.has(c); },
    };
  }
  get parentNode() { return this._parent || null; }
  set textContent(v) { this.text = String(v ?? ""); this.children = []; }
  get textContent() { return this.text + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(" "); }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null) continue;
      if (typeof n !== "string") n._parent = this;
      this.children.push(n);
    }
  }
  appendChild(n) { this.append(n); return n; }
  replaceChildren(...nodes) { this.text = ""; this.children = []; this.append(...nodes); }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === "hidden") this.hidden = true; }
  getAttribute(k) { return this.attrs[k] ?? null; }
  matches(sel) {
    if (sel === '[role="tab"]') return this.attrs.role === "tab";
    return false;
  }
  closest() { return null; }
  focus() {}
  select() {}
  click() { this.dispatchEvent(new Event("click")); }
  get all() {
    return [this, ...this.children.filter((c) => c instanceof MockNode).flatMap((c) => c.all)];
  }
  querySelectorAll(sel) {
    if (sel.includes('role="tab"') || sel.includes("role='tab'")) {
      return this.all.filter((n) => n.attrs.role === "tab");
    }
    return [];
  }
}

async function waitFor(fn, label = "condition", limit = 300) {
  for (let i = 0; i < limit; i++) {
    if (fn()) return;
    await wait(10);
  }
  throw new Error("Timed out waiting for: " + label);
}

test("C1: Wrong password on one-read drop survives switching to Verify, Brand, keyboard, and browser Back with zero second claim", async () => {
  const sealed = await sealSymmetric(packEnvelope({ note: "secret-c1-payload" }), { passphrase: "right-password-42" });
  const blobId = "c1blob0123456789";
  const initialUrl = `https://example.invalid/s/${blobId}#p.${base64UrlEncode(sealed.keyBytes)}`;
  const loc = new URL(initialUrl);
  const historyStack = [loc.pathname + loc.hash];

  const controls = new Map();
  const get = (id) => {
    if (!controls.has(id)) controls.set(id, new MockNode("div"));
    return controls.get(id);
  };
  for (const id of ["view-send", "view-open", "view-receive", "view-verify", "view-method", "sealed-state", "pass-row", "adv-row", "fallback-box", "send-error"]) {
    get(id).hidden = true;
  }
  get("composer-state").hidden = false;
  get("note-input").tagName = "TEXTAREA";
  get("pass-input").tagName = "INPUT";
  const nav = new MockNode("nav");
  nav.setAttribute("role", "tablist");
  const tabs = ["send", "open", "receive", "verify", "method"].map((room) => {
    const b = get("tab-" + room);
    b.tagName = "BUTTON";
    b.dataset.roomTab = room;
    b.setAttribute("role", "tab");
    nav.append(b);
    return b;
  });

  const win = new EventTarget();
  const doc = Object.assign(new MockNode("document"), {
    documentElement: new MockNode("html"),
    head: new MockNode("head"),
    body: new MockNode("body"),
    getElementById: get,
    createElement: (tag) => new MockNode(tag),
    querySelector: () => null,
    querySelectorAll: (sel) => (sel.includes("data-room-tab") ? tabs : []),
  });

  const localStore = new Map();
  const sessStore = new Map();
  let claimCalls = 0;
  let metaCalls = 0;
  let burned = false;

  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      getItem: (k) => localStore.get(k) ?? null,
      setItem: (k, v) => localStore.set(k, String(v)),
      removeItem: (k) => localStore.delete(k),
      get length() { return localStore.size; },
    },
  });
  Object.defineProperty(globalThis, "sessionStorage", {
    configurable: true,
    value: {
      getItem: (k) => sessStore.get(k) ?? null,
      setItem: (k, v) => sessStore.set(k, String(v)),
      removeItem: (k) => sessStore.delete(k),
      get length() { return sessStore.size; },
    },
  });

  Object.assign(globalThis, {
    document: doc,
    window: win,
    location: loc,
    addEventListener: (ev, fn) => win.addEventListener(ev, fn),
    removeEventListener: (ev, fn) => win.removeEventListener(ev, fn),
    requestIdleCallback() {},
    history: {
      replaceState(_s, _t, url) {
        loc.href = new URL(url, loc.origin).href;
        historyStack[historyStack.length - 1] = loc.pathname + loc.hash;
      },
      pushState(_s, _t, url) {
        loc.href = new URL(url, loc.origin).href;
        historyStack.push(loc.pathname + loc.hash);
      },
    },
    fetch: async (url, opts = {}) => {
      const p = new URL(url, loc.origin).pathname;
      if (p === `/api/v1/blobs/${blobId}/meta`) {
        metaCalls++;
        if (burned) return Response.json({ error: "Not found" }, { status: 404 });
        return Response.json({
          exists: true,
          burnAfterRead: true,
          sizeBytes: sealed.ciphertext.byteLength,
          ciphertextSha256: sealed.ciphertextSha256,
          expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        });
      }
      if (p === `/api/v1/blobs/${blobId}/claim` && opts.method === "POST") {
        claimCalls++;
        if (burned) return Response.json({ error: "Not found" }, { status: 404 });
        burned = true;
        return new Response(sealed.ciphertext, { status: 200, headers: { "X-Brave-Burned": "true" } });
      }
      return Response.json({}, { status: 404 });
    },
  });

  await import(`../site/app.js?c1a=${Date.now()}`);
  const openMount = get("open-mount");
  await waitFor(() => openMount.all.some((n) => n.attrs["data-brave-action"] === "break-seal"), "open button mounted");
  assert.equal(loc.hash, "", "Fragment must be scrubbed from address bar");
  assert.equal(metaCalls, 1);

  // 1. Claim one-read drop with wrong password
  const passIn = openMount.all.find((n) => n.attrs["data-brave-input"] === "open-passphrase");
  const openBtn = openMount.all.find((n) => n.attrs["data-brave-action"] === "break-seal");
  passIn.value = "wrong-password";
  openBtn.click();
  await waitFor(() => !openBtn.disabled && openMount.all.some((n) => n.attrs.role === "alert" && !n.hidden), "wrong password alert");
  assert.equal(claimCalls, 1);

  // Ensure nothing was persisted to localStorage or sessionStorage
  assert.equal(localStore.size, 0, "Secret must never be persisted to localStorage");
  for (const [, v] of sessStore) {
    assert.ok(!v.includes(base64UrlEncode(sealed.keyBytes)), "Key must never be persisted to sessionStorage");
  }

  // 2. Switch to Verify tab, then brand link, then keyboard '5' (Verify), then browser Back to /s/<id>, then '2' (Open)
  get("tab-verify").click();
  assert.equal(doc.documentElement.dataset.room, "verify");

  get("brand-link").click();
  assert.equal(doc.documentElement.dataset.room, "send");

  doc.dispatchEvent(Object.assign(new Event("keydown"), { key: "5" }));
  assert.equal(doc.documentElement.dataset.room, "verify");

  // Simulate browser Back to /s/<blobId>
  loc.href = new URL(`/s/${blobId}`, loc.origin).href;
  win.dispatchEvent(new Event("popstate"));
  await wait(30);
  assert.equal(doc.documentElement.dataset.room, "open");

  // Also test keyboard '2' after switching away via '1'
  doc.dispatchEvent(Object.assign(new Event("keydown"), { key: "1" }));
  assert.equal(doc.documentElement.dataset.room, "send");
  doc.dispatchEvent(Object.assign(new Event("keydown"), { key: "2" }));
  assert.equal(doc.documentElement.dataset.room, "open");

  // 3. Now enter the correct password and unlock WITHOUT a second claim
  const retryPass = openMount.all.find((n) => n.attrs["data-brave-input"] === "open-passphrase");
  const retryBtn = openMount.all.find((n) => n.attrs["data-brave-action"] === "break-seal");
  assert.ok(retryPass && retryBtn, "Pending Open unlock controls must still be present after internal navigation");
  retryPass.value = "right-password-42";
  retryBtn.click();
  await waitFor(() => openMount.all.some((n) => n.tagName === "PRE" && n.textContent.includes("secret-c1-payload")), "decrypted secret");
  assert.equal(claimCalls, 1, "Successful retry must issue ZERO second /claim requests");
  // 4. Explicit Clear / Discard wipes in-memory state and allows opening Open Hub again
  const clearBtn = openMount.all.find((n) => n.attrs["data-brave-action"] === "burn-screen");
  assert.ok(clearBtn, "Clear screen button must exist");
  clearBtn.click();
  assert.equal(doc.documentElement.dataset.room, "send");
  get("tab-open").click();
  await waitFor(() => openMount.textContent.includes("Open a private drop"), "Open Hub after explicit clear");
});

test("C1: Switching away to Verify while claim response body is arriving completes cleanly with zero second claim", async () => {
  const sealed = await sealSymmetric(packEnvelope({ note: "arriving-body-secret" }), { passphrase: "late-password" });
  const blobId = "c1arriving012345";
  const loc = new URL(`https://example.invalid/s/${blobId}#p.${base64UrlEncode(sealed.keyBytes)}`);
  const controls = new Map();
  const get = (id) => {
    if (!controls.has(id)) controls.set(id, new MockNode("div"));
    return controls.get(id);
  };
  for (const id of ["view-send", "view-open", "view-receive", "view-verify", "view-method", "sealed-state", "pass-row", "adv-row", "fallback-box", "send-error"]) {
    get(id).hidden = true;
  }
  get("composer-state").hidden = false;
  get("note-input").tagName = "TEXTAREA";
  get("pass-input").tagName = "INPUT";
  const nav = new MockNode("nav");
  nav.setAttribute("role", "tablist");
  const tabs = ["send", "open", "receive", "verify", "method"].map((room) => {
    const b = get("tab-" + room);
    b.tagName = "BUTTON";
    b.dataset.roomTab = room;
    b.setAttribute("role", "tab");
    nav.append(b);
    return b;
  });
  const win = new EventTarget();
  const doc = Object.assign(new MockNode("document"), {
    documentElement: new MockNode("html"),
    head: new MockNode("head"),
    body: new MockNode("body"),
    getElementById: get,
    createElement: (t) => new MockNode(t),
    querySelector: () => null,
    querySelectorAll: (sel) => (sel.includes("data-room-tab") ? tabs : []),
  });
  let claimPosts = 0;
  let releaseBody;
  const bodyReady = new Promise((r) => { releaseBody = r; });

  Object.assign(globalThis, {
    document: doc,
    window: win,
    location: loc,
    addEventListener: (ev, fn) => win.addEventListener(ev, fn),
    removeEventListener: (ev, fn) => win.removeEventListener(ev, fn),
    requestIdleCallback() {},
    history: {
      replaceState(_s, _t, u) { loc.href = new URL(u, loc.origin).href; },
      pushState(_s, _t, u) { loc.href = new URL(u, loc.origin).href; },
    },
    fetch: async (url, opts = {}) => {
      const p = new URL(url, loc.origin).pathname;
      if (p === `/api/v1/blobs/${blobId}/meta`) {
        return Response.json({
          exists: true,
          burnAfterRead: true,
          sizeBytes: sealed.ciphertext.byteLength,
          ciphertextSha256: sealed.ciphertextSha256,
          expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        });
      }
      if (p === `/api/v1/blobs/${blobId}/claim` && opts.method === "POST") {
        claimPosts++;
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "X-Brave-Burned": "true" }),
          async arrayBuffer() {
            await bodyReady;
            return sealed.ciphertext.buffer.slice(sealed.ciphertext.byteOffset, sealed.ciphertext.byteOffset + sealed.ciphertext.byteLength);
          },
        };
      }
      return Response.json({}, { status: 404 });
    },
  });

  await import(`../site/app.js?c1b=${Date.now()}`);
  const openMount = get("open-mount");
  await waitFor(() => openMount.all.some((n) => n.attrs["data-brave-action"] === "break-seal"), "open button");
  const passIn = openMount.all.find((n) => n.attrs["data-brave-input"] === "open-passphrase");
  const btn = openMount.all.find((n) => n.attrs["data-brave-action"] === "break-seal");
  passIn.value = "late-password";
  btn.click();
  await waitFor(() => claimPosts === 1, "claim posted");

  // Switch to Verify WHILE the claim body is still arriving!
  get("tab-verify").click();
  assert.equal(doc.documentElement.dataset.room, "verify");
  releaseBody();
  await wait(80);

  // Switch back to Open -> secret MUST be decrypted in-place with ZERO second claim!
  get("tab-open").click();
  await waitFor(() => openMount.all.some((n) => n.tagName === "PRE" && n.textContent.includes("arriving-body-secret")), "secret unlocked while away");
  assert.equal(claimPosts, 1);
});

test("C1: Interrupted claim body reports uncertain claim status with zero automatic second claim", async () => {
  const sealed = await sealSymmetric(packEnvelope({ note: "in-flight-body-secret" }));
  const blobId = "c1inflight012345";
  const loc = new URL(`https://example.invalid/s/${blobId}#k.${base64UrlEncode(sealed.keyBytes)}`);
  const mount = new MockNode("div");
  const win = new EventTarget();
  Object.assign(globalThis, {
    document: { createElement: (t) => new MockNode(t), querySelector: () => null },
    window: win,
    location: loc,
    history: { replaceState(_s, _t, u) { loc.href = new URL(u, loc.origin).href; } },
  });

  // Part A: Interrupted body arrival after HTTP 200 -> honest uncertain claim status, no second POST /claim on check
  let claimPosts = 0;
  let metaGets = 0;
  let dropGone = false;
  globalThis.fetch = async (url, opts = {}) => {
    const p = new URL(url, loc.origin).pathname;
    if (p.endsWith("/meta")) {
      metaGets++;
      if (dropGone) return Response.json({ error: "Not found" }, { status: 404 });
      return Response.json({
        exists: true,
        burnAfterRead: true,
        sizeBytes: sealed.ciphertext.byteLength,
        ciphertextSha256: sealed.ciphertextSha256,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      });
    }
    if (p.endsWith("/claim") && opts.method === "POST") {
      claimPosts++;
      dropGone = true;
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "X-Brave-Burned": "true" }),
        async arrayBuffer() { throw new TypeError("network stream interrupted mid-body"); },
      };
    }
    return Response.json({}, { status: 404 });
  };

  const { mountOpenView } = await import("../site/open.js");
  const dispose = await mountOpenView(mount, blobId, () => {});
  const btn = mount.all.find((n) => n.attrs["data-brave-action"] === "break-seal");
  btn.click();
  await waitFor(() => !btn.disabled && mount.all.some((n) => n.attrs.role === "alert" && !n.hidden), "interrupted claim alert");
  const alertText = mount.all.find((n) => n.attrs.role === "alert" && !n.hidden).textContent;
  assert.match(alertText, /interrupted|uncertain|already/i);
  assert.equal(claimPosts, 1);

  // Clicking the button again after an uncertain claim MUST NOT blindly issue a second POST /claim!
  btn.click();
  await waitFor(() => metaGets >= 2 || mount.textContent.includes("no longer available"), "safe meta check");
  assert.equal(claimPosts, 1, "Must NEVER send a second POST /claim when claim status is uncertain");
  dispose();
});
