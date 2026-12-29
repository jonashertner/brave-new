// Regression suite for Pre-Deployment Review Findings 01 through 14.
// Covers CLI, stdio MCP, browser composer/WebMCP/Wipe/Open/Receive/P2P/Verify/Method/SW/CSS/Docs.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

class MockEl extends EventTarget {
  constructor(tag = "div") {
    super();
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.dataset = {};
    this.attrs = {};
    this.style = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.open = false;
    this.value = "";
    this.type = "";
    this.name = "";
    this.accept = "";
    this.placeholder = "";
    this.download = "";
    this.href = "";
    this.className = "";
    this.files = [];
    this._text = "";
    this._inner = "";
    this._parent = null;
    this.classList = {
      set: new Set(),
      add: (c) => this.classList.set.add(c),
      remove: (c) => this.classList.set.delete(c),
      toggle: (c, f) => {
        if (f === undefined) { if (this.classList.set.has(c)) this.classList.set.delete(c); else this.classList.set.add(c); }
        else if (f) this.classList.set.add(c); else this.classList.set.delete(c);
      },
      contains: (c) => this.classList.set.has(c),
    };
  }
  get parentNode() { return this._parent; }
  set textContent(v) { this._text = String(v ?? ""); this._inner = ""; this.children = []; }
  get textContent() { return this._text + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(" "); }
  set innerHTML(v) { this._inner = String(v ?? ""); this._text = ""; this.children = []; }
  get innerHTML() { return this._inner; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null) continue;
      if (typeof n !== "string") n._parent = this;
      this.children.push(n);
    }
  }
  appendChild(n) { this.append(n); return n; }
  remove() { if (this._parent) this._parent.children = this._parent.children.filter((c) => c !== this); this._parent = null; }
  replaceChildren(...nodes) { this._text = ""; this._inner = ""; this.children = []; this.append(...nodes); }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === "id") this.id = String(v);
    if (k === "class") this.className = String(v);
    if (k === "type") this.type = String(v);
    if (k === "accept") this.accept = String(v);
    if (k === "placeholder") this.placeholder = String(v);
    if (k === "hidden") this.hidden = true;
    if (k.startsWith("data-")) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = String(v);
    }
  }
  getAttribute(k) { return this.attrs[k] ?? null; }
  removeAttribute(k) { delete this.attrs[k]; if (k === "hidden") this.hidden = false; }
  closest() { return null; }
  matches(sel) {
    if (sel === "button") return this.tagName === "BUTTON";
    if (sel === "input") return this.tagName === "INPUT";
    if (sel.includes("role")) return this.attrs.role === "tab";
    return false;
  }
  showModal() { this.open = true; }
  close() { this.open = false; this.dispatchEvent(new Event("close")); }
  focus() {}
  select() {}
  click() {
    if (this.disabled) return;
    if (typeof this.onclick === "function") this.onclick(new Event("click"));
    this.dispatchEvent(new Event("click"));
  }
  dispatchEvent(ev) {
    let e;
    if (ev instanceof Event) {
      e = ev;
    } else {
      e = new Event(ev.type || "event");
      for (const [k, v] of Object.entries(ev)) {
        if (k !== "type") { try { e[k] = v; } catch {} }
      }
    }
    try { Object.defineProperty(e, "target", { value: this, configurable: true }); } catch {}
    if (e.type === "change" && typeof this.onchange === "function") this.onchange(e);
    if (e.type === "input" && typeof this.oninput === "function") this.oninput(e);
    return super.dispatchEvent(e);
  }
  get all() { return [this, ...this.children.filter((c) => c instanceof MockEl).flatMap((c) => c.all)]; }
  querySelectorAll(sel) {
    const all = this.all;
    if (sel === "button") return all.filter((n) => n.tagName === "BUTTON");
    if (sel === "input") return all.filter((n) => n.tagName === "INPUT");
    if (sel === ".burn-opt") return all.filter((n) => n.classList.contains("burn-opt"));
    if (sel.includes("data-room-tab")) return all.filter((n) => n.dataset.roomTab);
    return [];
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

function createBrowserEnv({ url = "https://brave.new/", fetch: fetchFn }) {
  const saved = {
    window: globalThis.window,
    document: globalThis.document,
    location: globalThis.location,
    history: globalThis.history,
    navigator: globalThis.navigator,
    fetch: globalThis.fetch,
    addEventListener: globalThis.addEventListener,
    removeEventListener: globalThis.removeEventListener,
    requestIdleCallback: globalThis.requestIdleCallback,
    sessionStorage: globalThis.sessionStorage,
    URL: globalThis.URL,
  };
  const byId = new Map();
  const get = (id) => {
    if (!byId.has(id)) {
      const tag = id === "note-input" ? "textarea"
        : id.endsWith("-input") || id.endsWith("-picker") || id.endsWith("-toggle") && (id === "sign-toggle" || id === "p2p-toggle") ? "input"
        : id.endsWith("-dialog") ? "dialog"
        : id.endsWith("-btn") || id.endsWith("-toggle") || id.endsWith("-trigger") || id.endsWith("-gen") || id.endsWith("-reveal") || id.endsWith("-clear") || id.endsWith("-inline") ? "button"
        : "div";
      const el = new MockEl(tag);
      el.id = id;
      byId.set(id, el);
    }
    return byId.get(id);
  };
  for (const id of ["view-open", "view-receive", "view-verify", "view-method", "sealed-state", "pass-row", "adv-row", "burn-menu", "fallback-box", "send-error", "file-chips", "sign-info", "p2p-caption", "pass-clear", "pass-rm-inline"]) {
    get(id).hidden = true;
  }
  get("composer-state").hidden = false;
  get("view-send").hidden = false;
  get("pass-input").type = "password";
  get("burn-label").textContent = "Burns after 1 open";
  const burnMenu = get("burn-menu");
  for (const m of ["burn", "1h", "24h", "7d"]) {
    const o = new MockEl("button");
    o.classList.add("burn-opt");
    if (m === "burn") o.classList.add("is-on");
    o.dataset.mode = m;
    burnMenu.append(o);
  }
  const tabs = ["send", "open", "receive", "verify", "method"].map((r) => {
    const b = get(`tab-${r}`);
    b.setAttribute("role", "tab");
    b.dataset.roomTab = r;
    return b;
  });
  const docEl = new MockEl("html");
  const head = new MockEl("head");
  const body = new MockEl("body");
  const doc = Object.assign(new MockEl("document"), {
    documentElement: docEl,
    head,
    body,
    getElementById: get,
    createElement: (t) => {
      const el = new MockEl(t);
      const origSetAttr = el.setAttribute.bind(el);
      el.setAttribute = (k, v) => {
        origSetAttr(k, v);
        if (k === "id") byId.set(String(v), el);
      };
      return el;
    },
    createElementNS: (_ns, t) => doc.createElement(t),
    querySelector: (s) => (s === "dialog[open]" ? [...byId.values()].find((n) => n.tagName === "DIALOG" && n.open) || null : null),
    querySelectorAll: (s) => (s.includes("data-room-tab") ? tabs : []),
  });
  const loc = new URL(url);
  const win = Object.assign(new EventTarget(), {
    document: doc,
    location: loc,
    history: {
      pushState: (_s, _t, u) => { const n = new URL(u, loc.origin); loc.pathname = n.pathname; loc.search = n.search; loc.hash = n.hash; },
      replaceState: (_s, _t, u) => { const n = new URL(u, loc.origin); loc.pathname = n.pathname; loc.search = n.search; loc.hash = n.hash; },
    },
    navigator: { onLine: true, clipboard: { writeText: async () => {} } },
    sessionStorage: new Map(),
    matchMedia: () => ({ matches: false }),
    innerHeight: 800,
    innerWidth: 1200,
  });
  const origCreateObj = URL.createObjectURL;
  const origRevokeObj = URL.revokeObjectURL;
  URL.createObjectURL = () => "blob:mock";
  URL.revokeObjectURL = () => {};
  Object.defineProperty(globalThis, "navigator", { value: win.navigator, configurable: true, writable: true });
  Object.assign(globalThis, {
    window: win,
    document: doc,
    location: loc,
    history: win.history,
    fetch: fetchFn,
    addEventListener: win.addEventListener.bind(win),
    removeEventListener: win.removeEventListener.bind(win),
    requestIdleCallback: () => {},
    sessionStorage: { getItem: (k) => win.sessionStorage.get(k) ?? null, setItem: (k, v) => win.sessionStorage.set(k, String(v)) },
  });
  return {
    window: win,
    document: doc,
    restore: () => {
      URL.createObjectURL = origCreateObj;
      URL.revokeObjectURL = origRevokeObj;
      Object.defineProperty(globalThis, "navigator", { value: saved.navigator, configurable: true, writable: true });
      for (const [k, v] of Object.entries(saved)) {
        if (k === "navigator" || k === "URL") continue;
        if (v === undefined) delete globalThis[k];
        else globalThis[k] = v;
      }
    },
  };
}

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SITE = path.join(ROOT, "site");
const CLI = path.join(SITE, "brave-cli.mjs");
const ENC = new TextEncoder();
const DEC = new TextDecoder();

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    timeout: 60000,
    ...opts,
  });
}

async function startLocalBraveServer() {
  const srv = spawn(process.execPath, [CLI, "serve", "--host", "127.0.0.1", "--port", "0"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let errBuf = "";
  const url = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out starting brave-cli serve")), 15000);
    srv.stderr.on("data", (d) => {
      errBuf += d.toString("utf8");
      const m = /listening on (http:\/\/[^\s]+)/.exec(errBuf);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
    srv.once("exit", (code) => { clearTimeout(timer); reject(new Error(`Server exited early (${code}): ${errBuf}`)); });
  });
  return {
    url,
    stop: () => new Promise((resolve) => {
      srv.once("exit", () => resolve());
      srv.kill("SIGTERM");
      setTimeout(() => { try { srv.kill("SIGKILL"); } catch {} resolve(); }, 3000);
    }),
  };
}

class StdioMcpClient {
  constructor() {
    this.proc = spawn(process.execPath, [CLI, "mcp"], { stdio: ["pipe", "pipe", "pipe"] });
    this.buf = "";
    this.nextId = 1;
    this.pending = new Map();
    this.proc.stdout.on("data", (d) => {
      this.buf += d.toString("utf8");
      let nl;
      while ((nl = this.buf.indexOf("\n")) >= 0) {
        const line = this.buf.slice(0, nl).trim();
        this.buf = this.buf.slice(nl + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.id != null && this.pending.has(msg.id)) {
            const p = this.pending.get(msg.id);
            this.pending.delete(msg.id);
            p.resolve(msg);
          }
        } catch {}
      }
    });
  }
  async req(method, params) {
    const id = this.nextId++;
    const p = new Promise((resolve, reject) => {
      const t = setTimeout(() => { this.pending.delete(id); reject(new Error(`MCP timeout: ${method}`)); }, 20000);
      this.pending.set(id, { resolve: (m) => { clearTimeout(t); resolve(m); } });
    });
    this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    return await p;
  }
  async call(name, args) {
    const r = await this.req("tools/call", { name, arguments: args });
    return r.result;
  }
  close() {
    try { this.proc.stdin.end(); } catch {}
    try { this.proc.kill("SIGTERM"); } catch {}
  }
}

// ---------------------------------------------------------------------------
// Finding 01 & 04: CLI strict flags, destination safety, encrypted staging, MCP safety, remote MCP opaque ID
// ---------------------------------------------------------------------------

test("F01 & F04: CLI strict flag parsing, safe output staging, MCP claim guards, atomic keygen, and local /mcp opaque-ID enforcement", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "brave-f01-"));
  const srv = await startLocalBraveServer();
  const mcp = new StdioMcpClient();
  try {
    await mcp.req("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "f01-test", version: "1.0" } });

    // 1. Local MCP tools/list includes all 12 tools (including create_offline_envelope)
    const listed = await mcp.req("tools/list", {});
    const toolNames = listed.result.tools.map((t) => t.name);
    assert.equal(toolNames.length, 12, `Expected 12 local MCP tools, got ${toolNames.length}: ${toolNames.join(", ")}`);
    assert.ok(toolNames.includes("create_offline_envelope"));

    // Seed a 1-read file drop
    const srcFile = path.join(dir, "report.txt");
    const expectedPayload = Buffer.from("CONFIDENTIAL_FILE_BYTES_F01_9988");
    fs.writeFileSync(srcFile, expectedPayload);
    const seal1 = runCli(["seal", "--server", srv.url, "--burn", "--note", "note-1", "--file", srcFile, "--json"]);
    assert.equal(seal1.status, 0, seal1.stderr);
    const drop1 = JSON.parse(seal1.stdout);

    // 2. Strict flag parsing rejects unknown flags, trailing flags, and flag-as-value BEFORE claiming
    for (const badArgs of [
      ["open", drop1.url, "--out-dirx", path.join(dir, "x"), "--json"],
      ["open", drop1.url, "--out"],
      ["open", drop1.url, "--pass", "--json"],
      ["open", drop1.url, "extra-positional", "--json"],
    ]) {
      const r = runCli(badArgs);
      assert.equal(r.status, 2, `Expected exit 2 for ${badArgs.join(" ")}, got ${r.status}`);
    }

    // Drop1 MUST still exist (0 claims consumed!)
    const insp1 = runCli(["inspect", drop1.url, "--json"]);
    assert.equal(insp1.status, 0);
    assert.equal(JSON.parse(insp1.stdout).exists, true, "Drop must survive rejected flag invocations");

    // 3. Occupied --out path fails BEFORE claiming
    const occupiedFile = path.join(dir, "occupied");
    fs.writeFileSync(occupiedFile, "already here");
    const occRes = runCli(["open", drop1.url, "--out", occupiedFile, "--json"]);
    assert.equal(occRes.status, 2);
    assert.equal(JSON.parse(runCli(["inspect", drop1.url, "--json"]).stdout).exists, true, "Occupied --out must not consume drop");

    // 4. Local server /mcp check_envelope rejects full URL/fragment with HTTP 400 and never burns
    const badMcpRes = await fetch(`${srv.url}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "check_envelope", arguments: { id: `${drop1.url}SECRET_ECHO_GUARD` } } }),
    });
    assert.equal(badMcpRes.status, 400, "local server /mcp must reject full URL/fragment with 400");
    assert.equal((await badMcpRes.text()).includes("SECRET_ECHO_GUARD"), false);
    assert.equal(JSON.parse(runCli(["inspect", drop1.url, "--json"]).stdout).exists, true);

    // 5. Hosted file drop opened WITHOUT --out stages encrypted .bne2 at mode 0600 (zero plaintext on disk!) and allows offline recovery
    const noOutRes = runCli(["open", drop1.url, "--json"]);
    assert.equal(noOutRes.status, 2, "Opening hosted file drop without --out must fail loudly instead of silently losing attachments");
    const noOutJson = JSON.parse(noOutRes.stderr || noOutRes.stdout);
    assert.ok(noOutJson.stagedCiphertextPath && fs.existsSync(noOutJson.stagedCiphertextPath), "Encrypted .bne2 must be staged for recovery");
    const stagedBytes = fs.readFileSync(noOutJson.stagedCiphertextPath);
    assert.equal(DEC.decode(stagedBytes.subarray(0, 4)), "BNE2");
    assert.equal(stagedBytes.includes(expectedPayload), false, "Staged file MUST be ciphertext only, never plaintext");
    assert.equal(fs.statSync(noOutJson.stagedCiphertextPath).mode & 0o777, 0o600, "Staged ciphertext must have mode 0600");
    const recDir = path.join(dir, "recovered-1");
    const recKey = new URL(drop1.url).hash;
    const recRes = runCli(["open", noOutJson.stagedCiphertextPath, "--key", recKey, "--out", recDir, "--json"]);
    assert.equal(recRes.status, 0, recRes.stderr);
    const recJson = JSON.parse(recRes.stdout);
    assert.equal(recJson.savedFilesCount, 1);
    assert.equal(recJson.savedBytesTotal, expectedPayload.byteLength);
    assert.deepEqual(fs.readFileSync(path.join(recDir, "report.txt")), expectedPayload);
    fs.rmSync(noOutJson.stagedCiphertextPath, { force: true });

    // 6. Local MCP claim_secret guards: noEcho without writeNoteToPath & note/outDir collision reject BEFORE claiming
    const seal2 = runCli(["seal", "--server", srv.url, "--burn", "--note", "secret-note-2", "--file", srcFile, "--json"]);
    const drop2 = JSON.parse(seal2.stdout);
    const noEchoBad = await mcp.call("claim_secret", { url: drop2.url, noEcho: true, outDir: path.join(dir, "mcp-out") });
    assert.equal(noEchoBad.isError, true, "noEcho without writeNoteToPath must fail before claiming");
    assert.equal(JSON.parse(runCli(["inspect", drop2.url, "--json"]).stdout).exists, true);

    const collideDir = path.join(dir, "collide-out");
    const collideBad = await mcp.call("claim_secret", { url: drop2.url, outDir: collideDir, writeNoteToPath: path.join(collideDir, "report.txt") });
    assert.equal(collideBad.isError, true, "writeNoteToPath inside outDir must be rejected before claiming");
    assert.equal(JSON.parse(runCli(["inspect", drop2.url, "--json"]).stdout).exists, true);

    // MCP claim_secret without outDir on file drop stages encrypted ciphertext instead of silently dropping files
    const mcpNoOut = await mcp.call("claim_secret", { url: drop2.url });
    assert.equal(mcpNoOut.isError, true);
    assert.ok(mcpNoOut.structuredContent?.stagedCiphertextPath && fs.existsSync(mcpNoOut.structuredContent.stagedCiphertextPath));
    fs.rmSync(mcpNoOut.structuredContent.stagedCiphertextPath, { force: true });

    // 7. Keygen with blocked --pub parent writes ZERO orphan .sec and allows immediate clean retry
    const secPath = path.join(dir, "id.sec");
    const blockedPub = path.join(occupiedFile, "id.pub");
    const kgBad = runCli(["receive-init", "--out", secPath, "--pub", blockedPub, "--json"]);
    assert.equal(kgBad.status, 2);
    assert.equal(fs.existsSync(secPath), false, "Blocked --pub parent MUST NOT leave orphan .sec behind");
    const goodPub = path.join(dir, "id.pub");
    const kgGood = runCli(["receive-init", "--out", secPath, "--pub", goodPub, "--json"]);
    assert.equal(kgGood.status, 0, kgGood.stderr);
    assert.equal(fs.existsSync(secPath), true);
    assert.equal(fs.existsSync(goodPub), true);

    // 8. Web receipt CLI command includes explicit --out ./files
    const sfSrc = fs.readFileSync(path.join(SITE, "seal-flow.js"), "utf8");
    assert.match(sfSrc, /brave-cli\.mjs open .*--out \.\/files/);
  } finally {
    mcp.close();
    await srv.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Finding 02, 03, 05, 10: Composer atomic batching, submission lock, WebMCP offline mode & 503 & deferred size, Wipe, Passphrase collapse
// ---------------------------------------------------------------------------

test("F02, F03, F05, F10: atomic file batching, submission lock, WebMCP offline persistence, typed 503, deferred size, full wipe, and passphrase preservation on collapse", async () => {
  const tools = new Map();
  let downloads = 0;
  let fetchPosts = 0;
  let fetchMode = "ok";
  let pendingFetchResolve = null;
  let pendingFetchAborted = false;

  const env = createBrowserEnv({
    html: fs.readFileSync(path.join(SITE, "index.html"), "utf8"),
    url: "https://brave.new/",
    fetch: async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith("/api/v1/blobs") && init.method === "POST") {
        fetchPosts++;
        if (fetchMode === "503") {
          return new Response(JSON.stringify({ error: "Storage busy" }), { status: 503, headers: { "Content-Type": "application/json" } });
        }
        if (fetchMode === "delay") {
          return await new Promise((resolve, reject) => {
            pendingFetchResolve = resolve;
            init.signal?.addEventListener("abort", () => {
              pendingFetchAborted = true;
              reject(new DOMException("Aborted", "AbortError"));
            });
          });
        }
        return new Response(JSON.stringify({ id: "DROP_OK_1234567890", deleteToken: "DEL_TOK_123456" }), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      return new Response("{}", { status: 404 });
    },
  });
  const origCreateEl = env.document.createElement.bind(env.document);
  env.document.createElement = (tag) => {
    const node = origCreateEl(tag);
    if (String(tag).toLowerCase() === "a") {
      const origClick = node.click.bind(node);
      node.click = () => { if (node.download) downloads++; origClick(); };
    }
    return node;
  };
  env.window.navigator.modelContext = {
    registerTool: (def) => tools.set(def.name, def),
  };

  try {
    await import(`../site/app.js?f02=${Date.now()}`);
    await new Promise((r) => setTimeout(r, 40));

    const $ = (id) => env.document.getElementById(id);
    const makeGood = (name, txt) => ({ name, type: "text/plain", size: txt.length, arrayBuffer: async () => ENC.encode(txt).buffer });
    const makeBad = (name) => ({ name, type: "text/plain", size: 5, arrayBuffer: async () => { throw new Error(`Unreadable ${name}`); } });

    // Finding 02: Failing at 1st, 2nd, or 3rd file commits 0 files and 0 chips
    for (const failIdx of [0, 1, 2]) {
      const files = [0, 1, 2].map((i) => (i === failIdx ? makeBad(`bad-${i}.txt`) : makeGood(`ok-${i}.txt`, `ok-${i}`)));
      const picker = $("file-picker");
      picker.files = files;
      picker.dispatchEvent({ type: "change" });
      await new Promise((r) => setTimeout(r, 40));
      assert.equal($("file-chips").children.length, 0, `failIdx=${failIdx} must commit 0 chips`);
      assert.equal($("send-error").hidden, false, `failIdx=${failIdx} must display error`);
    }

    // Finding 02: Slow file read locks submission and reset cancels late commit
    let releaseRead;
    const slowFile = {
      name: "slow.txt",
      type: "text/plain",
      size: 4,
      arrayBuffer: () => new Promise((resolve) => { releaseRead = () => resolve(ENC.encode("slow").buffer); }),
    };
    $("file-picker").files = [slowFile];
    $("file-picker").dispatchEvent({ type: "change" });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal($("seal-btn").disabled, true, "seal-btn must be disabled while file read is in progress");
    assert.equal($("offline-seal-btn").disabled, true, "offline-seal-btn must be disabled during read");
    await assert.rejects(
      () => tools.get("brave_seal_text").execute({ text: "should-block" }),
      /Finish the current task|preparing/i,
      "WebMCP seal must be blocked during active file read"
    );
    await tools.get("brave_wipe").execute({});
    releaseRead();
    await new Promise((r) => setTimeout(r, 30));
    assert.equal($("file-chips").children.length, 0, "Late file read after wipe must NOT commit");

    // Finding 03: 7d -> offline updates burn-label; brave_set_mode("offline") persists into brave_seal_text
    await tools.get("brave_set_mode").execute({ mode: "7d" });
    assert.equal($("burn-label").textContent, "7 days");
    await tools.get("brave_set_mode").execute({ mode: "offline" });
    assert.equal($("burn-label").textContent, "Offline file");
    const postsBefore = fetchPosts;
    const dlBefore = downloads;
    const offRes = await tools.get("brave_seal_text").execute({ text: "offline-persisted-note" });
    assert.equal(offRes.ok, true);
    assert.equal(offRes.mode, "offline");
    assert.equal(fetchPosts, postsBefore, "Offline seal MUST make 0 hosted POSTs");
    assert.equal(downloads, dlBefore + 1, "Offline seal MUST trigger 1 download");

    // Finding 03: 503 returns typed error object (NOT null) and preserves draft
    await tools.get("brave_wipe").execute({});
    fetchMode = "503";
    const r503 = await tools.get("brave_seal_text").execute({ text: "keep-my-draft", mode: "burn" });
    assert.ok(r503 && typeof r503 === "object", "503 must return typed error object, not null");
    assert.equal(r503.ok, false);
    assert.equal(r503.status, 503);
    assert.equal($("note-input").value, "keep-my-draft");

    // Finding 03: 55 MiB deferred Blob file (bytes: null) inspected cleanly by brave_inspect_wire
    await tools.get("brave_wipe").execute({});
    const bigBlob = new Blob([new Uint8Array(16)], { type: "application/octet-stream" });
    Object.defineProperty(bigBlob, "size", { value: 55 * 1024 * 1024 });
    Object.defineProperty(bigBlob, "name", { value: "big.bin" });
    $("file-picker").files = [bigBlob];
    $("file-picker").dispatchEvent({ type: "change" });
    await new Promise((r) => setTimeout(r, 40));
    const wire = await tools.get("brave_inspect_wire").execute({});
    assert.equal(wire.mode, "burn");
    assert.match(wire.hiddenSize, /MB/, "55 MiB deferred file must report padded MB size without dereferencing null.byteLength");
    assert.match($("size-meter").textContent, /55\.00 MB/);

    // Finding 10: Collapsing Passphrase row preserves passphrase and produces #p. link
    await tools.get("brave_wipe").execute({});
    fetchMode = "ok";
    $("note-input").value = "pass-protected-note";
    $("pass-toggle").click();
    assert.equal($("pass-row").hidden, false);
    $("pass-input").value = "correct-horse-battery";
    $("pass-input").dispatchEvent({ type: "input" });
    assert.equal($("pass-lbl").textContent, "Passphrase set");
    $("pass-toggle").click(); // collapse!
    assert.equal($("pass-row").hidden, true);
    assert.equal($("pass-input").value, "correct-horse-battery", "Collapsing Passphrase row MUST keep passphrase");
    assert.equal($("pass-rm-inline").hidden, false, "Persistent inline Remove password action must show when collapsed");
    $("seal-btn").click();
    for (let i = 0; i < 150 && $("sealed-state").hidden; i++) await new Promise((r) => setTimeout(r, 30));
    assert.equal($("sealed-state").hidden, false, "Passphrase seal must complete");
    assert.match($("sealed-output").value, /#p\./, "Collapsed passphrase MUST still produce #p. link");
    assert.match($("sealed-summary").textContent, /Password required/);

    // Finding 05: brave_wipe during delayed upload aborts fetch, prevents late receipt, resets signer, returns honest scope
    await tools.get("brave_wipe").execute({});
    fetchMode = "delay";
    pendingFetchAborted = false;
    $("sign-toggle").checked = true;
    $("sign-toggle").dispatchEvent({ type: "change" });
    for (let i = 0; i < 100 && ($("seal-btn").disabled || $("sign-info").hidden); i++) await new Promise((r) => setTimeout(r, 30));
    assert.equal($("sign-toggle").checked, true);
    const delaySealP = (async () => {
      $("note-input").value = "abort-me";
      $("seal-btn").click();
    })();
    for (let i = 0; i < 100 && !pendingFetchResolve; i++) await new Promise((r) => setTimeout(r, 30));
    assert.ok(pendingFetchResolve, "Delayed upload must be in flight before wipe");
    const wipeRes = await tools.get("brave_wipe").execute({});
    assert.equal(wipeRes.wiped, true);
    assert.ok(Array.isArray(wipeRes.cleared) && wipeRes.cleared.includes("inFlightRequests") && wipeRes.cleared.includes("signingIdentity"));
    assert.match(wipeRes.notGuaranteed, /physical RAM|clipboard/i);
    assert.equal(pendingFetchAborted, true, "Wipe must abort in-flight upload");
    pendingFetchResolve?.(new Response(JSON.stringify({ id: "LATE_ID_1234567890" }), { status: 201 }));
    await delaySealP;
    await new Promise((r) => setTimeout(r, 40));
    assert.equal($("sealed-state").hidden, true, "Late response after wipe MUST NOT mount a receipt");
    assert.equal($("sign-toggle").checked, false, "Wipe must reset signing checkbox");
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Finding 09: Withdrawal clears CLI drawer (opened & unopened), QR, split pieces & copy handlers
// ---------------------------------------------------------------------------

test("F09: Withdrawing a 7d drop clears CLI drawer (opened & unopened), QR, split pieces & disables copy handlers", async () => {
  for (const openCliFirst of [true, false]) {
    let copied = [];
    const env = createBrowserEnv({
      html: fs.readFileSync(path.join(SITE, "index.html"), "utf8"),
      url: "https://brave.new/",
      fetch: async (url, init = {}) => {
        if (String(url).endsWith("/api/v1/blobs") && init.method === "POST") {
          return new Response(JSON.stringify({ id: "TIMED_7D_1234567890", deleteToken: "DEL_7D_TOK" }), { status: 201, headers: { "Content-Type": "application/json" } });
        }
        if (String(url).includes("/api/v1/blobs/TIMED_7D_1234567890") && init.method === "DELETE") {
          return new Response(JSON.stringify({ deleted: true }), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        return new Response("{}", { status: 404 });
      },
    });
    env.window.navigator.clipboard = { writeText: async (s) => { copied.push(s); } };
    try {
      const sf = await import(`../site/seal-flow.js?f09=${Date.now()}-${openCliFirst}`);
      const $ = (id) => env.document.getElementById(id);
      const st = { mode: "7d", kdfProfile: 1, files: [], signEnabled: false, setSealed: () => {} };
      const res = await sf.runSealFlow({ $, st, note: "retract-me", pass: "", runMode: "7d", showFb: () => {} });
      assert.equal(res.ok, true);
      if (openCliFirst) $("cli-toggle-btn").click();
      assert.match($("cli-open-cmd").textContent, /TIMED_7D_1234567890/);
      assert.equal($("cli-toggle-btn").hidden, false);

      copied = [];
      $("burn-now-btn").click();
      await new Promise((r) => setTimeout(r, 40));

      assert.equal($("cli-drawer").hidden, true, "CLI drawer must be hidden after withdrawal");
      assert.equal($("cli-open-cmd").textContent, "", "CLI open command must be cleared even if unopened");
      assert.equal($("cli-meta-cmd").textContent, "", "CLI meta command must be cleared");
      assert.equal($("cli-toggle-btn").hidden, true, "CLI toggle button must be hidden after withdrawal");
      assert.equal($("cli-toggle-btn").disabled, true);
      assert.equal($("sealed-output").value, "");
      assert.match($("sealed-heading").textContent, /withdrawn/i);
      // Clicking cleared copy buttons must copy nothing
      $("cli-copy-open").click();
      $("copy-sealed-btn").click();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(copied.length, 0, "Cleared copy handlers must not copy withdrawn link/command");
    } finally {
      env.restore();
    }
  }
});

// ---------------------------------------------------------------------------
// Finding 06 & 07: Receive backup persistence, Open 404 recovery, pre-claim local validation, honest ambiguous 503 retry
// ---------------------------------------------------------------------------

test("F06 & F07: Receive setup persists across Send navigation, Open 404 recovers cleanly, malformed PQ keys fail pre-claim, ambiguous 503 checks /meta without 2nd claim", async () => {
  let metaCalls = 0;
  let claimCalls = 0;
  let mode = "gone";
  const env = createBrowserEnv({
    html: fs.readFileSync(path.join(SITE, "index.html"), "utf8"),
    url: "https://brave.new/",
    fetch: async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith("/meta")) {
        metaCalls++;
        if (mode === "gone") return new Response("{}", { status: 404 });
        if (mode === "ambig-spent") return new Response(JSON.stringify({ burnAfterRead: false, remainingDownloads: 1, maxDownloads: 2, expiresAt: new Date(Date.now() + 60000).toISOString(), size: 100 }), { status: 200, headers: { "Content-Type": "application/json" } });
        if (mode === "ambig-2read") return new Response(JSON.stringify({ burnAfterRead: false, remainingDownloads: 2, maxDownloads: 2, expiresAt: new Date(Date.now() + 60000).toISOString(), size: 100 }), { status: 200, headers: { "Content-Type": "application/json" } });
        if (mode === "pq-preclaim") return new Response(JSON.stringify({ burnAfterRead: true, remainingDownloads: 1, maxDownloads: 1, expiresAt: new Date(Date.now() + 60000).toISOString(), size: 100, pqPrekeyId: "PREKEY_123456" }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (u.endsWith("/claim") && init.method === "POST") {
        claimCalls++;
        if (mode === "ambig-2read") {
          mode = "ambig-spent";
          return new Response(JSON.stringify({ error: "Outcome uncertain" }), { status: 503, headers: { "Content-Type": "application/json", "X-Brave-Claim-Outcome": "uncertain" } });
        }
      }
      return new Response("{}", { status: 404 });
    },
  });

  try {
    const om = await import(`../site/open.js?f06=${Date.now()}`);
    const bne2 = await import("../site/bne2.js");
    const mount = env.document.getElementById("open-mount");

    // 1. Open terminal 404 always shows "Open another link"
    mode = "gone";
    let openedAnother = false;
    env.window.location.hash = `#k.${bne2.base64UrlEncode(new Uint8Array(32).fill(7))}`;
    await om.mountOpenView(mount, "GONE_ID_1234567890", () => {}, { onOpenAnother: () => { openedAnother = true; } });
    const anotherBtn = mount.querySelectorAll("button").find((b) => /Open another link/.test(b.textContent));
    assert.ok(anotherBtn, "404 view MUST show 'Open another link' button");
    anotherBtn.click();
    assert.equal(openedAnother, true);

    // 2. Ambiguous 503 on 2-read drop checks /meta on retry; if remainingDownloads dropped, refuses silent 2nd claim
    mode = "ambig-2read";
    claimCalls = 0; metaCalls = 0;
    env.window.location.hash = `#k.${bne2.base64UrlEncode(new Uint8Array(32).fill(9))}`;
    const d2 = await om.mountOpenView(mount, "AMBIG_ID_1234567890", () => {}, {});
    const openBtn = mount.querySelectorAll("button").find((b) => /Open & burn|Open drop|Open|Check if still available/.test(b.textContent));
    assert.ok(openBtn, "Open button must exist");
    openBtn.click();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(claimCalls, 1);
    assert.match(openBtn.textContent, /Check if still available/);
    // Second click checks /meta (sees remainingDownloads fell 2 -> 1) and does NOT silently issue a 2nd claim!
    openBtn.click();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(claimCalls, 1, "Ambiguous 503 retry MUST NOT silently spend a 2nd download when /meta shows remainingDownloads decreased");
    assert.match(mount.textContent, /already used one download/i);
    d2();

    // 3. PQ pre-claim validation rejects truncated .sec and malformed paper phrase with 0 claims
    mode = "pq-preclaim";
    claimCalls = 0;
    env.window.location.hash = "#pq.PREKEY_123456";
    const d3 = await om.mountOpenView(mount, "PQ_DROP_1234567890", () => {}, {});
    await new Promise((r) => setTimeout(r, 40));
    const claimPqBtn = mount.querySelectorAll("button").find((b) => b.dataset?.braveAction === "break-seal");
    assert.ok(claimPqBtn, "PQ claim button must exist");
    const paperIn = mount.querySelectorAll("input").find((i) => /recovery phrase/i.test(i.placeholder || ""));
    assert.ok(paperIn, "PQ claim controls must render recovery phrase input");
    paperIn.value = "not a valid paper phrase";
    claimPqBtn.click();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(claimCalls, 0, "Malformed paper recovery phrase MUST fail locally before claiming");

    // Incomplete matching-ID prekey backup JSON fails locally with 0 claims
    const jsonIn = mount.querySelectorAll("input").find((i) => String(i.accept || "").includes(".json"));
    jsonIn.files = [{ name: "bad.json", arrayBuffer: async () => ENC.encode(JSON.stringify({ keys: { PREKEY_123456: {} } })).buffer, text: async () => JSON.stringify({ keys: { PREKEY_123456: {} } }) }];
    jsonIn.dispatchEvent({ type: "change" });
    await new Promise((r) => setTimeout(r, 30));
    assert.match(mount.textContent, /not valid|incomplete/i);
    assert.equal(claimCalls, 0);
    d3();
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Finding 08: Direct P2P transient 429/503 retry preserves key & sender cancel disables copy synchronously
// ---------------------------------------------------------------------------

test("F08: Direct P2P receiver retries 429/503 in-tab with preserved key, sender disables copy/share immediately on cancel", async () => {
  const p2p = await import("../site/p2p.js");
  const bne2 = await import("../site/bne2.js");
  const key = new Uint8Array(32).fill(0x42);
  const encOffer = await p2p.encryptSignal({ v: 1, type: "offer", sdp: "v=0\r\n", hasPass: false, fileCount: 1, hasNote: true, totalBytes: 10 }, key, "offer");
  let offerCalls = 0;
  let copied = [];

  const env = createBrowserEnv({
    html: fs.readFileSync(path.join(SITE, "index.html"), "utf8"),
    url: `https://brave.new/p/P2PROOM12345678#p2p.${bne2.base64UrlEncode(key)}`,
    fetch: async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith("/offer")) {
        offerCalls++;
        if (offerCalls === 1) return new Response("{}", { status: 429 });
        if (offerCalls === 2) return new Response("{}", { status: 503 });
        return new Response(encOffer, { status: 200 });
      }
      if (u.endsWith("/api/v1/p2p") && init.method === "POST") {
        return new Response(JSON.stringify({ id: "P2PSEND12345678", token: "TOK_SEND_1", expiresAt: new Date(Date.now() + 600000).toISOString() }), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      if (u.includes("/api/v1/p2p/P2PSEND12345678") && init.method === "DELETE") {
        await new Promise((r) => setTimeout(r, 60));
        return new Response("{}", { status: 200 });
      }
      return new Response(null, { status: 204 });
    },
  });
  env.window.navigator.clipboard = { writeText: async (s) => { copied.push(s); } };
  env.window.RTCPeerConnection = class FakePC extends EventTarget {
    constructor() { super(); this.iceGatheringState = "complete"; this.localDescription = { sdp: "v=0\r\n" }; }
    createDataChannel() { return Object.assign(new EventTarget(), { readyState: "connecting", close() {} }); }
    async createOffer() { return { type: "offer", sdp: "v=0\r\n" }; }
    async setLocalDescription(d) { this.localDescription = d; }
    close() {}
  };
  globalThis.RTCPeerConnection = env.window.RTCPeerConnection;

  try {
    const mount = env.document.getElementById("open-mount");
    const cl = await p2p.mountP2pReceiver(mount, "P2PROOM12345678", () => {});
    assert.match(mount.textContent, /Too many requests/);
    mount.querySelectorAll("button").find((b) => /Try again/.test(b.textContent)).click();
    await new Promise((r) => setTimeout(r, 40));
    assert.match(mount.textContent, /temporarily unavailable/);
    mount.querySelectorAll("button").find((b) => /Try again/.test(b.textContent)).click();
    await new Promise((r) => setTimeout(r, 40));
    assert.ok(mount.querySelectorAll("button").find((b) => /Connect & receive/.test(b.textContent)), "3rd retry must succeed using preserved in-tab key");
    cl();

    // Sender cancel disables copy/share SYNCHRONOUSLY while DELETE is pending
    const $ = (id) => env.document.getElementById(id);
    const st = { files: [], signEnabled: false, setSealed: () => {} };
    await p2p.startP2pSender({ $, st, note: "cancel-copy-guard" });
    const sealed = $("sealed-state");
    const cancelBtn = sealed.querySelectorAll("button").find((b) => /Cancel & burn/.test(b.textContent));
    const copyBtn = sealed.querySelectorAll("button").find((b) => b.textContent === "Copy");
    const urlInput = sealed.querySelectorAll("input")[0];
    copied = [];
    cancelBtn.click();
    // IMMEDIATELY (before 60ms DELETE finishes):
    assert.equal(urlInput.value, "", "URL input must clear synchronously on cancel");
    assert.equal(copyBtn.disabled, true, "Copy button must disable synchronously on cancel");
    urlInput.click();
    copyBtn.click();
    await new Promise((r) => setTimeout(r, 90));
    assert.equal(copied.length, 0, "Clicking cleared copy bar/button must NEVER copy dead P2P link");
    st.senderCleanup?.();
  } finally {
    delete globalThis.RTCPeerConnection;
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Finding 11 & 13: SW no-store bypass, exact shared whitespace, expired share 410, verifier diagnostics & DNS mismatch
// ---------------------------------------------------------------------------

test("F11 & F13: SW bypasses media cache on no-store, preserves exact shared whitespace, returns 410 on expired share, verifier diagnostics & DNS root mismatch", async () => {
  // 1. Service Worker sandbox
  const swSrc = fs.readFileSync(path.join(SITE, "sw.js"), "utf8");
  const listeners = {};
  const cacheMap = new Map([["/icon-192.png", new Response("STALE_CACHED_ICON", { status: 200 })]]);
  let netCalls = 0;
  let nowMs = 1_700_000_000_000;
  const origNow = Date.now;
  Date.now = () => nowMs;
  const sandbox = {
    self: {
      location: { origin: "https://brave.new" },
      addEventListener: (ev, fn) => { listeners[ev] = fn; },
      skipWaiting: () => Promise.resolve(),
      clients: { claim: () => Promise.resolve() },
    },
    caches: {
      open: async () => ({
        match: async (k) => cacheMap.get(typeof k === "string" ? k : new URL(k.url).pathname) || undefined,
        put: async (k, v) => { cacheMap.set(typeof k === "string" ? k : new URL(k.url).pathname, v); },
        addAll: async () => {},
      }),
      keys: async () => [],
      delete: async () => true,
    },
    fetch: async () => { netCalls++; return new Response("FRESH_NETWORK_ICON", { status: 200 }); },
    Response, Request, URL, Map, Set, Headers, Date, crypto, TextEncoder, TextDecoder,
  };
  try {
    vm.runInNewContext(swSrc, sandbox);
    // F11: no-store bypasses MEDIA cache
    let respP;
    listeners.fetch({
      request: { method: "GET", url: "https://brave.new/icon-192.png", cache: "no-store", headers: new Headers() },
      respondWith: (p) => { respP = p; },
    });
    const freshIcon = await respP;
    assert.equal(netCalls, 1, "no-store icon fetch MUST hit network");
    assert.equal(await freshIcon.text(), "FRESH_NETWORK_ICON");

    // F13: Share target preserves leading/trailing whitespace & returns 410 after expiry
    const makeFormReq = (text) => ({
      method: "POST",
      url: "https://brave.new/_share-target",
      formData: async () => ({ get: (k) => (k === "text" ? text : ""), getAll: () => [] }),
    });
    let redirP;
    listeners.fetch({ request: makeFormReq("  keep spaces  \n"), respondWith: (p) => { redirP = p; } });
    const redir = await redirP;
    const tok1 = new URL(redir.headers.get("Location"), "https://brave.new").searchParams.get("shared");
    let getP;
    listeners.fetch({ request: { method: "GET", url: `https://brave.new/_share-handoff/${tok1}`, headers: new Headers() }, respondWith: (p) => { getP = p; } });
    const rawHandoff = new Uint8Array(await (await getP).arrayBuffer());
    const metaLen = new DataView(rawHandoff.buffer, rawHandoff.byteOffset, 4).getUint32(0, false);
    const body1 = JSON.parse(DEC.decode(rawHandoff.subarray(4, 4 + metaLen)));
    assert.equal(body1.text, "  keep spaces  \n", "Shared text MUST preserve exact leading/trailing whitespace");

    // Expired share (> 120s) returns HTTP 410
    let redir2P;
    listeners.fetch({ request: makeFormReq("will-expire"), respondWith: (p) => { redir2P = p; } });
    const tok2 = new URL((await redir2P).headers.get("Location"), "https://brave.new").searchParams.get("shared");
    nowMs += 125_000;
    let expP;
    listeners.fetch({ request: { method: "GET", url: `https://brave.new/_share-handoff/${tok2}`, headers: new Headers() }, respondWith: (p) => { expP = p; } });
    assert.equal((await expP).status, 410, "Expired share token must return HTTP 410");
  } finally {
    Date.now = origNow;
  }

  // 2. F11: verifyLiveIntegrity distinguishes HTTP error, length mismatch, and hash mismatch
  const agents = await import("../site/agents.js");
  const manifest = JSON.parse(fs.readFileSync(path.join(SITE, ".well-known", "integrity.json"), "utf8"));
  const filesMap = new Map(Object.keys(manifest.files).map((k) => [k, fs.readFileSync(path.join(SITE, k.slice(1)))]));
  const resDiag = await agents.verifyLiveIntegrity(async (url) => {
    const p = String(url).split("?")[0];
    if (p === "/.well-known/integrity.json") return new Response(JSON.stringify(manifest), { status: 200 });
    if (p === "/icon-192.png") return new Response("missing", { status: 500 });
    if (p === "/icon-512.png") return new Response(new Uint8Array(10), { status: 200 });
    if (p === "/app.js") {
      const tampered = new Uint8Array(filesMap.get("/app.js"));
      tampered[0] ^= 1;
      return new Response(tampered, { status: 200 });
    }
    return new Response(filesMap.get(p), { status: 200 });
  });
  assert.equal(resDiag.ok, false);
  const byPath = new Map(resDiag.mismatches.map((m) => [m.path, m]));
  assert.equal(byPath.get("/icon-192.png").kind, "http_error");
  assert.equal(byPath.get("/icon-512.png").kind, "length_mismatch");
  assert.equal(byPath.get("/app.js").kind, "hash_mismatch");

  // 3. F11: queryDnsTxtDoh with expectedRoot catches mismatch even when AD=false
  const oob = await import("../supply-chain/verify-release-oob.mjs");
  const goodRoot = "a".repeat(64);
  const wrongRoot = "b".repeat(64);
  const dnsRes = await oob.queryDnsTxtDoh("_release.example.invalid", async () => new Response(JSON.stringify({
    Status: 0,
    AD: false,
    Answer: [{ type: 16, data: `"v=bne1; release=1.0.0; sha256=${wrongRoot}; repo=jonashertner/brave-new"` }],
  }), { status: 200 }), goodRoot);
  assert.equal(dnsRes.ok, false);
  assert.match(dnsRes.reason, /mismatch/i);
  assert.doesNotMatch(dnsRes.reason, /hashes match/i);
});

// ---------------------------------------------------------------------------
// Finding 12 & 14: CSS mobile occlusion invariants, README/docs & plain-language UX checks
// ---------------------------------------------------------------------------

test("F12 & F14: mobile CSS invariants, README 12-tool & pubkey alignment, plain-language UX copy", () => {
  const vcss = fs.readFileSync(path.join(SITE, "views.css"), "utf8");
  assert.match(vcss, /\.burn-menu\.is-up/);
  assert.match(vcss, /\.stage-main\.has-open-menu/);
  assert.match(vcss, /\.method-card a\.inline-link\{white-space:nowrap\}/);
  assert.match(vcss, /@media\(max-width:640px\)\{[\s\S]*\.paper-card\{[^}]*max-height:none;overflow:visible/);
  // Narrow screens at ALL heights (320x900, 390x844, 520x580): seg-capsule stays in-flow on topbar row 2 (never position:fixed) so it cannot cover cards or footer
  const sc = fs.readFileSync(path.join(SITE, "styles.css"), "utf8");
  assert.doesNotMatch(sc, /\.seg-capsule\{[^}]*position:fixed/);
  assert.match(vcss, /@media\(max-width:640px\)\{[\s\S]*\.seg-capsule\{[^}]*position:relative/);
  assert.match(vcss, /@media\(max-height:780px\) and \(min-width:641px\)\{[\s\S]*\.foot\{[^}]*position:static/);
  assert.match(vcss, /@media\(max-width:768px\) and \(min-width:641px\)\{[\s\S]*\.topbar\{grid-template-columns:1fr auto 1fr/);
  assert.match(vcss, /@media\(max-width:768px\) and \(min-width:641px\)\{[\s\S]*\.brand,\.top-right,\.seg-capsule\{height:42px\}/);
  // Frosted high-contrast capsules on brand, top-right utility cluster, and footer rows
  assert.match(vcss, /\.brand,\.top-right\{[^}]*background:var\(--surface\)/);
  assert.match(vcss, /\.foot-by,\.foot-links-row\{[^}]*background:var\(--surface\)/);

  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  assert.match(readme, /Send a private note or file\./);
  assert.match(readme, /create_offline_envelope/);
  assert.match(readme, /35,613/);
  assert.match(readme, /14,007/);
  assert.match(readme, /--out \.\/files/);
  assert.equal(readme.includes("5 services"), false);

  const html = fs.readFileSync(path.join(SITE, "index.html"), "utf8");
  assert.match(html, /id="send-decision"/);
  assert.match(html, /id="send-to-addr-btn"/);
  assert.match(html, /id="pass-rm-inline"/);
  assert.match(html, /id="pass-clear"/);

  const guide = fs.readFileSync(path.join(SITE, "guide.js"), "utf8");
  assert.match(guide, /MODE_DECISION_ROWS/);
  assert.match(guide, /Service metadata & retention:/);
  assert.equal(guide.includes("Bitwarden"), false, "Unsupported 5-service comparison table must be removed");
});

// ---------------------------------------------------------------------------
// Wave 170 independent adversarial audit regressions
// ---------------------------------------------------------------------------

test("Wave 170 adversarial CLI regressions: symlinked parents, paper-seed redaction, staged .bne2 key+pass, --flag=value, file+note recovery", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "brave-w170-cli-"));
  const srv = await startLocalBraveServer();
  try {
    // 1. Symlinked directory parent works cleanly (mirrors macOS /tmp -> /private/tmp)
    const realTarget = path.join(dir, "real-out");
    fs.mkdirSync(realTarget);
    const linkParent = path.join(dir, "link-parent");
    fs.symlinkSync(realTarget, linkParent);
    const brokenLink = path.join(dir, "broken-link");
    fs.symlinkSync(path.join(dir, "does-not-exist"), brokenLink);

    const kSec = path.join(linkParent, "nested", "id.sec");
    const kPub = path.join(linkParent, "nested", "id.pub");
    const initOk = runCli(["receive-init", "--out", kSec, "--pub", kPub, "--publish", "--server", srv.url, "--json"]);
    assert.equal(initOk.status, 0, `receive-init through symlinked parent must succeed: ${initOk.stderr}`);
    const initJ = JSON.parse(initOk.stdout);
    assert.ok(fs.existsSync(kSec) && fs.existsSync(kPub));

    // Symlink-aliased --out and --pub rejected before writing
    const aliasInit = runCli(["receive-init", "--out", path.join(linkParent, "same.sec"), "--pub", path.join(realTarget, "same.sec"), "--json"]);
    assert.equal(aliasInit.status, 2);

    // 2. Broken symlink, --out="", unknown short flag -z, read-only parent all reject pre-claim (exit 2, 0 claims)
    const srcFile = path.join(dir, "payload.bin");
    const srcBytes = Buffer.from("WAVE170_EXACT_BYTES_0123456789");
    fs.writeFileSync(srcFile, srcBytes);
    const s1 = runCli(["seal", "--server", srv.url, "--burn", "--note", "hello-note-w170", "--file", srcFile, "--json"]);
    assert.equal(s1.status, 0, s1.stderr);
    const d1 = JSON.parse(s1.stdout);

    const roParent = path.join(dir, "ro-parent");
    fs.mkdirSync(roParent, { mode: 0o555 });
    for (const bad of [
      ["open", d1.url, "--out="],
      ["open", d1.url, "--out", ""],
      ["open", d1.url, "-z"],
      ["open", d1.url, "--out", path.join(brokenLink, "sub")],
      ["open", d1.url, "--out", path.join(roParent, "sub")],
      ["open", d1.url, "--out", path.join(linkParent, "coll"), "--note-out", path.join(realTarget, "coll", "note.txt")],
    ]) {
      const r = runCli([...bad, "--json"]);
      assert.equal(r.status, 2, `Expected exit 2 for ${bad.join(" ")}, got ${r.status}: ${r.stderr}`);
    }
    fs.chmodSync(roParent, 0o755);
    const stillThere = JSON.parse(runCli(["inspect", d1.url, "--server", srv.url, "--json"]).stdout);
    assert.equal(stillThere.exists, true, "All invalid preflight attempts must spend zero claims");

    // Simultaneous file + note recovery through symlinked parent
    const out1 = path.join(linkParent, "extracted");
    const note1 = path.join(linkParent, "note-saved.txt");
    const okOpen = runCli(["open", d1.url, "--out", out1, "--note-out", note1, "--json"]);
    assert.equal(okOpen.status, 0, okOpen.stderr);
    const okJ = JSON.parse(okOpen.stdout);
    assert.equal(okJ.savedFilesCount, 1);
    assert.equal(okJ.savedNotePath, path.resolve(note1));
    assert.deepEqual(fs.readFileSync(path.join(out1, "payload.bin")), srcBytes);
    assert.equal(fs.readFileSync(note1, "utf8"), "hello-note-w170");

    // 3. receive-open with raw paper seed missing --out NEVER leaks the paper seed in stderr/JSON
    const sendPq = runCli(["receive-send", initJ.receiveUrl, "--file", srcFile, "--note", "pq-note", "--upload", "--burn", "--server", srv.url, "--json"]);
    assert.equal(sendPq.status, 0, sendPq.stderr);
    const sendPqJ = JSON.parse(sendPq.stdout);
    const missOutPq = runCli(["receive-open", sendPqJ.url, "--key", initJ.paperKey, "--stage-dir", dir, "--json"]);
    assert.equal(missOutPq.status, 2);
    assert.equal(missOutPq.stderr.includes(initJ.paperKey), false, "Paper seed MUST NEVER be echoed into stderr or recoveryCommand");
    const missJ = JSON.parse(missOutPq.stderr);
    assert.equal(fs.statSync(missJ.stagedCiphertextPath).mode & 0o777, 0o600);
    const pqRecOut = path.join(dir, "pq-rec");
    const pqRec = runCli(["receive-open", missJ.stagedCiphertextPath, "--key", initJ.paperKey, "--out", pqRecOut, "--json"]);
    assert.equal(pqRec.status, 0, pqRec.stderr);
    assert.deepEqual(fs.readFileSync(path.join(pqRecOut, "payload.bin")), srcBytes);

    // 4. Staged .bne2 with passphrase rejects --pass alone (even 43-char base64url pass) with exit 2
    const b64Pass = "A".repeat(43);
    const sPass = runCli(["seal", "--server", srv.url, "--burn", "--pass", b64Pass, "--file", srcFile, "--json"]);
    const dPass = JSON.parse(sPass.stdout);
    const stagedPass = runCli(["open", dPass.url, "--pass", b64Pass, "--stage-dir", dir, "--json"]);
    assert.equal(stagedPass.status, 2);
    const stagedPath = JSON.parse(stagedPass.stderr).stagedCiphertextPath;
    const missingKey = runCli(["open", stagedPath, "--pass", b64Pass, "--out", path.join(dir, "pass-rec"), "--json"]);
    assert.equal(missingKey.status, 2, "Staged passphrase .bne2 without --key must exit 2");
    assert.match(missingKey.stderr, /requires both --key and --pass/i);
    const keyFrag = new URL(dPass.url).hash.replace(/^#p\./, "");
    const passRec = runCli(["open", stagedPath, "--key", keyFrag, "--pass", b64Pass, "--out", path.join(dir, "pass-rec"), "--json"]);
    assert.equal(passRec.status, 0, passRec.stderr);
    assert.deepEqual(fs.readFileSync(path.join(dir, "pass-rec", "payload.bin")), srcBytes);
  } finally {
    await srv.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Wave 170 adversarial browser regressions: wipe immediately unlocks hung seal/file-read & P2P 404 clears Open trap", async () => {
  let resolveSlowUpload;
  let uploadCount = 0;
  const tools = new Map();
  const env = createBrowserEnv({
    url: "https://brave.new/",
    fetch: async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith("/api/v1/blobs") && init.method === "POST") {
        uploadCount++;
        if (uploadCount === 1) {
          // Intentionally ignore AbortSignal to simulate a non-aborting delayed fetch
          return await new Promise((resolve) => {
            resolveSlowUpload = () => resolve(new Response(JSON.stringify({ id: "STALE_AFTER_WIPE_1", deleteToken: "D1" }), { status: 201, headers: { "Content-Type": "application/json" } }));
          });
        }
        return new Response(JSON.stringify({ id: "FRESH_AFTER_WIPE_2", deleteToken: "D2" }), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      if (u.endsWith("/offer")) return new Response("{}", { status: 404 });
      return new Response("{}", { status: 404 });
    },
  });
  env.window.navigator.modelContext = { registerTool: (def) => tools.set(def.name, def) };
  env.window.RTCPeerConnection = class FakePC extends EventTarget { close() {} };
  globalThis.RTCPeerConnection = env.window.RTCPeerConnection;
  try {
    await import(`../site/app.js?w170=${Date.now()}`);
    await new Promise((r) => setTimeout(r, 40));
    const $ = (id) => env.document.getElementById(id);

    // Start hung upload #1
    const p1 = tools.get("brave_seal_text").execute({ text: "hung-before-wipe", mode: "burn" });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(uploadCount, 1);

    // Wipe while upload #1 is still hanging
    const wipeRes = await tools.get("brave_wipe").execute({});
    assert.equal(wipeRes.wiped, true);
    assert.equal($("composer-state").inert, false, "Wipe MUST immediately un-inert composer");
    assert.equal($("seal-btn").disabled, false, "Wipe MUST immediately re-enable seal button");

    // Immediately seal a fresh note #2 BEFORE hung upload #1 resolves!
    const res2 = await tools.get("brave_seal_text").execute({ text: "fresh-after-wipe", mode: "burn" });
    assert.equal(res2.ok, true, `Fresh seal right after wipe must succeed, got: ${JSON.stringify(res2)}`);
    assert.equal(res2.id, "FRESH_AFTER_WIPE_2");

    // Now let stale upload #1 finish; it MUST NOT corrupt receipt #2
    resolveSlowUpload();
    const res1 = await p1;
    assert.equal(res1.ok, false);
    assert.match($("sealed-output").value, /FRESH_AFTER_WIPE_2/);

    // P2P 404 calls onClear so Open -> Send -> Open returns cleanly to Open Hub
    const p2p = await import("../site/p2p.js");
    const bne2 = await import("../site/bne2.js");
    let cleared = false;
    env.window.location.hash = `#p2p.${bne2.base64UrlEncode(new Uint8Array(32).fill(5))}`;
    await p2p.mountP2pReceiver($("open-mount"), "P2PGONE123456789", () => {}, { onClear: () => { cleared = true; } });
    assert.equal(cleared, true, "Terminal P2P 404 MUST invoke onClear so Open tab does not stay trapped");
  } finally {
    delete globalThis.RTCPeerConnection;
    env.restore();
  }
});
