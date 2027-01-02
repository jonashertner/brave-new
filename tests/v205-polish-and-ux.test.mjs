import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SITE_DIR = path.join(ROOT, "site");
const CLI_PATH = path.join(SITE_DIR, "brave-cli.mjs");

function runCliAsync(args, { cwd = ROOT, env = {}, input = null, timeoutMs = 45000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd,
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`CLI timed out after ${timeoutMs}ms: ${args.join(" ")}`));
    }, timeoutMs);
    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr });
    });
    if (input !== null) child.stdin.write(input);
    child.stdin.end();
  });
}

async function startLocalBraveServer(dataDir) {
  const child = spawn(process.execPath, [CLI_PATH, "serve", "--host", "127.0.0.1", "--port", "0", "--data-dir", dataDir], {
    cwd: ROOT,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  const url = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Server failed to start:\n${out}`)), 15000);
    const onData = (chunk) => {
      out += chunk.toString("utf8");
      const m = /http:\/\/127\.0\.0\.1:(\d+)/.exec(out);
      if (m) {
        clearTimeout(timer);
        resolve(`http://127.0.0.1:${m[1]}`);
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Server exited early (${code}):\n${out}`));
    });
  });
  return {
    url,
    async close() {
      child.kill("SIGTERM");
      await new Promise((r) => child.once("exit", r));
    },
  };
}

function runMcpSession(baseUrl, requests, timeoutMs = 45000) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, "mcp", "--server", baseUrl], {
      cwd: ROOT,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let buf = "";
    let stderr = "";
    const responses = new Map();
    const expectedIds = requests.filter((r) => r.id !== undefined).map((r) => r.id);
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`MCP session timed out (${responses.size}/${expectedIds.length}): ${stderr}`));
    }, timeoutMs);

    let nextIdx = 0;
    const sendNext = () => {
      if (nextIdx >= requests.length) return;
      const req = requests[nextIdx++];
      child.stdin.write(JSON.stringify(req) + "\n");
      if (req.id === undefined) sendNext();
    };

    child.stdout.on("data", (d) => {
      buf += d.toString("utf8");
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const line of lines) {
        const t = line.trim();
        if (!t) continue;
        const msg = JSON.parse(t);
        if (msg.id !== undefined) responses.set(msg.id, msg);
        if (responses.size >= expectedIds.length) {
          clearTimeout(timer);
          child.stdin.end();
          child.kill("SIGTERM");
          resolve(responses);
          return;
        }
        sendNext();
      }
    });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    sendNext();
  });
}

test("v2.0.5 Early Hints /styles.css preload Link carries exact matching integrity SRI across _headers, Worker, CLI, and live serve", async () => {
  const integrity = JSON.parse(fs.readFileSync(path.join(SITE_DIR, ".well-known/integrity.json"), "utf8"));
  const expectedCssSri = integrity.files["/styles.css"].sri;
  assert.match(expectedCssSri, /^sha256-[A-Za-z0-9+/=]{43,44}$/);

  const expectedPreload = `</styles.css>; rel=preload; as=style; integrity="${expectedCssSri}"`;
  const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
  assert.ok(indexHtml.includes(`<link rel="stylesheet" href="/styles.css" integrity="${expectedCssSri}">`), "index.html stylesheet SRI mismatch");

  for (const rel of ["site/_headers", "worker/src/index.ts", "scripts/cli-core.mjs", "site/brave-cli.mjs"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(src.includes(expectedPreload), `${rel} must carry matching styles.css preload integrity attribute`);
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v205-sri-"));
  const srv = await startLocalBraveServer(path.join(tmp, "data"));
  try {
    const res = await fetch(`${srv.url}/`, { headers: { Accept: "text/html" } });
    assert.equal(res.status, 200);
    const link = res.headers.get("link") || "";
    assert.ok(link.includes(expectedPreload), `Live local server Link header missing styles.css integrity: ${link}`);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v2.0.5 CLI and MCP one-time PQ prekey publishing (--prekeys-out) and #pq.<id> / offline .pivault opening via .json backup", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v205-prekeys-"));
  const srv = await startLocalBraveServer(path.join(tmp, "data"));
  try {
    // Reject invalid flag combinations before doing work
    const badNoPublish = await runCliAsync(["receive-init", "--prekeys-out", path.join(tmp, "bad.json")]);
    assert.equal(badNoPublish.status, 2);
    assert.match(badNoPublish.stderr, /--prekeys-out requires --publish/i);

    const badCount = await runCliAsync(["receive-init", "--publish", "--prekeys-out", path.join(tmp, "bad2.json"), "--prekeys", "33", "--server", srv.url]);
    assert.equal(badCount.status, 2);
    assert.match(badCount.stderr, /between 1 and 32/i);

    // Publish identity with 3 signed one-time PQ prekeys
    const secPath = path.join(tmp, "recipient.sec");
    const prekeysPath = path.join(tmp, "recipient-prekeys.json");
    const initRes = await runCliAsync([
      "receive-init",
      "--out", secPath,
      "--prekeys-out", prekeysPath,
      "--prekeys", "3",
      "--label", "CLI Prekey Test",
      "--publish",
      "--server", srv.url,
      "--json",
    ]);
    assert.equal(initRes.status, 0, initRes.stderr);
    const initData = JSON.parse(initRes.stdout);
    assert.equal(initData.prekeysUploaded, 3);
    assert.equal(initData.prekeysPath, prekeysPath);
    assert.match(initData.prekeySignerPubHex, /^[0-9a-f]{64}$/);
    assert.match(initData.receiveUrl, /\/to\/[A-Za-z0-9_-]+#v\.[A-Za-z0-9_-]{43}$/);

    const prekeysStat = fs.statSync(prekeysPath);
    assert.equal(prekeysStat.mode & 0o777, 0o600, "prekeys backup must be written mode 0600");
    const prekeysDoc = JSON.parse(fs.readFileSync(prekeysPath, "utf8"));
    assert.equal(prekeysDoc.inboxId, initData.pubId);
    assert.equal(Object.keys(prekeysDoc.keys).length, 3);

    // Send a burn-after-read drop to the #v.-pinned link; must consume 1 signed one-time prekey
    const sendRes = await runCliAsync([
      "receive-send",
      initData.receiveUrl,
      "--note", "Forward-secret one-time CLI drop",
      "--burn",
      "--json",
    ]);
    assert.equal(sendRes.status, 0, sendRes.stderr);
    const sendData = JSON.parse(sendRes.stdout);
    assert.equal(sendData.usedOneTimePrekey, true);
    assert.ok(sendData.prekeyId && prekeysDoc.keys[sendData.prekeyId]);
    assert.ok(sendData.url.endsWith(`#pq.${sendData.prekeyId}`));

    // Wrong #pq.<unknown> must fail BEFORE claiming the hosted blob
    const fakeHashUrl = sendData.url.replace(`#pq.${sendData.prekeyId}`, "#pq.ZZZZZZZZZZZZZZZZ");
    const wrongOpen = await runCliAsync(["receive-open", fakeHashUrl, "--key", prekeysPath]);
    assert.equal(wrongOpen.status, 2);
    assert.match(wrongOpen.stderr, /Nothing was claimed/i);

    // Now open the real #pq.<prekeyId> URL with the .json prekey backup
    const openRes = await runCliAsync(["receive-open", sendData.url, "--key", prekeysPath, "--json"]);
    assert.equal(openRes.status, 0, openRes.stderr);
    const openData = JSON.parse(openRes.stdout);
    assert.equal(openData.note, "Forward-secret one-time CLI drop");
    assert.equal(openData.burned, true);

    // Verify offline .pivault recovery using .json prekey backup (rtag-matched)
    const sendRes2 = await runCliAsync([
      "receive-send",
      initData.receiveUrl,
      "--note", "Offline staged prekey recovery",
      "--burn",
      "--json",
    ]);
    assert.equal(sendRes2.status, 0, sendRes2.stderr);
    const sendData2 = JSON.parse(sendRes2.stdout);
    assert.equal(sendData2.usedOneTimePrekey, true);
    const claimResp = await fetch(`${srv.url}/api/v1/blobs/${encodeURIComponent(sendData2.id)}/claim`, { method: "POST" });
    assert.equal(claimResp.status, 200);
    const stagedPivault = path.join(tmp, "staged-prekey.pivault");
    fs.writeFileSync(stagedPivault, Buffer.from(await claimResp.arrayBuffer()));

    const offlineOpen = await runCliAsync(["receive-open", stagedPivault, "--key", prekeysPath, "--json"]);
    assert.equal(offlineOpen.status, 0, offlineOpen.stderr);
    assert.equal(JSON.parse(offlineOpen.stdout).note, "Offline staged prekey recovery");

    // Verify MCP create_pq_identity (with prekeysOutPath) -> seal_to_recipient -> open_pivault (.json backup)
    const mcpSec = path.join(tmp, "mcp.sec");
    const mcpPrekeys = path.join(tmp, "mcp-prekeys.json");
    const initMcpRes = await runMcpSession(srv.url, [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } } },
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "create_pq_identity", arguments: { outSecPath: mcpSec, prekeysOutPath: mcpPrekeys, prekeyCount: 2, publish: true } } },
    ]);
    const mcpIdData = initMcpRes.get(2).result.structuredContent;
    assert.equal(mcpIdData.prekeysUploaded, 2);
    assert.equal(mcpIdData.prekeysPath, mcpPrekeys);

    const mcpSealRes = await runMcpSession(srv.url, [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } } },
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "seal_to_recipient", arguments: { recipientUrl: mcpIdData.receiveUrl, note: "MCP one-time secret", mode: "burn" } } },
    ]);
    const mcpSealed = mcpSealRes.get(2).result.structuredContent;
    assert.equal(mcpSealed.usedOneTimePrekey, true);

    const mcpOpenRes = await runMcpSession(srv.url, [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } } },
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "open_pivault", arguments: { target: mcpSealed.url, secPath: mcpPrekeys } } },
    ]);
    const mcpOpened = mcpOpenRes.get(2).result.structuredContent;
    assert.equal(mcpOpened.note, "MCP one-time secret");
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v2.0.5 CLI fs add accepts multiple files and directories in one single signed snapshot", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v205-bulkadd-"));
  try {
    const storeDir = path.join(tmp, "vault-store");
    const keyPath = path.join(tmp, "vault.bravefs-key");
    const initRes = await runCliAsync(["fs", "init", storeDir, "--key", keyPath, "--sig-mode", "ed25519", "--json"]);
    assert.equal(initRes.status, 0, initRes.stderr);

    const srcDir = path.join(tmp, "src");
    fs.mkdirSync(path.join(srcDir, "nested", "deep"), { recursive: true });
    const f1 = path.join(srcDir, "alpha.txt");
    const f2 = path.join(srcDir, "beta.txt");
    const nestedDir = path.join(srcDir, "nested");
    fs.writeFileSync(f1, "alpha body");
    fs.writeFileSync(f2, "beta body");
    fs.writeFileSync(path.join(nestedDir, "gamma.txt"), "gamma body");
    fs.writeFileSync(path.join(nestedDir, "deep", "delta.txt"), "delta body");

    const addRes = await runCliAsync([
      "fs", "add", storeDir, "--key", keyPath,
      f1, f2, nestedDir,
      "--to", "/batch",
      "--json",
    ]);
    assert.equal(addRes.status, 0, addRes.stderr);
    const addData = JSON.parse(addRes.stdout);
    assert.equal(addData.seq, 1, "All files and folders must commit in one single snapshot (seq=1)");
    assert.equal(addData.filesAdded, 4);

    for (const [vpath, expected] of [
      ["/batch/alpha.txt", "alpha body"],
      ["/batch/beta.txt", "beta body"],
      ["/batch/nested/gamma.txt", "gamma body"],
      ["/batch/nested/deep/delta.txt", "delta body"],
    ]) {
      const catRes = await runCliAsync(["fs", "cat", storeDir, "--key", keyPath, vpath]);
      assert.equal(catRes.status, 0, catRes.stderr);
      assert.equal(catRes.stdout, expected);
    }

    // Duplicate basename in one batch must be rejected cleanly
    const dupDir = path.join(tmp, "dup");
    fs.mkdirSync(dupDir, { recursive: true });
    const dupF1 = path.join(dupDir, "alpha.txt");
    fs.writeFileSync(dupF1, "duplicate");
    const dupRes = await runCliAsync(["fs", "add", storeDir, "--key", keyPath, f1, dupF1, "--to", "/dup"]);
    assert.notEqual(dupRes.status, 0);
    assert.match(dupRes.stderr, /Duplicate destination path/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v2.0.5 WebDAV mount supports custom username/authToken, rclone/curl commands, and preserves strict auth and Origin guards", async () => {
  const { openStore } = await import("../protocol/bne-store.mjs");
  const tree = await import("../protocol/bne-tree.mjs");
  const { startWebDavMount } = await import("../protocol/bne-webdav.mjs");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "brave-v205-dav-"));
  try {
    const store = openStore(path.join(tmp, "store"));
    const { vaultKey: vk } = await tree.generateVaultKey({ label: "DAV Ergonomics", sigMode: "ed25519" });
    await tree.initVault(store, vk, { sigMode: "ed25519" });
    await tree.putFile(store, vk, "/hello.txt", new TextEncoder().encode("webdav ok"), { sigMode: "ed25519" });

    // Weak token and invalid username rejected
    await assert.rejects(() => startWebDavMount({ store, vaultKey: vk, authToken: "short" }), /at least 12 characters/i);
    await assert.rejects(() => startWebDavMount({ store, vaultKey: vk, username: "bad:user" }), /Invalid WebDAV username/i);

    const mounted = await startWebDavMount({
      store,
      vaultKey: vk,
      username: "alice",
      authToken: "custom-secret-token-2027",
      sigMode: "ed25519",
    });
    try {
      assert.equal(mounted.username, "alice");
      assert.equal(mounted.token, "custom-secret-token-2027");
      assert.ok(mounted.mountCommands.rclone.includes('--webdav-user "alice"'));
      assert.ok(mounted.mountCommands.rclone.includes("custom-secret-token-2027"));
      assert.ok(mounted.mountCommands.curl.includes('-u "alice:custom-secret-token-2027"'));

      const unauth = await fetch(`${mounted.baseUrl}/`, { method: "PROPFIND" });
      assert.equal(unauth.status, 401);

      const goodAuth = "Basic " + Buffer.from("alice:custom-secret-token-2027", "utf8").toString("base64");
      const evilOrigin = await fetch(`${mounted.baseUrl}/`, {
        method: "PROPFIND",
        headers: { Authorization: goodAuth, Origin: "https://evil.example" },
      });
      assert.equal(evilOrigin.status, 403);

      const okDav = await fetch(`${mounted.baseUrl}/`, {
        method: "PROPFIND",
        headers: { Authorization: goodAuth, Depth: "1" },
      });
      assert.equal(okDav.status, 207);
      const xml = await okDav.text();
      assert.ok(xml.includes("hello.txt"));
    } finally {
      await mounted.close();
      vk.wipe();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v2.0.5 browser Files UX helpers: conflict parser and recovery backup verification", async () => {
  const { parseConflictEntryPath, verifyRecoveryBackupMatches } = await import("../site/files.js");
  const bfs = await import("../site/bravefs-browser.js");

  // Conflict path parser (sync + proposal + non-conflict)
  const sync1 = parseConflictEntryPath("/Documents/report.conflict-macbook-a1b2c3d4.pdf");
  assert.deepEqual(sync1, {
    kind: "sync",
    conflictPath: "/Documents/report.conflict-macbook-a1b2c3d4.pdf",
    originalPath: "/Documents/report.pdf",
    conflictName: "report.conflict-macbook-a1b2c3d4.pdf",
    originalName: "report.pdf",
    tag: "macbook (a1b2c3d4)",
  });

  const syncNoExt = parseConflictEntryPath("/README.conflict-phone-01234567");
  assert.equal(syncNoExt?.originalPath, "/README");

  const prop1 = parseConflictEntryPath("/notes.proposal-deadbeef.md");
  assert.equal(prop1?.kind, "proposal");
  assert.equal(prop1?.originalPath, "/notes.md");

  const prop2 = parseConflictEntryPath("/notes.proposal-deadbeef-2.md");
  assert.equal(prop2?.originalPath, "/notes.md");

  assert.equal(parseConflictEntryPath("/Documents/report.pdf"), null);
  assert.equal(parseConflictEntryPath("/conflict-notes.txt"), null);

  // Recovery backup verifier
  const { vaultKey: vk1 } = await bfs.generateVaultKey({ label: "Vault One", sigMode: "ed25519" });
  const { vaultKey: vk2 } = await bfs.generateVaultKey({ label: "Vault Two", sigMode: "ed25519" });
  try {
    const plainKeyText = await bfs.serializeVaultKey(vk1);
    const encKeyText = await bfs.serializeVaultKey(vk1, { passphrase: "correct horse battery" });

    const okSeed = await verifyRecoveryBackupMatches(vk1, vk1.paperSeed);
    assert.equal(okSeed.ok, true);
    assert.equal(okSeed.source, "seed");
    assert.equal(okSeed.safetyWords, vk1.safetyWords);

    const okPlain = await verifyRecoveryBackupMatches(vk1, plainKeyText);
    assert.equal(okPlain.ok, true);
    assert.equal(okPlain.source, "keyfile");

    const needPass = await verifyRecoveryBackupMatches(vk1, encKeyText);
    assert.equal(needPass.ok, false);
    assert.equal(needPass.needsPassphrase, true);

    const okEnc = await verifyRecoveryBackupMatches(vk1, encKeyText, { passphrase: "correct horse battery" });
    assert.equal(okEnc.ok, true);

    const wrongPass = await verifyRecoveryBackupMatches(vk1, encKeyText, { passphrase: "wrong password" });
    assert.equal(wrongPass.ok, false);

    const wrongVault = await verifyRecoveryBackupMatches(vk1, vk2.paperSeed);
    assert.equal(wrongVault.ok, false);
    assert.match(wrongVault.error, /different vault/i);

    // Typoed seed checksum rejected
    const badSeed = vk1.paperSeed.slice(0, -1) + (vk1.paperSeed.endsWith("A") ? "B" : "A");
    const typoRes = await verifyRecoveryBackupMatches(vk1, badSeed);
    assert.equal(typoRes.ok, false);
  } finally {
    vk1.wipe();
    vk2.wipe();
  }
});
