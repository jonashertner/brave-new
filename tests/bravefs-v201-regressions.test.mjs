/**
 * Permanent v2.0.1 Regression Suite covering protocol, sync, CAS, WebDAV, CLI,
 * browser engine, lease revocation, archive fidelity, and release metadata parity.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SITE_DIR = path.join(ROOT, "site");
const CLI_PATH = path.join(SITE_DIR, "brave-cli.mjs");

const { LocalDirStore, HttpCasStore, openStore } = await import("../protocol/bne-store.mjs");
const nodeTree = await import("../protocol/bne-tree.mjs");
const nodeSync = await import("../protocol/bne-sync.mjs");
const webdav = await import("../protocol/bne-webdav.mjs");
const browserFs = await import("../site/bravefs-browser.js");
const { createLocalServer } = await import("../site/brave-cli.mjs");

const ENC = new TextEncoder();
const DEC = new TextDecoder();

function runCli(args) {
  return spawnSync("node", [CLI_PATH, ...args], { encoding: "utf8" });
}

test("BUG-01: syncVault resolves file-vs-directory and file-vs-empty-directory collisions without TypeError or data loss", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v201-bug01-"));
  try {
    const storeA = new LocalDirStore(path.join(tmp, "a"));
    const storeB = new LocalDirStore(path.join(tmp, "b"));
    const { vaultKey } = await nodeTree.generateVaultKey({ sigMode: "ed25519" });
    try {
      await nodeTree.initVault(storeA, vaultKey, { deviceId: "devA", sigMode: "ed25519" });
      await nodeSync.syncVault(storeB, storeA, vaultKey, { deviceId: "devB", sigMode: "ed25519" });

      // 1. File vs non-empty directory at /notes
      await nodeTree.putFile(storeA, vaultKey, "/notes", ENC.encode("file at notes"), { deviceId: "devA", sigMode: "ed25519" });
      await nodeTree.putFile(storeB, vaultKey, "/notes/todo.txt", ENC.encode("nested todo"), { deviceId: "devB", sigMode: "ed25519" });

      // 2. File vs empty directory at /emptyclash
      await nodeTree.putFile(storeA, vaultKey, "/emptyclash", ENC.encode("file at emptyclash"), { deviceId: "devA", sigMode: "ed25519" });
      await nodeTree.makeDir(storeB, vaultKey, "/emptyclash", { deviceId: "devB", sigMode: "ed25519" });

      const merged = await nodeSync.syncVault(storeA, storeB, vaultKey, { deviceId: "devA", sigMode: "ed25519" });
      assert.equal(merged.status, "merged");
      assert.equal(merged.conflicts.filter((c) => c.kind === "file-dir-collision").length, 2);

      // Verify directory /notes and /notes/todo.txt survived
      const todo = await nodeTree.readFile(storeA, vaultKey, "/notes/todo.txt");
      assert.equal(DEC.decode(todo.bytes), "nested todo");
      // Verify empty directory /emptyclash survived
      const emptyStat = await nodeTree.statPath(storeA, vaultKey, "/emptyclash");
      assert.equal(emptyStat.kind, "dir");
      // Verify both colliding files survived under deterministic .conflict- names
      const rootEntries = await nodeTree.listPath(storeA, vaultKey, "/");
      const notesConflict = rootEntries.find((e) => e.kind === "file" && e.name.startsWith("notes.conflict-"));
      const emptyConflict = rootEntries.find((e) => e.kind === "file" && e.name.startsWith("emptyclash.conflict-"));
      assert.ok(notesConflict, "Expected preserved conflict file for /notes");
      assert.ok(emptyConflict, "Expected preserved conflict file for /emptyclash");
      assert.equal(DEC.decode((await nodeTree.readFile(storeA, vaultKey, notesConflict.path)).bytes), "file at notes");
      assert.equal(DEC.decode((await nodeTree.readFile(storeA, vaultKey, emptyConflict.path)).bytes), "file at emptyclash");
      await nodeTree.verifyVaultDag(storeA, vaultKey);
    } finally {
      vaultKey.wipe();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("BUG-02 & BUG-10: acceptProposal resolves file-vs-dir collisions, preserves empty folders, refuses resurrection of deleted scope, and avoids .proposal suffix collisions", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v201-bug02-"));
  try {
    // Test BOTH browser engine and Node protocol engine
    for (const [label, api, makeStore] of [
      ["browser", browserFs, () => new browserFs.MemoryStore()],
      ["node", nodeTree, (suffix) => new LocalDirStore(path.join(tmp, suffix))],
    ]) {
      const store = makeStore(`${label}-merge`);
      const { vaultKey } = await api.generateVaultKey({ sigMode: "ed25519" });
      try {
        await api.initVault(store, vaultKey, { sigMode: "ed25519" });
        await api.makeDir(store, vaultKey, "/Work", { sigMode: "ed25519" });
        await api.makeDir(store, vaultKey, "/Work/ToDelete", { sigMode: "ed25519" });
        const lease = await api.mintLease(store, vaultKey, "/Work", { mode: "propose-rw", ttlSeconds: 3600, sigMode: "ed25519" });
        const leaseCtx = await api.parseAndVerifyLease(lease.token);

        // Owner creates file /Work/brief, empty dir /Work/OwnerEmpty, and deletes /Work/ToDelete
        await api.commitVaultMutations(store, vaultKey, [
          { op: "put", path: "/Work/brief", bytes: ENC.encode("owner file") },
          { op: "mkdir", path: "/Work/OwnerEmpty" },
          { op: "rm", path: "/Work/ToDelete", recursive: true },
        ], { sigMode: "ed25519" });

        // Agent proposes dir /Work/brief/v1.txt and empty dir /Work/AgentEmpty
        const prop = await api.proposeWriteWithLease(store, leaseCtx, [
          { op: "put", path: "/Work/brief/v1.txt", bytes: ENC.encode("agent nested") },
          { op: "mkdir", path: "/Work/AgentEmpty" },
        ]);

        await api.acceptProposal(store, vaultKey, prop.proposalSnapId, { sigMode: "ed25519" });
        const entries = await api.listPath(store, vaultKey, "/Work");
        const names = entries.map((e) => e.name);
        assert.ok(names.includes("OwnerEmpty"), `${label}: OwnerEmpty must survive`);
        assert.ok(names.includes("AgentEmpty"), `${label}: AgentEmpty must survive`);
        assert.equal(names.includes("ToDelete"), false, `${label}: owner-deleted empty dir must not resurrect`);
        const nested = await api.readFile(store, vaultKey, "/Work/brief/v1.txt");
        assert.equal(DEC.decode(nested.bytes), "agent nested");
        const conflictFile = entries.find((e) => e.kind === "file" && e.name.startsWith("brief.proposal-"));
        assert.ok(conflictFile, `${label}: colliding owner file /Work/brief must be preserved with .proposal- suffix`);
        assert.equal(DEC.decode((await api.readFile(store, vaultKey, conflictFile.path)).bytes), "owner file");

        // Owner deletes leased folder /DeletedScope -> acceptProposal MUST refuse resurrection
        await api.putFile(store, vaultKey, "/DeletedScope/old.txt", ENC.encode("secret"), { sigMode: "ed25519" });
        const lease2 = await api.mintLease(store, vaultKey, "/DeletedScope", { mode: "propose-rw", ttlSeconds: 3600, sigMode: "ed25519" });
        const ctx2 = await api.parseAndVerifyLease(lease2.token);
        await api.removePath(store, vaultKey, "/DeletedScope", { recursive: true, sigMode: "ed25519" });
        const prop2 = await api.proposeWriteWithLease(store, ctx2, [{ op: "put", path: "/DeletedScope/new.txt", bytes: ENC.encode("new") }]);
        await assert.rejects(
          () => api.acceptProposal(store, vaultKey, prop2.proposalSnapId, { sigMode: "ed25519" }),
          /deleted on main/i
        );
      } finally {
        vaultKey.wipe();
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("BUG-03, BUG-30 & QA-3: movePath/copyPath reject destination collisions & self-descendant moves, cp works in browser, and strict mkdir rejects duplicates", async () => {
  const mem = new browserFs.MemoryStore();
  const { vaultKey } = await browserFs.generateVaultKey({ sigMode: "ed25519" });
  try {
    await browserFs.initVault(mem, vaultKey, { sigMode: "ed25519" });
    await browserFs.putFile(mem, vaultKey, "/Legal/contract.txt", ENC.encode("keep me"), { sigMode: "ed25519" });
    await browserFs.putFile(mem, vaultKey, "/scratch.txt", ENC.encode("note"), { sigMode: "ed25519" });

    // Moving file onto existing folder MUST fail
    await assert.rejects(() => browserFs.movePath(mem, vaultKey, "/scratch.txt", "/Legal", { sigMode: "ed25519" }), /already exists/i);
    // Even with overwrite=true, moving file onto folder MUST fail
    await assert.rejects(() => browserFs.movePath(mem, vaultKey, "/scratch.txt", "/Legal", { overwrite: true, sigMode: "ed25519" }), /Cannot overwrite folder/i);
    // Moving folder into itself MUST fail
    await assert.rejects(() => browserFs.movePath(mem, vaultKey, "/Legal", "/Legal/sub", { sigMode: "ed25519" }), /into itself/i);
    // /Legal/contract.txt must remain intact
    assert.equal(DEC.decode((await browserFs.readFile(mem, vaultKey, "/Legal/contract.txt")).bytes), "keep me");

    // BUG-30: cp works in browser both directly and in proposeWriteWithLease
    await browserFs.copyPath(mem, vaultKey, "/scratch.txt", "/scratch-copy.txt", { sigMode: "ed25519" });
    assert.equal(DEC.decode((await browserFs.readFile(mem, vaultKey, "/scratch-copy.txt")).bytes), "note");
    const lease = await browserFs.mintLease(mem, vaultKey, "/", { mode: "propose-rw", ttlSeconds: 3600, sigMode: "ed25519" });
    const leaseCtx = await browserFs.parseAndVerifyLease(lease.token);
    const cpProp = await browserFs.proposeWriteWithLease(mem, leaseCtx, [{ op: "cp", from: "/scratch.txt", to: "/scratch-prop.txt" }]);
    assert.ok(cpProp.proposalSnapId);

    // QA-3: strict mkdir rejects duplicate folder without adding a snapshot
    const headBefore = await mem.getHead("main");
    await assert.rejects(() => browserFs.makeDir(mem, vaultKey, "/Legal", { strict: true, sigMode: "ed25519" }), /already exists/i);
    assert.equal(await mem.getHead("main"), headBefore);
  } finally {
    vaultKey.wipe();
  }
});

test("BUG-04 & BUG-07: Concurrent writes serialize cleanly with zero lost updates, CAS rejects stale heads, and MemoryStore.copyToStore refuses overwriting existing vault", async () => {
  const mem = new browserFs.MemoryStore();
  const { vaultKey } = await browserFs.generateVaultKey({ sigMode: "ed25519" });
  try {
    await browserFs.initVault(mem, vaultKey, { sigMode: "ed25519" });
    await Promise.all([
      browserFs.putFile(mem, vaultKey, "/a.txt", ENC.encode("a"), { sigMode: "ed25519" }),
      browserFs.putFile(mem, vaultKey, "/b.txt", ENC.encode("b"), { sigMode: "ed25519" }),
      browserFs.putFile(mem, vaultKey, "/c.txt", ENC.encode("c"), { sigMode: "ed25519" }),
    ]);
    const names = (await browserFs.listPath(mem, vaultKey, "/")).map((e) => e.name).sort();
    assert.deepEqual(names, ["a.txt", "b.txt", "c.txt"]);

    // CAS mismatch on MemoryStore.putHead rejects stale expectedPrevSnapId
    await assert.rejects(
      () => mem.putHead("main", "a".repeat(64), { expectedPrevSnapId: "b".repeat(64) }),
      /Head conflict/i
    );

    // BUG-07: copyToStore refuses overwriting an existing vault
    const occupied = new browserFs.MemoryStore();
    await occupied.putHead("main", "f".repeat(64));
    await assert.rejects(() => mem.copyToStore(occupied), /already contains a private file system/i);
    assert.equal(await occupied.getHead("main"), "f".repeat(64));
  } finally {
    vaultKey.wipe();
  }
});

test("BUG-11, BUG-12 & QA-6: listProposals diffs against baseSnapId with dir diffs, vaultLog places head first as Current, and revokeLease rotates keys & blocks proposals", async () => {
  const mem = new browserFs.MemoryStore();
  const { vaultKey } = await browserFs.generateVaultKey({ sigMode: "ed25519" });
  try {
    await browserFs.initVault(mem, vaultKey, { sigMode: "ed25519" });
    await browserFs.putFile(mem, vaultKey, "/Legal/a.txt", ENC.encode("base"), { sigMode: "ed25519" });
    const lease = await browserFs.mintLease(mem, vaultKey, "/Legal", { mode: "propose-rw", ttlSeconds: 3600, sigMode: "ed25519", label: "Reviewer" });
    const leaseCtx = await browserFs.parseAndVerifyLease(lease.token);

    // Owner concurrently adds /Legal/contract.pdf on main
    await browserFs.putFile(mem, vaultKey, "/Legal/contract.pdf", ENC.encode("%PDF-1.4"), { sigMode: "ed25519" });

    // Agent proposes adding /Legal/summary.txt and empty dir /Legal/Notes (2 steps: seq=1, seq=2)
    await browserFs.proposeWriteWithLease(mem, leaseCtx, [{ op: "put", path: "/Legal/summary.txt", bytes: ENC.encode("summary") }]);
    const p2 = await browserFs.proposeWriteWithLease(mem, leaseCtx, [{ op: "mkdir", path: "/Legal/Notes" }]);

    // BUG-11: listProposals MUST diff against baseSnapId (NOT falsely mark owner's contract.pdf as deleted!)
    const props = await browserFs.listProposals(mem, vaultKey);
    const p2Info = props.find((p) => p.snapId === p2.proposalSnapId);
    assert.ok(p2Info?.verified);
    assert.deepEqual(p2Info.diff.added.map((x) => x.path), ["/Legal/summary.txt"]);
    assert.deepEqual(p2Info.diff.deleted, []);
    assert.deepEqual(p2Info.diff.addedDirs, ["/Legal/Notes"]);
    assert.equal(p2Info.concurrentMainChange, true);
    assert.equal(p2Info.leaseRevoked, false);

    // Accept p2 -> BUG-12: heads/main must be log[0] with isCurrent=true and seq > proposal seq
    const acc = await browserFs.acceptProposal(mem, vaultKey, p2.proposalSnapId, { sigMode: "ed25519" });
    const log = await browserFs.vaultLog(mem, vaultKey);
    assert.equal(log[0].snapId, acc.snapId);
    assert.equal(log[0].isCurrent, true);
    assert.equal(log[0].kind, "commit");
    assert.ok(log[0].seq > 2);

    // QA-6: Lease revocation blocks new proposals from revoked lease and rotates folder keys
    const leaseRev = await browserFs.mintLease(mem, vaultKey, "/Legal", { mode: "propose-rw", ttlSeconds: 3600, sigMode: "ed25519" });
    const ctxRev = await browserFs.parseAndVerifyLease(leaseRev.token);
    const stagedBefore = await browserFs.proposeWriteWithLease(mem, ctxRev, [{ op: "put", path: "/Legal/later.txt", bytes: ENC.encode("late") }]);
    const revRes = await browserFs.revokeLease(mem, vaultKey, { leaseId: leaseRev.leaseId, subtreePath: "/Legal", rotateKeys: true, sigMode: "ed25519" });
    assert.equal(revRes.keysRotated, true);
    assert.ok(revRes.revokedLeaseIds.includes(leaseRev.leaseId));

    const propsAfterRev = await browserFs.listProposals(mem, vaultKey);
    const revPropInfo = propsAfterRev.find((p) => p.snapId === stagedBefore.proposalSnapId);
    assert.equal(revPropInfo.leaseRevoked, true);
    await assert.rejects(
      () => browserFs.acceptProposal(mem, vaultKey, stagedBefore.proposalSnapId, { sigMode: "ed25519" }),
      /revoked by owner/i
    );
  } finally {
    vaultKey.wipe();
  }
});

test("BUG-15: HTTP CAS rejects dangling snapId, enforces Compare-And-Swap on /cas/heads/:ref, and rejects dangling proposals", async () => {
  const srv = createLocalServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const base = `http://127.0.0.1:${srv.address().port}`;
    const fakeSnap = "deadbeef".repeat(8);

    // Dangling snapId on heads/main -> 409
    const rHead = await fetch(`${base}/cas/heads/main`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ snapId: fakeSnap }),
    });
    assert.equal(rHead.status, 409);

    // Dangling proposal -> 409
    const rProp = await fetch(`${base}/cas/proposals/${fakeSnap}`, { method: "PUT" });
    assert.equal(rProp.status, 409);

    // Real HttpCasStore + CAS conflict on stale expectedPrevSnapId
    const cas = new HttpCasStore(base);
    const { vaultKey } = await nodeTree.generateVaultKey({ sigMode: "ed25519" });
    try {
      const init = await nodeTree.initVault(cas, vaultKey, { sigMode: "ed25519" });
      await assert.rejects(
        () => cas.putHead("main", init.headSnapId, { expectedPrevSnapId: "0".repeat(64) }),
        (err) => err?.code === "CAS_CONFLICT"
      );
    } finally {
      vaultKey.wipe();
    }
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test("BUG-21, BUG-23, BUG-24, BUG-25, BUG-26, BUG-27, BUG-28, BUG-29 & BUG-31: offline empty dirs, FileList depth, CLI subcommands, paper seed ed25519, S3 token, DirectoryHandleStore caps, WebDAV 403, and v2.0.1 parity", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v201-misc-"));
  try {
    // BUG-21: Offline archive preserves empty directories across Node & Browser
    const mem = new browserFs.MemoryStore();
    const { vaultKey } = await browserFs.generateVaultKey({ sigMode: "ed25519" });
    try {
      await browserFs.initVault(mem, vaultKey, { sigMode: "ed25519" });
      await browserFs.makeDir(mem, vaultKey, "/EmptyBox", { sigMode: "ed25519" });
      await browserFs.putFile(mem, vaultKey, "/doc.txt", ENC.encode("hello"), { sigMode: "ed25519" });
      const exp = await browserFs.exportSubtreeOffline(mem, vaultKey, { subtreePath: "/", format: "bundle" });
      const unpacked = await browserFs.extractOfflineArchive(exp.archiveBytes, { unlockCode: exp.unlockCode });
      assert.ok(unpacked.dirs.includes("/EmptyBox"));
      const nodeOutDir = path.join(tmp, "offline-out");
      await nodeTree.extractOfflineArchive(exp.archiveBytes, { unlockCode: exp.unlockCode, outDir: nodeOutDir });
      assert.equal(fs.statSync(path.join(nodeOutDir, "EmptyBox")).isDirectory(), true);

      // BUG-26: ed25519 paper seed (BRAVEFS-SEED-V1E-...) round-trips without PQ downgrade failure
      assert.ok(vaultKey.paperSeed.startsWith("BRAVEFS-SEED-V1E-"));
      const recEd = await browserFs.loadVaultKey(vaultKey.paperSeed);
      assert.equal(recEd.sigMode, "ed25519");
      await browserFs.verifyVaultDag(mem, recEd);
      recEd.wipe();
    } finally {
      vaultKey.wipe();
    }

    // BUG-23: MemoryStore.fromFileList ignores nested backup/heads/main
    const loaded = await browserFs.MemoryStore.fromFileList([
      { webkitRelativePath: "v/heads/main", name: "main", async text() { return "a".repeat(64); }, async arrayBuffer() { return ENC.encode("a".repeat(64)).buffer; } },
      { webkitRelativePath: "v/backup/heads/main", name: "main", async text() { return "b".repeat(64); }, async arrayBuffer() { return ENC.encode("b".repeat(64)).buffer; } },
    ]);
    assert.equal(await loaded.getHead("main"), "a".repeat(64));

    // BUG-28: DirectoryHandleStore enforces maxBytes cap and checks hasObj without calling file.arrayBuffer()
    let arrayBufferCalls = 0;
    const fakeDir = {
      name: "cap-test",
      async getDirectoryHandle() {
        return {
          async getFileHandle() {
            return {
              async getFile() {
                return {
                  size: browserFs.MAX_CAS_OBJ_BYTES + 1,
                  async arrayBuffer() { arrayBufferCalls++; return new ArrayBuffer(0); },
                };
              },
            };
          },
        };
      },
    };
    const dhStore = new browserFs.DirectoryHandleStore(fakeDir);
    assert.equal(await dhStore.hasObj("a".repeat(64)), true);
    assert.equal(arrayBufferCalls, 0, "hasObj must not read object bytes");
    await assert.rejects(() => dhStore.getObj("a".repeat(64)), /exceeds maximum size limit/i);

    // BUG-27: openStore("s3://...") propagates AWS_SESSION_TOKEN
    const prevEnv = { ...process.env };
    try {
      process.env.AWS_ENDPOINT_URL = "https://s3.us-east-1.amazonaws.com";
      process.env.AWS_ACCESS_KEY_ID = "ASIAEXAMPLE";
      process.env.AWS_SECRET_ACCESS_KEY = "secret";
      process.env.AWS_SESSION_TOKEN = "SESSION_TOK_V201";
      const s3 = openStore("s3://bucket/prefix");
      assert.equal(s3.sessionToken, "SESSION_TOK_V201");
    } finally {
      for (const k of ["AWS_ENDPOINT_URL", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]) {
        if (prevEnv[k] === undefined) delete process.env[k];
        else process.env[k] = prevEnv[k];
      }
    }

    // BUG-24, BUG-25 & BUG-29: CLI init rollback safety, import-offline --secret <pass>, restore, discard-proposal
    const badKeyDir = path.join(tmp, "key-dir");
    fs.mkdirSync(badKeyDir);
    const storeDir = path.join(tmp, "cli-store");
    const initFail = runCli(["fs", "init", storeDir, "--key", badKeyDir, "--force", "--sig-mode", "ed25519"]);
    assert.notEqual(initFail.status, 0);
    assert.equal(fs.existsSync(path.join(storeDir, "heads", "main")), false, "Failed key write must not initialize heads/main");

    const keyPath = path.join(tmp, "owner.bravefs-key");
    const initOk = runCli(["fs", "init", storeDir, "--key", keyPath, "--sig-mode", "ed25519", "--json"]);
    assert.equal(initOk.status, 0, initOk.stderr);
    const head0 = JSON.parse(initOk.stdout).headSnapId;

    const srcFile = path.join(tmp, "note.txt");
    fs.writeFileSync(srcFile, "archive-secret-content");
    assert.equal(runCli(["fs", "add", storeDir, "--key", keyPath, srcFile, "--to", "/note.txt", "--sig-mode", "ed25519"]).status, 0);

    const archFile = path.join(tmp, "pw.bravefs");
    assert.equal(runCli(["fs", "export-offline", storeDir, "--key", keyPath, "--pass", "pw-only-secret", "--out", archFile]).status, 0);
    const impOut = path.join(tmp, "imp-out");
    const impOk = runCli(["fs", "import-offline", archFile, "--secret", "pw-only-secret", "--out", impOut, "--json"]);
    assert.equal(impOk.status, 0, impOk.stderr);
    assert.equal(fs.readFileSync(path.join(impOut, "note.txt"), "utf8"), "archive-secret-content");

    // CLI fs restore & fs discard-proposal
    const restRes = runCli(["fs", "restore", storeDir, "--key", keyPath, head0, "--sig-mode", "ed25519", "--json"]);
    assert.equal(restRes.status, 0, restRes.stderr);
    const discRes = runCli(["fs", "discard-proposal", storeDir, "--key", keyPath, "a".repeat(64), "--json"]);
    assert.equal(discRes.status, 0, discRes.stderr);

    // BUG-31: WebDAV MOVE onto / returns 403
    const wdStore = new LocalDirStore(path.join(tmp, "wd"));
    const { vaultKey: wdKey } = await nodeTree.generateVaultKey({ sigMode: "ed25519" });
    await nodeTree.initVault(wdStore, wdKey, { sigMode: "ed25519" });
    await nodeTree.putFile(wdStore, wdKey, "/a.txt", ENC.encode("x"), { sigMode: "ed25519" });
    const wdSrv = await webdav.startWebDavMount({ store: wdStore, vaultKey: wdKey, port: 0, sigMode: "ed25519" });
    try {
      const auth = "Basic " + Buffer.from(`${wdSrv.username}:${wdSrv.token}`).toString("base64");
      const r = await fetch(`${wdSrv.baseUrl}/a.txt`, { method: "MOVE", headers: { Authorization: auth, Destination: `${wdSrv.baseUrl}/` } });
      assert.equal(r.status, 403);
    } finally {
      await wdSrv.close();
      wdKey.wipe();
    }

    // BUG-29 & BUG-33: Version 2.0.2 unified across all manifests & Permissions-Policy clean
    assert.equal(JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version, "2.0.2");
    assert.equal(JSON.parse(fs.readFileSync(path.join(ROOT, "worker/package.json"), "utf8")).version, "2.0.2");
    assert.equal(JSON.parse(fs.readFileSync(path.join(SITE_DIR, ".well-known/agent.json"), "utf8")).version, "2.0.2");
    assert.equal(JSON.parse(fs.readFileSync(path.join(SITE_DIR, ".well-known/mcp/server-card.json"), "utf8")).version, "2.0.2");
    assert.equal(JSON.parse(fs.readFileSync(path.join(ROOT, "supply-chain/RELEASE-MANIFEST.json"), "utf8")).release, "2.0.2");
    assert.equal(fs.readFileSync(path.join(SITE_DIR, "_headers"), "utf8").includes("interest-cohort"), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
