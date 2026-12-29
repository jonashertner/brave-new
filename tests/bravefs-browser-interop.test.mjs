// Bit-exact bidirectional wire interoperability tests between Node protocol/bne-tree.mjs (brave-cli fs)
// and pure-browser site/bravefs-browser.js (brave.new -> Files).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { LocalDirStore } from "../protocol/bne-store.mjs";
import * as nodeTree from "../protocol/bne-tree.mjs";
import * as browserFs from "../site/bravefs-browser.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();

/**
 * Copies a LocalDirStore directory on disk into a browser MemoryStore (mirroring webkitdirectory / File System Access API)
 * and back, verifying zero data loss across storage boundaries.
 */
async function localDirToMemoryStore(rootDir) {
  const mem = new browserFs.MemoryStore();
  for (const [sub, ext, kind] of [["objects", ".obj", "obj"], ["snaps", ".snap", "snap"]]) {
    const dir = path.join(rootDir, sub);
    if (!fs.existsSync(dir)) continue;
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(ext)) continue;
      const id = f.slice(0, -ext.length);
      const bytes = new Uint8Array(fs.readFileSync(path.join(dir, f)));
      if (kind === "obj") await mem.putObj(id, bytes);
      else await mem.putSnap(id, bytes);
    }
  }
  const headsDir = path.join(rootDir, "heads");
  if (fs.existsSync(headsDir)) {
    for (const ref of fs.readdirSync(headsDir)) {
      const val = fs.readFileSync(path.join(headsDir, ref), "utf8").trim();
      await mem.putHead(ref, val);
    }
  }
  const propsDir = path.join(rootDir, "proposals");
  if (fs.existsSync(propsDir)) {
    for (const id of fs.readdirSync(propsDir)) {
      await mem.putProposal(id);
    }
  }
  return mem;
}

async function memoryStoreToLocalDir(mem, rootDir) {
  const local = new LocalDirStore(rootDir);
  for (const id of await mem.listObjs()) {
    await local.putObj(id, await mem.getObj(id));
  }
  for (const id of await mem.listSnaps()) {
    await local.putSnap(id, await mem.getSnap(id));
  }
  const heads = await mem.getHeads();
  for (const [ref, snapId] of Object.entries(heads)) {
    await local.putHead(ref, snapId);
  }
  for (const pid of await mem.listProposals()) {
    await local.putProposal(pid);
  }
  return local;
}

test("Direction 1 (Node CLI -> Browser): Node-created hybrid vault, encrypted key, leases, and .bravefs archive open & verify bit-for-bit in site/bravefs-browser.js", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bravefs-node-to-browser-"));
  try {
    const storeDir = path.join(tmp, "store");
    const localStore = new LocalDirStore(storeDir);
    const { vaultKey: nodeKey, keyFileText } = await nodeTree.generateVaultKey({
      label: "Node Origin Vault",
      passphrase: "correct-horse-interop",
      sigMode: "hybrid",
    });
    await nodeTree.initVault(localStore, nodeKey, { deviceId: "cli-host" });
    await nodeTree.putFile(localStore, nodeKey, "/Legal/brief.txt", ENC.encode("Confidential legal brief from CLI"));
    await nodeTree.putFile(localStore, nodeKey, "/Private/diary.txt", ENC.encode("Owner-only secret diary"));

    // Mint both a read-only lease and a propose-rw lease in Node
    const roLeaseNode = await nodeTree.mintLease(localStore, nodeKey, "/Legal", { mode: "ro", ttlSeconds: 3600, label: "Outside Counsel" });
    const rwLeaseNode = await nodeTree.mintLease(localStore, nodeKey, "/Legal", { mode: "propose-rw", ttlSeconds: 3600, label: "Research Assistant" });

    // Export offline .bravefs archive in Node
    const offArchive = await nodeTree.exportSubtreeOffline(localStore, nodeKey, { subtreePath: "/", format: "bundle" });

    // Transfer raw opaque store bytes into Browser MemoryStore
    const memStore = await localDirToMemoryStore(storeDir);

    // 1. Browser unlocks Argon2id-encrypted .bravefs-key AND verifies paper seed produces identical vaultId
    const bKey = await browserFs.loadVaultKey(keyFileText, { passphrase: "correct-horse-interop" });
    assert.equal(bKey.vaultId, nodeKey.vaultId, "vaultId must match bit-for-bit between Node and Browser");
    assert.equal(bKey.ownerEdPubHex, nodeKey.ownerEdPubHex);
    assert.equal(bKey.ownerSlhPubHex, nodeKey.ownerSlhPubHex);
    assert.equal(bKey.safetyWords, nodeKey.safetyWords);
    assert.equal(bKey.paperSeed, nodeKey.paperSeed);

    const bKeyFromPaper = await browserFs.loadVaultKey(nodeKey.paperSeed);
    assert.equal(bKeyFromPaper.vaultId, nodeKey.vaultId);
    bKeyFromPaper.wipe();

    // 2. Browser verifies complete Ed25519 + SLH-DSA-SHAKE-256f DAG created by Node
    const dag = await browserFs.verifyVaultDag(memStore, bKey);
    assert.equal(dag.ok, true);
    assert.equal(dag.snapshotsVerified, 3);
    assert.equal(dag.hybridPqSignatures, 3);

    // 3. Browser reads exact plaintext bytes written by Node
    const readBrief = await browserFs.readFile(memStore, bKey, "/Legal/brief.txt");
    assert.equal(DEC.decode(readBrief.bytes), "Confidential legal brief from CLI");

    // 4. Browser opens Node-minted read-only lease: can read /Legal/brief.txt, strictly denied /Private/diary.txt
    const bRoLease = await browserFs.parseAndVerifyLease(roLeaseNode.token);
    const roList = await browserFs.listPath(memStore, bRoLease, "/Legal");
    assert.deepEqual(roList.map((e) => e.name), ["brief.txt"]);
    const roRead = await browserFs.readFile(memStore, bRoLease, "/Legal/brief.txt");
    assert.equal(DEC.decode(roRead.bytes), "Confidential legal brief from CLI");
    await assert.rejects(() => browserFs.readFile(memStore, bRoLease, "/Private/diary.txt"), /outside leased folder/i);

    // 5. Browser stages an edit proposal using Node-minted propose-rw lease, then Node accepts & verifies it!
    const bRwLease = await browserFs.parseAndVerifyLease(rwLeaseNode.token);
    const prop = await browserFs.proposeWriteWithLease(memStore, bRwLease, [
      { op: "put", path: "/Legal/notes.md", bytes: ENC.encode("Browser agent proposed summary") },
    ], { authorNote: "Add notes.md from browser" });
    assert.ok(prop.proposalSnapId);

    // Mirror browser proposal back to Node LocalDirStore and verify Node lists, verifies, and accepts it!
    const mergedDir = path.join(tmp, "merged");
    const nodeStore2 = await memoryStoreToLocalDir(memStore, mergedDir);
    const nodeProps = await nodeTree.listProposals(nodeStore2, nodeKey);
    assert.equal(nodeProps.length, 1);
    assert.equal(nodeProps[0].verified, true);
    assert.deepEqual(nodeProps[0].diff.added.map((a) => a.path), ["/Legal/notes.md"]);

    const accepted = await nodeTree.acceptProposal(nodeStore2, nodeKey, prop.proposalSnapId);
    assert.ok(accepted.snapId);
    const nodeReadNotes = await nodeTree.readFile(nodeStore2, nodeKey, "/Legal/notes.md");
    assert.equal(DEC.decode(nodeReadNotes.bytes), "Browser agent proposed summary");
    const finalNodeDag = await nodeTree.verifyVaultDag(nodeStore2, nodeKey);
    assert.equal(finalNodeDag.ok, true);

    // 6. Browser extracts Node-exported .bravefs offline archive bit-for-bit
    const unpacked = await browserFs.extractOfflineArchive(offArchive.archiveBytes, { unlockCode: offArchive.unlockCode });
    assert.equal(unpacked.files.length, 2);
    const byPath = new Map(unpacked.files.map((f) => [f.path, DEC.decode(f.bytes)]));
    assert.equal(byPath.get("/Legal/brief.txt"), "Confidential legal brief from CLI");
    assert.equal(byPath.get("/Private/diary.txt"), "Owner-only secret diary");

    bKey.wipe();
    nodeKey.wipe();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Direction 2 (Browser -> Node CLI): Browser-created hybrid vault, Shamir 2-of-3 split, lease, restore, and .bravefs archive verify bit-for-bit in Node protocol/bne-tree.mjs", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bravefs-browser-to-node-"));
  try {
    const memStore = new browserFs.MemoryStore();
    const { vaultKey: bKey, keyFileText } = await browserFs.generateVaultKey({
      label: "Browser Origin Vault",
      passphrase: "browser-pass-interop",
      sigMode: "hybrid",
    });
    await browserFs.initVault(memStore, bKey, { deviceId: "browser" });
    const s1 = await browserFs.putFile(memStore, bKey, "/Work/plan.md", ENC.encode("v1 original plan"));
    await browserFs.putFile(memStore, bKey, "/Work/plan.md", ENC.encode("v2 modified plan"));
    // Test forward-monotonic snapshot restore in browser
    await browserFs.restoreSnapshot(memStore, bKey, s1.snapId);
    const afterRestore = await browserFs.readFile(memStore, bKey, "/Work/plan.md");
    assert.equal(DEC.decode(afterRestore.bytes), "v1 original plan");

    // Mint lease, split 2-of-3 Shamir shares, and export .bravefs offline archive in Browser
    const bLease = await browserFs.mintLease(memStore, bKey, "/Work", { mode: "ro", ttlSeconds: 3600, label: "CLI Reader" });
    const shares = await browserFs.splitVaultKeyShares(bKey, 2, 3);
    const bArchive = await browserFs.exportSubtreeOffline(memStore, bKey, { subtreePath: "/", format: "bundle" });

    // Write opaque Browser store to disk for Node CLI
    const diskDir = path.join(tmp, "disk-store");
    const nodeStore = await memoryStoreToLocalDir(memStore, diskDir);

    // 1. Node unlocks Browser's encrypted .bravefs-key, paper seed, AND 2-of-3 Shamir shares
    const nKey = await nodeTree.loadVaultKey(keyFileText, { passphrase: "browser-pass-interop" });
    assert.equal(nKey.vaultId, bKey.vaultId);
    assert.equal(nKey.safetyWords, bKey.safetyWords);

    const nFromPaper = await nodeTree.loadVaultKey(bKey.paperSeed);
    assert.equal(nFromPaper.vaultId, bKey.vaultId);
    nFromPaper.wipe();

    const nFromShares = await nodeTree.recoverVaultKeyFromShares([shares[0], shares[2]]);
    assert.equal(nFromShares.vaultKey.vaultId, bKey.vaultId);
    nFromShares.vaultKey.wipe();

    // 2. Node verifies full Ed25519 + SLH-DSA DAG (including forward-monotonic restore snapshot!)
    const nDag = await nodeTree.verifyVaultDag(nodeStore, nKey);
    assert.equal(nDag.ok, true);
    assert.equal(nDag.snapshotsVerified, 4);
    assert.equal(nDag.hybridPqSignatures, 4);

    // 3. Node verifies Browser-minted lease and reads /Work/plan.md
    const nLease = await nodeTree.parseAndVerifyLease(bLease.token, { expectedVaultKey: nKey });
    const nRead = await nodeTree.readFile(nodeStore, nLease, "/Work/plan.md");
    assert.equal(DEC.decode(nRead.bytes), "v1 original plan");

    // 4. Node extracts Browser-exported .bravefs archive bit-for-bit
    const nUnpacked = await nodeTree.extractOfflineArchive(bArchive.archiveBytes, { unlockCode: bArchive.unlockCode });
    assert.equal(nUnpacked.files.length, 1);
    assert.equal(nUnpacked.files[0].path, "/Work/plan.md");
    assert.equal(DEC.decode(nUnpacked.files[0].bytes), "v1 original plan");

    bKey.wipe();
    nKey.wipe();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
