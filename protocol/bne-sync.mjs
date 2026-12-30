/**
 * brave.fs Stage 2: Multi-Device Encrypted Sync & Deterministic 3-Way Tree Merge
 *
 * Zero plaintext ever leaves a device.
 *   1. Exchanges only missing content-addressed encrypted objects and signed snapshots.
 *   2. Verifies EVERY incoming Ed25519 + SLH-DSA-SHAKE-256f snapshot signature,
 *      vaultId binding, cycle freedom, sequence monotonicity, and object hash
 *      BEFORE accepting into local state.
 *   3. Rejects unaccepted proposal snapshots on heads/main and refuses rollback to ancestors.
 *   4. Fast-forwards cleanly when one side is a verified ancestor of the other.
 *   5. Performs a deterministic 3-way encrypted tree merge on concurrent divergence,
 *      creating a signed 2-parent merge snapshot (parentSnapIds: [localHead, remoteHead]).
 *   6. On concurrent edits to the exact same path with different contents, preserves BOTH
 *      versions cleanly (<stem>.conflict-<device>-<shortHash><ext>, zero silent data loss).
 */

import path from "node:path";

const DEC = new TextDecoder();

let cachedTreeMod = null;
async function loadTreeMod() {
  if (cachedTreeMod) return cachedTreeMod;
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_NEW_BNE_TREE__) {
    cachedTreeMod = globalThis.__BRAVE_NEW_BNE_TREE__;
    return cachedTreeMod;
  }
  cachedTreeMod = await import("./bne-tree.mjs");
  return cachedTreeMod;
}

/**
 * Collects every object ID referenced by a verified snapshot (metaObj + dir manifests + files + chunks).
 */
async function collectSnapshotObjectIds(store, rec, vaultId, treeMod) {
  const objIds = new Set();
  objIds.add(rec.snap.metaObjId);
  objIds.add(rec.snap.rootObjId);

  const dirWriteKey = rec.snap.kind === "proposal"
    ? rec.meta.proposedSubtreeWriteKeyHex
    : rec.meta.rootDirWriteKeyHex;

  const dk = await treeMod.deriveDirKeys(dirWriteKey, vaultId);
  try {
    async function walk(dirObjId, dirReadKey) {
      objIds.add(dirObjId);
      const manifest = await treeMod.readDirManifest(store, dirObjId, dirReadKey, { expectedVaultId: vaultId });
      for (const e of manifest.entries) {
        if (e.kind === "file") {
          objIds.add(e.objId);
          if (e.chunked) {
            const idxCt = await store.getObj(e.objId);
            if (!idxCt) throw new Error(`Missing chunk index object ${e.objId}`);
            const idx = await treeMod.openObject(idxCt, e.key, {
              expectedObjId: e.objId,
              expectedKind: treeMod.OBJ_KIND_FILE_INDEX,
            });
            const parsed = JSON.parse(DEC.decode(idx.bytes));
            for (const ch of parsed.chunks || []) objIds.add(ch.objId);
          }
        } else if (e.kind === "dir") {
          await walk(e.objId, e.readKey);
        }
      }
    }
    await walk(rec.snap.rootObjId, dk.dirReadKey);
  } finally {
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
  }
  return objIds;
}

/**
 * Downloads all ancestor snapshots and objects reachable from startSnapId from srcStore,
 * verifies EVERY snapshot signature, cycle freedom, sequence monotonicity, genesis reachability,
 * and object hash against vaultKey BEFORE writing verified artifacts into dstStore.
 */
async function pullAndVerifyDag(
  srcStore,
  dstStore,
  startSnapId,
  vaultKey,
  treeMod,
  { allowProposalRoot = false } = {}
) {
  if (!startSnapId) return { pulledSnaps: 0, pulledObjs: 0, verifiedMap: new Map() };

  // Phase 1: Verify directly against srcStore BEFORE committing anything to dstStore!
  const verifiedMap = new Map();
  const order = [];
  let genesisCount = 0;

  const rootRec = await treeMod.verifyAndReadSnapshot(srcStore, startSnapId, {
    vaultKey,
    verifyTree: true,
    allowProposal: allowProposalRoot,
  });
  verifiedMap.set(startSnapId, rootRec);
  order.push(startSnapId);
  if (rootRec.snap.kind === "commit" && (rootRec.snap.parentSnapIds || []).length === 0) {
    if (rootRec.snap.seq !== 0) throw new Error(`Remote genesis snapshot ${startSnapId} must have seq=0`);
    genesisCount++;
  }

  const stack = (rootRec.snap.parentSnapIds || []).map((pid, idx) => ({
    id: pid,
    allowProposal: rootRec.snap.kind === "proposal" ? true : idx >= 1,
  }));

  while (stack.length > 0) {
    const item = stack.pop();
    const id = item.id;
    if (verifiedMap.has(id)) {
      if (!item.allowProposal && verifiedMap.get(id).snap.kind !== "commit") {
        throw new Error(`Remote DAG primary commit parent ${id} cannot be a proposal`);
      }
      continue;
    }
    const rec = await treeMod.verifyAndReadSnapshot(srcStore, id, {
      vaultKey,
      verifyTree: true,
      allowProposal: item.allowProposal,
    });
    verifiedMap.set(id, rec);
    order.push(id);
    const parents = rec.snap.parentSnapIds || [];
    if (rec.snap.kind === "commit" && parents.length === 0) {
      if (rec.snap.seq !== 0) throw new Error(`Remote genesis snapshot ${id} must have seq=0`);
      genesisCount++;
    }
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      if (pid === id) throw new Error(`Remote DAG cycle detected at ${id}`);
      const childAllowsProposal = rec.snap.kind === "proposal" ? true : i >= 1;
      if (!verifiedMap.has(pid)) {
        stack.push({ id: pid, allowProposal: childAllowsProposal });
      } else if (!childAllowsProposal && verifiedMap.get(pid).snap.kind !== "commit") {
        throw new Error(`Remote DAG primary commit parent ${pid} cannot be a proposal`);
      }
    }
  }

  // Full 3-color DFS cycle detection across all edges
  const color = new Map();
  function dfsCheck(nodeId) {
    color.set(nodeId, 1);
    const rec = verifiedMap.get(nodeId);
    for (const pid of rec.snap.parentSnapIds || []) {
      const c = color.get(pid) || 0;
      if (c === 1) throw new Error(`Remote DAG cycle detected at ${nodeId} -> ${pid}`);
      if (c === 0) dfsCheck(pid);
    }
    color.set(nodeId, 2);
  }
  dfsCheck(startSnapId);

  // Enforce DAG monotonicity and lineage rules before accepting
  for (const [id, rec] of verifiedMap.entries()) {
    const parents = rec.snap.parentSnapIds || [];
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      const pRec = verifiedMap.get(pid);
      if (!pRec) throw new Error(`Remote DAG missing parent snapshot ${pid}`);
      if (rec.snap.kind === "commit") {
        if (i === 0 && pRec.snap.kind !== "commit") {
          throw new Error(`Remote DAG commit ${id} primary parent ${pid} must be a commit`);
        }
        if (pRec.snap.kind === "commit" && rec.snap.seq <= pRec.snap.seq) {
          throw new Error(`Remote DAG rollback/seq violation at ${id}`);
        }
      } else if (rec.snap.kind === "proposal") {
        if (pRec.snap.kind === "proposal") {
          if (pRec.snap.signer?.leaseId !== rec.snap.signer?.leaseId) {
            throw new Error(`Remote proposal ${id} chained across mismatched leases`);
          }
          if (rec.snap.seq <= pRec.snap.seq) {
            throw new Error(`Remote proposal sequence violation at ${id}`);
          }
        } else if (pid !== rec.meta.leaseAuth.baseSnapId) {
          throw new Error(`Remote proposal ${id} references forged base parent ${pid}`);
        }
      }
    }
  }

  if (genesisCount === 0) {
    throw new Error(`Remote DAG from ${startSnapId} does not reach a valid seq=0 genesis snapshot`);
  }

  // Phase 2: Copy verified objects and snapshots (oldest-first) into dstStore
  let pulledSnaps = 0;
  let pulledObjs = 0;
  const copiedObjs = new Set();

  for (const id of order.reverse()) {
    const rec = verifiedMap.get(id);
    const objIds = await collectSnapshotObjectIds(srcStore, rec, vaultKey.vaultId, treeMod);
    for (const oid of objIds) {
      if (copiedObjs.has(oid)) continue;
      copiedObjs.add(oid);
      if (!(await dstStore.hasObj(oid))) {
        const bytes = await srcStore.getObj(oid);
        if (!bytes) throw new Error(`Source store missing verified object ${oid}`);
        await dstStore.putObj(oid, bytes);
        pulledObjs++;
      }
    }
    if (!(await dstStore.hasSnap(id))) {
      const snapBytes = await srcStore.getSnap(id);
      if (!snapBytes) throw new Error(`Source store missing snapshot ${id}`);
      await dstStore.putSnap(id, snapBytes);
      pulledSnaps++;
    }
  }

  return { pulledSnaps, pulledObjs, verifiedMap };
}

/**
 * Pushes all snapshots and encrypted objects reachable from startSnapId from localStore to remoteStore.
 */
async function pushDag(localStore, remoteStore, startSnapId, vaultKey, treeMod, { allowProposalRoot = false } = {}) {
  if (!startSnapId) return { pushedSnaps: 0, pushedObjs: 0 };

  const visited = new Map();
  const order = [];
  const stack = [{ id: startSnapId, allowProposal: allowProposalRoot }];
  while (stack.length > 0) {
    const { id, allowProposal } = stack.pop();
    if (visited.has(id)) continue;
    const rec = await treeMod.verifyAndReadSnapshot(localStore, id, {
      vaultKey,
      verifyTree: false,
      allowProposal,
    });
    visited.set(id, rec);
    if (await remoteStore.hasSnap(id)) {
      continue;
    }
    order.push(id);
    const parents = rec.snap.parentSnapIds || [];
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      if (!visited.has(pid)) {
        stack.push({ id: pid, allowProposal: rec.snap.kind === "proposal" || i >= 1 });
      }
    }
  }

  let pushedSnaps = 0;
  let pushedObjs = 0;
  const pushedObjSet = new Set();

  for (const id of order.reverse()) {
    const rec = visited.get(id);
    const objIds = await collectSnapshotObjectIds(localStore, rec, vaultKey.vaultId, treeMod);
    for (const oid of objIds) {
      if (pushedObjSet.has(oid)) continue;
      pushedObjSet.add(oid);
      if (!(await remoteStore.hasObj(oid))) {
        const bytes = await localStore.getObj(oid);
        if (!bytes) throw new Error(`Local store missing object ${oid}`);
        await remoteStore.putObj(oid, bytes);
        pushedObjs++;
      }
    }
    if (!(await remoteStore.hasSnap(id))) {
      const snapBytes = await localStore.getSnap(id);
      await remoteStore.putSnap(id, snapBytes);
      pushedSnaps++;
    }
  }

  return { pushedSnaps, pushedObjs };
}

async function getAncestors(store, startSnapId, vaultKey, treeMod) {
  const map = new Map();
  if (!startSnapId) return map;
  const queue = [{ id: startSnapId, allowProposal: false }];
  while (queue.length > 0) {
    const { id, allowProposal } = queue.shift();
    if (map.has(id)) continue;
    const rec = await treeMod.verifyAndReadSnapshot(store, id, {
      vaultKey,
      verifyTree: false,
      allowProposal,
    });
    map.set(id, rec);
    const parents = rec.snap.parentSnapIds || [];
    for (let i = 0; i < parents.length; i++) {
      const pid = parents[i];
      if (!map.has(pid)) {
        queue.push({ id: pid, allowProposal: rec.snap.kind === "proposal" || i >= 1 });
      }
    }
  }
  return map;
}

function sanitizeConflictTag(deviceId) {
  const clean = String(deviceId || "remote").toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24);
  return clean || "remote";
}

export function buildConflictPath(originalPath, remoteDeviceId, remoteContentHash) {
  const dir = path.posix.dirname(originalPath);
  const base = path.posix.basename(originalPath);
  const tag = sanitizeConflictTag(remoteDeviceId);
  const shortHash = String(remoteContentHash || "00000000").slice(0, 8);
  const suffix = `.conflict-${tag}-${shortHash}`;
  const dot = base.lastIndexOf(".");
  const rawExt = dot > 0 ? base.slice(dot) : "";
  const ext = rawExt.length > 0 && rawExt.length <= 32 && suffix.length + rawExt.length < 255 ? rawExt : "";
  const rawStem = ext ? base.slice(0, dot) : base;
  const maxStem = Math.max(1, 255 - suffix.length - ext.length);
  let stem = "";
  for (const ch of Array.from(rawStem)) {
    if (stem.length + ch.length > maxStem) break;
    stem += ch;
  }
  if (!stem) stem = "f";
  const conflictName = `${stem}${suffix}${ext}`;
  return dir === "/" ? `/${conflictName}` : `${dir}/${conflictName}`;
}

async function flattenCommitSnap(store, rec, vaultId, treeMod) {
  if (!rec) return { files: new Map(), dirs: new Set() };
  const dk = await treeMod.deriveDirKeys(rec.meta.rootDirWriteKeyHex, vaultId);
  try {
    return await treeMod.flattenReadableTree(store, rec.snap.rootObjId, dk.dirReadKeyHex, "/", {
      expectedVaultId: vaultId,
    });
  } finally {
    dk.dirWriteKey.fill(0);
    dk.dirReadKey.fill(0);
    dk.dirWriteWrapKey.fill(0);
  }
}

/**
 * Rebuilds a fresh encrypted BNE-TREE directly from merged file entry records + directories,
 * reusing existing encrypted file objects (zero unnecessary re-encryption of unchanged files!).
 */
async function buildEncryptedTreeFromFlat(store, mergedFiles, mergedDirs, vaultId, treeMod) {
  const root = treeMod.createEmptyDirNode();

  const ensureDir = (dirPath) => {
    const segs = treeMod.splitVaultPath(dirPath);
    let cur = root;
    cur.dirty = true;
    for (const seg of segs) {
      let next = cur.children.get(seg);
      if (!next) {
        next = treeMod.createEmptyDirNode();
        cur.children.set(seg, next);
      } else if (next.kind !== "dir") {
        throw new Error(`Tree merge invariant violated: expected directory at segment ${seg} in ${dirPath}`);
      }
      next.dirty = true;
      cur = next;
    }
    return cur;
  };

  for (const d of [...mergedDirs].sort()) {
    if (d !== "/") ensureDir(d);
  }

  for (const [fullPath, entry] of [...mergedFiles.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const segs = treeMod.splitVaultPath(fullPath);
    if (segs.length === 0) continue;
    const parentPath = segs.length > 1 ? "/" + segs.slice(0, -1).join("/") : "/";
    const name = segs[segs.length - 1];
    const parent = ensureDir(parentPath);
    const existing = parent.children.get(name);
    if (existing && existing.kind === "dir") {
      throw new Error(`Tree merge invariant violated: file ${fullPath} collides with directory`);
    }
    parent.children.set(name, {
      name,
      kind: "file",
      objId: entry.objId,
      key: entry.key,
      chunked: Boolean(entry.chunked),
      size: entry.size,
      mtime: entry.mtime || Date.now(),
      mime: entry.mime || treeMod.guessMime(name),
      tags: Array.isArray(entry.tags) ? [...entry.tags] : [],
      contentHash: entry.contentHash,
    });
    parent.dirty = true;
  }

  return treeMod.persistWritableTree(store, root, vaultId);
}

function collectAncestorDirs(vaultPath, outSet) {
  const parts = String(vaultPath || "").split("/").filter(Boolean);
  for (let i = 1; i < parts.length; i++) {
    outSet.add("/" + parts.slice(0, i).join("/"));
  }
}

/**
 * Performs a deterministic 3-way encrypted tree merge of (base, local, remote):
 *   - Non-conflicting additions/edits/deletions combine cleanly
 *   - Identical concurrent edits coalesce cleanly
 *   - Concurrent divergent edits to the same path preserve BOTH versions
 *   - Edit vs delete preserves the edited version (zero silent data loss)
 *   - File-vs-directory and file-vs-empty-directory collisions preserve BOTH cleanly
 */
export function computeThreeWayTreeMerge(baseFlat, localFlat, remoteFlat, { remoteDeviceId = "remote" } = {}) {
  const mergedFiles = new Map();
  const fileOrigin = new Map(); // "local" | "remote" | "both"
  const mergedDirs = new Set();
  const conflicts = [];

  const allPaths = new Set([
    ...baseFlat.files.keys(),
    ...localFlat.files.keys(),
    ...remoteFlat.files.keys(),
  ]);

  const sameFile = (a, b) => {
    if (!a && !b) return true;
    if (!a || !b) return false;
    return a.contentHash === b.contentHash && a.size === b.size;
  };

  for (const p of [...allPaths].sort()) {
    const b = baseFlat.files.get(p) || null;
    const l = localFlat.files.get(p) || null;
    const r = remoteFlat.files.get(p) || null;

    if (sameFile(l, r)) {
      if (l) {
        mergedFiles.set(p, l);
        fileOrigin.set(p, "both");
      }
      continue;
    }
    if (sameFile(b, l)) {
      // Local unchanged; take remote change (add, edit, or delete)
      if (r) {
        mergedFiles.set(p, r);
        fileOrigin.set(p, "remote");
      }
      continue;
    }
    if (sameFile(b, r)) {
      // Remote unchanged; take local change (add, edit, or delete)
      if (l) {
        mergedFiles.set(p, l);
        fileOrigin.set(p, "local");
      }
      continue;
    }

    // True concurrent divergence on the same path!
    if (l && r) {
      // Both edited/added different content -> preserve BOTH!
      mergedFiles.set(p, l);
      fileOrigin.set(p, "local");
      let conflictPath = buildConflictPath(p, remoteDeviceId, r.contentHash);
      let counter = 2;
      while (mergedFiles.has(conflictPath) || allPaths.has(conflictPath)) {
        conflictPath = buildConflictPath(p, `${remoteDeviceId}-${counter++}`, r.contentHash);
      }
      mergedFiles.set(conflictPath, { ...r, name: path.posix.basename(conflictPath) });
      fileOrigin.set(conflictPath, "remote");
      conflicts.push({
        kind: "both-modified",
        path: p,
        keptLocalPath: p,
        preservedRemotePath: conflictPath,
        localHash: l.contentHash,
        remoteHash: r.contentHash,
      });
    } else if (l && !r) {
      // Local modified while remote deleted -> preserve local edit (zero silent data loss)
      mergedFiles.set(p, l);
      fileOrigin.set(p, "local");
      conflicts.push({
        kind: "modify-delete",
        path: p,
        resolution: "preserved-local-edit",
        localHash: l.contentHash,
      });
    } else if (!l && r) {
      // Remote modified while local deleted -> preserve remote edit (zero silent data loss)
      mergedFiles.set(p, r);
      fileOrigin.set(p, "remote");
      conflicts.push({
        kind: "delete-modify",
        path: p,
        resolution: "preserved-remote-edit",
        remoteHash: r.contentHash,
      });
    }
  }

  // Merge empty/explicit directories deterministically
  const allDirs = new Set([...baseFlat.dirs, ...localFlat.dirs, ...remoteFlat.dirs]);
  allDirs.delete("/");
  for (const d of [...allDirs].sort()) {
    const inB = baseFlat.dirs.has(d);
    const inL = localFlat.dirs.has(d);
    const inR = remoteFlat.dirs.has(d);
    if (inL && inR) mergedDirs.add(d);
    else if (!inB && (inL || inR)) mergedDirs.add(d);
  }
  // Keep any directory that still has surviving files or surviving subdirectories underneath it
  let changed = true;
  while (changed) {
    changed = false;
    for (const d of allDirs) {
      if (mergedDirs.has(d)) continue;
      const inB = baseFlat.dirs.has(d);
      const inL = localFlat.dirs.has(d);
      const inR = remoteFlat.dirs.has(d);
      if (inB && (inL !== inR)) {
        const pref = d + "/";
        let hasDesc = false;
        for (const fp of mergedFiles.keys()) {
          if (fp.startsWith(pref)) { hasDesc = true; break; }
        }
        if (!hasDesc) {
          for (const md of mergedDirs) {
            if (md.startsWith(pref)) { hasDesc = true; break; }
          }
        }
        if (hasDesc) {
          mergedDirs.add(d);
          changed = true;
        }
      }
    }
  }

  // Resolve file-vs-directory and file-vs-empty-directory collisions deterministically (zero crash, zero data loss)
  const requiredDirs = new Set();
  for (const d of mergedDirs) {
    if (d !== "/") {
      requiredDirs.add(d);
      collectAncestorDirs(d, requiredDirs);
    }
  }
  for (const fp of mergedFiles.keys()) {
    collectAncestorDirs(fp, requiredDirs);
  }

  for (const p of [...mergedFiles.keys()].sort()) {
    if (!requiredDirs.has(p)) continue;
    const entry = mergedFiles.get(p);
    const origin = fileOrigin.get(p) || "remote";
    const tag = origin === "local" ? "local" : remoteDeviceId;
    mergedFiles.delete(p);
    fileOrigin.delete(p);
    let conflictPath = buildConflictPath(p, tag, entry.contentHash);
    let counter = 2;
    while (mergedFiles.has(conflictPath) || allPaths.has(conflictPath) || requiredDirs.has(conflictPath)) {
      conflictPath = buildConflictPath(p, `${tag}-${counter++}`, entry.contentHash);
    }
    mergedFiles.set(conflictPath, { ...entry, name: path.posix.basename(conflictPath) });
    fileOrigin.set(conflictPath, origin);
    collectAncestorDirs(conflictPath, requiredDirs);
    conflicts.push({
      kind: "file-dir-collision",
      path: p,
      keptDirPath: p,
      preservedFilePath: conflictPath,
      fileHash: entry.contentHash,
    });
  }

  return { mergedFiles, mergedDirs, conflicts };
}

/**
 * Syncs verified pending proposals bidirectionally between localStore and remoteStore,
 * pruning any proposals already accepted into the verified main DAG or explicitly discarded.
 */
async function syncProposals(localStore, remoteStore, vaultKey, treeMod, headSnapId = null) {
  const localProps = new Set(await localStore.listProposals());
  const remoteProps = new Set(await remoteStore.listProposals());
  const closedIds = new Set();

  if (headSnapId) {
    try {
      const anc = await getAncestors(localStore, headSnapId, vaultKey, treeMod);
      for (const [id, rec] of anc.entries()) {
        if (rec.snap.kind === "proposal") closedIds.add(id);
      }
      const headRec = anc.get(headSnapId);
      if (Array.isArray(headRec?.meta?.discardedProposalIds)) {
        for (const id of headRec.meta.discardedProposalIds) closedIds.add(id);
      }
    } catch {}
  }
  if (typeof localStore.listDeletedProposals === "function") {
    for (const id of await localStore.listDeletedProposals()) closedIds.add(id);
  }
  if (typeof remoteStore.listDeletedProposals === "function") {
    for (const id of await remoteStore.listDeletedProposals()) closedIds.add(id);
  }

  for (const pid of closedIds) {
    if (localProps.has(pid)) {
      await localStore.deleteProposal(pid).catch(() => {});
      localProps.delete(pid);
    } else if (typeof localStore.markProposalDeleted === "function") {
      await localStore.markProposalDeleted(pid).catch(() => {});
    }
    if (remoteProps.has(pid)) {
      await remoteStore.deleteProposal(pid).catch(() => {});
      remoteProps.delete(pid);
    } else if (typeof remoteStore.markProposalDeleted === "function") {
      await remoteStore.markProposalDeleted(pid).catch(() => {});
    }
  }

  let pulledProposals = 0;
  let pushedProposals = 0;

  for (const pid of remoteProps) {
    if (closedIds.has(pid)) continue;
    if (!localProps.has(pid)) {
      try {
        const pull = await pullAndVerifyDag(remoteStore, localStore, pid, vaultKey, treeMod, {
          allowProposalRoot: true,
        });
        const rec = pull.verifiedMap.get(pid);
        if (rec && rec.snap.kind === "proposal") {
          await localStore.putProposal(pid);
          pulledProposals++;
        }
      } catch {
        // Ignore unverified / tampered remote proposals rather than poisoning local queue
      }
    }
  }
  for (const pid of localProps) {
    if (closedIds.has(pid)) continue;
    if (!remoteProps.has(pid)) {
      try {
        const rec = await treeMod.verifyAndReadSnapshot(localStore, pid, {
          vaultKey,
          verifyTree: false,
          allowProposal: true,
        });
        if (rec.snap.kind === "proposal") {
          await pushDag(localStore, remoteStore, pid, vaultKey, treeMod, { allowProposalRoot: true });
          await remoteStore.putProposal(pid);
          pushedProposals++;
        }
      } catch {}
    }
  }
  return { pulledProposals, pushedProposals };
}

function mergeRevocationState(metaA, metaB) {
  const revokedLeaseIds = new Set();
  const revokedSubtrees = {};
  const discardedProposalIds = new Set();
  for (const m of [metaA, metaB]) {
    if (!m || typeof m !== "object") continue;
    if (Array.isArray(m.revokedLeaseIds)) {
      for (const id of m.revokedLeaseIds) {
        if (typeof id === "string" && /^[0-9a-f]{32}$/.test(id)) revokedLeaseIds.add(id);
      }
    }
    if (m.revokedSubtrees && typeof m.revokedSubtrees === "object") {
      for (const [k, v] of Object.entries(m.revokedSubtrees)) {
        const ts = Number(v);
        if (Number.isFinite(ts) && ts > (revokedSubtrees[k] || 0)) revokedSubtrees[k] = ts;
      }
    }
    if (Array.isArray(m.discardedProposalIds)) {
      for (const id of m.discardedProposalIds) {
        if (typeof id === "string" && /^[0-9a-f]{64}$/.test(id)) discardedProposalIds.add(id);
      }
    }
  }
  return {
    revokedLeaseIds: [...revokedLeaseIds].sort(),
    revokedSubtrees,
    discardedProposalIds: [...discardedProposalIds].sort(),
  };
}

/**
 * Synchronizes localStore <-> remoteStore with mandatory signature verification,
 * rollback/replay resistance, CAS head updates, and deterministic 3-way encrypted tree merging.
 */
export async function syncVault(
  localStore,
  remoteStore,
  vaultKey,
  { deviceId = "local", sigMode = null, authorNote = "", _retry = 0 } = {}
) {
  const treeMod = await loadTreeMod();
  const localHead = await localStore.getHead("main");
  const remoteHead = await remoteStore.getHead("main");

  if (!localHead && !remoteHead) {
    return { status: "empty", headSnapId: null, conflicts: [], pulledSnaps: 0, pushedSnaps: 0 };
  }

  // Validate localHead (if present) is an authentic owner-signed commit snapshot
  if (localHead) {
    await treeMod.verifyAndReadSnapshot(localStore, localHead, {
      vaultKey,
      verifyTree: false,
      allowProposal: false,
    });
  }

  // Case 1: Already identical heads
  if (localHead && remoteHead && localHead === remoteHead) {
    const propSync = await syncProposals(localStore, remoteStore, vaultKey, treeMod, localHead);
    return {
      status: "up-to-date",
      headSnapId: localHead,
      conflicts: [],
      pulledSnaps: 0,
      pulledObjs: 0,
      pushedSnaps: 0,
      pushedObjs: 0,
      ...propSync,
    };
  }

  // Case 2: Local is empty, remote has commits -> verify & pull fast-forward (commit-only root!)
  if (!localHead && remoteHead) {
    const pull = await pullAndVerifyDag(remoteStore, localStore, remoteHead, vaultKey, treeMod, {
      allowProposalRoot: false,
    });
    try {
      await localStore.putHead("main", remoteHead, { expectedPrevSnapId: null });
    } catch (err) {
      if (err?.code === "CAS_CONFLICT" && _retry < 3) {
        return syncVault(localStore, remoteStore, vaultKey, { deviceId, sigMode, authorNote, _retry: _retry + 1 });
      }
      throw err;
    }
    const propSync = await syncProposals(localStore, remoteStore, vaultKey, treeMod, remoteHead);
    return {
      status: "pulled",
      headSnapId: remoteHead,
      conflicts: [],
      pulledSnaps: pull.pulledSnaps,
      pulledObjs: pull.pulledObjs,
      pushedSnaps: 0,
      pushedObjs: 0,
      ...propSync,
    };
  }

  // Case 3: Remote is empty, local has commits -> push fast-forward with CAS
  if (localHead && !remoteHead) {
    const push = await pushDag(localStore, remoteStore, localHead, vaultKey, treeMod, {
      allowProposalRoot: false,
    });
    try {
      await remoteStore.putHead("main", localHead, { expectedPrevSnapId: null });
    } catch (err) {
      if (err?.code === "CAS_CONFLICT" && _retry < 3) {
        return syncVault(localStore, remoteStore, vaultKey, { deviceId, sigMode, authorNote, _retry: _retry + 1 });
      }
      throw err;
    }
    const propSync = await syncProposals(localStore, remoteStore, vaultKey, treeMod, localHead);
    return {
      status: "pushed",
      headSnapId: localHead,
      conflicts: [],
      pulledSnaps: 0,
      pulledObjs: 0,
      pushedSnaps: push.pushedSnaps,
      pushedObjs: push.pushedObjs,
      ...propSync,
    };
  }

  // Both localHead and remoteHead exist and differ!
  // Step A: Verify & pull remote DAG (MUST be owner-signed commit root!) without mutating local head!
  const pull = await pullAndVerifyDag(remoteStore, localStore, remoteHead, vaultKey, treeMod, {
    allowProposalRoot: false,
  });

  const localAnc = await getAncestors(localStore, localHead, vaultKey, treeMod);
  const remoteAnc = await getAncestors(localStore, remoteHead, vaultKey, treeMod);
  const localRec = localAnc.get(localHead);
  const remoteRec = remoteAnc.get(remoteHead);

  // Case 4: localHead is an ancestor of remoteHead -> clean fast-forward pull (strict seq increase!)
  if (remoteAnc.has(localHead)) {
    if (remoteRec.snap.seq <= localRec.snap.seq) {
      throw new Error(`Sync rollback detected: remote seq (${remoteRec.snap.seq}) <= local seq (${localRec.snap.seq})`);
    }
    try {
      await localStore.putHead("main", remoteHead, { expectedPrevSnapId: localHead });
    } catch (err) {
      if (err?.code === "CAS_CONFLICT" && _retry < 3) {
        return syncVault(localStore, remoteStore, vaultKey, { deviceId, sigMode, authorNote, _retry: _retry + 1 });
      }
      throw err;
    }
    const propSync = await syncProposals(localStore, remoteStore, vaultKey, treeMod, remoteHead);
    return {
      status: "pulled",
      headSnapId: remoteHead,
      conflicts: [],
      pulledSnaps: pull.pulledSnaps,
      pulledObjs: pull.pulledObjs,
      pushedSnaps: 0,
      pushedObjs: 0,
      ...propSync,
    };
  }

  // Case 5: remoteHead is an ancestor of localHead -> NEVER regress local head! Push local ahead with CAS!
  if (localAnc.has(remoteHead)) {
    const push = await pushDag(localStore, remoteStore, localHead, vaultKey, treeMod, {
      allowProposalRoot: false,
    });
    try {
      await remoteStore.putHead("main", localHead, { expectedPrevSnapId: remoteHead });
    } catch (err) {
      if (err?.code === "CAS_CONFLICT" && _retry < 3) {
        return syncVault(localStore, remoteStore, vaultKey, { deviceId, sigMode, authorNote, _retry: _retry + 1 });
      }
      throw err;
    }
    const propSync = await syncProposals(localStore, remoteStore, vaultKey, treeMod, localHead);
    return {
      status: "pushed",
      headSnapId: localHead,
      conflicts: [],
      pulledSnaps: pull.pulledSnaps,
      pulledObjs: pull.pulledObjs,
      pushedSnaps: push.pushedSnaps,
      pushedObjs: push.pushedObjs,
      ...propSync,
    };
  }

  // Case 6: Concurrent divergence -> find Lowest Common Ancestor (highest seq in intersection)
  let lcaId = null;
  let lcaSeq = -1;
  for (const [id, rec] of localAnc.entries()) {
    if (rec.snap.kind === "commit" && remoteAnc.has(id) && rec.snap.seq > lcaSeq) {
      lcaId = id;
      lcaSeq = rec.snap.seq;
    }
  }
  if (!lcaId) {
    throw new Error("Sync refused: local and remote histories share no common genesis commit");
  }

  const baseRec = localAnc.get(lcaId);
  const baseFlat = await flattenCommitSnap(localStore, baseRec, vaultKey.vaultId, treeMod);
  const localFlat = await flattenCommitSnap(localStore, localRec, vaultKey.vaultId, treeMod);
  const remoteFlat = await flattenCommitSnap(localStore, remoteRec, vaultKey.vaultId, treeMod);

  const remoteDevice = remoteRec.meta?.deviceId || "remote";
  const { mergedFiles, mergedDirs, conflicts } = computeThreeWayTreeMerge(
    baseFlat,
    localFlat,
    remoteFlat,
    { remoteDeviceId: remoteDevice }
  );

  const persisted = await buildEncryptedTreeFromFlat(localStore, mergedFiles, mergedDirs, vaultKey.vaultId, treeMod);
  const mergeSeq = Math.max(localRec.snap.seq, remoteRec.snap.seq) + 1;
  const note =
    authorNote ||
    (conflicts.length
      ? `Merge ${localHead.slice(0, 8)} + ${remoteHead.slice(0, 8)} (${conflicts.length} conflict(s) preserved)`
      : `Merge ${localHead.slice(0, 8)} + ${remoteHead.slice(0, 8)}`);

  const rev = mergeRevocationState(localRec.meta, remoteRec.meta);
  const mergeSnap = await treeMod.createCommitSnapshot(localStore, vaultKey, {
    rootObjId: persisted.objId,
    rootDirWriteKey: persisted.dirWriteKeyHex,
    parentSnapIds: [localHead, remoteHead],
    seq: mergeSeq,
    deviceId,
    authorNote: note,
    sigMode,
    revokedLeaseIds: rev.revokedLeaseIds,
    revokedSubtrees: rev.revokedSubtrees,
    discardedProposalIds: rev.discardedProposalIds,
  });

  try {
    await localStore.putHead("main", mergeSnap.snapId, { expectedPrevSnapId: localHead });
  } catch (err) {
    if (err?.code === "CAS_CONFLICT" && _retry < 3) {
      return syncVault(localStore, remoteStore, vaultKey, { deviceId, sigMode, authorNote, _retry: _retry + 1 });
    }
    throw err;
  }
  const push = await pushDag(localStore, remoteStore, mergeSnap.snapId, vaultKey, treeMod, {
    allowProposalRoot: false,
  });
  try {
    await remoteStore.putHead("main", mergeSnap.snapId, { expectedPrevSnapId: remoteHead });
  } catch (err) {
    if (err?.code === "CAS_CONFLICT" && _retry < 3) {
      return syncVault(localStore, remoteStore, vaultKey, { deviceId, sigMode, authorNote, _retry: _retry + 1 });
    }
    throw err;
  }
  const propSync = await syncProposals(localStore, remoteStore, vaultKey, treeMod, mergeSnap.snapId);

  return {
    status: "merged",
    headSnapId: mergeSnap.snapId,
    mergeSnapId: mergeSnap.snapId,
    lcaSnapId: lcaId,
    parents: [localHead, remoteHead],
    seq: mergeSeq,
    sigAlg: mergeSnap.snap.sigAlg,
    conflicts,
    pulledSnaps: pull.pulledSnaps,
    pulledObjs: pull.pulledObjs,
    pushedSnaps: push.pushedSnaps,
    pushedObjs: push.pushedObjs,
    ...propSync,
  };
}
