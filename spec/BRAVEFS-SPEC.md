# bravefs (Private File System) & BNE-TREE Wire-Format Specification

**Document ID:** `BRAVEFS-SPEC-1.0`
**Status:** Reference Specification (`bravefs` Stage 1 `BNE-TREE` + Stage 2 Multi-Device Sync & Virtual Mount)
**Cryptographic Dependencies:** `BNE2` v2.0 (Flag `0x08` Dual-Cipher Cascade), `PIVAULT2` v2.0 (5-Family Sovereign), `SLH-DSA-SHAKE-256f` (FIPS 205), `Ed25519`, `Argon2id` (RFC 9106), `GF(256)` Shamir Secret Sharing

## 1. Scope and Security Model

`bravefs` (Private file system) defines an encrypted, content-addressed, capability-isolated filesystem (`BNE-TREE`) and signed append-only history DAG built directly on `brave.new` cryptographic primitives. It includes multi-device deterministic 3-way encrypted merging, scoped AI-agent Model Context Protocol (MCP) leases, and a localhost zero-kernel-extension WebDAV mount.

Core invariants:
1. **Zero-Knowledge Dumb Storage:** Any storage backend (local folder, NAS, USB drive, synced cloud folder, HTTP CAS relay, or S3/R2 bucket) stores ONLY uniform 256-bit content-address hashes, length-hiding bucket-padded `BNE2` dual-cipher ciphertext objects, and opaque signed DAG envelopes. Storage sees zero filenames, zero directory hierarchy, zero file timestamps, zero commit messages, and zero plaintext bytes.
2. **Quantum-Resistant Confidentiality and Integrity:** Every object uses `BNE2` Flag `0x08` (`XChaCha20 + AES-256-GCM` dual cipher with `SHA-512 XOR SHA3-512` KDF and 32-byte `CMT-4` key commitment). Every snapshot and lease defaults to hybrid `Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f` signatures, with mandatory PQ downgrade rejection on hybrid stores.
3. **Strict `vaultId` Cryptographic Domain Separation:** Every signature transcript (`BNE-SNAP`, `BNE-LEASE`), directory capability KDF (`dirReadKey`, `dirWriteWrapKey`), child write-key wrap, directory manifest, proposal key, and `treeHash` binds the unique 256-bit `vaultId`. Objects, manifests, snapshots, or leases from Store A can never be grafted or replayed into Store B.
4. **Strict Cryptographic Subtree Isolation & Epoch Key Rotation:** Holding a subtree read capability `(subtreeObjId, subtreeReadKey)` allows decrypting that directory and its descendants only. Recovering any parent directory key, sibling directory key, root key, or directory write key is computationally infeasible. Every dirty directory update rotates its `dirWriteKey` to a fresh 32-byte CSPRNG epoch key, preventing key reuse across edits and providing post-expiry forward secrecy after lease expiration.
5. **Human Authority Over Agent Writes:** An AI agent with a `propose-rw` lease can stage encrypted, signed proposal snapshots inside its leased subtree, but can never mutate the human's main head. Verifiers strictly reject any `proposal` snapshot placed on `heads/main`. A human must explicitly verify and accept a proposal before main advances.
6. **Non-Destructive Multi-Device Convergence & Rollback Resistance:** Concurrent edits across devices verify every incoming signature, DAG acyclicity, sequence monotonicity, and common genesis before acceptance, refuse silent head rollbacks to ancestors, perform deterministic 3-way encrypted tree merges, emit signed 2-parent merge snapshots, and preserve both versions on same-path write conflicts.

## 2. Primitives and Key Hierarchy

### 2.1 Dual-Hash Content Address and Domain KDF

Let `dualHash512(dom, data) = SHA-512(dom || data) XOR SHA3-512(dom || data)` (64 bytes).

For any opaque ciphertext or canonical snapshot byte string `B`, its 256-bit content address is:

```text
contentAddress(B) = hex((SHA-512(B) XOR SHA3-512(B))[0..32))
```

This produces 64 lowercase hexadecimal characters. Any dumb storage server can verify `id == contentAddress(body)` in constant time on upload without possessing any secret key.

### 2.2 Master Key Hierarchy

A private file system is rooted in a 32-byte CSPRNG `masterSeed`. All identity and root keys derive deterministically via `dualHash512`:

```text
ownerEdSeed   = dualHash512("bne-tree/v1/owner-ed25519:", masterSeed)[0..32)
ownerSlhSeed  = dualHash512("bne-tree/v1/owner-slh-dsa:", masterSeed)[0..32)
ownerPqSeed   = dualHash512("bne-tree/v1/owner-pivault2:",masterSeed)[0..32)
vaultId       = hex(dualHash512("bne-tree/v1/vault-id:",  ownerEdPub || ownerSlhPk)[0..32))
vaultRootKey  = dualHash512("bne-tree/v1/root-key:",      UTF8(vaultId) || masterSeed)[0..32)
vaultMetaKey  = dualHash512("bne-tree/v1/meta-key:",      UTF8(vaultId) || masterSeed)[0..32)
```

From these seeds:
- `ownerEdKeyPair` is derived from `ownerEdSeed` (RFC 8032 Ed25519, 32-byte public key).
- `ownerSlhKeyPair` is derived via `slhDsaKeyGenFromSeed(ownerSlhSeed)` (FIPS 205 SLH-DSA-SHAKE-256f, 64-byte public key).
- `ownerPqKeyPair` is derived via `pivault2KeyGenFromSeed(ownerPqSeed, { suite: 5-family })` for optional `.pivault` 5-family PQ offline exports.
- Human safety words are derived from `SHA-256("BNE-TREE-VAULT-V1:" || ownerEdPub || ownerSlhPk)` using the 8,192-word voice-clear wordlist (6 words, 78 bits).

### 2.3 Key Wrapping, Paper Recovery Seed, and Shamir Split

- **Password-Protected Key File (`.bravefs-key`):** When a passphrase is supplied, the key JSON (`"format": "BRAVEFS-KEY-1"`) containing `masterSeed` is sealed with `BNE2` (`offline: true`, `passphrase`, `Argon2id` RFC 9106 Profile 1 = 64 MiB default or Profile 2 = 256 MiB archival, `dualCipher: true`, `CMT-4`) and stored in a JSON wrapper with `"format": "BRAVEFS-KEY-ENC-1"`.
- **Printable Paper Recovery Seed:** `BRAVEFS-SEED-V1-<Crockford-Base32(masterSeed || SHA-256("BRAVEFS-SEED-V1:" || masterSeed)[0..4])>` (default hybrid `Ed25519 + SLH-DSA-SHAKE-256f` mode) or `BRAVEFS-SEED-V1E-<Crockford-Base32(masterSeed || SHA-256("BRAVEFS-SEED-V1E:" || masterSeed)[0..4])>` (explicit classical `Ed25519`-only mode), grouped in 4-character blocks separated by `-`. The 4-byte domain-separated checksum detects transcription typos and preserves signature mode automatically before key derivation.
- **Threshold Recovery (`k`-of-`n`):** `masterSeed` (32 bytes for hybrid mode, or 33-byte mode-tagged `0x45 || masterSeed` for explicit `Ed25519`-only mode) may be split into checksummed `BNSHARE1-<k>of<n>-<idx>-...` shares using `protocol/shamir.mjs` over GF(256). Any `k - 1` shares reveal zero bits of `masterSeed`.
- **Self-Contained Offline Archives:** Any subtree exports to a standalone `.bravefs` archive (`BNE2` Flag `0x08` dual-cipher container with standalone Crockford unlock code or Argon2id passphrase) or optional `.pivault` archive (`PIVAULT2` 5-Family Sovereign PQ container), readable with zero store or network.

## 3. Encrypted Content-Addressed Objects (`BNE-OBJ`)

Every stored file chunk, file index, directory manifest, and encrypted snapshot metadata block is encoded as a `BNE-OBJ`:

### 3.1 Inner `BNOB` Length-Hiding Bucket Framing

```text
Offset   Size       Field
0..4     4 B        rawLen (u32BE, byte length of payload bytes)
4..8     4 B        magic ("BNOB", 0x42 0x4E 0x4F 0x42)
8..9     1 B        kind   (1 = file-chunk, 2 = dir-manifest, 3 = snap-meta, 4 = file-index)
9..9+L   rawLen B   payload
9+L..P   padLen B   all 0x00 bytes, where P = max(256, bucketPadLength(9 + rawLen))
```

Parsers MUST reject any object whose magic does not equal `"BNOB"`, whose `kind` does not match the expected context (blocking object-type confusion), or whose padding contains any non-zero byte.

### 3.2 Sealing and Addressing

The padded `BNOB` buffer is encrypted with `sealBne2(padded, { keyBytes: objKey32, dualCipher: true })`:
- Fresh CSPRNG 16-byte salt and 4-byte nonce prefix per `sealBne2` invocation (preventing nonce reuse).
- Inner stream cipher: `XChaCha20` (24-byte nonce derived from `CMT-4` prefix and chunk index).
- Outer AEAD: 64 KiB chunked `AES-256-GCM` with 45-byte AAD binding header hash, chunk index, final flag, and plaintext length.
- Key commitment: 32-byte `CMT-4` tag derived via `dualHash512` and verified in constant time prior to decryption.
- Storage address: `objId = contentAddress(ciphertext)`.

Files up to `1,048,576` bytes (1 MiB) are stored as one `kind = 1` object with a fresh random 32-byte key. Larger files are split into 1 MiB `kind = 1` chunk objects (each with its own fresh random 32-byte key) referenced by a `kind = 4` `file-index` JSON object `{"v":1,"chunks":[{"objId":"...","key":"...","size":N},...]}` (capped at 4,096 chunks).

## 4. Encrypted Directory Trees (`BNE-TREE`) and Subtree Isolation

### 4.1 Per-Directory Capability Derivation & Epoch Rotation

Every directory has an independent 32-byte random `dirWriteKey`. On every dirty directory update, `dirWriteKey` is rotated to a fresh CSPRNG 32-byte key. Two `vaultId`-bound domain-separated subkeys derive one-way from `dirWriteKey`:

```text
dirReadKey      = dualHash512("bne-tree/v1/dir-read:",       UTF8(vaultId) || dirWriteKey)[0..32)
dirWriteWrapKey = dualHash512("bne-tree/v1/dir-write-wrap:", UTF8(vaultId) || dirWriteKey)[0..32)
```

### 4.2 Encrypted Directory Manifest

A directory manifest is UTF-8 JSON sealed as a `kind = 2` `BNE-OBJ` under `dirReadKey`:

```json
{
  "v": 1,
  "format": "BNE-TREE-1",
  "vaultId": "<64-hex>",
  "entries": [
    {
      "name": "brief.txt",
      "kind": "file",
      "objId": "<64-hex>",
      "key": "<64-hex>",
      "chunked": false,
      "size": 1024,
      "mtime": 1735500000000,
      "mime": "text/plain",
      "tags": [],
      "contentHash": "<64-hex SHA-256 of plaintext>"
    },
    {
      "name": "Exhibits",
      "kind": "dir",
      "objId": "<64-hex>",
      "readKey": "<64-hex childDirReadKey>",
      "writeKeyWrap": "<base64url BNE2 dual-cipher wrap of childDirWriteKey + childName + vaultId>",
      "mtime": 1735500000000,
      "tags": []
    }
  ]
}
```

Entries are stored sorted lexicographically by UTF-8 `name`, with strict segment validation (forbidding `.`, `..`, `/`, `\`, NUL, control characters, BiDi overrides, Windows drive prefixes, and duplicate names). Each `writeKeyWrap` seals `{"v":1,"vaultId":"<64-hex>","name":"Exhibits","writeKey":"<64-hex>"}` using `sealBne2(..., { keyBytes: parent.dirWriteWrapKey, dualCipher: true })`, binding the wrapped write capability to the parent write key, `vaultId`, and child directory name.

### 4.3 Subtree Isolation Guarantee

- **Read-Only Subtree Capability `(subtreeObjId, subtreeReadKey)`:** Can decrypt the directory at `subtreeObjId`, read all files inside it, and descend recursively into child directories using each child's `readKey`. Because `dirReadKey` is a one-way `dualHash512` of `(vaultId, dirWriteKey)`, the holder cannot derive `dirWriteKey`, cannot compute `dirWriteWrapKey`, and cannot unwrap `writeKeyWrap`. Because every directory's `dirWriteKey` is an independent CSPRNG secret rotated on every edit, the holder cannot decrypt any parent, sibling, root, or post-expiry updated directory object even if handed raw ciphertext bytes directly.
- **Write Subtree Capability `(subtreeObjId, subtreeReadKey, subtreeWriteKey)`:** Can unwrap descendant `writeKeyWrap` entries to construct updated encrypted subtrees, while still remaining mathematically isolated from parents, siblings, and `vaultRootKey`.

## 5. Signed Append-Only Snapshots (`BNE-SNAP`)

Every state transition writes a canonical JSON `BNE-SNAP-1` object addressed by `snapId = contentAddress(canonicalSnapBytes)`:

```json
{
  "v": 1,
  "format": "BNE-SNAP-1",
  "kind": "commit",
  "vaultId": "<64-hex>",
  "seq": 1,
  "parentSnapIds": ["<64-hex>"],
  "rootObjId": "<64-hex>",
  "treeHash": "<64-hex>",
  "metaObjId": "<64-hex>",
  "sigAlg": "Ed25519+SLH-DSA-SHAKE-256f",
  "signer": {
    "role": "owner",
    "edPubHex": "<64-hex>",
    "slhPubHex": "<128-hex>"
  },
  "sig": {
    "edHex": "<128-hex>",
    "slhB64": "<base64 49856 B>"
  }
}
```

### 5.1 Encrypted Snapshot Metadata (`metaObjId`)

All human-readable commit fields (`vaultId`, `timestamp`, `deviceId`, `authorNote`) plus `rootDirWriteKeyHex` live inside a `kind = 3` `BNE-OBJ` sealed under `vaultMetaKey`. Storage therefore never observes timestamps, device names, commit notes, or paths.

For `kind = "proposal"` snapshots authored under a `propose-rw` lease, `metaObjId` is encrypted under the lease-specific `proposalKey = dualHash512("bne-tree/v1/lease-prop-key:", UTF8(vaultId) || vaultMetaKey || UTF8(leaseId))[0..32]` and contains `{ vaultId, timestamp, authorNote, leaseAuth, leaseOwnerSig, subtreePath, baseSnapId, baseSubtreeObjId, proposedSubtreeObjId, proposedSubtreeWriteKeyHex, operations }`. Any device holding `.bravefs-key` recomputes `proposalKey` directly from `(vaultMetaKey, snap.signer.leaseId, snap.vaultId)` without extra local state.

### 5.2 Signature Transcript and Verification

The signing transcript strictly domain-separates by `vaultId`:

```text
transcript = ASCII("BNE-SNAP-SIG-V1\0") || UTF8(vaultId) || ASCII("\0") || UTF8(canonicalJson(snapWithoutSig))
```

Default `sigAlg` is `"Ed25519+SLH-DSA-SHAKE-256f"` (both signatures MUST verify; hybrid stores reject classical-only downgrade). Explicit `"Ed25519"` fast mode is permitted only when configured on the store.

`treeHash` binds `vaultId`, the encrypted root, and the complete logical tree:

```text
treeHash = hex(dualHash512("bne-tree/v1/tree-hash:", UTF8(vaultId || ":" || rootObjId || ":" || logicalTreeDigest))[0..32))
```

Full DAG verification (`brave-cli.mjs fs verify`) walks from head to genesis (`seq = 0`, `parentSnapIds = []`), enforcing:
- `heads/main` MUST be an owner-signed `commit` snapshot (never a `proposal`).
- Primary parent (`parentSnapIds[0]`) of every `commit` MUST be an owner-signed `commit`.
- Full 3-color DFS acyclicity across all commit and proposal edges.
- Strictly decreasing `seq` along every `commit -> commit` and `proposal -> proposal` edge.
- Valid signatures, `vaultId`, and content addresses on every snapshot.
- Valid embedded owner-signed leases, scope bindings, parent lineage, and finite timestamps on every proposal parent.
- Valid content addresses, `CMT-4` tags, file sizes, manifest `vaultId`, and `treeHash` on every object.

## 6. Scoped Expiring Capability Leases (`BNE-LEASE`)

A lease token has the format `BNELEASE1.<base64url(JSON)>`:
- `auth`: `{ v: 1, format: "BNE-LEASE-1", leaseId, vaultId, mode: "ro"|"propose-rw", subtreePath, baseSnapId, subtreeObjId, subtreeReadKey, delegateEdPubHex?, label, issuedAt, expiresAt, issuedAtMs, expiresAtMs, sigAlg, ownerEdPubHex, ownerSlhPubHex? }`
- `sig`: owner signature (`Ed25519` + optional `SLH-DSA-SHAKE-256f`) over `ASCII("BNE-LEASE-SIG-V1\0") || UTF8(vaultId) || ASCII("\0") || UTF8(canonicalJson(auth))`.
- Optional secret section (ONLY present when `mode === "propose-rw"`): `{ subtreeWriteKey, proposalKey, delegateEdSeedHex }`.

Enforcement rules:
1. Verifiers MUST check the owner signature, `vaultId`, and finite `issuedAtMs - 60_000 <= nowMs < expiresAtMs` on every operation.
2. `ro` leases MUST NOT carry `subtreeWriteKey`, `proposalKey`, or `delegateEdSeedHex`, and MUST reject every write call.
3. `propose-rw` leases MUST ONLY stage `kind = "proposal"` snapshots under the store's `proposals/` slot, never advancing `heads/main`.
4. Accepting a proposal (`brave-cli.mjs fs accept-proposal`) independently verifies:
   - the proposal's delegate signature, `vaultId`, and `treeHash`;
   - the embedded owner-signed `BNE-LEASE` signature, finite proposal timestamp, and live lease non-expiry;
   - strict equality of `meta.subtreePath == leaseAuth.subtreePath`, `meta.baseSnapId == leaseAuth.baseSnapId`, and `meta.baseSubtreeObjId == leaseAuth.subtreeObjId`;
   - the entire proposal parent chain terminating strictly at `leaseAuth.baseSnapId` with matching `subtreeObjId`;
   - all decrypted objects and nested `writeKeyWrap`s via `loadWritableTree`;
   - non-destructive 3-way merge against concurrent human edits inside `subtreePath`, followed by forced epoch key rotation across every directory in the accepted subtree before committing a new owner-signed snapshot on `heads/main` citing `[currentMainHead, proposalSnapId]` as parents.

## 7. Pluggable Dumb Storage Contract

Every store backend implements:
- `objects/<64-hex>.obj`: `putObj`, `getObj`, `hasObj`, `listObjs` (64 MiB max per object)
- `snaps/<64-hex>.snap`: `putSnap`, `getSnap`, `hasSnap`, `listSnaps` (4 MiB max per snapshot)
- `heads/<ref>`: `getHead`, `getHeads`, `putHead` (`ref` validated against `/^[a-z0-9_-]{1,64}$/`)
- `proposals/<64-hex>`: `putProposal`, `listProposals`, `deleteProposal`

Reference backends:
1. `LocalDirStore`: atomic `0o600` writes with strict `lstat` symlink refusal and directory containment on any local filesystem, external drive, or synced folder.
2. `HttpCasStore`: minimal zero-knowledge HTTP CAS (`PUT/GET/HEAD /cas/obj/:hash`, `GET /cas/objs`, `PUT/GET/HEAD /cas/snap/:id`, `GET /cas/snaps`, `GET /cas/heads`, `PUT /cas/heads/:ref`, `PUT/DELETE /cas/proposals/:id`) verifying content-address hashes in constant time on every write, requiring HTTPS for non-loopback hosts, and enforcing constant-time Bearer token auth across all `/cas/*` endpoints when configured.
3. `S3CompatibleStore`: zero-dependency AWS Signature Version 4 (`AWS4-HMAC-SHA256`) adapter for Cloudflare R2, AWS S3, Backblaze B2, and MinIO, with segment-wise canonical URI encoding, HTTPS enforcement for non-loopback endpoints, and XXE/pagination caps on `ListObjectsV2`.

## 8. Multi-Device Encrypted Sync and 3-Way Tree Merge

Given `localStore` (head `L`) and `remoteStore` (head `R`) via `brave-cli.mjs fs sync`:
1. Verify `L` and `R` are authentic owner-signed `commit` snapshots (rejecting any unaccepted `proposal` on `heads/main`).
2. Pull missing remote snapshots and objects into a verification pass checking every incoming `snapId`, `vaultId`, owner/lease signature, acyclicity, sequence monotonicity, genesis reachability, and object hash before accepting into `localStore`.
3. If `L == R`: mirror verified proposals.
4. If `L` is an ancestor of `R` (with strictly higher `seq(R) > seq(L)`): fast-forward `localStore` head to `R`.
5. If `R` is an ancestor of `L`: refuse rollback of `localStore`, push missing objects and snapshots, and advance `remoteStore` head to `L`.
6. If `L` and `R` diverged:
   - Locate Lowest Common Ancestor `B = LCA(L, R)` in the verified DAG; refuse sync if no common genesis exists.
   - Compute deterministic 3-way merge of `(B, L, R)`:
     * Single-side additions, updates, and deletions apply cleanly.
     * Identical concurrent edits (`local.contentHash == remote.contentHash`) coalesce without conflict.
     * Divergent concurrent edits to the same path preserve BOTH versions: local remains at `path`, and remote is preserved alongside at `<dir>/<stem>.conflict-<device>-<remoteHash8><ext>`.
     * Edit-vs-delete conflicts preserve the edited version (zero silent data loss).
   - Commit a signed 2-parent merge snapshot (`parentSnapIds: [L, R]`, `seq: max(seq(L), seq(R)) + 1`), push to remote, and update both heads.

## 9. Scoped Stdio MCP and Localhost Zero-Kext WebDAV Mount

- **`brave-cli.mjs fs mount-mcp <store> --lease <token>`:** Exposes JSON-RPC 2.0 stdio tools `fs_list`, `fs_read`, `fs_search`, and (in `propose-rw` mode only) `fs_propose_write`, enforcing subtree scoping, TTL expiry, strict message/read/write size caps, untrusted taint boundaries, and error redaction (never leaking host paths or key material) on every call.
- **`brave-cli.mjs fs mount <store> (--key <file> | --lease <token>) [--port 0] [--ro]`:** Binds strictly to `127.0.0.1`, enforces a strict `Host` / `Origin` DNS-rebinding guard (`403`), constant-time ephemeral CSPRNG `Basic` / `Bearer` auth (`401`), XXE/DTD/depth-capped XML validation, strict `PUT` body caps, raw URI path traversal rejection, and an internal async write mutex serializing every check-and-mutate operation directly in RAM with zero plaintext temporary files on disk.
