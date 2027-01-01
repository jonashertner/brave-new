# PIVAULT2 and PIVSENC2 Wire-Format Specification (Frozen)

**Document ID:** `PIVAULT2-SPEC-2.0`
**Status:** Frozen / Permanent Internet-Architecture Specification
**Target Release:** `brave.new` v1.0.0 (`X448` bit `0x0008`, `FrodoKEM-1344-SHAKE` bit `0x0020`, default 5-Family Sovereign Suites `0x0209`/`0x020A` with `SHA-512 XOR SHA3-512` Dual-Hash Combiner and Atomic One-Time PQ Prekey Pools, plus full 4-Family `0x0207`/`0x0208` and 3-Family `0x0201`/`0x0202` compatibility)
**Companion Registry:** `spec/CRYPTO-AGILITY-REGISTRY.md`
**Authoritative Interop Vectors:** `spec/test-vectors/bne2-pivault2-golden.json`

## 1. Scope and Backward Compatibility

This document defines the frozen, byte-exact, implementation-independent wire formats for:
1. **`PIVAULT2`** (`0x0201` online / `0x0202` armored-passphrase, plus post-Dec-2026 agile suites): multi-family hybrid post-quantum asymmetric containers with 32-byte `CMT-4` key commitment, memory-hard `Argon2id` PSK armor, suite-agile KEM framing, and unlinkable blinded recipient tags (`rtag`).
2. **`PIVSENC2`**: passphrase-protected `.sec` secret-key wrapping with RFC 9106 `Argon2id` and 32-byte `CMT-4` key commitment.

**100% Backward Compatibility Mandate:**
- Conforming `PIVAULT2` readers MUST inspect magic bytes `[0..8)`:
  - `"PIVAULT2"` (`0x50 0x49 0x56 0x41 0x55 0x4C 0x54 0x32`): parse per this specification.
  - `"PIVAULT1"` (`0x50 0x49 0x56 0x41 0x55 0x4C 0x54 0x31`): transparently decrypt legacy `PIVAULT1` Suite `0x0105` (online triple-hybrid) and Suite `0x0106` (triple-hybrid + PSK), unless the caller explicitly sets a strict `requireV2` policy.
- Conforming `PIVSENC2` readers MUST inspect magic bytes `[0..8)`:
  - `"PIVSENC2"`: unwrap per Section 7 of this specification.
  - `"PIVSENC1"`: transparently unwrap legacy `PIVSENC1` (`PBKDF2-HMAC-SHA256` + `AES-256-GCM`), unless the caller explicitly sets `requireV2`.
- Existing v1 key files (`PIVPUB01`, 14,007 B; `PIVSEC01`, 17,271 B) work immediately with `PIVAULT2` Suites `0x0201` and `0x0202` with zero key regeneration required.

All multi-byte integers in `PIVAULT2`, `PIVSENC2`, and `PIVAULT1` are **unsigned little-endian** (`u16LE`, `u32LE`, `u64LE`). The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", and "MAY" follow RFC 2119 and RFC 8174.

## 2. Four Permanent-Architecture Protocol Upgrades over `PIVAULT1`

1. **32-Byte `CMT-4` Key Commitment Tag:** Derived via domain-separated `SHA3-512` from the full 64-byte master secret `master64` (utilizing all 64 bytes including the 28 bytes `master64[36..63]` discarded in `PIVAULT1`) bound over the entire container header and envelope parameters. Verified in constant time before any `AES-256-GCM` decryption, eliminating Invisible Salamander and Partitioning Oracle attacks on both `.pivault` and `.sec` files.
2. **Memory-Hard `Argon2id` (RFC 9106):** Default KDF for `PIVAULT2` Suite `0x0202` passphrase armor and `PIVSENC2` `.sec` wrapping (`Profile 1`: `64 MiB, t = 3, p = 1` interactive default; `Profile 2`: `256 MiB, t = 4, p = 1` archival preset), while preserving legacy `PBKDF2-HMAC-SHA512` / `PBKDF2-HMAC-SHA256` read compatibility.
3. **Post-Dec-2026 Crypto-Agility Suite Bitmap:** Replaces fixed v1 byte offsets with a self-describing 16-bit algorithm bitmap and length-prefixed KEM entry table covering `X25519`, `ML-KEM-1024`, `pi-HQC-256`, `X448`, `HQC-256-FIPS207`, `FrodoKEM-1344-AES`, and `PSK-Argon2id` (see `spec/CRYPTO-AGILITY-REGISTRY.md`).
4. **Blinded Per-Message Recipient Tag (`rtag`):** Replaces the plaintext 32-byte `pkHash` in the header with `rtag = SHA3-256("PIVAULT2-RTAG" || fileSalt || pkHash)`. Relay servers and network observers cannot correlate two `/s/<id>#pq` drops sent to the same `/to/<pubId>` recipient, while the recipient verifies ownership locally in microseconds.

## 3. Recipient Key Files and `pkHash` Derivation

### 3.1 Existing `PIVPUB01` / `PIVSEC01` Keys (Suites `0x0201` and `0x0202`)

For existing triple-hybrid keys (`X25519` + `ML-KEM-1024` + `pi-HQC-256`):
- `PIVPUB01` (14,007 B): `"PIVPUB01"` (8 B) || `u16LE(1)` || `u16LE(0x0105)` || `u32LE(13991)` || `pkX25519 (32 B)` || `pkMlkem (1568 B)` || `ekPihqc (12391 B)`.
- `PIVSEC01` (17,271 B): `"PIVSEC01"` (8 B) || `u16LE(1)` || `u16LE(0x0105)` || `u32LE(17255)` || `skX25519 (32 B)` || `pkX25519 (32 B)` || `skMlkem (3168 B)` || `pkMlkem (1568 B)` || `dkPihqc (12455 B)`.
- Canonical recipient hash:
  ```text
  pkHash = SHA3-256(pkX25519 || pkMlkem || ekPihqc)
  ```
- Mandatory key validation:
  - Encapsulation keys MUST pass NIST FIPS 203 Section 7.2 modulus check (all 1,024 12-bit coefficients `< 3329`).
  - Decapsulation keys MUST pass NIST FIPS 203 Section 7.3 `H(ek)` check, `dk.ek == pkMlkem`, and `X25519(skX25519, 9) == pkX25519`.
  - X25519 shared secrets MUST be rejected if all-zero (small-order points).

### 3.2 Multi-Suite Keys (`PIVPUB02` / `PIVSEC02`)

For agile suites activating `X448` (`0x0008`, active for 4-Family BSI-384+ Suites `0x0207`/`0x0208` with `suiteBitmap = 0x000F`/`0x004F` and 3-KEM BSI-384+ Suites `0x0203`/`0x0204` with `0x000E`/`0x004E`), `FrodoKEM-1344-SHAKE` (`0x0020`, active by default for 5-Family Sovereign Suites `0x0209`/`0x020A` with `suiteBitmap = 0x002F`/`0x006F`), or reserved `HQC-256-FIPS207` (`0x0010`), public key files use magic `"PIVPUB02"` (`14,087 B` for `0x000F`, `35,613 B` for `0x002F`) and secret key files use magic `"PIVSEC02"` (`17,407 B` for `0x000F` recoverable via `PIVAULT-SEED-V2`, `94,432 B` for `0x002F` recoverable via `PIVAULT-SEED-V2S`), each with `u16LE(version = 2)`, `u16LE(suiteBitmap)`, `u16LE(kemCount)`, `u16LE(0)`, followed by `kemCount` entries `(u16LE(algBit) || u32LE(len) || bytes)` in ascending bit order. The domain-separated recipient hash is:

```text
pkHash = SHA3-256(ASCII("PIVAULT2-PKHASH") || u16LE(suiteBitmap) || (u16LE(algBit_i) || u32LE(pkLen_i) || pk_i)...)
```

## 4. `PIVAULT2` Container Wire Format

A `PIVAULT2` container consists of:
1. A **128-byte fixed preamble** (`bytes [0..128)`),
2. A **suite-agile KEM entry table** (`bytes [128..totalHeaderBytes)`),
3. One or more **authenticated 64 KiB `AES-256-GCM` chunks** (`bytes [totalHeaderBytes..EOF)`).

### 4.1 128-Byte Fixed Preamble

| Offset | Size | Field | Type | Description |
| :- | :- | :- | :- | :- |
| `0..8` | 8 B | `magic` | bytes | ASCII `"PIVAULT2"` (`0x50 0x49 0x56 0x41 0x55 0x4C 0x54 0x32`) |
| `8..10` | 2 B | `version` | `u16LE` | MUST be `2` (`0x0002`) |
| `10..12` | 2 B | `suiteId` | `u16LE` | Named suite ID (`0x0201`/`0x0202` 3-family, `0x0203`/`0x0204` BSI-384+ 3-KEM, `0x0207`/`0x0208` 4-family BSI-384+, `0x0209`/`0x020A` 5-family Sovereign `+ FrodoKEM-1344-SHAKE`) |
| `12..14` | 2 B | `suiteBitmap` | `u16LE` | 16-bit algorithm bitmap from `CRYPTO-AGILITY-REGISTRY.md` |
| `14..16` | 2 B | `kemCount` | `u16LE` | Number of KEM entries following byte 128 (`popcount(suiteBitmap & ~0x0040)`) |
| `16..20` | 4 B | `chunkSize` | `u32LE` | Plaintext chunk limit (`1 .. 16777216`; default `65536`) |
| `20..24` | 4 B | `pskFlags` | `u32LE` | PSK KDF descriptor (MUST be `0` when `suiteBitmap & 0x0040 == 0`) |
| `24..28` | 4 B | `totalHeaderBytes` | `u32LE` | Exact header byte length (`128 + sum(6 + ctLen_i)`) |
| `28..32` | 4 B | `reserved` | `u32LE` | MUST be `0x00000000` |
| `32..48` | 16 B | `fileSalt` | bytes | Fresh CSPRNG per-container salt |
| `48..80` | 32 B | `rtag` | bytes | Blinded per-message recipient tag (Section 4.3) |
| `80..112` | 32 B | `cmt4Tag` | bytes | 32-byte `CMT-4` key-commitment tag (Section 5.3) |
| `112..128` | 16 B | `headerExt` | bytes | Reserved extension bytes; MUST be 16 zero bytes (`0x00 * 16`) |

For standard triple-hybrid Suites `0x0201` (`suiteBitmap = 0x0007`) and `0x0202` (`suiteBitmap = 0x0047`):
- `kemCount = 3`
- `totalHeaderBytes = 128 + (6 + 32) + (6 + 1568) + (6 + 17975) = 19,721` bytes.

### 4.2 Suite-Agile KEM Entry Table (`bytes [128..totalHeaderBytes)`)

Immediately after byte 127, the header contains exactly `kemCount` consecutive records ordered strictly by **ascending algorithm bit** in `suiteBitmap & ~0x0040`:

| Offset (relative) | Size | Field | Type | Description |
| :- | :- | :- | :- | :- |
| `0..2` | 2 B | `algBit` | `u16LE` | Single-bit ID from `CRYPTO-AGILITY-REGISTRY.md` |
| `2..6` | 4 B | `ctLen` | `u32LE` | Exact byte length of `ctBytes` for `algBit` |
| `6..(6+ctLen)` | `ctLen` B | `ctBytes` | bytes | Raw KEM ciphertext |

Parsers MUST verify:
1. Every `algBit` matches the expected `i`-th set KEM bit in `suiteBitmap` in strictly ascending order.
2. Every `ctLen` equals the exact canonical ciphertext length of `algBit`.
3. The final cursor after reading `kemCount` entries equals `totalHeaderBytes` exactly.
4. Unknown bits in `suiteBitmap` (`suiteBitmap & ~0x007F != 0`) and classical-only bitmaps lacking any post-quantum KEM MUST be rejected.

### 4.3 Blinded Per-Message Recipient Tag (`rtag`)

```text
rtag = SHA3-256(ASCII("PIVAULT2-RTAG") || fileSalt || pkHash)
```

- `fileSalt` is a fresh 16-byte CSPRNG value generated independently for every sealed container.
- A recipient holding `sec` verifies candidate containers locally by computing `expectedRtag = SHA3-256("PIVAULT2-RTAG" || fileSalt || sec.pkHash)` and checking `ctMemEq(expectedRtag, hdr[48..80))` before decapsulating.
- Two drops encrypted to the same recipient produce independent PRF tags revealing zero recipient linkability across drops (formally proved in `proofs/BraveNewProtocol.lean`, theorem `blinded_rtag_unlinkable`).

### 4.4 `pskFlags` Encoding (Suite `0x0202` / Bit `0x0040`)

`pskFlags = mode | (param << 8)` (little-endian `u32LE`):

| `mode` (`pskFlags & 0xFF`) | Constant | `param` (`pskFlags >>> 8`) | Derivation |
| :- | :- | :- | :- |
| `0x01` | `PSK_MODE_RAW32` | `0` | Raw 32-byte high-entropy PSK (all-zero rejected) |
| `0x02` | `PSK_MODE_PBKDF2_SHA512` | `60..1000` (`units * 10000` iters) | Legacy compatibility: `PBKDF2-HMAC-SHA512(UTF8(pass), kdfSalt, units * 10000, 32)` |
| `0x04` | `PSK_MODE_ARGON2ID` (Default) | `1` (64 MiB, `t=3, p=1`) or `2` (256 MiB, `t=4, p=1`) | `Argon2id(UTF8(pass), S = kdfSalt, profile = param, T = 32, K = "", X = ASCII("PIVAULT2-PSK-ARGON2ID"))` |

Where `kdfSalt` (32 bytes) binds both the per-message salt and the recipient's private `pkHash`:

```text
kdfSalt = SHA3-256(ASCII("PIVAULT2-PSK-SALT") || fileSalt || pkHash)
```

## 5. CFRG Universal Combiner, Key Split, and `CMT-4` Tag

### 5.1 Prefix-Free `SHA3-512` Universal Combiner (`MAL-BIND-K-PK` & `MAL-BIND-K-CT`)

Let `domainLabel` be:
- `ASCII("pi-vault-v2|UNIVERSAL-KEM|AES-256-GCM")` when `(suiteBitmap & 0x0040) == 0` (`0x0201`).
- `ASCII("pi-vault-v2|UNIVERSAL-KEM+PSK|AES-256-GCM")` when `(suiteBitmap & 0x0040) != 0` (`0x0202`).

When PSK is active, compute the PSK commitment:
```text
pskCommit = SHA3-256(ASCII("PIVAULT2-PSK-COMMIT") || u32LE(pskFlags) || pskKey32)
```

Compute the 64-byte master secret `master64`:
```text
master64 = SHA3-512(
    domainLabel ||
    u16LE(suiteId) ||
    u16LE(suiteBitmap) ||
    u32LE(pskFlags) ||
    for i = 0 .. kemCount - 1 (in strictly ascending algBit order):
        (u16LE(algBit_i) || u32LE(ss_i.length) || ss_i || u32LE(ct_i.length) || ct_i) ||
    [if PSK active: u32LE(32) || pskKey32 || pskCommit] ||
    pkHash (32 B) ||
    fileSalt (16 B)
)
```

Every variable-length component is explicitly length-prefixed, yielding a strictly injective encoding that satisfies `MAL-BIND-K-PK` and `MAL-BIND-K-CT` (formally proved in `proofs/BraveNewProtocol.lean`, theorems `pivault2_mal_bind_k_pk` and `pivault2_mal_bind_k_ct`).

### 5.1.1 512-Bit Dual-Hash Combiner for 5-Family Sovereign Suites (`0x0209` / `0x020A`)

When bit `0x0020` (`FrodoKEM-1344-SHAKE`) is active in `suiteBitmap`, implementations MUST replace single `SHA3-512` in `master64`, `commitKey`, and `cmt4Tag` with the 512-bit Dual-Hash Combiner hedging Merkle-Damgard (`SHA-512`) and Keccak sponge (`SHA3-512`):

```text
dualHash512(dom, data) = SHA-512(dom || data) XOR SHA3-512(dom || data)
```

This combiner retains PRF and collision resilience if EITHER `SHA-512` OR `SHA3-512` remains unbroken (formally proved in `proofs/BraveNewProtocol.lean`, theorem `dual_hash_combiner_resilience`).

### 5.4 One-Time Post-Quantum Prekey Pool (`/api/v1/inbox/:id/prekeys` & `/prekey`)

Recipients may upload up to 32 signed ephemeral `PIVPUB02` one-time prekeys to `POST /api/v1/inbox/:id/prekeys` (authenticated via creator `X-Brave-Prekey-Token`), where each prekey is signed by an Ed25519 prekey-signing key bound to `pubSha256` over `"BRAVE-PREKEY-V1:" || pubSha256 || ":" || prekeyId || ":" || prekeyPubBytes`. Receiving links commit to both the static public key and the prekey-signing key in the URL fragment `#v.<base64url(SHA-256("BRAVE-RECV-PIN-V1:" || pubSha256 || ":" || signerPubHex))>`, which is never sent to the server. Senders verify the `#v.` pin before claiming a key via `POST /api/v1/inbox/:id/prekey` (rate-limited per IP and per inbox; `204 No Content` falls back to the verified static key), verify the signature strictly against the pinned signer before encapsulating, and tag the link `/s/<blobId>#pq.<prekeyId>`. Bare legacy `/to/<id>` links without `#v.` refuse server-supplied prekeys and fall back to the static key so out-of-band safety words remain binding. Recipients immediately delete the private one-time prekey from local storage and RAM upon decryption, achieving true zero-account post-quantum forward secrecy (proved in `proofs/BraveNewProtocol.lean`, theorem `atomic_onetime_prekey_forward_secrecy`).

### 5.5 Hybrid Post-Quantum Sender Receipts (`PIVAULT-RECEIPT-V2`)

Alongside `PIVAULT-RECEIPT-V1` (`Ed25519`), senders MAY attach a quantum-proof `PIVAULT-RECEIPT-V2` signature combining `Ed25519` AND NIST FIPS 205 `SLH-DSA-SHAKE-256f` (stateless hash-based, `pk = 64 B`, `sig = 49,856 B`, zero lattices/curves/codes). Verifiers MUST check BOTH signatures before displaying the verified PQ sender badge (proved in `proofs/BraveNewProtocol.lean`, theorem `hybrid_ed25519_slhdsa_unforgeable`).

### 5.2 Master Secret Split

```text
aeadKey     = master64[0..32)   (32 B AES-256-GCM key)
noncePrefix = master64[32..36)  (4 B per-container nonce prefix)
commitSeed  = master64[36..64)  (28 B additional commitment entropy)
```

### 5.3 32-Byte `CMT-4` Key Commitment Tag

Let `hdrZeroTag` be an exact copy of `hdr[0..totalHeaderBytes)` with `hdrZeroTag[80..112)` set to 32 zero bytes (`0x00 * 32`). Compute:

```text
commitKey = SHA3-512(ASCII("PIVAULT2-CMT4-KEY") || master64)[0..32)
cmt4Tag   = SHA3-512(ASCII("PIVAULT2-CMT4-TAG") || commitKey || hdrZeroTag)[0..32)
```

Write `cmt4Tag` into `hdr[80..112)`.

**Normative Verification Rule:** During decryption, after decapsulating all active KEMs and deriving `master64`, the decryptor MUST recompute `cmt4Tag` and verify `ctMemEq(computedCmt4Tag, hdr[80..112))` **before** decrypting any `AES-256-GCM` chunk. Any mismatch MUST abort decryption immediately.

## 6. Authenticated 64 KiB Streaming Chunk Framing

Compute `headerHash = SHA3-256(hdr[0..totalHeaderBytes))` over the **final** header (with `cmt4Tag` populated at `[80..112)`).

Split plaintext into `N = (pt.length == 0) ? 1 : ceil(pt.length / chunkSize)` chunks. For each chunk index `i` (`0 <= i < N`), `len = pt_i.length`, and `finalFlag = (i == N - 1) ? 1 : 0`:

1. **Nonce (12 bytes):** `nonce_i = noncePrefix (4 B) || u64LE(i) (8 B)`.
2. **AAD (45 bytes):** `aad_i = headerHash (32 B) || u64LE(i) (8 B) || u8(finalFlag) (1 B) || u32LE(len) (4 B)`.
3. **Wire Frame (`5 + len + 16` bytes):**
   ```text
   u32LE(len) || u8(finalFlag) || AES-256-GCM-Encrypt(aeadKey, nonce_i, aad_i, pt_i)
   ```

Decryptors MUST reject truncated streams, `len > chunkSize`, `finalFlag > 1`, missing `finalFlag == 1`, and any trailing bytes after the final chunk.

## 7. `PIVSENC2` Passphrase-Protected `.sec` Key Format

`PIVSENC2` protects a raw `PIVSEC01` (17,271 B) or `PIVSEC02` (17,407 B for 4-family `0x000F`) secret key file at rest with memory-hard `Argon2id` and a 32-byte `CMT-4` commitment tag. Total file size: `76 + rawSec.length + 16` bytes (`17,363` B for `PIVSEC01`, `17,499` B for 4-family `PIVSEC02`).

### 7.1 76-Byte Fixed Header

| Offset | Size | Field | Type | Description |
| :- | :- | :- | :- | :- |
| `0..8` | 8 B | `magic` | bytes | ASCII `"PIVSENC2"` |
| `8..10` | 2 B | `version` | `u16LE` | MUST be `2` (`0x0002`) |
| `10..11` | 1 B | `kdfId` | `u8` | `0x04` = `Argon2id` (default); `0x02` = `PBKDF2-HMAC-SHA256` (legacy option) |
| `11..12` | 1 B | `kdfProfile` | `u8` | `1` (64 MiB, `t=3, p=1`) or `2` (256 MiB, `t=4, p=1`) for Argon2id; `0` for PBKDF2 |
| `12..16` | 4 B | `kdfParam` | `u32LE` | `0` for Argon2id; `100000..10000000` iterations for PBKDF2 |
| `16..32` | 16 B | `salt` | bytes | Fresh CSPRNG 16-byte salt |
| `32..44` | 12 B | `iv` | bytes | Fresh CSPRNG 12-byte AES-GCM IV |
| `44..76` | 32 B | `cmt4Tag` | bytes | 32-byte `CMT-4` key-commitment tag |

### 7.2 Key Derivation, `CMT-4`, and AEAD Wrapping

Let `hdrZeroTag` be `hdr76` with bytes `[44..76)` zeroed.

1. Derive 32-byte `kdfOut32`:
   - If `kdfId == 0x04` (`Argon2id`):
     `kdfOut32 = Argon2id(UTF8(passphrase), S = salt, profile = kdfProfile, T = 32, K = "", X = ASCII("PIVSENC2-KDF"))`.
   - If `kdfId == 0x02` (`PBKDF2`):
     `kdfOut32 = PBKDF2-HMAC-SHA256(UTF8(passphrase), salt, kdfParam, 32)`.
2. Expand `master64`:
   ```text
   master64  = SHA3-512(ASCII("PIVSENC2-KEY") || kdfOut32 || hdrZeroTag)
   aeadKey   = master64[0..32)
   commitKey = master64[32..64)
   ```
3. Compute and store `cmt4Tag`:
   ```text
   cmt4Tag = SHA3-512(ASCII("PIVSENC2-CMT4") || commitKey || hdrZeroTag)[0..32)
   ```
   Write `cmt4Tag` into `hdr76[44..76)`.
4. Encrypt `rawSecBytes` with `AES-256-GCM(key = aeadKey, iv = iv, aad = hdr76, pt = rawSecBytes)` and append `ct || tag16` directly after `hdr76`.
5. On unwrap, verify `ctMemEq(computedCmt4Tag, hdr76[44..76))` **before** decrypting with `AES-256-GCM`, then validate the unwrapped `PIVSEC01` structure (FIPS 203 Section 7.3 + X25519 scalar consistency).

## 8. Security Considerations and Zeroization

1. **Zeroization:** Implementations MUST overwrite all ephemeral private keys, KEM shared secrets, `pskKey32`, `master64`, `aeadKey`, `noncePrefix`, `commitKey`, and `kdfOut32` buffers with zeros in `finally` / RAII destructors.
2. **Honest `pi-HQC-256` Provenance:** `pi-HQC-256` is a Lean 4-verified permutation-hardened quasi-cyclic code-based KEM aligned with NIST's HQC backup family; finalized NIST FIPS 207 is assigned its own distinct registry bit (`0x0010`) so deployments can transition cleanly without ambiguity.
3. **Side-Channel Execution:** Pure-JS browser execution eliminates secret-dependent division (`KyberSlash`) via Barrett reduction and bitwise masks, and uses a branchless constant-time Berlekamp-Massey / Chien / RM decoder for `pi-HQC-256`, though browser JIT engines cannot provide hardware timing guarantees. High-threat recipients SHOULD decrypt sensitive `.pivault` drops using native constant-time implementations (`pi-vault` C11 / Rust).
