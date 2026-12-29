# BNE2 v2.0 Wire-Format Specification (Frozen)

**Document ID:** `BNE2-SPEC-2.0`
**Status:** Frozen / Permanent Internet-Architecture Specification
**Target Release:** `brave.new` v1.0.0 (Flag `0x08` Dual-Cipher Cascade `XChaCha20 + AES-256-GCM` with `SHA-512 XOR SHA3-512` KDF/CMT-4 enabled by default; 100% wire-compatible with single-cipher BNE2 readers)
**Authoritative Interop Vectors:** `spec/test-vectors/bne2-pivault2-golden.json`

## 1. Scope and Design Goals

This document defines the complete, byte-exact, implementation-independent wire format for **BNE2 v2.0** (Symmetric Authenticated Envelope), its inner **BNP2** length-hiding payload framing, and the `brave.new` URL `#fragment` transport convention. Any conforming implementation in Rust, Go, Swift, Python, C, or browser JavaScript MUST be able to seal and open `BNE2` envelopes bit-for-bit without network access or reliance on any `brave.new` server.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

Design properties:
1. **Pure 256-bit Symmetric Confidentiality:** Immune to Shor's quantum algorithm and classical elliptic-curve / structured-lattice cryptanalysis.
2. **CMT-4 Key and Context Commitment:** A 32-byte `HKDF-SHA256` commitment tag verified in constant time prior to decryption, combined with header-hash AAD binding across every `AES-256-GCM` chunk, prevents Invisible Salamander and Partitioning Oracle attacks.
3. **Memory-Hard Passphrase Protection (`0x04` Flag):** Supports RFC 9106 `Argon2id` (64 MiB interactive default and 256 MiB archival preset) while preserving full backward-compatible decryption of legacy 600,000-round `PBKDF2-HMAC-SHA256` envelopes.
4. **Padme Length-Hiding Padding (256-Byte Floor):** Normalizes short messages to an identical 256-byte inner floor (343-byte sealed envelope) and pads larger payloads to sublinear Padme buckets.
5. **Authenticated Streaming Chunking:** 64 KiB `AES-256-GCM` chunks bound to the full header digest, monotonic chunk index, final-chunk bit, and chunk plaintext length defeat reordering, truncation, extension, and splicing.

## 2. Cryptographic Primitives and Conventions

All multi-byte integers in `BNE2` and `BNP2` are encoded in **unsigned big-endian** byte order (`u32BE`, `u64BE`). Byte offsets are 0-indexed and inclusive-exclusive (`[start..end)`).

Normative primitives:
- **AEAD:** `AES-256-GCM` (NIST SP 800-38D), 256-bit key, 96-bit (12-byte) nonce, 128-bit (16-byte) authentication tag.
- **Hash:** `SHA-256` (NIST FIPS 180-4).
- **KDF (Key Expansion & Commitment):** `HKDF-SHA256` (RFC 5869).
- **Passphrase KDF (Default v2.0):** `Argon2id` (RFC 9106, version `0x13`, type `2`).
- **Passphrase KDF (Legacy Read Compatibility):** `PBKDF2-HMAC-SHA256` (RFC 8018).
- **CSPRNG:** Cryptographically secure random bytes for 32-byte keys, 16-byte salts, and 4-byte nonce prefixes.

## 3. Inner Payload Framing (`BNP2`) and Padme Padding

Before symmetric encryption, notes and optional attached files are serialized into a **BNP2** padded buffer.

### 3.1 Padme Length Function

For any integer `n > 0`, `padmeLength(n)` is defined as:

```text
e  = floor(log2(n))
s  = floor(log2(e)) + 1
lb = e - s
if lb <= 0:
    padmeLength(n) = n
else:
    mask = (1 << lb) - 1
    padmeLength(n) = (n + mask) & ~mask
```

For `n == 0`, `padmeLength(0) = 0`. Implementations MUST enforce a minimum padded envelope length of **256 bytes**:

```text
paddedLen = max(256, padmeLength(4 + rawLen))
```

### 3.2 `BNP2` Binary Layout

| Offset | Size | Field | Encoding / Rule |
| :- | :- | :- | :- |
| `0..4` | 4 B | `rawLen` | `u32BE`: exact byte length of unpadded `BNP2` body (`>= 8`) |
| `4..8` | 4 B | `magic` | ASCII `"BNP2"` (`0x42 0x4E 0x50 0x32`) |
| `8..12` | 4 B | `metaLen` | `u32BE`: byte length of UTF-8 JSON metadata (`8 + metaLen <= rawLen`) |
| `12..(12+metaLen)` | `metaLen` B | `metaJson` | UTF-8 JSON object `{"v":2,"note":"...","files":[{"name":"...","type":"...","size":N}]}` |
| `(12+metaLen)..(4+rawLen)` | sum(`size`) B | `fileData` | Raw bytes of each file concatenated in exact `files` array order |
| `(4+rawLen)..paddedLen` | variable | `zeroPad` | All zero bytes (`0x00`) |

### 3.3 `BNP2` Strict Unpacking Rules

A conforming parser MUST reject the unpacked buffer if any of the following hold:
1. `padded.length < 12`.
2. `rawLen < 8` or `4 + rawLen > padded.length`.
3. Any byte in `padded[4 + rawLen .. padded.length)` is non-zero.
4. `padded[4..8)` does not equal `"BNP2"`.
5. `8 + metaLen > rawLen` or `metaJson` is not valid UTF-8 JSON with `v === 2` and `Array.isArray(files)`.
6. Any file `size` is negative, non-integer, or causes cumulative offsets not to equal `rawLen` exactly (trailing bytes MUST be rejected).
7. Filenames extracted to disk MUST be sanitized against path separators, traversal segments (`.`, `..`), ASCII control / Unicode BiDi override characters, and Windows reserved device names.

## 4. `BNE2` Envelope Header (66 Bytes Fixed)

| Offset | Size | Field | Type | Description |
| :- | :- | :- | :- | :- |
| `0..4` | 4 B | `magic` | bytes | ASCII `"BNE2"` (`0x42 0x4E 0x45 0x32`) |
| `4..5` | 1 B | `flags` | `u8` | Bitmask of envelope mode and KDF selection (Section 4.1) |
| `5..6` | 1 B | `kdfProfile` | `u8` | Argon2id profile ID when `flags & 0x04 != 0`; MUST be `0x00` otherwise |
| `6..10` | 4 B | `chunkSize` | `u32BE` | Maximum plaintext bytes per chunk (`1 .. 16777216`; default `65536`) |
| `10..14` | 4 B | `iters` | `u32BE` | Legacy PBKDF2 iterations (`100000 .. 10000000`); MUST be `0` if no passphrase or Argon2id |
| `14..30` | 16 B | `salt` | bytes | Fresh CSPRNG salt |
| `30..34` | 4 B | `noncePrefix` | bytes | Fresh CSPRNG per-envelope nonce prefix |
| `34..66` | 32 B | `keyCommit` | bytes | 32-byte `HKDF-SHA256` `CMT-4` key-commitment tag |

Total header length: **66 bytes** (`BNE2_HEADER_BYTES = 66`).

### 4.1 `flags` Bit Definitions

| Bit | Value | Constant | Meaning |
| :- | :- | :- | :- |
| 0 | `0x01` | `BNE2_FLAG_PASSPHRASE` | Passphrase mixing enabled |
| 1 | `0x02` | `BNE2_FLAG_OFFLINE` | Offline standalone vault mode |
| 2 | `0x04` | `BNE2_FLAG_ARGON2ID` | Memory-hard Argon2id (RFC 9106) passphrase KDF enabled |
| 3 | `0x08` | `BNE2_FLAG_DUAL_CASCADE` | Default Dual-Cipher Cascade (`XChaCha20 + AES-256-GCM`) with 512-bit Dual-Hash (`SHA-512 XOR SHA3-512`) KDF and CMT-4 |
| 4..7 | `0xF0` | Reserved | MUST be `0`; parsers MUST reject any header with `(flags & 0xF0) != 0` |

Valid base `flags` combinations (each MAY be ORed with `0x08` to enable Dual-Cipher Cascade):
- `0x00` / `0x08`: Online link, 256-bit key only (`kdfProfile = 0`, `iters = 0`).
- `0x01` / `0x09`: Online link, 256-bit key + legacy PBKDF2 passphrase (`kdfProfile = 0`, `iters in 100000..10000000`).
- `0x02` / `0x0A`: Offline container, 256-bit unlock key only (`kdfProfile = 0`, `iters = 0`).
- `0x03` / `0x0B`: Offline container, legacy PBKDF2 passphrase only (`kdfProfile = 0`, `iters in 100000..10000000`).
- `0x05` / `0x0D`: Online link, 256-bit key + Argon2id passphrase (`kdfProfile in {1, 2}`, `iters = 0`).
- `0x07` / `0x0F`: Offline container, Argon2id passphrase only (`kdfProfile in {1, 2}`, `iters = 0`).

Invalid combinations (`0x04`, `0x06`, `0x0C`, `0x0E`, or any reserved bits `0xF0` set) MUST be rejected before KDF execution.

When `flags & 0x08 != 0`, key expansion uses `dualHash512(dom, data) = SHA-512(dom || data) XOR SHA3-512(dom || data)`:
```text
okm64            = dualHash512(domain || "/dual-v1:", salt || ikm)
aeadKey          = okm64[0..32)
xchachaKey       = okm64[32..64)
cmt64            = dualHash512(domain || "/dual-cmt-v1:", salt || okm64)
keyCommit        = cmt64[0..32)
xchachaNoncePfx  = cmt64[32..48)
```
Before outer `AES-256-GCM` encryption of chunk `i`, the plaintext chunk is XOR-encrypted with `XChaCha20(key = xchachaKey, nonce = xchachaNoncePfx (16 B) || u64BE(i) (8 B), counter = 1)`. Decryption verifies `CMT-4` and `AES-256-GCM` first, then removes the inner `XChaCha20` layer (formally proved in `proofs/BraveNewProtocol.lean`, theorem `dual_cipher_cascade_secrecy`).

### 4.2 Argon2id Parameter Profiles (`kdfProfile`)

When `flags & 0x04 != 0`, the `kdfProfile` byte (`hdr[5]`) MUST select one of the frozen RFC 9106 Argon2id (`y = 2`, `v = 0x13`, `T = 32`, `K = empty`, `X = ASCII("brave.new/bne2/argon2id/v2")`) presets:

| `kdfProfile` | Name | Memory `m` | Passes `t` | Lanes `p` | Tag `T` | Intended Use |
| :- | :- | :- | :- | :- | :- | :- |
| `0x01` | Interactive (Default) | `65536` KiB (64 MiB) | `3` | `1` | 32 B | Interactive browser, mobile, and CLI links/vaults |
| `0x02` | Archival | `262144` KiB (256 MiB) | `4` | `1` | 32 B | High-value long-term offline vaults |

Any other value of `kdfProfile` when `flags & 0x04 != 0` MUST be rejected.

## 5. Key Derivation and `CMT-4` Key Commitment

### 5.1 Passphrase Derivation (when `flags & 0x01 != 0`)

Encode `passphrase` as UTF-8 bytes `pwBytes` (MUST be non-empty).
- If `flags & 0x04 != 0` (`Argon2id`):
  ```text
  pk = Argon2id(
      P = pwBytes,
      S = hdr[14..30],
      m = profile.memoryKiB,
      t = profile.timeCost,
      p = profile.parallelism,
      T = 32,
      K = "",
      X = ASCII("brave.new/bne2/argon2id/v2")
  )
  ```
- Else (legacy `PBKDF2-HMAC-SHA256`):
  ```text
  pk = PBKDF2-HMAC-SHA256(pwBytes, salt = hdr[14..30], iterations = iters, dkLen = 32)
  ```

### 5.2 `HKDF-SHA256` Input Keying Material (`ikm`) and Domain Separation (`info`)

| `flags` | `ikm` | `info` (ASCII bytes) |
| :- | :- | :- |
| `0x00` | `keyBytes` (32 B) | `"brave.new/bne2/link"` |
| `0x01` | `keyBytes (32 B) || pk (32 B)` | `"brave.new/bne2/link-pass"` |
| `0x02` | `keyBytes` (32 B) | `"brave.new/bne2/offline-key"` |
| `0x03` | `pk` (32 B) | `"brave.new/bne2/offline-pass"` |
| `0x05` | `keyBytes (32 B) || pk (32 B)` | `"brave.new/bne2/link-pass-a2"` |
| `0x07` | `pk` (32 B) | `"brave.new/bne2/offline-pass-a2"` |

Compute 64 bytes of output keying material via RFC 5869 `HKDF-SHA256`:

```text
okm64     = HKDF-SHA256(ikm = ikm, salt = hdr[14..30], info = info, L = 64)
aeadKey   = okm64[0..32)
keyCommit = okm64[32..64)
```

### 5.3 Mandatory Constant-Time `CMT-4` Commitment Check

During decryption, the implementation MUST compute `keyCommit` and compare it against `hdr[34..66)` using a constant-time comparison (`ctEq`) **before** attempting to decrypt any `AES-256-GCM` chunk. If the comparison fails, decryption MUST abort immediately.

Because `keyCommit` commits to `(ikm, salt, domain)` via `HKDF-SHA256`, and `hh = SHA-256(hdr66)` authenticates every remaining header field (`flags`, `kdfProfile`, `chunkSize`, `iters`, `salt`, `noncePrefix`, `keyCommit`) inside every chunk's `AES-256-GCM` AAD, any two opening contexts that successfully decrypt the same `BNE2` ciphertext with the same `keyCommit` and `hh` MUST use identical keys, nonces, AADs, and headers unless an explicit collision in `HKDF-SHA256` or `SHA-256` is produced (formally proved in `proofs/BraveNewProtocol.lean`, theorem `cmt4_key_commitment_sound`).

## 6. Authenticated 64 KiB Streaming Chunk Framing

Compute the 32-byte header digest over the complete 66-byte header (including `keyCommit`):

```text
hh = SHA-256(hdr[0..66))
```

Split plaintext `pt` into `N = (pt.length == 0) ? 1 : ceil(pt.length / chunkSize)` chunks `pt_0, ..., pt_{N-1}`. Every valid `BNE2` envelope MUST contain at least one chunk (an empty plaintext produces one chunk with `ptLen = 0, isFinal = 1`).

For chunk index `i` (`0 <= i < N`) with plaintext length `len = pt_i.length` and `isFinal = (i == N - 1) ? 1 : 0`:

1. **Nonce (12 bytes):**
   ```text
   nonce_i = noncePrefix (4 B) || u64BE(i) (8 B)
   ```
2. **Additional Authenticated Data (45 bytes):**
   ```text
   aad_i = hh (32 B) || u64BE(i) (8 B) || u8(isFinal) (1 B) || u32BE(len) (4 B)
   ```
3. **Chunk Wire Frame (`5 + len + 16` bytes):**
   ```text
   u32BE(len) || u8(isFinal) || AES-256-GCM-Encrypt(aeadKey, nonce_i, aad_i, pt_i)
   ```
   (where `AES-256-GCM-Encrypt` outputs `ciphertext (len B) || tag (16 B)`).

### 6.1 Decryption Framing Invariants

A conforming decryptor MUST enforce all of the following:
1. Total ciphertext length is at least `66 + 21 = 87` bytes.
2. For each chunk `i`, `len <= chunkSize`, `isFinal in {0, 1}`, and `offset + 5 + len + 16 <= totalLen`.
3. Every chunk's `AES-256-GCM` tag verifies under `(aeadKey, nonce_i, aad_i)`.
4. When `isFinal == 1`, the cursor MUST equal `totalLen` exactly (trailing unauthenticated bytes MUST be rejected).
5. Stream EOF before observing `isFinal == 1` MUST be rejected.

## 7. URL `#fragment` Transport Syntax and Immediate-Scrub Rule

Hosted symmetric drops at `https://brave.new/s/<blobId>` carry the 256-bit unlock key exclusively inside the RFC 3986 URI fragment (`#...`), which is never transmitted in HTTP requests.

### 7.1 Canonical Fragment Grammar

- `#k.<base64url(key32)>`: 256-bit symmetric key only (`flags = 0x00`). Base64url without `=` padding (43 ASCII characters).
- `#p.<base64url(key32)>`: 256-bit symmetric key + passphrase required (`flags = 0x01` or `0x05`).
- `#pq`: Asymmetric `PIVAULT2` / `PIVAULT1` post-quantum drop (no symmetric key in URL; unlocked with recipient's `.sec` key).
- `#pq.<prekeyId>`: Asymmetric `PIVAULT2` post-quantum drop encrypted to a recipient's signed one-time ephemeral PQ prekey (`prekeyId` burned on relay at send and erased locally on recipient device after open).
- `#<base64url(key32)>`: Legacy bare alias equivalent to `#k.<base64url(key32)>`.

Offline 256-bit unlock codes (when `flags = 0x02`) are encoded in **Crockford Base32** (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 52 characters in 13 groups of 4 separated by `-`, with the final 4 padding bits strictly zero).

### 7.2 Normative Immediate-Scrub and Zeroization Rules

Because browser address bars, tab sync services, extensions, and `bfcache` can expose URL fragments locally even though HTTP does not transmit them:
1. **Immediate Scrub:** Web clients MUST parse `location.hash` into a RAM-only `Uint8Array` and immediately execute `history.replaceState(null, "", location.pathname)` **before** issuing any network fetch or rendering recipient UI.
2. **Lifecycle Zeroization:** Web and CLI clients MUST zero all key, passphrase, IKM, OKM, and plaintext buffers (`buf.fill(0)`) on view exit, `pagehide`, error unwind, and Clear screen actions.
3. **Zero Server Exposure:** Implementations MUST NOT transmit `#fragment` values, `keyBytes`, or passphrases in HTTP URLs, headers, cookies, telemetry, or error logs.
