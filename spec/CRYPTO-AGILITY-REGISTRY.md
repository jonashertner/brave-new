# Post-Dec-2026 Crypto-Agility Suite Registry (Frozen)

**Document ID:** `CRYPTO-AGILITY-REGISTRY-1.0`
**Status:** Frozen / Permanent Internet-Architecture Registry
**Target Release:** `brave.new` v1.0.0
**Referenced By:** `spec/PIVAULT2-SPEC.md`

## 1. Purpose: Closing the Two-Clocks Gap

Late-2026 cryptanalysis (subexponential classical ECDLP advances reaching `L[1/2, 2]`, BSI's December 18, 2026 TR-02102 >= 384-bit curve guidance, and AI-assisted structured-lattice analyses) proved that the **discovery clock** now runs in weeks while the **migration clock** still runs in years.

This registry establishes a clean, permanent **16-bit algorithm bitmap** and **16-bit Suite ID table** for `PIVAULT2` so new cryptographic families can be activated or retired cleanly with zero wire-framing redesigns and zero single-family monoculture risk.

## 2. 16-Bit Algorithm Bitmap (`suiteBitmap`)

Each bit `0..15` in `u16LE(suiteBitmap)` represents one independent cryptographic layer. Active KEM entries appear in the `PIVAULT2` header KEM table in **strictly ascending bit order** (`0x0001` before `0x0002` before `0x0004`, and so on). Symmetric/PSK bit `0x0040` contributes no KEM ciphertext table entry; its parameters are carried in `pskFlags`.

| Bit | Hex Mask | Algorithm Identifier | Standard / Provenance | Math Family | PK Size | CT Size | SS Size | Status |
| :- | :- | :- | :- | :- | :- | :- | :- | :- |
| 0 | `0x0001` | `X25519` | RFC 7748 | Classical ECDH (255-bit Curve25519) | 32 B | 32 B | 32 B | Active |
| 1 | `0x0002` | `ML-KEM-1024` | NIST FIPS 203 | Structured Lattice (Module-LWE, Cat 5) | 1,568 B | 1,568 B | 32 B | Active |
| 2 | `0x0004` | `pi-HQC-256` | Lean 4-verified permutation-hardened HQC | Code-Based (Quasi-Cyclic, Cat 5) | 12,391 B | 17,975 B | 32 B | Active |
| 3 | `0x0008` | `X448` | RFC 7748 (BSI Dec 18, 2026 TR-02102 >= 384-bit classical) | Classical ECDH (448-bit Curve448) | 56 B | 56 B | 56 B | Active |
| 4 | `0x0010` | `HQC-256-FIPS207` | Reserved slot for finalized NIST FIPS 207 | Code-Based (Standardized HQC, Cat 5) | 7,245 B (draft) | 14,421 B (draft) | 32 B | Reserved (Pending Final FIPS 207) |
| 5 | `0x0020` | `FrodoKEM-1344-SHAKE` | ISO/IEC 18033-2 / BSI / ANSSI | Unstructured Lattice (Plain LWE, zero polynomial rings) | 21,520 B | 21,632 B | 32 B | Active (Default) |
| 6 | `0x0040` | `PSK-Argon2id` | RFC 9106 (with RAW32 and legacy PBKDF2 read support) | Symmetric / Memory-Hard KDF (survives total PK collapse) | 0 B | 0 B | 32 B | Active |
| 7..15 | `0x0080`..`0x8000` | Unassigned | Reserved for future CFRG / NIST / ISO standardization | Reserved | N/A | N/A | N/A | Unassigned (MUST be 0) |

Note on `0x0010` (`HQC-256-FIPS207`): exact `pkBytes` and `ctBytes` for bit `0x0010` remain strictly reserved until NIST publishes final FIPS 207. Implementations MUST NOT activate bit `0x0010` in production until final FIPS 207 byte lengths and official NIST ACVP vectors are locked into a minor registry addendum. Note on Classic McEliece: intentionally omitted following 2026 BSI advisories regarding Goppa distinguishers.

## 3. Canonical `PIVAULT` Suite ID Registry (`suiteId`)

| `suiteId` | Protocol Magic | `suiteBitmap` | Active Layers | Status |
| :- | :- | :- | :- | :- |
| `0x0105` | `PIVAULT1` | N/A (legacy) | `X25519` + `ML-KEM-1024` + `pi-HQC-256` | Legacy Read-Compatible |
| `0x0106` | `PIVAULT1` | N/A (legacy) | `X25519` + `ML-KEM-1024` + `pi-HQC-256` + PSK | Legacy Read-Compatible |
| `0x0201` | `PIVAULT2` | `0x0007` | `X25519` + `ML-KEM-1024` + `pi-HQC-256` (+ CMT-4 + blinded `rtag`) | Active (3-Family Compact Online) |
| `0x0202` | `PIVAULT2` | `0x0047` | `X25519` + `ML-KEM-1024` + `pi-HQC-256` + `PSK-Argon2id` (+ CMT-4 + blinded `rtag`) | Active (3-Family Compact Armored) |
| `0x0203` | `PIVAULT2` | `0x000E` | `X448` + `ML-KEM-1024` + `pi-HQC-256` (+ CMT-4 + blinded `rtag`) | Active (BSI >= 384-bit Classical) |
| `0x0204` | `PIVAULT2` | `0x004E` | `X448` + `ML-KEM-1024` + `pi-HQC-256` + `PSK-Argon2id` (+ CMT-4 + blinded `rtag`) | Active (BSI >= 384-bit Armored) |
| `0x0205` | `PIVAULT2` | `0x001A` | `X448` + `ML-KEM-1024` + `HQC-256-FIPS207` (+ CMT-4 + blinded `rtag`) | Reserved (Post-FIPS-207 Transition) |
| `0x0206` | `PIVAULT2` | `0x002C` | `X448` + `pi-HQC-256` + `FrodoKEM-1344-SHAKE` (+ CMT-4 + blinded `rtag`) | Registered (Zero-Cyclotomic-Ring Archival) |
| `0x0207` | `PIVAULT2` | `0x000F` | `X25519` + `ML-KEM-1024` + `pi-HQC-256` + `X448` (+ CMT-4 + blinded `rtag`) | Active (4-Family BSI-384+ Online) |
| `0x0208` | `PIVAULT2` | `0x004F` | `X25519` + `ML-KEM-1024` + `pi-HQC-256` + `X448` + `PSK-Argon2id` (+ CMT-4 + blinded `rtag`) | Active (4-Family BSI-384+ Armored) |
| `0x0209` | `PIVAULT2` | `0x002F` | `X25519` + `ML-KEM-1024` + `pi-HQC-256` + `X448` + `FrodoKEM-1344-SHAKE` (+ Dual-Hash `SHA-512 XOR SHA3-512` + CMT-4 + blinded `rtag`) | Active Default (5-Family Sovereign Online) |
| `0x020A` | `PIVAULT2` | `0x006F` | `X25519` + `ML-KEM-1024` + `pi-HQC-256` + `X448` + `FrodoKEM-1344-SHAKE` + `PSK-Argon2id` (+ Dual-Hash `SHA-512 XOR SHA3-512` + CMT-4 + blinded `rtag`) | Active Default (5-Family Sovereign Armored) |
| `0x02FF` | `PIVAULT2` | Custom valid bitmap | Explicit bitmap-governed agile composition | Registered (Policy-Checked) |

## 4. Mandatory Diversity and Non-Regression Policy

Every conforming `PIVAULT2` encoder and decoder MUST enforce these non-negotiable security invariants on `suiteBitmap`:

1. **No Classical-Only Regression:** `(suiteBitmap & 0x0036) != 0` MUST hold (at least one post-quantum KEM from `{ML-KEM-1024, pi-HQC-256, HQC-256-FIPS207, FrodoKEM-1344-AES}` MUST be active). Pure `X25519` (`0x0001`), pure `X448` (`0x0008`), or `X25519 + X448` (`0x0009`) MUST be rejected.
2. **Multi-Family Hedging Recommendation:** Production suites SHOULD combine at least two orthogonal post-quantum mathematical families (for example, structured lattice + code-based, or unstructured LWE + code-based) alongside a classical ECDH layer. As proved in `proofs/BraveNewProtocol.lean` (`multi_family_combiner_hedge`), total security holds as long as at least **one** active family retains IND-CCA2 / key-indistinguishability security.
3. **Unknown Bit Rejection:** Any unassigned bit (`suiteBitmap & 0xFF80 != 0`) MUST cause hard rejection; parsers MUST NEVER silently skip unknown KEM entries.
4. **Canonical Ordering:** KEM entries in the header and in the `SHA3-512` combiner transcript MUST appear in strictly ascending `algBit` order. Duplicate or out-of-order `algBit` entries MUST be rejected.
5. **No Silent Downgrade:** If a caller requests `requireV2: true` or `requirePsk: true`, legacy `PIVAULT1` containers or non-PSK containers MUST be rejected before any payload decryption occurs.

## 5. Allocation and Deprecation Governance

1. **Immutable Bit Semantics:** Once assigned, a bit value in `suiteBitmap` MUST NEVER be reassigned to a different algorithm or parameter set.
2. **Deprecation Procedure:** If cryptanalysis degrades any algorithm bit, a registry update marks that bit `deprecated-for-sealing` while keeping `decrypt-only` support for archival recovery. New drops transition immediately to an already-registered replacement suite (e.g., `0x0201 -> 0x0203` for Curve448, or `0x0201 -> 0x0206` to drop structured cyclotomic rings in favor of unstructured `FrodoKEM-1344-AES`).
3. **Interoperability Testing Mandate:** Every newly activated bit MUST add official external KAT vectors and golden JSON round-trip test vectors to `spec/test-vectors/` before production enablement.
