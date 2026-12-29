/**
 * Zero-Toolchain Deterministic i64 WebAssembly Bytecode Emitter for brave.new v1.0.0
 *
 * Emits site/crypto-accel.wasm (< 12 KB, 100% deterministic SHA-256 on every OS/CPU)
 * with ZERO external compilers (no clang, rustc, wat2wasm, or emscripten).
 *
 * Linear memory layout (growable, initial 1 page = 64 KiB):
 *   0..191     (192 B)  : Keccak-f[1600] 24 x i64 round constants (immutable data segment)
 *   256..455   (200 B)  : Default Keccak-f[1600] 25 x i64 state scratch slot
 *   512..1535  (1024 B) : Argon2 compression scratch R (128 x i64)
 *   1536..2559 (1024 B) : Argon2 compression scratch Z (128 x i64)
 *   4096..              : Caller workspace (standalone blocks or full Argon2id RAM matrix)
 *
 * Exported functions:
 *   - memory                                          : WebAssembly.Memory (initial 1 page, growable)
 *   - keccak_f1600(statePtr: i32)                     : In-place 24-round FIPS 202 Keccak-f[1600]
 *   - argon2_compress(dstPtr, xPtr, yPtr, xorDst: i32): RFC 9106 1024-byte G(X, Y) BlaMka compression
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, "../site/crypto-accel.wasm");

// WebAssembly binary encoding primitives
const TYPE_I32 = 0x7f;
const TYPE_I64 = 0x7e;

const OP = {
  block: 0x02,
  loop: 0x03,
  if: 0x04,
  else: 0x05,
  end: 0x0b,
  br: 0x0c,
  br_if: 0x0d,
  call: 0x10,
  local_get: 0x20,
  local_set: 0x21,
  local_tee: 0x22,
  i64_load: 0x29,
  i64_store: 0x37,
  i32_const: 0x41,
  i64_const: 0x42,
  i32_lt_u: 0x49,
  i32_add: 0x6a,
  i32_shl: 0x74,
  i64_add: 0x7c,
  i64_mul: 0x7e,
  i64_and: 0x83,
  i64_xor: 0x85,
  i64_shl: 0x86,
  i64_rotl: 0x89,
  i64_rotr: 0x8a,
};

function uleb(v) {
  let n = v >>> 0;
  const out = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function sleb32(v) {
  let n = v | 0;
  const out = [];
  for (;;) {
    let b = n & 0x7f;
    n >>= 7;
    const done = (n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function sleb64(vBig) {
  let n = BigInt.asIntN(64, vBig);
  const out = [];
  for (;;) {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    const done = (n === 0n && (b & 0x40) === 0) || (n === -1n && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function vec(items) {
  const out = [...uleb(items.length)];
  for (const it of items) {
    if (Array.isArray(it)) out.push(...it);
    else out.push(it);
  }
  return out;
}

function strBytes(s) {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function section(id, payload) {
  return [id, ...uleb(payload.length), ...payload];
}

function funcBody(localGroups, code) {
  const locals = [];
  for (const [count, type] of localGroups) {
    locals.push([...uleb(count), type]);
  }
  const body = [...vec(locals), ...code, OP.end];
  return [...uleb(body.length), ...body];
}

// Convenience instruction emitters
const i32c = (v) => [OP.i32_const, ...sleb32(v)];
const i64c = (v) => [OP.i64_const, ...sleb64(BigInt(v))];
const lget = (i) => [OP.local_get, ...uleb(i)];
const lset = (i) => [OP.local_set, ...uleb(i)];
const ltee = (i) => [OP.local_tee, ...uleb(i)];
const i64Load = (align, offset) => [OP.i64_load, ...uleb(align), ...uleb(offset)];
const i64Store = (align, offset) => [OP.i64_store, ...uleb(align), ...uleb(offset)];
const call = (idx) => [OP.call, ...uleb(idx)];

// ===========================================================================
// 1. Keccak-f[1600] (25 native i64 lanes in WASM locals, 24 rounds)
// ===========================================================================

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function buildKeccakF1600() {
  // Param 0: statePtr (i32)
  // Locals:
  //   1: round (i32)
  //   2..26: s0..s24 (25 x i64)
  //   27..31: c0..c4 (5 x i64)
  //   32..36: d0..d4 (5 x i64)
  //   37: t0 (i64), 38: t1 (i64)
  const S = (i) => 2 + i;
  const C = (i) => 27 + i;
  const D = (i) => 32 + i;
  const T0 = 37;
  const T1 = 38;
  const ROUND = 1;
  const code = [];
  const emit = (...xs) => { for (const x of xs) { if (Array.isArray(x)) code.push(...x); else code.push(x); } };

  // Load 25 i64 lanes from statePtr into locals
  for (let i = 0; i < 25; i++) {
    emit(lget(0), i64Load(3, i * 8), lset(S(i)));
  }

  // round = 0
  emit(i32c(0), lset(ROUND));

  // loop over 24 rounds
  emit(OP.loop, 0x40);

  // Theta: C[x] = S[x] ^ S[x+5] ^ S[x+10] ^ S[x+15] ^ S[x+20]
  for (let x = 0; x < 5; x++) {
    emit(
      lget(S(x)),
      lget(S(x + 5)), OP.i64_xor,
      lget(S(x + 10)), OP.i64_xor,
      lget(S(x + 15)), OP.i64_xor,
      lget(S(x + 20)), OP.i64_xor,
      lset(C(x))
    );
  }
  // D[x] = C[(x+4)%5] ^ rotl(C[(x+1)%5], 1), then XOR into column
  for (let x = 0; x < 5; x++) {
    emit(
      lget(C((x + 4) % 5)),
      lget(C((x + 1) % 5)), i64c(1), OP.i64_rotl,
      OP.i64_xor,
      lset(D(x))
    );
    for (let y = 0; y < 25; y += 5) {
      emit(lget(S(x + y)), lget(D(x)), OP.i64_xor, lset(S(x + y)));
    }
  }

  // Rho & Pi directly in locals
  emit(lget(S(1)), lset(T0));
  for (let i = 0; i < 24; i++) {
    const j = KECCAK_PILN[i];
    const r = KECCAK_ROTC[i];
    emit(
      lget(S(j)), lset(T1),
      lget(T0), i64c(r), OP.i64_rotl, lset(S(j)),
      lget(T1), lset(T0)
    );
  }

  // Chi: row-wise S[y+x] = a[x] ^ (~a[x+1] & a[x+2]) using C[0..4] as row snapshot
  for (let y = 0; y < 25; y += 5) {
    for (let x = 0; x < 5; x++) emit(lget(S(y + x)), lset(C(x)));
    for (let x = 0; x < 5; x++) {
      emit(
        lget(C(x)),
        lget(C((x + 1) % 5)), i64c(-1), OP.i64_xor,
        lget(C((x + 2) % 5)), OP.i64_and,
        OP.i64_xor,
        lset(S(y + x))
      );
    }
  }

  // Iota: S[0] ^= RC[round] (loaded from memory offset 0 + round * 8)
  emit(
    lget(S(0)),
    lget(ROUND), i32c(3), OP.i32_shl, i64Load(3, 0),
    OP.i64_xor,
    lset(S(0))
  );

  // round++; if (round < 24) br 0
  emit(
    lget(ROUND), i32c(1), OP.i32_add, ltee(ROUND),
    i32c(24), OP.i32_lt_u,
    OP.br_if, ...uleb(0),
    OP.end
  );

  // Store 25 i64 lanes back to statePtr
  for (let i = 0; i < 25; i++) {
    emit(lget(0), lget(S(i)), i64Store(3, i * 8));
  }

  return funcBody([[1, TYPE_I32], [37, TYPE_I64]], code);
}

// ===========================================================================
// 2. Argon2 BlaMka Permutation P & 1024-byte Compression Function G(X, Y)
// ===========================================================================

const ARGON2_R_PTR = 512;
const ARGON2_Z_PTR = 1536;

/**
 * Internal helper func index 1: argon2_perm_p(p0..p15: i32)
 * Loads 16 i64 words from byte offsets p0..p15 into locals v0..v15,
 * executes all 8 BlaMka G rounds in registers (4 column + 4 diagonal),
 * and stores v0..v15 back to p0..p15.
 */
function buildArgon2PermP() {
  // Params 0..15: p0..p15 (byte addresses of the 16 i64 words in linear memory)
  // Locals 16..31: v0..v15 (i64)
  const V = (i) => 16 + i;
  const code = [];
  const emit = (...xs) => { for (const x of xs) { if (Array.isArray(x)) code.push(...x); else code.push(x); } };

  for (let i = 0; i < 16; i++) {
    emit(lget(i), i64Load(3, 0), lset(V(i)));
  }

  // fBlaMka(a, b) = a + b + 2 * lo32(a) * lo32(b)
  const emitBlaMka = (va, vb) => {
    emit(
      lget(va),
      lget(vb),
      OP.i64_add,
      lget(va), i64c(0xffffffffn), OP.i64_and,
      lget(vb), i64c(0xffffffffn), OP.i64_and,
      OP.i64_mul,
      i64c(1), OP.i64_shl,
      OP.i64_add,
      lset(va)
    );
  };

  const emitXorRotr = (vdst, vother, rot) => {
    emit(
      lget(vdst), lget(vother), OP.i64_xor,
      i64c(rot), OP.i64_rotr,
      lset(vdst)
    );
  };

  const emitGB = (ia, ib, ic, id) => {
    const a = V(ia), b = V(ib), c = V(ic), d = V(id);
    emitBlaMka(a, b);
    emitXorRotr(d, a, 32);
    emitBlaMka(c, d);
    emitXorRotr(b, c, 24);
    emitBlaMka(a, b);
    emitXorRotr(d, a, 16);
    emitBlaMka(c, d);
    emitXorRotr(b, c, 63);
  };

  emitGB(0, 4, 8, 12);
  emitGB(1, 5, 9, 13);
  emitGB(2, 6, 10, 14);
  emitGB(3, 7, 11, 15);
  emitGB(0, 5, 10, 15);
  emitGB(1, 6, 11, 12);
  emitGB(2, 7, 8, 13);
  emitGB(3, 4, 9, 14);

  for (let i = 0; i < 16; i++) {
    emit(lget(i), lget(V(i)), i64Store(3, 0));
  }

  return funcBody([[16, TYPE_I64]], code);
}

/**
 * Exported func index 2: argon2_compress(dstPtr: i32, xPtr: i32, yPtr: i32, xorDst: i32)
 */
function buildArgon2Compress(permPFuncIdx) {
  // Params: 0=dstPtr, 1=xPtr, 2=yPtr, 3=xorDst
  // Locals: 4=off (i32), 5=base (i32), 6=tmp (i64)
  const OFF = 4;
  const BASE = 5;
  const TMP = 6;
  const code = [];
  const emit = (...xs) => { for (const x of xs) { if (Array.isArray(x)) code.push(...x); else code.push(x); } };

  // Loop 1: for off = 0; off < 1024; off += 8: R[off] = Z[off] = X[off] ^ Y[off]
  emit(i32c(0), lset(OFF));
  emit(OP.loop, 0x40);
  emit(
    lget(1), lget(OFF), OP.i32_add, i64Load(3, 0),
    lget(2), lget(OFF), OP.i32_add, i64Load(3, 0),
    OP.i64_xor,
    lset(TMP),
    i32c(ARGON2_R_PTR), lget(OFF), OP.i32_add, lget(TMP), i64Store(3, 0),
    i32c(ARGON2_Z_PTR), lget(OFF), OP.i32_add, lget(TMP), i64Store(3, 0),
    lget(OFF), i32c(8), OP.i32_add, ltee(OFF),
    i32c(1024), OP.i32_lt_u,
    OP.br_if, ...uleb(0),
    OP.end
  );

  // Row-wise P across 8 rows of 16 i64 words (row stride = 128 bytes)
  emit(i32c(0), lset(OFF));
  emit(OP.loop, 0x40);
  emit(i32c(ARGON2_Z_PTR), lget(OFF), OP.i32_add, lset(BASE));
  for (let k = 0; k < 16; k++) {
    emit(lget(BASE), i32c(k * 8), OP.i32_add);
  }
  emit(
    call(permPFuncIdx),
    lget(OFF), i32c(128), OP.i32_add, ltee(OFF),
    i32c(1024), OP.i32_lt_u,
    OP.br_if, ...uleb(0),
    OP.end
  );

  // Column-wise P across 8 columns of 2-word pairs (col stride = 16 bytes; row pitch = 128 bytes)
  emit(i32c(0), lset(OFF));
  emit(OP.loop, 0x40);
  emit(i32c(ARGON2_Z_PTR), lget(OFF), OP.i32_add, lset(BASE));
  for (let r = 0; r < 8; r++) {
    emit(lget(BASE), i32c(r * 128), OP.i32_add);
    emit(lget(BASE), i32c(r * 128 + 8), OP.i32_add);
  }
  emit(
    call(permPFuncIdx),
    lget(OFF), i32c(16), OP.i32_add, ltee(OFF),
    i32c(128), OP.i32_lt_u,
    OP.br_if, ...uleb(0),
    OP.end
  );

  // Finalize: write Z ^ R (or dst ^ Z ^ R when xorDst != 0) into dstPtr
  emit(lget(3), OP.if, 0x40);
  // xorDst != 0 branch
  emit(i32c(0), lset(OFF));
  emit(OP.loop, 0x40);
  emit(
    lget(0), lget(OFF), OP.i32_add,
    lget(0), lget(OFF), OP.i32_add, i64Load(3, 0),
    i32c(ARGON2_Z_PTR), lget(OFF), OP.i32_add, i64Load(3, 0),
    OP.i64_xor,
    i32c(ARGON2_R_PTR), lget(OFF), OP.i32_add, i64Load(3, 0),
    OP.i64_xor,
    i64Store(3, 0),
    lget(OFF), i32c(8), OP.i32_add, ltee(OFF),
    i32c(1024), OP.i32_lt_u,
    OP.br_if, ...uleb(0),
    OP.end
  );
  emit(OP.else);
  // xorDst == 0 branch
  emit(i32c(0), lset(OFF));
  emit(OP.loop, 0x40);
  emit(
    lget(0), lget(OFF), OP.i32_add,
    i32c(ARGON2_Z_PTR), lget(OFF), OP.i32_add, i64Load(3, 0),
    i32c(ARGON2_R_PTR), lget(OFF), OP.i32_add, i64Load(3, 0),
    OP.i64_xor,
    i64Store(3, 0),
    lget(OFF), i32c(8), OP.i32_add, ltee(OFF),
    i32c(1024), OP.i32_lt_u,
    OP.br_if, ...uleb(0),
    OP.end
  );
  emit(OP.end);

  return funcBody([[2, TYPE_I32], [1, TYPE_I64]], code);
}

export function buildWasmBytes() {
  // Type section:
  //   type 0: (i32) -> ()                        [keccak_f1600]
  //   type 1: (i32 x 16) -> ()                   [argon2_perm_p]
  //   type 2: (i32, i32, i32, i32) -> ()         [argon2_compress]
  const typeSec = section(
    1,
    vec([
      [0x60, ...vec([TYPE_I32]), ...vec([])],
      [0x60, ...vec(Array(16).fill(TYPE_I32)), ...vec([])],
      [0x60, ...vec([TYPE_I32, TYPE_I32, TYPE_I32, TYPE_I32]), ...vec([])],
    ])
  );

  // Function section: func 0 -> type 0, func 1 -> type 1, func 2 -> type 2
  const funcSec = section(3, vec([0, 1, 2]));

  // Memory section: 1 memory, min 1 page (64 KiB), max 4200 pages (262.5 MiB)
  const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4200)]]));

  // Export section: memory, keccak_f1600, argon2_compress
  const expSec = section(
    7,
    vec([
      [...strBytes("memory"), 0x02, ...uleb(0)],
      [...strBytes("keccak_f1600"), 0x00, ...uleb(0)],
      [...strBytes("argon2_compress"), 0x00, ...uleb(2)],
    ])
  );

  // Code section
  const codeSec = section(
    10,
    vec([buildKeccakF1600(), buildArgon2PermP(), buildArgon2Compress(1)])
  );

  // Data section: 24 x i64 Keccak round constants at memory offset 0 (192 bytes)
  const rcBuf = Buffer.alloc(24 * 8);
  for (let i = 0; i < 24; i++) rcBuf.writeBigUInt64LE(KECCAK_RC[i], i * 8);
  const rcBytes = Array.from(rcBuf);
  const dataSec = section(
    11,
    vec([[0x00, ...i32c(0), OP.end, ...uleb(rcBytes.length), ...rcBytes]])
  );

  const bytes = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, // magic \0asm
    0x01, 0x00, 0x00, 0x00, // version 1
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
    ...dataSec,
  ]);
  return bytes;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try { return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url)); }
  catch { return path.resolve(process.argv[1]) === path.resolve(process.argv[1]); }
})();

if (isMain) {
  const wasmBytes = buildWasmBytes();
  // Self-validate with Node's native WebAssembly.validate before writing
  if (typeof WebAssembly === "object" && !WebAssembly.validate(wasmBytes)) {
    throw new Error("Generated WASM module failed WebAssembly.validate()");
  }
  fs.writeFileSync(OUT_PATH, wasmBytes);
  const sha = crypto.createHash("sha256").update(wasmBytes).digest("hex");
  console.log(`Built deterministic i64 WASM accelerator (${wasmBytes.byteLength} B, SHA-256 ${sha}) -> ${OUT_PATH}`);
}
