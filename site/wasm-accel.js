/**
 * Zero-Dependency i64 WebAssembly Crypto Accelerator Bridge for brave.new v1.0.0
 *
 * Loads site/crypto-accel.wasm lazily in browsers (fetch) or Node.js (fs) and
 * exposes native 64-bit i64 Keccak-f[1600] and Argon2id BlaMka block compression.
 *
 * Security & Tor-Safer-Mode Guarantee:
 *   If WebAssembly is disabled, blocked by CSP, or explicitly disabled via
 *   setWasmDisabled(true), every function returns null / false so callers fall
 *   back seamlessly to bit-exact pure JavaScript with zero errors.
 */

export const WASM_KECCAK_STATE_PTR = 256;
export const WASM_ARGON2_SCRATCH_X = 4096;
export const WASM_ARGON2_SCRATCH_Y = 5120;
export const WASM_ARGON2_SCRATCH_DST = 6144;
export const WASM_ARGON2_MATRIX_BASE = 8192;

let wasmDisabled = false;
let compiledModule = null;
let keccakInst = null;
let keccakU32 = null;
let initPromise = null;

export function setWasmDisabled(disabled) {
  wasmDisabled = Boolean(disabled);
  if (wasmDisabled) {
    globalThis.__BRAVE_WASM_ACCEL__ = null;
  } else if (keccakInst) {
    globalThis.__BRAVE_WASM_ACCEL__ = api;
  }
}

export function isWasmEnabled() {
  return !wasmDisabled && typeof WebAssembly === "object" && Boolean(compiledModule && keccakInst);
}

async function loadWasmBytes(urlOrPath = null) {
  if (typeof globalThis !== "undefined" && globalThis.__BRAVE_WASM_BYTES__ instanceof Uint8Array) {
    return globalThis.__BRAVE_WASM_BYTES__;
  }
  // Browser or Worker environment
  if (typeof window !== "undefined" || typeof self !== "undefined") {
    if (typeof fetch === "function") {
      const target = urlOrPath || "/crypto-accel.wasm";
      const res = await fetch(target, { cache: "default" });
      if (!res.ok) return null;
      return new Uint8Array(await res.arrayBuffer());
    }
  }
  // Node.js environment
  try {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const full = urlOrPath ? path.resolve(urlOrPath) : path.join(dir, "crypto-accel.wasm");
    if (fs.existsSync(full)) return new Uint8Array(fs.readFileSync(full));
  } catch {}
  return null;
}

export async function initWasmAccel(urlOrPath = null) {
  if (wasmDisabled || typeof WebAssembly !== "object" || typeof WebAssembly.compile !== "function") {
    return null;
  }
  if (keccakInst) {
    globalThis.__BRAVE_WASM_ACCEL__ = api;
    return api;
  }
  if (initPromise) return initPromise;
  initPromise = (async () => {
    try {
      const bytes = await loadWasmBytes(urlOrPath);
      if (!bytes || !bytes.byteLength) return null;
      const mod = await WebAssembly.compile(bytes);
      const inst = await WebAssembly.instantiate(mod);
      if (
        !inst?.exports?.memory ||
        typeof inst.exports.keccak_f1600 !== "function" ||
        typeof inst.exports.argon2_compress !== "function"
      ) {
        return null;
      }
      compiledModule = mod;
      keccakInst = inst;
      keccakU32 = new Int32Array(inst.exports.memory.buffer, WASM_KECCAK_STATE_PTR, 50);
      if (!wasmDisabled) globalThis.__BRAVE_WASM_ACCEL__ = api;
      return api;
    } catch {
      return null;
    } finally {
      initPromise = null;
    }
  })();
  return initPromise;
}

/**
 * Synchronous initialization from preloaded Uint8Array bytes (ideal for tests and Node).
 */
export function initWasmAccelSync(bytes) {
  if (wasmDisabled || typeof WebAssembly !== "object" || !(bytes instanceof Uint8Array)) return null;
  try {
    const mod = new WebAssembly.Module(bytes);
    const inst = new WebAssembly.Instance(mod);
    compiledModule = mod;
    keccakInst = inst;
    keccakU32 = new Int32Array(inst.exports.memory.buffer, WASM_KECCAK_STATE_PTR, 50);
    globalThis.__BRAVE_WASM_ACCEL__ = api;
    return api;
  } catch {
    return null;
  }
}

/**
 * Runs native i64 Keccak-f[1600] in-place on crypto-engine.js split-32-bit state arrays.
 * Returns true if accelerated, false if caller should run pure-JS fallback.
 */
export function keccakF1600Split(sLo, sHi) {
  if (wasmDisabled || !keccakInst || !keccakU32) return false;
  const view = keccakU32;
  for (let i = 0; i < 25; i++) {
    view[i << 1] = sLo[i];
    view[(i << 1) + 1] = sHi[i];
  }
  keccakInst.exports.keccak_f1600(WASM_KECCAK_STATE_PTR);
  for (let i = 0; i < 25; i++) {
    sLo[i] = view[i << 1];
    sHi[i] = view[(i << 1) + 1];
  }
  return true;
}

/**
 * Runs native i64 Keccak-f[1600] on a packed 200-byte Uint8Array state in-place.
 */
export function keccakF1600Bytes(state200) {
  if (wasmDisabled || !keccakInst) return false;
  const memBytes = new Uint8Array(keccakInst.exports.memory.buffer, WASM_KECCAK_STATE_PTR, 200);
  memBytes.set(state200, 0);
  keccakInst.exports.keccak_f1600(WASM_KECCAK_STATE_PTR);
  state200.set(memBytes, 0);
  memBytes.fill(0);
  return true;
}

/**
 * Creates a dedicated temporary WASM linear-memory workspace sized for full zero-copy
 * Argon2id matrix execution (zero per-block JS<->WASM copies during compression passes!).
 * Caller MUST invoke workspace.wipe() in a finally block to zero all secret memory.
 */
export function createArgon2WasmWorkspace(totalBlocks) {
  if (wasmDisabled || !compiledModule) return null;
  try {
    const inst = new WebAssembly.Instance(compiledModule);
    const mem = inst.exports.memory;
    // Need WASM_ARGON2_MATRIX_BASE + (totalBlocks + 4 scratch blocks) * 1024 bytes
    const totalBytes = WASM_ARGON2_MATRIX_BASE + (totalBlocks + 4) * 1024;
    const neededPages = Math.ceil(totalBytes / 65536);
    const curPages = mem.buffer.byteLength >>> 16;
    if (neededPages > curPages) {
      const prev = mem.grow(neededPages - curPages);
      if (prev === -1) return null;
    }
    const u32 = new Uint32Array(mem.buffer);
    const matrixWordBase = WASM_ARGON2_MATRIX_BASE >>> 2;
    const scratchBaseBytes = WASM_ARGON2_MATRIX_BASE + totalBlocks * 1024;
    const compressFn = inst.exports.argon2_compress;
    return {
      u32,
      matrixWordBase,
      // 4 dedicated 1024-byte scratch block byte addresses (zero, addrInput, addrTmp, addrBlock)
      zeroPtr: scratchBaseBytes,
      addrInputPtr: scratchBaseBytes + 1024,
      addrTmpPtr: scratchBaseBytes + 2048,
      addrBlockPtr: scratchBaseBytes + 3072,
      compressBlocks(dstBlockIdx, xBlockIdx, yBlockIdx, xorDst) {
        compressFn(
          WASM_ARGON2_MATRIX_BASE + (dstBlockIdx << 10),
          WASM_ARGON2_MATRIX_BASE + (xBlockIdx << 10),
          WASM_ARGON2_MATRIX_BASE + (yBlockIdx << 10),
          xorDst ? 1 : 0
        );
      },
      compressPtrs(dstPtr, xPtr, yPtr, xorDst) {
        compressFn(dstPtr, xPtr, yPtr, xorDst ? 1 : 0);
      },
      wipe() {
        // Zero all working memory (preserving immutable 0..191 Keccak RC segment)
        new Uint8Array(mem.buffer, 256).fill(0);
      },
    };
  } catch {
    return null;
  }
}

/**
 * Standalone single-block 1024-byte Argon2 compression (for direct parity tests).
 */
export function argon2CompressSingle(dst, dstOff, xBuf, xOff, yBuf, yOff, xorDst) {
  if (wasmDisabled || !keccakInst) return false;
  const u32 = new Uint32Array(keccakInst.exports.memory.buffer);
  const xW = WASM_ARGON2_SCRATCH_X >>> 2;
  const yW = WASM_ARGON2_SCRATCH_Y >>> 2;
  const dW = WASM_ARGON2_SCRATCH_DST >>> 2;
  u32.set(xBuf.subarray(xOff, xOff + 256), xW);
  u32.set(yBuf.subarray(yOff, yOff + 256), yW);
  if (xorDst) u32.set(dst.subarray(dstOff, dstOff + 256), dW);
  keccakInst.exports.argon2_compress(WASM_ARGON2_SCRATCH_DST, WASM_ARGON2_SCRATCH_X, WASM_ARGON2_SCRATCH_Y, xorDst ? 1 : 0);
  dst.set(u32.subarray(dW, dW + 256), dstOff);
  u32.fill(0, xW, dW + 256);
  return true;
}

/**
 * Lazy parallel Web Worker pool for offloading heavy crypto (Argon2id, BNE2, PQ KEMs, SLH-DSA)
 * with zero-copy Transferable ArrayBuffers and seamless main-thread fallback.
 */
const workerPool = [];
let workerNext = 0;
let workerReqId = 1;
let workerUnsupported = false;

function getPoolWorker() {
  if (workerUnsupported || typeof Worker !== "function" || typeof window === "undefined") return null;
  const maxWorkers = Math.max(1, Math.min(4, Number(navigator?.hardwareConcurrency) || 2));
  if (workerPool.length < maxWorkers) {
    try {
      const w = new Worker("/crypto-worker.js", { type: "module" });
      const entry = { worker: w, pending: new Map() };
      w.addEventListener("message", (ev) => {
        const { id, ok, result, error } = ev.data || {};
        const p = entry.pending.get(id);
        if (!p) return;
        entry.pending.delete(id);
        if (ok) p.resolve(result);
        else p.reject(new Error(error || "Crypto worker error"));
      });
      w.addEventListener("error", () => {
        workerUnsupported = true;
        for (const p of entry.pending.values()) p.reject(new Error("Worker unavailable"));
        entry.pending.clear();
      });
      workerPool.push(entry);
    } catch {
      workerUnsupported = true;
      return null;
    }
  }
  const picked = workerPool[workerNext % workerPool.length];
  workerNext++;
  return picked;
}

export function runInCryptoWorker(op, payload, transfers = []) {
  const entry = getPoolWorker();
  if (!entry) return null;
  const id = workerReqId++;
  return new Promise((resolve, reject) => {
    entry.pending.set(id, { resolve, reject });
    try {
      entry.worker.postMessage({ id, op, payload }, transfers);
    } catch (e) {
      entry.pending.delete(id);
      reject(e);
    }
  });
}

export async function runWithWorkerFallback(op, payload, fallbackFn, transfers = []) {
  const p = runInCryptoWorker(op, payload, transfers);
  if (!p) return fallbackFn();
  try {
    return await p;
  } catch {
    return fallbackFn();
  }
}

const api = Object.freeze({
  initWasmAccel,
  initWasmAccelSync,
  setWasmDisabled,
  isWasmEnabled,
  keccakF1600Split,
  keccakF1600Bytes,
  createArgon2WasmWorkspace,
  argon2CompressSingle,
  runInCryptoWorker,
  runWithWorkerFallback,
});

export default api;
