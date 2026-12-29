/**
 * brave.new v1.0.0 Dedicated Parallel Web Worker Crypto Engine
 *
 * Executes CPU-intensive cryptography (Argon2id 64/256 MiB, BNE2 chunking & XChaCha20 cascade,
 * 5-family PIVAULT2 with FrodoKEM-1344-SHAKE, and NIST FIPS 205 SLH-DSA-SHAKE-256f)
 * off the main UI thread with zero-copy Transferable ArrayBuffers and i64 WASM acceleration.
 */

import wasmAccel from "./wasm-accel.js";
import * as bne2 from "./bne2.js";
import * as argon2 from "./argon2id.js";
import * as engine from "./crypto-engine.js";
import * as x448 from "./x448.js";
import * as frodo from "./frodokem1344.js";
import * as slh from "./slh-dsa.js";
import * as xchacha from "./xchacha20.js";
import * as pivault2 from "./pivault2.js";
import * as ext from "./pivault-v2-ext.js";

globalThis.__BRAVE_NEW_OFFLINE_ENGINE__ = engine;
globalThis.__BRAVE_NEW_ARGON2ID__ = argon2;
globalThis.__BRAVE_NEW_X448__ = x448;
globalThis.__BRAVE_NEW_FRODO1344__ = frodo;
globalThis.__BRAVE_NEW_SLHDSA__ = slh;
globalThis.__BRAVE_NEW_XCHACHA20__ = xchacha;
globalThis.__BRAVE_NEW_LEGACY_V1_EXT__ = ext;

let readyPromise = null;
function ensureReady() {
  if (!readyPromise) {
    readyPromise = wasmAccel.initWasmAccel("/crypto-accel.wasm").catch(() => null);
  }
  return readyPromise;
}

function collectTransfers(obj, out = new Set()) {
  if (!obj) return out;
  if (obj instanceof Uint8Array) {
    if (obj.byteOffset === 0 && obj.byteLength === obj.buffer.byteLength) out.add(obj.buffer);
    return out;
  }
  if (Array.isArray(obj)) {
    for (const v of obj) collectTransfers(v, out);
  } else if (typeof obj === "object") {
    for (const v of Object.values(obj)) collectTransfers(v, out);
  }
  return out;
}

self.addEventListener("message", async (ev) => {
  const { id, op, payload } = ev.data || {};
  try {
    await ensureReady();
    let result;
    if (op === "argon2id") {
      result = argon2.argon2idProfile(
        payload.password,
        payload.salt,
        payload.profile || 1,
        payload.ad || null
      );
    } else if (op === "bne2_seal") {
      result = await bne2.sealSymmetric(payload.plain, payload.opts || {});
    } else if (op === "bne2_open") {
      result = await bne2.openSymmetric(payload.ct, payload.opts || {});
    } else if (op === "pivault2_keygen") {
      result = await pivault2.pivault2KeyGen({
        suiteBitmap: payload.suiteBitmap,
        cryptoEngine: engine,
        x448,
        frodo,
      });
    } else if (op === "pivault2_keygen_seed") {
      const kp = await pivault2.pivault2KeyGenFromSeed(payload.seed, {
        suiteBitmap: payload.suiteBitmap,
        cryptoEngine: engine,
        x448,
        frodo,
      });
      kp.secFile.fill(0);
      payload.seed.fill(0);
      result = { pubFile: kp.pubFile, fingerprint: kp.fingerprint };
    } else if (op === "pivault2_encrypt") {
      result = await pivault2.pivault2Encrypt(payload.pubBytes, payload.plain, {
        ...(payload.opts || {}),
        cryptoEngine: engine,
        x448,
        frodo,
      });
    } else if (op === "pivault2_decrypt") {
      result = await pivault2.pivault2Decrypt(payload.secBytes, payload.containerBytes, {
        ...(payload.opts || {}),
        cryptoEngine: engine,
        x448,
        frodo,
        legacyV1Ext: ext,
      });
    } else if (op === "kem_op") {
      const { family, action } = payload;
      if (family === "x25519") {
        if (action === "encaps") {
          const eph = engine.x25519KeyGen();
          const ss = engine.x25519ScalarMult(eph.sk, payload.pk);
          eph.sk.fill(0);
          result = { ct: eph.pk, ss };
        } else {
          result = { ss: engine.x25519ScalarMult(payload.sk, payload.ct) };
        }
      } else if (family === "x448") {
        if (action === "encaps") {
          const eph = x448.x448KeyGen();
          const ss = x448.x448SharedSecret(eph.sk, payload.pk);
          eph.sk.fill(0);
          result = { ct: eph.pk, ss };
        } else {
          result = { ss: x448.x448SharedSecret(payload.sk, payload.ct) };
        }
      } else if (family === "mlkem1024") {
        result = action === "encaps"
          ? engine.mlkem1024Encaps(payload.pk)
          : { ss: engine.mlkem1024Decaps(payload.ct, payload.sk) };
      } else if (family === "pihqc256") {
        result = action === "encaps"
          ? engine.pihqcEncaps(256, payload.pk)
          : { ss: engine.pihqcDecaps(256, payload.ct, payload.sk) };
      } else if (family === "frodokem1344") {
        result = action === "encaps"
          ? frodo.frodoKem1344Encaps(payload.pk, engine)
          : { ss: frodo.frodoKem1344Decaps(payload.ct, payload.sk, engine) };
      } else {
        throw new Error(`Unknown KEM family: ${family}`);
      }
    } else if (op === "slh_keygen") {
      result = slh.slhDsaKeyGen(engine);
    } else if (op === "slh_sign") {
      result = slh.slhDsaSign(payload.message, payload.sk, {
        cryptoEngine: engine,
        deterministic: Boolean(payload.deterministic),
      });
    } else if (op === "slh_verify") {
      result = slh.slhDsaVerify(payload.message, payload.sig, payload.pk, { cryptoEngine: engine });
    } else {
      throw new Error(`Unknown worker op: ${op}`);
    }

    const transfers = Array.from(collectTransfers(result));
    self.postMessage({ id, ok: true, result }, transfers);
  } catch (err) {
    self.postMessage({ id, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
});