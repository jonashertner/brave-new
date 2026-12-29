/**
 * Generates Frozen Golden JSON Interop Vectors for brave.new v7.0.0:
 *   spec/test-vectors/bne2-pivault2-golden.json
 *
 * Uses fixed deterministic seeds, salts, nonces, and coins so independent
 * implementations in Rust, Go, Swift, Python, and browsers can verify
 * bit-for-bit interoperability across BNE2 v2.0, PIVAULT2 (0x0201/0x0202),
 * PIVSENC2, RFC 9106 Argon2id, and the Crypto-Agility Suite Registry.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { argon2id, argon2idProfile } from '../../protocol/argon2id.mjs';
import { openBne2, packBnp2, padmeLength, sealBne2, unpackBnp2 } from '../../protocol/bne2-v2.mjs';
import {
  PIVAULT2_CONSTANTS,
  computeBlindedRecipientTag,
  loadCryptoEngine,
  pivault2Decrypt,
  pivault2Encrypt,
  unwrapSecV2,
  wrapSecV2,
} from '../../protocol/pivault2.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, '../../spec/test-vectors/bne2-pivault2-golden.json');

const toHex = (b) => Buffer.from(b).toString('hex');
const toB64 = (b) => Buffer.from(b).toString('base64');
const sha256Hex = (b) => crypto.createHash('sha256').update(b).digest('hex');

async function main() {
  const engine = await loadCryptoEngine();

  // Fixed deterministic recipient keypair from 32-byte seed
  const recipientSeed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) recipientSeed[i] = (0x10 + i) & 0xff;
  const kp = engine.pivaultKeyGenFromSeed(recipientSeed);

  // 1. BNE2 v2.0 Golden Vectors
  const bnp2Plain = packBnp2({
    note: 'brave.new v7.0.0 golden interop vector',
    files: [
      {
        name: 'hello.txt',
        type: 'text/plain',
        bytes: new TextEncoder().encode('Hello from BNE2 v2.0!\n'),
      },
    ],
  });

  const bneKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bneKey[i] = (0xa0 + i) & 0xff;
  const bneSalt = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bneSalt[i] = (0x30 + i) & 0xff;
  const bneNp = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);

  const bneLink = await sealBne2(bnp2Plain, {
    keyBytes: bneKey,
    salt: bneSalt,
    noncePrefix: bneNp,
  });
  const bneOfflineArgon2 = await sealBne2(bnp2Plain, {
    offline: true,
    passphrase: 'timber-granite-cedar-orbit-quartz',
    argon2Profile: 1,
    salt: bneSalt,
    noncePrefix: bneNp,
  });
  const bneLinkPbkdf2 = await sealBne2(bnp2Plain, {
    keyBytes: bneKey,
    passphrase: 'legacy-pbkdf2-interop-passphrase',
    kdf: 'pbkdf2',
    pbkdf2Iterations: 100000,
    salt: bneSalt,
    noncePrefix: bneNp,
  });

  // Sanity decrypt every generated BNE2 vector
  const u1 = unpackBnp2(await openBne2(bneLink.ciphertext, { keyBytes: bneKey }));
  const u2 = unpackBnp2(
    await openBne2(bneOfflineArgon2.ciphertext, { passphrase: 'timber-granite-cedar-orbit-quartz' })
  );
  const u3 = unpackBnp2(
    await openBne2(bneLinkPbkdf2.ciphertext, {
      keyBytes: bneKey,
      passphrase: 'legacy-pbkdf2-interop-passphrase',
    })
  );
  if (u1.note !== u2.note || u2.note !== u3.note) throw new Error('BNE2 golden sanity mismatch');

  // 2. PIVAULT2 Golden Vectors (0x0201 online, 0x0202 raw32 PSK, 0x0202 Argon2id profile 1)
  const ptMessage = new TextEncoder().encode(
    'PIVAULT2 permanent triple-hybrid post-quantum interop payload (v7.0.0).'
  );
  const fileSaltA = new Uint8Array(16);
  const fileSaltB = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    fileSaltA[i] = (0x51 + i) & 0xff;
    fileSaltB[i] = (0x81 + i) & 0xff;
  }
  const xEphSk = new Uint8Array(32).fill(0x2a);
  const mlCoins = new Uint8Array(32).fill(0x5c);
  const hqCoins = new Uint8Array(48);
  for (let i = 0; i < 48; i++) hqCoins[i] = (0x70 + i) & 0xff;

  const pivOnline = await pivault2Encrypt(kp.pubFile, ptMessage, {
    cryptoEngine: engine,
    fileSalt: fileSaltA,
    x25519EphemeralSk: xEphSk,
    mlkemCoins32: mlCoins,
    pihqcCoins48: hqCoins,
  });

  const pskRaw32 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) pskRaw32[i] = (0xc0 + i) & 0xff;
  const pivArmoredRaw = await pivault2Encrypt(kp.pubFile, ptMessage, {
    cryptoEngine: engine,
    fileSalt: fileSaltB,
    x25519EphemeralSk: xEphSk,
    mlkemCoins32: mlCoins,
    pihqcCoins48: hqCoins,
    pskOptions: { pskRaw32 },
  });

  const pivArmoredArgon2 = await pivault2Encrypt(kp.pubFile, ptMessage, {
    cryptoEngine: engine,
    fileSalt: fileSaltB,
    x25519EphemeralSk: xEphSk,
    mlkemCoins32: mlCoins,
    pihqcCoins48: hqCoins,
    pskOptions: { passphrase: 'alpine-crystal-argon2id-armor', argon2Profile: 1 },
  });

  // Sanity decrypt every generated PIVAULT2 vector
  const dOnline = await pivault2Decrypt(kp.secFile, pivOnline.sealedBytes, { cryptoEngine: engine });
  const dRaw = await pivault2Decrypt(kp.secFile, pivArmoredRaw.sealedBytes, {
    cryptoEngine: engine,
    pskOptions: { pskRaw32 },
  });
  const dArgon = await pivault2Decrypt(kp.secFile, pivArmoredArgon2.sealedBytes, {
    cryptoEngine: engine,
    pskOptions: { passphrase: 'alpine-crystal-argon2id-armor' },
  });
  if (
    Buffer.compare(dOnline.plaintext, ptMessage) !== 0 ||
    Buffer.compare(dRaw.plaintext, ptMessage) !== 0 ||
    Buffer.compare(dArgon.plaintext, ptMessage) !== 0
  ) {
    throw new Error('PIVAULT2 golden sanity mismatch');
  }

  // 3. PIVSENC2 Golden Vector (Argon2id Profile 1 + CMT-4)
  const secSalt = new Uint8Array(16).fill(0x99);
  const secIv = new Uint8Array(12).fill(0x66);
  const pivsenc2 = await wrapSecV2(kp.secFile, 'sec-key-argon2id-passphrase', {
    cryptoEngine: engine,
    argon2Profile: 1,
    salt: secSalt,
    iv: secIv,
  });
  const unwrapped = await unwrapSecV2(pivsenc2.wrappedBytes, 'sec-key-argon2id-passphrase', {
    cryptoEngine: engine,
  });
  if (unwrapped.fingerprint !== kp.fingerprint) throw new Error('PIVSENC2 golden sanity mismatch');

  // 4. Argon2id Reference Vectors
  const rfc9106Tag = argon2id({
    password: new Uint8Array(32).fill(0x01),
    salt: new Uint8Array(16).fill(0x02),
    secret: new Uint8Array(8).fill(0x03),
    associatedData: new Uint8Array(12).fill(0x04),
    parallelism: 4,
    tagLength: 32,
    memoryKiB: 32,
    timeCost: 3,
  });
  const profile1Tag = argon2idProfile(
    'brave.new-v7-interactive-test',
    bneSalt,
    1,
    'brave.new/bne2/argon2id/v2'
  );

  const golden = {
    schema: 'brave.new/golden-vectors/v7.0.0',
    frozen: true,
    specs: [
      'spec/BNE2-SPEC.md',
      'spec/PIVAULT2-SPEC.md',
      'spec/CRYPTO-AGILITY-REGISTRY.md',
    ],
    padme: {
      samples: [0, 1, 16, 255, 256, 257, 512, 1000, 4097, 65536, 200000].map((n) => ({
        input: n,
        padme: padmeLength(n),
        floored256: Math.max(256, padmeLength(n)),
      })),
    },
    argon2id: {
      rfc9106_sec5_3: {
        passwordHex: toHex(new Uint8Array(32).fill(0x01)),
        saltHex: toHex(new Uint8Array(16).fill(0x02)),
        secretHex: toHex(new Uint8Array(8).fill(0x03)),
        associatedDataHex: toHex(new Uint8Array(12).fill(0x04)),
        memoryKiB: 32,
        timeCost: 3,
        parallelism: 4,
        tagLength: 32,
        expectedTagHex: toHex(rfc9106Tag),
      },
      profile1_interactive: {
        passwordUtf8: 'brave.new-v7-interactive-test',
        saltHex: toHex(bneSalt),
        associatedDataUtf8: 'brave.new/bne2/argon2id/v2',
        memoryKiB: 65536,
        timeCost: 3,
        parallelism: 1,
        tagLength: 32,
        expectedTagHex: toHex(profile1Tag),
      },
    },
    bne2: {
      plaintextNote: 'brave.new v7.0.0 golden interop vector',
      file: { name: 'hello.txt', type: 'text/plain', utf8: 'Hello from BNE2 v2.0!\n' },
      bnp2PaddedHex: toHex(bnp2Plain),
      bnp2PaddedBytes: bnp2Plain.byteLength,
      vectors: [
        {
          id: 'bne2-v2-link-key-only',
          flags: bneLink.flags,
          kdfProfile: bneLink.kdfProfile,
          domain: bneLink.domain,
          keyHex: toHex(bneKey),
          saltHex: toHex(bneSalt),
          noncePrefixHex: toHex(bneNp),
          keyCommitHex: toHex(bneLink.ciphertext.subarray(34, 66)),
          ciphertextHex: toHex(bneLink.ciphertext),
          ciphertextSha256: sha256Hex(bneLink.ciphertext),
        },
        {
          id: 'bne2-v2-offline-argon2id-profile1',
          flags: bneOfflineArgon2.flags,
          kdfProfile: bneOfflineArgon2.kdfProfile,
          domain: bneOfflineArgon2.domain,
          passphraseUtf8: 'timber-granite-cedar-orbit-quartz',
          saltHex: toHex(bneSalt),
          noncePrefixHex: toHex(bneNp),
          keyCommitHex: toHex(bneOfflineArgon2.ciphertext.subarray(34, 66)),
          ciphertextHex: toHex(bneOfflineArgon2.ciphertext),
          ciphertextSha256: sha256Hex(bneOfflineArgon2.ciphertext),
        },
        {
          id: 'bne2-v2-link-pbkdf2-legacy',
          flags: bneLinkPbkdf2.flags,
          kdfProfile: bneLinkPbkdf2.kdfProfile,
          pbkdf2Iterations: 100000,
          domain: bneLinkPbkdf2.domain,
          keyHex: toHex(bneKey),
          passphraseUtf8: 'legacy-pbkdf2-interop-passphrase',
          saltHex: toHex(bneSalt),
          noncePrefixHex: toHex(bneNp),
          keyCommitHex: toHex(bneLinkPbkdf2.ciphertext.subarray(34, 66)),
          ciphertextHex: toHex(bneLinkPbkdf2.ciphertext),
          ciphertextSha256: sha256Hex(bneLinkPbkdf2.ciphertext),
        },
      ],
    },
    pivault2: {
      recipientSeedHex: toHex(recipientSeed),
      recipientPkHashHex: kp.fingerprint,
      pubFileBytes: kp.pubFile.byteLength,
      pubFileSha256: sha256Hex(kp.pubFile),
      secFileBytes: kp.secFile.byteLength,
      secFileSha256: sha256Hex(kp.secFile),
      plaintextUtf8: new TextDecoder().decode(ptMessage),
      x25519EphemeralSkHex: toHex(xEphSk),
      mlkemCoins32Hex: toHex(mlCoins),
      pihqcCoins48Hex: toHex(hqCoins),
      blindedRtagCheck: {
        fileSaltAHex: toHex(fileSaltA),
        rtagAHex: toHex(computeBlindedRecipientTag(engine, fileSaltA, kp.pkHash)),
        fileSaltBHex: toHex(fileSaltB),
        rtagBHex: toHex(computeBlindedRecipientTag(engine, fileSaltB, kp.pkHash)),
      },
      vectors: [
        {
          id: 'pivault2-0x0201-online-triple-hybrid',
          suiteId: PIVAULT2_CONSTANTS.SUITE_V2_ONLINE,
          suiteBitmap: PIVAULT2_CONSTANTS.BITMAP_V2_ONLINE,
          fileSaltHex: toHex(fileSaltA),
          headerBytes: pivOnline.headerBytes,
          rtagHex: pivOnline.rtagHex,
          cmt4TagHex: pivOnline.cmt4TagHex,
          headerSha3_256: pivOnline.headerSha3_256,
          preamble128Hex: toHex(pivOnline.sealedBytes.subarray(0, 128)),
          sealedBytesLength: pivOnline.sealedBytes.byteLength,
          sealedSha256: sha256Hex(pivOnline.sealedBytes),
          sealedBase64: toB64(pivOnline.sealedBytes),
        },
        {
          id: 'pivault2-0x0202-armored-raw32-psk',
          suiteId: PIVAULT2_CONSTANTS.SUITE_V2_ARMORED,
          suiteBitmap: PIVAULT2_CONSTANTS.BITMAP_V2_ARMORED,
          pskMode: 'raw32',
          pskRaw32Hex: toHex(pskRaw32),
          pskFlags: pivArmoredRaw.pskFlags,
          fileSaltHex: toHex(fileSaltB),
          headerBytes: pivArmoredRaw.headerBytes,
          rtagHex: pivArmoredRaw.rtagHex,
          cmt4TagHex: pivArmoredRaw.cmt4TagHex,
          headerSha3_256: pivArmoredRaw.headerSha3_256,
          preamble128Hex: toHex(pivArmoredRaw.sealedBytes.subarray(0, 128)),
          sealedBytesLength: pivArmoredRaw.sealedBytes.byteLength,
          sealedSha256: sha256Hex(pivArmoredRaw.sealedBytes),
          sealedBase64: toB64(pivArmoredRaw.sealedBytes),
        },
        {
          id: 'pivault2-0x0202-armored-argon2id-profile1',
          suiteId: PIVAULT2_CONSTANTS.SUITE_V2_ARMORED,
          suiteBitmap: PIVAULT2_CONSTANTS.BITMAP_V2_ARMORED,
          pskMode: 'argon2id',
          argon2Profile: 1,
          passphraseUtf8: 'alpine-crystal-argon2id-armor',
          pskFlags: pivArmoredArgon2.pskFlags,
          fileSaltHex: toHex(fileSaltB),
          headerBytes: pivArmoredArgon2.headerBytes,
          rtagHex: pivArmoredArgon2.rtagHex,
          cmt4TagHex: pivArmoredArgon2.cmt4TagHex,
          headerSha3_256: pivArmoredArgon2.headerSha3_256,
          preamble128Hex: toHex(pivArmoredArgon2.sealedBytes.subarray(0, 128)),
          sealedBytesLength: pivArmoredArgon2.sealedBytes.byteLength,
          sealedSha256: sha256Hex(pivArmoredArgon2.sealedBytes),
          sealedBase64: toB64(pivArmoredArgon2.sealedBytes),
        },
      ],
    },
    pivsenc2: {
      passphraseUtf8: 'sec-key-argon2id-passphrase',
      argon2Profile: 1,
      saltHex: toHex(secSalt),
      ivHex: toHex(secIv),
      header76Hex: toHex(pivsenc2.wrappedBytes.subarray(0, 76)),
      cmt4TagHex: pivsenc2.cmt4TagHex,
      wrappedBytesLength: pivsenc2.wrappedBytes.byteLength,
      wrappedSha256: sha256Hex(pivsenc2.wrappedBytes),
      wrappedBase64: toB64(pivsenc2.wrappedBytes),
    },
  };

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  fs.writeFileSync(OUT_PATH, JSON.stringify(golden, null, 2) + '\n', 'utf8');
  console.log(`Generated frozen golden interop vectors -> ${OUT_PATH} (${fs.statSync(OUT_PATH).size} bytes)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
