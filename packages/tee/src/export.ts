// TC-1441 Track 4: key export primitives that run inside the TEE.
//
// Nothing in this module creates a JS string that holds private key material. The sealed blob is opened into a
// Buffer (`unsealToBytes`), the hex is parsed into raw bytes by hand, the Ethereum address is derived from those
// bytes, the export JSON is spliced together as bytes around the key, and the result is encrypted with RFC 9180
// HPKE (Base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM) to the browser's ephemeral key. Every
// mutable buffer that held a secret is zeroed in `finally`.
import { createCipheriv, createDecipheriv, createECDH, createHmac, timingSafeEqual } from 'crypto';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak256 } from 'viem';

// ---------------------------------------------------------------------------------------------------------------
// Unsealing to bytes
// ---------------------------------------------------------------------------------------------------------------

const SEAL_HEADER_BYTES = 12 + 16;

/**
 * `unseal()` without the string: AES-256-GCM over `base64(iv[12] || tag[16] || ciphertext)`, returned as a fresh
 * Uint8Array the caller must `.fill(0)` when done. The intermediate decrypt buffers are zeroed before returning.
 */
export function unsealToBytes(sealedData: string, sealingKey: Uint8Array): Uint8Array {
  const blob = Buffer.from(sealedData, 'base64');
  if (blob.length < SEAL_HEADER_BYTES) throw new Error('sealed blob is truncated');
  const parts: Buffer[] = [];
  try {
    const decipher = createDecipheriv('aes-256-gcm', sealingKey, blob.subarray(0, 12));
    decipher.setAuthTag(blob.subarray(12, SEAL_HEADER_BYTES));
    parts.push(decipher.update(blob.subarray(SEAL_HEADER_BYTES)));
    parts.push(decipher.final());
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  } finally {
    for (const part of parts) part.fill(0);
    blob.fill(0);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 9180 HPKE, Base mode, DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-GCM
// ---------------------------------------------------------------------------------------------------------------

const KEM_ID = 0x0010;
const KDF_ID = 0x0001;
/** AES-128-GCM (0x0001) exists only so the RFC 9180 A.3 vectors can be checked; exports use AES-256-GCM. */
export type HpkeAeadId = 0x0001 | 0x0002;
export const HPKE_AEAD_AES_256_GCM: HpkeAeadId = 0x0002;
const N_SECRET = 32;
const N_ENC = 65;
const N_NONCE = 12;

const enc = new TextEncoder();
const u16 = (value: number) => Uint8Array.of((value >> 8) & 0xff, value & 0xff);
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const HPKE_V1 = enc.encode('HPKE-v1');
const kemSuiteId = concat(enc.encode('KEM'), u16(KEM_ID));
const hpkeSuiteId = (aeadId: HpkeAeadId) => concat(enc.encode('HPKE'), u16(KEM_ID), u16(KDF_ID), u16(aeadId));

function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return new Uint8Array(createHmac('sha256', key).update(data).digest());
}

function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  return hmacSha256(salt.length === 0 ? new Uint8Array(32) : salt, ikm);
}

function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let previous: Uint8Array = new Uint8Array(0);
  let offset = 0;
  for (let counter = 1; offset < length; counter++) {
    previous = hmacSha256(prk, concat(previous, info, Uint8Array.of(counter)));
    out.set(previous.subarray(0, Math.min(previous.length, length - offset)), offset);
    offset += previous.length;
  }
  previous.fill(0);
  return out;
}

function labeledExtract(suiteId: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
  const labeled = concat(HPKE_V1, suiteId, enc.encode(label), ikm);
  try {
    return hkdfExtract(salt, labeled);
  } finally {
    labeled.fill(0);
  }
}

function labeledExpand(suiteId: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, length: number): Uint8Array {
  return hkdfExpand(prk, concat(u16(length), HPKE_V1, suiteId, enc.encode(label), info), length);
}

const P256_ORDER = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

/** RFC 9180 §7.1.3 DeriveKeyPair for P-256: rejection sampling with bitmask 0xff. Returns the 32-byte scalar. */
export function hpkeDeriveP256PrivateKey(ikm: Uint8Array): Uint8Array {
  const dkpPrk = labeledExtract(kemSuiteId, new Uint8Array(0), 'dkp_prk', ikm);
  try {
    for (let counter = 0; counter < 256; counter++) {
      const bytes = labeledExpand(kemSuiteId, dkpPrk, 'candidate', Uint8Array.of(counter), 32);
      const value = BigInt(`0x${Buffer.from(bytes).toString('hex')}`);
      if (value !== 0n && value < P256_ORDER) return bytes;
      bytes.fill(0);
    }
    throw new Error('DeriveKeyPairError');
  } finally {
    dkpPrk.fill(0);
  }
}

/** True when `bytes` is a canonical 65-byte uncompressed P-256 point that lies on the curve. */
export function isUncompressedP256Point(bytes: Uint8Array): boolean {
  if (bytes.length !== N_ENC || bytes[0] !== 0x04) return false;
  try {
    // A throwaway ECDH computation validates the point (Node checks it lies on the curve).
    const probe = createECDH('prime256v1');
    probe.generateKeys();
    const secret = probe.computeSecret(bytes);
    secret.fill(0);
    return true;
  } catch {
    return false;
  }
}

/** Parses the canonical 87-char base64url form of a 65-byte uncompressed P-256 point, or null. */
export function parseUncompressedP256PublicKey(value: unknown): Uint8Array | null {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(value)) return null;
  const bytes = new Uint8Array(Buffer.from(value, 'base64url'));
  if (Buffer.from(bytes).toString('base64url') !== value) return null;
  return isUncompressedP256Point(bytes) ? bytes : null;
}

type KeySchedule = { key: Uint8Array; baseNonce: Uint8Array; exporterSecret: Uint8Array };

function keyScheduleBase(aeadId: HpkeAeadId, sharedSecret: Uint8Array, info: Uint8Array): KeySchedule {
  const suiteId = hpkeSuiteId(aeadId);
  const pskIdHash = labeledExtract(suiteId, new Uint8Array(0), 'psk_id_hash', new Uint8Array(0));
  const infoHash = labeledExtract(suiteId, new Uint8Array(0), 'info_hash', info);
  const context = concat(Uint8Array.of(0x00), pskIdHash, infoHash);
  const secret = labeledExtract(suiteId, sharedSecret, 'secret', new Uint8Array(0));
  try {
    const nk = aeadId === 0x0001 ? 16 : 32;
    return {
      key: labeledExpand(suiteId, secret, 'key', context, nk),
      baseNonce: labeledExpand(suiteId, secret, 'base_nonce', context, N_NONCE),
      exporterSecret: labeledExpand(suiteId, secret, 'exp', context, 32),
    };
  } finally {
    secret.fill(0);
  }
}

function extractAndExpand(dh: Uint8Array, kemContext: Uint8Array): Uint8Array {
  const eaePrk = labeledExtract(kemSuiteId, new Uint8Array(0), 'eae_prk', dh);
  try {
    return labeledExpand(kemSuiteId, eaePrk, 'shared_secret', kemContext, N_SECRET);
  } finally {
    eaePrk.fill(0);
  }
}

function aeadAlgorithm(aeadId: HpkeAeadId) {
  return aeadId === 0x0001 ? 'aes-128-gcm' : 'aes-256-gcm';
}

export type HpkeSealed = { enc: Uint8Array; ciphertext: Uint8Array };

/**
 * Single-shot HPKE Base-mode seal (sequence number 0). `ikmE` fixes the ephemeral key only for known-answer tests;
 * production callers leave it out and get a fresh random ephemeral key.
 */
export function hpkeSealBase(input: {
  recipientPublicKey: Uint8Array;
  info: Uint8Array;
  aad: Uint8Array;
  plaintext: Uint8Array;
  aeadId?: HpkeAeadId;
  ikmE?: Uint8Array;
}): HpkeSealed {
  const aeadId = input.aeadId ?? HPKE_AEAD_AES_256_GCM;
  if (!isUncompressedP256Point(input.recipientPublicKey)) throw new Error('recipient key is not an uncompressed P-256 point');
  const ecdh = createECDH('prime256v1');
  let skE: Uint8Array | null = null;
  if (input.ikmE) {
    skE = hpkeDeriveP256PrivateKey(input.ikmE);
    ecdh.setPrivateKey(skE);
  } else {
    ecdh.generateKeys();
  }
  const encapsulated = new Uint8Array(ecdh.getPublicKey(undefined, 'uncompressed'));
  const dh = ecdh.computeSecret(input.recipientPublicKey);
  const secrets: Uint8Array[] = [dh];
  try {
    const sharedSecret = extractAndExpand(dh, concat(encapsulated, input.recipientPublicKey));
    secrets.push(sharedSecret);
    const schedule = keyScheduleBase(aeadId, sharedSecret, input.info);
    secrets.push(schedule.key, schedule.baseNonce, schedule.exporterSecret);
    const cipher = createCipheriv(aeadAlgorithm(aeadId), schedule.key, schedule.baseNonce);
    cipher.setAAD(input.aad);
    const body = cipher.update(input.plaintext);
    const final = cipher.final();
    const tag = cipher.getAuthTag();
    const ciphertext = concat(body, final, tag);
    body.fill(0);
    return { enc: encapsulated, ciphertext };
  } finally {
    for (const secret of secrets) secret.fill(0);
    skE?.fill(0);
    // The ECDH object holds the ephemeral scalar; overwrite it with a fresh random one.
    ecdh.generateKeys();
  }
}

/** Single-shot HPKE Base-mode open (sequence number 0). Used by tests; the browser opens with Web Crypto. */
export function hpkeOpenBase(input: {
  recipientPrivateKey: Uint8Array;
  enc: Uint8Array;
  info: Uint8Array;
  aad: Uint8Array;
  ciphertext: Uint8Array;
  aeadId?: HpkeAeadId;
}): Uint8Array {
  const aeadId = input.aeadId ?? HPKE_AEAD_AES_256_GCM;
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(input.recipientPrivateKey);
  const pkR = new Uint8Array(ecdh.getPublicKey(undefined, 'uncompressed'));
  const dh = ecdh.computeSecret(input.enc);
  const sharedSecret = extractAndExpand(dh, concat(input.enc, pkR));
  const schedule = keyScheduleBase(aeadId, sharedSecret, input.info);
  try {
    const tag = input.ciphertext.subarray(input.ciphertext.length - 16);
    const decipher = createDecipheriv(aeadAlgorithm(aeadId), schedule.key, schedule.baseNonce);
    decipher.setAAD(input.aad);
    decipher.setAuthTag(tag);
    return concat(decipher.update(input.ciphertext.subarray(0, input.ciphertext.length - 16)), decipher.final());
  } finally {
    dh.fill(0);
    sharedSecret.fill(0);
    schedule.key.fill(0);
    schedule.baseNonce.fill(0);
    schedule.exporterSecret.fill(0);
  }
}

/** Exposed for the RFC 9180 known-answer test only. */
export function hpkeKeyScheduleForTest(aeadId: HpkeAeadId, recipientPublicKey: Uint8Array, info: Uint8Array, ikmE: Uint8Array) {
  const ecdh = createECDH('prime256v1');
  const skE = hpkeDeriveP256PrivateKey(ikmE);
  ecdh.setPrivateKey(skE);
  const encapsulated = new Uint8Array(ecdh.getPublicKey(undefined, 'uncompressed'));
  const dh = ecdh.computeSecret(recipientPublicKey);
  const sharedSecret = extractAndExpand(dh, concat(encapsulated, recipientPublicKey));
  return { skE, enc: encapsulated, sharedSecret, ...keyScheduleBase(aeadId, sharedSecret, info) };
}

// ---------------------------------------------------------------------------------------------------------------
// Timelock receipt
// ---------------------------------------------------------------------------------------------------------------

/** dstack derivation path of the HMAC key that signs timelock receipts. Never persisted outside the TEE. */
export const TIMELOCK_RECEIPT_KEY_PATH = 'openkey/export/timelock-receipt/v1';
export const EXPORT_TIMELOCK_MS = 24 * 60 * 60 * 1000;

export type TimelockReceipt = {
  v: 1;
  exportId: string;
  userId: string;
  keyId: string;
  assetType: 'ETHEREUM';
  keyAddress: string;
  requestedAt: string;
  initialAlertSentAt: string;
  initialAlertMessageId: string;
  unlockAt: string;
  claimExpiresAt: string;
  requestFactors: [string, string];
};

/** Canonical JSON: fixed key order, so the same receipt always serializes to the same bytes. */
export function canonicalTimelockReceipt(receipt: TimelockReceipt): string {
  return JSON.stringify({
    v: 1,
    exportId: receipt.exportId,
    userId: receipt.userId,
    keyId: receipt.keyId,
    assetType: receipt.assetType,
    keyAddress: receipt.keyAddress,
    requestedAt: receipt.requestedAt,
    initialAlertSentAt: receipt.initialAlertSentAt,
    initialAlertMessageId: receipt.initialAlertMessageId,
    unlockAt: receipt.unlockAt,
    claimExpiresAt: receipt.claimExpiresAt,
    requestFactors: [receipt.requestFactors[0], receipt.requestFactors[1]],
  });
}

export function macTimelockReceipt(receiptKey: Uint8Array, payload: string): string {
  return createHmac('sha256', receiptKey).update(`openkey-export-timelock-receipt-v1\0${payload}`, 'utf8').digest('hex');
}

/** Constant-time MAC check. False for any malformed MAC. */
export function verifyTimelockReceiptMac(receiptKey: Uint8Array, payload: string, mac: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(mac)) return false;
  const expected = Buffer.from(macTimelockReceipt(receiptKey, payload), 'hex');
  return timingSafeEqual(expected, Buffer.from(mac, 'hex'));
}

// ---------------------------------------------------------------------------------------------------------------
// Ethereum export envelope
// ---------------------------------------------------------------------------------------------------------------

export const EXPORT_HPKE_INFO = 'openkey-key-export-v1';

export class KeyCustodyMismatchError extends Error {
  readonly code = 'key_custody_mismatch';
}

const HEX_VALUE: Record<number, number> = {};
for (let i = 0; i < 10; i++) HEX_VALUE[0x30 + i] = i;
for (let i = 0; i < 6; i++) {
  HEX_VALUE[0x61 + i] = 10 + i;
  HEX_VALUE[0x41 + i] = 10 + i;
}

/** Checks the ASCII `0x` + 64 hex digits form and decodes it into `out` (32 bytes), without any string. */
function decodeAsciiPrivateKey(ascii: Uint8Array, out: Uint8Array): boolean {
  if (ascii.length !== 66 || ascii[0] !== 0x30 || (ascii[1] !== 0x78 && ascii[1] !== 0x58)) return false;
  for (let i = 0; i < 32; i++) {
    const high = HEX_VALUE[ascii[2 + i * 2]!];
    const low = HEX_VALUE[ascii[3 + i * 2]!];
    if (high === undefined || low === undefined) return false;
    out[i] = (high << 4) | low;
  }
  return true;
}

/** The lowercase hex address (with 0x) of a raw secp256k1 private key. The address is public. */
function addressFromPrivateKeyBytes(privateKey: Uint8Array): string {
  const publicKey = secp256k1.getPublicKey(privateKey, false);
  try {
    const hash = keccak256(publicKey.subarray(1), 'bytes');
    return `0x${Buffer.from(hash.subarray(12)).toString('hex')}`;
  } finally {
    publicKey.fill(0);
  }
}

export type EthereumExportInput = {
  sealedBlob: string;
  /** Zeroed by this function. */
  sealingKey: Uint8Array;
  expectedAddress: string;
  exportId: string;
  userId: string;
  keyId: string;
  exportedAt: string;
  recipientPublicKey: Uint8Array;
};

export type EthereumExportEnvelope = {
  suite: 'HPKE-Base-P256-SHA256-AES256GCM';
  enc: string;
  ciphertext: string;
  info: string;
  aad: string;
};

/** Canonical AAD the browser must pass to its HPKE open. Public metadata only. */
export function exportEnvelopeAad(input: { exportId: string; userId: string; keyId: string; address: string }): string {
  return JSON.stringify({ v: 1, exportId: input.exportId, userId: input.userId, keyId: input.keyId, address: input.address });
}

/** Test hook: every secret buffer the last envelope build used, captured after zeroing. */
export const exportZeroingProbe: { last: Uint8Array[] | null; enabled: boolean } = { last: null, enabled: false };

/**
 * Opens the sealed key, checks it derives `expectedAddress`, and HPKE-encrypts the export JSON to the recipient.
 * Throws `KeyCustodyMismatchError` when the key does not match; never returns or logs the plaintext.
 */
export function buildEthereumExportEnvelope(input: EthereumExportInput): EthereumExportEnvelope {
  let decrypted: Uint8Array | null = null;
  const rawKey = new Uint8Array(32);
  let payload: Uint8Array | null = null;
  try {
    decrypted = unsealToBytes(input.sealedBlob, input.sealingKey);
    if (!decodeAsciiPrivateKey(decrypted, rawKey)) throw new KeyCustodyMismatchError('sealed key has an unexpected form');
    if (addressFromPrivateKeyBytes(rawKey) !== input.expectedAddress.toLowerCase()) {
      throw new KeyCustodyMismatchError('sealed key does not derive the recorded address');
    }
    // The JSON is spliced as bytes: every field but the key is public and JSON-safe (validated ids, ISO time,
    // 0x address), and the key goes in as its validated ASCII bytes, never as a JS string.
    const head = enc.encode(
      `{"version":1,"assetType":"ethereum_secp256k1","keyId":${JSON.stringify(input.keyId)},"address":${JSON.stringify(input.expectedAddress)},"privateKeyHex":"0x`,
    );
    const tail = enc.encode(`","exportedAt":${JSON.stringify(input.exportedAt)}}`);
    payload = new Uint8Array(head.length + 64 + tail.length);
    payload.set(head, 0);
    payload.set(decrypted.subarray(2, 66), head.length);
    for (let i = head.length; i < head.length + 64; i++) payload[i] = payload[i]! | 0x20; // lowercase hex
    payload.set(tail, head.length + 64);
    const aad = exportEnvelopeAad({ exportId: input.exportId, userId: input.userId, keyId: input.keyId, address: input.expectedAddress });
    const sealed = hpkeSealBase({
      recipientPublicKey: input.recipientPublicKey,
      info: enc.encode(EXPORT_HPKE_INFO),
      aad: enc.encode(aad),
      plaintext: payload,
    });
    return {
      suite: 'HPKE-Base-P256-SHA256-AES256GCM',
      enc: Buffer.from(sealed.enc).toString('base64url'),
      ciphertext: Buffer.from(sealed.ciphertext).toString('base64url'),
      info: EXPORT_HPKE_INFO,
      aad,
    };
  } finally {
    input.sealingKey.fill(0);
    decrypted?.fill(0);
    rawKey.fill(0);
    payload?.fill(0);
    if (exportZeroingProbe.enabled) {
      exportZeroingProbe.last = [input.sealingKey, rawKey, ...(decrypted ? [decrypted] : []), ...(payload ? [payload] : [])];
    }
  }
}
