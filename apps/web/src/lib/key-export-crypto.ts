// TC-1441: the browser half of a key export.
//
// 1. An ephemeral P-256 key pair is made with Web Crypto, its private key non-extractable. Its raw 65-byte public key
//    goes to the API, and the passkey challenge of the claim is bound to sha256 of exactly those bytes.
// 2. The API (inside the TEE) returns the key encrypted with RFC 9180 HPKE, Base mode, DHKEM(P-256, HKDF-SHA256),
//    HKDF-SHA256, AES-256-GCM (packages/tee/src/export.ts). It is opened here, in memory: the Diffie-Hellman runs in
//    Web Crypto against the non-extractable key, the key schedule in HKDF-SHA256, the AEAD in Web Crypto AES-GCM,
//    with the additional data rebuilt here from what this page already knows.
// 3. The private key is read out of the decrypted JSON as bytes, never as a string, and must derive the address the
//    page expects before anything is shown or saved.
// 4. The default way to keep it is an Ethereum Keystore V3 file: scrypt (N = 65536, or 16384 on phones and devices
//    with little memory), AES-128-CTR (Web Crypto) and a keccak-256 MAC, built in a Web Worker
//    (key-export-keystore.worker.ts) so the page stays responsive.
// Every buffer that held secret bytes is zeroed when it is no longer needed.
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';

export const EXPORT_HPKE_INFO = 'openkey-key-export-v1';
export const EXPORT_HPKE_SUITE = 'HPKE-Base-P256-SHA256-AES256GCM';

const KEM_ID = 0x0010; // DHKEM(P-256, HKDF-SHA256)
const KDF_ID = 0x0001; // HKDF-SHA256
const AEAD_ID = 0x0002; // AES-256-GCM
const N_SECRET = 32;
const N_KEY = 32;
const N_NONCE = 12;
const N_ENC = 65;

const encoder = new TextEncoder();

// ---------------------------------------------------------------------------------------------------------------
// Bytes
// ---------------------------------------------------------------------------------------------------------------

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

const i2osp2 = (value: number) => Uint8Array.of((value >> 8) & 0xff, value & 0xff);

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error('not base64url');
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

const HEX = '0123456789abcdef';

/** Lowercase hex of public bytes (addresses, ciphertexts, salts). Never call it on a private key except to reveal it. */
export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) out += HEX[byte >> 4]! + HEX[byte & 0x0f]!;
  return out;
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new Error('not hex');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * The same bytes, typed for Web Crypto (`BufferSource` wants an `ArrayBuffer`-backed view). No copy is made, so a
 * secret passed through here is still wiped by wiping the original.
 */
const bs = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => bytes as Uint8Array<ArrayBuffer>;

/** Overwrites every given buffer with zeros. */
export function wipe(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buffer of buffers) buffer?.fill(0);
}

// ---------------------------------------------------------------------------------------------------------------
// The ephemeral recipient key
// ---------------------------------------------------------------------------------------------------------------

export interface EphemeralRecipient {
  /** Non-extractable: it can only run ECDH inside Web Crypto. */
  privateKey: CryptoKey;
  /** The canonical 65-byte uncompressed point `0x04 || X || Y`. */
  publicKeyRaw: Uint8Array;
  /** The same bytes, base64url (87 characters), as the API takes them. */
  publicKey: string;
  /** sha256 of the 65 raw bytes: what the claim's passkey challenge is bound to. */
  publicKeyHash: Uint8Array;
}

export async function createEphemeralRecipient(subtle: SubtleCrypto = crypto.subtle): Promise<EphemeralRecipient> {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']) as CryptoKeyPair;
  const publicKeyRaw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  if (publicKeyRaw.length !== N_ENC || publicKeyRaw[0] !== 0x04) throw new Error('unexpected P-256 public key form');
  return {
    privateKey: pair.privateKey,
    publicKeyRaw,
    publicKey: base64UrlEncode(publicKeyRaw),
    publicKeyHash: sha256(publicKeyRaw),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 9180 HPKE, Base mode, single-shot open (sequence number 0)
// ---------------------------------------------------------------------------------------------------------------

const HPKE_V1 = encoder.encode('HPKE-v1');
const KEM_SUITE_ID = concatBytes(encoder.encode('KEM'), i2osp2(KEM_ID));
const HPKE_SUITE_ID = concatBytes(encoder.encode('HPKE'), i2osp2(KEM_ID), i2osp2(KDF_ID), i2osp2(AEAD_ID));

function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  return hmac(sha256, salt.length === 0 ? new Uint8Array(32) : salt, ikm);
}

function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let previous: Uint8Array = new Uint8Array(0);
  let offset = 0;
  for (let counter = 1; offset < length; counter++) {
    const input = concatBytes(previous, info, Uint8Array.of(counter));
    const next = hmac(sha256, prk, input);
    wipe(previous, input);
    previous = next;
    out.set(previous.subarray(0, Math.min(previous.length, length - offset)), offset);
    offset += previous.length;
  }
  wipe(previous);
  return out;
}

function labeledExtract(suiteId: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
  const labeled = concatBytes(HPKE_V1, suiteId, encoder.encode(label), ikm);
  try {
    return hkdfExtract(salt, labeled);
  } finally {
    wipe(labeled);
  }
}

function labeledExpand(suiteId: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, length: number): Uint8Array {
  return hkdfExpand(prk, concatBytes(i2osp2(length), HPKE_V1, suiteId, encoder.encode(label), info), length);
}

/** The RFC 9180 key schedule (Base mode) from a KEM shared secret. Exposed for the known-answer test. */
export function hpkeKeySchedule(sharedSecret: Uint8Array, info: Uint8Array): { key: Uint8Array; baseNonce: Uint8Array } {
  const empty = new Uint8Array(0);
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, empty, 'psk_id_hash', empty);
  const infoHash = labeledExtract(HPKE_SUITE_ID, empty, 'info_hash', info);
  const context = concatBytes(Uint8Array.of(0x00), pskIdHash, infoHash);
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, 'secret', empty);
  try {
    return {
      key: labeledExpand(HPKE_SUITE_ID, secret, 'key', context, N_KEY),
      baseNonce: labeledExpand(HPKE_SUITE_ID, secret, 'base_nonce', context, N_NONCE),
    };
  } finally {
    wipe(secret);
  }
}

/** DHKEM ExtractAndExpand: the KEM shared secret from the DH output and `enc || pkR`. */
export function dhkemSharedSecret(dh: Uint8Array, enc: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array {
  const eaePrk = labeledExtract(KEM_SUITE_ID, new Uint8Array(0), 'eae_prk', dh);
  try {
    return labeledExpand(KEM_SUITE_ID, eaePrk, 'shared_secret', concatBytes(enc, recipientPublicKey), N_SECRET);
  } finally {
    wipe(eaePrk);
  }
}

/** Opens a single-shot HPKE Base-mode ciphertext to `recipient`. Returns plaintext bytes the caller must wipe. */
export async function hpkeOpen(input: {
  recipient: EphemeralRecipient;
  enc: Uint8Array;
  ciphertext: Uint8Array;
  info: Uint8Array;
  aad: Uint8Array;
  subtle?: SubtleCrypto;
}): Promise<Uint8Array> {
  const subtle = input.subtle ?? crypto.subtle;
  if (input.enc.length !== N_ENC || input.enc[0] !== 0x04) throw new Error('enc is not an uncompressed P-256 point');
  const senderKey = await subtle.importKey('raw', bs(input.enc), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const dh = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: senderKey }, input.recipient.privateKey, 256));
  let sharedSecret: Uint8Array | null = null;
  let schedule: { key: Uint8Array; baseNonce: Uint8Array } | null = null;
  try {
    sharedSecret = dhkemSharedSecret(dh, input.enc, input.recipient.publicKeyRaw);
    schedule = hpkeKeySchedule(sharedSecret, input.info);
    const aeadKey = await subtle.importKey('raw', bs(schedule.key), { name: 'AES-GCM' }, false, ['decrypt']);
    const plaintext = await subtle.decrypt(
      { name: 'AES-GCM', iv: bs(schedule.baseNonce), additionalData: bs(input.aad), tagLength: 128 }, aeadKey, bs(input.ciphertext),
    );
    return new Uint8Array(plaintext);
  } finally {
    wipe(dh, sharedSecret, schedule?.key, schedule?.baseNonce);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The export envelope
// ---------------------------------------------------------------------------------------------------------------

export interface ExportEnvelopeInput {
  suite: string;
  enc: string;
  ciphertext: string;
  info: string;
  aad: string;
}

export interface ExportBinding {
  exportId: string;
  userId: string;
  keyId: string;
  /** The key's address as OpenKey records it (any case). */
  address: string;
}

export interface OpenedExport {
  /** The 32-byte secp256k1 private key. Wipe it with `wipe()` when done. */
  privateKey: Uint8Array;
  /** The EIP-55 address the key derives; equal (ignoring case) to the expected one. */
  address: string;
  keyId: string;
  exportedAt: string;
}

export class ExportVerificationError extends Error {
  constructor(readonly code: 'suite' | 'binding' | 'format' | 'address' | 'decrypt', message: string) {
    super(message);
    this.name = 'ExportVerificationError';
  }
}

/** The canonical additional data, byte-for-byte as packages/tee/src/export.ts `exportEnvelopeAad` writes it. */
export function exportEnvelopeAad(binding: ExportBinding): string {
  return JSON.stringify({ v: 1, exportId: binding.exportId, userId: binding.userId, keyId: binding.keyId, address: binding.address });
}

const KEY_MARKER = encoder.encode('"privateKeyHex":"0x');

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array, from = 0): number {
  outer: for (let i = from; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

function hexNibble(byte: number): number {
  if (byte >= 0x30 && byte <= 0x39) return byte - 0x30;
  if (byte >= 0x61 && byte <= 0x66) return byte - 0x61 + 10;
  if (byte >= 0x41 && byte <= 0x46) return byte - 0x41 + 10;
  return -1;
}

/**
 * Reads the export JSON without ever turning the key into a string: the 64 hex digits are decoded into 32 bytes, then
 * replaced by '0' in a copy, and only that masked copy is parsed for the public fields.
 */
export function parseExportPlaintext(plaintext: Uint8Array): { privateKey: Uint8Array; address: string; keyId: string; exportedAt: string } {
  const at = indexOfBytes(plaintext, KEY_MARKER);
  if (at < 0 || indexOfBytes(plaintext, KEY_MARKER, at + 1) >= 0) throw new ExportVerificationError('format', 'The export has an unexpected form.');
  const start = at + KEY_MARKER.length;
  if (start + 64 >= plaintext.length || plaintext[start + 64] !== 0x22) throw new ExportVerificationError('format', 'The export has an unexpected form.');
  const privateKey = new Uint8Array(32);
  let masked: Uint8Array | null = null;
  try {
    for (let i = 0; i < 32; i++) {
      const high = hexNibble(plaintext[start + i * 2]!);
      const low = hexNibble(plaintext[start + i * 2 + 1]!);
      if (high < 0 || low < 0) throw new ExportVerificationError('format', 'The export has an unexpected form.');
      privateKey[i] = (high << 4) | low;
    }
    masked = plaintext.slice();
    masked.fill(0x30, start, start + 64);
    const parsed = JSON.parse(new TextDecoder().decode(masked)) as Record<string, unknown>;
    if (parsed.version !== 1 || parsed.assetType !== 'ethereum_secp256k1' || parsed.privateKeyHex !== `0x${'0'.repeat(64)}`
      || typeof parsed.address !== 'string' || typeof parsed.keyId !== 'string' || typeof parsed.exportedAt !== 'string') {
      throw new ExportVerificationError('format', 'The export has an unexpected form.');
    }
    return { privateKey, address: parsed.address, keyId: parsed.keyId, exportedAt: parsed.exportedAt };
  } catch (error) {
    wipe(privateKey);
    if (error instanceof ExportVerificationError) throw error;
    throw new ExportVerificationError('format', 'The export has an unexpected form.');
  } finally {
    wipe(masked);
  }
}

/** EIP-55 checksummed form of a 20-byte address. */
export function checksumAddress(addressBytes: Uint8Array): string {
  const lower = toHex(addressBytes);
  const hash = keccak_256(encoder.encode(lower));
  let out = '0x';
  for (let i = 0; i < lower.length; i++) {
    const nibble = (hash[i >> 1]! >> (i % 2 === 0 ? 4 : 0)) & 0x0f;
    out += nibble >= 8 ? lower[i]!.toUpperCase() : lower[i]!;
  }
  return out;
}

/** The EIP-55 Ethereum address of a 32-byte secp256k1 private key. */
export function addressFromPrivateKey(privateKey: Uint8Array): string {
  const publicKey = secp256k1.getPublicKey(privateKey, false);
  try {
    return checksumAddress(keccak_256(publicKey.subarray(1)).subarray(12));
  } finally {
    wipe(publicKey);
  }
}

/**
 * Opens the claim's envelope and checks it end to end: the suite and info are the export's, the additional data is
 * rebuilt from `binding` (never taken from the reply), the key parses, and it derives `binding.address`. Any
 * mismatch throws and wipes what was decrypted.
 */
export async function openExportEnvelope(
  envelope: ExportEnvelopeInput, recipient: EphemeralRecipient, binding: ExportBinding, subtle?: SubtleCrypto,
): Promise<OpenedExport> {
  if (envelope.suite !== EXPORT_HPKE_SUITE || envelope.info !== EXPORT_HPKE_INFO) {
    throw new ExportVerificationError('suite', 'The export used an unexpected encryption suite.');
  }
  const aad = exportEnvelopeAad(binding);
  if (envelope.aad !== aad) throw new ExportVerificationError('binding', 'The export is not bound to this key and request.');
  let plaintext: Uint8Array | null = null;
  try {
    plaintext = await hpkeOpen({
      recipient, enc: base64UrlDecode(envelope.enc), ciphertext: base64UrlDecode(envelope.ciphertext),
      info: encoder.encode(EXPORT_HPKE_INFO), aad: encoder.encode(aad), subtle,
    });
  } catch (error) {
    if (error instanceof ExportVerificationError) throw error;
    throw new ExportVerificationError('decrypt', 'The export could not be decrypted in this browser.');
  }
  try {
    const parsed = parseExportPlaintext(plaintext);
    const derived = addressFromPrivateKey(parsed.privateKey);
    const expected = binding.address.toLowerCase();
    if (derived.toLowerCase() !== expected || parsed.address.toLowerCase() !== expected || parsed.keyId !== binding.keyId) {
      wipe(parsed.privateKey);
      throw new ExportVerificationError('address', 'The exported key does not match this key’s address.');
    }
    return { privateKey: parsed.privateKey, address: derived, keyId: parsed.keyId, exportedAt: parsed.exportedAt };
  } finally {
    wipe(plaintext);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Ethereum Keystore V3 (Web3 Secret Storage)
// ---------------------------------------------------------------------------------------------------------------

export const KEYSTORE_SCRYPT_N_DESKTOP = 65536;
export const KEYSTORE_SCRYPT_N_MOBILE = 16384;
export const KEYSTORE_SCRYPT_R = 8;
export const KEYSTORE_SCRYPT_P = 1;
export const MIN_PASSPHRASE_LENGTH = 12;

export interface KeystoreV3 {
  version: 3;
  id: string;
  address: string;
  crypto: {
    ciphertext: string;
    cipherparams: { iv: string };
    cipher: 'aes-128-ctr';
    kdf: 'scrypt';
    kdfparams: { dklen: 32; salt: string; n: number; r: number; p: number };
    mac: string;
  };
}

type DeviceHints = { userAgent?: string; maxTouchPoints?: number; deviceMemory?: number; userAgentData?: { mobile?: boolean } };

/** scrypt N for this device: 64 MiB of work memory on desktops, 16 MiB on phones, tablets and low-memory devices. */
export function chooseScryptN(device: DeviceHints | undefined = typeof navigator === 'undefined' ? undefined : navigator as DeviceHints): number {
  if (!device) return KEYSTORE_SCRYPT_N_DESKTOP;
  const ua = device.userAgent ?? '';
  const mobile = device.userAgentData?.mobile === true || /iPhone|iPad|iPod|Android|Mobile/i.test(ua)
    // iPadOS reports a desktop Safari user agent; touch points give it away.
    || (/Macintosh/.test(ua) && (device.maxTouchPoints ?? 0) > 1);
  if (mobile) return KEYSTORE_SCRYPT_N_MOBILE;
  if (typeof device.deviceMemory === 'number' && device.deviceMemory < 4) return KEYSTORE_SCRYPT_N_MOBILE;
  return KEYSTORE_SCRYPT_N_DESKTOP;
}

/** The passphrase as NFKC UTF-8 bytes, as Web3 Secret Storage wallets read it. Wipe the result when done. */
export function passphraseBytes(passphrase: string): Uint8Array {
  return encoder.encode(passphrase.normalize('NFKC'));
}

async function aes128Ctr(subtle: SubtleCrypto, key: Uint8Array, iv: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await subtle.importKey('raw', bs(key), { name: 'AES-CTR' }, false, ['encrypt']);
  return new Uint8Array(await subtle.encrypt({ name: 'AES-CTR', counter: bs(iv), length: 128 }, cryptoKey, bs(data)));
}

export interface KeystoreBuildOptions {
  n?: number;
  /** Fixed salt / iv / id for known-answer tests only. */
  salt?: Uint8Array;
  iv?: Uint8Array;
  id?: string;
  subtle?: SubtleCrypto;
  onProgress?: (fraction: number) => void;
}

function randomUuid(): string {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = toHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Encrypts a 32-byte private key into a Keystore V3 object. Neither input is kept; the caller wipes its own. */
export async function buildKeystoreV3(privateKey: Uint8Array, passphrase: Uint8Array, options: KeystoreBuildOptions = {}): Promise<KeystoreV3> {
  if (privateKey.length !== 32) throw new Error('private key must be 32 bytes');
  const subtle = options.subtle ?? crypto.subtle;
  const n = options.n ?? KEYSTORE_SCRYPT_N_DESKTOP;
  const salt = options.salt ?? crypto.getRandomValues(new Uint8Array(32));
  const iv = options.iv ?? crypto.getRandomValues(new Uint8Array(16));
  const derived = await scryptAsync(passphrase, salt, {
    N: n, r: KEYSTORE_SCRYPT_R, p: KEYSTORE_SCRYPT_P, dkLen: 32, onProgress: options.onProgress,
  });
  const encryptionKey = derived.slice(0, 16);
  let macInput: Uint8Array | null = null;
  try {
    const ciphertext = await aes128Ctr(subtle, encryptionKey, iv, privateKey);
    macInput = concatBytes(derived.subarray(16, 32), ciphertext);
    const address = addressFromPrivateKey(privateKey).slice(2).toLowerCase();
    return {
      version: 3,
      id: options.id ?? randomUuid(),
      address,
      crypto: {
        ciphertext: toHex(ciphertext),
        cipherparams: { iv: toHex(iv) },
        cipher: 'aes-128-ctr',
        kdf: 'scrypt',
        kdfparams: { dklen: 32, salt: toHex(salt), n, r: KEYSTORE_SCRYPT_R, p: KEYSTORE_SCRYPT_P },
        mac: toHex(keccak_256(macInput)),
      },
    };
  } finally {
    wipe(derived, encryptionKey, macInput);
  }
}

/** Decrypts a Keystore V3 (scrypt, aes-128-ctr) with the passphrase, checking its MAC. Wipe the result when done. */
export async function unlockKeystoreV3(keystore: KeystoreV3, passphrase: Uint8Array, subtle: SubtleCrypto = crypto.subtle): Promise<Uint8Array> {
  const { crypto: c } = keystore;
  if (keystore.version !== 3 || c.kdf !== 'scrypt' || c.cipher !== 'aes-128-ctr') throw new Error('unsupported keystore');
  const derived = await scryptAsync(passphrase, fromHex(c.kdfparams.salt), {
    N: c.kdfparams.n, r: c.kdfparams.r, p: c.kdfparams.p, dkLen: c.kdfparams.dklen,
  });
  const ciphertext = fromHex(c.ciphertext);
  const macInput = concatBytes(derived.subarray(16, 32), ciphertext);
  const encryptionKey = derived.slice(0, 16);
  try {
    if (toHex(keccak_256(macInput)) !== c.mac.toLowerCase()) throw new Error('wrong passphrase');
    // CTR decryption is the same operation as encryption.
    return await aes128Ctr(subtle, encryptionKey, fromHex(c.cipherparams.iv), ciphertext);
  } finally {
    wipe(derived, macInput, encryptionKey);
  }
}

/** `UTC--<ISO time with - for :>--<lowercase address>.json`, the file name wallets use. */
export function keystoreFileName(address: string, at = new Date()): string {
  return `UTC--${at.toISOString().replace(/:/g, '-')}--${address.replace(/^0x/i, '').toLowerCase()}.json`;
}

// ---------------------------------------------------------------------------------------------------------------
// Building the keystore off the main thread
// ---------------------------------------------------------------------------------------------------------------

export type KeystoreWorkerRequest = { privateKey: Uint8Array; passphrase: Uint8Array; n: number };
export type KeystoreWorkerMessage =
  | { type: 'progress'; fraction: number }
  | { type: 'done'; keystore: KeystoreV3 }
  | { type: 'error'; message: string };

/**
 * Builds the keystore in a dedicated worker. `privateKey` and `passphrase` are copied and the copies transferred
 * (so they leave this thread); the caller still owns, and wipes, its own buffers. Without Worker support the same
 * code runs here.
 */
export async function buildKeystoreInWorker(
  privateKey: Uint8Array, passphrase: Uint8Array, n: number, onProgress?: (fraction: number) => void,
): Promise<KeystoreV3> {
  let worker: Worker | null = null;
  try {
    worker = new Worker(new URL('./key-export-keystore.worker.ts', import.meta.url), { type: 'module' });
  } catch {
    worker = null;
  }
  if (!worker) return buildKeystoreV3(privateKey, passphrase, { n, onProgress });
  const request: KeystoreWorkerRequest = { privateKey: privateKey.slice(), passphrase: passphrase.slice(), n };
  const active = worker;
  return new Promise<KeystoreV3>((resolve, reject) => {
    active.onmessage = (event: MessageEvent<KeystoreWorkerMessage>) => {
      const message = event.data;
      if (message.type === 'progress') {
        onProgress?.(message.fraction);
        return;
      }
      active.terminate();
      if (message.type === 'done') resolve(message.keystore);
      else reject(new Error(message.message));
    };
    active.onerror = () => {
      active.terminate();
      reject(new Error('The keystore could not be built on this device.'));
    };
    active.postMessage(request, [request.privateKey.buffer, request.passphrase.buffer]);
  });
}
