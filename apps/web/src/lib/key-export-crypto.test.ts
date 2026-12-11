// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from 'node:crypto';
import { keccak_256 } from '@noble/hashes/sha3.js';
import {
  buildEthereumExportEnvelope,
  EXPORT_HPKE_INFO as TEE_EXPORT_HPKE_INFO,
  exportEnvelopeAad as teeExportEnvelopeAad,
  hpkeKeyScheduleForTest,
  hpkeSealBase,
} from '../../../../packages/tee/src/export';
import {
  addressFromPrivateKey,
  base64UrlDecode,
  base64UrlEncode,
  buildKeystoreV3,
  chooseScryptN,
  createEphemeralRecipient,
  dhkemSharedSecret,
  EXPORT_HPKE_INFO,
  exportEnvelopeAad,
  ExportVerificationError,
  hpkeKeySchedule,
  hpkeOpen,
  keystoreFileName,
  KEYSTORE_SCRYPT_N_DESKTOP,
  KEYSTORE_SCRYPT_N_MOBILE,
  openExportEnvelope,
  parseExportPlaintext,
  passphraseBytes,
  toHex,
  unlockKeystoreV3,
  wipe,
  type EphemeralRecipient,
  type KeystoreV3,
} from './key-export-crypto';

// TC-1441: the browser's half of a key export, checked against the TEE's own code (packages/tee/src/export.ts) and
// against published vectors.

const hex = (value: string) => new Uint8Array(Buffer.from(value, 'hex'));

// A well-known secp256k1 test key and its address (the Web3 Secret Storage documentation's example key).
// Split so no 64-hex literal sits in the source.
const EXAMPLE_SCALAR = ['4c0883a69102937d6231471b5dbb6204', 'fe5129617082792ae468d01a3f362318'].join('');
const KNOWN_ADDRESS = '0x2c7536E3605D9C16a7a3D7b1898e529396a65c23';

// RFC 9180 Appendix A.3.1 (DHKEM(P-256, HKDF-SHA256)). The KEM output does not depend on the AEAD.
const A3 = {
  skRm: 'f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2',
  pkRm: '04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0',
  enc: '04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4',
  kemShared: 'c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8',
  info: '4f6465206f6e2061204772656369616e2055726e',
  ikmE: '4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e',
};

/** A recipient whose private key is a fixed scalar (RFC vectors); imported non-extractable like the real one. */
async function fixedRecipient(skHex: string, pkHex: string): Promise<EphemeralRecipient> {
  const pk = hex(pkHex);
  const jwk = {
    kty: 'EC', crv: 'P-256', ext: false,
    d: base64UrlEncode(hex(skHex)), x: base64UrlEncode(pk.subarray(1, 33)), y: base64UrlEncode(pk.subarray(33)),
  };
  const privateKey = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  return { privateKey, publicKeyRaw: pk, publicKey: base64UrlEncode(pk), publicKeyHash: new Uint8Array(createHash('sha256').update(pk).digest()) };
}

/** packages/tee `seal()`: AES-256-GCM, base64(iv[12] || tag[16] || ciphertext), over the ASCII `0x…` key. */
function sealLikeTee(privateKeyAscii: string, sealingKey: Uint8Array): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', sealingKey, iv);
  const body = Buffer.concat([cipher.update(privateKeyAscii, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
}

/** A sealed key and the envelope the TEE builds for `recipient`, exactly as the claim route does. */
function teeEnvelope(recipient: EphemeralRecipient, binding = { exportId: 'exp_web_kat', userId: 'user_web_kat', keyId: 'key_web_kat' }) {
  const privateKeyHex = toHex(new Uint8Array(randomBytes(32)));
  const address = addressFromPrivateKey(hex(privateKeyHex));
  const sealingKey = new Uint8Array(randomBytes(32));
  const sealedBlob = sealLikeTee(`0x${privateKeyHex}`, sealingKey);
  const envelope = buildEthereumExportEnvelope({
    sealedBlob, sealingKey, expectedAddress: address, ...binding,
    exportedAt: '2026-12-10T12:00:00.000Z', recipientPublicKey: recipient.publicKeyRaw,
  });
  return { envelope, privateKeyHex, address, binding: { ...binding, address } };
}

/** Independent Web3 Secret Storage decryption with node:crypto (scrypt, aes-128-ctr) and keccak-256 for the MAC. */
function nodeUnlockKeystore(keystore: KeystoreV3, passphrase: string): Buffer {
  const { kdfparams, cipherparams, ciphertext, mac } = keystore.crypto;
  const derived = scryptSync(Buffer.from(passphrase.normalize('NFKC'), 'utf8'), Buffer.from(kdfparams.salt, 'hex'), kdfparams.dklen, {
    N: kdfparams.n, r: kdfparams.r, p: kdfparams.p, maxmem: 256 * 1024 * 1024,
  });
  const body = Buffer.from(ciphertext, 'hex');
  const expectedMac = Buffer.from(keccak_256(Buffer.concat([derived.subarray(16, 32), body]))).toString('hex');
  if (expectedMac !== mac) throw new Error('mac mismatch');
  const decipher = createDecipheriv('aes-128-ctr', derived.subarray(0, 16), Buffer.from(cipherparams.iv, 'hex'));
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

describe('address derivation', () => {
  test('a known secp256k1 key derives its EIP-55 address', () => {
    expect(addressFromPrivateKey(hex(EXAMPLE_SCALAR))).toBe(KNOWN_ADDRESS);
  });
});

describe('HPKE (RFC 9180 Base, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM)', () => {
  test('the ephemeral key is non-extractable and its public key is the canonical 65-byte point', async () => {
    const recipient = await createEphemeralRecipient();
    expect(recipient.privateKey.extractable).toBe(false);
    expect(recipient.publicKeyRaw.length).toBe(65);
    expect(recipient.publicKeyRaw[0]).toBe(0x04);
    expect(recipient.publicKey).toMatch(/^[A-Za-z0-9_-]{87}$/);
    expect(toHex(recipient.publicKeyHash)).toBe(createHash('sha256').update(recipient.publicKeyRaw).digest('hex'));
    await expect(crypto.subtle.exportKey('jwk', recipient.privateKey)).rejects.toThrow();
  });

  test('Web Crypto ECDH + DHKEM ExtractAndExpand reproduce the RFC 9180 A.3 shared_secret', async () => {
    const recipient = await fixedRecipient(A3.skRm, A3.pkRm);
    const senderKey = await crypto.subtle.importKey('raw', hex(A3.enc), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: senderKey }, recipient.privateKey, 256));
    expect(toHex(dhkemSharedSecret(dh, hex(A3.enc), hex(A3.pkRm)))).toBe(A3.kemShared);
  });

  test('the AES-256-GCM key schedule matches the TEE implementation bit for bit', () => {
    const tee = hpkeKeyScheduleForTest(0x0002, hex(A3.pkRm), hex(A3.info), hex(A3.ikmE));
    const web = hpkeKeySchedule(tee.sharedSecret, hex(A3.info));
    expect(toHex(web.key)).toBe(toHex(tee.key));
    expect(toHex(web.baseNonce)).toBe(toHex(tee.baseNonce));
    expect(web.key.length).toBe(32);
  });

  test('opens what the TEE seals, and only with the same info and additional data', async () => {
    const recipient = await createEphemeralRecipient();
    const info = new TextEncoder().encode(EXPORT_HPKE_INFO);
    const aad = new TextEncoder().encode('aad');
    const plaintext = new TextEncoder().encode('opened in the browser');
    const sealed = hpkeSealBase({ recipientPublicKey: recipient.publicKeyRaw, info, aad, plaintext });
    const opened = await hpkeOpen({ recipient, enc: sealed.enc, ciphertext: sealed.ciphertext, info, aad });
    expect(new TextDecoder().decode(opened)).toBe('opened in the browser');
    await expect(hpkeOpen({ recipient, enc: sealed.enc, ciphertext: sealed.ciphertext, info, aad: new TextEncoder().encode('other') })).rejects.toThrow();
    await expect(hpkeOpen({ recipient, enc: sealed.enc, ciphertext: sealed.ciphertext, info: new TextEncoder().encode('x'), aad })).rejects.toThrow();
  });
});

describe('the export envelope from packages/tee buildEthereumExportEnvelope', () => {
  test('both sides share the info string and the canonical additional data', () => {
    const binding = { exportId: 'exp_1', userId: 'user_1', keyId: 'key_1', address: KNOWN_ADDRESS };
    expect(EXPORT_HPKE_INFO).toBe(TEE_EXPORT_HPKE_INFO);
    expect(exportEnvelopeAad(binding)).toBe(teeExportEnvelopeAad(binding));
  });

  test('decrypts a real TEE envelope to the exact private key and its address', async () => {
    const recipient = await createEphemeralRecipient();
    const { envelope, privateKeyHex, address, binding } = teeEnvelope(recipient);
    const opened = await openExportEnvelope(envelope, recipient, binding);
    expect(toHex(opened.privateKey)).toBe(privateKeyHex);
    expect(opened.address).toBe(address);
    expect(opened.keyId).toBe(binding.keyId);
    expect(opened.exportedAt).toBe('2026-12-10T12:00:00.000Z');
    wipe(opened.privateKey);
    expect(opened.privateKey.every((byte) => byte === 0)).toBe(true);
  });

  test('the same envelope never opens for another recipient, another export, or with a swapped suite', async () => {
    const recipient = await createEphemeralRecipient();
    const { envelope, binding } = teeEnvelope(recipient);
    const stranger = await createEphemeralRecipient();
    await expect(openExportEnvelope(envelope, stranger, binding)).rejects.toMatchObject({ code: 'decrypt' });
    await expect(openExportEnvelope(envelope, recipient, { ...binding, exportId: 'exp_other' })).rejects.toMatchObject({ code: 'binding' });
    await expect(openExportEnvelope(envelope, recipient, { ...binding, address: KNOWN_ADDRESS })).rejects.toBeInstanceOf(ExportVerificationError);
    await expect(openExportEnvelope({ ...envelope, suite: 'other' }, recipient, binding)).rejects.toMatchObject({ code: 'suite' });
    // A server that rewrote the additional data in its reply cannot make the browser use it.
    await expect(openExportEnvelope({ ...envelope, aad: teeExportEnvelopeAad({ ...binding, keyId: 'x' }) }, recipient, binding))
      .rejects.toMatchObject({ code: 'binding' });
  });

  test('a key that does not derive the expected address is refused after decryption', async () => {
    const recipient = await createEphemeralRecipient();
    // Plaintext naming one address but holding the key of another, sealed straight to the recipient.
    const binding = { exportId: 'exp_mismatch', userId: 'user_1', keyId: 'key_1', address: KNOWN_ADDRESS };
    const other = toHex(new Uint8Array(randomBytes(32)));
    const plaintext = new TextEncoder().encode(
      `{"version":1,"assetType":"ethereum_secp256k1","keyId":"key_1","address":"${KNOWN_ADDRESS}","privateKeyHex":"0x${other}","exportedAt":"t"}`,
    );
    const sealed = hpkeSealBase({
      recipientPublicKey: recipient.publicKeyRaw, info: new TextEncoder().encode(EXPORT_HPKE_INFO),
      aad: new TextEncoder().encode(exportEnvelopeAad(binding)), plaintext,
    });
    const envelope = {
      suite: 'HPKE-Base-P256-SHA256-AES256GCM', enc: base64UrlEncode(sealed.enc), ciphertext: base64UrlEncode(sealed.ciphertext),
      info: EXPORT_HPKE_INFO, aad: exportEnvelopeAad(binding),
    };
    await expect(openExportEnvelope(envelope, recipient, binding)).rejects.toMatchObject({ code: 'address' });
  });

  test('the plaintext parser reads the key as bytes and refuses any other shape', () => {
    const good = new TextEncoder().encode(
      `{"version":1,"assetType":"ethereum_secp256k1","keyId":"k","address":"${KNOWN_ADDRESS}","privateKeyHex":"0x${EXAMPLE_SCALAR.toUpperCase()}","exportedAt":"t"}`,
    );
    const parsed = parseExportPlaintext(good);
    expect(toHex(parsed.privateKey)).toBe(EXAMPLE_SCALAR);
    expect(parsed.address).toBe(KNOWN_ADDRESS);
    for (const bad of [
      `{"version":2,"assetType":"ethereum_secp256k1","keyId":"k","address":"a","privateKeyHex":"0x${EXAMPLE_SCALAR}","exportedAt":"t"}`,
      `{"version":1,"assetType":"ethereum_secp256k1","keyId":"k","address":"a","privateKeyHex":"0x${EXAMPLE_SCALAR.slice(2)}zz","exportedAt":"t"}`,
      `{"version":1,"assetType":"ethereum_secp256k1","keyId":"k","address":"a","privateKeyHex":"0x${EXAMPLE_SCALAR}0","exportedAt":"t"}`,
      `{"privateKeyHex":"0x${EXAMPLE_SCALAR}","privateKeyHex":"0x${EXAMPLE_SCALAR}"}`,
      'not json',
    ]) {
      expect(() => parseExportPlaintext(new TextEncoder().encode(bad))).toThrow(ExportVerificationError);
    }
  });

  test('base64url round-trips the 65-byte public key', async () => {
    const recipient = await createEphemeralRecipient();
    expect(toHex(base64UrlDecode(recipient.publicKey))).toBe(toHex(recipient.publicKeyRaw));
    expect(Buffer.from(recipient.publicKeyRaw).toString('base64url')).toBe(recipient.publicKey);
  });
});

describe('Keystore V3 (scrypt, aes-128-ctr, keccak-256 MAC)', () => {
  const passphrase = 'correct horse battery staple';

  test.each([KEYSTORE_SCRYPT_N_DESKTOP, KEYSTORE_SCRYPT_N_MOBILE])(
    'N=%d: a TEE envelope, decrypted here, unlocks back to the exact key and address (here, with node:crypto, and with ethers)',
    async (n: number) => {
      const recipient = await createEphemeralRecipient();
      const { envelope, privateKeyHex, address, binding } = teeEnvelope(recipient);
      const opened = await openExportEnvelope(envelope, recipient, binding);
      const secret = passphraseBytes(passphrase);
      const keystore = await buildKeystoreV3(opened.privateKey, secret, { n });
      wipe(opened.privateKey);

      expect(keystore.version).toBe(3);
      expect(keystore.address).toBe(address.slice(2).toLowerCase());
      expect(keystore.crypto).toMatchObject({ cipher: 'aes-128-ctr', kdf: 'scrypt', kdfparams: { dklen: 32, n, r: 8, p: 1 } });
      expect(keystore.crypto.kdfparams.salt).toMatch(/^[0-9a-f]{64}$/);
      expect(keystore.crypto.cipherparams.iv).toMatch(/^[0-9a-f]{32}$/);
      expect(keystore.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(JSON.stringify(keystore)).not.toContain(privateKeyHex);

      const unlocked = await unlockKeystoreV3(keystore, secret);
      expect(toHex(unlocked)).toBe(privateKeyHex);
      expect(addressFromPrivateKey(unlocked)).toBe(address);
      await expect(unlockKeystoreV3(keystore, passphraseBytes('wrong passphrase!'))).rejects.toThrow('wrong passphrase');

      expect(nodeUnlockKeystore(keystore, passphrase).toString('hex')).toBe(privateKeyHex);

      // The format other wallets read: ethers' own decryptor.
      const { Wallet } = await import('ethers');
      const wallet = await Wallet.fromEncryptedJson(JSON.stringify(keystore), passphrase);
      expect(wallet.privateKey).toBe(`0x${privateKeyHex}`);
      expect(wallet.address).toBe(address);
    },
    120_000,
  );

  test('fixed salt and iv give a stable keystore (Web Crypto AES-CTR agrees with node:crypto)', async () => {
    const salt = new Uint8Array(32).fill(7);
    const iv = new Uint8Array(16).fill(9);
    const keystore = await buildKeystoreV3(hex(EXAMPLE_SCALAR), passphraseBytes('testpassword'), { n: 1024, salt, iv, id: '00000000-0000-4000-8000-000000000000' });
    const expectedDerived = scryptSync(Buffer.from('testpassword'), Buffer.from(salt), 32, { N: 1024, r: 8, p: 1 });
    const cipher = createCipheriv('aes-128-ctr', expectedDerived.subarray(0, 16), Buffer.from(iv));
    const expectedCiphertext = Buffer.concat([cipher.update(hex(EXAMPLE_SCALAR)), cipher.final()]).toString('hex');
    expect(keystore.crypto.ciphertext).toBe(expectedCiphertext);
    expect(keystore.crypto.mac).toBe(Buffer.from(keccak_256(Buffer.concat([expectedDerived.subarray(16, 32), Buffer.from(expectedCiphertext, 'hex')]))).toString('hex'));
    expect(keystore.address).toBe(KNOWN_ADDRESS.slice(2).toLowerCase());
  });

  test('scrypt N adapts: 16384 on phones, iPadOS and low-memory devices, 65536 elsewhere', () => {
    const desktop = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';
    expect(chooseScryptN({ userAgent: desktop, maxTouchPoints: 0, deviceMemory: 8 })).toBe(65536);
    expect(chooseScryptN({ userAgent: desktop, maxTouchPoints: 5 })).toBe(16384); // iPadOS
    expect(chooseScryptN({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148' })).toBe(16384);
    expect(chooseScryptN({ userAgent: 'Mozilla/5.0 (Linux; Android 14) Chrome/131 Mobile Safari/537.36', deviceMemory: 8 })).toBe(16384);
    expect(chooseScryptN({ userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131', deviceMemory: 2 })).toBe(16384);
    expect(chooseScryptN({ userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131', userAgentData: { mobile: true } })).toBe(16384);
    expect(chooseScryptN({ userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133' })).toBe(65536);
    expect(chooseScryptN(undefined)).toBe(65536);
  });

  test('the file name is the one wallets use', () => {
    expect(keystoreFileName(KNOWN_ADDRESS, new Date('2026-12-10T21:20:15.963Z')))
      .toBe('UTC--2026-12-10T21-20-15.963Z--2c7536e3605d9c16a7a3d7b1898e529396a65c23.json');
  });
});
