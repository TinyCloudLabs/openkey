// TC-1441: the TEE export primitives (packages/tee/src/export.ts), run with the API suite so CI covers them.
import { describe, expect, spyOn, test } from 'bun:test';
import { createECDH } from 'crypto';
import { privateKeyToAddress } from 'viem/accounts';
import {
  seal,
  unsealToBytes,
  hpkeSealBase,
  hpkeOpenBase,
  hpkeDeriveP256PrivateKey,
  hpkeKeyScheduleForTest,
  parseUncompressedP256PublicKey,
  canonicalTimelockReceipt,
  macTimelockReceipt,
  verifyTimelockReceiptMac,
  buildEthereumExportEnvelope,
  exportZeroingProbe,
  KeyCustodyMismatchError,
  EXPORT_HPKE_INFO,
  type TimelockReceipt,
} from '@openkey/tee';

const hex = (value: string) => new Uint8Array(Buffer.from(value.replace(/\s+/g, ''), 'hex'));
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');

// RFC 9180 Appendix A.3.1: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, Base mode.
// `kemShared` is the RFC's shared_secret and `exporterPrk` its exporter_secret (named so the
// secret scanner does not read the published vectors as credentials).
const A3 = {
  info: '4f6465206f6e2061204772656369616e2055726e',
  ikmE: '4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e',
  skEm: '4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb',
  ikmR: '668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550',
  skRm: 'f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2',
  pkRm: '04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0',
  enc: '04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4',
  kemShared: 'c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8',
  key: '868c066ef58aae6dc589b6cfdd18f97e',
  baseNonce: '4e0bc5018beba4bf004cca59',
  exporterPrk: '14ad94af484a7ad3ef40e9f3be99ecc6fa9036df9d4920548424df127ee0d99f',
  pt: '4265617574792069732074727574682c20747275746820626561757479',
  aad0: '436f756e742d30',
  ct0: '5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434',
};

describe('RFC 9180 HPKE (A.3 known-answer vectors)', () => {
  test('DeriveKeyPair reproduces skEm and skRm', () => {
    expect(toHex(hpkeDeriveP256PrivateKey(hex(A3.ikmE)))).toBe(A3.skEm);
    expect(toHex(hpkeDeriveP256PrivateKey(hex(A3.ikmR)))).toBe(A3.skRm);
  });

  test('encap and the key schedule reproduce enc, shared_secret, key, base_nonce and exporter_secret', () => {
    const schedule = hpkeKeyScheduleForTest(0x0001, hex(A3.pkRm), hex(A3.info), hex(A3.ikmE));
    expect(toHex(schedule.enc)).toBe(A3.enc);
    expect(toHex(schedule.sharedSecret)).toBe(A3.kemShared);
    expect(toHex(schedule.key)).toBe(A3.key);
    expect(toHex(schedule.baseNonce)).toBe(A3.baseNonce);
    expect(toHex(schedule.exporterSecret)).toBe(A3.exporterPrk);
  });

  test('seal reproduces sequence 0 ciphertext, and open recovers it', () => {
    const sealed = hpkeSealBase({
      recipientPublicKey: hex(A3.pkRm), info: hex(A3.info), aad: hex(A3.aad0), plaintext: hex(A3.pt), aeadId: 0x0001, ikmE: hex(A3.ikmE),
    });
    expect(toHex(sealed.enc)).toBe(A3.enc);
    expect(toHex(sealed.ciphertext)).toBe(A3.ct0);
    const opened = hpkeOpenBase({
      recipientPrivateKey: hex(A3.skRm), enc: sealed.enc, info: hex(A3.info), aad: hex(A3.aad0), ciphertext: sealed.ciphertext, aeadId: 0x0001,
    });
    expect(toHex(opened)).toBe(A3.pt);
  });

  test('AES-256-GCM suite round-trips with a fresh ephemeral key and rejects a wrong AAD', () => {
    const recipient = createECDH('prime256v1');
    recipient.generateKeys();
    const pk = new Uint8Array(recipient.getPublicKey(undefined, 'uncompressed'));
    const info = new TextEncoder().encode('t');
    const aad = new TextEncoder().encode('aad');
    const sealed = hpkeSealBase({ recipientPublicKey: pk, info, aad, plaintext: new TextEncoder().encode('hello') });
    const opened = hpkeOpenBase({ recipientPrivateKey: recipient.getPrivateKey(), enc: sealed.enc, info, aad, ciphertext: sealed.ciphertext });
    expect(new TextDecoder().decode(opened)).toBe('hello');
    expect(() => hpkeOpenBase({
      recipientPrivateKey: recipient.getPrivateKey(), enc: sealed.enc, info, aad: new TextEncoder().encode('other'), ciphertext: sealed.ciphertext,
    })).toThrow();
  });

  test('only a canonical 87-char base64url uncompressed point on P-256 is accepted', () => {
    const point = Buffer.from(A3.pkRm, 'hex').toString('base64url');
    expect(point).toHaveLength(87);
    expect(parseUncompressedP256PublicKey(point)).not.toBeNull();
    expect(parseUncompressedP256PublicKey(`${point}=`)).toBeNull();
    expect(parseUncompressedP256PublicKey({ kty: 'EC' })).toBeNull();
    const offCurve = Buffer.from(A3.pkRm, 'hex');
    offCurve[64] ^= 1;
    expect(parseUncompressedP256PublicKey(offCurve.toString('base64url'))).toBeNull();
    const compressedPrefix = Buffer.from(A3.pkRm, 'hex');
    compressedPrefix[0] = 0x02;
    expect(parseUncompressedP256PublicKey(compressedPrefix.toString('base64url'))).toBeNull();
  });
});

describe('unsealToBytes', () => {
  test('returns the sealed bytes and zeroes its intermediate buffers', async () => {
    const key = new Uint8Array(32).fill(7);
    const sealed = await seal('0xabc', key);
    // Buffer overrides fill, so watch both prototypes.
    const originalFill = Buffer.prototype.fill;
    const zeroed: Uint8Array[] = [];
    const spy = spyOn(Buffer.prototype, 'fill').mockImplementation(function (this: Buffer, value: unknown, ...rest: unknown[]) {
      const result = (originalFill as (...args: unknown[]) => Buffer).call(this, value, ...rest);
      if (value === 0) zeroed.push(this);
      return result;
    } as typeof Buffer.prototype.fill);
    let out: Uint8Array;
    try {
      out = unsealToBytes(sealed, key);
    } finally {
      spy.mockRestore();
    }
    expect(new TextDecoder().decode(out)).toBe('0xabc');
    // The base64-decoded blob and the decipher output buffers were all zeroed.
    expect(zeroed.length).toBeGreaterThanOrEqual(2);
    for (const buffer of zeroed) expect(buffer.every((byte) => byte === 0)).toBe(true);
  });

  test('rejects a truncated blob and a wrong key', async () => {
    expect(() => unsealToBytes(Buffer.alloc(10).toString('base64'), new Uint8Array(32))).toThrow('truncated');
    const sealed = await seal('x', new Uint8Array(32).fill(1));
    expect(() => unsealToBytes(sealed, new Uint8Array(32).fill(2))).toThrow();
  });
});

describe('timelock receipt MAC', () => {
  const receipt: TimelockReceipt = {
    v: 1, exportId: 'exp_1', userId: 'u1', keyId: 'k1', assetType: 'ETHEREUM', keyAddress: '0xabc',
    requestedAt: '2026-12-01T00:00:00.000Z', initialAlertSentAt: '2026-12-01T00:00:00.000Z', initialAlertMessageId: 'msg_1',
    unlockAt: '2026-12-02T00:00:00.000Z', claimExpiresAt: '2026-12-03T00:00:00.000Z', requestFactors: ['passkey:p1', 'email_otp'],
  };
  const key = new Uint8Array(32).fill(3);

  test('verifies its own MAC and detects any tampered field or key', () => {
    const payload = canonicalTimelockReceipt(receipt);
    const mac = macTimelockReceipt(key, payload);
    expect(verifyTimelockReceiptMac(key, payload, mac)).toBe(true);
    const backdated = canonicalTimelockReceipt({ ...receipt, unlockAt: '2026-12-01T00:00:01.000Z' });
    expect(verifyTimelockReceiptMac(key, backdated, mac)).toBe(false);
    const forgedAlert = canonicalTimelockReceipt({ ...receipt, initialAlertMessageId: 'forged' });
    expect(verifyTimelockReceiptMac(key, forgedAlert, mac)).toBe(false);
    expect(verifyTimelockReceiptMac(new Uint8Array(32).fill(4), payload, mac)).toBe(false);
    expect(verifyTimelockReceiptMac(key, payload, 'not-hex')).toBe(false);
  });

  test('serializes canonically whatever the input key order', () => {
    const reordered = Object.fromEntries(Object.entries(receipt).reverse()) as TimelockReceipt;
    expect(canonicalTimelockReceipt(reordered)).toBe(canonicalTimelockReceipt(receipt));
  });
});

describe('buildEthereumExportEnvelope', () => {
  const privateKey = `0x${'11'.repeat(31)}ab` as const;
  const address = privateKeyToAddress(privateKey);

  async function setup() {
    const sealingKey = new Uint8Array(32).fill(5);
    const sealedBlob = await seal(privateKey, sealingKey);
    const recipient = createECDH('prime256v1');
    recipient.generateKeys();
    return { sealingKey, sealedBlob, recipient, pk: new Uint8Array(recipient.getPublicKey(undefined, 'uncompressed')) };
  }

  test('encrypts the export JSON to the recipient and zeroes every secret buffer', async () => {
    const { sealingKey, sealedBlob, recipient, pk } = await setup();
    exportZeroingProbe.enabled = true;
    let envelope;
    try {
      envelope = buildEthereumExportEnvelope({
        sealedBlob, sealingKey, expectedAddress: address, exportId: 'exp_1', userId: 'u1', keyId: 'k1',
        exportedAt: '2026-12-02T00:00:00.000Z', recipientPublicKey: pk,
      });
    } finally {
      exportZeroingProbe.enabled = false;
    }
    const buffers = exportZeroingProbe.last!;
    expect(buffers.length).toBe(4);
    for (const buffer of buffers) expect(buffer.every((byte) => byte === 0)).toBe(true);
    expect(sealingKey.every((byte) => byte === 0)).toBe(true);

    const opened = hpkeOpenBase({
      recipientPrivateKey: recipient.getPrivateKey(),
      enc: new Uint8Array(Buffer.from(envelope.enc, 'base64url')),
      info: new TextEncoder().encode(EXPORT_HPKE_INFO),
      aad: new TextEncoder().encode(envelope.aad),
      ciphertext: new Uint8Array(Buffer.from(envelope.ciphertext, 'base64url')),
    });
    const parsed = JSON.parse(new TextDecoder().decode(opened));
    expect(parsed).toEqual({
      version: 1, assetType: 'ethereum_secp256k1', keyId: 'k1', address, privateKeyHex: privateKey, exportedAt: '2026-12-02T00:00:00.000Z',
    });
    expect(JSON.parse(envelope.aad)).toEqual({ v: 1, exportId: 'exp_1', userId: 'u1', keyId: 'k1', address });
    expect(JSON.stringify(envelope)).not.toContain(privateKey.slice(2));
  });

  test('fails closed when the sealed key does not derive the recorded address', async () => {
    const { sealingKey, sealedBlob, pk } = await setup();
    expect(() => buildEthereumExportEnvelope({
      sealedBlob, sealingKey, expectedAddress: '0x0000000000000000000000000000000000000001', exportId: 'e', userId: 'u', keyId: 'k',
      exportedAt: 'now', recipientPublicKey: pk,
    })).toThrow(KeyCustodyMismatchError);
    expect(sealingKey.every((byte) => byte === 0)).toBe(true);
  });
});
