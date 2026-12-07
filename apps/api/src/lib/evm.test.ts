import { describe, expect, test } from 'bun:test';
import { createLocalWallet, createRandomWallet, decodeBase58Bytes, encodeBase58, ensureEip55, verifyMessageSync } from './evm';
import { SiweMessage, generateNonce } from './siwe';

const TEST_PK_NO_PREFIX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_ADDRESS = '0xFCAd0B19bB29D4674531d6f115237E16AfCE377c';
const TEST_SIGN_ME_SIG =
  '0xfa867e871c18b3607025a4baeaf6c0b27f4ee1847416cc282eb84a7db45060531fa12fc959dab12f5c374af70d4c1d2be4ceaa610db7822fb67d5762dfd1da9a1c';

describe('evm helpers', () => {
  test('verifyMessageSync handles string and binary payloads, v=27/28, v=0/1, and EIP-2098 compact signatures', async () => {
    const wallet = createRandomWallet();
    const text = 'hello tinycloud utf-8 ✓';
    const sig = await wallet.signMessage(text);
    expect(verifyMessageSync(text, sig)).toBe(wallet.address);

    // Known deterministic vector
    expect(verifyMessageSync('sign-me', TEST_SIGN_ME_SIG)).toBe(TEST_ADDRESS);

    // v as 0/1 instead of 27/28
    const vByte = Number.parseInt(sig.slice(130, 132), 16);
    const sig01 = `${sig.slice(0, 130)}${(vByte - 27).toString(16).padStart(2, '0')}`;
    expect(verifyMessageSync(text, sig01)).toBe(wallet.address);

    // EIP-2098 64-byte compact signature
    const yParity = vByte - 27;
    const sTop = Number.parseInt(sig.slice(66, 68), 16);
    const vsTop = (yParity ? sTop | 0x80 : sTop & 0x7f).toString(16).padStart(2, '0');
    const compact = `${sig.slice(0, 66)}${vsTop}${sig.slice(68, 130)}`;
    expect(compact.length).toBe(130); // '0x' + 128 hex chars
    expect(verifyMessageSync(text, compact)).toBe(wallet.address);

    // Raw Uint8Array message
    const raw = new Uint8Array([1, 2, 3, 255, 0, 42]);
    const rawSig = await wallet.signMessage(raw);
    expect(verifyMessageSync(raw, rawSig)).toBe(wallet.address);

    expect(() => verifyMessageSync(text, '0x1234')).toThrow();
    expect(() => verifyMessageSync(text, 'not-hex')).toThrow();
    expect(() => verifyMessageSync(text, `${sig.slice(0, 130)}05`)).toThrow();
  });

  test('ensureEip55 normalizes lower, upper, mixed-case, and missing 0x addresses', () => {
    const checksummed = '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B';
    expect(ensureEip55(checksummed)).toBe(checksummed);
    expect(ensureEip55(checksummed.toLowerCase())).toBe(checksummed);
    expect(ensureEip55(checksummed.toUpperCase())).toBe(checksummed);
    expect(ensureEip55(checksummed.slice(2).toLowerCase())).toBe(checksummed);
    // Inverted case (invalid checksum under strict EIP-55, accepted & re-checksummed like WASM ensureEip55)
    expect(ensureEip55('0xab5801A7d398351B8Be11c439E05c5b3259AEc9b')).toBe(checksummed);
    expect(() => ensureEip55('0x1234')).toThrow();
    expect(() => ensureEip55('not-an-address')).toThrow();
  });

  test('encodeBase58 and decodeBase58Bytes round-trip Ed25519 did:key payloads', () => {
    const multicodec = new Uint8Array(34);
    multicodec[0] = 0xed;
    multicodec[1] = 0x01;
    for (let i = 0; i < 32; i++) multicodec[i + 2] = i + 1;

    const encoded = encodeBase58(multicodec);
    expect(encoded).toBe('6MkeXCES4onVW4up9Qgz1KRnZsKmGufcaZxF6Zpv2w5QwUK');
    expect(Buffer.from(decodeBase58Bytes(encoded)).equals(Buffer.from(multicodec))).toBe(true);
  });

  test('createLocalWallet matches known address, ISigner contract, and signatures', async () => {
    const local = createLocalWallet(TEST_PK_NO_PREFIX);
    expect(local.address).toBe(TEST_ADDRESS);
    expect(await local.getAddress()).toBe(TEST_ADDRESS);
    expect(await local.getChainId()).toBe(1);
    expect(await local.signMessage('sign-me')).toBe(TEST_SIGN_ME_SIG);
  });
});

describe('siwe helper', () => {
  test('constructs, prepares, and round-trip parses with and without statement', () => {
    expect(generateNonce()).toMatch(/^[0-9a-zA-Z]{8,}$/);
    const address = '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B';
    const withStatement = new SiweMessage({
      domain: 'openkey.so',
      address,
      statement: 'Authorize session',
      uri: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
      version: '1',
      chainId: 1,
      nonce: 'abc12345',
      issuedAt: '2026-12-01T00:00:00.000Z',
      expirationTime: '2026-12-02T00:00:00.000Z',
      resources: ['urn:recap:eyJhdHQiOnt9fQ=='],
    });
    const textWith = withStatement.prepareMessage();
    expect(new SiweMessage(textWith).prepareMessage()).toBe(textWith);

    const withoutStatement = new SiweMessage({
      domain: 'openkey.so',
      address,
      uri: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
      version: '1',
      chainId: 1,
      nonce: 'abc12345',
      issuedAt: '2026-12-01T00:00:00.000Z',
    });
    const textWithout = withoutStatement.prepareMessage();
    expect(new SiweMessage(textWithout).prepareMessage()).toBe(textWithout);
  });
});
