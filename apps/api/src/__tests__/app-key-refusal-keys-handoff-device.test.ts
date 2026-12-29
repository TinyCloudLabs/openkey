// `apps/` key resources and `key.delete` are refused on the generic signing
// route (`/api/keys/:id/sign`), at the prepared CLI handoff claim, and in the
// device sign-in request.

import './tc1777-test-env';
import { beforeEach, describe, expect, mock, test } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import { createMiddleware } from 'hono/factory';
import { keccak256, recoverAddress, sha256, stringToHex, toBytes } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { prepareSession } from '@tinycloud/node-sdk-wasm';
import { mockModules, replaceModules } from './mock-module';
import { MemoryPreparedHandoffStore, PreparedHandoffService } from '../services/prepared-handoff';
import { DEVICE_SECRETS_REFUSAL } from '../services/device-flow-abilities';
import { deviceRequestPermissions } from '../services/device-authorization';

const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const address = privateKeyToAccount(privateKey).address;
const user = { id: 'user_1', email: 'test@example.com' };
const OWNER = `did:pkh:eip155:1:${address}`;
const SPACE = `tinycloud:pkh:eip155:1:${address}:default`;
const ORIGIN = 'https://listen.tinycloud.xyz';
const urn = (rest: string) => `urn:tinycloud:encryption:${OWNER}:default${rest}`;

let calls: string[] = [];
const unseal = mock(async () => privateKey);
const ensureTinyCloudBootstrapForApprovedSign = mock(async () => {
  calls.push('bootstrap');
  return { status: 'complete' as const };
});
const keyRecord = {
  id: 'key_1',
  userId: user.id,
  address,
  keyType: 'MANAGED',
  sealedBlob: 'sealed-private-key',
  archivedAt: null,
};
const prisma = {
  ethereumKey: {
    findFirst: mock(async ({ where }: { where: Record<string, unknown> }) =>
      where.userId === user.id && where.id === keyRecord.id && where.archivedAt === null ? keyRecord : null),
  },
};

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', user);
      c.set('session', { id: 'session_1', userId: user.id, expiresAt: new Date(Date.now() + 60_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => prisma }),
  '@openkey/tee': () => ({
    createTeeClient: () => ({ deriveKey: mock(async () => new Uint8Array(32)), getQuote: mock(async () => 'quote'), isInTee: () => false }),
    seal: mock(async () => 'sealed-private-key'),
    unseal,
    createWalletFromPrivateKey: (key: string) => {
      const wallet = privateKeyToAccount(key as `0x${string}`);
      return {
        ...wallet,
        signMessage: async (args: { message: string }) => {
          calls.push('sign');
          return wallet.signMessage(args);
        },
      };
    },
    generatePrivateKey: () => privateKey,
    getAddressFromPrivateKey: () => address,
  }),
  '../services/tinycloud-bootstrap': () => ({ ensureTinyCloudBootstrapForApprovedSign }),
});

beforeEach(() => {
  calls = [];
  unseal.mockClear();
  ensureTinyCloudBootstrapForApprovedSign.mockClear();
});

function siweWith(rawAbilities: Record<string, string[]> = {}): string {
  const now = new Date();
  return prepareSession({
    address,
    chainId: 1,
    domain: 'listen.tinycloud.xyz',
    issuedAt: now.toISOString(),
    expirationTime: new Date(now.getTime() + 3_600_000).toISOString(),
    spaceId: SPACE,
    jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
    abilities: { kv: { [SPACE]: ['tinycloud.kv/get'] } } as never,
    ...(Object.keys(rawAbilities).length > 0 ? { rawAbilities } : {}),
  }).siwe;
}

const APPS_KEY = { [urn('/apps/xyz.tinycloud.listen/k')]: ['tinycloud.encryption/decrypt'] };
const KEY_DELETE = { [urn('/secrets/x')]: ['tinycloud.encryption/key.delete'] };
const SITE_ERASE = { [`tinycloud:site:${OWNER}/*`]: ['tinycloud.site/erase'] };

describe('POST /api/keys/:keyId/sign', () => {
  async function sign(body: Record<string, unknown>) {
    const { keysRouter } = await import('../routes/keys?app-key-refusal-keys' as string);
    return keysRouter.request('/key_1/sign', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://localhost:5173' },
      body: JSON.stringify({ requestOrigin: ORIGIN, ...body }),
    });
  }
  const hex = (text: string) => `0x${Buffer.from(text, 'utf8').toString('hex')}`;

  test.each([
    ['an app key', APPS_KEY, 'app_key_grant_refused'],
    ['key.delete', KEY_DELETE, 'key_delete_not_grantable'],
    ['tinycloud.site/erase', SITE_ERASE, 'app_key_grant_refused'],
  ])('refuses %s as text', async (_name, raw, code) => {
    const response = await sign({ message: siweWith(raw) });
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({ code });
    expect(unseal).not.toHaveBeenCalled();
    expect(ensureTinyCloudBootstrapForApprovedSign).not.toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  test('answers an app key with the sign-in wording', async () => {
    const response = await sign({ message: siweWith(APPS_KEY) });
    await expect(response.json()).resolves.toEqual({
      error: "App keys can only be requested through a website's sign-in, not from the command line or a device sign-in, so OpenKey didn't approve this request.",
      code: 'app_key_grant_refused',
    });
  });

  test.each(['raw', 'personal_sign'])('refuses an app key written as hex with format %s', async (format) => {
    const response = await sign({ message: hex(siweWith(APPS_KEY)), format });
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({ code: 'app_key_grant_refused' });
    expect(calls).toEqual([]);
  });

  test.each(['raw', 'personal_sign'])('refuses tinycloud.site/erase written as hex with format %s', async (format) => {
    const response = await sign({ message: hex(siweWith(SITE_ERASE)), format });
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toEqual({
      error: "Apps can't be given this permission, so OpenKey didn't approve this request.", code: 'app_key_grant_refused',
    });
    expect(calls).toEqual([]);
  });

  test.each(['sign', 'sign/passkey'])('/%s refuses it whoever asks, the site it names included', async (path) => {
    const { keysRouter } = await import('../routes/keys?app-key-refusal-keys' as string);
    const byAbility = siweWith(SITE_ERASE).replaceAll('listen.tinycloud.xyz', 'tinycloud.site');
    const byUri = byAbility.replace(/^URI: .*$/m, 'URI: https://tinycloud.site/api/v1/account/erase').replace(/\nResources:[\s\S]*$/, '');
    for (const requestOrigin of ['https://tinycloud.site', 'https://openkey.so', undefined]) {
      for (const message of [byAbility, byUri, hex(byAbility), hex(byUri)]) {
        const response = await keysRouter.request(`/key_1/${path}`, {
          method: 'POST', headers: { 'content-type': 'application/json', origin: 'http://localhost:5173' },
          body: JSON.stringify({ requestOrigin, message, ...(message.startsWith('0x') && { format: 'raw' }) }),
        });
        expect(response.status).toBe(403);
        await expect(response.json()).resolves.toMatchObject({ code: 'app_key_grant_refused' });
      }
    }
    expect(unseal).not.toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  test.each([1_000, 1_200_000, 2_000_000, 4_000_000])('reads long hex messages correctly: %d characters', async (length) => {
    const siwe = siweWith(SITE_ERASE);
    const padded = siwe.replace(/(\n\n)([^\n]+)(\n\nURI: )/, (_match, start: string, statement: string, end: string) =>
      `${start}${statement}${' a'.repeat(Math.max(0, Math.floor((length / 2 - siwe.length) / 2)))}${end}`);
    for (const format of ['raw', 'personal_sign']) {
      const response = await sign({ message: hex(padded), format });
      expect([response.status, (await response.json() as { code: string }).code]).toEqual([403, 'app_key_grant_refused']);
    }
    // The same length without the ability is read too: it names another site.
    const other = await sign({ message: hex(padded.replace(/- urn:recap:\S+/, '- https://listen.tinycloud.xyz/x')), requestOrigin: 'https://other.example', format: 'raw' });
    expect([other.status, (await other.json() as { code: string }).code]).toEqual([403, 'siwe_origin_refused']);
    expect(calls).toEqual([]);
  });

  test('refuses a ReCap that cannot be read exactly', async () => {
    const message = siweWith().replace(/(- urn:recap:)\S*/, '$1%%%');
    const response = await sign({ message });
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ code: 'invalid_siwe_recap' });
    expect(calls).toEqual([]);
  });

  test('still signs a message with no app keys', async () => {
    const response = await sign({ message: siweWith() });
    expect(response.status).toBe(200);
    expect(calls).toEqual(['bootstrap', 'sign']);
  });
});

test('the last check before a managed key signs refuses tinycloud.site/erase, as text and as hex', async () => {
  const { signManagedKey } = await import('../services/managed-key-signing?app-key-refusal-keys' as string);
  const siwe = siweWith(SITE_ERASE);
  for (const message of [siwe, `0x${Buffer.from(siwe, 'utf8').toString('hex')}`]) {
    await expect(signManagedKey({ userId: user.id, sealingContext: null }, 'sealed', message)).rejects.toThrow("Apps can't be given this permission");
  }
  expect(unseal).not.toHaveBeenCalled();
});

test('the function every other signer goes through refuses it as text, hex and bytes', async () => {
  const { signMessageWithKey } = await import('../services/message-signing?app-key-refusal-keys' as string);
  const siwe = siweWith(SITE_ERASE);
  const bytes = new TextEncoder().encode(siwe);
  const asHex = `0x${Buffer.from(bytes).toString('hex')}`;
  for (const message of [siwe, asHex, { raw: asHex }, { raw: bytes }]) {
    await expect(signMessageWithKey(privateKey, message)).rejects.toThrow("Apps can't be given this permission");
  }
  expect(calls).toEqual([]);
  expect(await signMessageWithKey(privateKey, 'hello')).toBe(await privateKeyToAccount(privateKey).signMessage({ message: 'hello' }));
});

// The signature of a JWT covers the hash of its own text. What these routes sign always starts with the byte 0x19, which
// no JWT does, so no signature from them fits one.
describe('no signature made here fits a JWT', () => {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const token = `${part({ alg: 'ES256K-R', typ: 'JWT' })}.${part({ iss: OWNER, aud: OWNER })}`;
  const digests = [sha256(toBytes(token)), keccak256(toBytes(token))];
  const typedData = (value: string) => ({
    domain: {}, primaryType: 'Token', types: { Token: [{ name: 'hash', type: 'bytes32' }] }, message: { hash: value },
  });

  test.each<[string, string, Record<string, unknown>]>([
    ['the token as text', 'sign', { message: token }],
    ['the token as raw bytes', 'sign', { message: stringToHex(token), format: 'raw' }],
    ['its SHA-256 as raw bytes', 'sign', { message: digests[0], format: 'raw' }],
    ['its Keccak-256 as raw bytes', 'sign', { message: digests[1], format: 'raw' }],
    ['its SHA-256 as typed data', 'sign-typed-data', typedData(digests[0]!)],
  ])('%s', async (_name, route, body) => {
    const { keysRouter } = await import('../routes/keys?app-key-refusal-keys' as string);
    const response = await keysRouter.request(`/key_1/${route}`, {
      method: 'POST', headers: { 'content-type': 'application/json', origin: 'http://localhost:5173' }, body: JSON.stringify({ requestOrigin: ORIGIN, ...body }),
    });
    expect(response.status, await response.clone().text()).toBe(200);
    const { signature } = await response.json() as { signature: `0x${string}` };
    for (const hash of digests) expect(await recoverAddress({ hash: hash!, signature })).not.toBe(address);
  });

  test('a signature over the hash itself would fit', async () => {
    const signature = await privateKeyToAccount(privateKey).sign({ hash: digests[0]! });
    expect(await recoverAddress({ hash: digests[0]!, signature })).toBe(address);
  });
});

describe('prepared CLI handoff claim', () => {
  const callback = 'http://127.0.0.1:42317/callback/AAAAAAAAAAAAAAAAAAAAAA';
  const delivery = {
    handoffId: Buffer.alloc(32, 3).toString('base64url'),
    callback,
    state: Buffer.alloc(32, 1).toString('base64url'),
    cancelSecret: Buffer.alloc(32, 2).toString('base64url'),
  };

  function claim(rawAbilities: Record<string, string[]>) {
    const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    const now = new Date('2026-10-24T09:00:00.000Z');
    const siwe = prepareSession({
      address,
      chainId: 1,
      domain: 'cli.tinycloud.xyz',
      issuedAt: now.toISOString(),
      expirationTime: new Date(now.getTime() + 3_600_000).toISOString(),
      spaceId: SPACE,
      jwk,
      abilities: { kv: { [SPACE]: ['tinycloud.kv/get'] } } as never,
      ...(Object.keys(rawAbilities).length > 0 ? { rawAbilities } : {}),
    }).siwe;
    const service = new PreparedHandoffService(new MemoryPreparedHandoffStore(), { now: () => now.getTime() });
    return service.claim({
      transportVersion: 2,
      request: { protocolVersion: 1, siwe, jwk, host: 'https://node.tinycloud.xyz', sessionDid: 'did:key:session-cli', keyId: 'key-one' },
      delivery,
    }, 'owner');
  }

  test('claims a request with no app keys', async () => {
    await expect(claim({})).resolves.toMatchObject({ ticket: delivery.handoffId });
  });

  test.each([
    ['an app key', APPS_KEY, 'app_key_grant_refused', "App keys can only be requested through a website's sign-in, not from the command line or a device sign-in, so OpenKey didn't approve this request."],
    ['key.delete', KEY_DELETE, 'key_delete_not_grantable', "Apps can't be given permission to delete keys, so OpenKey didn't approve this request."],
    ['tinycloud.site/erase', SITE_ERASE, 'app_key_grant_refused', "Apps can't be given this permission, so OpenKey didn't approve this request."],
  ])('refuses %s', async (_name, raw, code, message) => {
    await expect(claim(raw)).rejects.toMatchObject({ code, status: 403, message });
  });
});

describe('device sign-in request', () => {
  const entry = (over: Record<string, unknown>) => ({
    service: 'tinycloud.encryption',
    space: 'default',
    path: '',
    actions: ['tinycloud.encryption/decrypt'],
    ...over,
  });
  const NON_BROWSER = "App keys can only be requested through a website's sign-in, not from the command line or a device sign-in, so OpenKey didn't approve this request.";

  test.each([
    ['an apps/ key path', entry({ path: 'apps/xyz.tinycloud.listen/k' })],
    ['an apps/ prefix', entry({ path: 'apps/xyz.tinycloud.listen/', actions: ['tinycloud.encryption/key.create'] })],
    ['an apps/ path in capitals', entry({ path: 'APPS/x/y' })],
    ['a key URN', entry({ path: urn('/apps/xyz.tinycloud.listen/k') })],
    ['a key URN outside apps/', entry({ path: urn('/secrets/x') })],
    ['a key.create action with an apps/ path', entry({ path: 'apps/x/k', actions: ['tinycloud.encryption/key.create', 'tinycloud.encryption/decrypt'] })],
  ])('refuses %s with the command-line wording', (_name, permission) => {
    expect(() => deviceRequestPermissions([permission])).toThrow(NON_BROWSER);
  });

  test('refuses tinycloud.site/erase', () => {
    for (const service of ['tinycloud.site', 'tinycloud.kv']) {
      expect(() => deviceRequestPermissions([{ service, space: 'applications', path: 'x', actions: ['tinycloud.site/erase'] }])).toThrow();
    }
  });

  test.each([
    ['key.create on the default network', entry({ actions: ['tinycloud.encryption/key.create'] })],
    ['key.delete on the default network', entry({ actions: ['tinycloud.encryption/key.delete'] })],
    ['block and decrypt together', entry({ actions: ['tinycloud.encryption/key.block', 'tinycloud.encryption/decrypt'] })],
  ])('refuses %s', (_name, permission) => {
    expect(() => deviceRequestPermissions([permission])).toThrow(DEVICE_SECRETS_REFUSAL);
  });

  test('an apps/ path on a kv entry is an ordinary path', () => {
    const kv = { service: 'tinycloud.kv', space: 'default', path: 'apps/x', actions: ['tinycloud.kv/get'] };
    const capabilities = { service: 'tinycloud.capabilities', space: 'default', path: '', actions: ['tinycloud.capabilities/read'] };
    expect(deviceRequestPermissions([kv, capabilities])).toHaveLength(2);
  });
});
