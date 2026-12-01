// TC-4472: /authorize-sign signs the message a context was issued for. A `ucan:` URI with a ReCap (the node reads
// it as a revocation) is refused at the signing step by signManagedKey, whatever the route checked before.

import './tc1777-test-env';
import { beforeAll, beforeEach, describe, expect, mock, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import { privateKeyToAccount } from 'viem/accounts';
import { prepareSession } from '@tinycloud/node-sdk-wasm';
import { mockModules, replaceModules } from './mock-module';

const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const account = privateKeyToAccount(privateKey);
const address = account.address;
const user = { id: 'user_1', email: 'alice@example.test' };
const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const ORIGIN = 'https://listen.tinycloud.xyz';
const OWNER = `did:pkh:eip155:1:${address}`;
const SPACE = `tinycloud:pkh:eip155:1:${address}:default`;
const urn = (rest: string) => `urn:tinycloud:encryption:${OWNER}:default${rest}`;

let signed: string[] = [];
let allowAppKeys = false;
let manifestBindResult: { ok: boolean; manifest?: Record<string, unknown>; fetchedDigest?: string; reason?: string } = {
  ok: true,
  fetchedDigest: 'a'.repeat(64),
  manifest: { name: 'Listen', appId: 'xyz.tinycloud.listen', prefix: 'xyz.tinycloud.listen' },
};
const fetchAndBindWellKnownManifest = mock(async () => manifestBindResult);

const keyRecord = {
  id: 'key_1',
  userId: user.id,
  address,
  keyType: 'MANAGED',
  archivedAt: null,
  sealedBlob: 'sealed-blob',
  sealingContext: null,
};

const prisma = {
  termsAcceptance: { findFirst: mock(async () => ({ id: 'terms_1' })) },
  ethereumKey: {
    findFirst: mock(async ({ where }: { where: Record<string, unknown> }) => {
      if (where.userId !== user.id) return null;
      if (where.id !== undefined && where.id !== keyRecord.id) return null;
      if (where.archivedAt !== null) return null;
      return keyRecord;
    }),
    findMany: mock(async () => [keyRecord]),
    findUnique: mock(async () => keyRecord),
  },
  user: { findUnique: mock(async () => ({ autoSignEnabled: true })) },
  tinyCloudBootstrapState: {},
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
    unseal: mock(async () => privateKey),
    createWalletFromPrivateKey: (key: string) => {
      const wallet = privateKeyToAccount(key as `0x${string}`);
      return {
        ...wallet,
        signMessage: async (args: { message: string }) => {
          signed.push(args.message);
          return wallet.signMessage(args);
        },
      };
    },
    generatePrivateKey: () => privateKey,
    getAddressFromPrivateKey: () => address,
  }),
  '@tinycloud/sdk-core': () => ({ activateSessionWithHost: mock(async () => ({ success: true })) }),
  '../services/manifest-origin-fetch': () => ({ fetchAndBindWellKnownManifest }),
  '../services/app-key-refusal': (actual) => ({
    appKeyRefusalForSiwe: (...args: Parameters<typeof actual.appKeyRefusalForSiwe>) =>
      allowAppKeys ? null : actual.appKeyRefusalForSiwe(...args),
  }),
});

let router: typeof import('../routes/delegate')['delegateRouter'];
let resetContexts: typeof import('../services/authorization-signing')['_resetAuthorizationContextStoreForTests'];

beforeAll(async () => {
  ({ delegateRouter: router } = await import('../routes/delegate?owner-revocation-authorize-sign' as string));
  ({ _resetAuthorizationContextStoreForTests: resetContexts } = await import(
    '../services/authorization-signing?owner-revocation-authorize-sign' as string
  ));
});

beforeEach(() => {
  signed = [];
  allowAppKeys = false;
  manifestBindResult = {
    ok: true,
    fetchedDigest: 'a'.repeat(64),
    manifest: { name: 'Listen', appId: 'xyz.tinycloud.listen', prefix: 'xyz.tinycloud.listen' },
  };
  fetchAndBindWellKnownManifest.mockClear();
  resetContexts?.();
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
    jwk,
    abilities: { kv: { [SPACE]: ['tinycloud.kv/get', 'tinycloud.kv/put'] } } as never,
    ...(Object.keys(rawAbilities).length > 0 ? { rawAbilities } : {}),
  }).siwe;
}

const APPS_KEY = { [urn('/apps/xyz.tinycloud.listen/k')]: ['tinycloud.encryption/decrypt', 'tinycloud.encryption/key.create'] };
const APPS_PREFIX = { [urn('/apps/xyz.tinycloud.listen/')]: ['tinycloud.encryption/key.create', 'tinycloud.encryption/decrypt'] };

function post(path: string, body: unknown) {
  return router.request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'http://localhost:5173' },
    body: JSON.stringify(body),
  });
}

function prepareBody(siwe: unknown) {
  return {
    keyId: keyRecord.id,
    siwe,
    jwk,
    host: 'https://node.tinycloud.xyz',
    requestOrigin: ORIGIN,
    reportedOrigin: ORIGIN,
    presentation: { manifestDigest: 'a'.repeat(64), displayName: 'Listen' },
  };
}

const CID = 'bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uxgf5kpqcsgzz7nazxe';
const asRevoke = (siwe: string) => siwe.replace(/^URI: .*$/m, `URI: ucan:${CID}`);

async function previewFor(siwe: string) {
  const prepared = await post('/authorize-sign-prepare', prepareBody(siwe));
  expect(prepared.status).toBe(200);
  const { authorizationContextToken, allowedActionIds } = await prepared.json() as { authorizationContextToken: string; allowedActionIds: string[] };
  const preview = await post('/authorize-sign-preview', { authorizationContextToken, selectedActionIds: allowedActionIds });
  expect(preview.status).toBe(200);
  const { previewApprovalToken } = await preview.json() as { previewApprovalToken: string };
  return { authorizationContextToken, previewApprovalToken, selectedActionIds: allowedActionIds, protocolVersion: 1 };
}

describe('POST /authorize-sign for a context bound to a ucan: URI message', () => {
  test('refuses it, and signs nothing', async () => {
    const body = await previewFor(asRevoke(siweWith()));
    const res = await post('/authorize-sign', body);
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      code: 'owner_revocation_window_refused',
      error: 'A request to remove access must end within 10 minutes of when it was made and carry no other permissions. This one does not, so it was not signed.',
    });
    expect(signed).toEqual([]);
  });

  test('signs the same message with its own URI', async () => {
    const res = await post('/authorize-sign', await previewFor(siweWith()));
    expect(res.status).toBe(200);
    expect(signed).toHaveLength(1);
  });
});
