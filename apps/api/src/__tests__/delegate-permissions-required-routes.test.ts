// TC-3443: every delegation request names its permissions. A request without
// `permissions` is refused with 400 `permissions_required`; there is no
// implicit default set of abilities.

import { beforeAll, beforeEach, describe, expect, mock, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import { privateKeyToAccount } from 'viem/accounts';
import type { delegateRouter, setDelegateSignerAuthMiddlewareForTests } from '../routes/delegate';
import type { _resetAuthorizationContextStoreForTests } from '../services/authorization-signing';
import { mockModules, replaceModules } from './mock-module';

const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const account = privateKeyToAccount(privateKey);
const other = privateKeyToAccount('0x2222222222222222222222222222222222222222222222222222222222222222');
const user = { id: 'user_1', email: 'alice@example.test' };
const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const host = 'https://node.tinycloud.xyz';
const keyRecord = {
  id: 'key_1',
  userId: user.id,
  address: account.address,
  keyType: 'MANAGED' as 'MANAGED' | 'EXTERNAL',
  archivedAt: null,
  sealedBlob: 'sealed-blob',
  sealingContext: null,
};
let keyFound = true;

const prisma = {
  ethereumKey: {
    findFirst: mock(async () => (keyFound ? keyRecord : null)),
    findMany: mock(async () => [keyRecord]),
    findUnique: mock(async () => keyRecord),
  },
  user: { findUnique: mock(async () => ({ autoSignEnabled: true })) },
  tinyCloudBootstrapState: {},
};
const activateSessionWithHost = mock(async () => ({ success: true, status: 200, activated: [], skipped: [] }));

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
    createTeeClient: () => ({
      deriveKey: mock(async () => new Uint8Array(32)),
      getQuote: mock(async () => 'quote'),
      isInTee: () => false,
    }),
    unseal: mock(async () => privateKey),
    createWalletFromPrivateKey: (key: string) => privateKeyToAccount(key as `0x${string}`),
    generatePrivateKey: () => privateKey,
    getAddressFromPrivateKey: () => account.address,
  }),
  '@tinycloud/sdk-core': () => ({ activateSessionWithHost }),
  '../services/tinycloud-bootstrap': () => ({
    ensureTinyCloudBootstrap: mock(async () => ({ status: 'complete' as const })),
    isTinyCloudBootstrapComplete: mock(async () => false),
  }),
  '../routes/approval-requests': () => ({
    admitApprovalDelegation: async () => {},
    checkApprovalDelegation: async () => {},
    bindApprovalRenewal: async () => undefined,
    confirmBoundRenewal: () => {},
    releaseApprovalDelegation: async () => {},
    saveApprovalDelegation: async (_body: unknown, _userId: string, delegation: Record<string, unknown>) => delegation,
  }),
});

let router: typeof delegateRouter;
let resetContexts: typeof _resetAuthorizationContextStoreForTests;

beforeAll(async () => {
  let setSignerAuth: typeof setDelegateSignerAuthMiddlewareForTests;
  // Imported after mock.module (with an isolating query) so the route binds the mocks above.
  ({ delegateRouter: router, setDelegateSignerAuthMiddlewareForTests: setSignerAuth } = await import(
    '../routes/delegate?permissions-required-routes-isolated' as string
  ));
  ({ _resetAuthorizationContextStoreForTests: resetContexts } = await import(
    '../services/authorization-signing?permissions-required-routes-isolated' as string
  ));
  setSignerAuth(createMiddleware(async (c, next) => {
    c.set('user', user);
    c.set('delegateSignerPrincipal', { kind: 'session', userId: user.id });
    c.set('delegateSignerOauthContext', null);
    c.set('delegateSignerAuthFailure', null);
    await next();
  }));
});

beforeEach(() => {
  process.env.TINYCLOUD_BOOTSTRAP_RETRY_DELAYS_MS = 'off';
  resetContexts?.();
  keyFound = true;
  keyRecord.keyType = 'MANAGED';
  keyRecord.sealedBlob = 'sealed-blob';
  activateSessionWithHost.mockClear();
});

async function post(path: string, body: Record<string, unknown>) {
  const res = await router.request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json()) as Record<string, any> };
}

async function prepare(extra: Record<string, unknown> = {}) {
  const prepared = await post('/prepare', { keyId: keyRecord.id, jwk, host, ...extra });
  expect(prepared.status).toBe(200);
  return prepared.body;
}

async function completeBody(prepared: Record<string, any>) {
  const siwe = prepared.prepared.siwe as string;
  return {
    prepared: { ...prepared.prepared, siwe },
    signature: await account.signMessage({ message: siwe }),
    host,
    jwk,
    edited: false,
    protocolVersion: 1,
    authorizationContextToken: prepared.authorizationContext.token,
    selectedActionIds: prepared.selectedActionKeys,
  };
}

function managedBody(prepared: Record<string, any>, extra: Record<string, unknown>) {
  return {
    keyId: keyRecord.id,
    jwk,
    host,
    prepared: prepared.prepared,
    authorizationContextToken: prepared.authorizationContext.token,
    selectedActionIds: prepared.selectedActionKeys,
    protocolVersion: 1,
    ...extra,
  };
}

const secretsList = [{ service: 'tinycloud.kv', space: 'secrets', path: 'vault/secrets/', actions: ['tinycloud.kv/list'] }];

function expectPermissionsRequired(res: { status: number; body: Record<string, any> }) {
  expect(res.status).toBe(400);
  expect(res.body.code).toBe('permissions_required');
  expect(res.body.error).toBe(res.body.message);
  expect(res.body.message).toContain('permissions is required');
  expect(activateSessionWithHost).not.toHaveBeenCalled();
}

describe('a request without permissions', () => {
  test('POST /prepare refuses it and prepares nothing', async () => {
    const res = await post('/prepare', { keyId: keyRecord.id, jwk, host });
    expectPermissionsRequired(res);
    expect(res.body).not.toHaveProperty('prepared');
  });

  test('POST /prepare still refuses an empty list as invalid_permissions', async () => {
    const res = await post('/prepare', { keyId: keyRecord.id, jwk, host, permissions: [] });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('invalid_permissions');
  });

  test('POST /complete refuses a signed request that omits them', async () => {
    const prepared = await prepare({ permissions: secretsList });
    expectPermissionsRequired(await post('/complete', await completeBody(prepared)));
  });

  test('POST / (managed approval) refuses a request that omits them', async () => {
    const prepared = await prepare({ permissions: secretsList });
    expectPermissionsRequired(await post('/', managedBody(prepared, {})));
  });

  test('POST / (managed approval) refuses a request with no prepared context either', async () => {
    expectPermissionsRequired(await post('/', { keyId: keyRecord.id, jwk, host }));
  });

  test('the same request with its permissions is approved', async () => {
    const prepared = await prepare({ permissions: secretsList });
    const res = await post('/complete', { ...(await completeBody(prepared)), permissions: secretsList });
    expect(res.status).toBe(200);
    expect(activateSessionWithHost).toHaveBeenCalledTimes(1);
  });
});
