import { randomBytes } from 'node:crypto';
import { beforeAll, describe, expect, mock, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import type { PrismaClient } from '@openkey/db';
import { privateKeyToAccount } from 'viem/accounts';
import { DeviceAuthorizationService, DeviceAuthorizationError } from '../services/device-authorization';
import { signManagedKey } from '../services/managed-key-signing';
import { handlePar } from '../services/native-delegation/par';
import {
  containsOrgIssuerAuthorizationPrefix,
  objectContainsOrgIssuerAuthorizationPrefix,
  ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE,
} from '../services/org-key-signing';
import { validateTinyCloudManageKeyRequest } from '../services/tinycloud-manage-key-policy';
import { mockModules, replaceModules } from './mock-module';

const PERSONAL_KEY_ID = 'personal_key_1';
const USER_ID = 'user_personal_1';
const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const account = privateKeyToAccount(privateKey);
const user = { id: USER_ID, email: 'user@example.com', name: 'User' };

const ORG_STATEMENT = [
  'credentials.org asks your org key to AUTHORISE an issuing key.',
  '',
  'Action: authorize',
  'Org: acme-corp (oaaaaaaaaaaaaaaaaaaaaaaaaaa)',
  'Controller: did:pkh:eip155:1:0x1111111111111111111111111111111111111111',
  'Issuer: did:web:oaaaaaaaaaaaaaaaaaaaaaaaaaa.orgs.credentials.org',
  'Key id: did:web:oaaaaaaaaaaaaaaaaaaaaaaaaaa.orgs.credentials.org#issuing-1',
  'Public key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  'Credential types: opencredentials.org-membership/v1',
  'Profiles: tinycloud.org-membership-free/v1',
  'From: 2026-12-01T00:00:00Z',
  'Audience: https://credentials.org',
  'Sequence: 1',
  `Nonce: ${'ab'.repeat(16)}`,
  `Statement: tinycloud.org-issuer-authorization/v1 ${'B'.repeat(43)}`,
].join('\n');

const ORG_STATEMENT_HEX = `0x${Buffer.from(ORG_STATEMENT, 'utf8').toString('hex')}`;

const fakePrisma = {
  ethereumKey: {
    findFirst: mock(async () => ({
      id: PERSONAL_KEY_ID,
      userId: USER_ID,
      address: account.address,
      keyType: 'MANAGED',
      archivedAt: null,
      sealedBlob: 'sealed-blob',
      sealingContext: null,
    })),
    findMany: mock(async () => []),
    findUnique: mock(async () => null),
  },
  user: {
    findUnique: mock(async () => ({ autoSignEnabled: true })),
  },
  tinyCloudBootstrapState: {},
};

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', user);
      c.set('session', { id: 'sess_1', userId: USER_ID, expiresAt: new Date(Date.now() + 60_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => fakePrisma }),
  '@openkey/tee': () => ({
    createTeeClient: () => ({
      deriveKey: mock(async () => new Uint8Array(32)),
      getQuote: mock(async () => 'quote'),
      isInTee: () => false,
    }),
    unseal: mock(async () => privateKey),
    createWalletFromPrivateKey: (k: string) => privateKeyToAccount(k as `0x${string}`),
    generatePrivateKey: () => privateKey,
    getAddressFromPrivateKey: () => account.address,
  }),
});

let keysRouter: typeof import('../routes/keys').keysRouter;
let delegateRouter: typeof import('../routes/delegate').delegateRouter;
let setDelegateSignerAuthMiddlewareForTests: typeof import('../routes/delegate').setDelegateSignerAuthMiddlewareForTests;

beforeAll(async () => {
  ({ keysRouter } = (await import('../routes/keys?k2b-t5' as string)) as typeof import('../routes/keys'));
  ({ delegateRouter, setDelegateSignerAuthMiddlewareForTests } = (await import(
    '../routes/delegate?k2b-t5' as string
  )) as typeof import('../routes/delegate'));
});

describe('Org Key K2b T5: personal routes refuse tinycloud.org-issuer-authorization/', () => {
  test('helper detects direct text, 0x UTF-8 hex, and nested structured payloads', () => {
    expect(containsOrgIssuerAuthorizationPrefix(ORG_STATEMENT)).toBe(true);
    expect(containsOrgIssuerAuthorizationPrefix(ORG_STATEMENT_HEX)).toBe(true);
    expect(containsOrgIssuerAuthorizationPrefix('hello tinycloud')).toBe(false);
    expect(objectContainsOrgIssuerAuthorizationPrefix({ nested: [ORG_STATEMENT] })).toBe(true);
    expect(objectContainsOrgIssuerAuthorizationPrefix({ nested: [ORG_STATEMENT_HEX] })).toBe(true);
    expect(objectContainsOrgIssuerAuthorizationPrefix({ [ORG_STATEMENT]: 'ok' })).toBe(true);
    expect(objectContainsOrgIssuerAuthorizationPrefix({ ordinary: 'sign-in' })).toBe(false);
  });

  test('/api/keys/:id/sign (personal_sign and raw) and /sign-typed-data refuse the org issuer prefix before touching keys', async () => {
    fakePrisma.ethereumKey.findFirst.mockClear();
    const headers = {
      'content-type': 'application/json',
      origin: 'http://localhost:5173',
    };

    // personal_sign format
    const personalRes = await keysRouter.request(`/${PERSONAL_KEY_ID}/sign`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ message: ORG_STATEMENT, format: 'personal_sign', requestOrigin: 'https://credentials.org' }),
    });
    expect(personalRes.status).toBe(403);
    expect((await personalRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);

    // raw format with 0x hex UTF-8 encoding
    const rawRes = await keysRouter.request(`/${PERSONAL_KEY_ID}/sign`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ message: ORG_STATEMENT_HEX, format: 'raw', requestOrigin: 'https://credentials.org' }),
    });
    expect(rawRes.status).toBe(403);
    expect((await rawRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);

    // sign/passkey preflight
    const passkeyRes = await keysRouter.request(`/${PERSONAL_KEY_ID}/sign/passkey`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ message: ORG_STATEMENT, requestOrigin: 'https://credentials.org' }),
    });
    expect(passkeyRes.status).toBe(403);
    expect((await passkeyRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);

    // sign-typed-data
    const typedRes = await keysRouter.request(`/${PERSONAL_KEY_ID}/sign-typed-data`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        domain: { name: 'Example', version: '1', chainId: 1 },
        types: { Statement: [{ name: 'body', type: 'string' }] },
        primaryType: 'Statement',
        message: { body: ORG_STATEMENT },
      }),
    });
    expect(typedRes.status).toBe(403);
    expect((await typedRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);
    expect(fakePrisma.ethereumKey.findFirst).not.toHaveBeenCalled();
  });

  test('/api/delegate/* routes, manage-key, PAR, device flow, and signManagedKey backstop all refuse the org issuer prefix', async () => {
    setDelegateSignerAuthMiddlewareForTests(async (c, next) => {
      c.set('user', user);
      c.set('session', { id: 'sess_1', userId: USER_ID, expiresAt: new Date(Date.now() + 60_000) });
      c.set('delegateSignerPrincipal', { kind: 'session', userId: USER_ID });
      await next();
    });

    const headers = {
      'content-type': 'application/json',
      origin: 'http://localhost:5173',
    };

    try {
      // 1. POST /api/delegate/sign (cookie/auto-sign path)
      const delSignRes = await delegateRouter.request('/sign', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          address: account.address,
          chainId: 1,
          message: ORG_STATEMENT,
          type: 'personal_sign',
        }),
      });
      expect(delSignRes.status).toBe(403);
      expect((await delSignRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);

      // 2. POST /api/delegate
      const delRes = await delegateRouter.request('/', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          keyId: PERSONAL_KEY_ID,
          jwk: { kty: 'OKP', crv: 'Ed25519', x: randomBytes(32).toString('base64url') },
          host: 'https://node.tinycloud.xyz',
          prepared: { siwe: ORG_STATEMENT },
        }),
      });
      expect(delRes.status).toBe(403);
      expect((await delRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);

      // 3. POST /api/delegate/prepare
      const prepRes = await delegateRouter.request('/prepare', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          keyId: PERSONAL_KEY_ID,
          jwk: { kty: 'OKP', crv: 'Ed25519', x: randomBytes(32).toString('base64url') },
          host: 'https://node.tinycloud.xyz',
          reason: ORG_STATEMENT,
        }),
      });
      expect(prepRes.status).toBe(403);
      expect((await prepRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);

      // 4. POST /api/delegate/complete
      const compRes = await delegateRouter.request('/complete', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          prepared: { siwe: ORG_STATEMENT },
          signature: `0x${'00'.repeat(65)}`,
          host: 'https://node.tinycloud.xyz',
          jwk: { kty: 'OKP', crv: 'Ed25519', x: randomBytes(32).toString('base64url') },
        }),
      });
      expect(compRes.status).toBe(403);
      expect((await compRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);

      // 5. POST /api/delegate/authorize-sign-prepare
      const authPrepRes = await delegateRouter.request('/authorize-sign-prepare', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          keyId: PERSONAL_KEY_ID,
          siwe: ORG_STATEMENT,
          jwk: { kty: 'OKP', crv: 'Ed25519', x: randomBytes(32).toString('base64url') },
        }),
      });
      expect(authPrepRes.status).toBe(403);
      expect((await authPrepRes.json() as { code: string }).code).toBe(ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE);
    } finally {
      setDelegateSignerAuthMiddlewareForTests();
    }

    // 6. tinycloud:manage-key policy validator
    const mkDecision = validateTinyCloudManageKeyRequest({
      type: 'siwe',
      chainId: 1,
      message: ORG_STATEMENT,
      identity: { keyId: PERSONAL_KEY_ID, address: account.address, chainId: 1 },
    });
    expect(mkDecision.allowed).toBe(false);

    // 7. Native delegation PAR
    const parFakeDb = {
      oauthClient: {
        findUnique: async () => ({
          id: 'c1',
          clientId: 'client_1',
          type: 'native',
          public: true,
          tokenEndpointAuthMethod: 'none',
          disabled: false,
          redirectUris: ['http://127.0.0.1/cb'],
          scopes: ['tinycloud:delegation', 'offline_access'],
          tinycloudNativeDelegation: {
            version: 1,
            appId: 'org.example.app',
            tinycloudHost: 'https://node.tinycloud.xyz',
            kv: { paths: ['org.example.app/notes/'], actions: ['get'] },
            sql: null,
            maxDelegationTtlSeconds: 3600,
            grantLifetimeSeconds: 3600,
          },
        }),
      },
    } as unknown as PrismaClient;
    const form = new URLSearchParams({
      client_id: 'client_1',
      response_type: 'code',
      redirect_uri: 'http://127.0.0.1/cb',
      state: 'state_1234567890abcdef',
      code_challenge: Buffer.alloc(32, 7).toString('base64url'),
      code_challenge_method: 'S256',
      scope: 'tinycloud:delegation offline_access',
      authorization_details: JSON.stringify([
        {
          type: 'tinycloud_delegation',
          session_key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.alloc(32, 3).toString('base64url') },
          permissions: [
            { service: 'tinycloud.kv', space: 'applications', path: ORG_STATEMENT, actions: ['tinycloud.kv/get'] },
          ],
        },
      ]),
    });
    const parRes = await handlePar(
      new Request('https://api.openkey.so/oauth2/par', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
      }),
      parFakeDb,
    );
    expect(parRes.status).toBe(400);
    expect((await parRes.json() as { error: string }).error).toBe('invalid_authorization_details');

    // 8. Device authorization create & approve
    const devSvc = new DeviceAuthorizationService(
      {
        create: async () => { throw new Error('unexpected store write'); },
        findById: async () => ({
          id: 'dev_1',
          userCode: 'ABCD-EFGH',
          deviceSecretHash: 'h',
          codeChallenge: 'c',
          sessionDid: 'did:key:z1',
          publicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'x' },
          relayPublicJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
          permissions: [],
          nodeOrigin: 'https://node.tinycloud.xyz',
          shareOrigin: 'https://share.tinycloud.xyz',
          transactionExpiresAt: new Date(Date.now() + 60_000),
          delegationTtlSeconds: 3600,
          suggestedTtlSeconds: 3600,
          status: 'pending',
        }),
        findByUserCode: async () => null,
        countRecentByIpHash: async () => 0,
        approve: async () => true,
        deny: async () => true,
        consumeApproved: async () => null,
        deleteExpired: async () => 0,
      } as never,
      { encryptionSecret: 'x'.repeat(32), verificationOrigin: 'https://openkey.so' },
    );
    await expect(
      devSvc.start(
        {
          deviceSecretHash: Buffer.alloc(32, 4).toString('base64url'),
          codeChallenge: Buffer.alloc(32, 5).toString('base64url'),
          sessionDid: 'did:key:z1',
          publicJwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.alloc(32, 1).toString('base64url') },
          relayPublicJwk: { kty: 'EC', crv: 'P-256', x: Buffer.alloc(32, 2).toString('base64url'), y: Buffer.alloc(32, 3).toString('base64url') },
          permissions: [{ service: 'tinycloud.kv', space: 'applications', path: 'notes/', actions: ['tinycloud.kv/get'] }],
          reason: ORG_STATEMENT,
          nodeOrigin: 'https://node.tinycloud.xyz',
          shareOrigin: 'https://share.tinycloud.xyz',
        },
        '127.0.0.1',
      ),
    ).rejects.toThrow(DeviceAuthorizationError);

    await expect(
      devSvc.approve('dev_1', USER_ID, { payload: ORG_STATEMENT }),
    ).rejects.toThrow(DeviceAuthorizationError);

    // 9. signManagedKey backstop
    await expect(
      signManagedKey({ userId: USER_ID, sealingContext: null }, 'sealed', ORG_STATEMENT),
    ).rejects.toThrow();
    await expect(
      signManagedKey({ userId: USER_ID, sealingContext: null }, 'sealed', ORG_STATEMENT_HEX),
    ).rejects.toThrow();
  });
});
