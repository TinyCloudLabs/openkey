// Route-level biometric guards: each route answers a biometric request it must refuse with 403 and the exact guard
// code, before the key is looked up or unsealed. Details: TC-4606.
import './tc1777-test-env';
import { afterAll, beforeAll, beforeEach, describe, expect, mock, test } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import { createMiddleware } from 'hono/factory';
import { privateKeyToAccount } from 'viem/accounts';
import { prepareSession } from '@tinycloud/node-sdk-wasm';
import { signerFromJwk } from '@tinycloud/share-envelope/links';
import { mockModules, replaceModules } from './mock-module';
import {
  setBiometricReleaseProvider,
  type BiometricReleaseProvider,
} from '../services/biometric-guards';

const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const address = privateKeyToAccount(privateKey).address;
const user = { id: 'user_bio', email: 'bio@example.test' };
const OWNER = `did:pkh:eip155:1:${address}`;
const space = (name: string) => `tinycloud:pkh:eip155:1:${address}:${name}`;
const SITE = 'https://app.example.test';
const DAY_MS = 86_400_000;
const JWK = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };

let calls: string[] = [];
const unseal = mock(async () => { calls.push('unseal'); return privateKey; });
const keyRecord = {
  id: 'key_bio', userId: user.id, address, keyType: 'MANAGED' as const, sealedBlob: 'sealed-private-key',
  sealingContext: null, archivedAt: null,
};
const prisma = {
  ethereumKey: {
    findFirst: mock(async () => { calls.push('key_lookup'); return keyRecord; }),
    findMany: mock(async () => { calls.push('key_lookup'); return [keyRecord]; }),
    findUnique: mock(async () => { calls.push('key_lookup'); return keyRecord; }),
  },
  user: { findUnique: mock(async () => ({ autoSignEnabled: true })) },
  tinyCloudBootstrapState: { findUnique: mock(async () => ({ status: 'complete' })), findFirst: mock(async () => ({ status: 'complete' })) },
  approvalRequest: {
    upsert: mock(async () => { calls.push('approval_store'); throw new Error('the approval store is not reached'); }),
    create: mock(async () => { calls.push('approval_store'); throw new Error('the approval store is not reached'); }),
    findUnique: mock(async () => { calls.push('approval_store'); return null; }),
  },
};

// Approval request: an app's signed link resolves to this request.
const pair = generateKeyPairSync('ed25519');
const publicJwk = pair.publicKey.export({ format: 'jwk' });
const signer = signerFromJwk(pair.privateKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string });
const relay = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const relayJwk = await crypto.subtle.exportKey('jwk', relay.publicKey);
const REQUEST_ID = 'abcdefghijklmnopqrstuvwxyz';
const REFERENCE = `/a/${REQUEST_ID}#v=4&k=${'A'.repeat(43)}&c=bafkrei${'a'.repeat(52)}`;
let approvalValue: Record<string, unknown> = {};
const approvalRequest = (permissions: unknown[], grantLifetimeSeconds: number) => ({
  issuer: signer.did, requestVersion: 1, targetDid: signer.did,
  targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x },
  nodeOrigin: 'https://node.example.test',
  permissions,
  grantLifetimeSeconds,
  resultEncryptionPublicJwk: { kty: 'EC', crv: 'P-256', x: relayJwk.x, y: relayJwk.y },
});

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', user);
      c.set('session', { id: 'session_bio', userId: user.id, expiresAt: new Date(Date.now() + 60_000) });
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
      return { ...wallet, signMessage: async (input: { message: string }) => { calls.push('sign'); return wallet.signMessage(input); } };
    },
    generatePrivateKey: () => privateKey,
    getAddressFromPrivateKey: () => address,
  }),
  '../services/tinycloud-bootstrap': () => ({ ensureTinyCloudBootstrapForApprovedSign: mock(async () => ({ status: 'complete' as const })) }),
  '@tinycloud/share-envelope/links': () => ({
    resolveLink: async () => ({
      type: 'openkey-approval-request',
      header: { bodyCid: `bafkrei${'a'.repeat(52)}`, issuer: signer.did, expiresAt: new Date(Date.now() + 3600_000).toISOString() },
      value: approvalValue,
    }),
  }),
});

let releaseActive = true;
const release: BiometricReleaseProvider = { hasActiveBiometricRelease: async () => releaseActive };
let previousProvider: BiometricReleaseProvider;
const savedOnSign = process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN;

type Router = { request: (path: string, init: RequestInit) => Response | Promise<Response> };
let keysRouter: Router;
let delegateRouter: Router;
let approvalRouter: Router;

beforeAll(async () => {
  process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN = 'off';
  previousProvider = setBiometricReleaseProvider(release);
  // Loaded after the module mocks above, under file-specific specifiers so no other test file's copy is reused.
  ({ keysRouter } = await import('../routes/keys?biometric-routes' as string));
  ({ delegateRouter } = await import('../routes/delegate?biometric-routes' as string));
  ({ approvalRequestRouter: approvalRouter } = await import('../routes/approval-requests?biometric-routes' as string));
});
afterAll(() => {
  setBiometricReleaseProvider(previousProvider);
  if (savedOnSign === undefined) delete process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN;
  else process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN = savedOnSign;
});
beforeEach(() => {
  calls = [];
  releaseActive = true;
  unseal.mockClear();
  prisma.ethereumKey.findFirst.mockClear();
});

const MATCH = { [`${space('biometrics')}/biometrics/voiceprint`]: ['biometrics.voiceprint/match'] };
const RAW_READ = { [`${space('biometrics')}/kv/voiceprint`]: ['tinycloud.kv/get'] };
const RAW_DECRYPT = { [`urn:tinycloud:encryption:${OWNER}:default/biometrics/voiceprint`]: ['tinycloud.encryption/decrypt'] };
const NOTES_READ = { [`${space('default')}/kv/notes`]: ['tinycloud.kv/get'] };

function siweFor(rawAbilities: Record<string, string[]>, lifetimeMs = 30 * DAY_MS): string {
  const now = new Date();
  return prepareSession({
    address, chainId: 1, domain: new URL(SITE).host, issuedAt: now.toISOString(),
    expirationTime: new Date(now.getTime() + lifetimeMs).toISOString(),
    spaceId: space('biometrics'), jwk: JWK, abilities: {} as never, rawAbilities,
  } as Parameters<typeof prepareSession>[0]).siwe;
}
const hex = (text: string) => `0x${Buffer.from(text, 'utf8').toString('hex')}`;

async function json(response: Response): Promise<{ status: number; body: Record<string, unknown> }> {
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}
const post = (router: Router, path: string, body: unknown) => router.request(path, {
  method: 'POST', headers: { 'content-type': 'application/json', origin: 'http://localhost:5173' }, body: JSON.stringify(body),
});

describe('POST /api/keys/:keyId/sign', () => {
  const sign = async (message: string, format: 'personal_sign' | 'raw') =>
    json(await post(keysRouter, `/${keyRecord.id}/sign`, { message, format, requestOrigin: SITE, elevatedAcknowledged: true }));
  const bothForms = (siwe: string) => [[siwe, 'personal_sign'], [hex(siwe), 'raw']] as const;

  const REFUSED: Array<[string, () => string, string, boolean]> = [
    ['raw template read', () => siweFor({ ...MATCH, ...RAW_READ }), 'biometric_raw_template_export_forbidden', true],
    ['raw template decrypt', () => siweFor(RAW_DECRYPT), 'biometric_raw_template_export_forbidden', true],
    ['biometric match bundled with a notes read', () => siweFor({ ...MATCH, ...NOTES_READ }), 'biometric_unbundled_consent_required', true],
    ['match for more than 365 days', () => siweFor(MATCH, 366 * DAY_MS), 'biometric_expiry_exceeds_limit', true],
    ['match without an active biometric release', () => siweFor(MATCH), 'biometric_release_required', false],
  ];
  test.each(REFUSED)('%s is refused as text and as hex, before the key lookup and unseal', async (_name, build, code, release) => {
    releaseActive = release;
    for (const [message, format] of bothForms(build())) {
      const reply = await sign(message, format);
      expect([format, reply.status]).toEqual([format, 403]);
      expect(reply.body.code).toBe(code);
    }
    expect(prisma.ethereumKey.findFirst).not.toHaveBeenCalled();
    expect(unseal).not.toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  test('match-only access with an active biometric release passes the biometric guard', async () => {
    const reply = await sign(siweFor(MATCH), 'personal_sign');
    expect(reply.body.code === undefined || !String(reply.body.code).startsWith('biometric_')).toBe(true);
    expect(prisma.ethereumKey.findFirst).toHaveBeenCalled();
  });

  test('a request without biometric data is not held by the biometric guard', async () => {
    releaseActive = false;
    const reply = await sign(siweFor(NOTES_READ), 'personal_sign');
    expect(String(reply.body.code ?? '')).not.toMatch(/^biometric_/);
  });
});

describe('POST /api/approval-requests/:id/load', () => {
  const load = async () => json(await post(approvalRouter, `/approval-requests/${REQUEST_ID}/load`, { reference: REFERENCE }));
  const match = { service: 'tinycloud.biometrics', space: space('biometrics'), path: 'voiceprint', actions: ['biometrics.voiceprint/match'] };

  test('raw template access is refused before the request is stored', async () => {
    approvalValue = approvalRequest([{ service: 'tinycloud.kv', space: space('biometrics'), path: 'voiceprint', actions: ['tinycloud.kv/get'] }], 3600);
    const reply = await load();
    expect(reply.status).toBe(403);
    expect(reply.body.code).toBe('biometric_raw_template_export_forbidden');
    expect(calls).toEqual([]);
  });
  test('a biometric grant bundled with another grant is refused', async () => {
    approvalValue = approvalRequest([match, { service: 'tinycloud.kv', space: space('default'), path: 'notes', actions: ['tinycloud.kv/get'] }], 3600);
    const reply = await load();
    expect(reply.status).toBe(403);
    expect(reply.body.code).toBe('biometric_unbundled_consent_required');
  });
  test('a biometric grant longer than 365 days is refused', async () => {
    approvalValue = approvalRequest([match], 366 * 86_400);
    const reply = await load();
    expect(reply.status).toBe(403);
    expect(reply.body.code).toBe('biometric_expiry_exceeds_limit');
  });
});

describe('POST /api/delegate/authorize-sign-prepare and -preview', () => {
  const prepare = async (siwe: string, extra: Record<string, unknown> = {}) => json(await post(delegateRouter, '/authorize-sign-prepare', {
    keyId: keyRecord.id, siwe, jwk: JWK, host: 'https://node.example.test', requestOrigin: SITE, ...extra,
  }));

  test.each([
    ['raw template read', () => siweFor({ ...MATCH, ...RAW_READ }), 'biometric_raw_template_export_forbidden', true],
    ['biometric match bundled with a notes read', () => siweFor({ ...MATCH, ...NOTES_READ }), 'biometric_unbundled_consent_required', true],
    ['match for more than 365 days', () => siweFor(MATCH, 366 * DAY_MS), 'biometric_expiry_exceeds_limit', true],
    ['match without an active biometric release', () => siweFor(MATCH), 'biometric_release_required', false],
  ] as Array<[string, () => string, string, boolean]>)('prepare refuses %s before a context is issued', async (_name, build, code, release) => {
    releaseActive = release;
    const reply = await prepare(build());
    expect(reply.status).toBe(403);
    expect(reply.body.code).toBe(code);
    expect(reply.body.authorizationContextToken).toBeUndefined();
    expect(unseal).not.toHaveBeenCalled();
  });

  test('when the owner picks the expiry, prepare leaves the lifetime to the preview, which refuses more than 365 days', async () => {
    const prepared = await prepare(siweFor(MATCH, 400 * DAY_MS), { expiryChangeable: true });
    expect(prepared.status, JSON.stringify(prepared.body)).toBe(200);
    const preview = async (expirationTime?: string) => json(await post(delegateRouter, '/authorize-sign-preview', {
      authorizationContextToken: prepared.body.authorizationContextToken, selectedActionIds: prepared.body.allowedActionIds,
      ...(expirationTime ? { expirationTime } : {}),
    }));
    const kept = await preview();
    expect(kept.status).toBe(403);
    expect(kept.body.code).toBe('biometric_expiry_exceeds_limit');
    const picked = await preview(new Date(Date.now() + 366 * DAY_MS).toISOString());
    expect(picked.status).toBe(403);
    expect(picked.body.code).toBe('biometric_expiry_exceeds_limit');
    const shortened = await preview(new Date(Date.now() + 30 * DAY_MS).toISOString());
    expect(shortened.status, JSON.stringify(shortened.body)).toBe(200);
    expect(unseal).not.toHaveBeenCalled();
  });

  test('the preview refuses when the biometric release ended after prepare', async () => {
    const prepared = await prepare(siweFor(MATCH));
    expect(prepared.status, JSON.stringify(prepared.body)).toBe(200);
    releaseActive = false;
    const reply = await json(await post(delegateRouter, '/authorize-sign-preview', {
      authorizationContextToken: prepared.body.authorizationContextToken, selectedActionIds: prepared.body.allowedActionIds,
    }));
    expect(reply.status).toBe(403);
    expect(reply.body.code).toBe('biometric_release_required');
  });
});

describe('POST /api/delegate/sign (Auto-Sign)', () => {
  test('a biometric request is sent to the approval screen and nothing is signed', async () => {
    const reply = await json(await post(delegateRouter, '/sign', {
      address, chainId: 1, message: siweFor(MATCH), type: 'siwe', keyId: keyRecord.id,
    }));
    expect(reply.body).toMatchObject({ approved: false, needsApproval: true, code: 'biometric_explicit_consent_required' });
    expect(unseal).not.toHaveBeenCalled();
    expect(calls).not.toContain('sign');
  });
});
