// Preset approval links (`/delegate?preset=<id>&did=<did:key>`): /prepare, the
// managed POST / and the external-wallet /complete expand the preset from
// @openkey/capability-review and take the session key from `did`.

import './tc1777-test-env';
import { beforeAll, beforeEach, describe, expect, mock, test } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import { createMiddleware } from 'hono/factory';
import { privateKeyToAccount } from 'viem/accounts';
import {
  buildSummaryStatements,
  encodeBase58btc,
  parseCapabilityReview,
  permissionPreset,
  presetPermissionEntries,
} from '@openkey/capability-review';
import type { delegateRouter, setDelegateSignerAuthMiddlewareForTests } from '../routes/delegate';
import type { _resetAuthorizationContextStoreForTests } from '../services/authorization-signing';
import { mockModules, replaceModules } from './mock-module';

const walletKey = '0x1111111111111111111111111111111111111111111111111111111111111111';
const wallet = privateKeyToAccount(walletKey);
const user = { id: 'user_1', email: 'alice@example.test' };
const host = 'https://node.tinycloud.xyz';
const day = 24 * 60 * 60 * 1000;
const PRESET = 'courier-manager.1';
const preset = permissionPreset(PRESET)!;

function sessionKey() {
  const x = (generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { x: string }).x;
  const did = `did:key:z${encodeBase58btc(Uint8Array.from([0xed, 0x01, ...Buffer.from(x, 'base64url')]))}`;
  return { did, jwk: { kty: 'OKP', crv: 'Ed25519', x } };
}
const session = sessionKey();
const other = sessionKey();

// An externally held wallet key (prepare + complete) and a managed key (POST /) for the same address.
const externalKey = {
  id: 'key_ext', userId: user.id, address: wallet.address, keyType: 'EXTERNAL', archivedAt: null, sealedBlob: null, sealingContext: null,
};
const managedKey = {
  id: 'key_managed', userId: user.id, address: wallet.address, keyType: 'MANAGED', archivedAt: null, sealedBlob: 'sealed-blob', sealingContext: null,
};
const keyFor = (args?: { where?: { id?: string } }) => (args?.where?.id === managedKey.id ? managedKey : externalKey);

const prisma = {
  ethereumKey: {
    findFirst: mock(async (args?: { where?: { id?: string } }) => keyFor(args)),
    findMany: mock(async () => [externalKey, managedKey]),
    findUnique: mock(async (args?: { where?: { id?: string } }) => keyFor(args)),
  },
  user: { findUnique: mock(async () => ({ autoSignEnabled: true })) },
  tinyCloudBootstrapState: {},
  appSignInDay: { upsert: mock(async () => null), deleteMany: mock(async () => null) },
};
const activateSessionWithHost = mock(async () => ({ success: true }));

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
    unseal: mock(async () => walletKey),
    createWalletFromPrivateKey: (key: string) => privateKeyToAccount(key as `0x${string}`),
    generatePrivateKey: () => walletKey,
    getAddressFromPrivateKey: () => wallet.address,
  }),
  '@tinycloud/sdk-core': () => ({ activateSessionWithHost }),
  '../services/manifest-origin-fetch': () => ({
    fetchAndBindWellKnownManifest: mock(async () => ({ ok: false, reason: 'not fetched in this test' })),
  }),
});

let router: typeof delegateRouter;
let resetContexts: typeof _resetAuthorizationContextStoreForTests;

beforeAll(async () => {
  let setSignerAuth: typeof setDelegateSignerAuthMiddlewareForTests;
  // Loaded after the module mocks, under a file-specific query, per the API test convention.
  ({ delegateRouter: router, setDelegateSignerAuthMiddlewareForTests: setSignerAuth } = await import(
    '../routes/delegate?permission-preset-routes' as string
  ));
  ({ _resetAuthorizationContextStoreForTests: resetContexts } = await import(
    '../services/authorization-signing?permission-preset-routes' as string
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
  resetContexts?.();
  activateSessionWithHost.mockClear();
});

async function post(path: string, body: Record<string, unknown>) {
  const res = await router.request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, text, body: JSON.parse(text) as Record<string, any> };
}

type Reply = Awaited<ReturnType<typeof post>>;
const expiryLine = (siwe: string) => /^Expiration Time: (.+)$/m.exec(siwe)?.[1] ?? '';
const lifetime = (prepared: Reply) => Date.parse(expiryLine(prepared.body.prepared.siwe)) - Date.now();
const presetBody = (extra: Record<string, unknown> = {}) => ({ keyId: externalKey.id, preset: PRESET, did: session.did, host, linkDelivery: 'paste', ...extra });
/** The same request as a full link: permissions, reason and the session JWK in the URL. */
const fullLinkBody = (extra: Record<string, unknown> = {}) => ({
  keyId: externalKey.id, jwk: session.jwk, host, linkDelivery: 'paste', permissions: presetPermissionEntries(preset), reason: preset.reason, ...extra,
});
const resources = (siwe: string) => siwe.slice(siwe.indexOf('\nResources:'));
const plainWords = (siwe: string) => buildSummaryStatements(parseCapabilityReview({
  message: siwe,
  signer: { label: 'Test signer', address: wallet.address, chainId: 1, provenance: 'managed' },
  editable: true,
  metadataTrust: { status: 'unsigned', reason: 'no manifest' },
  reason: { text: preset.reason, source: 'caller' },
  requester: {
    displayName: 'cli.tinycloud.xyz', verifiedOrigin: null, appId: null, manifestName: null, manifestNameProvenance: 'none',
    manifestId: null, manifestIdProvenance: 'none', manifestDigest: null, domainWarning: false, originWarning: false,
  },
}).permissions).map((row) => [row.primaryText, row.severity, row.unmapped]);

/** The `/complete` body the web's external-wallet path sends for a preset link. */
async function presetCompleteBody(prepared: Reply, extra: Record<string, unknown> = {}) {
  return {
    prepared: prepared.body.prepared,
    signature: await wallet.signMessage({ message: prepared.body.prepared.siwe }),
    host,
    jwk: session.jwk,
    edited: false,
    preset: PRESET,
    did: session.did,
    authorizationContextToken: prepared.body.authorizationContext.token,
    selectedActionIds: prepared.body.selectedActionKeys,
    ...extra,
  };
}

/** The versioned managed `POST /` body the web sends to finish a prepared preset link. */
const versionedApproval = (prepared: Reply, fields: Record<string, unknown>) => ({
  ...fields,
  keyId: managedKey.id,
  jwk: session.jwk,
  protocolVersion: 1,
  prepared: prepared.body.prepared,
  authorizationContextToken: prepared.body.authorizationContext.token,
  selectedActionIds: prepared.body.selectedActionKeys,
});

describe('a preset link prepares exactly what the full link prepares', () => {
  test('the same grants, the same plain words, and the session key from did', async () => {
    const fromPreset = await post('/prepare', presetBody());
    const fromFull = await post('/prepare', fullLinkBody({ expiry: '30d' }));
    expect(fromPreset.status, fromPreset.text).toBe(200);
    expect(fromFull.status, fromFull.text).toBe(200);
    expect(fromPreset.body.jwk).toEqual(session.jwk);
    expect(fromPreset.body.prepared.jwk).toEqual(session.jwk);
    expect(resources(fromPreset.body.prepared.siwe)).toBe(resources(fromFull.body.prepared.siwe));
    expect(fromPreset.body.permissions).toEqual(fromFull.body.permissions);
    expect(fromPreset.body.selectedActionKeys).toEqual(fromFull.body.selectedActionKeys);
    const words = plainWords(fromPreset.body.prepared.siwe);
    expect(words).toEqual(plainWords(fromFull.body.prepared.siwe));
    expect(words.map(([text]) => text)).toEqual(expect.arrayContaining([
      'Create Courier rooms', 'Join your Courier rooms', 'Read, write, list and delete your Courier data', 'Remove access you gave',
    ]));
    expect(words.every(([, , unmapped]) => unmapped === false)).toBe(true);
  });

  test('a matching jwk next to did is accepted', async () => {
    const prepared = await post('/prepare', presetBody({ jwk: { ...session.jwk, kid: 'session' } }));
    expect(prepared.status, prepared.text).toBe(200);
    expect(prepared.body.jwk).toEqual(session.jwk);
  });
});

describe('preset expiry', () => {
  test('a link with no expiry gets the preset default of 30 days', async () => {
    const prepared = await post('/prepare', presetBody());
    expect(prepared.status, prepared.text).toBe(200);
    expect(lifetime(prepared)).toBeLessThanOrEqual(30 * day);
    expect(lifetime(prepared)).toBeGreaterThan(30 * day - 60_000);
  });

  test('a link expiry up to 30 days is used as is', async () => {
    for (const [expiry, ms] of [['14d', 14 * day], ['30d', 30 * day], ['720h', 30 * day], ['2592000000', 30 * day]] as const) {
      const prepared = await post('/prepare', presetBody({ expiry }));
      expect(prepared.status, prepared.text).toBe(200);
      expect(lifetime(prepared)).toBeLessThanOrEqual(ms);
      expect(lifetime(prepared)).toBeGreaterThan(ms - 60_000);
    }
  });

  test('a link expiry above 30 days is refused, not shortened', async () => {
    for (const expiry of ['31d', '2592000001', '5w', '365d']) {
      for (const path of ['/prepare', '/']) {
        const keyId = path === '/' ? managedKey.id : externalKey.id;
        const res = await post(path, presetBody({ keyId, expiry }));
        expect(res.status, `${path} ${expiry}`).toBe(400);
        expect(res.body.code).toBe('invalid_expiry');
        expect(res.body.error).not.toContain('\u2014');
      }
    }
    expect(activateSessionWithHost).not.toHaveBeenCalled();
  });

  test('picking 14 days on a link with no expiry is accepted', async () => {
    for (const linkExpiry of [undefined, '']) {
      const prepared = await post('/prepare', presetBody({ expiry: '1209600s', expiryChosen: true, linkExpiry }));
      expect(prepared.status, prepared.text).toBe(200);
      expect(lifetime(prepared)).toBeLessThanOrEqual(14 * day);
      expect(lifetime(prepared)).toBeGreaterThan(14 * day - 60_000);
    }
    // Without the preset, the same pick on a link with no expiry is held to the 7-day default.
    const full = await post('/prepare', fullLinkBody({ expiry: '1209600s', expiryChosen: true, linkExpiry: '' }));
    expect(full.status).toBe(400);
    expect(full.body.code).toBe('expiry_exceeds_link');
  });

  test('a pick longer than the link is refused', async () => {
    const overDefault = await post('/prepare', presetBody({ expiry: '31d', expiryChosen: true }));
    expect(overDefault.status).toBe(400);
    expect(overDefault.body.code).toBe('expiry_exceeds_link');
    const overLink = await post('/prepare', presetBody({ expiry: '15d', expiryChosen: true, linkExpiry: '14d' }));
    expect(overLink.status).toBe(400);
    expect(overLink.body.code).toBe('expiry_exceeds_link');
    const overMax = await post('/prepare', presetBody({ expiry: '7d', expiryChosen: true, linkExpiry: '31d' }));
    expect(overMax.status).toBe(400);
    expect(overMax.body.code).toBe('invalid_expiry');
  });

  test('a link without a preset keeps the 30-day clamp', async () => {
    const prepared = await post('/prepare', fullLinkBody({ expiry: '365d' }));
    expect(prepared.status, prepared.text).toBe(200);
    expect(lifetime(prepared)).toBeLessThanOrEqual(30 * day);
    expect(lifetime(prepared)).toBeGreaterThan(30 * day - 60_000);
  });
});

describe('external-wallet /complete', () => {
  test('approves a preset link with the preset permissions', async () => {
    const prepared = await post('/prepare', presetBody());
    expect(prepared.status, prepared.text).toBe(200);
    const completed = await post('/complete', await presetCompleteBody(prepared));
    expect(completed.status, completed.text).toBe(200);
    expect(completed.body.jwk).toEqual(session.jwk);
    expect(completed.body.expiresAt).toBe(expiryLine(prepared.body.prepared.siwe));
  });

  test('refuses client permissions or reason next to the preset', async () => {
    const prepared = await post('/prepare', presetBody());
    for (const extra of [{ permissions: presetPermissionEntries(preset) }, { reason: preset.reason }, { permissions: [] }, { reason: '' }]) {
      const completed = await post('/complete', await presetCompleteBody(prepared, extra));
      expect(completed.status).toBe(400);
      expect(completed.body.code).toBe('invalid_preset_request');
    }
  });

  test('refuses a signed approval that lasts longer than the preset allows', async () => {
    const long = { expiry: '31d', expiryChosen: true, expiryChangeable: true };
    const prepared = await post('/prepare', fullLinkBody(long));
    expect(prepared.status, prepared.text).toBe(200);
    expect(lifetime(prepared)).toBeGreaterThan(30 * day);
    const completed = await post('/complete', await presetCompleteBody(prepared));
    expect(completed.status, completed.text).toBe(400);
    expect(completed.body.code).toBe('invalid_expiry');
    expect(completed.body.error).not.toContain('\u2014');
    expect(activateSessionWithHost).not.toHaveBeenCalled();
  });

  test('completes a 14-day pick on a link with no expiry', async () => {
    const prepared = await post('/prepare', presetBody({ expiry: '1209600s', expiryChosen: true, linkExpiry: '30d' }));
    const completed = await post('/complete', await presetCompleteBody(prepared));
    expect(completed.status, completed.text).toBe(200);
    expect(completed.body.expiresAt).toBe(expiryLine(prepared.body.prepared.siwe));
  });

  test('refuses a jwk that is not the key did names', async () => {
    const prepared = await post('/prepare', presetBody());
    const completed = await post('/complete', await presetCompleteBody(prepared, { jwk: other.jwk }));
    expect(completed.status).toBe(400);
    expect(completed.body.code).toBe('invalid_preset_request');
  });
});

describe('managed POST /', () => {
  test('approves a preset link with the preset permissions and the 30-day default', async () => {
    const res = await post('/', presetBody({ keyId: managedKey.id }));
    expect(res.status, res.text).toBe(200);
    expect(res.body.jwk).toEqual(session.jwk);
    const lasts = Date.parse(res.body.expiresAt) - Date.now();
    expect(lasts).toBeLessThanOrEqual(30 * day);
    expect(lasts).toBeGreaterThan(30 * day - 60_000);
  });

  test('accepts picking 14 days on a link with no expiry', async () => {
    const res = await post('/', presetBody({ keyId: managedKey.id, expiry: '1209600s', expiryChosen: true }));
    expect(res.status, res.text).toBe(200);
    const lasts = Date.parse(res.body.expiresAt) - Date.now();
    expect(lasts).toBeLessThanOrEqual(14 * day);
    expect(lasts).toBeGreaterThan(14 * day - 60_000);
  });

  test('approves the prepared preset message', async () => {
    const prepared = await post('/prepare', presetBody({ keyId: managedKey.id }));
    expect(prepared.status, prepared.text).toBe(200);
    const res = await post('/', versionedApproval(prepared, presetBody()));
    expect(res.status, res.text).toBe(200);
    expect(res.body.siwe).toBe(prepared.body.prepared.siwe);
    expect(res.body.expiresAt).toBe(expiryLine(prepared.body.prepared.siwe));
    expect(res.body.jwk).toEqual(session.jwk);
    expect(activateSessionWithHost).toHaveBeenCalledTimes(1);
  });

  test('refuses a prepared message that lasts longer than the preset allows and keeps its context', async () => {
    const long = fullLinkBody({ keyId: managedKey.id, expiry: '31d', expiryChosen: true, expiryChangeable: true });
    const prepared = await post('/prepare', long);
    expect(prepared.status, prepared.text).toBe(200);
    expect(lifetime(prepared)).toBeGreaterThan(30 * day);
    const refused = await post('/', versionedApproval(prepared, presetBody()));
    expect(refused.status, refused.text).toBe(400);
    expect(refused.body.code).toBe('invalid_expiry');
    expect(refused.body.error).not.toContain('\u2014');
    expect(activateSessionWithHost).not.toHaveBeenCalled();
    // The context is still there: the full link it was prepared for completes with the same token, once.
    const completed = await post('/', versionedApproval(prepared, long));
    expect(completed.status, completed.text).toBe(200);
    expect(completed.body.siwe).toBe(prepared.body.prepared.siwe);
    expect((await post('/', versionedApproval(prepared, long))).status).toBe(400);
  });
});

describe('preset refusals on every route', () => {
  const routes = [
    ['/prepare', () => presetBody()],
    ['/', () => presetBody({ keyId: managedKey.id })],
    ['/complete', () => ({ ...presetBody(), prepared: { siwe: 'x' }, signature: '0x', jwk: session.jwk })],
  ] as const;
  const cases: Array<[string, Record<string, unknown>, string]> = [
    ['an empty preset', { preset: '' }, 'invalid_preset'],
    ['an unknown preset', { preset: 'courier-manager.2' }, 'invalid_preset'],
    ['a made-up preset', { preset: 'everything.1' }, 'invalid_preset'],
    ['a non-string preset', { preset: ['courier-manager.1'] }, 'invalid_preset'],
    ['permissions', { permissions: presetPermissionEntries(preset) }, 'invalid_preset_request'],
    ['a reason', { reason: 'Something else' }, 'invalid_preset_request'],
    ['an approval request', { approvalRequestId: 'req_1' }, 'invalid_preset_request'],
    ['a device transaction', { deviceTransactionId: 'dev_1' }, 'invalid_preset_request'],
    ['expiryChangeable', { expiryChangeable: true }, 'invalid_preset_request'],
    ['a callback', { linkCallback: 'http://127.0.0.1:8080/callback' }, 'invalid_preset_request'],
    ['a requester origin', { requesterOrigin: 'https://example.com' }, 'invalid_preset_request'],
    ['no did', { did: undefined }, 'invalid_preset_request'],
    ['a garbled did', { did: `${session.did.slice(0, -3)}0OI` }, 'invalid_preset_request'],
    ['a truncated did', { did: session.did.slice(0, -4) }, 'invalid_preset_request'],
    ['a did URL', { did: `${session.did}#${session.did.slice(8)}` }, 'invalid_preset_request'],
    ['a secp256k1 did:key', { did: 'did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme' }, 'invalid_preset_request'],
    ['a did:pkh', { did: `did:pkh:eip155:1:${wallet.address}` }, 'invalid_preset_request'],
    ['a jwk for another key', { jwk: other.jwk }, 'invalid_preset_request'],
    ['a jwk on another curve', { jwk: { ...session.jwk, crv: 'X25519' } }, 'invalid_preset_request'],
  ];
  for (const [path, base] of routes) {
    test.each(cases)(`${path} refuses %s`, async (_name, extra, code) => {
      const body: Record<string, unknown> = { ...base(), ...extra };
      for (const [key, value] of Object.entries(extra)) if (value === undefined) delete body[key];
      const res = await post(path, body);
      expect(res.status, res.text).toBe(400);
      expect(res.body.code).toBe(code);
      expect(res.body.error).not.toContain('\u2014');
      expect(activateSessionWithHost).not.toHaveBeenCalled();
    });
  }

  test('an unknown preset reads as a link from another version', async () => {
    const res = await post('/prepare', presetBody({ preset: 'courier-manager.0' }));
    expect(res.body.error).toBe('This approval link is from a different version of the app that sent it. Ask it for a fresh link.');
  });
});
