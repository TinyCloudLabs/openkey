import './tc1777-test-env';
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import { createMiddleware } from 'hono/factory';
import { mockModules, replaceModules } from './mock-module';
import { EMAIL_DOMAIN_REQUIREMENT, NONCE, harness } from './present-credential-fixtures';

let signedIn = true;
const keyQueries: Record<string, unknown>[] = [];
let keyRows: (query: { where: Record<string, unknown> }) => unknown = () => null;
const fakeDb: Record<string, unknown> = {
  ethereumKey: {
    findFirst: async (query: { where: Record<string, unknown> }) => {
      keyQueries.push(query);
      return keyRows(query);
    },
  },
};
const savedEnv = { WEBAUTHN_ORIGIN: process.env.WEBAUTHN_ORIGIN, CORS_ORIGIN: process.env.CORS_ORIGIN };

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      if (!signedIn) return c.json({ error: 'Unauthorized' }, 401);
      c.set('user', { id: 'user-1', email: 'owner@example.test' });
      c.set('session', { id: 'session-1', userId: 'user-1', expiresAt: new Date(Date.now() + 3_600_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => fakeDb }),
  '@openkey/tee': () => ({ createTeeClient: () => ({}) }),
});

const { createPresentCredentialRouter, livePresentCredentialDeps } = await import('../routes/present-credential?present-credential-routes' as string) as typeof import('../routes/present-credential');
const { createPresentCredentialService } = await import('../services/present-credential');

beforeAll(() => {
  process.env.WEBAUTHN_ORIGIN = 'https://openkey.test';
  process.env.CORS_ORIGIN = 'https://openkey.test';
});
afterAll(() => {
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

function app() {
  const h = harness();
  const router = createPresentCredentialRouter(createPresentCredentialService(h.deps));
  const root = new Hono();
  root.route('/api/present-credential', router);
  return { h, root };
}

const post = (root: Hono, path: string, body: unknown, headers: Record<string, string> = { origin: 'https://openkey.test' }) =>
  root.request(`/api/present-credential${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });

describe('presentCredential routes', () => {
  test('every route needs an OpenKey browser origin', async () => {
    const { h, root } = app();
    for (const path of ['/prepare', '/offer', '/acquire-start', '/acquire-complete', '/sign']) {
      expect((await post(root, path, {}, {})).status).toBe(403);
      expect((await post(root, path, {}, { origin: 'https://shop.example.com' })).status).toBe(403);
    }
    expect(h.store.reads).toEqual([]);
  });

  test('every route needs a session', async () => {
    const { root } = app();
    signedIn = false;
    try {
      for (const path of ['/prepare', '/offer', '/acquire-start', '/acquire-complete', '/sign']) {
        expect((await post(root, path, {})).status).toBe(401);
      }
    } finally {
      signedIn = true;
    }
  });

  test('prepare and sign answer for the signed-in account; refusals carry a code', async () => {
    const { h, root } = app();
    const prepare = await post(root, '/prepare', { audience: 'shop.example.com', requirement: EMAIL_DOMAIN_REQUIREMENT });
    expect(prepare.status).toBe(200);
    const ready = await prepare.json() as { intentId: string; accountDid: string };
    expect(ready.accountDid).toBe(h.owner.did);

    const refused = await post(root, '/sign', { intentId: ready.intentId, challenge: { kind: 'held', nonce: NONCE, message: 'x' } });
    expect(refused.status).toBe(400);
    expect(await refused.json()).toMatchObject({ code: 'invalid_challenge' });

    const ended = await post(root, '/sign', { intentId: 'x'.repeat(32), challenge: { kind: 'held', nonce: NONCE } });
    expect(ended.status).toBe(404);
    expect(await ended.json()).toMatchObject({ code: 'request_ended' });
  });

  test('a passkey refusal is a 403 with a fresh offer', async () => {
    const { h, root } = app();
    h.state.passkey = () => 'required';
    const offer = await (await post(root, '/offer', { audience: 'shop.example.com' })).json() as { intentId: string };
    const response = await post(root, '/sign', {
      intentId: offer.intentId,
      challenge: { kind: 'owner', challengeId: 'chal_0123456789abcdef', nonce: NONCE, issuedAt: '2026-12-18T11:59:30.123Z', expiresAt: '2026-12-18T12:04:30.456Z' },
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ code: 'passkey_approval_required', passkey: { required: true } });
    expect(h.signed).toEqual([]);
  });

  test('an embedded frame session token is read without the cookie', async () => {
    const { root } = app();
    const response = await post(root, '/offer', { audience: 'shop.example.com' }, {
      origin: 'https://openkey.test', authorization: 'Bearer token', cookie: 'session=1',
    });
    expect(response.status).toBe(200);
  });

  test('with no key id, the account answers with its primary key, else its oldest active wallet', async () => {
    const deps = livePresentCredentialDeps();
    const primary = { id: 'key-1', userId: 'user-1', address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', keyType: 'MANAGED', sealedBlob: 'sealed', sealingContext: null };
    const wallet = { ...primary, id: 'wallet-1', keyType: 'EXTERNAL', sealedBlob: null };
    keyQueries.length = 0;
    keyRows = (query) => (query.where.keyType === 'MANAGED' ? primary : wallet);
    expect(await deps.findPrimaryKey('user-1')).toEqual(primary);
    expect(keyQueries).toHaveLength(1);
    expect(keyQueries[0]).toMatchObject({ where: { userId: 'user-1', custody: 'PERSONAL', keyType: 'MANAGED', archivedAt: null, isCanonicalTinyCloud: true } });

    keyQueries.length = 0;
    keyRows = (query) => (query.where.keyType === 'EXTERNAL' ? wallet : null);
    expect(await deps.findPrimaryKey('user-1')).toEqual(wallet);
    expect(keyQueries).toHaveLength(2);
    expect(keyQueries[1]).toEqual({
      where: { userId: 'user-1', custody: 'PERSONAL', keyType: 'EXTERNAL', archivedAt: null },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      select: { id: true, userId: true, address: true, keyType: true, sealedBlob: true, sealingContext: true },
    });

    keyQueries.length = 0;
    keyRows = () => null;
    expect(await deps.findPrimaryKey('user-1')).toBeNull();
    expect(keyQueries).toHaveLength(2);
    expect(typeof deps.signEmailVerificationContext).toBe('function');
  });
});
