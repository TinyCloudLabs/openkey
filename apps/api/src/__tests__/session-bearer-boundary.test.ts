// TC-688 / TC-689: a Better Auth session token presented as a bearer from
// outside OpenKey cannot reach key signing, key management or account routes,
// and account deletion requires a fresh passkey on a cookie session.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import { createMiddleware } from 'hono/factory';
import { mockModules, replaceModules } from './mock-module';
import { routePath } from 'hono/route';
import type { Context } from 'hono';

const OPENKEY_ORIGIN = 'https://openkey.test';
const SESSION_TOKEN = 'leaked-session-token';
const now = Date.now();

let sessionResolutions = 0;
let signCalls = 0;
let deletedUsers: string[] = [];
let lastPasskeyAt: Date | null = null;
let ownerGrantCount = 0;
let ownerGrantQueries: unknown[] = [];
let adminRevocations: unknown[] = [];
let sessionLookups: unknown[] = [];

const tx = {
  $queryRaw: async () => [],
  ethereumKey: { deleteMany: async () => ({ count: 1 }) },
  passkey: { deleteMany: async () => ({ count: 1 }) },
  session: { deleteMany: async () => ({ count: 1 }) },
  account: { deleteMany: async () => ({ count: 1 }), findMany: async () => [] },
  verification: { deleteMany: async () => ({ count: 0 }) },
  keyGrant: {
    count: async (args: { where: unknown }) => { ownerGrantQueries.push(args); return ownerGrantCount; },
    updateMany: async (args: unknown) => { adminRevocations.push(args); return { count: 0 }; },
  },
  organizationMembership: { count: async () => 0 },
  user: { delete: async ({ where }: { where: { id: string } }) => { deletedUsers.push(where.id); return {}; } },
  renewalLease: { findMany: async () => [], count: async () => 0 },
  // No biometric enrollment: deletion skips the template purge (TC-4609).
  biometricConsentRecord: { findMany: async () => [] },
};

const prisma = {
  $transaction: async (callback: (client: typeof tx) => Promise<unknown>) => callback(tx),
  keyGrant: tx.keyGrant,
  organizationMembership: tx.organizationMembership,
  // user_1 has a passkey that counts for step-up, so deletion takes the
  // passkey step-up (TC-689, TC-1198).
  passkey: {
    count: async () => 1,
    findFirst: async ({ where }: { where: { id?: string; userId?: string; countsForStepUp?: boolean } }) =>
      where.id === 'passkey_1' && where.userId === 'user_1' && where.countsForStepUp === true ? { id: 'passkey_1' } : null,
  },
  ethereumKey: {
    findMany: async () => [],
    findFirst: async () => ({
      id: 'key_1', userId: 'user_1', address: '0x0000000000000000000000000000000000000001',
      keyType: 'MANAGED', sealedBlob: 'sealed', archivedAt: null,
    }),
    updateMany: async () => ({ count: 1 }),
    count: async () => 1,
  },
  nostrKey: { findFirst: async () => null, findMany: async () => [] },
  session: {
    findFirst: async (args: unknown) => {
      sessionLookups.push(args);
      return { lastPasskeyAt, lastPasskeyId: 'passkey_1' };
    },
  },
  user: {
    findUnique: async () => ({ autoSignEnabled: true, passkeyApprovalMode: 'NEVER' }),
    update: async ({ data }: { data: { autoSignEnabled: boolean } }) => ({ autoSignEnabled: data.autoSignEnabled }),
  },
  renewalLease: { findMany: async () => [], count: async () => 0 },
  // No biometric enrollment: deletion skips the template purge (TC-4609).
  biometricConsentRecord: { findMany: async () => [] },
};

// Stands in for Better Auth: every request resolves to user_1's session.
// The boundary must reject untrusted bearers before this runs.
replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      sessionResolutions += 1;
      c.set('user', { id: 'user_1', email: 'user@example.com' });
      c.set('session', { id: 'session_1', userId: 'user_1', expiresAt: new Date(now + 60_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => prisma }),
  '@openkey/tee': () => ({
    createTeeClient: () => ({ deriveKey: async () => new Uint8Array(32), getQuote: async () => 'quote', isInTee: () => false }),
    seal: async () => 'sealed',
    unseal: async () => `0x${'11'.repeat(32)}`,
    generatePrivateKey: () => `0x${'11'.repeat(32)}`,
    getAddressFromPrivateKey: () => '0x0000000000000000000000000000000000000001',
    createWalletFromPrivateKey: () => ({
      signMessage: async () => { signCalls += 1; return '0xsig'; },
      signTypedData: async () => { signCalls += 1; return '0xsig'; },
    }),
  }),
  '../services/tinycloud-bootstrap': () => ({
    ensureTinyCloudBootstrapForApprovedSign: async () => ({ status: 'complete' }),
  }),
});

// Restored afterwards: other files in the same `bun test` run read these.
const savedEnv = {
  CORS_ORIGIN: process.env.CORS_ORIGIN,
  WEBAUTHN_ORIGIN: process.env.WEBAUTHN_ORIGIN,
  TINYCLOUD_BOOTSTRAP_SYNC_BUDGET_MS: process.env.TINYCLOUD_BOOTSTRAP_SYNC_BUDGET_MS,
};

beforeAll(() => {
  process.env.CORS_ORIGIN = OPENKEY_ORIGIN;
  process.env.WEBAUTHN_ORIGIN = OPENKEY_ORIGIN;
  process.env.TINYCLOUD_BOOTSTRAP_SYNC_BUDGET_MS = '10';
});

afterAll(() => {
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

beforeEach(() => {
  sessionResolutions = 0;
  signCalls = 0;
  deletedUsers = [];
  lastPasskeyAt = null;
  sessionLookups = [];
  ownerGrantCount = 0;
  ownerGrantQueries = [];
  adminRevocations = [];
});

// Mounted exactly as apps/api/src/index.ts mounts them.
async function api() {
  const { keysRouter } = await import('../routes/keys?session-bearer-boundary' as string);
  const { nostrKeysRouter } = await import('../routes/nostr-keys?session-bearer-boundary' as string);
  const { accountRouter } = await import('../routes/account?session-bearer-boundary' as string);
  const app = new Hono();
  app.route('/api/keys', keysRouter);
  app.route('/api/keys/nostr', nostrKeysRouter);
  app.route('/api/account', accountRouter);
  return app;
}

async function call(
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: unknown,
) {
  const app = await api();
  return app.request(path, {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

// Every row has a body slot: bun passes a `done` callback to a test.each
// callback that declares more parameters than its row has values.
const custodyRoutes: Array<[string, string, unknown]> = [
  ['POST', '/api/keys/key_1/sign', { message: 'hello' }],
  ['POST', '/api/keys/key_1/sign-typed-data', { domain: {}, types: {}, primaryType: 'Mail', message: {} }],
  ['POST', '/api/keys/key_1/archive', undefined],
  ['POST', '/api/keys/generate', {}],
  ['GET', '/api/keys', undefined],
  ['POST', '/api/keys/nostr', {}],
  ['GET', '/api/account', undefined],
  ['PATCH', '/api/account/auto-sign', { autoSignEnabled: false }],
  ['POST', '/api/account/delete', { confirmation: 'DELETE MY ACCOUNT' }],
];

describe('bearer session tokens from outside OpenKey (TC-688)', () => {
  test.each(custodyRoutes)('%s %s refuses a bearer sent by a server', async (method, path, body) => {
    const response = await call(method, path, { authorization: `Bearer ${SESSION_TOKEN}` }, body);
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: 'Bearer session tokens are accepted only from OpenKey' });
    expect(sessionResolutions).toBe(0);
    expect(signCalls).toBe(0);
    expect(deletedUsers).toEqual([]);
  });

  test.each(custodyRoutes)('%s %s refuses a bearer sent from an embedding site', async (method, path, body) => {
    const response = await call(method, path, {
      authorization: `Bearer ${SESSION_TOKEN}`, origin: 'https://embedder.example',
    }, body);
    expect(response.status).toBe(403);
    expect(sessionResolutions).toBe(0);
    expect(signCalls).toBe(0);
  });

  test('the OpenKey embedded widget can still sign with its bearer', async () => {
    const response = await call('POST', '/api/keys/key_1/sign-typed-data', {
      authorization: `Bearer ${SESSION_TOKEN}`, origin: OPENKEY_ORIGIN,
    }, { domain: {}, types: { Mail: [{ name: 'contents', type: 'string' }] }, primaryType: 'Mail', message: { contents: 'hi' } });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ signature: '0xsig', address: '0x0000000000000000000000000000000000000001' });
    expect(signCalls).toBe(1);
  });

  test('the OpenKey embedded widget can still list keys with its bearer', async () => {
    const response = await call('GET', '/api/keys', { authorization: `Bearer ${SESSION_TOKEN}`, origin: OPENKEY_ORIGIN });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ keys: [] });
  });

  test('cookie sessions without an Authorization header are unchanged', async () => {
    const response = await call('GET', '/api/keys');
    expect(response.status).toBe(200);
    expect(sessionResolutions).toBe(1);
  });
});

describe('account controls (TC-689)', () => {
  test('auto-sign refuses a bearer even from OpenKey', async () => {
    const response = await call('PATCH', '/api/account/auto-sign', {
      authorization: `Bearer ${SESSION_TOKEN}`, origin: OPENKEY_ORIGIN,
    }, { autoSignEnabled: false });
    expect(response.status).toBe(403);
  });

  test('auto-sign refuses a cookie request without an OpenKey origin', async () => {
    const response = await call('PATCH', '/api/account/auto-sign', {}, { autoSignEnabled: false });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: 'A same-site browser Origin is required' });
  });

  test('the dashboard can still change auto-sign', async () => {
    const response = await call('PATCH', '/api/account/auto-sign', { origin: OPENKEY_ORIGIN }, { autoSignEnabled: false });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ autoSignEnabled: false });
  });

  test('delete refuses a bearer even from OpenKey', async () => {
    lastPasskeyAt = new Date();
    const response = await call('POST', '/api/account/delete', {
      authorization: `Bearer ${SESSION_TOKEN}`, origin: OPENKEY_ORIGIN,
    }, { confirmation: 'DELETE MY ACCOUNT' });
    expect(response.status).toBe(403);
    expect(deletedUsers).toEqual([]);
  });

  test('delete requires a passkey verification on this session', async () => {
    const response = await call('POST', '/api/account/delete', { origin: OPENKEY_ORIGIN }, { confirmation: 'DELETE MY ACCOUNT' });
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({
      code: 'passkey_step_up_required',
    });
    expect(deletedUsers).toEqual([]);
    expect(sessionLookups).toHaveLength(1);
    expect(sessionLookups[0]).toMatchObject({ where: { id: 'session_1', userId: 'user_1' } });
  });

  test('delete refuses a passkey verification older than five minutes', async () => {
    lastPasskeyAt = new Date(Date.now() - 5 * 60 * 1000 - 1_000);
    const response = await call('POST', '/api/account/delete', { origin: OPENKEY_ORIGIN }, { confirmation: 'DELETE MY ACCOUNT' });
    expect(response.status).toBe(403);
    expect(deletedUsers).toEqual([]);
  });

  test('delete refuses a passkey timestamp in the future', async () => {
    lastPasskeyAt = new Date(Date.now() + 60_000);
    const response = await call('POST', '/api/account/delete', { origin: OPENKEY_ORIGIN }, { confirmation: 'DELETE MY ACCOUNT' });
    expect(response.status).toBe(403);
    expect(deletedUsers).toEqual([]);
  });

  test('delete proceeds after a fresh passkey verification and typed confirmation', async () => {
    lastPasskeyAt = new Date(Date.now() - 60_000);
    const response = await call('POST', '/api/account/delete', { origin: OPENKEY_ORIGIN }, { confirmation: 'DELETE MY ACCOUNT' });
    expect(response.status).toBe(200);
    expect(deletedUsers).toEqual(['user_1']);
  });

  test('delete refuses an account that owns an organization key (TC-1518 D1)', async () => {
    lastPasskeyAt = new Date(Date.now() - 60_000);
    ownerGrantCount = 1;
    const response = await call('POST', '/api/account/delete', { origin: OPENKEY_ORIGIN }, { confirmation: 'DELETE MY ACCOUNT' });
    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ error: 'Account owns an organization key' });
    expect(ownerGrantQueries).toEqual([{ where: { granteeUserId: 'user_1', role: 'OWNER', revokedAt: null } }]);
    expect(adminRevocations).toEqual([]);
    expect(deletedUsers).toEqual([]);
  });

  test('delete revokes ADMIN grants and detaches the grantee before deleting the user', async () => {
    lastPasskeyAt = new Date(Date.now() - 60_000);
    const response = await call('POST', '/api/account/delete', { origin: OPENKEY_ORIGIN }, { confirmation: 'DELETE MY ACCOUNT' });
    expect(response.status).toBe(200);
    expect(adminRevocations).toEqual(expect.arrayContaining([
      expect.objectContaining({
        where: { granteeUserId: 'user_1', role: 'ADMIN', revokedAt: null },
        data: expect.objectContaining({ revokedByUserId: 'user_1', granteeUserId: null }),
      }),
      expect.objectContaining({
        where: { granteeUserId: 'user_1', revokedAt: { not: null } },
        data: { granteeUserId: null },
      }),
    ]));
    expect(deletedUsers).toEqual(['user_1']);
  });

  test('delete still requires the typed confirmation', async () => {
    lastPasskeyAt = new Date();
    const response = await call('POST', '/api/account/delete', { origin: OPENKEY_ORIGIN }, { confirmation: 'yes' });
    expect(response.status).toBe(400);
    expect(deletedUsers).toEqual([]);
  });

  test('the unimplemented email deletion request says so', async () => {
    const response = await call('POST', '/api/account/delete/request', { origin: OPENKEY_ORIGIN });
    expect(response.status).toBe(501);
  });
});

// TC-4402: the account setup page reaches its five setup routes with the bearer token of an embedded OpenKey
// session. Every other browser-control route keeps refusing an Authorization header.
const guardedRoutes = new Set<string>();
await mockModules({
  '../middleware/browser-control': (actual) => ({
    // Records every route that asks the browser-control question, then answers it as the real guard does.
    rejectNonBrowserControlRequest: (c: Context) => {
      guardedRoutes.add(`${c.req.method} ${routePath(c, -1)}`);
      return actual.rejectNonBrowserControlRequest(c);
    },
  }),
});

const SETUP = '/api/account-setup';
const setupRoutes = [
  `POST ${SETUP}/prepare`,
  `POST ${SETUP}/:id/passkey`,
  `POST ${SETUP}/:id/email-code`,
  `POST ${SETUP}/:id/approve`,
  `POST ${SETUP}/:id/finish`,
];
const BEARER_REFUSED = { error: 'Bearer tokens cannot change TinyCloud signing controls' };
const bearer = { authorization: `Bearer ${SESSION_TOKEN}` };

async function setupApi(query = 'session-bearer-boundary-setup', extend?: (router: Hono) => void) {
  const { accountSetupRouter, ACCOUNT_SETUP_BEARER_ROUTES } =
    await import(`../routes/account-setup?${query}` as string);
  extend?.(accountSetupRouter);
  const app = new Hono();
  app.route(SETUP, accountSetupRouter);
  return { app, accountSetupRouter, allowed: ACCOUNT_SETUP_BEARER_ROUTES as string[] };
}

function concrete(path: string) {
  return path.replace(/:[A-Za-z]+/g, 'x');
}

function bodyOf(method: string) {
  return method === 'GET' || method === 'DELETE' ? undefined : JSON.stringify({});
}

describe('the account setup routes and a bearer token (TC-4402)', () => {
  beforeAll(() => {
    // What the setup handlers read after the guard: no request row exists.
    Object.assign(prisma, { accountSetupRequest: { findFirst: async () => null, updateMany: async () => ({ count: 0 }) } });
  });

  test('the bearer routes are exactly the five setup routes', async () => {
    const { allowed } = await setupApi();
    expect([...allowed].sort()).toEqual(setupRoutes.map((route) => route.replace(SETUP, '')).sort());
  });

  test.each(setupRoutes)('%s accepts the bearer of an OpenKey session sent with the OpenKey Origin', async (route) => {
    const [method, path] = route.split(' ') as [string, string];
    const { app } = await setupApi();
    const response = await app.request(concrete(path), {
      method, headers: { 'content-type': 'application/json', ...bearer, origin: OPENKEY_ORIGIN }, body: bodyOf(method),
    });
    expect(sessionResolutions).toBe(1);
    expect(response.status).not.toBe(403);
  });

  test.each(setupRoutes)('%s refuses a bearer sent without an Origin', async (route) => {
    const [method, path] = route.split(' ') as [string, string];
    const { app } = await setupApi();
    const response = await app.request(concrete(path), {
      method, headers: { 'content-type': 'application/json', ...bearer }, body: bodyOf(method),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: 'A same-site browser Origin is required' });
    expect(sessionResolutions).toBe(0);
  });

  test.each(setupRoutes)('%s refuses a bearer sent from an embedding site', async (route) => {
    const [method, path] = route.split(' ') as [string, string];
    const { app } = await setupApi();
    const response = await app.request(concrete(path), {
      method, headers: { 'content-type': 'application/json', ...bearer, origin: 'https://embedder.example' }, body: bodyOf(method),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: 'A same-site browser Origin is required' });
    expect(sessionResolutions).toBe(0);
  });

  test('a route added to the setup router refuses a bearer until it is listed', async () => {
    const { app } = await setupApi('session-bearer-boundary-setup-probe', (router) => {
      router.post('/:id/added-later', (c: Context) => c.json({ reached: true }));
      router.get('/prepare', (c: Context) => c.json({ reached: true }));
    });
    for (const [method, path] of [['POST', `${SETUP}/x/added-later`], ['GET', `${SETUP}/prepare`]]) {
      const refused = await app.request(path!, { method, headers: { ...bearer, origin: OPENKEY_ORIGIN } });
      expect(refused.status).toBe(403);
      expect(await refused.json()).toEqual(BEARER_REFUSED);
      // The same route with a cookie session reaches its handler.
      const reached = await app.request(path!, { method, headers: { origin: OPENKEY_ORIGIN } });
      expect(reached.status).toBe(200);
    }
    expect(sessionResolutions).toBe(2);
  });

  test('every browser-control route outside the setup routes refuses a bearer, found from the route tables', async () => {
    const { accountSetupRouter } = await setupApi();
    const { keysRouter } = await import('../routes/keys?session-bearer-boundary' as string);
    const { nostrKeysRouter } = await import('../routes/nostr-keys?session-bearer-boundary' as string);
    const { accountRouter } = await import('../routes/account?session-bearer-boundary' as string);
    const app = new Hono();
    app.route('/api/keys', keysRouter);
    app.route('/api/keys/nostr', nostrKeysRouter);
    app.route('/api/account', accountRouter);
    app.route(SETUP, accountSetupRouter);

    // The route table, middleware entries left out. Each route is asked once, as a bearer from the OpenKey origin;
    // the routes that ask the browser-control question while it is handled are the browser-control routes.
    const routes = app.routes.filter((route) => route.method !== 'ALL');
    expect(routes.length).toBeGreaterThan(40);
    const guarded = new Map<string, Response>();
    for (const route of routes) {
      const key = `${route.method} ${route.path}`;
      guardedRoutes.delete(key);
      const response = await app.request(concrete(route.path), {
        method: route.method,
        headers: { 'content-type': 'application/json', ...bearer, origin: OPENKEY_ORIGIN },
        body: bodyOf(route.method),
      });
      if (guardedRoutes.has(key)) guarded.set(key, response);
    }

    // The routes the dashboard uses are among them. The five setup routes are not: they have their own rule.
    for (const known of [
      'PATCH /api/account/auto-sign', 'POST /api/account/delete', 'POST /api/keys/:keyId/primary',
      'POST /api/account/renewal-leases/:leaseCid/stop',
    ]) expect(guarded.has(known), known).toBe(true);
    for (const route of setupRoutes) expect(guarded.has(route), route).toBe(false);

    for (const [key, response] of guarded) {
      expect(response.status, key).toBe(403);
      expect(await response.json(), key).toEqual(BEARER_REFUSED);
    }
    // No other route of the setup router lets a bearer through.
    for (const route of routes.filter((candidate) => candidate.path.startsWith(`${SETUP}/`))) {
      const key = `${route.method} ${route.path}`;
      expect(setupRoutes.includes(key) || guarded.has(key), key).toBe(true);
    }
  });
});
