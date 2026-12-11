import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { readdir, readFile } from 'node:fs/promises';
import { createMiddleware } from 'hono/factory';
import { PGlite } from '@electric-sql/pglite';
import { PrismaPGlite } from 'pglite-prisma-adapter';
import { PrismaClient } from '@openkey/db';
import { mockModules, replaceModules } from './mock-module';

let database: PGlite;
let prisma: PrismaClient;
let sessionUserId = 'user-1';
let sessionId = 'session-1';
const savedEnv = {
  CORS_ORIGIN: process.env.CORS_ORIGIN,
  WEBAUTHN_ORIGIN: process.env.WEBAUTHN_ORIGIN,
  TEE_MODE: process.env.TEE_MODE,
};

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', { id: sessionUserId, email: `${sessionUserId}@example.test` });
      c.set('session', { id: sessionId });
      return next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({
    createPrismaClient: () => new Proxy({}, {
      get: (_target, name) => {
        const value = Reflect.get(prisma, name);
        return typeof value === 'function' ? value.bind(prisma) : value;
      },
    }),
  }),
});

beforeAll(async () => {
  process.env.CORS_ORIGIN = 'https://openkey.test';
  process.env.WEBAUTHN_ORIGIN = 'https://openkey.test';
  process.env.TEE_MODE = 'production';
  const root = new URL('../../../../packages/db/prisma/migrations/', import.meta.url);
  const names = (await readdir(root, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  database = new PGlite();
  await database.waitReady;
  for (const name of names) await database.exec(await readFile(new URL(`${name}/migration.sql`, root), 'utf8'));
  prisma = new PrismaClient({ adapter: new PrismaPGlite(database) });
}, 120_000);

afterAll(async () => {
  await prisma.$disconnect();
  await database.close();
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

async function call<T = any>(
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = { origin: 'https://openkey.test' },
) {
  const { accountRouter } = await import('../routes/account?account-apps-controls-test' as string);
  const response = await accountRouter.request(path, {
    method,
    headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: response.status, body: await response.json() as T };
}

async function reset() {
  await database.exec(`TRUNCATE "oauth_access_token", "oauth_refresh_token", "tinycloud_native_grant", "tinycloud_native_request",
    "tinycloud_native_consent_generation", "tinycloud_manage_key_control_event", "tinycloud_manage_key_app_preference",
    "oauth_consent", "oauth_client", "passkey", "session", "user" CASCADE`);
  await prisma.user.create({
    data: { id: 'user-1', email: 'user-1@example.test', passkeyApprovalMode: 'SENSITIVE' },
  });
  await prisma.session.create({
    data: {
      id: 'session-1',
      userId: 'user-1',
      token: 'a'.repeat(64),
      expiresAt: new Date(Date.now() + 3_600_000),
    },
  });
  for (const [clientId, name, uri] of [
    ['app-signing', 'Courier', 'https://courier.example.test'],
    ['app-mcp', 'Notes Agent', 'https://notes.example.test'],
    ['app-identity', 'Address Viewer', 'https://viewer.example.test'],
  ] as const) {
    await prisma.oauthClient.create({
      data: { id: `row-${clientId}`, clientId, name, uri, redirectUris: [], scopes: [] },
    });
  }
}

beforeEach(async () => {
  sessionUserId = 'user-1';
  sessionId = 'session-1';
  await reset();
});

describe('streamlined app controls and preserved confirmation requirements', () => {
  test('PATCH /tinycloud-apps/:clientId succeeds without typed confirmation and tolerates optional legacy confirmation', async () => {
    await prisma.oauthConsent.create({
      data: { id: 'consent-sign', userId: 'user-1', clientId: 'app-signing', scopes: ['tinycloud:manage-key'] },
    });

    const disabled = await call('PATCH', '/tinycloud-apps/app-signing', { enabled: false, expectedEpoch: 0 });
    expect(disabled).toEqual({
      status: 200,
      body: { clientId: 'app-signing', enabled: false, status: 'DISABLED', policyEpoch: 1 },
    });

    const reenabled = await call('PATCH', '/tinycloud-apps/app-signing', {
      enabled: true,
      expectedEpoch: 1,
      confirmation: 'TAKE CONTROL',
    });
    expect(reenabled).toEqual({
      status: 200,
      body: { clientId: 'app-signing', enabled: true, status: 'ENABLED', policyEpoch: 2 },
    });
  });

  test('PATCH /tinycloud-apps/:clientId still requires passkey step-up when enabling an app for a passkey account', async () => {
    await prisma.oauthConsent.create({
      data: { id: 'consent-sign', userId: 'user-1', clientId: 'app-signing', scopes: ['tinycloud:manage-key'] },
    });
    await prisma.passkey.create({
      data: {
        id: 'pk-1',
        userId: 'user-1',
        publicKey: 'pk-bytes',
        credentialID: 'cred-1',
        deviceType: 'singleDevice',
        backedUp: false,
        countsForStepUp: true,
      },
    });

    const disabled = await call('PATCH', '/tinycloud-apps/app-signing', { enabled: false, expectedEpoch: 0 });
    expect(disabled.status).toBe(200);

    const enabledWithoutPasskey = await call('PATCH', '/tinycloud-apps/app-signing', { enabled: true, expectedEpoch: 1 });
    expect(enabledWithoutPasskey.status).toBe(403);
    expect(enabledWithoutPasskey.body.code).toBe('passkey_approval_required');
  });

  test('DELETE /tinycloud-apps/* routes succeed without typed confirmation and tolerate optional legacy confirmation', async () => {
    await prisma.oauthConsent.create({
      data: { id: 'c-del', userId: 'user-1', clientId: 'app-signing', scopes: ['tinycloud:delegation'] },
    });
    await prisma.oauthConsent.create({
      data: { id: 'c-mcp', userId: 'user-1', clientId: 'app-mcp', scopes: ['tinycloud:mcp'] },
    });
    await prisma.oauthConsent.create({
      data: { id: 'c-id', userId: 'user-1', clientId: 'app-identity', scopes: ['tinycloud:identity'] },
    });

    expect(await call('DELETE', '/tinycloud-apps/app-signing')).toEqual({
      status: 200,
      body: { clientId: 'app-signing', disconnected: true },
    });
    expect(await call('DELETE', '/tinycloud-apps/mcp/c-mcp', {})).toEqual({
      status: 200,
      body: { consentId: 'c-mcp', disconnected: true },
    });
    expect(await call('DELETE', '/tinycloud-apps/identity/c-id', { confirmation: 'DISCONNECT' })).toEqual({
      status: 200,
      body: { consentId: 'c-id', disconnected: true },
    });
  });

  test('PATCH /tinycloud-manage-key still requires typed confirmation "TAKE CONTROL"', async () => {
    const missing = await call('PATCH', '/tinycloud-manage-key', {
      mode: 'USER_CONTROLLED_SHARED',
      expectedEpoch: 0,
    });
    expect(missing.status).toBe(400);
    expect(missing.body.error).toContain('TAKE CONTROL');

    const confirmed = await call('PATCH', '/tinycloud-manage-key', {
      mode: 'USER_CONTROLLED_SHARED',
      expectedEpoch: 0,
      confirmation: 'TAKE CONTROL',
    });
    expect(confirmed).toEqual({
      status: 200,
      body: { mode: 'USER_CONTROLLED_SHARED', policyEpoch: 1, tinyCloudManageKeyEnabled: true },
    });
  });

  test('POST /delete still requires fresh passkey step-up and typed "DELETE MY ACCOUNT"', async () => {
    await prisma.passkey.create({
      data: {
        id: 'pk-1',
        userId: 'user-1',
        publicKey: 'pk-bytes',
        credentialID: 'cred-1',
        deviceType: 'singleDevice',
        backedUp: false,
        countsForStepUp: true,
      },
    });

    const withoutFreshPasskey = await call('POST', '/delete', { confirmation: 'DELETE MY ACCOUNT' });
    expect(withoutFreshPasskey.status).toBe(403);
    expect(withoutFreshPasskey.body.code).toBe('passkey_step_up_required');

    await prisma.session.update({
      where: { id: 'session-1' },
      data: { lastPasskeyAt: new Date(), lastPasskeyId: 'pk-1' },
    });

    const wrongConfirmation = await call('POST', '/delete', { confirmation: 'yes' });
    expect(wrongConfirmation.status).toBe(400);
    expect(wrongConfirmation.body.message).toContain('DELETE MY ACCOUNT');

    const confirmed = await call('POST', '/delete', { confirmation: 'DELETE MY ACCOUNT' });
    expect(confirmed.status).toBe(200);
    expect(confirmed.body.success).toBe(true);
  });
});
