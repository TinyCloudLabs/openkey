import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomUUID, randomBytes } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateCodeChallenge } from 'better-auth/oauth2';
import { serializeSignedCookie } from 'better-call';
import { decodeJwt } from 'jose';
import type { PrismaClient } from '@openkey/db';

// Compatibility for refresh requests: a refresh token row created before the resources column existed reads
// `resources = []`. Such a row refreshes for any requested resource, and the rotated row records that resource. A row
// whose stored resources are non-empty keeps the provider's own audience check. The real provider and tracked
// migrations run in a separate process, as the other OAuth tests do, because API unit tests replace modules process-wide.
const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_REFRESH_EMPTY_RESOURCES_TEST_CHILD !== '1') {
  test('refresh of a token with no recorded resources through the real provider', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_REFRESH_EMPTY_RESOURCES_TEST_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'refresh-empty-resources-isolated-test-secret',
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: 'https://openkey.test',
        CORS_ORIGIN: 'https://openkey.test',
        OAUTH_DYNAMIC_CLIENT_REGISTRATION: 'true',
        RESEND_API_KEY: '',
        GOOGLE_CLIENT_ID: '',
        GOOGLE_CLIENT_SECRET: '',
      },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    expect(exitCode, stdout + stderr).toBe(0);
  }, 120_000);
} else {
  const issuer = 'https://api.openkey.test/api/auth';
  const MCP_RESOURCES = [
    'https://mcp.tinycloud.xyz/mcp', 'https://mcp.tinycloud.xyz/chatgpt/mcp',
    'https://mcp.tinycloud.xyz/claude/mcp', 'https://mcp.tinycloud.xyz/grok/mcp', 'https://mcp.tinycloud.xyz/muse/mcp',
  ] as const;
  const OPENKEY_AUDIENCE = 'https://api.openkey.test';
  const callback = 'https://chatgpt.com/connector_platform_oauth_redirect';
  const verifier = 'refresh-empty-pkce-verifier-0123456789012345678901';
  const FIVE_MINUTES = 300;
  const TWELVE_HOURS = 12 * 3600;
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let cookie: string;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-refresh-empty-'));
    const database = new PGlite(directory);
    try {
      const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
        .filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
      for (const migration of migrations) {
        await database.exec(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
      }
    } finally {
      await database.close();
    }
    process.env.DATABASE_URL = `pglite:${directory}`;
    delete process.env.OPENKEY_DATABASE_SCHEMA;
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    await prisma.user.create({ data: { id: 'refresh-owner', email: 'refresh-owner@example.test', name: 'Owner', emailVerified: true } });
    await prisma.ethereumKey.create({ data: {
      id: 'refresh-owner-key', userId: 'refresh-owner', address: '0x31d40B62C395B9418C4198363619B11c65cD406F', publicKey: '0x1', keyType: 'EXTERNAL',
    } });
    const sessionToken = randomUUID();
    await prisma.session.create({ data: {
      id: 'refresh-owner-session', userId: 'refresh-owner', token: sessionToken, expiresAt: new Date(new Date().getTime() + 3_600_000),
    } });
    const context = await authModule.auth.$context;
    cookie = (await serializeSignedCookie(context.authCookies.sessionToken.name, sessionToken, context.secret)).split(';')[0]!;
  }, 90_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const call = (path: string, init: RequestInit = {}, authenticated = false) =>
    app.fetch(new Request(`${issuer}${path}`, { ...init, headers: { ...(authenticated ? { cookie } : {}), ...init.headers } }));
  const form = { 'content-type': 'application/x-www-form-urlencoded' };

  async function register() {
    const response = await call('/oauth2/register', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: 'MCP lifetime', redirect_uris: [callback], token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
      }),
    });
    expect(response.status, await response.clone().text()).toBe(201);
    return (await response.json() as { client_id: string }).client_id;
  }

  // Sign in as the owner and approve; returns the code. `resource` undefined asks for no audience at all.
  async function authorizeCode(scope: string, resource: string | undefined, registeredClientId?: string) {
    const clientId = registeredClientId ?? await register();
    const query = new URLSearchParams({
      client_id: clientId, response_type: 'code', redirect_uri: callback, scope, state: 's',
      code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256',
      ...(resource === undefined ? {} : { resource }),
    });
    const consentRedirect = await call(`/oauth2/authorize?${query}`, {}, true);
    expect(consentRedirect.status, await consentRedirect.clone().text()).toBe(302);
    const consentUrl = new URL(consentRedirect.headers.get('location')!, issuer);
    const approve = await call('/oauth2/consent', {
      method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://openkey.test' },
      body: JSON.stringify({ accept: true, oauth_query: consentUrl.searchParams.toString() }),
    }, true);
    expect(approve.status, await approve.clone().text()).toBe(200);
    const code = new URL((await approve.json() as { url: string }).url).searchParams.get('code')!;
    return { clientId, code };
  }

  const exchange = (clientId: string, code: string, resource: string | undefined) => call('/oauth2/token', {
    method: 'POST', headers: form,
    body: new URLSearchParams({
      client_id: clientId, grant_type: 'authorization_code', code, redirect_uri: callback, code_verifier: verifier,
      ...(resource === undefined ? {} : { resource }),
    }),
  });

  async function issue(scope: string, resource: string | undefined) {
    const { clientId, code } = await authorizeCode(scope, resource);
    const exchanged = await exchange(clientId, code, resource);
    expect(exchanged.status, await exchanged.clone().text()).toBe(200);
    const tokens = await exchanged.json() as { access_token: string; refresh_token?: string; expires_in: number };
    return { clientId, tokens };
  }

  const refreshRaw = (clientId: string, refreshToken: string, resource: string) => call('/oauth2/token', {
    method: 'POST', headers: form,
    body: new URLSearchParams({ client_id: clientId, grant_type: 'refresh_token', refresh_token: refreshToken, resource }),
  });

  const MCP = MCP_RESOURCES[0];
  const SCOPE = 'openid email offline_access tinycloud:mcp';

  describe('refresh token rows with no recorded resources', () => {
    test('an empty stored list refreshes for the MCP resource, records it on the rotated row and the rotated token refreshes too', async () => {
      const { clientId, tokens } = await issue(SCOPE, MCP);
      const issued = await prisma.oauthRefreshToken.findMany({ where: { clientId } });
      expect(issued.length).toBe(1);
      // The pre-upgrade shape: the column default of an empty array.
      await prisma.oauthRefreshToken.update({ where: { id: issued[0]!.id }, data: { resources: [] } });

      const first = await refreshRaw(clientId, tokens.refresh_token!, MCP);
      expect(first.status, await first.clone().text()).toBe(200);
      const renewed = await first.json() as { access_token: string; refresh_token: string };
      expect(renewed.refresh_token).toBeTruthy();
      expect(renewed.refresh_token).not.toBe(tokens.refresh_token);

      const rows = await prisma.oauthRefreshToken.findMany({ where: { clientId, revoked: null } });
      expect(rows.length).toBe(1);
      expect(rows[0]!.resources).toEqual([MCP]);

      const second = await refreshRaw(clientId, renewed.refresh_token, MCP);
      expect(second.status, await second.clone().text()).toBe(200);
      expect((await second.json() as { refresh_token: string }).refresh_token).toBeTruthy();
    });

    test('an empty stored list refreshes with no resource named and the rotated row records none', async () => {
      const { clientId, tokens } = await issue('openid email offline_access', undefined);
      await prisma.oauthRefreshToken.updateMany({ where: { clientId }, data: { resources: [] } });
      const response = await call('/oauth2/token', {
        method: 'POST', headers: form,
        body: new URLSearchParams({ client_id: clientId, grant_type: 'refresh_token', refresh_token: tokens.refresh_token! }),
      });
      expect(response.status, await response.clone().text()).toBe(200);
      const renewed = await response.json() as { refresh_token: string };
      expect(renewed.refresh_token).toBeTruthy();
      const rows = await prisma.oauthRefreshToken.findMany({ where: { clientId, revoked: null } });
      expect(rows.length).toBe(1);
      expect(rows[0]!.resources).toEqual([]);
    });

    test('a non-empty stored list that contains the requested resource refreshes and keeps its list', async () => {
      const { clientId, tokens } = await issue(SCOPE, MCP);
      await prisma.oauthRefreshToken.updateMany({ where: { clientId }, data: { resources: [MCP, MCP_RESOURCES[1]] } });
      const response = await refreshRaw(clientId, tokens.refresh_token!, MCP);
      expect(response.status, await response.clone().text()).toBe(200);
      const rows = await prisma.oauthRefreshToken.findMany({ where: { clientId, revoked: null } });
      expect(rows.length).toBe(1);
      expect(rows[0]!.resources).toEqual([MCP, MCP_RESOURCES[1]]);
    });

    test('a non-empty stored list that lacks the requested resource is refused by the provider', async () => {
      const { clientId, tokens } = await issue(SCOPE, MCP);
      await prisma.oauthRefreshToken.updateMany({ where: { clientId }, data: { resources: [MCP_RESOURCES[1]] } });
      const response = await refreshRaw(clientId, tokens.refresh_token!, MCP);
      expect(response.status, await response.clone().text()).toBe(400);
      expect(await response.json()).toMatchObject({ error: 'invalid_target' });
    });
  });
}
