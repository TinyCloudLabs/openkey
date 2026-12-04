import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateCodeChallenge } from 'better-auth/oauth2';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';

// API unit tests replace modules process-wide. Exercise the real provider and
// tracked database migrations in a separate process, as the other MCP provider
// tests do.
const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_MCP_OAUTH_TEST_CHILD !== '1') {
  test('an MCP connection outlives the web sign-in that approved it, within its own 30 days', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_MCP_OAUTH_TEST_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'mcp-connection-lifetime-isolated-test-secret',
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
  }, 240_000);
} else {
  const { recordMcpConnection } = await import('../services/mcp-connection');
  const { revokeUserAccess } = await import('../services/apple-notifications');
  const issuer = 'https://api.openkey.test/api/auth';
  const resource = 'https://mcp.tinycloud.xyz/mcp';
  const callback = 'https://chatgpt.com/connector_platform_oauth_redirect';
  const verifier = 'mcp-session-extension-pkce-verifier-0123456789012345';
  const DAY = 86_400_000;
  const ownerAddress = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let counter = 0;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-mcp-connection-lifetime-'));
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
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 90_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const call = (path: string, init: RequestInit = {}, cookie?: string) => app.fetch(new Request(`${issuer}${path}`, {
    ...init, headers: { ...(cookie ? { cookie, origin: 'https://openkey.test' } : {}), ...init.headers },
  }));
  const form = (path: string, values: Record<string, string>, headers: Record<string, string> = {}) => call(path, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers }, body: new URLSearchParams(values),
  });
  const refresh = (clientId: string, token: string, extra: Record<string, string> = { resource }, headers: Record<string, string> = {}) =>
    form('/oauth2/token', { client_id: clientId, grant_type: 'refresh_token', refresh_token: token, ...extra }, headers);

  /** A user with one signed-in session, and the cookie that carries it. */
  async function signedIn() {
    const n = ++counter;
    const userId = `ext-user-${n}`;
    const sessionId = `ext-session-${n}`;
    const token = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.ethereumKey.create({ data: { id: `ext-key-${n}`, userId, address: ownerAddress(n), publicKey: '0x1', keyType: 'EXTERNAL' } });
    await prisma.session.create({ data: { id: sessionId, userId, token, expiresAt: new Date(Date.now() + 7 * DAY) } });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    return { userId, sessionId, cookie };
  }

  /** Sets how old the sign-in is and how long the session has left. */
  const age = (sessionId: string, ageDays: number, leftMs: number) =>
    prisma.session.update({ where: { id: sessionId }, data: { createdAt: new Date(Date.now() - ageDays * DAY), expiresAt: new Date(Date.now() + leftMs) } });
  const session = (sessionId: string) => prisma.session.findUniqueOrThrow({ where: { id: sessionId } });

  async function walk(clientId: string, cookie: string, exchangeHeaders: Record<string, string>) {
    const query = new URLSearchParams({
      client_id: clientId, response_type: 'code', redirect_uri: callback, scope: 'openid email offline_access tinycloud:mcp', resource,
      state: 'state', code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256',
    });
    const authorized = await call(`/oauth2/authorize?${query}`, {}, cookie);
    expect(authorized.status, await authorized.clone().text()).toBe(302);
    const consentUrl = new URL(authorized.headers.get('location')!, issuer);
    const approve = await call('/oauth2/consent', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ accept: true, oauth_query: consentUrl.searchParams.toString() }),
    }, cookie);
    expect(approve.status, await approve.clone().text()).toBe(200);
    const code = new URL((await approve.json() as { url: string }).url).searchParams.get('code')!;
    const exchanged = await form('/oauth2/token', {
      client_id: clientId, grant_type: 'authorization_code', code, redirect_uri: callback, code_verifier: verifier, resource,
    }, exchangeHeaders);
    expect(exchanged.status, await exchanged.clone().text()).toBe(200);
    return await exchanged.json() as { access_token: string; refresh_token: string };
  }

  /** A public MCP app, registered dynamically and connected under the signed-in session. */
  async function connectMcp(cookie: string) {
    const registered = await call('/oauth2/register', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Session extension regression', redirect_uris: [callback], token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
        scope: 'openid email offline_access tinycloud:mcp',
      }),
    });
    expect(registered.status, await registered.clone().text()).toBe(200);
    const clientId = (await registered.json() as { client_id: string }).client_id;
    return { clientId, tokens: await walk(clientId, cookie, {}) };
  }

  const refreshRows = (clientId: string) => prisma.oauthRefreshToken.findMany({ where: { clientId }, select: { revoked: true } });

  const signOut = (cookie: string) => call('/sign-out', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }, cookie);
  const rotated = async (response: Response) => (await response.json() as { refresh_token: string }).refresh_token;
  const connectionOf = (clientId: string) => prisma.mcpConnection.findFirstOrThrow({ where: { clientId } });
  async function expectRefused(clientId: string, token: string) {
    const response = await refresh(clientId, token);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: 'invalid_grant' });
  }
  /** A second sign-in of the same user, as when they come back after the first one signed out. */
  async function anotherSignIn(userId: string) {
    const token = randomUUID();
    await prisma.session.create({ data: { id: `ext-later-${++counter}`, userId, token, expiresAt: new Date(Date.now() + 7 * DAY) } });
    return (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
  }

  describe('a connection and the web session that approved it', () => {
    test('signing out leaves the app refreshing, again and again, and the web session stays gone', async () => {
      const { cookie, sessionId } = await signedIn();
      const { clientId, tokens } = await connectMcp(cookie);
      expect((await signOut(cookie)).status).toBe(200);
      expect(await prisma.session.count({ where: { id: sessionId } })).toBe(0);
      const first = await refresh(clientId, tokens.refresh_token);
      expect(first.status, await first.clone().text()).toBe(200);
      const second = await refresh(clientId, await rotated(first));
      expect(second.status, await second.clone().text()).toBe(200);
      expect(await prisma.session.count({ where: { id: sessionId } })).toBe(0);
      expect((await connectionOf(clientId)).sessionId).toBe(sessionId);
    });

    test('a refresh touches neither the connection\'s end nor the web session, however old the sign-in', async () => {
      const { cookie, sessionId } = await signedIn();
      const { clientId, tokens } = await connectMcp(cookie);
      await age(sessionId, 6, DAY);
      const sessionBefore = (await session(sessionId)).expiresAt.getTime();
      const rowBefore = await connectionOf(clientId);
      const response = await refresh(clientId, tokens.refresh_token);
      expect(response.status, await response.clone().text()).toBe(200);
      expect((await session(sessionId)).expiresAt.getTime()).toBe(sessionBefore);
      expect(await connectionOf(clientId)).toEqual(rowBefore);
    });

    test('Disconnect ends it, also after the approving sign-in signed out: invalid_grant, and the refresh token is not rotated', async () => {
      const { cookie, userId } = await signedIn();
      const { clientId, tokens } = await connectMcp(cookie);
      await signOut(cookie);
      const later = await anotherSignIn(userId);
      const consent = await prisma.oauthConsent.findFirstOrThrow({ where: { userId, clientId } });
      const disconnected = await app.fetch(new Request(`https://api.openkey.test/api/account/tinycloud-apps/mcp/${consent.id}`, {
        method: 'DELETE', headers: { cookie: later, origin: 'https://openkey.test', 'content-type': 'application/json' }, body: JSON.stringify({ confirmation: 'DISCONNECT' }),
      }));
      expect(disconnected.status, await disconnected.clone().text()).toBe(200);
      expect(await prisma.mcpConnection.count({ where: { userId, clientId } })).toBe(0);
      await expectRefused(clientId, tokens.refresh_token);
    });

    test('the 30 days from the approving sign-in end it, and a web session kept alive past them does not bring it back', async () => {
      const { cookie, sessionId, userId } = await signedIn();
      const { clientId, tokens } = await connectMcp(cookie);
      const row = await connectionOf(clientId);
      expect(row.expiresAt.getTime()).toBe(row.approvedAt.getTime() + 30 * DAY);
      await age(sessionId, 31, 3_600_000);
      await prisma.mcpConnection.update({ where: { id: row.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
      await expectRefused(clientId, tokens.refresh_token);
      expect(await refreshRows(clientId)).toEqual([{ revoked: null }]);
      // The web session going on being used changes nothing for the connection whose end has passed.
      await prisma.session.update({ where: { id: sessionId }, data: { expiresAt: new Date(Date.now() + 7 * DAY) } });
      expect((await call('/get-session', {}, cookie)).status).toBe(200);
      await expectRefused(clientId, tokens.refresh_token);
      expect(await prisma.mcpConnection.count({ where: { userId, clientId } })).toBe(1);
    });

    test('the end is fixed when the connection is made: recording it again for the same sign-in and app does not move it', async () => {
      const { cookie, sessionId, userId } = await signedIn();
      const { clientId } = await connectMcp(cookie);
      const row = await connectionOf(clientId);
      await prisma.session.update({ where: { id: sessionId }, data: { createdAt: new Date(Date.now() + 10 * DAY) } });
      await recordMcpConnection(prisma, { userId, clientId, sessionId });
      expect(await connectionOf(clientId)).toEqual(row);
      expect(await prisma.mcpConnection.count({ where: { sessionId, clientId } })).toBe(1);
    });

    test('a locked account, an Apple revocation, and "/revoke-sessions" each end it, though the user signed out first', async () => {
      const locked = await signedIn();
      const lockedApp = await connectMcp(locked.cookie);
      await signOut(locked.cookie);
      await prisma.user.update({ where: { id: locked.userId }, data: { lockedAt: new Date() } });
      await expectRefused(lockedApp.clientId, lockedApp.tokens.refresh_token);

      const apple = await signedIn();
      const appleApp = await connectMcp(apple.cookie);
      await signOut(apple.cookie);
      await prisma.$transaction((tx) => revokeUserAccess(tx, apple.userId, 'apple_consent_revoked'));
      expect(await prisma.mcpConnection.count({ where: { userId: apple.userId } })).toBe(0);
      await expectRefused(appleApp.clientId, appleApp.tokens.refresh_token);

      const revoking = await signedIn();
      const revokedApp = await connectMcp(revoking.cookie);
      await signOut(revoking.cookie);
      const revoked = await call('/revoke-sessions', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }, await anotherSignIn(revoking.userId));
      expect(revoked.status, await revoked.clone().text()).toBe(200);
      expect(await prisma.mcpConnection.count({ where: { userId: revoking.userId } })).toBe(0);
      await expectRefused(revokedApp.clientId, revokedApp.tokens.refresh_token);
    });

    test('"sign out other devices" ends a connection whose approving session had already signed out, and keeps this device\'s', async () => {
      const first = await signedIn();
      const gone = await connectMcp(first.cookie);
      await signOut(first.cookie);
      const current = await anotherSignIn(first.userId);
      const here = await connectMcp(current);
      const revoked = await call('/revoke-other-sessions', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }, current);
      expect(revoked.status, await revoked.clone().text()).toBe(200);
      await expectRefused(gone.clientId, gone.tokens.refresh_token);
      expect((await refresh(here.clientId, here.tokens.refresh_token)).status).toBe(200);
    });

    test('a deleted account takes its connections with it', async () => {
      const { cookie, userId } = await signedIn();
      const { clientId, tokens } = await connectMcp(cookie);
      await signOut(cookie);
      await prisma.user.delete({ where: { id: userId } });
      expect(await prisma.mcpConnection.count({ where: { userId } })).toBe(0);
      await expectRefused(clientId, tokens.refresh_token);
    });

    test('a replay of a rotated token after sign-out is the provider\'s: invalid_grant and the whole family is deleted', async () => {
      const { cookie } = await signedIn();
      const { clientId, tokens } = await connectMcp(cookie);
      await signOut(cookie);
      const first = await refresh(clientId, tokens.refresh_token);
      expect(first.status).toBe(200);
      const replay = await refresh(clientId, tokens.refresh_token);
      expect(replay.status).toBe(400);
      expect(await replay.json()).toMatchObject({ error: 'invalid_grant', error_description: 'invalid refresh token' });
      expect(await refreshRows(clientId)).toHaveLength(0);
      await expectRefused(clientId, await rotated(first));
    });

    test('web sign-in is unchanged: a refresh does not renew the web session, a web use does, to seven days', async () => {
      const { cookie, sessionId } = await signedIn();
      const { clientId, tokens } = await connectMcp(cookie);
      await age(sessionId, 6, DAY);
      expect((await refresh(clientId, tokens.refresh_token)).status).toBe(200);
      expect(Math.abs((await session(sessionId)).expiresAt.getTime() - (Date.now() + DAY))).toBeLessThan(10_000);
      const web = await call('/get-session', {}, cookie);
      expect(web.status).toBe(200);
      expect(Math.abs((await session(sessionId)).expiresAt.getTime() - (Date.now() + 7 * DAY))).toBeLessThan(10_000);
    });
  });
}
