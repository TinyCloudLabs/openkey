import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateCodeChallenge } from 'better-auth/oauth2';
import { serializeSignedCookie } from 'better-call';
import { decodeJwt } from 'jose';
import type { PrismaClient } from '@openkey/db';

// API unit tests replace modules process-wide. Exercise the real provider and
// tracked database migrations in a separate process, as the other MCP provider
// tests do.
const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_CONSENT_REFRESH_TEST_CHILD !== '1') {
  test('consent and continue on a session due for refresh issue exactly one code', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_CONSENT_REFRESH_TEST_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'consent-session-refresh-isolated-test-secret',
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
  const issuer = 'https://api.openkey.test/api/auth';
  const resource = 'https://mcp.tinycloud.xyz/mcp';
  const callback = 'https://chatgpt.com/connector_platform_oauth_redirect';
  const verifier = 'consent-session-refresh-pkce-verifier-0123456789';
  const MCP_SCOPES = 'openid email offline_access tinycloud:mcp';
  const DAY = 86_400_000;
  const ownerAddress = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
  // The development sign-in code for this address (auth.ts `generateOTP`).
  const DEV_EMAIL = 'test@openkey.dev';
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let counter = 0;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-consent-refresh-'));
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
  const json = (path: string, body: unknown, cookie?: string) => call(path, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  }, cookie);
  const form = (path: string, values: Record<string, string>) => call(path, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(values),
  });

  /** A user whose web sign-in began `ageMs` ago and still has two days left. */
  async function signedIn(ageMs: number, email?: string) {
    const n = ++counter;
    const userId = `fresh-user-${n}`;
    const sessionId = `fresh-session-${n}`;
    const token = randomUUID();
    await prisma.user.create({ data: { id: userId, email: email ?? `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.ethereumKey.create({ data: { id: `fresh-key-${n}`, userId, address: ownerAddress(n), publicKey: '0x1', keyType: 'EXTERNAL' } });
    await prisma.session.create({ data: { id: sessionId, userId, token, createdAt: new Date(Date.now() - ageMs), expiresAt: new Date(Date.now() + 2 * DAY) } });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    return { userId, sessionId, cookie };
  }

  async function register(scope: string) {
    const registered = await call('/oauth2/register', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Fresh sign-in regression', redirect_uris: [callback], token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], scope,
      }),
    });
    expect(registered.status, await registered.clone().text()).toBe(200);
    return (await registered.json() as { client_id: string }).client_id;
  }

  /** An authorize request; `scope: null` sends none, so the provider uses the client's own. */
  async function authorize(cookie: string | undefined, clientId: string, scope: string | null, extra: Record<string, string> = {}) {
    const query = new URLSearchParams({
      client_id: clientId, response_type: 'code', redirect_uri: callback, ...(scope === null ? {} : { scope }), resource,
      state: 'state', code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256', ...extra,
    });
    const response = await call(`/oauth2/authorize?${query}`, {}, cookie);
    expect(response.status, await response.clone().text()).toBe(302);
    return new URL(response.headers.get('location')!, issuer);
  }
  const isConsentPage = (url: URL) => url.origin + url.pathname === 'https://openkey.test/oauth/consent';
  const isLoginPage = (url: URL) => url.origin + url.pathname === 'https://openkey.test/auth/login';
  const codes = () => prisma.verification.count();
  const consented = (userId: string, clientId: string) => prisma.oauthConsent.create({ data: { id: `consent-${userId}-${clientId}`, userId, clientId, scopes: MCP_SCOPES.split(' ') } });
  const codeIn = (url: string) => new URL(url).searchParams.get('code');
  const remainingDays = async (sessionId: string) => ((await prisma.session.findUniqueOrThrow({ where: { id: sessionId } })).expiresAt.getTime() - Date.now()) / DAY;

  // The authorize request that precedes consent already refreshes the session, so the row is put back before the request under test.
  const dueForRefresh = (sessionId: string) => prisma.session.update({ where: { id: sessionId }, data: { expiresAt: new Date(Date.now() + 2 * DAY) } });

  // A session whose expiry is two days out was signed in five days ago, so Better Auth is due to refresh it (update age
  // one day). From 1.6.35 the refresh inside consent or continue sets a cookie, which makes the provider's after-hook
  // dispatch authorize a second time; the second dispatch must not leave a second code behind.
  describe('a session that is due for refresh', () => {
    test('consent issues one code and delivers it', async () => {
      const { cookie, sessionId } = await signedIn(2 * DAY);
      const clientId = await register(MCP_SCOPES);
      const consent = await authorize(cookie, clientId, MCP_SCOPES);
      expect(isConsentPage(consent)).toBe(true);
      await dueForRefresh(sessionId);
      const before = await codes();
      const approved = await json('/oauth2/consent', { accept: true, oauth_query: consent.searchParams.toString() }, cookie);
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await remainingDays(sessionId), 'the session was refreshed to the full 7 days in this request').toBeGreaterThan(6);
      const code = codeIn(((await approved.json()) as { url?: string }).url ?? '');
      expect(code).toBeTruthy();
      expect(await codes() - before).toBe(1);
    });

    test('continue issues one code and delivers it', async () => {
      const young = await signedIn(2 * DAY);
      const clientId = await register(MCP_SCOPES);
      await consented(young.userId, clientId);
      const created = await authorize(young.cookie, clientId, MCP_SCOPES, { prompt: 'create' });
      await dueForRefresh(young.sessionId);
      const before = await codes();
      const resumed = await json('/oauth2/continue', { created: true, oauth_query: created.searchParams.toString() }, young.cookie);
      expect(resumed.status, await resumed.clone().text()).toBe(200);
      expect(await remainingDays(young.sessionId), 'the session was refreshed to the full 7 days in this request').toBeGreaterThan(6);
      const code = codeIn(((await resumed.json()) as { url?: string }).url ?? '');
      expect(code).toBeTruthy();
      expect(await codes() - before).toBe(1);
    });
  });
}
