// TC-1441: /oauth2/userinfo through the real provider. A pending key export appears as `pending_key_export` for a
// client allowlisted in OPENKEY_TINYCLOUD_ONE_CLIENT_IDS, and never for any other client, `keys` scope or not. The
// provider and tracked migrations run in a separate process, as the other OAuth tests do.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateCodeChallenge } from 'better-auth/oauth2';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';

const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_PENDING_EXPORT_USERINFO_CHILD !== '1') {
  test('pending_key_export userinfo claim through the real provider', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_PENDING_EXPORT_USERINFO_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'pending-export-userinfo-isolated-test-secret',
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: 'https://openkey.test',
        CORS_ORIGIN: 'https://openkey.test',
        OAUTH_DYNAMIC_CLIENT_REGISTRATION: 'true',
        OPENKEY_TINYCLOUD_ONE_CLIENT_IDS: '',
        TINYCLOUD_BOOTSTRAP_ON_SIGN: 'off',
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
  const callback = 'https://one.example.test/callback';
  const verifier = 'pending-export-pkce-verifier-01234567890123456789';
  const owner = 'pending-export-owner';
  const address = '0x31d40B62C395B9418C4198363619B11c65cD406F';
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let cookie: string;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-pending-export-userinfo-'));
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
    await prisma.user.create({ data: { id: owner, email: `${owner}@example.test`, name: 'Owner', emailVerified: true } });
    await prisma.ethereumKey.create({ data: {
      id: 'pending-export-key', userId: owner, address, publicKey: address, keyType: 'EXTERNAL', label: 'Main',
    } });
    const sessionToken = randomUUID();
    await prisma.session.create({ data: { id: `${owner}-session`, userId: owner, token: sessionToken, expiresAt: new Date(Date.now() + 3_600_000) } });
    const context = await authModule.auth.$context;
    cookie = (await serializeSignedCookie(context.authCookies.sessionToken.name, sessionToken, context.secret)).split(';')[0]!;
  }, 90_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const call = (path: string, init: RequestInit = {}, authenticated = false) =>
    app.fetch(new Request(`${issuer}${path}`, { ...init, headers: { ...(authenticated ? { cookie } : {}), ...init.headers } }));

  async function register(name: string) {
    const response = await call('/oauth2/register', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: name, redirect_uris: [callback], token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code'], response_types: ['code'],
      }),
    });
    expect(response.status, await response.clone().text()).toBe(201);
    return (await response.json() as { client_id: string }).client_id;
  }

  async function accessToken(clientId: string, scope: string) {
    const query = new URLSearchParams({
      client_id: clientId, response_type: 'code', redirect_uri: callback, scope, state: 's',
      code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256',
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
    const exchanged = await call('/oauth2/token', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: clientId, grant_type: 'authorization_code', code, redirect_uri: callback, code_verifier: verifier }),
    });
    expect(exchanged.status, await exchanged.clone().text()).toBe(200);
    return (await exchanged.json() as { access_token: string }).access_token;
  }

  const userinfo = async (token: string) => {
    const response = await call('/oauth2/userinfo', { headers: { authorization: `Bearer ${token}` } });
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as Record<string, unknown>;
  };

  async function seedPendingExport() {
    const requestedAt = new Date(Date.now() - 3_600_000);
    const unlockAt = new Date(requestedAt.getTime() + 86_400_000);
    await prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe('SET LOCAL session_replication_role = replica');
      await tx.keyExportRequest.create({ data: {
        id: `exp_${randomUUID().replace(/-/g, '')}`, userId: owner, keyId: 'pending-export-key', keyAddress: address,
        status: 'PENDING_TIMELOCK', requestedAt, unlockAt, claimExpiresAt: new Date(unlockAt.getTime() + 86_400_000),
        initialAlertSentAt: requestedAt, initialAlertMessageId: 'msg_seed', timelockReceiptPayload: '{}', timelockReceiptMac: '0'.repeat(64),
        requestSessionId: `${owner}-session`, requestFactor1: 'passkey:seed', requestFactor2: 'email_otp',
      } });
    });
    return unlockAt;
  }

  describe('/oauth2/userinfo pending_key_export', () => {
    test('allowlisted first-party client: null with no export, then the tokenless claim; never for any other client', async () => {
      const firstParty = await register('TinyCloud One');
      const thirdParty = await register('Some app');
      process.env.OPENKEY_TINYCLOUD_ONE_CLIENT_IDS = firstParty;
      const firstToken = await accessToken(firstParty, 'openid email');
      const thirdToken = await accessToken(thirdParty, 'openid email keys');

      expect((await userinfo(firstToken)).pending_key_export).toBeNull();
      expect(await userinfo(thirdToken)).not.toHaveProperty('pending_key_export');

      const unlockAt = await seedPendingExport();
      const first = await userinfo(firstToken);
      expect(first.pending_key_export).toEqual({
        unlock_at: unlockAt.toISOString(),
        key_address: address,
        cancel_url: 'https://openkey.test/dashboard/keys/pending-export-key/export',
      });
      expect(JSON.stringify(first)).not.toContain('#token=');

      // The third-party client holds the `keys` scope and still never sees it.
      const third = await userinfo(thirdToken);
      expect(third).not.toHaveProperty('pending_key_export');
      expect(JSON.stringify(third)).not.toContain('/export');

      // Removing the client from the allowlist removes the claim.
      process.env.OPENKEY_TINYCLOUD_ONE_CLIENT_IDS = '';
      expect(await userinfo(firstToken)).not.toHaveProperty('pending_key_export');
    });
  });
}
