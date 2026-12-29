// POST /api/oauth/resource/mcp-connection against the real API and OAuth provider on PGlite with the tracked
// migrations. Runs in a child process: the API reads its relying party, origins and database when loaded.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateCodeChallenge } from 'better-auth/oauth2';
import { serializeSignedCookie } from 'better-call';
import { SignJWT, generateKeyPair } from 'jose';
import type { PrismaClient } from '@openkey/db';

const root = resolve(import.meta.dir, '../../../..');
const web = 'https://openkey.test';
/** In every user and client id the tests make, so the parent can look for them in the log. */
const MARK = 'marked-id';
/** Base64url SHA-256 of `openkey-mcp-consent:consent-row-1`: callers store the value, so it may never change. */
const FIXED_VALUE = 'Zr6VpJvdL79_Fv5Oiz6eev3OiDTXC7WqneBf8YUnrKY';

if (process.env.OPENKEY_MCP_CONNECTION_STATUS_CHILD !== '1') {
  test('connection status check for the hosted MCP server through the real provider', async () => {
    const child = Bun.spawn([process.execPath, 'test', '--timeout', '60000', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_MCP_CONNECTION_STATUS_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: randomBytes(48).toString('base64url'),
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: web,
        CORS_ORIGIN: web,
        OAUTH_VALID_AUDIENCES: 'https://other.example/mcp',
        OAUTH_DYNAMIC_CLIENT_REGISTRATION: 'true',
        ADMIN_API_KEY: randomBytes(32).toString('base64url'),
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
    // The failed read below is logged, and nothing the caller named or was told is.
    expect(stdout).toContain('"event":"resource_introspect_failed"');
    for (const secret of [MARK, FIXED_VALUE]) expect(stdout + stderr).not.toContain(secret);
  }, 300_000);
} else {
  const api = 'https://api.openkey.test';
  const route = '/api/oauth/resource/mcp-connection';
  const resource = 'https://mcp.tinycloud.xyz/chatgpt/mcp';
  const callback = 'https://chatgpt.com/connector_platform_oauth_redirect';
  const verifier = 'mcp-connection-status-pkce-verifier-0123456789012345';
  const NOTHING = { consent: null, active: false };
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let hashClientSecret: typeof import('../services/resource-server').hashClientSecret;
  let resourceServerMetadata: typeof import('../services/resource-server').resourceServerMetadata;
  let readResourceServerPolicy: typeof import('../services/resource-server').readResourceServerPolicy;
  type Client = { id: string; secret: string };
  let server: Client;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-mcp-connection-status-'));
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
    ({ hashClientSecret, resourceServerMetadata, readResourceServerPolicy } = await import('../services/resource-server'));
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
    server = await confidential(resourceServerMetadata([resource]));
  }, 120_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  }, 60_000);

  async function confidential(metadata: object | null, extra: object = {}): Promise<Client> {
    const client = { id: `${MARK}-server-${randomUUID()}`, secret: randomBytes(32).toString('base64url') };
    await prisma.oauthClient.create({ data: {
      id: client.id, clientId: client.id, clientSecret: hashClientSecret(client.secret), name: 'Server', redirectUris: ['https://server.invalid/cb'],
      scopes: ['openid'], type: 'web', public: false, tokenEndpointAuthMethod: 'client_secret_basic', ...(metadata ? { metadata } : {}), ...extra,
    } });
    return client;
  }
  async function appClient() {
    const clientId = `${MARK}-app-${randomUUID()}`;
    await prisma.oauthClient.create({ data: {
      id: clientId, clientId, name: 'Assistant', redirectUris: [callback], scopes: ['openid', 'email', 'offline_access', 'tinycloud:mcp'],
      grantTypes: ['authorization_code', 'refresh_token'], responseTypes: ['code'], type: 'web', public: true, tokenEndpointAuthMethod: 'none',
    } });
    return clientId;
  }
  async function person() {
    const userId = `${MARK}-user-${randomUUID()}`;
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: 'Person', emailVerified: true } });
    return userId;
  }
  async function signIn(userId: string) {
    const token = randomBytes(32).toString('base64url');
    await prisma.session.create({ data: { id: randomUUID(), userId, token, expiresAt: new Date(Date.now() + 7 * 86_400_000) } });
    return (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
  }

  const send = (path: string, cookie: string, body: object, method = 'POST') =>
    app.fetch(new Request(`${api}${path}`, { method, headers: { origin: web, 'content-type': 'application/json', cookie }, body: JSON.stringify(body) }));
  /** Approves the app on the consent page and exchanges the code, as the provider does it. */
  async function approve(clientId: string, cookie: string, scope = 'openid email offline_access tinycloud:mcp') {
    const mcp = scope.includes('tinycloud:mcp');
    const query = new URLSearchParams({
      client_id: clientId, response_type: 'code', redirect_uri: callback, scope, state: 'state', prompt: 'consent',
      ...(mcp ? { resource } : {}), code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256',
    });
    const authorized = await app.fetch(new Request(`${api}/api/auth/oauth2/authorize?${query}`, { headers: { cookie } }));
    const oauth_query = new URL(authorized.headers.get('location')!, api).searchParams.toString();
    const consented = await send('/api/auth/oauth2/consent', cookie, { accept: true, oauth_query });
    expect(consented.status).toBe(200);
    const code = new URL((await consented.json() as { url: string }).url).searchParams.get('code')!;
    const exchanged = await app.fetch(new Request(`${api}/api/auth/oauth2/token`, { method: 'POST', body: new URLSearchParams({
      client_id: clientId, grant_type: 'authorization_code', code, redirect_uri: callback, code_verifier: verifier, ...(mcp ? { resource } : {}),
    }) }));
    expect(exchanged.status).toBe(200);
    return (await exchanged.json() as { access_token: string }).access_token;
  }
  async function connected() {
    const [userId, clientId] = [await person(), await appClient()];
    const cookie = await signIn(userId);
    const token = await approve(clientId, cookie);
    return { userId, clientId, cookie, token, before: await status(userId, clientId) };
  }

  const basic = ({ id, secret: password }: Client) => ({ authorization: `Basic ${Buffer.from(`${id}:${password}`).toString('base64')}` });
  const ask = (body: string | URLSearchParams, headers: Record<string, string> = basic(server), path = route) =>
    app.fetch(new Request(`${api}${path}`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers }, body: body.toString() }));
  const named = (userId: string, clientId: string) => new URLSearchParams({ sub: userId, app_client_id: clientId });
  async function status(userId: string, clientId: string) {
    const response = await ask(named(userId, clientId));
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    return await response.json() as { consent: string | null; active: boolean };
  }
  async function disconnect(userId: string, clientId: string, cookie: string) {
    const { id } = await prisma.oauthConsent.findFirstOrThrow({ where: { userId, clientId } });
    expect((await send(`/api/account/tinycloud-apps/mcp/${id}`, cookie, { confirmation: 'DISCONNECT' }, 'DELETE')).status).toBe(200);
  }

  describe('the consent value', () => {
    test('is the fixed hash of the consent row\'s id, whatever the row allows', async () => {
      const [userId, clientId] = [await person(), await appClient()];
      await prisma.oauthConsent.create({ data: { id: 'consent-row-1', userId, clientId, scopes: ['openid'] } });
      const answer = await status(userId, clientId);
      expect(answer.consent === FIXED_VALUE).toBe(true);
      expect(answer.active).toBe(false);
    });

    test('stays when the person approves again, also with fewer scopes', async () => {
      const { userId, clientId, cookie, before } = await connected();
      expect(before).toEqual({ consent: expect.stringMatching(/^[\w-]{43}$/), active: true });
      await approve(clientId, cookie);
      expect(await status(userId, clientId)).toEqual(before);
      await approve(clientId, cookie, 'openid');
      expect(await status(userId, clientId)).toEqual({ consent: before.consent, active: false });
      await approve(clientId, cookie);
      expect(await status(userId, clientId)).toEqual(before);
    });

    test('is null after Disconnect and a different one after connecting again', async () => {
      const { userId, clientId, cookie, before } = await connected();
      await disconnect(userId, clientId, cookie);
      expect(await status(userId, clientId)).toEqual(NOTHING);
      await approve(clientId, cookie);
      const after = await status(userId, clientId);
      expect(after).toEqual({ consent: expect.stringMatching(/^[\w-]{43}$/), active: true });
      expect(after.consent).not.toBe(before.consent);
    });

    test('stays after signing out, which ends nothing', async () => {
      const { userId, clientId, cookie, before } = await connected();
      expect((await send('/api/auth/sign-out', cookie, {})).status).toBe(200);
      expect(await status(userId, clientId)).toEqual(before);
    });

    test('stays after signing out others while cancelling a key export; active follows the connection rows', async () => {
      const { userId, clientId, cookie, before } = await connected();
      const cancelled = await send('/api/keys/exports/none/cancel', cookie, { action: 'cancel_and_sign_out_others' });
      expect(cancelled.status).toBe(200);
      const standing = await prisma.mcpConnection.count({ where: { userId, clientId } }) > 0;
      expect(await status(userId, clientId)).toEqual({ consent: before.consent, active: standing });
    });

    test('differs between people and between apps', async () => {
      const [first, second] = [await connected(), await connected()];
      await approve(second.clientId, first.cookie);
      const values = [first.before, second.before, await status(first.userId, second.clientId)].map((answer) => answer.consent);
      expect(new Set(values).size).toBe(3);
    });

    /** Whether the provider lets the app ask for MCP access: it goes on to the consent page or answers `invalid_scope`. */
    async function mayAskForMcp(clientId: string, cookie: string) {
      const query = new URLSearchParams({
        client_id: clientId, response_type: 'code', redirect_uri: callback, scope: 'tinycloud:mcp', resource, state: 'state', prompt: 'consent',
        code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256',
      });
      const location = new URL((await app.fetch(new Request(`${api}/api/auth/oauth2/authorize?${query}`, { headers: { cookie } }))).headers.get('location')!, api);
      if (location.pathname === '/oauth/consent') return true;
      expect(location.searchParams.get('error')).toBe('invalid_scope');
      return false;
    }

    test('an app that may not ask for MCP access gets an error and never null, as the provider decides it', async () => {
      const userId = await person();
      const cookie = await signIn(userId);
      const seen: Record<string, boolean> = {};
      for (const [name, scopes] of Object.entries({
        'with MCP': ['openid', 'tinycloud:mcp'], 'without MCP': ['openid', 'email', 'keys', 'offline_access'], 'an empty list': [], 'no list': null,
      })) {
        const clientId = await appClient();
        await prisma.$executeRaw`UPDATE "oauth_client" SET "scopes" = ${scopes} WHERE "clientId" = ${clientId}`;
        const allowed = await mayAskForMcp(clientId, cookie);
        seen[name] = allowed;
        for (const consent of [false, true]) {
          if (consent) await prisma.oauthConsent.create({ data: { id: randomUUID(), userId, clientId, scopes: ['openid'] } });
          const response = await ask(named(userId, clientId));
          expect(response.status, name).toBe(allowed ? 200 : 422);
          const answer: { consent?: string | null; error?: string } = await response.json();
          if (allowed) expect(answer.consent === null, name).toBe(!consent);
          else expect(answer, name).toEqual({ error: 'not_an_mcp_app' });
        }
      }
      expect(seen).toEqual({ 'with MCP': true, 'without MCP': false, 'an empty list': false, 'no list': false });
    });

    test('is decided for the app before anything about the person is read', async () => {
      const { userId, clientId } = await connected();
      const other = await appClient();
      await prisma.oauthClient.update({ where: { clientId: other }, data: { scopes: ['openid'] } });
      const tables = ['oauth_consent', 'mcp_connection', 'user'];
      for (const table of tables) await prisma.$executeRawUnsafe(`ALTER TABLE "${table}" RENAME TO "${table}_away"`);
      try {
        expect((await ask(named(userId, other))).status).toBe(422);
        expect(await status(userId, 'no-app')).toEqual(NOTHING);
        expect((await ask(named(userId, clientId))).status).toBe(503);
      } finally {
        for (const table of tables) await prisma.$executeRawUnsafe(`ALTER TABLE "${table}_away" RENAME TO "${table}"`);
      }
    });

    test('an app that is no longer allowed to ask for MCP access gets the error, not null', async () => {
      const { userId, clientId, before } = await connected();
      await prisma.oauthClient.update({ where: { clientId }, data: { scopes: ['openid'] } });
      expect((await ask(named(userId, clientId))).status).toBe(422);
      await prisma.oauthClient.update({ where: { clientId }, data: { scopes: ['openid', 'tinycloud:mcp'] } });
      expect(await status(userId, clientId)).toEqual(before);
    });

    test('an unknown person and an unknown app get the same answer as a pair without a consent', async () => {
      const { userId, clientId } = await connected();
      for (const [sub, client] of [['nobody', clientId], [userId, 'no-app'], ['nobody', 'no-app'], [userId, await appClient()]] as const) {
        expect(await status(sub, client)).toEqual(NOTHING);
      }
      // A removed app is an unknown one, whatever it left behind.
      await prisma.oauthClient.delete({ where: { clientId } });
      expect(await status(userId, clientId)).toEqual(NOTHING);
    });
  });

  describe('active', () => {
    test('ends with the 30 days', async () => {
      const { userId, clientId, before } = await connected();
      await prisma.mcpConnection.updateMany({ where: { userId, clientId }, data: { expiresAt: new Date(Date.now() - 1) } });
      expect(await status(userId, clientId)).toEqual({ consent: before.consent, active: false });
    });

    test('holds while one of two connections stands, and needs a row', async () => {
      const { userId, clientId, before } = await connected();
      await approve(clientId, await signIn(userId));
      const [one, two] = await prisma.mcpConnection.findMany({ where: { userId, clientId } });
      await prisma.mcpConnection.update({ where: { id: one!.id }, data: { expiresAt: new Date(Date.now() - 1) } });
      expect(await status(userId, clientId)).toEqual(before);
      await prisma.mcpConnection.delete({ where: { id: two!.id } });
      expect(await status(userId, clientId)).toEqual({ consent: before.consent, active: false });
      await prisma.mcpConnection.deleteMany({ where: { userId } });
      expect(await status(userId, clientId)).toEqual({ consent: before.consent, active: false });
    });

    test('is false on a locked or held account and for a disabled app, and the value stays', async () => {
      const { userId, clientId, before } = await connected();
      const ended = { consent: before.consent, active: false };
      for (const column of ['lockedAt', 'reviewerHoldAt'] as const) {
        await prisma.user.update({ where: { id: userId }, data: { [column]: new Date() } });
        expect(await status(userId, clientId)).toEqual(ended);
        await prisma.user.update({ where: { id: userId }, data: { [column]: null } });
        expect(await status(userId, clientId)).toEqual(before);
      }
      await prisma.oauthClient.update({ where: { clientId }, data: { disabled: true } });
      expect(await status(userId, clientId)).toEqual(ended);
    });

    test('is a boolean whatever the consent row holds for its scopes', async () => {
      const { userId, clientId, before } = await connected();
      for (const [scopes, active] of [['NULL', false], ['ARRAY[NULL]::text[]', false], ["'{}'", false], ["ARRAY[NULL, 'tinycloud:mcp']", true]] as const) {
        await prisma.$executeRawUnsafe(`UPDATE "oauth_consent" SET "scopes" = ${scopes} WHERE "userId" = $1`, userId);
        expect(await status(userId, clientId), scopes).toEqual({ consent: before.consent, active });
      }
    });

    test('is false for an app-review account, even with a connection row', async () => {
      const { userId, clientId, before } = await connected();
      await prisma.reviewerAccount.update({ where: { store: 'openai' }, data: { userId } });
      expect(await status(userId, clientId)).toEqual({ consent: before.consent, active: false });
      await prisma.reviewerAccount.update({ where: { store: 'openai' }, data: { userId: null } });
      expect(await status(userId, clientId)).toEqual(before);
    });

    test('a deleted account has no consent', async () => {
      const { userId, clientId } = await connected();
      await prisma.user.delete({ where: { id: userId } });
      expect(await status(userId, clientId)).toEqual(NOTHING);
    });
  });

  describe('who may ask', () => {
    test('nothing but an enabled, confidential resource server for a hosted MCP resource', async () => {
      const { userId, clientId, cookie, token } = await connected();
      const body = named(userId, clientId);
      const metadata = resourceServerMetadata([resource]);
      const refused: Record<string, Record<string, string>> = {
        'no credentials': {},
        'the signed-in person': { cookie, origin: web },
        'an access token': { authorization: `Bearer ${token}` },
        'a wrong secret': basic({ id: server.id, secret: 'wrong' }),
        'an unknown client': basic({ id: 'nobody', secret: 'wrong' }),
        'an ordinary confidential app': basic(await confidential(null)),
        'a disabled resource server': basic(await confidential(metadata, { disabled: true })),
        'a public client': basic(await confidential(metadata, { public: true })),
      };
      for (const [who, headers] of Object.entries(refused)) {
        const response = await ask(body, headers);
        expect(response.status, who).toBe(401);
        expect(response.headers.get('cache-control')).toBe('no-store');
        expect(await response.json(), who).toEqual({ error: 'invalid_client', error_description: expect.any(String) });
      }
      const publicApp = new URLSearchParams(body);
      publicApp.set('client_id', clientId);
      expect((await ask(publicApp, {})).status).toBe(401);

      const other = await ask(body, basic(await confidential(resourceServerMetadata(['https://other.example/mcp']))));
      expect(other.status).toBe(403);
      expect(await other.json()).toEqual({ error: 'access_denied' });
    });

    test('the credentials may be in the form, and not in both places', async () => {
      const { userId, clientId, before } = await connected();
      const body = named(userId, clientId);
      body.set('client_id', server.id);
      body.set('client_secret', server.secret);
      const response = await ask(body, {});
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual(before);
      expect((await ask(body)).status).toBe(401);
    });

    test('its limit is its own, not the token status check\'s', async () => {
      const limited = await confidential(resourceServerMetadata([resource], { rateLimitPerMinute: 1 }));
      const body = named('nobody', 'no-app');
      expect((await ask(body, basic(limited))).status).toBe(200);
      const second = await ask(body, basic(limited));
      expect(second.status).toBe(429);
      expect(Number(second.headers.get('retry-after'))).toBeGreaterThan(0);
      expect(await second.json()).toEqual({ error: 'too_many_requests' });
      expect((await ask('token=a.b.c', basic(limited), '/api/oauth/resource/introspect')).status).toBe(200);
    });

    test('failed authentications are limited by address, here alone, and never the real server', async () => {
      const body = named('nobody', 'no-app');
      const from = { 'cf-connecting-ip': 'one-address' };
      const wrong = { ...basic({ id: server.id, secret: 'wrong' }), ...from };
      for (let attempt = 0; attempt < 20; attempt += 1) expect((await ask(body, wrong)).status).toBe(401);
      const refused = await ask(body, wrong);
      expect(refused.status).toBe(429);
      expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0);
      expect((await ask(body, { ...basic(server), ...from })).status).toBe(200);
      expect((await ask('token=a.b.c', wrong, '/api/oauth/resource/introspect')).status).toBe(401);
    });
  });

  // The right to ask is an entry in the client's `metadata` column that only OpenKey's own registration script writes.
  // These hold the provider library to it: open registration is on, and none of its ways may write that entry.
  describe('nobody makes an app of their own a resource server', () => {
    let address = 0;
    /** Every way to put the entry into a request, as fields beside the ordinary ones. */
    async function attempts(): Promise<Record<string, Record<string, unknown>>> {
      const metadata = resourceServerMetadata([resource]);
      const entry = metadata.tinycloudResourceServer;
      const { privateKey } = await generateKeyPair('EdDSA');
      const statement = (claims: Record<string, unknown>) =>
        new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA' }).setIssuer(web).setIssuedAt().sign(privateKey);
      return {
        'metadata': { metadata },
        'metadata as a string': { metadata: JSON.stringify(metadata) },
        'metadata as a string of a string': { metadata: JSON.stringify(JSON.stringify(metadata)) },
        'metadata in metadata': { metadata: { metadata } },
        'metadata in metadata, as strings': { metadata: JSON.stringify({ metadata: JSON.stringify(metadata) }) },
        'strings in metadata': { metadata: { metadata: JSON.stringify(metadata), tinycloudResourceServer: JSON.stringify(entry) } },
        'a field of its own': { ...metadata },
        'a field of its own, as a string': { tinycloudResourceServer: JSON.stringify(entry) },
        'a dotted field': { 'metadata.tinycloudResourceServer': entry },
        'a prototype': JSON.parse(`{"__proto__":${JSON.stringify({ metadata, ...metadata })}}`) as Record<string, unknown>,
        'a signed software statement with metadata': { software_statement: await statement({ metadata }) },
        'a signed software statement with the field': { software_statement: await statement({ ...metadata }) },
        'an unsigned software statement': { software_statement: `${btoa('{"alg":"none"}')}.${btoa(JSON.stringify({ metadata }))}.` },
        'an update in the request': { update: { metadata, ...metadata } },
      };
    }
    const registration = (method: string) => ({
      client_name: 'Assistant', redirect_uris: [callback], token_endpoint_auth_method: method,
      grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
    });
    /** The stored row holds no entry, and the client's own credentials get no answer from either route. */
    async function getsNothing(name: string, clientId: string, password: string, asked: { userId: string; clientId: string; token: string }) {
      const row = await prisma.oauthClient.findUniqueOrThrow({ where: { clientId } });
      expect(readResourceServerPolicy(row.metadata), name).toBeNull();
      expect(JSON.stringify(row.metadata), name).not.toContain('tinycloudResourceServer');
      for (const [path, body] of [
        [route, named(asked.userId, asked.clientId)], ['/api/oauth/resource/introspect', new URLSearchParams({ token: asked.token })],
      ] as const) {
        const inForm = new URLSearchParams(body);
        inForm.set('client_id', clientId);
        inForm.set('client_secret', password);
        for (const [sent, headers] of [[body, basic({ id: clientId, secret: password })], [inForm, {}]] as const) {
          // A new address each time: the answer is about the client, not the limit for failed authentications.
          address += 1;
          const response = await ask(sent, { ...headers, 'cf-connecting-ip': `address-${address}` }, path);
          expect(response.status, `${name}: ${path}`).toBe(401);
        }
      }
    }
    async function provider(name: string, path: string, body: object, cookie: string) {
      const response = await send(`/api/auth/oauth2/${path}`, cookie, body);
      expect([200, 201, 400], `${name}: ${response.status}`).toContain(response.status);
      const answer = await response.json() as { client_id?: string; client_secret?: string };
      return { done: response.ok, id: answer.client_id ?? '', password: answer.client_secret };
    }

    for (const [path, signedIn] of [['register', false], ['register', true], ['create-client', true]] as const) {
      test(`with ${path}, ${signedIn ? 'signed in' : 'not signed in'}`, async () => {
        const asked = await connected();
        const cookie = signedIn ? await signIn(await person()) : '';
        const made: string[] = [];
        for (const [name, extra] of Object.entries(await attempts())) {
          for (const method of ['none', 'client_secret_basic', 'client_secret_post']) {
            const client = await provider(`${name}, ${method}`, path, { ...registration(method), ...extra }, cookie);
            if (!client.done) continue;
            made.push(name);
            expect(client.password === undefined, method).toBe(method === 'none');
            await getsNothing(`${name}, ${method}`, client.id, client.password ?? 'none', asked);
          }
        }
        // The attempts are stored as ordinary clients, not all turned away for another reason.
        expect(new Set(made).size).toBeGreaterThan(10);
      }, 120_000);
    }

    test('with update-client, on a client of their own', async () => {
      const asked = await connected();
      const cookie = await signIn(await person());
      const changed: string[] = [];
      for (const method of ['none', 'client_secret_basic']) {
        const own = await provider(method, 'create-client', registration(method), cookie);
        expect(own.done).toBe(true);
        for (const [name, extra] of Object.entries(await attempts())) {
          for (const body of [
            { client_id: own.id, update: { client_name: name, ...extra } }, { update: { client_name: name }, ...extra, client_id: own.id },
          ]) {
            if ((await provider(name, 'update-client', body, cookie)).done) changed.push(name);
          }
          await getsNothing(`${name}, ${method}`, own.id, own.password ?? 'none', asked);
        }
      }
      expect(new Set(changed).size).toBeGreaterThan(10);
    }, 120_000);

    test('with the admin routes, which refuse a person without their right', async () => {
      const cookie = await signIn(await person());
      const target = await appClient();
      const before = await prisma.oauthClient.count();
      for (const [name, extra] of Object.entries(await attempts())) {
        const create = { ...registration('client_secret_basic'), name, redirectUris: [callback], ...extra };
        for (const [method, path, body] of [
          ['POST', '/api/auth/admin/oauth2/create-client', create],
          ['PATCH', '/api/auth/admin/oauth2/update-client', { client_id: target, update: { client_name: name, ...extra } }],
          ['POST', '/api/admin/oauth/clients', create],
          ['PATCH', `/api/admin/oauth/clients/${target}`, { name, ...extra }],
        ] as const) {
          expect([401, 403, 404], `${name}: ${path}`).toContain((await send(path, cookie, body, method)).status);
        }
      }
      expect(await prisma.oauthClient.count()).toBe(before);
      expect((await prisma.oauthClient.findUniqueOrThrow({ where: { clientId: target } })).metadata).toBeNull();
    });

    test('with the Console of an organization they administer', async () => {
      const asked = await connected();
      const adminId = await person();
      const cookie = await signIn(adminId);
      const { id: organizationId } = await prisma.organization.create({ data: {
        name: 'Organization', memberships: { create: { userId: adminId, role: 'ADMIN' } },
      } });
      const apps = `/api/console/organizations/${organizationId}/apps`;
      const confidentialFields = { public: false, clientSecret: hashClientSecret('chosen'), client_secret: 'chosen', tokenEndpointAuthMethod: 'client_secret_basic' };
      for (const [name, extra] of Object.entries(await attempts())) {
        const created = await send(apps, cookie, { name, redirectUris: [callback], ...confidentialFields, ...extra });
        expect(created.status, name).toBe(201);
        const { client } = await created.json() as { client: { id: string; clientId: string } };
        await getsNothing(name, client.clientId, 'chosen', asked);
        expect((await send(`${apps}/${client.id}`, cookie, { name: 'Renamed', ...confidentialFields, ...extra }, 'PATCH')).status, name).toBe(200);
        await getsNothing(name, client.clientId, 'chosen', asked);
        expect((await send(`${apps}/${client.id}`, cookie, {}, 'DELETE')).status, name).toBe(200);
      }
    }, 120_000);

    test('with a client id that is the address of a document describing the app', async () => {
      const cookie = await signIn(await person());
      const id = 'https://assistant.example/client.json';
      const metadata = resourceServerMetadata([resource]);
      const original = globalThis.fetch;
      const read: string[] = [];
      globalThis.fetch = ((input: RequestInfo | URL) => {
        read.push(String(input instanceof Request ? input.url : input));
        return Promise.resolve(Response.json({ client_id: id, ...registration('none'), ...metadata, metadata }));
      }) as typeof fetch;
      try {
        const query = new URLSearchParams({
          client_id: id, response_type: 'code', redirect_uri: callback, scope: 'openid', state: 'state',
          code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256',
        });
        await app.fetch(new Request(`${api}/api/auth/oauth2/authorize?${query}`, { headers: { cookie } }));
      } finally {
        globalThis.fetch = original;
      }
      expect(read).toEqual([]);
      expect(await prisma.oauthClient.findUnique({ where: { clientId: id } })).toBeNull();
    });

    test('by taking over the client of the real one', async () => {
      const { userId, clientId, before } = await connected();
      const cookie = await signIn(await person());
      const row = () => prisma.oauthClient.findUniqueOrThrow({ where: { clientId: server.id } });
      const untouched = await row();
      for (const [path, body] of [
        ['client/rotate-secret', { client_id: server.id }],
        ['update-client', { client_id: server.id, update: { client_name: 'Taken', redirect_uris: [callback] } }],
        ['delete-client', { client_id: server.id }],
      ] as const) {
        for (const session of [cookie, '']) {
          expect([401, 403, 404], path).toContain((await send(`/api/auth/oauth2/${path}`, session, body)).status);
        }
      }
      expect(await row()).toEqual(untouched);
      expect(await status(userId, clientId)).toEqual(before);
    });

    test('a client that has the entry is answered, so the refusals above are about the entry', async () => {
      const { userId, clientId, before } = await connected();
      const own = await provider('own', 'register', registration('client_secret_basic'), '');
      expect((await ask(named(userId, clientId), basic({ id: own.id, secret: own.password! }))).status).toBe(401);
      await prisma.oauthClient.update({ where: { clientId: own.id }, data: { metadata: resourceServerMetadata([resource]) as object } });
      const response = await ask(named(userId, clientId), basic({ id: own.id, secret: own.password! }));
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual(before);
    });
  });

  describe('an answer that is not one', () => {
    test('a malformed request is 400, never an unknown person', async () => {
      const { userId, clientId } = await connected();
      const good = named(userId, clientId).toString();
      for (const body of [
        '', `sub=${userId}`, `app_client_id=${clientId}`, `sub=&app_client_id=${clientId}`, `sub=${userId}&app_client_id=`,
        `${good}&sub=${userId}`, `${good}&app_client_id=other`, `sub=${userId}%00&app_client_id=${clientId}`,
        `${good}&filler=${'x'.repeat(17_000)}`, `${good}&filler=%ZZ`,
        // Garbled in either id: broken or non-UTF-8 encoding, encoded twice, spaces and controls of any kind.
        ...['%ZZ', '%2', '%', '%ff', '%2541', '%20', '+', '%09', '%7f', '%C2%A0', '%E2%80%8B', '%C2%85', '%EF%BB%BF', '%EF%BF%BD', '%C3%A9', '\u00a0'].flatMap((garbled) => [
          `sub=${userId}${garbled}&app_client_id=${clientId}`, `sub=${userId}&app_client_id=${garbled}${clientId}`,
        ]),
      ]) {
        const response = await ask(body);
        expect(response.status, body.replaceAll(userId, 'USER').replaceAll(clientId, 'APP').slice(0, 60)).toBe(400);
        expect(await response.json()).toEqual({ error: 'invalid_request' });
      }
      const json = await ask(JSON.stringify({ sub: userId, app_client_id: clientId }), { ...basic(server), 'content-type': 'application/json' });
      expect(json.status).toBe(400);
      for (const [type, expected] of [
        ['application/x-www-form-urlencoded-other', 400], ['text/plain', 400],
        ['application/x-www-form-urlencoded; charset=UTF-8', 200], ['Application/X-WWW-Form-Urlencoded', 200],
      ] as const) {
        expect((await ask(good, { ...basic(server), 'content-type': type })).status, type).toBe(expected);
      }
      // Fields the route does not know are ignored.
      expect((await ask(`${good}&token=x&other=1`)).status).toBe(200);
    });

    test('every kind of id that exists is read as it is', async () => {
      const generated = await app.fetch(new Request(`${api}/api/auth/oauth2/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({
        client_name: 'Assistant', redirect_uris: [callback], token_endpoint_auth_method: 'none', grant_types: ['authorization_code'], response_types: ['code'],
      }) }));
      const { client_id: registered } = await generated.json() as { client_id: string };
      const context = await (await import('../auth')).auth.$context;
      const userIds = [context.generateId({ model: 'user' }) as string, randomUUID(), 'cm5x1abcd0000xyz12345abcd'];
      const existing = ['ok_b7f45f3f3a0cb66ebc361bd4badfe15d', 'exo-native', 'https://assistant.example:8443/.well-known/client~1.json?v=2&kind=mcp'];
      for (const id of userIds) await prisma.user.create({ data: { id, email: `${id}@example.test`, name: 'Person' } });
      for (const id of existing) await prisma.oauthClient.create({ data: { id, clientId: id, name: 'Assistant', redirectUris: [callback], scopes: ['tinycloud:mcp'], public: true } });
      for (const userId of userIds) {
        for (const clientId of [registered, ...existing]) {
          expect(await status(userId, clientId)).toEqual(NOTHING);
          await prisma.oauthConsent.create({ data: { id: randomUUID(), userId, clientId, scopes: ['openid'] } });
          expect((await status(userId, clientId)).consent).not.toBeNull();
        }
      }
    });

    for (const table of ['oauth_consent', 'mcp_connection', 'user', 'oauth_client']) {
      test(`a failed read of ${table} is 503, never null`, async () => {
        const { userId, clientId, before } = await connected();
        await prisma.$executeRawUnsafe(`ALTER TABLE "${table}" RENAME TO "${table}_away"`);
        try {
          const response = await ask(named(userId, clientId));
          expect(response.status).toBe(503);
          expect(response.headers.get('cache-control')).toBe('no-store');
          expect(await response.json()).toEqual({ error: 'temporarily_unavailable' });
        } finally {
          await prisma.$executeRawUnsafe(`ALTER TABLE "${table}_away" RENAME TO "${table}"`);
        }
        expect(await status(userId, clientId)).toEqual(before);
      });
    }
  });
}
