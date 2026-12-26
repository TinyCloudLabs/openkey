// One approval for a hosted MCP app (TC-2170) against the real API on PGlite with the tracked migrations. The MCP
// server's `/oauth/session-key` and the TinyCloud node are stand-ins that answer as @tinycloud/mcp 0.21.0 and the node
// do. Runs in a child process: the API reads its relying party, origins and database when loaded.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateCodeChallenge } from 'better-auth/oauth2';
import { serializeSignedCookie } from 'better-call';
import { encodeBase58btc } from '@openkey/capability-review';
import type { PrismaClient } from '@openkey/db';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { createSoftPasskey, type SoftPasskey } from './soft-passkey';

const root = resolve(import.meta.dir, '../../../..');
const web = 'https://openkey.test';

function ed25519() {
  const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
  const raw = Buffer.from(jwk.x!, 'base64url');
  return { did: `did:key:z${encodeBase58btc(Uint8Array.from([0xed, 0x01, ...raw]))}`, jwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x! } };
}

if (process.env.OPENKEY_MCP_SINGLE_APPROVAL_CHILD !== '1') {
  const renewer = ed25519();
  test('one approval connects a hosted MCP app and its access follows the connection', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_MCP_SINGLE_APPROVAL_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: randomBytes(48).toString('base64url'),
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: web,
        CORS_ORIGIN: web,
        OAUTH_DYNAMIC_CLIENT_REGISTRATION: 'true',
        OPENKEY_RENEWAL_LEASES: 'enabled',
        OPENKEY_RENEWAL_NODE_DID: ed25519().did,
        OPENKEY_RENEWAL_RENEWER_DID: renewer.did,
        TEST_RENEWER_PUBLIC_KEY: renewer.jwk.x,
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
  }, 300_000);
} else {
  const api = 'https://api.openkey.test';
  const resource = 'https://mcp.tinycloud.xyz/chatgpt/mcp';
  const node = 'https://node.tinycloud.xyz';
  const callback = 'https://chatgpt.com/connector_platform_oauth_redirect';
  const verifier = 'mcp-single-approval-pkce-verifier-0123456789012345';
  const FLOW_HEADER = 'x-openkey-passkey-flow';
  const read = (space: string, path: string) => ({ service: 'tinycloud.kv', space, path, actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] });
  const BOOTSTRAP = [read('account', 'spaces/'), read('account', 'applications/'), read('applications', 'xyz.tinycloud.tinyapps.catalog/')];
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let tee: typeof import('@openkey/tee');
  let bootstrapVersion: string;
  let revokeUserAccess: typeof import('../services/apple-notifications').revokeUserAccess;
  let server: { id: string; secret: string };
  const originalFetch = globalThis.fetch;
  // The MCP server's answer to OpenKey; a test may replace it.
  let sessionKeyAnswer: () => Response;
  let tenant: ReturnType<typeof ed25519>;

  const askOf = (key: ReturnType<typeof ed25519>, permissions: unknown[] = BOOTSTRAP) => Response.json({
    // The DID URL form the live server sends.
    sessionDid: `${key.did}#${key.did.slice('did:key:'.length)}`,
    sessionJwk: key.jwk, nodeHost: node, permissions, grantLifetimeSeconds: 30 * 86_400, leaseLifetimeSeconds: 90 * 86_400,
  });

  beforeAll(async () => {
    globalThis.fetch = ((input: RequestInfo | URL) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url === 'https://mcp.tinycloud.xyz/chatgpt/oauth/session-key') return Promise.resolve(sessionKeyAnswer());
      if (url === `${node}/delegate`) return Promise.resolve(Response.json({ activated: ['account'], skipped: [] }));
      if (url === `${node}/info`) return Promise.resolve(Response.json({ nodeId: process.env.OPENKEY_RENEWAL_NODE_DID }));
      if (url === `${node}/.well-known/tinycloud/node-keys`) {
        return Promise.resolve(Response.json({
          nodeDid: process.env.OPENKEY_RENEWAL_NODE_DID, renewerDid: process.env.OPENKEY_RENEWAL_RENEWER_DID,
          renewerPublicKey: process.env.TEST_RENEWER_PUBLIC_KEY, renewerEpoch: 1,
        }));
      }
      return Promise.reject(new Error(`External network disabled in this test: ${url}`));
    }) as typeof fetch;
    directory = await mkdtemp(join(tmpdir(), 'openkey-mcp-single-approval-'));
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
    tee = await import('@openkey/tee');
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    bootstrapVersion = (await import('../services/tinycloud-bootstrap')).TINYCLOUD_BOOTSTRAP_VERSION;
    ({ revokeUserAccess } = await import('../services/apple-notifications'));
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
    const { hashClientSecret, resourceServerMetadata } = await import('../services/resource-server');
    server = { id: 'mcp-resource-server', secret: randomBytes(32).toString('base64url') };
    await prisma.oauthClient.create({ data: {
      id: server.id, clientId: server.id, clientSecret: hashClientSecret(server.secret), name: 'MCP', redirectUris: ['https://resource-server.invalid/cb'],
      scopes: ['openid'], type: 'web', public: false, tokenEndpointAuthMethod: 'client_secret_basic', metadata: resourceServerMetadata([resource]) as object,
    } });
  }, 120_000);

  afterAll(async () => {
    globalThis.fetch = originalFetch;
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const post = (path: string, cookie: string, body: unknown, headers: Record<string, string> = {}, method = 'POST') =>
    app.fetch(new Request(`${api}${path}`, { method, headers: { origin: web, 'content-type': 'application/json', cookie, ...headers }, body: JSON.stringify(body) }));
  const form = (path: string, values: Record<string, string>, headers: Record<string, string> = {}) =>
    app.fetch(new Request(`${api}${path}`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers }, body: new URLSearchParams(values) }));
  const cookieHeader = (response: Response) => response.headers.getSetCookie().map((cookie) => cookie.split(';')[0]).join('; ');

  async function signIn(userId: string) {
    const token = randomBytes(32).toString('base64url');
    await prisma.session.create({ data: { id: randomUUID(), userId, token, expiresAt: new Date(Date.now() + 7 * 86_400_000) } });
    return (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
  }

  async function owner(setup: 'complete' | null = 'complete') {
    tenant = ed25519();
    sessionKeyAnswer = () => askOf(tenant);
    const userId = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    const privateKey = tee.generatePrivateKey();
    const address = tee.getAddressFromPrivateKey(privateKey);
    const sealingContext = randomBytes(32).toString('base64url');
    const sealingKey = await tee.createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
    const key = await prisma.ethereumKey.create({ data: {
      userId, address, publicKey: '0x1', sealedBlob: await tee.seal(privateKey, sealingKey), sealingContext, keyType: 'MANAGED', isCanonicalTinyCloud: true,
    } });
    if (setup) {
      await prisma.tinyCloudBootstrapState.create({ data: {
        userId, keyId: key.id, address, chainId: 1, tinycloudHost: node, bootstrapVersion, status: setup, checkedAt: new Date(),
      } });
    }
    return { userId, cookie: await signIn(userId), address };
  }

  async function registerApp() {
    const response = await app.fetch(new Request(`${api}/api/auth/oauth2/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({
      client_name: 'Assistant', redirect_uris: [callback], token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], scope: 'openid email offline_access tinycloud:mcp',
    }) }));
    expect(response.status, await response.clone().text()).toBe(201);
    return (await response.json() as { client_id: string }).client_id;
  }

  /** The signed query the consent page is opened with. */
  async function consentQuery(clientId: string, cookie: string) {
    const query = new URLSearchParams({
      client_id: clientId, response_type: 'code', redirect_uri: callback, scope: 'openid email offline_access tinycloud:mcp', resource,
      state: 'state', code_challenge: await generateCodeChallenge(verifier), code_challenge_method: 'S256', prompt: 'consent',
    });
    const authorized = await app.fetch(new Request(`${api}/api/auth/oauth2/authorize?${query}`, { headers: { cookie } }));
    expect(authorized.status, await authorized.clone().text()).toBe(302);
    return new URL(authorized.headers.get('location')!, api).searchParams.toString();
  }

  type Offer = { required: false; flowCover?: true } | { required: true; challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON };
  type Prepared = { supported: boolean; reason?: string; contextToken: string; leaseLifetimeSeconds?: number; passkey: Offer };
  async function prepare(cookie: string, oauth_query: string, headers: Record<string, string> = {}) {
    const response = await post('/api/oauth/mcp-delegation/prepare', cookie, { oauth_query }, headers);
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as Prepared;
  }
  const approve = (cookie: string, prepared: Prepared, extra: object = {}, headers: Record<string, string> = {}) =>
    post('/api/oauth/mcp-delegation/approve', cookie, { contextToken: prepared.contextToken, renew: true, ...extra }, headers);

  async function finishSignIn(clientId: string, cookie: string, oauth_query: string) {
    const consented = await post('/api/auth/oauth2/consent', cookie, { accept: true, oauth_query });
    expect(consented.status, await consented.clone().text()).toBe(200);
    const code = new URL((await consented.json() as { url: string }).url).searchParams.get('code')!;
    const exchanged = await form('/api/auth/oauth2/token', { client_id: clientId, grant_type: 'authorization_code', code, redirect_uri: callback, code_verifier: verifier, resource });
    expect(exchanged.status, await exchanged.clone().text()).toBe(200);
    return (await exchanged.json() as { access_token: string }).access_token;
  }
  async function connect(clientId: string, cookie: string) {
    const query = await consentQuery(clientId, cookie);
    const approved = await approve(cookie, await prepare(cookie, query));
    expect(approved.status, await approved.clone().text()).toBe(200);
    return finishSignIn(clientId, cookie, query);
  }

  type Collected = { granted: boolean; ownerDid?: string; delegation?: { siwe: string }; renewal?: { receipt: { leaseCid: string; leaseAuthorization: string } } };
  /** What the MCP server collects with this token, asked as it asks: form body, Basic credentials, DID URL. */
  async function collect(token: string, did = tenant.did) {
    const response = await form('/api/oauth/resource/mcp-grant', { token, session_did: `${did}#${did.slice('did:key:'.length)}` },
      { authorization: `Basic ${Buffer.from(`${server.id}:${server.secret}`).toString('base64')}` });
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as Collected;
  }

  describe('collecting the grant', () => {
    test('one approval gives the MCP server a signed 30-day read-only grant and its renewal', async () => {
      const { cookie, address } = await owner();
      const token = await connect(await registerApp(), cookie);
      const collected = await collect(token);
      expect(collected).toMatchObject({ granted: true, ownerDid: `did:pkh:eip155:1:${address}` });
      const { siwe } = collected.delegation!;
      const time = (name: string) => Date.parse(new RegExp(`^${name}: (\\S+)$`, 'm').exec(siwe)![1]!);
      expect(time('Expiration Time') - time('Issued At')).toBe(30 * 86_400_000);
      expect(siwe).not.toMatch(/put|del|sql|encryption/);
      expect(collected.renewal!.receipt.leaseAuthorization.length).toBeGreaterThan(100);
    });

    test('another client, another user, another tenant key and another session of the owner get nothing', async () => {
      const first = await owner();
      const clientId = await registerApp();
      const token = await connect(clientId, first.cookie);
      const key = tenant.did;
      const plain = async (id: string, cookie: string) => finishSignIn(id, cookie, await consentQuery(id, cookie));

      expect(await collect(await plain(await registerApp(), first.cookie), key)).toEqual({ granted: false });
      expect(await collect(await plain(clientId, await signIn(first.userId)), key)).toEqual({ granted: false });
      expect(await collect(token, ed25519().did)).toEqual({ granted: false });
      const second = await owner();
      expect(await collect(await plain(clientId, second.cookie), key)).toEqual({ granted: false });
      expect(await collect(token, key)).toMatchObject({ granted: true });
    });

    test('it follows the connection: signing out keeps it, signing out everywhere and disconnecting end it', async () => {
      const { userId, cookie } = await owner();
      const clientId = await registerApp();
      const token = await connect(clientId, cookie);
      expect((await post('/api/auth/sign-out', cookie, {})).status).toBe(200);
      expect(await collect(token)).toMatchObject({ granted: true });

      const later = await signIn(userId);
      expect((await post('/api/auth/revoke-sessions', later, {})).status).toBe(200);
      expect(await collect(token)).toEqual({ granted: false });
      // Signing in to the app again does not bring back what the ended connection was given.
      const again = await signIn(userId);
      expect(await collect(await finishSignIn(clientId, again, await consentQuery(clientId, again)))).toEqual({ granted: false });

      const connected = await connect(clientId, again);
      expect(await collect(connected)).toMatchObject({ granted: true });
      const consent = await prisma.oauthConsent.findFirstOrThrow({ where: { userId, clientId } });
      expect((await post(`/api/account/tinycloud-apps/mcp/${consent.id}`, again, { confirmation: 'DISCONNECT' }, {}, 'DELETE')).status).toBe(200);
      expect(await collect(connected)).toEqual({ granted: false });
      expect(await prisma.mcpOAuthGrant.count({ where: { userId } })).toBe(0);
    });
  });

  describe('the grant ends with its connection', () => {
    const revoke = (path: string) => async (cookie: string, sessionToken: string) =>
      expect((await post(path, cookie, { token: sessionToken })).status).toBe(200);
    const ways: Record<string, (by: { cookie: string; userId: string; sessionToken: string }) => Promise<unknown>> = {
      'revoking the sign-in that approved it': ({ cookie, sessionToken }) => revoke('/api/auth/revoke-session')(cookie, sessionToken),
      'signing out other devices': ({ cookie, sessionToken }) => revoke('/api/auth/revoke-other-sessions')(cookie, sessionToken),
      'signing out everywhere': ({ cookie, sessionToken }) => revoke('/api/auth/revoke-sessions')(cookie, sessionToken),
      'a revocation of all access': ({ userId }) => prisma.$transaction((tx) => revokeUserAccess(tx, userId, 'test')),
      'deleting the account': ({ userId }) => prisma.user.delete({ where: { id: userId } }),
    };
    for (const [name, end] of Object.entries(ways)) {
      test(`${name} removes it and nothing collects it`, async () => {
        const { userId, cookie } = await owner();
        const token = await connect(await registerApp(), cookie);
        expect(await collect(token)).toMatchObject({ granted: true });
        const { token: sessionToken } = await prisma.session.findFirstOrThrow({ where: { userId } });
        await end({ cookie: await signIn(userId), userId, sessionToken });
        expect(await prisma.mcpOAuthGrant.count({ where: { userId } })).toBe(0);
        expect(await collect(token)).toEqual({ granted: false });
      });
    }

    test('a locked account collects nothing', async () => {
      const { userId, cookie } = await owner();
      const token = await connect(await registerApp(), cookie);
      await prisma.user.update({ where: { id: userId }, data: { lockedAt: new Date() } });
      expect(await collect(token)).toEqual({ granted: false });
    });

    test('it is collectable no longer than the 30 days from the approving sign-in', async () => {
      const { userId, cookie } = await owner();
      const createdAt = new Date(Date.now() - 20 * 86_400_000);
      await prisma.session.updateMany({ where: { userId }, data: { createdAt } });
      const token = await connect(await registerApp(), cookie);
      const grant = await prisma.mcpOAuthGrant.findFirstOrThrow({ where: { userId } });
      const connection = await prisma.mcpConnection.findFirstOrThrow({ where: { userId } });
      expect(grant.expiresAt).toEqual(connection.expiresAt);
      await prisma.mcpConnection.update({ where: { id: connection.id }, data: { expiresAt: new Date(Date.now() - 1_000) } });
      expect(await collect(token)).toEqual({ granted: false });
      await prisma.mcpOAuthGrant.update({ where: { id: grant.id }, data: { expiresAt: new Date(Date.now() - 1_000) } });
      const other = await owner();
      await connect(await registerApp(), other.cookie);
      expect(await prisma.mcpOAuthGrant.count({ where: { userId } })).toBe(0);
    });

    test('ending one connection leaves the grants of the others', async () => {
      const { userId, cookie } = await owner();
      const [ended, kept] = [await registerApp(), await registerApp()];
      await connect(ended, cookie);
      const token = await connect(kept, cookie);
      await prisma.mcpConnection.deleteMany({ where: { userId, clientId: ended } });
      expect(await prisma.mcpOAuthGrant.findMany({ where: { userId }, select: { clientId: true } })).toEqual([{ clientId: kept }]);
      expect(await collect(token)).toMatchObject({ granted: true });
    });
  });

  describe('the renewal lease', () => {
    test('is recorded where Settings lists and stops it, and is never stored in the clear', async () => {
      const { userId, cookie } = await owner();
      const token = await connect(await registerApp(), cookie);
      const { leaseCid, leaseAuthorization } = (await collect(token)).renewal!.receipt;
      expect(JSON.stringify(await prisma.mcpOAuthGrant.findMany({ where: { userId } }))).not.toContain(leaseAuthorization);
      expect(JSON.stringify(await prisma.renewalLease.findMany({ where: { userId } }))).not.toContain(leaseAuthorization);
      const listed = await app.fetch(new Request(`${api}/api/account/renewal-leases`, { headers: { origin: web, cookie } }));
      expect(await listed.json()).toMatchObject({ leases: [{ leaseCid, endsOnSignOut: false }] });

      await prisma.renewalLease.update({ where: { leaseCid }, data: { revokedAt: new Date(), leaseAuthorization: null } });
      const stopped = await collect(token);
      expect(stopped.granted).toBe(true);
      expect(stopped.renewal).toBeUndefined();
    });

    test('is not signed when the owner unticks it', async () => {
      const { userId, cookie } = await owner();
      const query = await consentQuery(await registerApp(), cookie);
      expect((await approve(cookie, await prepare(cookie, query), { renew: false })).status).toBe(200);
      expect(await prisma.renewalLease.count({ where: { userId } })).toBe(0);
    });
  });

  describe('the owner\'s passkey setting', () => {
    async function alwaysAsking() {
      const account = await owner();
      await prisma.user.update({ where: { id: account.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      return { ...account, passkey: await createSoftPasskey(prisma, account.userId, true, web) };
    }
    async function passkeySignIn(passkey: SoftPasskey, flowId: string) {
      const asked = await app.fetch(new Request(`${api}/api/auth/passkey/generate-authenticate-options`, { headers: { origin: web } }));
      const response = await post('/api/auth/passkey/verify-authentication', cookieHeader(asked),
        { response: passkey.assert(await asked.json() as PublicKeyCredentialRequestOptionsJSON) }, { [FLOW_HEADER]: flowId });
      expect(response.status, await response.clone().text()).toBe(200);
      return cookieHeader(response);
    }

    test('an approval that asks for the passkey is refused without it, signs nothing, and passes with it', async () => {
      const { userId, cookie, passkey } = await alwaysAsking();
      const prepared = await prepare(cookie, await consentQuery(await registerApp(), cookie));
      if (!prepared.passkey.required) throw new Error('expected a passkey offer');
      const refused = await approve(cookie, prepared);
      expect(refused.status).toBe(403);
      expect(await refused.json()).toMatchObject({ code: 'passkey_approval_required', stepUp: { sessionSkipEligible: false } });
      expect(await prisma.mcpOAuthGrant.count({ where: { userId } })).toBe(0);
      const passkeyAssertion = { challengeToken: prepared.passkey.challengeToken, response: passkey.assert(prepared.passkey.options) };
      expect((await approve(cookie, prepared, { passkeyAssertion })).status).toBe(200);
    });

    test('an assertion for one consent page does not approve another', async () => {
      const { cookie, passkey } = await alwaysAsking();
      const [one, two] = [await prepare(cookie, await consentQuery(await registerApp(), cookie)), await prepare(cookie, await consentQuery(await registerApp(), cookie))];
      if (!one.passkey.required) throw new Error('expected a passkey offer');
      const passkeyAssertion = { challengeToken: one.passkey.challengeToken, response: passkey.assert(one.passkey.options) };
      const crossed = await approve(cookie, two, { passkeyAssertion });
      expect(crossed.status).toBe(403);
      expect(await crossed.json()).toMatchObject({ code: 'passkey_approval_invalid' });
    });

    test('the passkey sign-in that led to the page covers one Allow in that session only', async () => {
      const { userId, passkey } = await alwaysAsking();
      const flow = { [FLOW_HEADER]: `w.${randomBytes(24).toString('base64url')}` };
      const cookie = await passkeySignIn(passkey, flow[FLOW_HEADER]!);
      const other = await signIn(userId);
      expect((await prepare(other, await consentQuery(await registerApp(), other), flow)).passkey.required).toBe(true);
      const query = await consentQuery(await registerApp(), cookie);
      expect((await prepare(cookie, query)).passkey.required).toBe(true);
      const covered = await prepare(cookie, query, flow);
      expect(covered.passkey).toEqual({ required: false, flowCover: true });
      expect((await approve(cookie, covered, {}, flow)).status).toBe(200);
      expect((await prepare(cookie, query, flow)).passkey.required).toBe(true);
    });
  });

  describe('the two-step way stays', () => {
    test('for a server without the endpoint, an ask beyond read-only access and an account that is not set up', async () => {
      const { cookie } = await owner();
      const query = await consentQuery(await registerApp(), cookie);
      sessionKeyAnswer = () => Response.json({ error: 'Not found' }, { status: 404 });
      expect(await prepare(cookie, query)).toEqual({ supported: false, reason: 'unsupported' } as unknown as Prepared);
      for (const extra of [
        { ...read('account', 'spaces/'), actions: ['tinycloud.kv/get', 'tinycloud.kv/list', 'tinycloud.kv/put'] },
        read('secrets', 'vault/'),
        { service: 'tinycloud.sql', space: 'applications', path: 'xyz.tinycloud.tinychat/db', actions: ['tinycloud.sql/read'] },
      ]) {
        sessionKeyAnswer = () => askOf(tenant, [read('account', 'spaces/'), read('account', 'applications/'), extra]);
        expect(await prepare(cookie, query)).toEqual({ supported: false, reason: 'invalid' } as unknown as Prepared);
      }
      const fresh = await owner(null);
      expect(await prepare(fresh.cookie, await consentQuery(await registerApp(), fresh.cookie))).toEqual({ supported: false, reason: 'account_not_set_up' } as unknown as Prepared);
    });

    test('a preparation serves its own session once', async () => {
      const { userId, cookie } = await owner();
      const prepared = await prepare(cookie, await consentQuery(await registerApp(), cookie));
      for (const stranger of [await signIn(userId), (await owner()).cookie]) expect((await approve(stranger, prepared)).status).toBe(409);
      expect((await approve(cookie, prepared)).status).toBe(200);
      expect((await approve(cookie, prepared)).status).toBe(409);
    });
  });
}
