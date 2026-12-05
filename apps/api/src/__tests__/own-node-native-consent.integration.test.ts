import { afterAll, beforeAll, beforeEach, expect, test } from 'bun:test';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';
import { FIRST_PARTY_PROVISION_NATIVE_CLIENTS } from '../services/provision-authority';

const root = resolve(import.meta.dir, '../../../..');
// TC-4436: an owner who chose their own node on OpenKey's account setup page gets no space on TinyCloud's node from a
// native app's consent either, even the first-party native client's, which otherwise has its space hosted there
// (provision-authority-native.integration.test.ts). Real HTTP routes and tracked migrations on PGlite; the node is a
// loopback stand-in that records every request it gets, so "nothing was set up" is "the node got no peer lookup and no
// host delegation".

if (!process.env.OPENKEY_OWN_NODE_NATIVE_CONSENT_TEST_CHILD) {
  test('native consent hosts nothing on TinyCloud\'s node for an owner who chose their own node (pglite)', async () => {
    const run = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env, OPENKEY_OWN_NODE_NATIVE_CONSENT_TEST_CHILD: '1', NODE_ENV: 'test', TEE_MODE: 'development',
        OPENKEY_RENEWAL_LEASES: 'enabled', BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'own-node-native-consent-test-signing-secret-01234',
        WEBAUTHN_RP_ID: 'openkey.test', WEBAUTHN_ORIGIN: 'https://openkey.test', CORS_ORIGIN: 'https://openkey.test',
        ADMIN_API_KEY: 'own-node-native-consent-admin-key', RESEND_API_KEY: '', GOOGLE_CLIENT_ID: '', GOOGLE_CLIENT_SECRET: '',
      },
      stdout: 'pipe', stderr: 'pipe',
    });
    const [stdout, stderr, status] = await Promise.all([new Response(run.stdout).text(), new Response(run.stderr).text(), run.exited]);
    expect(status, stdout + stderr).toBe(0);
  }, 300_000);
} else {
  const directory = await mkdtemp('/var/tmp/openkey-own-node-native-consent-');
  const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
    .filter(entry => entry.isDirectory()).map(entry => entry.name).sort();
  const migrationSql = await Promise.all(migrations.map(name => readFile(join(root, 'packages/db/prisma/migrations', name, 'migration.sql'), 'utf8')));
  const connection = new PGlite(directory);
  try { for (const sql of migrationSql) await connection.exec(sql); }
  finally { await connection.close(); }
  process.env.DATABASE_URL = `pglite:${directory}`;
  delete process.env.OPENKEY_DATABASE_SCHEMA;

  const API = 'https://api.openkey.test';
  const ORIGIN = 'https://openkey.test';
  const ISSUER = `${API}/api/auth`;
  const CONSENT = '/api/oauth/tinycloud/requests';
  const [FIRST_PARTY] = FIRST_PARTY_PROVISION_NATIVE_CLIENTS;
  const USER = 'own-node-native-owner';
  const KEY = 'managed-own-node-native-key';
  const SCOPE = 'tinycloud:delegation';
  const DAY = 86_400;
  const VERIFIER = 'own-node-native-0123456789-0123456789-0123456789-01';
  const permissions = [
    { service: 'tinycloud.capabilities', space: 'applications', path: '', actions: ['tinycloud.capabilities/read'] },
    { service: 'tinycloud.kv', space: 'applications', path: 'xyz.tinycloud.test/', actions: ['tinycloud.kv/get'] },
  ];
  const nodeIdentity = {
    nodeDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    renewerDid: 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp',
    renewerPublicKey: 'O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik',
    renewerEpoch: 0,
  };
  let prisma: PrismaClient;
  let app: { fetch(request: Request): Response | Promise<Response> };
  let cookie: string;
  let address: string;
  let clientId = '';
  // Every request the node received, in order: `peer` for the peer lookup, `delegate` for a delegation posted to it.
  let nodeRequests: string[] = [];
  let spaceHosted = false;

  const node = Bun.serve({
    hostname: '127.0.0.1', port: 0,
    async fetch(request) {
      const { pathname } = new URL(request.url);
      if (pathname.startsWith('/peer/generate/')) { nodeRequests.push('peer'); return new Response(nodeIdentity.nodeDid); }
      if (pathname === '/delegate') {
        nodeRequests.push('delegate');
        const space = `tinycloud:pkh:eip155:1:${address}:applications`;
        // A session delegation for a space the node does not host is skipped; the host delegation then creates it.
        const isHostDelegation = nodeRequests.filter(entry => entry === 'delegate').length === 2;
        if (isHostDelegation) spaceHosted = true;
        return Response.json(spaceHosted && !isHostDelegation ? { activated: [space], skipped: [] } : { activated: [], skipped: [space] });
      }
      if (pathname === '/info') return Response.json({ nodeId: nodeIdentity.nodeDid });
      if (pathname === '/.well-known/tinycloud/node-keys') return Response.json(nodeIdentity);
      return new Response(null, { status: 404 });
    },
  });
  const host = node.url.origin;
  const ceiling = { version: 1, appId: 'xyz.tinycloud.test', tinycloudHost: host,
    kv: { paths: ['xyz.tinycloud.test/'], actions: ['get'] }, maxDelegationTtlSeconds: DAY, grantLifetimeSeconds: 30 * DAY };

  const hash = (value: string) => createHash('sha256').update(value).digest('base64url');
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  function makeDevice() {
    const { publicKey } = generateKeyPairSync('ed25519');
    const { x } = publicKey.export({ format: 'jwk' }) as { x: string };
    return { jwk: { kty: 'OKP', crv: 'Ed25519', x } };
  }
  function browser(path: string, data: object) {
    return app.fetch(new Request(`${API}${path}`, {
      method: 'POST', body: JSON.stringify(data),
      headers: { cookie, origin: ORIGIN, 'Content-Type': 'application/json' },
    }));
  }
  async function request() {
    const device = makeDevice();
    const pushed = await app.fetch(new Request(`${ISSUER}/oauth2/par`, {
      method: 'POST', headers: { origin: 'capacitor://localhost' },
      body: new URLSearchParams({
        client_id: clientId, response_type: 'code', redirect_uri: FIRST_PARTY!.redirectUri, state: randomUUID(),
        code_challenge: hash(VERIFIER), code_challenge_method: 'S256', scope: `openid offline_access ${SCOPE}`,
        authorization_details: JSON.stringify([{ type: 'tinycloud_delegation', session_key: device.jwk, permissions, ttl_seconds: 3600 }]),
      }),
    }));
    expect(pushed.status, await pushed.clone().text()).toBe(201);
    const { request_uri } = await pushed.json() as { request_uri: string };
    const authorized = await app.fetch(new Request(`${ISSUER}/oauth2/authorize?${new URLSearchParams({ client_id: clientId, request_uri })}`, { headers: { cookie } }));
    expect(authorized.status, await authorized.clone().text()).toBe(302);
    return request_uri.split(':').at(-1)!;
  }

  interface Preview {
    revision: number; digest: string; sessionSiwe: string; hostPlan?: { hostSiwe: string } | null;
  }
  async function prepare(id: string) {
    const response = await browser(`${CONSENT}/${id}/prepare`, {});
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as Preview;
  }
  async function approve(id: string, preview: Preview) {
    const response = await browser(`${CONSENT}/${id}/approve`, {
      revision: preview.revision, digest: preview.digest, sessionSiwe: preview.sessionSiwe, hostSiwe: preview.hostPlan?.hostSiwe,
    });
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as { status: string; hosting: string };
  }

  /** The owner's approved account setup, as the account setup page leaves it once that page's session has ended. */
  function approvedSetup(placement: 'custom' | 'tinycloud', consumedAt: Date) {
    return prisma.accountSetupRequest.create({ data: {
      id: randomUUID(), userId: USER, sessionId: null, keyId: KEY, chainId: 1, placement,
      nodeUrl: placement === 'custom' ? 'https://node.example.com' : host, nodeDid: nodeIdentity.nodeDid,
      payload: '{}', payloadDigest: 'x', expiresAt: consumedAt, createdAt: consumedAt, consumedAt, outcome: 'published',
    } });
  }

  beforeAll(async () => {
    const { auth } = await import('../auth');
    app = (await import('../index')).default;
    const { createPrismaClient } = await import('@openkey/db');
    prisma = createPrismaClient();
    const { createTeeClient, generatePrivateKey, getAddressFromPrivateKey, seal } = await import('@openkey/tee');
    const key = generatePrivateKey();
    address = getAddressFromPrivateKey(key);
    const context = await auth.$context;
    const access = randomUUID();
    cookie = (await serializeSignedCookie(context.authCookies.sessionToken.name, access, context.secret)).split(';')[0]!;
    await prisma.user.create({ data: { id: USER, email: 'own-node-native@example.test', name: 'Own-node owner', emailVerified: true } });
    await prisma.session.create({ data: { id: USER, token: access, userId: USER, expiresAt: new Date(Date.now() + 3_600_000) } });
    await prisma.termsAcceptance.create({ data: { id: randomUUID(), userId: USER, documentId: 'terms', version: '2026-11-22',
      textSha256: '2bdaf7a5f3921c902c1d16135a543a67094802e3acaee308940dc4e7f72ae9cc', surface: 'web', appVersion: 'test' } });
    const sealingContext = randomUUID().replaceAll('-', '').padEnd(43, 'A');
    const sealingKey = await createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
    await prisma.ethereumKey.create({ data: { id: KEY, address, userId: USER, publicKey: '0x1',
      sealedBlob: await seal(key, sealingKey), sealingContext, keyType: 'MANAGED', isCanonicalTinyCloud: true } });
  }, 30_000);

  beforeEach(async () => {
    nodeRequests = [];
    spaceHosted = false;
    await prisma.accountSetupRequest.deleteMany({});
    await prisma.tinyCloudNativeRequest.deleteMany({});
    await prisma.oauthClient.deleteMany({});
    // The first-party native client: its consent hosts the owner's space on TinyCloud's node unless they chose their own.
    const registered = await app.fetch(new Request(`${API}/api/admin/oauth/clients`, {
      method: 'POST', headers: { Authorization: `Bearer ${process.env.ADMIN_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Native test', type: 'native', redirectUris: [FIRST_PARTY!.redirectUri], tinycloudNativeDelegation: ceiling }),
    }));
    expect(registered.status, await registered.clone().text()).toBe(201);
    const minted = (await registered.json() as { client: { clientId: string } }).client.clientId;
    await prisma.oauthClient.update({ where: { clientId: minted }, data: { clientId: FIRST_PARTY!.clientId } });
    clientId = FIRST_PARTY!.clientId;
  });

  afterAll(async () => {
    node.stop(true);
    await prisma?.$disconnect();
    await rm(directory, { recursive: true, force: true });
  });

  test('the first-party native client\'s consent plans, asks and signs nothing for hosting', async () => {
    await approvedSetup('custom', new Date());
    const id = await request();
    const preview = await prepare(id);
    expect(preview.hostPlan ?? null).toBeNull();
    expect(nodeRequests).toEqual([]);
    // The session delegation is still registered; the space is not hosted, so the device is told hosting failed.
    expect(await approve(id, preview)).toMatchObject({ status: 'APPROVED', hosting: 'failed' });
    expect(nodeRequests).toEqual(['delegate']);
  }, 30_000);

  test('a plan prepared before the owner chose their own node is not signed at approval', async () => {
    const id = await request();
    const preview = await prepare(id);
    expect(preview.hostPlan).toBeTruthy();
    await approvedSetup('custom', new Date());
    expect(await approve(id, preview)).toMatchObject({ status: 'APPROVED', hosting: 'failed' });
    expect(nodeRequests).toEqual(['peer', 'delegate']);
  }, 30_000);

  test('an owner whose latest setup is on TinyCloud hosting has the space hosted', async () => {
    await approvedSetup('custom', new Date(Date.now() - 60_000));
    await approvedSetup('tinycloud', new Date());
    const id = await request();
    const preview = await prepare(id);
    expect(preview.hostPlan).toBeTruthy();
    expect(await approve(id, preview)).toMatchObject({ status: 'APPROVED', hosting: 'created' });
    expect(nodeRequests).toEqual(['peer', 'delegate', 'delegate', 'delegate']);
  }, 30_000);
}
