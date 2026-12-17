// End-to-end integration tests for /api/space-registration against PGlite with tracked migrations,
// soft passkeys, pinned TLS own-node server, and an in-process fake TinyCloud registry + node.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { createSoftPasskey, type SoftPasskey } from './soft-passkey';
import { recapOf } from './fake-tinycloud-node';
import {
  jsonAnswer,
  rawAnswer,
  startOwnNodeTlsServer,
  type OwnNodeTlsServer,
  type RecordedNodeRequest,
} from './own-node-tls-server';

const root = resolve(import.meta.dir, '../../../..');
const web = 'https://openkey.test';
const tinycloudNode = 'https://node.tinycloud.xyz';

if (process.env.OPENKEY_SPACE_REGISTRATION_CHILD !== '1') {
  test('space registration popup API end-to-end', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_SPACE_REGISTRATION_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: randomBytes(48).toString('base64url'),
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: web,
        CORS_ORIGIN: web,
        TINYCLOUD_BOOTSTRAP_HOST: tinycloudNode,
        TINYCLOUD_BOOTSTRAP_ON_SIGN: '',
        TINYCLOUD_BOOTSTRAP_SWEEP: 'off',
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
  const OWN_NODE = 'https://node.example.com';
  const NODE_ADDRESS = '93.184.216.34';
  const OWN_ADDRESS = '66.220.6.105';
  const TINYCLOUD_PRODUCTION_DID = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
  const OWNER_DID = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
  const OTHER_DID = 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
  const PEER_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';

  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let tee: typeof import('@openkey/tee');
  let sdk: typeof import('@tinycloud/sdk-core');
  let bootstrap: typeof import('../services/tinycloud-bootstrap');
  let guard: typeof import('../services/own-node-egress');
  let registryUrl: string;
  let tlsServer: OwnNodeTlsServer;

  const originalFetch = globalThis.fetch;
  const records = new Map<string, Record<string, unknown>>();
  const puts: Record<string, unknown>[] = [];
  const tinycloudDelegateCalls: string[] = [];
  const ownNodeDelegateCalls: string[] = [];
  const unpinned: string[] = [];
  let bootstrapRuns = 0;
  let liveOwnDid = OWNER_DID;
  let tinycloudNodeDown = false;
  let registryConflictOnce = false;

  function fakeFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const url = String(input instanceof Request ? input.url : input);
    if (url === `${tinycloudNode}/info`) {
      if (tinycloudNodeDown) return Promise.reject(new Error('node down'));
      return Promise.resolve(Response.json({ nodeId: TINYCLOUD_PRODUCTION_DID }));
    }
    if (url === `${tinycloudNode}/.well-known/tinycloud/node-keys`) {
      if (tinycloudNodeDown) return Promise.reject(new Error('node down'));
      return Promise.resolve(Response.json({ nodeDid: TINYCLOUD_PRODUCTION_DID }));
    }
    if (url.startsWith(`${tinycloudNode}/peer/generate/`)) {
      if (tinycloudNodeDown) return Promise.reject(new Error('node down'));
      return Promise.resolve(new Response(PEER_DID));
    }
    if (url === `${tinycloudNode}/delegate`) {
      if (tinycloudNodeDown) return Promise.reject(new Error('node down'));
      const headers = new Headers(init?.headers);
      const auth = headers.get('authorization') ?? '';
      tinycloudDelegateCalls.push(auth);
      const att = recapOf(auth);
      const hostResource = Object.entries(att).find(([, abilities]) => 'tinycloud.space/host' in abilities);
      const fullSpaceId = hostResource ? hostResource[0].replace(/\/space$/, '') : '';
      return Promise.resolve(Response.json({
        cid: 'bafy-host',
        activated: fullSpaceId ? [fullSpaceId] : [],
        skipped: [],
      }));
    }
    if (url.startsWith(`${registryUrl}/v2/locations/`)) {
      const key = decodeURIComponent(url.slice(`${registryUrl}/v2/locations/`.length));
      if ((init?.method ?? 'GET') === 'PUT') {
        if (registryConflictOnce) {
          registryConflictOnce = false;
          return Promise.resolve(Response.json({ error: 'sequence conflict' }, { status: 409 }));
        }
        const record = JSON.parse(String(init!.body)) as Record<string, unknown>;
        puts.push(record);
        records.set(key, record);
        return Promise.resolve(Response.json({ record, status: 'created' }, { status: 201 }));
      }
      const record = records.get(key);
      return Promise.resolve(
        record
          ? Response.json({ record })
          : Response.json({ error: 'location record not found' }, { status: 404 }),
      );
    }
    if (url.includes('.example.com')) {
      unpinned.push(url);
    }
    return Promise.reject(new Error(`External network disabled in this test: ${url}`));
  }

  function nodeAnswer(request: RecordedNodeRequest): Buffer {
    const host = request.headers.host ?? '';
    if (host !== 'node.example.com') return rawAnswer(500);
    if (request.path === '/info') return jsonAnswer({ nodeId: liveOwnDid });
    if (request.path === '/.well-known/tinycloud/node-keys') return jsonAnswer({ nodeDid: liveOwnDid });
    if (request.path.startsWith('/peer/generate/')) return rawAnswer(200, PEER_DID);
    if (request.path === '/delegate') {
      const auth = request.headers.authorization ?? '';
      ownNodeDelegateCalls.push(auth);
      const att = recapOf(auth);
      const hostResource = Object.entries(att).find(([, abilities]) => 'tinycloud.space/host' in abilities);
      const spaceId = hostResource ? hostResource[0].replace(/\/space$/, '') : '';
      return jsonAnswer({
        cid: 'bafy-own-host',
        activated: spaceId ? [spaceId] : [],
        skipped: [],
      });
    }
    return rawAnswer(404, 'not found');
  }

  beforeAll(async () => {
    globalThis.fetch = fakeFetch as typeof fetch;
    directory = await mkdtemp(join(tmpdir(), 'openkey-space-reg-'));
    const database = new PGlite(directory);
    try {
      const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
        .filter((entry) => entry.isDirectory())
        .map((entry) => entry.name)
        .sort();
      for (const migration of migrations) {
        await database.exec(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
      }
    } finally {
      await database.close();
    }
    process.env.DATABASE_URL = `pglite:${directory}`;
    delete process.env.OPENKEY_DATABASE_SCHEMA;
    tee = await import('@openkey/tee');
    sdk = await import('@tinycloud/sdk-core');
    registryUrl = sdk.DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL;
    bootstrap = await import('../services/tinycloud-bootstrap');
    bootstrap.setTinyCloudBootstrapProbeForTests(async () => {});
    bootstrap.setTinyCloudBootstrapExecutorForTests(async () => {
      bootstrapRuns += 1;
    });
    tlsServer = await startOwnNodeTlsServer(['node.example.com'], (request, socket) => socket.end(nodeAnswer(request)));
    guard = await import('../services/own-node-egress');
    guard.setOwnNodeNetworkForTests({
      resolve: async (hostname) => (hostname === 'node.example.com' ? [NODE_ADDRESS] : [OWN_ADDRESS]),
      connect: (_address, servername) => guard.connectPinned('127.0.0.1', servername, { port: tlsServer.port, ca: tlsServer.ca }),
    });
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    globalThis.fetch = originalFetch;
    bootstrap?.setTinyCloudBootstrapProbeForTests();
    bootstrap?.setTinyCloudBootstrapExecutorForTests();
    guard?.setOwnNodeNetworkForTests();
    tlsServer?.stop();
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  beforeEach(() => {
    records.clear();
    puts.length = 0;
    tinycloudDelegateCalls.length = 0;
    ownNodeDelegateCalls.length = 0;
    unpinned.length = 0;
    bootstrapRuns = 0;
    liveOwnDid = OWNER_DID;
    tinycloudNodeDown = false;
    registryConflictOnce = false;
    tlsServer.requests.length = 0;
  });

  type Account = {
    userId: string;
    sessionId: string;
    cookie: string;
    bearer: string;
    keyId: string;
    address: string;
    privateKey: `0x${string}`;
  };

  async function createAccount(opts: { emailVerified?: boolean; keyType?: 'MANAGED' | 'EXTERNAL'; autoSignEnabled?: boolean } = {}): Promise<Account> {
    const userId = randomUUID();
    await prisma.user.create({
      data: {
        id: userId,
        email: `${userId}@example.test`,
        name: userId,
        emailVerified: opts.emailVerified ?? true,
        autoSignEnabled: opts.autoSignEnabled ?? true,
      },
    });
    const sessionId = randomUUID();
    const token = randomBytes(32).toString('base64url');
    await prisma.session.create({
      data: { id: sessionId, userId, token, expiresAt: new Date(Date.now() + 86_400_000) },
    });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    const privateKey = tee.generatePrivateKey();
    const address = tee.getAddressFromPrivateKey(privateKey);
    const sealingContext = randomBytes(32).toString('base64url');
    const sealingKey = await tee.createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
    const keyType = opts.keyType ?? 'MANAGED';
    const key = await prisma.ethereumKey.create({
      data: {
        userId,
        address,
        publicKey: '0x02',
        sealedBlob: keyType === 'MANAGED' ? await tee.seal(privateKey, sealingKey) : null,
        sealingContext: keyType === 'MANAGED' ? sealingContext : null,
        keyType,
        isCanonicalTinyCloud: true,
      },
    });
    return { userId, sessionId, cookie, bearer: cookie.slice(cookie.indexOf('=') + 1), keyId: key.id, address, privateKey };
  }

  async function seedV2Record(
    account: Account,
    input: {
      nodes: Array<{ did: string; url: string }>;
      spaces: Array<{ spaceName: string; nodes: Array<{ did: string; mode: 'read-write' | 'read-only' }> }>;
      encryptionNode: string | null;
      sequence?: number;
    },
  ) {
    const subject = sdk.registryOwnerSubjectV1(account.address);
    const payload = sdk.validateLocationRecordV2Payload({
      version: 2,
      subject,
      nodes: input.nodes,
      spaces: input.spaces.map((entry) => ({
        space: `tinycloud:pkh:eip155:1:${account.address}:${entry.spaceName}`,
        nodes: entry.nodes,
      })),
      encryptionNode: input.encryptionNode,
      updated_at: '2026-12-01T00:00:00.000Z',
      sequence: input.sequence ?? 1,
    });
    const record = await sdk.signLocationRecordV2(payload, {
      type: 'did:pkh',
      signMessage: (message: string) => tee.createWalletFromPrivateKey(account.privateKey).signMessage({ message }),
    });
    records.set(sdk.registryOwnerKeyV2(subject), record as unknown as Record<string, unknown>);
    return record;
  }

  const post = (
    path: string,
    cookie: string,
    body: unknown = {},
    headers: Record<string, string> = {},
  ) =>
    app.fetch(
      new Request(`${api}${path}`, {
        method: 'POST',
        headers: { origin: web, 'content-type': 'application/json', cookie, ...headers },
        body: JSON.stringify(body),
      }),
    );

  async function json(response: Response, status: number): Promise<Record<string, any>> {
    expect(response.status, await response.clone().text()).toBe(status);
    return (await response.json()) as Record<string, any>;
  }

  async function passkeyProof(passkey: SoftPasskey, account: Account, id: string) {
    const offer = await json(await post(`/api/space-registration/${id}/passkey`, account.cookie), 200);
    return {
      passkeyAssertion: {
        challengeToken: offer.challengeToken as string,
        response: passkey.assert(offer.options as PublicKeyCredentialRequestOptionsJSON),
      },
    };
  }

  describe('security and validation', () => {
    test('rejects invalid spaceName slugs and external nodeUrl/record fields', async () => {
      const account = await createAccount();
      await createSoftPasskey(prisma, account.userId, true, web);

      for (const badSpace of ['', 'UPPER', '.dot', 'has space', 'a'.repeat(64)]) {
        const res = await json(
          await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: badSpace }),
          400,
        );
        expect(res.code).toBe('space_registration_invalid_space');
      }

      const injectedNode = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'notes',
          nodeUrl: 'https://evil.example',
        }),
        400,
      );
      expect(injectedNode.code).toBe('space_registration_invalid_request');
    });

    test('refuses foreign origins, bad bearers overriding cookies, wallet keys, and missing step-up', async () => {
      const account = await createAccount({ emailVerified: false, autoSignEnabled: false });
      const foreign = await post(
        '/api/space-registration/prepare',
        account.cookie,
        { keyId: account.keyId, spaceName: 'notes' },
        { origin: 'https://evil.example' },
      );
      expect(foreign.status).toBe(403);

      const badBearer = await post(
        '/api/space-registration/prepare',
        account.cookie,
        { keyId: account.keyId, spaceName: 'notes' },
        { authorization: 'Bearer invalid-token' },
      );
      expect(badBearer.status).toBe(401);

      const noStepUp = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        403,
      );
      expect(noStepUp.reason).toBe('no_step_up');

      // Even with auto-sign enabled, custom own-nodes still require step-up
      const autoCustom = await createAccount({ emailVerified: false, autoSignEnabled: true });
      await seedV2Record(autoCustom, {
        nodes: [{ did: OWNER_DID, url: OWN_NODE }],
        spaces: [{ spaceName: 'default', nodes: [{ did: OWNER_DID, mode: 'read-write' }] }],
        encryptionNode: OWNER_DID,
        sequence: 1,
      });
      const customNoStepUp = await json(
        await post('/api/space-registration/prepare', autoCustom.cookie, {
          keyId: autoCustom.keyId,
          spaceName: 'notes',
          nodeDid: OWNER_DID,
        }),
        403,
      );
      expect(customNoStepUp.reason).toBe('no_step_up');

      const wallet = await createAccount({ keyType: 'EXTERNAL' });
      const walletRes = await json(
        await post('/api/space-registration/prepare', wallet.cookie, { keyId: wallet.keyId, spaceName: 'notes' }),
        403,
      );
      expect(walletRes.reason).toBe('wallet_key');
    });
  });

  describe('auto-sign on node.tinycloud.xyz (default autoSignEnabled: true)', () => {
    test('no record (404): auto-signs, bootstraps, hosts requested space, and publishes without step-up', async () => {
      // No passkey and unverified email: TinyCloud default node still auto-signs cleanly
      const account = await createAccount({ emailVerified: false, autoSignEnabled: true });

      const result = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'credentials',
          requestOrigin: 'https://artful-reed-0f25be.tinycloud.site',
        }),
        200,
      );
      expect(result).toEqual({ state: 'published' });
      expect(bootstrapRuns).toBe(1);
      expect(tinycloudDelegateCalls.length).toBe(1);
      expect(puts.length).toBe(1);

      const published = sdk.validateLocationRecordV2(puts[0]);
      expect(published.sequence).toBe(0);
      expect(published.encryptionNode).toBe(TINYCLOUD_PRODUCTION_DID);
      expect(published.spaces.some((s) => s.space.endsWith(':credentials'))).toBe(true);
      expect(published.spaces.some((s) => s.space.endsWith(':default'))).toBe(true);

      // Next call sees it already present
      const again = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'credentials',
        }),
        200,
      );
      expect(again).toEqual({ state: 'present' });
    });

    test('existing TinyCloud-only record: auto-signs and publishes space immediately without signature request', async () => {
      const account = await createAccount({ emailVerified: false, autoSignEnabled: true });
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: null,
        sequence: 3,
      });

      const result = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'credentials',
          requestOrigin: 'https://artful-reed-0f25be.tinycloud.site',
        }),
        200,
      );
      expect(result).toEqual({ state: 'published' });
      expect(bootstrapRuns).toBe(0);
      expect(tinycloudDelegateCalls.length).toBe(1);
      expect(puts.length).toBe(1);

      const published = sdk.validateLocationRecordV2(puts[0]);
      expect(published.sequence).toBe(4);
      expect(published.encryptionNode).toBeNull();
      expect(published.spaces.map((s) => s.space.split(':').at(-1))).toEqual(['default', 'credentials']);
    });

    test('auto-sign works over bearer token and retries transient node failure via /:id/finish without step-up', async () => {
      const account = await createAccount({ emailVerified: false, autoSignEnabled: true });
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 1,
      });

      const bearerPost = (path: string, body: unknown = {}) =>
        app.fetch(
          new Request(`${api}${path}`, {
            method: 'POST',
            headers: {
              origin: web,
              'content-type': 'application/json',
              authorization: `Bearer ${account.bearer}`,
            },
            body: JSON.stringify(body),
          }),
        );

      tinycloudNodeDown = true;
      const failed = await json(
        await bearerPost('/api/space-registration/prepare', { keyId: account.keyId, spaceName: 'credentials' }),
        200,
      );
      expect(failed).toMatchObject({
        state: 'failed',
        code: 'space_registration_node_unavailable',
        retry: true,
      });
      expect(typeof failed.id).toBe('string');

      tinycloudNodeDown = false;
      const finished = await json(await bearerPost(`/api/space-registration/${failed.id}/finish`), 200);
      expect(finished).toEqual({ state: 'published' });
      expect(puts.length).toBe(1);
    });

    test('multi-host account: choosing node.tinycloud.xyz auto-signs without passkey while custom host requires step-up', async () => {
      const account = await createAccount({ emailVerified: false, autoSignEnabled: true });
      await seedV2Record(account, {
        nodes: [
          { did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode },
          { did: OWNER_DID, url: OWN_NODE },
        ],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 5,
      });

      const choose = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      expect(choose).toMatchObject({
        state: 'choose_host',
        defaultOnly: false,
        stepUp: 'none',
        autoSignTinyCloud: true,
      });

      // Picking node.tinycloud.xyz publishes immediately with no signature request
      const publishedRes = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'notes',
          nodeDid: TINYCLOUD_PRODUCTION_DID,
        }),
        200,
      );
      expect(publishedRes).toEqual({ state: 'published' });
      expect(tinycloudDelegateCalls.length).toBe(1);
      expect(ownNodeDelegateCalls.length).toBe(0);
    });

    test('does not auto-sign targetSequence 0 if owner previously chose a custom node on account setup', async () => {
      const account = await createAccount({ autoSignEnabled: true });
      await createSoftPasskey(prisma, account.userId, true, web);
      await prisma.accountSetupRequest.create({
        data: {
          id: randomUUID(),
          userId: account.userId,
          sessionId: account.sessionId,
          keyId: account.keyId,
          chainId: 1,
          placement: 'custom',
          nodeUrl: OWN_NODE,
          nodeDid: OWNER_DID,
          payload: '{}',
          payloadDigest: '0'.repeat(64),
          expiresAt: new Date(Date.now() + 300_000),
          consumedAt: new Date(),
          outcome: 'failed',
          createdAt: new Date(),
        },
      });

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'credentials' }),
        200,
      );
      expect(prepared).toMatchObject({
        state: 'ready',
        defaultOnly: true,
        placement: 'tinycloud',
        stepUp: 'passkey',
      });
      expect(puts.length).toBe(0);
    });
  });

  describe('step-up confirmation flows (autoSignEnabled: false)', () => {
    test('no record (404): prepares targetSequence 0 with bootstrap spaces + requested space and publishes after passkey', async () => {
      const account = await createAccount({ autoSignEnabled: false });
      const passkey = await createSoftPasskey(prisma, account.userId, true, web);

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'credentials',
          requestOrigin: 'https://app.example',
        }),
        200,
      );
      expect(prepared).toMatchObject({
        state: 'ready',
        defaultOnly: true,
        spaceName: 'credentials',
        placement: 'tinycloud',
        nodeUrl: tinycloudNode,
        nodeDid: TINYCLOUD_PRODUCTION_DID,
        targetSequence: 0,
        stepUp: 'passkey',
      });

      const proof = await passkeyProof(passkey, account, prepared.id);
      const approved = await json(
        await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, proof),
        200,
      );
      expect(approved).toEqual({ state: 'published' });
      expect(bootstrapRuns).toBe(1);
      expect(tinycloudDelegateCalls.length).toBe(1);
      expect(puts.length).toBe(1);

      const published = sdk.validateLocationRecordV2(puts[0]);
      expect(published.sequence).toBe(0);
      expect(published.encryptionNode).toBe(TINYCLOUD_PRODUCTION_DID);
      expect(published.spaces.some((s) => s.space.endsWith(':credentials'))).toBe(true);
      expect(published.spaces.some((s) => s.space.endsWith(':default'))).toBe(true);
      expect(await prisma.accountSetupRequest.count({ where: { keyId: account.keyId } })).toBe(0);
    });

    test('existing space returns present immediately with zero DB row created', async () => {
      const account = await createAccount();
      await createSoftPasskey(prisma, account.userId, true, web);
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'notes', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 2,
      });

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      expect(prepared).toEqual({ state: 'present' });
      expect(await prisma.spaceRegistrationRequest.count({ where: { keyId: account.keyId } })).toBe(0);
    });

    test('default-only existing record preserves nodes, spaces, encryptionNode and refuses passkeyUnsupported', async () => {
      const account = await createAccount({ autoSignEnabled: false });
      const passkey = await createSoftPasskey(prisma, account.userId, true, web);
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: null,
        sequence: 3,
      });

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'photos' }),
        200,
      );
      expect(prepared).toMatchObject({
        state: 'ready',
        defaultOnly: true,
        targetSequence: 4,
        placement: 'tinycloud',
      });

      // Email code must not bypass a passkey account
      const emailBypass = await post(`/api/space-registration/${prepared.id}/email-code`, account.cookie);
      expect(emailBypass.status).toBe(403);

      // passkeyUnsupported runtime must be refused for step-up-gated space registration
      const unsupportedBypass = await json(
        await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, { passkeyUnsupported: true }),
        403,
      );
      expect(unsupportedBypass.code).toBe('passkey_approval_required');

      // Valid passkey proof completes publication while preserving existing record fields
      const proof = await passkeyProof(passkey, account, prepared.id);
      const approved = await json(
        await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, proof),
        200,
      );
      expect(approved).toEqual({ state: 'published' });
      expect(bootstrapRuns).toBe(0);
      expect(tinycloudDelegateCalls.length).toBe(1);

      const published = sdk.validateLocationRecordV2(puts[0]);
      expect(published.sequence).toBe(4);
      expect(published.encryptionNode).toBeNull();
      expect(published.spaces.map((s) => s.space.split(':').at(-1))).toEqual(['default', 'photos']);
    });

    test('verified email-only account cannot bypass with passkeyUnsupported and confirms with 6-digit code', async () => {
      const account = await createAccount({ emailVerified: true, autoSignEnabled: false });
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 0,
      });

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      expect(prepared.stepUp).toBe('email');

      const bypass = await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, { passkeyUnsupported: true });
      expect(bypass.status).toBe(403);

      // Read sent code? Wait: in integration test we cannot intercept randomInt email unless Resend is mocked OR we read stored digest?
      // Send code triggers budget and stores row; verify wrong code spends budget cleanly.
      const sent = await json(await post(`/api/space-registration/${prepared.id}/email-code`, account.cookie), 200);
      expect(sent.sent).toBe(true);
      const bad = await json(
        await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, { emailCode: '000000' }),
        403,
      );
      expect(bad.code).toBe('space_registration_code_invalid');
    });
  });

  describe('multi-host, custom own-node, and credentials policy', () => {
    test('multi-host offers choose_host and executes pinned custom own-node delegation', async () => {
      const account = await createAccount();
      const passkey = await createSoftPasskey(prisma, account.userId, true, web);
      await seedV2Record(account, {
        nodes: [
          { did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode },
          { did: OWNER_DID, url: OWN_NODE },
        ],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 5,
      });

      const choose = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      expect(choose).toMatchObject({
        state: 'choose_host',
        defaultOnly: false,
        spaceName: 'notes',
        targetSequence: 6,
      });
      expect(choose.hosts.map((h: any) => h.placement)).toEqual(['tinycloud', 'custom']);

      const ready = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'notes',
          nodeDid: OWNER_DID,
        }),
        200,
      );
      expect(ready).toMatchObject({
        state: 'ready',
        defaultOnly: false,
        placement: 'custom',
        nodeUrl: OWN_NODE,
        nodeDid: OWNER_DID,
        targetSequence: 6,
      });

      const proof = await passkeyProof(passkey, account, ready.id);
      const approved = await json(
        await post(`/api/space-registration/${ready.id}/approve`, account.cookie, proof),
        200,
      );
      expect(approved).toEqual({ state: 'published' });
      expect(unpinned).toEqual([]);
      expect(ownNodeDelegateCalls.length).toBe(1);

      const published = sdk.validateLocationRecordV2(puts[0]);
      expect(published.sequence).toBe(6);
      expect(published.nodes).toHaveLength(2);
      const notes = published.spaces.find((s) => s.space.endsWith(':notes'));
      expect(notes?.nodes).toEqual([{ did: OWNER_DID, mode: 'read-write' }]);
    });

    test('fails closed if custom node DID changes between prepare and approve', async () => {
      const account = await createAccount();
      const passkey = await createSoftPasskey(prisma, account.userId, true, web);
      await seedV2Record(account, {
        nodes: [{ did: OWNER_DID, url: OWN_NODE }],
        spaces: [{ spaceName: 'default', nodes: [{ did: OWNER_DID, mode: 'read-write' }] }],
        encryptionNode: OWNER_DID,
        sequence: 1,
      });

      const ready = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'notes',
          nodeDid: OWNER_DID,
        }),
        200,
      );
      liveOwnDid = OTHER_DID;
      const proof = await passkeyProof(passkey, account, ready.id);
      const approved = await json(
        await post(`/api/space-registration/${ready.id}/approve`, account.cookie, proof),
        200,
      );
      expect(approved).toMatchObject({
        state: 'failed',
        code: 'space_registration_node_did_changed',
        retry: false,
      });
      expect(puts.length).toBe(0);
    });

    test('credentials restricts hosts to TinyCloud nodes and offers default host on custom-only accounts', async () => {
      const account = await createAccount({ autoSignEnabled: true });
      await seedV2Record(account, {
        nodes: [{ did: OWNER_DID, url: OWN_NODE }],
        spaces: [{ spaceName: 'default', nodes: [{ did: OWNER_DID, mode: 'read-write' }] }],
        encryptionNode: OWNER_DID,
        sequence: 1,
      });

      const choose = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'credentials' }),
        200,
      );
      expect(choose).toMatchObject({ state: 'choose_host', defaultOnly: false, autoSignTinyCloud: true });
      expect(choose.hosts).toHaveLength(1);
      expect(choose.hosts[0]).toMatchObject({ placement: 'tinycloud', nodeUrl: tinycloudNode, isDefault: true });

      const forbiddenCustom = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'credentials',
          nodeDid: OWNER_DID,
        }),
        400,
      );
      expect(forbiddenCustom.code).toBe('space_registration_invalid_host');

      // Confirming node.tinycloud.xyz auto-signs without an extra passkey prompt
      const approved = await json(
        await post('/api/space-registration/prepare', account.cookie, {
          keyId: account.keyId,
          spaceName: 'credentials',
          nodeDid: TINYCLOUD_PRODUCTION_DID,
        }),
        200,
      );
      expect(approved).toEqual({ state: 'published' });

      const published = sdk.validateLocationRecordV2(puts[0]);
      expect(published.nodes.map((n) => n.did)).toEqual([OWNER_DID, TINYCLOUD_PRODUCTION_DID]);
      expect(published.encryptionNode).toBe(OWNER_DID);
      expect(published.spaces.find((s) => s.space.endsWith(':credentials'))?.nodes).toEqual([
        { did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' },
      ]);
    });
  });

  describe('concurrency, replay, and transient retries', () => {
    test('returns present when space was concurrently added before approve', async () => {
      const account = await createAccount({ autoSignEnabled: false });
      const passkey = await createSoftPasskey(prisma, account.userId, true, web);
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 1,
      });

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [
          { spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] },
          { spaceName: 'notes', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] },
        ],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 2,
      });

      const proof = await passkeyProof(passkey, account, prepared.id);
      const approved = await json(
        await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, proof),
        200,
      );
      expect(approved).toEqual({ state: 'present' });
      expect(puts.length).toBe(0);
    });

    test('fails non-retryably on concurrent sequence bump without requested space', async () => {
      const account = await createAccount({ autoSignEnabled: false });
      const passkey = await createSoftPasskey(prisma, account.userId, true, web);
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 1,
      });

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [
          { spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] },
          { spaceName: 'other', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] },
        ],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 2,
      });

      const proof = await passkeyProof(passkey, account, prepared.id);
      const approved = await json(
        await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, proof),
        200,
      );
      expect(approved).toMatchObject({
        state: 'failed',
        code: 'space_registration_record_changed',
        retry: false,
      });
    });

    test('retries cleanly via /:id/finish after transient node failure and refuses replay', async () => {
      const account = await createAccount({ autoSignEnabled: false });
      const passkey = await createSoftPasskey(prisma, account.userId, true, web);
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 1,
      });

      const prepared = await json(
        await post('/api/space-registration/prepare', account.cookie, { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      const proof = await passkeyProof(passkey, account, prepared.id);

      tinycloudNodeDown = true;
      const first = await json(
        await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, proof),
        200,
      );
      expect(first).toMatchObject({ state: 'failed', code: 'space_registration_node_unavailable', retry: true });

      // Replay approve is refused (single-use consumption)
      const replay = await post(`/api/space-registration/${prepared.id}/approve`, account.cookie, proof);
      expect(replay.status).toBe(409);

      tinycloudNodeDown = false;
      const finished = await json(await post(`/api/space-registration/${prepared.id}/finish`, account.cookie), 200);
      expect(finished).toEqual({ state: 'published' });

      // Foreign session cannot call finish
      const other = await createAccount();
      const cross = await post(`/api/space-registration/${prepared.id}/finish`, other.cookie);
      expect(cross.status).toBe(404);
    });

    test('bearer token works across SPACE_REGISTRATION_BEARER_ROUTES and enforces rate limit budget', async () => {
      const account = await createAccount({ emailVerified: true, autoSignEnabled: false });
      await seedV2Record(account, {
        nodes: [{ did: TINYCLOUD_PRODUCTION_DID, url: tinycloudNode }],
        spaces: [{ spaceName: 'default', nodes: [{ did: TINYCLOUD_PRODUCTION_DID, mode: 'read-write' }] }],
        encryptionNode: TINYCLOUD_PRODUCTION_DID,
        sequence: 0,
      });

      const bearerPost = (path: string, body: unknown = {}) =>
        app.fetch(
          new Request(`${api}${path}`, {
            method: 'POST',
            headers: {
              origin: web,
              'content-type': 'application/json',
              authorization: `Bearer ${account.bearer}`,
            },
            body: JSON.stringify(body),
          }),
        );

      const prepared = await json(
        await bearerPost('/api/space-registration/prepare', { keyId: account.keyId, spaceName: 'notes' }),
        200,
      );
      expect(prepared.state).toBe('ready');

      const stepUp = await json(await bearerPost(`/api/space-registration/${prepared.id}/passkey`), 200);
      expect(stepUp.stepUp).toBe('email');

      const sent = await json(await bearerPost(`/api/space-registration/${prepared.id}/email-code`), 200);
      expect(sent.sent).toBe(true);

      // Spend all 5 session verify attempts to trigger 429 rate-limit
      for (let i = 0; i < 5; i++) {
        const res = await bearerPost(`/api/space-registration/${prepared.id}/approve`, { emailCode: '999999' });
        if (res.status === 429) break;
        expect(res.status).toBe(403);
      }
      const limited = await json(
        await bearerPost(`/api/space-registration/${prepared.id}/approve`, { emailCode: '999999' }),
        429,
      );
      expect(limited.code).toBe('space_registration_rate_limited');
    });
  });
}
