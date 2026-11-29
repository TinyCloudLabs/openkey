// TC-4436: the account setup page's routes for a node the owner typed, against the real API on PGlite with the tracked
// migrations. Every refusal of an owner's node is one answer; the stored record names the node and the DID the owner
// saw; the run checks that DID again through the pinned connection before anything is signed. Runs in a child process:
// the API reads its relying party, origins and database when loaded. DNS is a fake, the owner's node is a loopback TLS
// server whose certificate names it, and the registry is an in-process fake; no request leaves the process.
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
import { jsonAnswer, rawAnswer, startOwnNodeTlsServer, type OwnNodeTlsServer, type RecordedNodeRequest } from './own-node-tls-server';

const root = resolve(import.meta.dir, '../../../..');
const web = 'https://openkey.test';
const tinycloudNode = 'https://node.tinycloud.xyz';

if (process.env.OPENKEY_ACCOUNT_SETUP_OWN_NODE_CHILD !== '1') {
  test('the account setup routes set up on a node the owner typed, and refuse every other node alike', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_ACCOUNT_SETUP_OWN_NODE_CHILD: '1',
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
  const NODE = 'https://node.example.com';
  const NODE_ADDRESS = '93.184.216.34';
  /** OpenKey's and TinyCloud's own servers all resolve here in this test. */
  const OWN_ADDRESS = '66.220.6.105';
  const tinycloudDid = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
  const TINYCLOUD_PRODUCTION_DID = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
  const OWNER_DID = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
  const OTHER_DID = 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
  const REFUSAL = {
    error: "We couldn't set up on this node. Check the address, and that it's an online TinyCloud node.",
    code: 'account_setup_node_refused',
  };
  /** The node names the fake DNS knows, and how each node answers. */
  const DNS: Record<string, string[]> = {
    'node.example.com': [NODE_ADDRESS],
    'redirect.example.com': [NODE_ADDRESS],
    'notnode.example.com': [NODE_ADDRESS],
    'split.example.com': [NODE_ADDRESS],
    'echo.example.com': [NODE_ADDRESS],
    'big.example.com': [NODE_ADDRESS],
    'private.example.com': ['10.0.0.5'],
    'metadata.example.com': ['169.254.169.254'],
    'shared.example.com': [OWN_ADDRESS],
  };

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
  let server: OwnNodeTlsServer;

  const originalFetch = globalThis.fetch;
  const records = new Map<string, Record<string, unknown>>();
  const puts: Record<string, unknown>[] = [];
  /** Requests for an owner's node that reached the global fetch: there must be none. */
  const unpinned: string[] = [];
  let bootstrapRuns = 0;
  /** What node.example.com states as its DID right now. */
  let liveDid = OWNER_DID;
  let nodeDown = false;

  function fakeFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const url = String(input instanceof Request ? input.url : input);
    if (url === `${tinycloudNode}/info`) return Promise.resolve(Response.json({ nodeId: tinycloudDid }));
    if (url === `${tinycloudNode}/.well-known/tinycloud/node-keys`) return Promise.resolve(Response.json({ nodeDid: tinycloudDid }));
    if (url.startsWith(`${registryUrl}/v2/locations/`)) {
      const key = decodeURIComponent(url.slice(`${registryUrl}/v2/locations/`.length));
      if ((init?.method ?? 'GET') === 'PUT') {
        const record = JSON.parse(String(init!.body)) as Record<string, unknown>;
        puts.push(record);
        records.set(key, record);
        return Promise.resolve(Response.json({ record, status: 'created' }, { status: 201 }));
      }
      const record = records.get(key);
      return Promise.resolve(record ? Response.json({ record }) : Response.json({ error: 'location record not found' }, { status: 404 }));
    }
    if (url.includes('.example.com')) unpinned.push(url);
    return Promise.reject(new Error(`External network disabled in this test: ${url}`));
  }

  /** How each owner's node answers `/info` and the node-keys document. */
  function nodeAnswer(request: RecordedNodeRequest): Buffer {
    const host = request.headers.host ?? '';
    const keys = request.path === '/.well-known/tinycloud/node-keys';
    switch (host) {
      case 'node.example.com': return jsonAnswer(keys ? { nodeDid: liveDid } : { nodeId: liveDid });
      case 'redirect.example.com': return rawAnswer(307, '', { location: `${NODE}${request.path}` });
      case 'notnode.example.com': return rawAnswer(404, 'not found');
      case 'split.example.com': return jsonAnswer(keys ? { nodeDid: OTHER_DID } : { nodeId: OWNER_DID });
      // A node that echoes TinyCloud's production identity.
      case 'echo.example.com': return jsonAnswer(keys ? { nodeDid: TINYCLOUD_PRODUCTION_DID } : { nodeId: TINYCLOUD_PRODUCTION_DID });
      case 'big.example.com': return jsonAnswer({ nodeId: OWNER_DID, nodeDid: OWNER_DID, pad: 'x'.repeat(70 * 1024) });
      default: return rawAnswer(500);
    }
  }

  beforeAll(async () => {
    globalThis.fetch = fakeFetch as typeof fetch;
    directory = await mkdtemp(join(tmpdir(), 'openkey-account-setup-own-node-'));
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
    sdk = await import('@tinycloud/sdk-core');
    registryUrl = sdk.DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL;
    bootstrap = await import('../services/tinycloud-bootstrap');
    bootstrap.setTinyCloudBootstrapProbeForTests(async () => {});
    bootstrap.setTinyCloudBootstrapExecutorForTests(async () => { bootstrapRuns += 1; });
    server = await startOwnNodeTlsServer(Object.keys(DNS), (request, socket) => socket.end(nodeAnswer(request)));
    guard = await import('../services/own-node-egress');
    guard.setOwnNodeNetworkForTests({
      resolve: async (hostname) => {
        if (hostname.endsWith('.example.com')) {
          const addresses = DNS[hostname];
          if (!addresses) throw new Error('ENOTFOUND');
          return addresses;
        }
        return [OWN_ADDRESS];
      },
      connect: (_address, servername) => {
        if (nodeDown) throw new Error('ECONNREFUSED');
        return guard.connectPinned('127.0.0.1', servername, { port: server.port, ca: server.ca });
      },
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
    server?.stop();
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  beforeEach(() => {
    puts.length = 0;
    unpinned.length = 0;
    server.requests.length = 0;
    bootstrapRuns = 0;
    liveDid = OWNER_DID;
    nodeDown = false;
  });

  type Account = { userId: string; sessionId: string; cookie: string; keyId: string; address: string };

  async function account(): Promise<Account> {
    const userId = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    const sessionId = randomUUID();
    const token = randomBytes(32).toString('base64url');
    await prisma.session.create({ data: { id: sessionId, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    const privateKey = tee.generatePrivateKey();
    const address = tee.getAddressFromPrivateKey(privateKey);
    const sealingContext = randomBytes(32).toString('base64url');
    const sealingKey = await tee.createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
    const key = await prisma.ethereumKey.create({ data: {
      userId, address, publicKey: '0x1', sealedBlob: await tee.seal(privateKey, sealingKey), sealingContext,
      keyType: 'MANAGED', isCanonicalTinyCloud: true,
    } });
    return { userId, sessionId, cookie, keyId: key.id, address };
  }

  const post = (path: string, cookie: string, body: unknown = {}) => app.fetch(new Request(`${api}${path}`, {
    method: 'POST',
    headers: { origin: web, 'content-type': 'application/json', cookie },
    body: JSON.stringify(body),
  }));

  async function json(response: Response, status: number): Promise<Record<string, any>> {
    expect(response.status, await response.clone().text()).toBe(status);
    return await response.json() as Record<string, any>;
  }

  const prepareOwnNode = (owner: Account, nodeUrl: unknown) =>
    post('/api/account-setup/prepare', owner.cookie, { keyId: owner.keyId, placement: 'custom', nodeUrl });

  async function assertion(passkey: SoftPasskey, owner: Account, id: string) {
    const offer = await json(await post(`/api/account-setup/${id}/passkey`, owner.cookie), 200);
    return { challengeToken: offer.challengeToken as string, response: passkey.assert(offer.options as PublicKeyCredentialRequestOptionsJSON) };
  }

  const nodeRequests = (host: string) => server.requests.filter((request) => request.headers.host === host);

  describe('prepare', () => {
    test('the record names the typed node and the DID it stated through the pin', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const prepared = await json(await prepareOwnNode(owner, `${NODE}/`), 200);
      expect(prepared).toMatchObject({ state: 'ready', placement: 'custom', nodeUrl: NODE, nodeDid: OWNER_DID });

      const row = await prisma.accountSetupRequest.findUniqueOrThrow({ where: { id: prepared.id } });
      expect(row).toMatchObject({ placement: 'custom', nodeUrl: NODE, nodeDid: OWNER_DID, chainId: 1 });
      const record = sdk.validateLocationRecordV2Payload(JSON.parse(row.payload));
      expect(record.nodes).toEqual([{ did: OWNER_DID, url: NODE }]);
      expect(record.encryptionNode).toBe(OWNER_DID);
      expect(nodeRequests('node.example.com').map((request) => [request.sni, request.path]).sort()).toEqual([
        ['node.example.com', '/.well-known/tinycloud/node-keys'],
        ['node.example.com', '/info'],
      ]);
      expect(unpinned).toEqual([]);
    });

    test('every refusal is the same answer, no sooner than a second, and leaves no row', async () => {
      const addresses = [
        'http://node.example.com', 'https://node.example.com:8443', 'https://node.example.com/path', 'https://10.0.0.5',
        'https://localhost', 'https://private.example.com', 'https://metadata.example.com', 'https://shared.example.com',
        'https://gone.example.com', 'https://redirect.example.com', 'https://notnode.example.com', 'https://split.example.com',
        'https://echo.example.com', 'https://big.example.com', 'https://api.openkey.so', 'https://registry.tinycloud.xyz.evil.openkey.so',
        42,
      ];
      for (const address of addresses) {
        const owner = await account();
        await createSoftPasskey(prisma, owner.userId, true, web);
        const started = Date.now();
        const response = await prepareOwnNode(owner, address);
        expect(await json(response, 422), String(address)).toEqual(REFUSAL);
        expect(Date.now() - started, String(address)).toBeGreaterThanOrEqual(990);
        expect(await prisma.accountSetupRequest.count({ where: { userId: owner.userId } })).toBe(0);
      }
      // Nothing that is not public, nor an own server, was ever dialled; the redirect target was never asked.
      expect(server.requests.every((request) => request.path !== '/elsewhere')).toBe(true);
      expect(nodeRequests('node.example.com')).toEqual([]);
      expect(unpinned).toEqual([]);
    }, 60_000);

    test('TinyCloud\'s own node, typed in any spelling, is TinyCloud hosting', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const prepared = await json(await prepareOwnNode(owner, 'https://NODE.tinycloud.xyz/'), 200);
      expect(prepared).toMatchObject({ state: 'ready', placement: 'tinycloud', nodeUrl: tinycloudNode, nodeDid: tinycloudDid });
      expect(server.requests).toEqual([]);
    });

    test('an owner gets five node checks a minute; the sixth is refused without a request', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      for (let attempt = 0; attempt < 5; attempt += 1) await json(await prepareOwnNode(owner, NODE), 200);
      const before = server.requests.length;
      expect(await json(await prepareOwnNode(owner, NODE), 422)).toEqual(REFUSAL);
      expect(server.requests.length).toBe(before);
    });

    test('an account with a record is set up: present, and the node is never asked', async () => {
      const owner = await account();
      records.set(owner.address, { version: 2 });
      try {
        expect(await json(await prepareOwnNode(owner, NODE), 200)).toEqual({ state: 'present' });
        expect(server.requests).toEqual([]);
      } finally {
        records.delete(owner.address);
      }
    });

    test('another node, or another DID on the same node, is another record: an approval for the old one is refused', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const first = await json(await prepareOwnNode(owner, NODE), 200);
      const forFirst = await assertion(passkey, owner, first.id);

      liveDid = OTHER_DID;
      const second = await json(await prepareOwnNode(owner, NODE), 200);
      expect(second.id).not.toBe(first.id);
      expect(second.nodeDid).toBe(OTHER_DID);
      const rows = await prisma.accountSetupRequest.findMany({ where: { id: { in: [first.id, second.id] } } });
      expect(new Set(rows.map((row) => row.payloadDigest)).size).toBe(2);
      expect(rows.find((row) => row.id === first.id)?.supersededAt).not.toBeNull();

      const refused = await json(await post(`/api/account-setup/${second.id}/approve`, owner.cookie, { passkeyAssertion: forFirst }), 403);
      expect(refused.code).toBe('passkey_approval_invalid');
      expect(bootstrapRuns).toBe(0);
    });
  });

  describe('the run', () => {
    test('sets up on the typed node and publishes the record the owner saw, reaching the node only through the pin', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const prepared = await json(await prepareOwnNode(owner, NODE), 200);
      server.requests.length = 0;

      const done = await json(await post(`/api/account-setup/${prepared.id}/approve`, owner.cookie, {
        passkeyAssertion: await assertion(passkey, owner, prepared.id),
      }), 200);

      expect(done).toEqual({ state: 'published' });
      expect(bootstrapRuns).toBe(1);
      const state = await prisma.tinyCloudBootstrapState.findFirstOrThrow({ where: { keyId: owner.keyId } });
      expect(state).toMatchObject({ status: 'complete', authority: 'account-setup', chainId: 1, tinycloudHost: NODE });
      expect(puts).toHaveLength(1);
      const { signature, ...published } = puts[0]!;
      expect(sdk.canonicalLocationPayloadV2(published as never)).toBe(prepared.record);
      // The DID was read again before the run, through the pinned connection.
      expect(nodeRequests('node.example.com').length).toBeGreaterThanOrEqual(2);
      expect(server.requests.every((request) => request.sni === 'node.example.com')).toBe(true);
      expect(unpinned).toEqual([]);
    });

    test('a node that states another DID at approval fails the run before anything is signed', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const prepared = await json(await prepareOwnNode(owner, NODE), 200);
      const right = await assertion(passkey, owner, prepared.id);
      liveDid = OTHER_DID;

      const failed = await json(await post(`/api/account-setup/${prepared.id}/approve`, owner.cookie, { passkeyAssertion: right }), 200);

      expect(failed).toEqual({ state: 'failed', code: REFUSAL.code, error: REFUSAL.error, retry: true });
      expect(bootstrapRuns).toBe(0);
      expect(await prisma.tinyCloudBootstrapState.count({ where: { keyId: owner.keyId } })).toBe(0);
      expect(puts).toEqual([]);
    });

    test('a node that is down at approval fails with the one refusal and publishes nothing; finish retries once it is back', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const prepared = await json(await prepareOwnNode(owner, NODE), 200);
      const right = await assertion(passkey, owner, prepared.id);
      nodeDown = true;

      const failed = await json(await post(`/api/account-setup/${prepared.id}/approve`, owner.cookie, { passkeyAssertion: right }), 200);
      expect(failed).toEqual({ state: 'failed', code: REFUSAL.code, error: REFUSAL.error, retry: true });
      expect(bootstrapRuns).toBe(0);
      expect(puts).toEqual([]);

      nodeDown = false;
      expect(await json(await post(`/api/account-setup/${prepared.id}/finish`, owner.cookie), 200)).toEqual({ state: 'published' });
      expect(puts).toHaveLength(1);
    });

    test('a row whose stored record names another node is never run', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const prepared = await json(await prepareOwnNode(owner, NODE), 200);
      const right = await assertion(passkey, owner, prepared.id);
      // The row's node column no longer matches the record text the owner approved.
      await prisma.accountSetupRequest.update({ where: { id: prepared.id }, data: { nodeUrl: 'https://split.example.com' } });

      const failed = await json(await post(`/api/account-setup/${prepared.id}/approve`, owner.cookie, { passkeyAssertion: right }), 200);
      expect(failed).toMatchObject({ state: 'failed', code: REFUSAL.code });
      expect(bootstrapRuns).toBe(0);
      expect(puts).toEqual([]);
    });
  });

  describe('after an owner set up on their own node, nothing of theirs is set up on TinyCloud hosting', () => {
    const TINYCLOUD_ONE = 'https://tinycloud.one';

    async function ownNodeOwner(): Promise<Account> {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const prepared = await json(await prepareOwnNode(owner, NODE), 200);
      expect(await json(await post(`/api/account-setup/${prepared.id}/approve`, owner.cookie, {
        passkeyAssertion: await assertion(passkey, owner, prepared.id),
      }), 200)).toEqual({ state: 'published' });
      bootstrapRuns = 0;
      return owner;
    }

    /** An owner whose latest approved setup is on TinyCloud hosting, with no setup row yet. */
    async function tinyCloudOwner(): Promise<Account> {
      const owner = await account();
      await prisma.$executeRaw`
        INSERT INTO "account_setup_request" ("id", "userId", "sessionId", "keyId", "chainId", "placement", "nodeUrl", "nodeDid",
          "payload", "payloadDigest", "expiresAt", "createdAt", "consumedAt")
        VALUES (${randomUUID()}, ${owner.userId}, ${owner.sessionId}, ${owner.keyId}, 1, 'tinycloud', ${tinycloudNode}, ${tinycloudDid},
          '{}', 'x', now(), now(), now())`;
      return owner;
    }

    const siwe = async (owner: Account, spaceName: string, abilities: Record<string, unknown>) => {
      const { prepareSession } = await import('@tinycloud/node-sdk-wasm');
      const now = Date.now();
      return prepareSession({
        address: owner.address, chainId: 1, domain: 'tinycloud.one',
        issuedAt: new Date(now).toISOString(), expirationTime: new Date(now + 3_600_000).toISOString(),
        spaceId: `tinycloud:pkh:eip155:1:${owner.address}:${spaceName}`,
        jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }, abilities,
      } as never).siwe as string;
    };
    /** The sign-in TinyCloud One prepares for the account bootstrap. */
    const accountSignIn = (owner: Account) => siwe(owner, 'account', { capabilities: { capabilities: ['tinycloud.capabilities/read'] } });
    const hostMessage = async (owner: Account, spaceName: string) => (await import('@tinycloud/node-sdk-wasm')).generateHostSIWEMessage({
      address: owner.address, chainId: 1, domain: 'tinycloud.one', issuedAt: new Date().toISOString(),
      spaceId: `tinycloud:pkh:eip155:1:${owner.address}:${spaceName}`, peerId: tinycloudDid,
    });
    const signAtTinyCloudOne = (owner: Account, message: string) =>
      post(`/api/keys/${owner.keyId}/sign`, owner.cookie, { message, requestOrigin: TINYCLOUD_ONE });
    const rowsOnTinyCloud = (owner: Account) =>
      prisma.tinyCloudBootstrapState.count({ where: { keyId: owner.keyId, tinycloudHost: tinycloudNode } });

    test('a TinyCloud One sign-in is signed and sets up nothing on TinyCloud hosting', async () => {
      const owner = await ownNodeOwner();
      const signed = await json(await signAtTinyCloudOne(owner, await accountSignIn(owner)), 200);
      expect(signed.tinycloudBootstrap).toEqual({ status: 'skipped' });
      expect(bootstrapRuns).toBe(0);
      expect(await rowsOnTinyCloud(owner)).toBe(0);
    });

    test('a TinyCloud One host message for the owner\'s space is refused', async () => {
      const owner = await ownNodeOwner();
      const refused = await json(await signAtTinyCloudOne(owner, await hostMessage(owner, 'default')), 403);
      expect(refused.code).toBe('host_signing_first_party_only');
      expect(bootstrapRuns).toBe(0);
    });

    test('an approval asking for spaces on TinyCloud\'s node sets up nothing there', async () => {
      const owner = await ownNodeOwner();
      const { ownPageProvisionAuthority } = await import('../services/provision-authority');
      const outcome = await bootstrap.ensureTinyCloudBootstrap({
        prisma, userId: owner.userId, key: { id: owner.keyId, address: owner.address, keyType: 'MANAGED' },
        privateKey: () => { throw new Error('the key is never unsealed'); },
        chainId: 1, host: tinycloudNode, authority: ownPageProvisionAuthority('approval-request'),
        requestedSpaces: { spaces: ['default'], alreadyHosted: false, nodeReportedUnhosted: true, report: () => {} },
      });
      expect(outcome).toEqual({ status: 'skipped' });
      expect(bootstrapRuns).toBe(0);
      expect(await rowsOnTinyCloud(owner)).toBe(0);
    });

    test('the sweep neither claims nor completes an earlier failed TinyCloud setup', async () => {
      const owner = await ownNodeOwner();
      const sweep = await import('../services/tinycloud-bootstrap-sweep');
      const failed = await prisma.tinyCloudBootstrapState.create({ data: {
        userId: owner.userId, keyId: owner.keyId, address: owner.address, chainId: 1, tinycloudHost: tinycloudNode,
        bootstrapVersion: bootstrap.TINYCLOUD_BOOTSTRAP_VERSION, status: 'failed', checkedAt: new Date(Date.now() - 3_600_000),
        failureCode: 'tinycloud_bootstrap_failed', authority: 'first-party-origin',
      } });
      const saved = process.env.TINYCLOUD_BOOTSTRAP_SWEEP;
      process.env.TINYCLOUD_BOOTSTRAP_SWEEP = 'on';
      try {
        const summary = await sweep.sweepTinyCloudBootstrapOnce({ prisma, delaysMs: [0], batch: 100 });
        expect(summary.healed).toBe(0);
      } finally {
        process.env.TINYCLOUD_BOOTSTRAP_SWEEP = saved;
      }
      expect(bootstrapRuns).toBe(0);
      expect(await prisma.tinyCloudBootstrapState.findUniqueOrThrow({ where: { id: failed.id } })).toEqual(failed);
    });

    test('an owner whose latest setup is on TinyCloud hosting is set up there by the same sign-in, and may host', async () => {
      const owner = await tinyCloudOwner();
      const signed = await json(await signAtTinyCloudOne(owner, await accountSignIn(owner)), 200);
      expect(signed.tinycloudBootstrap).toEqual({ status: 'complete' });
      expect(bootstrapRuns).toBe(1);
      expect(await prisma.tinyCloudBootstrapState.findFirstOrThrow({ where: { keyId: owner.keyId, tinycloudHost: tinycloudNode } }))
        .toMatchObject({ status: 'complete', authority: 'first-party-origin' });
      await json(await signAtTinyCloudOne(owner, await hostMessage(owner, 'photos')), 200);
    });

    /** A later sign-in to OpenKey on the same account: a new session. */
    async function signInAgain(owner: Account): Promise<Account> {
      const sessionId = randomUUID();
      const token = randomBytes(32).toString('base64url');
      await prisma.session.create({ data: { id: sessionId, userId: owner.userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
      return { ...owner, sessionId, cookie: (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]! };
    }

    /** The session that approved the own-node setup is gone; the approved request is still there, with no session. */
    async function expectChoiceOutlived(owner: Account) {
      expect(await prisma.session.count({ where: { id: owner.sessionId } })).toBe(0);
      expect(await prisma.accountSetupRequest.findMany({
        where: { keyId: owner.keyId }, select: { placement: true, sessionId: true, outcome: true },
      })).toEqual([{ placement: 'custom', sessionId: null, outcome: 'published' }]);
    }

    /** A TinyCloud One sign-in from `later` is signed and sets up nothing on TinyCloud hosting. */
    async function expectNothingSetUpFor(later: Account) {
      const signed = await json(await signAtTinyCloudOne(later, await accountSignIn(later)), 200);
      expect(signed.tinycloudBootstrap).toEqual({ status: 'skipped' });
      expect(bootstrapRuns).toBe(0);
      expect(await rowsOnTinyCloud(later)).toBe(0);
    }

    test('after the owner signs out, the next sign-in sets up nothing on TinyCloud hosting, and the sweep claims nothing', async () => {
      const owner = await ownNodeOwner();
      expect(await json(await post('/api/auth/sign-out', owner.cookie), 200)).toEqual({ success: true });
      await expectChoiceOutlived(owner);
      const later = await signInAgain(owner);
      await expectNothingSetUpFor(later);
      await json(await signAtTinyCloudOne(later, await hostMessage(later, 'default')), 403);

      const sweep = await import('../services/tinycloud-bootstrap-sweep');
      const failed = await prisma.tinyCloudBootstrapState.create({ data: {
        userId: owner.userId, keyId: owner.keyId, address: owner.address, chainId: 1, tinycloudHost: tinycloudNode,
        bootstrapVersion: bootstrap.TINYCLOUD_BOOTSTRAP_VERSION, status: 'failed', checkedAt: new Date(Date.now() - 3_600_000),
        failureCode: 'tinycloud_bootstrap_failed', authority: 'first-party-origin',
      } });
      const saved = process.env.TINYCLOUD_BOOTSTRAP_SWEEP;
      process.env.TINYCLOUD_BOOTSTRAP_SWEEP = 'on';
      try {
        expect((await sweep.sweepTinyCloudBootstrapOnce({ prisma, delaysMs: [0], batch: 100 })).healed).toBe(0);
      } finally {
        process.env.TINYCLOUD_BOOTSTRAP_SWEEP = saved;
      }
      expect(bootstrapRuns).toBe(0);
      expect(await prisma.tinyCloudBootstrapState.findUniqueOrThrow({ where: { id: failed.id } })).toEqual(failed);
    });

    test('after the owner\'s session expires, the next sign-in sets up nothing on TinyCloud hosting', async () => {
      const owner = await ownNodeOwner();
      await prisma.session.update({ where: { id: owner.sessionId }, data: { expiresAt: new Date(Date.now() - 1_000) } });
      // Reading an expired session deletes it.
      const read = await app.fetch(new Request(`${api}/api/auth/get-session`, { headers: { origin: web, cookie: owner.cookie } }));
      expect(read.status).toBe(200);
      await expectChoiceOutlived(owner);
      await expectNothingSetUpFor(await signInAgain(owner));
    });

    test('after another session signs the owner\'s other sessions out, it sets up nothing on TinyCloud hosting', async () => {
      const owner = await ownNodeOwner();
      const later = await signInAgain(owner);
      expect(await json(await post('/api/auth/revoke-other-sessions', later.cookie), 200)).toEqual({ status: true });
      await expectChoiceOutlived(owner);
      await expectNothingSetUpFor(later);
    });
  });

  describe('requests outlive their session', () => {
    test('a prepare deletes the key\'s dead requests and keeps its approved one', async () => {
      const owner = await account();
      const row = (id: string, at: { consumedAt?: Date; supersededAt?: Date; expiresAt: Date }) => prisma.accountSetupRequest.create({ data: {
        id, userId: owner.userId, sessionId: null, keyId: owner.keyId, chainId: 1, placement: 'custom', nodeUrl: NODE, nodeDid: OWNER_DID,
        payload: '{}', payloadDigest: 'x', createdAt: new Date(Date.now() - 60_000), ...at,
      } });
      const past = new Date(Date.now() - 1_000);
      await row('approved', { consumedAt: past, expiresAt: past });
      await row('expired', { expiresAt: past });
      await row('replaced', { supersededAt: past, expiresAt: new Date(Date.now() + 60_000) });
      const prepared = await json(await prepareOwnNode(owner, NODE), 200);
      const left = await prisma.accountSetupRequest.findMany({ where: { keyId: owner.keyId }, select: { id: true }, orderBy: { id: 'asc' } });
      expect(left.map(({ id }) => id).sort()).toEqual(['approved', prepared.id].sort());
    });

    test('a prepare keeps a request an approval is still holding, even past its window', async () => {
      const owner = await account();
      const past = new Date(Date.now() - 1_000);
      const request = (id: string, approvingAt: Date) => prisma.accountSetupRequest.create({ data: {
        id, userId: owner.userId, sessionId: owner.sessionId, keyId: owner.keyId, chainId: 1, placement: 'custom', nodeUrl: NODE,
        nodeDid: OWNER_DID, payload: '{}', payloadDigest: 'x', createdAt: new Date(Date.now() - 300_000), expiresAt: past, approvingAt,
      } });
      // An approval leased this request just before its window closed, and has not consumed it yet.
      const held = await request(randomUUID(), new Date(Date.now() - 5_000));
      // An approval that leased this one stopped long ago: its lease (two minutes) is over, so it goes.
      await request(randomUUID(), new Date(Date.now() - 180_000));
      const prepared = await json(await prepareOwnNode(owner, NODE), 200);
      const left = await prisma.accountSetupRequest.findMany({ where: { keyId: owner.keyId } });
      expect(left.map(({ id }) => id).sort()).toEqual([held.id, prepared.id].sort());
      expect(left.find(({ id }) => id === held.id)).toEqual(held);
    });
  });

  describe('the database', () => {
    test('the placement CHECK takes custom and nothing else', async () => {
      const owner = await account();
      const insert = (placement: string) => prisma.$executeRaw`
        INSERT INTO "account_setup_request" ("id", "userId", "sessionId", "keyId", "chainId", "placement", "nodeUrl", "nodeDid",
          "payload", "payloadDigest", "expiresAt", "createdAt")
        VALUES (${randomUUID()}, ${owner.userId}, ${owner.sessionId}, ${owner.keyId}, 1, ${placement}, ${NODE}, ${OWNER_DID},
          '{}', 'x', now(), now())`.then(() => 'inserted', (error: Error) => error.message);
      expect(await insert('custom')).toBe('inserted');
      expect(await insert('elsewhere')).toContain('account_setup_request_placement_check');
    });
  });
}
