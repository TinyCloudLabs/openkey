// TC-4436: the TinyCloud bootstrap on a node the owner typed on OpenKey's account setup page. Only the account setup
// authority, with the guard's pinned connection, may set up on a host outside the allowlist; every request of that run
// goes through the pin; the encryption network's audience is the DID the owner approved, not the node's live /info;
// redirects, oversize answers and a peer id that isn't a key DID fail the run. Real owner signatures over real TLS
// to a loopback node; DNS is a fake and Prisma is in memory.
import { AsyncLocalStorage } from 'node:async_hooks';
import { afterEach, beforeEach, describe, expect, spyOn, test } from 'bun:test';
import { privateKeyToAccount } from 'viem/accounts';
import { createFakeBootstrapStore, type FakeBootstrapStore } from './fake-bootstrap-state';
import { FAKE_PEER_ID, startFakeTinyCloudNode, type FakeTinyCloudNode } from './fake-tinycloud-node';
import { jsonAnswer, rawAnswer, startOwnNodeTlsServer, type RecordedNodeRequest, type OwnNodeTlsServer } from './own-node-tls-server';
import * as guard from '../services/own-node-egress';
import { originProvisionAuthority, ownPageProvisionAuthority } from '../services/provision-authority';
import { activateSessionWithinTimeout } from '../services/tinycloud-node-timeouts';

const service = await import('../services/tinycloud-bootstrap?own-node-bootstrap' as string) as typeof import('../services/tinycloud-bootstrap');
const sweep = await import('../services/tinycloud-bootstrap-sweep?own-node-bootstrap' as string) as typeof import('../services/tinycloud-bootstrap-sweep');
// The sweep's own bootstrap module (its plain import): the one whose run a claimed candidate would start.
const sweepBootstrap = await import('../services/tinycloud-bootstrap');

const NODE = 'https://node.example.com';
const NODE_ADDRESS = '93.184.216.34';
const APPROVED_DID = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
const LIVE_DID = 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const key = { id: 'own-node-key', address: privateKeyToAccount(privateKey).address, keyType: 'MANAGED' };
const accountSetup = ownPageProvisionAuthority('account-setup');
const originalFetch = globalThis.fetch;
const originalEnv = { node: process.env.NODE_ENV, on: process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN, sweep: process.env.TINYCLOUD_BOOTSTRAP_SWEEP };

type Override = (request: RecordedNodeRequest) => Buffer | undefined;
let override: Override;
let server: OwnNodeTlsServer;
let upstream: FakeTinyCloudNode;
let store: FakeBootstrapStore;
let dialed: string[];
let lookups: string[];
/** Requests that reached the global fetch for the owner's node: there must be none. */
let unpinned: string[];

/** Answers what a test overrides; forwards the rest to the loopback TinyCloud node. */
async function answer(request: RecordedNodeRequest): Promise<Buffer> {
  const custom = override(request);
  if (custom) return custom;
  const headers: Record<string, string> = {};
  for (const name of ['authorization', 'content-type']) if (request.headers[name]) headers[name] = request.headers[name]!;
  const response = await originalFetch(`${upstream.url}${request.path}`, {
    method: request.method,
    headers,
    body: request.method === 'GET' ? undefined : request.body,
  });
  return rawAnswer(response.status, Buffer.from(await response.arrayBuffer()));
}

beforeEach(async () => {
  dialed = [];
  lookups = [];
  unpinned = [];
  override = () => undefined;
  upstream = startFakeTinyCloudNode();
  server = await startOwnNodeTlsServer(['node.example.com'], (request, socket) => {
    void answer(request).then((bytes) => socket.end(bytes), () => socket.destroy());
  });
  guard.resetOwnNodeLimitsForTests();
  guard.setOwnNodeNetworkForTests({
    resolve: async (hostname) => {
      lookups.push(hostname);
      // The owner's node is public; OpenKey's and TinyCloud's own names resolve elsewhere.
      return hostname === 'node.example.com' ? [NODE_ADDRESS] : ['198.51.100.9'];
    },
    connect: (address, servername) => {
      dialed.push(address);
      return guard.connectPinned('127.0.0.1', servername, { port: server.port, ca: server.ca });
    },
  });
  globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.startsWith(NODE)) unpinned.push(url);
    return originalFetch(input, init);
  }) as typeof fetch;
  store = createFakeBootstrapStore();
  process.env.NODE_ENV = 'test';
  delete process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN;
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  server.stop();
  upstream.stop();
  guard.setOwnNodeNetworkForTests();
  guard.resetOwnNodeLimitsForTests();
  for (const module of [service, sweepBootstrap]) {
    module.setTinyCloudBootstrapProbeForTests();
    module.setTinyCloudBootstrapExecutorForTests();
  }
  for (const [name, value] of Object.entries({ NODE_ENV: originalEnv.node, TINYCLOUD_BOOTSTRAP_ON_SIGN: originalEnv.on, TINYCLOUD_BOOTSTRAP_SWEEP: originalEnv.sweep })) {
    if (value === undefined) delete process.env[name]; else process.env[name] = value;
  }
});

async function ownNode() {
  const connection = await guard.openOwnNode(NODE);
  return { fetch: connection.fetch, nodeDid: APPROVED_DID };
}

async function setUp(overrides: Partial<Parameters<typeof service.ensureTinyCloudBootstrap>[0]> = {}) {
  return service.ensureTinyCloudBootstrap({
    prisma: store.prisma, userId: 'own-node-user', key, privateKey, chainId: 1, host: NODE, authority: accountSetup,
    ownNode: await ownNode(),
    ...overrides,
  });
}

const path = (request: RecordedNodeRequest) => request.path.split('?')[0] ?? '';
const isPeer = (request: RecordedNodeRequest) => request.method === 'GET' && path(request).startsWith('/peer/generate/');

function audience(authorization: string): unknown {
  const payload = authorization.split('.')[1] ?? '';
  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')).aud;
}

describe('TC-4436 setup on the owner\'s node', () => {
  test('every request goes to the pinned address under the node\'s name, and the encryption audience is the approved DID', async () => {
    const networkCreates: string[] = [];
    override = (request) => {
      // The live node now states another identity: the run must not take it.
      if (path(request) === '/info') return jsonAnswer({ nodeId: LIVE_DID });
      if (request.method === 'GET' && path(request).startsWith('/encryption/networks/')) return rawAnswer(404, '{}');
      if (request.method === 'POST' && path(request) === '/encryption/networks') {
        networkCreates.push(request.headers.authorization ?? '');
        return rawAnswer(201, '{}');
      }
      return undefined;
    };

    expect(await setUp()).toEqual({ status: 'complete' });

    expect(store.rows[0]).toMatchObject({ status: 'complete', tinycloudHost: NODE, authority: 'account-setup' });
    expect(upstream.hostPosts.length).toBeGreaterThan(0);
    expect(networkCreates).toHaveLength(1);
    expect(audience(networkCreates[0]!)).toBe(APPROVED_DID);
    expect(server.requests.some((request) => path(request) === '/info')).toBe(false);
    expect(server.requests.every((request) => request.sni === 'node.example.com' && request.headers.host === 'node.example.com')).toBe(true);
    expect(new Set(dialed)).toEqual(new Set([NODE_ADDRESS]));
    expect(lookups.filter((name) => name === 'node.example.com')).toHaveLength(1);
    expect(unpinned).toEqual([]);
  });

  test('a redirect on a signed request fails the run and nothing follows it', async () => {
    override = (request) => (request.method === 'POST' && path(request) === '/delegate'
      ? rawAnswer(307, '', { location: `${NODE}/elsewhere` })
      : undefined);

    expect(await setUp({ requestedSpaces: { spaces: ['default'], alreadyHosted: false, nodeReportedUnhosted: true, report: () => {} } }))
      .toMatchObject({ status: 'failed', errorCode: 'tinycloud_bootstrap_node_redirect' });
    expect(server.requests.some((request) => path(request) === '/elsewhere')).toBe(false);
    expect(unpinned).toEqual([]);
  });

  test('an answer over 64 KiB fails the run before anything is signed', async () => {
    override = (request) => (isPeer(request) ? rawAnswer(200, 'x'.repeat(64 * 1024 + 1)) : undefined);

    expect(await setUp({ requestedSpaces: { spaces: ['default'], alreadyHosted: false, nodeReportedUnhosted: true, report: () => {} } }))
      .toMatchObject({ status: 'failed', errorCode: 'tinycloud_bootstrap_node_response_too_large' });
    expect(upstream.hostPosts).toEqual([]);
  });

  test('a peer id that is not a key DID fails the run before a host delegation is signed', async () => {
    override = (request) => (isPeer(request) ? rawAnswer(200, `${FAKE_PEER_ID}?x=1`) : undefined);

    const outcome = await setUp({ requestedSpaces: { spaces: ['default'], alreadyHosted: false, nodeReportedUnhosted: true, report: () => {} } });

    expect(outcome).toMatchObject({ status: 'failed', errorCode: 'tinycloud_bootstrap_failed' });
    expect(upstream.hostPosts).toEqual([]);
    expect(server.requests.some((request) => request.method === 'POST')).toBe(false);
  });
});

describe('TC-4436 the allowlist exception is the account setup page\'s alone', () => {
  const untrusted = { status: 'failed', errorCode: 'tinycloud_bootstrap_untrusted_host' };

  test('another authority with the owner\'s node is refused before any request', async () => {
    expect(await setUp({ authority: originProvisionAuthority('https://tinycloud.chat') })).toMatchObject(untrusted);
    expect(server.requests).toEqual([]);
    expect(store.rows).toEqual([]);
  });

  test('the account setup authority without the pinned connection is refused', async () => {
    expect(await setUp({ ownNode: undefined })).toMatchObject(untrusted);
    expect(server.requests).toEqual([]);
  });

  test('the pinned connection cannot carry another host: not a different spelling, not TinyCloud\'s node', async () => {
    expect(await setUp({ host: 'https://NODE.example.com/' })).toMatchObject(untrusted);
    expect(await setUp({ host: 'https://node.tinycloud.xyz' })).toMatchObject(untrusted);
    expect(server.requests).toEqual([]);
  });

  test('session activation never reaches the owner\'s node', async () => {
    expect(await activateSessionWithinTimeout(NODE, { Authorization: 'x' })).toMatchObject({ success: false, hostNotKnown: true });
    expect(server.requests).toEqual([]);
    expect(unpinned).toEqual([]);
  });

  test('a run that lost its pinned connection reaches nothing: the global fetch never gets the owner\'s node', async () => {
    const connection = await ownNode();
    // Every async context store reads as missing, as if a callback ran outside the run's chain.
    const lost = spyOn(AsyncLocalStorage.prototype, 'getStore').mockReturnValue(undefined);
    try {
      const outcome = await setUp({ ownNode: connection, requestedSpaces: { spaces: ['default'], alreadyHosted: false, nodeReportedUnhosted: true, report: () => {} } });
      expect(outcome).toMatchObject({ status: 'failed', errorCode: 'tinycloud_bootstrap_untrusted_host' });
    } finally {
      lost.mockRestore();
    }
    expect(unpinned).toEqual([]);
    expect(server.requests).toEqual([]);
    expect(upstream.hostPosts).toEqual([]);
  });

  test('the sweep never retries a setup on the owner\'s node', async () => {
    process.env.TINYCLOUD_BOOTSTRAP_SWEEP = 'on';
    const now = new Date();
    store.users.set('own-node-user', { id: 'own-node-user', autoSignEnabled: true });
    store.keys.set(key.id, {
      id: key.id, userId: 'own-node-user', address: key.address, keyType: 'MANAGED', archivedAt: null, sealedBlob: 'sealed', sealingContext: null,
    });
    const row = store.addRow({
      userId: 'own-node-user', keyId: key.id, address: key.address, chainId: 1, tinycloudHost: NODE,
      bootstrapVersion: service.TINYCLOUD_BOOTSTRAP_VERSION, status: 'failed', checkedAt: new Date(now.getTime() - 60_000),
      failureCode: 'tinycloud_bootstrap_failed', authority: 'account-setup',
    });
    const options = { prisma: store.prisma, now, delaysMs: [0], resolveKey: async () => privateKey };

    expect((await sweep.sweepTinyCloudBootstrapOnce(options)).candidates).toBe(0);
    // The same row on TinyCloud's node is a candidate: the host is what keeps the owner's node out.
    row.tinycloudHost = service.trustedTinyCloudBootstrapHost();
    sweepBootstrap.setTinyCloudBootstrapProbeForTests(async () => {});
    sweepBootstrap.setTinyCloudBootstrapExecutorForTests(async () => {});
    expect((await sweep.sweepTinyCloudBootstrapOnce(options)).candidates).toBe(1);
    expect(server.requests).toEqual([]);
  });
});
