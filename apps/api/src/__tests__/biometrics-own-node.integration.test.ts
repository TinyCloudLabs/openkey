// TC-4655: whether the owner's own node can be used to delete their voiceprint, next to what the deletion itself does with
// the same node. Both go through the real egress code, with its real TLS checks, to local servers standing in for the
// owner's node and TinyCloud's; the ledger is the real one on PGlite, and the node's storage session is in memory.
// Runs in a child process that trusts the two servers' certificates and has few file descriptors to use up.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { PrismaClient } from '@openkey/db';
import { checkOwnVoiceprintNode } from '../services/biometrics-own-node';
import { appendBiometricEvent, biometricAuditLog } from '../services/biometrics-consent';
import { BIOMETRICS_VOICEPRINT_TEMPLATE_PATH as PATH } from '../services/biometrics-consent-link';
import { createNodeBiometricPurge, pendingEnrollment, purgeBiometricsForAccountDeletion } from '../services/biometric-retention-sweeper';
import {
  biometricsTemplateStoreFromEnv,
  createTinyCloudBiometricsSpaceWriter,
  createTinyCloudBiometricsTemplateStore,
  type BiometricsTemplateStore,
} from '../services/biometrics-space-writer';
import { egressUserNodeRunner, storedTemplateHost } from '../services/biometrics-storage-host';
import { tlsConnector, uninstallNodeEgressGate, type NodeEgressOptions } from '../services/node-egress-gate';
import { memoryBiometricsNode, type MemoryBiometricsNode } from './memory-biometrics-node';
import { jsonAnswer, rawAnswer, selfSignedCertificate, startOwnNodeTlsServer, type OwnNodeTlsServer } from './own-node-tls-server';
import { openLedgerDatabase, voiceprintOwners, type VoiceprintOwner, type VoiceprintOwners } from './voiceprint-owners';

const OWN_NODE = 'https://node.example.org';
const TINYCLOUD_NODE = 'https://node.tinycloud.xyz';
const certificatesDirectory = process.env.OPENKEY_OWN_NODE_TEST_CERTIFICATES;

if (!certificatesDirectory) {
  test('the owner\'s own node, over the real egress', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'openkey-own-node-check-'));
    try {
      const certificates = [OWN_NODE, TINYCLOUD_NODE].map((origin) => selfSignedCertificate([new URL(origin).hostname]));
      writeFileSync(join(directory, 'certificates.json'), JSON.stringify(certificates));
      writeFileSync(join(directory, 'trusted.pem'), certificates.map(({ cert }) => cert).join('\n'));
      const child = Bun.spawn(['sh', '-c', 'ulimit -n 1024; exec "$0" test --timeout 30000 "$1"', process.execPath, import.meta.path], {
        cwd: resolve(import.meta.dir, '../../../..'),
        env: {
          ...process.env, OPENKEY_OWN_NODE_TEST_CERTIFICATES: directory, NODE_EXTRA_CA_CERTS: join(directory, 'trusted.pem'),
          NODE_ENV: 'test', TEE_MODE: 'development',
        },
        stdout: 'pipe',
        stderr: 'pipe',
      });
      const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
      expect(exitCode, stdout + stderr).toBe(0);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, 300_000);
} else {
  const KEY = 'biometrics/voiceprint/v1';
  const OWN_NODE_DID = 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
  const TINYCLOUD_DID = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
  const context = { surface: 'web', requestOrigin: null };
  const NOT_WORKING = 'biometrics node egress is not working';
  type Answer = Buffer | 'stall';

  let database: Awaited<ReturnType<typeof openLedgerDatabase>>;
  let prisma: PrismaClient;
  let own: OwnNodeTlsServer;
  let untrusted: OwnNodeTlsServer;
  let tinycloud: OwnNodeTlsServer;
  let node: MemoryBiometricsNode;
  /** Records on the in-memory node, with no egress. */
  let recording: VoiceprintOwners;

  // What the test's world looks like; every test starts from a healthy one.
  let info: () => Answer;
  let keyDelete: () => Answer;
  let tinycloudInfo: () => Answer;
  let addresses: Record<string, () => string[]>;
  let ports: Record<string, () => number>;
  let egress: NodeEgressOptions;
  /** How long the reader of `/info` waits before it aborts its own request; undefined: as it is. */
  let abortAfter: number | undefined;
  const abortTimeout = AbortSignal.timeout;

  const nodeInfo = (nodeId = OWN_NODE_DID, features = ['kv', 'encryption-named-keys-v1']) => jsonAnswer({ nodeId, features });
  const send = (answer: Answer, socket: { end(bytes: Buffer): void }) => { if (answer !== 'stall') socket.end(answer); };

  beforeAll(async () => {
    const certificates = JSON.parse(readFileSync(join(certificatesDirectory, 'certificates.json'), 'utf8')) as Array<{ cert: string; key: string }>;
    database = await openLedgerDatabase();
    prisma = database.prisma;
    const ownHost = new URL(OWN_NODE).hostname;
    const answerOwn = (request: { path: string }) => (request.path === '/info' ? info() : keyDelete());
    own = await startOwnNodeTlsServer([ownHost], (request, socket) => send(answerOwn(request), socket), certificates[0]);
    untrusted = await startOwnNodeTlsServer([ownHost], (request, socket) => send(answerOwn(request), socket));
    tinycloud = await startOwnNodeTlsServer([new URL(TINYCLOUD_NODE).hostname], (_request, socket) => send(tinycloudInfo(), socket), certificates[1]);
  }, 120_000);
  afterAll(async () => {
    AbortSignal.timeout = abortTimeout;
    uninstallNodeEgressGate();
    for (const server of [own, untrusted, tinycloud]) server?.stop();
    await database?.close();
  });
  beforeEach(() => {
    node = memoryBiometricsNode();
    const store = createTinyCloudBiometricsTemplateStore(node.deps);
    recording = voiceprintOwners(prisma, { writer: createTinyCloudBiometricsSpaceWriter(node.deps), store: () => store });
    abortAfter = undefined;
    AbortSignal.timeout = (ms) => abortTimeout.call(AbortSignal, abortAfter ?? ms);
    info = () => nodeInfo();
    keyDelete = () => {
      if (node.key) node.key = { ...node.key, state: 'deleted' };
      return jsonAnswer({ keyPath: KEY, state: 'deleted', deleted: [KEY], alreadyDeleted: [], count: 1 });
    };
    tinycloudInfo = () => nodeInfo(TINYCLOUD_DID);
    addresses = { 'node.example.org': () => ['93.184.216.34'], 'node.tinycloud.xyz': () => ['93.184.216.35'] };
    ports = { 'node.example.org': () => own.port, 'node.tinycloud.xyz': () => tinycloud.port };
    egress = {
      requestTimeoutMs: 1_000,
      lookup: async (hostname) => addresses[hostname]!(),
      // The real connector, with its certificate checks, sent to the local servers.
      connect: async (target, signal) => await tlsConnector({ ...target, address: '127.0.0.1', port: ports[target.hostname]!() }, signal),
    };
    for (const server of [own, untrusted, tinycloud]) server.requests.length = 0;
  });
  // The sweep scans every account, so each test starts from an empty ledger.
  afterEach(async () => { await prisma.user.deleteMany({}); });

  const configured = { TINYCLOUD_BIOMETRICS_NODE_URL: TINYCLOUD_NODE };

  /** The function's answer, with nothing but reads of the ledger to use. */
  async function check(userId: string, env: Record<string, string | undefined> = configured): Promise<string> {
    // It and the deletion name the same host, whatever the ledger says.
    const records = await biometricAuditLog(prisma, userId);
    expect(storedTemplateHost(records) ?? null).toBe(pendingEnrollment(records)?.templateHost ?? null);
    const ledger = { biometricConsentRecord: { findMany: (query: never) => prisma.biometricConsentRecord.findMany(query) } };
    const output: unknown[] = [];
    const write = process.stdout.write;
    process.stdout.write = ((chunk: unknown) => { output.push(chunk); return true; }) as typeof write;
    try {
      return await checkOwnVoiceprintNode(ledger as never, userId, { env, egress });
    } catch (error) {
      return `throws: ${(error as Error).message}`;
    } finally {
      process.stdout.write = write;
      expect(output).toEqual([]);
    }
  }

  const deletionStore = () => createTinyCloudBiometricsTemplateStore({
    ...node.deps, nodeUrl: TINYCLOUD_NODE, readNodeInfo: undefined, destroyKey: undefined, runUserNode: egressUserNodeRunner(egress),
  });
  const deleting = (store: () => BiometricsTemplateStore = deletionStore) =>
    voiceprintOwners(prisma, { writer: createTinyCloudBiometricsSpaceWriter(node.deps), store });
  /** Account deletion's purge, through the same egress. */
  async function deletion(owner: VoiceprintOwner, store?: () => BiometricsTemplateStore): Promise<'deleted' | 'refused'> {
    const done = await deleting(store).remove(owner, 'account deletion');
    expect((await recording.events(owner)).at(-1) === 'template_purged').toBe(done);
    return done ? 'deleted' : 'refused';
  }

  const stored = async (owner: VoiceprintOwner, storageHost: string | null, storageOutcome: 'write_started' | 'write_unconfirmed' | null) => {
    await appendBiometricEvent(prisma, owner.release, { eventType: 'template_stored', signatureMethod: 'openkey_session', context, storageHost, storageOutcome });
    await Bun.sleep(2);
  };
  /** An owner whose voiceprint is on `host`: sealed under its own key, or enrolled before that. */
  async function recorded(form: 'new' | 'earlier', host: string | null = OWN_NODE): Promise<VoiceprintOwner> {
    const owner = await recording.create();
    if (form === 'new') {
      await recording.enroll(owner, 3, { storageHost: host });
    } else {
      node.seedFormer();
      await stored(owner, host, null);
    }
    return owner;
  }

  /** An owner whose recording on their own node failed, with nothing left of it. */
  async function cleanedUp(): Promise<VoiceprintOwner> {
    const owner = await recording.create();
    node.failOnce('put');
    await expect(recording.enroll(owner, 3, { storageHost: OWN_NODE })).rejects.toThrow();
    expect((await recording.events(owner)).at(-1)).toBe('template_store_failed');
    return owner;
  }

  describe('an answer from the node: TinyCloud\'s node is not asked', () => {
    const cases: Array<[name: string, set: () => void, answer: string, deletion: string, form?: 'new' | 'earlier']> = [
      ['a healthy node', () => {}, 'usable', 'deleted'],
      ['a healthy node, an earlier voiceprint', () => {}, 'usable', 'deleted', 'earlier'],
      ['a redirect', () => { info = () => rawAnswer(302, '', { location: 'https://elsewhere.example/info' }); }, 'not_usable', 'refused'],
      ['404', () => { info = () => rawAnswer(404, 'no'); }, 'not_usable', 'refused'],
      ['500', () => { info = () => rawAnswer(500, 'no'); }, 'not_usable', 'refused'],
      ['503', () => { info = () => rawAnswer(503, 'no'); }, 'not_usable', 'refused'],
      ['malformed JSON', () => { info = () => rawAnswer(200, '{"nodeId":'); }, 'not_usable', 'refused'],
      ['an answer over the size limit', () => { info = () => rawAnswer(200, 'x'.repeat(2 * 1024 * 1024)); }, 'not_usable', 'refused'],
      ['an identity of TinyCloud\'s', () => { info = () => nodeInfo(TINYCLOUD_DID); }, 'not_usable', 'refused'],
      ['an identity of another form', () => { info = () => nodeInfo(`did:key:z6Mk${'z'.repeat(44)}`); }, 'not_usable', 'refused'],
      ['a private address', () => { addresses['node.example.org'] = () => ['10.0.0.7']; }, 'not_usable', 'refused'],
      ['no named keys, a voiceprint in the new form', () => { info = () => nodeInfo(OWN_NODE_DID, ['kv']); }, 'not_usable', 'refused'],
      // The deletion can see with the owner's signature that the entry is gone already; the ledger cannot say so.
      ['no named keys, a voiceprint in the new form whose entry is gone', () => { info = () => nodeInfo(OWN_NODE_DID, ['kv']); node.entries.clear(); }, 'not_usable', 'deleted'],
      ['no named keys, an earlier voiceprint', () => { info = () => nodeInfo(OWN_NODE_DID, ['kv']); }, 'usable', 'deleted', 'earlier'],
      // A later step of the deletion.
      ['a healthy node that then fails to destroy the key', () => { keyDelete = () => rawAnswer(500, 'no'); }, 'usable', 'refused'],
      ['a healthy node that then refuses the sign-in', () => { node.failOnce('signIn'); }, 'usable', 'refused'],
    ];
    for (const [name, set, answer, expected, form = 'new'] of cases) {
      test(`${name}: ${answer}; the deletion: ${expected}`, async () => {
        const owner = await recorded(form);
        set();
        expect(await check(owner.userId)).toBe(answer);
        expect(tinycloud.requests).toEqual([]);
        expect(await deletion(owner)).toBe(expected as 'deleted');
        expect(tinycloud.requests).toEqual([]);
      });
    }

    test('an earlier voiceprint recorded over one in the new form, no named keys: not_usable; the deletion: refused', async () => {
      const owner = await recorded('new');
      node.seedFormer();
      await stored(owner, OWN_NODE, null);
      info = () => nodeInfo(OWN_NODE_DID, ['kv']);
      expect(await check(owner.userId)).toBe('not_usable');
      expect(await deletion(owner)).toBe('refused');
    });
  });

  describe('no answer from the node', () => {
    const silences: Record<string, () => void> = {
      'connection refused': () => { ports['node.example.org'] = () => 9; },
      'name lookup failure': () => { addresses['node.example.org'] = () => { throw Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' }); }; },
      'no address for the name': () => { addresses['node.example.org'] = () => []; },
      timeout: () => { info = () => 'stall'; },
      'a request given up by its caller': () => { info = () => 'stall'; egress.requestTimeoutMs = 10_000; abortAfter = 200; },
      'self-signed certificate': () => { ports['node.example.org'] = () => untrusted.port; },
      'an answer cut off': () => { info = () => rawAnswer(200, '{', { 'content-length': '50' }); },
    };
    for (const [name, silence] of Object.entries(silences)) {
      test(`${name}: not_usable, as TinyCloud's node answers; the deletion: refused`, async () => {
        const owner = await recorded('new');
        silence();
        expect(await check(owner.userId)).toBe('not_usable');
        expect(tinycloud.requests).toHaveLength(1);
        expect(await deletion(owner)).toBe('refused');
        expect(tinycloud.requests).toHaveLength(1);
      });

      test(`${name}, and TinyCloud's node gives no answer either: throws; the deletion: refused`, async () => {
        const owner = await recorded('new');
        silence();
        ports['node.tinycloud.xyz'] = () => 9;
        expect(await check(owner.userId)).toBe(`throws: ${NOT_WORKING}`);
        expect(await deletion(owner)).toBe('refused');
      });
    }

    test('any HTTP answer from TinyCloud\'s node counts, and the request to it says nothing about the owner', async () => {
      const owner = await recorded('new');
      silences['connection refused']!();
      tinycloudInfo = () => rawAnswer(503, 'no');
      expect(await check(owner.userId)).toBe('not_usable');
      expect(tinycloud.requests).toHaveLength(1);
      const [{ method, path, headers, body }] = tinycloud.requests as [OwnNodeTlsServer['requests'][0]];
      expect({ method, path, body }).toEqual({ method: 'GET', path: '/info', body: '' });
      expect(Object.keys(headers).filter((header) => !['host', 'connection', 'accept-encoding'].includes(header))).toEqual([]);
    });

    test('asking TinyCloud\'s node leaves ordinary requests to it as they were', async () => {
      const owner = await recorded('new');
      silences['connection refused']!();
      uninstallNodeEgressGate();
      const original = globalThis.fetch;
      try {
        globalThis.fetch = Object.assign(async () => new Response('ordinary'), original);
        expect(await check(owner.userId)).toBe('not_usable');
        expect(await (await fetch(`${TINYCLOUD_NODE}/info`)).text()).toBe('ordinary');
        await expect(fetch(`${OWN_NODE}/info`)).rejects.toThrow('outside_session');
      } finally {
        uninstallNodeEgressGate();
        globalThis.fetch = original;
      }
    });

    test('TinyCloud\'s node has five seconds to answer', async () => {
      const owner = await recorded('new');
      silences['connection refused']!();
      egress.requestTimeoutMs = undefined;
      tinycloudInfo = () => 'stall';
      const started = performance.now();
      expect(await check(owner.userId)).toBe(`throws: ${NOT_WORKING}`);
      const took = performance.now() - started;
      expect(took).toBeGreaterThan(4_500);
      expect(took).toBeLessThan(9_000);
    });
  });

  describe('the node setting, and faults on OpenKey\'s side', () => {
    /** Each account by what its ledger says; its id. */
    const ledgers: Array<[name: string, make: () => Promise<string>, answer: string, deletion: 'succeeds' | 'refused']> = [
      ['a voiceprint on the owner\'s own node', async () => (await recorded('new')).userId, 'throws: biometrics node is not configured', 'refused'],
      ['a voiceprint on TinyCloud\'s node', async () => (await recorded('new', null)).userId, 'throws: biometrics node is not configured', 'refused'],
      ['nothing in the ledger', async () => 'nobody', 'not_on_own_node', 'succeeds'],
      ['consent only', async () => (await recording.create()).userId, 'not_on_own_node', 'succeeds'],
      ['consent withdrawn before a recording', async () => {
        const owner = await recording.create();
        await appendBiometricEvent(prisma, owner.release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
        return owner.userId;
      }, 'not_on_own_node', 'succeeds'],
      ['a failed recording that was cleaned up', async () => (await cleanedUp()).userId, 'not_on_own_node', 'succeeds'],
      ['a confirmed deletion', async () => {
        const owner = await recorded('new');
        expect(await recording.remove(owner, 'account deletion')).toBe(true);
        return owner.userId;
      }, 'not_on_own_node', 'succeeds'],
    ];
    for (const [setting, value] of [['missing', undefined], ['empty', ''], ['malformed', 'not a url']] as const) {
      for (const [name, make, answer, expected] of ledgers) {
        test(`the node setting ${setting}, ${name}: ${answer}; the deletion: ${expected}`, async () => {
          const env = { TINYCLOUD_BIOMETRICS_NODE_URL: value };
          const userId = await make();
          expect(await check(userId, env)).toBe(answer);
          const purgeNodeTemplate = createNodeBiometricPurge(prisma, () => biometricsTemplateStoreFromEnv(env));
          const run = purgeBiometricsForAccountDeletion(prisma, userId, { env: {}, purgeNodeTemplate });
          expect(await run.then(() => 'succeeds', () => 'refused')).toBe(expected);
          expect([...own.requests, ...tinycloud.requests]).toEqual([]);
        });
      }
    }

    test('an unreadable ledger: throws; the deletion: refused', async () => {
      const owner = await recorded('new');
      const failing = { biometricConsentRecord: { findMany: async () => { throw new Error('ledger unavailable'); } } } as never;
      await expect(checkOwnVoiceprintNode(failing, owner.userId, { env: configured, egress })).rejects.toThrow('ledger unavailable');
      await expect(purgeBiometricsForAccountDeletion(failing, owner.userId)).rejects.toThrow('ledger unavailable');
      expect(own.requests).toEqual([]);
    });

    test('an egress that cannot be set up: throws; the deletion: refused', async () => {
      const owner = await recorded('new');
      uninstallNodeEgressGate();
      const original = globalThis.fetch;
      Object.defineProperty(globalThis, 'fetch', { value: original, writable: false, configurable: true });
      try {
        expect(await check(owner.userId)).toStartWith('throws: ');
        expect(await deletion(owner)).toBe('refused');
        expect([...own.requests, ...tinycloud.requests]).toEqual([]);
      } finally {
        Object.defineProperty(globalThis, 'fetch', { value: original, writable: true, configurable: true });
        uninstallNodeEgressGate();
      }
      expect(await check(owner.userId)).toBe('usable');
    });

    test('no free file descriptors, both nodes up: throws; the deletion: refused', async () => {
      const owner = await recorded('new');
      // The ledger is read beforehand: what is tested is the egress, not the database, without descriptors.
      const records = await prisma.biometricConsentRecord.findMany({ where: { userId: owner.userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
      const ledger = { biometricConsentRecord: { findMany: async () => records } } as never;
      const outcome = (run: Promise<unknown>) => run.then((value) => value, (error: Error) => error.message);
      const answer = () => outcome(checkOwnVoiceprintNode(ledger, owner.userId, { env: configured, egress }));
      const store = deletionStore();
      const held: number[] = [];
      let results: unknown[];
      try {
        try { for (;;) held.push(openSync('/dev/null', 'r')); } catch { /* none left */ }
        results = [await answer(), await outcome(store.deleteTemplate(owner.key, OWN_NODE))];
      } finally {
        for (const descriptor of held) closeSync(descriptor);
      }
      expect(held.length).toBeGreaterThan(100);
      expect(results).toEqual([NOT_WORKING, 'node egress refused: request_failed']);
      expect(await answer()).toBe('usable');
      expect(await deletion(owner)).toBe('deleted');
    });
  });

  describe('where the ledger says the voiceprint is', () => {
    test('never on the owner\'s own node: not_on_own_node; the deletion: deleted', async () => {
      const without = await recording.create();
      expect(await check(without.userId)).toBe('not_on_own_node');
      expect(await deletion(without)).toBe('deleted');
      const elsewhere = await recorded('new', null);
      expect(await check(elsewhere.userId)).toBe('not_on_own_node');
      expect(own.requests).toEqual([]);
    });

    for (const host of [TINYCLOUD_NODE, 'https://tee.node.tinycloud.xyz']) {
      test(`on TinyCloud's node, named in the ledger as ${host}: not_on_own_node; the deletion: deleted, there`, async () => {
        const owner = await recorded('new', host);
        expect(await check(owner.userId)).toBe('not_on_own_node');
        const store = createTinyCloudBiometricsTemplateStore({ ...node.deps, runUserNode: async () => { throw new Error('not a node of the owner\'s'); } });
        expect(await deletion(owner, () => store)).toBe('deleted');
        expect([...own.requests, ...tinycloud.requests]).toEqual([]);
      });
    }

    test('a deletion stopped halfway: usable; the deletion: deleted, and after that not_on_own_node', async () => {
      const owner = await recorded('new');
      node.failOnce(`del ${PATH}`);
      expect(await deletion(owner)).toBe('refused');
      expect(node.key?.state).toBe('deleted');
      expect(await check(owner.userId)).toBe('usable');
      expect(await deletion(owner)).toBe('deleted');
      const { length } = own.requests;
      expect(await check(owner.userId)).toBe('not_on_own_node');
      expect(own.requests).toHaveLength(length);
      // The next voiceprint is on TinyCloud's node.
      await recording.enroll(await recording.consentAgain(owner), 5);
      expect(await check(owner.userId)).toBe('not_on_own_node');
    });

    test('a withdrawal whose deletion is still open: as the node is now; the deletion: the same', async () => {
      const owner = await recorded('new');
      info = () => rawAnswer(503, 'no');
      expect(await deleting().remove(owner, 'withdrawal')).toBe(false);
      expect(await recording.events(owner)).toContain('consent_withdrawn');
      expect(await check(owner.userId)).toBe('not_usable');
      expect(await deletion(owner)).toBe('refused');
      info = () => nodeInfo();
      expect(await check(owner.userId)).toBe('usable');
      expect(await deletion(owner)).toBe('deleted');
      expect(await check(owner.userId)).toBe('not_on_own_node');
    });

    test('a recording in progress: usable; the deletion: refused until the recording is over', async () => {
      const owner = await recording.create();
      await stored(owner, OWN_NODE, 'write_started');
      expect(await check(owner.userId)).toBe('usable');
      const store = deletionStore();
      expect(await deletion(owner, () => store)).toBe('refused');
      // What a deletion in progress waits for: the lease of a recording that nothing was heard of since.
      await stored(owner, OWN_NODE, 'write_unconfirmed');
      expect(await check(owner.userId)).toBe('usable');
      expect(await deletion(owner, () => store)).toBe('deleted');
    });

    test('a recording that failed and was cleaned up: not_on_own_node; the deletion: deleted', async () => {
      const owner = await cleanedUp();
      expect(await check(owner.userId)).toBe('not_on_own_node');
      expect(await deletion(owner)).toBe('deleted');
    });
  });
}
