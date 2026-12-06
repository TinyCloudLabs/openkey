// TC-4593 / TC-3625: an auto-sign account OpenKey sets up on TinyCloud hosting also gets its create-only v2 location
// record, naming TinyCloud hosting for the six account spaces and as the encryption node. Checked here: the record's
// shape, every skip (auto-sign off, own node, the account setup page, kill switch), that an owner with a record never
// has the key unsealed or a record written, that a race or an outage never fails the setup, and the three ways in
// (a fresh setup, an already complete account on sign-in, the sweep). No live network: the registry and the node are
// a fetch stub, the publisher a stand-in that runs the same create-only decision.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL, BOOTSTRAP_SPACE_NAMES, registryOwnerSubjectV1 } from '@tinycloud/sdk-core';
import type { publishLocationRecordV2 } from '@tinycloud/sdk-core/registry-publication';
import { privateKeyToAccount } from 'viem/accounts';
import { recoverMessageAddress } from 'viem';
import { createFakeBootstrapStore, type FakeBootstrapStore } from './fake-bootstrap-state';
import {
  ensureTinyCloudBootstrap,
  setTinyCloudBootstrapExecutorForTests,
  setTinyCloudBootstrapProbeForTests,
  TINYCLOUD_BOOTSTRAP_VERSION,
  trustedTinyCloudBootstrapHost,
} from '../services/tinycloud-bootstrap';
import {
  ensureAutoBootstrapLocationRecord,
  ensureDefaultTinyCloudAccount,
  defaultTinyCloudAccountEnabled,
  resetAutoPublishedRegistryCacheForTests,
  resetDefaultTinyCloudAccountCacheForTests,
  scheduleDefaultTinyCloudAccount,
  scheduleAutoBootstrapLocationRecord,
  setTinyCloudBootstrapRegistryPublisherForTests,
  type AutoBootstrapLocationRecordInput,
  type AutoBootstrapLocationRecordResult,
} from '../services/tinycloud-bootstrap-registry';
import { sweepTinyCloudBootstrapOnce } from '../services/tinycloud-bootstrap-sweep';
import { cancelTinyCloudBootstrapBackgroundForTests } from '../services/tinycloud-bootstrap-background';
import { OWN_PAGE_APPROVAL_ENABLED, originProvisionAuthority, ownPageProvisionAuthority, storedProvisionAuthority } from '../services/provision-authority';

const PRIVATE_KEY: `0x${string}` = `0x${'22'.repeat(32)}`;
const ADDRESS = privateKeyToAccount(PRIVATE_KEY).address;
const NODE_DID = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
const authority = originProvisionAuthority('https://tinycloud.chat');
const ENV_NAMES = ['TINYCLOUD_BOOTSTRAP_HOST', 'TINYCLOUD_BOOTSTRAP_AUTO_REGISTRY', 'TINYCLOUD_BOOTSTRAP_ON_SIGN', 'TINYCLOUD_BOOTSTRAP_SWEEP'];
const REGISTRY_KEY_URL = `${DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL}/v2/locations/${encodeURIComponent(ADDRESS)}`;

let HOST: string;
let store: FakeBootstrapStore;
let savedEnv: Record<string, string | undefined>;
let registryState: 'absent' | 'present' | 'down';
let requests: string[];
let published: Parameters<typeof publishLocationRecordV2>[0][];
let signatures: string[];
let publishBehaviour: 'ok' | 'race' | 'conflict';
let unseals: number;
let stdout: string[];
let restoreStdout: () => void;

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const fetchStub = async (input: RequestInfo | URL): Promise<Response> => {
  const url = input instanceof Request ? input.url : String(input);
  requests.push(url);
  if (url === REGISTRY_KEY_URL) {
    if (registryState === 'down') return json(503, { error: 'unavailable' });
    if (registryState === 'present') return json(200, { record: { version: 2 } });
    return json(404, { error: 'location record not found' });
  }
  if (url === `${HOST}/info`) return json(200, { nodeId: NODE_DID });
  if (url === `${HOST}/.well-known/tinycloud/node-keys`) return json(200, { nodeDid: NODE_DID });
  throw new Error(`unexpected request ${url}`);
};

/** Stands in for the SDK publisher: the same create-only decision (`onPrepared`), then a signature. */
const publishStub = (async (options) => {
  published.push(options);
  const current = publishBehaviour === 'race' ? ({ sequence: 0 } as never) : null;
  const payload = { version: 2, subject: options.subject, nodes: [], spaces: [], encryptionNode: null, updated_at: '', sequence: 0 } as never;
  if (await options.onPrepared?.(payload, current) !== true) throw new DOMException('Publication cancelled', 'AbortError');
  if (publishBehaviour === 'conflict') throw Object.assign(new Error('registry publication returned HTTP 409'), { status: 409 });
  if (options.signer.type !== 'did:pkh') throw new Error('unexpected signer');
  signatures.push(await options.signer.signMessage('record bytes'));
  return {} as never;
}) as typeof publishLocationRecordV2;

const lazyKey = async () => {
  unseals += 1;
  return PRIVATE_KEY;
};

function input(overrides: Partial<AutoBootstrapLocationRecordInput> = {}): AutoBootstrapLocationRecordInput {
  return {
    prisma: store.prisma,
    userId: 'user-1',
    key: { id: 'key-1', address: ADDRESS, keyType: 'MANAGED' },
    privateKey: lazyKey,
    tinycloudHost: HOST,
    chainId: 1,
    authority,
    fetchImpl: fetchStub,
    publish: publishStub,
    ...overrides,
  };
}

function wirePublisher(): void {
  setTinyCloudBootstrapRegistryPublisherForTests((wired) => ensureAutoBootstrapLocationRecord({ ...wired, fetchImpl: fetchStub, publish: publishStub }));
}

function logEvents(name: string): Record<string, unknown>[] {
  return stdout.join('').split('\n').filter((line) => line.startsWith('{'))
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .filter((line) => line.event === name);
}

function bootstrapRow() {
  return store.rows.find((row) => row.keyId === 'key-1');
}

beforeEach(() => {
  savedEnv = Object.fromEntries(ENV_NAMES.map((name) => [name, process.env[name]]));
  for (const name of ENV_NAMES) delete process.env[name];
  HOST = trustedTinyCloudBootstrapHost();
  store = createFakeBootstrapStore({
    users: [{ id: 'user-1', autoSignEnabled: true }],
    keys: [{ id: 'key-1', userId: 'user-1', address: ADDRESS, keyType: 'MANAGED', archivedAt: null, sealedBlob: 'sealed', sealingContext: null }],
  });
  registryState = 'absent';
  publishBehaviour = 'ok';
  requests = [];
  published = [];
  signatures = [];
  unseals = 0;
  resetAutoPublishedRegistryCacheForTests();
  resetDefaultTinyCloudAccountCacheForTests();
  setTinyCloudBootstrapExecutorForTests(async () => undefined);
  setTinyCloudBootstrapProbeForTests(async () => undefined);
  stdout = [];
  const original = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((chunk: unknown) => {
    stdout.push(String(chunk));
    return true;
  }) as typeof process.stdout.write;
  restoreStdout = () => {
    process.stdout.write = original;
  };
});

afterEach(() => {
  restoreStdout();
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  setTinyCloudBootstrapRegistryPublisherForTests();
  setTinyCloudBootstrapExecutorForTests();
  setTinyCloudBootstrapProbeForTests();
  resetAutoPublishedRegistryCacheForTests();
});

describe('ensureAutoBootstrapLocationRecord', () => {
  test('publishes the create-only record for the six account spaces and the encryption node, signed by the key', async () => {
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'published' });
    expect(published).toHaveLength(1);
    const options = published[0]!;
    const node = { did: NODE_DID, url: HOST };
    expect(options.registryUrl).toBe(DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL);
    expect(options.subject).toBe(registryOwnerSubjectV1(ADDRESS));
    expect(options.memberships).toEqual(BOOTSTRAP_SPACE_NAMES.map((name) => ({
      space: `tinycloud:pkh:eip155:1:${ADDRESS}:${name}`, node, mode: 'read-write',
    })));
    expect(BOOTSTRAP_SPACE_NAMES).toEqual(['default', 'applications', 'account', 'secrets', 'public', 'agents']);
    expect(options.encryptionNode).toEqual(node);
    // The registry was read first, and the node's identity before anything was signed.
    expect(requests).toEqual([REGISTRY_KEY_URL, `${HOST}/info`, `${HOST}/.well-known/tinycloud/node-keys`]);
    expect(unseals).toBe(1);
    expect(await recoverMessageAddress({ message: 'record bytes', signature: signatures[0] as `0x${string}` })).toBe(ADDRESS);
    expect(logEvents('tinycloud_bootstrap_registry_published')).toHaveLength(1);
  });

  test('an owner who already has a record: present, the key never unsealed, nothing written, and cached', async () => {
    registryState = 'present';
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'present' });
    expect(unseals).toBe(0);
    expect(published).toHaveLength(0);
    expect(requests).toEqual([REGISTRY_KEY_URL]);
    // The next sign-in costs nothing.
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'present' });
    expect(requests).toHaveLength(1);
    // Unless the cache is bypassed.
    expect(await ensureAutoBootstrapLocationRecord(input({ bypassCache: true }))).toEqual({ status: 'present' });
    expect(requests).toHaveLength(2);
    expect(unseals).toBe(0);
  });

  test('after publishing, later calls are answered from the cache', async () => {
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'published' });
    const before = requests.length;
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'present' });
    expect(requests).toHaveLength(before);
    expect(published).toHaveLength(1);
  });

  test('concurrent calls for one key share one run', async () => {
    const results = await Promise.all([ensureAutoBootstrapLocationRecord(input()), ensureAutoBootstrapLocationRecord(input())]);
    expect(results).toEqual([{ status: 'published' }, { status: 'published' }]);
    expect(requests.filter((url) => url === REGISTRY_KEY_URL)).toHaveLength(1);
    expect(published).toHaveLength(1);
  });

  test.each([
    ['auto-sign off', () => store.users.set('user-1', { id: 'user-1', autoSignEnabled: false }), {}],
    ['the account setup page', () => {}, { authority: ownPageProvisionAuthority('account-setup') }],
    ['the owner\'s own node', () => {}, { ownNode: { fetch: fetchStub as never, nodeDid: NODE_DID } }],
    ['a third-party app', () => {}, { authority: originProvisionAuthority('https://evil.example') }],
    ['an external wallet', () => {}, { key: { id: 'key-1', address: ADDRESS, keyType: 'EXTERNAL' } }],
    ['another chain', () => {}, { chainId: 11155111 }],
    ['a host off the allowlist', () => {}, { tinycloudHost: 'https://node.evil.example' }],
    ['the kill switch', () => { process.env.TINYCLOUD_BOOTSTRAP_AUTO_REGISTRY = 'off'; }, {}],
    ['the sign-in bootstrap switch', () => { process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN = 'off'; }, {}],
  ] as const)('skips for %s, with no network and no unseal', async (_name, arrange, overrides) => {
    arrange();
    expect(await ensureAutoBootstrapLocationRecord(input(overrides as Partial<AutoBootstrapLocationRecordInput>))).toEqual({ status: 'skipped' });
    expect(requests).toEqual([]);
    expect(unseals).toBe(0);
  });

  test('skips an owner who chose their own node on the account setup page, and when that lookup fails', async () => {
    const withPlacement = (findFirst: () => Promise<unknown>) => ({ ...store.prisma, accountSetupRequest: { findFirst } }) as never;
    expect(await ensureAutoBootstrapLocationRecord(input({ prisma: withPlacement(async () => ({ placement: 'custom' })) }))).toEqual({ status: 'skipped' });
    expect(await ensureAutoBootstrapLocationRecord(input({ prisma: withPlacement(async () => { throw new Error('db down'); }) }))).toEqual({ status: 'skipped' });
    expect(requests).toEqual([]);
    expect(await ensureAutoBootstrapLocationRecord(input({ prisma: withPlacement(async () => ({ placement: 'tinycloud' })) }))).toEqual({ status: 'published' });
  });

  test('a record that appears between the read and the publication is left alone', async () => {
    publishBehaviour = 'race';
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'present' });
    expect(signatures).toHaveLength(0);
  });

  test('a run stopped just before the write is skipped and never fills the cache, even when a record raced in', async () => {
    publishBehaviour = 'race';
    // Two checks pass (before and after the unseal); the stop comes at the publication's own check.
    let checks = 0;
    const shouldContinue = () => ++checks <= 2;
    expect(await ensureAutoBootstrapLocationRecord(input({ shouldContinue }))).toEqual({ status: 'skipped' });
    expect(checks).toBe(3);
    expect(signatures).toHaveLength(0);
    // Nothing was cached: the next run reads the registry again.
    publishBehaviour = 'ok';
    const before = requests.filter((url) => url === REGISTRY_KEY_URL).length;
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'published' });
    expect(requests.filter((url) => url === REGISTRY_KEY_URL)).toHaveLength(before + 1);
  });

  test('a 409 from the registry is a logged failure, not a throw, and is not cached', async () => {
    publishBehaviour = 'conflict';
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'failed', errorCode: 'tinycloud_bootstrap_registry_conflict' });
    expect(logEvents('tinycloud_bootstrap_registry_publish_failed').map((line) => line.error_code)).toEqual(['tinycloud_bootstrap_registry_conflict']);
    publishBehaviour = 'ok';
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'published' });
  });

  test('a registry outage is a logged failure; the log carries no key, blob or payload', async () => {
    registryState = 'down';
    expect(await ensureAutoBootstrapLocationRecord(input())).toEqual({ status: 'failed', errorCode: 'tinycloud_bootstrap_registry_unavailable' });
    expect(unseals).toBe(0);
    const text = stdout.join('');
    expect(logEvents('tinycloud_bootstrap_registry_publish_failed').map((line) => line.error_code)).toEqual(['tinycloud_bootstrap_registry_unavailable']);
    expect(text).not.toContain(PRIVATE_KEY.slice(2));
    expect(text).not.toContain('sealed');
  });
});

describe('the bootstrap publishes the record', () => {
  function setUp(privateKey: AutoBootstrapLocationRecordInput['privateKey'] = PRIVATE_KEY) {
    return ensureTinyCloudBootstrap({
      prisma: store.prisma,
      userId: 'user-1',
      key: { id: 'key-1', address: ADDRESS, keyType: 'MANAGED' },
      privateKey,
      host: HOST,
      chainId: 1,
      authority,
    });
  }

  test('a test that replaced the executor and set no registry publisher reaches no registry', async () => {
    expect(await setUp()).toEqual({ status: 'complete' });
    expect(requests).toEqual([]);
    expect(published).toHaveLength(0);
  });

  test('a fresh auto-sign setup publishes the record after the row is complete', async () => {
    wirePublisher();
    expect(await setUp()).toEqual({ status: 'complete' });
    expect(bootstrapRow()?.status).toBe('complete');
    expect(published).toHaveLength(1);
    expect(published[0]!.memberships.map((membership) => membership.space.split(':').at(-1))).toEqual([...BOOTSTRAP_SPACE_NAMES]);
  });

  test('a registry outage keeps the setup complete', async () => {
    wirePublisher();
    registryState = 'down';
    expect(await setUp()).toEqual({ status: 'complete' });
    expect(bootstrapRow()?.status).toBe('complete');
    expect(logEvents('tinycloud_bootstrap_registry_publish_failed')).toHaveLength(1);
  });

  test('the account setup page\'s own run publishes nothing here (it publishes its approved text itself)', async () => {
    wirePublisher();
    const outcome = await ensureTinyCloudBootstrap({
      prisma: store.prisma,
      userId: 'user-1',
      key: { id: 'key-1', address: ADDRESS, keyType: 'MANAGED' },
      privateKey: PRIVATE_KEY,
      host: HOST,
      chainId: 1,
      authority: ownPageProvisionAuthority('account-setup'),
    });
    expect(outcome).toEqual({ status: 'complete' });
    expect(requests).toEqual([]);
    expect(published).toHaveLength(0);
  });

  test('an account already complete publishes in the background on sign-in, unsealing only after a 404, once per process', async () => {
    store.addRow({
      userId: 'user-1', keyId: 'key-1', address: ADDRESS, chainId: 1, tinycloudHost: HOST,
      bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION, status: 'complete', checkedAt: new Date(), authority: storedProvisionAuthority(authority),
    });
    const runs: Promise<AutoBootstrapLocationRecordResult>[] = [];
    setTinyCloudBootstrapRegistryPublisherForTests((wired) => {
      const run = ensureAutoBootstrapLocationRecord({ ...wired, fetchImpl: fetchStub, publish: publishStub });
      runs.push(run);
      return run;
    });

    // An owner with a record: the key is never unsealed.
    registryState = 'present';
    expect(await setUp(lazyKey)).toEqual({ status: 'complete' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(await Promise.all(runs)).toEqual([{ status: 'present' }]);
    expect(unseals).toBe(0);
    expect(published).toHaveLength(0);

    // The next sign-in is answered from the cache: no request.
    expect(await setUp(lazyKey)).toEqual({ status: 'complete' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(await Promise.all(runs)).toEqual([{ status: 'present' }, { status: 'present' }]);
    expect(requests).toEqual([REGISTRY_KEY_URL]);

    // An owner with no record: unsealed once, published.
    resetAutoPublishedRegistryCacheForTests();
    registryState = 'absent';
    expect(await setUp(lazyKey)).toEqual({ status: 'complete' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect((await Promise.all(runs)).at(-1)).toEqual({ status: 'published' });
    expect(unseals).toBe(1);
    expect(published).toHaveLength(1);
  });

  test('a background run cancelled before it starts publishes nothing', async () => {
    wirePublisher();
    const run = scheduleAutoBootstrapLocationRecord(input({ fetchImpl: undefined, publish: undefined }));
    cancelTinyCloudBootstrapBackgroundForTests();
    expect(await run).toEqual({ status: 'skipped' });
    expect(requests).toEqual([]);
    expect(unseals).toBe(0);
  });

  test('without a test publisher, background scheduling under bun test reaches no registry', async () => {
    expect(scheduleAutoBootstrapLocationRecord(input())).toBeNull();
  });

  test('the sweep\'s heal publishes the record', async () => {
    wirePublisher();
    store.addRow({
      userId: 'user-1', keyId: 'key-1', address: ADDRESS, chainId: 1, tinycloudHost: HOST,
      bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION, status: 'failed', failureCode: 'tinycloud_bootstrap_node_timeout',
      checkedAt: new Date(Date.now() - 60 * 60_000), authority: storedProvisionAuthority(authority),
    });
    const summary = await sweepTinyCloudBootstrapOnce({ prisma: store.prisma, resolveKey: async () => PRIVATE_KEY });
    expect(summary.healed).toBe(1);
    expect(bootstrapRow()?.status).toBe('complete');
    expect(published).toHaveLength(1);
  });

  test('the kill switch stops the bootstrap\'s publication', async () => {
    wirePublisher();
    process.env.TINYCLOUD_BOOTSTRAP_AUTO_REGISTRY = 'off';
    expect(await setUp()).toEqual({ status: 'complete' });
    expect(requests).toEqual([]);
    expect(published).toHaveLength(0);
  });
});

// OpenKey's default (TC-4593): a new account, or an account with Auto-Sign on that never chose its own node, gets its
// default spaces on TinyCloud hosting and its record with no screen, under OpenKey's own authority, whichever app the
// owner came from. Auto-Sign off, an owner's own node and a wallet key are never set up here.
describe('OpenKey\'s default TinyCloud account', () => {
  const defaultInput = (overrides: Partial<Parameters<typeof ensureDefaultTinyCloudAccount>[0]> = {}) => ({
    prisma: store.prisma,
    userId: 'user-1',
    key: { id: 'key-1', address: ADDRESS, keyType: 'MANAGED', isCanonicalTinyCloud: true },
    privateKey: lazyKey,
    ...overrides,
  });

  test('an auto-sign account is set up on TinyCloud hosting and its record published, under openkey-account', async () => {
    wirePublisher();
    expect(defaultTinyCloudAccountEnabled()).toBe(true);
    expect(await ensureDefaultTinyCloudAccount(defaultInput())).toEqual({ status: 'published' });
    expect(bootstrapRow()).toMatchObject({ status: 'complete', tinycloudHost: HOST, chainId: 1, authority: 'openkey-account' });
    expect(published).toHaveLength(1);
    expect(published[0]!.memberships.map((membership) => membership.space.split(':').at(-1))).toEqual([...BOOTSTRAP_SPACE_NAMES]);
    // Set up with a record: a later call publishes nothing more.
    expect((await ensureDefaultTinyCloudAccount(defaultInput())).status).toBe('present');
    expect(published).toHaveLength(1);
  });

  test('an account already set up with a record: present, nothing written, the key never unsealed for the record', async () => {
    wirePublisher();
    registryState = 'present';
    expect(await ensureDefaultTinyCloudAccount(defaultInput({ privateKey: PRIVATE_KEY }))).toEqual({ status: 'present' });
    expect(published).toHaveLength(0);
  });

  test('Auto-Sign off, a wallet key or an owner who chose their own node: nothing is set up or published', async () => {
    wirePublisher();
    store = createFakeBootstrapStore({
      users: [{ id: 'user-1', autoSignEnabled: false }],
      keys: [{ id: 'key-1', userId: 'user-1', address: ADDRESS, keyType: 'MANAGED', archivedAt: null, sealedBlob: 'sealed', sealingContext: null }],
    });
    expect(await ensureDefaultTinyCloudAccount(defaultInput())).toEqual({ status: 'skipped' });
    expect(await ensureDefaultTinyCloudAccount(defaultInput({ key: { id: 'key-1', address: ADDRESS, keyType: 'EXTERNAL', isCanonicalTinyCloud: true } }))).toEqual({ status: 'skipped' });
    store = createFakeBootstrapStore({
      users: [{ id: 'user-1', autoSignEnabled: true }],
      keys: [{ id: 'key-1', userId: 'user-1', address: ADDRESS, keyType: 'MANAGED', archivedAt: null, sealedBlob: 'sealed', sealingContext: null }],
    });
    const ownNode = { ...store.prisma, accountSetupRequest: { findFirst: async () => ({ placement: 'custom' }) } } as never;
    expect(await ensureDefaultTinyCloudAccount(defaultInput({ prisma: ownNode }))).toEqual({ status: 'skipped' });
    const lookupFails = { ...store.prisma, accountSetupRequest: { findFirst: async () => { throw new Error('db down'); } } } as never;
    expect(await ensureDefaultTinyCloudAccount(defaultInput({ prisma: lookupFails }))).toEqual({ status: 'skipped' });
    expect(store.rows).toEqual([]);
    expect(requests).toEqual([]);
    expect(published).toHaveLength(0);
    expect(unseals).toBe(0);
  });

  test('a managed key that is not the owner\'s canonical TinyCloud key is never set up, now or in the background', async () => {
    wirePublisher();
    const secondary = defaultInput({ key: { id: 'key-1', address: ADDRESS, keyType: 'MANAGED', isCanonicalTinyCloud: false } });
    expect(await ensureDefaultTinyCloudAccount(secondary)).toEqual({ status: 'skipped' });
    expect(scheduleDefaultTinyCloudAccount(secondary)).toBeNull();
    // Skipped, not tried: the canonical key is still free to run at once.
    const run = scheduleDefaultTinyCloudAccount(defaultInput());
    expect(run).not.toBeNull();
    expect(await run).toEqual({ status: 'published' });
    expect(published).toHaveLength(1);
  });

  test('a throw inside the run is a failed result with a safe code and a tinycloud_default_account_failed log', async () => {
    wirePublisher();
    const throwing = (error: unknown) =>
      ({ ...store.prisma, user: { findUnique: async () => { throw error; } } }) as never;

    const plain = await ensureDefaultTinyCloudAccount(defaultInput({ prisma: throwing(new Error('db down at 10.0.0.1')) }));
    expect(plain).toEqual({ status: 'failed', errorCode: 'tinycloud_default_account_failed' });
    // A TinyCloud code the log lists is kept; anything else (a database code, a made-up one) is not.
    const known = await ensureDefaultTinyCloudAccount(defaultInput({
      prisma: throwing(Object.assign(new Error('timeout'), { code: 'tinycloud_bootstrap_node_timeout' })),
    }));
    expect(known).toEqual({ status: 'failed', errorCode: 'tinycloud_bootstrap_node_timeout' });
    const unknown = await ensureDefaultTinyCloudAccount(defaultInput({ prisma: throwing({ code: 'tinycloud_owner@example.com' }) }));
    expect(unknown).toEqual({ status: 'failed', errorCode: 'tinycloud_default_account_failed' });
    const prismaCode = await ensureDefaultTinyCloudAccount(defaultInput({ prisma: throwing({ code: 'P2002' }) }));
    expect(prismaCode).toEqual({ status: 'failed', errorCode: 'tinycloud_default_account_failed' });

    const events = logEvents('tinycloud_default_account_failed');
    expect(events.map((event) => event.error_code)).toEqual([
      'tinycloud_default_account_failed', 'tinycloud_bootstrap_node_timeout',
      'tinycloud_default_account_failed', 'tinycloud_default_account_failed',
    ]);
    expect(events.every((event) => event.level === 'warn')).toBe(true);
    expect(logEvents('unlisted_event')).toEqual([]);
    expect(stdout.join('')).not.toContain('10.0.0.1');
    expect(stdout.join('')).not.toContain('example.com');
    expect(published).toHaveLength(0);
  });

  test('the kill switches and a test with no registry publisher run nothing', async () => {
    expect(defaultTinyCloudAccountEnabled()).toBe(false);
    expect(await ensureDefaultTinyCloudAccount(defaultInput())).toEqual({ status: 'skipped' });
    expect(scheduleDefaultTinyCloudAccount(defaultInput())).toBeNull();
    wirePublisher();
    for (const name of ['TINYCLOUD_BOOTSTRAP_AUTO_REGISTRY', 'TINYCLOUD_BOOTSTRAP_ON_SIGN']) {
      process.env[name] = 'off';
      expect(defaultTinyCloudAccountEnabled()).toBe(false);
      expect(await ensureDefaultTinyCloudAccount(defaultInput())).toEqual({ status: 'skipped' });
      delete process.env[name];
    }
    expect(store.rows).toEqual([]);
    expect(requests).toEqual([]);
  });

  test('turning the openkey-account approval off turns the default off before any key or database read', async () => {
    wirePublisher();
    const enabled = OWN_PAGE_APPROVAL_ENABLED as Record<string, boolean>;
    enabled['openkey-account'] = false;
    try {
      let reads = 0;
      const counting = { ...store.prisma, user: { findUnique: async () => { reads += 1; return { autoSignEnabled: true }; } } } as never;
      expect(defaultTinyCloudAccountEnabled()).toBe(false);
      expect(await ensureDefaultTinyCloudAccount(defaultInput({ prisma: counting }))).toEqual({ status: 'skipped' });
      expect(scheduleDefaultTinyCloudAccount(defaultInput({ prisma: counting }))).toBeNull();
      expect(reads).toBe(0);
      expect(unseals).toBe(0);
    } finally {
      enabled['openkey-account'] = true;
    }
    expect(store.rows).toEqual([]);
    expect(requests).toEqual([]);
  });

  test('a failed setup is a result, not a throw, and leaves the confirmation to the owner', async () => {
    wirePublisher();
    setTinyCloudBootstrapExecutorForTests(async () => { throw new Error('node down'); });
    const result = await ensureDefaultTinyCloudAccount(defaultInput());
    expect(result.status).toBe('failed');
    expect(published).toHaveLength(0);
  });

  test('in the background: one try per key at a time, none once the account is set up', async () => {
    wirePublisher();
    const run = scheduleDefaultTinyCloudAccount(defaultInput());
    expect(run).not.toBeNull();
    expect(scheduleDefaultTinyCloudAccount(defaultInput())).toBeNull();
    expect(await run).toEqual({ status: 'published' });
    resetAutoPublishedRegistryCacheForTests();
    expect(scheduleDefaultTinyCloudAccount(defaultInput())).toBeNull();
    expect(published).toHaveLength(1);
  });

  test('a background run cancelled before it starts sets nothing up', async () => {
    wirePublisher();
    const run = scheduleDefaultTinyCloudAccount(defaultInput());
    cancelTinyCloudBootstrapBackgroundForTests();
    expect(await run).toEqual({ status: 'skipped' });
    expect(store.rows).toEqual([]);
  });
});
