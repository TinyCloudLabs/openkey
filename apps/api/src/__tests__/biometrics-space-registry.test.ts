import { describe, expect, test } from 'bun:test';
import { KV, SQL } from '@tinycloud/bootstrap';
import { Wallet } from 'ethers';
import { BIOMETRICS_SPACE, BIOMETRICS_VOICEPRINT_TEMPLATE_PATH, type VoiceprintTemplateV1 } from '../services/biometrics-consent-link';
import {
  biometricsSpaceId,
  biometricsSpaceRegistryManifest,
  type SpaceRegistryNodeSession,
} from '../services/biometrics-space-registry';
import {
  createTinyCloudBiometricsSpaceWriter,
  createTinyCloudBiometricsTemplateStore,
  type BiometricsNodeSession,
} from '../services/biometrics-space-writer';

const TEST_PK = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_WALLET = new Wallet(TEST_PK);
const ADDRESS = TEST_WALLET.address;
const SPACE_ID = biometricsSpaceId({ chainId: 1, address: ADDRESS });
const RECORD_KEY = `spaces/${SPACE_ID}`;
const OWNER_DID = `did:pkh:eip155:1:${ADDRESS}`;
const NODE_URL = 'https://node.tinycloud.test';
const KEY_RECORD = { id: 'k1', userId: 'user-1', address: ADDRESS, sealedBlob: 'sealed', sealingContext: null };

function sampleTemplate(): VoiceprintTemplateV1 {
  return {
    schema: 'tinycloud.biometrics.voiceprint/v1',
    embedding_fp32_b64: Buffer.alloc(192 * 4, 7).toString('base64'),
    dim: 192,
    model_id: 'nemo-en-titanet-small',
    model_version: '1',
    channel_type: 'close_talk',
    enrolled_speech_secs: 15.2,
    calibration_version: 'cosine-clip-v1',
    consent_record_id: 'consent-1',
  };
}

/** An in-memory account registry space: KV with etags and if-none-match / if-match, and a recorded SQL index. */
function fakeRegistryNode(initial: Record<string, string> = {}) {
  const records = new Map<string, { body: string; etag: string }>();
  let version = 0;
  const set = (key: string, body: string) => records.set(key, { body, etag: `"v${++version}"` });
  for (const [key, body] of Object.entries(initial)) set(key, body);
  const calls: Array<{ op: string; key?: string; options?: unknown }> = [];
  const indexWrites: Array<{ sql: string; params: Array<string | null> }> = [];
  const hosts: string[] = [];
  const faults: { signIn?: Error; put?: (key: string) => { code: string } | undefined; sql?: Error; noEtag?: boolean } = {};
  const chainIds: number[] = [];
  let signIns = 0;

  const node: SpaceRegistryNodeSession = {
    async signIn() {
      signIns += 1;
      if (faults.signIn) throw faults.signIn;
    },
    kv: {
      async get(key, options) {
        calls.push({ op: 'get', key, options });
        const record = records.get(key);
        if (!record) return { ok: false, error: { code: 'KV_NOT_FOUND' } };
        return { ok: true, data: { data: record.body, headers: faults.noEtag ? {} : { etag: record.etag } } };
      },
      async put(key, value, options) {
        calls.push({ op: 'put', key, options });
        const fault = faults.put?.(key);
        if (fault) return { ok: false, error: fault };
        const existing = records.get(key);
        if (options.ifNoneMatch === '*' && existing) return { ok: false, error: { code: 'KV_PRECONDITION_FAILED' } };
        if (options.ifMatch !== undefined && existing?.etag !== options.ifMatch) {
          return { ok: false, error: { code: 'KV_PRECONDITION_FAILED' } };
        }
        set(key, value);
        return { ok: true };
      },
    },
    sql: {
      db(name) {
        return {
          async execute(sql, params) {
            calls.push({ op: 'sql', key: name });
            if (faults.sql) return { ok: false, error: { code: 'SQL_ERROR', message: faults.sql.message } };
            indexWrites.push({ sql, params });
            return { ok: true };
          },
        };
      },
    },
  };

  return {
    node,
    records,
    calls,
    indexWrites,
    hosts,
    chainIds,
    faults,
    set,
    signIns: () => signIns,
    record: () => {
      const body = records.get(RECORD_KEY)?.body;
      return body === undefined ? undefined : JSON.parse(body) as Record<string, unknown>;
    },
    createNode: ({ host, privateKey, chainId, manifest }: { host: string; privateKey: string; chainId: number; manifest: { space?: string } }) => {
      hosts.push(host);
      chainIds.push(chainId);
      expect(privateKey).toBe(TEST_PK.slice(2));
      expect(manifest.space).toBe('account');
      return node;
    },
  };
}

function fakeBiometricsNode(deleteResult: { ok: boolean; error?: { code?: string } } = { ok: true }): BiometricsNodeSession {
  return {
    async signIn() {},
    async ensureEncryptionNetwork() {},
    kv: { async delete() { return deleteResult; } },
    vault: { async put() { return { ok: true }; } },
    namedKeys: () => ({
      async describeKey() { return { state: 'active', keyVersion: 1 }; },
      async createKey() { return { state: 'active', keyVersion: 1 }; },
    }),
  };
}

function writer(registry: ReturnType<typeof fakeRegistryNode>, now = new Date('2026-12-09T10:00:00.000Z')) {
  return createTinyCloudBiometricsSpaceWriter({
    nodeUrl: NODE_URL,
    now: () => now,
    unsealKey: async () => TEST_PK,
    createNode: () => fakeBiometricsNode(),
    createRegistryNode: registry.createNode,
  });
}

/** A template write, then (as the consent-link service does once its lock is released) the registry step. */
async function enroll(registry: ReturnType<typeof fakeRegistryNode>, now?: Date, ownerDid = OWNER_DID) {
  const spaceWriter = writer(registry, now);
  await spaceWriter.provisionAndStoreTemplate({
    userId: 'user-1',
    ownerDid,
    space: BIOMETRICS_SPACE,
    path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
    template: sampleTemplate(),
    keyRecord: KEY_RECORD,
    storageHost: null,
  });
  await spaceWriter.registerSpace!({ ownerDid, keyRecord: KEY_RECORD, storageHost: null });
}

function store(registry: ReturnType<typeof fakeRegistryNode>, deleteResult?: { ok: boolean; error?: { code?: string } }) {
  return createTinyCloudBiometricsTemplateStore({
    nodeUrl: NODE_URL,
    now: () => new Date('2026-12-10T10:00:00.000Z'),
    unsealKey: async () => TEST_PK,
    createNode: () => fakeBiometricsNode(deleteResult),
    readNodeInfo: async () => ({ nodeDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', namedKeys: true }),
    destroyKey: async () => 'destroyed',
    createRegistryNode: registry.createNode,
  });
}

/** The `spaces` index row from an `INSERT OR REPLACE` write, keyed by column. */
function indexRow(write: { sql: string; params: Array<string | null> }) {
  expect(write.sql).toStartWith('INSERT OR REPLACE INTO spaces (space_id, name, owner_did, type, permissions_json, status, registered_at, updated_at, expires_at)');
  const [spaceId, name, ownerDid, type, permissionsJson, status, registeredAt, updatedAt, expiresAt] = write.params;
  return { spaceId, name, ownerDid, type, permissionsJson, status, registeredAt, updatedAt, expiresAt };
}

describe('biometrics space registry manifest', () => {
  test('grants kv get/put on the one spaces/<biometrics spaceId> record and sql write on account, nothing else', () => {
    const manifest = biometricsSpaceRegistryManifest({ chainId: 1, address: ADDRESS });
    expect(SPACE_ID).toBe(`tinycloud:pkh:eip155:1:${ADDRESS}:biometrics`);
    expect(manifest.space).toBe('account');
    expect(manifest.defaults).toBe(false);
    expect(manifest.includePublicSpace).toBe(false);
    expect(manifest.permissions).toEqual([
      { service: 'tinycloud.kv', path: RECORD_KEY, actions: [KV.GET, KV.PUT] },
      { service: 'tinycloud.sql', path: 'account', actions: [SQL.WRITE] },
    ]);
  });
});

describe('enrollment registers the :biometrics space', () => {
  test('registers once, create-only, as an owned active record, and writes its index row', async () => {
    const registry = fakeRegistryNode();
    await enroll(registry);

    expect(registry.hosts).toEqual([NODE_URL]);
    expect(registry.record()).toEqual({
      space_id: SPACE_ID,
      name: 'biometrics',
      owner_did: OWNER_DID,
      type: 'owned',
      permissions: ['*'],
      status: 'active',
      registered_at: '2026-12-09T10:00:00.000Z',
      updated_at: '2026-12-09T10:00:00.000Z',
      host: NODE_URL,
    });
    const puts = registry.calls.filter((call) => call.op === 'put');
    expect(puts).toEqual([{ op: 'put', key: RECORD_KEY, options: { prefix: '', ifNoneMatch: '*' } }]);
    expect(registry.indexWrites).toHaveLength(1);
    expect(indexRow(registry.indexWrites[0]!)).toEqual({
      spaceId: SPACE_ID,
      name: 'biometrics',
      ownerDid: OWNER_DID,
      type: 'owned',
      permissionsJson: '["*"]',
      status: 'active',
      registeredAt: '2026-12-09T10:00:00.000Z',
      updatedAt: '2026-12-09T10:00:00.000Z',
      expiresAt: null,
    });
  });

  test('a second enroll preserves the existing record (no overwrite) and only refreshes the index', async () => {
    const registry = fakeRegistryNode();
    await enroll(registry);
    // The owner renamed the space in between.
    registry.set(RECORD_KEY, JSON.stringify({ ...registry.record(), name: 'My voice' }));
    const before = registry.records.get(RECORD_KEY);

    await enroll(registry, new Date('2026-12-11T10:00:00.000Z'));

    expect(registry.records.get(RECORD_KEY)).toEqual(before!);
    expect(registry.calls.filter((call) => call.op === 'put')).toHaveLength(1);
    expect(registry.indexWrites).toHaveLength(2);
    expect(indexRow(registry.indexWrites[1]!)).toMatchObject({ name: 'My voice', status: 'active', registeredAt: '2026-12-09T10:00:00.000Z' });
  });

  test('a lost create race keeps the concurrently written record', async () => {
    const registry = fakeRegistryNode();
    const concurrent = JSON.stringify({ space_id: SPACE_ID, name: 'written concurrently', owner_did: OWNER_DID, type: 'owned', permissions: ['*'], status: 'active' });
    registry.faults.put = (key) => {
      registry.faults.put = undefined;
      registry.set(key, concurrent);
      return { code: 'KV_PRECONDITION_FAILED' };
    };

    await enroll(registry);

    expect(registry.records.get(RECORD_KEY)?.body).toBe(concurrent);
    expect(registry.calls.filter((call) => call.op === 'put')).toHaveLength(1);
    expect(registry.calls.filter((call) => call.op === 'get')).toHaveLength(2);
    expect(indexRow(registry.indexWrites[0]!).name).toBe('written concurrently');
  });

  test('re-enrolling after a purge reactivates a deleted record, conditionally and keeping its other fields', async () => {
    const registry = fakeRegistryNode();
    await enroll(registry);
    await store(registry).deleteTemplate(KEY_RECORD, null);
    expect(registry.record()?.status).toBe('deleted');

    await enroll(registry, new Date('2026-12-12T10:00:00.000Z'));

    expect(registry.record()).toMatchObject({ status: 'active', registered_at: '2026-12-09T10:00:00.000Z', updated_at: '2026-12-12T10:00:00.000Z' });
    const reactivation = registry.calls.filter((call) => call.op === 'put').at(-1)!;
    expect(reactivation.options).toEqual({ prefix: '', ifMatch: expect.stringMatching(/^"v\d+"$/) });
    expect(indexRow(registry.indexWrites.at(-1)!).status).toBe('active');
  });

  test('does not change a record with another status (for example archived)', async () => {
    const archived = JSON.stringify({ space_id: SPACE_ID, name: 'biometrics', owner_did: OWNER_DID, type: 'owned', permissions: ['*'], status: 'archived' });
    const registry = fakeRegistryNode({ [RECORD_KEY]: archived });
    await enroll(registry);
    expect(registry.records.get(RECORD_KEY)?.body).toBe(archived);
    expect(registry.calls.filter((call) => call.op === 'put')).toHaveLength(0);
  });

  test.each([
    ['sign-in', (registry: ReturnType<typeof fakeRegistryNode>) => { registry.faults.signIn = new Error('node down'); }],
    ['kv put', (registry: ReturnType<typeof fakeRegistryNode>) => { registry.faults.put = () => ({ code: 'KV_WRITE_FAILED' }); }],
    ['index write', (registry: ReturnType<typeof fakeRegistryNode>) => { registry.faults.sql = new Error('sql down'); }],
  ])('a registry %s failure does not fail the enrollment, and the next enroll retries', async (_name, breakIt) => {
    const registry = fakeRegistryNode();
    breakIt(registry);
    await enroll(registry);

    registry.faults.signIn = undefined;
    registry.faults.put = undefined;
    registry.faults.sql = undefined;
    await enroll(registry);
    expect(registry.record()?.status).toBe('active');
    expect(indexRow(registry.indexWrites.at(-1)!).status).toBe('active');
  });

  test('a registry step that hangs is cut off and the enrollment still succeeds', async () => {
    const registry = fakeRegistryNode();
    registry.node.signIn = () => new Promise(() => undefined);
    await createTinyCloudBiometricsSpaceWriter({
      nodeUrl: NODE_URL,
      unsealKey: async () => TEST_PK,
      createNode: () => fakeBiometricsNode(),
      createRegistryNode: registry.createNode,
      registryTimeoutMs: 5,
    }).registerSpace!({ ownerDid: OWNER_DID, keyRecord: KEY_RECORD, storageHost: null });
    expect(registry.records.size).toBe(0);
  });

  test('uses a separately given registry host when there is one', async () => {
    const registry = fakeRegistryNode();
    await createTinyCloudBiometricsSpaceWriter({
      nodeUrl: NODE_URL,
      registryNodeUrl: 'https://account-host.test',
      unsealKey: async () => TEST_PK,
      createNode: () => fakeBiometricsNode(),
      createRegistryNode: registry.createNode,
    }).registerSpace!({ ownerDid: OWNER_DID, keyRecord: KEY_RECORD, storageHost: null });
    expect(registry.hosts).toEqual(['https://account-host.test']);
  });

  test('the template write itself never opens a registry session (the caller registers after its lock)', async () => {
    const registry = fakeRegistryNode();
    await writer(registry).provisionAndStoreTemplate({
      userId: 'user-1',
      ownerDid: OWNER_DID,
      space: BIOMETRICS_SPACE,
      path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
      template: sampleTemplate(),
      keyRecord: KEY_RECORD,
      storageHost: null,
    });
    expect(registry.hosts).toHaveLength(0);
  });

  test('takes the chain of the space id and owner DID from the owner DID', async () => {
    const registry = fakeRegistryNode();
    const ownerDid = `did:pkh:eip155:10:${ADDRESS}`;
    await enroll(registry, undefined, ownerDid);
    const spaceId = biometricsSpaceId({ chainId: 10, address: ADDRESS });
    expect(spaceId).toBe(`tinycloud:pkh:eip155:10:${ADDRESS}:biometrics`);
    expect(registry.chainIds).toEqual([10]);
    expect(JSON.parse(registry.records.get(`spaces/${spaceId}`)!.body)).toMatchObject({ space_id: spaceId, owner_did: ownerDid });
    expect(registry.records.has(RECORD_KEY)).toBe(false);
  });

  test('refuses an owner DID that is not the managed key\'s account, without a registry session', async () => {
    const registry = fakeRegistryNode();
    const other = Wallet.createRandom().address;
    await enroll(registry, undefined, `did:pkh:eip155:1:${other}`);
    expect(registry.hosts).toHaveLength(0);
    await enroll(registry, undefined, 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK');
    expect(registry.hosts).toHaveLength(0);
  });

  test('without a record version from the node, a deleted record is not reactivated (no unconditional write)', async () => {
    const deleted = JSON.stringify({ space_id: SPACE_ID, name: 'biometrics', owner_did: OWNER_DID, type: 'owned', permissions: ['*'], status: 'deleted' });
    const registry = fakeRegistryNode({ [RECORD_KEY]: deleted });
    registry.faults.noEtag = true;
    await enroll(registry);
    expect(registry.records.get(RECORD_KEY)?.body).toBe(deleted);
    expect(registry.calls.filter((call) => call.op === 'put')).toHaveLength(0);
  });

  test('a failed template write does not touch the registry', async () => {
    const registry = fakeRegistryNode();
    const failing = createTinyCloudBiometricsSpaceWriter({
      nodeUrl: NODE_URL,
      unsealKey: async () => TEST_PK,
      createNode: () => ({ ...fakeBiometricsNode(), vault: { async unlock() {}, async put() { return { ok: false, error: { message: 'down' } }; } } }),
      createRegistryNode: registry.createNode,
    });
    await expect(failing.provisionAndStoreTemplate({
      userId: 'user-1',
      ownerDid: OWNER_DID,
      space: BIOMETRICS_SPACE,
      path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
      template: sampleTemplate(),
      keyRecord: KEY_RECORD,
      storageHost: null,
    })).rejects.toThrow('biometrics vault put failed');
    expect(registry.hosts).toHaveLength(0);
  });
});

describe('template purge marks the :biometrics space deleted', () => {
  test('marks the record deleted (kept, not removed), conditionally, and updates the index row', async () => {
    const registry = fakeRegistryNode();
    await enroll(registry);

    expect(await store(registry).deleteTemplate(KEY_RECORD, null)).toBe('deleted');

    expect(registry.record()).toEqual({
      space_id: SPACE_ID,
      name: 'biometrics',
      owner_did: OWNER_DID,
      type: 'owned',
      permissions: ['*'],
      status: 'deleted',
      registered_at: '2026-12-09T10:00:00.000Z',
      updated_at: '2026-12-10T10:00:00.000Z',
      host: NODE_URL,
    });
    expect(registry.calls.filter((call) => call.op === 'put').at(-1)!.options).toEqual({ prefix: '', ifMatch: expect.any(String) });
    expect(indexRow(registry.indexWrites.at(-1)!)).toMatchObject({ spaceId: SPACE_ID, status: 'deleted', updatedAt: '2026-12-10T10:00:00.000Z' });
  });

  test('an already absent template still marks an existing record deleted; a missing record stays missing', async () => {
    const registered = fakeRegistryNode();
    await enroll(registered);
    expect(await store(registered, { ok: false, error: { code: 'KV_NOT_FOUND' } }).deleteTemplate(KEY_RECORD, null)).toBe('absent');
    expect(registered.record()?.status).toBe('deleted');

    const unregistered = fakeRegistryNode();
    expect(await store(unregistered).deleteTemplate(KEY_RECORD, null)).toBe('deleted');
    expect(unregistered.records.size).toBe(0);
    expect(unregistered.calls.filter((call) => call.op === 'put' || call.op === 'sql')).toHaveLength(0);
  });

  test('a registry failure does not block the erasure', async () => {
    const registry = fakeRegistryNode();
    await enroll(registry);
    registry.faults.put = () => ({ code: 'KV_WRITE_FAILED' });
    expect(await store(registry).deleteTemplate(KEY_RECORD, null)).toBe('deleted');
    expect(registry.record()?.status).toBe('active');

    registry.faults.put = undefined;
    registry.faults.signIn = new Error('node down');
    expect(await store(registry).deleteTemplate(KEY_RECORD, null)).toBe('deleted');
  });

  test('without a record version from the node, the record is left as it is and the erasure still succeeds', async () => {
    const registry = fakeRegistryNode();
    await enroll(registry);
    const before = registry.records.get(RECORD_KEY);
    registry.faults.noEtag = true;
    expect(await store(registry).deleteTemplate(KEY_RECORD, null)).toBe('deleted');
    expect(registry.records.get(RECORD_KEY)).toEqual(before!);
    expect(registry.calls.filter((call) => call.op === 'put')).toHaveLength(1);
  });

  test('a failed template delete does not touch the registry', async () => {
    const registry = fakeRegistryNode();
    await expect(store(registry, { ok: false, error: { code: 'NETWORK_ERROR' } }).deleteTemplate(KEY_RECORD, null)).rejects.toThrow('biometrics vault delete failed');
    expect(registry.signIns()).toBe(0);
  });
});
