// TC-4649: where the voiceprint template lives. The owner's own node (from OpenKey's account setup records), the
// storage choices (offered only when the owner chose a node that is not TinyCloud's), the server-side check of a
// chosen host, and the per-call node of the writer and template store.
import { describe, expect, test } from 'bun:test';
import { Wallet } from 'ethers';
import { BIOMETRICS_SPACE, BIOMETRICS_VOICEPRINT_TEMPLATE_PATH, validateEnrollment, ConsentLinkError } from '../services/biometrics-consent-link';
import {
  createTinyCloudBiometricsSpaceWriter,
  createTinyCloudBiometricsTemplateStore,
  ensureBiometricsSpace,
  ownStorageNodeOrNone,
  type BiometricsNodeSession,
  type CreateBiometricsNode,
} from '../services/biometrics-space-writer';
import {
  isTinyCloudStorageHost,
  lastTemplateHost,
  ownerChosenStorageNode,
  resolveStorageHost,
  storageOptionsFor,
  storedTemplateHost,
  type UserNodeRunner,
} from '../services/biometrics-storage-host';

const TEST_PK = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const ADDRESS = new Wallet(TEST_PK).address;
const OWNER_DID = `did:pkh:eip155:1:${ADDRESS}`;
const NODE_URL = 'https://node.tinycloud.xyz';
const OWN_NODE = 'https://node.example.org';
const NODE_DID = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
const OWN_NODE_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const KEY_RECORD = { id: 'k1', userId: 'user-1', address: ADDRESS, sealedBlob: 'sealed', sealingContext: null };
const activeKey = () => ({
  async describeKey() { return { state: 'active', keyVersion: 1 }; },
  async createKey() { return { state: 'active', keyVersion: 1 }; },
});

/** An `accountSetupRequest` table holding `latest` as the key's most recently approved setup (or failing). */
function setupRequests(latest: { placement: string; nodeUrl: string } | null | Error) {
  const queries: unknown[] = [];
  return {
    queries,
    database: {
      accountSetupRequest: {
        async findFirst(query: unknown) {
          queries.push(query);
          if (latest instanceof Error) throw latest;
          return latest;
        },
      },
    } as never,
  };
}

describe('the owner\'s own node', () => {
  test('the node of the key\'s latest approved account setup, when the owner chose their own node', async () => {
    const own = setupRequests({ placement: 'custom', nodeUrl: `${OWN_NODE}/` });
    expect(await ownerChosenStorageNode(own.database, KEY_RECORD)).toBe(OWN_NODE);
    expect(own.queries).toEqual([{
      where: { keyId: 'k1', userId: 'user-1', consumedAt: { not: null } },
      orderBy: { consumedAt: 'desc' },
      select: { placement: true, nodeUrl: true },
    }]);
  });

  test('none for TinyCloud hosting, no approved setup, a key with no account, or a node that is not a public https name', async () => {
    expect(await ownerChosenStorageNode(setupRequests({ placement: 'tinycloud', nodeUrl: OWN_NODE }).database, KEY_RECORD)).toBeNull();
    expect(await ownerChosenStorageNode(setupRequests(null).database, KEY_RECORD)).toBeNull();
    const orphan = setupRequests({ placement: 'custom', nodeUrl: OWN_NODE });
    expect(await ownerChosenStorageNode(orphan.database, { ...KEY_RECORD, userId: null })).toBeNull();
    expect(orphan.queries).toEqual([]);
    for (const nodeUrl of ['http://node.example.org', 'https://node.example.org:8443', 'https://10.0.0.8', 'https://localhost', 'https://node.example.org/x']) {
      expect(await ownerChosenStorageNode(setupRequests({ placement: 'custom', nodeUrl }).database, KEY_RECORD)).toBeNull();
    }
  });

  test('a failed lookup offers TinyCloud\'s node alone', async () => {
    expect(await ownStorageNodeOrNone(setupRequests(new Error('db down')).database, KEY_RECORD)).toBeNull();
  });
});

describe('the storage choices', () => {
  test('no own node, or one of TinyCloud\'s: TinyCloud\'s node and no choice', () => {
    const only = { defaultHost: NODE_URL, hosts: [{ host: NODE_URL, hostname: 'node.tinycloud.xyz', tinycloud: true }], choose: false };
    expect(storageOptionsFor(null, NODE_URL)).toEqual(only);
    for (const ownNode of [NODE_URL, 'https://tee.node.tinycloud.xyz', 'https://NODE.tinycloud.xyz/']) {
      expect(storageOptionsFor(ownNode, NODE_URL)).toEqual(only);
    }
  });

  test('an own node that is not TinyCloud\'s: a choice, TinyCloud first', () => {
    const options = storageOptionsFor(OWN_NODE, NODE_URL);
    expect(options.choose).toBe(true);
    expect(options.hosts).toEqual([
      { host: NODE_URL, hostname: 'node.tinycloud.xyz', tinycloud: true },
      { host: OWN_NODE, hostname: 'node.example.org', tinycloud: false },
    ]);
  });

  test('a node a node session would refuse is never offered', () => {
    for (const ownNode of [
      'http://node.example.org', 'http://localhost:8000', 'https://127.0.0.1', 'https://10.0.0.8', 'https://[::1]',
      'https://169.254.169.254', 'https://node.example.org/path', 'https://node.example.org:8443', 'not a url',
    ]) {
      expect(storageOptionsFor(ownNode, NODE_URL)).toMatchObject({ choose: false, hosts: [{ host: NODE_URL }] });
    }
  });

  test('a configured node that is not one of TinyCloud\'s names still counts as TinyCloud', () => {
    expect(isTinyCloudStorageHost('https://node.tinycloud.test', 'https://node.tinycloud.test')).toBe(true);
    expect(isTinyCloudStorageHost(null, NODE_URL)).toBe(true);
    expect(isTinyCloudStorageHost(OWN_NODE, NODE_URL)).toBe(false);
  });

  test('the writer offers TinyCloud\'s node and the owner\'s own node, with no node call', async () => {
    let sessions = 0;
    const spaceWriter = createTinyCloudBiometricsSpaceWriter({
      nodeUrl: NODE_URL,
      unsealKey: async () => { throw new Error('not used'); },
      createNode: () => { sessions += 1; throw new Error('not used'); },
      createRegistryNode: () => { sessions += 1; throw new Error('not used'); },
    });
    expect(await spaceWriter.storageOptions!({ ownNode: null })).toMatchObject({ choose: false, hosts: [{ host: NODE_URL, tinycloud: true }] });
    expect(await spaceWriter.storageOptions!({ ownNode: OWN_NODE })).toMatchObject({ choose: true });
    expect(sessions).toBe(0);
  });
});

describe('the chosen host, checked server-side', () => {
  const options = storageOptionsFor(OWN_NODE, NODE_URL);

  test('only an offered host is accepted', () => {
    expect(resolveStorageHost({ requested: null, storedHost: undefined, options })).toEqual({ ok: true, host: null });
    expect(resolveStorageHost({ requested: OWN_NODE, storedHost: undefined, options })).toEqual({ ok: true, host: OWN_NODE });
    expect(resolveStorageHost({ requested: `${OWN_NODE}/`, storedHost: undefined, options })).toEqual({ ok: true, host: OWN_NODE });
    expect(resolveStorageHost({ requested: NODE_URL, storedHost: undefined, options })).toEqual({ ok: true, host: null });
    for (const requested of ['https://attacker.example', 'http://node.example.org', 'https://node.example.org/x', 'https://10.0.0.1']) {
      expect(resolveStorageHost({ requested, storedHost: undefined, options }))
        .toEqual({ ok: false, status: 400, code: 'storage_host_not_offered' });
    }
  });

  test('a stored template keeps its node', () => {
    expect(resolveStorageHost({ requested: null, storedHost: OWN_NODE, options })).toEqual({ ok: true, host: OWN_NODE });
    expect(resolveStorageHost({ requested: OWN_NODE, storedHost: OWN_NODE, options })).toEqual({ ok: true, host: OWN_NODE });
    expect(resolveStorageHost({ requested: NODE_URL, storedHost: null, options })).toEqual({ ok: true, host: null });
    expect(resolveStorageHost({ requested: NODE_URL, storedHost: OWN_NODE, options }))
      .toEqual({ ok: false, status: 409, code: 'storage_host_fixed' });
    expect(resolveStorageHost({ requested: OWN_NODE, storedHost: null, options }))
      .toEqual({ ok: false, status: 409, code: 'storage_host_fixed' });
  });

  test('the enrollment body takes an optional storageHost string', () => {
    const template = {
      schema: 'tinycloud.biometrics.voiceprint/v1',
      embedding_fp32_b64: Buffer.from(new Float32Array(64).map((_, i) => Math.sin(i + 1)).buffer).toString('base64'),
      dim: 64, model_id: 'm', model_version: '1', channel_type: 'close_talk', enrolled_speech_secs: 12,
    };
    expect(validateEnrollment({ template }).storageHost).toBeNull();
    expect(validateEnrollment({ template, storageHost: OWN_NODE }).storageHost).toBe(OWN_NODE);
    expect(validateEnrollment({ template, storageHost: null }).storageHost).toBeNull();
    for (const storageHost of [42, '', ['x'], 'h'.repeat(2049)]) {
      expect(() => validateEnrollment({ template, storageHost })).toThrow(ConsentLinkError);
    }
    expect(() => validateEnrollment({ storageHost: OWN_NODE })).toThrow(ConsentLinkError);
  });

  test('the ledger names the node of the stored template', () => {
    const row = (eventType: string, storageHost: string | null = null) => ({ eventType, storageHost });
    expect(storedTemplateHost([row('release_granted')])).toBeUndefined();
    expect(storedTemplateHost([row('template_stored', OWN_NODE)])).toBe(OWN_NODE);
    expect(storedTemplateHost([row('template_stored', OWN_NODE), row('template_purged')])).toBeUndefined();
    expect(storedTemplateHost([row('template_stored', OWN_NODE), row('template_purged'), row('template_stored')])).toBeNull();
    // A write that did not complete, once erased, leaves no template stored.
    expect(storedTemplateHost([row('template_stored', OWN_NODE), row('template_store_failed', OWN_NODE)])).toBeUndefined();
    expect(storedTemplateHost([row('template_stored', OWN_NODE), row('template_store_failed', OWN_NODE), row('template_stored')])).toBeNull();
    expect(lastTemplateHost([row('template_stored', OWN_NODE), row('consent_withdrawn')])).toBe(OWN_NODE);
  });
});

describe('the writer and template store use the template\'s node', () => {
  function harness(options: { deleteResult?: { ok: boolean; error?: { code?: string } }; refuse?: boolean } = {}) {
    const sessions: Array<{ host: string; userNode: boolean }> = [];
    const runs: string[] = [];
    const destroyed: string[] = [];
    const runUserNode: UserNodeRunner = async (host, fn) => {
      runs.push(host);
      if (options.refuse) throw new TypeError('private_address');
      // The vetted origin, as a node egress session would hand it over.
      return await fn(new URL(host).origin);
    };
    const createNode: CreateBiometricsNode = ({ host, userNode }) => {
      sessions.push({ host, userNode: userNode === true });
      const session: BiometricsNodeSession = {
        async signIn() {},
        async ensureEncryptionNetwork() {},
        kv: { async delete() { return options.deleteResult ?? { ok: true }; } },
        vault: {
          async put() { return { ok: true }; },
          async get() { return { ok: true, data: { value: { schema: 'tinycloud.biometrics.voiceprint/v1', dim: 4 } } }; },
        },
        namedKeys: activeKey,
      };
      return session;
    };
    const deps = {
      nodeUrl: NODE_URL,
      unsealKey: async () => TEST_PK,
      createNode,
      readNodeInfo: async (host: string) => ({ nodeDid: host === NODE_URL ? NODE_DID : OWN_NODE_DID, namedKeys: true }),
      destroyKey: async (access: { host: string }) => { destroyed.push(access.host); return 'destroyed' as const; },
      runUserNode,
      // The registry step is not under test here.
      registryTimeoutMs: 1,
      createRegistryNode: () => { throw new Error('no registry'); },
    };
    return { sessions, runs, destroyed, writer: createTinyCloudBiometricsSpaceWriter(deps), store: createTinyCloudBiometricsTemplateStore(deps) };
  }

  const template = () => ({
    schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: 'AAAA', dim: 1, model_id: 'm', model_version: '1',
    channel_type: 'close_talk', enrolled_speech_secs: 12, consent_record_id: 'c',
  });
  const write = (writer: ReturnType<typeof harness>['writer'], storageHost: string | null) => writer.provisionAndStoreTemplate({
    userId: 'user-1', ownerDid: OWNER_DID, space: BIOMETRICS_SPACE, path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
    template: template(), keyRecord: KEY_RECORD, storageHost,
  });

  test('TinyCloud\'s node directly; the owner\'s node only inside a node session for it', async () => {
    const tinycloud = harness();
    await write(tinycloud.writer, null);
    expect(await tinycloud.store.readTemplate(KEY_RECORD, null)).not.toBeNull();
    expect(await tinycloud.store.deleteTemplate(KEY_RECORD, null)).toBe('deleted');
    expect(tinycloud.runs).toEqual([]);
    expect(tinycloud.sessions).toEqual(Array.from({ length: 3 }, () => ({ host: NODE_URL, userNode: false })));
    expect(tinycloud.destroyed).toEqual([NODE_URL]);

    const own = harness();
    await write(own.writer, OWN_NODE);
    expect(await own.store.readTemplate(KEY_RECORD, OWN_NODE)).not.toBeNull();
    expect(await own.store.deleteTemplate(KEY_RECORD, OWN_NODE)).toBe('deleted');
    // Write, read, and for the delete the node's identity and then the session.
    expect(own.runs).toEqual([OWN_NODE, OWN_NODE, OWN_NODE, OWN_NODE]);
    expect(own.sessions).toEqual(Array.from({ length: 3 }, () => ({ host: OWN_NODE, userNode: true })));
    expect(own.destroyed).toEqual([OWN_NODE]);
  });

  test('a recorded TinyCloud name goes to the configured node, not through a node session', async () => {
    const h = harness();
    expect(await h.store.deleteTemplate(KEY_RECORD, 'https://tee.node.tinycloud.xyz')).toBe('deleted');
    expect(h.runs).toEqual([]);
    expect(h.sessions).toEqual([{ host: NODE_URL, userNode: false }]);
  });

  test('a refused or failing owner node fails the write, read and delete (nothing is reported as deleted)', async () => {
    const refused = harness({ refuse: true });
    await expect(write(refused.writer, OWN_NODE)).rejects.toThrow('private_address');
    await expect(refused.store.readTemplate(KEY_RECORD, OWN_NODE)).rejects.toThrow('private_address');
    await expect(refused.store.deleteTemplate(KEY_RECORD, OWN_NODE)).rejects.toThrow('private_address');
    expect(refused.sessions).toEqual([]);

    const failing = harness({ deleteResult: { ok: false, error: { code: 'KV_FORBIDDEN' } } });
    await expect(failing.store.deleteTemplate(KEY_RECORD, OWN_NODE)).rejects.toThrow('biometrics vault delete failed');
    const absent = harness({ deleteResult: { ok: false, error: { code: 'KV_NOT_FOUND' } } });
    expect(await absent.store.deleteTemplate(KEY_RECORD, OWN_NODE)).toBe('absent');
  });
});

describe('ensureBiometricsSpace', () => {
  function setup(options: { ownNode?: string | null; ledger?: Array<{ eventType: string; storageHost: string | null }>; key?: boolean } = {}) {
    const calls: string[] = [];
    const registered: Array<string | null | undefined> = [];
    const writer = {
      async provisionAndStoreTemplate() { throw new Error('not used'); },
      async storageOptions({ ownNode }: { ownNode: string | null }) { return storageOptionsFor(ownNode, NODE_URL); },
      async ensureSpace({ storageHost }: { storageHost: string | null }) { calls.push(storageHost ?? 'tinycloud'); },
      async registerSpace({ storageHost }: { storageHost: string | null }) { registered.push(storageHost); },
    };
    const keyQueries: unknown[] = [];
    const database = {
      ethereumKey: {
        async findFirst(query: unknown) { keyQueries.push(query); return options.key === false ? null : KEY_RECORD; },
      },
      accountSetupRequest: {
        async findFirst() {
          const ownNode = options.ownNode === undefined ? OWN_NODE : options.ownNode;
          return ownNode === null ? null : { placement: 'custom', nodeUrl: ownNode };
        },
      },
      biometricConsentRecord: {
        async findMany() {
          return (options.ledger ?? []).map((row, i) => ({
            id: `r${i}`, userId: 'user-1', createdAt: new Date(i * 1000), ...row,
          }));
        },
      },
    } as never;
    return { calls, registered, keyQueries, writer, database };
  }

  test('creates the space on an offered node and registers it with that node', async () => {
    const own = setup();
    expect(await ensureBiometricsSpace(own.database, { userDid: OWNER_DID, host: `${OWN_NODE}/` }, own.writer))
      .toMatchObject({ host: OWN_NODE, tinycloud: false, hostname: 'node.example.org' });
    expect(own.calls).toEqual([OWN_NODE]);
    expect(own.registered).toEqual([OWN_NODE]);
    expect(JSON.stringify(own.keyQueries[0])).toContain('"isCanonicalTinyCloud":true');

    const tinycloud = setup({ ownNode: null });
    expect(await ensureBiometricsSpace(tinycloud.database, { userDid: OWNER_DID, host: NODE_URL }, tinycloud.writer))
      .toMatchObject({ host: NODE_URL, tinycloud: true });
    expect(tinycloud.calls).toEqual(['tinycloud']);
    expect(tinycloud.registered).toEqual([null]);
  });

  test('refuses a host that is not offered, a moved template, an unknown DID, and creates nothing', async () => {
    const status = async (run: Promise<unknown>) => {
      try { await run; return 'ok'; } catch (error) { return (error as ConsentLinkError).failure?.status ?? String(error); }
    };
    const s = setup();
    expect(await status(ensureBiometricsSpace(s.database, { userDid: OWNER_DID, host: 'https://attacker.example' }, s.writer))).toBe(400);
    expect(await status(ensureBiometricsSpace(s.database, { userDid: OWNER_DID, host: 'https://127.0.0.1' }, s.writer))).toBe(400);
    expect(await status(ensureBiometricsSpace(s.database, { userDid: 'did:key:z6Mk', host: OWN_NODE }, s.writer))).toBe(400);
    const stored = setup({ ledger: [{ eventType: 'template_stored', storageHost: null }] });
    expect(await status(ensureBiometricsSpace(stored.database, { userDid: OWNER_DID, host: OWN_NODE }, stored.writer))).toBe(409);
    const unknown = setup({ key: false });
    expect(await status(ensureBiometricsSpace(unknown.database, { userDid: OWNER_DID, host: OWN_NODE }, unknown.writer))).toBe(404);
    expect([...s.calls, ...stored.calls, ...unknown.calls]).toEqual([]);
  });

  test('the writer creates the space on the chosen node without writing a template', async () => {
    const sessions: Array<{ host: string; userNode: boolean; put: boolean }> = [];
    const runs: string[] = [];
    const writer = createTinyCloudBiometricsSpaceWriter({
      nodeUrl: NODE_URL,
      unsealKey: async () => TEST_PK,
      readNodeInfo: async (host: string) => ({ nodeDid: host === NODE_URL ? NODE_DID : OWN_NODE_DID, namedKeys: true }),
      runUserNode: async (host, fn) => { runs.push(host); return await fn(new URL(host).origin); },
      createNode: ({ host, userNode }) => {
        const entry = { host, userNode: userNode === true, put: false };
        sessions.push(entry);
        return {
          async signIn() {},
          async ensureEncryptionNetwork() {},
          vault: { async put() { entry.put = true; return { ok: true }; } },
          namedKeys: activeKey,
        };
      },
    });
    await writer.ensureSpace!({ ownerDid: OWNER_DID, keyRecord: KEY_RECORD, storageHost: OWN_NODE });
    await writer.ensureSpace!({ ownerDid: OWNER_DID, keyRecord: KEY_RECORD, storageHost: null });
    expect(runs).toEqual([OWN_NODE, OWN_NODE]);
    expect(sessions).toEqual([{ host: OWN_NODE, userNode: true, put: false }, { host: NODE_URL, userNode: false, put: false }]);
    const other = `did:pkh:eip155:1:${new Wallet(`0x${'2'.repeat(64)}`).address}`;
    await expect(writer.ensureSpace!({ ownerDid: other, keyRecord: KEY_RECORD, storageHost: null })).rejects.toThrow();
  });
});
