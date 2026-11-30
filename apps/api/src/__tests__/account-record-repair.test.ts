// Repairing an owner's existing, incomplete location record (account-record-repair.ts). The registry and the node are
// in-process fakes; the managed key's signing is a stand-in that checks it was handed the owner's sealed blob. No
// request leaves the process.
import './tc1777-test-env';
import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import { privateKeyToAccount } from 'viem/accounts';
import {
  BOOTSTRAP_SPACE_NAMES,
  DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL,
  canonicalLocationPayloadV2,
  signLocationRecordV2,
  verifyLocationRecordV2,
  type LocationRecordV2,
  type LocationRecordV2Payload,
} from '@tinycloud/sdk-core';
import { mockModules } from './mock-module';

const privateKey = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const owner = privateKeyToAccount(privateKey);
const address = owner.address;
const SEALED = 'sealed-owner-key';
const key = { userId: 'user_1', address, keyType: 'MANAGED', sealedBlob: SEALED, sealingContext: null };
const NODE = { did: 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi', url: 'https://tee.node.tinycloud.xyz' };
const OTHER = { did: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', url: 'https://other.node.example' };
const REGISTRY = DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL;
const SUBJECT = `did:pkh:eip155:1:${address}`;
const space = (name: string) => `tinycloud:pkh:eip155:1:${address}:${name}`;

const signed: string[] = [];
// The real module creates its TEE client when it loads; the mock module helper loads it first to restore it afterwards.
const savedTeeMode = process.env.TEE_MODE;
process.env.TEE_MODE ??= 'development';
afterAll(() => {
  if (savedTeeMode === undefined) delete process.env.TEE_MODE;
  else process.env.TEE_MODE = savedTeeMode;
});
await mockModules({
  '../services/managed-key-signing': () => ({
    signManagedKey: async (_key: unknown, blob: string, message: string) => {
      if (blob !== SEALED) throw new Error('wrong sealed blob');
      signed.push(message);
      return owner.signMessage({ message });
    },
    unsealManagedKey: async () => privateKey,
  }),
});
const { repairAccountRecord, repairRecordDeviation, planAccountRecordRepair, AccountRecordRepairError } =
  await import('../services/account-record-repair?account-record-repair-test' as string) as typeof import('../services/account-record-repair');

/** What the registry answers, in order; the last one repeats. */
let answers: Array<LocationRecordV2 | null> = [];
const puts: LocationRecordV2[] = [];
/** DID each node states, by origin. */
const nodeDids = new Map<string, string>();

function registryFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = String(input instanceof Request ? input.url : input);
  const origin = new URL(url).origin;
  if (nodeDids.has(origin)) {
    const did = nodeDids.get(origin)!;
    if (url.endsWith('/info')) return Promise.resolve(Response.json({ nodeId: did }));
    if (url.endsWith('/.well-known/tinycloud/node-keys')) return Promise.resolve(Response.json({ nodeDid: did }));
  }
  if (url === `${REGISTRY}/v2/locations/${address}`) {
    if ((init?.method ?? 'GET') === 'PUT') {
      const record = JSON.parse(String(init!.body)) as LocationRecordV2;
      puts.push(record);
      answers = [record];
      return Promise.resolve(Response.json({ record, status: 'created' }, { status: 201 }));
    }
    const record = answers.length > 1 ? answers.shift()! : answers[0] ?? null;
    return Promise.resolve(record ? Response.json({ record }) : Response.json({ error: 'location record not found' }, { status: 404 }));
  }
  return Promise.reject(new Error(`External network disabled in this test: ${url}`));
}

async function record(payload: Partial<LocationRecordV2Payload>): Promise<LocationRecordV2> {
  return signLocationRecordV2({
    version: 2,
    subject: SUBJECT,
    nodes: [NODE],
    spaces: [],
    encryptionNode: null,
    updated_at: '2026-11-30T13:33:48.429Z',
    sequence: 0,
    ...payload,
  }, { type: 'did:pkh', signMessage: (message) => owner.signMessage({ message }) });
}

/** The incident's record: only `applications`, no encryption node. */
const incident = () => record({ spaces: [{ space: space('applications'), nodes: [{ did: NODE.did, mode: 'read-write' }] }] });
const complete = () => record({
  spaces: BOOTSTRAP_SPACE_NAMES.map((name) => ({ space: space(name), nodes: [{ did: NODE.did, mode: 'read-write' as const }] })),
  encryptionNode: NODE.did,
});
const run = (extra: Record<string, unknown> = {}) => repairAccountRecord({ address, key, fetch: registryFetch, now: () => new Date('2026-11-30T15:00:00.000Z'), ...extra });

beforeEach(() => {
  answers = [];
  puts.length = 0;
  signed.length = 0;
  nodeDids.clear();
  nodeDids.set(NODE.url, NODE.did);
  nodeDids.set(OTHER.url, OTHER.did);
});

describe('repairAccountRecord', () => {
  test('adds the missing account spaces and the encryption node, keeping the existing membership', async () => {
    const current = await incident();
    answers = [current];
    const result = await run({ apply: true });
    expect(result.state).toBe('repaired');
    expect(puts).toHaveLength(1);
    expect(signed).toHaveLength(1);
    const published = puts[0]!;
    expect(await verifyLocationRecordV2(published)).toBe(true);
    expect(published.sequence).toBe(1);
    expect(published.subject).toBe(SUBJECT);
    expect(published.nodes).toEqual([NODE]);
    expect(published.encryptionNode).toBe(NODE.did);
    expect(published.spaces.map((s) => s.space).sort()).toEqual(BOOTSTRAP_SPACE_NAMES.map(space).sort());
    for (const s of published.spaces) expect(s.nodes).toEqual([{ did: NODE.did, mode: 'read-write' }]);
    if (result.state === 'repaired') {
      expect(result.addedSpaces).toEqual(BOOTSTRAP_SPACE_NAMES.filter((n) => n !== 'applications').map(space));
      expect(result.setsEncryptionNode).toBe(true);
    }
  });

  test('a dry run prepares and checks the merged record but neither signs nor writes', async () => {
    answers = [await incident()];
    const result = await run();
    expect(result.state).toBe('planned');
    if (result.state === 'planned') {
      expect(result.proposed.sequence).toBe(1);
      expect(result.proposed.spaces).toHaveLength(6);
      expect(result.proposed.encryptionNode).toBe(NODE.did);
    }
    expect(puts).toHaveLength(0);
    expect(signed).toHaveLength(0);
  });

  test('keeps spaces the record already routes elsewhere, untouched', async () => {
    answers = [await record({
      nodes: [NODE, OTHER],
      spaces: [
        { space: space('applications'), nodes: [{ did: NODE.did, mode: 'read-write' }] },
        { space: space('secrets'), nodes: [{ did: OTHER.did, mode: 'read-only' }] },
        { space: space('photos'), nodes: [{ did: OTHER.did, mode: 'read-write' }] },
      ],
      encryptionNode: OTHER.did,
    })];
    const result = await run({ apply: true, node: NODE });
    expect(result.state).toBe('repaired');
    const published = puts[0]!;
    expect(published.encryptionNode).toBe(OTHER.did);
    expect(published.nodes).toEqual([NODE, OTHER]);
    expect(published.spaces.find((s) => s.space === space('secrets'))!.nodes).toEqual([{ did: OTHER.did, mode: 'read-only' }]);
    expect(published.spaces).toHaveLength(7);
  });

  test('is a no-op when the record is already complete', async () => {
    answers = [await complete()];
    const result = await run({ apply: true });
    expect(result.state).toBe('complete');
    expect(puts).toHaveLength(0);
    expect(signed).toHaveLength(0);
  });

  test('running it again after a repair changes nothing', async () => {
    answers = [await incident()];
    expect((await run({ apply: true })).state).toBe('repaired');
    expect((await run({ apply: true })).state).toBe('complete');
    expect(puts).toHaveLength(1);
  });

  test('refuses an owner with no record', async () => {
    answers = [null];
    await expect(run({ apply: true })).rejects.toMatchObject({ code: 'record_absent' });
    expect(puts).toHaveLength(0);
    expect(signed).toHaveLength(0);
  });

  test('refuses, before signing, when the registry record changed between the plan and the publication', async () => {
    const first = await incident();
    // The publisher's own read sees a different record: the merge would not be the planned superset.
    const changed = await record({ sequence: 3, spaces: [{ space: space('default'), nodes: [{ did: NODE.did, mode: 'read-only' }] }] });
    answers = [first, changed];
    await expect(run({ apply: true })).rejects.toMatchObject({ code: 'record_not_superset' });
    expect(puts).toHaveLength(0);
    expect(signed).toHaveLength(0);
  });

  test('refuses a passed node the record names at another URL, or that states another identity', async () => {
    answers = [await incident()];
    await expect(run({ apply: true, node: { did: NODE.did, url: 'https://elsewhere.example' } })).rejects.toMatchObject({ code: 'node_moved' });
    nodeDids.set(OTHER.url, 'did:key:z6MkfakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake');
    await expect(run({ apply: true, node: OTHER })).rejects.toMatchObject({ code: 'node_identity' });
    expect(puts).toHaveLength(0);
    expect(signed).toHaveLength(0);
  });

  test('refuses to pick a node when the record names several', async () => {
    answers = [await record({ nodes: [NODE, OTHER], spaces: [{ space: space('applications'), nodes: [{ did: NODE.did, mode: 'read-write' }] }] })];
    await expect(run({ apply: true })).rejects.toMatchObject({ code: 'node_ambiguous' });
  });

  test('refuses to apply without a managed, sealed key', async () => {
    answers = [await incident()];
    await expect(run({ apply: true, key: { ...key, keyType: 'EXTERNAL' } })).rejects.toBeInstanceOf(AccountRecordRepairError);
    await expect(run({ apply: true, key: { ...key, sealedBlob: null } })).rejects.toMatchObject({ code: 'key_unavailable' });
    await expect(run({ apply: true, key: { ...key, address: OTHER_ADDRESS } })).rejects.toMatchObject({ code: 'key_mismatch' });
    expect(puts).toHaveLength(0);
  });
});

const OTHER_ADDRESS = '0x0000000000000000000000000000000000000001';

describe('repairRecordDeviation', () => {
  async function planned() {
    const current = await incident();
    const plan = planAccountRecordRepair(address, current, NODE);
    const proposed: LocationRecordV2Payload = {
      version: 2,
      subject: SUBJECT,
      nodes: [NODE],
      spaces: BOOTSTRAP_SPACE_NAMES.map((name) => ({ space: space(name), nodes: [{ did: NODE.did, mode: 'read-write' as const }] })),
      encryptionNode: NODE.did,
      updated_at: '2026-11-30T15:00:00.000Z',
      sequence: 1,
    };
    return { plan, proposed };
  }

  test('accepts exactly the current record plus the planned additions', async () => {
    const { plan, proposed } = await planned();
    expect(repairRecordDeviation(proposed, plan)).toBeNull();
  });

  test('refuses a merged record that drops or alters anything', async () => {
    const { plan, proposed } = await planned();
    const cases: Array<[string, LocationRecordV2Payload]> = [
      ['drops a space', { ...proposed, spaces: proposed.spaces.filter((s) => s.space !== space('applications')) }],
      ['changes a mode', { ...proposed, spaces: proposed.spaces.map((s) => s.space === space('applications') ? { ...s, nodes: [{ did: NODE.did, mode: 'read-only' as const }] } : s) }],
      ['adds a node to an existing space', { ...proposed, nodes: [NODE, OTHER], spaces: proposed.spaces.map((s) => s.space === space('applications') ? { ...s, nodes: [...s.nodes, { did: OTHER.did, mode: 'read-write' as const }] } : s) }],
      ['moves the node', { ...proposed, nodes: [{ did: NODE.did, url: 'https://elsewhere.example' }] }],
      ['adds an unplanned node', { ...proposed, nodes: [NODE, OTHER] }],
      ['adds an unplanned space', { ...proposed, spaces: [...proposed.spaces, { space: space('extra'), nodes: [{ did: NODE.did, mode: 'read-write' as const }] }] }],
      ['sets another encryption node', { ...proposed, encryptionNode: OTHER.did }],
      ['skips a sequence', { ...proposed, sequence: 2 }],
      ['changes the subject', { ...proposed, subject: `did:pkh:eip155:1:${OTHER_ADDRESS}` }],
    ];
    for (const [name, payload] of cases) expect([name, repairRecordDeviation(payload, plan)]).not.toEqual([name, null]);
  });

  test('refuses to replace an encryption node the record already has', async () => {
    const current = await record({ nodes: [NODE, OTHER], encryptionNode: OTHER.did, spaces: [{ space: space('applications'), nodes: [{ did: NODE.did, mode: 'read-write' }] }] });
    const plan = planAccountRecordRepair(address, current, NODE);
    expect(plan.setsEncryptionNode).toBe(false);
    const proposed = {
      ...canonicalProposal(current, plan.addedSpaces),
      encryptionNode: NODE.did,
    };
    expect(repairRecordDeviation(proposed, plan)).toBe('the encryption node changed');
  });
});

function canonicalProposal(current: LocationRecordV2, added: string[]): LocationRecordV2Payload {
  const { signature: _signature, ...payload } = current;
  const next = JSON.parse(canonicalLocationPayloadV2(payload)) as LocationRecordV2Payload;
  return {
    ...next,
    spaces: [...next.spaces, ...added.map((s) => ({ space: s, nodes: [{ did: NODE.did, mode: 'read-write' as const }] }))],
    sequence: current.sequence + 1,
  };
}
