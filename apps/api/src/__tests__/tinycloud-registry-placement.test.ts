// The TinyCloud bootstrap and the delegate page follow the owner's signed location record (registry v2). A record that places the account
// spaces only on other nodes skips the setup on TinyCloud hosting; a record that lists the configured node read-write
// (alone, or beside the owner's own node) sets up there as before; no record, or no registry answer, is as before.
// Records here are real signed v2 records, verified by the SDK; the registry is a fake fetch.
import { afterEach, beforeEach, describe, expect, mock, test } from 'bun:test';
import { BOOTSTRAP_SPACE_NAMES } from '@tinycloud/bootstrap';
import { signLocationRecordV2, type LocationRecordV2, type LocationRecordV2Payload } from '@tinycloud/sdk-core';
import { privateKeyToAccount } from 'viem/accounts';
import { originProvisionAuthority } from '../services/provision-authority';
import type { AccountSpacePlacement } from '../services/tinycloud-registry-placement';

const placementModule = await import('../services/tinycloud-registry-placement?placement-test' as string) as typeof import('../services/tinycloud-registry-placement');
const bootstrap = await import('../services/tinycloud-bootstrap?placement-test' as string) as typeof import('../services/tinycloud-bootstrap');
const {
  lookupAccountSpacePlacement, lookupSpaceWriteHosts, placementFromRecord, resetAccountSpacePlacementCacheForTests,
  setSpaceWriteHostsLookupForTests, spaceActivationHosts, spaceWriteHostsFromRecord,
} = placementModule;

const ownerKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const owner = privateKeyToAccount(ownerKey);
const ADDRESS = owner.address;
const HOST = 'https://node.tinycloud.xyz';
const OWN_NODE = 'https://tc.owner.example';
const TINYCLOUD_DID = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
const OWN_DID = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
const REGISTRY = 'https://registry.tinycloud.xyz';
const NOT_FOUND = JSON.stringify({ error: 'location record not found' });

type Mode = 'read-write' | 'read-only';

function payload(spaces: Array<{ name: string; nodes: Array<{ did: string; mode: Mode }> }>, extraNodes = true): LocationRecordV2Payload {
  return {
    version: 2,
    subject: `did:pkh:eip155:1:${ADDRESS}`,
    nodes: [{ did: TINYCLOUD_DID, url: HOST }, ...(extraNodes ? [{ did: OWN_DID, url: OWN_NODE }] : [])],
    spaces: spaces.map(({ name, nodes }) => ({ space: `tinycloud:pkh:eip155:1:${ADDRESS}:${name}`, nodes })),
    encryptionNode: null,
    updated_at: new Date().toISOString(),
    sequence: 1,
  };
}

function everySpace(nodes: Array<{ did: string; mode: Mode }>) {
  return BOOTSTRAP_SPACE_NAMES.map((name) => ({ name, nodes }));
}

async function sign(body: LocationRecordV2Payload): Promise<LocationRecordV2> {
  return signLocationRecordV2(body, { type: 'did:pkh', signMessage: (message) => owner.signMessage({ message }) });
}

/** A registry that answers v2 lookups for ADDRESS with `record` (or not found), and not found for everything else. */
function registry(record: LocationRecordV2 | null | 'down') {
  const requests: Array<{ url: string; redirect?: RequestRedirect }> = [];
  const fetchImpl = mock(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    requests.push({ url, redirect: init?.redirect });
    if (record === 'down') throw new TypeError('fetch failed');
    if (record && url === `${REGISTRY}/v2/locations/${ADDRESS}`) {
      return new Response(JSON.stringify({ record }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response(NOT_FOUND, { status: 404, headers: { 'content-type': 'application/json' } });
  });
  return { fetchImpl, requests };
}

beforeEach(() => {
  resetAccountSpacePlacementCacheForTests();
});

describe('placementFromRecord', () => {
  test('the configured node read-write for every account space: configured-host', async () => {
    const record = await sign(payload(everySpace([{ did: TINYCLOUD_DID, mode: 'read-write' }])));
    expect(placementFromRecord(record, ADDRESS, HOST)).toBe('configured-host');
  });

  test('the configured node beside the owner\'s own node, both read-write: configured-host', async () => {
    const record = await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }, { did: TINYCLOUD_DID, mode: 'read-write' }])));
    expect(placementFromRecord(record, ADDRESS, HOST)).toBe('configured-host');
  });

  test('both TinyCloud node names count as the configured node', async () => {
    const record = await sign(payload(everySpace([{ did: TINYCLOUD_DID, mode: 'read-write' }])));
    expect(placementFromRecord(record, ADDRESS, 'https://tee.node.tinycloud.xyz')).toBe('configured-host');
  });

  test('the owner\'s own node only: elsewhere', async () => {
    const record = await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }])));
    expect(placementFromRecord(record, ADDRESS, HOST)).toBe('elsewhere');
  });

  test('the configured node read-only: elsewhere', async () => {
    const record = await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }, { did: TINYCLOUD_DID, mode: 'read-only' }])));
    expect(placementFromRecord(record, ADDRESS, HOST)).toBe('elsewhere');
  });

  test('one account space only on another node is enough to skip', async () => {
    const spaces = everySpace([{ did: TINYCLOUD_DID, mode: 'read-write' }]);
    spaces[0] = { name: spaces[0]!.name, nodes: [{ did: OWN_DID, mode: 'read-write' }] };
    expect(placementFromRecord(await sign(payload(spaces)), ADDRESS, HOST)).toBe('elsewhere');
  });

  test('a record that places none of the account spaces: not-placed', async () => {
    const record = await sign(payload([{ name: 'photos', nodes: [{ did: OWN_DID, mode: 'read-write' }] }]));
    expect(placementFromRecord(record, ADDRESS, HOST)).toBe('not-placed');
  });

  test('space ids match the address in any case', async () => {
    const record = await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }])));
    expect(placementFromRecord(record, ADDRESS.toLowerCase(), HOST)).toBe('elsewhere');
  });
});

describe('lookupAccountSpacePlacement', () => {
  test('reads the owner\'s v2 record by EIP-55 address, without following redirects', async () => {
    const { fetchImpl, requests } = registry(await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }]))));
    expect(await lookupAccountSpacePlacement(ADDRESS.toLowerCase(), HOST, { fetch: fetchImpl })).toBe('elsewhere');
    expect(requests[0]!.url).toBe(`${REGISTRY}/v2/locations/${ADDRESS}`);
    expect(requests.every(({ redirect }) => redirect === 'error')).toBe(true);
  });

  test('no record: no-record', async () => {
    const { fetchImpl } = registry(null);
    expect(await lookupAccountSpacePlacement(ADDRESS, HOST, { fetch: fetchImpl })).toBe('no-record');
  });

  test('a record whose signature does not verify is not followed', async () => {
    const record = await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }])));
    const tampered = { ...record, sequence: 2 };
    const { fetchImpl } = registry(tampered);
    expect(await lookupAccountSpacePlacement(ADDRESS, HOST, { fetch: fetchImpl })).toBe('unavailable');
  });

  test('a registry that does not answer: unavailable, and not cached', async () => {
    const down = registry('down');
    expect(await lookupAccountSpacePlacement(ADDRESS, HOST, { fetch: down.fetchImpl })).toBe('unavailable');
    const up = registry(await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }]))));
    expect(await lookupAccountSpacePlacement(ADDRESS, HOST, { fetch: up.fetchImpl })).toBe('elsewhere');
  });

  test('an answer is reused for a minute', async () => {
    const { fetchImpl } = registry(await sign(payload(everySpace([{ did: OWN_DID, mode: 'read-write' }]))));
    await lookupAccountSpacePlacement(ADDRESS, HOST, { fetch: fetchImpl });
    const calls = fetchImpl.mock.calls.length;
    expect(await lookupAccountSpacePlacement(ADDRESS, HOST, { fetch: fetchImpl })).toBe('elsewhere');
    expect(fetchImpl.mock.calls.length).toBe(calls);
  });
});

describe('space write hosts (delegate activation)', () => {
  const space = (name: string) => `tinycloud:pkh:eip155:1:${ADDRESS}:${name}`;

  test('both read-write nodes of the space, in record order', async () => {
    const record = await sign(payload([{ name: 'default', nodes: [{ did: TINYCLOUD_DID, mode: 'read-write' }, { did: OWN_DID, mode: 'read-write' }] }]));
    expect(spaceWriteHostsFromRecord(record, space('default'))).toEqual([HOST, OWN_NODE]);
  });

  test('read-only replicas are left out', async () => {
    const record = await sign(payload([{ name: 'default', nodes: [{ did: OWN_DID, mode: 'read-write' }, { did: TINYCLOUD_DID, mode: 'read-only' }] }]));
    expect(spaceWriteHostsFromRecord(record, space('default'))).toEqual([OWN_NODE]);
  });

  test('a space the record does not place, or places read-only only: null', async () => {
    const record = await sign(payload([{ name: 'photos', nodes: [{ did: TINYCLOUD_DID, mode: 'read-only' }] }]));
    expect(spaceWriteHostsFromRecord(record, space('default'))).toBeNull();
    expect(spaceWriteHostsFromRecord(record, space('photos'))).toBeNull();
  });

  test('the space id matches the address in any case', async () => {
    const record = await sign(payload([{ name: 'default', nodes: [{ did: OWN_DID, mode: 'read-write' }] }]));
    expect(spaceWriteHostsFromRecord(record, `tinycloud:pkh:eip155:1:${ADDRESS.toLowerCase()}:default`)).toEqual([OWN_NODE]);
    expect(spaceWriteHostsFromRecord(record, `tinycloud:pkh:eip155:10:${ADDRESS}:default`)).toBeNull();
  });

  test('lookupSpaceWriteHosts reads the owner\'s verified record', async () => {
    const { fetchImpl, requests } = registry(await sign(payload([{ name: 'default', nodes: [{ did: TINYCLOUD_DID, mode: 'read-write' }, { did: OWN_DID, mode: 'read-write' }] }])));
    expect(await lookupSpaceWriteHosts(`tinycloud:pkh:eip155:1:${ADDRESS.toLowerCase()}:default`, { fetch: fetchImpl })).toEqual([HOST, OWN_NODE]);
    expect(requests[0]!.url).toBe(`${REGISTRY}/v2/locations/${ADDRESS}`);
    expect(requests.every(({ redirect }) => redirect === 'error')).toBe(true);
  });

  test('lookupSpaceWriteHosts: no record, a changed record, no answer, or not a space id: null', async () => {
    expect(await lookupSpaceWriteHosts(space('default'), { fetch: registry(null).fetchImpl })).toBeNull();
    resetAccountSpacePlacementCacheForTests();
    const signed = await sign(payload([{ name: 'default', nodes: [{ did: OWN_DID, mode: 'read-write' }] }]));
    expect(await lookupSpaceWriteHosts(space('default'), { fetch: registry({ ...signed, sequence: 2 }).fetchImpl })).toBeNull();
    expect(await lookupSpaceWriteHosts(space('default'), { fetch: registry('down').fetchImpl })).toBeNull();
    const never = registry(signed);
    expect(await lookupSpaceWriteHosts('default', { fetch: never.fetchImpl })).toBeNull();
    expect(never.requests).toHaveLength(0);
  });

  test('spaceActivationHosts: the lookup\'s answer, empty for none, a failure, or the switch', async () => {
    try {
      setSpaceWriteHostsLookupForTests(async () => [OWN_NODE]);
      expect(await spaceActivationHosts(space('default'))).toEqual([OWN_NODE]);
      setSpaceWriteHostsLookupForTests(async () => null);
      expect(await spaceActivationHosts(space('default'))).toEqual([]);
      setSpaceWriteHostsLookupForTests(async () => {
        throw new Error('boom');
      });
      expect(await spaceActivationHosts(space('default'))).toEqual([]);
      setSpaceWriteHostsLookupForTests(async () => [OWN_NODE]);
      process.env.TINYCLOUD_REGISTRY_PLACEMENT = 'off';
      expect(await spaceActivationHosts(space('default'))).toEqual([]);
    } finally {
      setSpaceWriteHostsLookupForTests();
      delete process.env.TINYCLOUD_REGISTRY_PLACEMENT;
    }
  });

  test('spaceActivationHosts makes no registry request under test without a lookup', async () => {
    expect(await spaceActivationHosts(space('default'))).toEqual([]);
  });
});

describe('ensureTinyCloudBootstrap follows the record', () => {
  const key = { id: 'placement-key', address: ADDRESS, keyType: 'MANAGED' };
  const authority = originProvisionAuthority('https://tinycloud.chat');
  const executor = mock(async () => undefined);
  const probe = mock(async () => undefined);
  let state: Record<string, unknown> | null;
  let lookups: Array<[string, string]>;
  const prisma = {
    user: { findUnique: mock(async () => ({ autoSignEnabled: true })) },
    tinyCloudBootstrapState: {
      findUnique: mock(async () => state),
      create: mock(async ({ data }: { data: Record<string, unknown> }) => {
        state = { ...data, id: 'state_1' };
        return state;
      }),
      update: mock(async () => state),
      updateMany: mock(async ({ data }: { data: Record<string, unknown> }) => {
        if (!state) return { count: 0 };
        state = { ...state, ...data };
        return { count: 1 };
      }),
    },
  };

  function answer(placement: AccountSpacePlacement) {
    bootstrap.setTinyCloudBootstrapPlacementLookupForTests(async (address, host) => {
      lookups.push([address, host]);
      return placement;
    });
  }

  function run() {
    return bootstrap.ensureTinyCloudBootstrap({ prisma: prisma as never, userId: 'user', key, privateKey: ownerKey.slice(2), host: HOST, chainId: 1, authority });
  }

  beforeEach(() => {
    state = null;
    lookups = [];
    executor.mockClear();
    probe.mockClear();
    prisma.tinyCloudBootstrapState.create.mockClear();
    bootstrap.setTinyCloudBootstrapExecutorForTests(executor);
    bootstrap.setTinyCloudBootstrapProbeForTests(probe);
  });

  afterEach(() => {
    bootstrap.setTinyCloudBootstrapPlacementLookupForTests();
    bootstrap.setTinyCloudBootstrapExecutorForTests();
    bootstrap.setTinyCloudBootstrapProbeForTests();
    delete process.env.TINYCLOUD_REGISTRY_PLACEMENT;
  });

  test('spaces placed on other nodes only: skipped before any row is claimed', async () => {
    answer('elsewhere');
    expect(await run()).toEqual({ status: 'skipped' });
    expect(lookups).toEqual([[ADDRESS, HOST]]);
    expect(prisma.tinyCloudBootstrapState.create).not.toHaveBeenCalled();
    expect(executor).not.toHaveBeenCalled();
  });

  for (const placement of ['configured-host', 'no-record', 'not-placed', 'unavailable'] as const) {
    test(`${placement}: set up on the configured node as before`, async () => {
      answer(placement);
      expect(await run()).toEqual({ status: 'complete' });
      expect(executor).toHaveBeenCalledTimes(1);
      expect((executor.mock.calls[0] as unknown as [{ tinycloudHost: string }])[0].tinycloudHost).toBe(HOST);
    });
  }

  test('a lookup that throws counts as no answer', async () => {
    bootstrap.setTinyCloudBootstrapPlacementLookupForTests(async () => {
      throw new Error('boom');
    });
    expect(await run()).toEqual({ status: 'complete' });
  });

  test('a complete row answers without a registry lookup', async () => {
    answer('elsewhere');
    state = { id: 'state_1', status: 'complete' };
    expect(await run()).toEqual({ status: 'complete' });
    expect(lookups).toEqual([]);
  });

  test('the switch turns the lookup off', async () => {
    answer('elsewhere');
    process.env.TINYCLOUD_REGISTRY_PLACEMENT = 'off';
    expect(await run()).toEqual({ status: 'complete' });
    expect(lookups).toEqual([]);
  });
});
