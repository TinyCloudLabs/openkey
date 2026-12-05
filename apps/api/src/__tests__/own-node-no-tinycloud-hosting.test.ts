// TC-4436: an owner who chose their own node on OpenKey's account setup page gets nothing on TinyCloud hosting from
// a first-party sign-in, an approval or the sweep: no row, no host delegation, no schema, no encryption network; and
// no app, first-party or not, gets a host message signed for them. An owner whose latest approved setup is on
// TinyCloud hosting is set up there as before. Real signatures, real WASM, the real bootstrap run and real HTTP
// against the loopback TinyCloud node; only Prisma is in memory.

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { generateHostSIWEMessage, prepareSession } from '@tinycloud/node-sdk-wasm';
import type { PrismaClient } from '@openkey/db';
import { privateKeyToAccount } from 'viem/accounts';
import { createFakeBootstrapStore, type FakeBootstrapStore } from './fake-bootstrap-state';
import { FAKE_PEER_ID, startFakeTinyCloudNode, type FakeTinyCloudNode } from './fake-tinycloud-node';
import { originProvisionAuthority, ownPageProvisionAuthority } from '../services/provision-authority';
import { refusesThirdPartySpaceHost } from '../services/space-host-signing';

const service = await import('../services/tinycloud-bootstrap?own-node-no-tinycloud-hosting' as string) as typeof import('../services/tinycloud-bootstrap');
const sweep = await import('../services/tinycloud-bootstrap-sweep?own-node-no-tinycloud-hosting' as string) as typeof import('../services/tinycloud-bootstrap-sweep');

const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const account = privateKeyToAccount(privateKey);
const key = { id: 'own-node-owner-key', address: account.address, keyType: 'MANAGED' };
const userId = 'own-node-owner';
const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const spaceId = (name: string) => `tinycloud:pkh:eip155:1:${account.address}:${name}`;
const TINYCLOUD_ONE = originProvisionAuthority('https://tinycloud.one');

const originalEnv = {
  host: process.env.TINYCLOUD_BOOTSTRAP_HOST,
  node: process.env.NODE_ENV,
  on: process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN,
  sweep: process.env.TINYCLOUD_BOOTSTRAP_SWEEP,
};

type SetupRequest = { keyId: string; placement: 'tinycloud' | 'custom'; consumedAt: Date | null };

let node: FakeTinyCloudNode;
let store: FakeBootstrapStore;
let setupRequests: SetupRequest[];
let setupLookupFails: boolean;
/** The in-memory store plus the account setup requests the bootstrap reads. */
let prisma: PrismaClient;

beforeEach(() => {
  node = startFakeTinyCloudNode();
  store = createFakeBootstrapStore({
    users: [{ id: userId, autoSignEnabled: true }],
    keys: [{ ...key, userId, archivedAt: null, sealedBlob: 'sealed', sealingContext: null } as never],
  });
  setupRequests = [];
  setupLookupFails = false;
  prisma = {
    ...(store.prisma as unknown as Record<string, unknown>),
    accountSetupRequest: {
      findFirst: async ({ where }: { where: { keyId: string } }) => {
        if (setupLookupFails) throw new Error('database unavailable');
        const approved = setupRequests
          .filter((request) => request.keyId === where.keyId && request.consumedAt !== null)
          .sort((a, b) => b.consumedAt!.getTime() - a.consumedAt!.getTime());
        return approved[0] ? { placement: approved[0].placement } : null;
      },
    },
  } as unknown as PrismaClient;
  process.env.NODE_ENV = 'test';
  process.env.TINYCLOUD_BOOTSTRAP_HOST = node.url;
  delete process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN;
});

afterEach(() => {
  node.stop();
  for (const [name, value] of Object.entries({
    TINYCLOUD_BOOTSTRAP_HOST: originalEnv.host,
    NODE_ENV: originalEnv.node,
    TINYCLOUD_BOOTSTRAP_ON_SIGN: originalEnv.on,
    TINYCLOUD_BOOTSTRAP_SWEEP: originalEnv.sweep,
  })) {
    if (value === undefined) delete process.env[name]; else process.env[name] = value;
  }
});

const minutesAgo = (minutes: number) => new Date(Date.now() - minutes * 60_000);
const approvedSetup = (placement: SetupRequest['placement'], consumedAt: Date) => setupRequests.push({ keyId: key.id, placement, consumedAt });

/** The sign-in TinyCloud One prepares for the account bootstrap. */
function bootstrapSiwe() {
  const now = Date.now();
  return prepareSession({
    address: account.address, chainId: 1, domain: 'tinycloud.one',
    issuedAt: new Date(now).toISOString(), expirationTime: new Date(now + 3_600_000).toISOString(),
    spaceId: spaceId('account'), jwk, abilities: { capabilities: { capabilities: ['tinycloud.capabilities/read'] } },
  } as never).siwe as string;
}

/** The sign-in the SDK prepares for one space of the signer's own. */
function ownSpaceSiwe(name: string) {
  const space = spaceId(name);
  const now = Date.now();
  return prepareSession({
    address: account.address, chainId: 1, domain: 'tinycloud.one',
    issuedAt: new Date(now).toISOString(), expirationTime: new Date(now + 3_600_000).toISOString(),
    spaceId: space, jwk, abilities: { kv: { [space]: ['tinycloud.kv/get'] } } as never,
  } as never).siwe as string;
}

const signIn = (message: string) => service.ensureTinyCloudBootstrapForApprovedSign({
  prisma, userId, key, privateKey, message, format: 'personal_sign', authority: TINYCLOUD_ONE,
});

/** TinyCloud's node got no host delegation, no session, no SQL or KV write and no encryption call; no state row exists. */
function expectNothingOnTinyCloud() {
  expect(node.peerGets).toEqual([]);
  expect(node.hostPosts).toEqual([]);
  expect(node.sessionPosts).toEqual([]);
  expect(node.invokes).toBe(0);
  expect(store.rows).toEqual([]);
}

describe('TC-4436 an owner who chose their own node', () => {
  beforeEach(() => {
    approvedSetup('custom', minutesAgo(5));
  });

  test('a first-party account sign-in sets up nothing on TinyCloud hosting', async () => {
    expect(await signIn(bootstrapSiwe())).toEqual({ status: 'skipped' });
    expectNothingOnTinyCloud();
  });

  test('a first-party sign-in for one own space hosts nothing on TinyCloud hosting', async () => {
    expect(await signIn(ownSpaceSiwe('applications'))).toEqual({ status: 'skipped' });
    expectNothingOnTinyCloud();
  });

  test('an approval asking for spaces on TinyCloud\'s node sets up no scaffold there', async () => {
    const outcome = await service.ensureTinyCloudBootstrap({
      prisma, userId, key, privateKey, chainId: 1, host: node.url, authority: ownPageProvisionAuthority('approval-request'),
      requestedSpaces: { spaces: ['default'], alreadyHosted: false, nodeReportedUnhosted: true, report: () => {} },
    });

    expect(outcome).toEqual({ status: 'skipped' });
    expectNothingOnTinyCloud();
  });

  test('the sweep leaves an earlier failed TinyCloud setup alone', async () => {
    process.env.TINYCLOUD_BOOTSTRAP_SWEEP = 'on';
    const row = store.addRow({
      userId, keyId: key.id, address: account.address, chainId: 1, tinycloudHost: node.url,
      bootstrapVersion: service.TINYCLOUD_BOOTSTRAP_VERSION, status: 'failed', checkedAt: minutesAgo(60),
      failureCode: 'tinycloud_bootstrap_failed', authority: 'first-party-origin',
    });
    const before = structuredClone(row);

    const summary = await sweep.sweepTinyCloudBootstrapOnce({ prisma, delaysMs: [0], resolveKey: async () => privateKey });

    expect(summary).toMatchObject({ candidates: 1, claimed: 0, healed: 0 });
    expect(store.rows).toEqual([before]);
    expect(node.peerGets).toEqual([]);
    expect(node.hostPosts).toEqual([]);
    expect(node.invokes).toBe(0);
  });

  test('a lookup that fails sets up nothing on TinyCloud hosting', async () => {
    setupLookupFails = true;
    expect(await signIn(bootstrapSiwe())).toEqual({ status: 'skipped' });
    expectNothingOnTinyCloud();
  });
});

describe('TC-4436 an owner whose latest setup is on TinyCloud hosting', () => {
  /** The full bootstrap ran on TinyCloud's node: host delegations for the account, then schema and KV writes. */
  function expectSetUpOnTinyCloud() {
    expect(node.hostPosts.map((post) => post.spaceId)).toContain(spaceId('account'));
    expect(node.invokes).toBeGreaterThan(0);
    expect(store.rows).toMatchObject([{ status: 'complete', tinycloudHost: node.url, authority: 'first-party-origin' }]);
  }

  test('a first-party account sign-in sets up on TinyCloud hosting as before', async () => {
    approvedSetup('tinycloud', minutesAgo(5));
    expect(await signIn(bootstrapSiwe())).toEqual({ status: 'complete' });
    expectSetUpOnTinyCloud();
  });

  test('a TinyCloud setup approved after an own-node one sets up on TinyCloud hosting', async () => {
    approvedSetup('custom', minutesAgo(30));
    approvedSetup('tinycloud', minutesAgo(5));
    // A request that was never approved does not count.
    setupRequests.push({ keyId: key.id, placement: 'custom', consumedAt: null });
    expect(await signIn(bootstrapSiwe())).toEqual({ status: 'complete' });
    expectSetUpOnTinyCloud();
  });
});

describe('TC-4436 host messages for an owner who chose their own node', () => {
  const hostMessage = (name: string, domain: string) => generateHostSIWEMessage({
    address: account.address, chainId: 1, domain, issuedAt: new Date().toISOString(), spaceId: spaceId(name), peerId: FAKE_PEER_ID,
  });
  const refuses = (message: string, origin: string) => refusesThirdPartySpaceHost({
    prisma, message, key, authorities: [originProvisionAuthority(origin)],
  });
  /** A complete setup row on TinyCloud's node, as an earlier first-party sign-in would have left. */
  const completeOnTinyCloud = () => store.addRow({
    userId, keyId: key.id, address: account.address, chainId: 1, tinycloudHost: node.url,
    bootstrapVersion: service.TINYCLOUD_BOOTSTRAP_VERSION, status: 'complete', checkedAt: minutesAgo(60),
    authority: 'first-party-origin',
  });

  test('TinyCloud One gets no host message signed', async () => {
    approvedSetup('custom', minutesAgo(5));
    expect(await refuses(hostMessage('default', 'tinycloud.one'), 'https://tinycloud.one')).toBe(true);
    expect(await refuses(hostMessage('applications', 'tinycloud.one'), 'https://tinycloud.one')).toBe(true);
  });

  test('a third-party app gets none either, even with a complete setup row on TinyCloud\'s node', async () => {
    approvedSetup('custom', minutesAgo(5));
    completeOnTinyCloud();
    expect(await refuses(hostMessage('photos', 'app.example.test'), 'https://app.example.test')).toBe(true);
  });

  test('a message that hosts nothing is still signed for TinyCloud One', async () => {
    approvedSetup('custom', minutesAgo(5));
    expect(await refuses(bootstrapSiwe(), 'https://tinycloud.one')).toBe(false);
  });

  test('an owner whose latest setup is on TinyCloud hosting: first-party and, once set up, third-party host messages are signed', async () => {
    approvedSetup('tinycloud', minutesAgo(5));
    expect(await refuses(hostMessage('default', 'tinycloud.one'), 'https://tinycloud.one')).toBe(false);
    completeOnTinyCloud();
    expect(await refuses(hostMessage('photos', 'app.example.test'), 'https://app.example.test')).toBe(false);
  });
});
