import './tc1777-test-env';
import { describe, expect, test } from 'bun:test';
import { heldPrefix, heldRecordKey } from '@tinycloud/sdk-core-credentials/held-credentials';
import type { LocationRecordV2 } from '@tinycloud/sdk-core';
import { accountSpaceUri } from '../services/account-setup';
import {
  CREDENTIALS_SESSION_MS,
  credentialsSpaceLocation,
  heldReadManifest,
  heldWriteManifest,
  openHeldReader,
  putHeldRecord,
  type CreateCredentialsNode,
} from '../services/credentials-space-client';
import { newAccount } from './present-credential-fixtures';

const TINYCLOUD = 'https://node.tinycloud.xyz';

function recordingNode() {
  const calls: { op: string; args: unknown[] }[] = [];
  const created: Parameters<CreateCredentialsNode>[0][] = [];
  const createNode: CreateCredentialsNode = (input) => {
    created.push(input);
    return {
      signIn: async () => calls.push({ op: 'signIn', args: [] }),
      kv: {
        get: async (...args) => {
          calls.push({ op: 'get', args });
          return { ok: true, data: { data: null } };
        },
        list: async (...args) => {
          calls.push({ op: 'list', args });
          return { ok: true, data: { keys: [] } };
        },
        put: async (...args) => {
          calls.push({ op: 'put', args });
          return { ok: true };
        },
      },
    };
  };
  return { calls, created, createNode };
}

describe('credentials space sessions', () => {
  test('the read session asks for kv get and list on the owner held prefix, nothing else', () => {
    const owner = newAccount();
    const manifest = heldReadManifest(owner.did);
    expect(manifest.space).toBe('credentials');
    expect(manifest.defaults).toBe(false);
    expect(manifest.includePublicSpace).toBe(false);
    expect(manifest.permissions).toEqual([
      { service: 'tinycloud.kv', path: `v1/held/${owner.address.toLowerCase()}/`, actions: ['get', 'list'] },
    ]);
  });

  test('the write session asks for kv put on one exact key, nothing else', () => {
    const owner = newAccount();
    const key = heldRecordKey(owner.did, 'A'.repeat(43));
    expect(heldWriteManifest(key).permissions).toEqual([{ service: 'tinycloud.kv', path: key, actions: ['put'] }]);
  });

  test('sessions last five minutes at most', () => {
    expect(CREDENTIALS_SESSION_MS).toBeLessThanOrEqual(5 * 60 * 1000);
  });

  test('the reader answers only for the owner prefix and never reaches the node otherwise', async () => {
    const owner = newAccount();
    const { calls, created, createNode } = recordingNode();
    const reader = await openHeldReader({ host: TINYCLOUD, privateKey: owner.privateKey, ownerDid: owner.did, userNode: false, createNode });
    expect(created[0]!.privateKey.startsWith('0x')).toBe(false);
    expect(created[0]!.manifest).toEqual(heldReadManifest(owner.did));
    const prefix = heldPrefix(owner.did);
    expect((await reader.list({ prefix: 'v1/held/' })).ok).toBe(false);
    expect((await reader.list({ prefix: '' })).ok).toBe(false);
    expect((await reader.list()).ok).toBe(false);
    expect((await reader.get('v1/other/key')).ok).toBe(false);
    expect((await reader.get(prefix)).ok).toBe(false);
    expect(calls.map((call) => call.op)).toEqual(['signIn']);
    await reader.list({ prefix, limit: 16 });
    await reader.get(`${prefix}${'A'.repeat(43)}`);
    expect(calls.slice(1)).toEqual([
      { op: 'list', args: [{ prefix, limit: 16 }] },
      { op: 'get', args: [`${prefix}${'A'.repeat(43)}`, { prefix: '' }] },
    ]);
  });

  test('a write goes to the exact key alone', async () => {
    const owner = newAccount();
    const { calls, created, createNode } = recordingNode();
    const key = heldRecordKey(owner.did, 'B'.repeat(43));
    expect(await putHeldRecord({ host: TINYCLOUD, privateKey: owner.privateKey, exactKey: key, record: { r: 1 }, createNode })).toBe(true);
    expect(created[0]!.manifest).toEqual(heldWriteManifest(key));
    expect(created[0]!.userNode).toBe(false);
    expect(calls).toEqual([{ op: 'signIn', args: [] }, { op: 'put', args: [key, { r: 1 }, { prefix: '' }] }]);
  });
});

describe('credentials space location', () => {
  const owner = newAccount();
  const space = accountSpaceUri(owner.address, 'credentials');
  const record = (nodes: { did: string; url: string; mode?: 'read-write' | 'read-only' }[]): LocationRecordV2 => ({
    version: 2,
    subject: owner.did,
    nodes: nodes.map(({ did, url }) => ({ did, url })),
    spaces: [{ space, nodes: nodes.map(({ did, mode }) => ({ did, mode: mode ?? 'read-write' })) }],
    encryptionNode: null,
    updated_at: '2026-12-01T00:00:00Z',
    sequence: 1,
    signature: '0x',
  });
  const trusted = async (node: { did: string }) => node.did === 'did:key:tinycloud';

  test('a confirmed TinyCloud node is read directly', async () => {
    const location = await credentialsSpaceLocation(record([{ did: 'did:key:tinycloud', url: TINYCLOUD }]), owner.address, null, trusted, TINYCLOUD);
    expect(location).toEqual({ trustedHost: TINYCLOUD, ownNodeHost: null });
  });

  test('another node is read only when it is the node the owner chose for their account', async () => {
    const nodes = [{ did: 'did:key:own', url: 'https://node.alex.example' }];
    expect(await credentialsSpaceLocation(record(nodes), owner.address, 'https://node.alex.example', trusted, TINYCLOUD))
      .toEqual({ trustedHost: null, ownNodeHost: 'https://node.alex.example' });
    expect(await credentialsSpaceLocation(record(nodes), owner.address, 'https://other.example', trusted, TINYCLOUD))
      .toEqual({ trustedHost: null, ownNodeHost: null });
    expect(await credentialsSpaceLocation(record(nodes), owner.address, null, trusted, TINYCLOUD))
      .toEqual({ trustedHost: null, ownNodeHost: null });
  });

  test('a read-only copy, or no record, is not a place to read from', async () => {
    expect(await credentialsSpaceLocation(record([{ did: 'did:key:tinycloud', url: TINYCLOUD, mode: 'read-only' }]), owner.address, null, trusted, TINYCLOUD))
      .toEqual({ trustedHost: null, ownNodeHost: null });
    expect(await credentialsSpaceLocation(null, owner.address, null, trusted, TINYCLOUD)).toEqual({ trustedHost: null, ownNodeHost: null });
  });
});
