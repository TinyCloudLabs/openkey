// @ts-expect-error bun:test is supplied by the web test runner
import { describe, expect, test } from 'bun:test';
import { buildAppsAndAccessView, collapseRenewalLeases } from './apps-and-access';
import type { ConnectedIdentityApp, ConnectedMcpApp, TinyCloudManageKeyApp } from './api';
import type { RenewalLease } from './renewal-leases';

function makeLease(overrides: Partial<RenewalLease> & { leaseCid: string }): RenewalLease {
  return {
    originalCid: `orig-${overrides.leaseCid}`,
    nodeOrigin: 'https://node.tinycloud.xyz',
    approvedAt: '2026-11-15T12:00:00.000Z',
    leaseExpiresAt: '2027-02-15T12:00:00.000Z',
    grantExpiresAt: '2026-12-15T12:00:00.000Z',
    signer: 'openkey',
    reason: null,
    grantSiwe: '',
    endsOnSignOut: false,
    ...overrides,
  };
}

describe('buildAppsAndAccessView', () => {
  test('groups signing, MCP, and identity entries sharing an origin or clientId into one app group', () => {
    const tinyCloudApps: TinyCloudManageKeyApp[] = [{
      clientId: 'client-courier',
      name: 'Courier',
      uri: 'https://courier.example.test/app',
      icon: 'https://courier.example.test/icon.png',
      disabled: false,
      enabled: true,
      nativeDelegation: true,
      activeNativeGrants: 2,
      status: 'ENABLED',
    }];
    const mcpApps: ConnectedMcpApp[] = [{
      kind: 'mcp',
      consentId: 'mcp-1',
      clientId: 'client-courier-mcp',
      name: 'Courier MCP',
      uri: 'https://courier.example.test/mcp',
      host: 'courier.example.test',
      icon: null,
      connectedAt: '2026-11-01T12:00:00.000Z',
      scopes: ['openid', 'tinycloud:mcp'],
    }];
    const identityApps: ConnectedIdentityApp[] = [{
      kind: 'identity',
      consentId: 'id-1',
      clientId: 'client-viewer',
      name: 'Address Viewer',
      uri: 'https://viewer.example.test',
      host: 'viewer.example.test',
      icon: null,
      connectedAt: '2026-11-02T12:00:00.000Z',
      scopes: ['openid', 'tinycloud:identity'],
    }];

    const view = buildAppsAndAccessView({
      tinyCloudApps,
      mcpApps,
      identityApps,
      renewalLeases: [],
    });

    expect(view.groups).toHaveLength(2);
    expect(view.groups[0]).toMatchObject({
      id: 'origin:courier.example.test',
      name: 'Courier',
      host: 'courier.example.test',
      clientIds: ['client-courier', 'client-courier-mcp'],
    });
    expect(view.groups[0]!.tinyCloudApps).toHaveLength(1);
    expect(view.groups[0]!.mcpApps).toHaveLength(1);
    expect(view.groups[1]).toMatchObject({
      id: 'origin:viewer.example.test',
      name: 'Address Viewer',
      host: 'viewer.example.test',
    });
    expect(view.groups[1]!.identityApps).toHaveLength(1);
    expect(view.otherLeaseBuckets).toEqual([]);
  });

  test('nests matching renewal leases under their app and places unmatched CLI/device leases in Other renewing permissions', () => {
    const tinyCloudApps: TinyCloudManageKeyApp[] = [{
      clientId: 'client-courier',
      name: 'Courier',
      uri: 'https://courier.example.test',
      icon: null,
      disabled: false,
      enabled: true,
      nativeDelegation: true,
      activeNativeGrants: 1,
      status: 'ENABLED',
    }];
    const leases: RenewalLease[] = [
      makeLease({
        leaseCid: 'lease-origin-match',
        reason: 'Inbox sync',
        grantSiwe: 'courier.example.test wants you to sign in with your Ethereum account:\n0x1111111111111111111111111111111111111111\n\nURI: https://courier.example.test',
      }),
      makeLease({
        leaseCid: 'lease-reason-match',
        reason: 'Courier keeps your drafts synced',
        grantSiwe: 'example.com wants you to sign in with your Ethereum account:\n0x1111111111111111111111111111111111111111',
      }),
      makeLease({
        leaseCid: 'lease-cli',
        reason: 'CLI backup worker',
        grantSiwe: 'cli.tinycloud.xyz wants you to sign in with your Ethereum account:\n0x1111111111111111111111111111111111111111',
      }),
    ];

    const view = buildAppsAndAccessView({
      tinyCloudApps,
      mcpApps: [],
      identityApps: [],
      renewalLeases: leases,
    });

    expect(view.groups).toHaveLength(1);
    expect(view.groups[0]!.leaseBuckets.map((bucket) => bucket.latest.leaseCid)).toEqual([
      'lease-origin-match',
      'lease-reason-match',
    ]);
    expect(view.otherLeaseBuckets.map((bucket) => bucket.latest.leaseCid)).toEqual(['lease-cli']);
  });

  test('collapses duplicate or superseded leases per (nodeOrigin, reason/app) with the newest lease visible first', () => {
    const buckets = collapseRenewalLeases([
      makeLease({ leaseCid: 'old-1', approvedAt: '2026-11-01T12:00:00.000Z', reason: 'Sync inbox' }),
      makeLease({ leaseCid: 'newest', approvedAt: '2026-11-20T12:00:00.000Z', reason: 'Sync inbox' }),
      makeLease({ leaseCid: 'old-2', approvedAt: '2026-11-10T12:00:00.000Z', reason: '  sync inbox  ' }),
      makeLease({ leaseCid: 'other-node', nodeOrigin: 'https://node-b.tinycloud.xyz', approvedAt: '2026-11-05T12:00:00.000Z', reason: 'Sync inbox' }),
      makeLease({ leaseCid: 'other-reason', approvedAt: '2026-11-12T12:00:00.000Z', reason: 'Sync calendar' }),
    ]);

    expect(buckets).toHaveLength(3);
    expect(buckets[0]!.latest.leaseCid).toBe('newest');
    expect(buckets[0]!.older.map((lease) => lease.leaseCid)).toEqual(['old-2', 'old-1']);
    expect(buckets[1]!.latest.leaseCid).toBe('other-reason');
    expect(buckets[1]!.older).toEqual([]);
    expect(buckets[2]!.latest.leaseCid).toBe('other-node');
    expect(buckets[2]!.older).toEqual([]);
  });

  test('treats missing or non-array collections as empty without throwing', () => {
    const view = buildAppsAndAccessView({
      tinyCloudApps: undefined,
      mcpApps: null,
      identityApps: undefined,
      renewalLeases: undefined,
    });
    expect(view).toEqual({ groups: [], otherLeaseBuckets: [] });
    expect(collapseRenewalLeases(undefined)).toEqual([]);
    expect(collapseRenewalLeases(null)).toEqual([]);
  });
});
