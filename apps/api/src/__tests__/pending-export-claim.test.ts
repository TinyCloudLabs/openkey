// TC-1441: the `pending_key_export` userinfo claim goes to allowlisted TinyCloud One client ids only, and its
// cancel_url is the tokenless, signed-in export page.
import { describe, expect, test } from 'bun:test';
import {
  exportPageUrl,
  isTinyCloudOneClient,
  pendingKeyExportClaim,
  tinyCloudOneClientIds,
} from '../services/pending-export-claim';

const requestedAt = new Date('2026-12-10T10:00:00.000Z');
const unlockAt = new Date('2026-12-11T10:00:00.000Z');
const row = {
  id: 'exp_1', keyId: 'key/1', keyAddress: '0x1111111111111111111111111111111111111111', status: 'PENDING_TIMELOCK',
  requestedAt, unlockAt, claimExpiresAt: new Date('2026-12-12T10:00:00.000Z'),
  // The alert went out 5 minutes late: the export opens 24 hours after it, not at unlockAt.
  initialAlertSentAt: new Date('2026-12-10T10:05:00.000Z'),
};

function fakeDb(active: typeof row | null) {
  const reads: string[] = [];
  return {
    reads,
    db: {
      keyExportRequest: { findFirst: async () => { reads.push('key_export_request'); return active; } },
      ethereumKey: { findFirst: async () => { reads.push('ethereum_keys'); return { label: 'Main' }; } },
    } as never,
  };
}

const env = (ids: string | undefined) => ({ OPENKEY_TINYCLOUD_ONE_CLIENT_IDS: ids, WEBAUTHN_ORIGIN: 'https://openkey.so' }) as NodeJS.ProcessEnv;

describe('TinyCloud One client allowlist', () => {
  test('parses a comma-separated list, ignoring blanks; unset or empty allows no client', () => {
    expect([...tinyCloudOneClientIds(env(' one-web , one-ios ,,'))]).toEqual(['one-web', 'one-ios']);
    expect(tinyCloudOneClientIds(env(undefined)).size).toBe(0);
    expect(tinyCloudOneClientIds(env('')).size).toBe(0);
    expect(isTinyCloudOneClient('one-web', env('one-web'))).toBe(true);
    expect(isTinyCloudOneClient('one-web-2', env('one-web'))).toBe(false);
    expect(isTinyCloudOneClient('', env(''))).toBe(false);
    expect(isTinyCloudOneClient(undefined, env('one-web'))).toBe(false);
  });
});

describe('pendingKeyExportClaim', () => {
  test('a client that is not allowlisted gets no claim at all, and nothing is read', async () => {
    const { db, reads } = fakeDb(row);
    expect(await pendingKeyExportClaim(db, 'user_1', 'third-party-with-keys-scope', env('one-web'))).toBeUndefined();
    expect(await pendingKeyExportClaim(db, 'user_1', undefined, env('one-web'))).toBeUndefined();
    expect(await pendingKeyExportClaim(db, 'user_1', 'one-web', env(''))).toBeUndefined();
    expect(reads).toEqual([]);
  });

  test('an allowlisted client gets null when no export is pending', async () => {
    const { db } = fakeDb(null);
    expect(await pendingKeyExportClaim(db, 'user_1', 'one-web', env('one-web'))).toBeNull();
  });

  test('an allowlisted client gets unlock time, address and a tokenless cancel_url', async () => {
    const previous = process.env.WEBAUTHN_ORIGIN;
    process.env.WEBAUTHN_ORIGIN = 'https://openkey.so';
    try {
      const { db } = fakeDb(row);
      const claim = await pendingKeyExportClaim(db, 'user_1', 'one-web', env('one-web,one-ios'));
      expect(claim).toEqual({
        unlock_at: '2026-12-11T10:05:00.000Z',
        key_address: row.keyAddress,
        cancel_url: 'https://openkey.so/dashboard/keys/key%2F1/export',
      });
      const url = new URL(claim!.cancel_url);
      expect(url.hash).toBe('');
      expect(url.search).toBe('');
      expect(claim!.cancel_url).not.toContain('token');
    } finally {
      if (previous === undefined) delete process.env.WEBAUTHN_ORIGIN;
      else process.env.WEBAUTHN_ORIGIN = previous;
    }
  });

  test('exportPageUrl drops any query or fragment from the configured origin', () => {
    expect(exportPageUrl('abc', 'https://openkey.so/?x=1#token=nope')).toBe('https://openkey.so/dashboard/keys/abc/export');
  });
});
