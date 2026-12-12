// TC-1441: the key list (GET /api/keys, and the bootstrap that shares `listKeysForUser`) and the key detail
// (GET /api/keys/:keyId) report when a key was last exported and how many times, for the key page's Exported
// indicator. Sealed material never leaves with them.

import { beforeAll, describe, expect, mock, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import type { keysRouter } from '../routes/keys';
import { listKeysForUser } from '../services/key-listing';
import { mockModules, replaceModules } from './mock-module';

const user = { id: 'user_export_fields', email: 'export-fields@example.test' };
const exportedAt = new Date('2026-11-30T12:00:00.000Z');
const records = [
  {
    id: 'key_exported', userId: user.id, address: `0x${'a'.repeat(40)}`, publicKey: '0x', keyType: 'MANAGED', keyIndex: 0,
    label: 'Main', isCanonicalTinyCloud: true, archivedAt: null, createdAt: new Date('2026-01-01T00:00:00.000Z'),
    sealedBlob: 'sealed', sealingContext: 'ctx', lastExportedAt: exportedAt, exportCount: 2,
  },
  {
    id: 'key_never', userId: user.id, address: `0x${'b'.repeat(40)}`, publicKey: '0x', keyType: 'MANAGED', keyIndex: 1,
    label: null, isCanonicalTinyCloud: false, archivedAt: null, createdAt: new Date('2026-01-02T00:00:00.000Z'),
    sealedBlob: 'sealed', sealingContext: 'ctx', lastExportedAt: null, exportCount: 0,
  },
];

type Query = { where: { id?: string; userId: string; archivedAt?: null }; select: Record<string, boolean> };
const project = (key: (typeof records)[number], select: Record<string, boolean>) =>
  Object.fromEntries(Object.keys(select).filter((field) => select[field]).map((field) => [field, key[field as keyof typeof key]]));
const matches = (key: (typeof records)[number], where: Query['where']) =>
  key.userId === where.userId && (where.id === undefined || key.id === where.id) && (!('archivedAt' in where) || key.archivedAt === null);
const findMany = mock(async ({ where, select }: Query) => records.filter((key) => matches(key, where)).map((key) => project(key, select)));
const findFirst = mock(async ({ where, select }: Query) => {
  const key = records.find((candidate) => matches(candidate, where));
  return key ? project(key, select) : null;
});

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', user);
      c.set('session', { id: 'session_export_fields', userId: user.id, expiresAt: new Date(Date.now() + 60_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => ({ ethereumKey: { findMany, findFirst } }) }),
  '@openkey/tee': () => ({
    createTeeClient: () => ({ deriveKey: mock(async () => new Uint8Array(32)), isInTee: () => false }),
    seal: mock(async () => 'sealed'),
    unseal: mock(async () => '0x'),
    generatePrivateKey: () => '0x',
    getAddressFromPrivateKey: () => '0x',
  }),
  '../services/tinycloud-bootstrap': () => ({ ensureTinyCloudBootstrapForApprovedSign: mock(async () => ({ status: 'skipped' })) }),
  '../services/default-tinycloud-account': () => ({ scheduleDefaultTinyCloudAccountForUser: () => undefined }),
});

let router: typeof keysRouter;

beforeAll(async () => {
  ({ keysRouter: router } = await import('../routes/keys?keys-export-fields-isolated' as string));
});

describe('key reads expose lastExportedAt and exportCount (TC-1441)', () => {
  test('listKeysForUser selects both fields', async () => {
    const keys = await listKeysForUser({ ethereumKey: { findMany } } as never, user.id);
    expect(keys.map((key) => [key.id, key.lastExportedAt, key.exportCount])).toEqual([
      ['key_exported', exportedAt, 2],
      ['key_never', null, 0],
    ]);
  });

  test('GET /api/keys reports them per key, and no sealed material', async () => {
    const res = await router.request('/');
    expect(res.status).toBe(200);
    const { keys } = (await res.json()) as { keys: Array<Record<string, unknown>> };
    expect(keys.map((key) => [key.id, key.lastExportedAt, key.exportCount])).toEqual([
      ['key_exported', exportedAt.toISOString(), 2],
      ['key_never', null, 0],
    ]);
    for (const key of keys) {
      expect(key).not.toHaveProperty('sealedBlob');
      expect(key).not.toHaveProperty('sealingContext');
    }
  });

  test('GET /api/keys/:keyId reports them, and no sealed material', async () => {
    const res = await router.request('/key_exported');
    expect(res.status).toBe(200);
    const { key } = (await res.json()) as { key: Record<string, unknown> };
    expect(key).toMatchObject({ id: 'key_exported', lastExportedAt: exportedAt.toISOString(), exportCount: 2, isPrimary: true });
    expect(key).not.toHaveProperty('sealedBlob');
    expect(key).not.toHaveProperty('sealingContext');
    expect(key).not.toHaveProperty('isCanonicalTinyCloud');

    const never = (await (await router.request('/key_never')).json()) as { key: Record<string, unknown> };
    expect(never.key).toMatchObject({ lastExportedAt: null, exportCount: 0 });
  });
});
