import { afterEach, beforeEach, expect, test } from 'bun:test';
import { mockModules } from './mock-module';

// The address kind on each feed event: 'generated' only when the stored kinds vouch for it, 'external' otherwise.
type Row = { id: bigint; addresses: string[]; addressKinds?: string[]; deletedAt: Date };
const rows: Row[] = [];
const routeDatabase = {
  accountDeletionEvent: {
    async findMany({ where, take }: { where: { id: { gt: bigint } }; orderBy: { id: 'asc' }; take: number }) {
      return rows.filter((row) => row.id > where.id.gt).sort((a, b) => (a.id < b.id ? -1 : 1)).slice(0, take);
    },
  },
};
await mockModules({ '@openkey/db': () => ({ createPrismaClient: () => routeDatabase }) });
const { accountDeletionFeedRouter } = await import('../routes/account-deletion-feed?tc4416kind' as string);

// Built at runtime: a fixed credential-shaped literal does not belong in a fixture.
const BEARER = 'tb' + 'ab'.repeat(16);
const envKeys = ['OPENKEY_ACCOUNT_DELETIONS_READ_TOKEN', 'BETTER_AUTH_URL'] as const;
const savedEnv = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
beforeEach(() => {
  process.env.OPENKEY_ACCOUNT_DELETIONS_READ_TOKEN = BEARER;
  process.env.BETTER_AUTH_URL = 'https://api.openkey.test';
  rows.length = 0;
});
afterEach(() => {
  for (const key of envKeys) {
    if (savedEnv[key] === undefined) delete process.env[key]; else process.env[key] = savedEnv[key];
  }
});

const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
const read = async () => {
  const response = await accountDeletionFeedRouter.request('/', { headers: { Authorization: `Bearer ${BEARER}` } });
  expect(response.status).toBe(200);
  return (await response.json() as { events: Array<{ addresses: string[]; address_kind: string[] }> }).events;
};
const at = new Date('2026-11-01T00:00:00.000Z');

test('the stored kinds go out one per address, in the address order', async () => {
  rows.push({ id: 1n, addresses: [address(1), address(2), address(3)], addressKinds: ['generated', 'external', 'generated'], deletedAt: at });
  rows.push({ id: 2n, addresses: [address(4)], addressKinds: ['external'], deletedAt: at });
  const events = await read();
  expect(events.map((event) => event.address_kind)).toEqual([['generated', 'external', 'generated'], ['external']]);
});

test('a row with no kinds (the old shape, or an empty list) reports every address as external', async () => {
  rows.push({ id: 1n, addresses: [address(1), address(2)], deletedAt: at });
  rows.push({ id: 2n, addresses: [address(3), address(4)], addressKinds: [], deletedAt: at });
  expect((await read()).map((event) => event.address_kind)).toEqual([['external', 'external'], ['external', 'external']]);
});

test('kinds that do not line up with the addresses, or name anything else, never reach the feed as generated', async () => {
  rows.push({ id: 1n, addresses: [address(1), address(2)], addressKinds: ['generated'], deletedAt: at });
  rows.push({ id: 2n, addresses: [address(3)], addressKinds: ['generated', 'generated'], deletedAt: at });
  rows.push({ id: 3n, addresses: [address(4), address(5)], addressKinds: ['generated', 'managed'], deletedAt: at });
  rows.push({ id: 4n, addresses: [address(6)], addressKinds: ['GENERATED'], deletedAt: at });
  rows.push({ id: 5n, addresses: [address(7)], addressKinds: null as unknown as string[], deletedAt: at });
  const events = await read();
  expect(events.map((event) => event.address_kind)).toEqual([
    ['external', 'external'], ['external'], ['external', 'external'], ['external'], ['external'],
  ]);
  expect(events.every((event) => event.address_kind.length === event.addresses.length)).toBe(true);
});

test('the event adds only address_kind to what it carried: no key type, id or label of the account', async () => {
  rows.push({ id: 1n, addresses: [address(1)], addressKinds: ['generated'], deletedAt: at });
  const events = await read() as unknown as Array<Record<string, unknown>>;
  expect(Object.keys(events[0]!).sort()).toEqual(['address_kind', 'addresses', 'deletedAt', 'id']);
});
