import { expect, test } from 'bun:test';
import { accountDeletionAddressKind, recordAccountDeletionEvent, type AccountDeletionEventTransaction } from '../services/account-deletion-event';

// Which kind an event records for a key: 'generated' only for a MANAGED key (OpenKey made it inside the TEE),
// 'external' for a linked wallet and for anything that is not certainly MANAGED.

test('only a MANAGED key is generated; a linked wallet, any other value and a missing one are external', () => {
  expect(accountDeletionAddressKind('MANAGED')).toBe('generated');
  for (const other of ['EXTERNAL', 'managed', 'Managed', '', 'HARDWARE', null, undefined]) expect(accountDeletionAddressKind(other)).toBe('external');
});

const recordFor = async (keys: Array<{ address: string; keyType: string | null }>) => {
  const created: Array<{ addresses: string[]; addressKinds: string[]; deletedAt: Date }> = [];
  let selected: unknown;
  const transaction = {
    ethereumKey: { findMany: async (args: { select: unknown }) => { selected = args.select; return keys; } },
    $queryRaw: async () => [],
    accountDeletionEvent: { create: async ({ data }: { data: (typeof created)[number] }) => { created.push(data); return data; } },
  } as unknown as AccountDeletionEventTransaction;
  await recordAccountDeletionEvent(transaction, 'user-1');
  return { created, selected };
};

test('the event records one kind per address, in the same order, for managed, archived and linked keys alike', async () => {
  const { created, selected } = await recordFor([
    { address: '0xaaa', keyType: 'MANAGED' },
    { address: '0xbbb', keyType: 'EXTERNAL' },
    { address: '0xccc', keyType: 'MANAGED' },
  ]);
  expect(created).toHaveLength(1);
  expect(created[0]!.addresses).toEqual(['0xaaa', '0xbbb', '0xccc']);
  expect(created[0]!.addressKinds).toEqual(['generated', 'external', 'generated']);
  // Reads the type and the address, never the sealed material.
  expect(selected).toEqual({ address: true, keyType: true });
});

test('a key of a type this code does not know is recorded as external', async () => {
  const { created } = await recordFor([{ address: '0xaaa', keyType: 'SOMETHING_NEW' }, { address: '0xbbb', keyType: null }]);
  expect(created[0]!.addressKinds).toEqual(['external', 'external']);
});

test('an account with no key writes no event', async () => {
  expect((await recordFor([])).created).toEqual([]);
});
