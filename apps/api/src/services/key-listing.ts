import type { PrismaClient } from '@openkey/db';
import { isPrimaryKey } from './primary-key';

type KeyListingPrisma = Pick<PrismaClient, 'ethereumKey'>;

/** Query a user's keys ordered by index with computed `isPrimary` flag. */
export async function listKeysForUser(
  database: KeyListingPrisma,
  userId: string,
  includeArchived = false,
) {
  const keys = await database.ethereumKey.findMany({
    where: {
      userId,
      ...(includeArchived ? {} : { archivedAt: null }),
    },
    select: {
      id: true,
      address: true,
      publicKey: true,
      keyType: true,
      keyIndex: true,
      label: true,
      archivedAt: true,
      createdAt: true,
      isCanonicalTinyCloud: true,
      // TC-1441: the Exported indicator. Public metadata: when the key last left OpenKey, and how often.
      lastExportedAt: true,
      exportCount: true,
    },
    orderBy: { keyIndex: 'asc' },
  });

  return keys.map(({ isCanonicalTinyCloud, ...key }) => ({
    ...key,
    isPrimary: isPrimaryKey({ ...key, isCanonicalTinyCloud }),
  }));
}
