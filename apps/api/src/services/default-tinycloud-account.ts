// OpenKey's default TinyCloud account for a signed-in owner (TC-4593): finds the owner's canonical managed key and
// schedules `scheduleDefaultTinyCloudAccount` for it in the background. Called where the owner is signed in to OpenKey
// (the key list the connect and sign widgets read, an approval from any app). Every rule (Auto-Sign on, no own node,
// the kill switch, the retry pace) is `ensureDefaultTinyCloudAccount`'s. Never throws, never waits.
import type { PrismaClient } from '@openkey/db';
import { unsealManagedKey } from './managed-key-signing';
import { defaultTinyCloudAccountEnabled, scheduleDefaultTinyCloudAccount } from './tinycloud-bootstrap-registry';

type DefaultAccountPrisma = Pick<PrismaClient, 'user' | 'tinyCloudBootstrapState' | 'accountSetupRequest' | 'ethereumKey'>;

export function scheduleDefaultTinyCloudAccountForUser(prisma: DefaultAccountPrisma, userId: string): void {
  try {
    if (!defaultTinyCloudAccountEnabled()) return;
  } catch {
    return;
  }
  void Promise.resolve()
    .then(async () => {
      const key = await prisma.ethereumKey.findFirst({
        where: { custody: 'PERSONAL', userId, isCanonicalTinyCloud: true, keyType: 'MANAGED', archivedAt: null, sealedBlob: { not: null } },
        select: { id: true, userId: true, address: true, keyType: true, sealedBlob: true, sealingContext: true, isCanonicalTinyCloud: true },
      });
      if (!key?.sealedBlob) return;
      const blob = key.sealedBlob;
      scheduleDefaultTinyCloudAccount({
        prisma,
        userId,
        key: { id: key.id, address: key.address, keyType: key.keyType, isCanonicalTinyCloud: key.isCanonicalTinyCloud },
        privateKey: () => unsealManagedKey(key, blob),
      });
    })
    .catch(() => undefined);
}
