// Erasing the owner's stored voiceprint template from their `:biometrics` space on the TinyCloud node, for
// "Delete my voiceprint", withdrawal purges, the retention sweep and account deletion. When the ledger shows no
// template stored since the last purge, there is nothing on the node, and no node call is made.
import type { PrismaClient } from '@openkey/db';
import type { BiometricConsentRecordRow } from './biometrics-consent';
import { biometricsTemplateStoreFromEnv, type BiometricsTemplateStore } from './biometrics-space-writer';

/** Whether a template was stored since the last purge or withdrawal (a withdrawal is always followed by a purge). */
export function hasStoredTemplate(records: readonly BiometricConsentRecordRow[]): boolean {
  let stored = false;
  for (const record of records) {
    if (record.eventType === 'template_stored') stored = true;
    if (record.eventType === 'template_purged' || record.eventType === 'template_store_failed') stored = false;
  }
  return stored;
}

/**
 * Deletes the `verification` rows that describe the owner's purged enrollment: use metadata (`biometric-meta:`),
 * enrolled-template metadata (`biometric:enrolled:`), and the retention sweep's activity and annual-review markers.
 * Called once `template_purged` is recorded; nothing in these rows is needed after that.
 */
export async function clearBiometricEnrollmentMetadata(database: Pick<PrismaClient, 'verification'>, userId: string): Promise<void> {
  await database.verification.deleteMany({
    where: {
      userId,
      OR: [
        { identifier: `biometric-meta:${userId}` },
        { identifier: `biometric:enrolled:${userId}` },
        { identifier: { startsWith: `biometric:activity:${userId}:` } },
        { identifier: { startsWith: `biometric:annual-review:${userId}:` } },
      ],
    },
  });
}

export class BiometricTemplateEraseError extends Error {
  constructor(readonly code: 'managed_key_missing' | 'template_erase_failed', options?: { cause?: unknown }) {
    super(code, options);
    this.name = 'BiometricTemplateEraseError';
  }
}

export type EraseStoredTemplate = (input: {
  userId: string;
  templateStored: boolean;
  /** The template's ledger host (null: TinyCloud's configured node). Always named by the caller. */
  storageHost: string | null;
}) => Promise<'deleted' | 'absent'>;

/**
 * Deletes the template with the owner's managed key, on the node it was stored on; throws unless that node confirms
 * it is gone (an unreachable or refused node fails the purge, so nothing is recorded).
 */
export function nodeTemplateEraser(
  database: Pick<PrismaClient, 'ethereumKey'>,
  store: () => BiometricsTemplateStore = () => biometricsTemplateStoreFromEnv(),
): EraseStoredTemplate {
  return async ({ userId, templateStored, storageHost }) => {
    if (!templateStored) return 'absent';
    const key = await database.ethereumKey.findFirst({
      where: { userId, custody: 'PERSONAL', keyType: 'MANAGED', isCanonicalTinyCloud: true },
      orderBy: [{ archivedAt: { sort: 'asc', nulls: 'first' } }, { createdAt: 'desc' }],
      select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
    });
    if (!key) throw new BiometricTemplateEraseError('managed_key_missing');
    try {
      return await store().deleteTemplate(key, storageHost);
    } catch (error) {
      throw new BiometricTemplateEraseError('template_erase_failed', { cause: error });
    }
  };
}
