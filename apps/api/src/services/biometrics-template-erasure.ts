// Erasing the owner's stored voiceprint template from their `:biometrics` space on the TinyCloud node, for
// "Delete my voiceprint", withdrawal purges, the retention sweep and account deletion. When the ledger shows no
// template stored since the last purge, there is nothing on the node, and no node call is made.
import type { PrismaClient } from '@openkey/db';
import { SEALED_UNDER_OWN_KEY, WRITE_STARTED, type BiometricConsentRecordRow } from './biometrics-consent';
import type { OwnerKey } from './biometrics-consent-link';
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
 * Whether the stored template is one OpenKey can match against: sealed under its own key, by a write that completed.
 * Anything else that may be on the node (one enrolled before TC-4655, a write that failed) is never opened, counts as
 * no voiceprint, and stays stored (`hasStoredTemplate`) until it is deleted.
 */
export function hasUsableTemplate(records: readonly Pick<BiometricConsentRecordRow, 'eventType' | 'storageOutcome'>[]): boolean {
  let usable = false;
  for (const record of records) {
    if (record.eventType === 'template_stored') usable = record.storageOutcome === SEALED_UNDER_OWN_KEY;
    if (record.eventType === 'template_purged' || record.eventType === 'template_store_failed') usable = false;
  }
  return usable;
}

/** How long a recorded write counts as running when nothing was recorded after it: well past any node write. */
export const TEMPLATE_WRITE_LEASE_MS = 5 * 60_000;

/**
 * Whether a template may be on its way to the node right now. Until that write is over (or its process is long gone),
 * no purge is recorded and no other write starts: a delete could come before what it is meant to delete.
 */
export function templateWriteRunning(
  records: readonly Pick<BiometricConsentRecordRow, 'eventType' | 'storageOutcome' | 'createdAt'>[],
  at: Date,
): boolean {
  let startedAt: Date | null = null;
  for (const record of records) {
    if (record.eventType === 'template_stored') startedAt = record.storageOutcome === WRITE_STARTED ? record.createdAt : null;
    if (record.eventType === 'template_purged' || record.eventType === 'template_store_failed') startedAt = null;
  }
  return startedAt !== null && at.getTime() - startedAt.getTime() < TEMPLATE_WRITE_LEASE_MS;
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
  /** The owner's managed key, when the caller already holds it: the account may be gone by now. */
  key?: OwnerKey;
}) => Promise<'deleted' | 'absent'>;

/**
 * Destroys the voiceprint's key and deletes the template with the owner's managed key, on the node it was stored on;
 * throws unless that node confirms both (an unreachable or refused node fails the purge, so nothing is recorded).
 */
export function nodeTemplateEraser(
  database: Pick<PrismaClient, 'ethereumKey'>,
  store: () => BiometricsTemplateStore = () => biometricsTemplateStoreFromEnv(),
): EraseStoredTemplate {
  return async ({ userId, templateStored, storageHost, key: held }) => {
    if (!templateStored) return 'absent';
    const key = held ?? await database.ethereumKey.findFirst({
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
