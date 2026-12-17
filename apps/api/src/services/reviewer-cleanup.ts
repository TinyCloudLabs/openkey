import { randomUUID } from 'node:crypto';
import type { Prisma, PrismaClient } from '@openkey/db';
import { log, logReviewerCleanup, withScheduledLogContext } from '../log';
import { REVIEWER_MAX_SECONDS, type ReviewerBinding } from './reviewer-accounts';
import { withSweepLease, type SweepLeaseOptions } from './sweep-lease';

// Call under the binding lock, before releasing any writer artifact. Ordinary
// holds retain this high-water mark across epochs; only a fresh owner resets it.
export async function recordReviewerWriter(tx: Prisma.TransactionClient, binding: ReviewerBinding, expiresAt: Date) {
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt <= new Date()
    || expiresAt.getTime() > Date.now() + REVIEWER_MAX_SECONDS * 1000) {
    throw new Error('Reviewer writer lifetime refused');
  }
  await tx.reviewerAccount.update({ where: { store: binding.store }, data: {
    writerExpiresAt: new Date(Math.max(expiresAt.getTime(), binding.writerExpiresAt?.getTime() ?? 0)),
  } });
}

// The key leaves ethereum_key, so generic signers cannot resolve it. This row
// deliberately survives deletion of the account. Never copy it back to a user.
export async function retireReviewerOwner(tx: Prisma.TransactionClient, binding: ReviewerBinding) {
  if (!binding.userId || !binding.keyId || !binding.spaceId || !binding.nodeHost) throw new Error('Reviewer retirement refused');
  const key = await tx.ethereumKey.findFirst({ where: { custody: 'PERSONAL', id: binding.keyId, userId: binding.userId } });
  if (!key?.sealedBlob) throw new Error('Reviewer retirement key unavailable');
  const retiredAt = new Date();
  const tombstoneUntil = new Date(Math.max(retiredAt.getTime(), binding.writerExpiresAt?.getTime() ?? 0));
  const boundExceeded = tombstoneUntil.getTime() > retiredAt.getTime() + REVIEWER_MAX_SECONDS * 1000;
  return tx.reviewerCleanup.create({ data: {
    id: randomUUID(), store: binding.store, ownerUserId: binding.userId,
    address: key.address, sealedBlob: key.sealedBlob, sealingContext: key.sealingContext,
    spaceId: binding.spaceId, nodeHost: binding.nodeHost, retiredAt, tombstoneUntil, boundExceeded,
  } });
}

type CleanupRow = Prisma.ReviewerCleanupGetPayload<Record<string, never>>;
// The adapter has no arbitrary-message or delegation method. It owns both
// enumeration and deletion; unknown pagination or SQL prefixes must fail.
export interface ReviewerCleanupAdapter {
  completeEnumeration: boolean;
  wipe(row: CleanupRow): Promise<void>;
  empty(row: CleanupRow): Promise<boolean>;
}

export async function runReviewerCleanup(
  database: PrismaClient,
  adapter: ReviewerCleanupAdapter,
  leaseOptions?: SweepLeaseOptions,
): Promise<void> {
  await withSweepLease(database, 'reviewer_cleanup', async (lease) => {
    const now = new Date();
    const due = await database.reviewerCleanup.findMany({
      where: { completedAt: null, retryAt: { lte: now }, OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }] },
      take: 10, orderBy: { retryAt: 'asc' },
    });
    for (const candidate of due) {
      if (lease.lost) break;
      const claimNow = new Date();
      const leaseUntil = new Date(claimNow.getTime() + 60_000);
      const claim = await database.reviewerCleanup.updateMany({ where: {
        id: candidate.id, completedAt: null, OR: [{ leaseUntil: null }, { leaseUntil: { lte: claimNow } }],
      }, data: { leaseUntil, attempts: { increment: 1 } } });
      if (claim.count !== 1) continue;
      try {
        const row = await database.reviewerCleanup.findUniqueOrThrow({ where: { id: candidate.id } });
        if (row.boundExceeded) {
          await database.reviewerCleanup.updateMany({ where: { id: row.id, leaseUntil }, data: { retryAt: new Date('9999-12-31T00:00:00Z'), leaseUntil: null } });
          logReviewerCleanup('bound_exceeded', row.spaceId);
          continue;
        }
        if (!row.sealedBlob) throw new Error('Reviewer cleanup retained');
        await adapter.wipe(row);
        const final = row.tombstoneUntil.getTime() <= Date.now();
        if (adapter.completeEnumeration !== true && final) {
          // TC-2817/TC-2779 must explicitly unpark these after complete SQL
          // enumeration exists. Retain the key; do not re-sign every minute.
          await database.reviewerCleanup.updateMany({ where: { id: row.id, leaseUntil }, data: {
            initialWipedAt: new Date(), retryAt: new Date('9999-12-31T00:00:00Z'), leaseUntil: null,
          } });
          logReviewerCleanup('parked', row.spaceId);
          continue;
        }
        if (final && !await adapter.empty(row)) throw new Error('Reviewer cleanup is not empty');
        // A timed-out worker cannot destroy the key after another worker claims
        // the row. Failure/retry always retains the only cleanup authority.
        if (leaseUntil.getTime() <= Date.now()) throw new Error('Reviewer cleanup lease elapsed');
        await database.reviewerCleanup.updateMany({ where: { id: row.id, leaseUntil }, data: final ? {
          sealedBlob: null, completedAt: new Date(), leaseUntil: null,
        } : {
          initialWipedAt: new Date(), retryAt: row.tombstoneUntil, leaseUntil: null,
        } });
        logReviewerCleanup(final ? 'complete' : 'initial_wipe', row.spaceId);
      } catch {
        await database.reviewerCleanup.updateMany({ where: { id: candidate.id, leaseUntil }, data: {
          retryAt: new Date(Date.now() + Math.min(3600_000, 60_000 * 2 ** Math.min(candidate.attempts, 10))), leaseUntil: null,
        } });
        const attempt = candidate.attempts + 1;
        if ((attempt & (attempt - 1)) === 0) logReviewerCleanup('retry', candidate.spaceId);
      }
    }
  }, leaseOptions);
}

let timer: ReturnType<typeof setInterval> | undefined;

/** Starts the in-process reviewer cleanup sweep. Idempotent: a second call returns the same stop function. */
export function startReviewerCleanup(
  database: PrismaClient,
  adapter: ReviewerCleanupAdapter,
  intervalMs = 60_000,
): () => void {
  if (!timer) {
    let running = false;
    const tick = async () => {
      if (running) return;
      running = true;
      try { await runReviewerCleanup(database, adapter); }
      catch { withScheduledLogContext(() => log('error', 'reviewer_cleanup')); }
      finally { running = false; }
    };
    timer = setInterval(() => { void tick(); }, intervalMs);
    timer.unref();
    void tick();
  }
  return () => {
    if (timer) clearInterval(timer);
    timer = undefined;
  };
}
