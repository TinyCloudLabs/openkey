// TC-1441: the 60-second key export sweep.
//
// Each state change is a single short statement (or a short transaction) that holds no lock across network I/O:
// emails go out between statements with deterministic idempotency keys, and the *SentAt stamps land afterwards
// with a compare-and-set, so a crash between the two only repeats an idempotent send. No statement here locks a
// "user" row, so the sweep cannot invert the "user" -> "session" -> "key_export_request" order the request,
// claim and cancel paths take.
import type { PrismaClient } from '@openkey/db';
import { log } from '../log';
import { writeAuditEvent } from './key-export-2fa';
import { mintCancelToken, sendCompletionAlert, type KeyExportDeps } from './key-export';
import { reminderMail, unlockMail } from './key-export-notifications';
import { withSweepLease, type SweepLeaseOptions } from './sweep-lease';

const NOTIFYING_TIMEOUT_MS = 60_000;
const TOKEN_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const BATCH = 100;

export type SweepReport = {
  stuckCancelled: number; reminders: number; unlocked: number; unlockAlerts: number; completionAlerts: number; expired: number; pruned: number;
};

type Row = { id: string; userId: string; keyId: string; keyAddress: string; unlockAt: Date; claimExpiresAt: Date; initialAlertSentAt: Date | null };

async function mailContext(db: PrismaClient, row: Row) {
  const [user, key] = await Promise.all([
    db.user.findUnique({ where: { id: row.userId }, select: { email: true } }),
    db.ethereumKey.findFirst({ where: { id: row.keyId, custody: 'PERSONAL' }, select: { label: true } }),
  ]);
  const unlockAt = row.initialAlertSentAt
    ? new Date(Math.max(row.unlockAt.getTime(), row.initialAlertSentAt.getTime() + 24 * 60 * 60 * 1000)) : row.unlockAt;
  return {
    email: user?.email ?? null,
    context: { exportId: row.id, keyId: row.keyId, keyLabel: key?.label ?? null, keyAddress: row.keyAddress, unlockAt, claimExpiresAt: row.claimExpiresAt },
  };
}

function emptySweepReport(): SweepReport {
  return { stuckCancelled: 0, reminders: 0, unlocked: 0, unlockAlerts: 0, completionAlerts: 0, expired: 0, pruned: 0 };
}

async function runKeyExportSweepWithLease(deps: KeyExportDeps, leaseOptions?: SweepLeaseOptions) {
  const db = deps.db;
  return withSweepLease(db, 'key_export', async (lease) => {
    const report = emptySweepReport();

    // 1. Fail closed: a NOTIFYING row whose T+0 alert never landed within 60s is cancelled.
    const stuck = await db.$queryRaw<Row[]>`
      UPDATE "key_export_request"
         SET "status" = 'CANCELLED', "cancelledAt" = clock_timestamp(), "cancelledReason" = 'initial_alert_failed', "updatedAt" = clock_timestamp()
       WHERE "status" = 'NOTIFYING' AND "requestedAt" < clock_timestamp() - ${`${NOTIFYING_TIMEOUT_MS / 1000} seconds`}::interval
      RETURNING id, "userId", "keyId", "keyAddress", "unlockAt", "claimExpiresAt", "initialAlertSentAt"`;
    for (const row of stuck) {
      await db.keyExportCancelToken.updateMany({ where: { exportId: row.id, consumedAt: null }, data: { consumedAt: new Date() } });
      await writeAuditEvent(db, { userId: row.userId, exportId: row.id, keyId: row.keyId, eventType: 'CANCELLED', actor: 'sweep', metadata: { reason: 'initial_alert_failed' } });
      log('warn', 'key_export_alert_failed', 'notification_delivery_failed');
    }
    report.stuckCancelled = stuck.length;

    if (lease.lost) return report;

    // 2. Expire whatever passed its claim deadline (the trigger re-checks the clock).
    const expired = await db.$queryRaw<Row[]>`
      UPDATE "key_export_request"
         SET "status" = 'EXPIRED', "expiredAt" = clock_timestamp(), "updatedAt" = clock_timestamp()
       WHERE "status" IN ('PENDING_TIMELOCK', 'READY_TO_CLAIM') AND "claimExpiresAt" <= clock_timestamp()
      RETURNING id, "userId", "keyId", "keyAddress", "unlockAt", "claimExpiresAt", "initialAlertSentAt"`;
    for (const row of expired) {
      await db.keyExportCancelToken.updateMany({ where: { exportId: row.id, consumedAt: null }, data: { consumedAt: new Date() } });
      await writeAuditEvent(db, { userId: row.userId, exportId: row.id, keyId: row.keyId, eventType: 'EXPIRED', actor: 'sweep' });
      log('info', 'key_export_expired');
    }
    report.expired = expired.length;

    if (lease.lost) return report;

    // 3. T+12h reminder, while more than an hour of the timelock remains.
    const remind = await db.$queryRaw<Row[]>`
      SELECT id, "userId", "keyId", "keyAddress", "unlockAt", "claimExpiresAt", "initialAlertSentAt" FROM "key_export_request"
       WHERE "status" = 'PENDING_TIMELOCK' AND "reminder12hSentAt" IS NULL AND "initialAlertSentAt" IS NOT NULL
         AND "requestedAt" <= clock_timestamp() - interval '12 hours'
         AND GREATEST("unlockAt", "initialAlertSentAt" + interval '24 hours') > clock_timestamp() + interval '1 hour'
       LIMIT ${BATCH}`;
    for (const row of remind) {
      if (lease.lost) return report;
      const { email, context } = await mailContext(db, row);
      if (!email) continue;
      try {
        const token = await mintCancelToken(db, row.id, row.userId, 'reminder_12h', new Date(row.claimExpiresAt.getTime() + 60 * 60 * 1000));
        const sent = await deps.mailer(reminderMail(email, context, token));
        const stamped = await db.keyExportRequest.updateMany({
          where: { id: row.id, reminder12hSentAt: null }, data: { reminder12hSentAt: new Date(), reminder12hMessageId: sent.id },
        });
        if (stamped.count === 1) {
          await writeAuditEvent(db, { userId: row.userId, exportId: row.id, keyId: row.keyId, eventType: 'REMINDER_12H', actor: 'sweep' });
          report.reminders++;
        }
      } catch {
        log('warn', 'key_export_alert_failed', 'notification_delivery_failed');
      }
    }

    if (lease.lost) return report;

    // 4. Unlock: PENDING_TIMELOCK -> READY_TO_CLAIM once 24h have passed since the T+0 alert (trigger re-checks).
    const unlocked = await db.$queryRaw<Row[]>`
      UPDATE "key_export_request"
         SET "status" = 'READY_TO_CLAIM', "updatedAt" = clock_timestamp()
       WHERE "status" = 'PENDING_TIMELOCK' AND "initialAlertSentAt" IS NOT NULL
         AND GREATEST("unlockAt", "initialAlertSentAt" + interval '24 hours') <= clock_timestamp()
         AND "claimExpiresAt" > clock_timestamp()
      RETURNING id, "userId", "keyId", "keyAddress", "unlockAt", "claimExpiresAt", "initialAlertSentAt"`;
    for (const row of unlocked) {
      await writeAuditEvent(db, { userId: row.userId, exportId: row.id, keyId: row.keyId, eventType: 'UNLOCKED', actor: 'sweep' });
      log('info', 'key_export_unlocked');
    }
    report.unlocked = unlocked.length;

    if (lease.lost) return report;

    // 5. T+24h "ready" alert for every READY_TO_CLAIM row that has not had one (including ones a claim raced).
    const ready = await db.$queryRaw<Row[]>`
      SELECT id, "userId", "keyId", "keyAddress", "unlockAt", "claimExpiresAt", "initialAlertSentAt" FROM "key_export_request"
       WHERE "status" = 'READY_TO_CLAIM' AND "unlockAlertSentAt" IS NULL LIMIT ${BATCH}`;
    for (const row of ready) {
      if (lease.lost) return report;
      const { email, context } = await mailContext(db, row);
      if (!email) continue;
      try {
        const token = await mintCancelToken(db, row.id, row.userId, 'unlock_24h', new Date(row.claimExpiresAt.getTime() + 60 * 60 * 1000));
        const sent = await deps.mailer(unlockMail(email, context, token));
        const stamped = await db.keyExportRequest.updateMany({
          where: { id: row.id, unlockAlertSentAt: null }, data: { unlockAlertSentAt: new Date(), unlockAlertMessageId: sent.id },
        });
        if (stamped.count === 1) {
          await writeAuditEvent(db, { userId: row.userId, exportId: row.id, keyId: row.keyId, eventType: 'ALERT_SENT', actor: 'sweep', metadata: { purpose: 'unlock_24h' } });
          report.unlockAlerts++;
        }
      } catch {
        log('warn', 'key_export_alert_failed', 'notification_delivery_failed');
      }
    }

    if (lease.lost) return report;

    // 6. Retry completion alerts a post-commit send missed.
    const done = await db.keyExportRequest.findMany({
      where: { status: 'COMPLETED', completionAlertSentAt: null, claimedAt: { gt: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000) } },
      select: { id: true }, take: BATCH,
    });
    for (const row of done) {
      if (lease.lost) return report;
      try {
        await sendCompletionAlert(deps, row.id);
        report.completionAlerts++;
      } catch {
        log('warn', 'key_export_alert_failed', 'notification_delivery_failed');
      }
    }

    if (lease.lost) return report;

    // 7. Prune cancel tokens a week past expiry.
    report.pruned = (await db.keyExportCancelToken.deleteMany({ where: { expiresAt: { lt: new Date(Date.now() - TOKEN_RETENTION_MS) } } })).count;
    return report;
  }, leaseOptions);
}

export async function runKeyExportSweep(deps: KeyExportDeps, leaseOptions?: SweepLeaseOptions): Promise<SweepReport> {
  const leased = await runKeyExportSweepWithLease(deps, leaseOptions);
  return leased.acquired ? leased.value : emptySweepReport();
}

/** Boots the sweep: 60s interval, unref'd, off under tests, kill switch OPENKEY_KEY_EXPORT_SWEEP=off read per tick. */
export function startKeyExportSweep(deps: KeyExportDeps): () => void {
  let running = false;
  const tick = async () => {
    if (running || process.env.OPENKEY_KEY_EXPORT_SWEEP === 'off') return;
    running = true;
    try {
      const leased = await runKeyExportSweepWithLease(deps);
      if (leased.acquired) log('debug', 'key_export_sweep_tick');
    } catch {
      log('error', 'key_export_sweep_failed');
    } finally {
      running = false;
    }
  };
  const timer = setInterval(() => { void tick(); }, 60_000);
  timer.unref();
  void tick();
  return () => clearInterval(timer);
}
