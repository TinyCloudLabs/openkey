import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { log, logError, withScheduledLogContext } from '../log';

export const SWEEP_LEASE_NAMES = [
  'reviewer_cleanup',
  'tinycloud_bootstrap',
  'renewal_lease_stop',
  'native_stepup_revoke_pending',
  'key_export',
  'biometric_retention',
] as const;

export type SweepLeaseName = (typeof SWEEP_LEASE_NAMES)[number];

export type SweepLeaseDatabase = Pick<PrismaClient, '$queryRaw'>;

export interface SweepLeaseOptions {
  /** How long the lease stays valid without a heartbeat. Defaults to 90s. */
  leaseTtlMs?: number;
  /** How often the lease is renewed while work runs. Defaults to a third of `leaseTtlMs`. */
  heartbeatMs?: number;
  /** Unique lease holder identifier; defaults to a fresh UUID per attempt. */
  ownerId?: string;
}

export interface ActiveSweepLease {
  readonly name: SweepLeaseName;
  readonly ownerId: string;
  readonly signal: AbortSignal;
  readonly lost: boolean;
}

export type WithSweepLeaseResult<T> =
  | { acquired: true; value: T }
  | { acquired: false };

export const DEFAULT_SWEEP_LEASE_TTL_MS = 90_000;

/**
 * Claims a distributed DB lease for `name` using single auto-committed Postgres statements
 * (`clock_timestamp()`), renews it on a heartbeat while `work` runs, and releases it with an
 * `ownerId` fence in `finally`. Compatible with transaction-mode connection pooling and
 * automatically recoverable after a worker crash once `leaseUntil` elapses.
 */
export async function withSweepLease<T>(
  db: SweepLeaseDatabase,
  name: SweepLeaseName,
  work: (lease: ActiveSweepLease) => Promise<T>,
  options: SweepLeaseOptions = {},
): Promise<WithSweepLeaseResult<T>> {
  if (typeof db?.$queryRaw !== 'function') {
    throw new Error('Sweep lease database requires $queryRaw');
  }
  const leaseTtlMs = options.leaseTtlMs ?? DEFAULT_SWEEP_LEASE_TTL_MS;
  if (!Number.isFinite(leaseTtlMs) || leaseTtlMs < 50) {
    throw new Error('Sweep lease TTL must be at least 50ms');
  }
  const heartbeatMs = options.heartbeatMs ?? Math.max(10, Math.min(Math.floor(leaseTtlMs / 3), leaseTtlMs - 1));
  if (!Number.isFinite(heartbeatMs) || heartbeatMs < 1 || heartbeatMs >= leaseTtlMs) {
    throw new Error('Sweep lease heartbeat must be positive and shorter than leaseTtlMs');
  }
  const ownerId = options.ownerId ?? randomUUID();
  if (!ownerId) {
    throw new Error('Sweep lease ownerId must be non-empty');
  }

  const acquired = await db.$queryRaw<Array<{ name: string; ownerId: string; leaseUntil: Date | null }>>`
    INSERT INTO "sweep_lease" ("name", "ownerId", "acquiredAt", "heartbeatAt", "leaseUntil")
    VALUES (
      ${name},
      ${ownerId},
      clock_timestamp(),
      clock_timestamp(),
      clock_timestamp() + (${leaseTtlMs}::double precision * interval '1 millisecond')
    )
    ON CONFLICT ("name") DO UPDATE
      SET "ownerId" = EXCLUDED."ownerId",
          "acquiredAt" = EXCLUDED."acquiredAt",
          "heartbeatAt" = EXCLUDED."heartbeatAt",
          "leaseUntil" = EXCLUDED."leaseUntil"
      WHERE "sweep_lease"."leaseUntil" IS NULL
         OR "sweep_lease"."leaseUntil" <= clock_timestamp()
    RETURNING "name", "ownerId", "leaseUntil"
  `;
  if (acquired.length !== 1) {
    return { acquired: false };
  }

  let lastRenewedMonoMs = performance.now();
  let releasing = false;
  let lost = false;
  let inFlightHeartbeat: Promise<void> | null = null;
  const abort = new AbortController();

  const markLost = () => {
    if (lost) return;
    lost = true;
    clearInterval(timer);
    abort.abort();
    if (!releasing) {
      withScheduledLogContext(() => log('warn', 'sweep_lease_lost'));
    }
  };

  const timer = setInterval(() => {
    if (releasing || lost || inFlightHeartbeat) return;
    inFlightHeartbeat = (async () => {
      try {
        const renewed = await db.$queryRaw<Array<{ name: string }>>`
          UPDATE "sweep_lease"
             SET "leaseUntil" = clock_timestamp() + (${leaseTtlMs}::double precision * interval '1 millisecond'),
                 "heartbeatAt" = clock_timestamp()
           WHERE "name" = ${name}
             AND "ownerId" = ${ownerId}
             AND "leaseUntil" > clock_timestamp()
          RETURNING "name"
        `;
        if (renewed.length === 1) {
          lastRenewedMonoMs = performance.now();
        } else {
          markLost();
        }
      } catch {
        if (performance.now() - lastRenewedMonoMs >= leaseTtlMs) {
          markLost();
        }
      } finally {
        inFlightHeartbeat = null;
      }
    })();
  }, heartbeatMs);
  timer.unref();

  const lease: ActiveSweepLease = {
    name,
    ownerId,
    signal: abort.signal,
    get lost() {
      return lost;
    },
  };

  try {
    const value = await work(lease);
    return { acquired: true, value };
  } finally {
    releasing = true;
    clearInterval(timer);
    const pendingHeartbeat = inFlightHeartbeat as Promise<void> | null;
    if (pendingHeartbeat) {
      await pendingHeartbeat.catch(() => undefined);
    }
    if (!lost) {
      try {
        await db.$queryRaw<Array<{ name: string }>>`
          UPDATE "sweep_lease"
             SET "leaseUntil" = NULL,
                 "heartbeatAt" = clock_timestamp()
           WHERE "name" = ${name}
             AND "ownerId" = ${ownerId}
          RETURNING "name"
        `;
      } catch (error) {
        withScheduledLogContext(() => logError('warn', 'sweep_lease_release_failed', error));
      }
    }
  }
}
