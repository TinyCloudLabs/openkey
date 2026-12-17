import type { Context } from 'hono';
import { checkRuntimeSchemaContract, getPrisma, type SchemaContractDatabase } from '@openkey/db';
import { resolveTeeMode } from '@openkey/tee';
import type { BuildInfo } from './build-info';

export type ReadinessCheck = () => Promise<{ ready: boolean }>;

export interface CachedReadinessCheck {
  check: ReadinessCheck;
  warmup: () => Promise<{ ready: boolean }>;
}

export async function checkApiReadiness(database: SchemaContractDatabase = getPrisma()) {
  return checkRuntimeSchemaContract(database);
}

/**
 * Verifies the database migration contract once and caches `ready: true` for the
 * lifetime of this API process so steady-state `/health` probes do not hit Postgres.
 * Failures and thrown errors are never cached (fail closed until verified once), and
 * concurrent calls before verification completes share a single in-flight check.
 */
export function createCachedReadinessCheck(
  check: ReadinessCheck = checkApiReadiness,
): CachedReadinessCheck {
  let verifiedReady = false;
  let inFlight: Promise<{ ready: boolean }> | null = null;

  const run: ReadinessCheck = async () => {
    if (verifiedReady) {
      return { ready: true };
    }
    if (!inFlight) {
      inFlight = Promise.resolve()
        .then(() => check())
        .then((result) => {
          if (result.ready) {
            verifiedReady = true;
          }
          return result;
        })
        .catch(() => ({ ready: false }))
        .finally(() => {
          inFlight = null;
        });
    }
    return inFlight;
  };

  return { check: run, warmup: run };
}

export function readinessHandler(
  check: ReadinessCheck = checkApiReadiness,
  buildInfo?: () => BuildInfo,
) {
  return async (c: Context) => {
    const result = await check();
    if (!result.ready) {
      // Deliberately expose no migration name, checksum, database details, or
      // connection error on this unauthenticated public endpoint.
      return c.json({ status: 'not_ready' }, 503);
    }
    // TEE_MODE selects a client, not the guest OS. Image identity and hardening
    // cannot be inferred without independently trusted runtime metadata.
    return c.json({ status: 'ok', tee_mode: resolveTeeMode(), os_image: 'unknown', ...buildInfo?.() });
  };
}
