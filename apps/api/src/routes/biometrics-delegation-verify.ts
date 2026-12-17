// Service-to-service biometric delegation verification route for `ptx#183` (`BIOMETRICS_DELEGATION_VERIFY_URL`).
//
// Mounted at `/api/biometrics/delegations` -> `POST /api/biometrics/delegations/verify`:
//   - Gated behind `BIOMETRICS_ENABLED=true` (404 `biometrics_disabled` when off).
//   - Authenticated via constant-time bearer check against `BIOMETRICS_DELEGATION_VERIFY_TOKEN` (503 if unset, 401 if bad).
//   - Returns `{ delegations: [{ delegate_id, status: "active" | "revoked" }] }` with `Cache-Control: no-store`.
import { timingSafeEqual } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { biometricsEnabled } from '../services/biometrics-consent';
import { parseVerifyDelegationsBody, verifyBiometricDelegations } from '../services/biometrics-delegation-verify';

const NO_STORE = { 'Cache-Control': 'no-store' } as const;
const MAX_BODY_BYTES = 16 * 1024;

export interface BiometricsDelegationVerifyDeps {
  env?: Record<string, string | undefined>;
  now?: () => Date;
}

function bearerMatches(authHeader: string | undefined, expectedToken: string): boolean {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false;
  const presented = authHeader.slice('Bearer '.length);
  const a = Buffer.from(presented, 'utf8');
  const b = Buffer.from(expectedToken, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function createBiometricsDelegationVerifyRouter(
  database: Pick<PrismaClient, 'biometricConsentRecord'>,
  deps: BiometricsDelegationVerifyDeps = {},
) {
  const getEnv = () => deps.env ?? process.env;
  const getNow = () => (deps.now ? deps.now() : new Date());
  const router = new Hono();

  router.use('*', async (c, next) => {
    for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
    if (!biometricsEnabled(getEnv())) {
      return c.json({ error: 'biometrics_disabled' }, 404);
    }
    await next();
  });

  router.post(
    '/verify',
    bodyLimit({ maxSize: MAX_BODY_BYTES, onError: (c) => c.json({ error: 'invalid_request' }, 400) }),
    async (c) => {
      const token = getEnv().BIOMETRICS_DELEGATION_VERIFY_TOKEN?.trim();
      if (!token) {
        return c.json({ error: 'delegation_verify_unconfigured' }, 503);
      }
      if (!bearerMatches(c.req.header('authorization'), token)) {
        return c.json({ error: 'unauthorized' }, 401);
      }
      const raw = await c.req.json().catch(() => null);
      const parsed = parseVerifyDelegationsBody(raw);
      if (!parsed.ok) {
        return c.json({ error: parsed.error }, 400);
      }
      const delegations = await verifyBiometricDelegations(database, parsed.delegateIds, getNow());
      return c.json({ delegations });
    },
  );

  return router;
}
