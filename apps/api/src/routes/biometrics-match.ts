import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { PrismaClient } from '@openkey/db';
import { requireBiometricRequester, type BiometricRequesterContext, type BiometricRequesterDeps } from '../middleware/biometric-requester';
import { biometricsEnabled } from '../services/biometrics-consent';
import { createBiometricsMatchService, MatchError, type BiometricsMatchDeps } from '../services/biometrics-match';
import { SigningRefused } from '../services/message-signing';

const NO_STORE = { 'Cache-Control': 'no-store' } as const;
const matchBody = bodyLimit({ maxSize: 32 * 1024, onError: (c) => c.json({ error: 'invalid_request' }, 413) });

/**
 * `POST /api/biometrics/match`: the requester a consent-link delegation was granted to sends a probe embedding and
 * learns whether it matches the owner's stored voiceprint. 404 `biometrics_disabled` unless `BIOMETRICS_ENABLED=true`.
 */
export function createBiometricsMatchRouter(
  database: PrismaClient,
  deps: BiometricsMatchDeps = {},
  requesterDeps: Partial<BiometricRequesterDeps> = {},
) {
  const service = createBiometricsMatchService(database, deps);
  const router = new Hono<BiometricRequesterContext>();

  router.use('*', async (c, next) => {
    if (!biometricsEnabled()) {
      for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
      return c.json({ error: 'biometrics_disabled' }, 404);
    }
    await next();
    for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
  });

  router.onError((error, c) => {
    if (error instanceof SigningRefused) return error.getResponse();
    if (error instanceof MatchError) return c.json(error.failure.body, error.failure.status);
    console.error('biometric match: unexpected error', error instanceof Error ? error.name : 'unknown');
    return c.json({ error: 'internal_error' }, 500);
  });

  router.post('/', matchBody, requireBiometricRequester({ database: database as never, ...requesterDeps }), async (c: Context<BiometricRequesterContext>) => {
    const body = await c.req.json().catch(() => null);
    const who = c.get('biometricRequester');
    return c.json(await service.match(body, {
      userId: who.userId, clientId: who.kind === 'oauth' ? who.clientId : null, origin: c.req.header('origin'),
    }));
  });

  return router;
}
