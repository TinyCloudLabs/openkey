import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { PrismaClient } from '@openkey/db';
import { auth } from '../auth';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { requireSession, type SessionContext } from '../middleware/session';
import { biometricsEnabled, type RequestContext } from '../services/biometrics-consent';
import {
  ConsentLinkError,
  createBiometricsConsentLinkService,
  MAX_ENROLLMENT_AUDIO_B64,
  type BiometricsConsentLinkDeps,
} from '../services/biometrics-consent-link';

const NO_STORE = { 'Cache-Control': 'no-store' } as const;

const smallBody = bodyLimit({ maxSize: 16 * 1024, onError: (c) => c.json({ error: 'invalid_request' }, 400) });
const clipBody = bodyLimit({
  maxSize: MAX_ENROLLMENT_AUDIO_B64 + 4 * 1024,
  onError: (c) => c.json({ error: 'invalid_request', field: 'clip.audio_b64' }, 413),
});

/**
 * Biometric consent links: a requester creates an invite, and the account holder opens the hosted link to sign
 * in, enroll a voiceprint once (kept in their own `biometrics` space) and approve a match-only delegation that
 * goes back to the requester. All routes answer 404 `biometrics_disabled` unless `BIOMETRICS_ENABLED=true`.
 * Reading an invite and declining it need no session, so a signed-out guest can see who asks and say no.
 * Details: TC-4610
 */
export function createBiometricsConsentLinkRouter(database: PrismaClient, deps: BiometricsConsentLinkDeps = {}) {
  const service = createBiometricsConsentLinkService(database, deps);
  const router = new Hono<SessionContext>();

  router.use('*', async (c, next) => {
    if (!biometricsEnabled()) {
      for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
      return c.json({ error: 'biometrics_disabled' }, 404);
    }
    await next();
    for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
  });

  router.onError((error, c) => {
    if (error instanceof ConsentLinkError) {
      return c.json(error.failure.body, error.failure.status);
    }
    console.error('biometric consent link: unexpected error', error instanceof Error ? error.name : 'unknown');
    return c.json({ error: 'internal_error' }, 500);
  });

  router.post('/', smallBody, requireSession, async (c) => {
    const body = await c.req.json().catch(() => null);
    return c.json(await service.create(body, c.get('user').id), 201);
  });

  router.get('/:id', async (c) => {
    const userId = await optionalUserId(c);
    return c.json(await service.read(c.req.param('id'), userId));
  });

  router.post('/:id/decline', smallBody, async (c) => {
    const userId = await optionalUserId(c);
    return c.json(await service.decline(c.req.param('id'), userId));
  });

  router.post('/:id/enroll', clipBody, requireAccountOriginForBearer, requireSession, async (c) => {
    const body = await c.req.json().catch(() => null);
    return c.json(await service.enroll(c.req.param('id'), c.get('user').id, body));
  });

  router.post('/:id/approve', smallBody, requireAccountOriginForBearer, requireSession, async (c) => {
    const body = await c.req.json().catch(() => null);
    return c.json(await service.approve(c.req.param('id'), c.get('user').id, body, requestContext(c)));
  });

  router.get('/:id/result', requireSession, async (c) => {
    return c.json(await service.readResult(c.req.param('id'), c.get('user').id));
  });

  router.delete('/:id/result', requireSession, async (c) => {
    return c.json(await service.consumeResult(c.req.param('id'), c.get('user').id));
  });

  return router;
}

/** The signed-in account, or null for a guest who has not signed in yet. */
async function optionalUserId(c: Context<SessionContext>): Promise<string | null> {
  try {
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    return session?.user.id ?? null;
  } catch {
    return null;
  }
}

function requestContext(c: Context<SessionContext>): RequestContext {
  return {
    surface: c.req.header('authorization') !== undefined ? 'bearer' : 'web',
    requestOrigin: c.req.header('origin')?.slice(0, 2048) ?? null,
  };
}
