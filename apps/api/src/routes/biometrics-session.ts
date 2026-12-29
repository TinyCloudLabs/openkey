import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { PrismaClient } from '@openkey/db';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { requireSession, type SessionContext } from '../middleware/session';
import { biometricsEnabled, type RequestContext } from '../services/biometrics-consent';
import { ConsentLinkError } from '../services/biometrics-consent-link';
import { MatchError } from '../services/biometrics-match';
import {
  BIOMETRIC_INVOKE_OPERATIONS,
  BIOMETRIC_INVOKE_PATH_PREFIX,
  createBiometricsInvokeService,
  InvocationError,
  type BiometricInvokeOperation,
  type BiometricsInvokeDeps,
} from '../services/biometrics-invoke';
import { createBiometricsSessionGrantService, type BiometricsSessionGrantDeps } from '../services/biometrics-session-grant';
import { SigningRefused } from '../services/message-signing';

const NO_STORE = { 'Cache-Control': 'no-store' } as const;
const smallBody = bodyLimit({ maxSize: 32 * 1024, onError: (c) => c.json({ error: 'invalid_request' }, 413) });

function gate(router: Hono<any>) {
  router.use('*', async (c, next) => {
    if (!biometricsEnabled()) {
      for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
      return c.json({ error: 'biometrics_disabled' }, 404);
    }
    await next();
    for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
  });
}

function requestContext(c: Context, surface: string): RequestContext {
  return { surface, requestOrigin: c.req.header('origin')?.slice(0, 2048) ?? null };
}

/**
 * `GET /api/biometrics/session-grants/storage`: the owner's storage choices for the grant screen.
 * `POST /api/biometrics/session-grants`: OpenKey's own sign-in popup, after the owner signed a TinyCloud sign-in
 * and agreed on the biometric screen, asks for the voiceprint delegation to that sign-in's session key. Only the
 * owner's session on the account origin. 404 `biometrics_disabled` unless `BIOMETRICS_ENABLED=true`.
 */
export function createBiometricsSessionGrantRouter(database: PrismaClient, deps: BiometricsSessionGrantDeps = {}) {
  const service = createBiometricsSessionGrantService(database, deps);
  const router = new Hono<SessionContext>();
  gate(router);
  router.onError((error, c) => {
    if (error instanceof SigningRefused) return error.getResponse();
    if (error instanceof ConsentLinkError) return c.json(error.failure.body, error.failure.status);
    console.error('biometric session grant: unexpected error', error instanceof Error ? error.name : 'unknown');
    return c.json({ error: 'internal_error' }, 500);
  });

  // Where the owner's template would be kept: the choices for the grant screen.
  router.get('/storage', requireAccountOriginForBearer, requireSession, async (c) => {
    return c.json(await service.storage(c.get('user').id));
  });

  router.post('/', smallBody, requireAccountOriginForBearer, requireSession, async (c) => {
    const body = await c.req.json().catch(() => null);
    return c.json(await service.grant(c.get('user').id, body, requestContext(c, 'web')), 201);
  });

  return router;
}

/**
 * `POST /api/biometrics/invoke/{match,enroll,status,revoke}`: the holder of a delegation granted at sign-in, with a
 * TinyCloud invocation signed by its session key in `Authorization`. No cookies; any origin.
 */
export function createBiometricsInvokeRouter(database: PrismaClient, deps: BiometricsInvokeDeps = {}) {
  const service = createBiometricsInvokeService(database, deps);
  const router = new Hono();
  gate(router);
  router.onError((error, c) => {
    if (error instanceof SigningRefused) return error.getResponse();
    if (error instanceof InvocationError) return c.json(error.failure.body, error.failure.status);
    if (error instanceof MatchError) return c.json(error.failure.body, error.failure.status);
    if (error instanceof ConsentLinkError) return c.json(error.failure.body, error.failure.status);
    console.error('biometric invocation: unexpected error', error instanceof Error ? error.name : 'unknown');
    return c.json({ error: 'internal_error' }, 500);
  });

  for (const operation of BIOMETRIC_INVOKE_OPERATIONS) {
    router.post(`/${operation}`, smallBody, async (c) => {
      const rawBody = await c.req.text();
      return c.json(await service.run({
        operation: operation as BiometricInvokeOperation,
        authorization: c.req.header('authorization'),
        path: `${BIOMETRIC_INVOKE_PATH_PREFIX}${operation}`,
        rawBody,
        context: requestContext(c, 'session_key'),
      }));
    });
  }

  return router;
}
