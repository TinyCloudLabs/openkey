import { Hono, type MiddlewareHandler } from 'hono';
import type { PrismaClient } from '@openkey/db';
import type { SessionContext } from '../middleware/session';
import { isOrgKeyCustodyEnabled, OrgKeyRefusal } from '../services/org-keys';
import {
  createOrgRegistrationIntentHandler,
  type OrgRegistrationDependencies,
  type OrgRegistrationProof,
  type OrgRegistrationRequestClaims,
} from '../services/org-registration';

interface ExistingJwtApi {
  signJWT(input: { body: { payload: OrgRegistrationProof | OrgRegistrationRequestClaims } }): Promise<{ token: string }>;
}

const requireOrgKeyCustodyEnabled: MiddlewareHandler = async (c, next) => {
  if (!isOrgKeyCustodyEnabled()) return c.json({ error: 'Not found' }, 404);
  await next();
};

const defaultWebauthn = () => ({
  rpID: process.env.WEBAUTHN_RP_ID ?? '',
  origin: process.env.WEBAUTHN_ORIGIN ?? '',
});

export interface OrgRegistrationRouterDeps {
  prisma: PrismaClient;
  sessionMiddleware: MiddlewareHandler<SessionContext>;
  webauthn?: () => { rpID: string; origin: string };
  registration?: Partial<OrgRegistrationDependencies>;
}

export function createOrgRegistrationRouter(deps: OrgRegistrationRouterDeps) {
  const { prisma, sessionMiddleware } = deps;
  const webauthn = deps.webauthn ?? defaultWebauthn;
  const createIntent = createOrgRegistrationIntentHandler(prisma, {
    fetch: deps.registration?.fetch,
    signProof: deps.registration?.signProof ?? (async (payload) => {
      const { auth } = await import('../auth');
      return (await (auth.api as typeof auth.api & ExistingJwtApi).signJWT({ body: { payload } })).token;
    }),
  });

  const router = new Hono<SessionContext>();
  router.onError((error, c) => {
    if (error instanceof OrgKeyRefusal) {
      return c.json({ error: error.message, code: error.code }, error.status);
    }
    throw error;
  });
  router.use('*', requireOrgKeyCustodyEnabled);
  // Same-origin OpenKey web cookie session only; reject Bearer callers explicitly.
  router.use('*', async (c, next) => {
    if (c.req.header('authorization') !== undefined) {
      return c.json({ error: 'Bearer authentication is not permitted on this route', code: 'registration_auth_invalid' }, 403);
    }
    const { expectedOrigin } = { expectedOrigin: webauthn().origin };
    if (!expectedOrigin || c.req.header('origin') !== expectedOrigin) {
      return c.json({ error: 'Registration consent requires the OpenKey passkey origin', code: 'registration_origin_invalid' }, 403);
    }
    await next();
  });
  router.use('*', sessionMiddleware);

  router.post('/intents', async (c) => {
    const relyingParty = webauthn();
    const result = await createIntent(await c.req.text(), {
      userId: c.get('user').id,
      sessionId: c.get('session').id,
      origin: c.req.header('origin'),
      rpID: relyingParty.rpID,
      expectedOrigin: relyingParty.origin,
    });
    c.header('cache-control', 'no-store');
    return c.json(result.body, result.status);
  });

  return router;
}
