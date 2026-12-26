import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { PrismaClient } from '@openkey/db';
import { auth } from '../auth';
import { callingMember, verifiedMembers } from '../services/biometrics-family';
import { providerTokenOptions, storedRefreshToken } from '../services/native-delegation/provider-tokens';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { requireSession, type SessionContext } from '../middleware/session';
import { requireBiometricRequester, type BiometricRequesterContext, type BiometricRequesterDeps } from '../middleware/biometric-requester';
import { biometricsEnabled, type RequestContext } from '../services/biometrics-consent';
import {
  ConsentLinkError,
  createBiometricsConsentLinkService,
  MAX_ENROLLMENT_BODY_BYTES,
  type BiometricsConsentLinkDeps,
  type ConsentLinkPrincipal,
} from '../services/biometrics-consent-link';
import { SigningRefused } from '../services/message-signing';

const NO_STORE = { 'Cache-Control': 'no-store' } as const;

const smallBody = bodyLimit({ maxSize: 16 * 1024, onError: (c) => c.json({ error: 'invalid_request' }, 400) });
const enrollBody = bodyLimit({
  maxSize: MAX_ENROLLMENT_BODY_BYTES,
  onError: (c) => c.json({ error: 'invalid_request', field: 'template' }, 413),
});

/**
 * Biometric consent links: a requester creates an invite, and the account holder opens the hosted link to sign
 * in, enroll a voiceprint once (kept in their own `biometrics` space) and approve a match-only delegation that
 * goes back to the requester. All routes answer 404 `biometrics_disabled` unless `BIOMETRICS_ENABLED=true`.
 * Reading an invite and declining it need no session, so a signed-out guest can see who asks and say no.
 * The requester (an OpenKey OAuth client with an access token, or a session on the account origin) creates the
 * link and claims its result; only the account holder's own session on the account origin enrolls and approves.
 * Details: TC-4610
 */
export function createBiometricsConsentLinkRouter(
  database: PrismaClient,
  deps: BiometricsConsentLinkDeps = {},
  requesterDeps: Partial<BiometricRequesterDeps> = {},
) {
  const service = createBiometricsConsentLinkService(database, deps);
  const router = new Hono<SessionContext & BiometricRequesterContext>();
  const requester = requireBiometricRequester({ database: database as never, ...requesterDeps });
  const principal = (c: Context<SessionContext & BiometricRequesterContext>): ConsentLinkPrincipal => {
    const who = c.get('biometricRequester');
    return { userId: who.userId, clientId: who.kind === 'oauth' ? who.clientId : null, origin: c.req.header('origin') };
  };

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
    if (error instanceof ConsentLinkError) {
      return c.json(error.failure.body, error.failure.status);
    }
    console.error('biometric consent link: unexpected error', error instanceof Error ? error.name : 'unknown');
    return c.json({ error: 'internal_error' }, 500);
  });

  router.post('/', smallBody, requester, async (c) => {
    const body = await c.req.json().catch(() => null);
    return c.json(await service.create(body, c.get('biometricRequester')), 201);
  });

  router.get('/family-grants', requester, async (c) => {
    return c.json(await service.familyGrants(principal(c)));
  });

  // A public PKCE client cannot call confidential OAuth introspection. After
  // losing a rotation response it must not retry a spent token: provider
  // reuse detection would revoke other devices too. No replay or issuance.
  router.post('/renewal-status', smallBody, async (c) => {
    if (c.req.header('authorization') || c.req.header('cookie') ||
        c.req.header('content-type')?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded') {
      return c.json({ error: 'invalid_request' }, 400);
    }
    const form = new URLSearchParams(await c.req.text());
    const clientId = form.get('client_id');
    const token = form.get('refresh_token');
    if (!clientId || !token || token.length > 8192 || form.size !== 2) return c.json({ error: 'invalid_request' }, 400);
    if (!callingMember(await verifiedMembers(database), clientId, c.req.header('origin'))) {
      return c.json({ error: 'family_unavailable' }, 403);
    }
    const stored = await storedRefreshToken(providerTokenOptions(auth), token);
    const row = stored && await database.oauthRefreshToken.findUnique({
      where: { token: stored }, select: { clientId: true, scopes: true, expiresAt: true, revoked: true },
    });
    return c.json({ active: !!row && row.clientId === clientId && !row.revoked && row.expiresAt.getTime() > Date.now() &&
      row.scopes.length === 2 && row.scopes.includes('openid') && row.scopes.includes('offline_access') });
  });

  router.get('/:id', async (c) => {
    const userId = await optionalUserId(c);
    return c.json(await service.read(c.req.param('id'), userId));
  });

  router.post('/:id/decline', smallBody, async (c) => {
    const userId = await optionalUserId(c);
    return c.json(await service.decline(c.req.param('id'), userId));
  });

  router.get('/:id/storage', requireAccountOriginForBearer, requireSession, async (c) => {
    return c.json(await service.storage(c.req.param('id'), c.get('user').id));
  });

  router.post('/:id/enroll', enrollBody, requireAccountOriginForBearer, requireSession, async (c) => {
    const body = await c.req.json().catch(() => null);
    return c.json(await service.enroll(c.req.param('id'), c.get('user').id, body, requestContext(c)));
  });

  router.post('/:id/passkey', smallBody, requireAccountOriginForBearer, requireSession, async (c) => {
    return c.json(await service.passkeyOffer(c.req.param('id'), c.get('user').id, c.get('session').id));
  });

  router.post('/:id/approve', smallBody, requireAccountOriginForBearer, requireSession, async (c) => {
    const body = await c.req.json().catch(() => null);
    return c.json(await service.approve(c.req.param('id'), c.get('user').id, body, requestContext(c), c.get('session').id));
  });

  router.get('/:id/result', requester, async (c) => {
    return c.json(await service.readResult(c.req.param('id'), principal(c)));
  });

  router.delete('/:id/result', requester, async (c) => {
    return c.json(await service.consumeResult(c.req.param('id'), principal(c)));
  });

  return router;
}

/** The signed-in account, or null for a guest who has not signed in yet. */
async function optionalUserId(c: Context): Promise<string | null> {
  try {
    const session = await auth.api.getSession({ headers: c.req.raw.headers, query: { disableRefresh: true } });
    return session?.user.id ?? null;
  } catch {
    return null;
  }
}

function requestContext(c: Context): RequestContext {
  return {
    surface: c.req.header('authorization') !== undefined ? 'bearer' : 'web',
    requestOrigin: c.req.header('origin')?.slice(0, 2048) ?? null,
  };
}
