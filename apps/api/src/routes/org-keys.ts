import { Hono, type Context, type MiddlewareHandler } from 'hono';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { PrismaClient } from '@openkey/db';
import type { TeeClient } from '@openkey/tee';
import type { SessionContext } from '../middleware/session';
import { requireOpenKeyOriginForBearer } from '../middleware/bearer-origin';
import { completeAndBootstrapOrgRegistration, createOrgRegistrationHandler, type OrgRegistrationDependencies, type OrgRegistrationProof, type OrgRegistrationRequestClaims } from '../services/org-registration';
import {
  acceptOrgKeyAdminInvite,
  inviteOrgKeyAdmin,
  issueOrgKeyInviteAcceptChallenge,
  listOrgKeyGrants,
  revokeOrgKeyAdminGrant,
} from '../services/org-key-grants';
import type { OrgKeyMailer } from '../services/org-key-notifications';
import {
  classifyOrgKeyMessage,
  findActiveOrgGrantContext,
  findOrgKeyForUser,
  isOrgKeyCustodyEnabled,
  issueOrgKeySignChallenge,
  listOrgKeysForUser,
  OrgKeyRefusal,
  resolveOrgSigningOrigin,
  signOrgKeyMessage,
} from '../services/org-keys';
import { groupTermsInfo, termsRelease, type TermsRelease } from '../services/terms';

// auth.ts widens plugin inference; this is the existing Better Auth server-only JWT endpoint, not a signer.
interface ExistingJwtApi {
  signJWT(input: { body: { payload: OrgRegistrationProof | OrgRegistrationRequestClaims } }): Promise<{ token: string }>;
}

const requireOrgKeyCustodyEnabled: MiddlewareHandler = async (c, next) => {
  if (!isOrgKeyCustodyEnabled()) return c.json({ error: 'Not found' }, 404);
  await next();
};

export type OrgKeysRouterDeps = {
  prisma: PrismaClient;
  tee: TeeClient;
  sessionMiddleware: MiddlewareHandler<SessionContext>;
  // Read per request so the relying-party settings track the environment.
  webauthn?: () => { rpID: string; origin: string };
  registration?: Partial<OrgRegistrationDependencies>;
  mailer?: OrgKeyMailer;
  termsRelease?: () => TermsRelease | null;
};

const defaultWebauthn = () => ({
  rpID: process.env.WEBAUTHN_RP_ID ?? '',
  origin: process.env.WEBAUTHN_ORIGIN ?? '',
});

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

async function readJson<T>(c: Context): Promise<T | null> {
  try {
    return await c.req.json<T>();
  } catch {
    return null;
  }
}

export function createOrgKeysRouter(deps: OrgKeysRouterDeps) {
  const { prisma, tee, sessionMiddleware } = deps;
  const webauthn = deps.webauthn ?? defaultWebauthn;
  const resolveTermsRelease = deps.termsRelease ?? deps.registration?.termsRelease ?? termsRelease;
  const registerOrg = createOrgRegistrationHandler(prisma, tee, {
    fetch: deps.registration?.fetch,
    termsRelease: resolveTermsRelease,
    signProof: deps.registration?.signProof ?? (async (payload) => {
      const { auth } = await import('../auth');
      return (await (auth.api as typeof auth.api & ExistingJwtApi).signJWT({ body: { payload } })).token;
    }),
  });
  const orgKeysRouter = new Hono<SessionContext>();
  orgKeysRouter.onError((error, c) => {
    if (error instanceof OrgKeyRefusal) {
      return c.json({ error: error.message, code: error.code }, error.status);
    }
    throw error;
  });
  orgKeysRouter.use('*', requireOrgKeyCustodyEnabled);
  // A bearer session token is accepted only from an OpenKey web origin (TC-688).
  orgKeysRouter.use('*', requireOpenKeyOriginForBearer);
  orgKeysRouter.use('*', sessionMiddleware);

  orgKeysRouter.get('/', async (c) => {
    const keys = await listOrgKeysForUser(prisma, c.get('user').id);
    return c.json({ keys });
  });

  // Issues a fresh passkey challenge for accepting an email admin invite.
  orgKeysRouter.post('/invites/accept-challenge', async (c) => {
    const user = c.get('user');
    const body = await readJson<{ token?: unknown }>(c);
    if (!body || !isNonEmptyString(body.token)) {
      return c.json({ error: 'token is required' }, 400);
    }
    const issued = await issueOrgKeyInviteAcceptChallenge(prisma, {
      userId: user.id,
      token: body.token,
    });
    const passkeys = await prisma.passkey.findMany({
      where: { userId: user.id },
      select: { credentialID: true },
    });
    return c.json({
      nonce: issued.acceptChallenge.nonce,
      challenge: issued.acceptChallenge.challenge,
      expiresAt: issued.acceptChallenge.expiresAt.toISOString(),
      allowCredentials: passkeys.map((passkey) => ({ id: passkey.credentialID, type: 'public-key' })),
      acceptChallenge: {
        nonce: issued.acceptChallenge.nonce,
        challenge: issued.acceptChallenge.challenge,
        expiresAt: issued.acceptChallenge.expiresAt.toISOString(),
      },
      invite: issued.invite,
      terms: groupTermsInfo(resolveTermsRelease()),
    });
  });

  // Accepts an email admin invite after verified email match and fresh passkey tap.
  // When called with only `{ token }`, issues the fresh-passkey challenge first.
  orgKeysRouter.post('/invites/accept', async (c) => {
    const user = c.get('user');
    const body = await readJson<{ token?: unknown; challengeNonce?: unknown; assertion?: unknown; acceptedTermsVersion?: unknown }>(c);
    if (!body || !isNonEmptyString(body.token)) {
      return c.json({ error: 'token is required' }, 400);
    }
    const hasNonce = body.challengeNonce !== undefined;
    const hasAssertion = body.assertion !== undefined;
    const activeTerms = resolveTermsRelease();
    if (!hasNonce && !hasAssertion) {
      const issued = await issueOrgKeyInviteAcceptChallenge(prisma, {
        userId: user.id,
        token: body.token,
      });
      const passkeys = await prisma.passkey.findMany({
        where: { userId: user.id },
        select: { credentialID: true },
      });
      return c.json({
        nonce: issued.acceptChallenge.nonce,
        challenge: issued.acceptChallenge.challenge,
        expiresAt: issued.acceptChallenge.expiresAt.toISOString(),
        allowCredentials: passkeys.map((passkey) => ({ id: passkey.credentialID, type: 'public-key' })),
        acceptChallenge: {
          nonce: issued.acceptChallenge.nonce,
          challenge: issued.acceptChallenge.challenge,
          expiresAt: issued.acceptChallenge.expiresAt.toISOString(),
        },
        invite: issued.invite,
        terms: groupTermsInfo(activeTerms),
      });
    }
    if (!isNonEmptyString(body.challengeNonce) || !body.assertion || typeof body.assertion !== 'object') {
      return c.json({ error: 'challengeNonce and assertion are required' }, 400);
    }
    if (
      body.acceptedTermsVersion !== undefined
      && (typeof body.acceptedTermsVersion !== 'string' || !body.acceptedTermsVersion.trim())
    ) {
      return c.json({ error: 'acceptedTermsVersion must be a non-empty string' }, 400);
    }
    const relyingParty = webauthn();
    try {
      const accepted = await acceptOrgKeyAdminInvite(prisma, {
        userId: user.id,
        token: body.token,
        challengeNonce: body.challengeNonce,
        assertion: body.assertion as AuthenticationResponseJSON,
        rpID: relyingParty.rpID,
        expectedOrigin: relyingParty.origin,
        acceptedTermsVersion: body.acceptedTermsVersion,
        termsRelease: activeTerms,
      });
      return c.json(accepted);
    } catch (error) {
      if (error instanceof OrgKeyRefusal && error.code === 'terms_version_mismatch') {
        return c.json({ error: error.message, code: error.code, version: activeTerms?.version ?? null }, error.status);
      }
      throw error;
    }
  });

  orgKeysRouter.get('/:keyId', async (c) => {
    const key = await findOrgKeyForUser(prisma, c.get('user').id, c.req.param('keyId'));
    if (!key) return c.json({ error: 'Not found' }, 404);
    return c.json({ key });
  });

  orgKeysRouter.get('/:keyId/grants', async (c) => {
    const grants = await listOrgKeyGrants(prisma, {
      userId: c.get('user').id,
      keyId: c.req.param('keyId'),
    });
    return c.json({ grants });
  });

  orgKeysRouter.post('/:keyId/invites', async (c) => {
    const body = await readJson<{ email?: unknown }>(c);
    if (!body || !isNonEmptyString(body.email)) {
      return c.json({ error: 'email is required' }, 400);
    }
    const invited = await inviteOrgKeyAdmin(prisma, {
      inviterUserId: c.get('user').id,
      keyId: c.req.param('keyId'),
      email: body.email,
      mailer: deps.mailer,
    });
    return c.json(invited, 201);
  });

  orgKeysRouter.delete('/:keyId/grants/:grantId', async (c) => {
    const revoked = await revokeOrgKeyAdminGrant(prisma, {
      actorUserId: c.get('user').id,
      keyId: c.req.param('keyId'),
      grantId: c.req.param('grantId'),
    });
    return c.json(revoked);
  });

  orgKeysRouter.post('/:keyId/grants/:grantId/revoke', async (c) => {
    const revoked = await revokeOrgKeyAdminGrant(prisma, {
      actorUserId: c.get('user').id,
      keyId: c.req.param('keyId'),
      grantId: c.req.param('grantId'),
    });
    return c.json(revoked);
  });

  orgKeysRouter.post('/', async (c) => {
    try {
      const relyingParty = webauthn();
      const result = await registerOrg(await c.req.text(), {
        userId: c.get('user').id,
        sessionId: c.get('session').id,
        origin: c.req.header('origin'),
        rpID: relyingParty.rpID,
        expectedOrigin: relyingParty.origin,
      });
      if ('registrationChallenge' in result.body) return c.json(result.body, 200);
      if (!('key' in result.body)) return c.json(result.body, result.status);
      const { registration, issuerReady } = await completeAndBootstrapOrgRegistration(prisma, tee, result.body.key.keyId, c.get('user').id, deps.registration?.fetch);
      return c.json({ key: result.body.key, registration, issuerReady }, result.status);
    } catch (error) {
      if (error instanceof OrgKeyRefusal) return c.json({ error: error.message, code: error.code }, error.status);
      throw error;
    }
  });

  // Issues the single-use signing challenge (K2a F2, K2b). The server records a
  // nonce bound to keyId, the caller's active grant, origin, and the message digest.
  // The client signs over the derived challenge and returns the nonce to /sign.
  // K1 D4.1 order: active grant, origin, message classification, plain-words consent.
  orgKeysRouter.post('/:keyId/sign-challenge', async (c) => {
    const user = c.get('user');
    const keyId = c.req.param('keyId');
    const body = await readJson<{ message?: unknown; requestOrigin?: unknown }>(c);
    if (!body || !isNonEmptyString(body.message)) return c.json({ error: 'message is required' }, 400);

    const grant = await findActiveOrgGrantContext(prisma, user.id, keyId);
    if (!grant) return c.json({ error: 'Forbidden', code: 'no_active_grant' }, 403);

    const relyingParty = webauthn();
    const origin = resolveOrgSigningOrigin({
      headerOrigin: c.req.header('origin'),
      requestOrigin: body.requestOrigin,
      webauthnOrigin: relyingParty.origin,
      orgKey: grant.orgKey,
    });
    if (origin === null) return c.json({ error: 'Origin not allowed', code: 'origin_not_allowed' }, 403);

    const classification = classifyOrgKeyMessage(body.message, { orgKey: grant.orgKey, origin });
    if (!classification.ok) {
      return c.json({ error: classification.message, code: classification.refusal }, 403);
    }

    const issued = await issueOrgKeySignChallenge(prisma, {
      userId: user.id,
      keyId,
      grantId: grant.grantId,
      message: body.message,
      origin,
    });
    const passkeys = await prisma.passkey.findMany({
      where: { userId: user.id },
      select: { credentialID: true },
    });
    return c.json({
      nonce: issued.nonce,
      challenge: issued.challenge,
      expiresAt: issued.expiresAt.toISOString(),
      allowCredentials: passkeys.map((passkey) => ({ id: passkey.credentialID, type: 'public-key' })),
      messageKind: classification.kind,
      action: classification.action,
      summary: classification.summary,
      consent: classification.consent,
      consentDigest: classification.consentDigest,
    });
  });

  // K1 D4.1 order: active grant (403), origin (403), message classification
  // (403), plain-words consent verification, then fresh passkey, single-use
  // challenge, audit, signature, and owner/admin notification emails.
  orgKeysRouter.post('/:keyId/sign', async (c) => {
    const user = c.get('user');
    const keyId = c.req.param('keyId');
    const body = await readJson<{
      nonce?: unknown;
      message?: unknown;
      assertion?: unknown;
      requestOrigin?: unknown;
      approvedConsentDigest?: unknown;
    }>(c);
    if (!body || !isNonEmptyString(body.nonce) || !isNonEmptyString(body.message)) {
      return c.json({ error: 'nonce and message are required' }, 400);
    }
    if (!body.assertion || typeof body.assertion !== 'object') {
      return c.json({ error: 'assertion is required' }, 400);
    }

    const grant = await findActiveOrgGrantContext(prisma, user.id, keyId);
    if (!grant) return c.json({ error: 'Forbidden', code: 'no_active_grant' }, 403);

    const relyingParty = webauthn();
    const origin = resolveOrgSigningOrigin({
      headerOrigin: c.req.header('origin'),
      requestOrigin: body.requestOrigin,
      webauthnOrigin: relyingParty.origin,
      orgKey: grant.orgKey,
    });
    if (origin === null) return c.json({ error: 'Origin not allowed', code: 'origin_not_allowed' }, 403);

    const classification = classifyOrgKeyMessage(body.message, { orgKey: grant.orgKey, origin });
    if (!classification.ok) {
      return c.json({ error: classification.message, code: classification.refusal }, 403);
    }

    if (
      body.approvedConsentDigest !== undefined
      && body.approvedConsentDigest !== classification.consentDigest
    ) {
      return c.json(
        { error: 'Approved consent summary does not match signing payload', code: 'consent_mismatch' },
        403,
      );
    }

    try {
      const result = await signOrgKeyMessage(prisma, tee, {
        userId: user.id,
        keyId,
        nonce: body.nonce,
        origin,
        message: body.message,
        messageKind: classification.kind,
        actionSummary: classification.action,
        assertion: body.assertion as AuthenticationResponseJSON,
        rpID: relyingParty.rpID,
        expectedOrigin: relyingParty.origin,
        mailer: deps.mailer,
      });
      return c.json({
        signature: result.signature,
        address: result.address,
        messageKind: classification.kind,
        action: classification.action,
      });
    } catch (error) {
      if (error instanceof OrgKeyRefusal) return c.json({ error: error.message, code: error.code }, error.status);
      throw error;
    }
  });

  return orgKeysRouter;
}

