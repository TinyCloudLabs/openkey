// OpenKey API - better-auth configuration
import { generateOAuthClientSecret, hasOAuthClientId, hashOAuthClientSecret } from './services/oauth-client-secrets';
// Auth flow: email OTP by default, with optional passkey enrollment and sign-in.
import { betterAuth, type BetterAuthPlugin } from 'better-auth';
import { APIError, createAuthEndpoint, createAuthMiddleware, sensitiveSessionMiddleware } from 'better-auth/api';
import type { AuthMiddleware } from '@better-auth/core/api';
import { defineRequestState, getCurrentAuthContext, getCurrentAuthContextAsyncLocalStorage } from '@better-auth/core/context';
import { prismaAdapter } from 'better-auth/adapters/prisma';
import { passkey } from '@better-auth/passkey';
import { bearer, emailOTP, jwt } from 'better-auth/plugins';
import { oauthProvider } from '@better-auth/oauth-provider';
import { Resend } from 'resend';
import { getAddress } from 'viem';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { createTeeClient, seal, generatePrivateKey, getAddressFromPrivateKey } from '@openkey/tee';
import { buildEmailClaims } from './claims';
import {
  DEFAULT_OAUTH_SCOPES,
  DYNAMIC_CLIENT_REGISTRATION_ALLOWED_SCOPES,
  isConfidentialWebClient,
  OAUTH_SCOPES,
  TINYCLOUD_CANONICAL_IDENTITY_CLAIM,
  TINYCLOUD_DELEGATION_SCOPE,
  TINYCLOUD_IDENTITY_SCOPE,
  TINYCLOUD_MANAGE_KEY_SCOPE,
  TINYCLOUD_MCP_SCOPE,
  TINYCLOUD_OWNER_DIDS_CLAIM,
  TINYCLOUD_SESSION_SCOPE,
  DEFAULT_ACCESS_TOKEN_EXPIRES_IN,
  accessTokenExpiresInFor,
  dynamicClientRegistrationEnabled,
  oauthValidAudiences,
} from './oauth-config';
import { createSealingContext } from './services/key-sealing';
import { personalKeyWhere, primaryKeyWhere } from './services/primary-key';
import {
  assertFreshPasskeyUserVerification,
  recordPasskeyFreshnessAfterHook,
} from './services/passkey-freshness';
import { FLOW_PASSKEY_HEADER, recordFlowPasskeyAfterHook } from './services/approval-passkey';
import { passkeyEnrolmentPlugin, type ResolvedSession } from './services/passkey-enrolment';
import {
  appleTokenClientId,
  appleTokenSignIn,
  configuredSocialProviderIds,
  createSocialProviders,
  socialProviderTrustedOrigins,
} from './social-providers';
import { appleRelayEmailUndeliverable } from './services/apple-notifications';
import { signInCodeStorage } from './services/email-code-storage';
import { EMAIL_CODE_ALLOWED_ATTEMPTS, emailCodeAtomicVerify } from './services/email-code-atomic-verify';
import { crossSubDomainCookieOptions } from './auth-options';
import { resolveRequestUri } from './services/native-delegation/par';
import { EMAIL_OTP_ADDRESS_LIMIT_OFF } from './middleware/email-otp-rate-limit';
import { CLIENT_ADDRESS_LIMIT_RULES } from './services/auth-rate-limit';
import { exchangeNativeCode, generateNativeRefreshToken, withNativeTokenGuardErrors } from './services/native-delegation/code-exchange';
import { providerTokenOptions } from './services/native-delegation/provider-tokens';
import { emailSignupConfirmation } from './services/email-signup-confirmation';
import { sessionTokenPlugin } from './services/session-token';
import { hasFreshEmailStepUp } from './services/email-otp-step-up';
import { confirmedSocialProvider, socialConfirmation } from './services/social-confirmation';
import { assertCurrentSocialLink, socialLinkStatePlugin } from './services/social-link-state';
import { socialMailboxReview } from './services/social-mailbox-review';
import { betterAuthLog, log, logError } from './log';
import { emailOtpDelivery } from './services/email-otp-delivery';
import { withReviewerDatabase } from './services/reviewer-database';
import { reviewerAuth } from './services/reviewer-auth';
import { REVIEWER_MAX_SECONDS, capturedReviewer, reviewerActive, reviewerForUser } from './services/reviewer-accounts';
import { hasAcceptedTerms, termsRequired } from './services/terms';
import { capSessionRefresh, sessionCookieCapPlugin } from './services/session-cap';
import { SESSION_EXPIRES_IN_SECONDS, SESSION_UPDATE_AGE_SECONDS } from './services/session-lifetime';
import { signInLeaseSignOutPlugin } from './services/signin-lease-sign-out';
import { endMcpConnections, mcpConnectionRevocationPlugin, recordMcpConnection } from './services/mcp-connection';

export const prisma: PrismaClient = createPrismaClient();
const tee = createTeeClient();

// Initialize Resend for email OTP
const resend = process.env.RESEND_API_KEY
  ? new Resend(process.env.RESEND_API_KEY)
  : null;

// Environment-based configuration
const isDev = process.env.NODE_ENV !== 'production' && process.env.TEE_MODE !== 'production';
const otpDelivery = emailOtpDelivery(resend, isDev);
const rpID = process.env.WEBAUTHN_RP_ID!;
const origin = process.env.WEBAUTHN_ORIGIN!;

// Base URL for proper request context
const baseURL = process.env.BETTER_AUTH_URL!;

type AuthoritativeOauthClient = {
  id: string;
  type: string | null;
  public: boolean;
  tokenEndpointAuthMethod: string | null;
};

const oauthClientContext = defineRequestState<string | undefined>(() => undefined);

async function loadAuthoritativeOauthClient(
  database: PrismaClient,
  clientId: string | undefined,
): Promise<AuthoritativeOauthClient | null> {
  if (!clientId) return null;
  return database.oauthClient.findFirst({
    where: { clientId },
    select: { id: true, type: true, public: true, tokenEndpointAuthMethod: true },
  });
}

export async function buildKeyClaims(
  user: { id: string; email: string; emailVerified: boolean },
  scopes: string[],
  client: AuthoritativeOauthClient | undefined,
  _mutate = false,
  database: PrismaClient = prisma,
) {
  if (scopes.includes(TINYCLOUD_IDENTITY_SCOPE) && !scopes.includes(TINYCLOUD_MANAGE_KEY_SCOPE)) {
    return undefined;
  }
  if (!scopes.includes('keys')) return undefined;
  if (!client) return [];
  const keys = await database.ethereumKey.findMany({
    where: {
      ...personalKeyWhere(user.id),
      archivedAt: null,
      ...(scopes.includes(TINYCLOUD_SESSION_SCOPE)
        ? { keyType: 'MANAGED' as const }
        : {}),
    },
    select: {
      id: true,
      address: true,
      keyType: true,
    },
    orderBy: { keyIndex: 'asc' },
  });
  return keys.map((k) => ({
    address: k.address,
    keyType: k.keyType,
    keyId: k.id,
  }));
}

export async function buildOauthKeyClaims(
  user: { id: string; email: string; emailVerified: boolean },
  scopes: string[],
  client: AuthoritativeOauthClient | undefined,
  database: PrismaClient = prisma,
) {
  return buildKeyClaims(user, scopes, client, true, database);
}

/**
 * The identity is deliberately resolved server-side from the canonical-key
 * relation. OAuth clients receive no selector that could make a second
 * personal key appear to be the user's TinyCloud identity.
 */
export async function buildCanonicalTinyCloudIdentityClaim(
  user: { id: string },
  scopes: string[],
  client: AuthoritativeOauthClient | undefined,
  database: PrismaClient = prisma,
) {
  const hasManageKey = scopes.includes(TINYCLOUD_MANAGE_KEY_SCOPE);
  const hasIdentity = scopes.includes(TINYCLOUD_IDENTITY_SCOPE);
  if ((!hasManageKey && !hasIdentity) || !client) return undefined;
  if (!hasManageKey && (!hasIdentity || !isConfidentialWebClient(client))) return undefined;
  const key = await database.ethereumKey.findFirst({
    where: primaryKeyWhere(user.id),
    select: { id: true, address: true },
  });
  if (!key) return undefined;
  const address = getAddress(key.address);
  if (hasManageKey) {
    return {
      version: 'v1',
      keyId: key.id,
      address,
      chainId: 1,
      did: `did:pkh:eip155:1:${address}`,
      spaceId: `tinycloud:pkh:eip155:1:${address}:applications`,
    };
  }
  return {
    version: 'v1',
    address,
    chainId: 1,
    did: `did:pkh:eip155:1:${address}`,
  };
}

export async function buildUserInfoKeyClaims(
  user: { id: string; email: string; emailVerified: boolean },
  scopes: string[],
  client: AuthoritativeOauthClient | undefined,
  database: PrismaClient = prisma,
) {
  return buildKeyClaims(user, scopes, client, false, database);
}

const passkeyFreshnessPlugin = {
  id: 'openkey-passkey-freshness',
  hooks: {
    after: [{
      matcher: (ctx) => ctx.path === '/passkey/verify-authentication',
      handler: (async (ctx: { path?: string; headers?: Headers; body?: unknown; context: { returned?: unknown } }) => {
        return recordPasskeyFreshnessAfterHook(
          prisma,
          ctx.context.returned,
          ctx.headers?.get('x-openkey-passkey-ceremony'),
          (ctx.body as { response?: { id?: unknown } } | undefined)?.response?.id,
        );
      }) as AuthMiddleware,
    }, {
      // One passkey per interaction: a passkey sign-in that names its native request covers that request's Approve.
      matcher: (ctx) => ctx.path === '/passkey/verify-authentication',
      handler: (async (ctx: { headers?: Headers; body?: unknown; context: { returned?: unknown } }) => {
        return recordFlowPasskeyAfterHook(prisma, ctx.context.returned, ctx.headers?.get(FLOW_PASSKEY_HEADER), ctx.body);
      }) as AuthMiddleware,
    }],
  },
} satisfies BetterAuthPlugin;

const accountLinkingStepUpPlugin = {
  id: 'openkey-account-linking-step-up',
  hooks: {
    before: [{
      matcher: (ctx) => ctx.path === '/link-social' || ctx.path === '/unlink-account',
      handler: (async (ctx: { path: string; headers?: Headers; body?: unknown }) => {
        const session = ctx.headers ? await auth.api.getSession({ headers: ctx.headers, query: { disableRefresh: true } }) : null;
        if (!session || !await hasFreshEmailStepUp(prisma, session.session.id)) {
          throw new APIError('FORBIDDEN', {
            code: 'EMAIL_STEP_UP_REQUIRED',
            message: 'Verify an email code before changing linked accounts.',
          });
        }
        if (ctx.path === '/unlink-account'
          && (ctx.body as { providerId?: unknown } | undefined)?.providerId === 'apple') {
          throw new APIError('FORBIDDEN', {
            code: 'APPLE_UNLINK_REQUIRES_REVOCATION',
            message: 'Use the revocation-protected account unlink endpoint.',
          });
        }
        if (ctx.path === '/unlink-account' && await prisma.passkey.count({ where: { userId: session.user.id } }) === 0
          && (!session.user.emailVerified
            || await appleRelayEmailUndeliverable(prisma, session.user.id, session.user.email))) {
          throw new APIError('FORBIDDEN', {
            code: 'LAST_SIGN_IN_METHOD',
            message: 'Add a passkey or a deliverable verified email before unlinking this account.',
          });
        }
      }) as AuthMiddleware,
    }],
  },
} satisfies BetterAuthPlugin;

// @better-auth/oauth-provider >=1.7.29 passes all authorize query parameters
// through `ctx.query` without a stripping Zod schema, so native extension keys
// (`tinycloud_request`, `resource`, `login_method`) stay preserved and signed.

// The provider reads `accessTokenExpiresIn` from one options object for every token request, and has no hook for a
// per-audience value. The request's own `resource` (the audience the token is issued for) is in the endpoint context
// Better Auth already keeps per request, so read the lifetime from it when the provider asks. `scopeExpirations` and
// `customAccessTokenClaims` cannot do this: the first can only shorten, the second cannot change `exp`.
// `getCurrentAuthContextAsyncLocalStorage` is marked internal by Better Auth and its async sibling cannot serve a
// synchronous getter; @better-auth/oauth-provider is pinned exactly and oauth-mcp-token-lifetime.test.ts (real provider,
// interleaved requests) fails if an upgrade changes how the provider reads the option.
const endpointContext = await getCurrentAuthContextAsyncLocalStorage();
/** The `resource` the endpoint call in progress was made with, if any. */
function currentRequestResource(): unknown {
  return (endpointContext.getStore()?.body as { resource?: unknown } | undefined)?.resource;
}
function withMcpAccessTokenLifetime<T extends ReturnType<typeof oauthProvider>>(plugin: T): T {
  // An Apple reviewer's tokens end on the source deadline in whole seconds: exp = iat + lifetime <= floor(deadline).
  // The provider samples an integral iat and reads `accessTokenExpiresIn` (or `idTokenExpiresIn`) in the same
  // synchronous step, so the second this getter reads is iat's. It reads `refreshTokenExpiresIn` for that same iat only
  // after `customTokenResponseFields` has awaited the native code exchange, when the clock may be seconds later. The
  // access read keeps its second for the endpoint call and the refresh read subtracts that second. A second read
  // after iat only shortens a lifetime, so exp never passes the deadline (the database adapter also caps every row).
  const accessTokenSecond = new WeakMap<object, number>();
  const cappedLifetime = (seconds: number, token: 'access' | 'id' | 'refresh') => {
    const reviewer = capturedReviewer();
    if (!reviewer) return seconds;
    let remaining: number;
    if (reviewer.store === 'apple') {
      const call = endpointContext.getStore();
      let second = Math.floor(Date.now() / 1000);
      if (call && token === 'access') accessTokenSecond.set(call, second);
      if (call && token === 'refresh') second = accessTokenSecond.get(call) ?? second;
      remaining = Math.floor((reviewer.deadline ?? Date.now()) / 1000) - second;
    } else {
      remaining = Math.floor(((reviewer.deadline ?? Date.now()) - Date.now()) / 1000);
    }
    return Math.max(0, Math.min(REVIEWER_MAX_SECONDS, seconds, remaining));
  };
  Object.defineProperty(plugin.options, 'accessTokenExpiresIn', {
    enumerable: true,
    get: () => cappedLifetime(accessTokenExpiresInFor(currentRequestResource()), 'access'),
  });
  Object.defineProperty(plugin.options, 'idTokenExpiresIn', {
    enumerable: true, get: () => cappedLifetime(3600, 'id'),
  });
  Object.defineProperty(plugin.options, 'refreshTokenExpiresIn', {
    enumerable: true, get: () => cappedLifetime(7 * 24 * 3600, 'refresh'),
  });
  // @better-auth/oauth-provider 1.7.29 quirks guarded at the plugin boundary:
  // 1. Its `after` hook resumes `oAuthState` whenever `set-cookie` carries a session token,
  //    even on OAuth endpoints that already ran `runOAuth2Authorize` (when sliding session
  //    refresh sets a cookie), which would emit a second orphaned authorization code.
  // 2. Dynamic client registration (`POST /oauth2/register`) persists the union of
  //    `clientRegistrationDefaultScopes` and `clientRegistrationAllowedScopes` instead of
  //    the client's requested (or default) scopes, and leaves legacy `public`/`type` columns
  //    at their DB defaults. Narrow the newly created client back to its requested/default
  //    scopes and sync `public`/`type` before returning the 201 response.
  const OAUTH_CONTINUATION_PATHS = new Set(['/oauth2/authorize', '/oauth2/consent', '/oauth2/continue']);
  if (plugin.hooks?.after) {
    for (const hook of plugin.hooks.after) {
      const originalMatcher = hook.matcher;
      hook.matcher = (ctx) => !OAUTH_CONTINUATION_PATHS.has(ctx.path ?? '') && originalMatcher(ctx);
    }
    (plugin.hooks.after as unknown as Array<{ matcher: (ctx: { path?: string }) => boolean; handler: AuthMiddleware }>).push({
      matcher: (ctx) => ctx.path === '/oauth2/register',
      handler: createAuthMiddleware(async (ctx) => {
        const returned = ctx.context.returned;
        if (!returned || returned instanceof APIError) return;
        const isResponse = returned instanceof Response;
        if (isResponse && !returned.ok) return;
        const payload = isResponse
          ? await returned.clone().json().catch(() => null) as Record<string, unknown> | null
          : (typeof returned === 'object' ? returned as Record<string, unknown> : null);
        const clientId = typeof payload?.client_id === 'string' ? payload.client_id : null;
        if (!clientId) return;
        const rawScope = (ctx.body as { scope?: unknown } | undefined)?.scope;
        const allowedDynamicScopes = new Set<string>(DYNAMIC_CLIENT_REGISTRATION_ALLOWED_SCOPES);
        const requestedScopes = typeof rawScope === 'string' && rawScope.trim().length > 0
          ? [...new Set(rawScope.trim().split(/\s+/))].filter((scope) => allowedDynamicScopes.has(scope))
          : [];
        const scopes = requestedScopes.length > 0 ? requestedScopes : [...DEFAULT_OAUTH_SCOPES];
        const isPublic = payload?.token_endpoint_auth_method === 'none';
        const clientType = typeof payload?.application_type === 'string' ? payload.application_type : 'web';
        await prisma.oauthClient.update({
          where: { clientId },
          data: { scopes, public: isPublic, type: clientType },
        });
        const updatedPayload = { ...payload, scope: scopes.join(' ') };
        if (isResponse) {
          return Response.json(updatedPayload, { status: returned.status, headers: returned.headers });
        }
        return updatedPayload;
      }) as AuthMiddleware,
    });
  }
  return plugin;
}

// R9 (plan TC-1188 §2): a locked user's live sessions and OAuth tokens stop
// resolving everywhere Better Auth looks them up, including bearer sessions
// (the bearer plugin resolves through the same session lookup), the OAuth
// refresh grant and opaque access-token validation. The filter is on Better
// Auth's client only; OpenKey's own reads keep seeing the rows.
function withLockedUserFilter(db: PrismaClient): PrismaClient {
  const unlocked = { user: { lockedAt: null, reviewerHoldAt: null } };
  const filter = ({ args, query }: { args: { where?: object }; query: (args: unknown) => Promise<unknown> }) =>
    query({ ...args, where: args.where ? { AND: [args.where, unlocked] } : unlocked });
  const reads = { findFirst: filter, findMany: filter };
  return db.$extends({
    query: { session: reads, oauthAccessToken: reads, oauthRefreshToken: reads },
  }) as unknown as PrismaClient;
}

// Refresh token rows created before the resources column existed read `resources = []` from the column default. The
// provider checks a requested resource against a stored list only when one is recorded, so an empty list reads as
// none recorded (undefined; the column rejects null, and the provider writes undefined through to the default). A
// non-empty list is returned as stored. Only reads of that one column on that one model change; writes and every
// other model pass through.
function withEmptyRefreshResourcesAsNone(db: PrismaClient): PrismaClient {
  const asNone = (row: unknown) => {
    const resources = (row as { resources?: unknown } | null)?.resources;
    return Array.isArray(resources) && resources.length === 0 ? { ...(row as object), resources: undefined } : row;
  };
  const one = async ({ args, query }: { args: unknown; query: (args: unknown) => Promise<unknown> }) => asNone(await query(args));
  const many = async ({ args, query }: { args: unknown; query: (args: unknown) => Promise<unknown> }) => {
    const rows = await query(args);
    return Array.isArray(rows) ? rows.map(asNone) : rows;
  };
  return db.$extends({
    query: { oauthRefreshToken: { findFirst: one, findUnique: one, findMany: many } },
  }) as unknown as PrismaClient;
}

export const auth = betterAuth({
  baseURL,
  basePath: '/api/auth',
  secret: process.env.BETTER_AUTH_SECRET,
  disabledPaths: ['/token'], // Avoid conflicts with OAuth token endpoint
  logger: {
    level: 'debug',
    disableColors: true,
    log: betterAuthLog,
  },

  database: prismaAdapter(withEmptyRefreshResourcesAsNone(withReviewerDatabase(withLockedUserFilter(withNativeTokenGuardErrors(prisma)))), {
    provider: 'postgresql',
    transaction: true,
  }),

  // The email-code endpoints are limited per target email by middleware/email-otp-rate-limit.ts, ahead of this
  // handler; the address-keyed limit is off for them because the address is caller-chosen or shared.
  // For all other paths, keep the 1.6.10 behavior of skipping the limit when no usable client address is present
  // so requests without a client-address header are not pooled into one shared bucket per path.
  rateLimit: {
    customRules: {
      ...EMAIL_OTP_ADDRESS_LIMIT_OFF,
      ...CLIENT_ADDRESS_LIMIT_RULES,
    },
  },

  // Passwords stay disabled; email OTP is the default authentication path.
  emailAndPassword: {
    enabled: false,
  },

  // Session configuration
  session: {
    expiresIn: SESSION_EXPIRES_IN_SECONDS, // 7 days
    updateAge: SESSION_UPDATE_AGE_SECONDS, // Update session every 24 hours
    additionalFields: { reviewerEpoch: { type: 'number', required: false, input: false, returned: false } },
    storeSessionInDatabase: true, // Required for OAuth provider
  },

  user: {
    additionalFields: {
      socialCreatedProvider: { type: 'string', required: false, input: false, returned: false },
      socialEmailReviewedAt: { type: 'date', required: false, input: false, returned: false },
      lockedAt: { type: 'date', required: false, input: false, returned: false },
      reviewerHoldAt: { type: 'date', required: false, input: false, returned: false },
    },
  },

  account: {
    additionalFields: {
      appleClientId: { type: 'string', required: false, input: false, returned: false },
      appleRestoredAt: { type: 'date', required: false, input: false, returned: false },
      revokedAt: { type: 'date', required: false, input: false, returned: false },
    },
    encryptOAuthTokens: true,
    accountLinking: {
      disableImplicitLinking: true,
      allowDifferentEmails: true,
      allowUnlinkingAll: true,
      trustedProviders: configuredSocialProviderIds(process.env).includes('apple') ? ['apple'] : [],
    },
  },

  plugins: [
    {
      id: 'revoke-other-sessions',
      endpoints: {
        revokeOtherSessions: createAuthEndpoint('/revoke-other-sessions', {
          method: 'POST',
          requireHeaders: true,
          use: [sensitiveSessionMiddleware],
        }, async (ctx) => {
          const session = ctx.context.session;
          // Ending the other sign-ins also ends the MCP connections they approved (this device's stay)
          // and ends every skip of repeat approval checks, this session's included.
          await prisma.$transaction(async (tx) => {
            const ended = await tx.session.findMany({ where: { userId: session.user.id, token: { not: session.session.token } }, select: { id: true } });
            await tx.session.deleteMany({ where: { userId: session.user.id, token: { not: session.session.token } } });
            await tx.user.update({ where: { id: session.user.id }, data: { credentialEpoch: { increment: 1 } } });
            await endMcpConnections(tx, session.user.id, { sessionIds: ended.map((row) => row.id) });
          });
          return ctx.json({ status: true });
        }),
      },
    },
    // An app signing out of its OpenKey session stops that sign-in's own renewal lease, and nothing else.
    signInLeaseSignOutPlugin(prisma),
    sessionCookieCapPlugin(),
    // `/revoke-session` and `/revoke-sessions` end the MCP connections of the sessions they revoke; `/sign-out` does not.
    mcpConnectionRevocationPlugin(prisma),
    passkeyFreshnessPlugin,
    // TC-1198: passkey enrolment and removal need a fresh step-up.
    passkeyEnrolmentPlugin(prisma, (headers): Promise<ResolvedSession | null> => auth.api.getSession({ headers, query: { disableRefresh: true } })),
    accountLinkingStepUpPlugin,
    socialLinkStatePlugin(prisma),
    socialConfirmation(prisma),
    socialMailboxReview(prisma),
    // Passkeys are an encouraged optional sign-in and step-up method.
    passkey({
      rpID,
      rpName: 'OpenKey',
      origin,
      authentication: {
        // Better Auth does not expose a per-request requireUserVerification
        // option. Keep ordinary login behavior unchanged, but require UV on
        // the server-issued ceremony marker used for custody freshness.
        afterVerification: async ({ ctx, verification }) => {
          if (ctx.headers?.get('x-openkey-passkey-ceremony')) {
            assertFreshPasskeyUserVerification(verification);
          }
        },
      },
    }),

    // Email OTP is the default registration and sign-in method. A verified code
    // for an unknown email asks the user to confirm before an account exists.
    emailOTP({
      sendVerificationOTP: otpDelivery.sendVerificationOTP,
      generateOTP({ email }: { email: string }) {
        if (process.env.TEE_MODE === 'development' && email === 'test@openkey.dev') {
          return '000000';
        }
        return undefined;
      },
      otpLength: 6,
      expiresIn: 300, // 5 minutes
      allowedAttempts: EMAIL_CODE_ALLOWED_ATTEMPTS,
      // Codes are stored hashed, so a resend mails a new code and the earlier
      // one stops working; the sign-in page asks for the latest email.
      resendStrategy: 'rotate',
      storeOTP: signInCodeStorage,
    }),
    otpDelivery.plugin,
    emailSignupConfirmation(prisma),

    // Bearer plugin - returns the signed session token in the set-auth-token header, and accepts
    // only that signed form back. OpenKey's pages read it through /session-token after a redirect.
    bearer({ requireSignature: true }),
    sessionTokenPlugin(),

    // JWT plugin (required for OAuth provider)
    jwt(),

    // OAuth 2.1 Provider - enables third-party apps to authenticate users
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    withMcpAccessTokenLifetime(oauthProvider({
      clientPrivileges: async ({ action }) => {
        if (action === 'create' || action === 'list') return true;
        const request = await getCurrentAuthContext();
        const clientId = action === 'read' ? request.query?.client_id : request.body?.client_id;
        if (!hasOAuthClientId(clientId)) return false;
        const organizationClient = await prisma.oauthClient.findFirst({
          where: { clientId, organizationId: { not: null } },
          select: { id: true },
        });
        return !organizationClient;
      },
      requestUriResolver: ({ requestUri, clientId }) => resolveRequestUri(prisma, requestUri, clientId),
      loginPage: `${origin}/auth/login`,
      consentPage: `${origin}/oauth/consent`,
      // TC-3232: an account that has not accepted the current Terms is sent to the Terms screen before
      // consent or a code, and resumes with POST /oauth2/continue {postLogin: true}.
      postLogin: {
        page: `${origin}/auth/terms`,
        shouldRedirect: async ({ user }: { user: { id: string } }) => !await hasAcceptedTerms(prisma, user.id),
        // Consents are not scoped by a reference; the provider's type requires the hook.
        consentReferenceId: () => undefined,
      },
      allowDynamicClientRegistration: dynamicClientRegistrationEnabled(),
      allowUnauthenticatedClientRegistration: dynamicClientRegistrationEnabled(),
      resources: oauthValidAudiences(baseURL).map((identifier) => ({
        identifier,
        allowedScopes: [...OAUTH_SCOPES],
      })),
      // Dynamically registered MCP clients (ChatGPT, Claude, etc.) request hosted resource
      // audiences without pre-linking oauth_client_resource rows.
      enforcePerClientResources: false,
      scopes: [...OAUTH_SCOPES],
      clientRegistrationDefaultScopes: [...DEFAULT_OAUTH_SCOPES],
      clientRegistrationAllowedScopes: [...DYNAMIC_CLIENT_REGISTRATION_ALLOWED_SCOPES],
      accessTokenExpiresIn: DEFAULT_ACCESS_TOKEN_EXPIRES_IN, // replaced per request by withMcpAccessTokenLifetime
      refreshTokenExpiresIn: 60 * 60 * 24 * 7, // 7 days in seconds
      idTokenExpiresIn: 60 * 60, // 1 hour in seconds
      storeClientSecret: { hash: hashOAuthClientSecret },
      generateClientSecret: generateOAuthClientSecret,
      storeTokens: 'hashed',
      generateRefreshToken: (): Promise<string> => generateNativeRefreshToken(prisma, providerTokenOptions(auth)),
      async customTokenResponseFields({ grantType, user, scopes, verificationValue }) {
        // R9: no grant (authorization code or refresh) issues tokens to a
        // locked user, whatever was authorized before the lock.
        if (user && (await prisma.user.findUnique({ where: { id: user.id }, select: { lockedAt: true } }))?.lockedAt) {
          throw new APIError('BAD_REQUEST', { error: 'invalid_grant', error_description: 'The account is locked' });
        }
        // TC-3232: no grant issues tokens until the account accepts the Terms. This runs before the provider
        // rotates a refresh token, so a refused refresh leaves the token usable once the account accepts.
        if (user && !await hasAcceptedTerms(prisma, user.id)) {
          const { error_description, terms_url } = termsRequired();
          throw new APIError('BAD_REQUEST', { error: 'invalid_grant', error_description, terms_url });
        }
        if (user) {
          const reviewer = await reviewerForUser(prisma, user.id);
          if (reviewer) {
            const captured = capturedReviewer();
            if (captured?.userId !== user.id || !captured.sessionId || !reviewerActive(reviewer, captured.epoch)) {
              throw new APIError('BAD_REQUEST', { error: 'invalid_grant' });
            }
            const source = await prisma.session.findFirst({
              where: { id: captured.sessionId, userId: user.id, reviewerEpoch: captured.epoch, expiresAt: { gt: new Date() },
                createdAt: { gt: new Date(Date.now() - REVIEWER_MAX_SECONDS * 1000) } },
            });
            if (!source) throw new APIError('BAD_REQUEST', { error: 'invalid_grant' });
            await prisma.reviewerAccount.updateMany({
              where: { store: reviewer.store, userId: user.id, installEpoch: captured.epoch },
              data: { grantSessionId: source.id },
            });
          }
        }
        // Runs before any access, refresh or ID token is created. A token
        // carrying tinycloud:delegation comes only from the native code
        // exchange, never from the provider's other grants.
        let nativeFields: Record<string, unknown> = {};
        if (grantType === 'authorization_code') {
          nativeFields = await exchangeNativeCode(prisma, `${baseURL}/api/auth`, { user, scopes, verificationValue });
        } else if (scopes.includes(TINYCLOUD_DELEGATION_SCOPE)) {
          throw new APIError('BAD_REQUEST', {
            error: 'invalid_grant',
            error_description: `${TINYCLOUD_DELEGATION_SCOPE} is not issued by this grant`,
          });
        }
        // The hosted MCP's connection outlives the sign-in that approved it: record the approving session's id,
        // user, client and 30-day end now, while the session is live, so the tokens issued below stay active after
        // a sign-out (mcp-connection.ts). A write that fails leaves the connection bound to the web session, as
        // before, and never fails the exchange.
        if (grantType === 'authorization_code' && user && scopes.includes(TINYCLOUD_MCP_SCOPE)) {
          const approvedSession = verificationValue?.sessionId;
          const approvedClient = verificationValue?.query?.client_id;
          if (typeof approvedSession === 'string' && typeof approvedClient === 'string') {
            try {
              await recordMcpConnection(prisma, { userId: user.id, clientId: approvedClient, sessionId: approvedSession });
            } catch (error) {
              logError('error', 'mcp_connection_record_failed', error);
            }
          }
        }
        // Runs after the provider authenticates the client, before either
        // opaque/JWT access tokens or the ID token are created. Refresh has no
        // verificationValue: resolve the same request credentials the provider
        // validated, including Basic-header precedence over body client_id.
        let clientId = verificationValue?.query?.client_id;
        if (grantType === 'refresh_token') {
          const ctx = await getCurrentAuthContext();
          const authorization = ctx.request?.headers.get('authorization');
          clientId = authorization?.startsWith('Basic ')
            ? Buffer.from(authorization.slice(6), 'base64').toString('utf8').split(':', 1)[0]
            : ctx.body?.client_id;
        }
        // A 12 hour token is for the hosted MCP only: asking for an MCP resource without the MCP scope is refused, so
        // the long lifetime cannot be minted by a client that was never consented to MCP access.
        if (accessTokenExpiresInFor(currentRequestResource()) > DEFAULT_ACCESS_TOKEN_EXPIRES_IN && !scopes.includes(TINYCLOUD_MCP_SCOPE)) {
          throw new APIError('BAD_REQUEST', {
            error: 'invalid_scope',
            error_description: `${TINYCLOUD_MCP_SCOPE} is required for this resource`,
          });
        }
        await oauthClientContext.set(clientId);
        return nativeFields;
      },
      async customAccessTokenClaims({ user, scopes }) {
        if (!user || !scopes.includes(TINYCLOUD_MCP_SCOPE)) return {};
        const client = await loadAuthoritativeOauthClient(prisma, await oauthClientContext.get());
        if (!client) return {};
        const keys = await prisma.ethereumKey.findMany({
          where: {
            ...personalKeyWhere(user.id),
            archivedAt: null,
          },
          select: { address: true },
          orderBy: { keyIndex: 'asc' },
        });
        return {
          [TINYCLOUD_OWNER_DIDS_CLAIM]: keys.map((key) =>
            `did:pkh:eip155:1:${key.address}`
          ),
        };
      },
      async customIdTokenClaims({ user, scopes }) {
        const claims: Record<string, unknown> = {};

        // Email claims
        const emailClaims = buildEmailClaims(user, scopes);
        Object.assign(claims, emailClaims);

        const client = await loadAuthoritativeOauthClient(prisma, await oauthClientContext.get());
        const keys = client
          ? await buildOauthKeyClaims(user, scopes, client)
          : [];
        if (keys) claims.keys = keys;
        const canonicalIdentity = await buildCanonicalTinyCloudIdentityClaim(
          user,
          scopes,
          client ?? undefined,
        );
        if (canonicalIdentity) claims[TINYCLOUD_CANONICAL_IDENTITY_CLAIM] = canonicalIdentity;

        return claims;
      },
      async customUserInfoClaims({ user, scopes, jwt }) {
        const claims: Record<string, unknown> = buildEmailClaims(user, scopes);
        const clientId = (jwt as { client_id?: string; azp?: string }).client_id ?? (jwt as { client_id?: string; azp?: string }).azp;
        const client = await loadAuthoritativeOauthClient(prisma, clientId);
        const keys = await buildUserInfoKeyClaims(
          user,
          scopes,
          client ?? undefined,
        );
        if (keys) claims.keys = keys;
        const canonicalIdentity = await buildCanonicalTinyCloudIdentityClaim(user, scopes, client ?? undefined);
        if (canonicalIdentity) claims[TINYCLOUD_CANONICAL_IDENTITY_CLAIM] = canonicalIdentity;
        return claims;
      },
    })) as any,
    reviewerAuth(prisma, origin),
    // Last: reviewer sign-in answers its own paths before a code is graded, and every other hook that
    // can refuse one of the code endpoints runs first, so no code is spent on a request that is refused.
    emailCodeAtomicVerify(prisma),
  ],

  // Provider entries are present only when every required secret is configured.
  socialProviders: createSocialProviders(process.env, async (providerAccountId) => {
    const account = await prisma.account.findFirst({
      where: {
        providerId: 'apple',
        accountId: providerAccountId,
      },
      select: {
        user: {
          select: {
            email: true,
            name: true,
            image: true,
          },
        },
      },
    });
    return account?.user ?? null;
  }),

  // Trust proxy for production (dstack gateway)
  trustedOrigins: socialProviderTrustedOrigins(origin),

  // Cross-subdomain cookies: session cookie set on api.openkey.so must be
  // readable by openkey.so (e.g. after Google OAuth redirect back to the web app).
  // In dev (localhost), cookies share the domain naturally so this is only needed in prod.
  advanced: {
    crossSubDomainCookies: crossSubDomainCookieOptions(isDev),
  },

  // Auto-generate an Ethereum key when a new user is created
  // User.autoSignEnabled is @default(true) in Prisma, so every new account
  // starts with bootstrap Auto-Sign enabled before this provisioning hook runs.
  databaseHooks: {
    // Ordinary web sessions use the shared absolute cap; reviewer sessions end one hour after sign-in.
    session: {
      update: {
        before: async (data, context) => {
          const capped = await capSessionRefresh(data, context);
          const source = context?.context.session?.session;
          if (data.expiresAt === undefined || !source || !await reviewerForUser(prisma, source.userId)) return capped;
          const requested = new Date(capped?.data.expiresAt ?? data.expiresAt).getTime();
          return { data: { expiresAt: new Date(Math.min(
            requested, new Date(source.createdAt).getTime() + REVIEWER_MAX_SECONDS * 1000,
          )) } };
        },
      },
    },
    user: {
      create: {
        before: async (user) => {
          if (user.emailVerified !== true) {
            throw new APIError('FORBIDDEN', {
              code: 'UNVERIFIED_EMAIL',
              message: 'A verified email is required to create an OpenKey account.',
            });
          }
          const socialProvider = await confirmedSocialProvider.get();
          if (socialProvider) return { data: { socialCreatedProvider: socialProvider } };
        },
        after: async (user) => {
          try {
            const privateKey = generatePrivateKey();
            const address = getAddressFromPrivateKey(privateKey);
            const sealingContext = createSealingContext();
            const sealingKey = await tee.deriveKey(`openkey/key/${sealingContext}`);
            const sealedBlob = await seal(privateKey, sealingKey);

            const key = await prisma.ethereumKey.create({
              data: {
                userId: user.id,
                custody: 'PERSONAL',
                address,
                publicKey: address,
                sealedBlob,
                sealingContext,
                isCanonicalTinyCloud: true,
                keyIndex: 0,
                label: 'Key 0',
              },
              select: { id: true, address: true, keyType: true, isCanonicalTinyCloud: true },
            });
            log('info', 'auth_key_generated');
            // TC-4593: a new account gets its default TinyCloud spaces and location record in the background, with no
            // screen. Never blocks or fails the sign-up.
            void import('./services/tinycloud-bootstrap-registry')
              .then(({ scheduleDefaultTinyCloudAccount }) => scheduleDefaultTinyCloudAccount({ prisma, userId: user.id, key, privateKey }))
              .catch(() => undefined);
          } catch (error) {
            logError('error', 'auth_key_generation_failed', error);
          }
        },
      },
    },
    account: {
      create: { before: async (account) => {
        if (account.providerId === 'google' || account.providerId === 'apple') {
          await assertCurrentSocialLink(prisma, account.providerId, account.userId);
        }
        if (account.providerId === 'apple') {
          const clientId = await appleTokenClientId.get();
          if (!clientId) throw new APIError('FORBIDDEN', {
            code: 'APPLE_ISSUING_CLIENT_UNKNOWN',
            message: 'The Apple token issuer was not verified.',
          });
          // Linking (or confirmed creation) restores the Apple identity now. In
          // whole seconds, Apple's event_time unit: a revocation from before
          // this second is ignored, one from this second or later applies.
          const restoredAt = new Date(Math.floor(Date.now() / 1000) * 1000);
          return { data: { appleClientId: clientId, appleRestoredAt: restoredAt } };
        }
      } },
      update: { before: async (account) => {
        await assertCurrentSocialLink(prisma);
        const clientId = await appleTokenClientId.get();
        if (clientId && (account.refreshToken !== undefined || account.accessToken !== undefined)) {
          // A sign-in by `sub` restores the link: it clears revokedAt, and
          // appleRestoredAt advances to the later of its value and the id_token
          // iat in one statement, so concurrent sign-ins never move it back.
          const signIn = await appleTokenSignIn.get();
          if (!signIn) return { data: { appleClientId: clientId } };
          const issuedAt = new Date(signIn.issuedAt * 1000);
          // Postgres re-checks the condition on the locked row, so the later value wins.
          await prisma.account.updateMany({
            where: {
              providerId: 'apple', accountId: signIn.sub,
              OR: [{ appleRestoredAt: null }, { appleRestoredAt: { lt: issuedAt } }],
            },
            data: { appleRestoredAt: issuedAt },
          });
          return { data: { appleClientId: clientId, revokedAt: null } };
        }
      } },
    },
  },
});

// Export auth type for client
export type Auth = typeof auth;
