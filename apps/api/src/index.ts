import './log'; // Keep first: patches dependency console output before any dependency module runs.
import './install-process-handlers'; // Install fatal handlers before dependency startup (skipped under NODE_ENV=test).
import { appleReviewEnabled } from './services/reviewer-apple-policy';
import { startReviewerCleanup } from './services/reviewer-cleanup';
import { reviewerCleanupNode } from './services/reviewer-cleanup-node';
import type { JSONWebKeySet } from 'jose';
import { Hono, type MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { cors } from 'hono/cors';
import { apiErrorHandler, log, logConfigInvalid, logError, logLegacyResealFailed, requestLogger, type ApiEnv } from './log';
import {
  oauthProviderAuthServerMetadata,
  oauthProviderOpenIdConfigMetadata,
} from '@better-auth/oauth-provider';
import { initializeReviewersAtBoot, reviewerRequest } from './services/reviewer-accounts';
import { createReviewerRouteGuard, createReviewerAuthAudit } from './middleware/reviewer';
import { JWT_SHAPE } from './services/access-token-verifier';
import { storedOpaqueAccessToken } from './services/native-delegation/provider-tokens';
import { auth, prisma as authPrisma } from './auth';
import { createReviewerAdminRouter } from './routes/reviewer-admin';
import { keysRouter } from './routes/keys';
import { nostrKeysRouter } from './routes/nostr-keys';
import { accountRouter } from './routes/account';
import { createAccountBootstrapRouter } from './routes/account-bootstrap';
import { accountSetupRouter } from './routes/account-setup';
import { spaceRegistrationRouter } from './routes/space-registration';
import { presentCredentialRouter } from './routes/present-credential';
import { createAccountTermsRouter } from './routes/account-terms';
import { createBiometricsConsentRouter } from './routes/biometrics-consent';
import { createBiometricsSettingsRouter } from './routes/biometrics-settings';
import { createBiometricsConsentLinkRouter } from './routes/biometrics-consent-link';
import { createBiometricsDelegationVerifyRouter } from './routes/biometrics-delegation-verify';
import { createBiometricsMatchRouter } from './routes/biometrics-match';
import { createBiometricsInvokeRouter, createBiometricsSessionGrantRouter } from './routes/biometrics-session';
import { biometricRequesterAwareCors } from './middleware/biometric-requester';
import { biometricAuditLog, deriveBiometricState } from './services/biometrics-consent';
import { setBiometricReleaseProvider } from './services/biometric-guards';
import {
  ledgerBiometricNodeRevoker,
  nodeBiometricTemplatePurger,
  setBiometricNodeRevoker,
  setBiometricTemplatePurger,
} from './services/biometrics-management';
import { termsRelease } from './services/terms';
import { allowBeforeTerms, allowBeforeTermsWhen, allowBrowserBeforeTerms, createTermsSessionGuard, createTermsSubjectGuard } from './middleware/terms';
import { oauthAdminRouter } from './routes/oauth-admin';
import { createResourceIntrospectRouter } from './routes/oauth-resource-introspect';
import { createResourceMcpGrantRouter } from './routes/oauth-resource-mcp-grant';
import { createMcpOAuthDelegationRouter } from './routes/mcp-oauth-delegation';
import { MCP_AUDIENCES, oauthValidAudiences } from './oauth-config';
import { createOauthBrandingRouter } from './routes/oauth-branding';
import { passkeyProxyRouter } from './routes/passkey-proxy';
import { secretsRouter } from './routes/secrets';
import { variablesRouter } from './routes/variables';
import { delegateRouter } from './routes/delegate';
import { preparedHandoffRouter } from './routes/prepared-handoffs';
import { ownerRevocationRouter } from './routes/owner-revocation-runtime';
import { internalMetricsRouter } from './routes/internal-metrics';
import { scoreboardMetricsRouter } from './routes/scoreboard-metrics';
import { organizationsRouter } from './routes/organizations';
import { createOrgKeysRouter } from './routes/org-keys';
import { createOrgRegistrationRouter } from './routes/org-registration';
import { createOrgOwnerCheckRouter } from './routes/org-owner-check';
import { ORG_OWNER_CHECK_PATH } from './services/org-owner-check';
import { tenantConsoleRouter } from './routes/tenant-console';
import { deviceAuthorizationRouter } from './routes/device-authorization';
import { approvalRequestRouter } from './routes/approval-requests';
import { createDelegationCodeRouter, createPrismaDelegationCodeStore } from './routes/delegation-codes';
import { requireSession } from './middleware/session';
import { requireAccountOriginForSensitiveAuth } from './middleware/bearer-origin';
import { mountEmailOtpRateLimit } from './middleware/email-otp-rate-limit';
import { trackAuthorization, trackTokenExchange, trackUniqueUser } from './analytics';
import { configuredSocialProviderIds } from './social-providers';
import { API_EXPOSED_HEADERS, corsOriginPolicy } from './origin-policy';
import { readBuildInfo } from './build-info';
import { createCachedReadinessCheck, readinessHandler } from './readiness';
import { createProviderInterceptors } from './services/native-delegation/interceptors';
import { createRevokeDenylist } from './services/revoked-access-token';
import { createAccessTokenVerifier } from './services/access-token-verifier';
import { createMcpUserinfoGuard } from './services/mcp-userinfo-guard';
import { createLockedSubjectGuard } from './services/locked-subject-guard';
import { createAppleWebhookHandler } from './services/apple-notifications';
import { providerTokenOptions } from './services/native-delegation/provider-tokens';
import { handlePar } from './services/native-delegation/par';
import { createNativeDelegationConsentRouter } from './routes/native-delegation-consent';
import { createApprovalStepUpRouter } from './routes/approval-step-up';
import { handleNativeRenewOrRevoke } from './services/native-delegation/renew-revoke';
import { handleNativeStepUpRequest } from './services/native-delegation/step-up';
import { createTeeClient, resolveTeeMode } from '@openkey/tee';
import { resealLegacyAtBoot } from './services/legacy-reseal-boot';
import {
  protocolAwareCors,
  withNativeDelegationMetadata,
} from './services/native-delegation/public-protocol';
import { startTinyCloudBootstrapSweep } from './services/tinycloud-bootstrap-sweep';
import { startRenewalLeaseStopSweep } from './services/renewal-lease-sweep';
import { startRevokePendingSweep } from './services/native-delegation/revoke-pending';
import { createAccountExportRouter, createKeyExportRouter, createPublicExportCancelRouter } from './routes/key-export';
import { startKeyExportSweep } from './services/key-export-sweep';
import { startBiometricRetentionSweep } from './services/biometric-retention-sweeper';
import { createResendWebhookHandler } from './services/key-export-webhook';
import { createResendExportMailer } from './services/key-export-notifications';
import { stopRenewalLeasesBestEffort } from './services/renewal-lease-revocation';


const betterAuthUrl = process.env.BETTER_AUTH_URL;
try {
  if (!betterAuthUrl) throw new Error();
  new URL(betterAuthUrl);
} catch {
  logConfigInvalid('BETTER_AUTH_URL');
  throw new Error('Invalid API configuration');
}
// A Terms release that is set but invalid would gate every account on a version no one can accept.
try {
  termsRelease();
} catch {
  logConfigInvalid('TERMS_RELEASE');
  throw new Error('Invalid API configuration');
}

// Create Hono app
const app = new Hono<ApiEnv>();

// Middleware
app.use('*', requestLogger);
app.use('/api/*', async (_c, next) => reviewerRequest.run({}, next));
app.use('/api/review-account/*', bodyLimit({ maxSize: 4096 }));
app.use('/api/auth/reviewer/*', bodyLimit({ maxSize: 4096 }));
app.use('/api/review-account/*', createReviewerAuthAudit(authPrisma));
app.use('/api/auth/sign-in/reviewer', bodyLimit({ maxSize: 16384 }));
app.use('/api/auth/sign-in/email-otp', bodyLimit({ maxSize: 16384 }));
// Email-code sends and checks are limited per target email (and by a shared ceiling) before any other auth work.
mountEmailOtpRateLimit(app, process.env.NODE_ENV);
app.use('/api/auth/*', createReviewerAuthAudit(authPrisma));
app.use('/api/*', createReviewerRouteGuard(authPrisma, async (headers) => {
  if (!headers.has('cookie') && !headers.has('authorization')) return [];
  const principals: Array<{ userId: string; sessionId: string | null }> = [];
  const session = await auth.api.getSession({ headers, query: { disableRefresh: true } });
  if (session) principals.push({ userId: session.user.id, sessionId: session.session.id });
  const token = /^bearer +(\S+)$/i.exec(headers.get('authorization') ?? '')?.[1];
  if (!token || token.length > 8192) return principals;
  if (JWT_SHAPE.test(token)) {
    const payload = await reviewerTokenVerifier(token, tokenAudiences);
    if (typeof payload?.sub === 'string') {
      principals.push({ userId: payload.sub, sessionId: typeof payload.sid === 'string' ? payload.sid : null });
    }
    return principals;
  }
  const stored = await storedOpaqueAccessToken(providerTokenOptions(auth), token);
  const row = stored ? await authPrisma.oauthAccessToken.findUnique({ where: { token: stored } }) : null;
  if (row && row.expiresAt > new Date()) principals.push({ userId: row.userId, sessionId: row.sessionId });
  return principals;
}));

// Zero-gesture bootstrap signing: allow any origin. Third-party apps call
// this from the browser with a bearer session token (no cookies), and the
// auto-sign policy gate restricts what can ever be signed to the bootstrap
// allowlist. credentials:false keeps cookie auth off this route entirely.
app.use('/api/delegate/sign', cors({
  origin: '*',
  credentials: false,
  maxAge: 86400,
}));

// OAuth discovery, public client branding, and public protocol endpoints
// (token; native delegation PAR, renew and revoke) answer any origin without credentials:
// native apps call them from capacitor:// and https://localhost WebViews,
// and PKCE plus session proofs, not cookies, authenticate them. Every other
// route, including the cookie-authenticated consent routes, keeps the
// restricted credentialed policy.
// Biometric requester routes (creating a consent link, claiming its result, the match) also answer any other
// origin without credentials: a third-party site calls them with its OpenKey OAuth access token.
const credentialedCors = biometricRequesterAwareCors(protocolAwareCors(cors({
  origin: corsOriginPolicy('http://localhost:5173'),
  credentials: true,
  exposeHeaders: API_EXPOSED_HEADERS,
  maxAge: 86400,
})));
const registrationCors = cors({
  origin: (origin) => origin === 'https://openkey.so' ? origin : undefined,
  credentials: true,
  exposeHeaders: API_EXPOSED_HEADERS,
});
// The OpenCredentials owner check is server-to-server: no browser origin is ever allowed, so it gets no CORS headers.
app.use('*', (c, next) => {
  if (c.req.path === ORG_OWNER_CHECK_PATH || c.req.path === `${ORG_OWNER_CHECK_PATH}/`) return next();
  const isRegistrationPostOrPreflight = c.req.method === 'POST'
    || (c.req.method === 'OPTIONS' && c.req.header('access-control-request-method')?.toUpperCase() === 'POST');
  const registration = isRegistrationPostOrPreflight && (
    c.req.path === '/api/org-keys'
    || c.req.path === '/api/org-keys/'
    || c.req.path === '/api/org-registration/intents'
    || c.req.path === '/api/org-registration/intents/'
  );
  return registration ? registrationCors(c, next) : credentialedCors(c, next);
});

// Health check: verify the required database migration contract once and cache
// the verified result so steady-state probes do not query Postgres across regions.
const apiReadiness = createCachedReadinessCheck();
app.get('/health', readinessHandler(apiReadiness.check, readBuildInfo));

app.use('/api/auth/*', requireAccountOriginForSensitiveAuth);
app.use('/api/auth/oauth2/get-clients', async (c, next) => {
  await next();
  if (c.res.status !== 200) return;

  const response = c.res;
  const clients = await response.clone().json() as Array<{ client_id?: unknown }>;
  if (!Array.isArray(clients) || clients.length === 0) return;
  const clientIds = clients.flatMap(({ client_id }) => typeof client_id === 'string' ? [client_id] : []);
  if (clientIds.length === 0) return;

  const organizationClients = await authPrisma.oauthClient.findMany({
    where: { clientId: { in: clientIds }, organizationId: { not: null } },
    select: { clientId: true },
  });
  if (organizationClients.length === 0) return;

  const organizationClientIds = new Set(organizationClients.map(({ clientId }) => clientId));
  const headers = new Headers(response.headers);
  headers.delete('content-length');
  c.res = new Response(JSON.stringify(clients.filter(({ client_id }) =>
    typeof client_id !== 'string' || !organizationClientIds.has(client_id),
  )), { status: response.status, statusText: response.statusText, headers });
});
// Analytics middleware - runs BEFORE auth handler, uses next() to capture response
// POST /api/auth/oauth2/token → track token exchange + unique user
app.use('/api/auth/oauth2/token', async (c, next) => {
  // Clone the request body before auth handler consumes it
  const clonedReq = c.req.raw.clone();

  await next();

  // Only track successful token exchanges
  if (c.res.status !== 200) return;

  try {
    const body = await clonedReq.formData().catch(() => null);
    const clientId = body?.get('client_id') as string | null;

    if (clientId) {
      // Fire-and-forget: don't block the response
      trackTokenExchange(clientId).catch((err) =>
        logError('error', 'analytics_token_exchange_failed', err)
      );
      trackUniqueUser(clientId).catch((err) =>
        logError('error', 'analytics_unique_user_failed', err)
      );
    }
  } catch (err) {
    logError('error', 'analytics_token_tracking_failed', err);
  }
});

// GET /api/auth/oauth2/authorize → track authorization on successful redirect
app.use('/api/auth/oauth2/authorize', async (c, next) => {
  await next();

  // Successful authorizations result in a 302 redirect with a code
  if (c.res.status !== 302) return;

  try {
    const url = new URL(c.req.url);
    const clientId = url.searchParams.get('client_id');

    if (clientId) {
      trackAuthorization(clientId).catch((err) =>
        logError('error', 'analytics_authorization_failed', err)
      );
    }
  } catch (err) {
    logError('error', 'analytics_authorization_tracking_failed', err);
  }
});

// Better Auth marks metadata handlers as server-only when basePath is not `/`.
// Export the RFC 8414 issuer path explicitly so remote OAuth clients can
// discover OpenKey without knowing Better Auth's internal route layout.
// The OAuth plugin is cast in auth.ts to work around Better Auth's plugin
// inference depth, so its server-only APIs are present at runtime but omitted
// from the inferred Auth type here.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const authorizationServerMetadata = oauthProviderAuthServerMetadata(auth as any);
const oauthIssuer = `${process.env.BETTER_AUTH_URL}/api/auth`;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const openIdConfiguration = oauthProviderOpenIdConfigMetadata(auth as any);
app.get('/.well-known/oauth-authorization-server', (c) =>
  authorizationServerMetadata(c.req.raw).then((response) => withNativeDelegationMetadata(response, oauthIssuer))
);
app.get('/.well-known/oauth-authorization-server/api/auth', (c) =>
  authorizationServerMetadata(c.req.raw).then((response) => withNativeDelegationMetadata(response, oauthIssuer))
);
app.get('/.well-known/openid-configuration', (c) =>
  openIdConfiguration(c.req.raw)
);
app.get('/api/auth/.well-known/openid-configuration', (c) =>
  openIdConfiguration(c.req.raw)
);

// Public capability discovery keeps login buttons aligned with server config.
// Only public sign-in capabilities are exposed, never credentials.
app.get('/api/auth/providers', (c) =>
  c.json({ providers: configuredSocialProviderIds(), appleReviewEnabled: appleReviewEnabled() })
);

// Fail-closed guards for delegation clients, ahead of the provider's
// authorize, refresh and revoke handling.
app.post('/api/auth/oauth2/par', (c) => handlePar(c.req.raw, authPrisma));
app.post('/api/auth/oauth2/tinycloud/renew', (c) => handleNativeRenewOrRevoke(c.req.raw, authPrisma, oauthIssuer, 'renew'));
app.post('/api/auth/oauth2/tinycloud/revoke', (c) => handleNativeRenewOrRevoke(c.req.raw, authPrisma, oauthIssuer, 'revoke'));
app.post('/api/auth/oauth2/tinycloud/stepup', (c) => handleNativeStepUpRequest(c.req.raw, authPrisma, oauthIssuer));

// The key set /api/auth/jwks serves, read server-side. Through auth.handler the read would share the
// public /jwks rate-limit bucket, which any caller can fill, and every token check would then fail.
const jwtApi = auth.api as unknown as { getJwks(): Promise<JSONWebKeySet>; signJWT(input: { body: { payload: Record<string, unknown> } }): Promise<{ token: string }> };
const readSigningKeys = () => jwtApi.getJwks();
const tokenAudiences = oauthValidAudiences(process.env.BETTER_AUTH_URL!);
const reviewerTokenVerifier = createAccessTokenVerifier({ issuer: oauthIssuer, getJwks: readSigningKeys });

// Token status check for registered resource servers (the hosted MCP server).
// The provider's own /oauth2/introspect, further down, is untouched.
app.route('/api/oauth/resource/introspect', createResourceIntrospectRouter({
  prisma: authPrisma,
  issuer: oauthIssuer,
  validAudiences: tokenAudiences,
  getJwks: readSigningKeys,
}));
app.route('/api/oauth/resource/mcp-grant', createResourceMcpGrantRouter({
  prisma: authPrisma,
  issuer: oauthIssuer,
  validAudiences: tokenAudiences,
  getJwks: readSigningKeys,
}));
// A JWT access token revoked at the provider's /oauth2/revoke is recorded, so the status check
// above answers inactive for it. Outside the interceptors: it acts on the final answer.
// An MCP access token lasts 12 hours; the provider's /oauth2/userinfo would answer for it after the owner revoked it,
// disconnected the app or signed out, so it gets the status check's tests first (TC-1366).
app.use('/api/auth/oauth2/userinfo', createMcpUserinfoGuard({
  database: authPrisma,
  verify: createAccessTokenVerifier({ issuer: oauthIssuer, getJwks: readSigningKeys }),
  mcpAudiences: MCP_AUDIENCES,
}));
// A locked user's access tokens are not active (R9, TC-1231): a JWT has no row
// the lock filter in auth.ts can hide, so the provider's own answer is checked.
app.use('/api/auth/oauth2/userinfo', createLockedSubjectGuard(authPrisma));
app.use('/api/auth/oauth2/introspect', createLockedSubjectGuard(authPrisma));
// TC-3232: until the account accepts the Terms, its tokens get no userinfo answer, and no consent or
// postLogin continue goes ahead. Declining a consent stays open: leaving never requires agreeing.
app.use('/api/auth/oauth2/userinfo', createTermsSubjectGuard(authPrisma));
const termsSessionUserId = async (headers: Headers) =>
  (await auth.api.getSession({ headers, query: { disableRefresh: true } }))?.user.id ?? null;
app.use('/api/auth/oauth2/consent', createTermsSessionGuard(authPrisma, termsSessionUserId, { allowDenial: true }));
app.use('/api/auth/oauth2/continue', createTermsSessionGuard(authPrisma, termsSessionUserId));
app.use('/api/auth/*', createRevokeDenylist({
  database: authPrisma,
  verify: createAccessTokenVerifier({ issuer: oauthIssuer, getJwks: readSigningKeys }),
  validAudiences: tokenAudiences,
}));
app.use('/api/auth/*', createProviderInterceptors({
  database: authPrisma,
  tokens: providerTokenOptions(auth),
  provider: (request) => auth.handler(request),
  // `disableRefresh`: interceptor reads must not silently advance DB session expiry without returning Set-Cookie.
  getSessionUserId: async (headers) => (await auth.api.getSession({ headers, query: { disableRefresh: true } }))?.user.id ?? null,
  // `disableRefresh`: reading the age must not renew the session.
  getSessionCreatedAt: async (headers) => (await auth.api.getSession({ headers, query: { disableRefresh: true } }))?.session.createdAt ?? null,
  authorizationCodes: {
    find: async (identifier) => (await auth.$context).internalAdapter.findVerificationValue(identifier),
    delete: async (identifier) => (await auth.$context).internalAdapter.deleteVerificationByIdentifier(identifier),
  },
}));

// The session read answers without the session token. A bearer is the signed token, which OpenKey's
// pages get from `set-auth-token` or /api/auth/session-token. Server-side `auth.api.getSession` is unaffected.
app.get('/api/auth/get-session', async (c, next) => {
  await next();
  if (!c.res.headers.get('content-type')?.includes('application/json')) return;
  const body = await c.res.clone().json().catch(() => null) as { session?: Record<string, unknown> } | null;
  if (!body?.session || !('token' in body.session)) return;
  delete body.session.token;
  const headers = new Headers(c.res.headers);
  headers.delete('content-length');
  c.res = new Response(JSON.stringify(body), { status: c.res.status, headers });
});

// better-auth routes - mount at /api/auth
// Avoid async/await wrapper to preserve AsyncLocalStorage context in Bun
app.on(['POST', 'GET'], '/api/auth/*', (c) => {
  return auth.handler(c.req.raw);
});

// Apple server-to-server notifications (TC-1231). Outside Better Auth's base
// path; not found unless Apple sign-in and APPLE_WEBHOOK_AUDIENCE are set.
app.post('/api/webhooks/apple', bodyLimit({
  maxSize: 32 * 1024,
  onError: (c) => c.json({ error: 'invalid_notification' }, 400),
}), createAppleWebhookHandler({ database: authPrisma }));

// Resend delivery events (TC-1441): a bounce or complaint on an export alert cancels the export. Svix-signed;
// not found unless RESEND_WEBHOOK_SECRET is set.
app.post('/api/webhooks/resend', bodyLimit({
  maxSize: 64 * 1024,
  onError: (c) => c.json({ error: 'invalid_body' }, 400),
}), createResendWebhookHandler(authPrisma));

// Ways out (TC-3232): leaving never requires agreeing, so these answer for an account that hasn't accepted
// the current Terms. Marked here, ahead of the routers that serve them, so their `requireSession` skips the
// Terms check. Agreeing to anything, and managing the account, still wait for acceptance.
// An email step-up is a way out only for deleting the account; its other purposes manage the account.
const deleteAccountStepUp = allowBeforeTermsWhen(4 * 1024, (body) => body.purpose === 'delete_account');
// Claiming a handoff is a way out only for an owner revocation (the claim service reads `kind` the same way
// and accepts no kind but owner-revocation); a sign-in handoff grants access.
const ownerRevocationClaim = allowBeforeTermsWhen(6 * 1024, (body) =>
  !!body.request && typeof body.request === 'object' && !Array.isArray(body.request) && 'kind' in body.request);
const WAYS_OUT: Array<['GET' | 'POST' | 'DELETE', string, MiddlewareHandler?]> = [
  // What the web's ways-out page reads to offer them: the account (the delete flow), its connected apps and its
  // renewing permissions. Own-account reads with no side effects.
  ['GET', '/api/account'],
  ['GET', '/api/account/tinycloud-apps'],
  ['GET', '/api/account/renewal-leases'],
  // Reading what you hold before deleting the account (secret names, variable names and values): the browser
  // session only (a request with an Authorization header stays gated), reads only (every write stays gated).
  // `/status` is here because it restores the TinyCloud session that listing needs after a restart.
  ['GET', '/api/secrets/status', allowBrowserBeforeTerms],
  ['GET', '/api/secrets', allowBrowserBeforeTerms],
  ['GET', '/api/variables', allowBrowserBeforeTerms],
  ['POST', '/api/account/step-up/email-otp/send', deleteAccountStepUp],
  ['POST', '/api/account/step-up/email-otp/verify', deleteAccountStepUp],
  ['POST', '/api/account/step-up/passkey/options'], // a passkey step-up proves what a passkey sign-in does
  ['POST', '/api/account/step-up/passkey/verify'],
  ['POST', '/api/account/delete'],
  ['DELETE', '/api/account/tinycloud-apps/*'], // disconnecting a TinyCloud, MCP or identity app
  ['POST', '/api/account/renewal-leases/:leaseCid/stop'],
  ['DELETE', '/api/keys/nostr/grants/:grantId'],
  ['POST', '/api/delegate/handoffs/claim', ownerRevocationClaim],
  ['POST', '/api/delegate/owner-revocation/*'],
  ['POST', '/api/delegate/handoffs/cancel-claimed'],
  ['POST', '/api/approval-requests/:id/deny'],
  ['POST', '/api/device-authorizations/:transactionId/deny'],
  // TC-1441: a pending key export can always be seen and cancelled (or the account frozen), Terms or not.
  ['GET', '/api/account/exports/active', allowBrowserBeforeTerms],
  ['POST', '/api/keys/exports/:exportId/cancel'],
  // TC-4605: biometric consent can always be seen, its receipts downloaded, and withdrawn, Terms or not.
  ['GET', '/api/biometrics/copy', allowBrowserBeforeTerms],
  ['GET', '/api/biometrics/status', allowBrowserBeforeTerms],
  ['GET', '/api/biometrics/audit-log', allowBrowserBeforeTerms],
  ['GET', '/api/biometrics/receipt/:id', allowBrowserBeforeTerms],
  ['POST', '/api/biometrics/withdraw'],
  // TC-4608: Settings -> Biometrics: the overview, 1-tap revocation of a delegation, and deleting the voiceprint.
  ['GET', '/api/biometrics/manage/overview', allowBrowserBeforeTerms],
  ['POST', '/api/biometrics/manage/delegations/:cid/revoke'],
  ['POST', '/api/biometrics/manage/delete-voiceprint'],
];
for (const [method, path, marker = allowBeforeTerms] of WAYS_OUT) app.on(method, path, marker);

// Key export (TC-1441): 24-hour timelock and mandatory 2FA. Mounted ahead of the key and account routers that
// share their prefixes; the email cancel links live outside /api/keys, which requires a session.
const keyExportDeps = {
  db: authPrisma,
  tee: createTeeClient(),
  mailer: createResendExportMailer(),
  rp: { rpID: process.env.WEBAUTHN_RP_ID!, origin: process.env.WEBAUTHN_ORIGIN! },
  stopLeases: (userId: string) => stopRenewalLeasesBestEffort(authPrisma, userId, { kind: 'all', includeNativeStops: true }),
  session: requireSession,
};
app.route('/api/keys', createKeyExportRouter(keyExportDeps));
app.route('/api/account', createAccountExportRouter(keyExportDeps));
app.route('/api/key-exports', createPublicExportCancelRouter(keyExportDeps));

// Key management routes
app.route('/api/keys', keysRouter);

// Nostr key custody + signing routes (secp256k1 Schnorr, structurally
// separate from the Ethereum/ECDSA routes above)
app.route('/api/keys/nostr', nostrKeysRouter);

// Account management routes. The Terms and bootstrap routes come first: the account router refuses an account
// that has not accepted them.
app.route('/api/account/terms', createAccountTermsRouter(authPrisma));
app.route(
  '/api/account/bootstrap',
  createAccountBootstrapRouter(authPrisma, (headers) =>
    auth.api.getSession({ headers, returnHeaders: true }) as Promise<
      import('./routes/account-bootstrap').BootstrapSessionRead
    >,
  ),
);
app.route('/api/account', accountRouter);
// OpenKey's own account setup page: a session from an OpenKey origin only (a bearer token on its five setup routes).
app.route('/api/account-setup', accountSetupRouter);
// OpenKey's own space registration page: self-correcting location record registration for a named space.
app.route('/api/space-registration', spaceRegistrationRouter);
app.route('/api/present-credential', presentCredentialRouter);
// Biometric consent ledger (TC-4605) & server guard release provider (TC-4606); new releases only with BIOMETRICS_ENABLED=true.
setBiometricReleaseProvider({
  hasActiveBiometricRelease: async (userId) =>
    deriveBiometricState(await biometricAuditLog(authPrisma, userId)).activeRelease !== null,
});
// Settings -> Biometrics (TC-4608): overview, delegation revocation, voiceprint deletion, webhook receivers.
// A revocation is its ledger row (the match route reads it); deletion erases the template from the owner's space.
setBiometricNodeRevoker(ledgerBiometricNodeRevoker);
setBiometricTemplatePurger(nodeBiometricTemplatePurger(authPrisma));
app.route('/api/biometrics/manage', createBiometricsSettingsRouter(authPrisma));
// Biometric consent links (TC-4610) & live delegation verification: mounted ahead of the ledger router, whose session gate covers its whole prefix.
app.route('/api/biometrics/consent-links', createBiometricsConsentLinkRouter(authPrisma));
app.route('/api/biometrics/delegations', createBiometricsDelegationVerifyRouter(authPrisma));
app.route('/api/biometrics/match', createBiometricsMatchRouter(authPrisma));
// Sign-in with a biometric screen: the delegation to the site's session key, and the invocations it signs.
app.route('/api/biometrics/session-grants', createBiometricsSessionGrantRouter(authPrisma));
app.route('/api/biometrics/invoke', createBiometricsInvokeRouter(authPrisma));
app.route('/api/biometrics', createBiometricsConsentRouter(authPrisma));

// Passkey proxy routes (for iframe embed mode)
app.route('/api/passkey', passkeyProxyRouter);

// OAuth admin routes (protected by ADMIN_API_KEY)
app.route('/api/admin/oauth', oauthAdminRouter);
app.post('/api/review-account/:action', async c => {
  const action = c.req.param('action');
  if (!['delete-intent', 'delete'].includes(action)) return c.json({ error: 'Not found' }, 404);
  const url = new URL(c.req.url);
  url.pathname = '/api/auth/reviewer/' + action;
  return auth.handler(new Request(url, c.req.raw));
});

app.route('/api/admin/review-accounts', createReviewerAdminRouter(authPrisma));

// Internal metrics route (protected by INTERNAL_METRICS_TOKEN)
app.route('/api/internal/metrics', internalMetricsRouter);
// Counts-only scoreboard metrics (protected by OPENKEY_METRICS_READ_TOKEN)
app.route('/api/internal/scoreboard', scoreboardMetricsRouter);

// Secrets and variables routes (TinyCloud-backed)
app.route('/api/secrets', secretsRouter);
app.route('/api/variables', variablesRouter);

// Delegate route (CLI auth flow)
app.route('/api/delegate/handoffs', preparedHandoffRouter);
app.route('/api/delegate/owner-revocation', ownerRevocationRouter);
app.route('/api/delegate', delegateRouter);
app.route('/api/oauth/tinycloud/requests', createNativeDelegationConsentRouter(authPrisma));
app.route('/api/oauth/mcp-delegation', createMcpOAuthDelegationRouter({
  prisma: authPrisma,
  sessionMiddleware: requireSession,
  issuer: oauthIssuer,
  authSecret: process.env.BETTER_AUTH_SECRET!,
  validAudiences: tokenAudiences,
  signJwt: async (payload) => (await jwtApi.signJWT({ body: { payload } })).token,
}));
app.route('/api/approval-step-up', createApprovalStepUpRouter(authPrisma));
app.route('/api/oauth/tinycloud', createOauthBrandingRouter(authPrisma));
app.route('/api/device-authorizations', deviceAuthorizationRouter);
app.route('/api', approvalRequestRouter);
app.route('/api/delegation-codes', createDelegationCodeRouter({
  store: createPrismaDelegationCodeStore(),
  sessionMiddleware: requireSession,
}));

// Developer Organizations own OAuth application configuration and membership only.
app.route('/api/organizations', organizationsRouter);
app.route('/api/console/organizations', tenantConsoleRouter);

// Organization keys are separate from personal keys under /api/keys (TC-1518).
app.use('/api/org-keys/*', bodyLimit({
  maxSize: 64 * 1024,
  onError: (c) => c.json({ error: 'Payload too large' }, 413),
}));
app.route('/api/org-keys', createOrgKeysRouter({
  prisma: authPrisma,
  tee: createTeeClient(),
  sessionMiddleware: requireSession,
}));

app.use('/api/org-registration/*', bodyLimit({
  maxSize: 16 * 1024,
  onError: (c) => c.json({ error: 'Payload too large' }, 413),
}));
app.route('/api/org-registration', createOrgRegistrationRouter({
  prisma: authPrisma,
  sessionMiddleware: requireSession,
}));

// OpenCredentials asks whether an account owns an org key (TC-128). Authenticated by its issuer-signed JWS only.
app.route(ORG_OWNER_CHECK_PATH, createOrgOwnerCheckRouter({ prisma: authPrisma }));

// 404 handler
app.notFound((c) => c.json({ error: 'Not found' }, 404));

// Error handler
app.onError(apiErrorHandler);

// One-time startup migration: ensure all OAuth clients have full scopes
import { createPrismaClient } from '@openkey/db';
const ALL_SCOPES = ['openid', 'email', 'keys', 'offline_access'];

if (process.env.NODE_ENV !== 'test') {
  (async () => {
    try {
      const prisma = createPrismaClient();
      const result = await prisma.oauthClient.updateMany({
        where: {
          scopes: { equals: ['openid'] },
        },
        data: {
          scopes: ALL_SCOPES,
        },
      });
      if (result.count > 0) {
        log('info', 'oauth_client_scopes_updated');
      }
      await prisma.$disconnect();
    } catch (err) {
      logError('error', 'oauth_client_scopes_update_failed', err);
    }
  })();

  // Reviewer authority is settled before Bun can serve this module. A failure leaves every
  // reviewer refused and does not stop the API for ordinary users.
  log('info', 'api_starting');
  // TC-3554: one-time re-seal of keys sealed under the pre-move root. Off unless the compose enables it. Any
  // failure ends the process here, before Bun can serve this module: the API never listens on a half-migrated
  // database. Finished rows stay finished, so the restart policy resumes where this stopped. The process holds
  // two minutes before it exits, so a failure that will not go away retries about once per two minutes, not in
  // a tight loop against the KMS.
  try {
    await resealLegacyAtBoot(authPrisma, createTeeClient());
  } catch (error) {
    logLegacyResealFailed(error);
    await new Promise((resolve) => setTimeout(resolve, 120_000));
    throw error;
  }
  await initializeReviewersAtBoot(authPrisma);
}

// Persisted cleanup runs outside account transactions and survives restarts.
if (process.env.NODE_ENV !== 'test') startReviewerCleanup(authPrisma, reviewerCleanupNode);

// Start server
const port = parseInt(process.env.API_PORT || '3001');

// Retries failed TinyCloud account setup in the background. Off under tests; kill switch is read per tick.
if (process.env.NODE_ENV !== 'test') startTinyCloudBootstrapSweep();
// Retries native lease withdrawal. OPENKEY_RENEWAL_LEASES=stop also revokes every live lease (TC-3088).
if (process.env.NODE_ENV !== 'test') startRenewalLeaseStopSweep(authPrisma);
// Retries the node revocation of step-up delegations OpenKey withdrew after the node had registered them (TC-3569).
// Not behind the step-up switch: a record already written must still be revoked with the switch off.
if (process.env.NODE_ENV !== 'test') startRevokePendingSweep(authPrisma);
// Key export timelock sweep (TC-1441): stuck alerts, reminders, unlock, expiry. Kill switch OPENKEY_KEY_EXPORT_SWEEP=off.
if (process.env.NODE_ENV !== 'test') startKeyExportSweep(keyExportDeps);
// Biometric template retention and necessity review (TC-4609). Not behind BIOMETRICS_ENABLED: records already
// written still expire on schedule. Kill switch OPENKEY_BIOMETRIC_RETENTION_SWEEP=off.
if (process.env.NODE_ENV !== 'test') startBiometricRetentionSweep(authPrisma);
// Prime the cached database migration-contract check in the background at boot.
if (process.env.NODE_ENV !== 'test') void apiReadiness.warmup();

export { app };

export default {
  port,
  fetch: app.fetch,
};
