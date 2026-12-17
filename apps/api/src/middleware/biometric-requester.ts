// Who is asking, on the routes a biometric requester calls (creating a consent link, claiming its result, and the
// voiceprint match): an OpenKey OAuth client with an access token for one of its users (from any origin, no
// cookies), or a signed-in OpenKey session on the account origin. A bearer that is not a live OAuth access token
// is treated as an OpenKey session token and accepted only from the account origin, as everywhere else.
import type { MiddlewareHandler } from 'hono';
import { cors } from 'hono/cors';
import { auth } from '../auth';
import { isAccountOriginAllowed, resolveOriginPolicy } from '../origin-policy';
import { storedOpaqueAccessToken, providerTokenOptions } from '../services/native-delegation/provider-tokens';
import { hasAcceptedTerms, termsRequired } from '../services/terms';
import { redirectUriOrigins, type ConsentLinkRequester } from '../services/biometrics-consent-link';

const ACCOUNT_ORIGINS_DEFAULT = 'http://localhost:5173,http://localhost:3000';
const BEARER = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i;

type OauthDatabase = {
  oauthAccessToken: { findUnique: (args: any) => Promise<any> };
  oauthClient: { findUnique: (args: any) => Promise<any> };
  termsAcceptance: any;
};

export type BiometricRequesterContext = {
  Variables: { biometricRequester: ConsentLinkRequester; sessionId: string | null };
};

export type BiometricRequesterDeps = {
  database: OauthDatabase;
  now?: () => Date;
  /** The stored lookup value of an opaque access token (the OAuth provider's own normalization). */
  storedAccessToken?: (token: string) => Promise<string | null>;
  session?: (headers: Headers) => Promise<{ user: { id: string }; session: { id: string } } | null>;
};

/** A live OAuth access token of an enabled client, or null. */
async function oauthRequester(deps: BiometricRequesterDeps, token: string): Promise<Extract<ConsentLinkRequester, { kind: 'oauth' }> | null> {
  const stored = await (deps.storedAccessToken ?? ((raw) => storedOpaqueAccessToken(providerTokenOptions(auth), raw)))(token)
    .catch(() => null);
  if (!stored) return null;
  const row = await deps.database.oauthAccessToken.findUnique({ where: { token: stored } });
  const now = (deps.now ?? (() => new Date()))();
  if (!row || row.revoked || !(row.expiresAt instanceof Date) || row.expiresAt.getTime() <= now.getTime() || !row.userId) return null;
  const client = await deps.database.oauthClient.findUnique({ where: { clientId: row.clientId } });
  if (!client || client.disabled) return null;
  return {
    kind: 'oauth',
    userId: row.userId,
    clientId: client.clientId,
    appName: typeof client.name === 'string' && client.name.trim() ? client.name.trim().slice(0, 100) : client.clientId,
    appOrigins: redirectUriOrigins(Array.isArray(client.redirectUris) ? client.redirectUris : []),
    redirectUris: Array.isArray(client.redirectUris) ? client.redirectUris.filter((uri: unknown): uri is string => typeof uri === 'string') : [],
  };
}

export function requireBiometricRequester(deps: BiometricRequesterDeps): MiddlewareHandler<BiometricRequesterContext> {
  return async (c, next) => {
    const authorization = c.req.header('authorization');
    const origin = c.req.header('origin');
    const bearer = authorization ? BEARER.exec(authorization)?.[1] : undefined;
    if (authorization && !bearer) return c.json({ error: 'Unauthorized' }, 401);
    if (bearer && bearer.length <= 8192) {
      const requester = await oauthRequester(deps, bearer);
      if (requester) {
        if (!await hasAcceptedTerms(deps.database as never, requester.userId)) return c.json(termsRequired(), 403);
        c.set('biometricRequester', { ...requester, origin });
        c.set('sessionId', null);
        return next();
      }
    }
    if (!bearer && !c.req.header('cookie')) return c.json({ error: 'Unauthorized' }, 401);
    // An OpenKey session (cookie, or its bearer token) only from the account origin.
    if (!isAccountOriginAllowed(origin, ACCOUNT_ORIGINS_DEFAULT)) {
      return c.json({ error: bearer ? 'Unauthorized' : 'Requests are accepted only from the OpenKey account origin' }, bearer ? 401 : 403);
    }
    const session = await (deps.session ?? ((headers) => auth.api.getSession({ headers, query: { disableRefresh: true } }) as never))(c.req.raw.headers).catch(() => null);
    if (!session) return c.json({ error: 'Unauthorized' }, 401);
    if (!await hasAcceptedTerms(deps.database as never, session.user.id)) return c.json(termsRequired(), 403);
    c.set('biometricRequester', { kind: 'session', userId: session.user.id });
    c.set('sessionId', session.session.id);
    return next();
  };
}

/** The requester paths: creating a consent link, claiming its result, the match, and the session-key invocations. */
export function isBiometricRequesterPath(method: string, pathname: string): boolean {
  if (pathname === '/api/biometrics/match') return true;
  if (pathname === '/api/biometrics/consent-links/family-grants') return method === 'GET' || method === 'OPTIONS';
  if (pathname === '/api/biometrics/consent-links/renewal-status') return method === 'POST' || method === 'OPTIONS';
  if (/^\/api\/biometrics\/invoke\/(match|enroll|status|revoke)$/.test(pathname)) return true;
  if (pathname === '/api/biometrics/consent-links' || pathname === '/api/biometrics/consent-links/') {
    return method === 'POST' || method === 'OPTIONS';
  }
  return /^\/api\/biometrics\/consent-links\/[A-Za-z0-9_-]{1,128}\/result$/.test(pathname);
}

const requesterCors = cors({
  origin: '*',
  credentials: false,
  allowMethods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400,
});

/**
 * One CORS decision per request: a third-party origin calling a requester path gets credential-free `*` (it
 * authenticates with its OAuth access token, never cookies); OpenKey's own origins keep the restricted policy.
 */
export function biometricRequesterAwareCors(restricted: MiddlewareHandler): MiddlewareHandler {
  return (c, next) => {
    const origin = c.req.header('origin');
    const credentialed = origin !== undefined && resolveOriginPolicy('http://localhost:5173').includes(origin);
    if (!credentialed && isBiometricRequesterPath(c.req.method, new URL(c.req.url).pathname)) return requesterCors(c, next);
    return restricted(c, next);
  };
}
