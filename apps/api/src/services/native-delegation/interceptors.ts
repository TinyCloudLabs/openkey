import { REVIEWER_MAX_SECONDS, captureReviewer, reviewerActive, reviewerForUser } from '../reviewer-accounts';
import type { Context, MiddlewareHandler } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { ADMIN_MANAGED_SCOPES, TINYCLOUD_DELEGATION_SCOPE, TINYCLOUD_MCP_SCOPE } from '../../oauth-config';
import { isNativeDelegationClient } from './policy';
import { NATIVE_DELEGATION_ENDPOINT_PATHS } from './public-protocol';
import { mcpRefreshRefusal } from '../mcp-refresh-session';
import { mcpAuthorizeNeedsFreshSignIn, withLoginPrompt } from '../mcp-authorize-freshness';
import { storedOpaqueAccessToken, storedRefreshToken, storedToken, type ProviderTokenOptions } from './provider-tokens';
import { authoritativeQuery, matchesAuthoritativeQuery } from './par';
import { nativeUserRetryAfter } from './user-rate-limit';
import { noRepeatsOutsideSignedNames } from '../oauth-signed-query';

/**
 * Fail-closed guards in front of better-auth's OAuth provider (spec:
 * "Provider refresh and revoke interception").
 *
 * - Authorize: `tinycloud:delegation` is never requested on the authorize
 *   URL, and a delegation client may not omit `scope`, because the provider
 *   would default to the client's scopes.
 * - Token, `grant_type=refresh_token`: refused for a native token and for a
 *   native-capable client.
 * - Token, any other grant: a `resource` parameter is refused for a
 *   native-capable client, so the provider never issues it a JWT access
 *   token. Like any failed exchange, the refusal spends the authorization
 *   code, but only a code issued to the client presenting it.
 * - Revoke: refused for a `Bearer `-prefixed token; for a native-capable
 *   client, anything but its own access token; a native refresh token; and a
 *   token issued to another client (plan amendment A2). No side effects. An
 *   unknown token otherwise gets RFC 7009's 200 once the provider has
 *   validated the client, JWT-shaped or not.
 * - Client create/update: admin-managed scopes (`tinycloud:delegation`,
 *   `tinycloud:manage-key`, `tinycloud:identity`) are never added or removed
 *   through the provider's user-facing client routes.
 *
 * Native tokens are classified by how they were issued, never by the
 * client's current configuration. Tokens are normalized with the provider's
 * own options before every lookup, and bodies are parsed the way the provider
 * parses them; duplicate parameters are refused rather than resolved.
 */

const AUTH_BASE_PATH = '/api/auth';
const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded';
const CANONICAL_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export type ProviderInterceptorDatabase = Pick<PrismaClient, 'oauthClient' | 'oauthRefreshToken' | 'oauthAccessToken' | 'oauthConsent' | 'tinyCloudNativeGrant' | 'tinyCloudNativeRequest' | 'session' | '$queryRaw' | '$executeRaw' | 'reviewerAccount' | 'user' | 'termsAcceptance'>;

type Refusal = { status: 400 | 401 | 405 | 429 | 503; error: string; description: string; retryAfter?: number };
/**
 * Send this request to the provider instead, then answer RFC 7009's 200 if
 * it reports the token unknown.
 */
type UnknownToken = { unknownToken: Request };
type Decision = Refusal | null | UnknownToken | { replacement: Request } | { redirect: string };
const JSON_MEDIA_TYPE = /^application\/([a-z0-9.+-]*\+)?json/i;
type ParsedBody = { params: URLSearchParams } | { refusal: Refusal } | { passThrough: true };

/** The route better-call dispatches on: everything after the first base path. */
export function providerPath(url: string): string | null {
  const pathname = new URL(url).pathname;
  const index = pathname.indexOf(AUTH_BASE_PATH);
  if (index < 0) return null;
  return pathname.slice(index + AUTH_BASE_PATH.length).replace(/\/+$/, '');
}

function refuse(c: Context, refusal: Refusal): Response {
  return c.json({ error: refusal.error, error_description: refusal.description }, refusal.status, {
    'Cache-Control': 'no-store',
    ...(refusal.retryAfter ? { 'Retry-After': String(refusal.retryAfter) } : {}),
  });
}

function duplicateKey(params: URLSearchParams): string | undefined {
  const seen = new Set<string>();
  for (const key of params.keys()) {
    if (seen.has(key)) return key;
    seen.add(key);
  }
  return undefined;
}

function scopeList(scope: string | null): string[] {
  return (scope ?? '').split(' ').filter(Boolean);
}

/**
 * The JSON body better-call hands the client routes. Their schemas need
 * arrays and objects, which only JSON can carry, so any other body fails the
 * provider's validation and passes through untouched.
 */
async function parseProviderJson(request: Request): Promise<Record<string, unknown> | null> {
  if (!request.body || !JSON_MEDIA_TYPE.test((request.headers.get('content-type') ?? '').toLowerCase())) return null;
  try {
    const body: unknown = JSON.parse(await request.clone().text());
    return body && typeof body === 'object' && !Array.isArray(body) ? body as Record<string, unknown> : null;
  } catch {
    // The provider's own parse fails the same way, before any write.
    return null;
  }
}

const adminManagedScope: Refusal = {
  status: 400,
  error: 'invalid_scope',
  description: `${[...ADMIN_MANAGED_SCOPES].join(' and ')} are granted only by OpenKey admins`,
};

function mentionsAdminManagedScope(scope: unknown): boolean {
  return typeof scope === 'string' && scopeList(scope).some((entry) => ADMIN_MANAGED_SCOPES.has(entry));
}

/**
 * better-call accepts a body when the media type contains the form type and
 * then parses it as JSON, form or text depending on further substrings. Only
 * the exact form type is parsed here. Anything else the provider would accept
 * is refused; anything it rejects (415, missing body) passes through.
 */
export async function parseProviderForm(request: Request): Promise<ParsedBody> {
  if (!request.body) return { passThrough: true };
  const mediaType = (request.headers.get('content-type') ?? '').toLowerCase().split(';')[0]!.trim();
  if (mediaType !== FORM_MEDIA_TYPE) {
    return mediaType.includes(FORM_MEDIA_TYPE)
      ? { refusal: { status: 400, error: 'invalid_request', description: `Content-Type must be ${FORM_MEDIA_TYPE}` } }
      : { passThrough: true };
  }
  const params = new URLSearchParams(await request.clone().text());
  const duplicate = duplicateKey(params);
  if (duplicate) {
    return { refusal: { status: 400, error: 'invalid_request', description: `parameter ${duplicate} is repeated` } };
  }
  return { params };
}

/**
 * Client identity as the provider resolves it: a Basic header, when present,
 * replaces the body credentials. Only canonical base64 is accepted so this
 * decoder and the provider's always agree on the client_id.
 */
export function requestClients(request: Request, params: URLSearchParams): { effective: string | null; candidates: string[] } | Refusal {
  const authorization = request.headers.get('authorization');
  const bodyClient = params.get('client_id');
  if (!authorization?.startsWith('Basic ')) {
    return { effective: bodyClient, candidates: bodyClient ? [bodyClient] : [] };
  }
  const encoded = authorization.slice('Basic '.length);
  const invalid: Refusal = { status: 401, error: 'invalid_client', description: 'invalid authorization header format' };
  if (!CANONICAL_BASE64.test(encoded)) return invalid;
  const decoded = Buffer.from(encoded, 'base64').toString('utf8');
  const separator = decoded.indexOf(':');
  if (separator <= 0 || separator === decoded.length - 1) return invalid;
  const basicClient = decoded.slice(0, separator);
  return { effective: basicClient, candidates: [...new Set([basicClient, ...(bodyClient ? [bodyClient] : [])])] };
}

/**
 * The client secret as the provider reads it: a Basic header's secret (the text
 * between the first and second colon, as the provider splits it) replaces the
 * body's `client_secret`. Only call this after `requestClients` accepted the header.
 */
function requestSecret(request: Request, params: URLSearchParams): string | null {
  const authorization = request.headers.get('authorization');
  if (!authorization?.startsWith('Basic ')) return params.get('client_secret');
  const decoded = Buffer.from(authorization.slice('Basic '.length), 'base64').toString('utf8');
  return decoded.split(':', 2)[1] ?? null;
}

export interface ProviderInterceptorOptions {
  database: ProviderInterceptorDatabase;
  /** The provider plugin's configured options; see `providerTokenOptions`. */
  tokens: ProviderTokenOptions;
  /** better-auth's request handler, for an unknown token's rewritten revoke. */
  provider: (request: Request) => Response | Promise<Response>;
  getSessionUserId: (headers: Headers) => Promise<string | null>;
  /**
   * When the signed-in session was created, read without renewing it, or null
   * when there is none. Without it an MCP authorize request is not checked for age.
   */
  getSessionCreatedAt?: (headers: Headers) => Promise<Date | null>;
  /**
   * better-auth's verification storage, where the provider keeps
   * authorization codes: `internalAdapter.findVerificationValue` and
   * `deleteVerificationByIdentifier`, called with the stored code value.
   */
  authorizationCodes: {
    find: (identifier: string) => Promise<{ value: string; createdAt?: Date | string } | null>;
    delete: (identifier: string) => Promise<void>;
  };
}

async function consentGeneration(database: Pick<PrismaClient, '$queryRaw'>, userId: string, clientId: string): Promise<bigint> {
  const rows = await database.$queryRaw<{ generation: bigint }[]>`
    SELECT generation FROM tinycloud_native_consent_generation WHERE "userId" = ${userId} AND "clientId" = ${clientId}`;
  return rows[0]?.generation ?? 0n;
}

/**
 * Puts a consent row back the way it was before the provider's consent step rewrote its scopes (TC-3569). One
 * UPDATE, applied only if the row still holds exactly what the provider wrote for a step-up
 * (`['tinycloud:delegation']`) and the consent generation is still the one read with `before`. A withdrawal or an
 * update-consent after the provider's write either deletes the row, replaces its scopes, or moves the
 * generation, so none of them is undone, and nothing withdrawn is recreated. A snapshot that did not hold the
 * delegation scope is never restored.
 */
export async function restoreStepUpConsent(
  database: Pick<PrismaClient, '$executeRaw'>,
  before: { id: string; userId: string; clientId: string; scopes: string[]; updatedAt: Date; generation: bigint },
): Promise<void> {
  if (!before.scopes.includes(TINYCLOUD_DELEGATION_SCOPE)) return;
  await database.$executeRaw`
    UPDATE oauth_consent SET scopes = ${before.scopes}::text[], "updatedAt" = ${before.updatedAt}
    WHERE id = ${before.id} AND scopes = ARRAY[${TINYCLOUD_DELEGATION_SCOPE}]::text[]
      AND COALESCE((SELECT generation FROM tinycloud_native_consent_generation
        WHERE "userId" = ${before.userId} AND "clientId" = ${before.clientId}), 0) = ${before.generation}`;
}

type RefreshTokenMatch = { clientId: string; native: boolean };
type AccessTokenMatch = { clientId: string };

export function createProviderInterceptors({ database, tokens, provider, getSessionUserId, getSessionCreatedAt, authorizationCodes }: ProviderInterceptorOptions): MiddlewareHandler {
  async function anyDelegationClient(clientIds: string[]): Promise<boolean> {
    if (clientIds.length === 0) return false;
    const clients = await database.oauthClient.findMany({
      where: { clientId: { in: clientIds } },
      select: { scopes: true, tinycloudNativeDelegation: true },
    });
    return clients.some(isNativeDelegationClient);
  }

  /**
   * Native-capable: delegation is enabled now, or the client has ever issued
   * a native grant (any status). Grant rows only disappear with the client or
   * user, so disabling delegation never reopens the provider's refresh and
   * revoke paths for the client. Any client id the request names counts.
   */
  async function anyNativeCapableClient(clientIds: string[]): Promise<boolean> {
    if (clientIds.length === 0) return false;
    const [enabled, grant] = await Promise.all([
      anyDelegationClient(clientIds),
      database.tinyCloudNativeGrant.findFirst({ where: { clientId: { in: clientIds } }, select: { id: true } }),
    ]);
    return enabled || grant !== null;
  }

  /**
   * A stored refresh-token value, classified by how it was issued: native if
   * its row (revoked or not) carries tinycloud:delegation, or if it is a
   * native grant's current or previous hash, whatever the grant's status.
   */
  async function refreshTokenByStoredValue(stored: string): Promise<RefreshTokenMatch | null> {
    const [row, grant] = await Promise.all([
      database.oauthRefreshToken.findUnique({ where: { token: stored }, select: { clientId: true, scopes: true } }),
      database.tinyCloudNativeGrant.findFirst({
        where: { OR: [{ refreshTokenHash: stored }, { previousRefreshTokenHash: stored }] },
        select: { clientId: true },
      }),
    ]);
    if (!row && !grant) return null;
    return {
      clientId: row?.clientId ?? grant!.clientId,
      native: Boolean(grant) || row!.scopes.includes(TINYCLOUD_DELEGATION_SCOPE),
    };
  }

  async function refreshToken(token: string): Promise<RefreshTokenMatch | null> {
    const stored = await storedRefreshToken(tokens, token);
    return stored === null ? null : refreshTokenByStoredValue(stored);
  }

  /**
   * An opaque access token's owner. Revocation decides on ownership alone:
   * a native-capable client's own access tokens pass, native or not, and the
   * provider deletes only that row.
   */
  async function accessToken(token: string): Promise<AccessTokenMatch | null> {
    const stored = await storedOpaqueAccessToken(tokens, token);
    if (stored === null) return null;
    return database.oauthAccessToken.findUnique({ where: { token: stored }, select: { clientId: true } });
  }

  /**
   * Spends an authorization code the way the provider's exchange does
   * (find, then delete by the stored value), but only when the code was
   * issued to `clientId`: a code presented by any other client stays
   * redeemable by its own client. A value that does not parse as an
   * authorization code is not this client's, and is left alone.
   */
  async function spendOwnAuthorizationCode(code: string | null, clientId: string | null): Promise<void> {
    if (!code || !clientId) return;
    const identifier = await storedToken(tokens, code, 'authorization_code');
    const verification = await authorizationCodes.find(identifier);
    if (!verification) return;
    let value: { type?: unknown; query?: { client_id?: unknown } } | null;
    try {
      value = JSON.parse(verification.value) as typeof value;
    } catch {
      return;
    }
    if (value?.type !== 'authorization_code' || value.query?.client_id !== clientId) return;
    await authorizationCodes.delete(identifier);
  }

  async function guardAuthorize(c: Context): Promise<Decision> {
    const params = new URL(c.req.url).searchParams;
    const invalid = (): Decision => ({ redirect: `${AUTH_BASE_PATH}/error?error=invalid_request` });
    // A signed continuation repeats only `ba_param`, the provider's list of signed names.
    if (!noRepeatsOutsideSignedNames(params)) return invalid();
    const requestId = params.get('tinycloud_request');
    if (params.has('tinycloud_request')) {
      if (params.has('request_uri')) return invalid();
      if (!requestId) return invalid();
      const row = await database.tinyCloudNativeRequest.findUnique({ where: { id: requestId } });
      if (!row || row.status !== 'RESOLVED' || row.expiresAt <= new Date()) return invalid();
      const expected = authoritativeQuery(row);
      if (!matchesAuthoritativeQuery(params, expected)) return invalid();
      const userId = await getSessionUserId(c.req.raw.headers);
      if (userId) {
        const retryAfter = nativeUserRetryAfter(userId, 'authorize');
        if (retryAfter) return { status: 429, error: 'slow_down', description: 'too many authorization requests', retryAfter };
      }
      const url = new URL(c.req.url);
      url.search = expected.toString();
      return { replacement: new Request(url, c.req.raw) };
    }
    if (scopeList(params.get('scope')).includes(TINYCLOUD_DELEGATION_SCOPE)) {
      if (!params.has('request_uri')) return invalid();
    }
    const clientId = params.get('client_id');
    if (!params.has('scope') && !params.has('request_uri') && clientId && await anyDelegationClient([clientId])) {
      return invalid();
    }
    return await requireFreshSignInForMcp(c, params, clientId);
  }

  /**
   * A request for the MCP scope on a sign-in that is too old to approve a new
   * connection is sent through the provider's own login prompt: the same request
   * with `login` added to `prompt`. The provider then redirects to the login page
   * with a signed copy of it, and resumes it with `login` removed once the user has
   * signed in, on the new session. With `prompt=none` the client is told
   * `login_required` instead, by the provider (see below). The scope is the
   * request's, or the client's own when the request names none (the provider's
   * default). Pushed requests (`request_uri`) carry native scopes and are left alone.
   * The sign-in's age is read without renewing it.
   */
  async function requireFreshSignInForMcp(c: Context, params: URLSearchParams, clientId: string | null): Promise<Decision> {
    if (!getSessionCreatedAt || params.has('request_uri') || !clientId) return null;
    let scopes: string[] | undefined = params.has('scope') ? scopeList(params.get('scope')) : undefined;
    if (scopes === undefined) {
      scopes = (await database.oauthClient.findUnique({ where: { clientId }, select: { scopes: true } }))?.scopes;
    }
    if (!scopes?.includes(TINYCLOUD_MCP_SCOPE)) return null;
    const createdAt = await getSessionCreatedAt(c.req.raw.headers);
    if (!createdAt || !mcpAuthorizeNeedsFreshSignIn(createdAt, new Date())) return null;
    if (params.get('prompt') === 'none') {
      // The provider cannot combine `none` with `login`. The same request without the sign-in's
      // credentials is what it gets when nobody is signed in, and the provider answers that itself:
      // after checking the client and the registered redirect URI it redirects to the request's
      // `redirect_uri` with `error=login_required` (and `state`, `iss`) in its own format, or
      // answers its own error page when the URI is not registered. No code or consent is created.
      const headers = new Headers(c.req.raw.headers);
      headers.delete('cookie');
      headers.delete('authorization');
      // Built from the URL: a Request made from another Request can keep its credentials.
      return { replacement: new Request(c.req.raw.url, { method: c.req.raw.method, headers }) };
    }
    const prompt = withLoginPrompt(params.get('prompt'));
    // Null: the provider cannot combine this prompt with login (see `withLoginPrompt`).
    // Unchanged: the request already asks for login, which the provider honors.
    if (prompt === null || prompt === params.get('prompt')) return null;
    const url = new URL(c.req.url);
    url.searchParams.set('prompt', prompt);
    return { replacement: new Request(url, c.req.raw) };
  }

  /**
   * The backstop for the sign-in age rule. An authorize request can still be resumed
   * on the sign-in the browser holds without passing the guard above (the provider's
   * own after-hooks resume it when a user is updated or created, on whatever session
   * the cookie names), so the code that comes out is checked when it is exchanged. A
   * code for the MCP scope is refused, and spent, when the sign-in it was issued on
   * was `MCP_AUTHORIZE_MAX_SESSION_AGE_SECONDS` old or older at the moment of issue,
   * whoever presents it: the answer does not depend on the client the request names,
   * so a Basic header the guard cannot read does not skip it. The code carries the
   * sign-in's creation time (`authTime`) and its row carries the issue time; an MCP
   * code that lacks either is refused, since its age cannot be known. A code for other
   * scopes, an unknown code and a fresh code are the provider's. A failed lookup
   * answers 503 and never falls through to the provider.
   */
  async function refuseStaleMcpCode(code: string | null): Promise<Refusal | null> {
    if (!code) return null;
    try {
      const identifier = await storedToken(tokens, code, 'authorization_code');
      const verification = await authorizationCodes.find(identifier);
      if (!verification) return null;
      let value: { type?: unknown; authTime?: unknown; query?: { client_id?: unknown; scope?: unknown } } | null;
      try {
        value = JSON.parse(verification.value) as typeof value;
      } catch {
        return null;
      }
      if (value?.type !== 'authorization_code') return null;
      if (typeof value.query?.scope !== 'string' || !scopeList(value.query.scope).includes(TINYCLOUD_MCP_SCOPE)) return null;
      const signedInAt = new Date(typeof value.authTime === 'number' || typeof value.authTime === 'string' ? value.authTime : Number.NaN);
      const issuedAt = new Date(verification.createdAt ?? Number.NaN);
      const unreadable = Number.isNaN(signedInAt.getTime()) || Number.isNaN(issuedAt.getTime());
      if (!unreadable && !mcpAuthorizeNeedsFreshSignIn(signedInAt, issuedAt)) return null;
      await authorizationCodes.delete(identifier);
      return { status: 400, error: 'invalid_grant', description: 'the sign-in that approved this connection was too old; connect again' };
    } catch {
      return { status: 503, error: 'temporarily_unavailable', description: 'the authorization code could not be checked; try again', retryAfter: 5 };
    }
  }

  async function guardToken(c: Context): Promise<Refusal | null> {
    const parsed = await parseProviderForm(c.req.raw);
    if ('passThrough' in parsed) return null;
    if ('refusal' in parsed) return parsed.refusal;
    const { params } = parsed;
    const grantType = params.get('grant_type');
    if (grantType === 'authorization_code') {
      // First, before anything that reads the client: no early return may precede it.
      const stale = await refuseStaleMcpCode(params.get('code'));
      if (stale) return stale;
    }
    try {
      let reviewerSubject: { userId: string; sessionId: string | null; reviewerEpoch?: number; clientId?: string; scopes?: string[] } | null = null;
      if (grantType === 'authorization_code' && params.get('code')) {
        const identifier = await storedToken(tokens, params.get('code')!, 'authorization_code');
        const verification = await authorizationCodes.find(identifier);
        if (verification) {
          try {
            const value = JSON.parse(verification.value);
            if (typeof value.userId === 'string') reviewerSubject = { ...value, clientId: value.query?.client_id };
          } catch { /* Invalid provider codes are rejected by the provider. */ }
        }
      } else if (grantType === 'refresh_token' && params.get('refresh_token')) {
        const stored = await storedRefreshToken(tokens, params.get('refresh_token')!);
        if (stored) reviewerSubject = await database.oauthRefreshToken.findUnique({ where: { token: stored } });
      }
      if (reviewerSubject) {
        const binding = await reviewerForUser(database as PrismaClient, reviewerSubject.userId);
        if (binding) {
          const clients = requestClients(c.req.raw, params);
          const session = reviewerSubject.sessionId
            ? await database.session.findUnique({ where: { id: reviewerSubject.sessionId } }) : null;
          if (!reviewerActive(binding, session?.reviewerEpoch ?? null)
            || !session || session.expiresAt.getTime() <= Date.now()
            || session.createdAt.getTime() + REVIEWER_MAX_SECONDS * 1000 <= Date.now()
            || reviewerSubject.clientId !== binding.clientId || 'status' in clients || clients.effective !== binding.clientId
            || (binding.store === 'apple' ? params.has('resource') || grantType !== 'authorization_code' : params.get('resource') !== binding.resource)
            || (grantType === 'authorization_code' && reviewerSubject.reviewerEpoch !== binding.installEpoch)
            || (grantType === 'refresh_token' && !reviewerSubject.scopes?.includes(TINYCLOUD_MCP_SCOPE))) {
            return { status: 400, error: 'invalid_grant', description: 'the review connection has ended' };
          }
          captureReviewer(binding, session!.id, session!.createdAt.getTime() + 3600_000);
        }
      }
    } catch {
      return { status: 503, error: 'temporarily_unavailable', description: 'the review connection could not be checked', retryAfter: 5 };
    }
    if (grantType !== 'refresh_token' && !params.has('resource')) return null;
    const clients = requestClients(c.req.raw, params);
    if ('status' in clients) return clients;
    if (grantType !== 'refresh_token') {
      // A `resource` makes the provider issue a JWT access token, which has
      // no token row: consent withdrawal could not revoke it. A native-capable
      // client only ever receives opaque, row-backed access tokens.
      if (!await anyNativeCapableClient(clients.candidates)) return null;
      // Any failed exchange spends the code (spec "Code exchange and token
      // response"), this refusal included.
      if (grantType === 'authorization_code') await spendOwnAuthorizationCode(params.get('code'), clients.effective);
      return {
        status: 400,
        error: 'invalid_request',
        description: 'resource is not supported for native delegation clients',
      };
    }
    // The refresh grant decodes the token without stripping `Bearer `.
    const token = params.get('refresh_token');
    const presented = token ? await refreshToken(token) : null;
    // A native token never reaches the provider, whatever the client's
    // current configuration or the requested scope. A native-capable client
    // never refreshes through the provider either: a revoked token of that
    // client, even an ordinary one, would otherwise delete every refresh
    // token, native ones included, that the user holds for it.
    if (presented?.native || await anyNativeCapableClient(clients.candidates)) {
      return {
        status: 400,
        error: 'invalid_grant',
        description: 'use the renew endpoint',
      };
    }
    // An MCP refresh whose connection has ended is refused here, before the
    // provider rotates the token. Unknown, revoked and expired tokens go on to the
    // provider so its reuse detection still runs.
    return token
      ? await mcpRefreshRefusal(database, tokens, token, clients.effective, params.get('scope'), new Date(), {
        presentedSecret: requestSecret(c.req.raw, params),
      })
      : null;
  }

  /** Spec "Provider refresh and revoke interception", revoke table; first match applies. */
  async function guardRevoke(c: Context): Promise<Decision> {
    const parsed = await parseProviderForm(c.req.raw);
    if ('passThrough' in parsed) return null;
    if ('refusal' in parsed) return parsed.refusal;
    const { params } = parsed;
    const token = params.get('token');
    if (token?.startsWith('Bearer ')) {
      return { status: 400, error: 'invalid_request', description: 'token must not carry a Bearer prefix' };
    }
    const clients = requestClients(c.req.raw, params);
    if ('status' in clients) return clients;
    if (!token) return null;
    // Looked up as both kinds, whatever token_type_hint says.
    const [refresh, access] = await Promise.all([refreshToken(token), accessToken(token)]);
    const unsupported: Refusal = {
      status: 400,
      error: 'unsupported_token_type',
      description: `revoke TinyCloud delegation sessions at ${AUTH_BASE_PATH}${NATIVE_DELEGATION_ENDPOINT_PATHS.revoke}`,
    };
    // A native-capable client reaches the provider only to revoke one of its
    // own access tokens. Everything else, unknown tokens and its own ordinary
    // refresh tokens included, could reach the provider's revoked-token
    // branch and delete the client's native refresh tokens.
    if (await anyNativeCapableClient(clients.candidates)) {
      return access && !refresh && access.clientId === clients.effective ? null : unsupported;
    }
    if (refresh?.native) return unsupported;
    const owner = refresh?.clientId ?? access?.clientId;
    if (owner === undefined) return { unknownToken: unknownTokenRevoke(c.req.raw, params) };
    if (owner !== clients.effective) {
      return { status: 400, error: 'invalid_request', description: 'token was not issued to this client' };
    }
    return null;
  }

  async function guardCreateClient(c: Context): Promise<Decision> {
    const body = await parseProviderJson(c.req.raw);
    return body && mentionsAdminManagedScope(body.scope) ? adminManagedScope : null;
  }

  // Better Auth's social callback can call authorizeEndpoint directly with
  // additionalData.query, bypassing this interceptor's authorize guard.
  // O4 MUST treat a code's stored provider query as untrusted and atomically
  // bind redemption to an APPROVED native request; this guard is defense in
  // depth, not evidence that every provider-internal path ran guardAuthorize.
  async function guardSocialSignIn(c: Context): Promise<Decision> {
    const body = await parseProviderJson(c.req.raw);
    const data = body?.additionalData;
    if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
    const query = (data as Record<string, unknown>).query;
    if (query === undefined) return null;
    const invalid: Refusal = { status: 400, error: 'invalid_request', description: 'native delegation requires a pushed authorization request' };
    // Better Auth can normalize list-shaped query values after this hook.
    // Only a scalar query string has unambiguous scope and client identity.
    if (typeof query !== 'string') return invalid;
    const params = new URLSearchParams(query);
    const clientId = params.get('client_id');
    if (!noRepeatsOutsideSignedNames(params) || params.has('tinycloud_request') || params.has('request_uri') ||
      scopeList(params.get('scope')).includes(TINYCLOUD_DELEGATION_SCOPE) ||
      (!params.has('scope') && clientId && await anyDelegationClient([clientId]))) {
      return invalid;
    }
    return null;
  }

  /** Neither adds an admin-managed scope nor changes the scopes of a client holding one. */
  async function guardUpdateClient(c: Context): Promise<Decision> {
    const body = await parseProviderJson(c.req.raw);
    const update = body?.update;
    if (!update || typeof update !== 'object' || Array.isArray(update) || !('scope' in update)) return null;
    const scope = (update as Record<string, unknown>).scope;
    if (mentionsAdminManagedScope(scope)) return adminManagedScope;
    if (typeof body.client_id !== 'string') return null;
    const existing = await database.oauthClient.findUnique({ where: { clientId: body.client_id }, select: { scopes: true } });
    return existing?.scopes.some((entry) => ADMIN_MANAGED_SCOPES.has(entry)) ? adminManagedScope : null;
  }

  /**
   * The revoke the provider sees for a token no table holds. Forcing
   * `token_type_hint=refresh_token` skips the provider's JWT branch, which
   * throws a 500 for an unverifiable JWT-shaped token (`Missing jwt kid`, a
   * foreign algorithm). Nothing is lost: a JWT access token is never stored,
   * so the provider's revocation of one is a no-op. The provider still
   * validates the client and looks the token up, so client errors and server
   * errors (a failed database read) keep their own status.
   */
  function unknownTokenRevoke(request: Request, params: URLSearchParams): Request {
    const body = new URLSearchParams(params);
    body.set('token_type_hint', 'refresh_token');
    const headers = new Headers(request.headers);
    headers.delete('content-length');
    return new Request(request.url, { method: 'POST', headers, body: body.toString() });
  }

  /**
   * RFC 7009 §2.2: an unknown or invalid token is not an error. Only the
   * provider's unknown-refresh-token answers become 200: 400
   * `invalid_request` "token not found", or 400 `invalid_token` when a
   * configured refresh-token prefix is missing. Client errors (401/400
   * `invalid_client`) and every 5xx stay as they are.
   */
  async function answerUnknownToken(c: Context): Promise<void> {
    if (c.res.status !== 400) return;
    const body = await c.res.clone().json().catch(() => null) as { error?: unknown } | null;
    if (body?.error !== 'invalid_request' && body?.error !== 'invalid_token') return;
    const headers = new Headers(c.res.headers);
    headers.delete('content-length');
    c.res = new Response(null, { status: 200, headers });
  }

  /**
   * TC-3569: the provider's consent step overwrites the user's `oauth_consent` scopes with the scopes of the
   * request being accepted. A step-up request carries only `tinycloud:delegation`, so accepting it narrows the
   * Home sign-in's consent (`openid offline_access tinycloud:delegation`). A step-up never changes consent, so
   * once the provider has answered, the scopes are put back (`restoreStepUpConsent`): one conditional UPDATE
   * that applies only to the provider's own write and only if the consent generation has not moved since.
   * Home's renewal reads only the delegation scope and the provider's refresh never reads consent, so the
   * narrower scopes in the instant before the restore, or after a crash, cost nothing; they heal at the next
   * sign-in's consent.
   */
  async function keepConsentForStepUp(c: Context, next: () => Promise<void>): Promise<void> {
    const body = await parseProviderJson(c.req.raw);
    const query = typeof body?.oauth_query === 'string' ? new URLSearchParams(body.oauth_query) : null;
    const requestId = query?.get('tinycloud_request');
    const row = requestId ? await database.tinyCloudNativeRequest.findUnique({ where: { id: requestId }, select: { kind: true, clientId: true } }) : null;
    const userId = row?.kind === 'STEPUP' ? await getSessionUserId(c.req.raw.headers) : null;
    if (!row || !userId) return next();
    // The generation is read before the row: a withdrawal in between leaves the snapshot behind, so nothing is restored.
    const generation = await consentGeneration(database, userId, row.clientId);
    const consent = await database.oauthConsent.findFirst({ where: { userId, clientId: row.clientId }, select: { id: true, scopes: true, updatedAt: true } });
    try {
      await next();
    } finally {
      if (consent) await restoreStepUpConsent(database, { ...consent, userId, clientId: row.clientId, generation });
    }
  }

  // Other auth routes go straight to better-auth without an async hop.
  return (c, next) => {
    const path = providerPath(c.req.url);
    const post = c.req.method === 'POST';
    if (post && path === '/oauth2/consent') return keepConsentForStepUp(c, next);
    // The provider (>= 1.7) reads the parameters of a POST authorize request from its form body, while every guard
    // below and the reviewer hook read the URL query. OpenKey's clients authorize with GET, so a POST is refused
    // instead of being guarded twice. The provider's own continue and consent steps do not pass through here.
    if (post && path === '/oauth2/authorize') {
      return Promise.resolve(refuse(c, { status: 405, error: 'invalid_request', description: 'authorize requests use GET' }));
    }
    const guard: ((c: Context) => Promise<Decision>) | null = path === '/oauth2/authorize' ? guardAuthorize
      : post && path === '/sign-in/social' ? guardSocialSignIn
      : post && path === '/oauth2/token' ? guardToken
        : post && path === '/oauth2/revoke' ? guardRevoke
          : post && path === '/oauth2/create-client' ? guardCreateClient
            : post && path === '/oauth2/update-client' ? guardUpdateClient
              : null;
    if (!guard) return next();
    return guard(c).then(async (decision) => {
      if (decision && 'redirect' in decision) return c.redirect(decision.redirect, 302);
      if (decision && 'replacement' in decision) return provider(decision.replacement);
      if (decision && 'unknownToken' in decision) {
        c.res = await provider(decision.unknownToken);
        await answerUnknownToken(c);
        return c.res;
      }
      if (decision) return refuse(c, decision);
      await next();
    });
  };
}
