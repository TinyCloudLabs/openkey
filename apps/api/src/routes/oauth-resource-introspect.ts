// Token status check for registered resource servers (TC-1627).
//
// POST /api/oauth/resource/introspect, RFC 7662 shaped. The provider's stock
// /oauth2/introspect only answers for the client a token was issued to, and its
// answer for a JWT access token ignores consent withdrawal, sign-out and the
// like. This route is for a hosted resource (the TinyCloud MCP server) that
// holds a confidential client registered as a resource server: it may ask about
// tokens issued for its own resources, and it is told `active: true` only while
// the token's signature, audience, issuing client, user consent and session all
// still stand. Anything else is `{ "active": false }`, never an error.

import { Hono } from 'hono';
import { NO_STORE, createResourceServerAuth, type ResourceServerLimits } from '../middleware/resource-server-auth';
import type { JSONWebKeySet } from 'jose';
import type { PrismaClient } from '@openkey/db';
import { logError } from '../log';
import { mcpTokenStatus } from '../services/mcp-token-status';
import { JWT_SHAPE, MAX_TOKEN_LENGTH, createAccessTokenVerifier } from '../services/access-token-verifier';
import { isAccessTokenRevoked } from '../services/revoked-access-token';

export type ResourceIntrospectDatabase = Pick<PrismaClient, 'oauthClient' | 'oauthConsent' | 'session' | 'mcpConnection' | 'revokedAccessToken'>;

export interface ResourceIntrospectOptions {
  prisma: ResourceIntrospectDatabase;
  /** The token issuer (`iss`), e.g. https://api.openkey.so/api/auth. */
  issuer: string;
  /** Audiences this server issues tokens for; a client's allowed resources are narrowed to these. */
  validAudiences: readonly string[];
  /** The issuer's public signing keys. */
  getJwks: () => Promise<JSONWebKeySet>;
  limits?: Partial<ResourceServerLimits>;
  /** Clock, in milliseconds; tests only. */
  now?: () => number;
}

const INACTIVE = { active: false } as const;

export function createResourceIntrospectRouter(options: ResourceIntrospectOptions): Hono {
  const now = () => options.now?.() ?? Date.now();
  const authenticate = createResourceServerAuth({ prisma: options.prisma, realm: 'openkey-resource-introspect', limits: options.limits });
  const validAudiences = new Set(options.validAudiences);

  const verify = createAccessTokenVerifier({ issuer: options.issuer, getJwks: options.getJwks, now: options.now });

  async function status(allowedResources: string[], token: unknown) {
    if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LENGTH || !JWT_SHAPE.test(token)) return INACTIVE;
    const audience = allowedResources.filter((resource) => validAudiences.has(resource));
    if (audience.length === 0) return INACTIVE;
    const payload = await verify(token, audience);
    if (!payload) return INACTIVE;
    const { sub, azp, sid, scope, iat, exp, aud } = payload as Record<string, unknown>;
    if (typeof sub !== 'string' || typeof azp !== 'string' || typeof sid !== 'string' || typeof scope !== 'string' ||
      typeof iat !== 'number' || typeof exp !== 'number') return INACTIVE;
    const audiences = (Array.isArray(aud) ? aud : [aud]).filter((value): value is string => typeof value === 'string' && audience.includes(value));
    if (audiences.length === 0) return INACTIVE;

    // The connection must still stand (client, consent, scopes, consent age, session), and the token
    // must not have been revoked at /oauth2/revoke. The reads run together; a read that fails is
    // thrown to the route's 503: never `active: true` on an error.
    const [revoked, state] = await Promise.all([
      isAccessTokenRevoked(options.prisma, token),
      mcpTokenStatus(
        options.prisma,
        { userId: sub, clientId: azp, sessionId: sid, scopes: scope.split(' ').filter(Boolean), issuedAtSeconds: iat },
        new Date(now()),
      ),
    ]);
    if (revoked || !state.active) return INACTIVE;

    return {
      active: true,
      scope,
      client_id: azp,
      sub,
      // The token's audiences this server may check, as an array or a string like the token's own `aud`.
      aud: Array.isArray(aud) ? audiences : audiences[0]!,
      exp,
      iat,
      iss: options.issuer,
      token_type: 'Bearer',
    };
  }

  const router = new Hono();

  router.post('/', async (c) => {
    try {
      const caller = await authenticate(c, now());
      if ('refusal' in caller) return caller.refusal;
      const tokens = caller.form?.getAll('token') ?? [];
      return c.json(await status(caller.policy.allowedResources, tokens.length === 1 ? tokens[0] : undefined), 200, NO_STORE);
    } catch (error) {
      logError('error', 'resource_introspect_failed', error);
      return c.json({ error: 'temporarily_unavailable' }, 503, NO_STORE);
    }
  });

  return router;
}
