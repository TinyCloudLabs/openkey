// Resource-server pull endpoint for pre-approved single-consent MCP delegations (TC-2170).
//
// Authenticated identically to `POST /api/oauth/resource/introspect`: confidential registered
// resource-server client credentials (Basic or form/JSON), resource allow-list check, JWT access
// token signature + revocation + `mcpTokenStatus` check. Returns the signed TinyCloud bootstrap
// delegation bound to the caller's tenant `session_did`, or `{ granted: false }`.

import { Hono } from 'hono';
import type { PrismaClient } from '@openkey/db';
import type { JSONWebKeySet } from 'jose';
import { createAccessTokenVerifier, JWT_SHAPE, MAX_TOKEN_LENGTH } from '../services/access-token-verifier';
import { FixedWindowCounter } from '../middleware/fixed-window-counter';
import { isAccessTokenRevoked } from '../services/revoked-access-token';
import { mcpTokenStatus } from '../services/mcp-token-status';
import { clientSecretMatches, readResourceServerPolicy } from '../services/resource-server';
import { mcpSessionDid } from '../services/mcp-oauth-delegation';
import { reservedLeaseAuthorization } from '../services/renewal-lease-revocation';
import { TINYCLOUD_MCP_SCOPE } from '../oauth-config';
import { logError, logMetric } from '../log';

export interface ResourceMcpGrantOptions {
  readonly prisma: PrismaClient;
  readonly issuer: string;
  readonly validAudiences: readonly string[];
  readonly getJwks: () => Promise<JSONWebKeySet>;
  readonly now?: () => number;
  readonly limits?: {
    windowMs?: number;
    authenticatedPerWindow?: number;
    failedAuthPerWindow?: number;
  };
}

const DEFAULT_LIMITS = {
  windowMs: 60_000,
  authenticatedPerWindow: 3000,
  failedAuthPerWindow: 30,
};

const MAX_BODY_BYTES = 16 * 1024;
const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' } as const;
const NOT_GRANTED = { granted: false } as const;

function sourceAddress(headers: Headers): string {
  return headers.get('cf-connecting-ip') ?? headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';
}

function formDecode(value: string): string | null {
  try { return decodeURIComponent(value.replace(/\+/g, '%20')); } catch { return null; }
}

function basicCredentials(header: string | null): { id: string; secret: string } | null {
  if (!header || !/^basic\s/i.test(header)) return null;
  let decoded: string;
  try { decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8'); } catch { return null; }
  const separator = decoded.indexOf(':');
  if (separator <= 0) return null;
  const id = formDecode(decoded.slice(0, separator));
  const secret = formDecode(decoded.slice(separator + 1));
  return id && secret ? { id, secret } : null;
}

async function readCappedText(request: Request, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) return { text: '', truncated: true };
  const reader = request.body?.getReader();
  if (!reader) return { text: '', truncated: false };
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return { text: '', truncated: true };
    }
    chunks.push(value);
  }
  return { text: Buffer.concat(chunks).toString('utf8'), truncated: false };
}

function requestCredentials(request: Request, form: URLSearchParams | null): { id: string; secret: string } | null {
  const basic = basicCredentials(request.headers.get('authorization'));
  const hasBasic = /^basic\s/i.test(request.headers.get('authorization') ?? '');
  const ids = form?.getAll('client_id') ?? [];
  const secrets = form?.getAll('client_secret') ?? [];
  if (hasBasic) {
    if (!basic || secrets.length > 0 || ids.some((id) => id !== basic.id)) return null;
    return basic;
  }
  if (ids.length !== 1 || secrets.length !== 1 || !ids[0] || !secrets[0]) return null;
  return { id: ids[0], secret: secrets[0] };
}

/** The renewal with its signed lease, read back from the lease's record; null once the owner stopped that lease. */
async function signedRenewal(prisma: PrismaClient, userId: string, stored: unknown): Promise<object | null> {
  const renewal = stored as { receipt: { leaseCid: string } };
  try {
    const leaseAuthorization = await reservedLeaseAuthorization(prisma, userId, renewal.receipt.leaseCid);
    return { ...renewal, receipt: { ...renewal.receipt, leaseAuthorization } };
  } catch {
    return null;
  }
}

export function createResourceMcpGrantRouter(options: ResourceMcpGrantOptions): Hono {
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const now = () => options.now?.() ?? Date.now();
  const authenticated = new FixedWindowCounter(limits.windowMs);
  const failedAuth = new FixedWindowCounter(limits.windowMs);
  const validAudiences = new Set(options.validAudiences);
  const verify = createAccessTokenVerifier({ issuer: options.issuer, getJwks: options.getJwks, now: options.now });

  const router = new Hono();

  router.post('/', async (c) => {
    const at = now();
    const source = sourceAddress(c.req.raw.headers);
    try {
      const contentType = c.req.raw.headers.get('content-type')?.toLowerCase() ?? '';
      const body = await readCappedText(c.req.raw, MAX_BODY_BYTES);
      const form = !body.truncated && contentType.startsWith('application/x-www-form-urlencoded')
        ? new URLSearchParams(body.text)
        : null;
      const jsonBody = !body.truncated && contentType.startsWith('application/json')
        ? (() => { try { return JSON.parse(body.text) as Record<string, unknown>; } catch { return null; } })()
        : null;

      const credentials = requestCredentials(c.req.raw, form);
      const client = credentials
        ? await options.prisma.oauthClient.findUnique({
            where: { clientId: credentials.id },
            select: { clientId: true, clientSecret: true, disabled: true, public: true, metadata: true },
          })
        : null;

      const secretOk = clientSecretMatches(credentials?.secret ?? '', client?.clientSecret);
      const policy = client ? readResourceServerPolicy(client.metadata) : null;
      if (!credentials || !client || !secretOk || client.disabled || client.public || !policy) {
        if (!failedAuth.hit(source, at, limits.failedAuthPerWindow)) {
          logMetric('warn', 'resource_introspect_rate_limited', { status: 429 });
          return c.json({ error: 'too_many_requests' }, 429, { ...NO_STORE, 'Retry-After': String(failedAuth.retryAfterSeconds(source, at)) });
        }
        return c.json(
          { error_description: credentials ? 'invalid client credentials' : 'missing required credentials', error: 'invalid_client' },
          401,
          { ...NO_STORE, 'WWW-Authenticate': 'Basic realm="openkey-resource-mcp-grant"' },
        );
      }

      if (!authenticated.hit(client.clientId, at, policy.rateLimitPerMinute ?? limits.authenticatedPerWindow)) {
        logMetric('warn', 'resource_introspect_rate_limited', { status: 429 });
        return c.json({ error: 'too_many_requests' }, 429, { ...NO_STORE, 'Retry-After': String(authenticated.retryAfterSeconds(client.clientId, at)) });
      }

      const token = form ? (form.getAll('token').length === 1 ? form.get('token') : null)
        : (typeof jsonBody?.token === 'string' ? jsonBody.token : null);
      const sessionDid = mcpSessionDid(form
        ? (form.getAll('session_did').length === 1 ? form.get('session_did') : null)
        : jsonBody?.session_did);

      if (!token || token.length > MAX_TOKEN_LENGTH || !JWT_SHAPE.test(token) || !sessionDid) {
        return c.json(NOT_GRANTED, 200, NO_STORE);
      }

      const audience = policy.allowedResources.filter((resource) => validAudiences.has(resource));
      if (audience.length === 0) return c.json(NOT_GRANTED, 200, NO_STORE);

      const payload = await verify(token, audience);
      if (!payload) return c.json(NOT_GRANTED, 200, NO_STORE);
      const { sub, azp, sid, scope, iat, exp, aud } = payload as Record<string, unknown>;
      if (typeof sub !== 'string' || typeof azp !== 'string' || typeof sid !== 'string' ||
        typeof scope !== 'string' || typeof iat !== 'number' || typeof exp !== 'number') {
        return c.json(NOT_GRANTED, 200, NO_STORE);
      }
      const scopes = scope.split(' ').filter(Boolean);
      if (!scopes.includes(TINYCLOUD_MCP_SCOPE)) return c.json(NOT_GRANTED, 200, NO_STORE);

      const matchedAudiences = (Array.isArray(aud) ? aud : [aud]).filter(
        (value): value is string => typeof value === 'string' && audience.includes(value),
      );
      if (matchedAudiences.length === 0) return c.json(NOT_GRANTED, 200, NO_STORE);

      const [revoked, state] = await Promise.all([
        isAccessTokenRevoked(options.prisma, token),
        mcpTokenStatus(
          options.prisma,
          { userId: sub, clientId: azp, sessionId: sid, scopes, issuedAtSeconds: iat },
          new Date(at),
        ),
      ]);
      if (revoked || !state.active) return c.json(NOT_GRANTED, 200, NO_STORE);

      const row = await options.prisma.mcpOAuthGrant.findFirst({
        where: {
          userId: sub,
          clientId: azp,
          resource: { in: matchedAudiences },
          // Only the connection it was approved in: every token of a connection carries the approving session's id.
          sessionId: sid,
          sessionDid,
          expiresAt: { gt: new Date(at) },
        },
      });
      if (!row) return c.json(NOT_GRANTED, 200, NO_STORE);

      const renewal = row.renewal ? await signedRenewal(options.prisma, sub, row.renewal) : null;
      return c.json({
        granted: true,
        ownerDid: row.ownerDid,
        delegation: row.delegation,
        ...(renewal ? { renewal } : {}),
      }, 200, NO_STORE);
    } catch (error) {
      logError('error', 'mcp_oauth_grant_failed', error);
      return c.json({ error: 'temporarily_unavailable' }, 503, NO_STORE);
    }
  });

  return router;
}
