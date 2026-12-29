// The confidential client of a registered resource server (the TinyCloud MCP server), as the /api/oauth/resource
// routes authenticate it: one set of credentials, Basic or form, a secret compared in constant time, one limit for
// failed authentications by address and one for requests by client. Each route has its own counters.

import type { Context } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { logMetric } from '../log';
import {
  DEFAULT_RESOURCE_RATE_LIMIT_PER_MINUTE,
  clientSecretMatches,
  readResourceServerPolicy,
  type ResourceServerPolicy,
} from '../services/resource-server';
import { FixedWindowCounter } from './fixed-window-counter';

export interface ResourceServerLimits {
  /** Requests per window for an authenticated resource server whose registration sets no limit of its own. */
  authenticatedPerWindow: number;
  /** Failed client authentications per window for one source address. */
  failedAuthPerWindow: number;
  windowMs: number;
}

const DEFAULT_LIMITS: ResourceServerLimits = {
  authenticatedPerWindow: DEFAULT_RESOURCE_RATE_LIMIT_PER_MINUTE,
  failedAuthPerWindow: 20,
  windowMs: 60_000,
};

const MAX_BODY_BYTES = 16 * 1024;

export const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' } as const;

/**
 * The key for the failed-authentication limit. The API's only other per-address limit (device
 * authorization) reads the same two headers inline; there is no shared helper. They are the
 * caller's own address only if the API is reachable solely through Cloudflare, which sets
 * `cf-connecting-ip`. With neither header the key is the shared string `unknown`: that bucket
 * counts failed authentications only, so it can answer failing requests with 429 but never
 * blocks a client that presents valid credentials.
 */
function sourceAddress(headers: Headers): string {
  return headers.get('cf-connecting-ip') ?? headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';
}

function formDecode(value: string): string | null {
  try { return decodeURIComponent(value.replace(/\+/g, '%20')); } catch { return null; }
}

/** RFC 6749 §2.3.1: the id and secret are form-urlencoded, joined by `:`, then base64. */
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

interface ClientCredentials {
  id: string;
  secret: string;
}

/** The one credential set the request carries; null if it carries none or more than one kind. */
function requestCredentials(request: Request, form: URLSearchParams | null): ClientCredentials | null {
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

export interface ResourceServerCaller {
  policy: ResourceServerPolicy;
  /** The form body; null when the body is not a form or is over the size limit. */
  form: URLSearchParams | null;
  /** The body as it was sent; empty when it is over the size limit. */
  text: string;
}

/** Authenticates one request: the caller, or the answer that refuses it. A failed read is thrown to the route. */
export function createResourceServerAuth(options: {
  prisma: Pick<PrismaClient, 'oauthClient'>;
  realm: string;
  limits?: Partial<ResourceServerLimits>;
}) {
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const authenticated = new FixedWindowCounter(limits.windowMs);
  const failedAuth = new FixedWindowCounter(limits.windowMs);

  return async (c: Context, at: number): Promise<ResourceServerCaller | { refusal: Response }> => {
    const tooMany = (retryAfterSeconds: number) => {
      logMetric('warn', 'resource_introspect_rate_limited', { status: 429 });
      return { refusal: c.json({ error: 'too_many_requests' }, 429, { ...NO_STORE, 'Retry-After': String(retryAfterSeconds) }) };
    };
    const source = sourceAddress(c.req.raw.headers);
    const contentType = c.req.raw.headers.get('content-type')?.toLowerCase() ?? '';
    const body = await readCappedText(c.req.raw, MAX_BODY_BYTES);
    const form = !body.truncated && contentType.startsWith('application/x-www-form-urlencoded')
      ? new URLSearchParams(body.text)
      : null;
    const credentials = requestCredentials(c.req.raw, form);

    const client = credentials
      ? await options.prisma.oauthClient.findUnique({
          where: { clientId: credentials.id },
          select: { clientId: true, clientSecret: true, disabled: true, public: true, metadata: true },
        })
      : null;
    // The secret is compared even for an unknown client, so the answer takes the same time.
    const secretOk = clientSecretMatches(credentials?.secret ?? '', client?.clientSecret);
    const policy = client ? readResourceServerPolicy(client.metadata) : null;
    if (!credentials || !client || !secretOk || client.disabled || client.public || !policy) {
      if (!failedAuth.hit(source, at, limits.failedAuthPerWindow)) return tooMany(failedAuth.retryAfterSeconds(source, at));
      return { refusal: c.json(
        { error_description: credentials ? 'invalid client credentials' : 'missing required credentials', error: 'invalid_client' },
        401,
        { ...NO_STORE, 'WWW-Authenticate': `Basic realm="${options.realm}"` },
      ) };
    }

    if (!authenticated.hit(client.clientId, at, policy.rateLimitPerMinute ?? limits.authenticatedPerWindow)) {
      return tooMany(authenticated.retryAfterSeconds(client.clientId, at));
    }
    return { policy, form, text: body.text };
  };
}
