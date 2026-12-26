// Single-approval OAuth sign-in + bootstrap delegation for hosted MCP servers (TC-2170).
//
// When an owner connects a chat client (ChatGPT, Claude, Grok, Cursor, etc.) to a registered
// TinyCloud MCP resource server, OpenKey fetches the tenant's public Ed25519 session key from
// that registered resource server (authenticated with a short-lived JWT signed by OpenKey's own
// JWKS key), shows the exact permissions on the OAuth consent screen, signs the ReCap SIWE
// delegation once, and stores the signed grant so the MCP server pulls it on the first call.

import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { verifyOAuthQueryParams } from '@better-auth/oauth-provider';
import {
  ed25519JwkFromDidKey,
  sameEd25519PublicKey,
  type Ed25519PublicJwk,
} from '@openkey/capability-review';
import { TINYCLOUD_MCP_SCOPE } from '../oauth-config';
import { signedQueryNamesExact } from './oauth-signed-query';
import { isCanonicalResourceUrl, readResourceServerPolicy } from './resource-server';
import { isKnownTinyCloudActivationHost } from './tinycloud-hosts';

/** JWT `typ` claim used exclusively for OpenKey -> MCP tenant session-key fetches. */
export const MCP_OAUTH_SESSION_KEY_JWT_TYP = 'tinycloud-mcp-session-key+jwt';
/** Longest initial grant lifetime accepted on the single-approval OAuth path (30 days). */
export const MAX_MCP_OAUTH_GRANT_SECONDS = 30 * 86_400;
/** Shortest grant lifetime accepted on the single-approval OAuth path (60 seconds). */
export const MIN_MCP_OAUTH_GRANT_SECONDS = 60;
/** Longest optional renewal lease offered on the single-approval OAuth path (90 days). */
export const MAX_MCP_OAUTH_LEASE_SECONDS = 90 * 86_400;
/** Maximum bytes accepted from a resource server's `/oauth/session-key` response. */
const MAX_SESSION_KEY_RESPONSE_BYTES = 16 * 1024;
/** Timeout for OpenKey -> MCP `/oauth/session-key` lookup so consent never hangs. */
const SESSION_KEY_FETCH_TIMEOUT_MS = 3_000;
/** Lifetime of the short-lived server-to-server JWT sent to `/oauth/session-key`. */
const SESSION_KEY_JWT_TTL_SECONDS = 60;

export interface McpOAuthPermissionEntry {
  readonly service: 'tinycloud.kv';
  readonly space: 'account' | 'applications';
  readonly path: 'spaces/' | 'applications/' | 'xyz.tinycloud.tinyapps.catalog/';
  readonly actions: readonly ('tinycloud.kv/get' | 'tinycloud.kv/list')[];
}

export interface ValidatedMcpSessionKeyAsk {
  readonly sessionDid: string;
  readonly sessionJwk: Ed25519PublicJwk;
  readonly nodeHost: string;
  readonly permissions: readonly McpOAuthPermissionEntry[];
  readonly grantLifetimeSeconds: number;
  readonly leaseLifetimeSeconds?: number;
}

export interface VerifiedMcpOAuthQuery {
  readonly clientId: string;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly redirectUri: string | null;
}

type AllowedRule = {
  readonly service: 'tinycloud.kv';
  readonly space: 'account' | 'applications';
  readonly path: 'spaces/' | 'applications/' | 'xyz.tinycloud.tinyapps.catalog/';
  readonly actions: ReadonlySet<string>;
};

const READ_KV_ACTIONS: ReadonlySet<string> = new Set(['tinycloud.kv/get', 'tinycloud.kv/list']);

/**
 * Closed allow-list of permissions a hosted MCP resource server may ask for during OAuth
 * consent. Everything outside this ceiling (secrets, SQL, writes, encryption, arbitrary paths)
 * is refused fail-closed.
 */
const ALLOWED_MCP_OAUTH_RULES: readonly AllowedRule[] = [
  { service: 'tinycloud.kv', space: 'account', path: 'spaces/', actions: READ_KV_ACTIONS },
  { service: 'tinycloud.kv', space: 'account', path: 'applications/', actions: READ_KV_ACTIONS },
  { service: 'tinycloud.kv', space: 'applications', path: 'xyz.tinycloud.tinyapps.catalog/', actions: READ_KV_ACTIONS },
];

export function isAllowedMcpOAuthPermission(raw: unknown): raw is McpOAuthPermissionEntry {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const entry = raw as Record<string, unknown>;
  const keys = Object.keys(entry);
  if (keys.some((k) => k !== 'service' && k !== 'space' && k !== 'path' && k !== 'actions')) return false;
  if (!Array.isArray(entry.actions) || entry.actions.length === 0) return false;
  const rule = ALLOWED_MCP_OAUTH_RULES.find(
    (candidate) => candidate.service === entry.service && candidate.space === entry.space && candidate.path === entry.path,
  );
  if (!rule) return false;
  const seen = new Set<string>();
  for (const action of entry.actions) {
    if (typeof action !== 'string' || !rule.actions.has(action) || seen.has(action)) return false;
    seen.add(action);
  }
  return true;
}

function coversBootstrap(permissions: readonly McpOAuthPermissionEntry[]): boolean {
  const hasSpaces = permissions.some(
    (p) => p.space === 'account' && p.path === 'spaces/' && p.actions.includes('tinycloud.kv/get') && p.actions.includes('tinycloud.kv/list'),
  );
  const hasApps = permissions.some(
    (p) => p.space === 'account' && p.path === 'applications/' && p.actions.includes('tinycloud.kv/get') && p.actions.includes('tinycloud.kv/list'),
  );
  return hasSpaces && hasApps;
}

/**
 * The bare `did:key` of a tenant session key. The MCP server names it as a DID URL whose fragment repeats the key
 * (`did:key:z6Mk…#z6Mk…`), the form the TinyCloud SDK gives a session DID; both spellings name the same key. Any
 * other fragment, and anything that is not an Ed25519 `did:key`, is refused.
 */
export function mcpSessionDid(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const hash = value.indexOf('#');
  const did = hash === -1 ? value : value.slice(0, hash);
  if (hash !== -1 && `did:key:${value.slice(hash + 1)}` !== did) return null;
  return ed25519JwkFromDidKey(did) ? did : null;
}

/** Validate and normalize a resource server's `/oauth/session-key` JSON payload. */
export function validateMcpSessionKeyResponse(raw: unknown): ValidatedMcpSessionKeyAsk | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const body = raw as Record<string, unknown>;

  const sessionDid = mcpSessionDid(body.sessionDid);
  const expectedJwk = ed25519JwkFromDidKey(sessionDid);
  if (!sessionDid || !expectedJwk) return null;

  if (!body.sessionJwk || typeof body.sessionJwk !== 'object' || Array.isArray(body.sessionJwk)) return null;
  const jwkRecord = body.sessionJwk as Record<string, unknown>;
  // Never accept private key material or extraneous JWK fields.
  if ('d' in jwkRecord || Object.keys(jwkRecord).some((k) => k !== 'kty' && k !== 'crv' && k !== 'x')) return null;
  if (!sameEd25519PublicKey(jwkRecord, expectedJwk)) return null;

  if (typeof body.nodeHost !== 'string' || !isKnownTinyCloudActivationHost(body.nodeHost)) return null;
  const nodeHost = body.nodeHost.replace(/\/+$/, '');

  if (!Array.isArray(body.permissions) || body.permissions.length === 0 || body.permissions.length > ALLOWED_MCP_OAUTH_RULES.length) {
    return null;
  }
  const permissions: McpOAuthPermissionEntry[] = [];
  const seenPaths = new Set<string>();
  for (const item of body.permissions) {
    if (!isAllowedMcpOAuthPermission(item)) return null;
    const key = `${item.space}:${item.path}`;
    if (seenPaths.has(key)) return null;
    seenPaths.add(key);
    permissions.push({
      service: item.service,
      space: item.space,
      path: item.path,
      actions: [...item.actions],
    });
  }
  if (!coversBootstrap(permissions)) return null;

  const rawGrant = body.grantLifetimeSeconds;
  if (typeof rawGrant !== 'number' || !Number.isInteger(rawGrant) || rawGrant < MIN_MCP_OAUTH_GRANT_SECONDS) {
    return null;
  }
  const grantLifetimeSeconds = Math.min(rawGrant, MAX_MCP_OAUTH_GRANT_SECONDS);

  let leaseLifetimeSeconds: number | undefined;
  if (body.leaseLifetimeSeconds !== undefined && body.leaseLifetimeSeconds !== null) {
    if (typeof body.leaseLifetimeSeconds !== 'number' || !Number.isInteger(body.leaseLifetimeSeconds) || body.leaseLifetimeSeconds <= grantLifetimeSeconds) {
      return null;
    }
    leaseLifetimeSeconds = Math.min(body.leaseLifetimeSeconds, MAX_MCP_OAUTH_LEASE_SECONDS);
  }

  return {
    sessionDid,
    sessionJwk: expectedJwk,
    nodeHost,
    permissions,
    grantLifetimeSeconds,
    ...(leaseLifetimeSeconds === undefined ? {} : { leaseLifetimeSeconds }),
  };
}

/** Plain-English descriptions shown on the OAuth consent screen for each granted scope. */
export function describeMcpOAuthPermissions(permissions: readonly McpOAuthPermissionEntry[]): string[] {
  const lines: string[] = [];
  const hasSpaces = permissions.some((p) => p.space === 'account' && p.path === 'spaces/');
  const hasApps = permissions.some((p) => p.space === 'account' && p.path === 'applications/');
  if (hasSpaces && hasApps) {
    lines.push('See which TinyCloud spaces and apps you have');
  } else if (hasSpaces) {
    lines.push('See which TinyCloud spaces you have');
  } else if (hasApps) {
    lines.push('See which TinyCloud apps you have');
  }
  if (permissions.some((p) => p.space === 'applications' && p.path === 'xyz.tinycloud.tinyapps.catalog/')) {
    lines.push('See the list of your personal record apps');
  }
  return lines;
}

/** Verify Better Auth's HMAC-signed `oauth_query` and extract the MCP consent parameters. */
export async function verifySignedMcpOAuthQuery(
  rawQuery: unknown,
  secret: string,
  nowMs: number = Date.now(),
): Promise<VerifiedMcpOAuthQuery | null> {
  if (typeof rawQuery !== 'string' || rawQuery.length === 0 || rawQuery.length > 16384) return null;
  const query = new URLSearchParams(rawQuery);
  if (!signedQueryNamesExact(query)) return null;
  const signature = query.get('sig');
  const expiresAt = Number(query.get('exp'));
  if (!signature || !Number.isFinite(expiresAt) || expiresAt * 1000 < nowMs) return null;
  if (!await verifyOAuthQueryParams(rawQuery, secret)) return null;

  const clientId = query.get('client_id');
  const resources = query.getAll('resource');
  const scopes = (query.get('scope') ?? '').split(/\s+/).filter(Boolean);
  if (!clientId || resources.length !== 1 || !scopes.includes(TINYCLOUD_MCP_SCOPE)) return null;
  const resource = resources[0]!;
  if (!isCanonicalResourceUrl(resource)) return null;

  return {
    clientId,
    resource,
    scopes,
    redirectUri: query.get('redirect_uri'),
  };
}

/** True only when `resource` is an allowed audience backed by an active confidential resource server. */
export async function isRegisteredMcpResource(
  prisma: Pick<PrismaClient, 'oauthClient'>,
  resource: string,
  validAudiences: readonly string[],
): Promise<boolean> {
  if (!isCanonicalResourceUrl(resource) || !validAudiences.includes(resource)) return false;
  const candidates = await prisma.oauthClient.findMany({
    where: { disabled: false, public: false },
    select: { metadata: true },
  });
  for (const row of candidates) {
    const policy = readResourceServerPolicy(row.metadata);
    if (policy?.allowedResources.includes(resource)) return true;
  }
  return false;
}

export function mcpSessionKeyEndpointFor(resource: string): string {
  return new URL('./oauth/session-key', resource).toString();
}

export interface FetchMcpSessionKeyOptions {
  readonly resource: string;
  readonly userId: string;
  readonly issuer: string;
  readonly signJwt: (payload: Record<string, unknown>) => Promise<string>;
  readonly fetchImpl?: typeof fetch;
  readonly nowSeconds?: () => number;
}

export type FetchMcpSessionKeyResult =
  | { readonly supported: true; readonly ask: ValidatedMcpSessionKeyAsk }
  | { readonly supported: false; readonly reason: 'unsupported' | 'unavailable' | 'invalid' };

async function readCappedJson(response: Response, maxBytes: number): Promise<unknown> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) return null;
  const reader = response.body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    return null;
  }
}

/**
 * Ask a registered MCP resource server for the tenant's public session key and initial permissions.
 * Authenticates using a 60-second JWT signed by OpenKey's own JWKS key (zero extra secrets).
 */
export async function fetchMcpTenantSessionKey(
  options: FetchMcpSessionKeyOptions,
): Promise<FetchMcpSessionKeyResult> {
  const nowSec = Math.floor(options.nowSeconds?.() ?? Date.now() / 1000);
  const jwt = await options.signJwt({
    iss: options.issuer,
    aud: options.resource,
    sub: options.userId,
    typ: MCP_OAUTH_SESSION_KEY_JWT_TYP,
    jti: randomUUID(),
    iat: nowSec,
    exp: nowSec + SESSION_KEY_JWT_TTL_SECONDS,
  });

  const endpoint = mcpSessionKeyEndpointFor(options.resource);
  const doFetch = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), SESSION_KEY_FETCH_TIMEOUT_MS);
  try {
    const response = await doFetch(endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${jwt}`,
        accept: 'application/json',
      },
      redirect: 'error',
      signal: controller.signal,
    });
    if (response.status === 404 || response.status === 405 || response.status === 501) {
      return { supported: false, reason: 'unsupported' };
    }
    if (!response.ok) {
      return { supported: false, reason: 'unavailable' };
    }
    const parsed = await readCappedJson(response, MAX_SESSION_KEY_RESPONSE_BYTES);
    const ask = validateMcpSessionKeyResponse(parsed);
    if (!ask) return { supported: false, reason: 'invalid' };
    return { supported: true, ask };
  } catch {
    return { supported: false, reason: 'unavailable' };
  } finally {
    clearTimeout(timer);
  }
}
