import { createHash, randomBytes } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { sessionDidForPublicJwk } from '../device-authorization';
import { enabledNativeDelegation, type NativeDelegationConfig } from './policy';
import { TINYCLOUD_DELEGATION_SCOPE } from '../../oauth-config';
import { TINYCLOUD_DELEGATED_PATH, TINYCLOUD_DELEGATED_PATH_MAX_LENGTH, hasDotSegment } from '../tinycloud-path-policy';
import { bindNativeRenewalAsk } from './standing-renewal';
import { RenewalLeaseError } from '../renewal-lease';
import { objectContainsOrgIssuerAuthorizationPrefix, ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE } from '../org-key-signing';
import { log, logError, withScheduledLogContext } from '../../log';

export const REQUEST_URI_PREFIX = 'urn:ietf:params:oauth:request_uri:';
const REQUIRED_FORM_KEYS = new Set(['client_id', 'response_type', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method', 'scope', 'authorization_details']);
const OPTIONAL_FORM_KEYS = new Set(['login_hint', 'login_method']);
const DETAIL_KEYS = new Set(['type', 'session_key', 'permissions', 'ttl_seconds', 'siwe_nonce', 'renewal']);
const JWK_KEYS = new Set(['kty', 'crv', 'x', 'kid']);
const PERMISSION_KEYS = new Set(['service', 'space', 'path', 'actions']);
const OPTIONAL_SCOPES = new Set(['openid', 'email', 'keys']);
const PAR_WINDOW_MS = 60_000;
const PAR_GLOBAL_ALERT_THRESHOLD = 10_000;
const PAR_SWEEP_INTERVAL_MS = 10_000;
const parSweepStarts = new WeakMap<PrismaClient, Promise<void>>();

/** Observe valid PAR volume without denying sign-in. Every PAR input is public,
 * so neither client ID nor this process-wide count can provide caller fairness.
 * The dstack ingress path does not authenticate an HTTP client-IP header. */
export function createParVolumeAlert(threshold = PAR_GLOBAL_ALERT_THRESHOLD, alert: (threshold: number) => void =
  () => log('warn', 'native_par_valid_request_volume_threshold_reached')) {
  let count = 0;
  let resetAt = 0;
  let alerted = false;
  return (now = Date.now()): void => {
    if (resetAt <= now) { count = 0; resetAt = now + PAR_WINDOW_MS; alerted = false; }
    count++;
    if (count >= threshold && !alerted) { alert(threshold); alerted = true; }
  };
}
const reportParVolume = createParVolumeAlert();

/** Unused PENDING rows can go after request_uri expiry. Anonymous RESOLVED
 * rows can go after request expiry; rows tied to a user retain audit value.
 * Sweep immediately on the first valid PAR and every ten seconds thereafter. */
async function sweepNativeRequests(db: PrismaClient): Promise<void> {
  const now = new Date();
  await db.tinyCloudNativeRequest.deleteMany({ where: { OR: [
    { status: 'PENDING', userId: null, requestUriExpiresAt: { lt: now } },
    { status: { in: ['PENDING', 'RESOLVED'] }, userId: null, expiresAt: { lt: now } },
    { expiresAt: { lt: new Date(now.getTime() - 86_400_000) } },
  ] } });
}
async function startNativeRequestSweep(db: PrismaClient): Promise<void> {
  const existing = parSweepStarts.get(db);
  if (existing) return existing;
  const start = (async () => {
    await sweepNativeRequests(db);
    let running = false;
    const timer = setInterval(() => {
      if (running) return;
      running = true;
      void sweepNativeRequests(db)
        .catch((error) => withScheduledLogContext(() => logError('error', 'native_par_request_cleanup_failed', error)))
        .finally(() => { running = false; });
    }, PAR_SWEEP_INTERVAL_MS);
    timer.unref();
  })();
  parSweepStarts.set(db, start);
  try { await start; }
  catch (error) { parSweepStarts.delete(db); throw error; }
}
export type NativePermission = { service: string; space: 'applications'; path: string; actions: string[] };
export class ParError extends Error {
  constructor(readonly status: 400 | 401, readonly code: string, message: string,
    readonly kind: 'malformed' | 'ceiling' = 'malformed') { super(message); }
}
function invalid(code: string, message: string, kind: 'malformed' | 'ceiling' = 'malformed'): never { throw new ParError(400, code, message, kind); }
function record(value: unknown, keys: Set<string>): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !keys.has(k))) invalid('invalid_authorization_details', 'unexpected authorization detail member');
  return value as Record<string, unknown>;
}
export function validatePermissions(value: unknown, ceiling: NativeDelegationConfig): NativePermission[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > 32) invalid('invalid_authorization_details', 'permissions must be a non-empty array');
  const entries = (value as unknown[]).map((item) => {
    const p = record(item, PERMISSION_KEYS);
    if (p.space !== 'applications' || typeof p.path !== 'string' || typeof p.service !== 'string' || !Array.isArray(p.actions) || !p.actions.length || p.actions.some(a => typeof a !== 'string') || new Set(p.actions).size !== p.actions.length) invalid('invalid_authorization_details', 'invalid permission');
    const actions = p.actions as string[];
    const path = p.path as string;
    if (p.service === 'tinycloud.capabilities') {
      if (p.path !== '' || actions.length !== 1 || actions[0] !== 'tinycloud.capabilities/read') invalid('invalid_authorization_details', 'invalid capabilities permission');
    } else if (p.service === 'tinycloud.kv') {
      // `""` is the whole applications-space KV; only a ceiling with `kv.root` admits it.
      const root = path === '';
      if ((!root && (path.length > TINYCLOUD_DELEGATED_PATH_MAX_LENGTH || !TINYCLOUD_DELEGATED_PATH.test(path) || hasDotSegment(path))) ||
        actions.some(a => !a.startsWith('tinycloud.kv/') || !['get', 'put', 'list', 'del', 'metadata'].includes(a.slice(13)))) {
        invalid('invalid_authorization_details', 'invalid KV permission');
      }
      if (!(root ? ceiling.kv.root === true : ceiling.kv.paths.some(allowed => allowed.endsWith('/') ? path.startsWith(allowed) : path === allowed)) ||
        actions.some(a => !ceiling.kv.actions.includes(a.slice(13)))) invalid('invalid_authorization_details', 'KV permission exceeds ceiling', 'ceiling');
    } else if (p.service === 'tinycloud.sql') {
      if (path.length > TINYCLOUD_DELEGATED_PATH_MAX_LENGTH || !TINYCLOUD_DELEGATED_PATH.test(path) || hasDotSegment(path) ||
        actions.some(a => !a.startsWith('tinycloud.sql/') || !['read', 'write', 'schema'].includes(a.slice(14)))) {
        invalid('invalid_authorization_details', 'invalid SQL permission');
      }
      const sql = ceiling.sql;
      if (!sql || !(sql.databases.includes(path) || sql.foreignDatabases?.includes(path) || sql.prefixes?.some(prefix => path.startsWith(prefix))) ||
        actions.some(a => !sql.actions.includes(a.slice(14)))) {
        invalid('invalid_authorization_details', 'SQL permission exceeds ceiling', 'ceiling');
      }
    } else if (p.service === 'tinycloud.hooks') {
      if (path.length > TINYCLOUD_DELEGATED_PATH_MAX_LENGTH || !TINYCLOUD_DELEGATED_PATH.test(path) || hasDotSegment(path) ||
        actions.some(a => a !== 'tinycloud.hooks/subscribe')) {
        invalid('invalid_authorization_details', 'invalid hooks permission');
      }
      const hooks = ceiling.hooks;
      if (!hooks || !hooks.paths.includes(path) || actions.some(a => !hooks.actions.includes(a.slice(16)))) {
        invalid('invalid_authorization_details', 'hooks permission exceeds ceiling', 'ceiling');
      }
    } else invalid('invalid_authorization_details', 'unsupported service');
    return { service: p.service as string, space: 'applications' as const, path, actions };
  });
  if (!entries.some(p => p.service === 'tinycloud.capabilities')) invalid('invalid_authorization_details', 'capabilities/read is required');
  for (let i = 0; i < entries.length; i++) for (let j = i + 1; j < entries.length; j++) {
    const a = entries[i]!, b = entries[j]!;
    if (a.service === b.service && (a.path === b.path || (a.path.endsWith('/') && b.path.startsWith(a.path)) || (b.path.endsWith('/') && a.path.startsWith(b.path)))) invalid('invalid_authorization_details', 'overlapping permissions');
  }
  return entries;
}
export function authoritativeQuery(row: { clientId: string; redirectUri: string; state: string; scopes: string[]; codeChallenge: string; id: string; loginHint?: string | null; loginMethod?: string | null }): URLSearchParams {
  const query = new URLSearchParams([
    ['client_id', row.clientId], ['response_type', 'code'], ['redirect_uri', row.redirectUri], ['state', row.state],
    ['scope', row.scopes.join(' ')], ['code_challenge', row.codeChallenge], ['code_challenge_method', 'S256'],
    ['prompt', 'consent'], ['tinycloud_request', row.id],
  ]);
  if (row.loginHint) query.set('login_hint', row.loginHint);
  if (row.loginMethod) query.set('login_method', row.loginMethod);
  return query;
}
export function matchesAuthoritativeQuery(incoming: URLSearchParams, expected: URLSearchParams): boolean {
  const envelope = new Set(['exp', 'ba_iat', 'ba_pl', 'ba_param', 'sig']);
  // Better Auth 1.7 records all originally-signed parameter names in repeated `ba_param`
  // entries; `login_hint` and `prompt` may be cleared later during resumption while
  // remaining listed in `ba_param`.
  const clearedAuthorizedKeys = new Set(['login_hint', 'prompt']);
  const seen = new Set<string>();
  const seenParams = new Set<string>();
  for (const [k, v] of incoming.entries()) {
    if (!expected.has(k) && !envelope.has(k)) return false;
    if (k === 'ba_param') {
      if (seenParams.has(v) || (!expected.has(v) && !envelope.has(v) && !clearedAuthorizedKeys.has(v))) return false;
      seenParams.add(v);
      continue;
    }
    if (seen.has(k)) return false;
    seen.add(k);
  }
  for (const [k, v] of expected) if (incoming.getAll(k).length !== 1 || incoming.get(k) !== v) return false;
  return true;
}
export async function handlePar(request: Request, db: PrismaClient): Promise<Response> {
  const fail = (error: ParError) => Response.json({ error: error.code, error_description: error.message }, { status: error.status, headers: { 'Cache-Control': 'no-store' } });
  try {
    if ((request.headers.get('content-type') ?? '').split(';')[0]?.toLowerCase() !== 'application/x-www-form-urlencoded') invalid('invalid_request', 'form encoding required');
    const params = new URLSearchParams(await request.text());
    const clientId = params.get('client_id') ?? '';
    const keys = [...params.keys()];
    const keySet = new Set(keys);
    if (keys.length !== keySet.size || keys.some(k => !REQUIRED_FORM_KEYS.has(k) && !OPTIONAL_FORM_KEYS.has(k)) ||
      [...REQUIRED_FORM_KEYS].some(k => !keySet.has(k))) invalid('invalid_request', 'missing, duplicate, or unexpected field');
    const rawHint = params.get('login_hint');
    const loginMethodValue = params.get('login_method');
    if (loginMethodValue !== null && !['email', 'passkey', 'google', 'apple'].includes(loginMethodValue)) invalid('invalid_request', 'invalid login_method');
    let loginHint: string | null = null;
    if (rawHint !== null) {
      const hint = rawHint.trim();
      if (hint.length > 254 || /[\s\p{C}]/u.test(hint) || (hint.match(/@/g) ?? []).length !== 1 ||
        hint.startsWith('@') || hint.endsWith('@') || (loginMethodValue !== null && loginMethodValue !== 'email')) {
        invalid('invalid_request', 'invalid login_hint');
      }
      loginHint = hint.toLowerCase();
    }
    const loginMethod = loginHint && loginMethodValue === null ? 'email' : loginMethodValue;
    const client = await db.oauthClient.findUnique({ where: { clientId } });
    if (!client || client.disabled) throw new ParError(401, 'invalid_client', 'unknown or disabled client');
    const ceiling = enabledNativeDelegation(client);
    if (!ceiling) invalid('unauthorized_client', 'native delegation is not enabled');
    const challenge = params.get('code_challenge')!;
    const state = params.get('state')!;
    if (params.get('response_type') !== 'code' || !client.redirectUris.includes(params.get('redirect_uri')!) ||
      state.length < 16 || state.length > 512 || !/^[A-Za-z0-9_-]{43}$/.test(challenge) ||
      Buffer.from(challenge, 'base64url').length !== 32 || Buffer.from(challenge, 'base64url').toString('base64url') !== challenge ||
      params.get('code_challenge_method') !== 'S256') invalid('invalid_request', 'invalid authorization parameters');
    const scopes = params.get('scope')!.split(' ');
    if (scopes.includes('') || new Set(scopes).size !== scopes.length || !scopes.includes(TINYCLOUD_DELEGATION_SCOPE) || !scopes.includes('offline_access') || scopes.some(s => !client.scopes.includes(s) || (s !== TINYCLOUD_DELEGATION_SCOPE && s !== 'offline_access' && !OPTIONAL_SCOPES.has(s)))) invalid('invalid_scope', 'invalid native delegation scopes');
    let parsed: unknown;
    try { parsed = JSON.parse(params.get('authorization_details')!); } catch { invalid('invalid_authorization_details', 'invalid JSON'); }
    if (objectContainsOrgIssuerAuthorizationPrefix(parsed)) {
      invalid('invalid_authorization_details', ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE);
    }
    if (!Array.isArray(parsed) || parsed.length !== 1) invalid('invalid_authorization_details', 'one detail is required');
    const detail = record((parsed as unknown[])[0], DETAIL_KEYS);
    if (detail.type !== 'tinycloud_delegation') invalid('invalid_authorization_details', 'unsupported detail type');
    const jwk = record(detail.session_key, JWK_KEYS);
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || (jwk.kid !== undefined && (typeof jwk.kid !== 'string' || !jwk.kid))) invalid('invalid_authorization_details', 'invalid Ed25519 JWK');
    let did: string;
    try { did = sessionDidForPublicJwk(jwk); } catch { invalid('invalid_authorization_details', 'invalid Ed25519 JWK'); }
    const permissions = validatePermissions(detail.permissions, ceiling);
    const ttl = detail.ttl_seconds === undefined ? ceiling.maxDelegationTtlSeconds : detail.ttl_seconds;
    if (!Number.isInteger(ttl) || (ttl as number) < 300 || (ttl as number) > ceiling.maxDelegationTtlSeconds) invalid('invalid_authorization_details', 'invalid ttl_seconds');
    if (detail.siwe_nonce !== undefined && (typeof detail.siwe_nonce !== 'string' || !/^[A-Za-z0-9]{8,64}$/.test(detail.siwe_nonce))) invalid('invalid_authorization_details', 'invalid siwe_nonce');
    const renewalAsk = bindNativeRenewalAsk(detail.renewal, ceiling.tinycloudHost);
    reportParVolume();
    await startNativeRequestSweep(db);
    const id = randomBytes(24).toString('base64url');
    const now = Date.now();
    const jkt = createHash('sha256').update(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: jwk.x })).digest('base64url');
    await db.tinyCloudNativeRequest.create({ data: {
      id, clientId, redirectUri: params.get('redirect_uri')!, state: params.get('state')!, codeChallenge: params.get('code_challenge')!, scopes,
      sessionDid: did, sessionJwk: JSON.parse(JSON.stringify(jwk)), sessionJkt: jkt, requestedPermissions: permissions, ttlSeconds: ttl as number,
      siweNonce: detail.siwe_nonce as string | undefined, loginHint, loginMethod, ...(renewalAsk ? { renewalAsk: { ...renewalAsk } } : {}),
      requestUriExpiresAt: new Date(now + 90_000), expiresAt: new Date(now + 600_000),
    } });
    return Response.json({ request_uri: REQUEST_URI_PREFIX + id, expires_in: 90 }, { status: 201, headers: { 'Cache-Control': 'no-store' } });
  } catch (error) {
    if (error instanceof ParError) return fail(error);
    if (error instanceof RenewalLeaseError && error.status === 400) return fail(new ParError(400, error.code, error.message));
    throw error;
  }
}
export async function resolveRequestUri(db: PrismaClient, requestUri: string, clientId: string): Promise<Record<string, string> | null> {
  if (!requestUri.startsWith(REQUEST_URI_PREFIX)) return null;
  const id = requestUri.slice(REQUEST_URI_PREFIX.length);
  const row = await db.tinyCloudNativeRequest.findUnique({ where: { id } });
  if (!row || row.clientId !== clientId || row.status !== 'PENDING' || row.requestUriExpiresAt <= new Date() || row.expiresAt <= new Date()) return null;
  const updated = await db.tinyCloudNativeRequest.updateMany({ where: { id, status: 'PENDING', requestUriExpiresAt: { gt: new Date() } }, data: { status: 'RESOLVED' } });
  return updated.count === 1 ? Object.fromEntries(authoritativeQuery(row)) : null;
}
