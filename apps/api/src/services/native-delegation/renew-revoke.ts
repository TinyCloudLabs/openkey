import { lockNativeReviewer } from '../reviewer-native';
import { reviewerActive } from '../reviewer-accounts';
import { recordReviewerWriter } from '../reviewer-cleanup';
import { APPLE_REVIEW_CLIENT_ID } from '../reviewer-apple-policy';
import { sameTinyCloudHost } from '../tinycloud-hosts';
import { randomBytes, randomUUID } from 'node:crypto';
import { generateRandomString } from 'better-auth/crypto';
import type { PrismaClient } from '@openkey/db';
import { completeSessionSetup } from '@tinycloud/node-sdk-wasm';
import { ensureEip55 } from '../../lib/evm';
import { createWalletFromPrivateKey } from '@openkey/tee';
import { primaryKeyWhere } from '../primary-key';
import { unsealManagedKey } from '../managed-key-signing';
import { prepareDelegationSession } from '../../routes/delegate-session';
import { TINYCLOUD_DELEGATION_SCOPE } from '../../oauth-config';
import { nativeDelegationLockResponse } from './errors';
import { validatePermissions, ParError, type NativePermission } from './par';
import { StepUpEntryError, isStepUpAppId, pruneExpiredStepUpDelegations, recordStepUpDelegation, stepUpDelegationResponse, validateStepUpPermissions, type StepUpPermission } from './step-up';
import { revokePendingRecordFor } from './revoke-pending';
import { enabledNativeDelegation, type NativeStepUpCeilings } from './policy';
import { storedToken } from './provider-tokens';
import { NATIVE_DELEGATION_ENDPOINT_PATHS, OPENKEY_SESSION_PROOF_HEADER, nativeStepUpEnabled } from './public-protocol';
import { credentialHash, SESSION_PROOF_MAX_SKEW_SECONDS, sessionProofJtiHash, verifySessionProofClaims } from './session-proof';
import { revokeRenewalLeases } from '../renewal-lease-revocation';
import { hasAcceptedTerms, termsRequired } from '../terms';
import { logError, withScheduledLogContext } from '../../log';

const REFRESH_LIFETIME_SECONDS = 7 * 24 * 60 * 60;
const RENEWAL_CUTOFF_MS = 300_000;
const CONFLICT_WINDOW_MS = 30_000;
const SESSION_PROOF_JTI_SWEEP_INTERVAL_MS = 10_000;
const FORM_KEYS = new Set(['client_id', 'refresh_token', 'siwe_nonce', 'authorization_details', 'app_id']);
const DETAIL_KEYS = new Set(['type', 'session_key', 'permissions']);
const sessionProofJtiSweepStarts = new WeakMap<PrismaClient, Promise<void>>();

type Operation = 'renew' | 'revoke';
type Failure = { error: string; status: 400 | 401 | 409 | 429; retryAfter?: number };
type Result = { failure: Failure } | { body: Record<string, unknown>; stopGrantId?: string } | { needsUnseal: true };

class KeyUnsealTimeout extends Error {}
class NeedsUnsealRetry extends Error {}

async function sweepExpiredSessionProofJtis(db: PrismaClient): Promise<void> {
  await db.nativeSessionProofJti.deleteMany({ where: { expiresAt: { lt: new Date() } } });
}

export async function startSessionProofJtiSweep(db: PrismaClient): Promise<void> {
  const existing = sessionProofJtiSweepStarts.get(db);
  if (existing) return existing;
  const start = (async () => {
    await sweepExpiredSessionProofJtis(db);
    let running = false;
    const timer = setInterval(() => {
      if (running) return;
      running = true;
      void sweepExpiredSessionProofJtis(db)
        .catch((error) => withScheduledLogContext(() => logError('error', 'native_session_proof_cleanup_failed', error)))
        .finally(() => { running = false; });
    }, SESSION_PROOF_JTI_SWEEP_INTERVAL_MS);
    timer.unref();
  })();
  sessionProofJtiSweepStarts.set(db, start);
  try { await start; }
  catch (error) { sessionProofJtiSweepStarts.delete(db); throw error; }
}

function fail(error: Failure['error'], status: Failure['status'], retryAfter?: number): { failure: Failure } {
  return { failure: { error, status, ...(retryAfter ? { retryAfter } : {}) } };
}

function respond(result: Exclude<Result, { needsUnseal: true }>): Response {
  const headers = { 'Cache-Control': 'no-store', 'Pragma': 'no-cache' };
  if ('failure' in result) return Response.json({ error: result.failure.error }, {
    status: result.failure.status,
    headers: { ...headers, ...(result.failure.retryAfter ? { 'Retry-After': String(result.failure.retryAfter) } : {}) },
  });
  return Response.json(result.body, { headers });
}

function permissionSubset(requested: NativePermission[], approved: NativePermission[]): boolean {
  return requested.every((entry) => {
    const parent = approved.find((candidate) => candidate.service === entry.service && candidate.space === entry.space &&
      (candidate.path === entry.path || ((candidate.service === 'tinycloud.kv' || candidate.service === 'tinycloud.sql') &&
        candidate.path.endsWith('/') && entry.path.startsWith(candidate.path))));
    return !!parent && entry.actions.every((action) => parent.actions.includes(action));
  });
}

/**
 * Read per request; changing the value requires recreating the container with
 * the new environment. Only `1` and `true` (case-insensitive, whitespace
 * trimmed) enable the switch; unset or any other value is off.
 */
function nativeRenewalsDisabled(): boolean {
  const value = process.env.OPENKEY_NATIVE_RENEW_DISABLED?.trim().toLowerCase();
  return value === 'true' || value === '1';
}

function requestedPermissions(raw: string | null, jwk: unknown): unknown {
  if (raw === null) return undefined;
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { return null; }
  if (!Array.isArray(parsed) || parsed.length !== 1 || !parsed[0] || typeof parsed[0] !== 'object' || Array.isArray(parsed[0])) return null;
  const detail = parsed[0] as Record<string, unknown>;
  const suppliedKey = detail.session_key;
  const storedKey = jwk as Record<string, unknown>;
  const sameKey = !!suppliedKey && typeof suppliedKey === 'object' && !Array.isArray(suppliedKey) &&
    Object.keys(suppliedKey).length === Object.keys(storedKey).length &&
    Object.entries(suppliedKey).every(([key, value]) => Object.hasOwn(storedKey, key) && storedKey[key] === value);
  if (Object.keys(detail).length !== 3 || Object.keys(detail).some((key) => !DETAIL_KEYS.has(key)) || detail.type !== 'tinycloud_delegation' ||
    !sameKey) return null;
  return detail.permissions;
}

async function deleteGrantTokens(tx: any, grant: { refreshTokenHash: string | null; previousRefreshTokenHash: string | null; userId: string; clientId: string }) {
  const hashes = [grant.refreshTokenHash, grant.previousRefreshTokenHash].filter((value): value is string => !!value);
  if (!hashes.length) return;
  const rows = await tx.oauthRefreshToken.findMany({ where: { token: { in: hashes }, userId: grant.userId, clientId: grant.clientId }, select: { id: true } });
  if (rows.length) await tx.oauthAccessToken.deleteMany({ where: { refreshId: { in: rows.map((row: { id: string }) => row.id) } } });
  await tx.oauthRefreshToken.deleteMany({ where: { id: { in: rows.map((row: { id: string }) => row.id) } } });
}

async function recordDecision(tx: any, grant: { userId: string; clientId: string }, epoch: bigint, allowed: boolean, reason: string) {
  await tx.tinyCloudManageKeySigningDecision.create({ data: {
    id: randomUUID(), userId: grant.userId, clientId: grant.clientId, policyEpoch: epoch, allowed, reason,
  } });
}

type ActiveStepUp = { id: string; appId: string; approvedPermissions: unknown };

async function lockActiveStepUps(tx: any, grantId: string): Promise<ActiveStepUp[]> {
  await tx.$queryRaw`SELECT id FROM tinycloud_native_stepup WHERE "grantId" = ${grantId} AND status = 'ACTIVE' FOR UPDATE`;
  return await tx.tinyCloudNativeStepUp.findMany({ where: { grantId, status: 'ACTIVE' }, orderBy: { appId: 'asc' } });
}

async function renewStepUps(tx: any, input: {
  rows: ActiveStepUp[];
  grant: { id: string; address: string; sessionJwk: unknown };
  ceiling: { siweDomain?: string; stepUps?: NativeStepUpCeilings; tinycloudHost: string };
  key: { address: string }; privateKey: `0x${string}` | null; now: Date; ttlSeconds: number; renewableUntil: string;
}): Promise<{ renewed: Record<string, unknown>[]; dropped: string[]; failed: string[]; removed: string[] }> {
  const renewed: Record<string, unknown>[] = [];
  const dropped: string[] = [];
  const failed: string[] = [];
  const removed: string[] = [];
  await pruneExpiredStepUpDelegations(tx, input.grant.id, input.now);
  for (const row of input.rows) {
    // An app that is no longer in the ceiling at all ends its step-up for good. Leaving the row would let an app id the
    // admin later reuses silently inherit this consent; coming back takes a full browser consent, as after app_revoked.
    if (!input.ceiling.stepUps || !Object.hasOwn(input.ceiling.stepUps, row.appId)) {
      await tx.tinyCloudNativeStepUp.update({ where: { id: row.id }, data: { status: 'REVOKED', revokedAt: input.now, revokedReason: 'ceiling_removed' } });
      removed.push(row.appId);
      continue;
    }
    let permissions: StepUpPermission[];
    try { permissions = validateStepUpPermissions(row.appId, row.approvedPermissions, input.ceiling.stepUps); }
    catch (error) {
      if (error instanceof StepUpEntryError) { dropped.push(row.appId); continue; }
      throw error;
    }
    // One step-up that cannot be prepared or signed must not fail Home's own renewal: it is reported and skipped.
    // Nothing of the SIWE, signature or header is logged.
    let artifact: Record<string, unknown>;
    try {
      const prepared = prepareDelegationSession({ address: ensureEip55(input.key.address), chainId: 1, prefix: 'applications',
        jwk: input.grant.sessionJwk as { kty: string; crv: string; x: string }, permissions, expiryMs: input.ttlSeconds * 1000,
        domain: input.ceiling.siweDomain ?? 'openkey.so', nonce: randomBytes(12).toString('hex'), issuedAt: input.now });
      const signature = await createWalletFromPrivateKey(input.privateKey!).signMessage({ message: prepared.prepared.siwe });
      const delegation = completeSessionSetup({ ...prepared.prepared, signature });
      artifact = stepUpDelegationResponse({
        appId: row.appId, grantId: input.grant.id, address: input.grant.address, chainId: 1, ownerDid: `did:pkh:eip155:1:${input.grant.address}`, permissions,
        verificationMethod: delegation.verificationMethod, siwe: prepared.prepared.siwe, signature, delegationHeader: delegation.delegationHeader,
        delegationCid: delegation.delegationCid, issuedAt: input.now.toISOString(),
        expiresAt: new Date(input.now.getTime() + input.ttlSeconds * 1000).toISOString(), renewableUntil: input.renewableUntil,
        tinycloudHost: input.ceiling.tinycloudHost,
      });
    } catch (error) {
      logError('warn', 'native_stepup_renew_failed', error);
      failed.push(row.appId);
      continue;
    }
    await tx.tinyCloudNativeStepUp.update({ where: { id: row.id }, data: { lastRenewedAt: input.now } });
    await recordStepUpDelegation(tx, { grantId: input.grant.id, appId: row.appId, delegationCid: artifact.delegationCid as string,
      tinycloudHost: input.ceiling.tinycloudHost, address: input.grant.address, siweDomain: input.ceiling.siweDomain ?? 'openkey.so', expiresAt: artifact.expiresAt as string });
    renewed.push(artifact);
  }
  return { renewed, dropped, failed, removed };
}

/** Public, cookie-free native endpoint. Every mutation is serialized with consent withdrawal. */
export async function handleNativeRenewOrRevoke(request: Request, db: PrismaClient, issuer: string, operation: Operation): Promise<Response> {
  const invalidProof = () => respond(fail('invalid_session_proof', 401));
  try {
    if ((request.headers.get('content-type') ?? '').split(';')[0]?.trim().toLowerCase() !== 'application/x-www-form-urlencoded') return respond(fail('invalid_request', 400));
    const params = new URLSearchParams(await request.text());
    const keys = [...params.keys()];
    if (new Set(keys).size !== keys.length || keys.some((key) => !FORM_KEYS.has(key)) ||
      (operation === 'revoke' && keys.some((key) => key !== 'client_id' && key !== 'refresh_token' && !(key === 'app_id' && nativeStepUpEnabled()))) ||
      // `app_id` (revoke one app's step-up, TC-3569) is for revoke only, and only while the step-up switch is on.
      (operation === 'renew' && params.has('app_id')) || (params.has('app_id') && !isStepUpAppId(params.get('app_id'))) ||
      !params.get('client_id') || !params.get('refresh_token')) return respond(fail('invalid_request', 400));
    const appId = operation === 'revoke' ? params.get('app_id') : null;
    if (operation === 'renew' && nativeRenewalsDisabled()) return respond(fail('consent_required', 400));
    const token = params.get('refresh_token')!;
    const hash = credentialHash(token);
    const candidate = await db.tinyCloudNativeGrant.findFirst({ where: { OR: [{ refreshTokenHash: hash }, { previousRefreshTokenHash: hash }] } });
    if (!candidate || candidate.clientId !== params.get('client_id')) return invalidProof();
    const sessionProof = verifySessionProofClaims(request.headers.get(OPENKEY_SESSION_PROOF_HEADER), {
      sessionJwk: candidate.sessionJwk as { x: string }, sessionJkt: candidate.sessionJkt,
      htu: `${issuer}${NATIVE_DELEGATION_ENDPOINT_PATHS[operation]}`, clientId: candidate.clientId, credential: token,
    });
    if (!sessionProof) return invalidProof();
    const proofJtiHash = sessionProofJtiHash(sessionProof.jti);
    // Keep the record for another full proof window after acceptance expires,
    // so a request verified just before expiry cannot race cleanup while waiting.
    const proofExpiresAt = new Date((sessionProof.iat + 2 * SESSION_PROOF_MAX_SKEW_SECONDS) * 1000);
    const consumed = await db.nativeSessionProofJti.createMany({
      data: [{ jtiHash: proofJtiHash, grantId: candidate.id, expiresAt: proofExpiresAt }],
      skipDuplicates: true,
    });
    if (consumed.count !== 1) return invalidProof();
    await startSessionProofJtiSweep(db);
    // TC-3232: like a refresh, a renewal waits for the account to accept the current Terms. This answer leaves
    // the grant and its token as they are, but a native client may not wait: sdk-capacitor 0.2.0-beta.0 treats
    // this 400 invalid_grant as terminal, calls /revoke (which stays open) and wipes its session, so such an app
    // does not renew after the user agrees; the user signs in to it again. Observed in a local rehearsal.
    if (operation === 'renew' && !await hasAcceptedTerms(db, candidate.userId)) {
      const { error_description, terms_url } = termsRequired();
      return Response.json({ error: 'invalid_grant', error_description, terms_url }, {
        status: 400, headers: { 'Cache-Control': 'no-store', 'Pragma': 'no-cache' },
      });
    }

    const nonce = params.get('siwe_nonce');
    let preflightFailure: ReturnType<typeof fail> | null = null;
    if (operation === 'renew' && nonce !== null && !/^[A-Za-z0-9]{8,64}$/.test(nonce)) {
      preflightFailure = fail('invalid_authorization_details', 400);
    }
    const requested = operation === 'renew' ? requestedPermissions(params.get('authorization_details'), candidate.sessionJwk) : undefined;
    if (operation === 'renew' && requested === null) preflightFailure = fail('invalid_authorization_details', 400);

    // A previous token needs no signing only while it will conflict. Recovery
    // after the window is a normal renewal and can pre-unseal the signing key.
    const likelyFastRefusal = preflightFailure !== null || candidate.status !== 'ACTIVE' || Boolean(candidate.renewalLeaseCid) ||
      (candidate.previousRefreshTokenHash === hash && candidate.rotatedAt !== null && Date.now() - candidate.rotatedAt.getTime() <= CONFLICT_WINDOW_MS) ||
      (candidate.lastRenewedAt !== null && Date.now() < candidate.lastRenewedAt.getTime() + Math.min(60, candidate.ttlSeconds / 4) * 1000);
    let preKey = operation === 'renew' && !likelyFastRefusal
      ? await db.ethereumKey.findFirst({ where: primaryKeyWhere(candidate.userId) }) : null;
    let privateKey: Awaited<ReturnType<typeof unsealManagedKey>> | null = null;
    const unsealForRenewal = async (): Promise<Response | null> => {
      if (!preKey?.sealedBlob || preKey.id !== candidate.keyId) return null;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        privateKey = await Promise.race([
          unsealManagedKey(preKey, preKey.sealedBlob),
          new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new KeyUnsealTimeout()), 5_000); }),
        ]);
      } catch (error) {
        // Keep TEE and sealed-key details out of the response. Only a timed
        // out operation is classified as retryable.
        return error instanceof KeyUnsealTimeout
          ? Response.json({ error: 'temporarily_unavailable' }, { status: 503, headers: { 'Retry-After': '2', 'Cache-Control': 'no-store' } })
          : Response.json({ error: 'key_unavailable' }, { status: 500, headers: { 'Cache-Control': 'no-store' } });
      } finally { if (timer) clearTimeout(timer); }
      return null;
    };
    if (!likelyFastRefusal && operation === 'renew') {
      const unsealError = await unsealForRenewal();
      if (unsealError) return unsealError;
    }

    const transact = async (): Promise<Result> => {
      try {
        return await db.$transaction(async (tx) => {
          await tx.$executeRaw`SET LOCAL lock_timeout = '5s'`;
          const reviewer = await lockNativeReviewer(tx, candidate.userId);
          // The user row comes before the native rows: account deletion takes it
          // before cascading through consent, grants and tokens.
          await tx.$queryRaw`SELECT id FROM "user" WHERE id = ${candidate.userId} FOR SHARE`;
          const consents = await tx.$queryRaw<{ id: string; scopes: string[] }[]>`
            SELECT id, scopes FROM oauth_consent WHERE "userId" = ${candidate.userId} AND "clientId" = ${candidate.clientId} FOR SHARE`;
          const generations = await tx.$queryRaw<{ generation: bigint }[]>`
            SELECT generation FROM tinycloud_native_consent_generation WHERE "userId" = ${candidate.userId} AND "clientId" = ${candidate.clientId} FOR SHARE`;
          // Lock order: requests, then the grant.
          const openRequests = appId ? await tx.$queryRaw<{ id: string }[]>`
            SELECT id FROM tinycloud_native_request WHERE "grantId" = ${candidate.id} AND kind = 'STEPUP' AND "appId" = ${appId}
              AND status IN ('PENDING', 'RESOLVED', 'APPROVED') FOR UPDATE` : [];
          await tx.$queryRaw`SELECT id FROM tinycloud_native_grant WHERE id = ${candidate.id} FOR UPDATE`;
          // A request may have waited for unsealing or this lock after its
          // initial verification. Do not honor it once its proof window ends.
          if (Math.abs(Date.now() / 1000 - sessionProof.iat) > SESSION_PROOF_MAX_SKEW_SECONDS) return fail('invalid_session_proof', 401);
          if (preflightFailure) return preflightFailure;
          const grant = await tx.tinyCloudNativeGrant.findUnique({ where: { id: candidate.id } });
          if (!grant || (grant.refreshTokenHash !== hash && grant.previousRefreshTokenHash !== hash)) return fail('invalid_grant', 400);
          if (operation === 'revoke') {
            if (appId) {
              // One app's step-up, not the grant: the grant, its tokens and every other step-up stay as they are. A request
              // for this app that is still open is closed with it; an approved one has already put its delegation on the
              // node, so it keeps a revoke record for the sweep instead of an unredeemable approval.
              const client = await tx.oauthClient.findUnique({ where: { clientId: grant.clientId } });
              const siweDomain = (client && enabledNativeDelegation(client))?.siweDomain ?? 'openkey.so';
              for (const request of await tx.tinyCloudNativeRequest.findMany({ where: { id: { in: openRequests.map((row) => row.id) } } })) {
                const record = request.status === 'APPROVED' ? revokePendingRecordFor(request.delegation, siweDomain) : null;
                await tx.tinyCloudNativeRequest.update({ where: { id: request.id }, data: record
                  ? { status: 'DENIED', hosting: 'failed', signature: null, delegation: record } : { status: 'DENIED' } });
              }
              await tx.tinyCloudNativeStepUp.updateMany({ where: { grantId: grant.id, appId, status: 'ACTIVE' },
                data: { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'app_revoked' } });
              return { body: {} };
            }
            if (grant.status !== 'REVOKED') await tx.tinyCloudNativeGrant.update({ where: { id: grant.id }, data: { status: 'REVOKED', revokedAt: new Date(), revokedReason: 'client_signout' } });
            await deleteGrantTokens(tx, grant);
            return { body: {}, ...(grant.renewalLeaseCid && { stopGrantId: grant.id }) };
          }
          if (grant.renewalLeaseCid) return fail('consent_required', 400);
          if (!consents.some((consent) => consent.id === grant.consentId && consent.scopes.includes(TINYCLOUD_DELEGATION_SCOPE)) ||
            generations[0]?.generation !== grant.consentGeneration) return fail('consent_required', 400);
          if (grant.status !== 'ACTIVE') return fail('invalid_grant', 400);
          const now = new Date();
          const recoveringLostResponse = grant.previousRefreshTokenHash === hash;
          if (recoveringLostResponse && grant.rotatedAt && now.getTime() - grant.rotatedAt.getTime() <= CONFLICT_WINDOW_MS) {
            return fail('renewal_conflict', 409);
          }
          const rowHash = recoveringLostResponse ? grant.refreshTokenHash : hash;
          if (!rowHash) return fail('invalid_grant', 400);
          // Lock order: grant, step-ups, token rows. Off with the step-up switch: such a grant renews as a sign-in grant.
          // A reviewer's grant never carries a step-up: every step-up path refuses a reviewer.
          const stepUpRows = nativeStepUpEnabled() && !reviewer ? await lockActiveStepUps(tx, grant.id) : [];
          const tokenRows = await tx.$queryRaw<{ id: string }[]>`SELECT id FROM oauth_refresh_token WHERE token = ${rowHash} FOR UPDATE`;
          if (!tokenRows.length) return fail('invalid_grant', 400);
          const row = await tx.oauthRefreshToken.findUnique({ where: { token: rowHash } });
          if (!row || row.userId !== grant.userId || row.clientId !== grant.clientId || !row.scopes.includes(TINYCLOUD_DELEGATION_SCOPE) ||
            row.revoked || row.expiresAt <= now) return fail('invalid_grant', 400);
          let previousRow: { id: string; userId: string; clientId: string; scopes: string[]; revoked: Date | null; expiresAt: Date } | null = null;
          if (recoveringLostResponse) {
            // A previous token is recoverable once. Its revoked row proves it was
            // rotated normally; deleting it below consumes that recovery path.
            await tx.$queryRaw`SELECT id FROM oauth_refresh_token WHERE token = ${hash} FOR UPDATE`;
            previousRow = await tx.oauthRefreshToken.findUnique({ where: { token: hash } });
            if (!previousRow || previousRow.userId !== grant.userId || previousRow.clientId !== grant.clientId ||
              !previousRow.scopes.includes(TINYCLOUD_DELEGATION_SCOPE) || !previousRow.revoked || previousRow.expiresAt <= now) {
              return fail('invalid_grant', 400);
            }
          }
          const user = await tx.user.findUnique({ where: { id: grant.userId }, select: { tinyCloudManageKeyMode: true, tinyCloudManageKeyPolicyEpoch: true, lockedAt: true, reviewerHoldAt: true, reviewerBinding: true } });
          if (!user) return fail('invalid_grant', 400);
          const epoch = user.tinyCloudManageKeyPolicyEpoch;
          const deny = async (code: 'consent_required' | 'access_denied', reason: string) => {
            await recordDecision(tx, grant, epoch, false, reason);
            return fail(code, 400);
          };
          // R9 (TC-1231): a locked account's native grants never renew.
          if (user.lockedAt || user.reviewerHoldAt || (reviewer && (reviewer.store !== 'apple' || !reviewerActive(reviewer, grant.reviewerEpoch)
            || grant.clientId !== APPLE_REVIEW_CLIENT_ID || grant.clientId !== reviewer.clientId
            || grant.spaceId !== reviewer.spaceId || grant.keyId !== reviewer.keyId || grant.tinycloudHost !== reviewer.nodeHost))) return deny('access_denied', 'account_locked');
          if (now.getTime() >= grant.absoluteExpiresAt.getTime() - (reviewer ? 0 : RENEWAL_CUTOFF_MS)) return deny('consent_required', 'grant_expired');
          const client = await tx.oauthClient.findUnique({ where: { clientId: grant.clientId } });
          const ceiling = client && enabledNativeDelegation(client);
          if (!ceiling || !sameTinyCloudHost(ceiling.tinycloudHost, grant.tinycloudHost)) return deny('consent_required', 'ceiling_changed');
          const approved = grant.approvedPermissions as NativePermission[];
          let permissions: NativePermission[];
          try {
            validatePermissions(approved, ceiling);
          } catch (error) {
            if (error instanceof ParError) return deny('consent_required', 'ceiling_changed');
            throw error;
          }
          if (requested !== undefined) {
            try { permissions = validatePermissions(requested, ceiling); }
            catch (error) {
              if (error instanceof ParError) return error.kind === 'ceiling'
                ? deny('consent_required', 'ceiling_changed') : fail('invalid_authorization_details', 400);
              throw error;
            }
          } else permissions = approved;
          if (requested !== undefined && !permissionSubset(permissions, approved)) return deny('consent_required', 'subset_too_wide');
          const key = await tx.ethereumKey.findFirst({ where: primaryKeyWhere(grant.userId) });
          if (!key || key.id !== grant.keyId || key.address.toLowerCase() !== grant.address.toLowerCase() ||
            !key.sealedBlob) return deny('consent_required', 'key_changed');
          if (user?.tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE') return deny('access_denied', 'user_exclusive');
          const preference = await tx.tinyCloudManageKeyAppPreference.findUnique({ where: { userId_clientId: { userId: grant.userId, clientId: grant.clientId } } });
          if (preference?.status === 'DISABLED' || preference?.enabled === false) return deny('access_denied', 'grant_disabled');
          const interval = Math.min(60, grant.ttlSeconds / 4) * 1000;
          if (grant.lastRenewedAt && now.getTime() < grant.lastRenewedAt.getTime() + interval) {
            return fail('renewal_too_soon', 429, Math.max(1, Math.ceil((grant.lastRenewedAt.getTime() + interval - now.getTime()) / 1000)));
          }
          const ttlSeconds = Math.min(grant.ttlSeconds, ceiling.maxDelegationTtlSeconds,
            Math.floor((grant.absoluteExpiresAt.getTime() - now.getTime()) / 1000));
          if (ttlSeconds <= 0) return deny('consent_required', 'grant_expired');
          if (!privateKey) throw new NeedsUnsealRetry();
          if (key.sealedBlob !== preKey?.sealedBlob) return deny('consent_required', 'key_changed');
          const siweNonce = nonce ?? randomBytes(12).toString('hex');
          const prepared = prepareDelegationSession({ address: ensureEip55(key.address), chainId: 1, prefix: 'applications',
            jwk: grant.sessionJwk as { kty: string; crv: string; x: string }, permissions, expiryMs: ttlSeconds * 1000,
            domain: ceiling.siweDomain ?? 'openkey.so', nonce: siweNonce, issuedAt: now });
          if (prepared.spaceId !== grant.spaceId || prepared.prepared.verificationMethod !== grant.sessionDid) return deny('consent_required', 'session_changed');
          const signature = await createWalletFromPrivateKey(privateKey).signMessage({ message: prepared.prepared.siwe });
          const delegation = completeSessionSetup({ ...prepared.prepared, signature });
          // Each active step-up is re-signed for the same session key, inside the current ceiling only; one that
          // the ceiling no longer covers is not renewed (and reported), never widened or dropped silently.
          const stepUps = await renewStepUps(tx, { rows: stepUpRows, grant, ceiling, key, privateKey, now, ttlSeconds,
            renewableUntil: new Date(grant.absoluteExpiresAt.getTime() - RENEWAL_CUTOFF_MS).toISOString() });
          const newToken = generateRandomString(32, 'A-Z', 'a-z');
          const newHash = await storedToken({ storeTokens: 'hashed' }, newToken, 'refresh_token');
          const expiresAt = new Date(Math.min(now.getTime() + REFRESH_LIFETIME_SECONDS * 1000, reviewer ? grant.absoluteExpiresAt.getTime() : Infinity));
          if (reviewer) await recordReviewerWriter(tx, reviewer, new Date(now.getTime() + ttlSeconds * 1000));
          if (recoveringLostResponse) {
            const rowsToDelete = [row.id, previousRow!.id];
            await tx.oauthAccessToken.deleteMany({ where: { refreshId: { in: rowsToDelete } } });
            await tx.oauthRefreshToken.deleteMany({ where: { id: { in: rowsToDelete } } });
          } else {
            await tx.oauthRefreshToken.update({ where: { id: row.id }, data: { revoked: now } });
          }
          await tx.oauthRefreshToken.create({ data: {
            id: randomUUID(), token: newHash, clientId: row.clientId, userId: row.userId, sessionId: row.sessionId,
            referenceId: row.referenceId, scopes: row.scopes, authTime: row.authTime, expiresAt,
          } });
          await tx.tinyCloudNativeGrant.update({ where: { id: grant.id }, data: {
            previousRefreshTokenHash: hash, refreshTokenHash: newHash, rotatedAt: now, lastRenewedAt: now, renewCount: { increment: 1 },
          } });
          await recordDecision(tx, grant, epoch, true, recoveringLostResponse ? 'native_renew_recovered' : 'native_renew');
          return { body: {
            refresh_token: newToken, expires_in: REFRESH_LIFETIME_SECONDS,
            tinycloud_delegation: {
              version: 1, grantId: grant.id, verificationMethod: delegation.verificationMethod,
              siwe: prepared.prepared.siwe, signature, delegationHeader: delegation.delegationHeader,
              delegationCid: delegation.delegationCid, issuedAt: now.toISOString(),
              expiresAt: new Date(now.getTime() + ttlSeconds * 1000).toISOString(),
              renewableUntil: new Date(grant.absoluteExpiresAt.getTime() - (reviewer ? 0 : RENEWAL_CUTOFF_MS)).toISOString(),
              permissions, tinycloudHost: grant.tinycloudHost, hosting: 'existing', address: grant.address,
              chainId: 1, ownerDid: `did:pkh:eip155:1:${grant.address}`, spaceId: grant.spaceId,
            },
            // Only when the grant has active step-ups: otherwise the response is exactly the sign-in renewal's.
            ...(stepUpRows.length ? {
              tinycloud_stepups: stepUps.renewed,
              ...(stepUps.dropped.length ? { tinycloud_stepups_dropped: stepUps.dropped } : {}),
              ...(stepUps.failed.length ? { tinycloud_stepups_failed: stepUps.failed } : {}),
              ...(stepUps.removed.length ? { tinycloud_stepups_removed: stepUps.removed } : {}),
            } : {}),
          } };
        }, { timeout: 15_000 });
      } catch (error) {
        if (error instanceof NeedsUnsealRetry) return { needsUnseal: true };
        throw error;
      }
    };
    let result = await transact();
    if ('needsUnseal' in result) {
      preKey = await db.ethereumKey.findFirst({ where: primaryKeyWhere(candidate.userId) });
      const unsealError = await unsealForRenewal();
      if (unsealError) return unsealError;
      // Crossing the interval boundary while checking under lock requires a
      // second transaction. It revalidates every policy and token condition.
      result = await transact();
      if ('needsUnseal' in result) return respond(fail('consent_required', 400));
    }
    if ('body' in result && result.stopGrantId) {
      const stop = await revokeRenewalLeases(db, candidate.userId, { kind: 'native-stop', grantId: result.stopGrantId }).catch(() => null);
      if (!stop || stop.notStopped.length) {
        return Response.json({ error: 'temporarily_unavailable' }, { status: 503, headers: { 'Retry-After': '2', 'Cache-Control': 'no-store' } });
      }
    }
    return respond(result);
  } catch (error) {
    const locked = nativeDelegationLockResponse(error);
    if (locked) return locked;
    throw error;
  }
}
