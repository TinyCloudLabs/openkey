import { Hono } from 'hono';
import { createPrismaClient } from '@openkey/db';
import { isLinkError, openLinkRecord, parseLink, resolveLink, validateLinkHeader, verifyHeader, linkIssuerPublicKey } from '@tinycloud/share-envelope/links';
import { approvalLifetimeCapSeconds } from '@openkey/capability-review';
import { LATEST_SIWE_TIME_MS, MIN_DELEGATION_EXPIRY_MS } from '../services/approval-expiry';
import { isAccountOriginAllowed } from '../origin-policy';
import { bearerFromAccountOriginError } from '../middleware/bearer-origin';
import { rejectNonOpenKeySignRequest } from '../middleware/browser-control';
import { approvalPasskeyOffer, approvalRequestDigest, checkApprovalPasskey } from '../services/approval-passkey';
import { linkIssuerCaller, type ApprovalStepUpContext } from '../services/approval-step-up';
import {
  inspectRegistryPublishPayload,
  isRegistryPublishApprovalRequest,
} from '../services/registry-publish-approval';
import { buildSpaceHostMessage, isSpaceHostApprovalRequest, isTypedApprovalRequest, parseOpenKeyApprovalRequest } from '../services/space-host-approval';
import { HOST_SIGNING_FIRST_PARTY_ONLY, refusesThirdPartySpaceHost } from '../services/space-host-signing';
import { ownPageProvisionAuthority } from '../services/provision-authority';
import { listKeysForUser } from '../services/key-listing';
import { reviewerForUser } from '../services/reviewer-accounts';
import { personalKeyWhere } from '../services/primary-key';
import { scheduleDefaultTinyCloudAccountForUser } from '../services/default-tinycloud-account';
import { termsRelease, termsStatus } from '../services/terms';
import { MAX_ISSUED_AT_SKEW_MS } from '../services/tinycloud-manage-key-policy';
import { ApprovalResultError, ApprovalResultService, linkRequiredError, type ApprovalRequestRecord } from '../services/approval-results';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { requireSession } from '../middleware/session';
import { attachSetCookies, extractCookieSessionSetCookies } from '../services/session-cookies';
import { FixedWindowCounter } from '../middleware/fixed-window-counter';
import { createPrismaApprovalRequestStore } from '../services/approval-request-store';
import { SESSION_PROOF_MAX_SKEW_SECONDS, verifySessionProofClaims } from '../services/native-delegation/session-proof';
import { createHash } from 'node:crypto';
import { createPrismaDelegationCodeStore, type ApprovalCode } from './delegation-codes';
import { verifyMessage } from 'ethers';
import { logError } from '../log';
import type { BoundRenewalChoice } from '../services/authorization-signing';
import {
  RENEWAL_FAILED_MESSAGE,
  RenewalLeaseError,
  admitLease,
  assertLeaseableGrant,
  parseRenewalChoice,
  prepareRenewalStage,
  renewalHostAllowed,
  renewalLeasesEnabled,
  renewalUnavailableMessage,
  signLease,
  type RenewalStage,
} from '../services/renewal-lease';
import { OWNER_ONLY_MESSAGE, permissionsAskSiteErase } from '../services/app-key-refusal';
import { reservedLeaseAuthorization, reserveRenewalLease } from '../services/renewal-lease-revocation';
import {
  BIOMETRIC_GUARD_MESSAGES,
  BIOMETRIC_REFUSAL_STATUS,
  biometricApprovalRequestRefusal,
  requestTouchesBiometrics,
} from '../services/biometric-guards';

const prisma = createPrismaClient();
const store = createPrismaApprovalRequestStore(prisma);
const codeStore = createPrismaDelegationCodeStore(prisma);
const linksOrigin = process.env.APPROVAL_LINKS_API_ORIGIN ?? 'https://api.tinycloud.xyz';
const viewerOrigin = process.env.APPROVAL_OPENKEY_ORIGIN ?? 'https://openkey.so';
const apiOrigin = process.env.BETTER_AUTH_URL ?? 'http://localhost:3001';

// No implicit production retention policy. Ten minutes is a synthetic-local
// engineering choice derived from the existing device transaction duration.
export function approvalResultService(): ApprovalResultService {
  const configured = process.env.APPROVAL_RESULT_RETENTION_SECONDS;
  if (!configured && (process.env.NODE_ENV === 'production' || process.env.TEE_MODE === 'production')) {
    throw new ApprovalResultError('retention_not_configured', 'Approval result retention requires explicit configuration', 503);
  }
  return new ApprovalResultService(store, { apiOrigin, retentionSeconds: configured === undefined ? 600 : Number(configured), codeStore });
}

async function fetchLink(input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]): Promise<Response> {
  const source = new URL(input instanceof Request ? input.url : String(input));
  if (source.origin !== linksOrigin || !/^\/v1\/links\/[a-z2-7]{26}$/.test(source.pathname) || source.search) {
    throw new ApprovalResultError('invalid_request', 'Approval link transport is not permitted', 400);
  }
  const override = process.env.APPROVAL_LINKS_LOCAL_TRANSPORT;
  if (override) {
    const local = new URL(override);
    if (process.env.NODE_ENV === 'production' || process.env.TEE_MODE === 'production' || local.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(local.hostname) || local.origin !== override) {
      throw new ApprovalResultError('invalid_request', 'Approval local transport must be explicitly configured loopback', 400);
    }
    source.protocol = local.protocol; source.host = local.host;
  }
  return fetch(source, { ...init, redirect: 'error', credentials: 'omit' });
}

/**
 * Opens an approval link. The links library reads the request last, after it has checked the link, the stored record,
 * its signature and its audience, and refuses a typed request kind it does not know yet (`body_validation_failed`).
 * Such a request is read here from the same record instead, by the same strict parser that saves it.
 */
async function openApprovalLink(link: string): ReturnType<typeof resolveLink> {
  let stored: Response | undefined;
  const observed = async (...args: Parameters<typeof fetchLink>) => {
    const response = await fetchLink(...args);
    stored = response.clone();
    return response;
  };
  try {
    return await resolveLink(link, { trustedOrigins: [viewerOrigin], apiOrigin: linksOrigin, fetch: Object.assign(observed, { preconnect: fetch.preconnect }) });
  } catch (error) {
    if (!isLinkError(error) || error.code !== 'body_validation_failed' || !stored) throw error;
    const parsed = parseLink(link, { trustedOrigins: [viewerOrigin] });
    if (parsed.form !== 'short') throw error;
    const recordHeader = stored.headers.get('x-link-record');
    let signed: Record<string, unknown>;
    try {
      signed = recordHeader ? JSON.parse(Buffer.from(recordHeader, 'base64url').toString()) as Record<string, unknown> : {};
    } catch {
      signed = {};
    }
    if (!signed || typeof signed !== 'object' || Array.isArray(signed) || !signed.header) {
      throw new ApprovalResultError('invalid_request', 'The approval link could not be read', 400);
    }
    const opened = await openLinkRecord({ ...signed, body: Buffer.from(await stored.arrayBuffer()).toString('base64url') } as Parameters<typeof openLinkRecord>[0], parsed.key);
    // The same link checks the library made before it read the request: this link's type, its body and this audience.
    if (opened.type !== parsed.pathType || opened.header.bodyCid !== parsed.c || opened.header.audience !== linksOrigin) throw error;
    if (!isTypedApprovalRequest(opened.value)) throw error;
    parseOpenKeyApprovalRequest(opened.value, { issuer: opened.header.issuer });
    return { ...opened, form: 'short', id: parsed.id };
  }
}

function validateGrantLifetime(value: unknown): asserts value is { grantLifetimeSeconds: number } {
  let seconds: unknown;
  if (value && typeof value === 'object' && 'grantLifetimeSeconds' in value) {
    seconds = value.grantLifetimeSeconds;
  }
  if (typeof seconds !== 'number' || !Number.isSafeInteger(seconds) || seconds <= 0) {
    throw new ApprovalResultError('invalid_request', 'grantLifetimeSeconds must be a positive safe integer with an expiry no later than year 9999', 400);
  }
  if (seconds * 1000 < MIN_DELEGATION_EXPIRY_MS) {
    throw new ApprovalResultError('invalid_request', `grantLifetimeSeconds must be at least ${MIN_DELEGATION_EXPIRY_MS / 1000} seconds`, 400);
  }
  if (Date.now() + seconds * 1000 > LATEST_SIWE_TIME_MS) {
    throw new ApprovalResultError('invalid_request', 'grantLifetimeSeconds must be a positive safe integer with an expiry no later than year 9999', 400);
  }
}

export const approvalRequestRouter = new Hono();

/**
 * TC-4606: an approval request for biometric access asks for match-only access, on its own, for at most 12 months.
 * Refused when it is loaded, before the owner is shown it; the release and the signed bytes are checked again
 * before signing (delegate.ts).
 */
export function assertBiometricApprovalRequest(permissions: unknown, grantLifetimeSeconds: unknown, now: number = Date.now()): void {
  const refused = biometricApprovalRequestRefusal(permissions, grantLifetimeSeconds, now);
  if (refused) throw new ApprovalResultError(refused.code, refused.message, BIOMETRIC_REFUSAL_STATUS);
}
approvalRequestRouter.use('*', async (c, next) => { c.header('Cache-Control', 'no-store'); await next(); });
approvalRequestRouter.onError((error, c) => {
  if (error instanceof ApprovalResultError) return c.json({ error: error.message, code: error.code, ...error.extra }, error.status);
  // Decoder failures deliberately do not reflect a URL/key/plaintext in logs.
  if (error && 'code' in error) return c.json({ error: 'Approval request could not be verified', code: String(error.code) }, 400);
  throw error;
});

type ExpectedSigner = { kind: 'none' } | { kind: 'owner'; address: string } | { kind: 'conflict' };

const SPACE_OWNER = /^tinycloud:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40}):/;
const RAW_ENCRYPTION_OWNER = /^urn:tinycloud:encryption:did:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40}):/;

function expectedSignerForRequest(permissions: readonly unknown[]): ExpectedSigner {
  if (permissions.length === 0) return { kind: 'none' };
  const owners = new Map<string, string>();
  for (const permission of permissions) {
    if (!permission || typeof permission !== 'object') return { kind: 'none' };
    const { service, space, path } = permission as Record<string, unknown>;
    if (typeof service !== 'string' || typeof path !== 'string') return { kind: 'none' };
    const isRawEncryption = (service === 'tinycloud.encryption' || service === 'encryption') && path.startsWith('urn:tinycloud:encryption:');
    const match = isRawEncryption
      ? RAW_ENCRYPTION_OWNER.exec(path)
      : typeof space === 'string' ? SPACE_OWNER.exec(space) : null;
    if (!match) return { kind: 'none' };
    owners.set(`did:pkh:eip155:${match[1]!}:${match[2]!.toLowerCase()}`, match[2]!.toLowerCase());
  }
  if (owners.size === 1) return { kind: 'owner', address: [...owners.values()][0]! };
  return { kind: 'conflict' };
}

type BootstrapAuthState =
  | { kind: 'signed-out'; setCookies?: string[] }
  | {
      kind: 'signed-in';
      setCookies?: string[];
      session: { session: { id: string; userId: string; expiresAt: string }; user: { id: string; email: string; name?: string } };
      terms: Awaited<ReturnType<typeof termsStatus>>;
      isReviewer: boolean;
      keys: Awaited<ReturnType<typeof listKeysForUser>> | null;
    };

async function readAuthenticatedLoadState(headers: Headers): Promise<BootstrapAuthState | null> {
  try {
    // Allowlist check mirrors delegateRouter: only build session/keys/prepare bootstrap for allowed account origins.
    const authorization = headers.get('authorization') ?? undefined;
    const origin = headers.get('origin') ?? undefined;
    const originError = origin !== undefined
      ? (isAccountOriginAllowed(origin, 'http://localhost:5173,http://localhost:3000')
          ? null
          : 'forbidden')
      : bearerFromAccountOriginError(authorization, origin);
    if (originError) return null;

    const { auth } = await import('../auth');
    const sessionRead = await auth.api.getSession({ headers, returnHeaders: true }) as {
      headers?: Headers;
      response: {
        session: { id: string; userId: string; expiresAt: Date | string };
        user: { id: string; email: string; name?: string | null };
      } | null;
    };
    const setCookies = extractCookieSessionSetCookies(headers, sessionRead.headers);
    const resolved = sessionRead.response;
    if (!resolved) return { kind: 'signed-out', setCookies };

    const [terms, reviewer] = await Promise.all([
      termsStatus(prisma, resolved.user.id, termsRelease()),
      reviewerForUser(prisma, resolved.user.id),
    ]);
    const isReviewer = Boolean(reviewer);
    const session = {
      session: {
        id: resolved.session.id,
        userId: resolved.session.userId,
        expiresAt: resolved.session.expiresAt instanceof Date
          ? resolved.session.expiresAt.toISOString()
          : String(resolved.session.expiresAt),
      },
      user: {
        id: resolved.user.id,
        email: resolved.user.email,
        ...(typeof resolved.user.name === 'string' ? { name: resolved.user.name } : {}),
      },
    };
    if (terms.requiresAcceptance || isReviewer) {
      return { kind: 'signed-in', setCookies, session, terms, isReviewer, keys: null };
    }
    scheduleDefaultTinyCloudAccountForUser(prisma, resolved.user.id);
    const keys = await listKeysForUser(prisma, resolved.user.id, false);
    return { kind: 'signed-in', setCookies, session, terms, isReviewer: false, keys };
  } catch {
    return null;
  }
}

async function resolveAndStoreApprovalRequest(id: string, reference: string): Promise<ApprovalRequestRecord> {
  const link = viewerOrigin + reference;
  const parsed = parseLink(link, { trustedOrigins: [viewerOrigin] });
  if (parsed.form !== 'short' || parsed.pathType !== 'openkey-approval-request' || parsed.id !== id) {
    throw new ApprovalResultError('invalid_request', 'Approval request reference does not match this request', 400);
  }
  const opened = await openApprovalLink(link);
  if (opened.type !== 'openkey-approval-request') throw new ApprovalResultError('invalid_request', 'Not an approval request', 400);
  validateGrantLifetime(opened.value);
  const request = parseOpenKeyApprovalRequest(opened.value, { issuer: opened.header.issuer });
  assertBiometricApprovalRequest(request.permissions, request.grantLifetimeSeconds);
  if (permissionsAskSiteErase(request.permissions)) throw new ApprovalResultError('app_key_grant_refused', OWNER_ONLY_MESSAGE, 403);
  return store.register({ id, bodyCid: opened.header.bodyCid, issuer: opened.header.issuer, request, expiresAt: new Date(opened.header.expiresAt), createdAt: new Date(), resultRef: null, encryptedResult: null, resultExpiresAt: null });
}

// Loading is read-only with respect to the Worker; tab previews can repeat it.
approvalRequestRouter.post('/approval-requests/:id/load', async (c) => {
  approvalResultService();
  const id = c.req.param('id');
  const body = await c.req.json();
  if (typeof body.reference !== 'string') throw new ApprovalResultError('invalid_request', 'Approval request reference is required', 400);

  const hasSessionCredential = Boolean(c.req.header('cookie') || c.req.header('authorization'));
  const [record, authState] = await Promise.all([
    resolveAndStoreApprovalRequest(id, body.reference),
    hasSessionCredential ? readAuthenticatedLoadState(c.req.raw.headers) : Promise.resolve<BootstrapAuthState>({ kind: 'signed-out' }),
  ]);

  let bootstrap: Record<string, unknown> | undefined;
  if (authState?.kind === 'signed-out') {
    bootstrap = { session: null, terms: null };
  } else if (authState?.kind === 'signed-in') {
    if (authState.terms.requiresAcceptance || authState.isReviewer || !authState.keys) {
      bootstrap = { session: authState.session, terms: authState.terms };
    } else {
      const keys = authState.keys;
      let prepared: Record<string, unknown> | null = null;
      let preparedKeyId: string | null = null;
      let preparedRenewal: Record<string, unknown> | null = null;
      let registryPublish: { canonicalMessage: string; matchedKeyId: string | null; subjectAddress: string } | undefined;
      if (isRegistryPublishApprovalRequest(record.request)) {
        const { canonicalMessage, parsed } = inspectRegistryPublishPayload(record.request.context.payload);
        const subjectAddress = parsed.subjectAddress!;
        const matchedKey = keys.find((key) => key.address.toLowerCase() === subjectAddress.toLowerCase()) ?? null;
        registryPublish = {
          canonicalMessage,
          matchedKeyId: matchedKey?.id ?? null,
          subjectAddress,
        };
      } else if (!isSpaceHostApprovalRequest(record.request) && !record.resultRef && !record.deniedAt && record.expiresAt.getTime() > Date.now()) {
        const expected = expectedSignerForRequest(record.request.permissions);
        const matchedKey = expected.kind === 'owner'
          ? keys.find((key) => key.address.toLowerCase() === expected.address) ?? null
          : expected.kind === 'none' && keys.length === 1 ? keys[0]! : null;
        if (matchedKey) {
          const maxSeconds = approvalLifetimeCapSeconds(record.request.permissions, record.request.grantLifetimeSeconds);
          const suggested = record.request.suggestedLifetimeSeconds;
          const startSeconds = typeof suggested === 'number' && Number.isFinite(suggested) && suggested >= 1 && suggested <= maxSeconds
            ? suggested
            : maxSeconds;
          try {
            const { prepareDelegationPreview } = await import('./delegate');
            const preview = await prepareDelegationPreview({
              user: authState.session.user,
              sessionId: authState.session.session.id,
              body: {
                keyId: matchedKey.id,
                jwk: record.request.targetPublicJwk as unknown as import('./delegate-session').DelegationJwk,
                host: record.request.nodeOrigin,
                prefix: 'default',
                approvalRequestId: id,
                permissions: record.request.permissions,
                ...(record.request.reason ? { reason: record.request.reason } : {}),
                expiry: `${startSeconds}s`,
              },
              preloaded: {
                key: { id: matchedKey.id, address: matchedKey.address, keyType: matchedKey.keyType },
                approvalRecord: record,
                isReviewer: false,
                defaultRenewalForStanding: true,
              },
            });
            if (preview.ok) {
              prepared = preview.body;
              preparedKeyId = matchedKey.id;
              preparedRenewal = preview.renewal ?? null;
            }
          } catch {
            // Leave prepared null so the page invokes /api/delegate/prepare and renders any specific refusal/stop UI.
          }
        }
      }
      bootstrap = {
        session: authState.session,
        terms: authState.terms,
        keys,
        prepared,
        preparedKeyId,
        preparedRenewal,
        ...(registryPublish ? { registryPublish } : {}),
      };
    }
  }

  if (authState?.setCookies?.length) {
    attachSetCookies(c, authState.setCookies);
  }

  // `denied` is additive (TC-2459): a reopened declined link can say so. `approved` keeps its meaning.
  // `renewalAvailable` (TC-2933): whether the page offers the renewal box for this request (`approvalRenewalOffered`).
  c.header('Cache-Control', 'no-store');
  return c.json({
    request: record.request,
    requestId: id,
    bodyCid: record.bodyCid,
    expiresAt: record.expiresAt.toISOString(),
    approved: !!record.resultRef,
    denied: !!record.deniedAt,
    renewalAvailable: approvalRenewalOffered(record.request),
    // The host message OpenKey built for a `space-host` request: what the page shows and what is signed.
    ...(isSpaceHostApprovalRequest(record.request) ? { spaceHost: { message: buildSpaceHostMessage(record).message } } : {}),
    ...(bootstrap ? { bootstrap } : {}),
  });
});

approvalRequestRouter.post('/approval-requests/:id/result', async (c) => {
  const service = approvalResultService();
  const id = c.req.param('id');
  const body = await c.req.json();
  const proof = c.req.header('OpenKey-Session-Proof');
  if (!/^[a-z2-7]{26}$/.test(id) || typeof body.bodyCid !== 'string') throw new ApprovalResultError('invalid_request', 'Approval reference is invalid', 400);
  const record = await store.findById(id);
  if (!record) {
    if (body.approvalCode !== undefined) throw new ApprovalResultError('not_found', 'Saved approval request not found', 404);
    // Before a browser opens the sealed request, authenticate only the
    // issuer-signed public header. No client-supplied DID or JWK is trusted.
    const header = validateLinkHeader(body.header, { mode: 'signed', audience: linksOrigin });
    const bytes = linkIssuerPublicKey(header.issuer);
    if (!bytes || !verifyHeader(header, body.signature) || header.type !== 'openkey-approval-request' || header.bodyCid !== body.bodyCid || Date.parse(header.expiresAt) - Date.parse(header.issuedAt) > 86400_000) {
      throw new ApprovalResultError('invalid_request', 'Signed approval request header is invalid', 400);
    }
    // The length cap above reads Expires At minus Issued At, so an Issued At ahead of the clock would stretch the
    // real life past it. The signed header's Issued At is refused past the clock skew.
    if (Date.parse(header.issuedAt) > Date.now() + MAX_ISSUED_AT_SKEW_MS) {
      throw new ApprovalResultError('invalid_request', 'The signed approval request header Issued At is in the future. Set Issued At to the current time and send the request.', 400);
    }
    const x = Buffer.from(bytes).toString('base64url');
    const jkt = createHash('sha256').update(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x })).digest('base64url');
    if (!verifySessionProofClaims(proof, { sessionJwk: { x }, sessionJkt: jkt, htu: `${apiOrigin}/api/approval-requests/${id}/result`, clientId: 'openkey-approval-result-v1', credential: JSON.stringify(['discover', id, body.bodyCid, '', '']) })) {
      throw new ApprovalResultError('invalid_proof', 'Requester proof is invalid', 401);
    }
    if (Date.parse(header.expiresAt) <= Date.now()) {
      throw new ApprovalResultError('expired_request', 'Approval request expired. Start a new request.', 410);
    }
    return c.json({ status: 'pending' }, 202);
  }
  const result = await service.discover(id, body, proof, c.req.header('OpenKey-Delegation-Claim'));
  return c.json(result, result.status === 'pending' ? 202 : 200);
});

const leaseStatusRate = new FixedWindowCounter(60_000);
const leaseStatusProofs = new Map<string, Map<string, number>>();
const LEASE_STATUS_PER_MINUTE = 60;
const MAX_LEASE_STATUS_PROOFS_PER_KEY = 128;
const MAX_LEASE_STATUS_KEYS = 10_000;
let nextLeaseStatusKeySweep = 0;

function rememberLeaseStatusProof(keyId: string, jti: string, iat: number): number {
  const now = Date.now();
  let proofs = leaseStatusProofs.get(keyId);
  if ((proofs?.get(jti) ?? 0) > now) {
    throw new ApprovalResultError('invalid_proof', 'Requester proof is invalid', 401);
  }

  if (!proofs) {
    // The process tracks up to 10,000 distinct keys. When every slot holds a live proof,
    // only new keys wait. Expired keys free slots without reopening live proofs.
    if (leaseStatusProofs.size >= MAX_LEASE_STATUS_KEYS && now >= nextLeaseStatusKeySweep) {
      keys: for (const [key, remembered] of leaseStatusProofs) {
        for (const expiresAt of remembered.values()) if (expiresAt > now) continue keys;
        leaseStatusProofs.delete(key);
      }
      nextLeaseStatusKeySweep = now + 1000;
    }
    if (leaseStatusProofs.size >= MAX_LEASE_STATUS_KEYS) return 1;
    proofs = new Map();
    leaseStatusProofs.set(keyId, proofs);
  }

  let earliestExpiry = Infinity;
  for (const [nonce, expiresAt] of proofs) {
    if (expiresAt <= now) proofs.delete(nonce);
    else earliestExpiry = Math.min(earliestExpiry, expiresAt);
  }
  if (proofs.size >= MAX_LEASE_STATUS_PROOFS_PER_KEY) return Math.ceil((earliestExpiry - now) / 1000);
  if (!leaseStatusRate.hit(keyId, now, LEASE_STATUS_PER_MINUTE)) {
    return leaseStatusRate.retryAfterSeconds(keyId, now);
  }
  proofs.set(jti, (iat + 2 * SESSION_PROOF_MAX_SKEW_SECONDS) * 1000);
  return 0;
}

approvalRequestRouter.post('/approval-requests/:id/lease-status', async (c) => {
  const id = c.req.param('id');
  const body = await c.req.json().catch(() => null);
  if (!/^[a-z2-7]{26}$/.test(id) || typeof body?.bodyCid !== 'string' || !body.bodyCid ||
    (body.originalCid !== null && (typeof body.originalCid !== 'string' || !body.originalCid))) {
    throw new ApprovalResultError('invalid_request', 'Approval reference is invalid', 400);
  }
  const { record, keyId, jti, iat } = await approvalResultService().authenticateLeaseStatus(id, body, c.req.header('OpenKey-Session-Proof'));
  const retryAfter = rememberLeaseStatusProof(keyId, jti, iat);
  if (retryAfter) return c.json({ error: 'Too many requests', code: 'rate_limited' }, 429,
    { 'Retry-After': String(retryAfter) });

  if (!record.resultRef) return c.json({ leaseState: 'none', originalCid: null });
  const lease = await prisma.renewalLease.findUnique({
    where: { approvalRequestId: id },
    select: { admittedAt: true, originalCid: true, revokedAt: true, leaseExpiresAt: true },
  });
  if (!lease?.admittedAt) return c.json({ leaseState: 'none', originalCid: null });
  if (lease.originalCid !== body.originalCid) {
    throw new ApprovalResultError('request_binding', 'Original grant CID does not match the approved lease', 409);
  }
  const stoppedAt = lease.revokedAt;
  const leaseState = stoppedAt ? 'stopped' : lease.leaseExpiresAt.getTime() <= Date.now() ? 'expired' : 'active';
  return c.json({
    leaseState,
    originalCid: lease.originalCid,
    windowEnd: record.delegationExpiresAt?.toISOString(),
    stoppedAt: stoppedAt?.toISOString(),
    leaseExpiresAt: lease.leaseExpiresAt.toISOString(),
  });
});

approvalRequestRouter.post('/approval-results/:ref/fetch', async (c) => c.json(await approvalResultService().fetch(c.req.param('ref'), await c.req.json(), c.req.header('OpenKey-Session-Proof'))));
approvalRequestRouter.post('/approval-results/:ref/ack', async (c) => c.json(await approvalResultService().acknowledge(c.req.param('ref'), await c.req.json(), c.req.header('OpenKey-Session-Proof'))));

/**
 * Declining. Requests carry no owner account, so the capability is the same as for approving: the complete
 * approval link. The body must hold the `reference` that /load takes (path and key fragment); it is
 * re-resolved here with its key, so a signed-in caller who only knows the request id is refused (403
 * `link_required`) and the request stays open. The reference is never logged or echoed.
 */
approvalRequestRouter.post('/approval-requests/:id/deny', requireAccountOriginForBearer, requireSession, async (c) => {
  const id = c.req.param('id');
  const service = approvalResultService();
  const body: unknown = await c.req.json().catch(() => null);
  const reference = body && typeof body === 'object' && 'reference' in body ? body.reference : undefined;
  if (typeof reference !== 'string') throw linkRequiredError();
  let header: { bodyCid: string; issuer: string };
  try {
    const link = viewerOrigin + reference;
    const parsed = parseLink(link, { trustedOrigins: [viewerOrigin] });
    if (parsed.form !== 'short' || parsed.pathType !== 'openkey-approval-request' || parsed.id !== id) throw linkRequiredError();
    const opened = await openApprovalLink(link);
    if (opened.type !== 'openkey-approval-request') throw linkRequiredError();
    header = opened.header;
  } catch (error) {
    // A link that does not parse or open is not a link the caller holds, except where the links service
    // is the problem (503, nothing was refused) or the link is over (410, as for an expired request).
    if (error instanceof ApprovalResultError) throw error;
    if (error && typeof error === 'object' && 'code' in error) {
      const status = 'status' in error && typeof error.status === 'number' ? error.status : 0;
      if (error.code === 'service_unavailable' || (error.code === 'service_refused' && status >= 500)) {
        throw new ApprovalResultError('service_unavailable', 'The approval link service is unavailable. Try again.', 503);
      }
      if (error.code === 'expired' || error.code === 'gone') throw new ApprovalResultError('expired_request', 'Approval request expired', 410);
      throw linkRequiredError();
    }
    throw error;
  }
  return c.json(await service.deny(id, header));
});

/**
 * A storage-settings or space-hosting request can also be confirmed with an email code or a passkey on another device.
 * The caller is the link's issuer; the server holds no name for it, so no skip is offered.
 */
function linkStepUp(
  record: ApprovalRequestRecord, summary: string, stepUpId: unknown, userAgent: string | undefined,
): ApprovalStepUpContext {
  return { caller: () => linkIssuerCaller(record.issuer), summary, stepUpId, userAgent };
}

const REGISTRY_PUBLISH_SUMMARY = 'Sign your storage settings';
const SPACE_HOST_SUMMARY = 'Host your storage space on a TinyCloud node';

function registryPublishPasskeyBinding(id: string, bodyCid: string, keyId: string, canonicalMessage: string) {
  return {
    purpose: 'key_sign' as const,
    requestDigest: approvalRequestDigest('registry_publish', id, bodyCid, keyId, canonicalMessage),
  };
}

approvalRequestRouter.post('/approval-requests/:id/registry-publish/passkey', requireAccountOriginForBearer, requireSession, async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const id = c.req.param('id');
  const user = c.get('user');
  const body = await c.req.json<{ keyId?: unknown }>().catch(() => null);
  if (!body || typeof body.keyId !== 'string') {
    throw new ApprovalResultError('invalid_request', 'keyId is required', 400);
  }
  const record = await store.findById(id);
  if (!record) throw new ApprovalResultError('not_found', 'Approval request not found', 404);
  if (record.deniedAt || record.resultRef || record.expiresAt.getTime() <= Date.now()) {
    throw new ApprovalResultError('expired_request', 'Approval request is no longer pending', 410);
  }
  if (!isRegistryPublishApprovalRequest(record.request)) {
    throw new ApprovalResultError('invalid_request', 'Not a registry-publish approval request', 400);
  }
  const { canonicalMessage, parsed } = inspectRegistryPublishPayload(record.request.context.payload);
  const key = await prisma.ethereumKey.findFirst({
    where: { id: body.keyId, ...personalKeyWhere(user.id), archivedAt: null },
    select: { id: true, address: true, keyType: true },
  });
  if (!key) return c.json({ error: 'Key not found' }, 404);
  if (!parsed.subjectAddress || key.address.toLowerCase() !== parsed.subjectAddress.toLowerCase()) {
    return c.json({ error: 'The selected account does not match this storage settings request', code: 'account_mismatch' }, 403);
  }
  if (key.keyType === 'EXTERNAL') return c.json({ required: false });
  return c.json(await approvalPasskeyOffer(
    prisma,
    { userId: user.id, sessionId: c.get('session')?.id ?? null },
    registryPublishPasskeyBinding(id, record.bodyCid, key.id, canonicalMessage),
    'sensitive',
    undefined,
    undefined,
    { stepUp: linkStepUp(record, REGISTRY_PUBLISH_SUMMARY, undefined, c.req.header('user-agent')) },
  ));
});

approvalRequestRouter.post('/approval-requests/:id/registry-publish/approve', requireAccountOriginForBearer, requireSession, async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const id = c.req.param('id');
  const user = c.get('user');
  const service = approvalResultService();
  const body = await c.req.json<{
    keyId?: unknown;
    passkeyAssertion?: unknown;
    approvalStepUpId?: unknown;
    externalSignature?: unknown;
  }>().catch(() => null);
  if (!body || typeof body.keyId !== 'string') {
    throw new ApprovalResultError('invalid_request', 'keyId is required', 400);
  }
  const record = await store.findById(id);
  if (!record) throw new ApprovalResultError('not_found', 'Approval request not found', 404);
  if (record.deniedAt || record.resultRef || record.expiresAt.getTime() <= Date.now()) {
    throw new ApprovalResultError('expired_request', 'Approval request is no longer pending', 410);
  }
  if (!isRegistryPublishApprovalRequest(record.request)) {
    throw new ApprovalResultError('invalid_request', 'Not a registry-publish approval request', 400);
  }
  const { payload, canonicalMessage, parsed } = inspectRegistryPublishPayload(record.request.context.payload);
  const key = await prisma.ethereumKey.findFirst({
    where: { id: body.keyId, ...personalKeyWhere(user.id), archivedAt: null },
  });
  if (!key) return c.json({ error: 'Key not found' }, 404);
  if (!parsed.subjectAddress || key.address.toLowerCase() !== parsed.subjectAddress.toLowerCase()) {
    return c.json({ error: 'The selected account does not match this storage settings request', code: 'account_mismatch' }, 403);
  }
  if (key.keyType !== 'EXTERNAL') {
    const passkeyRefusal = await checkApprovalPasskey(
      prisma,
      { userId: user.id, sessionId: c.get('session')?.id ?? null },
      registryPublishPasskeyBinding(id, record.bodyCid, key.id, canonicalMessage),
      'sensitive',
      body.passkeyAssertion,
      undefined,
      undefined,
      { stepUp: linkStepUp(record, REGISTRY_PUBLISH_SUMMARY, body.approvalStepUpId, c.req.header('user-agent')) },
    );
    if (passkeyRefusal) return c.json(passkeyRefusal, 403);
  }
  const marker = await service.admit(id);
  try {
    let signature: string;
    if (key.keyType === 'EXTERNAL') {
      if (typeof body.externalSignature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(body.externalSignature)) {
        throw new ApprovalResultError('invalid_request', 'External wallet signature is required', 400);
      }
      signature = body.externalSignature;
    } else {
      if (!key.sealedBlob) {
        throw new ApprovalResultError('invalid_request', 'Managed key material is unavailable', 400);
      }
      const { signManagedKey } = await import('../services/managed-key-signing');
      signature = await signManagedKey(key, key.sealedBlob, canonicalMessage);
    }
    const result = await service.approveRegistryPublish(id, user.id, {
      ownerDid: payload.subject,
      canonicalMessage,
      signature,
    }, marker);
    c.header('Cache-Control', 'no-store');
    return c.json(result);
  } catch (error) {
    await service.release(id, marker).catch(() => undefined);
    throw error;
  }
});

/**
 * The pending `space-host` request, its host message and the caller's key, or the refusal to send. A managed key that
 * OpenKey does not host-sign for is refused here by the rule every signing route uses (`refusesThirdPartySpaceHost`,
 * TC-4436): the page that asks is OpenKey's own, so what is left is an owner whose account setup chose their own node.
 */
async function pendingSpaceHost(id: string, userId: string, keyId: unknown) {
  if (typeof keyId !== 'string') throw new ApprovalResultError('invalid_request', 'keyId is required', 400);
  const record = await store.findById(id);
  if (!record) throw new ApprovalResultError('not_found', 'Approval request not found', 404);
  if (record.deniedAt || record.resultRef || record.expiresAt.getTime() <= Date.now()) {
    throw new ApprovalResultError('expired_request', 'Approval request is no longer pending', 410);
  }
  const { message, ownerAddress } = buildSpaceHostMessage(record);
  const key = await prisma.ethereumKey.findFirst({ where: { id: keyId, ...personalKeyWhere(userId), archivedAt: null } });
  if (!key) throw new ApprovalResultError('key_not_found', 'Key not found', 404);
  if (key.address.toLowerCase() !== ownerAddress.toLowerCase()) {
    throw new ApprovalResultError('account_mismatch', 'The selected account does not own this space', 403);
  }
  if (key.keyType !== 'EXTERNAL' && await refusesThirdPartySpaceHost({
    prisma, message, key, authorities: [ownPageProvisionAuthority('approval-request')],
  })) {
    throw new ApprovalResultError(
      HOST_SIGNING_FIRST_PARTY_ONLY,
      "OpenKey can't approve hosting for this account, because you chose your own node when you set it up, or OpenKey couldn't check that choice.",
      403,
    );
  }
  const binding = {
    purpose: 'key_sign' as const,
    requestDigest: approvalRequestDigest('space_host', id, record.bodyCid, key.id, message),
  };
  return { message, key, binding, record };
}

approvalRequestRouter.post('/approval-requests/:id/space-host/passkey', requireAccountOriginForBearer, requireSession, async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const user = c.get('user');
  const body = await c.req.json<{ keyId?: unknown }>().catch(() => null);
  const { key, binding, record } = await pendingSpaceHost(c.req.param('id'), user.id, body?.keyId);
  if (key.keyType === 'EXTERNAL') return c.json({ required: false });
  return c.json(await approvalPasskeyOffer(
    prisma, { userId: user.id, sessionId: c.get('session')?.id ?? null }, binding, 'sensitive', undefined, undefined,
    { stepUp: linkStepUp(record, SPACE_HOST_SUMMARY, undefined, c.req.header('user-agent')) },
  ));
});

approvalRequestRouter.post('/approval-requests/:id/space-host/approve', requireAccountOriginForBearer, requireSession, async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const id = c.req.param('id');
  const user = c.get('user');
  const service = approvalResultService();
  const body = await c.req.json<{
    keyId?: unknown;
    passkeyAssertion?: unknown;
    approvalStepUpId?: unknown;
    externalSignature?: unknown;
  }>().catch(() => null);
  const { message, key, binding, record } = await pendingSpaceHost(id, user.id, body?.keyId);
  if (key.keyType !== 'EXTERNAL') {
    const passkeyRefusal = await checkApprovalPasskey(
      prisma,
      { userId: user.id, sessionId: c.get('session')?.id ?? null },
      binding,
      'sensitive',
      body?.passkeyAssertion,
      undefined,
      undefined,
      { stepUp: linkStepUp(record, SPACE_HOST_SUMMARY, body?.approvalStepUpId, c.req.header('user-agent')) },
    );
    if (passkeyRefusal) return c.json(passkeyRefusal, 403);
  }
  const marker = await service.admit(id);
  try {
    let signature: string;
    if (key.keyType === 'EXTERNAL') {
      if (typeof body?.externalSignature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(body.externalSignature)) {
        throw new ApprovalResultError('invalid_request', 'External wallet signature is required', 400);
      }
      signature = body.externalSignature;
    } else {
      if (!key.sealedBlob) throw new ApprovalResultError('invalid_request', 'Managed key material is unavailable', 400);
      const { signManagedKey } = await import('../services/managed-key-signing');
      signature = await signManagedKey(key, key.sealedBlob, message);
    }
    return c.json(await service.approveSpaceHost(id, user.id, signature, marker));
  } catch (error) {
    await service.release(id, marker).catch(() => undefined);
    throw error;
  }
});

/** Rechecked immediately before signing, not only when the browser loads. */
export async function checkApprovalDelegation(
  body: { approvalRequestId?: unknown; jwk: unknown; host: unknown; permissions?: unknown },
  input: { expiryMs?: number; signedSiwe?: string },
  preloadedRecord?: ApprovalRequestRecord | null,
): Promise<ApprovalRequestRecord | undefined> {
  if (body.approvalRequestId === undefined) return undefined;
  return approvalResultService().assertDelegationWindow(
    body.approvalRequestId,
    { ...body, permissions: body.permissions, ...input },
    false,
    preloadedRecord,
  );
}

const admissions = new WeakMap<object, Date>();

/** Admits the approval right before signing starts: expiry is decided here and deny is held off until it is saved. */
export async function admitApprovalDelegation(body: { approvalRequestId?: unknown }): Promise<void> {
  if (body.approvalRequestId === undefined) return;
  admissions.set(body, await approvalResultService().admit(String(body.approvalRequestId)));
}

/** After a failed attempt: gives the admission back so deny and a retry need not wait. Never throws. */
export async function releaseApprovalDelegation(body: { approvalRequestId?: unknown }): Promise<void> {
  const marker = admissions.get(body);
  if (!marker) return;
  admissions.delete(body);
  await approvalResultService().release(String(body.approvalRequestId), marker).catch(() => undefined);
}

/** Turns a renewal failure into what the owner sees; a caller error keeps its own answer. */
function renewalFailure(error: unknown): never {
  if (error instanceof ApprovalResultError) throw error;
  if (error instanceof RenewalLeaseError && error.status !== 503) throw new ApprovalResultError(error.code, error.message, error.status);
  logError('warn', 'approval_renewal_failed', error);
  throw new ApprovalResultError('renewal_failed', RENEWAL_FAILED_MESSAGE, 503);
}

/** What an approval returns: the saved result, or (external wallet) the renewal lease the owner must sign next. */
export type SavedApproval = (Record<string, unknown> & { approvalCode?: ApprovalCode | null }) | { renewalSignature: { message: string; leaseLifetimeSeconds: number } };

/**
 * Whether the owner is offered renewal on this request: leases are on, and its node is one a lease can be set up on.
 * Otherwise the page shows no renewal box and the request is approved for its own length.
 */
export function approvalRenewalOffered(request: Pick<ApprovalRequestRecord['request'], 'nodeOrigin'>): boolean {
  return renewalLeasesEnabled() && renewalHostAllowed(request.nodeOrigin);
}

/**
 * The renewal choice for the preview being prepared (TC-2933): checked against the approval request and
 * bound into the authorization context, so approving can only use what the owner saw in this preview.
 */
export async function bindApprovalRenewal(
  body: { approvalRequestId?: unknown; renewal?: unknown },
  preloadedRecord?: ApprovalRequestRecord | null,
): Promise<BoundRenewalChoice | undefined> {
  if (body.approvalRequestId === undefined) {
    if (body.renewal !== undefined) throw new ApprovalResultError('request_binding', 'Only an approval request can carry a renewal choice', 400);
    return undefined;
  }
  const record = preloadedRecord !== undefined ? preloadedRecord : await approvalResultService().store.findById(String(body.approvalRequestId));
  if (!record) throw new ApprovalResultError('expired_request', 'Approval request is no longer pending', 410);
  try {
    return parseRenewalChoice(body.renewal, record.request.renewal, approvalRenewalOffered(record.request)) ?? undefined;
  } catch (error) {
    renewalFailure(error);
  }
}

/**
 * TC-3821: the preview's grant, checked for the bound leased choice before the owner sees it, so a lease the server
 * would refuse at approval (secrets without the owner's confirm, or a window over 7 days) is refused here instead.
 */
export function checkApprovalLeaseGrant(siwe: string, bound: BoundRenewalChoice | undefined): void {
  if (bound?.choice !== 'leased') return;
  // TC-4606: biometric access is never renewed without a fresh approval.
  if (requestTouchesBiometrics({ siwe })) {
    throw new ApprovalResultError('biometric_expiry_exceeds_limit', BIOMETRIC_GUARD_MESSAGES.biometric_expiry_exceeds_limit, BIOMETRIC_REFUSAL_STATUS);
  }
  try {
    assertLeaseableGrant(siwe, bound.sensitiveConfirmed === true, bound.leaseLifetimeSeconds);
  } catch (error) {
    renewalFailure(error);
  }
}

/**
 * Approving may repeat the renewal choice the preview bound, but never change it (TC-2933): a body that names
 * any other choice or length is refused before anything is signed. A body without one uses the bound choice.
 */
export function confirmBoundRenewal(bodyRenewal: unknown, bound: BoundRenewalChoice | undefined): void {
  if (bodyRenewal === undefined) return;
  const same = bound !== undefined && bodyRenewal !== null && typeof bodyRenewal === 'object' &&
    JSON.stringify(Object.entries(bodyRenewal).sort()) === JSON.stringify(Object.entries(bound).sort());
  if (!same) throw new ApprovalResultError('request_binding', 'The renewal choice does not match the approved preview', 400);
}

/**
 * Saves the approved grant as the request's result. When the request signed a renewal request and the owner
 * left renewal on in the bound preview (`options.renewal`), the result also carries the node-admitted owner
 * lease (TC-2933): `signOwner` signs it with the owner's managed key; without it (an external wallet) the
 * lease message is returned for the owner to sign and nothing is saved yet. Only a signed lease is kept across
 * attempts (and only for the same owner and length); anything unsigned is rebuilt from the current approval.
 * `options.host` is the node the grant was registered with; `options.sessionId` is the OpenKey session approving,
 * recorded with a node-admitted lease.
 */
export async function saveApprovalDelegation(
  body: { approvalRequestId?: unknown; jwk: unknown; host: unknown; permissions?: unknown },
  userId: string,
  delegation: Record<string, unknown>,
  options: { renewal?: BoundRenewalChoice; host: string; sessionId: string | null; signOwner?: (message: string) => Promise<string> },
): Promise<SavedApproval> {
  const { signOwner } = options;
  if (body.approvalRequestId === undefined) return delegation;
  const id = String(body.approvalRequestId);
  const service = approvalResultService();
  const marker = admissions.get(body);
  const record = await service.store.findById(id);
  if (!record) throw new ApprovalResultError('expired_request', 'Approval request is no longer pending', 410);
  let choice;
  try {
    choice = parseRenewalChoice(options.renewal, record.request.renewal, approvalRenewalOffered(record.request));
  } catch (error) {
    renewalFailure(error);
  }
  // A lease this owner already signed for the request is the approval (C5): a retry collects that same pair,
  // but only when the preview the owner approved now is that lease. A finite or different choice is a conflict,
  // never a silent leased completion; the owner resumes by approving the signed lease length. While leases
  // are off, a signed lease is never admitted and the request can't complete over it.
  // TC-2946: a signed step names its lease (`leaseCid`); the signed lease itself is kept only with its reservation.
  const signed = record.renewal?.leaseAuthorization || record.renewal?.leaseCid ? record.renewal : null;
  if (signed && !renewalLeasesEnabled()) throw new ApprovalResultError('renewal_disabled', renewalUnavailableMessage('request', 'after-signing'), 400);
  if (signed && marker) {
    if (signed.userId !== userId) throw new ApprovalResultError('request_binding', 'Another account is approving this request', 409);
    // TC-2789: on the managed path a save that fails after activation revokes the grant this signed lease names
    // (delegate.ts), so resuming it could only hand over a revoked grant. Fail closed: the owner starts a new request.
    if (signOwner) throw new ApprovalResultError('renewal_failed', 'Renewal failed. Start a new request.', 409);
    if (choice?.choice !== 'leased' || choice.leaseLifetimeSeconds !== signed.approvedLeaseLifetimeSeconds) {
      throw new ApprovalResultError('renewal_already_signed', 'Renewal is already signed for this request. Approve it with the same renewal length.', 409,
        { leaseLifetimeSeconds: signed.approvedLeaseLifetimeSeconds });
    }
    return finishLeasedApproval(id, userId, options.sessionId, record.request, signed, marker);
  }
  if (choice?.choice !== 'leased') {
    const approvalCode = await service.approve(id, userId, { ...body, permissions: body.permissions }, delegation, marker, choice ?? undefined);
    return { ...delegation, approvalCode };
  }
  if (!marker) throw new ApprovalResultError('request_binding', 'Renewal needs an admitted approval', 409);
  // The lease is for the node the owner's grant was just registered with, which must be the request's own.
  if (options.host !== record.request.nodeOrigin) throw new ApprovalResultError('request_binding', 'Renewal node does not match the approved grant', 400);
  let stage: RenewalStage;
  try {
    // An unsigned saved step carries no authority: it is rebuilt from this approval, so a changed choice is never
    // replaced by an older one. A wallet signature over the older bytes then fails its owner check.
    stage = await prepareRenewalStage({
      userId, host: options.host, leaseLifetimeSeconds: choice.leaseLifetimeSeconds, delegation, now: new Date(),
      sensitiveConfirmed: choice.sensitiveConfirmed === true,
    });
    await service.saveRenewal(id, stage, marker);
    if (!signOwner) {
      // The owner's wallet signs the lease next; the request stays open for that step.
      await releaseApprovalDelegation(body);
      return { renewalSignature: { message: stage.leaseSiwe, leaseLifetimeSeconds: stage.approvedLeaseLifetimeSeconds } };
    }
    stage = signLease(stage, await signOwner(stage.leaseSiwe));
    await saveSignedStage(id, userId, options.sessionId, record.request, stage, marker);
  } catch (error) {
    renewalFailure(error);
  }
  return finishLeasedApproval(id, userId, options.sessionId, record.request, stage, marker);
}

/**
 * TC-2946: a signed lease is reserved for its owner (encrypted) before the signed step is saved, and the saved step
 * never holds the signed lease, so the approval request carries no lease anyone could admit.
 */
async function saveSignedStage(id: string, userId: string, sessionId: string | null, request: ApprovalRequestRecord['request'], stage: RenewalStage, marker: Date) {
  await reserveRenewalLease(prisma, { approvalRequestId: id, userId, sessionId, nodeOrigin: request.nodeOrigin, stage });
  const { leaseAuthorization: _signedLease, ...saved } = stage;
  await approvalResultService().saveRenewal(id, saved, marker);
}

async function finishLeasedApproval(id: string, userId: string, sessionId: string | null, request: ApprovalRequestRecord['request'], stage: RenewalStage, marker: Date) {
  let renewal;
  try {
    // A resumed signed step takes its signed lease back from the reservation.
    if (!stage.leaseAuthorization && stage.leaseCid) stage = { ...stage, leaseAuthorization: await reservedLeaseAuthorization(prisma, userId, stage.leaseCid) };
    // TC-2946: the owner's record of this lease is written before the node is asked to admit it, so a lease whose
    // admission outcome is unknown can still be found and stopped. A lease stopped meanwhile is never admitted.
    await reserveRenewalLease(prisma, { approvalRequestId: id, userId, sessionId, nodeOrigin: request.nodeOrigin, stage });
    renewal = await admitLease(stage, request);
  } catch (error) {
    renewalFailure(error);
  }
  // The result carries the saved grant, the one the lease names, whatever this attempt signed. The lease is
  // recorded for the owner in the same write.
  const approvalCode = await approvalResultService().approve(id, userId, { jwk: request.targetPublicJwk, host: request.nodeOrigin, permissions: request.permissions }, stage.delegation, marker, { choice: 'leased', renewal, sessionId });
  return { ...stage.delegation, approvalCode };
}

/**
 * The external wallet's signature on the renewal lease (TC-2933), after `/api/delegate/complete` returned it to
 * sign. Checked against the owner of the saved grant, then the lease is admitted and the result saved.
 */
approvalRequestRouter.post('/approval-requests/:id/renewal-signature', requireAccountOriginForBearer, requireSession, async (c) => {
  if (!renewalLeasesEnabled()) throw new ApprovalResultError('renewal_disabled', renewalUnavailableMessage('request', 'after-signing'), 400);
  const id = c.req.param('id');
  const userId: string = c.get('user').id;
  const body: unknown = await c.req.json().catch(() => null);
  const signature = body && typeof body === 'object' && 'signature' in body ? body.signature : undefined;
  if (typeof signature !== 'string') throw new ApprovalResultError('invalid_request', 'A signature is required', 400);
  const service = approvalResultService();
  const record = await service.store.findById(id);
  const saved = record?.renewal;
  if (!record || !saved || saved.userId !== userId || record.resultRef) throw new ApprovalResultError('expired_request', 'Approval request is no longer pending', 410);
  const marker = await service.admit(id);
  try {
    let stage = saved;
    if (!stage.leaseAuthorization && !stage.leaseCid) {
      let signer = '';
      try { signer = verifyMessage(stage.leaseSiwe, signature); } catch { /* refused below */ }
      if (signer.toLowerCase() !== stage.ownerAddress.toLowerCase()) throw new ApprovalResultError('invalid_signature', 'The renewal signature is not from this account', 400);
      try {
        stage = signLease(stage, signature);
        await saveSignedStage(id, userId, c.get('session').id, record.request, stage, marker);
      } catch (error) {
        renewalFailure(error);
      }
    }
    return c.json(await finishLeasedApproval(id, userId, c.get('session').id, record.request, stage, marker));
  } catch (error) {
    await service.release(id, marker).catch(() => undefined);
    throw error;
  }
});
