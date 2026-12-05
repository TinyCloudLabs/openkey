// Recording and stopping an owner's renewal leases (TC-2946). A lease lets the node's renewer keep one approved
// grant alive; stopping it revokes the LEASE delegation at the node it was registered with, so the node stops
// renewing and drops the time renewal added. The grant itself is not revoked: it ends at its own signed end.
// Only the owner who signed a lease can revoke it, without any proof, so the revocation is a SIWE from the
// lease's owner key whose URI is `ucan:<lease CID>`.
//
// A lease is recorded (reserved) before its node admission, under the owner's user-row lock, so a lease whose
// admission outcome is unknown can always be found. Until the approval that admitted it is saved
// (`admittedAt`), the node may or may not hold it, and it refuses to revoke a lease it doesn't hold. So such a
// lease is settled by replaying its admission (the same signed bytes; idempotent at the node) and revoking it
// straight after, both under the user lock that new reservations also take.
//
// A lease signed at an app sign-in (TC-2872) is recorded the same way, with no approval request, when OpenKey signs
// it: the app, not OpenKey, has the node admit it, so its admission is never confirmed here and every stop replays
// it before revoking.
//
// A lease is settled only by the node: `revokedAt` once its node answered the revocation with success, or
// `neverAdmittedAt` once the node refused to admit it and held nothing to revoke. Anything else (timeout,
// unreachable node, a wallet that must sign) leaves it unsettled, so a retry sends it again. Revoking an
// already-revoked lease again is harmless at the node.
import { randomBytes } from 'node:crypto';
import type { Prisma, PrismaClient } from '@openkey/db';
import { siweToDelegationHeaders } from '@tinycloud/node-sdk-wasm';
import { buildOwnerRevocationSiwe } from '@openkey/capability-review';
import { symmetricDecrypt, symmetricEncrypt } from 'better-auth/crypto';
import { verifyMessage } from 'viem';
import { SiweMessage } from 'siwe';
import { SIWE_DOMAIN } from '../routes/delegate-session';
import { signManagedKey } from './managed-key-signing';
import { RenewalLeaseError, type RenewalStage } from './renewal-lease';
import { isKnownTinyCloudActivationHost } from './tinycloud-hosts';

const NODE_CALL_TIMEOUT_MS = 5_000;
/** How long a revocation message stays valid; the node checks it. */
const REVOCATION_LIFETIME_MS = 5 * 60_000;
/**
 * How long after it is recorded (when it is returned to the app) a sign-in lease may still be admitted by its app:
 * the node refusing it before then may only mean the app hasn't registered the grant yet, so it is not settled as
 * never admitted. Counted from the record, not `approvedAt`: a wallet signs the lease up to ten minutes after that.
 */
const SIGN_IN_ADMISSION_WINDOW_MS = 10 * 60_000;
/** How long a best-effort stop (an app's sign-out, an account lock) waits for its leases; stopping carries on after that. */
const BEST_EFFORT_STOP_BUDGET_MS = 3_000;
const OWNER_DID = /^did:pkh:eip155:([1-9][0-9]*):(0x[0-9a-fA-F]{40})$/;

export type LeaseRevocationDatabase = Pick<PrismaClient, 'renewalLease' | 'ethereumKey' | '$transaction'>;

/**
 * Which of the account's leases to stop. Signing out stops no permission the owner approved: those stop only from
 * Settings, on account deletion, or when the account is locked (an Apple revocation, a "not mine" report). A session
 * signing itself out stops only the sign-in leases recorded under it (`sign-in`): the app that signed in drops its key.
 */
export type LeaseScope =
  | { kind: 'lease'; leaseCid: string }
  | { kind: 'leases'; leaseCids: string[] }
  | { kind: 'sign-in'; sessionId: string }
  | { kind: 'native-stop'; grantId?: string }
  | { kind: 'all'; includeNativeStops?: true };

/**
 * Why a lease was not stopped. `wallet_required`: an external wallet signed it, so only that wallet
 * can revoke it. `node_unavailable`: the node did not settle it (failed, timed out or unreachable).
 */
export type LeaseNotStoppedReason = 'wallet_required' | 'node_unavailable';

export interface LeaseRevocationReport {
  stopped: string[];
  notStopped: Array<{ leaseCid: string; reason: LeaseNotStoppedReason }>;
}

export interface LeaseRevocationDeps {
  signManaged: (key: { userId: string | null; sealingContext: string | null }, sealedBlob: string, message: string) => Promise<string>;
  fetch: typeof fetch;
  now: () => Date;
  /** Encrypts and decrypts the signed lease kept while its admission is unconfirmed. */
  seal: (plaintext: string) => Promise<string>;
  open: (sealed: string) => Promise<string>;
}

async function secretKey() {
  // Loaded on use: auth.ts loads this module (its sign-out, Apple and mailbox-review hooks), and its context holds the at-rest secret.
  const { auth } = await import('../auth');
  return (await auth.$context).secretConfig;
}

const defaultDeps: LeaseRevocationDeps = {
  signManaged: signManagedKey,
  fetch,
  now: () => new Date(),
  seal: async (data) => symmetricEncrypt({ key: await secretKey(), data }),
  open: async (data) => symmetricDecrypt({ key: await secretKey(), data }),
};

export function nativeStopsPendingWhere(now: Date): Prisma.NativeRenewalLeaseWhereInput {
  return { stopRequested: true, revokeUntil: { gt: now } };
}

/** Lease scope, including original grants with pending native withdrawal when explicitly requested. */
export function liveLeaseWhere(userId: string, scope: LeaseScope, now: Date): Prisma.RenewalLeaseWhereInput {
  const live = { revokedAt: null, neverAdmittedAt: null, leaseExpiresAt: { gt: now } };
  switch (scope.kind) {
    case 'lease': return { userId, ...live, leaseCid: scope.leaseCid };
    case 'leases': return { userId, ...live, leaseCid: { in: scope.leaseCids } };
    case 'sign-in': return { userId, ...live, sessionId: scope.sessionId, approvalRequestId: null };
    case 'native-stop':
      return { userId, nativeRenewal: { is: { ...nativeStopsPendingWhere(now), ...(scope.grantId && { grantId: scope.grantId }) } } };
    case 'all':
      return scope.includeNativeStops
        ? { userId, OR: [live, { nativeRenewal: { is: nativeStopsPendingWhere(now) } }] }
        : { userId, ...live };
  }
}

/** The exact owner-revocation message for one lease; `issuedAt` bounds its life. */
export function leaseRevocationSiwe(lease: { ownerDid: string; leaseCid: string }, issuedAt: Date, nonce = randomBytes(16).toString('hex')): string {
  return buildOwnerRevocationSiwe({
    kind: 'owner-revocation',
    ownerDid: lease.ownerDid,
    cid: lease.leaseCid,
    nonce,
    expiresAt: new Date(issuedAt.getTime() + REVOCATION_LIFETIME_MS).toISOString(),
  }, SIWE_DOMAIN, issuedAt);
}

type Transaction = Parameters<Parameters<LeaseRevocationDatabase['$transaction']>[0]>[0];

/**
 * Holds the owner's user row for the rest of the transaction: lease reservations and settling take it first.
 * `wait: false` gives up at once if another request holds it (an account lock must never wait behind a deletion).
 */
async function lockOwner(tx: Transaction, userId: string, wait = true) {
  if (wait) await tx.$queryRaw`SELECT id FROM "user" WHERE id = ${userId} FOR UPDATE`;
  else await tx.$queryRaw`SELECT id FROM "user" WHERE id = ${userId} FOR UPDATE NOWAIT`;
}

/**
 * Records the signed lease for its owner before the node is asked to admit it, under the owner's user lock.
 * Idempotent per lease CID, so a retry after a crash finds the same record. A lease already settled (stopped,
 * or refused by the node) is never admitted again: the approval fails and nothing is approved. A sign-in lease has
 * no approval request (`approvalRequestId: null`); it is recorded before it is returned to the app.
 */
type ReserveLeaseInput = {
  approvalRequestId: string | null; userId: string; sessionId: string | null; nodeOrigin: string; stage: RenewalStage;
  native?: { requestId: string; revokeUntil: Date };
};

export async function reserveRenewalLease(
  db: Pick<PrismaClient, '$transaction'>,
  input: ReserveLeaseInput,
  deps: Pick<LeaseRevocationDeps, 'seal'> = defaultDeps,
): Promise<void> {
  await db.$transaction(async (tx) => {
    await lockOwner(tx, input.userId);
    await reserveRenewalLeaseInTransaction(tx, input, deps);
  });
}

/** Use only inside the approval transaction, after locking the owner before the native rows. */
export async function reserveRenewalLeaseInTransaction(
  tx: Transaction, input: ReserveLeaseInput, deps: Pick<LeaseRevocationDeps, 'seal'> = defaultDeps,
): Promise<void> {
  const { stage } = input;
  if (!stage.leaseCid || !stage.leaseAuthorization || typeof stage.delegation.siwe !== 'string') {
    throw new RenewalLeaseError('lease_unsigned', 'Renewal lease is not signed', 409);
  }
  const leaseCid = stage.leaseCid;
  const existing = await tx.renewalLease.findUnique({ where: { leaseCid } });
  if (existing) {
    if (existing.userId !== input.userId || existing.revokedAt || existing.neverAdmittedAt) {
      throw new RenewalLeaseError('renewal_stopped', 'Renewal was stopped for this lease', 409);
    }
    return;
  }
  const sealed = await deps.seal(stage.leaseAuthorization);
  await tx.renewalLease.create({ data: {
    leaseCid,
    userId: input.userId,
    sessionId: input.sessionId,
    approvalRequestId: input.approvalRequestId,
    ownerDid: `did:pkh:eip155:${stage.chainId}:${stage.ownerAddress}`,
    originalCid: stage.originalCid,
    nodeOrigin: input.nodeOrigin,
    nodeDid: stage.nodeIdentity.nodeDid,
    renewerDid: stage.nodeIdentity.renewerDid,
    leaseLifetimeSeconds: stage.approvedLeaseLifetimeSeconds,
    approvedAt: new Date(stage.approvedAt),
    leaseExpiresAt: new Date(stage.leaseExpiresAt),
    grantSiwe: stage.delegation.siwe,
    leaseAuthorization: sealed,
  } });
  if (input.native) {
    await tx.nativeRenewalLease.create({ data: { leaseCid, requestId: input.native.requestId, revokeUntil: input.native.revokeUntil } });
  }
}

/**
 * The signed lease kept with its reservation, for an approval resuming after the lease was signed. The approval
 * request's saved step never holds the signed lease; only the reservation does, encrypted. A reservation that is
 * missing, another account's, or already settled resumes nothing.
 */
export async function reservedLeaseAuthorization(
  db: Pick<PrismaClient, 'renewalLease'>,
  userId: string,
  leaseCid: string,
  deps: Pick<LeaseRevocationDeps, 'open'> = defaultDeps,
): Promise<string> {
  const reservation = await db.renewalLease.findFirst({ where: { leaseCid, userId, revokedAt: null, neverAdmittedAt: null } });
  if (!reservation?.leaseAuthorization) throw new RenewalLeaseError('renewal_stopped', 'Renewal was stopped for this lease', 409);
  return deps.open(reservation.leaseAuthorization);
}

function ownerAddress(ownerDid: string): string | null {
  return OWNER_DID.exec(ownerDid)?.[2]?.toLowerCase() ?? null;
}

type NodeAnswer = 'ok' | 'refused' | 'unavailable';

/**
 * The node's own answer to revoking a delegation it doesn't hold (tinycloud-core revocation `MissingParents`).
 * Only this exact refusal, written by the node, says the lease isn't there; a bare 4xx (a CDN or proxy 403, a
 * misrouted 404) never does.
 */
const NODE_NOT_PRESENT = 'Cannot find parent delegation';
const NODE_REFUSAL_BODY_MAX = 256;

/** A definite answer: 2xx, or a refusal that retrying the same request can't change. */
function answer(status: number): NodeAnswer {
  if (status >= 200 && status < 300) return 'ok';
  return status >= 400 && status < 500 && status !== 408 && status !== 429 ? 'refused' : 'unavailable';
}

async function callNode(deps: Pick<LeaseRevocationDeps, 'fetch'>, nodeOrigin: string, path: '/revoke' | '/delegate', headers: Record<string, string>): Promise<{ answer: NodeAnswer; notPresent: boolean }> {
  if (!isKnownTinyCloudActivationHost(nodeOrigin)) return { answer: 'unavailable', notPresent: false };
  try {
    // No body and no JSON content type: the node's JSON `/revoke` is a different (policy) route.
    const response = await deps.fetch(`${nodeOrigin}${path}`, { method: 'POST', headers, redirect: 'error', signal: AbortSignal.timeout(NODE_CALL_TIMEOUT_MS) });
    let notPresent = false;
    if (response.status === 403) {
      const text = await response.text();
      notPresent = text.length <= NODE_REFUSAL_BODY_MAX && text.trim() === NODE_NOT_PRESENT;
    } else {
      await response.body?.cancel();
    }
    return { answer: answer(response.status), notPresent };
  } catch {
    return { answer: 'unavailable', notPresent: false };
  }
}

type LeaseRow = Prisma.RenewalLeaseGetPayload<{ include: { nativeRenewal: true } }>;

/**
 * Settles one lease under the owner's lock. An unconfirmed admission is replayed first and the revocation sent
 * straight after it, so the lease can be live for at most that one round trip. True once the node settled it.
 */
async function settle(tx: Transaction, lease: Omit<LeaseRow, 'nativeRenewal'> & Partial<Pick<LeaseRow, 'nativeRenewal'>>, revocation: { siwe: string; signature: string }, deps: Pick<LeaseRevocationDeps, 'fetch' | 'now' | 'open'>): Promise<boolean> {
  // `replayed`: the node answered this attempt's own admission of the stored lease.
  if (lease.nativeRenewal && !lease.nativeRenewal.deliveredAt) {
    await tx.renewalLease.update({ where: { leaseCid: lease.leaseCid }, data: { neverAdmittedAt: deps.now(), leaseAuthorization: null } });
    return true;
  }
  let replayed: NodeAnswer | null = null;
  if (!lease.admittedAt && lease.leaseAuthorization) {
    let signedLease: string | null = null;
    // A stored lease that no longer decrypts (the at-rest secret rotated) is not replayed, but still revoked below.
    try { signedLease = await deps.open(lease.leaseAuthorization); } catch { signedLease = null; }
    if (signedLease) replayed = (await callNode(deps, lease.nodeOrigin, '/delegate', { Authorization: signedLease })).answer;
  }
  const revoked = await callNode(deps, lease.nodeOrigin, '/revoke', siweToDelegationHeaders(revocation) as Record<string, string>);
  const at = deps.now();
  if (revoked.answer === 'ok') {
    await tx.renewalLease.updateMany({ where: { leaseCid: lease.leaseCid, revokedAt: null }, data: { revokedAt: at, leaseAuthorization: null } });
    return true;
  }
  // The node refused this attempt's admission and says itself that it holds no such lease: it can never renew.
  // Only for a lease no approval has confirmed, checked again in the write. A sign-in lease is not settled so while
  // its app may still be registering the grant and admitting it: it stays on, and the next stop sends it again.
  const appMayAdmit = lease.approvalRequestId === null && deps.now().getTime() - (lease.nativeRenewal?.deliveredAt ?? lease.createdAt).getTime() < SIGN_IN_ADMISSION_WINDOW_MS;
  if (!lease.admittedAt && replayed === 'refused' && revoked.notPresent && !appMayAdmit) {
    const settled = await tx.renewalLease.updateMany({
      where: { leaseCid: lease.leaseCid, revokedAt: null, neverAdmittedAt: null, admittedAt: null },
      data: { neverAdmittedAt: at, leaseAuthorization: null },
    });
    return settled.count === 1;
  }
  return false;
}

/** Long enough for each lease's two node calls; the user lock is held throughout. */
function settleTimeout(leases: number) {
  return leases * 4 * NODE_CALL_TIMEOUT_MS + 5_000;
}

/**
 * Stops every live lease of `userId` in `scope` that an OpenKey-held key signed, and reports each one.
 * Leases an external wallet signed are reported `wallet_required` and left untouched.
 */
export async function revokeRenewalLeases(
  db: LeaseRevocationDatabase,
  userId: string,
  scope: LeaseScope,
  deps: LeaseRevocationDeps = defaultDeps,
  options: { waitForLock: boolean } = { waitForLock: true },
): Promise<LeaseRevocationReport> {
  const report: LeaseRevocationReport = { stopped: [], notStopped: [] };
  const candidates = await db.renewalLease.findMany({ where: liveLeaseWhere(userId, scope, deps.now()), select: { leaseCid: true } });
  if (candidates.length === 0) return report;
  const keys = await db.ethereumKey.findMany({
    where: { custody: 'PERSONAL', userId },
    select: { address: true, keyType: true, sealedBlob: true, userId: true, sealingContext: true },
  });
  await db.$transaction(async (tx) => {
    await lockOwner(tx, userId, options.waitForLock);
    // Re-read under the lock: another attempt may have settled some meanwhile.
    const leases = await tx.renewalLease.findMany({ where: liveLeaseWhere(userId, scope, deps.now()), include: { nativeRenewal: true }, orderBy: { createdAt: 'asc' } });
    for (const lease of leases) {
      const fullNativeStop = lease.nativeRenewal?.stopRequested && (scope.kind === 'native-stop' || (scope.kind === 'all' && scope.includeNativeStops));
      const address = ownerAddress(lease.ownerDid);
      const key = keys.find((candidate) => candidate.address.toLowerCase() === address);
      if (!key || key.keyType !== 'MANAGED' || !key.sealedBlob) {
        report.notStopped.push({ leaseCid: lease.leaseCid, reason: 'wallet_required' });
        continue;
      }
      let settled = false;
      try {
        const { sealedBlob } = key;
        const sign = (message: string) => deps.signManaged(key, sealedBlob, message);
        const now = deps.now();
        let originalStopped = !fullNativeStop || Boolean(lease.nativeRenewal?.originalRevokedAt);
        if (!originalStopped) {
          const siwe = leaseRevocationSiwe({ ...lease, leaseCid: lease.originalCid }, now);
          const result = await callNode(deps, lease.nodeOrigin, '/revoke', siweToDelegationHeaders({ siwe, signature: await sign(siwe) }) as Record<string, string>);
          // Before delivery, hosting can still be registering this original. Keep a missing original queued until it has expired.
          const originalEnd = new SiweMessage(lease.grantSiwe).expirationTime;
          originalStopped = result.answer === 'ok' || (result.notPresent && Boolean(originalEnd) && Date.parse(originalEnd!) <= now.getTime());
          if (originalStopped) {
            await tx.nativeRenewalLease.update({ where: { leaseCid: lease.leaseCid }, data: { originalRevokedAt: now } });
          }
        }
        if (lease.revokedAt || lease.neverAdmittedAt || lease.leaseExpiresAt <= now) settled = true;
        else {
          const siwe = leaseRevocationSiwe(lease, now);
          settled = await settle(tx, lease, { siwe, signature: await sign(siwe) }, deps);
        }
        if (fullNativeStop && settled && originalStopped) {
          await tx.nativeRenewalLease.update({ where: { leaseCid: lease.leaseCid }, data: { stopRequested: false } });
        }
        settled &&= originalStopped;
      } catch {
        settled = false;
      }
      if (settled) report.stopped.push(lease.leaseCid);
      else report.notStopped.push({ leaseCid: lease.leaseCid, reason: 'node_unavailable' });
    }
  }, { timeout: settleTimeout(candidates.length), maxWait: options.waitForLock ? 10_000 : 2_000 });
  return report;
}

/**
 * Stops the leases in `scope` best effort, for an action that has already ended the owner's access or session (an
 * account lock, an app's sign-out): never waits for the owner's lock, answers within a budget and never throws. A
 * lease not confirmed stopped by then is reported not stopped; if stopping is still under way it finishes later, and
 * any lease left on stays recorded, so the next stop or deletion sends it again.
 */
export async function stopRenewalLeasesBestEffort(
  db: LeaseRevocationDatabase,
  userId: string,
  scope: LeaseScope,
  revoke: typeof revokeRenewalLeases = revokeRenewalLeases,
): Promise<LeaseRevocationReport> {
  const live = await db.renewalLease.findMany({ where: liveLeaseWhere(userId, scope, new Date()), select: { leaseCid: true } })
    .catch(() => []);
  if (live.length === 0) return { stopped: [], notStopped: [] };
  const stopping = revoke(db, userId, scope, undefined, { waitForLock: false }).catch(() => null);
  const { promise: timedOut, resolve: timeUp } = Promise.withResolvers<null>();
  const timer = setTimeout(() => timeUp(null), BEST_EFFORT_STOP_BUDGET_MS);
  const report = await Promise.race([stopping, timedOut]);
  clearTimeout(timer);
  return report ?? { stopped: [], notStopped: live.map(({ leaseCid }) => ({ leaseCid, reason: 'node_unavailable' as const })) };
}

export class LeaseRevocationError extends Error {
  constructor(readonly code: 'not_found' | 'invalid_signature' | 'node_unavailable', readonly status: 400 | 404 | 503) { super(code); }
}

/**
 * Accepts an external wallet's signature on the revocation message for one of the user's live leases,
 * and settles the lease with it. The message must be the owner revocation rebuilt from this lease, still
 * valid, and the signature must recover to the owner.
 */
export async function revokeLeaseWithWalletSignature(
  db: LeaseRevocationDatabase,
  userId: string,
  input: { leaseCid: string; siwe: string; signature: string },
  deps: Pick<LeaseRevocationDeps, 'fetch' | 'now' | 'open'> = defaultDeps,
): Promise<void> {
  const now = deps.now();
  const lease = await db.renewalLease.findFirst({ where: liveLeaseWhere(userId, { kind: 'lease', leaseCid: input.leaseCid }, now) });
  if (!lease) throw new LeaseRevocationError('not_found', 404);
  let message: SiweMessage;
  try { message = new SiweMessage(input.siwe); } catch { throw new LeaseRevocationError('invalid_signature', 400); }
  // Rebuilt from the lease itself, so the owner, chain, domain and `ucan:<lease CID>` are this lease's;
  // only the signed nonce and issue time come from the message.
  const issuedAt = new Date(message.issuedAt ?? '');
  if (Number.isNaN(issuedAt.getTime()) || leaseRevocationSiwe(lease, issuedAt, message.nonce) !== input.siwe ||
    Date.parse(message.expirationTime ?? '') <= now.getTime()) {
    throw new LeaseRevocationError('invalid_signature', 400);
  }
  const valid = /^0x[0-9a-fA-F]{130}$/.test(input.signature) &&
    await verifyMessage({ address: message.address as `0x${string}`, message: input.siwe, signature: input.signature as `0x${string}` }).catch(() => false);
  if (!valid) throw new LeaseRevocationError('invalid_signature', 400);
  const settled = await db.$transaction(async (tx) => {
    await lockOwner(tx, userId);
    const current = await tx.renewalLease.findFirst({ where: liveLeaseWhere(userId, { kind: 'lease', leaseCid: input.leaseCid }, deps.now()) });
    if (!current) return true;
    return settle(tx, current, { siwe: input.siwe, signature: input.signature }, deps).catch(() => false);
  }, { timeout: settleTimeout(1), maxWait: 10_000 });
  if (!settled) throw new LeaseRevocationError('node_unavailable', 503);
}
