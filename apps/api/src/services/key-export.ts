// TC-1441 Track 4: the key export state machine.
//
//   (no row) -> NOTIFYING -> PENDING_TIMELOCK -> READY_TO_CLAIM -> COMPLETED
//                   \              \                   \-> CANCELLED | EXPIRED
//                    \-> CANCELLED  \-> CANCELLED | EXPIRED | COMPLETED (claimed before the sweep ticked)
//
// - No row exists until both request-time factors verify (key-export-2fa.ts).
// - Two-step, fail-closed T+0 alert: the row is inserted NOTIFYING, the alert is sent outside any transaction,
//   and only when Resend accepts it does the row become PENDING_TIMELOCK with requestedAt = initialAlertSentAt =
//   now, unlockAt = now + 24h, claimExpiresAt = unlockAt + 24h, and a TEE-keyed HMAC receipt over all of them.
//   If the alert fails the export is CANCELLED ('initial_alert_failed') and the caller gets 503.
// - A claim needs fresh 2FA again, a receipt that verifies inside the TEE, and both clocks (this process and
//   Postgres, via the trigger) past GREATEST(unlockAt, initialAlertSentAt + 24h). The key is unsealed, checked
//   against its address and HPKE-wrapped BEFORE the row becomes COMPLETED, all in one transaction.
// - Lock order everywhere: "user" FOR UPDATE -> "session" FOR UPDATE -> "key_export_request" FOR UPDATE.
// - No email is sent while a database lock is held.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import {
  buildEthereumExportEnvelope,
  canonicalTimelockReceipt,
  EXPORT_TIMELOCK_MS,
  KeyCustodyMismatchError,
  macTimelockReceipt,
  parseUncompressedP256PublicKey,
  TIMELOCK_RECEIPT_KEY_PATH,
  verifyTimelockReceiptMac,
  type EthereumExportEnvelope,
  type TeeClient,
  type TeeQuote,
  type TimelockReceipt,
} from '@openkey/tee';
import { log } from '../log';
import { deriveKeyForRecord } from './key-sealing';
import { revokeUserAccess } from './apple-notifications';
import type { RelyingParty } from './approval-passkey';
import {
  checkExportTwoFactor,
  claimBinding,
  createExportPasskeyChallenge,
  factorInventory,
  FACTOR_MATURITY_MS,
  requestBinding,
  sendExportEmailCode,
  writeAuditEvent,
  type ExportDatabase,
  type TwoFactorProof,
  type TwoFactorRefusal,
} from './key-export-2fa';
import {
  cancelledMail,
  cancelTokenHash,
  completedMail,
  initialAlertMail,
  newCancelToken,
  CANCEL_TOKEN_SHAPE,
  type ExportMailContext,
  type ExportMailer,
} from './key-export-notifications';

export const ACTIVE_EXPORT_STATUSES = ['NOTIFYING', 'PENDING_TIMELOCK', 'READY_TO_CLAIM'] as const;
export const CLAIM_WINDOW_MS = 24 * 60 * 60 * 1000;
export const MAX_REQUESTS_PER_WEEK = 3;
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
const CANCEL_TOKEN_GRACE_MS = 60 * 60 * 1000;

export type KeyExportDeps = {
  db: PrismaClient;
  tee: TeeClient;
  mailer: ExportMailer;
  rp: RelyingParty;
  /** Stops renewal leases after a panic lock commits (best effort). */
  stopLeases?: (userId: string) => Promise<unknown>;
  /**
   * Drops the account's in-process TinyCloud sessions after a panic lock commits, so no cached session (and the
   * signer it holds) outlives the lock. `tinyCloudService.endSessionForUser` in the API.
   */
  endTinyCloudSessions?: (userId: string) => unknown;
  now?: () => Date;
  /** Monotonic nanoseconds; injectable for tests. */
  monotonicNs?: () => bigint;
};

export type ExportError = { status: 400 | 403 | 404 | 409 | 410 | 429 | 503; code: string; error: string; eligibleAt?: string };
const err = (status: ExportError['status'], code: string, error: string): ExportError => ({ status, code, error });
const fromRefusal = (r: TwoFactorRefusal): ExportError => ({ status: r.status, code: r.code, error: r.error, ...(r.eligibleAt ? { eligibleAt: r.eligibleAt } : {}) });

const nowOf = (deps: KeyExportDeps) => deps.now?.() ?? new Date();

// ---------------------------------------------------------------------------------------------------------------
// Same-boot monotonic guard: a host wall-clock jump inside a running CVM cannot shorten the 24 hours.
// ---------------------------------------------------------------------------------------------------------------

type MonoEntry = { requestedMonoNs: bigint; claimExpiresAtMs: number; cancelled: boolean; completed: boolean };
const monotonic = new Map<string, MonoEntry>();
const MONO_LIMIT = 10_000;
const NS_PER_MS = 1_000_000n;

function pruneMonotonic(nowMs: number) {
  for (const [id, entry] of monotonic) {
    if (entry.claimExpiresAtMs + CLAIM_WINDOW_MS < nowMs) monotonic.delete(id);
  }
  while (monotonic.size > MONO_LIMIT) monotonic.delete(monotonic.keys().next().value!);
}

export function monotonicEntryForTest(exportId: string) {
  return monotonic.get(exportId);
}

const monoNow = (deps: KeyExportDeps) => deps.monotonicNs?.() ?? process.hrtime.bigint();

// ---------------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------------

export const exportUnlocksAt = (row: { unlockAt: Date; initialAlertSentAt: Date | null }) =>
  row.initialAlertSentAt ? new Date(Math.max(row.unlockAt.getTime(), row.initialAlertSentAt.getTime() + EXPORT_TIMELOCK_MS)) : null;

/** Maps an invariants-trigger exception to an API error; anything else is rethrown. */
export function mapTriggerError(error: unknown): ExportError | null {
  const message = error instanceof Error ? error.message : String(error);
  if (message.includes('key_export_timelock_not_elapsed')) return err(403, 'key_export_timelock_not_elapsed', 'The 24-hour waiting period has not ended.');
  if (message.includes('key_export_not_claimable')) return err(410, 'export_expired', 'This export expired.');
  if (message.includes('key_export_terminal')) return err(410, 'export_not_active', 'This export is no longer active.');
  if (message.includes('key_export_request_one_active_per_user') || message.includes('Unique constraint')) {
    return err(409, 'export_already_active', 'An export is already in progress on this account.');
  }
  if (message.includes('key_export_')) return err(409, 'export_state_conflict', 'This export changed. Reload and try again.');
  return null;
}

/** A coarse, user-facing hint of the device: browser family and OS only. Never the full UA, never the IP. */
export function coarseDevice(userAgent: string | null | undefined): string | null {
  if (!userAgent) return null;
  const browser = /Edg\//.test(userAgent) ? 'Edge' : /Firefox\//.test(userAgent) ? 'Firefox' : /Chrome\//.test(userAgent) ? 'Chrome'
    : /Safari\//.test(userAgent) ? 'Safari' : 'a browser';
  const os = /iPhone|iPad/.test(userAgent) ? 'iOS' : /Android/.test(userAgent) ? 'Android' : /Mac OS X/.test(userAgent) ? 'macOS'
    : /Windows/.test(userAgent) ? 'Windows' : /Linux/.test(userAgent) ? 'Linux' : 'an unknown system';
  return `${browser} on ${os}`;
}

export function maskIp(ip: string | null | undefined): string | null {
  if (!ip) return null;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(ip);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  if (ip.includes(':')) return `${ip.split(':').slice(0, 3).join(':')}::/48`;
  return null;
}

export function maskAddress(address: string): string {
  return `${address.slice(0, 6)}...${address.slice(-4)}`;
}

async function mintCancelToken(
  db: Pick<PrismaClient, 'keyExportCancelToken'>, exportId: string, userId: string, purpose: string, expiresAt: Date,
): Promise<string> {
  const token = newCancelToken();
  await db.keyExportCancelToken.create({ data: { tokenHash: cancelTokenHash(token), exportId, userId, purpose, expiresAt } });
  return token;
}
export { mintCancelToken };

async function receiptKey(tee: TeeClient) {
  return tee.deriveKey(TIMELOCK_RECEIPT_KEY_PATH);
}

type UserRow = {
  id: string; email: string; emailVerified: boolean; lockedAt: Date | null; reviewerHoldAt: Date | null;
  reviewerBinding: { userId: string | null } | null;
};

async function loadUser(db: PrismaClient, userId: string): Promise<UserRow | null> {
  return db.user.findUnique({
    where: { id: userId },
    select: { id: true, email: true, emailVerified: true, lockedAt: true, reviewerHoldAt: true, reviewerBinding: { select: { userId: true } } },
  });
}

function userBlocked(user: UserRow | null): ExportError | null {
  if (!user) return err(404, 'not_found', 'Account not found.');
  if (user.lockedAt) return err(403, 'account_locked', 'This account is locked.');
  if (user.reviewerBinding || user.reviewerHoldAt) return err(403, 'export_not_available', 'Key export is not available for this account.');
  return null;
}

async function loadExportableKey(db: PrismaClient, userId: string, keyId: string) {
  const key = await db.ethereumKey.findFirst({
    where: { id: keyId, userId, archivedAt: null },
    select: { id: true, userId: true, address: true, label: true, keyType: true, sealedBlob: true, sealingContext: true },
  });
  if (!key) return { error: err(404, 'key_not_found', 'Key not found.') } as const;
  if (key.keyType !== 'MANAGED' || !key.sealedBlob) return { error: err(403, 'key_not_exportable', 'Only keys OpenKey holds can be exported.') } as const;
  return { key } as const;
}

export function expectedConfirmation(address: string) {
  return `EXPORT ${address.slice(-6).toUpperCase()}`;
}

// ---------------------------------------------------------------------------------------------------------------
// Status & eligibility
// ---------------------------------------------------------------------------------------------------------------

export type ActiveExportSummary = {
  id: string; keyId: string; keyLabel: string | null; keyAddress: string; status: string;
  requestedAt: string; unlockAt: string; claimExpiresAt: string; serverNow: string;
};

/**
 * The account's one active export, in the shape `GET /api/account/exports/active` and the account bootstrap share.
 * Public metadata only. The key's label is read only when an export is active.
 */
export async function findActiveExport(
  db: Pick<PrismaClient, 'keyExportRequest' | 'ethereumKey'>, userId: string, now = new Date(),
): Promise<ActiveExportSummary | null> {
  const row = await db.keyExportRequest.findFirst({
    where: { userId, status: { in: [...ACTIVE_EXPORT_STATUSES] } },
    select: { id: true, keyId: true, keyAddress: true, status: true, requestedAt: true, unlockAt: true, claimExpiresAt: true, initialAlertSentAt: true },
  });
  if (!row) return null;
  const key = await db.ethereumKey.findFirst({ where: { id: row.keyId, userId }, select: { label: true } });
  return {
    id: row.id, keyId: row.keyId, keyLabel: key?.label ?? null, keyAddress: row.keyAddress, status: row.status,
    requestedAt: row.requestedAt.toISOString(), unlockAt: (exportUnlocksAt(row) ?? row.unlockAt).toISOString(),
    claimExpiresAt: row.claimExpiresAt.toISOString(), serverNow: now.toISOString(),
  };
}

export async function activeExportStatus(deps: KeyExportDeps, userId: string) {
  const now = nowOf(deps);
  const activeExport = await findActiveExport(deps.db, userId, now);
  const user = await loadUser(deps.db, userId);
  let eligibility = null;
  if (user) {
    const inventory = await factorInventory(deps.db as unknown as ExportDatabase, user, new Date(now.getTime() - FACTOR_MATURITY_MS));
    const blockers: string[] = [];
    if (!inventory.emailDeliverable) blockers.push('email_undeliverable_for_export');
    if (inventory.emailBounced) blockers.push('email_bounced');
    const hasStepUp = inventory.stepUpPasskeys.length > 0;
    if (hasStepUp && inventory.maturePasskeys.length === 0) blockers.push('factor_maturing');
    if (!hasStepUp && !inventory.totpMature) blockers.push(inventory.totpVerifiedAt ? 'factor_maturing' : 'second_factor_required');
    if (activeExport) blockers.push('export_already_active');
    eligibility = {
      eligible: blockers.length === 0,
      requiredFactors: hasStepUp ? ['passkey', 'email_otp|totp'] : ['email_otp', 'totp'],
      hasMaturePasskey: inventory.maturePasskeys.length > 0,
      hasDeliverableEmail: inventory.emailDeliverable && !inventory.emailBounced,
      hasMatureTotp: inventory.totpMature,
      nextEligibleAt: inventory.nextEligibleAt?.toISOString() ?? null,
      blockers,
    };
  }
  return { activeExport, eligibility };
}

export async function keyExportStatus(deps: KeyExportDeps, userId: string, keyId: string) {
  const key = await deps.db.ethereumKey.findFirst({
    where: { id: keyId, userId }, select: { id: true, keyType: true, archivedAt: true, sealedBlob: true, lastExportedAt: true, exportCount: true },
  });
  if (!key) return err(404, 'key_not_found', 'Key not found.');
  const status = await activeExportStatus(deps, userId);
  const own = status.activeExport?.keyId === keyId ? status.activeExport : null;
  // The claim confirms with the same kind of factors the request used: a passkey request needs a passkey again.
  const requestFactor = own
    ? (await deps.db.keyExportRequest.findFirst({ where: { id: own.id, userId }, select: { requestFactor1: true } }))?.requestFactor1 ?? null
    : null;
  const history = await deps.db.keyExportRequest.findMany({
    where: { userId, keyId }, orderBy: { requestedAt: 'desc' }, take: 10,
    select: { id: true, status: true, requestedAt: true, unlockAt: true, claimExpiresAt: true, claimedAt: true, cancelledAt: true, cancelledReason: true, expiredAt: true },
  });
  return {
    exportable: key.keyType === 'MANAGED' && key.archivedAt === null && key.sealedBlob !== null,
    lastExportedAt: key.lastExportedAt?.toISOString() ?? null,
    exportCount: key.exportCount,
    activeExport: own,
    claimRequiresPasskey: requestFactor === null ? null : requestFactor.startsWith('passkey:'),
    otherActiveExport: status.activeExport !== null && status.activeExport.keyId !== keyId,
    eligibility: status.eligibility,
    history: history.map((h) => ({
      id: h.id, status: h.status, requestedAt: h.requestedAt.toISOString(), claimedAt: h.claimedAt?.toISOString() ?? null,
      cancelledAt: h.cancelledAt?.toISOString() ?? null, cancelledReason: h.cancelledReason, expiredAt: h.expiredAt?.toISOString() ?? null,
    })),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Request (T = 0)
// ---------------------------------------------------------------------------------------------------------------

export type RequestCtx = { userId: string; sessionId: string; ip?: string | null; userAgent?: string | null };

export async function requestPasskeyOptions(deps: KeyExportDeps, ctx: RequestCtx, keyId: string) {
  const now = nowOf(deps);
  const user = await loadUser(deps.db, ctx.userId);
  const blocked = userBlocked(user);
  if (blocked) return blocked;
  const loaded = await loadExportableKey(deps.db, ctx.userId, keyId);
  if ('error' in loaded) return loaded.error;
  const offer = await createExportPasskeyChallenge(
    deps.db as unknown as ExportDatabase, { userId: ctx.userId, sessionId: ctx.sessionId },
    requestBinding(loaded.key.id, loaded.key.address), new Date(now.getTime() - FACTOR_MATURITY_MS), deps.rp, now,
  );
  if (!offer) return err(403, 'factor_maturing', 'No passkey on this account can confirm a key export yet.');
  return offer;
}

export async function requestEmailCode(deps: KeyExportDeps, ctx: RequestCtx, keyId: string) {
  const now = nowOf(deps);
  const user = await loadUser(deps.db, ctx.userId);
  const blocked = userBlocked(user);
  if (blocked) return blocked;
  const loaded = await loadExportableKey(deps.db, ctx.userId, keyId);
  if ('error' in loaded) return loaded.error;
  const inventory = await factorInventory(deps.db as unknown as ExportDatabase, user!, now);
  if (!inventory.emailDeliverable) return err(403, 'email_undeliverable_for_export', 'Your email address cannot receive export alerts.');
  const sent = await sendExportEmailCode(deps.db as unknown as ExportDatabase, deps.mailer, {
    purpose: 'key_export_request', userId: ctx.userId, sessionId: ctx.sessionId, bindingId: loaded.key.id,
    email: user!.email, keyAddress: loaded.key.address,
  }, now);
  if ('code' in sent) return fromRefusal(sent);
  return { status: sent.status, expiresInSeconds: 300 };
}

export type RequestBody = TwoFactorProof & { confirmation?: unknown };

export async function requestExport(deps: KeyExportDeps, ctx: RequestCtx, keyId: string, body: RequestBody) {
  const db = deps.db;
  const now = nowOf(deps);
  const user = await loadUser(db, ctx.userId);
  const blocked = userBlocked(user);
  if (blocked) return blocked;
  const loaded = await loadExportableKey(db, ctx.userId, keyId);
  if ('error' in loaded) return loaded.error;
  const key = loaded.key;
  if (typeof body.confirmation !== 'string' || body.confirmation.trim().toUpperCase() !== expectedConfirmation(key.address)) {
    return err(400, 'confirmation_required', `Type ${expectedConfirmation(key.address)} to confirm.`);
  }
  if (await db.keyExportRequest.count({ where: { userId: ctx.userId, status: { in: [...ACTIVE_EXPORT_STATUSES] } } }) > 0) {
    return err(409, 'export_already_active', 'An export is already in progress on this account.');
  }
  if (await db.keyExportRequest.count({ where: { userId: ctx.userId, requestedAt: { gt: new Date(now.getTime() - WEEK_MS) } } }) >= MAX_REQUESTS_PER_WEEK) {
    return err(429, 'export_rate_limited', 'Too many export requests this week. Try again later.');
  }

  const gate = await checkExportTwoFactor(db as unknown as ExportDatabase, deps.tee, deps.rp, {
    phase: 'request', user: user!, sessionId: ctx.sessionId, binding: requestBinding(key.id, key.address),
    codeBindingId: key.id, maturityCutoff: new Date(now.getTime() - FACTOR_MATURITY_MS), keyId: key.id, proof: body,
  }, now);
  if (!gate.ok) {
    log('info', 'key_export_2fa_failed', 'key_export_2fa_invalid');
    return fromRefusal(gate.refusal);
  }

  // Step A: the NOTIFYING row (one active per account, enforced by the partial unique index).
  const exportId = `exp_${randomBytes(24).toString('base64url')}`;
  const provisionalUnlock = new Date(now.getTime() + EXPORT_TIMELOCK_MS);
  try {
    await db.keyExportRequest.create({ data: {
      id: exportId, userId: ctx.userId, keyId: key.id, assetType: 'ETHEREUM', keyAddress: key.address, status: 'NOTIFYING',
      requestedAt: now, unlockAt: provisionalUnlock, claimExpiresAt: new Date(provisionalUnlock.getTime() + CLAIM_WINDOW_MS),
      requestSessionId: ctx.sessionId, requestIpMasked: maskIp(ctx.ip), requestUserAgent: ctx.userAgent?.slice(0, 256) ?? null,
      requestFactor1: gate.factor1, requestFactor2: gate.factor2,
    } });
  } catch (error) {
    const mapped = mapTriggerError(error);
    if (mapped) return mapped;
    throw error;
  }
  await writeAuditEvent(db, { userId: ctx.userId, exportId, keyId: key.id, eventType: 'REQUESTED', actor: 'user_session', metadata: { factor1: gate.factor1.split(':')[0]!, factor2: gate.factor2 } }, now);

  // Step B: the T+0 alert, outside any transaction. Its cancel link lives as long as the export can.
  const token = await mintCancelToken(db, exportId, ctx.userId, 'initial', new Date(now.getTime() + EXPORT_TIMELOCK_MS + CLAIM_WINDOW_MS + CANCEL_TOKEN_GRACE_MS));
  const mailContext: ExportMailContext = {
    exportId, keyId: key.id, keyLabel: key.label, keyAddress: key.address, requestedAt: now, unlockAt: provisionalUnlock,
    requestFactors: [gate.factor1, gate.factor2], device: coarseDevice(ctx.userAgent),
  };
  let messageId: string;
  try {
    messageId = (await deps.mailer(initialAlertMail(user!.email, mailContext, token))).id;
  } catch {
    await cancelNotifying(db, exportId, ctx.userId, key.id);
    log('error', 'key_export_alert_failed', 'notification_delivery_failed');
    return err(503, 'notification_delivery_failed', "We couldn't send the security alert for this export, so it was not started. Try again.");
  }

  // Step C: the timelock starts when the alert was accepted; the TEE signs every timing field.
  const alertAt = nowOf(deps);
  const unlockAt = new Date(alertAt.getTime() + EXPORT_TIMELOCK_MS);
  const claimExpiresAt = new Date(unlockAt.getTime() + CLAIM_WINDOW_MS);
  const receipt: TimelockReceipt = {
    v: 1, exportId, userId: ctx.userId, keyId: key.id, assetType: 'ETHEREUM', keyAddress: key.address,
    requestedAt: alertAt.toISOString(), initialAlertSentAt: alertAt.toISOString(), initialAlertMessageId: messageId,
    unlockAt: unlockAt.toISOString(), claimExpiresAt: claimExpiresAt.toISOString(), requestFactors: [gate.factor1, gate.factor2],
  };
  const payload = canonicalTimelockReceipt(receipt);
  const macKey = await receiptKey(deps.tee);
  let mac: string;
  try {
    mac = macTimelockReceipt(macKey, payload);
  } finally {
    macKey.fill(0);
  }
  let started;
  try {
    started = await db.keyExportRequest.updateMany({
      where: { id: exportId, status: 'NOTIFYING' },
      data: {
        status: 'PENDING_TIMELOCK', requestedAt: alertAt, initialAlertSentAt: alertAt, initialAlertMessageId: messageId,
        unlockAt, claimExpiresAt, timelockReceiptPayload: payload, timelockReceiptMac: mac,
      },
    });
  } catch (error) {
    await cancelNotifying(db, exportId, ctx.userId, key.id);
    const mapped = mapTriggerError(error);
    if (mapped) return mapped;
    throw error;
  }
  if (started.count !== 1) {
    // Cancelled while the alert was in flight (sweep, factor change, user): stays cancelled.
    return err(409, 'export_not_active', 'This export was cancelled before it started.');
  }
  pruneMonotonic(alertAt.getTime());
  monotonic.set(exportId, { requestedMonoNs: monoNow(deps), claimExpiresAtMs: claimExpiresAt.getTime(), cancelled: false, completed: false });
  await writeAuditEvent(db, { userId: ctx.userId, exportId, keyId: key.id, eventType: 'ALERT_SENT', actor: 'user_session', metadata: { purpose: 'initial' } }, alertAt);
  log('info', 'key_export_requested');
  return {
    export: {
      id: exportId, status: 'PENDING_TIMELOCK', requestedAt: alertAt.toISOString(), unlockAt: unlockAt.toISOString(),
      claimExpiresAt: claimExpiresAt.toISOString(),
    },
  };
}

async function cancelNotifying(db: PrismaClient, exportId: string, userId: string, keyId: string) {
  const at = new Date();
  const cancelled = await db.keyExportRequest.updateMany({
    where: { id: exportId, status: 'NOTIFYING' },
    data: { status: 'CANCELLED', cancelledAt: at, cancelledReason: 'initial_alert_failed' },
  });
  await db.keyExportCancelToken.updateMany({ where: { exportId, consumedAt: null }, data: { consumedAt: at } });
  if (cancelled.count === 1) {
    await writeAuditEvent(db, { userId, exportId, keyId, eventType: 'CANCELLED', actor: 'system', metadata: { reason: 'initial_alert_failed' } }, at);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Claim (T >= 24h)
// ---------------------------------------------------------------------------------------------------------------

type ExportRow = NonNullable<Awaited<ReturnType<typeof loadExport>>>;

async function loadExport(db: PrismaClient, userId: string, keyId: string, exportId: string) {
  return db.keyExportRequest.findFirst({ where: { id: exportId, userId, keyId } });
}

function terminalError(status: string): ExportError | null {
  if (status === 'COMPLETED') return err(410, 'export_already_completed', 'This export was already claimed.');
  if (status === 'CANCELLED') return err(410, 'export_cancelled', 'This export was cancelled.');
  if (status === 'EXPIRED') return err(410, 'export_expired', 'This export expired.');
  return null;
}

async function expireIfDue(db: PrismaClient, row: ExportRow, now: Date): Promise<ExportError | null> {
  if (now.getTime() < row.claimExpiresAt.getTime()) return null;
  try {
    const expired = await db.keyExportRequest.updateMany({
      where: { id: row.id, status: { in: ['PENDING_TIMELOCK', 'READY_TO_CLAIM'] } },
      data: { status: 'EXPIRED', expiredAt: now },
    });
    if (expired.count === 1) {
      await db.keyExportCancelToken.updateMany({ where: { exportId: row.id, consumedAt: null }, data: { consumedAt: now } });
      await writeAuditEvent(db, { userId: row.userId, exportId: row.id, keyId: row.keyId, eventType: 'EXPIRED', actor: 'user_session' }, now);
      log('info', 'key_export_expired');
    }
  } catch {
    // The database clock disagrees (not yet past claimExpiresAt there): still refuse the claim.
  }
  return err(410, 'export_expired', 'This export expired.');
}

/** Checks that apply before any factor is spent. */
function claimWindowError(row: ExportRow, now: Date): ExportError | null {
  const terminal = terminalError(row.status);
  if (terminal) return terminal;
  const opensAt = exportUnlocksAt(row);
  if (row.status === 'NOTIFYING' || !opensAt || now.getTime() < opensAt.getTime()) {
    return err(403, 'key_export_timelock_not_elapsed', 'The 24-hour waiting period has not ended.');
  }
  return null;
}

export type ClaimCtx = RequestCtx & { keyId: string; exportId: string };

type ClaimPrelude = { error: ExportError } | { now: Date; recipient: Uint8Array; user: UserRow; row: ExportRow };

async function claimPrelude(deps: KeyExportDeps, ctx: ClaimCtx, ephemeralPublicKey: unknown): Promise<ClaimPrelude> {
  const now = nowOf(deps);
  const recipient = parseUncompressedP256PublicKey(ephemeralPublicKey);
  if (!recipient) return { error: err(400, 'invalid_ephemeral_public_key', 'ephemeralPublicKey must be a 65-byte uncompressed P-256 point in base64url.') } as const;
  const user = await loadUser(deps.db, ctx.userId);
  const blocked = userBlocked(user);
  if (blocked) return { error: blocked } as const;
  const row = await loadExport(deps.db, ctx.userId, ctx.keyId, ctx.exportId);
  if (!row) return { error: err(404, 'export_not_found', 'Export not found.') } as const;
  const terminal = terminalError(row.status);
  if (terminal) return { error: terminal } as const;
  const expired = await expireIfDue(deps.db, row, now);
  if (expired) return { error: expired } as const;
  const window = claimWindowError(row, now);
  if (window) return { error: window } as const;
  return { now, recipient, user: user!, row } as const;
}

export async function claimPasskeyOptions(deps: KeyExportDeps, ctx: ClaimCtx, ephemeralPublicKey: unknown) {
  const prelude = await claimPrelude(deps, ctx, ephemeralPublicKey);
  if ('error' in prelude) return prelude.error;
  const { row, recipient, now } = prelude;
  const offer = await createExportPasskeyChallenge(
    deps.db as unknown as ExportDatabase, { userId: ctx.userId, sessionId: ctx.sessionId },
    claimBinding(row.id, row.keyId, row.keyAddress, recipient), new Date(row.requestedAt.getTime() - FACTOR_MATURITY_MS), deps.rp, now,
  );
  if (!offer) return err(403, 'passkey_required', 'No passkey that was set up before this export started can claim it.');
  return offer;
}

export async function claimEmailCode(deps: KeyExportDeps, ctx: ClaimCtx) {
  const now = nowOf(deps);
  const user = await loadUser(deps.db, ctx.userId);
  const blocked = userBlocked(user);
  if (blocked) return blocked;
  const row = await loadExport(deps.db, ctx.userId, ctx.keyId, ctx.exportId);
  if (!row) return err(404, 'export_not_found', 'Export not found.');
  const window = claimWindowError(row, now) ?? (now >= row.claimExpiresAt ? err(410, 'export_expired', 'This export expired.') : null);
  if (window) return window;
  const inventory = await factorInventory(deps.db as unknown as ExportDatabase, user!, now);
  if (!inventory.emailDeliverable) return err(403, 'email_undeliverable_for_export', 'Your email address cannot receive export codes.');
  const sent = await sendExportEmailCode(deps.db as unknown as ExportDatabase, deps.mailer, {
    purpose: 'key_export_claim', userId: ctx.userId, sessionId: ctx.sessionId, bindingId: row.id, email: user!.email, keyAddress: row.keyAddress,
  }, now);
  if ('code' in sent) return fromRefusal(sent);
  return { status: sent.status, expiresInSeconds: 300 };
}

export type ClaimBody = TwoFactorProof & { ephemeralPublicKey?: unknown; includeQuote?: unknown };

/** Verifies the TEE receipt against the row and the key. False means the row was changed outside the API. */
async function receiptValid(deps: KeyExportDeps, row: ExportRow, key: { id: string; address: string }): Promise<boolean> {
  if (!row.timelockReceiptPayload || !row.timelockReceiptMac || !row.initialAlertSentAt || !row.initialAlertMessageId) return false;
  const macKey = await receiptKey(deps.tee);
  let macOk: boolean;
  try {
    macOk = verifyTimelockReceiptMac(macKey, row.timelockReceiptPayload, row.timelockReceiptMac);
  } finally {
    macKey.fill(0);
  }
  if (!macOk) return false;
  let receipt: TimelockReceipt;
  try {
    receipt = JSON.parse(row.timelockReceiptPayload) as TimelockReceipt;
  } catch {
    return false;
  }
  return receipt.v === 1 && receipt.exportId === row.id && receipt.userId === row.userId && receipt.keyId === key.id
    && receipt.keyId === row.keyId && receipt.assetType === 'ETHEREUM'
    && receipt.keyAddress === key.address && receipt.keyAddress === row.keyAddress
    && receipt.requestedAt === row.requestedAt.toISOString()
    && receipt.initialAlertSentAt === row.initialAlertSentAt.toISOString()
    && receipt.initialAlertMessageId === row.initialAlertMessageId
    && receipt.unlockAt === row.unlockAt.toISOString() && receipt.claimExpiresAt === row.claimExpiresAt.toISOString()
    && Date.parse(receipt.unlockAt) - Date.parse(receipt.requestedAt) >= EXPORT_TIMELOCK_MS
    && Date.parse(receipt.claimExpiresAt) - Date.parse(receipt.unlockAt) === CLAIM_WINDOW_MS
    && receipt.requestFactors?.[0] === row.requestFactor1 && receipt.requestFactors?.[1] === row.requestFactor2;
}

export type ClaimResult = { export: { id: string; status: 'COMPLETED'; claimedAt: string }; envelope: EthereumExportEnvelope; quote?: TeeQuote };

export async function claimExport(deps: KeyExportDeps, ctx: ClaimCtx, body: ClaimBody): Promise<ClaimResult | ExportError> {
  const db = deps.db;
  const prelude = await claimPrelude(deps, ctx, body.ephemeralPublicKey);
  if ('error' in prelude) return prelude.error;
  const { now, recipient, user, row } = prelude;

  // Fresh 2FA, independent of the request's, with factors mature before the request and no passkey downgrade.
  const gate = await checkExportTwoFactor(db as unknown as ExportDatabase, deps.tee, deps.rp, {
    phase: 'claim', user, sessionId: ctx.sessionId, binding: claimBinding(row.id, row.keyId, row.keyAddress, recipient),
    codeBindingId: row.id, maturityCutoff: new Date(row.requestedAt.getTime() - FACTOR_MATURITY_MS),
    requirePasskey: row.requestFactor1.startsWith('passkey:'), exportId: row.id, keyId: row.keyId, proof: body,
  }, now);
  if (!gate.ok) {
    if (gate.refusal.code === 'export_2fa_invalid' || gate.refusal.code === 'export_2fa_locked') {
      await db.keyExportRequest.update({ where: { id: row.id }, data: {
        failed2faCount: { increment: 1 }, failed2faWindowStart: row.failed2faWindowStart ?? now,
      } }).catch(() => undefined);
    }
    log('info', 'key_export_2fa_failed', 'key_export_2fa_invalid');
    return fromRefusal(gate.refusal);
  }

  // Same-boot monotonic guard.
  const mono = monotonic.get(row.id);
  if (mono) {
    if (mono.cancelled || mono.completed) return err(410, 'export_not_active', 'This export is no longer active.');
    if (monoNow(deps) - mono.requestedMonoNs < BigInt(EXPORT_TIMELOCK_MS) * NS_PER_MS) {
      return err(403, 'key_export_timelock_not_elapsed', 'The 24-hour waiting period has not ended.');
    }
  }

  const recipientHash = createHash('sha256').update(recipient).digest('hex');
  const includeQuote = body.includeQuote === true;
  let result: ClaimResult;
  try {
    result = await db.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "user" WHERE id = ${ctx.userId} FOR UPDATE`;
      await tx.$queryRaw`SELECT id FROM "session" WHERE id = ${ctx.sessionId} FOR UPDATE`;
      await tx.$queryRaw`SELECT id FROM "key_export_request" WHERE id = ${row.id} FOR UPDATE`;
      const locked = await tx.user.findUnique({ where: { id: ctx.userId }, select: { lockedAt: true } });
      if (!locked || locked.lockedAt) throw new ClaimAbort(err(403, 'account_locked', 'This account is locked.'));
      const current = await tx.keyExportRequest.findUnique({ where: { id: row.id } });
      if (!current) throw new ClaimAbort(err(404, 'export_not_found', 'Export not found.'));
      const windowError = claimWindowError(current, now)
        ?? (now.getTime() >= current.claimExpiresAt.getTime() ? err(410, 'export_expired', 'This export expired.') : null);
      if (windowError) throw new ClaimAbort(windowError);
      const key = await tx.ethereumKey.findFirst({
        where: { id: current.keyId, userId: ctx.userId, archivedAt: null, keyType: 'MANAGED' },
        select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
      });
      if (!key?.sealedBlob) throw new ClaimAbort(err(410, 'export_not_active', 'This key can no longer be exported.'));
      if (!await receiptValid(deps, current, key)) {
        log('error', 'key_export_receipt_tampered', 'timelock_integrity_failed');
        throw new ClaimAbort(err(403, 'timelock_integrity_failed', 'This export failed an integrity check and cannot be claimed.'));
      }
      // Unseal, check and wrap BEFORE the row becomes COMPLETED: a failure here leaves the export claimable.
      const claimedAt = now;
      const envelope = buildEthereumExportEnvelope({
        sealedBlob: key.sealedBlob, sealingKey: await deriveKeyForRecord(deps.tee, key), expectedAddress: key.address,
        exportId: current.id, userId: ctx.userId, keyId: key.id, exportedAt: claimedAt.toISOString(), recipientPublicKey: recipient,
      });
      const quote = includeQuote
        ? await deps.tee.getQuote(`openkey-key-export-v1\0${current.id}\0${createHash('sha256').update(envelope.ciphertext).digest('hex')}`)
        : undefined;
      await tx.keyExportRequest.update({
        where: { id: current.id },
        data: {
          status: 'COMPLETED', claimedAt, claimSessionId: ctx.sessionId, claimFactor1: gate.factor1, claimFactor2: gate.factor2,
          claimEphemeralPubHash: recipientHash,
        },
      });
      await tx.keyExportCancelToken.updateMany({ where: { exportId: current.id, consumedAt: null }, data: { consumedAt: claimedAt } });
      await tx.ethereumKey.update({ where: { id: key.id }, data: { lastExportedAt: claimedAt, exportCount: { increment: 1 } } });
      await tx.keyExportAuditEvent.create({ data: {
        id: `kea_${randomUUID()}`, occurredAt: claimedAt, userId: ctx.userId, exportId: current.id, keyId: key.id,
        eventType: 'CLAIMED', actor: 'user_session', metadata: { factor1: gate.factor1.split(':')[0]!, factor2: gate.factor2, quote: includeQuote },
      } });
      return { export: { id: current.id, status: 'COMPLETED' as const, claimedAt: claimedAt.toISOString() }, envelope, ...(quote ? { quote } : {}) };
    }, { timeout: 20_000 });
  } catch (error) {
    if (error instanceof ClaimAbort) return error.result;
    if (error instanceof KeyCustodyMismatchError) {
      log('error', 'key_export_claim_failed', 'key_custody_mismatch');
      return err(503, 'key_custody_mismatch', 'This key could not be verified. Contact support.');
    }
    const mapped = mapTriggerError(error);
    if (mapped) return mapped;
    log('error', 'key_export_claim_failed');
    return err(503, 'export_claim_failed', "The export couldn't be completed. It is still claimable; try again.");
  }
  const entry = monotonic.get(row.id);
  if (entry) entry.completed = true;
  log('info', 'key_export_claimed');
  // Completion alert after commit; the sweep retries when completionAlertSentAt stays empty.
  await sendCompletionAlert(deps, row.id).catch(() => undefined);
  return result;
}

class ClaimAbort extends Error {
  constructor(readonly result: ExportError) {
    super(result.code);
  }
}

export async function sendCompletionAlert(deps: KeyExportDeps, exportId: string) {
  const row = await deps.db.keyExportRequest.findUnique({ where: { id: exportId } });
  if (!row || row.status !== 'COMPLETED' || row.completionAlertSentAt) return;
  const user = await deps.db.user.findUnique({ where: { id: row.userId }, select: { email: true } });
  const key = await deps.db.ethereumKey.findFirst({ where: { id: row.keyId }, select: { label: true } });
  if (!user) return;
  await deps.mailer(completedMail(user.email, { exportId: row.id, keyId: row.keyId, keyLabel: key?.label ?? null, keyAddress: row.keyAddress }));
  await deps.db.keyExportRequest.updateMany({ where: { id: row.id, completionAlertSentAt: null }, data: { completionAlertSentAt: nowOf(deps) } });
}

// ---------------------------------------------------------------------------------------------------------------
// Cancel (no 2FA: asymmetric safety) and panic freeze
// ---------------------------------------------------------------------------------------------------------------

export type CancelAction = 'cancel' | 'cancel_and_sign_out_others' | 'cancel_and_lock_account';
export const parseCancelAction = (value: unknown, allowSignOut: boolean): CancelAction | null =>
  value === undefined || value === 'cancel' ? 'cancel'
    : value === 'cancel_and_lock_account' ? value
      : value === 'cancel_and_sign_out_others' && allowSignOut ? value : null;

const REASON_FOR: Record<'session' | 'token', Record<CancelAction, string>> = {
  session: { cancel: 'user_session', cancel_and_sign_out_others: 'panic_sign_out', cancel_and_lock_account: 'panic_lock' },
  token: { cancel: 'email_link', cancel_and_sign_out_others: 'panic_sign_out', cancel_and_lock_account: 'panic_lock' },
};

type CancelInput = {
  userId: string;
  exportId: string | null;
  action: CancelAction;
  source: 'session' | 'token';
  /** Session kept when signing out others. */
  keepSessionId?: string | null;
  tokenHash?: string;
};

/**
 * Cancels the account's active export (or the named one) and applies the panic action, in one transaction under
 * "user" -> "session" -> "key_export_request" locks. A lock with no active export still locks the account: a
 * victim who clicks Freeze always gets a frozen account.
 */
export async function cancelExport(deps: KeyExportDeps, input: CancelInput): Promise<{ cancelled: boolean; locked: boolean; exportId: string | null } | ExportError> {
  const db = deps.db;
  const now = nowOf(deps);
  const reason = REASON_FOR[input.source][input.action];
  const actor = input.source === 'session' ? 'user_session' : 'email_cancel_token';
  const outcome = await db.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM "user" WHERE id = ${input.userId} FOR UPDATE`;
    await tx.$queryRaw`SELECT id FROM "session" WHERE "userId" = ${input.userId} ORDER BY id FOR UPDATE`;
    const rows = await tx.$queryRaw<Array<{ id: string; keyId: string; keyAddress: string; status: string }>>`
      SELECT id, "keyId", "keyAddress", status FROM "key_export_request"
       WHERE "userId" = ${input.userId} AND status IN ('NOTIFYING', 'PENDING_TIMELOCK', 'READY_TO_CLAIM')
       FOR UPDATE`;
    const target = input.exportId ? rows.find((r) => r.id === input.exportId) : rows[0];
    if (input.exportId && !target && input.action === 'cancel') {
      const exists = await tx.keyExportRequest.findFirst({ where: { id: input.exportId, userId: input.userId }, select: { status: true } });
      return { error: exists ? err(410, 'export_not_active', 'This export is no longer active.') : err(404, 'export_not_found', 'Export not found.') };
    }
    if (input.tokenHash) {
      const spent = await tx.keyExportCancelToken.updateMany({
        where: { tokenHash: input.tokenHash, consumedAt: null, expiresAt: { gt: now } }, data: { consumedAt: now },
      });
      if (spent.count !== 1) return { error: err(410, 'token_invalid', 'This link is no longer valid.') };
    }
    if (target) {
      await tx.keyExportRequest.update({ where: { id: target.id }, data: { status: 'CANCELLED', cancelledAt: now, cancelledReason: reason } });
      await tx.keyExportCancelToken.updateMany({ where: { exportId: target.id, consumedAt: null }, data: { consumedAt: now } });
      await tx.keyExportAuditEvent.create({ data: {
        id: `kea_${randomUUID()}`, occurredAt: now, userId: input.userId, exportId: target.id, keyId: target.keyId,
        eventType: 'CANCELLED', actor, metadata: { reason, action: input.action },
      } });
    }
    if (input.action === 'cancel_and_lock_account') {
      await tx.user.update({ where: { id: input.userId }, data: { lockedAt: now } });
      await revokeUserAccess(tx as never, input.userId, 'export_panic_lock', now);
      await tx.nostrSigningGrant.updateMany({ where: { userId: input.userId, revokedAt: null }, data: { revokedAt: now } });
      await tx.keyExportAuditEvent.create({ data: {
        id: `kea_${randomUUID()}`, occurredAt: now, userId: input.userId, exportId: target?.id ?? null, keyId: target?.keyId ?? null,
        eventType: 'PANIC_LOCK', actor,
      } });
    } else if (input.action === 'cancel_and_sign_out_others') {
      await tx.$queryRaw`SELECT id FROM tinycloud_native_grant WHERE "userId" = ${input.userId} FOR UPDATE`;
      await tx.tinyCloudNativeGrant.updateMany({
        where: { userId: input.userId, status: { not: 'REVOKED' } },
        data: { status: 'REVOKED', revokedAt: now, revokedReason: 'export_panic_sign_out' },
      });
      await tx.oauthAccessToken.deleteMany({ where: { userId: input.userId } });
      await tx.oauthRefreshToken.deleteMany({ where: { userId: input.userId } });
      await tx.session.deleteMany({ where: { userId: input.userId, ...(input.keepSessionId ? { id: { not: input.keepSessionId } } : {}) } });
    }
    return { target: target ?? null };
  }, { timeout: 15_000 });
  if ('error' in outcome) return outcome.error as ExportError;
  const target = outcome.target;
  if (target) {
    const entry = monotonic.get(target.id);
    if (entry) entry.cancelled = true;
    log('info', 'key_export_cancelled');
  }
  if (input.action === 'cancel_and_lock_account') {
    log('warn', 'key_export_panic_locked');
    // After the commit: the sessions, OAuth tokens and grants are already gone in the database; this drops what
    // this process still holds for the account, then stops renewal leases on the node.
    try {
      deps.endTinyCloudSessions?.(input.userId);
    } catch {
      // Nothing cached to drop is the only expected failure; the lock itself has committed.
    }
    await deps.stopLeases?.(input.userId).catch(() => undefined);
  }
  if (target) {
    const user = await db.user.findUnique({ where: { id: input.userId }, select: { email: true } });
    const key = await db.ethereumKey.findFirst({ where: { id: target.keyId }, select: { label: true } });
    if (user) {
      await deps.mailer(cancelledMail(user.email, { exportId: target.id, keyId: target.keyId, keyLabel: key?.label ?? null, keyAddress: target.keyAddress },
        input.source === 'token' ? 'from the link in your email' : 'from your account')).catch(() => undefined);
    }
  }
  return { cancelled: target !== null, locked: input.action === 'cancel_and_lock_account', exportId: target?.id ?? null };
}

/** Uniform answer for anything but a live token: no account, address or email is revealed. */
export const INVALID_TOKEN = { valid: false } as const;

export async function inspectCancelToken(deps: KeyExportDeps, token: unknown) {
  if (typeof token !== 'string' || !CANCEL_TOKEN_SHAPE.test(token)) return null;
  const now = nowOf(deps);
  const row = await deps.db.keyExportCancelToken.findUnique({
    where: { tokenHash: cancelTokenHash(token) }, include: { exportRequest: { select: { status: true, keyAddress: true, unlockAt: true, initialAlertSentAt: true } } },
  });
  if (!row || row.consumedAt || row.expiresAt <= now) return null;
  const active = (ACTIVE_EXPORT_STATUSES as readonly string[]).includes(row.exportRequest.status);
  return {
    valid: true as const,
    status: row.exportRequest.status,
    active,
    maskedAddress: maskAddress(row.exportRequest.keyAddress),
    unlockAt: (exportUnlocksAt(row.exportRequest) ?? row.exportRequest.unlockAt).toISOString(),
  };
}

export async function cancelByToken(deps: KeyExportDeps, token: unknown, action: CancelAction) {
  if (typeof token !== 'string' || !CANCEL_TOKEN_SHAPE.test(token)) return null;
  const tokenHash = cancelTokenHash(token);
  const row = await deps.db.keyExportCancelToken.findUnique({ where: { tokenHash }, select: { userId: true, exportId: true, consumedAt: true, expiresAt: true } });
  if (!row || row.consumedAt || row.expiresAt <= nowOf(deps)) return null;
  const result = await cancelExport(deps, { userId: row.userId, exportId: row.exportId, action, source: 'token', tokenHash });
  if ('status' in result && 'code' in result) return result.code === 'token_invalid' ? null : result;
  return result;
}
