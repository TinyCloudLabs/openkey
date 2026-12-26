// Biometric template retention sweep. Details: TC-4609.
//
// Every account with rows in `biometric_consent_record` is replayed on each pass. Its latest enrollment (the latest
// `release_granted` not followed by a `template_purged`) is due for purge at the earliest of four deadlines:
//
//   1. withdrawal_or_deletion   a `consent_withdrawn` after the release: due at once.
//   2. purpose_ended            the release's `expiresAt` (or, for a release made for an app or peer with no expiry
//                               of its own, the end of its last delegation) + 30 days.
//   3. inactivity_cap           last use + the configured inactivity period (default 365 days, never above 730).
//   4. annual_necessity_review  365 days without use or re-confirmation sends a review notice; the template is
//                               purged 45 days after that notice unless it is used again before then.
//
// Each account runs in two phases, so no row lock is ever held across a network call:
//   Phase 1 (no lock): read the ledger and markers, compute the schedule, then do the network work: send a due
//     review notice, or revoke the enrollment's live delegations and ask the node to erase the template.
//   Phase 2 (short transaction, "user" row lock, 3-second lock timeout): re-read the ledger, confirm the same
//     enrollment is still pending and no new live delegation appeared meanwhile, then append the rows
//     (`delegation_revoked` for each revoked delegation, then `template_purged`) or the review marker.
// The template's own key is destroyed and the template erased from the owner's `:biometrics` space with their managed
// key (no node call when the ledger shows none was stored); with no revocation endpoint configured, the appended
// `delegation_revoked` rows are the revocation. Every dependency fails closed: no notifier, a failed or unconfirmed
// erasure, or any unconfirmed answer leaves the ledger untouched, and the next pass retries.
//
// Account deletion calls `purgeBiometricsForAccountDeletion` before its own transaction; an account with no
// pending enrollment returns at once without any network call.
//
// The sweep runs whether or not BIOMETRICS_ENABLED is set: records already written still expire on schedule.
// Logs carry counts only. Kill switch: OPENKEY_BIOMETRIC_RETENTION_SWEEP=off, read before each account.
import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { logError, logMetric, withScheduledLogContext } from '../log';
import {
  appendBiometricEvent,
  biometricAuditLog,
  type BiometricConsentRecordRow,
  type BiometricStorageOutcome,
} from './biometrics-consent';
import { BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH, BIOMETRICS_VOICEPRINT_TEMPLATE_PATH } from './biometrics-consent-link';
import {
  BiometricTemplateEraseError,
  clearBiometricEnrollmentMetadata,
  nodeTemplateEraser,
  templateWriteRunning,
} from './biometrics-template-erasure';
import { isOwnNodeUnreachable, type BiometricsTemplateStore } from './biometrics-space-writer';
import { withSweepLease, type SweepLeaseOptions } from './sweep-lease';

export const DAY_MS = 86_400_000;
/** Purge 30 days after the stated purpose (the release's expiry) ends. */
export const POST_PURPOSE_GRACE_MS = 30 * DAY_MS;
/** Purge after 12 months without use, unless configured otherwise. */
export const DEFAULT_INACTIVITY_RETENTION_MS = 365 * DAY_MS;
/** The configured inactivity period is never longer than 24 months. */
export const MAX_INACTIVITY_RETENTION_MS = 2 * 365 * DAY_MS;
/** A template unused (and not re-confirmed) this long gets a necessity review notice. */
export const ANNUAL_REVIEW_INTERVAL_MS = 365 * DAY_MS;
/** Purge this long after a necessity review notice, unless the template is used again first. */
export const ANNUAL_REVIEW_GRACE_MS = 45 * DAY_MS;

export const DEFAULT_SWEEP_INTERVAL_MS = 15 * 60_000;
/** Lets the database and node connections settle after boot before the first pass. */
export const FIRST_PASS_DELAY_MS = 45_000;
/** Accounts handled at once in a pass, so one unreachable node does not hold up every other account. */
export const DEFAULT_SWEEP_CONCURRENCY = 4;

export const RETENTION_SWEEPER_SIGNATURE_METHOD = 'openkey_retention_sweeper';
export const BIOMETRIC_SPACE = 'biometrics' as const;
export const ANNUAL_REVIEW_IDENTIFIER_PREFIX = 'biometric:annual-review:';
export const ACTIVITY_IDENTIFIER_PREFIX = 'biometric:activity:';
/** How long a notice or activity marker is kept after it stops mattering. */
const MARKER_RETENTION_MS = 2 * 365 * DAY_MS;
/** The commit transaction only reads and appends rows; it never waits on the network. */
const COMMIT_TRANSACTION_TIMEOUT_MS = 15_000;
const HTTP_TIMEOUT_MS = 30_000;

export type BiometricPurgeTrigger = 'withdrawal_or_deletion' | 'purpose_ended' | 'inactivity_cap' | 'annual_necessity_review';

export type BiometricRetentionErrorCode =
  | 'biometric_purge_unconfigured'
  | 'biometric_purge_failed'
  | 'biometric_purge_residual'
  | 'biometric_purge_unconfirmed'
  | 'biometric_purge_superseded'
  | 'biometric_delegation_revoke_failed'
  | 'biometric_review_notice_failed'
  | 'biometric_retention_failed';

/** Why a `biometric_purge_failed` failed, where that is known: the owner's own node, which holds the template, gave no answer. */
export type BiometricPurgeFailureReason = 'own_node_unreachable';

export class BiometricRetentionError extends Error {
  /** `reason` is for the code that runs the deletion; it is not in any HTTP answer. */
  constructor(readonly code: BiometricRetentionErrorCode, readonly reason?: BiometricPurgeFailureReason) {
    super(code);
    this.name = 'BiometricRetentionError';
  }
}

export type PurgeNodeTemplate = (params: {
  userId: string;
  ownerDid?: string | null;
  space: typeof BIOMETRIC_SPACE;
  paths: string[];
  reason: BiometricPurgeTrigger;
  /** Whether the ledger shows a template stored since the last purge; when false there is nothing to erase. */
  templateStored?: boolean;
  /** The template's ledger host (null: TinyCloud's configured node). Always named by the caller. */
  storageHost: string | null;
}) => Promise<{ deletedPaths: string[]; remainingTombstones: number; outcome?: 'deleted' | 'absent' }>;

export type RevokeActiveDelegations = (params: { userId: string; delegationCids: string[]; reason: string }) => Promise<void>;
export type NotifyAnnualReview = (params: { userId: string; releaseId: string; purgeDeadline: Date }) => Promise<void>;

type Env = Record<string, string | undefined>;

export interface BiometricRetentionDeps {
  now?: () => Date;
  /** Configuration source for the default clients and the kill switch. Defaults to `process.env`. */
  env?: Env;
  /** Clamped to (0, MAX_INACTIVITY_RETENTION_MS]; see `resolveInactivityRetentionMs`. */
  inactivityRetentionMs?: number;
  getLastUsedAt?: (userId: string, releaseId: string) => Promise<Date | null>;
  getAnnualReviewNoticedAt?: (userId: string, releaseId: string) => Promise<Date | null>;
  recordAnnualReviewNotice?: (userId: string, releaseId: string, noticedAt: Date) => Promise<void>;
  /** Must throw when the notice was not delivered. Defaults to BIOMETRIC_ANNUAL_REVIEW_WEBHOOK_URL, else a refusal. */
  notifyAnnualReview?: NotifyAnnualReview;
  /**
   * Must throw when the revocation is not confirmed: the purge then does not proceed. Defaults to
   * TINYCLOUD_BIOMETRIC_REVOKE_URL when set; otherwise the ledger rows are the revocation (OpenKey honours a
   * biometric delegation only through its own match route, which reads the ledger).
   */
  revokeActiveDelegations?: RevokeActiveDelegations;
  /**
   * Defaults to destroying the template's key and deleting the template from the owner's space with their managed
   * key; nothing is called when no template was stored. With TINYCLOUD_BIOMETRIC_PURGE_URL set, the HTTP client
   * erases first.
   */
  purgeNodeTemplate?: PurgeNodeTemplate;
  resolveOwnerDid?: (userId: string) => Promise<string | null>;
  /** Template paths inside the `biometrics` space for an enrollment. Defaults to `defaultTemplatePaths`. */
  templatePaths?: (release: BiometricConsentRecordRow) => string[];
  /** Accounts handled at once in a pass. Defaults to DEFAULT_SWEEP_CONCURRENCY. */
  concurrency?: number;
}

export interface BiometricRetentionAction {
  userId: string;
  trigger: BiometricPurgeTrigger;
  deletedPaths?: string[];
  delegationCidsRevoked: string[];
  errorCode?: BiometricRetentionErrorCode;
  reason?: BiometricPurgeFailureReason;
}

export interface BiometricRetentionSweepReport {
  usersScanned: number;
  reviewNoticesSent: number;
  purgesSucceeded: number;
  purgesFailed: number;
  skippedAlreadyPurged: number;
  actions: BiometricRetentionAction[];
}

export type BiometricRetentionDatabase = Pick<PrismaClient, 'biometricConsentRecord' | 'verification' | '$transaction' | '$queryRaw'>;
type Transaction = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];

// ---------------------------------------------------------------------------------------------------------------
// Pure schedule
// ---------------------------------------------------------------------------------------------------------------

/** The inactivity period to apply: the configured value within [1 ms, 730 days], else the 365-day default. */
export function resolveInactivityRetentionMs(configuredMs?: number | null): number {
  if (configuredMs === undefined || configuredMs === null || !Number.isFinite(configuredMs) || Math.floor(configuredMs) <= 0) {
    return DEFAULT_INACTIVITY_RETENTION_MS;
  }
  return Math.min(Math.floor(configuredMs), MAX_INACTIVITY_RETENTION_MS);
}

export type BiometricEnrollment = {
  release: BiometricConsentRecordRow;
  withdrawal: BiometricConsentRecordRow | null;
  /** Delegations granted since the last `template_purged` that have no matching `delegation_revoked`. */
  openDelegations: BiometricConsentRecordRow[];
  /** Every delegation granted since the last `template_purged`. */
  delegations: BiometricConsentRecordRow[];
  revokedAt: Map<string, Date>;
  /** A `template_stored` since the last `template_purged`: there is a template on the node to erase. */
  templateStored: boolean;
  /** The latest such `template_stored` row: a newer one means a template was written after this was read. */
  templateStoredId: string | null;
  /** Whether that row's write may still be running. */
  templateWriting: boolean;
  /** That row's ledger host: the node the template is on (null: TinyCloud's configured node). */
  templateHost: string | null;
};

/**
 * Replays the ledger (oldest first) and returns the enrollment still holding a template, or null when the latest
 * enrollment has been purged (or none was ever made). An enrollment runs from the first release after the last
 * `template_purged`; its latest release is the one the schedule follows, and its delegations are every delegation
 * granted since that purge (a later release does not end an earlier delegation).
 */
export function pendingEnrollment(records: readonly BiometricConsentRecordRow[], now = new Date()): BiometricEnrollment | null {
  let release: BiometricConsentRecordRow | null = null;
  let withdrawal: BiometricConsentRecordRow | null = null;
  let delegations: BiometricConsentRecordRow[] = [];
  let revokedAt = new Map<string, Date>();
  let templateStored = false;
  let templateStoredId: string | null = null;
  let templateHost: string | null = null;
  for (const record of records) {
    switch (record.eventType) {
      case 'template_stored':
        templateStored = true;
        templateStoredId = record.id;
        templateHost = record.storageHost ?? null;
        break;
      case 'template_store_failed':
        // The write did not complete and its template was erased: none is stored. The release stays.
        templateStored = false;
        templateStoredId = null;
        templateHost = null;
        break;
      case 'release_granted':
        release = record;
        withdrawal = null;
        break;
      case 'consent_withdrawn':
        if (release && !withdrawal) withdrawal = record;
        break;
      case 'delegation_granted':
        if (release) delegations.push(record);
        break;
      case 'delegation_revoked':
        if (record.delegationCid) revokedAt.set(record.delegationCid, record.createdAt);
        break;
      case 'template_purged':
        release = null;
        withdrawal = null;
        delegations = [];
        revokedAt = new Map();
        templateStored = false;
        templateStoredId = null;
        templateHost = null;
        break;
    }
  }
  if (!release) return null;
  const openDelegations = delegations.filter((d) => d.delegationCid && !revokedAt.has(d.delegationCid));
  return {
    release, withdrawal, delegations, openDelegations, revokedAt,
    templateStored, templateStoredId, templateHost, templateWriting: templateWriteRunning(records, now),
  };
}

/**
 * The open delegations that still need a remote revocation: those not yet past their own `expiresAt`. A delegation
 * that has expired ended on its own, so it is neither sent to the node nor recorded as revoked.
 */
export function liveDelegations(enrollment: BiometricEnrollment, now: Date): BiometricConsentRecordRow[] {
  return enrollment.openDelegations.filter((d) => !(d.expiresAt && d.expiresAt.getTime() <= now.getTime()));
}

/** Whether the account has ledger rows but its latest enrollment is already purged. */
export function alreadyPurged(records: readonly BiometricConsentRecordRow[]): boolean {
  return records.some((r) => r.eventType === 'template_purged') && pendingEnrollment(records) === null;
}

/**
 * When the stated purpose ended: the release's own expiry; for a release made for an app or peer with no expiry
 * of its own, the end of its last delegation once every delegation has ended (expired or revoked). Null while
 * the purpose is open-ended.
 */
export function purposeEndedAt(enrollment: BiometricEnrollment): Date | null {
  const { release, delegations, revokedAt } = enrollment;
  if (release.expiresAt) return release.expiresAt;
  if (release.purpose === 'voiceprint_self' || delegations.length === 0) return null;
  let end = 0;
  for (const delegation of delegations) {
    const revoked = delegation.delegationCid ? revokedAt.get(delegation.delegationCid) : undefined;
    const ends = [revoked?.getTime(), delegation.expiresAt?.getTime()].filter((t): t is number => t !== undefined);
    if (ends.length === 0) return null;
    end = Math.max(end, Math.min(...ends));
  }
  return new Date(end);
}

export type RetentionSchedule = {
  trigger: BiometricPurgeTrigger;
  dueAt: Date;
  /** Every applicable deadline, for diagnostics and tests. */
  deadlines: Partial<Record<BiometricPurgeTrigger, Date>>;
  /** Set when the necessity review threshold has passed and no current notice exists. */
  reviewNoticeDue: boolean;
  lastUsedAt: Date;
};

/**
 * The earliest deadline for an enrollment. `reviewNoticedAt` counts only when it is at or after `lastUsedAt`:
 * a use after the notice answers it, and the 365-day clock restarts from that use.
 */
export function computeRetentionSchedule(input: {
  enrollment: BiometricEnrollment;
  now: Date;
  lastUsedAt: Date | null;
  reviewNoticedAt: Date | null;
  inactivityRetentionMs?: number;
}): RetentionSchedule {
  const { enrollment, now } = input;
  const releaseAt = enrollment.release.createdAt.getTime();
  const latestDelegationAt = Math.max(0, ...enrollment.delegations.map((d) => d.createdAt.getTime()));
  const lastUsed = new Date(Math.max(releaseAt, latestDelegationAt, input.lastUsedAt?.getTime() ?? 0));
  const deadlines: Partial<Record<BiometricPurgeTrigger, Date>> = {};

  if (enrollment.withdrawal) deadlines.withdrawal_or_deletion = enrollment.withdrawal.createdAt;
  const purposeEnd = purposeEndedAt(enrollment);
  if (purposeEnd) deadlines.purpose_ended = new Date(purposeEnd.getTime() + POST_PURPOSE_GRACE_MS);
  deadlines.inactivity_cap = new Date(lastUsed.getTime() + resolveInactivityRetentionMs(input.inactivityRetentionMs));

  const notice = currentNotice(input.reviewNoticedAt, lastUsed);
  if (notice) deadlines.annual_necessity_review = new Date(notice.getTime() + ANNUAL_REVIEW_GRACE_MS);

  // Fixed order breaks ties, so equal deadlines always report the same trigger.
  const order: BiometricPurgeTrigger[] = ['withdrawal_or_deletion', 'purpose_ended', 'inactivity_cap', 'annual_necessity_review'];
  let trigger: BiometricPurgeTrigger = 'inactivity_cap';
  for (const candidate of order) {
    const at = deadlines[candidate];
    if (at && at.getTime() < deadlines[trigger]!.getTime()) trigger = candidate;
  }
  const dueAt = deadlines[trigger]!;
  const reviewNoticeDue = !notice && dueAt.getTime() > now.getTime()
    && now.getTime() >= lastUsed.getTime() + ANNUAL_REVIEW_INTERVAL_MS;
  return { trigger, dueAt, deadlines, reviewNoticeDue, lastUsedAt: lastUsed };
}

function currentNotice(reviewNoticedAt: Date | null, lastUsed: Date): Date | null {
  return reviewNoticedAt && reviewNoticedAt.getTime() >= lastUsed.getTime() ? reviewNoticedAt : null;
}

// ---------------------------------------------------------------------------------------------------------------
// Markers in `verification` (no schema of their own)
// ---------------------------------------------------------------------------------------------------------------

type VerificationDatabase = Pick<PrismaClient, 'verification'>;

export const annualReviewIdentifier = (userId: string, releaseId: string) => `${ANNUAL_REVIEW_IDENTIFIER_PREFIX}${userId}:${releaseId}`;
export const activityIdentifier = (userId: string, releaseId: string) => `${ACTIVITY_IDENTIFIER_PREFIX}${userId}:${releaseId}`;

async function readMarker(db: VerificationDatabase, identifier: string): Promise<Date | null> {
  const row = await db.verification.findFirst({ where: { identifier }, orderBy: { createdAt: 'desc' }, select: { value: true } });
  if (!row) return null;
  const at = new Date(row.value);
  return Number.isNaN(at.getTime()) ? null : at;
}

async function writeMarker(db: VerificationDatabase, userId: string, identifier: string, at: Date): Promise<void> {
  const expiresAt = new Date(at.getTime() + MARKER_RETENTION_MS);
  const existing = await db.verification.findFirst({ where: { identifier }, select: { id: true } });
  if (existing) {
    await db.verification.update({ where: { id: existing.id }, data: { value: at.toISOString(), expiresAt } });
  } else {
    await db.verification.create({ data: { id: randomUUID(), identifier, value: at.toISOString(), expiresAt, userId } });
  }
}

/** Records a use (or explicit re-confirmation) of an enrollment's template; restarts inactivity and review clocks. */
export async function recordBiometricTemplateUse(db: VerificationDatabase, userId: string, releaseId: string, at = new Date()) {
  await writeMarker(db, userId, activityIdentifier(userId, releaseId), at);
}

// ---------------------------------------------------------------------------------------------------------------
// Network clients (all fail closed)
// ---------------------------------------------------------------------------------------------------------------

function bearer(token: string | undefined, extra: Record<string, string> = {}): Record<string, string> {
  return { ...(token ? { authorization: `Bearer ${token}` } : {}), ...extra };
}

/** Each path segment encoded on its own, so `a/b` is requested as `/a/b`, not `/a%2Fb`. */
export function encodeObjectPath(path: string): string {
  return path.split('/').filter(Boolean).map(encodeURIComponent).join('/');
}

/**
 * The node erasure contract:
 *   POST {base}/purge  { userId, ownerDid, space, paths, reason }
 *                      -> 200 { deletedPaths: string[], remainingTombstones: 0 }, or 410 (nothing was stored).
 *                      Any other status, including 404 (which a misrouted proxy or missing endpoint also answers),
 *                      fails closed.
 *   HEAD {base}/objects/{space}/{path}  -> 404 or 410 once erased; anything else fails closed.
 * Residual tombstones, a stored path, or any other answer throw, so the ledger is not marked.
 */
export function createHttpBiometricPurgeClient(options: {
  baseUrl: string;
  token?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}): PurgeNodeTemplate {
  const base = options.baseUrl.replace(/\/+$/, '');
  const doFetch = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? HTTP_TIMEOUT_MS;
  return async ({ userId, ownerDid, space, paths, reason }) => {
    let response: Response;
    try {
      response = await doFetch(`${base}/purge`, {
        method: 'POST',
        headers: bearer(options.token, { 'content-type': 'application/json' }),
        body: JSON.stringify({ userId, ownerDid: ownerDid ?? null, space, paths, reason }),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw new BiometricRetentionError('biometric_purge_failed');
    }
    let deletedPaths: string[] = [];
    if (response.status === 410) {
      await response.body?.cancel();
    } else if (response.status === 200) {
      const body = await response.json().catch(() => null) as { deletedPaths?: unknown; remainingTombstones?: unknown } | null;
      if (!body || typeof body !== 'object' || typeof body.remainingTombstones !== 'number' || !Array.isArray(body.deletedPaths)
        || !body.deletedPaths.every((p) => typeof p === 'string')) {
        throw new BiometricRetentionError('biometric_purge_unconfirmed');
      }
      if (body.remainingTombstones !== 0) throw new BiometricRetentionError('biometric_purge_residual');
      deletedPaths = body.deletedPaths as string[];
    } else {
      await response.body?.cancel();
      throw new BiometricRetentionError('biometric_purge_failed');
    }
    for (const path of paths) {
      let check: Response;
      try {
        check = await doFetch(`${base}/objects/${encodeURIComponent(space)}/${encodeObjectPath(path)}`, {
          method: 'HEAD',
          headers: bearer(options.token, ownerDid ? { 'x-owner-did': ownerDid } : {}),
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch {
        throw new BiometricRetentionError('biometric_purge_unconfirmed');
      }
      await check.body?.cancel();
      if (check.status === 404 || check.status === 410) continue;
      throw new BiometricRetentionError(check.ok ? 'biometric_purge_residual' : 'biometric_purge_unconfirmed');
    }
    return { deletedPaths, remainingTombstones: 0 };
  };
}

/**
 * Destroys the template's key and deletes the template from the owner's `:biometrics` space with their managed key; no
 * node call when the ledger shows no template stored. Throws unless the node confirms both.
 */
export function createNodeBiometricPurge(
  db: Pick<PrismaClient, 'ethereumKey'>,
  store?: () => BiometricsTemplateStore,
): PurgeNodeTemplate {
  const erase = nodeTemplateEraser(db, store);
  return async ({ userId, templateStored, storageHost }) => {
    let result: 'deleted' | 'absent';
    try {
      result = await erase({ userId, templateStored: templateStored !== false, storageHost });
    } catch (error) {
      const unreachable = error instanceof BiometricTemplateEraseError && isOwnNodeUnreachable(error.cause);
      throw new BiometricRetentionError('biometric_purge_failed', unreachable ? 'own_node_unreachable' : undefined);
    }
    return {
      deletedPaths: result === 'deleted' ? [BIOMETRICS_VOICEPRINT_TEMPLATE_PATH] : [],
      remainingTombstones: 0,
      outcome: result,
    };
  };
}

/** The configured node erasure endpoint, or a refusal (fail closed) when none is set. */
export function defaultPurgeNodeTemplate(env: Env = process.env): PurgeNodeTemplate {
  const baseUrl = env.TINYCLOUD_BIOMETRIC_PURGE_URL;
  if (!baseUrl) return async () => { throw new BiometricRetentionError('biometric_purge_unconfigured'); };
  return createHttpBiometricPurgeClient({ baseUrl, token: env.TINYCLOUD_BIOMETRIC_PURGE_TOKEN || undefined });
}

/**
 * The delegation revocation contract:
 *   POST {base}/revoke  { userId, delegationCids, reason } -> 200 { revoked: string[] } naming every requested CID.
 * Anything else fails closed with `biometric_delegation_revoke_failed`.
 */
export function createHttpDelegationRevokeClient(options: {
  baseUrl: string;
  token?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}): RevokeActiveDelegations {
  const base = options.baseUrl.replace(/\/+$/, '');
  const doFetch = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? HTTP_TIMEOUT_MS;
  return async ({ userId, delegationCids, reason }) => {
    const failed = () => new BiometricRetentionError('biometric_delegation_revoke_failed');
    let response: Response;
    try {
      response = await doFetch(`${base}/revoke`, {
        method: 'POST',
        headers: bearer(options.token, { 'content-type': 'application/json' }),
        body: JSON.stringify({ userId, delegationCids, reason }),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw failed();
    }
    if (response.status !== 200) {
      await response.body?.cancel();
      throw failed();
    }
    const body = await response.json().catch(() => null) as { revoked?: unknown } | null;
    if (!body || !Array.isArray(body.revoked)) throw failed();
    const revoked = new Set(body.revoked.filter((cid): cid is string => typeof cid === 'string'));
    if (!delegationCids.every((cid) => revoked.has(cid))) throw failed();
  };
}

/**
 * The configured revocation endpoint; with none set, the `delegation_revoked` rows the purge appends are the
 * revocation (OpenKey honours a biometric delegation only through its match route, which reads the ledger).
 */
export function defaultRevokeActiveDelegations(env: Env = process.env): RevokeActiveDelegations {
  const baseUrl = env.TINYCLOUD_BIOMETRIC_REVOKE_URL;
  if (!baseUrl) return async () => undefined;
  return createHttpDelegationRevokeClient({ baseUrl, token: env.TINYCLOUD_BIOMETRIC_REVOKE_TOKEN || undefined });
}

/**
 * The configured review notice webhook: POST { userId, releaseId, purgeDeadline } and a 2xx answer, or a refusal
 * (fail closed) when none is set. A notice that was not delivered never starts the 45-day clock.
 */
export function defaultNotifyAnnualReview(env: Env = process.env, fetchImpl: typeof fetch = fetch): NotifyAnnualReview {
  const url = env.BIOMETRIC_ANNUAL_REVIEW_WEBHOOK_URL;
  if (!url) return async () => { throw new BiometricRetentionError('biometric_review_notice_failed'); };
  const token = env.BIOMETRIC_ANNUAL_REVIEW_WEBHOOK_TOKEN || undefined;
  return async ({ userId, releaseId, purgeDeadline }) => {
    let response: Response;
    try {
      response = await fetchImpl(url, {
        method: 'POST',
        headers: bearer(token, { 'content-type': 'application/json' }),
        body: JSON.stringify({ userId, releaseId, purgeDeadline: purgeDeadline.toISOString() }),
        redirect: 'error',
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      });
    } catch {
      throw new BiometricRetentionError('biometric_review_notice_failed');
    }
    await response.body?.cancel();
    if (!response.ok) throw new BiometricRetentionError('biometric_review_notice_failed');
  };
}

/**
 * Template paths inside the `biometrics` space: BIOMETRIC_TEMPLATE_PATHS (comma-separated, `{type}` replaced by
 * the biometric type) when set, else the two paths a voiceprint can be at.
 */
export function defaultTemplatePaths(release: BiometricConsentRecordRow, env: Env = process.env): string[] {
  const configured = env.BIOMETRIC_TEMPLATE_PATHS?.split(',').map((p) => p.trim()).filter(Boolean);
  const paths = configured && configured.length > 0
    ? configured
    : [BIOMETRICS_VOICEPRINT_TEMPLATE_PATH, BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH];
  return paths.map((p) => p.replaceAll('{type}', release.biometricType));
}

function errorCodeOf(error: unknown, fallback: BiometricRetentionErrorCode): BiometricRetentionErrorCode {
  return error instanceof BiometricRetentionError ? error.code : fallback;
}

// ---------------------------------------------------------------------------------------------------------------
// Purge: network work outside any transaction, then a short commit under the "user" row lock
// ---------------------------------------------------------------------------------------------------------------

const SYSTEM_CONTEXT = { surface: 'system', requestOrigin: null };

/** Accounts with a sweep in progress in this process; a second pass skips them. */
const inFlight = new Set<string>();

async function lockUser(tx: Transaction, userId: string): Promise<boolean> {
  await tx.$executeRaw`SET LOCAL lock_timeout = '3s'`;
  const locked = await tx.$queryRaw<Array<{ id: string }>>`SELECT id FROM "user" WHERE id = ${userId} FOR UPDATE`;
  return locked.length > 0;
}

type PurgeResult =
  | { status: 'purged'; action: BiometricRetentionAction }
  | { status: 'already_purged' }
  | { status: 'gone' };

/**
 * Revokes the enrollment's live delegations and erases its template (network, no lock held), then appends
 * `delegation_revoked` for each revoked delegation and `template_purged` in one short transaction, which also deletes
 * the enrollment's leftover metadata rows. The commit is
 * refused (`biometric_purge_superseded`) when, meanwhile, a new release was granted or a new live delegation
 * landed: the next pass revokes and erases again for the current state. It is refused the same way, before anything is
 * revoked or erased, while a template write may be running (`templateWriteRunning`). Throws `BiometricRetentionError`.
 */
async function purgeEnrollment(
  db: BiometricRetentionDatabase,
  userId: string,
  enrollment: BiometricEnrollment,
  trigger: BiometricPurgeTrigger,
  now: Date,
  deps: BiometricRetentionDeps,
): Promise<PurgeResult> {
  const env = deps.env ?? process.env;
  const action: BiometricRetentionAction = { userId, trigger, delegationCidsRevoked: [] };
  if (enrollment.templateWriting) throw new FailedPurge({ ...action, errorCode: 'biometric_purge_superseded' });
  const live = liveDelegations(enrollment, now);
  const cids = live.map((d) => d.delegationCid!);
  if (cids.length > 0) {
    const revoke = deps.revokeActiveDelegations ?? defaultRevokeActiveDelegations(env);
    try {
      await revoke({ userId, delegationCids: cids, reason: trigger });
    } catch (error) {
      throw new FailedPurge({ ...action, errorCode: errorCodeOf(error, 'biometric_delegation_revoke_failed') });
    }
    action.delegationCidsRevoked = cids;
  }

  let deletedPaths: string[];
  // The node the template is on, and its answer, go on the `template_purged` row.
  const storageHost = enrollment.templateStored ? enrollment.templateHost : null;
  let storageOutcome: BiometricStorageOutcome = 'not_stored';
  try {
    // A template on the owner's own node is deleted there, with their key: the configured erasure endpoint only
    // reaches TinyCloud's node. That endpoint destroys no key, so the owner's own delete always runs too.
    const nodePurge = createNodeBiometricPurge(db as never);
    const purge = deps.purgeNodeTemplate
      ?? (env.TINYCLOUD_BIOMETRIC_PURGE_URL && storageHost === null
        ? async (params: Parameters<PurgeNodeTemplate>[0]) => {
          const erased = await defaultPurgeNodeTemplate(env)(params);
          await nodePurge(params);
          return erased;
        }
        : nodePurge);
    const ownerDid = deps.resolveOwnerDid ? await deps.resolveOwnerDid(userId) : null;
    const paths = deps.templatePaths ? deps.templatePaths(enrollment.release) : defaultTemplatePaths(enrollment.release, env);
    const result = await purge({
      userId, ownerDid, space: BIOMETRIC_SPACE, paths, reason: trigger, templateStored: enrollment.templateStored, storageHost,
    });
    if (result.remainingTombstones !== 0) throw new BiometricRetentionError('biometric_purge_residual');
    deletedPaths = result.deletedPaths;
    if (enrollment.templateStored) storageOutcome = result.outcome ?? (deletedPaths.length > 0 ? 'deleted' : 'absent');
  } catch (error) {
    const reason = error instanceof BiometricRetentionError ? error.reason : undefined;
    throw new FailedPurge({ ...action, errorCode: errorCodeOf(error, 'biometric_purge_failed'), ...(reason ? { reason } : {}) });
  }

  const committed = await db.$transaction(async (tx: Transaction): Promise<PurgeResult | 'superseded'> => {
    if (!await lockUser(tx, userId)) return { status: 'gone' };
    const current = pendingEnrollment(await biometricAuditLog(tx, userId));
    if (!current) return { status: 'already_purged' };
    if (current.release.id !== enrollment.release.id) return 'superseded';
    // A template written since this purge read the ledger was not erased by it: the next pass erases it.
    if (current.templateStoredId !== enrollment.templateStoredId) return 'superseded';
    const revoked = new Set(cids);
    const stillOpen = liveDelegations(current, now);
    if (stillOpen.some((d) => !revoked.has(d.delegationCid!))) return 'superseded';
    for (const delegation of stillOpen) {
      await appendBiometricEvent(tx, delegation, {
        eventType: 'delegation_revoked',
        signatureMethod: RETENTION_SWEEPER_SIGNATURE_METHOD,
        context: SYSTEM_CONTEXT,
        delegationCid: delegation.delegationCid,
      });
    }
    await appendBiometricEvent(tx, current.release, {
      eventType: 'template_purged',
      signatureMethod: RETENTION_SWEEPER_SIGNATURE_METHOD,
      context: SYSTEM_CONTEXT,
      storageHost,
      storageOutcome,
    });
    await clearBiometricEnrollmentMetadata(tx, userId);
    return { status: 'purged', action: { ...action, deletedPaths } };
  }, { timeout: COMMIT_TRANSACTION_TIMEOUT_MS, maxWait: COMMIT_TRANSACTION_TIMEOUT_MS });
  if (committed === 'superseded') throw new FailedPurge({ ...action, errorCode: 'biometric_purge_superseded' });
  return committed;
}

class FailedPurge extends BiometricRetentionError {
  constructor(readonly action: BiometricRetentionAction) {
    super(action.errorCode ?? 'biometric_purge_failed', action.reason);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// One pass
// ---------------------------------------------------------------------------------------------------------------

type UserOutcome =
  | { kind: 'none' }
  | { kind: 'already_purged' }
  | { kind: 'notice' }
  | { kind: 'purged'; action: BiometricRetentionAction }
  | { kind: 'failed'; action: BiometricRetentionAction };

async function sweepUser(db: BiometricRetentionDatabase, userId: string, deps: BiometricRetentionDeps): Promise<UserOutcome> {
  if (inFlight.has(userId)) return { kind: 'none' };
  inFlight.add(userId);
  try {
    return await sweepUserPhases(db, userId, deps);
  } finally {
    inFlight.delete(userId);
  }
}

async function sweepUserPhases(db: BiometricRetentionDatabase, userId: string, deps: BiometricRetentionDeps): Promise<UserOutcome> {
  const now = (deps.now ?? (() => new Date()))();
  const env = deps.env ?? process.env;

  // Phase 1: reads only, no lock.
  const records = await biometricAuditLog(db, userId);
  const enrollment = pendingEnrollment(records, now);
  if (!enrollment) return { kind: alreadyPurged(records) ? 'already_purged' : 'none' };
  const releaseId = enrollment.release.id;
  const lastUsedAt = deps.getLastUsedAt
    ? await deps.getLastUsedAt(userId, releaseId)
    : await readMarker(db, activityIdentifier(userId, releaseId));
  const reviewNoticedAt = deps.getAnnualReviewNoticedAt
    ? await deps.getAnnualReviewNoticedAt(userId, releaseId)
    : await readMarker(db, annualReviewIdentifier(userId, releaseId));
  const schedule = computeRetentionSchedule({
    enrollment, now, lastUsedAt, reviewNoticedAt, inactivityRetentionMs: deps.inactivityRetentionMs,
  });

  if (schedule.dueAt.getTime() > now.getTime()) {
    if (!schedule.reviewNoticeDue) return { kind: 'none' };
    const purgeDeadline = new Date(Math.min(now.getTime() + ANNUAL_REVIEW_GRACE_MS, schedule.dueAt.getTime()));
    const failedNotice: UserOutcome = {
      kind: 'failed',
      action: { userId, trigger: 'annual_necessity_review', delegationCidsRevoked: [], errorCode: 'biometric_review_notice_failed' },
    };
    // Notify first, outside any transaction: the 45-day clock only starts once the notice was delivered.
    try {
      await (deps.notifyAnnualReview ?? defaultNotifyAnnualReview(env))({ userId, releaseId, purgeDeadline });
    } catch {
      return failedNotice;
    }
    // Phase 2: record the marker unless the enrollment changed or another notice landed meanwhile.
    const recorded = await db.$transaction(async (tx: Transaction) => {
      if (!await lockUser(tx, userId)) return false;
      const current = pendingEnrollment(await biometricAuditLog(tx, userId));
      if (!current || current.release.id !== releaseId || current.withdrawal) return false;
      if (deps.recordAnnualReviewNotice) {
        await deps.recordAnnualReviewNotice(userId, releaseId, now);
        return true;
      }
      const identifier = annualReviewIdentifier(userId, releaseId);
      if (currentNotice(await readMarker(tx, identifier), schedule.lastUsedAt)) return true;
      await writeMarker(tx, userId, identifier, now);
      return true;
    }, { timeout: COMMIT_TRANSACTION_TIMEOUT_MS, maxWait: COMMIT_TRANSACTION_TIMEOUT_MS });
    return recorded ? { kind: 'notice' } : { kind: 'none' };
  }

  const result = await purgeEnrollment(db, userId, enrollment, schedule.trigger, now, deps);
  switch (result.status) {
    case 'purged': return { kind: 'purged', action: result.action };
    case 'already_purged': return { kind: 'already_purged' };
    case 'gone': return { kind: 'none' };
  }
}

/**
 * One pass over every account with biometric ledger rows, a few accounts at a time. Safe to run twice; a no-op
 * when there are none. The kill switch is read before each account, so turning it off stops a pass in progress.
 */
export async function runBiometricRetentionSweepOnce(
  db: BiometricRetentionDatabase,
  deps: BiometricRetentionDeps = {},
  leaseOptions?: SweepLeaseOptions,
): Promise<BiometricRetentionSweepReport> {
  const emptyReport: BiometricRetentionSweepReport = {
    usersScanned: 0, reviewNoticesSent: 0, purgesSucceeded: 0, purgesFailed: 0, skippedAlreadyPurged: 0, actions: [],
  };
  const leased = await withSweepLease(db, 'biometric_retention', async (lease) => {
    const env = deps.env ?? process.env;
    const report: BiometricRetentionSweepReport = {
      usersScanned: 0, reviewNoticesSent: 0, purgesSucceeded: 0, purgesFailed: 0, skippedAlreadyPurged: 0, actions: [],
    };
    const users = await db.biometricConsentRecord.findMany({ select: { userId: true }, distinct: ['userId'], orderBy: { userId: 'asc' } });
    report.usersScanned = users.length;
    const outcomes: Array<UserOutcome | undefined> = new Array(users.length);
    let next = 0;
    const worker = async () => {
      while (next < users.length) {
        if (!biometricRetentionSweepEnabled(env) || lease.lost) return;
        const index = next++;
        const userId = users[index]!.userId;
        try {
          outcomes[index] = await sweepUser(db, userId, deps);
        } catch (error) {
          const action: BiometricRetentionAction = error instanceof FailedPurge
            ? error.action
            : { userId, trigger: 'inactivity_cap', delegationCidsRevoked: [], errorCode: errorCodeOf(error, 'biometric_retention_failed') };
          outcomes[index] = { kind: 'failed', action };
        }
      }
    };
    const concurrency = Math.max(1, Math.floor(deps.concurrency ?? DEFAULT_SWEEP_CONCURRENCY));
    await Promise.all(Array.from({ length: Math.min(concurrency, users.length) }, worker));
    // Reported in account order, whatever order the workers finished in.
    for (const outcome of outcomes) {
      switch (outcome?.kind) {
        case 'already_purged': report.skippedAlreadyPurged += 1; break;
        case 'notice': report.reviewNoticesSent += 1; break;
        case 'purged': report.purgesSucceeded += 1; report.actions.push(outcome.action); break;
        case 'failed': report.purgesFailed += 1; report.actions.push(outcome.action); break;
      }
    }
    return report;
  }, leaseOptions);

  return leased.acquired ? leased.value : emptyReport;
}

// ---------------------------------------------------------------------------------------------------------------
// Account deletion
// ---------------------------------------------------------------------------------------------------------------

export type AccountDeletionPurge =
  | { status: 'none' }
  | { status: 'purged'; action: BiometricRetentionAction };

/**
 * Erases the account's pending biometric template before the account is deleted. An account with no pending
 * enrollment returns `none` at once, with no network call. Otherwise the live delegations are revoked, the node
 * erases the template, and `template_purged` is appended, all before the caller's deletion transaction; the caller
 * then checks `hasPendingBiometricEnrollment` under its own "user" row lock. Throws `BiometricRetentionError` on
 * any failure; nothing is appended then.
 */
export async function purgeBiometricsForAccountDeletion(
  db: BiometricRetentionDatabase,
  userId: string,
  deps: BiometricRetentionDeps = {},
): Promise<AccountDeletionPurge> {
  return await purgeBiometricsNow(db, userId, deps);
}

/**
 * Erases the account's pending template now rather than on the next sweep pass (account deletion, and right after
 * a withdrawal), with the sweep's own checks: `template_purged` is appended only once the node confirms erasure and
 * the enrollment has not changed meanwhile. Throws `BiometricRetentionError`; a failure is left to the sweep.
 */
export async function purgeBiometricsNow(
  db: BiometricRetentionDatabase,
  userId: string,
  deps: BiometricRetentionDeps = {},
): Promise<AccountDeletionPurge> {
  const now = (deps.now ?? (() => new Date()))();
  const enrollment = pendingEnrollment(await biometricAuditLog(db, userId), now);
  if (!enrollment) return { status: 'none' };
  // A sweep pass running for the same account at the same time is safe: whichever commit lands second finds the
  // enrollment already purged and appends nothing.
  const result = await purgeEnrollment(db, userId, enrollment, 'withdrawal_or_deletion', now, deps);
  return result.status === 'purged' ? result : { status: 'none' };
}

/** Whether the account still holds an unpurged biometric enrollment. Call under the "user" row lock. */
export async function hasPendingBiometricEnrollment(db: Pick<PrismaClient, 'biometricConsentRecord'>, userId: string): Promise<boolean> {
  return pendingEnrollment(await biometricAuditLog(db, userId)) !== null;
}

// ---------------------------------------------------------------------------------------------------------------
// Scheduling
// ---------------------------------------------------------------------------------------------------------------

export function biometricRetentionSweepEnabled(env: Env = process.env): boolean {
  return env.OPENKEY_BIOMETRIC_RETENTION_SWEEP !== 'off';
}

/** One warning for the accounts whose own node gives no answer, and one for every other failure; none for none. */
export function logFailedPurges({ purgesFailed, actions }: Pick<BiometricRetentionSweepReport, 'purgesFailed' | 'actions'>): void {
  const unreachable = actions.filter((action) => action.reason === 'own_node_unreachable').length;
  const event = 'biometric_retention_sweep_purge_failed';
  if (purgesFailed > unreachable) logMetric('warn', event, { count: purgesFailed - unreachable });
  if (unreachable > 0) logMetric('warn', event, { count: unreachable, error_code: 'own_node_unreachable' });
}

let timer: ReturnType<typeof setInterval> | undefined;
let first: ReturnType<typeof setTimeout> | undefined;

/** Boots the sweep: unref'd timers, passes never overlap, kill switch read per account. Idempotent. */
export function startBiometricRetentionSweep(
  db: BiometricRetentionDatabase,
  deps: BiometricRetentionDeps = {},
  intervalMs = DEFAULT_SWEEP_INTERVAL_MS,
): () => void {
  if (!timer) {
    let running = false;
    const pass = () => {
      if (running || !biometricRetentionSweepEnabled(deps.env)) return;
      running = true;
      void runBiometricRetentionSweepOnce(db, deps)
        .then((report) => withScheduledLogContext(() => {
          if (report.usersScanned === 0) return;
          logMetric('info', 'biometric_retention_sweep_purged', { count: report.purgesSucceeded });
          logMetric('info', 'biometric_retention_sweep_review_notices', { count: report.reviewNoticesSent });
          logFailedPurges(report);
        }))
        .catch((error) => withScheduledLogContext(() => logError('error', 'biometric_retention_sweep_failed', error)))
        .finally(() => { running = false; });
    };
    timer = setInterval(pass, intervalMs);
    timer.unref();
    first = setTimeout(pass, FIRST_PASS_DELAY_MS);
    first.unref();
  }
  return () => {
    clearInterval(timer);
    clearTimeout(first);
    timer = undefined;
    first = undefined;
  };
}
