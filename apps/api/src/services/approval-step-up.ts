// Confirming an approval away from the approving screen, and skipping repeat checks for one app on one session.
//
// An approval that needs the passkey can be confirmed three ways: a passkey assertion on this device, an email code,
// or a passkey on a phone or another browser reached through a one-time link (the QR code). The last two are a
// step-up: a row in `approval_step_up` bound to the account, the session that asked, the route's purpose, the digest
// of the exact request and the caller, alive five minutes, verified out of band and consumed once by the approval.
//
// When the user opts in ("Don't ask again for {app} this session"), consuming the step-up also records a trust for
// (session, caller): later approvals for that caller on that session pass without a step-up until 30 minutes idle, 8
// hours, the session's end, a change of browser, or any credential change on the account (`credentialEpoch`).
//
// The caller is always derived from server state (a sealed origin, a registered client, a signed link's issuer),
// never from the request body. A caller the server cannot name gets no trust.

import { createHash, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import { parseCapabilityReview, parseSiweChainId, decodeHexUtf8 } from '@openkey/capability-review';
import type { PrismaClient } from '@openkey/db';
import { log } from '../log';
import { appleRelayEmailUndeliverable } from './apple-notifications';
import { gradeEmailCode, EMAIL_CODE_ALLOWED_ATTEMPTS } from './email-code-atomic-verify';
import { stepUpCodeDigest } from './email-code-storage';
import { sendApprovalStepUpCode } from './email-otp-step-up';

export const APPROVAL_STEP_UP_TTL_MS = 5 * 60 * 1000;
export const SESSION_TRUST_IDLE_MS = 30 * 60 * 1000;
export const SESSION_TRUST_ABSOLUTE_MS = 8 * 60 * 60 * 1000;
/** Approval codes one account can be sent in an hour. */
export const APPROVAL_CODE_SENDS_PER_HOUR = 5;
const CROSS_DEVICE_CHALLENGE_DOMAIN = 'openkey-cross-device-approval-v1';
const CODE_PREFIX = 'openkey-approval-step-up-otp';
/** Step-up rows are kept a day for audit, then cleared. */
const STEP_UP_RETENTION_MS = 24 * 60 * 60 * 1000;

export type StepUpDatabase = Pick<
  PrismaClient,
  'user' | 'session' | 'passkey' | 'account' | 'verification' | 'approvalStepUp' | 'approvalSessionTrust' | '$transaction' | '$queryRaw' | '$executeRaw'
>;

// ---------------------------------------------------------------------------------------------------------------
// Callers

/**
 * Who asked for an approval, as the server knows it. `key` identifies the caller across requests; `label` is the
 * plain name the server can stand behind (a site's host, a registered app's name), or null when it has none.
 */
export type ApprovalCaller = {
  key: string;
  label: string | null;
  /** May the user choose to skip repeat checks for this caller? */
  trustEligible: boolean;
  /** May the approval be confirmed with an email code? */
  emailAllowed: boolean;
  /** A message signature with a managed key: confirmed with a passkey only, on this device or another. */
  managedSigning: boolean;
};

/** sha256 over the canonical JSON of the caller's kind and fields. */
export function approvalCallerKey(kind: string, ...fields: string[]): string {
  return createHash('sha256').update(JSON.stringify([kind, ...fields])).digest('hex');
}

/** A caller with no name the server can stand behind: it can step up, never skip. */
export function unattributedCaller(): ApprovalCaller {
  return { key: approvalCallerKey('unattributed'), label: null, trustEligible: false, emailAllowed: true, managedSigning: false };
}

function exactOrigin(origin: string | null | undefined): string | null {
  if (typeof origin !== 'string' || origin.length === 0 || origin.length > 2048) return null;
  try {
    const url = new URL(origin);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return url.origin === origin ? origin : null;
  } catch {
    return null;
  }
}

/** A site, by the origin the server sealed when it checked the sign-in message against the sender. */
export function originCaller(origin: string | null | undefined): ApprovalCaller {
  const exact = exactOrigin(origin);
  if (!exact) return unattributedCaller();
  return { key: approvalCallerKey('origin', exact), label: new URL(exact).host, trustEligible: true, emailAllowed: true, managedSigning: false };
}

/** An approval made on OpenKey's own page for a request the server holds; named only when the server knows a name. */
export function ownPageCaller(kind: string, id: string): ApprovalCaller {
  return { key: approvalCallerKey('own-page', kind, id), label: null, trustEligible: false, emailAllowed: true, managedSigning: false };
}

/** A request signed by a link issuer. `label` is a name the server holds for that issuer, if any. */
export function linkIssuerCaller(issuer: string, label: string | null = null): ApprovalCaller {
  return { key: approvalCallerKey('link-issuer', issuer), label, trustEligible: label !== null, emailAllowed: true, managedSigning: false };
}

/** A registered app, by its client id and the exact redirect URI the request was bound to. */
export function nativeClientCaller(clientId: string, redirectUri: string, name: string | null | undefined): ApprovalCaller {
  const label = typeof name === 'string' && name.trim().length > 0 ? name.trim() : null;
  return { key: approvalCallerKey('native-client', clientId, redirectUri), label, trustEligible: label !== null, emailAllowed: true, managedSigning: false };
}

/** A message signature with a managed key: a passkey on this device or another, never an email code or a skip. */
export function managedSigningCaller(origin: string | null | undefined): ApprovalCaller {
  const exact = exactOrigin(origin);
  return {
    key: exact ? approvalCallerKey('managed-signing', exact) : approvalCallerKey('managed-signing'),
    label: exact ? new URL(exact).host : null,
    trustEligible: false,
    emailAllowed: false,
    managedSigning: true,
  };
}

/** What a route hands the approval gate and its offer so the request can be confirmed away from this screen. */
export type ApprovalStepUpContext = {
  /** Resolved only when the approval needs a passkey; any error resolves to an unattributed caller. */
  caller: () => ApprovalCaller | Promise<ApprovalCaller>;
  /** Plain words for what is being approved, shown in the email and on the other device. */
  summary: string | (() => string);
  /** The step-up this approval claims (`approvalStepUpId` in the body). */
  stepUpId?: unknown;
  /** The request's User-Agent: a skip is held to the browser it was granted in. */
  userAgent: string | null | undefined;
};

export async function resolveApprovalCaller(context: ApprovalStepUpContext): Promise<ApprovalCaller> {
  try {
    return await context.caller();
  } catch {
    return unattributedCaller();
  }
}

export function resolveApprovalSummary(context: ApprovalStepUpContext): string {
  try {
    const summary = typeof context.summary === 'function' ? context.summary() : context.summary;
    return summary.trim().length > 0 ? summary.slice(0, 500) : DEFAULT_SUMMARY;
  } catch {
    return DEFAULT_SUMMARY;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Summaries

const DEFAULT_SUMMARY = 'Approve a request with your OpenKey account';

function listWords(items: string[]): string {
  const unique = [...new Set(items.map((item) => item.trim()).filter(Boolean))];
  const shown = unique.slice(0, 3);
  const more = unique.length - shown.length;
  if (more > 0) return `${shown.join(', ')} and ${more} more`;
  if (shown.length <= 1) return shown[0] ?? '';
  return `${shown.slice(0, -1).join(', ')} and ${shown.at(-1)}`;
}

/** Plain words for a message the account will sign: the access a sign-in grants, or a message signature. */
export function messageApprovalSummary(message: string, signerAddress: string): string {
  const candidates = [message];
  const decoded = decodeHexUtf8(message);
  if (decoded !== null) candidates.push(decoded);
  for (const text of candidates) {
    try {
      const model = parseCapabilityReview({
        message: text,
        signer: { label: 'OpenKey', address: signerAddress, chainId: parseSiweChainId(text) ?? 1, provenance: 'managed' },
        editable: false,
        metadataTrust: { status: 'unsigned', reason: 'server summary' },
        reason: { text: '', source: 'none' },
        requester: {
          displayName: '', verifiedOrigin: null, appId: null, manifestName: null, manifestNameProvenance: 'none',
          manifestId: null, manifestIdProvenance: 'none', manifestDigest: null, domainWarning: false, originWarning: false,
        },
      });
      if (model.protocol === 'siwe-plain' || model.protocol === 'tinycloud-siwe-recap') {
        const labels = model.permissions.map((grant) => grant.displayLabel);
        return labels.length > 0 ? `Allow access to ${listWords(labels)}` : 'Sign in with your OpenKey account';
      }
    } catch {
      // Not a sign-in message; described below.
    }
  }
  return 'Sign a message with your OpenKey account';
}

// ---------------------------------------------------------------------------------------------------------------
// What an approval screen is told

export type ApprovalStepUpMethod = 'email' | 'qr_passkey';

/** The other ways this approval can be confirmed, sent with the offer and with a refusal. */
export type ApprovalStepUpDescriptor = {
  methods: ApprovalStepUpMethod[];
  /** True when the screen may offer "Don't ask again for {callerLabel} this session". */
  sessionSkipEligible: boolean;
  callerLabel: string | null;
  managedSigning: boolean;
};

export async function approvalStepUpDescriptor(
  db: StepUpDatabase, subject: { userId: string; sessionId: string | null }, caller: ApprovalCaller,
): Promise<ApprovalStepUpDescriptor> {
  const methods: ApprovalStepUpMethod[] = ['qr_passkey'];
  if (caller.emailAllowed && !caller.managedSigning && await emailCodeDeliverable(db, subject.userId)) methods.push('email');
  return {
    methods,
    sessionSkipEligible: caller.trustEligible && caller.label !== null && subject.sessionId !== null,
    callerLabel: caller.label,
    managedSigning: caller.managedSigning,
  };
}

async function emailCodeDeliverable(db: StepUpDatabase, userId: string): Promise<boolean> {
  const user = await db.user.findUnique({ where: { id: userId }, select: { email: true } });
  if (!user?.email) return false;
  return !await appleRelayEmailUndeliverable(db, userId, user.email);
}

/** The step-up details a challenge row keeps, so the step-up it starts copies them from server state. */
export type StoredStepUp = {
  callerKey: string;
  callerLabel: string | null;
  trustEligible: boolean;
  emailAllowed: boolean;
  managedSigning: boolean;
  summary: string;
};

export function storedStepUp(caller: ApprovalCaller, summary: string): StoredStepUp {
  return {
    callerKey: caller.key,
    callerLabel: caller.label,
    trustEligible: caller.trustEligible,
    emailAllowed: caller.emailAllowed,
    managedSigning: caller.managedSigning,
    summary,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Session trust

export function userAgentHash(userAgent: string | null | undefined): string {
  return createHash('sha256').update(`openkey-approval-ua\0${userAgent ?? ''}`).digest('hex');
}

export type SessionTrustView = {
  id: string;
  callerLabel: string;
  idleExpiresAt: string;
  absoluteExpiresAt: string;
};

function minDate(...dates: Date[]): Date {
  return new Date(Math.min(...dates.map((date) => date.getTime())));
}

type TrustSubject = { userId: string; sessionId: string | null };

/**
 * The trust for (session, caller) when it still holds, else null. A trust that has expired, was granted under an older
 * credential epoch or in another browser is deleted. `use` slides the idle deadline and logs the use; without it the
 * trust is only read (an offer showing that Approve will not ask).
 */
async function liveSessionTrust(
  db: StepUpDatabase, subject: TrustSubject, caller: ApprovalCaller, userAgent: string | null | undefined,
  now: Date, use: boolean,
): Promise<SessionTrustView | null> {
  if (subject.sessionId === null || !caller.trustEligible || caller.label === null) return null;
  const trust = await db.approvalSessionTrust.findUnique({
    where: { sessionId_callerKey: { sessionId: subject.sessionId, callerKey: caller.key } },
  });
  if (!trust || trust.userId !== subject.userId) return null;
  const [user, session] = await Promise.all([
    db.user.findUnique({ where: { id: subject.userId }, select: { credentialEpoch: true, lockedAt: true, reviewerHoldAt: true } }),
    db.session.findUnique({ where: { id: subject.sessionId }, select: { userId: true, expiresAt: true } }),
  ]);
  if (!user || !session || session.userId !== subject.userId) return null;
  if (user.lockedAt !== null || user.reviewerHoldAt !== null) return null;
  const expired = trust.idleExpiresAt <= now || trust.absoluteExpiresAt <= now || session.expiresAt <= now;
  const stale = trust.credentialEpoch !== user.credentialEpoch;
  const otherBrowser = trust.userAgentHash !== userAgentHash(userAgent);
  if (expired || stale || otherBrowser) {
    await db.approvalSessionTrust.deleteMany({ where: { id: trust.id } });
    log('info', 'approval_session_trust_ended', otherBrowser ? 'browser_changed' : stale ? 'credentials_changed' : 'expired');
    return null;
  }
  let idleExpiresAt = trust.idleExpiresAt;
  if (use) {
    idleExpiresAt = minDate(new Date(now.getTime() + SESSION_TRUST_IDLE_MS), trust.absoluteExpiresAt, session.expiresAt);
    // One statement re-checks what was read: the epoch still current, no lock or hold, not expired meanwhile.
    const bumped = await db.$executeRaw`
      UPDATE "approval_session_trust" AS t
         SET "last_used_at" = ${now}, "idle_expires_at" = ${idleExpiresAt}
        FROM "user" AS u
       WHERE t."id" = ${trust.id}::uuid
         AND u."id" = t."user_id"
         AND u."credentialEpoch" = t."credential_epoch"
         AND u."lockedAt" IS NULL
         AND u."reviewerHoldAt" IS NULL
         AND t."idle_expires_at" > ${now}
         AND t."absolute_expires_at" > ${now}
    `;
    if (bumped !== 1) return null;
    log('info', 'approval_session_trust_used');
  }
  return {
    id: trust.id,
    callerLabel: trust.callerLabel,
    idleExpiresAt: idleExpiresAt.toISOString(),
    absoluteExpiresAt: trust.absoluteExpiresAt.toISOString(),
  };
}

export function peekSessionTrust(
  db: StepUpDatabase, subject: TrustSubject, caller: ApprovalCaller, userAgent: string | null | undefined, now = new Date(),
): Promise<SessionTrustView | null> {
  return liveSessionTrust(db, subject, caller, userAgent, now, false);
}

export async function useSessionTrust(
  db: StepUpDatabase, subject: TrustSubject, caller: ApprovalCaller, userAgent: string | null | undefined, now = new Date(),
): Promise<boolean> {
  return await liveSessionTrust(db, subject, caller, userAgent, now, true) !== null;
}

// ---------------------------------------------------------------------------------------------------------------
// Consuming a step-up

export type StepUpConsumption = 'EMAIL_CODE' | 'CROSS_DEVICE_PASSKEY';

/**
 * Spends a verified step-up for exactly this approval, in one transaction: the row must be verified, unexpired and
 * match the account, session, purpose, request digest and caller, and one conditional update moves it to consumed. If
 * the user opted in and the caller can be trusted, the session's trust for the caller is written in the same
 * transaction. Null when nothing was consumed.
 */
export async function consumeApprovalStepUp(
  db: StepUpDatabase, subject: TrustSubject, binding: { purpose: string; requestDigest: string }, caller: ApprovalCaller,
  stepUpId: unknown, userAgent: string | null | undefined, now = new Date(),
): Promise<StepUpConsumption | null> {
  if (typeof stepUpId !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(stepUpId) || subject.sessionId === null) return null;
  const sessionId = subject.sessionId;
  return db.$transaction(async (tx) => {
    const where = {
      id: stepUpId, userId: subject.userId, sessionId, purpose: binding.purpose, requestDigest: binding.requestDigest,
      callerKey: caller.key, status: 'verified', expiresAt: { gt: now },
    };
    const row = await tx.approvalStepUp.findFirst({ where, select: { id: true, method: true, trustRequested: true } });
    if (!row) return null;
    const spent = await tx.approvalStepUp.updateMany({ where, data: { status: 'consumed', consumedAt: now } });
    if (spent.count !== 1) return null;
    if (row.trustRequested && caller.trustEligible && caller.label !== null) {
      const [user, session] = await Promise.all([
        tx.user.findUnique({ where: { id: subject.userId }, select: { credentialEpoch: true, lockedAt: true, reviewerHoldAt: true } }),
        tx.session.findUnique({ where: { id: sessionId }, select: { expiresAt: true } }),
      ]);
      if (user && session && user.lockedAt === null && user.reviewerHoldAt === null) {
        const absoluteExpiresAt = minDate(new Date(now.getTime() + SESSION_TRUST_ABSOLUTE_MS), session.expiresAt);
        const idleExpiresAt = minDate(new Date(now.getTime() + SESSION_TRUST_IDLE_MS), absoluteExpiresAt);
        if (idleExpiresAt > now) {
          const fields = {
            userId: subject.userId, callerLabel: caller.label, method: row.method, stepUpId: row.id,
            userAgentHash: userAgentHash(userAgent), credentialEpoch: user.credentialEpoch,
            createdAt: now, lastUsedAt: now, idleExpiresAt, absoluteExpiresAt,
          };
          await tx.approvalSessionTrust.upsert({
            where: { sessionId_callerKey: { sessionId, callerKey: caller.key } },
            create: { sessionId, callerKey: caller.key, ...fields },
            update: fields,
          });
          log('info', 'approval_session_trust_created');
        }
      }
    }
    log('info', 'approval_step_up_consumed', row.method);
    return row.method === 'email_code' ? 'EMAIL_CODE' as const : 'CROSS_DEVICE_PASSKEY' as const;
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Starting a step-up

export class StepUpError extends Error {
  constructor(readonly status: 400 | 403 | 404 | 409 | 410 | 429 | 503, readonly code: string, message: string,
    readonly extra: Record<string, unknown> = {}) {
    super(message);
  }
}

export type ApprovalChallengeRow = {
  purpose: string;
  requestDigest: string;
  stepUp?: StoredStepUp;
};

const sha256Hex = (value: string) => createHash('sha256').update(value).digest('hex');

function newStepUpId(): string {
  return randomBytes(16).toString('base64url');
}

export function approvalCodeIdentifier(sessionId: string, stepUpId: string): string {
  return `${CODE_PREFIX}:${sessionId}:${stepUpId}`;
}

export function maskEmail(email: string): string {
  const at = email.indexOf('@');
  return at > 0 ? `${email[0]}•••${email.slice(at)}` : '•••';
}

export type StartedStepUp =
  | { stepUpId: string; method: 'email'; email: string; expiresAt: string; trustRequested: boolean }
  | { stepUpId: string; method: 'qr_passkey'; link: string; expiresAt: string; trustRequested: boolean };

/**
 * Starts a step-up for the challenge a screen was offered. Everything bound to it (purpose, digest, caller, summary)
 * comes from the challenge row the server wrote with the offer; the body only chooses the method and the opt-in.
 * A new step-up for the same request replaces any earlier one this session started.
 */
export async function startApprovalStepUp(
  db: StepUpDatabase,
  input: {
    userId: string; sessionId: string; email: string; challenge: ApprovalChallengeRow;
    method: unknown; trustRequested: unknown; linkOrigin: string;
  },
  now = new Date(),
): Promise<StartedStepUp> {
  const stored = input.challenge.stepUp;
  if (!stored) throw new StepUpError(400, 'step_up_unavailable', "This approval can't be confirmed another way. Try again.");
  if (input.method !== 'email' && input.method !== 'qr_passkey') {
    throw new StepUpError(400, 'invalid_request', 'method must be email or qr_passkey');
  }
  const method = input.method;
  if (method === 'email' && (!stored.emailAllowed || stored.managedSigning
    || await appleRelayEmailUndeliverable(db, input.userId, input.email))) {
    throw new StepUpError(400, 'step_up_method_unavailable', "An email code can't confirm this request. Approve with your phone.");
  }
  const trustRequested = input.trustRequested === true && stored.trustEligible && stored.callerLabel !== null;
  const stepUpId = newStepUpId();
  const secret = method === 'qr_passkey' ? randomBytes(32).toString('base64url') : null;
  const expiresAt = new Date(now.getTime() + APPROVAL_STEP_UP_TTL_MS);
  const code = method === 'email' ? String(randomInt(0, 1_000_000)).padStart(6, '0') : null;
  const identifier = approvalCodeIdentifier(input.sessionId, stepUpId);

  await db.$transaction(async (tx) => {
    // One account's sends are counted under its row lock, so parallel requests cannot pass the limit together.
    await tx.$queryRaw`SELECT "id" FROM "user" WHERE "id" = ${input.userId} FOR UPDATE`;
    if (method === 'email') {
      const sent = await tx.approvalStepUp.count({
        where: { userId: input.userId, method: 'email_code', createdAt: { gt: new Date(now.getTime() - 60 * 60 * 1000) } },
      });
      if (sent >= APPROVAL_CODE_SENDS_PER_HOUR) {
        throw new StepUpError(429, 'step_up_rate_limited', 'Too many codes requested. Wait a moment and try again.');
      }
    }
    await tx.approvalStepUp.deleteMany({
      where: { userId: input.userId, createdAt: { lt: new Date(now.getTime() - STEP_UP_RETENTION_MS) } },
    });
    // Replace this session's earlier step-ups for the same request; their codes and links stop working.
    const earlier = await tx.approvalStepUp.findMany({
      where: {
        sessionId: input.sessionId, purpose: input.challenge.purpose, requestDigest: input.challenge.requestDigest,
        status: { in: ['pending', 'opened', 'verified'] },
      },
      select: { id: true },
    });
    if (earlier.length > 0) {
      await tx.approvalStepUp.updateMany({
        where: { id: { in: earlier.map((row) => row.id) }, status: { in: ['pending', 'opened', 'verified'] } },
        data: { status: 'declined', challenge: null },
      });
      await tx.verification.deleteMany({
        where: { identifier: { in: earlier.map((row) => approvalCodeIdentifier(input.sessionId, row.id)) } },
      });
    }
    await tx.approvalStepUp.create({ data: {
      id: stepUpId,
      userId: input.userId,
      sessionId: input.sessionId,
      purpose: input.challenge.purpose,
      requestDigest: input.challenge.requestDigest,
      callerKey: stored.callerKey,
      callerLabel: stored.callerLabel,
      summary: stored.summary,
      trustRequested,
      method: method === 'email' ? 'email_code' : 'cross_device_passkey',
      secretHash: secret === null ? null : sha256Hex(secret),
      managedSigning: stored.managedSigning,
      expiresAt,
      createdAt: now,
    } });
    if (code !== null) {
      await tx.verification.create({ data: {
        id: randomUUID(), identifier, userId: input.userId, value: `${stepUpCodeDigest(identifier, code)}:0`, expiresAt,
      } });
    }
  });

  if (method === 'email') {
    const sent = await sendApprovalStepUpCode(input.email, code!, {
      summary: stored.summary, callerLabel: stored.callerLabel, trustRequested,
    });
    if (sent !== 'sent') {
      await db.verification.deleteMany({ where: { identifier } });
      await db.approvalStepUp.deleteMany({ where: { id: stepUpId, status: 'pending' } });
      throw new StepUpError(503, 'step_up_send_failed', "Couldn't send a code right now. Try again.");
    }
    log('info', 'approval_step_up_started', 'email_code');
    return { stepUpId, method, email: input.email, expiresAt: expiresAt.toISOString(), trustRequested };
  }
  log('info', 'approval_step_up_started', 'cross_device_passkey');
  return {
    stepUpId, method, expiresAt: expiresAt.toISOString(), trustRequested,
    link: `${input.linkOrigin.replace(/\/$/, '')}/approve/x#${stepUpId}.${secret}`,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Email code

export type CodeOutcome = 'verified' | 'invalid' | 'attempts_exhausted';

/** Grades a code for this session's email step-up; a right code marks the step-up verified. */
export async function verifyApprovalStepUpCode(
  db: StepUpDatabase & Pick<PrismaClient, '$queryRaw'>, subject: { userId: string; sessionId: string }, stepUpId: string,
  code: unknown, now = new Date(),
): Promise<CodeOutcome> {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return 'invalid';
  const row = await db.approvalStepUp.findFirst({
    where: { id: stepUpId, userId: subject.userId, sessionId: subject.sessionId, method: 'email_code', status: 'pending', expiresAt: { gt: now } },
    select: { id: true },
  });
  if (!row) return 'invalid';
  const identifier = approvalCodeIdentifier(subject.sessionId, stepUpId);
  const grade = await gradeEmailCode(db as unknown as PrismaClient, { identifier, digest: stepUpCodeDigest(identifier, code), consume: true });
  if (!grade || grade.expired) return 'invalid';
  if (grade.exhausted) return 'attempts_exhausted';
  if (!grade.matched) return grade.attempts + 1 >= EMAIL_CODE_ALLOWED_ATTEMPTS ? 'attempts_exhausted' : 'invalid';
  const verified = await db.approvalStepUp.updateMany({
    where: { id: stepUpId, status: 'pending', expiresAt: { gt: now } }, data: { status: 'verified', verifiedAt: now },
  });
  if (verified.count !== 1) return 'invalid';
  log('info', 'approval_step_up_verified', 'email_code');
  return 'verified';
}

// ---------------------------------------------------------------------------------------------------------------
// Status for the screen that is waiting

export type StepUpStatus = { status: 'pending' | 'opened' | 'verified' | 'declined' | 'expired' | 'consumed'; expiresAt: string };

export async function approvalStepUpStatus(
  db: StepUpDatabase, subject: { userId: string; sessionId: string }, stepUpId: string, now = new Date(),
): Promise<StepUpStatus | null> {
  const row = await db.approvalStepUp.findFirst({
    where: { id: stepUpId, userId: subject.userId, sessionId: subject.sessionId },
    select: { status: true, expiresAt: true },
  });
  if (!row) return null;
  const status = row.status === 'consumed' || row.status === 'declined' || row.status === 'verified' || row.expiresAt > now
    ? row.status as StepUpStatus['status']
    : 'expired';
  return { status, expiresAt: row.expiresAt.toISOString() };
}

// ---------------------------------------------------------------------------------------------------------------
// The other device

const LINK_ID = /^[A-Za-z0-9_-]{22}$/;
const LINK_SECRET = /^[A-Za-z0-9_-]{43}$/;

function secretMatches(secret: unknown, secretHash: string | null): boolean {
  if (typeof secret !== 'string' || !LINK_SECRET.test(secret) || secretHash === null) return false;
  const expected = Buffer.from(secretHash, 'hex');
  const actual = createHash('sha256').update(secret).digest();
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

/**
 * The step-up a link names, for the account signed in on the other device. A wrong secret is not found; the right
 * secret for another account says which account to sign in as; a link that is over is gone.
 */
async function linkedStepUp(db: StepUpDatabase, userId: string, stepUpId: unknown, secret: unknown, now: Date) {
  if (typeof stepUpId !== 'string' || !LINK_ID.test(stepUpId)) {
    throw new StepUpError(404, 'step_up_not_found', 'This confirmation link expired or was already used.');
  }
  const row = await db.approvalStepUp.findUnique({ where: { id: stepUpId } });
  if (!row || row.method !== 'cross_device_passkey' || !secretMatches(secret, row.secretHash)) {
    throw new StepUpError(404, 'step_up_not_found', 'This confirmation link expired or was already used.');
  }
  if (row.userId !== userId) {
    const owner = await db.user.findUnique({ where: { id: row.userId }, select: { email: true } });
    throw new StepUpError(403, 'step_up_wrong_account', 'Sign in with the account that asked to confirm.', {
      maskedEmail: owner ? maskEmail(owner.email) : null,
    });
  }
  if ((row.status !== 'pending' && row.status !== 'opened') || row.expiresAt <= now) {
    throw new StepUpError(410, 'step_up_expired', 'This confirmation link expired or was already used.');
  }
  return row;
}

export type OpenedStepUp = {
  summary: string;
  callerLabel: string | null;
  trustRequested: boolean;
  managedSigning: boolean;
  expiresAt: string;
  options: PublicKeyCredentialRequestOptionsJSON;
};

/** The other device opened the link: show what is asked, with a passkey challenge bound to it. */
export async function openApprovalStepUp(
  db: StepUpDatabase, userId: string, stepUpId: unknown, secret: unknown,
  rp: { rpID: string; origin: string }, now = new Date(),
): Promise<OpenedStepUp> {
  const row = await linkedStepUp(db, userId, stepUpId, secret, now);
  const passkeys = await db.passkey.findMany({ where: { userId, countsForStepUp: true }, select: { credentialID: true } });
  if (passkeys.length === 0) {
    throw new StepUpError(409, 'step_up_no_passkey', "This account has no passkey that can approve. Use an email code on the other device instead.");
  }
  const challenge = createHash('sha256');
  for (const part of [CROSS_DEVICE_CHALLENGE_DOMAIN, row.userId, row.sessionId, row.purpose, row.requestDigest]) {
    challenge.update(createHash('sha256').update(part).digest());
  }
  challenge.update(randomBytes(32));
  const options = await generateAuthenticationOptions({
    rpID: rp.rpID,
    userVerification: 'required',
    challenge: new Uint8Array(challenge.digest()),
    allowCredentials: passkeys.map((passkey) => ({ id: passkey.credentialID })),
  });
  const opened = await db.approvalStepUp.updateMany({
    where: { id: row.id, status: { in: ['pending', 'opened'] }, expiresAt: { gt: now } },
    data: { status: 'opened', challenge: options.challenge },
  });
  if (opened.count !== 1) throw new StepUpError(410, 'step_up_expired', 'This confirmation link expired or was already used.');
  return {
    summary: row.summary,
    callerLabel: row.callerLabel,
    trustRequested: row.trustRequested,
    managedSigning: row.managedSigning,
    expiresAt: row.expiresAt.toISOString(),
    options,
  };
}

/**
 * The passkey answer from the other device. The challenge is spent before the assertion is checked; the passkey must
 * count for step-up and verify the user. The other device's session is not stamped: this confirms one request.
 */
export async function confirmApprovalStepUp(
  db: StepUpDatabase, userId: string, stepUpId: unknown, secret: unknown, response: unknown,
  rp: { rpID: string; origin: string }, now = new Date(),
): Promise<'verified' | 'invalid' | 'not_step_up'> {
  const row = await linkedStepUp(db, userId, stepUpId, secret, now);
  const assertion = response as AuthenticationResponseJSON | undefined;
  if (row.status !== 'opened' || row.challenge === null || !assertion || typeof assertion !== 'object' || typeof assertion.id !== 'string') {
    return 'invalid';
  }
  const spent = await db.approvalStepUp.updateMany({
    where: { id: row.id, status: 'opened', challenge: row.challenge, expiresAt: { gt: now } }, data: { challenge: null },
  });
  if (spent.count !== 1) return 'invalid';
  const passkey = await db.passkey.findFirst({ where: { credentialID: assertion.id, userId } });
  if (!passkey) return 'invalid';
  if (!passkey.countsForStepUp) return 'not_step_up';
  const verification = await verifyAuthenticationResponse({
    response: assertion,
    expectedChallenge: row.challenge,
    expectedOrigin: rp.origin,
    expectedRPID: rp.rpID,
    credential: {
      id: passkey.credentialID,
      publicKey: new Uint8Array(Buffer.from(passkey.publicKey, 'base64')),
      counter: passkey.counter,
      transports: passkey.transports ? passkey.transports.split(',') as AuthenticatorTransportFuture[] : undefined,
    },
    requireUserVerification: true,
  }).catch(() => null);
  if (!verification?.verified || verification.authenticationInfo.userVerified !== true) return 'invalid';
  await db.passkey.update({ where: { id: passkey.id }, data: { counter: verification.authenticationInfo.newCounter } });
  const verified = await db.approvalStepUp.updateMany({
    where: { id: row.id, status: 'opened', expiresAt: { gt: now } }, data: { status: 'verified', verifiedAt: now },
  });
  if (verified.count !== 1) return 'invalid';
  log('info', 'approval_step_up_verified', 'cross_device_passkey');
  return 'verified';
}

export async function declineApprovalStepUp(
  db: StepUpDatabase, userId: string, stepUpId: unknown, secret: unknown, now = new Date(),
): Promise<void> {
  const row = await linkedStepUp(db, userId, stepUpId, secret, now);
  await db.approvalStepUp.updateMany({
    where: { id: row.id, status: { in: ['pending', 'opened'] } }, data: { status: 'declined', challenge: null },
  });
  log('info', 'approval_step_up_declined');
}

// ---------------------------------------------------------------------------------------------------------------
// The user's list of skips

export type SessionTrustListItem = {
  id: string;
  callerLabel: string;
  current: boolean;
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
};

/**
 * The account's live skips, for Account -> Devices: only the ones an approval would honour now, by the same rules as
 * `liveSessionTrust` (not expired, its session not ended, granted under the account's current credentials, and the
 * account neither locked nor held). Expired rows are cleared on the way.
 */
export async function listSessionTrusts(
  db: StepUpDatabase, userId: string, currentSessionId: string | null, now = new Date(),
): Promise<SessionTrustListItem[]> {
  await db.approvalSessionTrust.deleteMany({
    where: { userId, OR: [{ idleExpiresAt: { lte: now } }, { absoluteExpiresAt: { lte: now } }] },
  });
  const user = await db.user.findUnique({
    where: { id: userId }, select: { credentialEpoch: true, lockedAt: true, reviewerHoldAt: true },
  });
  if (!user || user.lockedAt !== null || user.reviewerHoldAt !== null) return [];
  const rows = await db.approvalSessionTrust.findMany({
    where: { userId, credentialEpoch: user.credentialEpoch, session: { userId, expiresAt: { gt: now } } },
    orderBy: { createdAt: 'desc' },
  });
  return rows
    .map((row) => ({
      id: row.id,
      callerLabel: row.callerLabel,
      current: row.sessionId === currentSessionId,
      createdAt: row.createdAt.toISOString(),
      lastUsedAt: row.lastUsedAt.toISOString(),
      expiresAt: minDate(row.idleExpiresAt, row.absoluteExpiresAt).toISOString(),
    }));
}

/** Stops one skip the account holds. */
export async function revokeSessionTrust(db: StepUpDatabase, userId: string, trustId: string): Promise<boolean> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(trustId)) return false;
  const removed = await db.approvalSessionTrust.deleteMany({ where: { id: trustId, userId } });
  if (removed.count > 0) log('info', 'approval_session_trust_stopped');
  return removed.count > 0;
}
