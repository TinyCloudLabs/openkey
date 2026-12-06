// TC-1441: the two-factor gate in front of a key export, run at request time AND again at claim time.
//
// Factor classes: A, a step-up passkey (countsForStepUp, user verification required, a challenge bound to the
// exact action); B, a code mailed for this export action only; C, a verified authenticator app (totp.ts).
// Policy: an account with a step-up passkey must use it (A) plus B or C; an account without one needs B and C.
// A factor counts only once mature: 24 hours after enrolment at request time, and 24 hours before the request at
// claim time (so a factor added at T=0 can never claim). A request made with a passkey can only be claimed with a
// passkey. FLOW_PASSKEY, `passkeyUnsupported` and `passkeyApprovalMode` are never consulted here.
//
// Every factor is spent or counted in its own committed statement (no outer transaction can roll a failure
// back), the passkey is checked before any code so a mis-tapped passkey never burns a code attempt, and failures
// are recorded as audit events that drive a persisted per-account lockout.
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto';
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import type { PrismaClient } from '@openkey/db';
import type { TeeClient } from '@openkey/tee';
import { approvalRequestDigest, type RelyingParty } from './approval-passkey';
import { stepUpCodeDigest } from './email-code-storage';
import { checkTotpCode } from './totp';
import { exportCodeMail, type ExportMailer } from './key-export-notifications';
import { appleRelayEmailUndeliverable } from './apple-notifications';

export const FACTOR_MATURITY_MS = 24 * 60 * 60 * 1000;
export const EXPORT_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const CODE_TTL_MS = 5 * 60 * 1000;
const CODE_ATTEMPTS = 3;
const CODE_SENDS_PER_HOUR = 5;
export const FAILED_2FA_PER_HOUR = 5;
const HOUR_MS = 60 * 60 * 1000;

export type ExportPurpose = 'key_export_request' | 'key_export_claim';
export type ExportDatabase = Pick<
  PrismaClient,
  'user' | 'passkey' | 'verification' | 'userTotpFactor' | 'account' | 'keyExportAuditEvent' | '$transaction' | '$queryRaw'
>;

export type TwoFactorRefusal = {
  status: 403 | 429 | 503;
  code:
    | 'export_2fa_required' | 'export_2fa_invalid' | 'passkey_required' | 'passkey_not_step_up_capable'
    | 'second_factor_required' | 'factor_maturing' | 'email_undeliverable_for_export' | 'export_2fa_locked'
    | 'notification_delivery_failed';
  error: string;
  eligibleAt?: string;
};

const refusal = (status: TwoFactorRefusal['status'], code: TwoFactorRefusal['code'], error: string, extra: Partial<TwoFactorRefusal> = {}): TwoFactorRefusal =>
  ({ status, code, error, ...extra });

// ---------------------------------------------------------------------------------------------------------------
// Audit events (append-only; no secrets)
// ---------------------------------------------------------------------------------------------------------------

export type AuditInput = {
  userId: string; exportId?: string | null; keyId?: string | null; eventType: string; actor: string;
  metadata?: Record<string, string | number | boolean | null>;
};

export async function writeAuditEvent(db: Pick<PrismaClient, 'keyExportAuditEvent'>, event: AuditInput, now = new Date()) {
  await db.keyExportAuditEvent.create({
    data: {
      id: `kea_${randomUUID()}`, occurredAt: now, userId: event.userId, exportId: event.exportId ?? null,
      keyId: event.keyId ?? null, eventType: event.eventType, actor: event.actor, metadata: event.metadata ?? undefined,
    },
  });
}

/** Persisted lockout: five failed export 2FA attempts in an hour lock export 2FA for the account. */
export async function exportTwoFactorLocked(db: Pick<PrismaClient, 'keyExportAuditEvent'>, userId: string, now = new Date()) {
  const failures = await db.keyExportAuditEvent.count({
    where: { userId, eventType: '2FA_FAILED', occurredAt: { gt: new Date(now.getTime() - HOUR_MS) } },
  });
  return failures >= FAILED_2FA_PER_HOUR;
}

// ---------------------------------------------------------------------------------------------------------------
// Maturity
// ---------------------------------------------------------------------------------------------------------------

type PasskeyRow = { id: string; createdAt: Date; enrolledVia: string | null; countsForStepUp: boolean };
const passkeyMature = (passkey: PasskeyRow, cutoff: Date) =>
  passkey.countsForStepUp && (passkey.enrolledVia === 'legacy' || passkey.createdAt.getTime() <= cutoff.getTime());

export type FactorInventory = {
  stepUpPasskeys: PasskeyRow[];
  maturePasskeys: PasskeyRow[];
  totpVerifiedAt: Date | null;
  totpMature: boolean;
  emailDeliverable: boolean;
  emailBounced: boolean;
  /** Earliest time a maturing factor would make the account eligible, when one is maturing. */
  nextEligibleAt: Date | null;
};

export async function factorInventory(db: ExportDatabase, user: { id: string; email: string; emailVerified: boolean }, cutoff: Date): Promise<FactorInventory> {
  const [passkeys, totp, undeliverable, bounced] = await Promise.all([
    db.passkey.findMany({ where: { userId: user.id, countsForStepUp: true }, select: { id: true, createdAt: true, enrolledVia: true, countsForStepUp: true } }),
    db.userTotpFactor.findUnique({ where: { userId: user.id }, select: { verifiedAt: true } }),
    appleRelayEmailUndeliverable(db, user.id, user.email),
    emailBouncedSinceReverified(db, user.id),
  ]);
  const maturePasskeys = passkeys.filter((p) => passkeyMature(p, cutoff));
  const totpVerifiedAt = totp?.verifiedAt ?? null;
  const totpMature = totpVerifiedAt !== null && totpVerifiedAt.getTime() <= cutoff.getTime();
  const pending = [
    ...passkeys.filter((p) => !passkeyMature(p, cutoff)).map((p) => p.createdAt.getTime() + FACTOR_MATURITY_MS),
    ...(totpVerifiedAt && !totpMature ? [totpVerifiedAt.getTime() + FACTOR_MATURITY_MS] : []),
  ];
  return {
    stepUpPasskeys: passkeys,
    maturePasskeys,
    totpVerifiedAt,
    totpMature,
    emailDeliverable: user.emailVerified && !undeliverable,
    emailBounced: bounced,
    nextEligibleAt: pending.length > 0 ? new Date(Math.min(...pending)) : null,
  };
}

/** A Resend bounce for this account that no delivered export code has answered since. */
async function emailBouncedSinceReverified(db: Pick<PrismaClient, 'keyExportAuditEvent'>, userId: string) {
  const latest = await db.keyExportAuditEvent.findFirst({
    where: { userId, eventType: { in: ['EMAIL_BOUNCED', 'EMAIL_REVERIFIED'] } },
    orderBy: { occurredAt: 'desc' }, select: { eventType: true },
  });
  return latest?.eventType === 'EMAIL_BOUNCED';
}

// ---------------------------------------------------------------------------------------------------------------
// Class A: export passkey (maturity-aware, action-bound, returns the passkey id)
// ---------------------------------------------------------------------------------------------------------------

const CHALLENGE_DOMAIN = 'openkey-key-export-v1';
const CHALLENGE_PREFIX = 'openkey-export-passkey';
const sha256b64 = (value: string) => createHash('sha256').update(value).digest('base64url');

export type ExportBinding = { purpose: ExportPurpose; requestDigest: string };
export type ExportSubject = { userId: string; sessionId: string };

export function requestBinding(keyId: string, address: string): ExportBinding {
  return { purpose: 'key_export_request', requestDigest: approvalRequestDigest(keyId, address.toLowerCase(), 'ETHEREUM') };
}

export function claimBinding(exportId: string, keyId: string, address: string, ephemeralPublicKey: Uint8Array): ExportBinding {
  const recipient = createHash('sha256').update(ephemeralPublicKey).digest('hex');
  return { purpose: 'key_export_claim', requestDigest: approvalRequestDigest(exportId, keyId, address.toLowerCase(), recipient) };
}

export async function createExportPasskeyChallenge(
  db: ExportDatabase, subject: ExportSubject, binding: ExportBinding, cutoff: Date, rp: RelyingParty, now = new Date(),
): Promise<{ challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON } | null> {
  const passkeys = (await db.passkey.findMany({
    where: { userId: subject.userId, countsForStepUp: true },
    select: { id: true, createdAt: true, enrolledVia: true, countsForStepUp: true, credentialID: true, transports: true },
  })).filter((p) => passkeyMature(p, cutoff));
  if (passkeys.length === 0) return null;
  const challenge = createHash('sha256');
  for (const part of [CHALLENGE_DOMAIN, binding.purpose, subject.userId, subject.sessionId, binding.requestDigest]) {
    challenge.update(approvalRequestDigest(part));
  }
  challenge.update(randomBytes(32));
  const options = await generateAuthenticationOptions({
    rpID: rp.rpID,
    userVerification: 'required',
    challenge: new Uint8Array(challenge.digest()),
    allowCredentials: passkeys.map((p) => ({
      id: p.credentialID, transports: p.transports ? p.transports.split(',') as AuthenticatorTransportFuture[] : undefined,
    })),
  });
  const challengeToken = randomBytes(32).toString('base64url');
  const prefix = `${CHALLENGE_PREFIX}:${subject.sessionId}:`;
  await db.$transaction(async (tx) => {
    await tx.verification.deleteMany({ where: { identifier: { startsWith: prefix }, expiresAt: { lte: now } } });
    await tx.verification.create({ data: {
      id: randomUUID(), identifier: `${prefix}${sha256b64(challengeToken)}`, userId: subject.userId,
      value: JSON.stringify({ challenge: options.challenge, ...binding }),
      expiresAt: new Date(now.getTime() + EXPORT_CHALLENGE_TTL_MS),
    } });
  });
  return { challengeToken, options };
}

export type PasskeyCheck = { result: 'verified'; passkeyId: string } | { result: 'invalid' | 'not_step_up' | 'maturing' };

/** Spends the challenge first (its own statement), whatever the outcome. */
export async function verifyExportPasskey(
  db: ExportDatabase, subject: ExportSubject, binding: ExportBinding, assertion: unknown, cutoff: Date, rp: RelyingParty, now = new Date(),
): Promise<PasskeyCheck> {
  const body = assertion as { challengeToken?: unknown; response?: unknown } | null | undefined;
  const response = body?.response as AuthenticationResponseJSON | undefined;
  if (typeof body?.challengeToken !== 'string' || !response || typeof response !== 'object' || typeof response.id !== 'string') {
    return { result: 'invalid' };
  }
  const identifier = `${CHALLENGE_PREFIX}:${subject.sessionId}:${sha256b64(body.challengeToken)}`;
  const row = await db.verification.findFirst({ where: { identifier, userId: subject.userId, expiresAt: { gt: now } } });
  if (!row) return { result: 'invalid' };
  const consumed = await db.verification.deleteMany({ where: { id: row.id, identifier, value: row.value } });
  if (consumed.count !== 1) return { result: 'invalid' };
  const stored = JSON.parse(row.value) as { challenge: string } & ExportBinding;
  if (stored.purpose !== binding.purpose || stored.requestDigest !== binding.requestDigest) return { result: 'invalid' };
  const passkey = await db.passkey.findFirst({ where: { credentialID: response.id, userId: subject.userId } });
  if (!passkey) return { result: 'invalid' };
  if (!passkey.countsForStepUp) return { result: 'not_step_up' };
  if (!passkeyMature(passkey, cutoff)) return { result: 'maturing' };
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge: stored.challenge,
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
  if (!verification?.verified || verification.authenticationInfo.userVerified !== true) return { result: 'invalid' };
  await db.passkey.update({ where: { id: passkey.id }, data: { counter: verification.authenticationInfo.newCounter } });
  return { result: 'verified', passkeyId: passkey.id };
}

// ---------------------------------------------------------------------------------------------------------------
// Class B: export-scoped email code
// ---------------------------------------------------------------------------------------------------------------

const CODE_PREFIX: Record<ExportPurpose, string> = {
  key_export_request: 'openkey-key-export-request-otp',
  key_export_claim: 'openkey-key-export-claim-otp',
};

/** `bindingId` is the key id at request time and the export id at claim time. */
export const exportCodeIdentifier = (purpose: ExportPurpose, sessionId: string, bindingId: string) =>
  `${CODE_PREFIX[purpose]}:${sessionId}:${bindingId}`;

export async function sendExportEmailCode(
  db: ExportDatabase, mailer: ExportMailer,
  input: { purpose: ExportPurpose; userId: string; sessionId: string; bindingId: string; email: string; keyAddress: string },
  now = new Date(),
): Promise<{ status: 'sent' | 'pending' } | TwoFactorRefusal> {
  const sends = await db.keyExportAuditEvent.count({
    where: { userId: input.userId, eventType: 'CODE_SENT', occurredAt: { gt: new Date(now.getTime() - HOUR_MS) } },
  });
  if (sends >= CODE_SENDS_PER_HOUR) return refusal(429, 'export_2fa_locked', 'Too many codes requested. Try again later.');
  const identifier = exportCodeIdentifier(input.purpose, input.sessionId, input.bindingId);
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  const digest = stepUpCodeDigest(identifier, code);
  const issued = await db.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM "session" WHERE id = ${input.sessionId} FOR UPDATE`;
    const existing = await tx.verification.findFirst({ where: { identifier, expiresAt: { gt: now } } });
    if (existing) return false;
    await tx.verification.deleteMany({ where: { identifier } });
    await tx.verification.create({ data: {
      id: randomUUID(), identifier, userId: input.userId, value: `${digest}:0`, expiresAt: new Date(now.getTime() + CODE_TTL_MS),
    } });
    return true;
  });
  if (!issued) return { status: 'pending' };
  await writeAuditEvent(db, { userId: input.userId, eventType: 'CODE_SENT', actor: 'user_session', metadata: { purpose: input.purpose } }, now);
  try {
    await mailer(exportCodeMail(input.email, code, input.purpose === 'key_export_request' ? 'request' : 'claim', input.keyAddress, randomUUID()));
  } catch {
    await db.verification.deleteMany({ where: { identifier, value: `${digest}:0` } });
    return refusal(503, 'notification_delivery_failed', "We couldn't send the code. Try again.");
  }
  return { status: 'sent' };
}

/**
 * Grades and records a code in ONE statement, committed on its own: the newest code row is locked, then either
 * spent (right, expired, or out of attempts) or its attempt count rises. No outer transaction can undo either.
 */
export async function verifyExportEmailCode(
  db: ExportDatabase, input: { purpose: ExportPurpose; sessionId: string; bindingId: string; code: unknown }, now = new Date(),
): Promise<boolean> {
  if (typeof input.code !== 'string' || !/^\d{6}$/.test(input.code)) return false;
  const identifier = exportCodeIdentifier(input.purpose, input.sessionId, input.bindingId);
  const digest = stepUpCodeDigest(identifier, input.code);
  const rows = await db.$queryRaw<Array<{ matched: boolean; expired: boolean; exhausted: boolean }>>`
    WITH target AS (
      SELECT "id", "value", "expiresAt" FROM "verification"
       WHERE "identifier" = ${identifier}
       ORDER BY "createdAt" DESC LIMIT 1 FOR UPDATE
    ),
    graded AS (
      SELECT "id",
             "expiresAt" <= ${now} AS expired,
             regexp_replace("value", ':[0-9]+$', '') AS code_digest,
             regexp_replace("value", ':[0-9]+$', '') = ${digest} AS matched,
             COALESCE(substring("value" FROM ':([0-9]+)$'), '0')::int AS attempts,
             COALESCE(substring("value" FROM ':([0-9]+)$'), '0')::int >= ${CODE_ATTEMPTS}::int AS exhausted
        FROM target
    ),
    spent AS (
      DELETE FROM "verification"
       WHERE "identifier" = ${identifier}
         AND EXISTS (SELECT 1 FROM graded WHERE expired OR exhausted OR matched)
      RETURNING "id"
    ),
    counted AS (
      UPDATE "verification" AS v
         SET "value" = g.code_digest || ':' || (g.attempts + 1)::text, "updatedAt" = ${now}
        FROM graded g
       WHERE v."id" = g."id" AND NOT g.expired AND NOT g.exhausted AND NOT g.matched
      RETURNING v."id"
    )
    SELECT matched, expired, exhausted FROM graded
  `;
  const grade = rows[0];
  return !!grade && grade.matched && !grade.expired && !grade.exhausted;
}

// ---------------------------------------------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------------------------------------------

export type TwoFactorProof = {
  passkeyAssertion?: unknown;
  emailOtp?: unknown;
  totpCode?: unknown;
};

export type TwoFactorOutcome = { ok: true; factor1: string; factor2: string } | { ok: false; refusal: TwoFactorRefusal };

export type GateInput = {
  phase: 'request' | 'claim';
  user: { id: string; email: string; emailVerified: boolean };
  sessionId: string;
  binding: ExportBinding;
  /** Code identifier binding: the key id (request) or the export id (claim). */
  codeBindingId: string;
  /** Factors must have matured by this instant: now - 24h (request) or requestedAt - 24h (claim). */
  maturityCutoff: Date;
  /** Claim only: the request used a passkey, so the claim must too. */
  requirePasskey?: boolean;
  exportId?: string | null;
  keyId?: string | null;
  proof: TwoFactorProof;
};

async function fail(db: ExportDatabase, input: GateInput, reason: string, now: Date, out: TwoFactorRefusal): Promise<TwoFactorOutcome> {
  await writeAuditEvent(db, {
    userId: input.user.id, exportId: input.exportId, keyId: input.keyId, eventType: '2FA_FAILED', actor: 'user_session',
    metadata: { phase: input.phase, reason },
  }, now);
  return { ok: false, refusal: out };
}

const INVALID = refusal(403, 'export_2fa_invalid', "That verification didn't work. Try again.");

export async function checkExportTwoFactor(
  db: ExportDatabase, tee: TeeClient, rp: RelyingParty, input: GateInput, now = new Date(),
): Promise<TwoFactorOutcome> {
  const { proof } = input;
  if (await exportTwoFactorLocked(db, input.user.id, now)) {
    return { ok: false, refusal: refusal(429, 'export_2fa_locked', 'Too many failed attempts. Try again in an hour.') };
  }
  const inventory = await factorInventory(db, input.user, input.maturityCutoff);
  if (!inventory.emailDeliverable) {
    return { ok: false, refusal: refusal(403, 'email_undeliverable_for_export', 'Export alerts must reach your email first. Update or re-enable your email address.') };
  }
  const passkeyPolicy = input.phase === 'request' ? inventory.stepUpPasskeys.length > 0 : input.requirePasskey === true;
  const subject = { userId: input.user.id, sessionId: input.sessionId };

  let factor1: string;
  let factor2: string;
  if (passkeyPolicy) {
    if (inventory.maturePasskeys.length === 0) {
      return { ok: false, refusal: refusal(403, 'factor_maturing', 'Your passkey can be used for exports 24 hours after it was added.', {
        eligibleAt: inventory.nextEligibleAt?.toISOString(),
      }) };
    }
    if (proof.passkeyAssertion === undefined || proof.passkeyAssertion === null) {
      return { ok: false, refusal: refusal(403, 'passkey_required', 'Confirm with your passkey.') };
    }
    // A bounced mailbox must prove delivery again: only a delivered code does that.
    if (inventory.emailBounced && typeof proof.emailOtp !== 'string') {
      return { ok: false, refusal: refusal(403, 'email_undeliverable_for_export', 'Recent alerts to your email bounced. Confirm with an email code.') };
    }
    // Passkey first: a failed tap never costs a code attempt.
    const passkey = await verifyExportPasskey(db, subject, input.binding, proof.passkeyAssertion, input.maturityCutoff, rp, now);
    if (passkey.result !== 'verified') {
      const out = passkey.result === 'not_step_up'
        ? refusal(403, 'passkey_not_step_up_capable', "This passkey can't confirm a key export.")
        : passkey.result === 'maturing' ? refusal(403, 'factor_maturing', 'This passkey was added too recently to confirm this export.') : INVALID;
      return fail(db, input, `passkey_${passkey.result}`, now, out);
    }
    factor1 = `passkey:${passkey.passkeyId}`;
    const hasCode = typeof proof.emailOtp === 'string';
    const hasTotp = typeof proof.totpCode === 'string';
    if (!hasCode && !hasTotp) return { ok: false, refusal: refusal(403, 'export_2fa_required', 'Enter the code from your email or authenticator app.') };
    if (hasCode) {
      if (!await verifyExportEmailCode(db, { purpose: input.binding.purpose, sessionId: input.sessionId, bindingId: input.codeBindingId, code: proof.emailOtp }, now)) {
        return fail(db, input, 'email_code_invalid', now, INVALID);
      }
      factor2 = 'email_otp';
    } else {
      const totp = await checkTotpCode(db, tee, input.user.id, proof.totpCode, now, { matureBy: input.maturityCutoff });
      if (totp !== 'verified') return totpFailure(db, input, totp, now);
      factor2 = 'totp';
    }
  } else {
    // No passkey: never one factor. Email code (B) and authenticator app (C), both required.
    if (!inventory.totpMature) {
      return { ok: false, refusal: inventory.totpVerifiedAt
        ? refusal(403, 'factor_maturing', 'Your authenticator app can be used for exports 24 hours after it was added.', { eligibleAt: inventory.nextEligibleAt?.toISOString() })
        : refusal(403, 'second_factor_required', 'Add a passkey or an authenticator app before exporting a key.') };
    }
    if (typeof proof.emailOtp !== 'string' || typeof proof.totpCode !== 'string') {
      return { ok: false, refusal: refusal(403, 'export_2fa_required', 'Enter the code from your email and from your authenticator app.') };
    }
    if (!await verifyExportEmailCode(db, { purpose: input.binding.purpose, sessionId: input.sessionId, bindingId: input.codeBindingId, code: proof.emailOtp }, now)) {
      return fail(db, input, 'email_code_invalid', now, INVALID);
    }
    factor1 = 'email_otp';
    const totp = await checkTotpCode(db, tee, input.user.id, proof.totpCode, now, { matureBy: input.maturityCutoff });
    if (totp !== 'verified') return totpFailure(db, input, totp, now);
    factor2 = 'totp';
  }
  if (factor1 === 'email_otp' || factor2 === 'email_otp') {
    if (inventory.emailBounced) await writeAuditEvent(db, { userId: input.user.id, eventType: 'EMAIL_REVERIFIED', actor: 'user_session' }, now);
  }
  return { ok: true, factor1, factor2 };
}

async function totpFailure(db: ExportDatabase, input: GateInput, result: string, now: Date): Promise<TwoFactorOutcome> {
  if (result === 'locked') return fail(db, input, 'totp_locked', now, refusal(429, 'export_2fa_locked', 'Too many wrong codes. Try again in an hour.'));
  if (result === 'maturing') return { ok: false, refusal: refusal(403, 'factor_maturing', 'Your authenticator app was added too recently to confirm this export.') };
  if (result === 'absent') return { ok: false, refusal: refusal(403, 'second_factor_required', 'Add an authenticator app or use an email code.') };
  return fail(db, input, 'totp_invalid', now, INVALID);
}
