// TC-3442: an approval can need a passkey assertion bound to the exact request.
//
// The account's `passkeyApprovalMode` says which approvals: ALWAYS (every one), SENSITIVE (the ones the review
// screen marks Sensitive, plus requests that cannot be classified, plus grants of signing power used later without a
// button) or NEVER. The mode only applies while the account has a passkey that counts for step-up (TC-1198): only
// such a passkey can confirm an approval, so a passkey enrolled on a session alone never can.
//
// Binding: the WebAuthn challenge is a hash over the route's purpose, the user, the session, the digest of the exact
// request and a random nonce. The challenge is stored in `verification`, lives five minutes, and is spent before the
// assertion is checked, so it can confirm one request once. The assertion approves this request only. A verified
// assertion also records on the session that a passkey was used (`lastPasskeyAt` only, see `markSessionPasskeyUse`),
// which grants no step-up.

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';
import { decodeHexUtf8, parseCapabilityReview, parseSiweChainId } from '@openkey/capability-review';
import type { PrismaClient } from '@openkey/db';
import { log } from '../log';
import { issuedSession, markSessionPasskeyUse } from './passkey-freshness';

export const PASSKEY_APPROVAL_MODES = ['ALWAYS', 'SENSITIVE', 'NEVER'] as const;
export type PasskeyApprovalMode = (typeof PASSKEY_APPROVAL_MODES)[number];
export type ApprovalSensitivity = 'sensitive' | 'standard';

const MODE_RANK: Record<PasskeyApprovalMode, number> = { NEVER: 0, SENSITIVE: 1, ALWAYS: 2 };

export function parsePasskeyApprovalMode(value: unknown): PasskeyApprovalMode | null {
  return typeof value === 'string' && (PASSKEY_APPROVAL_MODES as readonly string[]).includes(value)
    ? value as PasskeyApprovalMode
    : null;
}

/** True when `to` asks for a passkey on fewer approvals than `from`. */
export function lowersPasskeyApprovalMode(from: PasskeyApprovalMode, to: PasskeyApprovalMode): boolean {
  return MODE_RANK[to] < MODE_RANK[from];
}

export function passkeyApprovalRequired(mode: PasskeyApprovalMode, sensitivity: ApprovalSensitivity): boolean {
  return mode === 'ALWAYS' || (mode === 'SENSITIVE' && sensitivity === 'sensitive');
}

type ApprovalDatabase = Pick<PrismaClient, 'user' | 'passkey' | 'verification' | 'session' | '$transaction'>;

/** The stored mode, and the mode in force: NEVER while the account has no passkey that counts for step-up. */
export async function passkeyApprovalModes(
  db: Pick<PrismaClient, 'user' | 'passkey'>, userId: string,
): Promise<{ mode: PasskeyApprovalMode; effectiveMode: PasskeyApprovalMode; stepUpPasskeys: number } | null> {
  const [user, stepUpPasskeys] = await Promise.all([
    db.user.findUnique({ where: { id: userId }, select: { passkeyApprovalMode: true } }),
    db.passkey.count({ where: { userId, countsForStepUp: true } }),
  ]);
  if (!user) return null;
  // An unknown stored value (the column has a CHECK) fails closed to the strictest mode.
  const mode = parsePasskeyApprovalMode(user.passkeyApprovalMode) ?? 'ALWAYS';
  return { mode, effectiveMode: stepUpPasskeys > 0 ? mode : 'NEVER', stepUpPasskeys };
}

function siweSensitivity(text: string, signerAddress: string): ApprovalSensitivity | null {
  // No manifest and no requester: severity is structural only, so nothing the app says can lower it.
  const model = parseCapabilityReview({
    message: text,
    signer: { label: 'OpenKey', address: signerAddress, chainId: parseSiweChainId(text) ?? 1, provenance: 'managed' },
    editable: false,
    metadataTrust: { status: 'unsigned', reason: 'server classification' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: '', verifiedOrigin: null, appId: null, manifestName: null, manifestNameProvenance: 'none',
      manifestId: null, manifestIdProvenance: 'none', manifestDigest: null, domainWarning: false, originWarning: false,
    },
  });
  if (model.protocol === 'legacy-message') return null;
  if (model.protocol !== 'siwe-plain' && model.protocol !== 'tinycloud-siwe-recap') return 'sensitive';
  return model.permissions.some((grant) => grant.severity === 'sensitive') ? 'sensitive' : 'standard';
}

/**
 * Sensitivity of a message as the signer will cover it. A SIWE message is as sensitive as its most sensitive grant,
 * by the classifier the review screen uses. Anything else (plain text, bytes) cannot be classified and is sensitive.
 * `0x` hex is read both as written and as UTF-8, like the other signing guards.
 */
export function messageApprovalSensitivity(message: string, signerAddress: string): ApprovalSensitivity {
  const candidates = [message];
  const decoded = decodeHexUtf8(message);
  if (decoded !== null) candidates.push(decoded);
  const results = candidates.map((text) => siweSensitivity(text, signerAddress));
  if (results.every((result) => result === null)) return 'sensitive';
  return results.includes('sensitive') ? 'sensitive' : 'standard';
}

/** Digest of the parts that identify one request. Each part is length-prefixed, so parts cannot run together. */
export function approvalRequestDigest(...parts: string[]): string {
  const hash = createHash('sha256');
  for (const part of parts) {
    const bytes = Buffer.from(part, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    hash.update(length).update(bytes);
  }
  return hash.digest('hex');
}

/** What one approval is bound to: the route's purpose and the digest of the exact request. */
export type ApprovalBinding = { purpose: string; requestDigest: string };
/**
 * Who approves: the account and the session the challenge is bound to. Routes behind the session middleware always
 * have a session; without one no challenge is issued and no assertion verifies, so an approval that needs the passkey
 * is refused.
 */
export type ApprovalSubject = { sessionId: string | null; userId: string };
export type RelyingParty = { rpID: string; origin: string };

export function relyingParty(): RelyingParty {
  return { rpID: process.env.WEBAUTHN_RP_ID!, origin: process.env.WEBAUTHN_ORIGIN! };
}

const CHALLENGE_DOMAIN = 'openkey-approval-v1';
const CHALLENGE_PREFIX = 'openkey-approval-passkey';
export const APPROVAL_PASSKEY_TTL_MS = 5 * 60 * 1000;
const MAX_LIVE_CHALLENGES_PER_SESSION = 16;

const sha256 = (value: string) => createHash('sha256').update(value).digest('base64url');
const sessionPrefix = (sessionId: string) => `${CHALLENGE_PREFIX}:${sessionId}:`;

export type ApprovalPasskeyOffer = { challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON };

/** A challenge for one request, or null when the account has no passkey that counts for step-up. */
export async function createApprovalPasskeyChallenge(
  db: ApprovalDatabase, subject: ApprovalSubject, binding: ApprovalBinding, rp = relyingParty(), now = new Date(),
): Promise<ApprovalPasskeyOffer | null> {
  if (subject.sessionId === null) return null;
  const passkeys = await db.passkey.findMany({
    where: { userId: subject.userId, countsForStepUp: true }, select: { credentialID: true, transports: true },
  });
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
    allowCredentials: passkeys.map((passkey) => ({
      id: passkey.credentialID,
      transports: passkey.transports ? passkey.transports.split(',') as AuthenticatorTransportFuture[] : undefined,
    })),
  });
  const challengeToken = randomBytes(32).toString('base64url');
  const prefix = sessionPrefix(subject.sessionId);
  await db.$transaction(async (tx) => {
    await tx.verification.deleteMany({ where: { identifier: { startsWith: prefix }, expiresAt: { lte: now } } });
    const live = await tx.verification.findMany({
      where: { identifier: { startsWith: prefix } }, orderBy: { createdAt: 'desc' }, select: { id: true },
      skip: MAX_LIVE_CHALLENGES_PER_SESSION - 1,
    });
    if (live.length > 0) await tx.verification.deleteMany({ where: { id: { in: live.map((row) => row.id) } } });
    await tx.verification.create({ data: {
      id: randomUUID(),
      identifier: `${prefix}${sha256(challengeToken)}`,
      userId: subject.userId,
      value: JSON.stringify({ challenge: options.challenge, ...binding }),
      expiresAt: new Date(now.getTime() + APPROVAL_PASSKEY_TTL_MS),
    } });
  });
  return { challengeToken, options };
}

export type ApprovalPasskeyResult = 'verified' | 'invalid' | 'not_step_up';

/** Checks an assertion for this request, spending its challenge whatever the outcome. */
export async function verifyApprovalPasskey(
  db: ApprovalDatabase, subject: ApprovalSubject, binding: ApprovalBinding, assertion: unknown,
  rp = relyingParty(), now = new Date(),
): Promise<ApprovalPasskeyResult> {
  const body = assertion as { challengeToken?: unknown; response?: unknown } | null | undefined;
  const response = body?.response as AuthenticationResponseJSON | undefined;
  if (typeof body?.challengeToken !== 'string' || !response || typeof response !== 'object' || typeof response.id !== 'string'
    || subject.sessionId === null) {
    return 'invalid';
  }
  const identifier = `${sessionPrefix(subject.sessionId)}${sha256(body.challengeToken)}`;
  const row = await db.verification.findFirst({ where: { identifier, userId: subject.userId, expiresAt: { gt: now } } });
  if (!row) return 'invalid';
  const consumed = await db.verification.deleteMany({ where: { id: row.id, identifier, value: row.value } });
  if (consumed.count !== 1) return 'invalid';
  const stored = JSON.parse(row.value) as { challenge: string } & ApprovalBinding;
  if (stored.purpose !== binding.purpose || stored.requestDigest !== binding.requestDigest) return 'invalid';

  const passkey = await db.passkey.findFirst({ where: { credentialID: response.id, userId: subject.userId } });
  if (!passkey) return 'invalid';
  if (!passkey.countsForStepUp) return 'not_step_up';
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
  if (!verification?.verified || verification.authenticationInfo.userVerified !== true) return 'invalid';
  await db.passkey.update({ where: { id: passkey.id }, data: { counter: verification.authenticationInfo.newCounter } });
  return 'verified';
}

export const PASSKEY_APPROVAL_REQUIRED = {
  error: 'This approval needs your passkey. Tap Approve to try again.',
  code: 'passkey_approval_required',
} as const;
export const PASSKEY_APPROVAL_INVALID = {
  error: "Your passkey didn't confirm this. Tap Approve to try again.",
  code: 'passkey_approval_invalid',
} as const;
// A passkey enrolled without step-up gets the same words as any assertion that did not confirm; the code tells them apart.
export const PASSKEY_APPROVAL_NOT_STEP_UP = {
  error: PASSKEY_APPROVAL_INVALID.error,
  code: 'passkey_not_step_up_capable',
} as const;

export type ApprovalPasskeyRefusal =
  | typeof PASSKEY_APPROVAL_REQUIRED | typeof PASSKEY_APPROVAL_INVALID | typeof PASSKEY_APPROVAL_NOT_STEP_UP;

/** Does this approval need a passkey under the account's mode in force? */
export async function approvalNeedsPasskey(
  db: ApprovalDatabase, userId: string, sensitivity: ApprovalSensitivity,
): Promise<boolean> {
  // Without a passkey that counts for step-up the mode in force is NEVER, whatever is stored.
  if (await db.passkey.count({ where: { userId, countsForStepUp: true } }) === 0) return false;
  const user = await db.user.findUnique({ where: { id: userId }, select: { passkeyApprovalMode: true } });
  // An account that cannot be read is not approved here; an unknown stored value is the strictest mode.
  const mode = user ? parsePasskeyApprovalMode(user.passkeyApprovalMode) ?? 'ALWAYS' : 'ALWAYS';
  return passkeyApprovalRequired(mode, sensitivity);
}

export type ApprovalPasskeyOptions = {
  /**
   * The client reports that its runtime does not support WebAuthn passkeys, such as Electron. The report is honoured
   * only for a session that was not created with a passkey (see `unsupportedRuntimeFallbackApplies`). Only
   * authorization and signing routes pass this option; account-management routes omit it.
   */
  passkeyUnsupported?: boolean;
};

/**
 * Whether an approval may go ahead on the authenticated session alone. This holds when the route passed
 * `passkeyUnsupported`, the request carries no assertion, and the current session row has no `lastPasskeyAt`.
 * `lastPasskeyAt` is the record that a session was created with a passkey (step-up reads it together with
 * `lastPasskeyId`). A session created with a passkey, or a session row that cannot be read, needs the assertion.
 */
export async function unsupportedRuntimeFallbackApplies(
  db: ApprovalDatabase, subject: ApprovalSubject, options: ApprovalPasskeyOptions | undefined, assertion: unknown,
): Promise<boolean> {
  if (options?.passkeyUnsupported !== true || subject.sessionId === null) return false;
  if (assertion !== undefined && assertion !== null) return false;
  const session = await db.session.findFirst({
    where: { id: subject.sessionId, userId: subject.userId },
    select: { lastPasskeyAt: true },
  });
  return session !== null && session.lastPasskeyAt === null;
}

/**
 * The gate a route runs before it unseals a key: null when the approval may go ahead, else the refusal body (403).
 * Only the outcome is logged, never the assertion.
 */
export async function checkApprovalPasskey(
  db: ApprovalDatabase, subject: ApprovalSubject, binding: ApprovalBinding, sensitivity: ApprovalSensitivity,
  assertion: unknown, rp = relyingParty(), now = new Date(), options?: ApprovalPasskeyOptions,
): Promise<ApprovalPasskeyRefusal | null> {
  if (!await approvalNeedsPasskey(db, subject.userId, sensitivity)) return null;
  if (await unsupportedRuntimeFallbackApplies(db, subject, options, assertion)) {
    // The runtime has no WebAuthn support and the session was not created with a passkey,
    // so the authenticated session stands in for the passkey prompt.
    log('info', 'approval_passkey_unsupported_runtime');
    return null;
  }
  if (assertion === undefined || assertion === null) {
    log('info', 'approval_passkey_refused', PASSKEY_APPROVAL_REQUIRED.code);
    return PASSKEY_APPROVAL_REQUIRED;
  }
  const result = await verifyApprovalPasskey(db, subject, binding, assertion, rp, now);
  if (result === 'verified') {
    if (subject.sessionId !== null) await markSessionPasskeyUse(db, subject.sessionId, subject.userId, now);
    log('info', 'approval_passkey_verified');
    return null;
  }
  const refusal = result === 'not_step_up' ? PASSKEY_APPROVAL_NOT_STEP_UP : PASSKEY_APPROVAL_INVALID;
  log('info', 'approval_passkey_refused', refusal.code);
  return refusal;
}

/**
 * What an approval screen receives with its preview: whether Approve needs the passkey and, when it does, the
 * challenge for this request, so the tap goes straight to the passkey prompt.
 */
export async function approvalPasskeyOffer(
  db: ApprovalDatabase, subject: ApprovalSubject, binding: ApprovalBinding, sensitivity: ApprovalSensitivity,
  rp = relyingParty(), now = new Date(),
): Promise<{ required: false } | ({ required: true } & ApprovalPasskeyOffer)> {
  if (!await approvalNeedsPasskey(db, subject.userId, sensitivity)) return { required: false };
  const offer = await createApprovalPasskeyChallenge(db, subject, binding, rp, now);
  // No offer means the passkey that counts was removed since the mode was read, or there is no session; the route
  // then refuses the approval without an assertion, failing closed.
  return offer ? { required: true, ...offer } : { required: false };
}

/** How long a passkey sign-in made for one request covers that request's Approve. */
export const FLOW_PASSKEY_MAX_AGE_MS = 5 * 60 * 1000;
const FLOW_PREFIX = 'openkey-flow-passkey';
/** A native request id is 24 random bytes in base64url (par.ts). */
const FLOW_REQUEST_ID = /^[A-Za-z0-9_-]{32}$/;
/**
 * A web sign pop-up or iframe names its own flow: the sign page draws 24 random bytes in base64url under a `w.`
 * prefix. The prefix keeps web ids apart from native request ids, which are checked against a stored request.
 */
const WEB_FLOW_ID = /^w\.[A-Za-z0-9_-]{32}$/;
/** Header a sign-in page sets on its passkey sign-in: the native request or web sign flow it was opened for. */
export const FLOW_PASSKEY_HEADER = 'x-openkey-passkey-flow';
const isFlowId = (flowId: string) => FLOW_REQUEST_ID.test(flowId) || WEB_FLOW_ID.test(flowId);
// The session id is server-issued and the flow id is checked against the two shapes above, so no caller text shapes
// this identifier or collides with another verification row.
const flowIdentifier = (sessionId: string, flowId: string) => `${FLOW_PREFIX}:${sessionId}:${flowId}`;

/**
 * The web flow id a sign page's request names in the flow header, or null for no header or any other value. Only the
 * web sign routes read it; a native request id sent here names no web flow.
 */
export function webFlowIdFromHeader(value: string | null | undefined): string | null {
  return typeof value === 'string' && WEB_FLOW_ID.test(value) ? value : null;
}

/**
 * Which gate let an approval through, recorded on the approval for audit.
 * `UNSUPPORTED_RUNTIME` means the client reported that its runtime does not support WebAuthn passkeys and the
 * session was not created with a passkey, so the authenticated session stood in for the passkey prompt.
 */
export type ApprovalPasskeyMethod = 'NOT_REQUIRED' | 'FLOW_PASSKEY' | 'REQUEST_PASSKEY' | 'UNSUPPORTED_RUNTIME';

/** The user-verified flag (bit 2) of a WebAuthn authenticatorData, base64url. The signature covers it. */
function authenticatorDataVerified(authenticatorData: unknown): boolean {
  if (typeof authenticatorData !== 'string') return false;
  const bytes = Buffer.from(authenticatorData, 'base64url');
  return bytes.length >= 37 && (bytes[32]! & 0x04) !== 0;
}

/**
 * One passkey per interaction: records that this session signed in with a passkey FOR this flow (`flowId`: the
 * native request the sign-in page was opened from, or the web sign flow a sign pop-up or iframe drew). The
 * sign-in's own assertion is the proof of presence,
 * so that request's Approve, and only that one, asks for nothing more for five minutes. Nothing is recorded unless
 * the assertion was user-verified by a passkey that counts for step-up (the bar an approval passkey meets), and
 * the request exists, is RESOLVED (the state /authorize leaves it in before it sends the user to sign in), has a
 * known kind, is unowned or this user's, and began before this assertion.
 */
export async function recordFlowPasskey(
  db: Pick<PrismaClient, 'passkey' | 'verification' | 'tinyCloudNativeRequest'>,
  input: { userId: string; sessionId: string; flowId: string; credentialId: string; userVerified: boolean }, now = new Date(),
): Promise<boolean> {
  if (!input.userVerified || !isFlowId(input.flowId)) return false;
  // A native flow names a pending native request; a web flow is drawn by the sign page and has no stored row, so
  // its cover rests on the user-verified step-up passkey and the session the sign-in issued alone.
  if (!WEB_FLOW_ID.test(input.flowId)) {
    const request = await db.tinyCloudNativeRequest.findUnique({
      where: { id: input.flowId }, select: { status: true, kind: true, userId: true, createdAt: true, expiresAt: true },
    });
    if (!request || request.status !== 'RESOLVED' || (request.kind !== 'SIGNIN' && request.kind !== 'STEPUP')
      || (request.userId !== null && request.userId !== input.userId)
      || request.createdAt.getTime() > now.getTime() || request.expiresAt.getTime() <= now.getTime()) return false;
  }
  const passkey = await db.passkey.findFirst({
    where: { credentialID: input.credentialId, userId: input.userId, countsForStepUp: true }, select: { id: true },
  });
  if (!passkey) return false;
  const identifier = flowIdentifier(input.sessionId, input.flowId);
  await db.verification.deleteMany({ where: { identifier } });
  await db.verification.create({ data: {
    id: randomUUID(), identifier, userId: input.userId, value: passkey.id, expiresAt: new Date(now.getTime() + FLOW_PASSKEY_MAX_AGE_MS),
  } });
  return true;
}

/**
 * Better Auth's after hook for a passkey sign-in that names a request. A sign-in must never fail because the flow
 * record could not be written, so nothing here throws; without the record Approve simply asks for its own passkey.
 */
export async function recordFlowPasskeyAfterHook(
  db: Pick<PrismaClient, 'passkey' | 'verification' | 'tinyCloudNativeRequest'>,
  returned: unknown, flowId: string | null | undefined, body: unknown, now = new Date(),
): Promise<Record<string, never>> {
  if (!flowId) return {};
  try {
    const session = await issuedSession(returned);
    const response = (body as { response?: { id?: unknown; response?: { authenticatorData?: unknown } } } | undefined)?.response;
    if (session && typeof response?.id === 'string') {
      await recordFlowPasskey(db, {
        ...session, flowId, credentialId: response.id, userVerified: authenticatorDataVerified(response.response?.authenticatorData),
      }, now);
    }
  } catch {
    log('warn', 'approval_passkey_flow_record_failed');
  }
  return {};
}

/**
 * Did this session sign in with a passkey for this flow, within five minutes? Nothing else covers it: the row
 * names the session that signed in, the user and the flow, and a request without a flow id is never covered.
 */
export async function flowPasskeyCovers(
  db: Pick<PrismaClient, 'verification'>, subject: ApprovalSubject, flowId: string | null, now = new Date(),
): Promise<boolean> {
  if (subject.sessionId === null || flowId === null || !isFlowId(flowId)) return false;
  const row = await db.verification.findFirst({
    where: { identifier: flowIdentifier(subject.sessionId, flowId), userId: subject.userId, expiresAt: { gt: now } }, select: { id: true },
  });
  return row !== null;
}

/** Ends every session's cover for a flow when it is approved or denied, so none can outlive the decision. */
export async function clearFlowPasskey(db: Pick<PrismaClient, 'verification'>, flowId: string | null): Promise<void> {
  if (flowId === null || !isFlowId(flowId)) return;
  await db.verification.deleteMany({ where: { identifier: { startsWith: `${FLOW_PREFIX}:`, endsWith: `:${flowId}` } } });
}

/** Ends the cover this session holds for one web sign flow, when the sign page is cancelled or closed. */
export async function releaseFlowPasskey(
  db: Pick<PrismaClient, 'verification'>, subject: ApprovalSubject, flowId: string | null,
): Promise<void> {
  if (subject.sessionId === null || flowId === null || !isFlowId(flowId)) return;
  await db.verification.deleteMany({ where: { identifier: flowIdentifier(subject.sessionId, flowId), userId: subject.userId } });
}

/**
 * `checkApprovalPasskey` for a request whose sign-in was started from it (`flowId`): a passkey sign-in made for this
 * request counts as the approval's passkey. Says which gate let it through, so the approval can record it. Only
 * such routes call this. The approvals that always ask (lowering the setting, manage-key mode, enabling an app,
 * account deletion, passkey enrolment, key export or recovery) call `checkApprovalPasskey` and never see a
 * sign-in's passkey.
 */
export async function checkApprovalPasskeyInFlow(
  db: ApprovalDatabase, subject: ApprovalSubject, binding: ApprovalBinding, sensitivity: ApprovalSensitivity,
  assertion: unknown, flowId: string | null, rp = relyingParty(), now = new Date(), options?: ApprovalPasskeyOptions,
): Promise<{ refusal: ApprovalPasskeyRefusal } | { refusal: null; method: ApprovalPasskeyMethod }> {
  if (!await approvalNeedsPasskey(db, subject.userId, sensitivity)) return { refusal: null, method: 'NOT_REQUIRED' };
  if (await flowPasskeyCovers(db, subject, flowId, now)) {
    log('info', 'approval_passkey_flow_covered');
    return { refusal: null, method: 'FLOW_PASSKEY' };
  }
  if (await unsupportedRuntimeFallbackApplies(db, subject, options, assertion)) {
    // The runtime has no WebAuthn support and the session was not created with a passkey,
    // so the authenticated session stands in for the passkey prompt.
    log('info', 'approval_passkey_unsupported_runtime');
    return { refusal: null, method: 'UNSUPPORTED_RUNTIME' };
  }
  const refusal = await checkApprovalPasskey(db, subject, binding, sensitivity, assertion, rp, now);
  return refusal ? { refusal } : { refusal: null, method: 'REQUEST_PASSKEY' };
}

/**
 * `checkApprovalPasskeyInFlow` for the web sign routes: the cover that lets the approval through is spent by the check
 * itself, one delete that reports whether this call removed the row, so of two parallel approvals exactly one passes on
 * the cover and the other needs its own passkey. A cover that is gone or expired falls back to the approval's own
 * assertion. The offers stay read-only (`approvalPasskeyOfferInFlow`).
 */
export async function checkApprovalPasskeySpendingFlow(
  db: ApprovalDatabase, subject: ApprovalSubject, binding: ApprovalBinding, sensitivity: ApprovalSensitivity,
  assertion: unknown, flowId: string | null, rp = relyingParty(), now = new Date(), options?: ApprovalPasskeyOptions,
): Promise<{ refusal: ApprovalPasskeyRefusal } | { refusal: null; method: ApprovalPasskeyMethod }> {
  if (!await approvalNeedsPasskey(db, subject.userId, sensitivity)) return { refusal: null, method: 'NOT_REQUIRED' };
  if (subject.sessionId !== null && flowId !== null && isFlowId(flowId)) {
    const spent = await db.verification.deleteMany({
      where: { identifier: flowIdentifier(subject.sessionId, flowId), userId: subject.userId, expiresAt: { gt: now } },
    });
    if (spent.count === 1) {
      log('info', 'approval_passkey_flow_covered');
      return { refusal: null, method: 'FLOW_PASSKEY' };
    }
  }
  if (await unsupportedRuntimeFallbackApplies(db, subject, options, assertion)) {
    // The runtime has no WebAuthn support and the session was not created with a passkey,
    // so the authenticated session stands in for the passkey prompt.
    log('info', 'approval_passkey_unsupported_runtime');
    return { refusal: null, method: 'UNSUPPORTED_RUNTIME' };
  }
  const refusal = await checkApprovalPasskey(db, subject, binding, sensitivity, assertion, rp, now);
  return refusal ? { refusal } : { refusal: null, method: 'REQUEST_PASSKEY' };
}

/**
 * `approvalPasskeyOffer` for the same kind of route: no challenge when this request's own sign-in already counts. An
 * offer waived by a web sign flow's cover carries `flowCover: true`, so the sign page can hold the cover to its
 * visibility check; a native request's cover and an offer waived by the setting carry no marker.
 */
export async function approvalPasskeyOfferInFlow(
  db: ApprovalDatabase, subject: ApprovalSubject, binding: ApprovalBinding, sensitivity: ApprovalSensitivity,
  flowId: string | null, rp = relyingParty(), now = new Date(),
): Promise<{ required: false; flowCover?: true } | ({ required: true } & ApprovalPasskeyOffer)> {
  if (await approvalNeedsPasskey(db, subject.userId, sensitivity) && await flowPasskeyCovers(db, subject, flowId, now)) {
    return flowId !== null && WEB_FLOW_ID.test(flowId) ? { required: false, flowCover: true } : { required: false };
  }
  return approvalPasskeyOffer(db, subject, binding, sensitivity, rp, now);
}
