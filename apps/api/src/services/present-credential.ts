// presentCredential: OpenKey reads the owner's held email credentials, verifies a new one with OpenCredentials when
// needed, and signs the presentation a site asked for, in one consent screen.
//
// Every signature is over bytes this module composes from fixed templates, never over bytes a caller sends:
//   - the held presentation sign-in (`buildHeldPresentationSiwe`), its expiry at most three minutes away;
//   - the owner-access sign-in (`composeOwnerAccessMessage`) from the site's challenge fields;
//   - the account binding OpenCredentials asks for while it issues a credential (checked before it is signed).
// Each one passes the account's passkey setting first (`checkApprovalPasskey`), at the sensitivity the live
// classifier gives the exact bytes. Verifying a new email takes one passkey assertion, at `/acquire-complete`, bound to
// everything that step does.
//
// State lives in memory for at most five minutes and is used once: the prepared request (the records read for the
// screen) and the pending email verification. Credentials are read and written in their own short sessions
// (credentials-space-client.ts).
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { getAddress, hexToBytes, isAddress, type Hex } from 'viem';
import {
  composeOwnerAccessMessage,
  OWNER_ACCESS_NONCE,
  parseCredentialSigningMessage,
  ACCOUNT_BINDING_DOMAIN,
} from '@openkey/capability-review';
import {
  assertValidAudience,
  buildHeldPresentationSiwe,
  createHeldCredentialRecord,
  heldRecordKey,
  normaliseEmail,
  parseIssuerSet,
  readValidHeldRecords,
  sdHash,
  selectDisclosures,
  verifyHeldEmailCredential,
  type AcceptedIssuer,
  type HeldStoreReader,
  type IssuerSet,
} from '@tinycloud/sdk-core-credentials/held-credentials';
import type {
  EmailProofPending,
  EmailProofResult,
  HolderSigner,
} from '@tinycloud/node-sdk-credentials/credentials';
import {
  APPROVAL_PASSKEY_TTL_MS,
  approvalRequestDigest,
  messageApprovalSensitivity,
  type ApprovalBinding,
  type ApprovalPasskeyRefusal,
  type ApprovalSensitivity,
  type ApprovalSubject,
} from './approval-passkey';
import type { CredentialsSpaceLocation } from './credentials-space-client';

// ---------------------------------------------------------------------------------------------------------------------
// Pins

/** The OpenCredentials witness: the only origin an email verification talks to. */
export const PRESENT_CREDENTIAL_WITNESS_ORIGIN = 'https://witness.credentials.org';
export const PRESENT_CREDENTIAL_ACQUISITIONS_URL = `${PRESENT_CREDENTIAL_WITNESS_ORIGIN}/v1/acquisitions`;
export const EMAIL_VERIFICATION_CONTEXT_HEADER = 'X-OpenKey-Request-Context';
export const EMAIL_VERIFICATION_CONTEXT_ISSUER = 'https://api.openkey.so/api/auth';
export const EMAIL_VERIFICATION_CONTEXT_AUDIENCE = PRESENT_CREDENTIAL_WITNESS_ORIGIN;
export const EMAIL_VERIFICATION_CONTEXT_PURPOSE = 'email-verification-context/v1';
export const EMAIL_VERIFICATION_CONTEXT_REQUESTED_THROUGH = 'OpenKey';
export const EMAIL_VERIFICATION_CONTEXT_TTL_SECONDS = 60;

export interface EmailVerificationContextClaims {
  iss: typeof EMAIL_VERIFICATION_CONTEXT_ISSUER;
  aud: typeof EMAIL_VERIFICATION_CONTEXT_AUDIENCE;
  purpose: typeof EMAIL_VERIFICATION_CONTEXT_PURPOSE;
  jti: string;
  iat: number;
  exp: number;
  requestedBy: string;
  requestedThrough: typeof EMAIL_VERIFICATION_CONTEXT_REQUESTED_THROUGH;
  holderDid: string;
  emailSha256: string;
}

/**
 * Normalizes a requesting site hostname (bare host or https:// URL without port/path/trailing dot)
 * to lowercase ASCII DNS form, or returns null if invalid.
 */
export function normalizeRequestedByHost(audience: string): string | null {
  if (typeof audience !== 'string' || audience.length === 0 || /[^\x21-\x7e]/.test(audience)) {
    return null;
  }
  const lowered = audience.toLowerCase();
  const host = lowered.startsWith('https://') ? lowered.slice('https://'.length) : lowered;
  return DOMAIN.test(host) ? host : null;
}

/** Lowercase 64-hex SHA-256 digest of a canonical trimmed lowercase email address. */
export function emailVerificationSha256(email: string): string {
  return createHash('sha256').update(email.trim().toLowerCase(), 'utf8').digest('hex');
}

function withEmailVerificationContextHeader(base: typeof fetch, token: string): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
    const url = input instanceof Request ? input.url : String(input);
    if (method === 'POST' && url === PRESENT_CREDENTIAL_ACQUISITIONS_URL) {
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      headers.set(EMAIL_VERIFICATION_CONTEXT_HEADER, token);
      return await base(input, { ...init, headers });
    }
    return await base(input, init);
  }) as typeof fetch;
}
/** The account binding a new credential is issued under. */
export const PRESENT_CREDENTIAL_BINDING = Object.freeze({
  domain: ACCOUNT_BINDING_DOMAIN,
  audience: 'tinycloud://credentials',
  issuer: 'did:web:issuer.credentials.org',
});
export const PRESENT_CREDENTIAL_PROFILE = 'tinycloud.email-held/v1';
export const PRESENT_CREDENTIAL_VCT = 'opencredentials.email/v1';
/** The issuers a held email credential may come from: key and kid pinned here, never looked up. */
export const PRESENT_CREDENTIAL_ISSUER_SET = Object.freeze({
  format: 'tinycloud.credentials-issuers/v1',
  version: 1,
  issuers: [{
    issuerDid: 'did:web:issuer.credentials.org',
    kid: 'did:web:issuer.credentials.org#controller',
    alg: 'EdDSA',
    publicKey: 'eEJI4xEobto4HtQ7Pg9R1vBOwcpfGRTlXDG5QfqLnGQ',
    vcts: ['opencredentials.email/v1'],
    profiles: ['tinycloud.email-held/v1'],
    notBefore: '2020-01-01T00:00:00Z',
    retiredAt: null,
    notAfter: null,
  }],
});
export const PRESENT_CREDENTIAL_DID_METHODS = Object.freeze({ issuer: Object.freeze(['web']) });

let pinnedIssuerSet: IssuerSet | undefined;
export function presentCredentialIssuerSet(): IssuerSet {
  return (pinnedIssuerSet ??= parseIssuerSet(PRESENT_CREDENTIAL_ISSUER_SET, { didMethods: PRESENT_CREDENTIAL_DID_METHODS }));
}

/** A fetch that reaches the witness origin alone, with no redirects. */
export function pinnedWitnessFetch(
  base: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response> = (input, init) => globalThis.fetch(input, init),
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.origin !== PRESENT_CREDENTIAL_WITNESS_ORIGIN) throw new TypeError('This request is not for the credentials witness.');
    return await base(input, { ...init, redirect: 'error' });
  }) as typeof fetch;
}

// ---------------------------------------------------------------------------------------------------------------------
// Limits

/** How long a prepared request, and the pending verification it carries, lasts. */
export const PRESENT_CREDENTIAL_STATE_TTL_MS = APPROVAL_PASSKEY_TTL_MS;
/** Longest a held presentation sign-in stays valid. */
export const HELD_PRESENTATION_MAX_MS = 180_000;
/** An owner challenge may be issued at most this far ahead of OpenKey's clock. */
export const OWNER_CHALLENGE_SKEW_MS = 60_000;
/** Longest an owner challenge may run. */
export const OWNER_CHALLENGE_MAX_MS = 600_000;
export const OWNER_CHALLENGE_ID = /^[A-Za-z0-9_-]{16,64}$/;
const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const INTENT_ID = /^[A-Za-z0-9_-]{32}$/;
const RECORD_ID = /^[A-Za-z0-9_-]{43}$/;
const MAX_INTENTS_PER_USER = 8;
const MAX_DOMAINS = 50;
const MAX_ACCEPTED_ISSUERS = 8;

type Window = { max: number; windowMs: number };
export const PREPARE_RATE_LIMITS: readonly Window[] = [{ max: 20, windowMs: 60_000 }, { max: 200, windowMs: 60 * 60_000 }];
export const PREPARE_MAX_IN_FLIGHT_PER_USER = 2;
export const ACQUIRE_USER_RATE_LIMITS: readonly Window[] = [{ max: 5, windowMs: 15 * 60_000 }, { max: 20, windowMs: 24 * 60 * 60_000 }];
export const ACQUIRE_EMAIL_RATE_LIMITS: readonly Window[] = [{ max: 3, windowMs: 15 * 60_000 }, { max: 10, windowMs: 24 * 60 * 60_000 }];

/** A sliding-window limiter: one attempt is taken only when every window has room. */
export class AttemptLimiter {
  private readonly attempts = new Map<string, number[]>();
  constructor(private readonly windows: readonly Window[]) {}

  /** Whether `take` would succeed now, without taking an attempt. */
  allows(key: string, now: number): boolean {
    const recent = this.attempts.get(key) ?? [];
    return this.windows.every((window) => recent.filter((at) => now - at < window.windowMs).length < window.max);
  }

  take(key: string, now: number): boolean {
    const longest = Math.max(...this.windows.map((window) => window.windowMs));
    const recent = (this.attempts.get(key) ?? []).filter((at) => now - at < longest);
    for (const window of this.windows) {
      if (recent.filter((at) => now - at < window.windowMs).length >= window.max) {
        this.attempts.set(key, recent);
        return false;
      }
    }
    recent.push(now);
    this.attempts.set(key, recent);
    if (this.attempts.size > 10_000) {
      for (const [entry, times] of this.attempts) {
        if (times.every((at) => now - at >= longest)) this.attempts.delete(entry);
      }
    }
    return true;
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Requests

export type PresentRequirement =
  | { kind: 'emailDomain'; domains: string[]; claim: 'emailDomain'; acceptedIssuers: AcceptedIssuer[] }
  | { kind: 'exactEmail'; claim: 'email'; acceptedIssuers: AcceptedIssuer[] };

export type PresentCredentialErrorCode =
  | 'invalid_request'
  | 'issuer_not_allowed'
  | 'invalid_challenge'
  | 'challenge_expired'
  | 'request_ended'
  | 'external_key'
  | 'rate_limited'
  | 'email_not_allowed'
  | 'code_format'
  | 'code_rejected'
  | 'code_ended'
  | 'verify_unavailable'
  | 'not_presentable';

const ERROR_TEXT: Record<PresentCredentialErrorCode, string> = {
  invalid_request: 'This request is not one OpenKey can show.',
  issuer_not_allowed: 'This site asked for a credential issuer OpenKey does not accept.',
  invalid_challenge: 'The site sent a sign-in challenge OpenKey cannot use.',
  challenge_expired: "The site's sign-in challenge has ended. Try again from the site.",
  request_ended: 'This request has ended. Try again from the site.',
  external_key: 'This account signs in its own wallet.',
  rate_limited: 'Too many tries. Wait a few minutes, then try again.',
  email_not_allowed: "This site doesn't accept that email domain.",
  code_format: 'Enter the 8-digit code from the email.',
  code_rejected: "That code didn't match. Check the email and try again.",
  code_ended: 'That code has ended. Send a new code.',
  verify_unavailable: "Email verification isn't answering right now. Try again in a moment.",
  not_presentable: "This credential can't be shared with this site.",
};

const ERROR_STATUS: Record<PresentCredentialErrorCode, 400 | 404 | 409 | 410 | 429 | 502> = {
  invalid_request: 400,
  issuer_not_allowed: 400,
  invalid_challenge: 400,
  challenge_expired: 400,
  request_ended: 404,
  external_key: 409,
  rate_limited: 429,
  email_not_allowed: 400,
  code_format: 400,
  code_rejected: 400,
  code_ended: 410,
  verify_unavailable: 502,
  not_presentable: 400,
};

export class PresentCredentialError extends Error {
  readonly status: 400 | 404 | 409 | 410 | 429 | 502;
  constructor(readonly code: PresentCredentialErrorCode) {
    super(ERROR_TEXT[code]);
    this.name = 'PresentCredentialError';
    this.status = ERROR_STATUS[code];
  }
}

/** A passkey refusal: the route answers 403 with the refusal and a fresh offer for the same request. */
export class PresentCredentialPasskeyRefusal extends Error {
  constructor(readonly refusal: ApprovalPasskeyRefusal, readonly passkey: PasskeyOffer) {
    super(refusal.error);
    this.name = 'PresentCredentialPasskeyRefusal';
  }
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

function onlyKeys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(value).every((key) => allowed.includes(key));
}

/** The verified site authority (lowercase host[:port], no default port). */
export function checkedAudience(value: unknown): string {
  if (typeof value !== 'string' || value.length > 255) throw new PresentCredentialError('invalid_request');
  try {
    assertValidAudience(value);
  } catch {
    throw new PresentCredentialError('invalid_request');
  }
  return value;
}

/**
 * The accepted issuers, narrowed from the pinned set: an issuer or kid outside it is refused here, before anything is
 * looked up.
 */
function checkedAcceptedIssuers(value: unknown, issuerSet: IssuerSet): AcceptedIssuer[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ACCEPTED_ISSUERS) {
    throw new PresentCredentialError('invalid_request');
  }
  return value.map((entry) => {
    if (!isRecord(entry) || !onlyKeys(entry, ['issuerDid', 'kid'])) throw new PresentCredentialError('invalid_request');
    const { issuerDid, kid } = entry;
    if (typeof issuerDid !== 'string' || (kid !== undefined && typeof kid !== 'string')) {
      throw new PresentCredentialError('invalid_request');
    }
    if (!issuerDid.startsWith('did:web:')) throw new PresentCredentialError('issuer_not_allowed');
    const pinned = PRESENT_CREDENTIAL_ISSUER_SET.issuers.filter((issuer) => issuer.issuerDid === issuerDid);
    const allowed = pinned.some((issuer) => (kid === undefined || issuer.kid === kid)
      && issuerSet.resolveIssuer(issuer.issuerDid, issuer.kid) !== undefined);
    if (!allowed) throw new PresentCredentialError('issuer_not_allowed');
    return kid === undefined ? { issuerDid } : { issuerDid, kid };
  });
}

/** The one requirement a request carries, checked field by field. */
export function checkedRequirement(value: unknown, issuerSet: IssuerSet): PresentRequirement {
  if (!isRecord(value)) throw new PresentCredentialError('invalid_request');
  const { kind, profile, vct, discloseClaims, acceptedIssuers } = value;
  if (profile !== PRESENT_CREDENTIAL_PROFILE || vct !== PRESENT_CREDENTIAL_VCT || !Array.isArray(discloseClaims)) {
    throw new PresentCredentialError('invalid_request');
  }
  if (kind === 'emailDomain') {
    if (!onlyKeys(value, ['kind', 'profile', 'vct', 'domains', 'discloseClaims', 'acceptedIssuers'])) {
      throw new PresentCredentialError('invalid_request');
    }
    if (discloseClaims.length !== 1 || discloseClaims[0] !== 'emailDomain') throw new PresentCredentialError('invalid_request');
    const domains = value.domains;
    if (!Array.isArray(domains) || domains.length === 0 || domains.length > MAX_DOMAINS
      || !domains.every((domain) => typeof domain === 'string' && DOMAIN.test(domain))) {
      throw new PresentCredentialError('invalid_request');
    }
    return {
      kind,
      domains: [...new Set(domains as string[])],
      claim: 'emailDomain',
      acceptedIssuers: checkedAcceptedIssuers(acceptedIssuers, issuerSet),
    };
  }
  if (kind === 'exactEmail') {
    if (!onlyKeys(value, ['kind', 'profile', 'vct', 'discloseClaims', 'acceptedIssuers'])) {
      throw new PresentCredentialError('invalid_request');
    }
    if (discloseClaims.length !== 1 || discloseClaims[0] !== 'email') throw new PresentCredentialError('invalid_request');
    return { kind, claim: 'email', acceptedIssuers: checkedAcceptedIssuers(acceptedIssuers, issuerSet) };
  }
  throw new PresentCredentialError('invalid_request');
}

function domainOf(email: string): string {
  return email.slice(email.lastIndexOf('@') + 1).toLowerCase();
}

/** The address a new code goes to: trimmed and lowercased, a well-formed ASCII email, in an accepted domain. */
export function checkedEmail(value: unknown, requirement: PresentRequirement): string {
  if (typeof value !== 'string') throw new PresentCredentialError('invalid_request');
  const email = value.trim().toLowerCase();
  if (email.length > 254 || normaliseEmail(email) === null || !/^[^\s@]+@[^\s@]+$/.test(email)) {
    throw new PresentCredentialError('invalid_request');
  }
  if (!DOMAIN.test(domainOf(email))) throw new PresentCredentialError('invalid_request');
  if (requirement.kind === 'emailDomain' && !requirement.domains.includes(domainOf(email))) {
    throw new PresentCredentialError('email_not_allowed');
  }
  return email;
}

export type OwnerChallenge = { kind: 'owner'; challengeId: string; nonce: string; issuedAt: string; expiresAt: string };
export type HeldChallenge = { kind: 'held'; nonce: string; challengeId?: string; expiresAt?: string };

/** A site challenge, field by field. Raw message bytes are never accepted. */
export function checkedChallenge(value: unknown): OwnerChallenge | HeldChallenge {
  if (!isRecord(value)) throw new PresentCredentialError('invalid_challenge');
  if (value.kind === 'owner') {
    if (!onlyKeys(value, ['kind', 'challengeId', 'nonce', 'issuedAt', 'expiresAt'])) throw new PresentCredentialError('invalid_challenge');
    const { challengeId, nonce, issuedAt, expiresAt } = value;
    if (typeof challengeId !== 'string' || !OWNER_CHALLENGE_ID.test(challengeId)) throw new PresentCredentialError('invalid_challenge');
    if (typeof nonce !== 'string' || !OWNER_ACCESS_NONCE.test(nonce) || nonce.length > 128) throw new PresentCredentialError('invalid_challenge');
    if (typeof issuedAt !== 'string' || !RFC3339_UTC.test(issuedAt) || !Number.isFinite(Date.parse(issuedAt))) {
      throw new PresentCredentialError('invalid_challenge');
    }
    if (typeof expiresAt !== 'string' || !RFC3339_UTC.test(expiresAt) || !Number.isFinite(Date.parse(expiresAt))) {
      throw new PresentCredentialError('invalid_challenge');
    }
    return { kind: 'owner', challengeId, nonce, issuedAt, expiresAt };
  }
  if (value.kind === 'held') {
    if (!onlyKeys(value, ['kind', 'nonce', 'challengeId', 'expiresAt'])) throw new PresentCredentialError('invalid_challenge');
    const { nonce, challengeId, expiresAt } = value;
    if (typeof nonce !== 'string' || !OWNER_ACCESS_NONCE.test(nonce) || nonce.length > 128) throw new PresentCredentialError('invalid_challenge');
    if (challengeId !== undefined && (typeof challengeId !== 'string' || !OWNER_CHALLENGE_ID.test(challengeId))) {
      throw new PresentCredentialError('invalid_challenge');
    }
    if (expiresAt !== undefined
      && (typeof expiresAt !== 'string' || !RFC3339_UTC.test(expiresAt) || !Number.isFinite(Date.parse(expiresAt)))) {
      throw new PresentCredentialError('invalid_challenge');
    }
    return {
      kind: 'held',
      nonce,
      ...(challengeId !== undefined ? { challengeId } : {}),
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    };
  }
  throw new PresentCredentialError('invalid_challenge');
}

/**
 * The owner-access sign-in for `challenge`, or a refusal: issued no more than a minute ahead, still open, and
 * running ten minutes at most. The times are written exactly as the site sent them.
 */
export function ownerAccessMessage(input: { audience: string; address: string; challenge: OwnerChallenge; now: Date }): string {
  const { challenge, now } = input;
  const issuedAt = Date.parse(challenge.issuedAt);
  const expiresAt = Date.parse(challenge.expiresAt);
  if (issuedAt > now.getTime() + OWNER_CHALLENGE_SKEW_MS || expiresAt - issuedAt > OWNER_CHALLENGE_MAX_MS || expiresAt <= issuedAt) {
    throw new PresentCredentialError('invalid_challenge');
  }
  if (expiresAt <= now.getTime()) throw new PresentCredentialError('challenge_expired');
  const message = composeOwnerAccessMessage({
    host: input.audience,
    address: input.address,
    nonce: challenge.nonce,
    issuedAt: challenge.issuedAt,
    expiresAt: challenge.expiresAt,
  });
  if (message === null) throw new PresentCredentialError('invalid_challenge');
  return message;
}

/** Whole seconds, rounded down. */
const wholeSeconds = (ms: number) => Math.floor(ms / 1000) * 1000;

/** The held presentation's window: from now (whole seconds) to the earliest of three minutes, the challenge and the credential. */
export function heldPresentationWindow(input: { now: Date; challengeExpiresAt?: string; credentialExpiresAt: Date }): {
  issuedAt: Date;
  expirationTime: Date;
} {
  const issuedAt = wholeSeconds(input.now.getTime());
  const limits = [input.now.getTime() + HELD_PRESENTATION_MAX_MS, input.credentialExpiresAt.getTime()];
  if (input.challengeExpiresAt !== undefined) limits.push(Date.parse(input.challengeExpiresAt));
  const expirationTime = wholeSeconds(Math.min(...limits));
  if (!(expirationTime > issuedAt)) throw new PresentCredentialError('challenge_expired');
  return { issuedAt: new Date(issuedAt), expirationTime: new Date(expirationTime) };
}

// ---------------------------------------------------------------------------------------------------------------------
// State

export type SavePlan = 'registered' | 'auto-register' | 'present-once';

type HeldEntry = { recordId: string; sdJwt: string; email: string; issuedAt: Date; expiresAt: Date };

type AcquireState = {
  email: string;
  pending: EmailProofPending;
  binding: ApprovalBinding;
  startedAt: number;
  passkeyVerified: boolean;
  completing: boolean;
};

type Intent = {
  id: string;
  userId: string;
  sessionId: string;
  keyId: string;
  address: string;
  accountDid: string;
  audience: string;
  expiresAt: number;
  requirement: PresentRequirement | null;
  entries: HeldEntry[];
  savePlan: SavePlan;
  /** The node a new credential is saved to: a confirmed TinyCloud node, or the owner's own node. */
  writeHost: string | null;
  /** `writeHost` is the owner's own node, reached only inside a node egress session. */
  writeOwnNode: boolean;
  /** The owner has no `credentials` space OpenKey can save to, and OpenKey cannot register one for them here. */
  needsSetup: boolean;
  acquire: AcquireState | null;
  acquired: (HeldEntry & { saved: boolean; savePromised: boolean }) | null;
  /** An email verification in this request already passed the passkey setting at its stricter level. */
  passkeyCovered: boolean;
  /** When this request's email verification passed the passkey setting; nothing it covers outlasts this by more than the TTL. */
  passkeyVerifiedAt: number | null;
  signing: boolean;
};

export type PasskeyOffer = { required: false } | { required: true; challengeToken: string; options: unknown };

export type PresentCredentialKey = {
  id: string;
  userId: string | null;
  address: string;
  keyType: string;
  sealedBlob: string | null;
  sealingContext?: string | null;
};

export type ReadyRegistrationPlan = {
  state: 'ready';
  spaceName: string;
  targetSequence: number;
  host: { nodeUrl: string; nodeDid: string; placement: string };
};

export interface PresentCredentialDeps {
  now?: () => Date;
  issuerSet?: () => IssuerSet;
  /** The caller's own personal key by id, else null. */
  findKey(userId: string, keyId: string): Promise<PresentCredentialKey | null>;
  /** The caller's primary key, else their oldest active wallet, else null. */
  findPrimaryKey(userId: string): Promise<PresentCredentialKey | null>;
  unsealKey(key: PresentCredentialKey): Promise<Hex>;
  signText(key: PresentCredentialKey, message: string): Promise<Hex>;
  signBytes(key: PresentCredentialKey, bytes: Uint8Array): Promise<Hex>;
  passkeyOffer(subject: ApprovalSubject, binding: ApprovalBinding, sensitivity: ApprovalSensitivity): Promise<PasskeyOffer>;
  passkeyCheck(
    subject: ApprovalSubject, binding: ApprovalBinding, sensitivity: ApprovalSensitivity, assertion: unknown,
  ): Promise<ApprovalPasskeyRefusal | null>;
  /** The node the owner chose for their account, from OpenKey's own records, else null. */
  ownNodeOf(key: PresentCredentialKey): Promise<string | null>;
  ownerChoseOwnNode(keyId: string): Promise<boolean>;
  locate(address: string, ownNode: string | null): Promise<CredentialsSpaceLocation>;
  registration: {
    enabled(userId: string): Promise<boolean>;
    plan(address: string): Promise<{ state: string } | ReadyRegistrationPlan>;
    allowed(plan: ReadyRegistrationPlan, keyId: string): Promise<boolean>;
    register(input: { userId: string; sessionId: string; key: PresentCredentialKey; plan: ReadyRegistrationPlan; requestOrigin: string }): Promise<{ state: string }>;
  };
  /** The confirmed TinyCloud host a registered node URL maps to, else null. */
  trustedHost(nodeUrl: string): string | null;
  openReader(input: { host: string; privateKey: string; ownerDid: string; userNode: boolean }): Promise<HeldStoreReader>;
  putRecord(input: { host: string; privateKey: string; exactKey: string; record: unknown; userNode?: boolean }): Promise<boolean>;
  runUserNode<T>(host: string, fn: (origin: string) => Promise<T>): Promise<T>;
  takeOwnNodeAttempt(userId: string): boolean;
  withOwnNodeSlot<T>(work: () => Promise<T>): Promise<T>;
  requestEmailCode(input: { address: string; holder: HolderSigner; fetch: typeof fetch; now: () => Date }): Promise<EmailProofPending>;
  completeEmailCode(input: {
    pending: EmailProofPending; code: string; holder: HolderSigner; fetch: typeof fetch; signal: AbortSignal;
  }): Promise<EmailProofResult>;
  witnessFetch?: typeof fetch;
  signEmailVerificationContext?: (payload: EmailVerificationContextClaims) => Promise<string>;
  onEvent?(event: PresentCredentialEvent): void;
}

export type PresentCredentialEvent =
  | 'read_failed'
  | 'save_failed'
  | 'acquire_failed'
  | 'signed_held'
  | 'signed_owner';

/** The chosen account signs in its own wallet: OpenKey signs nothing for it. */
export type ExternalAccount = { kind: 'external'; keyId: string; accountDid: string };

export type PrepareResult = {
  kind: 'managed';
  intentId: string;
  keyId: string;
  accountDid: string;
  matches: { recordId: string; email: string; issuedAt: string; expiresAt: string }[];
  savePlan: SavePlan;
  /** True only when the owner's `credentials` space is not registered anywhere OpenKey can save to. */
  needsSetup: boolean;
  passkey: PasskeyOffer;
};

export type OwnerResult = {
  kind: 'owner';
  accountDid: string;
  keyId: string;
  signature: string;
  challengeId: string;
  nonce: string;
};

export type HeldResult = {
  kind: 'held';
  accountDid: string;
  keyId: string;
  presentation: { sdJwt: string; siwe: { message: string; signature: string } };
  challengeId?: string;
  acquiredAndSaved?: boolean;
};

const SAMPLE_NONCE = 'A'.repeat(32);
const SAMPLE_SD_HASH = 'A'.repeat(43);

class SampleCaptured extends Error {
  constructor(readonly message: string) {
    super(message);
  }
}

class PasskeyGateRefused extends Error {
  constructor(readonly refusal: ApprovalPasskeyRefusal, readonly sensitivity: ApprovalSensitivity) {
    super(refusal.error);
  }
}

export function createPresentCredentialService(deps: PresentCredentialDeps) {
  const now = deps.now ?? (() => new Date());
  const issuerSet = deps.issuerSet ?? presentCredentialIssuerSet;
  const witnessFetch = deps.witnessFetch ?? pinnedWitnessFetch();
  const intents = new Map<string, Intent>();
  const prepareLimiter = new AttemptLimiter(PREPARE_RATE_LIMITS);
  const acquireUserLimiter = new AttemptLimiter(ACQUIRE_USER_RATE_LIMITS);
  const acquireEmailLimiter = new AttemptLimiter(ACQUIRE_EMAIL_RATE_LIMITS);
  const preparing = new Map<string, number>();
  const event = (name: PresentCredentialEvent) => deps.onEvent?.(name);

  function sweep(at: number) {
    for (const [id, intent] of intents) if (intent.expiresAt <= at) intents.delete(id);
  }

  function remember(intent: Intent) {
    const at = now().getTime();
    sweep(at);
    const mine = [...intents.values()].filter((entry) => entry.userId === intent.userId);
    for (const stale of mine.slice(0, Math.max(0, mine.length - MAX_INTENTS_PER_USER + 1))) intents.delete(stale.id);
    intents.set(intent.id, intent);
  }

  function liveIntent(id: unknown, subject: { userId: string; sessionId: string }): Intent {
    const at = now().getTime();
    sweep(at);
    if (typeof id !== 'string' || !INTENT_ID.test(id)) throw new PresentCredentialError('request_ended');
    const intent = intents.get(id);
    if (!intent || intent.userId !== subject.userId || intent.sessionId !== subject.sessionId) {
      throw new PresentCredentialError('request_ended');
    }
    return intent;
  }

  /**
   * The key a request uses: the named key when it is the caller's own, else the caller's primary key, else their oldest
   * active wallet. Both lookups run every time, so a key the caller does not hold changes nothing but the result.
   */
  async function chosenKey(userId: string, keyId: unknown): Promise<PresentCredentialKey> {
    const wanted = typeof keyId === 'string' && keyId.length > 0 && keyId.length <= 128 ? keyId : null;
    const [named, primary] = await Promise.all([
      wanted === null ? Promise.resolve(null) : deps.findKey(userId, wanted),
      deps.findPrimaryKey(userId),
    ]);
    const key = named ?? primary;
    if (!key || !isAddress(key.address, { strict: false })) throw new PresentCredentialError('request_ended');
    return key;
  }

  const isExternal = (key: PresentCredentialKey) => key.keyType === 'EXTERNAL' || !key.sealedBlob;

  /** The key OpenKey signs with for a request: never a wallet the owner signs in themselves. */
  async function selectKey(userId: string, keyId: unknown): Promise<PresentCredentialKey> {
    const key = await chosenKey(userId, keyId);
    if (isExternal(key)) throw new PresentCredentialError('external_key');
    return key;
  }

  function externalAccount(key: PresentCredentialKey): ExternalAccount {
    return { kind: 'external', keyId: key.id, accountDid: `did:pkh:eip155:1:${getAddress(key.address)}` };
  }

  const signBinding = (intent: Intent): ApprovalBinding => ({
    purpose: 'present-credential-sign',
    requestDigest: approvalRequestDigest('present-credential-sign', intent.audience, intent.accountDid, intent.keyId, intent.id),
  });

  /** The sensitivity the live classifier gives each sign-in this request can produce; the strictest one. */
  async function signSensitivity(audience: string, address: string, accountDid: string): Promise<ApprovalSensitivity> {
    const at = new Date(wholeSeconds(now().getTime()));
    let held = '';
    try {
      await buildHeldPresentationSiwe({
        audience,
        nonce: SAMPLE_NONCE,
        sdHash: SAMPLE_SD_HASH,
        account: accountDid,
        issuedAt: at,
        expirationTime: new Date(at.getTime() + HELD_PRESENTATION_MAX_MS),
        sign: async (message) => {
          throw new SampleCaptured(message);
        },
      });
    } catch (error) {
      if (error instanceof SampleCaptured) held = error.message;
    }
    const owner = composeOwnerAccessMessage({
      host: audience,
      address,
      nonce: SAMPLE_NONCE,
      issuedAt: at.toISOString(),
      expiresAt: new Date(at.getTime() + HELD_PRESENTATION_MAX_MS).toISOString(),
    }) ?? '';
    const levels = [held, owner].map((message) => messageApprovalSensitivity(message, address));
    return levels.includes('sensitive') ? 'sensitive' : 'standard';
  }

  function newIntent(input: {
    userId: string; sessionId: string; key: PresentCredentialKey; audience: string; requirement: PresentRequirement | null;
  }): Intent {
    const address = getAddress(input.key.address);
    return {
      id: randomBytes(24).toString('base64url'),
      userId: input.userId,
      sessionId: input.sessionId,
      keyId: input.key.id,
      address,
      accountDid: `did:pkh:eip155:1:${address}`,
      audience: input.audience,
      expiresAt: now().getTime() + PRESENT_CREDENTIAL_STATE_TTL_MS,
      requirement: input.requirement,
      entries: [],
      savePlan: 'present-once',
      writeHost: null,
      writeOwnNode: false,
      needsSetup: false,
      acquire: null,
      acquired: null,
      passkeyCovered: false,
      passkeyVerifiedAt: null,
      signing: false,
    };
  }

  /** Reads the owner's valid held records; anything that cannot be read or does not verify is no match. */
  async function readEntries(
    intent: Intent, key: PresentCredentialKey, location: CredentialsSpaceLocation, requirement: PresentRequirement,
  ): Promise<HeldEntry[]> {
    if (!location.trustedHost && !location.ownNodeHost) return [];
    const privateKey = await deps.unsealKey(key);
    const read = async (host: string, userNode: boolean) => {
      const kv = await deps.openReader({ host, privateKey, ownerDid: intent.accountDid, userNode });
      return await readValidHeldRecords({
        kv,
        ownerDid: intent.accountDid,
        now: now(),
        issuerSet: issuerSet(),
        acceptedIssuers: requirement.acceptedIssuers,
        didMethods: PRESENT_CREDENTIAL_DID_METHODS,
      });
    };
    let matches;
    if (location.trustedHost) {
      matches = await read(location.trustedHost, false);
    } else {
      const ownNode = location.ownNodeHost!;
      if (!deps.takeOwnNodeAttempt(intent.userId)) return [];
      matches = await deps.withOwnNodeSlot(() => deps.runUserNode(ownNode, (origin) => read(origin, true)));
    }
    return matches
      .filter((match) => requirement.kind !== 'emailDomain' || requirement.domains.includes(domainOf(match.email)))
      .map((match) => ({
        recordId: match.recordId,
        sdJwt: match.record.credential,
        email: match.email,
        issuedAt: match.issuedAt,
        expiresAt: match.expiresAt,
      }));
  }

  type SaveTarget = { savePlan: SavePlan; writeHost: string | null; writeOwnNode: boolean };

  /**
   * Where a newly verified email can be saved: the owner's own node when their `credentials` space is registered
   * there; a confirmed TinyCloud node holding the space, unless the owner chose their own node for the account; or a
   * confirmed TinyCloud node OpenKey registers the space on without a confirmation screen (auto-sign on, TinyCloud
   * placement, and the account-setup rules for the owner's node). Anything else is shared for this visit only.
   */
  async function decideSaveTarget(userId: string, key: PresentCredentialKey, location: CredentialsSpaceLocation | null): Promise<SaveTarget> {
    const once: SaveTarget = { savePlan: 'present-once', writeHost: null, writeOwnNode: false };
    if (location?.ownNodeHost) return { savePlan: 'registered', writeHost: location.ownNodeHost, writeOwnNode: true };
    if (await deps.ownerChoseOwnNode(key.id)) return once;
    if (!location) return once;
    if (location.trustedHost) return { savePlan: 'registered', writeHost: location.trustedHost, writeOwnNode: false };
    try {
      const plan = await deps.registration.plan(key.address);
      if (plan.state !== 'ready') return once;
      const ready = plan as ReadyRegistrationPlan;
      if (deps.trustedHost(ready.host.nodeUrl) === null) return once;
      if (!(await deps.registration.enabled(userId))) return once;
      return (await deps.registration.allowed(ready, key.id))
        ? { savePlan: 'auto-register', writeHost: null, writeOwnNode: false }
        : once;
    } catch {
      return once;
    }
  }

  async function prepare(subject: { userId: string; sessionId: string }, body: unknown): Promise<PrepareResult | ExternalAccount> {
    if (!isRecord(body) || !onlyKeys(body, ['audience', 'keyId', 'requirement'])) throw new PresentCredentialError('invalid_request');
    const audience = checkedAudience(body.audience);
    const requirement = checkedRequirement(body.requirement, issuerSet());
    const at = now().getTime();
    if (!prepareLimiter.take(subject.userId, at)) throw new PresentCredentialError('rate_limited');
    const running = preparing.get(subject.userId) ?? 0;
    if (running >= PREPARE_MAX_IN_FLIGHT_PER_USER) throw new PresentCredentialError('rate_limited');
    preparing.set(subject.userId, running + 1);
    try {
      const key = await chosenKey(subject.userId, body.keyId);
      if (isExternal(key)) return externalAccount(key);
      const intent = newIntent({ ...subject, key, audience, requirement });
      let location: CredentialsSpaceLocation | null = null;
      try {
        location = await deps.locate(key.address, await deps.ownNodeOf(key));
      } catch {
        location = null;
      }
      try {
        intent.entries = location ? await readEntries(intent, key, location, requirement) : [];
      } catch {
        event('read_failed');
        intent.entries = [];
      }
      const target = await decideSaveTarget(subject.userId, key, location);
      intent.savePlan = target.savePlan;
      intent.writeHost = target.writeHost;
      intent.writeOwnNode = target.writeOwnNode;
      intent.needsSetup = location !== null && !location.trustedHost && !location.ownNodeHost
        && target.savePlan === 'present-once';
      remember(intent);
      const passkey = await deps.passkeyOffer(subject, signBinding(intent),
        await signSensitivity(audience, intent.address, intent.accountDid));
      return {
        kind: 'managed',
        intentId: intent.id,
        keyId: intent.keyId,
        accountDid: intent.accountDid,
        matches: intent.entries.map((entry) => ({
          recordId: entry.recordId,
          email: entry.email,
          issuedAt: entry.issuedAt.toISOString(),
          expiresAt: entry.expiresAt.toISOString(),
        })),
        savePlan: intent.savePlan,
        needsSetup: intent.needsSetup,
        passkey,
      };
    } finally {
      const left = (preparing.get(subject.userId) ?? 1) - 1;
      if (left <= 0) preparing.delete(subject.userId);
      else preparing.set(subject.userId, left);
    }
  }

  /** A request with no credential read: the owner-access path. */
  async function offer(
    subject: { userId: string; sessionId: string }, body: unknown,
  ): Promise<Omit<PrepareResult, 'matches' | 'savePlan' | 'needsSetup'> | ExternalAccount> {
    if (!isRecord(body) || !onlyKeys(body, ['audience', 'keyId'])) throw new PresentCredentialError('invalid_request');
    const audience = checkedAudience(body.audience);
    const key = await chosenKey(subject.userId, body.keyId);
    if (isExternal(key)) return externalAccount(key);
    const intent = newIntent({ ...subject, key, audience, requirement: null });
    remember(intent);
    const passkey = await deps.passkeyOffer(subject, signBinding(intent),
      await signSensitivity(audience, intent.address, intent.accountDid));
    return { kind: 'managed', intentId: intent.id, keyId: intent.keyId, accountDid: intent.accountDid, passkey };
  }

  const acquireBinding = (intent: Intent, email: string): ApprovalBinding => ({
    purpose: 'present-credential-acquire',
    requestDigest: approvalRequestDigest(
      'present-credential-acquire',
      intent.audience,
      intent.accountDid,
      email,
      intent.savePlan,
      intent.savePlan === 'present-once' ? '' : `${heldRecordKey(intent.accountDid, 'A'.repeat(43)).slice(0, -43)}{recordId}`,
      intent.requirement?.claim ?? '',
    ),
  });

  /** The account as the holder OpenCredentials binds a new credential to. Signs only while `armed()` is true. */
  function holderFor(intent: Intent, key: PresentCredentialKey, armed: () => boolean): HolderSigner {
    return {
      did: intent.accountDid,
      alg: 'EIP191',
      kid: `${intent.accountDid}#blockchainAccountId`,
      sign: async (bytes: Uint8Array) => {
        if (!armed()) throw new Error('The account binding is signed only after the email code is entered.');
        let text: string;
        try {
          text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        } catch {
          throw new Error('The account binding is not text.');
        }
        const parsed = parseCredentialSigningMessage(text);
        if (parsed?.kind !== 'account-binding'
          || parsed.bindingDomain !== PRESENT_CREDENTIAL_BINDING.domain
          || parsed.holderKeyKind !== 'account'
          || parsed.audience !== PRESENT_CREDENTIAL_BINDING.audience
          || parsed.issuer !== PRESENT_CREDENTIAL_BINDING.issuer
          || parsed.profile !== PRESENT_CREDENTIAL_PROFILE
          || parsed.holderAddress?.toLowerCase() !== intent.address.toLowerCase()) {
          throw new Error('The account binding is not the one this verification asked for.');
        }
        return hexToBytes(await deps.signBytes(key, bytes));
      },
    };
  }

  async function acquireStart(
    subject: { userId: string; sessionId: string }, body: unknown,
  ): Promise<{ passkey: PasskeyOffer; savePlan: SavePlan; needsSetup: boolean }> {
    if (!isRecord(body) || !onlyKeys(body, ['intentId', 'email'])) throw new PresentCredentialError('invalid_request');
    const intent = liveIntent(body.intentId, subject);
    if (!intent.requirement || intent.acquired || intent.signing || intent.acquire?.completing) {
      throw new PresentCredentialError('request_ended');
    }
    const email = checkedEmail(body.email, intent.requirement);
    const at = now().getTime();
    const emailKey = createHash('sha256').update(normaliseEmail(email) ?? email).digest('base64url');
    if (!acquireUserLimiter.allows(subject.userId, at) || !acquireEmailLimiter.allows(emailKey, at)) {
      throw new PresentCredentialError('rate_limited');
    }
    acquireUserLimiter.take(subject.userId, at);
    acquireEmailLimiter.take(emailKey, at);
    const key = await selectKey(subject.userId, intent.keyId);
    let requestFetch = witnessFetch;
    const requestedBy = normalizeRequestedByHost(intent.audience);
    if (deps.signEmailVerificationContext && requestedBy !== null) {
      const nowSec = Math.floor(at / 1000);
      const claims: EmailVerificationContextClaims = {
        iss: EMAIL_VERIFICATION_CONTEXT_ISSUER,
        aud: EMAIL_VERIFICATION_CONTEXT_AUDIENCE,
        purpose: EMAIL_VERIFICATION_CONTEXT_PURPOSE,
        jti: randomUUID(),
        iat: nowSec,
        exp: nowSec + EMAIL_VERIFICATION_CONTEXT_TTL_SECONDS,
        requestedBy,
        requestedThrough: EMAIL_VERIFICATION_CONTEXT_REQUESTED_THROUGH,
        holderDid: intent.accountDid,
        emailSha256: emailVerificationSha256(email),
      };
      let token: string;
      try {
        token = await deps.signEmailVerificationContext(claims);
        if (typeof token !== 'string' || token.length === 0) throw new Error('empty context token');
      } catch {
        event('acquire_failed');
        throw new PresentCredentialError('verify_unavailable');
      }
      requestFetch = withEmailVerificationContextHeader(witnessFetch, token);
    }
    let pending: EmailProofPending;
    try {
      pending = await deps.requestEmailCode({ address: email, holder: holderFor(intent, key, () => false), fetch: requestFetch, now });
    } catch (error) {
      event('acquire_failed');
      throw emailProofError(error);
    }
    const binding = acquireBinding(intent, email);
    intent.acquire = { email, pending, binding, startedAt: at, passkeyVerified: false, completing: false };
    intent.passkeyVerifiedAt = null;
    intent.expiresAt = at + PRESENT_CREDENTIAL_STATE_TTL_MS;
    return {
      passkey: await deps.passkeyOffer(subject, binding, 'sensitive'),
      savePlan: intent.savePlan,
      needsSetup: intent.needsSetup,
    };
  }

  async function saveCredential(
    intent: Intent, key: PresentCredentialKey, subject: { userId: string; sessionId: string },
    created: { key: string; record: unknown },
  ): Promise<boolean> {
    if (intent.savePlan === 'present-once') return false;
    try {
      if (intent.writeOwnNode) return await saveToOwnNode(intent, key, subject, created);
      if (await deps.ownerChoseOwnNode(key.id)) return false;
      let host = intent.writeHost;
      if (intent.savePlan === 'auto-register') {
        const plan = await deps.registration.plan(key.address);
        if (plan.state !== 'ready') return false;
        const ready = plan as ReadyRegistrationPlan;
        host = deps.trustedHost(ready.host.nodeUrl);
        if (host === null || !(await deps.registration.enabled(subject.userId)) || !(await deps.registration.allowed(ready, key.id))) {
          return false;
        }
        const outcome = await deps.registration.register({
          userId: subject.userId, sessionId: subject.sessionId, key, plan: ready, requestOrigin: `https://${intent.audience}`,
        });
        if (outcome.state !== 'published' && outcome.state !== 'present') return false;
      }
      if (host === null) return false;
      return await deps.putRecord({ host, privateKey: await deps.unsealKey(key), exactKey: created.key, record: created.record });
    } catch {
      return false;
    }
  }

  /**
   * Saves to the owner's own node, inside a node egress session and its per-user limits, while it is still the node
   * they chose for the account. An offline or refusing node is not saved to.
   */
  async function saveToOwnNode(
    intent: Intent, key: PresentCredentialKey, subject: { userId: string },
    created: { key: string; record: unknown },
  ): Promise<boolean> {
    const host = intent.writeHost;
    if (host === null || (await deps.ownNodeOf(key)) !== host) return false;
    if (!deps.takeOwnNodeAttempt(subject.userId)) return false;
    const privateKey = await deps.unsealKey(key);
    return await deps.withOwnNodeSlot(() => deps.runUserNode(host, (origin) => deps.putRecord({
      host: origin, privateKey, exactKey: created.key, record: created.record, userNode: true,
    })));
  }

  async function acquireComplete(
    subject: { userId: string; sessionId: string }, body: unknown,
  ): Promise<{ acquiredAndSaved: boolean; savePromised: boolean }> {
    if (!isRecord(body) || !onlyKeys(body, ['intentId', 'code', 'passkeyAssertion'])) throw new PresentCredentialError('invalid_request');
    const intent = liveIntent(body.intentId, subject);
    const acquire = intent.acquire;
    if (!intent.requirement || !acquire || intent.acquired || acquire.completing || intent.signing) {
      throw new PresentCredentialError('request_ended');
    }
    const at = now().getTime();
    if (at - acquire.startedAt > PRESENT_CREDENTIAL_STATE_TTL_MS) {
      intent.acquire = null;
      throw new PresentCredentialError('code_ended');
    }
    const code = typeof body.code === 'string' ? body.code.replace(/[\s-]/g, '') : '';
    if (!/^\d{8}$/.test(code)) throw new PresentCredentialError('code_format');
    // One code entry at a time: the flag is taken before anything is awaited and released however this ends.
    acquire.completing = true;
    try {
      return await completeAcquire(subject, body, intent, acquire, intent.requirement, code);
    } finally {
      acquire.completing = false;
    }
  }

  async function completeAcquire(
    subject: { userId: string; sessionId: string }, body: Record<string, unknown>, intent: Intent, acquire: AcquireState,
    requirement: PresentRequirement, code: string,
  ): Promise<{ acquiredAndSaved: boolean; savePromised: boolean }> {
    if (!acquire.passkeyVerified) {
      const refusal = await deps.passkeyCheck(subject, acquire.binding, 'sensitive', body.passkeyAssertion);
      if (refusal) {
        throw new PresentCredentialPasskeyRefusal(refusal, await deps.passkeyOffer(subject, acquire.binding, 'sensitive'));
      }
      acquire.passkeyVerified = true;
      const verifiedAt = now().getTime();
      intent.passkeyVerifiedAt = verifiedAt;
      intent.expiresAt = Math.min(intent.expiresAt, verifiedAt + PRESENT_CREDENTIAL_STATE_TTL_MS);
    }

    const key = await selectKey(subject.userId, intent.keyId);
    let result: EmailProofResult;
    let armed = true;
    try {
      result = await deps.completeEmailCode({
        pending: acquire.pending,
        code,
        holder: holderFor(intent, key, () => armed),
        fetch: witnessFetch,
        signal: AbortSignal.timeout(60_000),
      });
    } catch (error) {
      const refusal = emailProofError(error);
      if (!emailProofKeepsPending(error)) intent.acquire = null;
      event('acquire_failed');
      throw refusal;
    } finally {
      armed = false;
    }

    let created;
    try {
      const sdJwt = (result.envelope as { credential?: unknown }).credential;
      created = await createHeldCredentialRecord({
        ownerDid: intent.accountDid,
        sdJwt,
        now: now(),
        issuerSet: issuerSet(),
        acceptedIssuers: requirement.acceptedIssuers,
        didMethods: PRESENT_CREDENTIAL_DID_METHODS,
      });
    } catch {
      intent.acquire = null;
      event('acquire_failed');
      throw new PresentCredentialError('not_presentable');
    }
    const email = typeof created.verified.claims.email === 'string' ? created.verified.claims.email : '';
    if (normaliseEmail(email) !== normaliseEmail(acquire.email)
      || (requirement.kind === 'emailDomain' && !requirement.domains.includes(domainOf(email)))) {
      intent.acquire = null;
      throw new PresentCredentialError('not_presentable');
    }

    const savePromised = intent.savePlan !== 'present-once';
    const saved = await saveCredential(intent, key, subject, created);
    if (savePromised && !saved) event('save_failed');
    intent.acquire = null;
    intent.passkeyCovered = true;
    intent.acquired = {
      recordId: created.record.recordId,
      sdJwt: created.record.credential,
      email,
      issuedAt: created.verified.issuedAt,
      expiresAt: created.verified.expiresAt,
      saved,
      savePromised,
    };
    // The verification's passkey covers the sign-in that follows, for no longer than the TTL from when it passed.
    const at = now().getTime();
    intent.expiresAt = Math.min(at + PRESENT_CREDENTIAL_STATE_TTL_MS, (intent.passkeyVerifiedAt ?? at) + PRESENT_CREDENTIAL_STATE_TTL_MS);
    return { acquiredAndSaved: saved, savePromised };
  }

  /** Runs the passkey setting for exact bytes; an email verification in this request already covered it. */
  async function passkeyGate(intent: Intent, subject: ApprovalSubject, message: string, assertion: unknown) {
    const sensitivity = messageApprovalSensitivity(message, intent.address);
    if (intent.passkeyCovered) return;
    const refusal = await deps.passkeyCheck(subject, signBinding(intent), sensitivity, assertion);
    if (refusal) throw new PasskeyGateRefused(refusal, sensitivity);
  }

  async function sign(subject: { userId: string; sessionId: string }, body: unknown): Promise<OwnerResult | HeldResult> {
    if (!isRecord(body) || !onlyKeys(body, ['intentId', 'challenge', 'recordId', 'passkeyAssertion'])) {
      throw new PresentCredentialError('invalid_request');
    }
    const intent = liveIntent(body.intentId, subject);
    if (intent.signing || intent.acquire?.completing) throw new PresentCredentialError('request_ended');
    // One sign-in at a time: the flag is taken before anything is awaited and released however this ends.
    intent.signing = true;
    try {
      const challenge = checkedChallenge(body.challenge);
      const key = await selectKey(subject.userId, intent.keyId);
      if (key.id !== intent.keyId) throw new PresentCredentialError('request_ended');
      const result = challenge.kind === 'owner'
        ? await signOwner(intent, key, subject, challenge, body.passkeyAssertion)
        : await signHeld(intent, key, subject, challenge, body.recordId, body.passkeyAssertion);
      intents.delete(intent.id);
      return result;
    } catch (error) {
      if (error instanceof PasskeyGateRefused) {
        throw new PresentCredentialPasskeyRefusal(error.refusal, await deps.passkeyOffer(subject, signBinding(intent), error.sensitivity));
      }
      throw error;
    } finally {
      intent.signing = false;
    }
  }

  async function signOwner(
    intent: Intent, key: PresentCredentialKey, subject: ApprovalSubject, challenge: OwnerChallenge, assertion: unknown,
  ): Promise<OwnerResult> {
    const message = ownerAccessMessage({ audience: intent.audience, address: intent.address, challenge, now: now() });
    await passkeyGate(intent, subject, message, assertion);
    const signature = await deps.signText(key, message);
    event('signed_owner');
    return {
      kind: 'owner',
      accountDid: intent.accountDid,
      keyId: intent.keyId,
      signature,
      challengeId: challenge.challengeId,
      nonce: challenge.nonce,
    };
  }

  async function signHeld(
    intent: Intent, key: PresentCredentialKey, subject: ApprovalSubject, challenge: HeldChallenge, recordId: unknown,
    assertion: unknown,
  ): Promise<HeldResult> {
    const requirement = intent.requirement;
    if (!requirement) throw new PresentCredentialError('not_presentable');
    let entry: HeldEntry | undefined;
    if (intent.acquired) {
      entry = intent.acquired;
    } else if (typeof recordId === 'string' && RECORD_ID.test(recordId)) {
      entry = intent.entries.find((candidate) => candidate.recordId === recordId);
    }
    if (!entry) throw new PresentCredentialError('not_presentable');

    let disclosed: string;
    let claims: Record<string, unknown>;
    try {
      disclosed = selectDisclosures(entry.sdJwt, [requirement.claim]);
      claims = verifyHeldEmailCredential(disclosed, {
        now: now(),
        issuerSet: issuerSet(),
        acceptedIssuers: requirement.acceptedIssuers,
        didMethods: PRESENT_CREDENTIAL_DID_METHODS,
        owner: intent.accountDid,
      }).claims;
    } catch {
      throw new PresentCredentialError('not_presentable');
    }
    const value = claims[requirement.claim];
    if (Object.keys(claims).length !== 1 || typeof value !== 'string'
      || (requirement.kind === 'emailDomain' && !requirement.domains.includes(value.toLowerCase()))) {
      throw new PresentCredentialError('not_presentable');
    }

    const window = heldPresentationWindow({
      now: now(),
      ...(challenge.expiresAt !== undefined ? { challengeExpiresAt: challenge.expiresAt } : {}),
      credentialExpiresAt: entry.expiresAt,
    });
    const siwe = await buildHeldPresentationSiwe({
      audience: intent.audience,
      nonce: challenge.nonce,
      sdHash: sdHash(disclosed),
      account: intent.accountDid,
      issuedAt: window.issuedAt,
      expirationTime: window.expirationTime,
      sign: async (message) => {
        await passkeyGate(intent, subject, message, assertion);
        return await deps.signText(key, message);
      },
    });
    event('signed_held');
    return {
      kind: 'held',
      accountDid: intent.accountDid,
      keyId: intent.keyId,
      presentation: { sdJwt: disclosed, siwe: { message: siwe.message, signature: siwe.signature } },
      ...(challenge.challengeId !== undefined ? { challengeId: challenge.challengeId } : {}),
      ...(intent.acquired ? { acquiredAndSaved: intent.acquired.saved } : {}),
    };
  }

  return {
    prepare,
    offer,
    acquireStart,
    acquireComplete,
    sign,
    /** For tests: how many requests are held in memory. */
    liveRequests: () => {
      sweep(now().getTime());
      return intents.size;
    },
  };
}

export type PresentCredentialService = ReturnType<typeof createPresentCredentialService>;

const RETRYABLE_EMAIL_PROOF_CODES = new Set(['CODE_INVALID', 'CODE_REJECTED', 'NETWORK', 'ISSUER_UNAVAILABLE', 'RATE_LIMITED']);

/** The same pending verification takes another code only after a wrong code or a passing outage. */
function emailProofKeepsPending(error: unknown): boolean {
  const failure = error as { code?: unknown; recoverable?: unknown } | null;
  return failure?.recoverable === true && typeof failure.code === 'string' && RETRYABLE_EMAIL_PROOF_CODES.has(failure.code);
}

function emailProofError(error: unknown): PresentCredentialError {
  const code = (error as { code?: unknown } | null)?.code;
  switch (code) {
    case 'ADDRESS_INVALID':
      return new PresentCredentialError('invalid_request');
    case 'RATE_LIMITED':
      return new PresentCredentialError('rate_limited');
    case 'CODE_INVALID':
      return new PresentCredentialError('code_format');
    case 'CODE_REJECTED':
      return (error as { recoverable?: unknown }).recoverable === true
        ? new PresentCredentialError('code_rejected')
        : new PresentCredentialError('code_ended');
    case 'CODE_ATTEMPTS_EXHAUSTED':
    case 'SESSION_EXPIRED':
    case 'SESSION_INVALID':
      return new PresentCredentialError('code_ended');
    default:
      return new PresentCredentialError('verify_unavailable');
  }
}
