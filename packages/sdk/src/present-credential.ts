/**
 * `openkey.presentCredential()`: one OpenKey modal in which the signed-in account shares a credential it holds (or
 * verifies one there and then) with the calling site, or opens the site as its owner.
 *
 * This module holds the public types, the request and challenge shape checks, and the message driver that runs one
 * request against the OpenKey widget. The widget itself decides what to show; the site learns the account only from
 * the result, or from `getChallenge`, which runs after the user confirms.
 */

/** The OpenCredentials issuer whose email credentials OpenKey accepts. Sites may only narrow this list. */
export const PRESENT_CREDENTIAL_ISSUERS: readonly { issuerDid: string; kids: readonly string[] }[] = [
  { issuerDid: 'did:web:issuer.credentials.org', kids: ['did:web:issuer.credentials.org#controller'] },
];

export const PRESENT_CREDENTIAL_PROFILE = 'tinycloud.email-held/v1';
export const PRESENT_CREDENTIAL_VCT = 'opencredentials.email/v1';

export type PresentCredentialRequirementV1 =
  | {
      kind: 'emailDomain';
      profile: 'tinycloud.email-held/v1';
      vct: 'opencredentials.email/v1';
      /** Lowercase ASCII domains, for example `acme.com`. */
      domains: readonly string[];
      discloseClaims: readonly ['emailDomain'];
      acceptedIssuers: readonly { issuerDid: string; kid?: string }[];
    }
  | {
      kind: 'exactEmail';
      profile: 'tinycloud.email-held/v1';
      vct: 'opencredentials.email/v1';
      discloseClaims: readonly ['email'];
      acceptedIssuers: readonly { issuerDid: string; kid?: string }[];
    };

export type PresentCredentialChallengeV1 =
  | { kind: 'held'; nonce: string; challengeId?: string; expiresAt?: string }
  | {
      kind: 'owner';
      /** `^[A-Za-z0-9_-]{16,64}$` */
      challengeId: string;
      /** At least 22 base62 characters. */
      nonce: string;
      /** RFC 3339 UTC (`Z`), used verbatim in the signed message. */
      issuedAt: string;
      /** RFC 3339 UTC (`Z`), used verbatim in the signed message. */
      expiresAt: string;
    };

export interface PresentCredentialRequestV1 {
  protocolVersion: 1;
  /** What the site asks for. An empty list asks only for owner access and needs `ownerHint` and `getChallenge`. */
  requirements: readonly PresentCredentialRequirementV1[];
  /** base64url(SHA-256("tinycloud.site/owner-hint/v1" || 0x00 || host || 0x00 || ownerDid)) */
  ownerHint?: string;
  /** A fixed presentation nonce (at least 22 base62 characters). Use either `nonce` or `getChallenge`. */
  nonce?: string;
  /** When the fixed `nonce` stops being accepted (RFC 3339). */
  challengeExpiresAt?: string;
  /** Called once, after the user confirms, with the account that will answer. */
  getChallenge?: (ctx: { accountDid: string; keyId: string }) => Promise<PresentCredentialChallengeV1>;
  /** Pre-fills and breaks ties between saved emails. OpenKey never sends a code on its own. */
  emailHint?: string;
  /** Whether a visitor without a matching credential may verify an email in the modal. Defaults to true. */
  allowAcquire?: boolean;
  /** Prefer this key of the signed-in account when it holds it. */
  keyId?: string;
  /** A label shown next to the site's verified host. */
  displayName?: string;
}

export type PresentCredentialResultV1 =
  | {
      kind: 'held';
      /** `did:pkh:eip155:1:<EIP-55 address>` */
      accountDid: string;
      keyId: string;
      presentation: { sdJwt: string; siwe: { message: string; signature: string } };
      challengeId?: string;
      /** Set when the credential was verified in this modal: whether it was saved to the account. */
      acquiredAndSaved?: boolean;
    }
  | {
      kind: 'owner';
      accountDid: string;
      keyId: string;
      signature: string;
      challengeId: string;
      nonce: string;
    };

export type PresentCredentialErrorCode =
  | 'INVALID_ORIGIN'
  | 'ISSUER_NOT_ALLOWED'
  | 'INVALID_REQUEST'
  | 'NOT_PRESENTED'
  | 'EXTERNAL_WALLET_UNSUPPORTED';

export interface PresentCredentialError {
  code: PresentCredentialErrorCode;
  message: string;
  /** On `EXTERNAL_WALLET_UNSUPPORTED`: the account the user chose to continue with. */
  accountDid?: string;
  /** On `EXTERNAL_WALLET_UNSUPPORTED`: the wallet key the user chose to continue with. */
  keyId?: string;
}

const ERROR_MESSAGES: Record<PresentCredentialErrorCode, string> = {
  INVALID_ORIGIN: 'presentCredential needs a page served over https',
  ISSUER_NOT_ALLOWED: 'The request names an issuer OpenKey does not accept',
  INVALID_REQUEST: 'The presentCredential request is not valid',
  NOT_PRESENTED: 'No credential was presented',
  EXTERNAL_WALLET_UNSUPPORTED: 'The account uses an external wallet',
};

export function presentCredentialError(
  code: PresentCredentialErrorCode,
  message: string = ERROR_MESSAGES[code],
  extra: { accountDid?: string; keyId?: string } = {},
): PresentCredentialError {
  return { code, message, ...extra };
}

export const PRESENT_CREDENTIAL_NONCE = /^[0-9A-Za-z]{22,}$/;
export const PRESENT_CREDENTIAL_CHALLENGE_ID = /^[A-Za-z0-9_-]{16,64}$/;
const OWNER_HINT = /^[A-Za-z0-9_-]{43}$/;
/** A lowercase DNS name of two or more labels whose last label starts with a letter. The widget and the API use the same rule. */
export const PRESENT_CREDENTIAL_DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const DOMAIN = PRESENT_CREDENTIAL_DOMAIN;
const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const DID = /^did:([a-z0-9]+):[A-Za-z0-9._:%-]+$/;
const KEY_ID = /^[A-Za-z0-9_:.-]{1,128}$/;
const PKH_DID = /^did:pkh:eip155:1:0x[0-9a-fA-F]{40}$/;
const SIGNATURE = /^0x[0-9a-fA-F]{130}$/;
const MAX_DOMAINS = 50;
const MAX_ISSUERS = 8;
const MAX_DISPLAY_NAME = 64;
const MAX_EMAIL = 254;
const MAX_SD_JWT = 64 * 1024;
const MAX_SIWE = 4096;

const REQUEST_KEYS = new Set([
  'protocolVersion', 'requirements', 'ownerHint', 'nonce', 'challengeExpiresAt', 'getChallenge', 'emailHint',
  'allowAcquire', 'keyId', 'displayName',
]);
const DOMAIN_REQUIREMENT_KEYS = new Set(['kind', 'profile', 'vct', 'domains', 'discloseClaims', 'acceptedIssuers']);
const EMAIL_REQUIREMENT_KEYS = new Set(['kind', 'profile', 'vct', 'discloseClaims', 'acceptedIssuers']);

class RequestRefused extends Error {
  constructor(readonly code: 'INVALID_REQUEST' | 'ISSUER_NOT_ALLOWED', message: string) {
    super(message);
  }
}

const invalid = (message: string): never => {
  throw new RequestRefused('INVALID_REQUEST', message);
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function onlyKeys(value: Record<string, unknown>, allowed: ReadonlySet<string>, what: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) invalid(`${what} has an unknown field "${key}"`);
  }
}

export function isRfc3339Utc(value: unknown): value is string {
  return typeof value === 'string' && RFC3339_UTC.test(value) && Number.isFinite(Date.parse(value));
}

function checkIssuers(value: unknown): { issuerDid: string; kid?: string }[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ISSUERS) {
    invalid('acceptedIssuers must list between 1 and 8 issuers');
  }
  return (value as unknown[]).map((entry) => {
    if (!isRecord(entry)) return invalid('each accepted issuer must be an object');
    onlyKeys(entry, new Set(['issuerDid', 'kid']), 'an accepted issuer');
    const { issuerDid, kid } = entry;
    if (typeof issuerDid !== 'string' || !DID.test(issuerDid)) return invalid('issuerDid must be a DID');
    if (kid !== undefined && (typeof kid !== 'string' || kid.length > 256)) return invalid('kid must be a string');
    const pinned = PRESENT_CREDENTIAL_ISSUERS.find((issuer) => issuer.issuerDid === issuerDid);
    if (!pinned) throw new RequestRefused('ISSUER_NOT_ALLOWED', `OpenKey does not accept credentials from ${issuerDid}`);
    if (kid !== undefined && !pinned.kids.includes(kid as string)) {
      throw new RequestRefused('ISSUER_NOT_ALLOWED', `OpenKey does not accept the key ${kid as string}`);
    }
    return kid === undefined ? { issuerDid } : { issuerDid, kid: kid as string };
  });
}

function checkRequirement(value: unknown): PresentCredentialRequirementV1 {
  if (!isRecord(value)) return invalid('each requirement must be an object');
  if (value.profile !== PRESENT_CREDENTIAL_PROFILE) invalid(`profile must be ${PRESENT_CREDENTIAL_PROFILE}`);
  if (value.vct !== PRESENT_CREDENTIAL_VCT) invalid(`vct must be ${PRESENT_CREDENTIAL_VCT}`);
  const claims = value.discloseClaims;
  if (value.kind === 'emailDomain') {
    onlyKeys(value, DOMAIN_REQUIREMENT_KEYS, 'an emailDomain requirement');
    const domains = value.domains;
    if (!Array.isArray(domains) || domains.length === 0 || domains.length > MAX_DOMAINS) {
      invalid('domains must list between 1 and 50 domains');
    }
    for (const domain of domains as unknown[]) {
      if (typeof domain !== 'string' || !DOMAIN.test(domain)) invalid('domains must be lowercase ASCII domain names');
    }
    if (!Array.isArray(claims) || claims.length !== 1 || claims[0] !== 'emailDomain') {
      invalid('an emailDomain requirement discloses exactly ["emailDomain"]');
    }
    return {
      kind: 'emailDomain',
      profile: PRESENT_CREDENTIAL_PROFILE,
      vct: PRESENT_CREDENTIAL_VCT,
      domains: [...new Set(domains as string[])],
      discloseClaims: ['emailDomain'],
      acceptedIssuers: checkIssuers(value.acceptedIssuers),
    };
  }
  if (value.kind === 'exactEmail') {
    onlyKeys(value, EMAIL_REQUIREMENT_KEYS, 'an exactEmail requirement');
    if (!Array.isArray(claims) || claims.length !== 1 || claims[0] !== 'email') {
      invalid('an exactEmail requirement discloses exactly ["email"]');
    }
    return {
      kind: 'exactEmail',
      profile: PRESENT_CREDENTIAL_PROFILE,
      vct: PRESENT_CREDENTIAL_VCT,
      discloseClaims: ['email'],
      acceptedIssuers: checkIssuers(value.acceptedIssuers),
    };
  }
  return invalid('requirement kind must be "emailDomain" or "exactEmail"');
}

/** The request as it is sent to the widget: every field checked, functions left out. */
export interface PresentCredentialWidgetRequest {
  protocolVersion: 1;
  requirements: PresentCredentialRequirementV1[];
  ownerHint?: string;
  emailHint?: string;
  allowAcquire: boolean;
  keyId?: string;
  displayName?: string;
  challengeExpiresAt?: string;
}

/**
 * Checks the shape of a request. The outcome depends on the request alone, never on the account: it runs before
 * OpenKey is opened. Throws a `PresentCredentialError` (`INVALID_REQUEST` or `ISSUER_NOT_ALLOWED`).
 */
export function validatePresentCredentialRequest(request: unknown): PresentCredentialWidgetRequest {
  try {
    if (!isRecord(request)) return invalid('request must be an object');
    onlyKeys(request, REQUEST_KEYS, 'the request');
    if (request.protocolVersion !== 1) invalid('protocolVersion must be 1');
    if (!Array.isArray(request.requirements)) invalid('requirements must be an array');
    const requirements = (request.requirements as unknown[]).map(checkRequirement);
    if (requirements.length > 1) invalid('requirements may list at most one requirement');

    const { ownerHint, nonce, getChallenge, challengeExpiresAt, emailHint, allowAcquire, keyId, displayName } = request;
    if (ownerHint !== undefined && (typeof ownerHint !== 'string' || !OWNER_HINT.test(ownerHint))) {
      invalid('ownerHint must be a base64url SHA-256 digest');
    }
    if (requirements.length === 0 && ownerHint === undefined) invalid('an empty requirements list needs ownerHint');
    if (nonce !== undefined && getChallenge !== undefined) invalid('use either nonce or getChallenge, not both');
    if (nonce === undefined && getChallenge === undefined) invalid('a request needs nonce or getChallenge');
    if (nonce !== undefined && (typeof nonce !== 'string' || !PRESENT_CREDENTIAL_NONCE.test(nonce))) {
      invalid('nonce must be at least 22 base62 characters');
    }
    if (getChallenge !== undefined && typeof getChallenge !== 'function') invalid('getChallenge must be a function');
    if (requirements.length === 0 && getChallenge === undefined) invalid('owner access needs getChallenge');
    if (challengeExpiresAt !== undefined && !isRfc3339Utc(challengeExpiresAt)) {
      invalid('challengeExpiresAt must be an RFC 3339 UTC time');
    }
    if (emailHint !== undefined && (typeof emailHint !== 'string' || emailHint.length > MAX_EMAIL)) {
      invalid('emailHint must be a string');
    }
    if (allowAcquire !== undefined && typeof allowAcquire !== 'boolean') invalid('allowAcquire must be a boolean');
    if (keyId !== undefined && (typeof keyId !== 'string' || !KEY_ID.test(keyId))) invalid('keyId must be a key id');
    if (displayName !== undefined && typeof displayName !== 'string') invalid('displayName must be a string');

    const label = typeof displayName === 'string'
      ? displayName.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').trim().slice(0, MAX_DISPLAY_NAME)
      : '';
    return {
      protocolVersion: 1,
      requirements,
      ...(ownerHint !== undefined ? { ownerHint: ownerHint as string } : {}),
      ...(typeof emailHint === 'string' && emailHint.trim() !== '' ? { emailHint: emailHint.trim() } : {}),
      allowAcquire: allowAcquire !== false,
      ...(keyId !== undefined ? { keyId: keyId as string } : {}),
      ...(label !== '' ? { displayName: label } : {}),
      ...(challengeExpiresAt !== undefined ? { challengeExpiresAt: challengeExpiresAt as string } : {}),
    };
  } catch (error) {
    if (error instanceof RequestRefused) throw presentCredentialError(error.code, error.message);
    throw error;
  }
}

/** Checks a challenge returned by `getChallenge`. Throws `INVALID_REQUEST` when it is not one OpenKey can answer. */
export function validatePresentCredentialChallenge(challenge: unknown): PresentCredentialChallengeV1 {
  try {
    if (!isRecord(challenge)) return invalid('getChallenge must return an object');
    if (challenge.kind === 'held') {
      onlyKeys(challenge, new Set(['kind', 'nonce', 'challengeId', 'expiresAt']), 'a held challenge');
      const { nonce, challengeId, expiresAt } = challenge;
      if (typeof nonce !== 'string' || !PRESENT_CREDENTIAL_NONCE.test(nonce)) invalid('nonce must be at least 22 base62 characters');
      if (challengeId !== undefined && (typeof challengeId !== 'string' || !PRESENT_CREDENTIAL_CHALLENGE_ID.test(challengeId))) {
        invalid('challengeId must be 16 to 64 URL-safe characters');
      }
      if (expiresAt !== undefined && !isRfc3339Utc(expiresAt)) invalid('expiresAt must be an RFC 3339 UTC time');
      return {
        kind: 'held',
        nonce: nonce as string,
        ...(challengeId !== undefined ? { challengeId: challengeId as string } : {}),
        ...(expiresAt !== undefined ? { expiresAt: expiresAt as string } : {}),
      };
    }
    if (challenge.kind === 'owner') {
      onlyKeys(challenge, new Set(['kind', 'challengeId', 'nonce', 'issuedAt', 'expiresAt']), 'an owner challenge');
      const { nonce, challengeId, issuedAt, expiresAt } = challenge;
      if (typeof challengeId !== 'string' || !PRESENT_CREDENTIAL_CHALLENGE_ID.test(challengeId)) {
        invalid('challengeId must be 16 to 64 URL-safe characters');
      }
      if (typeof nonce !== 'string' || !PRESENT_CREDENTIAL_NONCE.test(nonce)) invalid('nonce must be at least 22 base62 characters');
      if (!isRfc3339Utc(issuedAt)) invalid('issuedAt must be an RFC 3339 UTC time');
      if (!isRfc3339Utc(expiresAt)) invalid('expiresAt must be an RFC 3339 UTC time');
      return { kind: 'owner', challengeId: challengeId as string, nonce: nonce as string, issuedAt: issuedAt as string, expiresAt: expiresAt as string };
    }
    return invalid('challenge kind must be "held" or "owner"');
  } catch (error) {
    if (error instanceof RequestRefused) throw presentCredentialError(error.code, error.message);
    throw error;
  }
}

/**
 * Checks the widget's result against the challenge the site issued, and against the account and key the challenge
 * was issued for when given. Returns null when it does not match.
 */
export function checkPresentCredentialResult(
  result: unknown,
  challenge: PresentCredentialChallengeV1 | null,
  issuedFor?: { accountDid: string; keyId: string } | null,
): PresentCredentialResultV1 | null {
  if (!isRecord(result) || challenge === null) return null;
  const { accountDid, keyId } = result;
  if (typeof accountDid !== 'string' || !PKH_DID.test(accountDid)) return null;
  if (typeof keyId !== 'string' || keyId.length === 0 || keyId.length > 128) return null;
  if (issuedFor && (accountDid !== issuedFor.accountDid || keyId !== issuedFor.keyId)) return null;
  if (result.kind === 'owner') {
    if (challenge.kind !== 'owner') return null;
    const { signature, challengeId, nonce } = result;
    if (typeof signature !== 'string' || !SIGNATURE.test(signature)) return null;
    if (challengeId !== challenge.challengeId || nonce !== challenge.nonce) return null;
    return { kind: 'owner', accountDid, keyId, signature, challengeId, nonce };
  }
  if (result.kind === 'held') {
    if (challenge.kind !== 'held') return null;
    const presentation = result.presentation;
    if (!isRecord(presentation) || typeof presentation.sdJwt !== 'string' || presentation.sdJwt.length > MAX_SD_JWT) return null;
    const siwe = presentation.siwe;
    if (!isRecord(siwe) || typeof siwe.message !== 'string' || siwe.message.length > MAX_SIWE) return null;
    if (typeof siwe.signature !== 'string' || !SIGNATURE.test(siwe.signature)) return null;
    if (!siwe.message.includes(`\nNonce: ${challenge.nonce}\n`)) return null;
    const acquired = result.acquiredAndSaved;
    if (acquired !== undefined && typeof acquired !== 'boolean') return null;
    return {
      kind: 'held',
      accountDid,
      keyId,
      presentation: { sdJwt: presentation.sdJwt, siwe: { message: siwe.message, signature: siwe.signature } },
      ...(challenge.challengeId !== undefined ? { challengeId: challenge.challengeId } : {}),
      ...(acquired !== undefined ? { acquiredAndSaved: acquired } : {}),
    };
  }
  return null;
}

/** Messages of the presentCredential widget channel. Every one carries the request's `requestId` and version 1. */
export const PRESENT_CREDENTIAL_MESSAGES = {
  request: 'openkey:present-credential:request',
  challengeRequest: 'openkey:present-credential:challenge-request',
  challengeResponse: 'openkey:present-credential:challenge-response',
  response: 'openkey:present-credential:response',
  reopen: 'openkey:present-credential:reopen',
} as const;

export type PresentCredentialOutcome =
  | { ok: true; result: PresentCredentialResultV1 }
  | { ok: false; error: unknown };

export interface PresentCredentialSessionOptions {
  requestId: string;
  request: PresentCredentialRequestV1;
  widgetRequest: PresentCredentialWidgetRequest;
  /** Sends a message to the widget window. */
  post: (message: object) => void;
  /** Ends the flow; called at most once. */
  finish: (outcome: PresentCredentialOutcome) => void;
  /** The widget cannot confirm in this frame: offer a new window. */
  onReopen?: () => void;
  /** The widget is ready. */
  onReady?: () => void;
}

const WIDGET_ERROR_CODES: ReadonlySet<string> = new Set<PresentCredentialErrorCode>([
  'INVALID_ORIGIN', 'ISSUER_NOT_ALLOWED', 'INVALID_REQUEST', 'NOT_PRESENTED', 'EXTERNAL_WALLET_UNSUPPORTED',
]);

function widgetError(value: unknown): PresentCredentialError {
  if (!isRecord(value) || typeof value.code !== 'string' || !WIDGET_ERROR_CODES.has(value.code)) {
    return presentCredentialError('NOT_PRESENTED');
  }
  const code = value.code as PresentCredentialErrorCode;
  if (code === 'EXTERNAL_WALLET_UNSUPPORTED') {
    const { accountDid, keyId } = value;
    if (typeof accountDid !== 'string' || !PKH_DID.test(accountDid) || typeof keyId !== 'string' || !KEY_ID.test(keyId)) {
      return presentCredentialError('NOT_PRESENTED');
    }
    return presentCredentialError(code, ERROR_MESSAGES[code], { accountDid, keyId });
  }
  return presentCredentialError(code);
}

/**
 * Runs one presentCredential request over an already open widget window. `handle` takes every message that came
 * from that window (origin and source already checked by the caller).
 */
export function createPresentCredentialSession(options: PresentCredentialSessionOptions) {
  const { requestId, request, widgetRequest, post } = options;
  const envelope = { requestId, protocolVersion: 1 as const };
  let ready = false;
  let asked = false;
  let finished = false;
  let challenge: PresentCredentialChallengeV1 | null = null;
  let issuedFor: { accountDid: string; keyId: string } | null = null;

  const finish = (outcome: PresentCredentialOutcome) => {
    if (finished) return;
    finished = true;
    options.finish(outcome);
  };

  async function answerChallenge(ctx: { accountDid: string; keyId: string }): Promise<void> {
    let issued: PresentCredentialChallengeV1;
    try {
      issued = request.getChallenge
        ? validatePresentCredentialChallenge(await request.getChallenge(ctx))
        : {
            kind: 'held',
            nonce: request.nonce as string,
            ...(request.challengeExpiresAt !== undefined ? { expiresAt: request.challengeExpiresAt } : {}),
          };
    } catch (error) {
      finish({ ok: false, error });
      return;
    }
    if (finished) return;
    challenge = issued;
    issuedFor = ctx;
    post({ type: PRESENT_CREDENTIAL_MESSAGES.challengeResponse, ...envelope, challenge: issued });
  }

  return {
    handle(data: unknown): void {
      if (finished || !isRecord(data) || typeof data.type !== 'string') return;
      if (data.requestId !== requestId || data.protocolVersion !== 1) return;
      if (data.type === 'openkey:ready') {
        // A window that signs in loads the widget again and says ready again: it gets the request again, until it
        // has asked for the challenge.
        if (!ready) {
          ready = true;
          options.onReady?.();
        } else if (asked) {
          return;
        }
        post({ type: PRESENT_CREDENTIAL_MESSAGES.request, ...envelope, request: widgetRequest });
        return;
      }
      if (!ready) return;
      if (data.type === PRESENT_CREDENTIAL_MESSAGES.reopen) {
        options.onReopen?.();
        return;
      }
      if (data.type === 'openkey:close') {
        finish({ ok: false, error: presentCredentialError('NOT_PRESENTED') });
        return;
      }
      if (data.type === PRESENT_CREDENTIAL_MESSAGES.challengeRequest) {
        if (asked) return;
        const { accountDid, keyId } = data;
        if (typeof accountDid !== 'string' || !PKH_DID.test(accountDid) || typeof keyId !== 'string' || !KEY_ID.test(keyId)) return;
        asked = true;
        void answerChallenge({ accountDid, keyId });
        return;
      }
      if (data.type === PRESENT_CREDENTIAL_MESSAGES.response) {
        if (data.success === true) {
          const result = checkPresentCredentialResult(data.result, challenge, issuedFor);
          finish(result
            ? { ok: true, result }
            : { ok: false, error: presentCredentialError('NOT_PRESENTED') });
        } else {
          finish({ ok: false, error: widgetError(data.error) });
        }
      }
    },
    /** Ends the flow as not presented (closed, dismissed, aborted). */
    cancel(): void {
      finish({ ok: false, error: presentCredentialError('NOT_PRESENTED') });
    },
    isFinished(): boolean {
      return finished;
    },
  };
}

/** Whether this browser can tell a frame whether it is fully visible (IntersectionObserver v2). */
export function framesCanConfirm(): boolean {
  return typeof IntersectionObserverEntry !== 'undefined' && 'isVisible' in IntersectionObserverEntry.prototype;
}
