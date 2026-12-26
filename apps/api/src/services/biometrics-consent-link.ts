// Biometric consent links: a requester (a meeting app or a peer) asks an account holder, through a hosted
// OpenKey link, for match-only use of the voiceprint kept in the holder's `biometrics` space. This module holds
// the invite contract (aligned with `@tinycloud/sdk-core` `createBiometricConsentLinkRequest`), the invite and
// enrolled-template metadata stores (short-lived rows in `verification`, no schema change), the enrollment step
// (a template computed in the guest's browser, written to the space writer) and the match-only delegation for the
// callback.
//
// Invariants:
//   - Enrollment takes only a template: OpenKey never receives audio.
//   - The callback carries only the match-only delegation (and an optional display name), never template data.
//   - Every grant goes through `enforceBiometricGuards` against the exact bytes about to be signed, and is recorded
//     in the ledger with the account and OAuth client that created the link.
//   - What the requester says about itself (name, legal entity) is shown as unverified. A callback or webhook URL is
//     accepted only on an origin the requester's OAuth client registered as a redirect URI.
// Details: TC-4610
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { ensureEip55 } from '@tinycloud/node-sdk-wasm';
import { readBuildInfo } from '../build-info';
import {
  appendBiometricEvent,
  biometricAuditLog,
  biometricLedgerId,
  deriveBiometricState,
  SEALED_UNDER_OWN_KEY,
  WRITE_STARTED,
  WRITE_UNCONFIRMED,
  type TemplateSealing,
  WITHDRAWAL_SIGNATURE_METHOD,
  type BiometricConsentRecordRow,
  type RequestContext,
} from './biometrics-consent';
import { approvalPasskeyOffer, approvalRequestDigest, checkApprovalPasskey } from './approval-passkey';
import { enforceBiometricGuards, type BiometricRefusal, type BiometricReleaseProvider } from './biometric-guards';
import { biometricsSpaceWriterFromEnv, ownStorageNodeOrNone } from './biometrics-space-writer';
import { resolveStorageHost, storedTemplateHost, type BiometricStorageOptions } from './biometrics-storage-host';
import { hasUsableTemplate, nodeTemplateEraser, templateWriteRunning, type EraseStoredTemplate } from './biometrics-template-erasure';
import { logBiometricsEnrollmentCleanupFailed } from '../log';
import { evaluateUserDelegations } from './biometrics-delegation-verify';
import {
  callingMember, disclosure, familyConsent, familySnapshot, includesMember, ONE_SCOPE, verifiedMembers, type FamilySnapshot,
} from './biometrics-family';
import {
  consentLinkAnsweredEvent,
  deliverBiometricWebhook,
  generateWebhookSecret,
  type BiometricConsentLinkAnsweredEvent,
} from './biometric-webhooks';

// ---------------------------------------------------------------------------------------------------------------
// Contract constants (TC-4610, shared with `@tinycloud/sdk-core`)
// ---------------------------------------------------------------------------------------------------------------

export const BIOMETRIC_CONSENT_LINK_REQUEST_SCHEMA = 'tinycloud.biometrics.consent-link/request/v1';
export const BIOMETRIC_CONSENT_LINK_PURPOSES = ['voiceprint_peer_match', 'voiceprint_app_match'] as const;
export const BIOMETRIC_CONSENT_LINK_SURFACES = ['attested_tee', 'on_device'] as const;
export const BIOMETRIC_CONSENT_LINK_PRESETS = ['this_meeting', 'recurring_calls', 'annual_max', 'custom'] as const;
export const BIOMETRIC_CHANNEL_TYPES = ['close_talk', 'far_field', 'telephony'] as const;

const DAY = 86_400;
/** 365 days, the most any biometric grant may last. */
export const BIOMETRIC_CONSENT_LINK_MAX_SECONDS = 365 * DAY;
export const BIOMETRIC_CONSENT_LINK_PRESET_SECONDS = {
  this_meeting: DAY,
  recurring_calls: 90 * DAY,
  annual_max: 365 * DAY,
} as const;

export const BIOMETRICS_SPACE = 'biometrics';
export const BIOMETRICS_VOICEPRINT_KEY_PATH = 'biometrics/voiceprint/v1';
/** The voiceprint, sealed under its own key (`BIOMETRICS_VOICEPRINT_KEY_PATH`) and never under any other. */
export const BIOMETRICS_VOICEPRINT_TEMPLATE_PATH = 'biometrics/voiceprint/v1/template.json';
/** Where voiceprints enrolled before TC-4655 are, not sealed under that key. Never read or written, only deleted. */
export const BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH = 'biometrics/voiceprint/v1/active.json';
export const BIOMETRICS_VOICEPRINT_SERVICE = 'tinycloud.biometrics.voiceprint';
export const BIOMETRICS_VOICEPRINT_MATCH = 'tinycloud.biometrics.voiceprint/match';
/** Write-only: the holder sends a template OpenKey validates and stores; it never reads one back. */
export const BIOMETRICS_VOICEPRINT_ENROLL = 'tinycloud.biometrics.voiceprint/enroll';
/** The one capability a consent link can ask for. */
export const BIOMETRIC_CONSENT_LINK_CAPABILITY = Object.freeze({
  space: BIOMETRICS_SPACE,
  path: BIOMETRICS_VOICEPRINT_KEY_PATH,
  actions: Object.freeze([BIOMETRICS_VOICEPRINT_MATCH]),
});

/** How long an unanswered invite stays open. A grant's own duration is separate (`durationSeconds`). */
export const BIOMETRIC_CONSENT_LINK_INVITE_TTL_SECONDS = 7 * DAY;
export const BIOMETRIC_CONSENT_LINK_ID_PREFIX = 'bcl_';
export const CONSENT_LINK_IDENTIFIER_PREFIX = 'biometric:consent-link:';
export const CONSENT_LINK_RESULT_IDENTIFIER_PREFIX = 'biometric:consent-link-result:';

// Keep family invites invisible to binaries that would approve them without disclosure.
// Legacy bcl_ IDs have exactly 24 random characters after the prefix.
function inviteIdentifier(linkId: string): string {
  return (/^bcl_f1_[A-Za-z0-9_-]{24}$/.test(linkId) ? 'biometric:family-link:' : CONSENT_LINK_IDENTIFIER_PREFIX) + linkId;
}
export const ENROLLED_IDENTIFIER_PREFIX = 'biometric:enrolled:';
/** Enrolled-template metadata outlives no release: it is ignored once the release it was made under ends. */
const ENROLLED_METADATA_TTL_MS = 365 * DAY * 1000;

const LINK_ID = /^[A-Za-z0-9_-]{1,128}$/;
const DID = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;
const MAX_TEXT = 256;
const MAX_DISPLAY_NAME = 100;
const MAX_STATE = 512;
/** The largest enrollment body: a template of `VOICEPRINT_MAX_DIM` float32 values, base64, plus its fields. */
export const MAX_ENROLLMENT_BODY_BYTES = 64 * 1024;
const LOCALHOST = new Set(['localhost', '127.0.0.1', '[::1]']);

export type ConsentLinkPurpose = typeof BIOMETRIC_CONSENT_LINK_PURPOSES[number];
export type ConsentLinkSurface = typeof BIOMETRIC_CONSENT_LINK_SURFACES[number];
export type ConsentLinkPreset = typeof BIOMETRIC_CONSENT_LINK_PRESETS[number];

export type ConsentLinkInvite = {
  linkId: string;
  requesterDid: string;
  requesterName: string;
  requesterLegalEntity: string;
  purpose: ConsentLinkPurpose;
  processingSurface: ConsentLinkSurface;
  scopePreset: ConsentLinkPreset;
  durationSeconds: number;
  meetingId: string | null;
  groupName: string | null;
  callbackUrl: string | null;
  webhookUrl: string | null;
  state: string | null;
  createdBy: string | null;
  /** The OpenKey OAuth client that created the link, its registered name and its redirect-URI origins. */
  requesterClientId?: string | null;
  family?: FamilySnapshot;
  appName?: string | null;
  appOrigins?: string[];
  /** Signs the `webhookUrl` notification; returned once to the creator. */
  webhookSecret?: string | null;
  createdAt: string;
  expiresAt: string;
  status: 'pending' | 'approved' | 'declined';
  /** Set when approved: the delegation CID handed to the requester (never the delegation itself). */
  delegationCid: string | null;
  answeredBy: string | null;
};

/** Opaque AES-256-GCM envelope sealed by PTX (`BIOMETRICS_SEAL_KEY`); never holds plaintext embeddings. */
export type SealedVoiceprintV1 = {
  schema: 'tinycloud.biometrics.voiceprint.sealed/v1';
  alg: 'aes-256-gcm';
  dim: number;
  model_id: string;
  model_version: string;
  channel_type: string;
  enrolled_speech_secs: number;
  calibration_version: string;
  consent_record_id: string;
  iv_b64: string;
  ciphertext_b64: string;
  tag_b64: string;
};

export type EnrolledTemplateMetadata = {
  modelId: string;
  modelVersion: string;
  channelType: string;
  processingSurface: ConsentLinkSurface;
  enrolledSpeechSecs: number;
  consentRecordId: string;
  calibrationVersion: string | null;
  enrolledAt: string;
  sealedVoiceprint?: SealedVoiceprintV1;
};

// ---------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------

export type ConsentLinkFailure = { status: 400 | 403 | 404 | 409 | 410 | 502 | 503; body: Record<string, unknown> };

export class ConsentLinkError extends Error {
  constructor(readonly failure: ConsentLinkFailure) {
    super(String(failure.body.error));
    this.name = 'ConsentLinkError';
  }
}

const fail = (status: ConsentLinkFailure['status'], error: string, extra: Record<string, unknown> = {}): never => {
  throw new ConsentLinkError({ status, body: { error, ...extra } });
};

// ---------------------------------------------------------------------------------------------------------------
// Invite validation
// ---------------------------------------------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function text(value: unknown, field: string, optional = false, max = MAX_TEXT): string | null {
  if ((value === undefined || value === null) && optional) return null;
  if (typeof value !== 'string' || value.trim() === '' || value.length > max || CONTROL.test(value)) {
    return fail(400, 'invalid_request', { field });
  }
  return value.trim();
}

function oneOf<T extends string>(values: readonly T[], value: unknown, field: string): T {
  if (typeof value === 'string' && (values as readonly string[]).includes(value)) return value as T;
  return fail(400, 'invalid_request', { field });
}

/**
 * An https URL (http only for a loopback host outside production), with no credentials or fragment, normalized.
 * Details: TC-4610
 */
export function validateConsentLinkUrl(value: unknown, field: string, allowLocalhost = allowInsecureLocalhost()): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value === '' || value.length > 2048) return fail(400, 'invalid_request', { field });
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return fail(400, 'invalid_request', { field });
  }
  if (url.username || url.password || url.hash) return fail(400, 'invalid_request', { field });
  if (url.protocol === 'https:') return url.toString();
  if (url.protocol === 'http:' && allowLocalhost && LOCALHOST.has(url.hostname)) return url.toString();
  return fail(400, 'invalid_request', { field });
}

function allowInsecureLocalhost(env: Record<string, string | undefined> = process.env): boolean {
  return env.NODE_ENV !== 'production' && env.TEE_MODE !== 'production';
}

/** Fields an invite may carry. Anything else (raw capabilities, extra grants, profile fields) is refused. */
const INVITE_FIELDS = new Set([
  'schema', 'requesterDid', 'requesterName', 'requesterLegalEntity', 'purpose', 'processingSurface', 'scopePreset',
  'durationSeconds', 'meetingId', 'groupName', 'callbackUrl', 'webhookUrl', 'state', 'capability',
  'displayNameOnly', 'noAppInstall', 'biometricOnly', 'familyScope',
]);
/** Fields that try to widen what is granted; refused with 403 rather than 400. */
const WIDENING_FIELDS = new Set([
  'capabilities', 'permissions', 'abilities', 'actions', 'resources', 'recap', 'siwe', 'bundle', 'additionalCapabilities',
  'profileFields', 'autoSign', 'renew', 'renewal', 'space', 'path',
]);

export type InviteInput = Omit<
  ConsentLinkInvite,
  'linkId' | 'createdBy' | 'createdAt' | 'expiresAt' | 'status' | 'delegationCid' | 'answeredBy'
  | 'requesterClientId' | 'appName' | 'appOrigins' | 'webhookSecret' | 'family'
> & { familyScope?: typeof ONE_SCOPE };

/**
 * Who creates a link: a signed-in OpenKey session on the account origin, or an OpenKey OAuth client acting for one
 * of its users (with the client's registered name and the origins of its registered redirect URIs).
 */
export type ConsentLinkRequester =
  | { kind: 'session'; userId: string }
  | { kind: 'oauth'; userId: string; clientId: string; appName: string; appOrigins: string[]; redirectUris?: string[]; origin?: string };

/** Who asks for a link's result: the same account, through the same OAuth client when one created the link. */
export type ConsentLinkPrincipal = { userId: string; clientId: string | null; origin?: string };

function originOf(url: string): string | null {
  try {
    const origin = new URL(url).origin;
    return origin === 'null' ? null : origin;
  } catch {
    return null;
  }
}

/** The distinct http(s) origins of an OAuth client's registered redirect URIs. */
export function redirectUriOrigins(redirectUris: readonly string[]): string[] {
  const origins = new Set<string>();
  for (const uri of redirectUris) {
    const origin = originOf(uri);
    if (origin && (origin.startsWith('https://') || origin.startsWith('http://'))) origins.add(origin);
  }
  return [...origins];
}

/**
 * Validates an invite request: the `@tinycloud/sdk-core` request payload, with the hardcoded invariants either
 * absent or exactly as the contract states. Throws `ConsentLinkError`.
 * Details: TC-4610
 */
export function validateInviteRequest(body: unknown): InviteInput {
  if (!isPlainObject(body)) return fail(400, 'invalid_request', { field: 'body' });
  for (const key of Object.keys(body)) {
    if (WIDENING_FIELDS.has(key)) return fail(403, 'biometric_scope_not_grantable', { field: key });
    if (!INVITE_FIELDS.has(key)) return fail(400, 'invalid_request', { field: key });
  }
  if (body.schema !== undefined && body.schema !== BIOMETRIC_CONSENT_LINK_REQUEST_SCHEMA) {
    return fail(400, 'invalid_request', { field: 'schema' });
  }
  for (const flag of ['displayNameOnly', 'noAppInstall', 'biometricOnly'] as const) {
    if (body[flag] !== undefined && body[flag] !== true) return fail(403, 'biometric_scope_not_grantable', { field: flag });
  }
  if (body.capability !== undefined && !isExactCapability(body.capability)) {
    return fail(403, 'biometric_scope_not_grantable', { field: 'capability' });
  }

  if (typeof body.requesterDid !== 'string' || body.requesterDid.length > MAX_TEXT || !DID.test(body.requesterDid)) {
    return fail(400, 'invalid_request', { field: 'requesterDid' });
  }
  const requesterName = text(body.requesterName, 'requesterName')!;
  const requesterLegalEntity = text(body.requesterLegalEntity, 'requesterLegalEntity')!;
  const purpose = oneOf(BIOMETRIC_CONSENT_LINK_PURPOSES, body.purpose, 'purpose');
  const processingSurface = oneOf(BIOMETRIC_CONSENT_LINK_SURFACES, body.processingSurface, 'processingSurface');
  if (body.familyScope !== undefined && (body.familyScope !== ONE_SCOPE || purpose !== 'voiceprint_peer_match'
    || processingSurface !== 'attested_tee')) return fail(400, 'invalid_request', { field: 'familyScope' });
  const scopePreset = body.scopePreset === undefined
    ? (body.durationSeconds === undefined ? 'this_meeting' : 'custom')
    : oneOf(BIOMETRIC_CONSENT_LINK_PRESETS, body.scopePreset, 'scopePreset');

  let durationSeconds: number;
  if (body.durationSeconds !== undefined) {
    const value = body.durationSeconds;
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
      return fail(400, 'invalid_request', { field: 'durationSeconds' });
    }
    if (value > BIOMETRIC_CONSENT_LINK_MAX_SECONDS) return fail(403, 'biometric_expiry_exceeds_limit', { field: 'durationSeconds' });
    durationSeconds = value;
  } else if (scopePreset === 'custom') {
    return fail(400, 'invalid_request', { field: 'durationSeconds' });
  } else {
    durationSeconds = BIOMETRIC_CONSENT_LINK_PRESET_SECONDS[scopePreset];
  }

  return {
    ...(body.familyScope === ONE_SCOPE ? { familyScope: ONE_SCOPE } : {}),
    requesterDid: body.requesterDid,
    requesterName,
    requesterLegalEntity,
    purpose,
    processingSurface,
    scopePreset,
    durationSeconds,
    meetingId: text(body.meetingId, 'meetingId', true),
    groupName: text(body.groupName, 'groupName', true),
    callbackUrl: validateConsentLinkUrl(body.callbackUrl, 'callbackUrl'),
    webhookUrl: validateConsentLinkUrl(body.webhookUrl, 'webhookUrl'),
    state: text(body.state, 'state', true, MAX_STATE),
  };
}

function isExactCapability(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  const keys = Object.keys(value).sort();
  if (keys.join(',') !== 'actions,path,space') return false;
  return value.space === BIOMETRICS_SPACE
    && value.path === BIOMETRICS_VOICEPRINT_KEY_PATH
    && Array.isArray(value.actions)
    && value.actions.length === 1
    && value.actions[0] === BIOMETRICS_VOICEPRINT_MATCH;
}

export function isConsentLinkId(value: string): boolean {
  return LINK_ID.test(value);
}

/** A 24-character URL-safe id (144 random bits). */
export function newConsentLinkId(): string {
  return `${BIOMETRIC_CONSENT_LINK_ID_PREFIX}${randomBytes(18).toString('base64url')}`;
}

/**
 * What anyone with the link may see: the request, never who answered or the delegation. The requester's name and
 * legal entity are its own words (`requesterVerified: false`); `appName` is the OAuth client's registered name.
 */
export function publicInvite(invite: ConsentLinkInvite) {
  return {
    linkId: invite.linkId,
    ...(invite.family ? { family: disclosure(invite.family) } : {}),
    requesterDid: invite.requesterDid,
    requesterName: invite.requesterName,
    requesterLegalEntity: invite.requesterLegalEntity,
    requesterVerified: false as const,
    appName: invite.appName ?? null,
    appOrigins: [...(invite.appOrigins ?? [])],
    callbackHost: invite.callbackUrl ? new URL(invite.callbackUrl).host : null,
    purpose: invite.purpose,
    processingSurface: invite.processingSurface,
    scopePreset: invite.scopePreset,
    durationSeconds: invite.durationSeconds,
    meetingId: invite.meetingId,
    groupName: invite.groupName,
    hasCallback: invite.callbackUrl !== null,
    capability: { ...BIOMETRIC_CONSENT_LINK_CAPABILITY, actions: [...BIOMETRIC_CONSENT_LINK_CAPABILITY.actions] },
    displayNameOnly: true as const,
    noAppInstall: true as const,
    biometricOnly: true as const,
    status: invite.status,
    expiresAt: invite.expiresAt,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Approval validation
// ---------------------------------------------------------------------------------------------------------------

export type ApprovalInput = { durationSeconds: number; optionalDisplayName: string | null };

const APPROVAL_FIELDS = new Set([
  'consentConfirmed', 'ageAndExplicitConfirmed', 'expiresInSeconds', 'optionalDisplayName',
  'passkeyAssertion', 'familyDigest',
]);

/**
 * The guest's answer: both confirmations literally `true`, a duration no longer than the invite's (and the cap),
 * and at most a display name. Any other field (profile data, capabilities) is refused.
 * Details: TC-4610
 */
export function validateApproval(body: unknown, invite: ConsentLinkInvite): ApprovalInput {
  if (!isPlainObject(body)) return fail(400, 'invalid_request', { field: 'body' });
  for (const key of Object.keys(body)) {
    if (WIDENING_FIELDS.has(key)) return fail(403, 'biometric_scope_not_grantable', { field: key });
    if (!APPROVAL_FIELDS.has(key)) return fail(400, 'invalid_request', { field: key });
  }
  if (body.familyDigest !== invite.family?.digest) return fail(409, 'family_scope_changed');
  if (body.consentConfirmed !== true) return fail(400, 'biometric_explicit_consent_required', { field: 'consentConfirmed' });
  if (body.ageAndExplicitConfirmed !== true) {
    return fail(400, 'biometric_explicit_consent_required', { field: 'ageAndExplicitConfirmed' });
  }
  const cap = Math.min(invite.durationSeconds, BIOMETRIC_CONSENT_LINK_MAX_SECONDS);
  let durationSeconds = cap;
  if (body.expiresInSeconds !== undefined && body.expiresInSeconds !== null) {
    const value = body.expiresInSeconds;
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
      return fail(400, 'invalid_request', { field: 'expiresInSeconds' });
    }
    if (value > cap) return fail(403, 'biometric_expiry_exceeds_limit', { field: 'expiresInSeconds', maxSeconds: cap });
    durationSeconds = value;
  }
  let optionalDisplayName: string | null = null;
  if (body.optionalDisplayName !== undefined && body.optionalDisplayName !== null) {
    if (typeof body.optionalDisplayName !== 'string') return fail(400, 'invalid_request', { field: 'optionalDisplayName' });
    const trimmed = body.optionalDisplayName.trim();
    if (trimmed.length > MAX_DISPLAY_NAME || CONTROL.test(trimmed)) {
      return fail(400, 'invalid_request', { field: 'optionalDisplayName' });
    }
    optionalDisplayName = trimmed || null;
  }
  return { durationSeconds, optionalDisplayName };
}

// ---------------------------------------------------------------------------------------------------------------
// Enrollment template validation
// ---------------------------------------------------------------------------------------------------------------

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

export const VOICEPRINT_TEMPLATE_SCHEMA = 'tinycloud.biometrics.voiceprint/v1';
export const VOICEPRINT_MIN_DIM = 64;
export const VOICEPRINT_MAX_DIM = 4096;
const TEMPLATE_FIELDS = new Set([
  'schema', 'embedding_fp32_b64', 'dim', 'model_id', 'model_version', 'channel_type', 'enrolled_speech_secs',
  'calibration_version',
]);
const MODEL_TEXT = /^[A-Za-z0-9._:/@+-]{1,128}$/;

/** A voiceprint computed in the guest's browser: everything but `consent_record_id`, which the server sets. */
export type ClientVoiceprintTemplate = Omit<VoiceprintTemplateV1, 'consent_record_id' | 'sealed_voiceprint'>;

/**
 * Decodes a little-endian float32 embedding, refusing a wrong length, a non-finite value or an all-zero vector.
 * Returns null when it is unusable.
 */
export function decodeEmbedding(b64: unknown, dim: number): Float32Array | null {
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length % 4 !== 0 || !BASE64.test(b64)) return null;
  const bytes = Buffer.from(b64, 'base64');
  if (bytes.length !== dim * 4) return null;
  const out = new Float32Array(dim);
  let norm = 0;
  for (let i = 0; i < dim; i++) {
    const value = bytes.readFloatLE(i * 4);
    if (!Number.isFinite(value)) return null;
    out[i] = value;
    norm += value * value;
  }
  bytes.fill(0);
  return norm > 0 ? out : null;
}

export function validateClientTemplate(value: unknown): ClientVoiceprintTemplate {
  const bad = (field: string): never => fail(400, 'invalid_template', { field: `template.${field}` });
  if (!isPlainObject(value)) return bad('body');
  for (const key of Object.keys(value)) if (!TEMPLATE_FIELDS.has(key)) return bad(key);
  if (value.schema !== VOICEPRINT_TEMPLATE_SCHEMA) return bad('schema');
  const dim = value.dim;
  if (typeof dim !== 'number' || !Number.isSafeInteger(dim) || dim < VOICEPRINT_MIN_DIM || dim > VOICEPRINT_MAX_DIM) return bad('dim');
  const embedding = decodeEmbedding(value.embedding_fp32_b64, dim);
  if (!embedding) return bad('embedding_fp32_b64');
  embedding.fill(0);
  if (typeof value.model_id !== 'string' || !MODEL_TEXT.test(value.model_id)) return bad('model_id');
  if (typeof value.model_version !== 'string' || !MODEL_TEXT.test(value.model_version)) return bad('model_version');
  const channelType = oneOf(BIOMETRIC_CHANNEL_TYPES, value.channel_type ?? 'close_talk', 'template.channel_type');
  const secs = value.enrolled_speech_secs;
  if (typeof secs !== 'number' || !Number.isFinite(secs) || secs < 1 || secs > 600) return bad('enrolled_speech_secs');
  let calibration: string | null = null;
  if (value.calibration_version !== undefined && value.calibration_version !== null) {
    if (typeof value.calibration_version !== 'string' || !MODEL_TEXT.test(value.calibration_version)) return bad('calibration_version');
    calibration = value.calibration_version;
  }
  return {
    schema: VOICEPRINT_TEMPLATE_SCHEMA,
    embedding_fp32_b64: value.embedding_fp32_b64 as string,
    dim,
    model_id: value.model_id,
    model_version: value.model_version,
    channel_type: channelType,
    enrolled_speech_secs: secs,
    calibration_version: calibration,
  };
}

export type EnrollmentInput = {
  template: ClientVoiceprintTemplate;
  /** The node the guest chose for the template (one of the storage options); null: TinyCloud's node. */
  storageHost: string | null;
};

/**
 * `{template}`, computed in the guest's browser, and optionally `storageHost`, the node chosen from the storage
 * options. Nothing else is accepted.
 */
export function validateEnrollment(body: unknown): EnrollmentInput {
  if (!isPlainObject(body)) return fail(400, 'invalid_request', { field: 'body' });
  const keys = Object.keys(body).filter((key) => key !== 'storageHost');
  if (keys.length !== 1 || keys[0] !== 'template') {
    return fail(400, 'invalid_request', { field: keys.find((key) => key !== 'template') ?? 'body' });
  }
  let storageHost: string | null = null;
  if (Object.hasOwn(body, 'storageHost') && body.storageHost !== null) {
    if (typeof body.storageHost !== 'string' || body.storageHost.length === 0 || body.storageHost.length > 2048) {
      return fail(400, 'invalid_request', { field: 'storageHost' });
    }
    storageHost = body.storageHost;
  }
  return { template: validateClientTemplate(body.template), storageHost };
}

// ---------------------------------------------------------------------------------------------------------------
// Injectable dependencies
// ---------------------------------------------------------------------------------------------------------------

/** The `v1` template written to the owner's `biometrics` space. */
export type VoiceprintTemplateV1 = {
  schema: string;
  embedding_fp32_b64: string;
  dim: number;
  model_id: string;
  model_version: string;
  channel_type: string;
  enrolled_speech_secs: number;
  calibration_version?: string | null;
  consent_record_id: string;
  sealed_voiceprint?: SealedVoiceprintV1;
};

export interface BiometricsSpaceWriter {
  /**
   * Throws `UnavailableError` when the node for `storageHost` cannot give a voiceprint its own key (a node that serves
   * no named keys). Writes nothing.
   */
  requireStorage?(input: { storageHost: string | null }): Promise<void>;
  /**
   * Creates the owner's `biometrics` space and the voiceprint's key when missing and writes the template, sealed under
   * that key, at `path`. Refuses to write over a template already there.
   */
  provisionAndStoreTemplate(input: {
    userId: string;
    ownerDid: string;
    space: typeof BIOMETRICS_SPACE;
    path: typeof BIOMETRICS_VOICEPRINT_TEMPLATE_PATH;
    template: VoiceprintTemplateV1;
    keyRecord: OwnerKey;
    /** The ledger host the template goes to: null for TinyCloud's configured node. Always named by the caller. */
    storageHost: string | null;
    /** Aborted once the caller has given up: no key is made and nothing is written after that. */
    signal?: AbortSignal;
  }): Promise<void>;
  /**
   * Records the `:biometrics` space in the owner's space registry after a stored template, with the node it is on.
   * Create-only and safe to repeat; never throws. Called once the enroll lock is released, so it never holds the
   * account row.
   */
  registerSpace?(input: { ownerDid: string; keyRecord: OwnerKey; storageHost: string | null }): Promise<void>;
  /**
   * The nodes the owner may keep the template on: TinyCloud's configured node, then `ownNode`, the node the owner
   * chose for their account on OpenKey's account setup page (null: none), when it is one a node egress session
   * accepts. Absent: TinyCloud's node only, no choice.
   */
  storageOptions?(input: { ownNode: string | null }): Promise<BiometricStorageOptions>;
  /**
   * Creates the owner's `:biometrics` space and its encryption network on the node for ledger host `storageHost` (null:
   * TinyCloud's node), without a template or the voiceprint's key: that one is made by the write that needs it. Throws
   * when the node cannot be reached or refuses, or serves no named keys.
   */
  ensureSpace?(input: { ownerDid: string; keyRecord: OwnerKey; storageHost: string | null }): Promise<void>;
}

export type OwnerKey = {
  id: string;
  userId: string | null;
  address: string;
  sealedBlob: string | null;
  sealingContext: string | null;
};

export type SignedDelegation = { siwe: string; signature: string };

export interface BiometricDelegationSigner {
  sign(input: { key: OwnerKey; siwe: string }): Promise<string>;
}

export type StoredConsentLinkResult = {
  callback: BiometricConsentLinkCallback;
  approvedByUserId: string;
  approvedAt: string;
};

export type ConsentLinkStore = {
  put(invite: ConsentLinkInvite): Promise<void>;
  get(linkId: string): Promise<ConsentLinkInvite | null>;
  update(invite: ConsentLinkInvite): Promise<void>;
  putEnrolled(userId: string, metadata: EnrolledTemplateMetadata): Promise<void>;
  getEnrolled(userId: string): Promise<EnrolledTemplateMetadata | null>;
  putResult?(linkId: string, result: StoredConsentLinkResult, expiresAt: Date): Promise<void>;
  getResult?(linkId: string): Promise<StoredConsentLinkResult | null>;
  deleteResult?(linkId: string): Promise<void>;
};

/** Sends the signed `biometric.consent_link.answered` notification (no delegation in it) to a proved URL. */
export type ConsentLinkWebhookDeliverer = (input: {
  url: string;
  secret: string;
  event: BiometricConsentLinkAnsweredEvent;
}) => Promise<void>;

/** SSRF-safe delivery: public DNS answers only, pinned HTTPS, no redirects. */
export const pinnedConsentLinkWebhookDeliverer: ConsentLinkWebhookDeliverer = async ({ url, secret, event }) => {
  await deliverBiometricWebhook({ url, secret }, event, { maxAttempts: 3 });
};

export type BiometricsConsentLinkDeps = {
  store?: ConsentLinkStore;
  spaceWriter?: BiometricsSpaceWriter;
  signer?: BiometricDelegationSigner;
  /** The owner's primary managed key, or null when the account has none. */
  ownerKey?: (userId: string) => Promise<OwnerKey | null>;
  now?: () => Date;
  /** SIWE domain of the delegation. */
  siweDomain?: string;
  /** Webhook deliverer for `invite.webhookUrl` when the link is answered (best-effort, non-blocking). */
  webhookDeliverer?: ConsentLinkWebhookDeliverer;
  /** The approval passkey gate (the account's passkey approval mode); null lets the approval go ahead. */
  approvalPasskey?: (input: { userId: string; sessionId: string | null; linkId: string; assertion: unknown }) => Promise<{ code: string; error: string } | null>;
  /** The account's manage-key mode and holds; a refusal code, or null when OpenKey may sign for it. */
  signingAllowed?: (userId: string, tx: ServiceTransaction) => Promise<string | null>;
  /** Erases a template written while a purge or withdrawal was recorded; defaults to the node eraser. */
  eraseTemplate?: EraseStoredTemplate;
  /** Bounds the whole node write of an enrollment; defaults to `ENROLL_NODE_WRITE_TIMEOUT_MS`. */
  nodeWriteTimeoutMs?: number;
};

/** Fails closed: a dependency (storage, signing key) is not configured. */
export class UnavailableError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'UnavailableError';
  }
}

/** No template storage configured: refuses. */
export const unavailableSpaceWriter: BiometricsSpaceWriter = {
  async provisionAndStoreTemplate() {
    throw new UnavailableError('template_storage_unavailable');
  },
};

/** Whether the writer is the fail-closed default. */
function writerConfigured(writer: BiometricsSpaceWriter): boolean {
  return writer !== unavailableSpaceWriter;
}

/** Signs with the owner's TEE-sealed managed key. */
export const managedKeyDelegationSigner: BiometricDelegationSigner = {
  async sign({ key, siwe }) {
    if (!key.sealedBlob) throw new UnavailableError('managed_key_required');
    const { signManagedKey } = await import('./managed-key-signing');
    return await signManagedKey(key, key.sealedBlob, siwe);
  },
};

/** Validates a PTX-sealed AES-256-GCM envelope field-by-field, stripping anything unexpected (never plaintext). */
export function parseSealedVoiceprint(value: unknown): SealedVoiceprintV1 | undefined {
  if (!isPlainObject(value)) return undefined;
  const v = value;
  const ok = v.schema === 'tinycloud.biometrics.voiceprint.sealed/v1'
    && v.alg === 'aes-256-gcm'
    && typeof v.dim === 'number' && Number.isSafeInteger(v.dim) && v.dim > 0
    && typeof v.model_id === 'string' && v.model_id.length > 0
    && typeof v.model_version === 'string'
    && typeof v.channel_type === 'string'
    && typeof v.enrolled_speech_secs === 'number' && Number.isFinite(v.enrolled_speech_secs)
    && typeof v.calibration_version === 'string'
    && typeof v.consent_record_id === 'string' && v.consent_record_id.length > 0
    && typeof v.iv_b64 === 'string' && BASE64.test(v.iv_b64)
    && typeof v.ciphertext_b64 === 'string' && BASE64.test(v.ciphertext_b64)
    && typeof v.tag_b64 === 'string' && BASE64.test(v.tag_b64);
  if (!ok) return undefined;
  return {
    schema: 'tinycloud.biometrics.voiceprint.sealed/v1',
    alg: 'aes-256-gcm',
    dim: v.dim as number,
    model_id: v.model_id as string,
    model_version: v.model_version as string,
    channel_type: v.channel_type as string,
    enrolled_speech_secs: v.enrolled_speech_secs as number,
    calibration_version: v.calibration_version as string,
    consent_record_id: v.consent_record_id as string,
    iv_b64: v.iv_b64 as string,
    ciphertext_b64: v.ciphertext_b64 as string,
    tag_b64: v.tag_b64 as string,
  };
}

type VerificationDatabase = Pick<PrismaClient, 'verification'>;

/**
 * Invites and enrolled-template metadata as `verification` rows: `biometric:consent-link:<id>` and
 * `biometric:enrolled:<userId>`. Neither row holds audio or template data.
 */
export function verificationConsentLinkStore(database: VerificationDatabase, now: () => Date = () => new Date()): ConsentLinkStore {
  const read = async <T>(identifier: string): Promise<T | null> => {
    const row = await database.verification.findFirst({
      where: { identifier, expiresAt: { gt: now() } },
      orderBy: { createdAt: 'desc' },
    });
    if (!row) return null;
    try {
      return JSON.parse(row.value) as T;
    } catch {
      return null;
    }
  };
  return {
    async put(invite) {
      await database.verification.create({
        data: {
          id: invite.linkId.startsWith(BIOMETRIC_CONSENT_LINK_ID_PREFIX) ? invite.linkId : `${BIOMETRIC_CONSENT_LINK_ID_PREFIX}${invite.linkId}`,
          identifier: inviteIdentifier(invite.linkId),
          value: JSON.stringify(invite),
          expiresAt: new Date(invite.expiresAt),
        },
      });
    },
    get: (linkId) => read<ConsentLinkInvite>(inviteIdentifier(linkId)),
    async update(invite) {
      await database.verification.updateMany({
        where: { identifier: inviteIdentifier(invite.linkId) },
        data: { value: JSON.stringify(invite) },
      });
    },
    async putEnrolled(userId, metadata) {
      const identifier = ENROLLED_IDENTIFIER_PREFIX + userId;
      await database.verification.deleteMany({ where: { identifier } });
      await database.verification.create({
        data: {
          id: `bce_${randomBytes(12).toString('base64url')}`,
          identifier,
          userId,
          value: JSON.stringify(metadata),
          expiresAt: new Date(now().getTime() + ENROLLED_METADATA_TTL_MS),
        },
      });
    },
    getEnrolled: (userId) => read<EnrolledTemplateMetadata>(ENROLLED_IDENTIFIER_PREFIX + userId),
    async putResult(linkId, result, expiresAt) {
      const identifier = CONSENT_LINK_RESULT_IDENTIFIER_PREFIX + linkId;
      await database.verification.deleteMany({ where: { identifier } });
      await database.verification.create({
        data: {
          id: `bcr_${randomBytes(12).toString('base64url')}`,
          identifier,
          value: JSON.stringify(result),
          expiresAt,
        },
      });
    },
    getResult: (linkId) => read<StoredConsentLinkResult>(CONSENT_LINK_RESULT_IDENTIFIER_PREFIX + linkId),
    async deleteResult(linkId) {
      await database.verification.deleteMany({ where: { identifier: CONSENT_LINK_RESULT_IDENTIFIER_PREFIX + linkId } });
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------------------------------------------

/** The enrollment's ledger transactions make no network call: they take the account row and read or append rows. */
const ENROLL_TRANSACTION_TIMEOUT_MS = 10_000;
/** The whole node write of an enrollment (sign-in, encryption network and vault put), with no lock held. */
export const ENROLL_NODE_WRITE_TIMEOUT_MS = 30_000;

type ServiceDatabase = Pick<
  PrismaClient,
  'biometricConsentRecord' | 'biometricFamilyMember' | 'verification' | 'ethereumKey' | 'user' | 'passkey' | 'accountSetupRequest' | '$transaction'
>;
type ServiceTransaction = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];

type TemplateEvent = 'template_stored' | 'template_purged' | 'template_store_failed';

/** The latest of the last `template_stored`, `template_purged` and `template_store_failed` in the ledger, if any. */
function latestTemplateEvent(records: ReadonlyArray<{ eventType: string }>): TemplateEvent | null {
  for (let index = records.length - 1; index >= 0; index -= 1) {
    const { eventType } = records[index]!;
    if (eventType === 'template_stored' || eventType === 'template_purged' || eventType === 'template_store_failed') {
      return eventType;
    }
  }
  return null;
}

/** Drops the embedding from a parsed enrollment request body, whatever its shape. */
function clearRawTemplate(body: unknown): void {
  if (!isPlainObject(body) || !isPlainObject(body.template)) return;
  if (typeof body.template.embedding_fp32_b64 === 'string') body.template.embedding_fp32_b64 = '';
}

/** What an approval passkey for a consent link is bound to: this link, for this account. */
export function consentLinkApprovalBinding(linkId: string, userId: string) {
  return { purpose: 'biometric-consent-link-approve', requestDigest: approvalRequestDigest(linkId, userId) };
}

export type GuestStatus = {
  signedIn: true;
  hasActiveRelease: boolean;
  hasEnrolledVoiceprint: boolean;
  enrolledMetadata?: EnrolledTemplateMetadata;
};

export type BiometricConsentLinkCallback = {
  delegationCid: string;
  delegation: string;
  ownerDid: string;
  optionalDisplayName: string | null;
  purpose: ConsentLinkPurpose;
  expiresAt: string;
  biometricOnly: true;
  linkId: string;
  /** Opaque PTX-sealed ciphertext handle when PTX is configured with `BIOMETRICS_SEAL_KEY`. */
  sealedVoiceprint?: SealedVoiceprintV1;
};

/** The callback fields, in order. Anything else is never sent. */
export const BIOMETRIC_CONSENT_CALLBACK_FIELDS = [
  'delegationCid', 'delegation', 'ownerDid', 'optionalDisplayName', 'purpose', 'expiresAt', 'biometricOnly', 'linkId',
] as const;

/** Runs `work` and gives up on it, aborting its signal, after `timeoutMs`. `settled` resolves once it is over either way. */
async function withinDeadline(
  work: (signal: AbortSignal) => Promise<void>,
  timeoutMs: number,
): Promise<{ ok: true } | { ok: false; error: unknown; timedOut: boolean; settled: Promise<void> }> {
  const controller = new AbortController();
  const running = work(controller.signal);
  const { promise: deadline, reject } = Promise.withResolvers<never>();
  const timer = setTimeout(() => {
    controller.abort(new Error('template_write_timeout'));
    reject(controller.signal.reason);
  }, timeoutMs);
  try {
    await Promise.race([running, deadline]);
    return { ok: true };
  } catch (error) {
    return { ok: false, error, timedOut: controller.signal.aborted, settled: running.then(() => undefined, () => undefined) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Whether the write recorded as `reservation` still stands in `records`: the release it was recorded under is still
 * the active one, and nothing else was recorded for the template since.
 */
function reservationStands(
  records: readonly BiometricConsentRecordRow[],
  reservation: BiometricConsentRecordRow,
  releaseId: string,
  at: Date,
): boolean {
  const index = records.findIndex((record) => record.id === reservation.id);
  if (index < 0) return false;
  const since = records.slice(index + 1);
  if (latestTemplateEvent(since) !== null || since.some((record) => record.eventType === 'consent_withdrawn')) return false;
  return deriveBiometricState(records, at).activeRelease?.id === releaseId;
}

/**
 * Cleans up after a template write that failed, timed out or was overtaken, once it is over: the voiceprint's key is
 * destroyed and the template deleted on its node, with the owner key the write already holds (the account may be gone).
 *   - The write is first recorded as started anew, so no purge is recorded and no other write starts meanwhile. When
 *     another write was recorded since, what is on the node is that one's and nothing is touched.
 *   - Confirmed: `template_store_failed` is recorded, and none is stored. The release stays as it is.
 *   - Not confirmed: `template_stored` with `write_unconfirmed`. It is not usable, the owner can record again, and every
 *     deletion, and the retention sweep after a withdrawal, still goes to that node. Throws the node's error.
 * Nothing is recorded when the template was purged, or the account deleted, since.
 */
async function undoReservation(
  database: Pick<PrismaClient, '$transaction'>,
  input: {
    userId: string;
    release: BiometricConsentRecordRow;
    reservation: BiometricConsentRecordRow;
    key: OwnerKey;
    context: RequestContext;
    storageHost: string | null;
    eraseTemplate: EraseStoredTemplate;
    lockAccount: (tx: ServiceTransaction) => Promise<void>;
  },
): Promise<void> {
  const { userId, release, key, context, storageHost } = input;
  let last = input.reservation;
  const record = async (
    event: Pick<Parameters<typeof appendBiometricEvent>[2], 'eventType' | 'storageOutcome'>,
  ): Promise<'recorded' | 'replaced' | 'gone'> => await database.$transaction(async (tx) => {
    await input.lockAccount(tx);
    const records = await biometricAuditLog(tx, userId);
    const index = records.findIndex((row) => row.id === last.id);
    if (index < 0) return 'gone';
    const since = latestTemplateEvent(records.slice(index + 1));
    if (since !== null) return since === 'template_stored' ? 'replaced' : 'gone';
    last = await appendBiometricEvent(tx, release, {
      ...event, signatureMethod: WITHDRAWAL_SIGNATURE_METHOD, context, storageHost,
    });
    return 'recorded';
  }, { timeout: ENROLL_TRANSACTION_TIMEOUT_MS, maxWait: 10_000 });
  if (await record({ eventType: 'template_stored', storageOutcome: WRITE_STARTED }) === 'replaced') return;
  let storageOutcome: 'deleted' | 'absent';
  try {
    storageOutcome = await input.eraseTemplate({ userId, templateStored: true, storageHost, key });
  } catch (error) {
    await record({ eventType: 'template_stored', storageOutcome: WRITE_UNCONFIRMED });
    throw error;
  }
  await record({ eventType: 'template_store_failed', storageOutcome });
}

/**
 * Writes `template` to the owner's `biometrics` space on the node for ledger host `storageHost` (null: TinyCloud's
 * configured node) and records it as `template_stored` under `release`. No lock or transaction is held across the node
 * write. A node that cannot give the voiceprint its own key is refused first, before anything is recorded or deleted.
 *   1. Reserve: under the account row lock, the account may still be used (else 403 `access_denied`), the release and the
 *      node are checked, all before anything is recorded or deleted, and `template_stored` is appended with
 *      `write_started`, then the transaction commits. The row is recorded before the write, so a template that may exist
 *      always has its ledger row and every deletion finds it. One write at a time: another one is refused (409
 *      `enrollment_interrupted`) while the first may still be running.
 *   2. Write: the node write, bounded as a whole by `nodeWriteTimeoutMs`. A voiceprint already stored is deleted first,
 *      its key destroyed with it: the new one gets a new key and never overwrites. If any of it fails or times out,
 *      it is cleaned up (`undoReservation`) and the enrollment is refused; no usable voiceprint is stored then.
 *   3. Confirm: under the account row lock again, the reservation must still stand (same release, nothing recorded for
 *      the template since). Then `template_stored` is appended with `own_key`, and only that makes the voiceprint
 *      usable. Otherwise the template just written is cleaned up and the enrollment refused (409 `enrollment_interrupted`).
 * The embedding is cleared in every case.
 */
export async function storeTemplateUnderRelease(
  database: Pick<PrismaClient, '$transaction'>,
  spaceWriter: BiometricsSpaceWriter,
  now: () => Date,
  input: {
    userId: string;
    release: BiometricConsentRecordRow;
    key: OwnerKey;
    template: VoiceprintTemplateV1;
    context: RequestContext;
    /** The ledger host, already checked against the owner's storage choices (null: TinyCloud's configured node). */
    storageHost: string | null;
    /** The delegation the template was enrolled through, when it was not the owner's own flow. */
    delegationCid?: string | null;
    eraseTemplate: EraseStoredTemplate;
    nodeWriteTimeoutMs?: number;
    /** Stores only when the owner has no template yet; one already stored is refused with 409 `template_exists`. */
    createOnly?: boolean;
    /** Called with the clean-up of a write that failed or timed out (tests await it). */
    onReservationUndone?: (undo: Promise<void>) => void;
  },
): Promise<void> {
  const { userId, release, key, template, context, storageHost, eraseTemplate } = input;
  const transactionOptions = { timeout: ENROLL_TRANSACTION_TIMEOUT_MS, maxWait: 10_000 };
  const lockAccount = async (tx: ServiceTransaction) => {
    await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE', userId);
  };
  const recordStored = async (tx: ServiceTransaction, storageOutcome: TemplateSealing) => await appendBiometricEvent(tx, release, {
    eventType: 'template_stored',
    signatureMethod: WITHDRAWAL_SIGNATURE_METHOD,
    context,
    modelId: template.model_id,
    storageHost,
    storageOutcome,
    ...(input.delegationCid ? { delegationCid: input.delegationCid } : {}),
  });
  const cleanUp = async (reservation: BiometricConsentRecordRow) => await undoReservation(database, {
    userId, release, reservation, key, context, storageHost, eraseTemplate, lockAccount,
  });
  let reservation: BiometricConsentRecordRow;
  let replacing = false;
  try {
    try {
      await spaceWriter.requireStorage?.({ storageHost });
    } catch (error) {
      if (error instanceof UnavailableError) return fail(503, error.code);
      return fail(502, 'template_storage_failed');
    }
    reservation = await database.$transaction(async (tx) => {
      await lockAccount(tx);
      // The request was let in before this lock was taken: the account may have been locked since.
      const user = await tx.user.findUnique({ where: { id: userId }, select: { lockedAt: true, reviewerHoldAt: true } });
      if (!user || user.lockedAt || user.reviewerHoldAt) return fail(403, 'access_denied');
      const records = await biometricAuditLog(tx, userId);
      const current = deriveBiometricState(records, now()).activeRelease;
      if (!current || current.id !== release.id) return fail(403, 'biometric_release_required');
      if (input.delegationCid && evaluateUserDelegations(records, new Set([input.delegationCid]), now()).get(input.delegationCid) !== 'active') {
        return fail(403, 'delegation_inactive');
      }
      if (input.createOnly && hasUsableTemplate(records)) return fail(409, 'template_exists');
      if (templateWriteRunning(records, now())) return fail(409, 'enrollment_interrupted');
      // A template stored meanwhile (another enrollment) fixes the node: this one goes nowhere else.
      const stored = storedTemplateHost(records);
      if (stored !== undefined && stored !== storageHost) return fail(409, 'storage_host_fixed');
      replacing = stored !== undefined;
      return await recordStored(tx, WRITE_STARTED);
    }, transactionOptions);
    const written = await withinDeadline(async (signal) => {
      if (replacing) await eraseTemplate({ userId, templateStored: true, storageHost, key });
      signal.throwIfAborted();
      await spaceWriter.provisionAndStoreTemplate({
        userId,
        ownerDid: ownerDidOf(key.address),
        space: BIOMETRICS_SPACE,
        path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
        template,
        keyRecord: key,
        storageHost,
        signal,
      });
    }, input.nodeWriteTimeoutMs ?? ENROLL_NODE_WRITE_TIMEOUT_MS);
    if (!written.ok) {
      // A write that timed out may still land: it is cleaned up once it has finished either way.
      const undone = written.settled.then(async () => await cleanUp(reservation));
      input.onReservationUndone?.(undone);
      const logged = undone.catch(logBiometricsEnrollmentCleanupFailed);
      if (!written.timedOut) await logged;
      if (written.error instanceof UnavailableError) return fail(503, written.error.code);
      return fail(502, 'template_storage_failed');
    }
  } finally {
    template.embedding_fp32_b64 = '';
  }
  const stands = await database.$transaction(async (tx) => {
    await lockAccount(tx);
    if (!reservationStands(await biometricAuditLog(tx, userId), reservation, release.id, now())) return false;
    await recordStored(tx, SEALED_UNDER_OWN_KEY);
    return true;
  }, transactionOptions);
  if (stands) return;
  await cleanUp(reservation).catch(logBiometricsEnrollmentCleanupFailed);
  return fail(409, 'enrollment_interrupted');
}

/** Whether a space writer is configured (the fail-closed default is not). */
export function spaceWriterConfigured(writer: BiometricsSpaceWriter): boolean {
  return writerConfigured(writer);
}

type StorageChoiceDatabase = Pick<PrismaClient, 'accountSetupRequest' | 'biometricConsentRecord'>;

/** The owner's storage choices; null when the writer offers none (TinyCloud's node alone). */
export async function ownerStorageOptions(
  database: StorageChoiceDatabase,
  writer: BiometricsSpaceWriter,
  key: OwnerKey,
): Promise<BiometricStorageOptions | null> {
  if (!writer.storageOptions) return null;
  return await writer.storageOptions({ ownNode: await ownStorageNodeOrNone(database, key) });
}

/**
 * Where the owner's template would be kept: TinyCloud's node, preselected, and the owner's own node. With a template
 * already stored, only its node (`fixed`). `choose` is false when there is nothing to choose between.
 */
export async function ownerStorageChoices(
  database: StorageChoiceDatabase,
  writer: BiometricsSpaceWriter,
  userId: string,
  key: OwnerKey,
) {
  const options = await ownerStorageOptions(database, writer, key);
  if (!options) return { defaultHost: null, hosts: [], choose: false, fixed: false };
  const storedHost = storedTemplateHost(await biometricAuditLog(database, userId));
  if (storedHost === undefined) return { ...options, fixed: false };
  const host = storedHost ?? options.defaultHost;
  const stored = options.hosts.find((candidate) => candidate.host === host)
    ?? { host, hostname: new URL(host).hostname, tinycloud: storedHost === null };
  return { defaultHost: options.defaultHost, hosts: [stored], choose: false, fixed: true };
}

/**
 * The ledger host for an enrollment (null: TinyCloud's node). A stored template keeps its node; a new one goes to the
 * requested node only when it is one of the owner's storage options, checked here.
 */
export async function chooseStorageHost(
  database: StorageChoiceDatabase,
  writer: BiometricsSpaceWriter,
  userId: string,
  key: OwnerKey,
  requested: string | null,
): Promise<string | null> {
  const storedHost = storedTemplateHost(await biometricAuditLog(database, userId));
  if (requested === null) return storedHost ?? null;
  const options = await ownerStorageOptions(database, writer, key);
  if (!options) return fail(400, 'storage_host_not_offered');
  const resolved = resolveStorageHost({ requested, storedHost, options });
  if (!resolved.ok) return fail(resolved.status, resolved.code);
  return resolved.host;
}

/** Records the stored template's node in the owner's space registry, unless a purge came after the store. */
export async function registerStoredTemplateSpace(
  database: Pick<PrismaClient, 'biometricConsentRecord'>,
  writer: BiometricsSpaceWriter,
  userId: string,
  key: OwnerKey,
  storageHost: string | null,
): Promise<void> {
  if (!writer.registerSpace || latestTemplateEvent(await biometricAuditLog(database, userId)) !== 'template_stored') return;
  await writer.registerSpace({ ownerDid: ownerDidOf(key.address), keyRecord: key, storageHost });
}

export function createBiometricsConsentLinkService(database: ServiceDatabase, deps: BiometricsConsentLinkDeps = {}) {
  const now = deps.now ?? (() => new Date());
  const store = deps.store ?? verificationConsentLinkStore(database, now);
  /** The store read and written inside a transaction (an injected store is used as is). */
  const storeIn = (tx: ServiceTransaction): ConsentLinkStore => deps.store ?? verificationConsentLinkStore(tx, now);
  const spaceWriter = deps.spaceWriter ?? biometricsSpaceWriterFromEnv();
  const eraseTemplate = deps.eraseTemplate ?? nodeTemplateEraser(database);
  const signer = deps.signer ?? managedKeyDelegationSigner;
  const siweDomain = deps.siweDomain ?? (process.env.BIOMETRICS_SIWE_DOMAIN?.trim() || 'openkey.so');
  const webhookDeliverer = deps.webhookDeliverer ?? pinnedConsentLinkWebhookDeliverer;
  const approvalPasskey = deps.approvalPasskey ?? (async ({ userId, sessionId, linkId, assertion }) => {
    const refusal = await checkApprovalPasskey(
      database, { userId, sessionId }, consentLinkApprovalBinding(linkId, userId), 'sensitive', assertion,
    );
    return refusal ? { code: refusal.code, error: refusal.error } : null;
  });
  const signingAllowed = deps.signingAllowed ?? (async (userId: string, tx: ServiceTransaction) => {
    const user = await tx.user.findUnique({
      where: { id: userId }, select: { lockedAt: true, reviewerHoldAt: true, tinyCloudManageKeyMode: true },
    });
    if (!user || user.lockedAt || user.reviewerHoldAt) return 'access_denied';
    // The account took its key back: OpenKey signs nothing with it.
    if (user.tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE') return 'user_exclusive';
    return null;
  });
  const ownerKey = deps.ownerKey ?? (async (userId: string) => await database.ethereumKey.findFirst({
    where: { userId, custody: 'PERSONAL', keyType: 'MANAGED', archivedAt: null, isCanonicalTinyCloud: true },
    select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
  }));

  async function activeRelease(userId: string): Promise<BiometricConsentRecordRow | null> {
    return deriveBiometricState(await biometricAuditLog(database, userId), now()).activeRelease;
  }

  /**
   * Metadata counts only while it was made under the release that is active now (a withdrawal or purge ends it), and
   * while the voiceprint it describes is one OpenKey can match against.
   */
  async function enrolledFor(
    userId: string,
    release: BiometricConsentRecordRow | null,
    records: readonly BiometricConsentRecordRow[],
    from: ConsentLinkStore = store,
  ): Promise<EnrolledTemplateMetadata | null> {
    if (!release || !hasUsableTemplate(records)) return null;
    const metadata = await from.getEnrolled(userId);
    if (!metadata || metadata.consentRecordId !== release.id) return null;
    return metadata;
  }

  async function openInvite(linkId: string, from: ConsentLinkStore = store): Promise<ConsentLinkInvite> {
    if (!isConsentLinkId(linkId)) return fail(404, 'not_found');
    const invite = await from.get(linkId);
    if (!invite) return fail(404, 'not_found');
    if (new Date(invite.expiresAt).getTime() <= now().getTime()) return fail(410, 'consent_link_expired');
    return invite;
  }

  async function pendingInvite(linkId: string, from: ConsentLinkStore = store): Promise<ConsentLinkInvite> {
    const invite = await openInvite(linkId, from);
    if (invite.status !== 'pending') return fail(409, 'consent_link_already_answered', { status: invite.status });
    return invite;
  }

  /** The link's creator only: the same account, through the same OAuth client when a client created it. */
  async function ownInvite(linkId: string, principal: ConsentLinkPrincipal): Promise<ConsentLinkInvite> {
    const invite = await openInvite(linkId);
    if (!invite.createdBy || invite.createdBy !== principal.userId) return fail(404, 'not_found');
    if ((invite.requesterClientId ?? null) !== principal.clientId) return fail(404, 'not_found');
    if (invite.family) {
      const member = callingMember(await verifiedMembers(database), principal.clientId, principal.origin);
      if (!includesMember(invite.family, member) || !await requesterAvailable(principal.userId)) return fail(404, 'not_found');
    }
    return invite;
  }

  /**
   * Serialises every answer to one invite: the invite row is locked until the transaction ends, so a second
   * approval or a decline waits and then sees the first answer.
   */
  async function lockInvite(tx: ServiceTransaction, linkId: string): Promise<void> {
    await tx.$queryRawUnsafe('SELECT "id" FROM "verification" WHERE "identifier" = $1 FOR UPDATE', inviteIdentifier(linkId));
  }

  /** Best-effort, non-blocking: the notification carries no delegation; the creator claims the result itself. */
  function notify(invite: ConsentLinkInvite, status: 'approved' | 'declined', state: string | null): void {
    if (!invite.webhookUrl || !invite.webhookSecret) return;
    void webhookDeliverer({
      url: invite.webhookUrl,
      secret: invite.webhookSecret,
      event: consentLinkAnsweredEvent({ linkId: invite.linkId, status, state }),
    }).catch(() => undefined);
  }

  async function requesterAvailable(userId: string, db: Pick<ServiceDatabase, 'user'> = database) {
    const user = await db.user.findUnique({ where: { id: userId }, select: { lockedAt: true, reviewerHoldAt: true } });
    return !!user && !user.lockedAt && !user.reviewerHoldAt;
  }

  async function familyRequesterDid(userId: string): Promise<string> {
    if (!await requesterAvailable(userId)) return fail(403, 'requester_unavailable');
    const key = await ownerKey(userId);
    if (!key) return fail(403, 'requester_unavailable');
    return ownerDidOf(key.address);
  }

  return {
    store,

    /** A repeatable live projection, not a claim. No result rows, invite state or app secrets are read. */
    async familyGrants(principal: ConsentLinkPrincipal) {
      const members = await verifiedMembers(database);
      const member = callingMember(members, principal.clientId, principal.origin);
      if (!member) return fail(403, 'family_unavailable');
      const requesterDid = await familyRequesterDid(principal.userId);
      const at = now();
      const candidates = await database.biometricConsentRecord.findMany({
        where: {
          familyRequesterId: principal.userId, eventType: 'delegation_granted', expiresAt: { gt: at },
          user: { lockedAt: null, reviewerHoldAt: null, tinyCloudManageKeyMode: { not: 'USER_CONTROLLED_EXCLUSIVE' } },
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        distinct: ['userId'],
      });
      const ledgers = new Map<string, BiometricConsentRecordRow[]>();
      if (candidates.length) {
        const rows = await database.biometricConsentRecord.findMany({
          where: { userId: { in: candidates.map(grant => grant.userId) } },
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        });
        for (const row of rows) {
          const ledger = ledgers.get(row.userId);
          if (ledger) ledger.push(row);
          else ledgers.set(row.userId, [row]);
        }
      }
      const grants = [];
      for (const grant of candidates) {
        const consent = familyConsent(grant);
        const cid = grant.delegationCid;
        const ledger = ledgers.get(grant.userId);
        if (!consent || !includesMember(consent, member) || !cid || !grant.expiresAt || !ledger ||
            !hasUsableTemplate(ledger) || evaluateUserDelegations(ledger, new Set([cid]), at).get(cid) !== 'active') continue;
        grants.push({
          delegationCid: cid, ownerDid: consent.ownerDid, optionalDisplayName: consent.optionalDisplayName,
          purpose: grant.purpose, expiresAt: grant.expiresAt.toISOString(),
        });
      }
      return { familyScope: ONE_SCOPE, requesterDid, canInvite: familySnapshot(members) !== null, grants };
    },

    async create(body: unknown, requester: ConsentLinkRequester) {
      const { familyScope, ...input } = validateInviteRequest(body);
      let family: FamilySnapshot | null = null;
      if (familyScope) {
        if (requester.kind !== 'oauth') return fail(403, 'family_unavailable');
        const members = await verifiedMembers(database);
        family = familySnapshot(members);
        if (!family || !callingMember(members, requester.clientId, requester.origin)) return fail(403, 'family_unavailable');
        const did = await familyRequesterDid(requester.userId);
        if (input.requesterDid.toLowerCase() !== did.toLowerCase()) return fail(403, 'requester_unavailable');
        input.requesterDid = did;
      }
      const appOrigins = requester.kind === 'oauth' ? requester.appOrigins : [];
      // A return address must be one the requester proved it controls: the callback is one of the redirect URIs its
      // OAuth client registered, exactly; the webhook is on one of their origins.
      for (const field of ['callbackUrl', 'webhookUrl'] as const) {
        const url = input[field];
        if (url === null) continue;
        const origin = originOf(url);
        if (requester.kind !== 'oauth' || !origin || !appOrigins.includes(origin)) return fail(403, 'callback_not_proved', { field });
        if (field === 'callbackUrl' && !(requester.redirectUris ?? []).includes(url)) {
          return fail(403, 'callback_not_proved', { field });
        }
      }
      const createdAt = now();
      const webhookSecret = input.webhookUrl ? generateWebhookSecret() : null;
      const invite: ConsentLinkInvite = {
        ...input,
        ...(family ? { family } : {}),
        linkId: family ? `bcl_f1_${randomBytes(18).toString('base64url')}` : newConsentLinkId(),
        createdBy: requester.userId,
        requesterClientId: requester.kind === 'oauth' ? requester.clientId : null,
        appName: requester.kind === 'oauth' ? requester.appName : null,
        appOrigins,
        webhookSecret,
        createdAt: createdAt.toISOString(),
        expiresAt: new Date(createdAt.getTime() + BIOMETRIC_CONSENT_LINK_INVITE_TTL_SECONDS * 1000).toISOString(),
        status: 'pending',
        delegationCid: null,
        answeredBy: null,
      };
      await store.put(invite);
      return {
        linkId: invite.linkId,
        path: `/a/${invite.linkId}`,
        consentLinkPath: `/biometrics/consent-link/${invite.linkId}`,
        expiresAt: invite.expiresAt,
        ...(family ? { familyScope: family.scope } : {}),
        ...(webhookSecret ? { webhookSecret } : {}),
      };
    },

    async read(linkId: string, userId: string | null) {
      const invite = await openInvite(linkId);
      const result: Record<string, unknown> = {
        invite: publicInvite(invite),
        signedIn: false,
        enrollment: { clientTemplate: true },
      };
      if (userId) {
        const records = await biometricAuditLog(database, userId);
        const release = deriveBiometricState(records, now()).activeRelease;
        const enrolled = await enrolledFor(userId, release, records);
        const guest: GuestStatus = {
          signedIn: true,
          hasActiveRelease: release !== null,
          hasEnrolledVoiceprint: release !== null && enrolled !== null,
          ...(enrolled ? { enrolledMetadata: enrolled } : {}),
        };
        Object.assign(result, guest);
      }
      return result;
    },

    /**
     * Where the guest's template would be kept: TinyCloud's node, preselected, and the other nodes of their space
     * registry. With a template already stored, only its node (`fixed`). `choose` is false when there is nothing to
     * choose between.
     */
    async storage(linkId: string, userId: string) {
      await openInvite(linkId);
      const key = await ownerKey(userId);
      if (!key) return fail(409, 'managed_key_required');
      return await ownerStorageChoices(database, spaceWriter, userId, key);
    },

    async enroll(linkId: string, userId: string, body: unknown, context: RequestContext) {
      let input: EnrollmentInput | null = null;
      try {
        const invite = await pendingInvite(linkId);
        input = validateEnrollment(body);
        const release = await activeRelease(userId);
        if (!release) return fail(403, 'biometric_release_required');
        if (!writerConfigured(spaceWriter)) return fail(503, 'template_storage_unavailable');
        const key = await ownerKey(userId);
        if (!key) return fail(409, 'managed_key_required');
        const storageHost = await chooseStorageHost(database, spaceWriter, userId, key, input.storageHost);

        const template: VoiceprintTemplateV1 = { ...input.template, consent_record_id: release.id };

        // No lock or transaction is held across the node write (`storeTemplateUnderRelease`).
        await storeTemplateUnderRelease(database, spaceWriter, now, {
          userId, release, key, template, context, storageHost, eraseTemplate,
          ...(deps.nodeWriteTimeoutMs === undefined ? {} : { nodeWriteTimeoutMs: deps.nodeWriteTimeoutMs }),
        });
        // Outside the account lock, so its node round trips never hold the row. The record is created only if
        // missing, and changed only at the version just read. A purge recorded since this write is left alone.
        await registerStoredTemplateSpace(database, spaceWriter, userId, key, storageHost);

        const metadata: EnrolledTemplateMetadata = {
          modelId: template.model_id,
          modelVersion: template.model_version,
          channelType: template.channel_type,
          processingSurface: invite.processingSurface,
          enrolledSpeechSecs: template.enrolled_speech_secs,
          consentRecordId: release.id,
          calibrationVersion: template.calibration_version ?? null,
          enrolledAt: now().toISOString(),
        };
        await store.putEnrolled(userId, metadata);
        return {
          enrolled: true as const,
          metadata: {
            modelId: metadata.modelId,
            processingSurface: metadata.processingSurface,
            channelType: metadata.channelType,
            enrolledSpeechSecs: metadata.enrolledSpeechSecs,
            consentRecordId: metadata.consentRecordId,
          },
        };
      } finally {
        if (input) input.template.embedding_fp32_b64 = '';
        clearRawTemplate(body);
      }
    },

    /** The passkey challenge for approving this link, when the account's passkey approval mode asks for one. */
    async passkeyOffer(linkId: string, userId: string, sessionId: string | null) {
      await pendingInvite(linkId);
      return await approvalPasskeyOffer(database, { userId, sessionId }, consentLinkApprovalBinding(linkId, userId), 'sensitive');
    },

    async approve(linkId: string, userId: string, body: unknown, context: RequestContext, sessionId: string | null = null) {
      // Refusals that need no lock come first; everything that decides the grant is read again under the locks.
      validateApproval(body, await pendingInvite(linkId));
      // The account's passkey approval mode applies here as on every other signing approval.
      const passkeyRefusal = await approvalPasskey({
        userId, sessionId, linkId, assertion: isPlainObject(body) ? body.passkeyAssertion : undefined,
      });
      if (passkeyRefusal) return fail(403, passkeyRefusal.code, { message: passkeyRefusal.error });
      const key = await ownerKey(userId);

      const granted = await database.$transaction(async (tx) => {
        // Lock order: the account row (as a withdrawal takes it), then the invite row. A concurrent withdrawal
        // waits for this grant or is seen by it; a concurrent approval or decline of the same link waits and
        // then finds the link answered.
        await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE', userId);
        await lockInvite(tx, linkId);
        const txStore = storeIn(tx);
        const invite = await pendingInvite(linkId, txStore);
        const approval = validateApproval(body, invite);
        const issuedAt = now();
        const signingRefusal = await signingAllowed(userId, tx);
        if (signingRefusal) return fail(403, signingRefusal);
        const records = await biometricAuditLog(tx, userId);
        const release = deriveBiometricState(records, issuedAt).activeRelease;
        if (!release) return fail(403, 'biometric_release_required');
        const enrolled = await enrolledFor(userId, release, records, txStore);
        if (!enrolled) return fail(409, 'enrollment_required');
        if (!key) return fail(409, 'managed_key_required');
        if (invite.family) {
          // Serialize the disclosure check with operator adds/removals and OAuth disable/redirect edits.
          await tx.$executeRawUnsafe('LOCK TABLE \"biometric_family_member\" IN SHARE MODE');
          await tx.$queryRawUnsafe('SELECT c.id FROM oauth_client c JOIN biometric_family_member m ON m.\"clientId\" = c.\"clientId\" FOR SHARE OF c');
          const current = familySnapshot(await verifiedMembers(tx));
          if (!current || current.digest !== invite.family.digest || !invite.createdBy ||
              !current.members.some(m => m.clientId === invite.requesterClientId)) return fail(409, 'family_scope_changed');
          if (!await requesterAvailable(invite.createdBy, tx)) return fail(403, 'requester_unavailable');
        }

        const expiresAt = new Date(issuedAt.getTime() + approval.durationSeconds * 1000);
        const siwe = buildMatchOnlySiwe({
          domain: siweDomain, address: key.address, requesterDid: invite.requesterDid, issuedAt, expiresAt,
          statementPurpose: invite.purpose,
          familyDigest: invite.family?.digest,
        });
        // The release check reads the same locked ledger, at the same instant, as the checks above.
        const lockedRelease: BiometricReleaseProvider = {
          async hasActiveBiometricRelease(uid) {
            if (uid !== userId) return false;
            return deriveBiometricState(await biometricAuditLog(tx, uid), issuedAt).activeRelease?.id === release.id;
          },
        };
        const refusal: BiometricRefusal | null = await enforceBiometricGuards({
          siwe, userId, autoSign: false, consentLinkGrant: true, now: issuedAt.getTime(),
          entries: [{ service: BIOMETRICS_VOICEPRINT_SERVICE, space: BIOMETRICS_SPACE, path: BIOMETRICS_VOICEPRINT_KEY_PATH, actions: [BIOMETRICS_VOICEPRINT_MATCH] }],
        }, lockedRelease);
        if (refusal) return fail(403, refusal.code, { message: refusal.message });

        let signature: string;
        try {
          signature = await signer.sign({ key, siwe });
        } catch (error) {
          if (error instanceof UnavailableError) return fail(503, error.code);
          return fail(502, 'delegation_signing_failed');
        }
        const delegationCid = rawCidV1(`${siwe}\n${signature}`);

        // Consume the invite before recording the grant; both commit together or not at all.
        await txStore.update({ ...invite, status: 'approved', delegationCid, answeredBy: userId });
        if (invite.family) {
          // The owner lock also serializes distinct invites for the same requester.
          // Re-approval replaces only the family permission, never independent v1 grants.
          const previous = records.filter(row => row.familyRequesterId === invite.createdBy && row.delegationCid && familyConsent(row));
          const live = evaluateUserDelegations(records, new Set(previous.map(row => row.delegationCid!)), issuedAt);
          for (const row of previous) {
            if (live.get(row.delegationCid!) !== 'active') continue;
            await appendBiometricEvent(tx, row, {
              eventType: 'delegation_revoked', signatureMethod: WITHDRAWAL_SIGNATURE_METHOD, context, delegationCid: row.delegationCid,
            });
          }
        }
        await tx.biometricConsentRecord.create({
          data: {
            id: biometricLedgerId(),
            userId,
            eventType: 'delegation_granted',
            purpose: invite.purpose,
            biometricType: 'voiceprint',
            ageVerified18Plus: true,
            policyVersion: release.policyVersion,
            copySha256: release.copySha256,
            signatureMethod: 'openkey_esign_checkbox',
            appVersion: appVersion(),
            processingSurface: invite.processingSurface,
            modelId: enrolled.modelId ?? release.modelId,
            requesterDid: invite.requesterDid,
            requesterName: invite.requesterName,
            requesterLegalEntity: invite.requesterLegalEntity,
            requesterUserId: invite.family ? null : invite.createdBy,
            ...(invite.family ? {
              familyRequesterId: invite.createdBy,
              familyConsent: { ...invite.family, ownerDid: ownerDidOf(key.address), optionalDisplayName: approval.optionalDisplayName },
              grantedActions: ['match'],
            } : {}),
            requesterClientId: invite.requesterClientId ?? null,
            delegationCid,
            expiresAt,
            ...context,
          },
        });
        return { invite, approval, key, siwe, signature, delegationCid, expiresAt };
      });

      const { invite, approval, siwe, signature, delegationCid, expiresAt } = granted;
      const delegation = Buffer.from(JSON.stringify({ siwe, signature } satisfies SignedDelegation), 'utf8').toString('base64url');
      const callback: BiometricConsentLinkCallback = {
        delegationCid,
        delegation,
        ownerDid: ownerDidOf(granted.key.address),
        optionalDisplayName: approval.optionalDisplayName,
        purpose: invite.purpose,
        expiresAt: expiresAt.toISOString(),
        biometricOnly: true,
        linkId: invite.linkId,
      };
      // The requester's own state, as it sent it: the approver cannot replace it.
      const state = invite.state;
      const cleanCallback = sanitizeCallback(callback);
      if (store.putResult && invite.createdBy) {
        await store.putResult(
          invite.linkId,
          { callback: cleanCallback, approvedByUserId: userId, approvedAt: now().toISOString() },
          new Date(invite.expiresAt),
        );
      }
      notify(invite, 'approved', state);
      return {
        callback,
        redirectUrl: invite.callbackUrl ? callbackRedirectUrl(invite.callbackUrl, callback, state) : null,
      };
    },

    /**
     * The creator's claim of the answer, for a guest who approved on another device: the same account (through the
     * same OAuth client when one created the link) gets the sanitized match-only callback; anyone else gets
     * `404 not_found`. The live ledger is checked before an approved grant is returned.
     */
    async readResult(linkId: string, principal: ConsentLinkPrincipal) {
      const invite = await ownInvite(linkId, principal);
      if (invite.status === 'pending') {
        return { status: 'pending' as const, linkId: invite.linkId, expiresAt: invite.expiresAt };
      }
      if (invite.status === 'declined') {
        return { status: 'declined' as const, linkId: invite.linkId };
      }
      const stored = store.getResult ? await store.getResult(invite.linkId) : null;
      if (!stored) {
        return { status: 'claimed' as const, linkId: invite.linkId };
      }
      // Fail closed if the guest already withdrew consent or revoked this delegation before the creator claimed it.
      const ledger = await biometricAuditLog(database, stored.approvedByUserId);
      const cid = stored.callback.delegationCid;
      const live = evaluateUserDelegations(ledger, new Set([cid]), now()).get(cid) === 'active';
      const expired = Date.parse(stored.callback.expiresAt) <= now().getTime();
      if (!live || expired) {
        if (store.deleteResult) await store.deleteResult(invite.linkId);
        return { status: 'revoked' as const, linkId: invite.linkId };
      }
      return {
        status: 'approved' as const,
        linkId: invite.linkId,
        callback: sanitizeCallback(stored.callback),
      };
    },

    /** The creator's acknowledgement: deletes the stored result once it has it. */
    async consumeResult(linkId: string, principal: ConsentLinkPrincipal) {
      const invite = await ownInvite(linkId, principal);
      if (store.deleteResult) await store.deleteResult(invite.linkId);
      return { consumed: true as const, linkId: invite.linkId };
    },

    async decline(linkId: string, userId: string | null) {
      await openInvite(linkId);
      let changed = false;
      const invite = await database.$transaction(async (tx) => {
        await lockInvite(tx, linkId);
        const txStore = storeIn(tx);
        const locked = await openInvite(linkId, txStore);
        if (locked.status === 'approved') return fail(409, 'consent_link_already_answered', { status: locked.status });
        if (locked.status === 'pending') {
          await txStore.update({ ...locked, status: 'declined', answeredBy: userId });
          changed = true;
        }
        return locked;
      });
      const state = invite.state;
      if (changed) notify(invite, 'declined', state);
      let redirectUrl: string | null = null;
      // Decline is public. Do not disclose a family creator's redirect or state to
      // another client holding the link; the creator can still poll its result.
      if (invite.callbackUrl && !invite.family) {
        const url = new URL(invite.callbackUrl);
        url.searchParams.set('error', 'access_denied');
        url.searchParams.set('linkId', invite.linkId);
        if (state) url.searchParams.set('state', state);
        redirectUrl = url.toString();
      }
      return { declined: true as const, redirectUrl };
    },
  };
}

export type BiometricsConsentLinkService = ReturnType<typeof createBiometricsConsentLinkService>;

// ---------------------------------------------------------------------------------------------------------------
// Delegation and callback helpers
// ---------------------------------------------------------------------------------------------------------------

function appVersion(): string {
  const build = readBuildInfo();
  return `${build.version}+${build.commit}`;
}

/** EIP-55 checksum form of an address; the SDK and the review parser compare resources byte for byte. */
function checksummed(address: string): string {
  return ensureEip55(address);
}

export function ownerDidOf(address: string): string {
  return `did:pkh:eip155:1:${checksummed(address)}`;
}

/** The short service segment of the voiceprint service in a resource URI (`tinycloud.` dropped, as the SDK does). */
export const BIOMETRICS_VOICEPRINT_RESOURCE_SERVICE = BIOMETRICS_VOICEPRINT_SERVICE.replace(/^tinycloud\./, '');

/**
 * The ReCap resource of the voiceprint key path in the owner's `biometrics` space:
 * `tinycloud:pkh:eip155:1:<checksummed address>:biometrics/biometrics.voiceprint/biometrics/voiceprint/v1`.
 */
export function biometricsVoiceprintResource(address: string): string {
  return `tinycloud:pkh:eip155:1:${checksummed(address)}:${BIOMETRICS_SPACE}/${BIOMETRICS_VOICEPRINT_RESOURCE_SERVICE}/${BIOMETRICS_VOICEPRINT_KEY_PATH}`;
}

/**
 * An EIP-4361 message delegating only `tinycloud.biometrics.voiceprint/match` on the voiceprint key path to the
 * requester's DID, with a single ReCap. Per EIP-5573 the statement ends with the ReCap clause, so the plain-words
 * part comes first. Details: TC-4610
 */
export function buildMatchOnlySiwe(input: {
  domain: string;
  address: string;
  requesterDid: string;
  issuedAt: Date;
  expiresAt: Date;
  statementPurpose: ConsentLinkPurpose | 'voiceprint_app_enroll';
  nonce?: string;
  familyDigest?: string;
  /** The voiceprint abilities to grant; match only when omitted. Listed sorted, as ReCap orders them. */
  abilities?: readonly string[];
}): string {
  const address = checksummed(input.address);
  const resource = biometricsVoiceprintResource(address);
  const abilities = input.abilities && input.abilities.length > 0 ? [...new Set(input.abilities)].sort() : [BIOMETRICS_VOICEPRINT_MATCH];
  const recap = { att: { [resource]: Object.fromEntries(abilities.map((ability) => [ability, [{}]])) }, prf: [] };
  const recapUri = `urn:recap:${Buffer.from(JSON.stringify(recap), 'utf8').toString('base64url')}`;
  const nonce = input.nonce ?? randomBytes(12).toString('hex');
  const purposeWords = input.statementPurpose === 'voiceprint_peer_match' ? 'peer' : 'app';
  const verbs = abilities.map((ability) => `'${ability.slice(ability.lastIndexOf('/') + 1)}'`).join(', ');
  const recapClause = `I further authorize the stated URI to perform the following actions on my behalf: (1) '${BIOMETRICS_VOICEPRINT_SERVICE}': ${verbs} for '${resource}'.`;
  const heading = abilities.length === 1 && abilities[0] === BIOMETRICS_VOICEPRINT_MATCH
    ? `Voiceprint match only (${purposeWords}).`
    : `Voiceprint ${abilities.map((ability) => ability.slice(ability.lastIndexOf('/') + 1)).join(' and ')} (${purposeWords}).`;
  return [
    `${input.domain} wants you to sign in with your Ethereum account:`,
    address,
    '',
    `${heading} ${input.familyDigest ? `TinyCloud One family v1 only (${input.familyDigest}). ` : ''}${recapClause}`,
    '',
    `URI: ${input.requesterDid}`,
    'Version: 1',
    'Chain ID: 1',
    `Nonce: ${nonce}`,
    `Issued At: ${input.issuedAt.toISOString()}`,
    `Expiration Time: ${input.expiresAt.toISOString()}`,
    'Resources:',
    `- ${recapUri}`,
  ].join('\n');
}

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** CIDv1 (raw codec, sha2-256) of `content`, base32 multibase (`b...`). */
export function rawCidV1(content: string): string {
  const digest = createHash('sha256').update(content, 'utf8').digest();
  const bytes = Buffer.concat([Buffer.from([0x01, 0x55, 0x12, 0x20]), digest]);
  let bits = 0;
  let value = 0;
  let out = 'b';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

/**
 * The requester's callback URL with the callback in the fragment (`#biometric_consent=<base64url JSON>`), so it
 * never reaches server logs through a query, and `state` echoed in the query.
 */
export function callbackRedirectUrl(callbackUrl: string, callback: BiometricConsentLinkCallback, state: string | null): string {
  const url = new URL(callbackUrl);
  if (state) url.searchParams.set('state', state);
  url.searchParams.set('linkId', callback.linkId);
  const clean = sanitizeCallback(callback);
  url.hash = `biometric_consent=${Buffer.from(JSON.stringify(clean), 'utf8').toString('base64url')}`;
  return url.toString();
}

/** Only the callback fields, in order; anything else (template, embedding, audio) is dropped. */
export function sanitizeCallback(callback: BiometricConsentLinkCallback): BiometricConsentLinkCallback {
  const out: Record<string, unknown> = {};
  // Match-only: no template material of any kind, sealed or not, goes back to a requester.
  for (const field of BIOMETRIC_CONSENT_CALLBACK_FIELDS) out[field] = callback[field];
  return out as BiometricConsentLinkCallback;
}
