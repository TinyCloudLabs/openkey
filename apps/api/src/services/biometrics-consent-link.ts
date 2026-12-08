// Biometric consent links: a requester (a meeting app or a peer) asks an account holder, through a hosted
// OpenKey link, for match-only use of the voiceprint kept in the holder's `biometrics` space. This module holds
// the invite contract (aligned with `@tinycloud/sdk-core` `createBiometricConsentLinkRequest`), the invite and
// enrolled-template metadata stores (short-lived rows in `verification`, no schema change), the enrollment step
// (audio in, template out to the space writer, audio cleared) and the match-only delegation for the callback.
//
// Invariants:
//   - Raw enrollment audio is held only for the extract call and is cleared in `finally`; it is never written to
//     the database, disk or logs.
//   - The callback carries only the match-only delegation (and an optional display name), never template data.
//   - Every grant goes through `enforceBiometricGuards` against the exact bytes about to be signed.
// Details: TC-4610
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { ensureEip55 } from '@tinycloud/node-sdk-wasm';
import { readBuildInfo } from '../build-info';
import {
  biometricAuditLog,
  deriveBiometricState,
  type BiometricConsentRecordRow,
  type RequestContext,
} from './biometrics-consent';
import { enforceBiometricGuards, type BiometricRefusal, type BiometricReleaseProvider } from './biometric-guards';
import { biometricsSpaceWriterFromEnv } from './biometrics-space-writer';

// ---------------------------------------------------------------------------------------------------------------
// Contract constants (TC-4610, shared with `@tinycloud/sdk-core`)
// ---------------------------------------------------------------------------------------------------------------

export const BIOMETRIC_CONSENT_LINK_REQUEST_SCHEMA = 'tinycloud.biometrics.consent-link/request/v1';
export const BIOMETRIC_CONSENT_LINK_PURPOSES = ['voiceprint_peer_match', 'voiceprint_app_match'] as const;
export const BIOMETRIC_CONSENT_LINK_SURFACES = ['attested_tee', 'on_device'] as const;
export const BIOMETRIC_CONSENT_LINK_PRESETS = ['this_meeting', 'recurring_calls', 'annual_max', 'custom'] as const;
export const BIOMETRIC_CHANNEL_TYPES = ['close_talk', 'far_field', 'telephony'] as const;
export const BIOMETRIC_AUDIO_ENCODINGS = ['pcm_s16le', 'wav'] as const;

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
export const BIOMETRICS_VOICEPRINT_TEMPLATE_PATH = 'biometrics/voiceprint/v1/active.json';
export const BIOMETRICS_VOICEPRINT_SERVICE = 'tinycloud.biometrics.voiceprint';
export const BIOMETRICS_VOICEPRINT_MATCH = 'tinycloud.biometrics.voiceprint/match';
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
/** About 30 s of 16 kHz 16-bit mono audio, base64: an enrollment clip is 10-15 s. */
export const MAX_ENROLLMENT_AUDIO_B64 = 1_400_000;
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
  'displayNameOnly', 'noAppInstall', 'biometricOnly',
]);
/** Fields that try to widen what is granted; refused with 403 rather than 400. */
const WIDENING_FIELDS = new Set([
  'capabilities', 'permissions', 'abilities', 'actions', 'resources', 'recap', 'siwe', 'bundle', 'additionalCapabilities',
  'profileFields', 'autoSign', 'renew', 'renewal', 'space', 'path',
]);

export type InviteInput = Omit<ConsentLinkInvite, 'linkId' | 'createdBy' | 'createdAt' | 'expiresAt' | 'status' | 'delegationCid' | 'answeredBy'>;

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

/** What anyone with the link may see: the request, never who answered or the delegation. */
export function publicInvite(invite: ConsentLinkInvite) {
  return {
    linkId: invite.linkId,
    requesterDid: invite.requesterDid,
    requesterName: invite.requesterName,
    requesterLegalEntity: invite.requesterLegalEntity,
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

export type ApprovalInput = { durationSeconds: number; optionalDisplayName: string | null; callbackState: string | null };

const APPROVAL_FIELDS = new Set([
  'consentConfirmed', 'ageAndExplicitConfirmed', 'expiresInSeconds', 'optionalDisplayName', 'callbackState',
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
  const callbackState = text(body.callbackState, 'callbackState', true, MAX_STATE);
  return { durationSeconds, optionalDisplayName, callbackState };
}

// ---------------------------------------------------------------------------------------------------------------
// Enrollment clip validation
// ---------------------------------------------------------------------------------------------------------------

export type EnrollmentClip = {
  encoding: typeof BIOMETRIC_AUDIO_ENCODINGS[number];
  sample_rate: 16000;
  channel_type: typeof BIOMETRIC_CHANNEL_TYPES[number];
  audio_b64: string;
};

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

export function validateEnrollmentClip(body: unknown): EnrollmentClip {
  if (!isPlainObject(body)) return fail(400, 'invalid_request', { field: 'body' });
  for (const key of Object.keys(body)) if (key !== 'clip') return fail(400, 'invalid_request', { field: key });
  const clip = body.clip;
  if (!isPlainObject(clip)) return fail(400, 'invalid_request', { field: 'clip' });
  for (const key of Object.keys(clip)) {
    if (!['encoding', 'sample_rate', 'audio_b64', 'channel_type'].includes(key)) return fail(400, 'invalid_request', { field: `clip.${key}` });
  }
  const encoding = oneOf(BIOMETRIC_AUDIO_ENCODINGS, clip.encoding, 'clip.encoding');
  const channelType = oneOf(BIOMETRIC_CHANNEL_TYPES, clip.channel_type ?? 'close_talk', 'clip.channel_type');
  if (clip.sample_rate !== 16000) return fail(400, 'invalid_request', { field: 'clip.sample_rate' });
  const audio = clip.audio_b64;
  if (
    typeof audio !== 'string' || audio.length === 0 || audio.length > MAX_ENROLLMENT_AUDIO_B64
    || audio.length % 4 !== 0 || !BASE64.test(audio)
  ) {
    return fail(400, 'invalid_request', { field: 'clip.audio_b64' });
  }
  return { encoding, sample_rate: 16000, channel_type: channelType, audio_b64: audio };
}

// ---------------------------------------------------------------------------------------------------------------
// Injectable dependencies
// ---------------------------------------------------------------------------------------------------------------

/** The `v1` template the extract service returns (`ptx` `POST /v1/biometrics/voiceprint/extract`). */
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

export interface VoiceprintExtractClient {
  extract(request: {
    consent_record_id: string;
    channel_type: EnrollmentClip['channel_type'];
    encoding: EnrollmentClip['encoding'];
    sample_rate: 16000;
    audio_b64: string;
  }): Promise<VoiceprintTemplateV1>;
}

export interface BiometricsSpaceWriter {
  /** Creates the owner's `biometrics` space when missing and writes the encrypted template at `path`. */
  provisionAndStoreTemplate(input: {
    userId: string;
    ownerDid: string;
    space: typeof BIOMETRICS_SPACE;
    path: typeof BIOMETRICS_VOICEPRINT_TEMPLATE_PATH;
    template: VoiceprintTemplateV1;
    keyRecord: OwnerKey;
  }): Promise<void>;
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

export type ConsentLinkWebhookDeliverer = (input: {
  url: string;
  payload: { event: 'biometric.consent_link.approved'; state: string | null; callback: BiometricConsentLinkCallback };
}) => Promise<void>;

export type BiometricsConsentLinkDeps = {
  store?: ConsentLinkStore;
  extractClient?: VoiceprintExtractClient;
  spaceWriter?: BiometricsSpaceWriter;
  signer?: BiometricDelegationSigner;
  /** The owner's primary managed key, or null when the account has none. */
  ownerKey?: (userId: string) => Promise<OwnerKey | null>;
  now?: () => Date;
  /** SIWE domain of the delegation. */
  siweDomain?: string;
  /** Optional webhook deliverer for `invite.webhookUrl` on approval (best-effort, non-blocking). */
  webhookDeliverer?: ConsentLinkWebhookDeliverer;
};

/** Fails closed: no extract service configured. */
export class UnavailableError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'UnavailableError';
  }
}

/** `PTX_BIOMETRICS_URL` + `/v1/biometrics/voiceprint/extract`; refuses when the URL is unset or not https. */
export function httpVoiceprintExtractClient(env: Record<string, string | undefined> = process.env, fetcher: typeof fetch = fetch): VoiceprintExtractClient {
  return {
    async extract(request) {
      const base = env.PTX_BIOMETRICS_URL?.trim();
      if (!base) throw new UnavailableError('voiceprint_extract_unavailable');
      let url: URL;
      try {
        url = new URL('/v1/biometrics/voiceprint/extract', base);
      } catch {
        throw new UnavailableError('voiceprint_extract_unavailable');
      }
      if (url.protocol !== 'https:' && !(url.protocol === 'http:' && allowInsecureLocalhost(env) && LOCALHOST.has(url.hostname))) {
        throw new UnavailableError('voiceprint_extract_unavailable');
      }
      const headers: Record<string, string> = { 'content-type': 'application/json' };
      if (env.PTX_BIOMETRICS_TOKEN) headers.authorization = `Bearer ${env.PTX_BIOMETRICS_TOKEN}`;
      const response = await fetcher(url, {
        method: 'POST', headers, body: JSON.stringify(request), signal: AbortSignal.timeout(30_000),
      });
      if (!response.ok) throw new Error(`voiceprint extract answered ${response.status}`);
      return parseTemplate(await response.json());
    },
  };
}

/** No template storage configured: refuses, so nothing is extracted that could not be stored. */
export const unavailableSpaceWriter: BiometricsSpaceWriter = {
  async provisionAndStoreTemplate() {
    throw new UnavailableError('template_storage_unavailable');
  },
};

/** Whether the writer is the fail-closed default (checked before any audio is sent for extraction). */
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

function parseTemplate(value: unknown): VoiceprintTemplateV1 {
  if (!isPlainObject(value)) throw new Error('voiceprint extract answered an unreadable template');
  const v = value;
  const ok = typeof v.schema === 'string' && typeof v.embedding_fp32_b64 === 'string' && typeof v.dim === 'number'
    && typeof v.model_id === 'string' && typeof v.model_version === 'string' && typeof v.channel_type === 'string'
    && typeof v.enrolled_speech_secs === 'number' && typeof v.consent_record_id === 'string';
  if (!ok) throw new Error('voiceprint extract answered an unreadable template');
  const sealed = parseSealedVoiceprint(v.sealed_voiceprint);
  return {
    schema: v.schema as string,
    embedding_fp32_b64: v.embedding_fp32_b64 as string,
    dim: v.dim as number,
    model_id: v.model_id as string,
    model_version: v.model_version as string,
    channel_type: v.channel_type as string,
    enrolled_speech_secs: v.enrolled_speech_secs as number,
    calibration_version: typeof v.calibration_version === 'string' ? v.calibration_version : null,
    consent_record_id: v.consent_record_id as string,
    ...(sealed ? { sealed_voiceprint: sealed } : {}),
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
          identifier: CONSENT_LINK_IDENTIFIER_PREFIX + invite.linkId,
          value: JSON.stringify(invite),
          expiresAt: new Date(invite.expiresAt),
        },
      });
    },
    get: (linkId) => read<ConsentLinkInvite>(CONSENT_LINK_IDENTIFIER_PREFIX + linkId),
    async update(invite) {
      await database.verification.updateMany({
        where: { identifier: CONSENT_LINK_IDENTIFIER_PREFIX + invite.linkId },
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

type ServiceDatabase = Pick<PrismaClient, 'biometricConsentRecord' | 'verification' | 'ethereumKey' | '$transaction'>;
type ServiceTransaction = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];

/** Drops the audio from a parsed enrollment request body, whatever its shape. */
function clearRawClip(body: unknown): void {
  if (!isPlainObject(body) || !isPlainObject(body.clip)) return;
  if (typeof body.clip.audio_b64 === 'string') body.clip.audio_b64 = '';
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

export function createBiometricsConsentLinkService(database: ServiceDatabase, deps: BiometricsConsentLinkDeps = {}) {
  const now = deps.now ?? (() => new Date());
  const store = deps.store ?? verificationConsentLinkStore(database, now);
  /** The store read and written inside a transaction (an injected store is used as is). */
  const storeIn = (tx: ServiceTransaction): ConsentLinkStore => deps.store ?? verificationConsentLinkStore(tx, now);
  const extractClient = deps.extractClient ?? httpVoiceprintExtractClient();
  const spaceWriter = deps.spaceWriter ?? biometricsSpaceWriterFromEnv();
  const signer = deps.signer ?? managedKeyDelegationSigner;
  const siweDomain = deps.siweDomain ?? (process.env.BIOMETRICS_SIWE_DOMAIN?.trim() || 'openkey.so');
  const webhookDeliverer: ConsentLinkWebhookDeliverer = deps.webhookDeliverer ?? (async ({ url, payload }) => {
    await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5_000),
    });
  });
  const ownerKey = deps.ownerKey ?? (async (userId: string) => await database.ethereumKey.findFirst({
    where: { userId, keyType: 'MANAGED', archivedAt: null, isCanonicalTinyCloud: true },
    select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
  }));

  async function activeRelease(userId: string): Promise<BiometricConsentRecordRow | null> {
    return deriveBiometricState(await biometricAuditLog(database, userId), now()).activeRelease;
  }

  /** Metadata counts only while it was made under the release that is active now (a withdrawal or purge ends it). */
  async function enrolledFor(
    userId: string,
    release: BiometricConsentRecordRow | null,
    from: ConsentLinkStore = store,
  ): Promise<EnrolledTemplateMetadata | null> {
    if (!release) return null;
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

  /**
   * Serialises every answer to one invite: the invite row is locked until the transaction ends, so a second
   * approval or a decline waits and then sees the first answer.
   */
  async function lockInvite(tx: ServiceTransaction, linkId: string): Promise<void> {
    await tx.$queryRawUnsafe('SELECT "id" FROM "verification" WHERE "identifier" = $1 FOR UPDATE', CONSENT_LINK_IDENTIFIER_PREFIX + linkId);
  }

  return {
    store,

    async create(body: unknown, createdBy: string | null) {
      const input = validateInviteRequest(body);
      const createdAt = now();
      const invite: ConsentLinkInvite = {
        ...input,
        linkId: newConsentLinkId(),
        createdBy,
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
      };
    },

    async read(linkId: string, userId: string | null) {
      const invite = await openInvite(linkId);
      const result: Record<string, unknown> = { invite: publicInvite(invite), signedIn: false };
      if (userId) {
        const release = await activeRelease(userId);
        const enrolled = await enrolledFor(userId, release);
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

    async enroll(linkId: string, userId: string, body: unknown) {
      let clip: EnrollmentClip | null = null;
      try {
        const invite = await pendingInvite(linkId);
        clip = validateEnrollmentClip(body);
        const release = await activeRelease(userId);
        if (!release) return fail(403, 'biometric_release_required');
        if (!writerConfigured(spaceWriter)) return fail(503, 'template_storage_unavailable');
        const key = await ownerKey(userId);
        if (!key) return fail(409, 'managed_key_required');

        let template: VoiceprintTemplateV1;
        try {
          template = await extractClient.extract({
            consent_record_id: release.id,
            channel_type: clip.channel_type,
            encoding: clip.encoding,
            sample_rate: 16000,
            audio_b64: clip.audio_b64,
          });
        } catch (error) {
          if (error instanceof UnavailableError) return fail(503, error.code);
          return fail(502, 'voiceprint_extract_failed');
        } finally {
          // The audio is no longer needed once the extract call has answered: drop it.
          clip.audio_b64 = '';
          clearRawClip(body);
        }

        try {
          await spaceWriter.provisionAndStoreTemplate({
            userId,
            ownerDid: ownerDidOf(key.address),
            space: BIOMETRICS_SPACE,
            path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
            template,
            keyRecord: key,
          });
        } catch (error) {
          if (error instanceof UnavailableError) return fail(503, error.code);
          return fail(502, 'template_storage_failed');
        } finally {
          template.embedding_fp32_b64 = '';
        }

        const metadata: EnrolledTemplateMetadata = {
          modelId: template.model_id,
          modelVersion: template.model_version,
          channelType: template.channel_type,
          processingSurface: invite.processingSurface,
          enrolledSpeechSecs: template.enrolled_speech_secs,
          consentRecordId: release.id,
          calibrationVersion: template.calibration_version ?? null,
          enrolledAt: now().toISOString(),
          ...(template.sealed_voiceprint ? { sealedVoiceprint: template.sealed_voiceprint } : {}),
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
        if (clip) clip.audio_b64 = '';
        clearRawClip(body);
      }
    },

    async approve(linkId: string, userId: string, body: unknown, context: RequestContext) {
      // Refusals that need no lock come first; everything that decides the grant is read again under the locks.
      validateApproval(body, await pendingInvite(linkId));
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
        const release = deriveBiometricState(await biometricAuditLog(tx, userId), issuedAt).activeRelease;
        if (!release) return fail(403, 'biometric_release_required');
        const enrolled = await enrolledFor(userId, release, txStore);
        if (!enrolled) return fail(409, 'enrollment_required');
        if (!key) return fail(409, 'managed_key_required');

        const expiresAt = new Date(issuedAt.getTime() + approval.durationSeconds * 1000);
        const siwe = buildMatchOnlySiwe({
          domain: siweDomain, address: key.address, requesterDid: invite.requesterDid, issuedAt, expiresAt,
          statementPurpose: invite.purpose,
        });
        // The release check reads the same locked ledger, at the same instant, as the checks above.
        const lockedRelease: BiometricReleaseProvider = {
          async hasActiveBiometricRelease(uid) {
            if (uid !== userId) return false;
            return deriveBiometricState(await biometricAuditLog(tx, uid), issuedAt).activeRelease?.id === release.id;
          },
        };
        const refusal: BiometricRefusal | null = await enforceBiometricGuards({
          siwe, userId, autoSign: false, now: issuedAt.getTime(),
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
        await tx.biometricConsentRecord.create({
          data: {
            id: randomUUID(),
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
            modelId: release.modelId,
            requesterDid: invite.requesterDid,
            requesterName: invite.requesterName,
            requesterLegalEntity: invite.requesterLegalEntity,
            delegationCid,
            expiresAt,
            ...context,
          },
        });
        return { invite, approval, key, siwe, signature, delegationCid, expiresAt, sealedVoiceprint: enrolled.sealedVoiceprint };
      });

      const { invite, approval, siwe, signature, delegationCid, expiresAt, sealedVoiceprint } = granted;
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
        ...(sealedVoiceprint ? { sealedVoiceprint } : {}),
      };
      const state = approval.callbackState ?? invite.state;
      const cleanCallback = sanitizeCallback(callback);
      if (store.putResult) {
        await store.putResult(
          invite.linkId,
          { callback: cleanCallback, approvedByUserId: userId, approvedAt: now().toISOString() },
          new Date(invite.expiresAt),
        );
      }
      if (invite.webhookUrl) {
        // Best-effort non-blocking webhook notification; creator can always claim via GET /:id/result.
        void webhookDeliverer({
          url: invite.webhookUrl,
          payload: { event: 'biometric.consent_link.approved', state, callback: cleanCallback },
        }).catch(() => undefined);
      }
      return {
        callback,
        redirectUrl: invite.callbackUrl ? callbackRedirectUrl(invite.callbackUrl, callback, state) : null,
      };
    },

    /**
     * Creator-only result poll/claim for cross-device peer handoff: when a guest approves on their own device,
     * the invite creator claims the sanitized match-only callback (including opaque `sealedVoiceprint`) here.
     * Any other account receives `404 not_found`. Checks live consent ledger before returning an approved grant.
     */
    async readResult(linkId: string, requesterUserId: string) {
      const invite = await openInvite(linkId);
      if (!invite.createdBy || invite.createdBy !== requesterUserId) return fail(404, 'not_found');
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
      const { activeRelease } = deriveBiometricState(ledger, now());
      const cidRevoked = ledger.some((row) => row.eventType === 'delegation_revoked' && row.delegationCid === stored.callback.delegationCid);
      const expired = Date.parse(stored.callback.expiresAt) <= now().getTime();
      if (!activeRelease || cidRevoked || expired) {
        if (store.deleteResult) await store.deleteResult(invite.linkId);
        return { status: 'revoked' as const, linkId: invite.linkId };
      }
      return {
        status: 'approved' as const,
        linkId: invite.linkId,
        callback: sanitizeCallback(stored.callback),
      };
    },

    /** Creator-only acknowledgement that scrubs the pending result row once persisted in the requester's space. */
    async consumeResult(linkId: string, requesterUserId: string) {
      const invite = await openInvite(linkId);
      if (!invite.createdBy || invite.createdBy !== requesterUserId) return fail(404, 'not_found');
      if (store.deleteResult) await store.deleteResult(invite.linkId);
      return { consumed: true as const, linkId: invite.linkId };
    },

    async decline(linkId: string, userId: string | null) {
      await openInvite(linkId);
      const invite = await database.$transaction(async (tx) => {
        await lockInvite(tx, linkId);
        const txStore = storeIn(tx);
        const locked = await openInvite(linkId, txStore);
        if (locked.status === 'approved') return fail(409, 'consent_link_already_answered', { status: locked.status });
        if (locked.status === 'pending') await txStore.update({ ...locked, status: 'declined', answeredBy: userId });
        return locked;
      });
      const state = invite.state;
      let redirectUrl: string | null = null;
      if (invite.callbackUrl) {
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
  statementPurpose: ConsentLinkPurpose;
  nonce?: string;
}): string {
  const address = checksummed(input.address);
  const resource = biometricsVoiceprintResource(address);
  const recap = { att: { [resource]: { [BIOMETRICS_VOICEPRINT_MATCH]: [{}] } }, prf: [] };
  const recapUri = `urn:recap:${Buffer.from(JSON.stringify(recap), 'utf8').toString('base64url')}`;
  const nonce = input.nonce ?? randomBytes(12).toString('hex');
  const purposeWords = input.statementPurpose === 'voiceprint_peer_match' ? 'peer' : 'app';
  const recapClause = `I further authorize the stated URI to perform the following actions on my behalf: (1) '${BIOMETRICS_VOICEPRINT_SERVICE}': 'match' for '${resource}'.`;
  return [
    `${input.domain} wants you to sign in with your Ethereum account:`,
    address,
    '',
    `Voiceprint match only (${purposeWords}). ${recapClause}`,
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
  for (const field of BIOMETRIC_CONSENT_CALLBACK_FIELDS) out[field] = callback[field];
  const sealed = parseSealedVoiceprint(callback.sealedVoiceprint);
  if (sealed) out.sealedVoiceprint = sealed;
  return out as BiometricConsentLinkCallback;
}
