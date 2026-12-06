// Biometric (voiceprint) consent: the client side of the release screen and the biometric permission view.
// The copy, its version and its digest always come from the server (`GET /api/biometrics/copy`), so a new
// published copy needs no change here. Biometric grants are reviewed on their own screen, never folded into the
// consolidated approval card. Details: TC-4607
import {
  biometricEntryOfGrant,
  biometricSummary,
  classifyBiometricCapabilities,
  type BiometricSummaryLine,
  type CapabilityReviewModel,
} from '@openkey/capability-review';

/** The API origin, as `auth-client.ts` reads it (kept local so this module loads without the auth client). */
export const BIOMETRICS_API_BASE: string = import.meta.env.VITE_API_URL || '';

export const DEFAULT_BIOMETRICS_POLICY_URL = 'https://tinycloud.xyz/biometrics';

export type BiometricPurpose = 'voiceprint_self' | 'voiceprint_peer_match' | 'voiceprint_app_match';
export type BiometricProcessingSurface = 'attested_tee' | 'on_device';
export type BiometricSignatureMethod = 'openkey_esign_checkbox' | 'typed_name' | 'passkey';

export interface BiometricConsentCopy {
  enabled: boolean;
  policyVersion: string;
  copySha256: string;
  policyUrl: string;
  text: string;
}

export interface BiometricStatus extends BiometricConsentCopy {
  hasActiveRelease: boolean;
  activeReleaseAt: string | null;
  withdrawnAt: string | null;
  lastEventType: string | null;
}

export interface BiometricReleaseInput {
  ageVerified18Plus: true;
  policyVersion: string;
  copySha256: string;
  signatureMethod: BiometricSignatureMethod;
  purpose: BiometricPurpose;
  processingSurface: BiometricProcessingSurface;
  modelId?: string | null;
  requesterDid?: string | null;
  requesterName?: string | null;
  requesterLegalEntity?: string | null;
  expiresAt?: string | null;
}

export interface BiometricConsentRecord {
  id: string;
  eventType: string;
  purpose: string;
  policyVersion: string;
  copySha256: string;
  createdAt: string;
  [field: string]: unknown;
}

export interface BiometricReceipt {
  receiptVersion: number;
  issuer: string;
  record: BiometricConsentRecord;
  integrity: Record<string, unknown>;
  policy: { policyVersion: string; policyUrl: string | null; text: string | null };
}

export type BiometricReleaseResult =
  | { ok: true; record: BiometricConsentRecord; receipt: BiometricReceipt }
  /** The copy changed since it was shown: reload it and ask again. */
  | { ok: false; reason: 'policy_version_mismatch'; policyVersion: string | null; copySha256: string | null }
  /** New releases are switched off on the server. */
  | { ok: false; reason: 'biometrics_disabled' }
  | { ok: false; reason: 'signed_out' }
  | { ok: false; reason: 'error'; status: number; error: string };

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

const defaultFetch: FetchLike = (input, init) => fetch(input, init);

function isCopy(value: unknown): value is BiometricConsentCopy {
  if (!value || typeof value !== 'object') return false;
  const copy = value as Record<string, unknown>;
  return typeof copy.enabled === 'boolean'
    && typeof copy.policyVersion === 'string'
    && typeof copy.copySha256 === 'string'
    && typeof copy.policyUrl === 'string'
    && typeof copy.text === 'string';
}

/** A policy URL is shown as a link only when it is an absolute https URL; anything else falls back to the default. */
export function safePolicyUrl(url: string | null | undefined): string {
  if (typeof url !== 'string') return DEFAULT_BIOMETRICS_POLICY_URL;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' ? parsed.href : DEFAULT_BIOMETRICS_POLICY_URL;
  } catch {
    return DEFAULT_BIOMETRICS_POLICY_URL;
  }
}

/** The current versioned copy. Answers before sign-in. */
export async function fetchBiometricConsentCopy(fetchImpl: FetchLike = defaultFetch): Promise<BiometricConsentCopy> {
  const response = await fetchImpl(`${BIOMETRICS_API_BASE}/api/biometrics/copy`, {
    method: 'GET',
    credentials: 'include',
    cache: 'no-store',
  });
  if (!response.ok) throw new Error(`Could not load the biometric consent text (HTTP ${response.status}).`);
  const body: unknown = await response.json();
  if (!isCopy(body)) throw new Error('The biometric consent text could not be read.');
  return { ...body, policyUrl: safePolicyUrl(body.policyUrl) };
}

/** The signed-in account's biometric status, or null when no one is signed in. */
export async function fetchBiometricStatus(fetchImpl: FetchLike = defaultFetch): Promise<BiometricStatus | null> {
  const response = await fetchImpl(`${BIOMETRICS_API_BASE}/api/biometrics/status`, {
    method: 'GET',
    credentials: 'include',
    cache: 'no-store',
  });
  if (response.status === 401 || response.status === 403) return null;
  if (!response.ok) throw new Error(`Could not load the biometric status (HTTP ${response.status}).`);
  const body = (await response.json()) as BiometricStatus;
  return { ...body, policyUrl: safePolicyUrl(body.policyUrl) };
}

/** Records a signed release of the copy that was shown. A stale copy answers `policy_version_mismatch`. */
export async function submitBiometricRelease(
  input: BiometricReleaseInput,
  fetchImpl: FetchLike = defaultFetch,
): Promise<BiometricReleaseResult> {
  const response = await fetchImpl(`${BIOMETRICS_API_BASE}/api/biometrics/release`, {
    method: 'POST',
    credentials: 'include',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
  if (response.status === 201 && body && typeof body.record === 'object' && typeof body.receipt === 'object') {
    return { ok: true, record: body.record as BiometricConsentRecord, receipt: body.receipt as BiometricReceipt };
  }
  const error = typeof body?.error === 'string' ? body.error : '';
  if (response.status === 409 && error === 'policy_version_mismatch') {
    return {
      ok: false,
      reason: 'policy_version_mismatch',
      policyVersion: typeof body?.policyVersion === 'string' ? body.policyVersion : null,
      copySha256: typeof body?.copySha256 === 'string' ? body.copySha256 : null,
    };
  }
  if (response.status === 404 && error === 'biometrics_disabled') return { ok: false, reason: 'biometrics_disabled' };
  if (response.status === 401) return { ok: false, reason: 'signed_out' };
  return { ok: false, reason: 'error', status: response.status, error: error || `http_${response.status}` };
}

/** Where the server serves a record's receipt as a JSON attachment. */
export function receiptDownloadUrl(recordId: string): string {
  return `${BIOMETRICS_API_BASE}/api/biometrics/receipt/${encodeURIComponent(recordId)}`;
}

/** The receipt's download file name. */
export function receiptFileName(recordId: string): string {
  return `openkey-biometric-consent-${recordId.replace(/[^A-Za-z0-9-]/g, '')}.json`;
}

/** The receipt as a JSON file for a client-side download. */
export function formatReceiptBlob(receipt: BiometricReceipt): Blob {
  return new Blob([`${JSON.stringify(receipt, null, 2)}\n`], { type: 'application/json' });
}

// ---------------------------------------------------------------------------------------------------------------
// Durations: a biometric permission lasts at most 365 days.
// ---------------------------------------------------------------------------------------------------------------

export type BiometricDurationPresetId = '24h' | '90d' | '1y';

export interface BiometricDurationPreset {
  id: BiometricDurationPresetId;
  label: string;
  seconds: number;
  ms: number;
}

export const BIOMETRIC_MAX_DURATION_SECONDS = 31_536_000;
export const BIOMETRIC_MAX_DURATION_MS = BIOMETRIC_MAX_DURATION_SECONDS * 1000;

export const BIOMETRIC_DURATION_PRESETS: readonly BiometricDurationPreset[] = Object.freeze([
  { id: '24h', label: '24 hours', seconds: 86_400, ms: 86_400_000 },
  { id: '90d', label: '90 days', seconds: 7_776_000, ms: 7_776_000_000 },
  { id: '1y', label: '1 year (maximum)', seconds: BIOMETRIC_MAX_DURATION_SECONDS, ms: BIOMETRIC_MAX_DURATION_MS },
]);

/** A duration clamped to (0, 365 days]; anything unusable becomes the shortest preset. */
export function clampBiometricDurationMs(ms: number | null | undefined): number {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return BIOMETRIC_DURATION_PRESETS[0]!.ms;
  return Math.min(Math.round(ms), BIOMETRIC_MAX_DURATION_MS);
}

/**
 * The preset to start on: the longest preset that fits inside the requested duration (clamped to 365 days),
 * or `24h` when nothing was requested or the request is shorter than every preset.
 */
export function defaultBiometricPreset(requestedMs: number | null | undefined): BiometricDurationPreset {
  if (typeof requestedMs !== 'number' || !Number.isFinite(requestedMs) || requestedMs <= 0) return BIOMETRIC_DURATION_PRESETS[0]!;
  const capped = clampBiometricDurationMs(requestedMs);
  const fitting = BIOMETRIC_DURATION_PRESETS.filter((preset) => preset.ms <= capped);
  return fitting.at(-1) ?? BIOMETRIC_DURATION_PRESETS[0]!;
}

export interface BiometricDelegateDurationInput {
  /** A signed approval request's start length (after the 7-day cut) and what it asked for; null otherwise. */
  approvalRequestStartMs: number | null;
  approvalRequestAskedMs: number | null;
  /** The owner's pick on the approval screen; null while the requested length stands. */
  expiryChoiceMs: number | null;
  /** The longest the requester signed (approval request or device request); null on a plain link. */
  expiryMaxMs: number | null;
  /** The length the prepared message carries (`requestedExpiryMs(issuedAt, expirationTime)`). */
  immutableRequestedMs: number | null;
  /** True unless this is a plain /delegate link whose CLI accepts a longer delegation (`expiryChangeable=true`). */
  bounded: boolean;
}

/**
 * The biometric screen's starting length and cap on /delegate (TC-4607). A signed approval request starts on its
 * start length; any other request on the owner's pick, the signed cap, or the length the prepared message carries
 * (as the shared approval card does). A bounded request is capped by what was signed or prepared; an unbounded
 * plain link has no cap here (the screen still caps at 365 days).
 */
export function biometricDelegateDurations(input: BiometricDelegateDurationInput): { requestedMs: number | null; maxMs: number | null } {
  const signedRequest = input.approvalRequestAskedMs !== null || input.approvalRequestStartMs !== null;
  const requestedMs = signedRequest
    ? (input.expiryChoiceMs ?? input.approvalRequestStartMs ?? input.approvalRequestAskedMs)
    : (input.expiryChoiceMs ?? input.expiryMaxMs ?? input.immutableRequestedMs);
  const maxMs = input.bounded ? (input.expiryMaxMs ?? input.immutableRequestedMs) : null;
  return { requestedMs, maxMs };
}

/**
 * Whether Allow must re-prepare the message with the chosen length. On a fixed plain link (not changeable, no
 * signed request, no device request) the prepared message already carries the requested length, so choosing that
 * same length is not an owner's pick and must not be sent as one.
 */
export function biometricExpiryNeedsPrepare(input: {
  durationMs: number;
  expiryChoiceMs: number | null;
  immutableRequestedMs: number | null;
  fixedPlainLink: boolean;
}): boolean {
  const prepared = input.fixedPlainLink ? (input.expiryChoiceMs ?? input.immutableRequestedMs) : input.expiryChoiceMs;
  return input.durationMs !== prepared;
}

// ---------------------------------------------------------------------------------------------------------------
// The biometric permission view model
// ---------------------------------------------------------------------------------------------------------------

export const BIOMETRIC_PURPOSE_LABELS: Readonly<Record<BiometricPurpose, string>> = {
  voiceprint_self: 'Recognize your own voice and label what you said',
  voiceprint_peer_match: 'Let a person you name check whether a speaker matches your voice',
  voiceprint_app_match: 'Let this app check whether a speaker matches your voice',
};

export const BIOMETRIC_SURFACE_LABELS: Readonly<Record<BiometricProcessingSurface, string>> = {
  attested_tee: 'Confidential-compute enclave (attested_tee)',
  on_device: 'On-device processing (on_device)',
};

export const BIOMETRIC_SURFACE_DESCRIPTIONS: Readonly<Record<BiometricProcessingSurface, string>> = {
  attested_tee: 'Matching runs on TinyCloud confidential-compute nodes inside an attested trusted execution environment.',
  on_device: 'Matching runs on your own device.',
};

export interface BiometricRequesterInput {
  displayName: string;
  legalName?: string | null;
  did?: string | null;
}

export interface BiometricPermissionViewModel {
  requesterName: string;
  requesterLegalEntity: string;
  /** False when the requester is not verified or names no legal entity. */
  requesterVerified: boolean;
  legalEntityVerified: boolean;
  requesterDid: string | null;
  purpose: BiometricPurpose;
  purposeLabel: string;
  statedReason: string | null;
  processingSurface: BiometricProcessingSurface;
  processingSurfaceLabel: string;
  processingSurfaceDescription: string;
  lines: BiometricSummaryLine[];
  hasBiometric: boolean;
  matchOnly: boolean;
  rawTemplateAccess: boolean;
  /** Biometric grants sit beside other permissions in the same request. */
  mixed: boolean;
  /** Allow may be offered: biometric, match-only and unbundled. */
  allowable: boolean;
  /** Why Allow is not offered, when it is not. */
  refusal: string | null;
  durationPresets: readonly BiometricDurationPreset[];
  defaultPreset: BiometricDurationPreset;
  /** The duration the requester asked for, clamped to 365 days; null when none was given. */
  requestedDurationMs: number | null;
  /** Expiry of the default duration from `nowMs`. */
  defaultExpiresAt: string;
}

export const BIOMETRIC_REFUSALS = {
  raw: 'This request cannot be allowed: a biometric permission can only check for a voiceprint match. It cannot read, export or decrypt your stored voiceprint.',
  mixed: 'This request cannot be allowed: biometric access must be requested on its own, never bundled with other permissions. Ask the app to send a separate request.',
  none: 'This request does not ask for biometric access.',
} as const;

export function buildBiometricPermissionViewModel(input: {
  reviewModel: CapabilityReviewModel;
  requester?: BiometricRequesterInput | null;
  verifiedRequester?: boolean;
  verifiedRequesterLegalEntity?: string | null;
  processingSurface?: BiometricProcessingSurface;
  purpose?: BiometricPurpose;
  /** The duration the requester asked for, in ms. */
  expiryChoiceMs?: number | null;
  nowMs?: number;
}): BiometricPermissionViewModel {
  const entries = input.reviewModel.permissions.map(biometricEntryOfGrant);
  const classified = classifyBiometricCapabilities(entries);
  const summary = biometricSummary(entries);
  const rawTemplateAccess = classified.rawTemplateAccess.length > 0;
  const refusal = !classified.hasBiometric
    ? BIOMETRIC_REFUSALS.none
    : rawTemplateAccess ? BIOMETRIC_REFUSALS.raw
      : classified.mixed ? BIOMETRIC_REFUSALS.mixed : null;

  const verified = input.verifiedRequester === true && Boolean(input.requester?.displayName?.trim());
  const legal = input.requester?.legalName?.trim() || input.verifiedRequesterLegalEntity?.trim() || '';
  const purpose = input.purpose ?? 'voiceprint_app_match';
  const surface = input.processingSurface ?? 'attested_tee';
  const reason = input.reviewModel.reason?.text?.trim() || '';
  const requestedDurationMs = typeof input.expiryChoiceMs === 'number' && Number.isFinite(input.expiryChoiceMs) && input.expiryChoiceMs > 0
    ? clampBiometricDurationMs(input.expiryChoiceMs)
    : null;
  const defaultPreset = defaultBiometricPreset(requestedDurationMs);
  const nowMs = input.nowMs ?? Date.now();

  return {
    requesterName: input.requester?.displayName?.trim() || input.reviewModel.requester.displayName || 'Unknown app',
    requesterLegalEntity: legal && verified ? legal : 'Unverified entity',
    requesterVerified: verified,
    legalEntityVerified: Boolean(legal) && verified,
    requesterDid: input.requester?.did ?? null,
    purpose,
    purposeLabel: BIOMETRIC_PURPOSE_LABELS[purpose],
    statedReason: reason || null,
    processingSurface: surface,
    processingSurfaceLabel: BIOMETRIC_SURFACE_LABELS[surface],
    processingSurfaceDescription: BIOMETRIC_SURFACE_DESCRIPTIONS[surface],
    lines: summary?.lines ?? [],
    hasBiometric: classified.hasBiometric,
    matchOnly: classified.matchOnly,
    rawTemplateAccess,
    mixed: classified.mixed,
    allowable: refusal === null,
    refusal,
    durationPresets: BIOMETRIC_DURATION_PRESETS,
    defaultPreset,
    requestedDurationMs,
    defaultExpiresAt: new Date(nowMs + defaultPreset.ms).toISOString(),
  };
}
