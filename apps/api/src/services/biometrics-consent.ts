// TC-4605: the append-only biometric consent ledger. Every release, delegation, withdrawal and template purge
// is one immutable `biometric_consent_record` row (the migration refuses updates and deletes); the current
// state is always derived from the ledger, never stored beside it.
// Details: TC-4605
import { randomBytes } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { readBuildInfo } from '../build-info';
import { familyView } from './biometrics-family';
import {
  biometricConsentCopy,
  biometricPolicyUrl,
  currentBiometricConsentCopy,
  sha256Hex,
} from './biometrics-consent-copy';

let lastLedgerMs = -1;
let ledgerSequence = 0;

/**
 * A UUIDv7-style ledger row id: 48-bit millisecond time, then a per-process sequence, then random bits. Rows are
 * read in (createdAt, id) order, so two rows stamped in the same clock tick still read back in the order this
 * process wrote them.
 */
export function biometricLedgerId(now: number = Date.now()): string {
  if (now > lastLedgerMs) {
    lastLedgerMs = now;
    ledgerSequence = 0;
  } else {
    ledgerSequence += 1;
    if (ledgerSequence > 0xfff) {
      lastLedgerMs += 1;
      ledgerSequence = 0;
    }
  }
  const time = lastLedgerMs.toString(16).padStart(12, '0').slice(-12);
  const sequence = (0x7000 | ledgerSequence).toString(16);
  const random = randomBytes(8);
  random[0] = (random[0]! & 0x3f) | 0x80;
  const tail = random.toString('hex');
  return `${time.slice(0, 8)}-${time.slice(8, 12)}-${sequence}-${tail.slice(0, 4)}-${tail.slice(4, 16)}`;
}

export const BIOMETRIC_EVENT_TYPES = [
  'release_granted', 'template_stored', 'delegation_granted', 'delegation_revoked', 'consent_withdrawn', 'template_purged',
  // A `template_stored` whose node write did not complete: the template was erased from that node and none is stored.
  // The release stays active.
  'template_store_failed',
] as const;
export const BIOMETRIC_PURPOSES = ['voiceprint_self', 'voiceprint_peer_match', 'voiceprint_app_match', 'voiceprint_app_enroll'] as const;
export const BIOMETRIC_TYPES = ['voiceprint'] as const;
// Only methods the server itself can attest to: the release route verifies no passkey assertion or typed name,
// so those are refused rather than recorded on the client's word.
export const BIOMETRIC_SIGNATURE_METHODS = ['openkey_esign_checkbox'] as const;
export const BIOMETRIC_PROCESSING_SURFACES = ['attested_tee', 'on_device'] as const;
/** The signature method of a withdrawal: the signed-in session itself, no signing ceremony. */
export const WITHDRAWAL_SIGNATURE_METHOD = 'openkey_session';

export type BiometricEventType = typeof BIOMETRIC_EVENT_TYPES[number];
/** The node's answer to a template delete: deleted, there was none, or no template was ever stored. */
export type BiometricStorageOutcome = 'deleted' | 'absent' | 'not_stored';
/** On `template_stored`: the voiceprint is sealed under its own key (TC-4655). Rows written before carry nothing. */
export const SEALED_UNDER_OWN_KEY = 'own_key';
/**
 * On `template_stored`: recorded before the node is written to, so whatever may be on a node always has its row. A
 * completed write is followed by a second `template_stored` with `own_key`.
 */
export const WRITE_STARTED = 'write_started';
/** On `template_stored`: that write failed, and the node did not confirm that nothing of it is left. */
export const WRITE_UNCONFIRMED = 'write_unconfirmed';
export type TemplateSealing = typeof SEALED_UNDER_OWN_KEY | typeof WRITE_STARTED | typeof WRITE_UNCONFIRMED;
export type BiometricPurpose = typeof BIOMETRIC_PURPOSES[number];

type BiometricsDatabase = Pick<PrismaClient, 'biometricConsentRecord'>;
export type BiometricConsentRecordRow = Awaited<ReturnType<PrismaClient['biometricConsentRecord']['findFirstOrThrow']>>;

/** The feature flag. Read per call, so tests and operators can switch it without a restart of the module. */
export function biometricsEnabled(env: Record<string, string | undefined> = process.env): boolean {
  return env.BIOMETRICS_ENABLED === 'true';
}

// ---------------------------------------------------------------------------------------------------------------
// Release validation
// ---------------------------------------------------------------------------------------------------------------

const MAX_TEXT = 512;
const DID = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/;

export type ReleaseInput = {
  purpose: BiometricPurpose;
  signatureMethod: typeof BIOMETRIC_SIGNATURE_METHODS[number];
  processingSurface: typeof BIOMETRIC_PROCESSING_SURFACES[number];
  modelId: string | null;
  requesterDid: string | null;
  requesterName: string | null;
  requesterLegalEntity: string | null;
  expiresAt: Date | null;
};

export type ReleaseValidation =
  | { ok: true; input: ReleaseInput }
  | { ok: false; status: 400 | 409; error: string; field?: string; policyVersion?: string; copySha256?: string };

function oneOf<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && (values as readonly string[]).includes(value);
}

function optionalText(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.length <= MAX_TEXT ? trimmed : undefined;
}

/**
 * Strict: the 18+ attestation must be literally `true`, and the version and digest must be exactly those of the
 * current copy (a stale screen gets 409 with the current pair, so it can reload). Unknown fields are refused.
 */
export function validateRelease(body: unknown, now = new Date()): ReleaseValidation {
  const invalid = (field: string): ReleaseValidation => ({ ok: false, status: 400, error: 'invalid_request', field });
  if (!body || typeof body !== 'object' || Array.isArray(body)) return invalid('body');
  const allowed = new Set([
    'ageVerified18Plus', 'policyVersion', 'copySha256', 'signatureMethod', 'purpose', 'processingSurface',
    'modelId', 'requesterDid', 'requesterName', 'requesterLegalEntity', 'expiresAt',
  ]);
  const fields = body as Record<string, unknown>;
  const unknown = Object.keys(fields).find((key) => !allowed.has(key));
  if (unknown) return invalid(unknown);

  if (fields.ageVerified18Plus !== true) {
    return { ok: false, status: 400, error: 'age_verification_required', field: 'ageVerified18Plus' };
  }
  const copy = currentBiometricConsentCopy();
  if (fields.policyVersion !== copy.policyVersion || fields.copySha256 !== copy.copySha256) {
    return {
      ok: false, status: 409, error: 'policy_version_mismatch',
      policyVersion: copy.policyVersion, copySha256: copy.copySha256,
    };
  }
  if (!oneOf(BIOMETRIC_SIGNATURE_METHODS, fields.signatureMethod)) return invalid('signatureMethod');
  if (!oneOf(BIOMETRIC_PURPOSES, fields.purpose)) return invalid('purpose');
  if (!oneOf(BIOMETRIC_PROCESSING_SURFACES, fields.processingSurface)) return invalid('processingSurface');

  const modelId = optionalText(fields.modelId);
  const requesterDid = optionalText(fields.requesterDid);
  const requesterName = optionalText(fields.requesterName);
  const requesterLegalEntity = optionalText(fields.requesterLegalEntity);
  if (modelId === undefined) return invalid('modelId');
  if (requesterDid === undefined || (requesterDid !== null && !DID.test(requesterDid))) return invalid('requesterDid');
  if (requesterName === undefined) return invalid('requesterName');
  if (requesterLegalEntity === undefined) return invalid('requesterLegalEntity');
  // A release for someone else names who it is for.
  if (fields.purpose !== 'voiceprint_self' && (requesterDid === null || requesterName === null)) {
    return invalid(requesterDid === null ? 'requesterDid' : 'requesterName');
  }

  let expiresAt: Date | null = null;
  if (fields.expiresAt !== undefined && fields.expiresAt !== null) {
    if (typeof fields.expiresAt !== 'string') return invalid('expiresAt');
    expiresAt = new Date(fields.expiresAt);
    if (Number.isNaN(expiresAt.getTime()) || expiresAt.getTime() <= now.getTime()) return invalid('expiresAt');
  }

  return {
    ok: true,
    input: {
      purpose: fields.purpose,
      signatureMethod: fields.signatureMethod,
      processingSurface: fields.processingSurface,
      modelId, requesterDid, requesterName, requesterLegalEntity, expiresAt,
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Ledger writes and reads
// ---------------------------------------------------------------------------------------------------------------

export type RequestContext = { surface: string; requestOrigin: string | null };

function appVersion(): string {
  const build = readBuildInfo();
  return `${build.version}+${build.commit}`;
}

/** Records a release of the current copy. */
export async function recordRelease(
  database: BiometricsDatabase,
  userId: string,
  input: ReleaseInput,
  context: RequestContext,
): Promise<BiometricConsentRecordRow> {
  const copy = currentBiometricConsentCopy();
  return await database.biometricConsentRecord.create({
    data: {
      id: biometricLedgerId(),
      userId,
      eventType: 'release_granted',
      biometricType: 'voiceprint',
      ageVerified18Plus: true,
      policyVersion: copy.policyVersion,
      copySha256: copy.copySha256,
      appVersion: appVersion(),
      ...input,
      ...context,
    },
  });
}

/**
 * Appends any other event (delegation, withdrawal, template purge) to the ledger, carrying the release it
 * follows: its purpose, attestation, copy and processing surface.
 */
export async function appendBiometricEvent(
  database: BiometricsDatabase,
  release: BiometricConsentRecordRow,
  event: {
    eventType: Exclude<BiometricEventType, 'release_granted'>;
    signatureMethod: string;
    context: RequestContext;
    delegationCid?: string | null;
    /** The model of a stored template, when it differs from the release's. */
    modelId?: string | null;
    /**
     * `template_stored` / `template_purged` / `template_store_failed`: the node the template is on, when it is not TinyCloud's configured node
     * (null means that node).
     */
    storageHost?: string | null;
    /** `template_purged` / `template_store_failed`: the node's answer to the delete. `template_stored`: how far it got. */
    storageOutcome?: BiometricStorageOutcome | TemplateSealing | null;
  },
): Promise<BiometricConsentRecordRow> {
  return await database.biometricConsentRecord.create({
    data: {
      id: biometricLedgerId(),
      userId: release.userId,
      eventType: event.eventType,
      purpose: release.purpose,
      biometricType: release.biometricType,
      ageVerified18Plus: release.ageVerified18Plus,
      policyVersion: release.policyVersion,
      copySha256: release.copySha256,
      signatureMethod: event.signatureMethod,
      appVersion: appVersion(),
      processingSurface: release.processingSurface,
      modelId: event.modelId ?? release.modelId,
      requesterDid: release.requesterDid,
      requesterName: release.requesterName,
      requesterLegalEntity: release.requesterLegalEntity,
      delegationCid: event.delegationCid ?? null,
      storageHost: event.storageHost ?? null,
      storageOutcome: event.storageOutcome ?? null,
      ...event.context,
    },
  });
}

/** The account's ledger, oldest first (the database's own clock decides the order). */
export async function biometricAuditLog(database: BiometricsDatabase, userId: string) {
  return await database.biometricConsentRecord.findMany({
    where: { userId },
    orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
  });
}

export type BiometricState = {
  activeRelease: BiometricConsentRecordRow | null;
  withdrawnAt: Date | null;
  lastEventType: string | null;
};

/**
 * Replays the ledger: a release is active until a later withdrawal or template purge, or its own expiry.
 * Delegation events do not change whether the release itself stands.
 */
export function deriveBiometricState(records: readonly BiometricConsentRecordRow[], now = new Date()): BiometricState {
  let activeRelease: BiometricConsentRecordRow | null = null;
  let withdrawnAt: Date | null = null;
  for (const record of records) {
    if (record.eventType === 'release_granted') activeRelease = record;
    if (record.eventType === 'consent_withdrawn' || record.eventType === 'template_purged') activeRelease = null;
    if (record.eventType === 'consent_withdrawn') withdrawnAt = record.createdAt;
  }
  if (activeRelease?.expiresAt && activeRelease.expiresAt.getTime() <= now.getTime()) activeRelease = null;
  return { activeRelease, withdrawnAt, lastEventType: records.at(-1)?.eventType ?? null };
}

export async function biometricStatus(database: BiometricsDatabase, userId: string, env = process.env) {
  const copy = currentBiometricConsentCopy();
  const state = deriveBiometricState(await biometricAuditLog(database, userId));
  return {
    enabled: biometricsEnabled(env),
    policyVersion: copy.policyVersion,
    copySha256: copy.copySha256,
    policyUrl: biometricPolicyUrl(copy, env),
    hasActiveRelease: state.activeRelease !== null,
    activeReleaseAt: state.activeRelease?.createdAt.toISOString() ?? null,
    withdrawnAt: state.withdrawnAt?.toISOString() ?? null,
    lastEventType: state.lastEventType,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------------------------------------------

/** The record as it appears in a receipt and the audit log: every column, timestamps as ISO strings. */
export function serializeRecord(record: BiometricConsentRecordRow) {
  return {
    id: record.id,
    userId: record.userId,
    eventType: record.eventType,
    purpose: record.purpose,
    biometricType: record.biometricType,
    ageVerified18Plus: record.ageVerified18Plus,
    policyVersion: record.policyVersion,
    copySha256: record.copySha256,
    signatureMethod: record.signatureMethod,
    surface: record.surface,
    appVersion: record.appVersion,
    requestOrigin: record.requestOrigin,
    processingSurface: record.processingSurface,
    modelId: record.modelId,
    requesterDid: record.requesterDid,
    requesterName: record.requesterName,
    requesterLegalEntity: record.requesterLegalEntity,
    requesterClientId: record.requesterClientId,
    ...familyView(record),
    // Only on grants made at sign-in, so the receipts of every other record keep their exact shape.
    ...(record.requesterOrigin ? { requesterOrigin: record.requesterOrigin } : {}),
    ...(record.grantedActions && record.grantedActions.length > 0 ? { grantedActions: [...record.grantedActions] } : {}),
    ...(record.requesterTerms != null ? { requesterTerms: record.requesterTerms } : {}),
    delegationCid: record.delegationCid,
    expiresAt: record.expiresAt?.toISOString() ?? null,
    createdAt: record.createdAt.toISOString(),
    // Only on rows that carry them, so a receipt for an earlier row keeps the same digest.
    ...(record.storageHost !== null ? { storageHost: record.storageHost } : {}),
    ...(record.storageOutcome !== null ? { storageOutcome: record.storageOutcome } : {}),
  };
}

/**
 * A downloadable receipt. `recordSha256` is the SHA-256 of the record's JSON exactly as it appears under
 * `record` (keys in the order above), so anyone holding the receipt can recompute it. `copyDigestVerified` says
 * whether the recorded `copySha256` is the digest of the published text of the recorded version.
 */
export function buildReceipt(record: BiometricConsentRecordRow, env: Record<string, string | undefined> = process.env) {
  const serialized = serializeRecord(record);
  const copy = biometricConsentCopy(record.policyVersion);
  return {
    receiptVersion: 1,
    issuer: 'OpenKey',
    record: serialized,
    integrity: {
      algorithm: 'sha256',
      recordSha256: sha256Hex(JSON.stringify(serialized)),
      copySha256: record.copySha256,
      publishedCopySha256: copy?.copySha256 ?? null,
      copyDigestVerified: copy !== null && sha256Hex(copy.text) === record.copySha256,
    },
    policy: {
      policyVersion: record.policyVersion,
      policyUrl: copy ? biometricPolicyUrl(copy, env) : null,
      text: copy?.text ?? null,
    },
  };
}
