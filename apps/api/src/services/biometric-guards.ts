// Hard server guards for biometric delegations. Details: TC-4606.
//
// Classification lives in `@openkey/capability-review` (`classifyBiometricCapabilities`), so the approval screen and
// this guard decide on the same set of grants. Five invariants hold for every request that touches biometric data
// (the `biometrics` space, an encryption key under `biometrics/`, or a `biometrics.*` ability):
//
//   1. No Auto-Sign: a biometric request is never signed without the owner's explicit approval.
//   2. No bundling: biometric grants are approved on their own, never beside other grants in one payload.
//   3. Active release: signing needs an active, non-withdrawn biometric release for the account. When that cannot
//      be verified the request is refused (fail closed).
//   4. Expiry cap: a biometric grant lasts at most 365 days from its Issued At (and from now); a renewal may not run
//      past the cap, and no biometric grant is renewed silently.
//   5. No raw template export: an app may hold only match-only abilities (`biometrics.<modality>/match`) over
//      biometric data. Reads, writes, listing and decryption of the stored template are refused, except in the
//      owner's own enrollment flow. A grant made on OpenKey's biometric consent screen at sign-in may also carry
//      the write-only voiceprint `enroll` ability, which never returns template material.
//   6. Consent link only: a biometric match grant is issued only by the hosted consent-link flow, which binds it to
//      one requester and purpose and records it in the consent ledger. Every general signing route refuses one.
//
// The guard order is fixed (1, 5, 2, 6, 4, 3) so a request breaking several invariants always gets the same code,
// and the release lookup (the only I/O) runs last.
import {
  classifyBiometricCapabilities,
  parseSiweFields,
  type BiometricEntryLike,
} from '@openkey/capability-review';
import { recapResources } from './app-key-refusal';
import { decodeHexUtf8 } from './siwe-origin';

/** The only ability beside match a sign-in biometric grant may carry: write-only voiceprint enrollment. */
const VOICEPRINT_ENROLL_ABILITY = 'tinycloud.biometrics.voiceprint/enroll';

/** 365 days: the longest a biometric delegation (or a renewal of one) may last. */
export const BIOMETRIC_MAX_LIFETIME_MS = 31_536_000_000;
/** Signed bytes may end this much past the cap measured from the server's clock, for skew between clocks. */
const BIOMETRIC_CLOCK_SKEW_MS = 5_000;

export type BiometricGuardCode =
  | 'biometric_explicit_consent_required'
  | 'biometric_unbundled_consent_required'
  | 'biometric_release_required'
  | 'biometric_consent_link_required'
  | 'biometric_expiry_exceeds_limit'
  | 'biometric_raw_template_export_forbidden';

export interface BiometricRefusal {
  code: BiometricGuardCode;
  message: string;
}

export const BIOMETRIC_GUARD_MESSAGES: Record<BiometricGuardCode, string> = {
  biometric_explicit_consent_required:
    'Biometric access always needs your explicit approval. Auto-Sign never approves it.',
  biometric_unbundled_consent_required:
    'Biometric access must be requested on its own, not together with other permissions.',
  biometric_release_required:
    'Biometric access needs an active biometric release on your account.',
  biometric_consent_link_required:
    'Biometric access is granted only through an OpenKey biometric consent link.',
  biometric_expiry_exceeds_limit:
    'Biometric access lasts at most 12 months and is never renewed automatically.',
  biometric_raw_template_export_forbidden:
    'Apps may only ask to match against your biometric data, never to read, change or decrypt it.',
};

/** HTTP status the routes answer a biometric refusal with. */
export const BIOMETRIC_REFUSAL_STATUS = 403 as const;

function refusal(code: BiometricGuardCode): BiometricRefusal {
  return { code, message: BIOMETRIC_GUARD_MESSAGES[code] };
}

export function biometricRefusalBody(value: BiometricRefusal): { error: string; code: BiometricGuardCode } {
  return { error: value.message, code: value.code };
}

/** Thrown by `assertBiometricGuards` for callers that report errors by exception. */
export class BiometricGuardError extends Error {
  readonly status = BIOMETRIC_REFUSAL_STATUS;
  constructor(readonly refusal: BiometricRefusal) {
    super(refusal.message);
    this.name = 'BiometricGuardError';
  }
  get code(): BiometricGuardCode {
    return this.refusal.code;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Active biometric release (invariant 3)
// ---------------------------------------------------------------------------------------------------------------

/**
 * Answers whether the account holds an active, non-withdrawn biometric release. Implementations must answer
 * `false` whenever they cannot tell; the guard also treats a thrown error as `false`.
 */
export interface BiometricReleaseProvider {
  hasActiveBiometricRelease(userId: string): Promise<boolean>;
}

/** Answers `false` for every account. */
export const failClosedBiometricReleaseProvider: BiometricReleaseProvider = {
  async hasActiveBiometricRelease() {
    return false;
  },
};

/** The part of a Prisma client the default provider reads; the model is optional until its schema lands. */
interface BiometricConsentRecordClient {
  biometricConsentRecord?: {
    findMany(args: unknown): Promise<Array<{ eventType?: unknown; expiresAt?: unknown }>>;
  };
}

/**
 * Replays the account's `biometric_consent_record` ledger (append-only events, oldest first). `release_granted`
 * opens a release with its expiry; `consent_withdrawn` and `template_purged` close it; other events leave it as is.
 * The release is active when the last state is open and its expiry, if any, lies after now. Without the model, on
 * any error, or on an unreadable ledger or expiry, it answers `false`.
 */
export function prismaBiometricReleaseProvider(
  client: () => BiometricConsentRecordClient | Promise<BiometricConsentRecordClient>,
  now: () => Date = () => new Date(),
): BiometricReleaseProvider {
  return {
    async hasActiveBiometricRelease(userId: string) {
      if (typeof userId !== 'string' || userId.length === 0) return false;
      try {
        const model = (await client()).biometricConsentRecord;
        if (!model || typeof model.findMany !== 'function') return false;
        const at = now();
        const rows = await model.findMany({
          where: { userId },
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
          select: { eventType: true, expiresAt: true },
        });
        if (!Array.isArray(rows)) return false;
        let activeExpiresAt: Date | string | number | null | undefined;
        let active = false;
        for (const row of rows) {
          if (!row || typeof row !== 'object') continue;
          const eventType = (row as { eventType?: unknown }).eventType;
          if (eventType === 'release_granted') {
            active = true;
            activeExpiresAt = (row as { expiresAt?: Date | string | number | null }).expiresAt;
          } else if (eventType === 'consent_withdrawn' || eventType === 'template_purged') {
            active = false;
            activeExpiresAt = null;
          }
        }
        if (!active) return false;
        if (activeExpiresAt !== null && activeExpiresAt !== undefined) {
          const expMs = timeOf(activeExpiresAt);
          if (!Number.isFinite(expMs) || expMs <= at.getTime()) return false;
        }
        return true;
      } catch {
        return false;
      }
    },
  };
}

let sharedClient: Promise<BiometricConsentRecordClient> | null = null;
/** The API's shared Prisma client from `../auth`, so the release check opens no pool of its own. */
function defaultClient(): Promise<BiometricConsentRecordClient> {
  sharedClient ??= import('../auth').then(({ prisma }) => prisma as unknown as BiometricConsentRecordClient);
  return sharedClient;
}

let releaseProvider: BiometricReleaseProvider = prismaBiometricReleaseProvider(defaultClient);

/** Replace the release check (the consent-record service installs its own; tests install fakes). Returns the previous one. */
export function setBiometricReleaseProvider(provider: BiometricReleaseProvider): BiometricReleaseProvider {
  const previous = releaseProvider;
  releaseProvider = provider;
  return previous;
}

export function getBiometricReleaseProvider(): BiometricReleaseProvider {
  return releaseProvider;
}

async function hasActiveRelease(provider: BiometricReleaseProvider, userId: string): Promise<boolean> {
  try {
    return (await provider.hasActiveBiometricRelease(userId)) === true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Request reading
// ---------------------------------------------------------------------------------------------------------------

export interface BiometricGuardContext {
  /** The request would be signed by Auto-Sign, with no approval screen. */
  autoSign?: boolean;
  /** The owner enrolling their own template in OpenKey's own flow; apps never set this. */
  ownerSelfEnrollment?: boolean;
  /** The grant is issued by the hosted consent-link flow (bound to its requester and recorded in the ledger). */
  consentLinkGrant?: boolean;
  /**
   * The grant is made on OpenKey's own biometric consent screen at sign-in and may carry the write-only voiceprint
   * `enroll` ability (the holder sends a template OpenKey validates and stores; nothing is read back). Only with
   * `consentLinkGrant`.
   */
  enrollGrant?: boolean;
  /** The grant would be renewed without a fresh approval (a renewal lease). */
  silentRenewal?: boolean;
  /**
   * The owner picks the signed expiry later, on the approval screen, so the lifetime is checked then against the
   * bytes about to be signed. A silent renewal is still refused.
   */
  expiryPickedLater?: boolean;
  /** When renewing: the Issued At of the consent being renewed. The renewed expiry is capped from it too. */
  consentIssuedAt?: string | number | Date;
  /** Server clock, for tests. */
  now?: number;
}

export interface BiometricLifetime {
  issuedAt?: string | number | Date | null;
  expiresAt?: string | number | Date | null;
}

/** The entries a SIWE message's ReCap stands for, as written and as UTF-8 when it is `0x` hex. Null when unreadable. */
export function biometricEntriesOfSiwe(siwe: string): BiometricEntryLike[] | null {
  const texts = [siwe];
  const decoded = decodeHexUtf8(siwe);
  if (decoded !== null) texts.push(decoded);
  const entries: BiometricEntryLike[] = [];
  let readable = false;
  for (const text of texts) {
    const resources = recapResources(text);
    if (resources === null) continue;
    readable = true;
    for (const [resource, actions] of resources) entries.push({ space: resource, path: '', actions });
  }
  return readable ? entries : null;
}

/** The entries a request body's permission list stands for; anything not shaped like a permission is skipped. */
export function biometricEntriesOfPermissions(value: unknown): BiometricEntryLike[] {
  if (!Array.isArray(value)) return [];
  const entries: BiometricEntryLike[] = [];
  for (const item of value) {
    if (!item || typeof item !== 'object') continue;
    const { service, space, path, actions } = item as Record<string, unknown>;
    const abilities = Array.isArray(actions) ? actions.filter((action): action is string => typeof action === 'string') : [];
    entries.push({
      ...(typeof service === 'string' ? { service } : {}),
      space: typeof space === 'string' ? space : '',
      path: typeof path === 'string' ? path : '',
      actions: abilities,
    });
  }
  return entries;
}

/** Issued At and Expiration Time of a SIWE (or its `0x` hex form); both null when it does not parse. */
export function biometricLifetimeOfSiwe(siwe: string): { issuedAt: string | null; expiresAt: string | null } {
  for (const text of [siwe, decodeHexUtf8(siwe)]) {
    if (text === null) continue;
    const parsed = parseSiweFields(text);
    if (parsed.ok) return { issuedAt: parsed.fields.issuedAt || null, expiresAt: parsed.fields.expirationTime ?? null };
  }
  return { issuedAt: null, expiresAt: null };
}

function timeOf(value: string | number | Date | null | undefined): number {
  if (value === null || value === undefined) return Number.NaN;
  if (value instanceof Date) return value.getTime();
  if (typeof value === 'number') return value;
  return Date.parse(value);
}

/**
 * Invariant 4 on one lifetime: refused when the expiry is missing or unreadable, or lies more than 365 days after
 * Issued At, after now (plus clock skew), or after the Issued At of the consent being renewed.
 */
export function biometricExpiryRefusal(lifetime: BiometricLifetime, context: BiometricGuardContext = {}): BiometricRefusal | null {
  if (context.silentRenewal === true) return refusal('biometric_expiry_exceeds_limit');
  const expires = timeOf(lifetime.expiresAt);
  if (!Number.isFinite(expires)) return refusal('biometric_expiry_exceeds_limit');
  const now = context.now ?? Date.now();
  const issued = timeOf(lifetime.issuedAt);
  if (Number.isFinite(issued) && expires - issued > BIOMETRIC_MAX_LIFETIME_MS) return refusal('biometric_expiry_exceeds_limit');
  if (expires - now > BIOMETRIC_MAX_LIFETIME_MS + BIOMETRIC_CLOCK_SKEW_MS) return refusal('biometric_expiry_exceeds_limit');
  const consent = timeOf(context.consentIssuedAt);
  if (context.consentIssuedAt !== undefined && (!Number.isFinite(consent) || expires - consent > BIOMETRIC_MAX_LIFETIME_MS)) {
    return refusal('biometric_expiry_exceeds_limit');
  }
  return null;
}

/** The latest expiry a biometric grant issued at `issuedAt` (default now) may carry, as an ISO time. */
export function biometricExpiryCap(issuedAt: string | number | Date = Date.now()): string {
  return new Date(timeOf(issuedAt) + BIOMETRIC_MAX_LIFETIME_MS).toISOString();
}

/**
 * Invariants 1, 5, 2, 6 and 4 over a request's entries, in that order. Null when nothing touches biometric data or
 * nothing is refused. Does no I/O.
 */
export function biometricPolicyRefusal(
  entries: readonly BiometricEntryLike[],
  lifetime: BiometricLifetime,
  context: BiometricGuardContext = {},
): BiometricRefusal | null {
  const classified = classifyBiometricCapabilities(entries);
  if (!classified.hasBiometric) return null;
  if (context.autoSign === true) return refusal('biometric_explicit_consent_required');
  const templateAccess = context.enrollGrant === true && context.consentLinkGrant === true
    ? classified.rawTemplateAccess.filter((access) => access.ability !== VOICEPRINT_ENROLL_ABILITY)
    : classified.rawTemplateAccess;
  if (context.ownerSelfEnrollment !== true && templateAccess.length > 0) {
    return refusal('biometric_raw_template_export_forbidden');
  }
  if (classified.mixed) return refusal('biometric_unbundled_consent_required');
  if (context.consentLinkGrant !== true && context.ownerSelfEnrollment !== true) return refusal('biometric_consent_link_required');
  if (context.expiryPickedLater === true && context.silentRenewal !== true) return null;
  return biometricExpiryRefusal(lifetime, context);
}

/**
 * Invariants 5, 2 and 4 for an approval request as an app sent it: its permission list and the grant lifetime it
 * asks for, measured from `now`. The release and the signed bytes are checked again before signing.
 */
export function biometricApprovalRequestRefusal(permissions: unknown, grantLifetimeSeconds: unknown, now: number = Date.now()): BiometricRefusal | null {
  const seconds = typeof grantLifetimeSeconds === 'number' ? grantLifetimeSeconds : Number.NaN;
  return biometricPolicyRefusal(
    biometricEntriesOfPermissions(permissions),
    { issuedAt: now, expiresAt: Number.isFinite(seconds) ? now + seconds * 1000 : null },
    { now },
  );
}

export interface BiometricGuardInput extends BiometricGuardContext {
  /** The exact message about to be signed (or already signed). Its ReCap and lifetime are read. */
  siwe?: string;
  /** Parsed entries of the same request (wasm entries, request permissions); read in addition to the SIWE. */
  entries?: readonly BiometricEntryLike[];
  /** Lifetime when there is no SIWE, or to override what the SIWE says (e.g. a chosen expiry). */
  lifetime?: BiometricLifetime;
  /** The account that would sign. Needed for the release check. */
  userId: string | null | undefined;
}

/** Does this request touch biometric data at all? An unreadable ReCap is left to the other refusals. */
export function requestTouchesBiometrics(input: { siwe?: string; entries?: readonly BiometricEntryLike[] }): boolean {
  const entries = [...(input.entries ?? []), ...(input.siwe === undefined ? [] : biometricEntriesOfSiwe(input.siwe) ?? [])];
  return classifyBiometricCapabilities(entries).hasBiometric;
}

/** All six invariants; the release lookup runs only for a request that passes the other four. */
export async function enforceBiometricGuards(
  input: BiometricGuardInput,
  provider: BiometricReleaseProvider = releaseProvider,
): Promise<BiometricRefusal | null> {
  // A ReCap that cannot be read is refused by the existing recap checks on every route; it adds no entries here.
  const siweEntries = input.siwe === undefined ? [] : biometricEntriesOfSiwe(input.siwe) ?? [];
  const entries = [...siweEntries, ...(input.entries ?? [])];
  const fromSiwe = input.siwe === undefined ? {} : biometricLifetimeOfSiwe(input.siwe);
  const lifetime: BiometricLifetime = { ...fromSiwe, ...(input.lifetime ?? {}) };
  const policy = biometricPolicyRefusal(entries, lifetime, input);
  if (policy !== null) return policy;
  if (!classifyBiometricCapabilities(entries).hasBiometric) return null;
  if (typeof input.userId !== 'string' || input.userId.length === 0) return refusal('biometric_release_required');
  return (await hasActiveRelease(provider, input.userId)) ? null : refusal('biometric_release_required');
}

/** `enforceBiometricGuards`, throwing `BiometricGuardError` on a refusal. */
export async function assertBiometricGuards(input: BiometricGuardInput, provider?: BiometricReleaseProvider): Promise<void> {
  const refused = await enforceBiometricGuards(input, provider);
  if (refused !== null) throw new BiometricGuardError(refused);
}
