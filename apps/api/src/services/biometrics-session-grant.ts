// Biometric grants made at sign-in. A site signs the owner in to TinyCloud through OpenKey and, in the same popup,
// asks for voiceprint `match` and/or `enroll`. After the sign-in is signed, OpenKey shows the biometric release
// naming the site (its verified origin) and what it says about the processing; on OK this module records the consent
// in the ledger and signs a delegation from the owner's key to the site's session key, the SIWE URI of that sign-in.
// The site then uses the delegation through `biometrics-invoke`, proving possession of that session key.
//
// Invariants:
//   - The sign-in is the one the owner just signed: its signature recovers the account's canonical managed key,
//     it is fresh, its domain is the site's verified origin and its URI is an Ed25519 `did:key`.
//   - The delegation names exactly the asked voiceprint abilities (match, enroll) and nothing else, for at most
//     365 days, and goes through `enforceBiometricGuards` against the exact bytes signed.
//   - A grant without `enroll` needs a stored voiceprint: the site could not use it otherwise.
import type { PrismaClient } from '@openkey/db';
import { verifyMessage } from 'ethers';
import { parseSiweFields } from '@openkey/capability-review';
import {
  biometricAuditLog,
  biometricLedgerId,
  deriveBiometricState,
  recordRelease,
  validateRelease,
  type BiometricConsentRecordRow,
  type RequestContext,
} from './biometrics-consent';
import { currentBiometricConsentCopy } from './biometrics-consent-copy';
import {
  BIOMETRICS_SPACE,
  BIOMETRICS_VOICEPRINT_ENROLL,
  BIOMETRICS_VOICEPRINT_KEY_PATH,
  BIOMETRICS_VOICEPRINT_MATCH,
  BIOMETRICS_VOICEPRINT_SERVICE,
  ConsentLinkError,
  buildMatchOnlySiwe,
  chooseStorageHost,
  managedKeyDelegationSigner,
  ownerStorageChoices,
  ownerStorageOptions,
  ownerDidOf,
  rawCidV1,
  UnavailableError,
  type BiometricDelegationSigner,
  type BiometricsSpaceWriter,
  type ConsentLinkFailure,
  type OwnerKey,
  type SignedDelegation,
} from './biometrics-consent-link';
import { evaluateUserDelegations } from './biometrics-delegation-verify';
import { hasStoredTemplate } from './biometrics-template-erasure';
import { enforceBiometricGuards, type BiometricReleaseProvider } from './biometric-guards';
import { checkSiweOrigin } from './siwe-origin';
import { readBuildInfo } from '../build-info';
import { biometricsSpaceWriterFromEnv, ensureBiometricsSpace as ensureSpaceOnNode, parseBiometricsNodeUrl } from './biometrics-space-writer';
import { storedTemplateHost } from './biometrics-storage-host';
import { ensureEip55 } from '@tinycloud/node-sdk-wasm';

export const BIOMETRIC_GRANT_ACTIONS = ['match', 'enroll'] as const;
export type BiometricGrantAction = typeof BIOMETRIC_GRANT_ACTIONS[number];
export const BIOMETRIC_GRANT_MIN_SECONDS = 60;
export const BIOMETRIC_GRANT_MAX_SECONDS = 365 * 86_400;
export const BIOMETRIC_GRANT_DEFAULT_SECONDS = 30 * 86_400;
/** How old the signed sign-in may be when the grant is asked for. */
const SIGN_IN_MAX_AGE_MS = 15 * 60 * 1000;
const CLOCK_SKEW_MS = 60 * 1000;
const MAX_PROSE = 280;
const MAX_LEGAL_ENTITY = 200;
const ED25519_DID_KEY = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{40,60}$/;
/** Control and format characters (bidi overrides and isolates, zero-width marks) and line separators. */
const CONTROL = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

export const BIOMETRIC_ABILITY_OF: Record<BiometricGrantAction, string> = {
  match: BIOMETRICS_VOICEPRINT_MATCH,
  enroll: BIOMETRICS_VOICEPRINT_ENROLL,
};

/** What the site asks for (`biometrics` on the TinyCloud authorization request), as the js-sdk validates it. */
export type BiometricsGrantRequestV1 = {
  modality: 'voiceprint';
  actions: BiometricGrantAction[];
  purpose: string;
  retention: string;
  exported: false;
  audioStored: false;
  durationSeconds: number;
  legalEntity?: string;
};

const fail = (status: ConsentLinkFailure['status'], error: string, extra: Record<string, unknown> = {}): never => {
  throw new ConsentLinkError({ status, body: { error, ...extra } });
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function prose(value: unknown, field: string, max: number): string {
  if (typeof value !== 'string') return fail(400, 'invalid_request', { field });
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > max || CONTROL.test(trimmed)) return fail(400, 'invalid_request', { field });
  return trimmed;
}

const REQUEST_FIELDS = new Set(['modality', 'actions', 'purpose', 'retention', 'exported', 'audioStored', 'durationSeconds', 'legalEntity']);

/** The same rules as the js-sdk's manifest validation. Unknown fields are refused. */
export function validateBiometricsGrantRequest(value: unknown): BiometricsGrantRequestV1 {
  const field = (name: string) => `biometrics.${name}`;
  if (!isPlainObject(value)) return fail(400, 'invalid_request', { field: 'biometrics' });
  for (const key of Object.keys(value)) if (!REQUEST_FIELDS.has(key)) return fail(400, 'invalid_request', { field: field(key) });
  if (value.modality !== 'voiceprint') return fail(400, 'invalid_request', { field: field('modality') });
  const actions = value.actions;
  if (!Array.isArray(actions) || actions.length === 0 || actions.length > BIOMETRIC_GRANT_ACTIONS.length
    || new Set(actions).size !== actions.length
    || !actions.every((action) => (BIOMETRIC_GRANT_ACTIONS as readonly unknown[]).includes(action))) {
    return fail(400, 'invalid_request', { field: field('actions') });
  }
  if (value.exported !== false) return fail(400, 'invalid_request', { field: field('exported') });
  if (value.audioStored !== false) return fail(400, 'invalid_request', { field: field('audioStored') });
  const duration = value.durationSeconds ?? BIOMETRIC_GRANT_DEFAULT_SECONDS;
  if (typeof duration !== 'number' || !Number.isSafeInteger(duration)
    || duration < BIOMETRIC_GRANT_MIN_SECONDS || duration > BIOMETRIC_GRANT_MAX_SECONDS) {
    return fail(400, 'invalid_request', { field: field('durationSeconds') });
  }
  // Always in the same order, so the signed delegation does not depend on how the site listed them.
  const ordered = BIOMETRIC_GRANT_ACTIONS.filter((action) => actions.includes(action));
  return {
    modality: 'voiceprint',
    actions: ordered,
    purpose: prose(value.purpose, field('purpose'), MAX_PROSE),
    retention: prose(value.retention, field('retention'), MAX_PROSE),
    exported: false,
    audioStored: false,
    durationSeconds: duration,
    ...(value.legalEntity === undefined ? {} : { legalEntity: prose(value.legalEntity, field('legalEntity'), MAX_LEGAL_ENTITY) }),
  };
}

export type SessionGrantInput = {
  siwe: string;
  signature: string;
  requestOrigin: string;
  request: BiometricsGrantRequestV1;
  consent: { ageVerified18Plus: true; policyVersion: string; copySha256: string };
  /** The node chosen on the grant screen, from the owner's storage options (null: TinyCloud's node). */
  storageHost: string | null;
};

const BODY_FIELDS = new Set(['siwe', 'signature', 'requestOrigin', 'biometrics', 'consent', 'storageHost']);
const CONSENT_FIELDS = new Set(['accepted', 'ageVerified18Plus', 'policyVersion', 'copySha256']);

export function validateSessionGrant(body: unknown): SessionGrantInput {
  if (!isPlainObject(body)) return fail(400, 'invalid_request', { field: 'body' });
  for (const key of Object.keys(body)) if (!BODY_FIELDS.has(key)) return fail(400, 'invalid_request', { field: key });
  if (typeof body.siwe !== 'string' || body.siwe.length === 0 || body.siwe.length > 16_384) return fail(400, 'invalid_request', { field: 'siwe' });
  if (typeof body.signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(body.signature)) return fail(400, 'invalid_request', { field: 'signature' });
  if (typeof body.requestOrigin !== 'string' || body.requestOrigin.length > 2048) return fail(400, 'invalid_request', { field: 'requestOrigin' });
  const consent = body.consent;
  if (!isPlainObject(consent)) return fail(400, 'invalid_request', { field: 'consent' });
  for (const key of Object.keys(consent)) if (!CONSENT_FIELDS.has(key)) return fail(400, 'invalid_request', { field: `consent.${key}` });
  if (consent.accepted !== true) return fail(400, 'consent_required', { field: 'consent.accepted' });
  if (consent.ageVerified18Plus !== true) return fail(400, 'age_verification_required', { field: 'consent.ageVerified18Plus' });
  if (typeof consent.policyVersion !== 'string' || typeof consent.copySha256 !== 'string') {
    return fail(400, 'invalid_request', { field: 'consent.policyVersion' });
  }
  const storageHost = body.storageHost ?? null;
  if (storageHost !== null && (typeof storageHost !== 'string' || storageHost.length === 0 || storageHost.length > 2048)) {
    return fail(400, 'invalid_request', { field: 'storageHost' });
  }
  return {
    siwe: body.siwe,
    signature: body.signature,
    requestOrigin: body.requestOrigin,
    request: validateBiometricsGrantRequest(body.biometrics),
    consent: { ageVerified18Plus: true, policyVersion: consent.policyVersion, copySha256: consent.copySha256 },
    storageHost,
  };
}

/** The `biometrics` field of the TinyCloud authorization result. */
export type BiometricsGrantResultV1 = {
  status: 'granted';
  delegationCid: string;
  /** base64url JSON `{siwe, signature}`: the delegation, for the site's own records. */
  delegation: string;
  ownerDid: string;
  /** The owner's `biometrics` space: `tinycloud:pkh:eip155:1:<checksummed address>:biometrics`. */
  spaceId: string;
  expiresAt: string;
  actions: BiometricGrantAction[];
  /** Base URL of the invocation routes (`<invokeUrl>/match`, `/enroll`, `/status`, `/revoke`). */
  invokeUrl: string;
  /** Host of the node that keeps the owner's `biometrics` space (the ledger host, else TinyCloud's configured node). */
  storageHost: string | null;
};

/** Reads the host of the node that keeps an owner's `biometrics` space. */
export type BiometricsStorageHostReader = (input: { userId: string; ownerDid: string }) => Promise<string | null>;

/**
 * Host of TinyCloud's configured biometrics node (`TINYCLOUD_BIOMETRICS_NODE_URL`): where a template with no ledger
 * host is kept.
 */
export function configuredBiometricsStorageHost(env: Record<string, string | undefined> = process.env): BiometricsStorageHostReader {
  return async () => {
    const url = parseBiometricsNodeUrl(env.TINYCLOUD_BIOMETRICS_NODE_URL, env);
    return url ? new URL(url).host : null;
  };
}

/**
 * Sites refused voiceprint grants and invocations: `BIOMETRICS_DENIED_ORIGINS`, a comma-separated list of origins
 * (`https://site.example`). Read on every call.
 */
export function biometricsOriginDenied(origin: string | null | undefined, env: Record<string, string | undefined> = process.env): boolean {
  if (!origin) return false;
  const listed = (env.BIOMETRICS_DENIED_ORIGINS ?? '').split(',').map((entry) => entry.trim()).filter(Boolean);
  if (listed.length === 0) return false;
  const normalised = (value: string) => {
    try {
      return new URL(value).origin;
    } catch {
      return value;
    }
  };
  const wanted = normalised(origin);
  return listed.some((entry) => normalised(entry) === wanted);
}

export function biometricsSpaceId(address: string): string {
  return `tinycloud:pkh:eip155:1:${ensureEip55(address)}:${BIOMETRICS_SPACE}`;
}

/** Base URL of the invocation routes, on the API's public origin. */
export function biometricsInvokeUrl(env: Record<string, string | undefined> = process.env): string {
  const base = (env.BETTER_AUTH_URL?.trim() || 'https://api.openkey.so').replace(/\/+$/, '');
  return `${base}/api/biometrics/invoke`;
}

/** The ledger purpose of a grant: its own purpose when it may enroll. */
export function grantPurpose(actions: readonly BiometricGrantAction[]): 'voiceprint_app_match' | 'voiceprint_app_enroll' {
  return actions.includes('enroll') ? 'voiceprint_app_enroll' : 'voiceprint_app_match';
}

/** A grant's actions; a consent-link grant (recorded before grants carried actions) is match only. */
export function grantActionsOf(grant: Pick<BiometricConsentRecordRow, 'grantedActions'>): BiometricGrantAction[] {
  const recorded = (grant.grantedActions ?? []).filter((action): action is BiometricGrantAction =>
    (BIOMETRIC_GRANT_ACTIONS as readonly string[]).includes(action));
  return recorded.length > 0 ? recorded : ['match'];
}

/** The DID a SIWE URI or a UCAN `iss` names, without a fragment. */
export function didWithoutFragment(value: string): string {
  const hash = value.indexOf('#');
  return hash < 0 ? value : value.slice(0, hash);
}

type GrantDatabase = Pick<PrismaClient, 'biometricConsentRecord' | 'ethereumKey' | 'user' | 'accountSetupRequest' | '$transaction'>;
type GrantTransaction = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];

export type BiometricsSessionGrantDeps = {
  now?: () => Date;
  signer?: BiometricDelegationSigner;
  ownerKey?: (userId: string) => Promise<OwnerKey | null>;
  siweDomain?: string;
  invokeUrl?: () => string;
  spaceWriter?: BiometricsSpaceWriter;
  /**
   * Makes sure the owner's `biometrics` space exists on the chosen node (`host`, a ledger host: null for TinyCloud's
   * node) before the grant is returned. A failure is logged, not returned: the first enrollment provisions it too.
   */
  ensureBiometricsSpace?: (input: { userId: string; ownerDid: string; host: string | null }) => Promise<void>;
  /** Host of TinyCloud's configured node, shown when the template is kept there. */
  storageHost?: BiometricsStorageHostReader;
};

function appVersion(): string {
  const build = readBuildInfo();
  return `${build.version}+${build.commit}`;
}

export function createBiometricsSessionGrantService(database: GrantDatabase, deps: BiometricsSessionGrantDeps = {}) {
  const now = deps.now ?? (() => new Date());
  const signer = deps.signer ?? managedKeyDelegationSigner;
  const siweDomain = deps.siweDomain ?? (process.env.BIOMETRICS_SIWE_DOMAIN?.trim() || 'openkey.so');
  const invokeUrl = deps.invokeUrl ?? (() => biometricsInvokeUrl());
  const spaceWriter = deps.spaceWriter ?? biometricsSpaceWriterFromEnv();
  const ensureBiometricsSpace = deps.ensureBiometricsSpace ?? (async (input: { userId: string; ownerDid: string; host: string | null }) => {
    const key = await ownerKey(input.userId);
    const options = key ? await ownerStorageOptions(database, spaceWriter, key) : null;
    if (!options || !spaceWriter.ensureSpace) return;
    await ensureSpaceOnNode(database, { userDid: input.ownerDid, host: input.host ?? options.defaultHost }, spaceWriter);
  });
  const storageHost = deps.storageHost ?? configuredBiometricsStorageHost();
  const ownerKey = deps.ownerKey ?? (async (userId: string) => await database.ethereumKey.findFirst({
    where: { userId, custody: 'PERSONAL', keyType: 'MANAGED', archivedAt: null, isCanonicalTinyCloud: true },
    select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
  }));

  async function signingRefusal(tx: GrantTransaction, userId: string): Promise<string | null> {
    const user = await tx.user.findUnique({
      where: { id: userId }, select: { lockedAt: true, reviewerHoldAt: true, tinyCloudManageKeyMode: true },
    });
    if (!user || user.lockedAt || user.reviewerHoldAt) return 'access_denied';
    if (user.tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE') return 'user_exclusive';
    return null;
  }

  return {
    /** The release copy the second screen shows, with its version and digest. */
    copy() {
      const copy = currentBiometricConsentCopy();
      return { policyVersion: copy.policyVersion, copySha256: copy.copySha256 };
    },

    /** Where the owner's template would be kept, for the chooser on the grant screen. */
    async storage(userId: string) {
      const key = await ownerKey(userId);
      if (!key) return fail(409, 'managed_key_required');
      return await ownerStorageChoices(database, spaceWriter, userId, key);
    },

    async grant(userId: string, body: unknown, context: RequestContext): Promise<BiometricsGrantResultV1> {
      const input = validateSessionGrant(body);
      const issuedAt = now();

      // The sign-in: signed by this account's canonical key, for the verified site, to an Ed25519 session key.
      const parsed = parseSiweFields(input.siwe);
      if (!parsed.ok) return fail(400, 'invalid_request', { field: 'siwe' });
      const siwe = parsed.fields;
      const originCheck = checkSiweOrigin(input.siwe, input.requestOrigin);
      if (!originCheck.siwe || !originCheck.ok) return fail(403, 'sign_in_origin_mismatch');
      const sessionDid = didWithoutFragment(siwe.uri);
      if (!ED25519_DID_KEY.test(sessionDid)) return fail(400, 'invalid_request', { field: 'siwe' });
      const signedAt = Date.parse(siwe.issuedAt);
      if (!Number.isFinite(signedAt) || signedAt > issuedAt.getTime() + CLOCK_SKEW_MS
        || issuedAt.getTime() - signedAt > SIGN_IN_MAX_AGE_MS) {
        return fail(403, 'sign_in_not_fresh');
      }
      if (siwe.expirationTime !== undefined && !(Date.parse(siwe.expirationTime) > issuedAt.getTime())) {
        return fail(403, 'sign_in_not_fresh');
      }
      let recovered: string;
      try {
        recovered = verifyMessage(input.siwe, input.signature);
      } catch {
        return fail(403, 'sign_in_signature_invalid');
      }
      const key = await ownerKey(userId);
      if (!key) return fail(409, 'managed_key_required');
      if (recovered.toLowerCase() !== siwe.address.toLowerCase() || recovered.toLowerCase() !== key.address.toLowerCase()) {
        return fail(403, 'sign_in_signature_invalid');
      }
      const requesterOrigin = new URL(input.requestOrigin).origin;
      if (biometricsOriginDenied(requesterOrigin)) return fail(403, 'requester_unavailable');
      const requesterName = new URL(requesterOrigin).host;
      const { request } = input;
      const purpose = grantPurpose(request.actions);
      const abilities = request.actions.map((action) => BIOMETRIC_ABILITY_OF[action]);
      const expiresAt = new Date(issuedAt.getTime() + request.durationSeconds * 1000);
      const ledgerHost = await chooseStorageHost(database, spaceWriter, userId, key, input.storageHost);

      const granted = await database.$transaction(async (tx) => {
        // Lock order as everywhere else: the account row first, so a concurrent withdrawal waits or is seen here.
        await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE', userId);
        const refusal = await signingRefusal(tx, userId);
        if (refusal) return fail(403, refusal);
        let records = await biometricAuditLog(tx, userId);
        // One grant per sign-in session key.
        const cids = new Set(records.filter((row) => row.eventType === 'delegation_granted' && row.requesterDid === sessionDid)
          .map((row) => row.delegationCid!).filter(Boolean));
        if ([...evaluateUserDelegations(records, cids, issuedAt).values()].includes('active')) {
          return fail(409, 'biometric_grant_exists');
        }
        if (!request.actions.includes('enroll') && !hasStoredTemplate(records)) return fail(409, 'enrollment_required');
        const storedHost = storedTemplateHost(records);
        if (storedHost !== undefined && storedHost !== ledgerHost) return fail(409, 'storage_host_fixed');

        // The grant records the copy the owner agreed to on this screen, which must be the current one.
        const copy = currentBiometricConsentCopy();
        if (input.consent.policyVersion !== copy.policyVersion || input.consent.copySha256 !== copy.copySha256) {
          return fail(409, 'policy_version_mismatch', { policyVersion: copy.policyVersion, copySha256: copy.copySha256 });
        }
        let release = deriveBiometricState(records, issuedAt).activeRelease;
        if (!release) {
          const validation = validateRelease({
            ageVerified18Plus: true,
            policyVersion: input.consent.policyVersion,
            copySha256: input.consent.copySha256,
            signatureMethod: 'openkey_esign_checkbox',
            purpose,
            processingSurface: 'on_device',
            requesterDid: sessionDid,
            requesterName,
            ...(request.legalEntity ? { requesterLegalEntity: request.legalEntity } : {}),
          }, issuedAt);
          if (!validation.ok) {
            const { ok: _ok, status, ...rest } = validation;
            void _ok;
            return fail(status, rest.error, rest);
          }
          release = await recordRelease(tx, userId, validation.input, context);
          records = [...records, release];
        }

        const delegationSiwe = buildMatchOnlySiwe({
          domain: siweDomain, address: key.address, requesterDid: sessionDid, issuedAt, expiresAt,
          statementPurpose: purpose, abilities,
        });
        const activeRelease = release;
        const lockedRelease: BiometricReleaseProvider = {
          async hasActiveBiometricRelease(uid) {
            return uid === userId && deriveBiometricState(records, issuedAt).activeRelease?.id === activeRelease.id;
          },
        };
        const guard = await enforceBiometricGuards({
          siwe: delegationSiwe, userId, autoSign: false, consentLinkGrant: true,
          enrollGrant: request.actions.includes('enroll'), now: issuedAt.getTime(),
          entries: [{ service: BIOMETRICS_VOICEPRINT_SERVICE, space: BIOMETRICS_SPACE, path: BIOMETRICS_VOICEPRINT_KEY_PATH, actions: abilities }],
        }, lockedRelease);
        if (guard) return fail(403, guard.code, { message: guard.message });

        let signature: string;
        try {
          signature = await signer.sign({ key, siwe: delegationSiwe });
        } catch (error) {
          if (error instanceof UnavailableError) return fail(503, error.code);
          return fail(502, 'delegation_signing_failed');
        }
        const delegationCid = rawCidV1(`${delegationSiwe}\n${signature}`);
        await tx.biometricConsentRecord.create({
          data: {
            id: biometricLedgerId(),
            userId,
            eventType: 'delegation_granted',
            purpose,
            biometricType: 'voiceprint',
            ageVerified18Plus: true,
            policyVersion: copy.policyVersion,
            copySha256: copy.copySha256,
            signatureMethod: 'openkey_esign_checkbox',
            appVersion: appVersion(),
            processingSurface: 'on_device',
            modelId: release.modelId,
            requesterDid: sessionDid,
            requesterName,
            requesterLegalEntity: request.legalEntity ?? null,
            requesterOrigin,
            grantedActions: [...request.actions],
            requesterTerms: {
              purpose: request.purpose,
              retention: request.retention,
              exported: false,
              audioStored: false,
              durationSeconds: request.durationSeconds,
              ...(request.legalEntity === undefined ? {} : { legalEntity: request.legalEntity }),
            },
            delegationCid,
            expiresAt,
            storageHost: ledgerHost,
            ...context,
          },
        });
        return { delegationSiwe, signature, delegationCid };
      });

      const ownerDid = ownerDidOf(key.address);
      try {
        await ensureBiometricsSpace({ userId, ownerDid, host: ledgerHost });
      } catch (error) {
        console.warn('biometric session grant: space not ready', error instanceof Error ? error.name : 'unknown');
      }
      return {
        status: 'granted',
        delegationCid: granted.delegationCid,
        delegation: Buffer.from(JSON.stringify({ siwe: granted.delegationSiwe, signature: granted.signature } satisfies SignedDelegation), 'utf8').toString('base64url'),
        ownerDid,
        spaceId: biometricsSpaceId(key.address),
        expiresAt: expiresAt.toISOString(),
        actions: [...request.actions],
        invokeUrl: invokeUrl(),
        storageHost: ledgerHost ? new URL(ledgerHost).host : await storageHost({ userId, ownerDid }),
      };
    },
  };
}

export type BiometricsSessionGrantService = ReturnType<typeof createBiometricsSessionGrantService>;
