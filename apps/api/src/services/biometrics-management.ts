// TC-4608: Settings -> Biometrics. Everything here is derived from the append-only `biometric_consent_record`
// ledger (TC-4605): the voiceprint's metadata, the active biometric delegations, and the activity log. Two
// actions write to it: a 1-tap revocation of one delegation, and "Delete my voiceprint" (revoke every
// delegation, withdraw the release, erase the stored templates, record the purge). Withdrawing consent
// (`POST /api/biometrics/withdraw`) revokes every active delegation first, the same way. Downstream receivers
// registered for a delegation are told through signed webhooks (./biometric-webhooks).
//
// Only metadata is ever read or returned: no voiceprint embedding or enrollment audio passes through here.
// Webhook targets and use metadata live in `verification` rows under `biometric-webhook:` and `biometric-meta:`
// identifiers, so no schema change is needed.
// Details: TC-4608
import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import {
  appendBiometricEvent,
  biometricAuditLog,
  biometricsEnabled,
  deriveBiometricState,
  serializeRecord,
  WITHDRAWAL_SIGNATURE_METHOD,
  WRITE_STARTED,
  WRITE_UNCONFIRMED,
  type BiometricConsentRecordRow,
  type BiometricStorageOutcome,
  type RequestContext,
} from './biometrics-consent';
import {
  deliverBiometricWebhook,
  delegationRevokedEvent,
  generateWebhookSecret,
  templatePurgedEvent,
  type BiometricWebhookDeliveryOptions,
  type BiometricWebhookDeliveryReport,
} from './biometric-webhooks';
import { purgeBiometricsNow, type BiometricRetentionDatabase } from './biometric-retention-sweeper';
import {
  clearBiometricEnrollmentMetadata,
  hasStoredTemplate,
  hasUsableTemplate,
  nodeTemplateEraser,
  templateWriteRunning,
} from './biometrics-template-erasure';
import { BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH, BIOMETRICS_VOICEPRINT_TEMPLATE_PATH } from './biometrics-consent-link';
import type { BiometricsTemplateStore } from './biometrics-space-writer';
import { lastTemplateHost } from './biometrics-storage-host';
import { familyConsent, familyView, type FamilyDisclosure } from './biometrics-family';

type Database = Pick<PrismaClient, 'biometricConsentRecord' | 'verification' | '$transaction'>;
type Tx = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];

export const BIOMETRIC_TEMPLATE_SPACE = 'biometrics';
export const BIOMETRIC_TEMPLATE_PATHS = [BIOMETRICS_VOICEPRINT_TEMPLATE_PATH, BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH] as const;
const TX_OPTIONS = { maxWait: 10_000, timeout: 60_000 };
const WEBHOOK_PREFIX = 'biometric-webhook:';
const META_PREFIX = 'biometric-meta:';
const STORE_LIFETIME_MS = 2 * 366 * 86_400_000;

// ---------------------------------------------------------------------------------------------------------------
// Injectable effects
// ---------------------------------------------------------------------------------------------------------------

/** Tells the storage node to stop honouring a delegation. Must be idempotent. */
export interface BiometricNodeRevoker {
  revokeDelegation(input: { userId: string; delegationCid: string; requesterDid: string | null }): Promise<void>;
}

/** Erases the stored voiceprint template objects. Must be idempotent and throw unless erasure is confirmed. */
export interface BiometricTemplatePurger {
  purgeTemplates(input: {
    userId: string;
    space: typeof BIOMETRIC_TEMPLATE_SPACE;
    paths: string[];
    /** Whether the ledger shows a template stored since the last purge; when false there is nothing to erase. */
    templateStored?: boolean;
    /** The template's ledger host (null: TinyCloud's configured node). Always named by the caller. */
    storageHost: string | null;
  }): Promise<BiometricStorageOutcome | void>;
}

/** The storage node could not confirm that it stopped honouring a delegation. Nothing is recorded. */
export class BiometricNodeRevocationError extends Error {
  constructor(message = 'biometric_node_revocation_failed', options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'BiometricNodeRevocationError';
  }
}

/** No node revoker is installed, so no revocation can be confirmed. */
export class BiometricNodeRevocationUnavailableError extends BiometricNodeRevocationError {
  constructor() {
    super('biometric_node_revoker_unavailable');
    this.name = 'BiometricNodeRevocationUnavailableError';
  }
}

/**
 * Until node-side dispatch is installed with `setBiometricNodeRevoker`, a revocation cannot be confirmed on the
 * node, so none is recorded: the request answers 503 `node_revocation_failed`, the delegation stays listed and
 * its receivers stay registered, and a retry succeeds once the revoker is available. Nothing calls this when
 * there is no active delegation.
 */
export const unavailableBiometricNodeRevoker: BiometricNodeRevoker = {
  async revokeDelegation() {
    throw new BiometricNodeRevocationUnavailableError();
  },
};

export class BiometricTemplatePurgeUnavailableError extends Error {
  constructor() {
    super('biometric_template_purger_unavailable');
    this.name = 'BiometricTemplatePurgeUnavailableError';
  }
}

/** Until node erasure is installed, a purge cannot be confirmed, so none is recorded. */
export const unavailableBiometricTemplatePurger: BiometricTemplatePurger = {
  async purgeTemplates() {
    throw new BiometricTemplatePurgeUnavailableError();
  },
};

/**
 * The revocation is the `delegation_revoked` ledger row: OpenKey honours a biometric delegation only through its
 * own match route, which reads the ledger, so nothing else has to be told. Installed at startup.
 */
export const ledgerBiometricNodeRevoker: BiometricNodeRevoker = {
  async revokeDelegation() {},
};

/** Destroys the voiceprint's key and deletes the template from the owner's `:biometrics` space; no node call when none was stored. */
export function nodeBiometricTemplatePurger(
  database: Pick<PrismaClient, 'ethereumKey'>,
  store?: () => BiometricsTemplateStore,
): BiometricTemplatePurger {
  const erase = nodeTemplateEraser(database, store);
  return {
    async purgeTemplates({ userId, templateStored, storageHost }) {
      if (templateStored === false) return 'not_stored';
      return await erase({ userId, templateStored: true, storageHost });
    },
  };
}

let nodeRevoker: BiometricNodeRevoker = unavailableBiometricNodeRevoker;
let templatePurger: BiometricTemplatePurger = unavailableBiometricTemplatePurger;
let deliveryOptions: BiometricWebhookDeliveryOptions = {};

export function getBiometricNodeRevoker(): BiometricNodeRevoker {
  return nodeRevoker;
}

/** Returns the previous revoker. */
export function setBiometricNodeRevoker(revoker: BiometricNodeRevoker): BiometricNodeRevoker {
  const previous = nodeRevoker;
  nodeRevoker = revoker;
  return previous;
}

/** Returns the previous purger. */
export function setBiometricTemplatePurger(purger: BiometricTemplatePurger): BiometricTemplatePurger {
  const previous = templatePurger;
  templatePurger = purger;
  return previous;
}

/** Replaces the default webhook delivery options (tests point deliveries at a local receiver). Returns the previous. */
export function setBiometricWebhookDeliveryOptions(options: BiometricWebhookDeliveryOptions): BiometricWebhookDeliveryOptions {
  const previous = deliveryOptions;
  deliveryOptions = options;
  return previous;
}

export type BiometricsManagementDeps = {
  revoker?: BiometricNodeRevoker;
  purger?: BiometricTemplatePurger;
  webhooks?: BiometricWebhookStore;
  delivery?: BiometricWebhookDeliveryOptions;
  now?: () => Date;
  env?: Record<string, string | undefined>;
};

export function resolveBiometricsManagementDeps(deps: BiometricsManagementDeps, database: Database) {
  return {
    revoker: deps.revoker ?? nodeRevoker,
    purger: deps.purger ?? templatePurger,
    webhooks: deps.webhooks ?? prismaBiometricWebhookStore(database),
    delivery: deps.delivery ?? deliveryOptions,
    now: deps.now ?? (() => new Date()),
    env: deps.env ?? process.env,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Webhook target store (verification rows)
// ---------------------------------------------------------------------------------------------------------------

export type StoredBiometricWebhook = {
  webhookId: string;
  userId: string;
  delegationCid: string;
  url: string;
  secret: string;
  createdAt: string;
};

export interface BiometricWebhookStore {
  register(input: { userId: string; delegationCid: string; url: string; secret?: string }): Promise<StoredBiometricWebhook>;
  listForUser(userId: string): Promise<StoredBiometricWebhook[]>;
  listForDelegation(userId: string, delegationCid: string): Promise<StoredBiometricWebhook[]>;
  clearForDelegation(userId: string, delegationCid: string): Promise<void>;
  clearForUser(userId: string): Promise<void>;
}

function webhookIdentifier(userId: string, delegationCid: string) {
  return `${WEBHOOK_PREFIX}${userId}:${delegationCid}`;
}

function parseStored(value: string, userId: string): StoredBiometricWebhook | null {
  try {
    const parsed = JSON.parse(value) as Partial<StoredBiometricWebhook>;
    if (typeof parsed.webhookId !== 'string' || typeof parsed.delegationCid !== 'string'
      || typeof parsed.url !== 'string' || typeof parsed.secret !== 'string') return null;
    return {
      webhookId: parsed.webhookId, userId, delegationCid: parsed.delegationCid, url: parsed.url, secret: parsed.secret,
      createdAt: typeof parsed.createdAt === 'string' ? parsed.createdAt : new Date(0).toISOString(),
    };
  } catch {
    return null;
  }
}

/** One target per delegation; registering again replaces it. */
export function prismaBiometricWebhookStore(database: Pick<PrismaClient, 'verification'>): BiometricWebhookStore {
  const list = async (where: { userId: string; identifier: string | { startsWith: string } }) => {
    const rows = await database.verification.findMany({ where, orderBy: { createdAt: 'asc' } });
    return rows.map((row) => parseStored(row.value, where.userId)).filter((row): row is StoredBiometricWebhook => row !== null);
  };
  return {
    async register({ userId, delegationCid, url, secret }) {
      const stored: StoredBiometricWebhook = {
        webhookId: randomUUID(), userId, delegationCid, url, secret: secret ?? generateWebhookSecret(),
        createdAt: new Date().toISOString(),
      };
      const identifier = webhookIdentifier(userId, delegationCid);
      await database.verification.deleteMany({ where: { identifier, userId } });
      await database.verification.create({
        data: {
          id: randomUUID(), identifier, userId,
          value: JSON.stringify({
            webhookId: stored.webhookId, delegationCid, url, secret: stored.secret, createdAt: stored.createdAt,
          }),
          expiresAt: new Date(Date.now() + STORE_LIFETIME_MS),
        },
      });
      return stored;
    },
    listForUser: (userId) => list({ userId, identifier: { startsWith: `${WEBHOOK_PREFIX}${userId}:` } }),
    listForDelegation: (userId, delegationCid) => list({ userId, identifier: webhookIdentifier(userId, delegationCid) }),
    async clearForDelegation(userId, delegationCid) {
      await database.verification.deleteMany({ where: { userId, identifier: webhookIdentifier(userId, delegationCid) } });
    },
    async clearForUser(userId) {
      await database.verification.deleteMany({ where: { userId, identifier: { startsWith: `${WEBHOOK_PREFIX}${userId}:` } } });
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Use metadata (verification row; written by the matching surface, read here)
// ---------------------------------------------------------------------------------------------------------------

export type BiometricUseMetadata = { lastUsedAt: string | null; channelType: string | null };

export async function readBiometricUseMetadata(
  database: Pick<PrismaClient, 'verification'>,
  userId: string,
): Promise<BiometricUseMetadata> {
  const row = await database.verification.findFirst({
    where: { userId, identifier: `${META_PREFIX}${userId}` }, orderBy: { updatedAt: 'desc' },
  });
  if (!row) return { lastUsedAt: null, channelType: null };
  try {
    const value = JSON.parse(row.value) as Record<string, unknown>;
    const lastUsedAt = typeof value.lastUsedAt === 'string' && !Number.isNaN(Date.parse(value.lastUsedAt))
      ? new Date(value.lastUsedAt).toISOString() : null;
    const channelType = typeof value.channelType === 'string' ? value.channelType.slice(0, 64) : null;
    return { lastUsedAt, channelType };
  } catch {
    return { lastUsedAt: null, channelType: null };
  }
}

/** Records when the voiceprint was last used for a match, and over which channel (metadata only). */
export async function recordBiometricUse(
  database: Pick<PrismaClient, 'verification'>,
  userId: string,
  use: { at?: Date; channelType?: string | null } = {},
): Promise<void> {
  const identifier = `${META_PREFIX}${userId}`;
  await database.verification.deleteMany({ where: { userId, identifier } });
  await database.verification.create({
    data: {
      id: randomUUID(), identifier, userId,
      value: JSON.stringify({ lastUsedAt: (use.at ?? new Date()).toISOString(), channelType: use.channelType ?? null }),
      expiresAt: new Date(Date.now() + STORE_LIFETIME_MS),
    },
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Derivation
// ---------------------------------------------------------------------------------------------------------------

export type ActiveBiometricDelegation = {
  delegationCid: string;
  family?: FamilyDisclosure;
  recordId: string;
  requesterDid: string | null;
  requesterName: string | null;
  requesterLegalEntity: string | null;
  purpose: string;
  processingSurface: string;
  grantedAt: string;
  expiresAt: string | null;
};

/**
 * A `delegation_granted` row is active until a later `delegation_revoked` for the same CID, any later
 * `template_purged`, or its own expiry. A later grant of the same CID replaces it. `consent_withdrawn` alone
 * does not close one: withdrawal records a `delegation_revoked` for each delegation first, so a delegation the
 * node was never told to drop stays listed (and revocable).
 */
export function deriveActiveBiometricDelegations(
  records: readonly BiometricConsentRecordRow[],
  now = new Date(),
): Array<{ grant: BiometricConsentRecordRow; view: ActiveBiometricDelegation }> {
  const active = new Map<string, BiometricConsentRecordRow>();
  for (const record of records) {
    if (record.eventType === 'delegation_granted' && record.delegationCid) active.set(record.delegationCid, record);
    if (record.eventType === 'delegation_revoked' && record.delegationCid) active.delete(record.delegationCid);
    if (record.eventType === 'template_purged') active.clear();
  }
  return [...active.values()]
    .filter((grant) => !grant.expiresAt || grant.expiresAt.getTime() > now.getTime())
    .map((grant) => ({
      grant,
      view: {
        delegationCid: grant.delegationCid!,
        recordId: grant.id,
        ...familyView(grant),
        requesterDid: grant.requesterDid,
        requesterName: grant.requesterName,
        requesterLegalEntity: grant.requesterLegalEntity,
        purpose: grant.purpose,
        processingSurface: grant.processingSurface,
        grantedAt: grant.createdAt.toISOString(),
        expiresAt: grant.expiresAt?.toISOString() ?? null,
      },
    }));
}

/** The latest release whose template has not been purged since: the voiceprint that may still be stored. */
export function storedTemplateRelease(records: readonly BiometricConsentRecordRow[]): BiometricConsentRecordRow | null {
  let stored: BiometricConsentRecordRow | null = null;
  for (const record of records) {
    if (record.eventType === 'release_granted') stored = record;
    if (record.eventType === 'template_purged') stored = null;
  }
  return stored;
}

/**
 * The latest release with no later `consent_withdrawn` or `template_purged`, whatever its expiry: the release a
 * user can still withdraw, since an expired release may leave a voiceprint stored.
 */
function withdrawableRelease(records: readonly BiometricConsentRecordRow[]): BiometricConsentRecordRow | null {
  let release: BiometricConsentRecordRow | null = null;
  for (const record of records) {
    if (record.eventType === 'release_granted') release = record;
    if (record.eventType === 'consent_withdrawn' || record.eventType === 'template_purged') release = null;
  }
  return release;
}

function lastOf(records: readonly BiometricConsentRecordRow[], eventType: string): BiometricConsentRecordRow | null {
  for (let i = records.length - 1; i >= 0; i--) if (records[i]!.eventType === eventType) return records[i]!;
  return null;
}

export async function biometricsOverview(database: Database, userId: string, deps: BiometricsManagementDeps = {}) {
  const { now, env, webhooks } = resolveBiometricsManagementDeps(deps, database);
  const at = now();
  const records = await biometricAuditLog(database, userId);
  const state = deriveBiometricState(records, at);
  const stored = storedTemplateRelease(records);
  const delegations = deriveActiveBiometricDelegations(records, at);
  const registered = new Set((await webhooks.listForUser(userId)).map((target) => target.delegationCid));
  const use = stored ? await readBiometricUseMetadata(database, userId) : { lastUsedAt: null, channelType: null };
  const purged = lastOf(records, 'template_purged');

  // The person's log says how a recording ended; the full ledger (`/audit-log`) also has the steps on the way.
  const shown = records.filter((record) => !(
    record.eventType === 'template_stored' && (record.storageOutcome === WRITE_STARTED || record.storageOutcome === WRITE_UNCONFIRMED)
  ));

  const usable = hasUsableTemplate(records);
  // Something is stored that OpenKey does not use: a voiceprint from before TC-4655, or what a failed write may have left.
  const recordAgain = !usable && hasStoredTemplate(records) && !templateWriteRunning(records, at);
  let voiceprintStatus: 'active' | 'withdrawn' | 'expired' | 'deleted' | 'none' = 'none';
  if (state.activeRelease) voiceprintStatus = usable ? 'active' : 'none';
  else if (stored) {
    const withdrawnAfter = records.indexOf(lastOf(records, 'consent_withdrawn')!) > records.indexOf(stored);
    voiceprintStatus = withdrawnAfter ? 'withdrawn' : 'expired';
  }
  else if (purged) voiceprintStatus = 'deleted';

  return {
    enabled: biometricsEnabled(env),
    hasHistory: records.length > 0,
    status: {
      voiceprint: voiceprintStatus,
      hasActiveRelease: state.activeRelease !== null,
      activeReleaseAt: state.activeRelease?.createdAt.toISOString() ?? null,
      withdrawnAt: state.withdrawnAt?.toISOString() ?? null,
      purgedAt: purged?.createdAt.toISOString() ?? null,
      templateStored: stored !== null,
      recordAgain,
      lastEventType: state.lastEventType,
      activeDelegationCount: delegations.length,
    },
    voiceprintMetadata: stored && usable ? {
      releaseId: stored.id,
      biometricType: stored.biometricType,
      modelId: stored.modelId,
      processingSurface: stored.processingSurface,
      purpose: stored.purpose,
      createdAt: stored.createdAt.toISOString(),
      expiresAt: stored.expiresAt?.toISOString() ?? null,
      lastUsedAt: use.lastUsedAt,
      channelType: use.channelType,
    } : null,
    delegations: delegations.map(({ view }) => ({ ...view, webhookRegistered: registered.has(view.delegationCid) })),
    activityLog: shown.map(serializeRecord),
    receipts: shown.map((record) => ({
      id: record.id,
      eventType: record.eventType,
      createdAt: record.createdAt.toISOString(),
      url: `/api/biometrics/receipt/${record.id}`,
    })),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------

export type ManagementFailure = { ok: false; status: 404 | 409 | 503; error: string; detail?: Record<string, unknown> };

async function lockUser(tx: Tx, userId: string) {
  await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE', userId);
}

type RevokedDelegation = { delegationCid: string; requesterDid: string | null; purpose: string; at: Date };

/**
 * Tells the node to drop each delegation, then appends one `delegation_revoked` per delegation. Any node
 * failure throws a `BiometricNodeRevocationError` before anything is appended, so the caller's transaction
 * rolls back whole. The revoker is idempotent, so a retry re-sends the ones that did go through.
 */
async function revokeOnNodeAndRecord(
  tx: Tx,
  revoker: BiometricNodeRevoker,
  userId: string,
  delegations: ReturnType<typeof deriveActiveBiometricDelegations>,
  context: RequestContext,
): Promise<{ appended: BiometricConsentRecordRow[]; revoked: RevokedDelegation[] }> {
  for (const { grant, view } of delegations) {
    try {
      await revoker.revokeDelegation({ userId, delegationCid: view.delegationCid, requesterDid: grant.requesterDid });
    } catch (error) {
      throw error instanceof BiometricNodeRevocationError ? error : new BiometricNodeRevocationError(undefined, { cause: error });
    }
  }
  const appended: BiometricConsentRecordRow[] = [];
  const revoked: RevokedDelegation[] = [];
  for (const { grant, view } of delegations) {
    const row = await appendBiometricEvent(tx, grant, {
      eventType: 'delegation_revoked', signatureMethod: WITHDRAWAL_SIGNATURE_METHOD, context, delegationCid: view.delegationCid,
    });
    appended.push(row);
    revoked.push({ delegationCid: view.delegationCid, requesterDid: grant.requesterDid, purpose: grant.purpose, at: row.createdAt });
  }
  return { appended, revoked };
}

const NODE_REVOCATION_FAILED = { ok: false, status: 503, error: 'node_revocation_failed' } as const satisfies ManagementFailure;

/** Sends `biometric.delegation.revoked` to each revoked delegation's receivers, then clears those receivers. */
async function notifyRevoked(
  webhooks: BiometricWebhookStore,
  userId: string,
  revoked: readonly RevokedDelegation[],
  delivery: BiometricWebhookDeliveryOptions,
  { clear }: { clear: boolean },
) {
  const reports: Awaited<ReturnType<typeof dispatch>> = [];
  for (const entry of revoked) {
    const targets = await webhooks.listForDelegation(userId, entry.delegationCid);
    if (targets.length > 0) {
      reports.push(...await dispatch(targets, delegationRevokedEvent({
        userId, delegationCid: entry.delegationCid, requesterDid: entry.requesterDid, purpose: entry.purpose,
        occurredAt: entry.at,
      }), delivery));
    }
    // A revoked delegation receives no further events.
    if (clear) await webhooks.clearForDelegation(userId, entry.delegationCid).catch(() => undefined);
  }
  return reports;
}

async function dispatch(
  targets: Array<{ url: string; secret: string; delegationCid: string; webhookId: string }>,
  event: Parameters<typeof deliverBiometricWebhook>[1],
  options: BiometricWebhookDeliveryOptions,
): Promise<Array<BiometricWebhookDeliveryReport & { webhookId: string; delegationCid: string }>> {
  return await Promise.all(targets.map(async (target) => ({
    webhookId: target.webhookId,
    delegationCid: target.delegationCid,
    ...await deliverBiometricWebhook({ url: target.url, secret: target.secret }, event, options),
  })));
}

/**
 * 1-tap revocation of one active biometric delegation: the node is told first (inside the account lock), then
 * `delegation_revoked` is appended. Registered receivers are told afterwards; a receiver that stays unreachable
 * is reported, and never undoes the revocation.
 */
export async function revokeBiometricDelegation(
  database: Database,
  userId: string,
  delegationCid: string,
  context: RequestContext,
  deps: BiometricsManagementDeps = {},
) {
  const { revoker, webhooks, delivery, now } = resolveBiometricsManagementDeps(deps, database);
  type Outcome = { ok: true; record: BiometricConsentRecordRow; revoked: RevokedDelegation[] } | ManagementFailure;
  let outcome: Outcome;
  try {
    outcome = await database.$transaction(async (tx): Promise<Outcome> => {
      await lockUser(tx, userId);
      const records = await biometricAuditLog(tx, userId);
      if (!records.some((record) => record.eventType === 'delegation_granted' && record.delegationCid === delegationCid)) {
        return { ok: false, status: 404, error: 'not_found' };
      }
      const delegations = deriveActiveBiometricDelegations(records, now());
      const active = delegations.find(({ view }) => view.delegationCid === delegationCid);
      if (!active) return { ok: false, status: 409, error: 'not_active' };
      const targets = [active];
      const family = familyConsent(active.grant);
      if (family) {
        // The owner action explicitly covers older peer permissions for this requester on
        // the disclosed apps, even if a member is no longer enabled. No session grants.
        for (const entry of delegations) {
          const grant = entry.grant;
          if (grant.requesterUserId === active.grant.familyRequesterId && grant.purpose === 'voiceprint_peer_match'
            && family.members.some(m => m.clientId === grant.requesterClientId)) targets.push(entry);
        }
      }
      const { appended, revoked } = await revokeOnNodeAndRecord(tx, revoker, userId, targets, context);
      return { ok: true, record: appended[0]!, revoked };
    }, TX_OPTIONS);
  } catch (error) {
    if (error instanceof BiometricNodeRevocationError) return NODE_REVOCATION_FAILED;
    throw error;
  }
  if (!outcome.ok) return outcome;

  const reports = await notifyRevoked(webhooks, userId, outcome.revoked, delivery, { clear: true });
  return { ok: true as const, record: serializeRecord(outcome.record), webhooks: reports };
}

/**
 * "Delete my voiceprint": revoke every active delegation, withdraw the active release, erase the stored
 * templates, and record `template_purged` only once erasure is confirmed. If erasure fails, or a recording may still be
 * on its way to the node, the revocations and withdrawal still stand and the request answers 503; a retry, or the
 * retention sweep, erases and records the purge then.
 */
export async function deleteVoiceprint(
  database: Database,
  userId: string,
  context: RequestContext,
  deps: BiometricsManagementDeps = {},
) {
  const { revoker, purger, webhooks, delivery, now } = resolveBiometricsManagementDeps(deps, database);
  type Outcome =
    | {
      ok: true;
      appended: BiometricConsentRecordRow[];
      revoked: RevokedDelegation[];
      purged: BiometricConsentRecordRow | null;
      purgeFailed: boolean;
    }
    | ManagementFailure;
  let outcome: Outcome;
  try {
    outcome = await database.$transaction(async (tx): Promise<Outcome> => {
      await lockUser(tx, userId);
      const records = await biometricAuditLog(tx, userId);
      const at = now();
      const { activeRelease } = deriveBiometricState(records, at);
      const delegations = deriveActiveBiometricDelegations(records, at);
      const stored = storedTemplateRelease(records);
      if (!activeRelease && delegations.length === 0 && !stored) {
        return { ok: false, status: 409, error: 'no_active_biometric_template' };
      }
      // With no active delegation the node is not called; otherwise every one must be confirmed first.
      const { appended, revoked } = delegations.length === 0
        ? { appended: [] as BiometricConsentRecordRow[], revoked: [] as RevokedDelegation[] }
        : await revokeOnNodeAndRecord(tx, revoker, userId, delegations, context);
      if (activeRelease) {
        appended.push(await appendBiometricEvent(tx, activeRelease, {
          eventType: 'consent_withdrawn', signatureMethod: WITHDRAWAL_SIGNATURE_METHOD, context,
        }));
      }
      let purged: BiometricConsentRecordRow | null = null;
      let purgeFailed = templateWriteRunning(records, at);
      if (stored && !purgeFailed) {
        try {
          const templateStored = hasStoredTemplate(records);
          const storageHost = templateStored ? lastTemplateHost(records) : null;
          const storageOutcome = await purger.purgeTemplates({
            userId, space: BIOMETRIC_TEMPLATE_SPACE, paths: [...BIOMETRIC_TEMPLATE_PATHS], templateStored, storageHost,
          });
          purged = await appendBiometricEvent(tx, stored, {
            eventType: 'template_purged', signatureMethod: WITHDRAWAL_SIGNATURE_METHOD, context,
            storageHost, storageOutcome: storageOutcome ?? (templateStored ? null : 'not_stored'),
          });
          appended.push(purged);
        } catch {
          purgeFailed = true;
        }
      }
      return { ok: true, appended, revoked, purged, purgeFailed };
    }, TX_OPTIONS);
  } catch (error) {
    if (error instanceof BiometricNodeRevocationError) return NODE_REVOCATION_FAILED;
    throw error;
  }
  if (!outcome.ok) return outcome;

  const revokedDelegationCids = outcome.revoked.map((entry) => entry.delegationCid);
  let reports: Awaited<ReturnType<typeof dispatch>> = [];
  if (outcome.purgeFailed) {
    // Receivers still learn of each revocation now; their registrations stay for the purge notice on retry.
    reports = await notifyRevoked(webhooks, userId, outcome.revoked, delivery, { clear: false });
  } else {
    const targets = await webhooks.listForUser(userId);
    if (targets.length > 0) {
      reports = await dispatch(targets, templatePurgedEvent({
        userId, reason: 'owner_deleted_voiceprint', revokedDelegationCids,
        occurredAt: outcome.purged?.createdAt ?? now(),
      }), delivery);
    }
    await webhooks.clearForUser(userId).catch(() => undefined);
    await clearBiometricEnrollmentMetadata(database, userId).catch(() => undefined);
  }

  return {
    ok: true as const,
    purgeFailed: outcome.purgeFailed,
    revokedDelegationCids,
    records: outcome.appended.map(serializeRecord),
    webhooks: reports,
  };
}

/**
 * `POST /api/biometrics/withdraw`: revokes every active delegation on the node, appends one
 * `delegation_revoked` per delegation and then `consent_withdrawn`, all under the account lock. If the node
 * cannot confirm a revocation, nothing is appended (503 `node_revocation_failed`) and receivers stay registered,
 * so a retry can complete it. With no active delegation the node is not called. Receivers of each revoked
 * delegation get a signed `biometric.delegation.revoked` and are then cleared.
 *
 * The stored template is then erased at once and `template_purged` recorded. If erasure fails, the withdrawal
 * still stands (`purgeFailed: true`) and the retention sweep erases it on its next pass.
 */
export async function withdrawBiometricConsent(
  database: BiometricRetentionDatabase,
  userId: string,
  context: RequestContext,
  deps: BiometricsManagementDeps = {},
) {
  const { revoker, purger, webhooks, delivery, now } = resolveBiometricsManagementDeps(deps, database);
  type Outcome =
    | { ok: true; record: BiometricConsentRecordRow; revocations: BiometricConsentRecordRow[]; revoked: RevokedDelegation[] }
    | ManagementFailure;
  let outcome: Outcome;
  try {
    // The account row lock serialises withdrawals: a second, concurrent request sees the first one's
    // `consent_withdrawn` and answers 409 instead of appending a duplicate.
    outcome = await database.$transaction(async (tx): Promise<Outcome> => {
      await lockUser(tx, userId);
      const records = await biometricAuditLog(tx, userId);
      const at = now();
      const release = withdrawableRelease(records);
      if (!release) return { ok: false, status: 409, error: 'no_active_release' };
      const delegations = deriveActiveBiometricDelegations(records, at);
      const { appended, revoked } = delegations.length === 0
        ? { appended: [] as BiometricConsentRecordRow[], revoked: [] as RevokedDelegation[] }
        : await revokeOnNodeAndRecord(tx, revoker, userId, delegations, context);
      const record = await appendBiometricEvent(tx, release, {
        eventType: 'consent_withdrawn', signatureMethod: WITHDRAWAL_SIGNATURE_METHOD, context,
      });
      return { ok: true, record, revocations: appended, revoked };
    }, TX_OPTIONS);
  } catch (error) {
    if (error instanceof BiometricNodeRevocationError) return NODE_REVOCATION_FAILED;
    throw error;
  }
  if (!outcome.ok) return outcome;

  const reports = outcome.revoked.length === 0
    ? []
    : await notifyRevoked(webhooks, userId, outcome.revoked, delivery, { clear: true });
  // Erase the stored template now, after the withdrawal is committed and with no lock held over the node call.
  // The purge appends `template_purged` and deletes the enrollment's metadata rows; if it fails, the withdrawal
  // stands and the retention sweep erases the template on its next pass.
  const purgeFailed = await purgeBiometricsNow(database, userId, {
    now,
    purgeNodeTemplate: async ({ userId: owner, templateStored, storageHost }) => {
      const paths = [...BIOMETRIC_TEMPLATE_PATHS];
      const result = await purger.purgeTemplates({ userId: owner, space: BIOMETRIC_TEMPLATE_SPACE, paths, templateStored, storageHost });
      const outcome = result === 'deleted' || result === 'absent' ? result : undefined;
      return { deletedPaths: templateStored === false || outcome === 'absent' ? [] : paths, remainingTombstones: 0, outcome };
    },
  }).then(() => false, () => true);
  return {
    ok: true as const,
    purgeFailed,
    record: outcome.record,
    revocations: outcome.revocations,
    revokedDelegationCids: outcome.revoked.map((entry) => entry.delegationCid),
    webhooks: reports,
  };
}

/**
 * Registers (or replaces) the receiver for one of the account's active delegations. The ledger check and the
 * replace run under the account lock, so a concurrent revocation, withdrawal or deletion either sees this
 * receiver (and clears it) or this request sees the delegation is no longer active.
 */
export async function registerBiometricWebhook(
  database: Database,
  userId: string,
  input: { delegationCid: string; url: string },
  deps: BiometricsManagementDeps = {},
): Promise<{ ok: true; webhook: StoredBiometricWebhook } | ManagementFailure> {
  const { now } = resolveBiometricsManagementDeps(deps, database);
  return await database.$transaction(async (tx): Promise<{ ok: true; webhook: StoredBiometricWebhook } | ManagementFailure> => {
    await lockUser(tx, userId);
    const records = await biometricAuditLog(tx, userId);
    const active = deriveActiveBiometricDelegations(records, now()).some(({ view }) => view.delegationCid === input.delegationCid);
    if (!active) return { ok: false, status: 404, error: 'not_found' };
    const store = deps.webhooks ?? prismaBiometricWebhookStore(tx);
    return { ok: true, webhook: await store.register({ userId, delegationCid: input.delegationCid, url: input.url }) };
  }, TX_OPTIONS);
}
