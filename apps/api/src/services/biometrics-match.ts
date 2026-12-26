// The voiceprint match a requester runs under a delegation it was granted through a consent link: it sends a probe
// embedding computed on its side, OpenKey reads the owner's stored template from their `:biometrics` space, and
// answers only whether they match, with no score. The template itself never leaves OpenKey.
import type { PrismaClient } from '@openkey/db';
import { biometricAuditLog } from './biometrics-consent';
import { callingMember, familyConsent, includesMember, ONE_SCOPE, verifiedMembers } from './biometrics-family';
import { hasUsableTemplate } from './biometrics-template-erasure';
import { storedTemplateHost } from './biometrics-storage-host';
import {
  decodeEmbedding,
  VOICEPRINT_MAX_DIM,
  VOICEPRINT_MIN_DIM,
  type ConsentLinkPrincipal,
  type OwnerKey,
} from './biometrics-consent-link';
import { UnavailableError } from './biometrics-consent-link';
import { evaluateUserDelegations } from './biometrics-delegation-verify';
import { pendingEnrollment, recordBiometricTemplateUse } from './biometric-retention-sweeper';
import { recordBiometricUse } from './biometrics-management';
import { biometricsTemplateStoreFromEnv, type BiometricsTemplateStore } from './biometrics-space-writer';

const CID = /^[A-Za-z0-9._:-]{1,128}$/;
const MODEL_TEXT = /^[A-Za-z0-9._:/@+-]{1,128}$/;
/** The least cosine similarity that is a match. Measured for `nemo-titanet-large`: another model needs its own measurement. */
export const DEFAULT_MATCH_THRESHOLD = 0.65;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 10;
const DAY_MS = 86_400_000;
/** Per grant, and per owner for each app, per minute and per day: a yes/no answer per call keeps what any requester learns small. */
const GRANT_DAILY_MAX = 100;
const OWNER_APP_DAILY_MAX = 300;
const PROBE_FIELDS = new Set(['embedding_fp32_b64', 'dim', 'model_id']);

export type MatchFailure = { status: 400 | 403 | 404 | 409 | 422 | 429 | 503; body: { error: string; field?: string } };
export class MatchError extends Error {
  constructor(readonly failure: MatchFailure) {
    super(failure.body.error);
    this.name = 'MatchError';
  }
}
function fail(status: MatchFailure['status'], error: string, field?: string): never {
  throw new MatchError({ status, body: field ? { error, field } : { error } });
}

type MatchDatabase = Pick<PrismaClient, 'biometricConsentRecord' | 'biometricFamilyMember' | 'user' | 'ethereumKey' | 'verification'>;
type GrantRow = Awaited<ReturnType<PrismaClient['biometricConsentRecord']['findFirstOrThrow']>>;

/**
 * The app a grant was made to, for the per-app limits: its OAuth client, else the site origin of a sign-in grant,
 * else the requester account, else the delegate DID.
 */
export function grantAppKey(grant: Pick<GrantRow, 'requesterClientId' | 'requesterOrigin' | 'requesterUserId' | 'requesterDid' | 'familyRequesterId'>): string {
  if (grant.familyRequesterId) return `family:${ONE_SCOPE}`;
  if (grant.requesterClientId) return `client:${grant.requesterClientId}`;
  if (grant.requesterOrigin) return `origin:${grant.requesterOrigin}`;
  if (grant.requesterUserId) return `account:${grant.requesterUserId}`;
  return `did:${grant.requesterDid ?? ''}`;
}

export type BiometricsMatchDeps = {
  now?: () => Date;
  templateStore?: () => BiometricsTemplateStore;
  threshold?: () => number;
  ownerKey?: (userId: string) => Promise<OwnerKey | null>;
  /** Records a successful match as a use of the voiceprint (last used, and the retention sweep's activity clock). */
  recordUse?: (input: { userId: string; releaseId: string | null; at: Date; channelType: string | null }) => Promise<void>;
};

export function matchThreshold(env: Record<string, string | undefined> = process.env): number {
  const value = Number(env.BIOMETRICS_MATCH_THRESHOLD);
  return Number.isFinite(value) && value > -1 && value < 1 && env.BIOMETRICS_MATCH_THRESHOLD?.trim() ? value : DEFAULT_MATCH_THRESHOLD;
}

function cosine(a: Float32Array, b: Float32Array): number {
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    const x = a[i]!;
    const y = b[i]!;
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

/** A speaker embedding is dense: a probe with most components zero (a unit or sparse vector) is not one. */
function embeddingLike(values: Float32Array): boolean {
  let nonZero = 0;
  for (const value of values) {
    if (!Number.isFinite(value)) return false;
    if (value !== 0) nonZero++;
  }
  return nonZero >= Math.ceil(values.length * 0.9);
}

export function createBiometricsMatchService(database: MatchDatabase, deps: BiometricsMatchDeps = {}) {
  const now = deps.now ?? (() => new Date());
  const templateStore = deps.templateStore ?? (() => biometricsTemplateStoreFromEnv());
  const threshold = deps.threshold ?? (() => matchThreshold());
  const ownerKey = deps.ownerKey ?? (async (userId: string) => await database.ethereumKey.findFirst({
    where: { userId, custody: 'PERSONAL', keyType: 'MANAGED', archivedAt: null, isCanonicalTinyCloud: true },
    select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
  }));
  const recordUse = deps.recordUse ?? (async ({ userId, releaseId, at, channelType }) => {
    await recordBiometricUse(database, userId, { at, channelType });
    if (releaseId) await recordBiometricTemplateUse(database, userId, releaseId, at);
  });
  const attempts = new Map<string, number[]>();

  function within(key: string, at: number, windowMs: number, max: number): boolean {
    const recent = (attempts.get(key) ?? []).filter((t) => at - t < DAY_MS);
    attempts.set(key, recent);
    return recent.filter((t) => at - t < windowMs).length < max;
  }

  function rateLimited(cid: string, ownerId: string, appKey: string, at: number, poolLegacy: boolean): boolean {
    if (attempts.size > 10_000) {
      for (const [key, times] of attempts) if (times.every((t) => at - t >= DAY_MS)) attempts.delete(key);
    }
    const grant = `grant:${cid}`;
    const owner = `owner:${ownerId}:${appKey}`;
    const family = poolLegacy ? `owner:${ownerId}:family:${ONE_SCOPE}` : null;
    if (!within(grant, at, RATE_WINDOW_MS, RATE_MAX) || !within(grant, at, DAY_MS, GRANT_DAILY_MAX)
      || !within(owner, at, RATE_WINDOW_MS, RATE_MAX) || !within(owner, at, DAY_MS, OWNER_APP_DAILY_MAX)
      || (family && (!within(family, at, RATE_WINDOW_MS, RATE_MAX) || !within(family, at, DAY_MS, OWNER_APP_DAILY_MAX)))) {
      return true;
    }
    attempts.get(grant)!.push(at);
    attempts.get(owner)!.push(at);
    if (family) attempts.get(family)!.push(at);
    return false;
  }

  /** A probe: `embedding_fp32_b64`, `dim` and `model_id`, and nothing else unless `extra` allows it. */
  function readProbe(body: unknown, extra: ReadonlySet<string>): { b64: unknown; dim: number; modelId: string } {
    if (typeof body !== 'object' || body === null || Array.isArray(body)) fail(400, 'invalid_request');
    const input = body as Record<string, unknown>;
    for (const key of Object.keys(input)) if (!PROBE_FIELDS.has(key) && !extra.has(key)) fail(400, 'invalid_request', key);
    const dim = input.dim;
    if (typeof dim !== 'number' || !Number.isSafeInteger(dim) || dim < VOICEPRINT_MIN_DIM || dim > VOICEPRINT_MAX_DIM) {
      fail(400, 'invalid_request', 'dim');
    }
    if (typeof input.model_id !== 'string' || !MODEL_TEXT.test(input.model_id)) fail(400, 'invalid_request', 'model_id');
    return { b64: input.embedding_fp32_b64, dim, modelId: input.model_id };
  }

  /** Refuses a grant whose requester account (the one that created the consent link) is locked or held. */
  async function requesterAllowed(grant: GrantRow): Promise<void> {
    const id = grant.familyRequesterId ?? grant.requesterUserId;
    if (!id) return;
    const requester = await database.user.findUnique({
      where: { id }, select: { lockedAt: true, reviewerHoldAt: true },
    });
    if (!requester || requester.lockedAt || requester.reviewerHoldAt) fail(403, 'requester_unavailable');
  }

  async function authorizeFamily(grant: GrantRow, principal: ConsentLinkPrincipal) {
    const consent = familyConsent(grant);
    if (!consent || grant.familyRequesterId !== principal.userId || !principal.clientId ||
        !includesMember(consent, callingMember(await verifiedMembers(database), principal.clientId, principal.origin))) {
      fail(404, 'delegation_not_found');
    }
  }

  async function matchUnder(
    grant: GrantRow, probeInput: { b64: unknown; dim: number; modelId: string }, familyPrincipal?: ConsentLinkPrincipal,
  ): Promise<{ match: boolean }> {
    const cid = grant.delegationCid!;
    const { dim } = probeInput;
    await requesterAllowed(grant);
    const at = now();
    // Count coexisting legacy peer grants on verified clients against the same owner budget,
    // without changing which client or account may use one.
    const poolLegacy = !familyPrincipal && !!grant.requesterClientId && grant.purpose === 'voiceprint_peer_match'
      && (await verifiedMembers(database)).some(member => member.clientId === grant.requesterClientId);
    if (rateLimited(cid, grant.userId, grantAppKey(grant), at.getTime(), poolLegacy)) fail(429, 'rate_limited');

    const records = await biometricAuditLog(database, grant.userId);
    if (evaluateUserDelegations(records, new Set([cid]), at).get(cid) !== 'active') fail(403, 'delegation_inactive');
    if (!hasUsableTemplate(records)) fail(409, 'template_not_enrolled');

    const owner = await database.user.findUnique({
      where: { id: grant.userId }, select: { lockedAt: true, reviewerHoldAt: true, tinyCloudManageKeyMode: true },
    });
    if (!owner || owner.lockedAt || owner.reviewerHoldAt) fail(403, 'access_denied');
    if (owner.tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE') fail(403, 'user_exclusive');

    const probe = decodeEmbedding(probeInput.b64, dim);
    if (!probe || !embeddingLike(probe)) {
      probe?.fill(0);
      fail(400, 'invalid_request', 'embedding_fp32_b64');
    }
    let stored: Float32Array | null = null;
    try {
      const key = await ownerKey(grant.userId);
      if (!key) fail(409, 'template_not_enrolled');
      let template;
      try {
        // On the node the ledger says the template was stored on.
        template = await templateStore().readTemplate(key, storedTemplateHost(records) ?? null);
      } catch (error) {
        if (error instanceof UnavailableError) fail(503, error.code);
        console.error('biometric match: template read failed', error instanceof Error ? error.name : 'unknown');
        fail(503, 'template_storage_unavailable');
      }
      if (!template) fail(409, 'template_not_enrolled');
      if (template.model_id !== probeInput.modelId || template.dim !== dim) fail(422, 'model_mismatch');
      stored = decodeEmbedding(template.embedding_fp32_b64, template.dim);
      template.embedding_fp32_b64 = '';
      if (!stored) fail(409, 'template_not_enrolled');
      // The node read is an external round trip. Do not release an answer under consent
      // revoked while it was in flight, or through a client removed during that read.
      if (familyPrincipal) {
        await authorizeFamily(grant, familyPrincipal);
        const latest = await biometricAuditLog(database, grant.userId);
        if (!hasUsableTemplate(latest) || evaluateUserDelegations(latest, new Set([cid]), now()).get(cid) !== 'active') {
          fail(403, 'delegation_inactive');
        }
      }
      // Only the answer: no score, so a requester cannot learn the template from its responses.
      const match = cosine(probe, stored) >= threshold();
      if (match) {
        // A match is a use: it updates "last used" and restarts the inactivity clock. Failing to record it does
        // not change the answer.
        await recordUse({
          userId: grant.userId,
          releaseId: pendingEnrollment(records)?.release.id ?? null,
          at,
          channelType: typeof template.channel_type === 'string' ? template.channel_type : null,
        }).catch(() => console.error('biometric match: use not recorded'));
      }
      return { match };
    } finally {
      probe.fill(0);
      stored?.fill(0);
    }
  }

  return {
    async match(body: unknown, principal: ConsentLinkPrincipal): Promise<{ match: boolean }> {
      const probeInput = readProbe(body, new Set(['delegationCid']));
      const cid = (body as Record<string, unknown>).delegationCid;
      if (typeof cid !== 'string' || !CID.test(cid)) fail(400, 'invalid_request', 'delegationCid');

      // Only the requester the delegation was granted to can use it; anyone else sees no such delegation.
      const grant = await database.biometricConsentRecord.findFirst({
        where: { eventType: 'delegation_granted', delegationCid: cid },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
      if (!grant) fail(404, 'delegation_not_found');
      if (grant.familyRequesterId != null || grant.familyConsent != null) {
        await authorizeFamily(grant, principal);
        return await matchUnder(grant, probeInput, principal);
      }
      if (grant.requesterUserId !== principal.userId || (grant.requesterClientId ?? null) !== principal.clientId) {
        fail(404, 'delegation_not_found');
      }
      return await matchUnder(grant, probeInput);
    },

    /** A match under a grant its holder has already proved (the session-key invocation route). */
    async matchGrant(grant: GrantRow, body: unknown): Promise<{ match: boolean }> {
      if (grant.familyRequesterId != null || grant.familyConsent != null) fail(404, 'delegation_not_found');
      return await matchUnder(grant, readProbe(body, new Set()));
    },
  };
}
