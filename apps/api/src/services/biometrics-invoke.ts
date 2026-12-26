// Biometric operations by the holder of a delegation granted at sign-in (`biometrics-session-grant`). The holder
// proves possession of the session key the delegation names with a TinyCloud invocation: the UCAN JWT the
// TinyCloud SDK's `invoke(session, 'biometrics.voiceprint', 'biometrics/voiceprint/v1', ability, facts)` produces,
// sent as `Authorization`. The invocation is checked here before anything runs:
//   - EdDSA signature by the `did:key` in `iss`, which is the delegate of the delegation in `prf`;
//   - `att` names exactly the owner's voiceprint resource and one ability the delegation grants (the route's own
//     ability for match and enroll);
//   - it expires within five minutes, and its nonce is used once;
//   - its facts bind the HTTP method, path and SHA-256 of the exact body, and name OpenKey's API origin as audience;
//   - the delegation is live in the ledger, the owner's account may be used, and the site is not refused;
//   - enroll stores a first template only, a few attempts a day per delegation.
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { decodeBase58, encodeBase58, getBytes, toBeHex } from 'ethers';
import type { PrismaClient } from '@openkey/db';
import {
  appendBiometricEvent,
  biometricAuditLog,
  deriveBiometricState,
  type BiometricConsentRecordRow,
  type RequestContext,
} from './biometrics-consent';
import {
  BIOMETRICS_VOICEPRINT_SERVICE,
  ConsentLinkError,
  biometricsVoiceprintResource,
  chooseStorageHost,
  ownerDidOf,
  registerStoredTemplateSpace,
  spaceWriterConfigured,
  storeTemplateUnderRelease,
  validateClientTemplate,
  verificationConsentLinkStore,
  type BiometricsSpaceWriter,
  type ConsentLinkFailure,
  type ConsentLinkStore,
  type OwnerKey,
} from './biometrics-consent-link';
import { evaluateUserDelegations } from './biometrics-delegation-verify';
import { hasUsableTemplate, nodeTemplateEraser, type EraseStoredTemplate } from './biometrics-template-erasure';
import { storedTemplateHost } from './biometrics-storage-host';
import { biometricsSpaceWriterFromEnv } from './biometrics-space-writer';
import { createBiometricsMatchService, type BiometricsMatchDeps } from './biometrics-match';
import {
  biometricsInvokeUrl,
  biometricsOriginDenied,
  configuredBiometricsStorageHost,
  didWithoutFragment,
  grantActionsOf,
  type BiometricGrantAction,
  type BiometricsStorageHostReader,
} from './biometrics-session-grant';

export const BIOMETRIC_INVOKE_OPERATIONS = ['match', 'enroll', 'status', 'revoke'] as const;
export type BiometricInvokeOperation = typeof BIOMETRIC_INVOKE_OPERATIONS[number];
export const BIOMETRIC_INVOKE_PATH_PREFIX = '/api/biometrics/invoke/';
/** The longest an invocation may be valid for. */
const MAX_INVOCATION_LIFETIME_S = 300;
const CLOCK_SKEW_S = 30;
const MAX_TOKEN = 16_384;
const CID = /^[A-Za-z0-9._:-]{1,128}$/;
const NONCE = /^[\x21-\x7e]{8,128}$/;
const DID_KEY = /^did:key:z[1-9A-HJ-NP-Za-km-z]{40,60}$/;
const NONCE_IDENTIFIER_PREFIX = 'biometric:invocation-nonce:';
/** Enroll attempts per delegation per day. */
const ENROLL_DAILY_MAX = 5;
const DAY_MS = 86_400_000;
export const INVOCATION_SIGNATURE_METHOD = 'requester_session_key';

export type InvocationFailure = { status: 400 | 401 | 403 | 404 | 409 | 429 | 502 | 503; body: { error: string; field?: string } };

export class InvocationError extends Error {
  constructor(readonly failure: InvocationFailure) {
    super(failure.body.error);
    this.name = 'InvocationError';
  }
}

function fail(status: InvocationFailure['status'], error: string, field?: string): never {
  throw new InvocationError({ status, body: field ? { error, field } : { error } });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function decodeJson(segment: string): unknown {
  try {
    return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

/** The Ed25519 public key a `did:key` names, or null when it names none. */
export function ed25519KeyOfDid(did: string): Uint8Array | null {
  if (!DID_KEY.test(did)) return null;
  try {
    const bytes = getBytes(toBeHex(decodeBase58(did.slice(9)), 34));
    if (bytes[0] !== 0xed || bytes[1] !== 0x01 || `did:key:z${encodeBase58(bytes)}` !== did) return null;
    return bytes.slice(2);
  } catch {
    return null;
  }
}

export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** The ability a verb stands for. */
export function voiceprintAbility(verb: string): string {
  return `${BIOMETRICS_VOICEPRINT_SERVICE}/${verb}`;
}

export type VerifiedInvocation = {
  grant: BiometricConsentRecordRow;
  actions: BiometricGrantAction[];
  live: boolean;
};

type InvokeDatabase = Pick<
  PrismaClient,
  'biometricConsentRecord' | 'biometricFamilyMember' | 'user' | 'ethereumKey' | 'verification' | 'accountSetupRequest' | '$transaction'
>;

export type BiometricsInvokeDeps = {
  now?: () => Date;
  spaceWriter?: BiometricsSpaceWriter;
  store?: ConsentLinkStore;
  ownerKey?: (userId: string) => Promise<OwnerKey | null>;
  match?: BiometricsMatchDeps;
  /** Records a nonce; false when it was already used. Defaults to a `verification` row keyed by the nonce. */
  useNonce?: (key: string, expiresAt: Date) => Promise<boolean>;
  /** Host of TinyCloud's configured node, shown when the template is (or would be) kept there. */
  storageHost?: BiometricsStorageHostReader;
  eraseTemplate?: EraseStoredTemplate;
  /** The audience an invocation names in its facts: the API's public origin. */
  audience?: () => string;
};

export function createBiometricsInvokeService(database: InvokeDatabase, deps: BiometricsInvokeDeps = {}) {
  const now = deps.now ?? (() => new Date());
  const spaceWriter = deps.spaceWriter ?? biometricsSpaceWriterFromEnv();
  const store = deps.store ?? verificationConsentLinkStore(database, now);
  const ownerKey = deps.ownerKey ?? (async (userId: string) => await database.ethereumKey.findFirst({
    where: { userId, custody: 'PERSONAL', keyType: 'MANAGED', archivedAt: null, isCanonicalTinyCloud: true },
    select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
  }));
  const storageHost = deps.storageHost ?? configuredBiometricsStorageHost();
  const eraseTemplate = deps.eraseTemplate ?? nodeTemplateEraser(database);
  const audience = deps.audience ?? (() => new URL(biometricsInvokeUrl()).origin);
  const enrollAttempts = new Map<string, number[]>();
  const matcher = createBiometricsMatchService(database, { now, ownerKey, ...deps.match });
  const useNonce = deps.useNonce ?? (async (key: string, expiresAt: Date) => {
    // The row id is the nonce digest: a second insert of the same nonce fails on the primary key.
    try {
      await database.verification.create({
        data: { id: `bin_${key}`, identifier: NONCE_IDENTIFIER_PREFIX + key, value: '1', expiresAt },
      });
      return true;
    } catch (error) {
      if ((error as { code?: unknown })?.code === 'P2002') return false;
      throw error;
    }
  });

  /**
   * Checks the invocation in `authorization` for `operation` on `path` with exactly `rawBody`. A status read on a
   * delegation that is no longer live comes back with `live: false`; every other operation is refused then.
   */
  async function verify(
    authorization: string | undefined,
    operation: BiometricInvokeOperation,
    path: string,
    rawBody: string,
  ): Promise<VerifiedInvocation> {
    const token = (authorization ?? '').trim().replace(/^Bearer\s+/i, '');
    if (!token || token.length > MAX_TOKEN) fail(401, 'invocation_required');
    const parts = token.split('.');
    if (parts.length !== 3) fail(401, 'invocation_invalid');
    const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
    const header = decodeJson(headerPart);
    const payload = decodeJson(payloadPart);
    if (!isPlainObject(header) || header.alg !== 'EdDSA' || !isPlainObject(payload)) fail(401, 'invocation_invalid');

    // Signature by the issuer's own key.
    if (typeof payload.iss !== 'string') fail(401, 'invocation_invalid');
    const issuer = didWithoutFragment(payload.iss);
    const publicKey = ed25519KeyOfDid(issuer);
    if (!publicKey) fail(401, 'invocation_invalid');
    let signatureOk = false;
    try {
      const keyObject = createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(publicKey).toString('base64url') },
        format: 'jwk',
      });
      signatureOk = verifySignature(null, Buffer.from(`${headerPart}.${payloadPart}`, 'utf8'), keyObject, Buffer.from(signaturePart, 'base64url'));
    } catch {
      signatureOk = false;
    }
    if (!signatureOk) fail(401, 'invocation_signature_invalid');

    // Lifetime: short, and not yet over.
    const at = now();
    const nowS = at.getTime() / 1000;
    const exp = payload.exp;
    if (typeof exp !== 'number' || !Number.isFinite(exp) || exp <= nowS || exp > nowS + MAX_INVOCATION_LIFETIME_S + CLOCK_SKEW_S) {
      fail(401, 'invocation_expired');
    }
    if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || payload.nbf > nowS + CLOCK_SKEW_S)) {
      fail(401, 'invocation_invalid');
    }
    if (payload.iat !== undefined && (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)
      || payload.iat > nowS + CLOCK_SKEW_S || payload.iat >= exp || exp - payload.iat > MAX_INVOCATION_LIFETIME_S + CLOCK_SKEW_S)) {
      fail(401, 'invocation_invalid');
    }
    // The TinyCloud invocation names its own key as `aud`; OpenKey as the audience is a fact (below).
    const expectedAudience = audience();
    if (payload.aud !== undefined && payload.aud !== issuer && payload.aud !== payload.iss && payload.aud !== expectedAudience) {
      fail(401, 'invocation_invalid');
    }
    if (typeof payload.nnc !== 'string' || !NONCE.test(payload.nnc)) fail(401, 'invocation_invalid');

    // The request it was made for.
    const facts = payload.fct;
    const bodySha256 = sha256Hex(rawBody);
    const bound = Array.isArray(facts) && facts.some((fact) => isPlainObject(fact)
      && fact.method === 'POST' && fact.path === path && fact.bodySha256 === bodySha256 && fact.audience === expectedAudience);
    if (!bound) fail(401, 'invocation_not_bound');

    // The delegation it proves from, granted to this issuer.
    const prf = payload.prf;
    if (!Array.isArray(prf) || prf.length !== 1 || typeof prf[0] !== 'string' || !CID.test(prf[0])) fail(401, 'invocation_invalid');
    const cid = prf[0];
    const grant = await database.biometricConsentRecord.findFirst({
      where: { eventType: 'delegation_granted', delegationCid: cid },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    });
    if (!grant || grant.familyRequesterId != null || grant.familyConsent != null ||
        !grant.requesterDid || didWithoutFragment(grant.requesterDid) !== issuer) fail(404, 'delegation_not_found');
    // A refused site may still revoke what it holds.
    if (operation !== 'revoke' && biometricsOriginDenied(grant.requesterOrigin)) fail(403, 'requester_unavailable');
    const actions = grantActionsOf(grant);

    // Exactly one capability: the owner's voiceprint resource, with one ability the delegation grants.
    const key = await ownerKey(grant.userId);
    if (!key) fail(409, 'managed_key_required');
    const att = payload.att;
    if (!isPlainObject(att)) fail(401, 'invocation_invalid');
    const resources = Object.keys(att);
    if (resources.length !== 1 || resources[0] !== biometricsVoiceprintResource(key.address)) fail(403, 'invocation_scope_invalid');
    const abilities = att[resources[0]!];
    if (!isPlainObject(abilities) || Object.keys(abilities).length !== 1) fail(403, 'invocation_scope_invalid');
    const ability = Object.keys(abilities)[0]!;
    const granted = actions.map(voiceprintAbility);
    const wanted = operation === 'match' || operation === 'enroll' ? [voiceprintAbility(operation)] : granted;
    if (!wanted.includes(ability) || !granted.includes(ability)) fail(403, 'invocation_scope_invalid');

    // Once only. Recorded after every check above, so a refused invocation does not use its nonce.
    const nonceKey = sha256Hex(`${issuer}\n${payload.nnc}`);
    if (!(await useNonce(nonceKey, new Date(exp * 1000 + CLOCK_SKEW_S * 1000)))) fail(401, 'invocation_replayed');

    const records = await biometricAuditLog(database, grant.userId);
    const live = evaluateUserDelegations(records, new Set([cid]), at).get(cid) === 'active';
    if (!live && operation !== 'status') fail(403, 'delegation_inactive');

    if (operation !== 'status') {
      const owner = await database.user.findUnique({
        where: { id: grant.userId }, select: { lockedAt: true, reviewerHoldAt: true, tinyCloudManageKeyMode: true },
      });
      if (!owner || owner.lockedAt || owner.reviewerHoldAt) fail(403, 'access_denied');
      if (owner.tinyCloudManageKeyMode === 'USER_CONTROLLED_EXCLUSIVE') fail(403, 'user_exclusive');
    }
    return { grant, actions, live };
  }

  function enrollAllowed(cid: string, at: number): boolean {
    if (enrollAttempts.size > 10_000) {
      for (const [key, times] of enrollAttempts) if (times.every((t) => at - t >= DAY_MS)) enrollAttempts.delete(key);
    }
    const recent = (enrollAttempts.get(cid) ?? []).filter((t) => at - t < DAY_MS);
    if (recent.length >= ENROLL_DAILY_MAX) {
      enrollAttempts.set(cid, recent);
      return false;
    }
    recent.push(at);
    enrollAttempts.set(cid, recent);
    return true;
  }

  async function enroll(verified: VerifiedInvocation, body: unknown, context: RequestContext) {
    const { grant } = verified;
    if (!verified.actions.includes('enroll')) fail(403, 'invocation_scope_invalid');
    if (!isPlainObject(body) || Object.keys(body).length !== 1 || !('template' in body)) fail(400, 'invalid_request', 'body');
    if (!enrollAllowed(grant.delegationCid!, now().getTime())) fail(429, 'rate_limited');
    let template;
    try {
      template = validateClientTemplate((body as Record<string, unknown>).template);
    } catch (error) {
      if (error instanceof ConsentLinkError) rethrow(error);
      throw error;
    } finally {
      const raw = (body as Record<string, unknown>).template;
      if (isPlainObject(raw)) raw.embedding_fp32_b64 = '';
    }
    try {
      const records = await biometricAuditLog(database, grant.userId);
      const release = deriveBiometricState(records, now()).activeRelease;
      if (!release) fail(403, 'biometric_release_required');
      // A site adds a first voiceprint only; replacing one is the owner's own action in OpenKey.
      if (hasUsableTemplate(records)) fail(409, 'template_exists');
      if (!spaceWriterConfigured(spaceWriter)) fail(503, 'template_storage_unavailable');
      const key = await ownerKey(grant.userId);
      if (!key) fail(409, 'managed_key_required');
      const stored = { ...template, consent_record_id: release.id };
      try {
        // The node the owner chose on the grant screen, still one of their storage options.
        const host = await chooseStorageHost(database, spaceWriter, grant.userId, key, grant.storageHost ?? null);
        await storeTemplateUnderRelease(database, spaceWriter, now, {
          userId: grant.userId, release, key, template: stored, context, storageHost: host, eraseTemplate,
          delegationCid: grant.delegationCid, createOnly: true,
        });
        await registerStoredTemplateSpace(database, spaceWriter, grant.userId, key, host);
      } catch (error) {
        if (error instanceof ConsentLinkError) rethrow(error);
        throw error;
      }
      await store.putEnrolled(grant.userId, {
        modelId: template.model_id,
        modelVersion: template.model_version,
        channelType: template.channel_type,
        processingSurface: 'on_device',
        enrolledSpeechSecs: template.enrolled_speech_secs,
        consentRecordId: release.id,
        calibrationVersion: template.calibration_version ?? null,
        enrolledAt: now().toISOString(),
      });
      return { enrolled: true as const };
    } finally {
      template.embedding_fp32_b64 = '';
    }
  }

  async function status(verified: VerifiedInvocation) {
    if (!verified.live) return { enrolled: false, live: false, storageHost: null };
    const { userId } = verified.grant;
    const key = await ownerKey(userId);
    const records = await biometricAuditLog(database, userId);
    // The stored template's node, else the node chosen on the grant screen (null: TinyCloud's configured node).
    const stored = storedTemplateHost(records);
    const ledgerHost = stored === undefined ? verified.grant.storageHost ?? null : stored;
    return {
      enrolled: hasUsableTemplate(records),
      live: true,
      storageHost: ledgerHost ? new URL(ledgerHost).host : key ? await storageHost({ userId, ownerDid: ownerDidOf(key.address) }) : null,
    };
  }

  async function revoke(verified: VerifiedInvocation, context: RequestContext) {
    const { grant } = verified;
    await database.$transaction(async (tx) => {
      await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE', grant.userId);
      const records = await biometricAuditLog(tx, grant.userId);
      if (evaluateUserDelegations(records, new Set([grant.delegationCid!]), now()).get(grant.delegationCid!) !== 'active') return;
      await appendBiometricEvent(tx, grant, {
        eventType: 'delegation_revoked',
        signatureMethod: INVOCATION_SIGNATURE_METHOD,
        context,
        delegationCid: grant.delegationCid,
      });
    });
    return { revoked: true as const };
  }

  return {
    verify,

    /** Verifies the invocation, then runs `operation` with the parsed body. */
    async run(input: {
      operation: BiometricInvokeOperation;
      authorization: string | undefined;
      path: string;
      rawBody: string;
      context: RequestContext;
    }): Promise<Record<string, unknown>> {
      const verified = await verify(input.authorization, input.operation, input.path, input.rawBody);
      let body: unknown;
      try {
        body = JSON.parse(input.rawBody);
      } catch {
        fail(400, 'invalid_request', 'body');
      }
      switch (input.operation) {
        case 'match':
          return await matcher.matchGrant(verified.grant, body);
        case 'enroll':
          return await enroll(verified, body, input.context);
        case 'status':
          if (!isPlainObject(body) || Object.keys(body).length !== 0) fail(400, 'invalid_request', 'body');
          return await status(verified);
        case 'revoke':
          if (!isPlainObject(body) || Object.keys(body).length !== 0) fail(400, 'invalid_request', 'body');
          return await revoke(verified, input.context);
      }
    },
  };
}

function rethrow(error: ConsentLinkError): never {
  const failure: ConsentLinkFailure = error.failure;
  const { error: code, field } = failure.body as { error: string; field?: string };
  throw new InvocationError({ status: failure.status as InvocationFailure['status'], body: field ? { error: code, field } : { error: code } });
}

export type BiometricsInvokeService = ReturnType<typeof createBiometricsInvokeService>;
