import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { compactVerify, importJWK, type JWK, type JWTPayload } from 'jose';
import { verifyAuthenticationResponse, type AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { Prisma, PrismaClient } from '@openkey/db';
import { createWalletFromPrivateKey, generatePrivateKey, getAddressFromPrivateKey, seal, unseal, type TeeClient } from '@openkey/tee';
import type { Hex } from 'viem';
import { canonicalSignatureHash, controllerDidForAddress, OrgKeyRefusal } from './org-keys';
import { canonicalJcs, classifyOrgKeyMessage, ORG_ISSUER_AUTHORIZATION_TYPE, ORG_KEY_ORIGIN } from './org-key-signing';
import { canonicalBytes, createIssuerMethodResolver, decodeObject, exactFields, IssuerDidUnavailable, issuerEd25519Jwk, ISSUER_DID, object, strictJson } from './issuer-jws';
import { createSealingContext, deriveKeyForRecord } from './key-sealing';
import { groupTermsInfo, recordTermsAcceptance, termsRelease, type GroupTermsInfo, type TermsRelease } from './terms';

const INTENT_ISSUER = ISSUER_DID;
const INTENT_AUDIENCE = 'https://api.openkey.so';
const PROOF_ISSUER = 'https://api.openkey.so/api/auth';
const PROOF_AUDIENCE = 'https://witness.credentials.org';
const PURPOSE = 'org-registration/v1';
const REQUEST_PURPOSE = 'org-registration-request/v1';
const REQUEST_TOKEN_TTL_SECONDS = 60;
const WITNESS_INTENTS_URL = 'https://witness.credentials.org/v1/org-registration-intents';
const WITNESS_INTENTS_TIMEOUT_MS = 10_000;
const CHALLENGE_DOMAIN = 'tinycloud:org-key:org-registration:v1';
const WINDOW_MS = 5 * 60 * 1000;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ORG_ID = /^o[a-z2-7]{26}$/;
const RESERVED_HANDLES = new Set([
  'issuer', 'orgs', 'witness', 'control', 'account', 'www', 'api', 'app', 'admin', 'mail', 'email',
  'smtp', 'mx', 'auth', 'login', 'id', 'oauth', 'openkey', 'tinycloud-internal', 'status', 'docs',
  'cdn', 'static', 'assets', 'pages', 'billing', 'pay', 'support', 'help', 'security', 'abuse',
  'postmaster', 'hostmaster', 'webmaster', 'root', 'ns', 'ns1', 'ns2', 'dns', 'test', 'staging', 'dev', 'preview',
]);
const INTENT_FIELDS = ['iss', 'aud', 'registrationId', 'orgId', 'nonce', 'handle', 'displayName', 'purpose', 'iat', 'exp'];
const INTENT_RESPONSE_FIELDS = ['registrationId', 'orgId', 'nonce', 'handle', 'displayName', 'expiresAt', 'intentJws'];
const REQUEST_FIELDS = ['registrationId', 'orgId', 'nonce', 'handle', 'orgName', 'challengeNonce', 'assertion', 'acceptedTermsVersion'];

export interface OrgRegistrationIntent {
  iss: string;
  aud: string;
  registrationId: string;
  orgId: string;
  nonce: string;
  handle: string;
  displayName: string;
  purpose: string;
  iat: number;
  exp: number;
}

export interface OrgRegistrationIntentPublic {
  registrationId: string;
  orgId: string;
  nonce: string;
  handle: string;
  displayName: string;
  expiresAt: string;
}

export interface OrgRegistrationRequestClaims extends JWTPayload {
  iss: string;
  aud: string;
  sub: string;
  purpose: string;
  handle: string;
  displayName: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface OrgRegistrationProof extends JWTPayload {
  iss: string;
  aud: string;
  sub: string;
  registrationId: string;
  orgId: string;
  nonce: string;
  handle: string;
  displayName: string;
  keyId: string;
  controllerDid: string;
  ownerAccountDid?: string;
  purpose: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface OrgRegistrationActor {
  userId: string;
  sessionId: string;
  origin: string | undefined;
  rpID: string;
  expectedOrigin: string;
}

export type OrgRegistrationFetch = (url: string, init?: RequestInit) => Promise<Response>;
export type OrgRegistrationSigner = (claims: OrgRegistrationProof | OrgRegistrationRequestClaims) => Promise<string>;
export interface OrgRegistrationDependencies {
  fetch?: OrgRegistrationFetch;
  signProof: OrgRegistrationSigner;
  termsRelease?: () => TermsRelease | null;
}

interface RegistrationRequest {
  registrationId: string;
  orgId: string;
  nonce: string;
  handle: string;
  orgName: string;
  challengeNonce?: string;
  assertion?: AuthenticationResponseJSON;
  acceptedTermsVersion?: unknown;
}
interface RegistrationKey {
  keyId: string;
  grantId: string;
  address: string;
  label: string | null;
  controllerDid: string;
}
export type OrgRegistrationResponse =
  | { status: 200; body: { registrationChallenge: { challengeNonce: string; challenge: string; expiresAt: string; allowCredentials: { id: string; type: 'public-key' }[] }; terms: GroupTermsInfo | null } }
  | { status: 409; body: { error: string; code: 'terms_version_mismatch'; version: string } }
  | { status: 200 | 201; body: { key: RegistrationKey; registrationProof: string } };

function refuse(status: 400 | 403 | 409 | 410 | 429 | 503, code: string, message: string): never {
  throw new OrgKeyRefusal(status, code, message);
}
function digest(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}
function validHandleShape(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(value)
    && !value.startsWith('xn--') && value.slice(2, 4) !== '--';
}
function isReservedHandle(handle: string): boolean {
  return RESERVED_HANDLES.has(handle) || ORG_ID.test(handle);
}
function validHandle(value: unknown): value is string {
  return validHandleShape(value) && !isReservedHandle(value);
}
function validDisplayName(value: unknown): value is string {
  return typeof value === 'string' && Buffer.byteLength(value, 'utf8') >= 1 && Buffer.byteLength(value, 'utf8') <= 256
    && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(value);
}
function assertSignedJwtHeader(token: string): void {
  const header = decodeObject(token.split('.')[0] ?? '');
  if (!exactFields(header, ['alg', 'kid']) || header.alg !== 'EdDSA' || typeof header.kid !== 'string' || !header.kid) {
    throw new Error('Unsupported issuer signing key');
  }
}
function requireOrigin(actor: OrgRegistrationActor): void {
  if (!actor.expectedOrigin || !actor.rpID || actor.origin !== actor.expectedOrigin) {
    refuse(403, 'registration_origin_invalid', 'Registration consent requires the OpenKey passkey origin');
  }
}
async function requireSession(database: Prisma.TransactionClient, actor: OrgRegistrationActor): Promise<void> {
  const session = await database.session.findFirst({
    where: { id: actor.sessionId, userId: actor.userId, expiresAt: { gt: new Date() } },
    select: { id: true },
  });
  if (!session) refuse(403, 'registration_session_invalid', 'Registration consent requires the same active session');
}
function readRequest(raw: string): RegistrationRequest {
  try {
    const body = strictJson(raw);
    if (Object.keys(body).some((key) => !REQUEST_FIELDS.includes(key))) throw new Error('Unexpected registration field');
    for (const key of ['registrationId', 'orgId', 'nonce', 'handle', 'orgName']) {
      if (typeof body[key] !== 'string' || body[key].length === 0) throw new Error('Missing registration field');
    }
    if (!UUID_V4.test(body.registrationId as string)) throw new Error('Malformed registration id');
    if ('challengeNonce' in body && !canonicalBytes(body.challengeNonce, 32)) throw new Error('Malformed challenge nonce');
    if ('assertion' in body && !object(body.assertion)) throw new Error('Malformed assertion');
    if (('challengeNonce' in body) !== ('assertion' in body)) throw new Error('Incomplete consent');
    if ('acceptedTermsVersion' in body && (typeof body.acceptedTermsVersion !== 'string' || !body.acceptedTermsVersion.trim())) {
      throw new Error('Malformed acceptedTermsVersion');
    }
    return body as unknown as RegistrationRequest;
  } catch {
    return refuse(400, 'registration_invalid', 'Exact registration fields are required');
  }
}
function readIntent(value: Record<string, unknown>): OrgRegistrationIntent {
  if (!exactFields(value, INTENT_FIELDS)
    || value.iss !== INTENT_ISSUER || value.aud !== INTENT_AUDIENCE || value.purpose !== PURPOSE
    || typeof value.registrationId !== 'string' || !UUID_V4.test(value.registrationId)
    || typeof value.orgId !== 'string' || !ORG_ID.test(value.orgId)
    || !canonicalBytes(value.nonce, 32) || !validHandle(value.handle) || !validDisplayName(value.displayName)
    || !Number.isSafeInteger(value.iat) || !Number.isSafeInteger(value.exp)
    || Number(value.iat) < 0 || Number(value.exp) !== Number(value.iat) + 600) {
    return refuse(400, 'registration_intent_invalid', 'Registration intent claims are invalid');
  }
  return value as unknown as OrgRegistrationIntent;
}

/** Only the pinned issuer DID can supply keys; kid never selects an outbound URL. */
export function createOrgRegistrationIntentVerifier(fetcher: OrgRegistrationFetch = fetch) {
  const resolveMethod = createIssuerMethodResolver(fetcher);
  return async (intentJws: string): Promise<OrgRegistrationIntent> => {
    let header: Record<string, unknown>;
    let claims: OrgRegistrationIntent;
    try {
      const segments = intentJws.split('.');
      if (segments.length !== 3 || !canonicalBytes(segments[2], 64)) throw new Error('Malformed compact JWS');
      header = decodeObject(segments[0]!);
      if (!exactFields(header, ['alg', 'kid', 'typ']) || header.alg !== 'EdDSA' || header.typ !== 'org-registration-intent+jwt'
        || typeof header.kid !== 'string' || !header.kid.startsWith(`${INTENT_ISSUER}#`)) throw new Error('Invalid intent header');
      claims = readIntent(decodeObject(segments[1]!));
    } catch (error) {
      if (error instanceof OrgKeyRefusal) throw error;
      return refuse(400, 'registration_intent_invalid', 'Registration intent is malformed');
    }
    let method: Record<string, unknown> | undefined;
    try {
      method = await resolveMethod(header.kid as string);
    } catch (error) {
      if (error instanceof IssuerDidUnavailable) return refuse(503, 'registration_issuer_unavailable', 'Registration issuer verification is unavailable');
      throw error;
    }
    const issuerKey = issuerEd25519Jwk(method);
    if ('refusal' in issuerKey) {
      return issuerKey.refusal === 'not_asserted'
        ? refuse(403, 'registration_intent_signature_invalid', 'Registration intent signing key is not asserted by its issuer')
        : refuse(403, 'registration_intent_signature_invalid', 'Registration intent verification key is invalid');
    }
    const jwk = issuerKey.jwk;
    try {
      const key = await importJWK(jwk as JWK, 'EdDSA');
      await compactVerify(intentJws, key, { algorithms: ['EdDSA'] });
    } catch {
      return refuse(403, 'registration_intent_signature_invalid', 'Registration intent signature did not verify');
    }
    // Time expiry is deliberately handled after durable-binding lookup, not by JWT verification.
    return claims;
  };
}

/** Creates a signed witness registration intent for the authenticated actor and keeps intentJws server-side. */
export function createOrgRegistrationIntentHandler(prisma: PrismaClient, dependencies: OrgRegistrationDependencies) {
  const verifyIntent = createOrgRegistrationIntentVerifier(dependencies.fetch);
  const fetcher = dependencies.fetch ?? fetch;
  return async (raw: string, actor: OrgRegistrationActor): Promise<{ status: 201; body: OrgRegistrationIntentPublic }> => {
    requireOrigin(actor);
    let body: Record<string, unknown>;
    try {
      body = strictJson(raw);
    } catch {
      return refuse(400, 'registration_invalid', 'Check the handle and display name and try again.');
    }
    if (!exactFields(body, ['handle', 'displayName'])
      || typeof body.handle !== 'string' || typeof body.displayName !== 'string') {
      return refuse(400, 'registration_invalid', 'Check the handle and display name and try again.');
    }
    const { handle, displayName } = body;
    if (!validHandleShape(handle) || !validDisplayName(displayName)) {
      return refuse(400, 'registration_invalid', 'Check the handle and display name and try again.');
    }
    if (isReservedHandle(handle)) {
      return refuse(400, 'handle_reserved', "That handle isn't available. Choose a different one.");
    }
    await requireSession(prisma, actor);
    await prisma.orgRegistrationIntentRecord.deleteMany({ where: { expiresAt: { lte: new Date() } } });

    const iat = Math.floor(Date.now() / 1000);
    const requestClaims: OrgRegistrationRequestClaims = {
      iss: PROOF_ISSUER,
      aud: PROOF_AUDIENCE,
      sub: actor.userId,
      purpose: REQUEST_PURPOSE,
      handle,
      displayName,
      jti: randomUUID(),
      iat,
      exp: iat + REQUEST_TOKEN_TTL_SECONDS,
    };
    let requestJws: string;
    try {
      requestJws = await dependencies.signProof(requestClaims);
      assertSignedJwtHeader(requestJws);
    } catch {
      return refuse(503, 'registration_signer_unavailable', 'Registration signing is unavailable right now.');
    }

    let response: Response;
    try {
      response = await fetcher(WITNESS_INTENTS_URL, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${requestJws}`,
        },
        body: '{}',
        redirect: 'manual',
        signal: AbortSignal.timeout(WITNESS_INTENTS_TIMEOUT_MS),
      });
    } catch {
      return refuse(503, 'registration_witness_unavailable', "OpenKey couldn't reach credentials.org right now. Try again in a moment.");
    }
    if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
      return refuse(503, 'registration_witness_unavailable', "OpenKey couldn't reach credentials.org right now. Try again in a moment.");
    }
    if (response.status === 409) {
      return refuse(409, 'handle_taken', 'That handle is already taken. Choose a different one.');
    }
    if (response.status === 429) {
      return refuse(429, 'registration_rate_limited', 'Organization registration is busy right now. Wait a moment and try again.');
    }
    if (response.status === 400) {
      return refuse(400, 'registration_invalid', 'Check the handle and display name and try again.');
    }
    if (response.status !== 201) {
      return refuse(503, 'registration_witness_unavailable', "OpenKey couldn't reach credentials.org right now. Try again in a moment.");
    }

    let witnessBody: Record<string, unknown>;
    let intent: OrgRegistrationIntent;
    let intentJws: string;
    try {
      witnessBody = strictJson(await response.text());
      if (!exactFields(witnessBody, INTENT_RESPONSE_FIELDS) || typeof witnessBody.intentJws !== 'string') {
        throw new Error('Malformed witness intent response');
      }
      intentJws = witnessBody.intentJws;
      intent = await verifyIntent(intentJws);
      const parsedExpiry = typeof witnessBody.expiresAt === 'string' ? Date.parse(witnessBody.expiresAt) : Number.NaN;
      if (witnessBody.registrationId !== intent.registrationId
        || witnessBody.orgId !== intent.orgId
        || witnessBody.nonce !== intent.nonce
        || witnessBody.handle !== intent.handle
        || witnessBody.displayName !== intent.displayName
        || intent.handle !== handle
        || intent.displayName !== displayName
        || !Number.isFinite(parsedExpiry)
        || parsedExpiry !== intent.exp * 1000
        || intent.exp <= Math.floor(Date.now() / 1000)) {
        throw new Error('Witness intent tuple mismatch');
      }
    } catch {
      return refuse(503, 'registration_witness_unavailable', "OpenKey couldn't reach credentials.org right now. Try again in a moment.");
    }

    const expiresAt = new Date(intent.exp * 1000);
    await prisma.orgRegistrationIntentRecord.create({
      data: {
        registrationId: intent.registrationId,
        userId: actor.userId,
        orgId: intent.orgId,
        nonce: intent.nonce,
        handle: intent.handle,
        displayName: intent.displayName,
        intentJws,
        expiresAt,
      },
    });
    return {
      status: 201,
      body: {
        registrationId: intent.registrationId,
        orgId: intent.orgId,
        nonce: intent.nonce,
        handle: intent.handle,
        displayName: intent.displayName,
        expiresAt: expiresAt.toISOString(),
      },
    };
  };
}

export function orgRegistrationChallenge(input: OrgRegistrationIntent, intentDigest: string, userId: string, challengeNonce: string): string {
  const hash = createHash('sha256');
  for (const part of [CHALLENGE_DOMAIN, input.registrationId, input.orgId, input.nonce, input.handle, input.displayName, intentDigest, userId, challengeNonce]) {
    const bytes = Buffer.from(part, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    hash.update(length).update(bytes);
  }
  return hash.digest('base64url');
}

export function createOrgRegistrationHandler(prisma: PrismaClient, tee: TeeClient, dependencies: OrgRegistrationDependencies) {
  const verifyIntent = createOrgRegistrationIntentVerifier(dependencies.fetch);
  function sameBinding(
    binding: { ownerSubject: string; intentDigest: string; orgId: string; nonce: string; handle: string; displayName: string },
    tuple: { orgId: string; nonce: string; handle: string; displayName: string },
    intentDigest: string,
    userId: string,
  ): void {
    if (binding.ownerSubject !== userId || binding.intentDigest !== intentDigest || binding.orgId !== tuple.orgId
      || binding.nonce !== tuple.nonce || binding.handle !== tuple.handle || binding.displayName !== tuple.displayName) {
      refuse(409, 'registration_conflict', 'Registration intent is already bound to another account or tuple');
    }
  }
  async function storedResponse(
    database: Prisma.TransactionClient,
    tuple: { registrationId: string; orgId: string; nonce: string; handle: string; displayName: string },
    intentDigest: string | null,
    userId: string,
  ): Promise<OrgRegistrationResponse | undefined> {
    const binding = await database.orgKeyRegistration.findUnique({ where: { registrationId: tuple.registrationId }, include: { key: true } });
    if (!binding) return undefined;
    sameBinding(binding, tuple, intentDigest ?? binding.intentDigest, userId);
    return {
      status: 200,
      body: {
        key: { keyId: binding.keyId, grantId: binding.grantId, address: binding.key.address, label: binding.key.label, controllerDid: binding.controllerDid },
        registrationProof: binding.proof,
      },
    };
  }
  return async (raw: string, actor: OrgRegistrationActor): Promise<OrgRegistrationResponse> => {
    const request = readRequest(raw);
    requireOrigin(actor);
    const requestTuple = {
      registrationId: request.registrationId,
      orgId: request.orgId,
      nonce: request.nonce,
      handle: request.handle,
      displayName: request.orgName,
    };
    const record = await prisma.orgRegistrationIntentRecord.findUnique({ where: { registrationId: request.registrationId } });
    const existing = await storedResponse(prisma, requestTuple, record ? digest(record.intentJws) : null, actor.userId);
    if (existing) return existing;
    if (!record) return refuse(410, 'registration_intent_expired', 'Registration intent has expired');
    if (record.userId !== actor.userId) {
      return refuse(403, 'registration_owner_mismatch', 'This registration belongs to a different OpenKey account.');
    }
    if (record.orgId !== request.orgId || record.nonce !== request.nonce
      || record.handle !== request.handle || record.displayName !== request.orgName) {
      return refuse(400, 'registration_tuple_mismatch', 'Registration fields do not match the signed intent');
    }
    const intent = await verifyIntent(record.intentJws);
    if (request.registrationId !== intent.registrationId || request.orgId !== intent.orgId || request.nonce !== intent.nonce
      || request.handle !== intent.handle || request.orgName !== intent.displayName) {
      return refuse(400, 'registration_tuple_mismatch', 'Registration fields do not match the signed intent');
    }
    const intentDigest = digest(record.intentJws);
    const now = Math.floor(Date.now() / 1000);
    if (intent.iat > now) return refuse(400, 'registration_intent_future', 'Registration intent was issued in the future');
    if (intent.exp <= now || record.expiresAt.getTime() <= Date.now()) {
      return refuse(410, 'registration_intent_expired', 'Registration intent has expired');
    }
    await requireSession(prisma, actor);
    const activeTerms = (dependencies.termsRelease ?? termsRelease)();
    if (!request.challengeNonce || !request.assertion) {
      const passkeys = await prisma.passkey.findMany({ where: { userId: actor.userId }, select: { credentialID: true } });
      if (!passkeys.length) return refuse(403, 'registration_passkey_required', 'A registered passkey is required for org registration');
      await prisma.orgKeyRegistrationChallenge.deleteMany({ where: { expiresAt: { lte: new Date() } } });
      const challengeNonce = randomBytes(32).toString('base64url');
      const expiresAt = new Date(Math.min(Date.now() + WINDOW_MS, intent.exp * 1000));
      await prisma.orgKeyRegistrationChallenge.create({ data: {
        challengeNonce, registrationId: intent.registrationId, ownerSubject: actor.userId, sessionId: actor.sessionId,
        intentDigest, orgId: intent.orgId, nonce: intent.nonce, handle: intent.handle, displayName: intent.displayName, expiresAt,
      } });
      return { status: 200, body: { registrationChallenge: {
        challengeNonce, challenge: orgRegistrationChallenge(intent, intentDigest, actor.userId, challengeNonce), expiresAt: expiresAt.toISOString(),
        allowCredentials: passkeys.map((passkey) => ({ id: passkey.credentialID, type: 'public-key' })),
      }, terms: groupTermsInfo(activeTerms) } };
    }
    if (
      activeTerms
      && (typeof request.acceptedTermsVersion !== 'string' || request.acceptedTermsVersion !== activeTerms.version)
    ) {
      return {
        status: 409,
        body: {
          error: 'Terms updated. Refresh and review the current terms before continuing.',
          code: 'terms_version_mismatch',
          version: activeTerms.version,
        },
      };
    }
    const challenge = await prisma.orgKeyRegistrationChallenge.findUnique({ where: { challengeNonce: request.challengeNonce } });
    if (!challenge || challenge.registrationId !== intent.registrationId || challenge.ownerSubject !== actor.userId
      || challenge.sessionId !== actor.sessionId || challenge.intentDigest !== intentDigest || challenge.orgId !== intent.orgId
      || challenge.nonce !== intent.nonce || challenge.handle !== intent.handle || challenge.displayName !== intent.displayName
      || challenge.consumedAt || challenge.expiresAt.getTime() <= Date.now()) {
      return refuse(403, 'registration_challenge_invalid', 'Registration challenge does not match this account, session and intent');
    }
    const assertion = request.assertion;
    if (typeof assertion.id !== 'string' || typeof assertion.response?.signature !== 'string') {
      return refuse(403, 'registration_passkey_invalid', 'Registration passkey assertion is malformed');
    }
    const passkey = await prisma.passkey.findFirst({ where: { userId: actor.userId, credentialID: assertion.id } });
    if (!passkey) return refuse(403, 'registration_passkey_invalid', 'Registration requires a passkey belonging to this account');
    let newCounter: number;
    let assertionHash: string;
    try {
      const verification = await verifyAuthenticationResponse({
        response: assertion,
        expectedChallenge: orgRegistrationChallenge(intent, intentDigest, actor.userId, request.challengeNonce),
        expectedOrigin: actor.expectedOrigin, expectedRPID: actor.rpID, requireUserVerification: true,
        credential: { id: passkey.credentialID, publicKey: Buffer.from(passkey.publicKey, 'base64'), counter: passkey.counter },
      });
      if (!verification.verified) throw new Error('Passkey did not verify');
      newCounter = verification.authenticationInfo.newCounter;
      assertionHash = canonicalSignatureHash(assertion.response.signature);
    } catch {
      return refuse(403, 'registration_passkey_invalid', 'Registration passkey assertion did not verify');
    }
    if (record.userId !== actor.userId) {
      return refuse(403, 'registration_owner_mismatch', 'This registration belongs to a different OpenKey account.');
    }
    // Resolve the owner's primary managed personal Ethereum key so credentials.org binds group ownership to their account DID.
    const existingPersonalKey = await prisma.ethereumKey.findFirst({
      where: { userId: actor.userId, custody: 'PERSONAL', keyType: 'MANAGED', archivedAt: null },
      orderBy: [{ isCanonicalTinyCloud: 'desc' }, { createdAt: 'asc' }],
      select: { address: true },
    });
    const ownerAccountDid = existingPersonalKey ? controllerDidForAddress(existingPersonalKey.address) : undefined;

    // Preparing key material has no durable registration side effects. Only the transaction publishes it.
    const privateKey = generatePrivateKey();
    const address = getAddressFromPrivateKey(privateKey);
    const controllerDid = controllerDidForAddress(address);
    const sealingContext = createSealingContext();
    const sealingKey = await deriveKeyForRecord(tee, { userId: null, sealingContext });
    let sealedBlob: string;
    try { sealedBlob = await seal(privateKey, sealingKey); } finally { sealingKey.fill(0); }
    const jti = randomUUID();
    const keyId = randomUUID();
    const iat = Math.floor(Date.now() / 1000);
    const exp = Math.min(intent.exp, iat + WINDOW_MS / 1000);
    if (exp <= iat) return refuse(410, 'registration_intent_expired', 'Registration intent has expired');
    const claims: OrgRegistrationProof = {
      iss: PROOF_ISSUER, aud: PROOF_AUDIENCE, sub: actor.userId, registrationId: intent.registrationId,
      orgId: intent.orgId, nonce: intent.nonce, handle: intent.handle, displayName: intent.displayName,
      keyId, controllerDid, ...(ownerAccountDid ? { ownerAccountDid } : {}), purpose: PURPOSE, jti, iat, exp,
    };
    // The candidate proof remains private unless this request's transaction commits.
    let proof: string;
    try {
      proof = await dependencies.signProof(claims);
      assertSignedJwtHeader(proof);
    } catch {
      return refuse(503, 'registration_signer_unavailable', 'Registration proof signing is unavailable');
    }
    try {
      return await prisma.$transaction(async (tx): Promise<OrgRegistrationResponse> => {
        const winner = await storedResponse(tx, intent, intentDigest, actor.userId);
        if (winner) return winner;
        if (intent.exp <= Math.floor(Date.now() / 1000)) return refuse(410, 'registration_intent_expired', 'Registration intent has expired');
        await requireSession(tx, actor);
        const consumed = await tx.orgKeyRegistrationChallenge.updateMany({
          where: { challengeNonce: request.challengeNonce, ownerSubject: actor.userId, sessionId: actor.sessionId, consumedAt: null, expiresAt: { gt: new Date() } },
          data: { consumedAt: new Date(), assertionHash },
        });
        if (consumed.count !== 1) {
          const completed = await storedResponse(tx, intent, intentDigest, actor.userId);
          if (completed) return completed;
          return refuse(403, 'registration_challenge_used', 'Registration challenge is expired or already used');
        }
        const key = await tx.ethereumKey.create({ data: {
          id: keyId, custody: 'ORG', userId: null, keyType: 'MANAGED', address, publicKey: address, sealedBlob, sealingContext,
          isCanonicalTinyCloud: false, label: intent.displayName,
        }, select: { id: true, address: true, label: true } });
        await tx.orgKey.create({
          data: {
            keyId: key.id,
            orgId: intent.orgId,
            orgName: intent.displayName,
            controllerDid,
            handle: intent.handle,
            tier: 'free',
          },
        });
        const acceptedAt = new Date();
        const termsFields = activeTerms
          ? { termsVersion: activeTerms.version, termsTextSha256: activeTerms.textSha256, termsAcceptedAt: acceptedAt }
          : {};
        const grant = await tx.keyGrant.create({ data: {
          keyId: key.id, role: 'OWNER', granteeUserId: actor.userId, invitedByUserId: actor.userId, acceptedAt,
          ...termsFields,
        } });
        const owner = await tx.keyGrant.findFirst({ where: { id: grant.id, keyId: key.id, role: 'OWNER', granteeUserId: actor.userId, revokedAt: null, acceptedAt: { not: null } }, select: { id: true } });
        if (!owner) return refuse(403, 'registration_owner_required', 'An active OWNER grant is required for registration');
        const counter = await tx.passkey.updateMany({ where: { id: passkey.id, userId: actor.userId, counter: passkey.counter }, data: { counter: newCounter } });
        if (counter.count !== 1) return refuse(403, 'registration_passkey_changed', 'Registration passkey state changed');
        await tx.orgKeyRegistration.create({ data: {
          registrationId: intent.registrationId, ownerSubject: actor.userId, intentDigest,
          orgId: intent.orgId, nonce: intent.nonce, handle: intent.handle, displayName: intent.displayName,
          keyId: key.id, grantId: owner.id, controllerDid, jti, proof,
          ...termsFields,
        } });
        if (activeTerms) {
          await recordTermsAcceptance(tx, actor.userId, activeTerms, 'org-registration');
        }
        return { status: 201, body: { key: { keyId: key.id, grantId: owner.id, address: key.address, label: key.label, controllerDid }, registrationProof: proof } };
      });
    } catch (error) {
      const uniqueRace = (error as { code?: string }).code === 'P2002';
      const counterRace = error instanceof OrgKeyRefusal && error.code === 'registration_passkey_changed';
      if (uniqueRace || counterRace) {
        // Reload only after rollback: an overlapping approval may commit before this counter update.
        const winner = await storedResponse(prisma, intent, intentDigest, actor.userId);
        if (winner) return winner;
        if (uniqueRace) return refuse(403, 'registration_assertion_used', 'Registration assertion was already used');
      }
      throw error;
    }
  };
}

export interface OrgRegistrationCompletion {
  registrationId: string;
  orgId: string;
  handle: string;
  displayName: string;
  controllerDid: string;
  issuerDid: string;
  tier: 'free';
}

/** The proof remains server-side; only the confirmed OC tuple may reach the browser. */
export async function completeOrgRegistration(
  prisma: PrismaClient,
  keyId: string,
  actorUserId: string,
  fetcher: OrgRegistrationFetch = fetch,
): Promise<OrgRegistrationCompletion> {
  const binding = await prisma.orgKeyRegistration.findUnique({ where: { keyId } });
  if (!binding || !UUID_V4.test(binding.registrationId)) {
    return refuse(503, 'registration_completion_unavailable', 'Registration completion is unavailable; retry in OpenKey');
  }
  const intentRecord = await prisma.orgRegistrationIntentRecord.findUnique({
    where: { registrationId: binding.registrationId },
    select: { userId: true },
  });
  if (binding.ownerSubject !== actorUserId || (intentRecord && intentRecord.userId !== actorUserId)) {
    return refuse(403, 'registration_owner_mismatch', 'This registration belongs to a different OpenKey account.');
  }
  const expected: OrgRegistrationCompletion = {
    registrationId: binding.registrationId, orgId: binding.orgId, handle: binding.handle, displayName: binding.displayName,
    controllerDid: binding.controllerDid, issuerDid: `did:web:${binding.orgId}.orgs.credentials.org`, tier: 'free',
  };
  try {
    const response = await fetcher(`https://witness.credentials.org/v1/org-registration-intents/${binding.registrationId}/complete`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ownerProof: binding.proof }),
      redirect: 'error', signal: AbortSignal.timeout(WITNESS_INTENTS_TIMEOUT_MS),
    });
    if (response.status === 409 || response.status === 410) {
      return refuse(response.status, 'registration_completion_terminal', 'This registration cannot complete; start a new registration at credentials.org');
    }
    if (response.status !== 200 && response.status !== 201) throw new Error('Completion was not confirmed');
    const result = strictJson(await response.text());
    if (!exactFields(result, Object.keys(expected)) || Object.entries(expected).some(([field, value]) => result[field] !== value)) {
      throw new Error('Completion tuple did not match');
    }
    return expected;
  } catch (error) {
    if (error instanceof OrgKeyRefusal) throw error;
    return refuse(503, 'registration_completion_unavailable', 'Registration completion is temporarily unavailable; retry in OpenKey');
  }
}

export async function bootstrapOrgIssuerKey(
  prisma: PrismaClient,
  tee: TeeClient,
  binding: { keyId: string; orgId: string; handle: string; displayName: string; controllerDid: string; proof: string },
  fetcher: OrgRegistrationFetch = fetch,
): Promise<boolean> {
  if (!ORG_ID.test(binding.orgId)) {
    console.warn('[org-registration] invalid orgId for bootstrap');
    return false;
  }
  const expectedIssuerDid = `did:web:${binding.orgId}.orgs.credentials.org`;
  const expectedKid = `${expectedIssuerDid}#issuing-1`;
  try {
    const challengeRes = await fetcher(`https://witness.credentials.org/v1/org-issuers/${binding.orgId}/bootstrap-challenge`, {
      method: 'POST',
      headers: { authorization: `Bearer ${binding.proof}` },
      redirect: 'error',
      signal: AbortSignal.timeout(WITNESS_INTENTS_TIMEOUT_MS),
    });
    if (!challengeRes.ok) {
      console.warn('[org-registration] bootstrap-challenge failed', { orgId: binding.orgId, status: challengeRes.status });
      return false;
    }
    const challenge = strictJson(await challengeRes.text());
    if (challenge.alreadyAuthorized === true) {
      return challenge.orgId === undefined || challenge.orgId === binding.orgId;
    }
    if (
      challenge.orgId !== binding.orgId
      || challenge.slug !== binding.handle
      || challenge.controller !== binding.controllerDid
      || challenge.issuerDid !== expectedIssuerDid
      || challenge.kid !== expectedKid
      || challenge.seq !== 1
      || challenge.audience !== ORG_KEY_ORIGIN
      || typeof challenge.message !== 'string'
      || typeof challenge.canonicalStatement !== 'string'
    ) {
      console.warn('[org-registration] bootstrap-challenge tuple mismatch', { orgId: binding.orgId });
      return false;
    }
    const parsedStatement = strictJson(challenge.canonicalStatement);
    if (
      parsedStatement.type !== ORG_ISSUER_AUTHORIZATION_TYPE
      || parsedStatement.action !== 'authorize'
      || parsedStatement.alg !== 'EdDSA'
      || parsedStatement.orgId !== binding.orgId
      || parsedStatement.slug !== binding.handle
      || parsedStatement.controller !== binding.controllerDid
      || parsedStatement.issuerDid !== expectedIssuerDid
      || parsedStatement.kid !== expectedKid
      || parsedStatement.seq !== 1
      || parsedStatement.audience !== ORG_KEY_ORIGIN
      || challenge.canonicalStatement !== canonicalJcs(parsedStatement)
    ) {
      console.warn('[org-registration] bootstrap canonicalStatement tuple mismatch', { orgId: binding.orgId });
      return false;
    }
    const expectedDigest = createHash('sha256')
      .update(`${ORG_ISSUER_AUTHORIZATION_TYPE}\0`, 'utf8')
      .update(challenge.canonicalStatement, 'utf8')
      .digest('base64url');
    if (!challenge.message.endsWith(`Statement: ${ORG_ISSUER_AUTHORIZATION_TYPE} ${expectedDigest}`)) {
      console.warn('[org-registration] bootstrap statement digest mismatch', { orgId: binding.orgId });
      return false;
    }

    const orgKey = await prisma.ethereumKey.findFirst({
      where: { id: binding.keyId, custody: 'ORG', userId: null, archivedAt: null },
      select: { address: true, sealedBlob: true, sealingContext: true },
    });
    if (!orgKey || !orgKey.sealedBlob || !orgKey.sealingContext) {
      console.warn('[org-registration] org key unavailable for bootstrap', { orgId: binding.orgId });
      return false;
    }
    const classification = classifyOrgKeyMessage(challenge.message, {
      orgKey: {
        keyId: binding.keyId,
        address: orgKey.address,
        orgId: binding.orgId,
        orgName: binding.displayName,
        controllerDid: binding.controllerDid,
        handle: binding.handle,
        tier: 'free',
      },
      origin: ORG_KEY_ORIGIN,
    });
    if (
      !classification.ok
      || classification.kind !== 'issuer_authorization'
      || classification.consent.action !== 'authorize'
      || classification.consent.kid !== expectedKid
      || classification.consent.seq !== 1
    ) {
      console.warn('[org-registration] bootstrap message classification refused', { orgId: binding.orgId });
      return false;
    }
    const sealingKey = await deriveKeyForRecord(tee, { userId: null, sealingContext: orgKey.sealingContext });
    let privateKey: Hex;
    try {
      privateKey = (await unseal(orgKey.sealedBlob, sealingKey)) as Hex;
    } finally {
      sealingKey.fill(0);
    }
    const wallet = createWalletFromPrivateKey(privateKey);
    if (controllerDidForAddress(wallet.address) !== binding.controllerDid) {
      console.warn('[org-registration] org key address mismatch during bootstrap', { orgId: binding.orgId });
      return false;
    }
    const signature = await wallet.signMessage({ message: challenge.message });

    const authorizeRes = await fetcher(`https://witness.credentials.org/v1/org-issuers/${binding.orgId}/authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ canonicalStatement: challenge.canonicalStatement, signature }),
      redirect: 'error',
      signal: AbortSignal.timeout(WITNESS_INTENTS_TIMEOUT_MS),
    });
    if (!authorizeRes.ok) {
      console.warn('[org-registration] bootstrap authorize failed', { orgId: binding.orgId, status: authorizeRes.status });
      return false;
    }
    const authBody = strictJson(await authorizeRes.text());
    return authBody.authorized === true && authBody.ready === true;
  } catch (error) {
    console.warn('[org-registration] bootstrap error', { orgId: binding.orgId, code: (error as { name?: string })?.name ?? 'error' });
    return false;
  }
}

export async function completeAndBootstrapOrgRegistration(
  prisma: PrismaClient,
  tee: TeeClient,
  keyId: string,
  actorUserId: string,
  fetcher: OrgRegistrationFetch = fetch,
): Promise<{ registration: OrgRegistrationCompletion; issuerReady: boolean }> {
  const registration = await completeOrgRegistration(prisma, keyId, actorUserId, fetcher);
  const binding = await prisma.orgKeyRegistration.findUnique({ where: { keyId } });
  const issuerReady = binding
    ? await bootstrapOrgIssuerKey(prisma, tee, binding, fetcher)
    : false;
  return { registration, issuerReady };
}
