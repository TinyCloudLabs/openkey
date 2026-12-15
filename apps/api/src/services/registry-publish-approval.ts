import { parseLocationRecordV2, type ParsedLocationRecordV2 } from '@openkey/capability-review';
import { canonicalLocationPayloadV2, validateLocationRecordV2Payload, type LocationRecordV2Payload } from '@tinycloud/sdk-core';
import { ed25519KeyProblem, linkIssuerPublicKey, parseApprovalRequest, type OpenKeyApprovalRequestV1 } from '@tinycloud/share-envelope/links';
import { ApprovalResultError } from './approval-results';

export interface RegistryPublishApprovalContext {
  kind: 'registry-publish';
  version: 1;
  payload: LocationRecordV2Payload;
}

export type RegistryPublishApprovalRequest = Omit<OpenKeyApprovalRequestV1, 'context'> & {
  context: RegistryPublishApprovalContext;
};

const BASE64URL = /^[A-Za-z0-9_-]+$/;
const DID_KEY_ED25519_PREFIX = Uint8Array.of(0xed, 0x01);
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const DAY_SECONDS = 86_400;

function decodeBase64Url32(value: unknown): Uint8Array | null {
  if (typeof value !== 'string' || !BASE64URL.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== 32 || bytes.toString('base64url') !== value) return null;
  return new Uint8Array(bytes);
}

function base58Encode(bytes: Uint8Array): string {
  let num = 0n;
  for (const byte of bytes) num = (num << 8n) + BigInt(byte);
  let encoded = '';
  while (num > 0n) {
    encoded = BASE58_ALPHABET[Number(num % 58n)] + encoded;
    num /= 58n;
  }
  for (const byte of bytes) {
    if (byte === 0) encoded = '1' + encoded;
    else break;
  }
  return encoded;
}

function didKeyFromEd25519(publicKey: Uint8Array): string {
  const prefixed = new Uint8Array(2 + publicKey.length);
  prefixed.set(DID_KEY_ED25519_PREFIX, 0);
  prefixed.set(publicKey, 2);
  return `did:key:z${base58Encode(prefixed)}`;
}

function isValidOrigin(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    const url = new URL(value);
    return (
      url.origin === value &&
      (url.protocol === 'https:' ||
        (url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)))
    );
  } catch {
    return false;
  }
}

export function isRegistryPublishApprovalRequest(
  request: unknown,
): request is RegistryPublishApprovalRequest {
  if (!request || typeof request !== 'object' || Array.isArray(request)) return false;
  const ctx = (request as { context?: unknown }).context;
  return (
    !!ctx &&
    typeof ctx === 'object' &&
    !Array.isArray(ctx) &&
    (ctx as { kind?: unknown }).kind === 'registry-publish' &&
    (ctx as { version?: unknown }).version === 1
  );
}

/**
 * Validates and canonicalizes a `registry-publish` approval request payload.
 * Returns the canonical JSON string to sign plus the parsed capability-review structure.
 */
export function inspectRegistryPublishPayload(rawPayload: unknown): {
  payload: LocationRecordV2Payload;
  canonicalMessage: string;
  parsed: ParsedLocationRecordV2;
} {
  let payload: LocationRecordV2Payload;
  try {
    payload = validateLocationRecordV2Payload(rawPayload);
  } catch {
    throw new ApprovalResultError('invalid_request', 'Invalid storage location record payload', 400);
  }
  const canonicalMessage = canonicalLocationPayloadV2(payload);
  const parsed = parseLocationRecordV2(canonicalMessage);
  if (!parsed || !parsed.subjectAddress || !parsed.encryptionNodeInNodes) {
    throw new ApprovalResultError('invalid_request', 'Storage location record failed validation', 400);
  }
  if (parsed.spaces.some((space) => space.nodes.some((node) => node.url === null))) {
    throw new ApprovalResultError('invalid_request', 'Storage location record references an unlisted server', 400);
  }
  return { payload, canonicalMessage, parsed };
}

/**
 * Checks everything around `context` of a typed approval request: the fields, the key bindings and the lifetime.
 * A typed request asks the owner to sign one message OpenKey builds itself, so it carries no permissions.
 */
export function parseTypedApprovalEnvelope(
  raw: Record<string, unknown>,
  options: { readonly issuer: string },
  kind: string,
): Omit<OpenKeyApprovalRequestV1, 'context'> {
  const allowedTop = new Set([
    'issuer',
    'requestVersion',
    'targetDid',
    'requesterDid',
    'targetPublicJwk',
    'nodeOrigin',
    'permissions',
    'reason',
    'grantLifetimeSeconds',
    'suggestedLifetimeSeconds',
    'resultEncryptionPublicJwk',
    'context',
  ]);
  if (Object.keys(raw).some((key) => !allowedTop.has(key))) {
    throw new ApprovalResultError('invalid_request', `Invalid ${kind} approval request fields`, 400);
  }
  if (raw.requestVersion !== 1 || !Array.isArray(raw.permissions) || raw.permissions.length !== 0) {
    throw new ApprovalResultError('invalid_request', `A ${kind} approval request must carry no permissions`, 400);
  }
  if (!isValidOrigin(raw.nodeOrigin)) {
    throw new ApprovalResultError('invalid_request', 'Invalid nodeOrigin in approval request', 400);
  }
  if (typeof raw.grantLifetimeSeconds !== 'number' || !Number.isSafeInteger(raw.grantLifetimeSeconds) || raw.grantLifetimeSeconds <= 0 || raw.grantLifetimeSeconds > DAY_SECONDS) {
    throw new ApprovalResultError('invalid_request', 'Invalid grantLifetimeSeconds in approval request', 400);
  }
  if (
    raw.suggestedLifetimeSeconds !== undefined &&
    (typeof raw.suggestedLifetimeSeconds !== 'number' ||
      !Number.isSafeInteger(raw.suggestedLifetimeSeconds) ||
      raw.suggestedLifetimeSeconds <= 0 ||
      raw.suggestedLifetimeSeconds > raw.grantLifetimeSeconds)
  ) {
    throw new ApprovalResultError('invalid_request', 'Invalid suggestedLifetimeSeconds in approval request', 400);
  }
  if (raw.reason !== undefined && typeof raw.reason !== 'string') {
    throw new ApprovalResultError('invalid_request', 'Invalid reason in approval request', 400);
  }

  const targetJwk = raw.targetPublicJwk as Record<string, unknown> | null | undefined;
  const targetPub = targetJwk && typeof targetJwk === 'object' && targetJwk.kty === 'OKP' && targetJwk.crv === 'Ed25519' && Object.keys(targetJwk).length === 3
    ? decodeBase64Url32(targetJwk.x)
    : null;
  if (!targetPub || ed25519KeyProblem(targetPub) !== null || raw.targetDid !== didKeyFromEd25519(targetPub)) {
    throw new ApprovalResultError('invalid_request', 'Approval request target key binding is invalid', 400);
  }

  if (raw.requesterDid === undefined) {
    if (raw.issuer !== raw.targetDid || raw.issuer !== options.issuer) {
      throw new ApprovalResultError('invalid_request', 'Approval request issuer binding is invalid', 400);
    }
  } else {
    if (typeof raw.requesterDid !== 'string') {
      throw new ApprovalResultError('invalid_request', 'Invalid requesterDid in approval request', 400);
    }
    const requesterPub = linkIssuerPublicKey(raw.requesterDid);
    if (
      !requesterPub ||
      ed25519KeyProblem(requesterPub) !== null ||
      raw.requesterDid !== raw.issuer ||
      raw.requesterDid === raw.targetDid ||
      options.issuer !== raw.requesterDid
    ) {
      throw new ApprovalResultError('invalid_request', 'Approval request requester binding is invalid', 400);
    }
  }

  const encJwk = raw.resultEncryptionPublicJwk as Record<string, unknown> | null | undefined;
  if (
    !encJwk ||
    typeof encJwk !== 'object' ||
    encJwk.kty !== 'EC' ||
    encJwk.crv !== 'P-256' ||
    Object.keys(encJwk).length !== 4 ||
    !decodeBase64Url32(encJwk.x) ||
    !decodeBase64Url32(encJwk.y)
  ) {
    throw new ApprovalResultError('invalid_request', 'Invalid resultEncryptionPublicJwk in approval request', 400);
  }

  return {
    issuer: raw.issuer as string,
    ...(raw.requesterDid !== undefined ? { requesterDid: raw.requesterDid as string } : {}),
    requestVersion: 1,
    targetDid: raw.targetDid as string,
    targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: targetJwk!.x as string },
    nodeOrigin: raw.nodeOrigin,
    permissions: [],
    ...(raw.reason !== undefined ? { reason: raw.reason } : {}),
    grantLifetimeSeconds: raw.grantLifetimeSeconds,
    ...(raw.suggestedLifetimeSeconds !== undefined ? { suggestedLifetimeSeconds: raw.suggestedLifetimeSeconds } : {}),
    resultEncryptionPublicJwk: { kty: 'EC', crv: 'P-256', x: encJwk.x as string, y: encJwk.y as string },
  };
}

/**
 * Parses an OpenKey approval request, supporting both standard delegation / share-invitation
 * requests (via `@tinycloud/share-envelope/links`) and `registry-publish` requests (TC-4651).
 */
export function parseApprovalOrRegistryPublishRequest(
  value: unknown,
  options: { readonly issuer: string },
): OpenKeyApprovalRequestV1 | RegistryPublishApprovalRequest {
  if (!isRegistryPublishApprovalRequest(value)) {
    return parseApprovalRequest(value, options);
  }

  const raw = value as Record<string, unknown>;
  const envelope = parseTypedApprovalEnvelope(raw, options, 'registry-publish');
  const ctx = raw.context as Record<string, unknown>;
  if (Object.keys(ctx).sort().join(',') !== 'kind,payload,version') {
    throw new ApprovalResultError('invalid_request', 'Invalid registry-publish context fields', 400);
  }
  const { payload } = inspectRegistryPublishPayload(ctx.payload);

  return {
    ...envelope,
    context: {
      kind: 'registry-publish',
      version: 1,
      payload,
    },
  };
}
