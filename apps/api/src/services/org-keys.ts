import { createHash, randomBytes } from 'node:crypto';
import { getAddress, type Hex } from 'viem';
import { verifyAuthenticationResponse, type AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { PrismaClient } from '@openkey/db';
import {
  createWalletFromPrivateKey,
  unseal,
  type TeeClient,
} from '@openkey/tee';
import { deriveKeyForRecord } from './key-sealing';
import { logError } from '../log';
import { createOrgKeyMailer, orgKeySignedMail, type OrgKeyMailer } from './org-key-notifications';
import {
  allowedOrgSigningOrigins,
  classifyOrgKeyMessage,
  containsOrgIssuerAuthorizationPrefix,
  objectContainsOrgIssuerAuthorizationPrefix,
  ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE,
  ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE,
  ORG_KEY_ORIGIN,
  ORG_KEY_ORIGINS,
  resolveOrgSigningOrigin,
  type OrgKeyConsent,
  type OrgKeyMessageClassification,
  type OrgKeySigningContext,
} from './org-key-signing';

export {
  allowedOrgSigningOrigins,
  classifyOrgKeyMessage,
  containsOrgIssuerAuthorizationPrefix,
  objectContainsOrgIssuerAuthorizationPrefix,
  ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE,
  ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE,
  ORG_KEY_ORIGIN,
  ORG_KEY_ORIGINS,
  resolveOrgSigningOrigin,
  type OrgKeyConsent,
  type OrgKeyMessageClassification,
  type OrgKeySigningContext,
};

// Capability flag for organization key custody (TC-1518). Default off: the
// org-key routes answer 404 until the flag is set to "true".
export const ORG_KEY_CUSTODY_FLAG = 'ORG_KEY_CUSTODY_ENABLED';

export function isOrgKeyCustodyEnabled(env: Record<string, string | undefined> = process.env): boolean {
  return env[ORG_KEY_CUSTODY_FLAG] === 'true';
}

// Domain separator for the fresh-passkey challenge (K1 D4.5).
export const ORG_KEY_SIGN_DOMAIN = 'openkey.org-key-sign/v1';

// How long an issued signing challenge may be used (K2a F2).
export const ORG_KEY_CHALLENGE_TTL_MS = 5 * 60 * 1000;

// This module is the only place that reads custody = ORG rows. Personal paths
// reach ORG rows through no query (ORG rows have userId NULL; see
// personalKeyWhere in primary-key.ts).
function activeOrgGrantWhere(userId: string) {
  return {
    granteeUserId: userId,
    revokedAt: null,
    acceptedAt: { not: null },
    key: {
      custody: 'ORG' as const,
      archivedAt: null,
      orgKey: { isNot: null },
    },
  };
}

export type OrgKeyPickerItem = {
  keyId: string;
  orgId: string;
  address: string;
  label: string | null;
  orgName: string;
  handle: string | null;
  tier: string;
  role: 'OWNER' | 'ADMIN';
  usage: 'org-controller';
  badge: { kind: 'org'; text: string };
};

function toPickerItem(grant: {
  role: 'OWNER' | 'ADMIN';
  key: {
    id: string;
    address: string;
    label: string | null;
    orgKey: { orgId?: string; orgName: string; handle?: string | null; tier?: string | null } | null;
    orgRegistration?: { handle: string } | null;
  };
}): OrgKeyPickerItem {
  const orgName = grant.key.orgKey?.orgName ?? '';
  const orgId = grant.key.orgKey?.orgId ?? '';
  const handle = grant.key.orgKey?.handle ?? grant.key.orgRegistration?.handle ?? null;
  const tier = grant.key.orgKey?.tier ?? 'free';
  return {
    keyId: grant.key.id,
    orgId,
    address: grant.key.address,
    label: grant.key.label,
    orgName,
    handle,
    tier,
    role: grant.role,
    usage: 'org-controller',
    badge: { kind: 'org', text: `Org key · ${orgName}` },
  };
}

const grantSelect = {
  role: true,
  key: {
    select: {
      id: true,
      address: true,
      label: true,
      orgKey: { select: { orgId: true, orgName: true, handle: true, tier: true } },
      orgRegistration: { select: { handle: true } },
    },
  },
} as const;

export async function listOrgKeysForUser(prisma: PrismaClient, userId: string): Promise<OrgKeyPickerItem[]> {
  const grants = await prisma.keyGrant.findMany({
    where: activeOrgGrantWhere(userId),
    select: grantSelect,
    orderBy: { createdAt: 'asc' },
  });
  return grants.map(toPickerItem);
}

export async function findOrgKeyForUser(
  prisma: PrismaClient,
  userId: string,
  keyId: string,
): Promise<OrgKeyPickerItem | null> {
  const grant = await prisma.keyGrant.findFirst({
    where: { keyId, ...activeOrgGrantWhere(userId) },
    select: grantSelect,
  });
  return grant ? toPickerItem(grant) : null;
}

// The active grant the caller signs under. Null means the caller has no
// active grant on this key (K1 D4.1: 403 before anything else is checked).
export async function findActiveOrgGrant(
  prisma: PrismaClient,
  userId: string,
  keyId: string,
): Promise<{ grantId: string; role: 'OWNER' | 'ADMIN' } | null> {
  const grant = await prisma.keyGrant.findFirst({
    where: { keyId, ...activeOrgGrantWhere(userId) },
    select: { id: true, role: true },
  });
  return grant ? { grantId: grant.id, role: grant.role } : null;
}

export async function findActiveOrgGrantContext(
  prisma: PrismaClient,
  userId: string,
  keyId: string,
): Promise<{ grantId: string; role: 'OWNER' | 'ADMIN'; orgKey: OrgKeySigningContext } | null> {
  const grant = await prisma.keyGrant.findFirst({
    where: { keyId, ...activeOrgGrantWhere(userId) },
    select: {
      id: true,
      role: true,
      key: {
        select: {
          id: true,
          address: true,
          orgKey: {
            select: {
              keyId: true,
              orgId: true,
              orgName: true,
              controllerDid: true,
              handle: true,
              tier: true,
            },
          },
          orgRegistration: { select: { handle: true } },
        },
      },
    },
  });
  if (!grant?.key?.orgKey) return null;
  const ok = grant.key.orgKey;
  return {
    grantId: grant.id,
    role: grant.role,
    orgKey: {
      keyId: ok.keyId,
      address: grant.key.address,
      orgId: ok.orgId,
      orgName: ok.orgName,
      controllerDid: ok.controllerDid,
      handle: ok.handle ?? grant.key.orgRegistration?.handle ?? null,
      tier: ok.tier ?? 'free',
    },
  };
}

export async function setOrgKeyTier(
  prisma: PrismaClient,
  input: { keyId: string; tier: 'free' | 'paid'; handle?: string },
): Promise<void> {
  await prisma.orgKey.update({
    where: { keyId: input.keyId },
    data: {
      tier: input.tier,
      ...(input.handle !== undefined ? { handle: input.handle } : {}),
    },
  });
}

// TC-128 O1: is `account` (0x + 40 lowercase hex) a MANAGED, non-archived personal key of the user who holds
// the accepted, unrevoked OWNER grant on this non-archived ORG key? EXTERNAL keys never count (D-2: an external
// key signs Billing without OpenKey, so it is not OpenKey authority). The grantee must be non-null: a null
// grantee must never match personal keys orphaned by a deleted user (userId SET NULL).
export async function isOrgKeyOwnerAccount(prisma: PrismaClient, keyId: string, account: string): Promise<boolean> {
  const grant = await prisma.keyGrant.findFirst({
    where: {
      keyId,
      role: 'OWNER',
      revokedAt: null,
      acceptedAt: { not: null },
      granteeUserId: { not: null },
      key: { custody: 'ORG', archivedAt: null, orgKey: { isNot: null } },
    },
    select: { granteeUserId: true },
  });
  if (!grant?.granteeUserId) return false;
  const key = await prisma.ethereumKey.findFirst({
    where: {
      userId: grant.granteeUserId,
      custody: 'PERSONAL',
      keyType: 'MANAGED',
      archivedAt: null,
      address: { equals: account, mode: 'insensitive' },
    },
    select: { id: true },
  });
  return key !== null;
}

export class OrgKeyRefusal extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409 | 410 | 429 | 503,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

// The controller of an org key is the did:pkh of the key's own address on chain 1,
// the same form managed keys use in routes/delegate.ts. Clients never choose it.
export function controllerDidForAddress(address: string): string {
  return `did:pkh:eip155:1:${getAddress(address)}`;
}

export function messageDigestHex(message: string): string {
  return createHash('sha256').update(message, 'utf8').digest('hex');
}

// The fresh-passkey challenge (K1 D4.5, K2a F2): sha256 over the domain and the
// parts, each part prefixed by its u32be byte length so no two inputs share a
// preimage. The nonce is server-generated and single-use (see issueOrgKeySignChallenge).
export function orgKeySignChallenge(parts: {
  keyId: string;
  grantId: string;
  nonce: string;
  messageDigest: string;
}): Buffer {
  const hash = createHash('sha256');
  for (const part of [ORG_KEY_SIGN_DOMAIN, parts.keyId, parts.grantId, parts.nonce, parts.messageDigest]) {
    const bytes = Buffer.from(part, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    hash.update(length).update(bytes);
  }
  return hash.digest();
}

// Records a server nonce for one signing request. The stored row is the only
// source of keyId, grantId, and message digest at signing time.
export async function issueOrgKeySignChallenge(
  prisma: PrismaClient,
  input: { userId: string; keyId: string; grantId: string; message: string; origin?: string },
): Promise<{ nonce: string; challenge: string; expiresAt: Date }> {
  const nonce = randomBytes(32).toString('base64url');
  const messageDigest = messageDigestHex(input.message);
  const expiresAt = new Date(Date.now() + ORG_KEY_CHALLENGE_TTL_MS);
  await prisma.orgKeySignChallenge.create({
    data: {
      userId: input.userId,
      keyId: input.keyId,
      grantId: input.grantId,
      origin: input.origin ?? null,
      nonce,
      messageDigest,
      expiresAt,
    },
  });
  const challenge = orgKeySignChallenge({ keyId: input.keyId, grantId: input.grantId, nonce, messageDigest });
  return { nonce, challenge: challenge.toString('base64url'), expiresAt };
}

export type OrgKeySignInput = {
  userId: string;
  keyId: string;
  nonce: string;
  origin: string;
  message: string;
  messageKind: string;
  actionSummary?: string;
  assertion: AuthenticationResponseJSON;
  rpID: string;
  expectedOrigin: string;
  mailer?: OrgKeyMailer;
};

// P-256 group order. Passkey (WebAuthn ES256) signatures are over P-256, not secp256k1.
const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function malformedSignature(): OrgKeyRefusal {
  return new OrgKeyRefusal(403, 'passkey_invalid', 'Passkey signature is not DER-encoded');
}

// Reads one DER INTEGER at offset. Short-form lengths only: an ECDSA component
// is at most 33 bytes, so the long form never occurs.
function readDerInteger(der: Buffer, offset: number): { value: bigint; next: number } {
  if (der[offset] !== 0x02) throw malformedSignature();
  const length = der[offset + 1];
  if (length === undefined || length > 0x7f) throw malformedSignature();
  const start = offset + 2;
  const end = start + length;
  if (end > der.length) throw malformedSignature();
  const value = der.subarray(start, end).reduce((acc, byte) => (acc << 8n) | BigInt(byte), 0n);
  return { value, next: end };
}

function parseDerSignature(der: Buffer): { r: bigint; s: bigint } {
  if (der[0] !== 0x30 || der[1] === undefined || der[1] > 0x7f || der[1] !== der.length - 2) {
    throw malformedSignature();
  }
  const r = readDerInteger(der, 2);
  const s = readDerInteger(der, r.next);
  if (s.next !== der.length) throw malformedSignature();
  return { r: r.value, s: s.value };
}

function to32Bytes(value: bigint): Buffer {
  const hex = value.toString(16).padStart(64, '0');
  if (hex.length > 64) throw malformedSignature();
  return Buffer.from(hex, 'hex');
}

// Both (r, s) and (r, n - s) verify under ECDSA, and authenticators are not
// required to emit low-s. Hashing the canonical form (r, min(s, n - s)) gives
// both variants one audit hash, so the unique index blocks the second one.
export function canonicalSignatureHash(signatureBase64url: string): string {
  const { r, s } = parseDerSignature(Buffer.from(signatureBase64url, 'base64url'));
  const canonicalS = s > P256_ORDER - s ? P256_ORDER - s : s;
  return createHash('sha256').update(Buffer.concat([to32Bytes(r), to32Bytes(canonicalS)])).digest('hex');
}

// Verifies the fresh passkey and the server challenge, consumes the challenge,
// then writes the audit row and produces the signature in one transaction
// (K1 D4.6). If the audit insert fails, the transaction rolls back and the
// challenge stays unconsumed. A passkey assertion is consumed once: its
// canonical signature hash is unique on the audit table.
export async function signOrgKeyMessage(
  prisma: PrismaClient,
  tee: TeeClient,
  input: OrgKeySignInput,
): Promise<{ signature: Hex; address: string }> {
  // Prisma drops an undefined filter, so a missing nonce or assertion id would
  // match any row of the user. Refuse malformed input before any lookup.
  if (typeof input.nonce !== 'string' || input.nonce.length === 0) {
    throw new OrgKeyRefusal(403, 'challenge_invalid', 'Signing challenge does not match this request');
  }
  if (typeof input.assertion?.id !== 'string' || typeof input.assertion.response?.signature !== 'string') {
    throw new OrgKeyRefusal(403, 'passkey_invalid', 'Passkey assertion is malformed');
  }

  const challenge = await prisma.orgKeySignChallenge.findFirst({
    where: { nonce: input.nonce, userId: input.userId, keyId: input.keyId },
  });
  if (!challenge || challenge.messageDigest !== messageDigestHex(input.message)) {
    throw new OrgKeyRefusal(403, 'challenge_invalid', 'Signing challenge does not match this request');
  }
  if (challenge.origin !== null && challenge.origin !== undefined && challenge.origin !== input.origin) {
    throw new OrgKeyRefusal(403, 'origin_mismatch', 'Signing challenge origin does not match request');
  }
  if (challenge.consumedAt) throw new OrgKeyRefusal(403, 'challenge_consumed', 'Signing challenge was already used');
  if (challenge.expiresAt.getTime() <= Date.now()) {
    throw new OrgKeyRefusal(403, 'challenge_expired', 'Signing challenge has expired');
  }

  const passkey = await prisma.passkey.findFirst({
    where: { userId: input.userId, credentialID: input.assertion.id },
  });
  if (!passkey) throw new OrgKeyRefusal(403, 'passkey_required', 'A fresh passkey assertion is required');

  let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
  try {
    verification = await verifyAuthenticationResponse({
      response: input.assertion,
      expectedChallenge: orgKeySignChallenge({
        keyId: challenge.keyId,
        grantId: challenge.grantId,
        nonce: challenge.nonce,
        messageDigest: challenge.messageDigest,
      }).toString('base64url'),
      expectedOrigin: input.expectedOrigin,
      expectedRPID: input.rpID,
      credential: {
        id: passkey.credentialID,
        publicKey: Buffer.from(passkey.publicKey, 'base64'),
        counter: passkey.counter,
      },
      requireUserVerification: true,
    });
  } catch {
    throw new OrgKeyRefusal(403, 'passkey_invalid', 'Passkey assertion did not verify');
  }
  if (!verification.verified) {
    throw new OrgKeyRefusal(403, 'passkey_invalid', 'Passkey assertion did not verify');
  }

  const assertionHash = canonicalSignatureHash(input.assertion.response.signature);
  const messageDigest = messageDigestHex(input.message);

  let signedResult: {
    signature: Hex;
    address: string;
    auditId: string;
    createdAt: Date;
    orgId: string;
    orgName: string;
  };
  try {
    signedResult = await prisma.$transaction(async (tx) => {
      // F3: lock the grant row FOR SHARE. A concurrent revoke takes a conflicting
      // row lock, so it waits for this transaction to commit, or this read sees
      // the revoke and refuses. Revocation must not interleave with a signature.
      const [grant] = await tx.$queryRaw<{ id: string; role: 'OWNER' | 'ADMIN' }[]>`
        SELECT id, role FROM "key_grants"
        WHERE id = ${challenge.grantId} AND "keyId" = ${input.keyId}
          AND "granteeUserId" = ${input.userId} AND "revokedAt" IS NULL
          AND "acceptedAt" IS NOT NULL
        FOR SHARE`;
      if (!grant) throw new OrgKeyRefusal(403, 'grant_revoked', 'No active grant on this key');

      // Single use: the challenge is consumed only if still unused and unexpired.
      // A concurrent request that loses this race gets challenge_consumed; the
      // rollback on any later failure restores consumedAt to NULL.
      const consumed = await tx.orgKeySignChallenge.updateMany({
        where: { id: challenge.id, consumedAt: null, expiresAt: { gt: new Date() } },
        data: { consumedAt: new Date() },
      });
      if (consumed.count !== 1) {
        throw new OrgKeyRefusal(403, 'challenge_consumed', 'Signing challenge was already used or has expired');
      }

      const key = await tx.ethereumKey.findFirst({
        where: { id: input.keyId, custody: 'ORG', userId: null, archivedAt: null },
        include: { orgKey: { select: { orgId: true, orgName: true } } },
      });
      if (!key || !key.sealedBlob) throw new OrgKeyRefusal(404, 'key_not_found', 'Key not found');

      const passkeyUpdated = await tx.passkey.updateMany({
        where: { id: passkey.id, userId: input.userId, counter: passkey.counter },
        data: { counter: verification.authenticationInfo.newCounter },
      });
      if (passkeyUpdated.count !== 1) {
        throw new OrgKeyRefusal(403, 'passkey_invalid', 'Passkey state changed during signing');
      }
      const audit = await tx.orgKeySignatureAudit.create({
        data: {
          keyId: input.keyId,
          grantId: challenge.grantId,
          actorUserId: input.userId,
          origin: input.origin,
          messageDigest,
          role: grant.role,
          messageKind: input.messageKind,
          passkeyAssertionHash: assertionHash,
        },
        select: { id: true, createdAt: true },
      });

      const sealingKey = await deriveKeyForRecord(tee, key);
      let privateKey: Hex;
      try {
        privateKey = (await unseal(key.sealedBlob, sealingKey)) as Hex;
      } finally {
        sealingKey.fill(0);
      }
      const account = createWalletFromPrivateKey(privateKey);
      const signature = await account.signMessage({ message: input.message });
      return {
        signature,
        address: key.address,
        auditId: audit?.id ?? randomBytes(12).toString('hex'),
        createdAt: audit?.createdAt ?? new Date(),
        orgId: key.orgKey?.orgId ?? '',
        orgName: key.orgKey?.orgName ?? key.label ?? '',
      };
    });
  } catch (error) {
    if (error instanceof OrgKeyRefusal) throw error;
    if ((error as { code?: string }).code === 'P2002') {
      throw new OrgKeyRefusal(403, 'assertion_consumed', 'Passkey assertion was already used');
    }
    throw error;
  }

  await notifyOrgSignHolders(prisma, {
    keyId: input.keyId,
    actorUserId: input.userId,
    origin: input.origin,
    messageKind: input.messageKind,
    actionSummary: input.actionSummary ?? input.messageKind,
    messageDigest,
    auditId: signedResult.auditId,
    signedAt: signedResult.createdAt,
    orgId: signedResult.orgId,
    orgName: signedResult.orgName,
    mailer: input.mailer,
  });

  return { signature: signedResult.signature, address: signedResult.address };
}

async function notifyOrgSignHolders(
  prisma: PrismaClient,
  input: {
    keyId: string;
    actorUserId: string;
    origin: string;
    messageKind: string;
    actionSummary: string;
    messageDigest: string;
    auditId: string;
    signedAt: Date;
    orgId: string;
    orgName: string;
    mailer?: OrgKeyMailer;
  },
): Promise<void> {
  const mailer = input.mailer ?? createOrgKeyMailer();
  try {
    const userClient = (prisma as unknown as { user?: PrismaClient['user'] }).user;
    if (!userClient || typeof userClient.findUnique !== 'function') return;

    const actor = await userClient.findUnique({
      where: { id: input.actorUserId },
      select: { email: true, name: true },
    });
    const actorDisplay = actor?.name?.trim() || actor?.email || input.actorUserId;

    const activeGrants = await prisma.keyGrant.findMany({
      where: {
        keyId: input.keyId,
        revokedAt: null,
        acceptedAt: { not: null },
        granteeUserId: { not: null },
      },
      select: {
        granteeUserId: true,
        grantee: { select: { id: true, email: true } },
      },
    });

    const seenEmails = new Set<string>();
    const deliveries: Promise<unknown>[] = [];
    for (const grant of activeGrants) {
      const recipientId = grant.grantee?.id ?? grant.granteeUserId;
      const email = grant.grantee?.email;
      if (!recipientId || !email) continue;
      const normalized = email.trim().toLowerCase();
      if (!normalized || seenEmails.has(normalized)) continue;
      seenEmails.add(normalized);
      deliveries.push(
        mailer(
          orgKeySignedMail({
            to: email,
            recipientUserId: recipientId,
            actorDisplay,
            actionSummary: input.actionSummary,
            orgName: input.orgName,
            orgId: input.orgId,
            origin: input.origin,
            messageKind: input.messageKind,
            messageDigest: input.messageDigest,
            auditId: input.auditId,
            signedAt: input.signedAt,
          }),
        ),
      );
    }

    const settled = await Promise.allSettled(deliveries);
    for (const outcome of settled) {
      if (outcome.status === 'rejected') {
        logError('error', 'org_key_sign_notification_failed', outcome.reason);
      }
    }
  } catch (error) {
    logError('error', 'org_key_sign_notification_failed', error);
  }
}
