import { createHash, randomBytes } from 'node:crypto';
import { verifyAuthenticationResponse, type AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { PrismaClient } from '@openkey/db';
import { logError } from '../log';
import { canonicalSignatureHash, OrgKeyRefusal } from './org-keys';
import { recordTermsAcceptance, termsRelease, type TermsRelease } from './terms';
import { createOrgKeyMailer, orgAdminInviteMail, type OrgKeyMailer } from './org-key-notifications';

export const ORG_KEY_INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const ORG_KEY_INVITE_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const ORG_KEY_INVITE_ACCEPT_DOMAIN = 'openkey.org-key-invite-accept/v1';

const CONTROL_OR_BIDI = /[\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
const EMAIL_PATTERN = /^[^\s<>()[\]\\,;:@"]+(?:\.[^\s<>()[\]\\,;:@"]+)*@[^\s<>()[\]\\,;:@"]+\.[^\s<>()[\]\\,;:@"]+$/;

/** Validates and canonicalizes an admin invite email address. */
export function normalizeInviteEmail(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new OrgKeyRefusal(400, 'invalid_email', 'A valid email address is required');
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 254 || CONTROL_OR_BIDI.test(trimmed) || !EMAIL_PATTERN.test(trimmed)) {
    throw new OrgKeyRefusal(400, 'invalid_email', 'A valid email address is required');
  }
  const atIndex = trimmed.indexOf('@');
  const local = trimmed.slice(0, atIndex);
  const domain = trimmed.slice(atIndex + 1);
  if (local.length === 0 || local.length > 64 || domain.length > 253 || domain.split('.').some((label) => label.length === 0)) {
    throw new OrgKeyRefusal(400, 'invalid_email', 'A valid email address is required');
  }
  return trimmed.toLowerCase();
}

export function inviteTokenHash(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/** Length-prefixed domain-separated WebAuthn challenge for admin invite acceptance. */
export function orgKeyInviteAcceptChallenge(parts: {
  inviteId: string;
  grantId: string;
  keyId: string;
  userId: string;
  nonce: string;
}): Buffer {
  const hash = createHash('sha256');
  for (const part of [
    ORG_KEY_INVITE_ACCEPT_DOMAIN,
    parts.inviteId,
    parts.grantId,
    parts.keyId,
    parts.userId,
    parts.nonce,
  ]) {
    const bytes = Buffer.from(part, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    hash.update(length).update(bytes);
  }
  return hash.digest();
}

export type OrgKeyGrantItem = {
  id: string;
  keyId: string;
  role: 'OWNER' | 'ADMIN';
  status: 'active' | 'pending';
  userId: string | null;
  email: string | null;
  invitedEmail: string | null;
  invitedAt: Date;
  acceptedAt: Date | null;
};

/** Lists active and pending grants on an org key (OWNER only). */
export async function listOrgKeyGrants(
  prisma: PrismaClient,
  input: { userId: string; keyId: string },
): Promise<OrgKeyGrantItem[]> {
  const ownerGrant = await prisma.keyGrant.findFirst({
    where: {
      keyId: input.keyId,
      granteeUserId: input.userId,
      role: 'OWNER',
      revokedAt: null,
      acceptedAt: { not: null },
      key: { custody: 'ORG', archivedAt: null, orgKey: { isNot: null } },
    },
    select: { id: true },
  });
  if (!ownerGrant) {
    throw new OrgKeyRefusal(403, 'owner_required', 'Only an active organization owner can manage admins');
  }

  const grants = await prisma.keyGrant.findMany({
    where: { keyId: input.keyId, revokedAt: null },
    select: {
      id: true,
      keyId: true,
      role: true,
      granteeUserId: true,
      invitedEmail: true,
      invitedAt: true,
      acceptedAt: true,
      grantee: { select: { email: true } },
    },
    orderBy: { createdAt: 'asc' },
  });

  return grants.map((grant) => ({
    id: grant.id,
    keyId: grant.keyId,
    role: grant.role,
    status: grant.acceptedAt ? 'active' : 'pending',
    userId: grant.granteeUserId,
    email: grant.grantee?.email ?? grant.invitedEmail,
    invitedEmail: grant.invitedEmail,
    invitedAt: grant.invitedAt,
    acceptedAt: grant.acceptedAt,
  }));
}

export type InviteOrgKeyAdminResult = {
  grant: {
    id: string;
    keyId: string;
    role: 'ADMIN';
    invitedEmail: string;
    invitedAt: Date;
    acceptedAt: null;
  };
  invite: {
    id: string;
    grantId: string;
    expiresAt: Date;
  };
};

/**
 * Invites an admin by email. Only an active OWNER may invite; zero seat limits apply.
 * Delivers the single-use expiring link via OpenKey's mailer and rolls back/revokes if delivery fails.
 */
export async function inviteOrgKeyAdmin(
  prisma: PrismaClient,
  input: {
    inviterUserId: string;
    keyId: string;
    email: unknown;
    mailer?: OrgKeyMailer;
    now?: Date;
  },
): Promise<InviteOrgKeyAdminResult> {
  const invitedEmail = normalizeInviteEmail(input.email);
  const now = input.now ?? new Date();
  const expiresAt = new Date(now.getTime() + ORG_KEY_INVITE_TTL_MS);
  const rawToken = randomBytes(32).toString('base64url');
  const tokenHash = inviteTokenHash(rawToken);
  const mailer = input.mailer ?? createOrgKeyMailer();

  const created = await prisma.$transaction(async (tx) => {
    const [ownerRow] = await tx.$queryRaw<{ id: string }[]>`
      SELECT g.id FROM "key_grants" AS g
      INNER JOIN "ethereum_keys" AS k ON k.id = g."keyId"
      INNER JOIN "org_keys" AS ok ON ok."keyId" = k.id
      WHERE g."keyId" = ${input.keyId}
        AND g."granteeUserId" = ${input.inviterUserId}
        AND g.role = 'OWNER'
        AND g."revokedAt" IS NULL
        AND g."acceptedAt" IS NOT NULL
        AND k.custody = 'ORG'
        AND k."archivedAt" IS NULL
      FOR UPDATE OF g`;
    if (!ownerRow) {
      throw new OrgKeyRefusal(403, 'owner_required', 'Only an active organization owner can invite admins');
    }

    const orgKey = await tx.orgKey.findUnique({
      where: { keyId: input.keyId },
      select: { orgId: true, orgName: true },
    });
    if (!orgKey) {
      throw new OrgKeyRefusal(404, 'key_not_found', 'Organization key not found');
    }

    const inviter = await tx.user.findUnique({
      where: { id: input.inviterUserId },
      select: { email: true, name: true },
    });

    const activeGrants = await tx.keyGrant.findMany({
      where: { keyId: input.keyId, revokedAt: null, acceptedAt: { not: null } },
      select: { id: true, grantee: { select: { email: true } } },
    });
    if (activeGrants.some((g) => g.grantee?.email?.trim().toLowerCase() === invitedEmail)) {
      throw new OrgKeyRefusal(409, 'already_has_grant', 'An account with this email already holds an active grant');
    }

    // Supersede any open pending invite for the same email so old links immediately stop working.
    const priorPending = await tx.keyGrant.findMany({
      where: {
        keyId: input.keyId,
        role: 'ADMIN',
        invitedEmail,
        acceptedAt: null,
        revokedAt: null,
      },
      select: { id: true },
    });
    if (priorPending.length > 0) {
      const priorIds = priorPending.map((g) => g.id);
      await tx.keyGrant.updateMany({
        where: { id: { in: priorIds }, revokedAt: null },
        data: { revokedAt: now, revokedByUserId: input.inviterUserId },
      });
    }

    const grant = await tx.keyGrant.create({
      data: {
        keyId: input.keyId,
        role: 'ADMIN',
        invitedEmail,
        invitedByUserId: input.inviterUserId,
        invitedAt: now,
      },
      select: { id: true, keyId: true, invitedAt: true },
    });

    const invite = await tx.orgKeyInvite.create({
      data: {
        grantId: grant.id,
        keyId: input.keyId,
        tokenHash,
        expiresAt,
      },
      select: { id: true, grantId: true, expiresAt: true },
    });

    const inviterDisplay = inviter?.name?.trim() || inviter?.email || 'Organization owner';
    return { grant, invite, orgKey, inviterDisplay };
  });

  try {
    await mailer(
      orgAdminInviteMail({
        to: invitedEmail,
        orgName: created.orgKey.orgName,
        orgId: created.orgKey.orgId,
        inviterDisplay: created.inviterDisplay,
        inviteToken: rawToken,
        expiresAt: created.invite.expiresAt,
        inviteId: created.invite.id,
      }),
    );
  } catch (error) {
    // Mail failed: revoke the pending grant so no undelivered link remains usable.
    await prisma.keyGrant.updateMany({
      where: { id: created.grant.id, revokedAt: null },
      data: { revokedAt: new Date(), revokedByUserId: input.inviterUserId },
    }).catch(() => undefined);
    logError('error', 'org_key_invite_mail_failed', error);
    throw new OrgKeyRefusal(503, 'invite_delivery_failed', 'Could not send the admin invite email; try again');
  }

  return {
    grant: {
      id: created.grant.id,
      keyId: created.grant.keyId,
      role: 'ADMIN',
      invitedEmail,
      invitedAt: created.grant.invitedAt,
      acceptedAt: null,
    },
    invite: created.invite,
  };
}

type LoadedPendingInvite = {
  inviteId: string;
  grantId: string;
  keyId: string;
  invitedEmail: string;
  expiresAt: Date;
  orgId: string;
  orgName: string;
  handle: string | null;
};

async function validatePendingInviteForUser(
  prisma: PrismaClient,
  input: { userId: string; token: string; now: Date },
): Promise<LoadedPendingInvite> {
  if (typeof input.token !== 'string' || input.token.length === 0) {
    throw new OrgKeyRefusal(403, 'invite_invalid', 'Invite token is invalid');
  }
  const invite = await prisma.orgKeyInvite.findUnique({
    where: { tokenHash: inviteTokenHash(input.token) },
    select: {
      id: true,
      grantId: true,
      keyId: true,
      expiresAt: true,
      consumedAt: true,
      grant: {
        select: {
          role: true,
          invitedEmail: true,
          acceptedAt: true,
          revokedAt: true,
          key: {
            select: {
              custody: true,
              archivedAt: true,
              orgKey: { select: { orgId: true, orgName: true, handle: true } },
              orgRegistration: { select: { handle: true } },
            },
          },
        },
      },
    },
  });
  if (!invite) {
    throw new OrgKeyRefusal(403, 'invite_invalid', 'Invite token is invalid');
  }
  if (invite.consumedAt !== null || invite.grant.acceptedAt !== null) {
    throw new OrgKeyRefusal(403, 'invite_consumed', 'Invite has already been used');
  }
  if (invite.grant.revokedAt !== null) {
    throw new OrgKeyRefusal(403, 'invite_revoked', 'Invite was revoked');
  }
  if (invite.expiresAt.getTime() <= input.now.getTime()) {
    throw new OrgKeyRefusal(410, 'invite_expired', 'Invite has expired');
  }
  if (
    invite.grant.role !== 'ADMIN'
    || invite.grant.key.custody !== 'ORG'
    || invite.grant.key.archivedAt !== null
    || !invite.grant.key.orgKey
    || !invite.grant.invitedEmail
  ) {
    throw new OrgKeyRefusal(403, 'invite_invalid', 'Invite is invalid');
  }

  const user = await prisma.user.findUnique({
    where: { id: input.userId },
    select: { id: true, email: true, emailVerified: true },
  });
  if (!user || !user.emailVerified) {
    throw new OrgKeyRefusal(403, 'email_not_verified', 'Your account email must be verified before accepting an admin invite');
  }
  const userEmail = user.email.trim().toLowerCase();
  if (userEmail !== invite.grant.invitedEmail.trim().toLowerCase()) {
    throw new OrgKeyRefusal(403, 'invite_email_mismatch', 'This invite was sent to a different email address');
  }

  const existingActive = await prisma.keyGrant.findFirst({
    where: { keyId: invite.keyId, granteeUserId: input.userId, revokedAt: null, acceptedAt: { not: null } },
    select: { id: true },
  });
  if (existingActive) {
    throw new OrgKeyRefusal(409, 'already_has_grant', 'Your account already holds an active grant on this org key');
  }

  return {
    inviteId: invite.id,
    grantId: invite.grantId,
    keyId: invite.keyId,
    invitedEmail: invite.grant.invitedEmail,
    expiresAt: invite.expiresAt,
    orgId: invite.grant.key.orgKey.orgId,
    orgName: invite.grant.key.orgKey.orgName,
    handle: invite.grant.key.orgKey.handle ?? invite.grant.key.orgRegistration?.handle ?? null,
  };
}

/** Issues a single-use WebAuthn challenge bound to an invite and the invited verified user. */
export async function issueOrgKeyInviteAcceptChallenge(
  prisma: PrismaClient,
  input: { userId: string; token: string; now?: Date },
) {
  const now = input.now ?? new Date();
  const pending = await validatePendingInviteForUser(prisma, { userId: input.userId, token: input.token, now });
  const nonce = randomBytes(32).toString('base64url');
  const challengeExpiresAt = new Date(
    Math.min(pending.expiresAt.getTime(), now.getTime() + ORG_KEY_INVITE_CHALLENGE_TTL_MS),
  );

  await prisma.orgKeyInviteChallenge.create({
    data: {
      inviteId: pending.inviteId,
      userId: input.userId,
      nonce,
      expiresAt: challengeExpiresAt,
    },
  });

  const challenge = orgKeyInviteAcceptChallenge({
    inviteId: pending.inviteId,
    grantId: pending.grantId,
    keyId: pending.keyId,
    userId: input.userId,
    nonce,
  }).toString('base64url');

  return {
    acceptChallenge: { nonce, challenge, expiresAt: challengeExpiresAt },
    invite: {
      id: pending.inviteId,
      grantId: pending.grantId,
      keyId: pending.keyId,
      orgId: pending.orgId,
      orgName: pending.orgName,
      handle: pending.handle,
      role: 'ADMIN' as const,
      invitedEmail: pending.invitedEmail,
      expiresAt: pending.expiresAt,
    },
  };
}

/** Verifies verified email match + fresh passkey tap and activates the invited ADMIN grant. */
export async function acceptOrgKeyAdminInvite(
  prisma: PrismaClient,
  input: {
    userId: string;
    token: string;
    challengeNonce: string;
    assertion: AuthenticationResponseJSON;
    rpID: string;
    expectedOrigin: string;
    acceptedTermsVersion?: unknown;
    termsRelease?: TermsRelease | null;
    now?: Date;
  },
) {
  const now = input.now ?? new Date();
  if (typeof input.challengeNonce !== 'string' || input.challengeNonce.length === 0) {
    throw new OrgKeyRefusal(403, 'challenge_invalid', 'Invite challenge does not match this request');
  }
  if (typeof input.assertion?.id !== 'string' || typeof input.assertion.response?.signature !== 'string') {
    throw new OrgKeyRefusal(403, 'passkey_invalid', 'Passkey assertion is malformed');
  }

  const activeTerms = input.termsRelease === undefined ? termsRelease() : input.termsRelease;
  if (
    activeTerms
    && (typeof input.acceptedTermsVersion !== 'string' || input.acceptedTermsVersion !== activeTerms.version)
  ) {
    throw new OrgKeyRefusal(409, 'terms_version_mismatch', 'Terms updated. Refresh and review the current terms before continuing.');
  }

  const pending = await validatePendingInviteForUser(prisma, { userId: input.userId, token: input.token, now });

  const challenge = await prisma.orgKeyInviteChallenge.findFirst({
    where: { nonce: input.challengeNonce, inviteId: pending.inviteId, userId: input.userId },
  });
  if (!challenge) {
    throw new OrgKeyRefusal(403, 'challenge_invalid', 'Invite challenge does not match this request');
  }
  if (challenge.consumedAt !== null) {
    throw new OrgKeyRefusal(403, 'challenge_consumed', 'Invite challenge was already used');
  }
  if (challenge.expiresAt.getTime() <= now.getTime()) {
    throw new OrgKeyRefusal(403, 'challenge_expired', 'Invite challenge has expired');
  }

  const passkey = await prisma.passkey.findFirst({
    where: { userId: input.userId, credentialID: input.assertion.id },
  });
  if (!passkey) {
    throw new OrgKeyRefusal(403, 'passkey_required', 'A fresh passkey assertion is required');
  }

  let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
  try {
    verification = await verifyAuthenticationResponse({
      response: input.assertion,
      expectedChallenge: orgKeyInviteAcceptChallenge({
        inviteId: pending.inviteId,
        grantId: pending.grantId,
        keyId: pending.keyId,
        userId: input.userId,
        nonce: challenge.nonce,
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

  try {
    return await prisma.$transaction(async (tx) => {
      const [lockedGrant] = await tx.$queryRaw<{ id: string }[]>`
        SELECT id FROM "key_grants"
        WHERE id = ${pending.grantId}
          AND "keyId" = ${pending.keyId}
          AND role = 'ADMIN'
          AND "revokedAt" IS NULL
          AND "acceptedAt" IS NULL
        FOR UPDATE`;
      if (!lockedGrant) {
        throw new OrgKeyRefusal(403, 'invite_revoked', 'Invite is no longer active');
      }

      const [lockedInvite] = await tx.$queryRaw<{ id: string }[]>`
        SELECT id FROM "org_key_invites"
        WHERE id = ${pending.inviteId}
          AND "consumedAt" IS NULL
          AND "expiresAt" > ${now}
        FOR UPDATE`;
      if (!lockedInvite) {
        throw new OrgKeyRefusal(403, 'invite_consumed', 'Invite was already used or has expired');
      }

      const txUser = await tx.user.findUnique({
        where: { id: input.userId },
        select: { email: true, emailVerified: true },
      });
      if (!txUser || !txUser.emailVerified || txUser.email.trim().toLowerCase() !== pending.invitedEmail.trim().toLowerCase()) {
        throw new OrgKeyRefusal(403, 'invite_email_mismatch', 'Verified account email no longer matches this invite');
      }

      const existingActive = await tx.keyGrant.findFirst({
        where: { keyId: pending.keyId, granteeUserId: input.userId, revokedAt: null, acceptedAt: { not: null } },
        select: { id: true },
      });
      if (existingActive) {
        throw new OrgKeyRefusal(409, 'already_has_grant', 'Your account already holds an active grant on this org key');
      }

      const challengeConsumed = await tx.orgKeyInviteChallenge.updateMany({
        where: { id: challenge.id, consumedAt: null, expiresAt: { gt: now } },
        data: { consumedAt: now },
      });
      if (challengeConsumed.count !== 1) {
        throw new OrgKeyRefusal(403, 'challenge_consumed', 'Invite challenge was already used or has expired');
      }

      const passkeyUpdated = await tx.passkey.updateMany({
        where: { id: passkey.id, userId: input.userId, counter: passkey.counter },
        data: { counter: verification.authenticationInfo.newCounter },
      });
      if (passkeyUpdated.count !== 1) {
        throw new OrgKeyRefusal(403, 'passkey_invalid', 'Passkey state changed during invite acceptance');
      }

      await tx.orgKeyInvite.update({
        where: { id: pending.inviteId },
        data: { consumedAt: now, consumedByUserId: input.userId, assertionHash },
      });

      const updatedGrant = await tx.keyGrant.update({
        where: { id: pending.grantId },
        data: {
          granteeUserId: input.userId,
          acceptedAt: now,
          ...(activeTerms
            ? { termsVersion: activeTerms.version, termsTextSha256: activeTerms.textSha256, termsAcceptedAt: now }
            : {}),
        },
        select: {
          id: true,
          keyId: true,
          role: true,
          granteeUserId: true,
          invitedEmail: true,
          invitedAt: true,
          acceptedAt: true,
          termsVersion: true,
          termsTextSha256: true,
          termsAcceptedAt: true,
        },
      });
      if (activeTerms) {
        await recordTermsAcceptance(tx, input.userId, activeTerms, 'org-admin-invite');
      }

      return {
        grant: updatedGrant,
        key: {
          keyId: pending.keyId,
          orgId: pending.orgId,
          orgName: pending.orgName,
          handle: pending.handle,
        },
      };
    });
  } catch (error) {
    if (error instanceof OrgKeyRefusal) throw error;
    if ((error as { code?: string }).code === 'P2002') {
      throw new OrgKeyRefusal(403, 'assertion_consumed', 'Passkey assertion was already used');
    }
    throw error;
  }
}

/**
 * Immediately revokes an ADMIN grant (or pending invite grant). Locks the grant row
 * FOR UPDATE so any concurrent signing transaction completes before revocation commits,
 * and any subsequent signing attempt sees revokedAt IS NOT NULL and fails with 403.
 */
export async function revokeOrgKeyAdminGrant(
  prisma: PrismaClient,
  input: { actorUserId: string; keyId: string; grantId: string; now?: Date },
) {
  const now = input.now ?? new Date();

  return prisma.$transaction(async (tx) => {
    const [ownerGrant] = await tx.$queryRaw<{ id: string }[]>`
      SELECT id FROM "key_grants"
      WHERE "keyId" = ${input.keyId}
        AND "granteeUserId" = ${input.actorUserId}
        AND role = 'OWNER'
        AND "revokedAt" IS NULL
        AND "acceptedAt" IS NOT NULL
      FOR SHARE`;
    if (!ownerGrant) {
      throw new OrgKeyRefusal(403, 'owner_required', 'Only an active organization owner can remove admins');
    }

    const [target] = await tx.$queryRaw<{
      id: string;
      keyId: string;
      role: 'OWNER' | 'ADMIN';
      granteeUserId: string | null;
      invitedEmail: string | null;
      revokedAt: Date | null;
      revokedByUserId: string | null;
    }[]>`
      SELECT id, "keyId", role, "granteeUserId", "invitedEmail", "revokedAt", "revokedByUserId"
      FROM "key_grants"
      WHERE id = ${input.grantId} AND "keyId" = ${input.keyId}
      FOR UPDATE`;

    if (!target) {
      throw new OrgKeyRefusal(404, 'grant_not_found', 'Grant not found');
    }
    if (target.role !== 'ADMIN') {
      throw new OrgKeyRefusal(403, 'owner_grant_protected', 'Cannot revoke an owner grant through admin removal');
    }

    if (target.revokedAt !== null) {
      return {
        grant: {
          id: target.id,
          keyId: target.keyId,
          role: 'ADMIN' as const,
          granteeUserId: target.granteeUserId,
          invitedEmail: target.invitedEmail,
          revokedAt: target.revokedAt,
          revokedByUserId: target.revokedByUserId,
        },
      };
    }

    const updated = await tx.keyGrant.update({
      where: { id: target.id },
      data: { revokedAt: now, revokedByUserId: input.actorUserId },
      select: {
        id: true,
        keyId: true,
        role: true,
        granteeUserId: true,
        invitedEmail: true,
        revokedAt: true,
        revokedByUserId: true,
      },
    });

    // Clear any open sign challenges or invite challenges associated with the revoked grant.
    await tx.orgKeySignChallenge.updateMany({
      where: { grantId: target.id, consumedAt: null },
      data: { consumedAt: now },
    });

    return { grant: updated };
  });
}
