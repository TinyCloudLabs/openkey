import { personalKeyWhere } from '../services/primary-key';
// Account management routes
import { Hono, type Context } from 'hono';
import { symmetricDecrypt } from 'better-auth/crypto';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { requireSession, type SessionContext } from '../middleware/session';
import { parseAutoSignPreferencePatch } from './account-preferences';
import {
  TINYCLOUD_DELEGATION_SCOPE,
  TINYCLOUD_IDENTITY_SCOPE,
  TINYCLOUD_MANAGE_KEY_SCOPE,
  TINYCLOUD_MCP_SCOPE,
} from '../oauth-config';
import {
  changeTinyCloudManageKeyGrant,
  changeTinyCloudManageKeyMode,
  controlMutationError,
  isTinyCloudManageKeyMode,
  type TinyCloudManageKeyMode,
} from '../services/tinycloud-manage-key-control';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { ACCOUNT_PASSKEY_STEP_UP_REQUIRED, requireFreshPasskey } from '../services/passkey-freshness';
import { createPasskeyStepUpChallenge, verifyPasskeyStepUp } from '../services/passkey-enrolment';
import {
  approvalPasskeyOffer,
  approvalRequestDigest,
  checkApprovalPasskey,
  createApprovalPasskeyChallenge,
  lowersPasskeyApprovalMode,
  parsePasskeyApprovalMode,
  passkeyApprovalModes,
  PASSKEY_APPROVAL_INVALID,
  PASSKEY_APPROVAL_NOT_STEP_UP,
  PASSKEY_APPROVAL_REQUIRED,
  verifyApprovalPasskey,
  type ApprovalBinding,
} from '../services/approval-passkey';
import { rejectNonBrowserControlRequest } from '../middleware/browser-control';
import { nativeDelegationLockResponse } from '../services/native-delegation/errors';
import {
  consumeDeleteStepUp,
  hasFreshDeleteStepUp,
  parseStepUpPurpose,
  sendAccountStepUpCode,
  verifyAccountStepUpCode,
} from '../services/email-otp-step-up';
import { revokeAppleToken } from '../services/social-confirmation';
import { revokeStoredAppleTokens } from '../services/apple-revocation';
import { appleRelayEmailUndeliverable } from '../services/apple-notifications';
import { liveLeaseWhere, revokeRenewalLeases, type LeaseRevocationReport } from '../services/renewal-lease-revocation';
import { createRenewalLeaseRouter } from './renewal-leases';
import {
  BiometricRetentionError,
  hasPendingBiometricEnrollment,
  purgeBiometricsForAccountDeletion,
} from '../services/biometric-retention-sweeper';
import { endMcpConnections } from '../services/mcp-connection';

const prisma = createPrismaClient();

export const accountRouter = new Hono<SessionContext>();

// All routes require authentication. A bearer session token is accepted only
// from an OpenKey web origin (TC-688).
accountRouter.use('*', requireAccountOriginForBearer);
accountRouter.use('*', requireSession);
accountRouter.route('/renewal-leases', createRenewalLeaseRouter(prisma));

// Account deletion needs a fresh step-up on this session within the last five
// minutes: a verification by a passkey that counts for step-up when the user
// has one (TC-689, TC-1198), else a deletion-purpose email code (TC-1231,
// plan TC-1188 D6).
const ACCOUNT_DELETE_PASSKEY_MAX_AGE_MS = 5 * 60 * 1000;

// The same relying party Better Auth's passkey plugin verifies against.
const RELYING_PARTY = { rpID: process.env.WEBAUTHN_RP_ID!, origin: process.env.WEBAUTHN_ORIGIN! };

accountRouter.post('/step-up/email-otp/send', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { purpose?: unknown } | null;
  const purpose = parseStepUpPurpose(body?.purpose);
  if (!purpose) return c.json({ error: 'Unknown verification purpose' }, 400);
  const userId = c.get('user').id;
  // A mailbox never stands in for a passkey that counts for step-up: such a
  // user deletes with that passkey (D6), and an email code only removes a
  // passkey that does not count (TC-1198).
  if (purpose === 'delete_account' && await prisma.passkey.count({ where: { userId, countsForStepUp: true } }) > 0) {
    return c.json(ACCOUNT_PASSKEY_STEP_UP_REQUIRED, 403);
  }
  // TC-1441: an authenticator app is added or removed under the passkey when the user has one that counts.
  if ((purpose === 'totp_register' || purpose === 'totp_remove')
    && await prisma.passkey.count({ where: { userId, countsForStepUp: true } }) > 0) {
    return c.json(ACCOUNT_PASSKEY_STEP_UP_REQUIRED, 403);
  }
  if (purpose === 'passkey_remove' && await prisma.passkey.count({ where: { userId, countsForStepUp: false } }) === 0) {
    return c.json(ACCOUNT_PASSKEY_STEP_UP_REQUIRED, 403);
  }
  const result = await sendAccountStepUpCode(prisma, c.get('session').id, c.get('user').email, purpose);
  if (result === 'unavailable') return c.json({ error: 'Email delivery unavailable' }, 503);
  return c.json({ status: true });
});

accountRouter.post('/step-up/email-otp/verify', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { code?: unknown; purpose?: unknown } | null;
  const purpose = parseStepUpPurpose(body?.purpose);
  if (!purpose) return c.json({ error: 'Unknown verification purpose' }, 400);
  const valid = await verifyAccountStepUpCode(prisma, c.get('session').id, c.get('user').email, body?.code, purpose);
  if (!valid) return c.json({ error: 'Invalid or expired account verification code' }, 400);
  return c.json({ status: true });
});

// Passkey step-up on the current session (TC-1198). Better Auth's passkey
// sign-in creates a new session; this verifies an assertion by one of the
// user's passkeys that counts for step-up and stamps this session instead.
accountRouter.post('/step-up/passkey/options', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const challenge = await createPasskeyStepUpChallenge(prisma, c.get('session').id, c.get('user').id, RELYING_PARTY);
  if (!challenge) return c.json(ACCOUNT_PASSKEY_STEP_UP_REQUIRED, 403);
  return c.json(challenge);
});

accountRouter.post('/step-up/passkey/verify', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { challengeToken?: unknown; response?: unknown } | null;
  const result = await verifyPasskeyStepUp(prisma, c.get('session').id, c.get('user').id, body, RELYING_PARTY);
  if (result === 'not_step_up') {
    return c.json({ error: "This passkey was added without a verification step, so it can't confirm this action.", code: 'passkey_not_step_up_capable' }, 403);
  }
  if (result !== 'verified') return c.json({ error: 'Passkey verification failed' }, 400);
  return c.json({ status: true });
});

// Better Auth's unlink endpoint also requires session.createdAt < 24 hours.
// An email code proves freshness without refreshing the entire session (which
// would weaken other sensitive endpoints), so Settings uses this route.
accountRouter.post('/social/unlink', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { providerId?: unknown; accountId?: unknown } | null;
  const providerId = body?.providerId;
  if ((providerId !== 'google' && providerId !== 'apple')
    || typeof body?.accountId !== 'string' || !body.accountId) {
    return c.json({ error: 'A Google or Apple account is required' }, 400);
  }
  const accountId = body.accountId;
  const current = c.get('session');
  const outcome = await prisma.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM "session" WHERE id = ${current.id} FOR UPDATE`;
    const session = await tx.session.findUnique({
      where: { id: current.id },
      select: { userId: true, expiresAt: true, lastEmailOtpAt: true, user: { select: { emailVerified: true, email: true } } },
    });
    const now = Date.now();
    const verifiedAt = session?.lastEmailOtpAt?.getTime();
    if (!session || session.userId !== c.get('user').id || session.expiresAt.getTime() <= now
      || verifiedAt === undefined || verifiedAt > now || now - verifiedAt >= 5 * 60 * 1000) {
      return 'EMAIL_STEP_UP_REQUIRED';
    }
    if (await tx.passkey.count({ where: { userId: session.userId } }) === 0 && (!session.user.emailVerified
      || await appleRelayEmailUndeliverable(tx, session.userId, session.user.email))) {
      return 'LAST_SIGN_IN_METHOD';
    }
    const account = await tx.account.findFirst({
      where: { userId: session.userId, providerId, accountId },
      select: { id: true, refreshToken: true, appleClientId: true },
    });
    if (!account) return 'ACCOUNT_NOT_FOUND';
    if (providerId === 'apple') return account;
    await tx.account.delete({ where: { id: account.id } });
    return 'UNLINKED';
  });
  if (outcome === 'EMAIL_STEP_UP_REQUIRED' || outcome === 'LAST_SIGN_IN_METHOD') {
    return c.json({ error: outcome }, 403);
  }
  if (outcome === 'ACCOUNT_NOT_FOUND') return c.json({ error: outcome }, 404);
  if (typeof outcome !== 'string') {
    let refreshToken: string | undefined;
    if (outcome.refreshToken) {
      try {
        // Not a static import: loading ../auth builds Better Auth over the
        // module's Prisma client, so importing this router (as the route unit
        // tests do with a stand-in client) must not load it. In the running API
        // index.ts has already loaded it; this resolves to the same instance.
        const { auth } = await import('../auth');
        refreshToken = await symmetricDecrypt({
          key: (await auth.$context).secretConfig, data: outcome.refreshToken,
        });
      } catch {
        return c.json({ error: 'APPLE_TOKEN_UNAVAILABLE' }, 503);
      }
    }
    if (!await revokeAppleToken(refreshToken, outcome.appleClientId ?? undefined)) {
      return c.json({ error: 'APPLE_TOKEN_REVOKE_FAILED' }, 503);
    }
    const removed = await prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "session" WHERE id = ${current.id} FOR UPDATE`;
      const session = await tx.session.findUnique({
        where: { id: current.id },
        select: { userId: true, expiresAt: true, lastEmailOtpAt: true, user: { select: { emailVerified: true, email: true } } },
      });
      const now = Date.now();
      const verifiedAt = session?.lastEmailOtpAt?.getTime();
      if (!session || session.userId !== c.get('user').id || session.expiresAt.getTime() <= now
        || verifiedAt === undefined || verifiedAt > now || now - verifiedAt >= 5 * 60 * 1000
        || (await tx.passkey.count({ where: { userId: session.userId } }) === 0 && (!session.user.emailVerified
          || await appleRelayEmailUndeliverable(tx, session.userId, session.user.email)))) {
        return 'EMAIL_STEP_UP_REQUIRED';
      }
      const deleted = await tx.account.deleteMany({
        where: {
          id: outcome.id, userId: session.userId, providerId: 'apple', accountId,
          refreshToken: outcome.refreshToken, appleClientId: outcome.appleClientId,
        },
      });
      return deleted.count === 1 ? 'UNLINKED' : 'ACCOUNT_CHANGED';
    });
    if (removed === 'EMAIL_STEP_UP_REQUIRED') return c.json({ error: removed }, 403);
    if (removed === 'ACCOUNT_CHANGED') return c.json({ error: removed }, 409);
  }
  return c.json({ status: true });
});

// Get account info
accountRouter.get('/', async (c) => {
  const user = c.get('user');

  const userData = await prisma.user.findUnique({
    where: { id: user.id },
    select: {
      id: true,
      email: true,
      name: true,
      emailVerified: true,
      autoSignEnabled: true,
      tinyCloudManageKeyEnabled: true,
      createdAt: true,
      _count: {
        select: {
          ethereumKeys: { where: { archivedAt: null } },
          passkeys: true,
        },
      },
    },
  });

  // An Apple relay address whose forwarding Apple reported off cannot receive
  // email codes; Settings suggests re-enabling it or adding a passkey.
  const emailUndeliverable = userData ? await appleRelayEmailUndeliverable(prisma, user.id, userData.email) : false;
  // Passkeys that can confirm deletion and passkey changes (TC-1198).
  const stepUpPasskeys = userData ? await prisma.passkey.count({ where: { userId: user.id, countsForStepUp: true } }) : 0;
  // Known before anybody confirms anything, so the deletion page can start with it.
  const deletionRefusal = await hasMembership(prisma, user.id) ? membershipRefusal(false).error : null;
  return c.json({ user: userData && { ...userData, emailUndeliverable, stepUpPasskeys, deletionRefusal } });
});

// Global stop control for OAuth tinycloud:manage-key signing. This is kept
// separate from Auto-Sign, which controls the fixed bootstrap allowlist.
accountRouter.get('/tinycloud-manage-key', async (c) => {
  const user = c.get('user');
  const preference = await prisma.user.findUnique({
    where: { id: user.id },
    select: { tinyCloudManageKeyEnabled: true, tinyCloudManageKeyMode: true, tinyCloudManageKeyPolicyEpoch: true },
  });
  if (!preference) return c.json({ error: 'User not found' }, 404);
  return c.json({
    tinyCloudManageKeyEnabled: preference.tinyCloudManageKeyEnabled,
    mode: preference.tinyCloudManageKeyMode,
    policyEpoch: Number(preference.tinyCloudManageKeyPolicyEpoch),
  });
});

// TC-3442: turning TinyCloud signing back on lets apps sign later without a button, so the passkey setting treats it
// as sensitive; the passkey confirms this mode at this policy epoch. Stopping signing never asks.
function manageKeyModePasskeyBinding(mode: string, expectedEpoch: number): ApprovalBinding {
  return { purpose: 'manage_key_mode', requestDigest: approvalRequestDigest(mode, String(expectedEpoch)) };
}

function manageKeyAppPasskeyBinding(clientId: string, expectedEpoch: number): ApprovalBinding {
  return { purpose: 'manage_key_app_enable', requestDigest: approvalRequestDigest(clientId, String(expectedEpoch)) };
}

accountRouter.post('/tinycloud-manage-key/passkey', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { mode?: unknown; expectedEpoch?: unknown } | null;
  if (!isTinyCloudManageKeyMode(body?.mode) || !Number.isSafeInteger(body?.expectedEpoch)) {
    return c.json({ error: 'mode and expectedEpoch are required' }, 400);
  }
  if (body.mode === 'USER_CONTROLLED_EXCLUSIVE') return c.json({ required: false });
  return c.json(await approvalPasskeyOffer(
    prisma, { userId: c.get('user').id, sessionId: c.get('session')?.id ?? null },
    manageKeyModePasskeyBinding(body.mode, body.expectedEpoch as number), 'sensitive',
  ));
});

accountRouter.post('/tinycloud-apps/:clientId/passkey', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { enabled?: unknown; expectedEpoch?: unknown } | null;
  if (typeof body?.enabled !== 'boolean' || !Number.isSafeInteger(body.expectedEpoch)) {
    return c.json({ error: 'enabled and expectedEpoch are required' }, 400);
  }
  if (!body.enabled) return c.json({ required: false });
  return c.json(await approvalPasskeyOffer(
    prisma, { userId: c.get('user').id, sessionId: c.get('session')?.id ?? null },
    manageKeyAppPasskeyBinding(c.req.param('clientId'), body.expectedEpoch as number), 'sensitive',
  ));
});

accountRouter.patch('/tinycloud-manage-key', async (c) => {
  const user = c.get('user');
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  let body: unknown;
  try {
    body = await c.req.json();
  } catch (error) {
    return c.json({ error: error instanceof Error ? error.message : 'Invalid request body' }, 400);
  }
  const error = controlMutationError(body);
  if (error) return c.json({ error }, 400);
  const patch = body as { mode: TinyCloudManageKeyMode; expectedEpoch: number; passkeyAssertion?: unknown };
  if (patch.mode !== 'USER_CONTROLLED_EXCLUSIVE') {
    const passkeyRefusal = await checkApprovalPasskey(
      prisma, { userId: user.id, sessionId: c.get('session')?.id ?? null },
      manageKeyModePasskeyBinding(patch.mode, patch.expectedEpoch), 'sensitive', patch.passkeyAssertion,
    );
    if (passkeyRefusal) return c.json(passkeyRefusal, 403);
  }
  // The assertion is not part of the change: a replay of the same change is recognised whichever assertion it carried.
  const { passkeyAssertion: _assertion, ...request } = patch;
  const result = await changeTinyCloudManageKeyMode(prisma, user.id, {
    mode: patch.mode, expectedEpoch: patch.expectedEpoch, request,
  });
  if (result.kind === 'not_found') return c.json({ error: 'User not found' }, 404);
  if (result.kind === 'stale') return c.json({ error: 'TinyCloud signing policy changed in another session', policyEpoch: result.epoch }, 409);
  if (result.kind === 'invalid_transition') return c.json({ error: 'TinyCloud signing cannot return to app-managed after you take control', policyEpoch: result.epoch }, 409);
  return c.json({ mode: result.mode, policyEpoch: result.epoch, tinyCloudManageKeyEnabled: result.mode !== 'USER_CONTROLLED_EXCLUSIVE' });
});

// Get Auto-Sign preference
accountRouter.get('/auto-sign', async (c) => {
  const user = c.get('user');

  const preference = await prisma.user.findUnique({
    where: { id: user.id },
    select: { autoSignEnabled: true },
  });

  if (!preference) {
    return c.json({ error: 'User not found' }, 404);
  }

  return c.json({ autoSignEnabled: preference.autoSignEnabled });
});

// Update Auto-Sign preference
accountRouter.patch('/auto-sign', async (c) => {
  const user = c.get('user');
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  let patch;

  try {
    patch = parseAutoSignPreferencePatch(await c.req.json());
  } catch (err) {
    return c.json({
      error: err instanceof Error ? err.message : 'Invalid request body',
    }, 400);
  }

  const preference = await prisma.user.update({
    where: { id: user.id },
    data: { autoSignEnabled: patch.autoSignEnabled },
    select: { autoSignEnabled: true },
  });

  return c.json({ autoSignEnabled: preference.autoSignEnabled });
});

// TC-3442: which approvals need a passkey. The mode applies only while the account has a passkey that counts for
// step-up; without one it is NEVER in force and cannot be changed. Asking for the passkey on fewer approvals needs
// an assertion bound to the new mode, so a session alone cannot turn the gate off.
const PASSKEY_APPROVAL_MODE_PURPOSE = 'passkey_approval_mode';
const PASSKEY_APPROVAL_NEEDS_PASSKEY = { error: 'Add a passkey to use this.', code: 'passkey_approval_needs_passkey' } as const;

accountRouter.get('/passkey-approval', async (c) => {
  const userId = c.get('user').id;
  const modes = await passkeyApprovalModes(prisma, userId);
  if (!modes) return c.json({ error: 'User not found' }, 404);
  // Which of the account's passkeys can confirm approvals, so Settings can label each one.
  const passkeys = await prisma.passkey.findMany({
    where: { userId }, select: { id: true, countsForStepUp: true }, orderBy: { createdAt: 'asc' },
  });
  return c.json({ ...modes, passkeys });
});

accountRouter.post('/passkey-approval/options', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { mode?: unknown } | null;
  const mode = parsePasskeyApprovalMode(body?.mode);
  if (!mode) return c.json({ error: 'mode must be ALWAYS, SENSITIVE or NEVER' }, 400);
  const offer = await createApprovalPasskeyChallenge(
    prisma,
    { sessionId: c.get('session').id, userId: c.get('user').id },
    { purpose: PASSKEY_APPROVAL_MODE_PURPOSE, requestDigest: approvalRequestDigest(mode) },
  );
  if (!offer) return c.json(PASSKEY_APPROVAL_NEEDS_PASSKEY, 409);
  return c.json(offer);
});

accountRouter.patch('/passkey-approval', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const body = await c.req.json().catch(() => null) as { mode?: unknown; passkeyAssertion?: unknown } | null;
  const mode = parsePasskeyApprovalMode(body?.mode);
  if (!mode) return c.json({ error: 'mode must be ALWAYS, SENSITIVE or NEVER' }, 400);
  const userId = c.get('user').id;
  const current = await passkeyApprovalModes(prisma, userId);
  if (!current) return c.json({ error: 'User not found' }, 404);
  if (current.stepUpPasskeys === 0) return c.json(PASSKEY_APPROVAL_NEEDS_PASSKEY, 409);
  if (lowersPasskeyApprovalMode(current.mode, mode)) {
    const result = await verifyApprovalPasskey(
      prisma,
      { sessionId: c.get('session').id, userId },
      { purpose: PASSKEY_APPROVAL_MODE_PURPOSE, requestDigest: approvalRequestDigest(mode) },
      body?.passkeyAssertion,
    );
    if (result !== 'verified') {
      const refusal = body?.passkeyAssertion == null ? PASSKEY_APPROVAL_REQUIRED
        : result === 'not_step_up' ? PASSKEY_APPROVAL_NOT_STEP_UP : PASSKEY_APPROVAL_INVALID;
      return c.json(refusal, 403);
    }
  }
  // Changed only from the mode the check above read, so a concurrent change cannot slip past it.
  const updated = await prisma.user.updateMany({
    where: { id: userId, passkeyApprovalMode: current.mode }, data: { passkeyApprovalMode: mode },
  });
  if (updated.count !== 1) {
    return c.json({ error: 'This setting changed in another session. Reload and try again.', code: 'passkey_approval_changed' }, 409);
  }
  return c.json({ ...current, mode, effectiveMode: mode });
});

// List apps with a TinyCloud signing or native delegation consent and the
// user's per-app stop control. The client is resolved from a consent, grant,
// preference or decision; callers cannot create preferences without consent.
accountRouter.get('/tinycloud-apps', async (c) => {
  const user = c.get('user');
  const [consents, preferences, decisions, userPreference, nativeGrants, mcpConsents, identityConsents] = await Promise.all([
    prisma.oauthConsent.findMany({
      where: { userId: user.id, OR: [{ scopes: { has: TINYCLOUD_MANAGE_KEY_SCOPE } }, { scopes: { has: TINYCLOUD_DELEGATION_SCOPE } }] },
      select: { clientId: true, scopes: true },
    }),
    prisma.tinyCloudManageKeyAppPreference.findMany({
      where: { userId: user.id },
      select: { clientId: true, enabled: true, status: true, clientNameSnapshot: true, clientUriSnapshot: true, consentWithdrawnAt: true },
    }),
    prisma.tinyCloudManageKeySigningDecision.findMany({
      where: { userId: user.id }, orderBy: { createdAt: 'desc' }, take: 20,
      select: { clientId: true, allowed: true, reason: true, policyEpoch: true, createdAt: true },
    }),
    prisma.user.findUnique({
      where: { id: user.id }, select: { tinyCloudManageKeyMode: true, tinyCloudManageKeyPolicyEpoch: true },
    }),
    prisma.tinyCloudNativeGrant.groupBy({ by: ['clientId'], where: { userId: user.id, status: 'ACTIVE' }, _count: { id: true } }),
    // MCP consents are listed separately; they never add entries to `apps`.
    prisma.oauthConsent.findMany({
      where: { userId: user.id, scopes: { has: TINYCLOUD_MCP_SCOPE } },
      orderBy: { createdAt: 'desc' },
      select: { id: true, clientId: true, scopes: true, createdAt: true },
    }),
    // Identity-only consents are visible and disconnectable without signing access.
    prisma.oauthConsent.findMany({
      where: { userId: user.id, scopes: { has: TINYCLOUD_IDENTITY_SCOPE } },
      orderBy: { createdAt: 'desc' },
      select: { id: true, clientId: true, scopes: true, createdAt: true },
    }),
  ]);
  const clientIds = [...new Set([
    ...consents.map((consent) => consent.clientId),
    ...preferences.map((preference) => preference.clientId),
    ...decisions.map((decision) => decision.clientId),
    ...nativeGrants.map((grant) => grant.clientId),
  ])];
  const clientLookupIds = [...new Set([
    ...clientIds,
    ...mcpConsents.map((consent) => consent.clientId),
    ...identityConsents.map((consent) => consent.clientId),
  ])];
  const clients = clientLookupIds.length === 0 ? [] : await prisma.oauthClient.findMany({
    where: { clientId: { in: clientLookupIds } },
    select: { clientId: true, name: true, uri: true, icon: true, disabled: true },
  });
  const clientById = new Map(clients.map((client) => [client.clientId, client]));
  const consentIds = new Set(consents.map((consent) => consent.clientId));
  return c.json({
    apps: clientIds.map((clientId) => {
      const preference = preferences.find((candidate) => candidate.clientId === clientId);
      const client = clientById.get(clientId);
      const nativeDelegation = consents.some((consent) => consent.clientId === clientId && consent.scopes.includes(TINYCLOUD_DELEGATION_SCOPE));
      const blocked = preference?.enabled === false || preference?.status === 'DISABLED';
      return {
        kind: 'tinycloud' as const,
        clientId,
        name: client?.name || preference?.clientNameSnapshot || clientId,
        uri: client?.uri || preference?.clientUriSnapshot || null,
        icon: client?.icon || null,
        disabled: client?.disabled ?? true,
        nativeDelegation,
        activeNativeGrants: nativeGrants.find((grant) => grant.clientId === clientId)?._count.id ?? 0,
        enabled: nativeDelegation
          ? userPreference?.tinyCloudManageKeyMode !== 'USER_CONTROLLED_EXCLUSIVE' && consentIds.has(clientId) && !blocked
          : userPreference?.tinyCloudManageKeyMode === 'APP_MANAGED'
          ? consentIds.has(clientId) && !(preference?.enabled === false || preference?.status === 'DISABLED')
          : preference?.enabled === true && preference.status === 'ENABLED' && consentIds.has(clientId),
        status: consentIds.has(clientId) ? (preference?.status ?? (nativeDelegation ? 'ENABLED' : 'PENDING_USER_APPROVAL')) : 'CONSENT_WITHDRAWN',
      };
    }),
    mcpApps: mcpConsents.map((consent) => {
      const client = clientById.get(consent.clientId);
      return {
        kind: 'mcp' as const,
        consentId: consent.id,
        clientId: consent.clientId,
        name: client?.name || consent.clientId,
        uri: client?.uri || null,
        host: hostnameOf(client?.uri),
        icon: client?.icon || null,
        connectedAt: consent.createdAt.toISOString(),
        scopes: consent.scopes,
      };
    }),
    identityApps: identityConsents.map((consent) => {
      const client = clientById.get(consent.clientId);
      return {
        kind: 'identity' as const,
        consentId: consent.id,
        clientId: consent.clientId,
        name: client?.name || consent.clientId,
        uri: client?.uri || null,
        host: hostnameOf(client?.uri),
        icon: client?.icon || null,
        connectedAt: consent.createdAt.toISOString(),
        scopes: consent.scopes,
      };
    }),
    activity: decisions.map((decision) => {
      const client = clientById.get(decision.clientId);
      const preference = preferences.find((candidate) => candidate.clientId === decision.clientId);
      return {
        ...decision,
        clientName: client?.name || preference?.clientNameSnapshot || decision.clientId,
        policyEpoch: Number(decision.policyEpoch),
      };
    }),
    mode: userPreference?.tinyCloudManageKeyMode ?? 'APP_MANAGED',
    policyEpoch: Number(userPreference?.tinyCloudManageKeyPolicyEpoch ?? BigInt(0)),
  });
});

accountRouter.patch('/tinycloud-apps/:clientId', async (c) => {
  const user = c.get('user');
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  let body: unknown;
  try {
    body = await c.req.json();
  } catch (error) {
    return c.json({ error: error instanceof Error ? error.message : 'Invalid request body' }, 400);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) return c.json({ error: 'Request body must be an object' }, 400);
  const patch = body as { enabled?: unknown; expectedEpoch?: unknown; confirmation?: unknown; passkeyAssertion?: unknown };
  if (typeof patch.enabled !== 'boolean' || !Number.isSafeInteger(patch.expectedEpoch) || (patch.expectedEpoch as number) < 0) {
    return c.json({ error: 'enabled and expectedEpoch are required' }, 400);
  }
  const clientId = c.req.param('clientId');
  // TC-3442: enabling an app lets it sign later without a button, so the passkey setting treats it as sensitive.
  // Disabling never asks.
  if (patch.enabled) {
    const passkeyRefusal = await checkApprovalPasskey(
      prisma, { userId: user.id, sessionId: c.get('session')?.id ?? null },
      manageKeyAppPasskeyBinding(clientId, patch.expectedEpoch as number), 'sensitive', patch.passkeyAssertion,
    );
    if (passkeyRefusal) return c.json(passkeyRefusal, 403);
  }
  const { passkeyAssertion: _assertion, confirmation: _confirmation, ...request } = patch;
  const result = await changeTinyCloudManageKeyGrant(prisma, user.id, clientId, {
    enabled: patch.enabled, expectedEpoch: patch.expectedEpoch as number, request,
  });
  if (result.kind === 'not_found') return c.json({ error: 'User not found' }, 404);
  if (result.kind === 'missing_consent') return c.json({ error: 'TinyCloud signing consent not found' }, 404);
  if (result.kind === 'stale') return c.json({ error: 'TinyCloud signing policy changed in another session', policyEpoch: result.epoch }, 409);
  return c.json({ clientId, enabled: result.grant.enabled, status: result.grant.status, policyEpoch: result.epoch });
});

// Disconnect withdraws the OAuth consent. The database withdrawal trigger
// increments its generation, revokes every native grant for this app, and
// deletes their tokens in the same transaction.
accountRouter.delete('/tinycloud-apps/:clientId', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const userId = c.get('user').id;
  const clientId = c.req.param('clientId');
  const removed = await prisma.oauthConsent.deleteMany({ where: {
    userId, clientId, scopes: { has: TINYCLOUD_DELEGATION_SCOPE },
  } });
  if (removed.count === 0) return c.json({ error: 'TinyCloud app consent not found' }, 404);
  return c.json({ clientId, disconnected: true });
});

// Disconnect an MCP app. The consent row is withdrawn exactly as in the delete
// above (the database trigger bumps the consent generation and revokes native
// grants and their tokens). The provider's refresh grant never re-checks
// consent, so this branch also deletes the user's access and refresh token rows
// for the client in the same transaction; the consent is unique per user and
// client. The consent is addressed by id, must belong to the signed-in user, and
// must carry the MCP scope.
accountRouter.delete('/tinycloud-apps/mcp/:consentId', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const userId = c.get('user').id;
  const consentId = c.req.param('consentId');
  const mine = { id: consentId, userId, scopes: { has: TINYCLOUD_MCP_SCOPE } };
  const disconnected = await prisma.$transaction(async (tx) => {
    const consent = await tx.oauthConsent.findFirst({ where: mine, select: { clientId: true } });
    if (!consent) return false;
    // Consent first, matching the trigger's lock order (consent, then tokens).
    const removed = await tx.oauthConsent.deleteMany({ where: mine });
    if (removed.count !== 1) return false;
    await tx.oauthAccessToken.deleteMany({ where: { userId, clientId: consent.clientId } });
    await tx.oauthRefreshToken.deleteMany({ where: { userId, clientId: consent.clientId } });
    await endMcpConnections(tx, userId, { clientId: consent.clientId });
    return true;
  });
  if (!disconnected) return c.json({ error: 'Connected MCP app not found' }, 404);
  return c.json({ consentId, disconnected: true });
});
// Disconnect an identity-only app and invalidate both provider token types.
accountRouter.delete('/tinycloud-apps/identity/:consentId', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const userId = c.get('user').id;
  const consentId = c.req.param('consentId');
  const mine = { id: consentId, userId, scopes: { has: TINYCLOUD_IDENTITY_SCOPE } };
  const disconnected = await prisma.$transaction(async (tx) => {
    const consent = await tx.oauthConsent.findFirst({ where: mine, select: { clientId: true } });
    if (!consent) return false;
    const removed = await tx.oauthConsent.deleteMany({ where: mine });
    if (removed.count !== 1) return false;
    await tx.oauthAccessToken.deleteMany({ where: { userId, clientId: consent.clientId } });
    await tx.oauthRefreshToken.deleteMany({ where: { userId, clientId: consent.clientId } });
    return true;
  });
  if (!disconnected) return c.json({ error: 'Connected identity app not found' }, 404);
  return c.json({ consentId, disconnected: true });
});

function hostnameOf(uri: string | null | undefined): string | null {
  if (!uri) return null;
  try { return new URL(uri).hostname || null; } catch { return null; }
}

const EMAIL_STEP_UP_REQUIRED = {
  error: 'Verify with an email code again to continue',
  code: 'email_step_up_required',
} as const;

/**
 * Deletion refused because some renewal leases are still on. A wallet-signed lease needs that wallet's
 * signature, so the owner stops it from Settings first; any other lease is retried by deleting again.
 */
function renewalLeasesNotStopped(c: Context<SessionContext>, notStopped: LeaseRevocationReport['notStopped']) {
  const walletRequired = notStopped.filter((lease) => lease.reason === 'wallet_required').length;
  return c.json({
    error: walletRequired > 0
      ? 'Some renewing permissions need your wallet to stop. Stop them under Renewing permissions in Settings, then delete your account. Nothing was deleted.'
      : "OpenKey couldn't stop renewal for every permission. Nothing was deleted. Try again.",
    code: 'renewal_leases_not_stopped',
    walletRequired,
    nodeUnavailable: notStopped.length - walletRequired,
  }, 409);
}

/** Deletion refused because a stored biometric template could not be confirmed erased. Details: TC-4609. */
function biometricsNotPurged(c: Context<SessionContext>) {
  return c.json({
    error: "OpenKey couldn't confirm your stored voice template was erased. Nothing was deleted. Try again.",
    code: 'biometric_purge_failed',
  }, 409);
}

/** Active, revoked and expired ones alike: membership rows are kept for good, and so is the account they refer to. */
async function hasMembership(db: Pick<PrismaClient, 'organizationMembership'>, userId: string): Promise<boolean> {
  return await db.organizationMembership.count({ where: { userId } }) > 0;
}

/** `late`: the first steps have already run, so the answer makes no promise about them. */
function membershipRefusal(late: boolean) {
  return {
    error: [
      "This account can't be deleted yet, because it is or once was a member of an organization in the OpenKey Console. We're working on it.",
      late ? 'No deletion is scheduled.' : "OpenKey hasn't deleted or changed anything, and no deletion is scheduled.",
      "If you came from TinyCloud One, it may already have removed recordings or transcripts held by its recording services. It may also have removed Fireflies import permissions and any Fireflies sign-in saved on One's server. This step doesn't delete copies saved in TinyCloud or audio still on your device.",
      'Questions? Write to team@tinycloud.xyz.',
    ].join('\n\n'),
    code: 'organization_membership_exists',
  } as const;
}

// Delete account permanently
// Requires: cookie session from an OpenKey origin, typed confirmation, and a
// fresh step-up on this session: a verification by a passkey that counts for
// step-up when the user has one, else a deletion-purpose email code. A passkey
// that does not count (enrolled by email while another counted) never forces
// or satisfies the passkey path. After commit, every stored Apple refresh token
// is revoked with its issuing client; a revoke failure never restores the account.
accountRouter.post('/delete', async (c) => {
  const user = c.get('user');
  const sessionId = c.get('session').id;
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const passkeyStepUp = await prisma.passkey.count({ where: { userId: user.id, countsForStepUp: true } }) > 0;
  if (passkeyStepUp) {
    const stale = await requireFreshPasskey(c, ACCOUNT_DELETE_PASSKEY_MAX_AGE_MS, prisma);
    if (stale) return stale;
  } else if (!await hasFreshDeleteStepUp(prisma, sessionId)) {
    return c.json(EMAIL_STEP_UP_REQUIRED, 403);
  }
  const body = await c.req.json<{
    confirmation: string; // Must be "DELETE MY ACCOUNT"
  }>();

  // Verify typed confirmation
  if (body.confirmation !== 'DELETE MY ACCOUNT') {
    return c.json({
      error: 'Invalid confirmation',
      message: 'Please type "DELETE MY ACCOUNT" exactly to confirm',
    }, 400);
  }

  // Ownership blocks deletion; refuse before destructive lease or biometric cleanup
  // (the transaction below still re-checks under FOR UPDATE).
  if (await prisma.keyGrant.count({ where: { granteeUserId: user.id, role: 'OWNER', revokedAt: null } }) > 0) {
    return c.json({ error: 'Account owns an organization key', message: 'Accounts holding an active organization key grant cannot be deleted' }, 409);
  }

  if (await hasMembership(prisma, user.id)) return c.json(membershipRefusal(false), 409);

  // Stop every renewal lease before the keys go (TC-2946): once they are deleted nobody can revoke a lease
  // OpenKey signed, and the node would keep renewing its grant. A lease counts as stopped only when its node
  // confirmed; any other outcome deletes nothing, and a retry sends the ones still open again.
  const leases = await revokeRenewalLeases(prisma, user.id, { kind: 'all', includeNativeStops: true });
  if (leases.notStopped.length > 0) return renewalLeasesNotStopped(c, leases.notStopped);

  // Erase any stored biometric template before the account goes (TC-4609): revoke its live delegations, have
  // the node confirm erasure, then record `template_purged`. No enrollment means no network call. Any failure
  // deletes nothing; a retry runs it again.
  try {
    await purgeBiometricsForAccountDeletion(prisma, user.id);
  } catch (error) {
    if (!(error instanceof BiometricRetentionError)) throw error;
    return biometricsNotPurged(c);
  }

  // Count and delete every user key. TC-488 removed tenant-managed keys.
  const keyCount = await prisma.ethereumKey.count({
    where: personalKeyWhere(user.id),
  });

  // Delete all user data in transaction
  let appleTokens: { refreshToken: string | null; appleClientId: string | null }[] | 'PASSKEY' | 'EMAIL' | 'LEASES' | 'BIOMETRICS' | 'OWNER' | 'MEMBER';
  try { appleTokens = await prisma.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM "user" WHERE id = ${user.id} FOR UPDATE`;
    // A lease approved since the revocations above would outlive the keys; a retry stops it first.
    if (await tx.renewalLease.count({ where: liveLeaseWhere(user.id, { kind: 'all', includeNativeStops: true }, new Date()) }) > 0) return 'LEASES';
    // A biometric release granted since the purge above would leave a template behind; a retry erases it first.
    if (await hasPendingBiometricEnrollment(tx, user.id)) return 'BIOMETRICS';
    const activeOwnerGrants = await tx.keyGrant.count({ where: { granteeUserId: user.id, role: 'OWNER', revokedAt: null } });
    if (activeOwnerGrants > 0) return 'OWNER';
    if (await hasMembership(tx, user.id)) return 'MEMBER';
    if (!passkeyStepUp) {
      // A passkey that counts, enrolled since the check, needs the passkey
      // step-up instead; the deletion code is spent only by a deletion that commits.
      if (await tx.passkey.count({ where: { userId: user.id, countsForStepUp: true } }) > 0) return 'PASSKEY';
      if (!await consumeDeleteStepUp(tx, sessionId)) return 'EMAIL';
    }
    // Read under the user lock, before the rows go: the issuing client is
    // needed to revoke each Apple refresh token after commit.
    const stored = await tx.account.findMany({
      where: { userId: user.id, providerId: 'apple', refreshToken: { not: null } },
      select: { refreshToken: true, appleClientId: true },
    });

    // Organisation ownership blocks deletion; ADMIN grants are revoked and detached.
    await tx.keyGrant.updateMany({
      where: { granteeUserId: user.id, role: 'ADMIN', revokedAt: null },
      data: { revokedAt: new Date(), revokedByUserId: user.id, granteeUserId: null },
    });
    await tx.keyGrant.updateMany({
      where: { granteeUserId: user.id, revokedAt: { not: null } }, data: { granteeUserId: null },
    });

    // Delete all ethereum keys (sealed blobs will be unrecoverable)
    await tx.ethereumKey.deleteMany({ where: personalKeyWhere(user.id) });

    // Delete all passkeys
    await tx.passkey.deleteMany({ where: { userId: user.id } });

    // Delete all sessions
    await tx.session.deleteMany({ where: { userId: user.id } });

    // Delete all accounts (OAuth)
    await tx.account.deleteMany({ where: { userId: user.id } });

    // Delete all verifications
    await tx.verification.deleteMany({ where: { userId: user.id } });

    // Finally delete the user
    await tx.user.delete({ where: { id: user.id } });
    return stored;
  }); } catch (error) {
    const unavailable = nativeDelegationLockResponse(error);
    if (unavailable) return unavailable;
    throw error;
  }
  if (appleTokens === 'OWNER') return c.json({ error: 'Account owns an organization key', message: 'Accounts holding an active organization key grant cannot be deleted' }, 409);
  if (appleTokens === 'MEMBER') return c.json(membershipRefusal(true), 409);
  if (appleTokens === 'PASSKEY') return c.json(ACCOUNT_PASSKEY_STEP_UP_REQUIRED, 403);
  if (appleTokens === 'EMAIL') return c.json(EMAIL_STEP_UP_REQUIRED, 403);
  if (appleTokens === 'LEASES') return c.json({ error: 'A permission started renewing meanwhile. Nothing was deleted. Try again.', code: 'renewal_leases_not_stopped' }, 409);
  if (appleTokens === 'BIOMETRICS') return biometricsNotPurged(c);

  await revokeStoredAppleTokens(appleTokens);

  return c.json({
    success: true,
    message: 'Account permanently deleted',
    keysDeleted: keyCount,
  });
});

// Email-confirmed account deletion is not implemented. Say so rather than
// claiming an email was sent (TC-689).
accountRouter.post('/delete/request', (c) => {
  return c.json({ error: 'Email-confirmed account deletion is not implemented' }, 501);
});
