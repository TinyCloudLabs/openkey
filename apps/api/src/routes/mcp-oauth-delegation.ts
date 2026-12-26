// Browser-authenticated routes for single-approval hosted MCP OAuth consent (TC-2170).
//
//   POST /api/oauth/mcp-delegation/prepare — verifies the signed oauth_query, fetches the tenant's
//     public session key from the registered MCP resource server, prepares the exact ReCap SIWE
//     message, and returns a plain-English summary plus passkey challenge if required.
//   POST /api/oauth/mcp-delegation/approve — consumes the one-time preparation context, checks
//     passkey approval when required, signs the delegation (and optional renewal lease), activates
//     best-effort on the TinyCloud node, and stores the signed grant in `mcp_oauth_grant`.
//
// `{ supported: false }` means the consent page keeps the two-step way: the MCP server sends the owner an
// approval link on the first tool call.

import { randomBytes } from 'node:crypto';
import { Hono, type MiddlewareHandler } from 'hono';
import { Prisma, type PrismaClient } from '@openkey/db';
import { completeSessionSetup } from '@tinycloud/node-sdk-wasm';
import { getAddress } from 'viem';
import type { SessionContext } from '../middleware/session';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { rejectNonBrowserControlRequest } from '../middleware/browser-control';
import { primaryKeyWhere } from '../services/primary-key';
import { signManagedKey } from '../services/managed-key-signing';
import { reviewerForUser } from '../services/reviewer-accounts';
import { prepareDelegationSession, type PrepareDelegationSessionResult } from './delegate-session';
import {
  FLOW_PASSKEY_HEADER,
  approvalPasskeyOfferInFlow,
  approvalRequestDigest,
  checkApprovalPasskeySpendingFlow,
  messageApprovalSensitivity,
  webFlowIdFromHeader,
  type ApprovalBinding,
} from '../services/approval-passkey';
import { messageApprovalSummary, ownPageCaller, type ApprovalStepUpContext } from '../services/approval-step-up';
import { renewalHostAllowed, renewalLeasesEnabled } from '../services/renewal-lease';
import { WEB_SESSION_ABSOLUTE_CAP_SECONDS } from '../services/session-cap';
import { setUpSignInLease } from '../services/signin-renewal';
import { scheduleDefaultTinyCloudAccountForUser } from '../services/default-tinycloud-account';
import { ownerChoseOwnNode, TINYCLOUD_BOOTSTRAP_VERSION, trustedTinyCloudBootstrapHost } from '../services/tinycloud-bootstrap';
import { canonicalTrustedTinyCloudHost } from '../services/tinycloud-hosts';
import { activateSessionWithinTimeout } from '../services/tinycloud-node-timeouts';
import {
  describeMcpOAuthPermissions,
  fetchMcpTenantSessionKey,
  isRegisteredMcpResource,
  verifySignedMcpOAuthQuery,
  type ValidatedMcpSessionKeyAsk,
} from '../services/mcp-oauth-delegation';
import { log, logError } from '../log';

const PREPARATION_TTL_MS = 5 * 60_000;
const MAX_PENDING_PREPARATIONS = 2_048;
/** How long Allow waits for the spaces of an account that is still being set up, straight from sign-up. */
const ACCOUNT_SETUP_WAIT_MS = 8_000;
const ACCOUNT_SETUP_POLL_MS = 500;
const PREPARATION_EXPIRED = { error: 'This request expired. Tap Allow again.', code: 'preparation_expired' } as const;

interface PendingMcpOAuthPreparation {
  readonly id: string;
  readonly userId: string;
  readonly sessionId: string;
  readonly clientId: string;
  readonly resource: string;
  readonly ask: ValidatedMcpSessionKeyAsk;
  readonly address: string;
  readonly keyId: string;
  readonly prepared: PrepareDelegationSessionResult['prepared'];
  /** Present when the consent page offers renewal. */
  readonly leaseLifetimeSeconds?: number;
  readonly binding: ApprovalBinding;
  readonly expiresAtMs: number;
}

export interface McpOAuthDelegationRouterDeps {
  readonly prisma: PrismaClient;
  readonly issuer: string;
  readonly authSecret: string;
  readonly validAudiences: readonly string[];
  readonly signJwt: (payload: Record<string, unknown>) => Promise<string>;
  readonly fetchImpl?: typeof fetch;
  readonly signSiwe?: (key: { id: string; userId: string | null; sealingContext: string | null; sealedBlob: string }, message: string) => Promise<string>;
  readonly activateSession?: (host: string, delegationHeader: { Authorization: string }) => Promise<{ success: boolean; skipped?: string[] }>;
  readonly accountSetup?: (keyId: string, nodeHost: string) => Promise<'complete' | 'in_progress' | null>;
  readonly now?: () => number;
  readonly sessionMiddleware?: MiddlewareHandler<SessionContext>;
}

/** Where the key's account setup on TinyCloud hosting stands; null for none, another node or an owner on their own. */
async function accountSetupOnNode(prisma: PrismaClient, keyId: string, nodeHost: string): Promise<'complete' | 'in_progress' | null> {
  const host = canonicalTrustedTinyCloudHost(nodeHost, trustedTinyCloudBootstrapHost());
  if (!host || await ownerChoseOwnNode(prisma, keyId)) return null;
  const state = await prisma.tinyCloudBootstrapState.findUnique({
    where: {
      keyId_chainId_tinycloudHost_bootstrapVersion: {
        keyId, chainId: 1, tinycloudHost: host, bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION,
      },
    },
    select: { status: true },
  });
  return state?.status === 'complete' || state?.status === 'in_progress' ? state.status : null;
}

function approvalStepUp(
  clientId: string, siwe: string, address: string, stepUpId: unknown, userAgent: string | undefined,
): ApprovalStepUpContext {
  return {
    // MCP apps register themselves, so OpenKey can't stand behind their name: they can step up, never skip.
    caller: () => ownPageCaller('mcp-oauth', clientId),
    summary: () => messageApprovalSummary(siwe, address),
    stepUpId,
    userAgent,
  };
}

export function createMcpOAuthDelegationRouter(deps: McpOAuthDelegationRouterDeps): Hono<SessionContext> {
  const { prisma, issuer, authSecret, validAudiences, signJwt } = deps;
  const now = deps.now ?? Date.now;
  const doSign = deps.signSiwe ?? ((key, message) => signManagedKey(key, key.sealedBlob, message));
  const doActivate = deps.activateSession ?? activateSessionWithinTimeout;
  const accountSetup = deps.accountSetup ?? ((keyId, nodeHost) => accountSetupOnNode(prisma, keyId, nodeHost));

  /**
   * Registers the signed grant at its node, waiting for spaces the account setup is still creating. Best effort: the
   * MCP server registers the same grant again when it collects it.
   */
  async function activate(prep: PendingMcpOAuthPreparation, delegationHeader: { Authorization: string }): Promise<void> {
    const deadline = Date.now() + ACCOUNT_SETUP_WAIT_MS;
    try {
      for (;;) {
        const result = await doActivate(prep.ask.nodeHost, delegationHeader);
        if (!result.skipped?.length || Date.now() >= deadline) return;
        if (await accountSetup(prep.keyId, prep.ask.nodeHost) !== 'in_progress') return;
        await Bun.sleep(ACCOUNT_SETUP_POLL_MS);
      }
    } catch (error) {
      logError('warn', 'delegate_session_activation_failed', error);
    }
  }

  const pending = new Map<string, PendingMcpOAuthPreparation>();

  function sweepExpired(atMs: number) {
    for (const [id, entry] of pending) {
      if (entry.expiresAtMs <= atMs) pending.delete(id);
    }
    if (pending.size > MAX_PENDING_PREPARATIONS) {
      const oldest = [...pending.entries()].sort((a, b) => a[1].expiresAtMs - b[1].expiresAtMs);
      for (const [id] of oldest.slice(0, pending.size - MAX_PENDING_PREPARATIONS)) pending.delete(id);
    }
  }

  const router = new Hono<SessionContext>();
  if (deps.sessionMiddleware) {
    router.use('*', requireAccountOriginForBearer);
    router.use('*', deps.sessionMiddleware);
  }

  router.post('/prepare', async (c) => {
    const rejected = rejectNonBrowserControlRequest(c);
    if (rejected) return rejected;

    const userId = c.get('user').id;
    const sessionId = c.get('session').id;
    const body = await c.req.json().catch(() => null) as { oauth_query?: unknown } | null;
    const atMs = now();
    const verified = await verifySignedMcpOAuthQuery(body?.oauth_query, authSecret, atMs);
    if (!verified) return c.json({ supported: false, reason: 'invalid_oauth_query' });
    if (!await isRegisteredMcpResource(prisma, verified.resource, validAudiences)) {
      return c.json({ supported: false, reason: 'unregistered_resource' });
    }
    // App-review accounts sign only what their own checks allow, and the two-step way applies those.
    if (await reviewerForUser(prisma, userId)) return c.json({ supported: false, reason: 'reviewer' });

    const key = await prisma.ethereumKey.findFirst({
      where: primaryKeyWhere(userId),
      select: { id: true, address: true, sealedBlob: true },
    });
    if (!key?.sealedBlob) return c.json({ supported: false, reason: 'no_managed_key' });

    const fetched = await fetchMcpTenantSessionKey({
      resource: verified.resource,
      userId,
      issuer,
      signJwt,
      fetchImpl: deps.fetchImpl,
      nowSeconds: () => Math.floor(atMs / 1000),
    });
    if (!fetched.supported) {
      if (fetched.reason !== 'unsupported') log('warn', 'mcp_oauth_session_key_failed', fetched.reason);
      return c.json({ supported: false, reason: fetched.reason });
    }
    const { ask } = fetched;
    // The grant names spaces its node must host. An account never set up on TinyCloud hosting (its owner chose their
    // own node, or turned Auto-Sign off) keeps the two-step way, which handles both.
    if (!await accountSetup(key.id, ask.nodeHost)) {
      scheduleDefaultTinyCloudAccountForUser(prisma, userId);
      return c.json({ supported: false, reason: 'account_not_set_up' });
    }

    const leaseLifetimeSeconds = renewalLeasesEnabled() && renewalHostAllowed(ask.nodeHost) ? ask.leaseLifetimeSeconds : undefined;
    const address = getAddress(key.address);
    const { prepared } = prepareDelegationSession({
      address,
      chainId: 1,
      prefix: 'account',
      jwk: ask.sessionJwk,
      permissions: ask.permissions.map((p) => ({ service: p.service, space: p.space, path: p.path, actions: [...p.actions] })),
      expiryMs: ask.grantLifetimeSeconds * 1000,
      issuedAt: new Date(atMs),
    });

    const id = randomBytes(24).toString('base64url');
    const binding: ApprovalBinding = {
      purpose: `mcp-oauth:${id}`,
      requestDigest: approvalRequestDigest(
        userId, verified.clientId, verified.resource, ask.sessionDid, prepared.siwe, String(leaseLifetimeSeconds ?? 0),
      ),
    };
    sweepExpired(atMs);
    pending.set(id, {
      id,
      userId,
      sessionId,
      clientId: verified.clientId,
      resource: verified.resource,
      ask,
      address,
      keyId: key.id,
      prepared,
      ...(leaseLifetimeSeconds === undefined ? {} : { leaseLifetimeSeconds }),
      binding,
      expiresAtMs: now() + PREPARATION_TTL_MS,
    });

    // A passkey sign-in that led to this consent page covers its Allow, as on the web sign pages.
    const passkey = await approvalPasskeyOfferInFlow(
      prisma,
      { userId, sessionId },
      binding,
      messageApprovalSensitivity(prepared.siwe, address),
      webFlowIdFromHeader(c.req.header(FLOW_PASSKEY_HEADER)),
      undefined,
      undefined,
      { stepUp: approvalStepUp(verified.clientId, prepared.siwe, address, undefined, c.req.header('user-agent')) },
    );

    return c.json({
      supported: true,
      contextToken: id,
      sessionDid: ask.sessionDid,
      permissionLines: describeMcpOAuthPermissions(ask.permissions),
      ...(leaseLifetimeSeconds === undefined ? {} : { leaseLifetimeSeconds }),
      passkey,
    });
  });

  router.post('/approve', async (c) => {
    const rejected = rejectNonBrowserControlRequest(c);
    if (rejected) return rejected;

    const userId = c.get('user').id;
    const sessionId = c.get('session').id;
    const body = await c.req.json().catch(() => null) as {
      contextToken?: unknown;
      renew?: unknown;
      passkeyAssertion?: unknown;
      approvalStepUpId?: unknown;
    } | null;

    const contextToken = typeof body?.contextToken === 'string' ? body.contextToken : '';
    const prep = pending.get(contextToken);
    const atMs = now();
    if (!prep || prep.expiresAtMs <= atMs || prep.userId !== userId || prep.sessionId !== sessionId) {
      return c.json(PREPARATION_EXPIRED, 409);
    }

    const { siwe } = prep.prepared;
    const gate = await checkApprovalPasskeySpendingFlow(
      prisma,
      { userId, sessionId },
      prep.binding,
      messageApprovalSensitivity(siwe, prep.address),
      body?.passkeyAssertion,
      webFlowIdFromHeader(c.req.header(FLOW_PASSKEY_HEADER)),
      undefined,
      undefined,
      { stepUp: approvalStepUp(prep.clientId, siwe, prep.address, body?.approvalStepUpId, c.req.header('user-agent')) },
    );
    if (gate.refusal) return c.json(gate.refusal, 403);

    // Single-use consume after passkey check passes so a cancelled passkey prompt can be retried.
    if (!pending.delete(contextToken)) return c.json(PREPARATION_EXPIRED, 409);

    try {
      const key = await prisma.ethereumKey.findFirst({
        where: { ...primaryKeyWhere(userId), id: prep.keyId },
        select: { id: true, userId: true, sealedBlob: true, sealingContext: true },
      });
      if (!key?.sealedBlob) throw new Error('Managed signing key not found');
      const signer = { ...key, sealedBlob: key.sealedBlob };
      const signature = await doSign(signer, siwe);
      const signed = completeSessionSetup({ ...prep.prepared, signature });

      await activate(prep, signed.delegationHeader);

      let renewal: Prisma.InputJsonObject | undefined;
      if (body?.renew === true && prep.leaseLifetimeSeconds !== undefined) {
        try {
          // Recorded like every other lease, so Settings lists and stops it. It names no session: signing out of
          // OpenKey does not end an MCP connection. The MCP server has the node admit it.
          const lease = await setUpSignInLease(prisma, {
            userId,
            sessionId: null,
            host: prep.ask.nodeHost,
            jwk: prep.ask.sessionJwk,
            spaceId: signed.spaceId,
            signedMessage: siwe,
            signature,
            leaseLifetimeSeconds: prep.leaseLifetimeSeconds,
            sensitiveConfirmed: false,
            signOwner: (message) => doSign(signer, message),
          });
          if ('renewal' in lease) {
            // The signed lease stays only in its encrypted record; the grant route reads it back from there.
            const { leaseAuthorization: _signedLease, nodeIdentity, ...receipt } = lease.renewal.receipt;
            renewal = { ...lease.renewal, receipt: { ...receipt, nodeIdentity: { ...nodeIdentity } } };
          }
        } catch (error) {
          // The 30-day grant itself is signed and valid; it ends without renewing.
          logError('warn', 'mcp_oauth_grant_failed', error);
        }
      }

      const session = await prisma.session.findFirst({ where: { id: sessionId, userId }, select: { createdAt: true } });
      if (!session) throw new Error('The approving session ended');
      const connectionEndsMs = session.createdAt.getTime() + WEB_SESSION_ABSOLUTE_CAP_SECONDS * 1000;
      const grant = {
        sessionId,
        sessionDid: prep.ask.sessionDid,
        ownerDid: `did:pkh:eip155:1:${prep.address}`,
        delegation: {
          delegationHeader: { ...signed.delegationHeader },
          delegationCid: signed.delegationCid,
          spaceId: signed.spaceId,
          verificationMethod: signed.verificationMethod,
          address: prep.address,
          chainId: 1,
          siwe,
          signature,
        },
        renewal: renewal ?? Prisma.DbNull,
        approvedAt: new Date(atMs),
        // Collectable no longer than the connection lasts, which ends 30 days after the sign-in that approves it.
        expiresAt: new Date(Math.min(atMs + prep.ask.grantLifetimeSeconds * 1000, connectionEndsMs)),
      };
      await prisma.mcpOAuthGrant.deleteMany({ where: { expiresAt: { lte: new Date(atMs) } } });
      const app = { userId, clientId: prep.clientId, resource: prep.resource };
      await prisma.mcpOAuthGrant.upsert({
        where: { userId_clientId_resource: app },
        create: { ...app, ...grant },
        update: grant,
      });

      return c.json({ ok: true });
    } catch (error) {
      logError('error', 'mcp_oauth_grant_failed', error);
      return c.json({ error: 'Could not approve TinyCloud access.', code: 'mcp_oauth_grant_failed' }, 500);
    }
  });

  return router;
}
