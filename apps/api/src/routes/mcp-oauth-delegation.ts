// Browser-authenticated routes for single-approval hosted MCP OAuth consent (TC-2170).
//
//   POST /api/oauth/mcp-delegation/prepare — verifies the signed oauth_query, fetches the tenant's
//     public session key from the registered MCP resource server, prepares the exact ReCap SIWE
//     message, and returns a plain-English summary plus passkey challenge if required.
//   POST /api/oauth/mcp-delegation/approve — consumes the one-time preparation context, checks
//     passkey approval when required, signs the delegation (and optional renewal lease), activates
//     best-effort on the TinyCloud node, and stores the signed grant in `mcp_oauth_grant`.

import { createHash, randomBytes } from 'node:crypto';
import { Hono, type MiddlewareHandler } from 'hono';
import { Prisma, type PrismaClient } from '@openkey/db';
import { completeSessionSetup } from '@tinycloud/node-sdk-wasm';
import { activateSessionWithHost } from '@tinycloud/sdk-core';
import { getAddress } from 'viem';
import type { SessionContext } from '../middleware/session';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { rejectNonBrowserControlRequest } from '../middleware/browser-control';
import { primaryKeyWhere } from '../services/primary-key';
import { signManagedKey } from '../services/managed-key-signing';
import { hasAcceptedTerms, termsRequired } from '../services/terms';
import { reviewerForUser, REVIEWER_MAX_SECONDS } from '../services/reviewer-accounts';
import { prepareDelegationSession, type PrepareDelegationSessionResult } from './delegate-session';
import {
  approvalPasskeyOfferInFlow,
  checkApprovalPasskeyInFlow,
  messageApprovalSensitivity,
  type ApprovalBinding,
} from '../services/approval-passkey';
import {
  admitLease,
  prepareRenewalStage,
  renewalHostAllowed,
  renewalLeasesEnabled,
  signLease,
  type ApprovalResultRenewal,
} from '../services/renewal-lease';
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
const ACTIVATION_TIMEOUT_MS = 5_000;

interface PendingMcpOAuthPreparation {
  readonly id: string;
  readonly userId: string;
  readonly clientId: string;
  readonly resource: string;
  readonly ask: ValidatedMcpSessionKeyAsk;
  readonly nodeHost: string;
  readonly address: string;
  readonly keyId: string;
  readonly prepared: PrepareDelegationSessionResult['prepared'];
  readonly grantLifetimeSeconds: number;
  readonly renewalOffered: boolean;
  readonly leaseLifetimeSeconds?: number;
  readonly digest: string;
  readonly expiresAtMs: number;
}

export interface McpOAuthDelegationRouterDeps {
  readonly prisma: PrismaClient;
  readonly issuer: string;
  readonly authSecret: string;
  readonly validAudiences: readonly string[];
  readonly signJwt: (payload: Record<string, unknown>) => Promise<string>;
  readonly fetchImpl?: typeof fetch;
  readonly signSiwe?: (key: { id: string; userId: string | null; sealingContext?: string | null; sealedBlob: string }, message: string) => Promise<string>;
  readonly activateSession?: (host: string, delegationHeader: { Authorization: string }) => Promise<{ success: boolean }>;
  readonly now?: () => number;
  readonly sessionMiddleware?: MiddlewareHandler<SessionContext>;
}

function preparationDigest(input: {
  userId: string;
  clientId: string;
  resource: string;
  sessionDid: string;
  siwe: string;
}): string {
  return createHash('sha256')
    .update(JSON.stringify([input.userId, input.clientId, input.resource, input.sessionDid, input.siwe]))
    .digest('base64url');
}

function mcpPasskeyBinding(prepId: string, digest: string): ApprovalBinding {
  return { kind: 'delegate', id: `mcp-oauth:${prepId}`, digest };
}

async function activateBestEffort(
  activate: (host: string, delegationHeader: { Authorization: string }) => Promise<{ success: boolean }>,
  host: string,
  delegationHeader: { Authorization: string },
): Promise<boolean> {
  const timeout = new Promise<boolean>((resolve) => setTimeout(() => resolve(false), ACTIVATION_TIMEOUT_MS));
  const run = activate(host, delegationHeader).then((r) => Boolean(r?.success)).catch(() => false);
  return Promise.race([run, timeout]);
}

export function createMcpOAuthDelegationRouter(deps: McpOAuthDelegationRouterDeps): Hono<SessionContext> {
  const { prisma, issuer, authSecret, validAudiences, signJwt } = deps;
  const now = deps.now ?? Date.now;
  const doSign = deps.signSiwe ?? ((key, message) => signManagedKey(key, key.sealedBlob, message));
  const doActivate = deps.activateSession ?? ((host, headers) => activateSessionWithHost(host, headers));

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

    const user = c.get('user');
    if (!await hasAcceptedTerms(prisma, user.id)) {
      const required = termsRequired();
      return c.json(required.body, required.status);
    }

    const body = await c.req.json().catch(() => null) as { oauth_query?: unknown } | null;
    const atMs = now();
    const verified = await verifySignedMcpOAuthQuery(body?.oauth_query, authSecret, atMs);
    if (!verified) {
      return c.json({ supported: false, reason: 'invalid_oauth_query' }, 200);
    }

    const registered = await isRegisteredMcpResource(prisma, verified.resource, validAudiences);
    if (!registered) {
      return c.json({ supported: false, reason: 'unregistered_resource' }, 200);
    }

    const fetched = await fetchMcpTenantSessionKey({
      resource: verified.resource,
      userId: user.id,
      issuer,
      signJwt,
      fetchImpl: deps.fetchImpl,
      nowSeconds: () => Math.floor(atMs / 1000),
    });
    if (!fetched.supported) {
      if (fetched.reason !== 'unsupported') {
        log('warn', 'mcp_oauth_session_key_failed', fetched.reason);
      }
      return c.json({ supported: false, reason: fetched.reason }, 200);
    }

    const key = await prisma.ethereumKey.findFirst({
      where: primaryKeyWhere(user.id),
      select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
    });
    if (!key || !key.sealedBlob) {
      return c.json({ supported: false, reason: 'no_managed_key' }, 200);
    }

    const reviewer = await reviewerForUser(prisma, user.id);
    const nodeHost = reviewer ? reviewer.nodeHost.replace(/\/+$/, '') : fetched.ask.nodeHost;
    const grantLifetimeSeconds = reviewer
      ? Math.min(fetched.ask.grantLifetimeSeconds, REVIEWER_MAX_SECONDS)
      : fetched.ask.grantLifetimeSeconds;
    const renewalOffered = !reviewer
      && fetched.ask.leaseLifetimeSeconds !== undefined
      && renewalLeasesEnabled()
      && renewalHostAllowed(nodeHost);
    const leaseLifetimeSeconds = renewalOffered ? fetched.ask.leaseLifetimeSeconds : undefined;

    const address = getAddress(key.address);
    const preparedResult = prepareDelegationSession({
      address,
      chainId: 1,
      prefix: 'account',
      jwk: fetched.ask.sessionJwk,
      permissions: fetched.ask.permissions.map((p) => ({
        service: p.service,
        space: p.space,
        path: p.path,
        actions: [...p.actions],
      })),
      expiryMs: grantLifetimeSeconds * 1000,
      issuedAt: new Date(atMs),
    });

    const id = randomBytes(24).toString('base64url');
    const digest = preparationDigest({
      userId: user.id,
      clientId: verified.clientId,
      resource: verified.resource,
      sessionDid: fetched.ask.sessionDid,
      siwe: preparedResult.prepared.siwe,
    });

    sweepExpired(atMs);
    pending.set(id, {
      id,
      userId: user.id,
      clientId: verified.clientId,
      resource: verified.resource,
      ask: fetched.ask,
      nodeHost,
      address,
      keyId: key.id,
      prepared: preparedResult.prepared,
      grantLifetimeSeconds,
      renewalOffered,
      leaseLifetimeSeconds,
      digest,
      expiresAtMs: atMs + PREPARATION_TTL_MS,
    });

    const sessionId = c.get('session')?.id ?? null;
    const passkey = await approvalPasskeyOfferInFlow(
      prisma,
      { userId: user.id, sessionId },
      mcpPasskeyBinding(id, digest),
      messageApprovalSensitivity(preparedResult.prepared.siwe, address),
      `mcp-oauth:${id}`,
    );

    return c.json({
      supported: true,
      contextToken: id,
      clientId: verified.clientId,
      resource: verified.resource,
      sessionDid: fetched.ask.sessionDid,
      nodeHost,
      grantLifetimeSeconds,
      renewalOffered,
      ...(leaseLifetimeSeconds === undefined ? {} : { leaseLifetimeSeconds }),
      permissionLines: describeMcpOAuthPermissions(fetched.ask.permissions),
      passkey,
    }, 200);
  });

  router.post('/approve', async (c) => {
    const rejected = rejectNonBrowserControlRequest(c);
    if (rejected) return rejected;

    const user = c.get('user');
    if (!await hasAcceptedTerms(prisma, user.id)) {
      const required = termsRequired();
      return c.json(required.body, required.status);
    }

    const body = await c.req.json().catch(() => null) as {
      contextToken?: unknown;
      renew?: unknown;
      passkeyAssertion?: unknown;
      approvalStepUpId?: unknown;
    } | null;

    const contextToken = typeof body?.contextToken === 'string' ? body.contextToken : '';
    const prep = pending.get(contextToken);
    const atMs = now();
    if (!prep || prep.expiresAtMs <= atMs || prep.userId !== user.id) {
      if (prep && prep.expiresAtMs <= atMs) pending.delete(contextToken);
      return c.json({ error: 'Approval preparation expired; reload and try again.', code: 'preparation_expired' }, 409);
    }

    const sessionId = c.get('session')?.id ?? null;
    const gate = await checkApprovalPasskeyInFlow(
      prisma,
      { userId: user.id, sessionId },
      mcpPasskeyBinding(prep.id, prep.digest),
      messageApprovalSensitivity(prep.prepared.siwe, prep.address),
      body?.passkeyAssertion,
      `mcp-oauth:${prep.id}`,
    );
    if (gate.refusal) {
      return c.json(gate.refusal.body, gate.refusal.status);
    }

    // Single-use consume after passkey check passes so a cancelled passkey prompt can be retried.
    if (!pending.delete(contextToken)) {
      return c.json({ error: 'Approval already used.', code: 'preparation_used' }, 409);
    }

    const key = await prisma.ethereumKey.findFirst({
      where: { ...primaryKeyWhere(user.id), id: prep.keyId },
      select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
    });
    if (!key || !key.sealedBlob) {
      return c.json({ error: 'Managed signing key not found.', code: 'key_not_found' }, 409);
    }

    try {
      const signature = await doSign(
        { id: key.id, userId: key.userId, sealingContext: key.sealingContext, sealedBlob: key.sealedBlob },
        prep.prepared.siwe,
      );
      const session = completeSessionSetup({
        ...prep.prepared,
        signature,
      });

      const ownerDid = `did:pkh:eip155:1:${prep.address}`;
      const approvedAt = new Date(atMs);
      const expiresAt = new Date(atMs + prep.grantLifetimeSeconds * 1000);

      // Best-effort node activation; MCP also verifies and restores the signed delegation on pull.
      await activateBestEffort(doActivate, prep.nodeHost, session.delegationHeader);

      let renewal: ApprovalResultRenewal | undefined;
      const wantRenewal = body?.renew === true && prep.renewalOffered && prep.leaseLifetimeSeconds !== undefined;
      if (wantRenewal) {
        try {
          const stage = await prepareRenewalStage({
            nodeOrigin: prep.nodeHost,
            ownerDid,
            ownerAddress: prep.address,
            originalCid: session.delegationCid,
            originalSiwe: prep.prepared.siwe,
            originalExpiresAt: expiresAt.toISOString(),
            leaseLifetimeSeconds: prep.leaseLifetimeSeconds!,
            approvedAt: approvedAt.toISOString(),
            fetchImpl: deps.fetchImpl,
          });
          const leaseSig = await doSign(
            { id: key.id, userId: key.userId, sealingContext: key.sealingContext, sealedBlob: key.sealedBlob },
            stage.leaseSiwe,
          );
          const signedStage = signLease(stage, leaseSig);
          renewal = await admitLease(signedStage, {
            nodeOrigin: prep.nodeHost,
            targetPublicJwk: prep.ask.sessionJwk,
          });
        } catch (renewalErr) {
          // Non-fatal: the 30-day delegation itself is signed and valid; MCP still connects cleanly.
          logError('warn', 'mcp_oauth_grant_failed', renewalErr);
        }
      }

      const delegationPayload = {
        delegationHeader: session.delegationHeader,
        delegationCid: session.delegationCid,
        spaceId: session.spaceId,
        verificationMethod: session.verificationMethod,
        address: prep.address,
        chainId: 1,
        siwe: prep.prepared.siwe,
        signature,
      };

      await prisma.mcpOAuthGrant.upsert({
        where: {
          userId_clientId_resource: {
            userId: user.id,
            clientId: prep.clientId,
            resource: prep.resource,
          },
        },
        create: {
          userId: user.id,
          clientId: prep.clientId,
          resource: prep.resource,
          sessionDid: prep.ask.sessionDid,
          ownerDid,
          delegation: delegationPayload as unknown as Prisma.InputJsonValue,
          ...(renewal ? { renewal: renewal as unknown as Prisma.InputJsonValue } : {}),
          approvedAt,
          expiresAt,
        },
        update: {
          sessionDid: prep.ask.sessionDid,
          ownerDid,
          delegation: delegationPayload as unknown as Prisma.InputJsonValue,
          renewal: renewal ? (renewal as unknown as Prisma.InputJsonValue) : Prisma.DbNull,
          approvedAt,
          expiresAt,
        },
      });

      return c.json({
        ok: true,
        sessionDid: prep.ask.sessionDid,
        delegationCid: session.delegationCid,
        expiresAt: expiresAt.toISOString(),
        renewed: renewal !== undefined,
      }, 200);
    } catch (error) {
      logError('error', 'mcp_oauth_grant_failed', error);
      return c.json({ error: 'Could not approve TinyCloud access.', code: 'mcp_oauth_grant_failed' }, 500);
    }
  });

  return router;
}
