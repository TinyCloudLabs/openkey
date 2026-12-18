import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Hono, type Context } from 'hono';
import { routePath } from 'hono/route';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { rejectNonAccountOriginRequest, rejectNonBrowserControlRequest } from '../middleware/browser-control';
import { requireSession, type SessionContext } from '../middleware/session';
import {
  ACCOUNT_SETUP_APPROVING_LEASE_MS,
  ACCOUNT_SETUP_CUSTOM_PLACEMENT,
  ACCOUNT_SETUP_PLACEMENT,
  ACCOUNT_SETUP_PUBLISHING_LEASE_MS,
  ACCOUNT_SETUP_RECORD_WINDOW_MS,
  ACCOUNT_SETUP_TTL_MS,
  OWN_NODE_REFUSAL,
  prepareOwnNode,
} from '../services/account-setup';
import { refundAccountSetupBudget, spendAccountSetupBudget } from '../services/account-setup-budget';
import { gradeSpaceRegistrationCode, sendSpaceRegistrationCode } from '../services/account-setup-step-up';
import {
  PASSKEY_APPROVAL_INVALID,
  PASSKEY_APPROVAL_NOT_STEP_UP,
  PASSKEY_APPROVAL_REQUIRED,
  approvalRequestDigest,
  createApprovalPasskeyChallenge,
  verifyApprovalPasskey,
} from '../services/approval-passkey';
import { takeOwnNodeAttempt } from '../services/own-node-egress';
import { personalKeyWhere } from '../services/primary-key';
import { OWN_PAGE_APPROVAL_ENABLED } from '../services/provision-authority';
import {
  isValidSpaceName,
  resolveSpaceRegistrationPlan,
  runSpaceRegistration,
  SPACE_REGISTRATION_CHAIN_ID,
  SpaceRegistrationError,
  type SpaceRegistrationRunResult,
  spaceRegistrationPayload,
} from '../services/space-registration';
import { ownerChoseOwnNode } from '../services/tinycloud-bootstrap';

const OWN_NODE_REFUSAL_MIN_MS = 1_000;

export const SPACE_REGISTRATION_UNAVAILABLE = {
  error: "Space registration isn't available here. Finish registration in TinyCloud One.",
  code: 'SPACE_REGISTRATION_UNAVAILABLE',
} as const;
const WALLET_KEY_UNAVAILABLE = {
  error: "OpenKey can't register a space for a wallet key. Finish registration in TinyCloud One.",
  code: 'SPACE_REGISTRATION_UNAVAILABLE',
  reason: 'wallet_key',
} as const;
const NO_STEP_UP = {
  error: 'Add a passkey in OpenKey settings to register your TinyCloud space.',
  code: 'SPACE_REGISTRATION_UNAVAILABLE',
  reason: 'no_step_up',
} as const;
const INVALID_REQUEST = { error: 'Invalid space registration request.', code: 'space_registration_invalid_request' } as const;
const INVALID_SPACE_NAME = { error: 'Invalid TinyCloud space name.', code: 'space_registration_invalid_space' } as const;
const INVALID_HOST = { error: 'Selected server is not available for this space.', code: 'space_registration_invalid_host' } as const;
const KEY_NOT_FOUND = { error: 'This key is not one of your keys.', code: 'space_registration_key_not_found' } as const;
const REQUEST_NOT_FOUND = { error: 'This registration request has ended. Start over.', code: 'space_registration_not_found' } as const;
const REQUEST_USED = { error: 'This registration request has already been used. Start over.', code: 'space_registration_used' } as const;
const CODE_INVALID = { error: "That code didn't match. Check the email for the latest code.", code: 'space_registration_code_invalid' } as const;
const CODE_ENDED = { error: 'That code has ended. Send a new code.', code: 'space_registration_code_ended' } as const;
const WINDOW_PASSED = {
  error: 'This registration took too long to finish. Start over.',
  code: 'space_registration_window_passed',
} as const;
const TOO_MANY_ATTEMPTS = {
  error: 'Too many attempts in the last hour. Wait an hour, then try once more.',
  code: 'space_registration_rate_limited',
} as const;

let prisma: PrismaClient | undefined;
const db = () => (prisma ??= createPrismaClient());

export const spaceRegistrationRouter = new Hono<SessionContext>();

/**
 * The only routes that accept an Authorization header: the space registration routes OpenKey's own
 * page calls with the bearer token of an embedded OpenKey session.
 */
export const SPACE_REGISTRATION_BEARER_ROUTES: readonly string[] = [
  'POST /prepare',
  'POST /:id/passkey',
  'POST /:id/email-code',
  'POST /:id/approve',
  'POST /:id/finish',
];
const bearerRoutePatterns = SPACE_REGISTRATION_BEARER_ROUTES.map((route) => {
  const [method, path] = route.split(' ') as [string, string];
  return { method, pattern: new RegExp(`^${path.replace(':id', '[^/]+')}$`) };
});

function isBearerRoute(c: Context): boolean {
  const mount = routePath(c).replace(/\/?\*$/, '');
  const path = c.req.path.startsWith(mount) ? c.req.path.slice(mount.length) : null;
  return path !== null && bearerRoutePatterns.some((route) => route.method === c.req.method && route.pattern.test(path));
}

spaceRegistrationRouter.use('*', async (c, next) => {
  const rejected = isBearerRoute(c) ? rejectNonAccountOriginRequest(c) : rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  if (c.req.header('authorization')) {
    const headers = new Headers(c.req.raw.headers);
    headers.delete('cookie');
    c.req.raw = new Request(c.req.raw, { headers });
  }
  await next();
});
spaceRegistrationRouter.use('*', requireSession);

async function body(c: Context<SessionContext>): Promise<Record<string, unknown>> {
  const value = await c.req.json().catch(() => null);
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function exactOrigin(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 2048) return null;
  try {
    const url = new URL(value);
    return (url.protocol === 'https:' || url.protocol === 'http:') && url.origin === value ? value : null;
  } catch {
    return null;
  }
}

const maskEmail = (email: string) => {
  const at = email.indexOf('@');
  return at > 0 ? `${email[0]}•••${email.slice(at)}` : '•••';
};

const REGISTRATION_KEY_SELECT = {
  id: true,
  userId: true,
  address: true,
  keyType: true,
  sealedBlob: true,
  sealingContext: true,
} as const;

async function hasStepUpPasskey(userId: string): Promise<boolean> {
  return (await db().passkey.count({ where: { userId, countsForStepUp: true } })) > 0;
}

async function emailVerified(userId: string, email: string | undefined): Promise<boolean> {
  if (!email) return false;
  const user = await db().user.findUnique({ where: { id: userId }, select: { emailVerified: true } });
  return user?.emailVerified === true;
}

async function isAutoSignEnabled(userId: string): Promise<boolean> {
  const user = await db().user.findUnique({ where: { id: userId }, select: { autoSignEnabled: true } });
  return user?.autoSignEnabled === true;
}

function spaceRegistrationAutoSignAllowed(): boolean {
  if (process.env.TINYCLOUD_BOOTSTRAP_AUTO_REGISTRY === 'off' || process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN === 'off') {
    return false;
  }
  return OWN_PAGE_APPROVAL_ENABLED['openkey-account'] === true;
}

function liveRow(c: Context<SessionContext>, now: Date) {
  return db().spaceRegistrationRequest.findFirst({
    where: {
      id: c.req.param('id'),
      userId: c.get('user').id,
      sessionId: c.get('session').id,
      consumedAt: null,
      supersededAt: null,
      expiresAt: { gt: now },
    },
  });
}

spaceRegistrationRouter.post('/prepare', async (c) => {
  const started = Date.now();
  const user = c.get('user');
  const session = c.get('session');
  const input = await body(c);

  // Calling apps and external payloads must never dictate node URLs or raw location records.
  if (input.nodeUrl !== undefined || input.record !== undefined || input.payload !== undefined) {
    return c.json(INVALID_REQUEST, 400);
  }
  if (typeof input.keyId !== 'string' || input.keyId.length === 0 || input.keyId.length > 64) {
    return c.json(KEY_NOT_FOUND, 404);
  }
  if (!isValidSpaceName(input.spaceName)) {
    return c.json(INVALID_SPACE_NAME, 400);
  }
  if (input.nodeDid !== undefined && (typeof input.nodeDid !== 'string' || input.nodeDid.length === 0 || input.nodeDid.length > 256)) {
    return c.json(INVALID_HOST, 400);
  }

  const key = await db().ethereumKey.findFirst({
    where: { id: input.keyId, ...personalKeyWhere(user.id), archivedAt: null },
    select: REGISTRATION_KEY_SELECT,
  });
  if (!key) return c.json(KEY_NOT_FOUND, 404);
  if (key.keyType !== 'MANAGED' || !key.sealedBlob) return c.json(WALLET_KEY_UNAVAILABLE, 403);

  const refuseOwnNode = async () => {
    await sleep(Math.max(0, started + OWN_NODE_REFUSAL_MIN_MS - Date.now()));
    return c.json(OWN_NODE_REFUSAL, 422);
  };

  let plan: Awaited<ReturnType<typeof resolveSpaceRegistrationPlan>>;
  try {
    plan = await resolveSpaceRegistrationPlan({
      address: key.address,
      spaceName: input.spaceName,
      ...(typeof input.nodeDid === 'string' ? { nodeDid: input.nodeDid } : {}),
    });
  } catch (error) {
    if (error instanceof SpaceRegistrationError) {
      if (error.code === 'space_registration_invalid_host') {
        return c.json({ error: error.message, code: error.code }, 400);
      }
      if (error.code === 'space_registration_unavailable') {
        return c.json({ error: error.message, code: error.code }, 403);
      }
      return c.json({ error: error.message, code: error.code }, 503);
    }
    return c.json(SPACE_REGISTRATION_UNAVAILABLE, 503);
  }

  if (plan.state === 'present') {
    return c.json({ state: 'present' });
  }

  const autoSignAllowed = await spaceAutoRegistrationEnabled(user.id);

  if (plan.state === 'choose_host') {
    const stepUp = (await hasStepUpPasskey(user.id))
      ? 'passkey'
      : (await emailVerified(user.id, user.email))
        ? 'email'
        : null;
    const canAutoSignTinyCloud =
      autoSignAllowed && plan.hosts.some((host) => host.placement === ACCOUNT_SETUP_PLACEMENT);
    if (stepUp === null && !canAutoSignTinyCloud) return c.json(NO_STEP_UP, 403);
    return c.json({
      state: 'choose_host',
      defaultOnly: false,
      spaceName: plan.spaceName,
      targetSequence: plan.targetSequence,
      hosts: plan.hosts,
      stepUp: stepUp ?? 'none',
      autoSignTinyCloud: canAutoSignTinyCloud,
    });
  }

  const canAutoSign = autoSignAllowed && (await autoRegistrationPlanAllowed(plan, key.id));

  // Auto-sign on TinyCloud's trusted node (node.tinycloud.xyz / tee.node.tinycloud.xyz):
  // host the space and publish the v2 location record right away with no confirmation screen
  // and no passkey/email signature request (mirrors TC-4593 account setup auto-sign).
  if (canAutoSign) {
    const { id, outcome } = await autoRegisterSpace({
      userId: user.id,
      sessionId: session.id,
      key,
      plan,
      requestOrigin: exactOrigin(input.requestOrigin),
    });
    if (outcome.state === 'failed') {
      return c.json({
        state: 'failed',
        id,
        code: outcome.code,
        error: outcome.error,
        retry: outcome.retry,
      });
    }
    if (outcome.state === 'working') {
      return c.json({ state: 'working', id });
    }
    return c.json({ state: outcome.state });
  }

  const now = new Date();
  const leaseStart = new Date(now.getTime() - ACCOUNT_SETUP_APPROVING_LEASE_MS);
  const requestOrigin = exactOrigin(input.requestOrigin);
  const placement = plan.host.placement;
  const nodeUrl = plan.host.nodeUrl;
  const nodeDid = plan.host.nodeDid;
  const spaceName = plan.spaceName;
  const targetSequence = plan.targetSequence;
  const current = plan.current;

  const stepUp = (await hasStepUpPasskey(user.id))
    ? 'passkey'
    : (await emailVerified(user.id, user.email))
      ? 'email'
      : null;
  if (stepUp === null) return c.json(NO_STEP_UP, 403);

  if (plan.host.placement === ACCOUNT_SETUP_CUSTOM_PLACEMENT) {
    if (!takeOwnNodeAttempt(user.id)) return await refuseOwnNode();
    try {
      const liveDid = await prepareOwnNode(plan.host.nodeUrl);
      if (liveDid !== plan.host.nodeDid) return await refuseOwnNode();
    } catch {
      return await refuseOwnNode();
    }
  }

  const row = await db().$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM "ethereum_keys" WHERE id = ${key.id} FOR UPDATE`;
    const live = await tx.spaceRegistrationRequest.findFirst({
      where: {
        keyId: key.id,
        userId: user.id,
        sessionId: session.id,
        spaceName,
        placement,
        nodeUrl,
        nodeDid,
        targetSequence,
        consumedAt: null,
        supersededAt: null,
        approvingAt: null,
        expiresAt: { gt: now },
      },
      orderBy: { createdAt: 'desc' },
    });
    if (live) return live;

    await tx.spaceRegistrationRequest.deleteMany({
      where: {
        keyId: key.id,
        consumedAt: null,
        OR: [{ supersededAt: { not: null } }, { expiresAt: { lte: now } }],
        AND: [{ OR: [{ approvingAt: null }, { approvingAt: { lt: leaseStart } }] }],
      },
    });
    await tx.spaceRegistrationRequest.updateMany({
      where: {
        keyId: key.id,
        consumedAt: null,
        supersededAt: null,
        OR: [{ approvingAt: null }, { approvingAt: { lt: leaseStart } }],
      },
      data: { supersededAt: now },
    });

    const built = spaceRegistrationPayload({
      current,
      address: key.address,
      spaceName,
      nodeUrl,
      nodeDid,
      at: now,
    });
    return tx.spaceRegistrationRequest.create({
      data: {
        id: randomUUID(),
        userId: user.id,
        sessionId: session.id,
        keyId: key.id,
        spaceName,
        chainId: SPACE_REGISTRATION_CHAIN_ID,
        requestOrigin,
        placement,
        nodeUrl,
        nodeDid,
        targetSequence: built.targetSequence,
        payload: built.payload,
        payloadDigest: built.payloadDigest,
        expiresAt: new Date(now.getTime() + ACCOUNT_SETUP_TTL_MS),
        createdAt: now,
      },
    });
  });

  return c.json({
    state: 'ready',
    defaultOnly: plan.defaultOnly,
    id: row.id,
    spaceName: row.spaceName,
    placement: row.placement,
    nodeUrl: row.nodeUrl,
    nodeDid: row.nodeDid,
    targetSequence: row.targetSequence,
    expiresAt: row.expiresAt.toISOString(),
    stepUp,
  });
});

spaceRegistrationRouter.post('/:id/passkey', async (c) => {
  const user = c.get('user');
  const session = c.get('session');
  const row = await liveRow(c, new Date());
  if (!row) return c.json(REQUEST_NOT_FOUND, 404);
  const offer = await createApprovalPasskeyChallenge(
    db(),
    { sessionId: session.id, userId: user.id },
    { purpose: 'space_registration', requestDigest: approvalRequestDigest(row.id, row.payloadDigest) },
  );
  if (offer) return c.json({ stepUp: 'passkey', ...offer });
  if (await emailVerified(user.id, user.email)) return c.json({ stepUp: 'email', email: maskEmail(user.email) });
  return c.json(NO_STEP_UP, 403);
});

spaceRegistrationRouter.post('/:id/email-code', async (c) => {
  const user = c.get('user');
  const session = c.get('session');
  const row = await liveRow(c, new Date());
  if (!row) return c.json(REQUEST_NOT_FOUND, 404);
  if (await hasStepUpPasskey(user.id)) return c.json(PASSKEY_APPROVAL_REQUIRED, 403);
  if (!(await emailVerified(user.id, user.email))) return c.json(NO_STEP_UP, 403);
  if (!(await spendAccountSetupBudget(db(), user.id, 'send', session.id))) return c.json(TOO_MANY_ATTEMPTS, 429);
  const sent = await sendSpaceRegistrationCode(db(), {
    sessionId: session.id,
    requestId: row.id,
    email: user.email,
    requestOrigin: row.requestOrigin,
    nodeUrl: row.nodeUrl,
    spaceName: row.spaceName,
  });
  if (sent !== 'sent') await refundAccountSetupBudget(db(), user.id, 'send', session.id);
  if (sent === 'unavailable') return c.json(SPACE_REGISTRATION_UNAVAILABLE, 503);
  return c.json({ sent: sent === 'sent', email: maskEmail(user.email) });
});

type StepUpRefusal = { body: { error: string; code: string }; status: 403 | 429 };

async function stepUpRefusal(
  c: Context<SessionContext>,
  row: { id: string; payloadDigest: string },
  input: Record<string, unknown>,
): Promise<StepUpRefusal | null> {
  const user = c.get('user');
  const session = c.get('session');
  const subject = { sessionId: session.id, userId: user.id };
  if (input.passkeyAssertion !== undefined && input.passkeyAssertion !== null) {
    if (!(await spendAccountSetupBudget(db(), user.id, 'verify', session.id))) return { body: TOO_MANY_ATTEMPTS, status: 429 };
    const result = await verifyApprovalPasskey(
      db(),
      subject,
      { purpose: 'space_registration', requestDigest: approvalRequestDigest(row.id, row.payloadDigest) },
      input.passkeyAssertion,
    );
    if (result === 'verified') {
      await refundAccountSetupBudget(db(), user.id, 'verify', session.id);
      return null;
    }
    return { body: result === 'not_step_up' ? PASSKEY_APPROVAL_NOT_STEP_UP : PASSKEY_APPROVAL_INVALID, status: 403 };
  }
  if (input.emailCode !== undefined) {
    if (await hasStepUpPasskey(user.id)) return { body: PASSKEY_APPROVAL_REQUIRED, status: 403 };
    if (!(await spendAccountSetupBudget(db(), user.id, 'verify', session.id))) return { body: TOO_MANY_ATTEMPTS, status: 429 };
    const grade = await gradeSpaceRegistrationCode(db(), { sessionId: session.id, requestId: row.id, code: input.emailCode });
    if (grade === 'match') {
      await refundAccountSetupBudget(db(), user.id, 'verify', session.id);
      return null;
    }
    return { body: grade === 'missing' ? CODE_ENDED : CODE_INVALID, status: 403 };
  }
  return { body: PASSKEY_APPROVAL_REQUIRED, status: 403 };
}

spaceRegistrationRouter.post('/:id/approve', async (c) => {
  const user = c.get('user');
  const session = c.get('session');
  const id = c.req.param('id');
  const input = await body(c);
  const now = new Date();
  const lease = new Date(now);

  const leased = await db().spaceRegistrationRequest.updateMany({
    where: {
      id,
      userId: user.id,
      sessionId: session.id,
      consumedAt: null,
      supersededAt: null,
      expiresAt: { gt: now },
      OR: [{ approvingAt: null }, { approvingAt: { lt: new Date(now.getTime() - ACCOUNT_SETUP_APPROVING_LEASE_MS) } }],
    },
    data: { approvingAt: lease },
  });
  if (leased.count !== 1) return c.json(REQUEST_USED, 409);

  const row = await db().spaceRegistrationRequest.findUniqueOrThrow({ where: { id } });
  const refusal = await stepUpRefusal(c, row, input);
  if (refusal) {
    await db().spaceRegistrationRequest.updateMany({
      where: { id, approvingAt: lease, consumedAt: null },
      data: { approvingAt: null },
    });
    return c.json(refusal.body, refusal.status);
  }

  const consumed = await db().spaceRegistrationRequest.updateMany({
    where: { id, approvingAt: lease, supersededAt: null, consumedAt: null },
    data: { approvingAt: null, consumedAt: new Date(), outcome: 'pending' },
  });
  if (consumed.count !== 1) return c.json(REQUEST_USED, 409);
  return c.json(await advance(id, user.id, session.id));
});

spaceRegistrationRouter.post('/:id/finish', async (c) => {
  const row = await db().spaceRegistrationRequest.findFirst({
    where: {
      id: c.req.param('id'),
      userId: c.get('user').id,
      sessionId: c.get('session').id,
      consumedAt: { not: null },
    },
    select: { id: true },
  });
  if (!row) return c.json(REQUEST_NOT_FOUND, 404);
  return c.json(await advance(row.id, c.get('user').id, c.get('session').id));
});

export type SpaceRegistrationRunOutput =
  | { state: 'published' | 'present' | 'working' }
  | { state: 'failed'; code: string; error: string; retry: boolean };

function failureMessage(code: string | null): string {
  switch (code) {
    case 'space_registration_record_changed':
      return 'Your TinyCloud record changed. Start registration over.';
    case 'space_registration_key_not_found':
      return KEY_NOT_FOUND.error;
    case 'space_registration_invalid_host':
      return INVALID_HOST.error;
    case 'space_registration_node_did_changed':
      return "Your TinyCloud server's identity changed. Start registration over.";
    case 'space_registration_unavailable':
      return SPACE_REGISTRATION_UNAVAILABLE.error;
    default:
      return WINDOW_PASSED.error;
  }
}

export type ReadySpaceRegistrationPlan = Extract<Awaited<ReturnType<typeof resolveSpaceRegistrationPlan>>, { state: 'ready' }>;
type RegistrationKey = { id: string; address: string };

/**
 * Whether OpenKey registers spaces for this owner without a confirmation screen: auto-sign is on for OpenKey's own
 * pages and the owner turned auto-sign on.
 */
export async function spaceAutoRegistrationEnabled(userId: string): Promise<boolean> {
  return spaceRegistrationAutoSignAllowed() && (await isAutoSignEnabled(userId));
}

/**
 * Whether this plan may be registered without a confirmation screen: it hosts the space on TinyCloud's node, and the
 * owner did not choose their own node for the account (a later registration on an existing record is always fine).
 */
export async function autoRegistrationPlanAllowed(plan: ReadySpaceRegistrationPlan, keyId: string): Promise<boolean> {
  return plan.host.placement === ACCOUNT_SETUP_PLACEMENT
    && (plan.targetSequence > 0 || !(await ownerChoseOwnNode(db(), keyId)));
}

/**
 * Hosts the space on TinyCloud's node and publishes the location record right away. Callers check
 * `spaceAutoRegistrationEnabled` and `autoRegistrationPlanAllowed` first.
 */
export async function autoRegisterSpace(input: {
  userId: string;
  sessionId: string;
  key: RegistrationKey;
  plan: ReadySpaceRegistrationPlan;
  requestOrigin: string | null;
}): Promise<{ id: string; outcome: SpaceRegistrationRunOutput }> {
  const { key, plan, requestOrigin } = input;
  const user = { id: input.userId };
  const session = { id: input.sessionId };
  const now = new Date();
  const leaseStart = new Date(now.getTime() - ACCOUNT_SETUP_APPROVING_LEASE_MS);
  const placement = plan.host.placement;
  const nodeUrl = plan.host.nodeUrl;
  const nodeDid = plan.host.nodeDid;
  const spaceName = plan.spaceName;
  const targetSequence = plan.targetSequence;
  const current = plan.current;

  const windowStart = new Date(now.getTime() - ACCOUNT_SETUP_RECORD_WINDOW_MS);
  const row = await db().$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM "ethereum_keys" WHERE id = ${key.id} FOR UPDATE`;
    const pending = await tx.spaceRegistrationRequest.findFirst({
      where: {
        keyId: key.id,
        userId: user.id,
        sessionId: session.id,
        spaceName,
        placement,
        nodeUrl,
        nodeDid,
        targetSequence,
        consumedAt: { not: null },
        outcome: 'pending',
        createdAt: { gt: windowStart },
      },
      orderBy: { createdAt: 'desc' },
    });
    if (pending) return pending;

    await tx.spaceRegistrationRequest.deleteMany({
      where: {
        keyId: key.id,
        consumedAt: null,
        OR: [{ supersededAt: { not: null } }, { expiresAt: { lte: now } }],
        AND: [{ OR: [{ approvingAt: null }, { approvingAt: { lt: leaseStart } }] }],
      },
    });
    await tx.spaceRegistrationRequest.updateMany({
      where: {
        keyId: key.id,
        consumedAt: null,
        supersededAt: null,
        OR: [{ approvingAt: null }, { approvingAt: { lt: leaseStart } }],
      },
      data: { supersededAt: now },
    });

    const built = spaceRegistrationPayload({
      current,
      address: key.address,
      spaceName,
      nodeUrl,
      nodeDid,
      at: now,
    });
    return tx.spaceRegistrationRequest.create({
      data: {
        id: randomUUID(),
        userId: user.id,
        sessionId: session.id,
        keyId: key.id,
        spaceName,
        chainId: SPACE_REGISTRATION_CHAIN_ID,
        requestOrigin,
        placement,
        nodeUrl,
        nodeDid,
        targetSequence: built.targetSequence,
        payload: built.payload,
        payloadDigest: built.payloadDigest,
        expiresAt: new Date(now.getTime() + ACCOUNT_SETUP_TTL_MS),
        consumedAt: now,
        outcome: 'pending',
        createdAt: now,
      },
    });
  });

  const outcome = await advance(row.id, user.id, session.id, 'openkey-account');
  return { id: row.id, outcome };
}

async function advance(
  id: string,
  userId: string,
  sessionId: string,
  bootstrapAuthority: 'account-setup' | 'openkey-account' = 'account-setup',
): Promise<SpaceRegistrationRunOutput> {
  const now = new Date();
  const row = await db().spaceRegistrationRequest.findFirstOrThrow({ where: { id, userId, sessionId } });
  if (row.outcome === 'published' || row.outcome === 'present') return { state: row.outcome };
  if (row.outcome === 'failed') {
    return {
      state: 'failed',
      code: row.failureCode ?? WINDOW_PASSED.code,
      error: failureMessage(row.failureCode),
      retry: false,
    };
  }
  if (now.getTime() - row.createdAt.getTime() > ACCOUNT_SETUP_RECORD_WINDOW_MS) {
    await db().spaceRegistrationRequest.updateMany({
      where: { id, outcome: 'pending' },
      data: { outcome: 'failed', failureCode: WINDOW_PASSED.code },
    });
    return { state: 'failed', code: WINDOW_PASSED.code, error: WINDOW_PASSED.error, retry: false };
  }

  const lease = new Date(now);
  const claimed = await db().spaceRegistrationRequest.updateMany({
    where: {
      id,
      outcome: 'pending',
      OR: [{ publishingAt: null }, { publishingAt: { lt: new Date(now.getTime() - ACCOUNT_SETUP_PUBLISHING_LEASE_MS) } }],
    },
    data: { publishingAt: lease },
  });
  if (claimed.count !== 1) return { state: 'working' };

  try {
    const key = await db().ethereumKey.findFirst({
      where: { id: row.keyId, ...personalKeyWhere(userId), archivedAt: null },
      select: REGISTRATION_KEY_SELECT,
    });
    const result: SpaceRegistrationRunResult = key
      ? await runSpaceRegistration(db(), row, key, undefined, bootstrapAuthority)
      : { state: 'failed', code: 'space_registration_key_not_found', message: KEY_NOT_FOUND.error, retry: false };

    if (result.state === 'published' || result.state === 'present') {
      await db().spaceRegistrationRequest.updateMany({
        where: { id, publishingAt: lease, outcome: 'pending' },
        data: { outcome: result.state, failureCode: null, publishingAt: null },
      });
      return { state: result.state };
    }
    if (result.state === 'working') {
      await db().spaceRegistrationRequest.updateMany({
        where: { id, publishingAt: lease, outcome: 'pending' },
        data: { publishingAt: null },
      });
      return { state: 'working' };
    }

    if (result.state !== 'failed') {
      return { state: 'working' };
    }

    await db().spaceRegistrationRequest.updateMany({
      where: { id, publishingAt: lease, outcome: 'pending' },
      data: {
        outcome: result.retry ? 'pending' : 'failed',
        publishingAt: null,
        failureCode: result.code,
      },
    });
    return { state: 'failed', code: result.code, error: result.message, retry: result.retry };
  } catch (error) {
    await db().spaceRegistrationRequest.updateMany({
      where: { id, publishingAt: lease, outcome: 'pending' },
      data: { publishingAt: null },
    }).catch(() => {});
    throw error;
  }
}
