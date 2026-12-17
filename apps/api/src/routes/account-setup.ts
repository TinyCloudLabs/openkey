// OpenKey's own account setup page (/widget/account-setup): the owner sets their account up on TinyCloud hosting, or
// on a node of their own that they type on this page (TC-4436).
//
// Every route is for a session from an OpenKey browser origin: a cookie session, or on the five setup routes below
// the bearer token of an embedded OpenKey session. A missing or foreign Origin is refused before anything is read, and
// so is an Authorization header on any other route. A bearer changes nothing by itself: approve needs the owner's
// step-up (a passkey assertion for this request or the emailed code). A request row belongs to one user and one
// session, and every route finds it by `{ id, userId, sessionId }`; once its session ends the row stays (its
// `sessionId` goes null) but no route finds it again. The record text and the chain are the server's. The node is the
// server's TinyCloud node unless the owner typed one on this page: `prepare`'s `nodeUrl`, which the page sends only
// from its own field, never from the app. An owner's node is reached only through the egress guard
// (services/own-node-egress.ts), and every refusal of one answers the same body (OWN_NODE_REFUSAL), no sooner than
// OWN_NODE_REFUSAL_MIN_MS.
//
// prepare   the setup page asks on load, with no tap (TinyCloud hosting), or when the owner continues with a typed node:
//           the request row with the exact record text, or `present` (no row). For an account with Auto-Sign on that
//           never chose its own node, TinyCloud hosting is set up right here by OpenKey's default and the answer is
//           `published` (no row, no step-up; services/tinycloud-bootstrap-registry.ts). A row made without a tap gives nothing
//           by itself: approve needs the owner's step-up. The key row lock keeps one live row per key, a repeat call
//           with the same node returns that row, and the row ends at its expiry (ACCOUNT_SETUP_TTL_MS).
// passkey   a passkey challenge bound to the row id and the stored record digest; without a step-up passkey, the
//           email code is offered instead (or nothing, when the account has no verified email).
// email-code  mails the code, only for an account without a step-up passkey, only on the owner's tap.
// approve   one approval per row: lease, step-up, consume, then the setup and the record.
// finish    the setup's status, and the next attempt of a consumed row's setup and record.
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Hono, type Context } from 'hono';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { routePath } from 'hono/route';
import { requireSession, type SessionContext } from '../middleware/session';
import { rejectNonAccountOriginRequest, rejectNonBrowserControlRequest } from '../middleware/browser-control';
import {
  PASSKEY_APPROVAL_INVALID,
  PASSKEY_APPROVAL_NOT_STEP_UP,
  PASSKEY_APPROVAL_REQUIRED,
  approvalRequestDigest,
  createApprovalPasskeyChallenge,
  verifyApprovalPasskey,
} from '../services/approval-passkey';
import {
  ACCOUNT_SETUP_APPROVING_LEASE_MS,
  ACCOUNT_SETUP_CHAIN_ID,
  ACCOUNT_SETUP_CUSTOM_PLACEMENT,
  ACCOUNT_SETUP_PLACEMENT,
  ACCOUNT_SETUP_PUBLISHING_LEASE_MS,
  ACCOUNT_SETUP_RECORD_WINDOW_MS,
  ACCOUNT_SETUP_TTL_MS,
  AccountSetupError,
  OWN_NODE_REFUSAL,
  accountSetupPayload,
  prepareOwnNode,
  readNodeDid,
  registryHasRecord,
  runAccountSetup,
} from '../services/account-setup';
import { gradeAccountSetupCode, sendAccountSetupCode } from '../services/account-setup-step-up';
import { refundAccountSetupBudget, spendAccountSetupBudget } from '../services/account-setup-budget';
import { trustedTinyCloudBootstrapHost } from '../services/tinycloud-bootstrap';
import { defaultTinyCloudAccountEnabled, ensureDefaultTinyCloudAccount } from '../services/tinycloud-bootstrap-registry';
import { unsealManagedKey } from '../services/managed-key-signing';
import { canonicalTrustedTinyCloudHost } from '../services/tinycloud-hosts';
import { canonicalOwnNodeOrigin, takeOwnNodeAttempt } from '../services/own-node-egress';

/** No refusal of an owner's node answers sooner: one refused before any connection looks like one that failed later. */
export const OWN_NODE_REFUSAL_MIN_MS = 1_000;

export const ACCOUNT_SETUP_UNAVAILABLE = {
  error: "Account setup isn't available here. Finish setup in TinyCloud One.",
  code: 'ACCOUNT_SETUP_UNAVAILABLE',
} as const;
const WALLET_KEY_UNAVAILABLE = {
  error: "OpenKey can't set this up for a wallet key. Finish setup in TinyCloud One.",
  code: 'ACCOUNT_SETUP_UNAVAILABLE',
  reason: 'wallet_key',
} as const;
const NO_STEP_UP = {
  error: 'Add a passkey in OpenKey settings to set up your TinyCloud account.',
  code: 'ACCOUNT_SETUP_UNAVAILABLE',
  reason: 'no_step_up',
} as const;
const KEY_NOT_FOUND = { error: 'This key is not one of your keys.', code: 'account_setup_key_not_found' } as const;
const REQUEST_NOT_FOUND = { error: 'This setup request has ended. Start setup over.', code: 'account_setup_not_found' } as const;
const REQUEST_USED = { error: 'This setup request has been used. Start setup over.', code: 'account_setup_used' } as const;
const CODE_INVALID = { error: "That code didn't match. Check the email for the latest code.", code: 'account_setup_code_invalid' } as const;
const CODE_ENDED = { error: 'That code has ended. Send a new code.', code: 'account_setup_code_ended' } as const;
const WINDOW_PASSED = {
  error: 'The record OpenKey built has run out of time. Start setup over.',
  code: 'account_setup_record_window_passed',
} as const;
const TOO_MANY_ATTEMPTS = { error: 'Too many attempts in the last hour. Wait an hour, then try once more.', code: 'account_setup_rate_limited' } as const;

let prisma: PrismaClient | undefined;
const db = () => prisma ??= createPrismaClient();

export const accountSetupRouter = new Hono<SessionContext>();

/**
 * The only routes that accept an Authorization header: the setup routes the page calls with the bearer token of an
 * embedded OpenKey session. Any other route on this router (a route added later included) refuses it. Paths are
 * relative to where the router is mounted.
 */
export const ACCOUNT_SETUP_BEARER_ROUTES: readonly string[] = [
  'POST /prepare',
  'POST /:id/passkey',
  'POST /:id/email-code',
  'POST /:id/approve',
  'POST /:id/finish',
];
const bearerRoutePatterns = ACCOUNT_SETUP_BEARER_ROUTES.map((route) => {
  const [method, path] = route.split(' ') as [string, string];
  return { method, pattern: new RegExp(`^${path.replace(':id', '[^/]+')}$`) };
});

/** Is this request one of the bearer routes? `routePath(c)` is this router's own `<mount>/*`. */
function isBearerRoute(c: Context): boolean {
  const mount = routePath(c).replace(/\/?\*$/, '');
  const path = c.req.path.startsWith(mount) ? c.req.path.slice(mount.length) : null;
  return path !== null && bearerRoutePatterns.some((route) => route.method === c.req.method && route.pattern.test(path));
}

accountSetupRouter.use('*', async (c, next) => {
  const rejected = isBearerRoute(c) ? rejectNonAccountOriginRequest(c) : rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  // A request that carries an Authorization header is the bearer session or it is refused: the cookie that may ride
  // along is dropped, so a bad token never falls back to it and a good token is never overridden by it.
  if (c.req.header('authorization')) {
    const headers = new Headers(c.req.raw.headers);
    headers.delete('cookie');
    c.req.raw = new Request(c.req.raw, { headers });
  }
  await next();
});
accountSetupRouter.use('*', requireSession);

async function body(c: Context<SessionContext>): Promise<Record<string, unknown>> {
  const value = await c.req.json().catch(() => null);
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

/** An exact web origin, or null. Shown to the owner and stored on the row; never a reason to allow anything. */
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

const SETUP_KEY_SELECT = {
  id: true, userId: true, address: true, keyType: true, sealedBlob: true, sealingContext: true, isCanonicalTinyCloud: true,
} as const;

async function hasStepUpPasskey(userId: string): Promise<boolean> {
  return await db().passkey.count({ where: { userId, countsForStepUp: true } }) > 0;
}

/** The live (unconsumed, unsuperseded, unexpired) row of this user and session. */
function liveRow(c: Context<SessionContext>, now: Date) {
  return db().accountSetupRequest.findFirst({
    where: {
      id: c.req.param('id'), userId: c.get('user').id, sessionId: c.get('session').id,
      consumedAt: null, supersededAt: null, expiresAt: { gt: now },
    },
  });
}

/**
 * Where the owner asked to set up. No `nodeUrl` (or a typed address of TinyCloud's own nodes): TinyCloud hosting.
 * Anything else must be an exact https origin; the guard decides the rest.
 */
function requestedNode(input: Record<string, unknown>): { placement: 'tinycloud' } | { placement: 'custom'; origin: string | null } | null {
  if (input.placement === undefined || input.placement === ACCOUNT_SETUP_PLACEMENT) return { placement: 'tinycloud' };
  if (input.placement !== ACCOUNT_SETUP_CUSTOM_PLACEMENT) return null;
  if (canonicalTrustedTinyCloudHost(input.nodeUrl, trustedTinyCloudBootstrapHost()) !== null) return { placement: 'tinycloud' };
  return { placement: 'custom', origin: canonicalOwnNodeOrigin(input.nodeUrl) };
}

accountSetupRouter.post('/prepare', async (c) => {
  const started = Date.now();
  const user = c.get('user');
  const session = c.get('session');
  const input = await body(c);
  if (typeof input.keyId !== 'string' || input.keyId.length === 0 || input.keyId.length > 64) {
    return c.json(KEY_NOT_FOUND, 404);
  }
  const requested = requestedNode(input);
  if (!requested) return c.json(ACCOUNT_SETUP_UNAVAILABLE, 400);
  const key = await db().ethereumKey.findFirst({
    where: { id: input.keyId, custody: 'PERSONAL', userId: user.id, archivedAt: null }, select: SETUP_KEY_SELECT,
  });
  if (!key) return c.json(KEY_NOT_FOUND, 404);
  if (key.keyType !== 'MANAGED' || !key.sealedBlob) return c.json(WALLET_KEY_UNAVAILABLE, 403);

  const refuseOwnNode = async () => {
    await sleep(Math.max(0, started + OWN_NODE_REFUSAL_MIN_MS - Date.now()));
    return c.json(OWN_NODE_REFUSAL, 422);
  };
  let nodeUrl: string;
  let nodeDid: string;
  try {
    if (await registryHasRecord(key.address)) return c.json({ state: 'present' });
    // OpenKey's default (TC-4593): an account with Auto-Sign on that never chose its own node is set up on TinyCloud
    // hosting with no screen and no tap; the page shows it done. Anything else (Auto-Sign off, an owner who chose their
    // own node, a run that failed, a key other than the owner's canonical TinyCloud key) gets the confirmation below,
    // which the owner may also skip.
    if (requested.placement === 'tinycloud' && key.isCanonicalTinyCloud && defaultTinyCloudAccountEnabled()) {
      const blob = key.sealedBlob;
      const auto = await ensureDefaultTinyCloudAccount({
        prisma: db(), userId: user.id,
        key: { id: key.id, address: key.address, keyType: key.keyType, isCanonicalTinyCloud: key.isCanonicalTinyCloud },
        privateKey: () => unsealManagedKey(key, blob),
      });
      if (auto.status === 'published' || auto.status === 'present') return c.json({ state: auto.status });
    }
    if (requested.placement === 'tinycloud') {
      nodeUrl = trustedTinyCloudBootstrapHost();
      nodeDid = await readNodeDid(nodeUrl);
    } else {
      if (requested.origin === null || !takeOwnNodeAttempt(user.id)) return await refuseOwnNode();
      nodeUrl = requested.origin;
      try {
        nodeDid = await prepareOwnNode(nodeUrl);
      } catch {
        return await refuseOwnNode();
      }
    }
  } catch (error) {
    if (error instanceof AccountSetupError) return c.json({ error: error.message, code: error.code }, 503);
    return c.json(ACCOUNT_SETUP_UNAVAILABLE, 503);
  }
  const placement = requested.placement;

  const now = new Date();
  // An account that can confirm neither by passkey nor by email code gets no row.
  const stepUp = await hasStepUpPasskey(user.id) ? 'passkey' : await emailVerified(user.id, user.email) ? 'email' : null;
  if (stepUp === null) return c.json(NO_STEP_UP, 403);
  const leaseStart = new Date(now.getTime() - ACCOUNT_SETUP_APPROVING_LEASE_MS);
  const row = await db().$transaction(async (tx) => {
    // One prepare per key at a time: the key row lock orders them, so two taps cannot leave two fresh rows.
    await tx.$queryRaw`SELECT id FROM "ethereum_keys" WHERE id = ${key.id} FOR UPDATE`;
    const live = await tx.accountSetupRequest.findFirst({
      where: {
        keyId: key.id, userId: user.id, sessionId: session.id, placement, nodeUrl, nodeDid,
        consumedAt: null, supersededAt: null, approvingAt: null, expiresAt: { gt: now },
      },
      orderBy: { createdAt: 'desc' },
    });
    if (live) return live;
    // Requests outlive their session (the owner's approved placement must, TC-4436), so the key's dead ones go here:
    // never approved, already replaced or past their window, and not under an approval's lease.
    await tx.accountSetupRequest.deleteMany({
      where: {
        keyId: key.id, consumedAt: null,
        OR: [{ supersededAt: { not: null } }, { expiresAt: { lte: now } }],
        AND: [{ OR: [{ approvingAt: null }, { approvingAt: { lt: leaseStart } }] }],
      },
    });
    // A row another call is approving keeps its lease; any other open row for the key ends here.
    await tx.accountSetupRequest.updateMany({
      where: {
        keyId: key.id, consumedAt: null, supersededAt: null,
        OR: [{ approvingAt: null }, { approvingAt: { lt: leaseStart } }],
      },
      data: { supersededAt: now },
    });
    const record = accountSetupPayload({ address: key.address, nodeUrl, nodeDid, at: now });
    return tx.accountSetupRequest.create({ data: {
      id: randomUUID(),
      userId: user.id,
      sessionId: session.id,
      keyId: key.id,
      chainId: ACCOUNT_SETUP_CHAIN_ID,
      requestOrigin: exactOrigin(input.requestOrigin),
      placement,
      nodeUrl,
      nodeDid,
      payload: record.payload,
      payloadDigest: record.payloadDigest,
      expiresAt: new Date(now.getTime() + ACCOUNT_SETUP_TTL_MS),
      createdAt: now,
    } });
  });
  return c.json({
    state: 'ready',
    id: row.id,
    record: row.payload,
    placement: row.placement,
    nodeUrl: row.nodeUrl,
    nodeDid: row.nodeDid,
    expiresAt: row.expiresAt.toISOString(),
    stepUp,
  });
});

async function emailVerified(userId: string, email: string | undefined): Promise<boolean> {
  if (!email) return false;
  const user = await db().user.findUnique({ where: { id: userId }, select: { emailVerified: true } });
  return user?.emailVerified === true;
}

accountSetupRouter.post('/:id/passkey', async (c) => {
  const user = c.get('user');
  const session = c.get('session');
  const row = await liveRow(c, new Date());
  if (!row) return c.json(REQUEST_NOT_FOUND, 404);
  const offer = await createApprovalPasskeyChallenge(
    db(), { sessionId: session.id, userId: user.id },
    { purpose: 'account_setup', requestDigest: approvalRequestDigest(row.id, row.payloadDigest) },
  );
  if (offer) return c.json({ stepUp: 'passkey', ...offer });
  if (await emailVerified(user.id, user.email)) return c.json({ stepUp: 'email', email: maskEmail(user.email) });
  return c.json(NO_STEP_UP, 403);
});

accountSetupRouter.post('/:id/email-code', async (c) => {
  const user = c.get('user');
  const session = c.get('session');
  const row = await liveRow(c, new Date());
  if (!row) return c.json(REQUEST_NOT_FOUND, 404);
  // The email code is for an account with no step-up passkey only: it never stands in for one.
  if (await hasStepUpPasskey(user.id)) return c.json(PASSKEY_APPROVAL_REQUIRED, 403);
  if (!await emailVerified(user.id, user.email)) return c.json(NO_STEP_UP, 403);
  // Codes mailed are limited per user across all requests and sessions; a call that mails nothing costs nothing.
  if (!await spendAccountSetupBudget(db(), user.id, 'send', session.id)) return c.json(TOO_MANY_ATTEMPTS, 429);
  const sent = await sendAccountSetupCode(db(), {
    sessionId: session.id, requestId: row.id, email: user.email, requestOrigin: row.requestOrigin, nodeUrl: row.nodeUrl,
  });
  if (sent !== 'sent') await refundAccountSetupBudget(db(), user.id, 'send', session.id);
  if (sent === 'unavailable') return c.json(ACCOUNT_SETUP_UNAVAILABLE, 503);
  return c.json({ sent: sent === 'sent', email: maskEmail(user.email) });
});

type StepUpRefusal = { body: { error: string; code: string }; status: 403 | 429 };

/**
 * The owner's step-up for this row. Each attempt with a proof spends one unit of the user's hourly `verify` budget
 * (account-setup-budget.ts) before it is graded: the user's total, and the share one session may take of it. A confirmed
 * attempt refunds the unit, so only attempts that did not confirm count, whatever the row.
 */
async function stepUpRefusal(
  c: Context<SessionContext>, row: { id: string; payloadDigest: string }, input: Record<string, unknown>,
): Promise<StepUpRefusal | null> {
  const user = c.get('user');
  const session = c.get('session');
  const subject = { sessionId: session.id, userId: user.id };
  if (input.passkeyAssertion !== undefined) {
    if (!await spendAccountSetupBudget(db(), user.id, 'verify', session.id)) return { body: TOO_MANY_ATTEMPTS, status: 429 };
    const result = await verifyApprovalPasskey(db(), subject, {
      purpose: 'account_setup', requestDigest: approvalRequestDigest(row.id, row.payloadDigest),
    }, input.passkeyAssertion);
    if (result === 'verified') {
      await refundAccountSetupBudget(db(), user.id, 'verify', session.id);
      return null;
    }
    return { body: result === 'not_step_up' ? PASSKEY_APPROVAL_NOT_STEP_UP : PASSKEY_APPROVAL_INVALID, status: 403 };
  }
  if (input.emailCode !== undefined) {
    if (await hasStepUpPasskey(user.id)) return { body: PASSKEY_APPROVAL_REQUIRED, status: 403 };
    if (!await spendAccountSetupBudget(db(), user.id, 'verify', session.id)) return { body: TOO_MANY_ATTEMPTS, status: 429 };
    const grade = await gradeAccountSetupCode(db(), { sessionId: session.id, requestId: row.id, code: input.emailCode });
    if (grade === 'match') {
      await refundAccountSetupBudget(db(), user.id, 'verify', session.id);
      return null;
    }
    return { body: grade === 'missing' ? CODE_ENDED : CODE_INVALID, status: 403 };
  }
  return { body: PASSKEY_APPROVAL_REQUIRED, status: 403 };
}

accountSetupRouter.post('/:id/approve', async (c) => {
  const user = c.get('user');
  const session = c.get('session');
  const id = c.req.param('id');
  const input = await body(c);
  const now = new Date();
  // 1. The lease: one approve call at a time holds the row.
  const lease = new Date(now);
  const leased = await db().accountSetupRequest.updateMany({
    where: {
      id, userId: user.id, sessionId: session.id, consumedAt: null, supersededAt: null, expiresAt: { gt: now },
      OR: [{ approvingAt: null }, { approvingAt: { lt: new Date(now.getTime() - ACCOUNT_SETUP_APPROVING_LEASE_MS) } }],
    },
    data: { approvingAt: lease },
  });
  if (leased.count !== 1) return c.json(REQUEST_USED, 409);
  const row = await db().accountSetupRequest.findUniqueOrThrow({ where: { id } });
  // 2. The owner's step-up for this row. A refusal frees the lease so the owner can retry.
  const refusal = await stepUpRefusal(c, row, input);
  if (refusal) {
    await db().accountSetupRequest.updateMany({ where: { id, approvingAt: lease, consumedAt: null }, data: { approvingAt: null } });
    return c.json(refusal.body, refusal.status);
  }
  // 3. Consume: only while this call's lease holds and no newer prepare superseded the row.
  const consumed = await db().accountSetupRequest.updateMany({
    where: { id, approvingAt: lease, supersededAt: null, consumedAt: null },
    data: { consumedAt: new Date(), outcome: 'pending' },
  });
  if (consumed.count !== 1) return c.json(REQUEST_USED, 409);
  return c.json(await advance(id, user.id, session.id));
});

accountSetupRouter.post('/:id/finish', async (c) => {
  const row = await db().accountSetupRequest.findFirst({
    where: { id: c.req.param('id'), userId: c.get('user').id, sessionId: c.get('session').id, consumedAt: { not: null } },
    select: { id: true },
  });
  if (!row) return c.json(REQUEST_NOT_FOUND, 404);
  return c.json(await advance(row.id, c.get('user').id, c.get('session').id));
});

type SetupState =
  | { state: 'published' | 'present' | 'working' }
  | { state: 'failed'; code: string; error: string; retry: boolean };

/**
 * The next step of a consumed row: its outcome when it has one; otherwise, under the row's publishing lease, the setup
 * run and the record. A call that finds the lease held answers `working`.
 */
async function advance(id: string, userId: string, sessionId: string): Promise<SetupState> {
  const now = new Date();
  const row = await db().accountSetupRequest.findFirstOrThrow({ where: { id, userId, sessionId } });
  if (row.outcome === 'published' || row.outcome === 'present') return { state: row.outcome };
  if (row.outcome === 'failed') return { state: 'failed', code: row.failureCode ?? WINDOW_PASSED.code, error: WINDOW_PASSED.error, retry: false };
  if (now.getTime() - row.createdAt.getTime() > ACCOUNT_SETUP_RECORD_WINDOW_MS) {
    await db().accountSetupRequest.updateMany({ where: { id, outcome: 'pending' }, data: { outcome: 'failed', failureCode: WINDOW_PASSED.code } });
    return { state: 'failed', code: WINDOW_PASSED.code, error: WINDOW_PASSED.error, retry: false };
  }
  const lease = new Date(now);
  const claimed = await db().accountSetupRequest.updateMany({
    where: {
      id, outcome: 'pending',
      OR: [{ publishingAt: null }, { publishingAt: { lt: new Date(now.getTime() - ACCOUNT_SETUP_PUBLISHING_LEASE_MS) } }],
    },
    data: { publishingAt: lease },
  });
  if (claimed.count !== 1) return { state: 'working' };
  const key = await db().ethereumKey.findFirst({ where: { id: row.keyId, custody: 'PERSONAL', userId, archivedAt: null }, select: SETUP_KEY_SELECT });
  const result = key
    ? await runAccountSetup(db(), row, key)
    : { state: 'failed' as const, code: 'account_setup_key_not_found', message: KEY_NOT_FOUND.error };
  if (result.state === 'published' || result.state === 'present') {
    await db().accountSetupRequest.updateMany({
      where: { id, publishingAt: lease, outcome: 'pending' }, data: { outcome: result.state, failureCode: null },
    });
    return { state: result.state };
  }
  await db().accountSetupRequest.updateMany({
    where: { id, publishingAt: lease, outcome: 'pending' },
    data: { publishingAt: null, failureCode: result.state === 'failed' ? result.code : null },
  });
  if (result.state === 'failed') return { state: 'failed', code: result.code, error: result.message, retry: true };
  return { state: 'working' };
}
