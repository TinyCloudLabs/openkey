// TC-1441 Track 4: key export routes.
//
// - /api/keys/:keyId/export/* and /api/keys/exports/:exportId/cancel: cookie session from an OpenKey browser origin
//   only (`rejectNonBrowserControlRequest` on every POST: no Authorization header, same-site Origin). GETs refuse an
//   Authorization header but do not need Origin (a cookie GET omits it).
// - /api/account/exports/active and /api/account/totp/*: the same rules.
// - /api/key-exports/cancel-*: the unauthenticated, single-use email cancel links. Mounted outside /api/keys (whose
//   router requires a session). Only failed lookups are throttled; a valid 256-bit token is never refused.
// Every answer is `Cache-Control: no-store`. Middleware is attached per route, never with `use('*')`, because this
// router shares the /api/keys and /api/account prefixes with other routers.
import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { SessionContext } from '../middleware/session';
import { rejectNonAccountOriginRequest, rejectNonBrowserControlRequest } from '../middleware/browser-control';
import {
  activeExportStatus,
  cancelByToken,
  cancelExport,
  claimEmailCode,
  claimExport,
  claimPasskeyOptions,
  inspectCancelToken,
  INVALID_TOKEN,
  keyExportStatus,
  parseCancelAction,
  requestEmailCode,
  requestExport,
  requestPasskeyOptions,
  type ExportError,
  type KeyExportDeps,
} from '../services/key-export';
import { beginTotpEnrolment, checkTotpCode, confirmTotpEnrolment, removeTotpFactor, totpStatus } from '../services/totp';
import { freshStepUpPasskey } from '../services/passkey-freshness';
import { consumeStepUpMarker } from '../services/email-otp-step-up';
import { factorEnrolledMail } from '../services/key-export-notifications';
import { log } from '../log';

const NO_STORE = { 'Cache-Control': 'no-store, no-cache, must-revalidate, private', Pragma: 'no-cache', Expires: '0' } as const;
const CLAIM_HEADERS = { ...NO_STORE, 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' } as const;

type Ctx = Context<SessionContext>;

const isError = (value: unknown): value is ExportError =>
  typeof value === 'object' && value !== null && 'status' in value && 'code' in value && typeof (value as ExportError).status === 'number';

function send(c: Ctx, value: unknown, okStatus: 200 | 201 = 200, headers: Record<string, string> = NO_STORE) {
  if (isError(value)) {
    const { status, ...body } = value;
    return c.json(body, status, headers);
  }
  return c.json(value as object, okStatus, headers);
}

const browserPost: MiddlewareHandler = async (c, next) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) {
    rejected.headers.set('Cache-Control', NO_STORE['Cache-Control']);
    return rejected;
  }
  await next();
};

const cookieGet: MiddlewareHandler = async (c, next) => {
  if (c.req.header('authorization')) return c.json({ error: 'Use your OpenKey browser session.' }, 403, NO_STORE);
  await next();
};

async function readJson(c: Ctx): Promise<Record<string, unknown>> {
  const body = await c.req.json().catch(() => null);
  return body && typeof body === 'object' && !Array.isArray(body) ? body as Record<string, unknown> : {};
}

function requestCtx(c: Ctx) {
  const forwarded = c.req.header('cf-connecting-ip') ?? c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null;
  return { userId: c.get('user').id, sessionId: c.get('session').id, ip: forwarded, userAgent: c.req.header('user-agent') ?? null };
}

export type KeyExportRouteDeps = KeyExportDeps & {
  /** `requireSession` in the API; a stand-in under tests. */
  session: MiddlewareHandler<SessionContext>;
};

/** Mounted at /api/keys, ahead of keysRouter. */
export function createKeyExportRouter(deps: KeyExportRouteDeps) {
  const router = new Hono<SessionContext>();
  const post = [bodyLimit({ maxSize: 16 * 1024 }), browserPost, deps.session] as const;

  router.get('/:keyId/export/status', cookieGet, deps.session, async (c) =>
    send(c, await keyExportStatus(deps, c.get('user').id, c.req.param('keyId'))));

  router.post('/:keyId/export/request/passkey-options', ...post, async (c) =>
    send(c, await requestPasskeyOptions(deps, requestCtx(c), c.req.param('keyId'))));

  router.post('/:keyId/export/request/email-otp', ...post, async (c) =>
    send(c, await requestEmailCode(deps, requestCtx(c), c.req.param('keyId'))));

  router.post('/:keyId/export/request', ...post, async (c) => {
    const body = await readJson(c);
    return send(c, await requestExport(deps, requestCtx(c), c.req.param('keyId'), {
      confirmation: body.confirmation, passkeyAssertion: body.passkeyAssertion, emailOtp: body.emailOtp, totpCode: body.totpCode,
    }), 201);
  });

  router.post('/:keyId/export/:exportId/claim/passkey-options', ...post, async (c) => {
    const body = await readJson(c);
    return send(c, await claimPasskeyOptions(deps, { ...requestCtx(c), keyId: c.req.param('keyId'), exportId: c.req.param('exportId') }, body.ephemeralPublicKey));
  });

  router.post('/:keyId/export/:exportId/claim/email-otp', ...post, async (c) =>
    send(c, await claimEmailCode(deps, { ...requestCtx(c), keyId: c.req.param('keyId'), exportId: c.req.param('exportId') })));

  router.post('/:keyId/export/:exportId/claim', ...post, async (c) => {
    const body = await readJson(c);
    const result = await claimExport(deps, { ...requestCtx(c), keyId: c.req.param('keyId'), exportId: c.req.param('exportId') }, {
      ephemeralPublicKey: body.ephemeralPublicKey, includeQuote: body.includeQuote,
      passkeyAssertion: body.passkeyAssertion, emailOtp: body.emailOtp, totpCode: body.totpCode,
    });
    return send(c, result, 200, CLAIM_HEADERS);
  });

  // A way out (WAYS_OUT in index.ts): cancelling needs the session only, never 2FA.
  router.post('/exports/:exportId/cancel', ...post, async (c) => {
    const body = await readJson(c);
    const action = parseCancelAction(body.action, true);
    if (!action) return c.json({ error: 'Unknown action', code: 'invalid_action' }, 400, NO_STORE);
    return send(c, await cancelExport(deps, {
      userId: c.get('user').id, exportId: c.req.param('exportId'), action, source: 'session', keepSessionId: c.get('session').id,
    }));
  });

  return router;
}

const STEP_UP_REQUIRED = { error: "Confirm it's you first.", code: 'step_up_required' } as const;

async function totpStepUp(deps: KeyExportRouteDeps, c: Ctx, purpose: 'totp_register' | 'totp_remove') {
  const userId = c.get('user').id;
  const sessionId = c.get('session').id;
  const hasPasskey = await deps.db.passkey.count({ where: { userId, countsForStepUp: true } }) > 0;
  if (hasPasskey) {
    const fresh = await freshStepUpPasskey(deps.db, sessionId, userId);
    return fresh ? 'passkey_step_up' as const : null;
  }
  return await consumeStepUpMarker(deps.db, purpose, sessionId) !== null ? 'email_step_up' as const : null;
}

/** Mounted at /api/account, ahead of accountRouter. */
export function createAccountExportRouter(deps: KeyExportRouteDeps) {
  const router = new Hono<SessionContext>();
  const post = [bodyLimit({ maxSize: 4096 }), browserPost, deps.session] as const;

  // A way out: read while the Terms gate is up, so the banner can offer Cancel.
  router.get('/exports/active', cookieGet, deps.session, async (c) => send(c, await activeExportStatus(deps, c.get('user').id)));

  router.get('/totp', cookieGet, deps.session, async (c) => send(c, await totpStatus(deps.db, c.get('user').id)));

  router.post('/totp/begin', ...post, async (c) => {
    const via = await totpStepUp(deps, c, 'totp_register');
    if (!via) return c.json(STEP_UP_REQUIRED, 403, NO_STORE);
    const result = await beginTotpEnrolment(deps.db, deps.tee, c.get('user'), via);
    if (result.status === 'already_enrolled') {
      return c.json({ error: 'An authenticator app is already set up. Remove it first.', code: 'totp_already_enrolled' }, 409, NO_STORE);
    }
    return c.json(result, 200, NO_STORE);
  });

  router.post('/totp/confirm', ...post, async (c) => {
    const body = await readJson(c);
    const result = await confirmTotpEnrolment(deps.db, deps.tee, c.get('user').id, body.code, deps.now?.() ?? new Date());
    if (result === 'locked') return c.json({ error: 'Too many wrong codes. Try again in an hour.', code: 'totp_locked' }, 429, NO_STORE);
    if (result !== 'verified') return c.json({ error: "That code didn't work.", code: 'totp_invalid' }, 400, NO_STORE);
    log('info', 'totp_enrolled');
    await deps.mailer(factorEnrolledMail(c.get('user').email, 'authenticator app', crypto.randomUUID())).catch(() => undefined);
    return c.json({ status: 'enrolled' }, 200, NO_STORE);
  });

  router.post('/totp/remove', ...post, async (c) => {
    const body = await readJson(c);
    const via = await totpStepUp(deps, c, 'totp_remove');
    if (!via) return c.json(STEP_UP_REQUIRED, 403, NO_STORE);
    // Without a passkey, the mailbox alone never removes the app: the current code is needed too.
    if (via === 'email_step_up') {
      const code = await checkTotpCode(deps.db, deps.tee, c.get('user').id, body.code, deps.now?.() ?? new Date());
      if (code === 'locked') return c.json({ error: 'Too many wrong codes. Try again in an hour.', code: 'totp_locked' }, 429, NO_STORE);
      if (code !== 'verified') return c.json({ error: "That code didn't work.", code: 'totp_invalid' }, 400, NO_STORE);
    }
    // The database trigger cancels an active key export in the same statement (security_factor_changed).
    const removed = await removeTotpFactor(deps.db, c.get('user').id);
    if (removed) log('info', 'totp_removed');
    return c.json({ removed }, 200, NO_STORE);
  });

  return router;
}

/** Mounted at /api/key-exports: the email cancel links. No session; failed lookups only are throttled. */
export function createPublicExportCancelRouter(deps: KeyExportDeps, limits = { failuresPerMinute: 20 }) {
  const router = new Hono();
  const failures = new Map<string, { count: number; windowStart: number }>();
  const headers = { ...NO_STORE, 'Referrer-Policy': 'no-referrer' };
  const clientKey = (c: Context) => c.req.header('cf-connecting-ip') ?? 'unknown';
  const overLimit = (key: string) => {
    const entry = failures.get(key);
    return !!entry && Date.now() - entry.windowStart < 60_000 && entry.count >= limits.failuresPerMinute;
  };
  const recordFailure = (key: string) => {
    const now = Date.now();
    const entry = failures.get(key);
    if (!entry || now - entry.windowStart >= 60_000) failures.set(key, { count: 1, windowStart: now });
    else entry.count++;
    if (failures.size > 10_000) failures.clear();
  };
  const guard: MiddlewareHandler = async (c, next) => {
    const rejected = rejectNonAccountOriginRequest(c);
    if (rejected) return rejected;
    await next();
  };
  const invalid = (c: Context) => {
    const key = clientKey(c);
    const throttled = overLimit(key);
    recordFailure(key);
    return throttled ? c.json(INVALID_TOKEN, 429, headers) : c.json(INVALID_TOKEN, 200, headers);
  };

  router.post('/cancel-token/inspect', bodyLimit({ maxSize: 4096 }), guard, async (c) => {
    const body = await c.req.json().catch(() => null) as { token?: unknown } | null;
    const inspected = await inspectCancelToken(deps, body?.token);
    return inspected ? c.json(inspected, 200, headers) : invalid(c);
  });

  router.post('/cancel-by-token', bodyLimit({ maxSize: 4096 }), guard, async (c) => {
    const body = await c.req.json().catch(() => null) as { token?: unknown; action?: unknown } | null;
    const action = parseCancelAction(body?.action, false);
    if (!action) return c.json({ error: 'Unknown action', code: 'invalid_action' }, 400, headers);
    const result = await cancelByToken(deps, body?.token, action);
    if (!result) return invalid(c);
    if (isError(result)) {
      const { status, ...rest } = result;
      return c.json(rest, status, headers);
    }
    return c.json({ valid: true, ...result }, 200, headers);
  });

  return router;
}
