// Confirming an approval with an email code or a passkey on another device, and the account's list of skips.
//
//   POST   /                      start a step-up for an offered challenge: { challengeToken, method, trustRequested }
//   GET    /:id                   the step-up's status, for the screen that started it
//   POST   /:id/email-code        { code }
//   POST   /:id/open              the other device opened the link: { secret }
//   POST   /:id/confirm           the other device's passkey answer: { secret, response }
//   POST   /:id/decline           { secret }
//   GET    /trust                 the account's skips (Account -> Devices)
//   DELETE /trust/:id             stop one skip
//
// Every route needs a session; every write also needs OpenKey's own origin. Each step-up is bound to the session that started it; the
// other device's routes need the same account.
import { Hono } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { isAccountOriginAllowed } from '../origin-policy';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { requireSession, type SessionContext } from '../middleware/session';
import { readApprovalChallenge, relyingParty } from '../services/approval-passkey';
import {
  approvalStepUpStatus,
  confirmApprovalStepUp,
  declineApprovalStepUp,
  listSessionTrusts,
  openApprovalStepUp,
  revokeSessionTrust,
  startApprovalStepUp,
  StepUpError,
  verifyApprovalStepUpCode,
  type StepUpDatabase,
} from '../services/approval-step-up';

const STEP_UP_ID = /^[A-Za-z0-9_-]{22}$/;

export function createApprovalStepUpRouter(db: PrismaClient) {
  const router = new Hono<SessionContext>();
  const stepUpDb = db as unknown as StepUpDatabase;

  // Writes need the account origin. A same-origin browser GET (or one through the dev proxy) sends no Origin header,
  // so reads rely on the session cookie and, for a bearer token, on `requireAccountOriginForBearer` below.
  router.use('*', async (c, next) => {
    const read = c.req.method === 'GET' || c.req.method === 'HEAD';
    if (!read && !isAccountOriginAllowed(c.req.header('origin'), 'http://localhost:5173,http://localhost:3000')) {
      return c.json({ error: 'Requests are accepted only from the OpenKey account origin' }, 403);
    }
    await next();
  });
  router.use('*', requireAccountOriginForBearer, requireSession);
  router.use('*', async (c, next) => {
    await next();
    c.header('Cache-Control', 'no-store');
  });
  router.onError((error, c) => {
    if (error instanceof StepUpError) return c.json({ error: error.message, code: error.code, ...error.extra }, error.status);
    throw error;
  });

  const subject = (c: { get: (key: 'user' | 'session') => unknown }) => {
    const user = c.get('user') as SessionContext['Variables']['user'];
    const session = c.get('session') as SessionContext['Variables']['session'] | undefined;
    return { user, sessionId: session?.id ?? null };
  };

  router.post('/', async (c) => {
    const { user, sessionId } = subject(c);
    if (sessionId === null) return c.json({ error: 'Unauthorized' }, 401);
    const body = await c.req.json<{ challengeToken?: unknown; method?: unknown; trustRequested?: unknown }>().catch(() => null);
    const challenge = await readApprovalChallenge(db, { userId: user.id, sessionId }, body?.challengeToken);
    if (!challenge) {
      return c.json({ error: 'This request expired. Close this and tap Approve again.', code: 'step_up_challenge_expired' }, 410);
    }
    const started = await startApprovalStepUp(stepUpDb, {
      userId: user.id, sessionId, email: user.email, challenge, method: body?.method, trustRequested: body?.trustRequested,
      linkOrigin: process.env.WEBAUTHN_ORIGIN ?? 'https://openkey.so',
    });
    return c.json(started);
  });

  router.get('/trust', async (c) => {
    const { user, sessionId } = subject(c);
    return c.json({ trusts: await listSessionTrusts(stepUpDb, user.id, sessionId) });
  });

  router.delete('/trust/:id', async (c) => {
    const { user } = subject(c);
    const removed = await revokeSessionTrust(stepUpDb, user.id, c.req.param('id'));
    return removed ? c.json({ ok: true }) : c.json({ error: 'Not found', code: 'not_found' }, 404);
  });

  router.get('/:id', async (c) => {
    const { user, sessionId } = subject(c);
    const id = c.req.param('id');
    if (sessionId === null || !STEP_UP_ID.test(id)) return c.json({ error: 'Not found', code: 'not_found' }, 404);
    const status = await approvalStepUpStatus(stepUpDb, { userId: user.id, sessionId }, id);
    return status ? c.json(status) : c.json({ error: 'Not found', code: 'not_found' }, 404);
  });

  router.post('/:id/email-code', async (c) => {
    const { user, sessionId } = subject(c);
    const id = c.req.param('id');
    if (sessionId === null || !STEP_UP_ID.test(id)) return c.json({ error: 'Not found', code: 'not_found' }, 404);
    const body = await c.req.json<{ code?: unknown }>().catch(() => null);
    const outcome = await verifyApprovalStepUpCode(stepUpDb, { userId: user.id, sessionId }, id, body?.code);
    if (outcome === 'verified') return c.json({ status: 'verified' });
    if (outcome === 'attempts_exhausted') {
      return c.json({ error: 'Too many wrong codes. Send a new code.', code: 'step_up_code_attempts' }, 429);
    }
    return c.json({ error: "That code didn't work or expired. Check your email or send a new code.", code: 'step_up_code_invalid' }, 400);
  });

  router.post('/:id/open', async (c) => {
    const { user } = subject(c);
    const body = await c.req.json<{ secret?: unknown }>().catch(() => null);
    return c.json(await openApprovalStepUp(stepUpDb, user.id, c.req.param('id'), body?.secret, relyingParty()));
  });

  router.post('/:id/confirm', async (c) => {
    const { user } = subject(c);
    const body = await c.req.json<{ secret?: unknown; response?: unknown }>().catch(() => null);
    const outcome = await confirmApprovalStepUp(stepUpDb, user.id, c.req.param('id'), body?.secret, body?.response, relyingParty());
    if (outcome === 'verified') return c.json({ status: 'verified' });
    if (outcome === 'not_step_up') {
      return c.json({
        error: "This passkey can sign in but can't approve. Use a passkey that can approve, then try again.",
        code: 'passkey_not_step_up_capable',
      }, 403);
    }
    return c.json({ error: "Your passkey didn't confirm this. Try again.", code: 'passkey_approval_invalid' }, 403);
  });

  router.post('/:id/decline', async (c) => {
    const { user } = subject(c);
    const body = await c.req.json<{ secret?: unknown }>().catch(() => null);
    await declineApprovalStepUp(stepUpDb, user.id, c.req.param('id'), body?.secret);
    return c.json({ status: 'declined' });
  });

  return router;
}
