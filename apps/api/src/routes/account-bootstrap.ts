import { Hono } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { scheduleDefaultTinyCloudAccountForUser } from '../services/default-tinycloud-account';
import { listKeysForUser } from '../services/key-listing';
import { termsRelease, termsStatus } from '../services/terms';

export type BootstrapSessionRead = {
  headers?: Headers;
  response: {
    session: Record<string, unknown> & { id: string; userId: string };
    user: Record<string, unknown> & { id: string; email: string };
  } | null;
};

export type BootstrapSessionResolver = (headers: Headers) => Promise<BootstrapSessionRead>;

/**
 * Combined session, Terms status, and conditional active key list for
 * initial page load (`GET /api/account/bootstrap`) to collapse the multi-step
 * boot waterfall into a single round trip without changing gating invariants.
 */
export function createAccountBootstrapRouter(
  database: PrismaClient,
  resolveSession: BootstrapSessionResolver,
) {
  const router = new Hono();
  router.use('*', requireAccountOriginForBearer);

  router.get('/', async (c) => {
    c.header('Cache-Control', 'no-store');
    const resolved = await resolveSession(c.req.raw.headers);
    for (const cookie of resolved.headers?.getSetCookie?.() ?? []) {
      c.header('Set-Cookie', cookie, { append: true });
    }

    if (!resolved.response) {
      return c.json({
        authenticated: false,
        session: null,
        terms: null,
        keys: null,
      });
    }

    // Never return the raw session token in JSON responses, matching /api/auth/get-session.
    const { token: _token, ...publicSession } = resolved.response.session;
    const session = {
      session: publicSession,
      user: resolved.response.user,
    };

    const userId = resolved.response.user.id;
    const terms = await termsStatus(database, userId, termsRelease());
    if (terms.requiresAcceptance) {
      return c.json({
        authenticated: true,
        session,
        terms,
        keys: null,
      });
    }

    scheduleDefaultTinyCloudAccountForUser(database, userId);
    const keys = await listKeysForUser(database, userId, false);
    return c.json({
      authenticated: true,
      session,
      terms,
      keys,
    });
  });

  return router;
}
