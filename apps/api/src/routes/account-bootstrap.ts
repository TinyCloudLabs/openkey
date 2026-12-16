import { Hono } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { attachSetCookies, extractCookieSessionSetCookies } from '../services/session-cookies';
import { scheduleDefaultTinyCloudAccountForUser } from '../services/default-tinycloud-account';
import { findActiveExport } from '../services/key-export';
import { listKeysForUser } from '../services/key-listing';
import { liveLeaseWhere } from '../services/renewal-lease-revocation';
import { termsRelease, termsStatus } from '../services/terms';

export type BootstrapSessionRead = {
  headers?: Headers;
  response: {
    session: Record<string, unknown> & { id: string; userId: string };
    user: Record<string, unknown> & { id: string; email: string };
  } | null;
};

export type BootstrapSessionResolver = (headers: Headers) => Promise<BootstrapSessionRead>;

/** What the dashboard's first paint reads besides keys (`?include=dashboard`). */
export type DashboardBootstrap = {
  /** An active ADMIN membership: the same rows `GET /api/organizations` lists, reduced to the link's test. */
  consoleAdmin: boolean;
  /** A live lease this sign-out does not stop: `GET /api/account/renewal-leases` with `!endsOnSignOut`. */
  renewing: boolean;
};

async function dashboardBootstrap(database: PrismaClient, userId: string, sessionId: string): Promise<DashboardBootstrap> {
  const now = new Date();
  const [admin, outlivingLease] = await Promise.all([
    database.organizationMembership.findFirst({
      where: {
        userId,
        role: 'ADMIN',
        status: 'ACTIVE',
        revokedAt: null,
        validFrom: { lte: now },
        OR: [{ validUntil: null }, { validUntil: { gt: now } }],
      },
      select: { role: true },
    }),
    // `endsOnSignOut` is a sign-in lease (no approval request) recorded under this session; any other live lease counts.
    database.renewalLease.findFirst({
      where: {
        AND: [
          liveLeaseWhere(userId, { kind: 'all' }, now),
          { OR: [{ approvalRequestId: { not: null } }, { sessionId: null }, { sessionId: { not: sessionId } }] },
        ],
      },
      select: { leaseCid: true },
    }),
  ]);
  return { consoleAdmin: admin !== null, renewing: outlivingLease !== null };
}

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
    attachSetCookies(c, extractCookieSessionSetCookies(c.req.raw.headers, resolved.headers));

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
    // TC-1441: the account's active key export, read with the session so the pending-export banner needs no second
    // round trip. Like `GET /api/account/exports/active` (a way out of the Terms gate), it is sent before and after
    // the Terms are accepted, and only to the browser session: a request carrying an Authorization header gets null.
    const activeExportRead = c.req.header('authorization')
      ? Promise.resolve(null)
      : findActiveExport(database, userId);
    const [terms, activeExport] = await Promise.all([termsStatus(database, userId, termsRelease()), activeExportRead]);
    if (terms.requiresAcceptance) {
      return c.json({
        authenticated: true,
        session,
        terms,
        keys: null,
        activeExport,
      });
    }

    // Signing popups need only the session and Terms before they can receive a request.
    // The request selects either a single key or the list, read by the widget as usual.
    if (c.req.query('include') === 'session') {
      return c.json({ authenticated: true, session, terms, keys: null, sessionOnly: true });
    }

    scheduleDefaultTinyCloudAccountForUser(database, userId);
    // Only once the Terms are accepted, like the keys and like the routes these replace.
    const includeDashboard = c.req.query('include') === 'dashboard';
    const [keys, dashboard] = await Promise.all([
      listKeysForUser(database, userId, false),
      includeDashboard ? dashboardBootstrap(database, userId, resolved.response.session.id) : undefined,
    ]);
    return c.json({
      authenticated: true,
      session,
      terms,
      keys,
      activeExport,
      ...(dashboard && { dashboard }),
    });
  });

  return router;
}
