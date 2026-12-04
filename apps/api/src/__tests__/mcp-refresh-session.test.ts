import { describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import { createProviderInterceptors, type ProviderInterceptorDatabase } from '../services/native-delegation/interceptors';
import { mcpRefreshRefusal, type McpRefreshDatabase } from '../services/mcp-refresh-session';
import { mcpTokenStatus, type McpTokenStatusDatabase } from '../services/mcp-token-status';

// The interceptor reads the clock itself, so fixtures are relative to the real time.
const NOW = new Date();
const SECOND = 1000;

type Row = {
  clientId: string; userId: string; sessionId: string | null; scopes: string[];
  revoked: Date | null; expiresAt: Date; createdAt: Date;
};
const mcpRow: Row = {
  clientId: 'app', userId: 'u', sessionId: 's', scopes: ['openid', 'tinycloud:mcp'],
  revoked: null, expiresAt: new Date(NOW.getTime() + 86_400_000), createdAt: new Date(NOW.getTime() - 3_600_000),
};
type Connection = { expiresAt: Date; user: { lockedAt: Date | null; reviewerHoldAt: Date | null; reviewerBinding: { installEpoch: number } | null } | null };
type World = {
  row?: Row | null;
  client?: { disabled: boolean } | null;
  consent?: { scopes: string[]; createdAt: Date; reviewerEpoch?: number } | null;
  session?: { id: string; createdAt?: Date; reviewerEpoch?: number;
    user?: { reviewerBinding: { installEpoch: number; clientId: string; store: string } } } | null;
  connection?: Connection | null;
  fail?: 'row' | 'client' | 'consent' | 'session' | 'connection';
};
const live: World = {
  row: mcpRow,
  client: { disabled: false },
  consent: { scopes: ['openid', 'email', 'tinycloud:mcp'], createdAt: new Date(NOW.getTime() - 7_200_000) },
  session: { id: 's' },
};

function world(w: World) {
  const queries: { session: unknown[]; connection: unknown[]; others: string[] } = { session: [], connection: [], others: [] };
  const maybeFail = (what: NonNullable<World['fail']>) => { queries.others.push(what); if (w.fail === what) throw new Error('db down'); };
  const db = {
    reviewerAccount: { findUnique: async () => null },
    oauthRefreshToken: { findUnique: async () => { maybeFail('row'); return w.row ?? null; } },
    oauthClient: { findUnique: async () => { maybeFail('client'); return w.client ?? null; } },
    oauthConsent: { findUnique: async () => { maybeFail('consent'); return w.consent ?? null; } },
    mcpConnection: { findFirst: async (query: unknown) => { queries.connection.push(query); if (w.fail === 'connection') throw new Error('db down'); return w.connection ?? null; } },
    session: { findFirst: async (query: unknown) => { queries.session.push(query); if (w.fail === 'session') throw new Error('db down'); return w.session ?? null; } },
  } as unknown as McpRefreshDatabase;
  return { db, queries };
}
const guard = (w: World, client: string | null = 'app', scope: string | null = null) =>
  mcpRefreshRefusal(world({ ...live, ...w }).db, {}, 'refresh-token', client, scope, NOW);
const ended = { status: 400, error: 'invalid_grant' };

describe('mcpRefreshRefusal: a found, unrevoked, unexpired MCP row of the requesting client', () => {
  test('a standing connection goes on to the provider; the session lookup is bound to the row\'s unlocked user and the clock', async () => {
    const { db, queries } = world(live);
    expect(await mcpRefreshRefusal(db, {}, 'refresh-token', 'app', null, NOW)).toBeNull();
    expect(queries.session).toEqual([{ where: { id: 's', userId: 'u', expiresAt: { gt: NOW }, user: { lockedAt: null, reviewerHoldAt: null } }, select: { id: true, createdAt: true, reviewerEpoch: true, user: { select: { reviewerBinding: true } } } }]);
  });

  test.each([
    ['a missing or expired session', { session: null }],
    ['no session id on the row', { row: { ...mcpRow, sessionId: null } }],
    ['a missing client', { client: null }],
    ['a disabled client', { client: { disabled: true } }],
    ['a missing consent', { consent: null }],
    ['a consent narrowed below the token\'s scopes', { consent: { scopes: ['openid'], createdAt: new Date(NOW.getTime() - 7_200_000) } }],
    ['a consent created after the token, in a later second', { consent: { scopes: live.consent!.scopes, createdAt: new Date(mcpRow.createdAt.getTime() + 2 * SECOND) } }],
  ] as [string, World][])('%s is invalid_grant', async (_name, change) => {
    expect(await guard(change)).toMatchObject(ended);
  });

  test('a consent created in the same second as the token still stands', async () => {
    const created = new Date(Math.floor(mcpRow.createdAt.getTime() / 1000) * 1000 + 400);
    expect(await guard({ row: { ...mcpRow, createdAt: new Date(created.getTime() - 400) }, consent: { scopes: live.consent!.scopes, createdAt: created } })).toBeNull();
  });

  test('the requested scope, not the row\'s, is checked against the consent when the request names one', async () => {
    expect(await guard({}, 'app', 'tinycloud:mcp')).toBeNull();
    expect(await guard({}, 'app', 'tinycloud:mcp tinycloud:manage-key')).toMatchObject(ended);
    expect(await guard({ consent: { scopes: ['openid'], createdAt: live.consent!.createdAt } }, 'app', 'openid')).toBeNull();
  });
});

describe('mcpRefreshRefusal: everything else is the provider\'s call, with no connection lookup', () => {
  test.each([
    ['an unknown token', { row: null }],
    ['a revoked token (reuse detection must still run)', { row: { ...mcpRow, revoked: new Date(NOW.getTime() - 1000) } }],
    ['an expired token', { row: { ...mcpRow, expiresAt: new Date(NOW.getTime() - 1000) } }],
    ['a token without the MCP scope', { row: { ...mcpRow, scopes: ['openid', 'offline_access'] } }],
  ] as [string, World][])('%s', async (_name, change) => {
    const w = { ...live, ...change, session: null, consent: null, client: null };
    const { db, queries } = world(w);
    expect(await mcpRefreshRefusal(db, {}, 'refresh-token', 'app', null, NOW)).toBeNull();
    expect(queries.session).toEqual([]);
    expect(queries.others).toEqual(['row']);
  });

  test('another client\'s token, whether the request names none or a different one', async () => {
    const { db, queries } = world({ ...live, session: null });
    expect(await mcpRefreshRefusal(db, {}, 'refresh-token', 'other-app', null, NOW)).toBeNull();
    expect(await mcpRefreshRefusal(db, {}, 'refresh-token', null, null, NOW)).toBeNull();
    expect(queries.session).toEqual([]);
  });

  test('a token the provider would reject before any lookup (prefix mismatch)', async () => {
    const { db } = world({ ...live, session: null });
    expect(await mcpRefreshRefusal(db, { prefix: { refreshToken: 'rt_' } }, 'no-prefix', 'app', null, NOW)).toBeNull();
  });
});

describe('mcpRefreshRefusal: an error', () => {
  test.each(['row', 'client', 'consent', 'session', 'connection'] as const)('a failed %s lookup is 503 temporarily_unavailable with a retry hint, never invalid_grant', async (fail) => {
    expect(await guard({ fail })).toEqual({
      status: 503, error: 'temporarily_unavailable', description: expect.any(String), retryAfter: 5,
    });
  });
});

describe('mcpTokenStatus, shared with the token status check', () => {
  const status = (w: World, scopes: string[] = ['tinycloud:mcp'], issuedAtSeconds = Math.floor(mcpRow.createdAt.getTime() / 1000)) =>
    mcpTokenStatus(world({ ...live, ...w }).db as McpTokenStatusDatabase, { userId: 'u', clientId: 'app', sessionId: 's', scopes, issuedAtSeconds }, NOW);

  test('gives the reason a connection ended', async () => {
    expect(await status({})).toEqual({ active: true });
    expect(await status({ client: { disabled: true } })).toEqual({ active: false, reason: 'client' });
    expect(await status({ consent: null })).toEqual({ active: false, reason: 'consent' });
    expect(await status({ session: null })).toEqual({ active: false, reason: 'session' });
    expect(await status({}, ['tinycloud:manage-key'])).toEqual({ active: false, reason: 'scope' });
    expect(await status({}, ['tinycloud:mcp'], 1)).toEqual({ active: false, reason: 'older_than_consent' });
    expect(await mcpTokenStatus(world(live).db as McpTokenStatusDatabase, { userId: 'u', clientId: 'app', sessionId: null, scopes: [], issuedAtSeconds: 0 }, NOW))
      .toEqual({ active: false, reason: 'session' });
  });

  test.each([3599, 3600, 3601])('reviewer token status enforces age at %i seconds despite a later row expiry', async (age) => {
    expect(await status({
      consent: { ...live.consent!, reviewerEpoch: 1 },
      session: { id: 's', createdAt: new Date(NOW.getTime() - age * 1000), reviewerEpoch: 1,
        user: { reviewerBinding: { installEpoch: 1, clientId: 'app', store: 'openai' } } },
    })).toEqual(age < 3600 ? { active: true } : { active: false, reason: 'session' });
  });
});

describe('a recorded connection (mcp_connection row) is the standing; the approving session is no longer asked', () => {
  const recorded: Connection = { expiresAt: new Date(NOW.getTime() + 10 * 86_400_000), user: { lockedAt: null, reviewerHoldAt: null, reviewerBinding: null } };
  const status = (w: World) => mcpTokenStatus(
    world({ ...live, connection: recorded, session: null, ...w }).db as McpTokenStatusDatabase,
    { userId: 'u', clientId: 'app', sessionId: 's', scopes: ['tinycloud:mcp'], issuedAtSeconds: Math.floor(mcpRow.createdAt.getTime() / 1000) }, NOW);

  test('a standing row keeps the token active with no session at all, and the row is looked up for the token\'s own user, client and session', async () => {
    const { db, queries } = world({ ...live, connection: recorded, session: null });
    expect(await mcpRefreshRefusal(db, {}, 'refresh-token', 'app', null, NOW)).toBeNull();
    expect(queries.session).toEqual([]);
    expect(queries.connection).toEqual([{
      where: { sessionId: 's', clientId: 'app', userId: 'u' },
      select: { expiresAt: true, user: { select: { lockedAt: true, reviewerHoldAt: true, reviewerBinding: { select: { installEpoch: true } } } } },
    }]);
  });

  test.each([
    ['past its end', { ...recorded, expiresAt: new Date(NOW.getTime() - 1) }],
    ['exactly at its end', { ...recorded, expiresAt: NOW }],
    ['on a locked account', { ...recorded, user: { ...recorded.user!, lockedAt: new Date(NOW.getTime() - 1000) } }],
    ['on an account on reviewer hold', { ...recorded, user: { ...recorded.user!, reviewerHoldAt: new Date(NOW.getTime() - 1000) } }],
  ] as [string, Connection][])('a row %s ends it, even with a live approving session', async (_name, connection) => {
    expect(await status({ connection, session: { id: 's' } })).toEqual({ active: false, reason: 'session' });
    expect(await mcpRefreshRefusal(world({ ...live, connection, session: { id: 's' } }).db, {}, 'refresh-token', 'app', null, NOW)).toMatchObject(ended);
  });

  test('the client, consent, scope and issue-time guards still apply on top of the row', async () => {
    expect(await status({ client: { disabled: true } })).toEqual({ active: false, reason: 'client' });
    expect(await status({ consent: null })).toEqual({ active: false, reason: 'consent' });
    expect(await status({ consent: { scopes: ['openid'], createdAt: live.consent!.createdAt } })).toEqual({ active: false, reason: 'scope' });
    expect(await status({ consent: { ...live.consent!, createdAt: new Date(NOW.getTime() + 5 * SECOND) } })).toEqual({ active: false, reason: 'older_than_consent' });
  });

  test('a row on an app-review account is not a standing: that account still needs its live session', async () => {
    const reviewer: Connection = { ...recorded, user: { ...recorded.user!, reviewerBinding: { installEpoch: 1 } } };
    expect(await status({ connection: reviewer, session: null })).toEqual({ active: false, reason: 'session' });
  });
});

describe('token endpoint interception', () => {
  function tokenRequest(w: World, provider: () => Response) {
    const { db } = world({ ...live, ...w });
    const full = {
      oauthAccessToken: { findUnique: async () => null },
      tinyCloudNativeGrant: { findFirst: async () => null },
      ...db,
      oauthClient: { findMany: async () => [], findUnique: async () => (w.client === undefined ? live.client : w.client) },
    } as unknown as ProviderInterceptorDatabase;
    const reached: string[] = [];
    const app = new Hono();
    app.use('/api/auth/*', createProviderInterceptors({
      database: full,
      tokens: {},
      authorizationCodes: { find: async () => null, delete: async () => {} },
      provider: async (request) => { reached.push(await request.text()); return provider(); },
      getSessionUserId: async () => null,
    }));
    app.post('/api/auth/*', () => { reached.push('handler'); return Response.json({ access_token: 'issued' }); });
    return {
      reached,
      response: app.fetch(new Request('https://api.openkey.test/api/auth/oauth2/token', {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'grant_type=refresh_token&client_id=app&refresh_token=refresh-token',
      })),
    };
  }

  test('an ended connection is answered before the provider runs; a standing one reaches it', async () => {
    const refused = tokenRequest({ session: null }, () => Response.json({}));
    const response = await refused.response;
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: 'invalid_grant' });
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(refused.reached).toEqual([]);

    const ok = tokenRequest({}, () => Response.json({}));
    expect(await (await ok.response).json()).toEqual({ access_token: 'issued' });
    expect(ok.reached).toEqual(['handler']);
  });

  test('a guard error is a 503 with Retry-After and never reaches the provider', async () => {
    const failed = tokenRequest({ fail: 'session' }, () => Response.json({}));
    const response = await failed.response;
    expect(response.status).toBe(503);
    expect(response.headers.get('retry-after')).toBe('5');
    expect(await response.json()).toMatchObject({ error: 'temporarily_unavailable' });
    expect(failed.reached).toEqual([]);
  });
});
