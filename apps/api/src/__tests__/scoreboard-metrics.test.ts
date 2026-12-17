import { afterEach, beforeEach, expect, test } from 'bun:test';
import { mockModules } from './mock-module';

// The route captures this client when it loads; tests fill it in per case.
const emptyDatabase = () => ({ $queryRaw: async () => [], user: { findMany: async () => [] } });
const routeDatabase: Record<string, unknown> = emptyDatabase();
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => routeDatabase }),
});

const { countAppUsers, countProtocolUsers, fetchNodeOwners, resetScoreboardRateLimitForTests, scoreboardMetricsRouter } = await import(
  '../routes/scoreboard-metrics?tc1483' as string
);

type Row = { userId: string; at: Date; clientId?: string; origin?: string };
type Source = 'access' | 'refresh' | 'consent' | 'signIn' | 'grant' | 'decision' | 'device' | 'session';
type Person = { id: string; email: string; reviewerHoldAt?: Date | null };

// groupBy over activity rows: one row per distinct `by` tuple, with the latest `at` under `field`.
function grouped(rows: Row[], field: string, userKey = 'userId') {
  return {
    async groupBy({ by }: { by: string[] }) {
      const latest = new Map<string, Record<string, unknown> & { _max: Record<string, Date> }>();
      for (const row of rows) {
        const values: Record<string, unknown> = { [userKey]: row.userId, clientId: row.clientId, origin: row.origin };
        const key = by.map((column) => String(values[column])).join('|');
        const seen = latest.get(key);
        if (seen && seen._max[field]! >= row.at) continue;
        latest.set(key, { ...Object.fromEntries(by.map((column) => [column, values[column]])), _max: { [field]: row.at } });
      }
      return [...latest.values()];
    },
  };
}

const now = new Date('2026-10-19T12:00:00Z');
const daysAgo = (n: number) => new Date(now.getTime() - n * 86_400_000);
const none = { userIds: new Set<string>(), clientIds: new Set<string>() };

/** Every person has a key, so none is never_completed_signup; activity only from `parts`. */
function database(
  parts: Partial<Record<Source, Row[]>>,
  keyRows: Array<{ userId: string; address: string }> = [],
  options: { people?: Person[]; clients?: Array<{ clientId: string; name: string }>; reviewers?: Array<{ userId: string | null; email: string }> } = {},
) {
  const people = options.people ?? [];
  return {
    async $queryRaw(q: TemplateStringsArray, ...values: unknown[]) {
      if (!q.join('').includes('ethereum_keys')) return []; // the bot_like query
      const wanted = new Set(values[0] as string[]);
      return keyRows.filter((k) => wanted.has(k.address.toLowerCase())).map((k) => ({ userId: k.userId }));
    },
    user: { findMany: async () => people.map((p) => ({ createdAt: daysAgo(100), ethereumKeys: [], ...p })) },
    ethereumKey: { findMany: async () => people.map((p) => ({ userId: p.id })) },
    session: { groupBy: async () => (parts.session ?? []).map((r) => ({ userId: r.userId, _max: { updatedAt: r.at } })) },
    oauthClient: { findMany: async () => options.clients ?? [] },
    reviewerAccount: { findMany: async () => options.reviewers ?? [] },
    oauthAccessToken: grouped(parts.access ?? [], 'createdAt'),
    oauthRefreshToken: grouped(parts.refresh ?? [], 'createdAt'),
    oauthConsent: grouped(parts.consent ?? [], 'updatedAt'),
    appSignInDay: grouped(parts.signIn ?? [], 'day'),
    tinyCloudNativeGrant: grouped(parts.grant ?? [], 'lastRenewedAt'),
    tinyCloudManageKeySigningDecision: grouped(parts.decision ?? [], 'createdAt'),
    deviceAuthorization: grouped(parts.device ?? [], 'updatedAt', 'approvedByUserId'),
  };
}
const person = (id: string, email = `${id}@acme.io`): Person => ({ id, email });

test('protocol users: distinct accounts across keys and address casing, excluded accounts removed', async () => {
  const keys = [
    { userId: 'u1', address: '0xAbCdEf0000000000000000000000000000000001' },
    { userId: 'u1', address: '0x0000000000000000000000000000000000000002' }, // second key, same account
    { userId: 'u2', address: '0x0000000000000000000000000000000000000003' },
    { userId: 'team', address: '0x0000000000000000000000000000000000000004' },
    { userId: 'u9', address: '0x0000000000000000000000000000000000000009' }, // not in the node list
  ];
  const addresses = [
    '0xabcdef0000000000000000000000000000000001',
    '0x0000000000000000000000000000000000000002',
    '0x0000000000000000000000000000000000000003',
    '0x0000000000000000000000000000000000000004',
    '0x00000000000000000000000000000000000000ff', // owner with no OpenKey account
  ];
  const db = database({}, keys);
  expect(await countProtocolUsers(db as any, addresses, none)).toBe(3);
  expect(await countProtocolUsers(db as any, addresses, { ...none, userIds: new Set(['team']) })).toBe(2);
  expect(await countProtocolUsers(db as any, [], none)).toBe(0);
});

test('app users: real accounts across all 8 activity sources, deduplicated, with 1, 7 and 30-day activity', async () => {
  const people = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'quiet'].map((id) => person(`user${id}`));
  const id = (x: string) => `user${x}`;
  const db = database({
    session: [{ userId: id('a'), at: daysAgo(0.5) }],
    access: [{ userId: id('a'), clientId: 'c1', at: daysAgo(1.5) }, { userId: id('b'), clientId: 'c1', at: daysAgo(30.5) }],
    refresh: [{ userId: id('c'), clientId: 'c1', at: daysAgo(2) }],
    consent: [{ userId: id('d'), clientId: 'c1', at: daysAgo(40) }],
    signIn: [{ userId: id('e'), origin: 'unknown', at: new Date(Date.UTC(2026, 9, 19)) }],
    grant: [{ userId: id('f'), clientId: 'c1', at: daysAgo(10) }],
    decision: [{ userId: id('g'), clientId: 'c1', at: daysAgo(0.2) }],
    device: [{ userId: id('h'), at: daysAgo(6) }],
  }, [], { people, clients: [{ clientId: 'c1', name: 'Notes' }] });
  // a (session 12h), e (sign-in today) and g (decision ~5h) are 1-day; c and h within 7 days; f within 30; b and d older.
  expect(await countAppUsers(db as any, {}, now)).toEqual({ total: 8, active1d: 3, active7d: 5, active30d: 6 });
});

test('app users: the 12-bucket classifier, the shared list and SCOREBOARD_EXCLUDE_CLIENT_IDS all apply', async () => {
  const people = [
    person('real'), person('listed'), person('clientonly'),
    person('bot', 'worker@bot.tinycloud.xyz'), person('sub', 'x@deep.qa-mail.tinycloud.xyz'),
    person('heldreviewer'), person('boundreviewer'), person('crew', 'drummer@acme.io'),
  ];
  people.find((p) => p.id === 'heldreviewer')!.reviewerHoldAt = daysAgo(3);
  const recent = (userId: string, clientId = 'c1') => ({ userId, clientId, at: daysAgo(1) });
  const db = database({
    access: people.map((p) => recent(p.id, p.id === 'clientonly' ? 'qa-client' : 'c1')),
  }, [], { people, reviewers: [{ userId: 'boundreviewer', email: 'store@review.example' }] });
  const env = {
    SCOREBOARD_EXCLUSIONS: JSON.stringify([{ kind: 'user_id', value: 'listed' }]),
    SCOREBOARD_EXCLUDE_CLIENT_IDS: 'qa-client',
  };
  expect(await countAppUsers(db as any, env, now)).toEqual({ total: 1, active1d: 1, active7d: 1, active30d: 1 });
});

test('app users: probe and preview OAuth clients and internal or preview origins are not activity; unknown origins are', async () => {
  const clients = [
    { clientId: 'p1', name: 'OpenKey Test Probe' }, { clientId: 'p2', name: 'qa-smoke-client' },
    { clientId: 'p3', name: 'share-probe' }, { clientId: 'p4', name: 'Share-ReAuth check' },
    { clientId: 'p5', name: 'Deploy Smoke' }, { clientId: 'p6', name: 'Notes (Test)' }, { clientId: 'p7', name: 'Notes (Preview)' },
    { clientId: 'ok', name: 'Notes' },
  ];
  const origins = [
    'https://abc.notes.pages.dev', 'https://x.y.workers.dev', 'https://sitrep.gbafa.com', 'https://GK.gbafa.com',
    'https://lightning-node-1.example.net', 'http://localhost:5173', 'http://localhost',
  ];
  const probePeople = clients.slice(0, 7).map((c) => person(`probe${c.clientId}`));
  const originPeople = origins.map((_, i) => person(`origin${i}`));
  const kept = [person('viaok'), person('viaunknown'), person('vianonurl'), person('viareal')];
  const people = [...probePeople, ...originPeople, ...kept];
  const at = daysAgo(1);
  const db = database({
    access: probePeople.map((p, i) => ({ userId: p.id, clientId: clients[i]!.clientId, at })),
    refresh: probePeople.map((p, i) => ({ userId: p.id, clientId: clients[i]!.clientId, at })),
    consent: [...probePeople.map((p, i) => ({ userId: p.id, clientId: clients[i]!.clientId, at })), { userId: 'viaok', clientId: 'ok', at }],
    signIn: [
      ...originPeople.map((p, i) => ({ userId: p.id, origin: origins[i]!, at: new Date(Date.UTC(2026, 9, 18)) })),
      { userId: 'viaunknown', origin: 'unknown', at: new Date(Date.UTC(2026, 9, 18)) },
      { userId: 'vianonurl', origin: 'not a url', at: new Date(Date.UTC(2026, 9, 18)) },
      { userId: 'viareal', origin: 'https://notes.acme.io', at: new Date(Date.UTC(2026, 9, 18)) },
    ],
  }, [], { people, clients });
  expect(await countAppUsers(db as any, {}, now)).toEqual({ total: 4, active1d: 4, active7d: 4, active30d: 4 });
});

const envKeys = ['SCOREBOARD_EXCLUSIONS', 'SCOREBOARD_EXCLUDE_CLIENT_IDS', 'SCOREBOARD_EXCLUDE_EMAIL_PREFIXES', 'SCOREBOARD_EXCLUDE_USER_IDS', 'OPENKEY_METRICS_READ_TOKEN', 'INTERNAL_METRICS_TOKEN', 'NODE_STATS_URL', 'NODE_STATS_READ_TOKEN'] as const;
const savedEnv = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
const realFetch = globalThis.fetch;
beforeEach(() => {
  process.env.OPENKEY_METRICS_READ_TOKEN = 'read-token';
  process.env.NODE_STATS_URL = 'https://node.example/admin/stats';
  process.env.NODE_STATS_READ_TOKEN = 'node-token';
  delete process.env.SCOREBOARD_EXCLUDE_EMAIL_PREFIXES;
  resetScoreboardRateLimitForTests();
});
afterEach(() => {
  for (const key of envKeys) {
    if (savedEnv[key] === undefined) delete process.env[key]; else process.env[key] = savedEnv[key];
  }
  globalThis.fetch = realFetch;
  for (const key of Object.keys(routeDatabase)) delete routeDatabase[key];
  Object.assign(routeDatabase, emptyDatabase());
});

const getProtocolUsers = () => scoreboardMetricsRouter.request('/protocol-users', { headers: { Authorization: 'Bearer read-token' } });
const stubNode = (respond: (url: string, init: RequestInit) => Response | Promise<Response>) => {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => { calls.push({ url, init }); return respond(url, init); }) as unknown as typeof fetch;
  return calls;
};

test('the endpoints refuse without the read token, with a wrong token, or when unconfigured', async () => {
  const request = (path: string, init: RequestInit) => scoreboardMetricsRouter.request(path, init);
  for (const path of ['/protocol-users', '/app-users']) {
    expect((await request(path, {})).status).toBe(401);
    expect((await request(path, { headers: { Authorization: 'Bearer wrong-token' } })).status).toBe(401);
    expect((await request(path, { headers: { Authorization: 'Basic read-token' } })).status).toBe(401);
  }
  // The general internal-metrics token is not accepted here.
  process.env.INTERNAL_METRICS_TOKEN = 'internal-token';
  expect((await request('/app-users', { headers: { Authorization: 'Bearer internal-token' } })).status).toBe(401);
  delete process.env.OPENKEY_METRICS_READ_TOKEN;
  expect((await request('/app-users', { headers: { Authorization: 'Bearer read-token' } })).status).toBe(503);
});

test('protocol-users takes no input: POST is gone and a query or body cannot supply addresses', async () => {
  const calls = stubNode(() => Response.json({ owners: [] }));
  const post = await scoreboardMetricsRouter.request('/protocol-users', {
    method: 'POST', headers: { Authorization: 'Bearer read-token' }, body: JSON.stringify({ addresses: ['0x0000000000000000000000000000000000000001'] }),
  });
  expect(post.status).toBe(404);
  expect(calls).toHaveLength(0);
});

test('protocol-users fetches owners from the node with the stats token and returns only {count}', async () => {
  const calls = stubNode(() => Response.json({ owners: ['0x0000000000000000000000000000000000000001'] }));
  const res = await getProtocolUsers();
  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({ count: 0 }); // database client is the empty mock: no accounts match
  expect(calls).toHaveLength(1);
  expect(calls[0]!.url).toBe('https://node.example/admin/stats');
  expect((calls[0]!.init.headers as Record<string, string>).Authorization).toBe('Bearer node-token');
});

test('protocol-users answers 503, never a partial count, when the node is unset, errors, or returns a bad body', async () => {
  stubNode(() => new Response('boom', { status: 500 }));
  expect((await getProtocolUsers()).status).toBe(503);
  stubNode(() => Response.json({ owners: ['0x0000000000000000000000000000000000000001', 'nope'] }));
  expect((await getProtocolUsers()).status).toBe(503);
  stubNode(() => Response.json({ other: [] }));
  expect((await getProtocolUsers()).status).toBe(503);
  stubNode(() => { throw new Error('network'); });
  expect((await getProtocolUsers()).status).toBe(503);
  const calls = stubNode(() => Response.json({ owners: [] }));
  delete process.env.NODE_STATS_URL;
  expect((await getProtocolUsers()).status).toBe(503);
  process.env.NODE_STATS_URL = 'https://node.example/admin/stats';
  delete process.env.NODE_STATS_READ_TOKEN;
  expect((await getProtocolUsers()).status).toBe(503);
  expect(calls).toHaveLength(0);
});

test('fetchNodeOwners rejects an oversized owner list', async () => {
  const owners = Array.from({ length: 200_001 }, () => '0x0000000000000000000000000000000000000001');
  const env = { NODE_STATS_URL: 'https://node.example/admin/stats', NODE_STATS_READ_TOKEN: 't' };
  await expect(fetchNodeOwners(env, (async () => Response.json({ owners })) as unknown as typeof fetch)).rejects.toThrow();
});

const nodeEnv = { NODE_STATS_URL: 'https://node.example/admin/stats', NODE_STATS_READ_TOKEN: 't' };

test('fetchNodeOwners rejects an oversize Content-Length without reading the body', async () => {
  const f = (async () => new Response('{"owners":[]}', { headers: { 'content-length': String(17 * 1024 * 1024) } })) as unknown as typeof fetch;
  await expect(fetchNodeOwners(nodeEnv, f)).rejects.toThrow('too large');
});

test('fetchNodeOwners aborts an oversize streamed body without Content-Length', async () => {
  let pulled = 0;
  const chunk = new Uint8Array(1024 * 1024);
  const stream = new ReadableStream<Uint8Array>({ pull(c) { pulled += 1; c.enqueue(chunk); } });
  const f = (async () => new Response(stream)) as unknown as typeof fetch;
  await expect(fetchNodeOwners(nodeEnv, f)).rejects.toThrow('too large');
  expect(pulled).toBeLessThan(25);
});

test('fetchNodeOwners sends identity encoding, disables decompression, and rejects encoded responses unread', async () => {
  let init: RequestInit & { decompress?: boolean } = {};
  let pulled = false;
  const stream = new ReadableStream<Uint8Array>({ pull(ctrl) { pulled = true; ctrl.enqueue(new Uint8Array(8)); ctrl.close(); } }, { highWaterMark: 0 });
  const f = (async (_u: string, i: RequestInit) => { init = i; return new Response(stream, { headers: { 'content-encoding': 'gzip' } }); }) as unknown as typeof fetch;
  await expect(fetchNodeOwners(nodeEnv, f)).rejects.toThrow('encoded');
  expect(pulled).toBe(false);
  expect(init.decompress).toBe(false);
  expect((init.headers as Record<string, string>)['Accept-Encoding']).toBe('identity');
  const ok = (async () => new Response('{"owners":[]}', { headers: { 'content-encoding': 'identity' } })) as unknown as typeof fetch;
  await expect(fetchNodeOwners(nodeEnv, ok)).resolves.toEqual([]);
});

test('fetchNodeOwners single-flights concurrent calls', async () => {
  let n = 0;
  const f = (async () => { n += 1; await new Promise((r) => setTimeout(r, 20)); return Response.json({ owners: [] }); }) as unknown as typeof fetch;
  await Promise.all([fetchNodeOwners(nodeEnv, f), fetchNodeOwners(nodeEnv, f), fetchNodeOwners(nodeEnv, f)]);
  expect(n).toBe(1);
});

test('fetchNodeOwners requires https, allowing http localhost only in development', async () => {
  const f = (async () => Response.json({ owners: [] })) as unknown as typeof fetch;
  const http = { ...nodeEnv, NODE_STATS_URL: 'http://localhost:8000/admin/stats' };
  await expect(fetchNodeOwners({ ...http, NODE_ENV: 'production' }, f)).rejects.toThrow('https');
  await expect(fetchNodeOwners({ ...nodeEnv, NODE_STATS_URL: 'http://node.example/x', NODE_ENV: 'development' }, f)).rejects.toThrow('https');
  await expect(fetchNodeOwners({ ...http, NODE_ENV: 'development' }, f)).resolves.toEqual([]);
});

test('protocol-users is capped at 30 calls a minute per process (429), and each call is audit-logged without addresses', async () => {
  stubNode(() => Response.json({ owners: ['0x00000000000000000000000000000000000000aa'] }));
  const lines: string[] = [];
  const write = process.stdout.write;
  process.stdout.write = ((chunk: string | Uint8Array) => { lines.push(String(chunk)); return true; }) as typeof process.stdout.write;
  const statuses: number[] = [];
  try {
    for (let i = 0; i < 32; i++) statuses.push((await getProtocolUsers()).status);
  } finally {
    process.stdout.write = write;
  }
  expect(statuses.slice(0, 30).every((s) => s === 200)).toBe(true);
  expect(statuses.slice(30)).toEqual([429, 429]);
  const audit = lines.filter((l) => l.includes('scoreboard_protocol_users_call')).map((l) => JSON.parse(l));
  expect(audit).toHaveLength(32);
  expect(audit[0]).toMatchObject({ status: 200, count: 0 });
  expect(audit[31]).toMatchObject({ status: 429 });
  expect(lines.join('')).not.toContain('00000000000000000000000000000000000000aa');
  expect(lines.join('')).not.toContain('read-token');
});

const accounts = [person('u1', 'one@acme.io'), person('u2', 'two@acme.io'), person('zed', 'zed@acme.io')];
const useRouteDatabase = (db: ReturnType<typeof database>) =>
  Object.assign(routeDatabase, db, { user: { findMany: async () => accounts.map((a) => ({ ...a, createdAt: daysAgo(100), ethereumKeys: [] })) } });

test('app-users route: the configured exclusions drop the excluded account and client, and the shape is backward compatible', async () => {
  process.env.SCOREBOARD_EXCLUSIONS = JSON.stringify([{ kind: 'email', value: 'ZED@acme.io' }]);
  process.env.SCOREBOARD_EXCLUDE_CLIENT_IDS = 'qa-client';
  const recent = new Date(Date.now() - 3_600_000);
  useRouteDatabase(database({
    access: [{ userId: 'u1', clientId: 'real', at: recent }, { userId: 'u2', clientId: 'qa-client', at: recent }],
    signIn: [{ userId: 'zed', origin: 'unknown', at: recent }, { userId: 'u1', origin: 'unknown', at: recent }],
  }, [], { people: accounts }));
  const res = await scoreboardMetricsRouter.request('/app-users', { headers: { Authorization: 'Bearer read-token' } });
  expect(res.status).toBe(200);
  // u1, u2 and zed touched an app; zed is excluded by email and u2 only used the excluded client.
  expect(await res.json()).toEqual({
    total: 1, active1d: 1, active7d: 1, active30d: 1, exclusionCriteria: expect.any(String),
  });
});

test('protocol-users route: the configured exclusions drop the excluded account from the count', async () => {
  process.env.SCOREBOARD_EXCLUSIONS = JSON.stringify([{ kind: 'email', value: 'zed@acme.io' }]);
  const keys = [
    { userId: 'u1', address: '0x0000000000000000000000000000000000000001' },
    { userId: 'zed', address: '0x0000000000000000000000000000000000000002' },
  ];
  useRouteDatabase(database({}, keys));
  stubNode(() => Response.json({ owners: keys.map((key) => key.address) }));
  const res = await getProtocolUsers();
  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({ count: 1 }); // two owners, one excluded
});

test('the scoreboard routes fail closed, without echoing the list, when the exclusions are invalid', async () => {
  process.env.SCOREBOARD_EXCLUSIONS = JSON.stringify([{ kind: 'email', value: 'leaky-value' }]);
  useRouteDatabase(database({}));
  stubNode(() => Response.json({ owners: [] }));
  const quiet = console.error;
  console.error = () => {};
  try {
    for (const path of ['/app-users', '/protocol-users']) {
      const res = await scoreboardMetricsRouter.request(path, { headers: { Authorization: 'Bearer read-token' } });
      expect(res.status).toBe(500);
      expect(await res.text()).not.toContain('leaky-value');
    }
  } finally {
    console.error = quiet;
  }
});

test('scoreboard routes exclude built-in and configured email prefixes alongside shared identities', async () => {
  process.env.SCOREBOARD_EXCLUSIONS = JSON.stringify([{ kind: 'user_id', value: 'shared' }]);
  process.env.SCOREBOARD_EXCLUDE_EMAIL_PREFIXES = ' Xtra- , , unused- ';
  process.env.SCOREBOARD_EXCLUDE_USER_IDS = 'real';
  const users = [
    { id: 'smoke', email: 'QA-SM-SMOKE-run@acme.io', ethereumKeys: [] },
    { id: 'configured', email: 'xtra-run@acme.io', ethereumKeys: [] },
    { id: 'shared', email: 'shared@acme.io', ethereumKeys: [] },
    { id: 'real', email: 'realperson@acme.io', ethereumKeys: [] },
  ];
  const keys = users.map(({ id: userId }, index) => ({
    userId, address: '0x' + String(index + 1).padStart(40, '0'),
  }));
  const recent = new Date();
  useRouteDatabase(database({
    access: [{ userId: 'smoke', at: recent }, { userId: 'real', at: recent }],
    refresh: [{ userId: 'configured', at: recent }],
    consent: [{ userId: 'shared', at: recent }],
    signIn: [{ userId: 'smoke', origin: 'unknown', at: recent }],
  }, keys, { people: users }));
  routeDatabase.user = { findMany: async () => users.map((u) => ({ ...u, createdAt: daysAgo(100) })) };
  stubNode(() => Response.json({ owners: keys.map((key) => key.address) }));

  const app = await scoreboardMetricsRouter.request('/app-users', { headers: { Authorization: 'Bearer read-token' } });
  expect(app.status).toBe(200);
  // The legacy SCOREBOARD_EXCLUDE_USER_IDS is an explicit exclusion in the shared classifier, so
  // `real` is out too; the scoreboard prefixes and the shared list drop the rest.
  expect(await app.json()).toMatchObject({ total: 0, active7d: 0 });
  delete process.env.SCOREBOARD_EXCLUDE_USER_IDS;
  expect(await (await scoreboardMetricsRouter.request('/app-users', { headers: { Authorization: 'Bearer read-token' } })).json())
    .toMatchObject({ total: 1, active1d: 1, active7d: 1, active30d: 1 });
  const protocol = await getProtocolUsers();
  expect(protocol.status).toBe(200);
  expect(await protocol.json()).toEqual({ count: 1 });
});

test('protocol-users also drops *.tinycloud.xyz mail and reviewer accounts (bound or held)', async () => {
  const people = [
    { id: 'u1', email: 'one@acme.io', ethereumKeys: [] },
    { id: 'bot', email: 'worker@bot.tinycloud.xyz', ethereumKeys: [] },
    { id: 'held', email: 'held@acme.io', ethereumKeys: [], reviewerHoldAt: daysAgo(1) },
    { id: 'bound', email: 'bound@acme.io', ethereumKeys: [] },
    { id: 'byemail', email: 'Review@Acme.io', ethereumKeys: [] },
  ];
  const keys = people.map(({ id: userId }, index) => ({ userId, address: '0x' + String(index + 1).padStart(40, '0') }));
  useRouteDatabase(database({}, keys, { reviewers: [{ userId: 'bound', email: 'store-a@acme.io' }, { userId: null, email: 'review@acme.io' }] }));
  routeDatabase.user = { findMany: async () => people };
  stubNode(() => Response.json({ owners: keys.map((key) => key.address) }));
  const res = await getProtocolUsers();
  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({ count: 1 });
});
