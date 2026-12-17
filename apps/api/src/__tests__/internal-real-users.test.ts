import { afterEach, expect, test } from 'bun:test';
import { mockModules } from './mock-module';

// TC-4561: one real-user definition for GET /api/internal/metrics and the scoreboard. Covers the
// reviewer_account bucket, *.tinycloud.xyz, the new disposable domain and agent names, the 8-source
// activity union with probe/preview clients and internal/preview origins dropped, and
// accounts.real/excluded following the users block.
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => ({}) }),
});

const { classifyAccount, collectInternalMetrics, collectUserMetrics, createInternalMetricsRouter, DISPOSABLE_MAIL_DOMAINS, USER_BUCKETS } =
  await import('../routes/internal-metrics?tc4561-real-users' as string);

const now = new Date('2026-12-06T12:00:00.000Z');
const daysAgo = (days: number) => new Date(now.getTime() - days * 86_400_000);

type Person = { id: string; email: string; reviewerHoldAt?: Date | null; createdAt?: Date };
type Row = { userId: string; at: Date; clientId?: string; origin?: string };
type Source = 'session' | 'access' | 'refresh' | 'consent' | 'signIn' | 'grant' | 'decision' | 'device';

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

/** Every person owns a key (so none is never_completed_signup); activity comes only from `parts`. */
function fakeDatabase(
  people: Person[],
  parts: Partial<Record<Source, Row[]>> = {},
  options: { clients?: Array<{ clientId: string; name: string }>; reviewers?: Array<{ userId: string | null; email: string }> | null } = {},
) {
  const database: Record<string, unknown> = {
    user: {
      count: async () => people.length,
      findMany: async () => people.map((p) => ({ createdAt: daysAgo(100), ethereumKeys: [], ...p })),
    },
    ethereumKey: { count: async () => 0, findMany: async () => people.map((p) => ({ userId: p.id })) },
    session: { groupBy: async () => (parts.session ?? []).map((r) => ({ userId: r.userId, _max: { updatedAt: r.at } })) },
    oauthClient: { findMany: async () => options.clients ?? [] },
    tinyCloudManageKeyAppPreference: { count: async () => 0 },
    tinyCloudManageKeySigningDecision: { count: async () => 0, ...grouped(parts.decision ?? [], 'createdAt') },
    oauthAccessToken: grouped(parts.access ?? [], 'createdAt'),
    oauthRefreshToken: grouped(parts.refresh ?? [], 'createdAt'),
    oauthConsent: grouped(parts.consent ?? [], 'updatedAt'),
    appSignInDay: grouped(parts.signIn ?? [], 'day'),
    tinyCloudNativeGrant: grouped(parts.grant ?? [], 'lastRenewedAt'),
    deviceAuthorization: grouped(parts.device ?? [], 'updatedAt', 'approvedByUserId'),
    $queryRaw: async () => [],
  };
  if (options.reviewers !== null) database.reviewerAccount = { findMany: async () => options.reviewers ?? [] };
  return database;
}

const person = (id: string, email = `${id}@acme.io`): Person => ({ id, email });
const facts = { teamByWallet: false, hasSession: true, hasKey: true, botLike: false };
const classify = (email: string, over: Record<string, unknown> = {}) => classifyAccount({ id: 'x', email, ...facts, ...over }, new Set<string>());
const sum = (buckets: Record<string, number>) => Object.values(buckets).reduce((total, n) => total + n, 0);

test('USER_BUCKETS: the 12 exclusive buckets, reviewer_account fourth', () => {
  expect([...USER_BUCKETS]).toEqual([
    'team_by_wallet', 'qa_prefix', 'internal_team_domain', 'reviewer_account', 'disposable_mail_domain',
    'internal_agent_or_qa', 'test_or_throwaway_domain', 'plus_addressed', 'test_like_name',
    'never_completed_signup', 'explicit_exclusions', 'bot_like',
  ]);
});

test('<name>@bot.tinycloud.xyz and every *.tinycloud.xyz address are internal_team_domain; look-alikes are not', () => {
  for (const email of ['worker@bot.tinycloud.xyz', 'Holden@BOT.TinyCloud.xyz', 'x@tinycloud.xyz', 'y@qa-mail.tinycloud.xyz', 'z@a.b.tinycloud.xyz']) {
    expect(classify(email), email).toBe('internal_team_domain');
  }
  expect(classify('person@nottinycloud.xyz')).toBe('real');
  expect(classify('person@tinycloud.xyz.evil.io')).toBe('real');
});

test('euploading.com is a built-in disposable domain, subdomains included', () => {
  expect(DISPOSABLE_MAIL_DOMAINS).toContain('euploading.com');
  expect(classify('person@euploading.com')).toBe('disposable_mail_domain');
  expect(classify('person@mx.euploading.com')).toBe('disposable_mail_domain');
});

test('every new agent, ops and reviewer name is internal_agent_or_qa; longer names are not', () => {
  const names = ['soren', 'elvi', 'saba', 'monica', 'bull', 'cortazar', 'michio', 'drummer', 'mao', 'anna', 'roci', 'rocinante', 'openbot', 'reviewer'];
  for (const name of names) {
    for (const local of [name, `${name.toUpperCase()}2`, `${name}.ops`, `${name}-1`]) {
      expect(classify(`${local}@gmail.com`), local).toBe('internal_agent_or_qa');
    }
  }
  for (const local of ['annabel', 'maow', 'bulldog', 'monicas', 'rocio', 'reviewers', 'sorensen']) {
    expect(classify(`${local}@gmail.com`), local).toBe('real');
  }
});

test('reviewer_account sits after internal_team_domain and before every later bucket', () => {
  const reviewer = { reviewer: true };
  expect(classify('qa@openkey.so', { ...reviewer, teamByWallet: true })).toBe('team_by_wallet');
  expect(classify('tcqa-1@gmail.com', reviewer)).toBe('qa_prefix');
  expect(classify('review@bot.tinycloud.xyz', reviewer)).toBe('internal_team_domain');
  expect(classify('review@mailinator.com', reviewer)).toBe('reviewer_account');
  expect(classify('agent@gmail.com', reviewer)).toBe('reviewer_account');
  expect(classify('a@example.com', reviewer)).toBe('reviewer_account');
  expect(classify('a+b@gmail.com', reviewer)).toBe('reviewer_account');
  expect(classify('demo@gmail.com', reviewer)).toBe('reviewer_account');
  expect(classify('apple@gmail.com', { ...reviewer, hasSession: false, hasKey: false, botLike: true })).toBe('reviewer_account');
  expect(classify('apple@gmail.com', { reviewer: false })).toBe('real');
});

test('reviewer accounts: bound in reviewer_account (by user id or email) or held via reviewerHoldAt', async () => {
  const people = [person('alice'), person('bound'), person('byemail', 'Apple.Review@iCloud.com'), { ...person('held'), reviewerHoldAt: daysAgo(2) }, { ...person('released'), reviewerHoldAt: null }];
  const database = fakeDatabase(people, {}, { reviewers: [{ userId: 'bound', email: 'store-a@acme.io' }, { userId: null, email: 'apple.review@icloud.com' }] });
  const result = await collectUserMetrics(database, {}, now);
  expect(result.buckets.reviewer_account).toBe(3);
  expect(result.real).toBe(2);
  expect(sum(result.buckets) + result.real).toBe(result.total);
});

test('a database stub without reviewer_account or the newer activity tables still classifies', async () => {
  const database = fakeDatabase([person('alice'), { ...person('held'), reviewerHoldAt: daysAgo(2) }], {}, { reviewers: null });
  for (const table of ['oauthAccessToken', 'oauthRefreshToken', 'oauthConsent', 'appSignInDay', 'tinyCloudNativeGrant', 'deviceAuthorization']) {
    delete database[table];
  }
  const result = await collectUserMetrics(database, {}, now);
  expect(result).toMatchObject({ total: 2, real: 1, realActive: { d1: 0, d7: 0, d30: 0 }, apps: [] });
  expect(result.buckets.reviewer_account).toBe(1);
});

test('realActive is the union of all 8 activity sources over 1, 7 and 30 days, real accounts only', async () => {
  const ids = ['session', 'access', 'refresh', 'consent', 'signin', 'grant', 'decision', 'device', 'old', 'idle'];
  const people = [...ids.map((id) => person(id)), person('agent', 'drummer@acme.io')];
  const parts: Partial<Record<Source, Row[]>> = {
    session: [{ userId: 'session', at: daysAgo(0.5) }, { userId: 'agent', at: daysAgo(0.1) }],
    access: [{ userId: 'access', clientId: 'c1', at: daysAgo(3) }],
    refresh: [{ userId: 'refresh', clientId: 'c1', at: daysAgo(0.9) }],
    consent: [{ userId: 'consent', clientId: 'c1', at: daysAgo(20) }],
    // Today's row counts as active today; a day row counts through the end of its UTC day.
    signIn: [{ userId: 'signin', origin: 'unknown', at: new Date(Date.UTC(2026, 11, 6)) }],
    grant: [{ userId: 'grant', clientId: 'c1', at: daysAgo(6) }],
    decision: [{ userId: 'decision', clientId: 'c1', at: daysAgo(29) }],
    device: [{ userId: 'device', at: daysAgo(0.2) }],
  };
  // Activity older than 30 days counts toward no window.
  parts.consent!.push({ userId: 'old', clientId: 'c1', at: daysAgo(45) });
  const result = await collectUserMetrics(fakeDatabase(people, parts, { clients: [{ clientId: 'c1', name: 'Notes' }] }), {}, now);
  expect(result.real).toBe(10);
  // d1: session, refresh, signin, device. d7: + access, grant. d30: + consent, decision.
  expect(result.realActive).toEqual({ d1: 4, d7: 6, d30: 8 });
});

test('a sign-in day row counts through the end of that UTC day, never beyond', async () => {
  const people = [person('yesterday'), person('twodays')];
  const parts = {
    signIn: [
      { userId: 'yesterday', origin: 'https://notes.acme.io', at: new Date(Date.UTC(2026, 11, 5)) },
      { userId: 'twodays', origin: 'https://notes.acme.io', at: new Date(Date.UTC(2026, 11, 4)) },
    ],
  };
  const result = await collectUserMetrics(fakeDatabase(people, parts), {}, now);
  // Yesterday's row ends at 2026-12-05T23:59:59.999Z, within 24 hours of noon on the 6th.
  expect(result.realActive).toEqual({ d1: 1, d7: 2, d30: 2 });
});

test('probe and preview OAuth clients are dropped from activity and from users.apps', async () => {
  const probeNames = ['OpenKey test probe', 'qa-share', 'Share-PROBE', 'notes-reauth-check', 'Nightly Deploy Smoke', 'Notes (TEST)', 'Notes (preview)'];
  const probes = probeNames.map((name, i) => ({ clientId: `probe-${i}`, name }));
  const clients = [...probes, { clientId: 'notes', name: 'Notes' }];
  const probeUsers = probes.map((_, i) => person(`p${i}`));
  const realUsers = Array.from({ length: 5 }, (_, i) => person(`r${i}`));
  const at = daysAgo(2);
  const viaProbe = () => probeUsers.map((p, i) => ({ userId: p.id, clientId: probes[i]!.clientId, at }));
  // The real users also touched a probe client: it must not appear as an app.
  const parts = {
    access: [...viaProbe(), ...realUsers.map((p) => ({ userId: p.id, clientId: 'notes', at })), ...realUsers.map((p) => ({ userId: p.id, clientId: 'probe-0', at }))],
    refresh: viaProbe(),
    consent: viaProbe(),
    grant: viaProbe(),
    decision: viaProbe(),
  };
  const result = await collectUserMetrics(fakeDatabase([...probeUsers, ...realUsers], parts, { clients }), {}, now);
  expect(result.real).toBe(12);
  expect(result.realActive).toEqual({ d1: 0, d7: 5, d30: 5 });
  expect(result.apps).toEqual([{ name: 'Notes', real7d: 5, real30d: 5 }]);
});

test('internal and preview origins are dropped from app_sign_in_day activity; unknown and other origins count', async () => {
  const internal = [
    'https://notes.pages.dev', 'https://A.B.Pages.Dev', 'https://api.x.workers.dev', 'https://sitrep.gbafa.com',
    'https://gk.gbafa.com', 'https://lightning-node-1.tinycloud.net', 'http://localhost:5173', 'http://localhost',
  ];
  const kept = ['unknown', 'not a url', 'https://notes.acme.io', 'https://pages.dev.acme.io', 'https://mylightning-node-1.io'];
  const people = [...internal, ...kept].map((_, i) => person(`o${i}`));
  const at = new Date(Date.UTC(2026, 11, 3));
  const parts = { signIn: [...internal, ...kept].map((origin, i) => ({ userId: `o${i}`, origin, at })) };
  const result = await collectUserMetrics(fakeDatabase(people, parts), {}, now);
  expect(result.realActive).toEqual({ d1: 0, d7: kept.length, d30: kept.length });
});

test('accounts.real === users.real and accounts.excluded === users.total - users.real; total = sum(buckets) + real', async () => {
  const people = [
    person('alice'), person('bob', 'bob@proton.me'), person('bot', 'w@bot.tinycloud.xyz'), person('crew', 'saba@acme.io'),
    person('throwaway', 'x@euploading.com'), { ...person('held'), reviewerHoldAt: daysAgo(1) }, person('listed'),
  ];
  const database = fakeDatabase(people);
  const env = { SCOREBOARD_EXCLUSIONS: JSON.stringify([{ kind: 'user_id', value: 'listed' }]) };
  const body = await collectInternalMetrics(database, now, [], env);
  expect(body.users.real).toBe(2);
  expect(body.accounts.real).toBe(body.users.real);
  expect(body.accounts.excluded).toBe(body.users.total - body.users.real);
  expect(body.accounts.excludedDomainOnly).toBe(0);
  expect(sum(body.users.buckets) + body.users.real).toBe(body.users.total);
  expect(body.users.buckets).toMatchObject({ internal_team_domain: 1, reviewer_account: 1, disposable_mail_domain: 1, internal_agent_or_qa: 1, explicit_exclusions: 1 });
});

const savedToken = process.env.INTERNAL_METRICS_TOKEN;
afterEach(() => {
  if (savedToken === undefined) delete process.env.INTERNAL_METRICS_TOKEN; else process.env.INTERNAL_METRICS_TOKEN = savedToken;
});

test('the route reports accounts.real/excluded from the users block, and nulls both when it fails', async () => {
  process.env.INTERNAL_METRICS_TOKEN = 'tc4561-token';
  const people = [person('alice'), person('bot', 'w@bot.tinycloud.xyz'), { ...person('held'), reviewerHoldAt: daysAgo(1) }];
  const request = (database: Record<string, unknown>) => createInternalMetricsRouter(() => database)
    .request('/', { headers: { Authorization: 'Bearer tc4561-token' } });
  const ok = await (await request(fakeDatabase(people))).json();
  expect(ok.accounts).toMatchObject({ total: 3, real: 1, excluded: 2 });
  expect(ok.users).toMatchObject({ total: 3, real: 1 });

  const broken = fakeDatabase(people);
  broken.session = { groupBy: async () => { throw new Error('boom'); } };
  const failed = await (await request(broken)).json();
  expect(failed.users).toBeNull();
  expect(failed.accounts).toMatchObject({ total: 3, real: null, excluded: null });
});
