// The address kind of an account-deletion event through the whole API: a deletion records, per address, whether OpenKey
// generated the key or the account linked it as an external wallet, and the feed reports it. A row that carries no kinds
// reports every address as external, and the table refuses kinds that do not line up with the addresses. Runs on PGlite,
// and also on Postgres when OPENKEY_TEST_POSTGRES_URL is set.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { Client } from 'pg';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';

const root = resolve(import.meta.dir, '../../../..');
const ORIGIN = 'https://openkey.test';
const API = 'https://api.openkey.test';
const postgresUrl = process.env.OPENKEY_TEST_POSTGRES_URL;
const backend = process.env.OPENKEY_ADDRESS_KIND_BACKEND === 'postgres' ? 'postgres' : 'pglite';
// Built at runtime: a fixed credential-shaped literal does not belong in a fixture.
const FEED_BEARER = 'tb' + 'ab'.repeat(16); // 34 characters: the feed needs at least 32

if (process.env.OPENKEY_ADDRESS_KIND_CHILD !== '1') {
  for (const engine of ['pglite', 'postgres'] as const) {
    test.skipIf(engine === 'postgres' && !postgresUrl)(`account-deletion address kind: recorded per address, reported by the feed, external when unknown (${engine})`, async () => {
      const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
        cwd: root,
        env: {
          ...process.env,
          OPENKEY_ADDRESS_KIND_CHILD: '1',
          OPENKEY_ADDRESS_KIND_BACKEND: engine,
          NODE_ENV: 'test',
          TEE_MODE: 'development',
          BETTER_AUTH_URL: API,
          BETTER_AUTH_SECRET: 'address-kind-ci-isolated-test-secret',
          WEBAUTHN_RP_ID: 'openkey.test',
          WEBAUTHN_ORIGIN: ORIGIN,
          CORS_ORIGIN: ORIGIN,
          OPENKEY_ACCOUNT_DELETIONS_READ_TOKEN: FEED_BEARER,
          RESEND_API_KEY: '',
          GOOGLE_CLIENT_ID: '',
          GOOGLE_CLIENT_SECRET: '',
        },
        stdout: 'pipe',
        stderr: 'pipe',
      });
      const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
      expect(exitCode, stdout + stderr).toBe(0);
    }, 300_000);
  }
} else {
  let directory: string | undefined;
  let admin: Client | undefined;
  const databaseName = `address_kind_${randomBytes(6).toString('hex')}`;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let cookieName: string;
  let secret: string;
  let recordAccountDeletionEvent: typeof import('../services/account-deletion-event').recordAccountDeletionEvent;

  const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
    .filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
  if (backend === 'postgres') {
    admin = new Client({ connectionString: postgresUrl });
    await admin.connect();
    await admin.query(`CREATE DATABASE "${databaseName}"`);
    const target = new URL(postgresUrl!);
    target.pathname = `/${databaseName}`;
    const migrationConnection = new Client({ connectionString: target.toString() });
    await migrationConnection.connect();
    try {
      for (const migration of migrations) await migrationConnection.query(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
    } finally { await migrationConnection.end(); }
    process.env.DATABASE_URL = target.toString();
  } else {
    directory = await mkdtemp(join(tmpdir(), 'openkey-address-kind-'));
    const database = new PGlite(directory);
    try {
      for (const migration of migrations) await database.exec(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
    } finally { await database.close(); }
    process.env.DATABASE_URL = `pglite:${directory}`;
  }
  delete process.env.OPENKEY_DATABASE_SCHEMA;

  beforeAll(async () => {
    // Loaded after DATABASE_URL is set: the API modules open their database when loaded.
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    ({ recordAccountDeletionEvent } = await import('../services/account-deletion-event'));
    const context = await authModule.auth.$context;
    cookieName = context.authCookies.sessionToken.name;
    secret = context.secret;
  }, 90_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
    if (admin) {
      await admin.query(`DROP DATABASE IF EXISTS "${databaseName}" WITH (FORCE)`).catch(() => undefined);
      await admin.end();
    }
  });

  const newAddress = (checksummed = false) => {
    const hex = randomBytes(20).toString('hex');
    // Mixed case on purpose: addresses go out exactly as stored.
    return checksummed ? `0x${hex.slice(0, 20).toUpperCase()}${hex.slice(20)}` : `0x${hex}`;
  };

  type KeySpec = { keyType?: 'MANAGED' | 'EXTERNAL'; archived?: boolean };
  async function account(keys: KeySpec[] = [{}]) {
    const userId = `deletion-event-${randomUUID()}`;
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: `Name ${userId}`, emailVerified: true } });
    const addresses: string[] = [];
    for (const [keyIndex, spec] of keys.entries()) {
      const address = newAddress(keyIndex % 2 === 0);
      addresses.push(address);
      await prisma.ethereumKey.create({ data: {
        userId, address, publicKey: address, keyIndex, keyType: spec.keyType ?? 'MANAGED', archivedAt: spec.archived ? new Date() : null,
      } });
    }
    const session = async () => {
      const token = randomUUID();
      const id = randomUUID();
      await prisma.session.create({ data: { id, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
      return { id, token, cookie: (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]! };
    };
    return { userId, addresses, session };
  }

  const call = (cookie: string, path: string, method: 'GET' | 'POST', body?: unknown) => app.fetch(new Request(`${API}${path}`, {
    method, headers: { cookie, origin: ORIGIN, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }));
  const deleteAccount = (cookie: string, confirmation = 'DELETE MY ACCOUNT') => call(cookie, '/api/account/delete', 'POST', { confirmation });
  const feed = (after?: bigint | string, limit?: number) => {
    const query = new URLSearchParams();
    if (after !== undefined) query.set('after', String(after));
    if (limit !== undefined) query.set('limit', String(limit));
    return app.fetch(new Request(`${API}/api/internal/account-deletions?${query}`, { headers: { authorization: `Bearer ${FEED_BEARER}` } }));
  };
  type Feed = { environment: string; events: Array<{ id: string; addresses: string[]; address_kind: string[]; deletedAt: string }>; next: string };
  const readFeed = async (after?: bigint | string, limit?: number) => {
    const response = await feed(after, limit);
    expect(response.status).toBe(200);
    return await response.json() as Feed;
  };
  const eventsHolding = async (address: string) => (await prisma.accountDeletionEvent.findMany()).filter((row) => row.addresses.includes(address));

  const allIds = async () => (await prisma.accountDeletionEvent.findMany({ select: { id: true } })).map((row) => row.id);
  const maxId = async () => (await allIds()).reduce((largest, id) => (id > largest ? id : largest), 0n);

  const day = 86_400_000;
  const feedKindsFor = async (before: bigint, address: string) => {
    const event = (await readFeed(before)).events.find((candidate) => candidate.addresses.includes(address));
    return event ? Object.fromEntries(event.addresses.map((each, index) => [each, event.address_kind[index]])) : undefined;
  };

  test('a deletion records generated for every key OpenKey made, archived or not, and external for a linked wallet, in address order', async () => {
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const owner = await account([{}, { archived: true }, { keyType: 'EXTERNAL' }, {}]);
    const here = await owner.session();
    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');
    const before = await maxId();
    expect((await deleteAccount(here.cookie)).status).toBe(200);

    const stored = (await prisma.accountDeletionEvent.findMany({ where: { id: { gt: before } } }))[0]!;
    expect(stored.addresses).toEqual(owner.addresses);
    expect(stored.addressKinds).toEqual(['generated', 'generated', 'external', 'generated']);

    const page = await readFeed(before);
    expect(page.events).toHaveLength(1);
    expect(page.events[0]!.addresses).toEqual(owner.addresses);
    expect(page.events[0]!.address_kind).toEqual(['generated', 'generated', 'external', 'generated']);
  });

  test('an account whose keys are all linked wallets is reported as external throughout', async () => {
    const owner = await account([{ keyType: 'EXTERNAL' }, { keyType: 'EXTERNAL', archived: true }]);
    const before = await maxId();
    await prisma.$transaction((transaction) => recordAccountDeletionEvent(transaction, owner.userId));
    expect((await readFeed(before)).events[0]!.address_kind).toEqual(['external', 'external']);
  });

  test('a row written without kinds (the shape before the column) reports every address as external', async () => {
    const before = await maxId();
    const first = newAddress();
    const second = newAddress();
    await prisma.accountDeletionEvent.create({ data: { addresses: [first, second], deletedAt: new Date() } });
    expect(await feedKindsFor(before, first)).toEqual({ [first]: 'external', [second]: 'external' });
  });

  test('the table refuses kinds that do not line up with the addresses or name another kind, and accepts none', async () => {
    const before = await maxId();
    const [first, second] = [newAddress(), newAddress()];
    const insert = (addresses: string[], kinds: string[]) => Promise.resolve(prisma.accountDeletionEvent.create({ data: { addresses, addressKinds: kinds, deletedAt: new Date() } }));
    await expect(insert([first, second], ['generated'])).rejects.toThrow();
    await expect(insert([first], ['generated', 'external'])).rejects.toThrow();
    await expect(insert([first], ['managed'])).rejects.toThrow();
    await expect(insert([first], [''])).rejects.toThrow();
    expect((await allIds()).filter((id) => id > before)).toEqual([]);
    await insert([first, second], []);
    await insert([first, second], ['external', 'generated']);
    expect((await allIds()).filter((id) => id > before)).toHaveLength(2);
  });

  test('the retention sweep still removes a 61-day-old row that carries kinds', async () => {
    const { sweepAccountDeletionEventsOnce } = await import('../services/account-deletion-event-sweep');
    const address = newAddress();
    await prisma.accountDeletionEvent.create({ data: { addresses: [address], addressKinds: ['generated'], deletedAt: new Date(Date.now() - 61 * day) } });
    await sweepAccountDeletionEventsOnce(prisma);
    expect(await eventsHolding(address)).toEqual([]);
  });
}
