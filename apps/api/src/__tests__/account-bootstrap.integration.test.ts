import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';

const root = resolve(import.meta.dir, '../../../..');

if (process.env.OPENKEY_TEST_REAL_TERMS_RELEASE !== '1') {
  test('GET /api/account/bootstrap enforces auth, Terms gate, and key projection', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_TEST_REAL_TERMS_RELEASE: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'account-bootstrap-isolated-test-secret',
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: 'https://openkey.test',
        CORS_ORIGIN: 'https://openkey.test',
        TINYCLOUD_BOOTSTRAP_ON_SIGN: 'off',
        RESEND_API_KEY: '',
        GOOGLE_CLIENT_ID: '',
        GOOGLE_CLIENT_SECRET: '',
      },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    expect(exitCode, stdout + stderr).toBe(0);
  }, 120_000);
} else {
  const shipped = JSON.parse(readFileSync(join(root, 'apps/api/src/terms-release.json'), 'utf8')) as {
    version: string | null;
    textSha256: string | null;
  };
  const api = 'https://api.openkey.test';
  const web = 'https://openkey.test';
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;

  const executedSql: string[] = [];
  let recordSql = false;
  const origQuery = PGlite.prototype.query;
  PGlite.prototype.query = (function (this: PGlite, ...args: Parameters<typeof origQuery>) {
    if (recordSql) {
      executedSql.push(String(args[0]));
    }
    return origQuery.apply(this, args);
  }) as typeof origQuery;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-bootstrap-'));
    const database = new PGlite(directory);
    try {
      const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
        .filter((entry) => entry.isDirectory())
        .map((entry) => entry.name)
        .sort();
      for (const migration of migrations) {
        await database.exec(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
      }
    } finally {
      await database.close();
    }
    process.env.DATABASE_URL = `pglite:${directory}`;
    delete process.env.OPENKEY_DATABASE_SCHEMA;
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  async function createAccount(label: string, acceptedTerms: boolean) {
    const userId = `bootstrap-${label}-${randomUUID()}`;
    const token = randomUUID();
    await prisma.user.create({
      data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true },
    });
    const ctx0 = randomBytes(32).toString('base64url');
    const ctx1 = randomBytes(32).toString('base64url');
    const addr0 = `0x${randomUUID().replace(/-/g, '').padEnd(40, '0').slice(0, 40)}`;
    const addr1 = `0x${randomUUID().replace(/-/g, '').padEnd(40, '1').slice(0, 40)}`;
    await prisma.ethereumKey.create({
      data: {
        userId,
        address: addr0,
        publicKey: addr0,
        keyType: 'MANAGED',
        sealedBlob: 'sealed-0',
        sealingContext: ctx0,
        isCanonicalTinyCloud: true,
        keyIndex: 0,
        label: 'Key 0',
      },
    });
    await prisma.ethereumKey.create({
      data: {
        userId,
        address: addr1,
        publicKey: addr1,
        keyType: 'EXTERNAL',
        sealedBlob: null,
        sealingContext: ctx1,
        archivedAt: new Date('2026-01-01T00:00:00Z'),
        keyIndex: 1,
        label: 'Archived Key',
      },
    });
    if (acceptedTerms && shipped.version && shipped.textSha256) {
      await prisma.termsAcceptance.create({
        data: {
          id: randomUUID(),
          userId,
          documentId: 'terms',
          version: shipped.version,
          textSha256: shipped.textSha256,
          surface: 'web',
          appVersion: 'test',
        },
      });
    }
    await prisma.session.create({
      data: { id: `session-${userId}`, userId, token, expiresAt: new Date(Date.now() + 86_400_000) },
    });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    // The embedded frame's credential: the same signed session token, sent as a bearer with no cookie.
    const bearer = `Bearer ${decodeURIComponent(cookie.slice(cookie.indexOf('=') + 1))}`;
    return { userId, cookie, bearer, addr0 };
  }

  const call = (path: string, headers: Record<string, string> = {}) =>
    app.fetch(new Request(`${api}${path}`, { headers: { origin: web, ...headers } }));

  test('signed-out returns authenticated=false and null fields with Cache-Control: no-store', async () => {
    const res = await call('/api/account/bootstrap');
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({
      authenticated: false,
      session: null,
      terms: null,
      keys: null,
    });
  });

  test.skipIf(!shipped.version)('signed-in with unaccepted Terms returns keys=null without querying ethereum_keys', async () => {
    const { userId, cookie } = await createAccount('unaccepted', false);
    executedSql.length = 0;
    recordSql = true;
    const res = await call('/api/account/bootstrap', { cookie });
    recordSql = false;

    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as {
      authenticated: boolean;
      session: { user: { id: string }; session: Record<string, unknown> };
      terms: { requiresAcceptance: boolean; previouslyAccepted: boolean; version: string };
      keys: unknown;
    };
    expect(body.authenticated).toBe(true);
    expect(body.session.user.id).toBe(userId);
    expect('token' in body.session.session).toBe(false);
    expect(body.terms).toMatchObject({
      version: shipped.version,
      requiresAcceptance: true,
      previouslyAccepted: false,
    });
    expect(body.keys).toBeNull();
    expect(executedSql.some((sql) => sql.includes('ethereum_keys'))).toBe(false);
  });

  test('signed-in with accepted Terms returns session, terms, and active keys matching GET /api/keys', async () => {
    const { userId, cookie, addr0 } = await createAccount('accepted', true);
    const res = await call('/api/account/bootstrap', { cookie });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as {
      authenticated: boolean;
      session: { user: { id: string }; session: Record<string, unknown> };
      terms: { requiresAcceptance: boolean; version: string | null };
      keys: Array<Record<string, unknown>>;
    };
    expect(body.authenticated).toBe(true);
    expect(body.session.user.id).toBe(userId);
    expect('token' in body.session.session).toBe(false);
    expect(body.terms.requiresAcceptance).toBe(false);
    expect(body.keys).toHaveLength(1);
    expect(body.keys[0]).toMatchObject({
      address: addr0,
      keyIndex: 0,
      keyType: 'MANAGED',
      label: 'Key 0',
      isPrimary: true,
    });
    expect(body.keys[0]).not.toHaveProperty('isCanonicalTinyCloud');
    expect(body.keys[0]).not.toHaveProperty('sealedBlob');

    const keysRes = await call('/api/keys', { cookie });
    expect(keysRes.status).toBe(200);
    const keysBody = (await keysRes.json()) as { keys: Array<Record<string, unknown>> };
    expect(body.keys).toEqual(keysBody.keys);
  });

  test('include=dashboard answers what GET /api/organizations and GET /api/account/renewal-leases would', async () => {
    const { userId, cookie } = await createAccount('dashboard', true);
    type Body = { dashboard?: { consoleAdmin: boolean; renewing: boolean } };
    const dashboard = async () => {
      const res = await call('/api/account/bootstrap?include=dashboard', { cookie });
      expect(res.status).toBe(200);
      const body = (await res.json()) as Body;
      const organizations = (await (await call('/api/organizations', { cookie })).json()) as { organizations: Array<{ role: string }> };
      const leases = (await (await call('/api/account/renewal-leases', { cookie })).json()) as { leases: Array<{ endsOnSignOut: boolean }> };
      expect(body.dashboard).toEqual({
        consoleAdmin: organizations.organizations.some((organization) => organization.role === 'ADMIN'),
        renewing: leases.leases.some((lease) => !lease.endsOnSignOut),
      });
      return body.dashboard!;
    };

    // Without the opt-in the payload keeps its shape.
    expect(((await (await call('/api/account/bootstrap', { cookie })).json()) as Body).dashboard).toBeUndefined();
    expect(await dashboard()).toEqual({ consoleAdmin: false, renewing: false });

    const organization = await prisma.organization.create({ data: { name: 'Bootstrap org' } });
    await prisma.organizationMembership.create({ data: { organizationId: organization.id, userId, role: 'MEMBER' } });
    const adminOrganization = await prisma.organization.create({ data: { name: 'Bootstrap admin org' } });
    await prisma.organizationMembership.create({
      data: { organizationId: adminOrganization.id, userId, role: 'ADMIN', status: 'REVOKED', revokedAt: new Date() },
    });
    expect((await dashboard()).consoleAdmin).toBe(false);
    await prisma.organizationMembership.create({
      data: { organizationId: adminOrganization.id, userId, role: 'ADMIN', validFrom: new Date(Date.now() - 1000) },
    });
    expect((await dashboard()).consoleAdmin).toBe(true);

    const lease = (leaseCid: string, extra: { sessionId?: string | null; approvalRequestId?: string | null; revokedAt?: Date }) =>
      prisma.renewalLease.create({
        data: {
          leaseCid, userId, ownerDid: 'did:pkh:eip155:1:0x0', originalCid: `orig-${leaseCid}`, nodeOrigin: 'https://node.test',
          nodeDid: 'did:key:node', renewerDid: 'did:key:renewer', leaseLifetimeSeconds: 3600, approvedAt: new Date(),
          leaseExpiresAt: new Date(Date.now() + 3_600_000), grantSiwe: 'siwe', ...extra,
        },
      });
    // A sign-in lease under this session ends on sign-out; a stopped lease no longer renews.
    await lease(`signin-${userId}`, { sessionId: `session-${userId}` });
    await lease(`stopped-${userId}`, { sessionId: null, revokedAt: new Date() });
    expect((await dashboard()).renewing).toBe(false);
    await lease(`other-${userId}`, { sessionId: 'another-session' });
    expect((await dashboard()).renewing).toBe(true);
    await prisma.renewalLease.delete({ where: { leaseCid: `other-${userId}` } });
    await lease(`unsessioned-${userId}`, { sessionId: null });
    expect((await dashboard()).renewing).toBe(true);
  });

  test.skipIf(!shipped.version)('include=dashboard reads nothing more before the Terms are accepted', async () => {
    const { cookie } = await createAccount('dashboard-unaccepted', false);
    executedSql.length = 0;
    recordSql = true;
    const res = await call('/api/account/bootstrap?include=dashboard', { cookie });
    recordSql = false;
    const body = (await res.json()) as { keys: unknown; dashboard?: unknown };
    expect(body.keys).toBeNull();
    expect(body.dashboard).toBeUndefined();
    expect(executedSql.some((sql) => sql.includes('organization_membership') || sql.includes('renewal_lease'))).toBe(false);
  });

  /** The queries one request runs, and its response. */
  async function counted(path: string, headers: Record<string, string>) {
    executedSql.length = 0;
    recordSql = true;
    const res = await call(path, headers);
    const body = await res.json();
    recordSql = false;
    return { res, body, sql: [...executedSql] };
  }

  test('the embedded frame\'s bearer session reads the same keys as GET /api/keys, in fewer queries than Terms + keys', async () => {
    for (const label of ['bearer-a', 'bearer-b', 'bearer-c']) {
      const { userId, bearer } = await createAccount(label, true);
      // Cold: the account's first reads. The frame used to read the Terms, then the keys.
      const terms = await counted('/api/account/terms', { authorization: bearer });
      const keys = await counted('/api/keys', { authorization: bearer });
      expect(terms.res.status).toBe(200);
      expect(keys.res.status).toBe(200);
      const other = await createAccount(`${label}-boot`, true);
      const boot = await counted('/api/account/bootstrap', { authorization: other.bearer });
      expect(boot.res.status).toBe(200);
      expect(boot.res.headers.get('cache-control')).toBe('no-store');
      expect(boot.body).toMatchObject({ authenticated: true, session: { user: { id: other.userId } }, terms: { requiresAcceptance: false } });
      expect(boot.sql.length).toBeLessThan(terms.sql.length + keys.sql.length);

      // Warm, same account: one bootstrap against its own Terms and keys reads, with identical keys.
      const warmTerms = await counted('/api/account/terms', { authorization: bearer });
      const warmKeys = await counted('/api/keys', { authorization: bearer });
      const warmBoot = await counted('/api/account/bootstrap', { authorization: bearer });
      expect(warmBoot.res.status).toBe(200);
      expect(warmBoot.res.headers.get('cache-control')).toBe('no-store');
      expect(warmBoot.body.session.user.id).toBe(userId);
      expect(warmBoot.body.keys).toEqual(warmKeys.body.keys);
      expect(warmBoot.sql.length).toBeLessThan(warmTerms.sql.length + warmKeys.sql.length);
      // The response never carries the session token.
      expect('token' in warmBoot.body.session.session).toBe(false);
    }
  });

  test.skipIf(!shipped.version)('a bearer session owing the Terms gets no keys and runs no key-table query', async () => {
    const { userId, bearer } = await createAccount('bearer-unaccepted', false);
    const boot = await counted('/api/account/bootstrap', { authorization: bearer });
    expect(boot.res.status).toBe(200);
    expect(boot.res.headers.get('cache-control')).toBe('no-store');
    expect(boot.body).toMatchObject({ authenticated: true, session: { user: { id: userId } }, terms: { requiresAcceptance: true }, keys: null });
    expect(boot.sql.some((sql) => sql.includes('ethereum_keys'))).toBe(false);
  });

  test('the signing popup reads its cookie session and Terms without loading keys', async () => {
    for (const accepted of [true, false]) {
      const { cookie, userId } = await createAccount('sign-popup', accepted);
      const boot = await counted('/api/account/bootstrap?include=session', { cookie });
      expect(boot.res.status).toBe(200);
      expect(boot.res.headers.get('cache-control')).toBe('no-store');
      expect(boot.body).toMatchObject({
        authenticated: true, session: { user: { id: userId } },
        terms: { requiresAcceptance: !!shipped.version && !accepted }, keys: null,
      });
      if (!boot.body.terms.requiresAcceptance) expect(boot.body.sessionOnly).toBe(true);
      expect(boot.body.session.session).not.toHaveProperty('token');
      expect(boot.sql.some((sql) => sql.includes('ethereum_keys'))).toBe(false);
    }
  });

  test('an expired or unknown bearer session is signed out', async () => {
    const { userId, bearer } = await createAccount('bearer-expired', true);
    await prisma.session.update({ where: { id: `session-${userId}` }, data: { expiresAt: new Date(Date.now() - 1000) } });
    for (const authorization of [bearer, `Bearer ${randomUUID()}`]) {
      const res = await call('/api/account/bootstrap', { authorization });
      expect(res.status).toBe(200);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(await res.json()).toEqual({ authenticated: false, session: null, terms: null, keys: null });
    }
  });

  test('a bearer session from a foreign origin is refused with 403', async () => {
    const { bearer } = await createAccount('bearer-foreign', true);
    const res = await app.fetch(new Request(`${api}/api/account/bootstrap`, {
      headers: { origin: 'https://evil.example', authorization: bearer },
    }));
    expect(res.status).toBe(403);
  });

  /** An export requested two hours ago, as only the export service (or a superuser) can write one. */
  async function seedActiveExport(userId: string, address: string) {
    const key = await prisma.ethereumKey.findFirstOrThrow({ where: { userId, address }, select: { id: true } });
    const requestedAt = new Date(Date.now() - 2 * 3_600_000);
    const unlockAt = new Date(requestedAt.getTime() + 86_400_000);
    const id = `exp_${randomUUID().replace(/-/g, '')}`;
    await prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe('SET LOCAL session_replication_role = replica');
      await tx.keyExportRequest.create({ data: {
        id, userId, keyId: key.id, keyAddress: address, status: 'PENDING_TIMELOCK', requestedAt, unlockAt,
        claimExpiresAt: new Date(unlockAt.getTime() + 86_400_000), initialAlertSentAt: requestedAt, initialAlertMessageId: 'msg_seed',
        timelockReceiptPayload: '{}', timelockReceiptMac: '0'.repeat(64),
        requestSessionId: `session-${userId}`, requestFactor1: 'passkey:seed', requestFactor2: 'email_otp',
      } });
    });
    return { id, keyId: key.id, requestedAt, unlockAt };
  }

  type ActiveExportBody = { activeExport: Record<string, unknown> | null; keys: unknown };

  test('activeExport is null with no export, and matches GET /api/account/exports/active when one is pending (TC-1441)', async () => {
    const { userId, cookie, addr0 } = await createAccount('export-accepted', true);
    const before = (await (await call('/api/account/bootstrap', { cookie })).json()) as ActiveExportBody;
    expect(before.activeExport).toBeNull();

    const seeded = await seedActiveExport(userId, addr0);
    const body = (await (await call('/api/account/bootstrap?include=dashboard', { cookie })).json()) as ActiveExportBody;
    expect(body.activeExport).toMatchObject({
      id: seeded.id, keyId: seeded.keyId, keyLabel: 'Key 0', keyAddress: addr0, status: 'PENDING_TIMELOCK',
      requestedAt: seeded.requestedAt.toISOString(), unlockAt: seeded.unlockAt.toISOString(),
    });
    expect(typeof body.activeExport?.serverNow).toBe('string');

    const direct = await call('/api/account/exports/active', { cookie });
    expect(direct.status).toBe(200);
    const directBody = (await direct.json()) as ActiveExportBody;
    const { serverNow: _a, ...fromBootstrap } = body.activeExport!;
    const { serverNow: _b, ...fromRoute } = directBody.activeExport!;
    expect(fromBootstrap).toEqual(fromRoute);
  });

  test.skipIf(!shipped.version)('activeExport is sent while the Terms are owed, so the banner can offer Cancel (TC-1441)', async () => {
    const { userId, cookie, addr0 } = await createAccount('export-unaccepted', false);
    const seeded = await seedActiveExport(userId, addr0);
    const body = (await (await call('/api/account/bootstrap', { cookie })).json()) as ActiveExportBody & { terms: { requiresAcceptance: boolean } };
    expect(body.terms.requiresAcceptance).toBe(true);
    expect(body.keys).toBeNull();
    expect(body.activeExport).toMatchObject({ id: seeded.id, keyAddress: addr0, status: 'PENDING_TIMELOCK' });
  });

  test('a request with an Authorization header gets activeExport null (browser session only, like the status route)', async () => {
    const { userId, cookie, addr0 } = await createAccount('export-bearer', true);
    await seedActiveExport(userId, addr0);
    const res = await call('/api/account/bootstrap', { cookie, authorization: 'Bearer not-a-session-token' });
    expect(res.status).toBe(200);
    const body = (await res.json()) as Partial<ActiveExportBody>;
    expect(body.activeExport ?? null).toBeNull();
  });

  test('refuses foreign origins', async () => {
    const res = await app.fetch(
      new Request(`${api}/api/account/bootstrap`, { headers: { origin: 'https://evil.example' } }),
    );
    expect(res.status).toBe(403);
  });
}
