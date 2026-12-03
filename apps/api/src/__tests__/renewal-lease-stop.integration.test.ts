// TC-2946: which leases each owner action stops, and what is reported, through the whole API (routes, Better
// Auth hooks, managed-key signing). The node is a loopback stand-in that answers `/revoke` and `/delegate`; the
// real node's acceptance of these revocations is covered by renewal-lease-stop.real-node.test.ts. Runs on PGlite,
// and also on Postgres when OPENKEY_TEST_POSTGRES_URL is set, where the concurrency cases run too.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { Client } from 'pg';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { serializeSignedCookie } from 'better-call';
import { symmetricEncrypt } from 'better-auth/crypto';
import type { PrismaClient } from '@openkey/db';
import { mockModules } from './mock-module';

const root = resolve(import.meta.dir, '../../../..');
const ORIGIN = 'https://openkey.test';
const postgresUrl = process.env.OPENKEY_TEST_POSTGRES_URL;
const backend = process.env.OPENKEY_RENEWAL_STOP_BACKEND === 'postgres' ? 'postgres' : 'pglite';

if (process.env.OPENKEY_RENEWAL_STOP_CI_CHILD !== '1') {
  for (const engine of ['pglite', 'postgres'] as const) {
    test.skipIf(engine === 'postgres' && !postgresUrl)(`renewal leases: dashboard stop, sign-out keeps them, deletion and wallet stops (${engine})`, async () => {
      const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
        cwd: root,
        env: {
          ...process.env,
          OPENKEY_RENEWAL_STOP_CI_CHILD: '1',
          OPENKEY_RENEWAL_STOP_BACKEND: engine,
          NODE_ENV: 'test',
          TEE_MODE: 'development',
          BETTER_AUTH_URL: 'https://api.openkey.test',
          BETTER_AUTH_SECRET: 'renewal-lease-stop-ci-isolated-test-secret',
          WEBAUTHN_RP_ID: 'openkey.test',
          WEBAUTHN_ORIGIN: ORIGIN,
          CORS_ORIGIN: ORIGIN,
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
  const databaseName = `renewal_stop_${randomBytes(6).toString('hex')}`;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let cookieName: string;
  let secret: string;
  let secretConfig: Parameters<typeof symmetricEncrypt>[0]['key'];
  // A stand-in node per behaviour. `ok` confirms every admission and revocation; `down` fails until it is switched
  // on; `gone` refuses both, answering a revocation with the node's own "not present" refusal (it never admitted the
  // lease and won't); `cdn` refuses both with a bare 403 page, as a proxy in front of a node would; `slow` answers
  // after `delayMs`. Each records the paths it was asked, in order; `onCall` runs before it answers.
  type NodeName = 'ok' | 'down' | 'gone' | 'cdn' | 'slow';
  type Node = { server: Server; origin: string; up: boolean; revocations: number; calls: string[]; delayMs: number; onCall?: (path: string) => Promise<void> };
  const nodes: Record<NodeName, Node> = {} as never;

  // The database exists before any API module loads: they open it when loaded.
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
    directory = await mkdtemp(join(tmpdir(), 'openkey-renewal-stop-'));
    const database = new PGlite(directory);
    try {
      for (const migration of migrations) await database.exec(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
    } finally { await database.close(); }
    process.env.DATABASE_URL = `pglite:${directory}`;
  }
  delete process.env.OPENKEY_DATABASE_SCHEMA;

  // Runs once, right after the next revoke pass returns: account deletion's pass, before its locked transaction.
  let afterRevokePass: (() => Promise<void>) | undefined;
  await mockModules({
    '../services/renewal-lease-revocation': (actual) => ({
      revokeRenewalLeases: async (...args: unknown[]) => {
        const report = await actual.revokeRenewalLeases(...args);
        const hook = afterRevokePass;
        afterRevokePass = undefined;
        if (hook) await hook();
        return report;
      },
    }),
  });

  beforeAll(async () => {
    for (const name of ['ok', 'down', 'gone', 'cdn', 'slow'] as const) {
      const node: Node = { server: createServer(), origin: '', up: name === 'ok' || name === 'slow', revocations: 0, calls: [], delayMs: 0 };
      node.server.on('request', async (request, response) => {
        const signed = request.method === 'POST' && (request.url === '/revoke' || request.url === '/delegate') && typeof request.headers.authorization === 'string';
        if (signed) node.calls.push(request.url!);
        if (signed && request.url === '/revoke') node.revocations++;
        if (signed && node.onCall) await node.onCall(request.url!);
        if (node.delayMs) await delay(node.delayMs);
        if (response.destroyed) return;
        if (!signed) { response.writeHead(404); response.end(); return; }
        if (node.up) { response.writeHead(200, { 'content-type': 'application/json' }); response.end('{}'); return; }
        if (name === 'gone') {
          response.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
          response.end(request.url === '/revoke' ? 'Cannot find parent delegation' : 'Delegation refused');
          return;
        }
        if (name === 'cdn') { response.writeHead(403, { 'content-type': 'text/html' }); response.end('<html><body>403 Forbidden</body></html>'); return; }
        response.writeHead(503, { 'content-type': 'application/json' });
        response.end('{"error":"no"}');
      });
      node.server.listen(0, '127.0.0.1');
      await once(node.server, 'listening');
      node.origin = `http://127.0.0.1:${(node.server.address() as { port: number }).port}`;
      nodes[name] = node;
    }
    // Loaded after DATABASE_URL is set: the API modules open their database when loaded.
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    const context = await authModule.auth.$context;
    cookieName = context.authCookies.sessionToken.name;
    secret = context.secret;
    secretConfig = context.secretConfig;
  }, 90_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    for (const node of Object.values(nodes)) node.server.close();
    if (directory) await rm(directory, { recursive: true, force: true });
    if (admin) {
      await admin.query(`DROP DATABASE IF EXISTS "${databaseName}" WITH (FORCE)`).catch(() => undefined);
      await admin.end();
    }
  });

  async function account(keyType: 'MANAGED' | 'EXTERNAL' = 'MANAGED') {
    const { createTeeClient, seal } = await import('@openkey/tee');
    const { privateKeyToAccount } = await import('viem/accounts');
    const { createSealingContext } = await import('../services/key-sealing');
    const userId = `renewal-${randomUUID()}`;
    const privateKey = `0x${randomBytes(32).toString('hex')}` as const;
    const wallet = privateKeyToAccount(privateKey);
    const sealingContext = createSealingContext();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.ethereumKey.create({ data: {
      userId, address: wallet.address, publicKey: wallet.address, keyIndex: 0, keyType, sealingContext: keyType === 'MANAGED' ? sealingContext : null,
      sealedBlob: keyType === 'MANAGED' ? await seal(privateKey, await createTeeClient().deriveKey(`openkey/key/${sealingContext}`)) : null,
    } });
    const session = async () => {
      const token = randomUUID();
      const id = randomUUID();
      await prisma.session.create({ data: { id, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
      return { id, token, cookie: (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]! };
    };
    return { userId, wallet, session };
  }

  let leaseCount = 0;
  /** `reserved`: recorded before admission and never confirmed, holding its encrypted signed lease. `withRequest: false`: no approval request produced it. */
  async function lease(owner: Awaited<ReturnType<typeof account>>, sessionId: string | null, node: NodeName = 'ok', expiresInMs = 3_600_000, reserved = false, withRequest = true) {
    const leaseCid = `bafkr4i${(leaseCount++).toString().padStart(4, '0').replace(/\d/g, (d) => 'abcdefghij'[Number(d)]!)}${'a'.repeat(48)}`;
    const approvalRequestId = withRequest ? randomBytes(16).toString('hex') : null;
    if (approvalRequestId !== null) await prisma.approvalRequest.create({ data: {
      id: approvalRequestId, bodyCid: 'body', issuer: 'did:key:requester', expiresAt: new Date(Date.now() + 600_000),
      request: { reason: 'Keep notes in sync', permissions: [{ service: 'tinycloud.kv', space: 'space', path: 'notes/', actions: ['tinycloud.kv/get'] }] },
    } });
    await prisma.renewalLease.create({ data: {
      leaseCid, userId: owner.userId, sessionId, approvalRequestId, ownerDid: `did:pkh:eip155:1:${owner.wallet.address}`,
      originalCid: `bafkr4ioriginal${'a'.repeat(44)}`, nodeOrigin: nodes[node].origin, nodeDid: 'did:key:node', renewerDid: 'did:key:renewer',
      leaseLifetimeSeconds: 3600, approvedAt: new Date(), leaseExpiresAt: new Date(Date.now() + expiresInMs), grantSiwe: 'the approved grant',
      ...(reserved
        ? { admittedAt: null, leaseAuthorization: await symmetricEncrypt({ key: secretConfig, data: `signed-lease-${leaseCid}` }) }
        : { admittedAt: new Date() }),
    } });
    return leaseCid;
  }

  const call = (cookie: string, path: string, method: 'GET' | 'POST', body?: unknown) => app.fetch(new Request(`https://api.openkey.test${path}`, {
    method, headers: { cookie, origin: ORIGIN, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }));
  const stopped = async (leaseCid: string) => (await prisma.renewalLease.findUnique({ where: { leaseCid } }))?.revokedAt != null;

  test('the dashboard lists only the account\'s live leases and stops exactly the one named; others get 404', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const first = await lease(owner, null);
    const second = await lease(owner, null);
    await lease(owner, null, 'ok', -1_000);
    const stranger = await account();
    const strangerSession = await stranger.session();

    const listed = await (await call(cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: Array<{ leaseCid: string; signer: string }> };
    expect(listed.leases.map((row) => row.leaseCid).sort()).toEqual([first, second].sort());
    expect(listed.leases.every((row) => row.signer === 'openkey')).toBe(true);
    expect((await (await call(strangerSession.cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: unknown[] }).leases).toEqual([]);
    expect((await call(strangerSession.cookie, `/api/account/renewal-leases/${first}/stop`, 'POST', {})).status).toBe(404);
    expect(await stopped(first)).toBe(false);

    expect((await call(cookie, `/api/account/renewal-leases/${first}/stop`, 'POST', {})).status).toBe(200);
    expect(await stopped(first)).toBe(true);
    expect(await stopped(second)).toBe(false);
    expect((await call(cookie, `/api/account/renewal-leases/${first}/stop`, 'POST', {})).status).toBe(404);
  });

  test('a lease no approval request produced is listed and stopped like any other', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const withRequest = await lease(owner, null);
    const withoutRequest = await lease(owner, null, 'ok', 3_600_000, false, false);
    expect((await prisma.renewalLease.findUnique({ where: { leaseCid: withoutRequest } }))?.approvalRequestId).toBeNull();
    // A second null row beside it: the unique index must not treat NULLs as equal.
    const another = await lease(owner, null, 'ok', 3_600_000, false, false);

    const listed = await (await call(cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: Array<{ leaseCid: string; reason: string | null; grantExpiresAt: string | null; grantSiwe: string }> };
    expect(listed.leases.map((row) => row.leaseCid).sort()).toEqual([withRequest, withoutRequest, another].sort());
    const bare = listed.leases.find((row) => row.leaseCid === withoutRequest)!;
    expect(bare).toMatchObject({ reason: null, grantExpiresAt: null, grantSiwe: 'the approved grant' });
    expect(listed.leases.find((row) => row.leaseCid === withRequest)!.reason).toBe('Keep notes in sync');

    expect((await call(cookie, `/api/account/renewal-leases/${withoutRequest}/stop`, 'POST', {})).status).toBe(200);
    expect(await stopped(withoutRequest)).toBe(true);
    expect(await stopped(another)).toBe(false);
    expect(await stopped(withRequest)).toBe(false);
  });

  test('the list says which leases the signed-in session\'s own sign-out stops', async () => {
    const owner = await account();
    const here = await owner.session();
    const elsewhere = await owner.session();
    const signInHere = await lease(owner, here.id, 'ok', 3_600_000, false, false);
    const signInElsewhere = await lease(owner, elsewhere.id, 'ok', 3_600_000, false, false);
    const approvedHere = await lease(owner, here.id);

    const listed = await (await call(here.cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: Array<{ leaseCid: string; endsOnSignOut: boolean }> };

    const endsOnSignOut = Object.fromEntries(listed.leases.map((row) => [row.leaseCid, row.endsOnSignOut]));
    expect(endsOnSignOut).toEqual({ [signInHere]: true, [signInElsewhere]: false, [approvedHere]: false });
  });

  test('the stop sweep revokes every OpenKey-signed lease, reports wallet-signed ones, retries what the node did not confirm, and runs only for `stop`', async () => {
    const sweep = await import('../services/renewal-lease-sweep');
    const saved = process.env.OPENKEY_RENEWAL_LEASES;
    try {
      for (const [value, expected] of [[undefined, false], ['enabled', false], ['disabled', false], ['STOP', false], ['stop', true]] as const) {
        if (value === undefined) delete process.env.OPENKEY_RENEWAL_LEASES; else process.env.OPENKEY_RENEWAL_LEASES = value;
        expect(sweep.renewalLeaseStopSweepEnabled()).toBe(expected);
      }
    } finally {
      if (saved === undefined) delete process.env.OPENKEY_RENEWAL_LEASES; else process.env.OPENKEY_RENEWAL_LEASES = saved;
    }

    // Earlier tests in this file leave live leases behind; the sweep counts every account's, so start clean.
    await prisma.renewalLease.updateMany({ data: { revokedAt: new Date() } });
    const first = await account();
    const second = await account();
    const walletOwner = await account('EXTERNAL');
    const firstLease = await lease(first, null);
    const secondLease = await lease(second, null);
    const secondDown = await lease(second, null, 'down');
    const walletLease = await lease(walletOwner, null);
    const ended = await lease(first, null, 'ok', -1_000);

    // Stopped, wallet-signed and unconfirmed leases are each counted once; one that already ended is left alone.
    expect(await sweep.stopAllRenewalLeasesOnce(prisma)).toEqual({ users: 3, stopped: 2, walletRequired: 1, notStopped: 1 });
    expect(await stopped(firstLease)).toBe(true);
    expect(await stopped(secondLease)).toBe(true);
    expect(await stopped(secondDown)).toBe(false);
    expect(await stopped(walletLease)).toBe(false);
    expect(await stopped(ended)).toBe(false);

    // The node comes back: the next pass settles the one it did not confirm; the wallet lease still waits for its wallet.
    nodes.down.up = true;
    try {
      expect(await sweep.stopAllRenewalLeasesOnce(prisma)).toEqual({ users: 2, stopped: 1, walletRequired: 1, notStopped: 0 });
    } finally {
      nodes.down.up = false;
    }
    expect(await stopped(secondDown)).toBe(true);
    // Running again changes nothing.
    expect(await sweep.stopAllRenewalLeasesOnce(prisma)).toEqual({ users: 1, stopped: 0, walletRequired: 1, notStopped: 0 });
    expect(await stopped(walletLease)).toBe(false);
  });

  test('the operator report counts only live leases, split by who signed them, and the stop sweep takes its OpenKey-signed count to zero', async () => {
    const { renewalLeaseReport } = await import('../services/renewal-lease-report');
    const { stopAllRenewalLeasesOnce } = await import('../services/renewal-lease-sweep');
    await prisma.renewalLease.updateMany({ data: { revokedAt: new Date() } });
    expect(await renewalLeaseReport(prisma)).toEqual({ live: 0, openkeySigned: 0, walletSigned: 0, unconfirmed: 0, accounts: 0, earliestEnd: null, latestEnd: null });

    const managed = await account();
    const other = await account();
    const wallet = await account('EXTERNAL');
    await lease(managed, null, 'ok', 3_600_000);
    await lease(managed, null, 'ok', 7_200_000);
    await lease(other, null, 'ok', 5_400_000, true); // recorded before the node confirmed it
    await lease(wallet, null);
    await lease(managed, null, 'ok', -1_000); // already ended
    const stoppedAlready = await lease(other, null);
    await prisma.renewalLease.update({ where: { leaseCid: stoppedAlready }, data: { revokedAt: new Date() } });

    const before = await renewalLeaseReport(prisma);
    expect(before).toMatchObject({ live: 4, openkeySigned: 3, walletSigned: 1, unconfirmed: 1, accounts: 3 });
    expect(Date.parse(before.earliestEnd!)).toBeLessThan(Date.parse(before.latestEnd!));

    // Counts only: nothing in the report can name a lease, an account or an address.
    expect(JSON.stringify(before)).not.toMatch(/did:pkh|0x[0-9a-f]{40}|bafkr/i);

    await stopAllRenewalLeasesOnce(prisma);
    expect(await renewalLeaseReport(prisma)).toMatchObject({ live: 1, openkeySigned: 0, walletSigned: 1, unconfirmed: 0, accounts: 1 });
  });

  test('a node that does not confirm leaves the lease on; the retry stops it', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const leaseCid = await lease(owner, null, 'down');
    const refused = await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {});
    expect(refused.status).toBe(503);
    expect(await stopped(leaseCid)).toBe(false);
    nodes.down.up = true;
    try {
      expect((await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {})).status).toBe(200);
    } finally {
      nodes.down.up = false;
    }
    expect(await stopped(leaseCid)).toBe(true);
  });

  test('a wallet-signed lease is stopped only with that wallet\'s signature on the prepared message', async () => {
    const owner = await account('EXTERNAL');
    const { cookie } = await owner.session();
    const leaseCid = await lease(owner, null);
    const prepared = await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {});
    expect(prepared.status).toBe(409);
    const { siwe, code } = await prepared.json() as { siwe: string; code: string };
    expect(code).toBe('wallet_required');
    expect(siwe).toContain(`URI: ucan:${leaseCid}`);

    const other = await account('EXTERNAL');
    const otherLease = await lease(owner, null);
    const wrongSigner = await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', { siwe, signature: await other.wallet.signMessage({ message: siwe }) });
    expect(wrongSigner.status).toBe(400);
    const wrongLease = await call(cookie, `/api/account/renewal-leases/${otherLease}/stop`, 'POST', { siwe, signature: await owner.wallet.signMessage({ message: siwe }) });
    expect(wrongLease.status).toBe(400);
    expect(await stopped(leaseCid)).toBe(false);

    const signed = await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', { siwe, signature: await owner.wallet.signMessage({ message: siwe }) });
    expect(signed.status).toBe(200);
    expect(await stopped(leaseCid)).toBe(true);
    expect(await stopped(otherLease)).toBe(false);
  });

  test('a group stop stops every named live lease of the account, and nothing else', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const group = [await lease(owner, null), await lease(owner, null), await lease(owner, null)];
    const unnamed = await lease(owner, null);
    const stranger = await account();
    const strangerLease = await lease(stranger, null);

    const response = await call(cookie, '/api/account/renewal-leases/stop', 'POST', { leaseCids: [...group, strangerLease] });
    expect(response.status).toBe(200);
    const report = await response.json() as { stopped: string[]; notStopped: unknown[] };
    expect(report.stopped.sort()).toEqual([...group].sort());
    expect(report.notStopped).toEqual([]);
    for (const leaseCid of group) expect(await stopped(leaseCid)).toBe(true);
    expect(await stopped(unnamed)).toBe(false);
    expect(await stopped(strangerLease)).toBe(false);
    const listed = await (await call(cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: Array<{ leaseCid: string }> };
    expect(listed.leases.map((row) => row.leaseCid)).toEqual([unnamed]);
  });

  test('a group stop the node only partly confirms reports each lease still on; wallet-signed ones wait for their wallet', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const confirmed = [await lease(owner, null), await lease(owner, null)];
    const unconfirmed = await lease(owner, null, 'down');
    const partial = await (await call(cookie, '/api/account/renewal-leases/stop', 'POST', { leaseCids: [...confirmed, unconfirmed] })).json() as { stopped: string[]; notStopped: unknown[] };
    expect(partial.stopped.sort()).toEqual([...confirmed].sort());
    expect(partial.notStopped).toEqual([{ leaseCid: unconfirmed, reason: 'node_unavailable' }]);
    expect(await stopped(unconfirmed)).toBe(false);
    const listed = await (await call(cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: Array<{ leaseCid: string }> };
    expect(listed.leases.map((row) => row.leaseCid)).toEqual([unconfirmed]);

    const walletOwner = await account('EXTERNAL');
    const walletSession = await walletOwner.session();
    const walletLeases = [await lease(walletOwner, null), await lease(walletOwner, null)];
    const walletReport = await (await call(walletSession.cookie, '/api/account/renewal-leases/stop', 'POST', { leaseCids: walletLeases })).json() as { stopped: string[]; notStopped: Array<{ leaseCid: string; reason: string }> };
    expect(walletReport.stopped).toEqual([]);
    expect(walletReport.notStopped.map((row) => row.reason)).toEqual(['wallet_required', 'wallet_required']);
    for (const leaseCid of walletLeases) expect(await stopped(leaseCid)).toBe(false);
  });

  test('a group stop needs a list of lease CIDs', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    for (const body of [{}, { leaseCids: [] }, { leaseCids: 'one' }, { leaseCids: [1] }, { leaseCids: Array.from({ length: 101 }, (_, index) => `cid-${index}`) }]) {
      expect((await call(cookie, '/api/account/renewal-leases/stop', 'POST', body)).status).toBe(400);
    }
  });

  test('no way of signing out stops an approved permission\'s lease: this session, a named one, other sessions or everywhere; each answers as before', async () => {
    const owner = await account();
    const [here, there, elsewhere] = [await owner.session(), await owner.session(), await owner.session()];
    const leases = [await lease(owner, here.id), await lease(owner, there.id), await lease(owner, elsewhere.id), await lease(owner, null), await lease(owner, randomUUID())];
    const revocationsBefore = nodes.ok.revocations;

    const named = await call(here.cookie, '/api/auth/revoke-session', 'POST', { token: there.token });
    expect([named.status, await named.json()]).toEqual([200, { status: true }]);
    const others = await call(here.cookie, '/api/auth/revoke-other-sessions', 'POST');
    expect([others.status, await others.json()]).toEqual([200, { status: true }]);
    const signedOut = await call(here.cookie, '/api/auth/sign-out', 'POST');
    expect([signedOut.status, await signedOut.json()]).toEqual([200, { success: true }]);
    expect(await prisma.session.count({ where: { userId: owner.userId } })).toBe(0);

    const second = await account();
    const one = await second.session();
    const secondLeases = [await lease(second, one.id), await lease(second, (await second.session()).id), await lease(second, null)];
    const everywhere = await call(one.cookie, '/api/auth/revoke-sessions', 'POST');
    expect([everywhere.status, await everywhere.json()]).toEqual([200, { status: true }]);
    expect(await prisma.session.count({ where: { userId: second.userId } })).toBe(0);

    // Every lease is still live and renewing: none was revoked, and the node was never asked.
    expect(await Promise.all([...leases, ...secondLeases].map(stopped))).toEqual(Array(8).fill(false));
    expect(await prisma.renewalLease.count({ where: { leaseCid: { in: [...leases, ...secondLeases] }, revokedAt: null, neverAdmittedAt: null } })).toBe(8);
    expect(nodes.ok.revocations).toBe(revocationsBefore);

    // Signed in again, the owner still sees every lease and stops them in Settings.
    const back = await owner.session();
    const listed = await (await call(back.cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: Array<{ leaseCid: string }> };
    expect(listed.leases.map((row) => row.leaseCid).sort()).toEqual([...leases].sort());
    for (const leaseCid of leases) expect((await call(back.cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {})).status).toBe(200);
    expect(await Promise.all(leases.map(stopped))).toEqual(Array(5).fill(true));
  });

  test('an app signing its session out stops only that session\'s sign-in lease; ending sessions from elsewhere stops none', async () => {
    const owner = await account();
    const [app, other] = [await owner.session(), await owner.session()];
    const appSignIn = await lease(owner, app.id, 'ok', 3_600_000, false, false);
    // Reserved at sign-in, admission not yet confirmed: replayed, then revoked.
    const appReserved = await lease(owner, app.id, 'ok', 3_600_000, true, false);
    const appApproved = await lease(owner, app.id);
    const otherSignIn = await lease(owner, other.id, 'ok', 3_600_000, false, false);
    const unrecorded = await lease(owner, null, 'ok', 3_600_000, false, false);
    const revocationsBefore = nodes.ok.revocations;

    const signedOut = await call(app.cookie, '/api/auth/sign-out', 'POST');
    expect([signedOut.status, await signedOut.json()]).toEqual([200, { success: true }]);
    expect(await Promise.all([appSignIn, appReserved, appApproved, otherSignIn, unrecorded].map(stopped))).toEqual([true, true, false, false, false]);
    expect(nodes.ok.revocations - revocationsBefore).toBe(2);

    // Ending the other session from a third one, or every session, stops no sign-in lease.
    const third = await owner.session();
    expect((await call(third.cookie, '/api/auth/revoke-session', 'POST', { token: other.token })).status).toBe(200);
    expect((await call(third.cookie, '/api/auth/revoke-sessions', 'POST')).status).toBe(200);
    expect(await Promise.all([otherSignIn, unrecorded, appApproved].map(stopped))).toEqual([false, false, false]);
    expect(nodes.ok.revocations - revocationsBefore).toBe(2);
  });

  test('the dashboard signing out leaves an embedded app session\'s sign-in lease on; that session\'s own sign-out stops it', async () => {
    const owner = await account();
    const [dashboard, embedded] = [await owner.session(), await owner.session()];
    const embeddedSignIn = await lease(owner, embedded.id, 'ok', 3_600_000, false, false);
    const embeddedApproved = await lease(owner, embedded.id);
    const revocationsBefore = nodes.ok.revocations;

    // The dashboard signs out with the browser's cookie session.
    const dashboardOut = await call(dashboard.cookie, '/api/auth/sign-out', 'POST');
    expect([dashboardOut.status, await dashboardOut.json()]).toEqual([200, { success: true }]);
    expect(await Promise.all([embeddedSignIn, embeddedApproved].map(stopped))).toEqual([false, false]);
    expect(nodes.ok.revocations).toBe(revocationsBefore);

    // The app's embedded frame signs its own session out with its bearer token, no cookie.
    const embeddedOut = await app.fetch(new Request('https://api.openkey.test/api/auth/sign-out', {
      method: 'POST', headers: { authorization: `Bearer ${embedded.cookie.slice(embedded.cookie.indexOf('=') + 1)}`, origin: ORIGIN },
    }));
    expect([embeddedOut.status, await embeddedOut.json()]).toEqual([200, { success: true }]);
    expect(await prisma.session.count({ where: { id: embedded.id } })).toBe(0);
    expect(await Promise.all([embeddedSignIn, embeddedApproved].map(stopped))).toEqual([true, false]);
    expect(nodes.ok.revocations - revocationsBefore).toBe(1);
  });

  test('an app\'s sign-out answers as before when its sign-in lease can\'t be stopped; the lease stays listed', async () => {
    const owner = await account();
    const app = await owner.session();
    const appSignIn = await lease(owner, app.id, 'down', 3_600_000, false, false);
    const signedOut = await call(app.cookie, '/api/auth/sign-out', 'POST');
    expect([signedOut.status, await signedOut.json()]).toEqual([200, { success: true }]);
    expect(await prisma.session.count({ where: { id: app.id } })).toBe(0);
    expect(await stopped(appSignIn)).toBe(false);
    const back = await owner.session();
    const listed = await (await call(back.cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: Array<{ leaseCid: string }> };
    expect(listed.leases.map((row) => row.leaseCid)).toEqual([appSignIn]);
  });

  test('deletion stops every lease first; until every one is confirmed nothing is deleted', async () => {
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const owner = await account();
    const here = await owner.session();
    const confirmed = await lease(owner, here.id);
    const pending = await lease(owner, null, 'down');
    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');

    const refused = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
    expect(refused.status).toBe(409);
    expect(await refused.json()).toMatchObject({ code: 'renewal_leases_not_stopped', nodeUnavailable: 1, walletRequired: 0 });
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(1);
    expect(await prisma.ethereumKey.count({ where: { userId: owner.userId } })).toBe(1);
    expect([await stopped(confirmed), await stopped(pending)]).toEqual([true, false]);

    nodes.down.up = true;
    const revocationsBefore = nodes.ok.revocations;
    try {
      const deleted = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
      expect(deleted.status).toBe(200);
    } finally {
      nodes.down.up = false;
    }
    // The confirmed lease is not sent again.
    expect(nodes.ok.revocations).toBe(revocationsBefore);
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(0);
  });

  test('deletion is refused while a wallet-signed lease renews', async () => {
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const owner = await account('EXTERNAL');
    const here = await owner.session();
    await lease(owner, null);
    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');
    const refused = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
    expect(refused.status).toBe(409);
    expect(await refused.json()).toMatchObject({ code: 'renewal_leases_not_stopped', walletRequired: 1 });
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(1);
  });

  test('a lease whose admission was never confirmed is admitted again and revoked straight after; one admitted is only revoked', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const reserved = await lease(owner, null, 'ok', 3_600_000, true);
    const admitted = await lease(owner, null);
    nodes.ok.calls.length = 0;
    expect((await call(cookie, `/api/account/renewal-leases/${reserved}/stop`, 'POST', {})).status).toBe(200);
    expect(nodes.ok.calls).toEqual(['/delegate', '/revoke']);
    const row = await prisma.renewalLease.findUniqueOrThrow({ where: { leaseCid: reserved } });
    expect(row.revokedAt).not.toBeNull();
    // The signed lease is kept only until its lease is settled.
    expect(row.leaseAuthorization).toBeNull();
    nodes.ok.calls.length = 0;
    expect((await call(cookie, `/api/account/renewal-leases/${admitted}/stop`, 'POST', {})).status).toBe(200);
    expect(nodes.ok.calls).toEqual(['/revoke']);
  });

  test('a lease the node refuses to admit and has nothing to revoke is settled as never admitted, and never reserved again', async () => {
    const { reserveRenewalLease } = await import('../services/renewal-lease-revocation');
    const owner = await account();
    const { cookie } = await owner.session();
    const leaseCid = await lease(owner, null, 'gone', 3_600_000, true);
    expect((await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {})).status).toBe(200);
    const row = await prisma.renewalLease.findUniqueOrThrow({ where: { leaseCid } });
    expect([row.neverAdmittedAt !== null, row.revokedAt, row.leaseAuthorization]).toEqual([true, null, null]);
    expect((await (await call(cookie, '/api/account/renewal-leases', 'GET')).json() as { leases: unknown[] }).leases).toEqual([]);
    // A stalled approval of that same lease finds it settled: it is not admitted.
    const stage = {
      leaseCid, leaseAuthorization: 'signed-lease', delegation: { siwe: 'grant' }, chainId: 1, ownerAddress: owner.wallet.address,
      originalCid: row.originalCid, nodeIdentity: { nodeDid: 'did:key:node', renewerDid: 'did:key:renewer' }, approvedLeaseLifetimeSeconds: 3600,
      approvedAt: new Date().toISOString(), leaseExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    };
    await expect(reserveRenewalLease(prisma, { approvalRequestId: row.approvalRequestId!, userId: owner.userId, sessionId: null, nodeOrigin: row.nodeOrigin, stage: stage as never }))
      .rejects.toMatchObject({ code: 'renewal_stopped' });
  });

  test('a stored signed lease that no longer decrypts is not replayed but still revoked; never called never admitted; blocks deletion', async () => {
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const owner = await account();
    const here = await owner.session();
    const leaseCid = await lease(owner, here.id, 'gone', 3_600_000, true);
    // As if the at-rest secret had been rotated since it was stored.
    await prisma.renewalLease.update({ where: { leaseCid }, data: { leaseAuthorization: 'sealed-with-an-old-secret' } });
    nodes.gone.calls.length = 0;
    expect((await call(here.cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {})).status).toBe(503);
    // Nothing to replay, so the node's "not present" can't show it was never admitted.
    expect(nodes.gone.calls).toEqual(['/revoke']);
    const row = await prisma.renewalLease.findUniqueOrThrow({ where: { leaseCid } });
    expect([row.revokedAt, row.neverAdmittedAt, row.leaseAuthorization]).toEqual([null, null, 'sealed-with-an-old-secret']);
    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');
    const refused = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
    expect(refused.status).toBe(409);
    expect(await refused.json()).toMatchObject({ code: 'renewal_leases_not_stopped', nodeUnavailable: 1 });
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(1);
  });

  test('deletion during an approval whose lease is admitted but not yet saved: the reservation blocks it until the lease is settled', async () => {
    // The approval reserves its lease before asking the node to admit it; the node admitted it and the approval
    // has not saved yet (or crashed). Deletion must find that lease, not only saved ones.
    const { reserveRenewalLease } = await import('../services/renewal-lease-revocation');
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const owner = await account();
    const here = await owner.session();
    const leaseCid = `bafkr4iinflight${'a'.repeat(45)}`;
    const approvalRequestId = randomBytes(16).toString('hex');
    const stage = {
      leaseCid, leaseAuthorization: 'signed-lease', delegation: { siwe: 'the approved grant' }, chainId: 1, ownerAddress: owner.wallet.address,
      originalCid: `bafkr4ioriginal${'a'.repeat(44)}`, nodeIdentity: { nodeDid: 'did:key:node', renewerDid: 'did:key:renewer' },
      approvedLeaseLifetimeSeconds: 3600, approvedAt: new Date().toISOString(), leaseExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    };
    await reserveRenewalLease(prisma, { approvalRequestId, userId: owner.userId, sessionId: here.id, nodeOrigin: nodes.down.origin, stage: stage as never });

    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');
    const refused = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
    expect(refused.status).toBe(409);
    expect(await refused.json()).toMatchObject({ code: 'renewal_leases_not_stopped', nodeUnavailable: 1 });
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(1);
    expect(await prisma.ethereumKey.count({ where: { userId: owner.userId } })).toBe(1);

    nodes.down.up = true;
    nodes.down.calls.length = 0;
    try {
      expect((await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' })).status).toBe(200);
    } finally {
      nodes.down.up = false;
    }
    // Admitted again and revoked straight after, before the keys and the user went.
    expect(nodes.down.calls).toEqual(['/delegate', '/revoke']);
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(0);
  });

  test('after the owner signed out, account deletion still stops every lease, sign-in leases included, before anything goes', async () => {
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const owner = await account();
    const signedOut = await owner.session();
    const leases = [
      await lease(owner, signedOut.id),
      // A sign-in lease: no approval request produced it.
      await lease(owner, null, 'ok', 3_600_000, false, false),
      // Reserved at sign-in, admission never confirmed.
      await lease(owner, null, 'ok', 3_600_000, true, false),
    ];
    expect((await call(signedOut.cookie, '/api/auth/sign-out', 'POST')).status).toBe(200);
    expect(await Promise.all(leases.map(stopped))).toEqual([false, false, false]);

    const here = await owner.session();
    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');
    const revocationsBefore = nodes.ok.revocations;
    const deleted = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
    expect(deleted.status).toBe(200);
    expect(nodes.ok.revocations - revocationsBefore).toBe(3);
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(0);
  });

  test('a bare 403 from something in front of the node never settles a lease as never admitted', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const leaseCid = await lease(owner, null, 'cdn', 3_600_000, true);
    nodes.cdn.calls.length = 0;
    expect((await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {})).status).toBe(503);
    expect(nodes.cdn.calls).toEqual(['/delegate', '/revoke']);
    const row = await prisma.renewalLease.findUniqueOrThrow({ where: { leaseCid } });
    expect([row.revokedAt, row.neverAdmittedAt, row.leaseAuthorization !== null]).toEqual([null, null, true]);
  });

  test('a confirmed lease is never settled as never admitted, whatever the node says', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const leaseCid = await lease(owner, null, 'gone');
    expect((await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {})).status).toBe(503);
    const row = await prisma.renewalLease.findUniqueOrThrow({ where: { leaseCid } });
    expect([row.admittedAt !== null, row.neverAdmittedAt, row.revokedAt]).toEqual([true, null, null]);
  });

  test('a lease reserved after deletion\'s revoke pass is caught under the user lock: nothing deleted, step-up kept, the retry settles it', async () => {
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const owner = await account();
    const here = await owner.session();
    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');
    let late: string | undefined;
    afterRevokePass = async () => { late = await lease(owner, null, 'ok', 3_600_000, true); };
    let refused: Response;
    try {
      refused = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
    } finally {
      afterRevokePass = undefined;
    }
    expect(late).toBeDefined();
    expect(refused.status).toBe(409);
    expect(await refused.json()).toMatchObject({ code: 'renewal_leases_not_stopped' });
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(1);
    // The step-up was not spent: the same marker deletes on retry, after settling the late lease.
    nodes.ok.calls.length = 0;
    expect((await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' })).status).toBe(200);
    expect(nodes.ok.calls).toEqual(['/delegate', '/revoke']);
    expect(await prisma.user.count({ where: { id: owner.userId } })).toBe(0);
  });

  /**
   * A real leased approval (managed key) whose node admission is held open while account deletion runs: the lease is
   * reserved before the node is asked, and the approval request never holds the signed lease. After Bobbie's
   * TC-2946 review schedule.
   */
  async function deletionDuringAdmission(nodeName: 'ok' | 'down') {
    const { generateKeyPairSync } = await import('node:crypto');
    const { prepareSession, completeSessionSetup } = await import('@tinycloud/node-sdk-wasm');
    const { strictSessionDid } = await import('../services/device-authorization');
    const route = await import('../routes/approval-requests');
    const { writeStepUpMarker } = await import('../services/email-otp-step-up');
    const node = nodes[nodeName];
    const owner = await account();
    const here = await owner.session();
    await writeStepUpMarker(prisma, 'delete_account', here.id, 'email');
    const target = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
    const resultKey = await crypto.subtle.exportKey('jwk', (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])).publicKey);
    const space = `tinycloud:pkh:eip155:1:${owner.wallet.address}:default`;
    const nodeIdentity = { nodeDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', renewerDid: 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp', renewerPublicKey: 'O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik', renewerEpoch: 0 };
    const prepared = prepareSession({
      abilities: {}, rawAbilities: { [`${space}/kv/proof`]: ['tinycloud.kv/get'] }, address: owner.wallet.address, chainId: 1,
      domain: 'cli.tinycloud.xyz', spaceId: space, jwk: target, delegateUri: strictSessionDid(target),
      nonce: 'race1234567890', issuedAt: new Date(Date.now() - 1000).toISOString(), expirationTime: new Date(Date.now() + 600000).toISOString(),
    });
    const signature = await owner.wallet.signMessage({ message: prepared.siwe });
    const original = completeSessionSetup({ ...prepared, signature });
    const delegation = { ...original, signature, ownerDid: `did:pkh:eip155:1:${owner.wallet.address}`, verificationMethod: strictSessionDid(target), jwk: target, siwe: prepared.siwe, spaceId: space, hostActivated: true };
    const request = { issuer: strictSessionDid(target), targetDid: strictSessionDid(target), targetPublicJwk: target, nodeOrigin: node.origin,
      permissions: [{ service: 'tinycloud.kv', space, path: 'proof', actions: ['tinycloud.kv/get'] }],
      grantLifetimeSeconds: 600, renewal: { version: 1, leaseLifetimeSeconds: 3600 },
      resultEncryptionPublicJwk: { kty: 'EC', crv: 'P-256', x: resultKey.x!, y: resultKey.y! } };
    const id = randomBytes(16).toString('hex');
    await prisma.approvalRequest.create({ data: { id, bodyCid: 'body', issuer: request.issuer, request, expiresAt: new Date(Date.now() + 600000) } });
    const body = { approvalRequestId: id, jwk: target, host: node.origin, permissions: request.permissions };
    await route.admitApprovalDelegation(body);
    const oldFetch = globalThis.fetch;
    const oldFlag = process.env.OPENKEY_RENEWAL_LEASES;
    process.env.OPENKEY_RENEWAL_LEASES = 'enabled';
    const { promise: gate, resolve: release } = Promise.withResolvers<void>();
    const { promise: admittedPromise, resolve: admitted } = Promise.withResolvers<void>();
    let signedLease = '';
    const order: string[] = [];
    // Only the approval's own calls go through this stand-in; settling uses the fetch captured when its module loaded.
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input instanceof Request ? input.url : input));
      if (url.origin !== node.origin) throw new Error('unexpected test transport');
      if (url.pathname === '/info') return Response.json({ nodeId: nodeIdentity.nodeDid });
      if (url.pathname === '/.well-known/tinycloud/node-keys') return Response.json(nodeIdentity);
      if (url.pathname === '/delegate') {
        signedLease = new Headers(init?.headers).get('authorization') ?? '';
        order.push('approval /delegate (answer held)');
        admitted();
        await gate;
        return Response.json({});
      }
      throw new Error('unexpected test path');
    }) as typeof fetch;
    node.calls.length = 0;
    node.onCall = async (path) => { order.push(`settle ${path}`); };
    let pending: Promise<unknown> | undefined;
    let reservedDuringAdmission = false;
    let savedStep = '';
    let deletion: Response | undefined;
    let approvalOutcome: unknown;
    try {
      pending = route.saveApprovalDelegation(body, owner.userId, delegation, {
        renewal: { choice: 'leased', leaseLifetimeSeconds: 3600 }, host: node.origin, sessionId: here.id,
        signOwner: (message) => owner.wallet.signMessage({ message }),
      }).then(() => 'approved', (error) => ({ error: error.code ?? error.message }));
      expect(await Promise.race([admittedPromise.then(() => 'admitted'), pending])).toBe('admitted');
      reservedDuringAdmission = (await prisma.renewalLease.count({ where: { userId: owner.userId, admittedAt: null } })) === 1;
      savedStep = JSON.stringify((await prisma.approvalRequest.findUniqueOrThrow({ where: { id } })).renewal);
      deletion = await call(here.cookie, '/api/account/delete', 'POST', { confirmation: 'DELETE MY ACCOUNT' });
    } finally {
      release();
      if (pending) approvalOutcome = await pending;
      globalThis.fetch = oldFetch;
      node.onCall = undefined;
      if (oldFlag === undefined) delete process.env.OPENKEY_RENEWAL_LEASES;
      else process.env.OPENKEY_RENEWAL_LEASES = oldFlag;
    }
    return {
      reservedDuringAdmission, deletion: deletion!, order, approvalOutcome,
      signedLease: signedLease.replace(/^Bearer\s+/i, ''), savedStep,
      savedStepAfter: JSON.stringify((await prisma.approvalRequest.findUnique({ where: { id } }))?.renewal ?? null),
      users: await prisma.user.count({ where: { id: owner.userId } }),
      keys: await prisma.ethereumKey.count({ where: { userId: owner.userId } }),
    };
  }

  test('deletion during a held admission: the lease was reserved first, so deletion settles it at the node before any key goes', async () => {
    const result = await deletionDuringAdmission('ok');
    expect(result.reservedDuringAdmission).toBe(true);
    expect(result.deletion.status).toBe(200);
    expect(result.order).toEqual(['approval /delegate (answer held)', 'settle /delegate', 'settle /revoke']);
    expect([result.users, result.keys]).toEqual([0, 0]);
    expect(result.approvalOutcome).not.toBe('approved');
  }, 30_000);

  test('deletion during a held admission is refused when the node can\'t settle it; nothing is deleted', async () => {
    const result = await deletionDuringAdmission('down');
    expect(result.reservedDuringAdmission).toBe(true);
    expect(result.deletion.status).toBe(409);
    expect(await result.deletion.json()).toMatchObject({ code: 'renewal_leases_not_stopped', nodeUnavailable: 1 });
    expect([result.users, result.keys]).toEqual([1, 1]);
  }, 30_000);

  test('the approval request never holds the signed lease: only its reservation does, encrypted', async () => {
    const result = await deletionDuringAdmission('ok');
    expect(result.signedLease.length).toBeGreaterThan(20);
    expect(result.savedStep).toContain('leaseCid');
    expect(result.savedStep).not.toContain('leaseAuthorization');
    expect(result.savedStep).not.toContain(result.signedLease);
    expect(result.savedStepAfter).not.toContain(result.signedLease);
  }, 30_000);

  test.skipIf(backend !== 'postgres')('an approval confirming a lease while it is being settled is never overwritten as never admitted', async () => {
    const { createPrismaApprovalRequestStore } = await import('../services/approval-request-store');
    const owner = await account();
    const { cookie } = await owner.session();
    const leaseCid = await lease(owner, null, 'gone', 3_600_000, true);
    const reserved = await prisma.renewalLease.findUniqueOrThrow({ where: { leaseCid } });
    const store = createPrismaApprovalRequestStore(prisma);
    let confirmed: boolean | undefined;
    nodes.gone.onCall = async (path) => {
      if (path !== '/delegate' || confirmed !== undefined) return;
      // The approval's own admission succeeded; its save commits while the settle is between its read and its write.
      const now = new Date();
      const marker = await store.admit(reserved.approvalRequestId!, now);
      confirmed = await store.approve(reserved.approvalRequestId!, {
        resultRef: randomBytes(8).toString('hex'), approvedByUserId: owner.userId, ownerDid: reserved.ownerDid, encryptedResult: '{}',
        delegationExpiresAt: new Date(now.getTime() + 3_600_000), resultExpiresAt: new Date(now.getTime() + 600_000),
        lease: { leaseCid, userId: owner.userId, sessionId: null, approvalRequestId: reserved.approvalRequestId, ownerDid: reserved.ownerDid, originalCid: reserved.originalCid, nodeOrigin: reserved.nodeOrigin },
      } as never, now, marker!);
    };
    try {
      await call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {});
    } finally {
      nodes.gone.onCall = undefined;
    }
    const after = await prisma.renewalLease.findUniqueOrThrow({ where: { leaseCid } });
    expect(confirmed).toBe(true);
    expect([after.admittedAt !== null, after.neverAdmittedAt]).toEqual([true, null]);
  });

  test.skipIf(backend !== 'postgres')('two simultaneous stops of one unconfirmed lease settle it once, and both say it stopped', async () => {
    const owner = await account();
    const { cookie } = await owner.session();
    const leaseCid = await lease(owner, null, 'slow', 3_600_000, true);
    nodes.slow.calls.length = 0;
    nodes.slow.delayMs = 500;
    try {
      const statuses = (await Promise.all([1, 2].map(() => call(cookie, `/api/account/renewal-leases/${leaseCid}/stop`, 'POST', {})))).map((r) => r.status);
      expect(nodes.slow.calls).toEqual(['/delegate', '/revoke']);
      expect(statuses).toEqual([200, 200]);
    } finally {
      nodes.slow.delayMs = 0;
    }
  });
}
