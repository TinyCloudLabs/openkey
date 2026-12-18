import { afterAll, beforeAll, expect, test } from 'bun:test';
import type { Server } from 'bun';
import { randomBytes, randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { Hono } from 'hono';
import { serializeSignedCookie } from 'better-call';
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT, type JWK, type GenerateKeyPairResult } from 'jose';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { createTeeClient } from '@openkey/tee';
import type { SessionContext } from '../src/middleware/session';
import { addPasskey, assertionFor, type PasskeyFixture } from '../src/__tests__/org-keys-fixtures';
import { createOrgRegistrationHandler, type OrgRegistrationActor, type OrgRegistrationProof, type OrgRegistrationResponse } from '../src/services/org-registration';
import { OrgKeyRefusal } from '../src/services/org-keys';

const root = resolve(import.meta.dir, '../../..');
const configured = process.env.DATABASE_URL;
if (!configured || !['127.0.0.1', 'localhost'].includes(new URL(configured).hostname) || new URL(configured).pathname !== '/s1b_fixture') {
  throw new Error('This integration test requires its owned loopback s1b_fixture PostgreSQL service');
}
const originalSchema = process.env.OPENKEY_DATABASE_SCHEMA;
const databaseName = `s1b_registration_${randomUUID().replaceAll('-', '')}`;
const target = new URL(configured);
target.pathname = `/${databaseName}`;
target.search = '';
const owner = `owner-${randomUUID()}`;
const origin = 'https://openkey.so';
const rpID = 'openkey.so';
const lockId = 1281518;
let admin: PrismaClient;
let control: PrismaClient;
let database: PrismaClient;
let server: Server<undefined>;
let cookie: string;
let body: { registrationId: string; orgId: string; nonce: string; handle: string; orgName: string };
let credential: PasskeyFixture;
let jwks: { keys: JWK[] };
let oc: GenerateKeyPairResult;
let blockedGraphObserved = false;
interface HttpOutcome { status: number; body: OrgRegistrationResponse['body'] | { code: string } }

beforeAll(async () => {
  admin = createPrismaClient({ connectionString: configured });
  await admin.$executeRawUnsafe(`CREATE DATABASE "${databaseName}"`);
  control = createPrismaClient({ connectionString: target.toString() });
  process.env.DATABASE_URL = target.toString();
  delete process.env.OPENKEY_DATABASE_SCHEMA;
  const migration = Bun.spawn([process.execPath, '--no-env-file', 'run', 'db:migrate:apply'], {
    cwd: root, env: process.env, stdout: 'pipe', stderr: 'pipe',
  });
  const [out, err, code] = await Promise.all([new Response(migration.stdout).text(), new Response(migration.stderr).text(), migration.exited]);
  expect(code, out + err).toBe(0);
  // A freshly migrated isolated database must exist before the actual auth module captures DATABASE_URL.
  const { auth, prisma } = await import('../src/auth');
  const { requireSession } = await import('../src/middleware/session');
  database = prisma;
  const token = randomBytes(32).toString('base64url');
  const sessionId = randomUUID();
  await database.user.create({ data: { id: owner, email: `${owner}@example.test`, emailVerified: true } });
  await database.session.create({ data: { id: sessionId, userId: owner, token, expiresAt: new Date(Date.now() + 3_600_000) } });
  const state = { passkeys: [] as Record<string, unknown>[] };
  credential = addPasskey(state, owner);
  await database.passkey.create({ data: { id: `${owner}-passkey`, userId: owner, credentialID: credential.credentialID, publicKey: state.passkeys[0]!.publicKey as string, counter: 0, deviceType: 'singleDevice', backedUp: false } });
  const context = await auth.$context;
  cookie = (await serializeSignedCookie(context.authCookies.sessionToken.name, token, context.secret)).split(';')[0]!;
  jwks = await auth.api.getJwks();
  oc = await generateKeyPair('EdDSA', { extractable: true });
  const issuer = 'did:web:issuer.credentials.org';
  const kid = `${issuer}#controller`;
  const document = { id: issuer, assertionMethod: [kid], verificationMethod: [{ id: kid, controller: issuer, publicKeyJwk: await exportJWK(oc.publicKey) }] };
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: issuer, aud: 'https://api.openkey.so', registrationId: randomUUID(), orgId: `o${'c'.repeat(26)}`, nonce: randomBytes(32).toString('base64url'), handle: 'pg-registration', displayName: 'PostgreSQL registration', purpose: 'org-registration/v1', iat: now, exp: now + 600 };
  const intentJws = await new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA', kid, typ: 'org-registration-intent+jwt' }).sign(oc.privateKey);
  await database.orgRegistrationIntentRecord.create({
    data: { registrationId: claims.registrationId, userId: owner, orgId: claims.orgId, nonce: claims.nonce, handle: claims.handle, displayName: claims.displayName, intentJws, expiresAt: new Date(claims.exp * 1000) },
  });
  body = { registrationId: claims.registrationId, orgId: claims.orgId, nonce: claims.nonce, handle: claims.handle, orgName: claims.displayName };
  const jwtApi = auth.api as typeof auth.api & {
    signJWT(input: { body: { payload: OrgRegistrationProof } }): Promise<{ token: string }>;
  };
  const handle = createOrgRegistrationHandler(database, createTeeClient(), {
    fetch: async () => new Response(JSON.stringify(document)),
    signProof: async payload => (await jwtApi.signJWT({ body: { payload } })).token,
  });
  const app = new Hono<SessionContext>();
  app.use('*', requireSession);
  app.post('/', async c => {
    try {
      const actor: OrgRegistrationActor = { userId: c.get('user').id, sessionId: c.get('session').id, origin: c.req.header('origin'), rpID, expectedOrigin: origin };
      const result = await handle(await c.req.text(), actor);
      // This private harness tests the internal producer before the separate server-to-OC completion stage.
      return c.json(result.body, result.status);
    } catch (error) {
      if (error instanceof OrgKeyRefusal) return c.json({ code: error.code }, error.status);
      throw error;
    }
  });
  server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: app.fetch });
  await database.$executeRawUnsafe(`CREATE FUNCTION s1b_counter_barrier() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(${lockId}); RETURN NEW; END $$`);
  await database.$executeRawUnsafe('CREATE TRIGGER s1b_counter_barrier BEFORE UPDATE OF counter ON passkey FOR EACH ROW EXECUTE FUNCTION s1b_counter_barrier()');
}, 30_000);

afterAll(async () => {
  await server?.stop(true);
  await database?.$disconnect();
  await control?.$disconnect();
  if (admin) {
    await admin.$executeRawUnsafe(`DROP DATABASE IF EXISTS "${databaseName}"`);
    await admin.$disconnect();
  }
  process.env.DATABASE_URL = configured;
  if (originalSchema === undefined) delete process.env.OPENKEY_DATABASE_SCHEMA;
  else process.env.OPENKEY_DATABASE_SCHEMA = originalSchema;
});

async function post(input: unknown): Promise<HttpOutcome> {
  const response = await fetch(`http://127.0.0.1:${server.port}/`, { method: 'POST', headers: { cookie, origin, 'content-type': 'application/json' }, body: JSON.stringify(input) });
  return { status: response.status, body: await response.json() };
}

test('a committed concurrent registration wins after counter rollback without a duplicate controller', async () => {
  const first = await post(body);
  const second = await post(body);
  expect([first.status, second.status]).toEqual([200, 200]);
  if (!('registrationChallenge' in first.body) || !('registrationChallenge' in second.body)) throw new Error('Producer did not issue both consent challenges');
  let approvals: Promise<HttpOutcome>[] = [];
  await control.$transaction(async tx => {
    await tx.$executeRawUnsafe(`SELECT pg_advisory_xact_lock(${lockId})`);
    const [{ pid }] = await tx.$queryRawUnsafe<Array<{ pid: number }>>('SELECT pg_backend_pid() AS pid');
    approvals = [
      post({ ...body, challengeNonce: first.body.registrationChallenge.challengeNonce, assertion: assertionFor(credential, first.body.registrationChallenge.challenge, { origin, rpID, counter: 1 }) }),
      post({ ...body, challengeNonce: second.body.registrationChallenge.challengeNonce, assertion: assertionFor(credential, second.body.registrationChallenge.challenge, { origin, rpID, counter: 2 }) }),
    ];
    const deadline = Date.now() + 3_000;
    while (Date.now() < deadline) {
      const graph = await tx.$queryRawUnsafe<Array<{ pid: number; blockers: number[] }>>('SELECT DISTINCT pid, pg_blocking_pids(pid) AS blockers FROM pg_locks WHERE pid IS NOT NULL AND database = (SELECT oid FROM pg_database WHERE datname = current_database())');
      const firstBlocked = graph.find(row => row.blockers.includes(pid!));
      if (firstBlocked && graph.some(row => row.pid !== firstBlocked.pid && row.blockers.includes(firstBlocked.pid))) { blockedGraphObserved = true; break; }
      await new Promise<void>(resolve => setImmediate(resolve));
    }
  }); // Releasing this transaction's advisory lock permits the first producer to commit.
  const responses = await Promise.all(approvals);
  process.stdout.write(JSON.stringify({ synthetic: true, blockedGraphObserved, statuses: responses.map(response => response.status) }) + '\n');
  expect(blockedGraphObserved).toBe(true);
  expect(responses.map(response => response.status).sort()).toEqual([200, 201]);
  const [one, two] = responses;
  if (!one || !two || !('key' in one.body) || !('key' in two.body)) throw new Error('Producer did not return the committed key');
  expect(one.body.key).toEqual(two.body.key);
  expect(one.body.registrationProof === two.body.registrationProof).toBe(true);
  const verified = await jwtVerify(one.body.registrationProof, createLocalJWKSet(jwks), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' });
  expect(verified.payload).toMatchObject({ sub: owner, registrationId: body.registrationId, controllerDid: one.body.key.controllerDid });
  expect(await database.ethereumKey.count({ where: { custody: 'ORG' } })).toBe(1);
  expect(await database.keyGrant.count({ where: { role: 'OWNER', granteeUserId: owner } })).toBe(1);
  expect(await database.orgKeyRegistration.count()).toBe(1);
  console.log('Observed both PostgreSQL lock waiters; exactly one committed registration and immutable winner proof.');
}, 15_000);

test('one owner can approve beyond pool capacity without stalling unrelated same-pool work', async () => {
  const state = { passkeys: [] as Record<string, unknown>[] };
  const burstCredential = addPasskey(state, owner);
  await database.passkey.create({ data: {
    id: `${owner}-burst-passkey`, userId: owner, credentialID: burstCredential.credentialID,
    publicKey: state.passkeys[0]!.publicKey as string, counter: 0, deviceType: 'singleDevice', backedUp: false,
  } });
  const approvalsCount = 12; // More than the real auth PrismaPg pool's ten connections.
  const requests: unknown[] = [];
  const registrationIds: string[] = [];
  for (let index = 0; index < approvalsCount; index++) {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: 'did:web:issuer.credentials.org', aud: 'https://api.openkey.so', registrationId: randomUUID(),
      orgId: `o${'d'.repeat(25)}${'abcdefghijkl'[index]}`, nonce: randomBytes(32).toString('base64url'),
      handle: `pg-burst-${index}`, displayName: `PostgreSQL burst ${index}`, purpose: 'org-registration/v1', iat: now, exp: now + 600,
    };
    const intentJws = await new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA', kid: 'did:web:issuer.credentials.org#controller', typ: 'org-registration-intent+jwt' }).sign(oc.privateKey);
    await database.orgRegistrationIntentRecord.create({
      data: { registrationId: claims.registrationId, userId: owner, orgId: claims.orgId, nonce: claims.nonce, handle: claims.handle, displayName: claims.displayName, intentJws, expiresAt: new Date(claims.exp * 1000) },
    });
    const input = { registrationId: claims.registrationId, orgId: claims.orgId, nonce: claims.nonce, handle: claims.handle, orgName: claims.displayName };
    const response = await post(input);
    expect(response.status).toBe(200);
    if (!('registrationChallenge' in response.body)) throw new Error('Producer did not issue burst consent');
    registrationIds.push(claims.registrationId);
    requests.push({ ...input, challengeNonce: response.body.registrationChallenge.challengeNonce,
      assertion: assertionFor(burstCredential, response.body.registrationChallenge.challenge, { origin, rpID, counter: 0 }) });
  }
  const burstLockId = lockId + 1;
  await control.$executeRawUnsafe(`CREATE FUNCTION s1b_key_insert_barrier() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(${burstLockId}); RETURN NEW; END $$`);
  await control.$executeRawUnsafe('CREATE TRIGGER s1b_key_insert_barrier BEFORE INSERT ON ethereum_keys FOR EACH ROW EXECUTE FUNCTION s1b_key_insert_barrier()');
  let responses: Promise<Array<{ status: number; text: string }>> = Promise.resolve([]);
  let unrelated: Promise<{ value: number; elapsedMs: number }> = Promise.resolve({ value: 0, elapsedMs: Infinity });
  let saturatedGraphObserved = false;
  let blockedTransactions = 0;
  try {
    await control.$transaction(async tx => {
      await tx.$executeRawUnsafe(`SELECT pg_advisory_xact_lock(${burstLockId})`);
      const [{ pid }] = await tx.$queryRawUnsafe<Array<{ pid: number }>>('SELECT pg_backend_pid() AS pid');
      responses = Promise.all(requests.map(async input => {
        const response = await fetch(`http://127.0.0.1:${server.port}/`, { method: 'POST', headers: { cookie, origin, 'content-type': 'application/json' }, body: JSON.stringify(input) });
        return { status: response.status, text: await response.text() };
      }));
      const deadline = Date.now() + 3_000;
      while (Date.now() < deadline) {
        const waiters = await tx.$queryRawUnsafe<Array<{ count: bigint }>>('SELECT count(DISTINCT pid) AS count FROM pg_locks WHERE pid IS NOT NULL AND $1::int = ANY(pg_blocking_pids(pid))', pid!);
        blockedTransactions = Math.max(blockedTransactions, Number(waiters[0]!.count));
        if (blockedTransactions === 10) { saturatedGraphObserved = true; break; }
        await new Promise<void>(resolve => setImmediate(resolve));
      }
      const started = performance.now();
      unrelated = database.$queryRawUnsafe<Array<{ value: number }>>('SELECT 42::int AS value')
        .then(rows => ({ value: rows[0]!.value, elapsedMs: performance.now() - started }));
    }); // Release only after the ten real transaction connections are observed waiting.
    const [outcomes, query] = await Promise.all([responses, unrelated]);
    process.stdout.write(JSON.stringify({ synthetic: true, saturatedGraphObserved, blockedTransactions, statuses: outcomes.map(response => response.status), unrelatedQueryMs: query.elapsedMs }) + '\n');
    expect(outcomes.map(response => response.status)).toEqual(Array(approvalsCount).fill(201));
    expect(saturatedGraphObserved).toBe(true);
    expect(query.value).toBe(42);
    expect(query.elapsedMs).toBeLessThan(1_000);
    const bindings = await database.orgKeyRegistration.findMany({ where: { registrationId: { in: registrationIds } } });
    expect(bindings.map(binding => binding.registrationId).sort()).toEqual([...registrationIds].sort());
    expect(new Set(bindings.map(binding => binding.controllerDid)).size).toBe(approvalsCount);
    for (const outcome of outcomes) {
      const result = JSON.parse(outcome.text) as Extract<OrgRegistrationResponse['body'], { key: unknown }>;
      const binding = bindings.find(binding => binding.keyId === result.key.keyId);
      expect(binding?.proof === result.registrationProof).toBe(true);
      const verified = await jwtVerify(result.registrationProof, createLocalJWKSet(jwks), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' });
      expect(verified.payload).toMatchObject({ sub: owner, registrationId: binding!.registrationId, keyId: binding!.keyId, controllerDid: binding!.controllerDid });
    }
    expect(await database.ethereumKey.count({ where: { id: { in: bindings.map(binding => binding.keyId) }, custody: 'ORG' } })).toBe(approvalsCount);
    expect(await database.keyGrant.count({ where: { id: { in: bindings.map(binding => binding.grantId) }, role: 'OWNER', granteeUserId: owner } })).toBe(approvalsCount);
  } finally {
    await Promise.allSettled([responses, unrelated]);
    await control.$executeRawUnsafe('DROP TRIGGER s1b_key_insert_barrier ON ethereum_keys');
    await control.$executeRawUnsafe('DROP FUNCTION s1b_key_insert_barrier()');
  }
}, 20_000);

test('a second user cannot complete an uncompleted registration intent owned by another user', async () => {
  const victimAuth = await import('../src/auth');
  const other = `other-${randomUUID()}`;
  const otherSession = randomUUID();
  const otherToken = randomBytes(32).toString('base64url');
  await database.user.create({ data: { id: other, email: `${other}@example.test`, emailVerified: true } });
  await database.session.create({ data: { id: otherSession, userId: other, token: otherToken, expiresAt: new Date(Date.now() + 3_600_000) } });
  const ctx = await victimAuth.auth.$context;
  const otherCookie = (await serializeSignedCookie(ctx.authCookies.sessionToken.name, otherToken, ctx.secret)).split(';')[0]!;

  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: 'did:web:issuer.credentials.org',
    aud: 'https://api.openkey.so',
    registrationId: randomUUID(),
    orgId: `o${'e'.repeat(26)}`,
    nonce: randomBytes(32).toString('base64url'),
    handle: 'pg-other-user-check',
    displayName: 'Owner isolation check',
    purpose: 'org-registration/v1',
    iat: now,
    exp: now + 600,
  };
  const intentJws = await new SignJWT(claims)
    .setProtectedHeader({ alg: 'EdDSA', kid: 'did:web:issuer.credentials.org#controller', typ: 'org-registration-intent+jwt' })
    .sign(oc.privateKey);
  await database.orgRegistrationIntentRecord.create({
    data: {
      registrationId: claims.registrationId,
      userId: owner,
      orgId: claims.orgId,
      nonce: claims.nonce,
      handle: claims.handle,
      displayName: claims.displayName,
      intentJws,
      expiresAt: new Date(claims.exp * 1000),
    },
  });

  const res = await fetch(`http://127.0.0.1:${server.port}/`, {
    method: 'POST',
    headers: { cookie: otherCookie, origin, 'content-type': 'application/json' },
    body: JSON.stringify({
      registrationId: claims.registrationId,
      orgId: claims.orgId,
      nonce: claims.nonce,
      handle: claims.handle,
      orgName: claims.displayName,
    }),
  });
  expect(res.status).toBe(403);
  expect((await res.json() as { code: string }).code).toBe('registration_owner_mismatch');
});
