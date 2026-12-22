import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, setSystemTime, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { jwt } from 'better-auth/plugins';
import { createMiddleware } from 'hono/factory';
import type { Hono } from 'hono';
import type { SessionContext } from '../middleware/session';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { CompactSign, createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT, type GenerateKeyPairResult, type JWTPayload } from 'jose';
import type * as OrgKeysRoutes from '../routes/org-keys';
import type * as OrgRegistrationRoutes from '../routes/org-registration';
import { bootstrapOrgIssuerKey, completeAndBootstrapOrgRegistration, completeOrgRegistration } from '../services/org-registration';
import { canonicalJcs, ORG_ISSUER_AUTHORIZATION_TYPE, ORG_KEY_ORIGIN } from '../services/org-key-signing';
import { addPasskey, assertionFor, fakeTee, type PasskeyFixture } from './org-keys-fixtures';

const root = resolve(import.meta.dir, '../../../..');
const origin = 'https://openkey.test';
const rpID = 'openkey.test';
const issuer = 'did:web:issuer.credentials.org';
const kid = `${issuer}#controller`;
const originalFlag = process.env.ORG_KEY_CUSTODY_ENABLED;
const proofAuth = betterAuth({ baseURL: 'https://api.openkey.test', secret: 'registration-local-fixture-9Z1m5H3k7P4r8T2v6B0n', database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [] }), plugins: [jwt()] });
interface IssuedIntent {
  claims: { iss: string; aud: string; registrationId: string; orgId: string; nonce: string; handle: string; displayName: string; purpose: string; iat: number; exp: number };
  intentJws: string;
  body: { registrationId: string; orgId: string; nonce: string; handle: string; orgName: string };
}
let createRouter: typeof OrgKeysRoutes.createOrgKeysRouter;
let createRegistrationRouter: typeof OrgRegistrationRoutes.createOrgRegistrationRouter;
let migrationSql: string[];
let directory: string;
let db: PrismaClient;
let passkey: PasskeyFixture;
let actor = { userId: 'registration-owner', sessionId: 'registration-session' };
let ocKeys: GenerateKeyPairResult;
let didDocument: Record<string, unknown>;
let fetchResult: () => Response;
let signProof: (claims: JWTPayload) => Promise<string>;
let witnessCreate: (url: string, init: RequestInit) => Promise<Response>;
let completion: (url: string, init: RequestInit) => Promise<Response>;
let completed: Map<string, Record<string, unknown>>;
let deliveredProofs: string[];

beforeAll(async () => {
  const names = (await readdir(join(root, 'packages/db/prisma/migrations'))).sort();
  migrationSql = await Promise.all(names.filter((name) => name !== 'migration_lock.toml').map((name) =>
    readFile(join(root, 'packages/db/prisma/migrations', name, 'migration.sql'), 'utf8')));
  // A private route instance must capture real DB exports, not another file's scoped module fixture.
  ({ createOrgKeysRouter: createRouter } = await import('../routes/org-keys?org-registration-contract' as string));
  ({ createOrgRegistrationRouter: createRegistrationRouter } = await import('../routes/org-registration?org-registration-contract' as string));
});

beforeEach(async () => {
  process.env.ORG_KEY_CUSTODY_ENABLED = 'true';
  directory = await mkdtemp(join(tmpdir(), 'openkey-registration-'));
  const engine = new PGlite(directory);
  for (const sql of migrationSql) await engine.exec(sql);
  await engine.close();
  db = createPrismaClient({ connectionString: `pglite:${directory}` });
  actor = { userId: 'registration-owner', sessionId: 'registration-session' };
  await db.user.createMany({ data: [
    { id: actor.userId, email: 'registration-owner@example.test', emailVerified: true },
    { id: 'another-owner', email: 'another-owner@example.test', emailVerified: true },
  ] });
  await db.session.createMany({ data: [
    { id: actor.sessionId, userId: actor.userId, token: 'registration-fixture-session', expiresAt: new Date(Date.now() + 3_600_000), lastPasskeyAt: new Date() },
    { id: 'another-session', userId: actor.userId, token: 'another-registration-fixture-session', expiresAt: new Date(Date.now() + 3_600_000), lastPasskeyAt: new Date() },
    { id: 'another-owner-session', userId: 'another-owner', token: 'another-owner-fixture-session', expiresAt: new Date(Date.now() + 3_600_000), lastPasskeyAt: new Date() },
  ] });
  const state = { passkeys: [] as Record<string, unknown>[] };
  passkey = addPasskey(state, actor.userId);
  const stored = state.passkeys[0]!;
  await db.passkey.create({ data: { id: 'registration-passkey', userId: actor.userId, credentialID: passkey.credentialID, publicKey: stored.publicKey as string, counter: 0, deviceType: 'singleDevice', backedUp: false } });
  ocKeys = await generateKeyPair('EdDSA', { extractable: true });
  didDocument = { id: issuer, assertionMethod: [kid], verificationMethod: [{ id: kid, controller: issuer, type: 'JsonWebKey2020', publicKeyJwk: await exportJWK(ocKeys.publicKey) }] };
  fetchResult = () => new Response(JSON.stringify(didDocument), { headers: { 'content-type': 'application/json' } });
  await proofAuth.api.getJwks();
  signProof = async (claims) => (await proofAuth.api.signJWT({ body: { payload: claims } })).token;
  completed = new Map();
  deliveredProofs = [];
  witnessCreate = async (url, init) => {
    expect(url).toBe('https://witness.credentials.org/v1/org-registration-intents');
    expect(init.method).toBe('POST');
    expect(init.redirect).toBe('manual');
    expect(init.body).toBe('{}');
    const authz = new Headers(init.headers).get('authorization') ?? '';
    expect(authz.startsWith('Bearer ')).toBe(true);
    const reqToken = authz.slice('Bearer '.length);
    const jwks = await proofAuth.api.getJwks();
    const { payload, protectedHeader } = await jwtVerify(reqToken, createLocalJWKSet(jwks), {
      issuer: 'https://api.openkey.so/api/auth',
      audience: 'https://witness.credentials.org',
    });
    expect(protectedHeader).toEqual({ alg: 'EdDSA', kid: jwks.keys[0]!.kid });
    expect(payload.sub).toBe(actor.userId);
    expect(payload.purpose).toBe('org-registration-request/v1');
    expect(payload.jti).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(Number(payload.exp) - Number(payload.iat)).toBe(60);
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: issuer,
      aud: 'https://api.openkey.so',
      registrationId: randomUUID(),
      orgId: `o${'a'.repeat(26)}`,
      nonce: randomBytes(32).toString('base64url'),
      handle: String(payload.handle),
      displayName: String(payload.displayName),
      purpose: 'org-registration/v1',
      iat: now,
      exp: now + 600,
    };
    const intentJws = await new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA', kid, typ: 'org-registration-intent+jwt' }).sign(ocKeys.privateKey);
    return new Response(JSON.stringify({
      registrationId: claims.registrationId,
      orgId: claims.orgId,
      nonce: claims.nonce,
      handle: claims.handle,
      displayName: claims.displayName,
      expiresAt: new Date(claims.exp * 1000).toISOString(),
      intentJws,
    }), { status: 201, headers: { 'content-type': 'application/json' } });
  };
  completion = async (url, init) => {
    if (init.method !== 'POST') return new Response(null, { status: 405 });
    const { ownerProof } = JSON.parse(String(init.body));
    const prior = completed.get(ownerProof);
    if (prior) return new Response(JSON.stringify(prior), { status: 200 });
    const { payload } = await jwtVerify(ownerProof, createLocalJWKSet(await proofAuth.api.getJwks()), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' });
    if (url !== `https://witness.credentials.org/v1/org-registration-intents/${payload.registrationId}/complete`) return new Response(null, { status: 404 });
    const result = { registrationId: payload.registrationId, orgId: payload.orgId, handle: payload.handle, displayName: payload.displayName, controllerDid: payload.controllerDid, issuerDid: `did:web:${payload.orgId}.orgs.credentials.org`, tier: 'free' };
    completed.set(ownerProof, result);
    return new Response(JSON.stringify(result), { status: 201 });
  };
});

afterEach(async () => {
  setSystemTime();
  await db?.$disconnect();
  if (directory) await rm(directory, { recursive: true, force: true });
});
afterAll(() => {
  if (originalFlag === undefined) delete process.env.ORG_KEY_CUSTODY_ENABLED;
  else process.env.ORG_KEY_CUSTODY_ENABLED = originalFlag;
});

function app(authenticated = true, activeTerms: () => ({ version: string; requiredVersion: string; textSha256: string; whatChanged: string | null; privacyChanged: boolean } | null) = () => null) {
  return createRouter({
    prisma: db,
    tee: fakeTee(),
    webauthn: () => ({ rpID, origin }),
    termsRelease: activeTerms,
    sessionMiddleware: createMiddleware(async (c, next) => {
      if (!authenticated) return c.json({ error: 'Unauthorized' }, 401);
      c.set('user', { id: actor.userId, email: `${actor.userId}@example.test` });
      c.set('session', { id: actor.sessionId, userId: actor.userId, expiresAt: new Date(Date.now() + 3_600_000) });
      await next();
    }),
    registration: {
      fetch: async (url, init) => {
        if (url === 'https://issuer.credentials.org/.well-known/did.json') return fetchResult();
        if (url.endsWith('/complete')) {
          deliveredProofs.push(JSON.parse(String(init?.body)).ownerProof);
          return completion(url, init!);
        }
        return new Response(null, { status: 404 });
      },
      signProof: (claims) => signProof(claims),
    },
  });
}

function intentApp(authenticated = true) {
  return createRegistrationRouter({
    prisma: db,
    webauthn: () => ({ rpID, origin }),
    sessionMiddleware: createMiddleware(async (c, next) => {
      if (!authenticated) return c.json({ error: 'Unauthorized' }, 401);
      c.set('user', { id: actor.userId, email: `${actor.userId}@example.test` });
      c.set('session', { id: actor.sessionId, userId: actor.userId, expiresAt: new Date(Date.now() + 3_600_000) });
      await next();
    }),
    registration: {
      fetch: async (url, init) => {
        if (url === 'https://issuer.credentials.org/.well-known/did.json') return fetchResult();
        return witnessCreate(url, init!);
      },
      signProof: (claims) => signProof(claims),
    },
  });
}

async function seedIntent(
  claims: Record<string, unknown>,
  intentJws: string,
  ownerUserId = actor.userId,
) {
  await db.orgRegistrationIntentRecord.create({
    data: {
      registrationId: String(claims.registrationId),
      userId: ownerUserId,
      orgId: String(claims.orgId),
      nonce: String(claims.nonce),
      handle: String(claims.handle),
      displayName: String(claims.displayName),
      intentJws,
      expiresAt: new Date(Number(claims.exp) * 1000),
    },
  });
}

async function intent(
  overrides: Record<string, unknown> = {},
  header: Record<string, unknown> = {},
  options: { persist?: boolean; ownerUserId?: string; tokenOverride?: string } = {},
): Promise<IssuedIntent> {
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: issuer, aud: 'https://api.openkey.so', registrationId: randomUUID(), orgId: `o${'a'.repeat(26)}`, nonce: randomBytes(32).toString('base64url'), handle: 'registration-fixture', displayName: 'Exact org 🐙', purpose: 'org-registration/v1', iat: now, exp: now + 600, ...overrides };
  const intentJws = options.tokenOverride ?? await new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA', kid, typ: 'org-registration-intent+jwt', ...header }).sign(ocKeys.privateKey);
  if (options.persist !== false) {
    await seedIntent(claims, intentJws, options.ownerUserId);
  }
  return { claims, intentJws, body: { registrationId: claims.registrationId, orgId: claims.orgId, nonce: claims.nonce, handle: claims.handle, orgName: claims.displayName } };
}

function post(router: Hono<SessionContext>, body: unknown, requestOrigin = origin, path = '/') {
  return router.request(path, { method: 'POST', headers: { 'content-type': 'application/json', origin: requestOrigin }, body: JSON.stringify(body) });
}

async function consent(router: Hono<SessionContext>, issued: IssuedIntent, options: Parameters<typeof assertionFor>[2] = {}) {
  const response = await post(router, issued.body);
  expect(response.status).toBe(200);
  const { registrationChallenge } = await response.json();
  const assertion = assertionFor(passkey, registrationChallenge.challenge, { origin, rpID, ...options });
  return { ...issued.body, challengeNonce: registrationChallenge.challengeNonce, assertion };
}

async function complete(router: Hono<SessionContext>, issued: IssuedIntent) {
  return post(router, await consent(router, issued));
}

describe('org registration intent creation route (R12)', () => {
  test('flag off returns 404, unauthenticated returns 401, Bearer and wrong origin return 403', async () => {
    process.env.ORG_KEY_CUSTODY_ENABLED = 'false';
    expect((await post(intentApp(), { handle: 'acme', displayName: 'Acme' }, origin, '/intents')).status).toBe(404);
    process.env.ORG_KEY_CUSTODY_ENABLED = 'true';

    expect((await post(intentApp(false), { handle: 'acme', displayName: 'Acme' }, origin, '/intents')).status).toBe(401);
    const bearerRes = await intentApp().request('/intents', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin, authorization: 'Bearer leaked-token' },
      body: JSON.stringify({ handle: 'acme', displayName: 'Acme' }),
    });
    expect(bearerRes.status).toBe(403);
    expect((await bearerRes.json()).code).toBe('registration_auth_invalid');

    const badOriginRes = await post(intentApp(), { handle: 'acme', displayName: 'Acme' }, 'https://other.test', '/intents');
    expect(badOriginRes.status).toBe(403);
    expect((await badOriginRes.json()).code).toBe('registration_origin_invalid');
  });

  test('validates input fields, RESERVED_HANDLES, and ORG_ID shape before calling witness', async () => {
    let witnessCalled = false;
    witnessCreate = async () => { witnessCalled = true; return new Response('{}', { status: 500 }); };
    const router = intentApp();
    for (const body of [
      { handle: 'Acme', displayName: 'Acme' },
      { handle: 'ab', displayName: 'Acme' },
      { handle: 'xn--acme', displayName: 'Acme' },
      { handle: 'acme', displayName: '' },
      { handle: 'acme', displayName: 'x'.repeat(257) },
      { handle: 'acme', displayName: 'bad\u202ename' },
      { handle: 'acme', displayName: 'Acme', extra: 'no' },
    ]) {
      const res = await post(router, body, origin, '/intents');
      expect(res.status).toBe(400);
      expect((await res.json()).code).toBe('registration_invalid');
    }
    for (const reserved of ['issuer', 'admin', `o${'a'.repeat(26)}`]) {
      const res = await post(router, { handle: reserved, displayName: 'Acme' }, origin, '/intents');
      expect(res.status).toBe(400);
      expect((await res.json()).code).toBe('handle_reserved');
    }
    expect(witnessCalled).toBe(false);
  });

  test('signs R1 request JWS with pinned kid, stores intentJws server-side, never returns intentJws to browser', async () => {
    const expiredId = randomUUID();
    await db.orgRegistrationIntentRecord.create({
      data: { registrationId: expiredId, userId: actor.userId, orgId: `o${'b'.repeat(26)}`, nonce: randomBytes(32).toString('base64url'), handle: 'expired-old', displayName: 'Expired', intentJws: 'old.jws.sig', expiresAt: new Date(Date.now() - 1_000) },
    });

    const response = await post(intentApp(), { handle: 'acme-path-b', displayName: 'Acme Path B 🐙' }, origin, '/intents');
    expect(response.status).toBe(201);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const body = await response.json();
    expect(body).not.toHaveProperty('intentJws');
    expect(JSON.stringify(body)).not.toContain('org-registration-intent+jwt');
    expect(Object.keys(body).sort()).toEqual(['displayName', 'expiresAt', 'handle', 'nonce', 'orgId', 'registrationId']);
    expect(body.handle).toBe('acme-path-b');
    expect(body.displayName).toBe('Acme Path B 🐙');

    const saved = await db.orgRegistrationIntentRecord.findUniqueOrThrow({ where: { registrationId: body.registrationId } });
    expect(saved.userId).toBe(actor.userId);
    expect(saved.intentJws.split('.').length).toBe(3);
    expect(await db.orgRegistrationIntentRecord.findUnique({ where: { registrationId: expiredId } })).toBeNull();
  });

  test('maps witness 409, 429, 400, redirects, and spoofed intentJws cleanly without storing rows', async () => {
    const router = intentApp();
    witnessCreate = async () => new Response(null, { status: 409 });
    const r409 = await post(router, { handle: 'taken', displayName: 'Taken' }, origin, '/intents');
    expect(r409.status).toBe(409);
    expect((await r409.json()).code).toBe('handle_taken');

    witnessCreate = async () => new Response(null, { status: 429 });
    const r429 = await post(router, { handle: 'busy-org', displayName: 'Busy' }, origin, '/intents');
    expect(r429.status).toBe(429);
    expect((await r429.json()).code).toBe('registration_rate_limited');

    witnessCreate = async () => new Response(null, { status: 400 });
    const r400 = await post(router, { handle: 'ok-shape', displayName: 'Bad server' }, origin, '/intents');
    expect(r400.status).toBe(400);
    expect((await r400.json()).code).toBe('registration_invalid');

    witnessCreate = async () => new Response(null, { status: 302, headers: { location: 'https://evil.example' } });
    expect((await post(router, { handle: 'redir-org', displayName: 'Redir' }, origin, '/intents')).status).toBe(503);

    witnessCreate = async () => new Response(JSON.stringify({ registrationId: randomUUID(), orgId: `o${'a'.repeat(26)}`, nonce: randomBytes(32).toString('base64url'), handle: 'spoof', displayName: 'Spoof', expiresAt: new Date(Date.now() + 600_000).toISOString(), intentJws: 'bad.jwt.sig' }), { status: 201 });
    expect((await post(router, { handle: 'spoof', displayName: 'Spoof' }, origin, '/intents')).status).toBe(503);
    expect(await db.orgRegistrationIntentRecord.count()).toBe(0);
  });

  test('end-to-end Path B flow creates org key from server-held intent without intentJws leaving OpenKey server', async () => {
    const createRes = await post(intentApp(), { handle: 'path-b-e2e', displayName: 'Path B End To End' }, origin, '/intents');
    expect(createRes.status).toBe(201);
    const created = await createRes.json() as { registrationId: string; orgId: string; nonce: string; handle: string; displayName: string };

    const keysRouter = app();
    const challengeRes = await post(keysRouter, { registrationId: created.registrationId, orgId: created.orgId, nonce: created.nonce, handle: created.handle, orgName: created.displayName });
    expect(challengeRes.status).toBe(200);
    const { registrationChallenge } = await challengeRes.json();
    const assertion = assertionFor(passkey, registrationChallenge.challenge, { origin, rpID });

    const doneRes = await post(keysRouter, { registrationId: created.registrationId, orgId: created.orgId, nonce: created.nonce, handle: created.handle, orgName: created.displayName, challengeNonce: registrationChallenge.challengeNonce, assertion });
    expect(doneRes.status).toBe(201);
    const done = await doneRes.json();
    expect(done.registration.handle).toBe('path-b-e2e');
    expect(done.registration.displayName).toBe('Path B End To End');
    expect(JSON.stringify(done)).not.toContain('intentJws');
  });
});

describe('org registration authenticated intent contract', () => {
  test('missing signed intent cannot create a caller-selected org key', async () => {
    const response = await post(app(), { orgId: 'caller-org', orgName: 'Caller org' });
    expect(response.status).toBe(400);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('client-supplied intentJws in POST /api/org-keys is rejected (#14)', async () => {
    const issued = await intent();
    const response = await post(app(), { ...issued.body, intentJws: issued.intentJws });
    expect(response.status).toBe(400);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('flag off remains 404 and cannot create a registration key', async () => {
    process.env.ORG_KEY_CUSTODY_ENABLED = 'false';
    const issued = await intent();
    expect((await post(app(), issued.body)).status).toBe(404);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('a valid intent still requires an authenticated actor', async () => {
    expect((await post(app(false), (await intent()).body)).status).toBe(401);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('R13: another user cannot obtain challenge or complete first user intent', async () => {
    const issued = await intent();
    actor = { userId: 'another-owner', sessionId: 'another-owner-session' };
    const challengeRes = await post(app(), issued.body);
    expect(challengeRes.status).toBe(403);
    expect((await challengeRes.json()).code).toBe('registration_owner_mismatch');
    expect(await db.orgKeyRegistrationChallenge.count()).toBe(0);

    actor = { userId: 'registration-owner', sessionId: 'registration-session' };
    const keysRouter = app();
    const consentBody = await consent(keysRouter, issued);
    const done = await post(keysRouter, consentBody);
    expect(done.status).toBe(201);
    const { key } = await done.json();

    await expect(completeOrgRegistration(db, key.keyId, 'another-owner', async () => {
      throw new Error('Witness /complete must not be contacted for mismatched actor');
    })).rejects.toMatchObject({ status: 403, code: 'registration_owner_mismatch' });
  });

  test('challenge is bound to the exact intent and does not create a key', async () => {
    const issued = await intent();
    const router = app();
    const first = await post(router, issued.body);
    expect(first.status).toBe(200);
    const one = (await first.json()).registrationChallenge;
    const two = (await (await post(router, issued.body)).json()).registrationChallenge;
    expect(one.challengeNonce).not.toBe(two.challengeNonce);
    expect(one.challenge).not.toBe(two.challenge);
    expect(await db.ethereumKey.count()).toBe(0);
    const assertion = assertionFor(passkey, one.challenge, { origin, rpID });
    expect((await post(router, { ...issued.body, challengeNonce: two.challengeNonce, assertion })).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('new consent sweeps expired challenges but preserves live consent and immutable receipts', async () => {
    const router = app();
    const bound = await intent();
    const approval = await complete(router, bound);
    expect(approval.status).toBe(201);
    const approved = await approval.json();
    const firstProof = deliveredProofs[0];
    const unused = await intent();
    expect((await post(router, unused.body)).status).toBe(200);
    const live = await intent();
    const liveResponse = await post(router, live.body);
    const liveNonce = (await liveResponse.json()).registrationChallenge.challengeNonce;
    await db.orgKeyRegistrationChallenge.updateMany({
      where: { registrationId: { in: [bound.body.registrationId, unused.body.registrationId] } },
      data: { expiresAt: new Date(Date.now() - 1) },
    });
    expect((await post(router, (await intent()).body)).status).toBe(200);
    expect(await db.orgKeyRegistrationChallenge.count({ where: { registrationId: { in: [bound.body.registrationId, unused.body.registrationId] } } })).toBe(0);
    expect((await db.orgKeyRegistrationChallenge.findUniqueOrThrow({ where: { challengeNonce: liveNonce } })).consumedAt).toBeNull();
    const retry = await post(router, bound.body);
    expect(retry.status).toBe(200);
    expect((await retry.json()).key).toEqual(approved.key);
    expect(deliveredProofs[1]).toBe(firstProof);
  });

  test('verified consent creates one OWNER binding and an OC-verifiable exact proof', async () => {
    const issued = await intent();
    const response = await complete(app(), issued);
    expect(response.status).toBe(201);
    const result = await response.json();
    const jwks = await proofAuth.api.getJwks();
    const binding = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    expect(result.registrationProof).toBeUndefined();
    expect(JSON.stringify(result).includes(binding.proof)).toBe(false);
    const verified = await jwtVerify(binding.proof, createLocalJWKSet(jwks), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' });
    expect(verified.protectedHeader).toEqual({ alg: 'EdDSA', kid: jwks.keys[0]!.kid });
    const { iat, exp, jti } = verified.payload;
    expect(jti).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(Number.isInteger(iat) && Number.isInteger(exp)).toBe(true);
    expect(exp).toBe(Math.min(issued.claims.exp, Number(iat) + 300));
    expect(verified.payload).toEqual({ iss: 'https://api.openkey.so/api/auth', aud: 'https://witness.credentials.org', sub: actor.userId, registrationId: issued.claims.registrationId, orgId: issued.claims.orgId, nonce: issued.claims.nonce, handle: issued.claims.handle, displayName: issued.claims.displayName, keyId: result.key.keyId, controllerDid: result.key.controllerDid, purpose: 'org-registration/v1', iat, exp, jti });
    const key = await db.ethereumKey.findUniqueOrThrow({ where: { id: result.key.keyId } });
    expect(key).toMatchObject({ custody: 'ORG', userId: null, isCanonicalTinyCloud: false });
    expect(result.key.controllerDid).toBe(`did:pkh:eip155:1:${key.address}`);
    expect(await db.keyGrant.findUniqueOrThrow({ where: { id: result.key.grantId } })).toMatchObject({ keyId: key.id, role: 'OWNER', granteeUserId: actor.userId, revokedAt: null });
    expect(await db.ethereumKey.count()).toBe(1);
    await expect(jwtVerify(binding.proof, createLocalJWKSet(jwks), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://wrong.example' })).rejects.toThrow();
  });

  test('the actual OC RegistrationService intent and DID vector creates its exact controller binding', async () => {
    setSystemTime(new Date(1_800_000_000_000));
    await db.session.updateMany({ data: { expiresAt: new Date(Date.now() + 3_600_000) } });
    didDocument = { id: issuer, assertionMethod: [kid], verificationMethod: [{ id: kid, controller: issuer, type: 'JsonWebKey2020', publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: '6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw' } }] };
    const claims = { iss: issuer, aud: 'https://api.openkey.so', registrationId: '0ad181c0-5eea-4944-80ab-65ac5c68e53d', orgId: 'o7zcifkn2f3h2kareh6n3jxlvbq', nonce: 'Z8M4jtvo7k2rnPGn1hFpQwzyOYpjdREsucYvgd_HXWk', handle: 'synthetic-k2-org', displayName: 'Exact org 🐙', purpose: 'org-registration/v1', iat: 1_800_000_000, exp: 1_800_000_600 };
    const intentJws = ['eyJhbGciOiJFZERTQSIsImtpZCI6ImRpZDp3ZWI6aXNzdWVyLmNyZWRlbnRpYWxzLm9yZyNjb250cm9sbGVyIiwidHlwIjoib3JnLXJlZ2lzdHJhdGlvbi1pbnRlbnQrand0In0', 'eyJhdWQiOiJodHRwczovL2FwaS5vcGVua2V5LnNvIiwiZGlzcGxheU5hbWUiOiJFeGFjdCBvcmcg8J-QmSIsImV4cCI6MTgwMDAwMDYwMCwiaGFuZGxlIjoic3ludGhldGljLWsyLW9yZyIsImlhdCI6MTgwMDAwMDAwMCwiaXNzIjoiZGlkOndlYjppc3N1ZXIuY3JlZGVudGlhbHMub3JnIiwibm9uY2UiOiJaOE00anR2bzdrMnJuUEduMWhGcFF3enlPWXBqZFJFc3VjWXZnZF9IWFdrIiwib3JnSWQiOiJvN3pjaWZrbjJmM2gya2FyZWg2bjNqeGx2YnEiLCJwdXJwb3NlIjoib3JnLXJlZ2lzdHJhdGlvbi92MSIsInJlZ2lzdHJhdGlvbklkIjoiMGFkMTgxYzAtNWVlYS00OTQ0LTgwYWItNjVhYzVjNjhlNTNkIn0', '4Yz0CbpnEOdPCozUtPvOsrUCw3HN4cKeDIOzIF-k5TG4nrFdg7jZHoxj19z4FiosJxGznwQt2Es3mbX9WTiwBg'].join('.');
    await seedIntent(claims, intentJws);
    const issued: IssuedIntent = {
      claims,
      intentJws,
      body: { registrationId: claims.registrationId, orgId: claims.orgId, nonce: claims.nonce, handle: claims.handle, orgName: claims.displayName },
    };
    const response = await complete(app(), issued);
    expect(response.status).toBe(201);
    const result = await response.json();
    const binding = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    const verified = await jwtVerify(binding.proof, createLocalJWKSet(await proofAuth.api.getJwks()), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' });
    expect(verified.payload).toMatchObject({ registrationId: issued.claims.registrationId, orgId: issued.claims.orgId, nonce: issued.claims.nonce, handle: issued.claims.handle, displayName: issued.claims.displayName, sub: actor.userId, controllerDid: result.key.controllerDid });
    expect(await db.ethereumKey.count()).toBe(1);
  });

  test('same intent survives a new DB client and returns immutable key/proof after expiry', async () => {
    const issued = await intent();
    const response = await complete(app(), issued);
    expect(response.status).toBe(201);
    const first = await response.json();
    const original = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    await db.$disconnect();
    db = createPrismaClient({ connectionString: `pglite:${directory}` });
    setSystemTime(new Date((issued.claims.exp + 1) * 1000));
    const replay = await post(app(), issued.body);
    expect(replay.status).toBe(200);
    expect(await replay.json()).toEqual(first);
    expect(await db.ethereumKey.count()).toBe(1);
    expect(await db.keyGrant.count()).toBe(1);
    expect(deliveredProofs.every((proof) => proof === original.proof)).toBe(true);
    const stored = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    expect(stored.jti).toBe(original.jti);
    expect(stored.proof === original.proof).toBe(true);
    await expect(jwtVerify(original.proof, createLocalJWKSet(await proofAuth.api.getJwks()), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' })).rejects.toThrow();
  });

  test('another account cannot reuse an existing registration binding', async () => {
    const issued = await intent();
    expect((await complete(app(), issued)).status).toBe(201);
    actor = { userId: 'another-owner', sessionId: 'another-owner-session' };
    expect((await post(app(), issued.body)).status).toBe(409);
    expect(await db.ethereumKey.count()).toBe(1);
  });

  test('a newly signed conflicting tuple cannot reuse an existing registrationId', async () => {
    const issued = await intent();
    expect((await complete(app(), issued)).status).toBe(201);
    const changed = await intent({ ...issued.claims, displayName: 'Different org' }, {}, { persist: false });
    expect((await post(app(), changed.body)).status).toBe(409);
    expect(await db.ethereumKey.count()).toBe(1);
  });

  test('K1 F7: no passkey assertion cannot create a key despite session freshness', async () => {
    const issued = await intent();
    const response = await post(app(), issued.body);
    expect(response.status).toBe(200);
    expect((await response.json()).registrationProof).toBeUndefined();
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('a new session cannot consume another session challenge', async () => {
    const issued = await intent();
    const router = app();
    const body = await consent(router, issued);
    actor.sessionId = 'another-session';
    expect((await post(router, body)).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('passkey user verification is required', async () => {
    const issued = await intent();
    const router = app();
    expect((await post(router, await consent(router, issued, { userVerified: false }))).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('a request from a different origin cannot start owner consent', async () => {
    expect((await post(app(), (await intent()).body, 'https://other.test')).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  for (const options of [{ origin: 'https://other.test' }, { rpID: 'other.test' }]) {
    test(`a passkey assertion bound to another relying party is refused: ${JSON.stringify(options)}`, async () => {
      const issued = await intent();
      const router = app();
      expect((await post(router, await consent(router, issued, options))).status).toBe(403);
      expect(await db.ethereumKey.count()).toBe(0);
    });
  }

  test('a passkey belonging to another account cannot approve the intent', async () => {
    const issued = await intent();
    const router = app();
    const body = await consent(router, issued);
    await db.passkey.update({ where: { id: 'registration-passkey' }, data: { userId: 'another-owner' } });
    expect((await post(router, body)).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('duplicate request members cannot start registration even when values agree', async () => {
    const issued = await intent();
    const raw = `${JSON.stringify(issued.body).slice(0, -1)},"orgName":${JSON.stringify(issued.body.orgName)}}`;
    const response = await app().request('/', { method: 'POST', headers: { 'content-type': 'application/json', origin }, body: raw });
    expect(response.status).toBe(400);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('an escaped duplicate signed claim in stored intent fails closed', async () => {
    const draft = await intent({}, {}, { persist: false });
    const raw = `${JSON.stringify(draft.claims).slice(0, -1)},"\\u0061ud":"https://api.openkey.so"}`;
    const token = await new CompactSign(Buffer.from(raw)).setProtectedHeader({ alg: 'EdDSA', kid, typ: 'org-registration-intent+jwt' }).sign(ocKeys.privateKey);
    await seedIntent(draft.claims, token);
    expect((await post(app(), draft.body)).status).toBe(400);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('duplicate protected-header members in stored intent fail closed', async () => {
    const draft = await intent({}, {}, { persist: false });
    const header = Buffer.from(`{"alg":"EdDSA","kid":${JSON.stringify(kid)},"typ":"org-registration-intent+jwt","\\u0061lg":"EdDSA"}`).toString('base64url');
    const payload = Buffer.from(JSON.stringify(draft.claims)).toString('base64url');
    const signed = `${header}.${payload}`;
    const signature = Buffer.from(await crypto.subtle.sign('Ed25519', ocKeys.privateKey, Buffer.from(signed))).toString('base64url');
    await seedIntent(draft.claims, `${signed}.${signature}`);
    expect((await post(app(), draft.body)).status).toBe(400);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('a caller-supplied controllerDid in the stored intent is refused without a key', async () => {
    const issued = await intent({ controllerDid: 'did:pkh:eip155:1:0x0000000000000000000000000000000000000001' });
    expect((await post(app(), issued.body)).status).toBe(400);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('a caller-supplied controllerDid in the request is refused without a key', async () => {
    const issued = await intent();
    expect((await post(app(), { ...issued.body, controllerDid: 'did:pkh:eip155:1:0x0000000000000000000000000000000000000001' })).status).toBe(400);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('a missing actual OWNER grant rolls back key creation and consent consumption', async () => {
    await db.$executeRawUnsafe(`CREATE FUNCTION registration_fixture_downgrade_owner() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN NEW.role = 'ADMIN'; RETURN NEW; END $$`);
    await db.$executeRawUnsafe(`CREATE TRIGGER registration_fixture_downgrade_owner BEFORE INSERT ON key_grants
      FOR EACH ROW EXECUTE FUNCTION registration_fixture_downgrade_owner()`);
    const issued = await intent();
    const router = app();
    const body = await consent(router, issued);
    const response = await post(router, body);
    expect(response.status).toBe(403);
    expect((await response.json()).registrationProof).toBeUndefined();
    expect(await db.ethereumKey.count()).toBe(0);
    expect(await db.keyGrant.count()).toBe(0);
    expect((await db.passkey.findUniqueOrThrow({ where: { id: 'registration-passkey' } })).counter).toBe(0);
    expect((await db.orgKeyRegistrationChallenge.findUniqueOrThrow({ where: { challengeNonce: body.challengeNonce } })).consumedAt).toBeNull();
  });

  test('simultaneous approvals for one intent persist only one controller and immutable proof', async () => {
    const issued = await intent();
    const router = app();
    const first = await consent(router, issued, { counter: 1 });
    const second = await consent(router, issued, { counter: 2 });
    const responses = await Promise.all([post(router, first), post(router, second)]);
    expect(responses.map((response) => response.status).sort()).toEqual([200, 201]);
    expect(await responses[0]!.json()).toEqual(await responses[1]!.json());
    expect(await db.ethereumKey.count()).toBe(1);
    expect(await db.orgKey.count()).toBe(1);
    expect(await db.keyGrant.count()).toBe(1);
    expect(await db.orgKeyRegistration.count()).toBe(1);
  });

  test('lost OC completion response retries the same persisted proof without another passkey or key', async () => {
    const issued = await intent();
    const router = app();
    const realCompletion = completion;
    completion = async (url, init) => { await realCompletion(url, init); return new Response(null, { status: 503 }); };
    expect((await complete(router, issued)).status).toBe(503);
    const original = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    completion = realCompletion;
    setSystemTime(new Date((issued.claims.exp + 1) * 1000));
    const retried = await post(router, issued.body);
    expect(retried.status).toBe(200);
    expect((await retried.json()).registrationProof).toBeUndefined();
    expect(deliveredProofs.every((proof) => proof === original.proof)).toBe(true);
    expect(await db.ethereumKey.count()).toBe(1);
    expect(await db.keyGrant.count()).toBe(1);
    expect(await db.orgKeyRegistration.count()).toBe(1);
  });

  for (const change of [
    { registrationId: '00000000-0000-4000-8000-000000000000' }, { orgId: `o${'b'.repeat(26)}` },
    { handle: 'another-org' }, { displayName: 'Another org' },
    { controllerDid: 'did:pkh:eip155:1:0x0000000000000000000000000000000000000001' },
    { issuerDid: 'did:web:other.example' }, { tier: 'paid' },
  ]) {
    test(`OC cannot confirm a different registration tuple: ${JSON.stringify(change)}`, async () => {
      const issued = await intent();
      const realCompletion = completion;
      completion = async (url, init) => {
        const result = await (await realCompletion(url, init)).json();
        return new Response(JSON.stringify({ ...result, ...change }), { status: 201 });
      };
      const response = await complete(app(), issued);
      expect(response.status).toBe(503);
      expect((await response.json()).registration).toBeUndefined();
      expect(await db.ethereumKey.count()).toBe(1);
      expect(await db.orgKeyRegistration.count()).toBe(1);
    });
  }

  for (const status of [409, 410]) {
    test(`OC terminal ${status} never reports completion or rolls back the persisted key`, async () => {
      completion = async () => new Response(null, { status });
      const response = await complete(app(), await intent());
      expect(response.status).toBe(status);
      expect((await response.json()).registrationProof).toBeUndefined();
      expect(await db.ethereumKey.count()).toBe(1);
      expect(await db.orgKeyRegistration.count()).toBe(1);
    });
  }

  test('OC redirects are not accepted as completion', async () => {
    completion = async () => new Response(null, { status: 302, headers: { location: 'https://other.example' } });
    expect((await complete(app(), await intent())).status).toBe(503);
    expect(await db.orgKeyRegistration.count()).toBe(1);
  });

  test('an expired consent challenge cannot create a key for an otherwise live intent', async () => {
    const issued = await intent();
    const router = app();
    const body = await consent(router, issued);
    setSystemTime(new Date(Date.now() + 301_000));
    expect((await post(router, body)).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('a failed proof signer rolls back key, grant, challenge consumption and counter', async () => {
    const issued = await intent();
    const router = app();
    const body = await consent(router, issued);
    const realSigner = signProof;
    signProof = async () => { throw new Error('isolated signer unavailable'); };
    expect((await post(router, body)).status).toBe(503);
    expect(await db.ethereumKey.count()).toBe(0);
    expect(await db.keyGrant.count()).toBe(0);
    expect((await db.passkey.findUniqueOrThrow({ where: { id: 'registration-passkey' } })).counter).toBe(0);
    signProof = realSigner;
    expect((await post(router, body)).status).toBe(201);
    expect(await db.ethereumKey.count()).toBe(1);
  });

  test('a non-EdDSA issuer output fails closed without a durable key', async () => {
    const issued = await intent();
    const router = app();
    const body = await consent(router, issued);
    const realSigner = signProof;
    signProof = async (claims) => {
      const token = await realSigner(claims);
      const parts = token.split('.');
      parts[0] = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'wrong-algorithm' })).toString('base64url');
      return parts.join('.');
    };
    expect((await post(router, body)).status).toBe(503);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  for (const field of ['registrationId', 'orgId', 'nonce', 'handle', 'orgName'] as const) {
    test(`unsigned ${field} substitution cannot change the stored intent`, async () => {
      const issued = await intent();
      expect((await post(app(), { ...issued.body, [field]: `${issued.body[field]}changed` })).status).toBe(400);
      expect(await db.ethereumKey.count()).toBe(0);
    });
  }

  for (const change of [
    { aud: 'https://wrong.example' },
    { iss: 'did:web:wrong.example' },
    { purpose: 'other-purpose' },
    { handle: 'admin' },
    { handle: 'xn--org' },
    { orgId: 'caller-selected' },
    { displayName: 'x'.repeat(257) },
    { displayName: 'a\u202eb' },
    { displayName: '\ud800' },
  ]) {
    test(`invalid stored intent ${JSON.stringify(change)} cannot start registration`, async () => {
      const issued = await intent(change);
      expect((await post(app(), issued.body)).status).toBe(400);
      expect(await db.ethereumKey.count()).toBe(0);
    });
  }

  test('a signature from another key in stored intent cannot authorize registration', async () => {
    const draft = await intent({}, {}, { persist: false });
    const other = await generateKeyPair('EdDSA');
    const token = await new SignJWT(draft.claims).setProtectedHeader({ alg: 'EdDSA', kid, typ: 'org-registration-intent+jwt' }).sign(other.privateKey);
    await seedIntent(draft.claims, token);
    expect((await post(app(), draft.body)).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('duplicate DID document members fail closed before issuing consent', async () => {
    const issued = await intent();
    fetchResult = () => new Response(`${JSON.stringify(didDocument).slice(0, -1)},"id":${JSON.stringify(issuer)}}`);
    expect((await post(app(), issued.body)).status).toBe(503);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('unknown signing keys refresh the pinned issuer only once per ten seconds', async () => {
    const issued = await intent({}, { kid: `${issuer}#unknown` });
    let fetches = 0;
    fetchResult = () => { fetches += 1; return new Response(JSON.stringify(didDocument)); };
    const router = app();
    expect((await post(router, issued.body)).status).toBe(403);
    expect((await post(router, issued.body)).status).toBe(403);
    expect(fetches).toBe(2);
    setSystemTime(new Date(Date.now() + 10_001));
    expect((await post(router, issued.body)).status).toBe(403);
    expect(fetches).toBe(3);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('unasserted DID verification material cannot authorize an intent', async () => {
    const issued = await intent();
    didDocument.assertionMethod = [];
    expect((await post(app(), issued.body)).status).toBe(403);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('DID redirects fail closed without following another issuer', async () => {
    const issued = await intent();
    fetchResult = () => new Response(null, { status: 302, headers: { location: 'https://other.example/did.json' } });
    expect((await post(app(), issued.body)).status).toBe(503);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('expired new intent is refused without a key or challenge consumption', async () => {
    const now = Math.floor(Date.now() / 1000);
    const issued = await intent({ iat: now - 601, exp: now - 1 });
    expect((await post(app(), issued.body)).status).toBe(410);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('future intent can be retried after clock alignment without consumption', async () => {
    const now = Math.floor(Date.now() / 1000);
    const issued = await intent({ iat: now + 10, exp: now + 610 });
    const router = app();
    expect((await post(router, issued.body)).status).toBe(400);
    setSystemTime(new Date((now + 10) * 1000));
    expect((await post(router, issued.body)).status).toBe(200);
    expect(await db.ethereumKey.count()).toBe(0);
  });

  test('stored display names with separators or invisible formatting cannot start owner consent', async () => {
    const router = app();
    for (const character of ['\u2028', '\u2029', '\u200e', '\u200f', '\u061c', '\u202e', '\u2066', '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad', '\u034f', '\u3164', '\ufe0f']) {
      const issued = await intent({ displayName: `Visible${character}(@another-handle)` });
      const response = await post(router, issued.body);
      expect(response.status, JSON.stringify(character)).toBe(400);
      expect((await response.json()).code).toBe('registration_intent_invalid');
    }
    expect(await db.ethereumKey.count()).toBe(0);
    expect(await db.orgKeyRegistrationChallenge.count()).toBe(0);
    expect(await db.orgKeyRegistration.count()).toBe(0);
  });

  test('visible Unicode names remain exact in the approved binding and signed proof', async () => {
    const issued = await intent({ displayName: 'Café 東京 🐙' });
    const response = await complete(app(), issued);
    expect(response.status).toBe(201);
    const binding = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    const verified = await jwtVerify(binding.proof, createLocalJWKSet(await proofAuth.api.getJwks()), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' });
    expect(binding.displayName).toBe(issued.claims.displayName);
    expect(verified.payload.displayName).toBe(issued.claims.displayName);
    expect(await db.keyGrant.findUniqueOrThrow({ where: { id: binding.grantId } })).toMatchObject({ role: 'OWNER', granteeUserId: actor.userId });
  });

  test('uses webauthn() env config instead of a hardcoded openkey.so fallback when deps.webauthn is omitted', async () => {
    const prevRpId = process.env.WEBAUTHN_RP_ID;
    const prevOrigin = process.env.WEBAUTHN_ORIGIN;
    process.env.WEBAUTHN_RP_ID = 'staging.openkey.test';
    process.env.WEBAUTHN_ORIGIN = 'https://staging.openkey.test';
    try {
      const router = createRouter({
        prisma: db,
        tee: fakeTee(),
        sessionMiddleware: createMiddleware(async (c, next) => {
          c.set('user', { id: actor.userId, email: `${actor.userId}@example.test` });
          c.set('session', { id: actor.sessionId, userId: actor.userId, expiresAt: new Date(Date.now() + 3_600_000) });
          await next();
        }),
        registration: {
          fetch: async (url, init) => {
            if (url === 'https://issuer.credentials.org/.well-known/did.json') return fetchResult();
            return completion(url, init!);
          },
          signProof: (claims) => signProof(claims),
        },
      });
      const issued = await intent();
      const hardcodedOriginRes = await router.request('/', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://openkey.so' },
        body: JSON.stringify(issued.body),
      });
      expect(hardcodedOriginRes.status).toBe(403);
      expect((await hardcodedOriginRes.json() as { code: string }).code).toBe('registration_origin_invalid');

      const configuredOriginRes = await router.request('/', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://staging.openkey.test' },
        body: JSON.stringify(issued.body),
      });
      expect(configuredOriginRes.status).toBe(200);
    } finally {
      if (prevRpId === undefined) delete process.env.WEBAUTHN_RP_ID;
      else process.env.WEBAUTHN_RP_ID = prevRpId;
      if (prevOrigin === undefined) delete process.env.WEBAUTHN_ORIGIN;
      else process.env.WEBAUTHN_ORIGIN = prevOrigin;
    }
  });

  test('includes ownerAccountDid when user has a canonical managed PERSONAL key', async () => {
    const ownerAddress = '0x1111111111111111111111111111111111111111';
    await db.ethereumKey.create({
      data: {
        userId: actor.userId,
        custody: 'PERSONAL',
        keyType: 'MANAGED',
        address: ownerAddress,
        publicKey: ownerAddress,
        sealedBlob: 'sealed-personal-fixture',
        sealingContext: randomBytes(32).toString('base64url'),
        isCanonicalTinyCloud: true,
        keyIndex: 0,
        label: 'Key 0',
      },
    });
    const issued = await intent();
    const response = await complete(app(), issued);
    expect(response.status).toBe(201);
    const binding = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    const verified = await jwtVerify(binding.proof, createLocalJWKSet(await proofAuth.api.getJwks()), { issuer: 'https://api.openkey.so/api/auth', audience: 'https://witness.credentials.org' });
    expect(verified.payload.ownerAccountDid).toBe(`did:pkh:eip155:1:${ownerAddress}`);
    expect(await db.ethereumKey.count()).toBe(2);
  });

  test('bootstrapOrgIssuerKey signs a valid canonical statement with the org key and rejects tampered messages or failures', async () => {
    const issued = await intent();
    const response = await complete(app(), issued);
    expect(response.status).toBe(201);
    const binding = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: issued.claims.registrationId } });
    const expectedIssuerDid = `did:web:${binding.orgId}.orgs.credentials.org`;
    const expectedKid = `${expectedIssuerDid}#issuing-1`;
    const publicKey = randomBytes(32).toString('base64url');
    const notBefore = '2026-12-20T00:00:00Z';
    const nonce = '00112233445566778899aabbccddeeff';
    const statementObj = {
      type: ORG_ISSUER_AUTHORIZATION_TYPE,
      action: 'authorize',
      orgId: binding.orgId,
      slug: binding.handle,
      controller: binding.controllerDid,
      issuerDid: expectedIssuerDid,
      kid: expectedKid,
      alg: 'EdDSA',
      publicKey,
      vcts: ['opencredentials.org-membership/v1'],
      profiles: ['tinycloud.org-membership-free/v1'],
      notBefore,
      seq: 1,
      audience: ORG_KEY_ORIGIN,
      nonce,
    };
    const canonicalStatement = canonicalJcs(statementObj);
    const digest = createHash('sha256')
      .update(`${ORG_ISSUER_AUTHORIZATION_TYPE}\0`, 'utf8')
      .update(canonicalStatement, 'utf8')
      .digest('base64url');
    const message = [
      'credentials.org asks your org key to AUTHORISE an issuing key.',
      '',
      'Action: authorize',
      `Org: ${binding.handle} (${binding.orgId})`,
      `Controller: ${binding.controllerDid}`,
      `Issuer: ${expectedIssuerDid}`,
      `Key id: ${expectedKid}`,
      `Public key: ${publicKey}`,
      'Credential types: opencredentials.org-membership/v1',
      'Profiles: tinycloud.org-membership-free/v1',
      `From: ${notBefore}`,
      `Audience: ${ORG_KEY_ORIGIN}`,
      'Sequence: 1',
      `Nonce: ${nonce}`,
      `Statement: ${ORG_ISSUER_AUTHORIZATION_TYPE} ${digest}`,
    ].join('\n');

    let authorizeBody: { canonicalStatement: string; signature: string } | undefined;
    const ready = await bootstrapOrgIssuerKey(db, fakeTee(), binding, async (url, init) => {
      if (url === `https://witness.credentials.org/v1/org-issuers/${binding.orgId}/bootstrap-challenge`) {
        expect(new Headers(init?.headers).get('authorization')).toBe(`Bearer ${binding.proof}`);
        return new Response(JSON.stringify({
          alreadyAuthorized: false,
          orgId: binding.orgId,
          slug: binding.handle,
          controller: binding.controllerDid,
          issuerDid: expectedIssuerDid,
          kid: expectedKid,
          seq: 1,
          audience: ORG_KEY_ORIGIN,
          message,
          canonicalStatement,
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url === `https://witness.credentials.org/v1/org-issuers/${binding.orgId}/authorize`) {
        authorizeBody = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ authorized: true, ready: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(null, { status: 404 });
    });
    expect(ready).toBe(true);
    expect(authorizeBody?.canonicalStatement).toBe(canonicalStatement);
    expect(authorizeBody?.signature).toMatch(/^0x[0-9a-f]{130}$/);

    // alreadyAuthorized short-circuits without calling /authorize.
    let authorizeCalls = 0;
    const already = await bootstrapOrgIssuerKey(db, fakeTee(), binding, async (url) => {
      if (url.endsWith('/bootstrap-challenge')) {
        return new Response(JSON.stringify({ alreadyAuthorized: true, orgId: binding.orgId, issuerDid: expectedIssuerDid, kid: expectedKid }), { status: 200 });
      }
      authorizeCalls += 1;
      return new Response(null, { status: 500 });
    });
    expect(already).toBe(true);
    expect(authorizeCalls).toBe(0);

    // Valid canonicalStatement paired with a tampered/arbitrary message refuses before unsealing or calling /authorize.
    const tamperedMessage = await bootstrapOrgIssuerKey(db, fakeTee(), binding, async (url) => {
      if (url.endsWith('/bootstrap-challenge')) {
        return new Response(JSON.stringify({
          alreadyAuthorized: false,
          orgId: binding.orgId,
          slug: binding.handle,
          controller: binding.controllerDid,
          issuerDid: expectedIssuerDid,
          kid: expectedKid,
          seq: 1,
          audience: ORG_KEY_ORIGIN,
          message: 'Sign this arbitrary message instead',
          canonicalStatement,
        }), { status: 200 });
      }
      authorizeCalls += 1;
      return new Response(null, { status: 500 });
    });
    expect(tamperedMessage).toBe(false);
    expect(authorizeCalls).toBe(0);

    // Mismatched canonicalStatement refuses before signing or calling /authorize.
    const mismatched = await bootstrapOrgIssuerKey(db, fakeTee(), binding, async (url) => {
      if (url.endsWith('/bootstrap-challenge')) {
        return new Response(JSON.stringify({
          alreadyAuthorized: false,
          orgId: binding.orgId,
          slug: binding.handle,
          controller: binding.controllerDid,
          issuerDid: expectedIssuerDid,
          kid: expectedKid,
          seq: 1,
          audience: ORG_KEY_ORIGIN,
          message,
          canonicalStatement: canonicalJcs({ ...statementObj, orgId: `o${'z'.repeat(26)}` }),
        }), { status: 200 });
      }
      authorizeCalls += 1;
      return new Response(null, { status: 500 });
    });
    expect(mismatched).toBe(false);
    expect(authorizeCalls).toBe(0);

    // completeAndBootstrapOrgRegistration combines completion and bootstrap, and degrades cleanly on 503.
    const combined = await completeAndBootstrapOrgRegistration(db, fakeTee(), binding.keyId, actor.userId, async (url) => {
      if (url.endsWith('/complete')) {
        return new Response(JSON.stringify({ registrationId: binding.registrationId, orgId: binding.orgId, handle: binding.handle, displayName: binding.displayName, controllerDid: binding.controllerDid, issuerDid: expectedIssuerDid, tier: 'free' }), { status: 200 });
      }
      if (url.endsWith('/bootstrap-challenge')) {
        return new Response(JSON.stringify({ alreadyAuthorized: true, orgId: binding.orgId }), { status: 200 });
      }
      return new Response(null, { status: 404 });
    });
    expect(combined.issuerReady).toBe(true);
    expect(combined.registration.orgId).toBe(binding.orgId);

    const degraded = await completeAndBootstrapOrgRegistration(db, fakeTee(), binding.keyId, actor.userId, async (url) => {
      if (url.endsWith('/complete')) {
        return new Response(JSON.stringify({ registrationId: binding.registrationId, orgId: binding.orgId, handle: binding.handle, displayName: binding.displayName, controllerDid: binding.controllerDid, issuerDid: expectedIssuerDid, tier: 'free' }), { status: 200 });
      }
      if (url.endsWith('/bootstrap-challenge')) {
        return new Response(null, { status: 503 });
      }
      return new Response(null, { status: 404 });
    });
    expect(degraded.issuerReady).toBe(false);
    expect(degraded.registration.orgId).toBe(binding.orgId);
  });

  test('group creation records active Terms acceptance atomically, stays idempotent on repeat, and rejects stale versions', async () => {
    const release = {
      version: '2026-12-22',
      requiredVersion: '2026-11-22',
      textSha256: '8c6ee6bf428ef282a0e30c922a0aaad5df1aad9dae8d8be5c53ce710cc81043e',
      whatChanged: 'Added acceptable-use rules for creating and administering a group.',
      privacyChanged: false,
    };
    const router = app(true, () => release);

    const firstIntent = await intent();
    const challengeRes = await post(router, firstIntent.body);
    expect(challengeRes.status).toBe(200);
    const challengeJson = await challengeRes.json();
    expect(challengeJson.terms).toEqual({
      version: release.version,
      url: 'https://tinycloud.xyz/terms#running-a-group',
    });

    const firstAssertion = assertionFor(passkey, challengeJson.registrationChallenge.challenge, { origin, rpID });
    const badTypeRes = await post(router, {
      ...firstIntent.body,
      challengeNonce: challengeJson.registrationChallenge.challengeNonce,
      assertion: firstAssertion,
      acceptedTermsVersion: 123,
    });
    expect(badTypeRes.status).toBe(400);

    const blankRes = await post(router, {
      ...firstIntent.body,
      challengeNonce: challengeJson.registrationChallenge.challengeNonce,
      assertion: firstAssertion,
      acceptedTermsVersion: '   ',
    });
    expect(blankRes.status).toBe(400);

    const omittedRes = await post(router, {
      ...firstIntent.body,
      challengeNonce: challengeJson.registrationChallenge.challengeNonce,
      assertion: firstAssertion,
    });
    expect(omittedRes.status).toBe(409);
    expect(await omittedRes.json()).toMatchObject({ code: 'terms_version_mismatch', version: release.version });
    expect(await db.ethereumKey.count()).toBe(0);
    expect((await db.orgKeyRegistrationChallenge.findUniqueOrThrow({ where: { challengeNonce: challengeJson.registrationChallenge.challengeNonce } })).consumedAt).toBeNull();

    const staleRes = await post(router, {
      ...firstIntent.body,
      challengeNonce: challengeJson.registrationChallenge.challengeNonce,
      assertion: firstAssertion,
      acceptedTermsVersion: '2026-11-22',
    });
    expect(staleRes.status).toBe(409);
    expect(await staleRes.json()).toMatchObject({ code: 'terms_version_mismatch', version: release.version });
    expect(await db.ethereumKey.count()).toBe(0);
    expect((await db.orgKeyRegistrationChallenge.findUniqueOrThrow({ where: { challengeNonce: challengeJson.registrationChallenge.challengeNonce } })).consumedAt).toBeNull();

    const okRes = await post(router, {
      ...firstIntent.body,
      challengeNonce: challengeJson.registrationChallenge.challengeNonce,
      assertion: assertionFor(passkey, challengeJson.registrationChallenge.challenge, { origin, rpID }),
      acceptedTermsVersion: release.version,
    });
    expect(okRes.status).toBe(201);
    const created = await okRes.json();

    const reg = await db.orgKeyRegistration.findUniqueOrThrow({ where: { registrationId: firstIntent.claims.registrationId } });
    expect(reg.termsVersion).toBe(release.version);
    expect(reg.termsTextSha256).toBe(release.textSha256);
    expect(reg.termsAcceptedAt).toBeInstanceOf(Date);

    const ownerGrant = await db.keyGrant.findUniqueOrThrow({ where: { id: created.key.grantId } });
    expect(ownerGrant.termsVersion).toBe(release.version);
    expect(ownerGrant.termsTextSha256).toBe(release.textSha256);
    expect(ownerGrant.termsAcceptedAt).toBeInstanceOf(Date);

    const acceptances = await db.termsAcceptance.findMany({ where: { userId: actor.userId, version: release.version } });
    expect(acceptances).toHaveLength(1);
    expect(acceptances[0]).toMatchObject({ textSha256: release.textSha256, surface: 'org-registration' });

    // Repeat group creation after already accepting 2026-12-22 succeeds idempotently.
    const secondIntent = await intent({ handle: 'second-group', orgId: `o${'b'.repeat(26)}` });
    const secondChallenge = await (await post(router, secondIntent.body)).json();
    const secondOk = await post(router, {
      ...secondIntent.body,
      challengeNonce: secondChallenge.registrationChallenge.challengeNonce,
      assertion: assertionFor(passkey, secondChallenge.registrationChallenge.challenge, { origin, rpID, counter: 2 }),
      acceptedTermsVersion: release.version,
    });
    expect(secondOk.status).toBe(201);
    expect(await db.termsAcceptance.count({ where: { userId: actor.userId, version: release.version } })).toBe(1);
  });
});
