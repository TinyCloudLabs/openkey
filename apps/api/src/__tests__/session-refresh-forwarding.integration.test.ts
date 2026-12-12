// Verifies session refresh & Set-Cookie forwarding across routes, middleware,
// read-only session checks, and passkey proxy endpoints against real Better Auth
// and tracked migrations on PGlite.
import './tc1777-test-env';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, setSystemTime, test } from 'bun:test';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { serializeSignedCookie } from 'better-call';
import { createApprovalRequest, signerFromJwk } from '@tinycloud/share-envelope/links';
import type { PrismaClient } from '@openkey/db';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { createSoftPasskey } from './soft-passkey';

const ROOT = resolve(import.meta.dir, '../../../..');
const WEB_ORIGIN = 'https://openkey.test';
const API_ORIGIN = 'https://api.openkey.test';
const DAY = 86_400_000;
const NOW = new Date('2026-12-11T15:00:00.000Z');

const canonical = (value: unknown): string => Array.isArray(value)
  ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object'
    ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}`
    : JSON.stringify(value);

if (process.env.OPENKEY_SESSION_FORWARDING_CHILD !== '1') {
  test('session refresh forwarding across routes, read-only checks, and passkey proxy', async () => {
    const directory = await mkdtemp('/var/tmp/openkey-session-forwarding-');
    try {
      const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
        cwd: ROOT,
        env: {
          ...process.env,
          OPENKEY_SESSION_FORWARDING_CHILD: '1',
          OPENKEY_SESSION_FORWARDING_DIR: directory,
          NODE_ENV: 'test',
          TEE_MODE: 'development',
          BETTER_AUTH_URL: API_ORIGIN,
          BETTER_AUTH_SECRET: randomBytes(48).toString('base64url'),
          WEBAUTHN_RP_ID: 'openkey.test',
          WEBAUTHN_ORIGIN: WEB_ORIGIN,
          CORS_ORIGIN: WEB_ORIGIN,
          APPROVAL_RESULT_RETENTION_SECONDS: '600',
          TINYCLOUD_BOOTSTRAP_ON_SIGN: 'off',
          BIOMETRICS_ENABLED: 'true',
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
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }, 180_000);
} else {
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let sessionCookieName: string;
  let authSecret: string;
  let termsRelease: typeof import('../services/terms').termsRelease;
  let signedSessionToken: typeof import('../services/session-token').signedSessionToken;

  const storedLinks = new Map<string, { header: { expiresAt: string; [k: string]: unknown }; signature: unknown; body: string }>();
  let linksSeq = 0;
  const nextLinkId = () => `baaaaaaaaaaaaaaaaaaaaaaaa${String.fromCharCode(97 + (linksSeq++))}`;
  let linksServer: ReturnType<typeof Bun.serve>;

  const localLinksFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const localUrl = `http://127.0.0.1:${linksServer.port}${url.pathname}${url.search}`;
    return globalThis.fetch(localUrl, init);
  }) as typeof fetch;

  beforeAll(async () => {
    const directory = process.env.OPENKEY_SESSION_FORWARDING_DIR!;
    linksServer = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === '/v1/links' && req.method === 'POST') {
          const payload = await req.json() as { header: { expiresAt: string; [k: string]: unknown }; signature: unknown; body: string };
          const id = nextLinkId();
          storedLinks.set(id, payload);
          return Response.json({ id, expiresAt: payload.header.expiresAt }, { status: 201 });
        }
        const match = /^\/v1\/links\/([a-z2-7]{26})$/.exec(url.pathname);
        if (match && req.method === 'GET') {
          const found = storedLinks.get(match[1]!);
          if (!found) return new Response('{"error":"not_found"}', { status: 404 });
          return new Response(Buffer.from(found.body, 'base64url'), {
            status: 200,
            headers: {
              'content-type': 'application/octet-stream',
              'x-link-record': Buffer.from(canonical({ header: found.header, signature: found.signature })).toString('base64url'),
            },
          });
        }
        return new Response('{"error":"not_found"}', { status: 404 });
      },
    });
    process.env.APPROVAL_LINKS_LOCAL_TRANSPORT = `http://127.0.0.1:${linksServer.port}`;

    const database = new PGlite(join(directory, 'db'));
    try {
      const migrations = (await readdir(join(ROOT, 'packages/db/prisma/migrations'), { withFileTypes: true }))
        .filter((entry) => entry.isDirectory())
        .map((entry) => entry.name)
        .sort();
      for (const migration of migrations) {
        await database.exec(await readFile(join(ROOT, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
      }
    } finally {
      await database.close();
    }

    process.env.DATABASE_URL = `pglite:${join(directory, 'db')}`;
    delete process.env.OPENKEY_DATABASE_SCHEMA;

    const authMod = await import('../auth');
    prisma = authMod.prisma;
    const ctx = await authMod.auth.$context;
    sessionCookieName = ctx.authCookies.sessionToken.name;
    authSecret = ctx.secret;
    termsRelease = (await import('../services/terms')).termsRelease;
    signedSessionToken = (await import('../services/session-token')).signedSessionToken;
    app = (await import('../index')).default;
  }, 120_000);

  afterAll(async () => {
    setSystemTime();
    linksServer?.stop(true);
    await prisma?.$disconnect();
  });

  beforeEach(async () => {
    storedLinks.clear();
    await prisma.approvalRequest.deleteMany();
  });

  afterEach(() => {
    setSystemTime();
  });

  async function seedUserAndSession(createdDaysAgo: number, expiresInDays: number) {
    const userId = randomUUID();
    await prisma.user.create({
      data: { id: userId, email: `${userId}@example.test`, name: 'Session Test', emailVerified: true },
    });
    const rel = termsRelease();
    if (rel?.version && rel.textSha256) {
      await prisma.termsAcceptance.create({
        data: {
          id: randomUUID(),
          userId,
          documentId: 'terms',
          version: rel.version,
          textSha256: rel.textSha256,
          surface: 'web',
          appVersion: 'test',
        },
      });
    }
    const token = randomBytes(32).toString('base64url');
    const sessionId = randomUUID();
    const createdAt = new Date(NOW.getTime() - createdDaysAgo * DAY);
    await prisma.session.create({
      data: {
        id: sessionId,
        userId,
        token,
        createdAt,
        updatedAt: createdAt,
        expiresAt: new Date(NOW.getTime() + expiresInDays * DAY),
      },
    });
    const cookie = (await serializeSignedCookie(sessionCookieName, token, authSecret)).split(';')[0]!;
    const bearer = await signedSessionToken(token, authSecret);
    return { userId, sessionId, createdAt, cookie, bearer };
  }

  function maxAgeFrom(response: Response): number | undefined {
    const header = response.headers.get('set-cookie') ?? '';
    const match = /Max-Age=(-?\d+)/i.exec(header);
    return match ? Number(match[1]) : undefined;
  }

  const expiryOf = async (id: string) =>
    (await prisma.session.findUnique({ where: { id } }))?.expiresAt.getTime();

  async function makeSignedRequest() {
    const pair = generateKeyPairSync('ed25519');
    const jwk = pair.publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string };
    const issuer = signerFromJwk(pair.privateKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string });
    const relay = await crypto.subtle.exportKey(
      'jwk',
      (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])).publicKey,
    );
    const created = await createApprovalRequest({
      issuerKey: issuer,
      apiOrigin: 'https://api.tinycloud.xyz',
      openkeyOrigin: 'https://openkey.so',
      fetch: localLinksFetch,
      request: {
        issuer: issuer.did,
        requestVersion: 1,
        targetDid: issuer.did,
        targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
        nodeOrigin: 'https://node.tinycloud.xyz',
        permissions: [{ service: 'tinycloud.kv', space: 'default', path: 'notes/', actions: ['tinycloud.kv/get'] }],
        grantLifetimeSeconds: 30 * 86_400,
        resultEncryptionPublicJwk: { kty: 'EC', crv: 'P-256', x: relay.x!, y: relay.y! },
      },
    });
    const url = new URL(created.link);
    return { id: created.id, reference: url.pathname + url.hash };
  }

  test('POST /api/approval-requests/:id/load refreshes DB expiry and forwards capped Set-Cookie', async () => {
    setSystemTime(NOW);
    const young = await seedUserAndSession(2, 5);
    const req1 = await makeSignedRequest();

    const resYoung = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req1.id}/load`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: young.cookie },
      body: JSON.stringify({ reference: req1.reference }),
    }));
    expect(resYoung.status).toBe(200);
    expect(await expiryOf(young.sessionId)).toBe(NOW.getTime() + 7 * DAY);
    expect(resYoung.headers.get('set-cookie')).toContain(`${sessionCookieName}=`);
    expect(maxAgeFrom(resYoung)).toBe(7 * 24 * 60 * 60);

    const aged = await seedUserAndSession(29, 3);
    const req2 = await makeSignedRequest();
    const resAged = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req2.id}/load`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: aged.cookie },
      body: JSON.stringify({ reference: req2.reference }),
    }));
    expect(resAged.status).toBe(200);
    expect(await expiryOf(aged.sessionId)).toBe(aged.createdAt.getTime() + 30 * DAY);
    expect(await expiryOf(aged.sessionId)).toBe(NOW.getTime() + DAY);
    expect(maxAgeFrom(resAged)).toBe(24 * 60 * 60);
  });

  test('requireSession routes forward Set-Cookie for cookies, and refresh DB without Set-Cookie for bearers', async () => {
    setSystemTime(NOW);
    const cookieUser = await seedUserAndSession(2, 5);
    const resCookie = await app.fetch(new Request(`${API_ORIGIN}/api/keys`, {
      headers: { origin: WEB_ORIGIN, cookie: cookieUser.cookie },
    }));
    expect(resCookie.status).toBe(200);
    expect(await expiryOf(cookieUser.sessionId)).toBe(NOW.getTime() + 7 * DAY);
    expect(resCookie.headers.get('set-cookie')).toContain(`${sessionCookieName}=`);
    expect(maxAgeFrom(resCookie)).toBe(7 * 24 * 60 * 60);

    const bearerUser = await seedUserAndSession(2, 5);
    const resBearer = await app.fetch(new Request(`${API_ORIGIN}/api/keys`, {
      headers: { origin: WEB_ORIGIN, authorization: `Bearer ${bearerUser.bearer}` },
    }));
    expect(resBearer.status).toBe(200);
    expect(await expiryOf(bearerUser.sessionId)).toBe(NOW.getTime() + 7 * DAY);
    expect(resBearer.headers.get('set-cookie')).toBeNull();
  });

  test('read-only optional session checks do not advance DB expiry without Set-Cookie', async () => {
    setSystemTime(NOW);
    const user = await seedUserAndSession(2, 5);
    const before = await expiryOf(user.sessionId);

    const consentRead = await app.fetch(new Request(`${API_ORIGIN}/api/biometrics/consent-links/bcl_nonexistent`, {
      headers: { origin: WEB_ORIGIN, cookie: user.cookie },
    }));
    expect(consentRead.status).toBe(404);
    expect(consentRead.headers.get('set-cookie')).toBeNull();
    expect(await expiryOf(user.sessionId)).toBe(before);

    // Subsequent /get-session still sees the session due for refresh and updates both DB and cookie.
    const getSession = await app.fetch(new Request(`${API_ORIGIN}/api/auth/get-session`, {
      headers: { origin: WEB_ORIGIN, cookie: user.cookie },
    }));
    expect(getSession.status).toBe(200);
    expect(await expiryOf(user.sessionId)).toBe(NOW.getTime() + 7 * DAY);
    expect(getSession.headers.get('set-cookie')).toContain(`${sessionCookieName}=`);
    expect(maxAgeFrom(getSession)).toBe(7 * 24 * 60 * 60);
  });

  test('POST /api/passkey/verify-authentication forwards session Set-Cookie without challenge cookies', async () => {
    const userId = randomUUID();
    await prisma.user.create({
      data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true },
    });
    const passkey = await createSoftPasskey(prisma, userId, false, WEB_ORIGIN);

    const optionsRes = await app.fetch(new Request(`${API_ORIGIN}/api/passkey/generate-authenticate-options`, {
      method: 'POST',
      headers: { origin: WEB_ORIGIN, 'content-type': 'application/json' },
      body: '{}',
    }));
    expect(optionsRes.status).toBe(200);
    const { challengeToken, ...options } = await optionsRes.json() as PublicKeyCredentialRequestOptionsJSON & { challengeToken: string };

    const verifyRes = await app.fetch(new Request(`${API_ORIGIN}/api/passkey/verify-authentication`, {
      method: 'POST',
      headers: { origin: WEB_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ response: passkey.assert(options, { userVerified: true }), challengeToken }),
    }));
    expect(verifyRes.status, await verifyRes.clone().text()).toBe(200);
    const body = await verifyRes.json() as { sessionToken?: string };
    expect(typeof body.sessionToken).toBe('string');

    const cookies = verifyRes.headers.getSetCookie();
    expect(cookies.some((cookie) => cookie.startsWith(`${sessionCookieName}=`))).toBe(true);
    expect(cookies.some((cookie) => cookie.includes('better-auth-passkey'))).toBe(false);
  });
}
