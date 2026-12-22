import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { serializeSignedCookie } from 'better-call';
import { createApprovalRequest, signerFromJwk } from '@tinycloud/share-envelope/links';
import type { PrismaClient } from '@openkey/db';
import { startFakeTinyCloudNode, type FakeTinyCloudNode } from './fake-tinycloud-node';

const ROOT = resolve(import.meta.dir, '../../../..');
const WEB_ORIGIN = 'http://localhost:5179';
const API_ORIGIN = 'http://localhost:3325';
const NODE_ORIGIN = 'https://node.tinycloud.xyz';
const DAY = 86_400;

const canonical = (value: unknown): string => Array.isArray(value)
  ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object'
    ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}`
    : JSON.stringify(value);

if (process.env.OPENKEY_LOAD_BOOTSTRAP_CHILD !== '1') {
  test('/load parallel authenticated bootstrap and CORS preflight caching', async () => {
    const directory = await mkdtemp('/var/tmp/openkey-load-bootstrap-');
    try {
      const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
        cwd: ROOT,
        env: {
          ...process.env,
          OPENKEY_LOAD_BOOTSTRAP_CHILD: '1',
          OPENKEY_TEST_REAL_TERMS_RELEASE: '1',
          OPENKEY_LOAD_BOOTSTRAP_DIR: directory,
          HOME: directory,
          TMPDIR: directory,
          NODE_ENV: 'test',
          TEE_MODE: 'development',
          BETTER_AUTH_URL: API_ORIGIN,
          BETTER_AUTH_SECRET: randomBytes(48).toString('base64url'),
          WEBAUTHN_ORIGIN: WEB_ORIGIN,
          WEBAUTHN_RP_ID: 'localhost',
          CORS_ORIGIN: WEB_ORIGIN,
          APPROVAL_RESULT_RETENTION_SECONDS: '600',
          TINYCLOUD_BOOTSTRAP_ON_SIGN: 'off',
          OPENKEY_RENEWAL_LEASES: 'enabled',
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
  let recordTermsAcceptance: typeof import('../services/terms').recordTermsAcceptance;
  let termsRelease: typeof import('../services/terms').termsRelease;
  let generatePrivateKey: typeof import('@openkey/tee').generatePrivateKey;
  let getAddressFromPrivateKey: typeof import('@openkey/tee').getAddressFromPrivateKey;
  let seal: typeof import('@openkey/tee').seal;
  let createTeeClient: typeof import('@openkey/tee').createTeeClient;

  const storedLinks = new Map<string, { header: { expiresAt: string; [k: string]: unknown }; signature: unknown; body: string }>();
  let linksSeq = 0;
  const nextLinkId = () => `aaaaaaaaaaaaaaaaaaaaaaaaa${String.fromCharCode(97 + (linksSeq++))}`;
  let linksServer: ReturnType<typeof Bun.serve>;
  let node: FakeTinyCloudNode;
  const realFetch = globalThis.fetch;

  const localLinksFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const localUrl = `http://127.0.0.1:${linksServer.port}${url.pathname}${url.search}`;
    return globalThis.fetch(localUrl, init);
  }) as typeof fetch;

  beforeAll(async () => {
    const directory = process.env.OPENKEY_LOAD_BOOTSTRAP_DIR!;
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

    // Approving activates the session on the request's node: the local stand-in answers for it.
    node = startFakeTinyCloudNode();
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.hostname === '127.0.0.1') return realFetch(input, init);
      if (url.origin !== NODE_ORIGIN) throw new Error(`unexpected request to ${url.origin}`);
      return realFetch(`${node.url}${url.pathname}${url.search}`, input instanceof Request ? input : init);
    }) as typeof fetch;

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

    const tee = await import('@openkey/tee');
    generatePrivateKey = tee.generatePrivateKey;
    getAddressFromPrivateKey = tee.getAddressFromPrivateKey;
    seal = tee.seal;
    createTeeClient = tee.createTeeClient;

    const authMod = await import('../auth');
    prisma = authMod.prisma;
    const ctx = await authMod.auth.$context;
    sessionCookieName = ctx.authCookies.sessionToken.name;
    authSecret = ctx.secret;
    const termsMod = await import('../services/terms');
    recordTermsAcceptance = termsMod.recordTermsAcceptance;
    termsRelease = termsMod.termsRelease;
    app = (await import('../index')).default;
  }, 120_000);

  afterAll(async () => {
    globalThis.fetch = realFetch;
    linksServer?.stop(true);
    node?.stop();
    await prisma?.$disconnect();
  });

  beforeEach(async () => {
    storedLinks.clear();
    node.sessionPosts.length = 0;
    await prisma.approvalRequest.deleteMany();
  });

  async function seedUser(opts: { acceptTerms?: boolean; keys?: number; reviewer?: boolean } = {}) {
    let userId = randomUUID();
    let email = opts.reviewer ? 'openai-review@tinycloud.xyz' : `${userId}@example.test`;
    const existingReviewer = opts.reviewer
      ? await prisma.reviewerAccount.findUnique({ where: { store: 'openai' } })
      : null;
    if (existingReviewer?.userId) {
      userId = existingReviewer.userId;
      email = existingReviewer.email;
    } else {
      await prisma.user.create({ data: { id: userId, email, emailVerified: true } });
    }
    if (opts.acceptTerms !== false) {
      await prisma.termsAcceptance.createMany({
        data: [{
          id: randomUUID(),
          userId,
          documentId: 'terms',
          version: termsRelease()!.version,
          textSha256: termsRelease()!.textSha256,
          surface: 'web',
          appVersion: 'test',
        }],
        skipDuplicates: true,
      });
    }
    const keys: Array<{ id: string; address: string }> = [];
    const keyCount = opts.keys ?? 1;
    for (let i = 0; i < keyCount; i++) {
      const privateKey = generatePrivateKey();
      const address = getAddressFromPrivateKey(privateKey);
      const sealingContext = randomBytes(32).toString('base64url');
      const sealingKey = await createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
      const created = await prisma.ethereumKey.create({
        data: {
          userId,
          address,
          publicKey: `0x0${i + 1}`,
          sealedBlob: await seal(privateKey, sealingKey),
          sealingContext,
          keyType: 'MANAGED',
          keyIndex: i,
          isCanonicalTinyCloud: i === 0,
        },
      });
      keys.push({ id: created.id, address: created.address });
    }
    let reviewerEpoch: number | undefined;
    if (opts.reviewer) {
      const { installReviewer } = await import('../services/reviewer-accounts');
      await prisma.reviewerAccount.update({
        where: { store: 'openai' },
        data: {
          userId,
          clientId: 'reviewer-client',
          redirectUri: 'https://chatgpt.com/connector_platform_oauth_redirect',
          resource: 'https://mcp.tinycloud.xyz/chatgpt/mcp',
          callbackUri: 'https://mcp.tinycloud.xyz/chatgpt/connect/callback',
          nodeHost: NODE_ORIGIN,
          keyId: keys[0]!.id,
          spaceId: `tinycloud:pkh:eip155:1:${keys[0]!.address}:default`,
          seededAt: new Date(),
        },
      });
      await installReviewer(prisma, 'openai', Buffer.alloc(32, 7).toString('base64url'));
      const active = await prisma.reviewerAccount.findUniqueOrThrow({ where: { store: 'openai' } });
      reviewerEpoch = active.installEpoch;
    }
    const token = randomBytes(32).toString('base64url');
    await prisma.session.create({
      data: {
        id: randomUUID(),
        userId,
        token,
        expiresAt: new Date(Date.now() + 3_600_000),
        ...(reviewerEpoch !== undefined ? { reviewerEpoch } : {}),
      },
    });
    const cookie = (await serializeSignedCookie(sessionCookieName, token, authSecret)).split(';')[0]!;
    return { userId, email, keys, cookie };
  }

  async function makeSignedRequest(opts: { ownerAddress?: string; purpose?: 'standing' | 'task'; withRenewal?: boolean; nodeOrigin?: string; resultDelivery?: 'code' } = {}) {
    const pair = generateKeyPairSync('ed25519');
    const jwk = pair.publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string };
    const issuer = signerFromJwk(pair.privateKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string });
    const relay = await crypto.subtle.exportKey('jwk', (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])).publicKey);
    const space = opts.ownerAddress
      ? `tinycloud:pkh:eip155:1:${opts.ownerAddress}:default`
      : 'default';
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
        nodeOrigin: opts.nodeOrigin ?? NODE_ORIGIN,
        permissions: [{ service: 'tinycloud.kv', space, path: 'notes/', actions: ['tinycloud.kv/get'] }],
        grantLifetimeSeconds: 30 * DAY,
        resultEncryptionPublicJwk: { kty: 'EC', crv: 'P-256', x: relay.x!, y: relay.y! },
        ...(opts.purpose ? { purpose: opts.purpose } : {}),
        ...(opts.withRenewal === false ? {} : { renewal: { version: 1, leaseLifetimeSeconds: 365 * DAY } }),
        ...(opts.resultDelivery ? { resultDelivery: opts.resultDelivery } : {}),
      },
    });
    const url = new URL(created.link);
    return {
      id: created.id,
      reference: url.pathname + url.hash,
      targetJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
    };
  }

  describe('POST /api/approval-requests/:id/load bootstrap', () => {
    test('signed-out /load returns null session/terms bootstrap and no-store cache control', async () => {
      const req = await makeSignedRequest({ purpose: 'standing' });
      const res = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WEB_ORIGIN },
        body: JSON.stringify({ reference: req.reference }),
      }));
      expect(res.status).toBe(200);
      expect(res.headers.get('cache-control')).toContain('no-store');
      const data = await res.json() as { bootstrap?: { session: unknown; terms: unknown } };
      expect(data.bootstrap).toEqual({ session: null, terms: null });
    });

    test('disallowed origin receives no bootstrap credentials', async () => {
      const user = await seedUser();
      const req = await makeSignedRequest({ ownerAddress: user.keys[0]!.address, purpose: 'standing' });
      const res = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://evil.example', cookie: user.cookie },
        body: JSON.stringify({ reference: req.reference }),
      }));
      expect(res.status).toBe(200);
      const data = await res.json() as { bootstrap?: unknown; request?: unknown };
      expect(data.request).toBeDefined();
      expect(data.bootstrap).toBeUndefined();
    });

    test('signed-in user owing Terms gets session + terms only (no keys or prepared)', async () => {
      const user = await seedUser({ acceptTerms: false, keys: 1 });
      const req = await makeSignedRequest({ ownerAddress: user.keys[0]!.address, purpose: 'standing' });
      const res = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie },
        body: JSON.stringify({ reference: req.reference }),
      }));
      expect(res.status).toBe(200);
      const data = await res.json() as {
        bootstrap?: { session?: { user: { id: string } }; terms?: { requiresAcceptance: boolean }; keys?: unknown; prepared?: unknown };
      };
      expect(data.bootstrap?.session?.user.id).toBe(user.userId);
      expect(data.bootstrap?.terms?.requiresAcceptance).toBe(true);
      expect(data.bootstrap?.keys).toBeUndefined();
      expect(data.bootstrap?.prepared).toBeUndefined();
    });

    test('signed-in reviewer gets session + terms only (no keys or prepared)', async () => {
      const user = await seedUser({ acceptTerms: true, keys: 1, reviewer: true });
      const req = await makeSignedRequest({ purpose: 'standing' });
      const res = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie },
        body: JSON.stringify({ reference: req.reference }),
      }));
      expect(res.status).toBe(200);
      const data = await res.json() as {
        bootstrap?: { session?: { user: { id: string } }; terms?: { requiresAcceptance: boolean }; keys?: unknown; prepared?: unknown };
      };
      expect(data.bootstrap?.session?.user.id).toBe(user.userId);
      expect(data.bootstrap?.terms?.requiresAcceptance).toBe(false);
      expect(data.bootstrap?.keys).toBeUndefined();
      expect(data.bootstrap?.prepared).toBeUndefined();
    });

    test('1 matching key on standing link hydrates prepared preview + bound renewal and finite bootstrap approves via POST /api/delegate', async () => {
      const user = await seedUser({ acceptTerms: true, keys: 1 });
      const standingReq = await makeSignedRequest({ ownerAddress: user.keys[0]!.address, purpose: 'standing', withRenewal: true });
      const loadRes = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${standingReq.id}/load`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie },
        body: JSON.stringify({ reference: standingReq.reference }),
      }));
      expect(loadRes.status).toBe(200);
      const loaded = await loadRes.json() as {
        bootstrap?: {
          session?: { user: { id: string } };
          terms?: { requiresAcceptance: boolean };
          keys?: Array<{ id: string }>;
          preparedKeyId?: string | null;
          preparedRenewal?: { choice: string; leaseLifetimeSeconds?: number } | null;
          prepared?: {
            prepared: { siwe: string; spaceId: string; jwk: unknown };
            authorizationContext: { token: string };
            selectedActionKeys: string[];
          } | null;
        };
      };
      expect(loaded.bootstrap?.session?.user.id).toBe(user.userId);
      expect(loaded.bootstrap?.terms?.requiresAcceptance).toBe(false);
      expect(loaded.bootstrap?.keys).toHaveLength(1);
      expect(loaded.bootstrap?.preparedKeyId).toBe(user.keys[0]!.id);
      expect(loaded.bootstrap?.preparedRenewal).toEqual({ choice: 'leased', leaseLifetimeSeconds: 90 * DAY });
      expect(typeof loaded.bootstrap?.prepared?.prepared.siwe).toBe('string');
      expect(typeof loaded.bootstrap?.prepared?.authorizationContext.token).toBe('string');

      // Also verify an authorizationContext.token minted directly inside /load is accepted by POST /api/delegate without /prepare.
      const finiteReq = await makeSignedRequest({ ownerAddress: user.keys[0]!.address, purpose: 'task', withRenewal: false });
      const finiteLoadRes = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${finiteReq.id}/load`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie },
        body: JSON.stringify({ reference: finiteReq.reference }),
      }));
      expect(finiteLoadRes.status).toBe(200);
      const finiteLoaded = await finiteLoadRes.json() as {
        request: { nodeOrigin: string; permissions: unknown[] };
        bootstrap?: {
          preparedKeyId?: string | null;
          preparedRenewal?: unknown;
          prepared?: {
            prepared: { siwe: string; spaceId: string; jwk: unknown };
            authorizationContext: { token: string };
            selectedActionKeys: string[];
          } | null;
        };
      };
      expect(finiteLoaded.bootstrap?.preparedRenewal ?? null).toBeNull();
      const approveRes = await app.fetch(new Request(`${API_ORIGIN}/api/delegate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie },
        body: JSON.stringify({
          keyId: finiteLoaded.bootstrap!.preparedKeyId,
          jwk: finiteReq.targetJwk,
          host: finiteLoaded.request.nodeOrigin,
          permissions: finiteLoaded.request.permissions,
          approvalRequestId: finiteReq.id,
          protocolVersion: 1,
          prepared: finiteLoaded.bootstrap!.prepared!.prepared,
          authorizationContextToken: finiteLoaded.bootstrap!.prepared!.authorizationContext.token,
          selectedActionIds: finiteLoaded.bootstrap!.prepared!.selectedActionKeys,
        }),
      }));
      expect(approveRes.status, await approveRes.clone().text()).toBe(200);
      const saved = await prisma.approvalRequest.findUniqueOrThrow({ where: { id: finiteReq.id } });
      expect(saved.delegationExpiresAt).not.toBeNull();
      expect(node.sessionPosts.length).toBeGreaterThan(0);
    });

    test('a request for another node is not offered renewal: the prepared preview is finite and a lease is refused', async () => {
      const user = await seedUser({ acceptTerms: true, keys: 1 });
      const req = await makeSignedRequest({ ownerAddress: user.keys[0]!.address, purpose: 'standing', withRenewal: true, nodeOrigin: 'https://node.example.test' });
      const headers = { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie };
      const res = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, { method: 'POST', headers, body: JSON.stringify({ reference: req.reference }) }));
      expect(res.status).toBe(200);
      const data = await res.json() as {
        renewalAvailable: boolean; request: { nodeOrigin: string; permissions: unknown[] };
        bootstrap?: { preparedRenewal?: unknown; prepared?: { prepared: { siwe: string } } | null };
      };
      expect(data.renewalAvailable).toBe(false);
      expect(typeof data.bootstrap?.prepared?.prepared.siwe).toBe('string');
      expect(data.bootstrap?.preparedRenewal).toEqual({ choice: 'finite' });

      const prepare = (renewal?: unknown) => app.fetch(new Request(`${API_ORIGIN}/api/delegate/prepare`, { method: 'POST', headers, body: JSON.stringify({
        keyId: user.keys[0]!.id, jwk: req.targetJwk, host: data.request.nodeOrigin, prefix: 'default', permissions: data.request.permissions,
        approvalRequestId: req.id, expiry: `${30 * DAY}s`, ...(renewal ? { renewal } : {}),
      }) }));
      // The page shows no box, so it sends no choice.
      const finite = await prepare();
      expect(finite.status, await finite.clone().text()).toBe(200);
      const leased = await prepare({ choice: 'leased', leaseLifetimeSeconds: 90 * DAY });
      expect(leased.status).toBe(400);
      expect(await leased.json()).toMatchObject({ code: 'renewal_disabled' });
    });

    test('a real signed resultDelivery: "code" link flows through /load and approves with an approval code', async () => {
      const user = await seedUser({ acceptTerms: true, keys: 1 });
      const req = await makeSignedRequest({
        ownerAddress: user.keys[0]!.address,
        purpose: 'standing',
        withRenewal: false,
        resultDelivery: 'code',
      });
      const headers = { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie };
      const res = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ reference: req.reference }),
      }));
      expect(res.status).toBe(200);
      const data = await res.json() as {
        request: { nodeOrigin: string; permissions: unknown[]; resultDelivery?: unknown };
        bootstrap?: {
          preparedKeyId?: string | null;
          prepared?: {
            prepared: { siwe: string; spaceId: string; jwk: unknown };
            authorizationContext: { token: string };
            selectedActionKeys: string[];
          } | null;
        };
      };
      expect(data.request.resultDelivery).toBe('code');
      expect(data.bootstrap?.preparedKeyId).toBe(user.keys[0]!.id);
      expect(typeof data.bootstrap?.prepared?.prepared.siwe).toBe('string');
      expect(typeof data.bootstrap?.prepared?.authorizationContext.token).toBe('string');

      const stored = await prisma.approvalRequest.findUniqueOrThrow({ where: { id: req.id } });
      expect((stored.request as { resultDelivery?: unknown }).resultDelivery).toBe('code');

      const reloadRes = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ reference: req.reference }),
      }));
      expect(reloadRes.status).toBe(200);
      const reloaded = await reloadRes.json() as { request: { resultDelivery?: unknown } };
      expect(reloaded.request.resultDelivery).toBe('code');

      const approveRes = await app.fetch(new Request(`${API_ORIGIN}/api/delegate`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          keyId: data.bootstrap!.preparedKeyId,
          jwk: req.targetJwk,
          host: data.request.nodeOrigin,
          permissions: data.request.permissions,
          approvalRequestId: req.id,
          protocolVersion: 1,
          prepared: data.bootstrap!.prepared!.prepared,
          authorizationContextToken: data.bootstrap!.prepared!.authorizationContext.token,
          selectedActionIds: data.bootstrap!.prepared!.selectedActionKeys,
        }),
      }));
      expect(approveRes.status, await approveRes.clone().text()).toBe(200);
      expect(node.sessionPosts.length).toBeGreaterThan(0);
      const approved = await approveRes.json() as { approvalCode?: { code: string; expiresAt: string } };
      expect(approved.approvalCode?.code).toMatch(/^[A-Z2-7]{4}-[A-Z2-7]{4}$/);
      expect(Number.isFinite(Date.parse(approved.approvalCode!.expiresAt))).toBe(true);

      const plainReq = await makeSignedRequest({
        ownerAddress: user.keys[0]!.address,
        purpose: 'task',
        withRenewal: false,
      });
      const plainRes = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${plainReq.id}/load`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ reference: plainReq.reference }),
      }));
      expect(plainRes.status).toBe(200);
      const plainData = await plainRes.json() as { request: Record<string, unknown> };
      expect('resultDelivery' in plainData.request).toBe(false);
    });

    test('2 keys without pinned owner returns keys and prepared: null', async () => {
      const user = await seedUser({ acceptTerms: true, keys: 2 });
      const req = await makeSignedRequest({ purpose: 'standing' });
      const res = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${req.id}/load`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, cookie: user.cookie },
        body: JSON.stringify({ reference: req.reference }),
      }));
      expect(res.status).toBe(200);
      const data = await res.json() as {
        bootstrap?: { keys?: unknown[]; prepared?: unknown; preparedKeyId?: unknown };
      };
      expect(data.bootstrap?.keys).toHaveLength(2);
      expect(data.bootstrap?.prepared).toBeNull();
      expect(data.bootstrap?.preparedKeyId).toBeNull();
    });

    test('OPTIONS preflight returns Access-Control-Max-Age: 86400', async () => {
      for (const path of ['/api/approval-requests/aaaaaaaaaaaaaaaaaaaaaaaaaa/load', '/api/delegate/prepare']) {
        const res = await app.fetch(new Request(`${API_ORIGIN}${path}`, {
          method: 'OPTIONS',
          headers: {
            origin: WEB_ORIGIN,
            'access-control-request-method': 'POST',
            'access-control-request-headers': 'content-type',
          },
        }));
        expect(res.headers.get('access-control-max-age')).toBe('86400');
      }
    });
  });
}
