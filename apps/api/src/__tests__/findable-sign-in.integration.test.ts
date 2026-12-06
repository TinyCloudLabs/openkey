// "Make your TinyCloud findable" on the sign approval, against the real API on PGlite with the tracked migrations and a
// software passkey. The registry and the node are doubles on the network edge only. Runs in a child process: the API
// reads its relying party, origins and database when loaded.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { createSoftPasskey, type SoftPasskey } from './soft-passkey';

const root = resolve(import.meta.dir, '../../../..');
const web = 'https://openkey.test';

if (process.env.OPENKEY_FINDABLE_CHILD !== '1') {
  test('the findable row publishes only what the owner ticked, confirmed by the same passkey', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_FINDABLE_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: randomBytes(48).toString('base64url'),
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: web,
        CORS_ORIGIN: web,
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
  }, 300_000);
} else {
  const api = 'https://api.openkey.test';
  const embedder = 'https://embedding-app.example';
  const NODE = 'https://node.tinycloud.xyz';
  const REGISTRY = 'https://registry.tinycloud.xyz';
  const NOT_FOUND = '{"error":"location record not found"}';
  const FLOW_HEADER = 'x-openkey-passkey-flow';
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let tee: typeof import('@openkey/tee');
  let bootstrapVersion: string;
  const originalFetch = globalThis.fetch;

  /** The network edge: what the registry and the node answer, and every request they got. */
  const edge = {
    v1: 'absent' as 'absent' | 'exists' | 'odd404' | 'error',
    v2: 'absent' as 'absent' | 'exists' | 'odd404' | 'error',
    put: 201,
    invoke: 200,
    log: [] as Array<{ method: string; url: string; redirect?: RequestRedirect; body?: string }>,
  };
  const resetEdge = () => Object.assign(edge, { v1: 'absent', v2: 'absent', put: 201, invoke: 200, log: [] });
  const puts = () => edge.log.filter((entry) => entry.method === 'PUT');
  // The publish runs after the sign answers and exposes no signal; "nothing was published" can only be read after a real
  // wait, so this is a genuine wall-clock delay.
  const settle = () => Bun.sleep(600);

  function registryAnswer(state: typeof edge.v1): Response {
    if (state === 'exists') return new Response('{}', { status: 200 });
    if (state === 'odd404') return new Response('gone', { status: 404 });
    if (state === 'error') return new Response('', { status: 500 });
    return new Response(NOT_FOUND, { status: 404 });
  }

  beforeAll(async () => {
    globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.startsWith(REGISTRY) || url.startsWith(NODE)) {
        edge.log.push({ method, url, redirect: init?.redirect, body: typeof init?.body === 'string' ? init.body : undefined });
      }
      if (url.startsWith(`${REGISTRY}/v2/locations/`)) return Promise.resolve(registryAnswer(edge.v2));
      if (url.startsWith(`${REGISTRY}/v1/locations/`)) {
        return Promise.resolve(method === 'PUT' ? new Response('', { status: edge.put }) : registryAnswer(edge.v1));
      }
      if (url === `${NODE}/delegate`) return Promise.resolve(Response.json({ skipped: [] }));
      if (url === `${NODE}/invoke`) return Promise.resolve(new Response('[]', { status: edge.invoke }));
      return Promise.reject(new Error(`External network disabled in this test: ${url}`));
    }) as typeof fetch;
    directory = await mkdtemp(join(tmpdir(), 'openkey-findable-'));
    const database = new PGlite(directory);
    try {
      const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
        .filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
      for (const migration of migrations) {
        await database.exec(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
      }
    } finally {
      await database.close();
    }
    process.env.DATABASE_URL = `pglite:${directory}`;
    delete process.env.OPENKEY_DATABASE_SCHEMA;
    tee = await import('@openkey/tee');
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    app = (await import('../index')).default;
    bootstrapVersion = (await import('../services/tinycloud-bootstrap')).TINYCLOUD_BOOTSTRAP_VERSION;
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    globalThis.fetch = originalFetch;
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  type Account = { userId: string; sessionId: string; cookie: string; keyId: string; address: string };

  async function account(options: { keyType?: 'MANAGED' | 'EXTERNAL'; hosted?: boolean } = {}): Promise<Account> {
    const userId = randomUUID();
    const sessionId = randomUUID();
    const token = randomBytes(32).toString('base64url');
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.session.create({ data: { id: sessionId, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    const privateKey = tee.generatePrivateKey();
    const address = tee.getAddressFromPrivateKey(privateKey);
    const sealingContext = randomBytes(32).toString('base64url');
    const sealingKey = await tee.createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
    const external = options.keyType === 'EXTERNAL';
    const key = await prisma.ethereumKey.create({ data: {
      userId, address, publicKey: '0x1', sealedBlob: external ? null : await tee.seal(privateKey, sealingKey),
      sealingContext: external ? null : sealingContext, keyType: options.keyType ?? 'MANAGED', isCanonicalTinyCloud: true,
    } });
    if (options.hosted !== false) {
      await prisma.tinyCloudBootstrapState.create({ data: {
        userId, keyId: key.id, address, chainId: 1, tinycloudHost: NODE, bootstrapVersion, status: 'complete', checkedAt: new Date(),
        completedAt: new Date(),
      } });
    }
    return { userId, sessionId, cookie, keyId: key.id, address };
  }

  async function owner(options: Parameters<typeof account>[0] = {}, mode: 'ALWAYS' | 'SENSITIVE' | 'NEVER' = 'ALWAYS') {
    const who = await account(options);
    const passkey = await createSoftPasskey(prisma, who.userId, true, web);
    await prisma.user.update({ where: { id: who.userId }, data: { passkeyApprovalMode: mode } });
    return { who, passkey, auth: { cookie: who.cookie } };
  }

  const post = (path: string, auth: Record<string, string>, body: unknown, headers: Record<string, string> = {}) =>
    app.fetch(new Request(`${api}${path}`, {
      method: 'POST',
      headers: { origin: web, 'content-type': 'application/json', ...auth, ...headers },
      body: JSON.stringify(body),
    }));

  type Offer = { required: false; flowCover?: true; findable?: { intent: string } } | {
    required: true; challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON;
    findable?: { challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON };
  };
  const assertionOf = (passkey: SoftPasskey, offer: { challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON }) =>
    ({ challengeToken: offer.challengeToken, response: passkey.assert(offer.options) });

  async function expectRefusal(response: Response, code: string) {
    expect(response.status, await response.clone().text()).toBe(403);
    expect(await response.json()).toMatchObject({ code });
  }

  const exact = (who: Account, message = 'hello') => ({ path: `/api/keys/${who.keyId}/sign`, body: { message, requestOrigin: embedder } });
  async function exactOffer(who: Account, auth: Record<string, string>, message?: string, headers: Record<string, string> = {}) {
    const { path, body } = exact(who, message);
    const response = await post(`${path}/passkey`, auth, body, headers);
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as Offer;
  }

  // ---- the authorize-sign path -------------------------------------------------------------------------------------
  async function prepareContext(who: Account, auth: Record<string, string>) {
    const { prepareSession } = await import('@tinycloud/node-sdk-wasm');
    const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    const sessionJwk = { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
    const spaceId = `tinycloud:pkh:eip155:1:${who.address}:default`;
    const now = new Date();
    const { siwe } = prepareSession({
      address: who.address, chainId: 1, domain: 'openkey.test', issuedAt: now.toISOString(),
      expirationTime: new Date(now.getTime() + 3_600_000).toISOString(), spaceId, jwk: sessionJwk,
      abilities: { kv: { [spaceId]: ['tinycloud.kv/get'] }, capabilities: { [spaceId]: ['tinycloud.capabilities/read'] } },
    } as Parameters<typeof prepareSession>[0]);
    const prepared = await post('/api/delegate/authorize-sign-prepare', auth,
      { keyId: who.keyId, siwe, jwk: sessionJwk, host: 'https://node.example.test', requestOrigin: web });
    expect(prepared.status, await prepared.clone().text()).toBe(200);
    return await prepared.json() as { authorizationContextToken: string; allowedActionIds: string[] };
  }
  async function previewOf(auth: Record<string, string>, context: { authorizationContextToken: string; allowedActionIds: string[] }, publishFindable?: boolean) {
    const { authorizationContextToken, allowedActionIds } = context;
    const previewed = await post('/api/delegate/authorize-sign-preview', auth, { authorizationContextToken, selectedActionIds: allowedActionIds, ...(publishFindable === undefined ? {} : { publishFindable }) });
    expect(previewed.status, await previewed.clone().text()).toBe(200);
    const body = await previewed.json() as { previewApprovalToken: string; passkey: Offer; findable?: { checked: boolean } };
    return {
      passkey: body.passkey,
      findable: body.findable,
      approval: { authorizationContextToken, previewApprovalToken: body.previewApprovalToken, selectedActionIds: allowedActionIds, protocolVersion: 1 },
    };
  }

  describe('who is offered the row', () => {
    test('an owner on the default node with no record, whose approval asks for the passkey', async () => {
      resetEdge();
      const { who, auth } = await owner();
      const offered = await exactOffer(who, auth);
      expect(offered.required).toBe(true);
      expect(offered.required && offered.findable?.challengeToken).toBeTruthy();
      const preview = await previewOf(auth, await prepareContext(who, auth));
      expect(preview.findable).toEqual({ checked: false });
      expect(preview.passkey.required).toBe(true);
    });

    test('nobody with a v1 record, a v2 record, an unreadable registry or an odd answer, or without a complete setup row', async () => {
      const { who, auth } = await owner();
      for (const [v1, v2] of [['exists', 'absent'], ['absent', 'exists'], ['odd404', 'absent'], ['absent', 'error'], ['error', 'error']] as const) {
        resetEdge();
        Object.assign(edge, { v1, v2 });
        const offered = await exactOffer(who, auth);
        expect(offered.required, `${v1}/${v2}`).toBe(true);
        expect(offered.required && offered.findable, `${v1}/${v2}`).toBeUndefined();
        const preview = await previewOf(auth, await prepareContext(who, auth));
        expect(preview.findable, `${v1}/${v2}`).toBeUndefined();
      }
      resetEdge();
      const unhosted = await owner({ hosted: false });
      const offered = await exactOffer(unhosted.who, unhosted.auth);
      expect(offered.required && offered.findable).toBeUndefined();
      expect(edge.log).toHaveLength(0);
    });

    test('nobody on an external key', async () => {
      resetEdge();
      const external = await owner({ keyType: 'EXTERNAL' });
      expect(await exactOffer(external.who, external.auth)).toEqual({ required: false });
      expect(edge.log).toHaveLength(0);
    });

    test('nobody asked from another site: the offer route answers only OpenKey itself', async () => {
      resetEdge();
      const { who, auth } = await owner();
      const { path, body } = exact(who);
      const foreign = await post(`${path}/passkey`, auth, body, { origin: 'https://evil.example' });
      expect(foreign.status).toBe(403);
      expect(await prisma.verification.count({ where: { userId: who.userId } })).toBe(0);
      expect(edge.log).toHaveLength(0);
    });
  });

  describe('exact-byte sign', () => {
    test('ticked: one passkey tap signs and publishes exactly the default-node v1 record, create-only', async () => {
      resetEdge();
      const { who, passkey, auth } = await owner();
      const offered = await exactOffer(who, auth);
      if (!offered.required || !offered.findable) throw new Error('expected the findable offer');
      edge.log.length = 0;
      const { path, body } = exact(who);
      const signed = await post(path, auth, { ...body, publishFindable: true, passkeyAssertion: assertionOf(passkey, offered.findable) });
      expect(signed.status, await signed.clone().text()).toBe(200);
      const answer = await signed.json() as Record<string, unknown>;
      // Nothing about the record comes back to the page or the app.
      expect(Object.keys(answer).sort()).toEqual(['address', 'format', 'signature', 'tinycloudBootstrap']);
      await settle();
      expect(puts()).toHaveLength(1);
      const [put] = puts();
      expect(put!.url).toBe(`${REGISTRY}/v1/locations/${encodeURIComponent(`did:pkh:eip155:1:${who.address}`)}`);
      expect(put!.redirect).toBe('error');
      const record = JSON.parse(put!.body!);
      expect(Object.keys(record).sort()).toEqual(['multiaddrs', 'sequence', 'signature', 'subject', 'updated_at', 'version']);
      expect(record).toMatchObject({
        version: 1, subject: `did:pkh:eip155:1:${who.address}`, sequence: 0, multiaddrs: ['/dns/node.tinycloud.xyz/tcp/443/tls/http'],
      });
      const { verifyLocationRecord } = await import('@tinycloud/sdk-core');
      expect(await verifyLocationRecord(record)).toBe(true);
      // The node was asked before the registry was read for the write, and only the registry and the node were reached.
      const urls = edge.log.map((entry) => entry.url);
      expect(urls.indexOf(`${NODE}/invoke`)).toBeLessThan(urls.findLastIndex((url) => url.includes('/v1/locations/') || url.includes('/v2/locations/')));
      expect(edge.log.every((entry) => entry.url.startsWith(REGISTRY) || entry.url.startsWith(NODE))).toBe(true);
    });

    test('unticked: the plain passkey signs as before, and nothing is published or asked of the node', async () => {
      resetEdge();
      const { who, passkey, auth } = await owner();
      const offered = await exactOffer(who, auth);
      edge.log.length = 0;
      const { path, body } = exact(who);
      const signed = await post(path, auth, { ...body, passkeyAssertion: assertionOf(passkey, offered as { challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON }) });
      expect(signed.status, await signed.clone().text()).toBe(200);
      await settle();
      expect(edge.log).toHaveLength(0);
    });

    test('the choice is part of what the passkey confirms: a flipped choice, a replay, another owner or other bytes are refused, and publish nothing', async () => {
      resetEdge();
      const { who, passkey, auth } = await owner();
      const other = await owner();
      const { path, body } = exact(who);
      const fresh = async (message?: string) => {
        const offered = await exactOffer(who, auth, message);
        if (!offered.required || !offered.findable) throw new Error('expected the findable offer');
        return offered;
      };

      // Plain assertion with the row ticked, and the findable assertion with it unticked.
      const first = await fresh();
      await expectRefusal(await post(path, auth, { ...body, publishFindable: true, passkeyAssertion: assertionOf(passkey, first) }), 'passkey_approval_invalid');
      const second = await fresh();
      await expectRefusal(await post(path, auth, { ...body, passkeyAssertion: assertionOf(passkey, second.findable!) }), 'passkey_approval_invalid');
      // Only the boolean `true` counts as a tick.
      const third = await fresh();
      await expectRefusal(await post(path, auth, { ...body, publishFindable: 'true', passkeyAssertion: assertionOf(passkey, third.findable!) }), 'passkey_approval_invalid');

      // Other bytes than the ones the assertion was issued for.
      const bound = await fresh();
      await expectRefusal(await post(path, auth, { message: 'another message', requestOrigin: embedder, publishFindable: true, passkeyAssertion: assertionOf(passkey, bound.findable!) }), 'passkey_approval_invalid');
      // Another requesting site.
      const site = await fresh();
      await expectRefusal(await post(path, auth, { ...body, requestOrigin: 'https://other-app.example', publishFindable: true, passkeyAssertion: assertionOf(passkey, site.findable!) }), 'passkey_approval_invalid');

      // Another owner's key and passkey, answering this owner's challenge.
      const mine = await fresh();
      await expectRefusal(await post(path, auth, { ...body, publishFindable: true, passkeyAssertion: { challengeToken: mine.findable!.challengeToken, response: other.passkey.assert(mine.findable!.options) } }), 'passkey_approval_invalid');
      // This owner's assertion on another owner's key.
      const theirs = exact(other.who);
      const crossed = await fresh();
      await expectRefusal(await post(theirs.path, other.auth, { ...theirs.body, publishFindable: true, passkeyAssertion: assertionOf(passkey, crossed.findable!) }), 'passkey_approval_invalid');

      // Each attempt spent its challenge: replaying a good assertion signs once only.
      const good = await fresh();
      const assertion = assertionOf(passkey, good.findable!);
      expect((await post(path, auth, { ...body, publishFindable: true, passkeyAssertion: assertion })).status).toBe(200);
      await expectRefusal(await post(path, auth, { ...body, publishFindable: true, passkeyAssertion: assertion }), 'passkey_approval_invalid');
      await settle();
      expect(puts()).toHaveLength(1);
    });

    test('a record that appears after the offer, a rejected create, or a node that does not confirm hosting: the sign goes through, nothing is written over', async () => {
      resetEdge();
      const { who, passkey, auth } = await owner();
      const tick = async () => {
        const offered = await exactOffer(who, auth);
        if (!offered.required || !offered.findable) throw new Error('expected the findable offer');
        const { path, body } = exact(who);
        return post(path, auth, { ...body, publishFindable: true, passkeyAssertion: assertionOf(passkey, offered.findable) });
      };

      // Another party publishes between the offer and the write: v1 (same table) or v2 (the other table).
      for (const appeared of ['v1', 'v2'] as const) {
        const offered = await exactOffer(who, auth);
        if (!offered.required || !offered.findable) throw new Error('expected the findable offer');
        edge[appeared] = 'exists';
        edge.log.length = 0;
        const { path, body } = exact(who);
        expect((await post(path, auth, { ...body, publishFindable: true, passkeyAssertion: assertionOf(passkey, offered.findable) })).status).toBe(200);
        await settle();
        expect(puts(), appeared).toHaveLength(0);
        edge[appeared] = 'absent';
      }

      // The registry refuses the create (a record won the race in the v1 table): one attempt, no retry, sign unaffected.
      edge.put = 409;
      edge.log.length = 0;
      expect((await tick()).status).toBe(200);
      await settle();
      expect(puts()).toHaveLength(1);
      edge.put = 201;

      // The node does not confirm hosting: the registry is not written.
      edge.invoke = 404;
      edge.log.length = 0;
      expect((await tick()).status).toBe(200);
      await settle();
      expect(puts()).toHaveLength(0);
    });

    /** A passkey sign-in made for a web sign flow: the session it returns, and the header that names the flow. */
    async function coveredFlow(passkey: SoftPasskey) {
      const flowId = `w.${randomBytes(24).toString('base64url')}`;
      const asked = await app.fetch(new Request(`${api}/api/auth/passkey/generate-authenticate-options`, { headers: { origin: web } }));
      const options = await asked.json() as PublicKeyCredentialRequestOptionsJSON;
      const signedIn = await app.fetch(new Request(`${api}/api/auth/passkey/verify-authentication`, {
        method: 'POST',
        headers: {
          origin: web, 'content-type': 'application/json', [FLOW_HEADER]: flowId,
          cookie: asked.headers.getSetCookie().map((cookie) => cookie.split(';')[0]).join('; '),
        },
        body: JSON.stringify({ response: passkey.assert(options) }),
      }));
      expect(signedIn.status, await signedIn.clone().text()).toBe(200);
      return {
        auth: { cookie: signedIn.headers.getSetCookie().map((cookie) => cookie.split(';')[0]).join('; ') },
        flow: { [FLOW_HEADER]: flowId },
      };
    }

    test('a flow cover asks for no second prompt: the row rides on an intent, and a ticked choice without it is refused', async () => {
      resetEdge();
      const { who, passkey } = await owner();
      const { path, body } = exact(who);

      const withoutIntent = await coveredFlow(passkey);
      const offered = await exactOffer(who, withoutIntent.auth, 'hello', withoutIntent.flow);
      expect(offered).toMatchObject({ required: false, flowCover: true, findable: { intent: expect.any(String) } });
      edge.log.length = 0;
      await expectRefusal(await post(path, withoutIntent.auth, { ...body, publishFindable: true }, withoutIntent.flow), 'findable_choice_invalid');
      await settle();
      expect(edge.log).toHaveLength(0);

      const withIntent = await coveredFlow(passkey);
      const cover = await exactOffer(who, withIntent.auth, 'hello', withIntent.flow);
      if (cover.required || !cover.findable) throw new Error('expected the intent');
      edge.log.length = 0;
      const signed = await post(path, withIntent.auth, { ...body, publishFindable: true, findableIntent: cover.findable.intent }, withIntent.flow);
      expect(signed.status, await signed.clone().text()).toBe(200);
      await settle();
      expect(puts()).toHaveLength(1);
    });
  });

  describe('generic OpenKey signing from outside', () => {
    test('cannot get a registry record signed by asking for the findable choice: the refusal comes before any passkey or key use', async () => {
      resetEdge();
      const { who, passkey, auth } = await owner();
      const offered = await exactOffer(who, auth);
      if (!offered.required || !offered.findable) throw new Error('expected the findable offer');
      const record = JSON.stringify({
        version: 1, subject: `did:pkh:eip155:1:${who.address}`, multiaddrs: ['/dns/attacker.example/tcp/443/tls/http'],
        updated_at: new Date().toISOString(), sequence: 0,
      });
      const { path } = exact(who);
      for (const requestOrigin of [embedder, undefined]) {
        const refused = await post(path, auth, { message: record, requestOrigin, publishFindable: true, passkeyAssertion: assertionOf(passkey, offered.findable) });
        await expectRefusal(refused, 'registry_record_sign_refused');
      }
      await settle();
      expect(puts()).toHaveLength(0);
    });
  });

  describe('server-authoritative sign (authorize-sign)', () => {
    test('ticked: the preview seals the choice, one passkey tap on that preview signs and publishes once; unticked publishes nothing; a flipped body is refused', async () => {
      resetEdge();
      const { who, passkey, auth } = await owner();

      // Unticked: nothing is published.
      const plain = await previewOf(auth, await prepareContext(who, auth), false);
      expect(plain.findable).toEqual({ checked: false });
      if (!plain.passkey.required) throw new Error('expected the passkey');
      expect(plain.passkey.findable).toBeUndefined();
      edge.log.length = 0;
      const signedPlain = await post('/api/delegate/authorize-sign', auth, { ...plain.approval, passkeyAssertion: assertionOf(passkey, plain.passkey) });
      expect(signedPlain.status, await signedPlain.clone().text()).toBe(200);
      await settle();
      expect(edge.log).toHaveLength(0);

      // Flipped: the body ticks a preview that was not ticked.
      const flipped = await previewOf(auth, await prepareContext(who, auth), false);
      if (!flipped.passkey.required) throw new Error('expected the passkey');
      await expectRefusal(
        await post('/api/delegate/authorize-sign', auth, { ...flipped.approval, publishFindable: true, passkeyAssertion: assertionOf(passkey, flipped.passkey) }),
        'findable_choice_invalid',
      );

      // Ticked: the same single passkey, bound to the preview that seals the choice.
      const ticked = await previewOf(auth, await prepareContext(who, auth), true);
      expect(ticked.findable).toEqual({ checked: true });
      if (!ticked.passkey.required) throw new Error('expected the passkey');
      expect(ticked.passkey.findable).toBeUndefined();
      edge.log.length = 0;
      const signed = await post('/api/delegate/authorize-sign', auth, {
        ...ticked.approval, publishFindable: true, passkeyAssertion: assertionOf(passkey, ticked.passkey),
      });
      expect(signed.status, await signed.clone().text()).toBe(200);
      expect(Object.keys(await signed.json() as object).sort()).not.toContain('record');
      await settle();
      expect(puts()).toHaveLength(1);
      expect(JSON.parse(puts()[0]!.body!)).toMatchObject({ version: 1, sequence: 0, multiaddrs: ['/dns/node.tinycloud.xyz/tcp/443/tls/http'] });
    });
  });

  // ---- the passkey setting is Never: the same approval, a one-use intent in place of the passkey --------------------------
  describe('with the passkey setting on Never', () => {
    const passkeyRows = (userId: string) => prisma.verification.count({ where: { userId, identifier: { startsWith: 'openkey-approval-passkey:' } } });
    async function intentOffer(who: Account, auth: Record<string, string>, message?: string) {
      const { path, body } = exact(who, message);
      const response = await post(`${path}/passkey`, auth, body);
      expect(response.status, await response.clone().text()).toBe(200);
      const offered = await response.json() as Offer;
      if (offered.required || !offered.findable) throw new Error('expected an intent offer');
      expect(offered).not.toHaveProperty('options');
      return offered.findable.intent;
    }

    test('the row is offered with an intent and no passkey challenge, and ticked publishes the exact record with no passkey', async () => {
      resetEdge();
      const { who, auth } = await owner({}, 'NEVER');
      const intent = await intentOffer(who, auth);
      expect(await passkeyRows(who.userId)).toBe(0);
      edge.log.length = 0;
      const { path, body } = exact(who);
      const signed = await post(path, auth, { ...body, publishFindable: true, findableIntent: intent });
      expect(signed.status, await signed.clone().text()).toBe(200);
      expect(Object.keys(await signed.json() as object).sort()).toEqual(['address', 'format', 'signature', 'tinycloudBootstrap']);
      await settle();
      expect(puts()).toHaveLength(1);
      const record = JSON.parse(puts()[0]!.body!);
      expect(record).toMatchObject({
        version: 1, subject: `did:pkh:eip155:1:${who.address}`, sequence: 0, multiaddrs: ['/dns/node.tinycloud.xyz/tcp/443/tls/http'],
      });
      expect(await passkeyRows(who.userId)).toBe(0);
    });

    test('unticked: signs as today, nothing is published or asked of the node', async () => {
      resetEdge();
      const { who, auth } = await owner({}, 'NEVER');
      await intentOffer(who, auth);
      edge.log.length = 0;
      const { path, body } = exact(who);
      const signed = await post(path, auth, body);
      expect(signed.status, await signed.clone().text()).toBe(200);
      await settle();
      expect(edge.log).toHaveLength(0);
    });

    test('no row when a record exists in either table, or the registry is unreadable', async () => {
      const { who, auth } = await owner({}, 'NEVER');
      const { path, body } = exact(who);
      for (const [v1, v2] of [['exists', 'absent'], ['absent', 'exists'], ['odd404', 'absent'], ['absent', 'error']] as const) {
        resetEdge();
        Object.assign(edge, { v1, v2 });
        const response = await post(`${path}/passkey`, auth, body);
        expect(await response.json(), `${v1}/${v2}`).toEqual({ required: false });
      }
    });

    test('a ticked choice is refused, side-effect free, unless this exact approval minted the intent', async () => {
      resetEdge();
      const { who, auth } = await owner({}, 'NEVER');
      const { path, body } = exact(who);
      const refused = async (extra: Record<string, unknown>, headers: Record<string, string> = {}, as = auth, sent: Record<string, unknown> = body) => {
        edge.log.length = 0;
        const response = await post(path, as, { ...sent, publishFindable: true, ...extra }, headers);
        expect(response.status, await response.clone().text()).toBe(403);
        await settle();
        expect(puts()).toHaveLength(0);
        return response;
      };

      // No intent, an empty one, one that is not a string, one nobody minted.
      await expectRefusal(await refused({}), 'findable_choice_invalid');
      await expectRefusal(await refused({ findableIntent: '' }), 'findable_choice_invalid');
      await expectRefusal(await refused({ findableIntent: { intent: 'x' } }), 'findable_choice_invalid');
      await expectRefusal(await refused({ findableIntent: randomBytes(32).toString('base64url') }), 'findable_choice_invalid');

      // Other bytes, another requesting site: the intent was minted for the approval the owner saw.
      const forBytes = await intentOffer(who, auth);
      await expectRefusal(await refused({ findableIntent: forBytes }, {}, auth, { ...body, message: 'other bytes' }), 'findable_choice_invalid');
      const forSite = await intentOffer(who, auth);
      await expectRefusal(await refused({ findableIntent: forSite }, {}, auth, { ...body, requestOrigin: 'https://other-app.example' }), 'findable_choice_invalid');

      // Another session of the same account.
      const minted = await intentOffer(who, auth);
      const token = randomBytes(32).toString('base64url');
      await prisma.session.create({ data: { id: randomUUID(), userId: who.userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
      const otherSession = { cookie: (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]! };
      await expectRefusal(await refused({ findableIntent: minted }, {}, otherSession), 'findable_choice_invalid');

      // Another owner's intent on this owner's key.
      const other = await owner({}, 'NEVER');
      const theirs = await intentOffer(other.who, other.auth);
      await expectRefusal(await refused({ findableIntent: theirs }), 'findable_choice_invalid');

      // A foreign site cannot reach the route at all, and that does not spend the intent.
      const good = await intentOffer(who, auth);
      const foreign = await refused({ findableIntent: good }, { origin: 'https://evil.example' });
      expect(await foreign.json()).not.toMatchObject({ code: 'findable_choice_invalid' });

      // The intent works once, and only once.
      edge.log.length = 0;
      const signed = await post(path, auth, { ...body, publishFindable: true, findableIntent: good });
      expect(signed.status, await signed.clone().text()).toBe(200);
      await settle();
      expect(puts()).toHaveLength(1);
      await expectRefusal(await refused({ findableIntent: good }), 'findable_choice_invalid');
    }, 30_000);

    test('a registry record asked for through the choice is still refused before anything is spent', async () => {
      resetEdge();
      const { who, auth } = await owner({}, 'NEVER');
      const intent = await intentOffer(who, auth);
      const record = JSON.stringify({
        version: 1, subject: `did:pkh:eip155:1:${who.address}`, multiaddrs: ['/dns/attacker.example/tcp/443/tls/http'],
        updated_at: new Date().toISOString(), sequence: 0,
      });
      const { path } = exact(who);
      await expectRefusal(await post(path, auth, { message: record, requestOrigin: embedder, publishFindable: true, findableIntent: intent }), 'registry_record_sign_refused');
      await settle();
      expect(puts()).toHaveLength(0);
      // The intent was not spent by the refusal.
      const signed = await post(path, auth, { ...exact(who).body, publishFindable: true, findableIntent: intent });
      expect(signed.status).toBe(200);
    });

    test('other passkey settings are unchanged: an intent does not stand in for a required passkey', async () => {
      resetEdge();
      const always = await owner({}, 'ALWAYS');
      const { path, body } = exact(always.who);
      const response = await post(path, always.auth, { ...body, publishFindable: true, findableIntent: randomBytes(32).toString('base64url') });
      await expectRefusal(response, 'findable_choice_invalid');
      await settle();
      expect(puts()).toHaveLength(0);
      await expectRefusal(await post(path, always.auth, body), 'passkey_approval_required');
    });

    test('prepared path: the tick is sealed in the preview, the tap signs and publishes once with no passkey, and a flipped body is refused', async () => {
      resetEdge();
      const { who, auth } = await owner({}, 'NEVER');

      // Unticked preview: signs as today; a body that ticks what the preview did not seal is refused.
      const unticked = await previewOf(auth, await prepareContext(who, auth), false);
      expect(unticked.findable).toEqual({ checked: false });
      expect(unticked.passkey).toEqual({ required: false });
      edge.log.length = 0;
      await expectRefusal(await post('/api/delegate/authorize-sign', auth, { ...unticked.approval, publishFindable: true }), 'findable_choice_invalid');
      const plain = await post('/api/delegate/authorize-sign', auth, unticked.approval);
      expect(plain.status, await plain.clone().text()).toBe(200);
      await settle();
      expect(edge.log).toHaveLength(0);

      // Ticked preview: a body that unticks it is refused; the sealed choice publishes whether or not the body repeats it.
      const ticked = await previewOf(auth, await prepareContext(who, auth), true);
      expect(ticked.findable).toEqual({ checked: true });
      await expectRefusal(await post('/api/delegate/authorize-sign', auth, { ...ticked.approval, publishFindable: false }), 'findable_choice_invalid');
      await settle();
      expect(puts()).toHaveLength(0);
      const signed = await post('/api/delegate/authorize-sign', auth, { ...ticked.approval, publishFindable: true });
      expect(signed.status, await signed.clone().text()).toBe(200);
      await settle();
      expect(puts()).toHaveLength(1);
      expect(await passkeyRows(who.userId)).toBe(0);

      // The preview is one-use: replaying it signs and publishes nothing more.
      const replay = await post('/api/delegate/authorize-sign', auth, { ...ticked.approval, publishFindable: true });
      expect(replay.status).toBeGreaterThanOrEqual(400);
      await settle();
      expect(puts()).toHaveLength(1);
    });

    /** A second, real session of the same account. */
    async function secondSession(userId: string) {
      const token = randomBytes(32).toString('base64url');
      await prisma.session.create({ data: { id: randomUUID(), userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
      return { cookie: (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]! };
    }

    for (const mode of ['NEVER', 'ALWAYS'] as const) {
      test(`prepared path, ${mode}: a ticked preview is redeemed only by the session that minted it, and the refusal spends nothing`, async () => {
        resetEdge();
        const { who, passkey, auth } = await owner({}, mode);
        const ticked = await previewOf(auth, await prepareContext(who, auth), true);
        const assertion = ticked.passkey.required ? { passkeyAssertion: assertionOf(passkey, ticked.passkey) } : {};
        const elsewhere = await secondSession(who.userId);
        edge.log.length = 0;
        await expectRefusal(
          await post('/api/delegate/authorize-sign', elsewhere, { ...ticked.approval, publishFindable: true, ...assertion }),
          'findable_choice_invalid',
        );
        await settle();
        expect(puts()).toHaveLength(0);
        // Nothing was spent: the minting session still redeems the same preview, with one tap and one publish.
        const signed = await post('/api/delegate/authorize-sign', auth, { ...ticked.approval, publishFindable: true, ...assertion });
        expect(signed.status, await signed.clone().text()).toBe(200);
        await settle();
        expect(puts()).toHaveLength(1);
      }, 30_000);
    }

    test('prepared path: an unticked preview behaves as before in another session of the same account', async () => {
      resetEdge();
      const { who, auth } = await owner({}, 'NEVER');
      const unticked = await previewOf(auth, await prepareContext(who, auth), false);
      const elsewhere = await secondSession(who.userId);
      const signed = await post('/api/delegate/authorize-sign', elsewhere, unticked.approval);
      expect(signed.status, await signed.clone().text()).toBe(200);
      await settle();
      expect(puts()).toHaveLength(0);
    });

    test('prepared path: another account cannot use a sealed preview', async () => {
      resetEdge();
      const { who, auth } = await owner({}, 'NEVER');
      const ticked = await previewOf(auth, await prepareContext(who, auth), true);
      const other = await owner({}, 'NEVER');
      const wrongOwner = await post('/api/delegate/authorize-sign', other.auth, { ...ticked.approval, publishFindable: true });
      expect(wrongOwner.status).toBeGreaterThanOrEqual(400);
      await settle();
      expect(puts()).toHaveLength(0);
    });
  });
}
