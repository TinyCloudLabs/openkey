// TC-3442: the signing and granting routes ask for the passkey the account's setting calls for, before they unseal a
// key or create a grant, against the real API on PGlite with the tracked migrations. Runs in a child process: the API
// reads its relying party, origins and database when loaded.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import { createSoftPasskey, type SoftPasskey } from './soft-passkey';

const root = resolve(import.meta.dir, '../../../..');
const web = 'https://openkey.test';

if (process.env.OPENKEY_APPROVAL_PASSKEY_ROUTES_CHILD !== '1') {
  test('the approval routes ask for the passkey the setting calls for', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_APPROVAL_PASSKEY_ROUTES_CHILD: '1',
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
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let tee: typeof import('@openkey/tee');
  // No request leaves the process. The node answers only the activation of
  // the space a test names here.
  const originalFetch = globalThis.fetch;
  let hostedSpace: { host: string; spaceId: string } | null = null;

  beforeAll(async () => {
    globalThis.fetch = ((input: RequestInfo | URL) => {
      const url = String(input instanceof Request ? input.url : input);
      if (hostedSpace && url === `${hostedSpace.host}/delegate`) {
        return Promise.resolve(Response.json({ activated: [hostedSpace.spaceId] }));
      }
      return Promise.reject(new Error(`External network disabled in this test: ${url}`));
    }) as typeof fetch;
    directory = await mkdtemp(join(tmpdir(), 'openkey-approval-passkey-routes-'));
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
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    globalThis.fetch = originalFetch;
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  type Account = { userId: string; sessionId: string; token: string; cookie: string; keyId: string; address: string };

  async function account(): Promise<Account> {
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
    const key = await prisma.ethereumKey.create({ data: {
      userId, address, publicKey: '0x1', sealedBlob: await tee.seal(privateKey, sealingKey), sealingContext,
      keyType: 'MANAGED', isCanonicalTinyCloud: true,
    } });
    return { userId, sessionId, token, cookie, keyId: key.id, address };
  }

  const post = (path: string, auth: Record<string, string>, body: unknown, method = 'POST') => app.fetch(new Request(`${api}${path}`, {
    method,
    headers: { origin: web, 'content-type': 'application/json', ...auth },
    body: JSON.stringify(body),
  }));

  type Offer = { required: false } | { required: true; challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON };

  async function offer(path: string, auth: Record<string, string>, body: unknown): Promise<Offer> {
    const response = await post(path, auth, body);
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as Offer;
  }

  async function assertionFor(passkey: SoftPasskey, path: string, auth: Record<string, string>, body: unknown) {
    const answer = await offer(path, auth, body);
    if (!answer.required) throw new Error(`expected ${path} to ask for the passkey`);
    return { challengeToken: answer.challengeToken, response: passkey.assert(answer.options) };
  }

  async function expectRefusal(response: Response, code: string) {
    expect(response.status, await response.clone().text()).toBe(403);
    expect(await response.json()).toMatchObject({ code });
  }

  const signIn = (address: string) => [
    'embedding-app.example wants you to sign in with your Ethereum account:',
    address,
    '',
    'Sign in',
    '',
    `URI: ${embedder}`,
    'Version: 1',
    'Chain ID: 1',
    'Nonce: abcdef12345678',
    'Issued At: 2026-11-19T00:00:00.000Z',
  ].join('\n');

  const typedData = {
    domain: { name: 'Example', version: '1' },
    types: { Mail: [{ name: 'contents', type: 'string' }] },
    primaryType: 'Mail',
    message: { contents: 'hi' },
  };

  describe('message signing', () => {
    test('SENSITIVE asks for a message it cannot classify, before signing, and the passkey confirms only that message', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;

      await expectRefusal(await post(path, auth, { message: 'hello' }), 'passkey_approval_required');

      const forOther = await assertionFor(passkey, `${path}/passkey`, auth, { message: 'goodbye' });
      await expectRefusal(await post(path, auth, { message: 'hello', passkeyAssertion: forOther }), 'passkey_approval_invalid');

      const assertion = await assertionFor(passkey, `${path}/passkey`, auth, { message: 'hello' });
      const signed = await post(path, auth, { message: 'hello', passkeyAssertion: assertion });
      expect(signed.status, await signed.clone().text()).toBe(200);
      expect(await signed.json()).toMatchObject({ address: owner.address });

      // Single use.
      await expectRefusal(await post(path, auth, { message: 'hello', passkeyAssertion: assertion }), 'passkey_approval_invalid');
    });

    test('intentional unsupported-runtime fallback allows authenticated message signing without a passkey assertion', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;

      await expectRefusal(await post(path, auth, { message: 'hello' }), 'passkey_approval_required');
      const signed = await post(path, auth, { message: 'hello', passkeyUnsupported: true });
      expect(signed.status, await signed.clone().text()).toBe(200);
      expect(await signed.json()).toMatchObject({ address: owner.address });
    });

    test('message signing needs the passkey assertion when the session has a passkey record, even with the unsupported-runtime flag', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      await prisma.session.update({ where: { id: owner.sessionId }, data: { lastPasskeyAt: new Date() } });
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;

      await expectRefusal(await post(path, auth, { message: 'hello', passkeyUnsupported: true }), 'passkey_approval_required');
    });

    test('SENSITIVE signs a plain sign-in without asking; ALWAYS asks for it too', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;
      const body = { message: signIn(owner.address), requestOrigin: embedder };

      expect(await offer(`${path}/passkey`, auth, body)).toEqual({ required: false });
      expect((await post(path, auth, body)).status).toBe(200);

      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      await expectRefusal(await post(path, auth, body), 'passkey_approval_required');
      const assertion = await assertionFor(passkey, `${path}/passkey`, auth, body);
      expect((await post(path, auth, { ...body, passkeyAssertion: assertion })).status).toBe(200);
    });

    test('NEVER, or no passkey that counts, signs without asking', async () => {
      const never = await account();
      await createSoftPasskey(prisma, never.userId, true, web);
      await prisma.user.update({ where: { id: never.userId }, data: { passkeyApprovalMode: 'NEVER' } });
      expect((await post(`/api/keys/${never.keyId}/sign`, { cookie: never.cookie }, { message: 'hello' })).status).toBe(200);

      const noPasskey = await account();
      expect((await post(`/api/keys/${noPasskey.keyId}/sign`, { cookie: noPasskey.cookie }, { message: 'hello' })).status).toBe(200);
    });

    test('a passkey enrolled on a session alone cannot confirm an approval', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const sessionEnrolled = await createSoftPasskey(prisma, owner.userId, false, web);
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;
      const assertion = await assertionFor(sessionEnrolled, `${path}/passkey`, auth, { message: 'hello' });
      await expectRefusal(await post(path, auth, { message: 'hello', passkeyAssertion: assertion }), 'passkey_not_step_up_capable');
    });

    test('a confirmed approval gives the session no passkey step-up: removing a passkey still asks', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;
      const assertion = await assertionFor(passkey, `${path}/passkey`, auth, { message: 'hello' });
      expect((await post(path, auth, { message: 'hello', passkeyAssertion: assertion })).status).toBe(200);

      const session = await prisma.session.findUniqueOrThrow({ where: { id: owner.sessionId } });
      expect(session.lastPasskeyAt).not.toBeNull();
      expect(session.lastPasskeyId).toBeNull();
      const removal = await post('/api/auth/passkey/delete-passkey', auth, { id: passkey.id });
      expect(removal.status, await removal.clone().text()).toBe(403);
      expect(await removal.json()).toMatchObject({ code: 'PASSKEY_STEP_UP_REQUIRED' });
      expect(await prisma.passkey.count({ where: { id: passkey.id } })).toBe(1);
    });
  });

  describe('a passkey used in the session', () => {
    test('a verified approval assertion records lastPasskeyAt without lastPasskeyId, and the unsupported-runtime flag is then refused', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;
      expect((await prisma.session.findUniqueOrThrow({ where: { id: owner.sessionId } })).lastPasskeyAt).toBeNull();

      const assertion = await assertionFor(passkey, `${path}/passkey`, auth, { message: 'hello' });
      expect((await post(path, auth, { message: 'hello', passkeyAssertion: assertion })).status).toBe(200);

      const session = await prisma.session.findUniqueOrThrow({ where: { id: owner.sessionId } });
      expect(session.lastPasskeyAt).not.toBeNull();
      expect(session.lastPasskeyId).toBeNull();
      await expectRefusal(await post(path, auth, { message: 'hello', passkeyUnsupported: true }), 'passkey_approval_required');
    });

    test('enrolling a passkey in the session records lastPasskeyAt, the flag is then refused and no step-up is granted', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign`;
      // The marker a verified passkey_register email code leaves on the session.
      await prisma.verification.create({ data: {
        id: randomUUID(), identifier: `openkey-passkey-register-step-up:${owner.sessionId}`, value: 'email_step_up',
        expiresAt: new Date(Date.now() + 300_000),
      } });

      const asked = await app.fetch(new Request(`${api}/api/auth/passkey/generate-register-options`, { headers: { origin: web, ...auth } }));
      expect(asked.status, await asked.clone().text()).toBe(200);
      const options = await asked.json() as { challenge: string };
      const cookies = [owner.cookie, ...asked.headers.getSetCookie().map((cookie) => cookie.split(';')[0])].join('; ');

      const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const jwk = publicKey.export({ format: 'jwk' });
      const credentialId = randomBytes(16);
      const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([
        [1, 2], [3, -7], [-1, 1],
        [-2, new Uint8Array(Buffer.from(jwk.x!, 'base64url'))],
        [-3, new Uint8Array(Buffer.from(jwk.y!, 'base64url'))],
      ]));
      const idLength = Buffer.alloc(2);
      idLength.writeUInt16BE(credentialId.length);
      const authenticatorData = Buffer.concat([
        createHash('sha256').update('openkey.test').digest(), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16),
        idLength, credentialId, Buffer.from(cose),
      ]);
      const attestationObject = isoCBOR.encode(new Map<string, string | Uint8Array | Map<string, never>>([
        ['fmt', 'none'], ['attStmt', new Map<string, never>()], ['authData', new Uint8Array(authenticatorData)],
      ]));
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin: web, crossOrigin: false }));
      const enrolled = await app.fetch(new Request(`${api}/api/auth/passkey/verify-registration`, {
        method: 'POST',
        headers: { origin: web, 'content-type': 'application/json', cookie: cookies },
        body: JSON.stringify({
          name: 'enrolled in session',
          response: {
            id: credentialId.toString('base64url'),
            rawId: credentialId.toString('base64url'),
            type: 'public-key',
            response: {
              clientDataJSON: clientDataJSON.toString('base64url'),
              attestationObject: Buffer.from(attestationObject).toString('base64url'),
              transports: ['internal'],
            },
            clientExtensionResults: {},
          },
        }),
      }));
      expect(enrolled.status, await enrolled.clone().text()).toBe(200);

      const session = await prisma.session.findUniqueOrThrow({ where: { id: owner.sessionId } });
      expect(session.lastPasskeyAt).not.toBeNull();
      expect(session.lastPasskeyId).toBeNull();
      const { freshStepUpPasskey } = await import('../services/passkey-freshness');
      expect(await freshStepUpPasskey(prisma, owner.sessionId, owner.userId)).toBeNull();
      await expectRefusal(await post(path, auth, { message: 'hello', passkeyUnsupported: true }), 'passkey_approval_required');
    });
  });

  describe('typed data', () => {
    test('SENSITIVE always asks for typed data, from the dashboard cookie and from the widget bearer alike', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const path = `/api/keys/${owner.keyId}/sign-typed-data`;

      const auths: Record<string, string>[] = [{ cookie: owner.cookie }, { authorization: `Bearer ${owner.cookie.slice(owner.cookie.indexOf('=') + 1)}` }];
      for (const auth of auths) {
        await expectRefusal(await post(path, auth, typedData), 'passkey_approval_required');
        const otherData = { ...typedData, message: { contents: 'bye' } };
        const forOther = await assertionFor(passkey, `${path}/passkey`, auth, otherData);
        await expectRefusal(await post(path, auth, { ...typedData, passkeyAssertion: forOther }), 'passkey_approval_invalid');
        const assertion = await assertionFor(passkey, `${path}/passkey`, auth, typedData);
        const signed = await post(path, auth, { ...typedData, passkeyAssertion: assertion });
        expect(signed.status, await signed.clone().text()).toBe(200);
        expect(await signed.json()).toMatchObject({ address: owner.address });
      }
    });

    test('typed-data signing remains passkey-gated even when passkeyUnsupported is set', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/${owner.keyId}/sign-typed-data`;

      await expectRefusal(await post(path, auth, typedData), 'passkey_approval_required');
      await expectRefusal(await post(path, auth, { ...typedData, passkeyUnsupported: true }), 'passkey_approval_required');
    });
  });

  describe('grants that let a site or app sign later without a button', () => {
    test('a Nostr signing grant asks for the passkey for exactly its site, kinds and lifetime', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const pubkeyHex = randomBytes(32).toString('hex');
      const key = await prisma.nostrKey.create({ data: {
        userId: owner.userId, pubkeyHex, npub: `npub-${pubkeyHex}`, sealedSecret: 'unused-by-grants',
        sealingContext: randomBytes(32).toString('base64url'),
      } });
      const auth = { cookie: owner.cookie };
      const path = `/api/keys/nostr/${key.id}/grants`;
      const grant = { clientOrigin: embedder, kinds: [9], ttlSeconds: 600 };

      await expectRefusal(await post(path, auth, grant), 'passkey_approval_required');
      const longer = await assertionFor(passkey, `${path}/passkey`, auth, { ...grant, ttlSeconds: 3600 });
      await expectRefusal(await post(path, auth, { ...grant, passkeyAssertion: longer }), 'passkey_approval_invalid');
      expect(await prisma.nostrSigningGrant.count({ where: { userId: owner.userId } })).toBe(0);

      const assertion = await assertionFor(passkey, `${path}/passkey`, auth, grant);
      const created = await post(path, auth, { ...grant, passkeyAssertion: assertion });
      expect(created.status, await created.clone().text()).toBe(201);
      expect(await prisma.nostrSigningGrant.count({ where: { userId: owner.userId } })).toBe(1);

      await expectRefusal(await post(path, auth, { ...grant, ttlSeconds: 900, passkeyUnsupported: true }), 'passkey_approval_required');
      expect(await prisma.nostrSigningGrant.count({ where: { userId: owner.userId } })).toBe(1);
    });

    test('TinyCloud signing: turning it on asks, turning it off never does', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const auth = { cookie: owner.cookie };
      const policyEpoch = async () => Number((await prisma.user.findUniqueOrThrow({ where: { id: owner.userId } })).tinyCloudManageKeyPolicyEpoch);
      const epoch = await policyEpoch();

      const enableApp = { enabled: true, expectedEpoch: epoch, confirmation: 'TAKE CONTROL' };
      await expectRefusal(await post('/api/account/tinycloud-apps/some-app', auth, enableApp, 'PATCH'), 'passkey_approval_required');
      const disableApp = await post('/api/account/tinycloud-apps/some-app', auth, { ...enableApp, enabled: false }, 'PATCH');
      expect(await disableApp.text()).not.toContain('passkey_');
      expect(await offer('/api/account/tinycloud-apps/some-app/passkey', auth, { enabled: false, expectedEpoch: epoch }))
        .toEqual({ required: false });

      const shared = { mode: 'USER_CONTROLLED_SHARED', expectedEpoch: epoch, confirmation: 'TAKE CONTROL' };
      await expectRefusal(await post('/api/account/tinycloud-manage-key', auth, shared, 'PATCH'), 'passkey_approval_required');
      const assertion = await assertionFor(passkey, '/api/account/tinycloud-manage-key/passkey', auth,
        { mode: shared.mode, expectedEpoch: epoch });
      const changed = await post('/api/account/tinycloud-manage-key', auth, { ...shared, passkeyAssertion: assertion }, 'PATCH');
      expect(changed.status, await changed.clone().text()).toBe(200);
      expect((await prisma.user.findUniqueOrThrow({ where: { id: owner.userId } })).tinyCloudManageKeyMode).toBe('USER_CONTROLLED_SHARED');

      const exclusive = await post('/api/account/tinycloud-manage-key', auth,
        { mode: 'USER_CONTROLLED_EXCLUSIVE', expectedEpoch: await policyEpoch(), confirmation: 'TAKE CONTROL' }, 'PATCH');
      expect(exclusive.status, await exclusive.clone().text()).toBe(200);
    });
  });

  describe('POST /api/delegate', () => {
    const permissions = [
      { service: 'tinycloud.kv', space: 'synthetic-proof', path: 'notes', actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] },
      { service: 'tinycloud.capabilities', space: 'synthetic-proof', path: '', actions: ['tinycloud.capabilities/read'] },
    ];
    const delegateBody = (owner: Account) => {
      const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
      return { keyId: owner.keyId, jwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, host: 'https://node.example.test', permissions, expiry: '3600s' };
    };
    type Prepared = {
      prepared: { siwe: string };
      authorizationContext: { token: string };
      selectedActionKeys: string[];
      passkey: Offer;
    };
    async function prepare(owner: Account, body: ReturnType<typeof delegateBody>) {
      const response = await post('/api/delegate/prepare', { cookie: owner.cookie }, body);
      expect(response.status, await response.clone().text()).toBe(200);
      const prepared = await response.json() as Prepared;
      const approval = {
        ...body, protocolVersion: 1, prepared: prepared.prepared,
        authorizationContextToken: prepared.authorizationContext.token, selectedActionIds: prepared.selectedActionKeys,
      };
      return { approval, passkey: prepared.passkey };
    }

    test('the preview carries the challenge for its bytes; Approve without it spends nothing, and with it signs', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const first = await prepare(owner, delegateBody(owner));
      const second = await prepare(owner, delegateBody(owner));
      if (!first.passkey.required || !second.passkey.required) throw new Error('ALWAYS asks for every approval');

      await expectRefusal(await post('/api/delegate', auth, first.approval), 'passkey_approval_required');
      // The challenge from another preview does not confirm these bytes.
      const forSecond = { challengeToken: second.passkey.challengeToken, response: passkey.assert(second.passkey.options) };
      await expectRefusal(await post('/api/delegate', auth, { ...first.approval, passkeyAssertion: forSecond }), 'passkey_approval_invalid');

      const assertion = { challengeToken: first.passkey.challengeToken, response: passkey.assert(first.passkey.options) };
      const approved = await post('/api/delegate', auth, { ...first.approval, passkeyAssertion: assertion });
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await approved.json()).toMatchObject({ siwe: first.approval.prepared.siwe });
    });

    test('SENSITIVE approves standard access without asking', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const { approval, passkey } = await prepare(owner, delegateBody(owner));
      expect(passkey).toEqual({ required: false });
      const approved = await post('/api/delegate', { cookie: owner.cookie }, approval);
      expect(approved.status, await approved.clone().text()).toBe(200);
    });

    test('intentional unsupported-runtime fallback approves delegation without a passkey assertion', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const prepared = await prepare(owner, delegateBody(owner));
      expect(prepared.passkey.required).toBe(true);

      await expectRefusal(await post('/api/delegate', auth, prepared.approval), 'passkey_approval_required');
      const approved = await post('/api/delegate', auth, { ...prepared.approval, passkeyUnsupported: true });
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await approved.json()).toMatchObject({ siwe: prepared.approval.prepared.siwe });
    });

    test('delegation needs the passkey assertion when the session has a passkey record, even with the unsupported-runtime flag', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      await prisma.session.update({ where: { id: owner.sessionId }, data: { lastPasskeyAt: new Date() } });
      const auth = { cookie: owner.cookie };
      const prepared = await prepare(owner, delegateBody(owner));
      expect(prepared.passkey.required).toBe(true);

      await expectRefusal(await post('/api/delegate', auth, { ...prepared.approval, passkeyUnsupported: true }), 'passkey_approval_required');
    });
  });

  describe('POST /api/delegate/authorize-sign', () => {
    async function prepareContext(owner: Account) {
      const { prepareSession } = await import('@tinycloud/node-sdk-wasm');
      const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
      const sessionJwk = { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
      const spaceId = `tinycloud:pkh:eip155:1:${owner.address}:default`;
      const now = new Date();
      const { siwe } = prepareSession({
        address: owner.address, chainId: 1, domain: 'openkey.test', issuedAt: now.toISOString(),
        expirationTime: new Date(now.getTime() + 3_600_000).toISOString(), spaceId, jwk: sessionJwk,
        abilities: { kv: { [spaceId]: ['tinycloud.kv/get'] }, capabilities: { [spaceId]: ['tinycloud.capabilities/read'] } },
      } as Parameters<typeof prepareSession>[0]);
      const prepared = await post('/api/delegate/authorize-sign-prepare', { cookie: owner.cookie },
        { keyId: owner.keyId, siwe, jwk: sessionJwk, host: 'https://node.example.test', requestOrigin: web });
      expect(prepared.status, await prepared.clone().text()).toBe(200);
      return await prepared.json() as { authorizationContextToken: string; allowedActionIds: string[] };
    }
    async function previewOf(owner: Account, context: { authorizationContextToken: string; allowedActionIds: string[] }) {
      const { authorizationContextToken, allowedActionIds } = context;
      const previewed = await post('/api/delegate/authorize-sign-preview', { cookie: owner.cookie },
        { authorizationContextToken, selectedActionIds: allowedActionIds });
      expect(previewed.status, await previewed.clone().text()).toBe(200);
      const body = await previewed.json() as { previewApprovalToken: string; signedMessage: string; passkey: Offer };
      return {
        passkey: body.passkey,
        approval: {
          authorizationContextToken, previewApprovalToken: body.previewApprovalToken,
          selectedActionIds: allowedActionIds, protocolVersion: 1,
        },
        signedMessage: body.signedMessage,
      };
    }
    const preview = async (owner: Account) => previewOf(owner, await prepareContext(owner));

    test('the preview carries the challenge for its bytes; Approve without it spends nothing, and with it signs', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const first = await preview(owner);
      const second = await preview(owner);
      if (!first.passkey.required || !second.passkey.required) throw new Error('ALWAYS asks for every approval');

      await expectRefusal(await post('/api/delegate/authorize-sign', auth, first.approval), 'passkey_approval_required');
      const forSecond = { challengeToken: second.passkey.challengeToken, response: passkey.assert(second.passkey.options) };
      await expectRefusal(await post('/api/delegate/authorize-sign', auth, { ...first.approval, passkeyAssertion: forSecond }),
        'passkey_approval_invalid');

      const assertion = { challengeToken: first.passkey.challengeToken, response: passkey.assert(first.passkey.options) };
      const signed = await post('/api/delegate/authorize-sign', auth, { ...first.approval, passkeyAssertion: assertion });
      expect(signed.status, await signed.clone().text()).toBe(200);
      expect(await signed.json()).toMatchObject({ signedMessage: first.signedMessage });
    });

    test('a passkey confirms one preview: a re-preview of the same request needs its own', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const context = await prepareContext(owner);
      const first = await previewOf(owner, context);
      const again = await previewOf(owner, context);
      if (!first.passkey.required || !again.passkey.required) throw new Error('ALWAYS asks for every approval');
      expect(again.signedMessage).toBe(first.signedMessage);

      const forFirst = { challengeToken: first.passkey.challengeToken, response: passkey.assert(first.passkey.options) };
      await expectRefusal(await post('/api/delegate/authorize-sign', auth, { ...again.approval, passkeyAssertion: forFirst }),
        'passkey_approval_invalid');
      const forAgain = { challengeToken: again.passkey.challengeToken, response: passkey.assert(again.passkey.options) };
      const signed = await post('/api/delegate/authorize-sign', auth, { ...again.approval, passkeyAssertion: forAgain });
      expect(signed.status, await signed.clone().text()).toBe(200);
    });

    test('SENSITIVE signs standard access without asking', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const { passkey, approval } = await preview(owner);
      expect(passkey).toEqual({ required: false });
      const signed = await post('/api/delegate/authorize-sign', { cookie: owner.cookie }, approval);
      expect(signed.status, await signed.clone().text()).toBe(200);
    });

    test('intentional unsupported-runtime fallback signs without a passkey assertion', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const { passkey, approval, signedMessage } = await preview(owner);
      expect(passkey.required).toBe(true);

      await expectRefusal(await post('/api/delegate/authorize-sign', auth, approval), 'passkey_approval_required');
      const signed = await post('/api/delegate/authorize-sign', auth, { ...approval, passkeyUnsupported: true });
      expect(signed.status, await signed.clone().text()).toBe(200);
      expect(await signed.json()).toMatchObject({ signedMessage });
    });

    test('authorize-sign needs the passkey assertion when the session has a passkey record, even with the unsupported-runtime flag', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      await prisma.session.update({ where: { id: owner.sessionId }, data: { lastPasskeyAt: new Date() } });
      const auth = { cookie: owner.cookie };
      const { passkey, approval } = await preview(owner);
      expect(passkey.required).toBe(true);

      await expectRefusal(await post('/api/delegate/authorize-sign', auth, { ...approval, passkeyUnsupported: true }), 'passkey_approval_required');
    });
  });

  describe('Auto-Sign', () => {
    async function bootstrapSign(owner: Account) {
      const { prepareSession } = await import('@tinycloud/node-sdk-wasm');
      const { BOOTSTRAP_DEFAULT_ONLY_SESSION_REQUEST, bootstrapSpaceId } = await import('@tinycloud/bootstrap');
      const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
      const spaceId = bootstrapSpaceId(owner.address, 1, 'default');
      const abilities: Record<string, Record<string, string[]>> = {};
      for (const resource of BOOTSTRAP_DEFAULT_ONLY_SESSION_REQUEST.resources) {
        const service = resource.service.replace(/^tinycloud\./, '');
        (abilities[service] ??= {})[resource.path] = [...resource.actions];
      }
      const { siwe } = prepareSession({
        address: owner.address, chainId: 1, domain: 'cli.tinycloud.xyz', issuedAt: new Date().toISOString(),
        expirationTime: new Date(Date.now() + 3_600_000).toISOString(), spaceId,
        jwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, abilities, spaceAbilities: { [spaceId]: abilities },
      } as Parameters<typeof prepareSession>[0]);
      const response = await post('/api/delegate/sign', { cookie: owner.cookie },
        { address: owner.address, chainId: 1, message: siwe, type: 'siwe', keyId: owner.keyId });
      expect(response.status, await response.clone().text()).toBe(200);
      return await response.json() as { approved: boolean; needsApproval?: boolean; code?: string };
    }

    test('"Every approval" pauses Auto-Sign, so the request goes to the approval screen', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      expect(await bootstrapSign(owner)).toMatchObject({ approved: true });

      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      expect(await bootstrapSign(owner)).toMatchObject({ approved: false, needsApproval: true, code: 'auto_sign_disabled' });
    });

    test('"Every approval" without a passkey that can confirm approvals leaves Auto-Sign on', async () => {
      const owner = await account();
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      expect(await bootstrapSign(owner)).toMatchObject({ approved: true });
    });
  });

  describe('native app consent', () => {
    const appId = 'xyz.tinycloud.passkeytest';
    // A trusted node host. The account's space there is already set up, and
    // the fetch guard answers its activation.
    const host = 'https://tee.node.tinycloud.xyz';
    afterAll(() => { hostedSpace = null; });

    // `pending` leaves the request as the sign-in page finds it: resolved by /authorize, no owner yet.
    async function nativeRequest(owner: Account, options: { pending?: boolean } = {}) {
      const clientId = `ok_${randomBytes(16).toString('hex')}`;
      await prisma.oauthClient.create({ data: {
        id: randomUUID(), clientId, name: 'Native fixture', public: true, type: 'native', tokenEndpointAuthMethod: 'none',
        redirectUris: ['xyz.tinycloud.passkeytest://callback'], scopes: ['openid', 'tinycloud:delegation'], contacts: [],
        tinycloudNativeDelegation: {
          version: 1, appId, tinycloudHost: host, kv: { paths: [`${appId}/notes/`], actions: ['get', 'list'] },
          maxDelegationTtlSeconds: 3600, grantLifetimeSeconds: 86_400, siweDomain: 'openkey.so',
        },
      } });
      if (!await prisma.tinyCloudBootstrapState.findFirst({ where: { userId: owner.userId }, select: { id: true } })) {
        await prisma.tinyCloudBootstrapState.create({ data: {
          userId: owner.userId, keyId: owner.keyId, address: owner.address, chainId: 1, tinycloudHost: host,
          bootstrapVersion: 'test', status: 'complete', checkedAt: new Date(), completedAt: new Date(),
        } });
      }
      hostedSpace = { host, spaceId: `tinycloud:pkh:eip155:1:${owner.address}:applications` };
      const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
      const sessionJwk = { kty: 'OKP', crv: 'Ed25519', x: jwk.x! };
      const { reviewerSessionDid } = await import('../services/reviewer-delegation');
      const id = randomBytes(16).toString('hex');
      await prisma.tinyCloudNativeRequest.create({ data: {
        id, clientId, redirectUri: 'xyz.tinycloud.passkeytest://callback', state: 'state', codeChallenge: 'challenge',
        scopes: ['openid', 'tinycloud:delegation'], sessionDid: reviewerSessionDid(sessionJwk)!, sessionJwk,
        sessionJkt: randomBytes(32).toString('base64url'),
        requestedPermissions: [
          { service: 'tinycloud.capabilities', space: 'applications', path: '', actions: ['tinycloud.capabilities/read'] },
          { service: 'tinycloud.kv', space: 'applications', path: `${appId}/notes/`, actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] },
        ],
        ttlSeconds: 3600, status: 'RESOLVED', ...(options.pending ? {} : { userId: owner.userId }),
        requestUriExpiresAt: new Date(Date.now() + 600_000), expiresAt: new Date(Date.now() + 600_000),
      } });
      return `/api/oauth/tinycloud/requests/${id}`;
    }

    type NativePreview = { revision: number; digest: string; sessionSiwe: string; passkey: Offer };
    async function preview(owner: Account, path: string, cookie = owner.cookie) {
      const prepared = await post(`${path}/prepare`, { cookie }, {});
      expect(prepared.status, await prepared.clone().text()).toBe(200);
      const body = await prepared.json() as NativePreview;
      return { passkey: body.passkey, approval: { revision: body.revision, digest: body.digest, sessionSiwe: body.sessionSiwe } };
    }

    test('the preview carries the challenge for its revision; Approve without it signs nothing, and with it approves', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const path = await nativeRequest(owner);
      const auth = { cookie: owner.cookie };
      const { passkey: offered, approval } = await preview(owner, path);
      if (!offered.required) throw new Error('ALWAYS asks for every approval');

      await expectRefusal(await post(`${path}/approve`, auth, approval), 'passkey_approval_required');
      const id = path.split('/').at(-1)!;
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id } })).signature).toBeNull();

      const assertion = { challengeToken: offered.challengeToken, response: passkey.assert(offered.options) };
      const approved = await post(`${path}/approve`, auth, { ...approval, passkeyAssertion: assertion });
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await approved.json()).toMatchObject({ status: 'APPROVED', hosting: 'existing' });
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id } })).status).toBe('APPROVED');
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id } })).approvalPasskeyMethod).toBe('REQUEST_PASSKEY');
    });

    test('SENSITIVE approves standard access without asking', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const path = await nativeRequest(owner);
      const { passkey, approval } = await preview(owner, path);
      expect(passkey).toEqual({ required: false });
      const approved = await post(`${path}/approve`, { cookie: owner.cookie }, approval);
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await approved.json()).toMatchObject({ status: 'APPROVED', hosting: 'existing' });
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id: requestIdOf(path) } })).approvalPasskeyMethod).toBe('NOT_REQUIRED');
    });

    // TC-3596: one passkey per interaction. The native login page names its request on the passkey sign-in.
    const requestIdOf = (path: string) => path.split('/').at(-1)!;
    const cookieHeader = (response: Response) => response.headers.getSetCookie().map((cookie) => cookie.split(';')[0]).join('; ');
    const flowRows = (userId: string) => prisma.verification.count({ where: { userId, identifier: { startsWith: 'openkey-flow-passkey:' } } });
    // The authorize step that follows a sign-in gives the request its owner.
    const resolveRequest = (path: string, owner: Account) => prisma.tinyCloudNativeRequest.update({
      where: { id: requestIdOf(path) }, data: { userId: owner.userId },
    });

    /** A passkey sign-in through the real routes, as the native login page makes it. `flow` is the header value. */
    async function passkeySignIn(passkey: SoftPasskey, flow: string | null, extra: { userVerified?: boolean } = {}) {
      const asked = await app.fetch(new Request(`${api}/api/auth/passkey/generate-authenticate-options`, { headers: { origin: web } }));
      expect(asked.status, await asked.clone().text()).toBe(200);
      const options = await asked.json() as PublicKeyCredentialRequestOptionsJSON;
      const response = await app.fetch(new Request(`${api}/api/auth/passkey/verify-authentication`, {
        method: 'POST',
        headers: { origin: web, 'content-type': 'application/json', cookie: cookieHeader(asked), ...(flow ? { 'x-openkey-passkey-flow': flow } : {}) },
        body: JSON.stringify({ response: passkey.assert(options, extra) }),
      }));
      return { response, cookie: cookieHeader(response) };
    }

    test('a passkey sign-in made for this request covers its Approve: no second prompt, the approval records it, and the cover ends with it', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const path = await nativeRequest(owner, { pending: true });
      const signedIn = await passkeySignIn(passkey, requestIdOf(path));
      expect(signedIn.response.status, await signedIn.response.clone().text()).toBe(200);
      expect(await flowRows(owner.userId)).toBe(1);
      // A second session of the account signs in for the same request: its cover must end with the decision too.
      expect((await passkeySignIn(passkey, requestIdOf(path))).response.status).toBe(200);
      expect(await flowRows(owner.userId)).toBe(2);
      await resolveRequest(path, owner);

      expect((await preview(owner, path, signedIn.cookie)).passkey).toEqual({ required: false });
      // A new preview of the same request, as a changed selection makes, is covered too.
      const { passkey: again, approval } = await preview(owner, path, signedIn.cookie);
      expect(again).toEqual({ required: false });
      const approved = await post(`${path}/approve`, { cookie: signedIn.cookie }, approval);
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await approved.json()).toMatchObject({ status: 'APPROVED', hosting: 'existing' });
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id: requestIdOf(path) } })).approvalPasskeyMethod).toBe('FLOW_PASSKEY');
      expect(await flowRows(owner.userId)).toBe(0);
    });

    test('the cover is for that request and that session: another request, another session and a stolen cookie still get the challenge', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const a = await nativeRequest(owner, { pending: true });
      const b = await nativeRequest(owner, { pending: true });
      const signedIn = await passkeySignIn(passkey, requestIdOf(a));
      expect(signedIn.response.status, await signedIn.response.clone().text()).toBe(200);
      await resolveRequest(a, owner);
      await resolveRequest(b, owner);

      // The signed-in session, for a request it did not sign in for.
      const forB = await preview(owner, b, signedIn.cookie);
      expect(forB.passkey.required).toBe(true);
      await expectRefusal(await post(`${b}/approve`, { cookie: signedIn.cookie }, forB.approval), 'passkey_approval_required');
      // Another session of the same account, for the request that was signed in for.
      const forA = await preview(owner, a, owner.cookie);
      expect(forA.passkey.required).toBe(true);
      await expectRefusal(await post(`${a}/approve`, { cookie: owner.cookie }, forA.approval), 'passkey_approval_required');
      expect(await prisma.tinyCloudNativeRequest.count({ where: { id: { in: [requestIdOf(a), requestIdOf(b)] }, status: 'APPROVED' } })).toBe(0);

      // Denying the request ends its cover.
      expect((await preview(owner, a, signedIn.cookie)).passkey).toEqual({ required: false });
      const denied = await post(`${a}/deny`, { cookie: signedIn.cookie }, {});
      expect(denied.status, await denied.clone().text()).toBe(200);
      expect(await flowRows(owner.userId)).toBe(0);
    });

    test('a sign-in records a cover only for a user-verified step-up passkey and a pending request that is unowned or the signer\'s, for five minutes', async () => {
      const { flowPasskeyCovers, recordFlowPasskey } = await import('../services/approval-passkey');
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const path = await nativeRequest(owner, { pending: true });
      const id = requestIdOf(path);

      // No header, a malformed one, a short one, and a request that does not exist.
      for (const flow of [null, 'x:y', 'a'.repeat(31), randomBytes(16).toString('hex')]) {
        const signedIn = await passkeySignIn(passkey, flow);
        expect(signedIn.response.status, await signedIn.response.clone().text()).toBe(200);
        expect(await flowRows(owner.userId)).toBe(0);
      }
      // An assertion without user verification.
      await passkeySignIn(passkey, id, { userVerified: false });
      expect(await flowRows(owner.userId)).toBe(0);
      // A request that belongs to another account.
      const other = await account();
      const theirs = await nativeRequest(other, { pending: true });
      await prisma.tinyCloudNativeRequest.update({ where: { id: requestIdOf(theirs) }, data: { userId: other.userId } });
      expect((await passkeySignIn(passkey, requestIdOf(theirs))).response.status).toBe(200);
      expect(await flowRows(owner.userId)).toBe(0);
      // A request that is already decided.
      await prisma.tinyCloudNativeRequest.update({ where: { id }, data: { status: 'DENIED' } });
      expect((await passkeySignIn(passkey, id)).response.status).toBe(200);
      expect(await flowRows(owner.userId)).toBe(0);
      // A passkey that was enrolled on a session alone.
      const weak = await account();
      const weakPasskey = await createSoftPasskey(prisma, weak.userId, false, web);
      const weakRequest = await nativeRequest(weak, { pending: true });
      expect((await passkeySignIn(weakPasskey, requestIdOf(weakRequest))).response.status).toBe(200);
      expect(await flowRows(weak.userId)).toBe(0);

      // The control: a user-verified step-up passkey, a pending request of this account.
      const fresh = await nativeRequest(owner, { pending: true });
      const freshId = requestIdOf(fresh);
      expect((await passkeySignIn(passkey, freshId)).response.status).toBe(200);
      const row = await prisma.verification.findFirstOrThrow({ where: { userId: owner.userId, identifier: { startsWith: 'openkey-flow-passkey:' } } });
      expect(row.identifier.endsWith(`:${freshId}`)).toBe(true);
      const subject = { userId: owner.userId, sessionId: row.identifier.split(':')[1]! };
      const now = Date.now();
      expect(await flowPasskeyCovers(prisma, subject, freshId, new Date(now + 4 * 60_000))).toBe(true);
      expect(await flowPasskeyCovers(prisma, subject, freshId, new Date(now + 5 * 60_000 + 5_000))).toBe(false);
      expect(await flowPasskeyCovers(prisma, subject, requestIdOf(path), new Date(now))).toBe(false);
      expect(await flowPasskeyCovers(prisma, { ...subject, sessionId: 'another-session' }, freshId, new Date(now))).toBe(false);
      expect(await flowPasskeyCovers(prisma, { ...subject, userId: other.userId }, freshId, new Date(now))).toBe(false);
      // A request that began after the assertion is never covered.
      const created = (await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id: freshId } })).createdAt;
      expect(await recordFlowPasskey(prisma, { ...subject, flowId: freshId, credentialId: passkey.credentialID, userVerified: true },
        new Date(created.getTime() - 1_000))).toBe(false);
    });

    test('the approvals that always ask ignore the sign-in\'s passkey while a cover exists', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const path = await nativeRequest(owner, { pending: true });
      const signedIn = await passkeySignIn(passkey, requestIdOf(path));
      expect(signedIn.response.status, await signedIn.response.clone().text()).toBe(200);
      expect(await flowRows(owner.userId)).toBe(1);
      const auth = { cookie: signedIn.cookie };
      const epoch = Number((await prisma.user.findUniqueOrThrow({ where: { id: owner.userId } })).tinyCloudManageKeyPolicyEpoch);

      await expectRefusal(await post('/api/account/tinycloud-apps/some-app', auth,
        { enabled: true, expectedEpoch: epoch, confirmation: 'TAKE CONTROL' }, 'PATCH'), 'passkey_approval_required');
      await expectRefusal(await post('/api/account/tinycloud-manage-key', auth,
        { mode: 'USER_CONTROLLED_SHARED', expectedEpoch: epoch, confirmation: 'TAKE CONTROL' }, 'PATCH'), 'passkey_approval_required');
      await expectRefusal(await post('/api/account/passkey-approval', auth, { mode: 'NEVER' }, 'PATCH'), 'passkey_approval_required');
      await expectRefusal(await post(`/api/keys/${owner.keyId}/sign-typed-data`, auth, typedData), 'passkey_approval_required');
      const removal = await post('/api/auth/passkey/delete-passkey', auth, { id: passkey.id });
      expect(removal.status, await removal.clone().text()).toBe(403);
      expect(await removal.json()).toMatchObject({ code: 'PASSKEY_STEP_UP_REQUIRED' });
      expect(await prisma.passkey.count({ where: { id: passkey.id } })).toBe(1);
      expect((await prisma.user.findUniqueOrThrow({ where: { id: owner.userId } })).passkeyApprovalMode).toBe('SENSITIVE');
    });

    test('intentional unsupported-runtime fallback approves native consent with UNSUPPORTED_RUNTIME audit method while account-security routes stay gated', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const auth = { cookie: owner.cookie };
      const path = await nativeRequest(owner);
      const { passkey: offered, approval } = await preview(owner, path);
      expect(offered.required).toBe(true);

      await expectRefusal(await post(`${path}/approve`, auth, approval), 'passkey_approval_required');
      const approved = await post(`${path}/approve`, auth, { ...approval, passkeyUnsupported: true });
      expect(approved.status, await approved.clone().text()).toBe(200);
      expect(await approved.json()).toMatchObject({ status: 'APPROVED', hosting: 'existing' });
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id: requestIdOf(path) } })).approvalPasskeyMethod)
        .toBe('UNSUPPORTED_RUNTIME');

      // Account-management endpoints stay strictly passkey-gated even if passkeyUnsupported is passed.
      const epoch = Number((await prisma.user.findUniqueOrThrow({ where: { id: owner.userId } })).tinyCloudManageKeyPolicyEpoch);
      await expectRefusal(await post('/api/account/passkey-approval', auth,
        { mode: 'NEVER', passkeyUnsupported: true }, 'PATCH'), 'passkey_approval_required');
      await expectRefusal(await post('/api/account/tinycloud-manage-key', auth,
        { mode: 'USER_CONTROLLED_SHARED', expectedEpoch: epoch, confirmation: 'TAKE CONTROL', passkeyUnsupported: true }, 'PATCH'), 'passkey_approval_required');
      await expectRefusal(await post('/api/account/tinycloud-apps/some-app', auth,
        { enabled: true, expectedEpoch: epoch, confirmation: 'TAKE CONTROL', passkeyUnsupported: true }, 'PATCH'), 'passkey_approval_required');
      expect((await prisma.user.findUniqueOrThrow({ where: { id: owner.userId } })).passkeyApprovalMode).toBe('ALWAYS');
    });

    test('native consent needs the passkey assertion when the session has a passkey record, even with the unsupported-runtime flag', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      await prisma.session.update({ where: { id: owner.sessionId }, data: { lastPasskeyAt: new Date() } });
      const auth = { cookie: owner.cookie };
      const path = await nativeRequest(owner);
      const { passkey: offered, approval } = await preview(owner, path);
      expect(offered.required).toBe(true);

      await expectRefusal(await post(`${path}/approve`, auth, { ...approval, passkeyUnsupported: true }), 'passkey_approval_required');
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id: requestIdOf(path) } })).status).not.toBe('APPROVED');
    });

    test('a passkey sign-in without a flow header marks its session, and the unsupported-runtime flag is refused for that session', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const path = await nativeRequest(owner);

      const signedIn = await passkeySignIn(passkey, null);
      expect(signedIn.response.status, await signedIn.response.clone().text()).toBe(200);
      const session = await prisma.session.findFirstOrThrow({ where: { userId: owner.userId, id: { not: owner.sessionId } } });
      expect(session.lastPasskeyAt).not.toBeNull();
      expect(session.lastPasskeyId).toBeNull();

      const { approval } = await preview(owner, path, signedIn.cookie);
      await expectRefusal(await post(`${path}/approve`, { cookie: signedIn.cookie }, { ...approval, passkeyUnsupported: true }), 'passkey_approval_required');
      expect((await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id: requestIdOf(path) } })).status).not.toBe('APPROVED');
    });
  });
}
