// Confirming an approval with an email code or a passkey on another device, and skipping repeat checks for an app on
// this device for the rest of a session, against the real API on PGlite with the tracked migrations. Runs in a child
// process: the API reads its relying party, origins and database when loaded.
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

if (process.env.OPENKEY_APPROVAL_STEP_UP_CHILD !== '1') {
  test('approvals can be confirmed with an email code or another device, and repeat checks skipped on request', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_APPROVAL_STEP_UP_CHILD: '1',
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
  }, 600_000);
} else {
  const api = 'https://api.openkey.test';
  const desktop = 'Mozilla/5.0 (Macintosh) OpenKeyTestDesktop/1.0';
  const phone = 'Mozilla/5.0 (iPhone) OpenKeyTestPhone/1.0';
  let directory: string;
  let prisma: PrismaClient;
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let tee: typeof import('@openkey/tee');
  let steps: typeof import('../services/approval-step-up');
  let gate: typeof import('../services/approval-passkey');
  let stepUpCodeDigest: typeof import('../services/email-code-storage').stepUpCodeDigest;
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
    directory = await mkdtemp(join(tmpdir(), 'openkey-approval-step-up-'));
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
    steps = await import('../services/approval-step-up');
    gate = await import('../services/approval-passkey');
    stepUpCodeDigest = (await import('../services/email-code-storage')).stepUpCodeDigest;
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    globalThis.fetch = originalFetch;
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  type Session = { sessionId: string; cookie: string };
  type Account = Session & { userId: string; email: string; keyId: string; address: string };

  async function newSession(userId: string, expiresInMs = 86_400_000): Promise<Session> {
    const sessionId = randomUUID();
    const token = randomBytes(32).toString('base64url');
    await prisma.session.create({ data: { id: sessionId, userId, token, expiresAt: new Date(Date.now() + expiresInMs) } });
    return { sessionId, cookie: (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]! };
  }

  async function account(mode: 'ALWAYS' | 'SENSITIVE' = 'ALWAYS'): Promise<Account> {
    const userId = randomUUID();
    const email = `${userId}@example.test`;
    await prisma.user.create({ data: { id: userId, email, name: userId, emailVerified: true, passkeyApprovalMode: mode } });
    const session = await newSession(userId);
    const privateKey = tee.generatePrivateKey();
    const address = tee.getAddressFromPrivateKey(privateKey);
    const sealingContext = randomBytes(32).toString('base64url');
    const sealingKey = await tee.createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
    const key = await prisma.ethereumKey.create({ data: {
      userId, address, publicKey: '0x1', sealedBlob: await tee.seal(privateKey, sealingKey), sealingContext,
      keyType: 'MANAGED', isCanonicalTinyCloud: true,
    } });
    return { userId, email, ...session, keyId: key.id, address };
  }

  const send = (path: string, cookie: string, body?: unknown, method = 'POST', userAgent = desktop) =>
    app.fetch(new Request(`${api}${path}`, {
      method,
      headers: { origin: web, 'content-type': 'application/json', cookie, 'user-agent': userAgent },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }));

  async function json<T = Record<string, unknown>>(response: Response | Promise<Response>, status: number): Promise<T> {
    const answer = await response;
    expect(answer.status, await answer.clone().text()).toBe(status);
    return await answer.json() as T;
  }

  type StepUpDescriptor = { methods: string[]; sessionSkipEligible: boolean; callerLabel: string | null; managedSigning: boolean };
  type Offer = { required: false } | {
    required: true; challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON;
    stepUp?: StepUpDescriptor; sessionTrust?: { id: string; callerLabel: string };
  };
  type RequiredOffer = Extract<Offer, { required: true }>;
  const required = (offer: Offer): RequiredOffer => {
    if (!offer.required) throw new Error('expected the approval to ask');
    return offer;
  };

  async function refused(response: Response | Promise<Response>, code: string) {
    return await json<{ code: string; stepUp?: StepUpDescriptor }>(response, 403).then((body) => {
      expect(body.code).toBe(code);
      return body;
    });
  }

  // ---------------------------------------------------------------------------------------------------------------
  // Step-ups through the real routes

  async function startStepUp(session: Session, challengeToken: string, method: 'email' | 'qr_passkey', trustRequested = false) {
    return await json<{ stepUpId: string; method: string; link?: string; email?: string; trustRequested: boolean }>(
      send('/api/approval-step-up', session.cookie, { challengeToken, method, trustRequested }), 200);
  }

  /** The code in the email is random; the test stores a known one in its place. */
  async function knownCode(session: Session, stepUpId: string, code = '123456') {
    const identifier = steps.approvalCodeIdentifier(session.sessionId, stepUpId);
    await prisma.verification.updateMany({ where: { identifier }, data: { value: `${stepUpCodeDigest(identifier, code)}:0` } });
  }

  async function emailStepUp(session: Session, challengeToken: string, trustRequested = false) {
    const started = await startStepUp(session, challengeToken, 'email', trustRequested);
    await knownCode(session, started.stepUpId);
    await json(send(`/api/approval-step-up/${started.stepUpId}/email-code`, session.cookie, { code: '123456' }), 200);
    return started.stepUpId;
  }

  const linkParts = (link: string) => {
    const url = new URL(link);
    expect(`${url.origin}${url.pathname}`).toBe(`${web}/approve/x`);
    const [id, linkSecret] = url.hash.slice(1).split('.');
    return { id: id!, secret: linkSecret! };
  };

  async function phoneStepUp(desktopSession: Session, phoneSession: Session, passkey: SoftPasskey, challengeToken: string, trustRequested = false) {
    const started = await startStepUp(desktopSession, challengeToken, 'qr_passkey', trustRequested);
    const { id, secret: linkSecret } = linkParts(started.link!);
    const opened = await json<{ options: PublicKeyCredentialRequestOptionsJSON }>(
      send(`/api/approval-step-up/${id}/open`, phoneSession.cookie, { secret: linkSecret }, 'POST', phone), 200);
    await json(send(`/api/approval-step-up/${id}/confirm`, phoneSession.cookie,
      { secret: linkSecret, response: passkey.assert(opened.options) }, 'POST', phone), 200);
    return id;
  }

  const trustRows = (userId: string) => prisma.approvalSessionTrust.findMany({ where: { userId } });

  // ---------------------------------------------------------------------------------------------------------------
  // The routes that approve

  const permissions = [
    { service: 'tinycloud.kv', space: 'synthetic-proof', path: 'notes', actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] },
    { service: 'tinycloud.capabilities', space: 'synthetic-proof', path: '', actions: ['tinycloud.capabilities/read'] },
  ];
  const delegateBody = (owner: Account) => {
    const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    return { keyId: owner.keyId, jwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, host: 'https://node.example.test', permissions, expiry: '3600s' };
  };

  /** The delegate page's prepared approval. */
  async function delegatePrepared(owner: Account) {
    const body = delegateBody(owner);
    const prepared = await json<{ prepared: { siwe: string }; authorizationContext: { token: string }; selectedActionKeys: string[]; passkey: Offer }>(
      send('/api/delegate/prepare', owner.cookie, body), 200);
    return {
      passkey: prepared.passkey,
      approval: {
        ...body, protocolVersion: 1, prepared: prepared.prepared,
        authorizationContextToken: prepared.authorizationContext.token, selectedActionIds: prepared.selectedActionKeys,
      },
    };
  }

  /** A popup sign-in from a checked origin; the app is `openkey.test`. */
  async function authorizeSignPreview(owner: Account, session: Session = owner, userAgent = desktop) {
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
    const context = await json<{ authorizationContextToken: string; allowedActionIds: string[] }>(send('/api/delegate/authorize-sign-prepare',
      session.cookie, { keyId: owner.keyId, siwe, jwk: sessionJwk, host: 'https://node.example.test', requestOrigin: web }, 'POST', userAgent), 200);
    const preview = await json<{ previewApprovalToken: string; signedMessage: string; passkey: Offer }>(send('/api/delegate/authorize-sign-preview',
      session.cookie, { authorizationContextToken: context.authorizationContextToken, selectedActionIds: context.allowedActionIds }, 'POST', userAgent), 200);
    return {
      passkey: preview.passkey,
      signedMessage: preview.signedMessage,
      approval: {
        authorizationContextToken: context.authorizationContextToken, previewApprovalToken: preview.previewApprovalToken,
        selectedActionIds: context.allowedActionIds, protocolVersion: 1,
      },
    };
  }
  const authorizeSign = (session: Session, body: unknown, userAgent = desktop) =>
    send('/api/delegate/authorize-sign', session.cookie, body, 'POST', userAgent);

  // A registered native app.
  const nativeHost = 'https://tee.node.tinycloud.xyz';
  const appId = 'xyz.tinycloud.steptest';
  async function nativeClient() {
    const clientId = `ok_${randomBytes(16).toString('hex')}`;
    await prisma.oauthClient.create({ data: {
      id: randomUUID(), clientId, name: 'Notes for TinyCloud', public: true, type: 'native', tokenEndpointAuthMethod: 'none',
      redirectUris: [`${appId}://callback`], scopes: ['openid', 'tinycloud:delegation'], contacts: [],
      tinycloudNativeDelegation: {
        version: 1, appId, tinycloudHost: nativeHost, kv: { paths: [`${appId}/notes/`], actions: ['get', 'list'] },
        maxDelegationTtlSeconds: 3600, grantLifetimeSeconds: 86_400, siweDomain: 'openkey.so',
      },
    } });
    return clientId;
  }
  async function nativeRequest(owner: Account, clientId: string) {
    if (!await prisma.tinyCloudBootstrapState.findFirst({ where: { userId: owner.userId }, select: { id: true } })) {
      await prisma.tinyCloudBootstrapState.create({ data: {
        userId: owner.userId, keyId: owner.keyId, address: owner.address, chainId: 1, tinycloudHost: nativeHost,
        bootstrapVersion: 'test', status: 'complete', checkedAt: new Date(), completedAt: new Date(),
      } });
    }
    hostedSpace = { host: nativeHost, spaceId: `tinycloud:pkh:eip155:1:${owner.address}:applications` };
    const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    const sessionJwk = { kty: 'OKP', crv: 'Ed25519', x: jwk.x! };
    const { reviewerSessionDid } = await import('../services/reviewer-delegation');
    const id = randomBytes(16).toString('hex');
    await prisma.tinyCloudNativeRequest.create({ data: {
      id, clientId, redirectUri: `${appId}://callback`, state: 'state', codeChallenge: 'challenge',
      scopes: ['openid', 'tinycloud:delegation'], sessionDid: reviewerSessionDid(sessionJwk)!, sessionJwk,
      sessionJkt: randomBytes(32).toString('base64url'),
      requestedPermissions: [
        { service: 'tinycloud.capabilities', space: 'applications', path: '', actions: ['tinycloud.capabilities/read'] },
        { service: 'tinycloud.kv', space: 'applications', path: `${appId}/notes/`, actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] },
      ],
      ttlSeconds: 3600, status: 'RESOLVED', userId: owner.userId,
      requestUriExpiresAt: new Date(Date.now() + 600_000), expiresAt: new Date(Date.now() + 600_000),
    } });
    return { id, path: `/api/oauth/tinycloud/requests/${id}` };
  }
  async function nativePreview(owner: Account, path: string) {
    const body = await json<{ revision: number; digest: string; sessionSiwe: string; passkey: Offer }>(send(`${path}/prepare`, owner.cookie, {}), 200);
    return { passkey: body.passkey, approval: { revision: body.revision, digest: body.digest, sessionSiwe: body.sessionSiwe } };
  }
  const nativeMethod = async (id: string) => (await prisma.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id } })).approvalPasskeyMethod;

  const typedData = {
    domain: { name: 'Example', version: '1' },
    types: { Mail: [{ name: 'contents', type: 'string' }] },
    primaryType: 'Mail',
    message: { contents: 'hi' },
  };

  // ---------------------------------------------------------------------------------------------------------------

  describe('every approval route needs a passkey answer or a confirmed step-up', () => {
    test('a body that says the window cannot use passkeys, or a passkeys=false parameter, changes nothing', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const claim = { passkeyUnsupported: true };

      // The delegate page.
      const s1 = await delegatePrepared(owner);
      expect(required(s1.passkey).stepUp).toMatchObject({ methods: ['qr_passkey', 'email'], sessionSkipEligible: false, managedSigning: false });
      await refused(send('/api/delegate', owner.cookie, { ...s1.approval, ...claim }), 'passkey_approval_required');
      await refused(send('/api/delegate?passkeys=false', owner.cookie, { ...s1.approval, ...claim }), 'passkey_approval_required');
      // An approval without a prepared context: no challenge can be bound to bytes made at approval, so the app is
      // asked to update.
      await refused(send('/api/delegate', owner.cookie, { ...delegateBody(owner), ...claim }), 'approval_update_required');
      // A popup sign-in.
      const s3 = await authorizeSignPreview(owner);
      const s3Refusal = await refused(authorizeSign(owner, { ...s3.approval, ...claim }), 'passkey_approval_required');
      expect(s3Refusal.stepUp).toMatchObject({ methods: ['qr_passkey', 'email'], sessionSkipEligible: true, callerLabel: 'openkey.test' });
      // A native app.
      const native = await nativeRequest(owner, await nativeClient());
      const s6 = await nativePreview(owner, native.path);
      expect(required(s6.passkey).stepUp).toMatchObject({ sessionSkipEligible: true, callerLabel: 'Notes for TinyCloud' });
      await refused(send(`${native.path}/approve?passkeys=false`, owner.cookie, { ...s6.approval, ...claim }), 'passkey_approval_required');
      expect(await nativeMethod(native.id)).toBeNull();
      // Signing with a managed key.
      const sign = `/api/keys/${owner.keyId}/sign`;
      const s7 = await refused(send(`${sign}?passkeys=false`, owner.cookie, { message: 'hello', ...claim }), 'passkey_approval_required');
      expect(s7.stepUp).toEqual({ methods: ['qr_passkey'], sessionSkipEligible: false, callerLabel: null, managedSigning: true });
      await refused(send(`/api/keys/${owner.keyId}/sign-typed-data`, owner.cookie, { ...typedData, ...claim }), 'passkey_approval_required');
    });
  });

  describe('email code', () => {
    test('a code confirms exactly its request, in its session, three tries, five minutes, once', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const other = await newSession(owner.userId);

      // Three wrong codes end the code; the right one no longer works after that.
      const first = await authorizeSignPreview(owner);
      const started = await startStepUp(owner, required(first.passkey).challengeToken, 'email');
      expect(started).toMatchObject({ method: 'email', email: owner.email, trustRequested: false });
      await knownCode(owner, started.stepUpId);
      const codeRoute = `/api/approval-step-up/${started.stepUpId}/email-code`;
      expect((await json(send(codeRoute, owner.cookie, { code: '000000' }), 400)).code).toBe('step_up_code_invalid');
      expect((await json(send(codeRoute, owner.cookie, { code: '000001' }), 400)).code).toBe('step_up_code_invalid');
      expect((await json(send(codeRoute, owner.cookie, { code: '000002' }), 429)).code).toBe('step_up_code_attempts');
      expect((await send(codeRoute, owner.cookie, { code: '123456' })).status).not.toBe(200);
      // Another session of the account cannot enter the code.
      const second = await startStepUp(owner, required(first.passkey).challengeToken, 'email');
      await knownCode(owner, second.stepUpId);
      expect((await send(`/api/approval-step-up/${second.stepUpId}/email-code`, other.cookie, { code: '123456' })).status).toBe(400);
      await json(send(`/api/approval-step-up/${second.stepUpId}/email-code`, owner.cookie, { code: '123456' }), 200);

      // Verified for the first preview: not for another request, not from another session.
      const otherPreview = await authorizeSignPreview(owner);
      await refused(authorizeSign(owner, { ...otherPreview.approval, approvalStepUpId: second.stepUpId }), 'approval_step_up_invalid');
      await refused(authorizeSign(other, { ...first.approval, approvalStepUpId: second.stepUpId }), 'approval_step_up_invalid');
      const signed = await json<{ signedMessage: string }>(authorizeSign(owner, { ...first.approval, approvalStepUpId: second.stepUpId }), 200);
      expect(signed.signedMessage).toBe(first.signedMessage);
      expect((await prisma.approvalStepUp.findUniqueOrThrow({ where: { id: second.stepUpId } })).status).toBe('consumed');
      // Not opted in: no skip.
      expect(await trustRows(owner.userId)).toHaveLength(0);
      // Used once.
      const again = await authorizeSignPreview(owner);
      await refused(authorizeSign(owner, { ...again.approval, approvalStepUpId: second.stepUpId }), 'approval_step_up_invalid');

      // Expired.
      const late = await emailStepUp(owner, required(again.passkey).challengeToken);
      await prisma.approvalStepUp.update({ where: { id: late }, data: { expiresAt: new Date(Date.now() - 1_000) } });
      await refused(authorizeSign(owner, { ...again.approval, approvalStepUpId: late }), 'approval_step_up_invalid');
      expect(await json(send(`/api/approval-step-up/${late}`, owner.cookie, undefined, 'GET'), 200)).toMatchObject({ status: 'verified' });
    });

    test('five codes an hour per account', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const { passkey } = await authorizeSignPreview(owner);
      for (let sent = 0; sent < 5; sent++) await startStepUp(owner, required(passkey).challengeToken, 'email');
      const limited = await json(send('/api/approval-step-up', owner.cookie,
        { challengeToken: required(passkey).challengeToken, method: 'email', trustRequested: false }), 429);
      expect(limited.code).toBe('step_up_rate_limited');
    });

    test('a step-up for a caller is not spent by another caller', async () => {
      const owner = await account();
      const subject = { userId: owner.userId, sessionId: owner.sessionId };
      const binding = { purpose: 'key_sign', requestDigest: randomBytes(32).toString('hex') };
      const caller = appCaller();
      const id = await verifiedStepUp(owner, binding, caller, true);
      expect(await steps.consumeApprovalStepUp(prisma as never, subject, binding, steps.originCaller('https://other.example'), id, desktop)).toBeNull();
      expect(await steps.consumeApprovalStepUp(prisma as never, { ...subject, sessionId: randomUUID() }, binding, caller, id, desktop)).toBeNull();
      expect(await steps.consumeApprovalStepUp(prisma as never, subject, { ...binding, requestDigest: 'x' }, caller, id, desktop)).toBeNull();
      expect((await prisma.approvalStepUp.findUniqueOrThrow({ where: { id } })).status).toBe('verified');
      expect(await steps.consumeApprovalStepUp(prisma as never, subject, binding, caller, id, desktop)).toBe('EMAIL_CODE');
    });
  });

  describe('confirming on another device', () => {
    test('message signing: only the account that asked, a passkey that can approve, with user verification, once', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const signInOnly = await createSoftPasskey(prisma, owner.userId, false, web);
      const phoneSession = await newSession(owner.userId);
      const stranger = await account();
      const sign = `/api/keys/${owner.keyId}/sign`;
      const offer = required(await json<Offer>(send(`${sign}/passkey`, owner.cookie, { message: 'hello' }), 200));
      expect(offer.stepUp).toEqual({ methods: ['qr_passkey'], sessionSkipEligible: false, callerLabel: null, managedSigning: true });

      // Signing a message is confirmed with a passkey only, and is never skipped.
      expect((await json(send('/api/approval-step-up', owner.cookie,
        { challengeToken: offer.challengeToken, method: 'email' }), 400)).code).toBe('step_up_method_unavailable');
      const started = await startStepUp(owner, offer.challengeToken, 'qr_passkey', true);
      expect(started.trustRequested).toBe(false);
      const { id, secret: linkSecret } = linkParts(started.link!);
      expect(await prisma.approvalStepUp.findUniqueOrThrow({ where: { id } })).not.toHaveProperty('secret');
      expect((await prisma.approvalStepUp.findUniqueOrThrow({ where: { id } })).secretHash).not.toContain(linkSecret);

      // Another account; a wrong secret.
      const wrongAccount = await json(send(`/api/approval-step-up/${id}/open`, stranger.cookie, { secret: linkSecret }, 'POST', phone), 403);
      expect(wrongAccount).toMatchObject({ code: 'step_up_wrong_account', maskedEmail: `${owner.email[0]}•••@example.test` });
      await json(send(`/api/approval-step-up/${id}/open`, phoneSession.cookie, { secret: 'A'.repeat(43) }, 'POST', phone), 404);

      // The page on the phone shows what the server holds.
      const open = () => json<{ summary: string; callerLabel: string | null; managedSigning: boolean; trustRequested: boolean; options: PublicKeyCredentialRequestOptionsJSON }>(
        send(`/api/approval-step-up/${id}/open`, phoneSession.cookie, { secret: linkSecret }, 'POST', phone), 200);
      const opened = await open();
      expect(opened).toMatchObject({ summary: 'Sign a message with your OpenKey account', callerLabel: null, managedSigning: true, trustRequested: false });
      expect(await json(send(`/api/approval-step-up/${id}`, owner.cookie, undefined, 'GET'), 200)).toMatchObject({ status: 'opened' });
      const confirm = (response: unknown) => send(`/api/approval-step-up/${id}/confirm`, phoneSession.cookie, { secret: linkSecret, response }, 'POST', phone);

      // A passkey that only signs in; no user verification. Each try spends the challenge.
      expect((await json(confirm(signInOnly.assert((await open()).options)), 403)).code).toBe('passkey_not_step_up_capable');
      expect((await json(confirm(passkey.assert((await open()).options, { userVerified: false })), 403)).code).toBe('passkey_approval_invalid');
      const reopened = await open();
      const answer = passkey.assert(reopened.options);
      await json(confirm(answer), 200);
      expect((await confirm(answer)).status).toBe(410);
      expect(await json(send(`/api/approval-step-up/${id}`, owner.cookie, undefined, 'GET'), 200)).toMatchObject({ status: 'verified' });

      // The step-up is not the phone session's: it cannot approve with it.
      await refused(send(sign, phoneSession.cookie, { message: 'hello', approvalStepUpId: id }), 'approval_step_up_invalid');
      // Two approvals race for one step-up: exactly one signs.
      const raced = await Promise.all([
        send(sign, owner.cookie, { message: 'hello', approvalStepUpId: id }),
        send(sign, owner.cookie, { message: 'hello', approvalStepUpId: id }),
      ]);
      expect(raced.map((response) => response.status).sort()).toEqual([200, 403]);
      expect(await trustRows(owner.userId)).toHaveLength(0);
      expect((await prisma.approvalStepUp.findUniqueOrThrow({ where: { id } })).status).toBe('consumed');
    });

    test('a declined request is over on both devices', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const phoneSession = await newSession(owner.userId);
      const offer = required(await json<Offer>(send(`/api/keys/${owner.keyId}/sign/passkey`, owner.cookie, { message: 'hello' }), 200));
      const started = await startStepUp(owner, offer.challengeToken, 'qr_passkey');
      const { id, secret: linkSecret } = linkParts(started.link!);
      await json(send(`/api/approval-step-up/${id}/decline`, phoneSession.cookie, { secret: linkSecret }, 'POST', phone), 200);
      expect(await json(send(`/api/approval-step-up/${id}`, owner.cookie, undefined, 'GET'), 200)).toMatchObject({ status: 'declined' });
      await json(send(`/api/approval-step-up/${id}/open`, phoneSession.cookie, { secret: linkSecret }, 'POST', phone), 410);
      await refused(send(`/api/keys/${owner.keyId}/sign`, owner.cookie, { message: 'hello', approvalStepUpId: id }), 'approval_step_up_invalid');
    });
  });

  describe("don't ask again this session", () => {
    test('opting in skips repeat checks for that app, in that session and browser only', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const other = await newSession(owner.userId);

      const first = await authorizeSignPreview(owner);
      const stepUpId = await emailStepUp(owner, required(first.passkey).challengeToken, true);
      await json(authorizeSign(owner, { ...first.approval, approvalStepUpId: stepUpId }), 200);
      const [trust] = await trustRows(owner.userId);
      expect(trust).toMatchObject({ sessionId: owner.sessionId, callerLabel: 'openkey.test', method: 'email_code', stepUpId });
      expect(trust!.absoluteExpiresAt.getTime() - trust!.createdAt.getTime()).toBe(8 * 3_600_000);
      expect(trust!.idleExpiresAt.getTime() - trust!.createdAt.getTime()).toBe(30 * 60_000);

      // The next approval for the app asks nothing.
      const second = await authorizeSignPreview(owner);
      expect(required(second.passkey).sessionTrust).toMatchObject({ id: trust!.id, callerLabel: 'openkey.test' });
      await json(authorizeSign(owner, second.approval), 200);
      expect((await prisma.approvalSessionTrust.findUniqueOrThrow({ where: { id: trust!.id } })).lastUsedAt.getTime())
        .toBeGreaterThan(trust!.lastUsedAt.getTime());
      // A passkey answer that is sent is checked, skip or not.
      const third = await authorizeSignPreview(owner);
      const forOther = required((await authorizeSignPreview(owner)).passkey);
      await refused(authorizeSign(owner, { ...third.approval, passkeyAssertion: { challengeToken: forOther.challengeToken, response: passkey.assert(forOther.options) } }),
        'passkey_approval_invalid');
      // Another session of the account asks.
      const elsewhere = await authorizeSignPreview(owner, other);
      expect(required(elsewhere.passkey).sessionTrust).toBeUndefined();
      await refused(authorizeSign(other, elsewhere.approval), 'passkey_approval_required');
      // The session's cookie in another browser asks, and the skip ends.
      const moved = await authorizeSignPreview(owner, owner, phone);
      await refused(authorizeSign(owner, moved.approval, phone), 'passkey_approval_required');
      expect(await trustRows(owner.userId)).toHaveLength(0);
    });

    test('skips are listed for the account and can be stopped', async () => {
      const owner = await account();
      await createSoftPasskey(prisma, owner.userId, true, web);
      const again = await authorizeSignPreview(owner);
      await json(authorizeSign(owner, { ...again.approval, approvalStepUpId: await emailStepUp(owner, required(again.passkey).challengeToken, true) }), 200);
      const listed = await json<{ trusts: Array<{ id: string; callerLabel: string; current: boolean }> }>(
        send('/api/approval-step-up/trust', owner.cookie, undefined, 'GET'), 200);
      expect(listed.trusts).toEqual([expect.objectContaining({ callerLabel: 'openkey.test', current: true })]);
      const stranger = await account();
      await json(send(`/api/approval-step-up/trust/${listed.trusts[0]!.id}`, stranger.cookie, undefined, 'DELETE'), 404);
      await json(send(`/api/approval-step-up/trust/${listed.trusts[0]!.id}`, owner.cookie, undefined, 'DELETE'), 200);
      const next = await authorizeSignPreview(owner);
      await refused(authorizeSign(owner, next.approval), 'passkey_approval_required');
    });

    test('the phone can confirm and opt in too; a registered app records how each approval was confirmed', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const phoneSession = await newSession(owner.userId);
      const client = await nativeClient();

      const a = await nativeRequest(owner, client);
      const aPreview = await nativePreview(owner, a.path);
      const viaEmail = await emailStepUp(owner, required(aPreview.passkey).challengeToken, true);
      await json(send(`${a.path}/approve`, owner.cookie, { ...aPreview.approval, approvalStepUpId: viaEmail }), 200);
      expect(await nativeMethod(a.id)).toBe('EMAIL_CODE');

      const b = await nativeRequest(owner, client);
      const bPreview = await nativePreview(owner, b.path);
      expect(required(bPreview.passkey).sessionTrust).toMatchObject({ callerLabel: 'Notes for TinyCloud' });
      await json(send(`${b.path}/approve`, owner.cookie, bPreview.approval), 200);
      expect(await nativeMethod(b.id)).toBe('SESSION_TRUST');

      // Another app is another caller.
      const c = await nativeRequest(owner, await nativeClient());
      const cPreview = await nativePreview(owner, c.path);
      await refused(send(`${c.path}/approve`, owner.cookie, cPreview.approval), 'passkey_approval_required');
      const started = await startStepUp(owner, required(cPreview.passkey).challengeToken, 'qr_passkey', true);
      const { id, secret: linkSecret } = linkParts(started.link!);
      const opened = await json<{ trustRequested: boolean; summary: string; callerLabel: string; options: PublicKeyCredentialRequestOptionsJSON }>(
        send(`/api/approval-step-up/${id}/open`, phoneSession.cookie, { secret: linkSecret }, 'POST', phone), 200);
      expect(opened).toMatchObject({ trustRequested: true, callerLabel: 'Notes for TinyCloud' });
      expect(opened.summary).toStartWith('Allow access to ');
      await json(send(`/api/approval-step-up/${id}/confirm`, phoneSession.cookie, { secret: linkSecret, response: passkey.assert(opened.options) }, 'POST', phone), 200);
      await json(send(`${c.path}/approve`, owner.cookie, { ...cPreview.approval, approvalStepUpId: id }), 200);
      expect(await nativeMethod(c.id)).toBe('CROSS_DEVICE_PASSKEY');
      // The skip is the desktop session's, not the phone's.
      expect((await trustRows(owner.userId)).map((row) => row.sessionId)).toEqual([owner.sessionId, owner.sessionId]);
      expect((await trustRows(owner.userId)).map((row) => row.method).sort()).toEqual(['cross_device_passkey', 'email_code']);
    });

    test('no skip for the delegate page, message signing or an app without a checked name', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      const phoneSession = await newSession(owner.userId);
      const s1 = await delegatePrepared(owner);
      expect(required(s1.passkey).stepUp?.sessionSkipEligible).toBe(false);
      const started = await startStepUp(owner, required(s1.passkey).challengeToken, 'email', true);
      expect(started.trustRequested).toBe(false);
      await knownCode(owner, started.stepUpId);
      await json(send(`/api/approval-step-up/${started.stepUpId}/email-code`, owner.cookie, { code: '123456' }), 200);
      await json(send('/api/delegate', owner.cookie, { ...s1.approval, approvalStepUpId: started.stepUpId }), 200);

      const sign = `/api/keys/${owner.keyId}/sign`;
      const offer = required(await json<Offer>(send(`${sign}/passkey`, owner.cookie, { message: 'hello' }), 200));
      const id = await phoneStepUp(owner, phoneSession, passkey, offer.challengeToken, true);
      await json(send(sign, owner.cookie, { message: 'hello', approvalStepUpId: id }), 200);
      expect(await trustRows(owner.userId)).toHaveLength(0);
      await refused(send(sign, owner.cookie, { message: 'hello' }), 'passkey_approval_required');
    });

    test('a skip never stands in for the passkey that account settings and key export ask for', async () => {
      const owner = await account();
      const passkey = await createSoftPasskey(prisma, owner.userId, true, web);
      await prisma.passkey.update({ where: { id: passkey.id }, data: { createdAt: new Date(Date.now() - 2 * 24 * 3_600_000) } });
      const first = await authorizeSignPreview(owner);
      await json(authorizeSign(owner, { ...first.approval, approvalStepUpId: await emailStepUp(owner, required(first.passkey).challengeToken, true) }), 200);
      expect(await trustRows(owner.userId)).toHaveLength(1);

      await refused(send('/api/account/passkey-approval', owner.cookie, { mode: 'NEVER' }, 'PATCH'), 'passkey_approval_required');
      const exported = await send(`/api/keys/${owner.keyId}/export/request`, owner.cookie,
        { confirmation: `EXPORT ${owner.address.slice(-6)}`, emailOtp: '123456' });
      expect(await exported.json()).toMatchObject({ code: 'passkey_required' });
      const session = await prisma.session.findUniqueOrThrow({ where: { id: owner.sessionId } });
      expect(session.lastPasskeyAt).toBeNull();
      expect((await prisma.user.findUniqueOrThrow({ where: { id: owner.userId } })).passkeyApprovalMode).toBe('ALWAYS');
      expect(await trustRows(owner.userId)).toHaveLength(1);
    });
  });

  // ---------------------------------------------------------------------------------------------------------------
  // The gate and the skip, with a clock

  /** A verified email step-up written as the routes leave it, for a caller and request the test picks. */
  async function verifiedStepUp(owner: Session & { userId: string }, binding: { purpose: string; requestDigest: string },
    caller: import('../services/approval-step-up').ApprovalCaller, trustRequested: boolean, now = new Date()) {
    const id = randomBytes(16).toString('base64url');
    await prisma.approvalStepUp.create({ data: {
      id, userId: owner.userId, sessionId: owner.sessionId, purpose: binding.purpose, requestDigest: binding.requestDigest,
      callerKey: caller.key, callerLabel: caller.label, summary: 'Allow access', trustRequested, method: 'email_code',
      status: 'verified', verifiedAt: now, expiresAt: new Date(now.getTime() + 5 * 60_000), createdAt: now,
    } });
    return id;
  }

  const appCaller = () => steps.originCaller('https://app.example');
  async function trusted(owner: Session & { userId: string }, now = new Date()) {
    const binding = { purpose: 'key_sign', requestDigest: randomBytes(32).toString('hex') };
    const id = await verifiedStepUp(owner, binding, appCaller(), true, now);
    expect(await steps.consumeApprovalStepUp(prisma as never, { userId: owner.userId, sessionId: owner.sessionId }, binding, appCaller(), id, desktop, now))
      .toBe('EMAIL_CODE');
    return { userId: owner.userId, sessionId: owner.sessionId };
  }
  const use = (subject: { userId: string; sessionId: string }, at: Date, caller = appCaller(), userAgent = desktop) =>
    steps.useSessionTrust(prisma as never, subject, caller, userAgent, at);

  describe('the skip, with a clock', () => {
    test('30 minutes idle, sliding with each use; never past 8 hours', async () => {
      const owner = await account();
      const start = new Date();
      const subject = await trusted(owner, start);
      const at = (minutes: number) => new Date(start.getTime() + minutes * 60_000);
      expect(await use(subject, at(29))).toBe(true);
      expect(await use(subject, at(58))).toBe(true);
      expect(await use(subject, at(89))).toBe(false);
      expect(await trustRows(owner.userId)).toHaveLength(0);

      const again = await trusted(owner, start);
      for (let minutes = 25; minutes < 8 * 60; minutes += 25) expect(await use(again, at(minutes))).toBe(true);
      expect(await use(again, at(8 * 60))).toBe(false);
    });

    test('never past the session', async () => {
      const owner = await account();
      const short = await newSession(owner.userId, 3_600_000);
      const start = new Date();
      const subject = await trusted({ ...short, userId: owner.userId }, start);
      const [trust] = await trustRows(owner.userId);
      const session = await prisma.session.findUniqueOrThrow({ where: { id: short.sessionId } });
      expect(trust!.absoluteExpiresAt.getTime()).toBe(session.expiresAt.getTime());
      expect(await use(subject, new Date(start.getTime() + 25 * 60_000))).toBe(true);
      expect(await use(subject, new Date(start.getTime() + 50 * 60_000))).toBe(true);
      expect(await use(subject, new Date(session.expiresAt.getTime() + 1))).toBe(false);
    });

    test('only for the caller and browser it was given for', async () => {
      const owner = await account();
      const subject = await trusted(owner);
      expect(await use(subject, new Date(), steps.originCaller('https://other.example'))).toBe(false);
      expect(await use(subject, new Date(), steps.ownPageCaller('approval-request', 'x'))).toBe(false);
      expect(await use(subject, new Date(), steps.unattributedCaller())).toBe(false);
      expect(await use({ ...subject, sessionId: (await newSession(owner.userId)).sessionId }, new Date())).toBe(false);
      expect(await use(subject, new Date())).toBe(true);
      expect(await use(subject, new Date(), appCaller(), phone)).toBe(false);
      expect(await trustRows(owner.userId)).toHaveLength(0);
    });

    test('SENSITIVE and ALWAYS both honour a skip for an approval that asks', async () => {
      for (const mode of ['SENSITIVE', 'ALWAYS'] as const) {
        const owner = await account(mode);
        await createSoftPasskey(prisma, owner.userId, true, web);
        const subject = await trusted(owner);
        const options = { stepUp: { caller: appCaller, summary: 'Allow access', userAgent: desktop } };
        const binding = { purpose: 'key_sign' as const, requestDigest: randomBytes(32).toString('hex') };
        const result = await gate.checkApprovalPasskeyWithMethod(prisma, subject, binding, 'sensitive', undefined, undefined, undefined, options);
        expect(result).toEqual({ refusal: null, method: 'SESSION_TRUST' });
        // Without the caller the gate cannot match a skip.
        expect((await gate.checkApprovalPasskeyWithMethod(prisma, subject, binding, 'sensitive', undefined)).refusal?.code)
          .toBe('passkey_approval_required');
      }
    });

    test('ends when the account changes how it signs in or approves, or is held', async () => {
      const changes: Array<[string, (owner: Account) => Promise<unknown>]> = [
        ['a passkey is added', (owner) => createSoftPasskey(prisma, owner.userId, true, web)],
        ['a passkey is removed', async (owner) => prisma.passkey.deleteMany({ where: { userId: owner.userId } })],
        ['a passkey stops counting for approvals', (owner) => prisma.passkey.updateMany({ where: { userId: owner.userId }, data: { countsForStepUp: false } })],
        ['the approval setting is lowered', (owner) => prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'SENSITIVE' } })],
        ['the approval setting is raised', async (owner) => {
          await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'SENSITIVE' } });
          await trusted(owner);
          return prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
        }],
        ['the email changes', (owner) => prisma.user.update({ where: { id: owner.userId }, data: { email: `${randomUUID()}@example.test` } })],
        ['an authenticator app is added', (owner) => prisma.userTotpFactor.create({ data: {
          id: randomUUID(), userId: owner.userId, sealedSecret: 'x', sealingContext: randomUUID(), enrolledVia: 'passkey_step_up',
        } })],
        ['an authenticator app is removed', async (owner) => {
          await prisma.userTotpFactor.create({ data: {
            id: randomUUID(), userId: owner.userId, sealedSecret: 'x', sealingContext: randomUUID(), enrolledVia: 'passkey_step_up',
          } });
          await trusted(owner);
          return prisma.userTotpFactor.deleteMany({ where: { userId: owner.userId } });
        }],
        ['the account is locked', (owner) => prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: new Date() } })],
        ['the account is held for review', (owner) => prisma.user.update({ where: { id: owner.userId }, data: { reviewerHoldAt: new Date() } })],
        ['the session signs out', (owner) => prisma.session.delete({ where: { id: owner.sessionId } })],
      ];
      for (const [label, change] of changes) {
        const owner = await account();
        await createSoftPasskey(prisma, owner.userId, true, web);
        const subject = await trusted(owner);
        expect(await use(subject, new Date()), label).toBe(true);
        await change(owner);
        expect(await use(subject, new Date()), label).toBe(false);
      }
    });

    test('ends when the account signs out its other devices', async () => {
      const owner = await account();
      const subject = await trusted(owner);
      const otherDevice = await newSession(owner.userId);
      await trusted({ ...otherDevice, userId: owner.userId });
      const signedOut = await send('/api/auth/revoke-other-sessions', owner.cookie, {});
      expect(signedOut.status, await signedOut.clone().text()).toBe(200);
      expect(await prisma.session.count({ where: { id: otherDevice.sessionId } })).toBe(0);
      expect(await use(subject, new Date())).toBe(false);
      expect(await trustRows(owner.userId)).toHaveLength(0);
    });

    test('Account -> Devices lists only the skips an approval would honour', async () => {
      const list = (owner: Account) => steps.listSessionTrusts(prisma as never, owner.userId, owner.sessionId);
      const live = await account();
      await trusted(live);
      expect(await list(live)).toEqual([expect.objectContaining({ callerLabel: 'app.example', current: true })]);
      const changes: Array<[string, (owner: Account) => Promise<unknown>]> = [
        ['the credentials changed', (owner) => prisma.user.update({ where: { id: owner.userId }, data: { credentialEpoch: { increment: 1 } } })],
        ['the account is locked', (owner) => prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: new Date() } })],
        ['the account is held for review', (owner) => prisma.user.update({ where: { id: owner.userId }, data: { reviewerHoldAt: new Date() } })],
        ['the session ended', (owner) => prisma.session.update({ where: { id: owner.sessionId }, data: { expiresAt: new Date(Date.now() - 1000) } })],
      ];
      for (const [label, change] of changes) {
        const owner = await account();
        await trusted(owner);
        await change(owner);
        expect(await list(owner), label).toEqual([]);
      }
    });

    test('reads need only the session; writes also need the account origin', async () => {
      const owner = await account();
      await trusted(owner);
      // A same-origin browser GET (or one through the dev proxy) carries no Origin header.
      const withoutOrigin = (path: string, method: string) => app.fetch(new Request(`${api}${path}`, {
        method,
        headers: { cookie: owner.cookie, 'user-agent': desktop, 'content-type': 'application/json' },
        ...(method === 'GET' ? {} : { body: '{}' }),
      }));
      const listed = await json<{ trusts: Array<{ id: string }> }>(withoutOrigin('/api/approval-step-up/trust', 'GET'), 200);
      expect(listed.trusts).toHaveLength(1);
      await json(withoutOrigin(`/api/approval-step-up/${randomBytes(16).toString('base64url')}`, 'GET'), 404);
      await json(withoutOrigin(`/api/approval-step-up/trust/${listed.trusts[0]!.id}`, 'DELETE'), 403);
      await json(withoutOrigin('/api/approval-step-up', 'POST'), 403);
      expect(await trustRows(owner.userId)).toHaveLength(1);
    });

    test('two approvals spend one step-up: exactly one wins', async () => {
      const owner = await account();
      const binding = { purpose: 'key_sign', requestDigest: randomBytes(32).toString('hex') };
      const id = await verifiedStepUp(owner, binding, appCaller(), false);
      const subject = { userId: owner.userId, sessionId: owner.sessionId };
      const results = await Promise.all(Array.from({ length: 4 }, () =>
        steps.consumeApprovalStepUp(prisma as never, subject, binding, appCaller(), id, desktop)));
      expect(results.filter((result) => result !== null)).toEqual(['EMAIL_CODE']);
    });
  });
}
