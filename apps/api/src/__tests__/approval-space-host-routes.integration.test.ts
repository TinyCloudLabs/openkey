// The whole `space-host` approval (TC-4651) through the real routes: a command-line tool makes the link with one
// temporary key, the owner opens and answers it, and the same key collects the answer. Runs in a child process with
// its own disposable database.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { serializeSignedCookie } from 'better-call';
import { verifyMessage, Wallet } from 'ethers';
import { SiweMessage } from 'siwe';
import {
  ackApprovalResult,
  approvalSessionProof,
  collectApprovalResult,
  createLink,
  discoverApprovalResult,
  generateRelayKey,
  openRelayResult,
  signerFromJwk,
  type ApprovalRequesterState,
  type Ed25519PrivateJwk,
} from '@tinycloud/share-envelope/links';
import type { PrismaClient } from '@openkey/db';
import { createSoftPasskey } from './soft-passkey';

const ROOT = resolve(import.meta.dir, '../../../..');
const WEB_ORIGIN = 'http://localhost:5179';
const API_ORIGIN = 'http://localhost:3325';
const NODE_ORIGIN = 'https://storage.example.test';
const NODE_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';

const canonical = (value: unknown): string => Array.isArray(value)
  ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object'
    ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}`
    : JSON.stringify(value);

if (process.env.OPENKEY_SPACE_HOST_CHILD !== '1') {
  test('space-host approvals through the real routes', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'openkey-space-host-'));
    try {
      const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
        cwd: ROOT,
        env: {
          ...process.env,
          OPENKEY_SPACE_HOST_CHILD: '1',
          OPENKEY_TEST_REAL_TERMS_RELEASE: '1',
          OPENKEY_SPACE_HOST_DIR: directory,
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
  let signCookie: (token: string) => Promise<string>;
  let acceptTerms: (userId: string) => Promise<unknown>;
  let newManagedKey: () => Promise<{ address: string; sealedBlob: string; sealingContext: string }>;

  const links = new Map<string, { header: { expiresAt: string }; signature: unknown; body: string }>();
  /** Links the test links service returns without their signed record. */
  const withoutRecord = new Set<string>();
  let linksServer: ReturnType<typeof Bun.serve>;

  beforeAll(async () => {
    const directory = process.env.OPENKEY_SPACE_HOST_DIR!;
    linksServer = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      async fetch(request) {
        const { pathname } = new URL(request.url);
        if (pathname === '/v1/links' && request.method === 'POST') {
          const record = await request.json() as { header: { expiresAt: string }; signature: unknown; body: string };
          const id = [...randomBytes(26)].map((byte) => 'abcdefghijklmnopqrstuvwxyz234567'[byte % 32]).join('');
          links.set(id, record);
          return Response.json({ id, expiresAt: record.header.expiresAt }, { status: 201 });
        }
        const found = links.get(/^\/v1\/links\/([a-z2-7]{26})$/.exec(pathname)?.[1] ?? '');
        if (!found || request.method !== 'GET') return Response.json({ error: 'not_found' }, { status: 404 });
        const id = /^\/v1\/links\/([a-z2-7]{26})$/.exec(pathname)![1]!;
        return new Response(Buffer.from(found.body, 'base64url'), { headers: {
          'content-type': 'application/octet-stream',
          ...(withoutRecord.has(id) ? {} : {
            'x-link-record': Buffer.from(canonical({ header: found.header, signature: found.signature })).toString('base64url'),
          }),
        } });
      },
    });
    process.env.APPROVAL_LINKS_LOCAL_TRANSPORT = `http://127.0.0.1:${linksServer.port}`;

    const database = new PGlite(join(directory, 'db'));
    try {
      const migrations = (await readdir(join(ROOT, 'packages/db/prisma/migrations'), { withFileTypes: true }))
        .filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
      for (const migration of migrations) {
        await database.exec(await readFile(join(ROOT, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
      }
    } finally {
      await database.close();
    }
    process.env.DATABASE_URL = `pglite:${join(directory, 'db')}`;
    delete process.env.OPENKEY_DATABASE_SCHEMA;

    const tee = await import('@openkey/tee');
    newManagedKey = async () => {
      const privateKey = tee.generatePrivateKey();
      const sealingContext = randomBytes(32).toString('base64url');
      const sealingKey = await tee.createTeeClient().deriveKey(`openkey/key/${sealingContext}`);
      return { address: tee.getAddressFromPrivateKey(privateKey), sealedBlob: await tee.seal(privateKey, sealingKey), sealingContext };
    };
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    const context = await authModule.auth.$context;
    signCookie = async (token) => (await serializeSignedCookie(context.authCookies.sessionToken.name, token, context.secret)).split(';')[0]!;
    const { termsRelease } = await import('../services/terms');
    const release = termsRelease()!;
    acceptTerms = (userId) => prisma.termsAcceptance.create({ data: {
      id: randomUUID(), userId, documentId: 'terms', version: release.version, textSha256: release.textSha256, surface: 'web', appVersion: 'test',
    } });
    app = (await import('../index')).default;
  }, 120_000);

  afterAll(async () => {
    linksServer?.stop(true);
    await prisma?.$disconnect();
  });

  interface Owner { userId: string; cookie: string; keyId: string; address: string }

  async function signedIn(key: { address: string } & ({ keyType: 'EXTERNAL' } | { keyType: 'MANAGED'; sealedBlob: string; sealingContext: string })): Promise<Owner> {
    const userId = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, emailVerified: true } });
    await acceptTerms(userId);
    const token = randomBytes(32).toString('base64url');
    await prisma.session.create({ data: { id: randomUUID(), userId, token, expiresAt: new Date(Date.now() + 3_600_000) } });
    const row = await prisma.ethereumKey.create({ data: {
      userId, publicKey: '0x01', isCanonicalTinyCloud: key.keyType === 'MANAGED', ...key,
    } });
    return { userId, cookie: await signCookie(token), keyId: row.id, address: key.address };
  }
  const managedOwner = async () => signedIn({ keyType: 'MANAGED', ...await newManagedKey() });

  /** The command-line side: make the link and keep the state it would save. */
  async function makeLink(address: string, changes: {
    request?: Record<string, unknown>; payload?: Record<string, unknown>; expiresInMs?: number;
  } = {}) {
    const { kty, crv, x, d } = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as Ed25519PrivateJwk;
    const signingKey = { kty, crv, x, d };
    const issuer = signerFromJwk(signingKey);
    const relay = generateRelayKey();
    const spaceId = `tinycloud:pkh:eip155:1:${address}:photos`;
    const created = await createLink({
      type: 'openkey-approval-request',
      issuerKey: issuer,
      apiOrigin: 'https://api.tinycloud.xyz',
      linkOrigin: 'https://openkey.so',
      expiresAt: new Date(Date.now() + (changes.expiresInMs ?? 3_600_000)),
      fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
        const { pathname } = new URL(input instanceof Request ? input.url : String(input));
        return globalThis.fetch(`http://127.0.0.1:${linksServer.port}${pathname}`, init);
      }) as typeof fetch,
      plaintext: new TextEncoder().encode(canonical({
        issuer: issuer.did,
        requestVersion: 1,
        targetDid: issuer.did,
        targetPublicJwk: { kty, crv, x },
        nodeOrigin: NODE_ORIGIN,
        permissions: [],
        grantLifetimeSeconds: 600,
        resultEncryptionPublicJwk: relay.publicJwk,
        context: { kind: 'space-host', version: 1, payload: { spaceId, nodeOrigin: NODE_ORIGIN, nodeDid: NODE_DID, ...changes.payload } },
        ...changes.request,
      })),
    });
    const { header, signature } = links.get(created.id)!;
    const state = {
      requestId: created.id, bodyCid: created.bodyCid, record: { header, signature }, apiOrigin: API_ORIGIN, signingKey,
    } as unknown as ApprovalRequesterState;
    const url = new URL(created.link);
    return { id: created.id, reference: url.pathname + url.hash, state, relay, spaceId, did: issuer.did };
  }
  type Link = Awaited<ReturnType<typeof makeLink>>;

  const appFetch = (async (input: RequestInfo | URL, init?: RequestInit) => app.fetch(new Request(input, init))) as typeof fetch;
  const post = (path: string, body: unknown, cookie?: string) => app.fetch(new Request(`${API_ORIGIN}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: WEB_ORIGIN, ...(cookie ? { cookie } : {}) },
    body: JSON.stringify(body),
  }));
  const load = (link: Link, cookie?: string) => post(`/api/approval-requests/${link.id}/load`, { reference: link.reference }, cookie);
  const act = (link: Link, owner: Owner, action: 'passkey' | 'approve', body: Record<string, unknown> = {}) =>
    post(`/api/approval-requests/${link.id}/space-host/${action}`, { keyId: owner.keyId, ...body }, owner.cookie);
  const loadedMessage = async (link: Link, owner: Owner) => {
    const response = await load(link, owner.cookie);
    expect(response.status, await response.clone().text()).toBe(200);
    return (await response.json() as { spaceHost: { message: string } }).spaceHost.message;
  };
  const refusal = async (response: Response | Promise<Response>, status: number) => {
    const answer = await response;
    expect(answer.status, await answer.clone().text()).toBe(status);
    return await answer.json() as Record<string, unknown>;
  };
  const collect = (link: Link) => collectApprovalResult(link.state, { fetch: appFetch, deadline: Date.now() });
  const noResult = async (link: Link) => {
    expect((await prisma.approvalRequest.findUniqueOrThrow({ where: { id: link.id } })).resultRef).toBeNull();
    expect(await collect(link)).toEqual({ status: 'deadline' });
  };

  describe('space-host approval routes', () => {
    test('one key asks, waits before and after the owner opens the link, and collects the signed host message', async () => {
      const owner = await managedOwner();
      const link = await makeLink(owner.address);
      expect(await discoverApprovalResult(link.state, { fetch: appFetch })).toEqual({ status: 'pending' });

      const response = await load(link, owner.cookie);
      expect(response.status, await response.clone().text()).toBe(200);
      const loaded = await response.json() as {
        approved: boolean; request: { context: unknown; permissions: unknown[] }; spaceHost: { message: string };
        bootstrap: { keys: Array<{ id: string }>; prepared?: unknown };
      };
      expect(loaded.request.context).toEqual({ kind: 'space-host', version: 1, payload: { spaceId: link.spaceId, nodeOrigin: NODE_ORIGIN, nodeDid: NODE_DID } });
      expect(loaded.request.permissions).toEqual([]);
      expect(loaded.bootstrap.keys.map(({ id }) => id)).toEqual([owner.keyId]);
      expect(loaded.bootstrap.prepared ?? null).toBeNull();
      const { message } = loaded.spaceHost;
      expect(new SiweMessage(message)).toMatchObject({ address: owner.address, uri: NODE_DID, chainId: 1 });

      // Opened, not answered: the same key keeps waiting, and no other key can.
      expect(await discoverApprovalResult(link.state, { fetch: appFetch })).toEqual({ status: 'pending' });
      const stranger = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as Ed25519PrivateJwk;
      await expect(discoverApprovalResult({ ...link.state, signingKey: stranger }, { fetch: appFetch })).rejects.toThrow('rejected the request');

      expect(await refusal(act(link, owner, 'passkey'), 200)).toMatchObject({ required: false });
      expect(await refusal(act(link, owner, 'approve'), 200)).toEqual({ approved: true, ownerDid: `did:pkh:eip155:1:${owner.address}` });

      const found = await collect(link);
      if (found.status === 'deadline') throw new Error('expected a result');
      const result = await openRelayResult(found.relay, link.id, link.relay.privateKey) as unknown as Record<string, string>;
      expect(result).toEqual({
        resultVersion: 1, kind: 'space-host', requestId: link.id, requestDigest: link.state.bodyCid, requesterDid: link.did, targetDid: link.did,
        ownerDid: `did:pkh:eip155:1:${owner.address}`, siwe: message, signature: expect.any(String),
      } as never);
      expect(verifyMessage(message, result.signature!)).toBe(owner.address);
      await ackApprovalResult(link.state, found.resultRef, 'durably-saved-space-host-0001', { fetch: appFetch });
      expect((await prisma.approvalRequest.findUniqueOrThrow({ where: { id: link.id } })).encryptedResult).toBeNull();

      // Answered once: it cannot be approved again.
      await refusal(act(link, owner, 'approve'), 410);
    });

    test('an external wallet signs the same message itself', async () => {
      const wallet = Wallet.createRandom();
      const owner = await signedIn({ keyType: 'EXTERNAL', address: wallet.address });
      const link = await makeLink(owner.address);
      const message = await loadedMessage(link, owner);
      expect(await refusal(act(link, owner, 'passkey'), 200)).toEqual({ required: false });
      await refusal(act(link, owner, 'approve'), 400);
      await refusal(act(link, owner, 'approve', { externalSignature: await Wallet.createRandom().signMessage(message) }), 400);
      await refusal(act(link, owner, 'approve', { externalSignature: await wallet.signMessage(`${message}\n`) }), 400);
      await noResult(link);
      await refusal(act(link, owner, 'approve', { externalSignature: await wallet.signMessage(message) }), 200);
      expect((await collect(link)).status).not.toBe('deadline');
    });

    test('a declined request tells the key that asked, and can no longer be approved', async () => {
      const owner = await managedOwner();
      const link = await makeLink(owner.address);
      await loadedMessage(link, owner);
      await refusal(post(`/api/approval-requests/${link.id}/deny`, { reference: link.reference }, owner.cookie), 200);
      const proof = approvalSessionProof(link.state, 'discover');
      const answer = await app.fetch(new Request(`${API_ORIGIN}/api/approval-requests/${link.id}/result`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'OpenKey-Session-Proof': proof },
        body: JSON.stringify({ bodyCid: link.state.bodyCid, record: link.state.record }),
      }));
      expect(await refusal(answer, 410)).toMatchObject({ code: 'expired_request', status: 'denied' });
      await refusal(act(link, owner, 'approve'), 410);
    });

    test('an expired request can no longer be approved', async () => {
      const owner = await managedOwner();
      const link = await makeLink(owner.address);
      await loadedMessage(link, owner);
      await prisma.approvalRequest.update({ where: { id: link.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
      await refusal(act(link, owner, 'passkey'), 410);
      expect(await refusal(act(link, owner, 'approve'), 410)).toMatchObject({ code: 'expired_request' });
      await expect(collect(link)).rejects.toMatchObject({ code: 'request_expired' });
    });

    test('only the account that owns the space can approve', async () => {
      const [owner, other] = [await managedOwner(), await managedOwner()];
      const link = await makeLink(owner.address);
      await loadedMessage(link, other);
      expect(await refusal(act(link, other, 'approve'), 403)).toMatchObject({ code: 'account_mismatch' });
      expect(await refusal(act(link, { ...other, keyId: owner.keyId }, 'approve'), 404)).toMatchObject({ code: 'key_not_found' });
      await refusal(post(`/api/approval-requests/${link.id}/space-host/approve`, { keyId: owner.keyId }), 401);
      await noResult(link);
    });

    test('an account that chose its own node at setup is refused, as everywhere OpenKey signs (TC-4436)', async () => {
      const owner = await managedOwner();
      const past = new Date(Date.now() - 60_000);
      const setup = (placement: 'custom' | 'tinycloud', consumedAt: Date) => prisma.accountSetupRequest.create({ data: {
        id: randomUUID(), userId: owner.userId, sessionId: null, keyId: owner.keyId, chainId: 1, placement, nodeUrl: NODE_ORIGIN,
        nodeDid: NODE_DID, payload: '{}', payloadDigest: 'x', createdAt: past, expiresAt: past, consumedAt,
      } });
      await setup('custom', past);
      const link = await makeLink(owner.address);
      await loadedMessage(link, owner);
      for (const action of ['passkey', 'approve'] as const) {
        expect(await refusal(act(link, owner, action), 403)).toMatchObject({ code: 'host_signing_first_party_only' });
      }
      await noResult(link);
      // Choosing TinyCloud hosting later lifts it.
      await setup('tinycloud', new Date());
      await refusal(act(link, owner, 'approve'), 200);
    });

    test('a passkey account confirms exactly this request', async () => {
      const owner = await managedOwner();
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      const passkey = await createSoftPasskey(prisma, owner.userId, true, WEB_ORIGIN);
      const [link, second] = [await makeLink(owner.address), await makeLink(owner.address)];
      await loadedMessage(link, owner);
      await loadedMessage(second, owner);
      await refusal(act(link, owner, 'approve'), 403);
      const answer = async (asked: Link) => {
        const offer = await refusal(act(asked, owner, 'passkey'), 200) as unknown as {
          required: boolean; challengeToken: string; options: Parameters<typeof passkey.assert>[0];
        };
        expect(offer.required).toBe(true);
        return { challengeToken: offer.challengeToken, response: passkey.assert(offer.options) };
      };
      await refusal(act(link, owner, 'approve', { passkeyAssertion: await answer(second) }), 403);
      await noResult(link);
      await refusal(act(link, owner, 'approve', { passkeyAssertion: await answer(link) }), 200);
    });

    test('a desktop app confirms it with an email code, and no skip is offered for a link', async () => {
      const owner = await managedOwner();
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      await createSoftPasskey(prisma, owner.userId, true, WEB_ORIGIN);
      const link = await makeLink(owner.address);
      await loadedMessage(link, owner);

      // A client that says it cannot show a passkey is still asked.
      expect(await refusal(act(link, owner, 'approve', { passkeyUnsupported: true }), 403))
        .toMatchObject({ code: 'passkey_approval_required' });
      const offer = await refusal(act(link, owner, 'passkey'), 200) as {
        required: boolean; challengeToken: string; stepUp: { methods: string[]; sessionSkipEligible: boolean; callerLabel: string | null };
        sessionTrust?: unknown;
      };
      expect(offer.required).toBe(true);
      expect(offer.stepUp).toMatchObject({ sessionSkipEligible: false, callerLabel: null });
      expect([...offer.stepUp.methods].sort()).toEqual(['email', 'qr_passkey']);
      expect(offer.sessionTrust).toBeUndefined();

      const started = await refusal(post('/api/approval-step-up', { challengeToken: offer.challengeToken, method: 'email', trustRequested: true }, owner.cookie), 200) as {
        stepUpId: string; trustRequested: boolean;
      };
      expect(started.trustRequested).toBe(false);
      const { approvalCodeIdentifier } = await import('../services/approval-step-up');
      const { stepUpCodeDigest } = await import('../services/email-code-storage');
      const session = await prisma.session.findFirstOrThrow({ where: { userId: owner.userId } });
      const identifier = approvalCodeIdentifier(session.id, started.stepUpId);
      await prisma.verification.updateMany({ where: { identifier }, data: { value: `${stepUpCodeDigest(identifier, '123456')}:0` } });
      await refusal(post(`/api/approval-step-up/${started.stepUpId}/email-code`, { code: '123456' }, owner.cookie), 200);

      expect(await refusal(act(link, owner, 'approve', { approvalStepUpId: started.stepUpId }), 200)).toMatchObject({ approved: true });
      expect((await collect(link)).status).not.toBe('deadline');
      expect(await prisma.approvalSessionTrust.count({ where: { userId: owner.userId } })).toBe(0);
    });

    test('a storage-settings link asks for the passkey even when the client says it cannot show one', async () => {
      const owner = await managedOwner();
      await prisma.user.update({ where: { id: owner.userId }, data: { passkeyApprovalMode: 'ALWAYS' } });
      await createSoftPasskey(prisma, owner.userId, true, WEB_ORIGIN);
      const payload = {
        version: 2, subject: `did:pkh:eip155:1:${owner.address}`, nodes: [{ did: NODE_DID, url: NODE_ORIGIN }],
        spaces: [{ space: `tinycloud:pkh:eip155:1:${owner.address.toLowerCase()}:default`, nodes: [{ did: NODE_DID, mode: 'read-write' }] }],
        encryptionNode: NODE_DID, updated_at: '2026-12-14T12:00:00.000Z', sequence: 1,
      };
      const link = await makeLink(owner.address, { request: { context: { kind: 'registry-publish', version: 1, payload } } });
      expect((await load(link, owner.cookie)).status).toBe(200);
      const publish = (body: Record<string, unknown>) =>
        post(`/api/approval-requests/${link.id}/registry-publish/approve`, { keyId: owner.keyId, ...body }, owner.cookie);
      expect(await refusal(publish({}), 403)).toMatchObject({ code: 'passkey_approval_required' });
      expect(await refusal(publish({ passkeyUnsupported: true }), 403)).toMatchObject({ code: 'passkey_approval_required' });
      expect(await refusal(publish({ approvalStepUpId: randomUUID() }), 403)).toMatchObject({ code: 'approval_step_up_invalid' });
      await noResult(link);
    });

    test('the delegation route does not answer a space-host request', async () => {
      const owner = await managedOwner();
      const link = await makeLink(owner.address);
      await loadedMessage(link, owner);
      const { x } = link.state.signingKey;
      const response = await post('/api/delegate', {
        keyId: owner.keyId, jwk: { kty: 'OKP', crv: 'Ed25519', x }, host: NODE_ORIGIN, permissions: [], approvalRequestId: link.id,
      }, owner.cookie);
      expect(response.status).toBeGreaterThanOrEqual(400);
      expect(response.status).toBeLessThan(500);
      await noResult(link);
    });

    test('a registry-publish link opens and is saved through the same route', async () => {
      const owner = await managedOwner();
      const payload = {
        version: 2, subject: `did:pkh:eip155:1:${owner.address}`, nodes: [{ did: NODE_DID, url: NODE_ORIGIN }],
        spaces: [{ space: `tinycloud:pkh:eip155:1:${owner.address.toLowerCase()}:default`, nodes: [{ did: NODE_DID, mode: 'read-write' }] }],
        encryptionNode: NODE_DID, updated_at: '2026-12-14T12:00:00.000Z', sequence: 1,
      };
      const link = await makeLink(owner.address, { request: { context: { kind: 'registry-publish', version: 1, payload } } });
      const response = await load(link, owner.cookie);
      expect(response.status, await response.clone().text()).toBe(200);
      const loaded = await response.json() as { request: { context: unknown }; spaceHost?: unknown };
      expect(loaded.request.context).toEqual({ kind: 'registry-publish', version: 1, payload });
      expect(loaded.spaceHost).toBeUndefined();
      await refusal(act(link, owner, 'approve'), 400);
    });

    test('a stored link without its signed record is refused as a bad request and not saved', async () => {
      const owner = await managedOwner();
      const link = await makeLink(owner.address);
      withoutRecord.add(link.id);
      const response = await load(link, owner.cookie);
      expect(response.status, await response.clone().text()).toBe(400);
      expect(await prisma.approvalRequest.count({ where: { id: link.id } })).toBe(0);
    });

    test.each<[string, Parameters<typeof makeLink>[1]]>([
      ['a kind OpenKey does not know', { request: { context: { kind: 'other', version: 1, payload: {} } } }],
      ['another server address in the payload', { payload: { nodeOrigin: 'https://other.example.test' } }],
      ['an unreadable server key', { payload: { nodeDid: 'did:key:zNotAKey' } }],
      ['an extra payload field', { payload: { siwe: 'x' } }],
      ['words of its own', { request: { reason: 'Please approve' } }],
      ['a separate requester key', { request: { targetDid: NODE_DID } }],
    ])('a link with %s is refused and not saved', async (_label, changes) => {
      const owner = await managedOwner();
      const link = await makeLink(owner.address, changes);
      const response = await load(link, owner.cookie);
      expect(response.status).toBe(400);
      expect(await prisma.approvalRequest.count({ where: { id: link.id } })).toBe(0);
    });
  });
}
