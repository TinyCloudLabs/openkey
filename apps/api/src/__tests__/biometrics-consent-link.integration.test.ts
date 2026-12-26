// Biometric consent links through the API on PGlite (the tracked migrations, real sessions): the feature flag,
// invite validation, first-time onboarding (release, enrollment into the biometrics space, match-only approval),
// the returning-guest path that skips enrollment, and a non-blocking decline. The space writer and the signing
// key are test doubles. Runs in a child process, as the other full-API tests do.
// Details: TC-4610
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Hono } from 'hono';
import { serializeSignedCookie } from 'better-call';
import { encodeBase58 } from 'ethers';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { verifyMessage } from 'viem';
import { invoke, parseRecapFromSiwe, parseVerifiedRecapFromSiwe, siweToDelegationHeaders } from '@tinycloud/node-sdk-wasm';
import { classifyBiometricCapabilities, parseCapabilityReview } from '@openkey/capability-review';
import type { PrismaClient } from '@openkey/db';
import type * as ConsentLink from '../services/biometrics-consent-link';
import { mockModules } from './mock-module';

const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_BIOMETRICS_LINK_TEST_CHILD !== '1') {
  test('biometric consent links across the API', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_BIOMETRICS_LINK_TEST_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'biometrics-consent-link-isolated-test-secret',
        WEBAUTHN_RP_ID: 'openkey.test',
        WEBAUTHN_ORIGIN: 'https://openkey.test',
        CORS_ORIGIN: 'https://openkey.test',
        BIOMETRICS_ENABLED: 'false',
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
  const web = 'https://openkey.test';
  let directory: string;
  let prisma: PrismaClient;
  let indexApp: { fetch: (request: Request) => Response | Promise<Response> };
  let app: Hono;
  let secret: string;
  let cookieName: string;
  let counter = 0;
  let consentLink: typeof ConsentLink;
  let current: { policyVersion: string; copySha256: string };
  let asOf: Date | undefined;
  const now = () => asOf ?? new Date();

  const EMBEDDING = Buffer.from(new Float32Array(64).map((_, i) => Math.cos(i / 3) + 0.125).buffer).toString('base64');
  /** The template enrollment sends: made on the guest's device, never audio. */
  const ENROLL_TEMPLATE = {
    schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: EMBEDDING, dim: 64,
    model_id: 'ecapa-test', model_version: '1.0.0', channel_type: 'close_talk', enrolled_speech_secs: 12, calibration_version: 'cal-1',
  };
  const writes: Array<{ userId: string; ownerDid: string; space: string; path: string; template: { embedding_fp32_b64: string }; embeddingAtWrite: string; storageHost?: string | null }> = [];
  const templates = new Map<string, ConsentLink.VoiceprintTemplateV1>();
  const reads: string[] = [];
  const notifications: Array<Parameters<ConsentLink.ConsentLinkWebhookDeliverer>[0]> = [];
  const verifierToken = randomUUID();
  /** Each template write, with whether the account row could be taken at once (no enroll lock is held over it). */
  const writeLocks: Array<{ userId: string; rowFree: boolean }> = [];
  /** Runs inside the next template write, once: a change that lands while the node call is in flight. */
  let duringWrite: ((userId: string) => Promise<void>) | null = null;
  /** Compensating deletes of a template whose enrollment did not stand. */
  const erased: Array<{ userId: string; storageHost: string | null }> = [];
  /** When set, the next template write throws it, once. */
  let writeFailure: Error | null = null;
  /** When set, the next compensating delete is not confirmed, once. */
  let eraseFailure = false;
  const registeredHosts: Array<string | null | undefined> = [];
  const TINYCLOUD_NODE = 'https://node.tinycloud.xyz';
  const spaces = new Set<string>();
  /** Registry steps, each with whether the account row could be taken at once (the enroll lock was released). */
  const registrations: Array<{ ownerDid: string; userId: string | null; rowFree: boolean }> = [];
  const keys = new Map<string, { address: `0x${string}`; privateKey: `0x${string}` }>();

  const termsReleaseFile: Record<string, unknown> = {
    version: null, requiredVersion: null, textSha256: null, whatChanged: null, privacyChanged: false,
  };
  await mockModules({ '../terms-release.json': () => ({ default: termsReleaseFile }) });


  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-biometrics-link-'));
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
    const authModule = await import('../auth');
    prisma = authModule.prisma;
    indexApp = (await import('../index')).default;
    consentLink = await import('../services/biometrics-consent-link');
    current = (await import('../services/biometrics-consent-copy')).currentBiometricConsentCopy();
    // Load the routers only after auth has bound itself to this child's migrated PGlite database.
    const { createBiometricsDelegationVerifyRouter } = await import('../routes/biometrics-delegation-verify');
    const { createBiometricsConsentLinkRouter } = await import('../routes/biometrics-consent-link');
    const { createBiometricsConsentRouter } = await import('../routes/biometrics-consent');
    const { createBiometricsMatchRouter } = await import('../routes/biometrics-match');
    const { createBiometricsSettingsRouter } = await import('../routes/biometrics-settings');
    const { createBiometricsInvokeRouter } = await import('../routes/biometrics-session');

    const deps: ConsentLink.BiometricsConsentLinkDeps = {
      now,
      async webhookDeliverer(input) { notifications.push(input); },
      spaceWriter: {
        async provisionAndStoreTemplate(input) {
          // Lazy space creation: the first write for an owner creates their `biometrics` space.
          spaces.add(`${input.ownerDid}:${input.space}`);
          writes.push({ ...input, embeddingAtWrite: input.template.embedding_fp32_b64 });
          let rowFree = true;
          try {
            await prisma.$transaction(async (tx) => {
              await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE NOWAIT', input.userId);
            }, { maxWait: 2_000, timeout: 2_000 });
          } catch {
            rowFree = false;
          }
          writeLocks.push({ userId: input.userId, rowFree });
          const hook = duringWrite;
          duringWrite = null;
          if (hook) await hook(input.userId);
          const failure = writeFailure;
          writeFailure = null;
          if (failure) throw failure;
          templates.set(input.userId, { ...input.template });
        },
        async registerSpace({ ownerDid, keyRecord, storageHost }) {
          registeredHosts.push(storageHost);
          let rowFree = true;
          try {
            await prisma.$transaction(async (tx) => {
              await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE NOWAIT', keyRecord.userId);
            }, { maxWait: 2_000, timeout: 2_000 });
          } catch {
            rowFree = false;
          }
          registrations.push({ ownerDid, userId: keyRecord.userId, rowFree });
        },
        async storageOptions({ ownNode }) {
          const { storageOptionsFor } = await import('../services/biometrics-storage-host');
          return storageOptionsFor(ownNode, TINYCLOUD_NODE);
        },
      },
      signer: {
        async sign({ key, siwe }) {
          const held = [...keys.values()].find((k) => k.address.toLowerCase() === key.address.toLowerCase())!;
          return await privateKeyToAccount(held.privateKey).signMessage({ message: siwe });
        },
      },
      eraseTemplate: async ({ userId, storageHost }) => {
        if (eraseFailure) {
          eraseFailure = false;
          throw new Error('node_unreachable');
        }
        erased.push({ userId, storageHost });
        templates.delete(userId);
        return 'deleted' as const;
      },
      ownerKey: async (userId) => {
        const held = keys.get(userId);
        // Stored lower-case on purpose: the service must checksum it (EIP-55) before it names a resource or DID.
        return held ? { id: `key-${userId}`, userId, address: held.address.toLowerCase(), sealedBlob: 'sealed', sealingContext: null } : null;
      },
    };
    app = new Hono();
    // Opaque OAuth access tokens are stored as issued here, so a row's token is what the requester sends.
    const requesterDeps = { storedAccessToken: async (token: string) => token };
    app.route('/api/biometrics/consent-links', createBiometricsConsentLinkRouter(prisma, deps, requesterDeps));
    app.route('/api/biometrics/match', createBiometricsMatchRouter(prisma, {
      now, threshold: () => 0.8, ownerKey: deps.ownerKey,
      templateStore: () => ({
        async readTemplate(key) {
          reads.push(key.userId ?? '');
          const template = templates.get(key.userId ?? '');
          return template ? { ...template, created_at: '', last_used_at: null, expires_at: '' } : null;
        },
        async deleteTemplate(key) { return templates.delete(key.userId ?? '') ? 'deleted' : 'absent'; },
      }),
    }, requesterDeps));
    app.route('/api/biometrics/invoke', createBiometricsInvokeRouter(prisma, {
      ownerKey: deps.ownerKey, spaceWriter: deps.spaceWriter, audience: () => api,
    }));
    app.route('/api/biometrics/delegations', createBiometricsDelegationVerifyRouter(prisma, {
      env: { BIOMETRICS_ENABLED: 'true', BIOMETRICS_DELEGATION_VERIFY_TOKEN: verifierToken },
    }));
    app.route('/api/biometrics/manage', createBiometricsSettingsRouter(prisma, {
      purger: { async purgeTemplates({ userId }) { return templates.delete(userId) ? 'deleted' : 'absent'; } },
    }));
    app.route('/api/biometrics', createBiometricsConsentRouter(prisma));

    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const flag = (enabled: boolean) => { process.env.BIOMETRICS_ENABLED = enabled ? 'true' : 'false'; };
  const call = (target: { fetch: (request: Request) => Response | Promise<Response> }, path: string, init: RequestInit = {}, cookie?: string) =>
    target.fetch(new Request(`${api}${path}`, { ...init, headers: { ...(cookie ? { cookie, origin: web } : {}), ...init.headers } }));
  const get = (path: string, cookie?: string) => call(app, path, {}, cookie);
  const post = (path: string, body: unknown, cookie?: string) => call(app, path, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  }, cookie);
  const json = async (response: Response, status: number) => {
    expect(response.status, await response.clone().text()).toBe(status);
    return await response.json() as Record<string, any>;
  };

  async function signedIn(withKey = true) {
    const n = ++counter;
    const userId = `biometrics-link-user-${n}-${randomUUID()}`;
    const token = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.session.create({ data: { id: `biometrics-link-session-${n}`, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
    if (withKey) {
      const privateKey = generatePrivateKey();
      keys.set(userId, { privateKey, address: privateKeyToAccount(privateKey).address });
    }
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    return { userId, cookie };
  }

  const invite = (extra: Record<string, unknown> = {}) => ({
    schema: 'tinycloud.biometrics.consent-link/request/v1',
    requesterDid: 'did:key:z6MkRequesterExample',
    requesterName: 'Example Meetings',
    requesterLegalEntity: 'Example Meetings Ltd',
    purpose: 'voiceprint_peer_match',
    processingSurface: 'attested_tee',
    scopePreset: 'recurring_calls',
    durationSeconds: 7_776_000,
    meetingId: 'weekly-sync',
    callbackUrl: 'https://requester.example/consent/return',
    state: 'requester-state-1',
    capability: { space: 'biometrics', path: 'biometrics/voiceprint/v1', actions: ['tinycloud.biometrics.voiceprint/match'] },
    displayNameOnly: true,
    noAppInstall: true,
    biometricOnly: true,
    ...extra,
  });

  /** A third-party requester: an OpenKey OAuth client (its redirect URIs prove its origins) and a user's access token. */
  async function oauthRequester(redirectUris = ['https://requester.example/consent/return']) {
    const { userId } = await signedIn(false);
    const clientId = `client-${randomUUID()}`;
    await prisma.oauthClient.create({ data: { id: clientId, clientId, name: 'Example Meetings App', redirectUris } });
    return oauthToken(userId, clientId, 'https://requester.example');
  }

  async function oauthToken(userId: string, clientId: string, origin: string) {
    const token = `tok-${randomUUID()}`;
    await prisma.oauthAccessToken.create({
      data: { id: randomUUID(), token, clientId, userId, expiresAt: new Date(Date.now() + 3_600_000), scopes: [] },
    });
    const bearer = { authorization: `Bearer ${token}`, origin };
    return { userId, clientId, token, bearer };
  }
  const bearerCall = (method: string, path: string, headers: Record<string, string>, body?: unknown) => call(app, path, {
    method, headers: { ...headers, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const match = (headers: Record<string, string>, body: Record<string, unknown>) =>
    bearerCall('POST', '/api/biometrics/match', headers, body);

  async function createInvite(extra: Record<string, unknown> = {}) {
    const requester = await oauthRequester();
    const created = await json(await bearerCall('POST', '/api/biometrics/consent-links', requester.bearer, invite(extra)), 201) as {
      linkId: string; path: string; consentLinkPath: string; expiresAt: string; webhookSecret?: string;
    };
    return Object.assign(created, { requester });
  }

  const releaseBody = {
    ageVerified18Plus: true, policyVersion: '', copySha256: '', signatureMethod: 'openkey_esign_checkbox',
    purpose: 'voiceprint_peer_match', processingSurface: 'attested_tee',
    requesterDid: 'did:key:z6MkRequesterExample', requesterName: 'Example Meetings', requesterLegalEntity: 'Example Meetings Ltd',
  };
  const release = async (cookie: string) => json(await post('/api/biometrics/release', {
    ...releaseBody, policyVersion: current.policyVersion, copySha256: current.copySha256,
  }, cookie), 201);
  const enroll = (linkId: string, cookie: string) => post(`/api/biometrics/consent-links/${linkId}/enroll`, {
    template: { ...ENROLL_TEMPLATE },
  }, cookie);
  const approve = (linkId: string, cookie: string, extra: Record<string, unknown> = {}) => post(
    `/api/biometrics/consent-links/${linkId}/approve`,
    { consentConfirmed: true, ageAndExplicitConfirmed: true, expiresInSeconds: 86_400, optionalDisplayName: '  Alex R.  ', ...extra },
    cookie,
  );

  /** A voiceprint template as a browser-side model would hand it over. */
  const clientTemplate = (extra: Record<string, unknown> = {}) => {
    const values = new Float32Array(64).map((_, i) => Math.sin(i + 1));
    return {
      schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: Buffer.from(values.buffer).toString('base64'), dim: 64,
      model_id: 'browser-ecapa', model_version: '1.0.0', channel_type: 'close_talk', enrolled_speech_secs: 12, ...extra,
    };
  };

  /** Every string in the stored rows of an account, to check nothing of the audio or template was kept. */
  async function storedText(userId: string): Promise<string> {
    const verification = await prisma.verification.findMany({});
    const ledger = await prisma.biometricConsentRecord.findMany({ where: { userId } });
    return JSON.stringify({ verification, ledger });
  }

  describe('the feature flag', () => {
    test('off: every consent-link route answers 404 biometrics_disabled, through the mounted API too', async () => {
      flag(false);
      const { cookie } = await signedIn();
      for (const target of [app, indexApp]) {
        for (const [method, path] of [
          ['POST', '/api/biometrics/consent-links'],
          ['GET', '/api/biometrics/consent-links/family-grants'],
          ['GET', '/api/biometrics/consent-links/abc'],
          ['POST', '/api/biometrics/consent-links/abc/enroll'],
          ['POST', '/api/biometrics/consent-links/abc/approve'],
          ['POST', '/api/biometrics/consent-links/abc/decline'],
        ] as const) {
          const response = await call(target, path, { method, headers: { 'content-type': 'application/json' }, ...(method === 'POST' ? { body: '{}' } : {}) }, cookie);
          expect({ path, status: response.status }).toEqual({ path, status: 404 });
          expect(await response.json()).toEqual({ error: 'biometrics_disabled' });
          expect(response.headers.get('cache-control')).toBe('no-store');
        }
      }
    });

    test('on: the router is mounted in the API ahead of the ledger session gate', async () => {
      flag(true);
      const response = await call(indexApp, '/api/biometrics/consent-links/unknownLinkId');
      expect(response.status).toBe(404);
      expect(await response.json()).toEqual({ error: 'not_found' });
    });
  });

  describe('invites', () => {
    test('a valid invite is stored as a verification row and returns the hosted paths', async () => {
      flag(true);
      const created = await createInvite();
      expect(created.linkId.startsWith('bcl_')).toBe(true);
      expect(created.linkId).toMatch(/^bcl_[A-Za-z0-9_-]{24}$/);
      expect(created.path).toBe(`/a/${created.linkId}`);
      expect(created.consentLinkPath).toBe(`/biometrics/consent-link/${created.linkId}`);
      const row = await prisma.verification.findFirst({ where: { identifier: `biometric:consent-link:${created.linkId}` } });
      expect(row).not.toBeNull();
      expect(row!.expiresAt.toISOString()).toBe(created.expiresAt);

      const preview = await json(await get(`/api/biometrics/consent-links/${created.linkId}`), 200);
      expect(preview.signedIn).toBe(false);
      expect(preview.invite).toMatchObject({
        linkId: created.linkId, requesterName: 'Example Meetings', requesterLegalEntity: 'Example Meetings Ltd',
        purpose: 'voiceprint_peer_match', processingSurface: 'attested_tee', durationSeconds: 7_776_000,
        hasCallback: true, biometricOnly: true, displayNameOnly: true, noAppInstall: true, status: 'pending',
        capability: { space: 'biometrics', path: 'biometrics/voiceprint/v1', actions: ['tinycloud.biometrics.voiceprint/match'] },
        // What the requester says about itself is shown as unverified; the app and return host are what OpenKey knows.
        requesterVerified: false, appName: 'Example Meetings App', appOrigins: ['https://requester.example'],
        callbackHost: 'requester.example',
      });
      expect(JSON.stringify(preview)).not.toContain('/consent/return');
      expect(JSON.stringify(preview)).not.toContain('requester-state-1');
    });

    test('creating an invite needs a requester: an OAuth access token, or a session on the account origin', async () => {
      flag(true);
      expect((await post('/api/biometrics/consent-links', invite())).status).toBe(401);
      expect((await bearerCall('POST', '/api/biometrics/consent-links', { authorization: 'Bearer not-a-token', origin: 'https://requester.example' }, invite())).status).toBe(401);
      const session = await signedIn(false);
      // A session from another origin is refused; from the account origin it may create a link, but with no callback.
      expect((await call(app, '/api/biometrics/consent-links', {
        method: 'POST', headers: { 'content-type': 'application/json', cookie: session.cookie, origin: 'https://requester.example' },
        body: JSON.stringify(invite()),
      })).status).toBe(403);
      expect(await json(await post('/api/biometrics/consent-links', invite(), session.cookie), 403))
        .toEqual({ error: 'callback_not_proved', field: 'callbackUrl' });
      const own = await json(await post('/api/biometrics/consent-links', invite({ callbackUrl: undefined }), session.cookie), 201);
      expect(own.linkId).toMatch(/^bcl_/);
    });

    test('an OAuth requester may only name a callback its client registered, and a webhook on one of its origins', async () => {
      flag(true);
      const requester = await oauthRequester(['https://requester.example/consent/return']);
      for (const callbackUrl of ['https://other.example/return', 'https://sub.requester.example/return', 'https://requester.example/elsewhere']) {
        expect(await json(await bearerCall('POST', '/api/biometrics/consent-links', requester.bearer, invite({ callbackUrl })), 403))
          .toEqual({ error: 'callback_not_proved', field: 'callbackUrl' });
      }
      expect(await json(await bearerCall('POST', '/api/biometrics/consent-links', requester.bearer, invite({ webhookUrl: 'https://other.example/hook' })), 403))
        .toEqual({ error: 'callback_not_proved', field: 'webhookUrl' });
      const withHook = await json(await bearerCall('POST', '/api/biometrics/consent-links', requester.bearer, invite({ webhookUrl: 'https://requester.example/hook' })), 201);
      expect(withHook.webhookSecret).toMatch(/^whsec_[0-9a-f]{64}$/);
      // A revoked or expired token is no requester.
      await prisma.oauthAccessToken.update({ where: { token: requester.token }, data: { revoked: new Date() } });
      expect((await bearerCall('POST', '/api/biometrics/consent-links', requester.bearer, invite())).status).toBe(401);
    });

    test('refuses an invalid invite, raw capabilities, bundling and durations past 365 days, storing nothing', async () => {
      flag(true);
      const requester = await oauthRequester();
      const before = await prisma.verification.count();
      const cases: Array<[Record<string, unknown>, number, string]> = [
        [invite({ requesterDid: 'not-a-did' }), 400, 'invalid_request'],
        [invite({ requesterName: '   ' }), 400, 'invalid_request'],
        [invite({ requesterLegalEntity: '' }), 400, 'invalid_request'],
        [invite({ requesterName: 'x'.repeat(257) }), 400, 'invalid_request'],
        [invite({ purpose: 'voiceprint_self' }), 400, 'invalid_request'],
        [invite({ purpose: 'voiceprint_marketing' }), 400, 'invalid_request'],
        [invite({ processingSurface: 'third_party_cloud' }), 400, 'invalid_request'],
        [invite({ durationSeconds: 0 }), 400, 'invalid_request'],
        [invite({ durationSeconds: 1.5 }), 400, 'invalid_request'],
        [invite({ durationSeconds: 31_536_001 }), 403, 'biometric_expiry_exceeds_limit'],
        [invite({ callbackUrl: 'http://requester.example/return' }), 400, 'invalid_request'],
        [invite({ callbackUrl: 'https://requester.example/return#frag' }), 400, 'invalid_request'],
        [invite({ webhookUrl: 'javascript:alert(1)' }), 400, 'invalid_request'],
        [invite({ capability: { space: 'biometrics', path: 'biometrics/voiceprint/v1', actions: ['tinycloud.kv/get'] } }), 403, 'biometric_scope_not_grantable'],
        [invite({ capability: { space: 'biometrics', path: 'biometrics/voiceprint/v1', actions: ['tinycloud.biometrics.voiceprint/match', 'tinycloud.kv/put'] } }), 403, 'biometric_scope_not_grantable'],
        [invite({ capability: { space: 'default', path: 'notes', actions: ['tinycloud.kv/get'] } }), 403, 'biometric_scope_not_grantable'],
        [invite({ capabilities: [{ space: 'default', path: '', actions: ['tinycloud.kv/get'] }] }), 403, 'biometric_scope_not_grantable'],
        [invite({ permissions: [] }), 403, 'biometric_scope_not_grantable'],
        [invite({ biometricOnly: false }), 403, 'biometric_scope_not_grantable'],
        [invite({ displayNameOnly: false }), 403, 'biometric_scope_not_grantable'],
        [invite({ email: 'guest@example.test' }), 400, 'invalid_request'],
        [invite({ schema: 'other/v1' }), 400, 'invalid_request'],
      ];
      for (const [body, status, error] of cases) {
        const response = await bearerCall('POST', '/api/biometrics/consent-links', requester.bearer, body);
        expect({ body, status: response.status }).toEqual({ body, status });
        expect((await response.json() as { error: string }).error).toBe(error);
      }
      expect(await prisma.verification.count()).toBe(before);
    });
  });

  describe('first-time onboarding', () => {
    test('release, enrollment into the biometrics space, then a match-only delegation back to the requester', async () => {
      flag(true);
      const { linkId, requester } = await createInvite();
      const guest = await signedIn();

      expect(await json(await get(`/api/biometrics/consent-links/${linkId}`, guest.cookie), 200)).toMatchObject({
        signedIn: true, hasActiveRelease: false, hasEnrolledVoiceprint: false,
      });

      // Enrollment and approval need a release first.
      expect(await json(await enroll(linkId, guest.cookie), 403)).toEqual({ error: 'biometric_release_required' });
      expect(writes.filter((write) => write.userId === guest.userId)).toHaveLength(0);
      expect((await approve(linkId, guest.cookie)).status).toBe(403);

      const { record: releaseRecord } = await release(guest.cookie);
      expect(await json(await get(`/api/biometrics/consent-links/${linkId}`, guest.cookie), 200)).toMatchObject({
        hasActiveRelease: true, hasEnrolledVoiceprint: false,
      });
      // Approving before enrolling is refused.
      expect(await json(await approve(linkId, guest.cookie), 409)).toEqual({ error: 'enrollment_required' });

      const enrolled = await json(await enroll(linkId, guest.cookie), 200);
      expect(enrolled).toEqual({
        enrolled: true,
        metadata: {
          modelId: 'ecapa-test', processingSurface: 'attested_tee', channelType: 'close_talk', enrolledSpeechSecs: 12,
          consentRecordId: releaseRecord.id,
        },
      });
      const write = writes.at(-1)!;
      const ownerDid = `did:pkh:eip155:1:${keys.get(guest.userId)!.address}`;
      expect(write).toMatchObject({ userId: guest.userId, ownerDid, space: 'biometrics', path: 'biometrics/voiceprint/v1/template.json' });
      expect(write.embeddingAtWrite).toBe(EMBEDDING);
      expect(spaces.has(`${ownerDid}:biometrics`)).toBe(true);
      // The space is registered once the write is committed, with the account row no longer held.
      expect(registrations.at(-1)).toEqual({ ownerDid, userId: guest.userId, rowFree: true });
      // The template the service held is cleared once written.
      expect(write.template.embedding_fp32_b64).toBe('');

      const status = await json(await get(`/api/biometrics/consent-links/${linkId}`, guest.cookie), 200);
      expect(status).toMatchObject({ hasActiveRelease: true, hasEnrolledVoiceprint: true, enrolledMetadata: { modelId: 'ecapa-test', modelVersion: '1.0.0' } });
      expect(JSON.stringify(status)).not.toContain(EMBEDDING);

      // A duration longer than the invite allows, a profile field, or a missing confirmation is refused.
      expect(await json(await approve(linkId, guest.cookie, { expiresInSeconds: 7_776_001 }), 403))
        .toMatchObject({ error: 'biometric_expiry_exceeds_limit' });
      expect((await json(await approve(linkId, guest.cookie, { email: 'a@example.test' }), 400)).field).toBe('email');
      expect((await json(await approve(linkId, guest.cookie, { optionalDisplayName: 'x'.repeat(101) }), 400)).field).toBe('optionalDisplayName');
      expect((await json(await approve(linkId, guest.cookie, { consentConfirmed: 'true' }), 400)).error).toBe('biometric_explicit_consent_required');
      expect((await json(await approve(linkId, guest.cookie, { ageAndExplicitConfirmed: false }), 400)).error).toBe('biometric_explicit_consent_required');

      const approved = await json(await approve(linkId, guest.cookie), 200);
      const callback = approved.callback as Record<string, any>;
      expect(Object.keys(callback)).toEqual([...consentLink.BIOMETRIC_CONSENT_CALLBACK_FIELDS]);
      expect(callback).toMatchObject({ ownerDid, optionalDisplayName: 'Alex R.', purpose: 'voiceprint_peer_match', biometricOnly: true, linkId });
      expect(callback.delegationCid).toMatch(/^bafkrei[a-z2-7]{52}$/);
      const expiresIn = Date.parse(callback.expiresAt) - Date.now();
      expect(expiresIn).toBeGreaterThan(86_300_000);
      expect(expiresIn).toBeLessThanOrEqual(86_400_000);

      // The delegation is a SIWE signed by the owner's key, granting only voiceprint match on the biometrics space.
      const { siwe, signature } = JSON.parse(Buffer.from(callback.delegation, 'base64url').toString('utf8')) as { siwe: string; signature: `0x${string}` };
      expect(await verifyMessage({ address: keys.get(guest.userId)!.address, message: siwe, signature })).toBe(true);
      expect(siwe).toContain('URI: did:key:z6MkRequesterExample');
      const recap = JSON.parse(Buffer.from(/urn:recap:(\S+)/.exec(siwe)![1]!, 'base64url').toString('utf8')) as { att: Record<string, Record<string, unknown>> };
      expect(Object.keys(recap.att)).toHaveLength(1);
      const [resource, abilities] = Object.entries(recap.att)[0]!;
      const address = keys.get(guest.userId)!.address;
      expect(resource).toBe(`tinycloud:pkh:eip155:1:${address}:biometrics/biometrics.voiceprint/biometrics/voiceprint/v1`);
      expect(Object.keys(abilities)).toEqual(['tinycloud.biometrics.voiceprint/match']);
      expect(siwe.split('\n')[1]).toBe(address);
      // EIP-5573: the statement ends with the ReCap clause.
      expect(siwe.split('\n')[3]).toBe(
        `Voiceprint match only (peer). I further authorize the stated URI to perform the following actions on my behalf: (1) 'tinycloud.biometrics.voiceprint': 'match' for '${resource}'.`,
      );

      // The SDK reads the signed delegation as one match-only grant on the voiceprint key path, and its verified
      // reader accepts the statement as the exact ReCap clause.
      const sdkEntry = { service: 'biometrics.voiceprint', space: `tinycloud:pkh:eip155:1:${address}:biometrics`, path: 'biometrics/voiceprint/v1', actions: ['tinycloud.biometrics.voiceprint/match'] };
      expect(parseRecapFromSiwe(siwe)).toEqual([sdkEntry]);
      expect(parseVerifiedRecapFromSiwe(siwe)).toEqual([{ ...sdkEntry, caveats: [] }]);
      expect(siweToDelegationHeaders({ siwe, signature } as never)).toHaveProperty('Authorization');

      // The OpenKey review parser reads it with no warnings, as a match-only biometric grant and nothing else.
      const review = parseCapabilityReview({ message: siwe, signer: { kind: 'managed', address } } as never);
      expect(review.protocol).toBe('tinycloud-siwe-recap');
      expect(review.parseWarnings).toEqual([]);
      expect(review.permissions).toHaveLength(1);
      expect(review.permissions[0]).toMatchObject({
        service: 'tinycloud.biometrics.voiceprint', resourceService: 'biometrics.voiceprint',
        space: `tinycloud:pkh:eip155:1:${address}:biometrics`, path: 'biometrics/voiceprint/v1',
      });
      expect(classifyBiometricCapabilities(review.permissions.map((permission) => ({
        service: permission.service, space: permission.space, path: permission.path,
        actions: permission.actions.map((action) => action.ability),
      })))).toMatchObject({ matchOnly: true, mixed: false, hasBiometric: true });

      // Nothing of the audio or the template reaches the callback, the redirect or the database.
      const everything = JSON.stringify(approved);
      for (const forbidden of [EMBEDDING, 'embedding', 'template', 'audio']) {
        expect(everything).not.toContain(forbidden);
      }
      const stored = await storedText(guest.userId);
      expect(stored).not.toContain(EMBEDDING);

      const redirect = new URL(approved.redirectUrl);
      expect(`${redirect.origin}${redirect.pathname}`).toBe('https://requester.example/consent/return');
      expect(redirect.searchParams.get('state')).toBe('requester-state-1');
      expect(redirect.searchParams.get('linkId')).toBe(linkId);
      const fromFragment = JSON.parse(Buffer.from(redirect.hash.replace('#biometric_consent=', ''), 'base64url').toString('utf8'));
      expect(fromFragment).toEqual(callback);

      // The ledger records the delegation for the requester, with its CID and expiry.
      const ledger = await prisma.biometricConsentRecord.findMany({ where: { userId: guest.userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
      expect(ledger.map((row) => row.eventType)).toEqual(['release_granted', 'template_stored', 'template_stored', 'delegation_granted']);
      expect(ledger[3]).toMatchObject({
        delegationCid: callback.delegationCid, requesterDid: 'did:key:z6MkRequesterExample', requesterName: 'Example Meetings',
        requesterLegalEntity: 'Example Meetings Ltd', purpose: 'voiceprint_peer_match', processingSurface: 'attested_tee',
        surface: 'web', requestOrigin: web, requesterUserId: requester.userId, requesterClientId: requester.clientId,
      });
      expect(ledger[3]!.expiresAt!.toISOString()).toBe(callback.expiresAt);

      // The link is answered: a second approval or a decline is refused.
      expect((await approve(linkId, guest.cookie)).status).toBe(409);
      expect((await post(`/api/biometrics/consent-links/${linkId}/decline`, {}, guest.cookie)).status).toBe(409);
    });

    test('enrollment and approval need a session; audio or a malformed template is refused', async () => {
      flag(true);
      const { linkId } = await createInvite();
      expect((await enroll(linkId, '')).status).toBe(401);
      expect((await approve(linkId, '')).status).toBe(401);
      const guest = await signedIn();
      await release(guest.cookie);
      const before = writes.length;
      // Enrollment takes a template only: an audio clip is refused, whatever its shape.
      const audio = Buffer.alloc(32_000).toString('base64');
      for (const body of [
        { clip: { encoding: 'wav', sample_rate: 16000, audio_b64: audio } },
        { template: { ...ENROLL_TEMPLATE }, clip: { encoding: 'wav', sample_rate: 16000, audio_b64: audio } },
        { template: { ...ENROLL_TEMPLATE, audio_b64: audio } },
        { template: { ...ENROLL_TEMPLATE, dim: 4 } },
        { template: { ...ENROLL_TEMPLATE, embedding_fp32_b64: 'not base64!' } },
      ]) {
        expect((await post(`/api/biometrics/consent-links/${linkId}/enroll`, body, guest.cookie)).status).toBe(400);
      }
      expect(writes.length).toBe(before);
    });

    test('without template storage, enrollment fails closed', async () => {
      flag(true);
      const { createBiometricsConsentLinkRouter } = await import('../routes/biometrics-consent-link');
      const bare = new Hono();
      bare.route('/api/biometrics/consent-links', createBiometricsConsentLinkRouter(prisma, {
        spaceWriter: { async provisionAndStoreTemplate() { throw new Error('unreachable'); } },
        ownerKey: async (userId) => ({ id: 'k', userId, address: '0x0000000000000000000000000000000000000001', sealedBlob: 's', sealingContext: null }),
      }));
      bare.route('/api/biometrics', (await import('../routes/biometrics-consent')).createBiometricsConsentRouter(prisma));
      const { linkId } = await createInvite();
      const guest = await signedIn();
      await release(guest.cookie);
      const view = await json(await call(bare, `/api/biometrics/consent-links/${linkId}`, {}, guest.cookie), 200);
      expect(view.enrollment).toEqual({ clientTemplate: true });

      const noWriter = new Hono();
      noWriter.route('/api/biometrics/consent-links', createBiometricsConsentLinkRouter(prisma, {}));
      // A template computed in the browser needs storage.
      const refused = await call(noWriter, `/api/biometrics/consent-links/${linkId}/enroll`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ template: clientTemplate() }),
      }, guest.cookie);
      expect(await json(refused, 503)).toEqual({ error: 'template_storage_unavailable' });
    });
  });

  describe("the requester's side", () => {
    test('a browser-computed template, the passkey offer, the result claimed by its creator only, then a match', async () => {
      flag(true);
      const { linkId, requester } = await createInvite();
      const guest = await signedIn();
      await release(guest.cookie);

      // Enrollment takes a template computed in the browser.
      const template = clientTemplate();
      const enrolled = await json(await post(`/api/biometrics/consent-links/${linkId}/enroll`, { template }, guest.cookie), 200);
      expect(enrolled).toMatchObject({ enrolled: true, metadata: { modelId: 'browser-ecapa', channelType: 'close_talk' } });
      expect(writes.at(-1)).toMatchObject({ userId: guest.userId, space: 'biometrics', path: 'biometrics/voiceprint/v1/template.json' });
      expect(writes.at(-1)!.embeddingAtWrite).toBe(template.embedding_fp32_b64);
      const ledgerAfterEnroll = await prisma.biometricConsentRecord.findMany({ where: { userId: guest.userId } });
      expect(ledgerAfterEnroll.map((row) => row.eventType).sort()).toEqual(['release_granted', 'template_stored', 'template_stored']);
      expect(JSON.stringify(ledgerAfterEnroll)).not.toContain(template.embedding_fp32_b64);

      // The passkey offer needs the account holder's session; without a passkey approval mode none is required.
      expect((await post(`/api/biometrics/consent-links/${linkId}/passkey`, {})).status).toBe(401);
      expect(await json(await post(`/api/biometrics/consent-links/${linkId}/passkey`, {}, guest.cookie), 200)).toEqual({ required: false });

      // Before an answer, the creator sees it pending; another requester sees no such link.
      const other = await oauthRequester();
      expect(await json(await bearerCall('GET', `/api/biometrics/consent-links/${linkId}/result`, requester.bearer), 200))
        .toMatchObject({ status: 'pending' });
      expect((await bearerCall('GET', `/api/biometrics/consent-links/${linkId}/result`, other.bearer)).status).toBe(404);

      const approved = await json(await approve(linkId, guest.cookie), 200);
      const cid = (approved.callback as Record<string, any>).delegationCid as string;
      expect((await bearerCall('GET', `/api/biometrics/consent-links/${linkId}/result`, other.bearer)).status).toBe(404);
      expect((await bearerCall('DELETE', `/api/biometrics/consent-links/${linkId}/result`, other.bearer)).status).toBe(404);
      const result = await json(await bearerCall('GET', `/api/biometrics/consent-links/${linkId}/result`, requester.bearer), 200);
      expect(result).toMatchObject({ status: 'approved', linkId, callback: { delegationCid: cid } });
      expect(await json(await bearerCall('DELETE', `/api/biometrics/consent-links/${linkId}/result`, requester.bearer), 200))
        .toEqual({ consumed: true, linkId });
      expect(await json(await bearerCall('GET', `/api/biometrics/consent-links/${linkId}/result`, requester.bearer), 200))
        .toEqual({ status: 'claimed', linkId });

      // The match: OpenKey reads the stored template and answers match or not; the template never leaves.
      const before = reads.length;
      const probe = (values: Float32Array) => ({
        delegationCid: cid, embedding_fp32_b64: Buffer.from(values.buffer).toString('base64'), dim: 64, model_id: 'browser-ecapa',
      });
      const same = new Float32Array(64).map((_, i) => Math.sin(i + 1));
      const different = new Float32Array(64).map((_, i) => Math.cos(i * 7 + 3));

      const useRows = () => prisma.verification.findMany({
        where: { userId: guest.userId, OR: [{ identifier: `biometric-meta:${guest.userId}` }, { identifier: { startsWith: `biometric:activity:${guest.userId}:` } }] },
        select: { identifier: true, value: true },
      });
      expect(await useRows()).toEqual([]);
      const yes = await json(await match(requester.bearer, probe(same)), 200);
      expect(yes).toEqual({ match: true });
      // A match is a use: "last used" and the retention sweep's activity clock both move.
      const used = await useRows();
      expect(used.map((row) => row.identifier.split(':').slice(0, 2).join(':')).sort())
        .toEqual(['biometric-meta:' + guest.userId, 'biometric:activity']);
      expect(JSON.parse(used.find((row) => row.identifier.startsWith('biometric-meta:'))!.value)).toMatchObject({
        lastUsedAt: expect.any(String), channelType: 'close_talk',
      });
      const no = await json(await match(requester.bearer, probe(different)), 200);
      expect(no.match).toBe(false);
      // A non-match is not a use.
      expect(await useRows()).toEqual(used);
      expect(JSON.stringify(yes) + JSON.stringify(no)).not.toContain(template.embedding_fp32_b64);
      expect(reads.slice(before)).toEqual([guest.userId, guest.userId]);

      // Only the requester the grant was made to; another one, or no token, gets nothing.
      expect(await json(await match(other.bearer, probe(same)), 404)).toEqual({ error: 'delegation_not_found' });
      expect((await match({ origin: 'https://requester.example' }, probe(same))).status).toBe(401);
      expect(await json(await match(requester.bearer, { ...probe(same), model_id: 'other-model' }), 422)).toEqual({ error: 'model_mismatch' });
      expect(await json(await match(requester.bearer, { ...probe(same), extra: 1 }), 400)).toMatchObject({ error: 'invalid_request' });
      // A unit vector is not an embedding: probing one component at a time is refused.
      const unit = new Float32Array(64);
      unit[0] = 1;
      expect(await json(await match(requester.bearer, probe(unit)), 400)).toMatchObject({ field: 'embedding_fp32_b64' });

      // After the owner withdraws, the grant is no longer honoured.
      await json(await post('/api/biometrics/withdraw', {}, guest.cookie), 200);
      expect(await json(await match(requester.bearer, probe(same)), 403)).toEqual({ error: 'delegation_inactive' });
      expect(reads.slice(before)).toHaveLength(3);

      flag(false);
      expect(await json(await match(requester.bearer, probe(same)), 404)).toEqual({ error: 'biometrics_disabled' });
    });
  });

  describe('verified TinyCloud One family consent', () => {
    const links = '/api/biometrics/consent-links';
    const discovery = `${links}/family-grants`;
    const familyScope = 'tinycloud-one/v1';
    const webOrigin = 'https://tinycloud.one';
    const webRedirect = `${webOrigin}/voiceprint-connect/`;
    const nativeRedirects = ['http://127.0.0.1:49173/oauth/voiceprints', 'xyz.tinycloud.exo://oauth/voiceprints'];
    const accountDid = (userId: string) => `did:pkh:eip155:1:${keys.get(userId)!.address}`;
    type Device = { userId: string; clientId: string; token: string; bearer: { authorization: string; origin: string } };
    type Owner = { userId: string; cookie: string };
    type Callback = ConsentLink.BiometricConsentLinkCallback;

    afterEach(async () => {
      asOf = undefined;
      // Membership is global, unlike the per-test users, grants and clients.
      await prisma.biometricFamilyMember.deleteMany();
    });

    async function client(kind: 'web' | 'native') {
      const clientId = `client-${randomUUID()}`;
      await prisma.oauthClient.create({
        data: {
          id: clientId, clientId, name: 'TinyCloud One', public: true, requirePKCE: true,
          redirectUris: kind === 'web' ? [webRedirect] : nativeRedirects,
        },
      });
      return clientId;
    }

    async function family(registered = true) {
      flag(true);
      const requester = await signedIn();
      const browser = await oauthToken(requester.userId, await client('web'), webOrigin);
      const mac = await oauthToken(requester.userId, await client('native'), 'tauri://localhost');
      const register = async () => {
        await prisma.biometricFamilyMember.create({ data: { clientId: browser.clientId, kind: 'web' } });
        await prisma.biometricFamilyMember.create({ data: { clientId: mac.clientId, kind: 'native' } });
      };
      if (registered) await register();
      return { requester, browser, mac, register };
    }

    const familyRequest = (device: Device, extra: Record<string, unknown> = {}) => invite({
      familyScope, requesterDid: accountDid(device.userId).toLowerCase(), callbackUrl: undefined, ...extra,
    });
    const probe = (delegationCid: string) => ({
      delegationCid, embedding_fp32_b64: EMBEDDING, dim: ENROLL_TEMPLATE.dim, model_id: ENROLL_TEMPLATE.model_id,
    });
    async function discover(device: Device) {
      const response = await bearerCall('GET', discovery, device.bearer);
      expect(response.headers.get('cache-control')).toBe('no-store');
      return json(response, 200);
    }

    async function familyLink(device: Device, extra: Record<string, unknown> = {}) {
      const created = await json(await bearerCall('POST', links, device.bearer, familyRequest(device, extra)), 201);
      expect(created.familyScope).toBe(familyScope);
      expect(created.linkId).toMatch(/^bcl_f1_[A-Za-z0-9_-]{24}$/);
      const linkId: string = created.linkId;
      const preview = await json(await get(`${links}/${linkId}`), 200);
      expect(preview.invite).toMatchObject({
        requesterDid: accountDid(device.userId), requesterVerified: false,
        purpose: 'voiceprint_peer_match', processingSurface: 'attested_tee', status: 'pending',
      });
      expect(preview.invite.family).toEqual({
        scope: familyScope, name: 'TinyCloud One', surfaces: ['Web', 'macOS', 'iOS', 'Android'],
        digest: expect.stringMatching(/^[0-9a-f]{64}$/),
      });
      expect(JSON.stringify(preview)).not.toContain('requester-state-1');
      expect(JSON.stringify(preview)).not.toContain(device.clientId);
      return { linkId, disclosure: preview.invite.family, webhookSecret: created.webhookSecret };
    }

    async function enrolledOwner(linkId: string) {
      const owner = await signedIn();
      await release(owner.cookie);
      await json(await enroll(linkId, owner.cookie), 200);
      return owner;
    }

    async function grantFamily(device: Device, existingOwner?: Owner, extra: Record<string, unknown> = {}) {
      const link = await familyLink(device);
      const owner = existingOwner ?? await enrolledOwner(link.linkId);
      const approval = await json(await approve(link.linkId, owner.cookie, { familyDigest: link.disclosure.digest, ...extra }), 200);
      return { owner, ...link, callback: approval.callback as Callback };
    }

    async function expectPrivateResult(linkId: string, headers: Record<string, string>, status = 404) {
      for (const method of ['GET', 'DELETE']) {
        expect((await bearerCall(method, `${links}/${linkId}/result`, headers)).status).toBe(status);
      }
    }

    for (const from of ['web', 'native'] as const) {
      test(`${from} creator offline: the other client discovers and matches before result delivery; retries do not consume grants`, async () => {
        const { requester, browser, mac } = await family();
        const creator = from === 'web' ? browser : mac;
        const other = from === 'web' ? mac : browser;
        const { linkId, disclosure, webhookSecret } = await familyLink(creator, from === 'web'
          ? { callbackUrl: webRedirect, webhookUrl: `${webOrigin}/hook` }
          : {});
        const owner = await enrolledOwner(linkId);
        const requesterDid = accountDid(requester.userId);
        expect(await discover(other)).toEqual({ familyScope, requesterDid, canInvite: true, grants: [] });
        const approval = await json(await approve(linkId, owner.cookie, { familyDigest: disclosure.digest }), 200);
        const callback = approval.callback as Callback;
        const { delegationCid, expiresAt } = callback;
        const ownerDid = accountDid(owner.userId);
        expect(Object.keys(callback)).toEqual([...consentLink.BIOMETRIC_CONSENT_CALLBACK_FIELDS]);
        expect(callback).toMatchObject({ linkId, ownerDid, biometricOnly: true, purpose: 'voiceprint_peer_match' });
        const { siwe } = JSON.parse(Buffer.from(callback.delegation, 'base64url').toString('utf8'));
        expect(siwe).toContain(`URI: ${requesterDid}\n`);
        expect(parseVerifiedRecapFromSiwe(siwe)).toEqual([{
          service: 'biometrics.voiceprint', space: `tinycloud:pkh:eip155:1:${keys.get(owner.userId)!.address}:biometrics`,
          path: 'biometrics/voiceprint/v1', actions: ['tinycloud.biometrics.voiceprint/match'], caveats: [],
        }]);
        if (from === 'web') {
          expect(webhookSecret).toMatch(/^whsec_/);
          expect(notifications.at(-1)?.secret).toBe(webhookSecret);
          expect(new URL(approval.redirectUrl).searchParams.get('state')).toBe('requester-state-1');
        }

        // Independently issued tokens, including two new sign-ins after the answer. No /result request yet.
        const ios = await oauthToken(requester.userId, mac.clientId, 'capacitor://localhost');
        const android = await oauthToken(requester.userId, mac.clientId, 'https://localhost');
        const expected = {
          familyScope, requesterDid, canInvite: true,
          grants: [{ delegationCid, ownerDid, optionalDisplayName: 'Alex R.', purpose: 'voiceprint_peer_match', expiresAt }],
        };
        await discover(other); // Response lost before persistence.
        const concurrent = await Promise.all([other, ios, android, other].map(discover));
        for (const result of concurrent) expect(result).toEqual(expected);
        for (const device of [other, ios, android, creator]) {
          expect(await json(await match(device.bearer, probe(delegationCid)), 200)).toEqual({ match: true });
        }
        const different = { ...probe(delegationCid), embedding_fp32_b64: clientTemplate().embedding_fp32_b64 };
        expect(await json(await match(other.bearer, different), 200)).toEqual({ match: false });
        expect(writes.filter((write) => write.userId === owner.userId)).toHaveLength(1);

        await expectPrivateResult(linkId, other.bearer);
        const path = `${links}/${linkId}/result`;
        const claims = await Promise.all([0, 1].map(() => bearerCall('GET', path, creator.bearer)));
        for (const claim of claims) expect(await json(claim, 200)).toEqual({ status: 'approved', linkId, callback });
        expect(await json(await bearerCall('DELETE', path, creator.bearer), 200)).toEqual({ consumed: true, linkId });
        expect(await json(await bearerCall('GET', path, creator.bearer), 200)).toEqual({ status: 'claimed', linkId });
        expect(await discover(other)).toEqual(expected);
        expect(await discover(creator)).toEqual(expected);

        const overview = await json(await get('/api/biometrics/manage/overview', owner.cookie), 200);
        expect(overview.delegations).toHaveLength(1);
        expect(overview.delegations[0]).toMatchObject({ delegationCid, requesterDid, expiresAt, family: disclosure });
        const receipt = await json(await get(`/api/biometrics/receipt/${overview.delegations[0].recordId}`, owner.cookie), 200);
        expect(receipt.record).toMatchObject({ delegationCid, requesterDid, expiresAt, family: disclosure });
        expect(receipt.integrity.recordSha256).toBe(createHash('sha256').update(JSON.stringify(receipt.record)).digest('hex'));
      });
    }

    for (const kind of ['web', 'native'] as const) {
      test(`${kind} public PKCE: real provider rotates offline access independently of the website session`, async () => {
        const { requester, browser, mac } = await family();
        const device = kind === 'web' ? browser : mac;
        const client_id = device.clientId;
        const redirect_uri = kind === 'web' ? webRedirect : nativeRedirects[0]!;
        await prisma.oauthClient.update({ where: { clientId: client_id }, data: {
          type: kind === 'web' ? 'spa' : 'native', tokenEndpointAuthMethod: 'none',
          scopes: ['openid', 'email', 'keys', 'offline_access'],
        } });
        const verifier = randomUUID() + randomUUID();
        const query = new URLSearchParams({
          client_id, redirect_uri, response_type: 'code', scope: 'openid offline_access', state: randomUUID(),
          code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        });
        const auth = '/api/auth/oauth2';
        const redirect = await call(indexApp, `${auth}/authorize?${query}`, {}, requester.cookie);
        expect(redirect.status).toBe(302);
        const consent = new URL(redirect.headers.get('location')!, api);
        const approved = await json(await call(indexApp, `${auth}/consent`, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ accept: true, oauth_query: consent.searchParams.toString() }),
        }, requester.cookie), 200);
        const issue = async (params: Record<string, string>) => {
          const response = await call(indexApp, `${auth}/token`, {
            method: 'POST', headers: { origin: device.bearer.origin }, body: new URLSearchParams({ client_id, ...params }),
          });
          expect(response.status).toBe(200);
          const tokens = await response.json() as { refresh_token: string; expires_in: number };
          expect(tokens.expires_in).toBe(300);
          expect(typeof tokens.refresh_token).toBe('string');
          return tokens.refresh_token;
        };
        const first = await issue({ grant_type: 'authorization_code', redirect_uri, code_verifier: verifier,
          code: new URL(approved.url).searchParams.get('code')! });
        const status = async (refresh_token: string) => json(await call(indexApp, `${links}/renewal-status`, {
          method: 'POST', headers: { origin: device.bearer.origin }, body: new URLSearchParams({ client_id, refresh_token }),
        }), 200);
        expect(await status(first)).toEqual({ active: true });
        const logout = await call(indexApp, '/api/auth/sign-out', {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
        }, requester.cookie);
        expect(logout.status).toBe(200);
        const next = await issue({ grant_type: 'refresh_token', refresh_token: first });
        expect(next !== first).toBe(true);
        expect(await status(first)).toEqual({ active: false });
        expect(await status(next)).toEqual({ active: true });
        const row = await prisma.oauthRefreshToken.findUniqueOrThrow({
          where: { token: createHash('sha256').update(next).digest('base64url') },
        });
        expect(row.expiresAt.getTime() - row.createdAt.getTime()).toBe(7 * 86400_000);
        const revoked = await call(indexApp, `${auth}/revoke`, {
          method: 'POST', headers: { origin: device.bearer.origin },
          body: new URLSearchParams({ client_id, token: next, token_type_hint: 'refresh_token' }),
        });
        expect(revoked.ok).toBe(true);
        expect(await status(next)).toEqual({ active: false });
      });
    }

    test('an interrupted rotation can check its own unspent credential without disclosing identity or replaying it', async () => {
      const { browser, mac } = await family();
      const raw = randomUUID();
      const token = createHash('sha256').update(raw).digest('base64url');
      const where = { token };
      await prisma.oauthRefreshToken.create({ data: {
        id: randomUUID(), token, userId: browser.userId, clientId: browser.clientId,
        scopes: ['openid', 'offline_access'], expiresAt: new Date(Date.now() + 60_000),
      } });
      const check = async (device = browser, origin = device.bearer.origin, value = raw, status = 200) => {
        const response = await call(indexApp, `${links}/renewal-status`, {
          method: 'POST', headers: { origin },
          body: new URLSearchParams({ client_id: device.clientId, refresh_token: value }),
        });
        expect(response.headers.get('cache-control')).toBe('no-store');
        expect(response.headers.get('access-control-allow-origin')).toBe('*');
        expect(response.headers.get('access-control-allow-credentials')).toBeNull();
        return json(response, status);
      };
      expect(await check()).toEqual({ active: true });
      expect(await check(mac)).toEqual({ active: false });
      expect(await check(browser, webOrigin, randomUUID())).toEqual({ active: false });
      await check(browser, 'https://preview.example', raw, 403);
      await check(browser, mac.bearer.origin, raw, 403);
      expect(await check()).toEqual({ active: true });
      await prisma.oauthRefreshToken.update({ where, data: { revoked: new Date() } });
      expect(await check()).toEqual({ active: false });
      await prisma.oauthRefreshToken.update({ where, data: { revoked: null, expiresAt: new Date(0) } });
      expect(await check()).toEqual({ active: false });
    });

    test('discovery is a credential-free OAuth CORS path, not a public link preview or session API', async () => {
      flag(true);
      const preflight = await call(indexApp, discovery, {
        method: 'OPTIONS',
        headers: { origin: webOrigin, 'access-control-request-method': 'GET', 'access-control-request-headers': 'authorization' },
      });
      expect(preflight.headers.get('access-control-allow-origin')).toBe('*');
      expect(preflight.headers.get('access-control-allow-credentials')).toBeNull();
      const unauthenticated = await call(indexApp, discovery, { headers: { origin: webOrigin } });
      expect(unauthenticated.status).toBe(401);
      expect(unauthenticated.headers.get('access-control-allow-origin')).toBe('*');
      expect((await get(discovery, (await signedIn()).cookie)).status).toBe(403);
    });

    test('branding, a valid redirect or a claimed family, scope, client or account cannot grant membership', async () => {
      const { browser, mac, requester } = await family(false);
      const body = familyRequest(browser);
      const before = await prisma.verification.count();
      expect((await bearerCall('POST', links, browser.bearer, body)).status).toBe(403);
      expect((await bearerCall('GET', discovery, browser.bearer)).status).toBe(403);
      await prisma.biometricFamilyMember.create({ data: { clientId: browser.clientId, kind: 'web' } });
      expect(await discover(browser)).toMatchObject({ canInvite: false, grants: [] });
      expect((await bearerCall('POST', links, browser.bearer, body)).status).toBe(403);
      await prisma.biometricFamilyMember.create({ data: { clientId: mac.clientId, kind: 'native' } });
      expect((await post(links, body, requester.cookie)).status).toBe(403);
      const other = await signedIn();
      expect((await bearerCall('POST', links, browser.bearer, { ...body, requesterDid: accountDid(other.userId) })).status).toBe(403);
      for (const extra of [
        { familyScope: 'tinycloud-one/v2' }, { familyScope: null }, { familyScope: { scope: familyScope } },
        { family: { scope: familyScope, name: 'TinyCloud One' } }, { familyDigest: 'a'.repeat(64) },
        { familyConsent: { members: [browser.clientId] } }, { requesterClientId: mac.clientId },
        { familyRequesterId: requester.userId }, { requesterVerified: true },
        { purpose: 'voiceprint_app_match' }, { processingSurface: 'on_device' },
      ]) {
        expect((await bearerCall('POST', links, browser.bearer, { ...body, ...extra })).status).toBe(400);
      }
      const capability = { ...body.capability, actions: ['tinycloud.biometrics.voiceprint/enroll'] };
      expect((await bearerCall('POST', links, browser.bearer, { ...body, capability })).status).toBe(403);
      expect((await bearerCall('POST', links, mac.bearer, { ...body, callbackUrl: webRedirect })).status).toBe(403);
      expect(await prisma.verification.count()).toBe(before);
    });

    test('a public decline cannot be used to extract the family creator’s private redirect or state', async () => {
      const { browser, mac } = await family();
      const { linkId } = await familyLink(browser, { callbackUrl: webRedirect });
      expect(await json(await post(`${links}/${linkId}/decline`, {}), 200)).toEqual({ declined: true, redirectUrl: null });
      await expectPrivateResult(linkId, mac.bearer);
      expect(await json(await bearerCall('GET', `${links}/${linkId}/result`, browser.bearer), 200))
        .toEqual({ status: 'declined', linkId });
    });

    test('every use requires the approved account, exact client origin and live OAuth token, even with a cached CID', async () => {
      const { browser, mac, requester } = await family();
      const { callback, linkId } = await grantFamily(browser);
      const body = probe(callback.delegationCid);
      const other = await oauthToken((await signedIn()).userId, browser.clientId, webOrigin);
      expect(await discover(other)).toEqual({ familyScope, requesterDid: accountDid(other.userId), canInvite: true, grants: [] });
      const copycat = await oauthToken(requester.userId, await client('web'), webOrigin);
      const before = reads.length;
      for (const headers of [
        copycat.bearer, { authorization: browser.bearer.authorization },
        { ...browser.bearer, origin: 'https://preview.tinycloud.one' },
        { ...browser.bearer, origin: 'http://localhost:5173' },
        { ...browser.bearer, origin: mac.bearer.origin },
        { ...mac.bearer, origin: webOrigin },
        { ...mac.bearer, origin: 'http://127.0.0.1:49173' },
        { ...mac.bearer, origin: 'null' },
      ]) {
        expect((await bearerCall('GET', discovery, headers)).status).toBe(403);
        expect((await bearerCall('POST', links, headers, familyRequest(browser))).status).toBe(403);
        expect((await match(headers, body)).status).toBe(404);
        await expectPrivateResult(linkId, headers);
      }
      for (const headers of [other.bearer, { cookie: requester.cookie, origin: web }]) {
        expect((await match(headers, body)).status).toBe(404);
        await expectPrivateResult(linkId, headers);
      }
      expect((await match(mac.bearer, { ...body, familyScope })).status).toBe(400);
      expect((await match(mac.bearer, { ...body, requesterClientId: browser.clientId })).status).toBe(400);
      await prisma.oauthAccessToken.update({ where: { token: browser.token }, data: { revoked: new Date() } });
      await prisma.oauthAccessToken.update({ where: { token: mac.token }, data: { expiresAt: new Date(0) } });
      for (const { bearer } of [browser, mac]) {
        expect((await bearerCall('GET', discovery, bearer)).status).toBe(401);
        expect((await match(bearer, body)).status).toBe(401);
        await expectPrivateResult(linkId, bearer, 401);
      }
      expect(reads).toHaveLength(before);
      const fresh = await oauthToken(requester.userId, browser.clientId, webOrigin);
      expect(await json(await bearerCall('GET', `${links}/${linkId}/result`, fresh.bearer), 200)).toMatchObject({ status: 'approved' });
    });

    test('a change after disclosure, even remove/re-add of the same client, cannot be approved under the old digest', async () => {
      const { browser, mac } = await family();
      const { linkId, disclosure } = await familyLink(browser);
      const owner = await enrolledOwner(linkId);
      for (const familyDigest of [undefined, '0'.repeat(64)]) {
        expect(await json(await approve(linkId, owner.cookie, { familyDigest }), 409)).toMatchObject({ error: 'family_scope_changed' });
      }
      const old = await prisma.biometricFamilyMember.delete({ where: { clientId: mac.clientId } });
      const replacement = await prisma.biometricFamilyMember.create({ data: { clientId: mac.clientId, kind: 'native' } });
      expect(replacement.id).not.toBe(old.id);
      expect(await json(await approve(linkId, owner.cookie, { familyDigest: disclosure.digest }), 409))
        .toMatchObject({ error: 'family_scope_changed' });
      const fresh = await familyLink(mac);
      expect(fresh.disclosure.digest).not.toBe(disclosure.digest);
      await prisma.biometricFamilyMember.create({ data: { clientId: await client('web'), kind: 'web' } });
      expect(await json(await approve(fresh.linkId, owner.cookie, { familyDigest: fresh.disclosure.digest }), 409))
        .toMatchObject({ error: 'family_scope_changed' });
      expect(await prisma.biometricConsentRecord.count({ where: { userId: owner.userId, eventType: 'delegation_granted' } })).toBe(0);
      expect((await discover(browser)).grants).toEqual([]);
    });

    test('losing a registration, PKCE, public status or exact redirect immediately removes family authority', async () => {
      const { browser, mac } = await family();
      const { callback, linkId } = await grantFamily(browser);
      const body = probe(callback.delegationCid);
      const where = { clientId: browser.clientId };
      await prisma.oauthClient.update({ where, data: { disabled: true } });
      expect((await bearerCall('GET', discovery, browser.bearer)).status).toBe(401);
      expect((await match(browser.bearer, body)).status).toBe(401);
      await expectPrivateResult(linkId, browser.bearer, 401);
      for (const change of [
        { requirePKCE: false }, { public: false },
        { redirectUris: [webRedirect, 'https://preview.tinycloud.one/voiceprint-connect/'] },
        { redirectUris: [webRedirect, 'http://localhost:5173/voiceprint-connect/'] },
        { redirectUris: [`${webOrigin}/different-path`] },
      ]) {
        await prisma.oauthClient.update({ where, data: { disabled: false, public: true, requirePKCE: true, redirectUris: [webRedirect], ...change } });
        expect((await bearerCall('POST', links, browser.bearer, familyRequest(browser))).status).toBe(403);
        expect((await bearerCall('GET', discovery, browser.bearer)).status).toBe(403);
        expect((await match(browser.bearer, body)).status).toBe(404);
        await expectPrivateResult(linkId, browser.bearer);
      }
      await prisma.oauthClient.update({ where, data: { redirectUris: [webRedirect] } });
      await prisma.oauthClient.update({ where: { clientId: mac.clientId }, data: { redirectUris: [nativeRedirects[0]!] } });
      expect((await bearerCall('GET', discovery, mac.bearer)).status).toBe(403);
      expect((await match(mac.bearer, body)).status).toBe(404);
    });

    test('removing the creator leaves the other member working; neither new nor re-added members inherit a grant', async () => {
      const { browser, mac } = await family();
      const { callback, linkId } = await grantFamily(browser);
      const body = probe(callback.delegationCid);
      await prisma.biometricFamilyMember.delete({ where: { clientId: browser.clientId } });
      expect((await bearerCall('GET', discovery, browser.bearer)).status).toBe(403);
      expect((await match(browser.bearer, body)).status).toBe(404);
      await expectPrivateResult(linkId, browser.bearer);
      expect(await discover(mac)).toMatchObject({ canInvite: false, grants: [{ delegationCid: callback.delegationCid }] });
      expect(await json(await match(mac.bearer, body), 200)).toEqual({ match: true });
      const newcomer = await oauthToken(browser.userId, await client('web'), webOrigin);
      for (const device of [newcomer, browser]) {
        await prisma.biometricFamilyMember.create({ data: { clientId: device.clientId, kind: 'web' } });
        expect(await discover(device)).toMatchObject({ canInvite: true, grants: [] });
        expect((await match(device.bearer, body)).status).toBe(404);
        await expectPrivateResult(linkId, device.bearer);
      }
      expect(await json(await match(mac.bearer, body), 200)).toEqual({ match: true });
    });

    async function legacyLink(device: Device, purpose = 'voiceprint_peer_match') {
      const body = invite({ callbackUrl: undefined, durationSeconds: 86_400, purpose });
      const created = await json(await bearerCall('POST', links, device.bearer, body), 201);
      expect(created).not.toHaveProperty('familyScope');
      return created.linkId as string;
    }

    test('no implicit upgrade, replacement or fallback: only explicit family revocation also ends coexisting peer links', async () => {
      const { browser, mac, register } = await family(false);
      const oldWeb = await legacyLink(browser);
      const pendingNative = await legacyLink(mac);
      const owner = await enrolledOwner(oldWeb);
      const oldGrant = async (id: string) => {
        const approval = await json(await approve(id, owner.cookie), 200);
        return approval.callback as Callback;
      };
      const webOnly = await oldGrant(oldWeb);
      await register();
      const pending = await json(await get(`${links}/${pendingNative}`, owner.cookie), 200);
      expect(pending.invite).not.toHaveProperty('family');
      expect(pending.invite.durationSeconds).toBe(86_400);
      expect(await json(await approve(pendingNative, owner.cookie, { familyDigest: 'a'.repeat(64) }), 409))
        .toMatchObject({ error: 'family_scope_changed' });
      const nativeOnly = await oldGrant(pendingNative);
      expect((await discover(browser)).grants).toEqual([]);
      for (const [grant, exact, wrong] of [[webOnly, browser, mac], [nativeOnly, mac, browser]] as const) {
        expect(await json(await match(exact.bearer, probe(grant.delegationCid)), 200)).toEqual({ match: true });
        expect((await match(wrong.bearer, probe(grant.delegationCid))).status).toBe(404);
        await expectPrivateResult(grant.linkId, wrong.bearer);
      }

      const first = await grantFamily(browser, owner);
      const declined = await familyLink(mac);
      const preview = await json(await get(`${links}/${declined.linkId}`, owner.cookie), 200);
      expect(preview).toMatchObject({ hasActiveRelease: true, hasEnrolledVoiceprint: true, invite: { family: declined.disclosure } });
      await json(await post(`${links}/${declined.linkId}/decline`, {}, owner.cookie), 200);
      expect(await json(await match(mac.bearer, probe(first.callback.delegationCid)), 200)).toEqual({ match: true });
      const updated = await grantFamily(mac, owner, { optionalDisplayName: null });
      expect(await json(await match(browser.bearer, probe(first.callback.delegationCid)), 403)).toEqual({ error: 'delegation_inactive' });
      expect((await discover(browser)).grants).toEqual([{
        delegationCid: updated.callback.delegationCid, ownerDid: webOnly.ownerDid, optionalDisplayName: null,
        purpose: 'voiceprint_peer_match', expiresAt: updated.callback.expiresAt,
      }]);
      expect(writes.filter((write) => write.userId === owner.userId)).toHaveLength(1);
      const overview = await json(await get('/api/biometrics/manage/overview', owner.cookie), 200);
      expect(overview.delegations).toHaveLength(3);
      for (const [grant, exact] of [[webOnly, browser], [nativeOnly, mac]] as const) {
        const row = overview.delegations.find((entry: Callback) => entry.delegationCid === grant.delegationCid);
        expect(row.expiresAt).toBe(grant.expiresAt);
        expect(row).not.toHaveProperty('family');
        expect(await json(await match(exact.bearer, probe(grant.delegationCid)), 200)).toEqual({ match: true });
      }

      // These differ in one dimension each: client, requester account, purpose.
      const outside = await oauthToken(browser.userId, await client('web'), webOrigin);
      const someoneElse = await oauthToken((await signedIn()).userId, browser.clientId, webOrigin);
      const unrelated = [
        [outside, await oldGrant(await legacyLink(outside))],
        [someoneElse, await oldGrant(await legacyLink(someoneElse))],
        [browser, await oldGrant(await legacyLink(browser, 'voiceprint_app_match'))],
      ] as const;
      const revoke = `/api/biometrics/manage/delegations/${updated.callback.delegationCid}/revoke`;
      expect((await post(revoke, {}, (await signedIn()).cookie)).status).toBe(404);
      flag(false); // The owner's way out stays open even when new grants and matches are turned off.
      const revoked = await json(await post(revoke, {}, owner.cookie), 200);
      expect(revoked.record.delegationCid).toBe(updated.callback.delegationCid);
      expect(revoked.overview.delegations).toHaveLength(unrelated.length);
      flag(true);
      asOf = new Date(Date.now() + 61_000);
      const before = reads.length;
      for (const [device, old] of [[browser, webOnly], [mac, nativeOnly]] as const) {
        expect((await discover(device)).grants).toEqual([]);
        for (const grant of [updated.callback, old]) {
          expect(await json(await match(device.bearer, probe(grant.delegationCid)), 403)).toEqual({ error: 'delegation_inactive' });
        }
      }
      expect(reads).toHaveLength(before);
      for (const [device, grant] of unrelated) {
        expect(await json(await match(device.bearer, probe(grant.delegationCid)), 200)).toEqual({ match: true });
      }
    });

    test('the owner/app limit spans separate CIDs, initiating clients and requesters, but not another owner', async () => {
      const { browser, mac } = await family();
      const native = await oauthToken((await signedIn()).userId, mac.clientId, mac.bearer.origin);
      const first = await grantFamily(browser);
      const second = await grantFamily(native, first.owner);
      const separate = await grantFamily(browser);
      const selected = (await discover(mac)).grants;
      expect(selected).toHaveLength(2);
      expect(selected.map((grant: Callback) => grant.delegationCid).sort())
        .toEqual([first.callback.delegationCid, separate.callback.delegationCid].sort());
      const a = probe(first.callback.delegationCid);
      const b = probe(second.callback.delegationCid);
      for (let i = 0; i < 5; i++) {
        expect(await json(await match(browser.bearer, a), 200)).toEqual({ match: true });
        expect(await json(await match(native.bearer, b), 200)).toEqual({ match: true });
      }
      const before = reads.length;
      expect(await json(await match(mac.bearer, a), 429)).toEqual({ error: 'rate_limited' });
      expect(await json(await match(native.bearer, b), 429)).toEqual({ error: 'rate_limited' });
      expect(reads).toHaveLength(before);
      expect(await json(await match(mac.bearer, probe(separate.callback.delegationCid)), 200)).toEqual({ match: true });
    });

    test('the old invite store and legacy requester lookup cannot find or authorize a family grant on rollback', async () => {
      const { browser } = await family();
      const { callback, linkId, disclosure } = await grantFamily(browser);
      expect(await prisma.verification.count({ where: { identifier: `biometric:consent-link:${linkId}` } })).toBe(0);
      expect(await prisma.verification.count({ where: { identifier: `biometric:family-link:${linkId}` } })).toBe(1);
      const grant = await prisma.biometricConsentRecord.findFirstOrThrow({
        where: { eventType: 'delegation_granted', delegationCid: callback.delegationCid },
      });
      expect(grant).toMatchObject({
        requesterUserId: null, familyRequesterId: browser.userId, requesterClientId: browser.clientId,
        familyConsent: { scope: familyScope, digest: disclosure.digest }, grantedActions: ['match'],
      });
      const { siwe, signature } = JSON.parse(Buffer.from(callback.delegation, 'base64url').toString('utf8'));
      expect(siwe).toContain(disclosure.digest);
      expect(await verifyMessage({ address: keys.get(grant.userId)!.address, message: siwe, signature })).toBe(true);
    });

    test('a family CID grants neither enrollment nor sign-in key invocation nor service-only PTX access', async () => {
      const { browser, mac } = await family();
      const { linkId, disclosure } = await familyLink(browser);
      const owner = await enrolledOwner(linkId);
      const sessionAttempt = await call(indexApp, '/api/biometrics/session-grants', {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ familyScope }),
      }, owner.cookie);
      expect(await json(sessionAttempt, 400)).toEqual({ error: 'invalid_request', field: 'familyScope' });
      const before = writes.length;
      expect((await bearerCall('POST', `${links}/${linkId}/enroll`, mac.bearer, { template: ENROLL_TEMPLATE })).status).toBe(403);
      expect((await bearerCall('POST', `${links}/${linkId}/approve`, mac.bearer, {
        familyDigest: disclosure.digest, consentConfirmed: true, ageAndExplicitConfirmed: true,
      })).status).toBe(403);
      const { callback } = await json(await approve(linkId, owner.cookie, { familyDigest: disclosure.digest }), 200);
      const { delegationCid } = callback;
      // Make a signed SDK invocation with valid body/path bindings and the real CID, not an invalid bearer.
      const jwk = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
      const did = `did:key:z${encodeBase58(Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from(jwk.x!, 'base64url')]))}`;
      const headers = siweToDelegationHeaders(JSON.parse(Buffer.from(callback.delegation, 'base64url').toString('utf8')));
      const session = {
        jwk: { kty: jwk.kty!, crv: jwk.crv!, x: jwk.x!, d: jwk.d! }, verificationMethod: `${did}#${did.slice('did:key:'.length)}`,
        delegationHeader: headers instanceof Map ? Object.fromEntries(headers) : headers,
        spaceId: `tinycloud:pkh:eip155:1:${keys.get(owner.userId)!.address}:biometrics`, delegationCid,
      };
      const { embedding_fp32_b64, dim, model_id } = ENROLL_TEMPLATE;
      for (const op of ['match', 'enroll', 'status', 'revoke']) {
        const path = `/api/biometrics/invoke/${op}`;
        const input = op === 'match' ? { embedding_fp32_b64, dim, model_id } : op === 'enroll' ? { template: ENROLL_TEMPLATE } : {};
        const facts = [{ method: 'POST', path, bodySha256: createHash('sha256').update(JSON.stringify(input)).digest('hex'), audience: api }];
        const ability = `tinycloud.biometrics.voiceprint/${op === 'enroll' ? 'enroll' : 'match'}`;
        const signed = invoke(session, 'biometrics.voiceprint', 'biometrics/voiceprint/v1', ability, facts);
        const authorization = (signed instanceof Map ? Object.fromEntries(signed) : signed).Authorization as string;
        expect(await json(await bearerCall('POST', path, { authorization, origin: webOrigin }, input), 404))
          .toEqual({ error: 'delegation_not_found' });
      }
      expect(writes).toHaveLength(before);
      const legacy = await json(await approve(await legacyLink(browser), owner.cookie), 200);
      const verify = await bearerCall('POST', '/api/biometrics/delegations/verify', { authorization: `Bearer ${verifierToken}` }, {
        delegate_ids: [delegationCid, legacy.callback.delegationCid],
      });
      expect(await json(verify, 200)).toEqual({ delegations: [{ delegate_id: legacy.callback.delegationCid, status: 'active' }] });
      expect(await json(await match(mac.bearer, probe(delegationCid)), 200)).toEqual({ match: true });
    });

    test('owner and requester locks and reviewer holds are checked again before discovery and template reads', async () => {
      const { browser, mac } = await family();
      const { owner, callback, linkId } = await grantFamily(browser);
      const body = probe(callback.delegationCid);
      const before = reads.length;
      for (const field of ['lockedAt', 'reviewerHoldAt'] as const) {
        await prisma.user.update({ where: { id: browser.userId }, data: { [field]: new Date() } });
        expect((await bearerCall('GET', discovery, mac.bearer)).status).toBe(403);
        expect((await bearerCall('POST', links, browser.bearer, familyRequest(browser))).status).toBe(403);
        expect((await match(mac.bearer, body)).status).toBe(403);
        await expectPrivateResult(linkId, browser.bearer);
        await prisma.user.update({ where: { id: browser.userId }, data: { [field]: null } });

        await prisma.user.update({ where: { id: owner.userId }, data: { [field]: new Date() } });
        expect((await discover(browser)).grants).toEqual([]);
        expect((await match(browser.bearer, body)).status).toBe(403);
        await prisma.user.update({ where: { id: owner.userId }, data: { [field]: null } });
      }
      expect(reads).toHaveLength(before);
      expect(await json(await match(mac.bearer, body), 200)).toEqual({ match: true });
    });

    for (const ending of ['grant expiry', 'release expiry', 'withdrawal', 'template deletion'] as const) {
      test(`${ending} removes discovery and denies both cached clients without reading the template`, async () => {
        const { browser, mac } = await family();
        const { linkId, disclosure } = await familyLink(mac);
        const owner = await signedIn();
        const releaseExpiry = new Date(Date.now() + 120_000);
        await json(await post('/api/biometrics/release', {
          ...releaseBody, policyVersion: current.policyVersion, copySha256: current.copySha256,
          expiresAt: ending === 'release expiry' ? releaseExpiry.toISOString() : undefined,
        }, owner.cookie), 201);
        await json(await enroll(linkId, owner.cookie), 200);
        const { callback } = await json(await approve(linkId, owner.cookie, {
          familyDigest: disclosure.digest, expiresInSeconds: ending === 'grant expiry' ? 120 : 86_400,
        }), 200);
        const cached = (await discover(browser)).grants[0];
        expect(cached.delegationCid).toBe(callback.delegationCid);
        expect(await json(await match(browser.bearer, probe(cached.delegationCid)), 200)).toEqual({ match: true });
        if (ending === 'grant expiry') {
          asOf = new Date(cached.expiresAt);
        } else if (ending === 'release expiry') {
          asOf = releaseExpiry;
        } else {
          const path = ending === 'withdrawal' ? '/api/biometrics/withdraw' : '/api/biometrics/manage/delete-voiceprint';
          const result = await json(await post(path, {}, owner.cookie), 200);
          expect(result.revokedDelegationCids).toEqual([cached.delegationCid]);
          if (ending === 'template deletion') expect(templates.has(owner.userId)).toBe(false);
        }
        const before = reads.length;
        for (const device of [browser, mac]) {
          expect((await discover(device)).grants).toEqual([]);
          expect(await json(await match(device.bearer, probe(cached.delegationCid)), 403)).toEqual({ error: 'delegation_inactive' });
        }
        expect(reads).toHaveLength(before);
        expect(await json(await bearerCall('GET', `${links}/${linkId}/result`, mac.bearer), 200)).toEqual({ status: 'revoked', linkId });
      });
    }

    test('a family approval outlives the invitation and private result; discovery still works after a fresh sign-in', async () => {
      const { browser, mac } = await family();
      const { callback, linkId } = await grantFamily(browser, undefined, { expiresInSeconds: 30 * 86_400 });
      asOf = new Date(Date.now() + 8 * 86_400_000);
      expect((await get(`${links}/${linkId}`)).status).toBe(404);
      const fresh = await oauthToken(mac.userId, mac.clientId, 'capacitor://localhost');
      expect((await discover(fresh)).grants).toEqual([{
        delegationCid: callback.delegationCid, ownerDid: callback.ownerDid, optionalDisplayName: 'Alex R.',
        purpose: 'voiceprint_peer_match', expiresAt: callback.expiresAt,
      }]);
      expect(await json(await match(fresh.bearer, probe(callback.delegationCid)), 200)).toEqual({ match: true });
    });

    test('parallel approvals of different links leave one active grant for the same owner and requester', async () => {
      const { browser, mac } = await family();
      const invites = await Promise.all([familyLink(browser), familyLink(mac)]);
      const owner = await enrolledOwner(invites[0]!.linkId);
      const callbacks = await Promise.all(invites.map(async ({ linkId, disclosure }) => {
        const approved = await json(await approve(linkId, owner.cookie, { familyDigest: disclosure.digest }), 200);
        return approved.callback as Callback;
      }));
      const authoritative = await discover(mac);
      expect(authoritative).toEqual(await discover(browser));
      expect(authoritative.grants).toHaveLength(1);
      const surviving = authoritative.grants[0].delegationCid;
      expect(callbacks.map(({ delegationCid }) => delegationCid)).toContain(surviving);
      for (const { delegationCid } of callbacks) {
        expect((await match(mac.bearer, probe(delegationCid))).status).toBe(delegationCid === surviving ? 200 : 403);
      }
    });
  });

  describe('returning guests', () => {
    test('a guest already enrolled under their active release skips enrollment and approves straight away', async () => {
      flag(true);
      const guest = await signedIn();
      await release(guest.cookie);
      const first = await createInvite();
      await json(await enroll(first.linkId, guest.cookie), 200);

      const second = await createInvite({ requesterName: 'Another Requester', purpose: 'voiceprint_app_match', scopePreset: 'this_meeting', durationSeconds: undefined, callbackUrl: undefined });
      const status = await json(await get(`/api/biometrics/consent-links/${second.linkId}`, guest.cookie), 200);
      expect(status).toMatchObject({ signedIn: true, hasActiveRelease: true, hasEnrolledVoiceprint: true });
      expect(status.invite.durationSeconds).toBe(86_400);

      const approved = await json(await approve(second.linkId, guest.cookie, { expiresInSeconds: undefined, optionalDisplayName: null }), 200);
      expect(approved.callback).toMatchObject({ purpose: 'voiceprint_app_match', optionalDisplayName: null, biometricOnly: true });
      expect(approved.redirectUrl).toBeNull();
    });

    test('a withdrawal ends the enrolled state: the next link asks for a release and enrollment again', async () => {
      flag(true);
      const guest = await signedIn();
      await release(guest.cookie);
      const first = await createInvite();
      await json(await enroll(first.linkId, guest.cookie), 200);
      await json(await post('/api/biometrics/withdraw', {}, guest.cookie), 200);
      const second = await createInvite();
      expect(await json(await get(`/api/biometrics/consent-links/${second.linkId}`, guest.cookie), 200)).toMatchObject({
        hasActiveRelease: false, hasEnrolledVoiceprint: false,
      });
      expect((await approve(second.linkId, guest.cookie)).status).toBe(403);
    });
  });

  describe('concurrent answers', () => {
    async function enrolledGuest() {
      const guest = await signedIn();
      await release(guest.cookie);
      const { linkId } = await createInvite();
      await json(await enroll(linkId, guest.cookie), 200);
      return { guest, linkId };
    }

    test('two approvals of the same link at once: one 200, one 409, and a single delegation in the ledger', async () => {
      flag(true);
      const { guest, linkId } = await enrolledGuest();
      const statuses = (await Promise.all([approve(linkId, guest.cookie), approve(linkId, guest.cookie)])).map((r) => r.status).sort();
      expect(statuses).toEqual([200, 409]);
      const ledger = await prisma.biometricConsentRecord.findMany({ where: { userId: guest.userId } });
      expect(ledger.filter((row) => row.eventType === 'delegation_granted')).toHaveLength(1);
    });

    test('two accounts approving the same link at once: only one delegation is minted', async () => {
      flag(true);
      const { guest, linkId } = await enrolledGuest();
      const other = await signedIn();
      await release(other.cookie);
      await json(await enroll((await createInvite()).linkId, other.cookie), 200);
      const statuses = (await Promise.all([approve(linkId, guest.cookie), approve(linkId, other.cookie)])).map((r) => r.status).sort();
      expect(statuses).toEqual([200, 409]);
      const granted = await prisma.biometricConsentRecord.count({
        where: { userId: { in: [guest.userId, other.userId] }, eventType: 'delegation_granted' },
      });
      expect(granted).toBe(1);
    });

    test('an approval racing a withdrawal never records a grant after the withdrawal', async () => {
      flag(true);
      const { guest, linkId } = await enrolledGuest();
      const [approved, withdrawn] = await Promise.all([approve(linkId, guest.cookie), post('/api/biometrics/withdraw', {}, guest.cookie)]);
      expect(withdrawn.status).toBe(200);
      const events = (await prisma.biometricConsentRecord.findMany({
        where: { userId: guest.userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      })).map((row) => row.eventType);
      if (approved.status === 200) {
        // The withdrawal revokes the grant it finds.
        expect(events).toEqual(['release_granted', 'template_stored', 'template_stored', 'delegation_granted', 'delegation_revoked', 'consent_withdrawn']);
      } else {
        expect(approved.status).toBe(403);
        expect(events).toEqual(['release_granted', 'template_stored', 'template_stored', 'consent_withdrawn']);
      }
    });

    test('an approval and a decline at once: the link ends with exactly one answer', async () => {
      flag(true);
      const { guest, linkId } = await enrolledGuest();
      const [approved, declined] = await Promise.all([
        approve(linkId, guest.cookie), post(`/api/biometrics/consent-links/${linkId}/decline`, {}),
      ]);
      const status = (await json(await get(`/api/biometrics/consent-links/${linkId}`), 200)).invite.status;
      const granted = await prisma.biometricConsentRecord.count({ where: { userId: guest.userId, eventType: 'delegation_granted' } });
      if (approved.status === 200) {
        expect(declined.status).toBe(409);
        expect(status).toBe('approved');
        expect(granted).toBe(1);
      } else {
        expect(approved.status).toBe(409);
        expect(declined.status).toBe(200);
        expect(status).toBe('declined');
        expect(granted).toBe(0);
      }
    });
  });

  describe('where the template is stored', () => {
    const storage = async (linkId: string, cookie: string) => await json(await get(`/api/biometrics/consent-links/${linkId}/storage`, cookie), 200);
    /** The owner's approved account setup, as OpenKey's own-node flow records it: the source of their own node. */
    const approvedSetup = async (userId: string, placement: 'custom' | 'tinycloud', nodeUrl: string) => {
      const held = keys.get(userId)!;
      const keyId = `key-${userId}`;
      await prisma.ethereumKey.upsert({
        where: { id: keyId }, update: {},
        create: { id: keyId, userId, address: held.address, publicKey: 'p' },
      });
      const now = new Date();
      await prisma.accountSetupRequest.create({
        data: {
          id: randomUUID(), userId, keyId, chainId: 1, placement, nodeUrl, nodeDid: 'did:web:node.example.org',
          payload: '{}', payloadDigest: 'd', expiresAt: new Date(now.getTime() + 60_000), consumedAt: now, createdAt: now,
        },
      });
    };

    test('TinyCloud only: no choice is offered, and the template goes to TinyCloud\'s node', async () => {
      flag(true);
      const { linkId } = await createInvite();
      const guest = await signedIn();
      await release(guest.cookie);
      expect((await get(`/api/biometrics/consent-links/${linkId}/storage`)).status).toBe(401);
      expect(await storage(linkId, guest.cookie)).toEqual({
        defaultHost: TINYCLOUD_NODE,
        hosts: [{ host: TINYCLOUD_NODE, hostname: 'node.tinycloud.xyz', tinycloud: true }],
        choose: false,
        fixed: false,
      });
      await json(await post(`/api/biometrics/consent-links/${linkId}/enroll`, { template: clientTemplate() }, guest.cookie), 200);
      expect(writes.at(-1)).toMatchObject({ userId: guest.userId, storageHost: null });
      expect(registeredHosts.at(-1)).toBeNull();
      const stored = (await prisma.biometricConsentRecord.findMany({ where: { userId: guest.userId, eventType: 'template_stored' } }));
      expect(stored.map((row) => row.storageHost)).toEqual([null, null]);
    });

    test('an owner with their own node chooses it; the ledger, the write and the registry record name it', async () => {
      flag(true);
      const { linkId } = await createInvite();
      const guest = await signedIn();
      await approvedSetup(guest.userId, 'custom', 'https://node.example.org');
      await release(guest.cookie);
      expect(await storage(linkId, guest.cookie)).toEqual({
        defaultHost: TINYCLOUD_NODE,
        hosts: [
          { host: TINYCLOUD_NODE, hostname: 'node.tinycloud.xyz', tinycloud: true },
          { host: 'https://node.example.org', hostname: 'node.example.org', tinycloud: false },
        ],
        choose: true,
        fixed: false,
      });

      const written = writes.length;
      // A host that is not one of the owner's options is refused before anything is recorded or written.
      for (const storageHost of ['https://attacker.example', 'http://node.example.org', 'https://127.0.0.1', 42]) {
        const refused = await post(`/api/biometrics/consent-links/${linkId}/enroll`, { template: clientTemplate(), storageHost }, guest.cookie);
        expect(refused.status).toBe(400);
        expect((await refused.json()).error).toBe(typeof storageHost === 'string' ? 'storage_host_not_offered' : 'invalid_request');
      }
      expect(writes).toHaveLength(written);
      expect((await prisma.biometricConsentRecord.findMany({ where: { userId: guest.userId } })).map((row) => row.eventType))
        .toEqual(['release_granted']);

      await json(await post(`/api/biometrics/consent-links/${linkId}/enroll`, {
        template: clientTemplate(), storageHost: 'https://node.example.org',
      }, guest.cookie), 200);
      expect(writes.at(-1)).toMatchObject({ userId: guest.userId, storageHost: 'https://node.example.org' });
      expect(registeredHosts.at(-1)).toBe('https://node.example.org');
      const stored = await prisma.biometricConsentRecord.findFirst({ where: { userId: guest.userId, eventType: 'template_stored' } });
      expect(stored?.storageHost).toBe('https://node.example.org');

      // Once stored, the node is fixed: shown, not offered, and another one is refused.
      expect(await storage(linkId, guest.cookie)).toEqual({
        defaultHost: TINYCLOUD_NODE,
        hosts: [{ host: 'https://node.example.org', hostname: 'node.example.org', tinycloud: false }],
        choose: false,
        fixed: true,
      });
      const moved = await post(`/api/biometrics/consent-links/${linkId}/enroll`, { template: clientTemplate(), storageHost: TINYCLOUD_NODE }, guest.cookie);
      expect(moved.status).toBe(409);
      expect((await moved.json()).error).toBe('storage_host_fixed');
      // Re-enrolling without naming a node keeps the stored one.
      await json(await post(`/api/biometrics/consent-links/${linkId}/enroll`, { template: clientTemplate() }, guest.cookie), 200);
      expect(writes.at(-1)).toMatchObject({ userId: guest.userId, storageHost: 'https://node.example.org' });
    });

    test('choosing TinyCloud\'s node when there is a choice records no host', async () => {
      flag(true);
      const { linkId } = await createInvite();
      const guest = await signedIn();
      await approvedSetup(guest.userId, 'custom', 'https://node.example.org/');
      await release(guest.cookie);
      await json(await post(`/api/biometrics/consent-links/${linkId}/enroll`, {
        template: clientTemplate(), storageHost: TINYCLOUD_NODE,
      }, guest.cookie), 200);
      expect(writes.at(-1)).toMatchObject({ userId: guest.userId, storageHost: null });
    });

    test('TinyCloud hosting, or a node only named elsewhere, offers TinyCloud\'s node alone', async () => {
      flag(true);
      const { linkId } = await createInvite();
      const guest = await signedIn();
      await approvedSetup(guest.userId, 'tinycloud', TINYCLOUD_NODE);
      await release(guest.cookie);
      expect(await storage(linkId, guest.cookie)).toMatchObject({ choose: false, hosts: [{ host: TINYCLOUD_NODE }] });
      const refused = await post(`/api/biometrics/consent-links/${linkId}/enroll`, {
        template: clientTemplate(), storageHost: 'https://node.example.org',
      }, guest.cookie);
      expect(refused.status).toBe(400);
      expect((await refused.json()).error).toBe('storage_host_not_offered');
    });

    test('the node write runs with the account row free', async () => {
      flag(true);
      const { linkId } = await createInvite();
      const guest = await signedIn();
      await release(guest.cookie);
      await json(await post(`/api/biometrics/consent-links/${linkId}/enroll`, { template: clientTemplate() }, guest.cookie), 200);
      expect(writeLocks.filter((entry) => entry.userId === guest.userId)).toEqual([{ userId: guest.userId, rowFree: true }]);
    });

    test('a withdrawal during the node write: the enrollment does not stand and the written template is deleted', async () => {
      flag(true);
      const { linkId } = await createInvite();
      const guest = await signedIn();
      await approvedSetup(guest.userId, 'custom', 'https://node.example.org');
      await release(guest.cookie);
      const registered = registeredHosts.length;
      duringWrite = async () => {
        expect((await post('/api/biometrics/withdraw', {}, guest.cookie)).status).toBe(200);
      };
      const interrupted = await post(`/api/biometrics/consent-links/${linkId}/enroll`, {
        template: clientTemplate(), storageHost: 'https://node.example.org',
      }, guest.cookie);
      expect(interrupted.status).toBe(409);
      expect((await interrupted.json()).error).toBe('enrollment_interrupted');
      expect(erased.filter((entry) => entry.userId === guest.userId))
        .toEqual([{ userId: guest.userId, storageHost: 'https://node.example.org' }]);
      expect(registeredHosts).toHaveLength(registered);
      const events = (await prisma.biometricConsentRecord.findMany({
        where: { userId: guest.userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      })).map((row) => row.eventType);
      // The purge waited for the write, whose own clean-up left nothing: the sweep records it.
      expect(events).toEqual(['release_granted', 'template_stored', 'consent_withdrawn', 'template_stored', 'template_store_failed']);
    });

    describe('a node write that does not complete', () => {
      const ledger = async (userId: string) => await prisma.biometricConsentRecord.findMany({
        where: { userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
      /** The ledger with each `template_stored` as how far that write got. */
      const steps = async (userId: string) => (await ledger(userId))
        .map((row) => (row.eventType === 'template_stored' ? row.storageOutcome : row.eventType));

      test('a failed first write erases the template, records template_store_failed and keeps the release', async () => {
        flag(true);
        const { linkId } = await createInvite();
        const guest = await signedIn();
        await approvedSetup(guest.userId, 'custom', 'https://node.example.org');
        await release(guest.cookie);
        writeFailure = new Error('node_write_failed');
        const failed = await post(`/api/biometrics/consent-links/${linkId}/enroll`, {
          template: clientTemplate(), storageHost: 'https://node.example.org',
        }, guest.cookie);
        expect(failed.status).toBe(502);
        expect((await failed.json()).error).toBe('template_storage_failed');
        expect(erased.filter((entry) => entry.userId === guest.userId))
          .toEqual([{ userId: guest.userId, storageHost: 'https://node.example.org' }]);
        const rows = await ledger(guest.userId);
        expect(await steps(guest.userId)).toEqual(['release_granted', 'write_started', 'write_started', 'template_store_failed']);
        expect(rows.at(-1)).toMatchObject({ storageHost: 'https://node.example.org', storageOutcome: 'deleted' });

        // Nothing is stored now: the node is not fixed, the release still stands and a retry enrolls.
        expect(await storage(linkId, guest.cookie)).toMatchObject({ choose: true, fixed: false });
        expect((await json(await get('/api/biometrics/status', guest.cookie), 200)).hasActiveRelease).toBe(true);
        await json(await post(`/api/biometrics/consent-links/${linkId}/enroll`, { template: clientTemplate() }, guest.cookie), 200);
        expect((await steps(guest.userId)).at(-1)).toBe('own_key');
      });

      test('when the erase is not confirmed, it stays recorded for a later deletion, is not enrolled, and can be recorded again', async () => {
        flag(true);
        const { linkId } = await createInvite();
        const guest = await signedIn();
        await release(guest.cookie);
        writeFailure = new Error('node_write_failed');
        eraseFailure = true;
        const failed = await enroll(linkId, guest.cookie);
        expect(failed.status).toBe(502);
        expect(await steps(guest.userId)).toEqual(['release_granted', 'write_started', 'write_started', 'write_unconfirmed']);
        expect(await json(await get(`/api/biometrics/consent-links/${linkId}`, guest.cookie), 200)).toMatchObject({ hasEnrolledVoiceprint: false });
        eraseFailure = false;
        await json(await enroll(linkId, guest.cookie), 200);
        expect((await steps(guest.userId)).at(-1)).toBe('own_key');
      });

      test('a replacement deletes the stored template before writing; when the write fails, none is stored', async () => {
        flag(true);
        const { linkId } = await createInvite();
        const guest = await signedIn();
        await release(guest.cookie);
        await json(await enroll(linkId, guest.cookie), 200);
        expect(erased.filter((entry) => entry.userId === guest.userId)).toEqual([]);
        duringWrite = async () => {
          expect(erased.filter((entry) => entry.userId === guest.userId)).toEqual([{ userId: guest.userId, storageHost: null }]);
        };
        writeFailure = new Error('node_write_failed');
        expect((await enroll(linkId, guest.cookie)).status).toBe(502);
        expect(await steps(guest.userId))
          .toEqual(['release_granted', 'write_started', 'own_key', 'write_started', 'write_started', 'template_store_failed']);
        // The consent stands, so recording again works.
        await json(await enroll(linkId, guest.cookie), 200);
      });

      test('a replacement whose delete is not confirmed writes nothing', async () => {
        flag(true);
        const { linkId } = await createInvite();
        const guest = await signedIn();
        await release(guest.cookie);
        await json(await enroll(linkId, guest.cookie), 200);
        const written = writes.length;
        eraseFailure = true;
        expect((await enroll(linkId, guest.cookie)).status).toBe(502);
        expect(writes).toHaveLength(written);
      });

      test('a timed-out write is undone once it has finished, not before', async () => {
        flag(true);
        const guest = await signedIn();
        await release(guest.cookie);
        const [granted] = await ledger(guest.userId);
        let finishWrite!: () => void;
        const writeDone = new Promise<void>((resolve) => { finishWrite = resolve; });
        const erasedHere: Array<string | null> = [];
        let undo: Promise<void> | null = null;
        const held = keys.get(guest.userId)!;
        const attempt = consentLink.storeTemplateUnderRelease(prisma, {
          async provisionAndStoreTemplate() { await writeDone; },
        } as never, () => new Date(), {
          userId: guest.userId,
          release: granted!,
          key: { id: `key-${guest.userId}`, userId: guest.userId, address: held.address, sealedBlob: 'sealed', sealingContext: null },
          template: { ...clientTemplate(), consent_record_id: granted!.id } as never,
          context: { surface: 'web', requestOrigin: null },
          storageHost: null,
          eraseTemplate: async ({ storageHost }) => { erasedHere.push(storageHost); return 'deleted'; },
          nodeWriteTimeoutMs: 50,
          onReservationUndone: (pending) => { undo = pending; },
        });
        await expect(attempt).rejects.toMatchObject({ failure: { status: 502, body: { error: 'template_storage_failed' } } });
        // The write may still land: the reservation stands and nothing is erased yet.
        expect(erasedHere).toEqual([]);
        expect(await steps(guest.userId)).toEqual(['release_granted', 'write_started']);
        finishWrite();
        await undo;
        expect(erasedHere).toEqual([null]);
        expect(await steps(guest.userId)).toEqual(['release_granted', 'write_started', 'write_started', 'template_store_failed']);
      });

      test('the voice cannot be recorded again until a timed-out write is over; then it can', async () => {
        flag(true);
        const { linkId } = await createInvite();
        const guest = await signedIn();
        await release(guest.cookie);
        const [granted] = await ledger(guest.userId);
        const { promise: writeDone, resolve: finishWrite } = Promise.withResolvers<void>();
        let undo: Promise<void> | null = null;
        const erasedLate: string[] = [];
        await expect(consentLink.storeTemplateUnderRelease(prisma, {
          async provisionAndStoreTemplate() { await writeDone; },
        }, () => new Date(), {
          userId: guest.userId,
          release: granted!,
          key: { id: `key-${guest.userId}`, userId: guest.userId, address: keys.get(guest.userId)!.address, sealedBlob: 'sealed', sealingContext: null },
          template: { ...clientTemplate(), consent_record_id: granted!.id },
          context: { surface: 'web', requestOrigin: null },
          storageHost: null,
          eraseTemplate: async ({ userId }) => { erasedLate.push(userId); return 'deleted'; },
          nodeWriteTimeoutMs: 50,
          onReservationUndone: (pending) => { undo = pending; },
        })).rejects.toMatchObject({ failure: { status: 502 } });
        const written = writes.length;
        expect(await json(await enroll(linkId, guest.cookie), 409)).toEqual({ error: 'enrollment_interrupted' });
        expect(writes).toHaveLength(written);
        finishWrite();
        await undo;
        expect(erasedLate).toEqual([guest.userId]);
        await json(await enroll(linkId, guest.cookie), 200);
        expect((await steps(guest.userId)).at(-1)).toBe('own_key');
      });
    });
  });

  describe('a voiceprint enrolled before it had its own key', () => {
    /** The ledger as it was then: the template's row says nothing about how it is sealed. */
    async function former() {
      flag(true);
      const { linkId, requester } = await createInvite();
      const guest = await signedIn();
      const { record } = await release(guest.cookie);
      await json(await enroll(linkId, guest.cookie), 200);
      const { callback } = await json(await approve(linkId, guest.cookie), 200);
      const granted = await prisma.biometricConsentRecord.findUniqueOrThrow({ where: { id: record.id } });
      const { appendBiometricEvent } = await import('../services/biometrics-consent');
      await appendBiometricEvent(prisma, granted, {
        eventType: 'template_stored', signatureMethod: 'openkey_session', context: { surface: 'web', requestOrigin: null },
      });
      const probe = {
        delegationCid: callback.delegationCid as string, embedding_fp32_b64: EMBEDDING, dim: 64, model_id: ENROLL_TEMPLATE.model_id,
      };
      const grants = () => prisma.biometricConsentRecord.findMany({
        where: { userId: guest.userId, eventType: { in: ['delegation_granted', 'delegation_revoked'] } },
      });
      return { linkId, requester, guest, probe, grants };
    }

    test('a match answers as with no voiceprint: nothing is read, and it is not a use', async () => {
      const { requester, guest, probe } = await former();
      const before = reads.length;
      expect(await json(await match(requester.bearer, probe), 409)).toEqual({ error: 'template_not_enrolled' });
      expect(reads).toHaveLength(before);
      expect(await prisma.verification.findMany({
        where: { userId: guest.userId, OR: [{ identifier: `biometric-meta:${guest.userId}` }, { identifier: { startsWith: 'biometric:activity:' } }] },
      })).toEqual([]);
    });

    test('the screens ask for a new recording, and it works; an earlier permission then keeps its own terms', async () => {
      const { requester, guest, probe, grants } = await former();
      const settings = async () => await json(await get('/api/biometrics/manage/overview', guest.cookie), 200);
      expect((await settings()).status).toMatchObject({ voiceprint: 'none', recordAgain: true, templateStored: true, activeDelegationCount: 1 });

      // Another request asks for the voice again, and cannot be approved without it.
      const next = await createInvite();
      expect(await json(await get(`/api/biometrics/consent-links/${next.linkId}`, guest.cookie), 200))
        .toMatchObject({ hasActiveRelease: true, hasEnrolledVoiceprint: false });
      expect(await json(await approve(next.linkId, guest.cookie), 409)).toEqual({ error: 'enrollment_required' });

      const permissions = await grants();
      duringWrite = async () => {
        expect(erased.filter((entry) => entry.userId === guest.userId)).toHaveLength(1);
      };
      await json(await enroll(next.linkId, guest.cookie), 200);
      expect((await settings()).status).toMatchObject({ voiceprint: 'active', recordAgain: false, activeDelegationCount: 1 });

      // The permission given before works again until its own end: not revoked, renewed or widened.
      expect(await grants()).toEqual(permissions);
      expect(await json(await match(requester.bearer, probe), 200)).toEqual({ match: true });
      // Nobody else gained one.
      expect(await json(await match(next.requester.bearer, probe), 404)).toEqual({ error: 'delegation_not_found' });
    });
  });

  describe('decline', () => {
    test('anyone holding the link may decline, signed in or not; nothing is recorded in the ledger', async () => {
      flag(true);
      const { linkId } = await createInvite();
      const declined = await json(await post(`/api/biometrics/consent-links/${linkId}/decline`, {}), 200);
      expect(declined.declined).toBe(true);
      const redirect = new URL(declined.redirectUrl);
      expect(redirect.searchParams.get('error')).toBe('access_denied');
      expect(redirect.searchParams.get('state')).toBe('requester-state-1');
      expect(redirect.hash).toBe('');
      expect((await json(await get(`/api/biometrics/consent-links/${linkId}`), 200)).invite.status).toBe('declined');
      // Declining twice is harmless.
      expect((await post(`/api/biometrics/consent-links/${linkId}/decline`, {})).status).toBe(200);

      const guest = await signedIn();
      await release(guest.cookie);
      expect((await approve(linkId, guest.cookie)).status).toBe(409);
      expect((await prisma.biometricConsentRecord.findMany({ where: { userId: guest.userId } })).map((row) => row.eventType))
        .toEqual(['release_granted']);
    });
  });
}
