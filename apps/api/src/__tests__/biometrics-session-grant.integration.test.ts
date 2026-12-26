// Biometric grants made at sign-in, and their use by the site's session key, through the API on PGlite (the tracked
// migrations, real sessions): the grant from OpenKey's sign-in popup, then enroll, status, match and revoke with
// TinyCloud invocations made by the TinyCloud wasm `invoke`, and the refusals (bad signature, another key, replay,
// another body or path, scope, a revoked delegation, locked accounts, per-app limits). The space writer, template
// store and signing key are test doubles. Runs in a child process, as the other full-API tests do.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { createHash, generateKeyPairSync, randomUUID, sign as signBytes, type KeyObject } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Hono } from 'hono';
import { serializeSignedCookie } from 'better-call';
import { encodeBase58 } from 'ethers';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { verifyMessage } from 'viem';
import { invoke, parseRecapFromSiwe, siweToDelegationHeaders } from '@tinycloud/node-sdk-wasm';
import type { PrismaClient } from '@openkey/db';
import type { BiometricsSpaceWriter } from '../services/biometrics-consent-link';
import { mockModules } from './mock-module';

const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_BIOMETRICS_SESSION_TEST_CHILD !== '1') {
  test('biometric grants at sign-in across the API', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_BIOMETRICS_SESSION_TEST_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'biometrics-session-grant-isolated-test-secret',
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
  const site = 'https://site.example';
  let directory: string;
  let prisma: PrismaClient;
  let indexApp: { fetch: (request: Request) => Response | Promise<Response> };
  let app: Hono;
  let secret: string;
  let cookieName: string;
  let counter = 0;
  let current: { policyVersion: string; copySha256: string };

  const keys = new Map<string, { address: `0x${string}`; privateKey: `0x${string}` }>();
  const writes: Array<{ userId: string; ownerDid: string; space: string; path: string; embeddingAtWrite: string; modelId: string; dim: number; storageHost: string | null }> = [];
  /** The template each owner has in their space, and the node it was written to (what the template store reads back). */
  const stored = new Map<string, { embedding_fp32_b64: string; dim: number; model_id: string; storageHost: string | null }>();
  /** The nodes templates were read from, spaces made on and registered with (ledger hosts: null is TinyCloud's node). */
  const reads: Array<string | null> = [];
  const ensured: Array<string | null> = [];
  const registered: Array<string | null> = [];
  const erased: Array<string> = [];
  /** Runs once, after an enroll request's own checks and before its recording is reserved. */
  let beforeReservation: (() => Promise<void>) | null = null;
  const TINYCLOUD_NODE = 'https://node.tinycloud.test';
  const OWN_NODE = 'https://node.example.org';

  const termsReleaseFile: Record<string, unknown> = {
    version: null, requiredVersion: null, textSha256: null, whatChanged: null, privacyChanged: false,
  };
  await mockModules({ '../terms-release.json': () => ({ default: termsReleaseFile }) });

  const ownerKey = async (userId: string) => {
    const held = keys.get(userId);
    return held ? { id: `key-${userId}`, userId, address: held.address.toLowerCase(), sealedBlob: 'sealed', sealingContext: null } : null;
  };

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-biometrics-session-'));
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
    current = (await import('../services/biometrics-consent-copy')).currentBiometricConsentCopy();
    const { createBiometricsSessionGrantRouter, createBiometricsInvokeRouter } = await import('../routes/biometrics-session');

    app = new Hono();
    const storageHost = async () => 'node.tinycloud.test';
    const { storageOptionsFor } = await import('../services/biometrics-storage-host');
    const spaceWriter: BiometricsSpaceWriter = {
      async provisionAndStoreTemplate(input) {
        writes.push({
          userId: input.userId, ownerDid: input.ownerDid, space: input.space, path: input.path,
          embeddingAtWrite: input.template.embedding_fp32_b64, modelId: input.template.model_id, dim: input.template.dim,
          storageHost: input.storageHost,
        });
        stored.set(input.userId, {
          embedding_fp32_b64: input.template.embedding_fp32_b64, dim: input.template.dim, model_id: input.template.model_id,
          storageHost: input.storageHost,
        });
      },
      async requireStorage() { await beforeReservation?.(); beforeReservation = null; },
      async storageOptions({ ownNode }) { return storageOptionsFor(ownNode, TINYCLOUD_NODE); },
      async ensureSpace({ storageHost: host }) { ensured.push(host); },
      async registerSpace({ storageHost: host }) { registered.push(host); },
    };
    app.route('/api/biometrics/session-grants', createBiometricsSessionGrantRouter(prisma, {
      ownerKey,
      storageHost,
      spaceWriter,
      siweDomain: 'openkey.test',
      signer: {
        async sign({ key, siwe }) {
          const held = [...keys.values()].find((k) => k.address.toLowerCase() === key.address.toLowerCase())!;
          return await privateKeyToAccount(held.privateKey).signMessage({ message: siwe });
        },
      },
    }));
    app.route('/api/biometrics/invoke', createBiometricsInvokeRouter(prisma, {
      ownerKey,
      storageHost,
      spaceWriter,
      eraseTemplate: async ({ userId }) => { erased.push(userId); return 'absent' as const; },
      match: {
        threshold: () => 0.8,
        templateStore: () => ({
          async readTemplate(key, host) {
            reads.push(host);
            const held = stored.get(key.userId ?? '');
            if (!held || held.storageHost !== host) return null;
            const { storageHost: _host, ...template } = held;
            void _host;
            return { ...template, calibration_version: 'cosine-clip-v1', consent_record_id: 'r', created_at: '', last_used_at: null, expires_at: '' } as never;
          },
          async deleteTemplate() { return 'absent' as const; },
        }),
      },
    }));
    app.route('/api/biometrics', (await import('../routes/biometrics-consent')).createBiometricsConsentRouter(prisma));

    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const flag = (enabled: boolean) => { process.env.BIOMETRICS_ENABLED = enabled ? 'true' : 'false'; };
  const call = (target: { fetch: (request: Request) => Response | Promise<Response> }, path: string, init: RequestInit = {}) =>
    target.fetch(new Request(`${api}${path}`, init));
  const json = async (response: Response, status: number) => {
    expect(response.status, await response.clone().text()).toBe(status);
    return await response.json() as Record<string, any>;
  };

  async function signedIn() {
    const n = ++counter;
    const userId = `biometrics-session-user-${n}-${randomUUID()}`;
    const token = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.session.create({ data: { id: `biometrics-session-${n}-${randomUUID()}`, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
    const privateKey = generatePrivateKey();
    keys.set(userId, { privateKey, address: privateKeyToAccount(privateKey).address });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    return { userId, cookie };
  }

  /** A site's TinyCloud session key: an Ed25519 `did:key` and its JWK, as the SDK holds it. */
  function sessionKey() {
    const { privateKey } = generateKeyPairSync('ed25519');
    const jwk = privateKey.export({ format: 'jwk' }) as { kty: string; crv: string; x: string; d: string };
    const did = `did:key:z${encodeBase58(Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from(jwk.x, 'base64url')]))}`;
    return { did, jwk, privateKey, verificationMethod: `${did}#${did.slice('did:key:'.length)}` };
  }
  type SessionKey = ReturnType<typeof sessionKey>;

  /** The sign-in the owner signs for the site: the TinyCloud SIWE to the session key. */
  async function signIn(userId: string, key: SessionKey, options: { domain?: string; issuedAt?: Date } = {}) {
    const address = keys.get(userId)!.address;
    const siwe = [
      `${options.domain ?? 'site.example'} wants you to sign in with your Ethereum account:`,
      address,
      '',
      'Sign in to Site Example.',
      '',
      `URI: ${key.verificationMethod}`,
      'Version: 1',
      'Chain ID: 1',
      `Nonce: ${randomUUID().replace(/-/g, '')}`,
      `Issued At: ${(options.issuedAt ?? new Date()).toISOString()}`,
      `Expiration Time: ${new Date(Date.now() + 3_600_000).toISOString()}`,
    ].join('\n');
    const signature = await privateKeyToAccount(keys.get(userId)!.privateKey).signMessage({ message: siwe });
    return { siwe, signature };
  }

  const request = (extra: Record<string, unknown> = {}) => ({
    modality: 'voiceprint', actions: ['enroll', 'match'], purpose: 'Recognise you when you join a call.',
    retention: 'Until you revoke access or delete your voiceprint.', exported: false, audioStored: false,
    durationSeconds: 86_400, ...extra,
  });
  const consent = () => ({ accepted: true, ageVerified18Plus: true, policyVersion: current.policyVersion, copySha256: current.copySha256 });

  const postGrant = (cookie: string, body: unknown, origin = web) => call(app, '/api/biometrics/session-grants', {
    method: 'POST', headers: { cookie, origin, 'content-type': 'application/json' }, body: JSON.stringify(body),
  });

  async function grant(user: { userId: string; cookie: string }, key = sessionKey(), extra: Record<string, unknown> = {}) {
    const signed = await signIn(user.userId, key);
    const result = await json(await postGrant(user.cookie, {
      ...signed, requestOrigin: site, biometrics: request(), consent: consent(), ...extra,
    }), 201);
    return { key, result };
  }

  /** The invocation the js-sdk client makes: wasm `invoke` with the method, path and body digest as facts. */
  function invocation(key: SessionKey, result: Record<string, any>, op: string, body: string, options: { ability?: string; path?: string; audience?: string | null } = {}) {
    const delegation = JSON.parse(Buffer.from(result.delegation, 'base64url').toString('utf8'));
    const headers = siweToDelegationHeaders(delegation);
    const delegationHeader = headers instanceof Map ? Object.fromEntries(headers) : headers;
    const session = {
      jwk: { kty: key.jwk.kty, crv: key.jwk.crv, x: key.jwk.x, d: key.jwk.d }, verificationMethod: key.verificationMethod,
      delegationHeader, spaceId: result.spaceId, delegationCid: result.delegationCid,
    };
    const audience = options.audience === undefined ? api : options.audience;
    const facts = [{
      method: 'POST', path: options.path ?? `/api/biometrics/invoke/${op}`, bodySha256: createHash('sha256').update(body).digest('hex'),
      ...(audience === null ? {} : { audience }),
    }];
    const ability = options.ability ?? `tinycloud.biometrics.voiceprint/${op === 'match' || op === 'enroll' ? op : 'match'}`;
    const out = invoke(session, 'biometrics.voiceprint', 'biometrics/voiceprint/v1', ability, facts);
    const record = out instanceof Map ? Object.fromEntries(out) : out;
    return record.Authorization as string;
  }

  const send = (op: string, authorization: string | null, body: string, target = app) => call(target, `/api/biometrics/invoke/${op}`, {
    method: 'POST', headers: { 'content-type': 'application/json', origin: site, ...(authorization ? { authorization } : {}) }, body,
  });
  const invokeOp = (key: SessionKey, result: Record<string, any>, op: string, body: unknown) => {
    const text = JSON.stringify(body);
    return send(op, invocation(key, result, op, text), text);
  };

  /** A JWT signed by `signer` with this payload, in the invocation format. */
  function jwt(signer: KeyObject, jwk: Record<string, string>, payload: Record<string, unknown>): string {
    const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', jwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, typ: 'JWT', ucv: '0.10.0' })).toString('base64url');
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = signBytes(null, Buffer.from(`${header}.${body}`), signer).toString('base64url');
    return `${header}.${body}.${signature}`;
  }
  const decode = (token: string) => JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString('utf8')) as Record<string, any>;

  /** A 192-d TitaNet-large template as the browser computes it. */
  const values = (seed: number) => new Float32Array(192).map((_, i) => Math.sin(i * seed + 1));
  const template = (seed = 1) => ({
    schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: Buffer.from(values(seed).buffer).toString('base64'), dim: 192,
    model_id: 'nemo-titanet-large', model_version: '1.0.0', channel_type: 'close_talk', enrolled_speech_secs: 14,
  });
  const probe = (seed: number) => ({ embedding_fp32_b64: Buffer.from(values(seed).buffer).toString('base64'), dim: 192, model_id: 'nemo-titanet-large' });

  describe('the feature flag and mounting', () => {
    test('off: the grant and every invocation route answer 404 biometrics_disabled, through the mounted API too', async () => {
      flag(false);
      for (const target of [app, indexApp]) {
        for (const path of ['/api/biometrics/session-grants', '/api/biometrics/invoke/match', '/api/biometrics/invoke/enroll', '/api/biometrics/invoke/status', '/api/biometrics/invoke/revoke']) {
          const response = await call(target, path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
          expect({ path, status: response.status }).toEqual({ path, status: 404 });
          expect(await response.json()).toEqual({ error: 'biometrics_disabled' });
        }
      }
    });

    test('on: mounted ahead of the ledger session gate; invocations answer any origin without credentials', async () => {
      flag(true);
      const response = await call(indexApp, '/api/biometrics/invoke/status', {
        method: 'POST', headers: { 'content-type': 'application/json', origin: site }, body: '{}',
      });
      expect(await json(response, 401)).toEqual({ error: 'invocation_required' });
      expect(response.headers.get('access-control-allow-origin')).toBe('*');
      expect(response.headers.get('access-control-allow-credentials')).toBeNull();
      const preflight = await call(indexApp, '/api/biometrics/invoke/match', {
        method: 'OPTIONS', headers: { origin: site, 'access-control-request-method': 'POST', 'access-control-request-headers': 'authorization,content-type' },
      });
      expect(preflight.headers.get('access-control-allow-origin')).toBe('*');
      // The grant itself is OpenKey's own: a session on the account origin only.
      expect((await call(indexApp, '/api/biometrics/session-grants', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status).toBe(401);
    });
  });

  describe('sign-in, enroll, match, status and revoke', () => {
    test('the whole flow with the TinyCloud wasm invocation', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      const address = keys.get(owner.userId)!.address;
      expect(result).toMatchObject({
        status: 'granted', ownerDid: `did:pkh:eip155:1:${address}`, spaceId: `tinycloud:pkh:eip155:1:${address}:biometrics`,
        actions: ['match', 'enroll'], invokeUrl: 'https://api.openkey.test/api/biometrics/invoke',
        storageHost: 'node.tinycloud.test',
      });
      expect(result.delegationCid).toMatch(/^bafkrei[a-z2-7]{52}$/);
      const expiresIn = Date.parse(result.expiresAt) - Date.now();
      expect(expiresIn).toBeGreaterThan(86_300_000);
      expect(expiresIn).toBeLessThanOrEqual(86_400_000);

      // The delegation: signed by the owner's key, to the session key, voiceprint match and enroll only.
      const { siwe, signature } = JSON.parse(Buffer.from(result.delegation, 'base64url').toString('utf8'));
      expect(await verifyMessage({ address, message: siwe, signature })).toBe(true);
      expect(siwe).toContain(`URI: ${key.did}\n`);
      expect(parseRecapFromSiwe(siwe)).toEqual([{
        service: 'biometrics.voiceprint', space: `tinycloud:pkh:eip155:1:${address}:biometrics`, path: 'biometrics/voiceprint/v1',
        actions: ['tinycloud.biometrics.voiceprint/enroll', 'tinycloud.biometrics.voiceprint/match'],
      }]);

      // The ledger: the release and the grant, naming the site's verified origin and the actions.
      const ledger = await prisma.biometricConsentRecord.findMany({ where: { userId: owner.userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
      expect(ledger.map((row) => row.eventType)).toEqual(['release_granted', 'delegation_granted']);
      expect(ledger[1]).toMatchObject({
        purpose: 'voiceprint_app_enroll', requesterDid: key.did, requesterName: 'site.example', requesterOrigin: site,
        grantedActions: ['match', 'enroll'], delegationCid: result.delegationCid, processingSurface: 'on_device',
        // What the person agreed to, as the site stated it.
        requesterTerms: {
          purpose: 'Recognise you when you join a call.', retention: 'Until you revoke access or delete your voiceprint.',
          exported: false, audioStored: false, durationSeconds: 86_400,
        },
      });

      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toEqual({ enrolled: false, live: true, storageHost: 'node.tinycloud.test' });
      // Match before enrolling: nothing to match against.
      expect(await json(await invokeOp(key, result, 'match', probe(1)), 409)).toEqual({ error: 'template_not_enrolled' });

      const enrollment = template(1);
      expect(await json(await invokeOp(key, result, 'enroll', { template: enrollment }), 200)).toEqual({ enrolled: true });
      expect(writes.at(-1)).toMatchObject({
        userId: owner.userId, ownerDid: `did:pkh:eip155:1:${address}`, space: 'biometrics', path: 'biometrics/voiceprint/v1/template.json',
        modelId: 'nemo-titanet-large', dim: 192, embeddingAtWrite: enrollment.embedding_fp32_b64, storageHost: null,
      });
      const afterEnroll = await prisma.biometricConsentRecord.findMany({ where: { userId: owner.userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
      expect(afterEnroll.at(-1)).toMatchObject({ eventType: 'template_stored', delegationCid: result.delegationCid });
      expect(JSON.stringify(afterEnroll)).not.toContain(enrollment.embedding_fp32_b64);
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toEqual({ enrolled: true, live: true, storageHost: 'node.tinycloud.test' });
      // A site adds a first voiceprint only: replacing it is the owner's own action.
      const writesBefore = writes.length;
      expect(await json(await invokeOp(key, result, 'enroll', { template: template(2) }), 409)).toEqual({ error: 'template_exists' });
      expect(writes).toHaveLength(writesBefore);
      expect((await prisma.biometricConsentRecord.findMany({ where: { userId: owner.userId, eventType: 'template_stored' } })).map((row) => row.storageOutcome).sort())
        .toEqual(['own_key', 'write_started']);

      expect(await json(await invokeOp(key, result, 'match', probe(1)), 200)).toEqual({ match: true });
      expect(await json(await invokeOp(key, result, 'match', probe(7)), 200)).toEqual({ match: false });

      // The same invocation twice: the second is a replay.
      const text = JSON.stringify(probe(1));
      const once = invocation(key, result, 'match', text);
      expect((await send('match', once, text)).status).toBe(200);
      expect(await json(await send('match', once, text), 401)).toEqual({ error: 'invocation_replayed' });

      expect(await json(await invokeOp(key, result, 'revoke', {}), 200)).toEqual({ revoked: true });
      expect(await json(await invokeOp(key, result, 'match', probe(1)), 403)).toEqual({ error: 'delegation_inactive' });
      expect(await json(await invokeOp(key, result, 'enroll', { template: template(2) }), 403)).toEqual({ error: 'delegation_inactive' });
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toEqual({ enrolled: false, live: false, storageHost: null });
      const revoked = await prisma.biometricConsentRecord.findMany({ where: { userId: owner.userId, eventType: 'delegation_revoked' } });
      expect(revoked).toHaveLength(1);
      expect(revoked[0]).toMatchObject({ delegationCid: result.delegationCid, signatureMethod: 'requester_session_key' });
    });

    test('a voiceprint enrolled before it had its own key counts as none: the site can record it again', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      const release = await prisma.biometricConsentRecord.findFirstOrThrow({ where: { userId: owner.userId, eventType: 'release_granted' } });
      const { appendBiometricEvent } = await import('../services/biometrics-consent');
      await appendBiometricEvent(prisma, release, {
        eventType: 'template_stored', signatureMethod: 'openkey_session', context: { surface: 'web', requestOrigin: null },
      });
      const readsBefore = reads.length;
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toMatchObject({ enrolled: false, live: true });
      expect(await json(await invokeOp(key, result, 'match', probe(1)), 409)).toEqual({ error: 'template_not_enrolled' });
      expect(reads).toHaveLength(readsBefore);
      // A site that only matches is told to have the voice recorded first.
      expect(await json(await postGrant(owner.cookie, {
        ...(await signIn(owner.userId, sessionKey())), requestOrigin: site, biometrics: request({ actions: ['match'] }), consent: consent(),
      }), 409)).toEqual({ error: 'enrollment_required' });

      expect(await json(await invokeOp(key, result, 'enroll', { template: template(1) }), 200)).toEqual({ enrolled: true });
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toMatchObject({ enrolled: true, live: true });
      expect(await json(await invokeOp(key, result, 'match', probe(1)), 200)).toEqual({ match: true });
    });

    for (const sealing of ['own_key', null] as const) {
      for (const ending of ['withdrawal', 'revoked permission'] as const) {
        for (const when of (sealing === null ? ['before request', 'before reservation'] : ['before request']) as Array<'before request' | 'before reservation'>) {
          test(`${ending} ${when}: a stored template (${sealing ?? 'earlier'}) is not deleted or written by a refused enroll`, async () => {
            flag(true);
            const owner = await signedIn();
            const { key, result } = await grant(owner);
            const { appendBiometricEvent } = await import('../services/biometrics-consent');
            const release = await prisma.biometricConsentRecord.findFirstOrThrow({ where: { userId: owner.userId, eventType: 'release_granted' } });
            await appendBiometricEvent(prisma, release, {
              eventType: 'template_stored', signatureMethod: 'openkey_session', storageOutcome: sealing,
              context: { surface: 'web', requestOrigin: null },
            });
            const end = async () => {
              await appendBiometricEvent(prisma, release, {
                eventType: ending === 'withdrawal' ? 'consent_withdrawn' : 'delegation_revoked',
                signatureMethod: 'openkey_session', context: { surface: 'web', requestOrigin: null },
                ...(ending === 'revoked permission' ? { delegationCid: result.delegationCid } : {}),
              });
            };
            // An in-use template is refused as template_exists by the early check; the unused one reaches the reservation.
            if (when === 'before reservation') beforeReservation = end;
            else await end();
            const [written, deleted] = [writes.length, erased.length];
            const response = await invokeOp(key, result, 'enroll', { template: template(7) });
            const error = when === 'before reservation' && ending === 'withdrawal' ? 'biometric_release_required' : 'delegation_inactive';
            expect(await json(response, 403)).toEqual({ error });
            expect(writes).toHaveLength(written);
            expect(erased).toHaveLength(deleted);
          });
        }
      }
    }

    test('an account locked while an enroll request is running: refused as for a locked account, and nothing is written', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      const ledger = () => prisma.biometricConsentRecord.count({ where: { userId: owner.userId } });
      const [rowsBefore, writesBefore] = [await ledger(), writes.length];
      let reached = false;
      beforeReservation = async () => {
        reached = true;
        await prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: new Date() } });
      };
      expect(await json(await invokeOp(key, result, 'enroll', { template: template(1) }), 403)).toEqual({ error: 'access_denied' });
      // The request's first check had passed: this is the reservation's answer.
      expect(reached).toBe(true);
      expect(await ledger()).toBe(rowsBefore);
      expect(writes).toHaveLength(writesBefore);
    });

    test('a match-only grant needs a voiceprint already enrolled, and cannot enroll', async () => {
      flag(true);
      const owner = await signedIn();
      const key = sessionKey();
      const signed = await signIn(owner.userId, key);
      expect(await json(await postGrant(owner.cookie, {
        ...signed, requestOrigin: site, biometrics: request({ actions: ['match'] }), consent: consent(),
      }), 409)).toEqual({ error: 'enrollment_required' });

      // Enrolled through an enroll grant, then a second site gets match only.
      const first = await grant(owner);
      await json(await invokeOp(first.key, first.result, 'enroll', { template: template(3) }), 200);
      const matchKey = sessionKey();
      const matchOnly = await json(await postGrant(owner.cookie, {
        ...(await signIn(owner.userId, matchKey)), requestOrigin: site, biometrics: request({ actions: ['match'] }), consent: consent(),
      }), 201);
      expect(matchOnly.actions).toEqual(['match']);
      expect(await json(await invokeOp(matchKey, matchOnly, 'match', probe(3)), 200)).toEqual({ match: true });
      expect(await json(await invokeOp(matchKey, matchOnly, 'enroll', { template: template(4) }), 403)).toEqual({ error: 'invocation_scope_invalid' });
    });
  });

  describe('invocations that are refused', () => {
    test('bad signature, another key, another body or path, wrong scope, expired, and no invocation', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      const text = JSON.stringify({});
      const good = invocation(key, result, 'status', text);

      // A tampered signature.
      const [h, p, s] = good.split('.');
      const flipped = Buffer.from(s!, 'base64url');
      flipped[0] = flipped[0]! ^ 1;
      expect(await json(await send('status', `${h}.${p}.${flipped.toString('base64url')}`, text), 401)).toEqual({ error: 'invocation_signature_invalid' });
      // A payload changed after signing.
      const changed = Buffer.from(JSON.stringify({ ...decode(good), exp: decode(good).exp + 10 })).toString('base64url');
      expect(await json(await send('status', `${h}.${changed}.${s}`, text), 401)).toEqual({ error: 'invocation_signature_invalid' });

      // Another session key claiming the same delegation: signed by itself, so not the delegate.
      const other = sessionKey();
      expect(await json(await send('status', invocation(other, result, 'status', text), text), 404)).toEqual({ error: 'delegation_not_found' });
      // Another key signing with the delegate's DID as issuer.
      const forged = jwt(other.privateKey, other.jwk, { ...decode(good), nnc: `urn:uuid:${randomUUID()}` });
      expect(await json(await send('status', forged, text), 401)).toEqual({ error: 'invocation_signature_invalid' });

      // Bound to the body and the path.
      expect(await json(await send('status', invocation(key, result, 'status', text), '{ }'), 401)).toEqual({ error: 'invocation_not_bound' });
      expect(await json(await send('revoke', invocation(key, result, 'status', text), text), 401)).toEqual({ error: 'invocation_not_bound' });
      expect(await json(await send('status', invocation(key, result, 'status', text, { path: '/api/biometrics/invoke/revoke' }), text), 401))
        .toEqual({ error: 'invocation_not_bound' });

      // Scope: an ability the delegation does not grant, or a match ability on the enroll route.
      expect(await json(await send('status', invocation(key, result, 'status', text, { ability: 'tinycloud.kv/get' }), text), 403))
        .toEqual({ error: 'invocation_scope_invalid' });
      const enrollBody = JSON.stringify({ template: template(1) });
      expect(await json(await send('enroll', invocation(key, result, 'enroll', enrollBody, { ability: 'tinycloud.biometrics.voiceprint/match' }), enrollBody), 403))
        .toEqual({ error: 'invocation_scope_invalid' });
      // Another owner's resource.
      const stranger = await signedIn();
      const strangerAddress = keys.get(stranger.userId)!.address;
      expect(await json(await send('status', invocation(key, { ...result, spaceId: `tinycloud:pkh:eip155:1:${strangerAddress}:biometrics` }, 'status', text), text), 403))
        .toEqual({ error: 'invocation_scope_invalid' });

      // Lifetime: expired, or valid for too long.
      const nowS = Date.now() / 1000;
      const expired = jwt(key.privateKey, key.jwk, { ...decode(good), exp: nowS - 1, nnc: `urn:uuid:${randomUUID()}` });
      expect(await json(await send('status', expired, text), 401)).toEqual({ error: 'invocation_expired' });
      const tooLong = jwt(key.privateKey, key.jwk, { ...decode(good), exp: nowS + 3_600, nnc: `urn:uuid:${randomUUID()}` });
      expect(await json(await send('status', tooLong, text), 401)).toEqual({ error: 'invocation_expired' });

      // Audience: the facts name OpenKey's API origin; `aud` is the TinyCloud form (the issuer itself) or that origin.
      expect(await json(await send('status', invocation(key, result, 'status', text, { audience: null }), text), 401)).toEqual({ error: 'invocation_not_bound' });
      expect(await json(await send('status', invocation(key, result, 'status', text, { audience: 'https://node.tinycloud.test' }), text), 401))
        .toEqual({ error: 'invocation_not_bound' });
      const foreignAud = jwt(key.privateKey, key.jwk, { ...decode(good), aud: 'did:web:node.tinycloud.test', nnc: `urn:uuid:${randomUUID()}` });
      expect(await json(await send('status', foreignAud, text), 401)).toEqual({ error: 'invocation_invalid' });
      // Issued in the future, or long before it expires.
      const future = jwt(key.privateKey, key.jwk, { ...decode(good), iat: nowS + 600, nnc: `urn:uuid:${randomUUID()}` });
      expect(await json(await send('status', future, text), 401)).toEqual({ error: 'invocation_invalid' });
      const early = jwt(key.privateKey, key.jwk, { ...decode(good), iat: nowS - 3_600, nnc: `urn:uuid:${randomUUID()}` });
      expect(await json(await send('status', early, text), 401)).toEqual({ error: 'invocation_invalid' });
      const issued = jwt(key.privateKey, key.jwk, { ...decode(good), iat: Math.floor(nowS), aud: api, nnc: `urn:uuid:${randomUUID()}` });
      expect((await send('status', issued, text)).status).toBe(200);

      expect(await json(await send('status', null, text), 401)).toEqual({ error: 'invocation_required' });
      expect(await json(await send('status', 'not-a-token', text), 401)).toEqual({ error: 'invocation_invalid' });

      // None of the refusals used up the good invocation's nonce.
      expect(await json(await send('status', good, text), 200)).toEqual({ enrolled: false, live: true, storageHost: 'node.tinycloud.test' });
    });

    test('a locked or held owner, and a user-exclusive one, cannot be used', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      await json(await invokeOp(key, result, 'enroll', { template: template(5) }), 200);
      await prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: new Date() } });
      expect(await json(await invokeOp(key, result, 'match', probe(5)), 403)).toEqual({ error: 'access_denied' });
      await prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: null, reviewerHoldAt: new Date() } });
      expect(await json(await invokeOp(key, result, 'match', probe(5)), 403)).toEqual({ error: 'access_denied' });
      await prisma.user.update({ where: { id: owner.userId }, data: { reviewerHoldAt: null } });
      expect(await json(await invokeOp(key, result, 'match', probe(5)), 200)).toEqual({ match: true });
    });

    test('a withdrawal of the release ends every grant', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      await json(await invokeOp(key, result, 'enroll', { template: template(6) }), 200);
      await json(await call(app, '/api/biometrics/withdraw', {
        method: 'POST', headers: { cookie: owner.cookie, origin: web, 'content-type': 'application/json' }, body: '{}',
      }), 200);
      expect(await json(await invokeOp(key, result, 'match', probe(6)), 403)).toEqual({ error: 'delegation_inactive' });
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toEqual({ enrolled: false, live: false, storageHost: null });
    });

    describe('a deleted or purged voiceprint ends the site\'s enroll grant, even under a new release', () => {
      const context = { surface: 'web', requestOrigin: web };
      const purgeDeps = {
        revokeActiveDelegations: async () => {},
        purgeNodeTemplate: async () => ({ deletedPaths: ['biometrics/voiceprint/v1/active.json'], remainingTombstones: 0, outcome: 'deleted' as const }),
      };
      const endings: Record<string, (userId: string, cookie: string) => Promise<void>> = {
        'Delete my voiceprint': async (userId) => {
          const { deleteVoiceprint, ledgerBiometricNodeRevoker } = await import('../services/biometrics-management');
          const deleted = await deleteVoiceprint(prisma, userId, context, {
            revoker: ledgerBiometricNodeRevoker, purger: { async purgeTemplates() { return 'deleted' as const; } },
          });
          expect(deleted).toMatchObject({ ok: true, purgeFailed: false });
        },
        'a withdrawal': async (_userId, cookie) => {
          const { setBiometricTemplatePurger } = await import('../services/biometrics-management');
          const previous = setBiometricTemplatePurger({ async purgeTemplates() { return 'deleted' as const; } });
          try {
            expect(await json(await call(app, '/api/biometrics/withdraw', {
              method: 'POST', headers: { cookie, origin: web, 'content-type': 'application/json' }, body: '{}',
            }), 200)).toMatchObject({ purged: true });
          } finally {
            setBiometricTemplatePurger(previous);
          }
        },
        'a retention purge': async (userId) => {
          const { purgeBiometricsNow } = await import('../services/biometric-retention-sweeper');
          expect(await purgeBiometricsNow(prisma, userId, purgeDeps)).toMatchObject({ status: 'purged' });
        },
        'the account deletion purge': async (userId) => {
          const { purgeBiometricsForAccountDeletion } = await import('../services/biometric-retention-sweeper');
          expect(await purgeBiometricsForAccountDeletion(prisma, userId, purgeDeps)).toMatchObject({ status: 'purged' });
        },
      };
      for (const [ending, end] of Object.entries(endings)) {
        test(ending, async () => {
          flag(true);
          const owner = await signedIn();
          const first = await grant(owner);
          await json(await invokeOp(first.key, first.result, 'enroll', { template: template(8) }), 200);
          await end(owner.userId, owner.cookie);
          expect(await json(await invokeOp(first.key, first.result, 'status', {}), 200)).toMatchObject({ enrolled: false, live: false });

          // The owner agrees again for another site: the earlier grant stays ended, so its site cannot enroll a
          // voiceprint into the space the owner emptied.
          const second = await grant(owner);
          const writesBefore = writes.length;
          expect(await json(await invokeOp(first.key, first.result, 'enroll', { template: template(9) }), 403)).toEqual({ error: 'delegation_inactive' });
          expect(writes).toHaveLength(writesBefore);
          // Only the grant made under the new release can enroll.
          expect(await json(await invokeOp(second.key, second.result, 'enroll', { template: template(9) }), 200)).toEqual({ enrolled: true });
        });
      }
    });
  });

  describe('the storage host', () => {
    /** The owner's approved account setup on their own node, as OpenKey's own-node flow records it. */
    const ownNodeSetup = async (userId: string) => {
      const keyId = `key-${userId}`;
      await prisma.ethereumKey.create({
        data: { id: keyId, userId, address: keys.get(userId)!.address.toLowerCase(), publicKey: 'p', isCanonicalTinyCloud: true },
      });
      const now = new Date();
      await prisma.accountSetupRequest.create({
        data: {
          id: randomUUID(), userId, keyId, chainId: 1, placement: 'custom', nodeUrl: OWN_NODE, nodeDid: 'did:web:node.example.org',
          payload: '{}', payloadDigest: 'd', expiresAt: new Date(now.getTime() + 60_000), consumedAt: now, createdAt: now,
        },
      });
    };
    const storage = async (cookie: string) => await json(await call(app, '/api/biometrics/session-grants/storage', {
      headers: { cookie, origin: web },
    }), 200);

    test('the owner\'s own node, chosen on the grant screen: the app enrolls there and matches from there', async () => {
      flag(true);
      const owner = await signedIn();
      await ownNodeSetup(owner.userId);
      expect((await call(app, '/api/biometrics/session-grants/storage', { headers: { origin: web } })).status).toBe(401);
      expect(await storage(owner.cookie)).toEqual({
        defaultHost: TINYCLOUD_NODE,
        hosts: [
          { host: TINYCLOUD_NODE, hostname: 'node.tinycloud.test', tinycloud: true },
          { host: OWN_NODE, hostname: 'node.example.org', tinycloud: false },
        ],
        choose: true,
        fixed: false,
      });

      // A node that is not one of the owner's options is refused before anything is recorded.
      const signed = await signIn(owner.userId, sessionKey());
      const refused = await postGrant(owner.cookie, {
        ...signed, requestOrigin: site, biometrics: request(), consent: consent(), storageHost: 'https://elsewhere.example',
      });
      expect(await json(refused, 400)).toEqual({ error: 'storage_host_not_offered' });
      expect(await prisma.biometricConsentRecord.count({ where: { userId: owner.userId } })).toBe(0);

      const { key, result } = await grant(owner, sessionKey(), { storageHost: OWN_NODE });
      expect(result.storageHost).toBe('node.example.org');
      expect(ensured.at(-1)).toBe(OWN_NODE);
      expect(registered.at(-1)).toBe(OWN_NODE);
      const granted = await prisma.biometricConsentRecord.findFirst({ where: { userId: owner.userId, eventType: 'delegation_granted' } });
      expect(granted?.storageHost).toBe(OWN_NODE);
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toEqual({ enrolled: false, live: true, storageHost: 'node.example.org' });

      const enrollment = template(3);
      expect(await json(await invokeOp(key, result, 'enroll', { template: enrollment }), 200)).toEqual({ enrolled: true });
      expect(writes.at(-1)).toMatchObject({ userId: owner.userId, storageHost: OWN_NODE, embeddingAtWrite: enrollment.embedding_fp32_b64 });
      expect(registered.at(-1)).toBe(OWN_NODE);
      const storedRow = await prisma.biometricConsentRecord.findFirst({ where: { userId: owner.userId, eventType: 'template_stored' } });
      expect(storedRow).toMatchObject({ storageHost: OWN_NODE, delegationCid: result.delegationCid });

      expect(await json(await invokeOp(key, result, 'match', probe(3)), 200)).toEqual({ match: true });
      expect(reads.at(-1)).toBe(OWN_NODE);
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toEqual({ enrolled: true, live: true, storageHost: 'node.example.org' });

      // Once stored, the node is fixed: shown, not offered, and a grant naming another node is refused.
      expect(await storage(owner.cookie)).toEqual({
        defaultHost: TINYCLOUD_NODE,
        hosts: [{ host: OWN_NODE, hostname: 'node.example.org', tinycloud: false }],
        choose: false,
        fixed: true,
      });
      const moved = await postGrant(owner.cookie, {
        ...(await signIn(owner.userId, sessionKey())), requestOrigin: site, biometrics: request(), consent: consent(), storageHost: TINYCLOUD_NODE,
      });
      expect(await json(moved, 409)).toEqual({ error: 'storage_host_fixed' });
      // A later grant that names no node keeps the stored one.
      const later = await grant(owner, sessionKey());
      expect(later.result.storageHost).toBe('node.example.org');
      expect(await json(await invokeOp(later.key, later.result, 'match', probe(3)), 200)).toEqual({ match: true });
      expect(reads.at(-1)).toBe(OWN_NODE);
    });

    test('defaults to the configured biometrics node, and to null when none is configured', async () => {
      const { configuredBiometricsStorageHost } = await import('../services/biometrics-session-grant');
      const input = { userId: 'u', ownerDid: 'did:pkh:eip155:1:0x0000000000000000000000000000000000000001' };
      expect(await configuredBiometricsStorageHost({ TINYCLOUD_BIOMETRICS_NODE_URL: 'https://node.tinycloud.xyz' })(input)).toBe('node.tinycloud.xyz');
      expect(await configuredBiometricsStorageHost({})(input)).toBeNull();
    });
  });

  describe('per-app limits', () => {
    test('enroll attempts are limited per grant each day', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      const broken = { template: { ...template(10), dim: 3 } };
      for (let i = 0; i < 5; i++) expect((await invokeOp(key, result, 'enroll', broken)).status).toBe(400);
      expect(await json(await invokeOp(key, result, 'enroll', { template: template(10) }), 429)).toEqual({ error: 'rate_limited' });
      expect(await json(await invokeOp(key, result, 'status', {}), 200)).toMatchObject({ enrolled: false });
    });

    test('matches are limited per owner for each site, across that site\'s grants', async () => {
      flag(true);
      const owner = await signedIn();
      const first = await grant(owner);
      await json(await invokeOp(first.key, first.result, 'enroll', { template: template(8) }), 200);
      const second = await grant(owner);
      for (let i = 0; i < 5; i++) expect((await invokeOp(first.key, first.result, 'match', probe(8))).status).toBe(200);
      for (let i = 0; i < 5; i++) expect((await invokeOp(second.key, second.result, 'match', probe(8))).status).toBe(200);
      // The site's eleventh match this minute is refused, on either grant.
      expect(await json(await invokeOp(second.key, second.result, 'match', probe(8)), 429)).toEqual({ error: 'rate_limited' });
      expect(await json(await invokeOp(first.key, first.result, 'match', probe(8)), 429)).toEqual({ error: 'rate_limited' });
    });
  });

  describe('the grant', () => {
    test('refuses another site, a stale or foreign sign-in, a second grant to the same key, and a locked owner', async () => {
      flag(true);
      const owner = await signedIn();
      const key = sessionKey();
      const signed = await signIn(owner.userId, key);
      const body = { ...signed, requestOrigin: site, biometrics: request(), consent: consent() };

      expect(await json(await postGrant(owner.cookie, { ...body, requestOrigin: 'https://other.example' }), 403)).toEqual({ error: 'sign_in_origin_mismatch' });
      const stale = await signIn(owner.userId, key, { issuedAt: new Date(Date.now() - 20 * 60_000) });
      expect(await json(await postGrant(owner.cookie, { ...body, ...stale }), 403)).toEqual({ error: 'sign_in_not_fresh' });
      const someoneElse = await signedIn();
      const foreign = await signIn(someoneElse.userId, key);
      expect(await json(await postGrant(owner.cookie, { ...body, ...foreign }), 403)).toEqual({ error: 'sign_in_signature_invalid' });
      const bad = `${signed.signature.slice(0, 10)}${signed.signature.slice(10, 12) === 'aa' ? 'bb' : 'aa'}${signed.signature.slice(12)}`;
      expect((await postGrant(owner.cookie, { ...body, signature: bad })).status).toBe(403);

      for (const [field, change] of [
        ['biometrics.exported', { biometrics: request({ exported: true }) }],
        ['biometrics.audioStored', { biometrics: request({ audioStored: true }) }],
        ['biometrics.actions', { biometrics: request({ actions: ['read'] }) }],
        ['biometrics.durationSeconds', { biometrics: request({ durationSeconds: 366 * 86_400 }) }],
        ['biometrics.extra', { biometrics: request({ extra: 1 }) }],
        ['extra', { extra: 1 }],
      ] as const) {
        expect((await json(await postGrant(owner.cookie, { ...body, ...change }), 400)).field).toBe(field);
      }
      expect((await json(await postGrant(owner.cookie, { ...body, consent: { ...consent(), accepted: false } }), 400)).error).toBe('consent_required');
      // The site's text may not carry control or format characters (bidi overrides and isolates, zero-width marks).
      for (const [field, change] of [
        ['biometrics.purpose', { purpose: 'Recognise you \u202Eevil' }],
        ['biometrics.retention', { retention: 'Until\u2067 revoked' }],
        ['biometrics.legalEntity', { legalEntity: 'Example\u200B Ltd' }],
        ['biometrics.purpose', { purpose: 'Recognise\u2028you' }],
      ] as const) {
        expect((await json(await postGrant(owner.cookie, { ...body, biometrics: request(change) }), 400)).field).toBe(field);
      }
      // The copy on the screen must be the current one.
      expect((await json(await postGrant(owner.cookie, { ...body, consent: { ...consent(), copySha256: 'f'.repeat(64) } }), 409)).error)
        .toBe('policy_version_mismatch');

      // Only OpenKey's own session on the account origin.
      expect((await postGrant('', body)).status).toBe(401);
      expect((await postGrant(owner.cookie, body, site)).status).toBe(403);

      // A locked account, or one held for review, has no session (the grant checks both again under the lock).
      await prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: new Date() } });
      expect((await postGrant(owner.cookie, body)).status).toBe(401);
      await prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: null, reviewerHoldAt: new Date() } });
      expect((await postGrant(owner.cookie, body)).status).toBe(401);
      await prisma.user.update({ where: { id: owner.userId }, data: { reviewerHoldAt: null } });

      await json(await postGrant(owner.cookie, body), 201);
      expect(await json(await postGrant(owner.cookie, body), 409)).toEqual({ error: 'biometric_grant_exists' });
    });
  });

  describe('refused sites', () => {
    test('a site on the deny list gets no grant, and its grants can only be revoked', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      await json(await invokeOp(key, result, 'enroll', { template: template(11) }), 200);
      process.env.BIOMETRICS_DENIED_ORIGINS = `https://elsewhere.example, ${site}/`;
      try {
        const body = { ...(await signIn(owner.userId, sessionKey())), requestOrigin: site, biometrics: request(), consent: consent() };
        expect(await json(await postGrant(owner.cookie, body), 403)).toEqual({ error: 'requester_unavailable' });
        expect(await json(await invokeOp(key, result, 'match', probe(11)), 403)).toEqual({ error: 'requester_unavailable' });
        expect(await json(await invokeOp(key, result, 'status', {}), 403)).toEqual({ error: 'requester_unavailable' });
        expect(await json(await invokeOp(key, result, 'revoke', {}), 200)).toEqual({ revoked: true });
      } finally {
        delete process.env.BIOMETRICS_DENIED_ORIGINS;
      }
    });

    test('a grant under a release made for another app records the copy shown on this screen', async () => {
      flag(true);
      const owner = await signedIn();
      await grant(owner);
      const second = await grant(owner);
      const row = await prisma.biometricConsentRecord.findFirst({ where: { delegationCid: second.result.delegationCid, eventType: 'delegation_granted' } });
      expect(row).toMatchObject({ policyVersion: current.policyVersion, copySha256: current.copySha256, requesterOrigin: site });
    });
  });

  describe('locked requesters', () => {
    test('a grant whose requester account is locked or held is not honoured', async () => {
      flag(true);
      const owner = await signedIn();
      const { key, result } = await grant(owner);
      await json(await invokeOp(key, result, 'enroll', { template: template(9) }), 200);
      const requester = await signedIn();
      // A consent-link grant names the requester account that asked for it (the ledger is append-only: the same
      // grant recorded again, naming the requester, is the one read).
      const { id: _id, createdAt: _createdAt, requesterTerms, familyConsent: _familyConsent, ...row } = (await prisma.biometricConsentRecord.findFirst({ where: { delegationCid: result.delegationCid, eventType: 'delegation_granted' } }))!;
      await prisma.biometricConsentRecord.create({ data: { ...row, requesterTerms: requesterTerms ?? undefined, id: `bcr_${randomUUID()}`, requesterUserId: requester.userId } });
      await prisma.user.update({ where: { id: requester.userId }, data: { reviewerHoldAt: new Date() } });
      expect(await json(await invokeOp(key, result, 'match', probe(9)), 403)).toEqual({ error: 'requester_unavailable' });
      await prisma.user.update({ where: { id: requester.userId }, data: { reviewerHoldAt: null, lockedAt: new Date() } });
      expect(await json(await invokeOp(key, result, 'match', probe(9)), 403)).toEqual({ error: 'requester_unavailable' });
    });
  });
}
