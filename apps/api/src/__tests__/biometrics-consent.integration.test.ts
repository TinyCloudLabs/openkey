// TC-4605: the biometric consent ledger through the whole API (routes, session, the tracked migrations on
// PGlite): the feature flag, strict release validation, the database refusing any rewrite or delete of a
// record, receipts only for their owner, and an audit log that keeps every event across withdrawal and purge.
// Runs in a child process, as the other full-API tests do.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';
import type * as Biometrics from '../services/biometrics-consent';
import { mockModules } from './mock-module';

const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_BIOMETRICS_TEST_CHILD !== '1') {
  test('the biometric consent ledger across the API', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_BIOMETRICS_TEST_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'biometrics-consent-isolated-test-secret',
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
  let app: { fetch: (request: Request) => Response | Promise<Response> };
  let secret: string;
  let cookieName: string;
  let counter = 0;
  let biometrics: typeof Biometrics;
  let current: { policyVersion: string; copySha256: string; text: string };

  // No Terms release by default, so the session gate is the only gate in front of these routes. The API reads
  // the release per call, so the Terms test below switches one on by rewriting this object.
  const termsReleaseFile: Record<string, unknown> = {};
  const termsRelease = (version: string | null) => Object.assign(termsReleaseFile, {
    version, requiredVersion: null, textSha256: version ? 'a'.repeat(64) : null, whatChanged: null, privacyChanged: false,
  });
  termsRelease(null);
  await mockModules({ '../terms-release.json': () => ({ default: termsReleaseFile }) });

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-biometrics-'));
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
    app = (await import('../index')).default;
    biometrics = await import('../services/biometrics-consent');
    current = (await import('../services/biometrics-consent-copy')).currentBiometricConsentCopy();
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;
  }, 120_000);

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const flag = (enabled: boolean) => { process.env.BIOMETRICS_ENABLED = enabled ? 'true' : 'false'; };
  const request = (path: string, init: RequestInit = {}, cookie?: string) => app.fetch(new Request(`${api}${path}`, {
    ...init, headers: { ...(cookie ? { cookie, origin: web } : {}), ...init.headers },
  }));
  const post = (path: string, body: unknown, cookie?: string) => request(path, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  }, cookie);
  const getJson = async (path: string, cookie: string) => {
    const response = await request(path, {}, cookie);
    expect(response.status, await response.clone().text()).toBe(200);
    return await response.json() as Record<string, any>;
  };
  const rows = (userId: string) => prisma.biometricConsentRecord.findMany({
    where: { userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
  });
  const validRelease = (extra: Record<string, unknown> = {}) => ({
    ageVerified18Plus: true,
    policyVersion: current.policyVersion,
    copySha256: current.copySha256,
    signatureMethod: 'openkey_esign_checkbox',
    purpose: 'voiceprint_self',
    processingSurface: 'attested_tee',
    ...extra,
  });

  async function signedIn() {
    const n = ++counter;
    const userId = `biometrics-user-${n}-${randomUUID()}`;
    const token = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.session.create({ data: { id: `biometrics-session-${n}`, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    return { userId, cookie };
  }

  async function release(cookie: string, extra: Record<string, unknown> = {}) {
    const response = await post('/api/biometrics/release', validRelease(extra), cookie);
    expect(response.status, await response.clone().text()).toBe(201);
    return await response.json() as { record: Record<string, any>; receipt: Record<string, any> };
  }

  describe('the published copy', () => {
    test('is recorded against the TC-4604 policy version and URL', async () => {
      const copy = await import('../services/biometrics-consent-copy');
      expect(current.policyVersion).toBe('2026-12-v3');
      // Earlier versions keep their exact text, so their receipts still verify.
      expect(copy.biometricConsentCopy('2026-12-v1')?.copySha256)
        .toBe('de713db0f51097e13da0caed72ef90488193779c2e823060e2f87338a8e1834b');
      expect(copy.biometricConsentCopy('2026-12-v2')?.copySha256)
        .toBe('7a8a6baa0cfdb556e5cf01275840d2987aa6150ec53c42fd4bcf69008b5cc686');
      expect(copy.currentBiometricConsentCopy().policyUrl).toBe('https://tinycloud.xyz/biometrics');
      expect(copy.biometricPolicyUrl(copy.currentBiometricConsentCopy(), {})).toBe('https://tinycloud.xyz/biometrics');
      expect(copy.biometricPolicyUrl(copy.currentBiometricConsentCopy(), { BIOMETRICS_POLICY_URL: 'https://example.test/bio' }))
        .toBe('https://example.test/bio');
      expect(copy.biometricPolicyUrl(copy.currentBiometricConsentCopy(), { BIOMETRICS_POLICY_URL: 'javascript:alert(1)' }))
        .toBe('https://tinycloud.xyz/biometrics');
      expect(biometrics.BIOMETRIC_PROCESSING_SURFACES).toEqual(['attested_tee', 'on_device']);
    });

    test('is plain English, with no internal names, and states every safeguard of the policy', () => {
      for (const internal of [...biometrics.BIOMETRIC_PURPOSES, ...biometrics.BIOMETRIC_PROCESSING_SURFACES]) {
        expect(current.text).not.toContain(internal);
      }
      const text = current.text.replace(/\s+/g, ' ');
      for (const phrase of [
        'a list of numbers made from a short sample of your own speech',
        'makes your voiceprint on your device, in your browser',
        'TinyCloud receives only a voiceprint, never audio',
        ':biometrics space, on the storage node shown on this screen',
        'never sold, leased, traded or otherwise profited from',
        'never used to train shared AI models',
        'without your separate, explicit authorization',
        'manual speaker labels, display names from the meeting platform and calendar attendee hints',
        'no penalty',
        'OpenKey Settings',
        '30 days after the purpose you agreed to ends',
        '12 months without use',
        '24 months',
        'within 45 days of our annual review',
        '18 or older',
        'written release',
      ]) {
        expect(text).toContain(phrase);
      }
      // One way only: the voiceprint is made on the device, never from audio sent to a server.
      for (const gone of ['confidential-compute', 'trusted execution', 'enclave', 'extracted', 'raw enrollment audio', 'on your device, as shown']) {
        expect(text).not.toContain(gone);
      }
    });
  });

  describe('the feature flag', () => {
    test('off by default: status says so and a release answers biometrics_disabled, writing nothing', async () => {
      flag(false);
      const { userId, cookie } = await signedIn();
      expect(await getJson('/api/biometrics/status', cookie)).toEqual({
        enabled: false,
        policyVersion: current.policyVersion,
        copySha256: current.copySha256,
        policyUrl: 'https://tinycloud.xyz/biometrics',
        hasActiveRelease: false,
        activeReleaseAt: null,
        withdrawnAt: null,
        lastEventType: null,
      });
      const refused = await post('/api/biometrics/release', validRelease(), cookie);
      expect(refused.status).toBe(404);
      expect(await refused.json()).toEqual({ error: 'biometrics_disabled' });
      expect(await rows(userId)).toEqual([]);
    });

    test('BIOMETRICS_ENABLED=true turns releases on; only the exact value counts', async () => {
      const { cookie } = await signedIn();
      for (const value of ['1', 'TRUE', 'yes', '']) {
        process.env.BIOMETRICS_ENABLED = value;
        expect((await post('/api/biometrics/release', validRelease(), cookie)).status).toBe(404);
      }
      flag(true);
      expect((await getJson('/api/biometrics/status', cookie)).enabled).toBe(true);
      await release(cookie);
    });

    test('with the flag off, an existing release can still be read and withdrawn', async () => {
      flag(true);
      const { cookie } = await signedIn();
      const { record } = await release(cookie);
      flag(false);
      expect((await request(`/api/biometrics/receipt/${record.id}`, {}, cookie)).status).toBe(200);
      expect((await getJson('/api/biometrics/audit-log', cookie)).records).toHaveLength(1);
      expect((await post('/api/biometrics/withdraw', {}, cookie)).status).toBe(200);
      expect((await getJson('/api/biometrics/status', cookie)).hasActiveRelease).toBe(false);
    });

    test('every route requires a session', async () => {
      flag(true);
      for (const [method, path] of [
        ['GET', '/api/biometrics/status'], ['POST', '/api/biometrics/release'], ['POST', '/api/biometrics/withdraw'],
        ['GET', `/api/biometrics/receipt/${randomUUID()}`], ['GET', '/api/biometrics/audit-log'],
      ] as const) {
        expect((await request(path, { method })).status).toBe(401);
      }
    });
  });

  describe('release validation', () => {
    test('refuses anything but an exact, attested release of the current copy, and writes nothing', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      const cases: Array<[unknown, number, string]> = [
        [validRelease({ ageVerified18Plus: false }), 400, 'age_verification_required'],
        [validRelease({ ageVerified18Plus: 'true' }), 400, 'age_verification_required'],
        [validRelease({ ageVerified18Plus: 1 }), 400, 'age_verification_required'],
        [(({ ageVerified18Plus: _, ...rest }) => rest)(validRelease()), 400, 'age_verification_required'],
        [validRelease({ policyVersion: '2020-01-01' }), 409, 'policy_version_mismatch'],
        [validRelease({ policyVersion: undefined }), 409, 'policy_version_mismatch'],
        [validRelease({ copySha256: 'f'.repeat(64) }), 409, 'policy_version_mismatch'],
        [validRelease({ copySha256: current.copySha256.toUpperCase() }), 409, 'policy_version_mismatch'],
        [validRelease({ signatureMethod: '' }), 400, 'invalid_request'],
        [validRelease({ signatureMethod: 'scribble' }), 400, 'invalid_request'],
        [validRelease({ signatureMethod: 'typed_name' }), 400, 'invalid_request'],
        [validRelease({ signatureMethod: 'passkey' }), 400, 'invalid_request'],
        [validRelease({ signatureMethod: undefined }), 400, 'invalid_request'],
        [validRelease({ purpose: 'voiceprint_marketing' }), 400, 'invalid_request'],
        [validRelease({ processingSurface: 'third_party_cloud' }), 400, 'invalid_request'],
        [validRelease({ processingSurface: undefined }), 400, 'invalid_request'],
        [validRelease({ purpose: 'voiceprint_app_match' }), 400, 'invalid_request'],
        [validRelease({ purpose: 'voiceprint_app_match', requesterDid: 'not-a-did', requesterName: 'App' }), 400, 'invalid_request'],
        [validRelease({ expiresAt: '2000-01-01T00:00:00Z' }), 400, 'invalid_request'],
        [validRelease({ expiresAt: 'tomorrow' }), 400, 'invalid_request'],
        [validRelease({ surface: 'native' }), 400, 'invalid_request'],
        [validRelease({ createdAt: '2000-01-01T00:00:00Z' }), 400, 'invalid_request'],
        [null, 400, 'invalid_request'],
        [[validRelease()], 400, 'invalid_request'],
      ];
      for (const [body, status, error] of cases) {
        const response = await post('/api/biometrics/release', body, cookie);
        expect({ body, status: response.status }).toEqual({ body, status });
        expect((await response.json() as { error: string }).error).toBe(error);
      }
      const stale = await post('/api/biometrics/release', validRelease({ policyVersion: '2020-01-01' }), cookie);
      expect(await stale.json()).toEqual({
        error: 'policy_version_mismatch', policyVersion: current.policyVersion, copySha256: current.copySha256,
      });
      expect(await rows(userId)).toEqual([]);
    });

    test('a valid release records one immutable row with server-set provenance and returns its receipt', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      const expiresAt = new Date(Date.now() + 30 * 86_400_000).toISOString();
      const { record, receipt } = await release(cookie, {
        purpose: 'voiceprint_app_match', signatureMethod: 'openkey_esign_checkbox', processingSurface: 'on_device',
        requesterDid: 'did:key:z6MkExampleRequester', requesterName: ' Example App ', requesterLegalEntity: 'Example Ltd',
        modelId: 'voice-embed-v1', expiresAt,
      });
      const [row] = await rows(userId);
      expect(row).toMatchObject({
        id: record.id, userId, eventType: 'release_granted', purpose: 'voiceprint_app_match', biometricType: 'voiceprint',
        ageVerified18Plus: true, policyVersion: current.policyVersion, copySha256: current.copySha256,
        signatureMethod: 'openkey_esign_checkbox', surface: 'web', requestOrigin: web, processingSurface: 'on_device',
        modelId: 'voice-embed-v1', requesterDid: 'did:key:z6MkExampleRequester', requesterName: 'Example App',
        requesterLegalEntity: 'Example Ltd', delegationCid: null,
      });
      expect(row!.appVersion).toMatch(/\+/);
      expect(row!.expiresAt?.toISOString()).toBe(expiresAt);
      expect(receipt.record).toEqual(record);
      expect(await getJson('/api/biometrics/status', cookie)).toMatchObject({
        hasActiveRelease: true, activeReleaseAt: record.createdAt, lastEventType: 'release_granted', withdrawnAt: null,
      });
    });
  });

  describe('the database keeps the ledger append-only', () => {
    test('an UPDATE or DELETE of a record is refused, through Prisma and raw SQL', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      await release(cookie);
      const [row] = await rows(userId);
      const refused = (promise: Promise<unknown>) => promise.then(() => 'changed', (error: unknown) => String(error));

      expect(await refused(prisma.biometricConsentRecord.update({ where: { id: row!.id }, data: { purpose: 'voiceprint_peer_match' } })))
        .toContain('biometric_consent_record_append_only');
      expect(await refused(prisma.biometricConsentRecord.updateMany({ where: { userId }, data: { ageVerified18Plus: false } })))
        .toContain('biometric_consent_record_append_only');
      expect(await refused(prisma.biometricConsentRecord.delete({ where: { id: row!.id } })))
        .toContain('biometric_consent_record_append_only');
      expect(await refused(prisma.biometricConsentRecord.deleteMany({ where: { userId } })))
        .toContain('biometric_consent_record_append_only');
      expect(await refused(prisma.$executeRawUnsafe(
        `UPDATE "biometric_consent_record" SET "eventType" = 'consent_withdrawn' WHERE "id" = $1`, row!.id)))
        .toContain('biometric_consent_record_append_only');
      expect(await refused(prisma.$executeRawUnsafe(`DELETE FROM "biometric_consent_record" WHERE "id" = $1`, row!.id)))
        .toContain('biometric_consent_record_append_only');

      expect(await rows(userId)).toEqual([row!]);
    });

    test('the database stamps the time and refuses an unknown vocabulary or an unattested release', async () => {
      const { userId } = await signedIn();
      const base = {
        userId, purpose: 'voiceprint_self', biometricType: 'voiceprint', ageVerified18Plus: true,
        policyVersion: current.policyVersion, copySha256: current.copySha256, signatureMethod: 'passkey',
        surface: 'web', appVersion: 'test', processingSurface: 'on_device',
      };
      const backdated = await prisma.biometricConsentRecord.create({
        data: { ...base, id: randomUUID(), eventType: 'release_granted', createdAt: new Date('2000-01-01T00:00:00Z') },
      });
      expect(Math.abs(backdated.createdAt.getTime() - Date.now())).toBeLessThan(60_000);
      for (const data of [
        { ...base, eventType: 'release_granted', ageVerified18Plus: false },
        { ...base, eventType: 'something_else' },
        { ...base, eventType: 'release_granted', purpose: 'voiceprint_marketing' },
        { ...base, eventType: 'release_granted', biometricType: 'faceprint' },
        { ...base, eventType: 'release_granted', copySha256: 'not-a-digest' },
      ]) {
        expect(await prisma.biometricConsentRecord.create({ data: { ...data, id: randomUUID() } }).then(() => 'inserted', () => 'refused'))
          .toBe('refused');
      }
      expect(await rows(userId)).toHaveLength(1);
    });

    test('deleting the account removes its records through the cascade', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await post('/api/biometrics/withdraw', {}, cookie);
      expect(await rows(userId)).toHaveLength(3);
      await prisma.user.delete({ where: { id: userId } });
      expect(await rows(userId)).toEqual([]);
    });
  });

  describe('receipts', () => {
    test('the owner downloads a receipt whose record digest and copy digest check out', async () => {
      flag(true);
      const { cookie } = await signedIn();
      const { record } = await release(cookie);
      const response = await request(`/api/biometrics/receipt/${record.id}`, {}, cookie);
      expect(response.status).toBe(200);
      expect(response.headers.get('content-disposition')).toBe(`attachment; filename="openkey-biometric-consent-${record.id}.json"`);
      expect(response.headers.get('cache-control')).toBe('no-store');
      const receipt = await response.json() as Record<string, any>;
      expect(receipt.record).toEqual(record);
      expect(receipt.integrity).toEqual({
        algorithm: 'sha256',
        recordSha256: createHash('sha256').update(JSON.stringify(record)).digest('hex'),
        copySha256: current.copySha256,
        publishedCopySha256: current.copySha256,
        copyDigestVerified: true,
      });
      expect(createHash('sha256').update(receipt.policy.text, 'utf8').digest('hex')).toBe(current.copySha256);
      expect(receipt.policy).toMatchObject({ policyVersion: '2026-12-v3', policyUrl: 'https://tinycloud.xyz/biometrics' });
    });

    test('another account gets the same 404 as a record that does not exist', async () => {
      flag(true);
      const owner = await signedIn();
      const other = await signedIn();
      const { record } = await release(owner.cookie);
      for (const path of [`/api/biometrics/receipt/${record.id}`, `/api/biometrics/receipt/${randomUUID()}`, '/api/biometrics/receipt/not-an-id']) {
        const response = await request(path, {}, other.cookie);
        expect(response.status).toBe(404);
        expect(await response.json()).toEqual({ error: 'not_found' });
      }
      expect((await getJson('/api/biometrics/audit-log', other.cookie)).records).toEqual([]);
      expect((await getJson('/api/biometrics/status', other.cookie)).hasActiveRelease).toBe(false);
      expect((await post('/api/biometrics/withdraw', {}, other.cookie)).status).toBe(409);
      expect((await getJson('/api/biometrics/status', owner.cookie)).hasActiveRelease).toBe(true);
    });
  });

  describe('the audit log', () => {
    test('keeps every event, in order and unchanged, across withdrawal, a new release and a template purge', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      const first = await release(cookie);

      const withdrawn = await post('/api/biometrics/withdraw', {}, cookie);
      expect(withdrawn.status).toBe(200);
      const { status, record: withdrawal, purged } = await withdrawn.json() as Record<string, any>;
      // The withdrawal purges at once: with no template stored there is no node call, only `template_purged`.
      expect(purged).toBe(true);
      expect(status).toMatchObject({
        hasActiveRelease: false, activeReleaseAt: null, withdrawnAt: withdrawal.createdAt, lastEventType: 'template_purged',
      });
      expect(withdrawal).toMatchObject({
        eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', purpose: 'voiceprint_self',
        policyVersion: current.policyVersion, copySha256: current.copySha256,
      });
      const again = await post('/api/biometrics/withdraw', {}, cookie);
      expect(again.status).toBe(409);
      expect(await again.json()).toEqual({ error: 'no_active_release' });

      const second = await release(cookie);
      expect(await getJson('/api/biometrics/status', cookie)).toMatchObject({
        hasActiveRelease: true, activeReleaseAt: second.record.createdAt, withdrawnAt: withdrawal.createdAt,
      });

      // A template purge (written by the service, as a purge job would) ends the release too.
      const active = biometrics.deriveBiometricState(await rows(userId)).activeRelease!;
      expect(active.id).toBe(second.record.id);
      await biometrics.appendBiometricEvent(prisma, active, {
        eventType: 'template_purged', signatureMethod: 'system', context: { surface: 'system', requestOrigin: null },
      });
      expect(await getJson('/api/biometrics/status', cookie)).toMatchObject({
        hasActiveRelease: false, activeReleaseAt: null, lastEventType: 'template_purged',
      });

      const log = (await getJson('/api/biometrics/audit-log', cookie)).records as Array<Record<string, any>>;
      expect(log.map((entry) => entry.eventType)).toEqual([
        'release_granted', 'consent_withdrawn', 'template_purged', 'release_granted', 'template_purged',
      ]);
      expect(log[0]).toEqual(first.record);
      expect(log[1]).toEqual(withdrawal);
      expect(log[3]).toEqual(second.record);
      expect(log.map((entry) => entry.createdAt)).toEqual([...log.map((entry) => entry.createdAt)].sort());
      // Each earlier receipt still verifies against the unchanged row.
      const receipt = await getJson(`/api/biometrics/receipt/${first.record.id}`, cookie);
      expect(receipt.integrity.recordSha256).toBe(first.receipt.integrity.recordSha256);
    });

    // PGlite serves one connection, so this cannot force the interleaving the route's account-row lock prevents on
    // Postgres; it pins the outcome that lock guarantees.
    test('concurrent withdrawals append exactly one consent_withdrawn; the others answer no_active_release', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      await release(cookie);
      const responses = await Promise.all(Array.from({ length: 5 }, () => post('/api/biometrics/withdraw', {}, cookie)));
      const statuses = responses.map((response) => response.status).sort();
      expect(statuses).toEqual([200, 409, 409, 409, 409]);
      for (const response of responses.filter((r) => r.status === 409)) {
        expect(await response.json()).toEqual({ error: 'no_active_release' });
      }
      expect((await rows(userId)).map((row) => row.eventType)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged']);
    });

    test('an expired release can still be withdrawn; a withdrawn one cannot be withdrawn again', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      const expired = await prisma.biometricConsentRecord.create({
        data: {
          id: randomUUID(), userId, eventType: 'release_granted', purpose: 'voiceprint_self', biometricType: 'voiceprint',
          ageVerified18Plus: true, policyVersion: current.policyVersion, copySha256: current.copySha256,
          signatureMethod: 'openkey_esign_checkbox', surface: 'web', appVersion: 'test', processingSurface: 'on_device',
          expiresAt: new Date(Date.now() - 60_000),
        },
      });
      expect((await getJson('/api/biometrics/status', cookie)).hasActiveRelease).toBe(false);

      const withdrawn = await post('/api/biometrics/withdraw', {}, cookie);
      expect(withdrawn.status, await withdrawn.clone().text()).toBe(200);
      const { record } = await withdrawn.json() as Record<string, any>;
      expect(record).toMatchObject({ eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', userId });
      expect((await rows(userId)).map((row) => [row.id, row.eventType])).toEqual([
        [expired.id, 'release_granted'], [record.id, 'consent_withdrawn'], [expect.any(String), 'template_purged'],
      ]);

      const again = await post('/api/biometrics/withdraw', {}, cookie);
      expect(again.status).toBe(409);
      expect(await again.json()).toEqual({ error: 'no_active_release' });
      expect((await rows(userId)).length).toBe(3);
    });

    test('an expired release is no longer active, but stays in the log', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      const { record } = await release(cookie, { expiresAt: new Date(Date.now() + 1_500).toISOString() });
      expect((await getJson('/api/biometrics/status', cookie)).hasActiveRelease).toBe(true);
      const later = new Date(Date.now() + 5_000);
      expect(biometrics.deriveBiometricState(await rows(userId), later).activeRelease).toBeNull();
      expect((await getJson('/api/biometrics/audit-log', cookie)).records).toEqual([record]);
    });
  });

  describe('a pending Terms update', () => {
    test('the consent can still be seen, its receipts downloaded and withdrawn; a new release waits for the Terms', async () => {
      flag(true);
      const { cookie } = await signedIn();
      const { record } = await release(cookie);
      termsRelease('2026-12-01');
      try {
        const keys = await request('/api/keys', {}, cookie);
        expect(keys.status).toBe(403);
        expect(await keys.text()).toContain('terms_required');

        expect((await getJson('/api/biometrics/status', cookie)).hasActiveRelease).toBe(true);
        expect((await getJson('/api/biometrics/audit-log', cookie)).records).toEqual([record]);
        expect((await getJson(`/api/biometrics/receipt/${record.id}`, cookie)).record).toEqual(record);

        const refused = await post('/api/biometrics/release', validRelease(), cookie);
        expect(refused.status).toBe(403);
        expect(await refused.text()).toContain('terms_required');

        const withdrawn = await post('/api/biometrics/withdraw', {}, cookie);
        expect(withdrawn.status, await withdrawn.clone().text()).toBe(200);
        expect((await getJson('/api/biometrics/status', cookie)).hasActiveRelease).toBe(false);
      } finally {
        termsRelease(null);
      }
    });
  });

  describe('wave-1 wiring: /api/biometrics/copy and server guard release check', () => {
    test('GET /api/biometrics/copy returns versioned copy and reflects the feature flag without auth', async () => {
      flag(false);
      const off = await request('/api/biometrics/copy');
      expect(off.status).toBe(200);
      expect(off.headers.get('cache-control')).toBe('no-store');
      expect(await off.json()).toEqual({
        enabled: false,
        policyVersion: current.policyVersion,
        copySha256: current.copySha256,
        policyUrl: 'https://tinycloud.xyz/biometrics',
        text: current.text,
      });

      flag(true);
      const on = await request('/api/biometrics/copy');
      expect(on.status).toBe(200);
      expect(((await on.json()) as { enabled: boolean }).enabled).toBe(true);
    });

    test('getBiometricReleaseProvider reads real PGlite ledger rows through release and withdrawal', async () => {
      flag(true);
      const { userId, cookie } = await signedIn();
      const { getBiometricReleaseProvider } = await import('../services/biometric-guards');
      const provider = getBiometricReleaseProvider();
      expect(await provider.hasActiveBiometricRelease(userId)).toBe(false);
      await release(cookie);
      expect(await provider.hasActiveBiometricRelease(userId)).toBe(true);
      await post('/api/biometrics/withdraw', {}, cookie);
      expect(await provider.hasActiveBiometricRelease(userId)).toBe(false);
    });
  });
}
