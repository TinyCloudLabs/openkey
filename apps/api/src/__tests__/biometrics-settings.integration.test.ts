// TC-4608: Settings -> Biometrics through the whole API (routes, session, Terms gate, the tracked migrations on
// PGlite): the overview with metadata only, 1-tap revocation of a delegation, "Delete my voiceprint", and the
// signed webhooks a local receiver gets for each. Runs in a child process, as the other full-API tests do.
// Details: TC-4608
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { serializeSignedCookie } from 'better-call';
import type { PrismaClient } from '@openkey/db';
import { biometricLedgerId } from '../services/biometrics-consent';
import type * as Management from '../services/biometrics-management';
import type * as Webhooks from '../services/biometric-webhooks';
import type * as Sweeper from '../services/biometric-retention-sweeper';
import { mockModules } from './mock-module';

const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_BIOMETRICS_SETTINGS_TEST_CHILD !== '1') {
  test('Settings -> Biometrics across the API', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: {
        ...process.env,
        OPENKEY_BIOMETRICS_SETTINGS_TEST_CHILD: '1',
        NODE_ENV: 'test',
        TEE_MODE: 'development',
        BETTER_AUTH_URL: 'https://api.openkey.test',
        BETTER_AUTH_SECRET: 'biometrics-settings-isolated-test-secret',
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
  let management: typeof Management;
  let webhooks: typeof Webhooks;
  let sweeper: typeof Sweeper;
  let current: { policyVersion: string; copySha256: string };
  let receiver: ReturnType<typeof Bun.serve>;
  let receiverUrl: string;
  let receiverPlan: number[] = [];
  const received: Array<{ path: string; headers: Headers; body: string }> = [];

  const termsReleaseFile: Record<string, unknown> = {};
  const termsRelease = (version: string | null) => Object.assign(termsReleaseFile, {
    version, requiredVersion: null, textSha256: version ? 'a'.repeat(64) : null, whatChanged: null, privacyChanged: false,
  });
  termsRelease(null);
  await mockModules({ '../terms-release.json': () => ({ default: termsReleaseFile }) });

  // The node-side effects, recorded.
  const revoked: Array<{ userId: string; delegationCid: string; requesterDid: string | null }> = [];
  const purges: Array<{ userId: string; space: string; paths: string[]; templateStored?: boolean; storageHost?: string | null }> = [];
  let revokerFails = false;
  let purgerFails = false;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-biometrics-settings-'));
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
    management = await import('../services/biometrics-management');
    webhooks = await import('../services/biometric-webhooks');
    sweeper = await import('../services/biometric-retention-sweeper');
    current = (await import('../services/biometrics-consent-copy')).currentBiometricConsentCopy();
    const context = await authModule.auth.$context;
    secret = context.secret;
    cookieName = context.authCookies.sessionToken.name;

    management.setBiometricNodeRevoker({
      async revokeDelegation(input) {
        if (revokerFails) throw new Error('node unreachable');
        revoked.push(input);
      },
    });
    management.setBiometricTemplatePurger({
      async purgeTemplates(input) {
        if (purgerFails) throw new Error('erasure not confirmed');
        purges.push(input);
      },
    });
    management.setBiometricWebhookDeliveryOptions({ allowLocalhostForTests: true, baseDelayMs: 0, sleepImpl: async () => {} });

    receiver = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      async fetch(request) {
        received.push({ path: new URL(request.url).pathname, headers: request.headers, body: await request.text() });
        return new Response('', { status: receiverPlan.shift() ?? 200 });
      },
    });
    receiverUrl = `http://127.0.0.1:${receiver.port}`;
  }, 120_000);

  afterAll(async () => {
    receiver?.stop(true);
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
  const overview = async (cookie: string) => {
    const response = await request('/api/biometrics/manage/overview', {}, cookie);
    expect(response.status, await response.clone().text()).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    return await response.json() as Record<string, any>;
  };
  const rows = (userId: string) => prisma.biometricConsentRecord.findMany({
    where: { userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
  });
  const reset = () => { received.length = 0; receiverPlan = []; revoked.length = 0; purges.length = 0; };

  async function signedIn() {
    const n = ++counter;
    const userId = `biometrics-settings-user-${n}-${randomUUID()}`;
    const token = randomUUID();
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: userId, emailVerified: true } });
    await prisma.session.create({ data: { id: `biometrics-settings-session-${n}`, userId, token, expiresAt: new Date(Date.now() + 86_400_000) } });
    const cookie = (await serializeSignedCookie(cookieName, token, secret)).split(';')[0]!;
    return { userId, cookie };
  }

  async function release(cookie: string) {
    flag(true);
    const response = await post('/api/biometrics/release', {
      ageVerified18Plus: true, policyVersion: current.policyVersion, copySha256: current.copySha256,
      signatureMethod: 'openkey_esign_checkbox', purpose: 'voiceprint_app_match', processingSurface: 'attested_tee',
      modelId: 'voice-embed-v1', requesterDid: 'did:key:z6MkMeetingApp', requesterName: 'Meeting App',
    }, cookie);
    expect(response.status, await response.clone().text()).toBe(201);
    return (await response.json() as { record: Record<string, any> }).record;
  }

  /** A delegation as the delegate flow records it: the release's attestation plus the delegation's own fields. */
  async function grant(userId: string, delegationCid: string, extra: { expiresAt?: Date; requesterDid?: string } = {}) {
    return await prisma.biometricConsentRecord.create({
      data: {
        id: biometricLedgerId(), userId, eventType: 'delegation_granted', purpose: 'voiceprint_app_match', biometricType: 'voiceprint',
        ageVerified18Plus: true, policyVersion: current.policyVersion, copySha256: current.copySha256,
        signatureMethod: 'passkey', surface: 'web', appVersion: 'test', processingSurface: 'attested_tee',
        modelId: 'voice-embed-v1', requesterDid: extra.requesterDid ?? 'did:key:z6MkMeetingApp', requesterName: 'Meeting App',
        requesterLegalEntity: 'Meeting App Ltd', delegationCid,
        expiresAt: extra.expiresAt ?? new Date(Date.now() + 30 * 86_400_000),
      },
    });
  }

  async function registerWebhook(cookie: string, delegationCid: string, path = `/hook/${delegationCid}`) {
    flag(true);
    const response = await post('/api/biometrics/manage/webhooks/register', { delegationCid, url: `${receiverUrl}${path}` }, cookie);
    expect(response.status, await response.clone().text()).toBe(201);
    return await response.json() as { webhookId: string; secret: string; url: string };
  }

  /** Every key anywhere in a JSON value. */
  function keysOf(value: unknown, into = new Set<string>()): Set<string> {
    if (Array.isArray(value)) for (const item of value) keysOf(item, into);
    else if (value && typeof value === 'object') {
      for (const [key, inner] of Object.entries(value)) { into.add(key); keysOf(inner, into); }
    }
    return into;
  }

  describe('the overview', () => {
    test('an account with no history sees nothing to manage while the flag is off', async () => {
      flag(false);
      const { cookie } = await signedIn();
      expect(await overview(cookie)).toMatchObject({
        enabled: false, hasHistory: false, voiceprintMetadata: null, delegations: [], activityLog: [], receipts: [],
      });
      flag(true);
      expect(await overview(cookie)).toMatchObject({ enabled: true, hasHistory: false });
    });

    test('shows metadata only, active delegations and the log, with the flag off and with Terms pending', async () => {
      const { userId, cookie } = await signedIn();
      const record = await release(cookie);
      await grant(userId, 'bafy-active-1');
      await grant(userId, 'bafy-expired-1', { expiresAt: new Date(Date.now() + 500) });
      // A release alone is no voiceprint: "active" and the details come with one that is in use.
      const before = await overview(cookie);
      expect(before.status).toMatchObject({ voiceprint: 'none', recordAgain: false, hasActiveRelease: true });
      expect(before.voiceprintMetadata).toBeNull();
      const released = (await rows(userId)).find((row) => row.eventType === 'release_granted')!;
      const { appendBiometricEvent } = await import('../services/biometrics-consent');
      for (const storageOutcome of ['write_started', 'own_key'] as const) {
        await appendBiometricEvent(prisma, released, {
          eventType: 'template_stored', signatureMethod: 'openkey_session', context: { surface: 'web', requestOrigin: null }, storageOutcome,
        });
      }
      await management.recordBiometricUse(prisma, userId, { at: new Date('2026-12-01T10:00:00Z'), channelType: 'meeting' });
      await Bun.sleep(600);
      flag(false);
      termsRelease('2026-12-01');
      try {
        const keys = await request('/api/keys', {}, cookie);
        expect(keys.status).toBe(403);
        const view = await overview(cookie);
        expect(view.enabled).toBe(false);
        expect(view.hasHistory).toBe(true);
        expect(view.status).toMatchObject({
          voiceprint: 'active', hasActiveRelease: true, templateStored: true, activeDelegationCount: 1, purgedAt: null,
        });
        expect(view.voiceprintMetadata).toEqual({
          releaseId: record.id, biometricType: 'voiceprint', modelId: 'voice-embed-v1', processingSurface: 'attested_tee',
          purpose: 'voiceprint_app_match', createdAt: record.createdAt, expiresAt: null,
          lastUsedAt: '2026-12-01T10:00:00.000Z', channelType: 'meeting',
        });
        expect(view.delegations).toHaveLength(1);
        expect(view.delegations[0]).toMatchObject({
          delegationCid: 'bafy-active-1', requesterDid: 'did:key:z6MkMeetingApp', requesterName: 'Meeting App',
          requesterLegalEntity: 'Meeting App Ltd', purpose: 'voiceprint_app_match', processingSurface: 'attested_tee',
          webhookRegistered: false,
        });
        expect(view.activityLog.map((entry: { eventType: string }) => entry.eventType))
          .toEqual(['release_granted', 'delegation_granted', 'delegation_granted', 'template_stored']);
        expect(view.receipts.map((entry: { url: string }) => entry.url)[0]).toBe(`/api/biometrics/receipt/${record.id}`);
        for (const key of keysOf(view)) expect(key).not.toMatch(/embedding|vector|audio|template(?!Stored)|sample|float/i);
        expect(JSON.stringify(view)).not.toMatch(/embedding/i);

        // A new receiver waits for the Terms; seeing does not.
        const refused = await post('/api/biometrics/manage/webhooks/register', { delegationCid: 'bafy-active-1', url: `${receiverUrl}/x` }, cookie);
        expect(refused.status).toBe(403);
      } finally {
        termsRelease(null);
      }
    });

    test('every route requires a session; registering a receiver waits for the flag and refuses unsafe URLs', async () => {
      for (const [method, path] of [
        ['GET', '/api/biometrics/manage/overview'], ['POST', '/api/biometrics/manage/delete-voiceprint'],
        ['POST', '/api/biometrics/manage/delegations/bafy-x/revoke'], ['POST', '/api/biometrics/manage/webhooks/register'],
      ] as const) {
        expect((await request(path, { method })).status).toBe(401);
      }
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await grant(userId, 'bafy-hook-1');
      flag(false);
      const disabled = await post('/api/biometrics/manage/webhooks/register', { delegationCid: 'bafy-hook-1', url: `${receiverUrl}/x` }, cookie);
      expect(disabled.status).toBe(404);
      expect(await disabled.json()).toEqual({ error: 'biometrics_disabled' });
      flag(true);
      // Outside the unit-test allowance, a private target is refused.
      const previous = management.setBiometricWebhookDeliveryOptions({});
      try {
        for (const url of ['http://example.com/hook', 'https://127.0.0.1/hook', 'https://u:p@example.com/h', 'https://[::1]/h', 'https://10.0.0.1/h']) {
          const response = await post('/api/biometrics/manage/webhooks/register', { delegationCid: 'bafy-hook-1', url }, cookie);
          expect({ url, status: response.status }).toEqual({ url, status: 400 });
          expect(((await response.json()) as { error: string }).error).toBe('invalid_webhook_url');
        }
      } finally {
        management.setBiometricWebhookDeliveryOptions(previous);
      }
      expect((await post('/api/biometrics/manage/webhooks/register', { delegationCid: 'bafy-unknown', url: `${receiverUrl}/x` }, cookie)).status).toBe(404);
      expect((await post('/api/biometrics/manage/webhooks/register', { delegationCid: 'bafy-hook-1', url: `${receiverUrl}/x`, extra: 1 }, cookie)).status).toBe(400);
      const ok = await registerWebhook(cookie, 'bafy-hook-1');
      expect(ok.secret).toMatch(/^whsec_[0-9a-f]{64}$/);
      expect((await overview(cookie)).delegations[0].webhookRegistered).toBe(true);
    });
  });

  describe('1-tap revocation', () => {
    test('revokes on the node, appends delegation_revoked and delivers a signed webhook (after a retry)', async () => {
      reset();
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await grant(userId, 'bafy-revoke-1');
      await grant(userId, 'bafy-keep-1');
      const hook = await registerWebhook(cookie, 'bafy-revoke-1');
      receiverPlan = [503, 200];
      flag(false);

      const response = await post('/api/biometrics/manage/delegations/bafy-revoke-1/revoke', {}, cookie);
      expect(response.status, await response.clone().text()).toBe(200);
      expect(response.headers.get('cache-control')).toBe('no-store');
      const result = await response.json() as Record<string, any>;
      expect(revoked).toEqual([{ userId, delegationCid: 'bafy-revoke-1', requesterDid: 'did:key:z6MkMeetingApp' }]);
      expect(result.record).toMatchObject({ eventType: 'delegation_revoked', delegationCid: 'bafy-revoke-1', signatureMethod: 'openkey_session' });
      expect(result.webhooks).toEqual([expect.objectContaining({
        webhookId: hook.webhookId, delegationCid: 'bafy-revoke-1', delivered: true, statusCode: 200, attempts: 2,
      })]);
      expect(result.overview.delegations.map((d: { delegationCid: string }) => d.delegationCid)).toEqual(['bafy-keep-1']);

      expect(received).toHaveLength(2);
      const last = received.at(-1)!;
      expect(last.path).toBe('/hook/bafy-revoke-1');
      expect(webhooks.verifyBiometricWebhookSignature(hook.secret, last.headers, last.body)).toBe(true);
      const payload = JSON.parse(last.body);
      expect(payload).toEqual({
        event: 'biometric.delegation.revoked', eventId: last.headers.get('x-openkey-webhook-id'), occurredAt: result.record.createdAt,
        userId, delegationCid: 'bafy-revoke-1', requesterDid: 'did:key:z6MkMeetingApp', purpose: 'voiceprint_app_match',
      });
      expect(received[0]!.headers.get('x-openkey-webhook-id')).toBe(payload.eventId);

      const ledger = await rows(userId);
      expect(ledger.map((row) => [row.eventType, row.delegationCid])).toEqual([
        ['release_granted', null], ['delegation_granted', 'bafy-revoke-1'], ['delegation_granted', 'bafy-keep-1'],
        ['delegation_revoked', 'bafy-revoke-1'],
      ]);

      // Already revoked, and unknown CIDs.
      const again = await post('/api/biometrics/manage/delegations/bafy-revoke-1/revoke', {}, cookie);
      expect(again.status).toBe(409);
      expect(await again.json()).toEqual({ error: 'not_active' });
      expect((await post('/api/biometrics/manage/delegations/bafy-nope/revoke', {}, cookie)).status).toBe(404);
      // Another account cannot revoke this one's delegation.
      const other = await signedIn();
      expect((await post('/api/biometrics/manage/delegations/bafy-keep-1/revoke', {}, other.cookie)).status).toBe(404);
      expect(revoked).toHaveLength(1);
    });

    test('an offline receiver is reported but never undoes the revocation; a failed node call changes nothing', async () => {
      reset();
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await grant(userId, 'bafy-offline-1');
      await grant(userId, 'bafy-node-down-1');
      await registerWebhook(cookie, 'bafy-offline-1');
      receiverPlan = [503, 503, 503];
      const response = await post('/api/biometrics/manage/delegations/bafy-offline-1/revoke', {}, cookie);
      expect(response.status).toBe(200);
      const result = await response.json() as Record<string, any>;
      expect(result.webhooks[0]).toMatchObject({ delivered: false, statusCode: 503, attempts: 3, error: 'http_503' });
      expect((await rows(userId)).at(-1)).toMatchObject({ eventType: 'delegation_revoked', delegationCid: 'bafy-offline-1' });

      revokerFails = true;
      try {
        const failed = await post('/api/biometrics/manage/delegations/bafy-node-down-1/revoke', {}, cookie);
        expect(failed.status).toBe(503);
        expect(await failed.json()).toEqual({ error: 'node_revocation_failed' });
      } finally {
        revokerFails = false;
      }
      expect((await rows(userId)).filter((row) => row.eventType === 'delegation_revoked')).toHaveLength(1);
      expect((await overview(cookie)).delegations.map((d: { delegationCid: string }) => d.delegationCid)).toEqual(['bafy-node-down-1']);
    });

    test('works with a pending Terms update', async () => {
      reset();
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await grant(userId, 'bafy-terms-1');
      termsRelease('2026-12-01');
      try {
        const response = await post('/api/biometrics/manage/delegations/bafy-terms-1/revoke', {}, cookie);
        expect(response.status, await response.clone().text()).toBe(200);
      } finally {
        termsRelease(null);
      }
    });
  });

  describe('fail-closed node revocation and withdrawal', () => {
    test('the default node revoker is unavailable and fails closed', async () => {
      const fresh = await import('../services/biometrics-management?default-revoker' as string) as typeof Management;
      expect(fresh.getBiometricNodeRevoker()).toBe(fresh.unavailableBiometricNodeRevoker);
      const error = await fresh.unavailableBiometricNodeRevoker
        .revokeDelegation({ userId: 'u', delegationCid: 'c', requesterDid: null }).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(fresh.BiometricNodeRevocationUnavailableError);
    });

    test('a bare consent_withdrawn never hides a delegation the node was not told to drop', () => {
      const base = { userId: 'u', delegationCid: null, expiresAt: null, requesterDid: null } as const;
      const at = (n: number) => new Date(Date.UTC(2026, 11, 1, 0, 0, n));
      const ledger = [
        { ...base, id: '1', eventType: 'release_granted', createdAt: at(1) },
        { ...base, id: '2', eventType: 'delegation_granted', delegationCid: 'bafy-legacy', createdAt: at(2) },
        { ...base, id: '3', eventType: 'consent_withdrawn', createdAt: at(3) },
      ] as unknown as Parameters<typeof management.deriveActiveBiometricDelegations>[0];
      expect(management.deriveActiveBiometricDelegations(ledger, at(4)).map(({ view }) => view.delegationCid)).toEqual(['bafy-legacy']);
      const revokedLedger = [...ledger, { ...base, id: '4', eventType: 'delegation_revoked', delegationCid: 'bafy-legacy', createdAt: at(4) }] as typeof ledger;
      expect(management.deriveActiveBiometricDelegations(revokedLedger, at(5))).toEqual([]);
      const purgedLedger = [...ledger, { ...base, id: '4', eventType: 'template_purged', createdAt: at(4) }] as typeof ledger;
      expect(management.deriveActiveBiometricDelegations(purgedLedger, at(5))).toEqual([]);
    });

    test('with the node revoker unconfigured, revoke, withdraw and delete answer 503 and change nothing; with it, withdraw revokes and signs', async () => {
      reset();
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await grant(userId, 'bafy-wd-1');
      const hook = await registerWebhook(cookie, 'bafy-wd-1');
      flag(false);
      const before = (await rows(userId)).map((row) => [row.eventType, row.delegationCid]);
      expect(before).toEqual([['release_granted', null], ['delegation_granted', 'bafy-wd-1']]);
      const hookRows = () => prisma.verification.count({ where: { userId, identifier: { startsWith: 'biometric-webhook:' } } });

      const configured = management.setBiometricNodeRevoker(management.unavailableBiometricNodeRevoker);
      try {
        for (const path of [
          '/api/biometrics/manage/delegations/bafy-wd-1/revoke', '/api/biometrics/withdraw', '/api/biometrics/manage/delete-voiceprint',
        ]) {
          const response = await post(path, {}, cookie);
          expect({ path, status: response.status }).toEqual({ path, status: 503 });
          expect(await response.json()).toEqual({ error: 'node_revocation_failed' });
        }
        // Nothing appended, no receiver told, no receiver cleared, nothing erased; the delegation stays listed.
        expect((await rows(userId)).map((row) => [row.eventType, row.delegationCid])).toEqual(before);
        expect(received).toHaveLength(0);
        expect(purges).toHaveLength(0);
        expect(await hookRows()).toBe(1);
        const view = await overview(cookie);
        expect(view.status).toMatchObject({ voiceprint: 'none', hasActiveRelease: true, activeDelegationCount: 1 });
        expect(view.delegations).toEqual([expect.objectContaining({ delegationCid: 'bafy-wd-1', webhookRegistered: true })]);

        // With no active delegation the node is not called, so a withdrawal still goes through.
        const plain = await signedIn();
        await release(plain.cookie);
        flag(false);
        const withdrawn = await post('/api/biometrics/withdraw', {}, plain.cookie);
        expect(withdrawn.status, await withdrawn.clone().text()).toBe(200);
        expect(((await withdrawn.json()) as Record<string, any>).revokedDelegationCids).toEqual([]);
        expect((await rows(plain.userId)).map((row) => row.eventType)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged']);
      } finally {
        management.setBiometricNodeRevoker(configured);
      }

      // The node revoker is available again: the same withdrawal now revokes, records and signs.
      const response = await post('/api/biometrics/withdraw', {}, cookie);
      expect(response.status, await response.clone().text()).toBe(200);
      const result = await response.json() as Record<string, any>;
      expect(revoked).toEqual([{ userId, delegationCid: 'bafy-wd-1', requesterDid: 'did:key:z6MkMeetingApp' }]);
      expect(result.record).toMatchObject({ eventType: 'consent_withdrawn' });
      expect(result.revokedDelegationCids).toEqual(['bafy-wd-1']);
      expect(result.status).toMatchObject({ hasActiveRelease: false, lastEventType: 'template_purged' });
      expect(result.purged).toBe(true);
      expect(result.webhooks).toEqual([expect.objectContaining({ webhookId: hook.webhookId, delegationCid: 'bafy-wd-1', delivered: true })]);

      const ledger = await rows(userId);
      expect(ledger.map((row) => [row.eventType, row.delegationCid])).toEqual([
        ['release_granted', null], ['delegation_granted', 'bafy-wd-1'], ['delegation_revoked', 'bafy-wd-1'], ['consent_withdrawn', null],
        ['template_purged', null],
      ]);
      expect(received).toHaveLength(1);
      expect(received[0]!.path).toBe('/hook/bafy-wd-1');
      expect(webhooks.verifyBiometricWebhookSignature(hook.secret, received[0]!.headers, received[0]!.body)).toBe(true);
      expect(JSON.parse(received[0]!.body)).toMatchObject({
        event: 'biometric.delegation.revoked', userId, delegationCid: 'bafy-wd-1', occurredAt: ledger[2]!.createdAt.toISOString(),
      });
      expect(await hookRows()).toBe(0);
      expect((await overview(cookie)).delegations).toEqual([]);

      // Nothing left to withdraw.
      const again = await post('/api/biometrics/withdraw', {}, cookie);
      expect(again.status).toBe(409);
      expect(await again.json()).toEqual({ error: 'no_active_release' });
      expect(revoked).toHaveLength(1);
    });

    test('a withdrawal erases the template at once and deletes the leftover metadata; if erasure fails, the sweep does it', async () => {
      reset();
      const metadataRows = (userId: string) => prisma.verification.findMany({
        where: { userId, identifier: { startsWith: 'biometric' }, NOT: { identifier: { startsWith: 'biometric-webhook:' } } },
        select: { identifier: true },
      });
      const seed = async (userId: string) => {
        const releaseId = (await rows(userId)).find((row) => row.eventType === 'release_granted')!.id;
        await management.recordBiometricUse(prisma, userId, { channelType: 'close_talk' });
        await sweeper.recordBiometricTemplateUse(prisma, userId, releaseId);
        await prisma.verification.create({ data: {
          id: randomUUID(), userId, identifier: `biometric:enrolled:${userId}`, value: '{}', expiresAt: new Date(Date.now() + 60_000),
        } });
        await prisma.verification.create({ data: {
          id: randomUUID(), userId, identifier: `biometric:annual-review:${userId}:${releaseId}`, value: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000),
        } });
        expect(await metadataRows(userId)).toHaveLength(4);
      };

      const { userId, cookie } = await signedIn();
      await release(cookie);
      await seed(userId);
      flag(false);
      const response = await post('/api/biometrics/withdraw', {}, cookie);
      expect(response.status, await response.clone().text()).toBe(200);
      expect(((await response.json()) as Record<string, any>).purged).toBe(true);
      expect((await rows(userId)).map((row) => row.eventType)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged']);
      expect(purges).toEqual([{ userId, space: 'biometrics', paths: ['biometrics/voiceprint/v1/template.json', 'biometrics/voiceprint/v1/active.json'], templateStored: false, storageHost: null }]);
      expect(await metadataRows(userId)).toEqual([]);

      // Erasure not confirmed: the withdrawal still stands, nothing is purged or deleted yet, and the sweep's next
      // pass erases it (a withdrawal is due at once).
      const failing = await signedIn();
      await release(failing.cookie);
      await seed(failing.userId);
      flag(false);
      purgerFails = true;
      let failed: Response;
      try {
        failed = await post('/api/biometrics/withdraw', {}, failing.cookie);
      } finally {
        purgerFails = false;
      }
      expect(failed.status, await failed.clone().text()).toBe(200);
      expect(((await failed.json()) as Record<string, any>).purged).toBe(false);
      expect((await rows(failing.userId)).map((row) => row.eventType)).toEqual(['release_granted', 'consent_withdrawn']);
      expect(await metadataRows(failing.userId)).toHaveLength(4);
      const pass = await sweeper.runBiometricRetentionSweepOnce(prisma, {
        purgeNodeTemplate: async () => ({ deletedPaths: [], remainingTombstones: 0 }),
        revokeActiveDelegations: async () => {},
      });
      expect(pass.actions.filter((action) => action.userId === failing.userId))
        .toEqual([expect.objectContaining({ trigger: 'withdrawal_or_deletion' })]);
      expect((await rows(failing.userId)).map((row) => row.eventType)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged']);
      expect(await metadataRows(failing.userId)).toEqual([]);
    });
  });

  describe('Delete my voiceprint', () => {
    test('revokes every delegation, withdraws, purges only once erasure is confirmed, and signs the purge webhook', async () => {
      reset();
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await grant(userId, 'bafy-del-1');
      await grant(userId, 'bafy-del-2', { requesterDid: 'did:key:z6MkPeer' });
      const hook1 = await registerWebhook(cookie, 'bafy-del-1');
      const hook2 = await registerWebhook(cookie, 'bafy-del-2');
      const { getBiometricReleaseProvider } = await import('../services/biometric-guards');
      expect(await getBiometricReleaseProvider().hasActiveBiometricRelease(userId)).toBe(true);
      flag(false);

      // Erasure fails: the revocations and withdrawal stand, no purge is recorded.
      purgerFails = true;
      let response: Response;
      try {
        response = await post('/api/biometrics/manage/delete-voiceprint', {}, cookie);
      } finally {
        purgerFails = false;
      }
      expect(response.status, await response.clone().text()).toBe(503);
      const failed = await response.json() as Record<string, any>;
      expect(failed.error).toBe('template_purge_failed');
      expect(failed.revokedDelegationCids.sort()).toEqual(['bafy-del-1', 'bafy-del-2']);
      expect(revoked.map((entry) => entry.delegationCid).sort()).toEqual(['bafy-del-1', 'bafy-del-2']);
      expect((await rows(userId)).map((row) => row.eventType)).toEqual([
        'release_granted', 'delegation_granted', 'delegation_granted', 'delegation_revoked', 'delegation_revoked', 'consent_withdrawn',
      ]);
      expect(await getBiometricReleaseProvider().hasActiveBiometricRelease(userId)).toBe(false);
      // Receivers hear of each revocation now.
      expect(received.map((entry) => JSON.parse(entry.body).event)).toEqual(['biometric.delegation.revoked', 'biometric.delegation.revoked']);
      expect((await overview(cookie)).status).toMatchObject({ voiceprint: 'withdrawn', templateStored: true, purgedAt: null });

      // Retry: erasure confirmed, purge recorded, purge webhook to every registered receiver.
      received.length = 0;
      response = await post('/api/biometrics/manage/delete-voiceprint', {}, cookie);
      expect(response.status, await response.clone().text()).toBe(200);
      const done = await response.json() as Record<string, any>;
      expect(done.purged).toBe(true);
      expect(done.records.map((record: { eventType: string }) => record.eventType)).toEqual(['template_purged']);
      expect(purges).toEqual([{ userId, space: 'biometrics', paths: ['biometrics/voiceprint/v1/template.json', 'biometrics/voiceprint/v1/active.json'], templateStored: false, storageHost: null }]);
      expect(done.webhooks).toHaveLength(2);
      for (const report of done.webhooks) expect(report).toMatchObject({ delivered: true, statusCode: 200, attempts: 1 });
      expect(received).toHaveLength(2);
      for (const entry of received) {
        const hook = entry.path === '/hook/bafy-del-1' ? hook1 : hook2;
        expect(webhooks.verifyBiometricWebhookSignature(hook.secret, entry.headers, entry.body)).toBe(true);
        expect(webhooks.verifyBiometricWebhookSignature(hook === hook1 ? hook2.secret : hook1.secret, entry.headers, entry.body)).toBe(false);
        const payload = JSON.parse(entry.body);
        expect(payload).toMatchObject({ event: 'biometric.template.purged', userId, reason: 'owner_deleted_voiceprint', revokedDelegationCids: [] });
        expect(Object.keys(payload).sort()).toEqual(['event', 'eventId', 'occurredAt', 'reason', 'revokedDelegationCids', 'userId']);
      }

      // The log is kept whole; nothing is active; receivers are cleared; nothing left to delete.
      const view = await overview(cookie);
      expect(view.status).toMatchObject({
        voiceprint: 'deleted', hasActiveRelease: false, templateStored: false, activeDelegationCount: 0,
        purgedAt: done.records[0].createdAt,
      });
      expect(view.voiceprintMetadata).toBeNull();
      expect(view.delegations).toEqual([]);
      expect(view.activityLog.map((entry: { eventType: string }) => entry.eventType)).toEqual([
        'release_granted', 'delegation_granted', 'delegation_granted', 'delegation_revoked', 'delegation_revoked',
        'consent_withdrawn', 'template_purged',
      ]);
      expect(await prisma.verification.count({ where: { userId, identifier: { startsWith: 'biometric-webhook:' } } })).toBe(0);
      expect(await getBiometricReleaseProvider().hasActiveBiometricRelease(userId)).toBe(false);
      const again = await post('/api/biometrics/manage/delete-voiceprint', {}, cookie);
      expect(again.status).toBe(409);
      expect(await again.json()).toEqual({ error: 'no_active_biometric_template' });
      // Earlier receipts still download.
      expect((await request(`/api/biometrics/receipt/${view.activityLog[0].id}`, {}, cookie)).status).toBe(200);
    });

    test('in one step, with the flag off and Terms pending, the purge webhook names the revoked delegations', async () => {
      reset();
      const { userId, cookie } = await signedIn();
      await release(cookie);
      await grant(userId, 'bafy-one-1');
      const hook = await registerWebhook(cookie, 'bafy-one-1');
      flag(false);
      termsRelease('2026-12-01');
      try {
        const response = await post('/api/biometrics/manage/delete-voiceprint', {}, cookie);
        expect(response.status, await response.clone().text()).toBe(200);
        const done = await response.json() as Record<string, any>;
        expect(done.revokedDelegationCids).toEqual(['bafy-one-1']);
        expect(done.records.map((record: { eventType: string }) => record.eventType))
          .toEqual(['delegation_revoked', 'consent_withdrawn', 'template_purged']);
      } finally {
        termsRelease(null);
      }
      expect(received).toHaveLength(1);
      expect(webhooks.verifyBiometricWebhookSignature(hook.secret, received[0]!.headers, received[0]!.body)).toBe(true);
      expect(JSON.parse(received[0]!.body)).toMatchObject({ event: 'biometric.template.purged', revokedDelegationCids: ['bafy-one-1'] });
    });

    test('an account that never enrolled has nothing to delete', async () => {
      const { userId, cookie } = await signedIn();
      const response = await post('/api/biometrics/manage/delete-voiceprint', {}, cookie);
      expect(response.status).toBe(409);
      expect(await response.json()).toEqual({ error: 'no_active_biometric_template' });
      expect(await rows(userId)).toEqual([]);
    });
  });
}
