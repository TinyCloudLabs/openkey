// The biometric retention sweep against the tracked migrations on PGlite, with a simulated clock: each of the four
// purge deadlines, earliest-deadline selection, fail-closed purges (no node, no revocation endpoint, no notifier,
// an unconfirmed answer) that leave the ledger untouched, the commit re-check after network work, idempotent
// re-runs, the account deletion purge, and the node erasure HTTP contract. The ledger stamps rows with the database clock, so every simulated
// time is measured from the release row's own `createdAt`. Runs in a child process, as the other PGlite tests do.
// Details: TC-4609
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { PrismaClient } from '@openkey/db';
import type * as Sweeper from '../services/biometric-retention-sweeper';
import type * as Consent from '../services/biometrics-consent';

const root = resolve(import.meta.dir, '../../../..');
if (process.env.OPENKEY_BIOMETRIC_RETENTION_TEST_CHILD !== '1') {
  test('the biometric retention sweep on PGlite', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: root,
      env: { ...process.env, OPENKEY_BIOMETRIC_RETENTION_TEST_CHILD: '1', NODE_ENV: 'test', TEE_MODE: 'development' },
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
  let directory: string;
  let prisma: PrismaClient;
  let sweeper: typeof Sweeper;
  let consent: typeof Consent;
  const DAY = 86_400_000;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'openkey-biometric-retention-'));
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
    const { createPrismaClient } = await import('@openkey/db');
    prisma = createPrismaClient({ connectionString: `pglite:${directory}` });
    sweeper = await import('../services/biometric-retention-sweeper');
    consent = await import('../services/biometrics-consent');
  }, 120_000);

  // Every pass scans every account, so each test starts from an empty ledger (deleting the account cascades).
  afterEach(async () => {
    await prisma.verification.deleteMany({ where: { identifier: { startsWith: 'biometric:' } } });
    await prisma.user.deleteMany({ where: { id: { startsWith: 'retention-user-' } } });
  });

  afterAll(async () => {
    await prisma?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  const context = { surface: 'web', requestOrigin: null };
  /** The default template paths for a voiceprint enrollment. */
  const PATHS = ['biometrics/voiceprint/v1/template.json', 'biometrics/voiceprint/v1/active.json'];

  async function enrolled(input: Partial<Consent.ReleaseInput> = {}) {
    const userId = `retention-user-${randomUUID()}`;
    await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: 'n', emailVerified: true } });
    const release = await release2(prisma, userId, {
      purpose: 'voiceprint_self', signatureMethod: 'openkey_esign_checkbox', processingSurface: 'attested_tee',
      modelId: null, requesterDid: null, requesterName: null, requesterLegalEntity: null, expiresAt: null, ...input,
    }, context);
    return { userId, release, t0: release.createdAt.getTime() };
  }

  // The ledger is ordered by the database clock, then by id. PGlite's clock can stamp two quick inserts with the
  // same instant, which would leave their order to the random id, so every later write waits a couple of ms.
  const spaced = async <T>(write: () => Promise<T>): Promise<T> => { await Bun.sleep(2); return await write(); };
  const append = Object.assign(
    (...args: Parameters<typeof Consent.appendBiometricEvent>) => spaced(() => consent.appendBiometricEvent(...args)),
    { raw: (data: Parameters<PrismaClient['biometricConsentRecord']['create']>[0]['data']) => spaced(() => prisma.biometricConsentRecord.create({ data })) },
  );
  const release2 = (...args: Parameters<typeof Consent.recordRelease>) => spaced(() => consent.recordRelease(...args));

  // The rows one commit appends (`delegation_revoked`, then `template_purged`) can share a PGlite instant too; either
  // order derives the same state, and assertions read them in the order the sweep wrote them.
  const RANK = ['release_granted', 'template_stored', 'delegation_granted', 'consent_withdrawn', 'delegation_revoked', 'template_purged'];
  const ledger = async (userId: string) => (await prisma.biometricConsentRecord.findMany({
    where: { userId }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
  })).map((row, index) => ({ row, index })).sort((a, b) => a.row.createdAt.getTime() - b.row.createdAt.getTime()
    || RANK.indexOf(a.row.eventType) - RANK.indexOf(b.row.eventType)
    || a.index - b.index).map(({ row }) => row);
  const events = async (userId: string) => (await ledger(userId)).map((r) => r.eventType);

  type Call = Parameters<Sweeper.PurgeNodeTemplate>[0];
  function node(behaviour: (call: Call) => ReturnType<Sweeper.PurgeNodeTemplate> = async (call) => ({
    deletedPaths: call.paths, remainingTombstones: 0,
  })) {
    const calls: Call[] = [];
    const revocations: Array<{ userId: string; delegationCids: string[]; reason: string }> = [];
    const notices: Array<{ userId: string; releaseId: string; purgeDeadline: Date }> = [];
    return {
      calls,
      revocations,
      notices,
      deps: (now: number, extra: Partial<Sweeper.BiometricRetentionDeps> = {}): Sweeper.BiometricRetentionDeps => ({
        now: () => new Date(now),
        env: {},
        purgeNodeTemplate: async (call) => { calls.push(call); return await behaviour(call); },
        revokeActiveDelegations: async (params) => { revocations.push(params); },
        notifyAnnualReview: async (params) => { notices.push(params); },
        ...extra,
      }),
    };
  }

  describe('constants and configuration', () => {
    test('explicit retention constants', () => {
      expect(sweeper.DAY_MS).toBe(86_400_000);
      expect(sweeper.POST_PURPOSE_GRACE_MS).toBe(30 * DAY);
      expect(sweeper.DEFAULT_INACTIVITY_RETENTION_MS).toBe(365 * DAY);
      expect(sweeper.MAX_INACTIVITY_RETENTION_MS).toBe(730 * DAY);
      expect(sweeper.ANNUAL_REVIEW_INTERVAL_MS).toBe(365 * DAY);
      expect(sweeper.ANNUAL_REVIEW_GRACE_MS).toBe(45 * DAY);
      expect(sweeper.DEFAULT_SWEEP_INTERVAL_MS).toBe(15 * 60_000);
      expect(sweeper.FIRST_PASS_DELAY_MS).toBe(45_000);
    });

    test('the inactivity period is clamped to (0, 730 days]', () => {
      expect(sweeper.resolveInactivityRetentionMs()).toBe(365 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(600 * DAY)).toBe(600 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(730 * DAY)).toBe(730 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(900 * DAY)).toBe(730 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(Number.POSITIVE_INFINITY)).toBe(365 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(0)).toBe(365 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(-5)).toBe(365 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(Number.NaN)).toBe(365 * DAY);
      // Below one millisecond floors to zero: the default applies, never an immediate purge.
      expect(sweeper.resolveInactivityRetentionMs(0.5)).toBe(365 * DAY);
      expect(sweeper.resolveInactivityRetentionMs(1.5)).toBe(1);
    });

    test('template paths default to the two paths a voiceprint can be at, or BIOMETRIC_TEMPLATE_PATHS', async () => {
      const { userId } = await enrolled();
      const release = (await ledger(userId))[0]!;
      expect(sweeper.defaultTemplatePaths(release, {})).toEqual(PATHS);
      expect(sweeper.defaultTemplatePaths(release, { BIOMETRIC_TEMPLATE_PATHS: ' {type}/v2/active.json , {type}/ ,' }))
        .toEqual(['voiceprint/v2/active.json', 'voiceprint/']);
    });

    test('no ledger rows: a clean no-op pass', async () => {
      const mock = node();
      const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(Date.now() + 1000 * DAY));
      expect(report).toEqual({
        usersScanned: 0, reviewNoticesSent: 0, purgesSucceeded: 0, purgesFailed: 0, skippedAlreadyPurged: 0, actions: [],
      });
      expect(mock.calls).toEqual([]);
    });

    test('with no node configured, a due purge fails closed and writes nothing', async () => {
      const { userId, t0 } = await enrolled();
      await append(prisma, (await ledger(userId))[0]!, {
        eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context,
      });
      const purge = sweeper.defaultPurgeNodeTemplate({});
      const report = await sweeper.runBiometricRetentionSweepOnce(prisma, { now: () => new Date(t0 + DAY), env: {}, purgeNodeTemplate: purge });
      expect(report.purgesFailed).toBe(1);
      expect(report.actions[0]!.errorCode).toBe('biometric_purge_unconfigured');
      expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn']);
    });

    test('open delegations with no revocation endpoint configured: the ledger rows are the revocation', async () => {
      const { userId, release, t0 } = await enrolled({
        purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
      });
      await append(prisma, release, {
        eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-unrevoked',
      });
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const mock = node();
      // No `revokeActiveDelegations` and no TINYCLOUD_BIOMETRIC_REVOKE_URL.
      const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + DAY, { revokeActiveDelegations: undefined }));
      expect(report).toMatchObject({ purgesSucceeded: 1, purgesFailed: 0 });
      expect(report.actions).toEqual([{
        userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: ['bafy-unrevoked'], deletedPaths: PATHS,
      }]);
      expect(await events(userId)).toEqual([
        'release_granted', 'delegation_granted', 'consent_withdrawn', 'delegation_revoked', 'template_purged',
      ]);
    });

    test('the default erasure: nothing stored means no node call; a stored template with no node fails closed', async () => {
      const unenrolled = await enrolled();
      await append(prisma, unenrolled.release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const stored = await enrolled();
      await append(prisma, stored.release, { eventType: 'template_stored', signatureMethod: 'openkey_session', context });
      await append(prisma, stored.release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      // No purgeNodeTemplate, no TINYCLOUD_BIOMETRIC_PURGE_URL and no TINYCLOUD_BIOMETRICS_NODE_URL.
      const deps = { now: () => new Date(Math.max(unenrolled.t0, stored.t0) + DAY), env: {}, revokeActiveDelegations: async () => undefined };
      expect(await sweeper.purgeBiometricsForAccountDeletion(prisma, unenrolled.userId, deps)).toEqual({
        status: 'purged', action: { userId: unenrolled.userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: [], deletedPaths: [] },
      });
      expect(await events(unenrolled.userId)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged']);
      const error = await sweeper.purgeBiometricsForAccountDeletion(prisma, stored.userId, deps).then(() => null, (e) => e);
      expect(error).toBeInstanceOf(sweeper.BiometricRetentionError);
      expect(error.code).toBe('biometric_purge_failed');
      expect(await events(stored.userId)).toEqual(['release_granted', 'template_stored', 'consent_withdrawn']);
    });

    test('the purge row records the node the template was on and its answer', async () => {
      const ownNode = await enrolled();
      await append(prisma, ownNode.release, {
        eventType: 'template_stored', signatureMethod: 'openkey_session', context, storageHost: 'https://node.example.org',
      });
      await append(prisma, ownNode.release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const tinycloud = await enrolled();
      await append(prisma, tinycloud.release, { eventType: 'template_stored', signatureMethod: 'openkey_session', context });
      await append(prisma, tinycloud.release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const unenrolled = await enrolled();
      await append(prisma, unenrolled.release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const mock = node(async (call) => (call.userId === tinycloud.userId
        ? { deletedPaths: [], remainingTombstones: 0, outcome: 'absent' as const }
        : { deletedPaths: call.paths, remainingTombstones: 0 }));
      const at = Math.max(ownNode.t0, tinycloud.t0, unenrolled.t0) + DAY;
      expect((await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(at))).purgesSucceeded).toBe(3);

      // The delete goes to the node the ledger names.
      expect(mock.calls.find((call) => call.userId === ownNode.userId)?.storageHost).toBe('https://node.example.org');
      expect(mock.calls.find((call) => call.userId === tinycloud.userId)?.storageHost).toBeNull();
      const purgeRow = async (userId: string) => (await ledger(userId)).find((row) => row.eventType === 'template_purged');
      expect(await purgeRow(ownNode.userId)).toMatchObject({ storageHost: 'https://node.example.org', storageOutcome: 'deleted' });
      expect(await purgeRow(tinycloud.userId)).toMatchObject({ storageHost: null, storageOutcome: 'absent' });
      expect(await purgeRow(unenrolled.userId)).toMatchObject({ storageHost: null, storageOutcome: 'not_stored' });
      // The receipt carries them.
      const receipt = consent.buildReceipt((await purgeRow(ownNode.userId))!);
      expect(receipt.record).toMatchObject({ storageHost: 'https://node.example.org', storageOutcome: 'deleted' });
    });

    test('a failed delete on the owner\'s node records nothing (fails closed)', async () => {
      const { userId, release, t0 } = await enrolled();
      await append(prisma, release, {
        eventType: 'template_stored', signatureMethod: 'openkey_session', context, storageHost: 'https://node.example.org',
      });
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const mock = node(async () => { throw new Error('node unreachable'); });
      const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + DAY));
      expect(report).toMatchObject({ purgesSucceeded: 0, purgesFailed: 1 });
      expect(await events(userId)).toEqual(['release_granted', 'template_stored', 'consent_withdrawn']);
    });

    test('no open delegations: no revocation endpoint is needed', async () => {
      const { userId, release, t0 } = await enrolled();
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const mock = node();
      const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + DAY, { revokeActiveDelegations: undefined }));
      expect(report.purgesSucceeded).toBe(1);
      expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged']);
    });

    test('no review notifier configured: fails closed, records no notice, starts no 45-day clock', async () => {
      const { userId, release, t0 } = await enrolled();
      const mock = node();
      const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 365 * DAY, {
        inactivityRetentionMs: 730 * DAY, notifyAnnualReview: undefined,
      }));
      expect(report).toMatchObject({ reviewNoticesSent: 0, purgesFailed: 1 });
      expect(report.actions).toEqual([{ userId, trigger: 'annual_necessity_review', delegationCidsRevoked: [], errorCode: 'biometric_review_notice_failed' }]);
      expect(await prisma.verification.count({ where: { identifier: `biometric:annual-review:${userId}:${release.id}` } })).toBe(0);
      // With no notice recorded, nothing is purged 45 days on: only the inactivity deadline applies.
      const later = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 411 * DAY, {
        inactivityRetentionMs: 730 * DAY, notifyAnnualReview: undefined,
      }));
      expect(later.purgesSucceeded).toBe(0);
      expect(mock.calls).toEqual([]);
      expect(await events(userId)).toEqual(['release_granted']);
    });
  });

  test('trigger 1: a withdrawal purges at once, revoking open delegations first; a second pass is a no-op', async () => {
    const { userId, release, t0 } = await enrolled({
      purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
    });
    await append(prisma, release, {
      eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-open',
    });
    await append(prisma, release, {
      eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-closed',
    });
    await append(prisma, release, {
      eventType: 'delegation_revoked', signatureMethod: 'openkey_session', context, delegationCid: 'bafy-closed',
    });
    const withdrawal = await append(prisma, release, {
      eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context,
    });
    const mock = node();
    const now = withdrawal.createdAt.getTime() + 1000;
    expect(now - t0).toBeLessThan(DAY);

    const first = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(now));
    expect(first).toMatchObject({ usersScanned: 1, purgesSucceeded: 1, purgesFailed: 0, reviewNoticesSent: 0 });
    expect(first.actions).toEqual([{
      userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: ['bafy-open'], deletedPaths: PATHS,
    }]);
    expect(mock.revocations).toEqual([{ userId, delegationCids: ['bafy-open'], reason: 'withdrawal_or_deletion' }]);
    expect(mock.calls).toEqual([{
      userId, ownerDid: null, space: 'biometrics', paths: PATHS, reason: 'withdrawal_or_deletion', templateStored: false,
      storageHost: null,
    }]);
    const rows = await ledger(userId);
    expect(rows.map((r) => r.eventType)).toEqual([
      'release_granted', 'delegation_granted', 'delegation_granted', 'delegation_revoked', 'consent_withdrawn',
      'delegation_revoked', 'template_purged',
    ]);
    const revoked = rows[5]!;
    const purged = rows[6]!;
    expect(revoked).toMatchObject({ delegationCid: 'bafy-open', signatureMethod: 'openkey_retention_sweeper', surface: 'system' });
    expect(purged).toMatchObject({
      signatureMethod: 'openkey_retention_sweeper', surface: 'system', requestOrigin: null, purpose: 'voiceprint_app_match',
    });
    expect(purged.createdAt.getTime()).toBeGreaterThanOrEqual(withdrawal.createdAt.getTime());

    const second = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(now + DAY));
    expect(second).toEqual({
      usersScanned: 1, reviewNoticesSent: 0, purgesSucceeded: 0, purgesFailed: 0, skippedAlreadyPurged: 1, actions: [],
    });
    expect(mock.calls).toHaveLength(1);
    expect(await ledger(userId)).toHaveLength(7);
  });

  test('a new release after a purge starts a new enrollment on its own schedule', async () => {
    const { userId, release, t0 } = await enrolled();
    await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    const mock = node();
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + DAY))).purgesSucceeded).toBe(1);
    // A second release on the same account: a second enrollment in the same ledger.
    const second = await release2(prisma, userId, {
      purpose: 'voiceprint_self', signatureMethod: 'openkey_esign_checkbox', processingSurface: 'on_device',
      modelId: null, requesterDid: null, requesterName: null, requesterLegalEntity: null, expiresAt: null,
    }, context);
    const t1 = second.createdAt.getTime();
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t1 + 364 * DAY));
    expect(report).toMatchObject({ purgesSucceeded: 0, skippedAlreadyPurged: 0 });
    const due = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t1 + 365 * DAY));
    expect(due.actions).toEqual([{ userId, trigger: 'inactivity_cap', delegationCidsRevoked: [], deletedPaths: PATHS }]);
    expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged', 'release_granted', 'template_purged']);
  });

  test('trigger 2: purged 30 days after the release expires, not before', async () => {
    const now = Date.now();
    const { userId, t0 } = await enrolled({ expiresAt: new Date(now + 10 * DAY) });
    const expiresAt = (await ledger(userId))[0]!.expiresAt!.getTime();
    const mock = node();

    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 39 * DAY))).purgesSucceeded).toBe(0);
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(expiresAt + 30 * DAY - 1))).purgesSucceeded).toBe(0);
    expect(await events(userId)).toEqual(['release_granted']);

    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 40 * DAY + 1000));
    expect(report.actions).toEqual([{ userId, trigger: 'purpose_ended', delegationCidsRevoked: [], deletedPaths: PATHS }]);
    expect(await events(userId)).toEqual(['release_granted', 'template_purged']);
  });

  test('trigger 2: a release for an app with no expiry ends with its last delegation', async () => {
    const { userId, release } = await enrolled({
      purpose: 'voiceprint_peer_match', requesterDid: 'did:web:peer.example', requesterName: 'Peer',
    });
    const delegation = await append(prisma, release, {
      eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-peer',
    });
    const revoked = await append(prisma, delegation, {
      eventType: 'delegation_revoked', signatureMethod: 'openkey_session', context, delegationCid: 'bafy-peer',
    });
    const ended = revoked.createdAt.getTime();
    const mock = node();
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(ended + 30 * DAY - 1))).purgesSucceeded).toBe(0);
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(ended + 30 * DAY));
    expect(report.actions).toEqual([{ userId, trigger: 'purpose_ended', delegationCidsRevoked: [], deletedPaths: PATHS }]);
  });

  test('trigger 3: 12 months unused by default, configurable up to the 24-month cap', async () => {
    const mock = node();
    const a = await enrolled();
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(a.t0 + 364 * DAY))).purgesSucceeded).toBe(0);
    const due = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(a.t0 + 365 * DAY));
    expect(due.actions).toEqual([{ userId: a.userId, trigger: 'inactivity_cap', delegationCidsRevoked: [], deletedPaths: PATHS }]);
    await prisma.user.delete({ where: { id: a.userId } });

    // 600 days configured: the annual review notice goes out at 365 days, and its 45-day deadline is ignored here
    // by never recording it, so only the inactivity deadline applies.
    const b = await enrolled();
    const noReview = { getAnnualReviewNoticedAt: async () => null, recordAnnualReviewNotice: async () => {}, notifyAnnualReview: async () => {} };
    const at599 = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(b.t0 + 599 * DAY, { inactivityRetentionMs: 600 * DAY, ...noReview }));
    expect(at599.purgesSucceeded).toBe(0);
    const at600 = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(b.t0 + 600 * DAY, { inactivityRetentionMs: 600 * DAY, ...noReview }));
    expect(at600.actions).toEqual([{ userId: b.userId, trigger: 'inactivity_cap', delegationCidsRevoked: [], deletedPaths: PATHS }]);
    await prisma.user.delete({ where: { id: b.userId } });

    // 900 days requested: clamped to 730.
    expect(sweeper.resolveInactivityRetentionMs(900 * DAY)).toBe(730 * DAY);
    const c = await enrolled();
    const deps = (at: number) => mock.deps(at, { inactivityRetentionMs: 900 * DAY, ...noReview });
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, deps(c.t0 + 729 * DAY))).purgesSucceeded).toBe(0);
    const at730 = await sweeper.runBiometricRetentionSweepOnce(prisma, deps(c.t0 + 730 * DAY));
    expect(at730.actions).toEqual([{ userId: c.userId, trigger: 'inactivity_cap', delegationCidsRevoked: [], deletedPaths: PATHS }]);
  });

  test('trigger 3: a recorded use restarts the inactivity clock', async () => {
    const mock = node();
    const { userId, release, t0 } = await enrolled();
    await sweeper.recordBiometricTemplateUse(prisma, userId, release.id, new Date(t0 + 200 * DAY));
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 400 * DAY))).purgesSucceeded).toBe(0);
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 565 * DAY));
    expect(report.actions[0]?.trigger).toBe('inactivity_cap');
  });

  test('trigger 4: an annual review notice, then purge 45 days later unless used', async () => {
    const mock = node();
    const notices: Array<{ userId: string; releaseId: string; purgeDeadline: Date }> = [];
    const deps = (at: number) => mock.deps(at, {
      inactivityRetentionMs: 730 * DAY,
      notifyAnnualReview: async (params) => { notices.push(params); },
    });
    const { userId, release, t0 } = await enrolled();

    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, deps(t0 + 364 * DAY))).reviewNoticesSent).toBe(0);
    const noticeAt = t0 + 365 * DAY;
    const first = await sweeper.runBiometricRetentionSweepOnce(prisma, deps(noticeAt));
    expect(first).toMatchObject({ reviewNoticesSent: 1, purgesSucceeded: 0 });
    expect(notices).toEqual([{ userId, releaseId: release.id, purgeDeadline: new Date(noticeAt + 45 * DAY) }]);
    const marker = await prisma.verification.findFirst({ where: { identifier: `biometric:annual-review:${userId}:${release.id}` } });
    expect(marker?.value).toBe(new Date(noticeAt).toISOString());
    expect(marker?.userId).toBe(userId);

    // The notice is sent once.
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, deps(noticeAt + DAY))).reviewNoticesSent).toBe(0);
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, deps(noticeAt + 44 * DAY))).purgesSucceeded).toBe(0);
    expect(await events(userId)).toEqual(['release_granted']);

    const due = await sweeper.runBiometricRetentionSweepOnce(prisma, deps(noticeAt + 45 * DAY));
    expect(due.actions).toEqual([{ userId, trigger: 'annual_necessity_review', delegationCidsRevoked: [], deletedPaths: PATHS }]);
    expect(await events(userId)).toEqual(['release_granted', 'template_purged']);
    expect(notices).toHaveLength(1);
  });

  test('trigger 4: a use after the notice answers it; the review restarts from that use', async () => {
    const mock = node();
    const deps = (at: number) => mock.deps(at, { inactivityRetentionMs: 730 * DAY });
    const { userId, release, t0 } = await enrolled();
    const noticeAt = t0 + 365 * DAY;
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, deps(noticeAt))).reviewNoticesSent).toBe(1);
    await sweeper.recordBiometricTemplateUse(prisma, userId, release.id, new Date(noticeAt + 10 * DAY));
    expect((await sweeper.runBiometricRetentionSweepOnce(prisma, deps(noticeAt + 45 * DAY))).purgesSucceeded).toBe(0);
    // The next review is due a year after that use.
    const next = await sweeper.runBiometricRetentionSweepOnce(prisma, deps(noticeAt + 10 * DAY + 365 * DAY));
    expect(next.reviewNoticesSent).toBe(1);
    expect(await events(userId)).toEqual(['release_granted']);
  });

  test('a failed notice is not recorded, so it is retried', async () => {
    const mock = node();
    const { userId, release, t0 } = await enrolled();
    const failing = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 365 * DAY, {
      inactivityRetentionMs: 730 * DAY, notifyAnnualReview: async () => { throw new Error('mail down'); },
    }));
    expect(failing.reviewNoticesSent).toBe(0);
    expect(failing.purgesFailed).toBe(1);
    expect(failing.actions).toEqual([{ userId, trigger: 'annual_necessity_review', delegationCidsRevoked: [], errorCode: 'biometric_review_notice_failed' }]);
    expect(await prisma.verification.count({ where: { identifier: `biometric:annual-review:${userId}:${release.id}` } })).toBe(0);
    const retried = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 366 * DAY, { inactivityRetentionMs: 730 * DAY }));
    expect(retried.reviewNoticesSent).toBe(1);
  });

  test('the earliest deadline wins: purpose end + 30 days before 12 months of inactivity', async () => {
    const { userId, t0 } = await enrolled({ expiresAt: new Date(Date.now() + 100 * DAY) });
    const expiresAt = (await ledger(userId))[0]!.expiresAt!.getTime();
    const mock = node();
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(expiresAt + 30 * DAY));
    expect(expiresAt + 30 * DAY).toBeLessThan(t0 + 365 * DAY);
    expect(report.actions).toEqual([{ userId, trigger: 'purpose_ended', delegationCidsRevoked: [], deletedPaths: PATHS }]);
  });

  test('a failed or incomplete node purge leaves the ledger untouched; the next pass retries and succeeds', async () => {
    const { userId, release, t0 } = await enrolled({
      purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
    });
    await append(prisma, release, {
      eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-retry',
    });
    await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    const before = await events(userId);

    const rejecting = node(async () => { throw new Error('node unavailable'); });
    const failed = await sweeper.runBiometricRetentionSweepOnce(prisma, rejecting.deps(t0 + DAY));
    expect(failed).toMatchObject({ purgesFailed: 1, purgesSucceeded: 0 });
    expect(failed.actions).toEqual([{
      userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: ['bafy-retry'], errorCode: 'biometric_purge_failed',
    }]);
    // Nothing is appended until the node confirms erasure.
    expect(await events(userId)).toEqual(before);

    const residual = node(async (call) => ({ deletedPaths: call.paths, remainingTombstones: 2 }));
    const partial = await sweeper.runBiometricRetentionSweepOnce(prisma, residual.deps(t0 + DAY));
    expect(partial.actions[0]?.errorCode).toBe('biometric_purge_residual');
    expect(await events(userId)).toEqual(before);

    const revokeFails = node();
    const noRevoke = await sweeper.runBiometricRetentionSweepOnce(prisma, revokeFails.deps(t0 + DAY, {
      revokeActiveDelegations: async () => { throw new Error('node refused'); },
    }));
    expect(noRevoke.actions[0]?.errorCode).toBe('biometric_delegation_revoke_failed');
    expect(revokeFails.calls).toEqual([]);
    expect(await events(userId)).toEqual(before);

    const healthy = node();
    const ok = await sweeper.runBiometricRetentionSweepOnce(prisma, healthy.deps(t0 + DAY));
    expect(ok).toMatchObject({ purgesSucceeded: 1, purgesFailed: 0 });
    expect(await events(userId)).toEqual([...before, 'delegation_revoked', 'template_purged']);
  });

  test('concurrent passes purge once', async () => {
    const { userId, release, t0 } = await enrolled();
    await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    const mock = node();
    const reports = await Promise.all([
      sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + DAY)),
      sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + DAY)),
    ]);
    expect(reports.reduce((n, r) => n + r.purgesSucceeded, 0)).toBe(1);
    expect((await events(userId)).filter((e) => e === 'template_purged')).toHaveLength(1);
  });

  test('an expired delegation ended on its own: it is not sent for revocation nor recorded as revoked', async () => {
    const { userId, release, t0 } = await enrolled({
      purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
    });
    const expired = await append.raw({
      ...release, id: randomUUID(), eventType: 'delegation_granted', signatureMethod: 'passkey', delegationCid: 'bafy-expired',
      expiresAt: new Date(t0 + 2 * DAY), createdAt: undefined, requesterTerms: undefined, familyConsent: undefined,
    });
    await append(prisma, release, {
      eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-live',
    });
    await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    expect(expired.expiresAt!.getTime()).toBeLessThan(t0 + 3 * DAY);
    const mock = node();
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 3 * DAY));
    expect(report.actions).toEqual([{ userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: ['bafy-live'], deletedPaths: PATHS }]);
    expect(mock.revocations).toEqual([{ userId, delegationCids: ['bafy-live'], reason: 'withdrawal_or_deletion' }]);
    const rows = await ledger(userId);
    expect(rows.filter((r) => r.eventType === 'delegation_revoked').map((r) => r.delegationCid)).toEqual(['bafy-live']);
    expect(rows.at(-1)!.eventType).toBe('template_purged');
  });

  test('only expired delegations: no revocation endpoint is needed', async () => {
    const { userId, release, t0 } = await enrolled({
      purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
    });
    await append.raw({
      ...release, id: randomUUID(), eventType: 'delegation_granted', signatureMethod: 'passkey', delegationCid: 'bafy-expired',
      expiresAt: new Date(t0 + DAY), createdAt: undefined, requesterTerms: undefined, familyConsent: undefined,
    });
    await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    const mock = node();
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(t0 + 2 * DAY, { revokeActiveDelegations: undefined }));
    expect(report.actions).toEqual([{ userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: [], deletedPaths: PATHS }]);
    expect(await events(userId)).toEqual(['release_granted', 'delegation_granted', 'consent_withdrawn', 'template_purged']);
  });

  test('a delegation granted while the node erased is caught at commit: nothing appended, the next pass revokes it', async () => {
    const { userId, release, t0 } = await enrolled({
      purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
    });
    await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    let raced = false;
    const racing = node(async (call) => {
      if (!raced) {
        raced = true;
        await append(prisma, release, {
          eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-late',
        });
      }
      return { deletedPaths: call.paths, remainingTombstones: 0 };
    });
    const first = await sweeper.runBiometricRetentionSweepOnce(prisma, racing.deps(t0 + DAY));
    expect(first.actions).toEqual([{ userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: [], errorCode: 'biometric_purge_superseded' }]);
    expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn', 'delegation_granted']);

    const second = await sweeper.runBiometricRetentionSweepOnce(prisma, racing.deps(t0 + DAY));
    expect(second.actions).toEqual([{ userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: ['bafy-late'], deletedPaths: PATHS }]);
    expect(racing.revocations).toEqual([{ userId, delegationCids: ['bafy-late'], reason: 'withdrawal_or_deletion' }]);
    expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn', 'delegation_granted', 'delegation_revoked', 'template_purged']);
  });

  test('a new release granted while the node erased is caught at commit: the next pass follows the new release', async () => {
    const { userId, release, t0 } = await enrolled();
    await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    const racing = node(async (call) => {
      await release2(prisma, userId, {
        purpose: 'voiceprint_self', signatureMethod: 'openkey_esign_checkbox', processingSurface: 'on_device',
        modelId: null, requesterDid: null, requesterName: null, requesterLegalEntity: null, expiresAt: null,
      }, context);
      return { deletedPaths: call.paths, remainingTombstones: 0 };
    });
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, racing.deps(t0 + DAY));
    expect(report.actions[0]?.errorCode).toBe('biometric_purge_superseded');
    expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn', 'release_granted']);
  });

  test('accounts run a few at a time: one slow node does not hold up the others', async () => {
    const slow = await enrolled();
    const fast = await enrolled();
    for (const { userId } of [slow, fast]) {
      const release = (await ledger(userId))[0]!;
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    }
    let release!: () => void;
    const held = new Promise<void>((resolve) => { release = resolve; });
    const finished: string[] = [];
    const mock = node(async (call) => {
      if (call.userId === slow.userId) await held;
      finished.push(call.userId);
      if (call.userId === fast.userId) release();
      return { deletedPaths: call.paths, remainingTombstones: 0 };
    });
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(Math.max(slow.t0, fast.t0) + DAY, { concurrency: 2 }));
    expect(report.purgesSucceeded).toBe(2);
    expect(finished).toEqual([fast.userId, slow.userId]);
    // Reported in account order regardless of finishing order.
    expect(report.actions.map((a) => a.userId)).toEqual([slow.userId, fast.userId].sort());
  });

  test('turning the kill switch off stops a pass between accounts', async () => {
    const a = await enrolled();
    const b = await enrolled();
    for (const { userId } of [a, b]) {
      const release = (await ledger(userId))[0]!;
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
    }
    const env: Record<string, string | undefined> = {};
    const mock = node(async (call) => {
      env.OPENKEY_BIOMETRIC_RETENTION_SWEEP = 'off';
      return { deletedPaths: call.paths, remainingTombstones: 0 };
    });
    const report = await sweeper.runBiometricRetentionSweepOnce(prisma, mock.deps(Math.max(a.t0, b.t0) + DAY, { env, concurrency: 1 }));
    expect(report.purgesSucceeded).toBe(1);
    expect(mock.calls).toHaveLength(1);
    const [first, second] = [a.userId, b.userId].sort();
    expect((await events(first!)).at(-1)).toBe('template_purged');
    expect((await events(second!)).at(-1)).toBe('consent_withdrawn');
  });

  describe('account deletion', () => {
    test('an account with no biometric records: a no-op with no network call', async () => {
      const userId = `retention-user-${randomUUID()}`;
      await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: 'n', emailVerified: true } });
      const unused = async () => { throw new Error('unused'); };
      const deps = { env: {}, purgeNodeTemplate: unused, revokeActiveDelegations: unused };
      expect(await sweeper.purgeBiometricsForAccountDeletion(prisma, userId, deps)).toEqual({ status: 'none' });
      expect(await sweeper.hasPendingBiometricEnrollment(prisma, userId)).toBe(false);
    });

    test('an already purged enrollment: a no-op with no network call', async () => {
      const { userId, release } = await enrolled();
      await append(prisma, release, { eventType: 'template_purged', signatureMethod: 'openkey_session', context });
      const unused = async () => { throw new Error('unused'); };
      expect(await sweeper.purgeBiometricsForAccountDeletion(prisma, userId, { env: {}, purgeNodeTemplate: unused }))
        .toEqual({ status: 'none' });
    });

    test('an enrollment: revokes, erases and records the purge, then the account deletes', async () => {
      const { userId, release } = await enrolled({
        purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
      });
      await append(prisma, release, {
        eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-delete',
      });
      expect(await sweeper.hasPendingBiometricEnrollment(prisma, userId)).toBe(true);
      const mock = node();
      const result = await sweeper.purgeBiometricsForAccountDeletion(prisma, userId, mock.deps(Date.now()));
      expect(result).toEqual({
        status: 'purged',
        action: { userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: ['bafy-delete'], deletedPaths: PATHS },
      });
      expect(mock.revocations).toEqual([{ userId, delegationCids: ['bafy-delete'], reason: 'withdrawal_or_deletion' }]);
      expect(await events(userId)).toEqual(['release_granted', 'delegation_granted', 'delegation_revoked', 'template_purged']);
      expect(await sweeper.hasPendingBiometricEnrollment(prisma, userId)).toBe(false);
      await prisma.user.delete({ where: { id: userId } });
      expect(await ledger(userId)).toEqual([]);
    });

    test('a failed erasure throws and appends nothing, so the deletion is refused', async () => {
      const { userId } = await enrolled();
      const failing = node(async () => { throw new Error('node unavailable'); });
      const error = await sweeper.purgeBiometricsForAccountDeletion(prisma, userId, failing.deps(Date.now())).then(() => null, (e) => e);
      expect(error).toBeInstanceOf(sweeper.BiometricRetentionError);
      expect(error.code).toBe('biometric_purge_failed');
      expect(await events(userId)).toEqual(['release_granted']);
      expect(await sweeper.hasPendingBiometricEnrollment(prisma, userId)).toBe(true);
    });

    test('the deletion route erases first and re-checks under the user row lock', async () => {
      const source = await readFile(join(root, 'apps/api/src/routes/account.ts'), 'utf8');
      const purge = source.indexOf('await purgeBiometricsForAccountDeletion(prisma, user.id)');
      const transaction = source.indexOf('appleTokens = await prisma.$transaction');
      const recheck = source.indexOf("if (await hasPendingBiometricEnrollment(tx, user.id)) return 'BIOMETRICS';");
      const remove = source.indexOf('await tx.user.delete({ where: { id: user.id } })');
      expect(purge).toBeGreaterThan(0);
      expect(purge).toBeLessThan(transaction);
      expect(recheck).toBeGreaterThan(source.indexOf('FOR UPDATE', transaction));
      expect(recheck).toBeLessThan(remove);
    });
  });

  describe('the node erasure HTTP contract', () => {
    type Route = { purge: () => Response; head: (path: string) => Response; revoke?: (body: any) => Response };
    let route: Route;
    const requests: Array<{ method: string; path: string; auth: string | null; body: unknown }> = [];
    let server: ReturnType<typeof Bun.serve>;
    let base: string;

    beforeAll(() => {
      server = Bun.serve({
        port: 0,
        async fetch(request) {
          const url = new URL(request.url);
          const body = request.method === 'POST' ? await request.json() : null;
          requests.push({ method: request.method, path: url.pathname, auth: request.headers.get('authorization'), body });
          if (request.method === 'POST' && url.pathname === '/node/purge') return route.purge();
          if (request.method === 'POST' && url.pathname === '/node/revoke' && route.revoke) return route.revoke(body);
          if (request.method === 'HEAD' && url.pathname.startsWith('/node/objects/')) return route.head(url.pathname);
          return new Response(null, { status: 500 });
        },
      });
      base = `http://127.0.0.1:${server.port}/node/`;
    });
    afterAll(() => server?.stop(true));

    const params: Call = { userId: 'u', ownerDid: 'did:key:z6Mk', space: 'biometrics', paths: PATHS, reason: 'inactivity_cap', storageHost: null };
    const gone = () => new Response(null, { status: 404 });
    const confirmed = () => Response.json({ deletedPaths: PATHS, remainingTombstones: 0 });
    const client = () => sweeper.createHttpBiometricPurgeClient({ baseUrl: base, token: 'node-token' });
    const rejects = async (code: string) => {
      const error = await client()(params).then(() => null, (e) => e);
      expect(error).toBeInstanceOf(sweeper.BiometricRetentionError);
      expect(error.code).toBe(code);
    };

    test('erases, then confirms each path segment-encoded answers 404 or 410', async () => {
      requests.length = 0;
      route = { purge: confirmed, head: gone };
      expect(await client()(params)).toEqual({ deletedPaths: PATHS, remainingTombstones: 0 });
      expect(requests).toEqual([
        { method: 'POST', path: '/node/purge', auth: 'Bearer node-token', body: { userId: 'u', ownerDid: 'did:key:z6Mk', space: 'biometrics', paths: PATHS, reason: 'inactivity_cap' } },
        ...PATHS.map((path) => ({ method: 'HEAD', path: `/node/objects/biometrics/${path}`, auth: 'Bearer node-token', body: null })),
      ]);
      expect(sweeper.encodeObjectPath('voice print/v1//a b.json')).toBe('voice%20print/v1/a%20b.json');
    });

    test('POST /purge answering 410 Gone is verified cleanly', async () => {
      route = { purge: () => new Response(null, { status: 410 }), head: () => new Response(null, { status: 410 }) };
      expect(await client()(params)).toEqual({ deletedPaths: [], remainingTombstones: 0 });
    });

    test('POST /purge answering 404 fails closed: a missing endpoint is not an erasure', async () => {
      route = { purge: () => new Response(null, { status: 404 }), head: gone };
      await rejects('biometric_purge_failed');
    });

    test('fails closed on residual tombstones, a stored path, or any other answer', async () => {
      route = { purge: () => Response.json({ deletedPaths: PATHS, remainingTombstones: 1 }), head: gone };
      await rejects('biometric_purge_residual');
      route = { purge: confirmed, head: () => new Response(null, { status: 200 }) };
      await rejects('biometric_purge_residual');
      route = { purge: confirmed, head: () => new Response(null, { status: 503 }) };
      await rejects('biometric_purge_unconfirmed');
      route = { purge: () => Response.json({ ok: true }), head: gone };
      await rejects('biometric_purge_unconfirmed');
      route = { purge: () => Response.json([1]), head: gone };
      await rejects('biometric_purge_unconfirmed');
      route = { purge: () => new Response(null, { status: 204 }), head: gone };
      await rejects('biometric_purge_failed');
      route = { purge: () => new Response('no', { status: 500 }), head: gone };
      await rejects('biometric_purge_failed');
      route = { purge: () => new Response(null, { status: 302, headers: { location: 'http://127.0.0.1:1/' } }), head: gone };
      await rejects('biometric_purge_failed');
    });

    test('drives a sweep end to end through TINYCLOUD_BIOMETRIC_PURGE_URL', async () => {
      const { userId, release, t0 } = await enrolled();
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const env = { TINYCLOUD_BIOMETRIC_PURGE_URL: base };
      const sweep = () => sweeper.runBiometricRetentionSweepOnce(prisma, { now: () => new Date(t0 + DAY), env });

      route = { purge: confirmed, head: () => new Response(null, { status: 200 }) };
      expect((await sweep()).actions[0]?.errorCode).toBe('biometric_purge_residual');
      expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn']);

      // A 404 from POST /purge (a misrouted proxy or a missing endpoint) leaves the ledger untouched.
      route = { purge: () => new Response(null, { status: 404 }), head: gone };
      expect((await sweep()).actions[0]?.errorCode).toBe('biometric_purge_failed');
      expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn']);

      route = { purge: () => new Response(null, { status: 410 }), head: gone };
      const ok = await sweep();
      expect(ok.actions).toEqual([{ userId, trigger: 'withdrawal_or_deletion', delegationCidsRevoked: [], deletedPaths: [] }]);
      expect(await events(userId)).toEqual(['release_granted', 'consent_withdrawn', 'template_purged']);
    });

    test('with TINYCLOUD_BIOMETRIC_PURGE_URL a stored template is also deleted, and its key destroyed, with the owner\'s key', async () => {
      const { userId, release, t0 } = await enrolled();
      await append(prisma, release, { eventType: 'template_stored', signatureMethod: 'openkey_session', context, storageOutcome: 'own_key' });
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      // The endpoint answers for the entries, but there is no managed key to destroy the voiceprint's key with.
      route = { purge: confirmed, head: gone };
      const pass = await sweeper.runBiometricRetentionSweepOnce(prisma, {
        now: () => new Date(t0 + DAY), env: { TINYCLOUD_BIOMETRIC_PURGE_URL: base },
      });
      expect(pass.actions[0]?.errorCode).toBe('biometric_purge_failed');
      expect(await events(userId)).toEqual(['release_granted', 'template_stored', 'consent_withdrawn']);
    });

    test('revokes through TINYCLOUD_BIOMETRIC_REVOKE_URL, failing closed unless every CID is confirmed', async () => {
      const { userId, release, t0 } = await enrolled({
        purpose: 'voiceprint_app_match', requesterDid: 'did:web:app.example', requesterName: 'App',
      });
      await append(prisma, release, {
        eventType: 'delegation_granted', signatureMethod: 'passkey', context, delegationCid: 'bafy-http',
      });
      await append(prisma, release, { eventType: 'consent_withdrawn', signatureMethod: 'openkey_session', context });
      const env = { TINYCLOUD_BIOMETRIC_PURGE_URL: base, TINYCLOUD_BIOMETRIC_REVOKE_URL: base, TINYCLOUD_BIOMETRIC_REVOKE_TOKEN: 'revoke-token' };
      const sweep = () => sweeper.runBiometricRetentionSweepOnce(prisma, { now: () => new Date(t0 + DAY), env });
      const before = await events(userId);

      requests.length = 0;
      route = { purge: confirmed, head: gone, revoke: () => Response.json({ revoked: [] }) };
      expect((await sweep()).actions[0]?.errorCode).toBe('biometric_delegation_revoke_failed');
      expect(requests.map((r) => r.path)).toEqual(['/node/revoke']);
      expect(await events(userId)).toEqual(before);

      route = { purge: confirmed, head: gone, revoke: () => new Response(null, { status: 404 }) };
      expect((await sweep()).actions[0]?.errorCode).toBe('biometric_delegation_revoke_failed');
      expect(await events(userId)).toEqual(before);

      requests.length = 0;
      route = { purge: confirmed, head: gone, revoke: (body) => Response.json({ revoked: body.delegationCids }) };
      expect((await sweep()).purgesSucceeded).toBe(1);
      expect(requests[0]).toEqual({
        method: 'POST', path: '/node/revoke', auth: 'Bearer revoke-token',
        body: { userId, delegationCids: ['bafy-http'], reason: 'withdrawal_or_deletion' },
      });
      expect(await events(userId)).toEqual([...before, 'delegation_revoked', 'template_purged']);
    });

    test('sends the review notice through BIOMETRIC_ANNUAL_REVIEW_WEBHOOK_URL, recording it only on a 2xx', async () => {
      const notices: Array<{ body: any; auth: string | null }> = [];
      let status = 503;
      const hook = Bun.serve({
        port: 0,
        async fetch(request) {
          notices.push({ body: await request.json(), auth: request.headers.get('authorization') });
          return new Response(null, { status });
        },
      });
      try {
        const { userId, release, t0 } = await enrolled();
        const env = { BIOMETRIC_ANNUAL_REVIEW_WEBHOOK_URL: `http://127.0.0.1:${hook.port}/review`, BIOMETRIC_ANNUAL_REVIEW_WEBHOOK_TOKEN: 'hook' };
        const sweep = () => sweeper.runBiometricRetentionSweepOnce(prisma, { now: () => new Date(t0 + 365 * DAY), env, inactivityRetentionMs: 730 * DAY });
        const marker = () => prisma.verification.count({ where: { identifier: `biometric:annual-review:${userId}:${release.id}` } });

        expect((await sweep()).actions[0]?.errorCode).toBe('biometric_review_notice_failed');
        expect(await marker()).toBe(0);
        status = 202;
        expect((await sweep()).reviewNoticesSent).toBe(1);
        expect(await marker()).toBe(1);
        expect(notices.at(-1)).toEqual({
          auth: 'Bearer hook',
          body: { userId, releaseId: release.id, purgeDeadline: new Date(t0 + 410 * DAY).toISOString() },
        });
      } finally {
        hook.stop(true);
      }
    });
  });

  test('the startup hook respects the kill switch and never overlaps passes', async () => {
    const source = await readFile(join(root, 'apps/api/src/index.ts'), 'utf8');
    expect(source).toContain("if (process.env.NODE_ENV !== 'test') startBiometricRetentionSweep(authPrisma);");
    expect(sweeper.biometricRetentionSweepEnabled({})).toBe(true);
    expect(sweeper.biometricRetentionSweepEnabled({ OPENKEY_BIOMETRIC_RETENTION_SWEEP: 'off' })).toBe(false);
    // Starting twice keeps one set of timers; stopping clears them (the first pass is 45 seconds out, so none runs).
    const stop = sweeper.startBiometricRetentionSweep(prisma, { purgeNodeTemplate: async () => { throw new Error('unused'); } });
    sweeper.startBiometricRetentionSweep(prisma);
    stop();
  });
}
