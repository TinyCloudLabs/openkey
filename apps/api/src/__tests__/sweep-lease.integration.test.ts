// Concurrency and crash-recovery tests for DB-level sweep leases (`sweep_lease`) across all six
// background sweeps in `apps/api/src/index.ts`. Runs in an isolated child process on PGlite, and on
// real Postgres when OPENKEY_TEST_POSTGRES_URL is set (with two separate PrismaClient connection pools
// simulating two concurrent `openkey-api` CVMs).
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { Client } from 'pg';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { privateKeyToAccount } from 'viem/accounts';
import { createPrismaClient, Prisma, type PrismaClient } from '@openkey/db';
import {
  canonicalTimelockReceipt,
  createTeeClient,
  macTimelockReceipt,
  seal,
  TIMELOCK_RECEIPT_KEY_PATH,
} from '@openkey/tee';
import { withSweepLease, SWEEP_LEASE_NAMES } from '../services/sweep-lease';
import { runReviewerCleanup, type ReviewerCleanupAdapter } from '../services/reviewer-cleanup';
import {
  setTinyCloudBootstrapExecutorForTests,
  setTinyCloudBootstrapProbeForTests,
  TINYCLOUD_BOOTSTRAP_VERSION,
} from '../services/tinycloud-bootstrap';
import { sweepTinyCloudBootstrapOnce } from '../services/tinycloud-bootstrap-sweep';
import { originProvisionAuthority, storedProvisionAuthority } from '../services/provision-authority';
import { stopAllRenewalLeasesOnce } from '../services/renewal-lease-sweep';
import { revokePendingRecord, sweepRevokePendingOnce } from '../services/native-delegation/revoke-pending';
import { runKeyExportSweep } from '../services/key-export-sweep';
import type { ExportMail } from '../services/key-export-notifications';
import {
  DAY_MS,
  runBiometricRetentionSweepOnce,
  type BiometricRetentionDeps,
} from '../services/biometric-retention-sweeper';
import { appendBiometricEvent, recordRelease } from '../services/biometrics-consent';
import { createSealingContext } from '../services/key-sealing';
import { signManagedKey } from '../services/managed-key-signing';

const root = resolve(import.meta.dir, '../../../..');
const postgresUrl = process.env.OPENKEY_TEST_POSTGRES_URL;
const backend = process.env.OPENKEY_SWEEP_LEASE_TEST_CHILD;

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

if (!backend) {
  for (const engine of ['pglite', 'postgres'] as const) {
    test.skipIf(engine === 'postgres' && !postgresUrl)(
      `sweep leases across concurrent instances (${engine})`,
      async () => {
        const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
          cwd: root,
          env: {
            ...process.env,
            OPENKEY_SWEEP_LEASE_TEST_CHILD: engine,
            NODE_ENV: 'test',
            TEE_MODE: 'development',
            BETTER_AUTH_URL: 'https://api.openkey.test',
            BETTER_AUTH_SECRET: 'sweep-lease-isolated-test-secret-not-for-prod',
            WEBAUTHN_RP_ID: 'openkey.test',
            WEBAUTHN_ORIGIN: 'https://openkey.test',
            CORS_ORIGIN: 'https://openkey.test',
            RESEND_API_KEY: '',
            TINYCLOUD_BOOTSTRAP_HOST: 'https://node.tinycloud.xyz',
            TINYCLOUD_BOOTSTRAP_ON_SIGN: '',
            TINYCLOUD_BOOTSTRAP_SWEEP: '',
            OPENKEY_BIOMETRIC_RETENTION_SWEEP: '',
            OPENKEY_KEY_EXPORT_SWEEP: '',
            OPENKEY_RENEWAL_LEASES: 'stop',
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
      },
      300_000,
    );
  }
} else {
  const databaseName = `sweep_lease_${randomBytes(6).toString('hex')}`;
  let directory: string | undefined;
  let admin: Client | undefined;
  let cvmA: PrismaClient;
  let cvmB: PrismaClient;
  const tee = createTeeClient();

  beforeAll(async () => {
    const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort();

    if (backend === 'postgres') {
      if (!postgresUrl) throw new Error('OPENKEY_TEST_POSTGRES_URL is required');
      admin = new Client({ connectionString: postgresUrl });
      await admin.connect();
      await admin.query(`CREATE DATABASE "${databaseName}"`);
      const target = new URL(postgresUrl);
      target.pathname = `/${databaseName}`;
      const migrationClient = new Client({ connectionString: target.toString() });
      await migrationClient.connect();
      try {
        for (const migration of migrations) {
          await migrationClient.query(
            await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'),
          );
        }
      } finally {
        await migrationClient.end();
      }
      process.env.DATABASE_URL = target.toString();
      cvmA = createPrismaClient({ connectionString: target.toString() });
      cvmB = createPrismaClient({ connectionString: target.toString() });
    } else {
      directory = await mkdtemp(join(tmpdir(), 'openkey-sweep-lease-'));
      const database = new PGlite(directory);
      try {
        for (const migration of migrations) {
          await database.exec(
            await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'),
          );
        }
      } finally {
        await database.close();
      }
      const url = `pglite:${directory}`;
      process.env.DATABASE_URL = url;
      cvmA = createPrismaClient({ connectionString: url });
      cvmB = createPrismaClient({ connectionString: url });
    }
  }, 120_000);

  afterAll(async () => {
    setTinyCloudBootstrapExecutorForTests();
    setTinyCloudBootstrapProbeForTests();
    await cvmA?.$disconnect();
    await cvmB?.$disconnect();
    if (directory) await rm(directory, { recursive: true, force: true });
    if (admin) {
      await admin.query(`DROP DATABASE IF EXISTS "${databaseName}" WITH (FORCE)`).catch(() => undefined);
      await admin.end();
    }
  });

  beforeEach(async () => {
    setTinyCloudBootstrapExecutorForTests();
    setTinyCloudBootstrapProbeForTests();
    await cvmA.$executeRawUnsafe('DELETE FROM "sweep_lease"');
    await cvmA.reviewerCleanup.deleteMany();
    await cvmA.tinyCloudBootstrapState.deleteMany();
    await cvmA.renewalLease.deleteMany();
    await cvmA.approvalRequest.deleteMany();
    await cvmA.tinyCloudNativeStepUpDelegation.deleteMany();
    await cvmA.tinyCloudNativeRequest.deleteMany();
    await cvmA.tinyCloudNativeStepUp.deleteMany();
    await cvmA.tinyCloudNativeGrant.deleteMany();
    await cvmA.oauthClient.deleteMany();
    await cvmA.verification.deleteMany();
    await cvmA.user.deleteMany();
  });

  async function seedManagedAccount(prefix: string) {
    const userId = `${prefix}-user-${randomUUID()}`;
    const email = `${userId}@example.test`;
    const privateKey = `0x${randomBytes(32).toString('hex')}` as `0x${string}`;
    const wallet = privateKeyToAccount(privateKey);
    const sealingContext = createSealingContext();
    const sealedBlob = await seal(privateKey, await tee.deriveKey(`openkey/key/${sealingContext}`));
    await cvmA.user.create({
      data: { id: userId, email, name: prefix, emailVerified: true, autoSignEnabled: true },
    });
    const key = await cvmA.ethereumKey.create({
      data: {
        id: `${prefix}-key-${randomUUID()}`,
        userId,
        address: wallet.address,
        publicKey: wallet.address,
        keyType: 'MANAGED',
        isCanonicalTinyCloud: true,
        sealedBlob,
        sealingContext,
        label: 'Main',
      },
    });
    return { userId, email, key, wallet, privateKey };
  }

  describe('withSweepLease primitive', () => {
    test('allows only one of 10 concurrent contenders across two instances, then releases for the next pass', async () => {
      const entered = deferred();
      const release = deferred();
      let executions = 0;

      const contenders = Array.from({ length: 10 }, (_, index) => {
        const db = index % 2 === 0 ? cvmA : cvmB;
        return withSweepLease(db, 'key_export', async () => {
          executions += 1;
          entered.resolve();
          await release.promise;
          return index;
        });
      });

      await entered.promise;
      // Let remaining contenders hit the DB while the winner holds the lease.
      await delay(50);
      release.resolve();

      const results = await Promise.all(contenders);
      const acquired = results.filter((result) => result.acquired);
      const skipped = results.filter((result) => !result.acquired);
      expect(executions).toBe(1);
      expect(acquired).toHaveLength(1);
      expect(skipped).toHaveLength(9);

      const next = await withSweepLease(cvmB, 'key_export', async () => 'ok');
      expect(next).toEqual({ acquired: true, value: 'ok' });
    });

    test('distinct sweep lease names run concurrently without blocking each other', async () => {
      const firstEntered = deferred();
      const firstRelease = deferred();

      const first = withSweepLease(cvmA, SWEEP_LEASE_NAMES[0], async () => {
        firstEntered.resolve();
        await firstRelease.promise;
        return 'first';
      });
      await firstEntered.promise;

      const second = await withSweepLease(cvmB, SWEEP_LEASE_NAMES[1], async () => 'second');
      expect(second).toEqual({ acquired: true, value: 'second' });

      firstRelease.resolve();
      expect(await first).toEqual({ acquired: true, value: 'first' });
    });

    test('releases the lease even when work throws and allows immediate retry', async () => {
      await expect(
        withSweepLease(cvmA, 'reviewer_cleanup', async () => {
          throw new Error('boom');
        }),
      ).rejects.toThrow('boom');

      const rows = await cvmA.$queryRaw<Array<{ leaseUntil: Date | null }>>`
        SELECT "leaseUntil" FROM "sweep_lease" WHERE "name" = 'reviewer_cleanup'
      `;
      expect(rows).toHaveLength(1);
      expect(rows[0]!.leaseUntil).toBeNull();

      const next = await withSweepLease(cvmB, 'reviewer_cleanup', async () => 'recovered');
      expect(next).toEqual({ acquired: true, value: 'recovered' });
    });

    test('blocks while another owner holds an unexpired lease and takes over after crash expiry', async () => {
      await cvmA.$executeRaw`
        INSERT INTO "sweep_lease" ("name", "ownerId", "acquiredAt", "heartbeatAt", "leaseUntil")
        VALUES ('tinycloud_bootstrap', 'crashed-cvm', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '60 seconds')
      `;

      const blocked = await withSweepLease(cvmB, 'tinycloud_bootstrap', async () => 'should-not-run');
      expect(blocked).toEqual({ acquired: false });

      await cvmA.$executeRaw`
        UPDATE "sweep_lease"
           SET "leaseUntil" = clock_timestamp() - interval '1 second'
         WHERE "name" = 'tinycloud_bootstrap'
      `;

      let observedOwner = '';
      const recovered = await withSweepLease(cvmB, 'tinycloud_bootstrap', async (lease) => {
        observedOwner = lease.ownerId;
        return 'taken-over';
      });
      expect(recovered).toEqual({ acquired: true, value: 'taken-over' });
      expect(observedOwner).not.toBe('crashed-cvm');
    });

    test('heartbeat keeps the lease alive beyond initial TTL and releases cleanly on completion', async () => {
      const entered = deferred();
      const release = deferred();

      const holder = withSweepLease(
        cvmA,
        'renewal_lease_stop',
        async (lease) => {
          entered.resolve();
          await release.promise;
          return lease.lost;
        },
        { leaseTtlMs: 250, heartbeatMs: 60 },
      );

      await entered.promise;
      await delay(380);
      // Initial 250ms TTL has elapsed, yet heartbeat kept the lease alive.
      const challenger = await withSweepLease(cvmB, 'renewal_lease_stop', async () => 'stole-it');
      expect(challenger).toEqual({ acquired: false });

      release.resolve();
      expect(await holder).toEqual({ acquired: true, value: false });

      const after = await withSweepLease(cvmB, 'renewal_lease_stop', async () => 'clean-next');
      expect(after).toEqual({ acquired: true, value: 'clean-next' });
    });

    test('fences a holder whose lease was taken over so finally never clears the new owner', async () => {
      const entered = deferred();
      const release = deferred();
      let lostDuringWork = false;
      let abortedDuringWork = false;

      const holder = withSweepLease(
        cvmA,
        'biometric_retention',
        async (lease) => {
          entered.resolve();
          await release.promise;
          lostDuringWork = lease.lost;
          abortedDuringWork = lease.signal.aborted;
          return 'finished';
        },
        { leaseTtlMs: 300, heartbeatMs: 50, ownerId: 'owner-a' },
      );

      await entered.promise;
      await cvmB.$executeRaw`
        UPDATE "sweep_lease"
           SET "ownerId" = 'owner-b',
               "leaseUntil" = clock_timestamp() + interval '60 seconds'
         WHERE "name" = 'biometric_retention'
      `;

      // Wait for at least two heartbeat intervals so owner-a observes lease loss.
      await delay(180);
      release.resolve();

      expect(await holder).toEqual({ acquired: true, value: 'finished' });
      expect(lostDuringWork).toBe(true);
      expect(abortedDuringWork).toBe(true);

      const row = await cvmB.$queryRaw<Array<{ ownerId: string; leaseUntil: Date | null }>>`
        SELECT "ownerId", "leaseUntil" FROM "sweep_lease" WHERE "name" = 'biometric_retention'
      `;
      expect(row).toHaveLength(1);
      expect(row[0]!.ownerId).toBe('owner-b');
      expect(row[0]!.leaseUntil).not.toBeNull();
    });

    test('fails closed when the database lacks $queryRaw', async () => {
      await expect(
        withSweepLease({} as PrismaClient, 'key_export', async () => 'never'),
      ).rejects.toThrow('$queryRaw');
    });
  });

  describe('all six sweeps under two-CVM concurrency', () => {
    test('1. runReviewerCleanup runs wipe exactly once across two concurrent CVMs', async () => {
      const past = new Date(Date.now() - 60_000);
      const cleanupId = randomUUID();
      await cvmA.reviewerCleanup.create({
        data: {
          id: cleanupId,
          store: 'apple',
          ownerUserId: 'reviewer-owner',
          address: '0x0000000000000000000000000000000000000001',
          spaceId: `tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:applications`,
          nodeHost: 'https://node.tinycloud.xyz',
          sealedBlob: 'sealed-reviewer-blob',
          sealingContext: null,
          retiredAt: past,
          tombstoneUntil: past,
          retryAt: past,
        },
      });

      const wipeEntered = deferred();
      const wipeRelease = deferred();
      let wipeCalls = 0;
      let emptyCalls = 0;

      const adapter: ReviewerCleanupAdapter = {
        completeEnumeration: true,
        wipe: async () => {
          wipeCalls += 1;
          wipeEntered.resolve();
          await wipeRelease.promise;
        },
        empty: async () => {
          emptyCalls += 1;
          return true;
        },
      };

      const passA = runReviewerCleanup(cvmA, adapter);
      await wipeEntered.promise;
      const passB = runReviewerCleanup(cvmB, adapter);
      await delay(50);
      wipeRelease.resolve();
      await Promise.all([passA, passB]);

      expect(wipeCalls).toBe(1);
      expect(emptyCalls).toBe(1);
      const row = await cvmA.reviewerCleanup.findUniqueOrThrow({ where: { id: cleanupId } });
      expect(row.attempts).toBe(1);
      expect(row.completedAt).not.toBeNull();
      expect(row.sealedBlob).toBeNull();
    });

    test('2. sweepTinyCloudBootstrapOnce claims and heals once across two concurrent CVMs', async () => {
      const acct = await seedManagedAccount('bootstrap');
      const authority = storedProvisionAuthority(originProvisionAuthority('https://tinycloud.chat'));
      await cvmA.tinyCloudBootstrapState.create({
        data: {
          id: `bs-${randomUUID()}`,
          userId: acct.userId,
          keyId: acct.key.id,
          address: acct.wallet.address,
          chainId: 1,
          tinycloudHost: 'https://node.tinycloud.xyz',
          bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION,
          status: 'failed',
          failureCode: 'tinycloud_bootstrap_node_timeout',
          failureReason: 'timeout',
          checkedAt: new Date(Date.now() - 10 * 60_000),
          sweepAttempts: 0,
          authority,
        },
      });

      const execEntered = deferred();
      const execRelease = deferred();
      let execCalls = 0;
      let unsealCalls = 0;

      setTinyCloudBootstrapProbeForTests(async () => undefined);
      setTinyCloudBootstrapExecutorForTests(async () => {
        execCalls += 1;
        execEntered.resolve();
        await execRelease.promise;
      });

      const resolveKey = async () => {
        unsealCalls += 1;
        return acct.privateKey;
      };

      const passA = sweepTinyCloudBootstrapOnce({ prisma: cvmA, resolveKey });
      await execEntered.promise;
      const passB = sweepTinyCloudBootstrapOnce({ prisma: cvmB, resolveKey });
      await delay(50);
      execRelease.resolve();
      const [summaryA, summaryB] = await Promise.all([passA, passB]);

      expect(execCalls).toBe(1);
      expect(unsealCalls).toBe(1);
      expect(summaryA).toEqual({
        candidates: 1,
        claimed: 1,
        healed: 1,
        still_failed: 0,
        skipped: 0,
        reaped: 0,
      });
      expect(summaryB).toEqual({
        candidates: 0,
        claimed: 0,
        healed: 0,
        still_failed: 0,
        skipped: 0,
      });
    });

    test('3. stopAllRenewalLeasesOnce revokes once with zero spurious contention across two CVMs', async () => {
      const acct = await seedManagedAccount('renewal');
      const leaseCid = `bafkr4i${'a'.repeat(52)}`;
      await cvmA.renewalLease.create({
        data: {
          leaseCid,
          userId: acct.userId,
          sessionId: null,
          approvalRequestId: null,
          ownerDid: `did:pkh:eip155:1:${acct.wallet.address}`,
          originalCid: `bafkr4ioriginal${'b'.repeat(44)}`,
          nodeOrigin: 'https://node.tinycloud.xyz',
          nodeDid: 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi',
          renewerDid: 'did:key:z6MkgWpiYdQV8pAr3dtHLdQsoZR3wF5wsS7fpkzAuX6q1PZj',
          leaseLifetimeSeconds: 3600,
          approvedAt: new Date(),
          leaseExpiresAt: new Date(Date.now() + 3_600_000),
          grantSiwe: 'test grant',
          admittedAt: new Date(),
        },
      });

      const entered = deferred();
      const release = deferred();
      let fetchCalls = 0;

      const deps = {
        signManaged: signManagedKey,
        now: () => new Date(),
        seal: async (plaintext: string) => plaintext,
        open: async (sealedText: string) => sealedText,
        fetch: (async () => {
          fetchCalls += 1;
          entered.resolve();
          await release.promise;
          return new Response('{}', { status: 200 });
        }) as unknown as typeof fetch,
      };

      const passA = stopAllRenewalLeasesOnce(cvmA, deps);
      await entered.promise;
      const passB = stopAllRenewalLeasesOnce(cvmB, deps);
      await delay(50);
      release.resolve();
      const [reportA, reportB] = await Promise.all([passA, passB]);

      expect(fetchCalls).toBe(1);
      expect(reportA).toEqual({ users: 1, stopped: 1, walletRequired: 0, notStopped: 0 });
      expect(reportB).toEqual({ users: 0, stopped: 0, walletRequired: 0, notStopped: 0 });
    });

    test('4. sweepRevokePendingOnce revokes pending request and step-up delegation once across two CVMs', async () => {
      const acct = await seedManagedAccount('revoke-pending');
      const clientId = `client-${randomUUID()}`;
      const grantId = `grant-${randomUUID()}`;
      const stepUpId = `stepup-${randomUUID()}`;
      const appId = 'xyz.tinycloud.explorer';
      const soon = new Date(Date.now() + 600_000);

      await cvmA.oauthClient.create({
        data: {
          id: `oauth-${randomUUID()}`,
          clientId,
          name: 'Test Native App',
          redirectUris: ['myapp://callback'],
          scopes: ['openid', 'tinycloud:delegation'],
          contacts: [],
          public: true,
          tokenEndpointAuthMethod: 'none',
        },
      });
      await cvmA.tinyCloudNativeGrant.create({
        data: {
          id: grantId,
          userId: acct.userId,
          clientId,
          consentId: 'consent-1',
          consentGeneration: 1n,
          keyId: acct.key.id,
          address: acct.wallet.address,
          sessionDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
          sessionJwk: { kty: 'OKP', crv: 'Ed25519', x: 'test' },
          sessionJkt: 'jkt-1',
          spaceId: 'space-1',
          approvedPermissions: [],
          ttlSeconds: 3600,
          tinycloudHost: 'https://node.tinycloud.xyz',
          absoluteExpiresAt: soon,
        },
      });
      await cvmA.tinyCloudNativeStepUp.create({
        data: {
          id: stepUpId,
          grantId,
          appId,
          approvedPermissions: [],
          status: 'REVOKED',
          revokedAt: new Date(),
          revokedReason: 'app_revoked',
        },
      });
      await cvmA.tinyCloudNativeStepUpDelegation.create({
        data: {
          id: `sud-${randomUUID()}`,
          grantId,
          appId,
          delegationCid: `bafy-stepup-del-${randomUUID()}`,
          tinycloudHost: 'https://node.tinycloud.xyz',
          address: acct.wallet.address,
          siweDomain: 'openkey.so',
          expiresAt: soon,
          revokeRequestedAt: new Date(),
        },
      });
      await cvmA.tinyCloudNativeRequest.create({
        data: {
          id: `req-${randomUUID()}`,
          clientId,
          redirectUri: 'myapp://callback',
          state: 'a'.repeat(32),
          codeChallenge: 'b'.repeat(43),
          scopes: ['tinycloud:delegation'],
          sessionDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
          sessionJwk: { kty: 'OKP', crv: 'Ed25519', x: 'test' },
          sessionJkt: 'jkt-1',
          requestedPermissions: [],
          ttlSeconds: 300,
          requestUriExpiresAt: soon,
          expiresAt: soon,
          kind: 'STEPUP',
          grantId,
          appId,
          userId: acct.userId,
          status: 'DENIED',
          delegation: revokePendingRecord(
            {
              delegationCid: `bafy-req-del-${randomUUID()}`,
              tinycloudHost: 'https://node.tinycloud.xyz',
              address: acct.wallet.address,
              grantId,
              appId,
              expiresAt: soon.toISOString(),
            },
            'openkey.so',
          ),
        },
      });

      const firstEntered = deferred();
      const firstRelease = deferred();
      let revokeCalls = 0;

      const deps = {
        signManaged: signManagedKey,
        now: () => new Date(),
        host: {
          revokeDelegation: async () => {
            revokeCalls += 1;
            if (revokeCalls === 1) {
              firstEntered.resolve();
              await firstRelease.promise;
            }
            return { ok: true, status: 200 };
          },
        },
      };

      const passA = sweepRevokePendingOnce(cvmA, deps);
      await firstEntered.promise;
      const passB = sweepRevokePendingOnce(cvmB, deps);
      await delay(50);
      firstRelease.resolve();
      const [reportA, reportB] = await Promise.all([passA, passB]);

      expect(revokeCalls).toBe(2);
      expect(reportA).toEqual({ pending: 0, revoked: 2, expired: 0 });
      expect(reportB).toEqual({ pending: 0, revoked: 0, expired: 0 });
      expect(await cvmA.tinyCloudNativeStepUpDelegation.count()).toBe(0);
    });

    test('5. runKeyExportSweep sends reminder, unlock, and completion emails once with one cancel token each', async () => {
      const hourMs = 60 * 60 * 1000;
      const dayMs = 24 * hourMs;

      async function seedExport(opts: { ageMs: number; status: 'PENDING_TIMELOCK' | 'COMPLETED' }) {
        const acct = await seedManagedAccount('kx');
        const exportId = `exp_${randomUUID().replace(/-/g, '')}`;
        const requestedAt = new Date(Date.now() - opts.ageMs);
        const unlockAt = new Date(requestedAt.getTime() + dayMs);
        const claimExpiresAt = new Date(unlockAt.getTime() + dayMs);
        const receipt = canonicalTimelockReceipt({
          v: 1,
          exportId,
          userId: acct.userId,
          keyId: acct.key.id,
          assetType: 'ETHEREUM',
          keyAddress: acct.wallet.address,
          requestedAt: requestedAt.toISOString(),
          initialAlertSentAt: requestedAt.toISOString(),
          initialAlertMessageId: 'msg_seed',
          unlockAt: unlockAt.toISOString(),
          claimExpiresAt: claimExpiresAt.toISOString(),
          requestFactors: ['passkey:seeded', 'email_otp'],
        });
        const mac = macTimelockReceipt(await tee.deriveKey(TIMELOCK_RECEIPT_KEY_PATH), receipt);
        await cvmA.$transaction(async (tx) => {
          await tx.$executeRawUnsafe('SET LOCAL session_replication_role = replica');
          await tx.keyExportRequest.create({
            data: {
              id: exportId,
              userId: acct.userId,
              keyId: acct.key.id,
              keyAddress: acct.wallet.address,
              status: opts.status,
              requestedAt,
              unlockAt,
              claimExpiresAt,
              requestFactor1: 'passkey:seeded',
              requestFactor2: 'email_otp',
              timelockReceiptPayload: receipt,
              timelockReceiptMac: mac,
              initialAlertSentAt: requestedAt,
              initialAlertMessageId: 'msg_seed',
              ...(opts.status === 'COMPLETED' ? { claimedAt: new Date(Date.now() - hourMs) } : {}),
            },
          });
        });
        return exportId;
      }

      const remindId = await seedExport({ ageMs: 13 * hourMs, status: 'PENDING_TIMELOCK' });
      const readyId = await seedExport({ ageMs: 25 * hourMs, status: 'PENDING_TIMELOCK' });
      const doneId = await seedExport({ ageMs: 25 * hourMs, status: 'COMPLETED' });

      const firstMailEntered = deferred();
      const firstMailRelease = deferred();
      const mails: ExportMail[] = [];

      const makeDeps = (db: PrismaClient) => ({
        db,
        tee,
        rp: { rpID: 'openkey.test', origin: 'https://openkey.test' },
        mailer: async (mail: ExportMail) => {
          mails.push(mail);
          if (mails.length === 1) {
            firstMailEntered.resolve();
            await firstMailRelease.promise;
          }
          return { id: `msg_${randomUUID()}` };
        },
      });

      const passA = runKeyExportSweep(makeDeps(cvmA));
      await firstMailEntered.promise;
      const passB = runKeyExportSweep(makeDeps(cvmB));
      await delay(50);
      firstMailRelease.resolve();
      const [reportA, reportB] = await Promise.all([passA, passB]);

      expect(reportA).toEqual({
        stuckCancelled: 0,
        reminders: 1,
        unlocked: 1,
        unlockAlerts: 1,
        completionAlerts: 1,
        expired: 0,
        pruned: 0,
      });
      expect(reportB).toEqual({
        stuckCancelled: 0,
        reminders: 0,
        unlocked: 0,
        unlockAlerts: 0,
        completionAlerts: 0,
        expired: 0,
        pruned: 0,
      });
      expect(mails.map((m) => m.idempotencyKey).sort()).toEqual([
        `export-done-${doneId}`,
        `export-reminder-${remindId}`,
        `export-unlock-${readyId}`,
      ]);
      expect(await cvmA.keyExportCancelToken.count({ where: { purpose: 'reminder_12h' } })).toBe(1);
      expect(await cvmA.keyExportCancelToken.count({ where: { purpose: 'unlock_24h' } })).toBe(1);
    });

    test('6. runBiometricRetentionSweepOnce sends annual review notice and purges once across two CVMs', async () => {
      const ctx = { surface: 'web', requestOrigin: null };
      const noticeUser = await seedManagedAccount('bio-notice');
      const purgeUser = await seedManagedAccount('bio-purge');

      const noticeRelease = await recordRelease(
        cvmA,
        noticeUser.userId,
        {
          purpose: 'voiceprint_self',
          signatureMethod: 'openkey_esign_checkbox',
          processingSurface: 'attested_tee',
          modelId: null,
          requesterDid: null,
          requesterName: null,
          requesterLegalEntity: null,
          expiresAt: null,
        },
        ctx,
      );
      const purgeRelease = await recordRelease(
        cvmA,
        purgeUser.userId,
        {
          purpose: 'voiceprint_self',
          signatureMethod: 'openkey_esign_checkbox',
          processingSurface: 'attested_tee',
          modelId: null,
          requesterDid: null,
          requesterName: null,
          requesterLegalEntity: null,
          expiresAt: null,
        },
        ctx,
      );
      await appendBiometricEvent(cvmA, purgeRelease, {
        eventType: 'consent_withdrawn',
        signatureMethod: 'openkey_session',
        context: ctx,
      });

      const simulatedNow = new Date(
        Math.max(noticeRelease.createdAt.getTime(), purgeRelease.createdAt.getTime()) + 366 * DAY_MS,
      );

      const entered = deferred();
      const release = deferred();
      let notifyCalls = 0;
      let purgeCalls = 0;

      const deps: BiometricRetentionDeps = {
        now: () => simulatedNow,
        env: {},
        concurrency: 1,
        inactivityRetentionMs: 730 * DAY_MS,
        notifyAnnualReview: async () => {
          notifyCalls += 1;
          entered.resolve();
          await release.promise;
        },
        revokeActiveDelegations: async () => undefined,
        purgeNodeTemplate: async ({ paths }) => {
          purgeCalls += 1;
          return { deletedPaths: paths, remainingTombstones: 0 };
        },
      };

      const passA = runBiometricRetentionSweepOnce(cvmA, deps);
      await entered.promise;
      const passB = runBiometricRetentionSweepOnce(cvmB, deps);
      await delay(50);
      release.resolve();
      const [reportA, reportB] = await Promise.all([passA, passB]);

      expect(notifyCalls).toBe(1);
      expect(purgeCalls).toBe(1);
      expect(reportA).toMatchObject({
        usersScanned: 2,
        reviewNoticesSent: 1,
        purgesSucceeded: 1,
        purgesFailed: 0,
        skippedAlreadyPurged: 0,
      });
      expect(reportB).toEqual({
        usersScanned: 0,
        reviewNoticesSent: 0,
        purgesSucceeded: 0,
        purgesFailed: 0,
        skippedAlreadyPurged: 0,
        actions: [],
      });
    });
  });

  test('revoke-pending clear/later predicates never overwrite an already cleared delegation record', async () => {
    const acct = await seedManagedAccount('rp-fence');
    const clientId = `client-${randomUUID()}`;
    const grantId = `grant-${randomUUID()}`;
    const soon = new Date(Date.now() + 600_000);
    await cvmA.oauthClient.create({
      data: {
        id: `oauth-${randomUUID()}`,
        clientId,
        name: 'Test Native App',
        redirectUris: ['myapp://callback'],
        scopes: ['openid', 'tinycloud:delegation'],
        contacts: [],
        public: true,
        tokenEndpointAuthMethod: 'none',
      },
    });
    await cvmA.tinyCloudNativeGrant.create({
      data: {
        id: grantId,
        userId: acct.userId,
        clientId,
        consentId: 'consent-1',
        consentGeneration: 1n,
        keyId: acct.key.id,
        address: acct.wallet.address,
        sessionDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        sessionJwk: { kty: 'OKP', crv: 'Ed25519', x: 'test' },
        sessionJkt: 'jkt-1',
        spaceId: 'space-1',
        approvedPermissions: [],
        ttlSeconds: 3600,
        tinycloudHost: 'https://node.tinycloud.xyz',
        absoluteExpiresAt: soon,
      },
    });
    const record = revokePendingRecord(
      {
        delegationCid: `bafy-race-${randomUUID()}`,
        tinycloudHost: 'https://node.tinycloud.xyz',
        address: acct.wallet.address,
        grantId,
        appId: 'xyz.tinycloud.explorer',
        expiresAt: soon.toISOString(),
      },
      'openkey.so',
    );
    const reqId = `req-${randomUUID()}`;
    await cvmA.tinyCloudNativeRequest.create({
      data: {
        id: reqId,
        clientId,
        redirectUri: 'myapp://callback',
        state: 'a'.repeat(32),
        codeChallenge: 'b'.repeat(43),
        scopes: ['tinycloud:delegation'],
        sessionDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        sessionJwk: { kty: 'OKP', crv: 'Ed25519', x: 'test' },
        sessionJkt: 'jkt-1',
        requestedPermissions: [],
        ttlSeconds: 300,
        requestUriExpiresAt: soon,
        expiresAt: soon,
        kind: 'STEPUP',
        grantId,
        appId: 'xyz.tinycloud.explorer',
        userId: acct.userId,
        status: 'DENIED',
        delegation: record,
      },
    });

    const entered = deferred();
    const release = deferred();
    const failingPass = sweepRevokePendingOnce(cvmA, {
      signManaged: signManagedKey,
      now: () => new Date(),
      host: {
        revokeDelegation: async () => {
          entered.resolve();
          await release.promise;
          return { ok: false, status: 503 };
        },
      },
    });

    await entered.promise;
    // Simulate another worker clearing the record after lease loss before the stale `later` update runs.
    await cvmB.tinyCloudNativeRequest.updateMany({
      where: { id: reqId },
      data: { delegation: Prisma.DbNull },
    });
    release.resolve();
    await failingPass;

    const stored = await cvmA.tinyCloudNativeRequest.findUniqueOrThrow({ where: { id: reqId } });
    expect(stored.delegation).toBeNull();
  });
}
