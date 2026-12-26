// TC-4655: a voiceprint is sealed under its own key, and every way of deleting it destroys that key before the purge is
// recorded. The real ledger, services and session manifests on PGlite, against an in-memory node. Runs in a child
// process, as the other PGlite tests do. The same on a real node: biometrics-voiceprint-key.real-node.test.ts.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { Wallet } from 'ethers';
import { resolve } from 'node:path';
import type { PrismaClient } from '@openkey/db';
import {
  BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH as FORMER_PATH,
  BIOMETRICS_VOICEPRINT_TEMPLATE_PATH as PATH,
} from '../services/biometrics-consent-link';
import {
  createNodeBiometricPurge, purgeBiometricsForAccountDeletion, runBiometricRetentionSweepOnce,
} from '../services/biometric-retention-sweeper';
import { appendBiometricEvent } from '../services/biometrics-consent';
import {
  createTinyCloudBiometricsSpaceWriter, createTinyCloudBiometricsTemplateStore,
} from '../services/biometrics-space-writer';
import * as storageService from '../services/biometrics-space-writer';
import * as retentionService from '../services/biometric-retention-sweeper';
const { ownVoiceprintNodeStatus } = storageService;
const { logFailedPurges } = retentionService;
import { ENROLL_NODE_WRITE_TIMEOUT_MS, ownerDidOf } from '../services/biometrics-consent-link';
import { TEMPLATE_WRITE_LEASE_MS } from '../services/biometrics-template-erasure';
import { NodeEgressError } from '../services/node-egress-gate';
import { buildVoiceprintKeyDeleteSiwe, destroyVoiceprintKey, readVoiceprintNodeInfo } from '../services/biometrics-voiceprint-key';
import { MEMORY_NODE_DID, memoryBiometricsNode, type MemoryBiometricsNode } from './memory-biometrics-node';
import { DELETIONS, embedding, openLedgerDatabase, voiceprintOwners, type VoiceprintOwner, type VoiceprintOwners } from './voiceprint-owners';

if (process.env.OPENKEY_VOICEPRINT_KEY_TEST_CHILD !== '1') {
  test('a voiceprint under its own key, on PGlite', async () => {
    const child = Bun.spawn([process.execPath, 'test', import.meta.path], {
      cwd: resolve(import.meta.dir, '../../../..'),
      env: { ...process.env, OPENKEY_VOICEPRINT_KEY_TEST_CHILD: '1', NODE_ENV: 'test', TEE_MODE: 'development' },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    expect(exitCode, stdout + stderr).toBe(0);
  }, 300_000);
} else {
  let database: Awaited<ReturnType<typeof openLedgerDatabase>>;
  let prisma: PrismaClient;
  let node: MemoryBiometricsNode;
  let owners: VoiceprintOwners;

  beforeAll(async () => {
    database = await openLedgerDatabase();
    prisma = database.prisma;
  }, 120_000);
  afterAll(async () => { await database?.close(); });
  beforeEach(() => {
    node = memoryBiometricsNode();
    const store = createTinyCloudBiometricsTemplateStore(node.deps);
    owners = voiceprintOwners(prisma, { writer: createTinyCloudBiometricsSpaceWriter(node.deps), store: () => store });
  });
  // The sweep scans every account, so each test starts from an empty ledger.
  afterEach(async () => { await prisma.user.deleteMany({}); });

  /** The node holds one owner at a time. */
  async function enrolled(sealing: 'own key' | 'former'): Promise<VoiceprintOwner> {
    const owner = await owners.create();
    if (sealing === 'own key') {
      await owners.enroll(owner, 3);
    } else {
      node.seedFormer();
      await owners.recordFormer(owner);
    }
    node.log.length = 0;
    return owner;
  }
  const refusal = (run: Promise<unknown>) => run.then(() => 'ok', (error) => {
    const { status, body } = error.failure as { status: number; body: { error: string } };
    return `${status} ${body.error}`;
  });

  test('sign-in makes the space, never a voiceprint key without a recording; account deletion leaves none', async () => {
    const owner = await owners.create();
    const writer = createTinyCloudBiometricsSpaceWriter(node.deps);
    await writer.ensureSpace!({ ownerDid: ownerDidOf(owner.key.address), keyRecord: owner.key, storageHost: null });
    expect(await owners.remove(owner, 'account deletion')).toBe(true);
    expect(node.key).toBeNull();
    expect(node.entries.size).toBe(0);
    expect(node.log).not.toContain('key.create');
  });

  test('a recording’s session ends well before its ledger lease, and cancellation while describing the key makes no key', async () => {
    const lifetimes: number[] = [];
    const create = node.deps.createNode!;
    node.deps.createNode = (input) => { lifetimes.push(input.sessionExpirationMs!); return create(input); };
    const controller = new AbortController();
    node.before('key.describe', () => controller.abort(new Error('given up')));
    const owner = await owners.create();
    const writer = createTinyCloudBiometricsSpaceWriter(node.deps);
    await expect(writer.provisionAndStoreTemplate({
      userId: owner.userId, ownerDid: ownerDidOf(owner.key.address), keyRecord: owner.key,
      storageHost: null, signal: controller.signal, space: 'biometrics', path: PATH,
      template: { schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: embedding(3), dim: 64, model_id: 'm', model_version: '1',
        channel_type: 'close_talk', enrolled_speech_secs: 12, consent_record_id: owner.release.id },
    })).rejects.toThrow('given up');
    expect(lifetimes).toEqual([120_000]);
    expect(lifetimes[0]! + ENROLL_NODE_WRITE_TIMEOUT_MS).toBeLessThan(TEMPLATE_WRITE_LEASE_MS);
    expect(node.key).toBeNull();
    expect(node.log).not.toContain('put');
  });

  test('a recording made in the former form during the rollout is deleted along with the new one', async () => {
    const owner = await enrolled('own key');
    node.seedFormer();
    await owners.recordFormer(owner);
    expect(await owners.match(owner, 3)).toBe('409 template_not_enrolled');
    expect(await owners.remove(owner, 'account deletion')).toBe(true);
    expect(node.entries.size).toBe(0);
    expect(node.key?.state).toBe('deleted');
  });

  test('a new voiceprint is sealed under its own key, and matched with it', async () => {
    const owner = await enrolled('own key');
    expect([...node.entries.keys()]).toEqual([PATH]);
    expect(node.entries.get(PATH)).toMatchObject({ keyVersion: 1 });
    expect(node.key).toEqual({ state: 'active', keyVersion: 1 });
    expect(await owners.match(owner, 3)).toEqual({ match: true });
    expect(await owners.match(owner, 11)).toEqual({ match: false });
  });

  test('a former voiceprint is never opened: a match answers as with none', async () => {
    const owner = await enrolled('former');
    expect(await owners.match(owner, 3)).toBe('409 template_not_enrolled');
    expect(node.log).toEqual([]);
    // Nor when the ledger is wrong about it: the session reads only the new path.
    const store = createTinyCloudBiometricsTemplateStore(node.deps);
    expect(await store.readTemplate(owner.key, null)).toBeNull();
  });

  for (const how of DELETIONS) {
    describe(how, () => {
      test('destroys the key, then deletes the voiceprint, then records the purge', async () => {
        const owner = await enrolled('own key');
        const copy = structuredClone(node.entries.get(PATH)!);
        expect(node.open(copy)).not.toBeNull();
        const before = await owners.events(owner);

        expect(await owners.remove(owner, how)).toBe(true);
        expect(node.log).toEqual(['info', 'signIn', 'key.delete', `del ${PATH}`, `del ${FORMER_PATH}`]);
        expect(node.entries.size).toBe(0);
        expect(node.open(copy)).toBeNull();
        const after = await owners.events(owner);
        // Every earlier row is kept.
        expect(after.slice(0, before.length)).toEqual(before);
        expect(after.at(-1)).toBe('template_purged');
        const row = await prisma.biometricConsentRecord.findFirstOrThrow({ where: { userId: owner.userId, eventType: 'template_purged' } });
        expect(row.storageOutcome).toBe('deleted');
      });

      test('works for a person who has only a former voiceprint', async () => {
        const owner = await enrolled('former');
        expect(await owners.remove(owner, how)).toBe(true);
        expect(node.entries.size).toBe(0);
        expect((await owners.events(owner)).at(-1)).toBe('template_purged');
      });

      for (const step of ['key.delete', `del ${PATH}`, `del ${FORMER_PATH}`] as const) {
        test(`${step} not confirmed: no purge is recorded, and repeating finishes it`, async () => {
          const owner = await enrolled('own key');
          node.failOnce(step);
          expect(await owners.remove(owner, how)).toBe(false);
          expect(await owners.events(owner)).not.toContain('template_purged');
          // While the voiceprint is still stored, so is the reason to destroy its key.
          if (step === 'key.delete') expect(node.entries.has(PATH)).toBe(true);

          // The withdrawal itself stands, and only what it left is repeated: the sweep, or the owner's own delete.
          expect(await owners.remove(owner, how === 'withdrawal' ? 'retention sweep' : how)).toBe(true);
          expect((await owners.events(owner)).filter((event) => event === 'template_purged')).toHaveLength(1);
          expect(node.entries.size).toBe(0);
          expect(node.key?.state).toBe('deleted');
        });
      }

      test('works on a locked account', async () => {
        const owner = await enrolled('own key');
        await prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: new Date() } });
        expect(await owners.remove(owner, how)).toBe(true);
        expect(node.key?.state).toBe('deleted');
        expect(node.entries.size).toBe(0);
      });
    });
  }

  test('account deletion run again after it finished: nothing is asked of the node, and nothing changes', async () => {
    const owner = await enrolled('own key');
    expect(await owners.remove(owner, 'account deletion')).toBe(true);
    const events = await owners.events(owner);
    node.log.length = 0;
    expect(await purgeBiometricsForAccountDeletion(prisma, owner.userId)).toEqual({ status: 'none' });
    expect(node.log).toEqual([]);
    expect(await owners.events(owner)).toEqual(events);
  });

  test('account deletion interrupted after the node finished: the next run confirms it again and records it', async () => {
    const owner = await enrolled('own key');
    // The node's work is done; the process stopped before the ledger said so.
    await createTinyCloudBiometricsTemplateStore(node.deps).deleteTemplate(owner.key, null);
    expect(await owners.events(owner)).not.toContain('template_purged');
    expect(await owners.remove(owner, 'account deletion')).toBe(true);
    expect((await owners.events(owner)).at(-1)).toBe('template_purged');
  });

  test('recording again after a withdrawal: a new version of the key, which does not open the earlier copy', async () => {
    const owner = await enrolled('own key');
    const copy = structuredClone(node.entries.get(PATH)!);
    expect(await owners.remove(owner, 'withdrawal')).toBe(true);
    const again = await owners.consentAgain(owner);
    await owners.enroll(again, 5);
    expect(node.key).toEqual({ state: 'active', keyVersion: 2 });
    expect(await owners.match(again, 5)).toEqual({ match: true });
    expect(node.open(copy)).toBeNull();
    // A permission from before the withdrawal does not come back with the new consent.
    expect(await owners.match(owner, 5)).toBe('403 delegation_inactive');
  });

  for (const sealing of ['own key', 'former'] as const) {
    test(`recording again over a voiceprint (${sealing}) deletes it first, and leaves an earlier permission as it was`, async () => {
      const owner = await enrolled(sealing);
      await owners.enroll(owner, 7);
      expect(node.log).toEqual(['info', 'info', 'signIn', 'key.delete', `del ${PATH}`, `del ${FORMER_PATH}`, 'signIn', 'key.create', 'put']);
      expect([...node.entries.keys()]).toEqual([PATH]);
      expect(await owners.match(owner, 7)).toEqual({ match: true });
      expect((await owners.events(owner)).filter((event) => event.startsWith('delegation'))).toEqual(['delegation_granted']);
    });
  }

  test('a deletion not confirmed: the new recording is refused and nothing is written over the stored voiceprint', async () => {
    const owner = await enrolled('own key');
    node.failOnce('key.delete');
    node.before('del biometrics/voiceprint/v1/template.json', () => expect(node.key?.state).toBe('deleted'));
    expect(await refusal(owners.enroll(owner, 7))).toBe('502 template_storage_failed');
    expect(node.log).not.toContain('put');
  });

  test('a key destroyed while a voiceprint is being written: the recording fails rather than leaving one nobody can open', async () => {
    const owner = await owners.create();
    node.before('put', () => { node.key = { state: 'deleted', keyVersion: 1 }; });
    expect(await refusal(owners.enroll(owner, 3))).toBe('502 template_storage_failed');
    expect(node.entries.size).toBe(0);
    expect((await owners.events(owner)).at(-1)).toBe('template_store_failed');
  });

  for (const sealing of ['own key', 'former'] as const) {
    test(`an account locked after the request was let in: the recording is refused and the voiceprint (${sealing}) stays`, async () => {
      const owner = await enrolled(sealing);
      const events = await owners.events(owner);
      const entries = structuredClone([...node.entries]);
      // Between the request's own checks and the reservation, which takes the account row.
      node.before('info', async () => { await prisma.user.update({ where: { id: owner.userId }, data: { lockedAt: new Date() } }); });
      expect(await refusal(owners.enroll(owner, 7))).toBe('403 access_denied');
      expect(node.log).toEqual(['info']);
      expect([...node.entries]).toEqual(entries);
      if (sealing === 'own key') expect(node.key).toEqual({ state: 'active', keyVersion: 1 });
      expect(await owners.events(owner)).toEqual(events);
      // It can still be deleted.
      expect(await owners.remove(owner, 'account deletion')).toBe(true);
    });
  }

  describe('a recording that is interrupted, late or fails', () => {
    /** Holds the node's write open; `finish` lets it land. */
    const heldWrite = () => {
      const { promise: reached, resolve: arrive } = Promise.withResolvers<void>();
      const { promise: released, resolve: finish } = Promise.withResolvers<void>();
      node.before('put', async () => { arrive(); await released; });
      return { reached, finish };
    };
    /** A recording whose caller has already given up on it, while the node's write is still open. */
    async function timedOut(owner: VoiceprintOwner) {
      const write = heldWrite();
      let cleanUp!: Promise<void>;
      expect(await refusal(owners.enroll(owner, 3, { nodeWriteTimeoutMs: 100, onReservationUndone: (undo) => { cleanUp = undo; } })))
        .toBe('502 template_storage_failed');
      await write.reached;
      return { finish: async () => { write.finish(); await cleanUp; } };
    }
    const nothingLeft = () => {
      expect(node.entries.size).toBe(0);
      expect(node.key?.state).toBe('deleted');
    };

    test('the account gone during the recording: the clean-up uses the key the recording holds', async () => {
      const owner = await owners.create();
      node.before('put', async () => { await prisma.user.delete({ where: { id: owner.userId } }); });
      expect(await refusal(owners.enroll(owner, 3))).toBe('409 enrollment_interrupted');
      nothingLeft();
    });

    test('the account gone before a timed-out write lands: the same', async () => {
      const owner = await owners.create();
      const late = await timedOut(owner);
      await prisma.user.delete({ where: { id: owner.userId } });
      await late.finish();
      nothingLeft();
    });

    test('account deletion waits for a recording to be over, and then deletes what it left', async () => {
      const owner = await owners.create();
      const late = await timedOut(owner);
      expect(await owners.remove(owner, 'account deletion')).toBe(false);
      expect(await owners.events(owner)).not.toContain('template_purged');
      await late.finish();
      expect(await owners.remove(owner, 'account deletion')).toBe(true);
      nothingLeft();
    });

    for (const how of ['withdrawal', 'delete my voiceprint'] as const) {
      test(`${how} during a recording whose clean-up fails: no purge is recorded until the next sweep has deleted it`, async () => {
        const owner = await owners.create();
        node.before('put', async () => {
          expect(await owners.remove(owner, how)).toBe(false);
          node.failOnce('key.delete');
        });
        expect(await refusal(owners.enroll(owner, 3))).toBe('409 enrollment_interrupted');
        expect(node.entries.has(PATH)).toBe(true);
        expect(await owners.events(owner)).not.toContain('template_purged');

        expect(await owners.sweep()).toEqual([owner.userId]);
        nothingLeft();
        expect((await owners.events(owner)).at(-1)).toBe('template_purged');
        // Recording again works the first time.
        const again = await owners.consentAgain(owner);
        await owners.enroll(again, 5);
        expect(await owners.match(again, 5)).toEqual({ match: true });
      });
    }

    test('a recording whose process stopped: the sweep leaves it alone while it may still be running, then deletes it', async () => {
      const owner = await owners.create();
      // As the stopped process left it: the write reached the node, and the ledger only says that it started.
      await appendBiometricEvent(prisma, owner.release, {
        eventType: 'template_stored', signatureMethod: 'openkey_session', context: { surface: 'web', requestOrigin: null }, storageOutcome: 'write_started',
      });
      node.key = { state: 'active', keyVersion: 1 };
      node.entries.set(PATH, { value: { embedding_fp32_b64: embedding(3) }, keyVersion: 1 });
      expect(await owners.match(owner, 3)).toBe('409 template_not_enrolled');
      expect(await owners.remove(owner, 'withdrawal')).toBe(false);
      expect(await owners.sweep()).toEqual([]);
      expect(node.entries.has(PATH)).toBe(true);
      expect(await owners.sweep(6 * 60_000)).toEqual([owner.userId]);
      nothingLeft();
    });

    test('a first recording that ends late cannot delete a second one', async () => {
      const owner = await owners.create();
      const late = await timedOut(owner);
      expect(await refusal(owners.enroll(owner, 7))).toBe('409 enrollment_interrupted');
      await late.finish();
      await owners.enroll(owner, 7);
      expect(await owners.match(owner, 7)).toEqual({ match: true });
      expect([...node.entries.keys()]).toEqual([PATH]);
    });

    test('given up before the key was made: no key is made and nothing is written', async () => {
      const owner = await owners.create();
      const { promise: released, resolve: go } = Promise.withResolvers<void>();
      node.before('signIn', () => released);
      let cleanUp!: Promise<void>;
      expect(await refusal(owners.enroll(owner, 3, { nodeWriteTimeoutMs: 100, onReservationUndone: (undo) => { cleanUp = undo; } })))
        .toBe('502 template_storage_failed');
      go();
      await cleanUp;
      expect(node.log).not.toContain('key.create');
      expect(node.log).not.toContain('put');
    });

    test('recording again fails after the earlier voiceprint was deleted: Settings shows none, and no details', async () => {
      const owner = await enrolled('own key');
      expect(await owners.overview(owner)).toMatchObject({ status: { voiceprint: 'active' }, voiceprintMetadata: { purpose: 'voiceprint_self' } });
      node.failOnce('put');
      expect(await refusal(owners.enroll(owner, 7))).toBe('502 template_storage_failed');
      const view = await owners.overview(owner);
      expect(view.status).toMatchObject({ voiceprint: 'none', recordAgain: false, hasActiveRelease: true });
      expect(view.voiceprintMetadata).toBeNull();
      // One line per recording: the first was saved, the second was not.
      expect(view.activityLog.map((entry) => entry.eventType)).toEqual(['release_granted', 'delegation_granted', 'template_stored', 'template_store_failed']);
    });

    test('the same when its clean-up fails too: it does not count as enrolled, and a site can record it again', async () => {
      const owner = await enrolled('own key');
      node.before('put', () => { node.failOnce('put'); node.failOnce('key.delete'); });
      expect(await refusal(owners.enroll(owner, 7))).toBe('502 template_storage_failed');
      const view = await owners.overview(owner);
      expect(view.status).toMatchObject({ voiceprint: 'none', recordAgain: true });
      expect(view.voiceprintMetadata).toBeNull();
      expect(await owners.match(owner, 7)).toBe('409 template_not_enrolled');
      await owners.enroll(owner, 9, { createOnly: true });
      expect(await owners.match(owner, 9)).toEqual({ match: true });
    });
  });

  test('every way of deleting works while the feature is off', async () => {
    const previous = process.env.BIOMETRICS_ENABLED;
    process.env.BIOMETRICS_ENABLED = 'false';
    try {
      for (const how of DELETIONS) {
        for (const sealing of ['own key', 'former'] as const) {
          const owner = await enrolled(sealing);
          expect([how, sealing, await owners.remove(owner, how)]).toEqual([how, sealing, true]);
          expect(node.entries.size).toBe(0);
          if (sealing === 'own key') expect(node.key?.state).toBe('deleted');
        }
      }
    } finally {
      if (previous === undefined) delete process.env.BIOMETRICS_ENABLED;
      else process.env.BIOMETRICS_ENABLED = previous;
    }
  });

  describe('the owner\'s own node', () => {
    const OWN_NODE = 'https://node.example.org';
    const OWN_NODE_DID = 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
    /** Services whose unsealing of the owner's key is counted. */
    function counted() {
      let unsealed = 0;
      const deps = { ...node.deps, unsealKey: async () => { unsealed += 1; return `0x${'1'.repeat(64)}`; } };
      const store = createTinyCloudBiometricsTemplateStore(deps);
      return {
        owners: voiceprintOwners(prisma, { writer: createTinyCloudBiometricsSpaceWriter(deps), store: () => store }),
        unsealed: () => unsealed,
      };
    }

    test('deletes on the owner’s node while the configured node gives 503, without asking it for /info', async () => {
      const own = counted().owners;
      const owner = await own.create();
      node.identities.set(OWN_NODE, OWN_NODE_DID);
      await own.enroll(owner, 3, { storageHost: OWN_NODE });
      const reads: string[] = [];
      const read = node.deps.readNodeInfo!;
      node.deps.readNodeInfo = async (host) => {
        reads.push(host);
        if (host === node.deps.nodeUrl) throw new Error('503');
        return await read(host);
      };
      const store = createTinyCloudBiometricsTemplateStore(node.deps);
      expect(await store.deleteTemplate(owner.key, OWN_NODE)).toBe('deleted');
      expect(reads).toEqual([OWN_NODE]);
      expect(node.key?.state).toBe('deleted');
    });

    test('reports whether the stored voiceprint is on the owner’s own node, and whether it answers, without a key or a write', async () => {
      const owner = await owners.create();
      const runs: string[] = [];
      const deps = {
        nodeUrl: node.deps.nodeUrl,
        runUserNode: async <T>(host: string, fn: (origin: string) => Promise<T>) => { runs.push(host); return await fn(host); },
        readNodeInfo: node.deps.readNodeInfo,
      };
      expect(await ownVoiceprintNodeStatus(prisma, owner.userId, deps)).toBe('not_on_own_node');
      await owners.enroll(owner, 3);
      expect(await ownVoiceprintNodeStatus(prisma, owner.userId, deps)).toBe('not_on_own_node');
      expect(runs).toEqual([]);
      // An earlier entry on a person's own node: the ledger is the authority, not a registry lookup.
      await appendBiometricEvent(prisma, owner.release, {
        eventType: 'template_stored', signatureMethod: 'openkey_session', context: { surface: 'web', requestOrigin: null }, storageHost: OWN_NODE,
      });
      const before = await owners.events(owner);
      node.log.length = 0;
      expect(await ownVoiceprintNodeStatus(prisma, owner.userId, deps)).toBe('answers');
      expect(runs).toEqual([OWN_NODE]);
      expect(node.log).toEqual(['info']);
      deps.runUserNode = async () => { throw new NodeEgressError('dns_failed'); };
      expect(await ownVoiceprintNodeStatus(prisma, owner.userId, deps)).toBe('unreachable');
      deps.runUserNode = async () => { throw new NodeEgressError('private_address'); };
      expect(await ownVoiceprintNodeStatus(prisma, owner.userId, deps)).toBe('refused');
      expect(await owners.events(owner)).toEqual(before);
    });

    test('account deletion carries the reason for an own node that gives no answer, but not for a refused identity or an unconfirmed delete', async () => {
      const owner = await owners.create();
      node.identities.set(OWN_NODE, OWN_NODE_DID);
      await owners.enroll(owner, 3, { storageHost: OWN_NODE });
      let mode = 'offline';
      const deps = {
        ...node.deps,
        runUserNode: async <T>(host: string, fn: (origin: string) => Promise<T>) => {
          if (mode === 'offline') throw new NodeEgressError('connect_timeout');
          return await fn(host);
        },
      };
      const store = createTinyCloudBiometricsTemplateStore(deps);
      const purgeNodeTemplate = createNodeBiometricPurge(prisma, () => store);
      const purge = () => purgeBiometricsForAccountDeletion(prisma, owner.userId, { purgeNodeTemplate });
      expect(await purge().catch((e) => ({ code: e.code, reason: e.reason })))
        .toEqual({ code: 'biometric_purge_failed', reason: 'own_node_unreachable' });
      const pass = await runBiometricRetentionSweepOnce(prisma, {
        purgeNodeTemplate, now: () => new Date(Date.now() + 400 * 86_400_000), env: {},
      });
      expect(pass.actions[0]).toMatchObject({ errorCode: 'biometric_purge_failed', reason: 'own_node_unreachable' });
      mode = 'online';
      node.identities.set(OWN_NODE, 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi');
      expect(await purge().catch((e) => ({ code: e.code, reason: e.reason })))
        .toEqual({ code: 'biometric_purge_failed', reason: undefined });
      node.identities.set(OWN_NODE, OWN_NODE_DID);
      node.failOnce('key.delete');
      expect(await purge().catch((e) => ({ code: e.code, reason: e.reason })))
        .toEqual({ code: 'biometric_purge_failed', reason: undefined });
      const lines: string[] = [];
      const write = process.stdout.write;
      try {
        process.stdout.write = ((chunk: string) => { lines.push(chunk); return true; }) as typeof write;
        logFailedPurges({ purgesFailed: 3, actions: [pass.actions[0]!, pass.actions[0]!, { ...pass.actions[0]!, reason: undefined }] });
      } finally { process.stdout.write = write; }
      expect(lines.map((line) => JSON.parse(line))).toMatchObject([
        { event: 'biometric_retention_sweep_purge_failed', level: 'warn', count: 1 },
        { event: 'biometric_retention_sweep_purge_failed', level: 'warn', count: 2, error_code: 'own_node_unreachable' },
      ]);
      expect(lines.join('')).not.toContain(owner.userId);
      expect(await purge()).toMatchObject({ status: 'purged' });
    });

    test('is used under its own identity, whatever that is by now', async () => {
      node.identities.set(OWN_NODE, OWN_NODE_DID);
      const own = counted().owners;
      const owner = await own.create();
      await own.enroll(owner, 3, { storageHost: OWN_NODE });
      // Rebuilt since: a new identity.
      node.identities.set(OWN_NODE, 'did:key:z6MkuiHu3VFXniTnRoaLNuosvA2PF9Svu99PkdFasBq1L58i');
      expect(await own.remove(owner, 'withdrawal')).toBe(true);
      expect(node.key?.state).toBe('deleted');
    });

    for (const [name, identity] of [
      ['the production node', 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi'],
      ['the production renewer', 'did:key:z6MkgWpiYdQV8pAr3dtHLdQsoZR3wF5wsS7fpkzAuX6q1PZj'],
    ] as const) {
      test(`is refused with the identity of ${name}, before the owner's key is unsealed`, async () => {
        const own = counted();
        const owner = await own.owners.create();
        node.identities.set(OWN_NODE, identity);
        expect(await refusal(own.owners.enroll(owner, 3, { storageHost: OWN_NODE }))).toBe('502 template_storage_failed');
        expect(await own.owners.events(owner)).toEqual(['release_granted', 'delegation_granted']);

        node.identities.set(OWN_NODE, OWN_NODE_DID);
        await own.owners.enroll(owner, 3, { storageHost: OWN_NODE });
        node.identities.set(OWN_NODE, identity);
        const before = own.unsealed();
        expect(await own.owners.remove(owner, 'delete my voiceprint')).toBe(false);
        expect(own.unsealed()).toBe(before);
        expect(node.key?.state).toBe('active');
      });
    }
  });

  describe('a node that serves no named keys', () => {
    test('a new recording is refused with the existing answer, before anything is recorded, written or deleted', async () => {
      node.namedKeys = false;
      const first = await owners.create();
      expect(await refusal(owners.enroll(first, 3))).toBe('503 template_storage_unavailable');
      expect(await owners.events(first)).toEqual(['release_granted', 'delegation_granted']);

      const former = await enrolled('former');
      const events = await owners.events(former);
      expect(await refusal(owners.enroll(former, 3))).toBe('503 template_storage_unavailable');
      expect(node.entries.has(FORMER_PATH)).toBe(true);
      expect(await owners.events(former)).toEqual(events);
      expect(node.log).toEqual(['info']);
    });

    test('a former voiceprint there can be deleted', async () => {
      node.namedKeys = false;
      const owner = await enrolled('former');
      expect(await owners.remove(owner, 'withdrawal')).toBe(true);
      expect(node.entries.size).toBe(0);
    });

    test('one sealed under its own key is not reported as deleted while the node cannot destroy that key', async () => {
      const owner = await enrolled('own key');
      node.namedKeys = false;
      expect(await owners.remove(owner, 'delete my voiceprint')).toBe(false);
      expect(node.entries.has(PATH)).toBe(true);
      node.namedKeys = true;
      expect(await owners.remove(owner, 'delete my voiceprint')).toBe(true);
      expect(node.key?.state).toBe('deleted');
    });
  });

  describe('destroying the key, over HTTP', () => {
    const wallet = Wallet.createRandom();
    const KEY = 'biometrics/voiceprint/v1';
    const NODE_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    const OTHER_DID = 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
    /** One line of text that is an Ed25519 did:key, and nothing else, is an identity. */
    const MALFORMED = [
      `${NODE_DID}\nURI: https://elsewhere.example`, `${NODE_DID}\n`, `${NODE_DID}\r`, ` ${NODE_DID}`, `${NODE_DID}#key-1`, `${NODE_DID}k`,
      'did:key:z6MkNode', 'did:web:node.example.org', 'did:', '',
      // Same printed prefix and length, different decoded multicodec.
      `did:key:z6Mk${'1'.repeat(44)}`, `did:key:z6Mk${'z'.repeat(44)}`,
    ];
    let answer: () => Response;
    let info: () => Response;
    const requests: Array<{ path: string; body: string }> = [];
    const signed: string[] = [];
    let server: ReturnType<typeof Bun.serve>;
    beforeAll(() => {
      server = Bun.serve({
        port: 0, hostname: '127.0.0.1',
        async fetch(request) {
          const { pathname } = new URL(request.url);
          if (pathname === '/info') return info();
          requests.push({ path: decodeURIComponent(pathname), body: await request.text() });
          signed.push(Buffer.from(request.headers.get('authorization') ?? '', 'base64url').toString('latin1'));
          return answer();
        },
      });
    });
    afterAll(() => server?.stop(true));
    beforeEach(() => {
      requests.length = 0;
      signed.length = 0;
      info = () => Response.json({ nodeId: NODE_DID, features: ['encryption-named-keys-v1'] });
    });
    const destroy = async () => {
      const host = `http://127.0.0.1:${server.port}`;
      return await destroyVoiceprintKey({ host, privateKey: wallet.privateKey.slice(2), node: await readVoiceprintNodeInfo(host) });
    };
    const deleted = (extra: Record<string, unknown> = {}) => Response.json({ keyPath: KEY, state: 'deleted', deleted: [KEY], alreadyDeleted: [], count: 1, ...extra });

    test('names exactly the voiceprint key, and nothing else', async () => {
      answer = () => deleted();
      expect(await destroy()).toBe('destroyed');
      const network = `urn:tinycloud:encryption:did:pkh:eip155:1:${wallet.address}:default`;
      expect(requests).toEqual([{ path: `/encryption/networks/${network}/key-actions/delete`, body: JSON.stringify({ keyPath: KEY }) }]);
      const siwe = buildVoiceprintKeyDeleteSiwe({ address: wallet.address, nodeDid: NODE_DID, issuedAt: new Date() });
      const recap = JSON.parse(Buffer.from(/urn:recap:(\S+)/.exec(siwe)![1]!, 'base64url').toString());
      expect(recap).toEqual({ att: { [`${network}/${KEY}`]: { 'tinycloud.encryption/key.delete': [{}] } }, prf: [] });
      expect(siwe).toContain(`URI: urn:tinycloud:encryption:key-delete:${NODE_DID}\n`);
    });

    test('an identity of any other form is never put in the message, wherever it comes from', async () => {
      for (const nodeDid of MALFORMED) {
        expect(() => buildVoiceprintKeyDeleteSiwe({ address: wallet.address, nodeDid, issuedAt: new Date() })).toThrow('identity is malformed');
        await expect(destroyVoiceprintKey({ host: 'http://127.0.0.1:1', privateKey: wallet.privateKey.slice(2), node: { nodeDid, namedKeys: true } }))
          .rejects.toThrow('identity is malformed');
        info = () => Response.json({ nodeId: nodeDid, features: ['encryption-named-keys-v1'] });
        await expect(destroy()).rejects.toThrow('biometrics node info is malformed');
      }
      expect(requests).toEqual([]);
    });

    test('a node that answers differently each time: its identity is read once, and the message names that one', async () => {
      const stated = [OTHER_DID, NODE_DID, NODE_DID];
      let reads = 0;
      info = () => Response.json({ nodeId: stated[reads++], features: ['encryption-named-keys-v1'] });
      answer = () => deleted();
      const store = createTinyCloudBiometricsTemplateStore({
        ...node.deps,
        // The configured node is another one, and says so.
        readNodeInfo: async (host) => (host === node.deps.nodeUrl ? { nodeDid: NODE_DID, namedKeys: true } : await readVoiceprintNodeInfo(host)),
        destroyKey: destroyVoiceprintKey,
        runUserNode: async (_host, fn) => await fn(`http://127.0.0.1:${server.port}`),
      });
      const key = { id: 'k', userId: 'u', address: wallet.address, sealedBlob: 'sealed', sealingContext: null };
      expect(await store.deleteTemplate(key, 'https://node.example.org')).toBe('absent');
      expect(reads).toBe(1);
      expect(signed).toHaveLength(1);
      expect(signed[0]).toContain(`key-delete:${OTHER_DID}`);
      expect(signed[0]).not.toContain(NODE_DID);
    });

    test('the node\'s own answers: already deleted, no such key, and no named keys', async () => {
      answer = () => deleted({ deleted: [], alreadyDeleted: [KEY], count: 0 });
      expect(await destroy()).toBe('destroyed');
      for (const text of ['key_not_found: no key', 'network_not_found: no network exists with this id']) {
        answer = () => new Response(text, { status: 404 });
        expect(await destroy()).toBe('absent');
      }
      requests.length = 0;
      info = () => Response.json({ nodeId: NODE_DID, features: ['kv', 'encryption'] });
      expect(await destroy()).toBe('unsupported');
      expect(requests).toEqual([]);
    });

    test('any other answer is not a confirmation', async () => {
      for (const unconfirmed of [
        () => new Response('<html>Not found</html>', { status: 404 }),
        () => new Response('owner_only: refused', { status: 403 }),
        () => new Response('deletion_ledger_unavailable: x', { status: 500 }),
        () => new Response(null, { status: 204 }),
        () => new Response('ok'),
        () => Response.json({}),
        () => deleted({ state: 'active' }),
        () => deleted({ keyPath: 'biometrics/other' }),
        () => deleted({ deleted: [], alreadyDeleted: [] }),
      ]) {
        answer = unconfirmed;
        await expect(destroy()).rejects.toThrow('biometrics key delete');
      }
      answer = () => deleted();
      for (const silent of [() => new Response('no', { status: 503 }), () => Response.json({}), () => Response.json({ nodeId: NODE_DID })]) {
        info = silent;
        await expect(destroy()).rejects.toThrow('biometrics node info');
      }
    });
  });
}
