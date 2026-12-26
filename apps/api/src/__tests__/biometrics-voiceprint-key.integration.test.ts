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
import { purgeBiometricsForAccountDeletion } from '../services/biometric-retention-sweeper';
import { createTinyCloudBiometricsSpaceWriter, createTinyCloudBiometricsTemplateStore } from '../services/biometrics-space-writer';
import { buildVoiceprintKeyDeleteSiwe, destroyVoiceprintKey } from '../services/biometrics-voiceprint-key';
import { memoryBiometricsNode, type MemoryBiometricsNode } from './memory-biometrics-node';
import { DELETIONS, openLedgerDatabase, voiceprintOwners, type VoiceprintOwner, type VoiceprintOwners } from './voiceprint-owners';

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
        expect(node.log).toEqual(['signIn', 'key.delete', `del ${PATH}`, `del ${FORMER_PATH}`]);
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
      expect(node.log).toEqual(['info', 'signIn', 'key.delete', `del ${PATH}`, `del ${FORMER_PATH}`, 'signIn', 'key.create', 'put']);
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
    let answer: () => Response;
    let info: () => Response;
    const requests: Array<{ path: string; body: string }> = [];
    let server: ReturnType<typeof Bun.serve>;
    beforeAll(() => {
      server = Bun.serve({
        port: 0, hostname: '127.0.0.1',
        async fetch(request) {
          const { pathname } = new URL(request.url);
          if (pathname === '/info') return info();
          requests.push({ path: decodeURIComponent(pathname), body: await request.text() });
          return answer();
        },
      });
    });
    afterAll(() => server?.stop(true));
    beforeEach(() => {
      requests.length = 0;
      info = () => Response.json({ nodeId: 'did:key:z6MkNode', features: ['encryption-named-keys-v1'] });
    });
    const destroy = () => destroyVoiceprintKey({ host: `http://127.0.0.1:${server.port}`, privateKey: wallet.privateKey.slice(2) });
    const deleted = (extra: Record<string, unknown> = {}) => Response.json({ keyPath: KEY, state: 'deleted', deleted: [KEY], alreadyDeleted: [], count: 1, ...extra });

    test('names exactly the voiceprint key, and nothing else', async () => {
      answer = () => deleted();
      expect(await destroy()).toBe('destroyed');
      const network = `urn:tinycloud:encryption:did:pkh:eip155:1:${wallet.address}:default`;
      expect(requests).toEqual([{ path: `/encryption/networks/${network}/key-actions/delete`, body: JSON.stringify({ keyPath: KEY }) }]);
      const siwe = buildVoiceprintKeyDeleteSiwe({ address: wallet.address, nodeDid: 'did:key:z6MkNode', issuedAt: new Date() });
      const recap = JSON.parse(Buffer.from(/urn:recap:(\S+)/.exec(siwe)![1]!, 'base64url').toString());
      expect(recap).toEqual({ att: { [`${network}/${KEY}`]: { 'tinycloud.encryption/key.delete': [{}] } }, prf: [] });
      expect(siwe).toContain('URI: urn:tinycloud:encryption:key-delete:did:key:z6MkNode\n');
    });

    test('the node\'s own answers: already deleted, no such key, and no named keys', async () => {
      answer = () => deleted({ deleted: [], alreadyDeleted: [KEY], count: 0 });
      expect(await destroy()).toBe('destroyed');
      for (const text of ['key_not_found: no key', 'network_not_found: no network exists with this id']) {
        answer = () => new Response(text, { status: 404 });
        expect(await destroy()).toBe('absent');
      }
      requests.length = 0;
      info = () => Response.json({ nodeId: 'did:key:z6MkNode', features: ['kv', 'encryption'] });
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
      for (const silent of [() => new Response('no', { status: 503 }), () => Response.json({}), () => Response.json({ nodeId: 'did:key:z6MkNode' })]) {
        info = silent;
        await expect(destroy()).rejects.toThrow('biometrics node info');
      }
    });
  });
}
