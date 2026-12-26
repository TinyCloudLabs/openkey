// TC-4655 on a real tinycloud-node (opt-in): a voiceprint is sealed under its own key, and once it is deleted, by any of
// the ways to delete it, a copy of the sealed entry opens for nobody, while the owner's other data still does. OpenKey's
// own wiring (managed keys, SDK sessions, ledger on PGlite), throwaway owners, and private nodes on loopback.
//
//   OPENKEY_TEST_TINYCLOUD_NODE_BINARY=/path/to/tinycloud-node bun test apps/api/src/__tests__/biometrics-voiceprint-key.real-node.test.ts
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { TinyCloudNode as FormerTinyCloudNode } from '@tinycloud/node-sdk';
import { siweToDelegationHeaders } from '@tinycloud/node-sdk-wasm';
import { TinyCloudNode, type Manifest } from '@tinycloud/node-sdk-credentials';
import { createNamedKeyClient } from '@tinycloud/node-sdk-credentials/encryption-keys';
import { encodeBase58, Wallet } from 'ethers';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { connect } from 'node:net';
import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import {
  BIOMETRICS_SPACE,
  BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH as FORMER_PATH,
  BIOMETRICS_VOICEPRINT_KEY_PATH as KEY,
  BIOMETRICS_VOICEPRINT_TEMPLATE_PATH as PATH,
} from '../services/biometrics-consent-link';
import {
  biometricsSpaceWriterFromEnv,
  biometricsTemplateStoreFromEnv,
  createTinyCloudBiometricsSpaceWriter,
  createTinyCloudBiometricsTemplateStore,
  LEDGER_NAMED_HOST,
} from '../services/biometrics-space-writer';
import { createBiometricsSessionGrantService } from '../services/biometrics-session-grant';
import { currentBiometricConsentCopy } from '../services/biometrics-consent-copy';
import {
  buildVoiceprintKeyDeleteSiwe,
  destroyVoiceprintKey,
  ownerEncryptionNetwork,
  readVoiceprintNodeInfo,
  voiceprintKeyUrn,
} from '../services/biometrics-voiceprint-key';
import { checkOwnVoiceprintNode } from '../services/biometrics-own-node';
import { egressUserNodeRunner } from '../services/biometrics-storage-host';
import { isNodeProtocolPath, uninstallNodeEgressGate } from '../services/node-egress-gate';
import { startRealNode, type RealNode } from './real-node';
import { DELETIONS, embedding, openLedgerDatabase, voiceprintOwners, type VoiceprintOwner, type VoiceprintOwners } from './voiceprint-owners';

const binary = process.env.OPENKEY_TEST_TINYCLOUD_NODE_BINARY;

if (process.env.OPENKEY_VOICEPRINT_KEY_REAL_NODE_CHILD !== '1') {
  test.skipIf(!binary)('a voiceprint under its own key, on a real node', async () => {
    const child = Bun.spawn([process.execPath, 'test', '--timeout', '120000', import.meta.path], {
      cwd: resolve(import.meta.dir, '../../../..'),
      env: {
        ...process.env, OPENKEY_VOICEPRINT_KEY_REAL_NODE_CHILD: '1', NODE_ENV: 'test', TEE_MODE: 'development',
        BIOMETRICS_ALLOW_INSECURE_LOCALHOST: 'true',
        ...(existsSync('/dev/shm') ? { TMPDIR: '/dev/shm' } : {}),
      },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    expect(exitCode, stdout + stderr).toBe(0);
  }, 600_000);
} else {
  type Envelope = { v: number; keyPath?: string; keyVersion: number };
  type Permissions = NonNullable<Manifest['permissions']>;
  let current: RealNode;
  /** A node from before named keys. */
  let earlier: RealNode;
  let database: Awaited<ReturnType<typeof openLedgerDatabase>>;
  let owners: VoiceprintOwners;
  let ownersOnEarlier: VoiceprintOwners;

  beforeAll(async () => {
    database = await openLedgerDatabase();
    current = await startRealNode(binary!, { namedKeys: true });
    const on = (node: RealNode) => {
      const env = { ...process.env, TINYCLOUD_BIOMETRICS_NODE_URL: node.host };
      return voiceprintOwners(database.prisma, { writer: biometricsSpaceWriterFromEnv(env), store: () => biometricsTemplateStoreFromEnv(env) });
    };
    owners = on(current);
  }, 180_000);
  afterAll(async () => { await Promise.all([current?.stop(), earlier?.stop(), database?.close()]); });

  const config = (node: RealNode, owner: VoiceprintOwner, space: string, permissions: Permissions) => ({
    host: node.host, privateKey: owner.privateKey.slice(2), prefix: space, autoCreateSpace: true,
    manifest: { name: 'Test owner', app_id: 'so.openkey.test', space, prefix: '', defaults: false, includePublicSpace: false, permissions },
    includeAccountRegistryPermissions: false, autoBootstrapAccount: false, registryVerdictCache: LEDGER_NAMED_HOST,
  });

  /** The owner's own session, with everything they can ask for: far more than OpenKey's sessions hold. */
  async function ownerSession(owner: VoiceprintOwner, space = BIOMETRICS_SPACE, node = current): Promise<TinyCloudNode> {
    const session = new TinyCloudNode(config(node, owner, space, [
      { service: 'tinycloud.kv', path: 'vault/', actions: ['get', 'put', 'del', 'list', 'metadata'] },
      { service: 'tinycloud.encryption', path: ownerEncryptionNetwork(owner.key.address), actions: ['decrypt', 'network.create'] },
      ...(node === current ? [{ service: 'tinycloud.encryption', path: voiceprintKeyUrn(owner.key.address), actions: ['decrypt', 'key.create'] }] : []),
    ]));
    await session.signIn();
    await session.ensureEncryptionNetwork();
    return session;
  }

  async function entry(owner: VoiceprintOwner, path: string, node = current): Promise<Envelope | null> {
    const result = await (await ownerSession(owner, BIOMETRICS_SPACE, node)).kv.get(`vault/${path}`, { prefix: '', raw: true });
    if (result.ok) return JSON.parse(String(result.data.data)) as Envelope;
    expect(result.error.code).toBe('KV_NOT_FOUND');
    return null;
  }

  /** A voiceprint as OpenKey stored it before TC-4655: the SDK of that time, under the owner's network key. */
  async function enrollFormer(owner: VoiceprintOwner, node = current): Promise<void> {
    const session = new FormerTinyCloudNode({
      ...config(node, owner, BIOMETRICS_SPACE, [
        { service: 'tinycloud.kv', path: `vault/${FORMER_PATH}`, actions: ['put'] },
        { service: 'tinycloud.encryption', path: ownerEncryptionNetwork(owner.key.address), actions: ['network.create'] },
      ]),
    } as never);
    await session.signIn();
    await session.ensureEncryptionNetwork();
    expect((await session.vault.put(FORMER_PATH, { embedding_fp32_b64: embedding(3), dim: 64, model_id: 'm' })).ok).toBe(true);
    await (node === current ? owners : ownersOnEarlier).recordFormer(owner);
  }

  /** Tries to open `copy` with everything the owner can ask the node for: the plaintext, or why it stays closed. */
  async function openCopy(owner: VoiceprintOwner, copy: Envelope): Promise<string> {
    const session = await ownerSession(owner);
    try {
      return new TextDecoder().decode(await createNamedKeyClient(session).decrypt(copy as never));
    } catch (error) {
      const { nodeCode, code } = error as { nodeCode?: string; code?: string };
      // Nor does the network key open it, whether or not the copy still says which key it was sealed under.
      for (const envelope of [copy, { ...copy, v: 1, keyPath: undefined }]) {
        const viaNetwork = await session.encryption.decryptEnvelope(envelope as never, { proofs: [session.session!.delegationCid] });
        expect(viaNetwork.ok).toBe(false);
      }
      return `closed: ${nodeCode ?? code}`;
    }
  }

  /** The owner's other data: under the network key in the same space, and in another space. */
  async function writeOtherData(owner: VoiceprintOwner): Promise<void> {
    expect((await (await ownerSession(owner)).vault.put('notes/one', { text: 'still here' })).ok).toBe(true);
    expect((await (await ownerSession(owner, 'documents')).vault.put('letters/two', { text: 'also here' })).ok).toBe(true);
  }
  async function expectOtherData(owner: VoiceprintOwner): Promise<void> {
    expect(await (await ownerSession(owner)).vault.get('notes/one')).toMatchObject({ ok: true, data: { value: { text: 'still here' } } });
    expect(await (await ownerSession(owner, 'documents')).vault.get('letters/two')).toMatchObject({ ok: true, data: { value: { text: 'also here' } } });
  }

  test('grant at sign-in without a recording, then account deletion: no voiceprint key remains active', async () => {
    const owner = await owners.create();
    const env = { ...process.env, TINYCLOUD_BIOMETRICS_NODE_URL: current.host };
    const grant = createBiometricsSessionGrantService(database.prisma, {
      spaceWriter: biometricsSpaceWriterFromEnv(env),
      signer: { async sign({ siwe }) { return await new Wallet(owner.privateKey).signMessage(siwe); } },
    });
    const { publicKey } = generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    const did = `did:key:z${encodeBase58(Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from(jwk.x!, 'base64url')]))}`;
    const at = new Date();
    const siwe = [
      'site.example wants you to sign in with your Ethereum account:', owner.key.address, '', 'Sign in.', '',
      `URI: ${did}`, 'Version: 1', 'Chain ID: 1', 'Nonce: 12345678', `Issued At: ${at.toISOString()}`,
      `Expiration Time: ${new Date(at.getTime() + 3_600_000).toISOString()}`,
    ].join('\n');
    const copy = currentBiometricConsentCopy();
    expect(await grant.grant(owner.userId, {
      siwe, signature: await new Wallet(owner.privateKey).signMessage(siwe), requestOrigin: 'https://site.example',
      biometrics: { modality: 'voiceprint', actions: ['enroll', 'match'], purpose: 'Recognise you.', retention: 'Until deleted.',
        exported: false, audioStored: false, durationSeconds: 86400 },
      consent: { policyVersion: copy.policyVersion, copySha256: copy.copySha256, accepted: true, ageVerified18Plus: true },
    }, { surface: 'web', requestOrigin: null })).toMatchObject({ status: 'granted' });
    expect(await owners.remove(owner, 'account deletion')).toBe(true);
    await database.prisma.user.delete({ where: { id: owner.userId } });
    expect(await createNamedKeyClient(await ownerSession(owner)).describeKey(KEY, { ability: 'tinycloud.encryption/key.create' })).toBeNull();
    expect(await entry(owner, PATH)).toBeNull();
  });

  test('the node refuses a write signed with a session that expired before the request arrived', async () => {
    const owner = await owners.create();
    const session = new TinyCloudNode({
      ...config(current, owner, BIOMETRICS_SPACE, [
        { service: 'tinycloud.kv', path: 'vault/late-test', actions: ['put'] },
      ]),
      sessionExpirationMs: 5_000,
    });
    await session.signIn();
    expect(await session.kv.put('vault/late-test', 'first', { prefix: '' })).toMatchObject({ ok: true });
    const expires = /Expiration Time: ([^\n]+)/.exec(session.session!.siwe)![1]!;
    const original = globalThis.fetch;
    let pending: Request | undefined;
    globalThis.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      if (new URL(request.url).pathname === '/invoke') {
        pending = request.clone();
        return new Response('held until after expiry', { status: 503 });
      }
      return await original(input, init);
    }, original);
    try { await session.kv.put('vault/late-test', 'late', { prefix: '' }); }
    finally { globalThis.fetch = original; }
    expect(pending).toBeDefined();
    // The node is a separate process checking its real clock; faking the test process's clock cannot expire its grant.
    await Bun.sleep(Math.max(0, Date.parse(expires) - Date.now() + 1_100));
    // A replay of the held signed request, not the SDK's already-aborted transport signal.
    const refused = await original(new Request(pending!, { signal: AbortSignal.timeout(5_000) }));
    expect([401, 403]).toContain(refused.status);
    await refused.body?.cancel();
    const raw = await (await ownerSession(owner)).kv.get('vault/late-test', { prefix: '', raw: true });
    expect(raw).toMatchObject({ ok: true, data: { data: 'first' } });
  });

  test('the owner\'s own node, over the egress: usable, and the deletion succeeds there; after that nothing is left on it', async () => {
    const ownNode = 'https://node.example.org';
    const { hostname, port } = new URL(current.host);
    const egress = {
      lookup: async () => ['93.184.216.34'],
      connect: async () => {
        const socket = connect({ host: hostname, port: Number(port) });
        await once(socket, 'connect');
        return socket;
      },
    };
    const deps = { nodeUrl: current.host, runUserNode: egressUserNodeRunner(egress) };
    const store = createTinyCloudBiometricsTemplateStore(deps);
    const own = voiceprintOwners(database.prisma, { writer: createTinyCloudBiometricsSpaceWriter(deps), store: () => store });
    const check = (userId: string) => checkOwnVoiceprintNode(database.prisma, userId, {
      env: { ...process.env, TINYCLOUD_BIOMETRICS_NODE_URL: current.host }, egress,
    });
    try {
      const owner = await own.create();
      expect(await check(owner.userId)).toBe('not_on_own_node');
      await own.enroll(owner, 3, { storageHost: ownNode });
      expect(await check(owner.userId)).toBe('usable');
      expect(await own.remove(owner, 'account deletion')).toBe(true);
      expect(await check(owner.userId)).toBe('not_on_own_node');
    } finally {
      uninstallNodeEgressGate();
    }
  });

  for (const how of DELETIONS) {
    test(`${how}: a saved copy no longer opens, other data does, and recording again works`, async () => {
      const owner = await owners.create();
      await owners.enroll(owner, 3);
      expect(await owners.match(owner, 3)).toEqual({ match: true });
      expect(await owners.match(owner, 11)).toEqual({ match: false });
      await writeOtherData(owner);
      const copy = (await entry(owner, PATH))!;
      expect(copy).toMatchObject({ v: 2, keyPath: KEY, keyVersion: 1 });
      expect(await openCopy(owner, copy)).toContain(embedding(3));

      expect(await owners.remove(owner, how)).toBe(true);
      expect((await owners.events(owner)).at(-1)).toBe('template_purged');
      expect(await entry(owner, PATH)).toBeNull();
      expect(await openCopy(owner, copy)).toBe('closed: key_deleted');
      await expectOtherData(owner);

      // The key again, at a new version, which does not open the earlier copy either.
      const again = await owners.consentAgain(owner);
      await owners.enroll(again, 7);
      expect(await owners.match(again, 7)).toEqual({ match: true });
      expect(await entry(owner, PATH)).toMatchObject({ v: 2, keyPath: KEY, keyVersion: 2 });
      expect(await openCopy(owner, copy)).toBe('closed: key_deleted');
    });

    test(`${how}: works for a person who has only a former voiceprint`, async () => {
      const owner = await owners.create();
      await enrollFormer(owner);
      await writeOtherData(owner);
      expect(await entry(owner, FORMER_PATH)).toMatchObject({ v: 1 });
      expect(await owners.match(owner, 3)).toBe('409 template_not_enrolled');
      expect(await owners.remove(owner, how)).toBe(true);
      expect(await entry(owner, FORMER_PATH)).toBeNull();
      expect((await owners.events(owner)).at(-1)).toBe('template_purged');
      await expectOtherData(owner);
    });
  }

  for (const sealing of ['own key', 'former'] as const) {
    test(`recording again over a voiceprint (${sealing}) replaces it under a fresh key`, async () => {
      const owner = await owners.create();
      if (sealing === 'own key') await owners.enroll(owner, 3);
      else await enrollFormer(owner);
      const copy = (await entry(owner, sealing === 'own key' ? PATH : FORMER_PATH))!;
      await owners.enroll(owner, 7);
      expect(await owners.match(owner, 7)).toEqual({ match: true });
      expect(await owners.match(owner, 3)).toEqual({ match: false });
      expect(await entry(owner, FORMER_PATH)).toBeNull();
      if (sealing === 'own key') {
        expect(await entry(owner, PATH)).toMatchObject({ keyVersion: 2 });
        expect(await openCopy(owner, copy)).toBe('closed: key_deleted');
      }
    });
  }

  test('OpenKey\'s sessions never ask to decrypt with the network key, and talk to the ledger\'s node alone', async () => {
    const owner = await owners.create();
    const granted: Record<string, Record<string, unknown>> = {};
    const paths = new Set<string>();
    const origins = new Set<string>();
    const writeLifetimes: number[] = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      const { origin, pathname } = new URL(request.url);
      origins.add(origin);
      if (origin === current.host) paths.add(pathname);
      if (origin === current.host && pathname === '/delegate') {
        const credential = Buffer.from(request.headers.get('authorization') ?? '', 'base64url').toString('latin1');
        for (const [, encoded] of credential.matchAll(/urn:recap:([A-Za-z0-9_-]+)/g)) {
          // The byte after the ReCap in the credential can look like one more base64 character.
          const recap = Buffer.from(encoded!, 'base64url').toString('latin1');
          const { att } = JSON.parse(recap.slice(0, recap.lastIndexOf('}') + 1)) as { att: Record<string, Record<string, unknown>> };
          if (Object.values(att).some((abilities) => 'tinycloud.encryption/key.create' in abilities)) {
            // The header holds a CBOR CACAO, whose iat/exp are ISO dates, not SIWE text labels.
            const times = [...credential.matchAll(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z/g)].map(([time]) => Date.parse(time));
            writeLifetimes.push(Math.max(...times) - Math.min(...times));
          }
          for (const [resource, abilities] of Object.entries(att)) granted[resource] = { ...granted[resource], ...abilities };
        }
      }
      return await originalFetch(input, init);
    }, originalFetch);
    try {
      await owners.enroll(owner, 3);
      expect(await owners.match(owner, 3)).toEqual({ match: true });
      expect(await owners.remove(owner, 'withdrawal')).toBe(true);
    } finally {
      globalThis.fetch = originalFetch;
    }
    expect(writeLifetimes.length).toBeGreaterThan(0);
    for (const lifetime of writeLifetimes) expect(lifetime).toBe(120_000);
    const encryption = Object.fromEntries(Object.entries(granted).filter(([resource]) => resource.startsWith('urn:tinycloud:encryption:'))
      .map(([resource, abilities]) => [resource, Object.keys(abilities).sort()]));
    expect(encryption).toEqual({
      [ownerEncryptionNetwork(owner.key.address)]: ['tinycloud.encryption/network.create'],
      [voiceprintKeyUrn(owner.key.address)]: ['tinycloud.encryption/decrypt', 'tinycloud.encryption/key.create'],
    });
    // The ledger names the node: no location registry, no other node.
    expect([...origins]).toEqual([current.host]);
    expect([...paths].filter((path) => !isNodeProtocolPath(path))).toEqual([]);
  });

  test('only the owner\'s own key can destroy the voiceprint\'s key', async () => {
    const owner = await owners.create();
    await owners.enroll(owner, 3);
    const node = await readVoiceprintNodeInfo(current.host);
    const { nodeDid } = node;
    const siwe = buildVoiceprintKeyDeleteSiwe({ address: owner.key.address, nodeDid, issuedAt: new Date() });
    const send = async (signature: string) => await fetch(
      `${current.host}/encryption/networks/${ownerEncryptionNetwork(owner.key.address)}/key-actions/delete`,
      {
        method: 'POST', headers: { ...(siweToDelegationHeaders({ siwe, signature }) as Record<string, string>), 'content-type': 'application/json' },
        body: JSON.stringify({ keyPath: KEY }),
      },
    );
    const stranger = await send(await Wallet.createRandom().signMessage(siwe));
    expect([stranger.status, (await stranger.text()).split(':')[0]]).toEqual([403, 'owner_only']);
    expect(await owners.match(owner, 3)).toEqual({ match: true });

    const access = { host: current.host, privateKey: owner.privateKey.slice(2), node };
    expect(await destroyVoiceprintKey(access)).toBe('destroyed');
    expect(await destroyVoiceprintKey(access)).toBe('destroyed');
    expect(await destroyVoiceprintKey({ ...access, privateKey: Wallet.createRandom().privateKey.slice(2) })).toBe('absent');
  });

  describe('a node from before named keys', () => {
    beforeAll(async () => {
      // Only one node runs at a time: the tests above are finished, not concurrent with this group.
      await current.stop();
      earlier = await startRealNode(binary!, { namedKeys: false });
      const env = { ...process.env, TINYCLOUD_BIOMETRICS_NODE_URL: earlier.host };
      ownersOnEarlier = voiceprintOwners(database.prisma, { writer: biometricsSpaceWriterFromEnv(env), store: () => biometricsTemplateStoreFromEnv(env) });
    }, 180_000);
    test('a new recording is refused, and a former voiceprint can still be deleted', async () => {
      const owner = await ownersOnEarlier.create();
      await enrollFormer(owner, earlier);
      await expect(ownersOnEarlier.enroll(owner, 7)).rejects.toMatchObject({ failure: { status: 503, body: { error: 'template_storage_unavailable' } } });
      expect(await entry(owner, FORMER_PATH, earlier)).toMatchObject({ v: 1 });
      expect(await ownersOnEarlier.match(owner, 3)).toBe('409 template_not_enrolled');
      expect(await ownersOnEarlier.remove(owner, 'delete my voiceprint')).toBe(true);
      expect(await entry(owner, FORMER_PATH, earlier)).toBeNull();
    });
  });
}
