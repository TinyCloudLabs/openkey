// The owner's reserved `:biometrics` Space on the TinyCloud node. Each operation runs in its own short-lived
// TinyCloudNode session with the narrowest manifest that operation needs:
//   - write: lazily provisions the space and writes the encrypted `tinycloud.biometrics.voiceprint/v1` template at
//     `biometrics/voiceprint/v1/active.json` (kv `put` plus `network.create`; no `get` or `decrypt`);
//   - read (match only): kv `get` plus `decrypt` on that one key;
//   - delete (withdrawal, revoke-all, account deletion): kv `del` on that one key.
// The space's record in the owner's space registry is kept in a separate session on the account registry space
// (biometrics-space-registry.ts): `registerSpace` after a write (the caller runs it once its enroll lock is released)
// and `deleteTemplate` after a delete. That step never fails the write or delete it follows.
//
// The node is per call and always named by the caller (TC-4649): the ledger host of the template, null for
// TinyCloud's configured node (`nodeUrl`). Any other node, the one the owner chose for their account, is reached only
// inside a node egress session (biometrics-storage-host.ts, node-egress-gate.ts).
import { TinyCloudNode, type Manifest } from '@tinycloud/node-sdk';
import { Wallet } from 'ethers';
import {
  BIOMETRICS_SPACE,
  BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
  ConsentLinkError,
  ownerDidOf,
  UnavailableError,
  unavailableSpaceWriter,
  type BiometricsSpaceWriter,
  type OwnerKey,
  type VoiceprintTemplateV1,
} from './biometrics-consent-link';
import { unsealManagedKey } from './managed-key-signing';
import { biometricAuditLog } from './biometrics-consent';
import {
  parseOwnerDid,
  updateBiometricsSpaceRegistry,
  type CreateSpaceRegistryNode,
} from './biometrics-space-registry';
import {
  egressUserNodeRunner,
  onStorageNode,
  ownerChosenStorageNode,
  resolveStorageHost,
  storedTemplateHost,
  storageOptionsFor,
  type BiometricStorageOption,
  type BiometricStorageOptions,
  type UserNodeRunner,
} from './biometrics-storage-host';
import type { PrismaClient } from '@openkey/db';
import { logBiometricsSpaceRegistry, logBiometricsStorageHostsUnavailable } from '../log';

const LOCALHOST = new Set(['localhost', '127.0.0.1', '[::1]']);
const ONE_YEAR_MS = 365 * 86_400 * 1000;
const EPHEMERAL_SESSION_MS = 10 * 60 * 1000;

export interface StoredVoiceprintRecordV1 extends VoiceprintTemplateV1 {
  created_at: string;
  last_used_at: null;
  expires_at: string;
}

export interface BiometricsNodeSession {
  signIn(): Promise<unknown>;
  /** Raw KV of the signed-in session; used for delete, where it tells not-found apart from other failures. */
  readonly kv?: {
    delete(key: string, options?: { prefix?: string }): Promise<{ ok: boolean; error?: { code?: string; message?: string } }>;
  };
  ensureEncryptionNetwork(): Promise<unknown>;
  vault: {
    unlock(signer: Wallet): Promise<unknown>;
    put(key: string, value: unknown): Promise<{ ok: boolean; error?: { message?: string } }>;
    get?(key: string): Promise<{ ok: boolean; data?: { value?: unknown }; error?: { code?: string; message?: string } }>;
    delete?(key: string): Promise<{ ok: boolean; error?: { code?: string; message?: string } }>;
  };
}

export type CreateBiometricsNode = (input: {
  host: string;
  privateKey: string;
  manifest: Manifest;
  autoCreateSpace?: boolean;
  /** The owner's own node: the session talks to `host` alone (no registry lookup or fallback hosts). */
  userNode?: boolean;
}) => BiometricsNodeSession;

export interface TinyCloudBiometricsSpaceWriterDeps {
  /** TinyCloud's configured node: where a template with no recorded host is. */
  nodeUrl: string;
  now?: () => Date;
  unsealKey?: (key: OwnerKey, sealedBlob: string) => Promise<string>;
  createNode?: CreateBiometricsNode;
  /** Runs a session against the owner's own node; defaults to a vetted node egress session. */
  runUserNode?: UserNodeRunner;
  /**
   * The node hosting the owner's account registry space, where the `:biometrics` space is registered. Defaults to
   * `nodeUrl`: today the biometrics space and the account registry space are on the same TinyCloud node.
   */
  registryNodeUrl?: string;
  createRegistryNode?: CreateSpaceRegistryNode;
  registryTimeoutMs?: number;
}

function allowInsecureLocalhost(env: Record<string, string | undefined>): boolean {
  return env.BIOMETRICS_ALLOW_INSECURE_LOCALHOST === 'true' && env.NODE_ENV !== 'production';
}

/** Validates the configured TinyCloud node URL (HTTPS required, with dev loopback opt-in). */
export function parseBiometricsNodeUrl(
  raw: string | undefined,
  env: Record<string, string | undefined> = process.env,
): string | null {
  const trimmed = raw?.trim();
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const ok = parsed.protocol === 'https:'
    || (parsed.protocol === 'http:' && allowInsecureLocalhost(env) && LOCALHOST.has(parsed.hostname));
  return ok ? parsed.origin : null;
}

/**
 * Narrow write-only manifest for the reserved `:biometrics` space:
 *   - grants `tinycloud.kv` `put` ONLY on `vault/biometrics/voiceprint/v1/active.json` (`vault.put` prepends `vault/`, never `get`, `list`, or `decrypt`)
 *   - grants `network.create` on the owner's default encryption network so `ensureEncryptionNetwork()` succeeds lazily
 *   - never bootstraps the account or touches the public space
 */
export function biometricsSpaceManifest(address: string): Manifest {
  return {
    name: 'OpenKey Biometrics',
    app_id: 'so.openkey.biometrics',
    space: BIOMETRICS_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions: [
      { service: 'tinycloud.kv', path: `vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, actions: ['put'] },
      {
        service: 'tinycloud.encryption',
        path: `urn:tinycloud:encryption:did:pkh:eip155:1:${address}:default`,
        actions: ['network.create'],
      },
    ],
  };
}

/** Read-only manifest for a match: kv `get` and network `decrypt` on the template key, nothing else. */
export function biometricsSpaceReadManifest(address: string): Manifest {
  return {
    name: 'OpenKey Biometrics',
    app_id: 'so.openkey.biometrics',
    space: BIOMETRICS_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions: [
      { service: 'tinycloud.kv', path: `vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, actions: ['get'] },
      {
        service: 'tinycloud.encryption',
        path: `urn:tinycloud:encryption:did:pkh:eip155:1:${address}:default`,
        actions: ['decrypt'],
      },
    ],
  };
}

/** Delete-only manifest: kv `del` on the template key, nothing else. */
export function biometricsSpaceDeleteManifest(): Manifest {
  return {
    name: 'OpenKey Biometrics',
    app_id: 'so.openkey.biometrics',
    space: BIOMETRICS_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions: [
      { service: 'tinycloud.kv', path: `vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, actions: ['del'] },
    ],
  };
}

function defaultCreateNode(input: Parameters<CreateBiometricsNode>[0]): BiometricsNodeSession {
  return new TinyCloudNode({
    host: input.host,
    privateKey: input.privateKey,
    prefix: BIOMETRICS_SPACE,
    manifest: input.manifest,
    sessionExpirationMs: EPHEMERAL_SESSION_MS,
    autoCreateSpace: input.autoCreateSpace ?? true,
    includeAccountRegistryPermissions: false,
    autoBootstrapAccount: false,
    ...(input.userNode ? { tinycloudRegistryUrl: null, tinycloudFallbackHosts: null, autoDiscoverLocalNode: false } : {}),
  }) as unknown as BiometricsNodeSession;
}

function stripHexPrefix(hex: string): string {
  return hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
}

/**
 * Builds a real `BiometricsSpaceWriter` backed by the owner's TinyCloud node.
 * Unseals the owner's canonical managed key inside the TEE only for the duration of this write, lazily provisions
 * the `:biometrics` space + encryption network, seals the `v1` template via `vault.put`, and clears the plaintext
 * embedding copy in `finally`.
 */
export function createTinyCloudBiometricsSpaceWriter(
  deps: TinyCloudBiometricsSpaceWriterDeps,
): BiometricsSpaceWriter {
  const now = deps.now ?? (() => new Date());
  const unsealKey = deps.unsealKey ?? (async (key, blob) => await unsealManagedKey(key, blob));
  const createNode = deps.createNode ?? defaultCreateNode;
  const runUserNode = deps.runUserNode ?? egressUserNodeRunner();

  return {
    async provisionAndStoreTemplate({ space, path, template, keyRecord, storageHost }) {
      if (space !== BIOMETRICS_SPACE) {
        throw new Error(`refusing to write voiceprint outside reserved ${BIOMETRICS_SPACE} space`);
      }
      if (!keyRecord.sealedBlob) {
        throw new UnavailableError('managed_key_required');
      }

      const issuedAt = now();
      const record: StoredVoiceprintRecordV1 = {
        schema: template.schema,
        embedding_fp32_b64: template.embedding_fp32_b64,
        dim: template.dim,
        model_id: template.model_id,
        model_version: template.model_version,
        channel_type: template.channel_type,
        enrolled_speech_secs: template.enrolled_speech_secs,
        calibration_version: template.calibration_version ?? 'cosine-clip-v1',
        consent_record_id: template.consent_record_id,
        ...(template.sealed_voiceprint ? { sealed_voiceprint: template.sealed_voiceprint } : {}),
        created_at: issuedAt.toISOString(),
        last_used_at: null,
        expires_at: new Date(issuedAt.getTime() + ONE_YEAR_MS).toISOString(),
      };

      try {
        const rawPrivateKey = stripHexPrefix(await unsealKey(keyRecord, keyRecord.sealedBlob));
        const wallet = new Wallet(`0x${rawPrivateKey}`);
        const manifest = biometricsSpaceManifest(wallet.address);
        await onStorageNode(storageHost, deps.nodeUrl, runUserNode, async (host, userNode) => {
          const node = createNode({ host, privateKey: rawPrivateKey, manifest, ...(userNode ? { userNode } : {}) });
          await node.signIn();
          await node.ensureEncryptionNetwork();
          await node.vault.unlock(wallet);
          const result = await node.vault.put(path, record);
          if (!result.ok) {
            throw new Error(`biometrics vault put failed: ${result.error?.message ?? 'unknown error'}`);
          }
        });
      } finally {
        record.embedding_fp32_b64 = '';
      }
    },

    async registerSpace({ ownerDid, keyRecord, storageHost }) {
      // Never throws: the template is already stored. A failure is logged and the next enroll retries. The record's
      // host is set to the node just written, so a record left `active` on an earlier node is moved to this one.
      try {
        const owner = parseOwnerDid(ownerDid);
        if (!keyRecord.sealedBlob || !owner || owner.address.toLowerCase() !== keyRecord.address.toLowerCase()) {
          throw new Error('biometrics space registry owner does not match the managed key');
        }
        const rawPrivateKey = stripHexPrefix(await unsealKey(keyRecord, keyRecord.sealedBlob));
        await updateBiometricsSpaceRegistry('register', {
          host: deps.registryNodeUrl ?? deps.nodeUrl,
          privateKey: rawPrivateKey,
          ownerDid,
          now: now(),
          spaceHost: storageHost ?? deps.nodeUrl,
          ...(deps.createRegistryNode ? { createNode: deps.createRegistryNode } : {}),
        }, deps.registryTimeoutMs);
      } catch (error) {
        logBiometricsSpaceRegistry('register', { error });
      }
    },

    async ensureSpace({ ownerDid, keyRecord, storageHost }) {
      const owner = parseOwnerDid(ownerDid);
      if (!keyRecord.sealedBlob) throw new UnavailableError('managed_key_required');
      if (!owner || owner.address.toLowerCase() !== keyRecord.address.toLowerCase()) {
        throw new Error('biometrics space owner does not match the managed key');
      }
      const rawPrivateKey = stripHexPrefix(await unsealKey(keyRecord, keyRecord.sealedBlob));
      const manifest = biometricsSpaceManifest(new Wallet(`0x${rawPrivateKey}`).address);
      await onStorageNode(storageHost, deps.nodeUrl, runUserNode, async (host, userNode) => {
        const node = createNode({ host, privateKey: rawPrivateKey, manifest, ...(userNode ? { userNode } : {}) });
        await node.signIn();
        await node.ensureEncryptionNetwork();
      });
    },

    async storageOptions({ ownNode }): Promise<BiometricStorageOptions> {
      return storageOptionsFor(ownNode, deps.nodeUrl);
    },
  };
}

/**
 * Selects the configured `BiometricsSpaceWriter` from environment variables.
 * Fails closed to `unavailableSpaceWriter` unless `TINYCLOUD_BIOMETRICS_NODE_URL` is a valid HTTPS URL
 * (or dev loopback URL), so unconfigured environments refuse enrollment before extracting audio.
 */
export function biometricsSpaceWriterFromEnv(
  env: Record<string, string | undefined> = process.env,
): BiometricsSpaceWriter {
  const nodeUrl = parseBiometricsNodeUrl(env.TINYCLOUD_BIOMETRICS_NODE_URL, env);
  if (!nodeUrl) return unavailableSpaceWriter;
  return createTinyCloudBiometricsSpaceWriter({ nodeUrl });
}

export type EnsureBiometricsSpaceDatabase = Pick<PrismaClient, 'ethereumKey' | 'biometricConsentRecord' | 'accountSetupRequest'>;

/**
 * The node the owner chose for their account (`ownerChosenStorageNode`), or null when the lookup fails: TinyCloud's
 * node is then the only choice offered.
 */
export async function ownStorageNodeOrNone(
  database: Pick<PrismaClient, 'accountSetupRequest'>,
  key: { id: string; userId: string | null },
): Promise<string | null> {
  try {
    return await ownerChosenStorageNode(database, key);
  } catch (error) {
    logBiometricsStorageHostsUnavailable(error);
    return null;
  }
}

/**
 * Makes sure the `:biometrics` space of `userDid` (the did:pkh of the account's canonical managed key) exists on
 * `host` and is in the owner's space registry with that host. `host` must be one of the owner's storage options
 * (TinyCloud's node, or the node the owner chose for their account on OpenKey's account setup page), checked here;
 * with a template already stored, only its node is accepted. Returns the chosen option. Throws `ConsentLinkError`
 * (400/404/409/503) for a refused request and the node's error when the space cannot be created there.
 */
export async function ensureBiometricsSpace(
  database: EnsureBiometricsSpaceDatabase,
  input: { userDid: string; host: string },
  writer: BiometricsSpaceWriter = biometricsSpaceWriterFromEnv(),
): Promise<BiometricStorageOption> {
  const refuse = (status: 400 | 404 | 409 | 503, error: string): never => {
    throw new ConsentLinkError({ status, body: { error } });
  };
  const owner = parseOwnerDid(input.userDid);
  if (!owner) return refuse(400, 'invalid_user_did');
  if (!writer.storageOptions || !writer.ensureSpace) return refuse(503, 'template_storage_unavailable');
  const keyRecord = await database.ethereumKey.findFirst({
    where: {
      address: { equals: owner.address, mode: 'insensitive' },
      keyType: 'MANAGED',
      archivedAt: null,
      isCanonicalTinyCloud: true,
      custody: 'PERSONAL',
      userId: { not: null },
    },
    select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
  });
  if (!keyRecord?.userId) return refuse(404, 'not_found');
  const ownerDid = ownerDidOf(keyRecord.address);
  const options = await writer.storageOptions({ ownNode: await ownStorageNodeOrNone(database, keyRecord) });
  const resolved = resolveStorageHost({
    requested: input.host,
    storedHost: storedTemplateHost(await biometricAuditLog(database, keyRecord.userId)),
    options,
  });
  if (!resolved.ok) return refuse(resolved.status, resolved.code);
  const chosen = resolved.host === null
    ? options.hosts.find((option) => option.tinycloud)!
    : options.hosts.find((option) => option.host === resolved.host)!;
  await writer.ensureSpace({ ownerDid, keyRecord, storageHost: resolved.host });
  await writer.registerSpace?.({ ownerDid, keyRecord, storageHost: resolved.host });
  return chosen;
}

/** Reads and deletes the owner's stored template (the read is for a server-side match only; it is never returned). */
export interface BiometricsTemplateStore {
  /** `storageHost`: the template's ledger host (null: TinyCloud's configured node). */
  readTemplate(keyRecord: OwnerKey, storageHost: string | null): Promise<StoredVoiceprintRecordV1 | null>;
  /** Deletes the template, with the owner's key, on its node (null: TinyCloud's); `absent` when there was none. */
  deleteTemplate(keyRecord: OwnerKey, storageHost: string | null): Promise<'deleted' | 'absent'>;
}

export const unavailableTemplateStore: BiometricsTemplateStore = {
  async readTemplate() {
    throw new UnavailableError('template_storage_unavailable');
  },
  async deleteTemplate() {
    throw new UnavailableError('template_storage_unavailable');
  },
};

export function createTinyCloudBiometricsTemplateStore(
  deps: TinyCloudBiometricsSpaceWriterDeps,
): BiometricsTemplateStore {
  const now = deps.now ?? (() => new Date());
  const unsealKey = deps.unsealKey ?? (async (key, blob) => await unsealManagedKey(key, blob));
  const createNode = deps.createNode ?? defaultCreateNode;
  const runUserNode = deps.runUserNode ?? egressUserNodeRunner();

  /** Runs `fn` in a signed-in, unlocked session on the template's node. */
  async function withSession<T>(
    keyRecord: OwnerKey,
    storageHost: string | null,
    manifestFor: (address: string) => Manifest,
    fn: (node: BiometricsNodeSession) => Promise<T>,
  ): Promise<{ value: T; rawPrivateKey: string; ownerDid: string }> {
    if (!keyRecord.sealedBlob) throw new UnavailableError('managed_key_required');
    const rawPrivateKey = stripHexPrefix(await unsealKey(keyRecord, keyRecord.sealedBlob));
    const wallet = new Wallet(`0x${rawPrivateKey}`);
    const value = await onStorageNode(storageHost, deps.nodeUrl, runUserNode, async (host, userNode) => {
      const node = createNode({
        host,
        privateKey: rawPrivateKey,
        manifest: manifestFor(wallet.address),
        autoCreateSpace: false,
        ...(userNode ? { userNode } : {}),
      });
      await node.signIn();
      await node.vault.unlock(wallet);
      return await fn(node);
    });
    return { value, rawPrivateKey, ownerDid: ownerDidOf(wallet.address) };
  }

  return {
    async readTemplate(keyRecord, storageHost) {
      const { value } = await withSession(keyRecord, storageHost, biometricsSpaceReadManifest, async (node) => {
        if (!node.vault.get) throw new Error('biometrics vault get is not available');
        const result = await node.vault.get(BIOMETRICS_VOICEPRINT_TEMPLATE_PATH);
        if (!result.ok) {
          if (result.error?.code === 'KEY_NOT_FOUND') return null;
          throw new Error(`biometrics vault get failed: ${result.error?.code ?? 'unknown error'}`);
        }
        const stored = result.data?.value;
        if (typeof stored !== 'object' || stored === null) return null;
        return stored as StoredVoiceprintRecordV1;
      });
      return value;
    },
    async deleteTemplate(keyRecord, storageHost) {
      const { value: outcome, rawPrivateKey, ownerDid } = await withSession(
        keyRecord,
        storageHost,
        () => biometricsSpaceDeleteManifest(),
        async (node): Promise<'deleted' | 'absent'> => {
          // `vault.delete` reports every failure as not-found, so the one stored entry (`vault/<path>`;
          // network-encrypted vaults keep nothing else) is deleted through the raw KV, which keeps a 404 apart from
          // other failures. Any other answer, or no answer, throws: the purge is not recorded (fail closed).
          if (!node.kv) throw new Error('biometrics kv is not available');
          const result = await node.kv.delete(`vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, { prefix: '' });
          if (result.ok) return 'deleted';
          if (result.error?.code === 'KV_NOT_FOUND') return 'absent';
          throw new Error(`biometrics vault delete failed: ${result.error?.code ?? 'unknown error'}`);
        },
      );
      // The node holds no template now (every purge path ends here). The record is marked `deleted`, never removed;
      // a missing record stays missing. A failure only logs and never blocks the erasure: the next enrollment sets
      // the record's host to the node it writes to (`registerSpace`), and the storage choices never come from it.
      // The registry is on TinyCloud's configured node, so this runs once the owner's node session has ended: that
      // session reaches the owner's node alone, and no request outside it can reach that node.
      await updateBiometricsSpaceRegistry('mark_deleted', {
        host: deps.registryNodeUrl ?? deps.nodeUrl,
        privateKey: rawPrivateKey,
        ownerDid,
        now: now(),
        ...(deps.createRegistryNode ? { createNode: deps.createRegistryNode } : {}),
      }, deps.registryTimeoutMs);
      return outcome;
    },
  };
}

/** The template store for the configured node, or the fail-closed default when none is configured. */
export function biometricsTemplateStoreFromEnv(
  env: Record<string, string | undefined> = process.env,
): BiometricsTemplateStore {
  const nodeUrl = parseBiometricsNodeUrl(env.TINYCLOUD_BIOMETRICS_NODE_URL, env);
  if (!nodeUrl) return unavailableTemplateStore;
  return createTinyCloudBiometricsTemplateStore({ nodeUrl });
}
