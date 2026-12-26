// The owner's reserved `:biometrics` Space on the TinyCloud node. Each operation runs in its own short-lived
// TinyCloudNode session with the narrowest manifest that operation needs:
//   - write: lazily provisions the space and the voiceprint's own key, and writes the `tinycloud.biometrics.voiceprint/v1`
//     template, sealed under that key, at `BIOMETRICS_VOICEPRINT_TEMPLATE_PATH` (kv `put`, `network.create` and
//     `key.create`; no `get` or `decrypt`). It never writes over an entry;
//   - read (match only): kv `get` plus `decrypt` on the voiceprint's own key;
//   - delete (withdrawal, revoke-all, account deletion): the key is destroyed first (biometrics-voiceprint-key.ts), then
//     kv `del` on the template.
// No session here can decrypt with the owner's network key. A voiceprint enrolled before TC-4655 was sealed under that
// one, at `BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH`: it is never read, and every delete covers its path too.
// The space's record in the owner's space registry is kept in a separate session on the account registry space
// (biometrics-space-registry.ts): `registerSpace` after a write (the caller runs it once its enroll lock is released)
// and `deleteTemplate` after a delete. That step never fails the write or delete it follows.
//
// The node is per call and always named by the caller (TC-4649): the ledger host of the template, null for
// TinyCloud's configured node (`nodeUrl`). Any other node, the one the owner chose for their account, is reached only
// inside a node egress session (biometrics-storage-host.ts, node-egress-gate.ts).
import { TinyCloudNode, type Manifest, type TinyCloudNodeConfig } from '@tinycloud/node-sdk-credentials';
import { createNamedKeyClient } from '@tinycloud/node-sdk-credentials/encryption-keys';
import { Wallet } from 'ethers';
import {
  BIOMETRICS_SPACE,
  BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH,
  BIOMETRICS_VOICEPRINT_KEY_PATH,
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
  destroyVoiceprintKey,
  NodeNotServingError,
  ownerEncryptionNetwork,
  readVoiceprintNodeInfo,
  VOICEPRINT_KEY_CREATE,
  voiceprintKeyUrn,
  type VoiceprintNodeInfo,
} from './biometrics-voiceprint-key';
import {
  parseOwnerDid,
  updateBiometricsSpaceRegistry,
  type CreateSpaceRegistryNode,
} from './biometrics-space-registry';
import {
  egressUserNodeRunner,
  ledgerStorageHost,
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
import { TINYCLOUD_NODE_DIDS } from './account-setup';
import { OwnNodeError } from './own-node-egress';
import { logBiometricsSpaceRegistry, logBiometricsStorageHostsUnavailable } from '../log';

const LOCALHOST = new Set(['localhost', '127.0.0.1', '[::1]']);
const ONE_YEAR_MS = 365 * 86_400 * 1000;
const EPHEMERAL_SESSION_MS = 10 * 60 * 1000;
/**
 * How long the session that writes a voiceprint lasts. With the write's own deadline (ENROLL_NODE_WRITE_TIMEOUT_MS) it
 * ends well before the ledger stops counting that write as running (TEMPLATE_WRITE_LEASE_MS), so the node itself refuses
 * a request of that session that arrives later.
 */
const VOICEPRINT_WRITE_SESSION_MS = 2 * 60 * 1000;

export interface StoredVoiceprintRecordV1 extends VoiceprintTemplateV1 {
  created_at: string;
  last_used_at: null;
  expires_at: string;
}

type NodeResult = { ok: boolean; error?: { code?: string; message?: string } };

export interface BiometricsNodeSession {
  signIn(): Promise<unknown>;
  /** Raw KV of the signed-in session: it tells not-found apart from other failures. */
  readonly kv?: {
    delete(key: string, options?: { prefix?: string }): Promise<NodeResult>;
    head?(key: string, options?: { prefix?: string }): Promise<NodeResult>;
  };
  ensureEncryptionNetwork(): Promise<unknown>;
  readonly vault: {
    put(key: string, value: unknown, options: { keyPath: string; ifNoneMatch: '*' }): Promise<NodeResult>;
    get?(key: string, options: { keyPath: string; namedKeyOnly: true }): Promise<NodeResult & { data?: { value?: unknown } }>;
  };
  /** The owner's named keys, through the signed-in session. */
  namedKeys?(): {
    describeKey(path: string, options: { ability: string }): Promise<{ state: string; keyVersion: number } | null>;
    createKey(path: string): Promise<{ state: string; keyVersion: number }>;
  };
}

export type CreateBiometricsNode = (input: {
  host: string;
  privateKey: string;
  manifest: Manifest;
  autoCreateSpace?: boolean;
  /** Defaults to EPHEMERAL_SESSION_MS. */
  sessionExpirationMs?: number;
  /** The owner's own node: the session talks to `host` alone (no registry lookup or fallback hosts). */
  userNode?: boolean;
}) => BiometricsNodeSession;

export interface TinyCloudBiometricsSpaceWriterDeps {
  /** TinyCloud's configured node: where a template with no recorded host is. */
  nodeUrl: string;
  now?: () => Date;
  unsealKey?: (key: OwnerKey, sealedBlob: string) => Promise<string>;
  createNode?: CreateBiometricsNode;
  /** Identity and features of a node, and the destruction of the owner's voiceprint key on it. */
  readNodeInfo?: typeof readVoiceprintNodeInfo;
  destroyKey?: typeof destroyVoiceprintKey;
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

function biometricsManifest(permissions: NonNullable<Manifest['permissions']>): Manifest {
  return {
    name: 'OpenKey Biometrics',
    app_id: 'so.openkey.biometrics',
    space: BIOMETRICS_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions,
  };
}

/**
 * Narrow write-only manifest for the reserved `:biometrics` space:
 *   - grants `tinycloud.kv` `put` ONLY on the template (`vault.put` prepends `vault/`, never `get`, `list`, or `decrypt`)
 *   - grants `network.create` on the owner's default encryption network so `ensureEncryptionNetwork()` succeeds lazily
 *   - grants `key.create` on the voiceprint's own key, and no other key
 *   - never bootstraps the account or touches the public space
 */
export function biometricsSpaceManifest(address: string): Manifest {
  return biometricsManifest([
    { service: 'tinycloud.kv', path: `vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, actions: ['put'] },
    { service: 'tinycloud.encryption', path: ownerEncryptionNetwork(address), actions: ['network.create'] },
    { service: 'tinycloud.encryption', path: voiceprintKeyUrn(address), actions: ['key.create'] },
  ]);
}

/** Read-only manifest for a match: kv `get` on the template and `decrypt` on the voiceprint's own key, nothing else. */
export function biometricsSpaceReadManifest(address: string): Manifest {
  return biometricsManifest([
    { service: 'tinycloud.kv', path: `vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, actions: ['get'] },
    { service: 'tinycloud.encryption', path: voiceprintKeyUrn(address), actions: ['decrypt'] },
  ]);
}

/** Delete-only manifest: kv `del` on the two template paths, and `metadata` (is it there?) on the first. */
export function biometricsSpaceDeleteManifest(): Manifest {
  return biometricsManifest([
    { service: 'tinycloud.kv', path: `vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, actions: ['del', 'metadata'] },
    { service: 'tinycloud.kv', path: `vault/${BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH}`, actions: ['del'] },
  ]);
}

/**
 * Keeps a session on its `host`. The ledger names the template's node, so the owner's location record is not looked up:
 * the SDK would follow it to another node, or refuse a `:biometrics` space it does not list.
 */
export const LEDGER_NAMED_HOST: TinyCloudNodeConfig['registryVerdictCache'] = {
  get: async ({ subject }) => ({ status: 'unregistered', subject, source: 'offchain', hosts: [] }),
  invalidate() {},
};

function defaultCreateNode(input: Parameters<CreateBiometricsNode>[0]): BiometricsNodeSession {
  const node = new TinyCloudNode({
    host: input.host,
    privateKey: input.privateKey,
    prefix: BIOMETRICS_SPACE,
    manifest: input.manifest,
    sessionExpirationMs: input.sessionExpirationMs ?? EPHEMERAL_SESSION_MS,
    autoCreateSpace: input.autoCreateSpace ?? true,
    includeAccountRegistryPermissions: false,
    autoBootstrapAccount: false,
    registryVerdictCache: LEDGER_NAMED_HOST,
    tinycloudFallbackHosts: null,
    autoDiscoverLocalNode: false,
  });
  return {
    signIn: () => node.signIn(),
    ensureEncryptionNetwork: () => node.ensureEncryptionNetwork(),
    get kv() { return node.kv as BiometricsNodeSession['kv']; },
    get vault() { return node.vault as BiometricsNodeSession['vault']; },
    namedKeys: () => createNamedKeyClient(node),
  };
}

/**
 * The voiceprint's own key: created on first use, and again (a new version) after it was destroyed. Not created once
 * `signal` is aborted.
 */
async function installVoiceprintKey(
  node: BiometricsNodeSession,
  signal: AbortSignal | undefined,
): Promise<{ keyVersion: number; stillActive(): Promise<boolean> }> {
  if (!node.namedKeys) throw new Error('biometrics named keys are not available');
  const keys = node.namedKeys();
  const describe = () => keys.describeKey(BIOMETRICS_VOICEPRINT_KEY_PATH, { ability: VOICEPRINT_KEY_CREATE });
  const found = await describe();
  signal?.throwIfAborted();
  const { keyVersion } = found && found.state !== 'deleted' ? found : await keys.createKey(BIOMETRICS_VOICEPRINT_KEY_PATH);
  return {
    keyVersion,
    async stillActive() {
      const now = await describe();
      return now?.state === 'active' && now.keyVersion === keyVersion;
    },
  };
}

/** The egress codes of a node that gave no answer. The others are an answer, or a host, that OpenKey refuses. */
const NO_ANSWER: Record<string, true> = {
  dns_failed: true, connect_timeout: true, request_failed: true, timeout: true, aborted: true,
  NODE_NOT_RESPONDING: true, NETWORK_ERROR: true,
};

/**
 * Reads the identity of the node for ledger host `storageHost`, once, from that node alone. A node of the owner's own
 * that states an identity of TinyCloud's is refused; one that gives no answer throws `own_node_unreachable`.
 */
function storageNodeReader(
  deps: Pick<TinyCloudBiometricsSpaceWriterDeps, 'nodeUrl' | 'readNodeInfo'>,
  runUserNode: UserNodeRunner,
): (storageHost: string | null) => Promise<VoiceprintNodeInfo> {
  const read = deps.readNodeInfo ?? readVoiceprintNodeInfo;
  return async (storageHost) => {
    const ownNode = ledgerStorageHost(storageHost, deps.nodeUrl) !== null;
    let info: VoiceprintNodeInfo;
    try {
      info = await onStorageNode(storageHost, deps.nodeUrl, runUserNode, async (host) => await read(host));
    } catch (error) {
      if (ownNode && nodeNotAnswering(error)) {
        throw new OwnNodeError('own_node_unreachable');
      }
      throw error;
    }
    // Any other identity is taken as stated and not compared with an earlier one: a rebuilt node must still take a
    // delete. An owner's node that states the identity of another node of the same owner is not told apart.
    if (ownNode && TINYCLOUD_NODE_DIDS.has(info.nodeDid)) throw new Error('biometrics node identity is refused');
    return info;
  };
}

function nodeNotAnswering(error: unknown): boolean {
  if (error instanceof NodeNotServingError) return true;
  return typeof error === 'object' && error !== null && 'code' in error
    && typeof error.code === 'string' && Object.hasOwn(NO_ANSWER, error.code);
}

export function isOwnNodeUnreachable(error: unknown): boolean {
  return error instanceof OwnNodeError && error.code === 'own_node_unreachable';
}

/**
 * Whether the account's stored voiceprint is on a node of the owner's own, and whether that node answers now: the
 * condition under which a deletion fails with the reason `own_node_unreachable`. Reads the ledger and the node's public
 * `/info`; signs, unseals and changes nothing.
 */
export async function ownVoiceprintNodeStatus(
  database: Pick<PrismaClient, 'biometricConsentRecord'>,
  userId: string,
  deps: Pick<TinyCloudBiometricsSpaceWriterDeps, 'nodeUrl' | 'readNodeInfo' | 'runUserNode'> = {
    nodeUrl: parseBiometricsNodeUrl(process.env.TINYCLOUD_BIOMETRICS_NODE_URL) ?? '',
  },
): Promise<'not_on_own_node' | 'answers' | 'unreachable' | 'refused'> {
  const storageHost = storedTemplateHost(await biometricAuditLog(database, userId)) ?? null;
  if (ledgerStorageHost(storageHost, deps.nodeUrl) === null) return 'not_on_own_node';
  try {
    await storageNodeReader(deps, deps.runUserNode ?? egressUserNodeRunner())(storageHost);
    return 'answers';
  } catch (error) {
    return isOwnNodeUnreachable(error) ? 'unreachable' : 'refused';
  }
}

function stripHexPrefix(hex: string): string {
  return hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
}

/**
 * Builds a real `BiometricsSpaceWriter` backed by the owner's TinyCloud node.
 * Unseals the owner's canonical managed key inside the TEE only for the duration of this write, lazily provisions
 * the `:biometrics` space, encryption network and voiceprint key, seals the `v1` template under that key via
 * `vault.put`, and clears the plaintext embedding copy in `finally`.
 */
export function createTinyCloudBiometricsSpaceWriter(
  deps: TinyCloudBiometricsSpaceWriterDeps,
): BiometricsSpaceWriter {
  const now = deps.now ?? (() => new Date());
  const unsealKey = deps.unsealKey ?? (async (key, blob) => await unsealManagedKey(key, blob));
  const createNode = deps.createNode ?? defaultCreateNode;
  const runUserNode = deps.runUserNode ?? egressUserNodeRunner();
  const readStorageNode = storageNodeReader(deps, runUserNode);
  /** A voiceprint is stored only where it can have its own key. */
  const requireStorage = async (storageHost: string | null) => {
    if (!(await readStorageNode(storageHost)).namedKeys) throw new UnavailableError('template_storage_unavailable');
  };

  return {
    async requireStorage({ storageHost }) {
      await requireStorage(storageHost);
    },

    async provisionAndStoreTemplate({ space, path, template, keyRecord, storageHost, signal }) {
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
          // Given up meanwhile: no session is started, no key is made and nothing is written from here on.
          signal?.throwIfAborted();
          const node = createNode({
            host, privateKey: rawPrivateKey, manifest, sessionExpirationMs: VOICEPRINT_WRITE_SESSION_MS, ...(userNode ? { userNode } : {}),
          });
          await node.signIn();
          await node.ensureEncryptionNetwork();
          const key = await installVoiceprintKey(node, signal);
          signal?.throwIfAborted();
          // Create-only: an earlier voiceprint is deleted before a new one is written, never written over.
          const result = await node.vault.put(path, record, { keyPath: BIOMETRICS_VOICEPRINT_KEY_PATH, ifNoneMatch: '*' });
          if (!result.ok) {
            throw new Error(`biometrics vault put failed: ${result.error?.message ?? 'unknown error'}`);
          }
          // A purge that destroyed the key meanwhile would leave a template nobody can open.
          if (!await key.stillActive()) throw new Error('biometrics key changed during the write');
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
      await requireStorage(storageHost);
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
  /**
   * Destroys the voiceprint's own key, then deletes the template (at either path), on its node (null: TinyCloud's);
   * `absent` when there was no template. Throws unless the node confirms both. Safe to repeat.
   */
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
  const destroyKey = deps.destroyKey ?? destroyVoiceprintKey;
  const readStorageNode = storageNodeReader(deps, runUserNode);

  /** Runs `fn` in a signed-in session on the template's node. */
  async function withSession<T>(
    keyRecord: OwnerKey,
    storageHost: string | null,
    manifestFor: (address: string) => Manifest,
    fn: (node: BiometricsNodeSession, access: { host: string; privateKey: string }) => Promise<T>,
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
      return await fn(node, { host, privateKey: rawPrivateKey });
    });
    return { value, rawPrivateKey, ownerDid: ownerDidOf(wallet.address) };
  }

  /** Whether an entry is stored at `path`; throws when the node does not say. */
  async function entryStored(node: BiometricsNodeSession, path: string): Promise<boolean> {
    if (!node.kv?.head) throw new Error('biometrics kv is not available');
    const result = await node.kv.head(`vault/${path}`, { prefix: '' });
    if (result.ok) return true;
    if (result.error?.code === 'KV_NOT_FOUND') return false;
    throw new Error(`biometrics kv head failed: ${result.error?.code ?? 'unknown error'}`);
  }

  return {
    async readTemplate(keyRecord, storageHost) {
      const { value } = await withSession(keyRecord, storageHost, biometricsSpaceReadManifest, async (node) => {
        if (!node.vault.get) throw new Error('biometrics vault get is not available');
        const result = await node.vault.get(BIOMETRICS_VOICEPRINT_TEMPLATE_PATH, {
          keyPath: BIOMETRICS_VOICEPRINT_KEY_PATH, namedKeyOnly: true,
        });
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
      // Read and checked before the owner's key is unsealed; the message it signs names this identity.
      const identity = await readStorageNode(storageHost);
      const { value: outcome, rawPrivateKey, ownerDid } = await withSession(
        keyRecord,
        storageHost,
        () => biometricsSpaceDeleteManifest(),
        async (node, access): Promise<'deleted' | 'absent'> => {
          // The key goes first. A template sealed under it is deleted only once the node has confirmed that, so as
          // long as one is stored, a repeated delete still knows there is a key to destroy.
          const key = await destroyKey({ ...access, node: identity });
          if (key === 'unsupported' && await entryStored(node, BIOMETRICS_VOICEPRINT_TEMPLATE_PATH)) {
            throw new Error('biometrics key cannot be destroyed: the node serves no named keys');
          }
          // `vault.delete` reports every failure as not-found, so the stored entry (`vault/<path>`;
          // network-encrypted vaults keep nothing else) is deleted through the raw KV, which keeps a 404 apart from
          // other failures. Any other answer, or no answer, throws: the purge is not recorded (fail closed).
          if (!node.kv) throw new Error('biometrics kv is not available');
          let outcome: 'deleted' | 'absent' = 'absent';
          for (const path of [BIOMETRICS_VOICEPRINT_TEMPLATE_PATH, BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH]) {
            const result = await node.kv.delete(`vault/${path}`, { prefix: '' });
            if (result.ok) outcome = 'deleted';
            else if (result.error?.code !== 'KV_NOT_FOUND') {
              throw Object.assign(new Error(`biometrics vault delete failed: ${result.error?.code ?? 'unknown error'}`), {
                code: result.error?.code,
              });
            }
          }
          return outcome;
        },
      ).catch((error: unknown) => {
        if (ledgerStorageHost(storageHost, deps.nodeUrl) !== null && nodeNotAnswering(error)) {
          throw new OwnNodeError('own_node_unreachable');
        }
        throw error;
      });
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
