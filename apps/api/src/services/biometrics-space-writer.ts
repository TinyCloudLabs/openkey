// The owner's reserved `:biometrics` Space on the TinyCloud node. Each operation runs in its own short-lived
// TinyCloudNode session with the narrowest manifest that operation needs:
//   - write: lazily provisions the space and writes the encrypted `tinycloud.biometrics.voiceprint/v1` template at
//     `biometrics/voiceprint/v1/active.json` (kv `put` plus `network.create`; no `get` or `decrypt`);
//   - read (match only): kv `get` plus `decrypt` on that one key;
//   - delete (withdrawal, revoke-all, account deletion): kv `del` on that one key.
// The space's record in the owner's space registry is kept in a separate session on the account registry space
// (biometrics-space-registry.ts): `registerSpace` after a write (the caller runs it once its enroll lock is released)
// and `deleteTemplate` after a delete. That step never fails the write or delete it follows.
import { TinyCloudNode, type Manifest } from '@tinycloud/node-sdk';
import { Wallet } from 'ethers';
import {
  BIOMETRICS_SPACE,
  BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
  ownerDidOf,
  UnavailableError,
  unavailableSpaceWriter,
  type BiometricsSpaceWriter,
  type OwnerKey,
  type VoiceprintTemplateV1,
} from './biometrics-consent-link';
import { unsealManagedKey } from './managed-key-signing';
import { logBiometricsSpaceRegistry } from '../log';
import {
  parseOwnerDid,
  updateBiometricsSpaceRegistry,
  type CreateSpaceRegistryNode,
} from './biometrics-space-registry';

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

export interface TinyCloudBiometricsSpaceWriterDeps {
  nodeUrl: string;
  now?: () => Date;
  unsealKey?: (key: OwnerKey, sealedBlob: string) => Promise<string>;
  createNode?: (input: { host: string; privateKey: string; manifest: Manifest; autoCreateSpace?: boolean }) => BiometricsNodeSession;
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

function defaultCreateNode(input: { host: string; privateKey: string; manifest: Manifest; autoCreateSpace?: boolean }): BiometricsNodeSession {
  return new TinyCloudNode({
    host: input.host,
    privateKey: input.privateKey,
    prefix: BIOMETRICS_SPACE,
    manifest: input.manifest,
    sessionExpirationMs: EPHEMERAL_SESSION_MS,
    autoCreateSpace: input.autoCreateSpace ?? true,
    includeAccountRegistryPermissions: false,
    autoBootstrapAccount: false,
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

  return {
    async provisionAndStoreTemplate({ space, path, template, keyRecord }) {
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
        const node = createNode({ host: deps.nodeUrl, privateKey: rawPrivateKey, manifest });
        await node.signIn();
        await node.ensureEncryptionNetwork();
        await node.vault.unlock(wallet);
        const result = await node.vault.put(path, record);
        if (!result.ok) {
          throw new Error(`biometrics vault put failed: ${result.error?.message ?? 'unknown error'}`);
        }
      } finally {
        record.embedding_fp32_b64 = '';
      }
    },

    async registerSpace({ ownerDid, keyRecord }) {
      // Never throws: the template is already stored. A failure is logged and the next enroll retries.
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
          ...(deps.createRegistryNode ? { createNode: deps.createRegistryNode } : {}),
        }, deps.registryTimeoutMs);
      } catch (error) {
        logBiometricsSpaceRegistry('register', { error });
      }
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

/** Reads and deletes the owner's stored template (the read is for a server-side match only; it is never returned). */
export interface BiometricsTemplateStore {
  readTemplate(keyRecord: OwnerKey): Promise<StoredVoiceprintRecordV1 | null>;
  /** Deletes the template; `absent` when there was none. */
  deleteTemplate(keyRecord: OwnerKey): Promise<'deleted' | 'absent'>;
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

  async function session(keyRecord: OwnerKey, manifestFor: (address: string) => Manifest) {
    if (!keyRecord.sealedBlob) throw new UnavailableError('managed_key_required');
    const rawPrivateKey = stripHexPrefix(await unsealKey(keyRecord, keyRecord.sealedBlob));
    const wallet = new Wallet(`0x${rawPrivateKey}`);
    const node = createNode({ host: deps.nodeUrl, privateKey: rawPrivateKey, manifest: manifestFor(wallet.address), autoCreateSpace: false });
    await node.signIn();
    await node.vault.unlock(wallet);
    return { node, rawPrivateKey, ownerDid: ownerDidOf(wallet.address) };
  }

  return {
    async readTemplate(keyRecord) {
      const { node } = await session(keyRecord, biometricsSpaceReadManifest);
      if (!node.vault.get) throw new Error('biometrics vault get is not available');
      const result = await node.vault.get(BIOMETRICS_VOICEPRINT_TEMPLATE_PATH);
      if (!result.ok) {
        if (result.error?.code === 'KEY_NOT_FOUND') return null;
        throw new Error(`biometrics vault get failed: ${result.error?.code ?? 'unknown error'}`);
      }
      const value = result.data?.value;
      if (typeof value !== 'object' || value === null) return null;
      return value as StoredVoiceprintRecordV1;
    },
    async deleteTemplate(keyRecord) {
      const { node, rawPrivateKey, ownerDid } = await session(keyRecord, () => biometricsSpaceDeleteManifest());
      // `vault.delete` reports every failure as not-found, so the one stored entry (`vault/<path>`; network-encrypted
      // vaults keep nothing else) is deleted through the raw KV, which keeps a 404 apart from other failures.
      if (!node.kv) throw new Error('biometrics kv is not available');
      const result = await node.kv.delete(`vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`, { prefix: '' });
      let outcome: 'deleted' | 'absent';
      if (result.ok) outcome = 'deleted';
      else if (result.error?.code === 'KV_NOT_FOUND') outcome = 'absent';
      else throw new Error(`biometrics vault delete failed: ${result.error?.code ?? 'unknown error'}`);
      // The node holds no template now (every purge path ends here). The record is marked `deleted`, never removed;
      // a missing record stays missing. A failure only logs and never blocks the erasure.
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
