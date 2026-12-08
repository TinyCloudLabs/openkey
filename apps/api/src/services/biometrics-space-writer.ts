// BiometricsSpaceWriter implementation: lazily provisions the owner's reserved `:biometrics` Space and writes
// an encrypted `tinycloud.biometrics.voiceprint/v1` template record under `biometrics/voiceprint/v1/active.json`
// using a narrow, write-only TinyCloudNode session (no `get` or `decrypt` grant).
import { TinyCloudNode, type Manifest } from '@tinycloud/node-sdk';
import { Wallet } from 'ethers';
import {
  BIOMETRICS_SPACE,
  BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
  UnavailableError,
  unavailableSpaceWriter,
  type BiometricsSpaceWriter,
  type OwnerKey,
  type VoiceprintTemplateV1,
} from './biometrics-consent-link';
import { unsealManagedKey } from './managed-key-signing';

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
  ensureEncryptionNetwork(): Promise<unknown>;
  vault: {
    unlock(signer: Wallet): Promise<unknown>;
    put(key: string, value: unknown): Promise<{ ok: boolean; error?: { message?: string } }>;
  };
}

export interface TinyCloudBiometricsSpaceWriterDeps {
  nodeUrl: string;
  now?: () => Date;
  unsealKey?: (key: OwnerKey, sealedBlob: string) => Promise<string>;
  createNode?: (input: { host: string; privateKey: string; manifest: Manifest }) => BiometricsNodeSession;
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

function defaultCreateNode(input: { host: string; privateKey: string; manifest: Manifest }): BiometricsNodeSession {
  return new TinyCloudNode({
    host: input.host,
    privateKey: input.privateKey,
    prefix: BIOMETRICS_SPACE,
    manifest: input.manifest,
    sessionExpirationMs: EPHEMERAL_SESSION_MS,
    autoCreateSpace: true,
    includeAccountRegistryPermissions: false,
    ...({ autoBootstrapAccount: false } as object),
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
