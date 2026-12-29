// An in-memory stand-in for the node side of the voiceprint store (biometrics-space-writer.ts): entries, the voiceprint's
// key with its versions, and sessions that can do only what their manifest grants. The real node's own behaviour is
// covered by biometrics-voiceprint-key.real-node.test.ts.
import {
  BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH,
  BIOMETRICS_VOICEPRINT_KEY_PATH,
} from '../services/biometrics-consent-link';
import type { CreateBiometricsNode, TinyCloudBiometricsSpaceWriterDeps } from '../services/biometrics-space-writer';

export const MEMORY_NODE_URL = 'https://node.tinycloud.xyz';
export const MEMORY_NODE_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const THROWAWAY_KEY = `0x${'1'.repeat(64)}`;

/** `keyVersion` null: sealed under the owner's network key, as before TC-4655. */
export type MemoryEntry = { value: Record<string, unknown>; keyVersion: number | null };
type Step = 'info' | 'signIn' | 'key.describe' | 'key.create' | 'put' | 'get' | 'head' | 'key.delete' | `del ${string}`;

export type MemoryBiometricsNode = {
  namedKeys: boolean;
  /** The identity each address states; `MEMORY_NODE_DID` where none is set. */
  identities: Map<string, string>;
  key: { state: 'active' | 'deleted'; keyVersion: number } | null;
  entries: Map<string, MemoryEntry>;
  /** Every step the node was asked for, in order. */
  log: Step[];
  /** The next time this step is asked for, it fails; nothing changes on the node. */
  failOnce(step: Step): void;
  /** Runs once, right before this step takes effect. */
  before(step: Step, run: () => Promise<void> | void): void;
  /** What the owner could open `entry` to, wherever the copy is. */
  open(entry: MemoryEntry): Record<string, unknown> | null;
  /** A voiceprint enrolled before TC-4655. */
  seedFormer(value?: Record<string, unknown>): void;
  deps: TinyCloudBiometricsSpaceWriterDeps;
};

export function memoryBiometricsNode(): MemoryBiometricsNode {
  const failing = new Set<Step>();
  const hooks = new Map<Step, () => Promise<void> | void>();
  const step = async (name: Step) => {
    const hook = hooks.get(name);
    hooks.delete(name);
    await hook?.();
    node.log.push(name);
    if (failing.delete(name)) throw new Error(`${name} failed`);
  };
  const copyOf = (entry: MemoryEntry): MemoryEntry => ({ ...entry, value: { ...entry.value } });

  const createNode: CreateBiometricsNode = ({ manifest }) => {
    const allow = (service: string, path: string, action: string) => {
      const granted = (manifest.permissions ?? []).some((entry) => (
        entry.service === service && entry.path.endsWith(path) && entry.actions.includes(action)
      ));
      if (!granted) throw new Error(`the session has no ${action} on ${path}`);
    };
    const ownKey = `:default/${BIOMETRICS_VOICEPRINT_KEY_PATH}`;
    return {
      async signIn() { await step('signIn'); },
      async ensureEncryptionNetwork() { allow('tinycloud.encryption', ':default', 'network.create'); },
      kv: {
        async delete(key) {
          allow('tinycloud.kv', key, 'del');
          const path = key.replace(/^vault\//, '');
          try {
            await step(`del ${path}`);
          } catch {
            return { ok: false, error: { code: 'NETWORK_ERROR' } };
          }
          return node.entries.delete(path) ? { ok: true } : { ok: false, error: { code: 'KV_NOT_FOUND' } };
        },
        async head(key) {
          allow('tinycloud.kv', key, 'metadata');
          await step('head');
          return node.entries.has(key.replace(/^vault\//, '')) ? { ok: true } : { ok: false, error: { code: 'KV_NOT_FOUND' } };
        },
      },
      vault: {
        async put(path, value, { keyPath, ifNoneMatch }) {
          allow('tinycloud.kv', `vault/${path}`, 'put');
          if (keyPath !== BIOMETRICS_VOICEPRINT_KEY_PATH || ifNoneMatch !== '*') throw new Error('not sealed under its own key');
          if (node.key?.state !== 'active') return { ok: false, error: { message: 'key is not active' } };
          const { keyVersion } = node.key;
          try {
            await step('put');
          } catch (error) {
            return { ok: false, error: { message: String(error) } };
          }
          if (node.entries.has(path)) return { ok: false, error: { code: 'ALREADY_EXISTS', message: 'already exists' } };
          node.entries.set(path, { value: { ...(value as Record<string, unknown>) }, keyVersion });
          return { ok: true };
        },
        async get(path) {
          allow('tinycloud.kv', `vault/${path}`, 'get');
          allow('tinycloud.encryption', ownKey, 'decrypt');
          await step('get');
          const entry = node.entries.get(path);
          if (!entry) return { ok: false, error: { code: 'KEY_NOT_FOUND' } };
          if (entry.keyVersion === null) return { ok: false, error: { code: 'LEGACY_ENVELOPE' } };
          const value = node.open(entry);
          return value ? { ok: true, data: { value } } : { ok: false, error: { code: 'DECRYPTION_FAILED' } };
        },
      },
      namedKeys: () => ({
        async describeKey(path, { ability }) {
          allow('tinycloud.encryption', `:default/${path}`, ability.replace('tinycloud.encryption/', ''));
          // A describe may take time too; it intentionally stays out of the ordinary request trace.
          const hook = hooks.get('key.describe');
          hooks.delete('key.describe');
          await hook?.();
          return node.key ? { ...node.key } : null;
        },
        async createKey(path) {
          allow('tinycloud.encryption', `:default/${path}`, 'key.create');
          await step('key.create');
          if (node.key?.state === 'active') throw new Error('key_exists');
          node.key = { state: 'active', keyVersion: (node.key?.keyVersion ?? 0) + 1 };
          return { ...node.key };
        },
      }),
    };
  };

  const node: MemoryBiometricsNode = {
    namedKeys: true,
    identities: new Map(),
    key: null,
    entries: new Map(),
    log: [],
    failOnce(name) { failing.add(name); },
    before(name, run) { hooks.set(name, run); },
    open(entry) {
      // The owner's network key is never destroyed; a version of the voiceprint's own key is gone once deleted.
      if (entry.keyVersion === null) return copyOf(entry).value;
      return node.key?.state === 'active' && node.key.keyVersion === entry.keyVersion ? copyOf(entry).value : null;
    },
    seedFormer(value = { embedding_fp32_b64: 'Zm9ybWVy' }) {
      node.entries.set(BIOMETRICS_VOICEPRINT_FORMER_TEMPLATE_PATH, { value, keyVersion: null });
    },
    deps: {
      nodeUrl: MEMORY_NODE_URL,
      unsealKey: async () => THROWAWAY_KEY,
      createNode,
      async readNodeInfo(host) {
        await step('info');
        return { nodeDid: node.identities.get(host) ?? MEMORY_NODE_DID, namedKeys: node.namedKeys };
      },
      async destroyKey() {
        if (!node.namedKeys) return 'unsupported';
        await step('key.delete');
        if (!node.key) return 'absent';
        node.key = { ...node.key, state: 'deleted' };
        return 'destroyed';
      },
      runUserNode: async (host, fn) => await fn(host),
      // The registry record has its own tests.
      createRegistryNode: () => { throw new Error('no registry'); },
    },
  };
  return node;
}
