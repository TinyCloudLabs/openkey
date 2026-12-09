// Keeps the owner's `:biometrics` space in their space registry (TC-4648): the `spaces/<spaceId>` record in the
// account registry space and its row in the `spaces` index of that space's `account` database. The record logic is
// the bootstrap's (`registerMissingSpaces` / `markSpaceDeleted`); this module only supplies a narrow session.
//
// Each call runs in its own short-lived TinyCloudNode session on the account registry space, signed by the owner's
// managed key, with kv get/put on the one `spaces/<biometrics spaceId>` key and sql write on `account`, nothing else.
//
// The host is a per-call argument. Today callers pass the biometrics node URL, which is the TinyCloud node that also
// hosts the account registry space. When the biometrics space can live elsewhere (TC-4649), callers pass the host of
// the owner's account registry space here instead; nothing in this module assumes the two are the same.
import { ACCOUNT_REGISTRY_SPACE, KV, SQL, makePkhSpaceId } from '@tinycloud/bootstrap';
import { TinyCloudNode, type Manifest } from '@tinycloud/node-sdk';
import { BIOMETRICS_SPACE } from './biometrics-consent-link';
import {
  markSpaceDeleted,
  registerMissingSpaces,
  spaceIndexUpsert,
  type SpaceRegistryStore,
} from './tinycloud-space-registry';
import { logBiometricsSpaceRegistry } from '../log';

/** The biometrics manifests are on chain 1 (see `biometricsSpaceManifest`), so the space and owner DID are too. */
const BIOMETRICS_CHAIN_ID = 1;
const EPHEMERAL_SESSION_MS = 10 * 60 * 1000;
const ACCOUNT_INDEX_DATABASE = 'account';
/** Bounds the registry step so it cannot hold up the enrollment or purge it follows. */
export const BIOMETRICS_SPACE_REGISTRY_TIMEOUT_MS = 15_000;

type SdkResult<T = unknown> = { ok: true; data?: T } | { ok: false; error?: { code?: string; message?: string } };

/** The parts of a TinyCloudNode session the registry uses. */
export interface SpaceRegistryNodeSession {
  signIn(): Promise<unknown>;
  kv: {
    get(key: string, options: { prefix: string; raw: true }): Promise<SdkResult<{ data?: unknown; headers?: { etag?: string } }>>;
    put(key: string, value: string, options: { prefix: string; ifNoneMatch?: string; ifMatch?: string }): Promise<SdkResult>;
  };
  sql: {
    db(name: string): { execute(sql: string, params: Array<string | null>): Promise<SdkResult> };
  };
}

export type CreateSpaceRegistryNode = (input: { host: string; privateKey: string; manifest: Manifest }) => SpaceRegistryNodeSession;

export interface BiometricsSpaceRegistryInput {
  /** The node hosting the owner's account registry space. */
  host: string;
  /** The owner's managed key (raw hex, no `0x`), already unsealed by the caller. */
  privateKey: string;
  /** The owner's checksummed address. */
  address: string;
  now: Date;
  createNode?: CreateSpaceRegistryNode;
}

export function biometricsSpaceId(address: string): string {
  return makePkhSpaceId(address, BIOMETRICS_CHAIN_ID, BIOMETRICS_SPACE);
}

/** The owner DID of a registry record, derived the way the bootstrap derives it. */
export function biometricsOwnerDid(address: string): string {
  return `did:pkh:eip155:${BIOMETRICS_CHAIN_ID}:${address}`;
}

/** kv get/put on the one `spaces/<biometrics spaceId>` record and sql write on the `account` index database. */
export function biometricsSpaceRegistryManifest(address: string): Manifest {
  return {
    name: 'OpenKey Biometrics',
    app_id: 'so.openkey.biometrics',
    space: ACCOUNT_REGISTRY_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions: [
      { service: 'tinycloud.kv', path: `spaces/${biometricsSpaceId(address)}`, actions: [KV.GET, KV.PUT] },
      { service: 'tinycloud.sql', path: ACCOUNT_INDEX_DATABASE, actions: [SQL.WRITE] },
    ],
  };
}

function defaultCreateNode(input: { host: string; privateKey: string; manifest: Manifest }): SpaceRegistryNodeSession {
  return new TinyCloudNode({
    host: input.host,
    privateKey: input.privateKey,
    prefix: ACCOUNT_REGISTRY_SPACE,
    manifest: input.manifest,
    sessionExpirationMs: EPHEMERAL_SESSION_MS,
    // The account space is the bootstrap's to create; without it the registry write fails and is retried later.
    autoCreateSpace: false,
    includeAccountRegistryPermissions: false,
    ...({ autoBootstrapAccount: false } as object),
  }) as unknown as SpaceRegistryNodeSession;
}

function failure(operation: string, key: string, result: SdkResult): Error {
  const error = result.ok ? undefined : result.error;
  return new Error(`TinyCloud ${operation} ${key} failed: ${error?.code ?? 'unknown error'}`);
}

/** A `SpaceRegistryStore` over a TinyCloudNode session's KV and SQL services (the bootstrap's runs over raw invokes). */
export function nodeSpaceRegistryStore(node: SpaceRegistryNodeSession): SpaceRegistryStore {
  return {
    async read(key) {
      const result = await node.kv.get(key, { prefix: '', raw: true });
      if (result.ok) {
        const body = result.data?.data;
        const etag = result.data?.headers?.etag;
        return { found: true, body: typeof body === 'string' ? body : '', ...(etag ? { etag } : {}) };
      }
      if (result.error?.code === 'KV_NOT_FOUND') return { found: false };
      throw failure('kv get', key, result);
    },
    async createOnly(key, body) {
      const result = await node.kv.put(key, body, { prefix: '', ifNoneMatch: '*' });
      if (!result.ok) throw failure('kv put', key, result);
    },
    // Conditional on the etag read just before when the node reports one; otherwise the status change is written
    // as-is (both writers are this server acting for the same owner, and the next enroll or purge converges it).
    async replace(key, body, ifMatch) {
      const result = await node.kv.put(key, body, { prefix: '', ...(ifMatch ? { ifMatch } : {}) });
      if (!result.ok) throw failure('kv put', key, result);
    },
    async writeIndex(rows) {
      if (rows.length === 0) return;
      const { sql, params } = spaceIndexUpsert(rows);
      const result = await node.sql.db(ACCOUNT_INDEX_DATABASE).execute(sql, params);
      if (!result.ok) throw failure('sql write', ACCOUNT_INDEX_DATABASE, result);
    },
  };
}

async function registrySession(input: BiometricsSpaceRegistryInput): Promise<SpaceRegistryStore> {
  const createNode = input.createNode ?? defaultCreateNode;
  const node = createNode({
    host: input.host,
    privateKey: input.privateKey,
    manifest: biometricsSpaceRegistryManifest(input.address),
  });
  await node.signIn();
  return nodeSpaceRegistryStore(node);
}

/**
 * Registers the owner's `:biometrics` space after a template write: create-only (an existing record is kept, a lost
 * create race reads back the winner) as `biometrics`, `owned`, `active`, and refreshes its index row.
 *
 * An existing record whose status is `deleted` (left by an earlier purge) is turned back to `active`, keeping its
 * other fields and its original `registered_at`: the space holds a template again, so a `deleted` record would be
 * wrong. Any other status (for example one the owner set to `archived`) is never changed here.
 */
export async function registerBiometricsSpace(input: BiometricsSpaceRegistryInput) {
  const store = await registrySession(input);
  return registerMissingSpaces(
    store,
    [{ name: BIOMETRICS_SPACE, spaceId: biometricsSpaceId(input.address) }],
    biometricsOwnerDid(input.address),
    input.now.toISOString(),
    { reactivateDeleted: true },
  );
}

/** Marks the owner's `:biometrics` space record `deleted` after its template is purged, and refreshes its index row. */
export async function markBiometricsSpaceDeleted(input: BiometricsSpaceRegistryInput) {
  const store = await registrySession(input);
  return markSpaceDeleted(store, biometricsSpaceId(input.address), input.now.toISOString());
}

/**
 * Runs the registry step after a template write (`register`) or purge (`mark_deleted`) and never throws: the
 * template change has already happened and stands on its own. A failure or timeout is logged; the next enroll
 * (create-only, so it is safe to repeat) or purge retries it.
 */
export async function updateBiometricsSpaceRegistry(
  operation: 'register' | 'mark_deleted',
  input: BiometricsSpaceRegistryInput,
  timeoutMs: number = BIOMETRICS_SPACE_REGISTRY_TIMEOUT_MS,
): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const work = operation === 'register'
      ? registerBiometricsSpace(input).then((result) => (
        result.created ? 'created' as const : result.reactivated ? 'reactivated' as const : 'preserved' as const
      ))
      : markBiometricsSpaceDeleted(input);
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('biometrics space registry update timed out')), timeoutMs);
    });
    // A timed-out update keeps running in the background; its outcome is no longer reported.
    work.catch(() => undefined);
    logBiometricsSpaceRegistry(operation, { result: await Promise.race([work, timeout]) });
  } catch (error) {
    logBiometricsSpaceRegistry(operation, { error });
  } finally {
    clearTimeout(timer);
  }
}
