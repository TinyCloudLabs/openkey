// Keeps the owner's `:biometrics` space in their space registry (TC-4648): the `spaces/<spaceId>` record in the
// account registry space and its row in the `spaces` index of that space's `account` database. The record logic is
// the bootstrap's (`registerMissingSpaces` / `markSpaceDeleted`); this module only supplies a narrow session.
//
// Each call runs in its own short-lived TinyCloudNode session on the account registry space, signed by the owner's
// managed key, with kv get/put on the one `spaces/<biometrics spaceId>` key and sql write on `account`, nothing else.
//
// The host is a per-call argument: the node hosting the owner's account registry space. Nothing in this module
// assumes it is the node holding the `:biometrics` space itself. The chain of the space id and the owner DID comes
// from the owner's DID (`did:pkh:eip155:<chain>:<address>`).
import { ACCOUNT_REGISTRY_SPACE, KV, SQL, makePkhSpaceId } from '@tinycloud/bootstrap';
import { TinyCloudNode, type Manifest } from '@tinycloud/node-sdk';
import { BIOMETRICS_SPACE } from './biometrics-consent-link';
import { tinyCloudSigner } from './message-signing';
import {
  markSpaceDeleted,
  normalizeSpaceHost,
  registerMissingSpaces,
  spaceIndexUpsert,
  type SpaceRegistryStore,
} from './tinycloud-space-registry';
import { logBiometricsSpaceRegistry } from '../log';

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
    put(key: string, value: string, options: { prefix: string; ifNoneMatch?: '*'; ifMatch?: string }): Promise<SdkResult>;
  };
  sql: {
    db(name: string): { execute(sql: string, params: Array<string | null>): Promise<SdkResult> };
  };
}

export type CreateSpaceRegistryNode = (input: {
  host: string;
  privateKey: string;
  chainId: number;
  manifest: Manifest;
}) => SpaceRegistryNodeSession;

export interface BiometricsSpaceRegistryInput {
  /** The node hosting the owner's account registry space. */
  host: string;
  /** The owner's managed key (raw hex, no `0x`), already unsealed by the caller. */
  privateKey: string;
  /** The owner's DID, `did:pkh:eip155:<chain>:<address>`: the key's own account. */
  ownerDid: string;
  now: Date;
  /**
   * The node holding the `:biometrics` space, written as the record's `host` when the record is created or turned
   * back to `active`. Omitted: the record carries no host, which reads as TinyCloud's configured node.
   */
  spaceHost?: string;
  createNode?: CreateSpaceRegistryNode;
}

export type PkhOwner = { did: string; chainId: number; address: string };

const PKH_EIP155_DID = /^did:pkh:eip155:([1-9][0-9]{0,15}):(0x[0-9a-fA-F]{40})$/;

/** The chain and address of a `did:pkh:eip155` DID, or null for any other DID. */
export function parseOwnerDid(did: string): PkhOwner | null {
  const match = PKH_EIP155_DID.exec(did);
  if (!match) return null;
  const chainId = Number(match[1]);
  return Number.isSafeInteger(chainId) ? { did, chainId, address: match[2]! } : null;
}

function requireOwner(did: string): PkhOwner {
  const owner = parseOwnerDid(did);
  if (!owner) throw new Error('biometrics space registry needs a did:pkh:eip155 owner');
  return owner;
}

/** The `:biometrics` space id of `owner`, on the owner's chain. */
export function biometricsSpaceId(owner: Pick<PkhOwner, 'chainId' | 'address'>): string {
  return makePkhSpaceId(owner.address, owner.chainId, BIOMETRICS_SPACE);
}

/** kv get/put on the one `spaces/<biometrics spaceId>` record and sql write on the `account` index database. */
export function biometricsSpaceRegistryManifest(owner: Pick<PkhOwner, 'chainId' | 'address'>): Manifest {
  return {
    name: 'OpenKey Biometrics',
    app_id: 'so.openkey.biometrics',
    space: ACCOUNT_REGISTRY_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions: [
      { service: 'tinycloud.kv', path: `spaces/${biometricsSpaceId(owner)}`, actions: [KV.GET, KV.PUT] },
      { service: 'tinycloud.sql', path: ACCOUNT_INDEX_DATABASE, actions: [SQL.WRITE] },
    ],
  };
}

function defaultCreateNode(input: Parameters<CreateSpaceRegistryNode>[0]): SpaceRegistryNodeSession {
  const node = new TinyCloudNode({
    host: input.host,
    // Signs for the owner's own chain, so the session's account is the owner DID's.
    signer: tinyCloudSigner(input.privateKey, { chainId: input.chainId }),
    prefix: ACCOUNT_REGISTRY_SPACE,
    manifest: input.manifest,
    sessionExpirationMs: EPHEMERAL_SESSION_MS,
    // The account space is the bootstrap's to create; without it the registry write fails and is retried later.
    autoCreateSpace: false,
    includeAccountRegistryPermissions: false,
    autoBootstrapAccount: false,
  });
  return {
    signIn: () => node.signIn(),
    kv: {
      get: (key, options) => node.kv.get(key, options),
      put: (key, value, options) => node.kv.put(key, value, options),
    },
    sql: { db: (name) => node.sql.db(name) },
  };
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
    // Always conditional on the version read just before (`registerMissingSpaces` / `markSpaceDeleted` never call it
    // without one): a record changed in between is never overwritten.
    async replace(key, body, ifMatch) {
      const result = await node.kv.put(key, body, { prefix: '', ifMatch });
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

async function registrySession(input: BiometricsSpaceRegistryInput, owner: PkhOwner): Promise<SpaceRegistryStore> {
  const createNode = input.createNode ?? defaultCreateNode;
  const node = createNode({
    host: input.host,
    privateKey: input.privateKey,
    chainId: owner.chainId,
    manifest: biometricsSpaceRegistryManifest(owner),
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
 * wrong. An `active` record naming another node (left by a purge whose registry step did not complete) gets the
 * node just written. Any other status (for example one the owner set to `archived`) is never changed here.
 */
export async function registerBiometricsSpace(input: BiometricsSpaceRegistryInput) {
  const owner = requireOwner(input.ownerDid);
  const store = await registrySession(input, owner);
  const spaceHost = normalizeSpaceHost(input.spaceHost);
  return registerMissingSpaces(
    store,
    [{ name: BIOMETRICS_SPACE, spaceId: biometricsSpaceId(owner), ...(spaceHost ? { host: spaceHost } : {}) }],
    owner.did,
    input.now.toISOString(),
    { reactivateDeleted: true, refreshHost: true },
  );
}

/** Marks the owner's `:biometrics` space record `deleted` after its template is purged, and refreshes its index row. */
export async function markBiometricsSpaceDeleted(input: BiometricsSpaceRegistryInput) {
  const owner = requireOwner(input.ownerDid);
  const store = await registrySession(input, owner);
  return markSpaceDeleted(store, biometricsSpaceId(owner), input.now.toISOString());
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
