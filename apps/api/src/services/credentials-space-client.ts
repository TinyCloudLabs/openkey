// The owner's `credentials` space, as OpenKey reads and writes it for presentCredential. Each operation runs in its own
// short-lived TinyCloudNode session with the narrowest manifest it needs:
//   - read: kv `get` and `list` on `v1/held/<addrLower>/` only;
//   - write: kv `put` on one exact `v1/held/<addrLower>/<recordId>` key only (no `del`, no prefix).
// Sessions live in memory for one request, expire within five minutes, and are never logged, cached or returned.
//
// The node comes from the owner's location record: a confirmed TinyCloud node is reached directly; the node the owner
// chose for their account is reached only inside a node egress session (`egressUserNodeRunner`).
import { TinyCloudNode, type Manifest } from '@tinycloud/node-sdk';
import { getAddress } from 'viem';
import type { LocationRecordV2 } from '@tinycloud/sdk-core';
import { heldPrefix, type HeldStoreReader } from '@tinycloud/sdk-core-credentials/held-credentials';
import { accountSpaceUri, readNodeDid } from './account-setup';
import { tinyCloudSigner } from './message-signing';
import { canonicalOwnNodeOrigin } from './own-node-egress';
import { fetchVerifiedLocationRecord, isTrustedTinyCloudNode } from './space-registration';
import { trustedTinyCloudBootstrapHost } from './tinycloud-bootstrap';
import { canonicalTrustedTinyCloudHost } from './tinycloud-hosts';

export const CREDENTIALS_SPACE = 'credentials';
/** Lifetime of one read or write session on the `credentials` space. */
export const CREDENTIALS_SESSION_MS = 5 * 60 * 1000;

const APP = { name: 'OpenKey Credentials', app_id: 'so.openkey.credentials' } as const;

/** Read manifest: kv `get` and `list` on the owner's held-credential prefix, nothing else. */
export function heldReadManifest(ownerDid: string): Manifest {
  return {
    ...APP,
    space: CREDENTIALS_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions: [{ service: 'tinycloud.kv', path: heldPrefix(ownerDid), actions: ['get', 'list'] }],
  };
}

/** Write manifest: kv `put` on one exact record key, nothing else. */
export function heldWriteManifest(exactKey: string): Manifest {
  return {
    ...APP,
    space: CREDENTIALS_SPACE,
    prefix: '',
    defaults: false,
    includePublicSpace: false,
    permissions: [{ service: 'tinycloud.kv', path: exactKey, actions: ['put'] }],
  };
}

type KvResult<T> = { ok: boolean; data?: T; error?: unknown };

export interface CredentialsNodeSession {
  signIn(): Promise<unknown>;
  readonly kv: {
    get(key: string, options?: { prefix?: string; maxResponseBytes?: number }): Promise<KvResult<{ data?: unknown }>>;
    list(options?: { prefix?: string; limit?: number }): Promise<KvResult<{ keys?: string[] }>>;
    put(key: string, value: unknown, options?: { prefix?: string }): Promise<KvResult<unknown>>;
  };
}

export type CreateCredentialsNode = (input: {
  host: string;
  /** Hex private key without the `0x` prefix. */
  privateKey: string;
  manifest: Manifest;
  /** The owner's own node: the session talks to `host` alone (no registry lookup or fallback hosts). */
  userNode: boolean;
}) => CredentialsNodeSession;

export const createCredentialsNode: CreateCredentialsNode = (input) => new TinyCloudNode({
  host: input.host,
  signer: tinyCloudSigner(input.privateKey, { ownNode: input.userNode }),
  prefix: CREDENTIALS_SPACE,
  manifest: input.manifest,
  sessionExpirationMs: CREDENTIALS_SESSION_MS,
  autoCreateSpace: false,
  includeAccountRegistryPermissions: false,
  autoBootstrapAccount: false,
  ...(input.userNode ? { tinycloudRegistryUrl: null, tinycloudFallbackHosts: null, autoDiscoverLocalNode: false } : {}),
}) as unknown as CredentialsNodeSession;

const stripHexPrefix = (hex: string) => (hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex);

/**
 * Opens a read session and returns the two calls `readValidHeldRecords` makes, held to the owner's prefix: a list of
 * any other prefix, or a get of any key outside it, is answered not-ok without reaching the node.
 */
export async function openHeldReader(input: {
  host: string;
  privateKey: string;
  ownerDid: string;
  userNode: boolean;
  createNode?: CreateCredentialsNode;
}): Promise<HeldStoreReader> {
  const prefix = heldPrefix(input.ownerDid);
  const node = (input.createNode ?? createCredentialsNode)({
    host: input.host,
    privateKey: stripHexPrefix(input.privateKey),
    manifest: heldReadManifest(input.ownerDid),
    userNode: input.userNode,
  });
  await node.signIn();
  const refused = { ok: false as const, error: { code: 'OUT_OF_SCOPE' } };
  const reader = {
    list: async (options?: { prefix?: string; limit?: number }) => {
      if (options?.prefix !== prefix) return refused;
      return await node.kv.list({ prefix, ...(options.limit !== undefined ? { limit: options.limit } : {}) });
    },
    get: async (key: string, options?: { maxResponseBytes?: number }) => {
      if (typeof key !== 'string' || !key.startsWith(prefix) || key.length === prefix.length) return refused;
      return await node.kv.get(key, {
        prefix: '',
        ...(options?.maxResponseBytes !== undefined ? { maxResponseBytes: options.maxResponseBytes } : {}),
      });
    },
  };
  return reader as unknown as HeldStoreReader;
}

/**
 * Writes one record under its exact key in a put-only session. True when the node accepted the write. `userNode` is the
 * owner's own node, reached only inside a node egress session.
 */
export async function putHeldRecord(input: {
  host: string;
  privateKey: string;
  exactKey: string;
  record: unknown;
  userNode?: boolean;
  createNode?: CreateCredentialsNode;
}): Promise<boolean> {
  const node = (input.createNode ?? createCredentialsNode)({
    host: input.host,
    privateKey: stripHexPrefix(input.privateKey),
    manifest: heldWriteManifest(input.exactKey),
    userNode: input.userNode === true,
  });
  await node.signIn();
  const result = await node.kv.put(input.exactKey, input.record, { prefix: '' });
  return result.ok === true;
}

/** Where the owner's `credentials` space can be read, from their verified location record. */
export type CredentialsSpaceLocation = {
  /** The confirmed TinyCloud node holding the space read-write, or null. */
  trustedHost: string | null;
  /** The owner's own node holding the space read-write, when it is the node they chose for their account; else null. */
  ownNodeHost: string | null;
};

/**
 * Reads the owner's location record and names the node that holds `credentials` read-write. `ownNode` is the node the
 * owner chose for their account (OpenKey's own record); any other node in the location record is never contacted.
 */
export async function credentialsSpaceLocation(
  record: LocationRecordV2 | null,
  address: string,
  ownNode: string | null,
  isTrusted: (node: { did: string; url: string }) => Promise<boolean>,
  defaultHost: string,
): Promise<CredentialsSpaceLocation> {
  const none: CredentialsSpaceLocation = { trustedHost: null, ownNodeHost: null };
  if (!record) return none;
  const target = accountSpaceUri(getAddress(address), CREDENTIALS_SPACE).toLowerCase();
  const entry = record.spaces.find((space) => space.space.toLowerCase() === target);
  if (!entry) return none;
  const nodeByDid = new Map(record.nodes.map((node) => [node.did, node]));
  let ownNodeHost: string | null = null;
  for (const membership of entry.nodes) {
    if (membership.mode !== 'read-write') continue;
    const node = nodeByDid.get(membership.did);
    if (!node) continue;
    if (await isTrusted(node)) {
      const host = canonicalTrustedTinyCloudHost(node.url, defaultHost);
      if (host) return { trustedHost: host, ownNodeHost: null };
      continue;
    }
    if (ownNode !== null && ownNodeHost === null && canonicalOwnNodeOrigin(node.url) === ownNode) ownNodeHost = ownNode;
  }
  return { trustedHost: null, ownNodeHost };
}

/** The live lookup: the registry's verified record, judged against TinyCloud's confirmed nodes. */
export async function locateCredentialsSpace(address: string, ownNode: string | null): Promise<CredentialsSpaceLocation> {
  const defaultHost = trustedTinyCloudBootstrapHost();
  let defaultDid: string | null = null;
  const trustOptions = {
    defaultHost,
    getDefaultNodeDid: async () => (defaultDid ??= await readNodeDid(defaultHost)),
  };
  const record = await fetchVerifiedLocationRecord(address);
  return await credentialsSpaceLocation(
    record, address, ownNode, (node) => isTrustedTinyCloudNode(node, trustOptions), defaultHost,
  );
}
