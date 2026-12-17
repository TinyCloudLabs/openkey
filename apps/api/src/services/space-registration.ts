import { createHash } from 'node:crypto';
import { getAddress } from 'viem';
import type { PrismaClient } from '@openkey/db';
import { BOOTSTRAP_SPACE_NAMES, makePkhSpaceId } from '@tinycloud/bootstrap';
import { generateHostSIWEMessage, siweToDelegationHeaders } from '@tinycloud/node-sdk-wasm';
import {
  canonicalLocationPayloadV2,
  LocationRecordValidationError,
  LocationRegistryHttpError,
  registryOwnerKeyV2,
  registryOwnerSubjectV1,
  validateLocationRecordV2,
  validateLocationRecordV2Payload,
  verifyLocationRecordV2,
  type LocationRecordV2,
  type LocationRecordV2Payload,
} from '@tinycloud/sdk-core';
import { boundedResponseBytes, publishLocationRecordV2 } from '@tinycloud/sdk-core/registry-publication';
import {
  ACCOUNT_SETUP_CHAIN_ID,
  ACCOUNT_SETUP_CUSTOM_PLACEMENT,
  ACCOUNT_SETUP_PLACEMENT,
  ACCOUNT_SETUP_REGISTRY_URL,
  accountSpaceUri,
  readNodeDid,
  readOwnNodeDid,
  TINYCLOUD_NODE_DIDS,
} from './account-setup';
import { signManagedKey, unsealManagedKey } from './managed-key-signing';
import {
  canonicalOwnNodeOrigin,
  ED25519_DID_KEY,
  openOwnNode,
  OwnNodeError,
  type OwnNodeConnection,
  withOwnNodeSlot,
} from './own-node-egress';
import { ownPageProvisionAuthority } from './provision-authority';
import {
  ensureTinyCloudBootstrap,
  trustedTinyCloudBootstrapHost,
  type PrismaLike as BootstrapPrismaLike,
  type TinyCloudBootstrapOwnNode,
} from './tinycloud-bootstrap';
import { canonicalTrustedTinyCloudHost, localHostsAllowed, TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS } from './tinycloud-hosts';

/** Canonical slug format for TinyCloud space names. */
export const SPACE_NAME_SLUG = /^[a-z0-9][a-z0-9._-]{0,62}$/;
export const SPACE_REGISTRATION_CHAIN_ID = ACCOUNT_SETUP_CHAIN_ID;
const BOOTSTRAP_DOMAIN = 'cli.tinycloud.xyz';
const REGISTRY_LOOKUP_TIMEOUT_MS = 5_000;
const REGISTRY_MAX_BODY_BYTES = 64 * 1024;
const BOOTSTRAP_SPACE_SET: ReadonlySet<string> = new Set<string>(BOOTSTRAP_SPACE_NAMES);

export type SpaceRegistrationFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export type SpaceRegistrationPlacement = typeof ACCOUNT_SETUP_PLACEMENT | typeof ACCOUNT_SETUP_CUSTOM_PLACEMENT;

export interface SpaceRegistrationHostOption {
  nodeDid: string;
  nodeUrl: string;
  hostname: string;
  placement: SpaceRegistrationPlacement;
  isDefault: boolean;
}

export type SpaceRegistrationPlan =
  | { state: 'present' }
  | {
    state: 'choose_host';
    defaultOnly: false;
    spaceName: string;
    targetSequence: number;
    hosts: SpaceRegistrationHostOption[];
  }
  | {
    state: 'ready';
    defaultOnly: boolean;
    spaceName: string;
    targetSequence: number;
    host: SpaceRegistrationHostOption;
    current: LocationRecordV2 | null;
  };

export type SpaceRegistrationRow = {
  id: string;
  userId: string;
  keyId: string;
  spaceName: string;
  chainId: number;
  placement: string;
  nodeUrl: string;
  nodeDid: string;
  targetSequence: number;
  payload: string;
  payloadDigest: string;
  createdAt: Date;
};

export type SpaceRegistrationKey = {
  id: string;
  userId: string | null;
  address: string;
  keyType: string;
  sealedBlob: string | null;
  sealingContext?: string | null;
};

export type SpaceRegistrationRunResult =
  | { state: 'published' }
  | { state: 'present' }
  | { state: 'working' }
  | { state: 'failed'; code: string; message: string; retry: boolean };

export class SpaceRegistrationError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly retry: boolean = true,
  ) {
    super(message);
    this.name = 'SpaceRegistrationError';
  }
}

export function isValidSpaceName(value: unknown): value is string {
  return typeof value === 'string' && SPACE_NAME_SLUG.test(value);
}

function hostOf(rawUrl: string): string {
  try {
    return new URL(rawUrl).host || rawUrl;
  } catch {
    return rawUrl;
  }
}

function readJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/**
 * Fetches and verifies the owner's current v2 location record from the TinyCloud registry.
 * Returns `null` on canonical 404 absence and throws on malformed/unverified answers.
 */
export async function fetchVerifiedLocationRecord(
  address: string,
  fetchImpl: SpaceRegistrationFetch = (...args) => globalThis.fetch(...args),
): Promise<LocationRecordV2 | null> {
  const subject = registryOwnerSubjectV1(getAddress(address));
  const key = registryOwnerKeyV2(subject);
  let response: Response;
  try {
    response = await fetchImpl(`${ACCOUNT_SETUP_REGISTRY_URL}/v2/locations/${encodeURIComponent(key)}`, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(REGISTRY_LOOKUP_TIMEOUT_MS),
      redirect: 'error',
    });
  } catch {
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry isn't answering.");
  }
  if (response.redirected) {
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry isn't answering.");
  }
  if (response.status !== 200 && response.status !== 404) {
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry isn't answering.");
  }
  const bytes = await boundedResponseBytes(response, REGISTRY_MAX_BODY_BYTES).catch(() => null);
  const body = bytes ? readJsonObject(bytes) : null;
  if (!body) {
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry isn't answering.");
  }
  if (response.status === 404) {
    if (Object.keys(body).length === 1 && body.error === 'location record not found') {
      return null;
    }
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry isn't answering.");
  }
  if (!('record' in body)) {
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry isn't answering.");
  }
  try {
    const record = validateLocationRecordV2(body.record);
    if (registryOwnerKeyV2(record.subject) !== key || !(await verifyLocationRecordV2(record))) {
      throw new LocationRecordValidationError('registry record does not verify');
    }
    return record;
  } catch {
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry returned an invalid record.");
  }
}

/**
 * Resolves whether a node in `record.nodes` is a confirmed TinyCloud server.
 */
export async function isTrustedTinyCloudNode(
  node: { did: string; url: string },
  options: {
    defaultHost: string;
    getDefaultNodeDid: () => Promise<string>;
  },
): Promise<boolean> {
  const canonicalHost = canonicalTrustedTinyCloudHost(node.url, options.defaultHost);
  if (!canonicalHost) return false;
  if (TINYCLOUD_NODE_DIDS.has(node.did)) return true;
  if (!TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS.has(options.defaultHost) && localHostsAllowed() && canonicalHost === options.defaultHost) {
    const defaultDid = await options.getDefaultNodeDid();
    return node.did === defaultDid;
  }
  return false;
}

/**
 * Checks whether `spaceName` already has a usable `read-write` node in `record`.
 * When `spaceName === 'credentials'`, only confirmed TinyCloud nodes qualify.
 */
export async function isSpaceRegistered(
  record: LocationRecordV2,
  address: string,
  spaceName: string,
  options: {
    defaultHost: string;
    getDefaultNodeDid: () => Promise<string>;
  },
): Promise<boolean> {
  const targetLower = accountSpaceUri(getAddress(address), spaceName).toLowerCase();
  const entry = record.spaces.find((s) => s.space.toLowerCase() === targetLower);
  if (!entry) return false;
  const nodeByDid = new Map(record.nodes.map((node) => [node.did, node]));
  for (const membership of entry.nodes) {
    if (membership.mode !== 'read-write') continue;
    const node = nodeByDid.get(membership.did);
    if (!node) continue;
    if (spaceName === 'credentials') {
      if (await isTrustedTinyCloudNode(node, options)) return true;
    } else {
      return true;
    }
  }
  return false;
}

function readNodeDidWithError(nodeUrl: string, fetchImpl: SpaceRegistrationFetch): Promise<string> {
  return readNodeDid(nodeUrl, fetchImpl).catch(() => {
    throw new SpaceRegistrationError('space_registration_node_unavailable', "The TinyCloud node isn't answering.");
  });
}

/**
 * Inspects the owner's live v2 location record and determines whether the space is already present,
 * auto-selected on the default TinyCloud server, or requires host selection.
 */
export async function resolveSpaceRegistrationPlan(input: {
  address: string;
  spaceName: string;
  nodeDid?: string;
  fetchImpl?: SpaceRegistrationFetch;
}): Promise<SpaceRegistrationPlan> {
  const fetchImpl = input.fetchImpl ?? ((...args) => globalThis.fetch(...args));
  const defaultHost = trustedTinyCloudBootstrapHost();
  let cachedDefaultDid: string | null = null;
  const getDefaultNodeDid = async () => {
    if (cachedDefaultDid === null) {
      cachedDefaultDid = await readNodeDidWithError(defaultHost, fetchImpl);
    }
    return cachedDefaultDid;
  };

  const current = await fetchVerifiedLocationRecord(input.address, fetchImpl);

  if (current === null) {
    const defaultDid = await getDefaultNodeDid();
    if (input.nodeDid !== undefined && input.nodeDid !== defaultDid) {
      throw new SpaceRegistrationError('space_registration_invalid_host', 'Selected server is not available for your account.', false);
    }
    return {
      state: 'ready',
      defaultOnly: true,
      spaceName: input.spaceName,
      targetSequence: 0,
      current: null,
      host: {
        nodeDid: defaultDid,
        nodeUrl: defaultHost,
        hostname: hostOf(defaultHost),
        placement: ACCOUNT_SETUP_PLACEMENT,
        isDefault: true,
      },
    };
  }

  const trustOptions = { defaultHost, getDefaultNodeDid };
  if (await isSpaceRegistered(current, input.address, input.spaceName, trustOptions)) {
    return { state: 'present' };
  }

  const targetSequence = current.sequence + 1;
  const eligibleHosts: SpaceRegistrationHostOption[] = [];

  for (const node of current.nodes) {
    const trusted = await isTrustedTinyCloudNode(node, trustOptions);
    if (trusted) {
      const canonical = canonicalTrustedTinyCloudHost(node.url, defaultHost);
      eligibleHosts.push({
        nodeDid: node.did,
        nodeUrl: node.url,
        hostname: hostOf(node.url),
        placement: ACCOUNT_SETUP_PLACEMENT,
        isDefault: canonical === defaultHost,
      });
    } else if (input.spaceName !== 'credentials') {
      const ownOrigin = canonicalOwnNodeOrigin(node.url);
      if (ownOrigin === node.url && ED25519_DID_KEY.test(node.did)) {
        eligibleHosts.push({
          nodeDid: node.did,
          nodeUrl: node.url,
          hostname: hostOf(node.url),
          placement: ACCOUNT_SETUP_CUSTOM_PLACEMENT,
          isDefault: false,
        });
      }
    }
  }

  // Credentials space only permits confirmed TinyCloud hosts. When the record holds none yet,
  // offer TinyCloud's default server explicitly (unless that server URL or DID is bound inconsistently).
  const hadEligibleHostInRecord = eligibleHosts.length > 0;
  if (input.spaceName === 'credentials' && eligibleHosts.length === 0) {
    const defaultDid = await getDefaultNodeDid();
    const conflictingUrl = current.nodes.some((n) => n.url === defaultHost && n.did !== defaultDid);
    const conflictingDid = current.nodes.some((n) => n.did === defaultDid && n.url !== defaultHost);
    if (conflictingUrl || conflictingDid) {
      throw new SpaceRegistrationError('space_registration_unavailable', "TinyCloud's server identity conflicts with your current record.", false);
    }
    eligibleHosts.push({
      nodeDid: defaultDid,
      nodeUrl: defaultHost,
      hostname: hostOf(defaultHost),
      placement: ACCOUNT_SETUP_PLACEMENT,
      isDefault: true,
    });
  }

  if (eligibleHosts.length === 0) {
    throw new SpaceRegistrationError('space_registration_unavailable', 'No eligible TinyCloud server was found on your account.', false);
  }

  const firstHost = eligibleHosts[0];
  const isDefaultOnly =
    hadEligibleHostInRecord
    && current.nodes.length === 1
    && eligibleHosts.length === 1
    && firstHost !== undefined
    && firstHost.isDefault;
  if (isDefaultOnly && firstHost) {
    const chosen = firstHost;
    if (input.nodeDid !== undefined && input.nodeDid !== chosen.nodeDid) {
      throw new SpaceRegistrationError('space_registration_invalid_host', 'Selected server is not available for your account.', false);
    }
    return {
      state: 'ready',
      defaultOnly: true,
      spaceName: input.spaceName,
      targetSequence,
      current,
      host: chosen,
    };
  }

  if (input.nodeDid === undefined) {
    return {
      state: 'choose_host',
      defaultOnly: false,
      spaceName: input.spaceName,
      targetSequence,
      hosts: eligibleHosts,
    };
  }

  const selected = eligibleHosts.find((host) => host.nodeDid === input.nodeDid);
  if (!selected) {
    throw new SpaceRegistrationError('space_registration_invalid_host', 'Selected server is not eligible for this space.', false);
  }

  return {
    state: 'ready',
    defaultOnly: false,
    spaceName: input.spaceName,
    targetSequence,
    current,
    host: selected,
  };
}

/**
 * Builds the exact canonical v2 location record text and SHA-256 digest saved on the approval row.
 */
export function spaceRegistrationPayload(input: {
  current: LocationRecordV2 | null;
  address: string;
  spaceName: string;
  nodeUrl: string;
  nodeDid: string;
  at: Date;
}): { targetSequence: number; payload: string; payloadDigest: string; spaceUri: string } {
  const checksummed = getAddress(input.address);
  const subject = input.current?.subject ?? registryOwnerSubjectV1(checksummed);
  const targetSequence = (input.current?.sequence ?? -1) + 1;
  const canonicalSpaceUri = accountSpaceUri(checksummed, input.spaceName);

  let raw: LocationRecordV2Payload;
  if (input.current === null) {
    const spaceNames = Array.from(new Set<string>([...BOOTSTRAP_SPACE_NAMES, input.spaceName]));
    raw = validateLocationRecordV2Payload({
      version: 2,
      subject,
      nodes: [{ did: input.nodeDid, url: input.nodeUrl }],
      spaces: spaceNames.map((name) => ({
        space: accountSpaceUri(checksummed, name),
        nodes: [{ did: input.nodeDid, mode: 'read-write' as const }],
      })),
      encryptionNode: input.nodeDid,
      updated_at: input.at.toISOString(),
      sequence: 0,
    });
    const payload = canonicalLocationPayloadV2(raw);
    return {
      targetSequence,
      payload,
      payloadDigest: createHash('sha256').update(payload).digest('hex'),
      spaceUri: canonicalSpaceUri,
    };
  }

  const nodesMap = new Map(input.current.nodes.map((node) => [node.did, { did: node.did, url: node.url }]));
  const existingNode = nodesMap.get(input.nodeDid);
  if (existingNode && existingNode.url !== input.nodeUrl) {
    throw new SpaceRegistrationError('space_registration_invalid_host', 'Selected server conflicts with your current record.', false);
  }
  nodesMap.set(input.nodeDid, { did: input.nodeDid, url: input.nodeUrl });

  const spacesMap = new Map(
    input.current.spaces.map((entry) => [
      entry.space,
      { space: entry.space, nodes: entry.nodes.map((m) => ({ did: m.did, mode: m.mode })) },
    ]),
  );
  let targetSpaceUri = canonicalSpaceUri;
  if (!spacesMap.has(targetSpaceUri)) {
    const lower = targetSpaceUri.toLowerCase();
    for (const existingKey of spacesMap.keys()) {
      if (existingKey.toLowerCase() === lower) {
        targetSpaceUri = existingKey;
        break;
      }
    }
  }
  const previous = spacesMap.get(targetSpaceUri);
  const mergedMemberships = new Map(previous?.nodes.map((m) => [m.did, m]) ?? []);
  mergedMemberships.set(input.nodeDid, { did: input.nodeDid, mode: 'read-write' });
  spacesMap.set(targetSpaceUri, { space: targetSpaceUri, nodes: [...mergedMemberships.values()] });

  raw = validateLocationRecordV2Payload({
    version: 2,
    subject,
    nodes: [...nodesMap.values()],
    spaces: [...spacesMap.values()],
    encryptionNode: input.current.encryptionNode ?? null,
    updated_at: input.at.toISOString(),
    sequence: targetSequence,
  });
  const payload = canonicalLocationPayloadV2(raw);
  return {
    targetSequence,
    payload,
    payloadDigest: createHash('sha256').update(payload).digest('hex'),
    spaceUri: targetSpaceUri,
  };
}

function targetSpaceUriFromPreparedPayload(row: SpaceRegistrationRow, address: string): string {
  try {
    const parsed = JSON.parse(row.payload) as { spaces?: Array<{ space?: unknown }> };
    const canonicalLower = accountSpaceUri(address, row.spaceName).toLowerCase();
    for (const entry of parsed.spaces ?? []) {
      if (typeof entry.space === 'string' && entry.space.toLowerCase() === canonicalLower) {
        return entry.space;
      }
    }
  } catch {
    // Fall back to canonical URI
  }
  return accountSpaceUri(address, row.spaceName);
}

async function readPeerId(
  nodeUrl: string,
  spaceId: string,
  fetchImpl: SpaceRegistrationFetch,
  strictEd25519Did: boolean,
): Promise<string> {
  let response: Response;
  try {
    response = await fetchImpl(`${nodeUrl.replace(/\/+$/, '')}/peer/generate/${encodeURIComponent(spaceId)}`, {
      signal: AbortSignal.timeout(10_000),
      redirect: 'error',
    });
  } catch {
    throw new SpaceRegistrationError('space_registration_node_unavailable', "Your TinyCloud server isn't answering.", true);
  }
  if (!response.ok) {
    throw new SpaceRegistrationError('space_registration_node_unavailable', "Your TinyCloud server didn't create a space key.", true);
  }
  const bytes = await boundedResponseBytes(response, 1024).catch(() => null);
  if (bytes === null) {
    throw new SpaceRegistrationError('space_registration_node_unavailable', "Your TinyCloud server answered unexpectedly.", true);
  }
  const peerId = new TextDecoder('utf-8', { fatal: true }).decode(bytes).trim();
  if (!peerId || (strictEd25519Did && !ED25519_DID_KEY.test(peerId))) {
    throw new SpaceRegistrationError('space_registration_node_unavailable', 'Your TinyCloud server returned an invalid peer identity.', true);
  }
  return peerId;
}

/**
 * Hosts a space on the selected TinyCloud server by requesting a peer ID, signing a host delegation SIWE
 * with the managed key, and submitting it to POST /delegate.
 */
export async function hostSpaceOnNode(input: {
  nodeUrl: string;
  address: string;
  spaceName: string;
  sign: (message: string) => Promise<string>;
  fetchImpl: SpaceRegistrationFetch;
  strictEd25519Did: boolean;
}): Promise<void> {
  const checksummed = getAddress(input.address);
  const spaceId = makePkhSpaceId(checksummed, SPACE_REGISTRATION_CHAIN_ID, input.spaceName);
  const peerId = await readPeerId(input.nodeUrl, spaceId, input.fetchImpl, input.strictEd25519Did);
  const siwe = generateHostSIWEMessage({
    address: checksummed,
    chainId: SPACE_REGISTRATION_CHAIN_ID,
    domain: BOOTSTRAP_DOMAIN,
    issuedAt: new Date().toISOString(),
    spaceId,
    peerId,
  });
  const signature = await input.sign(siwe);
  const headers = siweToDelegationHeaders({ siwe, signature }) as Record<string, string>;
  let response: Response;
  try {
    response = await input.fetchImpl(`${input.nodeUrl.replace(/\/+$/, '')}/delegate`, {
      method: 'POST',
      headers,
      signal: AbortSignal.timeout(15_000),
      redirect: 'error',
    });
  } catch {
    throw new SpaceRegistrationError('space_registration_node_unavailable', "Your TinyCloud server isn't answering.", true);
  }
  if (!response.ok) {
    throw new SpaceRegistrationError('space_registration_node_unavailable', "Your TinyCloud server didn't accept the space delegation.", true);
  }
  const bytes = await boundedResponseBytes(response, 16 * 1024).catch(() => null);
  if (bytes === null) {
    throw new SpaceRegistrationError('space_registration_node_unavailable', 'Your TinyCloud server answered unexpectedly.', true);
  }
  const body = readJsonObject(bytes);
  if (!body) {
    throw new SpaceRegistrationError('space_registration_node_unavailable', 'Your TinyCloud server answered unexpectedly.', true);
  }
  const activated = Array.isArray(body.activated) ? body.activated.map(String) : [];
  const skipped = Array.isArray(body.skipped) ? body.skipped.map(String) : [];
  if (!activated.includes(spaceId) && !skipped.includes(spaceId)) {
    throw new SpaceRegistrationError('space_registration_node_unavailable', "Your TinyCloud server didn't activate the requested space.", true);
  }
}

async function publishSpaceRegistrationRecord(
  row: SpaceRegistrationRow,
  key: SpaceRegistrationKey,
  nodeFetchImpl: SpaceRegistrationFetch,
  registryFetchImpl: SpaceRegistrationFetch,
): Promise<'published' | 'present'> {
  if (!key.sealedBlob) {
    throw new SpaceRegistrationError('space_registration_unavailable', 'This key cannot sign here.', false);
  }
  const blob = key.sealedBlob;
  const node = { did: row.nodeDid, url: row.nodeUrl };
  const targetSpaceUri = targetSpaceUriFromPreparedPayload(row, key.address);
  const defaultHost = trustedTinyCloudBootstrapHost();
  const memberships = row.targetSequence === 0
    ? Array.from(new Set<string>([...BOOTSTRAP_SPACE_NAMES, row.spaceName])).map((name) => ({
      space: accountSpaceUri(key.address, name),
      node,
      mode: 'read-write' as const,
    }))
    : [{ space: targetSpaceUri, node, mode: 'read-write' as const }];

  const combinedFetch: SpaceRegistrationFetch = async (input, init) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const origin = new URL(raw).origin;
    if (origin === new URL(row.nodeUrl).origin) {
      return nodeFetchImpl(input, init);
    }
    return registryFetchImpl(input, init);
  };

  let alreadyPresent = false;
  let staleRecord = false;
  let cachedDefaultDid: string | null = null;
  const trustOptions = {
    defaultHost,
    getDefaultNodeDid: async () => {
      if (cachedDefaultDid === null) cachedDefaultDid = await readNodeDidWithError(defaultHost, registryFetchImpl);
      return cachedDefaultDid;
    },
  };

  try {
    const record = await publishLocationRecordV2({
      registryUrl: ACCOUNT_SETUP_REGISTRY_URL,
      subject: registryOwnerSubjectV1(getAddress(key.address)),
      signer: { type: 'did:pkh', signMessage: (message) => signManagedKey(key, blob, message) },
      memberships,
      ...(row.targetSequence === 0 ? { encryptionNode: node } : {}),
      now: () => row.createdAt,
      fetch: combinedFetch,
      onPrepared: async (prepared, current) => {
        if (current && await isSpaceRegistered(current, key.address, row.spaceName, trustOptions)) {
          alreadyPresent = true;
          return false;
        }
        const expectedCurrentSeq = row.targetSequence - 1;
        if ((current?.sequence ?? -1) !== expectedCurrentSeq || canonicalLocationPayloadV2(prepared) !== row.payload) {
          staleRecord = true;
          return false;
        }
        return true;
      },
    });
    return canonicalLocationPayloadV2(record) === row.payload ? 'published' : 'present';
  } catch (error) {
    if (alreadyPresent) return 'present';
    if (staleRecord) {
      throw new SpaceRegistrationError(
        'space_registration_record_changed',
        'Your TinyCloud record changed. Start registration over.',
        false,
      );
    }
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new SpaceRegistrationError(
        'space_registration_record_changed',
        'Your TinyCloud record changed. Start registration over.',
        false,
      );
    }
    if (error instanceof LocationRegistryHttpError && error.status === 409) {
      const latest = await fetchVerifiedLocationRecord(key.address, registryFetchImpl).catch(() => null);
      if (latest && await isSpaceRegistered(latest, key.address, row.spaceName, trustOptions)) {
        return 'present';
      }
      throw new SpaceRegistrationError(
        'space_registration_record_changed',
        'Your TinyCloud record changed before publication finished. Start registration over.',
        false,
      );
    }
    if (error instanceof SpaceRegistrationError) throw error;
    throw new SpaceRegistrationError('space_registration_registry_unavailable', "The TinyCloud registry didn't take the record.", true);
  }
}

/**
 * Executes an approved space registration request: ensures the node identity is intact (for custom servers),
 * bootstraps the account if targetSequence === 0, hosts the requested space via POST /delegate, and
 * publishes the exact prepared v2 location record.
 */
export async function runSpaceRegistration(
  prisma: PrismaClient,
  row: SpaceRegistrationRow,
  key: SpaceRegistrationKey,
  fetchImpl: SpaceRegistrationFetch = (...args) => globalThis.fetch(...args),
  bootstrapAuthority: 'account-setup' | 'openkey-account' = 'account-setup',
): Promise<SpaceRegistrationRunResult> {
  if (key.keyType !== 'MANAGED' || !key.sealedBlob) {
    return {
      state: 'failed',
      code: 'space_registration_unavailable',
      message: 'This key cannot be set up here.',
      retry: false,
    };
  }
  const blob = key.sealedBlob;

  const execute = async (ownNode?: OwnNodeConnection): Promise<SpaceRegistrationRunResult> => {
    const nodeFetch = ownNode ? ownNode.fetch : fetchImpl;
    if (ownNode) {
      try {
        const liveDid = await readOwnNodeDid(ownNode);
        if (liveDid !== row.nodeDid) {
          return {
            state: 'failed',
            code: 'space_registration_node_did_changed',
            message: "Your TinyCloud server's identity changed. Start registration over.",
            retry: false,
          };
        }
      } catch (error) {
        if (error instanceof OwnNodeError) {
          return {
            state: 'failed',
            code: 'space_registration_node_unavailable',
            message: "Your TinyCloud server isn't answering.",
            retry: true,
          };
        }
        return {
          state: 'failed',
          code: 'space_registration_node_unavailable',
          message: "Your TinyCloud server isn't answering.",
          retry: true,
        };
      }
    }

    if (row.targetSequence === 0) {
      const bootstrapOwnNode = ownNode
        ? ({ nodeDid: row.nodeDid, fetch: ownNode.fetch } satisfies TinyCloudBootstrapOwnNode)
        : undefined;
      const bootstrap = await ensureTinyCloudBootstrap({
        authority: ownPageProvisionAuthority(bootstrapAuthority),
        prisma: prisma as unknown as BootstrapPrismaLike,
        userId: row.userId,
        key: { id: key.id, address: key.address, keyType: key.keyType },
        privateKey: () => unsealManagedKey(key, blob),
        host: row.nodeUrl,
        ...(bootstrapOwnNode ? { ownNode: bootstrapOwnNode } : {}),
        chainId: row.chainId,
        skipLocationRecord: true,
      });
      if (bootstrap.status === 'skipped') {
        return {
          state: 'failed',
          code: 'space_registration_unavailable',
          message: "Space registration isn't available on this server.",
          retry: false,
        };
      }
      if (bootstrap.status === 'failed') {
        if (bootstrap.errorCode === 'tinycloud_bootstrap_in_progress') return { state: 'working' };
        return { state: 'failed', code: bootstrap.errorCode, message: "Your spaces weren't created.", retry: true };
      }
      if (bootstrap.status !== 'complete') return { state: 'working' };
    }

    try {
      if (row.targetSequence > 0 || !BOOTSTRAP_SPACE_SET.has(row.spaceName)) {
        await hostSpaceOnNode({
          nodeUrl: row.nodeUrl,
          address: key.address,
          spaceName: row.spaceName,
          sign: (message) => signManagedKey(key, blob, message),
          fetchImpl: nodeFetch,
          strictEd25519Did: row.placement === ACCOUNT_SETUP_CUSTOM_PLACEMENT,
        });
      }
      const outcome = await publishSpaceRegistrationRecord(row, key, nodeFetch, fetchImpl);
      return { state: outcome };
    } catch (error) {
      if (error instanceof SpaceRegistrationError) {
        return { state: 'failed', code: error.code, message: error.message, retry: error.retry };
      }
      return {
        state: 'failed',
        code: 'space_registration_registry_unavailable',
        message: "The TinyCloud registry didn't take the record.",
        retry: true,
      };
    }
  };

  if (row.placement === ACCOUNT_SETUP_CUSTOM_PLACEMENT) {
    try {
      return await withOwnNodeSlot(async () => {
        const ownNode = await openOwnNode(row.nodeUrl);
        return execute(ownNode);
      });
    } catch (error) {
      if (error instanceof OwnNodeError) {
        return {
          state: 'failed',
          code: 'space_registration_node_unavailable',
          message: "Your TinyCloud server isn't answering.",
          retry: true,
        };
      }
      return {
        state: 'failed',
        code: 'space_registration_node_unavailable',
        message: "Your TinyCloud server isn't answering.",
        retry: true,
      };
    }
  }

  return execute();
}
