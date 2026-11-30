// Repairs an owner's existing location record on the TinyCloud registry, for an OpenKey-managed key.
//
// Account setup (account-setup.ts) is create-only: an owner who already has a record is told `present` and nothing is
// written. A record can exist and still be incomplete: a client that publishes only the spaces it uses (the web-sdk
// sign-in hook did this) leaves the other account spaces unroutable and no encryption node. The owner can't fix it
// from a CLI, since the key lives in OpenKey. This is the operator's way to complete such a record.
//
// The repair only adds. It names one node (one the record already names, or one passed in whose identity is checked),
// adds each of the six account spaces that the record doesn't list at all as read-write on that node, and sets that
// node as the encryption node when the record has none. A space the record already lists keeps its nodes and modes as
// they are, even when they are other nodes. Nothing is removed or changed. The publisher merges into the registry's
// current record and bumps the sequence; `onPrepared` checks that the merged record is exactly the current record
// plus these additions before the key signs, and cancels otherwise. Nothing missing: no write.
import { getAddress } from 'viem';
import {
  BOOTSTRAP_SPACE_NAMES,
  canonicalLocationPayloadV2,
  registryOwnerKeyV2,
  registryOwnerSubjectV1,
  validateLocationRecordV2,
  verifyLocationRecordV2,
  type LocationRecordV2,
  type LocationRecordV2Payload,
} from '@tinycloud/sdk-core';
import { boundedResponseBytes, publishLocationRecordV2 } from '@tinycloud/sdk-core/registry-publication';
import { ACCOUNT_SETUP_REGISTRY_URL, accountSpaceUri, readNodeDid } from './account-setup';
import { signManagedKey } from './managed-key-signing';

type RepairFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
type RepairNode = { did: string; url: string };

/** The managed key row, as account setup reads it. */
export type RepairKey = { userId: string | null; address: string; keyType: string; sealedBlob: string | null; sealingContext: string | null };

export class AccountRecordRepairError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'AccountRecordRepairError';
  }
}

export type AccountRecordRepairPlan = {
  current: LocationRecordV2;
  node: RepairNode;
  /** Space URIs the record doesn't list, in BOOTSTRAP_SPACE_NAMES order. */
  addedSpaces: string[];
  /** The record has no encryption node; the repair sets it to `node`. */
  setsEncryptionNode: boolean;
};

export type AccountRecordRepairResult =
  /** The record already lists every account space and an encryption node: nothing to write. */
  | { state: 'complete'; current: LocationRecordV2 }
  /** Dry run: the publisher's merged record, checked, not signed and not written. */
  | ({ state: 'planned'; proposed: LocationRecordV2Payload } & AccountRecordRepairPlan)
  /** The registry accepted the merged record. */
  | ({ state: 'repaired'; record: LocationRecordV2 } & AccountRecordRepairPlan);

export type RepairAccountRecordInput = {
  address: string;
  /** Required to publish. A dry run never signs, so it may run without the key. */
  key?: RepairKey;
  /** Publish the record. Without it the call stops after the merged record is prepared and checked. */
  apply?: boolean;
  /** The node to add. Omitted: the record's only node. */
  node?: RepairNode;
  registryUrl?: string;
  fetch?: RepairFetch;
  now?: () => Date;
};

const RESPONSE_LIMIT = 64 * 1024;
const TIMEOUT_MS = 5_000;

/** The owner's current v2 record, verified against the owner's key, or null for the registry's clean 404. */
export async function readCurrentLocationRecord(
  address: string, registryUrl: string = ACCOUNT_SETUP_REGISTRY_URL, fetchImpl: RepairFetch = fetch,
): Promise<LocationRecordV2 | null> {
  const owner = getAddress(address);
  let response: Response;
  try {
    response = await fetchImpl(`${registryUrl}/v2/locations/${encodeURIComponent(owner)}`, {
      headers: { accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch {
    throw new AccountRecordRepairError('registry_unavailable', "The TinyCloud registry isn't answering.");
  }
  const bytes = response.status === 200 || response.status === 404 ? await boundedResponseBytes(response, RESPONSE_LIMIT) : null;
  let body: unknown;
  try {
    body = bytes === null ? null : JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    body = null;
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new AccountRecordRepairError('registry_unavailable', "The TinyCloud registry didn't answer with a record.");
  }
  if (response.status === 404) {
    if ((body as { error?: unknown }).error === 'location record not found') return null;
    throw new AccountRecordRepairError('registry_unavailable', "The TinyCloud registry didn't answer with a record.");
  }
  let record: LocationRecordV2;
  try {
    record = validateLocationRecordV2((body as { record?: unknown }).record);
  } catch {
    throw new AccountRecordRepairError('record_invalid', "The registry's record isn't a valid v2 location record.");
  }
  if (registryOwnerKeyV2(record.subject) !== owner || !await verifyLocationRecordV2(record)) {
    throw new AccountRecordRepairError('record_invalid', "The registry's record isn't signed by this owner.");
  }
  return record;
}

/** The node the repair adds: the passed one (checked) or the record's only node. */
async function chooseNode(current: LocationRecordV2, requested: RepairNode | undefined, fetchImpl: RepairFetch): Promise<RepairNode> {
  if (!requested) {
    if (current.nodes.length !== 1) {
      throw new AccountRecordRepairError('node_ambiguous', `The record names ${current.nodes.length} nodes; pass the node to add.`);
    }
    return { ...current.nodes[0]! };
  }
  const named = current.nodes.find((node) => node.did === requested.did);
  if (named) {
    if (named.url !== requested.url) {
      throw new AccountRecordRepairError('node_moved', `The record names ${requested.did} at ${named.url}, not ${requested.url}.`);
    }
    return { ...named };
  }
  if (current.nodes.some((node) => node.url === requested.url)) {
    throw new AccountRecordRepairError('node_moved', `The record names another identity at ${requested.url}.`);
  }
  // A node the record doesn't name yet: it must state the passed identity, as account setup checks.
  if (await readNodeDid(requested.url, fetchImpl) !== requested.did) {
    throw new AccountRecordRepairError('node_identity', `The node at ${requested.url} doesn't state ${requested.did}.`);
  }
  return { ...requested };
}

export function planAccountRecordRepair(address: string, current: LocationRecordV2, node: RepairNode): AccountRecordRepairPlan {
  const listed = new Set(current.spaces.map(({ space }) => space));
  return {
    current,
    node,
    addedSpaces: BOOTSTRAP_SPACE_NAMES.map((name) => accountSpaceUri(address, name)).filter((space) => !listed.has(space)),
    setsEncryptionNode: current.encryptionNode === null,
  };
}

const membershipKey = (nodes: ReadonlyArray<{ did: string; mode: string }>) => nodes.map((n) => `${n.did} ${n.mode}`).sort().join('\n');

/**
 * Why `proposed` is not exactly `current` plus the plan's additions, or null when it is. Every node, space membership
 * and the encryption node of `current` must survive unchanged; the only new things are the planned node (if the
 * record didn't name it), the planned spaces (read-write on that node, nothing else) and, if the record had none, the
 * encryption node; the sequence is the next one.
 */
export function repairRecordDeviation(proposed: Readonly<LocationRecordV2Payload>, plan: AccountRecordRepairPlan): string | null {
  const { current, node } = plan;
  if (proposed.version !== 2 || proposed.subject !== current.subject) return 'the subject changed';
  if (proposed.sequence !== current.sequence + 1) return 'the sequence is not the next one';
  const proposedNodes = new Map(proposed.nodes.map((n) => [n.did, n.url]));
  if (proposedNodes.size !== proposed.nodes.length) return 'a node is listed twice';
  for (const n of current.nodes) if (proposedNodes.get(n.did) !== n.url) return `node ${n.did} was dropped or moved`;
  const expectedNodes = new Set([...current.nodes.map((n) => n.did), node.did]);
  for (const did of proposedNodes.keys()) if (!expectedNodes.has(did)) return `node ${did} was not planned`;
  if (proposedNodes.get(node.did) !== node.url) return 'the planned node is missing or moved';
  const proposedSpaces = new Map(proposed.spaces.map((s) => [s.space, s.nodes]));
  if (proposedSpaces.size !== proposed.spaces.length) return 'a space is listed twice';
  for (const s of current.spaces) {
    const after = proposedSpaces.get(s.space);
    if (!after) return `space ${s.space} was dropped`;
    if (membershipKey(after) !== membershipKey(s.nodes)) return `space ${s.space} changed its nodes`;
  }
  const added = [...proposedSpaces.keys()].filter((space) => !current.spaces.some((s) => s.space === space));
  if (added.sort().join('\n') !== [...plan.addedSpaces].sort().join('\n')) return 'the added spaces are not the planned ones';
  for (const space of added) {
    if (membershipKey(proposedSpaces.get(space)!) !== membershipKey([{ did: node.did, mode: 'read-write' }])) return `space ${space} is not read-write on the planned node only`;
  }
  const encryption = current.encryptionNode ?? (plan.setsEncryptionNode ? node.did : null);
  if (proposed.encryptionNode !== encryption) return 'the encryption node changed';
  if (added.length === 0 && proposed.encryptionNode === current.encryptionNode) return 'nothing was added';
  return null;
}

/**
 * Completes an owner's existing location record (see the top of this file). Refuses an owner without a record (account
 * setup creates those), a record it can't verify, and an ambiguous or unverified node. Idempotent: a complete record is
 * `complete` and nothing is written.
 */
export async function repairAccountRecord(input: RepairAccountRecordInput): Promise<AccountRecordRepairResult> {
  const address = getAddress(input.address);
  const registryUrl = input.registryUrl ?? ACCOUNT_SETUP_REGISTRY_URL;
  const fetchImpl = input.fetch ?? fetch;
  const key = input.key;
  if (key && getAddress(key.address) !== address) throw new AccountRecordRepairError('key_mismatch', "The key isn't this owner's.");
  if (input.apply && (!key || key.keyType !== 'MANAGED' || !key.sealedBlob)) {
    throw new AccountRecordRepairError('key_unavailable', 'Only an OpenKey-managed key with a sealed blob can sign the repair.');
  }

  const current = await readCurrentLocationRecord(address, registryUrl, fetchImpl);
  if (!current) throw new AccountRecordRepairError('record_absent', 'The owner has no location record; account setup publishes the first one.');
  const node = await chooseNode(current, input.node, fetchImpl);
  const plan = planAccountRecordRepair(address, current, node);
  if (plan.addedSpaces.length === 0 && !plan.setsEncryptionNode) return { state: 'complete', current };

  // The publisher needs at least one membership. Adding spaces: those. Only the encryption node missing: one of the
  // node's existing memberships, as it stands (merging it changes nothing).
  const memberships: Array<{ space: string; node: RepairNode; mode: 'read-write' | 'read-only' }> =
    plan.addedSpaces.map((space) => ({ space, node, mode: 'read-write' }));
  if (memberships.length === 0) {
    const anchor = current.spaces.find((s) => s.nodes.some((m) => m.did === node.did));
    const mode = anchor?.nodes.find((m) => m.did === node.did)?.mode;
    if (!anchor || !mode) {
      throw new AccountRecordRepairError('node_unused', 'The node holds none of the record\'s spaces; pass the node that does.');
    }
    memberships.push({ space: anchor.space, node, mode });
  }

  // Signs only when applying; a dry run cancels before this is called.
  const signMessage = async (message: string) => {
    if (!input.apply || !key?.sealedBlob) throw new AccountRecordRepairError('key_unavailable', 'This key cannot sign here.');
    return signManagedKey(key, key.sealedBlob, message);
  };

  let proposed: LocationRecordV2Payload | undefined;
  let deviation: string | null = null;
  try {
    const record = await publishLocationRecordV2({
      registryUrl,
      subject: registryOwnerSubjectV1(address),
      signer: { type: 'did:pkh', signMessage },
      memberships,
      ...(plan.setsEncryptionNode ? { encryptionNode: node } : {}),
      ...(input.now ? { now: input.now } : {}),
      fetch: fetchImpl,
      onPrepared: (payload, latest) => {
        // The publisher read the record again: it must be the one this plan was made from.
        if (!latest || canonicalLocationPayloadV2(latest) !== canonicalLocationPayloadV2(current)) {
          deviation = 'the registry record changed since it was read';
          return false;
        }
        deviation = repairRecordDeviation(payload, plan);
        proposed = { ...payload };
        return deviation === null && input.apply === true;
      },
    });
    if (!proposed) {
      // The publisher found nothing to merge and answered the current record.
      return { state: 'complete', current: record };
    }
    return { state: 'repaired', record, ...plan };
  } catch (error) {
    if (deviation !== null) throw new AccountRecordRepairError('record_not_superset', `Refused, nothing signed: ${deviation}.`);
    if (!input.apply && proposed && error instanceof DOMException && error.name === 'AbortError') {
      return { state: 'planned', proposed, ...plan };
    }
    if (error instanceof AccountRecordRepairError) throw error;
    throw new AccountRecordRepairError('publish_failed', `The registry didn't take the record: ${error instanceof Error ? error.message : String(error)}`);
  }
}
