// Where the owner's signed location record (registry v2) places the owner's spaces.
//
// Every TinyCloud client finds an owner's spaces through the owner's signed record on the location registry
// (`/v2/locations/<EIP-55 address>`): `nodes: [{did, url}]` and, per space, the nodes that hold it, read-write or
// read-only. An owner may list two read-write nodes for a space (TinyCloud hosting and the owner's own node, which
// sync). The SDK verifies the record (subject, signature, sequence) before anything here reads it.
//
// Two readers:
// - The TinyCloud bootstrap follows the record for the account spaces:
//   - the record lists OpenKey's configured TinyCloud node read-write for every account space it places: set up
//     there, as before;
//   - the record places the account spaces only on other nodes (the owner's own node, say): nothing is set up on
//     TinyCloud hosting, since the owner's apps would never look for it there;
//   - no record, a record that places none of the account spaces, or no answer from the registry: as before.
//   It never adds a host: OpenKey still sets up only on its configured node.
// - The delegate page activates a new delegation on every node the record lists read-write for the requested space;
//   with no record, a space the record does not place, or no registry answer, on the requested host as before.
import { BOOTSTRAP_SPACE_NAMES, bootstrapSpaceId } from '@tinycloud/bootstrap';
import { lookupOwnerRegistryVerdict, registryOwnerSubjectV1, type LocationRecordV2 } from '@tinycloud/sdk-core';
import { getAddress } from 'viem';
import { canonicalTrustedTinyCloudHost } from './tinycloud-hosts';

export const TINYCLOUD_LOCATION_REGISTRY_URL = 'https://registry.tinycloud.xyz';
const LOOKUP_TIMEOUT_MS = 3_000;
const CACHE_TTL_MS = 60 * 1000;
const MAX_CACHED_OWNERS = 10_000;
const SPACE_ID = /^tinycloud:pkh:eip155:([1-9][0-9]*):(0x[a-fA-F0-9]{40}):([^/?#\s]+)$/;

export type AccountSpacePlacement =
  /** The owner has no record: set up on the configured node, as before. */
  | 'no-record'
  /** The registry gave no usable answer: as before. */
  | 'unavailable'
  /** The record places none of the account spaces: as before. */
  | 'not-placed'
  /** Every account space the record places lists the configured node read-write: set up there. */
  | 'configured-host'
  /** The record places account spaces on other nodes only (or the configured node read-only): skip. */
  | 'elsewhere';

type RegistryFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface RegistryPlacementOptions {
  fetch?: RegistryFetch;
  registryUrl?: string;
  timeoutMs?: number;
}

/** Space ids compare as the SDK compares them: chain and name exactly, address in any case. */
function sameSpaceIdentifier(signed: string, requested: string): boolean {
  const a = SPACE_ID.exec(signed);
  const b = SPACE_ID.exec(requested);
  if (!a || !b) return signed === requested;
  return a[1] === b[1] && a[2]!.toLowerCase() === b[2]!.toLowerCase() && a[3] === b[3];
}

/** The URLs of the nodes the record lists read-write for the space, or null when the record does not place it. */
function readWriteUrls(record: LocationRecordV2, spaceId: string): string[] | null {
  const entry = record.spaces.find(({ space }) => sameSpaceIdentifier(space, spaceId));
  if (!entry) return null;
  const urlByDid = new Map(record.nodes.map((node) => [node.did, node.url]));
  return entry.nodes
    .filter(({ mode }) => mode === 'read-write')
    .map(({ did }) => urlByDid.get(did))
    .filter((url): url is string => url !== undefined);
}

/** What the verified record says about the account spaces, relative to `configuredHost`. Pure: no I/O. */
export function placementFromRecord(record: LocationRecordV2, address: string, configuredHost: string): AccountSpacePlacement {
  let placed = 0;
  for (const name of BOOTSTRAP_SPACE_NAMES) {
    const urls = readWriteUrls(record, bootstrapSpaceId(getAddress(address), 1, name));
    if (urls === null) continue;
    placed += 1;
    if (!urls.some((url) => canonicalTrustedTinyCloudHost(url, configuredHost) !== null)) return 'elsewhere';
  }
  return placed === 0 ? 'not-placed' : 'configured-host';
}

/**
 * The origins of the nodes the verified record lists read-write for `spaceId`, in record order, or null when the
 * record does not place the space or lists no read-write node for it. Pure: no I/O.
 */
export function spaceWriteHostsFromRecord(record: LocationRecordV2, spaceId: string): string[] | null {
  const urls = readWriteUrls(record, spaceId);
  if (urls === null) return null;
  const origins: string[] = [];
  for (const url of urls) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') continue;
      if (!origins.includes(parsed.origin)) origins.push(parsed.origin);
    } catch {
      // Not a URL: not a host to activate on.
    }
  }
  return origins.length > 0 ? origins : null;
}

type OwnerRecord = { status: 'record'; record: LocationRecordV2 } | { status: 'no-record' } | { status: 'unavailable' };

/** Recent verified answers per owner address, oldest first. Registry outages are never cached. */
const cache = new Map<string, { answer: OwnerRecord; expiresAt: number }>();

export function resetAccountSpacePlacementCacheForTests(): void {
  cache.clear();
}

/** The owner's verified v2 record, read through the SDK. Never throws: any failure is `unavailable`. */
async function ownerRecord(owner: string, options: RegistryPlacementOptions): Promise<OwnerRecord> {
  const cached = cache.get(owner);
  if (cached && cached.expiresAt > Date.now()) return cached.answer;
  cache.delete(owner);

  const fetchImpl = options.fetch ?? fetch;
  let answer: OwnerRecord;
  try {
    const verdict = await lookupOwnerRegistryVerdict(registryOwnerSubjectV1(owner), {
      registryUrl: options.registryUrl ?? TINYCLOUD_LOCATION_REGISTRY_URL,
      timeoutMs: options.timeoutMs ?? LOOKUP_TIMEOUT_MS,
      fetch: ((input: RequestInfo | URL, init?: RequestInit) => fetchImpl(input, { ...init, redirect: 'error' })) as typeof fetch,
    });
    if (verdict.status === 'unregistered') answer = verdict.offline ? { status: 'unavailable' } : { status: 'no-record' };
    else if (verdict.status === 'registered' && verdict.record) answer = { status: 'record', record: verdict.record };
    else answer = { status: 'unavailable' };
  } catch {
    answer = { status: 'unavailable' };
  }
  if (answer.status !== 'unavailable') {
    cache.set(owner, { answer, expiresAt: Date.now() + CACHE_TTL_MS });
    while (cache.size > MAX_CACHED_OWNERS) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cache.delete(oldest);
    }
  }
  return answer;
}

/** Where the verified record places the account spaces of `address`. Never throws. */
export async function lookupAccountSpacePlacement(
  address: string,
  configuredHost: string,
  options: RegistryPlacementOptions = {},
): Promise<AccountSpacePlacement> {
  let owner: string;
  try {
    owner = getAddress(address);
  } catch {
    return 'unavailable';
  }
  const answer = await ownerRecord(owner, options);
  if (answer.status !== 'record') return answer.status;
  return placementFromRecord(answer.record, owner, configuredHost);
}

/**
 * The read-write node origins the space owner's verified record lists for `spaceId`, or null when there is no record,
 * the record does not place the space, or the registry gave no answer. Never throws.
 */
export async function lookupSpaceWriteHosts(spaceId: string, options: RegistryPlacementOptions = {}): Promise<string[] | null> {
  const match = SPACE_ID.exec(spaceId);
  if (!match) return null;
  let owner: string;
  try {
    owner = getAddress(match[2]!);
  } catch {
    return null;
  }
  const answer = await ownerRecord(owner, options);
  return answer.status === 'record' ? spaceWriteHostsFromRecord(answer.record, spaceId) : null;
}

export function isTinyCloudSpaceId(value: unknown): value is string {
  return typeof value === 'string' && SPACE_ID.test(value);
}

type SpaceWriteHostsLookup = (spaceId: string) => Promise<string[] | null>;
let spaceWriteHostsLookupForTests: SpaceWriteHostsLookup | undefined;

export function setSpaceWriteHostsLookupForTests(lookup?: SpaceWriteHostsLookup): void {
  spaceWriteHostsLookupForTests = lookup;
}

/**
 * Where the delegate page activates a new delegation for `spaceId`: the read-write nodes of the owner's verified
 * record. Empty means "the requested host, as before". `TINYCLOUD_REGISTRY_PLACEMENT=off` turns the lookup off.
 */
export async function spaceActivationHosts(spaceId: string): Promise<string[]> {
  if (process.env.TINYCLOUD_REGISTRY_PLACEMENT === 'off') return [];
  const lookup = spaceWriteHostsLookupForTests ?? (process.env.NODE_ENV === 'test' ? undefined : lookupSpaceWriteHosts);
  if (!lookup) return [];
  try {
    return (await lookup(spaceId)) ?? [];
  } catch {
    return [];
  }
}
