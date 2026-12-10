// Where the owner's voiceprint template lives (TC-4649): TinyCloud's configured node, or another node from the
// owner's own space registry. The ledger's `storageHost` on the last `template_stored` row is the authority for a
// stored template (null means TinyCloud's configured node); the choices offered come from the registry.
//
// A node that is not one of TinyCloud's own (from server config) is only reached inside a node egress session
// (node-egress-gate.ts): vetted, pinned, node protocol only.
import { withVettedUserNode, parseUserNodeHost, type NodeEgressOptions } from './node-egress-gate';
import { normalizeSpaceHost } from './tinycloud-space-registry';
import { canonicalTrustedTinyCloudHost, DEFAULT_TINYCLOUD_BOOTSTRAP_HOST } from './tinycloud-hosts';

/** The most hosts offered besides TinyCloud's. */
export const MAX_OFFERED_STORAGE_HOSTS = 10;

export type BiometricStorageOption = { host: string; hostname: string; tinycloud: boolean };

export type BiometricStorageOptions = {
  /** TinyCloud's configured node: the preselected choice. */
  defaultHost: string;
  /** TinyCloud's node first, then the owner's other nodes. */
  hosts: BiometricStorageOption[];
  /** Whether the owner has a choice to make (some host is not TinyCloud's). */
  choose: boolean;
};

/** Whether `host` is TinyCloud's own node: none recorded, a TinyCloud node name, or the configured node itself. */
export function isTinyCloudStorageHost(host: string | null | undefined, configuredNode: string): boolean {
  if (host === null || host === undefined) return true;
  if (host === configuredNode) return true;
  return canonicalTrustedTinyCloudHost(host, DEFAULT_TINYCLOUD_BOOTSTRAP_HOST) !== null;
}

/** The value recorded on the ledger for `host`: null for TinyCloud's node, the canonical origin otherwise. */
export function ledgerStorageHost(host: string | null | undefined, configuredNode: string): string | null {
  if (isTinyCloudStorageHost(host, configuredNode)) return null;
  return normalizeSpaceHost(host);
}

function option(host: string, tinycloud: boolean): BiometricStorageOption {
  return { host, hostname: new URL(host).hostname, tinycloud };
}

/**
 * The choices for an owner whose active registry records name `registryHosts`: TinyCloud's node first, then each
 * distinct other host that a node egress session would accept (an `https` origin, not a private address literal).
 */
export function storageOptionsFromHosts(registryHosts: readonly string[], configuredNode: string): BiometricStorageOptions {
  const hosts: BiometricStorageOption[] = [option(configuredNode, true)];
  for (const raw of registryHosts) {
    if (hosts.length > MAX_OFFERED_STORAGE_HOSTS) break;
    const host = normalizeSpaceHost(raw);
    if (!host || isTinyCloudStorageHost(host, configuredNode)) continue;
    if (!parseUserNodeHost(host)) continue;
    if (hosts.some((existing) => existing.host === host)) continue;
    hosts.push(option(host, false));
  }
  return { defaultHost: configuredNode, hosts, choose: hosts.length > 1 };
}

/** TinyCloud's node only: no registry read, or it failed. */
export function tinyCloudOnlyStorageOptions(configuredNode: string): BiometricStorageOptions {
  return storageOptionsFromHosts([], configuredNode);
}

export type StorageHostResolution =
  | { ok: true; host: string | null }
  | { ok: false; status: 400 | 409; code: 'storage_host_not_offered' | 'storage_host_fixed' };

/**
 * The ledger host for an enrollment that asked for `requested` (absent: TinyCloud's node).
 *   - With a template already stored, its node is fixed: asking for another is refused.
 *   - Otherwise the host must be one of `options` (checked here, server-side; the client's list is never trusted).
 */
export function resolveStorageHost(input: {
  requested: string | null;
  storedHost: string | null | undefined;
  options: BiometricStorageOptions;
}): StorageHostResolution {
  const { requested, storedHost, options } = input;
  const configuredNode = options.defaultHost;
  if (storedHost !== undefined) {
    if (requested === null) return { ok: true, host: storedHost };
    const same = isTinyCloudStorageHost(requested, configuredNode)
      ? storedHost === null
      : normalizeSpaceHost(requested) === storedHost;
    return same ? { ok: true, host: storedHost } : { ok: false, status: 409, code: 'storage_host_fixed' };
  }
  if (requested === null) return { ok: true, host: null };
  const normalized = normalizeSpaceHost(requested);
  const offered = normalized ? options.hosts.find((candidate) => candidate.host === normalized) : undefined;
  if (!offered) return { ok: false, status: 400, code: 'storage_host_not_offered' };
  return { ok: true, host: offered.tinycloud ? null : offered.host };
}

/** Runs `fn` against a user-chosen node, inside a vetted egress session for it. */
export type UserNodeRunner = <T>(host: string, fn: (origin: string) => Promise<T>) => Promise<T>;

export function egressUserNodeRunner(options: NodeEgressOptions = {}): UserNodeRunner {
  return async (host, fn) => await withVettedUserNode(host, async (vetted) => await fn(vetted.origin), options);
}

/**
 * Runs `fn` against the node holding a template recorded with ledger host `storageHost`: TinyCloud's configured node
 * directly, any other node through `runUserNode`.
 */
export async function onStorageNode<T>(
  storageHost: string | null | undefined,
  configuredNode: string,
  runUserNode: UserNodeRunner,
  fn: (host: string, userNode: boolean) => Promise<T>,
): Promise<T> {
  const userHost = ledgerStorageHost(storageHost, configuredNode);
  if (userHost === null) return await fn(configuredNode, false);
  return await runUserNode(userHost, async (origin) => await fn(origin, true));
}

/**
 * The ledger host of the template the ledger says is stored now: the last `template_stored` row's, when no
 * `template_purged` follows it. `undefined` when no template is stored.
 */
export function storedTemplateHost(
  records: ReadonlyArray<{ eventType: string; storageHost?: string | null }>,
): string | null | undefined {
  for (let index = records.length - 1; index >= 0; index -= 1) {
    const record = records[index]!;
    if (record.eventType === 'template_purged') return undefined;
    if (record.eventType === 'template_stored') return record.storageHost ?? null;
  }
  return undefined;
}

/**
 * The ledger host of the last stored template, purged or not (null: TinyCloud's node, or none ever stored). For a
 * delete: a template purge removes it from where it was written.
 */
export function lastTemplateHost(records: ReadonlyArray<{ eventType: string; storageHost?: string | null }>): string | null {
  for (let index = records.length - 1; index >= 0; index -= 1) {
    const record = records[index]!;
    if (record.eventType === 'template_stored') return record.storageHost ?? null;
  }
  return null;
}
