// Auto-publish of the owner's v2 Location Registry record for auto-sign accounts (TC-4593, TC-3625).
//
// When OpenKey sets an auto-sign account up on TinyCloud hosting (the sign-in bootstrap, the managed continuation of
// an approval, the background sweep), it also publishes the owner's location record, naming TinyCloud hosting for the
// six account spaces and as the encryption node, the same record the account setup page publishes. The owner then
// never sees TinyCloud One's "Let your apps find your space" prompt for an account OpenKey already set up.
//
// Invariants, all failing closed:
// - Create-only: a record is published only after the registry answered a clean 404 for the owner, and the publisher's
//   own read must still find none (`onPrepared`). An existing record is never written over.
// - The key is unsealed only after that 404. An owner who already has a record costs one registry read, once per
//   process (bounded cache).
// - Never for the account setup page (`/widget/account-setup`, which publishes its own approved text), an owner's own
//   node, an owner who chose their own node, a key that is not managed, a chain other than 1, a host off the
//   allowlist, or an account with auto-sign off.
// - Never fatal: a failure is logged with a code (never a key, a sealed blob or a payload) and the bootstrap keeps its
//   result.
import { getAddress } from 'viem';
import { BOOTSTRAP_SPACE_NAMES, registryOwnerSubjectV1 } from '@tinycloud/sdk-core';
import { publishLocationRecordV2 } from '@tinycloud/sdk-core/registry-publication';
import { isListedErrorCode, log } from '../log';
import { mayProvision, OWN_PAGE_APPROVAL_ENABLED, ownPageProvisionAuthority, type ProvisionAuthority } from './provision-authority';
import { trackTinyCloudBootstrapBackground } from './tinycloud-bootstrap-background';
import { TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS } from './tinycloud-hosts';
import {
  bootstrapExecutorOverridden,
  ensureTinyCloudBootstrap,
  ownerChoseOwnNode,
  trustedTinyCloudBootstrapHost,
  type PrismaLike,
  type TinyCloudBootstrapOwnNode,
} from './tinycloud-bootstrap';

type RegistryFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface AutoBootstrapLocationRecordInput {
  prisma: PrismaLike;
  userId: string;
  key: { id: string; address: string; keyType: string };
  /** Resolved only after the registry answered that the owner has no record. */
  privateKey: string | (() => Promise<string>);
  /** The TinyCloud node the account was set up on. Must be allowlisted (or the configured local development host). */
  tinycloudHost: string;
  chainId: number;
  authority: ProvisionAuthority;
  /** Set only by the account setup page's own runs: never published here. */
  ownNode?: TinyCloudBootstrapOwnNode;
  /** Skip the process cache (a test, or a caller that knows the record was removed). */
  bypassCache?: boolean;
  /** Checked before the key is unsealed and before anything is signed; false stops the run. */
  shouldContinue?: () => boolean;
  /** Test seams. */
  fetchImpl?: RegistryFetch;
  publish?: typeof publishLocationRecordV2;
}

export type AutoBootstrapLocationRecordResult =
  | { status: 'published' }
  | { status: 'present' }
  | { status: 'skipped' }
  | { status: 'failed'; errorCode: string };

export type AutoBootstrapLocationRecordPublisher = (input: AutoBootstrapLocationRecordInput) => Promise<AutoBootstrapLocationRecordResult>;

const MAX_CACHED_KEYS = 10_000;
const PRIVATE_KEY_RESOLVE_TIMEOUT_MS = 5_000;
/** Keys (`<keyId>:<host>`) whose owner has a record, as this process last saw. Oldest first. */
const knownRecords = new Set<string>();
const inFlight = new Map<string, Promise<AutoBootstrapLocationRecordResult>>();

function remember(cacheKey: string): void {
  knownRecords.delete(cacheKey);
  knownRecords.add(cacheKey);
  while (knownRecords.size > MAX_CACHED_KEYS) {
    const oldest = knownRecords.values().next().value;
    if (oldest === undefined) break;
    knownRecords.delete(oldest);
  }
}

export function resetAutoPublishedRegistryCacheForTests(): void {
  knownRecords.clear();
  inFlight.clear();
}

let publisherForTests: AutoBootstrapLocationRecordPublisher | undefined;

/**
 * Test seam. Bootstrap tests replace the bootstrap executor and expect no live registry or node calls: with the
 * executor replaced and no publisher set here, the bootstrap publishes nothing. Set a publisher (for example
 * `ensureAutoBootstrapLocationRecord` with an injected `fetchImpl`) to exercise the wiring.
 */
export function setTinyCloudBootstrapRegistryPublisherForTests(publisher?: AutoBootstrapLocationRecordPublisher): void {
  publisherForTests = publisher;
}

/**
 * The publisher the bootstrap wiring uses, or null when it must publish nothing: a test replaced the bootstrap
 * executor (or runs under `bun test`) without setting a registry publisher.
 */
export function autoBootstrapRegistryPublisher(executorOverridden: boolean): AutoBootstrapLocationRecordPublisher | null {
  if (publisherForTests) return publisherForTests;
  if (executorOverridden || process.env.NODE_ENV === 'test') return null;
  return ensureAutoBootstrapLocationRecord;
}

function killSwitchOn(): boolean {
  return process.env.TINYCLOUD_BOOTSTRAP_AUTO_REGISTRY === 'off' || process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN === 'off';
}

function isAccountSetupRun(input: Pick<AutoBootstrapLocationRecordInput, 'ownNode' | 'authority'>): boolean {
  return input.ownNode !== undefined || (input.authority.kind === 'own-page' && input.authority.approval === 'account-setup');
}

function trustedHost(host: string): boolean {
  if (TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS.has(host)) return true;
  try {
    return host === trustedTinyCloudBootstrapHost();
  } catch {
    return false;
  }
}

async function resolvePrivateKey(privateKey: string | (() => Promise<string>)): Promise<string> {
  if (typeof privateKey === 'string') return privateKey;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      privateKey(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('key unseal timed out')), PRIVATE_KEY_RESOLVE_TIMEOUT_MS);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

class AutoRegistryStopped extends Error {}

/**
 * A code for the log and the result. Never the error's message: it may quote a registry or node answer. A TinyCloud
 * code the log already lists (a `TinyCloudBootstrapError`'s, say) is kept as is; anything else becomes `fallback`.
 */
function failureCode(error: unknown, fallback = 'tinycloud_bootstrap_registry_publish_failed'): string {
  const code = error && typeof error === 'object' ? (error as { code?: unknown }).code : undefined;
  if (code === 'account_setup_registry_unavailable') return 'tinycloud_bootstrap_registry_unavailable';
  if (code === 'account_setup_node_unavailable') return 'tinycloud_bootstrap_registry_node_unavailable';
  if (typeof code === 'string' && code.startsWith('tinycloud_') && isListedErrorCode(code)) return code;
  const status = error && typeof error === 'object' ? (error as { status?: unknown }).status : undefined;
  if (status === 409) return 'tinycloud_bootstrap_registry_conflict';
  if (typeof status === 'number') return 'tinycloud_bootstrap_registry_rejected';
  if (error instanceof Error && error.message === 'key unseal timed out') return 'tinycloud_bootstrap_registry_unseal_failed';
  return fallback;
}

/**
 * Publishes the owner's create-only v2 location record for an auto-sign account OpenKey set up on TinyCloud hosting.
 * Never throws. `present`: the owner already has a record (nothing written); `published`: this call wrote it.
 */
export async function ensureAutoBootstrapLocationRecord(input: AutoBootstrapLocationRecordInput): Promise<AutoBootstrapLocationRecordResult> {
  try {
    if (killSwitchOn()) return { status: 'skipped' };
    // The account setup page publishes the exact text its owner approved, and asserts the registry held none: never race it.
    if (isAccountSetupRun(input)) return { status: 'skipped' };
    if (!mayProvision(input.authority)) return { status: 'skipped' };
    if (input.chainId !== 1 || input.key.keyType !== 'MANAGED') return { status: 'skipped' };
    const host = input.tinycloudHost;
    if (!trustedHost(host)) return { status: 'skipped' };

    const preference = await input.prisma.user.findUnique({ where: { id: input.userId }, select: { autoSignEnabled: true } });
    if (!preference?.autoSignEnabled) return { status: 'skipped' };
    if (await ownerChoseOwnNode(input.prisma, input.key.id)) {
      log('info', 'tinycloud_bootstrap_skipped_own_node');
      return { status: 'skipped' };
    }

    const cacheKey = `${input.key.id}:${host}`;
    if (!input.bypassCache && knownRecords.has(cacheKey)) return { status: 'present' };
    const running = inFlight.get(cacheKey);
    if (running) return await running;
    const run = publishIfAbsent(input, host, cacheKey);
    inFlight.set(cacheKey, run);
    try {
      return await run;
    } finally {
      if (inFlight.get(cacheKey) === run) inFlight.delete(cacheKey);
    }
  } catch (error) {
    const errorCode = failureCode(error);
    log('warn', 'tinycloud_bootstrap_registry_publish_failed', errorCode);
    return { status: 'failed', errorCode };
  }
}

async function publishIfAbsent(
  input: AutoBootstrapLocationRecordInput, host: string, cacheKey: string,
): Promise<AutoBootstrapLocationRecordResult> {
  const { ACCOUNT_SETUP_CHAIN_ID, ACCOUNT_SETUP_REGISTRY_URL, accountSpaceUri, readNodeDid, registryHasRecord } = await import('./account-setup');
  const fetchImpl: RegistryFetch = input.fetchImpl ?? fetch;
  const address = getAddress(input.key.address);
  if (input.chainId !== ACCOUNT_SETUP_CHAIN_ID) return { status: 'skipped' };

  // Read-only first: an owner with a record never has the key unsealed.
  if (await registryHasRecord(address, fetchImpl)) {
    remember(cacheKey);
    return { status: 'present' };
  }
  const stop = () => {
    if (input.shouldContinue && !input.shouldContinue()) throw new AutoRegistryStopped();
  };
  try {
    stop();
    const privateKey = await resolvePrivateKey(input.privateKey);
    stop();
    // The node's identity is read (and agreed by /info and its key document) before anything is signed.
    const nodeDid = await readNodeDid(host, fetchImpl);
    const node: { did: string; url: string } = { did: nodeDid, url: host };
    let existedBeforePut = false;
    let stoppedBeforePut = false;
    const publish = input.publish ?? publishLocationRecordV2;
    try {
      await publish({
        registryUrl: ACCOUNT_SETUP_REGISTRY_URL,
        subject: registryOwnerSubjectV1(address),
        signer: {
          type: 'did:pkh',
          signMessage: async (message: string) => {
            const teePackage = '@openkey/tee';
            const { createWalletFromPrivateKey } = await import(teePackage);
            return createWalletFromPrivateKey(privateKey).signMessage({ message });
          },
        },
        memberships: BOOTSTRAP_SPACE_NAMES.map((name) => ({ space: accountSpaceUri(address, name), node, mode: 'read-write' as const })),
        encryptionNode: node,
        fetch: fetchImpl,
        onPrepared: (_prepared, current) => {
          existedBeforePut = current !== null;
          if (input.shouldContinue && !input.shouldContinue()) {
            stoppedBeforePut = true;
            return false;
          }
          return current === null;
        },
      });
    } catch (error) {
      // A run stopped before the write (a test cancelled mid-run) never fills the process cache.
      if (stoppedBeforePut) return { status: 'skipped' };
      // A record appeared between the read and the publication: someone else wrote it, and it is left alone.
      if (existedBeforePut) {
        remember(cacheKey);
        return { status: 'present' };
      }
      throw error;
    }
    if (stoppedBeforePut) return { status: 'skipped' };
    remember(cacheKey);
    log('info', 'tinycloud_bootstrap_registry_published');
    return { status: 'published' };
  } catch (error) {
    if (error instanceof AutoRegistryStopped) return { status: 'skipped' };
    throw error;
  }
}

/**
 * Runs the publication in the background for an account whose setup is already complete (a sign-in, an approval):
 * the caller answers without waiting. Tracked, so the API test preload ends it after each test. Returns the run, or
 * null when the wiring publishes nothing (see `autoBootstrapRegistryPublisher`).
 */
export function scheduleAutoBootstrapLocationRecord(
  input: AutoBootstrapLocationRecordInput,
  options: { executorOverridden?: boolean } = {},
): Promise<AutoBootstrapLocationRecordResult> | null {
  if (killSwitchOn() || isAccountSetupRun(input)) return null;
  const publisher = autoBootstrapRegistryPublisher(options.executorOverridden === true);
  if (!publisher) return null;
  let cancelled = false;
  const untrack = trackTinyCloudBootstrapBackground(() => {
    cancelled = true;
  });
  const callerContinue = input.shouldContinue;
  const shouldContinue = () => !cancelled && (callerContinue ? callerContinue() : true);
  return Promise.resolve()
    .then(() => (cancelled ? { status: 'skipped' as const } : publisher({ ...input, shouldContinue })))
    .catch((): AutoBootstrapLocationRecordResult => ({ status: 'failed', errorCode: 'tinycloud_bootstrap_registry_publish_failed' }))
    .finally(untrack);
}

// OpenKey's default for a managed account (TC-4593): the account's default spaces on TinyCloud hosting and its
// location record, with no screen. For a new account at sign-up, and for an account with Auto-Sign on that never chose
// its own node whenever its owner is signed in to OpenKey (the account setup page's prepare, the key list, an
// approval from any app). Never for an account with Auto-Sign off, an owner who chose their own node, a wallet key or
// a host off the allowlist: those owners confirm on OpenKey's page (or skip). The authority is OpenKey's own
// (`openkey-account`), taken from the user's own server state, never from the asking app, so a third-party app still
// gets no host message signed before this run has set the account up (space-host-signing.ts is unchanged).

export type DefaultTinyCloudAccountResult = AutoBootstrapLocationRecordResult;

export interface DefaultTinyCloudAccountInput {
  prisma: PrismaLike;
  userId: string;
  /** Only the owner's canonical TinyCloud managed key gets OpenKey's default; any other key is skipped. */
  key: { id: string; address: string; keyType: string; isCanonicalTinyCloud: boolean };
  /** Resolved inside the bootstrap lock and again (only after a registry 404) for the record. */
  privateKey: string | (() => Promise<string>);
}

/** Keys whose default account this process already saw set up with a record. Oldest first. */
const defaultAccountsDone = new Set<string>();
/** Keys whose default account a background run tried lately: one try per key per DEFAULT_ACCOUNT_RETRY_MS. */
const defaultAccountTried = new Map<string, number>();
const DEFAULT_ACCOUNT_RETRY_MS = 5 * 60 * 1000;

export function resetDefaultTinyCloudAccountCacheForTests(): void {
  defaultAccountsDone.clear();
  defaultAccountTried.clear();
}

/**
 * The publisher OpenKey's default would use, or null when the default runs nothing: the kill switch is on, or a test
 * (`bun test`, or a replaced bootstrap executor) set no registry publisher. Same rule as the bootstrap's own wiring.
 */
function defaultAccountPublisher(): AutoBootstrapLocationRecordPublisher | null {
  if (killSwitchOn()) return null;
  // The `openkey-account` approval off turns OpenKey's default off before any key or database read.
  if (!OWN_PAGE_APPROVAL_ENABLED['openkey-account']) return null;
  if (publisherForTests) return publisherForTests;
  if (process.env.NODE_ENV === 'test') return null;
  return autoBootstrapRegistryPublisher(bootstrapExecutorOverridden());
}

/** Does OpenKey's default run in this process? False under the kill switch and in tests without a publisher seam. */
export function defaultTinyCloudAccountEnabled(): boolean {
  try {
    return defaultAccountPublisher() !== null;
  } catch {
    return false;
  }
}

/**
 * Sets up the default account of an auto-sign managed key on TinyCloud hosting and publishes its create-only location
 * record. Never throws. `published`: this call (or the setup it ran) wrote the record; `present`: the owner already
 * had one; `skipped`: OpenKey's default does not apply (see above); `failed`: try again later or confirm on the page.
 */
export async function ensureDefaultTinyCloudAccount(input: DefaultTinyCloudAccountInput): Promise<DefaultTinyCloudAccountResult> {
  try {
    const publisher = defaultAccountPublisher();
    if (!publisher) return { status: 'skipped' };
    if (input.key.keyType !== 'MANAGED' || !input.key.isCanonicalTinyCloud) return { status: 'skipped' };
    const preference = await input.prisma.user.findUnique({ where: { id: input.userId }, select: { autoSignEnabled: true } });
    if (!preference?.autoSignEnabled) return { status: 'skipped' };
    if (await ownerChoseOwnNode(input.prisma, input.key.id)) return { status: 'skipped' };
    const host = trustedTinyCloudBootstrapHost();
    const authority = ownPageProvisionAuthority('openkey-account');
    const key = { id: input.key.id, address: input.key.address, keyType: input.key.keyType };
    const bootstrap = await ensureTinyCloudBootstrap({
      authority, prisma: input.prisma, userId: input.userId, key, privateKey: input.privateKey, host, chainId: 1,
      skipLocationRecord: true,
    });
    if (bootstrap.status === 'skipped') return { status: 'skipped' };
    if (bootstrap.status === 'failed') return { status: 'failed', errorCode: bootstrap.errorCode };
    if (bootstrap.status !== 'complete') return { status: 'failed', errorCode: 'tinycloud_bootstrap_in_progress' };
    // The record is this call's own step (the bootstrap was told to publish none), so its result is the answer.
    const record = await publisher({
      prisma: input.prisma, userId: input.userId, key, privateKey: input.privateKey,
      tinycloudHost: host, chainId: 1, authority,
    });
    if (record.status === 'published' || record.status === 'present') {
      defaultAccountsDone.delete(input.key.id);
      defaultAccountsDone.add(input.key.id);
      while (defaultAccountsDone.size > MAX_CACHED_KEYS) {
        const oldest = defaultAccountsDone.values().next().value;
        if (oldest === undefined) break;
        defaultAccountsDone.delete(oldest);
      }
    }
    return record;
  } catch (error) {
    const errorCode = failureCode(error, 'tinycloud_default_account_failed');
    log('warn', 'tinycloud_default_account_failed', errorCode);
    return { status: 'failed', errorCode };
  }
}

/**
 * OpenKey's default in the background: a sign-up, a key list or an approval answers without waiting. At most one try
 * per key every five minutes per process, none once the account is set up. Tracked, so the API test preload ends it.
 * Returns the run, or null when nothing runs.
 */
export function scheduleDefaultTinyCloudAccount(input: DefaultTinyCloudAccountInput): Promise<DefaultTinyCloudAccountResult> | null {
  if (!defaultTinyCloudAccountEnabled() || input.key.keyType !== 'MANAGED' || !input.key.isCanonicalTinyCloud) return null;
  if (defaultAccountsDone.has(input.key.id)) return null;
  const now = Date.now();
  const last = defaultAccountTried.get(input.key.id);
  if (last !== undefined && now - last < DEFAULT_ACCOUNT_RETRY_MS) return null;
  defaultAccountTried.delete(input.key.id);
  defaultAccountTried.set(input.key.id, now);
  while (defaultAccountTried.size > MAX_CACHED_KEYS) {
    const oldest = defaultAccountTried.keys().next().value;
    if (oldest === undefined) break;
    defaultAccountTried.delete(oldest);
  }
  let cancelled = false;
  const untrack = trackTinyCloudBootstrapBackground(() => {
    cancelled = true;
  });
  return Promise.resolve()
    .then(() => (cancelled ? { status: 'skipped' as const } : ensureDefaultTinyCloudAccount(input)))
    .catch((): DefaultTinyCloudAccountResult => ({ status: 'failed', errorCode: 'tinycloud_default_account_failed' }))
    .finally(untrack);
}
