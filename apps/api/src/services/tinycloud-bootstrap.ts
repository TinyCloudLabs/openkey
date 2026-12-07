import {
  ACCOUNT_REGISTRY_SPACE,
  BOOTSTRAP_ALLOWLIST,
  BOOTSTRAP_ENCRYPTION_NETWORK_NAME,
  BOOTSTRAP_MANIFEST,
  CAPABILITIES,
  ENCRYPTION,
  KV,
  SECRETS_SPACE,
  SQL,
  bootstrapSteps,
  type BootstrapSpaceName,
  type BootstrapSpaceStep,
  type BootstrapStep,
  type ComposedManifestRequest,
  type Manifest,
} from '@tinycloud/bootstrap';
import {
  TCWSessionManager,
  completeSessionSetup,
  ensureEip55,
  generateHostSIWEMessage,
  invoke,
  invokeAny,
  prepareSession,
  siweToDelegationHeaders,
  vault_sha256,
} from '@tinycloud/node-sdk-wasm';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { PrismaClient } from '@openkey/db';
import { DEFAULT_TINYCLOUD_BOOTSTRAP_HOST, TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS } from './tinycloud-hosts';
import { ED25519_DID_KEY, OwnNodeError, canonicalOwnNodeOrigin, type OwnNodeFetch } from './own-node-egress';
import { tinyCloudBootstrapNodeCallTimeoutMs, tinyCloudBootstrapNodeInvokeTimeoutMs } from './tinycloud-node-timeouts';
import { kvSpaceRegistryStore, registerMissingBootstrapSpaces } from './tinycloud-space-registry';
import { hostRequestedSpaceWithinBudget, SWEEP_RETRYABLE_CODES } from './tinycloud-bootstrap-budget';
import { isTinyCloudSiweForSigner, parseTinyCloudSiwe, requestedOwnSpaceForSiwe } from './tinycloud-siwe';
import { mayProvision, retryableStoredAuthorities, storedProvisionAuthority, type ProvisionAuthority, type StoredProvisionAuthority } from './provision-authority';
import { autoBootstrapRegistryPublisher, scheduleAutoBootstrapLocationRecord } from './tinycloud-bootstrap-registry';

// The SIWE reading lives in tinycloud-siwe.ts (the signing route reads it without loading this module).
export { isTinyCloudSiweForSigner, parseTinyCloudSiwe };

import { log } from '../log';
export const TINYCLOUD_BOOTSTRAP_VERSION = `@tinycloud/bootstrap:${canonicalHashHex({
  allowlist: BOOTSTRAP_ALLOWLIST,
  manifest: BOOTSTRAP_MANIFEST,
})}`;
const SUPPORTED_TINYCLOUD_CHAIN_IDS = new Set([1]);
const BOOTSTRAP_LOCK_TTL_MS = 2 * 60 * 1000;
const BOOTSTRAP_LOCK_REFRESH_MS = 30 * 1000;
/** One run's hard limit. A lease that has expired therefore means its holder is dead or past this. */
const BOOTSTRAP_RUN_DEADLINE_MS = 180 * 1000;
/** The longest a lease can be held from its claim: the deadline plus time to write the result. */
const BOOTSTRAP_MAX_LOCK_LIFETIME_MS = BOOTSTRAP_RUN_DEADLINE_MS + 30 * 1000;
/** Carries the current run's signal to nodeFetch without threading it through every call. */
const bootstrapRunSignal = new AsyncLocalStorage<AbortSignal>();
/** The owner's own node for this run (TC-4436): nodeFetch reaches it only through its pinned fetch. */
const bootstrapOwnNode = new AsyncLocalStorage<TinyCloudBootstrapOwnNode>();
/** Recorded when a run that re-claimed a `complete` row fails. Not in SWEEP_RETRYABLE_CODES: the sweep never re-runs it. */
export const RECLAIM_FAILED_CODE = 'tinycloud_bootstrap_reclaim_failed';
const BOOTSTRAP_WAIT_MS = 500;
const MIN_USEFUL_SIWE_TTL_MS = 5_000;
/** After a failed run, a sign-in neither claims nor waits for the setup again for this long (the sweep retries). */
const FAILED_SETUP_WAIT_BACKOFF_MS = 5 * 60 * 1000;
const BOOTSTRAP_DOMAIN = 'cli.tinycloud.xyz';
const NETWORK_CREATE_ACTION = ENCRYPTION.NETWORK_CREATE;
const NETWORK_ADMIN_TYPE = 'tinycloud.encryption.network-admin/v1';

// `accountSetupRequest` is optional: the bootstrap's own unit stores keep no account setup requests, so no owner in
// them chose a node of their own. The app's client always has it.
export type PrismaLike = Pick<PrismaClient, 'user' | 'tinyCloudBootstrapState'> & Partial<Pick<PrismaClient, 'accountSetupRequest'>>;

/**
 * Did this key's owner choose their own node on OpenKey's account setup page (TC-4436)? True when the key's most
 * recently approved account setup request has placement 'custom' (ACCOUNT_SETUP_CUSTOM_PLACEMENT in account-setup.ts,
 * which imports this module). A later approved TinyCloud setup makes it false again. Looked up by key, never by session:
 * a request outlives the session that approved it (its "sessionId" goes null when the session ends, migration
 * 20261129_0001). A lookup that fails counts as true: TinyCloud hosting is skipped rather than set up against the
 * owner's choice. Our own database only.
 */
export async function ownerChoseOwnNode(prisma: PrismaLike, keyId: string): Promise<boolean> {
  const requests = prisma.accountSetupRequest;
  if (!requests) return false;
  try {
    const latest = await requests.findFirst({
      where: { keyId, consumedAt: { not: null } },
      orderBy: { consumedAt: 'desc' },
      select: { placement: true },
    });
    return latest?.placement === 'custom';
  } catch {
    return true;
  }
}

interface BootstrapStateRecord {
  id: string;
  status: string;
  attemptId?: string | null;
  lockExpiresAt?: Date | null;
}

export interface TinyCloudBootstrapKey {
  id: string;
  address: string;
  keyType: string;
}

export interface EnsureTinyCloudBootstrapInput {
  prisma: PrismaLike;
  userId: string;
  key: TinyCloudBootstrapKey;
  /** Resolved inside the lock, so a sign-in for an account that is already complete never unseals the key. */
  privateKey: string | (() => Promise<string>);
  message: string;
  format: 'raw' | 'personal_sign';
  /** Who asked, as the server bound it to the approved request. Required: no run starts without one. */
  authority: ProvisionAuthority;
  /**
   * For a caller that needs the account to exist and sets nothing up: a request that is not first-party is answered
   * `complete` when the account's setup is already recorded complete, and `skipped` otherwise. Reads the database only.
   */
  acceptCompleteRow?: true;
}

export interface EnsureTinyCloudBootstrapInputCore {
  /** Who asked, as the server bound it to the approved request. Required: no run starts without one. */
  authority: ProvisionAuthority;
  prisma: PrismaLike;
  userId: string;
  key: TinyCloudBootstrapKey;
  /** Resolved inside the lock, so a sweep claim that loses never unseals the key. */
  privateKey: string | (() => Promise<string>);
  host?: string;
  /**
   * A node the owner typed on OpenKey's account setup page and approved (TC-4436). Taken only from a consumed
   * account-setup row: with it, and only with the `account-setup` authority, `host` may be that node rather than an
   * allowlisted one.
   */
  ownNode?: TinyCloudBootstrapOwnNode;
  /** Spaces this run is for: hosted first inside the lock, then reported together after node confirmation. */
  requestedSpaces?: TinyCloudBootstrapRequestedSpaces;
  /** Set by the background sweep: the lock is taken only if the row still matches what it observed. */
  sweepClaim?: TinyCloudBootstrapSweepClaim;
  /** The caller publishes the location record itself and wants its result (OpenKey's default account): none here. */
  skipLocationRecord?: true;
}

export interface TinyCloudBootstrapOwnNode {
  /** The guard's fetch, pinned to the node's vetted address (own-node-egress.ts). */
  fetch: OwnNodeFetch;
  /** The node DID the owner approved: the encryption network's audience, never a live `/info` answer. */
  nodeDid: string;
}

/** A sweep's claim on one row: the state it observed, and a hook fired only once the lock is won. */
export interface TinyCloudBootstrapSweepClaim {
  observed: {
    status: 'failed' | 'in_progress';
    sweepAttempts: number;
    checkedAt: Date;
    attemptId: string | null;
  };
  onClaimed: () => void;
}

export class TinyCloudBootstrapError extends Error {
  constructor(
    message: string,
    public readonly code = 'tinycloud_bootstrap_failed',
    public readonly retryable = true,
  ) {
    super(message);
  }
}

export type TinyCloudBootstrapOutcome =
  | { status: 'complete' }
  /** A sign-in's own space is hosted; the rest of the setup is still running (or may yet fail) in the background. */
  | { status: 'hosted' }
  | { status: 'skipped' }
  | { status: 'failed'; errorCode: string; errorMessage: string };

interface BootstrapSession {
  space: BootstrapSpaceName;
  spaceId: string;
  session: {
    delegationHeader: { Authorization: string };
    delegationCid: string;
    spaceId: string;
    verificationMethod: string;
    jwk: Record<string, unknown>;
  };
}

export interface TinyCloudBootstrapRequestedSpaceFailure {
  status: 'failed';
  errorCode: string;
  errorMessage: string;
}

export type TinyCloudBootstrapRequestedSpaceReport = { status: 'hosted' } | TinyCloudBootstrapRequestedSpaceFailure;

/**
 * The spaces the client's approval is for. The run hosts all of them first, inside its own lock,
 * before the remaining spaces and the seeding (TC-2490).
 */
export interface TinyCloudBootstrapRequestedSpaces {
  /** Canonical bootstrap space names, already checked against the approved space ids. */
  spaces: readonly BootstrapSpaceName[];
  /** An earlier attempt of this approval had the node confirm every space: do not host them again. */
  alreadyHosted: boolean;
  /**
   * The node, answering this approval's fresh activation, listed at least one space as not hosted. A row
   * that is already `complete` does not answer for the node: the run is claimed and hosts the requested spaces.
   */
  nodeReportedUnhosted?: boolean;
  /** Called once per hosting attempt: every space was node-confirmed, or at least one failed. */
  report: (report: TinyCloudBootstrapRequestedSpaceReport) => void;
}

interface TinyCloudBootstrapRunInput {
  address: string;
  chainId: number;
  privateKey: string;
  tinycloudHost: string;
  /** Spaces already hosted by the requested-space step. The run neither signs nor submits their host delegation. */
  skipHostSpaces?: readonly BootstrapSpaceName[];
}

type TinyCloudBootstrapExecutor = (input: TinyCloudBootstrapRunInput) => Promise<void>;

type TinyCloudBootstrapProbe = TinyCloudBootstrapExecutor;

let bootstrapExecutor: TinyCloudBootstrapExecutor = runTinyCloudBootstrap;
let bootstrapProbe: TinyCloudBootstrapProbe = probeTinyCloudBootstrap;

export function setTinyCloudBootstrapExecutorForTests(executor?: TinyCloudBootstrapExecutor): void {
  bootstrapExecutor = executor ?? runTinyCloudBootstrap;
}

/** True while a test has replaced the executor: the bootstrap then publishes no registry record unless a test set a registry publisher. */
export function bootstrapExecutorOverridden(): boolean {
  return bootstrapExecutor !== runTinyCloudBootstrap;
}

export function setTinyCloudBootstrapProbeForTests(probe?: TinyCloudBootstrapProbe): void {
  bootstrapProbe = probe ?? probeTinyCloudBootstrap;
}

export function trustedTinyCloudBootstrapHost(): string {
  const host = (process.env.TINYCLOUD_BOOTSTRAP_HOST || DEFAULT_TINYCLOUD_BOOTSTRAP_HOST).replace(/\/+$/, '');
  if (TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS.has(host)) {
    return host;
  }

  let parsed: URL;
  try {
    parsed = new URL(host);
  } catch {
    throw new TinyCloudBootstrapError(
      'TinyCloud bootstrap host is not a valid URL.',
      'tinycloud_bootstrap_untrusted_host',
      false,
    );
  }
  const isLocalDevHost = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
  if (process.env.NODE_ENV !== 'production' && isLocalDevHost) {
    return host;
  }

  throw new TinyCloudBootstrapError(
    'TinyCloud bootstrap host is not trusted.',
    'tinycloud_bootstrap_untrusted_host',
    false,
  );
}

function isSupportedTinyCloudChainId(chainId: number): boolean {
  return SUPPORTED_TINYCLOUD_CHAIN_IDS.has(chainId);
}

async function hasCompleteDefaultHostRow(input: EnsureTinyCloudBootstrapInput): Promise<boolean> {
  try {
    return await isTinyCloudBootstrapComplete(input.prisma, { keyId: input.key.id, chainId: 1, host: trustedTinyCloudBootstrapHost() });
  } catch {
    return false;
  }
}

export async function ensureTinyCloudBootstrapForApprovedSign(
  input: EnsureTinyCloudBootstrapInput,
): Promise<TinyCloudBootstrapOutcome | { status: 'pending' }> {
  // Only TinyCloud's own apps make OpenKey set up an account on the node as a side effect of a signature. This is
  // the single entry for both the own-space and the full-bootstrap paths, so it comes before anything reads the
  // node. A caller whose signature needs an account that is already set up (and sets none up) may accept a complete
  // row; it is never set up here.
  if (!mayProvision(input.authority)) {
    if (input.acceptCompleteRow && await hasCompleteDefaultHostRow(input)) return { status: 'complete' };
    return { status: 'skipped' };
  }

  // Kill-switch: clients on the SDK auto-sign strategy bootstrap through
  // POST /api/delegate/sign instead; this hook only compensates for older
  // clients. Disable once /delegate/sign traffic replaces widget signs.
  if (process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN === 'off') {
    return { status: 'skipped' };
  }

  if (input.format === 'raw') {
    return { status: 'skipped' };
  }

  const parsed = parseTinyCloudSiwe(input.message);
  if (!parsed || !isTinyCloudSiweForSigner(parsed, input.key.address)) {
    return { status: 'skipped' };
  }

  if (!isSupportedTinyCloudChainId(parsed.chainId)) {
    return { status: 'skipped' };
  }

  const preference = await input.prisma.user.findUnique({
    where: { id: input.userId },
    select: { autoSignEnabled: true },
  });
  if (!preference?.autoSignEnabled) {
    return { status: 'skipped' };
  }

  // Every caller of this hook (the widget sign, the sign approval and the OAuth manage-key sign) gets the same answer
  // for an owner who chose their own node: nothing set up on TinyCloud hosting, not even in the background (TC-4436).
  // ensureTinyCloudBootstrap checks it again for the other paths.
  if (await ownerChoseOwnNode(input.prisma, input.key.id)) {
    log('info', 'tinycloud_bootstrap_skipped_own_node');
    return { status: 'skipped' };
  }

  const expirationTime = parsed.expirationTime?.getTime();
  if (expirationTime !== undefined && expirationTime - Date.now() < MIN_USEFUL_SIWE_TTL_MS) {
    return {
      status: 'failed',
      errorCode: 'tinycloud_bootstrap_expired_request',
      errorMessage: 'TinyCloud sign-in request is expired or too close to expiry.',
    };
  }

  let tinycloudHost: string;
  try {
    tinycloudHost = trustedTinyCloudBootstrapHost();
  } catch (error) {
    const bootstrapErr = error instanceof TinyCloudBootstrapError ? error : null;
    return {
      status: 'failed',
      errorCode: bootstrapErr?.code ?? 'tinycloud_bootstrap_untrusted_host',
      errorMessage: bootstrapErr?.message ?? String(error),
    };
  }

  const requestedSpace = requestedOwnSpaceForSiwe(parsed, input.key.address);
  if (!requestedSpace) {
    return ensureTinyCloudBootstrap({ ...input, host: tinycloudHost, chainId: parsed.chainId });
  }
  return hostOwnSpaceBeforeSign(input, { space: requestedSpace, host: tinycloudHost, chainId: parsed.chainId });
}

/**
 * A sign-in that names one of the signer's own spaces and no account-space entry (an app that asks only for
 * `applications`): host that space and wait for it before the signature is returned, as an approval does
 * (TC-1608), so the SDK never has to host it itself. The rest of the setup follows in the background under
 * the same lock. `hosted` means the requested space is hosted and the rest of the setup is still running; `complete` that setup was already complete. The wait is bounded by the requested-
 * space timeout; the caller returns `pending` past it, as before. A run that fails is not retried here (a
 * retry would keep the plaintext key alive): the sweep retries a failed state. A state that failed less than
 * FAILED_SETUP_WAIT_BACKOFF_MS ago is neither claimed nor waited for: a node that hangs would otherwise cost
 * every sign-in the whole timeout and a full rerun. The background sweep keeps retrying the failed state.
 */
async function hostOwnSpaceBeforeSign(
  input: EnsureTinyCloudBootstrapInput,
  requested: { space: BootstrapSpaceName; host: string; chainId: number },
): Promise<TinyCloudBootstrapOutcome | { status: 'pending' }> {
  const previous = await input.prisma.tinyCloudBootstrapState.findUnique({
    where: {
      keyId_chainId_tinycloudHost_bootstrapVersion: {
        keyId: input.key.id,
        chainId: requested.chainId,
        tinycloudHost: requested.host,
        bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION,
      },
    },
  });
  const failedRecently = previous?.status === 'failed'
    && Date.now() - previous.checkedAt.getTime() < FAILED_SETUP_WAIT_BACKOFF_MS;
  if (failedRecently) return { status: 'pending' };
  const result = await hostRequestedSpaceWithinBudget(
    ({ alreadyHosted, report }) => ensureTinyCloudBootstrap({
      ...input,
      host: requested.host,
      chainId: requested.chainId,
      requestedSpaces: { spaces: [requested.space], alreadyHosted, report },
    }),
    { retryDelaysMs: [] },
  );
  switch (result.status) {
    case 'hosted':
      return { status: 'hosted' };
    case 'complete':
      return { status: 'complete' };
    case 'skipped':
      return { status: 'skipped' };
    // Another run holds the lock, or hosting did not finish in time: it continues without this request.
    case 'pending':
    case 'timeout':
      return { status: 'pending' };
    case 'retrying':
    case 'failed':
      return { status: 'failed', errorCode: result.errorCode, errorMessage: result.errorMessage };
  }
}

export async function isTinyCloudBootstrapComplete(
  prisma: PrismaLike,
  input: { keyId: string; chainId: number; host: string },
): Promise<boolean> {
  const state = await prisma.tinyCloudBootstrapState.findUnique({
    where: {
      keyId_chainId_tinycloudHost_bootstrapVersion: {
        keyId: input.keyId,
        chainId: input.chainId,
        tinycloudHost: input.host,
        bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION,
      },
    },
  });
  return state?.status === 'complete';
}

export async function ensureTinyCloudBootstrap(
  input: EnsureTinyCloudBootstrapInputCore & { chainId?: number },
): Promise<TinyCloudBootstrapOutcome> {
  // The one place every run reaches the node from: approvals, the own-space wait, the managed continuation and the
  // sweep all come through here, so a request that is not first-party never provisions, whichever path it took.
  if (!mayProvision(input.authority)) return { status: 'skipped' };
  // A sweep authority is the claim the sweep holds, and this run must be the one that claim is for.
  if (input.authority.kind === 'sweep' && input.authority.claim !== input.sweepClaim) return { status: 'skipped' };
  if (process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN === 'off') return { status: 'skipped' };
  const chainId = input.chainId ?? 1;
  if (!isSupportedTinyCloudChainId(chainId)) return { status: 'skipped' };
  let tinycloudHost: string;
  try {
    if (input.ownNode) {
      // The one exception to the allowlist: the owner's approved node, for the account setup page only. The sign-in
      // bootstrap, the sweep, delegate activation and third-party host signing never pass `ownNode`.
      const ownPageSetup = input.authority.kind === 'own-page' && input.authority.approval === 'account-setup';
      if (!ownPageSetup || !input.host || canonicalOwnNodeOrigin(input.host) !== input.host || TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS.has(input.host)) {
        throw new TinyCloudBootstrapError('TinyCloud bootstrap host is not trusted.', 'tinycloud_bootstrap_untrusted_host', false);
      }
      tinycloudHost = input.host;
    } else {
      tinycloudHost = input.host ?? trustedTinyCloudBootstrapHost();
      if (!TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS.has(tinycloudHost)) {
        // Keep local development support consistent with the host resolver.
        if (input.host && input.host === trustedTinyCloudBootstrapHost()) {
          tinycloudHost = input.host;
        } else {
          throw new TinyCloudBootstrapError('TinyCloud bootstrap host is not trusted.', 'tinycloud_bootstrap_untrusted_host', false);
        }
      }
    }
  } catch (error) {
    const bootstrapErr = error instanceof TinyCloudBootstrapError ? error : null;
    return { status: 'failed', errorCode: bootstrapErr?.code ?? 'tinycloud_bootstrap_untrusted_host', errorMessage: bootstrapErr?.message ?? String(error) };
  }

  // An owner who chose their own node on OpenKey's account setup page gets nothing on TinyCloud hosting from a sign-in,
  // an approval or the sweep: no row, no host delegation, no schema, no encryption network (TC-4436). Before the row
  // is read or claimed, so the sweep never claims one either. The account setup page's own runs pass `ownNode`.
  if (!input.ownNode && await ownerChoseOwnNode(input.prisma, input.key.id)) {
    log('info', 'tinycloud_bootstrap_skipped_own_node');
    return { status: 'skipped' };
  }

  const cacheKey = {
    keyId: input.key.id,
    chainId,
    tinycloudHost,
    bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION,
  };

  const state = await input.prisma.tinyCloudBootstrapState.findUnique({
    where: { keyId_chainId_tinycloudHost_bootstrapVersion: cacheKey },
  });
  // An approval for which the node just listed the space as skipped is fresher than a cached `complete`.
  if (state?.status === 'complete' && !input.requestedSpaces?.nodeReportedUnhosted) {
    // An account set up before OpenKey published location records (TC-4593): publish it in the background. The key is
    // unsealed only if the registry answers that the owner has no record; the process cache spares later sign-ins.
    if (!input.ownNode && !input.skipLocationRecord) {
      const resolveKey = input.privateKey;
      void scheduleAutoBootstrapLocationRecord({
        prisma: input.prisma,
        userId: input.userId,
        key: input.key,
        privateKey: () => resolvePrivateKey(resolveKey),
        tinycloudHost,
        chainId,
        authority: input.authority,
      }, { executorOverridden: bootstrapExecutorOverridden() });
    }
    return { status: 'complete' };
  }

  // A run that takes over a `complete` row (the node said the space is not hosted), or a row an earlier such run
  // left failed, never becomes sweep-retryable: only a fresh approval runs it again.
  const reclaimRun = state?.status === 'complete' || state?.failureCode === RECLAIM_FAILED_CODE;
  const attemptId = crypto.randomUUID();
  const locked = await acquireBootstrapLock(input.prisma, {
    state,
    attemptId,
    userId: input.userId,
    keyId: input.key.id,
    address: ensureEip55(input.key.address),
    chainId,
    tinycloudHost,
    sweep: input.sweepClaim?.observed,
    authority: storedProvisionAuthority(input.authority),
  });

  if (!locked) {
    if (input.sweepClaim) {
      // A sweep that loses the claim is not a failed run and does not wait: the holder owns the row.
      return {
        status: 'failed',
        errorCode: 'tinycloud_bootstrap_in_progress',
        errorMessage: 'TinyCloud account bootstrap is already in progress for this key.',
      };
    }
    await wait(BOOTSTRAP_WAIT_MS);
    const refreshed = await input.prisma.tinyCloudBootstrapState.findUnique({
      where: { keyId_chainId_tinycloudHost_bootstrapVersion: cacheKey },
    });
    if (refreshed?.status === 'complete') {
      return { status: 'complete' };
    }
    return {
      status: 'failed',
      errorCode: 'tinycloud_bootstrap_in_progress',
      errorMessage: 'TinyCloud account bootstrap is already in progress for this key.',
    };
  }
  input.sweepClaim?.onClaimed();

  // The key this run resolved, kept only until the location record step below (it never runs for the owner's own node).
  let runPrivateKey: string | undefined;
  try {
    const work = () => withBootstrapLockHeartbeat(input.prisma, cacheKey, attemptId, async () => {
      const privateKey = await resolvePrivateKey(input.privateKey);
      if (!input.ownNode && !input.skipLocationRecord) runPrivateKey = privateKey;
      const runInput: TinyCloudBootstrapRunInput = {
        address: ensureEip55(input.key.address),
        chainId,
        privateKey,
        tinycloudHost,
      };
      const requested = input.requestedSpaces;
      if (requested) {
        // Before the probe and the other spaces: readiness requires every requested space.
        if (!requested.alreadyHosted) await hostRequestedSpacesFirst(runInput, requested);
        runInput.skipHostSpaces = [...new Set(requested.spaces)];
      }

      await bootstrapProbe(runInput);
      await bootstrapExecutor(runInput);
    });
    await (input.ownNode ? bootstrapOwnNode.run(input.ownNode, work) : work());

    const completed = await input.prisma.tinyCloudBootstrapState.updateMany({
      where: { ...cacheKey, attemptId },
      data: {
        status: 'complete',
        checkedAt: new Date(),
        completedAt: new Date(),
        failureCode: null,
        failureReason: null,
        attemptId: null,
        lockExpiresAt: null,
      },
    });
    if (completed.count !== 1) {
      throw new Error('TinyCloud bootstrap lock was lost before completion');
    }

    // The account is set up: publish its create-only location record (TC-4593). Never fails the run, and runs after
    // the row is recorded complete, so neither a registry outage nor the run deadline can undo the setup.
    const publishRecord = input.ownNode || input.skipLocationRecord ? null : autoBootstrapRegistryPublisher(bootstrapExecutorOverridden());
    const recordKey = runPrivateKey;
    runPrivateKey = undefined;
    if (publishRecord && recordKey) {
      try {
        await publishRecord({
          prisma: input.prisma,
          userId: input.userId,
          key: input.key,
          privateKey: recordKey,
          tinycloudHost,
          chainId,
          authority: input.authority,
        });
      } catch {
        log('warn', 'tinycloud_bootstrap_registry_publish_failed', 'tinycloud_bootstrap_registry_publish_failed');
      }
    }

    return { status: 'complete' };
  } catch (error) {
    runPrivateKey = undefined;
    const reason = error instanceof Error ? error.message : String(error);
    const errorCode = bootstrapFailureCode(error);
    await input.prisma.tinyCloudBootstrapState.updateMany({
      // Only a row still held: a run whose row was reaped must not overwrite the reaped code with its own.
      where: { ...cacheKey, attemptId, status: 'in_progress' },
      data: {
        status: 'failed',
        checkedAt: new Date(),
        // The code the sweep reads. A re-claim keeps a code the sweep does not retry; the error itself stays in the reason and the outcome.
        failureCode: reclaimRun ? RECLAIM_FAILED_CODE : errorCode,
        failureReason: reason,
        lockExpiresAt: null,
      },
    });
    return {
      status: 'failed',
      errorCode,
      errorMessage: reason,
    };
  }
}

async function acquireBootstrapLock(
  prisma: PrismaLike,
  input: {
    state: BootstrapStateRecord | null;
    attemptId: string;
    userId: string;
    keyId: string;
    address: string;
    chainId: number;
    tinycloudHost: string;
    sweep?: TinyCloudBootstrapSweepClaim['observed'];
    /** Stored on the row; null on the sweep's claim, which keeps the row's own. */
    authority: StoredProvisionAuthority | null;
  },
): Promise<boolean> {
  const now = new Date();
  const lockExpiresAt = new Date(now.getTime() + BOOTSTRAP_LOCK_TTL_MS);
  const key = {
    keyId: input.keyId,
    chainId: input.chainId,
    tinycloudHost: input.tinycloudHost,
    bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION,
  };
  if (input.sweep) {
    // The claim matches only the state the sweep observed: a row changed by an approval or another tick matches nothing.
    const observed = input.sweep;
    const claimed = await prisma.tinyCloudBootstrapState.updateMany({
      where: {
        ...key,
        status: observed.status,
        sweepAttempts: observed.sweepAttempts,
        checkedAt: observed.checkedAt,
        attemptId: observed.attemptId,
        failureCode: { in: [...SWEEP_RETRYABLE_CODES] },
        // Only a row a first-party approval made: a row with no stored authority is never retried.
        authority: { in: retryableStoredAuthorities() },
        ...(observed.status === 'in_progress' ? { lockExpiresAt: { lt: now } } : {}),
        user: { is: { autoSignEnabled: true } },
        key: { is: { keyType: 'MANAGED', archivedAt: null, sealedBlob: { not: null } } },
      },
      data: {
        status: 'in_progress',
        attemptId: input.attemptId,
        lockExpiresAt,
        checkedAt: now,
        sweepAttempts: { increment: 1 },
      },
    });
    return claimed.count === 1;
  }

  if (!input.state) {
    try {
      await prisma.tinyCloudBootstrapState.create({
        data: {
          ...key,
          userId: input.userId,
          address: input.address,
          status: 'in_progress',
          attemptId: input.attemptId,
          lockExpiresAt,
          checkedAt: now,
          authority: input.authority,
        },
      });
      return true;
    } catch {
      return false;
    }
  }

  if (
    input.state.status === 'in_progress' &&
    input.state.lockExpiresAt &&
    input.state.lockExpiresAt.getTime() > now.getTime()
  ) {
    return false;
  }

  const result = await prisma.tinyCloudBootstrapState.updateMany({
    where: {
      ...key,
      OR: [
        { status: { not: 'in_progress' } },
        { lockExpiresAt: null },
        { lockExpiresAt: { lt: now } },
      ],
    },
    // A failed state keeps its failureCode/failureReason while it is retried: they stay
    // observable until the run completes (which clears them) or fails again.
    data: {
      status: 'in_progress',
      attemptId: input.attemptId,
      lockExpiresAt,
      checkedAt: now,
      // Approval claims start a fresh sweep budget.
      sweepAttempts: 0,
      // The approval that took the row over is the one now on record, so a retry stays inside what it was allowed.
      authority: input.authority,
    },
  });

  return result.count === 1;
}

const PRIVATE_KEY_RESOLVE_TIMEOUT_MS = 5_000;

/** Resolves a lazily unsealed key with a bound, so a stuck unseal fails the run instead of holding the lock. */
async function resolvePrivateKey(privateKey: string | (() => Promise<string>)): Promise<string> {
  if (typeof privateKey === 'string') return privateKey;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      privateKey(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('TinyCloud bootstrap key unseal timed out')), PRIVATE_KEY_RESOLVE_TIMEOUT_MS);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

class BootstrapLockLostError extends Error {
  constructor() {
    super('TinyCloud bootstrap lock was lost');
  }
}

/**
 * Runs `work` with `signal` as the ambient run signal, and settles as soon as the signal aborts:
 * with its reason, even if `work` is stuck on something that takes no signal. What `work` was
 * still doing is left to end on its own and its late result is dropped.
 */
function runUnderSignal<T>(signal: AbortSignal, work: () => Promise<T>): Promise<T> {
  return bootstrapRunSignal.run(signal, () => new Promise<T>((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }
    const onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    work().then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
  }));
}

/**
 * Holds the lease while `work` runs and bounds the run. One signal covers the whole run: it aborts
 * at BOOTSTRAP_RUN_DEADLINE_MS, or when a heartbeat finds the lease taken by someone else, and
 * every node call under it stops with it. The lease is never extended past
 * BOOTSTRAP_MAX_LOCK_LIFETIME_MS from the claim.
 */
async function withBootstrapLockHeartbeat<T>(
  prisma: PrismaLike,
  cacheKey: {
    keyId: string;
    chainId: number;
    tinycloudHost: string;
    bootstrapVersion: string;
  },
  attemptId: string,
  work: () => Promise<T>,
): Promise<T> {
  const claimedAt = Date.now();
  const lastLockExpiresAt = claimedAt + BOOTSTRAP_MAX_LOCK_LIFETIME_MS;
  const abort = new AbortController();
  const deadline = setTimeout(() => {
    abort.abort(new TinyCloudBootstrapError(
      `TinyCloud bootstrap run exceeded its ${BOOTSTRAP_RUN_DEADLINE_MS} ms limit.`,
      'tinycloud_bootstrap_deadline',
    ));
  }, BOOTSTRAP_RUN_DEADLINE_MS);
  const refresh = () => refreshBootstrapLock(prisma, cacheKey, attemptId, lastLockExpiresAt);
  let heartbeatError: Error | null = null;
  const interval = setInterval(() => {
    if (Date.now() >= lastLockExpiresAt) {
      clearInterval(interval);
      return;
    }
    void refresh().catch((error) => {
      heartbeatError = error instanceof Error ? error : new Error(String(error));
      // The lease is someone else's now: stop this run's node calls instead of finishing unnoticed.
      if (error instanceof BootstrapLockLostError) abort.abort(error);
    });
  }, BOOTSTRAP_LOCK_REFRESH_MS);
  try {
    await refresh();
    const result = await runUnderSignal(abort.signal, work);
    if (heartbeatError) {
      throw heartbeatError;
    }
    return result;
  } finally {
    clearTimeout(deadline);
    clearInterval(interval);
  }
}

async function refreshBootstrapLock(
  prisma: PrismaLike,
  cacheKey: {
    keyId: string;
    chainId: number;
    tinycloudHost: string;
    bootstrapVersion: string;
  },
  attemptId: string,
  lastLockExpiresAt: number,
): Promise<void> {
  const refreshed = await prisma.tinyCloudBootstrapState.updateMany({
    // Only a row still held: a reaped row keeps its attempt id, and its holder must lose the lease, not refresh it.
    where: { ...cacheKey, attemptId, status: 'in_progress' },
    data: {
      lockExpiresAt: new Date(Math.min(Date.now() + BOOTSTRAP_LOCK_TTL_MS, lastLockExpiresAt)),
      checkedAt: new Date(),
    },
  });
  if (refreshed.count !== 1) {
    throw new BootstrapLockLostError();
  }
}

async function probeTinyCloudBootstrap(input: TinyCloudBootstrapRunInput): Promise<void> {
  const accountStep = bootstrapSteps(input.address, input.chainId)
    .find((step): step is BootstrapSpaceStep => step.kind === 'session' && step.space === ACCOUNT_REGISTRY_SPACE);
  if (!accountStep) {
    throw new Error('TinyCloud bootstrap account session policy is missing');
  }

  const session = await createBootstrapSession(input, accountStep);
  const activation = await nodeActivateSession(input.tinycloudHost, session.session.delegationHeader);
  if (!activation.success || activation.skipped?.includes(session.spaceId)) {
    return;
  }

  await invokeRaw(input.tinycloudHost, session, 'capabilities', '', CAPABILITIES.READ);
}

const HOSTING_PROBE_TTL_MS = 5 * 60 * 1000;
const HOSTING_PROBE_ABILITIES: Record<string, Record<string, string[]>> = { kv: { '': [KV.LIST] } };

/**
 * Is the account space affirmatively hosted on the default node? The one place a session is signed and sent for that
 * question, and it asks for the least that answers it:
 * - exactly one `POST /delegate`, on exactly the default host, for a session of at most five minutes whose only ability
 *   is `tinycloud.kv/list` on the account space (no `tinycloud.space/*` action: no host, no create, no info); the
 *   signed message is checked before the owner's key is asked to sign;
 * - then one `POST /invoke` of `tinycloud.kv/list` on the account space's root with `x-tinycloud-limit: 1`.
 * True only for a 2xx answer to that list. A `/delegate` that lists the space under `skipped` or says nothing about
 * it, and any 401, 403, 404, 5xx, timeout or network error, is false. No host delegation, no write but the session
 * delegation. `signMessage` is the owner's EIP-191 signer; the key itself never reaches this module.
 */
export async function probeAccountSpaceHosted(input: {
  address: string;
  chainId: number;
  tinycloudHost: string;
  signMessage: (message: string) => Promise<string>;
}): Promise<boolean> {
  try {
    if (input.tinycloudHost !== DEFAULT_TINYCLOUD_BOOTSTRAP_HOST) return false;
    const accountStep = bootstrapSteps(input.address, input.chainId)
      .find((step): step is BootstrapSpaceStep => step.kind === 'session' && step.space === ACCOUNT_REGISTRY_SPACE);
    if (!accountStep) return false;

    const manager = new TCWSessionManager();
    const sessionKeyId = manager.createSessionKey('findable-probe');
    const jwkText = manager.jwk(sessionKeyId);
    if (!jwkText) return false;
    const issuedAt = new Date();
    const prepared = prepareSession({
      address: input.address,
      chainId: input.chainId,
      domain: BOOTSTRAP_DOMAIN,
      issuedAt: issuedAt.toISOString(),
      expirationTime: new Date(issuedAt.getTime() + HOSTING_PROBE_TTL_MS).toISOString(),
      spaceId: accountStep.spaceId,
      jwk: JSON.parse(jwkText) as Record<string, unknown>,
      abilities: HOSTING_PROBE_ABILITIES,
    });
    // The session the owner signs has exactly one entry: `tinycloud.kv/list` on the account space's root. A positive
    // check on the message itself, so nothing else (a space action, a second entry, another action) is ever signed.
    const signed = parseTinyCloudSiwe(prepared.siwe);
    const only = signed?.entries.length === 1 ? signed.entries[0]! : null;
    if (
      !only || only.service !== 'kv' || only.space !== accountStep.spaceId || only.path !== ''
      || only.actions.length !== 1 || only.actions[0] !== KV.LIST
    ) {
      return false;
    }

    const signature = await input.signMessage(prepared.siwe);
    const session: BootstrapSession = {
      space: ACCOUNT_REGISTRY_SPACE,
      spaceId: accountStep.spaceId,
      session: completeSessionSetup({ ...prepared, signature }),
    };
    const activation = await nodeActivateSession(input.tinycloudHost, session.session.delegationHeader);
    // An unreadable answer (`skipped` absent) is unconfirmed, not hosted.
    if (!activation.success || activation.skipped === undefined || activation.skipped.includes(session.spaceId)) return false;

    const response = await invokeResponse(input.tinycloudHost, session, 'kv', '', KV.LIST, undefined, { 'x-tinycloud-limit': '1' });
    await response.body?.cancel().catch(() => undefined);
    return response.status >= 200 && response.status < 300;
  } catch {
    return false;
  }
}

async function runTinyCloudBootstrap(input: TinyCloudBootstrapRunInput): Promise<void> {
  const skipHostSpaces = new Set<string>(input.skipHostSpaces ?? []);
  const steps = bootstrapSteps(input.address, input.chainId);
  // Requests inside each Promise.all fire in array order — put the spaces
  // apps check first (applications, account) at the front so they are the
  // most likely to be hosted before the /sign sync budget expires.
  const sessionSteps = steps.filter(isSessionStep).sort(bySpacePriority);
  const hostSteps = steps
    .filter((step): step is BootstrapSpaceStep => step.kind === 'host' && !skipHostSpaces.has(step.space))
    .sort(bySpacePriority);

  const [sessions, hostDelegations] = await Promise.all([
    Promise.all(sessionSteps.map((step) => createBootstrapSession(input, step))),
    Promise.all(hostSteps.map((step) => createHostDelegation(input, step))),
  ]);

  await Promise.all(hostDelegations.map((headers) => submitRequiredHostDelegation(input.tinycloudHost, headers)));
  await Promise.all(sessions.map((session) => activateRequiredSession(input.tinycloudHost, session)));

  const sessionBySpace = new Map(sessions.map((session) => [session.space, session]));
  const accountSession = requiredSession(sessionBySpace, ACCOUNT_REGISTRY_SPACE);
  const secretsSession = requiredSession(sessionBySpace, SECRETS_SPACE);

  // Schema first: seedBootstrapSpaces now writes account-index rows and
  // needs the spaces table to exist.
  await runAccountSchema(input.tinycloudHost, accountSession, steps);
  await Promise.all([
    seedBootstrapSpaces(input.tinycloudHost, accountSession, steps, input.address, input.chainId),
    seedBootstrapApplications(input.tinycloudHost, accountSession, steps),
  ]);

  await Promise.all([
    ensureEncryptionNetwork(input.tinycloudHost, accountSession, input.address, input.chainId),
    runSecretRecordsSchema(input.tinycloudHost, secretsSession, steps),
  ]);
}

/**
 * Host every space the client asked for, before anything else in the run: peer id, the host SIWE
 * signed by the managed key (the same createHostDelegation the full run uses), then submit it.
 * The node confirms by listing the space under `activated` in its response to that host
 * delegation. (Re-sending the client's session delegation would not confirm anything: a
 * delegation the node already holds is answered with an empty `skipped`.) No other signature and
 * no other ability is involved. Reports once after every requested space is confirmed.
 */
async function hostRequestedSpacesFirst(
  input: TinyCloudBootstrapRunInput,
  requested: TinyCloudBootstrapRequestedSpaces,
): Promise<void> {
  try {
    const steps = bootstrapSteps(input.address, input.chainId);
    for (const space of new Set(requested.spaces)) {
      const step = steps.find((candidate): candidate is BootstrapSpaceStep => candidate.kind === 'host' && candidate.space === space);
      if (!step) {
        throw new Error(`TinyCloud bootstrap host policy for ${space} is missing`);
      }
      const activated = await submitRequiredHostDelegation(input.tinycloudHost, await createHostDelegation(input, step));
      if (!activated?.includes(step.spaceId)) {
        throw new TinyCloudBootstrapError(
          `TinyCloud node accepted the host delegation for ${space} but did not report the space as hosted.`,
          'tinycloud_bootstrap_space_not_hosted',
        );
      }
    }
  } catch (error) {
    requested.report({
      status: 'failed',
      errorCode: bootstrapFailureCode(error),
      errorMessage: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
  requested.report({ status: 'hosted' });
}

function bootstrapFailureCode(error: unknown): string {
  if (error instanceof TinyCloudBootstrapError) return error.code;
  // A node call aborted by its AbortSignal.timeout while its body was still being read.
  return error instanceof Error && error.name === 'TimeoutError'
    ? 'tinycloud_bootstrap_node_timeout'
    : 'tinycloud_bootstrap_failed';
}

function isSessionStep(step: BootstrapStep): step is BootstrapSpaceStep {
  return step.kind === 'session';
}

const BOOTSTRAP_SPACE_PRIORITY: Record<string, number> = {
  applications: 0,
  account: 1,
};

function bySpacePriority(a: BootstrapSpaceStep, b: BootstrapSpaceStep): number {
  return (BOOTSTRAP_SPACE_PRIORITY[a.space] ?? 9) - (BOOTSTRAP_SPACE_PRIORITY[b.space] ?? 9);
}

async function createBootstrapSession(
  input: { address: string; chainId: number; privateKey: string },
  step: BootstrapSpaceStep,
): Promise<BootstrapSession> {
  const manager = new TCWSessionManager();
  const keyId = manager.createSessionKey(`bootstrap:${step.space}`);
  const jwkText = manager.jwk(keyId);
  if (!jwkText) {
    throw new Error(`Failed to create bootstrap session key for ${step.space}`);
  }
  const jwk = JSON.parse(jwkText) as Record<string, unknown>;
  const issuedAt = new Date();
  const expirationTime = new Date(issuedAt.getTime() + 60 * 60 * 1000);
  const prepared = prepareSession({
    address: input.address,
    chainId: input.chainId,
    domain: BOOTSTRAP_DOMAIN,
    issuedAt: issuedAt.toISOString(),
    expirationTime: expirationTime.toISOString(),
    spaceId: step.spaceId,
    jwk,
    abilities: abilitiesFromRequest(step.request),
    ...(step.rawAbilities ? { rawAbilities: step.rawAbilities } : {}),
  });
  const signature = await signEthereumMessage(input.privateKey, prepared.siwe);
  const session = completeSessionSetup({ ...prepared, signature });
  return { space: step.space, spaceId: step.spaceId, session };
}

async function createHostDelegation(
  input: { address: string; chainId: number; privateKey: string; tinycloudHost: string },
  step: BootstrapSpaceStep,
): Promise<Record<string, string>> {
  const peerId = await nodeFetchPeerId(input.tinycloudHost, step.spaceId);
  const siwe = generateHostSIWEMessage({
    address: input.address,
    chainId: input.chainId,
    domain: BOOTSTRAP_DOMAIN,
    issuedAt: new Date().toISOString(),
    spaceId: step.spaceId,
    peerId,
  });
  const signature = await signEthereumMessage(input.privateKey, siwe);
  return siweToDelegationHeaders({ siwe, signature }) as Record<string, string>;
}

async function signEthereumMessage(privateKey: string, message: string): Promise<string> {
  const teePackage = '@openkey/tee';
  const { createWalletFromPrivateKey } = await import(teePackage);
  const account = createWalletFromPrivateKey(privateKey);
  return account.signMessage({ message });
}

function abilitiesFromRequest(request?: ComposedManifestRequest): Record<string, Record<string, string[]>> {
  const abilities: Record<string, Record<string, string[]>> = {};
  for (const resource of request?.resources ?? []) {
    const service = shortService(resource.service);
    abilities[service] ??= {};
    abilities[service]![resource.path] = [...resource.actions];
  }
  return abilities;
}

function shortService(service: string): string {
  return service.startsWith('tinycloud.') ? service.slice('tinycloud.'.length) : service;
}

/**
 * POST a host delegation. Returns the spaces the node lists as `activated`, or undefined when a
 * 2xx response carries no readable list. A fresh host SIWE is a new delegation, so a node that
 * hosted its space lists that space as activated.
 */
async function submitRequiredHostDelegation(host: string, headers: Record<string, string>): Promise<string[] | undefined> {
  const response = await nodeFetch(`${host}/delegate`, { method: 'POST', headers }, tinyCloudBootstrapNodeCallTimeoutMs());
  if (!response.ok) {
    await discardNodeBody(response);
    throw new Error(`Failed to submit host delegation: HTTP ${response.status}`);
  }
  // Read the body outside the parse guard: a timeout while reading must fail the call, not look like "nothing activated".
  const text = await readNodeText(response);
  try {
    const body = JSON.parse(text) as { activated?: unknown };
    return Array.isArray(body.activated) ? body.activated.map(String) : undefined;
  } catch {
    return undefined;
  }
}

async function activateRequiredSession(host: string, session: BootstrapSession): Promise<void> {
  const result = await nodeActivateSession(host, session.session.delegationHeader);
  if (!result.success || result.skipped?.includes(session.spaceId)) {
    throw new Error(
      `Failed to activate bootstrap session for ${session.space}: ${result.error ?? 'space was skipped'}`,
    );
  }
}

async function nodeFetchPeerId(host: string, spaceId: string): Promise<string> {
  const response = await nodeFetch(
    `${host}/peer/generate/${encodeURIComponent(spaceId)}`,
    {},
    tinyCloudBootstrapNodeCallTimeoutMs(),
  );
  if (!response.ok) {
    await discardNodeBody(response);
    throw new Error(`Failed to get peer ID: HTTP ${response.status}`);
  }
  const peerId = await readNodeText(response);
  // The owner's own node: the peer id goes into a host delegation the managed key signs, so it must be a key DID.
  if (bootstrapOwnNode.getStore() && !ED25519_DID_KEY.test(peerId)) {
    throw new TinyCloudBootstrapError("The node's peer id isn't a key DID.", 'tinycloud_bootstrap_failed');
  }
  return peerId;
}

interface NodeActivation {
  success: boolean;
  /** Absent when a successful response carried no readable `skipped` list: the outcome is unconfirmed. */
  skipped?: string[];
  error?: string;
}

/** POST /delegate with a session delegation. The node lists spaces it does not host under `skipped`. */
async function nodeActivateSession(host: string, delegationHeader: Record<string, string>): Promise<NodeActivation> {
  const response = await nodeFetch(
    `${host}/delegate`,
    { method: 'POST', headers: delegationHeader },
    tinyCloudBootstrapNodeCallTimeoutMs(),
  );
  if (!response.ok) {
    await discardNodeBody(response);
    return { success: false, error: `HTTP ${response.status}` };
  }
  // Read the body outside the parse guard: a timeout while reading must fail the call, not look like "nothing skipped".
  const text = await readNodeText(response);
  try {
    const body = JSON.parse(text) as { skipped?: unknown };
    return { success: true, skipped: Array.isArray(body.skipped) ? body.skipped.map(String) : [] };
  } catch {
    return { success: true };
  }
}

/** The most a node may send as one response body. */
const NODE_RESPONSE_MAX_BYTES = 64 * 1024;
/** The most a node may send as response headers (every name and value together). */
const NODE_RESPONSE_HEADERS_MAX_BYTES = 16 * 1024;

function nodeResponseTooLarge(): TinyCloudBootstrapError {
  return new TinyCloudBootstrapError(
    'TinyCloud node response was larger than allowed.',
    'tinycloud_bootstrap_node_response_too_large',
    false,
  );
}

function nodeRedirected(): TinyCloudBootstrapError {
  return new TinyCloudBootstrapError(
    'TinyCloud node answered with a redirect.',
    'tinycloud_bootstrap_node_redirect',
    false,
  );
}

/** What a fetch with `redirect: 'error'` throws when the node answers 3xx (Bun: TypeError with code UnexpectedRedirect). */
function isRedirectRefusal(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false;
  const { code, message } = error as { code?: unknown; message?: unknown };
  return code === 'UnexpectedRedirect' || (typeof message === 'string' && /redirect/i.test(message));
}

/** Drops a response body that is not read, so no node text reaches a message, a stored reason or a log. */
async function discardNodeBody(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => {});
}

/** Reads a node response body as text, up to NODE_RESPONSE_MAX_BYTES; a larger body fails the call. */
async function readNodeText(response: Response): Promise<string> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > NODE_RESPONSE_MAX_BYTES) {
    await discardNodeBody(response);
    throw nodeResponseTooLarge();
  }
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > NODE_RESPONSE_MAX_BYTES) {
      await reader.cancel().catch(() => {});
      throw nodeResponseTooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Reads a node response body as JSON under the same cap. A body that is not JSON fails with fixed text. */
async function readNodeJson(response: Response): Promise<unknown> {
  const text = await readNodeText(response);
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('TinyCloud node response was not JSON.');
  }
}

/** A host the bootstrap may reach with the global fetch: TinyCloud's own nodes, or the configured bootstrap host. */
function reachableWithoutPin(url: string): boolean {
  let origin: string;
  try {
    origin = new URL(url).origin;
  } catch {
    return false;
  }
  if (TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS.has(origin)) return true;
  try {
    return origin === trustedTinyCloudBootstrapHost();
  } catch {
    return false;
  }
}

async function nodeFetch(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  // The run's signal is ambient (see runUnderSignal), so no call can forget to pass it on.
  const runSignal = bootstrapRunSignal.getStore();
  const callSignal = AbortSignal.timeout(timeoutMs);
  const signal = runSignal ? AbortSignal.any([callSignal, runSignal]) : callSignal;
  const ownNode = bootstrapOwnNode.getStore();
  // Fail closed: with no pinned connection in scope, only TinyCloud's own hosts are reached. The owner's node through
  // the global fetch would resolve its name again, unchecked, and take its peer id and DID unvetted.
  if (!ownNode && !reachableWithoutPin(url)) {
    throw new TinyCloudBootstrapError('TinyCloud bootstrap host is not trusted.', 'tinycloud_bootstrap_untrusted_host', false);
  }
  let response: Response;
  try {
    // A node never sends a request on to another address: a redirect fails the call and no body is resent. The
    // owner's own node is reached only through the egress guard's pinned fetch.
    response = await (ownNode?.fetch ?? fetch)(url, { ...init, redirect: 'error', signal });
  } catch (error) {
    if (runSignal?.aborted) throw runSignal.reason;
    if (callSignal.aborted || (error instanceof OwnNodeError && error.code === 'own_node_timeout')) {
      throw new TinyCloudBootstrapError(
        `TinyCloud node request timed out after ${timeoutMs} ms.`,
        'tinycloud_bootstrap_node_timeout',
      );
    }
    if (error instanceof OwnNodeError) {
      if (error.code === 'own_node_redirect') throw nodeRedirected();
      if (error.code === 'own_node_response_too_large') throw nodeResponseTooLarge();
      throw new TinyCloudBootstrapError("TinyCloud node couldn't be reached.", 'tinycloud_bootstrap_failed');
    }
    if (isRedirectRefusal(error)) throw nodeRedirected();
    throw error;
  }
  if (response.redirected) {
    await discardNodeBody(response);
    throw nodeRedirected();
  }
  let headerBytes = 0;
  for (const [name, value] of response.headers) headerBytes += name.length + value.length + 4;
  if (headerBytes > NODE_RESPONSE_HEADERS_MAX_BYTES) {
    await discardNodeBody(response);
    throw nodeResponseTooLarge();
  }
  return response;
}

async function runAccountSchema(
  host: string,
  session: BootstrapSession,
  steps: BootstrapStep[],
): Promise<void> {
  const schemaStep = steps.find((step) => step.kind === 'account-index-schema');
  if (!schemaStep || !('schema' in schemaStep)) return;
  await executeSqlSchema(host, session, schemaStep.database, schemaStep.schema);
}

async function runSecretRecordsSchema(
  host: string,
  session: BootstrapSession,
  steps: BootstrapStep[],
): Promise<void> {
  const schemaStep = steps.find((step) => step.kind === 'secret-records-schema');
  if (!schemaStep || !('schema' in schemaStep)) return;
  await executeSqlSchema(host, session, schemaStep.database, schemaStep.schema);
}

async function executeSqlSchema(
  host: string,
  session: BootstrapSession,
  database: string,
  schema: readonly string[],
): Promise<void> {
  await invokeJsonWithActions(host, session, [
    {
      spaceId: session.spaceId,
      service: 'sql',
      path: database,
      action: SQL.SCHEMA,
    },
    {
      spaceId: session.spaceId,
      service: 'sql',
      path: database,
      action: SQL.WRITE,
    },
  ], {
    action: 'execute',
    // The carrier statement runs under `execute`, which rejects statements
    // that return rows ("Execute returned results - did you mean to call
    // query?"). Re-run the last schema statement: idempotent, row-free, and
    // authorized by the same tinycloud.sql/schema ability.
    sql: schema[schema.length - 1] ?? 'CREATE TABLE IF NOT EXISTS _bootstrap_noop (id INTEGER PRIMARY KEY)',
    params: [],
    schema: [...schema],
  });
}

async function seedBootstrapSpaces(
  host: string,
  session: BootstrapSession,
  steps: BootstrapStep[],
  address: string,
  chainId: number,
): Promise<void> {
  const ownerDid = `did:pkh:eip155:${chainId}:${address}`;
  const now = new Date().toISOString();
  const seedStep = steps.find((step) => step.kind === 'seed-spaces');
  if (!seedStep) throw new Error('TinyCloud bootstrap seed-spaces step is missing');

  const store = kvSpaceRegistryStore(
    ({ path, action, body, headers }) => invokeResponse(host, session, 'kv', path, action, body, headers),
    async (rows) => {
      if (rows.length === 0) return;
      const columns = '(space_id, name, owner_did, type, permissions_json, status, registered_at, updated_at, expires_at)';
      const values = rows.map(() => '(?, ?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
      await invokeJsonWithActions(host, session, [{
        spaceId: session.spaceId,
        service: 'sql',
        path: 'account',
        action: SQL.WRITE,
      }], {
        action: 'batch',
        statements: [{
          sql: `INSERT OR REPLACE INTO spaces ${columns} VALUES ${values}`,
          params: rows.flatMap((row) => [
            row.spaceId,
            row.name,
            row.ownerDid,
            row.type,
            row.permissionsJson,
            row.status,
            row.registeredAt,
            row.updatedAt,
            row.expiresAt,
          ]),
        }],
      });
    },
  );
  await registerMissingBootstrapSpaces(store, seedStep.spaces, ownerDid, now);
  log('info', 'tinycloud_bootstrap_space_registry_completed');
}

async function seedBootstrapApplications(
  host: string,
  session: BootstrapSession,
  steps: BootstrapStep[],
): Promise<void> {
  const seedStep = steps.find((step) => step.kind === 'seed-applications');
  if (!seedStep || !('manifests' in seedStep)) return;
  await Promise.all(seedStep.manifests.map((manifest) => putApplicationManifest(host, session, manifest)));
}

async function putApplicationManifest(host: string, session: BootstrapSession, manifest: Manifest): Promise<void> {
  await invokeRaw(
    host,
    session,
    'kv',
    `applications/${manifest.app_id}`,
    KV.PUT,
    JSON.stringify({
      app_id: manifest.app_id,
      name: manifest.name,
      description: manifest.description,
      manifest,
      updated_at: new Date().toISOString(),
    }),
  );
}

async function ensureEncryptionNetwork(
  host: string,
  session: BootstrapSession,
  address: string,
  chainId: number,
): Promise<void> {
  const ownerDid = `did:pkh:eip155:${chainId}:${address}`;
  const networkId = `urn:tinycloud:encryption:${ownerDid}:${BOOTSTRAP_ENCRYPTION_NETWORK_NAME}`;
  const existing = await nodeFetch(
    `${host}/encryption/networks/${encodeURIComponent(networkId)}`,
    {},
    tinyCloudBootstrapNodeInvokeTimeoutMs(),
  );
  if (existing.ok) {
    return;
  }
  if (existing.status !== 404) {
    throw new Error(`Failed to check encryption network ${networkId}: HTTP ${existing.status}`);
  }

  // On the owner's own node the audience is the DID the owner approved, never a live /info answer (TC-4436).
  let nodeId = bootstrapOwnNode.getStore()?.nodeDid;
  if (nodeId === undefined) {
    const info = await nodeFetch(`${host}/info`, {}, tinyCloudBootstrapNodeInvokeTimeoutMs());
    if (!info.ok) {
      throw new Error(`Failed to fetch TinyCloud node info: HTTP ${info.status}`);
    }
    const { nodeId: liveNodeId } = await readNodeJson(info) as { nodeId?: unknown };
    if (typeof liveNodeId !== 'string' || liveNodeId.length === 0) {
      throw new Error('TinyCloud node /info response did not include nodeId');
    }
    nodeId = liveNodeId;
  }

  const body = {
    name: BOOTSTRAP_ENCRYPTION_NETWORK_NAME,
    ownerDid,
    threshold: { n: 1, t: 1 },
  };
  const facts = {
    type: NETWORK_ADMIN_TYPE,
    targetNode: nodeId,
    networkId,
    bodyHash: canonicalHashHex(body),
    action: NETWORK_CREATE_ACTION,
  };
  const headers = invokeAny(
    session.session,
    [{
      resource: networkId,
      service: 'encryption',
      path: networkId,
      action: NETWORK_CREATE_ACTION,
    }],
    [facts],
  ) as Record<string, string>;
  const authorization = await rewriteInvocationAudience(authorizationHeader(headers), nodeId, session.session.jwk);
  const created = await nodeFetch(`${host}/encryption/networks`, {
    method: 'POST',
    headers: {
      Authorization: authorization,
      'Content-Type': 'application/json',
    },
    body: canonicalizeJson(body),
  }, tinyCloudBootstrapNodeInvokeTimeoutMs());
  if (!created.ok && created.status !== 409) {
    await discardNodeBody(created);
    throw new Error(`Failed to create encryption network ${networkId}: HTTP ${created.status}`);
  }
}

async function invokeJson(
  host: string,
  session: BootstrapSession,
  service: string,
  path: string,
  action: string,
  body: Record<string, unknown>,
): Promise<void> {
  await invokeRaw(host, session, service, path, action, JSON.stringify(body), {
    'Content-Type': 'application/json',
  });
}

async function invokeJsonWithActions(
  host: string,
  session: BootstrapSession,
  entries: Array<{
    spaceId: string;
    service: string;
    path: string;
    action: string;
  }>,
  body: Record<string, unknown>,
): Promise<void> {
  const headers = invokeAny(session.session, entries, undefined) as Record<string, string>;
  const response = await nodeFetch(`${host}/invoke`, {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }, tinyCloudBootstrapNodeInvokeTimeoutMs());
  if (!response.ok) {
    await discardNodeBody(response);
    throw new Error(`TinyCloud multi-action invocation failed: HTTP ${response.status}`);
  }
}

async function invokeRaw(
  host: string,
  session: BootstrapSession,
  service: string,
  path: string,
  action: string,
  body?: BodyInit,
  extraHeaders: Record<string, string> = {},
): Promise<void> {
  const response = await invokeResponse(host, session, service, path, action, body, extraHeaders);
  if (!response.ok) {
    await discardNodeBody(response);
    throw new Error(`TinyCloud ${service}/${path} ${action} failed: HTTP ${response.status}`);
  }
}

async function invokeResponse(
  host: string,
  session: BootstrapSession,
  service: string,
  path: string,
  action: string,
  body?: BodyInit,
  extraHeaders: Record<string, string> = {},
): Promise<Response> {
  const headers = invoke(session.session, service, path, action, undefined) as Record<string, string>;
  return nodeFetch(`${host}/invoke`, {
    method: 'POST',
    headers: { ...headers, ...extraHeaders },
    body,
  }, tinyCloudBootstrapNodeInvokeTimeoutMs());
}

function requiredSession(
  sessions: Map<BootstrapSpaceName, BootstrapSession>,
  space: BootstrapSpaceName,
): BootstrapSession {
  const session = sessions.get(space);
  if (!session) {
    throw new Error(`Missing bootstrap session for ${space}`);
  }
  return session;
}

function authorizationHeader(headers: Record<string, string>): string {
  const value = headers.Authorization ?? headers.authorization;
  if (!value) {
    throw new Error('Invocation headers did not include Authorization');
  }
  return value;
}

async function rewriteInvocationAudience(
  authorization: string,
  audience: string,
  jwk: Record<string, unknown> | Map<string, unknown>,
): Promise<string> {
  const [headerPart, payloadPart] = authorization.split('.');
  if (!headerPart || !payloadPart) {
    throw new Error('Invalid invocation authorization');
  }
  const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(headerPart)));
  const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(payloadPart)));
  payload.aud = audience;
  const signingInput = `${base64UrlEncode(new TextEncoder().encode(JSON.stringify(header)))}.${base64UrlEncode(
    new TextEncoder().encode(JSON.stringify(payload)),
  )}`;
  const signature = await signWithJwk(signingInput, jwk);
  return `${signingInput}.${base64UrlEncode(signature)}`;
}

export function sessionJwkForSigning(
  jwk: Record<string, unknown> | Map<string, unknown>,
): Record<string, unknown> {
  return jwk instanceof Map ? Object.fromEntries(jwk) : jwk;
}

async function signWithJwk(
  signingInput: string,
  sessionJwk: Record<string, unknown> | Map<string, unknown>,
): Promise<Uint8Array> {
  const bytes = new TextEncoder().encode(signingInput);
  const jwk = sessionJwkForSigning(sessionJwk);
  try {
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, bytes));
  } catch {
    const nodeCrypto = await import('node:crypto');
    const key = nodeCrypto.createPrivateKey({ key: jwk as any, format: 'jwk' });
    return new Uint8Array(nodeCrypto.sign(null, Buffer.from(bytes), key));
  }
}

function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

function canonicalHashHex(value: unknown): string {
  return Buffer.from(vault_sha256(new TextEncoder().encode(canonicalizeJson(value)))).toString('hex');
}

function canonicalizeJson(value: unknown): string {
  return JSON.stringify(sortJsonValue(value));
}

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonValue);
  }
  if (!value || typeof value !== 'object') {
    return value;
  }

  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value).sort()) {
    sorted[key] = sortJsonValue((value as Record<string, unknown>)[key]);
  }
  return sorted;
}

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
