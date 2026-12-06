// "Make your TinyCloud findable": one optional, owner-ticked row on the sign approval screen (/widget/sign).
//
// When the owner leaves it ticked and approves, the API publishes the account's public v1 location record on the
// TinyCloud registry: sequence 0, naming exactly `https://node.tinycloud.xyz`, signed by the owner's managed key. The
// browser and the app never supply the node, the record or the signature; they only say yes or no. Nothing is published
// unless all of these hold when the owner approves:
// - the key is OpenKey-managed, and this approval carries a passkey assertion made for this very request WITH the
//   choice bound into it (`findablePasskeyBinding`), so the same passkey tap confirms the key, the exact sign request
//   and the publish. An approval that is covered some other way (no passkey asked, a sign-in cover, an unsupported
//   runtime) publishes nothing;
// - the account is hosted on the default node: a `complete` bootstrap row, then a fresh answer from the node itself;
// - the registry, read just before the record is signed, answers a canonical 404 for BOTH the v2 owner key and the v1
//   subject. Any other answer (a record, an error, a redirect, an odd body) publishes nothing.
//
// Create-only. The v1 and v2 tables of the registry are independent, so there is no atomic check across the two: a
// record another party writes between our read and our PUT can land first. A v1 record then still stores (this PUT is
// the sequence-0 create of the v1 table), and the registry's read order prefers v2 over v1. Within the v1 table a
// racing record is rejected by the registry's own sequence rule, and this module never retries or overwrites.
//
// The publish never changes the sign: every refusal or failure only means no record, and is logged as a bare outcome code.
import {
  DEFAULT_REGISTRY_OWNER_CHAIN_ID,
  DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL,
  REGISTRY_LOOKUP_MAX_BODY_BYTES,
  REGISTRY_NOT_FOUND_BODY,
  httpUrlToMultiaddr,
  registryOwnerKeyV2,
  registryOwnerSubjectV1,
  signLocationRecord,
  verifyLocationRecord,
} from '@tinycloud/sdk-core';
import type { PrismaClient } from '@openkey/db';
import {
  approvalRequestDigest,
  createApprovalPasskeyChallenge,
  type ApprovalBinding,
  type ApprovalPasskeyOffer,
  type ApprovalSubject,
} from './approval-passkey';
import { TINYCLOUD_BOOTSTRAP_VERSION, probeAccountSpaceHosted } from './tinycloud-bootstrap';
import { logFindableSignIn } from '../log';

/** The one host a published record names. Chosen here, never read from a request, a bootstrap row or the environment. */
export const FINDABLE_NODE_HOST = 'https://node.tinycloud.xyz';

const REGISTRY_CALL_TIMEOUT_MS = 5_000;

/**
 * What a passkey assertion confirms when the owner ticked the row: everything the plain sign binding confirms (this
 * key, the exact bytes, the requesting site, the authorization context), plus the v1 subject, the default node and the
 * record's version and sequence. An assertion issued for the plain request does not verify here, and the other way round.
 */
export function findablePasskeyBinding(base: ApprovalBinding, address: string): ApprovalBinding {
  return {
    purpose: base.purpose,
    requestDigest: approvalRequestDigest(
      base.requestDigest, 'findable_sign_in', registryOwnerSubjectV1(address, DEFAULT_REGISTRY_OWNER_CHAIN_ID),
      FINDABLE_NODE_HOST, 'v1', '0',
    ),
  };
}

type RegistryRead = 'absent' | 'exists' | 'unauthorized' | 'unexpected' | 'unreachable';
type FetchLike = typeof fetch;

async function readRegistry(fetchImpl: FetchLike, url: string): Promise<RegistryRead> {
  let response: Response;
  try {
    response = await fetchImpl(url, {
      redirect: 'error',
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(REGISTRY_CALL_TIMEOUT_MS),
    });
  } catch {
    return 'unreachable';
  }
  try {
    if (response.status === 404) {
      const body = await boundedText(response, REGISTRY_LOOKUP_MAX_BODY_BYTES);
      return body !== null && body.trim() === REGISTRY_NOT_FOUND_BODY ? 'absent' : 'unexpected';
    }
    await response.body?.cancel().catch(() => undefined);
    if (response.status === 200) return 'exists';
    if (response.status === 401 || response.status === 403) return 'unauthorized';
    return 'unexpected';
  } catch {
    return 'unreachable';
  }
}

/** The body as text, or null once it passes `maxBytes`. */
async function boundedText(response: Response, maxBytes: number): Promise<string | null> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/**
 * Is the owner without any location record, v2 or v1? Only a canonical 404 on both counts as absent. Resolves with the
 * first non-absent answer's code, so a caller can log why.
 */
export async function readRegistryAbsence(
  address: string, fetchImpl: FetchLike = globalThis.fetch,
): Promise<'absent' | `skipped_registry_${Exclude<RegistryRead, 'absent'>}`> {
  const subject = registryOwnerSubjectV1(address, DEFAULT_REGISTRY_OWNER_CHAIN_ID);
  const base = DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL.replace(/\/+$/, '');
  const [v2, v1] = await Promise.all([
    readRegistry(fetchImpl, `${base}/v2/locations/${encodeURIComponent(registryOwnerKeyV2(subject))}`),
    readRegistry(fetchImpl, `${base}/v1/locations/${encodeURIComponent(subject)}`),
  ]);
  if (v2 !== 'absent') return `skipped_registry_${v2}`;
  if (v1 !== 'absent') return `skipped_registry_${v1}`;
  return 'absent';
}

type BootstrapRowDb = Pick<PrismaClient, 'tinyCloudBootstrapState'>;

/** The chain of the key's `complete` setup row on the default node, or null. A row is only a hint; the node is asked before a publish. */
async function completeDefaultHostChain(db: BootstrapRowDb, keyId: string): Promise<number | null> {
  const row = await db.tinyCloudBootstrapState.findFirst({
    where: { keyId, tinycloudHost: FINDABLE_NODE_HOST, bootstrapVersion: TINYCLOUD_BOOTSTRAP_VERSION, status: 'complete' },
    select: { chainId: true },
  });
  return row ? row.chainId : null;
}

export interface FindableKey {
  id: string;
  address: string;
  keyType: string;
}

/**
 * The challenge for the ticked row, or null (no row on the screen). Offered only for a managed key whose account is on
 * the default node and has no record in either registry table, and only once the plain approval already needs the
 * passkey: the caller passes the base binding only then. The checks are cheap first (row), the registry last.
 */
export async function findablePasskeyOffer(input: {
  db: Pick<PrismaClient, 'passkey' | 'verification' | 'tinyCloudBootstrapState' | '$transaction' | 'user'>;
  subject: ApprovalSubject;
  key: FindableKey;
  base: ApprovalBinding;
  fetchImpl?: FetchLike;
}): Promise<ApprovalPasskeyOffer | null> {
  try {
    if (input.key.keyType !== 'MANAGED') return null;
    if (await completeDefaultHostChain(input.db, input.key.id) === null) return null;
    if (await readRegistryAbsence(input.key.address, input.fetchImpl) !== 'absent') return null;
    return await createApprovalPasskeyChallenge(input.db, input.subject, findablePasskeyBinding(input.base, input.key.address));
  } catch {
    return null;
  }
}

/** `published`, `skipped_<reason>` or `failed_<status>`. Nothing else is logged. */
export type FindableOutcome = string;

export interface PublishFindableInput {
  /** The owner's address, any case. */
  address: string;
  db: BootstrapRowDb;
  keyId: string;
  /** Signs EIP-191 text: the hosting probe's session and the canonical record. The key itself never reaches this module. */
  signMessage: (message: string) => Promise<string>;
  fetchImpl?: FetchLike;
  now?: () => Date;
  /** Test seam for the node question; production asks the node itself. */
  probe?: typeof probeAccountSpaceHosted;
}

/**
 * Publishes the owner's v1 location record (sequence 0, naming exactly the default node), create-only. Call it only for
 * an approval whose passkey assertion verified against `findablePasskeyBinding`. Resolves with an outcome code and never
 * throws; every non-affirmative or unclear answer skips, and a failed PUT is final (no retry, no append).
 */
export async function publishFindableRecord(input: PublishFindableInput): Promise<FindableOutcome> {
  try {
    const fetchImpl = input.fetchImpl ?? globalThis.fetch;
    const subject = registryOwnerSubjectV1(input.address, DEFAULT_REGISTRY_OWNER_CHAIN_ID);
    const base = DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL.replace(/\/+$/, '');

    const chainId = await completeDefaultHostChain(input.db, input.keyId);
    if (chainId === null) return 'skipped_not_hosted';
    // A stale `complete` row proves nothing: only a fresh affirmative answer from the node does.
    const probe = input.probe ?? probeAccountSpaceHosted;
    const hosted = await probe({
      address: input.address, chainId, tinycloudHost: FINDABLE_NODE_HOST, signMessage: input.signMessage,
    }).catch(() => false);
    if (!hosted) return 'skipped_not_hosted';

    // The authoritative reads come last, right before the record is signed, to leave the least room for a record to
    // appear in between. The v1 and v2 tables are independent, so this is a read of each, not one atomic check.
    const absence = await readRegistryAbsence(input.address, fetchImpl);
    if (absence !== 'absent') return absence;

    const record = await signLocationRecord(
      {
        version: 1,
        subject,
        multiaddrs: [httpUrlToMultiaddr(FINDABLE_NODE_HOST)],
        updated_at: (input.now?.() ?? new Date()).toISOString(),
        sequence: 0,
      },
      { type: 'did:pkh', signMessage: input.signMessage },
    );
    // The record is checked locally, by the SDK's own verifier, before it leaves the process: an invalid one is never sent.
    if (!(await verifyLocationRecord(record).catch(() => false))) return 'skipped_record_invalid';

    const response = await fetchImpl(`${base}/v1/locations/${encodeURIComponent(subject)}`, {
      method: 'PUT',
      redirect: 'error',
      headers: { accept: 'application/json', 'content-type': 'application/json' },
      body: JSON.stringify(record),
      signal: AbortSignal.timeout(REGISTRY_CALL_TIMEOUT_MS),
    });
    await response.body?.cancel().catch(() => undefined);
    return response.status >= 200 && response.status < 300 ? 'published' : `failed_${response.status}`;
  } catch {
    return 'failed_error';
  }
}

/** Fire and forget: runs outside the sign response, logs only the outcome code, never fails the sign. */
export function publishFindableInBackground(input: PublishFindableInput): void {
  void publishFindableRecord(input).then(logFindableSignIn, () => logFindableSignIn('failed_error'));
}
