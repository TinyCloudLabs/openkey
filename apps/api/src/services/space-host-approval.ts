// Typed `space-host` approval requests (TC-4651): a command-line tool asks the owner to host one of their spaces on one
// storage server. The request names the space, the server's address and the server's key for that space, and nothing
// else; OpenKey builds the host message from those three values, shows it, and signs exactly that message.

import { isSpaceId } from '@openkey/capability-review';
import { ensureEip55, generateHostSIWEMessage } from '@tinycloud/node-sdk-wasm';
import { ed25519KeyProblem, linkIssuerPublicKey, type OpenKeyApprovalRequestV1 } from '@tinycloud/share-envelope/links';
import { SiweMessage } from 'siwe';
import { SIWE_DOMAIN } from '../routes/delegate-session';
import { approvalRequestDigest } from './approval-passkey';
import { ApprovalResultError } from './approval-results';
import {
  isRegistryPublishApprovalRequest,
  parseApprovalOrRegistryPublishRequest,
  parseTypedApprovalEnvelope,
  type RegistryPublishApprovalRequest,
} from './registry-publish-approval';

export interface SpaceHostApprovalPayload {
  /** Full space id, the owner's address in EIP-55 form. */
  spaceId: string;
  /** The storage server's origin; the same value as the request's `nodeOrigin`. */
  nodeOrigin: string;
  /** The storage server's key for this space (`did:key`). */
  nodeDid: string;
}

export type SpaceHostApprovalRequest = Omit<OpenKeyApprovalRequestV1, 'context'> & {
  context: { kind: 'space-host'; version: 1; payload: SpaceHostApprovalPayload };
};

const SPACE_OWNER = /^tinycloud:pkh:eip155:([1-9][0-9]{0,15}):(0x[a-fA-F0-9]{40}):/;

function invalid(message: string): ApprovalResultError {
  return new ApprovalResultError('invalid_request', message, 400);
}

/** Every request of this kind, whatever its version, so that an unknown version is refused here and nowhere else. */
export function isSpaceHostApprovalRequest(request: unknown): request is SpaceHostApprovalRequest {
  const context = request && typeof request === 'object' ? (request as { context?: unknown }).context : null;
  return !!context && typeof context === 'object' && (context as { kind?: unknown }).kind === 'space-host';
}

/** The request kinds OpenKey reads itself, without the links library. */
export function isTypedApprovalRequest(request: unknown): boolean {
  return isRegistryPublishApprovalRequest(request) || isSpaceHostApprovalRequest(request);
}

export interface SpaceHostTarget {
  payload: SpaceHostApprovalPayload;
  ownerAddress: string;
  ownerDid: string;
  chainId: number;
}

/** Checks a `space-host` payload and reads the owner out of its space id. */
export function inspectSpaceHostPayload(raw: unknown): SpaceHostTarget {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).sort().join(',') !== 'nodeDid,nodeOrigin,spaceId') {
    throw invalid('Invalid space-host payload fields');
  }
  const { spaceId, nodeOrigin, nodeDid } = raw as Record<string, unknown>;
  const owner = typeof spaceId === 'string' && isSpaceId(spaceId) ? SPACE_OWNER.exec(spaceId) : null;
  const chainId = Number(owner?.[1]);
  let address: string;
  try {
    address = owner && Number.isSafeInteger(chainId) ? ensureEip55(owner[2]!) : '';
  } catch {
    address = '';
  }
  if (!owner || owner[2] !== address) throw invalid('Invalid space in space-host approval request');
  const nodeKey = typeof nodeDid === 'string' ? linkIssuerPublicKey(nodeDid) : null;
  if (!nodeKey || ed25519KeyProblem(nodeKey) !== null) throw invalid('Invalid storage server key in space-host approval request');
  if (typeof nodeOrigin !== 'string') throw invalid('Invalid storage server address in space-host approval request');
  return {
    payload: { spaceId: spaceId as string, nodeOrigin, nodeDid: nodeDid as string },
    ownerAddress: address,
    ownerDid: `did:pkh:eip155:${chainId}:${address}`,
    chainId,
  };
}

/** Parses every kind of approval request OpenKey accepts; `space-host` requests are checked here. */
export function parseOpenKeyApprovalRequest(
  value: unknown,
  options: { readonly issuer: string },
): OpenKeyApprovalRequestV1 | RegistryPublishApprovalRequest | SpaceHostApprovalRequest {
  if (!isSpaceHostApprovalRequest(value)) return parseApprovalOrRegistryPublishRequest(value, options);
  const raw = value as unknown as Record<string, unknown>;
  const envelope = parseTypedApprovalEnvelope(raw, options, 'space-host');
  // One temporary key makes the request and collects the answer; the request has no words of its own to show.
  if (raw.requesterDid !== undefined || raw.reason !== undefined || raw.suggestedLifetimeSeconds !== undefined) {
    throw invalid('Invalid space-host approval request fields');
  }
  const context = raw.context as Record<string, unknown>;
  if (Object.keys(context).sort().join(',') !== 'kind,payload,version' || context.version !== 1) {
    throw invalid('Invalid space-host context fields');
  }
  const { payload } = inspectSpaceHostPayload(context.payload);
  if (payload.nodeOrigin !== envelope.nodeOrigin) throw invalid('The storage server address does not match the approval request');
  return { ...envelope, context: { kind: 'space-host', version: 1, payload } };
}

/** One UTC calendar year, clamped to the month's last day: the lifetime the TinyCloud SDK gives a host message (TC-2691). */
function oneYearAfter(date: Date): Date {
  const result = new Date(date);
  result.setUTCFullYear(date.getUTCFullYear() + 1);
  if (result.getUTCMonth() !== date.getUTCMonth()) result.setUTCDate(0);
  return result;
}

/**
 * The host message for a saved request. Every value in it comes from the saved record, so the message the owner reads,
 * the one the passkey confirms and the one that is signed are the same bytes however often it is built.
 */
export function buildSpaceHostMessage(
  record: { id: string; bodyCid: string; createdAt: Date; request: unknown },
): SpaceHostTarget & { message: string } {
  if (!isSpaceHostApprovalRequest(record.request)) throw invalid('Not a space-host approval request');
  const target = inspectSpaceHostPayload(record.request.context.payload);
  const siwe = new SiweMessage(generateHostSIWEMessage({
    address: target.ownerAddress,
    chainId: target.chainId,
    domain: SIWE_DOMAIN,
    issuedAt: record.createdAt.toISOString(),
    spaceId: target.payload.spaceId,
    peerId: target.payload.nodeDid,
  }));
  siwe.nonce = approvalRequestDigest('space_host_nonce', record.id, record.bodyCid).slice(0, 32);
  siwe.expirationTime = oneYearAfter(record.createdAt).toISOString();
  return { ...target, message: siwe.prepareMessage() };
}
