import { getAddress, isAddress } from 'viem';
import { parseSiweFields } from './siwe-fields.js';
import { decodeHexUtf8 } from './siwe-origin.js';
export type OwnerRevocationRequest = {
  kind: 'owner-revocation';
  ownerDid: string;
  cid: string;
  nonce: string;
  expiresAt: string;
};

const fields = ['kind', 'ownerDid', 'cid', 'nonce', 'expiresAt'];
const didPattern = /^did:pkh:eip155:([1-9][0-9]*):(0x[0-9a-fA-F]{40})$/;
const cidPattern = /^b[a-z2-7]{58,118}$/;
const noncePattern = /^[A-Za-z0-9]{22,}$/;
const datePattern = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)$/;

export function parseOwnerRevocationRequest(value: unknown, now = new Date()): OwnerRevocationRequest {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid owner-revocation request');
  const input = value as Record<string, unknown>;
  if (input.kind !== 'owner-revocation') throw new Error('Invalid owner-revocation kind');
  if (Object.keys(input).some(field => !fields.includes(field)) || Object.keys(input).length !== fields.length) {
    throw new Error('Unknown or missing owner-revocation field');
  }
  if (typeof input.ownerDid !== 'string' || !didPattern.test(input.ownerDid) || !Number.isSafeInteger(Number(didPattern.exec(input.ownerDid)?.[1]))) {
    throw new Error('Invalid ownerDid');
  }
  if (!isAddress(didPattern.exec(input.ownerDid)![2]!, { strict: true })) throw new Error('Invalid ownerDid checksum');
  if (typeof input.cid !== 'string' || !cidPattern.test(input.cid)) throw new Error('Invalid cid');
  if (typeof input.nonce !== 'string' || !noncePattern.test(input.nonce)) throw new Error('Invalid nonce');
  if (typeof input.expiresAt !== 'string' || !datePattern.test(input.expiresAt) || !Number.isFinite(Date.parse(input.expiresAt))) {
    throw new Error('Invalid expiresAt');
  }
  const expiry = Date.parse(input.expiresAt);
  if (expiry <= now.getTime()) throw new Error('Owner-revocation request expired');
  // The handoff caps the requested expiry at claim time plus ten minutes; the review shows this actual cap.
  return { ...input, expiresAt: new Date(Math.min(expiry, now.getTime() + 600_000)).toISOString() } as OwnerRevocationRequest;
}

export function ownerRevocationAddress(request: OwnerRevocationRequest): string {
  return getAddress(didPattern.exec(request.ownerDid)![2]!);
}

export function buildOwnerRevocationSiwe(request: OwnerRevocationRequest, domain: string, issuedAt: Date): string {
  const match = didPattern.exec(request.ownerDid)!;
  return [
    `${domain} wants you to sign in with your Ethereum account:`,
    ownerRevocationAddress(request), '', '',
    `URI: ucan:${request.cid}`,
    'Version: 1',
    `Chain ID: ${match[1]}`,
    `Nonce: ${request.nonce}`,
    `Issued At: ${issuedAt.toISOString()}`,
    // Message construction can happen later than the claim, so never extend its ten-minute lifetime.
    `Expiration Time: ${new Date(Math.min(Date.parse(request.expiresAt), issuedAt.getTime() + 600_000)).toISOString()}`,
  ].join('\n');
}

export function ownerRevocationResult(siwe: string, signature: string) {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new Error('Invalid owner signature');
  return { siwe, signature };
}

/** How long a signed revoke may stay valid, counted from its Issued At: the window the SDK and the Account app use. */
export const OWNER_REVOCATION_WINDOW_MS = 10 * 60_000;

/**
 * The words of a revoke's review (`ownerRevocationSiweCid`): it names the action, not a sign-in, and says which
 * permission by a short form of its CID, with the host the grant was approved for where OpenKey knows it.
 */
export const OWNER_REVOCATION_COPY = {
  headline: 'Remove access',
  hint: "You're signing to stop an app using a permission.",
  permission: 'Permission:',
} as const;

/** Words for the refusal of a revoke that is not a plain, short-lived one, in one place: the popup page, the embed page and the API. */
export const OWNER_REVOCATION_REFUSED = {
  code: 'owner_revocation_window_refused',
  title: "This request can't be signed",
  popupBody:
    "It would remove access, but it isn't a plain request: its end time is missing or more than 10 minutes away, or it asks for other permissions too. Nothing was signed. You can close this window.",
  embedBody:
    "It would remove access, but it isn't a plain request: its end time is missing or more than 10 minutes away, or it asks for other permissions too. Nothing was signed. You can go back to the app.",
  popupButton: 'Close',
  embedButton: 'Back to the app',
  apiMessage:
    'A request to remove access must end within 10 minutes of when it was made and carry no other permissions. This one does not, so it was not signed.',
} as const;

const UCAN_SCHEME = 'ucan:';

/**
 * The delegation CID a sign-in message revokes, as written, or null when the message does not revoke one. The node
 * reads any SIWE whose `URI` is `ucan:<CID>` as the owner's revocation of that delegation, in any CID encoding, and
 * ignores the statement and resources. So the scheme alone decides: every such message gets the revoke face, whatever
 * else it carries. A message that does not parse as SIWE is never one (it is refused before it is signed).
 */
export function ownerRevocationSiweCid(message: string): string | null {
  const parsed = parseSiweFields(message);
  if (!parsed.ok || !parsed.fields.uri.startsWith(UCAN_SCHEME)) return null;
  return parsed.fields.uri.slice(UCAN_SCHEME.length);
}

/** A CID short enough for one line: its first 8 characters (nearly constant) and its last 12, so two grants are told apart. */
export function shortRevokedCid(cid: string): string {
  return cid.length > 20 ? `${cid.slice(0, 8)}…${cid.slice(-12)}` : cid;
}

function windowRefused(text: string): boolean {
  const parsed = parseSiweFields(text);
  if (!parsed.ok || !parsed.fields.uri.startsWith(UCAN_SCHEME)) return false;
  const { expirationTime, issuedAt, resources } = parsed.fields;
  // The node reads the scheme alone as a revoke and ignores resources, so a ReCap or any resource here would be shown
  // as a grant while it revokes; no client builds one.
  if (resources !== undefined) return true;
  if (expirationTime === undefined) return true;
  return Date.parse(expirationTime) - Date.parse(issuedAt) > OWNER_REVOCATION_WINDOW_MS;
}

/**
 * The refusal for a revoke (a SIWE whose `URI` is `ucan:<CID>`, as written or as the UTF-8 text a `0x` hex string
 * covers) that carries resources (a ReCap included), has no `Expiration Time`, or has one more than ten minutes after
 * `Issued At`: the node checks only the expiry and ignores resources, so such a message could be held and sent
 * whenever the requester likes, or be shown as a grant while it revokes. Null for every other message.
 */
export function ownerRevocationWindowRefusal(message: string): { reason: 'owner_revocation_window'; message: string } | null {
  const decoded = decodeHexUtf8(message);
  if (!windowRefused(message) && !(decoded !== null && windowRefused(decoded))) return null;
  return { reason: 'owner_revocation_window', message: OWNER_REVOCATION_REFUSED.apiMessage };
}
