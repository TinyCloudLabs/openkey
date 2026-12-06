import { getTypesForEIP712Domain, hashDomain } from "viem";

// Hardening: registry record signing. A signed location-registry record (v1 or v2) is signed as its canonical JSON,
// text or the 0x hex of its UTF-8 bytes. Such a payload is signed only for the TinyCloud One, Home, Secrets and Share production
// origins below; every other origin, and an unattributed request, is refused before an approval is offered.

/** Origins that may ask for a registry record signature, compared as exact strings. */
export const REGISTRY_RECORD_SIGN_ORIGINS: readonly string[] = [
  "https://home.tinycloud.xyz",
  "https://secrets.tinycloud.xyz",
  "https://share.tinycloud.xyz",
  "https://tinycloud.one",
];

/** Words for the refusal, in one place: the popup page, the embed page and the API error. */
export const REGISTRY_RECORD_SIGN_REFUSED = {
  code: "registry_record_sign_refused",
  title: "This app's request can't be signed",
  popupBody:
    "It would set which TinyCloud node holds your data. Only TinyCloud's own apps can ask for that, so this app can't. Nothing was signed. You can close this window.",
  embedBody:
    "It would set which TinyCloud node holds your data. Only TinyCloud's own apps can ask for that, so this app can't. Nothing was signed. You can go back to the app.",
  popupButton: "Close",
  embedButton: "Back to the app",
  apiMessage:
    "Only TinyCloud's own apps can request a signature that sets the account's node location through OpenKey. Nothing was signed.",
} as const;

const V1_FIELDS = ["version", "subject", "multiaddrs", "updated_at", "sequence"] as const;
const V2_FIELDS = ["version", "subject", "nodes", "spaces", "encryptionNode", "updated_at", "sequence"] as const;

/** Even-length `0x` hex, either case of the digits. */
const HEX_MESSAGE = /^0[xX](?:[0-9a-fA-F]{2})*$/;

function hexToUtf8(message: string): string | null {
  if (!HEX_MESSAGE.test(message)) return null;
  const digits = message.slice(2);
  const bytes = new Uint8Array(digits.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(digits.slice(i * 2, i * 2 + 2), 16);
  return new TextDecoder("utf-8").decode(bytes);
}

function isRecordObject(text: string): boolean {
  if (!text.trimStart().startsWith("{")) return false;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return false;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  const fields = record.version === 1 ? V1_FIELDS : record.version === 2 ? V2_FIELDS : null;
  return fields !== null && fields.every((field) => Object.hasOwn(record, field));
}

/**
 * Is this message a v1 or v2 registry record payload: its text, or the 0x hex of its UTF-8 bytes, parses to an object
 * with the record's version and its full field set? Key order, whitespace and extra fields (such as `signature`) do
 * not matter. Other JSON and other text are not.
 */
export function isRegistryRecordPayload(message: string): boolean {
  if (isRecordObject(message)) return true;
  const decoded = hexToUtf8(message);
  return decoded !== null && isRecordObject(decoded);
}

/** May this origin ask for a registry record signature? Exact match only. */
export function registryRecordSignOriginAllowed(requestOrigin: unknown): boolean {
  return typeof requestOrigin === "string" && REGISTRY_RECORD_SIGN_ORIGINS.includes(requestOrigin);
}

/** The refusal for this message and requesting origin, or null when it may go on to the other checks. */
export function registryRecordSignRefusal(
  message: string,
  requestOrigin: unknown,
): { reason: "registry_record"; message: string } | null {
  if (registryRecordSignOriginAllowed(requestOrigin) || !isRegistryRecordPayload(message)) return null;
  return { reason: "registry_record", message: REGISTRY_RECORD_SIGN_REFUSED.apiMessage };
}

/** The EIP-712 domain name of the registry contract, and its struct, compared without case or surrounding spaces. */
const REGISTRY_TYPED_DOMAIN_NAME = "tinycloudregistry";
const REGISTRY_TYPED_PRIMARY_TYPE = "setnode";

const folded = (value: unknown): string | null => (typeof value === "string" ? value.trim().toLowerCase() : null);

/**
 * Is this EIP-712 request the registry's node-location struct: its primary type, any struct it defines, or its domain
 * name is the registry's? Case and surrounding spaces do not matter.
 */
export function isRegistryTypedData(typedData: unknown): boolean {
  if (typedData === null || typeof typedData !== "object") return false;
  const { domain, types, primaryType } = typedData as { domain?: unknown; types?: unknown; primaryType?: unknown };
  if (folded(primaryType) === REGISTRY_TYPED_PRIMARY_TYPE) return true;
  if (domain !== null && typeof domain === "object" && folded((domain as { name?: unknown }).name) === REGISTRY_TYPED_DOMAIN_NAME) return true;
  if (types !== null && typeof types === "object" && Object.keys(types).some((name) => folded(name) === REGISTRY_TYPED_PRIMARY_TYPE)) return true;
  return registryDomainByAddressOrSeparator(typedData);
}

// The registry contracts are upgradeable proxies, so the domain is also recognised by where it points and by the
// separator it hashes to, whatever the request calls it or however it declares its domain fields.
const REGISTRY_PROXIES = [
  { chainId: 1, address: "0xbA1bf1B4C72d779f3dd21a8f29a70A82fD4dc3B7" },
  { chainId: 11155111, address: "0x89e5DEc611f357b7274B3d74fF3E2e03075ec1F8" },
] as const;

type DomainArg = Parameters<typeof hashDomain>[0];

/** The domain separator as viem computes it for a typed-data request: explicit `EIP712Domain` types win. */
function domainSeparatorOf(domain: DomainArg["domain"], types: object): string {
  return hashDomain({
    domain,
    types: { EIP712Domain: getTypesForEIP712Domain({ domain }), ...types } as DomainArg["types"],
  });
}

const REGISTRY_DOMAIN_SEPARATORS: ReadonlySet<string> = new Set(
  REGISTRY_PROXIES.map(({ chainId, address }) =>
    domainSeparatorOf({ name: "TinyCloudRegistry", version: "1", chainId, verifyingContract: address }, {}),
  ),
);
const REGISTRY_PROXY_ADDRESSES: ReadonlySet<string> = new Set(REGISTRY_PROXIES.map(({ address }) => address.toLowerCase()));

/** True when the request's domain points at a registry proxy or hashes to a registry separator; a domain that cannot be hashed counts. */
function registryDomainByAddressOrSeparator(typedData: object): boolean {
  const { domain, types } = typedData as { domain?: unknown; types?: unknown };
  if (domain !== null && typeof domain === "object") {
    const contract = folded((domain as { verifyingContract?: unknown }).verifyingContract);
    if (contract !== null && REGISTRY_PROXY_ADDRESSES.has(contract)) return true;
  }
  try {
    const explicit = types !== null && typeof types === "object" ? types : {};
    return REGISTRY_DOMAIN_SEPARATORS.has(domainSeparatorOf(domain as DomainArg["domain"], explicit));
  } catch {
    return true;
  }
}

/** The refusal for this typed data and requesting origin, or null when it may go on to the other checks. */
export function registryTypedDataSignRefusal(
  typedData: unknown,
  requestOrigin: unknown,
): { reason: "registry_record"; message: string } | null {
  if (registryRecordSignOriginAllowed(requestOrigin) || !isRegistryTypedData(typedData)) return null;
  return { reason: "registry_record", message: REGISTRY_RECORD_SIGN_REFUSED.apiMessage };
}

// Review of a v2 location record the owner is asked to sign (TC-4593, TC-3625). The approval screen explains the
// record in plain words instead of showing only its bytes. Any field of the wrong type and the parse answers null:
// the screen then falls back to the exact-byte view. The signature itself is unchanged (exact bytes).

/** A storage server named by the record. */
export interface ParsedLocationRecordNode {
  did: string;
  url: string;
  /** The server is reached over plain `http:`. */
  nonHttps: boolean;
}

/** One space the record places. */
export interface ParsedLocationRecordSpace {
  space: string;
  /** The space's name when the id is `tinycloud:pkh:eip155:<chain>:<address>:<name>`; otherwise null. */
  name: string | null;
  /** The owner address in the space id, as written; null when the id has another form. */
  ownerAddress: string | null;
  /** Each server holding the space; `url` is null when the record does not list that server. */
  nodes: { did: string; url: string | null; mode: "read-write" | "read-only" }[];
}

export interface ParsedLocationRecordV2 {
  version: 2;
  subject: string;
  /** The account address of a `did:pkh:eip155:<chain>:<address>` subject; null for any other subject. */
  subjectAddress: string | null;
  nodes: ParsedLocationRecordNode[];
  spaces: ParsedLocationRecordSpace[];
  encryptionNode: string | null;
  /** The URL the record lists for its encryption server, when it lists one. */
  encryptionNodeUrl: string | null;
  /** The encryption server is one of the record's storage servers. True when there is no encryption server. */
  encryptionNodeInNodes: boolean;
  updatedAt: string;
  sequence: number;
  /** No servers, no spaces and no encryption server: the record clears the owner's location. */
  isClearRecord: boolean;
}

const PKH_SUBJECT = /^did:pkh:eip155:\d+:(0x[0-9a-fA-F]{40})$/;
const PKH_SPACE = /^tinycloud:pkh:eip155:\d+:(0x[0-9a-fA-F]{40}):([^:\s]+)$/;

/** Size caps: the hex message (128 KiB of bytes plus `0x`), the JSON text (64 KiB), and the record's lists. */
const MAX_MESSAGE_LENGTH = 131_074;
const MAX_JSON_LENGTH = 65_536;
const MAX_NODES = 32;
const MAX_SPACES = 128;
const MAX_SPACE_NODES = 32;

const CONTROL_CHAR = /[\u0000-\u001f\u007f]/;
const URL_FORBIDDEN_CHAR = /[\u0000-\u001f\u007f\s]/;

/** A string that is not empty, not only whitespace, and has no ASCII control characters. */
const cleanString = (value: unknown): value is string =>
  typeof value === "string" && value.trim().length > 0 && !CONTROL_CHAR.test(value);
const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** Strict UTF-8 decode of `0x` hex; null when the hex or the bytes are not valid. */
function hexToStrictUtf8(message: string): string | null {
  if (!HEX_MESSAGE.test(message)) return null;
  const digits = message.slice(2);
  const bytes = new Uint8Array(digits.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(digits.slice(i * 2, i * 2 + 2), 16);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    if (error instanceof TypeError) return null;
    throw error;
  }
}

function parseRecordJson(text: string): Record<string, unknown> | null {
  if (text.length > MAX_JSON_LENGTH || !text.trimStart().startsWith("{")) return null;
  try {
    const value: unknown = JSON.parse(text);
    return isPlainObject(value) ? value : null;
  } catch {
    return null;
  }
}

/**
 * A storage server: a clean DID and a canonical origin URL (`http:` or `https:`, no user info, path, query or
 * fragment, written exactly as its origin), so a URL such as `https://node.tinycloud.xyz@evil.example` is refused.
 */
function parseNode(value: unknown): ParsedLocationRecordNode | null {
  if (!isPlainObject(value) || !cleanString(value.did) || typeof value.url !== "string") return null;
  if (value.url.length === 0 || URL_FORBIDDEN_CHAR.test(value.url)) return null;
  let url: URL;
  try {
    url = new URL(value.url);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.username !== "" || url.password !== "" || url.pathname !== "/" || url.search !== "" || url.hash !== "") return null;
  if (url.origin !== value.url) return null;
  return { did: value.did, url: value.url, nonHttps: url.protocol === "http:" };
}

/**
 * The v2 location record in a message to be signed (its JSON text, or the `0x` hex of its UTF-8 bytes), or null when
 * the message is not one, is too large, or any of its fields has the wrong type or shape, or repeats a server, a
 * server URL, a space, or a server within one space.
 */
export function parseLocationRecordV2(message: string): ParsedLocationRecordV2 | null {
  if (typeof message !== "string" || message.length > MAX_MESSAGE_LENGTH) return null;
  let record = parseRecordJson(message);
  if (record === null) {
    const decoded = hexToStrictUtf8(message);
    record = decoded === null ? null : parseRecordJson(decoded);
  }
  if (record === null || record.version !== 2) return null;
  if (!cleanString(record.subject)) return null;
  if (!Array.isArray(record.nodes) || !Array.isArray(record.spaces)) return null;
  if (record.nodes.length > MAX_NODES || record.spaces.length > MAX_SPACES) return null;
  if (!(record.encryptionNode === null || cleanString(record.encryptionNode))) return null;
  if (!cleanString(record.updated_at)) return null;
  const sequence = record.sequence;
  if (typeof sequence !== "number" || !Number.isSafeInteger(sequence) || sequence < 0) return null;

  const nodes: ParsedLocationRecordNode[] = [];
  const nodeDids = new Set<string>();
  const nodeUrls = new Set<string>();
  for (const value of record.nodes) {
    const node = parseNode(value);
    if (node === null || nodeDids.has(node.did) || nodeUrls.has(node.url)) return null;
    nodeDids.add(node.did);
    nodeUrls.add(node.url);
    nodes.push(node);
  }
  const urlOf = (did: string): string | null => nodes.find((node) => node.did === did)?.url ?? null;

  const spaces: ParsedLocationRecordSpace[] = [];
  const spaceIds = new Set<string>();
  for (const value of record.spaces) {
    if (!isPlainObject(value) || !cleanString(value.space) || spaceIds.has(value.space)) return null;
    spaceIds.add(value.space);
    if (!Array.isArray(value.nodes) || value.nodes.length === 0 || value.nodes.length > MAX_SPACE_NODES) return null;
    const holders: ParsedLocationRecordSpace["nodes"] = [];
    const holderDids = new Set<string>();
    for (const holder of value.nodes) {
      if (!isPlainObject(holder) || !cleanString(holder.did) || holderDids.has(holder.did)) return null;
      if (holder.mode !== "read-write" && holder.mode !== "read-only") return null;
      holderDids.add(holder.did);
      holders.push({ did: holder.did, url: urlOf(holder.did), mode: holder.mode });
    }
    const match = PKH_SPACE.exec(value.space);
    spaces.push({ space: value.space, name: match?.[2] ?? null, ownerAddress: match?.[1] ?? null, nodes: holders });
  }

  const encryptionNode = record.encryptionNode as string | null;
  const encryptionNodeUrl = encryptionNode === null ? null : urlOf(encryptionNode);
  return {
    version: 2,
    subject: record.subject,
    subjectAddress: PKH_SUBJECT.exec(record.subject)?.[1] ?? null,
    nodes,
    spaces,
    encryptionNode,
    encryptionNodeUrl,
    encryptionNodeInNodes: encryptionNode === null || encryptionNodeUrl !== null,
    updatedAt: record.updated_at,
    sequence,
    isClearRecord: nodes.length === 0 && spaces.length === 0 && encryptionNode === null,
  };
}
