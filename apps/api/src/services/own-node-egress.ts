// Requests to a node the owner typed on OpenKey's account setup page (TC-4436). OpenKey's server reaches an
// owner-chosen node only through this module:
// 1. The address must be an exact https origin: a DNS name, port 443, nothing after it (`canonicalOwnNodeOrigin`).
// 2. The name is resolved once. It is refused if any address is not public, or is an address of OpenKey's or
//    TinyCloud's own servers. The first address is then pinned for every request of that setup (`openOwnNode`).
// 3. Every request goes to that address over TLS, with SNI and the certificate checked against the name, through a
//    small HTTP/1.1 client of our own. It follows no redirect (any 3xx fails), reads at most 16 KiB of headers and
//    64 KiB of body, and ends any request at the caller's signal or after 30 seconds, whichever is first. Bun's fetch
//    can't be pinned to an address, which is why the client is our own.
// Every failure is an `OwnNodeError` with fixed text, so nothing the node sends reaches a message, a stored reason or
// a log line.
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import tls from 'node:tls';
import { DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL } from '@tinycloud/sdk-core';
import { TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS } from './tinycloud-hosts';

/** The longest any one request may take, connect included: the bootstrap's longest call. Callers pass shorter signals. */
export const OWN_NODE_REQUEST_TIMEOUT_MS = 30_000;
export const OWN_NODE_MAX_HEADER_BYTES = 16 * 1024;
export const OWN_NODE_MAX_BODY_BYTES = 64 * 1024;
/** Chunk-size lines and trailers of a chunked body, on top of the body itself. */
const MAX_FRAMING_BYTES = 16 * 1024;
const RESOLVE_TIMEOUT_MS = 5_000;
/** Own-node setups (a prepare's identity read or a setup run) this process runs at once. */
export const OWN_NODE_MAX_IN_FLIGHT = 4;
/** Own-node prepares one owner may start: per minute and per hour. */
export const OWN_NODE_RATE_LIMITS = [{ max: 5, windowMs: 60_000 }, { max: 20, windowMs: 60 * 60_000 }] as const;
/** Domains of OpenKey's and TinyCloud's own servers: a name under one is never an owner's node. */
const OWN_DOMAINS = ['openkey.so', 'tinycloud.xyz'] as const;

export type OwnNodeErrorCode =
  | 'own_node_refused'
  | 'own_node_busy'
  | 'own_node_unreachable'
  | 'own_node_redirect'
  | 'own_node_response_too_large'
  | 'own_node_timeout';

const OWN_NODE_ERROR_TEXT: Record<OwnNodeErrorCode, string> = {
  own_node_refused: 'The node address was refused.',
  own_node_busy: 'Too many own-node setups are running.',
  own_node_unreachable: "The node couldn't be reached.",
  own_node_redirect: 'The node answered with a redirect.',
  own_node_response_too_large: 'The node answer was larger than allowed.',
  own_node_timeout: 'The node took too long to answer.',
};

export class OwnNodeError extends Error {
  constructor(readonly code: OwnNodeErrorCode) {
    super(OWN_NODE_ERROR_TEXT[code]);
    this.name = 'OwnNodeError';
  }
}

export type OwnNodeFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface OwnNodeNetwork {
  /** Every address the name resolves to. */
  resolve: (hostname: string) => Promise<string[]>;
  /** A TLS connection to `address` on port 443, SNI and certificate check for `servername`. */
  connect: (address: string, servername: string) => tls.TLSSocket;
}

/**
 * The pinned connection: TCP to `address` (an IP, never a name, so nothing resolves again), TLS with SNI `servername`
 * and the certificate verified for `servername`. `port` and `ca` are for tests against a loopback server only.
 */
export function connectPinned(address: string, servername: string, testing: { port?: number; ca?: string | Buffer } = {}): tls.TLSSocket {
  return tls.connect({
    host: address, port: testing.port ?? 443, servername, rejectUnauthorized: true, ALPNProtocols: ['http/1.1'],
    ...(testing.ca ? { ca: testing.ca } : {}),
  });
}

const defaultNetwork: OwnNodeNetwork = {
  resolve: async (hostname) => (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address),
  connect: (address, servername) => connectPinned(address, servername),
};
let network: OwnNodeNetwork = defaultNetwork;

export function setOwnNodeNetworkForTests(replacement?: Partial<OwnNodeNetwork>): void {
  network = { ...defaultNetwork, ...replacement };
}

/** An Ed25519 `did:key` (the multicodec prefix makes it `z6Mk` and 48 base58 characters): an owner's node and its peers. */
export const ED25519_DID_KEY = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;

// --- The address -----------------------------------------------------------------------------------------------

const HOST_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/**
 * The owner's node origin, lowercased, or null. The input must already be `https://<name>` with at most one trailing
 * slash: no userinfo, port, path, query or fragment, no trailing dot, printable ASCII only (an IDN is typed as
 * punycode). The name has at least two labels and its last label is not a number, so no IP literal in any form
 * (`127.1`, `2130706433`, `0x7f000001`, `[::1]`) gets through; the URL parser must then agree with the string.
 */
export function canonicalOwnNodeOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > 270 || !/^[\x21-\x7e]+$/.test(raw)) return null;
  const candidate = (raw.endsWith('/') ? raw.slice(0, -1) : raw).toLowerCase();
  if (!candidate.startsWith('https://')) return null;
  const hostname = candidate.slice('https://'.length);
  if (hostname.length > 253) return null;
  const labels = hostname.split('.');
  if (labels.length < 2 || !labels.every((label) => HOST_LABEL.test(label)) || /^[0-9]+$/.test(labels.at(-1)!)) return null;
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return null;
  }
  if (url.origin !== candidate || url.hostname !== hostname || isIP(url.hostname) !== 0) return null;
  return candidate;
}

function parseV4(address: string): number | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
  if (!match) return null;
  let value = 0;
  for (const part of match.slice(1)) {
    const octet = Number(part);
    if (octet > 255 || (part.length > 1 && part.startsWith('0'))) return null;
    value = value * 256 + octet;
  }
  return value;
}

function parseV6(address: string): bigint | null {
  if (address.includes('%')) return null;
  let text = address;
  let embeddedV4: number | null = null;
  const lastColon = address.lastIndexOf(':');
  if (address.slice(lastColon + 1).includes('.')) {
    embeddedV4 = parseV4(address.slice(lastColon + 1));
    if (embeddedV4 === null) return null;
    text = `${address.slice(0, lastColon + 1)}0:0`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 2 && left.length + right.length > 7) return null;
  const groups = halves.length === 2 ? [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right] : left;
  if (groups.length !== 8) return null;
  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
    value = (value << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return embeddedV4 === null ? value : (value & ~0xffffffffn) | BigInt(embeddedV4);
}

const V4_NOT_PUBLIC: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];
/** Inside global unicast 2000::/3: Teredo and other protocol ranges, documentation, 6to4. */
const V6_GLOBAL_NOT_PUBLIC: ReadonlyArray<readonly [string, number]> = [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20],
];

const inV4 = (value: number, base: string, bits: number) => {
  const shift = 32 - bits;
  return Math.floor(value / 2 ** shift) === Math.floor(parseV4(base)! / 2 ** shift);
};
const inV6 = (value: bigint, base: string, bits: number) => {
  const shift = BigInt(128 - bits);
  return value >> shift === parseV6(base)! >> shift;
};

/**
 * Whether OpenKey may connect to `address`. IPv4: not private, loopback, link-local (metadata), CGNAT, `0.0.0.0/8`,
 * documentation, benchmarking, multicast, reserved or broadcast. IPv6: only global unicast (2000::/3), so loopback,
 * ULA, link-local, site-local, multicast, v4-mapped, v4-compatible and NAT64 never pass; and within it not Teredo,
 * 6to4 or documentation.
 */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    const value = parseV4(address);
    return value !== null && !V4_NOT_PUBLIC.some(([base, bits]) => inV4(value, base, bits));
  }
  if (family === 6) {
    const value = parseV6(address);
    return value !== null && inV6(value, '2000::', 3) && !V6_GLOBAL_NOT_PUBLIC.some(([base, bits]) => inV6(value, base, bits));
  }
  return false;
}

/** One spelling per address, so two forms of one IPv6 address compare equal. */
function addressKey(address: string): string {
  const v4 = parseV4(address);
  if (v4 !== null) return `4:${v4}`;
  const v6 = parseV6(address);
  return v6 === null ? `?:${address}` : `6:${v6.toString(16)}`;
}

/** The names of OpenKey's and TinyCloud's own servers: the configured API and web origins, the registry, the nodes. */
function ownHostnames(): string[] {
  const names = new Set<string>(['openkey.so', 'api.openkey.so']);
  const origins = [
    DEFAULT_TINYCLOUD_LOCATION_REGISTRY_URL,
    ...TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS,
    process.env.BETTER_AUTH_URL,
    process.env.WEBAUTHN_ORIGIN,
    ...(process.env.CORS_ORIGIN ?? '').split(','),
  ];
  for (const origin of origins) {
    try {
      if (origin?.trim()) names.add(new URL(origin.trim()).hostname);
    } catch {
      // Not an origin: names nothing.
    }
  }
  return [...names];
}

function isOwnName(hostname: string, own: readonly string[]): boolean {
  return [...OWN_DOMAINS, ...own].some((name) => hostname === name || hostname.endsWith(`.${name}`));
}

async function resolveWithin(hostname: string): Promise<string[]> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      network.resolve(hostname),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new OwnNodeError('own_node_refused')), RESOLVE_TIMEOUT_MS); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export interface OwnNodeConnection {
  origin: string;
  hostname: string;
  /** The vetted address every request of this connection goes to. */
  address: string;
  /** A fetch that reaches only `origin`, always at `address`. */
  fetch: OwnNodeFetch;
}

/**
 * Resolves the owner's node once and pins it. Refuses (before any connection) an origin that isn't canonical, a name
 * under OpenKey's or TinyCloud's own domains, a name with any non-public address, and a name that shares an address
 * with OpenKey's or TinyCloud's own servers. A resolver failure refuses too.
 */
export async function openOwnNode(origin: string, options: { requestTimeoutMs?: number } = {}): Promise<OwnNodeConnection> {
  const requestTimeoutMs = Math.min(options.requestTimeoutMs ?? OWN_NODE_REQUEST_TIMEOUT_MS, OWN_NODE_REQUEST_TIMEOUT_MS);
  if (canonicalOwnNodeOrigin(origin) !== origin) throw new OwnNodeError('own_node_refused');
  const hostname = new URL(origin).hostname;
  const own = ownHostnames();
  if (isOwnName(hostname, own)) throw new OwnNodeError('own_node_refused');
  let addresses: string[];
  let ownAddresses: string[][];
  try {
    [addresses, ownAddresses] = await Promise.all([resolveWithin(hostname), Promise.all(own.map(resolveWithin))]);
  } catch {
    throw new OwnNodeError('own_node_refused');
  }
  const ownKeys = new Set(ownAddresses.flat().map(addressKey));
  const [address] = addresses;
  if (address === undefined || addresses.some((each) => !isPublicAddress(each) || ownKeys.has(addressKey(each)))) {
    throw new OwnNodeError('own_node_refused');
  }
  return { origin, hostname, address, fetch: pinnedFetch(origin, hostname, address, requestTimeoutMs) };
}

// --- Limits ----------------------------------------------------------------------------------------------------

let inFlight = 0;

/** Runs `work` in one of the process's own-node slots; `own_node_busy` when all are taken. */
export async function withOwnNodeSlot<T>(work: () => Promise<T>): Promise<T> {
  if (inFlight >= OWN_NODE_MAX_IN_FLIGHT) throw new OwnNodeError('own_node_busy');
  inFlight += 1;
  try {
    return await work();
  } finally {
    inFlight -= 1;
  }
}

const attempts = new Map<string, number[]>();

/** Counts one own-node prepare for `userId`; false when it is over a limit. In this process's memory, as #666. */
export function takeOwnNodeAttempt(userId: string, now = Date.now()): boolean {
  const longest = Math.max(...OWN_NODE_RATE_LIMITS.map((limit) => limit.windowMs));
  const recent = (attempts.get(userId) ?? []).filter((at) => at > now - longest);
  if (OWN_NODE_RATE_LIMITS.some((limit) => recent.filter((at) => at > now - limit.windowMs).length >= limit.max)) {
    attempts.set(userId, recent);
    return false;
  }
  recent.push(now);
  attempts.set(userId, recent);
  if (attempts.size > 10_000) {
    for (const [user, times] of attempts) if (times.every((at) => at <= now - longest)) attempts.delete(user);
  }
  return true;
}

export function resetOwnNodeLimitsForTests(): void {
  attempts.clear();
  inFlight = 0;
}

// --- The HTTP/1.1 client ---------------------------------------------------------------------------------------

const SKIPPED_REQUEST_HEADERS = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'accept-encoding', 'te', 'upgrade', 'expect']);
const HEADER_LINE = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*?)[ \t]*$/;

function pinnedFetch(origin: string, hostname: string, address: string, timeoutMs: number): OwnNodeFetch {
  return async (input, init) => {
    const request = input instanceof Request ? input : null;
    let url: URL;
    try {
      url = new URL(request ? request.url : String(input));
    } catch {
      throw new OwnNodeError('own_node_refused');
    }
    if (url.origin !== origin || url.username || url.password) throw new OwnNodeError('own_node_refused');
    const method = (init?.method ?? request?.method ?? 'GET').toUpperCase();
    if (!/^[A-Z]{1,16}$/.test(method)) throw new OwnNodeError('own_node_refused');
    const headers = new Headers(init?.headers ?? request?.headers);
    const rawBody = init?.body ?? (request?.body ? await request.arrayBuffer() : null);
    const body = rawBody == null ? null : new Uint8Array(await new Response(rawBody).arrayBuffer());
    let head = `${method} ${url.pathname}${url.search} HTTP/1.1\r\nHost: ${hostname}\r\nConnection: close\r\nAccept-Encoding: identity\r\n`;
    for (const [name, value] of headers) if (!SKIPPED_REQUEST_HEADERS.has(name)) head += `${name}: ${value}\r\n`;
    if (body !== null || method === 'POST' || method === 'PUT') head += `Content-Length: ${body?.byteLength ?? 0}\r\n`;
    const bytes = Buffer.concat([Buffer.from(`${head}\r\n`, 'latin1'), body ?? new Uint8Array()]);
    return exchange({ address, hostname, request: bytes, headRequest: method === 'HEAD', timeoutMs, signal: init?.signal ?? request?.signal ?? undefined });
  };
}

type Parsed = { status: number; headers: Array<[string, string]>; body: Buffer };

/** Parses a complete response from `data`, or null when more bytes are needed. Throws `OwnNodeError` otherwise. */
function parseResponse(data: Buffer, ended: boolean, headRequest: boolean): Parsed | null {
  let offset = 0;
  for (;;) {
    const headEnd = data.indexOf('\r\n\r\n', offset, 'latin1');
    if (headEnd === -1) {
      if (data.length - offset > OWN_NODE_MAX_HEADER_BYTES) throw new OwnNodeError('own_node_response_too_large');
      if (ended) throw new OwnNodeError('own_node_unreachable');
      return null;
    }
    if (headEnd - offset > OWN_NODE_MAX_HEADER_BYTES) throw new OwnNodeError('own_node_response_too_large');
    const lines = data.subarray(offset, headEnd).toString('latin1').split('\r\n');
    const statusLine = /^HTTP\/1\.[01] (\d{3})(?: [^\r\n]*)?$/.exec(lines[0] ?? '');
    if (!statusLine) throw new OwnNodeError('own_node_unreachable');
    const status = Number(statusLine[1]);
    const headers: Array<[string, string]> = [];
    for (const line of lines.slice(1)) {
      const header = HEADER_LINE.exec(line);
      if (!header) throw new OwnNodeError('own_node_unreachable');
      headers.push([(header[1] ?? '').toLowerCase(), header[2] ?? '']);
    }
    offset = headEnd + 4;
    // An interim answer (100 Continue and the like) is followed by the real one.
    if (status >= 100 && status < 200) continue;
    if (status >= 300 && status < 400) throw new OwnNodeError('own_node_redirect');
    if (status < 200 || status > 599) throw new OwnNodeError('own_node_unreachable');
    const rest = data.subarray(offset);
    if (headRequest || status === 204) return { status, headers, body: Buffer.alloc(0) };
    const values = (name: string) => headers.filter(([key]) => key === name).map(([, value]) => value);
    const transferEncoding = values('transfer-encoding');
    if (transferEncoding.length > 0) {
      if (transferEncoding.length !== 1 || transferEncoding[0]?.toLowerCase() !== 'chunked') throw new OwnNodeError('own_node_unreachable');
      const body = dechunk(rest);
      if (body === null && ended) throw new OwnNodeError('own_node_unreachable');
      return body === null ? null : { status, headers, body };
    }
    const lengths = values('content-length');
    const [lengthText] = lengths;
    if (lengthText !== undefined) {
      if (lengths.some((value) => value !== lengthText) || !/^\d{1,10}$/.test(lengthText)) throw new OwnNodeError('own_node_unreachable');
      const length = Number(lengthText);
      if (length > OWN_NODE_MAX_BODY_BYTES) throw new OwnNodeError('own_node_response_too_large');
      if (rest.length >= length) return { status, headers, body: rest.subarray(0, length) };
      if (ended) throw new OwnNodeError('own_node_unreachable');
      return null;
    }
    if (rest.length > OWN_NODE_MAX_BODY_BYTES) throw new OwnNodeError('own_node_response_too_large');
    return ended ? { status, headers, body: rest } : null;
  }
}

/** A complete chunked body, or null while it is incomplete. */
function dechunk(data: Buffer): Buffer | null {
  const parts: Buffer[] = [];
  let total = 0;
  let offset = 0;
  for (;;) {
    const lineEnd = data.indexOf('\r\n', offset, 'latin1');
    if (lineEnd === -1) return null;
    const sizeText = (data.subarray(offset, lineEnd).toString('latin1').split(';')[0] ?? '').trim();
    if (!/^[0-9a-f]{1,8}$/i.test(sizeText)) throw new OwnNodeError('own_node_unreachable');
    const size = Number.parseInt(sizeText, 16);
    offset = lineEnd + 2;
    if (size === 0) {
      // Trailers (ignored), then the blank line that ends the body.
      if (data.subarray(offset, offset + 2).toString('latin1') === '\r\n') return Buffer.concat(parts);
      return data.indexOf('\r\n\r\n', offset, 'latin1') === -1 ? null : Buffer.concat(parts);
    }
    total += size;
    if (total > OWN_NODE_MAX_BODY_BYTES) throw new OwnNodeError('own_node_response_too_large');
    if (data.length < offset + size + 2) return null;
    if (data.subarray(offset + size, offset + size + 2).toString('latin1') !== '\r\n') throw new OwnNodeError('own_node_unreachable');
    parts.push(data.subarray(offset, offset + size));
    offset += size + 2;
  }
}

interface Exchange {
  address: string;
  hostname: string;
  request: Buffer;
  headRequest: boolean;
  timeoutMs: number;
  signal: AbortSignal | undefined;
}

/** One request on a fresh connection to the pinned address. `timeoutMs` covers the whole exchange, connect included. */
function exchange({ address, hostname, request, headRequest, timeoutMs, signal }: Exchange): Promise<Response> {
  const { promise, resolve, reject } = Promise.withResolvers<Response>();
  if (signal?.aborted) {
    reject(signal.reason);
    return promise;
  }
  const maxBytes = OWN_NODE_MAX_HEADER_BYTES + OWN_NODE_MAX_BODY_BYTES + MAX_FRAMING_BYTES;
  const chunks: Buffer[] = [];
  let received = 0;
  let settled = false;
  let socket: tls.TLSSocket | undefined;
  const finish = (outcome: { response: Response } | { error: unknown }) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
    socket?.destroy();
    if ('response' in outcome) resolve(outcome.response); else reject(outcome.error);
  };
  const onAbort = () => finish({ error: signal!.reason });
  const timer = setTimeout(() => finish({ error: new OwnNodeError('own_node_timeout') }), timeoutMs);
  signal?.addEventListener('abort', onAbort, { once: true });
  const settle = (ended: boolean) => {
    try {
      const parsed = parseResponse(Buffer.concat(chunks), ended, headRequest);
      if (!parsed) return;
      const headers = new Headers();
      for (const [name, value] of parsed.headers) headers.append(name, value);
      finish({ response: new Response(parsed.body.length > 0 ? new Uint8Array(parsed.body) : null, { status: parsed.status, headers }) });
    } catch (error) {
      finish({ error: error instanceof OwnNodeError ? error : new OwnNodeError('own_node_unreachable') });
    }
  };
  try {
    socket = network.connect(address, hostname);
  } catch {
    finish({ error: new OwnNodeError('own_node_unreachable') });
    return promise;
  }
  socket.once('secureConnect', () => socket!.write(request));
  socket.on('data', (chunk: Buffer) => {
    received += chunk.length;
    if (received > maxBytes) {
      finish({ error: new OwnNodeError('own_node_response_too_large') });
      return;
    }
    chunks.push(chunk);
    settle(false);
  });
  socket.once('end', () => settle(true));
  socket.once('error', () => finish({ error: new OwnNodeError('own_node_unreachable') }));
  socket.once('close', () => finish({ error: new OwnNodeError('own_node_unreachable') }));
  return promise;
}
