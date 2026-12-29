// Outbound requests to a TinyCloud node the user chose (the node of their account setup, when it is not one of
// TinyCloud's nodes from server config). The TinyCloud SDK makes its requests through `globalThis.fetch`, and has no
// per-session transport, so a session for a user-chosen node runs inside `withUserNodeEgress`:
//   - the host is vetted once: an `https` origin on the default port (443) whose every DNS answer is a public address (no private, loopback,
//     link-local, CGNAT, unique-local, multicast, reserved or unspecified IPv4/IPv6, including IPv4-mapped IPv6);
//   - every request in the session goes to that one origin, over a socket opened to the vetted address (so a second
//     DNS answer is never used), with the TLS identity of the hostname verified;
//   - only the node protocol paths the SDK uses, with GET, HEAD or POST;
//   - redirects are returned to the SDK as they are, never followed;
//   - connect and total timeouts, and caps on the request and response body sizes;
//   - a request to any other origin, or after the session ended, is refused.
// Requests outside such a session pass through to the original `fetch` unchanged.
import { AsyncLocalStorage } from 'node:async_hooks';
import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import type { Duplex } from 'node:stream';
import { checkServerIdentity, connect as tlsConnect } from 'node:tls';
import { Client } from 'undici/index.js';
import { isLiterallyPrivateHostname, isPrivateOrReservedAddress } from './manifest-origin-fetch';

export const NODE_EGRESS_LIMITS = Object.freeze({
  lookupTimeoutMs: 5_000,
  connectTimeoutMs: 5_000,
  requestTimeoutMs: 15_000,
  maxRequestBytes: 4 * 1024 * 1024,
  maxResponseBytes: 1024 * 1024,
});

/** The node protocol endpoints the SDK calls for sign-in, kv, vault and encryption networks. */
const NODE_PROTOCOL_PATHS: ReadonlySet<string> = new Set([
  '/info',
  '/version',
  '/delegate',
  '/invoke',
  '/revoke',
  '/delegation/status',
  '/encryption/networks',
]);
const NODE_PROTOCOL_PREFIXES = ['/peer/generate/', '/encryption/networks/'] as const;
const NODE_PROTOCOL_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'POST']);

export function isNodeProtocolPath(pathname: string): boolean {
  if (NODE_PROTOCOL_PATHS.has(pathname)) return true;
  return NODE_PROTOCOL_PREFIXES.some((prefix) => pathname.startsWith(prefix) && pathname.length > prefix.length && !pathname.includes('..'));
}

export type VettedNodeHost = {
  /** `https://<hostname>` */
  origin: string;
  hostname: string;
  /** Always 443. */
  port: number;
  /** The one address every request of the session connects to. */
  address: string;
};

export type NodeHostVetting =
  | { ok: true; host: VettedNodeHost }
  | { ok: false; reason: 'invalid_host' | 'private_address' | 'dns_failed' };

export type NodeEgressConnector = (
  target: { address: string; port: number; hostname: string },
  signal: AbortSignal,
) => Promise<Duplex>;

export type NodeEgressOptions = {
  lookup?: (hostname: string) => Promise<string[]>;
  /** Opens the socket to the vetted address. Defaults to TLS with the hostname's identity verified. */
  connect?: NodeEgressConnector;
  connectTimeoutMs?: number;
  requestTimeoutMs?: number;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  /** Called once a complete HTTP answer has arrived, whatever its status. */
  onAnswer?: () => void;
};

export class NodeEgressError extends TypeError {
  constructor(readonly code: string) {
    super(`node egress refused: ${code}`);
    this.name = 'NodeEgressError';
  }
}

/**
 * The origin of `raw` when it is a bare `https` origin on the default port (`https://host`, optionally with one
 * trailing slash), otherwise null. No port, credentials, path, query or fragment; no loopback name and no private or
 * reserved address literal.
 */
export function parseUserNodeHost(raw: unknown): URL | null {
  const parsed = parseHost(raw);
  return 'url' in parsed ? parsed.url : null;
}

function parseHost(raw: unknown): { url: URL } | { reason: 'invalid_host' | 'private_address' } {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048 || raw.trim() !== raw) return { reason: 'invalid_host' };
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { reason: 'invalid_host' };
  }
  if (url.protocol !== 'https:') return { reason: 'invalid_host' };
  // Port 443 only: `https://host:443` is normalised away by the URL parser, and refused below as not the origin.
  if (url.port !== '') return { reason: 'invalid_host' };
  if (url.username || url.password || url.search || url.hash || raw.includes('?') || raw.includes('#')) return { reason: 'invalid_host' };
  if (url.pathname !== '/') return { reason: 'invalid_host' };
  if (raw !== url.origin && raw !== `${url.origin}/`) return { reason: 'invalid_host' };
  if (!url.hostname || isLiterallyPrivateHostname(url.hostname)) return { reason: 'invalid_host' };
  // An address literal is checked here too (a name is checked when it is resolved).
  const bare = bareHostname(url);
  if (isIP(bare) !== 0 && isPrivateOrReservedAddress(bare)) return { reason: 'private_address' };
  return { url };
}

function bareHostname(url: URL): string {
  return url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
}

async function defaultLookup(hostname: string): Promise<string[]> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('dns_lookup_timeout')), NODE_EGRESS_LIMITS.lookupTimeoutMs);
  });
  try {
    const answers = await Promise.race([dnsLookup(hostname, { all: true, verbatim: true }), timeout]);
    return answers.map((answer) => answer.address);
  } finally {
    clearTimeout(timer);
  }
}

/** Resolves the host once and accepts it only when every address is public; the first address is pinned. */
export async function vetUserNodeHost(raw: unknown, options: Pick<NodeEgressOptions, 'lookup'> = {}): Promise<NodeHostVetting> {
  const parsed = parseHost(raw);
  if (!('url' in parsed)) return { ok: false, reason: parsed.reason };
  const { url } = parsed;
  const hostname = bareHostname(url);
  let addresses: string[];
  if (isIP(hostname)) {
    addresses = [hostname];
  } else {
    try {
      addresses = await (options.lookup ?? defaultLookup)(hostname);
    } catch {
      return { ok: false, reason: 'dns_failed' };
    }
  }
  if (addresses.length === 0) return { ok: false, reason: 'dns_failed' };
  if (addresses.some((address) => isPrivateOrReservedAddress(address))) return { ok: false, reason: 'private_address' };
  return {
    ok: true,
    host: { origin: url.origin, hostname, port: 443, address: addresses[0]! },
  };
}

/** TLS to the vetted address, with the certificate checked against the hostname before the socket is used. */
export const tlsConnector: NodeEgressConnector = ({ address, port, hostname }, signal) => new Promise((resolve, reject) => {
  if (signal.aborted) {
    reject(signal.reason);
    return;
  }
  const socket = tlsConnect({
    host: address,
    port,
    servername: isIP(hostname) ? undefined : hostname,
    rejectUnauthorized: true,
    ALPNProtocols: ['http/1.1'],
  });
  const abort = () => socket.destroy(signal.reason instanceof Error ? signal.reason : new Error('connect aborted'));
  signal.addEventListener('abort', abort, { once: true });
  socket.once('close', () => signal.removeEventListener('abort', abort));
  socket.once('error', reject);
  socket.once('secureConnect', () => {
    const cert = socket.getPeerCertificate();
    if (!socket.authorized || !cert?.raw || checkServerIdentity(hostname, cert)) {
      socket.destroy(new Error('TLS identity did not verify'));
      reject(new Error('TLS identity did not verify'));
      return;
    }
    socket.off('error', reject);
    resolve(socket);
  });
});

type EgressScope = { host: VettedNodeHost; options: NodeEgressOptions; closed: boolean };

const scopes = new AsyncLocalStorage<EgressScope>();
/** Origins of user-chosen nodes this process has opened a session for. */
const userNodeOrigins = new Set<string>();

function originOf(input: RequestInfo | URL): string {
  try {
    return new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).origin;
  } catch {
    return '';
  }
}
let passthroughFetch: typeof fetch | null = null;
let gatedFetch: typeof fetch | null = null;

/** Installs the gate on `globalThis.fetch` (idempotent). Outside a node egress session it changes nothing. */
export function installNodeEgressGate(): void {
  if (gatedFetch && globalThis.fetch === gatedFetch) return;
  const base = globalThis.fetch;
  passthroughFetch = base;
  const gate = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const scope = scopes.getStore();
    if (!scope) {
      // A user-chosen node is reached only from inside its session, never through the ordinary resolver.
      if (userNodeOrigins.size > 0 && userNodeOrigins.has(originOf(input))) throw new NodeEgressError('outside_session');
      return await base(input, init);
    }
    return await scopedFetch(scope, input, init);
  }) as typeof fetch;
  // Keep any extra properties the runtime's fetch carries (Bun's `preconnect`).
  gatedFetch = Object.assign(gate, base);
  globalThis.fetch = gatedFetch;
}

/** Uninstalls the gate (tests). */
export function uninstallNodeEgressGate(): void {
  if (gatedFetch && globalThis.fetch === gatedFetch && passthroughFetch) globalThis.fetch = passthroughFetch;
  gatedFetch = null;
  passthroughFetch = null;
  userNodeOrigins.clear();
}

/**
 * Runs `fn` with every `fetch` it makes (directly or through the TinyCloud SDK) confined to `host`, over a socket
 * pinned to the vetted address. Requests made after `fn` settles are refused.
 */
export async function withUserNodeEgress<T>(host: VettedNodeHost, fn: () => Promise<T>, options: NodeEgressOptions = {}): Promise<T> {
  installNodeEgressGate();
  userNodeOrigins.add(host.origin);
  const scope: EgressScope = { host, options, closed: false };
  try {
    return await scopes.run(scope, fn);
  } finally {
    scope.closed = true;
  }
}

/** Vets `raw` and runs `fn` inside a session for it; throws `NodeEgressError` when the host is refused. */
export async function withVettedUserNode<T>(raw: string, fn: (host: VettedNodeHost) => Promise<T>, options: NodeEgressOptions = {}): Promise<T> {
  const vetted = await vetUserNodeHost(raw, options);
  if (!vetted.ok) throw new NodeEgressError(vetted.reason);
  return await withUserNodeEgress(vetted.host, () => fn(vetted.host), options);
}

/**
 * Whether a node of TinyCloud's gives any HTTP answer to GET `/info` over a user node's route: the same lookup, checks,
 * TLS and a fresh connection. For telling a fault on OpenKey's side from a user node that does not answer. `origin` does
 * not become a user node by this: ordinary requests to it go on as before.
 */
export async function egressAnswers(origin: string, options: NodeEgressOptions = {}): Promise<boolean> {
  const vetted = await vetUserNodeHost(origin, options);
  if (!vetted.ok) return false;
  try {
    await scopedFetch({ host: vetted.host, options, closed: false }, `${vetted.host.origin}/info`);
    return true;
  } catch {
    return false;
  }
}

function linkSignals(signals: Array<AbortSignal | null | undefined>, timeoutMs: number): { signal: AbortSignal; done: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new NodeEgressError('timeout')), timeoutMs);
  const cleanups: Array<() => void> = [];
  for (const signal of signals) {
    if (!signal) continue;
    if (signal.aborted) {
      controller.abort(signal.reason);
      break;
    }
    const onAbort = () => controller.abort(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    cleanups.push(() => signal.removeEventListener('abort', onAbort));
  }
  return {
    signal: controller.signal,
    done: () => {
      clearTimeout(timer);
      for (const cleanup of cleanups) cleanup();
    },
  };
}

const DROPPED_REQUEST_HEADERS = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'keep-alive', 'upgrade', 'accept-encoding']);

async function readCapped(body: AsyncIterable<Uint8Array>, max: number): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of body) {
    total += chunk.byteLength;
    if (total > max) throw new NodeEgressError('response_too_large');
    chunks.push(chunk);
  }
  return chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks);
}

async function scopedFetch(scope: EgressScope, input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  if (scope.closed) throw new NodeEgressError('session_closed');
  const { host, options } = scope;
  const request = new Request(input, init);
  const url = new URL(request.url);
  if (url.origin !== host.origin) throw new NodeEgressError('origin_not_allowed');
  if (url.username || url.password) throw new NodeEgressError('origin_not_allowed');
  if (!isNodeProtocolPath(url.pathname)) throw new NodeEgressError('path_not_allowed');
  const method = request.method.toUpperCase();
  if (!NODE_PROTOCOL_METHODS.has(method)) throw new NodeEgressError('method_not_allowed');

  const maxRequest = options.maxRequestBytes ?? NODE_EGRESS_LIMITS.maxRequestBytes;
  const maxResponse = options.maxResponseBytes ?? NODE_EGRESS_LIMITS.maxResponseBytes;
  let body: Uint8Array | undefined;
  if (method === 'POST' && request.body) {
    body = await readCapped(request.body as unknown as AsyncIterable<Uint8Array>, maxRequest).catch((error) => {
      throw error instanceof NodeEgressError ? new NodeEgressError('request_too_large') : error;
    });
  }
  const headers: Record<string, string> = {};
  request.headers.forEach((value, name) => {
    if (!DROPPED_REQUEST_HEADERS.has(name.toLowerCase())) headers[name] = value;
  });
  headers.host = url.host;
  headers['accept-encoding'] = 'identity';

  const { signal, done } = linkSignals([init?.signal, request.signal], options.requestTimeoutMs ?? NODE_EGRESS_LIMITS.requestTimeoutMs);
  const connectTimeoutMs = options.connectTimeoutMs ?? NODE_EGRESS_LIMITS.connectTimeoutMs;
  const connector = options.connect ?? tlsConnector;
  const client = new Client(host.origin, {
    pipelining: 0,
    maxResponseSize: maxResponse,
    connect: (_connectOptions, callback) => {
      const connectSignal = linkSignals([signal], connectTimeoutMs);
      let settled = false;
      const settle = (error: Error | null, socket: Duplex | null) => {
        if (settled) {
          socket?.destroy();
          return;
        }
        settled = true;
        connectSignal.done();
        callback(error, socket as never);
      };
      // The deadline holds even if the connector ignores the signal; a socket that opens later is closed at once.
      connectSignal.signal.addEventListener('abort', () => settle(new NodeEgressError('connect_timeout'), null), { once: true });
      connector({ address: host.address, port: host.port, hostname: host.hostname }, connectSignal.signal).then(
        (socket) => settle(null, socket),
        (error: Error) => settle(connectSignal.signal.aborted ? new NodeEgressError('connect_timeout') : error, null),
      );
    },
  });
  try {
    const response = await client.request({
      path: url.pathname + url.search,
      method: method as 'GET' | 'HEAD' | 'POST',
      headers,
      body,
      signal,
    });
    let bytes: Uint8Array | null;
    try {
      bytes = method === 'HEAD' ? null : await readCapped(response.body, maxResponse);
    } catch (error) {
      if ((error as { code?: string } | null)?.code === 'UND_ERR_RES_EXCEEDED_MAX_SIZE') throw new NodeEgressError('response_too_large');
      throw error;
    }
    const responseHeaders = new Headers();
    for (const [name, value] of Object.entries(response.headers)) {
      if (value === undefined) continue;
      for (const item of Array.isArray(value) ? value : [value]) responseHeaders.append(name, item);
    }
    options.onAnswer?.();
    const status = response.statusCode;
    const nullBody = status === 204 || status === 205 || status === 304 || bytes === null;
    // A 3xx goes back to the SDK as it is: nothing here follows a redirect.
    return new Response(nullBody || bytes === null ? null : Uint8Array.from(bytes), { status, headers: responseHeaders });
  } catch (error) {
    if (error instanceof NodeEgressError) throw error;
    if ((error as { code?: string } | null)?.code === 'UND_ERR_RES_EXCEEDED_MAX_SIZE') throw new NodeEgressError('response_too_large');
    if (signal.aborted) throw new NodeEgressError(signal.reason instanceof NodeEgressError ? signal.reason.code : 'aborted');
    throw new NodeEgressError('request_failed');
  } finally {
    done();
    await client.destroy().catch(() => undefined);
  }
}
