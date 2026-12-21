/**
 * Parent<->iframe channel contract (`protocolVersion: 1`) for embedding OpenKey's
 * `/delegate` and `/a/[id]` approval pages directly inside TinyCloud One.
 */

export const DELEGATE_EMBED_PROTOCOL_VERSION = 1 as const;

export const ALLOWED_DELEGATE_EMBED_ORIGINS: readonly string[] = [
  'https://tinycloud.one',
  'https://tinycloud.chat',
  'https://home.tinycloud.xyz',
  'https://app.tinycloud.one',
  'tauri://localhost',
  'http://tauri.localhost',
  'https://tauri.localhost',
];

/** The query parameters an embedded approval page adds to its link. */
export const EMBED_QUERY_KEYS: ReadonlySet<string> = new Set(['embed', 'origin', 'requestId']);
const EMBED_REQUEST_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;

export interface DelegateEmbedChannel {
  origin: string;
  requestId: string;
}

export type DelegateEmbedMessage =
  | { type: 'openkey:approval:ready' }
  | { type: 'openkey:approval:resize'; height: number }
  | { type: 'openkey:approval:close' }
  | {
      type: 'openkey:approval:result';
      outcome: 'approved' | 'declined';
      code?: string;
      shortCode?: string;
      fullCode?: string;
    };

export interface DelegateEmbedOriginOptions {
  pageHostname?: string;
  extraOrigins?: string;
  ancestorOrigins?: readonly string[] | DOMStringList | null;
}

function parseExtraOrigins(raw: string | undefined): Set<string> {
  const out = new Set<string>();
  if (!raw) return out;
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed || trimmed === '*' || trimmed === 'null') continue;
    out.add(trimmed);
  }
  return out;
}

function isLocalhostCanonicalOrigin(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') return false;
    return parsed.origin === raw;
  } catch {
    return false;
  }
}

export function resolveDelegateEmbedOrigin(
  raw: string | null | undefined,
  opts: DelegateEmbedOriginOptions = {},
): string | null {
  if (!raw || raw === '*' || raw === 'null') return null;

  const isLocalPage = opts.pageHostname === 'localhost' || opts.pageHostname === '127.0.0.1';
  const allowedStatic = ALLOWED_DELEGATE_EMBED_ORIGINS.includes(raw);
  const allowedExtra = parseExtraOrigins(opts.extraOrigins).has(raw);
  const allowedLocal = isLocalPage && isLocalhostCanonicalOrigin(raw);

  if (!allowedStatic && !allowedExtra && !allowedLocal) return null;

  const ancestors = opts.ancestorOrigins;
  if (ancestors && ancestors.length > 0) {
    if (ancestors.length !== 1 || ancestors[0] !== raw) return null;
  }

  return raw;
}

export function isValidEmbedRequestId(raw: string | null | undefined): raw is string {
  return typeof raw === 'string' && EMBED_REQUEST_ID_RE.test(raw);
}

export function parseDelegateEmbedChannel(
  searchParams: URLSearchParams,
  opts: DelegateEmbedOriginOptions & { inFrame: boolean },
): DelegateEmbedChannel | null {
  if (!opts.inFrame) return null;
  if (searchParams.get('embed') !== '1') return null;
  const origin = resolveDelegateEmbedOrigin(searchParams.get('origin'), opts);
  if (!origin) return null;
  const requestId = searchParams.get('requestId');
  if (!isValidEmbedRequestId(requestId)) return null;
  return { origin, requestId };
}

export function hasUnexpectedApprovalQuery(search: string, embedActive: boolean): boolean {
  if (!search) return false;
  if (!embedActive) return true;
  const params = new URLSearchParams(search);
  for (const key of params.keys()) {
    if (!EMBED_QUERY_KEYS.has(key)) return true;
  }
  return false;
}

export function postDelegateEmbedMessage(
  targetWindow: { postMessage(message: unknown, targetOrigin: string): void } | null | undefined,
  channel: DelegateEmbedChannel,
  message: DelegateEmbedMessage,
): void {
  if (!targetWindow) return;
  targetWindow.postMessage(
    {
      ...message,
      protocolVersion: DELEGATE_EMBED_PROTOCOL_VERSION,
      requestId: channel.requestId,
    },
    channel.origin,
  );
}
