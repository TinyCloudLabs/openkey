import type { EthereumKey } from './api';
import type { ActiveExport } from './key-export';
import type { TermsStatus } from './terms';

export interface AccountBootstrapSession {
  session: {
    id: string;
    userId: string;
    expiresAt: string;
    [key: string]: unknown;
  };
  user: {
    id: string;
    email: string;
    name?: string | null;
    [key: string]: unknown;
  };
}

/** `?include=dashboard`: the admin console link and the renewal note, read with the first paint. */
export interface DashboardBootstrap {
  consoleAdmin: boolean;
  renewing: boolean;
}

export type AccountBootstrapPayload =
  | {
      authenticated: false;
      session: null;
      terms: null;
      keys: null;
    }
  | {
      authenticated: true;
      session: AccountBootstrapSession;
      terms: TermsStatus;
      keys: EthereumKey[] | null;
      dashboard?: DashboardBootstrap;
      /**
       * TC-1441: the account's active key export (null: none), sent before and after the Terms are accepted so the
       * pending-export banner can show at once. Absent when the API did not send a readable one.
       */
      activeExport?: ActiveExport | null;
    };

type BootstrapGlobal = typeof globalThis & {
  __openkeyBootstrap?: Promise<Response | null>;
};

let initialConsumed = false;
let cachedKeys: { userId: string; keys: EthereumKey[] } | null = null;
let cachedDashboard: { userId: string; consoleAdmin: boolean | null; renewing: boolean | null } | null = null;
let cachedActiveExport: { userId: string; activeExport: ActiveExport | null; readAt: number } | null = null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const ACTIVE_EXPORT_STRINGS = ['id', 'keyId', 'keyAddress', 'status', 'requestedAt', 'unlockAt', 'claimExpiresAt', 'serverNow'] as const;

/** The bootstrap's `activeExport`: the export, null for none, or undefined when absent or not the expected shape. */
export function parseBootstrapActiveExport(raw: unknown): ActiveExport | null | undefined {
  if (raw === null) return null;
  if (!isRecord(raw)) return undefined;
  if (!ACTIVE_EXPORT_STRINGS.every((field) => typeof raw[field] === 'string')) return undefined;
  if (raw.keyLabel !== null && typeof raw.keyLabel !== 'string') return undefined;
  return raw as unknown as ActiveExport;
}

/** Validates the GET /api/account/bootstrap JSON shape; returns null on fallback or unexpected payloads. */
export function parseAccountBootstrapPayload(raw: unknown): AccountBootstrapPayload | null {
  if (!isRecord(raw) || typeof raw.authenticated !== 'boolean') return null;

  if (!raw.authenticated) {
    if (raw.session !== null || raw.terms !== null || raw.keys !== null) return null;
    return {
      authenticated: false,
      session: null,
      terms: null,
      keys: null,
    };
  }

  if (!isRecord(raw.session) || !isRecord(raw.session.session) || !isRecord(raw.session.user)) return null;
  if (typeof raw.session.session.id !== 'string' || typeof raw.session.session.userId !== 'string') return null;
  if (typeof raw.session.user.id !== 'string' || typeof raw.session.user.email !== 'string') return null;

  if (
    !isRecord(raw.terms) ||
    typeof raw.terms.requiresAcceptance !== 'boolean' ||
    typeof raw.terms.previouslyAccepted !== 'boolean' ||
    typeof raw.terms.privacyChanged !== 'boolean'
  ) {
    return null;
  }

  const activeExport = parseBootstrapActiveExport(raw.activeExport);
  if (raw.terms.requiresAcceptance) {
    if (raw.keys !== null) return null;
    return {
      authenticated: true,
      session: raw.session as unknown as AccountBootstrapSession,
      terms: raw.terms as unknown as TermsStatus,
      keys: null,
      ...(activeExport !== undefined ? { activeExport } : {}),
    };
  }

  // A signing popup has no key choice until its opener sends the request.
  // Distinguish that response from an incomplete dashboard or connect payload.
  if (raw.sessionOnly === true) {
    if (raw.keys !== null) return null;
    return {
      authenticated: true,
      session: raw.session as unknown as AccountBootstrapSession,
      terms: raw.terms as unknown as TermsStatus,
      keys: null,
    };
  }
  if (!Array.isArray(raw.keys)) return null;
  const dashboard = raw.dashboard;
  return {
    authenticated: true,
    session: raw.session as unknown as AccountBootstrapSession,
    terms: raw.terms as unknown as TermsStatus,
    keys: raw.keys as EthereumKey[],
    ...(activeExport !== undefined ? { activeExport } : {}),
    // An unexpected shape is dropped: the dashboard then asks the API, as without the preload.
    ...(isRecord(dashboard) && typeof dashboard.consoleAdmin === 'boolean' && typeof dashboard.renewing === 'boolean'
      ? { dashboard: { consoleAdmin: dashboard.consoleAdmin, renewing: dashboard.renewing } }
      : {}),
  };
}

/**
 * Consumes the one-shot `<head>` bootstrap request (when present) to seed
 * `termsGate` and cache initial keys for the authenticated user. Returns
 * `{ hit: false }` when bootstrap wasn't preloaded or returned a non-OK /
 * invalid response so the caller falls back to `/api/auth/get-session`.
 */
export async function consumeInitialBootstrapSession(
  seedTerms: (subject: string | null, status: TermsStatus | null) => void,
): Promise<{ hit: true; session: AccountBootstrapSession | null } | { hit: false }> {
  if (initialConsumed) return { hit: false };
  const bootstrapGlobal = globalThis as BootstrapGlobal;
  const inflight = bootstrapGlobal.__openkeyBootstrap;
  if (!inflight) return { hit: false };

  initialConsumed = true;
  bootstrapGlobal.__openkeyBootstrap = undefined;

  try {
    const response = await inflight;
    if (!response || !response.ok) {
      cachedKeys = null;
      cachedDashboard = null;
      return { hit: false };
    }
    const contentType = response.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      cachedKeys = null;
      cachedDashboard = null;
      return { hit: false };
    }
    const parsed = parseAccountBootstrapPayload(await response.json().catch(() => null));
    if (!parsed) {
      cachedKeys = null;
      cachedDashboard = null;
      return { hit: false };
    }

    if (!parsed.authenticated) {
      cachedKeys = null;
      cachedDashboard = null;
      cachedActiveExport = null;
      seedTerms(null, null);
      return { hit: true, session: null };
    }

    const userId = parsed.session.user.id;
    seedTerms(userId, parsed.terms);
    cachedKeys = !parsed.terms.requiresAcceptance && parsed.keys !== null ? { userId, keys: parsed.keys } : null;
    cachedDashboard = cachedKeys && parsed.dashboard ? { userId, ...parsed.dashboard } : null;
    cachedActiveExport = parsed.activeExport !== undefined ? { userId, activeExport: parsed.activeExport, readAt: Date.now() } : null;
    return { hit: true, session: parsed.session };
  } catch {
    cachedKeys = null;
    return { hit: false };
  }
}

/**
 * Takes preloaded active keys once for `userId` (if available), clearing the cache
 * so later reloads, post-Terms acceptance reads, or key creations hit the API.
 */
export function takeBootstrapKeys(userId: string): EthereumKey[] | null {
  if (!cachedKeys || cachedKeys.userId !== userId) {
    cachedKeys = null;
    return null;
  }
  const keys = cachedKeys.keys;
  cachedKeys = null;
  return keys;
}

/**
 * Takes one preloaded dashboard value once for `userId` (null: not preloaded, or already taken), so a later
 * session change or reload reads the API again.
 */
export function takeBootstrapDashboard(userId: string, field: keyof DashboardBootstrap): boolean | null {
  if (!cachedDashboard || cachedDashboard.userId !== userId) {
    cachedDashboard = null;
    return null;
  }
  const value = cachedDashboard[field];
  cachedDashboard[field] = null;
  return value;
}

/**
 * TC-1441: takes the preloaded active export once for `userId`: the export (or null for none) with the local time it
 * was read, or undefined when it was not preloaded (or already taken), so the banner asks the API.
 */
export function takeBootstrapActiveExport(userId: string): { activeExport: ActiveExport | null; readAt: number } | undefined {
  const cached = cachedActiveExport;
  cachedActiveExport = null;
  if (!cached || cached.userId !== userId) return undefined;
  return { activeExport: cached.activeExport, readAt: cached.readAt };
}

export function clearBootstrapKeys(): void {
  cachedKeys = null;
  cachedDashboard = null;
}

export function resetAccountBootstrapForTests(): void {
  initialConsumed = false;
  cachedKeys = null;
  cachedDashboard = null;
  cachedActiveExport = null;
  (globalThis as BootstrapGlobal).__openkeyBootstrap = undefined;
}
