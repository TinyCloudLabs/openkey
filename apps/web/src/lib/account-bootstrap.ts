import type { EthereumKey } from './api';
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
    };

type BootstrapGlobal = typeof globalThis & {
  __openkeyBootstrap?: Promise<Response | null>;
};

let initialConsumed = false;
let cachedKeys: { userId: string; keys: EthereumKey[] } | null = null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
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

  if (raw.terms.requiresAcceptance) {
    if (raw.keys !== null) return null;
    return {
      authenticated: true,
      session: raw.session as unknown as AccountBootstrapSession,
      terms: raw.terms as unknown as TermsStatus,
      keys: null,
    };
  }

  if (!Array.isArray(raw.keys)) return null;
  return {
    authenticated: true,
    session: raw.session as unknown as AccountBootstrapSession,
    terms: raw.terms as unknown as TermsStatus,
    keys: raw.keys as EthereumKey[],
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
      return { hit: false };
    }
    const contentType = response.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      cachedKeys = null;
      return { hit: false };
    }
    const parsed = parseAccountBootstrapPayload(await response.json().catch(() => null));
    if (!parsed) {
      cachedKeys = null;
      return { hit: false };
    }

    if (!parsed.authenticated) {
      cachedKeys = null;
      seedTerms(null, null);
      return { hit: true, session: null };
    }

    const userId = parsed.session.user.id;
    seedTerms(userId, parsed.terms);
    cachedKeys = !parsed.terms.requiresAcceptance && parsed.keys !== null ? { userId, keys: parsed.keys } : null;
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

export function clearBootstrapKeys(): void {
  cachedKeys = null;
}

export function resetAccountBootstrapForTests(): void {
  initialConsumed = false;
  cachedKeys = null;
  (globalThis as BootstrapGlobal).__openkeyBootstrap = undefined;
}
