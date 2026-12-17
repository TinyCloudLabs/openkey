import type { EthereumKey } from './api';
import { parseAccountBootstrapPayload } from './account-bootstrap';
import { API_BASE } from './auth-client';
import { checkTerms, TERMS_CHECK_TIMEOUT_MS, type TermsCheck } from './terms';

/**
 * The embedded connect frame's first read: its own session token asks `GET /api/account/bootstrap` for the Terms
 * status and, only for an account that owes nothing, its active keys, in one request. The token goes only in this
 * frame's `Authorization` header (cookies omitted); the result answers the frame's Terms gate, and the keys wait
 * here for the picker, tagged with the token that read them.
 *
 * The top-level window's `<head>` preload (`account-bootstrap.ts`, cookie session) is a separate flow.
 */

let generation = 0;
let held: { token: string; keys: EthereumKey[] } | null = null;

/**
 * Reads the bootstrap for `token`. `null` means the answer could not be used (an unexpected status or shape), and the
 * caller reads the Terms on their own as before. A request that fails or has no answer within the deadline is a
 * failed check (Try again), the same as the Terms read.
 */
export async function readEmbedBootstrap(
  token: string,
  fetchImpl: typeof fetch = fetch,
  timeoutMs = TERMS_CHECK_TIMEOUT_MS,
): Promise<TermsCheck | null> {
  const run = ++generation;
  held = null;
  const signal = AbortSignal.timeout(timeoutMs);
  let response: Response;
  let body: unknown;
  try {
    // No `cache` option: the API answers `Cache-Control: no-store` itself, and a `no-store` request would skip the
    // browser's CORS preflight cache, so every frame load would pay an extra OPTIONS round trip (as `/api/keys` and
    // `/api/account/terms` do not).
    response = await fetchImpl(`${API_BASE}/api/account/bootstrap`, {
      credentials: 'omit',
      headers: { Accept: 'application/json', Authorization: `Bearer ${token}` },
      signal,
    });
    if (run !== generation) return { state: 'failed' };
    if (response.status === 401) return { state: 'signed-out' };
    if (!response.ok) return null;
    body = await response.json();
    if (run !== generation) return { state: 'failed' };
  } catch {
    return signal.aborted || run !== generation ? { state: 'failed' } : null;
  }
  const parsed = parseAccountBootstrapPayload(body);
  if (!parsed) return null;
  if (!parsed.authenticated) return { state: 'signed-out' };
  if (parsed.terms.requiresAcceptance) return { state: 'required', status: parsed.terms };
  // A later read, or a sign-out, since this one started: its keys are not kept.
  if (run === generation && parsed.keys) held = { token, keys: parsed.keys };
  return { state: 'accepted' };
}

/** The frame's Terms check for a new session token: the bootstrap, or the Terms alone when its answer can't be used. */
export function embedBootstrapCheck(token: string): () => Promise<TermsCheck> {
  return async () => (await readEmbedBootstrap(token)) ?? checkTerms();
}

/**
 * The keys the bootstrap read for `token`, once. Any other token (a different session or account) gets null and
 * clears them, so the page lists keys from the API.
 */
export function takeEmbedBootstrapKeys(token: string | null): EthereumKey[] | null {
  const current = held;
  held = null;
  return current && token !== null && current.token === token ? current.keys : null;
}

/** Sign-out or a new sign-in: drop held keys and ignore any read still in flight. */
export function clearEmbedBootstrap(): void {
  generation++;
  held = null;
}
