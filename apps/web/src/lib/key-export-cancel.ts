// TC-1441: the page behind a key export alert's cancel link. The token travels in the URL fragment, which no server,
// proxy log or Referer ever sees. Loading the page changes nothing (mail scanners prefetch links): it only reads the
// token's status, and cancelling or freezing takes an explicit button press, sent as a POST.

const TOKEN = /^[A-Za-z0-9_-]{43}$/;

/** The cancel token in `#token=…`, or null. */
export function cancelTokenFromHash(hash: string): string | null {
  const params = new URLSearchParams(hash.startsWith('#') ? hash.slice(1) : hash);
  const token = params.get('token');
  return token && TOKEN.test(token) ? token : null;
}

export type CancelTokenStatus =
  | { valid: true; active: boolean; status: string; maskedAddress: string; unlockAt: string }
  | { valid: false };

export type CancelAction = 'cancel' | 'cancel_and_lock_account';
export type CancelOutcome = { ok: true; locked: boolean; cancelled: boolean } | { ok: false; reason: 'invalid' | 'busy' | 'failed' };

type Fetch = (input: string, init: RequestInit) => Promise<Response>;

const post = (fetcher: Fetch, apiUrl: string, path: string, body: unknown) => fetcher(`${apiUrl}${path}`, {
  method: 'POST',
  // No cookie: the link works for someone signed out, on any device.
  credentials: 'omit',
  referrerPolicy: 'no-referrer',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});

export async function inspectCancelToken(token: string, apiUrl = '', fetcher: Fetch = fetch): Promise<CancelTokenStatus> {
  try {
    const response = await post(fetcher, apiUrl, '/api/key-exports/cancel-token/inspect', { token });
    const body = await response.json().catch(() => null) as CancelTokenStatus | null;
    return response.ok && body?.valid === true ? body : { valid: false };
  } catch {
    return { valid: false };
  }
}

export async function cancelWithToken(token: string, action: CancelAction, apiUrl = '', fetcher: Fetch = fetch): Promise<CancelOutcome> {
  try {
    const response = await post(fetcher, apiUrl, '/api/key-exports/cancel-by-token', { token, action });
    if (response.status === 429) return { ok: false, reason: 'busy' };
    const body = await response.json().catch(() => null) as { valid?: boolean; locked?: boolean; cancelled?: boolean } | null;
    if (!response.ok) return { ok: false, reason: 'failed' };
    if (body?.valid !== true) return { ok: false, reason: 'invalid' };
    return { ok: true, locked: body.locked === true, cancelled: body.cancelled === true };
  } catch {
    return { ok: false, reason: 'failed' };
  }
}
