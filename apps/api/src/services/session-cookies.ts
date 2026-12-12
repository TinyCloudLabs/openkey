import type { Context } from 'hono';

/**
 * Returns Set-Cookie headers emitted by a Better Auth session read only when the
 * request did not authenticate via an Authorization header. Bearer requests
 * (such as embedded iframes) refresh their session row in the database without
 * overwriting the browser's top-level cookie jar.
 */
export function extractCookieSessionSetCookies(
  requestHeaders: Headers,
  responseHeaders?: Headers,
): string[] {
  if (requestHeaders.get('authorization')) return [];
  return responseHeaders?.getSetCookie?.() ?? [];
}

/**
 * Extracts only the Better Auth session token Set-Cookie headers from an internal
 * auth response, excluding transient ceremony/challenge cookies.
 */
export function extractSessionSetCookies(headers?: Headers): string[] {
  const cookies = headers?.getSetCookie?.() ?? [];
  return cookies.filter((cookie) => /^(?:__Secure-|__Host-)?better-auth\.session_token=/.test(cookie));
}

/** Appends Set-Cookie headers onto the current Hono context. */
export function attachSetCookies(c: Context, cookies?: readonly string[]): void {
  if (!cookies || cookies.length === 0) return;
  for (const cookie of cookies) {
    c.header('Set-Cookie', cookie, { append: true });
  }
}

/**
 * Ensures cookies attached before `next()` remain present even when a handler
 * replaces `c.res` with a raw `Response` that bypasses Hono's context headers.
 */
export function ensureSetCookiesOnResponse(c: Context, cookies?: readonly string[]): void {
  if (!cookies || cookies.length === 0 || !c.res) return;
  const existing = new Set(c.res.headers.getSetCookie?.() ?? []);
  const missing = cookies.filter((cookie) => !existing.has(cookie));
  if (missing.length === 0) return;
  try {
    for (const cookie of missing) {
      c.res.headers.append('set-cookie', cookie);
    }
  } catch {
    const headers = new Headers(c.res.headers);
    for (const cookie of missing) {
      headers.append('set-cookie', cookie);
    }
    c.res = new Response(c.res.body, {
      status: c.res.status,
      statusText: c.res.statusText,
      headers,
    });
  }
}
