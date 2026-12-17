// Which OpenKey pages may be shown inside another page's frame. The login page and the account setup page open in
// their own window; a page that frames them could lay its own elements over their buttons, so they refuse every
// parent. The sign pages, the embedded account setup hand-off and every other page are not listed and keep their
// headers.

// TC-1441: key export pages (the export ceremony, the email cancel link, and the settings where factors are
// managed) refuse every parent too, so no frame can steer a click onto Export, Claim or Freeze.
const UNFRAMEABLE_PATHS: Record<string, true> = {
  '/auth/login': true,
  '/widget/account-setup': true,
  '/widget/space-register': true,
  '/export/cancel': true,
  '/dashboard/settings': true,
};
const UNFRAMEABLE_PATTERNS: readonly RegExp[] = [
  /^\/dashboard\/keys\/[^/]+\/export$/,
  // The biometric consent page: its Allow button is never shown inside another site's frame.
  /^\/biometrics\/consent-link\/[^/]+$/,
  /^\/a\/bcl_[^/]+$/,
];

/** The `Content-Security-Policy` value that forbids framing for this path, or null when the page's headers are left as they are. */
export function framePolicyFor(pathname: string): string | null {
  const trimmed = pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
  // Match the path the router sees: each segment percent-decoded (an undecodable path is treated as unframeable).
  let path: string;
  try {
    path = trimmed.split('/').map((segment) => decodeURIComponent(segment)).join('/');
  } catch {
    return "frame-ancestors 'none'";
  }
  return Object.hasOwn(UNFRAMEABLE_PATHS, path) || UNFRAMEABLE_PATTERNS.some((pattern) => pattern.test(path))
    ? "frame-ancestors 'none'" : null;
}

/**
 * The response with the frame policy added for the pages above. The policy joins any `Content-Security-Policy` the
 * response already has; a response's own headers can be read-only, so the result is a new response.
 */
export function withFramePolicy(response: Response, pathname: string): Response {
  const policy = framePolicyFor(pathname);
  if (policy === null) return response;
  const headers = new Headers(response.headers);
  headers.append('content-security-policy', policy);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
