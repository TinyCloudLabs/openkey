// Clients that cannot use WebAuthn (for example an ad-hoc-signed desktop
// webview or Electron runtime) open OpenKey with `passkeys=false` or run in an
// environment without WebAuthn passkey support. Any other value, or no
// parameter, means URL-level support is enabled and runtime detection applies.

export const PASSKEYS_UNSUPPORTED_PARAM = 'passkeys';

const ELECTRON_UA_RE = /\bElectron\/\d/i;

export interface PasskeyRuntimeEnv {
  userAgent?: string;
  electronVersion?: string;
  hasPublicKeyCredential?: boolean;
  hasCredentialsGet?: boolean;
}

export function passkeysSupportedFromParams(params: URLSearchParams): boolean {
  return params.get(PASSKEYS_UNSUPPORTED_PARAM) !== 'false';
}

/**
 * Intentional behavior: returns `false` when the client runtime does not support
 * WebAuthn passkeys (explicit `passkeys=false` URL parameter, Electron runtime,
 * or missing WebAuthn APIs). Authorization approval screens use this so approvals
 * in unsupported runtimes proceed using the authenticated session without an
 * extra passkey prompt.
 */
export function passkeysSupportedInRuntime(
  params?: URLSearchParams | null,
  env?: PasskeyRuntimeEnv,
): boolean {
  const searchParams = params ?? (typeof window !== 'undefined' && window.location?.search
    ? new URLSearchParams(window.location.search)
    : null);
  if (searchParams && !passkeysSupportedFromParams(searchParams)) return false;

  // During SSR (no window and no explicit test environment), rely on the URL flag alone.
  if (!env && typeof window === 'undefined') return true;

  const userAgent = env?.userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent : '');
  if (ELECTRON_UA_RE.test(userAgent)) return false;

  const electronVersion = env?.electronVersion
    ?? (globalThis as { process?: { versions?: { electron?: string } } }).process?.versions?.electron;
  if (typeof electronVersion === 'string' && electronVersion.length > 0) return false;

  const hasPublicKeyCredential = env?.hasPublicKeyCredential
    ?? (typeof PublicKeyCredential !== 'undefined');
  if (!hasPublicKeyCredential) return false;

  const hasCredentialsGet = env?.hasCredentialsGet
    ?? (typeof navigator !== 'undefined' && typeof navigator.credentials?.get === 'function');
  if (!hasCredentialsGet) return false;

  return true;
}

/** Appends `passkeys=false` to an OpenKey-relative URL when passkeys are unsupported. */
export function withPasskeysFlag(path: string, passkeysSupported: boolean): string {
  if (passkeysSupported) return path;
  return `${path}${path.includes('?') ? '&' : '?'}${PASSKEYS_UNSUPPORTED_PARAM}=false`;
}
