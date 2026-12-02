// Clients that cannot use WebAuthn (for example an ad-hoc-signed desktop
// webview or Electron runtime) open OpenKey with `passkeys=false` or run in an
// environment without WebAuthn passkey support. Sign-in pages read the URL
// parameter to hide the passkey sign-in offer. Approval decisions read only the
// runtime.

export const PASSKEYS_UNSUPPORTED_PARAM = 'passkeys';

// Electron and the desktop app (`ExoDesktop/<digits>`) put these tokens in the user agent of their webview.
const DESKTOP_RUNTIME_UA_RE = /\b(?:Electron|ExoDesktop)\/\d/i;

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
 * Whether this runtime can use WebAuthn passkeys, from what the runtime itself reports: the user agent,
 * `process.versions.electron` and the WebAuthn APIs. The desktop app sets its own token (`ExoDesktop/<digits>`) in
 * the user agent of its webview, and a page cannot change the user agent of the viewer's webview. The page URL plays
 * no part, so this is the check for the approval decision (whether to ask for a passkey, send `passkeyUnsupported`,
 * or hold a cover to its visibility
 * check). During SSR, with no window and no explicit environment, it reports support.
 */
export function passkeysSupportedInRuntime(env?: PasskeyRuntimeEnv): boolean {
  if (!env && typeof window === 'undefined') return true;

  const userAgent = env?.userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent : '');
  if (DESKTOP_RUNTIME_UA_RE.test(userAgent)) return false;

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

/**
 * Whether a page offers passkey sign-in: the runtime supports passkeys and the URL does not carry `passkeys=false`.
 * Sign-in offers use this to hide the passkey option; approval decisions use `passkeysSupportedInRuntime`.
 */
export function passkeySignInSupported(params: URLSearchParams, env?: PasskeyRuntimeEnv): boolean {
  return passkeysSupportedFromParams(params) && passkeysSupportedInRuntime(env);
}

/** Appends `passkeys=false` to an OpenKey-relative URL when passkeys are unsupported. */
export function withPasskeysFlag(path: string, passkeysSupported: boolean): string {
  if (passkeysSupported) return path;
  return `${path}${path.includes('?') ? '&' : '?'}${PASSKEYS_UNSUPPORTED_PARAM}=false`;
}
