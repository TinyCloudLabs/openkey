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

export interface IosBrowserEnv {
  userAgent?: string;
  /** `navigator.maxTouchPoints`: an iPad asking for the desktop site reports a Mac user agent with touch. */
  maxTouchPoints?: number;
  /** `navigator.standalone`: true for a page saved to the Home Screen, which is not an app's built-in browser. */
  standalone?: boolean;
}

const IOS_DEVICE_RE = /\b(iPhone|iPad|iPod)\b/;
const MAC_RE = /\bMacintosh\b/;
// Apps that open links in their own built-in browser and say so in the user agent.
const IN_APP_MARKER_RE = /\b(FBAN|FBAV|FB_IAB|FBIOS|Instagram|LinkedInApp|Twitter|TwitterAndroid|Line\/|MicroMessenger|GSA\/|Snapchat|Pinterest|musical_ly|BytedanceWebview|TikTok|Discord|Slack|WhatsApp)/;
// Safari and the full browsers built on it (Chrome, Firefox, Edge, Opera, DuckDuckGo) carry a `Safari/` token; an
// app's built-in browser usually leaves it out.
const SAFARI_TOKEN_RE = /\bSafari\//;

/**
 * True when this page runs in an iOS app's built-in browser rather than Safari or another full browser. Passkeys there
 * may be unavailable, so the screen suggests opening the page in Safari. This only chooses words to show; it never
 * decides whether a passkey is asked for.
 */
export function isIosInAppBrowser(env?: IosBrowserEnv): boolean {
  const nav = typeof navigator === 'undefined' ? undefined : navigator as Navigator & { standalone?: boolean };
  const userAgent = env?.userAgent ?? nav?.userAgent ?? '';
  const maxTouchPoints = env?.maxTouchPoints ?? nav?.maxTouchPoints ?? 0;
  const standalone = env?.standalone ?? nav?.standalone === true;
  const ios = IOS_DEVICE_RE.test(userAgent) || (MAC_RE.test(userAgent) && maxTouchPoints > 1);
  if (!ios || standalone) return false;
  return IN_APP_MARKER_RE.test(userAgent) || !SAFARI_TOKEN_RE.test(userAgent);
}
