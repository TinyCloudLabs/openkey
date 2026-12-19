// Whether this window can show a passkey prompt. Some desktop app windows (for example Electron, the TinyCloud One
// desktop webview, or a webview without WebAuthn) cannot. This is only a hint for the screen: when a passkey is needed
// there, the screen offers to confirm with an email code or a phone instead. It never decides whether a passkey is asked for.

// The TinyCloud One desktop app sets an `ExoDesktop/<version>` token in its webview user agent. That webview exposes
// the WebAuthn APIs but cannot complete a passkey prompt, so the API check alone would say yes.
const DESKTOP_APP_UA_RE = /\b(?:Electron|ExoDesktop)\/\d/i;

export interface PasskeyRuntimeEnv {
  userAgent?: string;
  electronVersion?: string;
  hasPublicKeyCredential?: boolean;
  hasCredentialsGet?: boolean;
}

/** False when this window has no passkey prompt (an Electron or TinyCloud One desktop window, or no WebAuthn APIs). True during SSR. */
export function passkeysSupportedInRuntime(env?: PasskeyRuntimeEnv): boolean {
  if (!env && typeof window === 'undefined') return true;

  const userAgent = env?.userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent : '');
  if (DESKTOP_APP_UA_RE.test(userAgent)) return false;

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
