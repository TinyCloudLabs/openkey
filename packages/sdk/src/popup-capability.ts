// Detects when a popup cannot work, so flows fail fast instead of waiting on
// a window that will never answer (embedded app WebViews cannot open popups).

export interface PopupError {
  code: 'POPUP_BLOCKED';
  message: string;
  /** Set when the popup is unavailable because the page runs in an embedded app WebView. */
  reason?: 'embedded-webview';
}

type PopupEnvironment = {
  Capacitor?: { isNativePlatform?: () => boolean };
  ReactNativeWebView?: unknown;
  navigator?: { userAgent?: string; userActivation?: { isActive?: boolean } };
};

/**
 * Whether the browser currently has an active transient user gesture for `window.open`.
 * Returns `false` only when `navigator.userActivation.isActive` is explicitly `false`
 * (meaning `window.open` would be blocked and trigger a browser popup-blocked warning);
 * returns `true` when active or when the User Activation API is unavailable.
 */
export function hasTransientUserActivation(env?: PopupEnvironment): boolean {
  const target = env ?? (typeof window === 'undefined' ? undefined : (window as unknown as PopupEnvironment));
  const activation = target?.navigator?.userActivation;
  if (!activation || typeof activation.isActive !== 'boolean') return true;
  return activation.isActive;
}

/** True inside a known embedded app WebView, where `window.open` cannot show a popup. */
export function isEmbeddedAppWebView(env?: PopupEnvironment): boolean {
  const target = env ?? (typeof window === 'undefined' ? undefined : (window as unknown as PopupEnvironment));
  if (!target) return false;

  if (target.Capacitor?.isNativePlatform?.() === true) return true;
  if (target.ReactNativeWebView) return true;

  const userAgent = target.navigator?.userAgent ?? '';
  // Known limitation: a WKWebView in iPadOS desktop content mode can report a
  // Macintosh UA that includes `Safari/`, which this heuristic cannot tell apart
  // from real Safari. Capacitor and React Native are still caught by the
  // capability checks above, and `isUsablePopup` still fails fast when
  // `window.open` returns null or a closed window.
  // Android WebView adds a `wv` token to the platform comment.
  if (/\bAndroid\b[^)]*;\s*wv\b/.test(userAgent)) return true;
  // iOS WKWebView sends an Apple WebKit UA without the `Safari/` token that
  // Safari and the iOS browsers built on WebKit (Chrome, Firefox, Edge) add.
  if (/\b(iPhone|iPad|iPod)\b/.test(userAgent) && /AppleWebKit/.test(userAgent) && !/Safari\//.test(userAgent)) {
    return true;
  }
  return false;
}

/** `window.open` returns null when blocked, and can return an already-closed window. */
export function isUsablePopup(popup: Window | null | undefined): popup is Window {
  return !!popup && popup.closed !== true;
}

export function popupUnavailableError(embeddedWebView: boolean): PopupError {
  if (embeddedWebView) {
    return {
      code: 'POPUP_BLOCKED',
      message: 'Popups are not available in this embedded app WebView. Make sure the OpenKey host is allowed by frame-src, or use native sign-in.',
      reason: 'embedded-webview',
    };
  }
  return { code: 'POPUP_BLOCKED', message: 'Popup was blocked. Please allow popups for this site.' };
}
