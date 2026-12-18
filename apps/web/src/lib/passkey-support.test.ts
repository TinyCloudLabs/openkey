// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { isIosInAppBrowser, passkeysSupportedFromParams, passkeysSupportedInRuntime, withPasskeysFlag } from './passkey-support';

describe('passkeysSupportedFromParams', () => {
  test('defaults to supported when the parameter is absent', () => {
    expect(passkeysSupportedFromParams(new URLSearchParams('origin=https%3A%2F%2Fapp.test'))).toBe(true);
  });

  test('is unsupported only for passkeys=false', () => {
    expect(passkeysSupportedFromParams(new URLSearchParams('passkeys=false'))).toBe(false);
    expect(passkeysSupportedFromParams(new URLSearchParams('passkeys=true'))).toBe(true);
    expect(passkeysSupportedFromParams(new URLSearchParams('passkeys='))).toBe(true);
  });
});

describe('passkeysSupportedInRuntime', () => {
  const supportedBrowser = {
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36',
    electronVersion: '',
    hasPublicKeyCredential: true,
    hasCredentialsGet: true,
  };

  test('returns true in a standard WebAuthn-capable browser', () => {
    expect(passkeysSupportedInRuntime(new URLSearchParams('origin=https%3A%2F%2Fapp.test'), supportedBrowser)).toBe(true);
  });

  test('returns false when passkeys=false is in the URL', () => {
    expect(passkeysSupportedInRuntime(new URLSearchParams('passkeys=false'), supportedBrowser)).toBe(false);
  });

  test('returns false in Electron via userAgent or process.versions.electron', () => {
    expect(passkeysSupportedInRuntime(new URLSearchParams(), {
      ...supportedBrowser,
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0.0.0 Electron/33.2.0 Safari/537.36',
    })).toBe(false);
    expect(passkeysSupportedInRuntime(new URLSearchParams(), {
      ...supportedBrowser,
      electronVersion: '33.2.0',
    })).toBe(false);
  });

  test('returns false when WebAuthn APIs are missing', () => {
    expect(passkeysSupportedInRuntime(new URLSearchParams(), {
      ...supportedBrowser,
      hasPublicKeyCredential: false,
    })).toBe(false);
    expect(passkeysSupportedInRuntime(new URLSearchParams(), {
      ...supportedBrowser,
      hasCredentialsGet: false,
    })).toBe(false);
  });
});

describe('withPasskeysFlag', () => {
  test('leaves the URL unchanged when passkeys are supported', () => {
    expect(withPasskeysFlag('/auth/login?redirect=%2Fx', true)).toBe('/auth/login?redirect=%2Fx');
  });

  test('appends the flag when passkeys are unsupported', () => {
    expect(withPasskeysFlag('/auth/login?redirect=%2Fx', false)).toBe('/auth/login?redirect=%2Fx&passkeys=false');
    expect(withPasskeysFlag('/auth/login', false)).toBe('/auth/login?passkeys=false');
  });
});

describe('isIosInAppBrowser', () => {
  const iphone = (tail: string) =>
    `Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) ${tail}`;
  const env = (userAgent: string, extra: { maxTouchPoints?: number; standalone?: boolean } = {}) =>
    ({ userAgent, maxTouchPoints: 0, standalone: false, ...extra });

  test('Safari and the full browsers on iOS are not built-in browsers', () => {
    expect(isIosInAppBrowser(env(iphone('Version/18.1 Mobile/15E148 Safari/604.1')))).toBe(false);
    expect(isIosInAppBrowser(env(iphone('CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1')))).toBe(false);
    expect(isIosInAppBrowser(env(iphone('FxiOS/133.0 Mobile/15E148 Safari/605.1.15')))).toBe(false);
    expect(isIosInAppBrowser(env(iphone('EdgiOS/131.0.2903.68 Version/18.0 Mobile/15E148 Safari/604.1')))).toBe(false);
  });

  test('apps that name themselves in the user agent are built-in browsers', () => {
    expect(isIosInAppBrowser(env(iphone('Mobile/15E148 [FBAN/FBIOS;FBAV/490.0.0.0;FBBV/1]')))).toBe(true);
    expect(isIosInAppBrowser(env(iphone('Mobile/15E148 Instagram 360.0.0.0 (iPhone15,2; iOS 18_1)')))).toBe(true);
    expect(isIosInAppBrowser(env(iphone('GSA/350.0.0 Mobile/15E148 Safari/604.1')))).toBe(true);
    expect(isIosInAppBrowser(env(iphone('Mobile/15E148 LinkedInApp/9.30')))).toBe(true);
  });

  test('a web view without the Safari token is a built-in browser', () => {
    expect(isIosInAppBrowser(env(iphone('Mobile/15E148')))).toBe(true);
  });

  test('an iPad asking for the desktop site is recognised by touch', () => {
    const desktopIpad = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)';
    expect(isIosInAppBrowser(env(`${desktopIpad} Version/18.1 Safari/605.1.15`, { maxTouchPoints: 5 }))).toBe(false);
    expect(isIosInAppBrowser(env(desktopIpad, { maxTouchPoints: 5 }))).toBe(true);
    // The same user agent on a Mac without touch is a desktop browser.
    expect(isIosInAppBrowser(env(desktopIpad, { maxTouchPoints: 0 }))).toBe(false);
  });

  test('a page saved to the Home Screen is not a built-in browser', () => {
    expect(isIosInAppBrowser(env(iphone('Mobile/15E148'), { standalone: true }))).toBe(false);
  });

  test('Android and desktop browsers are never iOS built-in browsers', () => {
    expect(isIosInAppBrowser(env('Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'))).toBe(false);
    expect(isIosInAppBrowser(env('Mozilla/5.0 (Linux; Android 15; Pixel 9; wv) AppleWebKit/537.36 Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/490.0.0.0;]'))).toBe(false);
    expect(isIosInAppBrowser(env('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'))).toBe(false);
  });
});
