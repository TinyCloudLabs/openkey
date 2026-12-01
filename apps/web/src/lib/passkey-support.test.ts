// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { passkeySignInSupported, passkeysSupportedFromParams, passkeysSupportedInRuntime, withPasskeysFlag } from './passkey-support';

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
    expect(passkeysSupportedInRuntime(supportedBrowser)).toBe(true);
  });

  test('ignores passkeys=false in the page URL', () => {
    const original = Object.getOwnPropertyDescriptor(globalThis, 'window');
    Object.defineProperty(globalThis, 'window', {
      value: { location: { search: '?passkeys=false' } },
      configurable: true,
    });
    try {
      expect(passkeysSupportedInRuntime(supportedBrowser)).toBe(true);
    } finally {
      if (original) Object.defineProperty(globalThis, 'window', original);
      else delete (globalThis as { window?: unknown }).window;
    }
  });

  test('returns false in Electron via userAgent or process.versions.electron', () => {
    expect(passkeysSupportedInRuntime({
      ...supportedBrowser,
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0.0.0 Electron/33.2.0 Safari/537.36',
    })).toBe(false);
    expect(passkeysSupportedInRuntime({
      ...supportedBrowser,
      electronVersion: '33.2.0',
    })).toBe(false);
  });

  test('returns false for the ExoDesktop user-agent token with a version, and true for the bare text', () => {
    expect(passkeysSupportedInRuntime({
      ...supportedBrowser,
      userAgent: `${supportedBrowser.userAgent} ExoDesktop/1.2.3`,
    })).toBe(false);
    expect(passkeysSupportedInRuntime({
      ...supportedBrowser,
      userAgent: `${supportedBrowser.userAgent} ExoDesktop`,
    })).toBe(true);
    expect(passkeysSupportedInRuntime({
      ...supportedBrowser,
      userAgent: `${supportedBrowser.userAgent} ExoDesktop/beta`,
    })).toBe(true);
  });

  test('returns false when WebAuthn APIs are missing', () => {
    expect(passkeysSupportedInRuntime({
      ...supportedBrowser,
      hasPublicKeyCredential: false,
    })).toBe(false);
    expect(passkeysSupportedInRuntime({
      ...supportedBrowser,
      hasCredentialsGet: false,
    })).toBe(false);
  });
});

describe('passkeySignInSupported', () => {
  const supportedBrowser = {
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36',
    electronVersion: '',
    hasPublicKeyCredential: true,
    hasCredentialsGet: true,
  };

  test('hides the sign-in offer when the URL carries passkeys=false', () => {
    expect(passkeySignInSupported(new URLSearchParams('passkeys=false'), supportedBrowser)).toBe(false);
  });

  test('offers passkey sign-in in a capable runtime without the parameter', () => {
    expect(passkeySignInSupported(new URLSearchParams(), supportedBrowser)).toBe(true);
  });

  test('hides the sign-in offer in an unsupported runtime', () => {
    expect(passkeySignInSupported(new URLSearchParams(), { ...supportedBrowser, hasPublicKeyCredential: false })).toBe(false);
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
