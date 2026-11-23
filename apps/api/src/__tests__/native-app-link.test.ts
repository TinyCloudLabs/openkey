import { describe, expect, test } from 'bun:test';
import { NATIVE_APP_LINK_CLIENTS, isNativeAppLinkPair } from '../services/native-delegation/native-app-link';
import {
  STORED_PROVISION_AUTHORITIES,
  mayProvision,
  nativeClientProvisionAuthority,
  storedProvisionAuthority,
} from '../services/provision-authority';

const clientId = 'ok_e1d13d0b220379f37a553aa0391d28a4';
const appLink = 'https://tinycloud.one/openkey/callback';
const custom = 'xyz.tinycloud.exo://openkey/callback';

const nearMisses: [string, string][] = [
  ['plain http', 'http://tinycloud.one/openkey/callback'],
  ['another host', 'https://app.tinycloud.one/openkey/callback'],
  ['a look-alike host', 'https://tinycloud.one.example.test/openkey/callback'],
  ['a host with user info', 'https://tinycloud.one@example.test/openkey/callback'],
  ['another path', 'https://tinycloud.one/callback'],
  ['a longer path', 'https://tinycloud.one/openkey/callback/more'],
  ['a trailing slash', `${appLink}/`],
  ['a query', `${appLink}?x=1`],
  ['an empty query', `${appLink}?`],
  ['a fragment', `${appLink}#x`],
  ['a port', 'https://tinycloud.one:8443/openkey/callback'],
  ['the default port', 'https://tinycloud.one:443/openkey/callback'],
  ['an upper-case host', 'https://TINYCLOUD.ONE/openkey/callback'],
  ['an upper-case scheme', 'HTTPS://tinycloud.one/openkey/callback'],
  ['an upper-case path', 'https://tinycloud.one/OpenKey/callback'],
  ['surrounding space', ` ${appLink}`],
  ['an empty string', ''],
];

describe('the app-link pair of the first-party native client', () => {
  test('is the one exact pair and the private-use scheme pair is not in it', () => {
    expect(NATIVE_APP_LINK_CLIENTS).toEqual([{ clientId, redirectUri: appLink }]);
  });

  test('matches the exact client id with the exact https redirect URI', () => {
    expect(isNativeAppLinkPair(clientId, appLink)).toBe(true);
    expect(mayProvision(nativeClientProvisionAuthority(clientId, appLink))).toBe(true);
  });

  test.each(nearMisses)('does not match the first-party client id with %s', (_name, redirect) => {
    expect(isNativeAppLinkPair(clientId, redirect)).toBe(false);
    expect(mayProvision(nativeClientProvisionAuthority(clientId, redirect))).toBe(false);
  });

  test('does not match the https redirect URI with another client id or none', () => {
    for (const other of ['ok_other', `${clientId}x`, ` ${clientId}`, clientId.toUpperCase(), '', undefined, null]) {
      expect(isNativeAppLinkPair(other, appLink)).toBe(false);
      expect(mayProvision(nativeClientProvisionAuthority(other, appLink))).toBe(false);
    }
    expect(isNativeAppLinkPair(clientId, undefined)).toBe(false);
    expect(isNativeAppLinkPair(clientId, null)).toBe(false);
  });

  test('does not match a non-string value that stringifies to the redirect URI', () => {
    expect(mayProvision(nativeClientProvisionAuthority(clientId, { toString: () => appLink } as never))).toBe(false);
    expect(mayProvision(nativeClientProvisionAuthority(clientId, [appLink] as never))).toBe(false);
  });

  test('leaves the private-use scheme pair provisioning as it was', () => {
    expect(isNativeAppLinkPair(clientId, custom)).toBe(false);
    expect(mayProvision(nativeClientProvisionAuthority(clientId, custom))).toBe(true);
    expect(mayProvision(nativeClientProvisionAuthority('ok_other', custom))).toBe(false);
  });

  test('is stored as the same first-party native authority, which is already in the stored set', () => {
    expect(storedProvisionAuthority(nativeClientProvisionAuthority(clientId, appLink))).toBe('first-party-native-client');
    expect(storedProvisionAuthority(nativeClientProvisionAuthority(clientId, custom))).toBe('first-party-native-client');
    expect(STORED_PROVISION_AUTHORITIES).toContain('first-party-native-client');
    expect(storedProvisionAuthority(nativeClientProvisionAuthority(clientId, `${appLink}/`))).toBeNull();
  });
});
