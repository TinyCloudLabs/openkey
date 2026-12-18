// The SDK, the widget and the API read a requirement's domains with the same DNS name rule.
import { describe, expect, test } from 'bun:test';
import {
  PRESENT_CREDENTIAL_PROFILE,
  PRESENT_CREDENTIAL_VCT,
  checkedRequirement,
  presentCredentialIssuerSet,
} from '../services/present-credential';

// Loaded by path: the API's typecheck covers its own sources only.
const domainRule = async (path: string) =>
  ((await import(new URL(path, import.meta.url).href)) as { PRESENT_CREDENTIAL_DOMAIN: RegExp }).PRESENT_CREDENTIAL_DOMAIN;
const SDK_DOMAIN = await domainRule('../../../../packages/sdk/src/present-credential.ts');
const WEB_DOMAIN = await domainRule('../../../web/src/lib/present-credential.ts');

const ACCEPTED = [
  'acme.com', 'mail.acme.co.uk', 'xn--bcher-kva.example', 'a1.b2.io', '0.example', 'x-y.example',
  `${'a'.repeat(63)}.com`,
];
const REFUSED = [
  '', 'acme', 'acme.123', 'acme.c', 'acme.1a', 'Acme.com', 'ACME.COM', '-acme.com', 'acme-.com', 'acme.com-',
  'acme..com', '.acme.com', 'acme.com.', 'ac_me.com', 'acme .com', `${'a'.repeat(64)}.com`, `${'a.'.repeat(126)}com`,
];

function apiAccepts(domain: string): boolean {
  try {
    checkedRequirement({
      kind: 'emailDomain', profile: PRESENT_CREDENTIAL_PROFILE, vct: PRESENT_CREDENTIAL_VCT, domains: [domain],
      discloseClaims: ['emailDomain'], acceptedIssuers: [{ issuerDid: 'did:web:issuer.credentials.org' }],
    }, presentCredentialIssuerSet());
    return true;
  } catch {
    return false;
  }
}

describe('present credential domain rule', () => {
  test('the SDK, the widget and the API accept the same domains', () => {
    for (const domain of ACCEPTED) {
      expect({ domain, sdk: SDK_DOMAIN.test(domain), web: WEB_DOMAIN.test(domain), api: apiAccepts(domain) })
        .toEqual({ domain, sdk: true, web: true, api: true });
    }
  });

  test('the SDK, the widget and the API refuse the same domains', () => {
    for (const domain of REFUSED) {
      expect({ domain, sdk: SDK_DOMAIN.test(domain), web: WEB_DOMAIN.test(domain), api: apiAccepts(domain) })
        .toEqual({ domain, sdk: false, web: false, api: false });
    }
  });

  test('one rule, written once per package', () => {
    expect(SDK_DOMAIN.source).toBe(WEB_DOMAIN.source);
  });
});
