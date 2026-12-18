// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import type { EthereumKey } from './api';
import {
  PRESENT_CREDENTIAL_PROFILE,
  PRESENT_CREDENTIAL_VCT,
  accountDidOf,
  answeringKey,
  checkEmail,
  checkedPresentRequest,
  checksumAddress,
  cleanCode,
  codeComplete,
  consentLine,
  fromCounterparty,
  heldScreen,
  ownerHintFor,
  ownsSite,
  presentCredentialCopy,
  sharingLabel,
  shortAddress,
  verifiedHost,
  type PresentRequest,
  type PresentRequirement,
  type SavedEmail,
} from './present-credential';

const ISSUERS = [{ issuerDid: 'did:web:issuer.example' }];
const DOMAIN_RULE: PresentRequirement = {
  kind: 'emailDomain', profile: PRESENT_CREDENTIAL_PROFILE, vct: PRESENT_CREDENTIAL_VCT,
  domains: ['acme.com'], discloseClaims: ['emailDomain'], acceptedIssuers: ISSUERS,
};
const EXACT_RULE: PresentRequirement = {
  kind: 'exactEmail', profile: PRESENT_CREDENTIAL_PROFILE, vct: PRESENT_CREDENTIAL_VCT,
  discloseClaims: ['email'], acceptedIssuers: ISSUERS,
};
const ADDRESS = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';

function saved(recordId: string, email: string, issuedAt: string): SavedEmail {
  return { recordId, email, issuedAt, expiresAt: '2027-12-01T00:00:00.000Z' };
}

function request(overrides: Partial<PresentRequest> = {}): PresentRequest {
  return { requirement: DOMAIN_RULE, allowAcquire: true, ...overrides };
}

function key(overrides: Partial<EthereumKey>): EthereumKey {
  return {
    id: 'key-1', address: ADDRESS, publicKey: '0x04', keyIndex: 0, label: 'Main', keyType: 'MANAGED',
    createdAt: '2026-01-01T00:00:00.000Z', isPrimary: false, ...overrides,
  } as EthereumKey;
}

describe('verifiedHost', () => {
  test('takes the host of an https origin', () => {
    expect(verifiedHost('https://shop.example.com')).toBe('shop.example.com');
    expect(verifiedHost('https://shop.example.com:8443')).toBe('shop.example.com:8443');
  });

  test('refuses anything that is not a plain https origin', () => {
    for (const origin of [
      'http://shop.example.com', 'null', '', 'https://shop.example.com/path', 'https://user@shop.example.com',
      'https://Shop.Example.com', 'https://shop.example.com:443', 'javascript:alert(1)', 'https://-bad.example',
    ]) expect(verifiedHost(origin)).toBeNull();
    expect(verifiedHost(null)).toBeNull();
  });
});

describe('fromCounterparty', () => {
  const parent = {} as Window;
  test('only the opening window on the opened-for origin', () => {
    expect(fromCounterparty({ origin: 'https://a.example', source: parent }, 'https://a.example', parent)).toBe(true);
    expect(fromCounterparty({ origin: 'https://b.example', source: parent }, 'https://a.example', parent)).toBe(false);
    expect(fromCounterparty({ origin: 'https://a.example', source: {} as Window }, 'https://a.example', parent)).toBe(false);
    expect(fromCounterparty({ origin: 'https://a.example', source: parent }, null, parent)).toBe(false);
  });
});

describe('checkedPresentRequest', () => {
  const base = { protocolVersion: 1, requirements: [DOMAIN_RULE] };

  test('keeps a valid request, trims and lowercases the email hint, cleans the display name', () => {
    expect(checkedPresentRequest({
      ...base, emailHint: '  Alex@Acme.com ', displayName: '\u202eAcme\u200b Shop ', keyId: 'key-1', allowAcquire: false,
    })).toEqual({
      requirement: DOMAIN_RULE, emailHint: 'alex@acme.com', displayName: 'Acme Shop', keyId: 'key-1', allowAcquire: false,
    });
  });

  test('allowAcquire defaults to true', () => {
    expect(checkedPresentRequest(base)?.allowAcquire).toBe(true);
  });

  test('an owner-only request needs an owner hint', () => {
    expect(checkedPresentRequest({ protocolVersion: 1, requirements: [] })).toBeNull();
    const hint = 'A'.repeat(43);
    expect(checkedPresentRequest({ protocolVersion: 1, requirements: [], ownerHint: hint })).toEqual({
      requirement: null, ownerHint: hint, allowAcquire: true,
    });
  });

  test('refuses unknown fields, other versions and malformed requirements', () => {
    expect(checkedPresentRequest({ ...base, audience: 'elsewhere.example' })).toBeNull();
    expect(checkedPresentRequest({ ...base, protocolVersion: 2 })).toBeNull();
    expect(checkedPresentRequest({ ...base, requirements: [{ ...DOMAIN_RULE, domains: [] }] })).toBeNull();
    expect(checkedPresentRequest({ ...base, requirements: [{ ...DOMAIN_RULE, discloseClaims: ['email'] }] })).toBeNull();
    expect(checkedPresentRequest({ ...base, requirements: [DOMAIN_RULE, EXACT_RULE] })).toBeNull();
    expect(checkedPresentRequest({ ...base, ownerHint: 'short' })).toBeNull();
    expect(checkedPresentRequest({ ...base, keyId: 'bad key' })).toBeNull();
    expect(checkedPresentRequest({ ...base, allowAcquire: 'yes' })).toBeNull();
  });
});

describe('addresses and owner hints', () => {
  test('EIP-55 checksum and the account DID', () => {
    expect(checksumAddress(ADDRESS.toLowerCase())).toBe(ADDRESS);
    expect(checksumAddress('0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359')).toBe('0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359');
    expect(accountDidOf(ADDRESS.toLowerCase())).toBe(`did:pkh:eip155:1:${ADDRESS}`);
    expect(() => checksumAddress('0x1234')).toThrow();
  });

  test('shortAddress shows the start and end', () => {
    expect(shortAddress(ADDRESS.toLowerCase())).toBe('0x5a…ed');
  });

  test('the owner hint is SHA-256 over the labelled host and owner DID, base64url', async () => {
    const did = accountDidOf(ADDRESS);
    const expected = createHash('sha256')
      .update(Buffer.concat([Buffer.from('tinycloud.site/owner-hint/v1'), Buffer.from([0]), Buffer.from('alice.tinycloud.site'), Buffer.from([0]), Buffer.from(did)]))
      .digest('base64url');
    const hint = await ownerHintFor('alice.tinycloud.site', did);
    expect(hint).toBe(expected);
    expect(hint).toHaveLength(43);
    expect(await ownsSite('alice.tinycloud.site', ADDRESS.toLowerCase(), hint)).toBe(true);
    expect(await ownsSite('bob.tinycloud.site', ADDRESS, hint)).toBe(false);
    expect(await ownsSite('alice.tinycloud.site', ADDRESS, undefined)).toBe(false);
  });
});

describe('answeringKey', () => {
  const primary = key({ id: 'primary', isPrimary: true });
  const other = key({ id: 'other' });
  const archived = key({ id: 'archived', archivedAt: '2026-06-01T00:00:00.000Z' } as Partial<EthereumKey>);

  test('the named key when held, else the primary managed key', () => {
    expect(answeringKey([primary, other], 'other')?.id).toBe('other');
    expect(answeringKey([primary, other], 'unknown')?.id).toBe('primary');
    expect(answeringKey([primary, archived], 'archived')?.id).toBe('primary');
    expect(answeringKey([other], undefined)).toBeNull();
  });
});

describe('emails and codes', () => {
  test('checkEmail checks the address and the domain before any code is sent', () => {
    expect(checkEmail(' Alex@Acme.com ', DOMAIN_RULE)).toEqual({ ok: true, email: 'alex@acme.com' });
    expect(checkEmail('alex@other.com', DOMAIN_RULE)).toEqual({ ok: false, message: 'Use an email address at @acme.com.' });
    expect(checkEmail('not an email', DOMAIN_RULE)).toEqual({ ok: false, message: 'Enter a valid email address.' });
    expect(checkEmail('alex@other.com', EXACT_RULE)).toEqual({ ok: true, email: 'alex@other.com' });
    expect(checkEmail('a@x.com', { ...DOMAIN_RULE, domains: ['a.com', 'b.com'] } as PresentRequirement))
      .toEqual({ ok: false, message: 'Use an email address at @a.com, @b.com.' });
  });

  test('a pasted code loses its spaces and hyphens', () => {
    expect(cleanCode(' 1234-5678 ')).toBe('12345678');
    expect(cleanCode('1234 5678')).toBe('12345678');
    expect(codeComplete('12345678')).toBe(true);
    expect(codeComplete('1234567')).toBe(false);
    expect(codeComplete('1234567a')).toBe(false);
  });
});

describe('heldScreen', () => {
  const older = saved('r-old', 'alex@acme.com', '2026-01-01T00:00:00.000Z');
  const newer = saved('r-new', 'sam@acme.com', '2026-06-01T00:00:00.000Z');

  test('a domain rule picks the freshest saved email, with no choice to make', () => {
    expect(heldScreen(request(), [older, newer])).toEqual({ screen: 'confirm', choices: [newer], chosen: newer });
  });

  test('a domain rule prefers the hinted email when it is saved', () => {
    expect(heldScreen(request({ emailHint: 'alex@acme.com' }), [older, newer]))
      .toEqual({ screen: 'confirm', choices: [older], chosen: older });
  });

  test('an exact-email rule lists every saved email, freshest first', () => {
    expect(heldScreen(request({ requirement: EXACT_RULE }), [older, newer]))
      .toEqual({ screen: 'confirm', choices: [newer, older], chosen: newer });
  });

  test('an exact-email rule with an unsaved hint opens the verify screen, filled in', () => {
    expect(heldScreen(request({ requirement: EXACT_RULE, emailHint: 'new@acme.com' }), [older]))
      .toEqual({ screen: 'verify', email: 'new@acme.com' });
    expect(heldScreen(request({ requirement: EXACT_RULE, emailHint: 'new@acme.com', allowAcquire: false }), [older]))
      .toEqual({ screen: 'confirm', choices: [older], chosen: older });
  });

  test('nothing saved: verify, or nothing to share when the site asked for saved emails only', () => {
    expect(heldScreen(request({ emailHint: 'alex@acme.com' }), [])).toEqual({ screen: 'verify', email: 'alex@acme.com' });
    expect(heldScreen(request({ allowAcquire: false }), [])).toEqual({ screen: 'none' });
  });
});

describe('copy', () => {
  test('the consent line for an email saved to TinyCloud', () => {
    expect(consentLine({ requirement: DOMAIN_RULE, email: 'alex@acme.com', host: 'shop.example.com', plan: 'registered' }))
      .toBe('Verify alex@acme.com, save it to your TinyCloud, and share only @acme.com with shop.example.com.');
    expect(consentLine({ requirement: EXACT_RULE, email: 'alex@acme.com', host: 'shop.example.com', plan: 'auto-register' }))
      .toBe('Verify alex@acme.com, save it to your TinyCloud, and share alex@acme.com with shop.example.com.');
  });

  test('the consent line for this visit only', () => {
    expect(consentLine({ requirement: DOMAIN_RULE, email: 'alex@acme.com', host: 'shop.example.com', plan: 'present-once' }))
      .toBe('Verify alex@acme.com and share only @acme.com with shop.example.com for this visit (not saved to your TinyCloud).');
  });

  test('the rows of the confirm screen', () => {
    expect(presentCredentialCopy.sharing(sharingLabel(DOMAIN_RULE, 'alex@acme.com'))).toBe('Sharing: @acme.com');
    expect(presentCredentialCopy.sharing(sharingLabel(EXACT_RULE, 'alex@acme.com'))).toBe('Sharing: alex@acme.com');
    expect(presentCredentialCopy.sharedWith('shop.example.com')).toBe('Shared with shop.example.com');
    expect(presentCredentialCopy.noAccountAccess).toBe('No account access');
    expect(presentCredentialCopy.externalButton('shop.example.com', ADDRESS)).toBe('Continue to shop.example.com as 0x5a…ed');
    expect(presentCredentialCopy.notSaved).toBe('Shared for this visit — couldn’t save to your TinyCloud right now.');
  });
});
