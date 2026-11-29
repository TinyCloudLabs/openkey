import { describe, expect, test } from 'bun:test';
import { OWNER_REVOCATION_COPY, PROTOCOL_HEADLINE, parseCapabilityReview, protocolHeadline } from '../src/index';
import { buildOwnerRevocationSiwe, ownerRevocationSiweCid } from '../src/owner-revocation';
import { REAL_RECAP_WITH_PATH } from './fixtures/index';

const cid = 'bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uxgf5kpqcsgzz7nazxe';
const address = '0x1111111111111111111111111111111111111111';
const issuedAt = new Date('2026-10-26T12:00:00.000Z');

// The shape the Account app and the node SDK's signOwnerRevocation send for a revoke.
const sdkRevoke = [
  'account.tinycloud.xyz wants you to sign in with your Ethereum account:',
  address, '', '',
  `URI: ucan:${cid}`, 'Version: 1', 'Chain ID: 1',
  'Nonce: 0123456789abcdef0123456789abcdef',
  'Issued At: 2026-10-26T12:00:00.000Z',
  'Expiration Time: 2026-10-26T12:10:00.000Z',
];

const signer = { label: 'Key', address, chainId: 1, provenance: 'managed' as const };
const requester = {
  displayName: 'Account', verifiedOrigin: 'https://account.tinycloud.xyz', appId: null, manifestName: null,
  manifestNameProvenance: 'none' as const, manifestId: null, manifestIdProvenance: 'none' as const, manifestDigest: null,
  domainWarning: false, originWarning: false,
};
const review = (message: string) => parseCapabilityReview({
  message, signer, editable: false, metadataTrust: { status: 'unsigned', reason: 'no manifest' },
  reason: { text: '', source: 'none' }, requester, requesterAddress: null, requesterVerified: false,
});

describe('a plain message that revokes a delegation', () => {
  test('is recognized, and names the revoked CID', () => {
    expect(ownerRevocationSiweCid(sdkRevoke.join('\n'))).toBe(cid);
  });

  test('is recognized in the message OpenKey builds for its own revoke handoff', () => {
    const request = { kind: 'owner-revocation' as const, ownerDid: `did:pkh:eip155:1:${address}`, cid, nonce: '0123456789abcdef0123456789abcdef', expiresAt: '2026-10-26T12:10:00.000Z' };
    expect(ownerRevocationSiweCid(buildOwnerRevocationSiwe(request, 'openkey.so', issuedAt))).toBe(cid);
  });

  test('still parses as a plain sign-in message, so what is signed is unchanged', () => {
    const model = review(sdkRevoke.join('\n'));
    expect(model.protocol).toBe('siwe-plain');
    expect(model.rawMessage).toBe(sdkRevoke.join('\n'));
  });

  test('is refused when it carries anything the node does not read as a revoke', () => {
    const at = (index: number, ...lines: string[]) => [...sdkRevoke.slice(0, index), ...lines, ...sdkRevoke.slice(index)].join('\n');
    expect(ownerRevocationSiweCid(at(3, 'Revoke nothing'))).toBeNull(); // a statement
    expect(ownerRevocationSiweCid(sdkRevoke.slice(0, 9).join('\n'))).toBeNull(); // no expiry
    expect(ownerRevocationSiweCid(at(10, 'Not Before: 2026-10-26T12:00:00.000Z'))).toBeNull();
    expect(ownerRevocationSiweCid(at(10, 'Resources:', '- https://example.com/'))).toBeNull();
    expect(ownerRevocationSiweCid(sdkRevoke.join('\n').replace(`ucan:${cid}`, 'https://account.tinycloud.xyz'))).toBeNull();
    expect(ownerRevocationSiweCid(sdkRevoke.join('\n').replace(`ucan:${cid}`, 'ucan:not-a-cid'))).toBeNull();
    expect(ownerRevocationSiweCid(`${sdkRevoke.join('\n')}\n`)).toBeNull();
  });
});

describe('a normal sign-in', () => {
  test('is not a revoke and keeps its heading', () => {
    expect(ownerRevocationSiweCid(REAL_RECAP_WITH_PATH)).toBeNull();
    const plain = ['app.example wants you to sign in with your Ethereum account:', address, '', 'Sign in to Example', '',
      'URI: https://app.example', 'Version: 1', 'Chain ID: 1', 'Nonce: 0123456789abcdef', 'Issued At: 2026-10-26T12:00:00.000Z'].join('\n');
    expect(ownerRevocationSiweCid(plain)).toBeNull();
    expect(review(plain).protocol).toBe('siwe-plain');
    expect(PROTOCOL_HEADLINE['siwe-plain']).toBe('Sign in with Ethereum');
    expect(protocolHeadline('tinycloud-siwe-recap', 'Food Tracker')).toBe('Sign in to Food Tracker');
    expect(OWNER_REVOCATION_COPY.headline).not.toContain('Sign in');
  });
});
