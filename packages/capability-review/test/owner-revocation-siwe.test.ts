import { describe, expect, test } from 'bun:test';
import { OWNER_REVOCATION_COPY, PROTOCOL_HEADLINE, parseCapabilityReview, protocolHeadline } from '../src/index';
import { buildOwnerRevocationSiwe, ownerRevocationSiweCid, ownerRevocationWindowRefusal, shortRevokedCid } from '../src/owner-revocation';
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

  test('is recognized whatever else it carries, as the node reads any ucan: URI as a revoke', () => {
    const at = (index: number, ...lines: string[]) => [...sdkRevoke.slice(0, index), ...lines, ...sdkRevoke.slice(index)].join('\n');
    expect(ownerRevocationSiweCid(at(3, 'Remove the grant'))).toBe(cid); // a statement
    expect(ownerRevocationSiweCid(sdkRevoke.slice(0, 9).join('\n'))).toBe(cid); // no expiry
    expect(ownerRevocationSiweCid(at(10, 'Not Before: 2026-10-26T12:00:00.000Z'))).toBe(cid);
    expect(ownerRevocationSiweCid(at(10, 'Resources:', '- https://example.com/'))).toBe(cid);
    for (const other of ['zdj7WhuEjrB52m1BisYCtmjH1tQbcDzHj2PMoJm4QqAT5yfSw', cid.toUpperCase(), 'bafy']) {
      expect(ownerRevocationSiweCid(sdkRevoke.join('\n').replace(cid, other))).toBe(other);
    }
  });

  test('is not recognized from another URI, or from text that is not a sign-in message', () => {
    expect(ownerRevocationSiweCid(sdkRevoke.join('\n').replace(`ucan:${cid}`, 'https://account.tinycloud.xyz'))).toBeNull();
    expect(ownerRevocationSiweCid(sdkRevoke.join('\n').replace(`ucan:${cid}`, `did:key:${cid}`))).toBeNull();
    expect(ownerRevocationSiweCid(`${sdkRevoke.join('\n')}\n`)).toBeNull();
    expect(ownerRevocationSiweCid(`ucan:${cid}`)).toBeNull();
  });
});

describe('the short form of the revoked CID', () => {
  test('keeps the start and the end of a long CID, and a short one whole', () => {
    expect(shortRevokedCid(cid)).toBe('bafyreib…qcsgzz7nazxe');
    expect(shortRevokedCid('bafy1234')).toBe('bafy1234');
  });

  test('is told apart for two grants that start alike', () => {
    expect(shortRevokedCid(cid)).not.toBe(shortRevokedCid(`${cid.slice(0, -6)}aaaaaa`));
  });
});

const revokeWith = (expiry: string | null, issued = '2026-10-26T12:00:00.000Z') => [
  ...sdkRevoke.slice(0, 8), `Issued At: ${issued}`, ...(expiry === null ? [] : [`Expiration Time: ${expiry}`]),
].join('\n');
const hex = (text: string) => `0x${Buffer.from(text, 'utf8').toString('hex')}`;

describe('a revoke that could be held and sent later', () => {
  test('is refused without an end time', () => {
    expect(ownerRevocationWindowRefusal(revokeWith(null))?.reason).toBe('owner_revocation_window');
  });

  test('is refused with an end more than ten minutes after it was made', () => {
    expect(ownerRevocationWindowRefusal(revokeWith('2026-10-26T12:10:00.001Z'))).not.toBeNull();
    expect(ownerRevocationWindowRefusal(revokeWith('2099-01-01T00:00:00.000Z'))).not.toBeNull();
    expect(ownerRevocationWindowRefusal(revokeWith('2026-10-26T14:10:00.000+02:00'))).toBeNull(); // 12:10Z: exactly ten minutes
  });

  test('is refused whatever its statement or CID encoding, and when sent as 0x hex', () => {
    const long = revokeWith('2026-10-26T13:00:00.000Z');
    expect(ownerRevocationWindowRefusal(long.replace(cid, cid.toUpperCase()))).not.toBeNull();
    expect(ownerRevocationWindowRefusal(long.replace('\n\nURI', '\nRemove it\n\nURI'))).not.toBeNull();
    expect(ownerRevocationWindowRefusal(hex(long))).not.toBeNull();
    expect(ownerRevocationWindowRefusal(hex(revokeWith(null)))).not.toBeNull();
  });

  test('is refused when it carries a ReCap or any other resource, though it ends in time', () => {
    const near = revokeWith('2026-10-26T12:05:00.000Z');
    const recap = `${near}\nResources:\n- urn:recap:eyJhdHQiOnt9fQ`;
    expect(ownerRevocationWindowRefusal(recap)).not.toBeNull();
    expect(ownerRevocationWindowRefusal(`${near}\nResources:\n- https://example.com/`)).not.toBeNull();
    expect(ownerRevocationWindowRefusal(recap.replace('\n\nURI', '\nI further authorize the stated URI to perform the following actions on my behalf:\n\nURI'))).not.toBeNull();
    expect(ownerRevocationWindowRefusal(hex(recap))).not.toBeNull();
  });

  test('is signed when it ends within ten minutes, as the SDK, the Account app and OpenKey itself make it', () => {
    expect(ownerRevocationWindowRefusal(sdkRevoke.join('\n'))).toBeNull();
    expect(ownerRevocationWindowRefusal(hex(sdkRevoke.join('\n')))).toBeNull();
    expect(ownerRevocationWindowRefusal(revokeWith('2026-10-26T11:59:00.000Z'))).toBeNull();
    const request = { kind: 'owner-revocation' as const, ownerDid: `did:pkh:eip155:1:${address}`, cid, nonce: '0123456789abcdef0123456789abcdef', expiresAt: '2026-10-26T12:10:00.000Z' };
    expect(ownerRevocationWindowRefusal(buildOwnerRevocationSiwe(request, 'openkey.so', issuedAt))).toBeNull();
  });

  test('leaves every message that is not a revoke alone, whatever its expiry', () => {
    const signIn = [
      'app.example wants you to sign in with your Ethereum account:', address, '', '',
      'URI: https://app.example', 'Version: 1', 'Chain ID: 1', 'Nonce: 0123456789abcdef',
      'Issued At: 2026-10-26T12:00:00.000Z', 'Expiration Time: 2099-01-01T00:00:00.000Z',
    ].join('\n');
    expect(ownerRevocationWindowRefusal(signIn)).toBeNull();
    expect(ownerRevocationWindowRefusal(signIn.replace('\nExpiration Time: 2099-01-01T00:00:00.000Z', ''))).toBeNull();
    expect(ownerRevocationWindowRefusal(REAL_RECAP_WITH_PATH)).toBeNull();
    expect(ownerRevocationWindowRefusal('hello')).toBeNull();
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
