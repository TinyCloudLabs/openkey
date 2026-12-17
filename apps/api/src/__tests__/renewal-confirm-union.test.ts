// The approval screen applies the sensitive-renewal default and 7-day cap wherever any of three rules holds:
// the grant reaches secret data or decryption, the grant is in the one-hour Once tier, or the
// API's encryption rule (`leaseReachesSecrets`) marks it sensitive. The shared `renewalNeedsSensitiveConfirm`
// covers that union, and the API's `leaseNeedsSensitiveConfirm` matches every row on the same WASM-built message
// (TC-3821).
import { describe, expect, test } from 'bun:test';
import { prepareSession } from '@tinycloud/node-sdk-wasm';
import {
  grantIsBroadOnce,
  grantReachesSecretDataOrDecryption,
  parseCapabilityReview,
  renewalEntryVerdict,
  renewalNeedsSensitiveConfirm,
} from '../../../../packages/capability-review/src/index';
import {
  FIXTURE_META,
  makeRecapResource,
  siweWithResources,
} from '../../../../packages/capability-review/test/fixtures/index';
import { isOnceTier, renewalStartsTicked } from '../../../web/src/lib/renewal-default';
import { RenewalLeaseError, leaseNeedsSensitiveConfirm } from '../services/renewal-lease';

const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const OWNER = `did:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}`;
const NETWORK = `urn:tinycloud:encryption:${OWNER}:default`;
const VAULT = `${FIXTURE_META.ownSpace}/kv/vault/secrets`;
const SECRETS_COMPUTE_SPACE = `tinycloud:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}:secrets`;
const UPPER_SECRETS_COMPUTE_SPACE = `tinycloud:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}:SECRETS`;
const BIOMETRICS_COMPUTE_SPACE = `tinycloud:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}:biometrics`;
const SIGNING_KEY_URN = `urn:tinycloud:signing:${OWNER}:credentials/email-forum`;
const SIGNING_SCOPE_URN = `urn:tinycloud:signing:${OWNER}:credentials`;

interface Row {
  name: string;
  att: Record<string, string[]>;
}

const ROWS: readonly Row[] = [
  { name: 'plain KV', att: { [`${FIXTURE_META.ownSpace}/kv/courier/`]: ['tinycloud.kv/get', 'tinycloud.kv/put'] } },
  { name: 'read one secret (KV)', att: { [`${VAULT}/DEPLOY_KEY`]: ['tinycloud.kv/get'] } },
  { name: 'write one secret (KV)', att: { [`${VAULT}/DEPLOY_KEY`]: ['tinycloud.kv/put'] } },
  { name: 'read the whole vault (KV, empty name)', att: { [`${VAULT}/`]: ['tinycloud.kv/get'] } },
  { name: 'decrypt on one secret', att: { [`${NETWORK}/secrets/a`]: ['tinycloud.encryption/decrypt'] } },
  { name: 'decrypt on the secrets/ prefix', att: { [`${NETWORK}/secrets/`]: ['tinycloud.encryption/decrypt'] } },
  { name: 'decrypt on an app prefix', att: { [`${NETWORK}/apps/xyz.tinycloud.courier/`]: ['tinycloud.encryption/decrypt'] } },
  { name: 'decrypt on the whole network', att: { [NETWORK]: ['tinycloud.encryption/decrypt'] } },
  { name: 'every ability on the whole network', att: { [NETWORK]: ['tinycloud.encryption/*'] } },
  { name: 'key.create on the secrets/ prefix', att: { [`${NETWORK}/secrets/`]: ['tinycloud.encryption/key.create'] } },
  { name: 'key.describe on one secret', att: { [`${NETWORK}/secrets/a`]: ['tinycloud.encryption/key.describe'] } },
  { name: 'key.create on the whole network', att: { [NETWORK]: ['tinycloud.encryption/key.create'] } },
  { name: 'an unknown encryption ability on one secret', att: { [`${NETWORK}/secrets/a`]: ['tinycloud.encryption/frobnicate'] } },
  { name: 'an unknown encryption ability on the whole network', att: { [NETWORK]: ['tinycloud.encryption/frobnicate'] } },
  { name: 'decrypt on a share key', att: { [`${NETWORK}/share/x`]: ['tinycloud.encryption/decrypt'] } },
  { name: 'decrypt on a key outside secrets/', att: { [`${NETWORK}/notes/a`]: ['tinycloud.encryption/decrypt'] } },
  { name: 'decrypt on an unparseable encryption resource', att: { [`urn:tinycloud:encryption:${OWNER}:Default/secrets/a`]: ['tinycloud.encryption/decrypt'] } },
  { name: 'compute execute on personal space', att: { [`${FIXTURE_META.ownSpace}/compute/bindings/am-i-in-region`]: ['tinycloud.compute/execute'] } },
  { name: 'compute bind on personal space', att: { [`${FIXTURE_META.ownSpace}/compute/bindings/am-i-in-region`]: ['tinycloud.compute/bind'] } },
  { name: 'compute deploy on personal space', att: { [`${FIXTURE_META.ownSpace}/compute/artifacts/bafkreigw2eyevaox3iiymlamg3uwmm7ipldvfytdmncmaomvk4y5x6nip4`]: ['tinycloud.compute/deploy'] } },
  { name: 'compute wildcard on personal space', att: { [`${FIXTURE_META.ownSpace}/compute`]: ['tinycloud.compute/*'] } },
  { name: 'compute execute on secrets space', att: { [`${SECRETS_COMPUTE_SPACE}/compute/bindings/am-i-in-region`]: ['tinycloud.compute/execute'] } },
  { name: 'compute execute on uppercase SECRETS space', att: { [`${UPPER_SECRETS_COMPUTE_SPACE}/compute/bindings/am-i-in-region`]: ['tinycloud.compute/execute'] } },
  { name: 'compute execute on biometrics space', att: { [`${BIOMETRICS_COMPUTE_SPACE}/compute/bindings/face-check`]: ['tinycloud.compute/execute'] } },
  { name: 'signing key.create on space-path resource', att: { [`${FIXTURE_META.ownSpace}/signing/email-forum`]: ['tinycloud.signing/key.create'] } },
];

/** The rows where the screen marks sensitive but the API's `leaseNeedsSensitiveConfirm` does not: none (TC-3821). */
const ASKS_BEYOND_THE_API: string[] = [];

function signed(row: Row): string {
  const issuedAt = Date.parse('2026-11-22T00:00:00.000Z');
  return prepareSession({
    address: FIXTURE_META.address, chainId: FIXTURE_META.chainId, domain: 'openkey.so', spaceId: FIXTURE_META.ownSpace, jwk,
    issuedAt: new Date(issuedAt).toISOString(), expirationTime: new Date(issuedAt + 7 * 86_400_000).toISOString(),
    abilities: {},
    rawAbilities: row.att,
  } as unknown as Parameters<typeof prepareSession>[0]).siwe;
}

function grantsOf(message: string) {
  return parseCapabilityReview({
    message,
    signer: { label: 'Key', address: FIXTURE_META.address, chainId: FIXTURE_META.chainId, provenance: 'managed' },
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'app.example', verifiedOrigin: 'https://app.example', appId: null,
      manifestName: null, manifestNameProvenance: 'none', manifestId: null, manifestIdProvenance: 'none',
      manifestDigest: null, domainWarning: false, originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  }).permissions;
}

/** The API's answer: true when the grant carries the 7-day cap (or is unreadable). */
function apiRefusesUnconfirmed(message: string): boolean {
  try {
    return leaseNeedsSensitiveConfirm(message);
  } catch (error) {
    expect(error).toBeInstanceOf(RenewalLeaseError);
    return true;
  }
}

describe('the renewal confirm is at least the union of the three rules', () => {
  for (const row of ROWS) {
    test(row.name, () => {
      const message = signed(row);
      const grants = grantsOf(message);
      const merged = renewalNeedsSensitiveConfirm(grants);
      // Any grant reaching secret data or decryption.
      if (grants.some(grantReachesSecretDataOrDecryption)) expect(merged).toBe(true);
      // The Once tier. It only places grants that reach secret data or decryption, so no shape is in it alone.
      if (grants.some(grantIsBroadOnce)) expect(grants.some(grantReachesSecretDataOrDecryption)).toBe(true);
      if (grants.some(grantIsBroadOnce)) expect(merged).toBe(true);
      if (isOnceTier(grants)) expect(merged).toBe(true);
      // Never looser than the API.
      if (apiRefusesUnconfirmed(message)) expect(merged).toBe(true);
      // The box never starts ticked where the confirm is asked.
      if (merged) expect(renewalStartsTicked('standing', grants)).toBe(false);
    });
  }

  test('the API applies the sensitive-renewal rule on every row the screen marks sensitive', () => {
    const beyond = ROWS.filter((row) => {
      const message = signed(row);
      return renewalNeedsSensitiveConfirm(grantsOf(message)) && !apiRefusesUnconfirmed(message);
    }).map((row) => row.name);
    expect(beyond).toEqual(ASKS_BEYOND_THE_API);
  });

  test('plain KV asks for nothing, and a standing request starts ticked', () => {
    const grants = grantsOf(signed(ROWS[0]!));
    expect(renewalNeedsSensitiveConfirm(grants)).toBe(false);
    expect(renewalStartsTicked('standing', grants)).toBe(true);
  });

  test('compute execute on personal space starts ticked while bind, deploy, wildcard, secrets, SECRETS, biometrics, and signing require confirm', () => {
    const execGrants = grantsOf(signed({
      name: 'compute execute',
      att: { [`${FIXTURE_META.ownSpace}/compute/bindings/am-i-in-region`]: ['tinycloud.compute/execute'] },
    }));
    expect(renewalNeedsSensitiveConfirm(execGrants)).toBe(false);
    expect(renewalStartsTicked('standing', execGrants)).toBe(true);

    for (const sensitiveRow of ROWS.filter((r) => r.name.startsWith('compute ') && r.name !== 'compute execute on personal space')) {
      const msg = signed(sensitiveRow);
      const grants = grantsOf(msg);
      expect(renewalNeedsSensitiveConfirm(grants)).toBe(true);
      expect(renewalStartsTicked('standing', grants)).toBe(false);
      expect(apiRefusesUnconfirmed(msg)).toBe(true);
    }
  });
});

describe('urn:tinycloud:signing:* renewal confirm parity', () => {
  test('urn:tinycloud:signing:* grants require confirm on screen, refuse on API when unparsed by wasm, and classify renewalEntryVerdict accurately', () => {
    const message = siweWithResources([
      makeRecapResource({
        [SIGNING_KEY_URN]: {
          'tinycloud.signing/key.create': [{}],
        },
      }),
    ]);
    const grants = grantsOf(message);
    expect(renewalNeedsSensitiveConfirm(grants)).toBe(true);
    expect(renewalStartsTicked('standing', grants)).toBe(false);
    expect(apiRefusesUnconfirmed(message)).toBe(true);

    expect(
      renewalEntryVerdict({
        service: 'tinycloud.signing',
        space: SIGNING_KEY_URN,
        path: '',
        actions: ['tinycloud.signing/key.create'],
      }),
    ).toBe('confirm');
    expect(
      renewalEntryVerdict({
        service: 'tinycloud.signing',
        space: SIGNING_SCOPE_URN,
        path: '',
        actions: ['tinycloud.signing/key.create'],
      }),
    ).toBe('unreadable');
    expect(
      renewalEntryVerdict({
        service: 'tinycloud.signing',
        space: 'urn:tinycloud:signing:invalid',
        path: '',
        actions: ['tinycloud.signing/key.create'],
      }),
    ).toBe('unreadable');
  });
});
