// Session-lifetime and renewal-lease tests for the exact reserved non-secret bot-history key
// (`default/secrets/scoped/tinychat-bot-history/bot-history`).

import './tc1777-test-env';
import { describe, expect, test } from 'bun:test';
import { Wallet } from 'ethers';
import { prepareSession } from '@tinycloud/node-sdk-wasm';
import { BOT_HISTORY_KEY_PATH as REVIEW_BOT_HISTORY_KEY_PATH } from '@openkey/capability-review';
import { BOT_HISTORY_KEY_PATH as API_BOT_HISTORY_KEY_PATH } from '../services/reserved-secret-scopes';
import {
  SECRET_GRANT_MAX_MS,
  clampSecretExpiryMs,
  exceedsSecretLifetime,
} from '../services/secret-lifetime';
import {
  RenewalLeaseError,
  assertLeaseableGrant,
  leaseNeedsSensitiveConfirm,
  leaseReachesSecrets,
} from '../services/renewal-lease';

const DAY_S = 86_400;
const DAY_MS = DAY_S * 1000;
const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const owner = Wallet.createRandom();
const other = Wallet.createRandom();
const ownerDid = `did:pkh:eip155:1:${owner.address}`;
const otherDid = `did:pkh:eip155:1:${other.address}`;
const space = `tinycloud:pkh:eip155:1:${owner.address}:default`;
const network = `urn:tinycloud:encryption:${ownerDid}:default`;
const botHistoryUrn = `${network}/${REVIEW_BOT_HISTORY_KEY_PATH}`;
const DECRYPT = 'tinycloud.encryption/decrypt';
const CREATE = 'tinycloud.encryption/key.create';
const DELETE = 'tinycloud.encryption/key.delete';

function siweFor(rawAbilities: Record<string, string[]>, lifetimeMs: number, now = Date.now()): string {
  const issuedAt = new Date(Math.floor(now / 1000) * 1000);
  return prepareSession({
    address: owner.address,
    chainId: 1,
    domain: 'openkey.so',
    spaceId: space,
    jwk,
    issuedAt: issuedAt.toISOString(),
    expirationTime: new Date(issuedAt.getTime() + lifetimeMs).toISOString(),
    abilities: { kv: { [space]: ['tinycloud.kv/get'] } },
    rawAbilities,
  } as unknown as Parameters<typeof prepareSession>[0]).siwe;
}

describe('reserved bot-history key constant matches apps/api', () => {
  test('BOT_HISTORY_KEY_PATH stays identical across capability-review and api', () => {
    expect(REVIEW_BOT_HISTORY_KEY_PATH).toBe(API_BOT_HISTORY_KEY_PATH);
    expect(REVIEW_BOT_HISTORY_KEY_PATH).toBe('secrets/scoped/tinychat-bot-history/bot-history');
  });
});

describe('exact own bot-history key matches session lifetime and allows 90-day renewal lease', () => {
  for (const actions of [[DECRYPT, CREATE], [DECRYPT], [CREATE]]) {
    test(`${actions.join(' + ')} preserves 30d and 90d lifetimes and allows 90d lease`, () => {
      const permissions = [{ service: 'tinycloud.encryption', space: 'encryption', path: botHistoryUrn, actions }];
      expect(clampSecretExpiryMs(30 * DAY_MS, permissions)).toBe(30 * DAY_MS);
      expect(clampSecretExpiryMs(90 * DAY_MS, permissions)).toBe(90 * DAY_MS);

      const now = Date.now();
      const siwe30 = siweFor({ [botHistoryUrn]: actions }, 30 * DAY_MS, now);
      const siwe90 = siweFor({ [botHistoryUrn]: actions }, 90 * DAY_MS, now);

      expect(exceedsSecretLifetime(siwe30, now)).toBeNull();
      expect(exceedsSecretLifetime(siwe90, now)).toBeNull();
      expect(leaseReachesSecrets(siwe90)).toBe(false);
      expect(leaseNeedsSensitiveConfirm(siwe90)).toBe(false);
      expect(() => assertLeaseableGrant(siwe30, false, 90 * DAY_S)).not.toThrow();
      expect(() => assertLeaseableGrant(siwe90, false, 90 * DAY_S)).not.toThrow();
    });
  }
});

describe('adversarial bot-history shapes fail closed in secret-lifetime and renewal-lease', () => {
  const CAPPED_AND_SENSITIVE: Array<[string, Record<string, string[]>]> = [
    ['prefix', { [`${network}/secrets/scoped/tinychat-bot-history/`]: [DECRYPT, CREATE] }],
    ['sibling', { [`${network}/secrets/scoped/tinychat-bot-history/other`]: [DECRYPT, CREATE] }],
    ['unscoped', { [`${network}/secrets/bot-history`]: [DECRYPT, CREATE] }],
    ['real scoped secret', { [`${network}/secrets/scoped/software-factory/foo`]: [DECRYPT, CREATE] }],
    ['mixed decrypt + key.delete', { [botHistoryUrn]: [DECRYPT, DELETE] }],
    ['wildcard', { [botHistoryUrn]: ['tinycloud.encryption/*'] }],
    ['foreign owner', { [`urn:tinycloud:encryption:${otherDid}:default/${REVIEW_BOT_HISTORY_KEY_PATH}`]: [DECRYPT, CREATE] }],
  ];

  for (const [label, rawAbilities] of CAPPED_AND_SENSITIVE) {
    test(`${label}: capped at 7d (except wildcard without decrypt/create) and blocked from 90d lease`, () => {
      const [resource, actions] = Object.entries(rawAbilities)[0]!;
      const permissions = [{ service: 'tinycloud.encryption', space: 'encryption', path: resource, actions }];
      const now = Date.now();
      const siwe30 = siweFor(rawAbilities, 30 * DAY_MS, now);
      const siwe90 = siweFor(rawAbilities, 90 * DAY_MS, now);

      if (actions.includes(DECRYPT)) {
        // clampSecretExpiryMs has no signer context; foreign owners are rejected at prepare time by
        // assertRawEncryptionPermission and caught here by exceedsSecretLifetime(siwe, now).
        if (label !== 'foreign owner') {
          expect(clampSecretExpiryMs(30 * DAY_MS, permissions)).toBe(SECRET_GRANT_MAX_MS);
          expect(clampSecretExpiryMs(90 * DAY_MS, permissions)).toBe(SECRET_GRANT_MAX_MS);
        }
        expect(exceedsSecretLifetime(siwe30, now)).toBe('secrets');
        expect(exceedsSecretLifetime(siwe90, now)).toBe('secrets');
      }

      expect(leaseNeedsSensitiveConfirm(siwe30)).toBe(true);
      expect(() => assertLeaseableGrant(siwe90, false, 90 * DAY_S)).toThrow(RenewalLeaseError);
    });
  }

  test('non-default network bot-history key stays sensitive for renewal lease', () => {
    const otherNetwork = `urn:tinycloud:encryption:${ownerDid}:other/${REVIEW_BOT_HISTORY_KEY_PATH}`;
    const siwe90 = siweFor({ [otherNetwork]: [DECRYPT, CREATE] }, 90 * DAY_MS);
    expect(leaseNeedsSensitiveConfirm(siwe90)).toBe(true);
    expect(() => assertLeaseableGrant(siwe90, false, 90 * DAY_S)).toThrow(RenewalLeaseError);
  });
});
