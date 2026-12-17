// TC-3821: a renewal lease on a grant that reaches secrets (any permission on a `secrets/` key or prefix, or decrypt on
// a whole encryption network) needs the owner's "Renew sensitive access?" confirm in the choice, and a grant window of
// at most 30 days (TC-4599, was 7): the node renews such a grant for its own expiry less its issued-at each time, and a
// lease of at most 30 days in total (TC-4599; other grants keep one year). Real WASM SIWE builder; the node is a fake that only answers identity discovery, and is never asked when a lease is refused.
import { describe, expect, test } from 'bun:test';
import { Wallet } from 'ethers';
import { prepareSession } from '@tinycloud/node-sdk-wasm';
import {
  MAX_LEASE_SECONDS,
  RenewalLeaseError,
  SENSITIVE_MAX_LEASE_SECONDS,
  SENSITIVE_RENEWAL_WINDOW_SECONDS,
  leaseNeedsSensitiveConfirm,
  offeredLeaseSeconds,
  parseRenewalChoice,
  prepareRenewalStage,
} from '../services/renewal-lease';

const HOST = 'http://127.0.0.1:8000';
const NODE_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const RENEWER_DID = 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp';
const RENEWER_PUBLIC_KEY = 'O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik';
const ORIGINAL_CID = 'bafyreigdmqpykrgxyaxtlafqpqhzrb7qy2rh75nldvfd4tucqmqqme5yse';
const DAY = 86_400;
const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const owner = Wallet.createRandom();
const ownerDid = `did:pkh:eip155:1:${owner.address}`;
const space = `tinycloud:pkh:eip155:1:${owner.address}:default`;
const network = `urn:tinycloud:encryption:${ownerDid}:default`;

function node() {
  const asked: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input));
    asked.push(url.pathname);
    const body = url.pathname === '/info' ? { nodeId: NODE_DID } : { nodeDid: NODE_DID, renewerDid: RENEWER_DID, renewerPublicKey: RENEWER_PUBLIC_KEY, renewerEpoch: 0 };
    return Response.json(body);
  }) as typeof fetch;
  return { fetchImpl, asked };
}

/** An approved grant whose SIWE carries `rawAbilities` beside a KV read, lasting `windowSeconds` from its issued-at. */
function grant(rawAbilities: Record<string, string[]>, windowSeconds: number) {
  const issuedAt = new Date(Math.floor(Date.now() / 1000) * 1000);
  const siwe = prepareSession({
    address: owner.address, chainId: 1, domain: 'openkey.so', spaceId: space, jwk,
    issuedAt: issuedAt.toISOString(), expirationTime: new Date(issuedAt.getTime() + windowSeconds * 1000).toISOString(),
    abilities: { kv: { [space]: ['tinycloud.kv/get'] } },
    rawAbilities,
  } as unknown as Parameters<typeof prepareSession>[0]).siwe;
  return { delegationHeader: { Authorization: 'Bearer original' }, delegationCid: ORIGINAL_CID, spaceId: space, hostActivated: true, siwe };
}

async function lease(delegation: Record<string, unknown>, sensitiveConfirmed?: boolean, leaseLifetimeSeconds = 30 * DAY) {
  const fake = node();
  try {
    const stage = await prepareRenewalStage({
      userId: 'owner', host: HOST, leaseLifetimeSeconds, delegation, now: new Date(), fetchImpl: fake.fetchImpl,
      ...(sensitiveConfirmed === undefined ? {} : { sensitiveConfirmed }),
    });
    return { stage, error: null, asked: fake.asked };
  } catch (error) {
    return { stage: null, error: error as RenewalLeaseError, asked: fake.asked };
  }
}

const SECRET_DECRYPT = { [`${network}/secrets/openai_api_key`]: ['tinycloud.encryption/decrypt'] };
const SCOPE_DECRYPT = { [`${network}/secrets/scoped/agents/`]: ['tinycloud.encryption/decrypt'] };
const SECRETS_CREATE = { [`${network}/secrets/`]: ['tinycloud.encryption/key.create'] };
const NETWORK_DECRYPT = { [network]: ['tinycloud.encryption/decrypt'] };
const NETWORK_ALL = { [network]: ['tinycloud.encryption/*'] };

describe('the owner choice carries the sensitive-access confirm', () => {
  const signed = { version: 1 as const, leaseLifetimeSeconds: 182 * DAY };
  test('a confirmed leased choice keeps the confirm; a bare one has none', () => {
    expect(parseRenewalChoice({ choice: 'leased', leaseLifetimeSeconds: 90 * DAY, sensitiveConfirmed: true }, signed, true))
      .toEqual({ choice: 'leased', leaseLifetimeSeconds: 90 * DAY, sensitiveConfirmed: true });
    expect(parseRenewalChoice({ choice: 'leased', leaseLifetimeSeconds: 90 * DAY }, signed, true))
      .toEqual({ choice: 'leased', leaseLifetimeSeconds: 90 * DAY });
  });

  test('a confirm that is not exactly true, or any other extra field, is refused', () => {
    for (const choice of [
      { choice: 'leased', leaseLifetimeSeconds: 90 * DAY, sensitiveConfirmed: false },
      { choice: 'leased', leaseLifetimeSeconds: 90 * DAY, sensitiveConfirmed: 'true' },
      { choice: 'leased', leaseLifetimeSeconds: 90 * DAY, sensitiveConfirmed: true, extra: 1 },
      { choice: 'finite', sensitiveConfirmed: true },
    ]) {
      expect(() => parseRenewalChoice(choice, signed, true)).toThrow('does not match');
    }
  });
});

describe('a lease on a grant that reaches secrets succeeds without sensitiveConfirmed when within 30 days', () => {
  for (const [name, abilities] of [
    ['decrypt on one secret', SECRET_DECRYPT],
    ['decrypt on a secrets scope prefix', SCOPE_DECRYPT],
    ['key creation on the secrets/ prefix', SECRETS_CREATE],
    ['decrypt on the whole network', NETWORK_DECRYPT],
    ['every ability on the whole network', NETWORK_ALL],
  ] as const) {
    test(`${name}: accepted within 30 days and refused past 30 days`, async () => {
      for (const confirmed of [undefined, false]) {
        for (const window of [DAY, 7 * DAY, 7 * DAY + 1, 30 * DAY]) {
          const ok = await lease(grant(abilities, window), confirmed);
          expect(ok.error).toBeNull();
          expect(ok.stage!.approvedLeaseLifetimeSeconds).toBe(30 * DAY);
        }

        const over = await lease(grant(abilities, 30 * DAY + 1), confirmed);
        expect(over.error).toBeInstanceOf(RenewalLeaseError);
        expect(over.error).toMatchObject({ code: 'renewal_refused', status: 400 });
        expect(over.error!.message).toContain('at most 30 days');
        expect(over.asked).toEqual([]);
      }
    });
  }
});

// Naomi's N3 ruling, tightened by TC-4599: a lease on a sensitive grant lasts at most 30 days in total, after which the
// owner approves again from scratch. The total is the owner's lease length, capped on every path that sets it.
describe('a lease on a grant that reaches secrets never lasts more than 30 days in total', () => {
  async function leaseFor(seconds: number, sensitiveConfirmed = true) {
    const fake = node();
    try {
      const stage = await prepareRenewalStage({
        userId: 'owner', host: HOST, leaseLifetimeSeconds: seconds, delegation: grant(SECRET_DECRYPT, 7 * DAY), now: new Date(),
        fetchImpl: fake.fetchImpl, sensitiveConfirmed,
      });
      return { stage, error: null, asked: fake.asked };
    } catch (error) {
      return { stage: null, error: error as RenewalLeaseError, asked: fake.asked };
    }
  }

  test('30 days with 7-day windows is accepted, and the lease ends exactly 30 days after approval', async () => {
    expect(SENSITIVE_MAX_LEASE_SECONDS).toBe(30 * DAY);
    for (const confirmed of [true, false]) {
      const result = await leaseFor(SENSITIVE_MAX_LEASE_SECONDS, confirmed);
      expect(result.error).toBeNull();
      expect(Date.parse(result.stage!.leaseExpiresAt) - Date.parse(result.stage!.approvedAt)).toBe(30 * DAY * 1000);
    }
  });

  test('one second more, 90 days or a year is refused before the node is asked, confirmed or not', async () => {
    for (const confirmed of [true, false]) {
      for (const seconds of [SENSITIVE_MAX_LEASE_SECONDS + 1, 90 * DAY, MAX_LEASE_SECONDS]) {
        const result = await leaseFor(seconds, confirmed);
        expect(result.error).toMatchObject({ code: 'renewal_refused', status: 400 });
        expect(result.error!.message).toContain('at most 30 days');
        expect(result.asked).toEqual([]);
      }
    }
  });

  test('past a year, or a lifetime that is not a positive whole number, is refused as before', async () => {
    for (const seconds of [MAX_LEASE_SECONDS + 1, 400 * DAY, 0, -1, 1.5, Number.NaN]) {
      const result = await leaseFor(seconds);
      expect(result.error).toMatchObject({ code: 'request_binding', status: 400 });
      expect(result.asked).toEqual([]);
    }
  });

  test('the owner choice is refused past 365 days, confirmed or not (the grant-specific 30 days is checked on the grant)', () => {
    const signed = { version: 1 as const, leaseLifetimeSeconds: MAX_LEASE_SECONDS };
    expect(parseRenewalChoice({ choice: 'leased', leaseLifetimeSeconds: MAX_LEASE_SECONDS, sensitiveConfirmed: true }, signed, true))
      .toEqual({ choice: 'leased', leaseLifetimeSeconds: MAX_LEASE_SECONDS, sensitiveConfirmed: true });
    for (const confirmed of [true, undefined]) {
      expect(() => parseRenewalChoice(
        { choice: 'leased', leaseLifetimeSeconds: MAX_LEASE_SECONDS + 1, ...(confirmed ? { sensitiveConfirmed: true } : {}) },
        { version: 1, leaseLifetimeSeconds: MAX_LEASE_SECONDS + 1 },
        true,
      )).toThrow('does not match');
    }
  });
});

describe('the owner confirmed renewing sensitive access', () => {
  test('accepted when each renewed window is at most 30 days; the lease length stays the owner choice up to 30 days', async () => {
    for (const abilities of [SECRET_DECRYPT, NETWORK_DECRYPT]) {
      for (const window of [DAY, 7 * DAY, SENSITIVE_RENEWAL_WINDOW_SECONDS]) {
        for (const leaseSeconds of [14 * DAY, 30 * DAY]) {
          const result = await lease(grant(abilities, window), true, leaseSeconds);
          expect(result.error).toBeNull();
          expect(result.stage!.approvedLeaseLifetimeSeconds).toBe(leaseSeconds);
          expect(Date.parse(result.stage!.leaseExpiresAt) - Date.parse(result.stage!.approvedAt)).toBe(leaseSeconds * 1000);
        }
      }
    }
    expect(SENSITIVE_RENEWAL_WINDOW_SECONDS).toBe(30 * DAY);
  });

  test('refused when the window is longer than 30 days, even by a second', async () => {
    for (const abilities of [SECRET_DECRYPT, NETWORK_DECRYPT]) {
      for (const window of [30 * DAY + 1, 90 * DAY]) {
        const result = await lease(grant(abilities, window), true);
        expect(result.error).toMatchObject({ code: 'renewal_refused', status: 400 });
        expect(result.error!.message).toContain('at most 30 days');
        expect(result.asked).toEqual([]);
      }
    }
  });
});

describe('leases on other grants are unchanged', () => {
  test("a KV grant, key creation on a whole network, and decrypt on the owner's own share/ folder keep long windows", async () => {
    for (const abilities of [
      {},
      { [network]: ['tinycloud.encryption/key.create'] },
      { [`${network}/share/inbox/`]: ['tinycloud.encryption/decrypt'] },
    ]) {
      const result = await lease(grant(abilities, 30 * DAY), undefined, 90 * DAY);
      expect(result.error).toBeNull();
      expect(result.stage!.approvedLeaseLifetimeSeconds).toBe(90 * DAY);
      expect(result.asked.sort()).toEqual(['/.well-known/tinycloud/node-keys', '/info']);
    }
  });
});

describe('a grant OpenKey cannot read is refused (fail closed)', () => {
  test('a ReCap that does not decode', async () => {
    const delegation = grant({}, DAY);
    const broken = { ...delegation, siwe: delegation.siwe.replace(/urn:recap:[A-Za-z0-9_-]+/, 'urn:recap:eyJhIjp') };
    for (const confirmed of [false, true]) {
      const result = await lease(broken, confirmed);
      expect(result.error).toMatchObject({ code: 'renewal_refused', status: 400 });
      expect(result.asked).toEqual([]);
    }
  });

  test('an encryption permission on a resource that is not a valid encryption URN', async () => {
    for (const confirmed of [false, true]) {
      const result = await lease(grant({ [`urn:tinycloud:encryption:${ownerDid}:Default/secrets/x`]: ['tinycloud.encryption/decrypt'] }, DAY), confirmed);
      expect(result.error).toMatchObject({ code: 'renewal_refused', status: 400 });
      expect(result.error!.message).toContain("couldn't read one of its permissions");
      expect(result.asked).toEqual([]);
    }
  });
});

describe('the lease the approval screen offers (TC-4627)', () => {
  test('a sensitive grant is offered at most 30 days; an ordinary grant is offered what the app asked', () => {
    expect(offeredLeaseSeconds(90 * DAY, true)).toBe(SENSITIVE_MAX_LEASE_SECONDS);
    expect(offeredLeaseSeconds(14 * DAY, true)).toBe(14 * DAY);
    expect(offeredLeaseSeconds(90 * DAY, false)).toBe(90 * DAY);
    expect(offeredLeaseSeconds(MAX_LEASE_SECONDS, false)).toBe(MAX_LEASE_SECONDS);
  });

  test('the routes classify the grant with the same rule the lease cap uses', () => {
    const secret = grant({ [`${network}/secrets/openai_api_key`]: ['tinycloud.encryption/decrypt'] }, 7 * DAY);
    expect(offeredLeaseSeconds(90 * DAY, leaseNeedsSensitiveConfirm(secret.siwe))).toBe(30 * DAY);
    expect(offeredLeaseSeconds(90 * DAY, leaseNeedsSensitiveConfirm(grant({}, 30 * DAY).siwe))).toBe(90 * DAY);
  });
});
