import './tc1777-test-env';
import { describe, expect, test } from 'bun:test';
import { verifyMessage } from 'viem';
import {
  checkReturnedPresentation,
  createHeldCredentialRecord,
  heldPrefix,
  verifyHeldEmailCredential,
} from '@tinycloud/sdk-core-credentials/held-credentials';
import { composeOwnerAccessMessage, parseCredentialSigningMessage } from '@openkey/capability-review';
import { messageApprovalSensitivity } from '../services/approval-passkey';
import {
  createPresentCredentialService,
  pinnedWitnessFetch,
  PRESENT_CREDENTIAL_DID_METHODS,
  PresentCredentialError,
  PresentCredentialPasskeyRefusal,
  type HeldResult,
  type OwnerResult,
  type PrepareResult,
} from '../services/present-credential';
import {
  EMAIL_DOMAIN_REQUIREMENT,
  EXACT_EMAIL_REQUIREMENT,
  ISSUER,
  NONCE,
  NOW,
  TINYCLOUD,
  foreignIssuerKey,
  harness,
  mintCredential,
  newAccount,
  testIssuerSet,
  type Harness,
} from './present-credential-fixtures';

const AUDIENCE = 'shop.example.com';

async function save(h: Harness, email: string, issuedAt?: Date, ownerDid = h.owner.did) {
  const created = await createHeldCredentialRecord({
    ownerDid,
    sdJwt: mintCredential({ ownerDid, email, ...(issuedAt ? { issuedAt } : {}) }),
    now: NOW,
    issuerSet: testIssuerSet(),
    acceptedIssuers: [{ issuerDid: ISSUER.issuerDid }],
    didMethods: PRESENT_CREDENTIAL_DID_METHODS,
  });
  h.store.put({ key: created.key, value: created.record });
  return created;
}

async function refusal(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof PresentCredentialError) return error.code;
    if (error instanceof PresentCredentialPasskeyRefusal) return error.refusal.code;
    throw error;
  }
  throw new Error('expected a refusal');
}

function setup(options?: Parameters<typeof harness>[0]) {
  const h = harness(options);
  const service = createPresentCredentialService(h.deps);
  return { h, service };
}

async function prepared(service: ReturnType<typeof createPresentCredentialService>, h: Harness, requirement: unknown = EMAIL_DOMAIN_REQUIREMENT, extra: Record<string, unknown> = {}) {
  const result = await service.prepare(h.subject, { audience: AUDIENCE, requirement, ...extra });
  if (result.kind !== 'managed') throw new Error('expected a managed account');
  return result as PrepareResult;
}

const heldChallenge = (extra: Record<string, unknown> = {}) => ({ kind: 'held', nonce: NONCE, ...extra });
const ownerChallenge = (extra: Record<string, unknown> = {}) => ({
  kind: 'owner',
  challengeId: 'chal_0123456789abcdef',
  nonce: NONCE,
  issuedAt: '2026-12-18T11:59:30.123Z',
  expiresAt: '2026-12-18T12:04:30.456Z',
  ...extra,
});

describe('presentCredential prepare', () => {
  test('reads only the owner held prefix on the confirmed TinyCloud node and lists the matches newest first', async () => {
    const { h, service } = setup();
    const older = await save(h, 'alex@acme.com', new Date(NOW.getTime() - 5 * 86_400_000));
    const newer = await save(h, 'sam@acme.com', new Date(NOW.getTime() - 86_400_000));
    await save(h, 'alex@other.org');
    const result = await prepared(service, h);
    expect(result.matches.map((match) => match.recordId)).toEqual([newer.record.recordId, older.record.recordId]);
    expect(result.matches.map((match) => match.email)).toEqual(['sam@acme.com', 'alex@acme.com']);
    expect(result.accountDid).toBe(h.owner.did);
    expect(result.keyId).toBe(h.key.id);
    expect(result.savePlan).toBe('registered');
    expect(h.store.reads).toEqual([{ host: TINYCLOUD, userNode: false, ownerDid: h.owner.did }]);
    expect(h.store.listCalls.every((call) => call.prefix === heldPrefix(h.owner.did) && call.limit === 16)).toBe(true);
    expect(h.store.getCalls.every((key) => key.startsWith(heldPrefix(h.owner.did)))).toBe(true);
    expect(h.signed).toEqual([]);
    expect(h.signedBytes).toEqual([]);
  });

  test('records that do not verify count as no match', async () => {
    const { h, service } = setup();
    const prefix = heldPrefix(h.owner.did);
    h.store.put({ key: `${prefix}${'A'.repeat(43)}`, value: 'not a record' });
    h.store.put({ key: `${prefix}${'B'.repeat(43)}`, value: { type: 'TinyCloudHeldCredential', version: 1, credential: mintCredential({ ownerDid: h.owner.did, email: 'x@acme.com', signer: foreignIssuerKey }) } });
    const stranger = newAccount();
    const theirs = await save(h, 'them@acme.com', undefined, stranger.did);
    h.store.put({ key: `${prefix}${theirs.record.recordId}`, value: theirs.record });
    const result = await prepared(service, h);
    expect(result.matches).toEqual([]);
  });

  test('a credential issuer outside the pinned set is refused before anything is looked up', async () => {
    for (const acceptedIssuers of [
      [{ issuerDid: 'did:web:issuer.example.org' }],
      [{ issuerDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK' }],
      [{ issuerDid: ISSUER.issuerDid, kid: `${ISSUER.issuerDid}#other` }],
    ]) {
      const { h, service } = setup();
      let looked = 0;
      h.deps.locate = async () => {
        looked += 1;
        return h.state.location;
      };
      const code = await refusal(service.prepare(h.subject, { audience: AUDIENCE, requirement: { ...EMAIL_DOMAIN_REQUIREMENT, acceptedIssuers } }));
      expect(code).toBe('issuer_not_allowed');
      expect(looked).toBe(0);
      expect(h.store.reads).toEqual([]);
    }
  });

  test('an audience that is not a bare host, or fields outside the contract, are refused', async () => {
    const { h, service } = setup();
    for (const audience of ['https://shop.example.com', 'Shop.Example.com', 'shop.example.com/path', '', 'shop.example.com:443']) {
      expect(await refusal(service.prepare(h.subject, { audience, requirement: EMAIL_DOMAIN_REQUIREMENT }))).toBe('invalid_request');
    }
    expect(await refusal(service.prepare(h.subject, { audience: AUDIENCE, requirement: EMAIL_DOMAIN_REQUIREMENT, message: 'x' }))).toBe('invalid_request');
    expect(await refusal(service.prepare(h.subject, { audience: AUDIENCE, requirement: { ...EMAIL_DOMAIN_REQUIREMENT, discloseClaims: ['email'] } }))).toBe('invalid_request');
    expect(h.store.reads).toEqual([]);
  });

  test('a key id the account does not hold is ignored: the request uses the primary key, same as with no key id', async () => {
    const { h, service } = setup();
    await save(h, 'alex@acme.com');
    const plain = await prepared(service, h);
    const unheld = await prepared(service, h, EMAIL_DOMAIN_REQUIREMENT, { keyId: 'someone-elses-key' });
    const { intentId: a, passkey: pa, ...restA } = plain;
    const { intentId: b, passkey: pb, ...restB } = unheld;
    expect(restB).toEqual(restA);
    expect(a).not.toBe(b);
  });

  test('an account with only a wallet, asked with no key id or one it does not hold, is named as that wallet', async () => {
    const { h, service } = setup();
    const wallet = { ...h.key, id: 'wallet-1', keyType: 'EXTERNAL', sealedBlob: null };
    const asked: string[] = [];
    h.deps.findKey = async (_userId, keyId) => {
      asked.push(keyId);
      return null;
    };
    h.deps.findPrimaryKey = async () => wallet;
    const plain = await service.prepare(h.subject, { audience: AUDIENCE, requirement: EMAIL_DOMAIN_REQUIREMENT });
    const unheld = await service.prepare(h.subject, { audience: AUDIENCE, requirement: EMAIL_DOMAIN_REQUIREMENT, keyId: 'someone-elses-key' });
    const offered = await service.offer(h.subject, { audience: AUDIENCE });
    const named = { kind: 'external' as const, keyId: 'wallet-1', accountDid: h.owner.did };
    expect(plain).toEqual(named);
    expect(unheld).toEqual(named);
    expect(offered).toEqual(named);
    expect(asked).toEqual(['someone-elses-key']);
    expect(h.store.reads).toEqual([]);
    expect(h.unseals).toEqual([]);
  });

  test('a wallet the owner signs in themselves is named without reading anything', async () => {
    const { h, service } = setup({ keyType: 'EXTERNAL' });
    const result = await service.prepare(h.subject, { audience: AUDIENCE, requirement: EMAIL_DOMAIN_REQUIREMENT });
    expect(result).toEqual({ kind: 'external', keyId: h.key.id, accountDid: h.owner.did });
    expect(h.store.reads).toEqual([]);
    expect(h.unseals).toEqual([]);
  });

  test('the node the owner chose is read only through the node egress, under the per-user attempt limit and a slot', async () => {
    const { h, service } = setup();
    h.state.location = { trustedHost: null, ownNodeHost: 'https://node.alex.example' };
    h.state.choseOwnNode = true;
    await save(h, 'alex@acme.com');
    const result = await prepared(service, h);
    expect(result.matches).toHaveLength(1);
    expect(h.egress).toMatchObject({ hosts: ['https://node.alex.example'], attempts: 1, slots: 1 });
    expect(h.store.reads).toEqual([{ host: 'https://node.alex.example', userNode: true, ownerDid: h.owner.did }]);
    expect(result.savePlan).toBe('registered');
    expect(result.needsSetup).toBe(false);

    h.egress.allow = false;
    const limited = await prepared(service, h);
    expect(limited.matches).toEqual([]);
    expect(h.store.reads).toHaveLength(1);
  });

  test('a node that cannot be read counts as no match', async () => {
    const { h, service } = setup();
    h.store.failReads = true;
    expect((await prepared(service, h)).matches).toEqual([]);
  });

  test('save plan: auto-register only when every account-setup rule allows it; never for an owner who chose their own node', async () => {
    const base = () => {
      const { h, service } = setup();
      h.state.location = { trustedHost: null, ownNodeHost: null };
      return { h, service };
    };
    {
      const { h, service } = base();
      expect(await prepared(service, h)).toMatchObject({ savePlan: 'auto-register', needsSetup: false });
    }
    {
      const { h, service } = base();
      h.registration.enabled = false;
      expect(await prepared(service, h)).toMatchObject({ savePlan: 'present-once', needsSetup: true });
    }
    {
      const { h, service } = base();
      h.registration.allowed = false;
      expect((await prepared(service, h)).savePlan).toBe('present-once');
    }
    {
      const { h, service } = base();
      h.registration.plan = { state: 'choose_host' };
      expect((await prepared(service, h)).savePlan).toBe('present-once');
    }
    {
      const { h, service } = base();
      h.registration.plan = { state: 'ready', spaceName: 'credentials', targetSequence: 0, host: { nodeUrl: 'https://node.alex.example', nodeDid: 'did:key:x', placement: 'custom' } };
      expect((await prepared(service, h)).savePlan).toBe('present-once');
    }
    {
      const { h, service } = setup();
      h.state.choseOwnNode = true;
      expect(await prepared(service, h)).toMatchObject({ savePlan: 'present-once', needsSetup: false });
    }
    {
      const { h, service } = base();
      h.state.choseOwnNode = true;
      expect(await prepared(service, h)).toMatchObject({ savePlan: 'present-once', needsSetup: true });
    }
    {
      const { h, service } = setup();
      h.deps.locate = async () => {
        throw new Error('registry unavailable');
      };
      expect(await prepared(service, h)).toMatchObject({ savePlan: 'present-once', needsSetup: false });
    }
  });

  test('prepare is limited per user, and to two at a time', async () => {
    const { h, service } = setup();
    for (let i = 0; i < 20; i += 1) await prepared(service, h);
    expect(await refusal(service.prepare(h.subject, { audience: AUDIENCE, requirement: EMAIL_DOMAIN_REQUIREMENT }))).toBe('rate_limited');

    const second = setup();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    second.h.deps.locate = async () => {
      await gate;
      return second.h.state.location;
    };
    const running = [prepared(second.service, second.h), prepared(second.service, second.h)];
    expect(await refusal(second.service.prepare(second.h.subject, { audience: AUDIENCE, requirement: EMAIL_DOMAIN_REQUIREMENT }))).toBe('rate_limited');
    release();
    await Promise.all(running);
    await prepared(second.service, second.h);
  });
});

describe('presentCredential held presentation', () => {
  test('signs a held presentation that discloses only the requested claim, for the verified site, within three minutes', async () => {
    const { h, service } = setup();
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h);
    const result = await service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge({ challengeId: 'gate_0123456789abcdef' }) }) as HeldResult;
    expect(result.kind).toBe('held');
    expect(result.accountDid).toBe(h.owner.did);
    expect(result.challengeId).toBe('gate_0123456789abcdef');
    expect(result).not.toHaveProperty('disclosedClaims');
    const verified = verifyHeldEmailCredential(result.presentation.sdJwt, {
      now: NOW, issuerSet: testIssuerSet(), acceptedIssuers: [{ issuerDid: ISSUER.issuerDid }], didMethods: PRESENT_CREDENTIAL_DID_METHODS, owner: h.owner.did,
    });
    expect(verified.claims).toEqual({ emailDomain: 'acme.com' });
    checkReturnedPresentation(result.presentation, { now: NOW, audience: AUDIENCE, account: h.owner.did });
    const { message, signature } = result.presentation.siwe;
    expect(message.startsWith(`${AUDIENCE} wants you to sign in`)).toBe(true);
    expect(message).toContain(`\nNonce: ${NONCE}\n`);
    expect(message).toContain('Expiration Time: 2026-12-18T12:03:00Z');
    expect(await verifyMessage({ address: h.owner.address, message, signature: signature as `0x${string}` })).toBe(true);
    expect(h.signed).toEqual([message]);
    expect(messageApprovalSensitivity(message, h.owner.address)).toBe('standard');
  });

  test('the presentation ends with the site challenge or the credential, when sooner', async () => {
    const { h, service } = setup();
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h);
    const result = await service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge({ expiresAt: '2026-12-18T12:01:00.900Z' }) }) as HeldResult;
    expect(result.presentation.siwe.message).toContain('Expiration Time: 2026-12-18T12:01:00Z');

    const again = await prepared(service, h);
    expect(await refusal(service.sign(h.subject, { intentId: again.intentId, recordId: saved.record.recordId, challenge: heldChallenge({ expiresAt: '2026-12-18T11:59:00Z' }) }))).toBe('challenge_expired');
  });

  test('exactEmail discloses the email alone', async () => {
    const { h, service } = setup();
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h, EXACT_EMAIL_REQUIREMENT);
    const result = await service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge() }) as HeldResult;
    const verified = verifyHeldEmailCredential(result.presentation.sdJwt, {
      now: NOW, issuerSet: testIssuerSet(), acceptedIssuers: [{ issuerDid: ISSUER.issuerDid }], didMethods: PRESENT_CREDENTIAL_DID_METHODS, owner: h.owner.did,
    });
    expect(verified.claims).toEqual({ email: 'alex@acme.com' });
  });

  test('every signature passes the passkey setting at the level the classifier gives its bytes; a refusal keeps the request', async () => {
    const { h, service } = setup();
    h.state.passkey = (_sensitivity, assertion) => (assertion === 'good' ? 'ok' : assertion ? 'invalid' : 'required');
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h);
    expect(ready.passkey).toMatchObject({ required: true });
    expect(h.passkeyOffers.at(-1)).toMatchObject({ sensitivity: 'standard', binding: { purpose: 'present-credential-sign' } });

    let caught: unknown;
    try {
      await service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge() });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(PresentCredentialPasskeyRefusal);
    expect((caught as PresentCredentialPasskeyRefusal).passkey).toMatchObject({ required: true });
    expect(h.signed).toEqual([]);

    const result = await service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge(), passkeyAssertion: 'good' });
    expect(result.kind).toBe('held');
    expect(h.passkeyChecks.map((check) => check.sensitivity)).toEqual(['standard', 'standard']);
    expect(h.passkeyChecks[0]!.binding).toEqual(h.passkeyOffers[0]!.binding);
    expect(await refusal(service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge(), passkeyAssertion: 'good' }))).toBe('request_ended');
  });

  test('a request is used once, by its own session, within five minutes', async () => {
    const { h, service } = setup();
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h);
    expect(await refusal(service.sign({ ...h.subject, sessionId: 'session-2' }, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge() }))).toBe('request_ended');
    h.clock.now = new Date(NOW.getTime() + 5 * 60_000);
    expect(await refusal(service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge() }))).toBe('request_ended');
  });

  test('two sign-ins sent at once for one request: exactly one goes ahead', async () => {
    const { h, service } = setup();
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h);
    const body = { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge() };
    const results = await Promise.allSettled([service.sign(h.subject, body), service.sign(h.subject, body)]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    const refused = results.find((result) => result.status === 'rejected') as PromiseRejectedResult;
    expect((refused.reason as PresentCredentialError).code).toBe('request_ended');
    expect(h.signed).toHaveLength(1);
  });

  test('a sign-in that is refused before it starts leaves the request ready for another try', async () => {
    const { h, service } = setup();
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h);
    expect(await refusal(service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: { kind: 'held', nonce: 'short' } }))).toBe('invalid_challenge');
    const result = await service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge: heldChallenge() });
    expect(result.kind).toBe('held');
  });

  test('only a record read for this request can be presented', async () => {
    const { h, service } = setup();
    const ready = await prepared(service, h);
    const later = await save(h, 'alex@acme.com');
    expect(await refusal(service.sign(h.subject, { intentId: ready.intentId, recordId: later.record.recordId, challenge: heldChallenge() }))).toBe('not_presentable');
  });

  test('site-supplied message bytes and short nonces are refused', async () => {
    const { h, service } = setup();
    const saved = await save(h, 'alex@acme.com');
    const ready = await prepared(service, h);
    for (const challenge of [
      { kind: 'held', nonce: NONCE, message: 'example.com wants you to sign in' },
      { kind: 'held', nonce: 'short1234' },
      { kind: 'held', nonce: `${NONCE}!` },
    ]) {
      expect(await refusal(service.sign(h.subject, { intentId: ready.intentId, recordId: saved.record.recordId, challenge }))).toBe('invalid_challenge');
    }
    expect(await refusal(service.sign(h.subject, { intentId: ready.intentId, message: 'x', challenge: heldChallenge() }))).toBe('invalid_request');
    expect(h.signed).toEqual([]);
  });
});

describe('presentCredential owner access', () => {
  test('signs the exact owner-access sign-in, with the challenge times written as sent', async () => {
    const { h, service } = setup();
    const ready = await service.offer(h.subject, { audience: AUDIENCE });
    if (ready.kind !== 'managed') throw new Error('expected managed');
    const result = await service.sign(h.subject, { intentId: ready.intentId, challenge: ownerChallenge() }) as OwnerResult;
    const expected = composeOwnerAccessMessage({
      host: AUDIENCE, address: h.owner.address, nonce: NONCE, issuedAt: '2026-12-18T11:59:30.123Z', expiresAt: '2026-12-18T12:04:30.456Z',
    })!;
    expect(h.signed).toEqual([expected]);
    expect(expected).toContain('Issued At: 2026-12-18T11:59:30.123Z');
    expect(result).toMatchObject({ kind: 'owner', accountDid: h.owner.did, keyId: h.key.id, challengeId: 'chal_0123456789abcdef', nonce: NONCE });
    expect(await verifyMessage({ address: h.owner.address, message: expected, signature: result.signature as `0x${string}` })).toBe(true);
    expect(h.store.reads).toEqual([]);
    expect(h.passkeyChecks.map((check) => check.sensitivity)).toEqual(['standard']);
  });

  test('refuses an owner challenge outside the rules', async () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ nonce: 'abc123' }, 'invalid_challenge'],
      [{ challengeId: 'short' }, 'invalid_challenge'],
      [{ challengeId: 'has space in it 0000' }, 'invalid_challenge'],
      [{ issuedAt: '2026-12-18T12:01:00.001Z', expiresAt: '2026-12-18T12:05:00Z' }, 'invalid_challenge'],
      [{ issuedAt: '2026-12-18T11:50:00Z', expiresAt: '2026-12-18T12:00:00Z' }, 'challenge_expired'],
      [{ issuedAt: '2026-12-18T11:55:00Z', expiresAt: '2026-12-18T12:05:00.001Z' }, 'invalid_challenge'],
      [{ issuedAt: '2026-12-18 11:55:00' }, 'invalid_challenge'],
      [{ message: 'shop.example.com wants you to sign in' }, 'invalid_challenge'],
    ];
    for (const [change, code] of cases) {
      const { h, service } = setup();
      const ready = await service.offer(h.subject, { audience: AUDIENCE });
      if (ready.kind !== 'managed') throw new Error('expected managed');
      expect(await refusal(service.sign(h.subject, { intentId: ready.intentId, challenge: ownerChallenge(change) }))).toBe(code);
      expect(h.signed).toEqual([]);
    }
  });

  test('accepts an owner challenge issued up to a minute ahead and running ten minutes', async () => {
    const { h, service } = setup();
    const ready = await service.offer(h.subject, { audience: AUDIENCE });
    if (ready.kind !== 'managed') throw new Error('expected managed');
    const result = await service.sign(h.subject, { intentId: ready.intentId, challenge: ownerChallenge({ issuedAt: '2026-12-18T12:01:00Z', expiresAt: '2026-12-18T12:11:00Z' }) });
    expect(result.kind).toBe('owner');
  });
});

describe('presentCredential first-time verification', () => {
  async function start(h: Harness, service: ReturnType<typeof createPresentCredentialService>, email = 'alex@acme.com', requirement: unknown = EMAIL_DOMAIN_REQUIREMENT) {
    const ready = await prepared(service, h, requirement);
    const started = await service.acquireStart(h.subject, { intentId: ready.intentId, email });
    return { ready, started };
  }

  test('checks the email domain before any code is sent', async () => {
    const { h, service } = setup();
    const ready = await prepared(service, h);
    expect(await refusal(service.acquireStart(h.subject, { intentId: ready.intentId, email: 'alex@other.org' }))).toBe('email_not_allowed');
    expect(await refusal(service.acquireStart(h.subject, { intentId: ready.intentId, email: 'not-an-email' }))).toBe('invalid_request');
    expect(h.witness.sent).toEqual([]);
  });

  test('verifies, saves to the exact key on TinyCloud and presents, with one passkey assertion bound to the whole step', async () => {
    const { h, service } = setup();
    h.state.passkey = (_sensitivity, assertion) => (assertion === 'good' ? 'ok' : 'required');
    const { ready, started } = await start(h, service, ' Alex@Acme.com ');
    expect(h.witness.sent).toEqual(['alex@acme.com']);
    expect(h.witness.signerArmedAtRequest).toBe(false);
    expect(h.signedBytes).toEqual([]);
    expect(started.passkey).toMatchObject({ required: true });
    const acquireOffer = h.passkeyOffers.at(-1)!;
    expect(acquireOffer).toMatchObject({ sensitivity: 'sensitive', binding: { purpose: 'present-credential-acquire' } });

    expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' }))).toBe('passkey_approval_required');
    expect(h.witness.completed).toBe(0);

    const done = await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '1234-5678', passkeyAssertion: 'good' });
    expect(done).toEqual({ acquiredAndSaved: true, savePromised: true });
    expect(h.passkeyChecks.filter((check) => check.binding.purpose === 'present-credential-acquire')).toHaveLength(2);
    expect(h.passkeyChecks.at(-1)).toMatchObject({ sensitivity: 'sensitive', binding: acquireOffer.binding });
    expect(h.signedBytes).toHaveLength(1);
    expect(parseCredentialSigningMessage(h.signedBytes[0]!)?.kind).toBe('account-binding');
    expect(h.store.writes).toHaveLength(1);
    expect(h.store.writes[0]!.host).toBe(TINYCLOUD);
    expect(h.store.writes[0]!.exactKey.startsWith(heldPrefix(h.owner.did))).toBe(true);

    const checksBefore = h.passkeyChecks.length;
    const result = await service.sign(h.subject, { intentId: ready.intentId, challenge: heldChallenge() }) as HeldResult;
    expect(result.acquiredAndSaved).toBe(true);
    expect(h.passkeyChecks.length).toBe(checksBefore);
    expect(h.signed).toHaveLength(1);
  });

  test('the bound digest changes with the email', async () => {
    const one = setup();
    await start(one.h, one.service, 'alex@acme.com');
    const two = setup();
    await start(two.h, two.service, 'sam@acme.com');
    expect(one.h.passkeyOffers.at(-1)!.binding.requestDigest).not.toBe(two.h.passkeyOffers.at(-1)!.binding.requestDigest);
  });

  test('a pasted code is taken without spaces or hyphens; anything but eight digits is refused locally', async () => {
    const { h, service } = setup();
    const { ready } = await start(h, service);
    expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '1234' }))).toBe('code_format');
    expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: 'abcd efgh' }))).toBe('code_format');
    expect(h.witness.completed).toBe(0);
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: ' 1234 5678 ' })).toMatchObject({ acquiredAndSaved: true });
  });

  test('a wrong code can be tried again; an ended code needs a new one', async () => {
    const { h, service } = setup();
    const { ready } = await start(h, service);
    h.witness.rejectNext = { code: 'CODE_REJECTED', recoverable: true };
    expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '11111111' }))).toBe('code_rejected');
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '22222222' })).toMatchObject({ acquiredAndSaved: true });

    const second = setup();
    const again = await start(second.h, second.service);
    second.h.witness.rejectNext = { code: 'SESSION_EXPIRED', recoverable: false };
    expect(await refusal(second.service.acquireComplete(second.h.subject, { intentId: again.ready.intentId, code: '11111111' }))).toBe('code_ended');
    expect(await refusal(second.service.acquireComplete(second.h.subject, { intentId: again.ready.intentId, code: '22222222' }))).toBe('request_ended');
    await second.service.acquireStart(second.h.subject, { intentId: again.ready.intentId, email: 'alex@acme.com' });
    expect(await second.service.acquireComplete(second.h.subject, { intentId: again.ready.intentId, code: '22222222' })).toMatchObject({ acquiredAndSaved: true });
  });

  test('the account binding is signed only when it is the pinned one for this account', async () => {
    const { h, service } = setup();
    const { ready } = await start(h, service);
    h.witness.bindingOverrides = { audience: 'tinycloud://elsewhere' };
    await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' }));
    expect(h.signedBytes).toEqual([]);
    expect(h.store.writes).toEqual([]);
  });

  test('a credential for another email, or from another issuer key, is not presented or saved', async () => {
    const { h, service } = setup();
    const { ready } = await start(h, service);
    h.witness.issueFor = 'sam@acme.com';
    expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' }))).toBe('not_presentable');
    expect(h.store.writes).toEqual([]);

    const second = setup();
    const again = await start(second.h, second.service);
    second.h.witness.issueSigner = foreignIssuerKey;
    expect(await refusal(second.service.acquireComplete(second.h.subject, { intentId: again.ready.intentId, code: '12345678' }))).toBe('not_presentable');
  });

  test('a save that fails still presents, and says it was not saved', async () => {
    const { h, service } = setup();
    h.store.failWrites = true;
    const { ready } = await start(h, service);
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' })).toEqual({ acquiredAndSaved: false, savePromised: true });
    const result = await service.sign(h.subject, { intentId: ready.intentId, challenge: heldChallenge() }) as HeldResult;
    expect(result.acquiredAndSaved).toBe(false);
  });

  test('an owner who chose their own node is never written to TinyCloud: the credential is presented once', async () => {
    const { h, service } = setup();
    h.state.choseOwnNode = true;
    const { ready, started } = await start(h, service);
    expect(started.savePlan).toBe('present-once');
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' })).toEqual({ acquiredAndSaved: false, savePromised: false });
    expect(h.store.writes).toEqual([]);
    expect(h.registration.registered).toBe(0);
  });

  test('the owner choosing their own node after prepare still stops the write', async () => {
    const { h, service } = setup();
    const { ready } = await start(h, service);
    h.state.choseOwnNode = true;
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' })).toEqual({ acquiredAndSaved: false, savePromised: true });
    expect(h.store.writes).toEqual([]);
  });

  test('auto-register registers the space on TinyCloud first, then writes; a registration that fails saves nothing', async () => {
    const { h, service } = setup();
    h.state.location = { trustedHost: null, ownNodeHost: null };
    const { ready } = await start(h, service);
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' })).toMatchObject({ acquiredAndSaved: true });
    expect(h.registration.registered).toBe(1);
    expect(h.store.writes.map((write) => write.host)).toEqual([TINYCLOUD]);

    const second = setup();
    second.h.state.location = { trustedHost: null, ownNodeHost: null };
    second.h.registration.outcome = 'failed';
    const again = await start(second.h, second.service);
    expect(await second.service.acquireComplete(second.h.subject, { intentId: again.ready.intentId, code: '12345678' })).toMatchObject({ acquiredAndSaved: false });
    expect(second.h.store.writes).toEqual([]);
  });

  test('an owner whose credentials space is on their own node saves there alone, through the node egress, in an exact-key write', async () => {
    const { h, service } = setup();
    const ownNode = 'https://node.alex.example';
    h.state.location = { trustedHost: null, ownNodeHost: ownNode };
    h.state.ownNode = ownNode;
    h.state.choseOwnNode = true;
    const { ready, started } = await start(h, service);
    expect(ready).toMatchObject({ savePlan: 'registered', needsSetup: false });
    expect(started).toMatchObject({ savePlan: 'registered', needsSetup: false });
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' })).toEqual({ acquiredAndSaved: true, savePromised: true });
    expect(h.store.writes).toHaveLength(1);
    expect(h.store.writes[0]).toMatchObject({ host: ownNode, userNode: true });
    expect(h.store.writes[0]!.exactKey.startsWith(heldPrefix(h.owner.did))).toBe(true);
    expect(h.store.writes[0]!.exactKey.length).toBe(heldPrefix(h.owner.did).length + 43);
    expect(h.egress).toMatchObject({ hosts: [ownNode, ownNode], attempts: 2, slots: 2 });
    expect(h.registration.registered).toBe(0);
    const result = await service.sign(h.subject, { intentId: ready.intentId, challenge: heldChallenge() }) as HeldResult;
    expect(result.acquiredAndSaved).toBe(true);
  });

  test('an own node that is offline, refuses the write, or is out of attempts still presents, and says it was not saved', async () => {
    const ownNode = 'https://node.alex.example';
    const ownNodeSetup = () => {
      const { h, service } = setup();
      h.state.location = { trustedHost: null, ownNodeHost: ownNode };
      h.state.ownNode = ownNode;
      h.state.choseOwnNode = true;
      return { h, service };
    };
    const cases: ((h: Harness) => void)[] = [
      (h) => {
        h.deps.runUserNode = async () => {
          throw new Error('own node offline');
        };
      },
      (h) => {
        h.store.failWrites = true;
      },
      (h) => {
        h.egress.allow = false;
      },
      (h) => {
        h.state.ownNode = 'https://other.alex.example';
      },
    ];
    for (const arrange of cases) {
      const { h, service } = ownNodeSetup();
      const { ready } = await start(h, service);
      arrange(h);
      expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' })).toEqual({ acquiredAndSaved: false, savePromised: true });
      expect(h.store.writes.every((write) => write.host === ownNode)).toBe(true);
      expect(h.registration.registered).toBe(0);
      const result = await service.sign(h.subject, { intentId: ready.intentId, challenge: heldChallenge() }) as HeldResult;
      expect(result.acquiredAndSaved).toBe(false);
    }
  });

  test('an owner who chose their own node with no credentials space there is shared once and asked to finish setup', async () => {
    const { h, service } = setup();
    h.state.location = { trustedHost: null, ownNodeHost: null };
    h.state.ownNode = 'https://node.alex.example';
    h.state.choseOwnNode = true;
    const { ready, started } = await start(h, service);
    expect(ready).toMatchObject({ savePlan: 'present-once', needsSetup: true });
    expect(started).toMatchObject({ savePlan: 'present-once', needsSetup: true });
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' })).toEqual({ acquiredAndSaved: false, savePromised: false });
    expect(h.store.writes).toEqual([]);
    expect(h.registration.registered).toBe(0);
  });

  test('two code entries sent at once for one request: exactly one goes ahead', async () => {
    const { h, service } = setup();
    const { ready } = await start(h, service);
    const body = { intentId: ready.intentId, code: '12345678' };
    const results = await Promise.allSettled([service.acquireComplete(h.subject, body), service.acquireComplete(h.subject, body)]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    const refused = results.find((result) => result.status === 'rejected') as PromiseRejectedResult;
    expect((refused.reason as PresentCredentialError).code).toBe('request_ended');
    expect(h.witness.completed).toBe(1);
    expect(h.store.writes).toHaveLength(1);
  });

  test('a code entry refused by the passkey setting leaves the request ready for another try', async () => {
    const { h, service } = setup();
    h.state.passkey = (_sensitivity, assertion) => (assertion === 'good' ? 'ok' : 'required');
    const { ready } = await start(h, service);
    expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' }))).toBe('passkey_approval_required');
    expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678', passkeyAssertion: 'good' })).toMatchObject({ acquiredAndSaved: true });
  });

  test('the passkey that verified the email covers the sign-in for at most five minutes from when it passed', async () => {
    const run = async (signAfterMs: number) => {
      const { h, service } = setup();
      h.state.passkey = (_sensitivity, assertion) => (assertion === 'good' ? 'ok' : 'required');
      const { ready } = await start(h, service);
      h.clock.now = new Date(NOW.getTime() + 60_000);
      h.witness.rejectNext = { code: 'CODE_REJECTED', recoverable: true };
      expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '11111111', passkeyAssertion: 'good' }))).toBe('code_rejected');
      h.clock.now = new Date(NOW.getTime() + 4 * 60_000 + 30_000);
      expect(await service.acquireComplete(h.subject, { intentId: ready.intentId, code: '22222222' })).toMatchObject({ acquiredAndSaved: true });
      h.clock.now = new Date(NOW.getTime() + 60_000 + signAfterMs);
      const checks = h.passkeyChecks.length;
      const outcome = await service.sign(h.subject, { intentId: ready.intentId, challenge: heldChallenge() })
        .then((result) => result.kind, (error) => (error as PresentCredentialError).code);
      return { outcome, checks: h.passkeyChecks.length - checks };
    };
    expect(await run(5 * 60_000 - 1_000)).toEqual({ outcome: 'held', checks: 0 });
    expect(await run(5 * 60_000)).toEqual({ outcome: 'request_ended', checks: 0 });
  });

  test('sending codes is limited per user and per destination email', async () => {
    const { h, service } = setup();
    const ready = await prepared(service, h);
    for (let i = 0; i < 3; i += 1) await service.acquireStart(h.subject, { intentId: ready.intentId, email: 'alex@acme.com' });
    expect(await refusal(service.acquireStart(h.subject, { intentId: ready.intentId, email: 'ALEX@acme.com' }))).toBe('rate_limited');
    await service.acquireStart(h.subject, { intentId: ready.intentId, email: 'sam@acme.com' });
    await service.acquireStart(h.subject, { intentId: ready.intentId, email: 'kim@acme.com' });
    expect(await refusal(service.acquireStart(h.subject, { intentId: ready.intentId, email: 'lee@acme.com' }))).toBe('rate_limited');
    expect(h.witness.sent).toHaveLength(5);
  });

  test('the pending verification lasts five minutes', async () => {
    const { h, service } = setup();
    const { ready } = await start(h, service);
    h.clock.now = new Date(NOW.getTime() + 5 * 60_000 + 1);
    expect(await refusal(service.acquireComplete(h.subject, { intentId: ready.intentId, code: '12345678' }))).toBe('request_ended');
  });
});

describe('presentCredential witness egress', () => {
  test('reaches the credentials witness alone, with no redirects', async () => {
    const seen: { url: string; redirect?: RequestRedirect }[] = [];
    const fetcher = pinnedWitnessFetch(async (input, init) => {
      seen.push({ url: String(input), redirect: init?.redirect });
      return new Response('{}');
    });
    await fetcher('https://witness.credentials.org/v1/requests', { method: 'POST' });
    await expect(fetcher('https://witness.credentials.org.elsewhere.example/v1')).rejects.toThrow();
    await expect(fetcher('http://witness.credentials.org/v1')).rejects.toThrow();
    await expect(fetcher('https://node.tinycloud.xyz/')).rejects.toThrow();
    expect(seen).toEqual([{ url: 'https://witness.credentials.org/v1/requests', redirect: 'error' }]);
  });
});
