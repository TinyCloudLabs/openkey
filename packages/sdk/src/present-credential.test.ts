// @ts-expect-error bun:test is a runtime-only module
import { afterEach, describe, expect, test } from 'bun:test';
import { OpenKey } from './index';
import {
  PRESENT_CREDENTIAL_DOMAIN,
  checkPresentCredentialResult,
  createPresentCredentialSession,
  validatePresentCredentialChallenge,
  validatePresentCredentialRequest,
  type PresentCredentialRequestV1,
} from './present-credential';

const HOST = 'https://openkey.test';
const ISSUER = { issuerDid: 'did:web:issuer.credentials.org' };
const NONCE = 'abcdefghijklmnopqrstuvwxyz012345';
const ACCOUNT = 'did:pkh:eip155:1:0x52908400098527886E0F7030069857D2E4169EE7';
const SIGNATURE = `0x${'1'.repeat(128)}1b`;
const OWNER_HINT = 'A'.repeat(43);

const domainRequest = (extra: Partial<PresentCredentialRequestV1> = {}): PresentCredentialRequestV1 => ({
  protocolVersion: 1,
  requirements: [{
    kind: 'emailDomain',
    profile: 'tinycloud.email-held/v1',
    vct: 'opencredentials.email/v1',
    domains: ['acme.com'],
    discloseClaims: ['emailDomain'],
    acceptedIssuers: [ISSUER],
  }],
  nonce: NONCE,
  ...extra,
});

const previous = { window: globalThis.window, document: globalThis.document };
afterEach(() => {
  (globalThis as any).window = previous.window;
  (globalThis as any).document = previous.document;
});

function harness(options: { protocol?: string; userActivationActive?: boolean; userAgent?: string } = {}) {
  const listeners = new Set<(event: any) => void>();
  const posted: any[] = [];
  const opened: string[] = [];
  const frames: string[] = [];
  const created: any[] = [];
  const source = { closed: false, close() { this.closed = true; }, postMessage(value: any) { posted.push(value); } };
  const element = (): any => {
    const node: any = {
      style: {},
      contentWindow: source,
      children: [],
      removed: false,
      classList: { add() {} },
      set src(value: string) { frames.push(value); },
      set innerHTML(_value: string) {},
      setAttribute() {},
      addEventListener() {},
      remove() { this.removed = true; },
      querySelector() { return null; },
      appendChild(child: any) { this.children.push(child); return child; },
      attachShadow: element,
    };
    created.push(node);
    return node;
  };
  (globalThis as any).document = { createElement: element, body: element() };
  (globalThis as any).window = {
    location: { origin: `${options.protocol ?? 'https:'}//app.test`, hostname: 'app.test', protocol: options.protocol ?? 'https:' },
    navigator: {
      userAgent: options.userAgent ?? 'test',
      ...(options.userActivationActive !== undefined ? { userActivation: { isActive: options.userActivationActive } } : {}),
    },
    screenX: 0,
    screenY: 0,
    outerWidth: 1024,
    outerHeight: 768,
    innerHeight: 800,
    matchMedia: () => ({ matches: false }),
    open: (url: string) => { opened.push(url); return source; },
    addEventListener(type: string, callback: any) { if (type === 'message') listeners.add(callback); },
    removeEventListener(type: string, callback: any) { if (type === 'message') listeners.delete(callback); },
    dispatchEvent() {},
  };
  return {
    client: new OpenKey({ host: HOST }),
    posted,
    opened,
    frames,
    source,
    /** The new-window offers the modal has shown, as elements. */
    offers: () => created.filter((node) => node.className === 'ok-new-window'),
    send(data: any, overrides: { origin?: string; source?: any } = {}) {
      for (const callback of [...listeners]) callback({ origin: overrides.origin ?? HOST, source: overrides.source ?? source, data });
    },
  };
}

function requestIdOf(url: string): string {
  return new URL(url).searchParams.get('requestId') as string;
}

describe('validatePresentCredentialRequest', () => {
  test('accepts an emailDomain request and fills defaults', () => {
    expect(validatePresentCredentialRequest(domainRequest({ emailHint: ' alex@acme.com ' }))).toEqual({
      protocolVersion: 1,
      requirements: domainRequest().requirements as any,
      emailHint: 'alex@acme.com',
      allowAcquire: true,
    });
  });

  test('accepts an owner-only request: no requirements with ownerHint and getChallenge', () => {
    const request = { protocolVersion: 1 as const, requirements: [], ownerHint: OWNER_HINT, getChallenge: async () => ({ kind: 'held' as const, nonce: NONCE }) };
    expect(validatePresentCredentialRequest(request)).toMatchObject({ requirements: [], ownerHint: OWNER_HINT });
  });

  test('refuses request shapes with INVALID_REQUEST', () => {
    const getChallenge = async () => ({ kind: 'held' as const, nonce: NONCE });
    const bad: unknown[] = [
      null,
      { ...domainRequest(), protocolVersion: 2 },
      { ...domainRequest(), audience: 'app.test' },
      { protocolVersion: 1, requirements: [], nonce: NONCE },
      { protocolVersion: 1, requirements: [], ownerHint: OWNER_HINT, nonce: NONCE },
      domainRequest({ nonce: undefined }),
      domainRequest({ getChallenge }),
      domainRequest({ nonce: 'short' }),
      domainRequest({ nonce: `${NONCE}!` }),
      domainRequest({ ownerHint: 'not a hint' }),
      domainRequest({ challengeExpiresAt: 'tomorrow' }),
      domainRequest({ allowAcquire: 'no' as any }),
      { ...domainRequest(), requirements: [{ ...domainRequest().requirements[0], domains: ['ACME.com'] }] },
      { ...domainRequest(), requirements: [{ ...domainRequest().requirements[0], domains: [] }] },
      { ...domainRequest(), requirements: [{ ...domainRequest().requirements[0], discloseClaims: ['email'] }] },
      { ...domainRequest(), requirements: [{ ...domainRequest().requirements[0], acceptedIssuers: [] }] },
      { ...domainRequest(), requirements: [{ kind: 'exactEmail', profile: 'tinycloud.email-held/v1', vct: 'opencredentials.email/v1', discloseClaims: ['emailDomain'], acceptedIssuers: [ISSUER] }] },
      { ...domainRequest(), requirements: [domainRequest().requirements[0], domainRequest().requirements[0]] },
    ];
    for (const request of bad) {
      expect(() => validatePresentCredentialRequest(request)).toThrow();
      try { validatePresentCredentialRequest(request); } catch (error) { expect((error as any).code).toBe('INVALID_REQUEST'); }
    }
  });

  test('refuses issuers outside the accepted set with ISSUER_NOT_ALLOWED', () => {
    for (const issuer of [
      { issuerDid: 'did:web:elsewhere.example' },
      { issuerDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK' },
      { issuerDid: 'did:ion:abc' },
      { issuerDid: 'did:web:issuer.credentials.org', kid: 'did:web:issuer.credentials.org#other' },
    ]) {
      const request = { ...domainRequest(), requirements: [{ ...domainRequest().requirements[0], acceptedIssuers: [issuer] }] };
      try {
        validatePresentCredentialRequest(request);
        throw new Error('accepted');
      } catch (error) {
        expect((error as any).code).toBe('ISSUER_NOT_ALLOWED');
      }
    }
  });

  test('domains follow the DNS name rule the widget and the API share', () => {
    const withDomains = (domains: string[]) => ({ ...domainRequest(), requirements: [{ ...domainRequest().requirements[0], domains }] });
    for (const domain of ['acme.com', 'mail.acme.co.uk', 'xn--bcher-kva.example', 'a1.b2.io']) {
      expect(PRESENT_CREDENTIAL_DOMAIN.test(domain)).toBe(true);
      expect(() => validatePresentCredentialRequest(withDomains([domain]))).not.toThrow();
    }
    for (const domain of ['acme', 'acme.123', 'acme.c', 'Acme.com', '-acme.com', 'acme-.com', 'acme..com', '.acme.com', 'acme.com.', `${'a'.repeat(64)}.com`]) {
      expect(PRESENT_CREDENTIAL_DOMAIN.test(domain)).toBe(false);
      expect(() => validatePresentCredentialRequest(withDomains([domain]))).toThrow();
    }
  });

  test('strips control and direction characters from displayName', () => {
    expect(validatePresentCredentialRequest(domainRequest({ displayName: ' Acme\u202e Docs\u0007 ' })).displayName).toBe('Acme Docs');
  });
});

describe('validatePresentCredentialChallenge', () => {
  test('accepts held and owner challenges, keeping owner times verbatim', () => {
    expect(validatePresentCredentialChallenge({ kind: 'held', nonce: NONCE })).toEqual({ kind: 'held', nonce: NONCE });
    const owner = { kind: 'owner', challengeId: 'challenge_1234567', nonce: NONCE, issuedAt: '2026-12-18T10:00:00.123Z', expiresAt: '2026-12-18T10:05:00.123Z' };
    expect(validatePresentCredentialChallenge(owner)).toEqual(owner as any);
  });

  test('refuses an owner challenge carrying message bytes or malformed fields', () => {
    const owner = { kind: 'owner', challengeId: 'challenge_1234567', nonce: NONCE, issuedAt: '2026-12-18T10:00:00.123Z', expiresAt: '2026-12-18T10:05:00.123Z' };
    for (const bad of [
      { ...owner, message: 'anything' },
      { ...owner, challengeId: 'short' },
      { ...owner, nonce: 'deadbeef' },
      { ...owner, issuedAt: '2026-12-18 10:00:00' },
      { kind: 'held', nonce: NONCE, challengeId: 'bad id with spaces' },
      { kind: 'other', nonce: NONCE },
    ]) {
      expect(() => validatePresentCredentialChallenge(bad)).toThrow();
    }
  });
});

describe('createPresentCredentialSession', () => {
  function driver(request: PresentCredentialRequestV1) {
    const posted: any[] = [];
    const outcomes: any[] = [];
    const reopened: number[] = [];
    const session = createPresentCredentialSession({
      requestId: 'req_1',
      request,
      widgetRequest: validatePresentCredentialRequest(request),
      post: (message) => posted.push(message),
      finish: (outcome) => outcomes.push(outcome),
      onReopen: () => reopened.push(1),
    });
    return { session, posted, outcomes, reopened };
  }
  const envelope = { requestId: 'req_1', protocolVersion: 1 };

  test('sends the request on ready without functions or nonce, and ignores other request ids', () => {
    const { session, posted } = driver(domainRequest());
    session.handle({ type: 'openkey:ready', requestId: 'other', protocolVersion: 1 });
    expect(posted).toEqual([]);
    session.handle({ type: 'openkey:ready', ...envelope });
    expect(posted).toHaveLength(1);
    expect(posted[0].type).toBe('openkey:present-credential:request');
    expect(JSON.stringify(posted[0])).not.toContain(NONCE);
  });

  test('a window that loads again after signing in gets the request again, until it asks for the challenge', async () => {
    const { session, posted } = driver(domainRequest());
    session.handle({ type: 'openkey:ready', ...envelope });
    session.handle({ type: 'openkey:ready', ...envelope });
    expect(posted.map((message) => message.type)).toEqual(['openkey:present-credential:request', 'openkey:present-credential:request']);
    session.handle({ type: 'openkey:present-credential:challenge-request', ...envelope, accountDid: ACCOUNT, keyId: 'key_1' });
    await Promise.resolve();
    session.handle({ type: 'openkey:ready', ...envelope });
    expect(posted.filter((message) => message.type === 'openkey:present-credential:request')).toHaveLength(2);
  });

  test('asks getChallenge only after the widget names the account, once', async () => {
    const calls: unknown[] = [];
    const { session, posted, outcomes } = driver(domainRequest({
      nonce: undefined,
      getChallenge: async (ctx) => { calls.push(ctx); return { kind: 'held', nonce: NONCE, challengeId: 'challenge_1234567' }; },
    }));
    session.handle({ type: 'openkey:ready', ...envelope });
    expect(calls).toEqual([]);
    session.handle({ type: 'openkey:present-credential:challenge-request', ...envelope, accountDid: ACCOUNT, keyId: 'key_1' });
    session.handle({ type: 'openkey:present-credential:challenge-request', ...envelope, accountDid: ACCOUNT, keyId: 'key_1' });
    await Promise.resolve();
    await Promise.resolve();
    expect(calls).toEqual([{ accountDid: ACCOUNT, keyId: 'key_1' }]);
    expect(posted[1]).toEqual({ type: 'openkey:present-credential:challenge-response', ...envelope, challenge: { kind: 'held', nonce: NONCE, challengeId: 'challenge_1234567' } });
    const message = `app.test wants you to sign in with your Ethereum account:\n0x52908400098527886E0F7030069857D2E4169EE7\n\nPresent a TinyCloud held credential\n\nURI: https://app.test\nVersion: 1\nChain ID: 1\nNonce: ${NONCE}\nIssued At: 2026-12-18T10:00:00Z`;
    session.handle({
      type: 'openkey:present-credential:response', ...envelope, success: true,
      result: { kind: 'held', accountDid: ACCOUNT, keyId: 'key_1', presentation: { sdJwt: 'a~b~', siwe: { message, signature: SIGNATURE } }, disclosedClaims: { emailDomain: 'acme.com' } },
    });
    expect(outcomes).toEqual([{ ok: true, result: { kind: 'held', accountDid: ACCOUNT, keyId: 'key_1', presentation: { sdJwt: 'a~b~', siwe: { message, signature: SIGNATURE } }, challengeId: 'challenge_1234567' } }]);
  });

  test('refuses an owner result that does not echo the issued challenge', async () => {
    const challenge = { kind: 'owner' as const, challengeId: 'challenge_1234567', nonce: NONCE, issuedAt: '2026-12-18T10:00:00.123Z', expiresAt: '2026-12-18T10:05:00.123Z' };
    const { session, outcomes } = driver({ protocolVersion: 1, requirements: [], ownerHint: OWNER_HINT, getChallenge: async () => challenge });
    session.handle({ type: 'openkey:ready', ...envelope });
    session.handle({ type: 'openkey:present-credential:challenge-request', ...envelope, accountDid: ACCOUNT, keyId: 'key_1' });
    await Promise.resolve();
    await Promise.resolve();
    session.handle({ type: 'openkey:present-credential:response', ...envelope, success: true, result: { kind: 'owner', accountDid: ACCOUNT, keyId: 'key_1', signature: SIGNATURE, challengeId: 'challenge_other_123', nonce: NONCE } });
    expect(outcomes[0].ok).toBe(false);
    expect(outcomes[0].error.code).toBe('NOT_PRESENTED');
  });

  test('refuses a result for another account or key than the challenge was issued for', async () => {
    const message = `app.test wants you to sign in with your Ethereum account:\n0x52908400098527886E0F7030069857D2E4169EE7\n\nPresent a TinyCloud held credential\n\nURI: https://app.test\nVersion: 1\nChain ID: 1\nNonce: ${NONCE}\nIssued At: 2026-12-18T10:00:00Z`;
    const result = (accountDid: string, keyId: string) => ({
      kind: 'held', accountDid, keyId, presentation: { sdJwt: 'a~b~', siwe: { message, signature: SIGNATURE } },
    });
    const OTHER = 'did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
    const challenge = { kind: 'held' as const, nonce: NONCE };
    const issuedFor = { accountDid: ACCOUNT, keyId: 'key_1' };
    expect(checkPresentCredentialResult(result(ACCOUNT, 'key_1'), challenge, issuedFor)).toMatchObject({ accountDid: ACCOUNT, keyId: 'key_1' });
    expect(checkPresentCredentialResult(result(OTHER, 'key_1'), challenge, issuedFor)).toBeNull();
    expect(checkPresentCredentialResult(result(ACCOUNT, 'key_2'), challenge, issuedFor)).toBeNull();

    for (const [accountDid, keyId] of [[OTHER, 'key_1'], [ACCOUNT, 'key_2']] as const) {
      const { session, outcomes } = driver(domainRequest());
      session.handle({ type: 'openkey:ready', ...envelope });
      session.handle({ type: 'openkey:present-credential:challenge-request', ...envelope, accountDid: ACCOUNT, keyId: 'key_1' });
      await Promise.resolve();
      await Promise.resolve();
      session.handle({ type: 'openkey:present-credential:response', ...envelope, success: true, result: result(accountDid, keyId) });
      expect(outcomes).toEqual([{ ok: false, error: { code: 'NOT_PRESENTED', message: 'No credential was presented' } }]);
    }
  });

  test('passes the wallet account only with EXTERNAL_WALLET_UNSUPPORTED, and maps other errors to NOT_PRESENTED', () => {
    const external = driver(domainRequest());
    external.session.handle({ type: 'openkey:ready', ...envelope });
    external.session.handle({ type: 'openkey:present-credential:response', ...envelope, success: false, error: { code: 'EXTERNAL_WALLET_UNSUPPORTED', accountDid: ACCOUNT, keyId: 'key_ext' } });
    expect(external.outcomes[0].error).toMatchObject({ code: 'EXTERNAL_WALLET_UNSUPPORTED', accountDid: ACCOUNT, keyId: 'key_ext' });

    const other = driver(domainRequest());
    other.session.handle({ type: 'openkey:ready', ...envelope });
    other.session.handle({ type: 'openkey:present-credential:response', ...envelope, success: false, error: { code: 'SOMETHING', accountDid: ACCOUNT } });
    expect(other.outcomes[0].error).toEqual({ code: 'NOT_PRESENTED', message: 'No credential was presented' });
  });

  test('close and cancel end the flow as NOT_PRESENTED; reopen asks for a new window', () => {
    const { session, outcomes, reopened } = driver(domainRequest());
    session.handle({ type: 'openkey:ready', ...envelope });
    session.handle({ type: 'openkey:present-credential:reopen', ...envelope });
    expect(reopened).toEqual([1]);
    session.handle({ type: 'openkey:close', ...envelope });
    session.cancel();
    expect(outcomes).toEqual([{ ok: false, error: { code: 'NOT_PRESENTED', message: 'No credential was presented' } }]);
  });
});

describe('OpenKey.presentCredential', () => {
  test('refuses a page not served over https before opening anything', async () => {
    const { client, opened, frames } = harness({ protocol: 'http:' });
    await expect(client.presentCredential(domainRequest())).rejects.toMatchObject({ code: 'INVALID_ORIGIN' });
    expect(opened).toEqual([]);
    expect(frames).toEqual([]);
  });

  test('refuses an invalid request before opening anything', async () => {
    const { client, opened, frames } = harness();
    await expect(client.presentCredential({ ...domainRequest(), nonce: 'short' })).rejects.toMatchObject({ code: 'INVALID_REQUEST' });
    expect(opened).toEqual([]);
    expect(frames).toEqual([]);
  });

  test('popup mode: opens /widget/present-credential and resolves with the widget result', async () => {
    const { client, opened, posted, send } = harness();
    const pending = client.presentCredential(domainRequest(), { mode: 'popup' });
    expect(opened[0]).toStartWith(`${HOST}/widget/present-credential?origin=https%3A%2F%2Fapp.test&requestId=`);
    const requestId = requestIdOf(opened[0]!);
    send({ type: 'openkey:ready', requestId, protocolVersion: 1 }, { origin: 'https://elsewhere.test' });
    expect(posted).toEqual([]);
    send({ type: 'openkey:ready', requestId, protocolVersion: 1 });
    expect(posted[0]).toMatchObject({ type: 'openkey:present-credential:request', requestId, protocolVersion: 1 });
    send({ type: 'openkey:present-credential:challenge-request', requestId, protocolVersion: 1, accountDid: ACCOUNT, keyId: 'key_1' });
    await Promise.resolve();
    await Promise.resolve();
    expect(posted[1].challenge).toEqual({ kind: 'held', nonce: NONCE });
    const message = `app.test wants you to sign in with your Ethereum account:\n0x52908400098527886E0F7030069857D2E4169EE7\n\nPresent a TinyCloud held credential\n\nURI: https://app.test\nVersion: 1\nChain ID: 1\nNonce: ${NONCE}\nIssued At: 2026-12-18T10:00:00Z`;
    send({ type: 'openkey:present-credential:response', requestId, protocolVersion: 1, success: true, result: { kind: 'held', accountDid: ACCOUNT, keyId: 'key_1', presentation: { sdJwt: 'a~b~', siwe: { message, signature: SIGNATURE } }, acquiredAndSaved: true } });
    expect(await pending).toMatchObject({ kind: 'held', accountDid: ACCOUNT, acquiredAndSaved: true });
  });

  test('iframe mode: opens /widget/embed/present-credential and a close is NOT_PRESENTED', async () => {
    const { client, frames, send } = harness();
    const pending = client.presentCredential(domainRequest(), { mode: 'iframe' });
    expect(frames[0]).toStartWith(`${HOST}/widget/embed/present-credential?origin=https%3A%2F%2Fapp.test&requestId=`);
    const requestId = requestIdOf(frames[0]!);
    send({ type: 'openkey:ready', requestId, protocolVersion: 1 });
    send({ type: 'openkey:close', requestId, protocolVersion: 1 });
    await expect(pending).rejects.toMatchObject({ code: 'NOT_PRESENTED' });
  });

  test('iframe mode: a new-window offer made while the frame loads is withdrawn once the widget is ready', async () => {
    const { client, frames, send, offers } = harness();
    const realSetTimeout = globalThis.setTimeout;
    const loading: (() => void)[] = [];
    (globalThis as any).setTimeout = (callback: () => void, delay?: number) => {
      if (delay === 15000) loading.push(callback);
      return realSetTimeout(() => {}, 0);
    };
    let pending: Promise<unknown>;
    try {
      pending = client.presentCredential(domainRequest(), { mode: 'iframe' });
    } finally {
      globalThis.setTimeout = realSetTimeout;
    }
    pending.catch(() => {});
    expect(frames[0]).not.toContain('newWindow=');
    expect(loading).toHaveLength(1);
    loading[0]!();
    expect(offers()).toHaveLength(1);
    expect(offers()[0].removed).toBe(false);
    const requestId = requestIdOf(frames[0]!);
    send({ type: 'openkey:ready', requestId, protocolVersion: 1 });
    expect(offers()[0].removed).toBe(true);
    send({ type: 'openkey:present-credential:reopen', requestId, protocolVersion: 1 });
    expect(offers()).toHaveLength(2);
    expect(offers()[1].removed).toBe(false);
    send({ type: 'openkey:close', requestId, protocolVersion: 1 });
    await expect(pending!).rejects.toMatchObject({ code: 'NOT_PRESENTED' });
  });

  test('iframe mode in an in-app browser: the widget is told no window can open, and none is offered', async () => {
    const { client, frames, send, offers } = harness({
      userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/126.0 Mobile Safari/537.36',
    });
    const pending = client.presentCredential(domainRequest(), { mode: 'iframe' });
    expect(new URL(frames[0]!).searchParams.get('newWindow')).toBe('false');
    const requestId = requestIdOf(frames[0]!);
    send({ type: 'openkey:ready', requestId, protocolVersion: 1 });
    send({ type: 'openkey:present-credential:reopen', requestId, protocolVersion: 1 });
    expect(offers()).toEqual([]);
    send({ type: 'openkey:close', requestId, protocolVersion: 1 });
    await expect(pending).rejects.toMatchObject({ code: 'NOT_PRESENTED' });
  });

  test('an abort signal ends the flow as NOT_PRESENTED', async () => {
    const { client } = harness();
    const controller = new AbortController();
    const pending = client.presentCredential(domainRequest(), { mode: 'popup', signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: 'NOT_PRESENTED' });
  });
});
