// The voiceprint ask on a sign request and the second-screen grant call.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { Window } from 'happy-dom';
import { describeDuration, readBiometricsAsk, requestBiometricsGrant, loadBiometricsStorage } from './biometrics-session-grant';

const ASK = {
  modality: 'voiceprint',
  actions: ['match', 'enroll'],
  purpose: 'Sign in with your voice',
  retention: 'Until you revoke access',
  exported: false,
  audioStored: false,
  durationSeconds: 30 * 86_400,
};

describe('readBiometricsAsk', () => {
  test('keeps the exact shape and orders the actions', () => {
    expect(readBiometricsAsk(ASK)).toEqual({ ...ASK, actions: ['match', 'enroll'] } as never);
    expect(readBiometricsAsk({ ...ASK, actions: ['enroll', 'match'] })?.actions).toEqual(['match', 'enroll']);
  });

  test.each([
    ['no ask', undefined],
    ['an array', [ASK]],
    ['an unknown field', { ...ASK, template: [1, 2] }],
    ['another modality', { ...ASK, modality: 'face' }],
    ['export allowed', { ...ASK, exported: true }],
    ['audio stored', { ...ASK, audioStored: true }],
    ['no actions', { ...ASK, actions: [] }],
    ['an unknown action', { ...ASK, actions: ['delete'] }],
    ['a repeated action', { ...ASK, actions: ['match', 'match'] }],
    ['no purpose', { ...ASK, purpose: ' ' }],
    ['a long retention', { ...ASK, retention: 'x'.repeat(281) }],
    ['a fractional duration', { ...ASK, durationSeconds: 1.5 }],
    ['a bidi override in the purpose', { ...ASK, purpose: 'Sign in \u202Eevil' }],
    ['a bidi isolate in the operator', { ...ASK, legalEntity: 'Example \u2066Ltd' }],
    ['a zero-width space in the retention', { ...ASK, retention: 'Until\u200B you revoke' }],
    ['a line break in the purpose', { ...ASK, purpose: 'Sign in\nwith your voice' }],
  ] as Array<[string, unknown]>)('drops %s', (_label: string, value: unknown) => {
    expect(readBiometricsAsk(value)).toBeNull();
  });
});

test('describeDuration', () => {
  expect(describeDuration(undefined)).toBe('30 days');
  expect(describeDuration(86_400)).toBe('1 day');
  expect(describeDuration(365 * 86_400)).toBe('12 months');
  expect(describeDuration(3600)).toBe('1 hour');
});

describe('requestBiometricsGrant', () => {
  const copy = { enabled: true, policyVersion: 'v1', copySha256: 'a'.repeat(64), policyUrl: '/p', text: 't' };
  const input = { siwe: 'msg', signature: '0x00', requestOrigin: 'https://vp.example', ask: readBiometricsAsk(ASK)!, copy };

  test('posts the signed sign-in, the ask and the consent', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const granted = { status: 'granted', delegationCid: 'bafy', storageHost: 'node.example' };
    const answer = await requestBiometricsGrant(input, (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response(JSON.stringify(granted), { status: 201 });
    }) as never);
    expect(answer).toEqual(granted as never);
    expect(calls[0]!.url.endsWith('/api/biometrics/session-grants')).toBe(true);
    expect(calls[0]!.init.credentials).toBe('include');
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({
      siwe: 'msg',
      signature: '0x00',
      requestOrigin: 'https://vp.example',
      biometrics: input.ask,
      consent: { accepted: true, ageVerified18Plus: true, policyVersion: 'v1', copySha256: 'a'.repeat(64) },
    });
  });

  test('a refusal or a network failure is an error answer, never a throw', async () => {
    const refused = await requestBiometricsGrant(input, (async () => new Response(JSON.stringify({ error: 'origin_mismatch' }), { status: 403 })) as never);
    expect(refused).toEqual({ status: 'error', code: 'origin_mismatch' });
    const offline = await requestBiometricsGrant(input, (async () => { throw new Error('offline'); }) as never);
    expect(offline).toEqual({ status: 'error', code: 'network_error' });
  });

  test('in an embedded iframe with a session token it sends Authorization Bearer and omits cookies', async () => {
    const win = new Window({ url: 'https://openkey.so/widget/embed/sign' });
    Object.defineProperty(win, 'top', { value: {} });
    const prev = {
      window: (globalThis as any).window,
      sessionStorage: (globalThis as any).sessionStorage,
      localStorage: (globalThis as any).localStorage,
    };
    Object.assign(globalThis, { window: win, sessionStorage: win.sessionStorage, localStorage: win.localStorage });
    win.localStorage.setItem('openkey_session_token', 'embed-tok-123');
    try {
      const calls: Array<{ url: string; init: RequestInit }> = [];
      const fetcher = (async (url: string, init: RequestInit) => {
        calls.push({ url, init });
        if (url.endsWith('/storage')) {
          return new Response(JSON.stringify({ defaultHost: 'https://node.example', hosts: [], choose: false, fixed: false }), { status: 200 });
        }
        return new Response(JSON.stringify({ status: 'granted', delegationCid: 'bafy', storageHost: 'node.example' }), { status: 201 });
      }) as never;

      await loadBiometricsStorage(fetcher);
      await requestBiometricsGrant(input, fetcher);

      expect(calls).toHaveLength(2);
      for (const call of calls) {
        expect(call.init.credentials).toBe('omit');
        expect((call.init.headers as Record<string, string>).Authorization).toBe('Bearer embed-tok-123');
      }
    } finally {
      Object.assign(globalThis, prev);
    }
  });
});
