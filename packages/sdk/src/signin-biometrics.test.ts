// `authorizeTinyCloud({ biometrics })`: the voiceprint ask shown on the second screen of the sign-in flow (embedded
// iframe by default, or popup when requested). The SDK checks the ask, forwards it, and returns the owner's answer;
// declining keeps the sign-in.

// @ts-expect-error bun:test is a runtime-only module; tsc doesn't ship types
import { describe, expect, test } from 'bun:test';
import { OpenKey } from './index';

const siwe = 'app wants you to sign in with your Ethereum account:\n0xfirst';
const ASK = {
  modality: 'voiceprint',
  actions: ['match', 'enroll'],
  purpose: 'Sign in with your voice',
  retention: 'Until you revoke access',
  exported: false,
  audioStored: false,
} as const;
const grant = { signature: '0xsig', address: '0xfirst', signedMessage: siwe, selectedActionKeys: [], permissions: [] };
const granted = {
  status: 'granted', delegationCid: 'bafy', delegation: 'e30', ownerDid: 'did:pkh:eip155:1:0xfirst',
  spaceId: 'tinycloud:pkh:eip155:1:0xfirst:biometrics', expiresAt: '2027-01-08T00:00:00.000Z', actions: ['match', 'enroll'],
  invokeUrl: 'https://api.openkey.test/api/biometrics/invoke', storageHost: 'node.tinycloud.xyz',
};

function openKeyWith(widgetAnswer: Record<string, unknown>) {
  const openkey = Object.create(OpenKey.prototype) as OpenKey;
  const internals = openkey as unknown as Record<string, unknown>;
  internals.activeFlowCancellations = new Set();
  internals.lastAuth = { address: '0xfirst', keyId: 'key-first', keyType: 'MANAGED' };
  internals.oauthHost = 'https://api.openkey.test';
  internals.config = { mode: 'iframe' };
  internals.fetchKnownKeysIfNeeded = async () => [];
  const reserved: string[] = [];
  internals.reservePopup = (action: string) => { reserved.push(action); return { window: { close() {} }, used: true }; };
  const calls: Array<{ request: Record<string, unknown>; mode: unknown }> = [];
  internals.openFlow = async (_action: string, request: Record<string, unknown>, mode: unknown) => {
    calls.push({ request, mode });
    return widgetAnswer;
  };
  return { openkey, calls, reserved };
}

const authorize = (openkey: OpenKey, extra: Record<string, unknown>, opts?: { mode?: 'iframe' | 'popup' }) =>
  openkey.authorizeTinyCloud({ protocolVersion: 1, siwe, jwk: {}, ...extra } as Parameters<OpenKey['authorizeTinyCloud']>[0], opts ?? { mode: 'iframe' });

describe('the voiceprint ask', () => {
  test('is forwarded in embedded iframe mode by default, and the grant comes back', async () => {
    const { openkey, calls, reserved } = openKeyWith({ ...grant, biometrics: granted });
    const result = await authorize(openkey, { biometrics: ASK });
    expect(calls[0]!.request.biometrics).toEqual(ASK);
    expect(calls[0]!.mode).toBe('iframe');
    expect(reserved).toEqual([]);
    expect(result.biometrics).toEqual(granted as never);
    expect(result.signature).toBe('0xsig');
  });

  test('is forwarded in popup mode when requested, and the grant comes back', async () => {
    const { openkey, calls, reserved } = openKeyWith({ ...grant, biometrics: granted });
    const result = await authorize(openkey, { biometrics: ASK }, { mode: 'popup' });
    expect(calls[0]!.request.biometrics).toEqual(ASK);
    expect(calls[0]!.mode).toBe('popup');
    expect(reserved).toEqual(['sign']);
    expect(result.biometrics).toEqual(granted as never);
    expect(result.signature).toBe('0xsig');
  });

  test('a declined or failed ask keeps the sign-in', async () => {
    expect((await authorize(openKeyWith({ ...grant, biometrics: { status: 'declined' } }).openkey, { biometrics: ASK })).biometrics)
      .toEqual({ status: 'declined' });
    expect((await authorize(openKeyWith({ ...grant, biometrics: { status: 'error', code: 'popup_required' } }).openkey, { biometrics: ASK })).biometrics)
      .toEqual({ status: 'error', code: 'popup_required' });
    expect((await authorize(openKeyWith(grant).openkey, { biometrics: ASK })).biometrics)
      .toEqual({ status: 'error', code: 'unsupported' });
  });

  test('without an ask, nothing changes', async () => {
    const { openkey, calls } = openKeyWith(grant);
    const result = await authorize(openkey, {});
    expect(calls[0]!.request).not.toHaveProperty('biometrics');
    expect(calls[0]!.mode).toBe('iframe');
    expect(result).not.toHaveProperty('biometrics');
  });

  test.each([
    ['not an object', 'voiceprint'],
    ['an unknown field', { ...ASK, template: [0.1] }],
    ['another modality', { ...ASK, modality: 'face' }],
    ['no actions', { ...ASK, actions: [] }],
    ['an unknown action', { ...ASK, actions: ['delete'] }],
    ['exported', { ...ASK, exported: true }],
    ['audio stored', { ...ASK, audioStored: true }],
    ['no purpose', { ...ASK, purpose: '' }],
    ['a long retention', { ...ASK, retention: 'x'.repeat(281) }],
    ['too long', { ...ASK, durationSeconds: 366 * 86_400 }],
    ['a bidi override', { ...ASK, purpose: 'Sign in \u202Eevil' }],
    ['a zero-width mark in the operator', { ...ASK, legalEntity: 'Example\u200F Ltd' }],
  ] as Array<[string, unknown]>)('%s fails in the app', async (_label: string, biometrics: unknown) => {
    const { openkey, calls } = openKeyWith(grant);
    await expect(authorize(openkey, { biometrics })).rejects.toThrow(/biometrics/);
    expect(calls).toHaveLength(0);
  });
});
