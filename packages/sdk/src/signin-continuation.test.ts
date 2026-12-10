// beginTinyCloudSignIn: one OpenKey window for the whole sign-in. The window opens in the click, the person picks a
// key in it, the app prepares its request for that key, and the approval is shown in the same window.

// @ts-expect-error bun:test is a runtime-only module; tsc doesn't ship types
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { OpenKey } from './index';

const HOST = 'https://openkey.test';
const APP = 'https://app.test';
const ADDRESS = '0x00000000000000000000000000000000000000a1';

type Posted = { type: string; [key: string]: unknown };
type PopupWindow = { closed: boolean; location: { href: string }; close: () => void; postMessage: (data: Posted) => void; posted: Posted[] };

let saved: Pick<typeof globalThis, 'setInterval' | 'clearInterval' | 'setTimeout' | 'clearTimeout'>;
const intervals: Array<() => void> = [];
beforeEach(() => {
  saved = { setInterval: globalThis.setInterval, clearInterval: globalThis.clearInterval, setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout };
  intervals.length = 0;
  (globalThis as any).setInterval = (fn: () => void) => { intervals.push(fn); return intervals.length; };
  (globalThis as any).clearInterval = () => {};
  (globalThis as any).setTimeout = () => 0;
  (globalThis as any).clearTimeout = () => {};
});
afterEach(() => Object.assign(globalThis, saved));
const tick = () => intervals.forEach((fn) => fn());
const settle = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };

function setup(options: { popupsAllowed?: boolean } = {}) {
  const previous = { window: (globalThis as any).window, document: (globalThis as any).document };
  const listeners = new Set<(event: MessageEvent) => void>();
  const opened: Array<{ url: string; popup: PopupWindow | null }> = [];
  const win: any = {
    location: { origin: APP, hostname: 'app.test', href: `${APP}/` },
    navigator: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0' },
    screenX: 0, screenY: 0, outerWidth: 1024, outerHeight: 768, innerHeight: 800,
    matchMedia: () => ({ matches: false }),
    addEventListener: (type: string, fn: (event: MessageEvent) => void) => { if (type === 'message') listeners.add(fn); },
    removeEventListener: (type: string, fn: (event: MessageEvent) => void) => { if (type === 'message') listeners.delete(fn); },
    dispatchEvent: () => true,
    open: (url: string) => {
      if (options.popupsAllowed === false) { opened.push({ url, popup: null }); return null; }
      const popup: PopupWindow = {
        closed: false, location: { href: url }, posted: [],
        close() { this.closed = true; },
        postMessage(data) { this.posted.push(data); },
      };
      opened.push({ url, popup });
      return popup;
    },
  };
  (globalThis as any).window = win;
  (globalThis as any).document = { createElement: () => ({ style: {}, setAttribute() {}, addEventListener() {}, appendChild() {}, attachShadow: () => ({ appendChild() {} }), remove() {} }), body: { appendChild() {} } };
  const openkey = new OpenKey({ host: HOST, mode: 'iframe' });
  /** What the OpenKey page in the window sends to the app. */
  const fromWidget = (popup: PopupWindow, data: Posted) => {
    for (const fn of [...listeners]) fn({ origin: HOST, source: popup, data } as unknown as MessageEvent);
  };
  return { openkey, opened, fromWidget, restore: () => Object.assign(globalThis, { window: previous.window, document: previous.document }) };
}

const request = (identity: { address: string; keyId: string }) => ({
  protocolVersion: 1 as const,
  siwe: `app.test wants you to sign in with your Ethereum account:\n${identity.address}`,
  jwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc' },
  host: 'https://node.test',
  keyId: identity.keyId,
});

/** Plays the OpenKey pages: the connect step, then the approval step. */
async function playWidget(fromWidget: (popup: PopupWindow, data: Posted) => void, popup: PopupWindow) {
  expect(popup.location.href).toStartWith(`${HOST}/widget/connect?origin=${encodeURIComponent(APP)}`);
  fromWidget(popup, { type: 'openkey:ready' });
  expect(popup.posted.at(-1)?.type).toBe('openkey:auth:request');
  fromWidget(popup, { type: 'openkey:auth:response', success: true, address: ADDRESS, keyId: 'key-1', keyType: 'MANAGED' });
  await settle();
  // The connect step leaves the window open for the approval.
  expect(popup.closed).toBe(false);
  expect(popup.location.href).toStartWith(`${HOST}/widget/sign?origin=${encodeURIComponent(APP)}`);
  fromWidget(popup, { type: 'openkey:ready' });
  const sign = popup.posted.at(-1)!;
  expect(sign.type).toBe('openkey:sign:request');
  expect(sign.keyId).toBe('key-1');
  fromWidget(popup, {
    type: 'openkey:sign:response', success: true, requestId: sign.requestId, protocolVersion: 1,
    signature: '0xsig', address: ADDRESS, signedMessage: sign.message, selectedActionKeys: [], permissions: [],
  });
  await settle();
  return sign;
}

describe('beginTinyCloudSignIn', () => {
  test('opens one window in the call, and the key choice and approval both happen in it', async () => {
    const { openkey, opened, fromWidget, restore } = setup();
    try {
      const verified: unknown[] = [];
      const handle = openkey.beginTinyCloudSignIn({
        chainId: async () => 1,
        verify: async (input) => { verified.push(input); return true; },
      });
      expect(opened.map((entry) => entry.url)).toEqual(['about:blank']);
      const identities: unknown[] = [];
      const signing = handle.authorize(async (identity) => { identities.push(identity); return request(identity); });
      await settle();
      const popup = opened[0]!.popup!;
      const sign = await playWidget(fromWidget, popup);
      const result = await signing;
      handle.cancel();

      expect(opened).toHaveLength(1);
      expect(identities).toEqual([expect.objectContaining({ address: ADDRESS, chainId: 1, keyId: 'key-1', keyType: 'MANAGED' })]);
      expect(sign.message).toBe(request({ address: ADDRESS, keyId: 'key-1' }).siwe);
      expect(result).toMatchObject({ protocolVersion: 1, address: ADDRESS, signature: '0xsig', signedMessage: sign.message });
      expect(verified).toEqual([expect.objectContaining({ origin: APP, identity: identities[0], request: request({ address: ADDRESS, keyId: 'key-1' }) })]);
      expect(popup.closed).toBe(true);
      expect(await openkey.getContinuationProvider().request({ method: 'eth_accounts' })).toEqual([ADDRESS]);
    } finally {
      restore();
    }
  });

  test('a result the verifier refuses rejects the sign-in', async () => {
    const { openkey, opened, fromWidget, restore } = setup();
    try {
      const handle = openkey.beginTinyCloudSignIn({ chainId: 1, verify: async () => false });
      const signing = handle.authorize(async (identity) => request(identity));
      signing.catch(() => {});
      await settle();
      await playWidget(fromWidget, opened[0]!.popup!);
      await expect(signing).rejects.toThrow('not accepted');
    } finally {
      restore();
    }
  });

  test('a blocked window rejects with POPUP_BLOCKED and prepares nothing', async () => {
    const { openkey, opened, restore } = setup({ popupsAllowed: false });
    try {
      let prepared = 0;
      const handle = openkey.beginTinyCloudSignIn({ chainId: 1, verify: async () => true });
      await expect(handle.authorize(async (identity) => { prepared++; return request(identity); })).rejects.toMatchObject({ code: 'POPUP_BLOCKED' });
      expect(prepared).toBe(0);
      expect(opened).toHaveLength(1);
    } finally {
      restore();
    }
  });

  test('cancel closes the window and ends the sign-in', async () => {
    const { openkey, opened, restore } = setup();
    try {
      let prepared = 0;
      const handle = openkey.beginTinyCloudSignIn({ chainId: 1, verify: async () => true });
      const signing = handle.authorize(async (identity) => { prepared++; return request(identity); });
      signing.catch(() => {});
      await settle();
      handle.cancel();
      tick();
      await expect(signing).rejects.toMatchObject({ code: 'USER_CANCELLED' });
      expect(opened[0]!.popup!.closed).toBe(true);
      expect(prepared).toBe(0);
    } finally {
      restore();
    }
  });

  test('a request prepared for another key is refused before the approval', async () => {
    const { openkey, opened, fromWidget, restore } = setup();
    try {
      const handle = openkey.beginTinyCloudSignIn({ chainId: 1, verify: async () => true });
      const signing = handle.authorize(async (identity) => ({ ...request(identity), keyId: 'key-2' }));
      signing.catch(() => {});
      await settle();
      const popup = opened[0]!.popup!;
      fromWidget(popup, { type: 'openkey:ready' });
      fromWidget(popup, { type: 'openkey:auth:response', success: true, address: ADDRESS, keyId: 'key-1', keyType: 'MANAGED' });
      await expect(signing).rejects.toThrow('different key');
      expect(popup.closed).toBe(true);
    } finally {
      restore();
    }
  });

  test('disconnect while the app prepares its request closes the window and cancels', async () => {
    const { openkey, opened, fromWidget, restore } = setup();
    try {
      let release!: () => void;
      const handle = openkey.beginTinyCloudSignIn({ chainId: 1, verify: async () => true });
      const signing = handle.authorize(async (identity) => { await new Promise<void>((r) => { release = r; }); return request(identity); });
      signing.catch(() => {});
      await settle();
      const popup = opened[0]!.popup!;
      fromWidget(popup, { type: 'openkey:ready' });
      fromWidget(popup, { type: 'openkey:auth:response', success: true, address: ADDRESS, keyId: 'key-1', keyType: 'MANAGED' });
      await settle();
      expect(popup.closed).toBe(false);
      openkey.disconnect();
      expect(popup.closed).toBe(true);
      release();
      await expect(signing).rejects.toMatchObject({ code: 'USER_CANCELLED' });
      expect(opened).toHaveLength(1);
    } finally {
      restore();
    }
  });

  test('a window the person closed while the app prepared its request cancels without opening another', async () => {
    const { openkey, opened, fromWidget, restore } = setup();
    try {
      const handle = openkey.beginTinyCloudSignIn({ chainId: 1, verify: async () => true });
      const signing = handle.authorize(async (identity) => { opened[0]!.popup!.close(); return request(identity); });
      signing.catch(() => {});
      await settle();
      const popup = opened[0]!.popup!;
      fromWidget(popup, { type: 'openkey:ready' });
      fromWidget(popup, { type: 'openkey:auth:response', success: true, address: ADDRESS, keyId: 'key-1', keyType: 'MANAGED' });
      await expect(signing).rejects.toMatchObject({ code: 'USER_CANCELLED' });
      expect(opened).toHaveLength(1);
    } finally {
      restore();
    }
  });

  test('the continuation provider refuses other methods without opening anything', async () => {
    const { openkey, opened, restore } = setup();
    try {
      await expect(openkey.getContinuationProvider().request({ method: 'eth_sendTransaction', params: [{}] })).rejects.toThrow('Unsupported method');
      expect(opened).toHaveLength(0);
    } finally {
      restore();
    }
  });

  test('the continuation provider answers accounts and chain without opening anything', async () => {
    const { openkey, opened, restore } = setup();
    try {
      const provider = openkey.getContinuationProvider();
      expect(await provider.request({ method: 'eth_accounts' })).toEqual([]);
      expect(await provider.request({ method: 'eth_chainId' })).toBe('0x1');
      expect(opened).toHaveLength(0);
      expect(await openkey.supportsTinyCloudSignIn()).toBe(true);
    } finally {
      restore();
    }
  });
});
