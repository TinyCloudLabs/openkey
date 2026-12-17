// @ts-expect-error bun:test is a runtime-only module
import { afterEach, describe, expect, test } from 'bun:test';
import { OpenKey, OpenKeyProvider } from './index';

const HOST = 'https://openkey.test';

type Harness = {
  client: OpenKey;
  posted: () => any;
  opened: string[];
  frames: string[];
  toasts: string[];
  send: (data: any, overrides?: { origin?: string; source?: any }) => void;
};

const previous = { window: globalThis.window, document: globalThis.document };
afterEach(() => {
  (globalThis as any).window = previous.window;
  (globalThis as any).document = previous.document;
});

function harness(options: { blockPopup?: boolean; userActivationActive?: boolean; userAgent?: string } = {}): Harness {
  const listeners = new Set<(event: any) => void>();
  let posted: any;
  const opened: string[] = [];
  const frames: string[] = [];
  const toasts: string[] = [];
  const source = { closed: false, close() {}, postMessage(value: any) { posted = value; } };
  const element = (): any => ({
    style: {},
    contentWindow: source,
    children: [],
    set src(value: string) { frames.push(value); },
    set innerHTML(value: string) { if (value.includes('ok-toast')) toasts.push(value); },
    setAttribute() {},
    addEventListener() {},
    remove() {},
    appendChild(child: any) { this.children.push(child); return child; },
    attachShadow: element,
  });
  (globalThis as any).document = { createElement: element, body: element() };
  (globalThis as any).window = {
    location: { origin: 'https://app.test', hostname: 'app.test' },
    navigator: {
      userAgent: options.userAgent ?? 'test',
      ...(options.userActivationActive !== undefined
        ? { userActivation: { isActive: options.userActivationActive } }
        : {}),
    },
    screenX: 0,
    screenY: 0,
    outerWidth: 1024,
    outerHeight: 768,
    innerHeight: 800,
    matchMedia: () => ({ matches: false }),
    open: (url: string) => { opened.push(url); return options.blockPopup ? null : source; },
    addEventListener(type: string, callback: any) { if (type === 'message') listeners.add(callback); },
    removeEventListener(type: string, callback: any) { if (type === 'message') listeners.delete(callback); },
    dispatchEvent() {},
  };
  return {
    client: new OpenKey({ host: HOST }),
    posted: () => posted,
    opened,
    frames,
    toasts,
    send: (data: any, overrides?: { origin?: string; source?: any }) => {
      for (const callback of [...listeners]) {
        callback({
          origin: overrides?.origin ?? HOST,
          source: overrides?.source ?? source,
          data,
        });
      }
    },
  };
}

describe('registerSpace', () => {
  test('opens /widget/space-register popup, sends spaceName and resolves published/present/skipped', async () => {
    for (const outcome of ['published', 'present', 'skipped'] as const) {
      const { client, posted, opened, send } = harness();
      const pending = client.registerSpace({ spaceName: 'notes', keyId: 'key_1' });
      expect(opened[0]).toStartWith(`${HOST}/widget/space-register?origin=`);
      send({ type: 'openkey:ready' });
      const request = posted();
      expect(request).toMatchObject({
        type: 'openkey:space-register:request',
        protocolVersion: 1,
        spaceName: 'notes',
        keyId: 'key_1',
      });

      // Ignore foreign origin, wrong source, or wrong requestId
      send({ type: 'openkey:space-register:response', requestId: request.requestId, protocolVersion: 1, success: true, outcome: 'skipped' }, { origin: 'https://evil.test' });
      send({ type: 'openkey:space-register:response', requestId: 'other-req', protocolVersion: 1, success: true, outcome: 'skipped' });

      send({ type: 'openkey:space-register:response', requestId: request.requestId, protocolVersion: 1, success: true, outcome });
      expect(await pending).toEqual({ outcome });
    }
  });

  test('validates spaceName slug before opening a window', async () => {
    const { client, opened, frames } = harness();
    for (const bad of ['', 'InvalidUpper', '.leading-dot', 'has space', 'a'.repeat(64)]) {
      await expect(client.registerSpace({ spaceName: bad })).rejects.toMatchObject({
        code: 'SPACE_REGISTRATION_FAILED',
      });
    }
    expect(opened).toEqual([]);
    expect(frames).toEqual([]);
  });

  test('rejects external keys upfront with setupUrl', async () => {
    const { client, opened } = harness();
    await expect(client.registerSpace({ spaceName: 'credentials', keyId: 'external:0x123' })).rejects.toMatchObject({
      code: 'SPACE_REGISTRATION_UNAVAILABLE',
      setupUrl: 'https://tinycloud.one/?finish-setup=registry',
    });
    expect(opened).toEqual([]);
  });

  test('falls back to embedded /widget/embed/space-register iframe without popup-blocked toast when popup is blocked', async () => {
    const { client, posted, opened, frames, toasts, send } = harness({ blockPopup: true, userActivationActive: true });
    const pending = client.registerSpace({ spaceName: 'app.data-1_v2' });
    for (let turn = 0; turn < 20 && frames.length === 0; turn += 1) await Promise.resolve();
    expect(opened).toHaveLength(1);
    expect(frames[0]).toStartWith(`${HOST}/widget/embed/space-register?origin=`);
    expect(toasts).toEqual([]);
    send({ type: 'openkey:ready' });
    const request = posted();
    expect(request).toMatchObject({
      type: 'openkey:space-register:request',
      protocolVersion: 1,
      spaceName: 'app.data-1_v2',
    });
    send({ type: 'openkey:space-register:response', requestId: request.requestId, protocolVersion: 1, success: true, outcome: 'published' });
    expect(await pending).toEqual({ outcome: 'published' });
  });

  test('skips window.open and opens embedded hand-off card directly when user activation is inactive', async () => {
    const { client, posted, opened, frames, toasts, send } = harness({ blockPopup: true, userActivationActive: false });
    const pending = client.registerSpace({ spaceName: 'credentials', keyId: 'key_1' });
    for (let turn = 0; turn < 20 && frames.length === 0; turn += 1) await Promise.resolve();
    expect(opened).toEqual([]);
    expect(toasts).toEqual([]);
    expect(frames[0]).toStartWith(`${HOST}/widget/embed/space-register?origin=`);
    send({ type: 'openkey:ready' });
    const request = posted();
    expect(request).toMatchObject({
      type: 'openkey:space-register:request',
      protocolVersion: 1,
      spaceName: 'credentials',
      keyId: 'key_1',
    });
    send({ type: 'openkey:space-register:response', requestId: request.requestId, protocolVersion: 1, success: true, outcome: 'published' });
    expect(await pending).toEqual({ outcome: 'published' });
  });

  test('rejects immediately in an embedded app WebView without opening a popup or frame', async () => {
    const { client, opened, frames, toasts } = harness({
      userActivationActive: false,
      userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) AppleWebKit/537.36 Chrome/126.0.0.0 Mobile Safari/537.36',
    });
    await expect(client.registerSpace({ spaceName: 'credentials' })).rejects.toMatchObject({
      code: 'POPUP_BLOCKED',
      reason: 'embedded-webview',
    });
    expect(opened).toEqual([]);
    expect(frames).toEqual([]);
    expect(toasts).toEqual([]);
  });

  test('explicit popup-only flows still show the popup-blocked toast when blocked', async () => {
    const { client, toasts } = harness({ blockPopup: true, userActivationActive: true });
    await expect(client.connect({ mode: 'popup' })).rejects.toMatchObject({ code: 'POPUP_BLOCKED' });
    expect(toasts).toHaveLength(1);
    expect(toasts[0]).toContain('Popup was blocked');
  });
});

describe('OpenKeyProvider contract', () => {
  test('exposes isOpenKeyProvider, getOpenKeyClient, getAuth, registerSpace, setupAccount', async () => {
    const { client, posted, send } = harness();
    const auth = { address: '0x1234567890123456789012345678901234567890', keyId: 'key_managed_1', keyType: 'MANAGED' as const };
    const provider = new OpenKeyProvider(client, auth);

    expect(provider.isOpenKeyProvider).toBe(true);
    expect(provider.getOpenKeyClient()).toBe(client);
    expect(provider.getAuth()).toEqual(auth);

    const regPending = provider.registerSpace({ spaceName: 'credentials' });
    send({ type: 'openkey:ready' });
    const regReq = posted();
    expect(regReq).toMatchObject({
      type: 'openkey:space-register:request',
      protocolVersion: 1,
      spaceName: 'credentials',
      keyId: 'key_managed_1',
    });
    send({ type: 'openkey:space-register:response', requestId: regReq.requestId, protocolVersion: 1, success: true, outcome: 'present' });
    expect(await regPending).toEqual({ outcome: 'present' });

    const setupPending = provider.setupAccount();
    send({ type: 'openkey:ready' });
    const setupReq = posted();
    expect(setupReq).toMatchObject({
      type: 'openkey:account-setup:request',
      protocolVersion: 1,
      keyId: 'key_managed_1',
    });
    send({ type: 'openkey:account-setup:response', requestId: setupReq.requestId, protocolVersion: 1, success: true, outcome: 'published' });
    expect(await setupPending).toEqual({ outcome: 'published' });
  });

  test('external OpenKeyProvider refuses registerSpace and setupAccount before opening windows', async () => {
    const { client, opened } = harness();
    const provider = new OpenKeyProvider(client, {
      address: '0x1234567890123456789012345678901234567890',
      keyId: 'external:0x1234',
      keyType: 'EXTERNAL',
    });
    await expect(provider.registerSpace({ spaceName: 'notes' })).rejects.toMatchObject({
      code: 'SPACE_REGISTRATION_UNAVAILABLE',
    });
    await expect(provider.setupAccount()).rejects.toMatchObject({
      code: 'ACCOUNT_SETUP_UNAVAILABLE',
    });
    expect(opened).toEqual([]);
  });
});
