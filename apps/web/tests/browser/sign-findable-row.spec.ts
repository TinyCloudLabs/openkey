import { test, expect, type Page, type Route } from '@playwright/test';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { TERMS_ACCEPTED } from './terms-fixtures';

// "Make your TinyCloud findable" on the popup sign approval (exact-byte path): the row shows ticked when the API's
// passkey offer carries the choice, the one passkey tap answers the challenge made for the current choice, and the
// request carries `publishFindable` only while the row is ticked. Disposable fixture account, mocked API, virtual authenticator.
const address = '0xd559CCd9EB87c530A9a349262669386dE93cf412';
const message = 'exact legacy bytes';
const credentialId = randomBytes(16);
const key = { id: 'selected-key', address, publicKey: '0x02', keyIndex: 0, label: 'Selected', keyType: 'MANAGED', createdAt: '2026-01-01T00:00:00Z' };
const shots = process.env.FINDABLE_SHOTS;
if (shots) mkdirSync(shots, { recursive: true });

type Body = Record<string, unknown> & { passkeyAssertion?: { challengeToken: string } };
type HostWindow = Window & { received: Array<Record<string, unknown>>; signWindow: Window };
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

const challenge = (token: string) => ({
  challengeToken: token,
  options: {
    challenge: randomBytes(32).toString('base64url'), rpId: 'localhost', userVerification: 'required', timeout: 60000,
    allowCredentials: [{ id: credentialId.toString('base64url'), type: 'public-key', transports: ['internal'] }],
  },
});

async function virtualAuthenticator(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
  } });
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: {
    credentialId: credentialId.toString('base64'), isResidentCredential: true, rpId: 'localhost',
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
    userHandle: Buffer.from('u').toString('base64'), signCount: 0,
  } });
}

const webauthnRequests = new WeakMap<Page, { count: number }>();

async function mockApi(page: Page, withChoice: boolean, never = false) {
  const signs: Body[] = [];
  const counter = { count: 0 };
  webauthnRequests.set(page, counter);
  await page.context().exposeFunction('__countWebauthn', () => { counter.count++; });
  await page.context().addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
  // Every WebAuthn request the page makes is counted, so a no-passkey approval can show it made none.
  await page.context().addInitScript(() => {
    const credentials = navigator.credentials;
    if (!credentials) return;
    const patched = credentials as unknown as Record<'get' | 'create', (options?: unknown) => Promise<unknown>>;
    for (const method of ['get', 'create'] as const) {
      const original = patched[method].bind(credentials);
      patched[method] = (options?: unknown) => {
        void (window as unknown as { __countWebauthn: () => void }).__countWebauthn();
        return original(options);
      };
    }
  });
  await page.context().route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/auth/get-session') return json(route, { session: { id: 'test-session' }, user: { id: 'u' } });
    if (path === '/api/keys/selected-key') return json(route, { key });
    if (path === '/api/keys/selected-key/sign/passkey') {
      if (never) return json(route, { required: false, findable: { intent: 'intent-1' } });
      return json(route, { required: true, ...challenge('plain-1'), ...(withChoice ? { findable: challenge('findable-1') } : {}) });
    }
    if (path === '/api/keys/selected-key/sign') {
      signs.push(request.postDataJSON());
      return json(route, { signature: `0x${'11'.repeat(65)}`, address });
    }
    return json(route, {});
  });
  await page.context().route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  return signs;
}

async function openSigning(page: Page) {
  await page.goto('/__parity_harness');
  await page.evaluate(() => {
    const host = window as unknown as HostWindow;
    host.received = [];
    window.addEventListener('message', (event) => {
      if (event.origin === location.origin && event.source === host.signWindow) host.received.push(event.data);
    });
  });
  const popup = page.waitForEvent('popup');
  await page.evaluate(() => {
    (window as unknown as HostWindow).signWindow = window.open(`/widget/sign?origin=${encodeURIComponent(location.origin)}`)!;
  });
  const signing = await popup;
  await virtualAuthenticator(signing);
  await expect.poll(async () => (await page.evaluate(() => (window as unknown as HostWindow).received)).some((m) => m.type === 'openkey:ready')).toBe(true);
  await page.evaluate((text) => {
    (window as unknown as HostWindow).signWindow.postMessage({
      type: 'openkey:sign:request', requestId: 'r1', protocolVersion: 1,
      authorizationProtocolVersion: 1, keyId: 'selected-key', jwk: { kty: 'EC' }, message: text,
    }, location.origin);
  }, message);
  const approve = signing.locator('button.approve');
  await expect(approve).toBeEnabled();
  return { signing, approve };
}

const shot = async (page: Page, name: string) => {
  if (shots) await page.screenshot({ path: `${shots}/${name}.png` });
};

test('ticked by default: the tap confirms the choice with its own challenge and sends publishFindable', async ({ page }) => {
  const signs = await mockApi(page, true);
  const { signing, approve } = await openSigning(page);
  const row = signing.getByTestId('findable-row');
  await expect(row).toContainText('Make your TinyCloud findable');
  await expect(row).toContainText("Publishes, for anyone to see, that node.tinycloud.xyz holds your account, so apps can find it. Only if you have none yet. It can't name any other node.");
  await expect(signing.getByTestId('findable-checkbox')).toBeChecked();
  await shot(signing, 'findable-checked');
  await approve.click();
  await expect.poll(() => signs.length).toBe(1);
  expect(signs[0]!.passkeyAssertion).toMatchObject({ challengeToken: 'findable-1' });
  expect(signs[0]!.publishFindable).toBe(true);
  expect(webauthnRequests.get(page)!.count).toBeGreaterThan(0); // the counter sees the passkey prompt the Never cases must not make
});

test('unticked: the plain challenge is answered and no choice is sent', async ({ page }) => {
  const signs = await mockApi(page, true);
  const { signing, approve } = await openSigning(page);
  await signing.getByTestId('findable-checkbox').uncheck();
  await expect(signing.getByTestId('findable-checkbox')).not.toBeChecked();
  await shot(signing, 'findable-unchecked');
  await approve.click();
  await expect.poll(() => signs.length).toBe(1);
  expect(signs[0]!.passkeyAssertion).toMatchObject({ challengeToken: 'plain-1' });
  expect(signs[0]).not.toHaveProperty('publishFindable');
});

test('an offer without the choice shows no row', async ({ page }) => {
  const signs = await mockApi(page, false);
  const { signing, approve } = await openSigning(page);
  await expect(signing.getByTestId('findable-row')).toHaveCount(0);
  await shot(signing, 'findable-absent');
  await approve.click();
  await expect.poll(() => signs.length).toBe(1);
  expect(signs[0]).not.toHaveProperty('publishFindable');
});

test('passkey setting Never: ticked by default, one tap sends the choice with the one-use intent and makes no passkey request', async ({ page }) => {
  const signs = await mockApi(page, true, true);
  const { signing, approve } = await openSigning(page);
  await expect(signing.getByTestId('findable-row')).toContainText('Make your TinyCloud findable');
  await expect(signing.getByTestId('findable-checkbox')).toBeChecked();
  await shot(signing, 'findable-never-checked');
  await approve.click();
  await expect.poll(() => signs.length).toBe(1);
  expect(signs[0]!.publishFindable).toBe(true);
  expect(signs[0]!.findableIntent).toBe('intent-1');
  expect(signs[0]).not.toHaveProperty('passkeyAssertion');
  expect(webauthnRequests.get(page)!.count).toBe(0);
});

test('passkey setting Never, unticked: signs as today with no choice, no intent and no passkey request', async ({ page }) => {
  const signs = await mockApi(page, true, true);
  const { signing, approve } = await openSigning(page);
  await signing.getByTestId('findable-checkbox').uncheck();
  await expect(signing.getByTestId('findable-checkbox')).not.toBeChecked();
  await shot(signing, 'findable-never-unchecked');
  await approve.click();
  await expect.poll(() => signs.length).toBe(1);
  expect(signs[0]).not.toHaveProperty('publishFindable');
  expect(signs[0]).not.toHaveProperty('findableIntent');
  expect(signs[0]).not.toHaveProperty('passkeyAssertion');
  expect(webauthnRequests.get(page)!.count).toBe(0);
});
