import { test, expect, type Page, type Route } from '@playwright/test';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { HOST, ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

// The account setup window prepares the TinyCloud hosting request by itself once it knows the key. A set-up account
// answers `present` and the window closes with no screen. Any other account gets one screen: the public-record
// sentence directly above one button, whose tap is the passkey approval (or the email code). The own-node path under
// "Advanced options" keeps its own confirm screen and its Back.
// An obviously made-up account: these screenshots go into briefs and the PR.
const address = '0x1234567890123456789012345678901234567890';
const tinycloudNode = 'https://node.tinycloud.xyz';
const ownNode = 'https://node.example.com';
const nodeDid = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const REFUSAL = "We couldn't set up on this node. Check the address, and that it's an online TinyCloud node.";
const SENTENCE = 'Setup publishes a public record of where your data lives.';
const key = { id: 'selected-key', address, publicKey: '0x02', keyIndex: 0, label: 'Selected', keyType: 'MANAGED', createdAt: '2026-01-01T00:00:00Z', isPrimary: true };
const recordFor = (url: string) => JSON.stringify({
  version: 2, subject: `did:pkh:eip155:1:${address}`, sequence: 0, updated_at: '2026-11-29T00:00:00.000Z',
  nodes: [{ did: nodeDid, url }], encryptionNode: nodeDid,
  spaces: ['default', 'applications'].map((name) => ({ space: `tinycloud:pkh:eip155:1:${address}:${name}`, nodes: [{ did: nodeDid, mode: 'read-write' }] })),
});
const credentialId = randomBytes(16);
const shots = process.env.OPENKEY_ACCOUNT_SETUP_SHOTS;
const VIEWPORTS = { mobile: { width: 390, height: 844 }, desktop: { width: 1280, height: 800 } } as const;
const PUBLISHED = { type: 'openkey:account-setup:response', requestId: 'r1', protocolVersion: 1, success: true, outcome: 'published' };

type HostWindow = Window & { received: Record<string, unknown>[]; setupWindow: Window };
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

async function shot(page: Page, name: string) {
  if (!shots) return;
  mkdirSync(shots, { recursive: true });
  await page.screenshot({ path: `${shots}/one-screen-${name}.png`, fullPage: true });
}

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

type Options = {
  /** What prepare answers for TinyCloud hosting. */
  hosting?: 'ready' | 'present';
  stepUp?: 'passkey' | 'email';
  /** Own-node prepares the server refuses before it answers the record. */
  refuseOwnNode?: number;
};

/** The API. Request `setup-1` is TinyCloud hosting; `setup-2` is the owner's node. */
async function mockApi(page: Page, options: Options = {}) {
  const calls = { prepare: [] as Record<string, unknown>[], approve: [] as { id: string; body: Record<string, unknown> }[], emailCodes: 0 };
  let refusals = options.refuseOwnNode ?? 0;
  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-session', url: ORIGIN }]);
  await page.context().route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/auth/get-session') return json(route, { session: { id: 'test-session' }, user: { id: 'u', email: 'n@mail.com' } });
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') return json(route, { keys: [key] });
    if (path === '/api/keys/selected-key') return json(route, { key });
    const expiresAt = new Date(Date.now() + 300_000).toISOString();
    if (path === '/api/account-setup/prepare') {
      const body = request.postDataJSON() as Record<string, unknown>;
      calls.prepare.push(body);
      if (body.placement !== 'custom') {
        if (options.hosting === 'present') return json(route, { state: 'present' });
        return json(route, {
          state: 'ready', id: 'setup-1', record: recordFor(tinycloudNode), placement: 'tinycloud', nodeUrl: tinycloudNode, nodeDid,
          expiresAt, stepUp: options.stepUp ?? 'passkey',
        });
      }
      if (refusals > 0) {
        refusals -= 1;
        return json(route, { error: REFUSAL, code: 'account_setup_node_refused' }, 422);
      }
      return json(route, { state: 'ready', id: 'setup-2', record: recordFor(ownNode), placement: 'custom', nodeUrl: ownNode, nodeDid, expiresAt, stepUp: 'passkey' });
    }
    const step = /^\/api\/account-setup\/(setup-[12])\/(passkey|email-code|approve|finish)$/.exec(path);
    if (step) {
      const [, id, action] = step;
      if (action === 'passkey') {
        if (options.stepUp === 'email') return json(route, { stepUp: 'email', email: 'n•••@mail.com' });
        return json(route, { stepUp: 'passkey', challengeToken: `token-${id}`, options: {
          challenge: randomBytes(32).toString('base64url'), rpId: 'localhost', userVerification: 'required', timeout: 60000,
          allowCredentials: [{ id: credentialId.toString('base64url'), type: 'public-key', transports: ['internal'] }],
        } });
      }
      if (action === 'email-code') {
        calls.emailCodes += 1;
        return json(route, { sent: true, email: 'n•••@mail.com' });
      }
      if (action === 'approve') {
        calls.approve.push({ id, body: request.postDataJSON() });
        return json(route, { state: 'working' });
      }
      return json(route, { state: 'published' });
    }
    return json(route, {});
  });
  return calls;
}

/**
 * Opens the account setup window as the SDK does and sends it one request. The app's window reads the setup window's
 * document (same origin) every few milliseconds and records each heading it finds, so a test can tell the window
 * showed no screen before it closed.
 */
async function openSetup(page: Page, viewport: { width: number; height: number }) {
  await page.goto('/__parity_harness');
  await page.evaluate(() => {
    const host = window as unknown as HostWindow;
    host.received = [];
    window.addEventListener('message', (event) => {
      if (event.origin !== location.origin || event.source !== host.setupWindow) return;
      if (event.data?.type === 'openkey:ready') {
        host.setupWindow.postMessage({ type: 'openkey:account-setup:request', requestId: 'r1', protocolVersion: 1, keyId: 'selected-key' }, location.origin);
        return;
      }
      host.received.push(event.data);
    });
  });
  const opened = page.waitForEvent('popup');
  await page.evaluate(() => {
    const host = window as unknown as HostWindow;
    host.setupWindow = window.open(`/widget/account-setup?origin=${encodeURIComponent(location.origin)}`)!;
    const seen = new Set<string>();
    const watch = setInterval(() => {
      if (host.setupWindow.closed) return clearInterval(watch);
      for (const heading of host.setupWindow.document.querySelectorAll('h1')) {
        const text = heading.textContent?.trim() ?? '';
        if (seen.has(text)) continue;
        seen.add(text);
        host.received.push({ type: 'test:heading', text });
      }
    }, 4);
  });
  const popup = await opened;
  await popup.setViewportSize(viewport);
  await virtualAuthenticator(popup);
  const received = () => page.evaluate(() => (window as unknown as HostWindow).received);
  const answers = async () => (await received()).filter((message) => message.type !== 'test:heading');
  return { popup, received, answers };
}

for (const [name, viewport] of Object.entries(VIEWPORTS)) {
  test.describe(`one-screen account setup (${name})`, () => {
    test('prepares with no tap, shows one screen, and one tap on the passkey button sets the account up', async ({ page }) => {
      const calls = await mockApi(page);
      const { popup, received, answers } = await openSetup(page, viewport);
      const button = popup.getByTestId('account-setup-set-up');
      await expect(button).toHaveText('Set up with your passkey');
      await expect(button).toBeEnabled();
      // The request was prepared before any tap, once, for TinyCloud hosting.
      expect(calls.prepare).toEqual([{ keyId: 'selected-key', placement: 'tinycloud', requestOrigin: ORIGIN }]);
      await expect(popup.getByRole('heading', { name: 'Set up your TinyCloud account' })).toBeVisible();
      await expect(popup.getByTestId('account-setup-requester')).toContainText(`Requested by ${HOST}`);
      await expect(popup.getByTestId('account-setup-account')).toHaveText(`Account: ${address}`);
      await expect(popup.getByText('You set up your account once, for all your apps.')).toBeVisible();
      // The sentence sits directly above the one button: its next sibling holds the button.
      const sentence = popup.getByTestId('account-setup-public-record');
      await expect(sentence).toHaveText(SENTENCE);
      await expect(popup.locator('[data-testid="account-setup-public-record"] + div [data-testid="account-setup-set-up"]')).toHaveCount(1);
      await expect(popup.getByRole('button', { name: 'Cancel' })).toBeVisible();
      await expect(popup.getByRole('button', { name: 'Advanced options' })).toHaveAttribute('aria-expanded', 'false');
      await expect(popup.getByRole('heading', { name: 'Confirm setup' })).toHaveCount(0);
      expect(calls.approve).toEqual([]);
      await shot(popup, `passkey-${name}`);

      await button.click();
      await expect(popup.getByRole('heading', { name: 'Your TinyCloud account is set up', exact: true })).toBeVisible();
      expect(calls.approve).toHaveLength(1);
      expect(calls.approve[0]).toMatchObject({ id: 'setup-1', body: { passkeyAssertion: { challengeToken: 'token-setup-1' } } });
      expect(calls.prepare).toHaveLength(1);
      await expect.poll(answers).toEqual([PUBLISHED]);
      // The heading report works, so the set-up test can tell its window showed no screen.
      expect((await received()).some((message) => message.type === 'test:heading')).toBe(true);
    });

    test('with no passkey, the same screen mails the code on a tap and sets the account up with it', async ({ page }) => {
      const calls = await mockApi(page, { stepUp: 'email' });
      const { popup, answers } = await openSetup(page, viewport);
      const send = popup.getByTestId('account-setup-send-code');
      await expect(send).toHaveText('Email me a code');
      await expect(popup.getByTestId('account-setup-public-record')).toHaveText(SENTENCE);
      await expect(popup.getByText("We'll email a code to n•••@mail.com to confirm setup.")).toBeVisible();
      await expect(popup.getByTestId('account-setup-set-up')).toHaveCount(0);
      expect(calls.emailCodes).toBe(0);
      await shot(popup, `email-${name}`);

      await send.click();
      await expect(popup.getByText('We sent a code to n•••@mail.com.')).toBeVisible();
      expect(calls.emailCodes).toBe(1);
      await expect(popup.getByRole('heading', { name: 'Set up your TinyCloud account' })).toBeVisible();
      await popup.getByLabel('Code').fill('123456');
      await shot(popup, `email-code-${name}`);
      await popup.getByRole('button', { name: 'Set up your account', exact: true }).click();
      await expect(popup.getByRole('heading', { name: 'Your TinyCloud account is set up', exact: true })).toBeVisible();
      expect(calls.approve).toEqual([{ id: 'setup-1', body: { emailCode: '123456' } }]);
      await expect.poll(answers).toEqual([PUBLISHED]);
    });
  });
}

test('an account that is set up answers present and the window closes with no screen and no tap', async ({ page }) => {
  const calls = await mockApi(page, { hosting: 'present' });
  const { popup, received } = await openSetup(page, VIEWPORTS.mobile);
  if (!popup.isClosed()) await popup.waitForEvent('close');
  expect(calls.prepare).toEqual([{ keyId: 'selected-key', placement: 'tinycloud', requestOrigin: ORIGIN }]);
  expect(calls.approve).toEqual([]);
  // The answer only: the window showed no heading before it closed.
  await expect.poll(received).toEqual([
    { type: 'openkey:account-setup:response', requestId: 'r1', protocolVersion: 1, success: true, outcome: 'present' },
  ]);
});

test('the own-node path keeps its confirm screen and Back, and the one screen keeps its request through a refusal', async ({ page }) => {
  const calls = await mockApi(page, { refuseOwnNode: 1 });
  const { popup, answers } = await openSetup(page, VIEWPORTS.mobile);
  await expect(popup.getByTestId('account-setup-set-up')).toBeEnabled();

  await popup.getByRole('button', { name: 'Advanced options' }).click();
  // The request the one button approves sits above the own-node choice.
  const details = popup.getByTestId('account-setup-details');
  await expect(details.getByRole('heading', { name: 'Your public record' })).toBeVisible();
  await expect(details).toContainText(tinycloudNode);
  await expect(details).toContainText(`did:pkh:eip155:1:${address}`);
  await shot(popup, 'advanced-open-mobile');
  await popup.getByLabel('Node address').fill(ownNode);
  const submit = popup.getByRole('button', { name: 'Continue with this node' });
  await submit.click();
  // A refused node replaces no request: the field keeps the address and the one button stays ready.
  await expect(popup.getByTestId('account-setup-node-error')).toHaveText(REFUSAL);
  await expect(popup.getByLabel('Node address')).toHaveValue(ownNode);
  await expect(popup.getByTestId('account-setup-set-up')).toBeEnabled();
  await expect(popup.getByTestId('account-setup-card')).toHaveAttribute('data-phase', 'confirm');

  await submit.click();
  await expect(popup.getByRole('heading', { name: 'Set up your account on node.example.com' })).toBeVisible();
  await expect(popup.getByTestId('account-setup-confirm')).toHaveText('Confirm with your passkey');
  await expect(popup.getByTestId('account-setup-public-record')).toHaveText(SENTENCE);
  await shot(popup, 'own-node-confirm-mobile');
  await popup.getByTestId('account-setup-back').click();
  await expect(popup.getByLabel('Node address')).toHaveValue(ownNode);
  // Back prepares TinyCloud hosting again, so the one button works from the same screen.
  await expect(popup.getByTestId('account-setup-set-up')).toHaveText('Set up with your passkey');
  await expect(popup.getByTestId('account-setup-set-up')).toBeEnabled();
  expect(calls.prepare.map((body) => body.placement)).toEqual(['tinycloud', 'custom', 'custom', 'tinycloud']);

  await submit.click();
  await popup.getByTestId('account-setup-confirm').click();
  await expect(popup.getByRole('heading', { name: 'Your TinyCloud account is set up', exact: true })).toBeVisible();
  expect(calls.approve.map((call) => call.id)).toEqual(['setup-2']);
  await expect.poll(answers).toEqual([PUBLISHED]);
});
