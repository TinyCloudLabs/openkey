import { test, expect, type Page, type Route } from '@playwright/test';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

// The one-screen account setup shows the public-record line directly above the one button, outside "Advanced options".
// A made-up account: these screenshots go into briefs and the PR.
const PUBLIC_RECORD = 'Setup publishes a public record of where your data lives.';
const address = '0x1234567890123456789012345678901234567890';
const tinycloudNode = 'https://node.tinycloud.xyz';
const nodeDid = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const key = { id: 'selected-key', address, publicKey: '0x02', keyIndex: 0, label: 'Selected', keyType: 'MANAGED', createdAt: '2026-01-01T00:00:00Z', isPrimary: true };
const record = JSON.stringify({
  version: 2, subject: `did:pkh:eip155:1:${address}`, sequence: 0, updated_at: '2026-11-29T00:00:00.000Z',
  nodes: [{ did: nodeDid, url: tinycloudNode }], encryptionNode: nodeDid,
  spaces: ['default', 'applications'].map((name) => ({ space: `tinycloud:pkh:eip155:1:${address}:${name}`, nodes: [{ did: nodeDid, mode: 'read-write' }] })),
});
const credentialId = randomBytes(16);
const shots = process.env.OPENKEY_PUBLIC_RECORD_SHOTS;
const VIEWPORTS = { mobile: { width: 390, height: 844 }, desktop: { width: 1280, height: 800 } } as const;

type HostWindow = Window & { setupWindow: Window };
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

async function shot(page: Page, name: string) {
  if (!shots) return;
  mkdirSync(shots, { recursive: true });
  await page.screenshot({ path: `${shots}/public-record-${name}.png`, fullPage: true });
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

async function mockApi(page: Page, stepUp: 'passkey' | 'email') {
  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-session', url: ORIGIN }]);
  await page.context().route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/get-session') return json(route, { session: { id: 'test-session' }, user: { id: 'u', email: 'n@mail.com' } });
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') return json(route, { keys: [key] });
    if (path === '/api/keys/selected-key') return json(route, { key });
    if (path === '/api/account-setup/prepare') {
      return json(route, {
        state: 'ready', id: 'setup-1', record, placement: 'tinycloud', nodeUrl: tinycloudNode, nodeDid,
        expiresAt: new Date(Date.now() + 300_000).toISOString(), stepUp,
      });
    }
    if (path === '/api/account-setup/setup-1/passkey') {
      if (stepUp === 'email') return json(route, { stepUp: 'email', email: 'n•••@mail.com' });
      return json(route, { stepUp: 'passkey', challengeToken: 'token-setup-1', options: {
        challenge: randomBytes(32).toString('base64url'), rpId: 'localhost', userVerification: 'required', timeout: 60000,
        allowCredentials: [{ id: credentialId.toString('base64url'), type: 'public-key', transports: ['internal'] }],
      } });
    }
    return json(route, {});
  });
}

async function openSetup(page: Page, viewport: { width: number; height: number }) {
  await page.goto('/__parity_harness');
  await page.evaluate(() => {
    const host = window as unknown as HostWindow;
    window.addEventListener('message', (event) => {
      if (event.origin !== location.origin || event.source !== host.setupWindow) return;
      if (event.data?.type === 'openkey:ready') {
        host.setupWindow.postMessage({ type: 'openkey:account-setup:request', requestId: 'r1', protocolVersion: 1, keyId: 'selected-key' }, location.origin);
      }
    });
  });
  const opened = page.waitForEvent('popup');
  await page.evaluate(() => {
    const host = window as unknown as HostWindow;
    host.setupWindow = window.open(`/widget/account-setup?origin=${encodeURIComponent(location.origin)}`)!;
  });
  const popup = await opened;
  await popup.setViewportSize(viewport);
  await virtualAuthenticator(popup);
  return popup;
}

for (const [name, viewport] of Object.entries(VIEWPORTS)) {
  test.describe(`setup face public-record line (${name})`, () => {
    test('shows the line above the passkey button, outside Advanced options', async ({ page }) => {
      await mockApi(page, 'passkey');
      const popup = await openSetup(page, viewport);
      const button = popup.getByRole('button', { name: 'Set up with your passkey' });
      await expect(button).toBeVisible();
      const line = popup.getByTestId('account-setup-public-record');
      await expect(line).toHaveText(PUBLIC_RECORD);
      const [lineBox, buttonBox] = [await line.boundingBox(), await button.boundingBox()];
      expect(lineBox!.y + lineBox!.height).toBeLessThanOrEqual(buttonBox!.y);
      const advanced = popup.getByRole('button', { name: 'Advanced options' });
      await expect(advanced).toHaveAttribute('aria-expanded', 'false');
      await shot(popup, `passkey-${name}`);
      await advanced.click();
      await expect(advanced).toHaveAttribute('aria-expanded', 'true');
      await expect(popup.locator('#account-setup-advanced').getByText(PUBLIC_RECORD)).toHaveCount(0);
      await expect(popup.getByText(PUBLIC_RECORD)).toHaveCount(1);
    });
  });
}

test('with no passkey, the line sits above Email me a code', async ({ page }) => {
  await mockApi(page, 'email');
  const popup = await openSetup(page, VIEWPORTS.mobile);
  const button = popup.getByRole('button', { name: 'Email me a code' });
  await expect(button).toBeVisible();
  const line = popup.getByTestId('account-setup-public-record');
  await expect(line).toHaveText(PUBLIC_RECORD);
  const [lineBox, buttonBox] = [await line.boundingBox(), await button.boundingBox()];
  expect(lineBox!.y + lineBox!.height).toBeLessThanOrEqual(buttonBox!.y);
  await expect(popup.getByRole('button', { name: 'Advanced options' })).toHaveAttribute('aria-expanded', 'false');
  await expect(popup.locator('#account-setup-advanced').getByText(PUBLIC_RECORD)).toHaveCount(0);
  await shot(popup, 'email-mobile');
});
