import { test, expect, type Page, type Route } from '@playwright/test';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { HOST, ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

// TC-4436: the owner's own node, chosen under "Advanced options" on OpenKey's account setup page. The default path
// stays one screen (the field isn't on the page until the owner opens the section); the address comes only from the
// page's field; the page checks the format on blur and on submit; every server refusal reads alike under the field,
// which keeps the address; the confirm screen names the host and goes Back to the address as typed.
// An obviously made-up account: these screenshots go into briefs and the PR.
const address = '0x1234567890123456789012345678901234567890';
const nodeUrl = 'https://node.example.com';
const nodeDid = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const REFUSAL = "We couldn't set up on this node. Check the address, and that it's an online TinyCloud node.";
const key = { id: 'selected-key', address, publicKey: '0x02', keyIndex: 0, label: 'Selected', keyType: 'MANAGED', createdAt: '2026-01-01T00:00:00Z', isPrimary: true };
const record = JSON.stringify({
  version: 2, subject: `did:pkh:eip155:1:${address}`, sequence: 0, updated_at: '2026-11-29T00:00:00.000Z',
  nodes: [{ did: nodeDid, url: nodeUrl }], encryptionNode: nodeDid,
  spaces: ['default', 'applications'].map((name) => ({ space: `tinycloud:pkh:eip155:1:${address}:${name}`, nodes: [{ did: nodeDid, mode: 'read-write' }] })),
});
const credentialId = randomBytes(16);
const shots = process.env.OPENKEY_ACCOUNT_SETUP_SHOTS;
const VIEWPORTS = { mobile: { width: 390, height: 844 }, desktop: { width: 1280, height: 800 } } as const;

type HostWindow = Window & { received: Record<string, unknown>[]; setupWindow: Window };
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

async function shot(page: Page, name: string) {
  if (!shots) return;
  mkdirSync(shots, { recursive: true });
  await page.screenshot({ path: `${shots}/own-node-${name}.png`, fullPage: true });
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

/** The API, with `/prepare` answering a refusal for the first custom request and the record after that. */
async function mockApi(page: Page) {
  const calls = { prepare: [] as Record<string, unknown>[], approve: 0, finish: 0 };
  let releasePrepare: () => void = () => {};
  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-session', url: ORIGIN }]);
  await page.context().route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/auth/get-session') return json(route, { session: { id: 'test-session' }, user: { id: 'u', email: 'n@mail.com' } });
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') return json(route, { keys: [key] });
    if (path === '/api/keys/selected-key') return json(route, { key });
    if (path === '/api/account-setup/prepare') {
      const body = request.postDataJSON() as Record<string, unknown>;
      // TinyCloud hosting, which the page prepares by itself on load and after Back: a ready request of its own.
      if (body.placement !== 'custom') {
        return json(route, {
          state: 'ready', id: 'setup-0', record, nodeUrl: 'https://node.tinycloud.xyz', placement: 'tinycloud', nodeDid,
          expiresAt: new Date(Date.now() + 300_000).toISOString(), stepUp: 'passkey',
        });
      }
      calls.prepare.push(body);
      if (calls.prepare.length === 1) {
        // Held until the test has seen the button checking.
        await new Promise<void>((resolve) => { releasePrepare = resolve; });
        return json(route, { error: REFUSAL, code: 'account_setup_node_refused' }, 422);
      }
      return json(route, {
        state: 'ready', id: 'setup-1', record, nodeUrl, placement: 'custom', nodeDid,
        expiresAt: new Date(Date.now() + 300_000).toISOString(), stepUp: 'passkey',
      });
    }
    if (path === '/api/account-setup/setup-1/passkey' || path === '/api/account-setup/setup-0/passkey') {
      return json(route, { stepUp: 'passkey', challengeToken: 'token-1', options: {
        challenge: randomBytes(32).toString('base64url'), rpId: 'localhost', userVerification: 'required', timeout: 60000,
        allowCredentials: [{ id: credentialId.toString('base64url'), type: 'public-key', transports: ['internal'] }],
      } });
    }
    if (path === '/api/account-setup/setup-1/approve') {
      calls.approve += 1;
      return json(route, { state: 'working' });
    }
    if (path === '/api/account-setup/setup-1/finish') {
      calls.finish += 1;
      return json(route, { state: 'published' });
    }
    return json(route, {});
  });
  return { calls, release: () => releasePrepare() };
}

/** Opens the account setup page as the SDK does and sends it one request. */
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
    (window as unknown as HostWindow).setupWindow = window.open(`/widget/account-setup?origin=${encodeURIComponent(location.origin)}`)!;
  });
  const popup = await opened;
  await popup.setViewportSize(viewport);
  await virtualAuthenticator(popup);
  const received = () => page.evaluate(() => (window as unknown as HostWindow).received);
  return { popup, received };
}

for (const [name, viewport] of Object.entries(VIEWPORTS)) {
  test(`own node: format hint, uniform refusal, confirm, Back and setup (${name})`, async ({ page }) => {
    const api = await mockApi(page);
    const { popup, received } = await openSetup(page, viewport);

    // Collapsed: one tap to TinyCloud hosting, and no node field on the page.
    await expect(popup.getByRole('heading', { name: 'Set up your TinyCloud account' })).toBeVisible();
    await expect(popup.getByTestId('account-setup-requester')).toContainText(`Requested by ${HOST}`);
    await expect(popup.getByTestId('account-setup-set-up')).toHaveText('Set up with your passkey');
    const advanced = popup.getByRole('button', { name: 'Advanced options' });
    await expect(advanced).toHaveAttribute('aria-expanded', 'false');
    await expect(advanced).toHaveAttribute('aria-controls', 'account-setup-advanced');
    await expect(popup.locator('#account-setup-node')).toHaveCount(0);
    await expect(popup.getByText('Node address')).toHaveCount(0);
    await expect(popup.getByText('This creates your TinyCloud spaces')).toHaveCount(0);
    expect((await advanced.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await shot(popup, `collapsed-${name}`);

    await advanced.click();
    await expect(advanced).toHaveAttribute('aria-expanded', 'true');
    await expect(popup.getByRole('heading', { name: 'Use my own node' })).toBeVisible();
    const field = popup.getByLabel('Node address');
    await expect(field).toHaveAttribute('type', 'url');
    await expect(field).toHaveAttribute('inputmode', 'url');
    await expect(field).toHaveAttribute('autocapitalize', 'none');
    await expect(field).toHaveAttribute('autocorrect', 'off');
    await expect(field).toHaveAttribute('spellcheck', 'false');
    await expect(field).toHaveAttribute('placeholder', 'https://node.example.com');
    await expect(popup.getByText('Your node must be reachable over https.')).toBeVisible();
    const submit = popup.getByRole('button', { name: 'Continue with this node' });
    await expect(submit).toBeDisabled();
    await shot(popup, `expanded-${name}`);

    // The format hint shows on blur, not while typing, in place of the hint; refocus clears it and keeps the value.
    await field.fill('node.example.com');
    await expect(submit).toBeEnabled();
    await expect(popup.getByTestId('account-setup-node-error')).toHaveCount(0);
    await field.blur();
    await expect(popup.getByTestId('account-setup-node-error')).toHaveText('Use an https:// address.');
    await expect(popup.getByText('Your node must be reachable over https.')).toHaveCount(0);
    await expect(field).toHaveAttribute('aria-invalid', 'true');
    await shot(popup, `format-error-${name}`);
    await field.focus();
    await expect(popup.getByTestId('account-setup-node-error')).toHaveCount(0);
    await expect(field).toHaveValue('node.example.com');
    await submit.click();
    await expect(popup.getByTestId('account-setup-node-error')).toHaveText('Use an https:// address.');
    expect(api.calls.prepare).toHaveLength(0);

    // A refusal from the server: the button checks, then the one refusal text shows under the field.
    await field.fill(nodeUrl);
    await submit.click();
    await expect(submit).toBeDisabled();
    await expect.poll(() => api.calls.prepare.length).toBe(1);
    expect(api.calls.prepare[0]).toEqual({ keyId: 'selected-key', placement: 'custom', nodeUrl, requestOrigin: ORIGIN });
    api.release();
    await expect(popup.getByTestId('account-setup-node-error')).toHaveText(REFUSAL);
    await expect(field).toHaveValue(nodeUrl);
    await expect(popup.getByRole('heading', { name: 'Use my own node' })).toBeVisible();
    await shot(popup, `refusal-${name}`);

    // The node answers: the confirm screen names the host, and Back returns to the address as typed.
    await submit.click();
    await expect(popup.getByRole('heading', { name: 'Set up your account on node.example.com' })).toBeVisible();
    await expect(popup.getByTestId('account-setup-requester')).toContainText(`Requested by ${HOST}`);
    await expect(popup.getByText('node.example.com will store your data and hold the keys to your secrets.')).toBeVisible();
    await expect(popup.getByText("You can't move your account off this node here yet.")).toBeVisible();
    const details = popup.getByRole('button', { name: 'Advanced details' });
    await expect(details).toHaveAttribute('aria-expanded', 'false');
    await expect(popup.getByText(nodeDid)).toHaveCount(0);
    await shot(popup, `confirm-${name}`);
    await details.click();
    await expect(popup.getByTestId('account-setup-details')).toContainText(nodeUrl);
    await expect(popup.getByTestId('account-setup-details')).toContainText(nodeDid);
    await shot(popup, `confirm-details-${name}`);

    await popup.getByTestId('account-setup-back').click();
    await expect(popup.getByLabel('Node address')).toHaveValue(nodeUrl);
    await expect(popup.getByTestId('account-setup-node-error')).toHaveCount(0);
    await popup.getByRole('button', { name: 'Continue with this node' }).click();
    await expect(popup.getByRole('heading', { name: 'Set up your account on node.example.com' })).toBeVisible();

    await popup.getByTestId('account-setup-confirm').click();
    await expect(popup.getByRole('heading', { name: 'Your TinyCloud account is set up', exact: true })).toBeVisible();
    expect(api.calls.approve).toBe(1);
    await expect.poll(received).toEqual([
      { type: 'openkey:account-setup:response', requestId: 'r1', protocolVersion: 1, success: true, outcome: 'published' },
    ]);
  });
}
