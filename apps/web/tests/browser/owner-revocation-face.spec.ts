import { test, expect, type Page } from '@playwright/test';
import { HOST } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

// TC-4472: the real embed sign route, in a frame. A revoke (a sign-in message whose URI is ucan:<CID>) reads as
// "Remove access" and says which permission; one with a far end time is refused with no approve control and no
// /sign call. Set SHOT_DIR to also save screenshots of each screen.
const address = '0x1111111111111111111111111111111111111111';
const key = { id: 'selected-key', address, publicKey: '0x02', keyIndex: 0, label: 'Selected', keyType: 'MANAGED', createdAt: '2026-01-01T00:00:00Z' };
const CID = 'bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uxgf5kpqcsgzz7nazxe';
const revoke = (expiry: string) => [
  `${HOST} wants you to sign in with your Ethereum account:`, address, '', '',
  `URI: ucan:${CID}`, 'Version: 1', 'Chain ID: 1', 'Nonce: 0123456789abcdef0123456789abcdef',
  'Issued At: 2026-10-26T12:00:00.000Z', `Expiration Time: ${expiry}`,
].join('\n');
const NEAR = revoke('2026-10-26T12:10:00.000Z');
const FAR = revoke('2026-10-27T12:00:00.000Z');
const grantSiwe = [
  'food.example wants you to sign in with your Ethereum account:', address, '', 'TinyCloud delegation', '',
  'URI: did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', 'Version: 1', 'Chain ID: 1', 'Nonce: 0123456789abcdef',
  'Issued At: 2026-10-01T00:00:00.000Z',
].join('\n');
const lease = {
  leaseCid: 'bafylease', originalCid: CID, nodeOrigin: 'https://node.example', approvedAt: '2026-10-01T00:00:00Z',
  leaseExpiresAt: '2026-12-01T00:00:00Z', grantExpiresAt: null, signer: 'openkey', reason: null, grantSiwe,
};

async function openFrame(page: Page, leases: unknown[]) {
  const signCalls: string[] = [];
  await page.addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
  await page.route('**/api/keys/**', async (route) => {
    const url = route.request().url();
    if (url.endsWith('/sign/passkey')) return route.fulfill({ json: { required: false } });
    if (url.endsWith('/sign')) {
      signCalls.push(url);
      return route.fulfill({ status: 500, json: { error: 'never signs in this test' } });
    }
    await route.fulfill({ json: { key } });
  });
  await page.route('**/api/account/renewal-leases', (route) => route.fulfill({ json: { leases } }));
  await page.route('**/api/auth/get-session**', (route) => route.fulfill({ json: { session: { id: 'test-session' }, user: { id: 'test-user' } } }));
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  await page.goto('/__parity_harness');
  await page.evaluate(() => {
    const frame = document.createElement('iframe');
    frame.id = 'sign';
    frame.style.cssText = 'width:100%;height:100vh;border:0';
    frame.src = `/widget/embed/sign?origin=${encodeURIComponent(location.origin)}&requestId=phase-1&protocolVersion=2&keyId=selected-key`;
    document.body.style.margin = '0';
    document.body.replaceChildren(frame);
    (window as unknown as { received: unknown[] }).received = [];
    window.addEventListener('message', (event) => {
      if (event.source === frame.contentWindow) (window as unknown as { received: unknown[] }).received.push(event.data);
    });
  });
  await expect.poll(() => page.evaluate(() => (window as unknown as { received: Array<{ type: string }> }).received.some((m) => m.type === 'openkey:ready'))).toBe(true);
  return signCalls;
}

const send = (page: Page, message: string) => page.evaluate((siwe) => {
  document.querySelector<HTMLIFrameElement>('#sign')!.contentWindow!.postMessage(
    { type: 'openkey:sign:request', requestId: 'phase-1', protocolVersion: 2, keyId: 'selected-key', message: siwe }, location.origin);
}, message);

async function shot(page: Page, name: string) {
  const dir = process.env.SHOT_DIR;
  if (dir) await page.screenshot({ path: `${dir}/${process.env.SHOT_LABEL ?? 'shot'}-${name}-${page.viewportSize()!.width}.png` });
}

for (const viewport of [{ width: 1280, height: 800 }, { width: 390, height: 844 }]) {
  test.describe(`at ${viewport.width}px`, () => {
    test.beforeEach(async ({ page }) => page.setViewportSize(viewport));

    test('a revoke says it removes access and names the permission and the app it was approved for', async ({ page }) => {
      await openFrame(page, [lease]);
      await send(page, NEAR);
      const frame = page.frameLocator('#sign');
      await expect(frame.locator('#signing-approval-headline')).toHaveText('Remove access');
      await expect(frame.locator('#signing-approval-hint')).toHaveText("You're signing to stop an app using a permission.");
      await expect(frame.getByTestId('revoked-permission')).toContainText('Permission: food.example (bafyreib…qcsgzz7nazxe)');
      await expect(frame.getByRole('button', { name: 'Approve', exact: true })).toBeEnabled();
      await page.waitForTimeout(300);
      await shot(page, 'revoke');
    });

    test('a revoke of a grant OpenKey holds no lease for names the short CID alone', async ({ page }) => {
      await openFrame(page, []);
      await send(page, NEAR);
      const frame = page.frameLocator('#sign');
      await expect(frame.getByTestId('revoked-permission')).toHaveText('Permission: bafyreib…qcsgzz7nazxe');
    });

    test('a revoke with a far end time is refused: no approve control, no sign call', async ({ page }) => {
      const signCalls = await openFrame(page, [lease]);
      await send(page, FAR);
      const frame = page.frameLocator('#sign');
      const refusal = frame.getByTestId('owner-revocation-refusal');
      await expect(refusal).toBeVisible();
      await expect(refusal).toContainText("This request can't be signed");
      await expect(refusal).toContainText("it isn't a plain request: its end time is missing or more than 10 minutes away, or it asks for other permissions too");
      await expect(refusal.getByRole('button', { name: 'Back to the app' })).toBeVisible();
      await expect(frame.getByRole('button', { name: /approve/i })).toHaveCount(0);
      await page.waitForTimeout(300);
      await shot(page, 'refused');
      expect(signCalls).toEqual([]);
      const refusals = await page.evaluate(() => (window as unknown as { received: Array<{ type: string; success?: boolean; error?: { message: string } }> }).received
        .filter((m) => m.type === 'openkey:sign:response').map((m) => [m.success, m.error?.message]));
      expect(refusals).toEqual([[false, 'OWNER_REVOCATION_WINDOW_REFUSED']]);
    });

    test('a revoke that carries a ReCap is refused, not shown as a grant', async ({ page }) => {
      const signCalls = await openFrame(page, [lease]);
      const lines = NEAR.split('\n');
      await send(page, [...lines.slice(0, 3), 'I further authorize the stated URI to perform the following actions on my behalf:', ...lines.slice(3), 'Resources:', '- urn:recap:eyJhdHQiOnt9fQ'].join('\n'));
      const frame = page.frameLocator('#sign');
      await expect(frame.getByTestId('owner-revocation-refusal')).toContainText('other permissions too');
      await expect(frame.getByRole('button', { name: /approve/i })).toHaveCount(0);
      expect(signCalls).toEqual([]);
    });
  });
}
