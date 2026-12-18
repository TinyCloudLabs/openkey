// A window without WebAuthn (for example a desktop app window) offers only
// email and social sign-in. Every API call is answered by `page.route` with a
// signed-out session; no API server runs.

import { test, expect, type Page } from '@playwright/test';

const origin = encodeURIComponent('https://app.test');

/** Every frame of this page starts without WebAuthn, as in a desktop app window. */
async function withoutPasskeys(page: Page) {
  await page.addInitScript(() => {
    delete (window as { PublicKeyCredential?: unknown }).PublicKeyCredential;
  });
}

async function signedOut(page: Page) {
  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/get-session') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: 'null' });
    }
    if (url.pathname === '/api/auth/providers') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ providers: ['google'] }) });
    }
    return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: `unmocked ${url.pathname}` }) });
  });
}

for (const path of ['/widget/embed/connect', '/widget/connect']) {
  test(`${path} offers passkeys by default`, async ({ page }) => {
    await signedOut(page);
    await page.goto(`${path}?origin=${origin}`);
    await expect(page.getByRole('button', { name: 'Continue with email' })).toBeVisible();
    await expect(page.getByRole('button', { name: /passkey/i })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Recover account' })).toBeVisible();
    await expect(page.getByTestId('passkeys-unavailable')).toHaveCount(0);
  });

  test(`${path} hides passkey options in a window without passkeys`, async ({ page }) => {
    await withoutPasskeys(page);
    await signedOut(page);
    await page.goto(`${path}?origin=${origin}`);
    await expect(page.getByRole('button', { name: 'Continue with email' })).toBeVisible();
    if (path === '/widget/embed/connect') {
      await expect(page.getByRole('button', { name: /Google/ })).toBeVisible();
    }
    await expect(page.getByRole('button', { name: /passkey/i })).toHaveCount(0);
    await expect(page.getByText('Register', { exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Recover account' })).toHaveCount(0);
    await expect(page.getByTestId('passkeys-unavailable')).toBeVisible();
  });
}

test.describe('in the TinyCloud One desktop webview', () => {
  // That webview keeps the WebAuthn APIs, so only its user agent token shows it cannot finish a passkey prompt.
  test.use({ userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) ExoDesktop/1' });

  test('/widget/embed/connect hides passkey options', async ({ page }) => {
    await signedOut(page);
    await page.goto(`/widget/embed/connect?origin=${origin}`);
    await expect(page.getByRole('button', { name: 'Continue with email' })).toBeVisible();
    await expect(page.getByRole('button', { name: /passkey/i })).toHaveCount(0);
    await expect(page.getByTestId('passkeys-unavailable')).toBeVisible();
  });
});

test('popup connect leads to an email sign-in page without passkeys in a window without passkeys', async ({ page }) => {
  await withoutPasskeys(page);
  await signedOut(page);
  await page.goto(`/widget/connect?origin=${origin}`);
  await page.getByRole('button', { name: 'Continue with email' }).click();
  await expect(page).toHaveURL(/\/auth\/login\?/);
  await expect(page.getByRole('button', { name: 'Continue with email' })).toBeVisible();
  await expect(page.getByRole('button', { name: /passkey/i })).toHaveCount(0);
});

test('login page offers passkeys by default', async ({ page }) => {
  await signedOut(page);
  await page.goto('/auth/login');
  await expect(page.getByRole('button', { name: 'Use a passkey instead' })).toBeVisible();
});
