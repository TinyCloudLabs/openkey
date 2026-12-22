import { expect, test, type Page } from '@playwright/test';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const consentPath = '/org-registration/consent';
const storageKey = 'openkey.org-registration.draft.v2';

interface IntentReply {
  status: number;
  body: Record<string, unknown>;
}

async function fixture(
  page: Page,
  options: {
    initiallySignedIn?: boolean;
    intentReplies?: IntentReply[];
    orgKeysReply?: IntentReply;
    orgKeysReplies?: IntentReply[];
  } = {},
) {
  const initiallySignedIn = options.initiallySignedIn ?? true;
  const intentQueue = [...(options.intentReplies ?? [])];
  const orgKeysQueue = [...(options.orgKeysReplies ?? [])];
  const state = {
    signedIn: initiallySignedIn,
    intentCalls: 0,
    intentPayloads: [] as Array<Record<string, unknown>>,
    orgKeysCalls: 0,
  };
  const user = {
    id: 'browser-owner',
    name: 'Browser owner',
    email: 'browser-owner@example.test',
    emailVerified: true,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  const session = {
    id: 'browser-session',
    userId: user.id,
    token: 'ui-fixture-only',
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
  const defaultIntent = (handle: string, displayName: string) => ({
    registrationId: '0ad181c0-5eea-4944-80ab-65ac5c68e53d',
    orgId: `o${'a'.repeat(26)}`,
    nonce: Buffer.alloc(32, 1).toString('base64url'),
    handle,
    displayName,
    expiresAt: new Date(Date.now() + 600_000).toISOString(),
  });
  const defaultChallenge = {
    registrationChallenge: {
      challengeNonce: Buffer.alloc(32, 2).toString('base64url'),
      challenge: Buffer.alloc(32, 3).toString('base64url'),
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      allowCredentials: [{ id: 'ui-passkey', type: 'public-key' }],
    },
    terms: {
      version: '2026-12-22',
      url: 'https://tinycloud.xyz/terms#running-a-group',
    },
  };

  await page.routeWebSocket('**/*', (socket) => socket.close());
  await page.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const local = url.origin === ORIGIN;
    if (!local && !['https://openkey.so', 'https://api.openkey.so'].includes(url.origin)) {
      await route.abort();
      return;
    }
    if (url.pathname.startsWith('/api/')) {
      const headers = {
        'access-control-allow-origin': 'https://openkey.so',
        'access-control-allow-credentials': 'true',
        'access-control-allow-methods': 'GET,POST,OPTIONS',
        'access-control-allow-headers': 'content-type',
      };
      if (request.method() === 'OPTIONS') {
        await route.fulfill({ status: 204, headers });
        return;
      }
      const respond = (json: unknown, responseStatus = 200) =>
        route.fulfill({ status: responseStatus, headers, json });
      if (url.pathname === '/api/auth/get-session') {
        await respond(state.signedIn ? { user, session } : null);
        return;
      }
      if (url.pathname === '/api/auth/providers') {
        await respond({ providers: [] });
        return;
      }
      if (url.pathname === '/api/auth/email-otp/send-verification-otp') {
        await respond({ success: true });
        return;
      }
      if (url.pathname === '/api/auth/sign-in/email-otp') {
        state.signedIn = true;
        await respond({ user, token: session.token });
        return;
      }
      if (url.pathname === '/api/auth/passkey/list-user-passkeys') {
        await respond([{ id: 'ui-passkey' }]);
        return;
      }
      if (url.pathname === '/api/account/terms') {
        await respond(TERMS_ACCEPTED);
        return;
      }
      if (url.pathname === '/api/keys') {
        await respond({ keys: [{ id: 'ui-personal-key' }] });
        return;
      }
      if (url.pathname === '/api/org-registration/intents') {
        state.intentCalls += 1;
        const payload = (request.postDataJSON() as Record<string, unknown>) ?? {};
        state.intentPayloads.push(payload);
        const reply = intentQueue.shift();
        if (reply) {
          await respond(reply.body, reply.status);
        } else {
          await respond(defaultIntent(String(payload.handle ?? 'acme'), String(payload.displayName ?? 'Acme Inc.')), 201);
        }
        return;
      }
      if (url.pathname === '/api/org-keys') {
        state.orgKeysCalls += 1;
        const reply = orgKeysQueue.shift() ?? options.orgKeysReply ?? { status: 200, body: defaultChallenge };
        await respond(reply.body, reply.status);
        return;
      }
      await respond({}, 404);
      return;
    }
    if (local) {
      await route.continue();
      return;
    }
    const response = await route.fetch({
      url: new URL(url.pathname + url.search, ORIGIN).href,
      headers: { ...request.headers(), host: new URL(ORIGIN).host },
      maxRedirects: 0,
    });
    await route.fulfill({ response });
  });

  return {
    state,
    start: (handle = 'browser-org', displayName = 'Browser Org') =>
      page.goto(`https://openkey.so${consentPath}#handle=${encodeURIComponent(handle)}&displayName=${encodeURIComponent(displayName)}`),
  };
}

test('scrubs fragment, prepares intent once, caches draft.v2.intent across reloads without intentJws', async ({ page }) => {
  const flow = await fixture(page);
  await flow.start('acme', 'Acme Inc.');
  await expect(page.getByText('Confirm with your passkey to create this organization under your OpenKey account.')).toBeVisible();
  const termsNotice = page.getByTestId('org-group-terms-notice');
  await expect(termsNotice).toBeVisible();
  const termsLink = termsNotice.getByRole('link', { name: 'Group Terms' });
  await expect(termsLink).toHaveAttribute('href', 'https://tinycloud.xyz/terms#running-a-group');
  await expect(termsLink).toHaveAttribute('target', '_blank');
  await expect(termsLink).toHaveAttribute('rel', 'noopener noreferrer');
  expect(page.url()).toBe(`https://openkey.so${consentPath}`);
  expect(flow.state.intentCalls).toBe(1);
  expect(flow.state.orgKeysCalls).toBe(1);

  const stored = await page.evaluate((key) => sessionStorage.getItem(key), storageKey);
  expect(stored).not.toBeNull();
  expect(stored).not.toContain('intentJws');
  expect(JSON.parse(stored!).intent.registrationId).toBe('0ad181c0-5eea-4944-80ab-65ac5c68e53d');

  // Reloading in the same tab reuses the cached non-secret intent instead of re-POSTing /intents.
  await page.reload();
  await expect(page.getByRole('button', { name: 'Approve with passkey', exact: true })).toBeVisible();
  expect(flow.state.intentCalls).toBe(1);
  expect(flow.state.orgKeysCalls).toBe(2);
});

test('inline edit recovery on 409 handle_taken allows fixing handle without returning to credentials.org', async ({ page }) => {
  const flow = await fixture(page, {
    intentReplies: [{ status: 409, body: { code: 'handle_taken', error: 'That handle is already taken. Choose a different one.' } }],
  });
  await flow.start('taken-org', 'Acme Inc.');
  await expect(page.getByRole('alert')).toHaveText('That handle is already taken. Choose a different one.');
  await expect(page.getByLabel('Handle')).toHaveValue('taken-org');
  await page.getByLabel('Handle').fill('available-org');
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Approve with passkey', exact: true })).toBeVisible();
  expect(flow.state.intentPayloads).toEqual([
    { handle: 'taken-org', displayName: 'Acme Inc.' },
    { handle: 'available-org', displayName: 'Acme Inc.' },
  ]);
});

test('409 terms_version_mismatch shows updated-terms message instead of inline handle edit and retries cleanly', async ({ page }) => {
  const flow = await fixture(page, {
    orgKeysReplies: [
      { status: 409, body: { code: 'terms_version_mismatch', error: 'Terms updated.', version: '2026-12-22' } },
    ],
  });
  await flow.start('acme', 'Acme Inc.');
  await expect(page.getByRole('alert')).toHaveText('The Terms were updated. Tap Try again to review the latest version.');
  await expect(page.getByLabel('Handle')).toHaveCount(0);
  await page.getByRole('button', { name: 'Try again', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Approve with passkey', exact: true })).toBeVisible();
  await expect(page.getByTestId('org-group-terms-notice')).toBeVisible();
  expect(flow.state.orgKeysCalls).toBe(2);
});

test('403 registration_passkey_required keeps draft and links to Settings', async ({ page }) => {
  const flow = await fixture(page, {
    orgKeysReply: { status: 403, body: { code: 'registration_passkey_required', error: 'Passkey required' } },
  });
  await flow.start('acme', 'Acme Inc.');
  await expect(page.getByRole('alert')).toContainText('You need a passkey on your OpenKey account to register an organization.');
  const settingsLink = page.getByRole('link', { name: 'Add a passkey in Settings' });
  await expect(settingsLink).toHaveAttribute('href', '/dashboard/settings');
  await expect(settingsLink).toHaveAttribute('target', '_blank');
  expect(await page.evaluate((key) => sessionStorage.getItem(key), storageKey)).not.toBeNull();
});

test('429 keeps draft and retries cleanly', async ({ page }) => {
  const flow = await fixture(page, {
    intentReplies: [{ status: 429, body: { code: 'registration_rate_limited', error: 'Busy' } }],
  });
  await flow.start('acme', 'Acme Inc.');
  await expect(page.getByRole('alert')).toHaveText('Organization registration is busy right now. Wait a moment and try again.');
  await expect(page.evaluate((key) => sessionStorage.getItem(key), storageKey)).resolves.not.toBeNull();
  await page.getByRole('button', { name: 'Try again', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Approve with passkey', exact: true })).toBeVisible();
});

test('410 expired clears draft and offers Start over', async ({ page }) => {
  const expiredFlow = await fixture(page, {
    orgKeysReply: { status: 410, body: { code: 'registration_intent_expired', error: 'Expired' } },
  });
  await expiredFlow.start('acme', 'Acme Inc.');
  await expect(page.getByRole('alert')).toHaveText('This registration expired. Start over at credentials.org.');
  await expect(page.evaluate((key) => sessionStorage.getItem(key), storageKey)).resolves.toBeNull();
  await expect(page.getByRole('link', { name: 'Start over at credentials.org' })).toHaveAttribute('href', 'https://credentials.org/organizations/new');
});

test('an owner starting without a session signs in and returns to the stored draft.v2', async ({ page }) => {
  const flow = await fixture(page, { initiallySignedIn: false });
  const providersLoaded = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/auth/providers');
  await flow.start('signin-org', 'Sign-In Org');
  await expect(page).toHaveURL('https://openkey.so/auth/login?redirect=%2Forg-registration%2Fconsent');
  await providersLoaded;
  await page.getByPlaceholder('you@example.com').fill('browser-owner@example.test');
  await page.getByRole('button', { name: 'Continue with email', exact: true }).click();
  await page.getByPlaceholder('000000').fill('123456');
  await page.getByRole('button', { name: 'Verify and continue', exact: true }).click();
  await expect(page).toHaveURL(`https://openkey.so${consentPath}`);
  await expect(page.getByRole('button', { name: 'Approve with passkey', exact: true })).toBeVisible();
  expect(flow.state.intentCalls).toBe(1);
});
