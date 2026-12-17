// TC-4607: the biometric release screen (/biometrics/release) and the biometric permission view (dev-only
// /__parity_harness/biometrics) in a real browser. Every API call is answered by page.route; no API server runs.
// Covers unticked defaults, the policy link before sign-in, Skip and Deny that never block, Agree & Sign with a
// JSON receipt download, and a 390px layout with no horizontal overflow or overlapping controls.
import { readFile } from 'node:fs/promises';
import { test, expect, type Locator, type Page, type Route } from '@playwright/test';
import { TERMS_ACCEPTED } from './terms-fixtures';
import { encodeBase64UrlJson } from '../../src/lib/device-authorization';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

const POLICY_URL = 'https://tinycloud.xyz/biometrics';
const COPY = {
  enabled: true,
  policyVersion: '2026-12-v1',
  copySha256: 'a'.repeat(64),
  policyUrl: POLICY_URL,
  text: 'Voice recognition consent and written release\n\nVoice recognition is optional and off until you turn it on.',
};
const RECORD = {
  id: '00000000-0000-4000-8000-000000004607',
  eventType: 'release_granted',
  purpose: 'voiceprint_self',
  policyVersion: COPY.policyVersion,
  copySha256: COPY.copySha256,
  createdAt: '2026-12-06T00:00:00.000Z',
};
const RECEIPT = {
  receiptVersion: 1,
  issuer: 'OpenKey',
  record: RECORD,
  integrity: { algorithm: 'sha256', recordSha256: 'b'.repeat(64), copySha256: COPY.copySha256 },
  policy: { policyVersion: COPY.policyVersion, policyUrl: POLICY_URL, text: COPY.text },
};
const SESSION = {
  session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() },
  user: { id: 'u', email: 'sam@example.test', name: 'Sam' },
};

async function mockApi(page: Page, options: { signedIn: boolean }) {
  const calls: Array<{ method: string; path: string; body: unknown }> = [];
  await page.route('**/api/**', (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    calls.push({ method: request.method(), path, body: request.postDataJSON?.() ?? null });
    if (path === '/api/auth/get-session') return json(route, options.signedIn ? SESSION : null);
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/biometrics/copy') return json(route, COPY);
    if (path === '/api/biometrics/status') {
      return options.signedIn
        ? json(route, { ...COPY, hasActiveRelease: false, activeReleaseAt: null, withdrawnAt: null, lastEventType: null })
        : json(route, { error: 'unauthorized' }, 401);
    }
    if (path === '/api/biometrics/release') return json(route, { record: RECORD, receipt: RECEIPT }, 201);
    return json(route, { error: `unmocked ${path}` }, 404);
  });
  return calls;
}

async function seedPermission(page: Page, extra: Record<string, unknown> = {}) {
  await page.addInitScript((seed) => {
    (window as unknown as { __openkeyBiometricsHarness: unknown }).__openkeyBiometricsHarness = { calls: [], ...seed };
  }, { mode: 'permission', scenario: 'match', verified: true, legalName: 'Listen Labs Inc.', ...extra });
}

const harnessCalls = (page: Page) =>
  page.evaluate(() => (window as unknown as { __openkeyBiometricsHarness: { calls: unknown[] } }).__openkeyBiometricsHarness.calls);

function overlaps(a: { x: number; y: number; width: number; height: number }, b: { x: number; y: number; width: number; height: number }) {
  return a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
}

async function expectNoOverflowOrOverlap(page: Page, controls: Locator[]) {
  const widths = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  expect(widths.scroll).toBeLessThanOrEqual(widths.client);
  const boxes = [];
  for (const control of controls) {
    await control.scrollIntoViewIfNeeded();
    const box = await control.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x).toBeGreaterThanOrEqual(0);
    expect(box!.x + box!.width).toBeLessThanOrEqual(widths.client + 0.5);
    // boundingBox is relative to the viewport: convert to page coordinates so scrolling between controls is fine.
    const scrollY = await page.evaluate(() => window.scrollY);
    boxes.push({ ...box!, y: box!.y + scrollY });
  }
  for (let i = 0; i < boxes.length; i += 1) {
    for (let j = i + 1; j < boxes.length; j += 1) expect(overlaps(boxes[i]!, boxes[j]!)).toBe(false);
  }
}

test.describe('Biometric release screen', () => {
  test('the policy link is there before sign-in, the box starts unticked, and signing waits for sign-in', async ({ page }) => {
    await mockApi(page, { signedIn: false });
    await page.goto('/biometrics/release');
    const link = page.getByTestId('biometric-policy-link');
    await expect(link).toBeVisible();
    await expect(link).toHaveAttribute('href', POLICY_URL);
    await expect(link).toHaveAttribute('target', '_blank');
    await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(page.getByTestId('biometric-copy-text')).toContainText('Voice recognition consent and written release');
    await expect(page.getByTestId('biometric-release-checkbox')).not.toBeChecked();
    await expect(page.getByTestId('biometric-sign-in')).toBeVisible();
    await expect(page.getByTestId('biometric-release-agree')).toBeDisabled();
  });

  test('Skip records nothing and never blocks', async ({ page }) => {
    const calls = await mockApi(page, { signedIn: true });
    await page.goto('/biometrics/release');
    await expect(page.getByTestId('biometric-release-checkbox')).not.toBeChecked();
    const skip = page.getByRole('button', { name: 'Skip — Do Not Create a Voiceprint' });
    await expect(skip).toBeEnabled();
    await skip.click();
    await expect(page.getByTestId('biometric-release-skipped')).toBeVisible();
    expect(calls.filter((call) => call.path === '/api/biometrics/release')).toEqual([]);
  });

  test('Agree & Sign records the release and downloads the JSON receipt', async ({ page }) => {
    const calls = await mockApi(page, { signedIn: true });
    await page.goto('/biometrics/release');
    const agree = page.getByRole('button', { name: 'I Agree & Electronically Sign Release' });
    await expect(agree).toBeDisabled();
    await page.getByTestId('biometric-release-checkbox').check();
    await expect(agree).toBeEnabled();
    await agree.click();
    await expect(page.getByTestId('biometric-release-confirmation')).toBeVisible();
    const release = calls.find((call) => call.path === '/api/biometrics/release');
    expect(release?.body).toMatchObject({
      ageVerified18Plus: true,
      policyVersion: COPY.policyVersion,
      copySha256: COPY.copySha256,
      signatureMethod: 'openkey_esign_checkbox',
      purpose: 'voiceprint_self',
    });

    const downloadPromise = page.waitForEvent('download');
    await page.getByTestId('biometric-receipt-download').click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe(`openkey-biometric-consent-${RECORD.id}.json`);
    const path = await download.path();
    expect(JSON.parse(await readFile(path, 'utf8'))).toEqual(RECEIPT);
  });

  test('390px: no horizontal overflow and no overlapping controls', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await mockApi(page, { signedIn: true });
    await page.goto('/biometrics/release');
    await expect(page.getByTestId('biometric-copy-text')).toBeVisible();
    await expectNoOverflowOrOverlap(page, [
      page.getByTestId('biometric-policy-link'),
      page.getByTestId('biometric-release-checkbox').locator('xpath=..'),
      page.getByTestId('biometric-release-skip'),
      page.getByTestId('biometric-release-agree'),
    ]);
  });
});

test.describe('Biometric permission view', () => {
  test('is badged as a biometric request, starts unticked, and Allow waits for the box', async ({ page }) => {
    await seedPermission(page);
    await page.goto('/__parity_harness/biometrics');
    await expect(page.getByTestId('biometric-access-banner')).toContainText('Biometric Access Request');
    await expect(page.getByTestId('biometric-requester-entity')).toContainText('Listen Labs Inc.');
    await expect(page.getByTestId('biometric-processing-surface')).toHaveText(/Confidential-compute enclave \(attested_tee\)/);
    const box = page.getByTestId('biometric-consent-checkbox');
    await expect(box).not.toBeChecked();
    const allow = page.getByRole('button', { name: 'Allow Biometric Access' });
    await expect(allow).toBeDisabled();
    await expect(page.getByText(/auto-sign/i)).toHaveCount(0);
    await page.getByTestId('biometric-duration-90d').check();
    await box.check();
    await allow.click();
    expect(await harnessCalls(page)).toEqual([{ name: 'allow', args: { durationMs: 7_776_000_000, presetId: '90d' } }]);
  });

  test('Deny never waits for the box', async ({ page }) => {
    await seedPermission(page);
    await page.goto('/__parity_harness/biometrics');
    const deny = page.getByRole('button', { name: 'Deny' });
    await expect(deny).toBeEnabled();
    await deny.click();
    expect(await harnessCalls(page)).toEqual([{ name: 'deny' }]);
  });

  for (const scenario of ['raw', 'mixed'] as const) {
    test(`a ${scenario === 'raw' ? 'raw-template' : 'bundled'} request has no Allow`, async ({ page }) => {
      await seedPermission(page, { scenario });
      await page.goto('/__parity_harness/biometrics');
      await expect(page.getByTestId('biometric-refusal')).toBeVisible();
      await expect(page.getByTestId('biometric-allow')).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Deny' })).toBeEnabled();
    });
  }

  test('390px: no horizontal overflow and no overlapping controls', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await seedPermission(page);
    await page.goto('/__parity_harness/biometrics');
    await expect(page.getByTestId('biometric-permission-view')).toBeVisible();
    await expectNoOverflowOrOverlap(page, [
      page.getByTestId('biometric-duration-24h').locator('xpath=..'),
      page.getByTestId('biometric-duration-90d').locator('xpath=..'),
      page.getByTestId('biometric-duration-1y').locator('xpath=..'),
      page.getByTestId('biometric-consent-checkbox').locator('xpath=..'),
      page.getByTestId('biometric-deny'),
      page.getByTestId('biometric-allow'),
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// TC-4607 audit regressions: sign-in returns to /biometrics/release, a validated way back from the release page,
// and a real /delegate biometric request whose approval is refused for a missing release (403
// `biometric_release_required`): the refusal is shown inline with a link to the release page, never the S26 screen.
// ---------------------------------------------------------------------------------------------------------------

test.describe('Sign-in returns to the release page (audit blocker 1)', () => {
  test('/auth/login?redirect=%2Fbiometrics%2Frelease lands back on /biometrics/release', async ({ page }) => {
    const state = { signedIn: false };
    await page.route('**/api/**', (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === '/api/auth/get-session') return json(route, state.signedIn ? SESSION : null);
      if (path === '/api/auth/providers') return json(route, { providers: [] });
      if (path === '/api/auth/email-otp/send-verification-otp') return json(route, { success: true });
      if (path === '/api/auth/sign-in/email-otp') {
        state.signedIn = true;
        return json(route, { token: 'tok', ...SESSION });
      }
      if (path.startsWith('/api/auth/passkey/list-user-passkeys')) return json(route, [{ id: 'pk_1', name: 'Laptop', createdAt: '2026-01-01T00:00:00.000Z' }]);
      if (path === '/api/keys') return json(route, { keys: [{ id: 'key_1', address: '0x1111111111111111111111111111111111111111', keyType: 'MANAGED' }] });
      if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
      if (path === '/api/biometrics/copy') return json(route, COPY);
      if (path === '/api/biometrics/status') {
        return state.signedIn
          ? json(route, { ...COPY, hasActiveRelease: false, activeReleaseAt: null, withdrawnAt: null, lastEventType: null })
          : json(route, { error: 'unauthorized' }, 401);
      }
      return json(route, { error: `unmocked ${path}` }, 404);
    });
    await page.goto('/biometrics/release');
    await expect(page.getByTestId('biometric-sign-in').getByRole('link', { name: 'Sign in' }))
      .toHaveAttribute('href', '/auth/login?redirect=%2Fbiometrics%2Frelease');
    await page.goto('/auth/login?redirect=%2Fbiometrics%2Frelease');
    // Wait for hydration: before it the form would submit natively.
    await page.waitForLoadState('networkidle');
    await page.getByLabel('Email address').fill('sam@example.test');
    await page.getByRole('button', { name: 'Continue with email' }).click();
    await page.getByLabel('Verification code').fill('123456');
    await page.getByRole('button', { name: 'Verify and continue' }).click();
    await expect(page).toHaveURL(/\/biometrics\/release$/);
    await expect(page.getByTestId('biometric-release-screen')).toBeVisible();
    await expect(page.getByTestId('biometric-sign-in')).toHaveCount(0);
  });
});

test.describe('Release page way back', () => {
  test('a validated returnTo is offered after skipping and kept through sign-in', async ({ page }) => {
    await mockApi(page, { signedIn: false });
    await page.goto(`/biometrics/release?returnTo=${encodeURIComponent('/delegate?x=1')}`);
    await expect(page.getByTestId('biometric-sign-in').getByRole('link', { name: 'Sign in' })).toHaveAttribute(
      'href',
      `/auth/login?redirect=${encodeURIComponent(`/biometrics/release?returnTo=${encodeURIComponent('/delegate?x=1')}`)}`,
    );
    await expect(page.getByTestId('biometric-copy-text')).toBeVisible();
    await page.getByTestId('biometric-release-skip').click();
    await expect(page.getByTestId('biometric-release-return')).toHaveAttribute('href', '/delegate?x=1');
  });

  test('a foreign returnTo is ignored', async ({ page }) => {
    await mockApi(page, { signedIn: true });
    await page.goto(`/biometrics/release?returnTo=${encodeURIComponent('https://evil.example/delegate')}`);
    await expect(page.getByTestId('biometric-copy-text')).toBeVisible();
    await page.getByTestId('biometric-release-skip').click();
    await expect(page.getByTestId('biometric-release-skipped')).toBeVisible();
    await expect(page.getByTestId('biometric-release-return')).toHaveCount(0);
  });
});

test.describe('/delegate biometric refusal (audit blockers 2 and 3)', () => {
  const address = '0x1111111111111111111111111111111111111111';
  const space = `tinycloud:pkh:eip155:1:${address}:biometrics`;
  const MATCH = 'biometrics.voiceprint/match';
  const siwe = [
    'cli.tinycloud.xyz wants you to sign in with your Ethereum account:',
    address,
    '',
    '',
    'URI: did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    'Version: 1',
    'Chain ID: 1',
    'Nonce: abcdef123456',
    'Issued At: 2026-10-03T00:00:00.000Z',
    'Expiration Time: 2026-10-03T01:00:00.000Z',
    'Resources:',
    `- ${makeRecapResource({ [`${space}/biometrics/voiceprint`]: { [MATCH]: [{}] } })}`,
  ].join('\n');
  const key = `tinycloud.biometrics\0${space}\0voiceprint`;
  const prepared = {
    prepared: { siwe, spaceId: space, jwk: {} },
    spaceId: space,
    ownerDid: `did:pkh:eip155:1:${address}`,
    address,
    chainId: 1,
    host: 'https://node.tinycloud.xyz',
    permissions: [{
      key, service: 'biometrics', path: 'voiceprint', label: 'biometrics', resourcePath: 'biometrics/voiceprint',
      actions: [{ key: `${key}\0${MATCH}`, action: 'match', ability: MATCH, required: true }],
    }],
    selectedActionKeys: [`${key}\0${MATCH}`],
    edited: false,
    authorizationContext: { token: 'context-token', expiresAt: Date.now() + 600_000, baselineAbilitiesDigest: 'digest' },
  };
  const RELEASE_REQUIRED = 'Biometric access needs an active biometric release on your account.';

  async function mockDelegate(page: Page) {
    const calls = { prepares: [] as unknown[], approvals: [] as unknown[] };
    await page.route('**/api/**', (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === '/api/auth/get-session') return json(route, SESSION);
      if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
      if (path === '/api/keys') {
        return json(route, { keys: [{ id: 'key_1', address, publicKey: '0x', keyIndex: 0, label: 'Main', keyType: 'MANAGED', createdAt: new Date().toISOString() }] });
      }
      if (path === '/api/delegate/prepare') {
        calls.prepares.push(route.request().postDataJSON());
        return json(route, prepared);
      }
      if (path === '/api/delegate') {
        calls.approvals.push(route.request().postDataJSON());
        return json(route, { error: RELEASE_REQUIRED, code: 'biometric_release_required' }, 403);
      }
      return json(route, { error: `unmocked ${path}` }, 404);
    });
    return calls;
  }

  test('a 403 biometric_release_required stays on the biometric screen with a link to the release page', async ({ page }) => {
    const pageErrors: Error[] = [];
    page.on('pageerror', (cause) => pageErrors.push(cause));
    const calls = await mockDelegate(page);
    const jwk = encodeBase64UrlJson({ kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' });
    const permissions = encodeBase64UrlJson({ permissions: [{ service: 'tinycloud.biometrics', space, path: 'voiceprint', actions: [MATCH] }] });
    await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}&permissions=${permissions}`);

    await expect(page.getByTestId('biometric-permission-view')).toBeVisible();
    // Blocker 2: a fixed plain link falls back to the 1 hour its prepared message carries, and offers no longer.
    const radios = page.locator('input[name="biometric-duration"]');
    await expect(radios).toHaveCount(1);
    await expect(page.getByTestId('biometric-duration-requested')).toBeChecked();
    await expect(page.getByTestId('biometric-permission-view')).toContainText('1 hour');

    await page.getByTestId('biometric-consent-checkbox').check();
    await page.getByTestId('biometric-allow').click();

    await expect(page.getByTestId('biometric-error')).toHaveText(RELEASE_REQUIRED);
    const link = page.getByTestId('biometric-release-link');
    await expect(link).toBeVisible();
    const href = await link.getAttribute('href');
    expect(href).toMatch(/^\/biometrics\/release\?returnTo=%2Fdelegate%3F/);
    await expect(page.getByTestId('biometric-permission-view')).toBeVisible();
    await expect(page.getByText("OpenKey doesn't have a better explanation yet")).toHaveCount(0);
    await expect(page.getByText('Error 403')).toHaveCount(0);
    // Picking the length the link already carries is not an owner pick: no re-prepare with expiryChosen.
    expect(calls.prepares).toHaveLength(1);
    expect(calls.approvals).toHaveLength(1);
    expect(pageErrors).toEqual([]);

    // The link opens the release page, which offers the way back to this request.
    await page.route('**/api/biometrics/**', (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === '/api/biometrics/copy') return json(route, COPY);
      return json(route, { ...COPY, hasActiveRelease: false, activeReleaseAt: null, withdrawnAt: null, lastEventType: null });
    });
    await link.click();
    await expect(page).toHaveURL(/\/biometrics\/release\?returnTo=/);
    await expect(page.getByTestId('biometric-copy-text')).toBeVisible();
    await page.getByTestId('biometric-release-skip').click();
    await expect(page.getByTestId('biometric-release-return')).toHaveAttribute('href', /^\/delegate\?/);
  });
});
