// The hosted biometric consent link, end to end in the browser with the OpenKey API mocked: a first-time guest
// (light sign-in, release, read-aloud sample from a fixture microphone, permission, callback), a returning guest
// who skips enrollment, a 390 px phone layout, and the non-blocking decline. Raw audio never reaches browser
// storage. Details: TC-4610
import { test, expect, type Page, type Route } from '@playwright/test';
import { TERMS_ACCEPTED } from './terms-fixtures';

test.use({ launchOptions: { args: ['--autoplay-policy=no-user-gesture-required'] } });

const LINK_ID = 'bcl_TestLink-0123456789';
const REQUESTER_RETURN = 'https://requester.example/consent/return';
const EMBEDDING_MARKER = 'embedding_fp32_b64';

type MockState = {
  signedIn: boolean;
  hasActiveRelease: boolean;
  hasEnrolledVoiceprint: boolean;
  status: 'pending' | 'approved' | 'declined';
  requests: Array<{ path: string; body: any }>;
  enrollAudioBytes: number;
};

const invite = (status: MockState['status']) => ({
  linkId: LINK_ID,
  requesterDid: 'did:key:z6MkRequesterExample',
  requesterName: 'Example Meetings',
  requesterLegalEntity: 'Example Meetings Ltd',
  purpose: 'voiceprint_peer_match',
  processingSurface: 'attested_tee',
  scopePreset: 'recurring_calls',
  durationSeconds: 7_776_000,
  meetingId: 'weekly-sync',
  groupName: null,
  hasCallback: true,
  capability: { space: 'biometrics', path: 'biometrics/voiceprint/v1', actions: ['tinycloud.biometrics.voiceprint/match'] },
  displayNameOnly: true,
  noAppInstall: true,
  biometricOnly: true,
  status,
  expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
});

const COPY = {
  enabled: true,
  policyVersion: '2026-12-v1',
  copySha256: 'a'.repeat(64),
  policyUrl: 'https://tinycloud.xyz/biometrics',
  text: 'Voice recognition consent and written release\n\nVoice recognition is optional and off until you turn it on.',
};

async function mockApi(page: Page, state: MockState) {
  await page.route(/^https:\/\/requester\.example\//, (route) => route.fulfill({
    contentType: 'text/html', body: '<!doctype html><title>Requester</title><p id="requester">Back at the requester</p>',
  }));
  await page.route('**/api/**', async (route: Route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const body = request.postData() ? JSON.parse(request.postData()!) : null;
    if (path.startsWith('/api/biometrics')) state.requests.push({ path, body });
    const user = { id: 'guest-1', email: 'guest@example.test', name: 'Guest', emailVerified: true };
    const session = { id: 'session-1', userId: 'guest-1', expiresAt: new Date(Date.now() + 3_600_000).toISOString() };

    if (path === '/api/auth/get-session') return route.fulfill({ json: state.signedIn ? { session, user } : null });
    if (path === '/api/account/terms') return route.fulfill({ json: TERMS_ACCEPTED });
    if (path === '/api/auth/email-otp/send-verification-otp') return route.fulfill({ json: { success: true } });
    if (path === '/api/auth/sign-in/email-otp') {
      state.signedIn = true;
      return route.fulfill({ json: { token: 'session-token', user } });
    }
    if (path === `/api/biometrics/consent-links/${LINK_ID}`) {
      return route.fulfill({
        headers: { 'cache-control': 'no-store' },
        json: state.signedIn
          ? { invite: invite(state.status), signedIn: true, hasActiveRelease: state.hasActiveRelease, hasEnrolledVoiceprint: state.hasEnrolledVoiceprint }
          : { invite: invite(state.status), signedIn: false },
      });
    }
    if (path === '/api/biometrics/copy') return route.fulfill({ json: COPY });
    if (path === '/api/biometrics/release') {
      state.hasActiveRelease = true;
      return route.fulfill({ status: 201, json: { record: { id: 'release-1' }, receipt: {} } });
    }
    if (path === `/api/biometrics/consent-links/${LINK_ID}/enroll`) {
      state.enrollAudioBytes = Buffer.from(body.clip.audio_b64, 'base64').length;
      state.hasEnrolledVoiceprint = true;
      return route.fulfill({ json: { enrolled: true, metadata: { modelId: 'ecapa-test', processingSurface: 'attested_tee', channelType: 'close_talk', enrolledSpeechSecs: 11, consentRecordId: 'release-1' } } });
    }
    if (path === `/api/biometrics/consent-links/${LINK_ID}/approve`) {
      state.status = 'approved';
      const callback = {
        delegationCid: 'bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy',
        delegation: 'eyJzaXdlIjoiLi4uIn0',
        ownerDid: 'did:pkh:eip155:1:0x0000000000000000000000000000000000000001',
        optionalDisplayName: body.optionalDisplayName ?? null,
        purpose: 'voiceprint_peer_match',
        expiresAt: new Date(Date.now() + body.expiresInSeconds * 1000).toISOString(),
        biometricOnly: true,
        linkId: LINK_ID,
      };
      const fragment = Buffer.from(JSON.stringify(callback)).toString('base64url');
      return route.fulfill({ json: { callback, redirectUrl: `${REQUESTER_RETURN}?state=s1&linkId=${LINK_ID}#biometric_consent=${fragment}` } });
    }
    if (path === `/api/biometrics/consent-links/${LINK_ID}/decline`) {
      state.status = 'declined';
      return route.fulfill({ json: { declined: true, redirectUrl: `${REQUESTER_RETURN}?error=access_denied&state=s1&linkId=${LINK_ID}` } });
    }
    return route.fulfill({ json: {} });
  });
}

/** A fixture microphone: getUserMedia answers with a 220 Hz tone from WebAudio, so no device is needed. */
async function fixtureMicrophone(page: Page) {
  await page.addInitScript(() => {
    const fake = async () => {
      const context = new AudioContext();
      const oscillator = context.createOscillator();
      const gain = context.createGain();
      gain.gain.value = 0.2;
      oscillator.frequency.value = 220;
      const destination = context.createMediaStreamDestination();
      oscillator.connect(gain).connect(destination);
      oscillator.start();
      return destination.stream;
    };
    Object.defineProperty(navigator, 'mediaDevices', { value: { getUserMedia: fake }, configurable: true });
  });
}

async function noBrowserStorage(page: Page) {
  const stored = await page.evaluate(async () => ({
    local: localStorage.length,
    session: sessionStorage.length,
    databases: (await indexedDB.databases()).map((db) => db.name ?? ''),
  }));
  expect(stored).toEqual({ local: 0, session: 0, databases: [] });
}

async function noSideways(page: Page) {
  const size = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, view: document.documentElement.clientWidth }));
  expect(size.scroll).toBeLessThanOrEqual(size.view);
}

const fresh = (): MockState => ({
  signedIn: false, hasActiveRelease: false, hasEnrolledVoiceprint: false, status: 'pending', requests: [], enrollAudioBytes: 0,
});

test('a first-time guest signs in, releases, records a sample and allows match-only access in under 45 s', async ({ page }) => {
  test.setTimeout(90_000);
  const state = fresh();
  await mockApi(page, state);
  await fixtureMicrophone(page);
  const started = Date.now();

  await page.goto(`/a/${LINK_ID}`);
  const requester = page.getByTestId('requester');
  await expect(requester).toContainText('Example Meetings');
  await expect(requester).toContainText('Example Meetings Ltd');

  // Step 1: light sign-in and a display name, nothing else.
  const signin = page.getByTestId('step-signin');
  await expect(signin.getByRole('button', { name: 'Decline' })).toBeVisible();
  await signin.getByLabel('Email').fill('guest@example.test');
  await signin.getByRole('button', { name: 'Email me a code' }).click();
  await signin.getByLabel(/Code sent to/).fill('123456');
  await signin.getByRole('button', { name: 'Verify code' }).click();
  await expect(page.getByTestId('signed-in')).toBeVisible();
  const inputs = await signin.locator('input:not([type="checkbox"])').count();
  expect(inputs).toBe(1); // the display name only
  await signin.getByLabel('Display name (shown in transcript labels)').fill('  Alex R.  ');
  await signin.getByRole('button', { name: 'Continue' }).click();

  // Step 2a: the release, unticked.
  const release = page.getByTestId('step-release');
  await expect(release).toContainText('Voice recognition consent and written release');
  await expect(release.getByRole('link', { name: 'https://tinycloud.xyz/biometrics' })).toBeVisible();
  await expect(page.getByTestId('release-checkbox')).not.toBeChecked();
  await expect(release.getByRole('button', { name: 'I Agree & Electronically Sign Release' })).toBeDisabled();
  await expect(release.getByRole('button', { name: 'Skip — Decline' })).toBeVisible();
  await page.getByTestId('release-checkbox').check();
  await release.getByRole('button', { name: 'I Agree & Electronically Sign Release' }).click();

  // Step 2b: read-aloud sample from the fixture microphone.
  const enroll = page.getByTestId('step-enroll');
  await expect(page.getByTestId('passphrase')).toBeVisible();
  await expect(page.getByTestId('passphrase')).toContainText('My voice is my own');
  await expect(enroll.getByTestId('enroll-upload')).toHaveCount(1);
  await expect(page.getByTestId('record-clock')).toHaveText('00:00 / 00:15');
  await enroll.getByRole('button', { name: 'Start Recording' }).click();
  await expect(page.getByTestId('record-clock')).toHaveText(/00:1[0-5] \/ 00:15/, { timeout: 20_000 });
  await noBrowserStorage(page);
  await enroll.getByRole('button', { name: 'Stop & Use Sample' }).click();

  // Step 3: the separate biometric permission, unticked.
  const permission = page.getByTestId('step-permission');
  await expect(permission).toBeVisible();
  await expect(permission).toContainText('Example Meetings · Example Meetings Ltd');
  await expect(page.getByTestId('surface-badge')).toHaveText('Processed in an attested secure enclave');
  const durations = await permission.getByLabel('For how long').locator('option').allTextContents();
  expect(durations).toEqual(['24 hours', '90 days']);
  await expect(page.getByTestId('permission-checkbox')).not.toBeChecked();
  const allow = permission.getByRole('button', { name: 'Allow Biometric Access' });
  const deny = permission.getByRole('button', { name: 'Deny' });
  await expect(allow).toBeDisabled();
  const [allowBox, denyBox] = [await allow.boundingBox(), await deny.boundingBox()];
  expect(Math.abs(allowBox!.width - denyBox!.width)).toBeLessThan(2);
  await permission.getByLabel('For how long').selectOption({ label: '24 hours' });
  await page.getByTestId('permission-checkbox').check();
  await allow.click();

  // Step 4: done, then back to the requester with the match-only delegation.
  await expect(page.getByTestId('step-done')).toContainText('Alex R.');
  await noBrowserStorage(page);
  await page.waitForURL(/^https:\/\/requester\.example\/consent\/return/);
  const elapsed = Date.now() - started;
  expect(elapsed).toBeLessThan(45_000);

  const url = new URL(page.url());
  expect(url.searchParams.get('state')).toBe('s1');
  const delivered = JSON.parse(Buffer.from(url.hash.replace('#biometric_consent=', ''), 'base64url').toString('utf8'));
  expect(Object.keys(delivered)).toEqual(['delegationCid', 'delegation', 'ownerDid', 'optionalDisplayName', 'purpose', 'expiresAt', 'biometricOnly', 'linkId']);
  expect(delivered).toMatchObject({ optionalDisplayName: 'Alex R.', biometricOnly: true, purpose: 'voiceprint_peer_match' });
  expect(JSON.stringify(delivered)).not.toMatch(/embedding|template|audio/);

  // What the page sent: one 16 kHz WAV of 10-15 s to /enroll, and an approval with only the allowed fields.
  expect(state.enrollAudioBytes).toBeGreaterThanOrEqual(44 + 16_000 * 2 * 10 - 16_000);
  expect(state.enrollAudioBytes).toBeLessThanOrEqual(44 + 16_000 * 2 * 16);
  const approval = state.requests.find((r) => r.path.endsWith('/approve'))!.body;
  expect(approval).toEqual({ consentConfirmed: true, ageAndExplicitConfirmed: true, expiresInSeconds: 86_400, optionalDisplayName: 'Alex R.' });
  for (const sent of state.requests) expect(JSON.stringify(sent.body ?? {})).not.toContain(EMBEDDING_MARKER);
  const releaseBody = state.requests.find((r) => r.path === '/api/biometrics/release')!.body;
  expect(releaseBody).toMatchObject({ ageVerified18Plus: true, signatureMethod: 'openkey_esign_checkbox', purpose: 'voiceprint_peer_match' });
});

test('a returning guest with a voiceprint in their TinyCloud skips enrollment straight to the permission', async ({ page }) => {
  const state: MockState = { ...fresh(), signedIn: true, hasActiveRelease: true, hasEnrolledVoiceprint: true };
  await mockApi(page, state);
  await page.goto(`/biometrics/consent-link/${LINK_ID}`);
  const signin = page.getByTestId('step-signin');
  await expect(page.getByTestId('signed-in')).toBeVisible();
  await signin.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText('Your voiceprint is already in your TinyCloud')).toBeVisible();
  await expect(page.getByTestId('step-permission')).toBeVisible();
  await expect(page.getByTestId('step-enroll')).toHaveCount(0);
  await expect(page.getByTestId('step-release')).toHaveCount(0);
  await page.getByTestId('permission-checkbox').check();
  await page.getByRole('button', { name: 'Allow Biometric Access' }).click();
  await expect(page.getByTestId('step-done')).toBeVisible();
  expect(state.requests.some((r) => r.path.endsWith('/enroll'))).toBe(false);
  expect(state.requests.some((r) => r.path === '/api/biometrics/release')).toBe(false);
  const approval = state.requests.find((r) => r.path.endsWith('/approve'))!.body;
  expect(approval.optionalDisplayName).toBeNull();
  expect(approval.expiresInSeconds).toBe(7_776_000);
});

test.describe('at 390 px', () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test('every step fits with no sideways scroll, and declining from the release is never blocked', async ({ page }) => {
    const state: MockState = { ...fresh(), signedIn: true };
    await mockApi(page, state);
    await page.goto(`/a/${LINK_ID}`);
    await expect(page.getByTestId('step-signin')).toBeVisible();
    await noSideways(page);
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByTestId('step-release')).toBeVisible();
    await noSideways(page);
    await page.getByRole('button', { name: 'Skip — Decline' }).click();
    await expect(page.getByTestId('declined')).toContainText('Nothing was shared');
    await noSideways(page);
    await expect(page.getByRole('link', { name: 'Return to Example Meetings' })).toHaveAttribute('href', /error=access_denied/);
    expect(state.requests.some((r) => r.path === '/api/biometrics/release')).toBe(false);
    expect(state.requests.some((r) => r.path.endsWith('/decline'))).toBe(true);
  });

  test('a signed-out guest can decline straight away', async ({ page }) => {
    const state = fresh();
    await mockApi(page, state);
    await page.goto(`/biometrics/consent-link/${LINK_ID}`);
    await expect(page.getByTestId('step-signin')).toBeVisible();
    await noSideways(page);
    await page.getByRole('button', { name: 'Decline' }).click();
    await expect(page.getByTestId('declined')).toBeVisible();
    expect(state.status).toBe('declined');
  });
});

test('with the feature off, the page says so cleanly', async ({ page }) => {
  await page.route('**/api/**', (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/get-session') return route.fulfill({ json: null });
    if (path.startsWith('/api/biometrics/consent-links/')) return route.fulfill({ status: 404, json: { error: 'biometrics_disabled' } });
    return route.fulfill({ json: {} });
  });
  await page.goto(`/a/${LINK_ID}`);
  await expect(page.getByRole('heading', { name: 'Voice recognition is not available' })).toBeVisible();
});

test('a regular approval ID without the biometric flow flag still opens the regular approval page', async ({ page }) => {
  let consentLinkCalls = 0;
  await page.route('**/api/**', (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.startsWith('/api/biometrics/consent-links/')) consentLinkCalls++;
    if (path === '/api/auth/get-session') return route.fulfill({ json: null });
    return route.fulfill({ status: 404, json: { error: 'not_found' } });
  });
  await page.goto('/a/a234567234567234567234567a');
  // The regular <Delegate /> approval page: with no fragment it stops on its own "missing last part" page.
  await expect(page.getByRole('heading', { name: 'This link is missing its last part' })).toBeVisible();
  await expect(page.getByTestId('biometric-consent-link')).toHaveCount(0);
  await page.waitForTimeout(500);
  expect(consentLinkCalls).toBe(0);
});

test('a non-bcl ID with ?flow=biometric still opens the biometric consent link flow', async ({ page }) => {
  const consentLinkPaths: string[] = [];
  await page.route('**/api/**', (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/get-session') return route.fulfill({ json: null });
    if (path.startsWith('/api/biometrics/consent-links/')) {
      consentLinkPaths.push(path);
      return route.fulfill({ status: 404, json: { error: 'biometrics_disabled' } });
    }
    return route.fulfill({ json: {} });
  });
  await page.goto('/a/custom_non_bcl_id?flow=biometric');
  await expect(page.getByRole('heading', { name: 'Voice recognition is not available' })).toBeVisible();
  expect(consentLinkPaths).toContain('/api/biometrics/consent-links/custom_non_bcl_id');
});
