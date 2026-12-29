// The hosted biometric consent link, end to end in the browser with the OpenKey API mocked: a first-time guest
// (light sign-in, release, the voiceprint made on the device by the app that opened the page, permission,
// callback), a returning guest who skips enrollment, a 390 px phone layout, and the non-blocking decline. OpenKey
// never records or sends audio. Details: TC-4610
import { test, expect, type BrowserContext, type Page, type Route } from '@playwright/test';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';
import type { BiometricFamily } from '../../src/lib/biometrics-consent-link';
import type { BiometricsOverview } from '../../src/lib/biometrics-settings';

// Only the local SvelteKit server may receive traffic. Individual tests fulfil API and simulated app routes.
test.beforeEach(async ({ context }) => {
  await context.route((url) => url.origin !== ORIGIN, (route) => route.abort());
});

const FAMILY: BiometricFamily = {
  scope: 'tinycloud-one/v1', name: 'TinyCloud One',
  surfaces: ['Web', 'macOS', 'iOS', 'Android'], digest: 'c'.repeat(64),
};
const ACCOUNT = `did:pkh:eip155:1:0x${'a'.repeat(40)}`;

const LINK_ID = 'bcl_TestLink-0123456789';
const REQUESTER_RETURN = 'https://requester.example/consent/return';
const EMBEDDING_MARKER = 'embedding_fp32_b64';
const APP_ORIGIN = 'https://notetaker.example';
const TEMPLATE = {
  schema: 'openkey.voiceprint.v1',
  embedding_fp32_b64: 'AAAAAAAAgD8AAABA',
  dim: 3,
  model_id: 'ecapa-test',
  model_version: '1',
  channel_type: 'close_talk',
  enrolled_speech_secs: 12,
  calibration_version: 'cal-1',
};

type MockState = {
  signedIn: boolean;
  hasActiveRelease: boolean;
  hasEnrolledVoiceprint: boolean;
  status: 'pending' | 'approved' | 'declined';
  requests: Array<{ path: string; body: any }>;
  enrollAudio: boolean;
  family?: BiometricFamily;
  appName?: string | null;
  appOrigins?: string[];
  callbackHost?: string | null;
  enrollTemplate?: any;
  storage?: { defaultHost: string; hosts: Array<{ host: string; hostname: string; tinycloud: boolean }>; choose: boolean; fixed: boolean };
};

const invite = (status: MockState['status'], state?: MockState) => ({
  linkId: LINK_ID,
  ...(state?.family ? { family: state.family, requesterDid: ACCOUNT } : { requesterDid: 'did:key:z6MkRequesterExample' }),
  requesterName: 'Example Meetings',
  requesterLegalEntity: 'Example Meetings Ltd',
  purpose: 'voiceprint_peer_match',
  processingSurface: 'attested_tee',
  scopePreset: 'recurring_calls',
  durationSeconds: 7_776_000,
  meetingId: 'weekly-sync',
  groupName: null,
  hasCallback: state?.callbackHost !== null,
  capability: { space: 'biometrics', path: 'biometrics/voiceprint/v1', actions: ['tinycloud.biometrics.voiceprint/match'] },
  displayNameOnly: true,
  noAppInstall: true,
  biometricOnly: true,
  status,
  expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
  requesterVerified: false,
  appName: state?.appName === undefined ? 'Example Notetaker' : state.appName,
  appOrigins: state?.appOrigins ?? [],
  callbackHost: state?.callbackHost === undefined ? 'requester.example' : state.callbackHost,
});

const COPY = {
  enabled: true,
  policyVersion: '2026-12-v1',
  copySha256: 'a'.repeat(64),
  policyUrl: 'https://tinycloud.xyz/biometrics',
  text: 'Voice recognition consent and written release\n\nVoice recognition is optional and off until you turn it on.',
};

async function mockApi(page: Page | BrowserContext, state: MockState) {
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
      const enrollment = { clientTemplate: true };
      return route.fulfill({
        headers: { 'cache-control': 'no-store' },
        json: state.signedIn
          ? { invite: invite(state.status, state), signedIn: true, hasActiveRelease: state.hasActiveRelease, hasEnrolledVoiceprint: state.hasEnrolledVoiceprint, enrollment }
          : { invite: invite(state.status, state), signedIn: false, enrollment },
      });
    }
    if (path === '/api/biometrics/copy') return route.fulfill({ json: COPY });
    if (path === '/api/biometrics/release') {
      state.hasActiveRelease = true;
      return route.fulfill({ status: 201, json: { record: { id: 'release-1' }, receipt: {} } });
    }
    if (path === `/api/biometrics/consent-links/${LINK_ID}/enroll`) {
      if (body.template) state.enrollTemplate = body.template;
      if (body.clip || JSON.stringify(body).includes('audio')) state.enrollAudio = true;
      state.hasEnrolledVoiceprint = true;
      return route.fulfill({ json: { enrolled: true, metadata: { modelId: 'ecapa-test', processingSurface: 'attested_tee', channelType: 'close_talk', enrolledSpeechSecs: 11, consentRecordId: 'release-1' } } });
    }
    if (path === `/api/biometrics/consent-links/${LINK_ID}/storage` && state.storage) return route.fulfill({ json: state.storage });
    if (path === `/api/biometrics/consent-links/${LINK_ID}/passkey`) return route.fulfill({ json: { required: false } });
    if (path === `/api/biometrics/consent-links/${LINK_ID}/approve`) {
      if (body.familyDigest !== state.family?.digest) {
        return route.fulfill({ status: 409, json: { error: 'family_scope_changed' } });
      }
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
      if (state.callbackHost === null) return route.fulfill({ json: { callback, redirectUrl: null } });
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

/** The requesting app: opens the link and, when OpenKey says ready, sends the voiceprint it made on the device. */
async function requestingApp(context: BrowserContext, page: Page): Promise<Page> {
  await context.route(`${APP_ORIGIN}/**`, (route) => route.fulfill({
    contentType: 'text/html',
    body: `<!doctype html><title>App</title><button id="open">Open</button><script>
      window.seen = [];
      window.addEventListener('message', (event) => {
        window.seen.push({ origin: event.origin, data: event.data });
        if (event.data && event.data.type === 'openkey:biometrics:ready') {
          // A message for another link and one with a non-object template are ignored by OpenKey.
          event.source.postMessage({ type: 'openkey:biometrics:template', linkId: 'bcl_other', template: ${JSON.stringify(TEMPLATE)} }, event.origin);
          event.source.postMessage({ type: 'openkey:biometrics:template', linkId: event.data.linkId, template: 'nope' }, event.origin);
          event.source.postMessage({ type: 'openkey:biometrics:template', linkId: event.data.linkId, template: Object.assign(${JSON.stringify(TEMPLATE)}, { audio_b64: 'UklGRg==' }) }, event.origin);
        }
      });
      document.getElementById('open').onclick = () => { window.open(${JSON.stringify(`${ORIGIN}/a/${LINK_ID}`)}); };
    </script>`,
  }));
  await page.goto(`${APP_ORIGIN}/meeting`);
  const [popup] = await Promise.all([page.waitForEvent('popup'), page.click('#open')]);
  return popup;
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
  signedIn: false, hasActiveRelease: false, hasEnrolledVoiceprint: false, status: 'pending', requests: [], enrollAudio: false,
});

test('a first-time guest signs in, releases, uses the voiceprint made on the device and allows match-only access in under 45 s', async ({ context, page: app }) => {
  test.setTimeout(90_000);
  const state: MockState = { ...fresh(), appOrigins: [APP_ORIGIN] };
  await mockApi(context, state);
  const started = Date.now();

  const page = await requestingApp(context, app);
  const requester = page.getByTestId('requester');
  await expect(requester).toContainText('Example Meetings');
  await expect(requester).toContainText('Example Meetings Ltd');
  // The requester's own words are never shown as verified; the app name comes from OpenKey's OAuth registry.
  await expect(page.getByTestId('requester-name')).toHaveText('Example Meetings (name given by the requester, not verified by OpenKey)');
  await expect(page.getByTestId('requester-legal-entity')).toHaveText('Example Meetings Ltd (legal entity given by the requester, not verified by OpenKey)');
  await expect(page.getByTestId('requester-app')).toHaveText('Requested through Example Notetaker');
  await expect(requester).not.toContainText('Verified');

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

  // Step 2b: the app made the voiceprint on this device; OpenKey offers no recording or upload.
  const enroll = page.getByTestId('step-enroll');
  await expect(page.getByTestId('passphrase')).toContainText('My voice is my own');
  await expect(enroll).toContainText('Example Notetaker makes your voiceprint on this device. TinyCloud receives only a voiceprint, never audio.');
  await expect(enroll.getByRole('button', { name: 'Start Recording' })).toHaveCount(0);
  await expect(enroll.getByTestId('enroll-upload')).toHaveCount(0);
  await expect(page.getByTestId('enroll-handoff')).toContainText('Use the voiceprint Example Notetaker made on this device');
  await noBrowserStorage(page);
  await enroll.getByRole('button', { name: 'Use this voiceprint' }).click();

  // Step 3: the separate biometric permission, unticked.
  const permission = page.getByTestId('step-permission');
  await expect(permission).toBeVisible();
  await expect(permission).toContainText('Example Meetings · Example Meetings Ltd');
  await expect(page.getByTestId('who-unverified')).toHaveText('(given by the requester, not verified by OpenKey)');
  await expect(page.getByTestId('callback-host')).toHaveText('When you answer, you will return to requester.example');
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

  // What the page sent: only the voiceprint to /enroll (no audio), and an approval with only the allowed fields.
  expect(state.enrollTemplate).toEqual(TEMPLATE);
  expect(state.enrollAudio).toBe(false);
  const approval = state.requests.find((r) => r.path.endsWith('/approve'))!.body;
  expect(approval).toEqual({ consentConfirmed: true, ageAndExplicitConfirmed: true, expiresInSeconds: 86_400, optionalDisplayName: 'Alex R.' });
  // The passkey check ran before the approval and said none was needed, so no assertion was sent.
  const paths = state.requests.map((r) => r.path);
  expect(paths.indexOf(`/api/biometrics/consent-links/${LINK_ID}/passkey`)).toBeGreaterThanOrEqual(0);
  expect(paths.indexOf(`/api/biometrics/consent-links/${LINK_ID}/passkey`)).toBeLessThan(paths.indexOf(`/api/biometrics/consent-links/${LINK_ID}/approve`));
  for (const sent of state.requests.filter((r) => !r.path.endsWith('/enroll'))) expect(JSON.stringify(sent.body ?? {})).not.toContain(EMBEDDING_MARKER);
  const releaseBody = state.requests.find((r) => r.path === '/api/biometrics/release')!.body;
  expect(releaseBody).toMatchObject({ ageVerified18Plus: true, signatureMethod: 'openkey_esign_checkbox', purpose: 'voiceprint_peer_match' });
});

test('a returning guest with a voiceprint in their TinyCloud skips enrollment straight to the permission', async ({ page }) => {
  const state: MockState = { ...fresh(), signedIn: true, hasActiveRelease: true, hasEnrolledVoiceprint: true, appName: FAMILY.name };
  await mockApi(page, state);
  await page.goto(`/biometrics/consent-link/${LINK_ID}`);
  const signin = page.getByTestId('step-signin');
  await expect(page.getByTestId('signed-in')).toBeVisible();
  await signin.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText('Your voiceprint is already in your TinyCloud')).toBeVisible();
  await expect(page.getByTestId('step-permission')).toBeVisible();
  await expect(page.getByTestId('family-scope')).toHaveCount(0);
  await expect(page.getByTestId('step-permission')).toContainText('Only this app registration');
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
  expect(approval).not.toHaveProperty('familyDigest');
});

const familyRequest = (): MockState => ({
  ...fresh(), signedIn: true, hasActiveRelease: true, hasEnrolledVoiceprint: true, family: FAMILY, callbackHost: null,
});

test('an enrolled owner explicitly approves the disclosed One apps without recording again', async ({ page }) => {
  const state = familyRequest();
  await page.setViewportSize({ width: 390, height: 844 });
  await mockApi(page, state);
  await page.goto(`/a/${LINK_ID}`);
  await expect(page.getByTestId('requester')).toContainText('Verified by OpenKey: TinyCloud One');
  await expect(page.getByTestId('requester')).toContainText('Declining leaves existing permissions unchanged');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByTestId('enrolled-badge')).toBeVisible();
  const permission = page.getByTestId('step-permission');
  const scope = permission.getByTestId('family-scope');
  await expect(scope).toContainText('TinyCloud One · Verified by OpenKey');
  await expect(scope).toContainText('Web · macOS · iOS · Android');
  await expect(scope).toContainText(ACCOUNT);
  await expect(permission).toContainText('Example Meetings · Example Meetings Ltd');
  await expect(permission.getByTestId('who-unverified')).toContainText('not verified by OpenKey');
  await expect(permission).toContainText('match only');
  await expect(permission).toContainText('never gives them your voiceprint');
  await expect(permission).toContainText('replaces any previous all-device approval');
  await expect(permission).toContainText('Separate single-app permissions keep their original expiry');
  await expect(permission).toContainText('Revoke in OpenKey Settings → Biometrics');
  await expect(permission).toContainText('also ends this account’s separate voice matching permissions');
  const allow = permission.getByRole('button', { name: 'Allow Biometric Access' });
  const consent = permission.getByRole('checkbox', { name: /all four TinyCloud One apps/ });
  await expect(consent).not.toBeChecked();
  await expect(allow).toBeDisabled();
  await consent.check();
  await permission.getByLabel('For how long').selectOption({ label: '24 hours' });
  await expect(permission).toContainText('Expires 24 hours after approval');
  await expect(consent).not.toBeChecked();
  await expect(allow).toBeDisabled();
  await noSideways(page);
  await page.screenshot({ fullPage: true, path: test.info().outputPath('family-approval.png') });
  await consent.check();
  await allow.click();
  const done = page.getByTestId('step-done');
  await expect(done).toContainText('TinyCloud One (Web, macOS, iOS, Android) until');
  await expect(done.getByRole('link')).toHaveAttribute('href', '/dashboard/settings/biometrics');
  expect(state.requests.some(({ path }) => /\/(enroll|release)$/.test(path))).toBe(false);
  expect(state.requests.filter(({ path }) => path.endsWith('/approve')).map(({ body }) => body)).toEqual([{
    consentConfirmed: true, ageAndExplicitConfirmed: true, expiresInSeconds: 86_400, optionalDisplayName: null,
    familyDigest: FAMILY.digest,
  }]);
  await noBrowserStorage(page);
});

test('a changed family cannot reuse the previous disclosure or checkbox', async ({ page }) => {
  const state = familyRequest();
  await mockApi(page, state);
  await page.goto(`/a/${LINK_ID}`);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByTestId('permission-checkbox').check();
  state.family = { ...FAMILY, digest: 'd'.repeat(64) };
  await page.getByRole('button', { name: 'Allow Biometric Access' }).click();
  await expect(page.getByText(/apps covered by this request have changed/)).toBeVisible();
  await expect(page.getByTestId('step-permission')).toHaveCount(0);
  expect(state.status).toBe('pending');
  await page.reload();
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByTestId('permission-checkbox')).not.toBeChecked();
  await page.getByRole('button', { name: 'Deny' }).click();
  await expect(page.getByTestId('declined')).toContainText('Existing permissions are unchanged');
  expect(state.status).toBe('declined');
  expect(state.requests.filter(({ path }) => path.endsWith('/approve'))).toHaveLength(1);
  expect(state.requests.some(({ path }) => path.endsWith('/revoke'))).toBe(false);
});

test('an invite cannot lose its family disclosure on the signed-in refresh', async ({ page }) => {
  const state = familyRequest();
  await mockApi(page, state);
  await page.goto(`/a/${LINK_ID}`);
  await expect(page.getByTestId('requester')).toContainText('TinyCloud One');
  delete state.family;
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText(/apps covered by this request have changed/)).toBeVisible();
  await expect(page.getByTestId('step-permission')).toHaveCount(0);
  expect(state.requests.some(({ path }) => path.endsWith('/approve'))).toBe(false);
});

for (const target of ['family', 'individual'] as const) {
  test(`owner settings: revoke ${target} access in a mixed account`, async ({ page }) => {
    await mockApi(page, familyRequest());
    const grant = {
      requesterDid: ACCOUNT, requesterName: 'Example Meetings', requesterLegalEntity: 'Example Meetings Ltd',
      purpose: 'voiceprint_peer_match', processingSurface: 'attested_tee', webhookRegistered: false,
      grantedAt: '2026-12-01T10:00:00Z', expiresAt: '2027-03-01T10:00:00Z',
    };
    const overview: BiometricsOverview = {
      enabled: false, hasHistory: true,
      status: {
        voiceprint: 'active', hasActiveRelease: true, activeReleaseAt: grant.grantedAt, withdrawnAt: null, purgedAt: null,
        templateStored: true, lastEventType: 'delegation_granted', activeDelegationCount: 2,
      },
      voiceprintMetadata: {
        releaseId: 'release', biometricType: 'voiceprint', modelId: 'titanet-test', processingSurface: grant.processingSurface,
        purpose: grant.purpose, createdAt: grant.grantedAt, expiresAt: null, lastUsedAt: null, channelType: 'close_talk',
      },
      delegations: [
        { ...grant, family: FAMILY, delegationCid: 'family', recordId: 'one' },
        { ...grant, delegationCid: 'individual', recordId: 'prior' },
      ],
      activityLog: [{
        ...grant, family: FAMILY, id: 'one', eventType: 'delegation_granted', modelId: null, delegationCid: 'family',
        signatureMethod: 'openkey_esign_checkbox', policyVersion: 'test', createdAt: grant.grantedAt,
      }],
      receipts: [],
    };
    const revoked: string[] = [];
    await page.route('**/api/biometrics/manage/**', (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      if (path.endsWith('/overview')) return route.fulfill({ json: overview });
      const revoke = path.match(/\/delegations\/([^/]+)\/revoke$/);
      if (!revoke || request.method() !== 'POST') return route.fulfill({ status: 404 });
      revoked.push(revoke[1]!);
      if (revoked.length === 1) return route.fulfill({ status: 503, json: { error: 'node_revocation_failed' } });
      overview.delegations = overview.delegations.filter(({ family }) => revoke[1] === 'individual' && family);
      overview.status.activeDelegationCount = overview.delegations.length;
      return route.fulfill({ json: { overview, webhooks: [] } });
    });
    await page.goto('/dashboard/settings/biometrics');
    const acrossDevices = page.getByRole('button', { name: 'Revoke on all devices: TinyCloud One for Example Meetings' });
    const individual = page.getByRole('button', { name: 'Revoke voiceprint access for Example Meetings' });
    await expect(acrossDevices).toBeVisible();
    await expect(individual).toBeVisible();
    await expect(page.getByText(/Removing a local contact/)).toBeVisible();
    await expect(page.getByText('Web · macOS · iOS · Android')).toBeVisible();
    await expect(page.getByText(ACCOUNT)).toBeVisible();
    await expect(page.getByText(/name and legal entity not verified by OpenKey/)).toBeVisible();
    await expect(page.getByText(/Individual permission · Not shared across apps/)).toBeVisible();
    await expect(acrossDevices).toHaveAccessibleDescription(/also ends this account’s separate voice matching permissions/);
    await expect(page.getByText(/TinyCloud One \(Web, macOS, iOS, Android\)/)).toBeVisible();
    if (target === 'family') await page.screenshot({ fullPage: true, path: test.info().outputPath('family-settings.png') });
    const button = target === 'family' ? acrossDevices : individual;
    await button.click();
    await expect(page.getByRole('alert')).toContainText('Could not revoke access');
    await expect(acrossDevices).toBeVisible();
    await expect(individual).toBeVisible();
    await button.click();
    await expect(individual).toHaveCount(0);
    expect(revoked).toEqual([target, target]);
    if (target === 'family') {
      await expect(acrossDevices).toHaveCount(0);
      await expect(page.getByText(/across all approved TinyCloud One apps, including separate permissions/)).toBeVisible();
    } else {
      await expect(acrossDevices).toBeVisible();
      await expect(page.getByText(/Other permissions are unchanged/)).toBeVisible();
    }
  });
}

test.describe('owner settings: voiceprint states and deletion', () => {
  const AT = '2026-12-01T10:00:00Z';
  const METADATA = {
    releaseId: 'release-1',
    biometricType: 'voiceprint',
    modelId: 'titanet-test',
    processingSurface: 'on_device',
    purpose: 'voiceprint_self',
    createdAt: AT,
    expiresAt: null,
    lastUsedAt: null,
    channelType: 'close_talk',
  };

  function makeOverview(
    overrides: Partial<Omit<BiometricsOverview, 'status'>> & {
      status?: Partial<BiometricsOverview['status']>;
    } = {},
  ): BiometricsOverview {
    const { status, ...rest } = overrides;
    return {
      enabled: true,
      hasHistory: true,
      voiceprintMetadata: null,
      delegations: [],
      activityLog: [],
      receipts: [],
      ...rest,
      status: {
        voiceprint: 'none',
        hasActiveRelease: false,
        activeReleaseAt: null,
        withdrawnAt: null,
        purgedAt: null,
        templateStored: false,
        lastEventType: null,
        activeDelegationCount: 0,
        ...status,
      },
    };
  }

  for (const layout of [
    { name: 'desktop', viewport: { width: 1280, height: 800 } },
    { name: '390 px', viewport: { width: 390, height: 844 } },
  ] as const) {
    test.describe(`at ${layout.name}`, () => {
      test.use({ viewport: layout.viewport });

      test('old API (recordAgain omitted): active, withdrawn, expired with metadata, and empty', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        let current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'active',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: METADATA,
        });
        await page.route('**/api/biometrics/manage/overview', (route) => route.fulfill({ json: current }));

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(page.getByText('titanet-test')).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'withdrawn',
            hasActiveRelease: false,
            withdrawnAt: AT,
            templateStored: true,
            lastEventType: 'consent_withdrawn',
          },
          voiceprintMetadata: METADATA,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(page.getByText('titanet-test')).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'expired',
            hasActiveRelease: false,
            templateStored: true,
            lastEventType: 'release_granted',
          },
          voiceprintMetadata: METADATA,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent expired');
        await expect(page.getByText('titanet-test')).toBeVisible();
        await noSideways(page);

        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'deleted',
            hasActiveRelease: false,
            purgedAt: AT,
            templateStored: false,
            lastEventType: 'template_purged',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        await noSideways(page);
      });

      test('dark API (enabled: false, recordAgain: true): hides re-record link and metadata, allows deletion', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        let current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: true,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: null,
        });
        let deleteCalls = 0;
        await page.route('**/api/biometrics/manage/**', (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path.endsWith('/overview')) return route.fulfill({ json: current });
          if (path.endsWith('/delete-voiceprint') && request.method() === 'POST') {
            deleteCalls++;
            current = makeOverview({
              enabled: false,
              status: {
                voiceprint: 'deleted',
                hasActiveRelease: false,
                purgedAt: AT,
                templateStored: false,
                recordAgain: false,
                lastEventType: 'template_purged',
              },
              voiceprintMetadata: null,
            });
            return route.fulfill({ json: { purged: true, overview: current, webhooks: [] } });
          }
          return route.fulfill({ status: 404 });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');
        await expect(
          page.getByText(
            'An earlier or unfinished voiceprint may still be stored for this account, and is not in use. You can delete it below.',
          ),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByText(/record your voice/i)).toHaveCount(0);
        await expect(
          page.getByText(
            'Revokes every access listed above, withdraws your consent and starts deleting any stored voiceprint. Your consent records stay so you can keep a copy.',
          ),
        ).toBeVisible();
        await noSideways(page);

        const deleteBtn = page.getByRole('button', { name: 'Delete my voiceprint' });
        await expect(deleteBtn).toBeVisible();
        await deleteBtn.click();
        const dialog = page.getByRole('dialog');
        await expect(dialog).toBeVisible();
        await expect(dialog).toContainText(
          'This revokes every app and person with access, withdraws your consent, and starts deleting any stored voiceprint. If deletion does not finish right away, you can try again here.',
        );
        await expect(dialog).not.toContainText('is erased');
        await expect(dialog).not.toContainText('enrol from scratch');
        await expect(dialog).not.toContainText('To use voice matching again');
        await noSideways(page);
        await dialog.getByRole('button', { name: 'Delete my voiceprint' }).click();

        await expect.poll(() => deleteCalls).toBe(1);
        await expect(page.getByText('Your voiceprint was deleted and all access to it was revoked.')).toBeVisible();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        await noSideways(page);
      });

      test('enabled API (enabled: true): recordAgain links to voiceprints.tinycloud.xyz without retry caveat; active own-key shows metadata', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        let current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: true,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: METADATA,
        });
        await page.route('**/api/biometrics/manage/overview', (route) => route.fulfill({ json: current }));

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');
        await expect(
          page.getByText(
            'An earlier or unfinished voiceprint may still be stored for this account, and is not in use. You can delete it below. To use voice matching again, record your voice at voiceprints.tinycloud.xyz.',
          ),
        ).toBeVisible();
        const link = page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' });
        await expect(link).toHaveAttribute('href', 'https://voiceprints.tinycloud.xyz');
        await expect(link).toHaveAttribute('target', '_blank');
        await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
        await expect(page.getByText(/If that doesn't work/)).toHaveCount(0);
        await expect(page.getByText('titanet-test')).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        const enabledDialog = page.getByRole('dialog');
        await expect(enabledDialog).toBeVisible();
        await expect(enabledDialog).toContainText(
          'This revokes every app and person with access, withdraws your consent, and starts deleting any stored voiceprint. If deletion does not finish right away, you can try again here. To use voice matching again you would enrol from scratch.',
        );
        await expect(enabledDialog).not.toContainText('is erased');
        await enabledDialog.getByRole('button', { name: 'Cancel' }).click();
        await expect(enabledDialog).toHaveCount(0);
        await noSideways(page);

        // Post-503 withdrawn earlier voiceprint while enabled: Consent withdrawn badge + enabled earlier-voiceprint copy
        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'withdrawn',
            hasActiveRelease: false,
            withdrawnAt: AT,
            templateStored: true,
            recordAgain: true,
            lastEventType: 'consent_withdrawn',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText(
            'An earlier or unfinished voiceprint may still be stored for this account, and is not in use. You can delete it below. To use voice matching again, record your voice at voiceprints.tinycloud.xyz.',
          ),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toBeVisible();
        await noSideways(page);

        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'active',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: METADATA,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(page.getByText('titanet-test')).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);
      });

      test('consent-only, failed-write, retained without metadata, and empty/deleted states', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: false });
        // Consent-only ledger on new API: templateStored is true, recordAgain is false, lastEventType is release_granted
        let current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'release_granted',
          },
          voiceprintMetadata: null,
        });
        await page.route('**/api/biometrics/manage/overview', (route) => route.fulfill({ json: current }));

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('No voiceprint');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByText(/A voiceprint is stored/)).toHaveCount(0);
        await noSideways(page);

        // Failed-write ledger on new API: templateStored is true, recordAgain is false, lastEventType is template_store_failed
        current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'template_store_failed',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('No voiceprint');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByText(/A voiceprint is stored/)).toHaveCount(0);
        await noSideways(page);

        // Active without metadata on new API (recordAgain: false, templateStored: true, canDelete: true)
        current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'active',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.', {
            exact: true,
          }),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // Withdrawn without metadata on new API (recordAgain: false, templateStored: true, canDelete: true):
        // shows unavailable-details-with-delete copy on load/reload, never "No voiceprint is stored" or false pending deletion
        current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'withdrawn',
            hasActiveRelease: false,
            withdrawnAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'consent_withdrawn',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.', {
            exact: true,
          }),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByText(/A voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // Expired without metadata on new API (recordAgain: false, templateStored: true, canDelete: true):
        // shows unavailable-details-with-delete copy, never "No voiceprint is stored" or false pending deletion
        current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'expired',
            hasActiveRelease: false,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'release_granted',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent expired');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.', {
            exact: true,
          }),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByText(/A voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // First write_started reservation (< 5m) on new API (recordAgain: false, templateStored: true, voiceprint: 'none', lastEventType: template_stored): does not contradict 'No voiceprint' badge
        current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('No voiceprint');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByText(/A voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await noSideways(page);

        // Legacy API retained without metadata (recordAgain omitted, templateStored true, voiceprintMetadata null)
        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'active',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.', {
            exact: true,
          }),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/may still be stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // Legacy API withdrawn without metadata (recordAgain omitted, templateStored true, voiceprintMetadata null)
        current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'withdrawn',
            hasActiveRelease: false,
            withdrawnAt: AT,
            templateStored: true,
            lastEventType: 'consent_withdrawn',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.', {
            exact: true,
          }),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/may still be stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // Legacy API expired without metadata (recordAgain omitted, templateStored true, voiceprintMetadata null)
        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'expired',
            hasActiveRelease: false,
            templateStored: true,
            lastEventType: 'release_granted',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent expired');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.', {
            exact: true,
          }),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/may still be stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // Legacy API contradiction guard: recordAgain omitted, templateStored true, voiceprintMetadata null, voiceprint 'none'
        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            lastEventType: 'release_granted',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('No voiceprint');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByText(/may still be stored/)).toHaveCount(0);
        await noSideways(page);

        // Legacy API contradiction guard: recordAgain omitted, templateStored true, voiceprintMetadata null, voiceprint 'deleted'
        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'deleted',
            hasActiveRelease: false,
            purgedAt: AT,
            templateStored: true,
            lastEventType: 'template_purged',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByText(/may still be stored/)).toHaveCount(0);
        await noSideways(page);

        // Empty (voiceprint: 'none', templateStored: false)
        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'none',
            hasActiveRelease: false,
            templateStored: false,
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('No voiceprint');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        await noSideways(page);

        // Deleted (voiceprint: 'deleted', templateStored: false)
        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'deleted',
            hasActiveRelease: false,
            purgedAt: AT,
            templateStored: false,
            lastEventType: 'template_purged',
          },
          voiceprintMetadata: null,
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        await noSideways(page);
      });

      test('no-metadata active, withdrawn, and expired when canDelete is false omit Delete direction and button', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: false });
        let current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'active',
            hasActiveRelease: false,
            templateStored: false,
            recordAgain: false,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: null,
          delegations: [],
        });
        await page.route('**/api/biometrics/manage/overview', (route) => route.fulfill({ json: current }));

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account.', { exact: true }),
        ).toBeVisible();
        await expect(page.getByText(/You can use Delete my voiceprint below/)).toHaveCount(0);
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        await noSideways(page);

        current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'withdrawn',
            hasActiveRelease: false,
            withdrawnAt: AT,
            templateStored: false,
            recordAgain: false,
            lastEventType: 'consent_withdrawn',
          },
          voiceprintMetadata: null,
          delegations: [],
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account.', { exact: true }),
        ).toBeVisible();
        await expect(page.getByText(/You can use Delete my voiceprint below/)).toHaveCount(0);
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        await noSideways(page);

        current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'expired',
            hasActiveRelease: false,
            templateStored: false,
            lastEventType: 'release_granted',
          },
          voiceprintMetadata: null,
          delegations: [],
        });
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent expired');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account.', { exact: true }),
        ).toBeVisible();
        await expect(page.getByText(/You can use Delete my voiceprint below/)).toHaveCount(0);
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        await noSideways(page);
      });

      test('delete voiceprint handles error/retry, pending purge (purged: false), and completed purge (purged: true)', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        let current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: true,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: null,
        });
        let attempt = 0;
        await page.route('**/api/biometrics/manage/**', (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path.endsWith('/overview')) return route.fulfill({ json: current });
          if (path.endsWith('/delete-voiceprint') && request.method() === 'POST') {
            attempt++;
            if (attempt === 1) {
              return route.fulfill({ status: 503, json: { error: 'node_revocation_failed' } });
            }
            if (attempt === 2) {
              current = makeOverview({
                enabled: false,
                status: {
                  voiceprint: 'withdrawn',
                  hasActiveRelease: false,
                  withdrawnAt: AT,
                  templateStored: true,
                  recordAgain: true,
                  lastEventType: 'consent_withdrawn',
                },
                voiceprintMetadata: null,
              });
              return route.fulfill({
                status: 503,
                json: { error: 'template_purge_failed', overview: current, webhooks: [] },
              });
            }
            current = makeOverview({
              enabled: false,
              status: {
                voiceprint: 'deleted',
                hasActiveRelease: false,
                withdrawnAt: AT,
                purgedAt: AT,
                templateStored: false,
                recordAgain: false,
                lastEventType: 'template_purged',
              },
              voiceprintMetadata: null,
            });
            return route.fulfill({ json: { purged: true, overview: current, webhooks: [] } });
          }
          return route.fulfill({ status: 404 });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');

        // 1) Error keeps state intact and allows retry
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByRole('alert')).toContainText('Could not revoke access on your TinyCloud node. Try again.');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // 2) Pending purge (503 template_purge_failed -> purged: false, real 96575961 post-503 shape: voiceprint 'withdrawn')
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByText(/An earlier or unfinished voiceprint/)).toHaveCount(0);
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);

        // 3) Completed purge (200 -> purged: true)
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByText('Your voiceprint was deleted and all access to it was revoked.')).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(0);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        expect(attempt).toBe(3);
        await noSideways(page);
      });

      test('delete during in-flight write returning pending shows neutral pending copy and retries cleanly to deleted', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        let current = makeOverview({
          enabled: false,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: null,
        });
        let attempt = 0;
        await page.route('**/api/biometrics/manage/**', (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path.endsWith('/overview')) return route.fulfill({ json: current });
          if (path.endsWith('/delete-voiceprint') && request.method() === 'POST') {
            attempt++;
            if (attempt === 1) {
              current = makeOverview({
                enabled: false,
                status: {
                  voiceprint: 'withdrawn',
                  hasActiveRelease: false,
                  withdrawnAt: AT,
                  templateStored: true,
                  recordAgain: false,
                  lastEventType: 'consent_withdrawn',
                },
                voiceprintMetadata: null,
              });
              return route.fulfill({
                status: 503,
                json: { error: 'template_purge_failed', overview: current, webhooks: [] },
              });
            }
            current = makeOverview({
              enabled: false,
              status: {
                voiceprint: 'deleted',
                hasActiveRelease: false,
                withdrawnAt: AT,
                purgedAt: AT,
                templateStored: false,
                recordAgain: false,
                lastEventType: 'template_purged',
              },
              voiceprintMetadata: null,
            });
            return route.fulfill({ json: { purged: true, overview: current, webhooks: [] } });
          }
          return route.fulfill({ status: 404 });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('No voiceprint');
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();

        // 1) First delete returns pending (purged: false, recordAgain: false, voiceprintMetadata: null)
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 2) Opening Delete and canceling keeps both the pending alert and pending card copy
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        const cancelDialog = page.getByRole('dialog');
        await expect(cancelDialog).toBeVisible();
        await cancelDialog.getByRole('button', { name: 'Cancel' }).click();
        await expect(cancelDialog).toHaveCount(0);
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await noSideways(page);

        // 3) Reloading while still unpurged shows unavailable-details-with-delete copy (never false pending or "No voiceprint is stored") and keeps Delete usable
        await page.reload();
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.', {
            exact: true,
          }),
        ).toBeVisible();
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 4) Retry returns completed purge (purged: true)
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByText('Your voiceprint was deleted and all access to it was revoked.')).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(0);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByText(/Voiceprint details aren’t available/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        expect(attempt).toBe(2);
        await noSideways(page);
      });

      test('pending purge with present metadata keeps metadata unchanged', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        let current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'active',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: METADATA,
        });
        await page.route('**/api/biometrics/manage/**', (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path.endsWith('/overview')) return route.fulfill({ json: current });
          if (path.endsWith('/delete-voiceprint') && request.method() === 'POST') {
            current = makeOverview({
              enabled: true,
              status: {
                voiceprint: 'withdrawn',
                hasActiveRelease: false,
                withdrawnAt: AT,
                templateStored: true,
                recordAgain: false,
                lastEventType: 'consent_withdrawn',
              },
              voiceprintMetadata: METADATA,
            });
            return route.fulfill({
              status: 503,
              json: { error: 'template_purge_failed', overview: current, webhooks: [] },
            });
          }
          return route.fulfill({ status: 404 });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(page.getByText('titanet-test')).toBeVisible();

        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(page.getByText('titanet-test')).toBeVisible();
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByText(/No voiceprint is stored/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await noSideways(page);
      });

      test('enabled recordAgain pending delete (503) hides re-record link across Cancel, receipt download, and in-flight retry until purged', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        const activityEntry = {
          id: 'rec-1',
          eventType: 'consent_withdrawn',
          purpose: 'voiceprint_self',
          processingSurface: 'on_device',
          modelId: 'titanet-test',
          requesterDid: null,
          requesterName: null,
          requesterLegalEntity: null,
          delegationCid: null,
          signatureMethod: 'openkey_esign_checkbox',
          policyVersion: '2026-12-v1',
          expiresAt: null,
          createdAt: AT,
        };
        let current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: true,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: METADATA,
          activityLog: [activityEntry],
        });
        let deleteAttempt = 0;
        let receiptCalls = 0;
        let releaseRetry: (() => void) | null = null;
        let retryStarted: (() => void) | null = null;
        const retryInFlight = new Promise<void>((resolve) => {
          retryStarted = resolve;
        });

        await page.route('**/api/biometrics/receipt/**', (route) => {
          receiptCalls++;
          return route.fulfill({ json: { id: 'rec-1', eventType: 'consent_withdrawn' } });
        });
        await page.route('**/api/biometrics/manage/**', async (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path.endsWith('/overview')) return route.fulfill({ json: current });
          if (path.endsWith('/delete-voiceprint') && request.method() === 'POST') {
            deleteAttempt++;
            if (deleteAttempt <= 2) {
              current = makeOverview({
                enabled: true,
                status: {
                  voiceprint: 'withdrawn',
                  hasActiveRelease: false,
                  withdrawnAt: AT,
                  templateStored: true,
                  recordAgain: true,
                  lastEventType: 'consent_withdrawn',
                },
                voiceprintMetadata: METADATA,
                activityLog: [activityEntry],
              });
              return route.fulfill({
                status: 503,
                json: { error: 'template_purge_failed', overview: current, webhooks: [] },
              });
            }
            // Hold the 3rd attempt (retry while pending) open so we can assert in-flight UI
            retryStarted?.();
            await new Promise<void>((resolve) => {
              releaseRetry = resolve;
            });
            current = makeOverview({
              enabled: true,
              status: {
                voiceprint: 'deleted',
                hasActiveRelease: false,
                withdrawnAt: AT,
                purgedAt: AT,
                templateStored: false,
                recordAgain: false,
                lastEventType: 'template_purged',
              },
              voiceprintMetadata: null,
              activityLog: [activityEntry],
            });
            return route.fulfill({ json: { purged: true, overview: current, webhooks: [] } });
          }
          return route.fulfill({ status: 404 });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toBeVisible();

        // 1) Immediately after 503: pending alert + pending card copy, no re-record link, Delete usable
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByText('titanet-test')).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 2) Opening Delete and clicking Cancel keeps pending alert + pending card copy and hides re-record link
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        const dialog = page.getByRole('dialog');
        await expect(dialog).toBeVisible();
        await dialog.getByRole('button', { name: 'Cancel' }).click();
        await expect(dialog).toHaveCount(0);
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 3) Downloading a consent receipt while pending keeps pending alert + pending card copy and hides re-record link
        const [download] = await Promise.all([
          page.waitForEvent('download'),
          page.getByRole('button', { name: /Download receipt:/ }).click(),
        ]);
        expect(download.suggestedFilename()).toBe('openkey-biometric-consent-rec-1.json');
        expect(receiptCalls).toBe(1);
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 4) Reloading returns to cautious recordAgain copy with re-record link and keeps Delete usable
        await page.reload();
        await expect(page.getByRole('alert')).toHaveCount(0);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText(
            'An earlier or unfinished voiceprint may still be stored for this account, and is not in use. You can delete it below. To use voice matching again, record your voice at voiceprints.tinycloud.xyz.',
          ),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toBeVisible();
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 5) Re-enter pending via 503, then confirm retry while holding POST in-flight: pending copy stays, no re-record link flash
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);

        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await retryInFlight;
        await expect(page.getByRole('button', { name: 'Deleting…' })).toBeDisabled();
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await noSideways(page);

        // 6) Resolving retry with purged: true transitions cleanly to Deleted + notice, clearing alert
        releaseRetry!();
        await expect(page.getByText('Your voiceprint was deleted and all access to it was revoked.')).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(0);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        expect(deleteAttempt).toBe(3);
        await noSideways(page);
      });

      test('pending delete survives receipt 404 and retry 502 while unpurged, then clears on authoritative deleted overview', async ({ page }) => {
        await mockApi(page, { ...fresh(), signedIn: true, hasActiveRelease: true });
        const activityEntry = {
          id: 'rec-404',
          eventType: 'consent_withdrawn',
          purpose: 'voiceprint_self',
          processingSurface: 'on_device',
          modelId: 'titanet-test',
          requesterDid: null,
          requesterName: null,
          requesterLegalEntity: null,
          delegationCid: null,
          signatureMethod: 'openkey_esign_checkbox',
          policyVersion: '2026-12-v1',
          expiresAt: null,
          createdAt: AT,
        };
        let current = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'none',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: true,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: METADATA,
          activityLog: [activityEntry],
        });
        let deleteAttempt = 0;
        let receiptCalls = 0;

        await page.route('**/api/biometrics/receipt/**', (route) => {
          receiptCalls++;
          return route.fulfill({ status: 404, json: { error: 'not_found' } });
        });
        await page.route('**/api/biometrics/manage/**', (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path.endsWith('/overview')) return route.fulfill({ json: current });
          if (path.endsWith('/delete-voiceprint') && request.method() === 'POST') {
            deleteAttempt++;
            if (deleteAttempt === 1) {
              current = makeOverview({
                enabled: true,
                status: {
                  voiceprint: 'withdrawn',
                  hasActiveRelease: false,
                  withdrawnAt: AT,
                  templateStored: true,
                  recordAgain: true,
                  lastEventType: 'consent_withdrawn',
                },
                voiceprintMetadata: METADATA,
                activityLog: [activityEntry],
              });
              return route.fulfill({
                status: 503,
                json: { error: 'template_purge_failed', overview: current, webhooks: [] },
              });
            }
            if (deleteAttempt === 2) {
              // Retry fails with 502 while server overview remains unpurged withdrawn/recordAgain: true
              return route.fulfill({ status: 502, json: { error: 'upstream_unavailable' } });
            }
            // Retry fails with 502, but server overview is now authoritatively deleted
            current = makeOverview({
              enabled: true,
              status: {
                voiceprint: 'deleted',
                hasActiveRelease: false,
                withdrawnAt: AT,
                purgedAt: AT,
                templateStored: false,
                recordAgain: false,
                lastEventType: 'template_purged',
              },
              voiceprintMetadata: null,
              activityLog: [activityEntry],
            });
            return route.fulfill({ status: 502, json: { error: 'upstream_unavailable' } });
          }
          return route.fulfill({ status: 404 });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');

        // 1) 503 template_purge_failed enters deletePending
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        const pendingAlert = page.getByRole('alert').filter({
          hasText: 'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        });
        await expect(pendingAlert).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(1);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 2) Receipt download 404 keeps deletePending alert and pending card copy while showing receipt error
        await page.getByRole('button', { name: /Download receipt:/ }).click();
        await expect.poll(() => receiptCalls).toBe(1);
        await expect(pendingAlert).toBeVisible();
        await expect(
          page.getByRole('alert').filter({ hasText: 'Could not download the receipt. Try again.' }),
        ).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(2);
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 3) Retry 502 while load() still returns unpurged withdrawn/recordAgain keeps deletePending alert and card copy
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(pendingAlert).toBeVisible();
        await expect(
          page.getByRole('alert').filter({ hasText: 'Could not delete your voiceprint. Try again.' }),
        ).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(2);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Consent withdrawn');
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);

        // 4) Retry 502 followed by load() returning authoritative deleted overview clears deletePending cleanly
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(pendingAlert).toHaveCount(0);
        await expect(
          page.getByRole('alert').filter({ hasText: 'Could not delete your voiceprint. Try again.' }),
        ).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(1);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Deleted');
        await expect(page.getByText('No voiceprint is stored for this account.')).toBeVisible();
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toHaveCount(0);
        expect(deleteAttempt).toBe(3);
        await noSideways(page);
      });

      test('pending delete clears cleanly when the signed-in account switches', async ({ page }) => {
        let activeUser = { id: 'user-a', email: 'user-a@example.test', name: 'User A', emailVerified: true };
        const overviews: Record<string, BiometricsOverview> = {
          'user-a': makeOverview({
            enabled: true,
            status: {
              voiceprint: 'none',
              hasActiveRelease: true,
              activeReleaseAt: AT,
              templateStored: true,
              recordAgain: true,
              lastEventType: 'template_stored',
            },
            voiceprintMetadata: METADATA,
          }),
          'user-b': makeOverview({
            enabled: true,
            status: {
              voiceprint: 'none',
              hasActiveRelease: true,
              activeReleaseAt: AT,
              templateStored: true,
              recordAgain: true,
              lastEventType: 'template_stored',
            },
            voiceprintMetadata: null,
          }),
        };
        const loadedUsers: string[] = [];

        await page.route('**/api/**', (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path === '/api/auth/get-session') {
            return route.fulfill({
              json: {
                session: {
                  id: `session-${activeUser.id}`,
                  userId: activeUser.id,
                  expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
                },
                user: activeUser,
              },
            });
          }
          if (path === '/api/account/terms') return route.fulfill({ json: TERMS_ACCEPTED });
          if (path === '/api/biometrics/manage/overview') {
            loadedUsers.push(activeUser.id);
            return route.fulfill({ json: overviews[activeUser.id] });
          }
          if (path === '/api/biometrics/manage/delete-voiceprint' && request.method() === 'POST') {
            overviews['user-a'] = makeOverview({
              enabled: true,
              status: {
                voiceprint: 'withdrawn',
                hasActiveRelease: false,
                withdrawnAt: AT,
                templateStored: true,
                recordAgain: true,
                lastEventType: 'consent_withdrawn',
              },
              voiceprintMetadata: METADATA,
            });
            return route.fulfill({
              status: 503,
              json: { error: 'template_purge_failed', overview: overviews['user-a'], webhooks: [] },
            });
          }
          return route.fulfill({ json: {} });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');

        // User A enters deletePending
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await expect(page.getByRole('alert')).toContainText(
          'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
        );
        await expect(
          page.getByText('Deletion is still pending. Try Delete my voiceprint below to complete it.'),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toHaveCount(0);

        // Switch active session in-place from user A to user B without page reload
        activeUser = { id: 'user-b', email: 'user-b@example.test', name: 'User B', emailVerified: true };
        await page.evaluate(async () => {
          const modulePath = '/src/lib/auth-client.ts';
          const { authClient } = await import(modulePath);
          authClient.$store.notify('$sessionSignal');
        });

        // User B must never see user A's deletePending alert or pending card copy
        await expect.poll(() => loadedUsers).toEqual(['user-a', 'user-b']);
        await expect(page.getByRole('alert')).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');
        await expect(
          page.getByText(
            'An earlier or unfinished voiceprint may still be stored for this account, and is not in use. You can delete it below. To use voice matching again, record your voice at voiceprints.tinycloud.xyz.',
          ),
        ).toBeVisible();
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toBeVisible();
        await noSideways(page);
      });

      test('held delete on account A never blocks account B and ignores stale 503 after switching to B', async ({ page }) => {
        let activeUser = { id: 'user-a', email: 'user-a@example.test', name: 'User A', emailVerified: true };
        const overviews: Record<string, BiometricsOverview> = {
          'user-a': makeOverview({
            enabled: true,
            status: {
              voiceprint: 'none',
              hasActiveRelease: true,
              activeReleaseAt: AT,
              templateStored: true,
              recordAgain: true,
              lastEventType: 'template_stored',
            },
            voiceprintMetadata: METADATA,
          }),
          'user-b': makeOverview({
            enabled: true,
            status: {
              voiceprint: 'none',
              hasActiveRelease: true,
              activeReleaseAt: AT,
              templateStored: true,
              recordAgain: true,
              lastEventType: 'template_stored',
            },
            voiceprintMetadata: null,
          }),
        };
        const loadedUsers: string[] = [];
        let deleteStarted: (() => void) | null = null;
        const deleteInFlight = new Promise<void>((resolve) => {
          deleteStarted = resolve;
        });
        let releaseDelete: (() => void) | null = null;

        await page.route('**/api/**', async (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path === '/api/auth/get-session') {
            return route.fulfill({
              json: {
                session: {
                  id: `session-${activeUser.id}`,
                  userId: activeUser.id,
                  expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
                },
                user: activeUser,
              },
            });
          }
          if (path === '/api/account/terms') return route.fulfill({ json: TERMS_ACCEPTED });
          if (path === '/api/biometrics/manage/overview') {
            loadedUsers.push(activeUser.id);
            return route.fulfill({ json: overviews[activeUser.id] });
          }
          if (path === '/api/biometrics/manage/delete-voiceprint' && request.method() === 'POST') {
            deleteStarted?.();
            await new Promise<void>((resolve) => {
              releaseDelete = resolve;
            });
            const staleOverviewA = makeOverview({
              enabled: true,
              status: {
                voiceprint: 'withdrawn',
                hasActiveRelease: false,
                withdrawnAt: AT,
                templateStored: true,
                recordAgain: true,
                lastEventType: 'consent_withdrawn',
              },
              voiceprintMetadata: METADATA,
            });
            return route.fulfill({
              status: 503,
              json: { error: 'template_purge_failed', overview: staleOverviewA, webhooks: [] },
            });
          }
          return route.fulfill({ json: {} });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');

        // Start Delete on A and hold the response
        const deleteResponse = page.waitForResponse((res) => res.url().includes('/api/biometrics/manage/delete-voiceprint'));
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await deleteInFlight;
        await expect(page.getByRole('button', { name: 'Deleting…' })).toBeDisabled();

        // Switch session to B while A's delete is still held
        activeUser = { id: 'user-b', email: 'user-b@example.test', name: 'User B', emailVerified: true };
        await page.evaluate(async () => {
          const modulePath = '/src/lib/auth-client.ts';
          const { authClient } = await import(modulePath);
          authClient.$store.notify('$sessionSignal');
        });

        // B's overview loads and B's Delete button is immediately enabled with 'Delete my voiceprint'
        await expect.poll(() => loadedUsers).toEqual(['user-a', 'user-b']);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');
        await expect(page.getByRole('button', { name: 'Deleting…' })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();

        // Release A's held 503 -> B must never show pending alert or A's overview
        releaseDelete!();
        await deleteResponse;
        await expect(page.getByRole('alert')).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');
        await expect(page.getByRole('link', { name: 'voiceprints.tinycloud.xyz' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);
      });

      test('stale held 503 from earlier session A does not overwrite fresh Active session after A -> B -> A switch', async ({ page }) => {
        let activeUser = { id: 'user-a', email: 'user-a@example.test', name: 'User A', emailVerified: true };
        const overviews: Record<string, BiometricsOverview> = {
          'user-a': makeOverview({
            enabled: true,
            status: {
              voiceprint: 'none',
              hasActiveRelease: true,
              activeReleaseAt: AT,
              templateStored: true,
              recordAgain: true,
              lastEventType: 'template_stored',
            },
            voiceprintMetadata: METADATA,
          }),
          'user-b': makeOverview({
            enabled: true,
            status: {
              voiceprint: 'none',
              hasActiveRelease: true,
              activeReleaseAt: AT,
              templateStored: true,
              recordAgain: true,
              lastEventType: 'template_stored',
            },
            voiceprintMetadata: null,
          }),
        };
        const loadedUsers: string[] = [];
        let deleteStarted: (() => void) | null = null;
        const deleteInFlight = new Promise<void>((resolve) => {
          deleteStarted = resolve;
        });
        let releaseDelete: (() => void) | null = null;

        await page.route('**/api/**', async (route) => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (path === '/api/auth/get-session') {
            return route.fulfill({
              json: {
                session: {
                  id: `session-${activeUser.id}-${loadedUsers.length}`,
                  userId: activeUser.id,
                  expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
                },
                user: activeUser,
              },
            });
          }
          if (path === '/api/account/terms') return route.fulfill({ json: TERMS_ACCEPTED });
          if (path === '/api/biometrics/manage/overview') {
            loadedUsers.push(activeUser.id);
            return route.fulfill({ json: overviews[activeUser.id] });
          }
          if (path === '/api/biometrics/manage/delete-voiceprint' && request.method() === 'POST') {
            deleteStarted?.();
            await new Promise<void>((resolve) => {
              releaseDelete = resolve;
            });
            const staleOverviewA1 = makeOverview({
              enabled: true,
              status: {
                voiceprint: 'withdrawn',
                hasActiveRelease: false,
                withdrawnAt: AT,
                templateStored: true,
                recordAgain: true,
                lastEventType: 'consent_withdrawn',
              },
              voiceprintMetadata: METADATA,
            });
            return route.fulfill({
              status: 503,
              json: { error: 'template_purge_failed', overview: staleOverviewA1, webhooks: [] },
            });
          }
          return route.fulfill({ json: {} });
        });

        await page.goto('/dashboard/settings/biometrics');
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Not in use');

        // Start Delete on A1 and hold the 503 response
        const deleteResponse = page.waitForResponse((res) => res.url().includes('/api/biometrics/manage/delete-voiceprint'));
        await page.getByRole('button', { name: 'Delete my voiceprint' }).click();
        await page.getByRole('dialog').getByRole('button', { name: 'Delete my voiceprint' }).click();
        await deleteInFlight;
        await expect(page.getByRole('button', { name: 'Deleting…' })).toBeDisabled();

        // Switch to B
        activeUser = { id: 'user-b', email: 'user-b@example.test', name: 'User B', emailVerified: true };
        await page.evaluate(async () => {
          const modulePath = '/src/lib/auth-client.ts';
          const { authClient } = await import(modulePath);
          authClient.$store.notify('$sessionSignal');
        });
        await expect.poll(() => loadedUsers).toEqual(['user-a', 'user-b']);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();

        // Switch back to fresh A2 whose overview is now Active
        overviews['user-a'] = makeOverview({
          enabled: true,
          status: {
            voiceprint: 'active',
            hasActiveRelease: true,
            activeReleaseAt: AT,
            templateStored: true,
            recordAgain: false,
            lastEventType: 'template_stored',
          },
          voiceprintMetadata: METADATA,
        });
        activeUser = { id: 'user-a', email: 'user-a@example.test', name: 'User A', emailVerified: true };
        await page.evaluate(async () => {
          const modulePath = '/src/lib/auth-client.ts';
          const { authClient } = await import(modulePath);
          authClient.$store.notify('$sessionSignal');
        });
        await expect.poll(() => loadedUsers).toEqual(['user-a', 'user-b', 'user-a']);
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(page.getByText('titanet-test')).toBeVisible();
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();

        // Release A1's stale 503 -> fresh A2 must still show Active and no pending alert
        releaseDelete!();
        await deleteResponse;
        await expect(page.getByTestId('voiceprint-status')).toHaveText('Active');
        await expect(page.getByText('titanet-test')).toBeVisible();
        await expect(page.getByRole('alert')).toHaveCount(0);
        await expect(page.getByText(/Deletion is still pending/)).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Delete my voiceprint' })).toBeEnabled();
        await noSideways(page);
      });
    });
  }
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

test('when no app opened the page, the passage stays and there is nothing to record or upload', async ({ page }) => {
  const state: MockState = { ...fresh(), signedIn: true, hasActiveRelease: true, appOrigins: [APP_ORIGIN], callbackHost: null };
  await mockApi(page, state);
  await page.goto(`/a/${LINK_ID}`);
  await page.getByTestId('step-signin').getByRole('button', { name: 'Continue' }).click();
  const enroll = page.getByTestId('step-enroll');
  await expect(enroll.getByRole('heading', { name: 'Read this aloud' })).toBeVisible();
  await expect(page.getByTestId('passphrase')).toContainText('My voice is my own');
  await expect(page.getByTestId('enroll-handoff-unavailable')).toHaveText(
    'Voice enrollment for this request runs in Example Notetaker. Open this link from that app to continue.',
  );
  await expect(enroll.getByRole('button', { name: 'Start Recording' })).toHaveCount(0);
  await expect(enroll.getByTestId('enroll-upload')).toHaveCount(0);
  await expect(enroll.getByRole('button', { name: 'Skip — Decline' })).toBeVisible();
});

test('the app that opened the page hands over a voiceprint it computed, after the guest confirms', async ({ context, page }) => {
  const state: MockState = { ...fresh(), signedIn: true, hasActiveRelease: true, appOrigins: [APP_ORIGIN] };
  await mockApi(context, state);
  const popup = await requestingApp(context, page);
  await popup.getByTestId('step-signin').getByRole('button', { name: 'Continue' }).click();
  const enroll = popup.getByTestId('step-enroll');
  await expect(popup.getByTestId('passphrase')).toContainText('My voice is my own');
  await expect(popup.getByTestId('enroll-handoff')).toContainText('Use the voiceprint Example Notetaker made on this device');
  expect(state.requests.some((r) => r.path.endsWith('/enroll'))).toBe(false);
  await enroll.getByRole('button', { name: 'Use this voiceprint' }).click();
  await expect(popup.getByTestId('step-permission')).toBeVisible();
  await expect(popup.getByText('Voiceprint saved to your TinyCloud. TinyCloud received only the voiceprint, never audio.')).toBeVisible();

  expect(state.enrollTemplate).toEqual(TEMPLATE);
  const enrollBody = state.requests.find((r) => r.path.endsWith('/enroll'))!.body;
  expect(Object.keys(enrollBody)).toEqual(['template']);
  const seen = await page.evaluate(() => (window as any).seen);
  expect(seen).toEqual([
    { origin: ORIGIN, data: { type: 'openkey:biometrics:ready', linkId: LINK_ID } },
    { origin: ORIGIN, data: { type: 'openkey:biometrics:enrolled', linkId: LINK_ID } },
  ]);
});

test('the guest picks where the voiceprint lives only when they have a node besides TinyCloud\'s', async ({ context, page }) => {
  const tinycloud = { host: 'https://node.tinycloud.xyz', hostname: 'node.tinycloud.xyz', tinycloud: true };
  const own = { host: 'https://node.example.org', hostname: 'node.example.org', tinycloud: false };
  const state: MockState = {
    ...fresh(), signedIn: true, hasActiveRelease: true, appOrigins: [APP_ORIGIN],
    storage: { defaultHost: tinycloud.host, hosts: [tinycloud, own], choose: true, fixed: false },
  };
  await mockApi(context, state);
  await context.route(`${APP_ORIGIN}/**`, (route) => route.fulfill({
    contentType: 'text/html',
    body: `<!doctype html><title>App</title><button id="open">Open</button><script>
      window.addEventListener('message', (event) => {
        if (event.data && event.data.type === 'openkey:biometrics:ready') {
          event.source.postMessage({ type: 'openkey:biometrics:template', linkId: event.data.linkId, template: ${JSON.stringify(TEMPLATE)} }, event.origin);
        }
      });
      document.getElementById('open').onclick = () => { window.open(${JSON.stringify(`${ORIGIN}/a/${LINK_ID}`)}); };
    </script>`,
  }));
  await page.goto(`${APP_ORIGIN}/meeting`);
  const [popup] = await Promise.all([page.waitForEvent('popup'), page.click('#open')]);
  await popup.getByTestId('step-signin').getByRole('button', { name: 'Continue' }).click();
  const chooser = popup.getByTestId('storage-host-chooser');
  await expect(chooser).toContainText('Where should your biometric data live?');
  await expect(chooser.getByLabel('TinyCloud')).toBeChecked();
  await chooser.getByLabel('node.example.org').check();
  await popup.getByTestId('step-enroll').getByRole('button', { name: 'Use this voiceprint' }).click();
  await expect(popup.getByTestId('step-permission')).toBeVisible();
  const enrollBody = state.requests.find((r) => r.path.endsWith('/enroll'))!.body;
  expect(enrollBody.storageHost).toBe(own.host);
});

test('with TinyCloud\'s node only, there is no question, just where it is stored', async ({ page }) => {
  const tinycloud = { host: 'https://node.tinycloud.xyz', hostname: 'node.tinycloud.xyz', tinycloud: true };
  const state: MockState = {
    ...fresh(), signedIn: true, hasActiveRelease: true, appOrigins: [APP_ORIGIN], callbackHost: null,
    storage: { defaultHost: tinycloud.host, hosts: [tinycloud], choose: false, fixed: false },
  };
  await mockApi(page, state);
  await page.goto(`/a/${LINK_ID}`);
  await page.getByTestId('step-signin').getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByTestId('storage-host')).toHaveText('Stored on node.tinycloud.xyz');
  await expect(page.getByTestId('storage-host-chooser')).toHaveCount(0);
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
