import { test, expect, type Page, type Route } from '@playwright/test';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

// The phone side of a confirmation (/approve/x). A refused passkey answer spends the server's challenge, so the page
// fetches a fresh one, keeps the message on screen and holds Confirm until the fresh challenge has landed. The next
// tap then answers the fresh challenge.
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const session = { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3600000).toISOString() }, user: { id: 'u', email: 'owner@example.test', name: 'Owner' } };
const STEP_UP_ID = 'stepUpId0123456789abcd';
const SECRET = 'secret0123456789abcdefghijklmnopqrstuvwxyzA';
const CHALLENGES = ['YXBwcm92ZS1saW5rLWNoYWxsZW5nZS1vbmU', 'YXBwcm92ZS1saW5rLWNoYWxsZW5nZS10d28'];
const opened = (challenge: string) => ({
  summary: 'Sign a message with Key',
  callerLabel: 'app.example',
  trustRequested: false,
  managedSigning: true,
  expiresAt: new Date(Date.now() + 300000).toISOString(),
  options: { challenge, rpId: 'localhost', allowCredentials: [], userVerification: 'required', timeout: 60000 },
});

async function passkeyOnDevice(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
  } });
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: {
    credentialId: randomBytes(16).toString('base64'), isResidentCredential: true, rpId: 'localhost',
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
    userHandle: Buffer.from('u').toString('base64'), signCount: 0,
  } });
}

test('a refused passkey answer fetches a fresh challenge before Confirm works again', async ({ page }) => {
  await passkeyOnDevice(page);
  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-session', url: ORIGIN }]);
  const opens: unknown[] = [];
  const answered: string[] = [];
  let releaseSecondOpen = () => {};
  const secondOpen = new Promise<void>((resolve) => { releaseSecondOpen = resolve; });
  await page.route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/auth/get-session') return json(route, session);
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === `/api/approval-step-up/${STEP_UP_ID}/open`) {
      opens.push(request.postDataJSON());
      if (opens.length === 2) await secondOpen;
      return json(route, opened(CHALLENGES[Math.min(opens.length, 2) - 1]));
    }
    if (path === `/api/approval-step-up/${STEP_UP_ID}/confirm`) {
      const { response } = request.postDataJSON() as { response: { response: { clientDataJSON: string } } };
      const clientData = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8')) as { challenge: string };
      answered.push(clientData.challenge);
      if (answered.length === 1) return json(route, { error: "Your passkey didn't confirm this. Try again.", code: 'passkey_approval_invalid' }, 403);
      return json(route, { status: 'verified' });
    }
    return json(route, {});
  });

  await page.goto(`/approve/x#${STEP_UP_ID}.${SECRET}`);
  await expect(page.getByTestId('approve-link-summary')).toHaveText('Sign a message with Key');
  const confirm = page.getByRole('button', { name: 'Confirm with passkey' });
  await confirm.click();

  await expect(page.getByRole('alert')).toHaveText("Your passkey didn't confirm this. Try again.");
  await expect(confirm).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Decline' })).toBeDisabled();
  await expect.poll(() => opens.length).toBe(2);

  releaseSecondOpen();
  await expect(confirm).toBeEnabled();
  await expect(page.getByRole('alert')).toHaveText("Your passkey didn't confirm this. Try again.");
  await confirm.click();
  await expect(page.getByRole('status')).toHaveText('Confirmed. You can return to your other device and close this tab.');
  expect(answered).toEqual(CHALLENGES);
  expect(opens).toEqual([{ secret: SECRET }, { secret: SECRET }]);
});
