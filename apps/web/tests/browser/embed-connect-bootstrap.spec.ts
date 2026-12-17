// The embedded connect frame reads the Terms status and the account's keys in one request: GET /api/account/bootstrap
// with the frame's own session token as a bearer and no cookies. Covered: several keys (the picker), one key (answered
// without the picker), a session that has ended, Terms owed, a bootstrap the frame cannot use, a call refused for the
// Terms, a key list that changes, and an account change while a read is still out. Every API call is answered by
// page.route; no API server runs.

import { test, expect, type FrameLocator, type Page, type Route } from '@playwright/test';
import { ORIGIN } from './e2e-port';

const json = (route: Route, body: unknown, status = 200, headers: Record<string, string> = {}) =>
  route.fulfill({ status, contentType: 'application/json', headers, body: JSON.stringify(body) });

const TERMS = {
  version: '2027-03-15', effective: '2027-03-15', whatChanged: null, privacyChanged: false,
  requiresAcceptance: false, previouslyAccepted: true,
};
const key = (id: string, keyIndex: number, isPrimary: boolean, keyType = 'MANAGED') => ({
  id, address: `0x${String(keyIndex + 1).repeat(40)}`, publicKey: '0x', keyIndex, label: `Key ${id}`, keyType, isPrimary,
  createdAt: '2026-01-01T00:00:00Z',
});

type Account = { id: string; owes: boolean; keys: ReturnType<typeof key>[] };
type Call = { method: string; path: string; authorization?: string; cookie?: string };

/** The mocked API: accounts by session token, every call it saw, and reads held until the test lets them answer. */
async function mockApi(page: Page, accounts: Record<string, Account>, options: { bootstrap?: 'refused' } = {}) {
  const calls: Call[] = [];
  const held = new Map<string, () => void>();
  const holds = new Set<string>();
  let refuseGenerate = false;
  let token: string | null = null;
  await page.context().route(`${ORIGIN}/api/**`, async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const headers = request.headers();
    calls.push({ method: request.method(), path, authorization: headers.authorization, cookie: headers.cookie });
    const bearer = headers.authorization?.replace(/^Bearer /, '');
    const account = bearer ? accounts[bearer] : undefined;
    if (path === '/api/auth/get-session') return json(route, null);
    if (path === '/api/auth/providers') return json(route, { providers: [] });
    if (path === '/api/auth/email-otp/send-verification-otp') return json(route, { success: true });
    if (path === '/api/auth/sign-in/email-otp') {
      token = 'token-b';
      return json(route, { token, user: { id: 'user-b' } }, 200, { 'set-auth-token': token, 'access-control-expose-headers': 'set-auth-token' });
    }
    if (path === '/api/account/bootstrap') {
      if (options.bootstrap === 'refused') return json(route, { error: 'refused' }, 403);
      if (bearer && holds.has(bearer)) await new Promise<void>((resolve) => held.set(bearer, resolve));
      if (!account) return json(route, { authenticated: false, session: null, terms: null, keys: null });
      const session = { session: { id: `s-${account.id}`, userId: account.id, expiresAt: '2027-01-01T00:00:00Z' }, user: { id: account.id, email: `${account.id}@example.test` } };
      return json(route, account.owes
        ? { authenticated: true, session, terms: { ...TERMS, requiresAcceptance: true, previouslyAccepted: false }, keys: null }
        : { authenticated: true, session, terms: TERMS, keys: account.keys });
    }
    if (!account) return json(route, { error: 'unauthorized' }, 401);
    if (path === '/api/account/terms') return json(route, { ...TERMS, requiresAcceptance: account.owes, previouslyAccepted: !account.owes });
    if (path === '/api/account/terms/accept') {
      account.owes = false;
      return json(route, { accepted: true, version: TERMS.version });
    }
    if (account.owes) return json(route, { error: 'terms_required' }, 403);
    if (path === '/api/keys') return json(route, { keys: account.keys });
    if (path === '/api/keys/generate') {
      if (refuseGenerate) {
        account.owes = true;
        return json(route, { error: 'terms_required' }, 403);
      }
      const created = key(`gen${account.keys.length}`, account.keys.length, false);
      account.keys.push(created);
      return json(route, { key: created }, 201);
    }
    return json(route, { error: `unmocked ${path}` }, 404);
  });
  return {
    calls,
    /** The account reads the frame made (no sign-in calls). */
    reads: () => calls.filter((call) => /^\/api\/(account|keys)/.test(call.path)).map((call) => `${call.method} ${call.path}`),
    hold: (bearer: string) => holds.add(bearer),
    release: (bearer: string) => { holds.delete(bearer); held.get(bearer)?.(); },
    refuseGenerate: () => { refuseGenerate = true; },
  };
}

type Recording = Window & { received?: Array<{ type: string; keyId?: string; success?: boolean }>; framedAt?: number };

/** The host page (same origin, so a cookie on it would go with any request that includes cookies) frames the widget. */
async function embed(page: Page, sessionToken: string | null): Promise<FrameLocator> {
  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-session', url: ORIGIN, sameSite: 'Lax' }]);
  if (sessionToken) await page.addInitScript((value) => sessionStorage.setItem('openkey_session_token', value), sessionToken);
  await page.goto('/__parity_harness');
  await page.evaluate((origin) => {
    const recording = window as Recording;
    recording.received = [];
    const frame = document.createElement('iframe');
    frame.id = 'connect';
    frame.style.cssText = 'border:none;width:400px;height:720px;display:block';
    frame.src = `/widget/embed/connect?origin=${encodeURIComponent(origin)}`;
    window.addEventListener('message', (event) => {
      if (event.source === frame.contentWindow && event.origin === origin) recording.received?.push(event.data);
    });
    recording.framedAt = performance.now();
    document.body.append(frame);
  }, ORIGIN);
  return page.frameLocator('#connect');
}

const responses = (page: Page) => page.evaluate(() =>
  ((window as Recording).received ?? []).filter((message) => message.type === 'openkey:auth:response'));
const sinceFramed = (page: Page) => page.evaluate(() => Math.round(performance.now() - (window as Recording).framedAt!));

async function emailCode(frame: FrameLocator) {
  await frame.getByRole('button', { name: 'Continue with email' }).click();
  await frame.locator('#embed-email').fill('b@example.test');
  await frame.getByRole('button', { name: 'Send code' }).click();
  await frame.locator('#embed-otp').fill('123456');
  await frame.getByRole('button', { name: 'Verify and continue' }).click();
}

const multiKeys = () => [key('a0', 0, true), key('a1', 1, false), key('a2', 2, false, 'EXTERNAL')];

test('several keys: the picker comes from one bootstrap read with the frame token and no cookies', async ({ page }) => {
  const api = await mockApi(page, { 'token-a': { id: 'user-a', owes: false, keys: multiKeys() } });
  const frame = await embed(page, 'token-a');
  await expect(frame.getByText('Connect with your primary key:')).toBeVisible();
  test.info().annotations.push({ type: 'time-to-picker-ms', description: String(await sinceFramed(page)) });

  expect(api.reads()).toEqual(['GET /api/account/bootstrap']);
  const boot = api.calls.find((call) => call.path === '/api/account/bootstrap')!;
  expect(boot.authorization).toBe('Bearer token-a');
  expect(boot.cookie).toBeUndefined();
  expect(await responses(page)).toEqual([]);

  await frame.getByRole('button', { name: 'Use a different key' }).click();
  await frame.getByRole('button', { name: 'Key a1', exact: true }).click();
  await expect.poll(() => responses(page).then((list) => list.map((message) => message.keyId))).toEqual(['a1']);
});

test('one key: the frame answers with it from the bootstrap read, without the picker', async ({ page }) => {
  const api = await mockApi(page, { 'token-a': { id: 'user-a', owes: false, keys: [key('only', 0, true)] } });
  await embed(page, 'token-a');
  await expect.poll(() => responses(page).then((list) => list.map((message) => message.keyId))).toEqual(['only']);
  test.info().annotations.push({ type: 'time-to-response-ms', description: String(await sinceFramed(page)) });
  expect(api.reads()).toEqual(['GET /api/account/bootstrap']);
});

test('a session that has ended goes back to sign-in, drops the token and reads nothing else', async ({ page }) => {
  const api = await mockApi(page, {});
  const frame = await embed(page, 'token-expired');
  await expect(frame.getByRole('button', { name: 'Continue with email' })).toBeVisible();
  expect(api.reads()).toEqual(['GET /api/account/bootstrap']);
  const stored = await page.frame({ url: /\/widget\/embed\/connect/ })!.evaluate(() => sessionStorage.getItem('openkey_session_token'));
  expect(stored).toBeNull();
});

test('Terms owed: the Terms show with no key read, and Agree goes on to the keys', async ({ page }) => {
  const api = await mockApi(page, { 'token-a': { id: 'user-a', owes: true, keys: multiKeys() } });
  const frame = await embed(page, 'token-a');
  await expect(frame.getByRole('heading', { name: 'Accept the Terms and Privacy Policy' })).toBeVisible();
  expect(api.reads()).toEqual(['GET /api/account/bootstrap']);
  const agree = frame.getByTestId('terms-agree');
  await expect(agree).toBeEnabled();
  await agree.click();
  await expect(frame.getByText('Connect with your primary key:')).toBeVisible();
  expect(api.reads()).toEqual(['GET /api/account/bootstrap', 'POST /api/account/terms/accept', 'GET /api/keys']);
});

test('a bootstrap the frame cannot use: the Terms and keys are read on their own, as before', async ({ page }) => {
  const api = await mockApi(page, { 'token-a': { id: 'user-a', owes: false, keys: multiKeys() } }, { bootstrap: 'refused' });
  const frame = await embed(page, 'token-a');
  await expect(frame.getByText('Connect with your primary key:')).toBeVisible();
  expect(api.reads()).toEqual(['GET /api/account/bootstrap', 'GET /api/account/terms', 'GET /api/keys']);
});

test('a call refused for the Terms shows them in place; after Agree the keys come from the API', async ({ page }) => {
  const api = await mockApi(page, { 'token-a': { id: 'user-a', owes: false, keys: multiKeys() } });
  const frame = await embed(page, 'token-a');
  await expect(frame.getByText('Connect with your primary key:')).toBeVisible();
  api.refuseGenerate();
  await frame.getByRole('button', { name: 'Use a different key' }).click();
  await frame.getByRole('button', { name: '+ Generate New Key' }).click();
  await expect(frame.getByRole('heading', { name: 'Accept the Terms and Privacy Policy' })).toBeVisible();
  const agree = frame.getByTestId('terms-agree');
  await expect(agree).toBeEnabled();
  await agree.click();
  await expect(frame.getByText('Connect with your primary key:')).toBeVisible();
  expect(api.reads()).toEqual([
    'GET /api/account/bootstrap', 'POST /api/keys/generate', 'GET /api/account/terms', 'POST /api/account/terms/accept', 'GET /api/keys',
  ]);
});

test('a linked wallet changes the keys: the list is read again from the API', async ({ page }) => {
  const accounts = { 'token-a': { id: 'user-a', owes: false, keys: multiKeys().slice(0, 2) } };
  const api = await mockApi(page, accounts);
  const frame = await embed(page, 'token-a');
  await expect(frame.getByText('Connect with your primary key:')).toBeVisible();
  accounts['token-a'].keys.push(key('wallet', 5, false, 'EXTERNAL'));
  await page.evaluate((origin) => {
    const target = (document.getElementById('connect') as HTMLIFrameElement).contentWindow!;
    target.postMessage({ type: 'openkey:link-wallet:result', success: true }, origin);
  }, ORIGIN);
  await frame.getByRole('button', { name: 'Use a different key' }).click();
  await expect(frame.getByRole('button', { name: 'Key wallet', exact: true })).toBeVisible();
  // One bootstrap read; after the link only the keys API (never the bootstrap read's earlier list).
  const reads = api.reads();
  expect(reads[0]).toBe('GET /api/account/bootstrap');
  expect(reads.length).toBeGreaterThan(1);
  expect(reads.slice(1).every((read) => read === 'GET /api/keys')).toBe(true);
});

test('a sign-out and a new account while a read is out: the late answer for the old session is dropped', async ({ page }) => {
  const api = await mockApi(page, {
    'token-a': { id: 'user-a', owes: false, keys: [key('a-only', 0, true)] },
    'token-b': { id: 'user-b', owes: false, keys: [key('b0', 0, true), key('b1', 1, false)] },
  });
  api.hold('token-a');
  const frame = await embed(page, 'token-a');
  await expect.poll(() => api.reads()).toEqual(['GET /api/account/bootstrap']);
  await frame.getByRole('button', { name: 'Sign out' }).click();
  await emailCode(frame);
  await expect(frame.getByText('Connect with your primary key:')).toBeVisible();
  api.release('token-a');
  await page.waitForTimeout(500);
  await frame.getByRole('button', { name: 'Use a different key' }).click();
  await expect(frame.getByRole('button', { name: 'Key b1', exact: true })).toBeVisible();
  await expect(frame.getByRole('button', { name: 'Key a-only', exact: true })).toHaveCount(0);
  // Nothing was answered with the old account's key.
  expect(await responses(page)).toEqual([]);
  expect(api.calls.filter((call) => call.path === '/api/account/bootstrap').map((call) => call.authorization))
    .toEqual(['Bearer token-a', 'Bearer token-b']);
});
