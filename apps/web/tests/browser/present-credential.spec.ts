// openkey.presentCredential(): the real /widget/embed/present-credential page framed by an https site, as the SDK
// frames it, and the real /widget/present-credential window opened by one. Every API call is answered by the
// browser's route; the site's page records each message the widget posts to it and answers the challenge request.

import { test, expect, type FrameLocator, type Locator, type Page, type Route } from '@playwright/test';
import { createHash } from 'node:crypto';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

// The site is a public https origin served by the browser's route; the widget comes from the local dev server.
// Chromium's local network checks would hold the frame back from a public page, so they are off for this file.
test.use({ launchOptions: { args: ['--disable-features=LocalNetworkAccessChecks'] } });

const SITE = 'https://shop.example.test';
const SITE_HOST = 'shop.example.test';
const ADDRESS = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const ACCOUNT_DID = `did:pkh:eip155:1:${ADDRESS}`;
const ISSUERS = [{ issuerDid: 'did:web:issuer.credentials.org' }];
const DOMAIN_RULE = {
  kind: 'emailDomain', profile: 'tinycloud.email-held/v1', vct: 'opencredentials.email/v1',
  domains: ['acme.com'], discloseClaims: ['emailDomain'], acceptedIssuers: ISSUERS,
};
const EXACT_RULE = {
  kind: 'exactEmail', profile: 'tinycloud.email-held/v1', vct: 'opencredentials.email/v1',
  discloseClaims: ['email'], acceptedIssuers: ISSUERS,
};
const OWNER_HINT = createHash('sha256')
  .update(Buffer.concat([Buffer.from('tinycloud.site/owner-hint/v1'), Buffer.from([0]), Buffer.from(SITE_HOST), Buffer.from([0]), Buffer.from(ACCOUNT_DID)]))
  .digest('base64url');
const HELD_CHALLENGE = { kind: 'held', nonce: 'n0nce-from-the-site-0001', challengeId: 'c1' };
const OWNER_CHALLENGE = {
  kind: 'owner', challengeId: 'c2', nonce: 'n0nce-from-the-site-0002',
  issuedAt: '2026-12-18T12:00:00.000Z', expiresAt: '2026-12-18T12:05:00.000Z',
};
const HELD_RESULT = {
  kind: 'held', accountDid: ACCOUNT_DID, keyId: 'key-1',
  presentation: { sdJwt: 'eyJ.sd~', siwe: { message: 'shop.example.test wants you to sign in', signature: `0x${'11'.repeat(65)}` } },
  challengeId: 'c1',
};
const OWNER_RESULT = { kind: 'owner', accountDid: ACCOUNT_DID, keyId: 'key-1', signature: `0x${'22'.repeat(65)}`, challengeId: 'c2', nonce: OWNER_CHALLENGE.nonce };
const MANAGED_KEY = { id: 'key-1', address: ADDRESS, publicKey: '0x04', keyIndex: 0, label: 'Main', keyType: 'MANAGED', isPrimary: true, createdAt: '2026-01-01T00:00:00Z' };
const EXTERNAL_KEY = { ...MANAGED_KEY, id: 'wallet-1', keyType: 'EXTERNAL', isPrimary: false };
const saved = (recordId: string, email: string, issuedAt: string) => ({ recordId, email, issuedAt, expiresAt: '2027-12-01T00:00:00.000Z' });
const OLDER = saved('r-old', 'alex@acme.com', '2026-01-01T00:00:00.000Z');
const NEWER = saved('r-new', 'sam@acme.com', '2026-06-01T00:00:00.000Z');
const NO_PASSKEY = { required: false };
const PASSKEY_NEEDED = {
  required: true, challengeToken: 'passkey-challenge-token',
  options: { challenge: 'AAAAAAAAAAAAAAAAAAAAAA', timeout: 60_000, userVerification: 'preferred', allowCredentials: [] },
};

type Call = { path: string; body: Record<string, unknown> | null };
type Message = Record<string, unknown>;
type CallName = 'prepare' | 'offer' | 'acquire-start' | 'acquire-complete' | 'sign';
type Replies = Partial<Record<CallName, unknown>>;

const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

function prepared(matches: unknown[], savePlan = 'registered', needsSetup = false) {
  return { kind: 'managed', intentId: 'intent-1', keyId: 'key-1', accountDid: ACCOUNT_DID, matches, savePlan, needsSetup, passkey: NO_PASSKEY };
}

/** Answers the API: the session, the account's keys and the five present-credential calls, recording each one. */
async function mockApi(page: Page, options: { keys?: unknown[]; replies?: Replies; signedIn?: boolean; hold?: Partial<Record<CallName, Promise<void>>> } = {}) {
  const calls: Call[] = [];
  const replies: Replies = {
    prepare: prepared([NEWER]),
    offer: { kind: 'managed', intentId: 'intent-1', keyId: 'key-1', accountDid: ACCOUNT_DID, passkey: NO_PASSKEY },
    'acquire-start': { passkey: NO_PASSKEY, savePlan: 'registered', needsSetup: false },
    'acquire-complete': { acquiredAndSaved: true, savePromised: true },
    sign: HELD_RESULT,
    ...options.replies,
  };
  if (options.signedIn !== false) {
    await page.context().addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
  }
  await page.context().route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === 'OPTIONS') return route.fulfill({ status: 204 });
    if (path === '/api/auth/get-session') {
      return json(route, options.signedIn === false ? null : {
        session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() },
        user: { id: 'u', email: 'owner@example.test', name: 'Owner' },
      });
    }
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') return json(route, { keys: options.keys ?? [MANAGED_KEY] });
    const name = path.match(/^\/api\/present-credential\/([a-z-]+)$/)?.[1] as keyof Replies | undefined;
    if (name) {
      calls.push({ path: name, body: request.postDataJSON() as Record<string, unknown> | null });
      await options.hold?.[name];
      const reply = replies[name];
      if (reply && typeof reply === 'object' && 'status' in (reply as object) && 'body' in (reply as object)) {
        const { status, body } = reply as { status: number; body: unknown };
        return json(route, body, status);
      }
      return json(route, reply ?? {});
    }
    return json(route, { error: `unmocked ${path}` }, 404);
  });
  return { calls, paths: () => calls.map((call) => call.path) };
}

/** The site's page: frames the widget (or opens it in a window), records what it posts, answers its challenge. */
function sitePage(surface: 'embed' | 'window', challenge: unknown, query = ''): string {
  const path = surface === 'embed' ? '/widget/embed/present-credential' : '/widget/present-credential';
  const src = `${ORIGIN}${path}?origin=${encodeURIComponent(SITE)}&requestId=r1&protocolVersion=1${query}`;
  return `<!doctype html><html><head><title>Shop</title></head><body style="margin:0">
<script>
  window.received = [];
  window.challenge = ${JSON.stringify(challenge)};
  let widget = null;
  let frame = null;
  addEventListener('message', (event) => {
    if (!widget || event.source !== widget || event.origin !== ${JSON.stringify(ORIGIN)}) return;
    window.received.push(event.data);
    if (event.data && event.data.type === 'openkey:resize' && frame) {
      frame.style.height = Math.min(Number(event.data.height), Math.floor(innerHeight * 0.85)) + 'px';
    }
    if (event.data && event.data.type === 'openkey:present-credential:challenge-request') {
      widget.postMessage({ type: 'openkey:present-credential:challenge-response', requestId: 'r1', protocolVersion: 1,
        challenge: window.challenge }, ${JSON.stringify(ORIGIN)});
    }
  });
  window.send = (message) => widget.postMessage({ requestId: 'r1', protocolVersion: 1, ...message }, ${JSON.stringify(ORIGIN)});
  ${surface === 'embed'
    ? `frame = document.createElement('iframe'); frame.id = 'w'; frame.src = ${JSON.stringify(src)};
       frame.style.cssText = 'width:420px;height:400px;border:0;display:block';
       document.body.append(frame); widget = frame.contentWindow;`
    : `window.openWidget = () => { widget = window.open(${JSON.stringify(src)}, 'openkey', 'width=420,height=640'); };`}
</script></body></html>`;
}

async function serveSite(page: Page, surface: 'embed' | 'window', challenge: unknown, query = '') {
  await page.route(`${SITE}/**`, (route) => route.fulfill({ status: 200, contentType: 'text/html', body: sitePage(surface, challenge, query) }));
  await page.goto(`${SITE}/`);
}

const received = (page: Page) => page.evaluate(() => (window as unknown as { received: Message[] }).received);
const send = (page: Page, message: Message) => page.evaluate((m) => (window as unknown as { send: (m: Message) => void }).send(m), message);
const ofType = async (page: Page, type: string) => (await received(page)).filter((m) => m.type === type);
const presentRequest = (request: Message) => ({ type: 'openkey:present-credential:request', request: { protocolVersion: 1, ...request } });
const response = async (page: Page) => (await ofType(page, 'openkey:present-credential:response'))[0];

/** Frames the widget on the site, waits for ready and sends the request. `query` is added to the frame's address. */
async function openEmbed(page: Page, request: Message | null, challenge: unknown = HELD_CHALLENGE, query = ''): Promise<FrameLocator> {
  await serveSite(page, 'embed', challenge, query);
  await expect.poll(async () => (await ofType(page, 'openkey:ready')).length).toBe(1);
  if (request) await send(page, presentRequest(request));
  return page.frameLocator('#w');
}

/** Every frame of this page starts without WebAuthn, as in a desktop app window. */
async function withoutPasskeys(page: Page) {
  await page.context().addInitScript(() => {
    delete (window as { PublicKeyCredential?: unknown }).PublicKeyCredential;
  });
}

/**
 * Clicks a button inside the frame. Just after the frame first paints, Chromium can still deliver a click to the
 * site's page instead, so the click is repeated until the frame itself has taken the pointer press.
 */
async function press(frame: FrameLocator, button: Locator) {
  const pressed = () => frame.locator('html').evaluate(() => (window as unknown as { pressed?: boolean }).pressed === true);
  await expect(async () => {
    await frame.locator('html').evaluate(() => {
      const target = window as unknown as { pressed?: boolean };
      target.pressed = false;
      document.addEventListener('pointerdown', () => { target.pressed = true; }, { once: true, capture: true });
    });
    await button.click({ timeout: 5_000 });
    expect(await pressed()).toBe(true);
  }).toPass({ timeout: 20_000 });
}

/** Lays a painted, click-through element of the site over a button inside the frame. */
async function coverButton(page: Page, button: ReturnType<FrameLocator['locator']>) {
  const box = (await button.boundingBox())!;
  await page.evaluate((b) => {
    const overlay = document.createElement('div');
    overlay.id = 'overlay';
    overlay.style.cssText = `position:fixed;z-index:2147483647;pointer-events:none;background:#c00;opacity:.6;`
      + `left:${b.x - 4}px;top:${b.y - 4}px;width:${b.width + 8}px;height:${b.height + 8}px`;
    document.body.append(overlay);
  }, box);
}

const domainRequest = { requirements: [DOMAIN_RULE] };

test.describe('framed on a site', () => {
  test('every state starts with the same ready and one fixed height, and the frame keeps it', async ({ page }) => {
    const states: Array<{ name: string; keys?: unknown[]; replies?: Replies; signedIn?: boolean; request: Message; screen: RegExp }> = [
      { name: 'returning', request: domainRequest, screen: /^confirm$/ },
      { name: 'first time', replies: { prepare: prepared([]) }, request: domainRequest, screen: /^verify$/ },
      { name: 'nothing saved', replies: { prepare: prepared([]) }, request: { ...domainRequest, allowAcquire: false }, screen: /^none$/ },
      { name: 'external wallet', keys: [MANAGED_KEY, EXTERNAL_KEY], request: { ...domainRequest, keyId: 'wallet-1' }, screen: /^external$/ },
      { name: 'owner', request: { ...domainRequest, ownerHint: OWNER_HINT }, screen: /^owner$/ },
      { name: 'signed out', signedIn: false, request: domainRequest, screen: /^(waiting|loading)$/ },
    ];
    const firstMessages: string[] = [];
    for (const state of states) {
      const context = await page.context().browser()!.newContext();
      const tab = await context.newPage();
      await mockApi(tab, { keys: state.keys, replies: state.replies, signedIn: state.signedIn });
      const frame = await openEmbed(tab, state.request);
      await expect(frame.getByTestId('present-credential')).toHaveAttribute('data-screen', state.screen);
      await tab.waitForTimeout(300);
      const messages = await received(tab);
      firstMessages.push(JSON.stringify(messages));
      const box = await tab.locator('#w').boundingBox();
      expect(box!.height, state.name).toBe(460);
      const inner = await frame.getByTestId('present-credential').boundingBox();
      expect(inner!.height, state.name).toBe(460);
      await context.close();
    }
    expect(JSON.parse(firstMessages[0]!)).toEqual([
      { type: 'openkey:loading' },
      { type: 'openkey:ready', requestId: 'r1', protocolVersion: 1 },
      { type: 'openkey:resize', height: 460, requestId: 'r1', protocolVersion: 1 },
    ]);
    expect(new Set(firstMessages).size).toBe(1);
  });

  test('a returning visitor with one saved email shares it with one click, and the site learns the account only then', async ({ page }) => {
    const api = await mockApi(page);
    const frame = await openEmbed(page, domainRequest);
    await expect(frame.getByTestId('present-host')).toHaveText(SITE_HOST);
    await expect(frame.getByRole('heading', { name: 'Share your email domain with this site?' })).toBeVisible();
    await expect(frame.getByText("It will see only the part after the @, not your full email. It won't get access to your account.")).toBeVisible();
    await expect(frame.getByTestId('present-rows')).toContainText('@acme.com');
    await expect(frame.getByTestId('present-rows')).not.toContainText('sam@acme.com');
    await page.waitForTimeout(800);
    // Nothing that names the account or the key has reached the site.
    const before = JSON.stringify(await received(page));
    expect(before).not.toContain(ADDRESS);
    expect(before.toLowerCase()).not.toContain(ADDRESS.toLowerCase());
    expect(before).not.toContain('key-1');
    expect(await ofType(page, 'openkey:present-credential:challenge-request')).toEqual([]);

    await press(frame, frame.getByRole('button', { name: 'Share and continue', exact: true }));
    await expect.poll(() => response(page)).toEqual({
      type: 'openkey:present-credential:response', success: true, result: HELD_RESULT, requestId: 'r1', protocolVersion: 1,
    });
    expect(await ofType(page, 'openkey:present-credential:challenge-request')).toEqual([
      { type: 'openkey:present-credential:challenge-request', accountDid: ACCOUNT_DID, keyId: 'key-1', requestId: 'r1', protocolVersion: 1 },
    ]);
    expect(api.paths()).toEqual(['prepare', 'sign']);
    expect(api.calls[0]!.body).toEqual({ audience: SITE_HOST, requirement: DOMAIN_RULE });
    expect(api.calls[1]!.body).toEqual({ intentId: 'intent-1', challenge: HELD_CHALLENGE, recordId: 'r-new' });
  });

  test('a domain rule with several saved emails shares the freshest without a picker, or the hinted one', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([OLDER, NEWER]) } });
    const frame = await openEmbed(page, { ...domainRequest, emailHint: 'alex@acme.com' });
    await expect(frame.getByTestId('present-rows')).toContainText('@acme.com');
    await expect(frame.getByTestId('present-picker')).toHaveCount(0);
    await expect(frame.getByRole('radio')).toHaveCount(0);
    await press(frame, frame.getByRole('button', { name: 'Share and continue', exact: true }));
    await expect.poll(() => api.paths()).toEqual(['prepare', 'sign']);
    expect(api.calls[1]!.body).toMatchObject({ recordId: 'r-old' });
  });

  test('an exact-email rule offers "Use a different email", and an unsaved hint opens the verify screen without sending a code', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([NEWER]) } });
    const frame = await openEmbed(page, { requirements: [EXACT_RULE] });
    await expect(frame.getByRole('heading', { name: 'Share your email with this site?' })).toBeVisible();
    await expect(frame.getByText("It will see your full email address. It won't get access to your account.")).toBeVisible();
    await expect(frame.getByTestId('present-rows')).toContainText('sam@acme.com');
    await press(frame, frame.getByRole('button', { name: 'Use a different email' }));
    await expect(frame.getByTestId('present-credential')).toHaveAttribute('data-screen', 'verify');
    await expect(frame.getByTestId('present-email')).toHaveValue('');
    await expect(frame.getByRole('button', { name: 'Back', exact: true })).toBeVisible();
    expect(api.paths()).toEqual(['prepare']);

    const second = await page.context().browser()!.newContext();
    const tab = await second.newPage();
    const api2 = await mockApi(tab, { replies: { prepare: prepared([NEWER]) } });
    const frame2 = await openEmbed(tab, { requirements: [EXACT_RULE], emailHint: 'New@Acme.com' });
    await expect(frame2.getByTestId('present-credential')).toHaveAttribute('data-screen', 'verify');
    await expect(frame2.getByTestId('present-email')).toHaveValue('new@acme.com');
    await expect(frame2.getByRole('button', { name: 'Cancel', exact: true })).toBeVisible();
    await tab.waitForTimeout(800);
    expect(api2.paths()).toEqual(['prepare']);
    await second.close();
  });

  test('the site name comes from its origin, and its display name never takes its place', async ({ page }) => {
    await mockApi(page);
    const frame = await openEmbed(page, { ...domainRequest, displayName: 'accounts.google.com' });
    await expect(frame.getByTestId('present-host')).toHaveText(SITE_HOST);
    await expect(frame.getByRole('heading', { level: 1 })).toHaveText(SITE_HOST);
    await expect(frame.getByTestId('present-display-name')).toHaveText('accounts.google.com');
    const hostSize = await frame.getByTestId('present-host').evaluate((el) => parseFloat(getComputedStyle(el).fontSize));
    const nameSize = await frame.getByTestId('present-display-name').evaluate((el) => parseFloat(getComputedStyle(el).fontSize));
    expect(hostSize).toBeGreaterThan(nameSize);
  });

  test('the owner of the site opens it as its owner with no read of saved emails', async ({ page }) => {
    const api = await mockApi(page, { replies: { sign: OWNER_RESULT } });
    const frame = await openEmbed(page, { requirements: [], ownerHint: OWNER_HINT }, OWNER_CHALLENGE);
    await expect(frame.getByText('You own this site. OpenKey opens it without sharing any email.')).toBeVisible();
    await press(frame, frame.getByRole('button', { name: 'Open as owner' }));
    await expect.poll(() => response(page)).toMatchObject({ success: true, result: OWNER_RESULT });
    expect(api.paths()).toEqual(['offer', 'sign']);
    expect(api.calls[0]!.body).toEqual({ audience: SITE_HOST });
    expect(api.calls[1]!.body).toEqual({ intentId: 'intent-1', challenge: OWNER_CHALLENGE });
  });

  test('an owner hint for another account with nothing else asked: the request ends at Close', async ({ page }) => {
    const otherHint = createHash('sha256').update('someone else').digest('base64url');
    const api = await mockApi(page);
    const frame = await openEmbed(page, { requirements: [], ownerHint: otherHint });
    await expect(frame.getByTestId('present-not-owner')).toHaveText('Only the owner can open this site here.');
    expect(api.paths()).toEqual([]);
    await page.waitForTimeout(600);
    expect(await ofType(page, 'openkey:close')).toEqual([]);
    await press(frame, frame.getByRole('button', { name: 'Close' }));
    await expect.poll(() => ofType(page, 'openkey:close')).toHaveLength(1);
  });

  test('saved emails only and none saved: the site hears nothing until the user closes', async ({ page }) => {
    await mockApi(page, { replies: { prepare: prepared([]) } });
    const frame = await openEmbed(page, { ...domainRequest, allowAcquire: false });
    await expect(frame.getByTestId('present-none')).toHaveText("You don't have a saved email this site accepts.");
    await page.waitForTimeout(1500);
    expect((await received(page)).map((m) => m.type)).toEqual(['openkey:loading', 'openkey:ready', 'openkey:resize']);
    await press(frame, frame.getByRole('button', { name: 'Close' }));
    await expect.poll(async () => (await received(page)).map((m) => m.type)).toEqual(['openkey:loading', 'openkey:ready', 'openkey:resize', 'openkey:close']);
  });

  test('an account that signs with its own wallet: Continue names the account for the site, Cancel ends silently', async ({ page }) => {
    const api = await mockApi(page, { keys: [EXTERNAL_KEY] });
    const frame = await openEmbed(page, { ...domainRequest, keyId: 'wallet-1' });
    await press(frame, frame.getByRole('button', { name: 'Continue as 0x5a…ed' }));
    await expect.poll(() => response(page)).toEqual({
      type: 'openkey:present-credential:response', success: false,
      error: { code: 'EXTERNAL_WALLET_UNSUPPORTED', accountDid: ACCOUNT_DID, keyId: 'wallet-1' }, requestId: 'r1', protocolVersion: 1,
    });
    expect(api.paths()).toEqual([]);

    const second = await page.context().browser()!.newContext();
    const tab = await second.newPage();
    await mockApi(tab, { keys: [EXTERNAL_KEY] });
    const frame2 = await openEmbed(tab, { ...domainRequest, keyId: 'wallet-1' });
    await expect(frame2.getByRole('button', { name: /^Continue as / })).toBeVisible();
    await press(frame2, frame2.getByRole('button', { name: 'Cancel' }));
    await expect.poll(async () => (await received(tab)).map((m) => m.type)).toEqual(['openkey:loading', 'openkey:ready', 'openkey:resize', 'openkey:close']);
    await second.close();
  });

  test('first time: verify the email, save it to TinyCloud and share only the domain', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([]) } });
    const frame = await openEmbed(page, domainRequest);
    const email = frame.getByTestId('present-email');
    await email.fill('alex@acme.com');
    await expect(frame.getByTestId('present-consent')).toHaveText(
      "We'll email you a code. Then OpenKey saves alex@acme.com to your TinyCloud and shares only @acme.com with this site.",
    );
    await expect(frame.getByTestId('present-setup-link')).toHaveCount(0);
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByText('We sent an 8-digit code to alex@acme.com.')).toBeVisible();
    await frame.getByTestId('present-code').pressSequentially('12345678');
    await expect.poll(() => response(page)).toMatchObject({ success: true, result: HELD_RESULT });
    expect(api.paths()).toEqual(['prepare', 'acquire-start', 'acquire-complete', 'sign']);
    expect(api.calls[1]!.body).toEqual({ intentId: 'intent-1', email: 'alex@acme.com' });
    expect(api.calls[2]!.body).toEqual({ intentId: 'intent-1', code: '12345678' });
    expect(api.calls[3]!.body).toEqual({ intentId: 'intent-1', challenge: HELD_CHALLENGE });
  });

  test('an account whose TinyCloud is not set up shares for this visit, with a link to finish the setup', async ({ page }) => {
    await mockApi(page, { replies: { prepare: prepared([], 'present-once', true), 'acquire-start': { passkey: NO_PASSKEY, savePlan: 'present-once', needsSetup: true } } });
    const frame = await openEmbed(page, domainRequest);
    await frame.getByTestId('present-email').fill('alex@acme.com');
    await expect(frame.getByTestId('present-consent')).toContainText(
      "We'll email you a code. Then OpenKey shares only @acme.com with this site, for this visit. It won't be saved to your TinyCloud.",
    );
    const link = frame.getByTestId('present-setup-link');
    await expect(link).toHaveText('Finish setting up your TinyCloud');
    await expect(link).toHaveAttribute('target', '_blank');
    await expect(link).toHaveAttribute('rel', /noopener/);
    await expect(link).toHaveAttribute('href', 'https://tinycloud.one/?finish-setup=registry');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByTestId('present-code')).toBeVisible();
    await press(frame, frame.getByRole('button', { name: 'Change email' }));
    await expect(frame.getByTestId('present-setup-link')).toBeVisible();
  });

  test('a TinyCloud that is set up but shares for this visit shows no setup link', async ({ page }) => {
    await mockApi(page, { replies: { prepare: prepared([], 'present-once', false), 'acquire-start': { passkey: NO_PASSKEY, savePlan: 'present-once', needsSetup: false } } });
    const frame = await openEmbed(page, domainRequest);
    await frame.getByTestId('present-email').fill('alex@acme.com');
    await expect(frame.getByTestId('present-consent')).toHaveText(
      "We'll email you a code. Then OpenKey shares only @acme.com with this site, for this visit. It won't be saved to your TinyCloud.",
    );
    await expect(frame.getByTestId('present-setup-link')).toHaveCount(0);
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByTestId('present-code')).toBeVisible();
    await press(frame, frame.getByRole('button', { name: 'Change email' }));
    await expect(frame.getByTestId('present-consent')).toContainText('for this visit');
    await expect(frame.getByTestId('present-setup-link')).toHaveCount(0);
  });

  test('a save that does not go through still shares for this visit, and says so once the share is signed', async ({ page }) => {
    let release: () => void = () => {};
    const signed = new Promise<void>((resolve) => { release = resolve; });
    const api = await mockApi(page, {
      replies: { prepare: prepared([]), 'acquire-complete': { acquiredAndSaved: false, savePromised: true } },
      hold: { sign: signed },
    });
    const frame = await openEmbed(page, domainRequest);
    await frame.getByTestId('present-email').fill('alex@acme.com');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await frame.getByTestId('present-code').fill('12345678');
    await expect.poll(() => api.paths()).toEqual(['prepare', 'acquire-start', 'acquire-complete', 'sign']);
    await expect(frame.getByText('Sharing…')).toBeVisible();
    await page.waitForTimeout(500);
    await expect(frame.getByTestId('present-not-saved')).toHaveCount(0);
    release();
    const notSaved = frame.getByTestId('present-not-saved');
    await expect(notSaved).toHaveText("Shared for this visit — couldn't save to your TinyCloud right now.");
    await expect(notSaved).toHaveAttribute('role', 'status');
    await expect(frame.getByText('Sharing…')).toHaveCount(0);
    expect(await response(page)).toBeUndefined();
    await expect.poll(() => response(page)).toMatchObject({ success: true, result: HELD_RESULT });
  });

  test('a save that does not go through and a share that is refused: no not-saved line, the refusal shows', async ({ page }) => {
    await mockApi(page, {
      replies: {
        prepare: prepared([]),
        'acquire-complete': { acquiredAndSaved: false, savePromised: true },
        sign: { status: 410, body: { error: 'This request ended. Start again from the site.', code: 'request_ended' } },
      },
    });
    const frame = await openEmbed(page, domainRequest);
    await frame.getByTestId('present-email').fill('alex@acme.com');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await frame.getByTestId('present-code').fill('12345678');
    await expect(frame.getByTestId('present-problem')).toHaveText('This request ended. Start again from the site.');
    await page.waitForTimeout(1800);
    await expect(frame.getByTestId('present-not-saved')).toHaveCount(0);
    await expect(frame.getByText("couldn't save to your TinyCloud")).toHaveCount(0);
    expect(await response(page)).toBeUndefined();
  });

  test('an email at another domain is refused before any code is sent', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([]) } });
    const frame = await openEmbed(page, domainRequest);
    await frame.getByTestId('present-email').fill('alex@other.com');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByTestId('present-problem')).toHaveText('Use an email address at @acme.com.');
    expect(api.paths()).toEqual(['prepare']);
  });

  test('a pasted code loses spaces and hyphens and goes in at 8 digits; Change email and Send a new code', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([]) } });
    const frame = await openEmbed(page, { ...domainRequest, emailHint: 'alex@acme.com' });
    await expect(frame.getByTestId('present-email')).toHaveValue('alex@acme.com');
    await page.waitForTimeout(600);
    expect(api.paths()).toEqual(['prepare']);
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByTestId('present-code')).toBeVisible();

    await press(frame, frame.getByRole('button', { name: 'Send a new code' }));
    await expect(frame.getByText('We sent a new code.')).toBeVisible();
    expect(api.paths()).toEqual(['prepare', 'acquire-start', 'acquire-start']);

    await press(frame, frame.getByRole('button', { name: 'Change email' }));
    await expect(frame.getByTestId('present-email')).toHaveValue('alex@acme.com');
    await frame.getByTestId('present-email').fill('sam@acme.com');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByText('We sent an 8-digit code to sam@acme.com.')).toBeVisible();

    await frame.getByTestId('present-code').evaluate((input) => {
      const data = new DataTransfer();
      data.setData('text/plain', ' 1234-5678 ');
      input.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
    });
    await expect.poll(() => response(page)).toMatchObject({ success: true });
    expect(api.paths()).toEqual(['prepare', 'acquire-start', 'acquire-start', 'acquire-start', 'acquire-complete', 'sign']);
    expect(api.calls[3]!.body).toEqual({ intentId: 'intent-1', email: 'sam@acme.com' });
    expect(api.calls[4]!.body).toEqual({ intentId: 'intent-1', code: '12345678' });
  });

  test('an account with only a wallet, asked with no key id or one it does not hold, continues as that wallet', async ({ page }) => {
    const api = await mockApi(page, { keys: [EXTERNAL_KEY] });
    const frame = await openEmbed(page, domainRequest);
    await expect(frame.getByTestId('present-credential')).toHaveAttribute('data-screen', 'external');
    await press(frame, frame.getByRole('button', { name: 'Continue as 0x5a…ed' }));
    await expect.poll(() => response(page)).toMatchObject({
      success: false, error: { code: 'EXTERNAL_WALLET_UNSUPPORTED', accountDid: ACCOUNT_DID, keyId: 'wallet-1' },
    });
    expect(api.paths()).toEqual([]);

    const second = await page.context().browser()!.newContext();
    const tab = await second.newPage();
    await mockApi(tab, { keys: [EXTERNAL_KEY] });
    const frame2 = await openEmbed(tab, { ...domainRequest, keyId: 'key-not-held' });
    await expect(frame2.getByRole('button', { name: 'Continue as 0x5a…ed' })).toBeVisible();
    await expect(frame2.getByText('This OpenKey account has no key to use here.')).toHaveCount(0);
    await second.close();
  });

  test('the site is asked for its challenge for the account and key OpenKey prepared', async ({ page }) => {
    const other = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
    const otherDid = `did:pkh:eip155:1:${other}`;
    const result = { ...HELD_RESULT, accountDid: otherDid, keyId: 'key-2' };
    await mockApi(page, { replies: { prepare: { ...prepared([NEWER]), keyId: 'key-2', accountDid: otherDid }, sign: result } });
    const frame = await openEmbed(page, domainRequest);
    await press(frame, frame.getByRole('button', { name: 'Share and continue', exact: true }));
    await expect.poll(() => response(page)).toMatchObject({ success: true, result });
    expect(await ofType(page, 'openkey:present-credential:challenge-request')).toEqual([
      { type: 'openkey:present-credential:challenge-request', accountDid: otherDid, keyId: 'key-2', requestId: 'r1', protocolVersion: 1 },
    ]);
  });

  test('an issuer OpenKey does not accept is refused before anything is looked up', async ({ page }) => {
    const api = await mockApi(page);
    const frame = await openEmbed(page, { requirements: [{ ...DOMAIN_RULE, acceptedIssuers: [{ issuerDid: 'did:web:issuer.example' }] }] });
    await expect.poll(() => response(page)).toMatchObject({ success: false, error: { code: 'ISSUER_NOT_ALLOWED' } });
    await expect(frame.getByText("This site's request can't be shown.")).toBeVisible();
    await expect(frame.getByRole('button', { name: 'Share and continue', exact: true })).toHaveCount(0);
    await page.waitForTimeout(500);
    expect(api.paths()).toEqual([]);
  });

  test('a share the passkey setting turns back names Share and continue, the button on screen', async ({ page }) => {
    await mockApi(page, {
      replies: {
        sign: {
          status: 403,
          body: { error: 'This approval needs your passkey. Tap Approve to try again.', code: 'passkey_approval_required', passkey: NO_PASSKEY },
        },
      },
    });
    const frame = await openEmbed(page, domainRequest);
    await press(frame, frame.getByRole('button', { name: 'Share and continue', exact: true }));
    await expect(frame.getByTestId('present-problem')).toHaveText('This needs your passkey. Tap Share and continue to try again.');
    await expect(frame.getByTestId('present-credential')).toHaveAttribute('data-screen', 'confirm');
    await expect(frame.getByText(/Approve/)).toHaveCount(0);
    expect(await response(page)).toBeUndefined();
  });

  test('a passkey the setting asks for, on a browser without passkeys: the line says where to confirm, and Close is the only button', async ({ page }) => {
    await withoutPasskeys(page);
    const api = await mockApi(page, { replies: { prepare: { ...prepared([NEWER]), passkey: PASSKEY_NEEDED } } });
    const frame = await openEmbed(page, domainRequest);
    await expect(frame.getByTestId('present-passkeys-unavailable')).toHaveText(
      `This browser can't use passkeys. Open ${SITE_HOST} in a browser that supports passkeys to confirm.`,
    );
    await expect(frame.getByRole('button', { name: 'Share and continue', exact: true })).toHaveCount(0);
    await expect(frame.getByRole('button')).toHaveText(['Close']);
    await expect(frame.getByText("OpenKey couldn't finish this. Close this and try again from the site.")).toHaveCount(0);
    await press(frame, frame.getByRole('button', { name: 'Close' }));
    await expect.poll(async () => (await ofType(page, 'openkey:close')).length).toBe(1);
    expect(api.paths()).toEqual(['prepare']);
    expect(await response(page)).toBeUndefined();
  });

  test('a passkey the setting asks for before a code, on a browser without passkeys: the code screen offers only Close', async ({ page }) => {
    const api = await mockApi(page, {
      replies: { prepare: prepared([]), 'acquire-start': { passkey: PASSKEY_NEEDED, savePlan: 'registered', needsSetup: false } },
    });
    await withoutPasskeys(page);
    const frame = await openEmbed(page, { ...domainRequest, emailHint: 'alex@acme.com' });
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByTestId('present-passkeys-unavailable')).toHaveText(
      `This browser can't use passkeys. Open ${SITE_HOST} in a browser that supports passkeys to confirm.`,
    );
    await expect(frame.getByTestId('present-code')).toBeDisabled();
    await expect(frame.getByRole('button', { name: 'Verify', exact: true })).toHaveCount(0);
    await expect(frame.getByRole('button', { name: 'Close' })).toBeVisible();
    expect(api.paths()).toEqual(['prepare', 'acquire-start']);
  });

  test('a browser that turns the passkey down as unsupported: the same line and Close, with no retry', async ({ page }) => {
    await page.context().addInitScript(() => {
      Object.defineProperty(navigator.credentials, 'get', {
        configurable: true,
        value: () => Promise.reject(new DOMException('Passkeys are not supported here.', 'NotSupportedError')),
      });
    });
    const api = await mockApi(page, { replies: { prepare: { ...prepared([NEWER]), passkey: PASSKEY_NEEDED } } });
    const frame = await openEmbed(page, domainRequest);
    await press(frame, frame.getByRole('button', { name: 'Share and continue', exact: true }));
    await expect(frame.getByTestId('present-passkeys-unavailable')).toHaveText(
      `This browser can't use passkeys. Open ${SITE_HOST} in a browser that supports passkeys to confirm.`,
    );
    await expect(frame.getByRole('button')).toHaveText(['Close']);
    await expect(frame.getByText("OpenKey couldn't finish this. Close this and try again from the site.")).toHaveCount(0);
    expect(api.paths()).toEqual(['prepare']);
    expect(await ofType(page, 'openkey:present-credential:challenge-request')).toEqual([]);
  });

  test('Cancel ends the request silently', async ({ page }) => {
    const api = await mockApi(page);
    const frame = await openEmbed(page, domainRequest);
    await press(frame, frame.getByRole('button', { name: 'Cancel' }));
    await expect.poll(async () => (await received(page)).map((m) => m.type)).toEqual(['openkey:loading', 'openkey:ready', 'openkey:resize', 'openkey:close']);
    expect(api.paths()).toEqual(['prepare']);
  });

  const gated: Array<{ name: string; button: string | RegExp; keys?: unknown[]; replies?: Replies; request: Message }> = [
    { name: 'Share and continue', button: 'Share and continue', request: domainRequest },
    { name: 'the owner button', button: 'Open as owner', request: { requirements: [], ownerHint: OWNER_HINT } },
    { name: 'the wallet button', button: /^Continue as /, keys: [EXTERNAL_KEY], request: { ...domainRequest, keyId: 'wallet-1' } },
    { name: 'Send code', button: 'Send code', replies: { prepare: prepared([]) }, request: { ...domainRequest, emailHint: 'alex@acme.com' } },
  ];
  for (const each of gated) {
    test(`${each.name} acts only after 500 ms in plain view`, async ({ page }) => {
      const api = await mockApi(page, { keys: each.keys, replies: each.replies });
      const frame = await openEmbed(page, each.request);
      const button = frame.getByRole('button', { name: each.button, exact: typeof each.button === 'string' });
      await expect(button).toBeVisible();
      await expect(button).toBeDisabled();
      expect(await button.evaluate((el) => getComputedStyle(el).opacity)).toBe('1');
      const before = api.calls.length;
      await coverButton(page, button);
      await page.waitForTimeout(1200);
      await expect(button).toBeDisabled();
      await page.evaluate(() => document.getElementById('overlay')!.remove());
      await expect(button).toBeEnabled({ timeout: 5_000 });
      expect(api.calls.length).toBe(before);
      expect(await response(page)).toBeUndefined();
    });
  }

  test('a browser that cannot tell whether the buttons are in view asks the site for a window', async ({ page }) => {
    await page.context().addInitScript(() => {
      if (typeof IntersectionObserverEntry !== 'undefined') delete (IntersectionObserverEntry.prototype as unknown as { isVisible?: boolean }).isVisible;
    });
    await mockApi(page);
    const frame = await openEmbed(page, domainRequest);
    await expect.poll(async () => (await received(page)).map((m) => m.type))
      .toEqual(['openkey:loading', 'openkey:ready', 'openkey:resize', 'openkey:present-credential:reopen']);
    await expect(frame.getByText('Continue in a new window to confirm.')).toBeVisible();
    const confirm = frame.getByRole('button', { name: 'Share and continue', exact: true });
    await expect(confirm).toBeVisible();
    await page.waitForTimeout(1000);
    await expect(confirm).toBeDisabled();
  });

  test('a browser that cannot tell whether the buttons are in view, where no window can open, says to open the site in a browser', async ({ page }) => {
    await page.context().addInitScript(() => {
      if (typeof IntersectionObserverEntry !== 'undefined') delete (IntersectionObserverEntry.prototype as unknown as { isVisible?: boolean }).isVisible;
    });
    await mockApi(page);
    const frame = await openEmbed(page, domainRequest, HELD_CHALLENGE, '&newWindow=false');
    await expect(frame.getByTestId('present-open-in-browser')).toHaveText(`Open ${SITE_HOST} in a browser to confirm.`);
    await expect(frame.getByText('Continue in a new window to confirm.')).toHaveCount(0);
    await expect(frame.getByRole('button')).toHaveText(['Close']);
    await press(frame, frame.getByRole('button', { name: 'Close' }));
    await expect.poll(async () => (await ofType(page, 'openkey:close')).length).toBe(1);
  });

  test('a request from a page that is not https is refused', async ({ page }) => {
    await mockApi(page);
    const plainHttpSite = 'http://shop.example.test';
    await page.route(`${plainHttpSite}/**`, (route) => route.fulfill({
      status: 200, contentType: 'text/html',
      body: sitePage('embed', HELD_CHALLENGE).replaceAll(encodeURIComponent(SITE), encodeURIComponent(plainHttpSite)),
    }));
    await page.goto(`${plainHttpSite}/`);
    await expect.poll(async () => (await ofType(page, 'openkey:ready')).length).toBe(1);
    await send(page, presentRequest(domainRequest));
    await expect.poll(() => response(page)).toMatchObject({ success: false, error: { code: 'INVALID_ORIGIN' } });
    const frame = page.frameLocator('#w');
    await expect(frame.getByText("This site's request can't be shown.")).toBeVisible();
    await press(frame, frame.getByRole('button', { name: 'Close' }));
    await expect.poll(async () => (await ofType(page, 'openkey:close')).length).toBe(1);
  });

  test('a request that does not follow the protocol is refused', async ({ page }) => {
    const api = await mockApi(page);
    const frame = await openEmbed(page, { requirements: [] });
    await expect.poll(() => response(page)).toMatchObject({ success: false, error: { code: 'INVALID_REQUEST' } });
    await expect(frame.getByText("This site's request can't be shown.")).toBeVisible();
    await send(page, presentRequest(domainRequest));
    await page.waitForTimeout(500);
    expect((await ofType(page, 'openkey:present-credential:response')).length).toBe(1);
    expect(api.paths()).toEqual([]);
  });
});

test.describe('in a window', () => {
  test('a returning visitor confirms in the window and the site gets the result', async ({ page }) => {
    const api = await mockApi(page, { signedIn: true });
    await serveSite(page, 'window', HELD_CHALLENGE);
    const [popup] = await Promise.all([
      page.waitForEvent('popup'),
      page.evaluate(() => (window as unknown as { openWidget: () => void }).openWidget()),
    ]);
    await expect.poll(async () => (await ofType(page, 'openkey:ready')).length).toBeGreaterThanOrEqual(1);
    expect(await ofType(page, 'openkey:resize')).toEqual([]);
    await send(page, presentRequest(domainRequest));
    await expect(popup.getByTestId('present-rows')).toContainText('@acme.com');
    await popup.getByRole('button', { name: 'Share and continue', exact: true }).click();
    await expect.poll(() => response(page)).toMatchObject({ success: true, result: HELD_RESULT });
    expect(api.paths()).toEqual(['prepare', 'sign']);
  });
});

test.describe('layout and input regressions', () => {
  test('multi-email exactEmail picker fits at 460px with no scroll and supports click and arrow keys', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([OLDER, NEWER]) } });
    const frame = await openEmbed(page, { requirements: [EXACT_RULE] });
    await expect(frame.getByTestId('present-picker')).toBeVisible();
    await expect(frame.getByRole('group', { name: 'Choose an email to share' })).toBeVisible();
    await expect(frame.getByRole('radio')).toHaveCount(2);
    const overflow = await frame.getByTestId('present-body').evaluate((el) => el.scrollHeight > el.clientHeight);
    expect(overflow).toBe(false);

    const radios = frame.getByRole('radio');
    await expect(radios.nth(0)).toBeChecked();
    await radios.nth(0).focus();
    await page.keyboard.press('ArrowDown');
    await expect(radios.nth(1)).toBeChecked();
    await expect(frame.getByTestId('present-rows')).toContainText('alex@acme.com');
    await press(frame, frame.getByRole('button', { name: 'Share and continue', exact: true }));
    await expect.poll(() => api.paths()).toEqual(['prepare', 'sign']);
    expect(api.calls[1]!.body).toMatchObject({ recordId: 'r-old' });
  });

  test('Use a different email then Back returns to confirm with the earlier selected email preserved', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([OLDER, NEWER]) } });
    const frame = await openEmbed(page, { requirements: [EXACT_RULE] });
    const radios = frame.getByRole('radio');
    await expect(radios.nth(0)).toBeChecked();
    await press(frame, frame.locator('label', { hasText: 'alex@acme.com' }));
    await expect(radios.nth(1)).toBeChecked();

    await press(frame, frame.getByRole('button', { name: 'Use a different email' }));
    await expect(frame.getByTestId('present-credential')).toHaveAttribute('data-screen', 'verify');
    await expect(frame.getByRole('button', { name: 'Back', exact: true })).toBeVisible();

    await press(frame, frame.getByRole('button', { name: 'Back', exact: true }));
    await expect(frame.getByTestId('present-credential')).toHaveAttribute('data-screen', 'confirm');
    await expect(radios.nth(1)).toBeChecked();
    expect(api.paths()).toEqual(['prepare']);
  });

  test('code input strips non-digit prefixes like "Code: 1234-5678" on paste and submits', async ({ page }) => {
    const api = await mockApi(page, { replies: { prepare: prepared([]) } });
    const frame = await openEmbed(page, { ...domainRequest, emailHint: 'alex@acme.com' });
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    const codeInput = frame.getByTestId('present-code');
    await expect(codeInput).toBeVisible();
    await codeInput.pressSequentially('48');
    await codeInput.evaluate((input) => {
      const data = new DataTransfer();
      data.setData('text/plain', 'hello');
      input.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
    });
    await expect(codeInput).toHaveValue('48');
    await codeInput.evaluate((input) => {
      const data = new DataTransfer();
      data.setData('text/plain', 'Code: 1234-5678');
      input.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
    });
    await expect.poll(() => response(page)).toMatchObject({ success: true });
    expect(api.calls[2]!.body).toEqual({ intentId: 'intent-1', code: '12345678' });
  });

  test('email and code errors wire aria-invalid and aria-describedby to present-problem', async ({ page }) => {
    await mockApi(page, {
      replies: {
        prepare: prepared([]),
        'acquire-complete': { status: 400, body: { error: 'That code did not match. Try again.', code: 'code_rejected' } },
      },
    });
    const frame = await openEmbed(page, domainRequest);
    const emailInput = frame.getByTestId('present-email');
    await expect(emailInput).toHaveAttribute('aria-describedby', 'present-email-help');
    await emailInput.fill('alex@other.com');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByTestId('present-problem')).toHaveCount(1);
    await expect(frame.getByTestId('present-problem')).toHaveText('Use an email address at @acme.com.');
    await expect(frame.getByText('Accepts @acme.com')).toBeVisible();
    await expect(emailInput).toHaveAttribute('aria-invalid', 'true');
    await expect(emailInput).toHaveAttribute('aria-describedby', 'present-email-help present-problem');

    await emailInput.fill('alex@acme.com');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    const codeInput = frame.getByTestId('present-code');
    await expect(codeInput).toHaveAttribute('aria-describedby', 'present-code-help');
    await codeInput.pressSequentially('12345678');
    await expect(frame.getByTestId('present-problem')).toHaveText('That code did not match. Try again.');
    await expect(codeInput).toHaveAttribute('aria-invalid', 'true');
    await expect(codeInput).toHaveAttribute('aria-describedby', 'present-code-help present-problem');
  });

  test('390px mobile viewport: no horizontal overflow and long external wallet label wraps cleanly', async ({ page }) => {
    const longSite = 'https://ponyfarm-efm-2027.example.test';
    const longHost = 'ponyfarm-efm-2027.example.test';
    await page.setViewportSize({ width: 390, height: 844 });
    await mockApi(page, { keys: [EXTERNAL_KEY] });
    await page.route(`${longSite}/**`, (route) => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: sitePage('embed', HELD_CHALLENGE)
        .replaceAll(encodeURIComponent(SITE), encodeURIComponent(longSite))
        .replace('width:420px;height:400px', 'width:100%;height:400px'),
    }));
    await page.goto(`${longSite}/`);
    await expect.poll(async () => (await ofType(page, 'openkey:ready')).length).toBe(1);
    await send(page, presentRequest({ ...domainRequest, keyId: 'wallet-1', displayName: 'PonyFarm EFM application' }));
    const frame = page.frameLocator('#w');
    const button = frame.getByRole('button', { name: 'Continue as 0x5a…ed' });
    await expect(button).toBeVisible();
    const rootOverflow = await frame.getByTestId('present-credential').evaluate((el) => el.scrollWidth > el.clientWidth);
    expect(rootOverflow).toBe(false);
    const bodyOverflow = await frame.getByTestId('present-body').evaluate((el) => el.scrollWidth > el.clientWidth);
    expect(bodyOverflow).toBe(false);
    const buttonClipped = await button.evaluate((el) => el.scrollHeight > el.clientHeight || el.scrollWidth > el.clientWidth);
    expect(buttonClipped).toBe(false);
    expect(await button.evaluate((el) => getComputedStyle(el).opacity)).toBe('1');
  });

  test('TermsGate scrolls inside present-body at 460px height so Agree and continue stays reachable', async ({ page }) => {
    await page.context().addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
    await page.context().route('**/api/**', async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      if (request.method() === 'OPTIONS') return route.fulfill({ status: 204 });
      if (path === '/api/auth/get-session') {
        return json(route, {
          session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() },
          user: { id: 'u', email: 'owner@example.test', name: 'Owner' },
        });
      }
      if (path === '/api/account/terms') {
        return json(route, {
          ...TERMS_ACCEPTED,
          requiresAcceptance: true,
          previouslyAccepted: false,
        });
      }
      return json(route, { keys: [MANAGED_KEY] });
    });
    const frame = await openEmbed(page, domainRequest);
    const agree = frame.getByTestId('terms-agree');
    await expect(agree).toBeAttached();
    await agree.scrollIntoViewIfNeeded();
    await expect(agree).toBeVisible();
  });

  test('verify present-once with setup link fits at 460px on 390px mobile without clipping', async ({ page }) => {
    const longSite = 'https://ponyfarm-efm-2027.example.test';
    await page.setViewportSize({ width: 390, height: 844 });
    await mockApi(page, { replies: { prepare: prepared([], 'present-once', true) } });
    await page.route(`${longSite}/**`, (route) => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: sitePage('embed', HELD_CHALLENGE)
        .replaceAll(encodeURIComponent(SITE), encodeURIComponent(longSite))
        .replace('width:420px;height:400px', 'width:100%;height:400px'),
    }));
    await page.goto(`${longSite}/`);
    await expect.poll(async () => (await ofType(page, 'openkey:ready')).length).toBe(1);
    await send(page, presentRequest({
      requirements: [{ ...DOMAIN_RULE, domains: ['tinycloud.xyz'] }],
      emailHint: 'alex@tinycloud.xyz',
      displayName: 'PonyFarm EFM application',
    }));
    const frame = page.frameLocator('#w');
    await expect(frame.getByTestId('present-setup-link')).toBeVisible();
    const bodyScrolls = await frame.getByTestId('present-body').evaluate((el) => el.scrollHeight > el.clientHeight);
    expect(bodyScrolls).toBe(false);
  });

  test('fullest verify screen (domain rule + present-once + setup link + inline error + Back) fits at 390x844 without scrolling', async ({ page }) => {
    const longSite = 'https://ponyfarm-efm-2027.example.test';
    await page.setViewportSize({ width: 390, height: 844 });
    await mockApi(page, { replies: { prepare: prepared([NEWER], 'present-once', true) } });
    await page.route(`${longSite}/**`, (route) => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: sitePage('embed', HELD_CHALLENGE)
        .replaceAll(encodeURIComponent(SITE), encodeURIComponent(longSite))
        .replace('width:420px;height:400px', 'width:100%;height:400px'),
    }));
    await page.goto(`${longSite}/`);
    await expect.poll(async () => (await ofType(page, 'openkey:ready')).length).toBe(1);
    // Navigate from confirm -> verify to surface the Back button on verify.
    await send(page, presentRequest({
      requirements: [EXACT_RULE],
      displayName: 'PonyFarm EFM application',
    }));
    const frame = page.frameLocator('#w');
    await expect(frame.getByTestId('present-credential')).toHaveAttribute('data-screen', 'confirm');
    await press(frame, frame.getByRole('button', { name: 'Use a different email' }));
    await expect(frame.getByRole('button', { name: 'Back', exact: true })).toBeVisible();
    await expect(frame.getByTestId('present-setup-link')).toBeVisible();
    await frame.getByTestId('present-email').fill('not-an-email');
    await press(frame, frame.getByRole('button', { name: 'Send code' }));
    await expect(frame.getByTestId('present-problem')).toHaveText('Enter a valid email address.');
    // Confirm -> verify with Back button + setup link + inline error on 390px mobile fits without scrolling.
    const exactMetrics = await frame.getByTestId('present-body').evaluate((el) => ({
      scrollHeight: el.scrollHeight,
      clientHeight: el.clientHeight,
    }));
    expect(exactMetrics.scrollHeight, JSON.stringify(exactMetrics)).toBeLessThanOrEqual(exactMetrics.clientHeight);
    // Also verify the fullest domain-rule screen (domain rule + present-once + setup link + inline error) in a clean context.
    const domainContext = await page.context().browser()!.newContext({ viewport: { width: 390, height: 844 } });
    const domainPage = await domainContext.newPage();
    await mockApi(domainPage, { replies: { prepare: prepared([], 'present-once', true) } });
    await domainPage.route(`${longSite}/**`, (route) => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: sitePage('embed', HELD_CHALLENGE)
        .replaceAll(encodeURIComponent(SITE), encodeURIComponent(longSite))
        .replace('width:420px;height:400px', 'width:100%;height:400px'),
    }));
    await domainPage.goto(`${longSite}/`);
    await expect.poll(async () => (await ofType(domainPage, 'openkey:ready')).length).toBe(1);
    await send(domainPage, presentRequest({
      requirements: [{ ...DOMAIN_RULE, domains: ['tinycloud.xyz'] }],
      displayName: 'PonyFarm EFM application',
    }));
    const domainFrame = domainPage.frameLocator('#w');
    await domainFrame.getByTestId('present-email').fill('alex@example.com');
    await press(domainFrame, domainFrame.getByRole('button', { name: 'Send code' }));
    await expect(domainFrame.getByTestId('present-problem')).toHaveText('Use an email address at @tinycloud.xyz.');
    await expect(domainFrame.getByText('Accepts @tinycloud.xyz')).toBeVisible();
    await expect(domainFrame.getByTestId('present-setup-link')).toBeVisible();
    const metrics = await domainFrame.getByTestId('present-body').evaluate((el) => ({
      scrollHeight: el.scrollHeight,
      clientHeight: el.clientHeight,
    }));
    expect(metrics.scrollHeight, JSON.stringify(metrics)).toBeLessThanOrEqual(metrics.clientHeight);
    await domainContext.close();
  });
});
