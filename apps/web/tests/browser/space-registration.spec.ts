import { test, expect, type Page, type Route } from '@playwright/test';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { HOST, ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const address = '0x1234567890123456789012345678901234567890';
const TINYCLOUD_NODE = 'https://node.tinycloud.xyz';
const TINYCLOUD_DID = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
const OWN_NODE = 'https://storage.myserver.example';
const OWN_DID = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
const key = {
  id: 'selected-key',
  address,
  publicKey: '0x02',
  keyIndex: 0,
  label: 'Selected',
  keyType: 'MANAGED',
  createdAt: '2026-01-01T00:00:00Z',
  isPrimary: true,
};
const credentialId = randomBytes(16);

type HostWindow = Window & { spaceWindow: Window; received: unknown[] };

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

async function addPasskey(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  await cdp.send('WebAuthn.addCredential', {
    authenticatorId,
    credential: {
      credentialId: credentialId.toString('base64'),
      isResidentCredential: true,
      rpId: 'localhost',
      privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      userHandle: Buffer.from('u').toString('base64'),
      signCount: 0,
    },
  });
}

type MockMode =
  | 'default-only'
  | 'multi-host'
  | 'multi-host-auto'
  | 'present'
  | 'auto-published'
  | 'auto-working'
  | 'auto-retry';

async function mockSpaceRegistrationApi(page: Page, mode: MockMode) {
  const calls = {
    prepare: [] as Record<string, unknown>[],
    passkey: [] as string[],
    approve: [] as Record<string, unknown>[],
    finish: [] as string[],
  };
  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-session', url: ORIGIN }]);
  await page.context().route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/auth/get-session') return json(route, { session: { id: 'test-session' }, user: { id: 'u', email: 'n@mail.com' } });
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') return json(route, { keys: [key] });
    if (path === '/api/keys/selected-key') return json(route, { key });

    const expiresAt = new Date(Date.now() + 300_000).toISOString();
    if (path === '/api/space-registration/prepare') {
      const body = request.postDataJSON() as Record<string, unknown>;
      calls.prepare.push(body);
      const spaceName = String(body.spaceName ?? 'notes');
      if (mode === 'present') {
        return json(route, { state: 'present' });
      }
      if (mode === 'auto-published') {
        return json(route, { state: 'published' });
      }
      if (mode === 'auto-working') {
        return json(route, { state: 'working', id: 'sr-auto' });
      }
      if (mode === 'auto-retry') {
        return json(route, {
          state: 'failed',
          id: 'sr-autoretry',
          code: 'space_registration_node_unavailable',
          error: "Your TinyCloud server isn't answering.",
          retry: true,
        });
      }
      if ((mode === 'multi-host' || mode === 'multi-host-auto') && !body.nodeDid) {
        return json(route, {
          state: 'choose_host',
          defaultOnly: false,
          spaceName,
          targetSequence: 3,
          hosts: [
            { nodeDid: TINYCLOUD_DID, nodeUrl: TINYCLOUD_NODE, hostname: 'node.tinycloud.xyz', placement: 'tinycloud', isDefault: true },
            { nodeDid: OWN_DID, nodeUrl: OWN_NODE, hostname: 'storage.myserver.example', placement: 'custom', isDefault: false },
          ],
          stepUp: 'passkey',
          ...(mode === 'multi-host-auto' ? { autoSignTinyCloud: true } : {}),
        });
      }
      if (mode === 'multi-host-auto' && body.nodeDid === TINYCLOUD_DID) {
        return json(route, { state: 'published' });
      }
      const chosenOwn = body.nodeDid === OWN_DID;
      return json(route, {
        state: 'ready',
        defaultOnly: mode === 'default-only',
        id: chosenOwn ? 'sr-own' : 'sr-default',
        spaceName,
        placement: chosenOwn ? 'custom' : 'tinycloud',
        nodeUrl: chosenOwn ? OWN_NODE : TINYCLOUD_NODE,
        nodeDid: chosenOwn ? OWN_DID : TINYCLOUD_DID,
        targetSequence: 3,
        expiresAt,
        stepUp: 'passkey',
      });
    }

    const step = /^\/api\/space-registration\/(sr-[a-z]+)\/(passkey|email-code|approve|finish)$/.exec(path);
    if (step) {
      const [, id, action] = step;
      if (action === 'passkey') {
        calls.passkey.push(id);
        return json(route, {
          stepUp: 'passkey',
          challengeToken: `token-${id}`,
          options: {
            challenge: randomBytes(32).toString('base64url'),
            rpId: 'localhost',
            userVerification: 'required',
            timeout: 60000,
            allowCredentials: [{ id: credentialId.toString('base64url'), type: 'public-key', transports: ['internal'] }],
          },
        });
      }
      if (action === 'approve') {
        calls.approve.push({ id, body: request.postDataJSON() });
        return json(route, { state: 'working' });
      }
      if (action === 'finish') {
        calls.finish.push(id);
        return json(route, { state: 'published' });
      }
    }
    return json(route, {});
  });
  return calls;
}

async function openSpaceRegisterPopup(
  page: Page,
  spaceName: string,
  viewport: { width: number; height: number },
  colorScheme: 'light' | 'dark' = 'light',
) {
  await page.emulateMedia({ colorScheme });
  await page.goto('/__parity_harness');
  await page.evaluate((targetSpace) => {
    const host = window as unknown as HostWindow;
    host.received = [];
    window.addEventListener('message', (event) => {
      if (event.origin !== location.origin || event.source !== host.spaceWindow) return;
      if (event.data?.type === 'openkey:ready') {
        host.spaceWindow.postMessage({
          type: 'openkey:space-register:request',
          requestId: 'sr-req-1',
          protocolVersion: 1,
          spaceName: targetSpace,
          keyId: 'selected-key',
        }, location.origin);
        return;
      }
      host.received.push(event.data);
    });
  }, spaceName);

  const opened = page.waitForEvent('popup');
  await page.evaluate(() => {
    const host = window as unknown as HostWindow;
    host.spaceWindow = window.open(`/widget/space-register?origin=${encodeURIComponent(location.origin)}`)!;
    const seen = new Set<string>();
    const watch = setInterval(() => {
      if (host.spaceWindow.closed) return clearInterval(watch);
      for (const heading of host.spaceWindow.document.querySelectorAll('h1')) {
        const text = heading.textContent?.trim() ?? '';
        if (seen.has(text)) continue;
        seen.add(text);
        host.received.push({ type: 'test:heading', text });
      }
    }, 4);
  });

  const popup = await opened;
  await popup.setViewportSize(viewport);
  await popup.emulateMedia({ colorScheme });
  await addPasskey(popup);
  return {
    popup,
    received: () => page.evaluate(() => (window as unknown as HostWindow).received),
    answers: () => page.evaluate(() =>
      ((window as unknown as HostWindow).received ?? []).filter(
        (msg: any) => msg?.type === 'openkey:space-register:response',
      ),
    ),
  };
}

test('/widget/space-register refuses framing via CSP frame-ancestors none', async ({ page }) => {
  const response = await page.request.get(`${ORIGIN}/widget/space-register`);
  expect(response.headers()['content-security-policy']).toBe("frame-ancestors 'none'");
});

test('default-only space registration: plain copy, Continue confirms with passkey, Cancel returns skipped, no raw JSON', async ({ page }) => {
  await mockSpaceRegistrationApi(page, 'default-only');

  const { popup, answers } = await openSpaceRegisterPopup(page, 'credentials', { width: 1280, height: 800 }, 'light');
  await expect(popup.getByRole('heading', { name: 'Set up your credentials space' })).toBeVisible();
  await expect(popup.getByTestId('space-register-body')).toHaveText(
    'One-time setup to add your credentials space to node.tinycloud.xyz.',
  );
  await expect(popup.getByTestId('space-register-space')).toHaveText('credentials');
  await expect(popup.getByTestId('space-register-server')).toHaveText('node.tinycloud.xyz');
  await expect(popup.getByTestId('space-register-requester')).toContainText('Requested by');
  await expect(popup.getByTestId('space-register-requester')).toContainText(HOST);
  await expect(popup.getByTestId('space-register-account')).toHaveText('0x1234…7890');
  await expect(popup.getByTestId('space-register-account')).toHaveAttribute('title', address);
  await expect(popup.getByTestId('space-register-approve')).toHaveText('Continue');
  await expect(popup.getByTestId('space-register-cancel')).toHaveText('Cancel');
  // Never show raw JSON/delegations to end users
  await expect(popup.locator('pre')).toHaveCount(0);

  // Switch viewport & dark scheme to confirm responsive dark-mode rendering
  await popup.setViewportSize({ width: 390, height: 844 });
  await popup.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
  await expect(popup.getByRole('heading', { name: 'Set up your credentials space' })).toBeVisible();
  await expect(popup.getByTestId('space-register-approve')).toBeVisible();

  await popup.getByTestId('space-register-approve').click();
  await expect.poll(answers).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'published' },
  ]);
});

test('multi-host space registration: host radio chooser renders badges cleanly and publishes selected custom server', async ({ page }) => {
  const calls = await mockSpaceRegistrationApi(page, 'multi-host');

  const { popup, answers } = await openSpaceRegisterPopup(page, 'notes', { width: 390, height: 844 }, 'light');
  await expect(popup.getByRole('heading', { name: 'Set up your notes space' })).toBeVisible();
  await expect(popup.getByTestId('space-register-body')).toHaveText(
    'Choose which TinyCloud server will host your notes space.',
  );

  const options = popup.getByTestId('space-register-host-option');
  await expect(options).toHaveCount(2);
  await expect(options.nth(0)).toContainText('node.tinycloud.xyz');
  await expect(options.nth(0)).toContainText('Default');
  await expect(options.nth(1)).toContainText('storage.myserver.example');
  await expect(options.nth(1)).toContainText('Your server');
  await expect(popup.locator('pre')).toHaveCount(0);

  // Select custom server
  await options.nth(1).click();
  await expect(options.nth(1)).toHaveAttribute('data-selected', 'true');
  await expect(options.nth(0)).toHaveAttribute('data-selected', 'false');

  await popup.setViewportSize({ width: 1280, height: 800 });
  await popup.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
  await expect(popup.getByRole('heading', { name: 'Set up your notes space' })).toBeVisible();
  await expect(options.nth(1)).toHaveAttribute('data-selected', 'true');

  await popup.getByTestId('space-register-approve').click();
  await expect.poll(answers).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'published' },
  ]);
  expect(calls.prepare[1]).toMatchObject({ spaceName: 'notes', nodeDid: OWN_DID });
});

test('Cancel resolves cleanly as skipped without trapping the owner', async ({ page }) => {
  await mockSpaceRegistrationApi(page, 'default-only');

  const { popup, answers } = await openSpaceRegisterPopup(page, 'notes', { width: 1280, height: 800 }, 'light');
  await expect(popup.getByRole('heading', { name: 'Set up your notes space' })).toBeVisible();
  await popup.getByTestId('space-register-cancel').click();
  await expect.poll(answers).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'skipped' },
  ]);
});

test('present response closes popup immediately with zero heading flash', async ({ page }) => {
  const calls = await mockSpaceRegistrationApi(page, 'present');

  const { popup, received } = await openSpaceRegisterPopup(page, 'notes', { width: 390, height: 844 }, 'light');
  if (!popup.isClosed()) await popup.waitForEvent('close');
  expect(calls.prepare).toHaveLength(1);
  expect(calls.approve).toHaveLength(0);
  await expect.poll(received).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'present' },
  ]);
});

test('auto-signed TinyCloud space closes popup immediately with zero heading flash and zero signature request', async ({ page }) => {
  const calls = await mockSpaceRegistrationApi(page, 'auto-published');

  const { popup, received } = await openSpaceRegisterPopup(page, 'credentials', { width: 390, height: 844 }, 'light');
  if (!popup.isClosed()) await popup.waitForEvent('close');
  expect(calls.prepare).toHaveLength(1);
  expect(calls.passkey).toHaveLength(0);
  expect(calls.approve).toHaveLength(0);
  await expect.poll(received).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'published' },
  ]);
});

test('auto-signed TinyCloud space polls finish on working without flashing confirm screen or prompting passkey', async ({ page }) => {
  const calls = await mockSpaceRegistrationApi(page, 'auto-working');

  const { popup, received } = await openSpaceRegisterPopup(page, 'credentials', { width: 390, height: 844 }, 'light');
  if (!popup.isClosed()) await popup.waitForEvent('close');
  expect(calls.prepare).toHaveLength(1);
  expect(calls.finish).toEqual(['sr-auto']);
  expect(calls.passkey).toHaveLength(0);
  expect(calls.approve).toHaveLength(0);
  await expect.poll(received).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'published' },
  ]);
});

test('auto-signed transient failure retries cleanly via Try again without passkey prompt', async ({ page }) => {
  const calls = await mockSpaceRegistrationApi(page, 'auto-retry');

  const { popup, answers } = await openSpaceRegisterPopup(page, 'credentials', { width: 390, height: 844 }, 'light');
  await expect(popup.getByRole('heading', { name: 'Space setup paused' })).toBeVisible();
  await popup.getByTestId('space-register-retry').click();

  await expect.poll(answers).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'published' },
  ]);
  expect(calls.finish).toEqual(['sr-autoretry']);
  expect(calls.passkey).toHaveLength(0);
  expect(calls.approve).toHaveLength(0);
});

test('multi-host choosing node.tinycloud.xyz auto-signs with zero passkey prompt', async ({ page }) => {
  const calls = await mockSpaceRegistrationApi(page, 'multi-host-auto');

  const { popup, answers } = await openSpaceRegisterPopup(page, 'notes', { width: 390, height: 844 }, 'light');
  await expect(popup.getByRole('heading', { name: 'Set up your notes space' })).toBeVisible();
  // Default option (node.tinycloud.xyz) is already selected; clicking Approve publishes directly with no passkey
  await popup.getByTestId('space-register-approve').click();

  await expect.poll(answers).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'published' },
  ]);
  expect(calls.prepare[1]).toMatchObject({ spaceName: 'notes', nodeDid: TINYCLOUD_DID });
  expect(calls.passkey).toHaveLength(0);
  expect(calls.approve).toHaveLength(0);
});

test('/widget/embed/space-register hands off to /widget/space-register?via=embed, reports correlated resize, and relays outcome', async ({ page }) => {
  await mockSpaceRegistrationApi(page, 'default-only');
  // Emulate dark color scheme to confirm the embedded hand-off stays on OpenKey's light #fafafa modal shell.
  await page.emulateMedia({ colorScheme: 'dark' });

  await page.goto('/__parity_harness');
  await page.evaluate(() => {
    const host = window as unknown as {
      frameAnswers: unknown[];
      frameResizes: Array<{ type: string; height: number; requestId?: string; protocolVersion?: number }>;
      iframe: HTMLIFrameElement;
    };
    host.frameAnswers = [];
    host.frameResizes = [];
    const iframe = document.createElement('iframe');
    iframe.src = `/widget/embed/space-register?origin=${encodeURIComponent(location.origin)}`;
    iframe.style.width = '400px';
    iframe.style.height = '400px';
    window.addEventListener('message', (event) => {
      if (event.origin !== location.origin || event.source !== iframe.contentWindow) return;
      if (event.data?.type === 'openkey:loading') return;
      if (event.data?.type === 'openkey:resize') {
        host.frameResizes.push(event.data);
        if (typeof event.data.height === 'number' && event.data.height > 0) {
          iframe.style.height = `${event.data.height}px`;
        }
        return;
      }
      if (event.data?.type === 'openkey:ready') {
        iframe.contentWindow!.postMessage({
          type: 'openkey:space-register:request',
          requestId: 'sr-embed-1',
          protocolVersion: 1,
          spaceName: 'notes',
          keyId: 'selected-key',
        }, location.origin);
        return;
      }
      host.frameAnswers.push(event.data);
    });
    document.body.appendChild(iframe);
    host.iframe = iframe;
  });

  const frame = page.frameLocator('iframe');
  await expect(frame.getByTestId('space-register-handoff-heading')).toHaveText('Set up your notes space');
  await expect(frame.getByTestId('space-register-finish')).toBeEnabled();
  await expect
    .poll(() =>
      page.evaluate(() => (window as unknown as { frameResizes: Array<{ requestId?: string; protocolVersion?: number; height: number }> }).frameResizes),
    )
    .toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          type: 'openkey:resize',
          requestId: 'sr-embed-1',
          protocolVersion: 1,
          height: expect.any(Number),
        }),
      ]),
    );
  const bg = await frame.getByTestId('space-register-handoff').evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(bg).toBe('rgb(250, 250, 250)');

  const popupPromise = page.waitForEvent('popup');
  await frame.getByTestId('space-register-finish').click();
  const popup = await popupPromise;
  await addPasskey(popup);
  expect(popup.url()).toContain('/widget/space-register?via=embed');
  await expect(popup.getByRole('heading', { name: 'Set up your notes space' })).toBeVisible();
  await expect(popup.getByTestId('space-register-requester')).toContainText('Requested by');
  await expect(popup.getByTestId('space-register-requester')).toContainText(HOST);
  await popup.getByTestId('space-register-approve').click();

  await expect
    .poll(() => page.evaluate(() => (window as unknown as { frameAnswers: unknown[] }).frameAnswers))
    .toEqual([
      {
        type: 'openkey:space-register:response',
        requestId: 'sr-embed-1',
        protocolVersion: 1,
        success: true,
        outcome: 'published',
      },
    ]);
});

test('passkey retry fetches a fresh challenge token after passkey_approval_invalid', async ({ page }) => {
  const passkeyCalls: string[] = [];
  const approveTokens: string[] = [];
  let approveCount = 0;

  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-session', url: ORIGIN }]);
  await page.context().route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/auth/get-session') return json(route, { session: { id: 'test-session' }, user: { id: 'u', email: 'n@mail.com' } });
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') return json(route, { keys: [key] });
    if (path === '/api/keys/selected-key') return json(route, { key });

    if (path === '/api/space-registration/prepare') {
      return json(route, {
        state: 'ready',
        defaultOnly: true,
        id: 'sr-retry',
        spaceName: 'credentials',
        placement: 'tinycloud',
        nodeUrl: TINYCLOUD_NODE,
        nodeDid: TINYCLOUD_DID,
        targetSequence: 1,
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        stepUp: 'passkey',
      });
    }
    if (path === '/api/space-registration/sr-retry/passkey') {
      const challengeToken = `token-${passkeyCalls.length + 1}`;
      passkeyCalls.push(challengeToken);
      return json(route, {
        stepUp: 'passkey',
        challengeToken,
        options: {
          challenge: randomBytes(32).toString('base64url'),
          rpId: 'localhost',
          userVerification: 'required',
          timeout: 60000,
          allowCredentials: [{ id: credentialId.toString('base64url'), type: 'public-key', transports: ['internal'] }],
        },
      });
    }
    if (path === '/api/space-registration/sr-retry/approve') {
      const payload = request.postDataJSON() as { passkeyAssertion?: { challengeToken?: string } };
      approveTokens.push(String(payload.passkeyAssertion?.challengeToken ?? ''));
      approveCount += 1;
      if (approveCount === 1) {
        return json(
          route,
          { code: 'passkey_approval_invalid', error: "Your passkey didn't confirm this. Tap Approve to try again." },
          403,
        );
      }
      return json(route, { state: 'published' });
    }
    return json(route, {});
  });

  const { popup, answers } = await openSpaceRegisterPopup(page, 'credentials', { width: 1280, height: 800 }, 'light');
  await expect(popup.getByRole('heading', { name: 'Set up your credentials space' })).toBeVisible();
  expect(passkeyCalls).toEqual(['token-1']);

  await popup.getByTestId('space-register-approve').click();
  await expect(popup.getByTestId('space-register-notice')).toContainText("Your passkey didn't confirm this.");
  await expect.poll(() => passkeyCalls).toEqual(['token-1', 'token-2']);

  await popup.getByTestId('space-register-approve').click();
  await expect.poll(answers).toEqual([
    { type: 'openkey:space-register:response', requestId: 'sr-req-1', protocolVersion: 1, success: true, outcome: 'published' },
  ]);
  expect(approveTokens).toEqual(['token-1', 'token-2']);
});
