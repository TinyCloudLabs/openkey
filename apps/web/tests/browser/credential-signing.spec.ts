import { test, expect, type Page, type Route } from '@playwright/test';
import { HOST, ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

// TC-4756: OpenCredentials held-presentation SIWE and account-binding approval screens render
// clear, jargon-free credential details on both embed and popup surfaces and sign exact bytes.
const address = '0xd559CCd9EB87c530A9a349262669386dE93cf412';
const key = {
  id: 'selected-key',
  address,
  publicKey: '0x02',
  keyIndex: 0,
  label: 'Selected',
  keyType: 'MANAGED',
  createdAt: '2026-01-01T00:00:00Z',
};

const HELD_PRESENTATION_SIWE = [
  `${HOST} wants you to sign in with your Ethereum account:`,
  address,
  '',
  'Present a TinyCloud held credential',
  '',
  `URI: ${ORIGIN}`,
  'Version: 1',
  'Chain ID: 1',
  'Nonce: AbCdEfGhIjKlMnOpQrStUvWx',
  'Issued At: 2026-12-17T17:05:00Z',
  'Expiration Time: 2026-12-17T17:08:00Z',
  'Resources:',
  `- urn:tinycloud:sd-hash:${'a'.repeat(43)}`,
].join('\n');

const ACCOUNT_BINDING_MESSAGE = `tinycloud.credentials/account-binding/v1\0${JSON.stringify({
  audience: 'tinycloud://credentials',
  challengeNonce: 'n'.repeat(32),
  completionContext: 'sdk-acquisition',
  completionOrigin: ORIGIN,
  credentialLifetimeSeconds: 31_536_000,
  descriptorDigest: 'dc3_DuvzipXwYkTfjKqTaK1c3VS0YSPnaBsYSQriC0w',
  expiresAt: '2026-12-17T17:15:00Z',
  holderDid: `did:pkh:eip155:1:${address}`,
  issuedAt: '2026-12-17T17:05:00Z',
  issuer: 'did:web:issuer.credentials.org',
  issuerKid: 'did:web:issuer.credentials.org#controller',
  jti: 'urn:uuid:00000000-0000-4000-8000-000000000001',
  normalizedClaimsDigest: 'b'.repeat(43),
  openerOrigin: ORIGIN,
  profile: 'tinycloud.email-held/v1',
  profileVersion: 1,
  protocol: 'tinycloud.credentials/acquisition/v1',
  requestId: 'r'.repeat(32),
  requirementDigest: 'd'.repeat(43),
  type: 'tinycloud.credentials/account-binding/v1',
})}`;

type HostWindow = Window & { received: Array<Record<string, unknown>>; signWindow: Window };
const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

async function mockSignApi(page: Page) {
  const signedBodies: Array<Record<string, unknown>> = [];
  await page.context().addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
  await page.context().route('**/api/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/auth/get-session') return json(route, { session: { id: 'test-session' }, user: { id: 'u' } });
    if (path === '/api/keys/selected-key') return json(route, { key });
    if (path === '/api/keys/selected-key/sign/passkey') return json(route, { required: false });
    if (path === '/api/keys/selected-key/sign') {
      signedBodies.push(request.postDataJSON());
      return json(route, { signature: `0x${'11'.repeat(65)}`, address });
    }
    return json(route, {});
  });
  await page.context().route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  return signedBodies;
}

for (const surface of ['iframe', 'popup'] as const) {
  test(`${surface}: held credential presentation renders plain-English OpenCredentials review and signs exact bytes`, async ({ page }) => {
    const signedBodies = await mockSignApi(page);
    await page.goto('/__parity_harness');
    await page.evaluate(() => {
      const host = window as unknown as HostWindow;
      host.received = [];
      window.addEventListener('message', (event) => {
        if (event.origin === location.origin && event.source === host.signWindow) {
          host.received.push(event.data);
        }
      });
    });

    let popupPage: Page | null = null;
    if (surface === 'popup') {
      const popupPromise = page.waitForEvent('popup');
      await page.evaluate(() => {
        (window as unknown as HostWindow).signWindow = window.open(
          `/widget/sign?origin=${encodeURIComponent(location.origin)}`,
        )!;
      });
      popupPage = await popupPromise;
    } else {
      await page.evaluate(() => {
        const iframe = document.createElement('iframe');
        iframe.id = 'sign';
        iframe.src = `/widget/embed/sign?origin=${encodeURIComponent(location.origin)}&requestId=cred-1&protocolVersion=2&keyId=selected-key`;
        iframe.style.width = '420px';
        iframe.style.height = '620px';
        iframe.style.border = '0';
        document.body.append(iframe);
        (window as unknown as HostWindow).signWindow = iframe.contentWindow!;
      });
    }

    await expect
      .poll(() =>
        page.evaluate(() =>
          (window as unknown as HostWindow).received.some((m) => m.type === 'openkey:ready'),
        ),
      )
      .toBe(true);

    await page.evaluate(
      ({ siwe, isIframe }) => {
        const host = window as unknown as HostWindow;
        host.signWindow.postMessage(
          {
            type: 'openkey:sign:request',
            ...(isIframe ? { requestId: 'cred-1', protocolVersion: 2 } : {}),
            keyId: 'selected-key',
            message: siwe,
            presentation: {
              protocolVersion: 1,
              displayName: 'Team Notes',
              reason: 'Confirm your saved credential to unlock this site',
            },
          },
          location.origin,
        );
      },
      { siwe: HELD_PRESENTATION_SIWE, isIframe: surface === 'iframe' },
    );

    const root = surface === 'iframe' ? page.frameLocator('#sign') : popupPage!;
    await expect(root.locator('h1')).toHaveText('Verify Credential');
    await expect(root.locator('#signing-approval-headline')).toHaveText('Confirm your credential');
    await expect(root.getByTestId('credential-signing-badge')).toHaveText('OpenCredentials');
    await expect(root.getByTestId('credential-signing-audience')).toContainText('Shared with');
    await expect(root.getByTestId('credential-signing-audience')).toContainText(HOST);
    await expect(root.getByTestId('credential-signing-proof-type')).toContainText('Sharing');
    await expect(root.getByTestId('credential-signing-proof-type')).toContainText('One-time credential check');
    await expect(root.getByTestId('credential-signing-valid-for')).toContainText('Expires in');
    await expect(root.getByTestId('credential-signing-valid-for')).toContainText('3 minutes');
    await expect(root.getByTestId('credential-signing-scope-note')).toContainText('No account access');

    const dialogText = await root.getByRole('dialog').innerText();
    expect(dialogText).not.toContain('Sign in with Ethereum');
    expect(dialogText).not.toContain("OpenKey hasn't checked this");
    expect(dialogText).not.toContain('No capability payload');

    if (surface === 'iframe') {
      await expect
        .poll(() =>
          page.evaluate(() =>
            (window as unknown as HostWindow).received.some((m) => m.type === 'openkey:resize'),
          ),
        )
        .toBe(true);
      const lastResize = await page.evaluate(() =>
        (window as unknown as HostWindow).received.filter((m) => m.type === 'openkey:resize').at(-1),
      );
      await page.evaluate((resize) => {
        const iframe = document.querySelector<HTMLIFrameElement>('#sign');
        if (iframe && typeof resize?.height === 'number') iframe.style.height = `${resize.height}px`;
        iframe?.contentWindow?.postMessage(
          {
            type: 'openkey:layout-applied',
            requestId: 'cred-1',
            protocolVersion: 2,
            height: resize?.height,
            layoutId: resize?.layoutId,
          },
          location.origin,
        );
      }, lastResize);
    }

    await root.getByText('Advanced details').click();
    await expect(root.locator('.raw-bytes')).toContainText('Present a TinyCloud held credential');

    if (surface === 'iframe') {
      const nextResize = await page.evaluate(() =>
        (window as unknown as HostWindow).received.filter((m) => m.type === 'openkey:resize').at(-1),
      );
      await page.evaluate((resize) => {
        const iframe = document.querySelector<HTMLIFrameElement>('#sign');
        iframe?.contentWindow?.postMessage(
          {
            type: 'openkey:layout-applied',
            requestId: 'cred-1',
            protocolVersion: 2,
            height: iframe.getBoundingClientRect().height,
            layoutId: resize?.layoutId,
          },
          location.origin,
        );
      }, nextResize);
    }

    const approve = root.getByRole('button', { name: 'Approve', exact: true });
    await expect(approve).toBeEnabled();
    await approve.click();

    await expect.poll(() => signedBodies.length).toBe(1);
    expect(signedBodies[0]?.message).toBe(HELD_PRESENTATION_SIWE);
  });
}

test('iframe: account-binding email credential renders Save Credential review and signs exact bytes', async ({ page }) => {
  const signedBodies = await mockSignApi(page);
  await page.goto('/__parity_harness');
  await page.evaluate(() => {
    const host = window as unknown as HostWindow;
    host.received = [];
    window.addEventListener('message', (event) => {
      if (event.origin === location.origin && event.source === host.signWindow) {
        host.received.push(event.data);
      }
    });
    const iframe = document.createElement('iframe');
    iframe.id = 'sign';
    iframe.src = `/widget/embed/sign?origin=${encodeURIComponent(location.origin)}&requestId=cred-bind&protocolVersion=2&keyId=selected-key`;
    iframe.style.width = '420px';
    iframe.style.height = '620px';
    iframe.style.border = '0';
    document.body.append(iframe);
    host.signWindow = iframe.contentWindow!;
  });

  await expect
    .poll(() =>
      page.evaluate(() =>
        (window as unknown as HostWindow).received.some((m) => m.type === 'openkey:ready'),
      ),
    )
    .toBe(true);

  await page.evaluate((msg) => {
    (window as unknown as HostWindow).signWindow.postMessage(
      {
        type: 'openkey:sign:request',
        requestId: 'cred-bind',
        protocolVersion: 2,
        keyId: 'selected-key',
        message: msg,
      },
      location.origin,
    );
  }, ACCOUNT_BINDING_MESSAGE);

  const frame = page.frameLocator('#sign');
  await expect(frame.locator('h1')).toHaveText('Save Credential');
  await expect(frame.locator('#signing-approval-headline')).toHaveText('Save verified email credential');
  await expect(frame.getByTestId('credential-signing-badge')).toHaveText('OpenCredentials');
  await expect(frame.getByTestId('credential-signing-profile')).toContainText('Verified email');
  await expect(frame.getByTestId('credential-signing-issuer')).toContainText('OpenCredentials (issuer.credentials.org)');
  await expect(frame.getByTestId('credential-signing-valid-for')).toContainText('1 year');

  await expect
    .poll(() =>
      page.evaluate(() =>
        (window as unknown as HostWindow).received.some((m) => m.type === 'openkey:resize'),
      ),
    )
    .toBe(true);
  const lastResize = await page.evaluate(() =>
    (window as unknown as HostWindow).received.filter((m) => m.type === 'openkey:resize').at(-1),
  );
  await page.evaluate((resize) => {
    const iframe = document.querySelector<HTMLIFrameElement>('#sign');
    if (iframe && typeof resize?.height === 'number') iframe.style.height = `${resize.height}px`;
    iframe?.contentWindow?.postMessage(
      {
        type: 'openkey:layout-applied',
        requestId: 'cred-bind',
        protocolVersion: 2,
        height: resize?.height,
        layoutId: resize?.layoutId,
      },
      location.origin,
    );
  }, lastResize);

  const approve = frame.getByRole('button', { name: 'Approve', exact: true });
  await expect(approve).toBeEnabled();
  await approve.click();

  await expect.poll(() => signedBodies.length).toBe(1);
  expect(signedBodies[0]?.message).toBe(ACCOUNT_BINDING_MESSAGE);
});
