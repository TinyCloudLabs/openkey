// TC-4627: an app that asks for 90 days of renewal on encrypted data gets an approval screen that opens on what it can
// approve. Renewal on that access lasts 30 days at most, so the box, the "How long it lasts" choices and the typed-time
// example never go past 30 days, Approve is ready on load, and no error shows. Covered on the embedded sign page
// (/widget/embed/sign) and the approval-request page (/a/<id>). Every API call is answered by `page.route`.
import { test, expect, type FrameLocator, type Page, type Route } from '@playwright/test';
import { HOST } from './e2e-port';
import { makeRecapResource, siweWithResources } from '../../../../packages/capability-review/test/fixtures/index';
import { TERMS_ACCEPTED } from './terms-fixtures';

const DAY = 86_400;
const address = '0xd559CCd9EB87c530A9a349262669386dE93cf412';
const KV_GET = 'tinycloud.kv/get';
const DECRYPT = 'tinycloud.encryption/decrypt';
/** Reading notes, and decrypting an encryption key of `signer`: access to encrypted data. */
const attFor = (signer: string): Record<string, Record<string, unknown[]>> => ({
  [`tinycloud:pkh:eip155:1:${signer}:default/kv/notes/`]: { [KV_GET]: [{}] },
  [`urn:tinycloud:encryption:did:pkh:eip155:1:${signer}:default/apps/xyz.tinycloud.courier/`]: { [DECRYPT]: [{}] },
});
const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

type View = Page | FrameLocator;

/** What every surface shows for a 90-day ask on encrypted data, before and after the box is ticked. */
async function expectCappedAt30Days(view: View, approve: () => Promise<void>) {
  const box = view.locator('.renewal-box');
  const label = view.locator('label.renewal-line');
  await expect(box).not.toBeChecked();
  await expect(label).toHaveText('Renew automatically for up to 30 days');
  await expect(view.locator('[role="alert"]')).toHaveCount(0);
  await expect(view.getByText('Choose 30 days or less')).toHaveCount(0);

  await box.check();
  await expect(label).toHaveText('Access lasts 7 days at a time and renews automatically for up to 30 days from approval.');
  await approve();
  await expect(view.locator('[role="alert"]')).toHaveCount(0);

  await view.getByText('Advanced details', { exact: true }).click();
  await view.getByText('How long it lasts').click();
  const panel = view.locator('.expiry-panel');
  const lease = panel.locator('fieldset').nth(1);
  await expect(lease.locator('legend')).toHaveText('Renews for up to 30 days');
  await expect(lease.locator('.choice-preset')).toHaveText(['7 days', '14 days', '30 days']);
  for (const preset of await panel.locator('.choice-preset').allTextContents()) {
    expect(preset).not.toMatch(/90 days|6 months|1 year/);
  }
  const inputs = panel.locator('.choice-input');
  await expect(inputs).toHaveCount(2);
  for (const placeholder of await inputs.evaluateAll((all) => all.map((input) => (input as HTMLInputElement).placeholder))) {
    expect(placeholder).toBe('e.g. 14d');
  }
  await expect(view.locator('[role="alert"]')).toHaveCount(0);
}

test.describe('the embedded sign page', () => {
  type HostWindow = Window & { received: Array<Record<string, unknown>>; signWindow: Window };

  test('a 90-day renewal ask on encrypted data opens capped at 30 days, ready to approve', async ({ page }) => {
    const previews: Array<Record<string, unknown>> = [];
    const now = Date.now();
    const message = siweWithResources([makeRecapResource(attFor(address))], {
      domain: HOST, uri: `http://${HOST}`, address,
      issuedAt: new Date(now).toISOString(), expirationTime: new Date(now + 30 * DAY * 1000).toISOString(),
    });
    await page.context().addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
    await page.context().route('**/api/keys/**', (route) => route.fulfill({ json: { key: {
      id: 'selected-key', address, publicKey: '0x02', keyIndex: 0, label: 'Selected', keyType: 'MANAGED', createdAt: '2026-01-01T00:00:00Z',
    } } }));
    await page.context().route('**/api/auth/get-session**', (route) => route.fulfill({ json: { session: { id: 'test-session' }, user: { id: 'test-user' } } }));
    await page.context().route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
    // The server's offer is the app's 90-day ask here, so the page's own cap is what holds it to 30 days.
    await page.context().route('**/api/delegate/authorize-sign-prepare', (route) => route.fulfill({ json: {
      authorizationContextToken: 'context-1', expiresAt: new Date(Date.now() + 300_000).toISOString(),
      renewal: { leaseLifetimeSeconds: 90 * DAY },
    } }));
    await page.context().route('**/api/delegate/authorize-sign-preview', (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      previews.push(body);
      const ids = body.selectedActionIds as string[];
      const bytes = typeof body.expirationTime === 'string' ? message.replace(/^Expiration Time: .+$/m, `Expiration Time: ${body.expirationTime}`) : message;
      return route.fulfill({ json: {
        authorizationContextToken: 'context-1', previewApprovalToken: `preview-${previews.length}`,
        previewApprovalExpiresAt: new Date(Date.now() + 60_000).toISOString(), signedMessage: bytes, selectedActionKeys: ids,
        permissions: ids.map((id) => {
          const [service, grantSpace, path, ability] = id.split('\0');
          return { service, space: grantSpace, path, actions: [ability] };
        }),
        ...(body.renewal ? { renewal: body.renewal } : {}),
      } });
    });

    await page.goto('/__parity_harness');
    await page.evaluate(() => {
      const host = window as unknown as HostWindow;
      host.received = [];
      window.addEventListener('message', (event) => {
        if (event.origin === location.origin && event.source === host.signWindow) host.received.push(event.data);
      });
      const iframe = document.createElement('iframe');
      iframe.id = 'sign';
      iframe.src = `/widget/embed/sign?origin=${encodeURIComponent(location.origin)}&requestId=background&protocolVersion=2&keyId=selected-key`;
      iframe.style.width = '700px';
      document.body.append(iframe);
      host.signWindow = iframe.contentWindow!;
    });
    await expect.poll(() => page.evaluate(() => (window as unknown as HostWindow).received.some((m) => m.type === 'openkey:ready'))).toBe(true);
    await page.evaluate(({ message, lease }) => {
      (window as unknown as HostWindow).signWindow.postMessage({
        type: 'openkey:sign:request', requestId: 'background', protocolVersion: 2, authorizationProtocolVersion: 1,
        keyId: 'selected-key', jwk: { kty: 'EC' }, message, expiryChangeable: true,
        renewal: { version: 1, leaseLifetimeSeconds: lease, purpose: 'task' },
      }, location.origin);
    }, { message, lease: 90 * DAY });

    const view = page.frameLocator('#sign');
    const approve = view.locator('button.approve');
    // The frame shows Approve once the host has applied its height.
    const ready = async () => {
      await expect(async () => {
        await page.evaluate(() => {
          const host = window as unknown as HostWindow;
          const resize = host.received.filter((m) => m.type === 'openkey:resize').at(-1);
          if (!resize) return;
          const height = Math.min(Number(resize.height), Math.floor(innerHeight * 0.85));
          document.querySelector<HTMLIFrameElement>('#sign')!.style.height = `${height}px`;
          host.signWindow.postMessage({ type: 'openkey:layout-applied', requestId: 'background', protocolVersion: 2, height, layoutId: resize.layoutId }, location.origin);
        });
        await expect(approve).toBeEnabled({ timeout: 500 });
      }).toPass();
    };
    await ready();
    await expectCappedAt30Days(view, ready);
    await expect.poll(() => previews.at(-1)?.renewal).toEqual({ choice: 'leased', leaseLifetimeSeconds: 30 * DAY });
    for (const preview of previews) {
      const renewal = preview.renewal as { choice: string; leaseLifetimeSeconds?: number } | undefined;
      if (renewal?.choice === 'leased') expect(renewal.leaseLifetimeSeconds).toBeLessThanOrEqual(30 * DAY);
    }
  });
});

test.describe('the approval-request page', () => {
  const id = 'abcdefghijklmnopqrstuvwxyz';
  const fragment = `#v=4&k=${'A'.repeat(43)}&c=bafkreia${'a'.repeat(52)}`;
  const lower = address.toLowerCase();

  test('a 90-day renewal ask on encrypted data opens capped at 30 days, ready to approve', async ({ page }) => {
    const prepares: Array<Record<string, unknown>> = [];
    const now = Date.now();
    const siwe = [
      'cli.tinycloud.xyz wants you to sign in with your Ethereum account:', lower, '', '',
      'URI: did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
      'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456',
      `Issued At: ${new Date(now).toISOString()}`,
      `Expiration Time: ${new Date(now + 30 * DAY * 1000).toISOString()}`,
      'Resources:', `- ${makeRecapResource(attFor(lower))}`,
    ].join('\n');
    const lowerSpace = `tinycloud:pkh:eip155:1:${lower}:default`;
    const optionKey = `tinycloud.kv\0${lowerSpace}\0notes/`;
    const permissions = [{ key: optionKey, service: 'kv', path: 'notes/', label: 'kv', resourcePath: 'kv/notes/',
      actions: [{ key: `${optionKey}\0${KV_GET}`, action: 'get', ability: KV_GET, required: false }] }];
    await page.route('**/api/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.pathname === '/api/auth/get-session') {
        return json(route, 200, { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, user: { id: 'u', email: 'owner@example.test' } });
      }
      if (url.pathname === '/api/keys') {
        return json(route, 200, { keys: [{ id: 'key_0', address: lower, publicKey: '0x', keyIndex: 0, label: null, keyType: 'MANAGED', isPrimary: true, createdAt: new Date().toISOString() }] });
      }
      if (url.pathname === `/api/approval-requests/${id}/load`) {
        return json(route, 200, { requestId: id, expiresAt: new Date(Date.now() + 3_600_000).toISOString(), approved: false, denied: false, renewalAvailable: true, request: {
          targetDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
          nodeOrigin: 'https://node.tinycloud.xyz', permissions: [{ service: 'tinycloud.kv', space: lowerSpace, path: 'notes/', actions: [KV_GET] }],
          grantLifetimeSeconds: 30 * DAY, reason: 'Courier keeps your agent connected', purpose: 'task',
          renewal: { version: 1, leaseLifetimeSeconds: 90 * DAY },
        } });
      }
      if (url.pathname === '/api/delegate/prepare') {
        prepares.push((request.postDataJSON?.() ?? {}) as Record<string, unknown>);
        return json(route, 200, {
          prepared: { siwe, spaceId: lowerSpace, jwk: {} }, spaceId: lowerSpace, ownerDid: `did:pkh:eip155:1:${lower}`, address: lower, chainId: 1,
          host: 'https://node.tinycloud.xyz', permissions, selectedActionKeys: permissions.flatMap((p) => p.actions.map((a) => a.key)), edited: false,
          authorizationContext: { token: 't', expiresAt: Date.now() + 600_000, baselineAbilitiesDigest: 'd' },
        });
      }
      return json(route, 404, { error: `unmocked ${url.pathname}` });
    });
    await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));

    await page.goto(`/a/${id}${fragment}`);
    const approve = page.getByRole('button', { name: 'Approve', exact: true });
    await expect(approve).toBeEnabled();
    await expectCappedAt30Days(page, () => expect(approve).toBeEnabled());
    await expect.poll(() => prepares.at(-1)?.renewal).toEqual({ choice: 'leased', leaseLifetimeSeconds: 30 * DAY });
    for (const body of prepares) {
      const renewal = body.renewal as { choice: string; leaseLifetimeSeconds?: number } | undefined;
      if (renewal?.choice === 'leased') expect(renewal.leaseLifetimeSeconds).toBeLessThanOrEqual(30 * DAY);
    }
  });
});

