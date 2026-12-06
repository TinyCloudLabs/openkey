// TC-2927: extra permissions (decrypt, key creation, or blocking and unblocking keys on the encryption network, or on
// keys outside the app's own area) on the real embedded sign-in route (synthetic API). The review screen is the only
// screen: Approve on it is the owner's allow, so the first preview carries the allow for every extra
// permission and the request signs in one tap.

import { test, expect, type FrameLocator, type Page } from '@playwright/test';
import { HOST, ORIGIN } from './e2e-port';
import { FIXTURE_META, makeRecapResource, siweWithResources } from '../../../../packages/capability-review/test/fixtures/index';
import { TERMS_ACCEPTED } from './terms-fixtures';

const address = '0xd559CCd9EB87c530A9a349262669386dE93cf412';
const owner = `did:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}`;
const urn = (rest: string) => `urn:tinycloud:encryption:${owner}:default${rest}`;
const E = 'tinycloud.encryption/';

const network = { [urn('')]: { [`${E}decrypt`]: [{}], [`${E}network.create`]: [{}] } };
const sharePrefix = { [urn('/share/')]: { [`${E}decrypt`]: [{}] } };
const kvGet = { [FIXTURE_META.ownSpace]: { 'tinycloud.kv/get': [{}] } };

type Body = Record<string, unknown>;

async function open(page: Page, resources: Array<Record<string, Record<string, unknown[]>>>, options: { exactBytes?: boolean } = {}) {
  const message = siweWithResources(resources.map(makeRecapResource), { domain: HOST, uri: ORIGIN });
  const previews: Body[] = [];
  const authorizes: Body[] = [];
  const signs: Body[] = [];
  await page.addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
  await page.route('**/api/keys/**', (route) => route.fulfill({ json: { key: {
    id: 'selected-key', address, publicKey: '0x02', keyIndex: 0, label: 'Selected', keyType: 'MANAGED', createdAt: '2026-01-01T00:00:00Z',
  } } }));
  await page.route('**/api/keys/selected-key/sign', async (route) => {
    signs.push(route.request().postDataJSON() as Body);
    await route.fulfill({ json: { signature: '0x' + '11'.repeat(65), address } });
  });
  await page.route('**/api/auth/get-session**', (route) => route.fulfill({ json: { session: { id: 'test-session' }, user: { id: 'test-user' } } }));
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  await page.route('**/api/delegate/authorize-sign-prepare', (route) => route.fulfill({
    headers: { Date: new Date().toUTCString() },
    json: { authorizationContextToken: 'context-token', expiresAt: new Date(Date.now() + 300_000).toISOString() },
  }));
  let lastPreview: { signedMessage: string; selectedActionKeys: string[]; permissions: unknown[] } | null = null;
  await page.route('**/api/delegate/authorize-sign-preview', async (route) => {
    const body = route.request().postDataJSON() as Body;
    previews.push(body);
    const ids = body.selectedActionIds as string[];
    const permissions = ids.map((id) => {
      const [service, space, path, ability] = id.split('\0');
      return { service, space, path, actions: [ability] };
    });
    lastPreview = { signedMessage: message, selectedActionKeys: ids, permissions };
    await route.fulfill({
      headers: { Date: new Date().toUTCString() },
      json: { signedMessage: message, authorizationContextToken: 'context-token', previewApprovalToken: `preview-${previews.length}`, previewApprovalExpiresAt: new Date(Date.now() + 60_000).toISOString(), selectedActionKeys: ids, permissions },
    });
  });
  await page.route('**/api/delegate/authorize-sign', async (route) => {
    authorizes.push(route.request().postDataJSON() as Body);
    await route.fulfill({ headers: { Date: new Date().toUTCString() }, json: { signature: '0x' + '22'.repeat(65), address, ...lastPreview, protocolVersion: 1 } });
  });
  await page.goto('/__parity_harness');
  await page.evaluate(() => {
    const iframe = document.createElement('iframe');
    iframe.id = 'sign';
    iframe.src = `/widget/embed/sign?origin=${encodeURIComponent(location.origin)}&requestId=elevated&protocolVersion=1&keyId=selected-key`;
    (window as unknown as { received: unknown[] }).received = [];
    window.addEventListener('message', (event) => {
      if (event.source === iframe.contentWindow) (window as unknown as { received: unknown[] }).received.push(event.data);
    });
    document.body.append(iframe);
  });
  await expect.poll(() => page.evaluate(() => (window as unknown as { received: Array<{ type: string }> }).received.some((m) => m.type === 'openkey:ready'))).toBe(true);
  await page.evaluate(({ message, exactBytes }) => {
    document.querySelector<HTMLIFrameElement>('#sign')?.contentWindow?.postMessage(
      { type: 'openkey:sign:request', requestId: 'elevated', ...(exactBytes ? {} : { protocolVersion: 1, authorizationProtocolVersion: 1 }), keyId: 'selected-key', jwk: { kty: 'EC' }, message },
      location.origin,
    );
  }, { message, exactBytes: options.exactBytes === true });
  const frame = page.frameLocator('#sign');
  await expect(frame.getByRole('dialog')).toContainText('Requested by');
  return { frame, previews, authorizes, signs };
}

const responses = (page: Page) => page.evaluate(() => (window as unknown as { received: Array<Record<string, unknown>> }).received.filter((m) => m.type === 'openkey:sign:response'));
const approve = (frame: FrameLocator) => frame.locator('button.approve');
const isElevated = (id: string) => /encryption\/(decrypt|key\.create|key\.block|key\.unblock)$/.test(id) && !id.includes('/apps/');

test.use({ viewport: { width: 390, height: 1100 } });

test('Approve signs in one tap; the first preview carries the allow for every extra permission', async ({ page }) => {
  const { frame, previews, authorizes } = await open(page, [network, kvGet]);
  await expect(approve(frame)).toBeEnabled();
  const first = previews[0]!;
  const allowed = (first.elevatedDecision as { allowed: string[] }).allowed;
  expect(allowed.length).toBeGreaterThan(0);
  expect(allowed.every(isElevated)).toBe(true);
  expect(authorizes).toHaveLength(0);
  await approve(frame).click();
  await expect.poll(async () => (await responses(page)).length).toBe(1);
  await expect(frame.locator('#elevated-title')).toHaveCount(0);
  expect(authorizes).toHaveLength(1);
  expect(authorizes[0]).toMatchObject({ previewApprovalToken: `preview-${previews.length}` });
});

test('the request signs once and the app gets the whole request', async ({ page }) => {
  const { frame, previews, authorizes } = await open(page, [network, kvGet]);
  await approve(frame).click();
  await expect.poll(async () => (await responses(page)).length).toBe(1);
  const last = previews.at(-1)!;
  const allowed = (last.elevatedDecision as { allowed: string[] }).allowed;
  expect(allowed.length).toBeGreaterThan(0);
  expect(allowed.every(isElevated)).toBe(true);
  expect((last.selectedActionIds as string[]).filter(isElevated).sort()).toEqual([...allowed].sort());
  expect(authorizes).toHaveLength(1);
  const [response] = await responses(page);
  expect(response).toMatchObject({ success: true });
});

test('a request with no extra permission approves at once, with no screen and no decision', async ({ page }) => {
  const { frame, previews } = await open(page, [kvGet]);
  await approve(frame).click();
  await expect.poll(async () => (await responses(page)).length).toBe(1);
  expect(previews.every((preview) => !('elevatedDecision' in preview))).toBe(true);
  await expect(frame.locator('#elevated-title')).toHaveCount(0);
});

test('exact-byte request: one Approve signs the whole request and tells the server the owner decided', async ({ page }) => {
  const { frame, signs } = await open(page, [network], { exactBytes: true });
  await expect(approve(frame)).toBeEnabled();
  expect(signs).toHaveLength(0);
  await approve(frame).click();
  await expect.poll(() => signs.length).toBe(1);
  expect(signs[0]).toMatchObject({ elevatedAcknowledged: true });
  await expect(frame.locator('#elevated-title')).toHaveCount(0);
});

// Sam's words for blocking and unblocking keys: its own permission, never joined to decrypt or key creation.
const blockFolder = { [urn('/Shared/')]: { [`${E}key.block`]: [{}] } };
const decryptAndBlockFolder = { [urn('/Shared/')]: { [`${E}decrypt`]: [{}], [`${E}key.block`]: [{}] } };

test('a block permission: the first preview carries the allow for exactly that permission', async ({ page }) => {
  const { frame, previews, authorizes } = await open(page, [blockFolder, kvGet]);
  await expect(approve(frame)).toBeEnabled();
  const allowed = (previews[0]!.elevatedDecision as { allowed: string[] }).allowed;
  expect(allowed).toHaveLength(1);
  expect(allowed[0]).toMatch(/key\.block$/);
  await approve(frame).click();
  await expect.poll(async () => (await responses(page)).length).toBe(1);
  expect(authorizes).toHaveLength(1);
});

test('decrypt and block on the same folder: the first preview carries both', async ({ page }) => {
  const { frame, previews } = await open(page, [decryptAndBlockFolder, kvGet]);
  await expect(approve(frame)).toBeEnabled();
  const first = previews[0]!;
  const elevated = (first.selectedActionIds as string[]).filter(isElevated);
  expect(elevated.map((id) => id.split('\0').pop()).sort()).toEqual([`${E}decrypt`, `${E}key.block`]);
  expect((first.elevatedDecision as { allowed: string[] }).allowed.sort()).toEqual([...elevated].sort());
  await approve(frame).click();
  await expect.poll(async () => (await responses(page)).length).toBe(1);
});
